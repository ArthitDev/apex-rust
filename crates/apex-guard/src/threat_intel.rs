//! Threat-Intelligence Hub (C01):
//! - STIX 2.1 bundle intake (object-by-object validation & quarantine)
//! - TAXII 2.1 discovery (`api_roots` -> `collections`) & incremental `added_after` pull
//! - MISP `attributes/restSearch` intake (write-only API key, skipped non-IOC reporting)
//! - Sigma (YAML), YARA (`rule ... { ... }`), and Suricata rule parsers with per-rule registry
//! - Quarantine -> Pending Approval -> Active lifecycle (immutable versions, two-person approval)
//! - IOC canonicalization, SHA-256 deduplication, and runtime verdict escalation by tag

use crate::safety_lab::RiskTier;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{LazyLock, RwLock};
use url::Url;
use uuid::Uuid;

pub const MAX_FEED_BODY_BYTES: usize = 8 * 1024 * 1024;

static RE_HEX_64: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").unwrap());
static RE_HEX_40: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{40}$").unwrap());
static RE_HEX_32: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{32}$").unwrap());
static RE_STIX_TERM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)([a-z0-9_.-]+:[a-z0-9_.'-]+)\s*=\s*'([^']+)'").unwrap()
});
static RE_YARA_HEADER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^(?:\s*(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)\b").unwrap());
static RE_SURICATA_SID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bsid\s*:\s*(\d+)\s*;").unwrap());

const HIGH_PRIORITY_TAGS: &[&str] = &[
    "tlp:red",
    "c2",
    "ransomware",
    "apt",
    "malware",
    "backdoor",
    "exploit",
    "exfil",
    "botnet",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IocKind {
    Ipv4,
    Ipv6,
    Domain,
    Url,
    Sha256,
    Sha1,
    Md5,
}

impl IocKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Domain => "domain",
            Self::Url => "url",
            Self::Sha256 => "sha256",
            Self::Sha1 => "sha1",
            Self::Md5 => "md5",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleFormat {
    Sigma,
    Yara,
    Suricata,
}

impl RuleFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sigma" => Some(Self::Sigma),
            "yara" => Some(Self::Yara),
            "suricata" => Some(Self::Suricata),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Quarantined,
    PendingApproval,
    Active,
    Rejected,
    RolledBack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedKind {
    Http,
    Taxii,
    Misp,
    File,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatFeed {
    pub id: String,
    pub name: String,
    pub kind: FeedKind,
    pub url: String,
    pub license: String,
    pub trust_level: String,
    pub interval_secs: u64,
    #[serde(default)]
    pub auth_token_set: bool,
    #[serde(skip_serializing)]
    pub auth_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_at: Option<DateTime<Utc>>,
    pub last_status: String,
    #[serde(default)]
    pub last_error: String,
    pub imported_count: usize,
    pub quarantined_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedIoc {
    pub id: String,
    pub dedup_hash: String,
    pub kind: IocKind,
    pub normalized_value: String,
    pub raw_value: String,
    pub source_id: String,
    pub tags: Vec<String>,
    pub priority_escalated: bool,
    pub status: ApprovalStatus,
    pub created_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_approver: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionRuleEntry {
    pub id: String,
    pub name: String,
    pub format: RuleFormat,
    pub version: u32,
    pub body: String,
    pub body_sha256: String,
    pub severity: String,
    pub status: ApprovalStatus,
    pub source_id: String,
    pub created_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_approver: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub source_id: String,
    pub item_kind: String,
    pub reason: String,
    pub raw_preview: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IocMatch {
    pub ioc_id: String,
    pub kind: IocKind,
    pub normalized_value: String,
    pub tags: Vec<String>,
    pub escalated_risk: RiskTier,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntakeSummary {
    pub imported_iocs: usize,
    pub deduplicated_iocs: usize,
    pub imported_rules: usize,
    pub quarantined: usize,
    pub skipped: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaxiiCollectionInfo {
    pub id: String,
    pub title: String,
    pub can_read: bool,
    pub objects_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaxiiDiscoveryResult {
    pub discovery_url: String,
    pub api_roots: Vec<String>,
    pub collections: Vec<TaxiiCollectionInfo>,
}

fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

pub fn has_high_priority_tag(tags: &[String]) -> bool {
    tags.iter().any(|t| {
        let low = t.trim().to_ascii_lowercase();
        HIGH_PRIORITY_TAGS
            .iter()
            .any(|p| low == *p || low.contains(p))
    })
}

/// Canonicalizes an IOC value and computes its dedup hash (`kind:normalized_value`).
pub fn normalize_ioc(kind_hint: Option<IocKind>, raw: &str) -> Result<(IocKind, String, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty IOC value".into());
    }

    let (kind, normalized) = match kind_hint {
        Some(IocKind::Ipv4) => {
            let ip: IpAddr = trimmed.parse().map_err(|_| format!("invalid IPv4: {trimmed}"))?;
            match ip {
                IpAddr::V4(v4) => (IocKind::Ipv4, v4.to_string()),
                IpAddr::V6(_) => return Err(format!("expected IPv4, got IPv6: {trimmed}")),
            }
        }
        Some(IocKind::Ipv6) => {
            let ip: IpAddr = trimmed.parse().map_err(|_| format!("invalid IPv6: {trimmed}"))?;
            match ip {
                IpAddr::V6(v6) => (IocKind::Ipv6, v6.to_string()),
                IpAddr::V4(_) => return Err(format!("expected IPv6, got IPv4: {trimmed}")),
            }
        }
        Some(IocKind::Sha256) => {
            let low = trimmed.to_ascii_lowercase();
            if !RE_HEX_64.is_match(&low) {
                return Err(format!("invalid SHA-256 hash: {trimmed}"));
            }
            (IocKind::Sha256, low)
        }
        Some(IocKind::Sha1) => {
            let low = trimmed.to_ascii_lowercase();
            if !RE_HEX_40.is_match(&low) {
                return Err(format!("invalid SHA-1 hash: {trimmed}"));
            }
            (IocKind::Sha1, low)
        }
        Some(IocKind::Md5) => {
            let low = trimmed.to_ascii_lowercase();
            if !RE_HEX_32.is_match(&low) {
                return Err(format!("invalid MD5 hash: {trimmed}"));
            }
            (IocKind::Md5, low)
        }
        Some(IocKind::Url) => {
            let mut u = Url::parse(trimmed).map_err(|e| format!("invalid URL: {e}"))?;
            if u.scheme() != "http" && u.scheme() != "https" {
                return Err(format!("unsupported URL scheme: {}", u.scheme()));
            }
            u.set_fragment(None);
            let s = u.to_string().trim_end_matches('/').to_string();
            (IocKind::Url, s)
        }
        Some(IocKind::Domain) => {
            let d = trimmed.trim_end_matches('.').to_ascii_lowercase();
            if d.is_empty() || d.contains(' ') || !d.contains('.') || d.contains("://") {
                return Err(format!("invalid domain: {trimmed}"));
            }
            (IocKind::Domain, d)
        }
        None => {
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => (IocKind::Ipv4, v4.to_string()),
                    IpAddr::V6(v6) => (IocKind::Ipv6, v6.to_string()),
                }
            } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                return normalize_ioc(Some(IocKind::Url), trimmed);
            } else {
                let low = trimmed.to_ascii_lowercase();
                if RE_HEX_64.is_match(&low) {
                    (IocKind::Sha256, low)
                } else if RE_HEX_40.is_match(&low) {
                    (IocKind::Sha1, low)
                } else if RE_HEX_32.is_match(&low) {
                    (IocKind::Md5, low)
                } else {
                    return normalize_ioc(Some(IocKind::Domain), trimmed);
                }
            }
        }
    };

    let dedup = sha256_hex(&format!("{}:{normalized}", kind.as_str()));
    Ok((kind, normalized, dedup))
}

fn preview(raw: &str) -> String {
    let s: String = raw.chars().take(240).collect();
    s
}

/// Parses a STIX 2.1 bundle object-by-object, isolating malformed objects in quarantine.
pub fn parse_stix_bundle(
    json_text: &str,
    source_id: &str,
    actor: &str,
) -> (Vec<NormalizedIoc>, Vec<QuarantineItem>, usize) {
    let mut iocs = Vec::new();
    let mut quarantine = Vec::new();
    let mut skipped = 0usize;

    let root: Value = match serde_json::from_str(json_text) {
        Ok(v) => v,
        Err(e) => {
            quarantine.push(QuarantineItem {
                id: Uuid::new_v4().to_string(),
                source_id: source_id.to_string(),
                item_kind: "stix_bundle".into(),
                reason: format!("invalid STIX JSON: {e}"),
                raw_preview: preview(json_text),
                created_at: Utc::now(),
            });
            return (iocs, quarantine, 0);
        }
    };

    let objects = match root.get("objects").and_then(|v| v.as_array()) {
        Some(arr) => arr,
        None => {
            quarantine.push(QuarantineItem {
                id: Uuid::new_v4().to_string(),
                source_id: source_id.to_string(),
                item_kind: "stix_bundle".into(),
                reason: "missing 'objects' array in STIX bundle".into(),
                raw_preview: preview(json_text),
                created_at: Utc::now(),
            });
            return (iocs, quarantine, 0);
        }
    };

    for obj in objects {
        let obj_type = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if obj_type != "indicator" {
            skipped += 1;
            continue;
        }
        let pattern = match obj.get("pattern").and_then(|v| v.as_str()) {
            Some(p) if !p.trim().is_empty() => p,
            _ => {
                quarantine.push(QuarantineItem {
                    id: Uuid::new_v4().to_string(),
                    source_id: source_id.to_string(),
                    item_kind: "stix_indicator".into(),
                    reason: "indicator missing non-empty pattern".into(),
                    raw_preview: preview(&obj.to_string()),
                    created_at: Utc::now(),
                });
                continue;
            }
        };

        let mut tags: Vec<String> = obj
            .get("labels")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if let Some(phases) = obj.get("kill_chain_phases").and_then(|v| v.as_array()) {
            for p in phases {
                if let Some(name) = p.get("phase_name").and_then(|v| v.as_str()) {
                    tags.push(name.trim().to_string());
                }
            }
        }

        let mut extracted_any = false;
        for caps in RE_STIX_TERM.captures_iter(pattern) {
            let lhs = caps[1].to_ascii_lowercase();
            let rhs = &caps[2];
            let hint = if lhs.starts_with("ipv4-addr") {
                Some(IocKind::Ipv4)
            } else if lhs.starts_with("ipv6-addr") {
                Some(IocKind::Ipv6)
            } else if lhs.starts_with("domain-name") {
                Some(IocKind::Domain)
            } else if lhs.starts_with("url") {
                Some(IocKind::Url)
            } else if lhs.contains("sha-256") {
                Some(IocKind::Sha256)
            } else if lhs.contains("sha-1") {
                Some(IocKind::Sha1)
            } else if lhs.contains("md5") {
                Some(IocKind::Md5)
            } else {
                None
            };
            extracted_any = true;
            match normalize_ioc(hint, rhs) {
                Ok((kind, normalized, dedup_hash)) => {
                    let priority_escalated = has_high_priority_tag(&tags);
                    iocs.push(NormalizedIoc {
                        id: Uuid::new_v4().to_string(),
                        dedup_hash,
                        kind,
                        normalized_value: normalized,
                        raw_value: rhs.to_string(),
                        source_id: source_id.to_string(),
                        tags: tags.clone(),
                        priority_escalated,
                        status: ApprovalStatus::PendingApproval,
                        created_by: actor.to_string(),
                        approved_by: None,
                        second_approver: None,
                        created_at: Utc::now(),
                    });
                }
                Err(reason) => {
                    quarantine.push(QuarantineItem {
                        id: Uuid::new_v4().to_string(),
                        source_id: source_id.to_string(),
                        item_kind: "stix_indicator".into(),
                        reason,
                        raw_preview: preview(pattern),
                        created_at: Utc::now(),
                    });
                }
            }
        }

        if !extracted_any {
            quarantine.push(QuarantineItem {
                id: Uuid::new_v4().to_string(),
                source_id: source_id.to_string(),
                item_kind: "stix_indicator".into(),
                reason: "unsupported or unparseable STIX indicator pattern".into(),
                raw_preview: preview(pattern),
                created_at: Utc::now(),
            });
        }
    }

    (iocs, quarantine, skipped)
}

/// Parses MISP `attributes/restSearch` JSON (`response.Attribute[]` or `Attribute[]`).
pub fn parse_misp_attributes(
    json_text: &str,
    source_id: &str,
    actor: &str,
) -> (Vec<NormalizedIoc>, Vec<QuarantineItem>, usize) {
    let mut iocs = Vec::new();
    let mut quarantine = Vec::new();
    let mut skipped = 0usize;

    let root: Value = match serde_json::from_str(json_text) {
        Ok(v) => v,
        Err(e) => {
            quarantine.push(QuarantineItem {
                id: Uuid::new_v4().to_string(),
                source_id: source_id.to_string(),
                item_kind: "misp_export".into(),
                reason: format!("invalid MISP JSON: {e}"),
                raw_preview: preview(json_text),
                created_at: Utc::now(),
            });
            return (iocs, quarantine, 0);
        }
    };

    let attrs = root
        .get("response")
        .and_then(|r| r.get("Attribute"))
        .and_then(|v| v.as_array())
        .or_else(|| root.get("Attribute").and_then(|v| v.as_array()));

    let Some(attrs) = attrs else {
        quarantine.push(QuarantineItem {
            id: Uuid::new_v4().to_string(),
            source_id: source_id.to_string(),
            item_kind: "misp_export".into(),
            reason: "missing Attribute array in MISP payload".into(),
            raw_preview: preview(json_text),
            created_at: Utc::now(),
        });
        return (iocs, quarantine, 0);
    };

    for attr in attrs {
        let attr_type = attr.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let value = attr.get("value").and_then(|v| v.as_str()).unwrap_or("");
        let hint = match attr_type {
            "ip-src" | "ip-dst" => Some(IocKind::Ipv4),
            "domain" | "hostname" => Some(IocKind::Domain),
            "url" => Some(IocKind::Url),
            "sha256" => Some(IocKind::Sha256),
            "sha1" => Some(IocKind::Sha1),
            "md5" => Some(IocKind::Md5),
            _ => {
                skipped += 1;
                continue;
            }
        };
        let tags: Vec<String> = attr
            .get("Tag")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|t| t.get("name").and_then(|n| n.as_str()).map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        // ip-src/ip-dst in MISP can also be IPv6
        let effective_hint = if (attr_type == "ip-src" || attr_type == "ip-dst") && value.contains(':') {
            Some(IocKind::Ipv6)
        } else {
            hint
        };

        match normalize_ioc(effective_hint, value) {
            Ok((kind, normalized, dedup_hash)) => {
                let priority_escalated = has_high_priority_tag(&tags);
                iocs.push(NormalizedIoc {
                    id: Uuid::new_v4().to_string(),
                    dedup_hash,
                    kind,
                    normalized_value: normalized,
                    raw_value: value.to_string(),
                    source_id: source_id.to_string(),
                    tags,
                    priority_escalated,
                    status: ApprovalStatus::PendingApproval,
                    created_by: actor.to_string(),
                    approved_by: None,
                    second_approver: None,
                    created_at: Utc::now(),
                });
            }
            Err(reason) => {
                quarantine.push(QuarantineItem {
                    id: Uuid::new_v4().to_string(),
                    source_id: source_id.to_string(),
                    item_kind: "misp_attribute".into(),
                    reason,
                    raw_preview: preview(&attr.to_string()),
                    created_at: Utc::now(),
                });
            }
        }
    }

    (iocs, quarantine, skipped)
}

/// Parses Sigma (YAML), YARA (`rule name { ... }`), or Suricata rules into
/// per-signature registry entries, quarantining malformed rules with reasons.
pub fn parse_detection_rules(
    format: RuleFormat,
    raw_text: &str,
    source_id: &str,
    actor: &str,
) -> (Vec<DetectionRuleEntry>, Vec<QuarantineItem>) {
    let mut rules = Vec::new();
    let mut quarantine = Vec::new();
    let trimmed = raw_text.trim();
    if trimmed.is_empty() {
        quarantine.push(QuarantineItem {
            id: Uuid::new_v4().to_string(),
            source_id: source_id.to_string(),
            item_kind: "detection_rule".into(),
            reason: "empty rule document".into(),
            raw_preview: String::new(),
            created_at: Utc::now(),
        });
        return (rules, quarantine);
    }

    match format {
        RuleFormat::Sigma => match serde_yaml::from_str::<serde_yaml::Value>(trimmed) {
            Ok(doc) => {
                let title = doc
                    .get("title")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let has_detection = doc.get("detection").is_some_and(|d| d.is_mapping());
                let severity = doc
                    .get("level")
                    .and_then(|v| v.as_str())
                    .unwrap_or("medium")
                    .to_string();
                match title {
                    Some(name) if has_detection => {
                        rules.push(DetectionRuleEntry {
                            id: Uuid::new_v4().to_string(),
                            name,
                            format,
                            version: 1,
                            body: trimmed.to_string(),
                            body_sha256: sha256_hex(trimmed),
                            severity,
                            status: ApprovalStatus::PendingApproval,
                            source_id: source_id.to_string(),
                            created_by: actor.to_string(),
                            approved_by: None,
                            second_approver: None,
                            created_at: Utc::now(),
                        });
                    }
                    _ => {
                        quarantine.push(QuarantineItem {
                            id: Uuid::new_v4().to_string(),
                            source_id: source_id.to_string(),
                            item_kind: "sigma_rule".into(),
                            reason: "Sigma rule requires non-empty 'title' and 'detection' mapping".into(),
                            raw_preview: preview(trimmed),
                            created_at: Utc::now(),
                        });
                    }
                }
            }
            Err(e) => {
                quarantine.push(QuarantineItem {
                    id: Uuid::new_v4().to_string(),
                    source_id: source_id.to_string(),
                    item_kind: "sigma_rule".into(),
                    reason: format!("invalid Sigma YAML: {e}"),
                    raw_preview: preview(trimmed),
                    created_at: Utc::now(),
                });
            }
        },
        RuleFormat::Yara => {
            let matches: Vec<_> = RE_YARA_HEADER.captures_iter(trimmed).collect();
            if matches.is_empty() {
                quarantine.push(QuarantineItem {
                    id: Uuid::new_v4().to_string(),
                    source_id: source_id.to_string(),
                    item_kind: "yara_rule".into(),
                    reason: "no valid 'rule <name> { ... }' block found".into(),
                    raw_preview: preview(trimmed),
                    created_at: Utc::now(),
                });
                return (rules, quarantine);
            }
            for (idx, cap) in matches.iter().enumerate() {
                let full_match = cap.get(0).unwrap();
                let start = full_match.start();
                let end = matches
                    .get(idx + 1)
                    .map(|next| next.get(0).unwrap().start())
                    .unwrap_or(trimmed.len());
                let chunk = trimmed[start..end].trim();
                let name = cap[1].to_string();
                let opens = chunk.matches('{').count();
                let closes = chunk.matches('}').count();
                if opens == 0 || opens != closes || !chunk.contains("condition:") {
                    quarantine.push(QuarantineItem {
                        id: Uuid::new_v4().to_string(),
                        source_id: source_id.to_string(),
                        item_kind: "yara_rule".into(),
                        reason: format!("YARA rule '{name}' has unbalanced braces or missing condition"),
                        raw_preview: preview(chunk),
                        created_at: Utc::now(),
                    });
                } else {
                    rules.push(DetectionRuleEntry {
                        id: Uuid::new_v4().to_string(),
                        name,
                        format,
                        version: 1,
                        body: chunk.to_string(),
                        body_sha256: sha256_hex(chunk),
                        severity: "high".into(),
                        status: ApprovalStatus::PendingApproval,
                        source_id: source_id.to_string(),
                        created_by: actor.to_string(),
                        approved_by: None,
                        second_approver: None,
                        created_at: Utc::now(),
                    });
                }
            }
        }
        RuleFormat::Suricata => {
            for (idx, line) in trimmed.lines().enumerate() {
                let l = line.trim();
                if l.is_empty() || l.starts_with('#') {
                    continue;
                }
                let action_ok = ["alert", "drop", "reject", "pass"]
                    .iter()
                    .any(|a| l.starts_with(a));
                let sid = RE_SURICATA_SID.captures(l).map(|c| c[1].to_string());
                if !action_ok || !l.contains('(') || !l.ends_with(')') || sid.is_none() {
                    quarantine.push(QuarantineItem {
                        id: Uuid::new_v4().to_string(),
                        source_id: source_id.to_string(),
                        item_kind: "suricata_rule".into(),
                        reason: format!("line {}: invalid Suricata rule syntax or missing sid", idx + 1),
                        raw_preview: preview(l),
                        created_at: Utc::now(),
                    });
                } else {
                    let sid_str = sid.unwrap();
                    rules.push(DetectionRuleEntry {
                        id: Uuid::new_v4().to_string(),
                        name: format!("suricata-sid-{sid_str}"),
                        format,
                        version: 1,
                        body: l.to_string(),
                        body_sha256: sha256_hex(l),
                        severity: if l.starts_with("drop") || l.starts_with("reject") {
                            "critical".into()
                        } else {
                            "medium".into()
                        },
                        status: ApprovalStatus::PendingApproval,
                        source_id: source_id.to_string(),
                        created_by: actor.to_string(),
                        approved_by: None,
                        second_approver: None,
                        created_at: Utc::now(),
                    });
                }
            }
        }
    }

    (rules, quarantine)
}

/// Discovers TAXII 2.1 API roots and readable collections over HTTP(S).
pub async fn discover_taxii_collections(
    discovery_url: &str,
    auth_token: Option<&str>,
) -> Result<TaxiiDiscoveryResult, String> {
    let parsed = Url::parse(discovery_url.trim()).map_err(|e| format!("invalid URL: {e}"))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("TAXII discovery requires http or https URL".into());
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let mut req = client
        .get(parsed.clone())
        .header("Accept", "application/taxii+json;version=2.1");
    if let Some(tok) = auth_token.filter(|t| !t.trim().is_empty()) {
        req = req.bearer_auth(tok.trim());
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("TAXII discovery request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("TAXII discovery returned HTTP {}", resp.status()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("failed reading TAXII discovery body: {e}"))?;
    if bytes.len() > MAX_FEED_BODY_BYTES {
        return Err("TAXII discovery response exceeds size limit".into());
    }
    let disc_json: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid TAXII discovery JSON: {e}"))?;

    let api_roots: Vec<String> = disc_json
        .get("api_roots")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim_end_matches('/').to_string()))
                .collect()
        })
        .unwrap_or_default();

    let mut collections = Vec::new();
    for root in &api_roots {
        let col_url = format!("{root}/collections/");
        let mut creq = client
            .get(&col_url)
            .header("Accept", "application/taxii+json;version=2.1");
        if let Some(tok) = auth_token.filter(|t| !t.trim().is_empty()) {
            creq = creq.bearer_auth(tok.trim());
        }
        if let Ok(cresp) = creq.send().await {
            if cresp.status().is_success() {
                if let Ok(cbytes) = cresp.bytes().await {
                    if cbytes.len() <= MAX_FEED_BODY_BYTES {
                        if let Ok(cjson) = serde_json::from_slice::<Value>(&cbytes) {
                            if let Some(arr) = cjson.get("collections").and_then(|v| v.as_array()) {
                                for c in arr {
                                    let id = c.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                    if id.is_empty() {
                                        continue;
                                    }
                                    let title = c
                                        .get("title")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or(&id)
                                        .to_string();
                                    let can_read = c.get("can_read").and_then(|v| v.as_bool()).unwrap_or(true);
                                    collections.push(TaxiiCollectionInfo {
                                        objects_url: format!("{root}/collections/{id}/objects/"),
                                        id,
                                        title,
                                        can_read,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(TaxiiDiscoveryResult {
        discovery_url: discovery_url.to_string(),
        api_roots,
        collections,
    })
}

#[derive(Default)]
struct HubState {
    feeds: HashMap<String, ThreatFeed>,
    iocs: Vec<NormalizedIoc>,
    ioc_dedup: HashSet<String>,
    rules: Vec<DetectionRuleEntry>,
    quarantine: Vec<QuarantineItem>,
}

/// Thread-safe in-memory Threat-Intelligence Hub with quarantine, approval, and
/// runtime IOC verdict escalation.
pub struct ThreatIntelHub {
    state: RwLock<HubState>,
}

impl Default for ThreatIntelHub {
    fn default() -> Self {
        Self::new()
    }
}

impl ThreatIntelHub {
    pub fn new() -> Self {
        Self {
            state: RwLock::new(HubState::default()),
        }
    }

    pub fn register_feed(&self, mut feed: ThreatFeed) -> ThreatFeed {
        if feed.id.trim().is_empty() {
            feed.id = Uuid::new_v4().to_string();
        }
        feed.auth_token_set = !feed.auth_token.trim().is_empty();
        if feed.last_status.trim().is_empty() {
            feed.last_status = "registered".into();
        }
        let out = feed.clone();
        self.state.write().unwrap().feeds.insert(feed.id.clone(), feed);
        out
    }

    pub fn list_feeds(&self) -> Vec<ThreatFeed> {
        let mut list: Vec<_> = self.state.read().unwrap().feeds.values().cloned().collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        list
    }

    pub fn ingest_stix(&self, json_text: &str, source_id: &str, actor: &str) -> IntakeSummary {
        let (iocs, q, skipped) = parse_stix_bundle(json_text, source_id, actor);
        self.store_intake(iocs, Vec::new(), q, skipped)
    }

    pub fn ingest_misp(&self, json_text: &str, source_id: &str, actor: &str) -> IntakeSummary {
        let (iocs, q, skipped) = parse_misp_attributes(json_text, source_id, actor);
        self.store_intake(iocs, Vec::new(), q, skipped)
    }

    pub fn ingest_rules(
        &self,
        format: RuleFormat,
        raw_text: &str,
        source_id: &str,
        actor: &str,
    ) -> IntakeSummary {
        let (rules, q) = parse_detection_rules(format, raw_text, source_id, actor);
        self.store_intake(Vec::new(), rules, q, 0)
    }

    fn store_intake(
        &self,
        iocs: Vec<NormalizedIoc>,
        rules: Vec<DetectionRuleEntry>,
        quarantine: Vec<QuarantineItem>,
        skipped: usize,
    ) -> IntakeSummary {
        let mut g = self.state.write().unwrap();
        let mut imported_iocs = 0usize;
        let mut deduplicated_iocs = 0usize;
        for ioc in iocs {
            if g.ioc_dedup.insert(ioc.dedup_hash.clone()) {
                imported_iocs += 1;
                g.iocs.push(ioc);
            } else {
                deduplicated_iocs += 1;
            }
        }
        let imported_rules = rules.len();
        g.rules.extend(rules);
        let quarantined = quarantine.len();
        g.quarantine.extend(quarantine);

        IntakeSummary {
            imported_iocs,
            deduplicated_iocs,
            imported_rules,
            quarantined,
            skipped,
            errors: Vec::new(),
        }
    }

    pub fn approve_ioc(
        &self,
        ioc_id: &str,
        approver: &str,
        require_two_person: bool,
    ) -> Result<NormalizedIoc, String> {
        let mut g = self.state.write().unwrap();
        let ioc = g
            .iocs
            .iter_mut()
            .find(|i| i.id == ioc_id)
            .ok_or_else(|| "IOC not found".to_string())?;
        if ioc.created_by.eq_ignore_ascii_case(approver) && require_two_person {
            return Err("author cannot approve their own IOC when two-person approval is active".into());
        }
        if !require_two_person {
            ioc.approved_by = Some(approver.to_string());
            ioc.status = ApprovalStatus::Active;
            return Ok(ioc.clone());
        }
        match &ioc.approved_by {
            None => {
                ioc.approved_by = Some(approver.to_string());
            }
            Some(first) if first.eq_ignore_ascii_case(approver) => {
                return Err("second approver must be a different account".into());
            }
            Some(_) => {
                ioc.second_approver = Some(approver.to_string());
                ioc.status = ApprovalStatus::Active;
            }
        }
        Ok(ioc.clone())
    }

    pub fn approve_rule(
        &self,
        rule_id: &str,
        approver: &str,
        require_two_person: bool,
    ) -> Result<DetectionRuleEntry, String> {
        let mut g = self.state.write().unwrap();
        let rule = g
            .rules
            .iter_mut()
            .find(|r| r.id == rule_id)
            .ok_or_else(|| "detection rule not found".to_string())?;
        if rule.created_by.eq_ignore_ascii_case(approver) && require_two_person {
            return Err("author cannot approve their own rule when two-person approval is active".into());
        }
        if !require_two_person {
            rule.approved_by = Some(approver.to_string());
            rule.status = ApprovalStatus::Active;
            return Ok(rule.clone());
        }
        match &rule.approved_by {
            None => {
                rule.approved_by = Some(approver.to_string());
            }
            Some(first) if first.eq_ignore_ascii_case(approver) => {
                return Err("second approver must be a different account".into());
            }
            Some(_) => {
                rule.second_approver = Some(approver.to_string());
                rule.status = ApprovalStatus::Active;
            }
        }
        Ok(rule.clone())
    }

    pub fn list_iocs(&self) -> Vec<NormalizedIoc> {
        self.state.read().unwrap().iocs.clone()
    }

    pub fn list_rules(&self) -> Vec<DetectionRuleEntry> {
        self.state.read().unwrap().rules.clone()
    }

    pub fn active_rules(&self) -> Vec<DetectionRuleEntry> {
        self.state
            .read()
            .unwrap()
            .rules
            .iter()
            .filter(|r| r.status == ApprovalStatus::Active)
            .cloned()
            .collect()
    }

    pub fn list_quarantine(&self) -> Vec<QuarantineItem> {
        self.state.read().unwrap().quarantine.clone()
    }

    /// Checks a tool input / target string against all active IOCs and returns
    /// the highest-priority match for verdict escalation.
    pub fn match_target(&self, input: &str) -> Option<IocMatch> {
        let low = input.to_ascii_lowercase();
        let g = self.state.read().unwrap();
        let mut best: Option<IocMatch> = None;
        for ioc in &g.iocs {
            if ioc.status != ApprovalStatus::Active {
                continue;
            }
            if low.contains(&ioc.normalized_value) {
                let tier = if ioc.priority_escalated {
                    RiskTier::Critical
                } else {
                    RiskTier::High
                };
                let candidate = IocMatch {
                    ioc_id: ioc.id.clone(),
                    kind: ioc.kind,
                    normalized_value: ioc.normalized_value.clone(),
                    tags: ioc.tags.clone(),
                    escalated_risk: tier,
                    reason: format!(
                        "matched active {} IOC '{}' (tags: {})",
                        ioc.kind.as_str(),
                        ioc.normalized_value,
                        if ioc.tags.is_empty() {
                            "none".to_string()
                        } else {
                            ioc.tags.join(", ")
                        }
                    ),
                };
                if best
                    .as_ref()
                    .is_none_or(|b| candidate.escalated_risk > b.escalated_risk)
                {
                    best = Some(candidate);
                }
            }
        }
        best
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stix_intake_isolates_bad_objects_and_escalates_priority_ioc() {
        let hub = ThreatIntelHub::new();
        let bundle = r#"{
          "type": "bundle",
          "objects": [
            {
              "type": "indicator",
              "pattern": "[domain-name:value = 'Evil-C2.EXAMPLE.com.']",
              "labels": ["c2", "tlp:red"]
            },
            {
              "type": "indicator",
              "pattern": "[ipv4-addr:value = 'not-an-ip']"
            },
            {
              "type": "malware",
              "name": "IgnoredNonIndicator"
            }
          ]
        }"#;

        let summary = hub.ingest_stix(bundle, "feed-1", "alice");
        assert_eq!(summary.imported_iocs, 1);
        assert_eq!(summary.quarantined, 1);
        assert_eq!(summary.skipped, 1);

        let iocs = hub.list_iocs();
        assert_eq!(iocs[0].normalized_value, "evil-c2.example.com");
        assert!(iocs[0].priority_escalated);
        // Before approval, IOC does not fire at runtime.
        assert!(hub.match_target("curl https://evil-c2.example.com/beacon").is_none());

        hub.approve_ioc(&iocs[0].id, "bob", true).unwrap();
        // Still needs second approver in two-person mode.
        assert!(hub.match_target("curl https://evil-c2.example.com/beacon").is_none());
        hub.approve_ioc(&iocs[0].id, "carol", true).unwrap();

        let matched = hub
            .match_target("curl https://evil-c2.example.com/beacon")
            .expect("active IOC should escalate");
        assert_eq!(matched.escalated_risk, RiskTier::Critical);
        assert!(matched.reason.contains("evil-c2.example.com"));
    }

    #[test]
    fn misp_and_rule_parsers_split_and_quarantine() {
        let hub = ThreatIntelHub::new();
        let misp = r#"{
          "response": {
            "Attribute": [
              {"type": "ip-src", "value": "198.51.100.42", "Tag": [{"name": "ransomware"}]},
              {"type": "comment", "value": "just a note"},
              {"type": "sha256", "value": "bad-hash"}
            ]
          }
        }"#;
        let msum = hub.ingest_misp(misp, "misp-1", "alice");
        assert_eq!(msum.imported_iocs, 1);
        assert_eq!(msum.skipped, 1);
        assert_eq!(msum.quarantined, 1);

        let yara = r#"
rule DetectWebShell {
  strings:
    $a = "eval($_POST"
  condition:
    $a
}
rule BrokenRule {
  strings:
    $b = "x"
}
"#;
        let ysum = hub.ingest_rules(RuleFormat::Yara, yara, "local", "alice");
        assert_eq!(ysum.imported_rules, 1);
        assert_eq!(ysum.quarantined, 1);

        let suricata = "alert tcp any any -> any any (msg:\"Test\"; sid:1000001; rev:1;)\ninvalid rule line";
        let ssum = hub.ingest_rules(RuleFormat::Suricata, suricata, "local", "alice");
        assert_eq!(ssum.imported_rules, 1);
        assert_eq!(ssum.quarantined, 1);

        let sigma = "title: Suspicious Curl\nlevel: high\ndetection:\n  selection:\n    CommandLine|contains: curl\n  condition: selection\n";
        let sig_sum = hub.ingest_rules(RuleFormat::Sigma, sigma, "local", "alice");
        assert_eq!(sig_sum.imported_rules, 1);
    }
}

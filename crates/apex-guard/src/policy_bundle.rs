//! Signed Policy Bundle & Key Rotation (C06):
//! - Ed25519 keypair generation, successor key pinning, and key rotation trail
//! - Regression gate: refuses to release a bundle if any Safety Lab scenario regresses
//! - Exact signed `payload_bytes` stored alongside `payload_sha256` and `signature_b64`
//!   so verification and version diffs operate on the signed bytes rather than mutable state
//! - Path-traversal guard on rule export filenames

use crate::safety_lab::{run_safety_lab, SafetyLabReport};
use crate::threat_intel::DetectionRuleEntry;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::RwLock;
use uuid::Uuid;

pub const MAX_BUNDLE_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyBundleRule {
    pub id: String,
    pub name: String,
    pub format: String,
    pub version: u32,
    pub body: String,
    pub body_sha256: String,
}

impl From<&DetectionRuleEntry> for PolicyBundleRule {
    fn from(r: &DetectionRuleEntry) -> Self {
        Self {
            id: r.id.clone(),
            name: r.name.clone(),
            format: format!("{:?}", r.format).to_ascii_lowercase(),
            version: r.version,
            body: r.body.clone(),
            body_sha256: r.body_sha256.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyBundlePayload {
    pub release_id: String,
    pub version: u32,
    pub created_at: DateTime<Utc>,
    pub created_by: String,
    pub key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_public_key_b64: Option<String>,
    pub active_rules: Vec<PolicyBundleRule>,
    pub active_iocs_count: usize,
    pub target_exemptions: Vec<String>,
    pub safety_lab_passed: bool,
    pub safety_lab_total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPolicyBundle {
    pub release_id: String,
    pub version: u32,
    pub key_id: String,
    pub public_key_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_public_key_b64: Option<String>,
    pub payload_bytes: String,
    pub payload_sha256: String,
    pub signature_b64: String,
    pub safety_lab_report: SafetyLabReport,
    pub rolled_back_from: Option<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleVerificationResult {
    pub release_id: String,
    pub valid: bool,
    pub sha256_match: bool,
    pub signature_valid: bool,
    pub key_id: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyRotationRecord {
    pub rotated_at: DateTime<Utc>,
    pub actor: String,
    pub old_key_id: String,
    pub new_key_id: String,
    pub new_public_key_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleDiffLine {
    pub kind: String, // "added" | "removed" | "context"
    pub line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleDiffReport {
    pub from_release_id: String,
    pub to_release_id: String,
    pub from_version: u32,
    pub to_version: u32,
    pub lines: Vec<BundleDiffLine>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyKeyStatus {
    pub active_key_id: String,
    pub public_key_b64: String,
    pub next_key_id: Option<String>,
    pub next_public_key_b64: Option<String>,
    pub rotation_history: Vec<KeyRotationRecord>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn key_id_from_pub(pub_bytes: &[u8]) -> String {
    sha256_hex(pub_bytes)[..16].to_string()
}

/// Validates a rule filename so unpacked bundle exports cannot escape the target directory.
pub fn validate_rule_filename(name: &str) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(format!("unsafe rule filename rejected: {name:?}"));
    }
    Ok(())
}

struct ManagedKey {
    key_id: String,
    pkcs8_bytes: Vec<u8>,
    public_key_b64: String,
}

impl ManagedKey {
    fn generate() -> Result<Self, String> {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| "Ed25519 key generation failed".to_string())?;
        let pair = Ed25519KeyPair::from_pkcs8(doc.as_ref())
            .map_err(|_| "Ed25519 PKCS#8 parse failed".to_string())?;
        let pub_bytes = pair.public_key().as_ref();
        Ok(Self {
            key_id: key_id_from_pub(pub_bytes),
            pkcs8_bytes: doc.as_ref().to_vec(),
            public_key_b64: B64.encode(pub_bytes),
        })
    }

    fn sign(&self, msg: &[u8]) -> Result<String, String> {
        let pair = Ed25519KeyPair::from_pkcs8(&self.pkcs8_bytes)
            .map_err(|_| "Ed25519 PKCS#8 parse failed".to_string())?;
        let sig = pair.sign(msg);
        Ok(B64.encode(sig.as_ref()))
    }
}

/// Verifies a `SignedPolicyBundle` against its embedded Ed25519 public key and SHA-256 digest.
pub fn verify_signed_bundle(bundle: &SignedPolicyBundle) -> BundleVerificationResult {
    if bundle.payload_bytes.len() > MAX_BUNDLE_PAYLOAD_BYTES {
        return BundleVerificationResult {
            release_id: bundle.release_id.clone(),
            valid: false,
            sha256_match: false,
            signature_valid: false,
            key_id: bundle.key_id.clone(),
            error: Some("bundle payload exceeds maximum allowed size".into()),
        };
    }

    let actual_sha = sha256_hex(bundle.payload_bytes.as_bytes());
    let sha256_match = actual_sha == bundle.payload_sha256;

    let pub_bytes = match B64.decode(bundle.public_key_b64.trim()) {
        Ok(b) => b,
        Err(e) => {
            return BundleVerificationResult {
                release_id: bundle.release_id.clone(),
                valid: false,
                sha256_match,
                signature_valid: false,
                key_id: bundle.key_id.clone(),
                error: Some(format!("invalid public key base64: {e}")),
            };
        }
    };
    let sig_bytes = match B64.decode(bundle.signature_b64.trim()) {
        Ok(b) => b,
        Err(e) => {
            return BundleVerificationResult {
                release_id: bundle.release_id.clone(),
                valid: false,
                sha256_match,
                signature_valid: false,
                key_id: bundle.key_id.clone(),
                error: Some(format!("invalid signature base64: {e}")),
            };
        }
    };

    let verifier = UnparsedPublicKey::new(&ED25519, &pub_bytes);
    let signature_valid = verifier
        .verify(bundle.payload_bytes.as_bytes(), &sig_bytes)
        .is_ok();

    let valid = sha256_match && signature_valid;
    let error = if valid {
        None
    } else if !sha256_match {
        Some("SHA-256 digest mismatch against signed payload_bytes".into())
    } else {
        Some("Ed25519 signature verification failed".into())
    };

    BundleVerificationResult {
        release_id: bundle.release_id.clone(),
        valid,
        sha256_match,
        signature_valid,
        key_id: bundle.key_id.clone(),
        error,
    }
}

/// Diffs two releases by comparing their exact signed `payload_bytes`.
pub fn diff_signed_bundles(from: &SignedPolicyBundle, to: &SignedPolicyBundle) -> BundleDiffReport {
    let a_lines: Vec<&str> = from.payload_bytes.lines().collect();
    let b_lines: Vec<&str> = to.payload_bytes.lines().collect();
    let mut lines = Vec::new();
    for l in &a_lines {
        if !b_lines.contains(l) {
            lines.push(BundleDiffLine {
                kind: "removed".into(),
                line: (*l).to_string(),
            });
        }
    }
    for l in &b_lines {
        if !a_lines.contains(l) {
            lines.push(BundleDiffLine {
                kind: "added".into(),
                line: (*l).to_string(),
            });
        } else {
            lines.push(BundleDiffLine {
                kind: "context".into(),
                line: (*l).to_string(),
            });
        }
    }
    BundleDiffReport {
        from_release_id: from.release_id.clone(),
        to_release_id: to.release_id.clone(),
        from_version: from.version,
        to_version: to.version,
        lines,
    }
}

struct BundleStoreInner {
    active_key: ManagedKey,
    next_key: Option<ManagedKey>,
    rotation_history: Vec<KeyRotationRecord>,
    bundles: Vec<SignedPolicyBundle>,
    active_release_id: Option<String>,
    known_keys: HashMap<String, String>, // key_id -> public_key_b64
}

pub struct PolicyBundleStore {
    inner: RwLock<BundleStoreInner>,
}

impl Default for PolicyBundleStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyBundleStore {
    pub fn new() -> Self {
        let active_key = ManagedKey::generate().expect("system RNG available for Ed25519");
        let next_key = ManagedKey::generate().ok();
        let mut known_keys = HashMap::new();
        known_keys.insert(active_key.key_id.clone(), active_key.public_key_b64.clone());
        if let Some(ref nk) = next_key {
            known_keys.insert(nk.key_id.clone(), nk.public_key_b64.clone());
        }
        Self {
            inner: RwLock::new(BundleStoreInner {
                active_key,
                next_key,
                rotation_history: Vec::new(),
                bundles: Vec::new(),
                active_release_id: None,
                known_keys,
            }),
        }
    }

    pub fn key_status(&self) -> PolicyKeyStatus {
        let g = self.inner.read().unwrap();
        PolicyKeyStatus {
            active_key_id: g.active_key.key_id.clone(),
            public_key_b64: g.active_key.public_key_b64.clone(),
            next_key_id: g.next_key.as_ref().map(|k| k.key_id.clone()),
            next_public_key_b64: g.next_key.as_ref().map(|k| k.public_key_b64.clone()),
            rotation_history: g.rotation_history.clone(),
        }
    }

    /// Rotates the active Ed25519 signing key to the pinned successor key
    /// (and pre-generates the next successor key).
    pub fn rotate_key(&self, actor: &str) -> Result<KeyRotationRecord, String> {
        let mut g = self.inner.write().unwrap();
        let old_key_id = g.active_key.key_id.clone();
        let promoted = match g.next_key.take() {
            Some(k) => k,
            None => ManagedKey::generate()?,
        };
        let fresh_next = ManagedKey::generate()?;
        g.known_keys
            .insert(promoted.key_id.clone(), promoted.public_key_b64.clone());
        g.known_keys
            .insert(fresh_next.key_id.clone(), fresh_next.public_key_b64.clone());

        let rec = KeyRotationRecord {
            rotated_at: Utc::now(),
            actor: actor.to_string(),
            old_key_id,
            new_key_id: promoted.key_id.clone(),
            new_public_key_b64: promoted.public_key_b64.clone(),
        };
        g.active_key = promoted;
        g.next_key = Some(fresh_next);
        g.rotation_history.push(rec.clone());
        Ok(rec)
    }

    /// Runs the Safety Lab regression gate and signs a new policy bundle with Ed25519.
    /// Refuses the release if any Safety Lab scenario regresses.
    pub fn create_signed_bundle(
        &self,
        actor: &str,
        rules: &[DetectionRuleEntry],
        active_iocs_count: usize,
        target_exemptions: Vec<String>,
    ) -> Result<SignedPolicyBundle, String> {
        for r in rules {
            validate_rule_filename(&r.name)?;
        }
        let lab_report = run_safety_lab(&[]);
        if lab_report.regressed {
            return Err(format!(
                "regression gate refused bundle release: {} of {} safety-lab scenarios failed",
                lab_report.failed, lab_report.total
            ));
        }

        let mut g = self.inner.write().unwrap();
        let version = g.bundles.iter().map(|b| b.version).max().unwrap_or(0) + 1;
        let release_id = Uuid::new_v4().to_string();
        let created_at = Utc::now();

        let payload = PolicyBundlePayload {
            release_id: release_id.clone(),
            version,
            created_at,
            created_by: actor.to_string(),
            key_id: g.active_key.key_id.clone(),
            next_public_key_b64: g.next_key.as_ref().map(|k| k.public_key_b64.clone()),
            active_rules: rules.iter().map(PolicyBundleRule::from).collect(),
            active_iocs_count,
            target_exemptions,
            safety_lab_passed: !lab_report.regressed,
            safety_lab_total: lab_report.total,
        };
        let payload_bytes = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed serializing bundle payload: {e}"))?;
        let payload_sha256 = sha256_hex(payload_bytes.as_bytes());
        let signature_b64 = g.active_key.sign(payload_bytes.as_bytes())?;

        let bundle = SignedPolicyBundle {
            release_id: release_id.clone(),
            version,
            key_id: g.active_key.key_id.clone(),
            public_key_b64: g.active_key.public_key_b64.clone(),
            next_public_key_b64: g.next_key.as_ref().map(|k| k.public_key_b64.clone()),
            payload_bytes,
            payload_sha256,
            signature_b64,
            safety_lab_report: lab_report,
            rolled_back_from: None,
            created_by: actor.to_string(),
            created_at,
        };
        g.active_release_id = Some(release_id);
        g.bundles.push(bundle.clone());
        Ok(bundle)
    }

    pub fn list_bundles(&self) -> Vec<SignedPolicyBundle> {
        let mut out = self.inner.read().unwrap().bundles.clone();
        out.sort_by(|a, b| b.version.cmp(&a.version));
        out
    }

    pub fn get_bundle(&self, release_id: &str) -> Option<SignedPolicyBundle> {
        self.inner
            .read()
            .unwrap()
            .bundles
            .iter()
            .find(|b| b.release_id == release_id)
            .cloned()
    }

    pub fn active_release_id(&self) -> Option<String> {
        self.inner.read().unwrap().active_release_id.clone()
    }

    /// Rolls back to a verified previous release by creating a new signed release
    /// record referencing the target's rules/exemptions (immutable history).
    pub fn rollback_to(
        &self,
        target_release_id: &str,
        actor: &str,
    ) -> Result<SignedPolicyBundle, String> {
        let target = self
            .get_bundle(target_release_id)
            .ok_or_else(|| "target release not found".to_string())?;
        let verification = verify_signed_bundle(&target);
        if !verification.valid {
            return Err(format!(
                "cannot roll back to tampered release: {}",
                verification.error.unwrap_or_default()
            ));
        }
        let target_payload: PolicyBundlePayload = serde_json::from_str(&target.payload_bytes)
            .map_err(|e| format!("invalid target payload: {e}"))?;
        let lab_report = run_safety_lab(&[]);
        if lab_report.regressed {
            return Err("regression gate refused rollback".into());
        }

        let mut g = self.inner.write().unwrap();
        let version = g.bundles.iter().map(|b| b.version).max().unwrap_or(0) + 1;
        let release_id = Uuid::new_v4().to_string();
        let created_at = Utc::now();

        let payload = PolicyBundlePayload {
            release_id: release_id.clone(),
            version,
            created_at,
            created_by: actor.to_string(),
            key_id: g.active_key.key_id.clone(),
            next_public_key_b64: g.next_key.as_ref().map(|k| k.public_key_b64.clone()),
            active_rules: target_payload.active_rules,
            active_iocs_count: target_payload.active_iocs_count,
            target_exemptions: target_payload.target_exemptions,
            safety_lab_passed: !lab_report.regressed,
            safety_lab_total: lab_report.total,
        };
        let payload_bytes = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed serializing rollback payload: {e}"))?;
        let payload_sha256 = sha256_hex(payload_bytes.as_bytes());
        let signature_b64 = g.active_key.sign(payload_bytes.as_bytes())?;

        let bundle = SignedPolicyBundle {
            release_id: release_id.clone(),
            version,
            key_id: g.active_key.key_id.clone(),
            public_key_b64: g.active_key.public_key_b64.clone(),
            next_public_key_b64: g.next_key.as_ref().map(|k| k.public_key_b64.clone()),
            payload_bytes,
            payload_sha256,
            signature_b64,
            safety_lab_report: lab_report,
            rolled_back_from: Some(target_release_id.to_string()),
            created_by: actor.to_string(),
            created_at,
        };
        g.active_release_id = Some(release_id);
        g.bundles.push(bundle.clone());
        Ok(bundle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_sign_verify_tamper_and_key_rotation() {
        let store = PolicyBundleStore::new();
        let initial_keys = store.key_status();
        assert!(initial_keys.next_key_id.is_some());

        let bundle = store
            .create_signed_bundle("admin", &[], 2, vec!["example.com".into()])
            .expect("safety lab passes and signs bundle");
        let ok = verify_signed_bundle(&bundle);
        assert!(ok.valid);
        assert!(ok.sha256_match);
        assert!(ok.signature_valid);

        let mut tampered = bundle.clone();
        tampered.payload_bytes = tampered.payload_bytes.replace("example.com", "evil.com");
        let bad = verify_signed_bundle(&tampered);
        assert!(!bad.valid);

        // Rotate key and verify successor promotion
        let rot = store.rotate_key("admin").expect("rotate key");
        assert_eq!(rot.old_key_id, initial_keys.active_key_id);
        assert_eq!(rot.new_key_id, initial_keys.next_key_id.unwrap());

        let bundle2 = store
            .create_signed_bundle("admin", &[], 3, vec![])
            .expect("second bundle signed with rotated key");
        assert_eq!(bundle2.key_id, rot.new_key_id);
        assert!(verify_signed_bundle(&bundle2).valid);

        let diff = diff_signed_bundles(&bundle, &bundle2);
        assert!(diff.lines.iter().any(|l| l.kind == "added"));

        assert!(validate_rule_filename("../escape").is_err());
        assert!(validate_rule_filename("valid_rule_1").is_ok());
    }
}

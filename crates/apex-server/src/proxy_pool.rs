use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;

use apex_db::proxy_pool::{
    normalize_proxy_address, ProxyPoolEdit, ProxyPoolEntry, GLOBAL_PROXY_SETTING,
};
use apex_db::DbError;
use apex_sandbox::never::{nat64_embedded_v4, unmap_ip};
use apex_sandbox::policy::is_default_denied_addr;

use crate::error::{ok_json, ApiError, ApiResult};
use crate::Server;

pub const MASKED_SECRET_PREFIX: &str = "__masked__";
pub const APPLY_OK: &str = "ok";
pub const APPLY_FAILED: &str = "failed";
pub const APPLY_SKIPPED: &str = "skipped";

/// Operator allowlist environment variable shared with LLM/embedding endpoint
/// guards (`crates/apex-server/src/handlers/llm.rs`). Comma-separated `host`
/// or `host:port` entries permit private/RFC1918 proxy checks.
pub const PROXY_PRIVATE_ENDPOINTS_ENV: &str = "APEX_LLM_PRIVATE_ENDPOINTS";

const PROXY_CHECK_TIMEOUT: Duration = Duration::from_secs(5);
const PROXY_ERR_NOT_ALLOWED: &str = "proxy address is not allowed";
const PROXY_ERR_UNREACHABLE: &str = "proxy unreachable";
const PROXY_ERR_TIMED_OUT: &str = "proxy check timed out";

/// Reports how a global proxy change was propagated across runtime subsystems.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalProxyApply {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub recorder: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub browser_mcp: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub agents: String,
}

/// Public DTO for a proxy pool entry. Raw proxy addresses are never returned;
/// `address` is always masked and `address_set` indicates whether one is stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyPoolDto {
    pub id: i64,
    pub label: String,
    pub address: String,
    pub address_set: bool,
    pub enabled: bool,
    pub active: bool,
    pub egress_ip: Option<String>,
    pub last_check_at: Option<DateTime<Utc>>,
    pub last_check_ok: Option<bool>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<GlobalProxyApply>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProxyPoolCreateReq {
    pub label: String,
    pub address: String,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProxyPoolPatchReq {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalProxyEntryRef {
    pub id: i64,
    pub label: String,
}

/// Masks a secret string so only a short trailing hint is visible.
pub fn masked_secret(secret: &str) -> String {
    if secret.is_empty() {
        return String::new();
    }
    let char_count = secret.chars().count();
    if char_count <= 6 {
        return MASKED_SECRET_PREFIX.to_string();
    }
    let tail: String = secret.chars().skip(char_count - 6).collect();
    format!("{MASKED_SECRET_PREFIX}:…{tail}")
}

/// Reports whether `v` is a masked secret placeholder rather than a new secret.
pub fn is_masked_secret(v: &str) -> bool {
    let t = v.trim();
    t.starts_with(MASKED_SECRET_PREFIX)
        || (!t.is_empty() && t.chars().all(|c| c == '•' || c == '*'))
}

/// Returns `None` when the incoming optional field is absent or still masked,
/// preserving the stored secret on PATCH updates.
pub fn keep_if_masked(v: Option<String>) -> Option<String> {
    match v {
        Some(s) if !is_masked_secret(&s) => Some(s),
        _ => None,
    }
}

/// Validates and normalizes a proxy URL (`http://`, `https://`, `socks5://`).
pub fn validate_proxy_url(raw: &str) -> Result<String, ApiError> {
    normalize_proxy_address(raw).map_err(|e| ApiError::bad_request(e.to_string()))
}

/// Selects the effective proxy pool entry: prefers `preferred_id` if present and
/// enabled, otherwise the currently active enabled entry, otherwise the first
/// enabled entry.
pub fn select_proxy_entry<'a>(
    entries: &'a [ProxyPoolEntry],
    preferred_id: Option<i64>,
) -> Option<&'a ProxyPoolEntry> {
    if let Some(pid) = preferred_id {
        if let Some(found) = entries.iter().find(|e| e.id == pid && e.enabled) {
            return Some(found);
        }
    }
    entries
        .iter()
        .find(|e| e.active && e.enabled)
        .or_else(|| entries.iter().find(|e| e.enabled))
}

pub fn proxy_pool_entry_dto(e: &ProxyPoolEntry) -> ProxyPoolDto {
    ProxyPoolDto {
        id: e.id,
        label: e.label.clone(),
        address: masked_secret(&e.address),
        address_set: !e.address.is_empty(),
        enabled: e.enabled,
        active: e.active,
        egress_ip: e.egress_ip.clone(),
        last_check_at: e.last_check_at,
        last_check_ok: e.last_check_ok,
        created_at: e.created_at,
        updated_at: e.updated_at,
        applied: None,
    }
}

/// Maps database errors from proxy pool mutations to HTTP status codes without
/// leaking sealed credential or store internals.
pub fn map_proxy_pool_err(err: DbError) -> ApiError {
    match err {
        DbError::NotFound(_) | DbError::Sqlx(sqlx::Error::RowNotFound) => {
            ApiError::not_found("proxy pool entry not found")
        }
        DbError::InvalidArgument(msg) => ApiError::bad_request(msg),
        DbError::Conflict(msg) => ApiError::conflict(msg),
        other => {
            warn!(err = %other, "[proxy-pool] store error");
            ApiError::internal("proxy pool store error")
        }
    }
}

pub fn rebuild_agents_for_proxy(srv: &Server) -> String {
    if !srv.engine.ready() {
        return APPLY_SKIPPED.to_string();
    }
    APPLY_OK.to_string()
}

pub async fn proxy_pool_list(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let entries = srv
        .db()
        .list_proxy_pool()
        .await
        .map_err(map_proxy_pool_err)?;
    let out: Vec<ProxyPoolDto> = entries.iter().map(proxy_pool_entry_dto).collect();
    ok_json(json!({ "entries": out }))
}

pub async fn proxy_pool_create(
    State(srv): State<Arc<Server>>,
    Json(req): Json<ProxyPoolCreateReq>,
) -> ApiResult<Json<Value>> {
    if is_masked_secret(&req.address) {
        return Err(ApiError::bad_request(
            "send the proxy address: nothing is stored for a new entry",
        ));
    }
    let enabled = req.enabled.unwrap_or(true);
    let entry = srv
        .db()
        .create_proxy_pool_entry(&req.label, &req.address, enabled)
        .await
        .map_err(map_proxy_pool_err)?;
    ok_json(proxy_pool_entry_dto(&entry))
}

pub async fn proxy_pool_update(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(req): Json<ProxyPoolPatchReq>,
) -> ApiResult<Json<Value>> {
    if id <= 0 {
        return Err(ApiError::bad_request("bad proxy pool entry id"));
    }
    let addr_changed_candidate = keep_if_masked(req.address);
    let had_new_addr = addr_changed_candidate.is_some();
    let edit = ProxyPoolEdit {
        label: req.label,
        address: addr_changed_candidate,
        enabled: req.enabled,
    };
    let entry = srv
        .db()
        .update_proxy_pool_entry(id, edit)
        .await
        .map_err(map_proxy_pool_err)?;
    let mut dto = proxy_pool_entry_dto(&entry);
    if entry.active && had_new_addr {
        dto.applied = Some(GlobalProxyApply {
            agents: rebuild_agents_for_proxy(&srv),
            ..Default::default()
        });
    }
    ok_json(dto)
}

pub async fn proxy_pool_activate(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if id <= 0 {
        return Err(ApiError::bad_request("bad proxy pool entry id"));
    }
    let entry = srv
        .db()
        .activate_proxy_pool_entry(id, |addr| normalize_proxy_address(addr).map(|_| ()))
        .await
        .map_err(map_proxy_pool_err)?;
    let mut dto = proxy_pool_entry_dto(&entry);
    dto.applied = Some(GlobalProxyApply {
        agents: rebuild_agents_for_proxy(&srv),
        ..Default::default()
    });
    ok_json(dto)
}

pub async fn proxy_pool_delete(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if id <= 0 {
        return Err(ApiError::bad_request("bad proxy pool entry id"));
    }
    srv.db()
        .delete_proxy_pool_entry(id)
        .await
        .map_err(map_proxy_pool_err)?;
    ok_json(json!({ "deleted": id }))
}

/// Returns `true` when `ip` is a non-public address that proxy-pool checks
/// refuse unless explicitly allowlisted via [`PROXY_PRIVATE_ENDPOINTS_ENV`].
/// Reuses `apex_sandbox` IP-classification helpers (`unmap_ip`,
/// `nat64_embedded_v4`, `is_default_denied_addr`).
pub(crate) fn proxy_ip_is_denied(ip: IpAddr) -> bool {
    let ip = unmap_ip(ip);
    if let IpAddr::V6(v6) = ip {
        if let Some(v4) = nat64_embedded_v4(v6) {
            return is_default_denied_addr(IpAddr::V4(v4));
        }
        // 6to4 (2002::/16): judge by the embedded IPv4 address.
        let segs = v6.segments();
        if segs[0] == 0x2002 {
            let inner = Ipv4Addr::new(
                (segs[1] >> 8) as u8,
                segs[1] as u8,
                (segs[2] >> 8) as u8,
                segs[2] as u8,
            );
            return is_default_denied_addr(IpAddr::V4(inner));
        }
    }
    is_default_denied_addr(ip)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProxyTarget {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) host_port: String,
}

/// Normalizes a parsed proxy host: strips IPv6 brackets and trailing FQDN root
/// dots, lowercases, and unmaps IPv4-mapped IPv6 addresses.
pub(crate) fn normalize_proxy_host(raw_host: &str) -> String {
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    match host.parse::<IpAddr>() {
        Ok(ip) => unmap_ip(ip).to_string(),
        Err(_) => host,
    }
}

pub(crate) fn parse_proxy_target(parsed: &url::Url) -> Option<ProxyTarget> {
    let host = normalize_proxy_host(parsed.host_str()?);
    if host.is_empty() {
        return None;
    }
    let port = parsed.port_or_known_default().unwrap_or_else(|| {
        if parsed.scheme().eq_ignore_ascii_case("socks5")
            || parsed.scheme().eq_ignore_ascii_case("socks5h")
        {
            1080
        } else {
            80
        }
    });
    let host_port = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Some(ProxyTarget {
        host,
        port,
        host_port,
    })
}

pub(crate) fn proxy_allow_set(allow_raw: &str) -> HashSet<String> {
    allow_raw
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

pub(crate) fn proxy_target_is_allowlisted(t: &ProxyTarget, allow: &HashSet<String>) -> bool {
    allow.contains(&t.host_port) || allow.contains(&t.host)
}

pub(crate) fn proxy_target_is_non_public(t: &ProxyTarget) -> bool {
    match t.host.parse::<IpAddr>() {
        Ok(ip) => proxy_ip_is_denied(ip),
        Err(_) => t.host == "localhost" || !t.host.contains('.'),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProxyAddrDecision {
    Allow,
    Empty,
    Denied(IpAddr),
}

/// Pure policy decision over a target's resolved socket addresses.
/// Every resolved address must pass unless the target is explicitly allowlisted.
pub(crate) fn decide_proxy_addrs(addrs: &[SocketAddr], allowlisted: bool) -> ProxyAddrDecision {
    if addrs.is_empty() {
        return ProxyAddrDecision::Empty;
    }
    if !allowlisted {
        for sa in addrs {
            if proxy_ip_is_denied(sa.ip()) {
                return ProxyAddrDecision::Denied(sa.ip());
            }
        }
    }
    ProxyAddrDecision::Allow
}

async fn resolve_allowed_proxy_addrs_with<F, Fut>(
    id: i64,
    target: &ProxyTarget,
    allow_raw: &str,
    deadline: tokio::time::Instant,
    mut lookup: F,
) -> Result<Vec<SocketAddr>, &'static str>
where
    F: FnMut(String, u16) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<Vec<SocketAddr>>>,
{
    let allow = proxy_allow_set(allow_raw);
    let allowlisted = proxy_target_is_allowlisted(target, &allow);

    if let Ok(ip) = target.host.parse::<IpAddr>() {
        let addrs = vec![SocketAddr::new(ip, target.port)];
        return match decide_proxy_addrs(&addrs, allowlisted) {
            ProxyAddrDecision::Allow => Ok(addrs),
            ProxyAddrDecision::Denied(denied_ip) => {
                warn!(
                    id,
                    host = %target.host,
                    port = target.port,
                    denied_ip = %denied_ip,
                    "[proxy-pool] check refused non-public proxy address"
                );
                Err(PROXY_ERR_NOT_ALLOWED)
            }
            ProxyAddrDecision::Empty => Err(PROXY_ERR_UNREACHABLE),
        };
    }

    if !allowlisted && proxy_target_is_non_public(target) {
        warn!(
            id,
            host = %target.host,
            port = target.port,
            "[proxy-pool] check refused non-public proxy hostname"
        );
        return Err(PROXY_ERR_NOT_ALLOWED);
    }

    let addrs = match tokio::time::timeout_at(
        deadline,
        lookup(target.host.clone(), target.port),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs,
        Ok(Err(e)) => {
            warn!(
                id,
                host = %target.host,
                port = target.port,
                err = %e,
                "[proxy-pool] DNS lookup failed"
            );
            return Err(PROXY_ERR_UNREACHABLE);
        }
        Err(_) => {
            warn!(
                id,
                host = %target.host,
                port = target.port,
                "[proxy-pool] DNS lookup timed out"
            );
            return Err(PROXY_ERR_TIMED_OUT);
        }
    };

    match decide_proxy_addrs(&addrs, allowlisted) {
        ProxyAddrDecision::Allow => Ok(addrs),
        ProxyAddrDecision::Empty => {
            warn!(
                id,
                host = %target.host,
                port = target.port,
                "[proxy-pool] DNS lookup returned no addresses"
            );
            Err(PROXY_ERR_UNREACHABLE)
        }
        ProxyAddrDecision::Denied(denied_ip) => {
            warn!(
                id,
                host = %target.host,
                port = target.port,
                denied_ip = %denied_ip,
                "[proxy-pool] check refused resolved non-public proxy address"
            );
            Err(PROXY_ERR_NOT_ALLOWED)
        }
    }
}

/// Probes a stored proxy pool entry by ID (never accepting a user-supplied URL in the body)
/// via a bounded TCP connect + proxy parser validation, then records `last_check_at`/`last_check_ok`.
///
/// Resolves the normalized proxy host once, checks every resolved address against the shared
/// `apex-sandbox` non-public IP policy (honouring `APEX_LLM_PRIVATE_ENDPOINTS` for private/RFC1918
/// proxies), dials only the checked `SocketAddr` list without a second DNS lookup, and returns
/// only generic error messages to the client.
pub async fn proxy_pool_check(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if id <= 0 {
        return Err(ApiError::bad_request("bad proxy pool entry id"));
    }
    let entry = srv
        .db()
        .get_proxy_pool_entry(id)
        .await
        .map_err(map_proxy_pool_err)?;
    let parsed = url::Url::parse(&entry.address)
        .map_err(|_| ApiError::bad_request("stored proxy address is malformed"))?;
    let target = parse_proxy_target(&parsed)
        .ok_or_else(|| ApiError::bad_request("stored proxy address is malformed"))?;
    let mut check_ok = false;
    let mut error_msg: Option<String> = None;
    if reqwest::Proxy::all(&entry.address).is_err() {
        warn!(
            id,
            host = %target.host,
            port = target.port,
            "[proxy-pool] stored proxy URL rejected by proxy parser"
        );
        error_msg = Some("invalid proxy URL".to_string());
    } else {
        let allow_raw = std::env::var(PROXY_PRIVATE_ENDPOINTS_ENV).unwrap_or_default();
        let deadline = tokio::time::Instant::now() + PROXY_CHECK_TIMEOUT;
        match resolve_allowed_proxy_addrs_with(
            id,
            &target,
            &allow_raw,
            deadline,
            |host, port| async move {
                tokio::net::lookup_host((host.as_str(), port))
                    .await
                    .map(|iter| iter.collect::<Vec<SocketAddr>>())
            },
        )
        .await
        {
            Ok(addrs) => {
                match tokio::time::timeout_at(
                    deadline,
                    tokio::net::TcpStream::connect(addrs.as_slice()),
                )
                .await
                {
                    Ok(Ok(_stream)) => {
                        check_ok = true;
                    }
                    Ok(Err(e)) => {
                        warn!(
                            id,
                            host = %target.host,
                            port = target.port,
                            err = %e,
                            "[proxy-pool] TCP connect failed"
                        );
                        error_msg = Some(PROXY_ERR_UNREACHABLE.to_string());
                    }
                    Err(_) => {
                        warn!(
                            id,
                            host = %target.host,
                            port = target.port,
                            "[proxy-pool] TCP connect timed out"
                        );
                        error_msg = Some(PROXY_ERR_TIMED_OUT.to_string());
                    }
                }
            }
            Err(msg) => {
                error_msg = Some(msg.to_string());
            }
        }
    }
    let updated = srv
        .db()
        .record_proxy_pool_check(id, check_ok, None)
        .await
        .map_err(map_proxy_pool_err)?;
    let mut val = serde_json::to_value(proxy_pool_entry_dto(&updated))
        .map_err(|_| ApiError::internal("serialize proxy pool dto"))?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("ok".to_string(), json!(check_ok));
        if let Some(err) = error_msg {
            obj.insert("error".to_string(), json!(err));
        }
    }
    ok_json(val)
}

/// Returns the current global proxy setting and the active pool entry's
/// `(id, label)` without exposing the address.
pub async fn global_proxy_view(srv: &Server) -> (String, Option<GlobalProxyEntryRef>) {
    let proxy = srv
        .db()
        .get_setting(GLOBAL_PROXY_SETTING)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let entry = srv
        .db()
        .active_proxy_pool_entry_label()
        .await
        .ok()
        .flatten()
        .map(|(id, label)| GlobalProxyEntryRef { id, label });
    (proxy, entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    fn sample_entry(id: i64, label: &str, addr: &str, enabled: bool, active: bool) -> ProxyPoolEntry {
        let now = Utc::now();
        ProxyPoolEntry {
            id,
            label: label.to_string(),
            address: addr.to_string(),
            enabled,
            active,
            egress_ip: None,
            last_check_at: None,
            last_check_ok: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn secret_masking_and_keep_if_masked() {
        assert_eq!(masked_secret(""), "");
        assert_eq!(masked_secret("short"), MASKED_SECRET_PREFIX);
        let masked = masked_secret("socks5://user:pass@10.0.0.1:1080");
        assert!(masked.starts_with(MASKED_SECRET_PREFIX));
        assert!(masked.ends_with("1:1080"));
        assert!(!masked.contains("pass"));

        assert!(is_masked_secret(&masked));
        assert!(is_masked_secret("••••••••"));
        assert!(is_masked_secret("****"));
        assert!(!is_masked_secret("http://127.0.0.1:8080"));

        assert_eq!(keep_if_masked(None), None);
        assert_eq!(keep_if_masked(Some(masked)), None);
        assert_eq!(keep_if_masked(Some("••••••••".to_string())), None);
        assert_eq!(
            keep_if_masked(Some("http://127.0.0.1:8080".to_string())),
            Some("http://127.0.0.1:8080".to_string())
        );
    }

    #[test]
    fn dto_hides_raw_address() {
        let entry = sample_entry(7, "egress-eu", "http://alice:s3cr3t@10.1.2.3:8080", true, true);
        let dto = proxy_pool_entry_dto(&entry);
        assert_eq!(dto.id, 7);
        assert_eq!(dto.label, "egress-eu");
        assert!(dto.address_set);
        assert!(is_masked_secret(&dto.address));
        assert!(!dto.address.contains("s3cr3t"));

        let empty_entry = sample_entry(8, "empty", "", false, false);
        let empty_dto = proxy_pool_entry_dto(&empty_entry);
        assert!(!empty_dto.address_set);
        assert_eq!(empty_dto.address, "");
    }

    #[test]
    fn proxy_url_validation_normalizes_and_rejects_bad_urls() {
        assert_eq!(
            validate_proxy_url("  HTTP://Proxy.Example.COM/ ").unwrap(),
            "http://proxy.example.com:80"
        );
        assert_eq!(
            validate_proxy_url("socks5://u:p@127.0.0.1").unwrap(),
            "socks5://u:p@127.0.0.1:1080"
        );
        assert!(validate_proxy_url("ftp://127.0.0.1:21").is_err());
        assert!(validate_proxy_url("http://127.0.0.1:8080/path").is_err());
        assert!(validate_proxy_url("not-a-url").is_err());
    }

    #[test]
    fn proxy_pool_selection_prefers_requested_then_active_then_first_enabled() {
        let entries = vec![
            sample_entry(1, "disabled", "http://10.0.0.1:8080", false, false),
            sample_entry(2, "standby", "http://10.0.0.2:8080", true, false),
            sample_entry(3, "active", "http://10.0.0.3:8080", true, true),
        ];

        assert_eq!(select_proxy_entry(&entries, Some(2)).map(|e| e.id), Some(2));
        // Disabled preferred_id falls back to active enabled entry.
        assert_eq!(select_proxy_entry(&entries, Some(1)).map(|e| e.id), Some(3));
        assert_eq!(select_proxy_entry(&entries, None).map(|e| e.id), Some(3));

        let no_active = vec![
            sample_entry(1, "disabled", "http://10.0.0.1:8080", false, false),
            sample_entry(2, "standby", "http://10.0.0.2:8080", true, false),
        ];
        assert_eq!(select_proxy_entry(&no_active, None).map(|e| e.id), Some(2));
    }

    #[test]
    fn map_proxy_pool_err_redacts_internal_errors() {
        let not_found = map_proxy_pool_err(DbError::Sqlx(sqlx::Error::RowNotFound));
        assert_eq!(not_found.status, StatusCode::NOT_FOUND);

        let invalid = map_proxy_pool_err(DbError::InvalidArgument("bad url".into()));
        assert_eq!(invalid.status, StatusCode::BAD_REQUEST);

        let conflict = map_proxy_pool_err(DbError::Conflict("already active".into()));
        assert_eq!(conflict.status, StatusCode::CONFLICT);

        let internal = map_proxy_pool_err(DbError::Other("secret://leak@db:5432".into()));
        assert_eq!(internal.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(internal.message, "proxy pool store error");
    }

    #[test]
    fn proxy_addr_decision_refuses_non_public_and_allows_public() {
        let sa = |s: &str| -> SocketAddr { s.parse().expect("valid socket addr") };

        // Required pure-function cases:
        // 127.0.0.1 refused
        assert_eq!(
            decide_proxy_addrs(&[sa("127.0.0.1:8080")], false),
            ProxyAddrDecision::Denied("127.0.0.1".parse().unwrap())
        );
        // ::ffff:127.0.0.1 refused
        assert_eq!(
            decide_proxy_addrs(&[sa("[::ffff:127.0.0.1]:8080")], false),
            ProxyAddrDecision::Denied("::ffff:127.0.0.1".parse().unwrap())
        );
        // 169.254.169.254 refused
        assert_eq!(
            decide_proxy_addrs(&[sa("169.254.169.254:80")], false),
            ProxyAddrDecision::Denied("169.254.169.254".parse().unwrap())
        );
        // 64:ff9b::7f00:1 refused
        assert_eq!(
            decide_proxy_addrs(&[sa("[64:ff9b::7f00:1]:8080")], false),
            ProxyAddrDecision::Denied("64:ff9b::7f00:1".parse().unwrap())
        );
        // A public IP allowed
        assert_eq!(
            decide_proxy_addrs(&[sa("93.184.216.34:8080")], false),
            ProxyAddrDecision::Allow
        );

        // Additional coverage: RFC1918, IPv6 loopback, 6to4, empty, and mixed answers.
        assert!(matches!(
            decide_proxy_addrs(&[sa("10.0.0.5:3128")], false),
            ProxyAddrDecision::Denied(_)
        ));
        assert!(matches!(
            decide_proxy_addrs(&[sa("[::1]:1080")], false),
            ProxyAddrDecision::Denied(_)
        ));
        assert!(matches!(
            decide_proxy_addrs(&[sa("[2002:7f00:1::]:8080")], false),
            ProxyAddrDecision::Denied(_)
        ));
        assert_eq!(decide_proxy_addrs(&[], false), ProxyAddrDecision::Empty);
        // Every resolved address must pass: public + private is refused.
        assert_eq!(
            decide_proxy_addrs(&[sa("93.184.216.34:8080"), sa("127.0.0.1:8080")], false),
            ProxyAddrDecision::Denied("127.0.0.1".parse().unwrap())
        );
        // Allowlisted private/RFC1918 proxy is permitted.
        assert_eq!(
            decide_proxy_addrs(&[sa("10.0.0.5:3128")], true),
            ProxyAddrDecision::Allow
        );
    }

    #[test]
    fn proxy_target_normalizes_trailing_dots_and_unmaps_ipv6() {
        let dotted_loopback =
            parse_proxy_target(&url::Url::parse("http://alice:s3cr3t@127.0.0.1.:8080").unwrap())
                .unwrap();
        assert_eq!(dotted_loopback.host, "127.0.0.1");
        assert_eq!(dotted_loopback.port, 8080);
        assert_eq!(dotted_loopback.host_port, "127.0.0.1:8080");
        assert!(proxy_target_is_non_public(&dotted_loopback));

        let dotted_localhost =
            parse_proxy_target(&url::Url::parse("http://LOCALHOST..:8080").unwrap()).unwrap();
        assert_eq!(dotted_localhost.host, "localhost");
        assert!(proxy_target_is_non_public(&dotted_localhost));

        let mapped =
            parse_proxy_target(&url::Url::parse("socks5://[::ffff:127.0.0.1]:1080").unwrap())
                .unwrap();
        assert_eq!(mapped.host, "127.0.0.1");
        assert_eq!(mapped.host_port, "127.0.0.1:1080");
        assert!(proxy_target_is_non_public(&mapped));

        let dotted_domain =
            parse_proxy_target(&url::Url::parse("https://Proxy.Example.COM.").unwrap()).unwrap();
        assert_eq!(dotted_domain.host, "proxy.example.com");
        assert_eq!(dotted_domain.port, 443);
        assert!(!proxy_target_is_non_public(&dotted_domain));

        let allow = proxy_allow_set("10.0.0.5:3128, internal-proxy.corp");
        let rfc1918_ok =
            parse_proxy_target(&url::Url::parse("http://10.0.0.5:3128").unwrap()).unwrap();
        let rfc1918_other_port =
            parse_proxy_target(&url::Url::parse("http://10.0.0.5:8080").unwrap()).unwrap();
        let host_ok =
            parse_proxy_target(&url::Url::parse("http://internal-proxy.corp:8888").unwrap())
                .unwrap();
        assert!(proxy_target_is_allowlisted(&rfc1918_ok, &allow));
        assert!(!proxy_target_is_allowlisted(&rfc1918_other_port, &allow));
        assert!(proxy_target_is_allowlisted(&host_ok, &allow));
    }

    #[tokio::test]
    async fn resolve_allowed_proxy_addrs_checks_every_resolved_addr_and_allowlist() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

        // Public host resolving to mixed public + loopback is refused.
        let target =
            parse_proxy_target(&url::Url::parse("http://rebind.example.com.:8080").unwrap())
                .unwrap();
        let err = resolve_allowed_proxy_addrs_with(0, &target, "", deadline, |host, port| async move {
            assert_eq!(host, "rebind.example.com");
            Ok(vec![
                SocketAddr::new("93.184.216.34".parse().unwrap(), port),
                SocketAddr::new("127.0.0.1".parse().unwrap(), port),
            ])
        })
        .await
        .unwrap_err();
        assert_eq!(err, PROXY_ERR_NOT_ALLOWED);

        // Public host resolving to public IP returns exact checked SocketAddrs.
        let ok_addrs =
            resolve_allowed_proxy_addrs_with(0, &target, "", deadline, |_host, port| async move {
                Ok(vec![SocketAddr::new("93.184.216.34".parse().unwrap(), port)])
            })
            .await
            .unwrap();
        assert_eq!(
            ok_addrs,
            vec![SocketAddr::new("93.184.216.34".parse().unwrap(), 8080)]
        );

        // Empty DNS answer returns generic "proxy unreachable".
        let empty_err =
            resolve_allowed_proxy_addrs_with(0, &target, "", deadline, |_host, _port| async move {
                Ok(Vec::new())
            })
            .await
            .unwrap_err();
        assert_eq!(empty_err, PROXY_ERR_UNREACHABLE);

        // DNS failure returns generic "proxy unreachable" (no OS error text).
        let dns_err =
            resolve_allowed_proxy_addrs_with(0, &target, "", deadline, |_host, _port| async move {
                Err(std::io::Error::new(std::io::ErrorKind::NotFound, "nxdomain"))
            })
            .await
            .unwrap_err();
        assert_eq!(dns_err, PROXY_ERR_UNREACHABLE);

        // Allowlisted RFC1918 proxy succeeds without DNS.
        let rfc1918 =
            parse_proxy_target(&url::Url::parse("http://10.1.2.3:3128").unwrap()).unwrap();
        assert_eq!(
            resolve_allowed_proxy_addrs_with(0, &rfc1918, "", deadline, |_h, _p| async move {
                panic!("IP literal should not invoke DNS lookup");
            })
            .await
            .unwrap_err(),
            PROXY_ERR_NOT_ALLOWED
        );
        let allowed_rfc1918 = resolve_allowed_proxy_addrs_with(
            0,
            &rfc1918,
            "10.1.2.3:3128",
            deadline,
            |_h, _p| async move {
                panic!("IP literal should not invoke DNS lookup");
            },
        )
        .await
        .unwrap();
        assert_eq!(
            allowed_rfc1918,
            vec![SocketAddr::new("10.1.2.3".parse().unwrap(), 3128)]
        );
    }
}

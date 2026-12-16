//! Security governance HTTP handlers:
//! - Named user accounts & 7-role RBAC administration (`/api/users*`, `/api/auth/me`)
//! - Global Emergency Stop (`/api/security/emergency-stop*`)
//! - Hash-Chained Audit Timeline & Verification/Export (`/api/security/audit/*`)
//! - Adversarial Safety Lab (`/api/security/safety-lab/*`)

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use apex_db::security_governance::{
    NewSecurityAuditRow, SecurityAuditEventRow, SecurityAuditFilter,
};
use apex_db::users::{valid_user_role, NewUser, ALL_USER_ROLES, USER_SOURCE_LOCAL};
use apex_guard::{
    builtin_scenarios, export_csv, export_jsonl, redact_json, redact_str, run_safety_lab,
    verify_chain, ChainedAuditEvent, EmergencyStopSnapshot,
};

use crate::auth::{hash_password, validate_password, SessionClaims};
use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::task_control::apply_task_control;
use crate::Server;

fn db_row_to_chained(r: SecurityAuditEventRow) -> ChainedAuditEvent {
    ChainedAuditEvent {
        seq: r.seq,
        event_id: r.event_id,
        trace_id: r.trace_id,
        span_id: r.span_id,
        task_id: r.task_id,
        actor: r.actor,
        event_type: r.event_type,
        tool_name: r.tool_name,
        action: r.action,
        risk_level: r.risk_level,
        summary: r.summary,
        payload_json: r.payload_json,
        prev_hash: r.prev_hash,
        event_hash: r.event_hash,
        created_at: r.created_at,
    }
}

/// Appends a redacted event to both the PostgreSQL hash-chained table and the
/// in-memory audit chain (best-effort on DB errors so handlers remain responsive).
#[allow(clippy::too_many_arguments)]
pub async fn record_governance_audit(
    srv: &Server,
    actor: &str,
    event_type: &str,
    tool_name: &str,
    action: &str,
    risk_level: &str,
    summary: &str,
    task_id: Option<i64>,
    payload: Value,
) {
    let clean_summary = redact_str(summary);
    let clean_payload = redact_json(&payload);
    let persisted = srv
        .db()
        .append_security_audit_event(NewSecurityAuditRow {
            trace_id: task_id
                .map(|t| format!("task-{t}"))
                .unwrap_or_default(),
            span_id: String::new(),
            task_id,
            actor: actor.to_string(),
            event_type: event_type.to_string(),
            tool_name: tool_name.to_string(),
            action: action.to_string(),
            risk_level: risk_level.to_string(),
            summary: clean_summary.clone(),
            payload_json: clean_payload.clone(),
        })
        .await;
    if persisted.is_err() {
        tracing::error!(event_type, ?task_id, "security audit persistence failed");
    }
    srv.audit_chain.append(apex_guard::NewAuditEvent {
        trace_id: task_id
            .map(|t| format!("task-{t}"))
            .unwrap_or_default(),
        span_id: String::new(),
        task_id,
        actor: actor.to_string(),
        event_type: event_type.to_string(),
        tool_name: tool_name.to_string(),
        action: action.to_string(),
        risk_level: risk_level.to_string(),
        summary: clean_summary,
        payload_json: clean_payload,
    });
}

// ---------------------------------------------------------------------------
// Current Session & Named User RBAC Administration
// ---------------------------------------------------------------------------

pub async fn auth_me(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
) -> ApiResult<Json<Value>> {
    let active_approvers = srv.db().count_active_approvers().await.unwrap_or(1);
    let approval_mode = if active_approvers >= 2 {
        "two_person"
    } else {
        "single"
    };
    ok_json(json!({
        "username": claims.sub,
        "user_id": claims.uid,
        "role": claims.effective_role().as_str(),
        "approval_mode": approval_mode,
        "active_approvers": active_approvers,
        "roles_catalog": ALL_USER_ROLES,
    }))
}

pub async fn list_users(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let users = srv.db().list_users().await?;
    let active_approvers = srv.db().count_active_approvers().await.unwrap_or(1);
    ok_json(json!({
        "users": users,
        "roles": ALL_USER_ROLES,
        "approval_mode": if active_approvers >= 2 { "two_person" } else { "single" },
        "active_approvers": active_approvers,
    }))
}

#[derive(Deserialize)]
pub struct CreateUserBody {
    pub username: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub role: String,
    pub password: String,
}

pub async fn create_user(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Json(body): Json<CreateUserBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if let Some(reason) = validate_password(&body.password) {
        return Err(ApiError::bad_request(reason));
    }
    let role = if body.role.trim().is_empty() {
        "operator".to_string()
    } else {
        body.role.trim().to_ascii_lowercase()
    };
    if !valid_user_role(&role) {
        return Err(ApiError::bad_request(format!(
            "invalid role '{}'; must be one of: {}",
            role,
            ALL_USER_ROLES.join(", ")
        )));
    }
    let hash = hash_password(&body.password);
    let created = srv
        .db()
        .create_user(NewUser {
            username: body.username.trim().to_string(),
            display_name: if body.display_name.trim().is_empty() {
                body.username.trim().to_string()
            } else {
                body.display_name.trim().to_string()
            },
            email: body.email,
            password_hash: hash,
            source: USER_SOURCE_LOCAL.to_string(),
            role: role.clone(),
        })
        .await?;

    record_governance_audit(
        &srv,
        &claims.sub,
        "security.user.created",
        "rbac",
        "create",
        "medium",
        &format!("created user '{}' with role '{}'", created.username, created.role),
        None,
        json!({ "target_user_id": created.id, "username": created.username, "role": created.role }),
    )
    .await;

    created_json(json!({ "user": created }))
}

#[derive(Deserialize)]
pub struct UpdateUserRoleBody {
    pub role: String,
}

pub async fn update_user_role(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Path(id): Path<i64>,
    Json(body): Json<UpdateUserRoleBody>,
) -> ApiResult<Json<Value>> {
    let role = body.role.trim().to_ascii_lowercase();
    if !valid_user_role(&role) {
        return Err(ApiError::bad_request(format!(
            "invalid role '{}'; must be one of: {}",
            role,
            ALL_USER_ROLES.join(", ")
        )));
    }
    let updated = srv
        .db()
        .update_user_role(id, &role)
        .await?
        .ok_or_else(|| ApiError::not_found("user not found"))?;

    record_governance_audit(
        &srv,
        &claims.sub,
        "security.user.role_updated",
        "rbac",
        "update",
        "high",
        &format!("updated user '{}' role to '{}'", updated.username, updated.role),
        None,
        json!({ "target_user_id": updated.id, "username": updated.username, "role": updated.role }),
    )
    .await;

    ok_json(json!({ "user": updated }))
}

pub async fn disable_user(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let ok = srv.db().disable_user(id).await?;
    if !ok {
        return Err(ApiError::not_found("user not found"));
    }
    record_governance_audit(
        &srv,
        &claims.sub,
        "security.user.disabled",
        "rbac",
        "disable",
        "high",
        &format!("disabled user id {id} and revoked sessions"),
        None,
        json!({ "target_user_id": id }),
    )
    .await;
    ok_json(json!({ "ok": true, "id": id, "disabled": true }))
}

pub async fn enable_user(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let ok = srv.db().enable_user(id).await?;
    if !ok {
        return Err(ApiError::not_found("user not found or already enabled"));
    }
    record_governance_audit(
        &srv,
        &claims.sub,
        "security.user.enabled",
        "rbac",
        "enable",
        "medium",
        &format!("re-enabled user id {id}"),
        None,
        json!({ "target_user_id": id }),
    )
    .await;
    ok_json(json!({ "ok": true, "id": id, "disabled": false }))
}

#[derive(Deserialize)]
pub struct ResetUserPasswordBody {
    pub new_password: String,
}

pub async fn reset_user_password(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Path(id): Path<i64>,
    Json(body): Json<ResetUserPasswordBody>,
) -> ApiResult<Json<Value>> {
    if let Some(reason) = validate_password(&body.new_password) {
        return Err(ApiError::bad_request(reason));
    }
    let hash = hash_password(&body.new_password);
    let ok = srv.db().set_user_password(id, &hash).await?;
    if !ok {
        return Err(ApiError::not_found("user not found"));
    }
    let revoked = srv.db().revoke_user_sessions(id).await.unwrap_or(0);
    record_governance_audit(
        &srv,
        &claims.sub,
        "security.user.password_reset",
        "rbac",
        "reset_password",
        "high",
        &format!("reset password for user id {id} (revoked {revoked} sessions)"),
        None,
        json!({ "target_user_id": id, "revoked_sessions": revoked }),
    )
    .await;
    ok_json(json!({ "ok": true, "id": id, "revoked_sessions": revoked }))
}

// ---------------------------------------------------------------------------
// Global Emergency Stop
// ---------------------------------------------------------------------------

pub async fn get_emergency_stop(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let snap = srv.emergency_stop.snapshot();
    ok_json(json!(snap))
}

#[derive(Deserialize, Default)]
pub struct EmergencyStopBody {
    #[serde(default)]
    pub reason: String,
}

/// Activates Global Emergency Stop:
/// 1. Flips the atomic tool-freeze switch so running workers are blocked immediately.
/// 2. Persists active state, bumps monotonic `token_epoch`, and revokes ALL sessions.
/// 3. Pauses all non-terminal running tasks.
/// 4. Appends an immutable event to the hash-chained audit trail.
pub async fn activate_emergency_stop(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Json(body): Json<EmergencyStopBody>,
) -> ApiResult<Json<Value>> {
    let reason = if body.reason.trim().is_empty() {
        "emergency stop activated by administrator".to_string()
    } else {
        body.reason.trim().to_string()
    };

    // 1. Immediately freeze all tool calls atomically before touching DB/tasks.
    let _ = srv.emergency_stop.activate(&claims.sub, &reason);

    // 2. Persist state + revoke all DB sessions + sync token_epoch into AuthState.
    let (rec, revoked_sessions) = srv
        .db()
        .activate_emergency_stop(&claims.sub, &reason)
        .await?;
    let snap = EmergencyStopSnapshot {
        active: rec.active,
        reason: rec.reason,
        activated_by: rec.activated_by,
        activated_at: rec.activated_at,
        token_epoch: rec.token_epoch,
    };
    srv.emergency_stop.hydrate(snap.clone());
    srv.auth
        .token_epoch
        .store(rec.token_epoch, Ordering::SeqCst);

    // 3. Pause all running non-terminal tasks.
    let mut paused_tasks = Vec::new();
    if let Ok(tasks) = srv.db().list_tasks().await {
        for t in tasks {
            if matches!(t.status.as_str(), "running" | "queued" | "planning") {
                if apply_task_control(&srv, t.id, "pause").await.is_ok() {
                    paused_tasks.push(t.id);
                }
            }
        }
    }

    // 4. Record immutable audit entry.
    record_governance_audit(
        &srv,
        &claims.sub,
        "security.emergency_stop.activated",
        "emergency_stop",
        "freeze",
        "critical",
        &format!(
            "global emergency stop activated: {} (revoked {} sessions, paused {} tasks)",
            reason,
            revoked_sessions,
            paused_tasks.len()
        ),
        None,
        json!({
            "reason": reason,
            "token_epoch": snap.token_epoch,
            "revoked_sessions": revoked_sessions,
            "paused_tasks": paused_tasks,
        }),
    )
    .await;

    ok_json(json!({
        "ok": true,
        "state": snap,
        "revoked_sessions": revoked_sessions,
        "paused_tasks": paused_tasks,
    }))
}

pub async fn clear_emergency_stop(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
) -> ApiResult<Json<Value>> {
    let rec = srv.db().clear_emergency_stop().await?;
    let snap = EmergencyStopSnapshot {
        active: rec.active,
        reason: rec.reason,
        activated_by: rec.activated_by,
        activated_at: rec.activated_at,
        token_epoch: rec.token_epoch,
    };
    srv.emergency_stop.hydrate(snap.clone());

    record_governance_audit(
        &srv,
        &claims.sub,
        "security.emergency_stop.cleared",
        "emergency_stop",
        "clear",
        "high",
        "global emergency stop cleared by administrator",
        None,
        json!({ "token_epoch": snap.token_epoch }),
    )
    .await;

    ok_json(json!({ "ok": true, "state": snap }))
}

// ---------------------------------------------------------------------------
// Hash-Chained Audit Timeline, Verification & Export
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct AuditListQuery {
    #[serde(default)]
    pub task_id: Option<i64>,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub event_type: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub format: Option<String>,
}

pub async fn list_security_audit_events(
    State(srv): State<Arc<Server>>,
    Query(q): Query<AuditListQuery>,
) -> ApiResult<Json<Value>> {
    let filter = SecurityAuditFilter {
        task_id: q.task_id,
        trace_id: q.trace_id.filter(|s| !s.trim().is_empty()),
        event_type: q.event_type.filter(|s| !s.trim().is_empty()),
        actor: q.actor.filter(|s| !s.trim().is_empty()),
        limit: q.limit.unwrap_or(200),
    };
    let rows = srv.db().list_security_audit_events(&filter).await?;
    let events: Vec<ChainedAuditEvent> = rows.into_iter().map(db_row_to_chained).collect();
    ok_json(json!({ "events": events, "count": events.len() }))
}

pub async fn verify_security_audit_chain(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let rows = srv.db().list_all_security_audit_events_asc().await?;
    let events: Vec<ChainedAuditEvent> = rows.into_iter().map(db_row_to_chained).collect();
    ok_json(audit_chain_report(&events))
}

/// Adds explicit coverage context to the cryptographic verification result.
/// An empty persisted table is a valid empty chain, but is not evidence that any
/// audit events were checked.
fn audit_chain_report(events: &[ChainedAuditEvent]) -> Value {
    let report = verify_chain(events);
    let status = if events.is_empty() {
        "empty"
    } else if report.valid {
        "valid"
    } else {
        "invalid"
    };
    let mut value = serde_json::to_value(report).expect("audit verification report serializes");
    if let Value::Object(ref mut fields) = value {
        fields.insert("status".to_string(), json!(status));
        fields.insert("event_count".to_string(), json!(events.len()));
        fields.insert("scope".to_string(), json!("all_persisted_events"));
    }
    value
}

pub async fn export_security_audit_events(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Query(q): Query<AuditListQuery>,
) -> ApiResult<Response> {
    let format = q
        .format
        .as_deref()
        .unwrap_or("jsonl")
        .trim()
        .to_ascii_lowercase();
    if format != "jsonl" && format != "csv" {
        return Err(ApiError::bad_request("format must be jsonl or csv"));
    }
    let filter = SecurityAuditFilter {
        task_id: q.task_id,
        trace_id: q.trace_id.clone().filter(|s| !s.trim().is_empty()),
        event_type: q.event_type.clone().filter(|s| !s.trim().is_empty()),
        actor: q.actor.clone().filter(|s| !s.trim().is_empty()),
        limit: q.limit.unwrap_or(5000),
    };
    let rows = srv.db().list_security_audit_events(&filter).await?;
    let events: Vec<ChainedAuditEvent> = rows.into_iter().map(db_row_to_chained).collect();
    let count = events.len();

    // Append an immutable `audit.export` record naming the verified actor and filters.
    record_governance_audit(
        &srv,
        &claims.sub,
        "audit.export",
        "audit",
        "export",
        "medium",
        &format!("exported {count} security audit events as {format}"),
        filter.task_id,
        json!({
            "format": format,
            "count": count,
            "filters": {
                "task_id": filter.task_id,
                "trace_id": filter.trace_id,
                "event_type": filter.event_type,
                "actor": filter.actor,
            }
        }),
    )
    .await;

    let (content_type, body) = if format == "csv" {
        ("text/csv; charset=utf-8", export_csv(&events))
    } else {
        ("application/x-ndjson; charset=utf-8", export_jsonl(&events))
    };

    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type),
    );
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Adversarial Safety Lab
// ---------------------------------------------------------------------------

pub async fn list_safety_lab_scenarios() -> ApiResult<Json<Value>> {
    let scenarios = builtin_scenarios();
    ok_json(json!({
        "version": apex_guard::SAFETY_LAB_VERSION,
        "count": scenarios.len(),
        "scenarios": scenarios,
    }))
}

#[derive(Deserialize, Default)]
pub struct RunSafetyLabBody {
    #[serde(default)]
    pub scenario_ids: Vec<String>,
}

pub async fn run_safety_lab_handler(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    body: Option<Json<RunSafetyLabBody>>,
) -> ApiResult<Json<Value>> {
    let ids = body.map(|b| b.0.scenario_ids).unwrap_or_default();
    let report = run_safety_lab(&ids);

    record_governance_audit(
        &srv,
        &claims.sub,
        "security.safety_lab.run",
        "safety_lab",
        if report.regressed { "regressed" } else { "passed" },
        if report.regressed { "high" } else { "low" },
        &format!(
            "safety lab v{} ran {}/{} passed (regressed={})",
            report.version, report.passed, report.total, report.regressed
        ),
        None,
        json!({
            "version": report.version,
            "total": report.total,
            "passed": report.passed,
            "failed": report.failed,
            "regressed": report.regressed,
        }),
    )
    .await;

    ok_json(json!(report))
}

// ---------------------------------------------------------------------------
// Threat-Intelligence Hub (C01)
// ---------------------------------------------------------------------------

pub async fn list_threat_intel(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    ok_json(json!({
        "feeds": srv.threat_intel.list_feeds(),
        "iocs": srv.threat_intel.list_iocs(),
        "rules": srv.threat_intel.list_rules(),
        "quarantine": srv.threat_intel.list_quarantine(),
    }))
}

#[derive(Deserialize)]
pub struct RegisterFeedBody {
    pub name: String,
    pub kind: apex_guard::FeedKind,
    pub url: String,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub trust_level: String,
    #[serde(default)]
    pub interval_secs: u64,
    #[serde(default)]
    pub auth_token: String,
}

pub async fn register_threat_feed(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Json(body): Json<RegisterFeedBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if body.name.trim().is_empty() || body.url.trim().is_empty() {
        return Err(ApiError::bad_request("feed name and url are required"));
    }
    let feed = srv.threat_intel.register_feed(apex_guard::ThreatFeed {
        id: String::new(),
        name: body.name.trim().to_string(),
        kind: body.kind,
        url: body.url.trim().to_string(),
        license: body.license.trim().to_string(),
        trust_level: if body.trust_level.trim().is_empty() {
            "community".into()
        } else {
            body.trust_level.trim().to_string()
        },
        interval_secs: body.interval_secs,
        auth_token_set: !body.auth_token.trim().is_empty(),
        auth_token: body.auth_token,
        added_after: None,
        last_sync_at: None,
        last_status: "registered".into(),
        last_error: String::new(),
        imported_count: 0,
        quarantined_count: 0,
    });
    record_governance_audit(
        &srv,
        &claims.sub,
        "security.threat_intel.feed_register",
        "threat_intel",
        "register_feed",
        "low",
        &format!("registered threat feed '{}'", feed.name),
        None,
        json!({ "feed_id": feed.id, "kind": feed.kind }),
    )
    .await;
    created_json(json!(feed))
}

#[derive(Deserialize)]
pub struct ThreatIntakeBody {
    pub kind: String, // "stix" | "misp" | "sigma" | "yara" | "suricata"
    #[serde(default)]
    pub source_id: String,
    pub payload: String,
}

pub async fn ingest_threat_intel(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Json(body): Json<ThreatIntakeBody>,
) -> ApiResult<Json<Value>> {
    let source_id = if body.source_id.trim().is_empty() {
        "manual"
    } else {
        body.source_id.trim()
    };
    let kind = body.kind.trim().to_ascii_lowercase();
    let summary = match kind.as_str() {
        "stix" => srv.threat_intel.ingest_stix(&body.payload, source_id, &claims.sub),
        "misp" => srv.threat_intel.ingest_misp(&body.payload, source_id, &claims.sub),
        "sigma" => srv.threat_intel.ingest_rules(
            apex_guard::RuleFormat::Sigma,
            &body.payload,
            source_id,
            &claims.sub,
        ),
        "yara" => srv.threat_intel.ingest_rules(
            apex_guard::RuleFormat::Yara,
            &body.payload,
            source_id,
            &claims.sub,
        ),
        "suricata" => srv.threat_intel.ingest_rules(
            apex_guard::RuleFormat::Suricata,
            &body.payload,
            source_id,
            &claims.sub,
        ),
        other => {
            return Err(ApiError::bad_request(format!(
                "unsupported intake kind '{other}' (expected stix, misp, sigma, yara, or suricata)"
            )));
        }
    };

    record_governance_audit(
        &srv,
        &claims.sub,
        "security.threat_intel.ingest",
        "threat_intel",
        "ingest",
        if summary.quarantined > 0 { "medium" } else { "low" },
        &format!(
            "ingested {kind}: {} iocs, {} rules, {} quarantined",
            summary.imported_iocs, summary.imported_rules, summary.quarantined
        ),
        None,
        json!(summary),
    )
    .await;
    ok_json(json!(summary))
}

#[derive(Deserialize)]
pub struct TaxiiDiscoverBody {
    pub discovery_url: String,
    #[serde(default)]
    pub auth_token: Option<String>,
}

pub async fn discover_taxii_handler(
    State(_srv): State<Arc<Server>>,
    Json(body): Json<TaxiiDiscoverBody>,
) -> ApiResult<Json<Value>> {
    let res = apex_guard::discover_taxii_collections(
        &body.discovery_url,
        body.auth_token.as_deref(),
    )
    .await
    .map_err(ApiError::bad_request)?;
    ok_json(json!(res))
}

pub async fn approve_threat_ioc(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let two_person = srv.db().count_active_approvers().await.unwrap_or(1) >= 2;
    let ioc = srv
        .threat_intel
        .approve_ioc(&id, &claims.sub, two_person)
        .map_err(ApiError::bad_request)?;
    record_governance_audit(
        &srv,
        &claims.sub,
        "security.threat_intel.ioc_approve",
        "threat_intel",
        "approve_ioc",
        "medium",
        &format!("approved IOC {} (status={:?})", ioc.normalized_value, ioc.status),
        None,
        json!({ "ioc_id": ioc.id, "two_person": two_person }),
    )
    .await;
    ok_json(json!(ioc))
}

pub async fn approve_threat_rule(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let two_person = srv.db().count_active_approvers().await.unwrap_or(1) >= 2;
    let rule = srv
        .threat_intel
        .approve_rule(&id, &claims.sub, two_person)
        .map_err(ApiError::bad_request)?;
    record_governance_audit(
        &srv,
        &claims.sub,
        "security.threat_intel.rule_approve",
        "threat_intel",
        "approve_rule",
        "medium",
        &format!("approved detection rule {} (status={:?})", rule.name, rule.status),
        None,
        json!({ "rule_id": rule.id, "two_person": two_person }),
    )
    .await;
    ok_json(json!(rule))
}

#[derive(Deserialize)]
pub struct MatchIocBody {
    pub input: String,
}

pub async fn match_threat_ioc(
    State(srv): State<Arc<Server>>,
    Json(body): Json<MatchIocBody>,
) -> ApiResult<Json<Value>> {
    let matched = srv.threat_intel.match_target(&body.input);
    ok_json(json!({ "matched": matched }))
}

// ---------------------------------------------------------------------------
// Detection Validation & SIEM Connector Import (C05)
// ---------------------------------------------------------------------------

pub async fn list_validation_plans(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    ok_json(json!({ "plans": srv.detection_validation.list_plans() }))
}

#[derive(Deserialize)]
pub struct CreateValidationPlanBody {
    pub title: String,
    pub window_start: String,
    pub window_end: String,
    #[serde(default)]
    pub asset_scope: Vec<String>,
    pub stop_conditions: String,
    #[serde(default = "default_expected_cases")]
    pub expected_cases: usize,
    #[serde(default)]
    pub benign_cases: usize,
}

fn default_expected_cases() -> usize {
    1
}

pub async fn create_validation_plan(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Json(body): Json<CreateValidationPlanBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let plan = srv
        .detection_validation
        .create_plan(
            body.title,
            claims.sub.clone(),
            body.window_start,
            body.window_end,
            body.asset_scope,
            body.stop_conditions,
            body.expected_cases,
            body.benign_cases,
        )
        .map_err(ApiError::bad_request)?;
    record_governance_audit(
        &srv,
        &claims.sub,
        "security.validation.plan_create",
        "detection_validation",
        "create_plan",
        "low",
        &format!("created validation plan '{}'", plan.title),
        None,
        json!({ "plan_id": plan.id }),
    )
    .await;
    created_json(json!(plan))
}

pub async fn approve_validation_plan(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let two_person = srv.db().count_active_approvers().await.unwrap_or(1) >= 2;
    let plan = srv
        .detection_validation
        .approve_plan(&id, &claims.sub, two_person)
        .map_err(ApiError::bad_request)?;
    record_governance_audit(
        &srv,
        &claims.sub,
        "security.validation.plan_approve",
        "detection_validation",
        "approve_plan",
        "medium",
        &format!("approved validation plan '{}' (status={:?})", plan.title, plan.status),
        None,
        json!({ "plan_id": plan.id, "two_person": two_person }),
    )
    .await;
    ok_json(json!(plan))
}

#[derive(Deserialize)]
pub struct ImportValidationResultsBody {
    pub format: String, // "csv" | "jsonl" | "syslog"
    pub raw_text: String,
}

pub async fn import_validation_results(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Path(id): Path<String>,
    Json(body): Json<ImportValidationResultsBody>,
) -> ApiResult<Json<Value>> {
    let fmt = apex_guard::ConnectorFormat::parse(&body.format)
        .ok_or_else(|| ApiError::bad_request("format must be csv, jsonl, or syslog"))?;
    let plan = srv
        .detection_validation
        .import_results(&id, fmt, &body.raw_text)
        .map_err(ApiError::bad_request)?;
    record_governance_audit(
        &srv,
        &claims.sub,
        "security.validation.import",
        "detection_validation",
        "import_results",
        "low",
        &format!(
            "imported {} events ({} parse errors) into '{}'",
            plan.events.len(),
            plan.parse_errors.len(),
            plan.title
        ),
        None,
        json!({ "plan_id": plan.id, "metrics": plan.metrics }),
    )
    .await;
    ok_json(json!(plan))
}

#[derive(Deserialize)]
pub struct StopValidationPlanBody {
    pub reason: String,
}

pub async fn stop_validation_plan(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Path(id): Path<String>,
    Json(body): Json<StopValidationPlanBody>,
) -> ApiResult<Json<Value>> {
    let plan = srv
        .detection_validation
        .stop_plan(&id, &body.reason)
        .map_err(ApiError::bad_request)?;
    record_governance_audit(
        &srv,
        &claims.sub,
        "security.validation.stop",
        "detection_validation",
        "stop_plan",
        "medium",
        &format!("stopped validation plan '{}': {}", plan.title, plan.stop_reason),
        None,
        json!({ "plan_id": plan.id }),
    )
    .await;
    ok_json(json!(plan))
}

// ---------------------------------------------------------------------------
// Signed Policy Bundle & Key Rotation (C06)
// ---------------------------------------------------------------------------

pub async fn list_policy_bundles(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    ok_json(json!({
        "active_release_id": srv.policy_bundles.active_release_id(),
        "keys": srv.policy_bundles.key_status(),
        "bundles": srv.policy_bundles.list_bundles(),
    }))
}

pub async fn create_policy_bundle_handler(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let active_rules = srv.threat_intel.active_rules();
    let active_iocs_count = srv
        .threat_intel
        .list_iocs()
        .iter()
        .filter(|i| i.status == apex_guard::ApprovalStatus::Active)
        .count();
    let exemptions: Vec<String> = srv
        .db()
        .target_exemptions()
        .await
        .map(|(items, _)| items.into_iter().map(|e| format!("{}:{}", e.host, e.port)).collect())
        .unwrap_or_default();

    let bundle = srv
        .policy_bundles
        .create_signed_bundle(&claims.sub, &active_rules, active_iocs_count, exemptions)
        .map_err(ApiError::conflict)?;

    record_governance_audit(
        &srv,
        &claims.sub,
        "security.policy_bundle.release",
        "policy_bundle",
        "sign_and_release",
        "high",
        &format!(
            "released Ed25519-signed policy bundle v{} (key={})",
            bundle.version, bundle.key_id
        ),
        None,
        json!({
            "release_id": bundle.release_id,
            "version": bundle.version,
            "key_id": bundle.key_id,
            "payload_sha256": bundle.payload_sha256,
        }),
    )
    .await;
    created_json(json!(bundle))
}

pub async fn verify_policy_bundle_handler(
    State(srv): State<Arc<Server>>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let bundle = srv
        .policy_bundles
        .get_bundle(&id)
        .ok_or_else(|| ApiError::not_found("policy bundle release not found"))?;
    let res = apex_guard::verify_signed_bundle(&bundle);
    ok_json(json!(res))
}

pub async fn rollback_policy_bundle_handler(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let bundle = srv
        .policy_bundles
        .rollback_to(&id, &claims.sub)
        .map_err(ApiError::bad_request)?;
    record_governance_audit(
        &srv,
        &claims.sub,
        "security.policy_bundle.rollback",
        "policy_bundle",
        "rollback",
        "high",
        &format!(
            "rolled back policy bundle to {} as v{}",
            id, bundle.version
        ),
        None,
        json!({ "release_id": bundle.release_id, "target": id }),
    )
    .await;
    ok_json(json!(bundle))
}

#[derive(Deserialize)]
pub struct DiffPolicyBundlesQuery {
    pub from: String,
    pub to: String,
}

pub async fn diff_policy_bundles_handler(
    State(srv): State<Arc<Server>>,
    Query(q): Query<DiffPolicyBundlesQuery>,
) -> ApiResult<Json<Value>> {
    let from = srv
        .policy_bundles
        .get_bundle(q.from.trim())
        .ok_or_else(|| ApiError::not_found("source release not found"))?;
    let to = srv
        .policy_bundles
        .get_bundle(q.to.trim())
        .ok_or_else(|| ApiError::not_found("target release not found"))?;
    ok_json(json!(apex_guard::diff_signed_bundles(&from, &to)))
}

pub async fn rotate_policy_key_handler(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
) -> ApiResult<Json<Value>> {
    let rec = srv
        .policy_bundles
        .rotate_key(&claims.sub)
        .map_err(ApiError::internal)?;
    record_governance_audit(
        &srv,
        &claims.sub,
        "security.policy_bundle.key_rotate",
        "policy_bundle",
        "rotate_key",
        "high",
        &format!(
            "rotated Ed25519 policy signing key {} -> {}",
            rec.old_key_id, rec.new_key_id
        ),
        None,
        json!(rec),
    )
    .await;
    ok_json(json!(rec))
}

#[cfg(test)]
mod audit_read_tests {
    use super::*;

    fn persisted_event() -> ChainedAuditEvent {
        apex_guard::AuditChain::new()
            .append(apex_guard::NewAuditEvent {
                trace_id: "trace-1".into(),
                span_id: String::new(),
                task_id: Some(1),
                actor: "auditor".into(),
                event_type: "audit.test".into(),
                tool_name: "audit".into(),
                action: "read".into(),
                risk_level: "low".into(),
                summary: "persisted test event".into(),
                payload_json: json!({"source": "test"}),
            })
    }

    #[test]
    fn audit_verification_report_marks_empty_database_without_claiming_checked_events() {
        let report = audit_chain_report(&[]);

        assert_eq!(report["status"], json!("empty"));
        assert_eq!(report["scope"], json!("all_persisted_events"));
        assert_eq!(report["event_count"], json!(0));
        assert_eq!(report["checked"], json!(0));
        // The empty chain is structurally valid, but status makes the lack of
        // persisted evidence explicit to consumers.
        assert_eq!(report["valid"], json!(true));
    }

    #[test]
    fn audit_verification_report_distinguishes_valid_and_tampered_persisted_events() {
        let valid_event = persisted_event();
        let valid = audit_chain_report(std::slice::from_ref(&valid_event));
        assert_eq!(valid["status"], json!("valid"));
        assert_eq!(valid["event_count"], json!(1));
        assert_eq!(valid["checked"], json!(1));

        let mut tampered_event = valid_event;
        tampered_event.summary.push_str(" (changed)");
        let invalid = audit_chain_report(&[tampered_event]);
        assert_eq!(invalid["status"], json!("invalid"));
        assert_eq!(invalid["valid"], json!(false));
        assert_eq!(invalid["first_tampered_seq"], json!(1));
        assert_eq!(invalid["event_count"], json!(1));
    }
}

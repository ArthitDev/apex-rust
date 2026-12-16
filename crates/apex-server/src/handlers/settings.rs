use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::Json;
use futures::stream::Stream;
use serde::Deserialize;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::sync::Arc;

use crate::buildinfo::{build_version, current_build_info, newer_version};
use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::logsink::global_log_sink;
use crate::middleware::extract_token;
use crate::Server;

pub async fn health(
    State(srv): State<Arc<Server>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let authed = if let Some(tok) = extract_token(&headers) {
        srv.auth.session_ok(Some(srv.db()), tok).await.is_some()
    } else {
        false
    };
    if !authed {
        return ok_json(json!({ "ok": true }));
    }
    let ver = build_version();
    let mut out = json!({
        "ok": true,
        "service": "apex",
        "version": ver,
        "build": current_build_info(),
    });
    if !srv.isolation.mode.is_empty() {
        out["isolation"] = serde_json::to_value(&srv.isolation).unwrap_or(Value::Null);
    }
    let latest = newer_version(&ver).await;
    if !latest.is_empty() {
        out["latest_version"] = Value::String(latest);
    }
    ok_json(out)
}

pub async fn ready(State(srv): State<Arc<Server>>) -> (StatusCode, Json<Value>) {
    let is_ready = srv.ready_pg.check(Some(srv.db())).await;
    let status = if is_ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(json!({ "ready": is_ready })))
}

#[derive(Deserialize, Default)]
pub struct StatsQuery {
    #[serde(default)]
    pub task: Option<i64>,
}

pub async fn stats(
    State(srv): State<Arc<Server>>,
    Query(q): Query<StatsQuery>,
) -> ApiResult<Json<Value>> {
    let active_task_id = q.task.or_else(|| srv.engine.active_task_id());
    let engine_mode = if let Some(task_id) = active_task_id {
        match srv.db().get_task(task_id).await? {
            Some(task) => stats_engine_mode(&task.status, task.paused, task.queued),
            None => "idle",
        }
    } else {
        "idle"
    };
    let profile_configured = match srv.db().active_profile().await {
        Ok(Some(profile)) => crate::runtime_live::config_from_profile(&profile).is_some(),
        _ => false,
    };
    let env_configured = apex_agent::provider::ProviderConfig::from_env()
        .is_some_and(|cfg| !cfg.needs_api_key() || !cfg.api_key.trim().is_empty());
    let mut out = json!({
        "engine_mode": engine_mode,
        "llm_configured": profile_configured || env_configured,
        "traffic_enabled": srv.mgr.traffic().is_some(),
        "active_task_id": active_task_id,
    });
    if let Ok(counts) = srv.db().assets().counts_by_type().await {
        let total: i64 = counts.values().sum();
        out["assets"] = json!(total);
        out["asset_counts"] = json!(counts);
    }
    ok_json(out)
}

fn stats_engine_mode(status: &str, paused: bool, queued: bool) -> &'static str {
    if paused {
        "paused"
    } else if queued {
        "idle"
    } else {
        match status {
            "running" | "planning" => "exploring",
            "stalled" => "stalled",
            _ => "idle",
        }
    }
}

#[derive(Deserialize, Default, Debug, Clone)]
pub struct LogsQuery {
    #[serde(default)]
    pub since: Option<i64>,
    #[serde(default, alias = "before_id")]
    pub before: Option<i64>,
    #[serde(default)]
    pub level: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

pub fn resolve_logs_limit(limit: Option<usize>) -> usize {
    match limit {
        Some(n) if n > 0 => n.min(1000),
        _ => 200,
    }
}

fn log_entry_to_json(entry: &crate::logsink::LogEntry) -> Value {
    let mut obj = json!({
        "seq": entry.seq,
        "db_id": entry.seq,
        "ts": entry.ts,
        "level": entry.level.to_ascii_lowercase(),
        "tag": "",
        "text": entry.msg,
        "msg": entry.msg,
    });
    if !entry.raw.is_empty() {
        if let Some(map) = obj.as_object_mut() {
            map.insert("raw".into(), json!(entry.raw));
        }
    }
    obj
}

fn db_log_to_json(row: &apex_db::logs::DBLog) -> Value {
    json!({
        "seq": row.id,
        "db_id": row.id,
        "ts": row.created_at,
        "level": row.level.to_ascii_lowercase(),
        "tag": row.tag,
        "text": row.text,
        "msg": row.text,
    })
}

/// Paginates in-memory `LogEntry` items using reverse-cursor (`before`) and/or
/// forward-cursor (`since`) semantics, returning `{ items, has_more }` in
/// chronological (ascending `seq`) order.
pub fn paginate_log_entries(
    entries: &[crate::logsink::LogEntry],
    before: Option<i64>,
    since: Option<i64>,
    level: Option<&str>,
    limit: usize,
) -> Value {
    let limit = if limit == 0 { 200 } else { limit.min(1000) };
    let before_cursor = before.filter(|&b| b > 0);
    let since_cursor = since.filter(|&s| s > 0);
    let level_filter = level.map(str::trim).filter(|s| !s.is_empty());

    let mut filtered: Vec<&crate::logsink::LogEntry> = entries
        .iter()
        .filter(|e| before_cursor.is_none_or(|b| e.seq < b))
        .filter(|e| since_cursor.is_none_or(|s| e.seq > s))
        .filter(|e| level_filter.is_none_or(|lvl| e.level.eq_ignore_ascii_case(lvl)))
        .collect();

    let has_more = filtered.len() > limit;
    if has_more {
        let start = filtered.len() - limit;
        filtered = filtered.split_off(start);
    }
    let items: Vec<Value> = filtered.into_iter().map(log_entry_to_json).collect();
    json!({
        "items": items,
        "has_more": has_more,
    })
}

/// Paginates DB-backed `DBLog` rows (expected in ascending `id` order) using
/// reverse-cursor (`before`) and/or forward-cursor (`since`) semantics,
/// returning `{ items, has_more }`.
pub fn paginate_db_logs(
    rows: &[apex_db::logs::DBLog],
    before: Option<i64>,
    since: Option<i64>,
    level: Option<&str>,
    limit: usize,
) -> Value {
    let limit = if limit == 0 { 200 } else { limit.min(1000) };
    let before_cursor = before.filter(|&b| b > 0);
    let since_cursor = since.filter(|&s| s > 0);
    let level_filter = level.map(str::trim).filter(|s| !s.is_empty());

    let mut filtered: Vec<&apex_db::logs::DBLog> = rows
        .iter()
        .filter(|r| before_cursor.is_none_or(|b| r.id < b))
        .filter(|r| since_cursor.is_none_or(|s| r.id > s))
        .filter(|r| level_filter.is_none_or(|lvl| r.level.eq_ignore_ascii_case(lvl)))
        .collect();

    let has_more = filtered.len() > limit;
    if has_more {
        let start = filtered.len() - limit;
        filtered = filtered.split_off(start);
    }
    let items: Vec<Value> = filtered.into_iter().map(db_log_to_json).collect();
    json!({
        "items": items,
        "has_more": has_more,
    })
}

pub async fn get_logs(
    State(_srv): State<Arc<Server>>,
    Query(q): Query<LogsQuery>,
) -> ApiResult<Json<Value>> {
    let entries = global_log_sink().list(
        q.since.unwrap_or(0),
        q.level.as_deref(),
        resolve_logs_limit(q.limit),
    );
    ok_json(entries)
}

pub async fn get_logs_history(
    State(srv): State<Arc<Server>>,
    Query(q): Query<LogsQuery>,
) -> ApiResult<Json<Value>> {
    let limit = resolve_logs_limit(q.limit);
    let has_extra_filter = q.since.is_some_and(|s| s > 0)
        || q.level.as_deref().is_some_and(|s| !s.trim().is_empty());
    let fetch_limit = if has_extra_filter {
        ((limit as i64) * 4).clamp((limit as i64) + 1, 2000)
    } else {
        (limit as i64) + 1
    };

    let db_rows = if let Some(before) = q.before.filter(|&b| b > 0) {
        srv.db().list_logs_before(before, fetch_limit).await.ok()
    } else {
        srv.db().recent_logs(fetch_limit).await.ok()
    };

    if let Some(rows) = db_rows {
        let use_db = if !rows.is_empty() {
            true
        } else if q.before.is_some_and(|b| b > 0) {
            // Only fall back to the in-memory sink when `server_logs` has no rows at all.
            srv.db()
                .recent_logs(1)
                .await
                .ok()
                .is_some_and(|r| !r.is_empty())
        } else {
            false
        };
        if use_db {
            return ok_json(paginate_db_logs(
                &rows,
                q.before,
                q.since,
                q.level.as_deref(),
                limit,
            ));
        }
    }

    let entries = global_log_sink().list(0, q.level.as_deref(), 0);
    ok_json(paginate_log_entries(
        &entries,
        q.before,
        q.since,
        q.level.as_deref(),
        limit,
    ))
}

pub async fn stream_logs(
    State(_srv): State<Arc<Server>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = global_log_sink().subscribe();
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(entry) => {
                    let data = serde_json::to_string(&entry).unwrap_or_default();
                    return Some((Ok(Event::default().event("log").data(data)), rx));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

pub async fn skill_gaps(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let gaps = srv.db().skill_gaps(100).await?;
    ok_json(gaps)
}

pub async fn get_settings(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let raw = srv
        .db()
        .get_setting("app.settings")
        .await?
        .unwrap_or_else(|| "{}".to_string());
    let val: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
    ok_json(val)
}

pub fn merge_settings_patch(existing: Option<&str>, patch: &Value) -> Result<Value, String> {
    let Some(patch_obj) = patch.as_object() else {
        return Err("settings payload must be a JSON object".to_string());
    };
    let mut base = existing
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|value| value.as_object().cloned())
        .unwrap_or_default();
    for (key, value) in patch_obj {
        base.insert(key.clone(), value.clone());
    }
    Ok(Value::Object(base))
}

const NOTIFY_SETTING_KEYS: [&str; 5] = [
    crate::notifier::SETTING_NOTIFY_ENABLED,
    crate::notifier::SETTING_NOTIFY_PUBLIC_BASE_URL,
    crate::notifier::SETTING_NOTIFY_DIGEST_MINUTES,
    crate::notifier::SETTING_NOTIFY_SUMMARY_MAX_RUNES,
    crate::notifier::SETTING_NOTIFY_ASSETS_MAX_SHOWN,
];

async fn mirror_notify_settings(srv: &Server, patch: &Value) -> ApiResult<()> {
    let Some(obj) = patch.as_object() else {
        return Ok(());
    };
    for key in NOTIFY_SETTING_KEYS {
        let Some(value) = obj.get(key) else {
            continue;
        };
        let stored = match value {
            Value::String(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::Null => String::new(),
            other => other.to_string(),
        };
        srv.db().set_setting(key, &stored).await?;
    }
    Ok(())
}

pub async fn put_settings(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    if let Some(days_val) = body.get("traffic_retention_days") {
        let Some(days) = days_val.as_i64() else {
            return Err(ApiError::bad_request(
                "traffic_retention_days must be an integer between 0 and 3650",
            ));
        };
        if !(0..=3650).contains(&days) {
            return Err(ApiError::bad_request(
                "traffic_retention_days must be between 0 and 3650",
            ));
        }
        if days > 0
            && let Some(tr) = srv.mgr.traffic()
        {
            let cutoff = chrono::Utc::now().timestamp() - days * 86_400;
            let _ = tr.prune_older_than(cutoff);
        }
    }
    let existing = srv.db().get_setting("app.settings").await?;
    let merged = merge_settings_patch(existing.as_deref(), &body)
        .map_err(ApiError::bad_request)?;
    srv.db()
        .set_setting("app.settings", &merged.to_string())
        .await?;
    mirror_notify_settings(&srv, &body).await?;
    ok_json(merged)
}

pub async fn noise_status(State(_srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let prof = apex_egress::profile_from_env();
    ok_json(json!({
        "profile": prof.name,
        "requests_per_second": prof.rps,
        "burst": prof.burst,
    }))
}

pub async fn test_web_search(
    State(_srv): State<Arc<Server>>,
    Json(_body): Json<Value>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true }))
}

pub async fn test_global_proxy(
    State(_srv): State<Arc<Server>>,
    Json(_body): Json<Value>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true }))
}

pub fn format_notify_kinds() -> Vec<Value> {
    apex_notify::kinds()
        .into_iter()
        .filter_map(|kind| {
            let channel = apex_notify::get_channel(kind)?;
            Some(json!({
                "kind": kind,
                "default_rate_per_min": channel.default_rate_per_min(),
                "secret_keys": channel.secret_keys(),
            }))
        })
        .collect()
}

fn app_settings_object(raw: Option<&str>) -> serde_json::Map<String, Value> {
    raw.and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn setting_bool(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(b) => Some(*b),
        Value::String(s) => Some(!(s.eq_ignore_ascii_case("false") || s == "0")),
        Value::Number(n) => Some(n.as_i64().unwrap_or(1) != 0),
        _ => None,
    }
}

fn setting_positive_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(n) => n.as_i64().filter(|n| *n > 0),
        Value::String(s) => s.trim().parse::<i64>().ok().filter(|n| *n > 0),
        _ => None,
    }
}

pub async fn notify_meta(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let raw = srv.db().get_setting("app.settings").await?;
    let app = app_settings_object(raw.as_deref());

    let enabled = match app
        .get(crate::notifier::SETTING_NOTIFY_ENABLED)
        .and_then(setting_bool)
    {
        Some(v) => v,
        None => match srv
            .db()
            .get_setting(crate::notifier::SETTING_NOTIFY_ENABLED)
            .await?
        {
            Some(v) => setting_bool(&Value::String(v)).unwrap_or(true),
            None => true,
        },
    };

    let public_base_url = {
        let from_app = app
            .get(crate::notifier::SETTING_NOTIFY_PUBLIC_BASE_URL)
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if !from_app.is_empty() {
            from_app.to_string()
        } else {
            srv.db()
                .get_setting(crate::notifier::SETTING_NOTIFY_PUBLIC_BASE_URL)
                .await?
                .unwrap_or_default()
                .trim()
                .to_string()
        }
    };

    let digest_minutes = match app
        .get(crate::notifier::SETTING_NOTIFY_DIGEST_MINUTES)
        .and_then(setting_positive_i64)
    {
        Some(v) => v,
        None => srv
            .db()
            .get_setting(crate::notifier::SETTING_NOTIFY_DIGEST_MINUTES)
            .await?
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|n| *n > 0)
            .unwrap_or(i64::from(crate::notifier::NOTIFY_DEFAULT_DIGEST_MINUTES)),
    };

    let stats = srv.db().notification_stats_snapshot().await?;
    ok_json(json!({
        "kinds": format_notify_kinds(),
        "enabled": enabled,
        "public_base_url": public_base_url,
        "digest_interval_min": digest_minutes.to_string(),
        "defaults": { "digest_interval_min": crate::notifier::NOTIFY_DEFAULT_DIGEST_MINUTES },
        "stats": stats,
    }))
}

pub fn format_notify_channels_response(
    channels: Vec<apex_db::notification::NotificationChannel>,
) -> Value {
    let items: Vec<Value> = channels
        .into_iter()
        .map(|ch| {
            let secret_keys: Vec<String> = apex_notify::get_channel(&ch.kind)
                .map(|c| c.secret_keys().into_iter().map(str::to_string).collect())
                .unwrap_or_default();
            let masked = match ch.config.as_object() {
                Some(map) => Value::Object(apex_notify::mask_config(&ch.kind, map)),
                None => json!({}),
            };
            let enabled = ch.is_enabled();
            let mut value = serde_json::to_value(&ch).unwrap_or_else(|_| json!({}));
            if let Some(obj) = value.as_object_mut() {
                obj.insert("config".to_string(), masked);
                obj.insert("enabled".to_string(), json!(enabled));
                obj.insert("secret_keys".to_string(), json!(secret_keys));
            }
            value
        })
        .collect();
    json!({ "channels": items })
}

pub async fn notify_list_channels(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let channels = srv.db().list_notification_channels().await?;
    ok_json(format_notify_channels_response(channels))
}

#[derive(Debug, Default, Deserialize)]
pub struct NotifyChannelInput {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub config: Option<Value>,
    #[serde(default)]
    pub filter: Option<Value>,
    #[serde(default)]
    pub rate_per_min: Option<i32>,
}

pub async fn notify_create_channel(
    State(srv): State<Arc<Server>>,
    Json(input): Json<NotifyChannelInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let name = input.name.unwrap_or_default().trim().to_string();
    if name.is_empty() {
        return Err(ApiError::bad_request("channel name is required"));
    }
    let kind = input.kind.unwrap_or_default().trim().to_string();
    if !apex_notify::valid_kind(&kind) {
        return Err(ApiError::bad_request(
            "unsupported notification channel kind",
        ));
    }
    let mode = input
        .mode
        .unwrap_or_else(|| apex_db::notification::NOTIFY_MODE_REALTIME.to_string());
    if !apex_db::notification::valid_notify_mode(&mode) {
        return Err(ApiError::bad_request(
            "mode must be realtime or digest",
        ));
    }
    let config = input.config.unwrap_or_else(|| json!({}));
    if !config.is_object() {
        return Err(ApiError::bad_request("config must be a JSON object"));
    }
    let filter = input.filter.unwrap_or_else(|| json!({}));
    if !filter.is_object() {
        return Err(ApiError::bad_request("filter must be a JSON object"));
    }
    let default_rate = apex_notify::get_channel(&kind)
        .map(|c| c.default_rate_per_min())
        .unwrap_or(0);
    let rate_per_min = input.rate_per_min.unwrap_or(default_rate);
    if rate_per_min < 0 {
        return Err(ApiError::bad_request(
            "rate limit must not be negative",
        ));
    }
    let ch = apex_db::notification::NotificationChannel {
        id: 0,
        name,
        kind,
        mode,
        config,
        filter,
        enabled: Some(input.enabled.unwrap_or(true)),
        rate_per_min,
        ..Default::default()
    };
    let id = srv.db().save_notification_channel(&ch).await?;
    created_json(json!({ "id": id }))
}

pub async fn notify_update_channel(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(input): Json<NotifyChannelInput>,
) -> ApiResult<Json<Value>> {
    let mut ch = srv.db().notification_channel_by_id(id).await?;
    if let Some(kind) = input.kind {
        let kind = kind.trim();
        if !kind.is_empty() && kind != ch.kind {
            return Err(ApiError::bad_request(
                "channel kind cannot be changed",
            ));
        }
    }
    if let Some(name) = input.name {
        let name = name.trim().to_string();
        if name.is_empty() {
            return Err(ApiError::bad_request("channel name is required"));
        }
        ch.name = name;
    }
    if let Some(mode) = input.mode {
        if !apex_db::notification::valid_notify_mode(&mode) {
            return Err(ApiError::bad_request(
                "mode must be realtime or digest",
            ));
        }
        ch.mode = mode;
    }
    if let Some(enabled) = input.enabled {
        ch.enabled = Some(enabled);
    }
    if let Some(rate) = input.rate_per_min {
        if rate < 0 {
            return Err(ApiError::bad_request(
                "rate limit must not be negative",
            ));
        }
        ch.rate_per_min = rate;
    }
    if let Some(filter) = input.filter {
        if !filter.is_object() {
            return Err(ApiError::bad_request("filter must be a JSON object"));
        }
        ch.filter = filter;
    }
    if let Some(config) = input.config {
        let Some(incoming) = config.as_object() else {
            return Err(ApiError::bad_request("config must be a JSON object"));
        };
        let stored = ch.config.as_object().cloned().unwrap_or_default();
        let merged = apex_notify::prepare_config_update(&ch.kind, &stored, incoming)
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
        ch.config = Value::Object(merged);
    }
    let saved_id = srv.db().save_notification_channel(&ch).await?;
    ok_json(json!({ "id": saved_id }))
}

pub async fn notify_delete_channel(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    srv.db().delete_notification_channel(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn notify_test_channel(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let ch = srv.db().notification_channel_by_id(id).await?;
    let started = std::time::Instant::now();
    srv.notifier
        .test_channel(&ch)
        .await
        .map_err(|e| ApiError::bad_request(format!("test failed: {e}")))?;
    ok_json(json!({
        "ok": true,
        "channel_id": ch.id,
        "kind": ch.kind,
        "latency_ms": started.elapsed().as_millis() as u64,
    }))
}

#[derive(Deserialize, Default, Debug, Clone)]
pub struct NotifyDeliveriesQuery {
    #[serde(default)]
    pub channel_id: Option<i64>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub event_kind: Option<String>,
    #[serde(default)]
    pub page: Option<i64>,
    #[serde(default, alias = "size", alias = "limit")]
    pub page_size: Option<i64>,
}

pub fn resolve_notify_deliveries_query(
    q: &NotifyDeliveriesQuery,
) -> (
    apex_db::notification_delivery::NotificationDeliveryFilter,
    i64,
    i64,
) {
    let filter = apex_db::notification_delivery::NotificationDeliveryFilter {
        channel_id: q.channel_id.unwrap_or(0).max(0),
        state: q.state.as_deref().unwrap_or("").trim().to_string(),
        event_kind: q.event_kind.as_deref().unwrap_or("").trim().to_string(),
    };
    let page = q.page.unwrap_or(1).max(1);
    let page_size = match q.page_size {
        Some(n) if n > 0 => n.min(200),
        _ => 50,
    };
    (filter, page, page_size)
}

pub fn format_notify_deliveries_response(
    items: Vec<apex_db::notification_delivery::NotificationDelivery>,
    total: i64,
    page: i64,
    page_size: i64,
) -> Value {
    json!({
        "deliveries": &items,
        "items": &items,
        "total": total,
        "page": page,
        "page_size": page_size,
    })
}

pub async fn notify_list_deliveries(
    State(srv): State<Arc<Server>>,
    Query(q): Query<NotifyDeliveriesQuery>,
) -> ApiResult<Json<Value>> {
    let (filter, page, page_size) = resolve_notify_deliveries_query(&q);
    let (items, total) = srv
        .db()
        .list_notification_deliveries(&filter, page, page_size)
        .await?;
    ok_json(format_notify_deliveries_response(
        items, total, page, page_size,
    ))
}

pub async fn notify_retry_delivery(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    srv.db().retry_notification_delivery(id).await?;
    ok_json(json!({ "ok": true, "id": id }))
}

pub async fn sync_ss_status(State(_srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    ok_json(json!({ "configured": false }))
}

pub async fn sync_ss_datasource(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .set_setting("sync.scopesentry.datasource", &body.to_string())
        .await?;
    ok_json(json!({ "ok": true }))
}

pub async fn sync_ss_projects(State(_srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    ok_json(json!([]))
}

pub async fn sync_ss_tasks(State(_srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    ok_json(json!([]))
}

pub async fn sync_ss_run(
    State(_srv): State<Arc<Server>>,
    Json(_body): Json<Value>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true }))
}

pub async fn browser_status(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    ok_json(json!({
        "enabled": srv.shared_browser,
        "running": false,
        "lock_timeout_secs": srv.shared_browser_lock_timeout.as_secs(),
    }))
}

pub async fn browser_stream(
    State(srv): State<Arc<Server>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let stream = crate::broadcast::sse_broadcast_stream(srv.broadcaster.subscribe_browser());
    Sse::new(stream).keep_alive(KeepAlive::default())
}

pub async fn browser_start(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    if !srv.shared_browser {
        return Err(ApiError::bad_request("shared browser is disabled"));
    }
    ok_json(json!({ "ok": true, "running": true }))
}

pub async fn browser_control(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    if !srv.shared_browser {
        return Err(ApiError::bad_request("shared browser is disabled"));
    }
    srv.broadcaster.publish_browser("control", body.clone());
    ok_json(json!({ "ok": true }))
}

pub async fn browser_input(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    if !srv.shared_browser {
        return Err(ApiError::bad_request("shared browser is disabled"));
    }
    srv.broadcaster.publish_browser("input", body);
    ok_json(json!({ "ok": true }))
}


#[cfg(test)]
mod tests {
    use super::*;
    use apex_db::logs::DBLog;
    use apex_db::notification::NotificationChannel;
    use apex_db::notification_delivery::NotificationDelivery;
    use chrono::Utc;

    #[test]
    fn stats_engine_mode_uses_persisted_task_state() {
        assert_eq!(stats_engine_mode("running", false, false), "exploring");
        assert_eq!(stats_engine_mode("planning", false, false), "exploring");
        assert_eq!(stats_engine_mode("running", true, false), "paused");
        assert_eq!(stats_engine_mode("running", false, true), "idle");
        assert_eq!(stats_engine_mode("stalled", false, false), "stalled");
        assert_eq!(stats_engine_mode("completed", false, false), "idle");
    }

    #[test]
    fn logs_history_reverse_cursor_and_since_pagination() {
        let now = Utc::now();
        let entries: Vec<crate::logsink::LogEntry> = (1..=6)
            .map(|seq| crate::logsink::LogEntry {
                seq,
                ts: now,
                level: if seq % 2 == 0 { "WARN" } else { "INFO" }.into(),
                msg: format!("line-{seq}"),
                raw: String::new(),
            })
            .collect();

        // Latest page (no `before`): returns last 2 entries (5, 6) with has_more=true.
        let p1 = paginate_log_entries(&entries, None, None, None, 2);
        assert_eq!(p1["has_more"], json!(true));
        let items1 = p1["items"].as_array().unwrap();
        assert_eq!(items1.len(), 2);
        assert_eq!(items1[0]["seq"], json!(5));
        assert_eq!(items1[0]["db_id"], json!(5));
        assert_eq!(items1[0]["text"], json!("line-5"));
        assert_eq!(items1[1]["seq"], json!(6));

        // Reverse cursor `before=5`: returns (3, 4) with has_more=true.
        let p2 = paginate_log_entries(&entries, Some(5), None, None, 2);
        assert_eq!(p2["has_more"], json!(true));
        let items2 = p2["items"].as_array().unwrap();
        assert_eq!(items2[0]["seq"], json!(3));
        assert_eq!(items2[1]["seq"], json!(4));

        // Reverse cursor `before=3`: returns (1, 2) with has_more=false.
        let p3 = paginate_log_entries(&entries, Some(3), None, None, 2);
        assert_eq!(p3["has_more"], json!(false));
        let items3 = p3["items"].as_array().unwrap();
        assert_eq!(items3[0]["seq"], json!(1));
        assert_eq!(items3[1]["seq"], json!(2));

        // Combined `since=2`, `before=6`, and `level=warn`: only seq 4 matches.
        let filtered = paginate_log_entries(&entries, Some(6), Some(2), Some("warn"), 10);
        assert_eq!(filtered["has_more"], json!(false));
        let f_items = filtered["items"].as_array().unwrap();
        assert_eq!(f_items.len(), 1);
        assert_eq!(f_items[0]["seq"], json!(4));
        assert_eq!(f_items[0]["level"], json!("warn"));

        // DBLog pagination mirrors the exact same contract.
        let db_rows: Vec<DBLog> = (10..=14)
            .map(|id| DBLog {
                id,
                created_at: now,
                level: "info".into(),
                tag: "planner".into(),
                text: format!("db-{id}"),
            })
            .collect();
        let db_page = paginate_db_logs(&db_rows, Some(14), None, None, 2);
        assert_eq!(db_page["has_more"], json!(true));
        let db_items = db_page["items"].as_array().unwrap();
        assert_eq!(db_items.len(), 2);
        assert_eq!(db_items[0]["db_id"], json!(12));
        assert_eq!(db_items[0]["tag"], json!("planner"));
        assert_eq!(db_items[1]["db_id"], json!(13));
    }

    #[test]
    fn notify_channels_and_deliveries_filters_and_shapes() {
        let ch = NotificationChannel {
            id: 3,
            name: "Ops Webhook".into(),
            kind: "webhook".into(),
            enabled: Some(true),
            ..Default::default()
        };
        let ch_resp = format_notify_channels_response(vec![ch]);
        assert_eq!(ch_resp["channels"].as_array().unwrap().len(), 1);
        assert_eq!(ch_resp["channels"][0]["id"], json!(3));
        assert_eq!(ch_resp["channels"][0]["enabled"], json!(true));
        assert_eq!(
            ch_resp["channels"][0]["secret_keys"],
            json!(["url", "headers"])
        );

        let masked = format_notify_channels_response(vec![NotificationChannel {
            id: 4,
            name: "Telegram".into(),
            kind: "telegram".into(),
            config: json!({ "bot_token": "123456:super-secret-token", "chat_id": "42" }),
            ..Default::default()
        }]);
        assert_eq!(
            masked["channels"][0]["enabled"],
            json!(true),
            "existing channel rows default to enabled"
        );
        let token = masked["channels"][0]["config"]["bot_token"]
            .as_str()
            .unwrap();
        assert!(token.starts_with("__masked__"), "{token}");
        assert!(!token.contains("super-secret-token"));
        assert_eq!(masked["channels"][0]["config"]["chat_id"], json!("42"));

        let q: NotifyDeliveriesQuery = serde_json::from_value(json!({
            "channel_id": 7,
            "state": " failed ",
            "page": 2,
            "page_size": 25
        }))
        .unwrap();
        let (filter, page, page_size) = resolve_notify_deliveries_query(&q);
        assert_eq!(filter.channel_id, 7);
        assert_eq!(filter.state, "failed");
        assert_eq!(page, 2);
        assert_eq!(page_size, 25);

        // Defaults and bounds.
        let (def_filter, def_page, def_size) = resolve_notify_deliveries_query(
            &NotifyDeliveriesQuery {
                channel_id: Some(-2),
                page: Some(0),
                page_size: Some(999),
                ..Default::default()
            },
        );
        assert_eq!(def_filter.channel_id, 0);
        assert_eq!(def_page, 1);
        assert_eq!(def_size, 200);

        let delivery = NotificationDelivery {
            id: 99,
            channel_id: 7,
            state: "failed".into(),
            channel_name: "Ops Webhook".into(),
            channel_kind: "webhook".into(),
            ..Default::default()
        };
        let del_resp = format_notify_deliveries_response(vec![delivery], 42, 2, 25);
        assert_eq!(del_resp["deliveries"].as_array().unwrap().len(), 1);
        assert_eq!(del_resp["items"].as_array().unwrap().len(), 1);
        assert_eq!(del_resp["deliveries"][0]["id"], json!(99));
        assert_eq!(del_resp["total"], json!(42));
        assert_eq!(del_resp["page"], json!(2));
        assert_eq!(del_resp["page_size"], json!(25));
    }

    #[test]
    fn put_settings_merges_patch_instead_of_replacing_other_keys() {
        let merged = merge_settings_patch(
            Some(r#"{"llm_record":true,"workers":3}"#),
            &json!({"notify_enabled": false, "notify_digest_interval_min": 15}),
        )
        .unwrap();
        assert_eq!(merged["llm_record"], json!(true));
        assert_eq!(merged["workers"], json!(3));
        assert_eq!(merged["notify_enabled"], json!(false));
        assert_eq!(merged["notify_digest_interval_min"], json!(15));

        let fresh = merge_settings_patch(None, &json!({"traffic_capture": true})).unwrap();
        assert_eq!(fresh, json!({"traffic_capture": true}));
        assert!(merge_settings_patch(None, &json!([1, 2])).is_err());
    }

    #[test]
    fn notify_meta_kinds_include_rate_and_secret_metadata() {
        let kinds = format_notify_kinds();
        assert_eq!(kinds.len(), apex_notify::kinds().len());
        let telegram = kinds
            .iter()
            .find(|k| k["kind"] == json!("telegram"))
            .expect("telegram kind present");
        assert_eq!(telegram["default_rate_per_min"], json!(20));
        assert_eq!(telegram["secret_keys"], json!(["bot_token"]));
    }
}

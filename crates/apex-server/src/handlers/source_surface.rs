//! White-box source-surface REST handlers.
//!
//! Pairs the `codeaudit` skill's static route inventory (white-box) with the
//! recorded live traffic surface (black-box) so an agent can prioritize
//! untested code routes (`code_only`) and shadow live endpoints
//! (`traffic_only`).
//!
//! # Routes to register (Coordinator wires these in `router.rs`, Wave 2)
//!
//! ```text
//! POST /api/tasks/{id}/source-routes        -> source_surface::ingest_source_routes
//! GET  /api/tasks/{id}/source-routes        -> source_surface::list_source_routes
//! GET  /api/tasks/{id}/source-surface-diff  -> source_surface::get_source_surface_diff
//! ```
//!
//! All three are `Perm::Authenticated` (mirroring `GET /api/traffic/surface`).
//!
//! # DB interface (`apex_db::source_surface`)
//!
//! These handlers code against the shared contract implemented in
//! `crates/apex-db/src/source_surface.rs`:
//! - `SourceRoute`, `SourceRouteInput`, `SourceSurfaceDiff`, `TrafficSurfacePoint`
//! - `normalize_route_template(&str) -> String`
//! - `correlate_routes_with_traffic(&[SourceRoute], &[TrafficSurfacePoint]) -> SourceSurfaceDiff`
//! - `DB::upsert_source_routes(task_id, repo_name, &[SourceRouteInput])`
//! - `DB::list_source_routes(task_id, limit)`

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::Server;

/// Maximum number of routes accepted in a single ingest batch.
pub const MAX_SOURCE_ROUTES_PER_BATCH: usize = 2000;

/// Default `limit` for listing stored routes when the caller omits it.
pub const DEFAULT_SOURCE_ROUTE_LIMIT: i64 = 100;

#[derive(Deserialize)]
pub struct IngestSourceRoutesBody {
    #[serde(default)]
    pub repo_name: String,
    #[serde(default)]
    pub routes: Vec<IngestRoute>,
}

#[derive(Deserialize)]
pub struct IngestRoute {
    #[serde(default)]
    pub file_path: String,
    #[serde(default)]
    pub line_number: i32,
    #[serde(default)]
    pub http_method: String,
    #[serde(default)]
    pub route_pattern: String,
    #[serde(default)]
    pub handler_symbol: Option<String>,
    #[serde(default)]
    pub auth_middleware: Option<String>,
    #[serde(default)]
    pub params: Vec<String>,
    #[serde(default)]
    pub asset_id: Option<i64>,
}

/// Validates a batch is non-empty and within the bounded limit, returning its size.
pub fn validate_batch_size(count: usize) -> ApiResult<usize> {
    if count == 0 {
        return Err(ApiError::bad_request("routes must not be empty"));
    }
    if count > MAX_SOURCE_ROUTES_PER_BATCH {
        return Err(ApiError::bad_request(format!(
            "too many routes: {count} exceeds the limit of {MAX_SOURCE_ROUTES_PER_BATCH}"
        )));
    }
    Ok(count)
}

/// Sanitizes a source `file_path`: rejects empty values and `..` traversal, and
/// normalizes backslashes to forward slashes.
pub fn sanitize_file_path(raw: &str) -> ApiResult<String> {
    let p = raw.trim();
    if p.is_empty() {
        return Err(ApiError::bad_request("file_path must not be empty"));
    }
    let normalized = p.replace('\\', "/");
    if normalized.split('/').any(|seg| seg == "..") {
        return Err(ApiError::bad_request(
            "file_path must not contain '..' path traversal",
        ));
    }
    Ok(normalized)
}

/// Normalizes an HTTP method token to uppercase after trimming whitespace.
pub fn normalize_http_method(raw: &str) -> String {
    raw.trim().to_ascii_uppercase()
}

/// `POST /api/tasks/{id}/source-routes` — ingest a white-box route inventory.
pub async fn ingest_source_routes(
    State(srv): State<Arc<Server>>,
    Path(task_id): Path<String>,
    Json(body): Json<IngestSourceRoutesBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let task_id = task_id.trim().to_string();
    if task_id.is_empty() {
        return Err(ApiError::bad_request("task id is required"));
    }
    let repo_name = body.repo_name.trim();
    if repo_name.is_empty() {
        return Err(ApiError::bad_request("repo_name is required"));
    }

    let count = validate_batch_size(body.routes.len())?;
    let mut inputs = Vec::with_capacity(count);
    for r in &body.routes {
        let file_path = sanitize_file_path(&r.file_path)?;

        let http_method = normalize_http_method(&r.http_method);
        if http_method.is_empty() {
            return Err(ApiError::bad_request("http_method must not be empty"));
        }

        let route_pattern_raw = r.route_pattern.trim();
        if route_pattern_raw.is_empty() {
            return Err(ApiError::bad_request("route_pattern must not be empty"));
        }
        let normalized_template = apex_db::source_surface::normalize_route_template(route_pattern_raw);

        inputs.push(apex_db::source_surface::SourceRoute {
            task_id: task_id.clone(),
            asset_id: r.asset_id,
            repo_name: repo_name.to_string(),
            file_path,
            line_number: r.line_number,
            http_method,
            route_pattern: route_pattern_raw.to_string(),
            normalized_template,
            handler_symbol: r.handler_symbol.clone().unwrap_or_default(),
            auth_middleware: r.auth_middleware.clone().unwrap_or_default(),
            params_json: json!(r.params),
            ..Default::default()
        });
    }

    let routes = srv.db().upsert_source_routes(&inputs).await?;
    created_json(json!({
        "task_id": task_id,
        "ingested": routes.len(),
        "routes": routes,
    }))
}

#[derive(Deserialize, Default)]
pub struct SourceRoutesQuery {
    #[serde(default)]
    pub limit: Option<i64>,
}

/// `GET /api/tasks/{id}/source-routes` — list stored routes for a task.
pub async fn list_source_routes(
    State(srv): State<Arc<Server>>,
    Path(task_id): Path<String>,
    Query(q): Query<SourceRoutesQuery>,
) -> ApiResult<Json<Value>> {
    let limit = q.limit.unwrap_or(DEFAULT_SOURCE_ROUTE_LIMIT);
    let routes = srv.db().list_source_routes(&task_id, limit).await?;
    ok_json(json!({ "task_id": task_id, "count": routes.len(), "routes": routes }))
}

#[derive(Deserialize, Default)]
pub struct SourceSurfaceDiffQuery {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub limit: Option<usize>,
}

/// `GET /api/tasks/{id}/source-surface-diff?host=&limit=` — correlate stored
/// white-box routes against the recorded live traffic surface for `host`.
pub async fn get_source_surface_diff(
    State(srv): State<Arc<Server>>,
    Path(task_id): Path<String>,
    Query(q): Query<SourceSurfaceDiffQuery>,
) -> ApiResult<Json<Value>> {
    let host = q.host.trim();
    if host.is_empty() {
        return Err(ApiError::bad_request("host is required"));
    }

    let routes = srv
        .db()
        .list_source_routes(&task_id, MAX_SOURCE_ROUTES_PER_BATCH as i64)
        .await?;

    let endpoints = match srv.mgr.traffic() {
        Some(tr) => tr
            .traffic_surface(host, q.limit.unwrap_or(100))
            .map_err(|e| ApiError::internal(e.to_string()))?,
        None => Vec::new(),
    };
    let traffic: Vec<apex_db::source_surface::TrafficSurfaceEndpoint> = endpoints
        .iter()
        .map(|e| apex_db::source_surface::TrafficSurfaceEndpoint {
            host: e.host.clone(),
            method: e.method.clone(),
            url_template: e.url_template.clone(),
            count: e.count,
            statuses: e.statuses.clone(),
            sample_ids: e.sample_ids.clone(),
            last_ts: e.last_ts,
        })
        .collect();

    let diff = apex_db::source_surface::correlate_routes_with_traffic(&routes, &traffic);

    ok_json(json!({
        "task_id": task_id,
        "host": host,
        "coverage_ratio": diff.coverage_ratio,
        "matched": diff.matched,
        "code_only": diff.code_only,
        "traffic_only": diff.traffic_only,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_size_validation_rejects_empty_and_oversized() {
        assert!(validate_batch_size(0).is_err());
        assert_eq!(validate_batch_size(1).unwrap(), 1);
        assert_eq!(validate_batch_size(2000).unwrap(), 2000);

        let err = validate_batch_size(2001).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn path_traversal_is_rejected() {
        assert!(sanitize_file_path("../etc/passwd").is_err());
        assert!(sanitize_file_path("src/../../main.rs").is_err());
        assert!(sanitize_file_path("src\\..\\main.rs").is_err());
        assert!(sanitize_file_path("   ").is_err());

        assert_eq!(sanitize_file_path("src/main.rs").unwrap(), "src/main.rs");
        assert_eq!(
            sanitize_file_path("src\\handlers\\main.rs").unwrap(),
            "src/handlers/main.rs"
        );
    }

    #[test]
    fn method_normalization_uppercases_and_trims() {
        assert_eq!(normalize_http_method("get"), "GET");
        assert_eq!(normalize_http_method("  post "), "POST");
        assert_eq!(normalize_http_method("DeLeTe"), "DELETE");
        assert_eq!(normalize_http_method("options"), "OPTIONS");
    }
}

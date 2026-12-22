use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::Json;
use serde_json::{json, Value};

use crate::error::{ok_json, ApiError, ApiResult};
use crate::Server;

fn control_base() -> String {
    std::env::var("APEX_VPN_CONTROL_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("ARTEX_VPN_CONTROL_URL").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_default()
}

fn api_key() -> String {
    std::env::var("APEX_VPN_APIKEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("ARTEX_VPN_APIKEY").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_default()
}

const VPN_COUNTRIES: &[&str] = &[
    "Australia", "Austria", "Belgium", "Brazil", "Bulgaria", "Canada", "Chile",
    "Colombia", "Croatia", "Czech Republic", "Denmark", "Estonia", "Finland",
    "France", "Germany", "Greece", "Hong Kong", "Hungary", "Indonesia", "Ireland",
    "Israel", "Italy", "Japan", "Malaysia", "Mexico", "Netherlands", "New Zealand",
    "Norway", "Philippines", "Poland", "Portugal", "Romania", "Serbia", "Singapore",
    "Slovakia", "Slovenia", "South Africa", "Spain", "Sweden", "Switzerland",
    "Thailand", "Turkey", "UK", "USA", "Ukraine",
];

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

async fn get_public_ip(base: &str, key: &str) -> Result<(String, String, String), String> {
    let mut req = client().get(format!("{base}/v1/publicip/ip"));
    if !key.is_empty() {
        req = req.header("X-API-Key", key);
    }
    let resp = req.send().await.map_err(|_| "control server unreachable".to_string())?;
    if !resp.status().is_success() {
        return Err("control server error".to_string());
    }
    let v: Value = resp.json().await.map_err(|_| "bad control response".to_string())?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    Ok((s("public_ip"), s("country"), s("city")))
}

async fn put_control(base: &str, key: &str, path: &str, payload: Value) -> Result<(), String> {
    let mut req = client().put(format!("{base}{path}")).json(&payload);
    if !key.is_empty() {
        req = req.header("X-API-Key", key);
    }
    let resp = req.send().await.map_err(|_| "control server unreachable".to_string())?;
    if !resp.status().is_success() {
        return Err("control server rejected the change".to_string());
    }
    Ok(())
}

pub async fn vpn_status(State(_srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let base = control_base();
    if base.is_empty() {
        return ok_json(json!({ "enabled": false }));
    }
    match get_public_ip(&base, &api_key()).await {
        Err(e) => ok_json(json!({ "enabled": true, "connected": false, "error": e })),
        Ok((ip, country, city)) => ok_json(json!({
            "enabled": true,
            "connected": true,
            "provider": "mullvad",
            "exitIP": ip,
            "country": country,
            "city": city,
        })),
    }
}

pub async fn vpn_locations(State(_srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    if control_base().is_empty() {
        return ok_json(json!({ "enabled": false, "countries": [] }));
    }
    ok_json(json!({ "enabled": true, "countries": VPN_COUNTRIES }))
}

pub async fn vpn_connect(State(_srv): State<Arc<Server>>, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let base = control_base();
    if base.is_empty() {
        return Err(ApiError::bad_request("vpn control not configured"));
    }
    let key = api_key();
    let country = body.get("country").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if !country.is_empty() {
        let sel = json!({"provider": {"server_selection": {"countries": [country]}}});
        if let Err(e) = put_control(&base, &key, "/v1/vpn/settings", sel).await {
            return Err(ApiError::internal(e));
        }
    }
    if let Err(e) = put_control(&base, &key, "/v1/vpn/status", json!({"status": "running"})).await {
        return Err(ApiError::internal(e));
    }
    ok_json(json!({ "ok": true }))
}

pub async fn vpn_disconnect(State(_srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let base = control_base();
    if base.is_empty() {
        return Err(ApiError::bad_request("vpn control not configured"));
    }
    if let Err(e) = put_control(&base, &api_key(), "/v1/vpn/status", json!({"status": "stopped"})).await {
        return Err(ApiError::internal(e));
    }
    ok_json(json!({ "ok": true }))
}

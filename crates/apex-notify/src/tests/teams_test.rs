use std::sync::{Arc, Mutex};

use serde_json::{Map, Value};

use crate::channel::{cfg_string, CallContext, Channel, ConfigMap};
use crate::teams::{add_test_teams_host, remove_test_teams_host, teams_card, TeamsChannel};
use crate::tests::helpers::{batch_msg, single_msg, HttpResp, TestHttpServer};
use crate::KIND_TEAMS;

static TEAMS_TEST_LOCK: Mutex<()> = Mutex::new(());

struct TeamsHostGuard(String);
impl Drop for TeamsHostGuard {
    fn drop(&mut self) {
        remove_test_teams_host(&self.0);
    }
}

fn with_teams_host(host: &str) -> TeamsHostGuard {
    add_test_teams_host(host);
    TeamsHostGuard(host.to_string())
}

fn valid_teams_url() -> &'static str {
    "https://org123.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/wf123/triggers/manual/paths/invoke?api-version=1&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=secretSigToken"
}

fn cfg(url: &str) -> ConfigMap {
    let mut m = Map::new();
    m.insert("webhook".to_string(), Value::String(url.to_string()));
    m
}

#[test]
fn test_teams_validate_accepts_valid_and_rejects_bad() {
    let ch = TeamsChannel;
    assert_eq!(ch.kind(), KIND_TEAMS);
    assert!(ch.validate(&cfg(valid_teams_url())).is_ok());

    let prefixed_path = "https://org123.00.environment.api.powerplatform.com/powerautomate/automations/direct/cu/08/workflows/wf123/triggers/manual/paths/invoke?api-version=1&sp=x&sv=1.0&sig=abc";
    assert!(ch.validate(&cfg(prefixed_path)).is_ok());

    for bad in [
        "",
        "https://old.webhook.office.com/webhookb2/abc",
        "https://prod-00.westus.logic.azure.com/workflows/abc/triggers/manual/paths/invoke?api-version=1&sig=x",
        "https://evil.example.com/powerautomate/automations/direct/workflows/wf123/triggers/manual/paths/invoke?sig=abc",
        "http://org123.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/wf123/triggers/manual/paths/invoke?sig=abc",
        "https://org123.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/wf123/triggers/manual/paths/invoke?api-version=1",
        "https://org123.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/wf123/triggers/manual/paths/invoke?sig=abc&extra=1",
    ] {
        let err = ch.validate(&cfg(bad)).unwrap_err();
        assert!(!err.contains("secretSigToken"), "secret leaked in {err}");
    }
}

#[test]
fn test_teams_card_uses_adaptive_text_runs_and_shrinks() {
    let mut msg = single_msg();
    msg.items[0].summary = "A".repeat(40_000);
    let (card, kept) = teams_card(&msg);
    assert_eq!(kept, 1);
    assert_eq!(card["type"], "AdaptiveCard");
    let raw = serde_json::to_vec(&card).unwrap();
    assert!(raw.len() <= 24 * 1024, "card too large: {}", raw.len());

    let digest = batch_msg(3);
    let (_dcard, dkept) = teams_card(&digest);
    assert_eq!(dkept, 3);
}

#[test]
fn test_teams_send_posts_adaptive_card() {
    let _lock = TEAMS_TEST_LOCK.lock().unwrap();
    let captured: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_ref = Arc::clone(&captured);
    let srv = TestHttpServer::start(move |req| {
        let body: Value = serde_json::from_slice(&req.raw_body).unwrap();
        captured_ref.lock().unwrap().push(body);
        HttpResp::json(202, "")
    });
    let host_port = srv.url.trim_start_matches("http://");
    let host = host_port.split(':').next().unwrap();
    let _g = with_teams_host(host);

    let url = format!(
        "http://{}/powerautomate/automations/direct/workflows/wf1/triggers/manual/paths/invoke?api-version=1&sig=test",
        host_port
    );
    let c = cfg(&url);
    assert_eq!(cfg_string(&c, "webhook"), url);
    let kept = TeamsChannel
        .send(&CallContext::background(), &c, &single_msg())
        .expect("teams send should succeed");
    assert_eq!(kept, 1);

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    let body = &reqs[0];
    assert_eq!(body["type"], "message");
    assert_eq!(
        body["attachments"][0]["contentType"],
        "application/vnd.microsoft.card.adaptive"
    );
}

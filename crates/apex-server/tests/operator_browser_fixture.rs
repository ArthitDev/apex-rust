//! Opt-in real-router fixture for manually exercising the operator reply UI.
//!
//! Run only inside a disposable, isolated Docker test container whose parent
//! publishes container port 18789 on host loopback only. The container must set
//! `APEX_OPERATOR_BROWSER_FIXTURE=1` and
//! `APEX_OPERATOR_BROWSER_FIXTURE_CONTAINER=1`, plus
//! `APEX_OPERATOR_BROWSER_FIXTURE_PASSWORD` and `APEX_SETUP_TOKEN`. The normal
//! `APEX_TEST_DATABASE_URL` must point at a role allowed to create databases.
//!
//! The fixture initializes the disposable database through the real public
//! `/api/auth/init` route. The browser then authenticates through
//! `POST /api/auth/login` with `{"username":"APEX","password":"<configured password>"}`
//! and uses the returned `token` as `Authorization: Bearer <token>` (or the
//! normal dashboard login flow). No credential or token is printed.
//!
//! Exact invocation inside the isolated container:
//! `cargo test -p apex-server --test operator_browser_fixture -- --ignored --exact serve_operator_browser_fixture --nocapture`
//!
//! The task and paused intent are synthetic. This fixture does not start the
//! scheduler, agent runtime, target traffic, or provider calls.

use std::sync::Arc;

use apex_db::testpg::TestDb;
use apex_server::manager::Manager;
use apex_server::{Server, ServerOptions};
use axum::body::Body;
use http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;

const FIXTURE_OPT_IN: &str = "APEX_OPERATOR_BROWSER_FIXTURE";
const CONTAINER_OPT_IN: &str = "APEX_OPERATOR_BROWSER_FIXTURE_CONTAINER";
const PASSWORD_ENV: &str = "APEX_OPERATOR_BROWSER_FIXTURE_PASSWORD";
const SETUP_TOKEN_ENV: &str = "APEX_SETUP_TOKEN";
const LISTEN_ADDR: &str = "0.0.0.0:18789";

fn required_env(name: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| panic!("required fixture environment variable {name} is missing"))
}

async fn fixture_server(t: &TestDb) -> (Arc<Server>, std::path::PathBuf) {
    t.init_secrets().await.unwrap();
    let dir = std::env::temp_dir().join(format!(
        "apex-operator-browser-fixture-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mgr = Manager::from_db(Arc::new(t.db.clone()), &dir, "");
    let srv = Server::new(
        mgr,
        dir.join("skills"),
        dir.join("data"),
        dir.join("keys"),
        ServerOptions::default(),
    )
    .await
    .unwrap();
    (srv, dir)
}

async fn seed_paused_task(srv: &Server) -> (i64, i64) {
    let task = srv
        .db()
        .create_task_with_options("synthetic operator browser fixture", "", Default::default())
        .await
        .unwrap();
    srv.db().set_paused(task.id, true).await.unwrap();
    let intent_id = srv
        .db()
        .exploration(task.exploration_id)
        .add_node(
            apex_db::constants::KIND_INTENT,
            &json!({ "description": "synthetic paused worker for operator reply UI" }),
            0,
            "paused",
            "test",
            &[],
        )
        .await
        .unwrap();
    (task.id, intent_id)
}

async fn initialize_auth_through_router(srv: &Arc<Server>, password: &str, setup_token: &str) {
    let request = Request::builder()
        .method("POST")
        .uri("/api/auth/init")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"username":"APEX", "password":password, "setup_token":setup_token})
                .to_string(),
        ))
        .unwrap();
    let response = srv.handler().oneshot(request).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "fixture auth initialization failed (response body intentionally omitted)"
    );
}

#[tokio::test]
#[ignore = "manual browser fixture; run only in an isolated opted-in Docker test container"]
async fn serve_operator_browser_fixture() {
    assert_eq!(required_env(FIXTURE_OPT_IN), "1", "fixture opt-in required");
    assert_eq!(
        required_env(CONTAINER_OPT_IN),
        "1",
        "explicit isolated-container opt-in required"
    );
    assert!(
        std::path::Path::new("/.dockerenv").is_file(),
        "fixture must run inside a Docker container"
    );
    let password = required_env(PASSWORD_ENV);
    let setup_token = required_env(SETUP_TOKEN_ENV);

    let t = apex_db::require_pg!();
    let (srv, _temp_dir) = fixture_server(&t).await;
    let (task_id, intent_id) = seed_paused_task(&srv).await;
    initialize_auth_through_router(&srv, &password, &setup_token).await;

    let listener = tokio::net::TcpListener::bind(LISTEN_ADDR)
        .await
        .expect("could not bind the fixture listener");
    println!("APEX_OPERATOR_BROWSER_FIXTURE_READY task_id={task_id} intent_id={intent_id}");
    axum::serve(listener, srv.handler())
        .await
        .expect("fixture HTTP server stopped unexpectedly");
}

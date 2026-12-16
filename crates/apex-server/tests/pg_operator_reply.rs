//! PostgreSQL-backed operator replies to paused intents. These tests exercise
//! the real message handler and require `APEX_TEST_DATABASE_URL`.

use std::sync::Arc;

use apex_db::testpg::TestDb;
use apex_server::manager::Manager;
use apex_server::{Server, ServerOptions};
use axum::Json;
use axum::extract::{Path, State};
use serde_json::{Value, json};

async fn server(t: &TestDb) -> Arc<Server> {
    t.init_secrets().await.unwrap();
    let dir = std::env::temp_dir().join(format!(
        "apex-test-operator-reply-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mgr = Manager::from_db(Arc::new(t.db.clone()), &dir, "");
    Server::new(
        mgr,
        dir.join("skills"),
        dir.join("data"),
        dir.join("keys"),
        ServerOptions::default(),
    )
    .await
    .unwrap()
}

async fn task_with_paused_intent(srv: &Server, task_paused: bool, state: &str) -> (i64, i64) {
    let task = srv
        .db()
        .create_task_with_options("synthetic operator reply fixture", "", Default::default())
        .await
        .unwrap();
    if task_paused {
        srv.db().set_paused(task.id, true).await.unwrap();
    }
    let intent_id = srv
        .db()
        .exploration(task.exploration_id)
        .add_node(
            apex_db::constants::KIND_INTENT,
            &json!({ "description": "synthetic draft; no agent execution" }),
            0,
            state,
            "test",
            &[],
        )
        .await
        .unwrap();
    (task.id, intent_id)
}

async fn send(
    srv: Arc<Server>,
    task_id: i64,
    intent_id: i64,
    message: &str,
    request_id: &str,
) -> Result<Json<Value>, apex_server::error::ApiError> {
    apex_server::handlers::tasks::send_worker_message(
        State(srv),
        Path((task_id, intent_id)),
        Json(apex_server::handlers::tasks::WorkerMessageBody {
            message: message.to_string(),
            request_id: request_id.to_string(),
        }),
    )
    .await
}

async fn user_message_count(
    srv: &Server,
    task_id: i64,
    intent_id: i64,
    message: &str,
    request_id: &str,
) -> i64 {
    let task = srv.db().get_task(task_id).await.unwrap().unwrap();
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM activity \
         WHERE exploration_id=$1 AND node_id=$2 AND kind='user' \
           AND summary=$3 AND metadata->>'request_id'=$4",
    )
    .bind(task.exploration_id)
    .bind(intent_id)
    .bind(message)
    .bind(request_id)
    .fetch_one(&srv.db().pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn concurrent_first_replies_to_paused_worker_leave_parent_unpaused() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let (task, intent) = task_with_paused_intent(&srv, false, "paused").await;
    let (a, b) = tokio::join!(
        send(srv.clone(), task, intent, "draft", "same-id"),
        send(srv.clone(), task, intent, "draft", "same-id"),
    );
    for result in [a, b] {
        assert_eq!(result.unwrap()["state"], "paused");
    }
    assert_eq!(
        user_message_count(&srv, task, intent, "draft", "same-id").await,
        1
    );
    assert!(!srv.db().get_task(task).await.unwrap().unwrap().paused);
}

#[tokio::test]
async fn paused_intent_accepts_reply_once_and_stays_paused() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let (task_id, intent_id) = task_with_paused_intent(&srv, true, "paused").await;
    let message = "synthetic draft reply";
    let request_id = "operator-reply-once";

    let accepted = send(srv.clone(), task_id, intent_id, message, request_id)
        .await
        .expect("paused intent should accept operator reply");
    assert_eq!(accepted["accepted"], true);
    assert_eq!(accepted["request_id"], request_id);

    // A retry, including an overlapping request, must not create another turn.
    let retry = send(srv.clone(), task_id, intent_id, message, request_id).await;
    assert!(
        retry.is_ok(),
        "identical request_id retry should be accepted"
    );
    let (left, right) = tokio::join!(
        send(srv.clone(), task_id, intent_id, message, request_id),
        send(srv.clone(), task_id, intent_id, message, request_id),
    );
    assert!(
        left.is_ok(),
        "first concurrent duplicate should be accepted"
    );
    assert!(
        right.is_ok(),
        "second concurrent duplicate should be accepted"
    );
    assert_eq!(
        user_message_count(&srv, task_id, intent_id, message, request_id).await,
        1
    );

    let conflict = send(
        srv.clone(),
        task_id,
        intent_id,
        "different synthetic reply",
        request_id,
    )
    .await;
    assert!(
        conflict.is_err(),
        "same request_id with different content must fail"
    );
    assert_eq!(
        user_message_count(&srv, task_id, intent_id, message, request_id).await,
        1
    );

    let task = srv.db().get_task(task_id).await.unwrap().unwrap();
    assert!(task.paused, "operator reply must not resume the task");
    let intent = srv
        .db()
        .exploration(task.exploration_id)
        .get_node(intent_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        intent.state, "paused",
        "operator reply must leave intent paused"
    );
}

#[tokio::test]
async fn paused_intent_rejects_cross_task_and_terminal_replies() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let (_, intent_id) = task_with_paused_intent(&srv, true, "paused").await;
    let (other_task_id, _) = task_with_paused_intent(&srv, true, "paused").await;

    assert!(
        send(
            srv.clone(),
            other_task_id,
            intent_id,
            "synthetic",
            "cross-task"
        )
        .await
        .is_err(),
        "an intent from another task must not receive a reply"
    );

    let (terminal_task_id, terminal_intent_id) = task_with_paused_intent(&srv, true, "done").await;
    assert!(
        send(
            srv.clone(),
            terminal_task_id,
            terminal_intent_id,
            "synthetic",
            "terminal-intent",
        )
        .await
        .is_err(),
        "a terminal intent must reject replies"
    );

    let (terminal_task_id, live_intent_id) = task_with_paused_intent(&srv, true, "paused").await;
    srv.db().set_status(terminal_task_id, "done").await.unwrap();
    assert!(
        send(
            srv,
            terminal_task_id,
            live_intent_id,
            "synthetic",
            "terminal-task",
        )
        .await
        .is_err(),
        "a terminal task must reject replies"
    );
}

#[tokio::test]
async fn paused_reply_retry_is_rejected_after_task_and_intent_resume() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let (task_id, intent_id) = task_with_paused_intent(&srv, true, "paused").await;
    let message = "synthetic paused reply";
    let request_id = "paused-reply-then-resumed";

    assert!(send(srv.clone(), task_id, intent_id, message, request_id)
        .await
        .is_ok());

    // The same request id must not turn a stale paused reply into a new running
    // worker delivery after the task resumes.
    srv.db().set_paused(task_id, false).await.unwrap();
    let task = srv.db().get_task(task_id).await.unwrap().unwrap();
    srv.db()
        .exploration(task.exploration_id)
        .set_intent_state(intent_id, "running")
        .await
        .unwrap();

    assert!(send(srv.clone(), task_id, intent_id, message, request_id)
        .await
        .is_err());
    assert_eq!(
        user_message_count(&srv, task_id, intent_id, message, request_id).await,
        1
    );
}

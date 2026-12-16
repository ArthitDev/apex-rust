//! Real PostgreSQL integration tests for the live server-backed agent tools
//! wired in `crates/apex-server/src/agent_tools_extra.rs` and `agent_tools.rs`.
//!
//! Skips cleanly when `APEX_TEST_DATABASE_URL` is unset. Each test gets an
//! isolated database via [`TestDb`] (`apex_test_<random>`) that is dropped on
//! completion.

use std::sync::Arc;
use std::time::Duration;

use apex_db::constants::{KIND_FACT, KIND_FINDING, REL_DERIVED_FROM};
use apex_db::testpg::TestDb;
use apex_server::agent_tools::{PlanState, ToolCtx, conversation_role_tools, role_tools};
use apex_server::manager::Manager;
use apex_server::task_runtime::TaskHandle;
use apex_server::tool_registry::RunScope;
use apex_server::{Server, ServerOptions};
use apex_support::harness::CoreTool;
use apex_support::llm::Context;
use serde_json::{Value, json};
use tempfile::TempDir;

async fn server(t: &TestDb) -> (Arc<Server>, TempDir) {
    t.init_secrets().await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mgr = Manager::from_db(Arc::new(t.db.clone()), dir.path(), "");
    let srv = Server::new(
        mgr,
        dir.path().join("skills"),
        dir.path().join("data"),
        dir.path().join("keys"),
        ServerOptions::default(),
    )
    .await
    .unwrap();
    (srv, dir)
}

fn ctx_for_task(srv: &Arc<Server>, task: &apex_db::tasks::Task, run_dir: &TempDir) -> ToolCtx {
    ToolCtx {
        env: srv.agent_env.get().cloned().unwrap(),
        task_id: task.id,
        exp_id: task.exploration_id,
        intent_id: 0,
        worker: format!("worker#{}", task.id),
        handle: TaskHandle::new(task.id),
        plan: Arc::new(PlanState::default()),
        run_dir: run_dir.path().to_path_buf(),
    }
}

fn no_task_ctx(srv: &Arc<Server>, run_dir: &TempDir) -> ToolCtx {
    ToolCtx {
        env: srv.agent_env.get().cloned().unwrap(),
        task_id: 0,
        exp_id: 0,
        intent_id: 0,
        worker: "worker#none".into(),
        handle: TaskHandle::new(0),
        plan: Arc::new(PlanState::default()),
        run_dir: run_dir.path().to_path_buf(),
    }
}

async fn resolved_role_tools(
    srv: &Arc<Server>,
    role: &str,
    c: &ToolCtx,
) -> Vec<Arc<dyn CoreTool>> {
    let reg = srv.tools.get().cloned().expect("tool registry");
    let scope = RunScope {
        agent_key: role.to_string(),
        task_id: c.task_id,
        exploration_id: c.exp_id,
        intent_id: c.intent_id,
        session_id: format!("sess-{role}-{}", c.task_id),
    };
    reg.resolve(&scope, role_tools(role, c)).await
}

fn find(tools: &[Arc<dyn CoreTool>], name: &str) -> Arc<dyn CoreTool> {
    tools
        .iter()
        .find(|t| t.name() == name)
        .unwrap_or_else(|| panic!("tool {name} missing"))
        .clone()
}

fn parse_json(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|e| panic!("expected JSON output, got {raw:?}: {e}"))
}

#[tokio::test]
async fn insert_assets_and_list_assets_enforce_intercept_gate_and_task_filtering() {
    let t = apex_db::require_pg!();
    let (srv, _srv_dir) = server(&t).await;
    let run_dir = tempfile::tempdir().unwrap();

    let task_a = srv
        .mgr
        .db
        .create_task_with_options("assets-a", "discover corp", Default::default())
        .await
        .unwrap();
    let task_b = srv
        .mgr
        .db
        .create_task_with_options("assets-b", "discover other", Default::default())
        .await
        .unwrap();

    // Global suffix block rule + task_a block rule + task_a whitelist
    // (corp.example suffix plus one explicit allow for a globally blocked host).
    srv.mgr
        .db
        .create_asset_intercept_rule("domain_suffix", "blocked.example", "global block", true)
        .await
        .unwrap();
    srv.mgr
        .db
        .assets()
        .create_task_intercept_rule_with_expiry(
            task_a.id,
            "block",
            "exact_domain",
            "secret.corp.example",
            "task-a block",
            true,
            None,
        )
        .await
        .unwrap();
    srv.mgr
        .db
        .assets()
        .create_task_intercept_rule_with_expiry(
            task_a.id,
            "allow",
            "domain_suffix",
            "corp.example",
            "task-a scope whitelist",
            true,
            None,
        )
        .await
        .unwrap();
    srv.mgr
        .db
        .assets()
        .create_task_intercept_rule_with_expiry(
            task_a.id,
            "allow",
            "exact_domain",
            "allowed.blocked.example",
            "explicit allow for globally blocked host",
            true,
            None,
        )
        .await
        .unwrap();

    let c_a = ctx_for_task(&srv, &task_a, &run_dir);
    let c_b = ctx_for_task(&srv, &task_b, &run_dir);
    let worker_a = resolved_role_tools(&srv, "worker", &c_a).await;
    let worker_b = resolved_role_tools(&srv, "worker", &c_b).await;
    let planner_a = resolved_role_tools(&srv, "planner", &c_a).await;
    let ctx = Context::background();

    let insert_a = find(&worker_a, "insert_assets");
    let list_a = find(&planner_a, "list_assets");

    // Empty/missing assets array fails.
    let err = insert_a.execute(&ctx, json!({})).await.unwrap_err();
    assert!(err.contains("assets array is required"), "{err}");

    // Empty unconditional list_assets query fails.
    let err = list_a.execute(&ctx, json!({})).await.unwrap_err();
    assert!(err.contains("must not be empty"), "{err}");

    // Insert mixed asset types plus blocked & unsupported items in one batch.
    let res = insert_a
        .execute(
            &ctx,
            json!({
                "assets": [
                    { "type": "root_domain", "domain": "corp.example" },
                    { "type": "subdomain", "domain": "api.corp.example" },
                    {
                        "type": "ip",
                        "ip": "203.0.113.10",
                        "bound_domains": ["api.corp.example"],
                        "open_ports": [{ "port": 443, "service": "https" }]
                    },
                    {
                        "type": "http_service",
                        "url": "https://api.corp.example:8443",
                        "ip": "203.0.113.10",
                        "status_code": 200,
                        "page_title": "Corp API",
                        "technologies": ["nginx"]
                    },
                    {
                        "type": "other_service",
                        "domain": "db.corp.example",
                        "ip": "203.0.113.11",
                        "port": 5432,
                        "service_name": "postgres"
                    },
                    {
                        "type": "endpoint",
                        "url": "https://api.corp.example:8443/v1/users",
                        "ip": "203.0.113.10",
                        "service_name": "GET"
                    },
                    { "type": "subdomain", "domain": "outside.example" },
                    { "type": "subdomain", "domain": "allowed.blocked.example" },
                    { "type": "subdomain", "domain": "denied.blocked.example" },
                    { "type": "subdomain", "domain": "secret.corp.example" },
                    { "type": "unsupported_kind", "domain": "bad.corp.example" }
                ]
            }),
        )
        .await
        .unwrap();
    let v = parse_json(&res);
    let results = v["results"].as_array().unwrap();
    let errors = v["errors"].as_array().unwrap();
    assert_eq!(results.len(), 6, "expected 6 inserted assets: {v}");
    assert_eq!(errors.len(), 5, "expected 5 errors: {v}");

    let err_at = |idx: usize| -> &str {
        errors
            .iter()
            .find(|e| e["index"] == idx)
            .and_then(|e| e["error"].as_str())
            .unwrap_or("")
    };
    assert!(
        err_at(6).contains("allowed (whitelist) scope"),
        "task whitelist rejection missing: {errors:?}"
    );
    assert!(
        err_at(7).contains("blocked by intercept rule")
            && err_at(7).contains("global block"),
        "global block must take precedence over allow rule: {errors:?}"
    );
    assert!(
        err_at(8).contains("blocked by intercept rule")
            && err_at(8).contains("global block"),
        "global suffix block missing: {errors:?}"
    );
    assert!(
        err_at(9).contains("blocked by intercept rule"),
        "task block missing: {errors:?}"
    );
    assert!(
        err_at(10).contains("unsupported asset type"),
        "unsupported type error missing: {errors:?}"
    );

    let inserted_sub_id = results
        .iter()
        .find(|r| r["index"] == 1)
        .and_then(|r| r["id"].as_i64())
        .unwrap();
    let inserted_http_id = results
        .iter()
        .find(|r| r["index"] == 3)
        .and_then(|r| r["id"].as_i64())
        .unwrap();

    // Task B can still insert secret.corp.example (task_a's block rule is task-scoped)
    // and inserts its own isolated asset.
    let insert_b = find(&worker_b, "insert_assets");
    let res_b = insert_b
        .execute(
            &ctx,
            json!({
                "assets": [
                    { "type": "subdomain", "domain": "only-b.example" },
                    { "type": "subdomain", "domain": "secret.corp.example" }
                ]
            }),
        )
        .await
        .unwrap();
    let vb = parse_json(&res_b);
    assert_eq!(vb["results"].as_array().unwrap().len(), 2, "{vb}");
    assert_eq!(vb["errors"].as_array().unwrap().len(), 0, "{vb}");

    // list_assets filtered by task_id isolates task_a from task_b's unique asset.
    let listed_a = parse_json(
        &list_a
            .execute(&ctx, json!({ "task_id": task_a.id, "limit": 50 }))
            .await
            .unwrap(),
    );
    // 6 inserted assets plus root/ip/subdomain assets auto-derived by the
    // asset graph upserts (corp.example, db.corp.example, 203.0.113.11).
    assert_eq!(listed_a["total"], 8, "{listed_a}");
    let domains_a: Vec<&str> = listed_a["assets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["domain"].as_str())
        .collect();
    assert!(domains_a.contains(&"api.corp.example"), "{domains_a:?}");
    assert!(!domains_a.contains(&"only-b.example"), "{domains_a:?}");
    assert!(!domains_a.contains(&"outside.example"), "{domains_a:?}");
    assert!(!domains_a.contains(&"allowed.blocked.example"), "{domains_a:?}");
    assert!(!domains_a.contains(&"secret.corp.example"), "{domains_a:?}");

    // Filter by task_id + type (http_service is stored as type "service").
    let services = parse_json(
        &list_a
            .execute(&ctx, json!({ "task_id": task_a.id, "type": "service" }))
            .await
            .unwrap(),
    );
    assert_eq!(services["total"], 2, "{services}");
    assert!(
        services["assets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["id"] == inserted_http_id),
        "{services}"
    );

    // Filter by id and ids.
    let by_id = parse_json(
        &list_a
            .execute(&ctx, json!({ "id": inserted_sub_id }))
            .await
            .unwrap(),
    );
    assert_eq!(by_id["count"], 1);
    assert_eq!(by_id["assets"][0]["domain"], "api.corp.example");

    let by_ids = parse_json(
        &list_a
            .execute(&ctx, json!({ "ids": [inserted_sub_id, inserted_http_id] }))
            .await
            .unwrap(),
    );
    assert_eq!(by_ids["count"], 2);

    // Filter by DSL + task_id.
    let by_dsl = parse_json(
        &list_a
            .execute(
                &ctx,
                json!({ "dsl": "domain=\"api.corp.example\" AND status_code=200", "task_id": task_a.id }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(by_dsl["total"], 1, "{by_dsl}");
    assert_eq!(by_dsl["assets"][0]["id"], inserted_http_id);
}

#[tokio::test]
async fn task_brief_get_intent_context_and_lease_status_reflect_seeded_graph_and_guard() {
    let t = apex_db::require_pg!();
    let (srv, _srv_dir) = server(&t).await;
    let run_dir = tempfile::tempdir().unwrap();

    // Missing exploration graph errors cleanly.
    let no_task = no_task_ctx(&srv, &run_dir);
    let worker_none = role_tools("worker", &no_task);
    let ctx = Context::background();
    let err = find(&worker_none, "task_brief")
        .execute(&ctx, json!({}))
        .await
        .unwrap_err();
    assert!(err.contains("exploration graph"), "{err}");
    let err = find(&worker_none, "get_intent_context")
        .execute(&ctx, json!({}))
        .await
        .unwrap_err();
    assert!(err.contains("exploration graph"), "{err}");

    let task_a = srv
        .mgr
        .db
        .create_task_with_options("brief-a", "reach admin", Default::default())
        .await
        .unwrap();
    let task_b = srv
        .mgr
        .db
        .create_task_with_options("brief-b", "other goal", Default::default())
        .await
        .unwrap();

    let exp_a = srv.mgr.db.exploration(task_a.exploration_id);
    let exp_b = srv.mgr.db.exploration(task_b.exploration_id);

    let goal_id = exp_a
        .add_goal(&json!({"text": "Access admin dashboard", "vulnclass": "authz"}), "test")
        .await
        .unwrap();
    let fact_id = exp_a
        .add_node(
            KIND_FACT,
            &json!({"summary": "discovered /admin login endpoint", "source": "tool_output", "confidence": "observed"}),
            5,
            "confirmed",
            "worker#1",
            &[],
        )
        .await
        .unwrap();
    let _finding_id = exp_a
        .add_node(
            KIND_FINDING,
            &json!({"summary": "missing CSRF token on /admin", "severity": "medium", "vulnclass": "csrf"}),
            7,
            "confirmed",
            "worker#1",
            &[],
        )
        .await
        .unwrap();
    exp_a
        .add_constraint("deny", "do not hit prod billing", "operator")
        .await
        .unwrap();

    let c_a = ctx_for_task(&srv, &task_a, &run_dir);
    let planner_a = resolved_role_tools(&srv, "planner", &c_a).await;

    // Seed hypothesis facts directly in PostgreSQL. task_brief surfaces open
    // hypotheses (subtype=hypothesis) and hides closed ones.
    let hyp_id = exp_a
        .add_node(
            KIND_FACT,
            &json!({
                "subtype": "hypothesis",
                "summary": "JWT alg=none accepted on /admin",
                "hypothesis": "JWT alg=none accepted on /admin",
                "direction": "authz",
                "status": "closed",
                "close_reason": "rejected by signature check"
            }),
            5,
            "confirmed",
            "planner",
            &[],
        )
        .await
        .unwrap();
    let open_hyp_id = exp_a
        .add_node(
            KIND_FACT,
            &json!({
                "subtype": "hypothesis",
                "summary": "IDOR on /api/v1/users/{id}",
                "hypothesis": "IDOR on /api/v1/users/{id}",
                "direction": "authz",
                "status": "open"
            }),
            5,
            "confirmed",
            "planner",
            &[],
        )
        .await
        .unwrap();

    // Seed capabilities (held & required) via record_capability.
    let rec_cap = find(&planner_a, "record_capability");
    rec_cap
        .execute(
            &ctx,
            json!({ "verb": "read", "object": "/api/v1/profile", "holder": "alice", "status": "held", "confidence": "observed" }),
        )
        .await
        .unwrap();
    rec_cap
        .execute(
            &ctx,
            json!({ "verb": "admin", "object": "/admin/users", "status": "required" }),
        )
        .await
        .unwrap();

    // Seed intent linked to fact_id via add_intent.
    let add_intent_out = find(&planner_a, "add_intent")
        .execute(
            &ctx,
            json!({ "summary": "probe /api/v1/users/{id} for IDOR", "parent_ids": [fact_id], "priority": 8 }),
        )
        .await
        .unwrap();
    let intent_id: i64 = add_intent_out
        .trim_start_matches("intent created: ")
        .trim()
        .parse()
        .unwrap();

    // Seed a separate intent in task_b to verify cross-task isolation.
    let task_b_intent_payload = json!({"summary": "task B intent"});
    let task_b_intent_id = exp_b
        .add_intent(
            task_b_intent_payload.as_object().unwrap(),
            5,
            &[],
            "planner",
        )
        .await
        .unwrap();
    let task_b_fact_id = exp_b
        .add_node(
            KIND_FACT,
            &json!({"summary": "task B secret fact"}),
            5,
            "confirmed",
            "worker#b",
            &[],
        )
        .await
        .unwrap();
    let _ = exp_b
        .link(task_b_fact_id, REL_DERIVED_FROM, task_b_intent_id)
        .await;

    // Acquire stateful guard leases for task_a and task_b.
    let (acquired, holder) = srv.stateful_guard.acquire_mutation_lease(
        &task_a.id.to_string(),
        "api.corp.example",
        intent_id,
    );
    assert!(acquired && holder == intent_id);
    let (acquired_b, _) = srv.stateful_guard.acquire_mutation_lease(
        &task_b.id.to_string(),
        "other-task.example",
        task_b_intent_id,
    );
    assert!(acquired_b);

    // Run worker task_brief for task_a.
    let mut c_a_worker = c_a.clone();
    c_a_worker.intent_id = intent_id;
    let worker_a = resolved_role_tools(&srv, "worker", &c_a_worker).await;

    let brief_res = parse_json(
        &find(&worker_a, "task_brief")
            .execute(&ctx, json!({}))
            .await
            .unwrap(),
    );
    assert_eq!(brief_res["task_id"], task_a.id);
    assert_eq!(brief_res["intent_id"], intent_id);
    let brief = &brief_res["brief"];
    assert!(
        brief["active_goals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["id"] == goal_id),
        "{brief}"
    );
    assert!(
        brief["open_and_running_intents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == intent_id),
        "{brief}"
    );
    assert!(
        brief["open_hypotheses"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["id"] == open_hyp_id)
            && !brief["open_hypotheses"]
                .as_array()
                .unwrap()
                .iter()
                .any(|h| h["id"] == hyp_id),
        "{brief}"
    );
    assert!(
        !brief["capabilities_held"].as_array().unwrap().is_empty(),
        "{brief}"
    );
    assert!(
        !brief["capabilities_required"].as_array().unwrap().is_empty(),
        "{brief}"
    );
    assert!(
        !brief["last_facts"].as_array().unwrap().is_empty(),
        "{brief}"
    );
    assert!(
        !brief["last_findings"].as_array().unwrap().is_empty(),
        "{brief}"
    );
    let brief_leases = brief["lease_status"].as_array().unwrap();
    assert_eq!(brief_leases.len(), 1, "{brief}");
    assert_eq!(brief_leases[0]["host"], "api.corp.example");
    assert_eq!(brief_leases[0]["holder_intent_id"], intent_id);

    // get_intent_context returns node, derived_from references, and constraints.
    let ic_res = parse_json(
        &find(&worker_a, "get_intent_context")
            .execute(&ctx, json!({}))
            .await
            .unwrap(),
    );
    assert_eq!(ic_res["node"]["id"], intent_id, "{ic_res}");
    assert!(
        ic_res["references"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == fact_id),
        "{ic_res}"
    );
    assert!(
        ic_res["constraints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["text"] == "do not hit prod billing"),
        "{ic_res}"
    );

    // Cross-task get_intent_context: task_a context with task_b's intent_id returns null node and no references.
    let mut c_cross = c_a.clone();
    c_cross.intent_id = task_b_intent_id;
    let worker_cross = resolved_role_tools(&srv, "worker", &c_cross).await;
    let cross_res = parse_json(
        &find(&worker_cross, "get_intent_context")
            .execute(&ctx, json!({}))
            .await
            .unwrap(),
    );
    assert!(cross_res["node"].is_null(), "{cross_res}");
    assert!(cross_res["references"].as_array().unwrap().is_empty(), "{cross_res}");

    // lease_status scopes to task_a and filters by host.
    let ls_tool = find(&worker_a, "lease_status");
    let ls_all = parse_json(&ls_tool.execute(&ctx, json!({})).await.unwrap());
    assert!(ls_all["ttl_seconds"].as_i64().unwrap() > 0);
    let leases = ls_all["leases"].as_array().unwrap();
    assert_eq!(leases.len(), 1, "{ls_all}");
    assert_eq!(leases[0]["host"], "api.corp.example");

    let ls_other = parse_json(
        &ls_tool
            .execute(&ctx, json!({ "host": "other-task.example" }))
            .await
            .unwrap(),
    );
    assert!(ls_other["leases"].as_array().unwrap().is_empty(), "{ls_other}");

    // wait_for_lease validates host and returns bounded result.
    let wait_tool = find(&worker_a, "wait_for_lease");
    assert!(wait_tool.execute(&ctx, json!({})).await.is_err());
    let wait_ok = parse_json(
        &tokio::time::timeout(
            Duration::from_secs(5),
            wait_tool.execute(&ctx, json!({ "host": "free.corp.example", "max_wait_s": 1 })),
        )
        .await
        .unwrap()
        .unwrap(),
    );
    assert_eq!(wait_ok["acquired"], true, "{wait_ok}");
}

#[tokio::test]
async fn record_coverage_and_list_untested_assets_track_scope_and_enforce_validation() {
    let t = apex_db::require_pg!();
    let (srv, _srv_dir) = server(&t).await;
    let run_dir = tempfile::tempdir().unwrap();
    let ctx = Context::background();

    // No task context -> fail closed.
    let no_task = no_task_ctx(&srv, &run_dir);
    assert!(
        find(&role_tools("worker", &no_task), "record_coverage")
            .execute(
                &ctx,
                json!({ "surface": "https://a.example", "risk_area": "authz", "outcome": "no_issue_found" }),
            )
            .await
            .is_err()
    );
    assert!(
        find(&role_tools("planner", &no_task), "list_untested_assets")
            .execute(&ctx, json!({}))
            .await
            .is_err()
    );

    let task_a = srv
        .mgr
        .db
        .create_task_with_options("cov-a", "test scope", Default::default())
        .await
        .unwrap();
    let task_b = srv
        .mgr
        .db
        .create_task_with_options("cov-b", "other scope", Default::default())
        .await
        .unwrap();

    let c_a = ctx_for_task(&srv, &task_a, &run_dir);
    let c_b = ctx_for_task(&srv, &task_b, &run_dir);
    let planner_a = resolved_role_tools(&srv, "planner", &c_a).await;
    let worker_a = resolved_role_tools(&srv, "worker", &c_a).await;
    let planner_b = resolved_role_tools(&srv, "planner", &c_b).await;
    let worker_b = resolved_role_tools(&srv, "worker", &c_b).await;

    // Declare scope & insert two assets on task_a, one asset on task_b.
    find(&planner_a, "add_task_scope")
        .execute(&ctx, json!({ "kind": "root_domain", "value": "target.example", "reason": "in scope" }))
        .await
        .unwrap();
    find(&planner_b, "add_task_scope")
        .execute(&ctx, json!({ "kind": "root_domain", "value": "other.example", "reason": "other" }))
        .await
        .unwrap();

    let ins_a = parse_json(
        &find(&worker_a, "insert_assets")
            .execute(
                &ctx,
                json!({
                    "assets": [
                        { "type": "subdomain", "domain": "a.target.example" },
                        { "type": "subdomain", "domain": "b.target.example" }
                    ]
                }),
            )
            .await
            .unwrap(),
    );
    let asset_a_id = ins_a["results"][0]["id"].as_i64().unwrap();
    let asset_b_id = ins_a["results"][1]["id"].as_i64().unwrap();

    find(&worker_b, "insert_assets")
        .execute(
            &ctx,
            json!({ "assets": [{ "type": "subdomain", "domain": "c.other.example" }] }),
        )
        .await
        .unwrap();

    // list_untested_assets returns task_a's 2 assets and supports pagination.
    let untested_tool = find(&planner_a, "list_untested_assets");
    let page1 = parse_json(
        &untested_tool
            .execute(&ctx, json!({ "page": 1, "page_size": 1, "type": "subdomain" }))
            .await
            .unwrap(),
    );
    assert_eq!(page1["total"], 2, "{page1}");
    assert_eq!(page1["assets"].as_array().unwrap().len(), 1, "{page1}");
    let page2 = parse_json(
        &untested_tool
            .execute(&ctx, json!({ "page": 2, "page_size": 1, "type": "subdomain" }))
            .await
            .unwrap(),
    );
    assert_eq!(page2["assets"].as_array().unwrap().len(), 1, "{page2}");
    let seen_labels: Vec<&str> = [page1["assets"][0]["label"].as_str(), page2["assets"][0]["label"].as_str()]
        .into_iter()
        .flatten()
        .collect();
    assert!(seen_labels.contains(&"a.target.example"), "{seen_labels:?}");
    assert!(seen_labels.contains(&"b.target.example"), "{seen_labels:?}");
    assert!(!seen_labels.contains(&"c.other.example"), "{seen_labels:?}");

    // record_coverage validation errors.
    let rec_cov = find(&worker_a, "record_coverage");
    assert!(rec_cov.execute(&ctx, json!({})).await.is_err());
    assert!(
        rec_cov
            .execute(&ctx, json!({ "surface": "https://a.target.example" }))
            .await
            .is_err()
    );
    assert!(
        rec_cov
            .execute(&ctx, json!({ "asset_ids": [999_999_999] }))
            .await
            .is_err()
    );
    assert!(
        rec_cov
            .execute(
                &ctx,
                json!({
                    "surface": "https://a.target.example",
                    "risk_area": "route_discovery",
                    "outcome": "no_issue_found",
                    "discovery_artifact": {
                        "wordlist_run": { "wordlist": "api.txt", "entries_tested": 10 },
                        "nested_paths": [],
                        "parameters_tested": [],
                        "method_matrix": [],
                        "static_docs_js_reviewed": []
                    }
                }),
            )
            .await
            .is_err()
    );

    // Valid record_coverage by asset_ids.
    let cov_by_asset = parse_json(
        &rec_cov
            .execute(
                &ctx,
                json!({
                    "asset_ids": [asset_a_id],
                    "risk_area": "authz",
                    "outcome": "no_issue_found",
                    "note": "checked endpoints on a.target.example"
                }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(cov_by_asset["recorded"], 1, "{cov_by_asset}");

    // Valid record_coverage by surface + complete DiscoveryArtifact also writes a confirmed fact.
    let cov_by_surface = parse_json(
        &rec_cov
            .execute(
                &ctx,
                json!({
                    "surface": "https://b.target.example",
                    "risk_area": "route_discovery",
                    "outcome": "no_issue_found",
                    "evidence": "checked routes",
                    "discovery_artifact": {
                        "wordlist_run": { "wordlist": "api.txt", "entries_tested": 60, "discovered": ["/v1"] },
                        "nested_paths": ["/v1/users"],
                        "parameters_tested": ["id"],
                        "method_matrix": ["GET", "POST"],
                        "static_docs_js_reviewed": ["openapi.json"]
                    }
                }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(cov_by_surface["recorded"], 1, "{cov_by_surface}");
    assert_eq!(
        srv.mgr.db.assets().coverage_entry_count(task_a.id).await.unwrap(),
        2
    );
    assert_eq!(
        srv.mgr.db.assets().coverage_entry_count(task_b.id).await.unwrap(),
        0
    );

    let facts = srv
        .mgr
        .db
        .exploration(task_a.exploration_id)
        .list_by_kind(KIND_FACT, 50)
        .await
        .unwrap();
    assert!(
        facts
            .iter()
            .any(|f| f.payload.get("subtype").and_then(Value::as_str) == Some("discovery_coverage")),
        "expected discovery_coverage fact: {facts:?}"
    );

    // Anchoring a fact to asset_a_id marks it tested in list_untested_assets.
    find(&worker_a, "record_fact")
        .execute(
            &ctx,
            json!({
                "summary": "tested a.target.example HTTP surface",
                "asset_ids": [asset_a_id],
                "source": "inference",
                "confidence": "inferred"
            }),
        )
        .await
        .unwrap();
    let after = parse_json(
        &untested_tool
            .execute(&ctx, json!({ "type": "subdomain" }))
            .await
            .unwrap(),
    );
    assert_eq!(after["total"], 1, "{after}");
    assert_eq!(after["assets"][0]["id"], asset_b_id);
}

#[tokio::test]
async fn save_task_credential_and_list_task_credentials_seal_secrets_and_isolate_tasks() {
    let t = apex_db::require_pg!();
    let (srv, _srv_dir) = server(&t).await;
    let run_dir = tempfile::tempdir().unwrap();
    let ctx = Context::background();

    // Missing task_id fails cleanly.
    let no_task = no_task_ctx(&srv, &run_dir);
    let worker_none = role_tools("worker", &no_task);
    assert!(
        find(&worker_none, "save_task_credential")
            .execute(
                &ctx,
                json!({ "domain": "app.example.com", "username": "alice", "password": "pw" }),
            )
            .await
            .is_err()
    );
    assert!(
        find(&worker_none, "list_task_credentials")
            .execute(&ctx, json!({}))
            .await
            .is_err()
    );

    let task_a = srv
        .mgr
        .db
        .create_task_with_options("cred-a", "cred test a", Default::default())
        .await
        .unwrap();
    let task_b = srv
        .mgr
        .db
        .create_task_with_options("cred-b", "cred test b", Default::default())
        .await
        .unwrap();

    let c_a = ctx_for_task(&srv, &task_a, &run_dir);
    let c_b = ctx_for_task(&srv, &task_b, &run_dir);
    let worker_a = resolved_role_tools(&srv, "worker", &c_a).await;
    let worker_b = resolved_role_tools(&srv, "worker", &c_b).await;

    let save_a = find(&worker_a, "save_task_credential");
    // Empty required fields fail.
    assert!(
        save_a
            .execute(&ctx, json!({ "domain": "app.example.com", "username": "alice", "password": "" }))
            .await
            .is_err()
    );

    let secret_pw = "S3cr3t!Pass#1";
    let saved_raw = save_a
        .execute(
            &ctx,
            json!({
                "domain": "app.example.com",
                "username": "alice",
                "password": secret_pw,
                "note": "initial login"
            }),
        )
        .await
        .unwrap();
    assert!(
        !saved_raw.contains(secret_pw),
        "save_task_credential must not echo password: {saved_raw}"
    );
    let saved = parse_json(&saved_raw);
    assert!(saved.get("password").is_none(), "{saved}");
    assert_eq!(saved["domain"], "app.example.com");
    assert_eq!(saved["username"], "alice");
    assert_eq!(saved["source"], "agent");
    assert_eq!(saved["note"], "initial login");
    let cred_id = saved["id"].as_i64().unwrap();

    // Verify stored password column in PostgreSQL is sealed (not plaintext).
    let stored_pw: String = sqlx::query_scalar("SELECT password FROM task_credentials WHERE id = $1")
        .bind(cred_id)
        .fetch_one(&srv.mgr.db.pool)
        .await
        .unwrap();
    assert!(!stored_pw.is_empty());
    assert_ne!(stored_pw, secret_pw, "password must be sealed at rest");

    // Task A lists its own credential; Task B does not see it.
    let list_a = parse_json(
        &find(&worker_a, "list_task_credentials")
            .execute(&ctx, json!({}))
            .await
            .unwrap(),
    );
    let creds_a = list_a["credentials"].as_array().unwrap();
    assert_eq!(creds_a.len(), 1, "{list_a}");
    assert_eq!(creds_a[0]["password"], secret_pw);

    let list_b = parse_json(
        &find(&worker_b, "list_task_credentials")
            .execute(&ctx, json!({}))
            .await
            .unwrap(),
    );
    assert!(list_b["credentials"].as_array().unwrap().is_empty(), "{list_b}");

    // Pentest conversation_role_tools subset also scopes credentials by task_id.
    let pentest_b = conversation_role_tools("pentest", &c_b);
    let pentest_list_b = parse_json(
        &find(&pentest_b, "list_task_credentials")
            .execute(&ctx, json!({}))
            .await
            .unwrap(),
    );
    assert!(
        pentest_list_b["credentials"].as_array().unwrap().is_empty(),
        "{pentest_list_b}"
    );

    // Upsert on same (task_id, domain, username) updates password and preserves non-empty note.
    let updated_pw = "Updated!Pass#2";
    let upserted = parse_json(
        &save_a
            .execute(
                &ctx,
                json!({
                    "domain": "app.example.com",
                    "username": "alice",
                    "password": updated_pw
                }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(upserted["id"], cred_id);
    assert_eq!(upserted["note"], "initial login");
    let list_a_after = parse_json(
        &find(&worker_a, "list_task_credentials")
            .execute(&ctx, json!({}))
            .await
            .unwrap(),
    );
    assert_eq!(list_a_after["credentials"].as_array().unwrap().len(), 1);
    assert_eq!(list_a_after["credentials"][0]["password"], updated_pw);
}

#[tokio::test]
async fn task_scope_and_network_access_enforce_scope_and_block_rules() {
    let t = apex_db::require_pg!();
    let (srv, _srv_dir) = server(&t).await;
    let run_dir = tempfile::tempdir().unwrap();
    let ctx = Context::background();

    let no_task = no_task_ctx(&srv, &run_dir);
    let planner_none = role_tools("planner", &no_task);
    assert!(
        find(&planner_none, "add_task_scope")
            .execute(&ctx, json!({ "kind": "root_domain", "value": "x.example" }))
            .await
            .is_err()
    );

    let task_a = srv
        .mgr
        .db
        .create_task_with_options("scope-a", "scope test a", Default::default())
        .await
        .unwrap();
    let task_b = srv
        .mgr
        .db
        .create_task_with_options("scope-b", "scope test b", Default::default())
        .await
        .unwrap();

    let c_a = ctx_for_task(&srv, &task_a, &run_dir);
    let planner_a = resolved_role_tools(&srv, "planner", &c_a).await;
    let worker_a = resolved_role_tools(&srv, "worker", &c_a).await;

    // add_company_scope + list_companies.
    let add_co = find(&planner_a, "add_company_scope");
    assert!(
        add_co
            .execute(&ctx, json!({ "company": "", "scope": "acme.example" }))
            .await
            .is_err()
    );
    assert!(
        add_co
            .execute(&ctx, json!({ "company": "Acme Sec", "scope": "   " }))
            .await
            .is_err()
    );
    let co_res = parse_json(
        &add_co
            .execute(
                &ctx,
                json!({
                    "company": "Acme Sec",
                    "scope": "acme.example\n198.51.100.0/24",
                    "reason": "engagement scope"
                }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(co_res["created"], true, "{co_res}");
    assert_eq!(co_res["added"], 2, "{co_res}");

    let companies = parse_json(
        &find(&planner_a, "list_companies")
            .execute(&ctx, json!({ "search": "acme" }))
            .await
            .unwrap(),
    );
    assert_eq!(companies["count"], 1, "{companies}");
    assert_eq!(companies["companies"][0]["name"], "Acme Sec");

    // add_task_scope validation and multi-entry persistence.
    let add_scope = find(&planner_a, "add_task_scope");
    assert!(
        add_scope
            .execute(&ctx, json!({ "kind": "", "value": "scope-a.example" }))
            .await
            .is_err()
    );
    assert!(
        add_scope
            .execute(&ctx, json!({ "kind": "company", "value": "NoSuchCompany" }))
            .await
            .is_err()
    );
    let added = parse_json(
        &add_scope
            .execute(
                &ctx,
                json!({
                    "entries": [
                        { "kind": "root_domain", "value": "scope-a.example" },
                        { "kind": "cidr", "value": "198.51.100.0/24" },
                        { "kind": "company", "value": "Acme Sec" }
                    ],
                    "reason": "discovered target scope"
                }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(added["added"].as_array().unwrap().len(), 3, "{added}");

    let scopes_a = srv.mgr.db.assets().list_task_scope(task_a.id).await.unwrap();
    let scopes_b = srv.mgr.db.assets().list_task_scope(task_b.id).await.unwrap();
    assert_eq!(scopes_a.len(), 3, "{scopes_a:?}");
    assert!(scopes_b.is_empty(), "{scopes_b:?}");

    // network_access: invalid input, never-allowed IP, intercept block, approved in_scope, unapproved pending.
    let net = find(&worker_a, "network_access");
    assert!(
        net.execute(&ctx, json!({ "host": "https://bad.example/path", "reason": "check" }))
            .await
            .is_err()
    );
    assert!(
        net.execute(&ctx, json!({ "host": "app.example", "reason": "" }))
            .await
            .is_err()
    );

    let loopback = parse_json(
        &net.execute(&ctx, json!({ "host": "127.0.0.1", "reason": "local check" }))
            .await
            .unwrap(),
    );
    assert_eq!(loopback["status"], "denied", "{loopback}");

    srv.mgr
        .db
        .assets()
        .create_task_intercept_rule_with_expiry(
            task_a.id,
            "block",
            "exact_domain",
            "evil.blocked.example",
            "blocked by op",
            true,
            None,
        )
        .await
        .unwrap();
    let blocked = parse_json(
        &net.execute(&ctx, json!({ "host": "evil.blocked.example", "reason": "probe" }))
            .await
            .unwrap(),
    );
    assert_eq!(blocked["status"], "denied", "{blocked}");

    srv.mgr
        .db
        .assets()
        .add_operator_scope(task_a.id, "root_domain", "approved.example", "operator")
        .await
        .unwrap();
    let in_scope = parse_json(
        &net.execute(&ctx, json!({ "host": "sub.approved.example", "reason": "scan" }))
            .await
            .unwrap(),
    );
    assert_eq!(in_scope["status"], "in_scope", "{in_scope}");

    let pending = parse_json(
        &net.execute(&ctx, json!({ "host": "pending.example", "reason": "need access" }))
            .await
            .unwrap(),
    );
    assert_eq!(pending["status"], "approval_pending", "{pending}");
    let scopes_a_after = srv.mgr.db.assets().list_task_scope(task_a.id).await.unwrap();
    assert!(
        scopes_a_after
            .iter()
            .any(|s| s.domain == "pending.example" && !s.approved_by_operator),
        "{scopes_a_after:?}"
    );
}

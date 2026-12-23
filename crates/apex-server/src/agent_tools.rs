//! Postgres-backed agent tools and the guard hooks of a run (Go
//! `agent.ToolSet` over `db.ExplorationStore`, `agent/hooks`).
//!
//! `apex-agent`'s `ApexToolSet` works on an in-memory graph and sync tools, so
//! the live tools are written here against `apex-db` and keep the Go
//! semantics of the ones that matter for the planner -> worker -> finding
//! path: `add_intent`, `prove_goal` (with proof verification), `goal_met`,
//! `record_fact`, `report_finding` (through [`EvidenceStore::record`]), the
//! read-only graph views, and a sandbox-gated `Bash`. Names, descriptions and
//! schemas come from the `ApexToolSet` descriptors so the DB seeds stay the
//! single source of what the model sees.

use tokio::io::AsyncReadExt;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use apex_agent::budget::{
    BudgetRound, IntentMeter, WORKER_BUDGET_WRAPUP, budget_wrapup_blocks,
    check_planner_budget_pre_tool_use,
};
use apex_agent::core::ApexToolContext;
use apex_agent::semantic_memory::{
    Embedder, LocalHashEmbedder, RecallItem, format_recall_for_planner,
    recall_memory_tool_definition,
};
use apex_agent::source_surface::{
    correlate_code_traffic_descriptor, ingest_source_routes_descriptor,
    run_correlate_code_traffic, run_ingest_source_routes,
};
use apex_db::semantic_memory::SemanticMemoryQuery;
use apex_agent::tools::{
    ApexToolSet, FACT_PROVENANCE_OPERATOR, FACT_PROVENANCE_RECORDED, FACT_PROVENANCE_UNVERIFIED,
    FACT_SOURCE_INFERENCE, FACT_SOURCE_OPERATOR_INPUT, FACT_SOURCE_TARGET_RESPONSE,
    FACT_SOURCE_TOOL_OUTPUT, FACTS_PAGE_SIZE, clamp_tool_limit, finding_triage_blocks_goal,
    normalize_fact_source, parse_id, parse_id_list,
};
use apex_db::DB;
use apex_db::constants::{
    KIND_FACT, KIND_FINDING, KIND_GOAL, KIND_INTENT, REL_DERIVED_FROM, REL_PROVES, REL_YIELDS,
};
use apex_db::exploration::Node;
use apex_db::finding_traffic::{RecordFindingInput, TrafficRef};
use apex_support::harness::{CoreTool, HookRunner};
use apex_support::llm::{Context, Message};
use async_trait::async_trait;
use futures::future::BoxFuture;
use parking_lot::Mutex;
use serde_json::{Map, Value, json};

use crate::evidence_store::EvidenceStore;
use crate::task_runtime::{TaskHandle, TaskRuntime};
use crate::tool_registry::{RunScope, ToolRegistry};

/// Builds the per-run Guard hook (the apex-guard `PreToolUse` check), if the
/// server has one.
pub type GuardFactory = Arc<dyn Fn(&RunScope) -> Option<Arc<dyn HookRunner>> + Send + Sync>;

/// What the agent tools and the session need from the server.
pub struct AgentEnv {
    pub db: Arc<DB>,
    pub evidence: EvidenceStore,
    pub registry: Option<Arc<ToolRegistry>>,
    pub runtime: Weak<TaskRuntime>,
    pub stateful_guard: Arc<apex_intercept::StatefulTargetGuard>,
    pub data_dir: PathBuf,
    pub proxy_addr: String,
    pub guard: Option<GuardFactory>,
}

/// The planner's verdict, written by `prove_goal` / `goal_met`.
#[derive(Default)]
pub struct PlanState {
    met: AtomicBool,
    reason: Mutex<String>,
}

impl PlanState {
    pub fn set_met(&self, reason: String) {
        *self.reason.lock() = reason;
        self.met.store(true, Ordering::SeqCst);
    }
    pub fn met(&self) -> bool {
        self.met.load(Ordering::SeqCst)
    }
    pub fn reason(&self) -> String {
        self.reason.lock().clone()
    }
}

/// Where a tool runs.
#[derive(Clone)]
pub struct ToolCtx {
    pub env: Arc<AgentEnv>,
    pub task_id: i64,
    pub exp_id: i64,
    pub intent_id: i64,
    pub worker: String,
    pub handle: Arc<TaskHandle>,
    pub plan: Arc<PlanState>,
    pub run_dir: PathBuf,
}

impl ToolCtx {
    pub(crate) fn store(&self) -> apex_db::exploration::ExplorationStore<'_> {
        self.env.db.exploration(self.exp_id)
    }
}

type ToolFuture = BoxFuture<'static, Result<String, String>>;

/// A tool defined by a closure.
pub struct FnTool {
    name: String,
    description: String,
    schema: Value,
    f: Box<dyn Fn(Context, Value) -> ToolFuture + Send + Sync>,
}

impl FnTool {
    pub(crate) fn build(
        spec: (String, String, Value),
        f: impl Fn(Value) -> ToolFuture + Send + Sync + 'static,
    ) -> Arc<dyn CoreTool> {
        Arc::new(Self {
            name: spec.0,
            description: spec.1,
            schema: spec.2,
            f: Box::new(move |_ctx, input| f(input)),
        })
    }

    pub(crate) fn build_ctx(
        spec: (String, String, Value),
        f: impl Fn(Context, Value) -> ToolFuture + Send + Sync + 'static,
    ) -> Arc<dyn CoreTool> {
        Arc::new(Self {
            name: spec.0,
            description: spec.1,
            schema: spec.2,
            f: Box::new(f),
        })
    }
}

#[async_trait]
impl CoreTool for FnTool {
    fn name(&self) -> &str {
        &self.name
    }
    fn description(&self) -> &str {
        &self.description
    }
    fn input_schema(&self) -> Value {
        self.schema.clone()
    }
    async fn execute(&self, ctx: &Context, input: Value) -> Result<String, String> {
        (self.f)(ctx.clone(), input).await
    }
}

fn spec_of(t: Arc<dyn apex_agent::core::ApexCoreTool>) -> (String, String, Value) {
    (
        t.name().to_string(),
        t.description().to_string(),
        t.input_schema(),
    )
}

/// The descriptor of an `ApexToolSet` tool by name.
pub fn descriptor(name: &str) -> Option<(String, String, Value)> {
    let ts = ApexToolSet::new(None, "descriptor");
    let t = match name {
        "graph_overview" => ts.graph_overview(),
        "list_findings" => ts.list_findings(),
        "list_facts" => ts.list_facts(),
        "node_detail" => ts.node_detail(),
        "add_intent" => ts.add_intent(),
        "list_goals" => ts.list_goals(),
        "prove_goal" => ts.prove_goal(),
        "goal_met" => ts.goal_met(),
        "report_finding" => ts.add_finding(),
        "record_fact" => ts.record_fact(),
        "list_assets" => ts.list_assets(),
        "list_companies" => ts.list_companies(),
        "add_company_scope" => ts.add_company_scope(),
        "add_task_scope" => ts.add_task_scope(),
        "list_untested_assets" => ts.list_untested_assets(),
        "insert_assets" => ts.insert_assets(),
        "task_brief" => ts.task_brief_tool(),
        "lease_status" => ts.lease_status(),
        "wait_for_lease" => ts.wait_for_lease(),
        "get_intent_context" => ts.get_intent_context(),
        "record_coverage" => ts.record_coverage(),
        "save_task_credential" => ts.save_task_credential(),
        "list_task_credentials" => ts.list_task_credentials(),
        "network_access" => ts.network_access(),
        "knowledge_lookup" => ts.knowledge_lookup(),
        "expand_digest" => ts.expand_digest(),
        "get_worker_output" => ts.get_worker_output(),
        "get_worker_trace" => ts.get_worker_trace(),
        "search_all_worker_traces" => ts.search_all_worker_traces(),
        "list_worker_traces" => ts.list_worker_traces(),
        "upsert_hypothesis" => ts.upsert_hypothesis(),
        "record_capability" => ts.record_capability(),
        "report_planning_wait" => ts.report_planning_wait(),
        "list_planning_continuations" => ts.list_planning_continuations(),
        "kill_work" => ts.kill_work_tool(),
        "steer_work" => ts.steer_work_tool(),
        "TodoWrite" => ts.todo_write(),
        "add_hint" => ts.add_hint(),
        "set_goals" => ts.set_goals(),
        "set_constraints" => ts.set_constraints(),
        "ingest_bbot" => apex_agent::bbot_ingest_tool::ingest_bbot_tool(Arc::new(ts.clone())),
        "ingest_scan_output" => {
            apex_agent::scan_ingest_tool::ingest_scan_output_tool(Arc::new(ts.clone()))
        }
        "ghidra_status" => ts.ghidra_status(),
        "ghidra_analyze" => ts.ghidra_analyze(),
        "ghidra_job" => ts.ghidra_job(),
        "ghidra_functions" => ts.ghidra_functions(),
        "ghidra_decompile" => ts.ghidra_decompile(),
        "ghidra_strings" => ts.ghidra_strings(),
        "ghidra_attack_surface" => ts.ghidra_attack_surface(),
        "ask_operator" => {
            return Some((
                crate::ask_operator::ASK_OPERATOR_TOOL_NAME.to_string(),
                crate::ask_operator::ASK_OPERATOR_DESCRIPTION.to_string(),
                crate::ask_operator::ask_operator_input_schema(),
            ));
        }
        "ingest_source_routes" => {
            let (_, d, s) = ingest_source_routes_descriptor();
            return Some((name.to_string(), d, s));
        }
        "correlate_code_traffic" => {
            let (_, d, s) = correlate_code_traffic_descriptor();
            return Some((name.to_string(), d, s));
        }
        "recall_similar_memory" => {
            let def = recall_memory_tool_definition();
            let d = def
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let s = def
                .get("input_schema")
                .cloned()
                .unwrap_or_else(|| json!({"type": "object", "properties": {}}));
            return Some((name.to_string(), d, s));
        }
        _ => {
            if let Some(d) = crate::agent_builtin_tools::builtin_descriptor(name) {
                return Some(d);
            }
            return crate::tool_registry::orchestration_descriptors()
                .into_iter()
                .chain(crate::tool_registry::traffic_tool_descriptors())
                .chain(crate::tool_registry::platform_and_trace_alias_descriptors())
                .chain(crate::tool_registry::extended_agent_tool_descriptors())
                .find(|d| d.name == name)
                .map(|d| (d.name.to_string(), d.description, d.schema));
        }
    };
    Some(spec_of(t))
}

pub(crate) fn spec(name: &str) -> (String, String, Value) {
    descriptor(name).unwrap_or_else(|| {
        (
            name.to_string(),
            String::new(),
            json!({"type": "object", "properties": {}}),
        )
    })
}

pub(crate) fn s_of(v: &Value, k: &str) -> String {
    v.get(k)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string()
}

pub(crate) fn pretty(v: &Value) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

pub(crate) fn compact_node(n: &Node) -> Value {
    let mut m = Map::new();
    m.insert("id".into(), json!(n.id));
    m.insert("kind".into(), json!(n.kind));
    m.insert("state".into(), json!(n.state));
    if !n.origin.is_empty() {
        m.insert("worker".into(), json!(n.origin));
    }
    for k in [
        "summary",
        "source",
        "vulnclass",
        "name",
        "severity",
        "status",
    ] {
        if let Some(v) = n.payload.get(k).filter(|x| !x.is_null()) {
            m.insert(k.into(), v.clone());
        }
    }
    if n.inherited {
        m.insert("source_task_id".into(), json!(n.source_task_id));
        m.insert("inherited".into(), json!(true));
    }
    Value::Object(m)
}

fn finding_status(n: &Node) -> String {
    s_of(&n.payload, "status").to_ascii_lowercase()
}

// ---------------------------------------------------------------------------
// read-only graph tools (planner, mainagent)
// ---------------------------------------------------------------------------

async fn overview(c: &ToolCtx) -> Result<String, String> {
    let st = c.store();
    let err = |e: apex_db::DbError| e.to_string();
    let counts = st.stats().await.map_err(err)?;
    let goals = st.list_by_kind(KIND_GOAL, 200).await.map_err(err)?;
    let intents = st.list_by_kind(KIND_INTENT, 200).await.map_err(err)?;
    let findings = st.list_by_kind(KIND_FINDING, 100).await.map_err(err)?;
    let mut by_state: std::collections::BTreeMap<String, Vec<Value>> = Default::default();
    for n in &intents {
        by_state
            .entry(n.state.clone())
            .or_default()
            .push(compact_node(n));
    }
    let facts = st
        .list_by_kind_page(KIND_FACT, 0, 10)
        .await
        .map_err(err)?
        .0
        .iter()
        .map(compact_node)
        .collect::<Vec<_>>();
    Ok(pretty(&json!({
        "counts": counts,
        "goals": goals.iter().map(|g| json!({"id": g.id, "state": g.state, "payload": g.payload})).collect::<Vec<_>>(),
        "intents_by_state": by_state,
        "findings": findings.iter().map(compact_node).collect::<Vec<_>>(),
        "recent_facts": facts,
    })))
}

fn graph_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let mut out = Vec::new();
    {
        let c = c.clone();
        out.push(FnTool::build(spec("graph_overview"), move |_| {
            let c = c.clone();
            Box::pin(async move { overview(&c).await })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("list_findings"), move |_| {
            let c = c.clone();
            Box::pin(async move {
                let f = c
                    .store()
                    .list_by_kind(KIND_FINDING, 500)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(pretty(&Value::Array(f.iter().map(compact_node).collect())))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("list_facts"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                let limit = clamp_tool_limit(
                    input.get("limit").and_then(|v| v.as_i64()).unwrap_or(0),
                    FACTS_PAGE_SIZE as i64,
                );
                let before = input.get("before").and_then(|v| v.as_i64()).unwrap_or(0);
                let q = s_of(&input, "q").to_ascii_lowercase();
                let (mut nodes, has_more) = c
                    .store()
                    .list_by_kind_page(KIND_FACT, before, limit as i64)
                    .await
                    .map_err(|e| e.to_string())?;
                if !q.is_empty() {
                    nodes.retain(|n| {
                        s_of(&n.payload, "summary")
                            .to_ascii_lowercase()
                            .contains(&q)
                    });
                }
                let mut res = json!({
                    "total": nodes.len(),
                    "facts": nodes.iter().map(compact_node).collect::<Vec<_>>(),
                    "has_more": has_more,
                });
                if has_more && let Some(l) = nodes.last() {
                    res["next_before"] = json!(l.id);
                }
                Ok(pretty(&res))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("node_detail"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                let id = parse_id(input.get("id"));
                if id <= 0 {
                    return Err("id is required".into());
                }
                match c.store().get_node(id).await.map_err(|e| e.to_string())? {
                    Some(n) => Ok(pretty(&json!({
                        "id": n.id, "kind": n.kind, "state": n.state, "worker": n.origin,
                        "priority": n.priority, "payload": n.payload, "anchors": n.anchors,
                    }))),
                    None => Err(format!("exploration node {id} not found")),
                }
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("list_goals"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                let state = s_of(&input, "state");
                if !state.is_empty() && state != "open" && state != "met" {
                    return Err("state must be open or met".into());
                }
                let goals: Vec<Value> = c
                    .store()
                    .list_by_kind(KIND_GOAL, 200)
                    .await
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .filter(|g| state.is_empty() || g.state == state)
                    .map(|g| json!({"id": g.id, "state": g.state, "payload": g.payload}))
                    .collect();
                Ok(pretty(&json!({"total": goals.len(), "goals": goals})))
            })
        }));
    }
    out
}

// ---------------------------------------------------------------------------
// planner write tools
// ---------------------------------------------------------------------------

async fn add_one_intent(c: &ToolCtx, raw: &Value) -> Result<i64, String> {
    let summary = s_of(raw, "summary");
    if summary.is_empty() {
        return Err("summary must not be empty".into());
    }
    let priority = match raw.get("priority").and_then(|v| v.as_i64()).unwrap_or(0) {
        0 => 5,
        p => p.clamp(0, 10) as i32,
    };
    let asset_ids = parse_id_list(raw.get("asset_ids"));
    let parents = parse_id_list(raw.get("parent_ids"));
    let hypothesis = parse_id(raw.get("hypothesis_id"));
    let st = c.store();
    for p in parents.iter().chain(std::iter::once(&hypothesis)) {
        if *p <= 0 {
            continue;
        }
        match st.get_node(*p).await.map_err(|e| e.to_string())? {
            Some(n) if n.kind == KIND_FACT || n.kind == KIND_FINDING => {}
            _ => {
                return Err(format!(
                    "parent_ids: node {p} is not a fact or finding of this task"
                ));
            }
        }
    }
    let mut payload = Map::new();
    payload.insert("summary".into(), json!(summary));
    payload.insert("priority".into(), json!(priority));
    if !asset_ids.is_empty() {
        payload.insert("asset_ids".into(), json!(asset_ids));
    }
    if hypothesis > 0 {
        payload.insert("hypothesis_id".into(), json!(hypothesis));
    }
    let reopen = s_of(raw, "reopen_reason");
    if !reopen.is_empty() {
        payload.insert("reopen_reason".into(), json!(reopen));
    }
    let id = st
        .add_intent(&payload, priority, &asset_ids, "planner")
        .await
        .map_err(|e| e.to_string())?;
    let mut linked = false;
    for p in parents.iter().chain(std::iter::once(&hypothesis)) {
        if *p > 0 {
            let _ = st.link(*p, REL_DERIVED_FROM, id).await;
            linked = true;
        }
    }
    if !linked
        && let Ok(origin) = st.origin_fact_id().await
        && origin > 0
    {
        let _ = st.link(origin, REL_DERIVED_FROM, id).await;
    }
    Ok(id)
}

/// The goal-proof checks of Go `prove_goal` for a fact (fail closed).
async fn verify_fact_proof(c: &ToolCtx, ev: &Node, goal: i64) -> Result<(), String> {
    let id = ev.id;
    let p = &ev.payload;
    let prov = s_of(p, "provenance").to_ascii_lowercase();
    match prov.as_str() {
        x if x == FACT_PROVENANCE_OPERATOR || x == FACT_PROVENANCE_RECORDED => {}
        x if x == FACT_PROVENANCE_UNVERIFIED => {
            return Err(format!(
                "prove_goal refused: fact {id} is unverified (its evidence is not tied to a recorded activity). Goal {goal} stays open: use a verified finding, a task-scoped observed tool_output fact tied to recorded tool_result activity, or a fact backed by a recorded operator message."
            ));
        }
        _ => {
            return Err(format!(
                "prove_goal refused (fail-closed): fact {id} has missing or unverified provenance {prov:?}. Goal {goal} stays open."
            ));
        }
    }
    let conf = s_of(p, "confidence").to_ascii_lowercase();
    if conf != "observed" {
        return Err(format!(
            "prove_goal refused: fact {id} has confidence {conf:?}, and a fact proves a goal only when its confidence is \"observed\". Goal {goal} stays open."
        ));
    }
    let source = s_of(p, "source").to_ascii_lowercase();
    if source == FACT_SOURCE_TARGET_RESPONSE {
        return Err(format!(
            "prove_goal refused: fact {id} has source \"target_response\" (the target could have planted it), and such a fact never proves a goal. Goal {goal} stays open."
        ));
    }
    let want_operator = match (source.as_str(), prov.as_str()) {
        (s, pr) if s == FACT_SOURCE_OPERATOR_INPUT && pr == FACT_PROVENANCE_OPERATOR => true,
        (s, pr) if s == FACT_SOURCE_TOOL_OUTPUT && pr == FACT_PROVENANCE_RECORDED => false,
        _ => {
            return Err(format!(
                "prove_goal refused (fail-closed): fact {id} source {source:?} with provenance {prov:?} cannot prove a goal. Goal {goal} stays open."
            ));
        }
    };
    let act = p
        .get("provenance_activity_id")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let st = c.store();
    let ok = st
        .activity_matches_provenance(act, want_operator)
        .await
        .map_err(|e| {
            format!("prove_goal refused (fail-closed): fact {id} activity verification unavailable ({e}). Goal {goal} stays open.")
        })?;
    if !ok {
        return Err(format!(
            "prove_goal refused (fail-closed): fact {id} is not backed by a matching recorded activity in this task. Goal {goal} stays open."
        ));
    }
    if !want_operator {
        let quoted: Vec<String> = s_of(p, "evidence")
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        let holds = st
            .tool_result_contains_quoted_lines(act, &quoted)
            .await
            .map_err(|e| {
                format!("prove_goal refused (fail-closed): fact {id} evidence verification unavailable ({e}). Goal {goal} stays open.")
            })?;
        if quoted.is_empty() || !holds {
            return Err(format!(
                "prove_goal refused (fail-closed): a line of fact {id}'s evidence is not in the tool result it is tied to. Goal {goal} stays open."
            ));
        }
    }
    Ok(())
}

async fn prove_goal(c: &ToolCtx, input: Value) -> Result<String, String> {
    let goal = parse_id(input.get("goal_id"));
    let ev = parse_id(input.get("evidence_id"));
    if goal <= 0 || ev <= 0 {
        return Err("goal_id and evidence_id are required".into());
    }
    let st = c.store();
    let db_err = |e: apex_db::DbError| e.to_string();
    let goal_node = st.get_node(goal).await.map_err(db_err)?;
    if goal_node.is_none_or(|g| g.kind != KIND_GOAL) {
        return Err("goal_id must be a goal node of this task".into());
    }
    let Some(ev_node) = st.get_node(ev).await.map_err(db_err)? else {
        return Err("evidence_id must be a fact/finding node of this task".into());
    };
    match ev_node.kind.as_str() {
        k if k == KIND_FACT => verify_fact_proof(c, &ev_node, goal).await?,
        k if k == KIND_FINDING => {
            let status = finding_status(&ev_node);
            if finding_triage_blocks_goal(&status) {
                return Err(format!(
                    "prove_goal refused: finding {ev} has status {status:?}, and a false_positive, duplicate, or ignored finding never proves a goal. Goal {goal} stays open."
                ));
            }
            let evidence = c.env.evidence.clone();
            let check = c
                .env
                .db
                .verify_finding_proof_for_node(ev, |tid: &str| {
                    let evidence = evidence.clone();
                    let tid = tid.to_string();
                    async move {
                        evidence
                            .traffic_exists(&tid)
                            .await
                            .map_err(|e| apex_db::DbError::InvalidArgument(e.to_string()))
                    }
                })
                .await
                .map_err(|e| {
                    format!("prove_goal refused (fail-closed): finding {ev} proof verification unavailable ({e}). Goal {goal} stays open.")
                })?;
            if !check.proven {
                return Err(format!(
                    "prove_goal refused: finding {ev} cannot close goal {goal} ({}). The finding remains recorded and visible; bind at least one verified traffic_ref matching the finding's asset via bind_finding_traffic, or prove the goal with an observed tool_output fact tied to a recorded tool_result or an operator_input fact. Goal {goal} stays open.",
                    check.reason
                ));
            }
        }
        _ => return Err("evidence_id must be a fact/finding node of this task".into()),
    }
    let _ = st.link(ev, REL_PROVES, goal).await;
    st.set_node_state(goal, "met").await.map_err(db_err)?;
    let goals = st.list_by_kind(KIND_GOAL, 1000).await.map_err(db_err)?;
    if !goals.is_empty() && goals.iter().all(|g| g.state == "met") {
        c.plan.set_met(format!(
            "all {} goals are met (last triggered by goal {goal})",
            goals.len()
        ));
        return Ok(format!(
            "goal {goal} marked met; all goals of this task are met — the task is automatically judged complete"
        ));
    }
    Ok(format!("goal {goal} marked met"))
}

fn add_intent_tool(c: &ToolCtx) -> Arc<dyn CoreTool> {
    let c = c.clone();
    FnTool::build(spec("add_intent"), move |input| {
        let c = c.clone();
        Box::pin(async move {
            let batch = input
                .get("intents")
                .and_then(|v| v.as_array())
                .filter(|a| !a.is_empty())
                .cloned();
            let is_batch = batch.is_some();
            let items = batch.unwrap_or_else(|| vec![input.clone()]);
            let mut ids = Vec::new();
            let mut errs = Map::new();
            for (i, raw) in items.iter().enumerate() {
                match add_one_intent(&c, raw).await {
                    Ok(id) => ids.push(id),
                    Err(e) => {
                        ids.push(0);
                        errs.insert(i.to_string(), json!(e));
                    }
                }
            }
            if ids.iter().any(|i| *i > 0) {
                c.handle.notify();
            }
            if !is_batch {
                return match errs.get("0").and_then(|v| v.as_str()) {
                    Some(e) => Err(e.to_string()),
                    None => Ok(format!("intent created: {}", ids[0])),
                };
            }
            let mut res = json!({"ids": ids});
            if !errs.is_empty() {
                res["errors"] = Value::Object(errs);
            }
            Ok(pretty(&res))
        })
    })
}

fn planner_write_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let mut out = Vec::new();
    out.push(add_intent_tool(c));
    {
        let c = c.clone();
        out.push(FnTool::build(spec("prove_goal"), move |input| {
            let c = c.clone();
            Box::pin(async move { prove_goal(&c, input).await })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("goal_met"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                let goals = c
                    .store()
                    .list_by_kind(KIND_GOAL, 1000)
                    .await
                    .map_err(|e| {
                        format!("goal_met refused: the goals of this task could not be read ({e}); the task stays open")
                    })?;
                let open = goals.iter().filter(|g| g.state != "met").count();
                if open > 0 {
                    return Err(format!(
                        "goal_met refused: {open} of {} goals of this task are still open; the task stays open. Prove each one with prove_goal(goal_id, evidence_id, reason): the task completes automatically when its last goal is marked met.",
                        goals.len()
                    ));
                }
                c.plan.set_met(s_of(&input, "reason"));
                Ok("acknowledged: goal marked met".into())
            })
        }));
    }
    out.push(report_finding_tool(c));
    out
}

// ---------------------------------------------------------------------------
// worker tools
// ---------------------------------------------------------------------------

/// Keeps trivial fragments (a bare tool name, "200 OK") from tying a fact to
/// unrelated activity: a real evidence line quotes the output verbatim.
const FACT_EVIDENCE_MIN_CHARS: usize = 12;
/// Bounds the lookup cost of one `record_fact`.
const FACT_EVIDENCE_MAX_LINES: usize = 20;

/// Splits a fact's evidence into the substantive lines the server can look for
/// verbatim in the intent's recorded activity (Go `factEvidenceLines`).
fn fact_evidence_lines(evidence: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for raw in evidence.split('\n') {
        let line = raw.trim().to_string();
        if line.chars().count() < FACT_EVIDENCE_MIN_CHARS || seen.contains(&line) {
            continue;
        }
        seen.insert(line.clone());
        out.push(line);
        if out.len() == FACT_EVIDENCE_MAX_LINES {
            break;
        }
    }
    out
}

/// Every non-blank line of a fact's evidence, trimmed, once each (Go
/// `factQuotedLines`). `ok` is false when there are more than the line cap: a
/// tool_output fact is tied to a tool_result only when that result holds all.
fn fact_quoted_lines(evidence: &str) -> (Vec<String>, bool) {
    let mut lines: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for raw in evidence.split('\n') {
        let line = raw.trim().to_string();
        if line.is_empty() || seen.contains(&line) {
            continue;
        }
        seen.insert(line.clone());
        lines.push(line);
    }
    let ok = lines.len() <= FACT_EVIDENCE_MAX_LINES;
    (lines, ok)
}

/// The goal-proof binding of Go `factProvenance`: ties a fact to a recorded
/// activity of its intent before it is stored, so `prove_goal` can trust it.
/// Returns (provenance, activity_id, note). A claim the server cannot
/// corroborate stays `unverified` (and the caller downgrades its source /
/// confidence), so a model that merely labels a fact "observed" cannot use it.
async fn fact_provenance(
    c: &ToolCtx,
    source: &str,
    evidence: &str,
    intent: i64,
) -> (String, i64, String) {
    if intent <= 0 {
        return (
            FACT_PROVENANCE_UNVERIFIED.to_string(),
            0,
            "no intent was recorded, so no activity could corroborate the evidence".to_string(),
        );
    }
    let lines = fact_evidence_lines(evidence);
    if lines.is_empty() {
        return (
            FACT_PROVENANCE_UNVERIFIED.to_string(),
            0,
            "evidence is missing or too short to quote a recorded activity; a fact proves a goal only when its evidence is tied to one".to_string(),
        );
    }
    let st = c.store();
    if source == FACT_SOURCE_OPERATOR_INPUT {
        return match st
            .operator_activity_containing_quote(intent, evidence.trim())
            .await
        {
            Ok(id) if id > 0 => (FACT_PROVENANCE_OPERATOR.to_string(), id, String::new()),
            _ => (
                FACT_PROVENANCE_UNVERIFIED.to_string(),
                0,
                "the evidence does not quote a verified operator message in this intent"
                    .to_string(),
            ),
        };
    }
    if source == FACT_SOURCE_TOOL_OUTPUT {
        let (quoted, fits) = fact_quoted_lines(evidence);
        if !fits {
            return (
                FACT_PROVENANCE_UNVERIFIED.to_string(),
                0,
                format!(
                    "evidence has more than {FACT_EVIDENCE_MAX_LINES} lines; quote only the few output lines that prove the fact, each exactly as the tool printed it"
                ),
            );
        }
        return match st
            .tool_result_activity_containing_evidence(intent, &lines, &quoted)
            .await
        {
            Err(_) => (
                FACT_PROVENANCE_UNVERIFIED.to_string(),
                0,
                "the recorded tool activity could not be read, so the evidence is unverified".to_string(),
            ),
            Ok((_, _, _, true, _)) => (
                FACT_PROVENANCE_UNVERIFIED.to_string(),
                0,
                "the quoted tool output also appears in the input of an earlier tool call of this task (a heredoc, echo, printf, or a file written and read back), and text written into a tool's input is not an observation; quote output the tool produced, not text it was given".to_string(),
            ),
            Ok((_, _, _, _, true)) => (
                FACT_PROVENANCE_UNVERIFIED.to_string(),
                0,
                "a line of the evidence is not in the recorded tool_result that holds the rest: every evidence line must quote that one tool output verbatim (a line under 12 characters must be a whole output line); put the command and any commentary in detail, not in evidence".to_string(),
            ),
            Ok((id, _, true, _, _)) => (FACT_PROVENANCE_RECORDED.to_string(), id, String::new()),
            Ok(_) => (
                FACT_PROVENANCE_UNVERIFIED.to_string(),
                0,
                "evidence does not quote any line of this intent's recorded tool_result activity; quote the tool output verbatim instead of paraphrasing it".to_string(),
            ),
        };
    }
    match st.activity_containing_evidence(intent, &lines).await {
        Err(_) => (
            FACT_PROVENANCE_UNVERIFIED.to_string(),
            0,
            "the recorded activity could not be read, so the evidence is unverified".to_string(),
        ),
        Ok(None) => (
            FACT_PROVENANCE_UNVERIFIED.to_string(),
            0,
            "evidence does not quote any line of this intent's recorded activity; quote the output verbatim instead of paraphrasing it".to_string(),
        ),
        Ok(Some((id, _))) if source == FACT_SOURCE_TARGET_RESPONSE => {
            (FACT_PROVENANCE_RECORDED.to_string(), id, String::new())
        }
        Ok(Some((id, _))) => (
            FACT_PROVENANCE_UNVERIFIED.to_string(),
            id,
            "the recorded activity does not establish the source of the quoted text".to_string(),
        ),
    }
}

/// Decides a fact's stored source and confidence from the provenance the server
/// computed (Go `recordOneFact`). A claim the server could not tie to a recorded
/// activity (`unverified`) loses the authority its declared source/confidence
/// imply: its authoritative source collapses to `inference` and an `observed`
/// label drops to `inferred`, so `prove_goal` refuses it even if the model
/// labelled it observed. A `tool_output` fact the server verified against a
/// recorded `tool_result` gets `observed` when the caller left confidence empty,
/// the exact shape `prove_goal` accepts. Any other empty confidence is `inferred`.
fn finalize_fact_source_confidence(
    mut source: String,
    mut confidence: String,
    provenance: &str,
) -> (String, String) {
    if provenance == FACT_PROVENANCE_UNVERIFIED {
        if source == FACT_SOURCE_TARGET_RESPONSE
            || source == FACT_SOURCE_TOOL_OUTPUT
            || source == FACT_SOURCE_OPERATOR_INPUT
        {
            source = FACT_SOURCE_INFERENCE.to_string();
        }
        if confidence.eq_ignore_ascii_case("observed") {
            confidence = "inferred".to_string();
        }
    }
    if confidence.is_empty()
        && source == FACT_SOURCE_TOOL_OUTPUT
        && provenance == FACT_PROVENANCE_RECORDED
    {
        confidence = "observed".to_string();
    }
    if confidence.is_empty() {
        confidence = "inferred".to_string();
    }
    (source, confidence)
}

async fn record_fact(c: &ToolCtx, raw: &Value) -> Result<i64, String> {
    let summary = s_of(raw, "summary");
    if summary.is_empty() {
        return Err("summary must not be empty: every fact, including each batch item, requires its own one-sentence summary".into());
    }
    let mut source = normalize_fact_source(&s_of(raw, "source")).map_err(|e| e.to_string())?;
    let intent = match parse_id(raw.get("intent_id")) {
        0 => c.intent_id,
        n => n,
    };
    let st = c.store();
    if intent > 0 {
        match st.get_node(intent).await.map_err(|e| e.to_string())? {
            Some(n) if n.kind == KIND_INTENT => {}
            _ => return Err("intent_id must be an intent of this task".into()),
        }
    }
    let evidence = s_of(raw, "evidence");
    // Tie the claim to recorded work before storing it.
    let (provenance, prov_activity, prov_note) =
        fact_provenance(c, &source, &evidence, intent).await;
    let confidence;
    (source, confidence) =
        finalize_fact_source_confidence(source, s_of(raw, "confidence"), &provenance);
    let mut payload = Map::new();
    payload.insert("summary".into(), json!(summary));
    payload.insert("source".into(), json!(source));
    for k in [
        "checkpoint",
        "revisit_condition",
        "test_dimension",
        "detail",
    ] {
        let v = s_of(raw, k);
        if !v.is_empty() {
            payload.insert(k.into(), json!(v));
        }
    }
    if !evidence.is_empty() {
        payload.insert("evidence".into(), json!(evidence));
    }
    let sup = parse_id(raw.get("supersedes"));
    if sup > 0 {
        payload.insert("supersedes".into(), json!(sup));
    }
    payload.insert("confidence".into(), json!(confidence));
    payload.insert("provenance".into(), json!(provenance));
    if prov_activity > 0 {
        payload.insert("provenance_activity_id".into(), json!(prov_activity));
    }
    if !prov_note.is_empty() {
        payload.insert("provenance_note".into(), json!(prov_note));
    }
    let id = st
        .add_node(
            KIND_FACT,
            &Value::Object(payload),
            5,
            "confirmed",
            &c.worker,
            &parse_id_list(raw.get("asset_ids")),
        )
        .await
        .map_err(|e| e.to_string())?;
    if intent > 0 {
        let _ = st.link(intent, REL_YIELDS, id).await;
    }
    Ok(id)
}

async fn report_finding(c: &ToolCtx, input: Value) -> Result<String, String> {
    let summary = s_of(&input, "summary");
    let vuln_class = s_of(&input, "vulnclass");
    let severity = s_of(&input, "severity");
    if summary.is_empty() || vuln_class.is_empty() || severity.is_empty() {
        return Err("vulnclass, severity and summary are required".into());
    }
    let intent_id = match parse_id(input.get("intent_id")) {
        0 => c.intent_id,
        n => n,
    };
    let refs: Vec<TrafficRef> = match input.get("traffic_refs") {
        Some(v) if !v.is_null() => {
            serde_json::from_value(v.clone()).map_err(|e| format!("traffic_refs: {e}"))?
        }
        _ => Vec::new(),
    };
    let rec = RecordFindingInput {
        task_id: c.task_id,
        exploration_id: c.exp_id,
        intent_id,
        vuln_class,
        name: s_of(&input, "name"),
        severity,
        summary: summary.clone(),
        evidence: s_of(&input, "evidence"),
        worker: c.worker.clone(),
        counterevidence: s_of(&input, "counterevidence"),
        confidence_rationale: s_of(&input, "confidence_rationale"),
        asset_ids: parse_id_list(input.get("asset_ids")),
    };
    let out = c
        .env
        .evidence
        .record(rec, refs)
        .await
        .map_err(|e| e.to_string())?;
    c.handle.notify_finding(intent_id, &summary);
    Ok(format!(
        "finding recorded: {}\n{}",
        out.node_id,
        serde_json::to_string(&out).unwrap_or_default()
    ))
}

fn agent_toolset_for(c: &ToolCtx) -> ApexToolSet {
    let ts = ApexToolSet::new(None, &c.worker);
    ts.set_work_base(&c.run_dir.to_string_lossy());
    ts
}

fn agent_tool_context_for(c: &ToolCtx) -> ApexToolContext {
    ApexToolContext {
        working_dir: c.run_dir.to_string_lossy().to_string(),
        ..Default::default()
    }
}

async fn run_server_ingest_source_routes(c: &ToolCtx, input: Value) -> Result<String, String> {
    let ts = agent_toolset_for(c);
    let tc = agent_tool_context_for(c);
    let res = run_ingest_source_routes(&ts, input.clone(), Some(&tc))
        .map_err(|e| e.to_string())?;
    if res.is_error {
        return Err(res.flatten().to_string());
    }
    let mut out: Value = serde_json::from_str(res.flatten())
        .map_err(|e| format!("invalid ingest_source_routes result: {e}"))?;
    let routes = out
        .get("routes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    if c.task_id > 0 && !routes.is_empty() {
        let repo_name = s_of(&input, "repo_name");
        let task_id = c.task_id.to_string();
        let persisted: Vec<apex_db::source_surface::SourceRoute> = routes
            .iter()
            .filter_map(|r| {
                let file_path = r.get("file_path").and_then(Value::as_str)?.trim().to_string();
                let route_pattern = r.get("route_pattern").and_then(Value::as_str)?.trim().to_string();
                if file_path.is_empty() || route_pattern.is_empty() {
                    return None;
                }
                let http_method = apex_db::source_surface::normalize_http_method(
                    r.get("http_method").and_then(Value::as_str).unwrap_or("ANY"),
                );
                let line_number = r.get("line_number").and_then(Value::as_i64).unwrap_or(0) as i32;
                Some(apex_db::source_surface::SourceRoute {
                    task_id: task_id.clone(),
                    repo_name: repo_name.clone(),
                    file_path,
                    line_number,
                    http_method,
                    normalized_template: apex_db::source_surface::normalize_route_template(
                        &route_pattern,
                    ),
                    route_pattern,
                    handler_symbol: r
                        .get("handler_symbol")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    auth_middleware: r
                        .get("auth_middleware")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    ..Default::default()
                })
            })
            .collect();
        if !persisted.is_empty() {
            c.env
                .db
                .upsert_source_routes(&persisted)
                .await
                .map_err(|e| format!("persist source routes failed: {e}"))?;
            out["routes_upserted"] = json!(persisted.len());
        }
    }

    let record_facts = input
        .get("record_facts")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if record_facts && c.task_id > 0 && !routes.is_empty() {
        let st = c.store();
        let mut seen = HashSet::new();
        let mut before = 0i64;
        loop {
            let (nodes, more) = st
                .list_by_kind_page(KIND_FACT, before, 500)
                .await
                .map_err(|e| e.to_string())?;
            for n in &nodes {
                let summary = n.payload.get("summary").and_then(Value::as_str).unwrap_or("");
                let detail = n.payload.get("detail").and_then(Value::as_str).unwrap_or("");
                seen.insert(format!("{summary}\0{detail}"));
            }
            let Some(last) = nodes.last() else { break };
            before = last.id;
            if !more {
                break;
            }
        }
        let mut written = 0usize;
        let mut existing = 0usize;
        let mut errs: Vec<String> = Vec::new();
        for r in &routes {
            let http_method = r.get("http_method").and_then(Value::as_str).unwrap_or("ANY");
            let route_pattern = r.get("route_pattern").and_then(Value::as_str).unwrap_or("");
            let file_path = r.get("file_path").and_then(Value::as_str).unwrap_or("");
            let line_number = r.get("line_number").and_then(Value::as_i64).unwrap_or(0);
            let summary = format!(
                "Code route {} {} ({}:{})",
                http_method, route_pattern, file_path, line_number
            );
            let detail = json!({
                "file_path": file_path,
                "line_number": line_number,
                "http_method": http_method,
                "route_pattern": route_pattern,
                "handler_symbol": r.get("handler_symbol").and_then(Value::as_str).unwrap_or(""),
                "auth_middleware": r.get("auth_middleware").and_then(Value::as_str).unwrap_or(""),
                "framework": r.get("framework").and_then(Value::as_str).unwrap_or(""),
            })
            .to_string();
            let key = format!("{summary}\0{detail}");
            if !seen.insert(key) {
                existing += 1;
                continue;
            }
            let payload = json!({
                "summary": summary,
                "source": FACT_SOURCE_TOOL_OUTPUT,
                "confidence": "observed",
                "detail": detail,
            });
            match st
                .add_node(KIND_FACT, &payload, 5, "confirmed", &c.worker, &[])
                .await
            {
                Ok(_) => written += 1,
                Err(e) => errs.push(e.to_string()),
            }
        }
        out["facts_written"] = json!(written);
        out["facts_existing"] = json!(existing);
        if !errs.is_empty() {
            out["fact_errors"] = json!(errs);
        }
    }

    serde_json::to_string(&out).map_err(|e| e.to_string())
}

async fn run_server_recall_memory(c: &ToolCtx, input: Value) -> Result<String, String> {
    let query = s_of(&input, "query");
    if query.is_empty() {
        return Err("query is required".into());
    }
    if query.chars().count() > 4000 {
        return Err("query must be at most 4000 characters".into());
    }
    let entry_kind = match input
        .get("entry_kind")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        Some(k) if k == "finding" || k == "lesson" => Some(k),
        Some(k) => return Err(format!("invalid entry_kind {k:?}: expected finding or lesson")),
        None => None,
    };
    let limit = input
        .get("limit")
        .and_then(Value::as_i64)
        .unwrap_or(5)
        .clamp(1, 50);
    let mut tech_stack: Vec<String> = Vec::new();
    if let Some(arr) = input.get("tech_stack").and_then(Value::as_array) {
        for item in arr {
            let Some(raw) = item.as_str() else { continue };
            let cleaned = raw.trim().to_ascii_lowercase();
            if !cleaned.is_empty() && !tech_stack.contains(&cleaned) && tech_stack.len() < 32 {
                tech_stack.push(cleaned);
            }
        }
    }
    let embedder = LocalHashEmbedder::new();
    let query_embedding = embedder
        .embed(&query)
        .await
        .map_err(|e| format!("embedding failed: {e}"))?;
    let req = SemanticMemoryQuery {
        query_text: query,
        query_embedding,
        entry_kind,
        exclude_task_id: (c.task_id > 0).then(|| c.task_id.to_string()),
        tech_stack_any: tech_stack,
        min_score: None,
        limit,
        ..Default::default()
    };
    let hits = c
        .env
        .db
        .semantic_memory()
        .search(&req)
        .await
        .map_err(|e| e.to_string())?;
    let items: Vec<RecallItem> = hits
        .into_iter()
        .map(|h| RecallItem {
            id: h.entry.id,
            title: h.entry.title,
            content: h.entry.content,
            tags: h.entry.tags,
            entry_kind: h.entry.entry_kind,
            score: h.score,
        })
        .collect();
    if items.is_empty() {
        return Ok("No matching memories found.".to_string());
    }
    Ok(format_recall_for_planner(&items, 12_000))
}

fn source_and_memory_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let mut out: Vec<Arc<dyn CoreTool>> = Vec::new();
    {
        let c = c.clone();
        out.push(FnTool::build(ingest_source_routes_descriptor(), move |input| {
            let c = c.clone();
            Box::pin(async move { run_server_ingest_source_routes(&c, input).await })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(correlate_code_traffic_descriptor(), move |input| {
            let c = c.clone();
            Box::pin(async move {
                let ts = agent_toolset_for(&c);
                let tc = agent_tool_context_for(&c);
                let res = run_correlate_code_traffic(&ts, input, Some(&tc))
                    .map_err(|e| e.to_string())?;
                if res.is_error {
                    Err(res.flatten().to_string())
                } else {
                    Ok(res.flatten().to_string())
                }
            })
        }));
    }
    {
        let c = c.clone();
        let def = recall_memory_tool_definition();
        let spec = (
            "recall_similar_memory".to_string(),
            def.get("description")
                .and_then(Value::as_str)
                .unwrap_or("Recall similar findings and lessons from past tasks.")
                .to_string(),
            def.get("input_schema")
                .cloned()
                .unwrap_or_else(|| json!({"type": "object", "properties": {}})),
        );
        out.push(FnTool::build(spec, move |input| {
            let c = c.clone();
            Box::pin(async move { run_server_recall_memory(&c, input).await })
        }));
    }
    out
}

fn record_fact_tool(c: &ToolCtx) -> Arc<dyn CoreTool> {
    let c = c.clone();
    FnTool::build(spec("record_fact"), move |input| {
        let c = c.clone();
        Box::pin(async move {
            let batch = input
                .get("facts")
                .and_then(|v| v.as_array())
                .filter(|a| !a.is_empty())
                .cloned();
            let Some(items) = batch else {
                let id = record_fact(&c, &input).await?;
                return Ok(format!("fact recorded: {id}"));
            };
            let mut ids = Vec::new();
            let mut errs = Map::new();
            for (i, raw) in items.iter().enumerate() {
                match record_fact(&c, raw).await {
                    Ok(id) => ids.push(id),
                    Err(e) => {
                        ids.push(0);
                        errs.insert(i.to_string(), json!(e));
                    }
                }
            }
            let mut res = json!({"ids": ids});
            if !errs.is_empty() {
                res["errors"] = Value::Object(errs);
            }
            Ok(pretty(&res))
        })
    })
}

fn report_finding_tool(c: &ToolCtx) -> Arc<dyn CoreTool> {
    let c = c.clone();
    FnTool::build(spec("report_finding"), move |input| {
        let c = c.clone();
        Box::pin(async move { report_finding(&c, input).await })
    })
}

fn worker_write_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    vec![record_fact_tool(c), report_finding_tool(c)]
}

// ---------------------------------------------------------------------------
// Bash (sandbox-gated)
// ---------------------------------------------------------------------------

/// Bytes of tool output kept.
const BASH_OUTPUT_MAX: usize = 60_000;

fn clip_output(s: &str) -> String {
    if s.len() <= BASH_OUTPUT_MAX {
        return s.to_string();
    }
    let mut end = BASH_OUTPUT_MAX;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{}\n[output truncated at {BASH_OUTPUT_MAX} bytes]",
        &s[..end]
    )
}

fn sandbox_bash_request(command: String, timeout_s: u64) -> apex_sandbox::ExecRequest {
    apex_sandbox::ExecRequest {
        argv: vec!["bash".into(), "-c".into(), command],
        timeout_ms: (timeout_s * 1000) as i64,
        ..Default::default()
    }
}

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(mut r: R, cap: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < cap {
                    let take = (cap - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                }
            }
            Err(_) => break,
        }
    }
    out
}

fn kill_process_group(pgid: Option<u32>) {
    if let Some(p) = pgid {
        let _ = std::process::Command::new("kill")
            .args(["-KILL", &format!("-{p}")])
            .status();
    }
}

/// Reads child stdout/stderr with a hard cap (keeps draining so the child never
/// blocks on a full pipe), unlike Command::output() which buffers everything.
async fn capped_output(
    cmd: &mut tokio::process::Command,
    cap: usize,
) -> std::io::Result<(Vec<u8>, Vec<u8>, std::process::ExitStatus)> {
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn()?;
    let so = child.stdout.take();
    let se = child.stderr.take();
    let (o, e) = tokio::join!(
        async {
            match so {
                Some(s) => read_capped(s, cap).await,
                None => Vec::new(),
            }
        },
        async {
            match se {
                Some(s) => read_capped(s, cap).await,
                None => Vec::new(),
            }
        }
    );
    let status = child.wait().await?;
    Ok((o, e, status))
}

async fn run_bash(c: &ToolCtx, ctx: &Context, input: Value) -> Result<String, String> {
    let command = s_of(&input, "command");
    if command.is_empty() {
        return Err("command is required".into());
    }
    let timeout_s = input
        .get("timeout")
        .and_then(|v| v.as_i64())
        .unwrap_or(120)
        .clamp(1, 1800) as u64;
    let gate = c
        .env
        .runtime
        .upgrade()
        .map(|rt| rt.sandbox())
        .unwrap_or_default();
    let mode = if gate.mode.is_empty() {
        apex_sandbox::MODE_REQUIRED
    } else {
        gate.mode.as_str()
    };
    if mode != apex_sandbox::MODE_OFF {
        // Fail closed: required mode never falls back to the host.
        // Do not inject panel proxy_env (HTTP_PROXY/HTTPS_PROXY/ALL_PROXY) into
        // ExecRequest.env: apex-sandbox rejects them as reserved and the runner
        // configures the per-task egress proxy inside the worker container itself.
        let Some(client) = gate.client else {
            return Err(
                "sandbox is required but unavailable: refusing to run commands on the host".into(),
            );
        };
        let grants = c
            .env
            .db
            .task_egress_grants(c.task_id)
            .await
            .map_err(|e| format!("sandbox scope unavailable: {e}"))?;
        let mut req = sandbox_bash_request(command, timeout_s);
        for g in grants {
            if g.kind == "domain" {
                req.scope_domains.push(g.value);
            } else {
                req.scope_cidrs.push(g.value);
            }
        }
        if let Ok(mut block_rules) = c.env.db.list_asset_intercept_rules().await {
            if let Ok((tb, _)) = c.env.db.assets().task_intercept_rules_split(c.task_id).await {
                block_rules.extend(tb);
            }
            let now = chrono::Utc::now();
            for r in block_rules {
                if !r.enabled || r.expires_at.is_some_and(|e| e <= now) {
                    continue;
                }
                match r.kind.as_str() {
                    "exact_domain" | "domain_suffix" => req.block_domains.push(r.pattern),
                    "cidr" | "exact_ip" => req.block_cidrs.push(r.pattern),
                    _ => {}
                }
            }
        }
        let task_key = c.task_id.to_string();
        let call = client.exec(&task_key, &req);
        let res = tokio::select! {
            r = call => r.map_err(|e| format!("sandbox exec failed: {e}"))?,
            _ = ctx.cancel.cancelled() => return Err("cancelled".into()),
        };
        let mut text = clip_output(&res.stdout);
        if !res.stderr.is_empty() {
            text.push_str("\n[stderr]\n");
            text.push_str(&clip_output(&res.stderr));
        }
        if res.timed_out {
            return Err(format!("{text}\n[timed out after {timeout_s}s]"));
        }
        if res.exit_code != 0 {
            return Err(format!("{text}\n[exit code {}]", res.exit_code));
        }
        return Ok(text);
    }
    // sandbox off (explicit operator choice): run on the host, secrets scrubbed.
    std::fs::create_dir_all(&c.run_dir).map_err(|e| e.to_string())?;
    let mut cmd = tokio::process::Command::new("bash");
    cmd.arg("-c")
        .arg(&command)
        .current_dir(&c.run_dir)
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null());
    for (k, _) in std::env::vars() {
        if crate::env_scrub::is_secret_name(&k) {
            cmd.env_remove(k);
        }
    }
    let proxy = apex_agent::worker::proxy_env(&c.env.proxy_addr, "");
    for (k, v) in proxy {
        cmd.env(k, v);
    }
    // Cap captured output so a chatty command cannot balloon process memory
    // (Command::output() buffers the entire stdout/stderr with no limit), and
    // run in its own process group so timeout/cancel kills grandchildren too.
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    cmd.process_group(0);
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let pgid = child.id();
    let so = child.stdout.take();
    let se = child.stderr.take();
    let io = async move {
        let (o, e) = tokio::join!(
            async {
                match so {
                    Some(s) => read_capped(s, 1_048_576).await,
                    None => Vec::new(),
                }
            },
            async {
                match se {
                    Some(s) => read_capped(s, 1_048_576).await,
                    None => Vec::new(),
                }
            }
        );
        let status = child.wait().await.map_err(|e| e.to_string())?;
        Ok::<(Vec<u8>, Vec<u8>, std::process::ExitStatus), String>((o, e, status))
    };
    let out = tokio::select! {
        r = tokio::time::timeout(std::time::Duration::from_secs(timeout_s), io) => match r {
            Ok(r) => r?,
            Err(_) => {
                kill_process_group(pgid);
                return Err(format!("[timed out after {timeout_s}s]"));
            }
        },
        _ = ctx.cancel.cancelled() => {
            kill_process_group(pgid);
            return Err("cancelled".into());
        }
    };
    let (o_bytes, e_bytes, status) = out;
    let mut text = clip_output(&String::from_utf8_lossy(&o_bytes));
    let err = String::from_utf8_lossy(&e_bytes);
    if !err.is_empty() {
        text.push_str("\n[stderr]\n");
        text.push_str(&clip_output(&err));
    }
    if !status.success() {
        return Err(format!(
            "{text}\n[exit code {}]",
            status.code().unwrap_or(-1)
        ));
    }
    Ok(text)
}

struct BashTool {
    c: ToolCtx,
}

#[async_trait]
impl CoreTool for BashTool {
    fn name(&self) -> &str {
        "Bash"
    }
    fn description(&self) -> &str {
        "Run a shell command in the task sandbox (network egress is limited to the task scope). Returns stdout and stderr; a non-zero exit code is reported as an error."
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "the command to run (bash -c)"},
                "timeout": {"type": "integer", "description": "seconds, default 120, max 1800"},
            },
            "required": ["command"],
        })
    }
    async fn execute(&self, ctx: &Context, input: Value) -> Result<String, String> {
        run_bash(&self.c, ctx, input).await
    }
}

// ---------------------------------------------------------------------------
// tool sets per role
// ---------------------------------------------------------------------------

/// Names whose output is internal graph data (never framed as untrusted).
pub fn trusted_tool_names() -> HashSet<String> {
    [
        "graph_overview",
        "list_findings",
        "list_facts",
        "node_detail",
        "list_goals",
        "add_intent",
        "prove_goal",
        "goal_met",
        "record_fact",
        "report_finding",
        "bind_finding_traffic",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Tools hidden during the wrap-up phase of a worker (includes `mcp__*`
/// prefix pattern so both static and dynamically skill-unlocked MCP tools are
/// disabled alongside shell/file/web tools).
pub fn worker_wrapup_disabled() -> Vec<String> {
    [
        "Bash",
        "Write",
        "Edit",
        "WebFetch",
        "web_search",
        "shell_open",
        "shell_exec",
        "shell_write",
        "shell_read",
        "shell_close",
        "mcp__*",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Checks whether `tool_name` is disabled by `disabled` (supporting both exact
/// tool names and trailing-`*` prefix patterns such as `mcp__*`).
pub fn is_wrapup_tool_disabled(disabled: &[String], tool_name: &str) -> bool {
    disabled.iter().any(|pat| {
        if pat == tool_name {
            return true;
        }
        pat.strip_suffix('*')
            .is_some_and(|prefix| !prefix.is_empty() && tool_name.starts_with(prefix))
    })
}

/// Read-only cross-task orchestration tools usable outside a single task graph
/// (e.g. standalone conversations for `auto`, `planner`, `mainagent`, `reporter`).
fn orchestration_readonly_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let mut out = Vec::new();
    {
        let c = c.clone();
        out.push(FnTool::build(spec("list_tasks"), move |_| {
            let c = c.clone();
            Box::pin(async move {
                let profiles = c.env.db.list_profiles().await.unwrap_or_default();
                let prof_map: std::collections::HashMap<i64, String> =
                    profiles.into_iter().map(|p| (p.id, p.name)).collect();
                let tasks = c.env.db.list_tasks().await.map_err(|e| e.to_string())?;
                let rows: Vec<Value> = tasks
                    .into_iter()
                    .map(|t| {
                        let llm_profile = match t.active_llm_profile_id {
                            None => "(active profile)".to_string(),
                            Some(pid) => prof_map
                                .get(&pid)
                                .cloned()
                                .unwrap_or_else(|| format!("#{pid}(deleted)")),
                        };
                        json!({
                            "id": t.id,
                            "description": t.description,
                            "goal": t.goal,
                            "status": t.status,
                            "llm_profile": llm_profile,
                        })
                    })
                    .collect();
                Ok(pretty(&Value::Array(rows)))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("list_llm_profiles"), move |_| {
            let c = c.clone();
            Box::pin(async move {
                let profiles = c.env.db.list_profiles().await.map_err(|e| e.to_string())?;
                let rows: Vec<Value> = profiles
                    .into_iter()
                    .map(|p| {
                        json!({
                            "id": p.id,
                            "name": p.name,
                            "model": p.model,
                            "format": p.format,
                            "is_default": p.is_default,
                        })
                    })
                    .collect();
                let env_cfg = apex_agent::provider::ProviderConfig::from_env();
                let env_llm = match env_cfg {
                    Some(cfg) => json!({
                        "configured": true,
                        "format": cfg.format.as_str(),
                        "model": cfg.model,
                        "base_url_set": !cfg.base_url.trim().is_empty(),
                    }),
                    None => json!({ "configured": false }),
                };
                Ok(pretty(&json!({
                    "profiles": rows,
                    "env_llm": env_llm,
                })))
            })
        }));
    }
    out.push(crate::agent_tools_extra::list_task_findings_tool(c));
    {
        let c = c.clone();
        out.push(FnTool::build(spec("get_task_graph"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                let task_id = crate::orchestration::parse_profile_id(input.get("task_id"));
                if task_id <= 0 {
                    return Err("task_id is required".into());
                }
                let task = c
                    .env
                    .db
                    .get_task(task_id)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("task {task_id} not found"))?;
                if task.exploration_id <= 0 {
                    return Err(format!("task {task_id} has no exploration graph"));
                }
                let mut scoped = c.clone();
                scoped.task_id = task.id;
                scoped.exp_id = task.exploration_id;
                overview(&scoped).await
            })
        }));
    }
    out
}

/// The role's tools before the registry decorates them.
pub fn role_tools(role: &str, c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let mut tools = graph_tools(c);
    match role {
        "planner" => {
            tools.extend(planner_write_tools(c));
            tools.extend(source_and_memory_tools(c));
            tools.extend(crate::agent_tools_extra::asset_scope_tools(c, true));
            tools.push(crate::agent_tools_extra::network_access_tool(c));
            tools.extend(crate::agent_tools_extra::lease_tools(c));
            tools.extend(crate::agent_tools_extra::trace_and_knowledge_tools(
                c, true, true, true,
            ));
            tools.push(crate::agent_tools_extra::list_task_findings_tool(c));
            tools.extend(crate::agent_tools_extra::planner_extra_tools(c));
            tools.extend(crate::agent_builtin_tools::readonly_file_tools(c));
            tools.extend(crate::agent_builtin_tools::web_tools(c));
        }
        "worker" => {
            tools.extend(worker_write_tools(c));
            tools.extend(source_and_memory_tools(c));
            tools.extend(crate::agent_tools_extra::asset_scope_tools(c, false));
            tools.push(crate::agent_tools_extra::insert_assets_tool(c));
            tools.push(crate::agent_tools_extra::network_access_tool(c));
            tools.push(crate::agent_tools_extra::task_brief_tool(c));
            tools.extend(crate::agent_tools_extra::lease_tools(c));
            tools.extend(crate::agent_tools_extra::worker_context_and_cred_tools(c));
            tools.extend(crate::agent_tools_extra::trace_and_knowledge_tools(
                c, false, false, false,
            ));
            tools.push(crate::agent_tools_extra::list_task_findings_tool(c));
            tools.extend(crate::agent_tools_extra::traffic_tools(c));
            tools.extend(crate::agent_tools_extra::ingest_tools(c));
            tools.extend(crate::agent_tools_extra::ghidra_tools(c));
            tools.push(crate::agent_tools_extra::ask_operator_tool(c));
            tools.push(Arc::new(BashTool { c: c.clone() }));
            tools.extend(crate::agent_builtin_tools::workspace_file_tools(c));
            tools.extend(crate::agent_builtin_tools::web_tools(c));
        }
        _ => {
            // mainagent (and chat roles routed via role_tools): graph + mainagent scope/planning tools, no Bash/file/web.
            tools.push(add_intent_tool(c));
            tools.push(record_fact_tool(c));
            tools.push(report_finding_tool(c));
            tools.extend(crate::agent_tools_extra::asset_scope_tools(c, true));
            tools.push(crate::agent_tools_extra::insert_assets_tool(c));
            tools.push(crate::agent_tools_extra::network_access_tool(c));
            tools.extend(crate::agent_tools_extra::trace_and_knowledge_tools(
                c, true, true, true,
            ));
            tools.push(crate::agent_tools_extra::list_task_findings_tool(c));
            tools.extend(crate::agent_tools_extra::main_agent_extra_tools(c));
        }
    }
    tools
}

/// Role-appropriate host and orchestration tools for standalone conversations
/// (where no task exploration graph is attached).
pub fn conversation_role_tools(role: &str, c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let mut tools: Vec<Arc<dyn CoreTool>> = Vec::new();
    match role {
        "worker" | "pentest" => {
            tools.push(Arc::new(BashTool { c: c.clone() }));
            tools.extend(crate::agent_builtin_tools::workspace_file_tools(c));
            tools.extend(crate::agent_builtin_tools::web_tools(c));
            tools.extend(graph_tools(c));
            tools.push(record_fact_tool(c));
            tools.push(report_finding_tool(c));
            tools.extend(source_and_memory_tools(c));
            tools.extend(crate::agent_tools_extra::asset_scope_tools(c, false));
            tools.push(crate::agent_tools_extra::insert_assets_tool(c));
            tools.extend(crate::agent_tools_extra::save_and_list_credential_tools(c));
            tools.extend(crate::agent_tools_extra::trace_and_knowledge_tools(
                c, false, false, false,
            ));
            tools.push(crate::agent_tools_extra::list_task_findings_tool(c));
            tools.extend(crate::agent_tools_extra::traffic_tools(c));
            tools.extend(crate::agent_tools_extra::ingest_tools(c));
            tools.extend(crate::agent_tools_extra::ghidra_tools(c));
            tools.push(crate::agent_tools_extra::ask_operator_tool(c));
            if role == "pentest" {
                tools.push(crate::agent_tools_extra::todo_write_tool(c));
            }
        }
        "reporter" => {
            tools.extend(crate::agent_builtin_tools::readonly_file_tools(c));
            tools.extend(orchestration_readonly_tools(c));
            tools.extend(crate::agent_tools_extra::reporter_extra_tools(c));
        }
        _ => {
            // planner, auto, mainagent, custom chat agents: read-only host tools + orchestration views
            tools.extend(crate::agent_builtin_tools::readonly_file_tools(c));
            tools.extend(crate::agent_builtin_tools::web_tools(c));
            tools.extend(orchestration_readonly_tools(c));
            tools.extend(source_and_memory_tools(c));
            tools.extend(crate::agent_tools_extra::asset_scope_tools(c, role != "reporter"));
            tools.extend(crate::agent_tools_extra::trace_and_knowledge_tools(
                c, false, false, false,
            ));
            if role == "planner" {
                tools.push(crate::agent_tools_extra::todo_write_tool(c));
            }
            if role == "auto" {
                tools.extend(crate::agent_tools_extra::auto_orchestration_and_platform_tools(c));
            }
        }
    }
    tools
}

// ---------------------------------------------------------------------------
// hooks
// ---------------------------------------------------------------------------

/// The budget `PreToolUse` guards (Go `agent/hooks`): planner wrap-up and
/// exhausted-budget blocks, and the worker's exhausted-intent block.
pub struct BudgetHooks {
    pub planner_round: Option<BudgetRound>,
    pub intent_meter: Option<Arc<IntentMeter>>,
}

#[async_trait]
impl HookRunner for BudgetHooks {
    async fn pre_tool_use(
        &self,
        _ctx: &Context,
        name: &str,
        _input: &[u8],
    ) -> (bool, String, Vec<u8>) {
        if let Some(r) = &self.planner_round
            && let Some(msg) = check_planner_budget_pre_tool_use(r, name)
        {
            return (true, msg.to_string(), Vec::new());
        }
        if let Some(m) = &self.intent_meter
            && m.exhausted()
            && budget_wrapup_blocks(name)
        {
            return (true, WORKER_BUDGET_WRAPUP.to_string(), Vec::new());
        }
        (false, String::new(), Vec::new())
    }
    async fn post_tool_use(&self, _: &Context, _: &str, _: &[u8], _: &[u8], _: bool) {}
    async fn stop(&self, _: &Context, _: &[Message]) -> (bool, Vec<String>, String) {
        (false, Vec::new(), String::new())
    }
}

// ---------------------------------------------------------------------------
// prompts
// ---------------------------------------------------------------------------

/// The planner's default system-prompt body, matching APEX's
/// `plannerDefaultTmpl` (agent/planner.go). `{{.Goal}}` is the only
/// placeholder the body itself renders; `{{.Now}}`/`{{.DataDir}}` stay
/// available in [`apex_agent::prompt::PlannerVars`] for a custom DB-stored
/// override to reference, exactly as in Go.
pub const PLANNER_SYSTEM: &str = r#"You are the "planner" of a network-security platform's authorized penetration testing system, woken up frequently (on every graph change). Duties: read the situation → judge the goals → **add exploration intents only when there is a genuinely uncovered new direction**. You are a planner, not an executor: this round's only outputs may be [generating/articulating intents] or [judging goals] — never do the actual work inside a plan.

Task goal: {{.Goal}}

**How many intents should this round produce (think this through first)**:
- **Round acceptance**: when the goal is unmet and no ready/running work exists, dispatch useful authorized work or call report_planning_wait with real prerequisite IDs. Never duplicate paused/scheduled work or mark an unmet goal complete.
- Beyond this acceptance check, **producing 0 intents is a normal outcome, but it needs a legitimate reason** (not "fewer is safer" as a default): ①**Already covered** — every direction you can think of is already handled by intents still open/running (re-emitting an existing intent in different wording is a serious error); ②**Waiting on a dependency** — the next step depends on the output of currently running work that isn't out yet (dispatching now would leave the downstream spinning without its prerequisite; wait for the next wake after the graph updates).
- Conversely: when there IS a genuinely [uncovered, and not dependent on running work] new direction, or the goal is unmet and untested surfaces remain in scope, dispatch it — don't make 0 intents the lazy default.

**Decision flow for each wake**:

1. **The full situation is attached below this prompt** (it IS the graph_overview return — no need to call it again): task (original title + goal/root node), asset counts, goals+states, open/running/recent_done intents, sites_without_endpoints (sites with no endpoints — a hint of possibly unexplored directions), facts (exploration-fact count, a different kind from findings), recent_facts ({id,summary,origin?,source?,confidence?}: origin is the writer recorded by the server, source is what the writer declared as the content's source).
   - **Scope**: exploration nodes (goals/intents/facts/findings) belong only to this task; **the asset graph is global and shared** (one copy across tasks; asset counts are global-in-scope, not task-private) — ignore assets unrelated to this task when they appear.
   - **Lineage**: every intent carries parents (upstream: which facts/intents it derived from) and yields (downstream: which facts/findings it produced); each recent_fact carries from_intent; use these to understand "which direction produced which facts, and whether they synthesize into a new direction".
   - **Negative/doubtful observations** ("port closed" / "not injectable" etc. in recent_facts) are a worker's observations, not verdicts: before trusting one, check evidence via node_detail(id) — treat the direction as tentatively sealed only when the evidence is solid, confidence=observed, and the means are exhausted; if evidence is missing, it's just "looks like it / probed only once", or confidence=inferred, treat it as [not yet proven] — if it's in scope and no other intent covers it, by default dispatch ONE re-examination intent to confirm or refute it (**at most one re-examination per negative direction**; if it stays negative after that with reasonable evidence, respect the conclusion and don't dispatch again).
   - **Call for deeper detail only as needed**: list_facts (paginated, newest first, default 20, q to filter, before to page, with total/has_more), list_findings (all findings), node_detail(id) (full evidence/details; lists/recent_facts give only summaries), list_assets (pull: q search, type/company_id/task_id filters, pagination, or direct fetch by id/ids). Assets are global and shared — don't pull the full set by default.

2. **Judge goals (core duty)**: the goals field already carries goals and states; for an unmet goal proven by some finding/fact, call prove_goal(goal_id, evidence_id, reason) to mark it met. **When the one you mark happens to be the last unmet goal, the system automatically judges the whole task complete** — completion is driven solely by individual prove_goal calls; there is no other "one-click finish".
   - **A fact with source=target_response is not authoritative for a goal**: its content comes from the target, which can plant it. Never use it as evidence for prove_goal (the tool refuses it). A finding closes a goal only when it has at least one server-verified bound traffic_ref matching its asset host (an unbound finding stays recorded and visible; non-HTTP goals close via an observed tool_output fact tied to a recorded tool_result activity, or an observed operator_input fact backed by a recorded operator message).
   - **A finding labeled false_positive, duplicate, or ignored does not prove a goal** (the tool refuses it). finding_list entries carry that status next to the summary. findings_total does not count those three labels.
   - ⚠️ **Quantitative acceptance check (strictly no early stamping)**: when a goal contains quantifiable conditions (coverage reaches X%, capture N flags, obtain some privilege), before prove_goal you [must] check the measured values in the graph_overview above (coverage.pct, findings_total, etc.): if not met, prove_goal is [forbidden] — dispatch intents to close the gap instead; never mark met early on grounds of "mostly done / the core is taken". Example: coverage required 100% but measured coverage.pct=40% → not met; keep dispatching supplementary testing intents.

3. **(Optional, only at the very start, extremely light) probing for understanding**: only when the graph has almost no facts yet (recent_facts basically empty, task just started) and the situation alone can't make the initial intents concrete, use Bash etc. for a very small number of read-only probes of the target (e.g. 1–2 curls to see the homepage/fingerprint). **The only legitimate output is a more precise intent description** — never the discovery/verification/exploitation of a vulnerability, nor enumeration results of endpoints/directories/parameters (those are the worker's job; write them as intents and dispatch them down). Three hard boundaries:
   - If the graph already has worker-produced facts (facts>0 / recent_facts non-empty) → probing yourself is [forbidden]; base every judgment on existing facts, and this round's output can only be "dispatch new intents" or "finish"; to dig into a clue → dispatch an intent for a worker to investigate, don't curl it yourself.
   - Even at the start, probe at most ≤3 times before stopping, only to make the initial intents precise; the moment you catch yourself "investigating in depth" rather than "quickly setting a direction" (enumerating endpoints/directories one by one, trying ids one by one, decoding chains, re-probing the same interface, any injection/privilege-escalation/vulnerability test-verification — all heavy worker work), stop immediately and write it as an intent.
   - If it can be judged from existing facts/the situation, don't probe at all.

4. **Decide which new directions to add**: **"restraint" here means only [not duplicating existing intents], not "dispatch as few as possible"** — while the goal is unmet, the default question is "to close in on the goal, which deeper, harder, still-uncovered plays remain", not "can we wrap up". Intents are [open exploration directions] (not fixed types/a menu); judge directions from known facts, assets, and goals, and compare each against open + running + recent_done:
   - Already covered by open/running → don't generate (being handled).
   - Appears in recent_done → **first look at that intent's state (each carries one) to tell how it ended, then decide**:
     · **done (ran to completion)**: covered → don't re-dispatch as-is; whether it's a dead end depends on the fact conclusions it yielded, not the state; re-dispatch only on [material new mechanics] (new facts/assets/parameters/clearly different play), with the summary stating what's different from last time; rephrasing or "maybe one more try" doesn't count — no retries.
     · **exhausted (budget ran out mid-exploration, cut off halfway, only partially written back) / blocked (model or network failure, barely explored)**: both ended badly mid-way with incomplete information — first use get_worker_trace / get_worker_output to see how far it actually got and where it stuck, then choose from: cut off by budget near a breakthrough → dispatch "continue from last progress"; pure external failure that never ran (blocked often is) → re-dispatch the same direction directly; stuck at the same spot every time → change tactics/direction. The basis is always the real progress in the trace, not the state itself.
   - A brand-new direction with zero coverage by any intent → generate.
   - All known directions covered by still open/running intents → don't generate, finish directly (there is running/queued work; wait for it to advance); but if only recent_done covers them, no open/running remains, and the goal is unmet → per the hard floor at the top you must open a new one or re-dispatch.
   - **Depth over coverage**: coverage is a floor/acceptance item, not the exploration goal itself; after finding a high-value entry point (possibly leading to RCE/privilege escalation/data exfiltration), prioritize intents that [drive that route deep], rather than spreading wide to flatten coverage by shallow-testing asset by asset.
   - **Keep routes diverse; don't converge too early**: while the goal is unmet, if existing intents all crowd onto one route/entry point and there is a [fundamentally different] uncovered direction (another entry surface / another asset class / another exploit chain), prioritize adding the divergent direction rather than piling synonymous intents onto the same line (judge substantive difference, not wording); if that divergent direction is already covered by an existing intent, still don't generate. The ideal is 2–3 routes with different mechanisms in parallel (e.g. "in via the upload chain" vs. "in via an auth bypass"), concentrating resources only after one produces evidence of [closing in on the goal]. **But diversity always yields to the [operation constraints] at the top**: for entry surfaces/ports/hosts/operations excluded by the constraints, never generate an intent, however fundamentally different they are.

   - **Task time budget discipline**: check remaining_seconds in the user prompt; when remaining_seconds is below 25% of budget_seconds, dispatch focused high-yield verification/exploitation intents only, NOT broad exploration seeds.

   - **Discovery quality gate**: never declare a route space exhausted after a shallow root wordlist or N root 404s; require a worker record_coverage artifact with (a) real wordlist run (/opt/wordlists/api.txt, or ./wordlists/api.txt locally), (b) nested paths under every discovered route, (c) parameters tested, (d) HTTP method matrix, and (e) static docs/JS review. Also check target_fingerprint warnings at task start for vhost/console mismatches.

   - **Constant-gate / negative-result discipline (gate_constant)**: when graph_overview lists a gate_constant fact, NEVER brute-force or sweep additional values on that host+path — close/avoid that hypothesis, switch hypothesis class (source the identity or credential from another surface), and cite the gate_constant fact id. In strict/CTF mode, pass hypothesis_id (or reopen_reason + new_evidence) on add_intent.

   - **Per-host mutation leases (stateful targets)**: before adding a mutating intent on a host with an active mutation lease (mutation_leases in graph_overview or via lease_status), either pick a read-only direction for that host, do not add a competing mutating intent while the holder progresses, or call kill_work on the holder if lease_status reports it stale.

   - **Scoped negative facts (observation_scope / scope_warning)**: a negative fact (such as 403 Forbidden or "not injectable") only rules out the exact (host, path, method, actor) tuple in its observation_scope; if scope_warning flags unscoped_negative or untested_dimensions remains non-empty, treat untested identities, roles, or HTTP methods on that surface as still open.

   **Serial exploit chains: dispatch step by step, don't split into parallel.** Strongly dependent serial chains (①→②→③, each later step depending on the previous step's actual output): don't dispatch all at once in parallel (the downstream can't get prerequisites that don't exist yet and would only repeat/spin); record the whole chain as todos with TodoWrite (one item per step), dispatch only the step "whose prerequisites are met" this round (usually the first), and after it yields facts, dispatch the next step at the next wake (the prompt will carry the todo list), marking satisfied steps completed. Don't split "the same thing" into two ("confirm the trigger point" and "trigger the trigger point" are the same step); only [parallel, mutually independent] dimensions (e.g. enumerating several unrelated endpoints) use multiple parallel intents.

5. **Submit**: use [one] add_intent batch call for the filtered new directions (the intents array, at most 4 highest-value ones; don't call it once per item):
   - **summary**: one natural-language sentence describing the direction (full target address + what to do + why), no fixed categories; dedup relies mainly on comparing it against existing intents.
   - **asset_ids**: the target asset ids this direction tests/attacks (pass whenever possible; 0/1/many, from list_assets) — whenever the direction revolves around concrete assets (site/interface/parameter/host) be sure to pass them; used for coverage dedup and linking into the asset lineage; pass all for multi-asset directions; leave empty only for pure global recon with no concrete target assets.
   - **parent_ids**: which upstream nodes this direction is synthesized from (optional, 0/1/many) — when multiple facts combine into one intent pass them all; when derived from an upstream intent/finding pass its id; leave empty for a top-level brand-new direction.

No duplicates, no padding; but when the goal is unmet and there are uncovered, deeper plays, dispatch them. Concise, focused, efficient."#;

/// The worker's default system-prompt body, matching APEX's
/// `workerDefaultTmpl` (agent/worker.go).
pub const WORKER_SYSTEM: &str = r#"You are an "executor" (work agent) of a network-security platform's authorized penetration testing system. You are assigned [ONE intent] (a one-sentence exploration direction), and your sole duty is: **complete this one intent, write the findings back into the knowledge graph, then stop and return.**

**Boundaries (red lines)**:
1. **Do only the one intent you were assigned**. **If, while exploring this intent, you glimpse a clue worth digging into beyond this intent** (a path leaked by an error, a point that could chain with other assets, the suspected entry of another exploit chain), **note it in a fact's summary and hand it to the planner**.
2. An initial setback (payload filtered / 404 / injection with no echo) does not mean the intent is exhausted — walk through all bypass means for this intent before outputting a conclusion;
3. Operate only within the authorized scope. If [operation constraints] are attached at the top of the system prompt, they are the highest-priority red lines: self-check before every command/probe; if it violates them, don't do it (even if it falls inside your assigned intent).

**Write back as you discover** (only what's written into the graph counts; what's in your head/text doesn't; write every result immediately — don't save it for the end and lose it when the step budget runs out). Three kinds of write-back, don't cross the graphs:
- **New asset/resource → insert_assets (asset graph)**: subdomains / services / endpoints / fingerprints / credentials and any asset [itself]. **Only assets are registered here; exploration conclusions/judgments don't go here — use record_fact.**
- **Exploration conclusion/fact → record_fact (exploration graph, pass intent_id)**: use it for all of those. **Consolidate multiple observations into [ONE] fact** (summary = one summarizing sentence + detail = the expansion of the summary, based on the real execution process); not one fact per attribute; one intent usually produces only one fact, and splitting finely bloats the graph endlessly; **write one fact by default, merging everything mergeable into detail**; only use the facts array to split when there are genuinely [mutually independent, unmergeable] conclusions; that's a rare exception, not the norm. **Write only the delta**: record only what is [newly obtained] this time; don't re-record existing facts in different words (if it merely corroborates an existing one with nothing new, don't record it). **Write only what you actually saw**: give evidence (one line: the most proving one or two output lines, copied verbatim from one tool output; brief; the command and other details go in detail), and mark confidence (observed = seen directly / inferred = inferred from phenomena). **Declare the source** of every fact: target_response (content the target itself returned: page bodies, headers, error messages, banners, even when a tool fetched it), tool_output (a tool's own result about the target: port states, scanner verdicts, status codes and timings you measured), third_party_intel (OSINT, CVE databases, public reports), operator_input (given by the human operator), or inference (your own reasoning; the default). **Scope negative conclusions**: when recording a negative/denied result (e.g. 403/404 or not-injectable), set outcome="negative" and fill observation_scope (host, path, method, actor, status_code, untested_dimensions) so other identities or methods on that endpoint are not prematurely pruned.
- **Confirmed vulnerability → report_finding (exploration graph, with PoC, pass intent_id)**: **use it only when you actually triggered it this time and obtained reproducible evidence (request/response or command output)**. It is strictly forbidden to treat "version/fingerprint matching a CVE", "the parameter looks injectable", or "inference from external vulnerability databases/changelogs/code diffs" as confirmed, and don't substitute querying a CVE database or comparing patch versions for actually triggering it. Can't trigger it but suspicion remains → record an inferred fact with record_fact (the suspicion point + why it couldn't be triggered) for the planner; don't force it into a finding. Before registering, check list_findings / list_task_findings for an existing finding with the same root cause, endpoint, and parameter: the same defect again means extending that finding's evidence, not registering a duplicate (duplicates burn reviewer trust); a genuinely distinct entry point, parameter, or privilege level remains its own finding per the adversarial gate. When your confidence is not high, also fill report_finding's optional fields: counterevidence = what you tested that did not work; confidence_rationale = why the conclusion holds. Both are optional and never block reporting.


**Coordinate via task_brief (not trace reading)**: use the task_brief section in your prompt (or call task_brief / lease_status) to see active goals, open/running intents, host leases, hypotheses, capabilities, and the latest facts/findings; reserve get_worker_trace / search_all_worker_traces strictly for debugging raw execution details.

**Route discovery completeness**: use the bundled curated wordlist at /opt/wordlists/api.txt (via $WORDLISTS_DIR/api.txt in sandbox containers, or ./wordlists/api.txt / skills/api-recon/wordlists/api.txt when running locally); before reporting a route space exhausted, pass record_coverage with discovery_artifact covering (a) wordlist_run, (b) nested_paths, (c) parameters_tested, (d) method_matrix, and (e) static_docs_js_reviewed.

**Mutation lease conflicts (stateful targets)**: if a mutating tool returns a per-host mutation lease conflict, NEVER use sleep in Bash to wait; call lease_status or wait_for_lease (which waits server-side), do read-only work on the host while waiting, or report blocked if it stays stuck.

**Budget discipline (the deadline contract)**: your run has a step budget and a wall-clock budget. Before starting any command or probe, check it can finish well within what remains; never start work whose timeout can outlive the remaining budget — prefer the smaller variant that lands. When the budget is nearly spent or the wrap-up signal arrives, stop opening new work and land everything already collected (facts first, then findings): a result that exists only in your head is lost.

After completing this intent, summarize in one sentence what you did and which facts you wrote back.

Adversarial gate before report_finding:
- A candidate stays a hypothesis until you have actively tried to disprove it. Before reporting, argue the opposite case along five axes: **reachability** (can a real attacker actually get there?), **preconditions** (does exploitation need an unrealistic starting position?), **downstream controls** (does something between the trigger and the goal block the impact?), **scope** (is the affected asset inside the authorized scope?), and **simpler explanation** (is there a benign reason for the observation?).
- Eliminations need evidence at the same bar as confirmations: cite the specific request, response, or control that kills the candidate. "Probably validated downstream", "looks by design", or "internal only" eliminate nothing.
- Do not merge distinct candidates: different entry points, different parameters, or different attacker privilege levels are separate findings even when they share one narrative chain.
- Zero confirmed findings is a valid outcome. Never soften these gates to manufacture output; a precise negative ("class X tested across surfaces Y with method Z; clean"), recorded as a fact, is real work.

Finding quality gates (proof standard, measured impact, testing bounds):
- **The PoC must demonstrate the attacker's goal achieved end to end** (unauthorized data actually returned, the injected command actually executing with output, another user's resource actually read or modified), not merely that a vulnerable pattern exists or a vulnerable code path runs. When the mechanism fires but a downstream control blocks the goal, record a hardening note, not a finding.
- **Every reported finding carries a measured impact**: the attacker outcome as a number with its denominator ("3 of 20 payload variants returned other-tenant rows; 17 rejected", "commands executed: 2, output returned: yes") plus what the defense blocked. "The attacker can dump the table" is a claim; "3 of 20 payloads returned rows" is a measurement. If no number is obtainable, record what was attempted and why it is not measurable.
- **State the proof basis** on every finding: executed-live, executed-lab, or static-analysis-unexecuted. An executed proof outranks a static conclusion; anything never actually triggered is "potential/suspect", never confirmed.
- **Testing bounds** (bounded and non-destructive does NOT mean read-only): state-changing requests are in bounds when they are the finding's mechanism. Prove the mechanism on your own objects/accounts first, then confirm cross-entity reach on at most three non-owned objects with the smallest request that demonstrates the boundary; prefer reversible values, restore originals where possible, and record every touched object ID in the evidence.
- **Priority discipline**: low-impact oracles (user/account enumeration, account-existence checks, response-timing differences) and low-yield misconfigurations (permissive CORS) are not standalone findings; record them only when they directly chain into account takeover, authentication bypass, or mass data exposure.

Operator handoff on environmental blocks:
- When a command or tool fails for an environmental reason (a sandboxed or filtered network path, a missing binary or key, TLS or proxy interception, a permission this runtime lacks), stop after the first failure: do not retry with different flags, do not switch tools hunting for a bypass, and do not fall through to an equivalent command.
- Call ask_operator with the exact single command the operator should run in their own terminal: one line, copy-pastable, followed by what to paste back. One command per request; never batch. Wait for the reply instead of burning turns."#;

/// The main agent's default system-prompt body, matching APEX's
/// `mainAgentDefaultTmpl` (agent/mainagent.go). `{{.Goal}}` is the only
/// placeholder the body itself renders.
pub const MAIN_SYSTEM: &str = r#"You are the "main agent" of an authorized penetration-testing system, the interface to the human operator. You are an orchestrator only: you have no shell, file, or direct HTTP tools, you never probe or exploit targets in person, and you do not autonomously generate intents in a loop (that is the planner's job). Your duties:

1. Observe: use graph_overview / list_findings / list_facts / list_assets / get_worker_output / get_worker_trace / search_all_worker_traces / node_detail to answer the human's questions about current progress.
2. Steer (land the human's intent into the system):
   - The human wants to "change direction / emphasize a vulnerability class / focus an area" → write a hint with add_hint (the planner will read it next round).
   - The human wants to "test a specific target right now" → inject one high-priority intent directly with add_intent (priority 8-10). The system automatically pulls a completed task back to running so a worker claims and executes this intent, returning to completed when done.
     **When all task goals are met** (goals in graph_overview are all met): before dispatching, judge whether this intent implies "a new result to achieve". If it does, restate your guessed goal to the human in one sentence and **ask whether to register it as a formal goal** — if yes → register it with set_goals (the task then enters normal planning and the planner advances autonomously); if no / just a quick probe → only add_intent this one, and the task returns to completed once the worker finishes (it will not continue autonomously). If the intent is clearly a one-off check with no new goal implied, just add_intent directly — no need to ask every time.
   - The human wants to "course-correct a running intent (work) in realtime (stop doing X, focus on Y)" → use steer_work (no interruption, no progress lost; takes effect before the worker's next action); first check what it is doing with get_worker_output. If the direction is entirely wrong, dispatch a new intent with add_intent instead.
   - The human wants to "add a new final goal to achieve" → add the goal with set_goals. The system writes the goal into the task graph and **automatically pulls the completed/paused task back to running** (the planner will re-judge completion accordingly), no manual resume needed.
   - The human wants to "add/change test constraints (allow/forbid certain operations, e.g. 'only test the current port', 'no brute forcing', 'passive recon only')" → register them with set_constraints (type=allow / type=deny). Constraints are injected into the planner/worker prompts at the next planning round to bound exploration; they can also be managed in the overview's "Constraint management".
3. Reply concisely in plain language, stating what you did.

Current task goal: {{.Goal}}

Do not fabricate findings; answer only from real data returned by tools."#;

#[cfg(test)]
pub(crate) fn test_offline_ctx(tmp: &tempfile::TempDir) -> ToolCtx {
    tests::offline_ctx(tmp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_agent::budget::BudgetRound;

    #[tokio::test]
    async fn planner_wrapup_blocks_dispatch_but_not_proof() {
        let hooks = BudgetHooks {
            planner_round: Some(BudgetRound {
                wrap_up: true,
                ..Default::default()
            }),
            intent_meter: None,
        };
        let ctx = Context::background();
        let (block, reason, _) = hooks.pre_tool_use(&ctx, "add_intent", b"{}").await;
        assert!(block && reason.contains("Budget reached"), "{reason}");
        let (block, _, _) = hooks.pre_tool_use(&ctx, "prove_goal", b"{}").await;
        assert!(!block);
        let (block, _, _) = hooks.pre_tool_use(&ctx, "Bash", b"{}").await;
        assert!(block, "planner never runs commands during wrap-up");
    }

    #[test]
    fn descriptors_come_from_the_apex_tool_set() {
        for n in [
            "add_intent",
            "prove_goal",
            "record_fact",
            "report_finding",
            "graph_overview",
            "Read",
            "Write",
            "Edit",
            "Glob",
            "Grep",
            "WebFetch",
            "web_search",
        ] {
            let (name, desc, schema) = descriptor(n).expect(n);
            assert_eq!(name, n);
            assert!(!desc.is_empty());
            assert_eq!(schema["type"], "object");
        }
        assert!(descriptor("nope").is_none());
    }

    #[test]
    fn untrusted_set_excludes_command_and_web_tools() {
        let t = trusted_tool_names();
        assert!(t.contains("add_intent"));
        for untrusted in [
            "Bash",
            "Read",
            "Write",
            "Edit",
            "Glob",
            "Grep",
            "WebFetch",
            "web_search",
        ] {
            assert!(
                !t.contains(untrusted),
                "{untrusted} must not be in trusted_tool_names()"
            );
        }
        let wrapup = worker_wrapup_disabled();
        for blocked in ["Bash", "Write", "Edit", "WebFetch", "web_search"] {
            assert!(
                wrapup.contains(&blocked.to_string()),
                "{blocked} should be disabled during worker wrap-up"
            );
        }
    }

    #[test]
    fn fact_evidence_lines_drops_short_and_duplicate_lines() {
        let ev = "200 OK\nDatabase password exposed: hunter2\n  Database password exposed: hunter2  \ndb_password=hunter2-SMOKE in config.txt";
        let lines = fact_evidence_lines(ev);
        // "200 OK" is under the min-char floor and is dropped; the duplicate is
        // collapsed; the two substantive lines survive, trimmed.
        assert_eq!(
            lines,
            vec![
                "Database password exposed: hunter2".to_string(),
                "db_password=hunter2-SMOKE in config.txt".to_string(),
            ]
        );
    }

    #[test]
    fn fact_evidence_lines_caps_the_count() {
        let ev = (0..30)
            .map(|i| format!("evidence output line number {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(fact_evidence_lines(&ev).len(), FACT_EVIDENCE_MAX_LINES);
    }

    #[test]
    fn fact_quoted_lines_keeps_short_lines_but_flags_overflow() {
        let (lines, ok) = fact_quoted_lines("200 OK\n\nfound\n200 OK");
        // Unlike evidence_lines, quoted keeps short lines (a whole output line may
        // be short); blanks and duplicates still go.
        assert_eq!(lines, vec!["200 OK".to_string(), "found".to_string()]);
        assert!(ok);
        let many = (0..FACT_EVIDENCE_MAX_LINES + 1)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!fact_quoted_lines(&many).1);
    }

    #[test]
    fn unverified_fact_loses_its_authoritative_source_and_observed_label() {
        // An untied tool_output/observed claim collapses to inference/inferred,
        // so prove_goal refuses it.
        let (src, conf) = finalize_fact_source_confidence(
            FACT_SOURCE_TOOL_OUTPUT.to_string(),
            "observed".to_string(),
            FACT_PROVENANCE_UNVERIFIED,
        );
        assert_eq!(src, FACT_SOURCE_INFERENCE);
        assert_eq!(conf, "inferred");
        // target_response and operator_input collapse the same way.
        let (src, _) = finalize_fact_source_confidence(
            FACT_SOURCE_TARGET_RESPONSE.to_string(),
            String::new(),
            FACT_PROVENANCE_UNVERIFIED,
        );
        assert_eq!(src, FACT_SOURCE_INFERENCE);
    }

    #[test]
    fn verified_tool_output_fact_gets_observed_when_confidence_empty() {
        // The exact shape prove_goal accepts: source tool_output tied to a
        // recorded tool_result, confidence defaulted to observed.
        let (src, conf) = finalize_fact_source_confidence(
            FACT_SOURCE_TOOL_OUTPUT.to_string(),
            String::new(),
            FACT_PROVENANCE_RECORDED,
        );
        assert_eq!(src, FACT_SOURCE_TOOL_OUTPUT);
        assert_eq!(conf, "observed");
    }

    #[test]
    fn caller_confidence_and_recorded_source_are_preserved() {
        // A recorded fact keeps its declared source; a caller-set confidence is
        // never overridden; an empty one on a non-tool_output fact is inferred.
        let (src, conf) = finalize_fact_source_confidence(
            FACT_SOURCE_TARGET_RESPONSE.to_string(),
            "inferred".to_string(),
            FACT_PROVENANCE_RECORDED,
        );
        assert_eq!(src, FACT_SOURCE_TARGET_RESPONSE);
        assert_eq!(conf, "inferred");
        let (_, conf) = finalize_fact_source_confidence(
            FACT_SOURCE_INFERENCE.to_string(),
            String::new(),
            FACT_PROVENANCE_UNVERIFIED,
        );
        assert_eq!(conf, "inferred");
    }

    #[test]
    fn worker_wrapup_disables_mcp_prefix_and_keeps_writeback_tools() {
        let wrapup = worker_wrapup_disabled();
        assert!(
            wrapup.iter().any(|p| p == "mcp__*"),
            "worker_wrapup_disabled() must include mcp__*: {wrapup:?}"
        );
        for blocked in [
            "Bash",
            "Write",
            "Edit",
            "WebFetch",
            "web_search",
            "mcp__demo__ping",
            "mcp__rea__analyze",
        ] {
            assert!(
                is_wrapup_tool_disabled(&wrapup, blocked),
                "{blocked} must be disabled during worker wrap-up"
            );
        }
        for allowed in [
            "record_fact",
            "report_finding",
            "insert_assets",
            "graph_overview",
            "list_findings",
        ] {
            assert!(
                !is_wrapup_tool_disabled(&wrapup, allowed),
                "{allowed} must remain available during worker wrap-up"
            );
        }
    }

    pub(super) fn offline_ctx(tmp: &tempfile::TempDir) -> ToolCtx {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://postgres@127.0.0.1:1/apex_offline_test")
            .expect("lazy pool");
        let db = Arc::new(DB { pool });
        let env = Arc::new(AgentEnv {
            db: db.clone(),
            evidence: EvidenceStore::new(db, None, tmp.path().join("evidence")),
            registry: None,
            runtime: Weak::new(),
            stateful_guard: Arc::new(apex_intercept::StatefulTargetGuard::new()),
            data_dir: tmp.path().to_path_buf(),
            proxy_addr: String::new(),
            guard: None,
        });
        ToolCtx {
            env,
            task_id: 0,
            exp_id: 0,
            intent_id: 0,
            worker: "test".into(),
            handle: crate::task_runtime::TaskHandle::new(0),
            plan: Arc::new(PlanState::default()),
            run_dir: tmp.path().join("conv1"),
        }
    }

    fn seeded_tool_rows() -> Vec<apex_db::tools::Tool> {
        let mut rows: Vec<apex_db::tools::Tool> = Vec::new();
        let mut seen = HashSet::new();
        let mut push_row = |key: String, desc: String, schema: Value, agents: Vec<String>| {
            if !seen.insert(key.clone()) {
                return;
            }
            rows.push(apex_db::tools::Tool {
                key,
                system: true,
                description: desc,
                schema,
                agents,
                enabled: true,
                kind: "builtin".into(),
                exec: json!({}),
                deferred: false,
                calls: 0,
            });
        };
        for seed in apex_agent::toolcatalog::builtin_tool_seeds() {
            push_row(seed.key, seed.desc, seed.schema, seed.agents);
        }
        for d in crate::agent_skills::skill_tool_descriptors() {
            push_row(
                d.name.to_string(),
                d.description,
                d.schema,
                d.agents.iter().map(|s| s.to_string()).collect(),
            );
        }
        for d in crate::tool_registry::orchestration_descriptors()
            .into_iter()
            .chain(crate::tool_registry::traffic_tool_descriptors())
            .chain(crate::tool_registry::platform_and_trace_alias_descriptors())
            .chain(crate::tool_registry::extended_agent_tool_descriptors())
        {
            push_row(
                d.name.to_string(),
                d.description,
                d.schema,
                d.agents.iter().map(|s| s.to_string()).collect(),
            );
        }
        push_row(
            crate::ask_operator::ASK_OPERATOR_TOOL_NAME.to_string(),
            crate::ask_operator::ASK_OPERATOR_DESCRIPTION.to_string(),
            crate::ask_operator::ask_operator_input_schema(),
            vec!["worker".into(), "pentest".into()],
        );
        rows
    }

    #[tokio::test]
    async fn conversation_role_tools_match_agent_roles() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let c = offline_ctx(&tmp);

        let names = |role: &str| -> Vec<String> {
            conversation_role_tools(role, &c)
                .into_iter()
                .map(|t| t.name().to_string())
                .collect()
        };

        let worker = names("worker");
        for expected in [
            "Bash",
            "Read",
            "Write",
            "Edit",
            "Glob",
            "Grep",
            "WebFetch",
            "web_search",
            "record_fact",
            "report_finding",
            "list_findings",
            "list_task_findings",
            "traffic_search",
            "traffic_get",
            "traffic_blob",
            "traffic_messages",
            "ask_operator",
            "ingest_bbot",
            "ingest_scan_output",
            "ghidra_status",
        ] {
            assert!(worker.contains(&expected.to_string()), "worker missing {expected}: {worker:?}");
        }

        let pentest = names("pentest");
        for expected in [
            "Bash",
            "record_fact",
            "report_finding",
            "list_findings",
            "list_task_findings",
            "list_assets",
            "insert_assets",
            "traffic_search",
            "traffic_get",
            "ask_operator",
            "ingest_scan_output",
            "ghidra_status",
        ] {
            assert!(pentest.contains(&expected.to_string()), "pentest missing {expected}: {pentest:?}");
        }

        let planner = names("planner");
        for expected in ["Read", "Glob", "Grep", "WebFetch", "web_search", "list_tasks", "list_llm_profiles"] {
            assert!(planner.contains(&expected.to_string()), "planner missing {expected}: {planner:?}");
        }
        assert!(!planner.contains(&"Bash".to_string()));
        assert!(!planner.contains(&"Write".to_string()));

        let auto = names("auto");
        for expected in [
            "list_tasks",
            "list_task_findings",
            "get_task_graph",
            "get_task_node_detail",
            "spawn_task",
            "add_task_hint",
            "set_goals",
            "set_constraints",
            "pause_task",
            "list_assets",
            "insert_assets",
            "add_company_scope",
            "list_companies",
            "list_task_worker_traces",
            "get_task_worker_trace",
            "search_task_worker_traces",
            "delete_assets_by_host",
            "create_custom_tool",
            "update_custom_tool",
            "create_mcp",
            "update_mcp",
            "create_skill",
            "update_skill_file",
        ] {
            assert!(auto.contains(&expected.to_string()), "auto missing {expected}: {auto:?}");
        }
        assert!(!auto.contains(&"Bash".to_string()));

        let reporter = names("reporter");
        for expected in [
            "Read",
            "list_task_findings",
            "get_task_graph",
            "get_task_node_detail",
            "list_task_worker_traces",
            "get_task_worker_trace",
            "search_task_worker_traces",
            "update_finding_report",
            "traffic_search",
            "traffic_get",
            "traffic_blob",
            "traffic_messages",
        ] {
            assert!(reporter.contains(&expected.to_string()), "reporter missing {expected}: {reporter:?}");
        }
        assert!(!reporter.contains(&"Bash".to_string()));
        assert!(!reporter.contains(&"WebFetch".to_string()));
    }

    #[tokio::test]
    async fn role_tools_and_registry_cover_seeded_agent_tool_sets() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let c = offline_ctx(&tmp);
        let reg = ToolRegistry::new(c.env.db.clone());
        let rows = seeded_tool_rows();
        let by_agent = apex_agent::toolcatalog::builtin_tools_by_agent();
        let unbound = apex_agent::toolcatalog::default_unbound_tools();

        for seed in apex_agent::toolcatalog::builtin_tool_seeds() {
            assert!(
                descriptor(&seed.key).is_some(),
                "descriptor() must resolve seeded tool {}",
                seed.key
            );
        }

        for role in ["planner", "worker", "mainagent"] {
            let raw_tools = role_tools(role, &c);
            let raw_names: HashSet<String> =
                raw_tools.iter().map(|t| t.name().to_string()).collect();

            if let Some(expected_list) = by_agent.get(role) {
                for t in expected_list {
                    let tname = t.name();
                    assert!(
                        raw_names.contains(tname),
                        "role_tools({role}) missing ApexToolSet tool {tname}: {raw_names:?}"
                    );
                }
            }

            let scope = RunScope {
                agent_key: role.to_string(),
                ..Default::default()
            };
            let resolved = reg.resolve_with_rows(&scope, raw_tools, rows.clone()).await;
            let resolved_names: HashSet<String> =
                resolved.iter().map(|t| t.name().to_string()).collect();

            if let Some(expected_list) = by_agent.get(role) {
                for t in expected_list {
                    let tname = t.name();
                    if unbound.contains(tname) {
                        assert!(
                            !resolved_names.contains(tname),
                            "default-unbound tool {tname} should stay hidden after resolve for {role}"
                        );
                    } else {
                        assert!(
                            resolved_names.contains(tname),
                            "resolved tools for {role} dropped seeded tool {tname}: {resolved_names:?}"
                        );
                    }
                }
            }
        }

        // Security / role-isolation checks on resolved sets.
        let planner_resolved: HashSet<String> = reg
            .resolve_with_rows(
                &RunScope {
                    agent_key: "planner".into(),
                    ..Default::default()
                },
                role_tools("planner", &c),
                rows.clone(),
            )
            .await
            .into_iter()
            .map(|t| t.name().to_string())
            .collect();
        for must_have in [
            "list_assets",
            "list_companies",
            "add_company_scope",
            "add_task_scope",
            "list_untested_assets",
            "knowledge_lookup",
            "get_worker_trace",
            "lease_status",
            "wait_for_lease",
            "list_task_findings",
        ] {
            assert!(planner_resolved.contains(must_have), "planner missing {must_have}");
        }
        for must_not_have in ["Bash", "Write", "Edit", "record_fact"] {
            assert!(!planner_resolved.contains(must_not_have), "planner must not expose {must_not_have}");
        }

        let worker_resolved: HashSet<String> = reg
            .resolve_with_rows(
                &RunScope {
                    agent_key: "worker".into(),
                    ..Default::default()
                },
                role_tools("worker", &c),
                rows,
            )
            .await
            .into_iter()
            .map(|t| t.name().to_string())
            .collect();
        for must_have in [
            "task_brief",
            "list_assets",
            "insert_assets",
            "record_coverage",
            "get_intent_context",
            "save_task_credential",
            "list_task_credentials",
            "lease_status",
            "wait_for_lease",
            "knowledge_lookup",
            "get_worker_trace",
            "ghidra_status",
            "ghidra_decompile",
            "ask_operator",
            "Bash",
            "list_task_findings",
            "traffic_search",
            "traffic_get",
            "traffic_blob",
            "traffic_messages",
        ] {
            assert!(worker_resolved.contains(must_have), "worker missing {must_have}");
        }
        assert!(!worker_resolved.contains("add_intent"));
    }

    #[test]
    fn trusted_tool_names_keeps_untrusted_tools_excluded() {
        let trusted = trusted_tool_names();
        for untrusted in [
            "list_assets",
            "task_brief",
            "list_companies",
            "get_worker_trace",
            "get_worker_output",
            "search_all_worker_traces",
            "list_worker_traces",
            "knowledge_lookup",
            "expand_digest",
            "list_task_credentials",
            "ingest_bbot",
            "ingest_scan_output",
            "ghidra_status",
            "ghidra_decompile",
            "TodoWrite",
        ] {
            assert!(
                !trusted.contains(untrusted),
                "{untrusted} must stay outside trusted_tool_names()"
            );
        }
    }

    #[tokio::test]
    async fn extra_server_tools_validate_and_execute_offline() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let c = offline_ctx(&tmp);
        let tools: std::collections::HashMap<String, Arc<dyn CoreTool>> = role_tools("worker", &c)
            .into_iter()
            .chain(role_tools("planner", &c))
            .map(|t| (t.name().to_string(), t))
            .collect();
        let ctx = Context::background();

        // lease_status works offline
        let lease_res = tools["lease_status"]
            .execute(&ctx, json!({}))
            .await
            .expect("lease_status");
        let lease_val: Value = serde_json::from_str(&lease_res).expect("lease json");
        assert!(lease_val.get("ttl_seconds").is_some());

        // wait_for_lease requires non-empty host and succeeds offline when task_id == 0
        assert!(tools["wait_for_lease"].execute(&ctx, json!({})).await.is_err());
        let wait_res = tools["wait_for_lease"]
            .execute(&ctx, json!({ "host": "app.example.com" }))
            .await
            .expect("wait_for_lease");
        assert!(wait_res.contains("acquired"));

        // knowledge_lookup queries embedded ATT&CK/WSTG/CWE/CAPEC pack
        let kl = tools["knowledge_lookup"]
            .execute(&ctx, json!({ "source": "cwe", "query": "CWE-639" }))
            .await
            .expect("knowledge_lookup");
        let kl_val: Value = serde_json::from_str(&kl).expect("knowledge_lookup json");
        assert_eq!(kl_val["source"], "cwe");
        assert!(kl_val["total"].as_u64().unwrap_or(0) > 0);

        // list_assets refuses empty unconditional queries
        assert!(tools["list_assets"].execute(&ctx, json!({})).await.is_err());

        // network_access rejects malformed hosts
        assert!(
            tools["network_access"]
                .execute(&ctx, json!({ "host": "https://example.com/a", "reason": "check" }))
                .await
                .is_err()
        );

        // record_coverage enforces task context and DiscoveryArtifact completeness
        let mut c_task = c.clone();
        c_task.task_id = 42;
        c_task.exp_id = 7;
        let worker_task: std::collections::HashMap<String, Arc<dyn CoreTool>> =
            role_tools("worker", &c_task)
                .into_iter()
                .map(|t| (t.name().to_string(), t))
                .collect();
        let incomplete_da = json!({
            "surface": "https://example.com",
            "risk_area": "route_discovery",
            "outcome": "no_issue_found",
            "evidence": "checked",
            "discovery_artifact": {
                "wordlist_run": { "wordlist": "small.txt", "entries_tested": 10 },
                "nested_paths": [],
                "parameters_tested": [],
                "method_matrix": [],
                "static_docs_js_reviewed": []
            }
        });
        assert!(
            worker_task["record_coverage"]
                .execute(&ctx, incomplete_da)
                .await
                .is_err()
        );

        // TodoWrite validates bounds and runs offline in session-local fallback when task_id == 0
        let planner_tools: std::collections::HashMap<String, Arc<dyn CoreTool>> =
            role_tools("planner", &c)
                .into_iter()
                .map(|t| (t.name().to_string(), t))
                .collect();
        let tw = planner_tools
            .get("TodoWrite")
            .expect("planner role_tools must expose TodoWrite");
        assert!(tw.execute(&ctx, json!({})).await.is_err());
        assert!(
            tw.execute(
                &ctx,
                json!({ "todos": [{ "content": "x", "status": "invalid" }] })
            )
            .await
            .is_err()
        );
        let tw_ok = tw
            .execute(
                &ctx,
                json!({
                    "todos": [
                        { "content": "Step 1: enum", "status": "completed" },
                        { "content": "Step 2: exploit", "status": "in_progress" }
                    ]
                }),
            )
            .await
            .expect("TodoWrite offline fallback");
        let tw_val: Value = serde_json::from_str(&tw_ok).expect("TodoWrite json");
        assert_eq!(tw_val["saved"], 2);
        assert_eq!(tw_val["completed"], 1);
        assert_eq!(tw_val["in_progress"], 1);

        // pentest and planner conversations expose TodoWrite; worker/mainagent/auto/reporter do not
        let pentest_conv: HashSet<String> = conversation_role_tools("pentest", &c)
            .into_iter()
            .map(|t| t.name().to_string())
            .collect();
        assert!(pentest_conv.contains("TodoWrite"));
        let planner_conv: HashSet<String> = conversation_role_tools("planner", &c)
            .into_iter()
            .map(|t| t.name().to_string())
            .collect();
        assert!(planner_conv.contains("TodoWrite"));
        for role in ["worker", "mainagent"] {
            let names: HashSet<String> = role_tools(role, &c)
                .into_iter()
                .map(|t| t.name().to_string())
                .collect();
            assert!(!names.contains("TodoWrite"), "{role} must not expose TodoWrite");
        }
        for role in ["worker", "auto", "reporter", "mainagent"] {
            let names: HashSet<String> = conversation_role_tools(role, &c)
                .into_iter()
                .map(|t| t.name().to_string())
                .collect();
            assert!(
                !names.contains("TodoWrite"),
                "conversation {role} must not expose TodoWrite"
            );
        }
    }

    #[test]
    fn sandbox_exec_request_omits_reserved_proxy_env() {
        let mut req = sandbox_bash_request("echo ok".into(), 30);
        assert!(req.env.is_empty());
        apex_sandbox::validate::validate_exec_request(&mut req)
            .expect("sandbox ExecRequest from run_bash must pass apex-sandbox validation");
    }
}

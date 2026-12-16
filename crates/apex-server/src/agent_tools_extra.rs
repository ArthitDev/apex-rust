//! Additional server-backed agent tools wired into `agent_tools.rs`.
//!
//! Splits the asset/scope, coordination (`task_brief`, `lease_status`,
//! `wait_for_lease`, `record_coverage`, `get_intent_context`, credentials,
//! `network_access`, `ask_operator`), trace/digest/knowledge, planner control,
//! ingest, and Ghidra tool builders out of `agent_tools.rs` to keep both modules
//! concise and maintainable.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::net::IpAddr;
use std::path::Component;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use apex_agent::bbot_ingest_tool::{BBOT_MAX_LINE_BYTES, read_bbot_jsonl};
use apex_agent::core::{ApexAssetInputItem, ApexEgressPolicy, ApexTodoStore};
use apex_agent::todos::{
    TODO_WRITE_TOOL_NAME, format_todo_write_result, parse_todo_write_input,
};
use apex_agent::discovery_gate::{DiscoveryArtifact, discovery_coverage_fact_payload};
use apex_agent::hypothesis::decode_hypothesis_payload;
use apex_agent::knowledge_tool::knowledge_lookup_run;
use apex_agent::scan_ingest::{ApexScanIngest, SCAN_NOTABLE_MAX, read_ffuf_json, read_json_lines, read_nmap_xml};
use apex_agent::scan_ingest_tool::{SCAN_MAX_FILE_BYTES, open_scan_output, open_scan_output_in_base};
use apex_agent::task_brief::{LeaseStatus, TASK_BRIEF_RECENT_CAP, TaskBrief, trunc_output};
use apex_agent::tools::{clamp_tool_limit, parse_id, parse_id_list};
use apex_agent::tools_ghidra::{
    GHIDRA_POLL_TIMEOUT, base_name, clamp_non_negative, clamp_page, clip_tool_json,
    validate_ghidra_filter,
};
use apex_agent::tools_insert::{asset_input_label, asset_intercept_candidates, parse_asset_input_item, split_lines};
use apex_db::asset_intercept::AssetInterceptRule;
use apex_db::asset_intercept_match::{evaluate_asset_gate, valid_intercept_domain};
use apex_db::assets::{
    Asset, UpsertAppReq, UpsertEndpointReq, UpsertHTTPServiceReq, UpsertIPReq,
    UpsertOtherServiceReq, UpsertRootDomainReq, UpsertSubdomainReq,
};
use apex_db::constants::{
    KIND_DIGEST, KIND_FACT, KIND_FINDING, KIND_GOAL, KIND_HINT, KIND_INTENT, REL_DERIVED_FROM,
};
use apex_db::coverage_ledger::CoverageEntry;
use apex_db::exploration::Node;
use apex_db::task_credentials::TaskCredentialInput;
use apex_db::task_todos::TaskTodoInput;
use apex_sandbox::policy::is_never_allowed_ip;
use apex_db::DB;
use apex_support::harness::CoreTool;
use apex_support::llm::Context;
use apex_traffic::{ApexTraffic, FilterOptions};
use base64::Engine as _;
use serde_json::{Map, Value, json};
use url::Url;

use crate::agent_tools::{FnTool, ToolCtx, compact_node, pretty, s_of, spec};
use crate::ask_operator::{
    ASK_OPERATOR_DELIVERED, ask_operator_activity, ask_operator_text, goal_targets,
    stage_ask_operator_image, target_derived_hosts,
};

const MAX_LIST_ASSETS_IDS: usize = 100;
const MAX_INSERT_ASSETS_BATCH: usize = 1000;
const MAX_SCOPE_BATCH: usize = 200;
const MAX_SCOPE_KIND_BYTES: usize = 32;
const MAX_SCOPE_VALUE_BYTES: usize = 2048;
const MAX_COMPANY_SCOPE_LINES: usize = 1000;
const MAX_ASK_OPERATOR_QUESTION_BYTES: usize = 8192;
const MAX_RUN_PATH_BYTES: usize = 4096;
const MAX_TRACE_QUERY_BYTES: usize = 512;
const MAX_KNOWLEDGE_SOURCE_BYTES: usize = 32;
const MAX_SEARCH_BYTES: usize = 256;
const MAX_DSL_BYTES: usize = 1000;
const MAX_BATCH_CONTROL_ITEMS: usize = 100;
const MAX_CRED_DOMAIN_BYTES: usize = 253;
const MAX_CRED_USER_BYTES: usize = 512;
const MAX_CRED_PASS_BYTES: usize = 4096;
const MAX_CRED_NOTE_BYTES: usize = 2000;

fn redact_err(msg: impl AsRef<str>) -> String {
    apex_guard::redact_str(msg.as_ref())
}

fn tool_json(v: &Value) -> Result<String, String> {
    Ok(pretty(v))
}

fn require_task(c: &ToolCtx, tool: &str) -> Result<(), String> {
    if c.task_id <= 0 {
        return Err(format!("{tool} requires a task context"));
    }
    Ok(())
}

fn require_exp(c: &ToolCtx, tool: &str) -> Result<(), String> {
    if c.exp_id <= 0 {
        return Err(format!("{tool} requires a task exploration graph"));
    }
    Ok(())
}

async fn load_intercept_gate_rules(
    c: &ToolCtx,
) -> Result<(Vec<AssetInterceptRule>, Vec<AssetInterceptRule>), String> {
    let mut block_rules = c
        .env
        .db
        .list_asset_intercept_rules()
        .await
        .map_err(|e| format!("asset intercept rules are unavailable: {}", redact_err(e.to_string())))?;
    let mut allow_rules = Vec::new();
    if c.task_id > 0 {
        let (tb, ta) = c
            .env
            .db
            .assets()
            .task_intercept_rules_split(c.task_id)
            .await
            .map_err(|e| format!("task intercept rules are unavailable: {}", redact_err(e.to_string())))?;
        block_rules.extend(tb);
        allow_rules = ta;
    }
    Ok((block_rules, allow_rules))
}

async fn check_intercept_gate(
    c: &ToolCtx,
    domains: &[String],
    ips: &[String],
    urls: &[String],
) -> Result<(bool, String), String> {
    let (block_rules, allow_rules) = load_intercept_gate_rules(c).await?;
    let decision = evaluate_asset_gate(&block_rules, &allow_rules, domains, ips, urls);
    Ok((decision.allowed, decision.reason))
}

async fn insert_single_asset(
    c: &ToolCtx,
    item: &ApexAssetInputItem,
) -> Result<i64, String> {
    let typ = item.item_type.trim().to_ascii_lowercase();
    let store = c.env.db.assets();
    let task_id = c.task_id;
    let id = match typ.as_str() {
        "root_domain" => {
            store
                .upsert_root_domain(UpsertRootDomainReq {
                    domain: item.domain.clone(),
                    icp: String::new(),
                    task_id,
                })
                .await
                .map_err(|e| redact_err(e.to_string()))?
        }
        "subdomain" => {
            store
                .upsert_subdomain(UpsertSubdomainReq {
                    domain: item.domain.clone(),
                    record_type: String::new(),
                    record_value: Vec::new(),
                    icp: String::new(),
                    task_id,
                })
                .await
                .map_err(|e| redact_err(e.to_string()))?
        }
        "ip" => {
            let ports = item
                .open_ports
                .iter()
                .map(|p| apex_db::assets::PortService {
                    port: p.port,
                    service: p.service.clone(),
                })
                .collect();
            store
                .upsert_ip(UpsertIPReq {
                    ip: item.ip.clone(),
                    bound_domains: item.bound_domains.clone(),
                    open_ports: ports,
                    task_id,
                })
                .await
                .map_err(|e| redact_err(e.to_string()))?
        }
        "app" => {
            store
                .upsert_app(UpsertAppReq {
                    name: item.domain.clone(),
                    bundle_id: item.url.clone(),
                    category: String::new(),
                    description: item.page_title.clone(),
                    icp: String::new(),
                    company_id: None,
                    task_id,
                })
                .await
                .map_err(|e| redact_err(e.to_string()))?
        }
        "http_service" => {
            store
                .upsert_http_service(UpsertHTTPServiceReq {
                    url: item.url.clone(),
                    technologies: item.technologies.clone(),
                    status_code: item.status_code,
                    content_length: item.content_length,
                    page_title: item.page_title.clone(),
                    favicon_mmh3: String::new(),
                    auth: Vec::new(),
                    ip: item.ip.clone(),
                    task_id,
                })
                .await
                .map_err(|e| redact_err(e.to_string()))?
        }
        "other_service" | "service" if item.url.trim().is_empty() => {
            store
                .upsert_other_service(UpsertOtherServiceReq {
                    domain: item.domain.clone(),
                    ip: item.ip.clone(),
                    port: item.port,
                    service_name: item.service_name.clone(),
                    auth: Vec::new(),
                    task_id,
                })
                .await
                .map_err(|e| redact_err(e.to_string()))?
        }
        "service" => {
            store
                .upsert_http_service(UpsertHTTPServiceReq {
                    url: item.url.clone(),
                    technologies: item.technologies.clone(),
                    status_code: item.status_code,
                    content_length: item.content_length,
                    page_title: item.page_title.clone(),
                    favicon_mmh3: String::new(),
                    auth: Vec::new(),
                    ip: item.ip.clone(),
                    task_id,
                })
                .await
                .map_err(|e| redact_err(e.to_string()))?
        }
        "endpoint" => {
            store
                .upsert_endpoint(UpsertEndpointReq {
                    url: item.url.clone(),
                    method: item.service_name.clone(),
                    params: Vec::new(),
                    ip: item.ip.clone(),
                    task_id,
                })
                .await
                .map_err(|e| redact_err(e.to_string()))?
        }
        other => {
            return Err(format!("unsupported asset type {other:?}"));
        }
    };
    if c.exp_id > 0 && c.intent_id > 0 && id > 0 {
        let _ = c.store().anchor(c.intent_id, id).await;
    }
    Ok(id)
}

async fn insert_asset_items(c: &ToolCtx, items: &[ApexAssetInputItem]) -> Result<Value, String> {
    let (block_rules, allow_rules) = load_intercept_gate_rules(c).await?;
    let mut results = Vec::new();
    let mut errs = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let (domains, ips, urls) = asset_intercept_candidates(item);
        let decision = evaluate_asset_gate(&block_rules, &allow_rules, &domains, &ips, &urls);
        if !decision.allowed {
            errs.push(json!({
                "index": i,
                "error": format!(
                    "asset {} blocked by intercept rule ({}): insertion forbidden",
                    asset_input_label(item),
                    decision.reason
                ),
            }));
            continue;
        }
        match insert_single_asset(c, item).await {
            Ok(id) => results.push(json!({
                "index": i,
                "id": id,
                "type": item.item_type.trim(),
            })),
            Err(e) => errs.push(json!({
                "index": i,
                "error": redact_err(e),
            })),
        }
    }
    Ok(json!({
        "results": results,
        "errors": errs,
    }))
}

// ---------------------------------------------------------------------------
// Asset & scope tools
// ---------------------------------------------------------------------------

pub(crate) fn asset_scope_tools(c: &ToolCtx, allow_mutations: bool) -> Vec<Arc<dyn CoreTool>> {
    let mut out = Vec::new();
    {
        let c = c.clone();
        out.push(FnTool::build(spec("list_assets"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                let id = parse_id(input.get("id"));
                let ids = parse_id_list(input.get("ids"));
                if ids.len() > MAX_LIST_ASSETS_IDS {
                    return Err(format!("ids must contain at most {MAX_LIST_ASSETS_IDS} entries"));
                }
                let store = c.env.db.assets();
                if id > 0 {
                    let assets = store.get_by_ids(&[id]).await.map_err(|e| redact_err(e.to_string()))?;
                    return tool_json(&json!({ "count": assets.len(), "assets": assets }));
                }
                if !ids.is_empty() {
                    let assets = store.get_by_ids(&ids).await.map_err(|e| redact_err(e.to_string()))?;
                    return tool_json(&json!({ "count": assets.len(), "assets": assets }));
                }

                let mut dsl = s_of(&input, "dsl");
                if dsl.is_empty() {
                    dsl = s_of(&input, "q");
                }
                if dsl.len() > MAX_DSL_BYTES {
                    return Err(format!("dsl must be at most {MAX_DSL_BYTES} bytes"));
                }
                let typ = s_of(&input, "type");
                if typ.len() > 64 {
                    return Err("type must be at most 64 bytes".into());
                }
                let company_id = parse_id(input.get("company_id"));
                let task_id = parse_id(input.get("task_id"));
                let limit = input.get("limit").and_then(Value::as_i64).unwrap_or(10).clamp(1, 100);
                let offset = input.get("offset").and_then(Value::as_i64).unwrap_or(0).max(0);

                if dsl.is_empty() && typ.is_empty() && company_id <= 0 && task_id <= 0 {
                    return Err(
                        "dsl must not be empty when id/ids are not passed: unconditional queries over all assets are not allowed; please provide query conditions"
                            .into(),
                    );
                }

                let (assets, total): (Vec<Asset>, i64) = if !dsl.is_empty() {
                    let rows = store
                        .query_dsl_for_company(&dsl, &typ, task_id, company_id, limit, offset)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?;
                    let cnt = store
                        .count_dsl_for_company(&dsl, &typ, task_id, company_id)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?;
                    (rows, cnt)
                } else if task_id > 0 {
                    let rows = store
                        .query_by_task(task_id, &typ, limit, offset)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?;
                    let cnt = store
                        .count_by_task(task_id, &typ)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?;
                    (rows, cnt)
                } else if company_id > 0 {
                    let rows = store
                        .query_by_company(company_id, &typ, limit, offset)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?;
                    let cnt = store
                        .count_by_company(company_id, &typ)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?;
                    (rows, cnt)
                } else {
                    let rows = store
                        .query_by_type(&typ, limit, offset)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?;
                    let cnt = store
                        .count_by_type(&typ)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?;
                    (rows, cnt)
                };
                tool_json(&json!({ "count": assets.len(), "total": total, "assets": assets }))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("list_companies"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                let q = s_of(&input, "search").to_ascii_lowercase();
                if q.len() > MAX_SEARCH_BYTES {
                    return Err(format!("search must be at most {MAX_SEARCH_BYTES} bytes"));
                }
                let list = c
                    .env
                    .db
                    .companies()
                    .list_companies()
                    .await
                    .map_err(|e| redact_err(e.to_string()))?;
                let filtered: Vec<_> = list
                    .into_iter()
                    .filter(|co| q.is_empty() || co.company.name.to_ascii_lowercase().contains(&q))
                    .collect();
                tool_json(&json!({ "count": filtered.len(), "companies": filtered }))
            })
        }));
    }
    if allow_mutations {
        let c2 = c.clone();
        out.push(FnTool::build(spec("add_company_scope"), move |input| {
            let c = c2.clone();
            Box::pin(async move {
                let company = s_of(&input, "company");
                if company.is_empty() || company.len() > 256 {
                    return Err("company must be 1-256 bytes".into());
                }
                let lines = split_lines(&s_of(&input, "scope"));
                if lines.is_empty() {
                    return Err("scope must contain at least one entry".into());
                }
                if lines.len() > MAX_COMPANY_SCOPE_LINES {
                    return Err(format!(
                        "scope must contain at most {MAX_COMPANY_SCOPE_LINES} entries"
                    ));
                }
                let reason = s_of(&input, "reason");
                if reason.is_empty() || reason.len() > 2000 {
                    return Err("reason is required (1-2000 bytes)".into());
                }
                let logo = s_of(&input, "logo");
                if !logo.is_empty() {
                    if logo.len() > 2048 {
                        return Err("logo URL must be at most 2048 bytes".into());
                    }
                    let u = Url::parse(&logo).map_err(|_| "logo must be a valid http/https URL".to_string())?;
                    if !matches!(u.scheme(), "http" | "https")
                        || !u.username().is_empty()
                        || u.password().is_some()
                    {
                        return Err("logo must be an http/https URL without credentials".into());
                    }
                }
                let cs = c.env.db.companies();
                let (company_id, created) = cs
                    .upsert_company(&company, &logo)
                    .await
                    .map_err(|e| redact_err(e.to_string()))?;
                let report = cs
                    .add_scope(company_id, &lines, &reason, false)
                    .await
                    .map_err(|e| redact_err(e.to_string()))?;
                tool_json(&json!({
                    "company_id": company_id,
                    "created": created,
                    "added": report.added,
                    "skipped": report.skipped,
                    "invalid": report.invalid,
                    "validation_errors": report.validation_errors,
                }))
            })
        }));
        let c3 = c.clone();
        out.push(FnTool::build(spec("add_task_scope"), move |input| {
            let c = c3.clone();
            Box::pin(async move {
                require_task(&c, "add_task_scope")?;
                let reason = s_of(&input, "reason");
                if reason.is_empty()
                    || reason.len() > 2000
                    || reason.chars().any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
                {
                    return Err("reason is required (1-2000 bytes, no control characters)".into());
                }
                let entries = input.get("entries").and_then(Value::as_array).cloned();
                let items: Vec<Value> = match entries {
                    Some(arr) if !arr.is_empty() => arr,
                    _ => vec![input.clone()],
                };
                if items.len() > MAX_SCOPE_BATCH {
                    return Err(format!("entries must contain at most {MAX_SCOPE_BATCH} items"));
                }
                let store = c.env.db.assets();
                let mut added = Vec::new();
                for e in items {
                    let kind = e.get("kind").and_then(Value::as_str).unwrap_or("").trim();
                    let value = e.get("value").and_then(Value::as_str).unwrap_or("").trim();
                    if kind.is_empty() || value.is_empty() {
                        return Err("each scope entry requires kind and value".into());
                    }
                    if kind.len() > MAX_SCOPE_KIND_BYTES
                        || value.len() > MAX_SCOPE_VALUE_BYTES
                        || kind.chars().any(char::is_control)
                        || value.chars().any(char::is_control)
                    {
                        return Err(format!(
                            "scope entry kind must be at most {MAX_SCOPE_KIND_BYTES} bytes and value at most {MAX_SCOPE_VALUE_BYTES} bytes, without control characters"
                        ));
                    }
                    let sc = store
                        .add_agent_scope(c.task_id, kind, value, &reason, "agent")
                        .await
                        .map_err(|err| redact_err(err.to_string()))?;
                    added.push(json!({
                        "id": sc.id,
                        "task_id": sc.task_id,
                        "kind": sc.kind,
                        "value": sc.value,
                        "source": sc.source,
                        "reason": sc.reason,
                    }));
                }
                tool_json(&json!({ "added": added }))
            })
        }));
        let c4 = c.clone();
        out.push(FnTool::build(spec("list_untested_assets"), move |input| {
            let c = c4.clone();
            Box::pin(async move {
                require_task(&c, "list_untested_assets")?;
                require_exp(&c, "list_untested_assets")?;
                let page = input.get("page").and_then(Value::as_i64).unwrap_or(1).clamp(1, 10_000);
                let page_size = input
                    .get("page_size")
                    .and_then(Value::as_i64)
                    .unwrap_or(10)
                    .clamp(1, 100);
                let offset = (page - 1) * page_size;
                let typ = s_of(&input, "type");
                if typ.len() > 64 {
                    return Err("type must be at most 64 bytes".into());
                }
                let (assets, total) = c
                    .env
                    .db
                    .assets()
                    .list_untested_assets_with_sources(c.task_id, &typ, page_size, offset)
                    .await
                    .map_err(|e| redact_err(e.to_string()))?;
                tool_json(&json!({
                    "assets": assets,
                    "total": total,
                    "page": page,
                    "page_size": page_size,
                }))
            })
        }));
    }
    out
}

pub(crate) fn insert_assets_tool(c: &ToolCtx) -> Arc<dyn CoreTool> {
    let c = c.clone();
    FnTool::build(spec("insert_assets"), move |input| {
        let c = c.clone();
        Box::pin(async move {
            let arr = input
                .get("assets")
                .and_then(Value::as_array)
                .ok_or_else(|| "invalid input: assets array is required".to_string())?;
            if arr.len() > MAX_INSERT_ASSETS_BATCH {
                return Err(format!(
                    "assets batch exceeds maximum of {MAX_INSERT_ASSETS_BATCH} items"
                ));
            }
            let items: Vec<ApexAssetInputItem> = arr.iter().map(parse_asset_input_item).collect();
            let res = insert_asset_items(&c, &items).await?;
            tool_json(&res)
        })
    })
}

// ---------------------------------------------------------------------------
// Coordination, leases, credentials, coverage & network tools
// ---------------------------------------------------------------------------

pub(crate) fn task_brief_tool(c: &ToolCtx) -> Arc<dyn CoreTool> {
    let c = c.clone();
    FnTool::build(spec("task_brief"), move |_| {
        let c = c.clone();
        Box::pin(async move {
            require_exp(&c, "task_brief")?;
            let st = c.store();
            let goals = st.list_by_kind(KIND_GOAL, 200).await.map_err(|e| redact_err(e.to_string()))?;
            let intents = st.list_by_kind(KIND_INTENT, 200).await.map_err(|e| redact_err(e.to_string()))?;
            let facts = st.list_by_kind(KIND_FACT, 200).await.map_err(|e| redact_err(e.to_string()))?;
            let findings = st.list_by_kind_page(KIND_FINDING, 0, TASK_BRIEF_RECENT_CAP as i64).await.map_err(|e| redact_err(e.to_string()))?.0;

            let mut brief = TaskBrief::default();
            for g in goals {
                if g.state == "open" {
                    let mut summary = s_of(&g.payload, "summary");
                    if summary.is_empty() {
                        summary = s_of(&g.payload, "text");
                    }
                    brief.active_goals.push(json!({
                        "id": g.id,
                        "summary": trunc_output(&summary, 200),
                    }));
                }
            }
            for i in intents {
                if matches!(i.state.as_str(), "open" | "running") {
                    brief.open_and_running_intents.push(json!({
                        "id": i.id,
                        "state": i.state,
                        "worker": i.origin,
                        "summary": trunc_output(&s_of(&i.payload, "summary"), 200),
                    }));
                }
            }
            let leases = c.env.stateful_guard.lease_statuses(&c.task_id.to_string(), "");
            brief.lease_status = leases
                .into_iter()
                .map(|l| LeaseStatus {
                    host: l.host,
                    holder_intent_id: l.holder_intent_id,
                    age_seconds: l.age_seconds,
                    last_heartbeat_age_seconds: l.last_heartbeat_age_seconds,
                    stale: l.stale,
                })
                .collect();

            for f in &facts {
                let raw = serde_json::to_vec(&f.payload).unwrap_or_default();
                if let Some(hp) = decode_hypothesis_payload(&raw, &f.state) {
                    if hp.status != "closed" {
                        brief.open_hypotheses.push(json!({
                            "id": f.id,
                            "hypothesis": trunc_output(&hp.hypothesis, 200),
                            "direction": hp.direction,
                        }));
                    }
                    continue;
                }
                if s_of(&f.payload, "subtype") == "capability" {
                    let entry = json!({
                        "id": f.id,
                        "holder": s_of(&f.payload, "holder"),
                        "verb": s_of(&f.payload, "verb"),
                        "object": s_of(&f.payload, "object"),
                    });
                    if s_of(&f.payload, "status") == "required" {
                        brief.capabilities_required.push(entry);
                    } else if s_of(&f.payload, "status") != "closed" {
                        brief.capabilities_held.push(entry);
                    }
                }
            }
            for f in facts.iter().take(TASK_BRIEF_RECENT_CAP) {
                brief.last_facts.push(compact_node(f));
            }
            for fi in &findings {
                brief.last_findings.push(compact_node(fi));
            }
            let out = json!({
                "task_id": c.task_id,
                "intent_id": c.intent_id,
                "brief": brief,
            });
            tool_json(&out)
        })
    })
}

pub(crate) fn lease_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let mut out = Vec::new();
    {
        let c = c.clone();
        out.push(FnTool::build(spec("lease_status"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                let host = s_of(&input, "host");
                if host.len() > 253 {
                    return Err("host must be at most 253 bytes".into());
                }
                let enabled = apex_intercept::stateful_guard_enabled();
                let ttl_seconds = c.env.stateful_guard.effective_ttl().as_secs() as i64;
                let leases = c.env.stateful_guard.lease_statuses(&c.task_id.to_string(), &host);
                tool_json(&json!({
                    "enabled": enabled,
                    "ttl_seconds": ttl_seconds,
                    "leases": leases,
                }))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build_ctx(spec("wait_for_lease"), move |ctx, input| {
            let c = c.clone();
            Box::pin(async move {
                let host = s_of(&input, "host");
                if host.is_empty() || host.len() > 253 {
                    return Err("host is required (1-253 bytes)".into());
                }
                if ctx.is_cancelled() {
                    return Err("cancelled".into());
                }
                let max_wait_s = input
                    .get("max_wait_s")
                    .and_then(Value::as_i64)
                    .unwrap_or(120)
                    .clamp(1, 300);
                let task_key = c.task_id.to_string();
                let res = tokio::select! {
                    _ = ctx.cancel.cancelled() => return Err("cancelled".into()),
                    r = c.env.stateful_guard.wait_for_mutation_lease(
                        &task_key,
                        &host,
                        c.intent_id,
                        Duration::from_secs(max_wait_s as u64),
                        Duration::from_secs(2),
                    ) => r,
                };
                let val = serde_json::to_value(res).map_err(|e| redact_err(e.to_string()))?;
                tool_json(&val)
            })
        }));
    }
    out
}

pub(crate) fn worker_context_and_cred_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let mut out = Vec::new();
    {
        let c = c.clone();
        out.push(FnTool::build(spec("get_intent_context"), move |_| {
            let c = c.clone();
            Box::pin(async move {
                require_exp(&c, "get_intent_context")?;
                let st = c.store();
                let node = if c.intent_id > 0 {
                    st.get_node(c.intent_id).await.map_err(|e| redact_err(e.to_string()))?
                } else {
                    None
                };
                let refs = if c.intent_id > 0 {
                    let (ref_ids, _, _) = st
                        .intent_reference_ids(c.intent_id, 0, 50)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?;
                    let mut items = Vec::with_capacity(ref_ids.len());
                    for id in ref_ids {
                        if let Ok(Some(n)) = st.get_node_with_sources(id).await {
                            items.push(compact_node(&n));
                        }
                    }
                    items
                } else {
                    Vec::new()
                };
                let constraints = st.list_constraints().await.unwrap_or_default();
                tool_json(&json!({
                    "task_id": c.task_id,
                    "intent_id": c.intent_id,
                    "node": node.map(|n| json!({
                        "id": n.id,
                        "kind": n.kind,
                        "state": n.state,
                        "origin": n.origin,
                        "payload": n.payload,
                    })),
                    "references": refs,
                    "constraints": constraints,
                }))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("record_coverage"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                require_task(&c, "record_coverage")?;
                let mut surface = s_of(&input, "surface");
                let mut risk_area = s_of(&input, "risk_area");
                let actor = s_of(&input, "actor");
                let mut outcome = s_of(&input, "outcome");
                let mut evidence = s_of(&input, "evidence");
                let mut reason = s_of(&input, "reason");
                let note = s_of(&input, "note");
                let asset_ids = parse_id_list(input.get("asset_ids"));

                if let Some(da_val) = input.get("discovery_artifact").filter(|v| !v.is_null()) {
                    let da: DiscoveryArtifact = serde_json::from_value(da_val.clone())
                        .map_err(|e| format!("invalid discovery_artifact: {e}"))?;
                    let missing = da.missing_checks();
                    if !missing.is_empty() {
                        return Err(format!(
                            "discovery_artifact is incomplete: {}",
                            missing.join("; ")
                        ));
                    }
                    if c.exp_id > 0 {
                        let target = if surface.is_empty() { "(task scope)" } else { &surface };
                        let payload = discovery_coverage_fact_payload(target, &da);
                        let _ = c
                            .store()
                            .add_node(KIND_FACT, &payload, 3, "confirmed", &c.worker, &[])
                            .await;
                    }
                }

                let store = c.env.db.assets();
                if !surface.is_empty() {
                    if risk_area.is_empty() {
                        return Err("risk_area is required when recording surface coverage".into());
                    }
                    if outcome.is_empty() {
                        return Err("outcome is required when recording surface coverage".into());
                    }
                    if evidence.is_empty() && !note.is_empty() {
                        evidence = note;
                    }
                    store
                        .record_coverage(
                            c.task_id,
                            CoverageEntry {
                                surface: surface.clone(),
                                risk_area: risk_area.clone(),
                                actor,
                                outcome: outcome.clone(),
                                evidence,
                                reason,
                                worker: c.worker.clone(),
                                intent_id: c.intent_id,
                                updated_at: chrono::Utc::now(),
                            },
                        )
                        .await
                        .map_err(|e| redact_err(e.to_string()))?;
                    return tool_json(&json!({
                        "recorded": 1,
                        "surface": surface,
                        "risk_area": risk_area,
                        "outcome": outcome,
                    }));
                }

                if asset_ids.is_empty() {
                    return Err("provide either surface+risk_area+outcome or asset_ids".into());
                }
                if asset_ids.len() > MAX_LIST_ASSETS_IDS {
                    return Err(format!(
                        "asset_ids must contain at most {MAX_LIST_ASSETS_IDS} entries"
                    ));
                }
                let assets = store
                    .get_by_ids_in_scope(c.task_id, &asset_ids)
                    .await
                    .map_err(|e| redact_err(e.to_string()))?;
                if assets.is_empty() {
                    return Err("none of the specified asset_ids were found in task scope".into());
                }
                if risk_area.is_empty() {
                    risk_area = "general".to_string();
                }
                if outcome.is_empty() {
                    outcome = apex_db::coverage_ledger::OUTCOME_NO_ISSUE_FOUND.to_string();
                }
                if evidence.is_empty() {
                    evidence = note.clone();
                }
                if reason.is_empty() {
                    reason = note;
                }
                let mut count = 0usize;
                for a in &assets {
                    surface = format!("{}:{}", a.r#type, a.intercept_label());
                    store
                        .record_coverage(
                            c.task_id,
                            CoverageEntry {
                                surface: surface.clone(),
                                risk_area: risk_area.clone(),
                                actor: actor.clone(),
                                outcome: outcome.clone(),
                                evidence: evidence.clone(),
                                reason: reason.clone(),
                                worker: c.worker.clone(),
                                intent_id: c.intent_id,
                                updated_at: chrono::Utc::now(),
                            },
                        )
                        .await
                        .map_err(|e| redact_err(e.to_string()))?;
                    count += 1;
                }
                tool_json(&json!({ "recorded": count }))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("save_task_credential"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                require_task(&c, "save_task_credential")?;
                let domain = s_of(&input, "domain");
                let username = s_of(&input, "username");
                // Preserve the exact password bytes: whitespace is significant.
                let password = input
                    .get("password")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let note = s_of(&input, "note");
                if domain.is_empty()
                    || domain.len() > MAX_CRED_DOMAIN_BYTES
                    || domain.chars().any(char::is_control)
                {
                    return Err("domain is required (1-253 bytes, no control characters)".into());
                }
                if username.is_empty()
                    || username.len() > MAX_CRED_USER_BYTES
                    || username.chars().any(char::is_control)
                {
                    return Err("username is required (1-512 bytes, no control characters)".into());
                }
                if password.is_empty() || password.len() > MAX_CRED_PASS_BYTES || password.contains('\0') {
                    return Err("password is required (1-4096 bytes)".into());
                }
                if note.len() > MAX_CRED_NOTE_BYTES || note.contains('\0') {
                    return Err("note must be at most 2000 bytes".into());
                }
                let cred = c
                    .env
                    .db
                    .upsert_task_credential(
                        c.task_id,
                        TaskCredentialInput {
                            domain,
                            username,
                            password: password.clone(),
                            source: "agent".to_string(),
                            note,
                        },
                    )
                    .await
                    .map_err(|e| {
                        let scrubbed = e.to_string().replace(&password, "[REDACTED]");
                        format!("save_task_credential failed: {}", redact_err(scrubbed))
                    })?;
                tool_json(&json!({
                    "id": cred.id,
                    "domain": cred.domain,
                    "username": cred.username,
                    "source": cred.source,
                    "note": cred.note,
                }))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("list_task_credentials"), move |_| {
            let c = c.clone();
            Box::pin(async move {
                require_task(&c, "list_task_credentials")?;
                let creds = c
                    .env
                    .db
                    .task_credentials(c.task_id)
                    .await
                    .map_err(|e| format!("list_task_credentials failed: {}", redact_err(e.to_string())))?;
                let out_creds: Vec<Value> = creds
                    .into_iter()
                    .map(|cred| {
                        json!({
                            "id": cred.id,
                            "domain": cred.domain,
                            "username": cred.username,
                            "password": cred.password,
                            "source": cred.source,
                            "note": cred.note,
                        })
                    })
                    .collect();
                tool_json(&json!({ "credentials": out_creds }))
            })
        }));
    }
    out
}

pub(crate) fn save_and_list_credential_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    // Subset for roles (e.g. pentest) that need task credentials without worker coverage tools.
    let mut out = Vec::new();
    for t in worker_context_and_cred_tools(c) {
        if matches!(t.name(), "save_task_credential" | "list_task_credentials") {
            out.push(t);
        }
    }
    out
}

pub(crate) fn network_access_tool(c: &ToolCtx) -> Arc<dyn CoreTool> {
    let c = c.clone();
    FnTool::build(spec("network_access"), move |input| {
        let c = c.clone();
        Box::pin(async move {
            let Some(obj) = input.as_object() else {
                return Err("NETWORK_INVALID_INPUT: expected one JSON object".into());
            };
            for k in obj.keys() {
                if k != "host" && k != "reason" {
                    return Err(format!("NETWORK_INVALID_INPUT: unknown field {k}"));
                }
            }
            let host_raw = obj.get("host").and_then(Value::as_str).unwrap_or("");
            let reason = s_of(&input, "reason");
            let canonical = if let Ok(ip) = host_raw.trim().parse::<IpAddr>() {
                ip.to_string()
            } else {
                valid_intercept_domain(host_raw.trim()).unwrap_or_default()
            };
            if canonical.is_empty()
                || canonical.len() > 253
                || host_raw != host_raw.trim()
                || host_raw.starts_with('.')
                || host_raw.contains(['/', '@', '*', '%', '[', ']'])
                || reason.is_empty()
                || reason.len() > 2000
                || reason.chars().any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
            {
                return Err(
                    "NETWORK_INVALID_INPUT: provide a DNS hostname or literal IP and a reason (1-2000 bytes); no URL, port, wildcard or CIDR"
                        .into(),
                );
            }
            require_task(&c, "network_access")?;

            let mut result = Map::new();
            result.insert("host".into(), json!(canonical));
            result.insert("connection_attempted".into(), json!(false));

            if let Ok(addr) = canonical.parse::<IpAddr>()
                && is_never_allowed_ip(addr)
            {
                result.insert("status".into(), json!("denied"));
                result.insert(
                    "next_action".into(),
                    json!("runner hard-deny policy blocks this address even with operator scope approval; do not request approval, retry or bypass the policy"),
                );
                return tool_json(&Value::Object(result));
            }
            if canonical == "localhost" || canonical.ends_with(".localhost") {
                result.insert("status".into(), json!("denied"));
                result.insert(
                    "next_action".into(),
                    json!("runner hard-deny policy blocks loopback hostnames even with operator scope approval; do not request approval, retry or bypass the policy"),
                );
                return tool_json(&Value::Object(result));
            }

            let (domains, ips) = if canonical.parse::<IpAddr>().is_ok() {
                (Vec::new(), vec![canonical.clone()])
            } else {
                (vec![canonical.clone()], Vec::new())
            };
            let (allowed, block_reason) = check_intercept_gate(&c, &domains, &ips, &[]).await?;
            if !allowed {
                result.insert("status".into(), json!("denied"));
                result.insert(
                    "reason".into(),
                    json!(block_reason),
                );
                result.insert(
                    "next_action".into(),
                    json!("operator block rule applies; stop accessing this destination. Do not retry or resubmit network_access unless the operator explicitly changes the policy"),
                );
                return tool_json(&Value::Object(result));
            }

            let grants = c
                .env
                .db
                .task_egress_grants(c.task_id)
                .await
                .map_err(|e| format!("NETWORK_POLICY_UNAVAILABLE: {}", redact_err(e.to_string())))?;
            let mut scope_domains = Vec::new();
            let mut scope_cidrs = Vec::new();
            for g in grants {
                let val = g.value.trim().to_string();
                if val.is_empty() {
                    continue;
                }
                if g.kind == "cidr" || g.kind == "ip" {
                    scope_cidrs.push(val);
                } else {
                    scope_domains.push(val);
                }
            }
            if !scope_domains.is_empty() || !scope_cidrs.is_empty() {
                let policy = ApexEgressPolicy::new(&c.task_id.to_string(), scope_domains, scope_cidrs)
                    .map_err(|_| "NETWORK_POLICY_UNAVAILABLE: invalid task scope".to_string())?;
                if policy.host_in_scope(&canonical) {
                    result.insert("status".into(), json!("in_scope"));
                    result.insert(
                        "next_action".into(),
                        json!("execute task work; runtime IP checks still apply; this is not a connectivity test"),
                    );
                    return tool_json(&Value::Object(result));
                }
            }

            let kind = if canonical.parse::<IpAddr>().is_ok() {
                "ip"
            } else {
                "subdomain"
            };
            c.env
                .db
                .assets()
                .add_agent_scope(
                    c.task_id,
                    kind,
                    &canonical,
                    &format!("Network access requested: {reason}"),
                    "agent",
                )
                .await
                .map_err(|e| {
                    format!(
                        "NETWORK_POLICY_UNAVAILABLE: cannot record request: {}",
                        redact_err(e.to_string())
                    )
                })?;
            result.insert("status".into(), json!("approval_pending"));
            result.insert(
                "approval_location".into(),
                json!("Task -> Overview -> Test scope (operator adds the same host/IP to approve it)"),
            );
            result.insert(
                "next_action".into(),
                json!("request already recorded; wait for operator approval or do independent work. Do not poll or resubmit network_access"),
            );
            tool_json(&Value::Object(result))
        })
    })
}

pub(crate) fn ask_operator_tool(c: &ToolCtx) -> Arc<dyn CoreTool> {
    let c = c.clone();
    FnTool::build(spec("ask_operator"), move |input| {
        let c = c.clone();
        Box::pin(async move {
            require_task(&c, "ask_operator")?;
            let question = s_of(&input, "question");
            if question.is_empty() {
                return Err("question is required".into());
            }
            if question.len() > MAX_ASK_OPERATOR_QUESTION_BYTES
                || question
                    .chars()
                    .any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
            {
                return Err(format!(
                    "question must be at most {MAX_ASK_OPERATOR_QUESTION_BYTES} bytes without control characters"
                ));
            }
            let image_path = input
                .get("image_path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if let Some(ref raw_path) = image_path
                && (raw_path.len() > MAX_RUN_PATH_BYTES || raw_path.contains('\0'))
            {
                return Err("invalid image_path".into());
            }
            let rt = c
                .env
                .runtime
                .upgrade()
                .ok_or_else(|| "ask_operator requires a live task runtime".to_string())?;
            let task = c
                .env
                .db
                .get_task(c.task_id)
                .await
                .map_err(|e| redact_err(e.to_string()))?
                .ok_or_else(|| format!("task {} not found", c.task_id))?;
            let att = if let Some(raw_path) = image_path {
                let data_dir = c.env.data_dir.clone();
                let task_id = c.task_id;
                let intent_id = c.intent_id;
                tokio::task::spawn_blocking(move || {
                    stage_ask_operator_image(&data_dir, task_id, intent_id, &raw_path)
                })
                .await
                .map_err(|e| format!("ask_operator staging join error: {e}"))??
            } else {
                Vec::new()
            };
            let goals = goal_targets(&task.goal);
            let derived = target_derived_hosts(&question, &goals);
            let text = ask_operator_text(&question);
            let mut act = ask_operator_activity(&text, &att, &derived);
            act.node_id = (c.intent_id > 0).then_some(c.intent_id);
            act.worker = c.worker.clone();
            rt.emit_activity(&task, act).await;
            if c.intent_id <= 0 {
                rt.pause_for_operator(c.task_id).await?;
                return Ok("Question delivered. Task paused pending operator input.".into());
            }
            if c.intent_id > 0 {
                rt.engine
                    .control_work_with_cause(
                        c.intent_id,
                        "pause",
                        Some(apex_agent::cancelcause::abort_operator_handoff()),
                    )
                    .map_err(|e| {
                        format!(
                            "question delivered to the operator, but pausing this intent failed: {}",
                            redact_err(e)
                        )
                    })?;
            }
            Ok(ASK_OPERATOR_DELIVERED.to_string())
        })
    })
}

// ---------------------------------------------------------------------------
// Knowledge, digests & worker traces
// ---------------------------------------------------------------------------

pub(crate) async fn resolve_task_scope(
    db: &DB,
    caller_task_id: i64,
    input: &Value,
    tool: &str,
) -> Result<apex_db::tasks::Task, String> {
    let req_id = crate::orchestration::parse_profile_id(input.get("task_id"));
    let effective_id = if caller_task_id > 0 {
        let id = if req_id > 0 { req_id } else { caller_task_id };
        if id != caller_task_id {
            let caller = db
                .get_task(caller_task_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "task not found".to_string())?;
            let (_, _, allowed) =
                crate::finding_workflow::finding_provenance_in_task(Some(&caller), Some(id));
            if !allowed {
                return Err(format!(
                    "{tool} refused: the current task cannot access task {id}"
                ));
            }
        }
        id
    } else {
        if req_id <= 0 {
            return Err("task_id is required".into());
        }
        req_id
    };
    db.get_task(effective_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("task {effective_id} not found"))
}

async fn resolve_exp_for_call(
    db: &DB,
    caller_task_id: i64,
    default_exp_id: i64,
    input: &Value,
    tool: &str,
) -> Result<(i64, i64), String> {
    let req_id = crate::orchestration::parse_profile_id(input.get("task_id"));
    if caller_task_id <= 0 && req_id <= 0 && default_exp_id > 0 {
        return Ok((0, default_exp_id));
    }
    if caller_task_id > 0 && req_id <= 0 && default_exp_id > 0 {
        return Ok((caller_task_id, default_exp_id));
    }
    let task = resolve_task_scope(db, caller_task_id, input, tool).await?;
    if task.exploration_id <= 0 {
        return Err(format!("task {} has no exploration graph", task.id));
    }
    Ok((task.id, task.exploration_id))
}

pub(crate) async fn run_list_task_findings(
    db: &DB,
    caller_task_id: i64,
    input: &Value,
) -> Result<String, String> {
    let task = resolve_task_scope(db, caller_task_id, input, "list_task_findings").await?;
    if task.exploration_id <= 0 {
        return Ok("[]".into());
    }
    let findings = db
        .exploration(task.exploration_id)
        .list_by_kind(KIND_FINDING, 500)
        .await
        .map_err(|e| e.to_string())?;
    let meta = db
        .finding_meta_by_node_id(task.id)
        .await
        .unwrap_or_default();
    let rows: Vec<Value> = findings
        .iter()
        .map(|n| {
            let mut v = compact_node(n);
            if let Some(obj) = v.as_object_mut() {
                obj.insert("task_id".into(), json!(task.id));
                let fid = if n.finding_id > 0 {
                    n.finding_id
                } else {
                    meta.get(&n.id).map(|m| m.id).unwrap_or(0)
                };
                if fid > 0 {
                    obj.insert("finding_id".into(), json!(fid));
                }
                if let Some(m) = meta.get(&n.id) {
                    if !m.status.is_empty() {
                        obj.insert("status".into(), json!(m.status));
                    }
                    if m.traffic_count > 0 {
                        obj.insert("traffic_count".into(), json!(m.traffic_count));
                    }
                }
            }
            v
        })
        .collect();
    tool_json(&Value::Array(rows))
}

pub(crate) async fn run_get_task_node_detail(
    db: &DB,
    caller_task_id: i64,
    input: &Value,
) -> Result<String, String> {
    let task = resolve_task_scope(db, caller_task_id, input, "get_task_node_detail").await?;
    let id = parse_id(input.get("id"));
    if id <= 0 {
        return Err("id is required".into());
    }
    if task.exploration_id <= 0 {
        return Err(format!("task {} has no exploration graph", task.id));
    }
    let Some(n) = db
        .exploration(task.exploration_id)
        .get_node(id)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Err(format!("exploration node {id} not found"));
    };
    let mut out = json!({
        "id": n.id,
        "task_id": task.id,
        "kind": n.kind,
        "state": n.state,
        "worker": n.origin,
        "priority": n.priority,
        "payload": n.payload,
        "anchors": n.anchors,
    });
    if n.kind == KIND_FINDING {
        let fid = if n.finding_id > 0 {
            n.finding_id
        } else {
            db.finding_id_by_node_id(n.id).await.unwrap_or(0)
        };
        if fid > 0
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("finding_id".into(), json!(fid));
        }
    }
    tool_json(&out)
}

pub(crate) async fn run_get_worker_trace(
    db: &DB,
    caller_task_id: i64,
    default_exp_id: i64,
    input: &Value,
) -> Result<String, String> {
    let id = parse_id(input.get("intent_id"));
    if id <= 0 {
        return Err("intent_id is required".into());
    }
    let (_, target_exp) =
        resolve_exp_for_call(db, caller_task_id, default_exp_id, input, "get_worker_trace").await?;
    let st = db.exploration(target_exp);
    let step_ids = parse_id_list(input.get("step_ids"));
    let q = s_of(input, "q");
    if q.len() > MAX_TRACE_QUERY_BYTES {
        return Err(format!("q must be at most {MAX_TRACE_QUERY_BYTES} bytes"));
    }
    let limit = clamp_tool_limit(
        input.get("limit").and_then(Value::as_i64).unwrap_or(50),
        50,
    ) as i64;
    if !step_ids.is_empty() {
        let capped: Vec<i64> = step_ids.into_iter().take(5).collect();
        let acts = st
            .activity_by_ids_with_sources(&capped)
            .await
            .map_err(|e| redact_err(e.to_string()))?;
        let steps: Vec<Value> = acts
            .into_iter()
            .filter(|a| a.node_id == Some(id))
            .map(|a| {
                json!({
                    "step_id": a.id,
                    "kind": a.kind,
                    "worker": a.worker,
                    "is_error": a.is_error,
                    "detail": a.detail,
                })
            })
            .collect();
        return tool_json(&json!({ "intent_id": id, "steps": steps }));
    }
    let acts = if q.is_empty() {
        st.activity_trace_with_sources(id, limit)
            .await
            .map_err(|e| redact_err(e.to_string()))?
    } else {
        st.activity_trace_search_with_sources(id, &q, limit)
            .await
            .map_err(|e| redact_err(e.to_string()))?
    };
    let steps: Vec<Value> = acts
        .into_iter()
        .map(|a| {
            let first = a.summary.lines().next().unwrap_or("");
            json!({
                "step_id": a.id,
                "kind": a.kind,
                "worker": a.worker,
                "is_error": a.is_error,
                "summary": trunc_output(first, 200),
            })
        })
        .collect();
    tool_json(&json!({ "intent_id": id, "steps": steps }))
}

pub(crate) async fn run_list_worker_traces(
    db: &DB,
    caller_task_id: i64,
    default_exp_id: i64,
    input: &Value,
) -> Result<String, String> {
    let (_, target_exp) =
        resolve_exp_for_call(db, caller_task_id, default_exp_id, input, "list_worker_traces")
            .await?;
    let limit = clamp_tool_limit(
        input.get("limit").and_then(Value::as_i64).unwrap_or(50),
        50,
    );
    let q = s_of(input, "q").to_ascii_lowercase();
    if q.len() > MAX_TRACE_QUERY_BYTES {
        return Err(format!("q must be at most {MAX_TRACE_QUERY_BYTES} bytes"));
    }
    let all = db
        .exploration(target_exp)
        .list_by_kind_with_sources(KIND_INTENT, 500)
        .await
        .map_err(|e| redact_err(e.to_string()))?;
    let mut works = Vec::new();
    for n in all {
        if !matches!(
            n.state.as_str(),
            "running" | "done" | "exhausted" | "blocked" | "stopped"
        ) {
            continue;
        }
        let summary = s_of(&n.payload, "summary");
        if !q.is_empty() && !summary.to_ascii_lowercase().contains(&q) {
            continue;
        }
        works.push(json!({
            "intent_id": n.id,
            "summary": summary,
            "state": n.state,
        }));
        if works.len() >= limit {
            break;
        }
    }
    tool_json(&json!({ "works": works }))
}

pub(crate) async fn run_search_worker_traces(
    db: &DB,
    caller_task_id: i64,
    default_exp_id: i64,
    default_intent_id: i64,
    input: &Value,
    tool: &str,
) -> Result<String, String> {
    let (_, target_exp) =
        resolve_exp_for_call(db, caller_task_id, default_exp_id, input, tool).await?;
    let q = s_of(input, "q");
    if q.is_empty() {
        return Err("q is required".into());
    }
    if q.len() > MAX_TRACE_QUERY_BYTES {
        return Err(format!("q must be at most {MAX_TRACE_QUERY_BYTES} bytes"));
    }
    let limit = clamp_tool_limit(
        input.get("limit").and_then(Value::as_i64).unwrap_or(100),
        100,
    ) as i64;
    let acts = db
        .exploration(target_exp)
        .activity_trace_search_all_with_sources(default_intent_id, &q, limit)
        .await
        .map_err(|e| redact_err(e.to_string()))?;
    let hits: Vec<Value> = acts
        .into_iter()
        .map(|a| {
            let first = a.summary.lines().next().unwrap_or("");
            json!({
                "intent_id": a.node_id.unwrap_or(0),
                "step_id": a.id,
                "worker": a.worker,
                "kind": a.kind,
                "is_error": a.is_error,
                "summary": trunc_output(first, 200),
            })
        })
        .collect();
    tool_json(&json!({ "query": q, "hits": hits }))
}

pub(crate) fn trace_and_knowledge_tools(
    c: &ToolCtx,
    include_digest: bool,
    include_output: bool,
    include_worker_traces_index: bool,
) -> Vec<Arc<dyn CoreTool>> {
    let mut out = Vec::new();
    {
        out.push(FnTool::build(spec("knowledge_lookup"), move |input| {
            Box::pin(async move {
                let source = s_of(&input, "source");
                if source.is_empty() || source.len() > MAX_KNOWLEDGE_SOURCE_BYTES {
                    return Err(format!(
                        "source is required (1-{MAX_KNOWLEDGE_SOURCE_BYTES} bytes)"
                    ));
                }
                let query = s_of(&input, "query");
                if query.is_empty() || query.len() > MAX_TRACE_QUERY_BYTES {
                    return Err(format!(
                        "query is required (1-{MAX_TRACE_QUERY_BYTES} bytes)"
                    ));
                }
                let res = tokio::task::spawn_blocking(move || knowledge_lookup_run(input, None))
                    .await
                    .map_err(|e| format!("knowledge_lookup join error: {e}"))?
                    .map_err(|e| redact_err(e.to_string()))?;
                if res.is_error {
                    Err(res.flatten().to_string())
                } else {
                    Ok(res.flatten().to_string())
                }
            })
        }));
    }
    if include_digest {
        let c = c.clone();
        out.push(FnTool::build(spec("expand_digest"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                require_exp(&c, "expand_digest")?;
                let id = parse_id(input.get("id"));
                if id <= 0 {
                    return Err("id is required".into());
                }
                let st = c.store();
                let mut found: Option<(Node, i64, apex_db::exploration::ExplorationStore<'_>)> = None;
                if let Some(n) = st.get_node(id).await.map_err(|e| redact_err(e.to_string()))?
                    && n.kind == KIND_DIGEST
                {
                    found = Some((n, 0, st));
                } else {
                    let srcs = st.direct_source_stores().await.map_err(|e| redact_err(e.to_string()))?;
                    for src in srcs {
                        if let Some(n) = src.store.get_node(id).await.map_err(|e| redact_err(e.to_string()))?
                            && n.kind == KIND_DIGEST
                        {
                            found = Some((n, src.task.task_id, src.store));
                            break;
                        }
                    }
                }
                let Some((digest, src_task_id, owner_store)) = found else {
                    return Err(format!("digest #{id} does not exist"));
                };
                let member_ids = owner_store
                    .digest_members(digest.id)
                    .await
                    .map_err(|e| redact_err(e.to_string()))?;
                let mut members = Vec::with_capacity(member_ids.len());
                for mid in member_ids {
                    if let Ok(Some(m)) = owner_store.get_node(mid).await {
                        members.push(compact_node(&m));
                    } else {
                        members.push(json!({ "id": mid, "missing": true }));
                    }
                }
                let mut out = json!({
                    "id": digest.id,
                    "body": s_of(&digest.payload, "body"),
                    "members": members,
                });
                if src_task_id > 0
                    && let Some(obj) = out.as_object_mut()
                {
                    obj.insert("source_task_id".into(), json!(src_task_id));
                }
                tool_json(&out)
            })
        }));
    }
    if include_output {
        let c = c.clone();
        out.push(FnTool::build(spec("get_worker_output"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                require_exp(&c, "get_worker_output")?;
                let id = parse_id(input.get("intent_id"));
                if id <= 0 {
                    return Err("intent_id is required".into());
                }
                let st = c.store();
                let acts = st
                    .activity_trace_with_sources(id, 200)
                    .await
                    .map_err(|e| redact_err(e.to_string()))?;
                let pick = acts
                    .into_iter()
                    .rev()
                    .find(|a| a.kind == "result" || a.kind == "text");
                let Some(a) = pick else {
                    return Ok("(this work has no output yet)".into());
                };
                let detail = st
                    .activity_detail_with_sources(a.id)
                    .await
                    .unwrap_or_default();
                let final_text = if detail.is_empty() { a.summary.clone() } else { detail };
                tool_json(&json!({
                    "intent_id": id,
                    "final_text": final_text,
                    "summary": a.summary,
                    "is_error": a.is_error,
                }))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("get_worker_trace"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                let id = parse_id(input.get("intent_id"));
                if id <= 0 {
                    return Err("intent_id is required".into());
                }
                let requested_tid = parse_id(input.get("task_id"));
                let target_exp = if c.exp_id > 0 || c.task_id > 0 {
                    if requested_tid > 0 && requested_tid != c.task_id {
                        return Err(
                            "cross-task access denied: get_worker_trace is scoped to the current task"
                                .into(),
                        );
                    }
                    require_exp(&c, "get_worker_trace")?;
                    c.exp_id
                } else if requested_tid > 0 {
                    if matches!(c.worker.as_str(), "worker" | "pentest") {
                        return Err(
                            "cross-task access denied: get_worker_trace is scoped to the current task"
                                .into(),
                        );
                    }
                    let task = c
                        .env
                        .db
                        .get_task(requested_tid)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?
                        .ok_or_else(|| format!("task {requested_tid} not found"))?;
                    task.exploration_id
                } else {
                    require_exp(&c, "get_worker_trace")?;
                    c.exp_id
                };
                if target_exp <= 0 {
                    return Err("task has no exploration graph".into());
                }
                let st = c.env.db.exploration(target_exp);
                let step_ids = parse_id_list(input.get("step_ids"));
                let q = s_of(&input, "q");
                if q.len() > MAX_TRACE_QUERY_BYTES {
                    return Err(format!("q must be at most {MAX_TRACE_QUERY_BYTES} bytes"));
                }
                let limit = clamp_tool_limit(
                    input.get("limit").and_then(Value::as_i64).unwrap_or(50),
                    50,
                ) as i64;
                if !step_ids.is_empty() {
                    let capped: Vec<i64> = step_ids.into_iter().take(5).collect();
                    let acts = st
                        .activity_by_ids_with_sources(&capped)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?;
                    let steps: Vec<Value> = acts
                        .into_iter()
                        .filter(|a| a.node_id == Some(id))
                        .map(|a| {
                            json!({
                                "step_id": a.id,
                                "kind": a.kind,
                                "worker": a.worker,
                                "is_error": a.is_error,
                                "detail": a.detail,
                            })
                        })
                        .collect();
                    return tool_json(&json!({ "intent_id": id, "steps": steps }));
                }
                let acts = if q.is_empty() {
                    st.activity_trace_with_sources(id, limit)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?
                } else {
                    st.activity_trace_search_with_sources(id, &q, limit)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?
                };
                let steps: Vec<Value> = acts
                    .into_iter()
                    .map(|a| {
                        let first = a.summary.lines().next().unwrap_or("");
                        json!({
                            "step_id": a.id,
                            "kind": a.kind,
                            "worker": a.worker,
                            "is_error": a.is_error,
                            "summary": trunc_output(first, 200),
                        })
                    })
                    .collect();
                tool_json(&json!({ "intent_id": id, "steps": steps }))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("search_all_worker_traces"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                require_exp(&c, "search_all_worker_traces")?;
                let q = s_of(&input, "q");
                if q.is_empty() {
                    return Err("q is required".into());
                }
                if q.len() > MAX_TRACE_QUERY_BYTES {
                    return Err(format!("q must be at most {MAX_TRACE_QUERY_BYTES} bytes"));
                }
                let limit = clamp_tool_limit(
                    input.get("limit").and_then(Value::as_i64).unwrap_or(100),
                    100,
                ) as i64;
                let acts = c
                    .store()
                    .activity_trace_search_all_with_sources(c.intent_id, &q, limit)
                    .await
                    .map_err(|e| redact_err(e.to_string()))?;
                let hits: Vec<Value> = acts
                    .into_iter()
                    .map(|a| {
                        let first = a.summary.lines().next().unwrap_or("");
                        json!({
                            "intent_id": a.node_id.unwrap_or(0),
                            "step_id": a.id,
                            "worker": a.worker,
                            "kind": a.kind,
                            "is_error": a.is_error,
                            "summary": trunc_output(first, 200),
                        })
                    })
                    .collect();
                tool_json(&json!({ "query": q, "hits": hits }))
            })
        }));
    }
    if include_worker_traces_index {
        let c = c.clone();
        out.push(FnTool::build(spec("list_worker_traces"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                require_exp(&c, "list_worker_traces")?;
                let limit = clamp_tool_limit(
                    input.get("limit").and_then(Value::as_i64).unwrap_or(50),
                    50,
                );
                let q = s_of(&input, "q").to_ascii_lowercase();
                if q.len() > MAX_TRACE_QUERY_BYTES {
                    return Err(format!("q must be at most {MAX_TRACE_QUERY_BYTES} bytes"));
                }
                let all = c
                    .store()
                    .list_by_kind_with_sources(KIND_INTENT, 500)
                    .await
                    .map_err(|e| redact_err(e.to_string()))?;
                let mut works = Vec::new();
                for n in all {
                    if !matches!(
                        n.state.as_str(),
                        "running" | "done" | "exhausted" | "blocked" | "stopped"
                    ) {
                        continue;
                    }
                    let summary = s_of(&n.payload, "summary");
                    if !q.is_empty() && !summary.to_ascii_lowercase().contains(&q) {
                        continue;
                    }
                    works.push(json!({
                        "intent_id": n.id,
                        "summary": summary,
                        "state": n.state,
                    }));
                    if works.len() >= limit {
                        break;
                    }
                }
                tool_json(&json!({ "works": works }))
            })
        }));
    }
    out
}

// ---------------------------------------------------------------------------
// Planner & mainagent control tools
// ---------------------------------------------------------------------------

async fn ensure_task_intent(c: &ToolCtx, id: i64, tool: &str) -> Result<Node, String> {
    if id <= 0 {
        return Err("intent_id is required".into());
    }
    require_exp(c, tool)?;
    let n = c
        .store()
        .get_node(id)
        .await
        .map_err(|e| redact_err(e.to_string()))?
        .ok_or_else(|| format!("intent {id} not found in this task"))?;
    if n.kind != KIND_INTENT {
        return Err(format!("node {id} is not an intent"));
    }
    Ok(n)
}

pub(crate) fn planner_extra_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let mut out = Vec::new();
    {
        let c = c.clone();
        out.push(FnTool::build(spec("upsert_hypothesis"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                require_exp(&c, "upsert_hypothesis")?;
                let st = c.store();
                let id = parse_id(input.get("id"));
                let summary = s_of(&input, "summary");
                let hypothesis = s_of(&input, "hypothesis");
                let hyp_text = if hypothesis.is_empty() {
                    summary.clone()
                } else {
                    hypothesis
                };
                if hyp_text.is_empty() && id <= 0 {
                    return Err("summary or hypothesis is required".into());
                }
                let direction = s_of(&input, "direction");
                let state_in = s_of(&input, "state");
                let close_reason = s_of(&input, "close_reason");
                let reopen_reason = s_of(&input, "reopen_reason");
                let new_evidence = s_of(&input, "new_evidence");
                let closing = matches!(state_in.as_str(), "closed" | "falsified");
                if closing && close_reason.is_empty() {
                    return Err("close_reason is required when closing/falsifying a hypothesis".into());
                }
                let node_state = match state_in.as_str() {
                    "closed" | "falsified" => "dismissed",
                    "confirmed" => "confirmed",
                    _ => "origin",
                };
                let status = if closing { "closed" } else { "open" };

                if id > 0 {
                    let existing = st
                        .get_node(id)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?
                        .ok_or_else(|| format!("hypothesis {id} not found"))?;
                    if existing.kind != KIND_FACT || s_of(&existing.payload, "subtype") != "hypothesis" {
                        return Err(format!("node {id} is not a hypothesis"));
                    }
                    let was_closed = s_of(&existing.payload, "status") == "closed"
                        || matches!(existing.state.as_str(), "stopped" | "dismissed");
                    if was_closed && !closing && (new_evidence.is_empty() || reopen_reason.is_empty()) {
                        return Err(
                            "reopening a closed hypothesis requires both new_evidence and reopen_reason"
                                .into(),
                        );
                    }
                    let mut payload = existing.payload.as_object().cloned().unwrap_or_default();
                    payload.insert("subtype".into(), json!("hypothesis"));
                    payload.insert("status".into(), json!(status));
                    if !summary.is_empty() {
                        payload.insert("summary".into(), json!(summary));
                    }
                    if !hyp_text.is_empty() {
                        payload.insert("hypothesis".into(), json!(hyp_text));
                    }
                    if !direction.is_empty() {
                        payload.insert("direction".into(), json!(direction));
                    }
                    if !close_reason.is_empty() {
                        payload.insert("close_reason".into(), json!(close_reason));
                    }
                    if !reopen_reason.is_empty() {
                        payload.insert("reopen_reason".into(), json!(reopen_reason));
                    }
                    if !new_evidence.is_empty() {
                        payload.insert("new_evidence".into(), json!(new_evidence));
                    }
                    st.update_node_payload(id, &Value::Object(payload))
                        .await
                        .map_err(|e| redact_err(e.to_string()))?;
                    st.set_node_state(id, node_state)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?;
                    return tool_json(&json!({ "id": id, "state": node_state, "status": status }));
                }

                let mut payload = Map::new();
                payload.insert("subtype".into(), json!("hypothesis"));
                payload.insert("summary".into(), json!(if summary.is_empty() { &hyp_text } else { &summary }));
                payload.insert("hypothesis".into(), json!(hyp_text));
                payload.insert("status".into(), json!(status));
                if !direction.is_empty() {
                    payload.insert("direction".into(), json!(direction));
                }
                if !close_reason.is_empty() {
                    payload.insert("close_reason".into(), json!(close_reason));
                }
                let nid = st
                    .add_node(KIND_FACT, &Value::Object(payload), 5, node_state, &c.worker, &[])
                    .await
                    .map_err(|e| redact_err(e.to_string()))?;
                tool_json(&json!({ "id": nid, "state": node_state, "status": status }))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("record_capability"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                require_exp(&c, "record_capability")?;
                let verb = s_of(&input, "verb");
                let object = s_of(&input, "object");
                if verb.is_empty() || object.is_empty() {
                    return Err("verb and object are required".into());
                }
                let mut status = s_of(&input, "status");
                if status.is_empty() {
                    status = "held".to_string();
                }
                if !matches!(status.as_str(), "held" | "required" | "closed") {
                    return Err("status must be held, required or closed".into());
                }
                let close_reason = s_of(&input, "close_reason");
                if status == "closed" && close_reason.is_empty() {
                    return Err("close_reason is required when status=closed".into());
                }
                let holder = s_of(&input, "holder");
                let precondition = s_of(&input, "precondition");
                let evidence = s_of(&input, "evidence");
                let confidence = s_of(&input, "confidence");
                let proving_ids = parse_id_list(input.get("proving_ids"));
                let asset_ids = parse_id_list(input.get("asset_ids"));
                let traffic_refs: Vec<String> = input
                    .get("traffic_refs")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                for (name, len) in [
                    ("proving_ids", proving_ids.len()),
                    ("asset_ids", asset_ids.len()),
                    ("traffic_refs", traffic_refs.len()),
                ] {
                    if len > MAX_LIST_ASSETS_IDS {
                        return Err(format!(
                            "{name} must contain at most {MAX_LIST_ASSETS_IDS} entries"
                        ));
                    }
                }
                if traffic_refs
                    .iter()
                    .any(|r| r.len() > MAX_SCOPE_VALUE_BYTES || r.contains('\0'))
                {
                    return Err(format!(
                        "each traffic_ref must be at most {MAX_SCOPE_VALUE_BYTES} bytes without NUL"
                    ));
                }

                let summary = if holder.is_empty() {
                    format!("{status}: {verb} {object}")
                } else {
                    format!("{status}: {holder} {verb} {object}")
                };
                let mut payload = Map::new();
                payload.insert("subtype".into(), json!("capability"));
                payload.insert("status".into(), json!(status));
                payload.insert("holder".into(), json!(holder));
                payload.insert("verb".into(), json!(verb));
                payload.insert("object".into(), json!(object));
                payload.insert("summary".into(), json!(summary));
                payload.insert("verified".into(), json!(confidence == "observed" || !proving_ids.is_empty()));
                if !precondition.is_empty() {
                    payload.insert("precondition".into(), json!(precondition));
                }
                if !evidence.is_empty() {
                    payload.insert("evidence".into(), json!(evidence));
                }
                if !confidence.is_empty() {
                    payload.insert("confidence".into(), json!(confidence));
                }
                if !close_reason.is_empty() {
                    payload.insert("close_reason".into(), json!(close_reason));
                }
                if !proving_ids.is_empty() {
                    payload.insert("proving_ids".into(), json!(proving_ids));
                }
                if !traffic_refs.is_empty() {
                    payload.insert("traffic_refs".into(), json!(traffic_refs));
                }
                let state = if status == "closed" { "dismissed" } else { "confirmed" };
                let st = c.store();
                let id = st
                    .add_node(KIND_FACT, &Value::Object(payload), 5, state, &c.worker, &asset_ids)
                    .await
                    .map_err(|e| redact_err(e.to_string()))?;
                for pid in proving_ids {
                    let _ = st.link(id, REL_DERIVED_FROM, pid).await;
                }
                tool_json(&json!({ "id": id, "status": status }))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("report_planning_wait"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                require_exp(&c, "report_planning_wait")?;
                let mut ids = parse_id_list(input.get("prerequisite_ids"));
                let wait_id = parse_id(input.get("wait_on_intent_id"));
                if wait_id > 0 && !ids.contains(&wait_id) {
                    ids.push(wait_id);
                }
                let reason = s_of(&input, "reason");
                if reason.is_empty() || reason.len() > 2000 {
                    return Err("reason is required (1-2000 bytes)".into());
                }
                let until = c
                    .store()
                    .validate_planning_wait(&ids, &reason, chrono::Utc::now())
                    .await
                    .map_err(|e| redact_err(e.to_string()))?;
                tool_json(&json!({
                    "waiting": true,
                    "prerequisite_ids": ids,
                    "wait_on_intent_id": wait_id,
                    "until": until.to_rfc3339(),
                }))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("list_planning_continuations"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                require_exp(&c, "list_planning_continuations")?;
                let q = s_of(&input, "q");
                if q.len() > MAX_TRACE_QUERY_BYTES {
                    return Err(format!("q must be at most {MAX_TRACE_QUERY_BYTES} bytes"));
                }
                let (conts, total, has_more) = c
                    .store()
                    .planning_continuations(0, 20, &q)
                    .await
                    .map_err(|e| redact_err(e.to_string()))?;
                let items: Vec<Value> = conts.iter().map(compact_node).collect();
                tool_json(&json!({ "continuations": items, "total": total, "has_more": has_more }))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("kill_work"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                let id = parse_id(input.get("intent_id"));
                ensure_task_intent(&c, id, "kill_work").await?;
                let rt = c
                    .env
                    .runtime
                    .upgrade()
                    .ok_or_else(|| "kill_work is currently unavailable".to_string())?;
                rt.engine.kill_work(id)?;
                Ok(format!("termination signal sent to the work of intent {id}"))
            })
        }));
    }
    out.push(steer_work_tool(c));
    out.push(todo_write_tool(c));
    out
}

pub(crate) fn todo_write_tool(c: &ToolCtx) -> Arc<dyn CoreTool> {
    let c = c.clone();
    // Standalone conversations (e.g. `pentest` with task_id == 0) have no task row
    // in Postgres, so they keep an in-session todo store while task-scoped runs
    // persist to `task_todos`.
    let fallback = Arc::new(ApexTodoStore::new());
    FnTool::build(spec(TODO_WRITE_TOOL_NAME), move |input| {
        let c = c.clone();
        let fallback = Arc::clone(&fallback);
        Box::pin(async move {
            let items = parse_todo_write_input(&input)?;
            if c.task_id > 0 {
                let db_items: Vec<TaskTodoInput> = items
                    .iter()
                    .map(|it| TaskTodoInput {
                        content: it.content.clone(),
                        status: it.status.as_str().to_string(),
                    })
                    .collect();
                c.env
                    .db
                    .replace_task_todos(c.task_id, &db_items)
                    .await
                    .map_err(|e| e.to_string())?;
            } else {
                fallback.set(items.clone());
            }
            tool_json(&format_todo_write_result(&items))
        })
    })
}

pub(crate) fn steer_work_tool(c: &ToolCtx) -> Arc<dyn CoreTool> {
    let c = c.clone();
    FnTool::build(spec("steer_work"), move |input| {
        let c = c.clone();
        Box::pin(async move {
            let id = parse_id(input.get("intent_id"));
            ensure_task_intent(&c, id, "steer_work").await?;
            let msg = s_of(&input, "message");
            if msg.is_empty() {
                return Err("message is required".into());
            }
            let rt = c
                .env
                .runtime
                .upgrade()
                .ok_or_else(|| "steer_work is currently unavailable".to_string())?;
            rt.steer_work(id, &msg)?;
            Ok(format!(
                "course-correction instruction injected into the work of intent {id} (takes effect at its next step)"
            ))
        })
    })
}

pub(crate) async fn run_add_hint(
    db: &DB,
    runtime: Option<&Arc<crate::task_runtime::TaskRuntime>>,
    caller_task_id: i64,
    default_exp_id: i64,
    worker: &str,
    input: &Value,
    require_task_id_param: bool,
    tool: &str,
) -> Result<String, String> {
    let (task_id, exp_id) = if require_task_id_param {
        let task = resolve_task_scope(db, caller_task_id, input, tool).await?;
        if task.exploration_id <= 0 {
            return Err(format!("task {} has no exploration graph", task.id));
        }
        (task.id, task.exploration_id)
    } else {
        resolve_exp_for_call(db, caller_task_id, default_exp_id, input, tool).await?
    };
    let batch_arr = input.get("hints").and_then(Value::as_array).cloned();
    let is_batch = batch_arr.as_ref().is_some_and(|a| !a.is_empty());
    let items = match batch_arr {
        Some(a) if !a.is_empty() => a,
        _ => vec![input.clone()],
    };
    if items.len() > MAX_BATCH_CONTROL_ITEMS {
        return Err(format!("hints batch must contain at most {MAX_BATCH_CONTROL_ITEMS} items"));
    }
    let st = db.exploration(exp_id);
    let mut ids = Vec::with_capacity(items.len());
    let mut errs = Map::new();
    let mut texts = Vec::new();
    for (i, raw) in items.iter().enumerate() {
        let text = raw.get("text").and_then(Value::as_str).unwrap_or("").trim();
        if text.is_empty() {
            ids.push(0);
            errs.insert(i.to_string(), json!("text must not be empty"));
            continue;
        }
        let anchors = parse_id_list(raw.get("asset_ids"));
        if anchors.len() > MAX_LIST_ASSETS_IDS {
            ids.push(0);
            errs.insert(
                i.to_string(),
                json!(format!("asset_ids must contain at most {MAX_LIST_ASSETS_IDS} entries")),
            );
            continue;
        }
        let mut payload = json!({ "text": text });
        if let Some(refs) = raw.get("traffic_refs").filter(|v| v.is_array()) {
            payload["traffic_refs"] = refs.clone();
        } else if !is_batch && let Some(refs) = input.get("traffic_refs").filter(|v| v.is_array()) {
            payload["traffic_refs"] = refs.clone();
        }
        let nid = st
            .add_node(KIND_HINT, &payload, 0, "active", worker, &anchors)
            .await
            .map_err(|e| redact_err(e.to_string()))?;
        ids.push(nid);
        texts.push(text.to_string());
    }
    if !texts.is_empty() && task_id > 0 && let Some(rt) = runtime {
        rt.handle(task_id).notify_hint(worker, &texts);
    }
    if !is_batch {
        if let Some(err) = errs.get("0").and_then(Value::as_str) {
            return Err(err.to_string());
        }
        return Ok(format!("hint added: {}", ids[0]));
    }
    let mut obj = Map::new();
    obj.insert("ids".into(), json!(ids));
    if !errs.is_empty() {
        obj.insert("errors".into(), Value::Object(errs));
    }
    tool_json(&Value::Object(obj))
}

pub(crate) async fn run_set_goals(
    db: &DB,
    runtime: Option<&Arc<crate::task_runtime::TaskRuntime>>,
    caller_task_id: i64,
    default_exp_id: i64,
    worker: &str,
    input: &Value,
) -> Result<String, String> {
    let (task_id, exp_id) =
        resolve_exp_for_call(db, caller_task_id, default_exp_id, input, "set_goals").await?;
    let batch_arr = input.get("goals").and_then(Value::as_array).cloned();
    let is_batch = batch_arr.as_ref().is_some_and(|a| !a.is_empty());
    let items = match batch_arr {
        Some(a) if !a.is_empty() => a,
        _ => vec![input.clone()],
    };
    if items.len() > MAX_BATCH_CONTROL_ITEMS {
        return Err(format!("goals batch must contain at most {MAX_BATCH_CONTROL_ITEMS} items"));
    }
    let origin = if worker.is_empty() { "system" } else { worker };
    let st = db.exploration(exp_id);
    let mut ids = Vec::with_capacity(items.len());
    let mut errs = Map::new();
    let mut texts = Vec::new();
    for (i, raw) in items.iter().enumerate() {
        let text = raw.get("text").and_then(Value::as_str).unwrap_or("").trim();
        if text.is_empty() {
            ids.push(0);
            errs.insert(i.to_string(), json!("text must not be empty"));
            continue;
        }
        let vc = raw.get("vulnclass").and_then(Value::as_str).unwrap_or("").trim();
        let mut p = Map::new();
        p.insert("text".into(), json!(text));
        if !vc.is_empty() {
            p.insert("vulnclass".into(), json!(vc));
        }
        let nid = st
            .add_goal(&Value::Object(p), origin)
            .await
            .map_err(|e| redact_err(e.to_string()))?;
        ids.push(nid);
        texts.push(text.to_string());
    }
    if !texts.is_empty() && task_id > 0 && let Some(rt) = runtime {
        rt.handle(task_id).notify_goal(&texts);
    }
    if !is_batch {
        if let Some(err) = errs.get("0").and_then(Value::as_str) {
            return Err(err.to_string());
        }
        return Ok(format!("goal added: {}", ids[0]));
    }
    let mut obj = Map::new();
    obj.insert("ids".into(), json!(ids));
    if !errs.is_empty() {
        obj.insert("errors".into(), Value::Object(errs));
    }
    tool_json(&Value::Object(obj))
}

pub(crate) async fn run_set_constraints(
    db: &DB,
    caller_task_id: i64,
    default_exp_id: i64,
    worker: &str,
    input: &Value,
) -> Result<String, String> {
    let (_, exp_id) =
        resolve_exp_for_call(db, caller_task_id, default_exp_id, input, "set_constraints").await?;
    let batch_arr = input.get("constraints").and_then(Value::as_array).cloned();
    let is_batch = batch_arr.as_ref().is_some_and(|a| !a.is_empty());
    let items = match batch_arr {
        Some(a) if !a.is_empty() => a,
        _ => vec![input.clone()],
    };
    if items.len() > MAX_BATCH_CONTROL_ITEMS {
        return Err(format!(
            "constraints batch must contain at most {MAX_BATCH_CONTROL_ITEMS} items"
        ));
    }
    let origin = if worker.is_empty() { "system" } else { worker };
    let st = db.exploration(exp_id);
    let mut ids = Vec::with_capacity(items.len());
    let mut errs = Map::new();
    for (i, raw) in items.iter().enumerate() {
        let text = raw.get("text").and_then(Value::as_str).unwrap_or("").trim();
        if text.is_empty() {
            ids.push(0);
            errs.insert(i.to_string(), json!("text must not be empty"));
            continue;
        }
        let kind_raw = raw
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let kind = if kind_raw.is_empty() { "deny" } else { kind_raw.as_str() };
        if !matches!(kind, "allow" | "deny") {
            ids.push(0);
            errs.insert(i.to_string(), json!("type must be allow or deny"));
            continue;
        }
        let cid = st
            .add_constraint(kind, text, origin)
            .await
            .map_err(|e| redact_err(e.to_string()))?;
        ids.push(cid);
    }
    if !is_batch {
        if let Some(err) = errs.get("0").and_then(Value::as_str) {
            return Err(err.to_string());
        }
        return Ok(format!("constraint added: {}", ids[0]));
    }
    let mut obj = Map::new();
    obj.insert("ids".into(), json!(ids));
    if !errs.is_empty() {
        obj.insert("errors".into(), Value::Object(errs));
    }
    tool_json(&Value::Object(obj))
}

pub(crate) fn main_agent_extra_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let mut out = Vec::new();
    out.push(steer_work_tool(c));
    {
        let c = c.clone();
        out.push(FnTool::build(spec("add_hint"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                require_exp(&c, "add_hint")?;
                let batch_arr = input.get("hints").and_then(Value::as_array).cloned();
                let is_batch = batch_arr.as_ref().is_some_and(|a| !a.is_empty());
                let items = match batch_arr {
                    Some(a) if !a.is_empty() => a,
                    _ => vec![input.clone()],
                };
                if items.len() > MAX_BATCH_CONTROL_ITEMS {
                    return Err(format!("hints batch must contain at most {MAX_BATCH_CONTROL_ITEMS} items"));
                }
                let st = c.store();
                let mut ids = Vec::with_capacity(items.len());
                let mut errs = Map::new();
                for (i, raw) in items.iter().enumerate() {
                    let text = raw.get("text").and_then(Value::as_str).unwrap_or("").trim();
                    if text.is_empty() {
                        ids.push(0);
                        errs.insert(i.to_string(), json!("text must not be empty"));
                        continue;
                    }
                    let anchors = parse_id_list(raw.get("asset_ids"));
                    if anchors.len() > MAX_LIST_ASSETS_IDS {
                        ids.push(0);
                        errs.insert(
                            i.to_string(),
                            json!(format!("asset_ids must contain at most {MAX_LIST_ASSETS_IDS} entries")),
                        );
                        continue;
                    }
                    let nid = st
                        .add_node(KIND_HINT, &json!({ "text": text }), 0, "active", &c.worker, &anchors)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?;
                    ids.push(nid);
                }
                if !is_batch {
                    if let Some(err) = errs.get("0").and_then(Value::as_str) {
                        return Err(err.to_string());
                    }
                    return Ok(format!("hint added: {}", ids[0]));
                }
                let mut obj = Map::new();
                obj.insert("ids".into(), json!(ids));
                if !errs.is_empty() {
                    obj.insert("errors".into(), Value::Object(errs));
                }
                tool_json(&Value::Object(obj))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("set_goals"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                require_exp(&c, "set_goals")?;
                let batch_arr = input.get("goals").and_then(Value::as_array).cloned();
                let is_batch = batch_arr.as_ref().is_some_and(|a| !a.is_empty());
                let items = match batch_arr {
                    Some(a) if !a.is_empty() => a,
                    _ => vec![input.clone()],
                };
                if items.len() > MAX_BATCH_CONTROL_ITEMS {
                    return Err(format!("goals batch must contain at most {MAX_BATCH_CONTROL_ITEMS} items"));
                }
                let origin = if c.worker.is_empty() { "system" } else { &c.worker };
                let st = c.store();
                let mut ids = Vec::with_capacity(items.len());
                let mut errs = Map::new();
                for (i, raw) in items.iter().enumerate() {
                    let text = raw.get("text").and_then(Value::as_str).unwrap_or("").trim();
                    if text.is_empty() {
                        ids.push(0);
                        errs.insert(i.to_string(), json!("text must not be empty"));
                        continue;
                    }
                    let vc = raw.get("vulnclass").and_then(Value::as_str).unwrap_or("").trim();
                    let mut p = Map::new();
                    p.insert("text".into(), json!(text));
                    if !vc.is_empty() {
                        p.insert("vulnclass".into(), json!(vc));
                    }
                    let nid = st
                        .add_goal(&Value::Object(p), origin)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?;
                    ids.push(nid);
                }
                if !is_batch {
                    if let Some(err) = errs.get("0").and_then(Value::as_str) {
                        return Err(err.to_string());
                    }
                    return Ok(format!("goal added: {}", ids[0]));
                }
                let mut obj = Map::new();
                obj.insert("ids".into(), json!(ids));
                if !errs.is_empty() {
                    obj.insert("errors".into(), Value::Object(errs));
                }
                tool_json(&Value::Object(obj))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("set_constraints"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                require_exp(&c, "set_constraints")?;
                let batch_arr = input.get("constraints").and_then(Value::as_array).cloned();
                let is_batch = batch_arr.as_ref().is_some_and(|a| !a.is_empty());
                let items = match batch_arr {
                    Some(a) if !a.is_empty() => a,
                    _ => vec![input.clone()],
                };
                if items.len() > MAX_BATCH_CONTROL_ITEMS {
                    return Err(format!(
                        "constraints batch must contain at most {MAX_BATCH_CONTROL_ITEMS} items"
                    ));
                }
                let origin = if c.worker.is_empty() { "system" } else { &c.worker };
                let st = c.store();
                let mut ids = Vec::with_capacity(items.len());
                let mut errs = Map::new();
                for (i, raw) in items.iter().enumerate() {
                    let text = raw.get("text").and_then(Value::as_str).unwrap_or("").trim();
                    if text.is_empty() {
                        ids.push(0);
                        errs.insert(i.to_string(), json!("text must not be empty"));
                        continue;
                    }
                    let kind_raw = raw
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    let kind = if kind_raw.is_empty() { "deny" } else { kind_raw.as_str() };
                    if !matches!(kind, "allow" | "deny") {
                        ids.push(0);
                        errs.insert(i.to_string(), json!("type must be allow or deny"));
                        continue;
                    }
                    let cid = st
                        .add_constraint(kind, text, origin)
                        .await
                        .map_err(|e| redact_err(e.to_string()))?;
                    ids.push(cid);
                }
                if !is_batch {
                    if let Some(err) = errs.get("0").and_then(Value::as_str) {
                        return Err(err.to_string());
                    }
                    return Ok(format!("constraint added: {}", ids[0]));
                }
                let mut obj = Map::new();
                obj.insert("ids".into(), json!(ids));
                if !errs.is_empty() {
                    obj.insert("errors".into(), Value::Object(errs));
                }
                tool_json(&Value::Object(obj))
            })
        }));
    }
    out
}

// ---------------------------------------------------------------------------
// Ingest tools (`ingest_bbot`, `ingest_scan_output`)
// ---------------------------------------------------------------------------

fn verify_run_dir_within_data_dir(
    data_dir: &std::path::Path,
    run_dir: &std::path::Path,
) -> anyhow::Result<()> {
    let abs_base = std::fs::canonicalize(data_dir)
        .map_err(|_| anyhow::anyhow!("data directory is unavailable"))?;
    let abs_run = if run_dir.is_absolute() {
        run_dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(run_dir)
    };
    let rel = abs_run
        .strip_prefix(&abs_base)
        .or_else(|_| abs_run.strip_prefix(data_dir))
        .map_err(|_| anyhow::anyhow!("working directory escapes data directory"))?;
    let mut cur = abs_base.clone();
    let mut depth = 0usize;
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => {
                cur.push(part);
                depth += 1;
                let meta = std::fs::symlink_metadata(&cur)
                    .map_err(|_| anyhow::anyhow!("working directory is unavailable"))?;
                if meta.file_type().is_symlink() {
                    anyhow::bail!("symlinks are not allowed in working directory path");
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                anyhow::bail!("working directory escapes data directory");
            }
        }
    }
    if depth == 0 {
        anyhow::bail!("working directory must be strictly inside data directory");
    }
    Ok(())
}

fn open_confined_run_file(
    data_dir: &std::path::Path,
    run_dir: &std::path::Path,
    path: &str,
) -> anyhow::Result<std::fs::File> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        anyhow::bail!("path is required");
    }
    if trimmed.contains('\0') || trimmed.len() > MAX_RUN_PATH_BYTES {
        anyhow::bail!("invalid path");
    }
    let run_str = run_dir.to_string_lossy();
    if !data_dir.as_os_str().is_empty() {
        verify_run_dir_within_data_dir(data_dir, run_dir)?;
        let base_str = data_dir.to_string_lossy();
        open_scan_output_in_base(&base_str, &run_str, trimmed)
    } else {
        open_scan_output(&run_str, trimmed)
    }
}

pub(crate) fn ingest_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let mut out = Vec::new();
    {
        let c = c.clone();
        out.push(FnTool::build(spec("ingest_bbot"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                require_exp(&c, "ingest_bbot")?;
                let path = s_of(&input, "path");
                if path.is_empty() || path.contains('\0') || path.len() > MAX_RUN_PATH_BYTES {
                    return Err("invalid path".into());
                }
                let data_dir = c.env.data_dir.clone();
                let run_dir = c.run_dir.clone();
                let (res, oversized) = tokio::task::spawn_blocking(move || {
                    let f = open_confined_run_file(&data_dir, &run_dir, &path)?;
                    read_bbot_jsonl(std::io::BufReader::new(f.take(SCAN_MAX_FILE_BYTES)))
                })
                .await
                .map_err(|e| format!("ingest_bbot join error: {e}"))?
                .map_err(|e| format!("read: {}", redact_err(e.to_string())))?;

                let items = res.asset_items();
                let in_scope_not_asset = res.in_scope.len().saturating_sub(items.len());
                let assets_val = if items.is_empty() {
                    json!({ "results": [], "errors": [] })
                } else {
                    insert_asset_items(&c, &items).await?
                };

                let mut facts = 0usize;
                let mut fact_errors = BTreeMap::new();
                let st = c.store();
                for (i, ev) in res.intel.iter().enumerate() {
                    let fact = apex_agent::bbot_ingest_tool::bbot_intel_fact(ev);
                    let mut p = Map::new();
                    p.insert("summary".into(), json!(fact.summary));
                    p.insert("detail".into(), json!(fact.detail));
                    p.insert("source".into(), json!(fact.source));
                    p.insert("confidence".into(), json!("inferred"));
                    match st.add_node(KIND_FACT, &Value::Object(p), 5, "confirmed", &c.worker, &[]).await {
                        Ok(fid) => {
                            if c.intent_id > 0 {
                                let _ = st.link(c.intent_id, apex_db::constants::REL_YIELDS, fid).await;
                            }
                            facts += 1;
                        }
                        Err(e) => {
                            fact_errors.insert(i.to_string(), redact_err(e.to_string()));
                        }
                    }
                }
                tool_json(&json!({
                    "assets": assets_val,
                    "intel_facts": facts,
                    "fact_errors": fact_errors,
                    "in_scope_not_asset": in_scope_not_asset,
                    "skipped_lines": res.skipped,
                    "oversized_lines": oversized,
                }))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("ingest_scan_output"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                require_exp(&c, "ingest_scan_output")?;
                let format = s_of(&input, "format");
                let path = s_of(&input, "path");
                if !matches!(
                    format.as_str(),
                    "nmap-xml" | "nuclei-jsonl" | "httpx-jsonl" | "ffuf-json"
                ) {
                    return Err(
                        "format must be one of nmap-xml, nuclei-jsonl, httpx-jsonl, ffuf-json"
                            .into(),
                    );
                }
                if path.is_empty() || path.contains('\0') || path.len() > MAX_RUN_PATH_BYTES {
                    return Err("invalid path".into());
                }
                let data_dir = c.env.data_dir.clone();
                let run_dir = c.run_dir.clone();
                let fmt = format.clone();
                let parsed = tokio::task::spawn_blocking(move || -> anyhow::Result<ApexScanIngest> {
                    let f = open_confined_run_file(&data_dir, &run_dir, &path)?;
                    let mut s = ApexScanIngest::new();
                    let limited = f.take(SCAN_MAX_FILE_BYTES);
                    match fmt.as_str() {
                        "nmap-xml" => read_nmap_xml(limited, &mut s)?,
                        "nuclei-jsonl" => {
                            s.oversized = read_json_lines(limited, BBOT_MAX_LINE_BYTES, |line| {
                                s.add_nuclei(line)
                            })?;
                        }
                        "httpx-jsonl" => {
                            s.oversized = read_json_lines(limited, BBOT_MAX_LINE_BYTES, |line| {
                                s.add_httpx(line)
                            })?;
                        }
                        "ffuf-json" => read_ffuf_json(limited, &mut s)?,
                        _ => unreachable!(),
                    }
                    Ok(s)
                })
                .await
                .map_err(|e| format!("ingest_scan_output join error: {e}"))?
                .map_err(|e| {
                    format!(
                        "the file could not be read as {format} output: {}",
                        redact_err(e.to_string())
                    )
                })?;

                let mut out = Map::new();
                out.insert("format".into(), json!(format));
                out.insert("hosts".into(), json!(parsed.hosts.len()));
                out.insert("ports".into(), json!(parsed.ports));
                out.insert("urls".into(), json!(parsed.urls.len()));
                out.insert("events".into(), json!(parsed.events));
                out.insert("skipped".into(), json!(parsed.skipped));
                out.insert("oversized_lines".into(), json!(parsed.oversized));
                out.insert("over_cap".into(), json!(parsed.over_cap));
                out.insert("truncated".into(), json!(parsed.truncated));
                out.insert("notable".into(), json!(parsed.notable));

                if !parsed.assets.is_empty() {
                    let res = insert_asset_items(&c, &parsed.assets).await?;
                    let written = res
                        .get("results")
                        .and_then(Value::as_array)
                        .map_or(0, Vec::len);
                    out.insert("assets_written".into(), json!(written));
                    if let Some(errs) = res.get("errors").and_then(Value::as_array)
                        && !errs.is_empty()
                    {
                        let first: Vec<String> = errs
                            .iter()
                            .take(SCAN_NOTABLE_MAX)
                            .filter_map(|e| e.get("error").and_then(Value::as_str).map(str::to_string))
                            .collect();
                        out.insert(
                            "asset_errors".into(),
                            json!({ "count": errs.len(), "first": first }),
                        );
                    }
                }
                let st = c.store();
                let mut facts_written = 0usize;
                for (tpl, matches) in parsed.notable.iter().take(SCAN_NOTABLE_MAX) {
                    let p = json!({
                        "summary": format!("scan ({format}): {tpl}: {}", matches.join(", ")),
                        "source": "tool_output",
                        "confidence": "observed",
                    });
                    if let Ok(fid) = st.add_node(KIND_FACT, &p, 5, "confirmed", &c.worker, &[]).await {
                        if c.intent_id > 0 {
                            let _ = st.link(c.intent_id, apex_db::constants::REL_YIELDS, fid).await;
                        }
                        facts_written += 1;
                    }
                }
                out.insert("notable_facts_written".into(), json!(facts_written));
                tool_json(&Value::Object(out))
            })
        }));
    }
    out
}

// ---------------------------------------------------------------------------
// Ghidra sidecar tools
// ---------------------------------------------------------------------------

fn configured_ghidra() -> Result<apex_ghidra::Client, String> {
    let client = apex_ghidra::Client::from_env();
    if !client.configured() {
        return Err(
            "Ghidra is not configured: set APEX_GHIDRA_URL to the ghidra-headless-rest sidecar (for example http://ghidra:9090) and restart APEX"
                .into(),
        );
    }
    Ok(client)
}

async fn run_ghidra_timeout<T, F, Fut>(
    parent_ctx: &Context,
    timeout: Duration,
    op: F,
) -> Result<T, String>
where
    F: FnOnce(Context) -> Fut,
    Fut: std::future::Future<Output = Result<T, apex_ghidra::GhidraError>>,
{
    if parent_ctx.is_cancelled() {
        return Err("ghidra request canceled".into());
    }
    let child_tok = parent_ctx.cancel.child_token();
    let child_ctx = Context::with_cancel(child_tok.clone());
    match tokio::time::timeout(timeout, op(child_ctx)).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(redact_err(e.to_string())),
        Err(_) => {
            child_tok.cancel();
            Err(format!("ghidra request timed out after {}s", timeout.as_secs()))
        }
    }
}

pub(crate) fn ghidra_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    ghidra_tools_with(c, configured_ghidra)
}

pub(crate) fn ghidra_tools_with<F>(c: &ToolCtx, client_fn: F) -> Vec<Arc<dyn CoreTool>>
where
    F: Fn() -> Result<apex_ghidra::Client, String> + Clone + Send + Sync + 'static,
{
    let mut out = Vec::new();
    {
        let client_fn = client_fn.clone();
        out.push(FnTool::build_ctx(spec("ghidra_status"), move |ctx, _| {
            let client_fn = client_fn.clone();
            Box::pin(async move {
                let client = client_fn()?;
                let health = run_ghidra_timeout(&ctx, GHIDRA_POLL_TIMEOUT, |gctx| async move {
                    client.health(&gctx).await
                })
                .await?;
                let client2 = client_fn()?;
                let version = run_ghidra_timeout(&ctx, GHIDRA_POLL_TIMEOUT, |gctx| async move {
                    client2.version(&gctx).await
                })
                .await
                .ok();
                let client3 = client_fn()?;
                let capabilities =
                    run_ghidra_timeout(&ctx, GHIDRA_POLL_TIMEOUT, |gctx| async move {
                        client3.capabilities(&gctx).await
                    })
                    .await
                    .ok();
                Ok(clip_tool_json(&pretty(&json!({
                    "health": health,
                    "version": version,
                    "capabilities": capabilities,
                }))))
            })
        }));
    }
    {
        let c = c.clone();
        let client_fn = client_fn.clone();
        out.push(FnTool::build_ctx(spec("ghidra_analyze"), move |ctx, input| {
            let c = c.clone();
            let client_fn = client_fn.clone();
            Box::pin(async move {
                let client = client_fn()?;
                let path = input.get("path").and_then(Value::as_str).unwrap_or("");
                if path.trim().is_empty() || path.contains('\0') || path.len() > MAX_RUN_PATH_BYTES {
                    return Err("invalid path".into());
                }
                let data_dir = c.env.data_dir.clone();
                let run_dir = c.run_dir.clone();
                let p_owned = path.to_string();
                let bytes = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
                    let f = open_confined_run_file(&data_dir, &run_dir, &p_owned)?;
                    let mut buf = Vec::new();
                    f.take(SCAN_MAX_FILE_BYTES + 1).read_to_end(&mut buf)?;
                    if (buf.len() as u64) > SCAN_MAX_FILE_BYTES {
                        anyhow::bail!(
                            "file is over the {} byte cap",
                            SCAN_MAX_FILE_BYTES
                        );
                    }
                    Ok(buf)
                })
                .await
                .map_err(|e| format!("ghidra_analyze join error: {e}"))?
                .map_err(|e| redact_err(e.to_string()))?;
                let filename = base_name(path);
                let val = run_ghidra_timeout(&ctx, apex_ghidra::UPLOAD_TIMEOUT, |gctx| async move {
                    client.upload(&gctx, &filename, &bytes).await
                })
                .await?;
                Ok(clip_tool_json(&pretty(&val)))
            })
        }));
    }
    {
        let client_fn = client_fn.clone();
        out.push(FnTool::build_ctx(spec("ghidra_job"), move |ctx, input| {
            let client_fn = client_fn.clone();
            Box::pin(async move {
                let client = client_fn()?;
                let job_id = s_of(&input, "job_id");
                let val = run_ghidra_timeout(&ctx, GHIDRA_POLL_TIMEOUT, |gctx| async move {
                    client.job(&gctx, &job_id).await
                })
                .await?;
                Ok(clip_tool_json(&pretty(&val)))
            })
        }));
    }
    {
        let client_fn = client_fn.clone();
        out.push(FnTool::build_ctx(spec("ghidra_functions"), move |ctx, input| {
            let client_fn = client_fn.clone();
            Box::pin(async move {
                let search = input.get("search").and_then(Value::as_str).unwrap_or("");
                let clean_search = validate_ghidra_filter("search", search).map_err(|e| redact_err(e.to_string()))?;
                let client = client_fn()?;
                let job_id = s_of(&input, "job_id");
                let offset = clamp_non_negative(input.get("offset").and_then(Value::as_i64).unwrap_or(0)) as usize;
                let limit = clamp_page(input.get("limit").and_then(Value::as_i64).unwrap_or(0), 200) as usize;
                let val = run_ghidra_timeout(&ctx, GHIDRA_POLL_TIMEOUT, |gctx| async move {
                    client
                        .functions(&gctx, &job_id, &clean_search, offset, limit)
                        .await
                })
                .await?;
                Ok(clip_tool_json(&pretty(&val)))
            })
        }));
    }
    {
        let client_fn = client_fn.clone();
        out.push(FnTool::build_ctx(spec("ghidra_decompile"), move |ctx, input| {
            let client_fn = client_fn.clone();
            Box::pin(async move {
                let client = client_fn()?;
                let job_id = s_of(&input, "job_id");
                let addr = s_of(&input, "addr");
                let val = run_ghidra_timeout(&ctx, GHIDRA_POLL_TIMEOUT, |gctx| async move {
                    client.decompile(&gctx, &job_id, &addr).await
                })
                .await?;
                Ok(clip_tool_json(&pretty(&val)))
            })
        }));
    }
    {
        let client_fn = client_fn.clone();
        out.push(FnTool::build_ctx(spec("ghidra_strings"), move |ctx, input| {
            let client_fn = client_fn.clone();
            Box::pin(async move {
                let client = client_fn()?;
                let job_id = s_of(&input, "job_id");
                let min_len = clamp_non_negative(input.get("min_length").and_then(Value::as_i64).unwrap_or(0)) as usize;
                let offset = clamp_non_negative(input.get("offset").and_then(Value::as_i64).unwrap_or(0)) as usize;
                let limit = clamp_page(input.get("limit").and_then(Value::as_i64).unwrap_or(0), 200) as usize;
                let val = run_ghidra_timeout(&ctx, GHIDRA_POLL_TIMEOUT, |gctx| async move {
                    client
                        .strings(&gctx, &job_id, min_len, offset, limit)
                        .await
                })
                .await?;
                Ok(clip_tool_json(&pretty(&val)))
            })
        }));
    }
    {
        let client_fn = client_fn;
        out.push(FnTool::build_ctx(spec("ghidra_attack_surface"), move |ctx, input| {
            let client_fn = client_fn.clone();
            Box::pin(async move {
                let band = validate_ghidra_filter(
                    "band",
                    input.get("band").and_then(Value::as_str).unwrap_or(""),
                )
                .map_err(|e| redact_err(e.to_string()))?;
                let category = validate_ghidra_filter(
                    "category",
                    input.get("category").and_then(Value::as_str).unwrap_or(""),
                )
                .map_err(|e| redact_err(e.to_string()))?;
                let search = validate_ghidra_filter(
                    "search",
                    input.get("search").and_then(Value::as_str).unwrap_or(""),
                )
                .map_err(|e| redact_err(e.to_string()))?;
                let client = client_fn()?;
                let job_id = s_of(&input, "job_id");
                let min_score = clamp_non_negative(input.get("min_score").and_then(Value::as_i64).unwrap_or(0)) as usize;
                let offset = clamp_non_negative(input.get("offset").and_then(Value::as_i64).unwrap_or(0)) as usize;
                let limit = clamp_page(input.get("limit").and_then(Value::as_i64).unwrap_or(0), 100) as usize;
                let val = run_ghidra_timeout(&ctx, GHIDRA_POLL_TIMEOUT, |gctx| async move {
                    client
                        .security_functions(&gctx, &job_id, &band, &category, &search, min_score, offset, limit)
                        .await
                })
                .await?;
                Ok(clip_tool_json(&pretty(&val)))
            })
        }));
    }
    out
}

// ---------------------------------------------------------------------------
// Traffic capture read tools (`traffic_search`, `traffic_get`, `traffic_blob`,
// `traffic_messages`)
// ---------------------------------------------------------------------------

fn require_traffic<'a>(tr: Option<&'a Arc<ApexTraffic>>) -> Result<&'a Arc<ApexTraffic>, String> {
    tr.ok_or_else(|| "traffic capture store is disabled or unavailable".to_string())
}

fn normalize_traffic_host(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    let mut out: Vec<String> = Vec::new();
    let mut push = |value: &str| {
        let v = value.trim();
        if !v.is_empty() && !out.iter().any(|x| x.eq_ignore_ascii_case(v)) {
            out.push(v.to_string());
        }
    };
    push(trimmed);
    if trimmed.is_empty() {
        return out;
    }
    let parsed = url::Url::parse(trimmed).or_else(|_| url::Url::parse(&format!("http://{trimmed}")));
    if let Ok(u) = parsed
        && let Some(h) = u.host_str()
    {
        push(h);
        if let Some(port) = u.port() {
            if h.contains(':') {
                push(&format!("[{h}]:{port}"));
            } else {
                push(&format!("{h}:{port}"));
            }
        }
    }
    out
}

fn format_body_preview(
    content_type: &str,
    raw: &[u8],
    offset: usize,
    max_len: usize,
) -> (Value, bool) {
    if raw.is_empty() || offset >= raw.len() {
        return (json!(""), false);
    }
    let end = offset.saturating_add(max_len).min(raw.len());
    let truncated = end < raw.len();
    let slice = &raw[offset..end];
    if apex_traffic::store::is_binary_body(content_type, slice) {
        let encoded = base64::engine::general_purpose::STANDARD.encode(slice);
        return (json!({ "encoding": "base64", "data": encoded }), truncated);
    }
    (json!(String::from_utf8_lossy(slice).into_owned()), truncated)
}

pub(crate) async fn run_traffic_search(
    tr: Option<&Arc<ApexTraffic>>,
    input: &Value,
) -> Result<String, String> {
    let tr = require_traffic(tr)?.clone();
    let raw_host = s_of(input, "host");
    if raw_host.is_empty() {
        return Err("host is required".into());
    }
    let host_candidates = normalize_traffic_host(&raw_host);
    let method = s_of(input, "method");
    let status = s_of(input, "status");
    let mut url_substr = s_of(input, "url_substr");
    if url_substr.is_empty() {
        url_substr = s_of(input, "path");
    }
    let mut body_contains = s_of(input, "body_contains");
    if body_contains.is_empty() {
        body_contains = s_of(input, "q");
    }
    let rewritten_only = input
        .get("rewritten_only")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let page0 = input.get("page").and_then(Value::as_u64).unwrap_or(0) as usize;
    let per_page = input
        .get("per_page")
        .or_else(|| input.get("limit"))
        .and_then(Value::as_u64)
        .unwrap_or(3)
        .clamp(1, 10) as usize;

    let res = tokio::task::spawn_blocking(move || -> anyhow::Result<(Vec<apex_traffic::ExchangeSummary>, i64)> {
        let build_opts = |host: String, page: usize, per_page: usize| FilterOptions {
            host,
            method: method.clone(),
            status: status.clone(),
            url_substr: url_substr.clone(),
            body_contains: body_contains.clone(),
            rewritten_only,
            page,
            per_page,
        };
        let fetch = |host: &str| -> anyhow::Result<(Vec<apex_traffic::ExchangeSummary>, i64)> {
            if status.is_empty() {
                return tr.filter(&build_opts(host.to_string(), page0 + 1, per_page));
            }
            let (all, _) = tr.filter(&build_opts(host.to_string(), 1, 500))?;
            let filtered: Vec<_> = all
                .into_iter()
                .filter(|e| crate::handlers::traffic::matches_status_filter(e.status, &status))
                .collect();
            let total = filtered.len() as i64;
            let start = page0.saturating_mul(per_page).min(filtered.len());
            let end = start.saturating_add(per_page).min(filtered.len());
            Ok((filtered[start..end].to_vec(), total))
        };
        let mut rows = Vec::new();
        let mut total = 0i64;
        for host in &host_candidates {
            let (r, t) = fetch(host)?;
            rows = r;
            total = t;
            if total > 0 {
                break;
            }
        }
        Ok((rows, total))
    })
    .await
    .map_err(|e| format!("traffic_search join error: {e}"))?
    .map_err(|e| e.to_string())?;

    let (items, total) = res;
    let exchanges: Vec<Value> = items
        .into_iter()
        .map(|e| {
            json!({
                "id": e.id,
                "ts": e.ts,
                "host": e.host,
                "method": e.method,
                "url_template": e.url_template,
                "url": e.url,
                "status": e.status,
                "content_type": e.content_type,
                "req_len": e.req_len,
                "resp_len": e.resp_len,
            })
        })
        .collect();
    tool_json(&json!({
        "total": total,
        "page": page0,
        "per_page": per_page,
        "exchanges": exchanges,
    }))
}

pub(crate) async fn run_traffic_get(
    tr: Option<&Arc<ApexTraffic>>,
    input: &Value,
) -> Result<String, String> {
    let tr = require_traffic(tr)?.clone();
    let id = s_of(input, "id");
    if id.is_empty() {
        return Err("id is required".into());
    }
    let offset = input.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
    let length = input
        .get("length")
        .and_then(Value::as_u64)
        .unwrap_or(8192)
        .clamp(1, 32_768) as usize;
    let id_owned = id.clone();
    let detail = tokio::task::spawn_blocking(move || tr.detail(&id_owned))
        .await
        .map_err(|e| format!("traffic_get join error: {e}"))?
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("traffic record {id} not found"))?;
    let (req_body, req_truncated) =
        format_body_preview("", &detail.req_body, offset, length);
    let (resp_body, resp_truncated) =
        format_body_preview(&detail.summary.content_type, &detail.resp_body, offset, length);
    tool_json(&json!({
        "id": detail.summary.id,
        "summary": detail.summary,
        "req_head": detail.req_head,
        "req_body": req_body,
        "req_truncated": req_truncated,
        "req_blob": detail.req_blob,
        "resp_head": detail.resp_head,
        "resp_body": resp_body,
        "resp_truncated": resp_truncated,
        "resp_blob": detail.resp_blob,
        "rewritten": detail.rewritten,
        "rewrite_rule_ids": detail.rewrite_rule_ids,
    }))
}

pub(crate) async fn run_traffic_blob(
    tr: Option<&Arc<ApexTraffic>>,
    input: &Value,
) -> Result<String, String> {
    let tr = require_traffic(tr)?.clone();
    let hash = s_of(input, "hash");
    if !apex_traffic::store::is_valid_blob_hash(&hash) {
        return Err("invalid blob hash".into());
    }
    let offset = input.get("offset").and_then(Value::as_u64).unwrap_or(0);
    let length = input
        .get("length")
        .and_then(Value::as_u64)
        .unwrap_or(apex_traffic::store::MAX_BLOB_READ as u64)
        .clamp(1, apex_traffic::store::MAX_BLOB_READ as u64) as usize;
    let hash_owned = hash.clone();
    let (bytes, total) = tokio::task::spawn_blocking(move || {
        tr.read_blob_range(&hash_owned, offset, length)
    })
    .await
    .map_err(|e| format!("traffic_blob join error: {e}"))?
    .map_err(|e| e.to_string())?;
    let is_binary = apex_traffic::store::is_binary_body("", &bytes);
    let mut out = json!({
        "hash": hash,
        "offset": offset,
        "length": bytes.len(),
        "total": total,
        "is_binary": is_binary,
    });
    if is_binary {
        out["base64"] = json!(base64::engine::general_purpose::STANDARD.encode(&bytes));
    } else {
        out["text"] = json!(String::from_utf8_lossy(&bytes).into_owned());
    }
    tool_json(&out)
}

pub(crate) async fn run_traffic_messages(
    tr: Option<&Arc<ApexTraffic>>,
    input: &Value,
) -> Result<String, String> {
    let tr = require_traffic(tr)?.clone();
    let mut exchange_id = s_of(input, "exchange_id");
    if exchange_id.is_empty() {
        exchange_id = s_of(input, "id");
    }
    if exchange_id.is_empty() {
        return Err("exchange_id is required".into());
    }
    let direction = s_of(input, "direction").to_ascii_lowercase();
    if !matches!(direction.as_str(), "" | "c2s" | "s2c") {
        return Err("direction must be empty, c2s, or s2c".into());
    }
    let offset = input.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
    let limit = input
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(50)
        .clamp(1, 200) as usize;
    let ex_owned = exchange_id.clone();
    let all = tokio::task::spawn_blocking(move || tr.stream_messages(&ex_owned))
        .await
        .map_err(|e| format!("traffic_messages join error: {e}"))?
        .map_err(|e| e.to_string())?;
    let filtered: Vec<_> = all
        .into_iter()
        .filter(|m| {
            direction.is_empty()
                || m.direction.eq_ignore_ascii_case(&direction)
                || m.direction == apex_traffic::stream::STREAM_DIR_META
        })
        .collect();
    let total = filtered.len();
    let start = offset.min(total);
    let end = start.saturating_add(limit).min(total);
    let items: Vec<Value> = filtered[start..end]
        .iter()
        .map(|m| {
            let (payload, _) = format_body_preview("", &m.payload, 0, 8192);
            json!({
                "seq": m.seq,
                "ts": m.ts,
                "direction": m.direction,
                "kind": m.kind,
                "event": m.event,
                "event_id": m.event_id,
                "retry": m.retry,
                "size": m.size,
                "truncated": m.truncated,
                "payload_blob": m.payload_blob,
                "payload": payload,
            })
        })
        .collect();
    tool_json(&json!({
        "exchange_id": exchange_id,
        "total": total,
        "offset": start,
        "items": items,
    }))
}

pub(crate) fn traffic_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let mut out = Vec::new();
    {
        let c = c.clone();
        out.push(FnTool::build(spec("traffic_search"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                run_traffic_search(c.env.evidence.traffic.as_ref(), &input).await
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("traffic_get"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                run_traffic_get(c.env.evidence.traffic.as_ref(), &input).await
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("traffic_blob"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                run_traffic_blob(c.env.evidence.traffic.as_ref(), &input).await
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("traffic_messages"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                run_traffic_messages(c.env.evidence.traffic.as_ref(), &input).await
            })
        }));
    }
    out
}

// ---------------------------------------------------------------------------
// Cross-task orchestration & platform management helpers (`auto`, `reporter`)
// ---------------------------------------------------------------------------

pub(crate) async fn run_spawn_task(
    db: &DB,
    runtime: Option<&Arc<crate::task_runtime::TaskRuntime>>,
    input: &Value,
) -> Result<String, String> {
    let description = s_of(input, "description");
    let goal = s_of(input, "goal");
    if description.is_empty() {
        return Err("description is required".into());
    }
    crate::goal_gate::goal_gate_check(&goal)?;
    let rt = runtime.ok_or_else(|| "task runtime is unavailable".to_string())?;
    let mut llm_profile_ids = Vec::new();
    let pid = crate::orchestration::parse_profile_id(input.get("llm_profile_id"));
    if pid > 0 {
        llm_profile_ids.push(pid);
    }
    let source_task_ids: Vec<i64> = input
        .get("source_task_ids")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|v| crate::orchestration::parse_profile_id(Some(v)))
                .filter(|&id| id > 0)
                .collect()
        })
        .unwrap_or_default();
    let company_ids = parse_id_list(input.get("company_ids"));
    let timeout_seconds = input
        .get("timeout_seconds")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0) as i32;
    let plan_heartbeat_seconds = input
        .get("plan_heartbeat_seconds")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0) as i32;
    let seed_first_intent = input
        .get("seed_first_intent")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let parent_ref = crate::orchestration::parse_profile_id(input.get("parent_ref"));

    let opts = apex_db::tasks::TaskCreateOptions {
        source_task_ids,
        company_ids,
        llm_profile_ids,
        timeout_seconds,
        plan_heartbeat_seconds,
        ..Default::default()
    };
    let task = db
        .create_task_with_options(&description, &goal, opts)
        .await
        .map_err(|e| e.to_string())?;
    if parent_ref > 0 {
        db.set_parent_ref(task.id, &parent_ref.to_string())
            .await
            .map_err(|e| e.to_string())?;
    }
    if seed_first_intent && task.exploration_id > 0 {
        let summary = format!("Initial exploration toward goal: {goal}");
        let mut payload = Map::new();
        payload.insert("summary".into(), json!(summary));
        payload.insert("priority".into(), json!(8));
        let _ = db
            .exploration(task.exploration_id)
            .add_intent(&payload, 8, &[], "auto")
            .await;
    }
    rt.admit_new_task(task.id)
        .await
        .map_err(|e| e.to_string())?;
    let mut out = json!({
        "task_id": task.id.to_string(),
        "description": task.description,
        "goal": task.goal,
        "status": task.status,
        "seed_first_intent": seed_first_intent,
    });
    if parent_ref > 0 {
        out["parent_ref"] = json!(parent_ref.to_string());
    }
    tool_json(&out)
}

pub(crate) async fn run_pause_task_with_server(
    srv: &crate::Server,
    input: &Value,
) -> Result<String, String> {
    let task_id = crate::orchestration::parse_profile_id(input.get("task_id"));
    if task_id <= 0 {
        return Err("task_id is required".into());
    }
    let res = crate::task_control::apply_task_control(srv, task_id, "pause")
        .await
        .map_err(|e| e.message)?;
    tool_json(&json!({
        "task_id": res.id,
        "paused": res.paused,
        "queued": res.queued,
        "status": res.status,
    }))
}

pub(crate) async fn run_pause_task_with_runtime(
    db: &DB,
    runtime: Option<&Arc<crate::task_runtime::TaskRuntime>>,
    input: &Value,
) -> Result<String, String> {
    let task_id = crate::orchestration::parse_profile_id(input.get("task_id"));
    if task_id <= 0 {
        return Err("task_id is required".into());
    }
    let rt = runtime.ok_or_else(|| "task runtime is unavailable".to_string())?;
    let task = db
        .get_task(task_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("task {task_id} not found"))?;
    if apex_db::tasks::is_terminal(&task.status) {
        return Err("cannot pause a task in a terminal state".into());
    }
    if task.paused {
        return Err("task is already paused".into());
    }
    rt.engine
        .pause(task_id, apex_agent::cancelcause::abort_paused_by_user());
    db.set_paused(task_id, true)
        .await
        .map_err(|e| e.to_string())?;
    tool_json(&json!({
        "task_id": task_id.to_string(),
        "paused": true,
        "status": task.status,
    }))
}

pub(crate) async fn run_update_finding_report_with_server(
    srv: &crate::Server,
    ctx: &apex_agent::ctx::AgentContext,
    input: &Value,
) -> Result<String, String> {
    let node_id = parse_id(input.get("finding_id"));
    if node_id <= 0 {
        return Err("finding_id is required".into());
    }
    let report = s_of(input, "report");
    if report.is_empty() {
        return Err("report is required".into());
    }
    let evidence_version = input.get("evidence_version").and_then(Value::as_i64);
    let poe_level = input
        .get("poe_level")
        .and_then(Value::as_i64)
        .map(|v| v as i32);
    if let Some(poe) = poe_level
        && !(0..=4).contains(&poe)
    {
        return Err("poe_level must be between 0 and 4".into());
    }
    let quotes: Vec<String> = input
        .get("evidence_quotes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default();

    let db = srv.db();
    let fid = db
        .finding_id_by_node_id(node_id)
        .await
        .map_err(|e| e.to_string())?;
    if fid <= 0 {
        return Err(format!("finding node {node_id} not found"));
    }
    let finding = db
        .get_finding(fid)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("finding {fid} not found"))?;
    crate::finding_workflow::finding_report_writable_by_caller(srv, ctx, &finding)
        .await
        .map_err(|e| e.to_string())?;

    let updated = db
        .set_finding_report_version_by_node_id(node_id, &report, evidence_version)
        .await
        .map_err(|e| e.to_string())?;
    if updated == 0 {
        return Err(format!("finding node {node_id} not found"));
    }
    let mut out = json!({
        "ok": true,
        "finding_id": fid,
        "node_id": node_id,
    });
    if poe_level.is_some() || !quotes.is_empty() {
        let poe = poe_level.unwrap_or(0);
        let (vstatus, vnote) =
            crate::finding_verification::assess_finding_verification(srv, fid, poe, &quotes).await;
        db.set_finding_verification(fid, &vstatus, poe, &vnote)
            .await
            .map_err(|e| e.to_string())?;
        out["verification_status"] = json!(vstatus);
        if !vnote.is_empty() {
            out["verification_note"] = json!(vnote);
        }
    }
    tool_json(&out)
}

pub(crate) async fn run_update_finding_report_with_db(
    db: &DB,
    caller_task_id: i64,
    input: &Value,
) -> Result<String, String> {
    let node_id = parse_id(input.get("finding_id"));
    if node_id <= 0 {
        return Err("finding_id is required".into());
    }
    let report = s_of(input, "report");
    if report.is_empty() {
        return Err("report is required".into());
    }
    let evidence_version = input.get("evidence_version").and_then(Value::as_i64);
    let fid = db
        .finding_id_by_node_id(node_id)
        .await
        .map_err(|e| e.to_string())?;
    if fid <= 0 {
        return Err(format!("finding node {node_id} not found"));
    }
    let finding = db
        .get_finding(fid)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("finding {fid} not found"))?;
    let caller_ids = if caller_task_id > 0 {
        vec![caller_task_id]
    } else {
        Vec::new()
    };
    let mut tasks = Vec::new();
    for &id in &caller_ids {
        tasks.push((id, db.get_task(id).await.ok().flatten()));
    }
    crate::finding_workflow::check_report_writable(&caller_ids, finding.id, finding.task_id, |id| {
        tasks
            .iter()
            .find(|(tid, _)| *tid == id)
            .and_then(|(_, t)| t.clone())
    })
    .map_err(|e| e.to_string())?;

    let updated = db
        .set_finding_report_version_by_node_id(node_id, &report, evidence_version)
        .await
        .map_err(|e| e.to_string())?;
    if updated == 0 {
        return Err(format!("finding node {node_id} not found"));
    }
    tool_json(&json!({
        "ok": true,
        "finding_id": fid,
        "node_id": node_id,
    }))
}

pub(crate) async fn run_delete_assets_by_host(db: &DB, input: &Value) -> Result<String, String> {
    let host = s_of(input, "host");
    if host.is_empty() {
        return Err("host is required".into());
    }
    let counts = db
        .assets()
        .delete_by_host(&host)
        .await
        .map_err(|e| e.to_string())?;
    let deleted: i64 = counts.values().sum();
    tool_json(&json!({
        "host": host,
        "deleted": deleted,
        "breakdown": counts,
    }))
}

pub(crate) async fn run_create_or_update_custom_tool(
    db: &DB,
    input: &Value,
    is_update: bool,
) -> Result<String, String> {
    let key = s_of(input, "key");
    if !crate::customtool::is_valid_tool_key(&key) {
        return Err(
            "key must start with a lowercase letter and contain only lowercase letters/digits/underscores"
                .into(),
        );
    }
    let kind = s_of(input, "kind");
    if !crate::customtool::is_valid_tool_kind(&kind) {
        return Err("kind must be command / script / http / shell".into());
    }
    let schema = input
        .get("schema")
        .cloned()
        .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
    if kind == "http" && !crate::customtool::has_schema_props(&schema) {
        return Err("http tools must provide a parameter JSON Schema".into());
    }
    let description = s_of(input, "description");
    let agents: Vec<String> = input
        .get("agents")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_else(|| vec!["worker".to_string()]);
    let enabled = input
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let deferred = input
        .get("deferred")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let raw_exec = input.get("exec").cloned().unwrap_or_else(|| json!({}));

    if is_update {
        let existing = db
            .get_tool(&key)
            .await
            .map_err(|e| e.to_string())?
            .filter(|t| !t.system)
            .ok_or_else(|| "only existing custom tools can be edited".to_string())?;
        let exec = crate::customtool::unmask_tool_exec(
            &existing.kind,
            Some(&existing.exec),
            &kind,
            &raw_exec,
        )?;
        let tool = apex_db::tools::Tool {
            key: key.clone(),
            system: false,
            description,
            schema,
            agents,
            enabled,
            kind,
            exec,
            deferred,
            calls: 0,
        };
        db.update_custom_tool(&tool)
            .await
            .map_err(|e| e.to_string())?;
    } else {
        if matches!(db.get_tool(&key).await, Ok(Some(_))) {
            return Err("this key already exists (built-in or custom tool)".into());
        }
        let exec = crate::customtool::unmask_tool_exec("", None, &kind, &raw_exec)?;
        let tool = apex_db::tools::Tool {
            key: key.clone(),
            system: false,
            description,
            schema,
            agents,
            enabled,
            kind,
            exec,
            deferred,
            calls: 0,
        };
        db.create_custom_tool(&tool)
            .await
            .map_err(|e| e.to_string())?;
    }
    tool_json(&json!({ "ok": true, "key": key }))
}

pub(crate) async fn run_create_or_update_mcp(
    db: &DB,
    input: &Value,
    is_update: bool,
) -> Result<String, String> {
    let mut req_id = parse_id(input.get("id"));
    let name = s_of(input, "name");
    let existing_list = db.list_mcp().await.map_err(|e| e.to_string())?;
    let existing = if is_update {
        let found = if req_id > 0 {
            existing_list.iter().find(|m| m.id == req_id)
        } else if !name.is_empty() {
            existing_list
                .iter()
                .find(|m| m.name.eq_ignore_ascii_case(&name))
        } else {
            None
        }
        .ok_or_else(|| "existing MCP server not found (provide id or name)".to_string())?;
        req_id = found.id;
        Some(found.clone())
    } else {
        if name.is_empty() {
            return Err("name is required".into());
        }
        if existing_list
            .iter()
            .any(|m| m.name.eq_ignore_ascii_case(&name))
        {
            return Err(format!("MCP server {name:?} already exists"));
        }
        None
    };

    let final_name = if name.is_empty() {
        existing.as_ref().map(|m| m.name.clone()).unwrap_or_default()
    } else {
        name
    };
    let transport = {
        let t = s_of(input, "transport").to_ascii_lowercase();
        if t.is_empty() {
            existing
                .as_ref()
                .map(|m| m.transport.clone())
                .unwrap_or_else(|| "stdio".to_string())
        } else {
            t
        }
    };
    if !matches!(transport.as_str(), "stdio" | "http" | "sse") {
        return Err("transport must be stdio, http, or sse".into());
    }
    let command = {
        let v = s_of(input, "command");
        if v.is_empty() {
            existing.as_ref().map(|m| m.command.clone()).unwrap_or_default()
        } else {
            v
        }
    };
    let url = {
        let v = s_of(input, "url");
        if v.is_empty() {
            existing.as_ref().map(|m| m.url.clone()).unwrap_or_default()
        } else {
            v
        }
    };
    if transport == "stdio" && command.is_empty() {
        return Err("command is required for stdio MCP server".into());
    }
    if matches!(transport.as_str(), "http" | "sse") && url.is_empty() {
        return Err("url is required for http/sse MCP server".into());
    }

    let args = input
        .get("args")
        .cloned()
        .or_else(|| existing.as_ref().map(|m| m.args.clone()))
        .unwrap_or_else(|| json!([]));
    let env = input
        .get("env")
        .cloned()
        .or_else(|| existing.as_ref().map(|m| m.env.clone()))
        .unwrap_or_else(|| json!({}));
    let enabled = input
        .get("enabled")
        .and_then(Value::as_bool)
        .or_else(|| existing.as_ref().map(|m| m.enabled))
        .unwrap_or(true);
    let insecure = input
        .get("insecure")
        .and_then(Value::as_bool)
        .or_else(|| existing.as_ref().map(|m| m.insecure))
        .unwrap_or(false);
    let timeout_seconds = input
        .get("timeout_seconds")
        .and_then(Value::as_i64)
        .map(|v| v as i32)
        .or_else(|| existing.as_ref().map(|m| m.timeout_seconds))
        .unwrap_or(120);

    let srv_row = apex_db::config::MCPServer {
        id: req_id,
        name: final_name.clone(),
        transport,
        command,
        args,
        env,
        url,
        enabled,
        insecure,
        timeout_seconds,
        ..Default::default()
    };
    let saved_id = db.save_mcp(&srv_row).await.map_err(|e| e.to_string())?;
    tool_json(&json!({ "ok": true, "id": saved_id, "name": final_name }))
}

pub(crate) async fn run_create_or_update_skill(
    skill_dir: &Path,
    input: &Value,
    is_file_update: bool,
) -> Result<String, String> {
    let name = s_of(input, "name");
    crate::agent_skills::validate_skill_name(&name)?;
    tokio::fs::create_dir_all(skill_dir)
        .await
        .map_err(|e| e.to_string())?;
    let (rel_file, content) = if is_file_update {
        let mut rel = s_of(input, "file");
        if rel.is_empty() {
            rel = s_of(input, "path");
        }
        if rel.is_empty() {
            rel = "SKILL.md".to_string();
        }
        let body = input
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| "content is required".to_string())?
            .to_string();
        (rel, body)
    } else {
        let body: crate::handlers::agents::CreateSkillBody =
            serde_json::from_value(input.clone()).map_err(|e| e.to_string())?;
        let md = crate::handlers::agents::build_create_skill_markdown(&body);
        if md.trim().is_empty() {
            return Err("content or instructions/description is required".into());
        }
        ("SKILL.md".to_string(), md)
    };
    let target = crate::handlers::agents::resolve_confined_skill_path(
        skill_dir,
        &name,
        &rel_file,
        false,
    )
    .map_err(|e| e.message)?;
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| e.to_string())?;
    }
    tokio::fs::write(&target, content.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    tool_json(&json!({ "ok": true, "name": name, "file": rel_file }))
}

fn registry_built_or_fallback(
    c: &ToolCtx,
    name: &str,
    fallback: impl FnOnce() -> Arc<dyn CoreTool>,
) -> Arc<dyn CoreTool> {
    if let Some(reg) = &c.env.registry {
        let scope = crate::tool_registry::RunScope {
            agent_key: c.worker.clone(),
            task_id: c.task_id,
            exploration_id: c.exp_id,
            intent_id: c.intent_id,
            session_id: String::new(),
        };
        if let Some(tool) = reg.build(name, &scope) {
            return tool;
        }
    }
    fallback()
}

pub(crate) fn list_task_findings_tool(c: &ToolCtx) -> Arc<dyn CoreTool> {
    let c = c.clone();
    FnTool::build(spec("list_task_findings"), move |input| {
        let c = c.clone();
        Box::pin(async move { run_list_task_findings(&c.env.db, c.task_id, &input).await })
    })
}

pub(crate) fn get_task_node_detail_tool(c: &ToolCtx) -> Arc<dyn CoreTool> {
    let c = c.clone();
    FnTool::build(spec("get_task_node_detail"), move |input| {
        let c = c.clone();
        Box::pin(async move { run_get_task_node_detail(&c.env.db, c.task_id, &input).await })
    })
}

pub(crate) fn search_worker_traces_tool(c: &ToolCtx, name: &str) -> Arc<dyn CoreTool> {
    let c = c.clone();
    let tool_name = name.to_string();
    FnTool::build(spec(name), move |input| {
        let c = c.clone();
        let tool_name = tool_name.clone();
        Box::pin(async move {
            run_search_worker_traces(&c.env.db, c.task_id, c.exp_id, c.intent_id, &input, &tool_name)
                .await
        })
    })
}

pub(crate) fn list_task_worker_traces_tool(c: &ToolCtx) -> Arc<dyn CoreTool> {
    let c = c.clone();
    FnTool::build(spec("list_task_worker_traces"), move |input| {
        let c = c.clone();
        Box::pin(async move {
            run_list_worker_traces(&c.env.db, c.task_id, c.exp_id, &input).await
        })
    })
}

pub(crate) fn get_task_worker_trace_tool(c: &ToolCtx) -> Arc<dyn CoreTool> {
    let c = c.clone();
    FnTool::build(spec("get_task_worker_trace"), move |input| {
        let c = c.clone();
        Box::pin(async move {
            run_get_worker_trace(&c.env.db, c.task_id, c.exp_id, &input).await
        })
    })
}

pub(crate) fn update_finding_report_tool(c: &ToolCtx) -> Arc<dyn CoreTool> {
    let c = c.clone();
    let fb = c.clone();
    registry_built_or_fallback(&c, "update_finding_report", move || {
        FnTool::build(spec("update_finding_report"), move |input| {
            let fb = fb.clone();
            Box::pin(async move {
                run_update_finding_report_with_db(&fb.env.db, fb.task_id, &input).await
            })
        })
    })
}

pub(crate) fn auto_orchestration_and_platform_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let mut out = Vec::new();
    {
        let c = c.clone();
        out.push(FnTool::build(spec("spawn_task"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                let rt = c.env.runtime.upgrade();
                run_spawn_task(&c.env.db, rt.as_ref(), &input).await
            })
        }));
    }
    {
        let c = c.clone();
        let fb = c.clone();
        out.push(registry_built_or_fallback(&c, "pause_task", move || {
            FnTool::build(spec("pause_task"), move |input| {
                let fb = fb.clone();
                Box::pin(async move {
                    let rt = fb.env.runtime.upgrade();
                    run_pause_task_with_runtime(&fb.env.db, rt.as_ref(), &input).await
                })
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("add_hint"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                let rt = c.env.runtime.upgrade();
                run_add_hint(
                    &c.env.db,
                    rt.as_ref(),
                    c.task_id,
                    c.exp_id,
                    &c.worker,
                    &input,
                    true,
                    "add_hint",
                )
                .await
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("add_task_hint"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                let rt = c.env.runtime.upgrade();
                run_add_hint(
                    &c.env.db,
                    rt.as_ref(),
                    c.task_id,
                    c.exp_id,
                    &c.worker,
                    &input,
                    true,
                    "add_task_hint",
                )
                .await
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("set_goals"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                let rt = c.env.runtime.upgrade();
                run_set_goals(&c.env.db, rt.as_ref(), c.task_id, c.exp_id, &c.worker, &input)
                    .await
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("set_constraints"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                run_set_constraints(&c.env.db, c.task_id, c.exp_id, &c.worker, &input).await
            })
        }));
    }
    out.push(insert_assets_tool(c));
    out.push(get_task_node_detail_tool(c));
    out.push(list_task_worker_traces_tool(c));
    out.push(get_task_worker_trace_tool(c));
    out.push(search_worker_traces_tool(c, "search_task_worker_traces"));
    {
        let c = c.clone();
        out.push(FnTool::build(spec("delete_assets_by_host"), move |input| {
            let c = c.clone();
            Box::pin(async move { run_delete_assets_by_host(&c.env.db, &input).await })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("create_custom_tool"), move |input| {
            let c = c.clone();
            Box::pin(async move { run_create_or_update_custom_tool(&c.env.db, &input, false).await })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("update_custom_tool"), move |input| {
            let c = c.clone();
            Box::pin(async move { run_create_or_update_custom_tool(&c.env.db, &input, true).await })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("create_mcp"), move |input| {
            let c = c.clone();
            Box::pin(async move { run_create_or_update_mcp(&c.env.db, &input, false).await })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("update_mcp"), move |input| {
            let c = c.clone();
            Box::pin(async move { run_create_or_update_mcp(&c.env.db, &input, true).await })
        }));
    }
    {
        let c = c.clone();
        let fb = c.clone();
        out.push(registry_built_or_fallback(&c, "create_skill", move || {
            FnTool::build(spec("create_skill"), move |input| {
                let fb = fb.clone();
                Box::pin(async move {
                    let dir = fb
                        .env
                        .registry
                        .as_ref()
                        .and_then(|r| r.skill_dir())
                        .unwrap_or_else(|| fb.env.data_dir.join("skills"));
                    run_create_or_update_skill(&dir, &input, false).await
                })
            })
        }));
    }
    {
        let c = c.clone();
        let fb = c.clone();
        out.push(registry_built_or_fallback(&c, "update_skill_file", move || {
            FnTool::build(spec("update_skill_file"), move |input| {
                let fb = fb.clone();
                Box::pin(async move {
                    let dir = fb
                        .env
                        .registry
                        .as_ref()
                        .and_then(|r| r.skill_dir())
                        .unwrap_or_else(|| fb.env.data_dir.join("skills"));
                    run_create_or_update_skill(&dir, &input, true).await
                })
            })
        }));
    }
    out
}

pub(crate) fn reporter_extra_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let mut out = traffic_tools(c);
    out.push(get_task_node_detail_tool(c));
    out.push(list_task_worker_traces_tool(c));
    out.push(get_task_worker_trace_tool(c));
    out.push(search_worker_traces_tool(c, "search_task_worker_traces"));
    out.push(update_finding_report_tool(c));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::future::Future;
    use std::os::unix::fs::symlink;
    use std::pin::Pin;
    use std::sync::Mutex;

    use apex_agent::tools_ghidra::GHIDRA_MAX_TOOL_BYTES;
    use apex_db::asset_intercept::AssetInterceptRule;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    use crate::agent_tools::{conversation_role_tools, role_tools, test_offline_ctx, trusted_tool_names};

    static ENV_MU: Mutex<()> = Mutex::new(());

    fn tool_map(tools: Vec<Arc<dyn CoreTool>>) -> HashMap<String, Arc<dyn CoreTool>> {
        tools.into_iter().map(|t| (t.name().to_string(), t)).collect()
    }

    fn task_ctx(tmp: &tempfile::TempDir, task_id: i64, exp_id: i64, intent_id: i64) -> ToolCtx {
        let mut c = test_offline_ctx(tmp);
        c.task_id = task_id;
        c.exp_id = exp_id;
        c.intent_id = intent_id;
        c.worker = "worker".into();
        c.run_dir = tmp.path().join("tasks").join(task_id.to_string()).join(format!("i{intent_id}"));
        std::fs::create_dir_all(&c.run_dir).unwrap();
        c
    }

    #[derive(Clone)]
    struct MockHttpReq {
        method: String,
        target: String,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    type MockHandler = Arc<
        dyn Fn(MockHttpReq) -> Pin<Box<dyn Future<Output = (u16, Vec<(String, String)>, Vec<u8>)> + Send>>
            + Send
            + Sync,
    >;

    async fn start_mock_http(handler: MockHandler) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let h = handler.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf[..header_end - 4]);
                    let mut lines = head.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let target = parts.next().unwrap_or("").to_string();
                    let mut headers = HashMap::new();
                    let mut content_len = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vt = v.trim().to_string();
                            if kl == "content-length" {
                                content_len = vt.parse().unwrap_or(0);
                            }
                            headers.insert(kl, vt);
                        }
                    }
                    while buf.len() < header_end + content_len {
                        let n = match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = buf[header_end..buf.len().min(header_end + content_len)].to_vec();
                    let (status, extra_headers, resp_body) = h(MockHttpReq {
                        method,
                        target,
                        headers,
                        body,
                    })
                    .await;
                    let mut resp_head = format!(
                        "HTTP/1.1 {} Status\r\nContent-Length: {}\r\nConnection: close\r\n",
                        status,
                        resp_body.len()
                    );
                    for (k, v) in extra_headers {
                        resp_head.push_str(&format!("{k}: {v}\r\n"));
                    }
                    resp_head.push_str("\r\n");
                    let _ = sock.write_all(resp_head.as_bytes()).await;
                    let _ = sock.write_all(&resp_body).await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn ingest_tools_enforce_path_confinement_symlinks_hardlinks_and_bounds() {
        let tmp = tempfile::tempdir().unwrap();
        let c = task_ctx(&tmp, 7, 11, 3);
        let tools = tool_map(ingest_tools(&c));
        let ctx = Context::background();

        let outside = tmp.path().join("outside.jsonl");
        std::fs::write(&outside, "{}\n").unwrap();
        let sibling_dir = tmp.path().join("tasks/7/main");
        std::fs::create_dir_all(&sibling_dir).unwrap();
        let sibling = sibling_dir.join("sib.jsonl");
        std::fs::write(&sibling, "{}\n").unwrap();

        // Symlink file escaping run_dir
        symlink(&outside, c.run_dir.join("escape.jsonl")).unwrap();
        // Symlink directory escaping run_dir
        symlink(&sibling_dir, c.run_dir.join("sib_link")).unwrap();
        // Hard link to outside file
        std::fs::hard_link(&outside, c.run_dir.join("hard.jsonl")).unwrap();

        let huge_path = "a".repeat(MAX_RUN_PATH_BYTES + 1);
        for bad in [
            "",
            "../outside.jsonl",
            "../../outside.jsonl",
            "sub/../../outside.jsonl",
            "a\0b.jsonl",
            &huge_path,
            "escape.jsonl",
            "sib_link/sib.jsonl",
            "hard.jsonl",
            outside.to_str().unwrap(),
        ] {
            assert!(
                tools["ingest_bbot"]
                    .execute(&ctx, json!({ "path": bad }))
                    .await
                    .is_err(),
                "ingest_bbot must reject {bad:?}"
            );
            assert!(
                tools["ingest_scan_output"]
                    .execute(&ctx, json!({ "format": "nuclei-jsonl", "path": bad }))
                    .await
                    .is_err(),
                "ingest_scan_output must reject {bad:?}"
            );
        }

        // Invalid scan format rejected
        std::fs::write(c.run_dir.join("empty.jsonl"), "").unwrap();
        assert!(
            tools["ingest_scan_output"]
                .execute(&ctx, json!({ "format": "burp-xml", "path": "empty.jsonl" }))
                .await
                .is_err()
        );

        // Symlinked run_dir itself (pointing to sibling inside data_dir) must be rejected
        let mut c_sym_run = c.clone();
        let link_run = tmp.path().join("tasks/7/i99");
        symlink(&sibling_dir, &link_run).unwrap();
        c_sym_run.run_dir = link_run;
        let tools_sym = tool_map(ingest_tools(&c_sym_run));
        assert!(
            tools_sym["ingest_bbot"]
                .execute(&ctx, json!({ "path": "sib.jsonl" }))
                .await
                .is_err(),
            "symlinked run_dir must be rejected"
        );

        // Files over the 256 MiB cap are refused before reading (sparse file check)
        let cap_file = c.run_dir.join("over-cap.jsonl");
        let f = std::fs::File::create(&cap_file).unwrap();
        f.set_len(SCAN_MAX_FILE_BYTES + 1).unwrap();
        drop(f);
        assert!(
            tools["ingest_bbot"]
                .execute(&ctx, json!({ "path": "over-cap.jsonl" }))
                .await
                .is_err(),
            "ingest_bbot must reject files over SCAN_MAX_FILE_BYTES"
        );
        assert!(
            tools["ingest_scan_output"]
                .execute(&ctx, json!({ "format": "nuclei-jsonl", "path": "over-cap.jsonl" }))
                .await
                .is_err(),
            "ingest_scan_output must reject files over SCAN_MAX_FILE_BYTES"
        );

        // Valid empty/non-asset bbot file succeeds offline and counts oversized lines
        let big_line = format!("{{\"type\":\"DNS_NAME\",\"data\":\"{}\"}}\n", "x".repeat(BBOT_MAX_LINE_BYTES + 10));
        std::fs::write(c.run_dir.join("bbot.jsonl"), format!("{big_line}not-json\n")).unwrap();
        let bbot_res = tools["ingest_bbot"]
            .execute(&ctx, json!({ "path": "bbot.jsonl" }))
            .await
            .expect("valid confined bbot file");
        let bv: Value = serde_json::from_str(&bbot_res).unwrap();
        assert_eq!(bv["oversized_lines"], 1);
        assert_eq!(bv["skipped_lines"], 1);
        assert_eq!(bv["intel_facts"], 0);

        // Valid nuclei-jsonl with oversized line + no findings succeeds offline
        std::fs::write(c.run_dir.join("nuclei.jsonl"), format!("{big_line}bad\n")).unwrap();
        let scan_res = tools["ingest_scan_output"]
            .execute(&ctx, json!({ "format": "nuclei-jsonl", "path": "nuclei.jsonl" }))
            .await
            .expect("valid confined nuclei file");
        let sv: Value = serde_json::from_str(&scan_res).unwrap();
        assert_eq!(sv["oversized_lines"], 1);
        assert_eq!(sv["skipped"], 1);
    }

    #[tokio::test]
    async fn credentials_require_task_scope_bounds_and_never_leak_secrets_in_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = Context::background();

        // Task scoping enforced for task_id == 0 across worker and conversation pentest roles
        let c0 = test_offline_ctx(&tmp);
        let conv_tools = tool_map(conversation_role_tools("pentest", &c0));
        assert!(conv_tools["save_task_credential"].execute(&ctx, json!({
            "domain": "app.example.com",
            "username": "alice",
            "password": "SuperSecretPassword123!"
        })).await.is_err());
        assert!(conv_tools["list_task_credentials"].execute(&ctx, json!({})).await.is_err());

        // Validation bounds enforced when task_id > 0
        let c = task_ctx(&tmp, 42, 7, 3);
        let cred_tools = tool_map(save_and_list_credential_tools(&c));
        for bad in [
            json!({ "domain": "", "username": "alice", "password": "pw" }),
            json!({ "domain": "app.example.com", "username": "", "password": "pw" }),
            json!({ "domain": "app.example.com", "username": "alice", "password": "" }),
            json!({ "domain": "a".repeat(254), "username": "alice", "password": "pw" }),
            json!({ "domain": "app.example.com", "username": "alice", "password": "p".repeat(4097) }),
            json!({ "domain": "app.example.com", "username": "al\0ice", "password": "pw" }),
        ] {
            assert!(
                cred_tools["save_task_credential"].execute(&ctx, bad.clone()).await.is_err(),
                "invalid credential input must fail: {bad}"
            );
        }

        // Offline DB error never echoes submitted password or secret patterns
        let secret = "sk-ant-verysecretpassword1234567890";
        let err = cred_tools["save_task_credential"]
            .execute(
                &ctx,
                json!({
                    "domain": "app.example.com",
                    "username": "alice",
                    "password": secret,
                    "note": "test"
                }),
            )
            .await
            .unwrap_err();
        assert!(!err.contains(secret), "error leaked secret: {err}");
        let list_err = cred_tools["list_task_credentials"]
            .execute(&ctx, json!({}))
            .await
            .unwrap_err();
        assert!(list_err.starts_with("list_task_credentials failed:"));

        // Control characters in domain/username rejected; whitespace in a password
        // is preserved (reaches the DB layer instead of being trimmed to empty).
        assert!(cred_tools["save_task_credential"]
            .execute(&ctx, json!({
                "domain": "app.example.com\nX",
                "username": "alice",
                "password": "pw"
            }))
            .await
            .is_err());
        let ws_err = cred_tools["save_task_credential"]
            .execute(&ctx, json!({
                "domain": "app.example.com",
                "username": "alice",
                "password": "  spaced password  "
            }))
            .await
            .unwrap_err();
        assert!(
            ws_err.starts_with("save_task_credential failed:"),
            "whitespace password must not be trimmed/rejected before DB: {ws_err}"
        );
        assert!(!ws_err.contains("spaced password"), "error leaked password: {ws_err}");
    }

    #[tokio::test]
    async fn network_access_enforces_hard_deny_validation_and_never_connects() {
        let tmp = tempfile::tempdir().unwrap();
        let c = task_ctx(&tmp, 42, 7, 3);
        let net = network_access_tool(&c);
        let ctx = Context::background();

        // Rejects taskless context
        let c0 = test_offline_ctx(&tmp);
        assert!(
            network_access_tool(&c0)
                .execute(&ctx, json!({ "host": "example.com", "reason": "probe" }))
                .await
                .is_err()
        );

        // Rejects non-object, unknown fields, URLs, ports, wildcards, CIDRs, whitespace, single-label, control chars
        for bad in [
            json!("example.com"),
            json!({ "host": "example.com", "reason": "ok", "extra": 1 }),
            json!({ "host": "https://example.com", "reason": "ok" }),
            json!({ "host": "example.com:443", "reason": "ok" }),
            json!({ "host": "*.example.com", "reason": "ok" }),
            json!({ "host": "10.0.0.0/24", "reason": "ok" }),
            json!({ "host": " example.com", "reason": "ok" }),
            json!({ "host": ".example.com", "reason": "ok" }),
            json!({ "host": "[::1]", "reason": "ok" }),
            json!({ "host": "192.168.1.999", "reason": "ok" }),
            json!({ "host": "localhost", "reason": "ok" }),
            json!({ "host": "foo_bar.example", "reason": "ok" }),
            json!({ "host": "foo\\bar.example", "reason": "ok" }),
            json!({ "host": "exam?ple.com", "reason": "ok" }),
            json!({ "host": format!("{}.example", "a".repeat(64)), "reason": "ok" }),
            json!({ "host": "example.com", "reason": "" }),
            json!({ "host": "example.com", "reason": "r".repeat(2001) }),
            json!({ "host": "example.com", "reason": "bad\x00reason" }),
        ] {
            let err = net.execute(&ctx, bad.clone()).await.unwrap_err();
            assert!(
                err.contains("NETWORK_INVALID_INPUT"),
                "expected NETWORK_INVALID_INPUT for {bad}, got {err}"
            );
        }

        // Hard-deny IPs & loopback hostnames return status=denied, connection_attempted=false without touching DB
        for denied in [
            "127.0.0.1",
            "0.0.0.0",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "fe80::1",
            "fd00:ec2::254",
            "app.localhost",
        ] {
            let out = net
                .execute(&ctx, json!({ "host": denied, "reason": "verify SSRF" }))
                .await
                .unwrap_or_else(|e| panic!("hard deny for {denied} should return JSON denial, got {e}"));
            let v: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["status"], "denied", "host={denied}");
            assert_eq!(v["connection_attempted"], false, "host={denied}");
        }
    }

    #[tokio::test]
    async fn asset_scope_and_constraint_validation_bounds() {
        let tmp = tempfile::tempdir().unwrap();
        let c = task_ctx(&tmp, 42, 7, 3);
        let ctx = Context::background();

        // Worker role must NOT expose scope-mutation tools
        let worker = tool_map(role_tools("worker", &c));
        assert!(!worker.contains_key("add_company_scope"));
        assert!(!worker.contains_key("add_task_scope"));
        assert!(!worker.contains_key("list_untested_assets"));

        // Planner & mainagent DO expose them
        let planner = tool_map(role_tools("planner", &c));
        assert!(planner.contains_key("add_company_scope"));
        assert!(planner.contains_key("add_task_scope"));
        assert!(planner.contains_key("list_untested_assets"));

        // list_assets query bounds prevent unbounded dumps
        assert!(planner["list_assets"].execute(&ctx, json!({})).await.is_err());
        let too_many_ids: Vec<i64> = (1..=101).collect();
        assert!(
            planner["list_assets"]
                .execute(&ctx, json!({ "ids": too_many_ids }))
                .await
                .is_err()
        );
        assert!(
            planner["list_assets"]
                .execute(&ctx, json!({ "dsl": "a".repeat(1001) }))
                .await
                .is_err()
        );

        // insert_assets enforces non-empty array and batch cap, and evaluate_asset_gate blocks rules/allowlist
        assert!(worker["insert_assets"].execute(&ctx, json!({})).await.is_err());
        let oversized_assets: Vec<Value> = (0..1001)
            .map(|i| json!({ "type": "subdomain", "domain": format!("s{i}.example.com") }))
            .collect();
        assert!(
            worker["insert_assets"]
                .execute(&ctx, json!({ "assets": oversized_assets }))
                .await
                .is_err()
        );
        let item = parse_asset_input_item(&json!({
            "type": "http_service",
            "url": "https://api.forbidden.corp:8443/v1"
        }));
        let (domains, ips, urls) = asset_intercept_candidates(&item);
        let block_rule = AssetInterceptRule {
            id: 1,
            kind: "domain_suffix".into(),
            pattern: "forbidden.corp".into(),
            action: "block".into(),
            note: String::new(),
            enabled: true,
            expires_at: None,
            created_at: chrono::Utc::now(),
            ..Default::default()
        };
        assert!(!evaluate_asset_gate(&[block_rule], &[], &domains, &ips, &urls).allowed);
        let allow_rule = AssetInterceptRule {
            id: 2,
            kind: "domain_suffix".into(),
            pattern: "allowed.example".into(),
            action: "allow".into(),
            note: String::new(),
            enabled: true,
            expires_at: None,
            created_at: chrono::Utc::now(),
            ..Default::default()
        };
        assert!(!evaluate_asset_gate(&[], &[allow_rule.clone()], &domains, &ips, &urls).allowed);
        let allowed_domains = vec!["api.allowed.example".to_string()];
        assert!(evaluate_asset_gate(&[], &[allow_rule.clone()], &allowed_domains, &[], &[]).allowed);
        // An expired allow rule must not turn the gate into deny-all.
        let expired_allow = AssetInterceptRule {
            expires_at: Some(chrono::Utc::now() - chrono::Duration::minutes(1)),
            ..allow_rule
        };
        assert!(evaluate_asset_gate(&[], &[expired_allow], &domains, &ips, &urls).allowed);

        // add_company_scope validates reason, lines count, and logo scheme
        assert!(
            planner["add_company_scope"]
                .execute(&ctx, json!({ "company": "Acme", "scope": "acme.com" }))
                .await
                .is_err(),
            "missing reason must fail"
        );
        assert!(
            planner["add_company_scope"]
                .execute(&ctx, json!({
                    "company": "Acme",
                    "scope": "acme.com",
                    "reason": "scope doc",
                    "logo": "javascript:alert(1)"
                }))
                .await
                .is_err()
        );

        // add_task_scope requires task_id and reason and bounds entries
        let c0 = test_offline_ctx(&tmp);
        let planner0 = tool_map(role_tools("planner", &c0));
        assert!(
            planner0["add_task_scope"]
                .execute(&ctx, json!({ "kind": "root_domain", "value": "example.com", "reason": "ok" }))
                .await
                .is_err()
        );
        assert!(
            planner["add_task_scope"]
                .execute(&ctx, json!({ "kind": "root_domain", "value": "example.com" }))
                .await
                .is_err()
        );
        assert!(
            planner["add_task_scope"]
                .execute(&ctx, json!({
                    "entries": [{
                        "kind": "root_domain",
                        "value": format!("{}.com", "a".repeat(MAX_SCOPE_VALUE_BYTES))
                    }],
                    "reason": "too long"
                }))
                .await
                .is_err()
        );
        assert!(
            planner["add_task_scope"]
                .execute(&ctx, json!({
                    "entries": [{ "kind": "root_domain", "value": "evil.example\nscope" }],
                    "reason": "control char"
                }))
                .await
                .is_err()
        );

        // record_capability validates status and bounds id/reference arrays
        assert!(
            planner["record_capability"]
                .execute(&ctx, json!({ "verb": "read", "object": "x", "status": "bogus" }))
                .await
                .is_err()
        );
        let too_many_refs: Vec<i64> = (1..=101).collect();
        assert!(
            planner["record_capability"]
                .execute(&ctx, json!({
                    "verb": "read",
                    "object": "x",
                    "proving_ids": too_many_refs
                }))
                .await
                .is_err()
        );

        // list_untested_assets requires task_id and exp_id
        assert!(planner0["list_untested_assets"].execute(&ctx, json!({})).await.is_err());

        // record_coverage caps asset_ids at 100
        let too_many_cov: Vec<i64> = (1..=101).collect();
        assert!(
            worker["record_coverage"]
                .execute(&ctx, json!({ "asset_ids": too_many_cov }))
                .await
                .is_err()
        );

        // set_constraints rejects invalid type rather than coercing to deny
        let main = tool_map(role_tools("mainagent", &c));
        let err = main["set_constraints"]
            .execute(&ctx, json!({ "type": "bogus", "text": "test" }))
            .await
            .unwrap_err();
        assert!(err.contains("allow or deny"), "{err}");
    }

    #[tokio::test]
    async fn trace_tools_prevent_cross_task_reads_and_stay_untrusted() {
        let tmp = tempfile::tempdir().unwrap();
        let c = task_ctx(&tmp, 42, 7, 3);
        let worker = tool_map(role_tools("worker", &c));
        let ctx = Context::background();

        // Task-bound worker cannot pass a different task_id to get_worker_trace
        let err = worker["get_worker_trace"]
            .execute(&ctx, json!({ "task_id": 999, "intent_id": 1 }))
            .await
            .unwrap_err();
        assert!(err.contains("cross-task access denied"), "{err}");

        // Standalone worker/pentest conversation also cannot read another task's traces
        let mut c_conv = test_offline_ctx(&tmp);
        c_conv.worker = "worker".into();
        let conv = tool_map(conversation_role_tools("worker", &c_conv));
        let conv_err = conv["get_worker_trace"]
            .execute(&ctx, json!({ "task_id": 999, "intent_id": 1 }))
            .await
            .unwrap_err();
        assert!(conv_err.contains("cross-task access denied"), "{conv_err}");

        // Overlong q rejected
        assert!(
            worker["search_all_worker_traces"]
                .execute(&ctx, json!({ "q": "x".repeat(513) }))
                .await
                .is_err()
        );
        assert!(
            worker["knowledge_lookup"]
                .execute(&ctx, json!({ "source": "cwe", "query": "x".repeat(513) }))
                .await
                .is_err()
        );
        let planner = tool_map(role_tools("planner", &c));
        assert!(
            planner["list_planning_continuations"]
                .execute(&ctx, json!({ "q": "x".repeat(513) }))
                .await
                .is_err()
        );

        // All extra tools stay outside trusted_tool_names()
        let trusted = trusted_tool_names();
        for name in [
            "list_assets",
            "list_companies",
            "add_company_scope",
            "add_task_scope",
            "list_untested_assets",
            "insert_assets",
            "task_brief",
            "lease_status",
            "wait_for_lease",
            "get_intent_context",
            "record_coverage",
            "save_task_credential",
            "list_task_credentials",
            "network_access",
            "ask_operator",
            "knowledge_lookup",
            "expand_digest",
            "get_worker_output",
            "get_worker_trace",
            "search_all_worker_traces",
            "list_worker_traces",
            "upsert_hypothesis",
            "record_capability",
            "report_planning_wait",
            "list_planning_continuations",
            "kill_work",
            "steer_work",
            "add_hint",
            "set_goals",
            "set_constraints",
            "ingest_bbot",
            "ingest_scan_output",
            "ghidra_status",
            "ghidra_analyze",
            "ghidra_job",
            "ghidra_functions",
            "ghidra_decompile",
            "ghidra_strings",
            "ghidra_attack_surface",
        ] {
            assert!(!trusted.contains(name), "{name} must not be trusted");
        }
    }

    #[tokio::test]
    async fn ask_operator_validates_question_and_image_confinement() {
        let tmp = tempfile::tempdir().unwrap();
        let c = task_ctx(&tmp, 42, 7, 3);
        let tools = tool_map(role_tools("worker", &c));
        let ctx = Context::background();

        // Missing task context rejected
        let c0 = test_offline_ctx(&tmp);
        assert!(
            ask_operator_tool(&c0)
                .execute(&ctx, json!({ "question": "code?" }))
                .await
                .is_err()
        );

        // Empty / NUL / oversized question rejected
        for bad_q in [
            "",
            "   ",
            "hello\0world",
            "bad\x1b[31mansi\x1b[0m",
            &"q".repeat(MAX_ASK_OPERATOR_QUESTION_BYTES + 1),
        ] {
            assert!(
                tools["ask_operator"]
                    .execute(&ctx, json!({ "question": bad_q }))
                    .await
                    .is_err(),
                "must reject question len={}",
                bad_q.len()
            );
        }

        // Valid question without live runtime returns runtime error (no panic)
        let err = tools["ask_operator"]
            .execute(&ctx, json!({ "question": "Enter OTP" }))
            .await
            .unwrap_err();
        assert!(err.contains("live task runtime"), "{err}");

        // Image staging directly verifies symlink escape & size cap & valid staging
        let outside = tmp.path().join("secret.png");
        std::fs::write(&outside, "secret").unwrap();
        symlink(&outside, c.run_dir.join("escape.png")).unwrap();
        assert!(stage_ask_operator_image(tmp.path(), 42, 3, "escape.png").is_err());
        assert!(stage_ask_operator_image(tmp.path(), 42, 3, "../escape.png").is_err());
        std::fs::write(c.run_dir.join("ok.png"), "pngbytes").unwrap();
        let staged = stage_ask_operator_image(tmp.path(), 42, 3, "ok.png").unwrap();
        assert_eq!(staged.len(), 1);
        assert!(staged[0].path.starts_with("uploads/ask-operator-"));
    }

    #[tokio::test]
    async fn ghidra_adapter_validates_redirects_auth_filters_confinement_truncation_and_cancel() {
        let tmp = tempfile::tempdir().unwrap();
        let c = task_ctx(&tmp, 42, 7, 3);

        // 1. Unconfigured & invalid env config tests (serialized under ENV_MU)
        {
            let _g = ENV_MU.lock().unwrap();
            let prev_url = std::env::var("APEX_GHIDRA_URL").ok();
            let prev_key = std::env::var("APEX_GHIDRA_API_KEY").ok();
            unsafe {
                std::env::remove_var("APEX_GHIDRA_URL");
                std::env::remove_var("APEX_GHIDRA_API_KEY");
            }
            let err = configured_ghidra().err().expect("unconfigured must fail");
            assert!(err.contains("APEX_GHIDRA_URL"));

            unsafe {
                std::env::set_var("APEX_GHIDRA_URL", "http://admin:superpass@127.0.0.1:9090");
            }
            let client = configured_ghidra().unwrap();
            let req_err = client.health(&Context::background()).await.unwrap_err().to_string();
            assert!(!req_err.contains("superpass"), "URL password leaked: {req_err}");

            match prev_url {
                Some(v) => unsafe { std::env::set_var("APEX_GHIDRA_URL", v) },
                None => unsafe { std::env::remove_var("APEX_GHIDRA_URL") },
            }
            match prev_key {
                Some(v) => unsafe { std::env::set_var("APEX_GHIDRA_API_KEY", v) },
                None => unsafe { std::env::remove_var("APEX_GHIDRA_API_KEY") },
            }
        }

        // 2. Cross-origin redirect sink must NEVER receive Authorization header
        let sink_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sink_hits_c = sink_hits.clone();
        let sink_url = start_mock_http(Arc::new(move |_| {
            sink_hits_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move { (200, vec![], b"{}".to_vec()) })
        }))
        .await;

        let seen = Arc::new(Mutex::new(Vec::<MockHttpReq>::new()));
        let seen_c = seen.clone();
        let sink_loc = format!("{sink_url}/steal");
        let main_url = start_mock_http(Arc::new(move |req| {
            let seen_c = seen_c.clone();
            let sink_loc = sink_loc.clone();
            Box::pin(async move {
                seen_c.lock().unwrap().push(req.clone());
                match req.target.as_str() {
                    "/v1/health" => (200, vec![], br#"{"status":"ok"}"#.to_vec()),
                    "/v1/version" => (200, vec![], br#"{"version":"11.0"}"#.to_vec()),
                    "/v1/capabilities" => {
                        let big = "c".repeat(GHIDRA_MAX_TOOL_BYTES + 2048);
                        let body = serde_json::to_vec(&json!({ "notes": big })).unwrap();
                        (200, vec![], body)
                    }
                    "/v1/jobs" if req.method == "POST" => {
                        (200, vec![], br#"{"job_id":"job-123","status":"queued"}"#.to_vec())
                    }
                    "/v1/jobs/redirect-me" => {
                        (302, vec![("Location".into(), sink_loc)], Vec::new())
                    }
                    "/v1/jobs/huge-job" => (
                        200,
                        vec![],
                        vec![b'x'; apex_ghidra::MAX_RESPONSE_BYTES + 1],
                    ),
                    "/v1/jobs/slow-job" => {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        (200, vec![], br#"{"job_id":"slow-job","status":"done"}"#.to_vec())
                    }
                    t if t.starts_with("/v1/results/job-123/") => {
                        (200, vec![], br#"{"ok":true}"#.to_vec())
                    }
                    _ => (404, vec![], br#"{"detail":"not found"}"#.to_vec()),
                }
            })
        }))
        .await;

        let tools = tool_map(ghidra_tools_with(&c, move || {
            Ok(apex_ghidra::Client::new(&main_url, "ghidra-secret-token"))
        }));
        let ctx = Context::background();

        // ghidra_status caps >96 KiB output
        let status_out = tools["ghidra_status"].execute(&ctx, json!({})).await.unwrap();
        assert!(status_out.contains("truncated at"));
        assert!(status_out.len() <= GHIDRA_MAX_TOOL_BYTES + 256);

        // Redirect to another host is blocked & sink gets 0 requests
        let redir_err = tools["ghidra_job"]
            .execute(&ctx, json!({ "job_id": "redirect-me" }))
            .await
            .unwrap_err();
        assert!(redir_err.contains("redirect") || redir_err.contains("different host"), "{redir_err}");
        assert_eq!(sink_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Oversized sidecar response is rejected at the streaming cap
        let huge_err = tools["ghidra_job"]
            .execute(&ctx, json!({ "job_id": "huge-job" }))
            .await
            .unwrap_err();
        assert!(huge_err.contains("exceeds"), "{huge_err}");

        // ghidra_analyze enforces confinement & uploads confined binary with Bearer auth
        let outside_bin = tmp.path().join("outside.bin");
        std::fs::write(&outside_bin, b"\x7fELF").unwrap();
        symlink(&outside_bin, c.run_dir.join("sym.bin")).unwrap();
        assert!(
            tools["ghidra_analyze"]
                .execute(&ctx, json!({ "path": "../outside.bin" }))
                .await
                .is_err()
        );
        assert!(
            tools["ghidra_analyze"]
                .execute(&ctx, json!({ "path": "sym.bin" }))
                .await
                .is_err()
        );
        let outside_hard = tmp.path().join("outside-hard.bin");
        std::fs::write(&outside_hard, b"\x7fELF").unwrap();
        std::fs::hard_link(&outside_hard, c.run_dir.join("hard.bin")).unwrap();
        assert!(
            tools["ghidra_analyze"]
                .execute(&ctx, json!({ "path": "hard.bin" }))
                .await
                .is_err()
        );
        let huge_bin = c.run_dir.join("huge.bin");
        let hf = std::fs::File::create(&huge_bin).unwrap();
        hf.set_len(SCAN_MAX_FILE_BYTES + 1).unwrap();
        drop(hf);
        assert!(
            tools["ghidra_analyze"]
                .execute(&ctx, json!({ "path": "huge.bin" }))
                .await
                .is_err()
        );
        std::fs::write(c.run_dir.join("app.bin"), b"\x7fELFhello").unwrap();
        let up_out = tools["ghidra_analyze"]
            .execute(&ctx, json!({ "path": "app.bin" }))
            .await
            .unwrap();
        assert!(up_out.contains("job-123"), "{up_out}");

        // Filter & id/addr validation
        assert!(
            tools["ghidra_functions"]
                .execute(&ctx, json!({ "job_id": "job-123", "search": "bad\x07" }))
                .await
                .is_err()
        );
        assert!(
            tools["ghidra_attack_surface"]
                .execute(&ctx, json!({ "job_id": "job-123", "band": "a".repeat(257) }))
                .await
                .is_err()
        );
        assert!(
            tools["ghidra_decompile"]
                .execute(&ctx, json!({ "job_id": "../bad", "addr": "0x401000" }))
                .await
                .is_err()
        );
        assert!(
            tools["ghidra_decompile"]
                .execute(&ctx, json!({ "job_id": "job-123", "addr": "../0x401000" }))
                .await
                .is_err()
        );
        assert!(
            tools["ghidra_strings"]
                .execute(&ctx, json!({ "job_id": "job-123", "min_length": 6 }))
                .await
                .is_ok()
        );

        // Context cancellation stops slow request promptly
        let cancel_tok = CancellationToken::new();
        let cancel_ctx = Context::with_cancel(cancel_tok.clone());
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            cancel_tok.cancel();
        });
        let cancel_err = tools["ghidra_job"]
            .execute(&cancel_ctx, json!({ "job_id": "slow-job" }))
            .await
            .unwrap_err();
        assert!(cancel_err.contains("canceled"), "{cancel_err}");

        // Verify mock server saw Bearer token
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .all(|r| r.headers.get("authorization").map(String::as_str) == Some("Bearer ghidra-secret-token"))
        );
    }
}

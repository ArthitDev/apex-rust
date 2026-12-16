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
use std::sync::Arc;
use std::time::Duration;

use apex_agent::bbot_ingest_tool::{BBOT_MAX_LINE_BYTES, read_bbot_jsonl};
use apex_agent::core::{
    ApexAssetInputItem, ApexEgressPolicy, is_never_allowed_ip, valid_intercept_domain,
};
use apex_agent::discovery_gate::{DiscoveryArtifact, discovery_coverage_fact_payload};
use apex_agent::hypothesis::decode_hypothesis_payload;
use apex_agent::knowledge_tool::knowledge_lookup_run;
use apex_agent::scan_ingest::{ApexScanIngest, SCAN_NOTABLE_MAX, read_ffuf_json, read_json_lines, read_nmap_xml};
use apex_agent::scan_ingest_tool::{SCAN_MAX_FILE_BYTES, open_scan_output};
use apex_agent::task_brief::{LeaseStatus, TASK_BRIEF_RECENT_CAP, TaskBrief, trunc_output};
use apex_agent::tools::{clamp_tool_limit, parse_id, parse_id_list};
use apex_agent::tools_ghidra::{
    base_name, clamp_non_negative, clamp_page, clip_tool_json, validate_ghidra_filter,
};
use apex_agent::tools_insert::{asset_input_label, asset_intercept_candidates, parse_asset_input_item, split_lines};
use apex_db::asset_intercept_match::evaluate_asset_gate;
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
use apex_support::harness::CoreTool;
use apex_support::llm::Context;
use serde_json::{Map, Value, json};

use crate::agent_tools::{FnTool, ToolCtx, compact_node, pretty, s_of, spec};
use crate::ask_operator::{
    ASK_OPERATOR_DELIVERED, ask_operator_activity, ask_operator_text, goal_targets,
    stage_ask_operator_image, target_derived_hosts,
};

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

async fn check_intercept_gate(
    c: &ToolCtx,
    domains: &[String],
    ips: &[String],
    urls: &[String],
) -> Result<(bool, String), String> {
    let mut block_rules = c
        .env
        .db
        .list_asset_intercept_rules()
        .await
        .map_err(|e| format!("asset intercept rules are unavailable: {e}"))?;
    let mut allow_rules = Vec::new();
    if c.task_id > 0 {
        let (tb, ta) = c
            .env
            .db
            .assets()
            .task_intercept_rules_split(c.task_id)
            .await
            .map_err(|e| format!("task intercept rules are unavailable: {e}"))?;
        block_rules.extend(tb);
        allow_rules = ta;
    }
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
                .map_err(|e| e.to_string())?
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
                .map_err(|e| e.to_string())?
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
                .map_err(|e| e.to_string())?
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
                .map_err(|e| e.to_string())?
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
                .map_err(|e| e.to_string())?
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
                .map_err(|e| e.to_string())?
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
                .map_err(|e| e.to_string())?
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
                .map_err(|e| e.to_string())?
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
    let mut results = Vec::new();
    let mut errs = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let (domains, ips, urls) = asset_intercept_candidates(item);
        let (allowed, reason) = check_intercept_gate(c, &domains, &ips, &urls).await?;
        if !allowed {
            errs.push(json!({
                "index": i,
                "error": format!(
                    "asset {} blocked by intercept rule ({}): insertion forbidden",
                    asset_input_label(item),
                    reason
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
                "error": e,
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
                let store = c.env.db.assets();
                if id > 0 {
                    let assets = store.get_by_ids(&[id]).await.map_err(|e| e.to_string())?;
                    return tool_json(&json!({ "count": assets.len(), "assets": assets }));
                }
                if !ids.is_empty() {
                    let assets = store.get_by_ids(&ids).await.map_err(|e| e.to_string())?;
                    return tool_json(&json!({ "count": assets.len(), "assets": assets }));
                }

                let mut dsl = s_of(&input, "dsl");
                if dsl.is_empty() {
                    dsl = s_of(&input, "q");
                }
                let typ = s_of(&input, "type");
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
                        .map_err(|e| e.to_string())?;
                    let cnt = store
                        .count_dsl_for_company(&dsl, &typ, task_id, company_id)
                        .await
                        .map_err(|e| e.to_string())?;
                    (rows, cnt)
                } else if task_id > 0 {
                    let rows = store
                        .query_by_task(task_id, &typ, limit, offset)
                        .await
                        .map_err(|e| e.to_string())?;
                    let cnt = store
                        .count_by_task(task_id, &typ)
                        .await
                        .map_err(|e| e.to_string())?;
                    (rows, cnt)
                } else if company_id > 0 {
                    let rows = store
                        .query_by_company(company_id, &typ, limit, offset)
                        .await
                        .map_err(|e| e.to_string())?;
                    let cnt = store
                        .count_by_company(company_id, &typ)
                        .await
                        .map_err(|e| e.to_string())?;
                    (rows, cnt)
                } else {
                    let rows = store
                        .query_by_type(&typ, limit, offset)
                        .await
                        .map_err(|e| e.to_string())?;
                    let cnt = store
                        .count_by_type(&typ)
                        .await
                        .map_err(|e| e.to_string())?;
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
                let list = c
                    .env
                    .db
                    .companies()
                    .list_companies()
                    .await
                    .map_err(|e| e.to_string())?;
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
                if company.is_empty() {
                    return Err("company must not be empty".into());
                }
                let lines = split_lines(&s_of(&input, "scope"));
                if lines.is_empty() {
                    return Err("scope must contain at least one entry".into());
                }
                let reason = s_of(&input, "reason");
                let logo = s_of(&input, "logo");
                let cs = c.env.db.companies();
                let (company_id, created) = cs
                    .upsert_company(&company, &logo)
                    .await
                    .map_err(|e| e.to_string())?;
                let report = cs
                    .add_scope(company_id, &lines, &reason, false)
                    .await
                    .map_err(|e| e.to_string())?;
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
                let entries = input.get("entries").and_then(Value::as_array).cloned();
                let items: Vec<Value> = match entries {
                    Some(arr) if !arr.is_empty() => arr,
                    _ => vec![input.clone()],
                };
                let store = c.env.db.assets();
                let mut added = Vec::new();
                for e in items {
                    let kind = e.get("kind").and_then(Value::as_str).unwrap_or("").trim();
                    let value = e.get("value").and_then(Value::as_str).unwrap_or("").trim();
                    if kind.is_empty() || value.is_empty() {
                        return Err("each scope entry requires kind and value".into());
                    }
                    let sc = store
                        .add_agent_scope(c.task_id, kind, value, &reason, "agent")
                        .await
                        .map_err(|err| err.to_string())?;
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
                let (assets, total) = c
                    .env
                    .db
                    .assets()
                    .list_untested_assets_with_sources(c.task_id, &typ, page_size, offset)
                    .await
                    .map_err(|e| e.to_string())?;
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
            let goals = st.list_by_kind(KIND_GOAL, 200).await.map_err(|e| e.to_string())?;
            let intents = st.list_by_kind(KIND_INTENT, 200).await.map_err(|e| e.to_string())?;
            let facts = st.list_by_kind(KIND_FACT, 200).await.map_err(|e| e.to_string())?;
            let findings = st.list_by_kind_page(KIND_FINDING, 0, TASK_BRIEF_RECENT_CAP as i64).await.map_err(|e| e.to_string())?.0;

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
        out.push(FnTool::build(spec("wait_for_lease"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                let host = s_of(&input, "host");
                if host.is_empty() {
                    return Err("host is required".into());
                }
                let max_wait_s = input
                    .get("max_wait_s")
                    .and_then(Value::as_i64)
                    .unwrap_or(120)
                    .clamp(1, 300);
                let res = c
                    .env
                    .stateful_guard
                    .wait_for_mutation_lease(
                        &c.task_id.to_string(),
                        &host,
                        c.intent_id,
                        Duration::from_secs(max_wait_s as u64),
                        Duration::from_secs(2),
                    )
                    .await;
                let val = serde_json::to_value(res).map_err(|e| e.to_string())?;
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
                    st.get_node(c.intent_id).await.map_err(|e| e.to_string())?
                } else {
                    None
                };
                let refs = if c.intent_id > 0 {
                    let (ref_ids, _, _) = st
                        .intent_reference_ids(c.intent_id, 0, 50)
                        .await
                        .map_err(|e| e.to_string())?;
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
                        .map_err(|e| e.to_string())?;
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
                let assets = store.get_by_ids(&asset_ids).await.map_err(|e| e.to_string())?;
                if assets.is_empty() {
                    return Err("none of the specified asset_ids were found".into());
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
                        .map_err(|e| e.to_string())?;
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
                let cred = c
                    .env
                    .db
                    .upsert_task_credential(
                        c.task_id,
                        TaskCredentialInput {
                            domain: s_of(&input, "domain"),
                            username: s_of(&input, "username"),
                            password: s_of(&input, "password"),
                            source: "agent".to_string(),
                            note: s_of(&input, "note"),
                        },
                    )
                    .await
                    .map_err(|e| format!("save_task_credential failed: {e}"))?;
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
                    .map_err(|e| format!("list_task_credentials failed: {e}"))?;
                tool_json(&json!({ "credentials": creds }))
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
            let host_raw = input.get("host").and_then(Value::as_str).unwrap_or("");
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
                .map_err(|e| format!("NETWORK_POLICY_UNAVAILABLE: {e}"))?;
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
                .map_err(|e| format!("NETWORK_POLICY_UNAVAILABLE: cannot record request: {e}"))?;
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
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("task {} not found", c.task_id))?;
            let att = if let Some(raw_path) = input
                .get("image_path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                stage_ask_operator_image(&c.env.data_dir, c.task_id, c.intent_id, raw_path)?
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
            if c.intent_id > 0 {
                let _ = rt.engine.control_work_with_cause(
                    c.intent_id,
                    "pause",
                    Some(apex_agent::cancelcause::abort_operator_handoff()),
                );
            }
            Ok(ASK_OPERATOR_DELIVERED.to_string())
        })
    })
}

// ---------------------------------------------------------------------------
// Knowledge, digests & worker traces
// ---------------------------------------------------------------------------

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
                let res = tokio::task::spawn_blocking(move || knowledge_lookup_run(input, None))
                    .await
                    .map_err(|e| format!("knowledge_lookup join error: {e}"))?
                    .map_err(|e| e.to_string())?;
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
                if let Some(n) = st.get_node(id).await.map_err(|e| e.to_string())?
                    && n.kind == KIND_DIGEST
                {
                    found = Some((n, 0, st));
                } else {
                    let srcs = st.direct_source_stores().await.map_err(|e| e.to_string())?;
                    for src in srcs {
                        if let Some(n) = src.store.get_node(id).await.map_err(|e| e.to_string())?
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
                    .map_err(|e| e.to_string())?;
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
                if src_task_id > 0 {
                    out.as_object_mut()
                        .expect("json object")
                        .insert("source_task_id".into(), json!(src_task_id));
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
                    .map_err(|e| e.to_string())?;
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
                let target_exp = if let Some(tid) = Some(parse_id(input.get("task_id"))).filter(|&v| v > 0) {
                    let task = c
                        .env
                        .db
                        .get_task(tid)
                        .await
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| format!("task {tid} not found"))?;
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
                let limit = clamp_tool_limit(
                    input.get("limit").and_then(Value::as_i64).unwrap_or(50),
                    50,
                ) as i64;
                if !step_ids.is_empty() {
                    let capped: Vec<i64> = step_ids.into_iter().take(5).collect();
                    let acts = st
                        .activity_by_ids_with_sources(&capped)
                        .await
                        .map_err(|e| e.to_string())?;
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
                        .map_err(|e| e.to_string())?
                } else {
                    st.activity_trace_search_with_sources(id, &q, limit)
                        .await
                        .map_err(|e| e.to_string())?
                };
                let steps: Vec<Value> = acts
                    .into_iter()
                    .map(|a| {
                        json!({
                            "step_id": a.id,
                            "kind": a.kind,
                            "worker": a.worker,
                            "is_error": a.is_error,
                            "summary": a.summary.lines().next().unwrap_or(""),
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
                let limit = clamp_tool_limit(
                    input.get("limit").and_then(Value::as_i64).unwrap_or(100),
                    100,
                ) as i64;
                let acts = c
                    .store()
                    .activity_trace_search_all_with_sources(c.intent_id, &q, limit)
                    .await
                    .map_err(|e| e.to_string())?;
                let hits: Vec<Value> = acts
                    .into_iter()
                    .map(|a| {
                        json!({
                            "intent_id": a.node_id.unwrap_or(0),
                            "step_id": a.id,
                            "worker": a.worker,
                            "kind": a.kind,
                            "is_error": a.is_error,
                            "summary": a.summary.lines().next().unwrap_or(""),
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
                let all = c
                    .store()
                    .list_by_kind_with_sources(KIND_INTENT, 500)
                    .await
                    .map_err(|e| e.to_string())?;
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
        .map_err(|e| e.to_string())?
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
                    "closed" | "falsified" => "stopped",
                    "confirmed" => "confirmed",
                    _ => "open",
                };
                let status = if closing { "closed" } else { "open" };

                if id > 0 {
                    let existing = st
                        .get_node(id)
                        .await
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| format!("hypothesis {id} not found"))?;
                    if existing.kind != KIND_FACT || s_of(&existing.payload, "subtype") != "hypothesis" {
                        return Err(format!("node {id} is not a hypothesis"));
                    }
                    let was_closed = s_of(&existing.payload, "status") == "closed"
                        || existing.state == "stopped";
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
                        .map_err(|e| e.to_string())?;
                    st.set_node_state(id, node_state)
                        .await
                        .map_err(|e| e.to_string())?;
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
                    .map_err(|e| e.to_string())?;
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
                let state = if status == "closed" { "stopped" } else { "confirmed" };
                let st = c.store();
                let id = st
                    .add_node(KIND_FACT, &Value::Object(payload), 5, state, &c.worker, &asset_ids)
                    .await
                    .map_err(|e| e.to_string())?;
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
                let until = c
                    .store()
                    .validate_planning_wait(&ids, &reason, chrono::Utc::now())
                    .await
                    .map_err(|e| e.to_string())?;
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
                let (conts, total, has_more) = c
                    .store()
                    .planning_continuations(0, 20, &q)
                    .await
                    .map_err(|e| e.to_string())?;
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
    out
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
                    let nid = st
                        .add_node(KIND_HINT, &json!({ "text": text }), 0, "active", &c.worker, &anchors)
                        .await
                        .map_err(|e| e.to_string())?;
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
                        .map_err(|e| e.to_string())?;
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
                    let kind = raw.get("type").and_then(Value::as_str).unwrap_or("deny").trim();
                    let kind = if kind == "allow" { "allow" } else { "deny" };
                    let cid = st
                        .add_constraint(kind, text, origin)
                        .await
                        .map_err(|e| e.to_string())?;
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

pub(crate) fn ingest_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let mut out = Vec::new();
    {
        let c = c.clone();
        out.push(FnTool::build(spec("ingest_bbot"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                require_exp(&c, "ingest_bbot")?;
                let path = s_of(&input, "path");
                if path.is_empty() {
                    return Err("path is required".into());
                }
                let base = c.run_dir.to_string_lossy().to_string();
                let (res, oversized) = tokio::task::spawn_blocking(move || {
                    let f = open_scan_output(&base, &path)?;
                    read_bbot_jsonl(std::io::BufReader::new(f))
                })
                .await
                .map_err(|e| format!("ingest_bbot join error: {e}"))?
                .map_err(|e| format!("read: {e}"))?;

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
                            fact_errors.insert(i.to_string(), e.to_string());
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
                let base = c.run_dir.to_string_lossy().to_string();
                let fmt = format.clone();
                let parsed = tokio::task::spawn_blocking(move || -> anyhow::Result<ApexScanIngest> {
                    let f = open_scan_output(&base, &path)?;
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
                .map_err(|e| format!("the file could not be read as {format} output: {e}"))?;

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

pub(crate) fn ghidra_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let mut out = Vec::new();
    {
        out.push(FnTool::build(spec("ghidra_status"), move |_| {
            Box::pin(async move {
                let client = configured_ghidra()?;
                let ctx = Context::background();
                let health = client.health(&ctx).await.map_err(|e| e.to_string())?;
                let version = client.version(&ctx).await.ok();
                let capabilities = client.capabilities(&ctx).await.ok();
                tool_json(&json!({
                    "health": health,
                    "version": version,
                    "capabilities": capabilities,
                }))
            })
        }));
    }
    {
        let c = c.clone();
        out.push(FnTool::build(spec("ghidra_analyze"), move |input| {
            let c = c.clone();
            Box::pin(async move {
                let client = configured_ghidra()?;
                let path = input.get("path").and_then(Value::as_str).unwrap_or("");
                if path.contains('\0') || path.len() > 4096 {
                    return Err("invalid path".into());
                }
                let base = c.run_dir.to_string_lossy().to_string();
                let p_owned = path.to_string();
                let bytes = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
                    let mut f = open_scan_output(&base, &p_owned)?;
                    let mut buf = Vec::new();
                    f.read_to_end(&mut buf)?;
                    Ok(buf)
                })
                .await
                .map_err(|e| format!("ghidra_analyze join error: {e}"))?
                .map_err(|e| e.to_string())?;
                let filename = base_name(path);
                let ctx = Context::background();
                let val = client
                    .upload(&ctx, &filename, &bytes)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(clip_tool_json(&pretty(&val)))
            })
        }));
    }
    {
        out.push(FnTool::build(spec("ghidra_job"), move |input| {
            Box::pin(async move {
                let client = configured_ghidra()?;
                let job_id = s_of(&input, "job_id");
                let ctx = Context::background();
                let val = client.job(&ctx, &job_id).await.map_err(|e| e.to_string())?;
                Ok(clip_tool_json(&pretty(&val)))
            })
        }));
    }
    {
        out.push(FnTool::build(spec("ghidra_functions"), move |input| {
            Box::pin(async move {
                let search = input.get("search").and_then(Value::as_str).unwrap_or("");
                let clean_search = validate_ghidra_filter("search", search).map_err(|e| e.to_string())?;
                let client = configured_ghidra()?;
                let job_id = s_of(&input, "job_id");
                let offset = clamp_non_negative(input.get("offset").and_then(Value::as_i64).unwrap_or(0)) as usize;
                let limit = clamp_page(input.get("limit").and_then(Value::as_i64).unwrap_or(0), 200) as usize;
                let ctx = Context::background();
                let val = client
                    .functions(&ctx, &job_id, &clean_search, offset, limit)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(clip_tool_json(&pretty(&val)))
            })
        }));
    }
    {
        out.push(FnTool::build(spec("ghidra_decompile"), move |input| {
            Box::pin(async move {
                let client = configured_ghidra()?;
                let job_id = s_of(&input, "job_id");
                let addr = s_of(&input, "addr");
                let ctx = Context::background();
                let val = client
                    .decompile(&ctx, &job_id, &addr)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(clip_tool_json(&pretty(&val)))
            })
        }));
    }
    {
        out.push(FnTool::build(spec("ghidra_strings"), move |input| {
            Box::pin(async move {
                let client = configured_ghidra()?;
                let job_id = s_of(&input, "job_id");
                let min_len = clamp_non_negative(input.get("min_length").and_then(Value::as_i64).unwrap_or(0)) as usize;
                let offset = clamp_non_negative(input.get("offset").and_then(Value::as_i64).unwrap_or(0)) as usize;
                let limit = clamp_page(input.get("limit").and_then(Value::as_i64).unwrap_or(0), 200) as usize;
                let ctx = Context::background();
                let val = client
                    .strings(&ctx, &job_id, min_len, offset, limit)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(clip_tool_json(&pretty(&val)))
            })
        }));
    }
    {
        out.push(FnTool::build(spec("ghidra_attack_surface"), move |input| {
            Box::pin(async move {
                let band = validate_ghidra_filter(
                    "band",
                    input.get("band").and_then(Value::as_str).unwrap_or(""),
                )
                .map_err(|e| e.to_string())?;
                let category = validate_ghidra_filter(
                    "category",
                    input.get("category").and_then(Value::as_str).unwrap_or(""),
                )
                .map_err(|e| e.to_string())?;
                let search = validate_ghidra_filter(
                    "search",
                    input.get("search").and_then(Value::as_str).unwrap_or(""),
                )
                .map_err(|e| e.to_string())?;
                let client = configured_ghidra()?;
                let job_id = s_of(&input, "job_id");
                let min_score = clamp_non_negative(input.get("min_score").and_then(Value::as_i64).unwrap_or(0)) as usize;
                let offset = clamp_non_negative(input.get("offset").and_then(Value::as_i64).unwrap_or(0)) as usize;
                let limit = clamp_page(input.get("limit").and_then(Value::as_i64).unwrap_or(0), 100) as usize;
                let ctx = Context::background();
                let val = client
                    .security_functions(&ctx, &job_id, &band, &category, &search, min_score, offset, limit)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(clip_tool_json(&pretty(&val)))
            })
        }));
    }
    out
}

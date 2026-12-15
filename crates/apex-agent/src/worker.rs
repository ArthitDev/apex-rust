use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use crate::core::{
    ApexActivity, ApexAssetStore, ApexCompletionRequest, ApexCoreTool, ApexDeferredInfo,
    ApexEgressPolicy, ApexExplorationStore, ApexLLMMessage, ApexLLMProvider,
    ApexTerminalReason, ApexTodoStore, ApexToolContext, ApexToolResult, ApexWebSearchOpts,
};
use crate::finding_recorder::ApexFindingRecorder;
use crate::triage::ApexTriageClient;
use crate::filetools::default_tools;
use crate::webfetch::with_web_fetch;
use crate::deferred::deferred_system;
use crate::tools::ApexToolSet;
use crate::antipoll::{ApexPollLoopDetectedError, ApexPollLoopDetector};
use crate::failloop::{ApexFailLoopDetector, ApexFailLoopError};
use crate::mainagent::{ApexAgentSession, ApexAgentSessionOptions};
use crate::mentor::{ApexMentor, ApexRepeatLoopError, REPEAT_CALL_THRESHOLD, StallKind};

pub const KEENABLE_SEARCH_TITLE: &str = "APEX";
pub const WORKER_CHAT_MARKER_PREFIX: &str = "<!-- APEX_WORKER_CHAT:";
pub const SETTLE_WRAP_UP_PROMPT: &str = "You are about to be terminated because your budget is exhausted. Do not run any more commands/probes. Please, in order: (1) write back everything you have identified above but not yet written back, item by item — new assets with insert_assets, exploration conclusions/facts with record_fact, confirmed findings with report_finding; (2) **finally, in a single standalone sentence of plain text** summarize what you did and which key conclusions you reached (this sentence is shown as this run's result — be sure to output it).";

pub fn worker_session_id(exploration_id: i64, intent_id: i64) -> String {
    format!("exp{}-worker-i{}", exploration_id, intent_id)
}

pub fn worker_chat_marker(request_id: &str) -> String {
    format!("{}{} -->", WORKER_CHAT_MARKER_PREFIX, request_id)
}

pub fn default_tools_except(base: &str, exclude: &[&str]) -> Vec<Arc<dyn ApexCoreTool>> {
    let drop_set: HashSet<&str> = exclude.iter().copied().collect();
    default_tools(base)
        .into_iter()
        .filter(|t| !drop_set.contains(t.name()))
        .collect()
}

pub fn proxy_env(proxy_addr: &str, ca_cert: &str) -> Vec<(String, String)> {
    if proxy_addr.is_empty() {
        return Vec::new();
    }
    let mut env = vec![
        ("HTTP_PROXY".to_string(), proxy_addr.to_string()),
        ("HTTPS_PROXY".to_string(), proxy_addr.to_string()),
        ("http_proxy".to_string(), proxy_addr.to_string()),
        ("https_proxy".to_string(), proxy_addr.to_string()),
        ("ALL_PROXY".to_string(), proxy_addr.to_string()),
    ];
    if !ca_cert.is_empty() {
        env.push(("SSL_CERT_FILE".to_string(), ca_cert.to_string()));
        env.push(("REQUESTS_CA_BUNDLE".to_string(), ca_cert.to_string()));
        env.push(("CURL_CA_BUNDLE".to_string(), ca_cert.to_string()));
        env.push(("GIT_SSL_CAINFO".to_string(), ca_cert.to_string()));
        env.push(("NODE_EXTRA_CA_CERTS".to_string(), ca_cert.to_string()));
        env.push(("NODE_USE_ENV_PROXY".to_string(), "1".to_string()));
    }
    env
}

pub struct ApexWorker {
    pub finding_recorder: Option<Arc<dyn ApexFindingRecorder>>,
    pub triage: Option<Arc<dyn ApexTriageClient>>,
    pub prov: Arc<dyn ApexLLMProvider>,
    pub model: String,
    pub work_dir: String,
    pub proxy_addr: String,
    pub proxy_ca_cert: String,
    pub web_search: ApexWebSearchOpts,
    pub window: usize,
    pub max_turns: usize,
    pub run_timeout: Duration,
    pub extra_tools: Vec<Arc<dyn ApexCoreTool>>,
    pub inject_constraints: bool,
    pub non_streaming: bool,
    pub noa_enabled: bool,
    pub max_tokens: usize,
    pub lessons_block: String,
    pub egress_policy: Option<Arc<ApexEgressPolicy>>,
    pub loop_guards: bool,
}

impl ApexWorker {
    pub fn new(
        prov: Arc<dyn ApexLLMProvider>,
        model: impl Into<String>,
        work_dir: impl Into<String>,
        window: usize,
        max_turns: usize,
        extra_tools: Vec<Arc<dyn ApexCoreTool>>,
    ) -> Self {
        Self {
            finding_recorder: None,
            triage: None,
            prov,
            model: model.into(),
            work_dir: work_dir.into(),
            proxy_addr: String::new(),
            proxy_ca_cert: String::new(),
            web_search: ApexWebSearchOpts::default(),
            window,
            max_turns,
            run_timeout: Duration::ZERO,
            extra_tools,
            inject_constraints: true,
            non_streaming: false,
            noa_enabled: false,
            max_tokens: 0,
            lessons_block: String::new(),
            egress_policy: None,
            loop_guards: true,
        }
    }

    pub fn set_proxy(&mut self, addr: impl Into<String>, ca_cert: impl Into<String>) {
        self.proxy_addr = addr.into();
        self.proxy_ca_cert = ca_cert.into();
    }

    pub fn set_web_search(&mut self, opts: ApexWebSearchOpts) {
        self.web_search = opts;
    }

    pub fn set_run_timeout(&mut self, dur: Duration) {
        self.run_timeout = dur;
    }

    pub fn set_lessons_block(&mut self, block: impl Into<String>) {
        self.lessons_block = block.into();
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute(
        &self,
        worker_name: &str,
        task_id: i64,
        intent_id: i64,
        intent_summary: &str,
        goal: &str,
        as_store: Option<Arc<ApexAssetStore>>,
        ts: Option<Arc<ApexExplorationStore>>,
        emit: Option<&mut dyn FnMut(ApexActivity)>,
    ) -> anyhow::Result<String> {
        let tsx = ApexToolSet::new(ts.clone(), worker_name);
        if let Some(ref rec) = self.finding_recorder {
            tsx.set_finding_recorder(Some(rec.clone()));
        }
        if let Some(ref tri) = self.triage {
            tsx.set_triage(Some(tri.clone()));
        }
        if let Some(ref asset_s) = as_store {
            let cs = asset_s.companies();
            tsx.set_asset_store(Some(asset_s.clone()), Some(cs));
        }
        tsx.set_task_id(task_id);
        tsx.set_owner_node(intent_id);

        let mut tools = default_tools(&self.work_dir);
        tools = with_web_fetch(tools, &self.proxy_addr, &self.proxy_ca_cert, None, None);
        tools.push(tsx.record_fact());
        tools.push(tsx.add_finding());
        tools.push(tsx.get_intent_context());
        tools.push(tsx.record_coverage());
        tools.push(tsx.task_brief_tool());
        tools.push(tsx.insert_assets());
        tools.push(tsx.knowledge_lookup());
        tools.push(tsx.save_task_credential());
        tools.push(tsx.list_task_credentials());
        tools.extend(self.extra_tools.clone());

        let def = ApexDeferredInfo::default();
        let sys_prompt = format!(
            "You are {}, a security execution worker.\nTask goal: {}\nAssigned intent #{}: {}\nWrite back facts with record_fact and confirmed vulnerabilities with report_finding.",
            worker_name, goal, intent_id, intent_summary
        );
        let (system, boundary) = deferred_system(&sys_prompt, &def);

        let exp_id = ts.as_ref().map(|s| s.id()).unwrap_or(0);
        let session_id = worker_session_id(exp_id, intent_id);

        let opts = ApexAgentSessionOptions {
            provider: self.prov.clone(),
            model: self.model.clone(),
            system_prompt: system,
            dynamic_boundary: boundary,
            tools,
            deferred_tools: def.deferred,
            working_dir: self.work_dir.clone(),
            max_turns: self.max_turns,
            session_id: session_id.clone(),
            non_streaming: self.non_streaming,
            max_tokens: self.max_tokens,
            todos: Arc::new(ApexTodoStore::new()),
        };

        let mut session = ApexAgentSession::new(opts);
        let tool_ctx = ApexToolContext {
            working_dir: self.work_dir.clone(),
            ..Default::default()
        };

        let prompt = format!("Execute intent #{}: {}", intent_id, intent_summary);
        run_worker_session(
            &mut session,
            &prompt,
            &tool_ctx,
            self.loop_guards,
            worker_name,
            intent_id,
            emit,
        )
    }
}

enum WorkerFault {
    PollLoop,
    FailLoop(ApexFailLoopError),
    RepeatLoop(ApexRepeatLoopError),
}

impl WorkerFault {
    fn into_error(self) -> anyhow::Error {
        match self {
            Self::PollLoop => anyhow::Error::new(ApexPollLoopDetectedError),
            Self::FailLoop(e) => anyhow::Error::new(e),
            Self::RepeatLoop(e) => anyhow::Error::new(e),
        }
    }
}

fn push_user_text(messages: &mut Vec<ApexLLMMessage>, text: String) {
    if let Some(last) = messages.last_mut() {
        if last.role == "user" && last.tool_uses.is_empty() {
            if !last.text.is_empty() && !text.is_empty() {
                last.text.push_str("\n\n");
            }
            last.text.push_str(&text);
            return;
        }
    }
    messages.push(ApexLLMMessage {
        role: "user".to_string(),
        text,
        tool_uses: Vec::new(),
    });
}

/// Either asks the mentor to pull the worker back (returns `None` so the run
/// continues) or returns the guard's fault once the mentor is out of interventions.
fn stall(
    mentor: &mut ApexMentor,
    pending_mentor: &mut Vec<String>,
    kind: StallKind,
    fault: WorkerFault,
) -> Option<WorkerFault> {
    // One note per turn: the guidance already queued is delivered with this
    // turn's tool results, so a second stalled call in the same turn spends
    // nothing more.
    if !pending_mentor.is_empty() {
        return None;
    }
    match mentor.intervention(kind.clone()) {
        Some(note) => {
            tracing::info!(
                stall = kind.label(),
                remaining = mentor.remaining(),
                "[mentor] worker pulled back from a stall"
            );
            // Delivered after this turn's tool results, so the model sees
            // the results and the guidance in that order.
            pending_mentor.push(note);
            None
        }
        None => Some(fault),
    }
}

fn emit_activity(
    emit: &mut Option<&mut dyn FnMut(ApexActivity)>,
    worker_name: &str,
    intent_id: i64,
    mut act: ApexActivity,
) {
    if let Some(cb) = emit.as_mut() {
        act.worker = worker_name.to_string();
        act.intent_id = intent_id;
        cb(act);
    }
}

fn run_worker_session(
    session: &mut ApexAgentSession,
    prompt: &str,
    tool_ctx: &ApexToolContext,
    loop_guards: bool,
    worker_name: &str,
    intent_id: i64,
    mut emit: Option<&mut dyn FnMut(ApexActivity)>,
) -> anyhow::Result<String> {
    push_user_text(&mut session.messages, prompt.to_string());

    let mut tool_map: HashMap<String, Arc<dyn ApexCoreTool>> = HashMap::new();
    for t in &session.opts.tools {
        tool_map.insert(t.name().to_string(), t.clone());
    }

    let max_turns = if session.opts.max_turns == 0 {
        32
    } else {
        session.opts.max_turns
    };

    let mut final_text = String::new();
    let mut reason = ApexTerminalReason::Completed;
    let mut poll_det = ApexPollLoopDetector::new();
    let mut fail_det = ApexFailLoopDetector::new();
    let mut mentor = ApexMentor::new();
    let mut pending_mentor: Vec<String> = Vec::new();
    let mut seq_id = 0usize;

    for turn in 0..max_turns {
        let req = ApexCompletionRequest {
            model: session.opts.model.clone(),
            system: session.opts.system_prompt.clone(),
            messages: session.messages.clone(),
            max_tokens: session.opts.max_tokens,
        };
        let (msg, stop_reason, _usage) = session.opts.provider.complete(&req)?;
        if !msg.text.is_empty() {
            emit_activity(
                &mut emit,
                worker_name,
                intent_id,
                ApexActivity {
                    id: (turn as i64) + 1,
                    worker: String::new(),
                    kind: "text".to_string(),
                    is_error: false,
                    summary: msg.text.clone(),
                    detail: msg.text.clone(),
                    intent_id: 0,
                },
            );
        }
        let replied = !msg.text.trim().is_empty();
        if replied {
            final_text = msg.text.clone();
        }
        let tool_uses = msg.tool_uses.clone();
        session.messages.push(msg);

        if tool_uses.is_empty() {
            if stop_reason == "refusal" || stop_reason == "content_filter" {
                reason = ApexTerminalReason::Error(stop_reason);
                break;
            }
            // An empty reply with no tool call is a stall, not a finished run:
            // drop the empty turn and let the mentor ask for the next action.
            if loop_guards && !replied {
                if let Some(note) = mentor.intervention(StallKind::NoToolCalls) {
                    tracing::info!("[mentor] worker pulled back: no tool call");
                    session.messages.pop();
                    push_user_text(&mut session.messages, note);
                    if turn + 1 == max_turns {
                        reason = ApexTerminalReason::MaxTurns;
                    }
                    continue;
                }
            }
            reason = ApexTerminalReason::Completed;
            break;
        }

        let mut results_summary = Vec::with_capacity(tool_uses.len());
        let mut loop_fault: Option<WorkerFault> = None;
        for tu in tool_uses {
            if loop_fault.is_some() {
                results_summary.push(format!(
                    "[{}] interrupted: the run ended before this tool call could start",
                    tu.name
                ));
                continue;
            }
            let input_str = tu.input.to_string();
            emit_activity(
                &mut emit,
                worker_name,
                intent_id,
                ApexActivity {
                    id: 0,
                    worker: String::new(),
                    kind: "tool_use".to_string(),
                    is_error: false,
                    summary: tu.name.clone(),
                    detail: input_str.clone(),
                    intent_id: 0,
                },
            );
            let call_id = if loop_guards {
                seq_id += 1;
                let id = format!("call-{}", seq_id);
                poll_det.on_tool_use(&id, &tu.name, &input_str);
                fail_det.on_tool_use(&id, &tu.name, &input_str);
                mentor.on_tool_use(&id, &tu.name, &input_str);
                Some(id)
            } else {
                None
            };
            let res = match tool_map.get(&tu.name) {
                Some(t) => t
                    .call(tu.input.clone(), Some(tool_ctx))
                    .unwrap_or_else(|e| ApexToolResult::errorf(e.to_string())),
                None => ApexToolResult::errorf(format!("unknown tool: {}", tu.name)),
            };
            emit_activity(
                &mut emit,
                worker_name,
                intent_id,
                ApexActivity {
                    id: 0,
                    worker: String::new(),
                    kind: "tool_result".to_string(),
                    is_error: res.is_error,
                    summary: tu.name.clone(),
                    detail: res.text.clone(),
                    intent_id: 0,
                },
            );
            results_summary.push(format!("[{}] {}", tu.name, res.text));
            if let Some(ref call_id) = call_id {
                // Feed all three detectors so their state stays in step with the
                // conversation; only the first one to fire decides the stall/fault.
                let poll_hit = poll_det.on_tool_result(call_id, &res.text, res.is_error);
                let fail_hit = fail_det.on_tool_result(call_id, &res.text, res.is_error);
                let repeat_hit = mentor.on_tool_result(call_id, &res.text, res.is_error);
                if poll_hit {
                    loop_fault = stall(
                        &mut mentor,
                        &mut pending_mentor,
                        StallKind::PollLoop,
                        WorkerFault::PollLoop,
                    );
                } else if let Some(fe) = fail_hit {
                    let tool = fe.tool.clone();
                    let count = fe.count;
                    loop_fault = stall(
                        &mut mentor,
                        &mut pending_mentor,
                        StallKind::FailLoop { tool, count },
                        WorkerFault::FailLoop(fe),
                    );
                } else if let Some(kind) = repeat_hit {
                    let (tool, count) = match &kind {
                        StallKind::Repeat { tool, count } => (tool.clone(), *count),
                        _ => (tu.name.clone(), REPEAT_CALL_THRESHOLD),
                    };
                    loop_fault = stall(
                        &mut mentor,
                        &mut pending_mentor,
                        kind,
                        WorkerFault::RepeatLoop(ApexRepeatLoopError { tool, count }),
                    );
                }
            }
        }
        session.messages.push(ApexLLMMessage {
            role: "user".to_string(),
            text: results_summary.join("\n"),
            tool_uses: Vec::new(),
        });
        for note in std::mem::take(&mut pending_mentor) {
            push_user_text(&mut session.messages, note);
        }
        if let Some(fault) = loop_fault {
            let err = fault.into_error();
            emit_activity(
                &mut emit,
                worker_name,
                intent_id,
                ApexActivity {
                    id: 0,
                    worker: String::new(),
                    kind: "result".to_string(),
                    is_error: true,
                    summary: final_text.clone(),
                    detail: final_text.clone(),
                    intent_id: 0,
                },
            );
            return Err(err);
        }

        if turn + 1 == max_turns {
            reason = ApexTerminalReason::MaxTurns;
        }
    }

    emit_activity(
        &mut emit,
        worker_name,
        intent_id,
        ApexActivity {
            id: 0,
            worker: String::new(),
            kind: "result".to_string(),
            is_error: matches!(reason, ApexTerminalReason::Error(_)),
            summary: final_text.clone(),
            detail: final_text.clone(),
            intent_id: 0,
        },
    );

    Ok(final_text)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use serde_json::json;

    use super::*;
    use crate::core::{ApexSpecTool, ApexToolUseBlock, ApexUsage};

    struct RecordingProvider {
        reply: Box<dyn Fn(usize, &ApexCompletionRequest) -> ApexLLMMessage + Send + Sync>,
        calls: AtomicUsize,
        seen: Mutex<Vec<ApexCompletionRequest>>,
    }

    impl RecordingProvider {
        fn new<F>(reply: F) -> Arc<Self>
        where
            F: Fn(usize, &ApexCompletionRequest) -> ApexLLMMessage + Send + Sync + 'static,
        {
            Arc::new(Self {
                reply: Box::new(reply),
                calls: AtomicUsize::new(0),
                seen: Mutex::new(Vec::new()),
            })
        }

        fn call_count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        fn seen(&self) -> Vec<ApexCompletionRequest> {
            self.seen.lock().unwrap().clone()
        }
    }

    impl ApexLLMProvider for RecordingProvider {
        fn complete(
            &self,
            req: &ApexCompletionRequest,
        ) -> anyhow::Result<(ApexLLMMessage, String, ApexUsage)> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            self.seen.lock().unwrap().push(req.clone());
            Ok(((self.reply)(n, req), "end_turn".to_string(), ApexUsage::default()))
        }
    }

    fn tool_call_msg(calls: Vec<(&str, &str, serde_json::Value)>) -> ApexLLMMessage {
        ApexLLMMessage {
            role: "assistant".to_string(),
            text: String::new(),
            tool_uses: calls
                .into_iter()
                .map(|(id, name, input)| ApexToolUseBlock {
                    id: id.to_string(),
                    name: name.to_string(),
                    input,
                })
                .collect(),
        }
    }

    fn text_msg(text: &str) -> ApexLLMMessage {
        ApexLLMMessage {
            role: "assistant".to_string(),
            text: text.to_string(),
            tool_uses: Vec::new(),
        }
    }

    fn spec_tool(
        name: &str,
        result: Result<&'static str, &'static str>,
    ) -> Arc<dyn ApexCoreTool> {
        Arc::new(ApexSpecTool {
            name: name.to_string(),
            description: name.to_string(),
            input_schema: json!({"type": "object"}),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |_input, _ctx| match result {
                Ok(text) => Ok(ApexToolResult::text(text)),
                Err(err) => Ok(ApexToolResult::errorf(err)),
            }),
        })
    }

    fn mentor_note_seen(msgs: &[ApexLLMMessage]) -> bool {
        msgs.iter().any(|m| m.text.contains("[Mentor]"))
    }

    #[test]
    fn the_mentor_pulls_a_failing_worker_back_before_the_guard_fails_the_run() {
        let prov = RecordingProvider::new(|n, _| {
            if n <= 3 {
                tool_call_msg(vec![(&format!("t{n}"), "boom", json!({"same": true}))])
            } else {
                text_msg("recovered with another approach")
            }
        });
        let worker = ApexWorker::new(
            prov.clone(),
            "mock-model",
            "/tmp",
            32_000,
            40,
            vec![spec_tool("boom", Err("same failure"))],
        );
        let out = worker
            .execute("worker-1", 1, 1, "test fail loop", "goal", None, None, None)
            .expect("worker should recover after mentor guidance");
        assert_eq!(out, "recovered with another approach");
        let seen = prov.seen();
        assert_eq!(seen.len(), 4);
        assert!(mentor_note_seen(&seen[3].messages));
    }

    #[test]
    fn mentor_note_appears_after_tool_results_and_at_most_once_per_turn() {
        let prov = RecordingProvider::new(|n, _| match n {
            1 => tool_call_msg(vec![("t1", "boom", json!({"same": true}))]),
            2 => tool_call_msg(vec![("t2", "boom", json!({"same": true}))]),
            // Two identical failing calls in one turn: both hit fail loop,
            // but only one mentor note should be delivered after all results.
            3 => tool_call_msg(vec![
                ("t3a", "boom", json!({"same": true})),
                ("t3b", "boom", json!({"same": true})),
                ("t3c", "echo", json!({"ok": true})),
            ]),
            _ => text_msg("recovered"),
        });
        let worker = ApexWorker::new(
            prov.clone(),
            "mock-model",
            "/tmp",
            32_000,
            40,
            vec![
                spec_tool("boom", Err("same failure")),
                spec_tool("echo", Ok("echo ok")),
            ],
        );
        let out = worker
            .execute("worker-1", 1, 1, "test note order", "goal", None, None, None)
            .expect("worker should recover");
        assert_eq!(out, "recovered");

        let seen = prov.seen();
        let turn4_last = seen[3].messages.last().expect("turn 4 user message");
        assert_eq!(turn4_last.role, "user");
        let last_result_idx = turn4_last
            .text
            .rfind("[echo] echo ok")
            .expect("echo tool result missing");
        let mentor_idx = turn4_last
            .text
            .find("[Mentor]")
            .expect("mentor note missing");
        assert!(
            mentor_idx > last_result_idx,
            "mentor note must appear after all tool results: {}",
            turn4_last.text
        );
        assert_eq!(turn4_last.text.matches("[Mentor]").count(), 1);
    }

    #[test]
    fn the_mentor_answers_an_empty_reply_instead_of_ending_the_run() {
        let prov = RecordingProvider::new(|n, _| match n {
            1 => text_msg("   "),
            2 => tool_call_msg(vec![("t1", "echo", json!({}))]),
            _ => text_msg("done"),
        });
        let worker = ApexWorker::new(
            prov.clone(),
            "mock-model",
            "/tmp",
            32_000,
            40,
            vec![spec_tool("echo", Ok("ok"))],
        );
        let out = worker
            .execute("worker-1", 1, 1, "test empty reply", "goal", None, None, None)
            .expect("worker should continue after empty reply");
        assert_eq!(out, "done");
        assert_eq!(prov.call_count(), 3);

        let seen = prov.seen();
        assert!(mentor_note_seen(&seen[1].messages));
        // The empty assistant turn must not be left in the history for the provider.
        assert!(seen[2]
            .messages
            .iter()
            .filter(|m| m.role == "assistant")
            .all(|m| !m.text.trim().is_empty() || !m.tool_uses.is_empty()));
    }

    #[test]
    fn the_repeat_guard_stops_a_worker_repeating_one_successful_call() {
        let prov = RecordingProvider::new(|n, _| {
            tool_call_msg(vec![(&format!("t{n}"), "echo", json!({"same": true}))])
        });
        let worker = ApexWorker::new(
            prov.clone(),
            "mock-model",
            "/tmp",
            32_000,
            40,
            vec![spec_tool("echo", Ok("identical output"))],
        );
        let err = worker
            .execute("worker-1", 1, 1, "test repeat loop", "goal", None, None, None)
            .expect_err("repeat guard should fail once mentor budget is spent");
        let repeat_err = err
            .downcast_ref::<ApexRepeatLoopError>()
            .expect("expected ApexRepeatLoopError");
        assert_eq!(repeat_err.tool, "echo");
        assert!(prov.call_count() < 40);
        assert_eq!(
            prov.seen()
                .last()
                .unwrap()
                .messages
                .iter()
                .map(|m| m.text.matches("[Mentor]").count())
                .sum::<usize>(),
            2
        );
    }

    #[test]
    fn the_fail_guard_stops_after_mentor_budget_is_spent() {
        let prov = RecordingProvider::new(|n, _| {
            tool_call_msg(vec![(&format!("t{n}"), "boom", json!({"same": true}))])
        });
        let worker = ApexWorker::new(
            prov.clone(),
            "mock-model",
            "/tmp",
            32_000,
            40,
            vec![spec_tool("boom", Err("same failure"))],
        );
        let err = worker
            .execute("worker-1", 1, 1, "test fail guard", "goal", None, None, None)
            .expect_err("fail guard should fail once mentor budget is spent");
        let fail_err = err
            .downcast_ref::<ApexFailLoopError>()
            .expect("expected ApexFailLoopError");
        assert_eq!(fail_err.tool, "boom");
        assert!(prov.call_count() < 40);
    }

    #[test]
    fn the_poll_guard_pulls_back_then_stops_after_budget_is_spent() {
        let prov = RecordingProvider::new(|n, _| {
            if n % 2 == 1 {
                tool_call_msg(vec![(
                    &format!("b{n}"),
                    "Bash",
                    json!({"command": "curl https://example.com/status"}),
                )])
            } else {
                tool_call_msg(vec![(&format!("s{n}"), "Sleep", json!({}))])
            }
        });
        let worker = ApexWorker::new(
            prov.clone(),
            "mock-model",
            "/tmp",
            32_000,
            40,
            vec![
                spec_tool("Bash", Ok("pending")),
                spec_tool("Sleep", Ok("slept")),
            ],
        );
        let err = worker
            .execute("worker-1", 1, 1, "test poll guard", "goal", None, None, None)
            .expect_err("poll guard should fail once mentor budget is spent");
        assert!(
            err.downcast_ref::<ApexPollLoopDetectedError>().is_some(),
            "expected ApexPollLoopDetectedError, got {err:#}"
        );
        assert!(prov.call_count() < 40);
        assert!(mentor_note_seen(&prov.seen().last().unwrap().messages));
    }

    #[test]
    fn disabling_loop_guards_preserves_existing_behavior() {
        let empty_prov = RecordingProvider::new(|_, _| text_msg(""));
        let mut worker = ApexWorker::new(
            empty_prov.clone(),
            "mock-model",
            "/tmp",
            32_000,
            10,
            Vec::new(),
        );
        worker.loop_guards = false;
        let out = worker
            .execute("worker-1", 1, 1, "test empty no guards", "goal", None, None, None)
            .expect("empty reply ends cleanly when loop_guards is disabled");
        assert_eq!(out, "");
        assert_eq!(empty_prov.call_count(), 1);

        let repeat_prov = RecordingProvider::new(|n, _| {
            tool_call_msg(vec![(&format!("t{n}"), "echo", json!({"same": true}))])
        });
        let mut worker2 = ApexWorker::new(
            repeat_prov.clone(),
            "mock-model",
            "/tmp",
            32_000,
            5,
            vec![spec_tool("echo", Ok("identical"))],
        );
        worker2.loop_guards = false;
        let out2 = worker2
            .execute("worker-1", 1, 1, "test repeat no guards", "goal", None, None, None)
            .expect("repeat calls should not fault when loop_guards is disabled");
        assert_eq!(out2, "");
        assert_eq!(repeat_prov.call_count(), 5);
        assert!(!mentor_note_seen(&repeat_prov.seen().last().unwrap().messages));
    }
}

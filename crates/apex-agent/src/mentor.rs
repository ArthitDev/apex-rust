//! The mentor: PentAGI's adviser for a worker that is going in circles.
//!
//! The poll-loop and failure-loop guards treat a stall as fatal. A worker that
//! repeats one identical call, or that answers without calling a tool at all,
//! is usually recoverable: it needs to be told what went wrong once, then it can
//! continue. The mentor writes that one piece of guidance into the conversation
//! instead of ending the run, and only lets the guards end it after its
//! interventions are spent.
//!
//! The mentor is pure state plus text: no model call, no I/O, so a stalled run
//! costs nothing extra.

use std::collections::HashMap;
use std::fmt;

use crate::antipoll::strip_untrusted_fences;
use crate::core::{hex_encode, sha256_bytes};
use crate::failloop::canonical_tool_input;

/// How many times one run may be pulled back before the guards end it.
pub const MENTOR_MAX_INTERVENTIONS: usize = 2;

/// Identical successful calls that earn a mentor note (the failure loop uses
/// the same threshold for identical failures).
pub const REPEAT_CALL_THRESHOLD: usize = 3;

/// Fatal repeat-loop fault raised once the mentor's interventions are spent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApexRepeatLoopError {
    pub tool: String,
    pub count: usize,
}

impl fmt::Display for ApexRepeatLoopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "repeat loop detected: {} kept returning the same result {} times for identical input",
            self.tool, self.count
        )
    }
}

impl std::error::Error for ApexRepeatLoopError {}

/// The stall the mentor is answering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StallKind {
    /// Repeated identical read-only polls with a sleep in between.
    PollLoop,
    /// The same call kept failing with the same error.
    FailLoop { tool: String, count: usize },
    /// One call repeated with the same input and the same output.
    Repeat { tool: String, count: usize },
    /// The model answered nothing and called no tool.
    NoToolCalls,
}

impl StallKind {
    /// Stable label for logs and traces.
    pub fn label(&self) -> &'static str {
        match self {
            StallKind::PollLoop => "poll_loop",
            StallKind::FailLoop { .. } => "fail_loop",
            StallKind::Repeat { .. } => "repeat_call",
            StallKind::NoToolCalls => "no_tool_calls",
        }
    }
}

/// The guidance the mentor writes into the conversation. It is framed as a
/// message from the planner side so the model treats it as instruction, not as
/// target data, and it never repeats an error the worker already saw.
pub fn mentor_guidance(kind: &StallKind) -> String {
    let body = match kind {
        StallKind::PollLoop => "You are polling: the same read with the same output, a sleep, \
             then the same read again. Nothing you are waiting for changes on its own. Change the \
             signal (read something that updates, or run the command that makes the change \
             happen), or call ask_operator for a fresh instance. Do not repeat that read again."
            .to_string(),
        StallKind::FailLoop { tool, count } => format!(
            "`{tool}` has now failed {count} times with the same error for the same input. \
             Calling it again unchanged will fail the same way. Correct the input, choose a \
             different tool, or report the blocker with what you already know."
        ),
        StallKind::Repeat { tool, count } => format!(
            "You have called `{tool}` {count} times with identical input and got identical \
             output. That result is already above; repeating the call cannot advance the task. \
             Act on it: change the input, pick another tool, or write up the result and finish."
        ),
        StallKind::NoToolCalls => "Your last reply was empty and called no tool, so the task made \
             no progress. Continue the assignment: call the next tool you need with its real \
             arguments. If the work is finished, write the final answer with your findings \
             instead of replying with nothing."
            .to_string(),
    };
    format!("[Mentor] {body}")
}

/// Tracks the mentor's budget and the one stall the guards do not cover: the
/// same successful call repeated with the same result.
#[derive(Debug)]
pub struct ApexMentor {
    remaining: usize,
    pending: HashMap<String, String>,
    last: Option<(String, String)>,
    repeats: usize,
}

impl Default for ApexMentor {
    fn default() -> Self {
        Self::new()
    }
}

impl ApexMentor {
    pub fn new() -> Self {
        Self {
            remaining: MENTOR_MAX_INTERVENTIONS,
            pending: HashMap::new(),
            last: None,
            repeats: 0,
        }
    }

    /// Interventions the run still has.
    pub fn remaining(&self) -> usize {
        self.remaining
    }

    pub fn on_tool_use(&mut self, tool_use_id: &str, tool_name: &str, input_json: &str) {
        // A sleep is the poll guard's business, not a repeated call.
        if tool_name == "Sleep" {
            return;
        }
        self.pending.insert(
            tool_use_id.to_string(),
            format!("{}\u{0}{}", tool_name, canonical_tool_input(input_json)),
        );
    }

    /// Returns a stall when the same call has now produced the same successful
    /// output `REPEAT_CALL_THRESHOLD` times. A failure is the failure loop's
    /// job, so it resets the repeat run instead of counting.
    pub fn on_tool_result(
        &mut self,
        tool_use_id: &str,
        output: &str,
        is_error: bool,
    ) -> Option<StallKind> {
        let Some(sig) = self.pending.remove(tool_use_id) else {
            return None;
        };
        if is_error {
            self.last = None;
            self.repeats = 0;
            return None;
        }
        let stripped = strip_untrusted_fences(output);
        let hash = hex_encode(&sha256_bytes(stripped.trim().as_bytes()));
        match &self.last {
            Some((last_sig, last_hash)) if *last_sig == sig && *last_hash == hash => {
                self.repeats += 1;
                if self.repeats < REPEAT_CALL_THRESHOLD {
                    return None;
                }
                // Re-arm: the next note needs a fresh run of identical calls.
                self.repeats = 0;
                let tool = sig.split('\u{0}').next().unwrap_or_default().to_string();
                Some(StallKind::Repeat {
                    tool,
                    count: REPEAT_CALL_THRESHOLD,
                })
            }
            _ => {
                self.last = Some((sig, hash));
                self.repeats = 1;
                None
            }
        }
    }

    /// Budgets one intervention. `None` means the run has used them all and the
    /// guard should end the run as before.
    pub fn intervention(&mut self, kind: StallKind) -> Option<String> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        Some(mentor_guidance(&kind))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repeated_successful_call_earns_one_note_then_rearms() {
        let mut m = ApexMentor::new();
        let mut seen = Vec::new();
        for i in 0..6 {
            let id = format!("t{i}");
            m.on_tool_use(&id, "Bash", r#"{"command":"ls /"}"#);
            seen.push(m.on_tool_result(&id, "same listing", false));
        }
        assert_eq!(
            seen.iter().filter(|s| s.is_some()).count(),
            2,
            "{seen:?}"
        );
        assert!(matches!(
            seen[2],
            Some(StallKind::Repeat { ref tool, .. }) if tool == "Bash"
        ));
    }

    #[test]
    fn a_different_output_or_a_failure_resets_the_run() {
        let mut m = ApexMentor::new();
        for i in 0..3 {
            let id = format!("a{i}");
            m.on_tool_use(&id, "Bash", r#"{"command":"ls"}"#);
            assert!(m.on_tool_result(&id, if i == 1 { "other" } else { "same" }, false).is_none());
        }
        let id = "fail";
        m.on_tool_use(id, "Bash", r#"{"command":"ls"}"#);
        assert!(m.on_tool_result(id, "same", true).is_none());
        let id = "next";
        m.on_tool_use(id, "Bash", r#"{"command":"ls"}"#);
        assert!(m.on_tool_result(id, "same", false).is_none());
    }

    #[test]
    fn the_intervention_budget_is_finite_and_the_guard_takes_over() {
        let mut m = ApexMentor::new();
        assert!(m.intervention(StallKind::NoToolCalls).is_some());
        assert!(m.intervention(StallKind::PollLoop).is_some());
        assert!(m.intervention(StallKind::FailLoop {
            tool: "boom".into(),
            count: 3
        })
        .is_none());
        assert_eq!(m.remaining(), 0);
    }

    #[test]
    fn guidance_names_the_tool_and_stays_actionable() {
        let g = mentor_guidance(&StallKind::FailLoop {
            tool: "nmap".into(),
            count: 3,
        });
        assert!(g.starts_with("[Mentor]"));
        assert!(g.contains("`nmap`"));
        assert!(g.contains("3 times"));
    }
}

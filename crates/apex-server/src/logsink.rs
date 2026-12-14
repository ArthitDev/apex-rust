use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::sync::broadcast;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

const MAX_LOG_ENTRIES: usize = 2000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: i64,
    pub ts: DateTime<Utc>,
    pub level: String,
    pub msg: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub raw: String,
}

pub struct LogSink {
    entries: Mutex<VecDeque<LogEntry>>,
    seq: AtomicI64,
    tx: broadcast::Sender<LogEntry>,
}

impl Default for LogSink {
    fn default() -> Self {
        Self::new()
    }
}

impl LogSink {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(512);
        Self {
            entries: Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)),
            seq: AtomicI64::new(0),
            tx,
        }
    }

    pub fn push(&self, level: impl Into<String>, msg: impl Into<String>, raw: impl Into<String>) {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let entry = LogEntry {
            seq,
            ts: Utc::now(),
            level: level.into(),
            msg: msg.into(),
            raw: raw.into(),
        };
        {
            let mut guard = self.entries.lock();
            if guard.len() >= MAX_LOG_ENTRIES {
                guard.pop_front();
            }
            guard.push_back(entry.clone());
        }
        let _ = self.tx.send(entry);
    }

    pub fn list(&self, since_seq: i64, level: Option<&str>, limit: usize) -> Vec<LogEntry> {
        let guard = self.entries.lock();
        let iter = guard
            .iter()
            .filter(|e| e.seq > since_seq)
            .filter(|e| {
                level
                    .map(|lvl| lvl.is_empty() || e.level.eq_ignore_ascii_case(lvl))
                    .unwrap_or(true)
            });
        let mut out: Vec<LogEntry> = iter.cloned().collect();
        if limit > 0 && out.len() > limit {
            let start = out.len() - limit;
            out = out.split_off(start);
        }
        out
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LogEntry> {
        self.tx.subscribe()
    }
}

static GLOBAL_LOG_SINK: OnceLock<Arc<LogSink>> = OnceLock::new();

pub fn global_log_sink() -> Arc<LogSink> {
    GLOBAL_LOG_SINK
        .get_or_init(|| Arc::new(LogSink::new()))
        .clone()
}

fn level_rank(level: Level) -> u8 {
    match level {
        Level::ERROR => 1,
        Level::WARN => 2,
        Level::INFO => 3,
        Level::DEBUG => 4,
        Level::TRACE => 5,
    }
}

fn parse_log_level(raw: &str) -> Option<Level> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "error" => Some(Level::ERROR),
        "warn" | "warning" => Some(Level::WARN),
        "info" => Some(Level::INFO),
        "debug" => Some(Level::DEBUG),
        "trace" => Some(Level::TRACE),
        _ => None,
    }
}

fn env_log_level() -> Level {
    for key in ["APEX_LOG_LEVEL", "RUST_LOG"] {
        if let Ok(raw) = std::env::var(key) {
            if let Some(level) = parse_log_level(&raw) {
                return level;
            }
        }
    }
    Level::INFO
}

struct FieldCollector {
    message: Option<String>,
    fields: Vec<String>,
}

impl FieldCollector {
    fn new() -> Self {
        Self {
            message: None,
            fields: Vec::new(),
        }
    }

    fn into_message(self) -> String {
        match (self.message, self.fields.is_empty()) {
            (Some(msg), true) => msg,
            (Some(msg), false) => format!("{msg} {}", self.fields.join(" ")),
            (None, false) => self.fields.join(" "),
            (None, true) => String::new(),
        }
    }
}

impl Visit for FieldCollector {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        } else {
            self.fields.push(format!("{}={value}", field.name()));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        } else {
            self.fields.push(format!("{}={value:?}", field.name()));
        }
    }
}

/// Lightweight `tracing::Subscriber` that writes formatted events to stderr
/// (for container/CLI logs such as `docker compose logs`) and mirrors them
/// into the in-memory `LogSink` served by `/api/logs`.
struct TracingLogSink {
    max_level: Level,
    next_span_id: AtomicU64,
}

impl TracingLogSink {
    fn from_env() -> Self {
        Self {
            max_level: env_log_level(),
            next_span_id: AtomicU64::new(1),
        }
    }
}

impl Subscriber for TracingLogSink {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        let lvl = *metadata.level();
        if metadata.target().starts_with("apex") {
            level_rank(lvl) <= level_rank(self.max_level)
        } else {
            let third_party_max = if level_rank(self.max_level) >= level_rank(Level::TRACE) {
                Level::INFO
            } else {
                Level::WARN
            };
            level_rank(lvl) <= level_rank(third_party_max)
        }
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        let id = self.next_span_id.fetch_add(1, Ordering::Relaxed);
        Id::from_u64(id.max(1))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let meta = event.metadata();
        if !self.enabled(meta) {
            return;
        }
        let mut collector = FieldCollector::new();
        event.record(&mut collector);
        let msg = collector.into_message();
        let level = meta.level().as_str();
        let ts = Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ");
        let raw = format!("{ts} {level} {msg}");

        eprintln!("{raw}");

        // Keep the one-time setup token on stderr only so it never enters the
        // HTTP-readable in-memory log ring buffer.
        if msg.contains("Setup token:") {
            global_log_sink().push(
                level,
                "[auth] Setup token generated (see server stderr / container logs)",
                "",
            );
        } else {
            global_log_sink().push(level, msg, raw);
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

pub fn start_log_capture() {
    let sink = global_log_sink();
    let _ = tracing::subscriber::set_global_default(TracingLogSink::from_env());
    sink.push("INFO", "log capture started", "");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logsink_push_list_filter_and_subscribe() {
        let sink = LogSink::new();
        let mut rx = sink.subscribe();

        sink.push("INFO", "first message", "");
        sink.push("WARN", "second message", "raw-2");
        sink.push("ERROR", "third message", "");

        let all = sink.list(0, None, 10);
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].seq, 1);
        assert_eq!(all[2].seq, 3);

        let since_1 = sink.list(1, None, 10);
        assert_eq!(since_1.len(), 2);
        assert_eq!(since_1[0].msg, "second message");

        let warns = sink.list(0, Some("warn"), 10);
        assert_eq!(warns.len(), 1);
        assert_eq!(warns[0].raw, "raw-2");

        let limited = sink.list(0, None, 2);
        assert_eq!(limited.len(), 2);
        assert_eq!(limited[0].seq, 2);
        assert_eq!(limited[1].seq, 3);

        let received = rx.try_recv().expect("broadcast entry");
        assert_eq!(received.seq, 1);
    }

    #[test]
    fn tracing_log_sink_parses_levels_and_redacts_setup_token() {
        assert_eq!(parse_log_level("info"), Some(Level::INFO));
        assert_eq!(parse_log_level("WARNING"), Some(Level::WARN));
        assert_eq!(parse_log_level("debug"), Some(Level::DEBUG));
        assert_eq!(parse_log_level("unknown"), None);
        assert!(level_rank(Level::ERROR) < level_rank(Level::WARN));
        assert!(level_rank(Level::WARN) < level_rank(Level::INFO));
        assert!(level_rank(Level::INFO) < level_rank(Level::DEBUG));

        let subscriber = TracingLogSink {
            max_level: Level::INFO,
            next_span_id: AtomicU64::new(1),
        };
        let before = global_log_sink().list(0, None, 0).last().map(|e| e.seq).unwrap_or(0);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(addr = "127.0.0.1:8787", "server ready");
            tracing::info!("[auth] Setup token: secret1234567890abcdef");
        });
        let added = global_log_sink().list(before, None, 10);
        assert!(added.iter().any(|e| e.msg.contains("server ready") && e.msg.contains("addr=127.0.0.1:8787")));
        assert!(added.iter().all(|e| !e.msg.contains("secret1234567890abcdef") && !e.raw.contains("secret1234567890abcdef")));
        assert!(added.iter().any(|e| e.msg.contains("Setup token generated")));
    }
}

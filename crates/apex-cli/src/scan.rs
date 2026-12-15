//! Headless CI/CD `apex scan` subcommand.
//!
//! Creates a task against a running APEX server, polls until completion,
//! exports findings in the requested format (`sarif`, `json`, `md`, `csv`),
//! evaluates the `--fail-on` severity threshold, and returns deterministic
//! CI exit codes (`0` = pass, `1` = error, `2` = threshold breached).

use std::collections::HashMap;
use std::env;
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use url::Url;

const DEFAULT_SERVER_URL: &str = "http://127.0.0.1:8787";
const DEFAULT_TIMEOUT_SECS: u64 = 1800;
const DEFAULT_POLL_INTERVAL_SECS: u64 = 5;
const HTTP_CONNECT_TIMEOUT_SECS: u64 = 15;
const HTTP_REQUEST_TIMEOUT_SECS: u64 = 120;

pub const EXIT_OK: u8 = 0;
pub const EXIT_ERROR: u8 = 1;
pub const EXIT_THRESHOLD_BREACHED: u8 = 2;

pub const SCAN_USAGE: &str = "\
Usage: apex scan [flags]

Run an automated security assessment in headless CI/CD mode and export findings.

Flags:
  --server <url>             APEX server base URL (env APEX_SERVER_URL, default \"http://127.0.0.1:8787\")
  --token <jwt>              Bearer JWT for APEX API authentication (env APEX_API_TOKEN)
  --target <url-or-host>     Target URL, domain, IP, or host (required unless --repo is provided)
  --repo <path>              Local or repository path for white-box codeaudit guidance
  --goal <text>              Custom assessment objective
  --format <fmt>             Export format: sarif | json | md | csv (default \"sarif\")
  --output <path>            Write exported report to file (default: stdout)
  --fail-on <severity>       Exit with code 2 if any finding >= threshold:
                             critical | high | medium | low | none (default \"high\")
  --timeout <seconds>        Maximum scan wait time in seconds (default 1800)
  --poll-interval <seconds>  Status polling interval in seconds (default 5)
  --turbo                    Enable task turbo mode for unattended CI runs
  -h, --help                 Show this help message and exit

Exit codes:
  0  Scan completed and no findings met or exceeded --fail-on threshold
  1  Runtime, network, authentication, timeout, or usage error
  2  Scan completed and findings met or exceeded --fail-on threshold";

/// Bearer token wrapper that never exposes the raw secret in `Debug` or `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretToken(String);

impl SecretToken {
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretToken([REDACTED])")
    }
}

impl fmt::Display for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Sarif,
    Json,
    Md,
    Csv,
}

impl ExportFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sarif" => Ok(Self::Sarif),
            "json" => Ok(Self::Json),
            "md" => Ok(Self::Md),
            "csv" => Ok(Self::Csv),
            other => Err(format!(
                "invalid --format {other:?}: expected one of sarif, json, md, csv"
            )),
        }
    }

    /// Maps CLI format names to `/api/exploration/findings/export?format=<fmt>`.
    pub fn api_format(self) -> &'static str {
        match self {
            Self::Sarif => "sarif",
            Self::Json => "json",
            Self::Md => "md-single",
            Self::Csv => "csv",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sarif => "sarif",
            Self::Json => "json",
            Self::Md => "md",
            Self::Csv => "csv",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl Severity {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" | "crit" => Self::Critical,
            "high" => Self::High,
            "medium" | "med" | "moderate" => Self::Medium,
            "low" => Self::Low,
            _ => Self::Info,
        }
    }

    pub fn from_cvss(score: f64) -> Self {
        if !score.is_finite() {
            return Self::Info;
        }
        if score >= 9.0 {
            Self::Critical
        } else if score >= 7.0 {
            Self::High
        } else if score >= 4.0 {
            Self::Medium
        } else if score > 0.0 {
            Self::Low
        } else {
            Self::Info
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOnThreshold {
    Critical,
    High,
    Medium,
    Low,
    None,
}

impl FailOnThreshold {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" => Ok(Self::Critical),
            "high" => Ok(Self::High),
            "medium" => Ok(Self::Medium),
            "low" => Ok(Self::Low),
            "none" => Ok(Self::None),
            other => Err(format!(
                "invalid --fail-on {other:?}: expected one of critical, high, medium, low, none"
            )),
        }
    }

    pub fn min_severity(self) -> Option<Severity> {
        match self {
            Self::Critical => Some(Severity::Critical),
            Self::High => Some(Severity::High),
            Self::Medium => Some(Severity::Medium),
            Self::Low => Some(Severity::Low),
            Self::None => None,
        }
    }

    pub fn count_breaching(self, severities: &[Severity]) -> usize {
        let Some(min_sev) = self.min_severity() else {
            return 0;
        };
        severities.iter().filter(|&&s| s >= min_sev).count()
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanArgs {
    pub server: String,
    pub token: Option<SecretToken>,
    pub target: Option<String>,
    pub repo: Option<String>,
    pub goal: Option<String>,
    pub format: ExportFormat,
    pub output: Option<PathBuf>,
    pub fail_on: FailOnThreshold,
    pub timeout_secs: u64,
    pub poll_interval_secs: u64,
    pub turbo: bool,
    pub show_help: bool,
}

impl Default for ScanArgs {
    fn default() -> Self {
        Self {
            server: DEFAULT_SERVER_URL.to_string(),
            token: None,
            target: None,
            repo: None,
            goal: None,
            format: ExportFormat::Sarif,
            output: None,
            fail_on: FailOnThreshold::High,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            poll_interval_secs: DEFAULT_POLL_INTERVAL_SECS,
            turbo: false,
            show_help: false,
        }
    }
}

/// Normalizes and validates the APEX server base URL.
pub fn validate_server_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("server URL must not be empty".to_string());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("invalid --server URL {trimmed:?}: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(format!(
                "invalid --server URL scheme {other:?}: must be http or https"
            ));
        }
    }
    if parsed.host_str().is_none() {
        return Err(format!("invalid --server URL {trimmed:?}: missing host"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!(
            "invalid --server URL {trimmed:?}: query string and fragment are not allowed"
        ));
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

/// Masks any embedded `user:password@` in a URL before logging.
pub fn redact_url_userinfo(raw: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw) else {
        return raw.to_string();
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        let _ = parsed.set_username("[REDACTED]");
        if parsed.password().is_some() {
            let _ = parsed.set_password(Some("[REDACTED]"));
        }
    }
    parsed.to_string().trim_end_matches('/').to_string()
}

/// Replaces any occurrence of the bearer token in `text` with `[REDACTED]`.
pub fn redact_token(text: &str, token: Option<&SecretToken>) -> String {
    match token {
        Some(t) if !t.as_str().is_empty() => text.replace(t.as_str(), "[REDACTED]"),
        _ => text.to_string(),
    }
}

fn parse_bool_flag(inline: Option<String>, flag: &str) -> Result<bool, String> {
    match inline {
        None => Ok(true),
        Some(v) => match v.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "t" | "yes" => Ok(true),
            "0" | "false" | "f" | "no" => Ok(false),
            _ => Err(format!("invalid boolean value {v:?} for {flag}")),
        },
    }
}

/// Parses `apex scan` CLI arguments with an injectable environment lookup.
/// Accepts either `["scan", ...flags]` or `[...flags]`.
pub fn parse_scan_args_with_env<F>(args: &[String], get_env: F) -> Result<ScanArgs, String>
where
    F: Fn(&str) -> Option<String>,
{
    let mut cfg = ScanArgs::default();

    if let Some(env_server) = get_env("APEX_SERVER_URL").map(|s| s.trim().to_string())
        && !env_server.is_empty()
    {
        cfg.server = env_server;
    }
    if let Some(env_token) = get_env("APEX_API_TOKEN").map(|s| s.trim().to_string())
        && !env_token.is_empty()
    {
        cfg.token = Some(SecretToken::new(env_token));
    }

    let mut i = if args.first().map(|s| s.as_str()) == Some("scan") {
        1
    } else {
        0
    };

    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) => (f, Some(v.to_string())),
            None => (arg, None),
        };
        let take_val = |idx: &mut usize, flag: &str, inline: Option<String>| -> Result<String, String> {
            if let Some(v) = inline {
                Ok(v)
            } else {
                *idx += 1;
                args.get(*idx)
                    .cloned()
                    .ok_or_else(|| format!("missing value for {flag}"))
            }
        };

        match flag {
            "-h" | "-help" | "--help" => {
                cfg.show_help = true;
                return Ok(cfg);
            }
            "-server" | "--server" => {
                cfg.server = take_val(&mut i, flag, inline)?;
            }
            "-token" | "--token" => {
                let raw = take_val(&mut i, flag, inline)?;
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err("--token must not be empty".to_string());
                }
                cfg.token = Some(SecretToken::new(trimmed.to_string()));
            }
            "-target" | "--target" => {
                let raw = take_val(&mut i, flag, inline)?;
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err("--target must not be empty".to_string());
                }
                cfg.target = Some(trimmed.to_string());
            }
            "-repo" | "--repo" => {
                let raw = take_val(&mut i, flag, inline)?;
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err("--repo must not be empty".to_string());
                }
                cfg.repo = Some(trimmed.to_string());
            }
            "-goal" | "--goal" => {
                let raw = take_val(&mut i, flag, inline)?;
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    cfg.goal = Some(trimmed.to_string());
                }
            }
            "-format" | "--format" => {
                let raw = take_val(&mut i, flag, inline)?;
                cfg.format = ExportFormat::parse(&raw)?;
            }
            "-output" | "--output" | "-o" => {
                let raw = take_val(&mut i, flag, inline)?;
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err("--output path must not be empty".to_string());
                }
                cfg.output = Some(PathBuf::from(trimmed));
            }
            "-fail-on" | "--fail-on" => {
                let raw = take_val(&mut i, flag, inline)?;
                cfg.fail_on = FailOnThreshold::parse(&raw)?;
            }
            "-timeout" | "--timeout" => {
                let raw = take_val(&mut i, flag, inline)?;
                let secs: u64 = raw
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid --timeout {raw:?}: expected positive integer seconds"))?;
                if secs == 0 || secs > i32::MAX as u64 {
                    return Err(format!(
                        "invalid --timeout {raw:?}: must be between 1 and {}",
                        i32::MAX
                    ));
                }
                cfg.timeout_secs = secs;
            }
            "-poll-interval" | "--poll-interval" => {
                let raw = take_val(&mut i, flag, inline)?;
                let secs: u64 = raw.trim().parse().map_err(|_| {
                    format!("invalid --poll-interval {raw:?}: expected positive integer seconds")
                })?;
                if secs == 0 {
                    return Err("--poll-interval must be at least 1 second".to_string());
                }
                cfg.poll_interval_secs = secs;
            }
            "-turbo" | "--turbo" => {
                cfg.turbo = parse_bool_flag(inline, flag)?;
            }
            other => return Err(format!("unknown flag {other:?}")),
        }
        i += 1;
    }

    cfg.server = validate_server_url(&cfg.server)?;
    if let Some(ref tok) = cfg.token
        && (tok.as_str().contains('\r') || tok.as_str().contains('\n'))
    {
        return Err("invalid --token: control characters are not allowed".to_string());
    }
    if cfg.target.is_none() && cfg.repo.is_none() {
        return Err("either --target or --repo is required (see `apex scan --help`)".to_string());
    }
    Ok(cfg)
}

pub fn parse_scan_args(args: &[String]) -> Result<ScanArgs, String> {
    parse_scan_args_with_env(args, |k| env::var(k).ok())
}

#[derive(Debug, Clone, Serialize)]
struct CreateTaskRequest {
    description: String,
    goal: String,
    timeout_seconds: i32,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    turbo: Option<bool>,
}

fn deserialize_id<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::Number(n) => n
            .as_i64()
            .ok_or_else(|| serde::de::Error::custom("invalid task id number")),
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .map_err(|e| serde::de::Error::custom(format!("invalid task id string: {e}"))),
        _ => Err(serde::de::Error::custom("expected integer or string task id")),
    }
}

#[derive(Debug, Clone, Deserialize)]
struct TaskResponse {
    #[serde(deserialize_with = "deserialize_id")]
    id: i64,
    #[serde(default)]
    status: String,
    #[serde(default)]
    paused: bool,
    #[serde(default)]
    queued: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TaskState {
    Running,
    Completed(String),
    Failed(String),
    Cancelled(String),
    TimedOut(String),
    Paused(String),
}

fn classify_task_state(task: &TaskResponse) -> TaskState {
    let norm = task.status.trim().to_ascii_lowercase();
    match norm.as_str() {
        "done" | "completed" | "finished" => TaskState::Completed(norm),
        "failed" | "error" | "errored" => TaskState::Failed(norm),
        "cancelled" | "canceled" | "stopped" => TaskState::Cancelled(norm),
        "timeout" | "timed_out" => TaskState::TimedOut(norm),
        "paused" => TaskState::Paused(norm),
        _ if task.paused => TaskState::Paused(if norm.is_empty() {
            "paused".to_string()
        } else {
            norm
        }),
        _ => TaskState::Running,
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in s.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

fn build_task_request(args: &ScanArgs) -> CreateTaskRequest {
    let label = args
        .target
        .as_deref()
        .or(args.repo.as_deref())
        .unwrap_or("scan");
    let name = truncate_chars(&format!("ci-scan: {label}"), 120);

    let description = match (args.target.as_deref(), args.repo.as_deref()) {
        (Some(target), Some(repo)) => format!(
            "CI/CD security scan targeting {target} with white-box codeaudit repository context at {repo}"
        ),
        (Some(target), None) => format!("CI/CD security scan targeting {target}"),
        (None, Some(repo)) => {
            format!("CI/CD white-box codeaudit security scan of repository {repo}")
        }
        (None, None) => "CI/CD security scan".to_string(),
    };

    let mut goal_parts = Vec::new();
    if let Some(custom) = args.goal.as_deref() {
        goal_parts.push(custom.trim().to_string());
    } else {
        goal_parts.push(
            "Perform an automated security assessment, validate exploitable vulnerabilities with concrete evidence, and record each confirmed finding."
                .to_string(),
        );
    }
    if let Some(target) = args.target.as_deref() {
        goal_parts.push(format!("Target scope: {target}."));
    }
    if let Some(repo) = args.repo.as_deref() {
        goal_parts.push(format!(
            "Use white-box codeaudit analysis against repository path {repo}."
        ));
    }

    let mut goal = goal_parts.join(" ");
    if apex_server::goal_gate::goal_gate_check(&goal).is_err() {
        // Ensure the constructed goal meets the server's ambiguity/length gate
        // even when the caller supplies a short custom goal or relative `--repo`.
        if goal.trim().len() < apex_server::goal_gate::GOAL_MIN_LEN {
            goal.push_str(
                " Identify vulnerabilities, verify impact with reproducible evidence, and document findings clearly.",
            );
        }
        if apex_server::goal_gate::goal_gate_check(&goal).is_err() {
            goal = format!("[targetless] {goal}");
        }
    }

    CreateTaskRequest {
        description,
        goal,
        timeout_seconds: args.timeout_secs as i32,
        name,
        turbo: args.turbo.then_some(true),
    }
}

fn build_http_client(token: Option<&SecretToken>) -> Result<Client, String> {
    let mut headers = HeaderMap::new();
    if let Some(tok) = token
        && !tok.as_str().is_empty()
    {
        let mut hv = HeaderValue::from_str(&format!("Bearer {}", tok.as_str()))
            .map_err(|_| "invalid --token: could not encode Authorization header".to_string())?;
        hv.set_sensitive(true);
        headers.insert(AUTHORIZATION, hv);
    }
    Client::builder()
        .default_headers(headers)
        .connect_timeout(Duration::from_secs(HTTP_CONNECT_TIMEOUT_SECS))
        .timeout(Duration::from_secs(HTTP_REQUEST_TIMEOUT_SECS))
        .build()
        .map_err(|e| redact_token(&format!("failed to build HTTP client: {e}"), token))
}

fn extract_api_error(status: StatusCode, body: &str, token: Option<&SecretToken>) -> String {
    let parsed_msg = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_string));
    let detail = parsed_msg
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            let trimmed = body.trim();
            if trimmed.is_empty() {
                status
                    .canonical_reason()
                    .unwrap_or("request failed")
                    .to_string()
            } else {
                truncate_chars(trimmed, 300)
            }
        });
    let safe_detail = redact_token(&detail, token);
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        format!(
            "authentication/authorization error (HTTP {}): {safe_detail} (verify --token or APEX_API_TOKEN)",
            status.as_u16()
        )
    } else {
        format!("server error (HTTP {}): {safe_detail}", status.as_u16())
    }
}

fn build_export_url(server: &str, task_id: i64, api_format: &str) -> Result<Url, String> {
    let base = format!("{server}/api/exploration/findings/export");
    let mut url = Url::parse(&base).map_err(|e| format!("invalid export URL {base:?}: {e}"))?;
    url.query_pairs_mut()
        .append_pair("task_id", &task_id.to_string())
        .append_pair("format", api_format);
    Ok(url)
}

/// Parses finding severities from APEX JSON export (`[...]`) or findings list (`{"items": [...]}`).
pub fn parse_json_findings_severities(raw: &[u8]) -> Result<Vec<Severity>, String> {
    let val: Value =
        serde_json::from_slice(raw).map_err(|e| format!("invalid JSON findings payload: {e}"))?;
    let items = if let Some(arr) = val.as_array() {
        arr
    } else if let Some(arr) = val.get("items").and_then(Value::as_array) {
        arr
    } else if let Some(arr) = val.get("findings").and_then(Value::as_array) {
        arr
    } else {
        return Err("invalid JSON findings payload: expected array or object with items".to_string());
    };

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let sev = item
            .get("severity")
            .and_then(Value::as_str)
            .map(Severity::parse)
            .unwrap_or(Severity::Info);
        out.push(sev);
    }
    Ok(out)
}

fn parse_security_severity_value(v: &Value) -> Option<Severity> {
    if let Some(score) = v.as_f64() {
        return Some(Severity::from_cvss(score));
    }
    if let Some(s) = v.as_str()
        && let Ok(score) = s.trim().parse::<f64>()
    {
        return Some(Severity::from_cvss(score));
    }
    None
}

fn sarif_level_to_severity(level: &str) -> Severity {
    match level.trim().to_ascii_lowercase().as_str() {
        "error" => Severity::High,
        "warning" => Severity::Medium,
        "note" => Severity::Low,
        "none" => Severity::Info,
        _ => Severity::Medium,
    }
}

/// Parses finding severities from a SARIF v2.1.0 JSON payload.
pub fn parse_sarif_severities(raw: &[u8]) -> Result<Vec<Severity>, String> {
    let val: Value =
        serde_json::from_slice(raw).map_err(|e| format!("invalid SARIF JSON payload: {e}"))?;
    let runs = val
        .get("runs")
        .and_then(Value::as_array)
        .ok_or_else(|| "invalid SARIF payload: missing runs array".to_string())?;

    let mut out = Vec::new();
    for run in runs {
        let mut rules_by_id: HashMap<&str, &Value> = HashMap::new();
        if let Some(rules) = run
            .get("tool")
            .and_then(|t| t.get("driver"))
            .and_then(|d| d.get("rules"))
            .and_then(Value::as_array)
        {
            for rule in rules {
                if let Some(id) = rule.get("id").and_then(Value::as_str) {
                    rules_by_id.insert(id, rule);
                }
            }
        }

        let Some(results) = run.get("results").and_then(Value::as_array) else {
            continue;
        };
        for result in results {
            let rule = result
                .get("ruleId")
                .and_then(Value::as_str)
                .and_then(|id| rules_by_id.get(id).copied());

            let sev = result
                .get("properties")
                .and_then(|p| p.get("severity"))
                .and_then(Value::as_str)
                .map(Severity::parse)
                .or_else(|| {
                    result
                        .get("properties")
                        .and_then(|p| p.get("security-severity"))
                        .and_then(parse_security_severity_value)
                })
                .or_else(|| {
                    rule.and_then(|r| r.get("properties"))
                        .and_then(|p| p.get("severity"))
                        .and_then(Value::as_str)
                        .map(Severity::parse)
                })
                .or_else(|| {
                    rule.and_then(|r| r.get("properties"))
                        .and_then(|p| p.get("security-severity"))
                        .and_then(parse_security_severity_value)
                })
                .or_else(|| {
                    result
                        .get("level")
                        .and_then(Value::as_str)
                        .map(sarif_level_to_severity)
                })
                .or_else(|| {
                    rule.and_then(|r| r.get("defaultConfiguration"))
                        .and_then(|c| c.get("level"))
                        .and_then(Value::as_str)
                        .map(sarif_level_to_severity)
                })
                .unwrap_or(Severity::Medium);
            out.push(sev);
        }
    }
    Ok(out)
}

fn severity_to_sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn severity_to_cvss_string(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "9.5",
        Severity::High => "7.5",
        Severity::Medium => "5.0",
        Severity::Low => "2.5",
        Severity::Info => "0.0",
    }
}

/// Converts APEX JSON findings export (`finding_export_dto` array) into SARIF v2.1.0
/// when the server does not natively implement `format=sarif`.
pub fn json_findings_to_sarif(raw: &[u8], task_id: i64) -> Result<Vec<u8>, String> {
    let val: Value =
        serde_json::from_slice(raw).map_err(|e| format!("invalid JSON findings payload: {e}"))?;
    let items = val
        .as_array()
        .or_else(|| val.get("items").and_then(Value::as_array))
        .or_else(|| val.get("findings").and_then(Value::as_array))
        .ok_or_else(|| "invalid JSON findings payload: expected findings array".to_string())?;

    let mut rules = Vec::new();
    let mut seen_rules = std::collections::HashSet::new();
    let mut results = Vec::with_capacity(items.len());

    for item in items {
        let sev_raw = item
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("info");
        let sev = Severity::parse(sev_raw);
        let vuln_class = item
            .get("vulnclass")
            .or_else(|| item.get("vuln_class"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("apex-finding");
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(vuln_class);
        let summary = item
            .get("summary")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let finding_id = item
            .get("id")
            .or_else(|| item.get("finding_id"))
            .map(|v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .unwrap_or_default();
        let status = item
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("pending");

        if seen_rules.insert(vuln_class.to_string()) {
            rules.push(json!({
                "id": vuln_class,
                "name": vuln_class,
                "shortDescription": { "text": vuln_class },
                "defaultConfiguration": {
                    "level": severity_to_sarif_level(sev),
                },
                "properties": {
                    "severity": sev.as_str(),
                    "security-severity": severity_to_cvss_string(sev),
                }
            }));
        }

        let msg_text = if summary.is_empty() {
            name.to_string()
        } else {
            format!("{name}: {summary}")
        };

        let mut locations = Vec::new();
        if let Some(assets) = item.get("assets").and_then(Value::as_array) {
            for asset in assets {
                if let Some(label) = asset.get("label").and_then(Value::as_str)
                    && !label.trim().is_empty()
                {
                    locations.push(json!({
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": label.trim(),
                            }
                        }
                    }));
                }
            }
        }

        let mut result_obj = serde_json::Map::new();
        result_obj.insert("ruleId".into(), json!(vuln_class));
        result_obj.insert("level".into(), json!(severity_to_sarif_level(sev)));
        result_obj.insert("message".into(), json!({ "text": msg_text }));
        if !locations.is_empty() {
            result_obj.insert("locations".into(), Value::Array(locations));
        }
        result_obj.insert(
            "properties".into(),
            json!({
                "taskId": task_id.to_string(),
                "findingId": finding_id,
                "severity": sev.as_str(),
                "security-severity": severity_to_cvss_string(sev),
                "status": status,
            }),
        );
        results.push(Value::Object(result_obj));
    }

    let doc = json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "APEX",
                        "version": env!("CARGO_PKG_VERSION"),
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ]
    });

    let mut out = serde_json::to_vec_pretty(&doc)
        .map_err(|e| format!("failed to serialize SARIF document: {e}"))?;
    out.push(b'\n');
    Ok(out)
}

async fn create_task(
    client: &Client,
    args: &ScanArgs,
) -> Result<TaskResponse, String> {
    let url = format!("{}/api/tasks", args.server);
    let body = build_task_request(args);
    let resp = client
        .post(&url)
        .json(&body)
        .send()
        .await
        .map_err(|e| redact_token(&format!("request to POST {url} failed: {e}"), args.token.as_ref()))?;

    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| redact_token(&format!("failed to read POST {url} response: {e}"), args.token.as_ref()))?;

    if !status.is_success() {
        return Err(extract_api_error(status, &text, args.token.as_ref()));
    }

    serde_json::from_str::<TaskResponse>(&text).map_err(|e| {
        redact_token(
            &format!("failed to parse task creation response: {e}"),
            args.token.as_ref(),
        )
    })
}

async fn fetch_task(
    client: &Client,
    server: &str,
    task_id: i64,
    token: Option<&SecretToken>,
) -> Result<TaskResponse, String> {
    let url = format!("{server}/api/tasks/{task_id}");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| redact_token(&format!("request to GET {url} failed: {e}"), token))?;

    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| redact_token(&format!("failed to read GET {url} response: {e}"), token))?;

    if !status.is_success() {
        return Err(extract_api_error(status, &text, token));
    }

    serde_json::from_str::<TaskResponse>(&text)
        .map_err(|e| redact_token(&format!("failed to parse task status response: {e}"), token))
}

async fn poll_until_terminal(
    client: &Client,
    args: &ScanArgs,
    initial: TaskResponse,
) -> Result<TaskResponse, String> {
    let started = Instant::now();
    let timeout = Duration::from_secs(args.timeout_secs);
    let poll_interval = Duration::from_secs(args.poll_interval_secs);

    let mut current = initial;
    let mut last_reported_status = String::new();

    loop {
        match classify_task_state(&current) {
            TaskState::Completed(_) => return Ok(current),
            TaskState::Failed(s) => {
                return Err(format!("task {} ended with status {s:?}", current.id));
            }
            TaskState::Cancelled(s) => {
                return Err(format!("task {} was cancelled (status: {s:?})", current.id));
            }
            TaskState::TimedOut(s) => {
                return Err(format!("task {} timed out on server (status: {s:?})", current.id));
            }
            TaskState::Paused(s) => {
                return Err(format!(
                    "task {} is paused (status: {s:?}) and cannot continue unattended",
                    current.id
                ));
            }
            TaskState::Running => {}
        }

        let elapsed = started.elapsed();
        if elapsed >= timeout {
            return Err(format!(
                "scan timed out after {}s waiting for task {} (last status: {:?})",
                args.timeout_secs, current.id, current.status
            ));
        }

        let state_label = if current.queued {
            "queued"
        } else if current.status.trim().is_empty() {
            "running"
        } else {
            current.status.trim()
        };
        if state_label != last_reported_status {
            eprintln!(
                "[apex scan] task {} status={state_label} (elapsed={}s)",
                current.id,
                elapsed.as_secs()
            );
            last_reported_status = state_label.to_string();
        }

        let remaining = timeout.saturating_sub(elapsed);
        tokio::time::sleep(poll_interval.min(remaining)).await;

        current = fetch_task(client, &args.server, current.id, args.token.as_ref()).await?;
    }
}

enum ExportFetchResult {
    Ok(Vec<u8>),
    BadFormat(String),
}

async fn fetch_findings_export_raw(
    client: &Client,
    server: &str,
    task_id: i64,
    api_format: &str,
    token: Option<&SecretToken>,
) -> Result<ExportFetchResult, String> {
    let url = build_export_url(server, task_id, api_format)?;
    let resp = client
        .get(url.clone())
        .send()
        .await
        .map_err(|e| redact_token(&format!("request to GET {url} failed: {e}"), token))?;

    let status = resp.status();
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| redact_token(&format!("failed to read export response: {e}"), token))?;

    if status == StatusCode::BAD_REQUEST {
        let body_str = String::from_utf8_lossy(&bytes);
        if body_str.to_ascii_lowercase().contains("bad format") {
            return Ok(ExportFetchResult::BadFormat(
                extract_api_error(status, &body_str, token),
            ));
        }
    }

    if !status.is_success() {
        let body_str = String::from_utf8_lossy(&bytes);
        return Err(extract_api_error(status, &body_str, token));
    }

    Ok(ExportFetchResult::Ok(bytes.to_vec()))
}

async fn fetch_report_and_severities(
    client: &Client,
    args: &ScanArgs,
    task_id: i64,
) -> Result<(Vec<u8>, Vec<Severity>), String> {
    let token = args.token.as_ref();
    let api_fmt = args.format.api_format();
    let (report_bytes, mut severities) = match fetch_findings_export_raw(
        client,
        &args.server,
        task_id,
        api_fmt,
        token,
    )
    .await?
    {
        ExportFetchResult::Ok(bytes) => {
            let sevs = match args.format {
                ExportFormat::Json => Some(parse_json_findings_severities(&bytes)?),
                ExportFormat::Sarif => Some(parse_sarif_severities(&bytes)?),
                ExportFormat::Md | ExportFormat::Csv => None,
            };
            (bytes, sevs)
        }
        ExportFetchResult::BadFormat(err_msg) => {
            if args.format == ExportFormat::Sarif {
                let json_bytes = match fetch_findings_export_raw(
                    client,
                    &args.server,
                    task_id,
                    ExportFormat::Json.api_format(),
                    token,
                )
                .await?
                {
                    ExportFetchResult::Ok(b) => b,
                    ExportFetchResult::BadFormat(e) => return Err(e),
                };
                let sevs = parse_json_findings_severities(&json_bytes)?;
                let sarif_bytes = json_findings_to_sarif(&json_bytes, task_id)?;
                (sarif_bytes, Some(sevs))
            } else {
                return Err(err_msg);
            }
        }
    };

    if severities.is_none() && args.fail_on != FailOnThreshold::None {
        let json_bytes = match fetch_findings_export_raw(
            client,
            &args.server,
            task_id,
            ExportFormat::Json.api_format(),
            token,
        )
        .await?
        {
            ExportFetchResult::Ok(b) => b,
            ExportFetchResult::BadFormat(e) => return Err(e),
        };
        severities = Some(parse_json_findings_severities(&json_bytes)?);
    }

    Ok((report_bytes, severities.unwrap_or_default()))
}

fn write_report(args: &ScanArgs, bytes: &[u8]) -> Result<(), String> {
    if let Some(ref path) = args.output {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                format!("failed to create output directory {}: {e}", parent.display())
            })?;
        }
        fs::write(path, bytes)
            .map_err(|e| format!("failed to write report to {}: {e}", path.display()))?;
        eprintln!("[apex scan] report written to {}", path.display());
    } else {
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(bytes)
            .and_then(|_| stdout.flush())
            .map_err(|e| format!("failed to write report to stdout: {e}"))?;
    }
    Ok(())
}

fn print_severity_summary(severities: &[Severity]) {
    let mut crit = 0usize;
    let mut high = 0usize;
    let mut med = 0usize;
    let mut low = 0usize;
    let mut info = 0usize;
    for &sev in severities {
        match sev {
            Severity::Critical => crit += 1,
            Severity::High => high += 1,
            Severity::Medium => med += 1,
            Severity::Low => low += 1,
            Severity::Info => info += 1,
        }
    }
    eprintln!(
        "[apex scan] findings summary: total={} critical={crit} high={high} medium={med} low={low} info={info}",
        severities.len()
    );
}

/// Executes the `apex scan` workflow using already-parsed arguments.
pub async fn execute_scan(args: &ScanArgs) -> ExitCode {
    let client = match build_http_client(args.token.as_ref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let safe_server = redact_url_userinfo(&args.server);
    let scope_desc = match (args.target.as_deref(), args.repo.as_deref()) {
        (Some(t), Some(r)) => format!("target={t} repo={r}"),
        (Some(t), None) => format!("target={t}"),
        (None, Some(r)) => format!("repo={r}"),
        (None, None) => "none".to_string(),
    };
    eprintln!(
        "[apex scan] creating task on {safe_server} ({scope_desc}, format={}, fail-on={})",
        args.format.as_str(),
        args.fail_on.as_str()
    );

    let created = match create_task(&client, args).await {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    eprintln!(
        "[apex scan] task {} created (status={})",
        created.id, created.status
    );

    let final_task = match poll_until_terminal(&client, args, created).await {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    eprintln!(
        "[apex scan] task {} finished (status={}); exporting findings",
        final_task.id, final_task.status
    );

    let (report_bytes, severities) = match fetch_report_and_severities(&client, args, final_task.id).await {
        Ok(res) => res,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    if let Err(e) = write_report(args, &report_bytes) {
        eprintln!("error: {e}");
        return ExitCode::from(EXIT_ERROR);
    }

    if args.fail_on != FailOnThreshold::None || !severities.is_empty() {
        print_severity_summary(&severities);
    }

    let breaching = args.fail_on.count_breaching(&severities);
    if breaching > 0 {
        eprintln!(
            "error: threshold breached: {breaching} finding(s) meet or exceed --fail-on {}",
            args.fail_on.as_str()
        );
        return ExitCode::from(EXIT_THRESHOLD_BREACHED);
    }

    ExitCode::from(EXIT_OK)
}

/// Entrypoint for `apex scan ...` dispatched from `main.rs`.
pub async fn run_cli(args: &[String]) -> ExitCode {
    let parsed = match parse_scan_args(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    if parsed.show_help {
        println!("{SCAN_USAGE}");
        return ExitCode::from(EXIT_OK);
    }

    execute_scan(&parsed).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Path as AxumPath, Query, State};
    use axum::http::{HeaderMap as AxumHeaderMap, StatusCode as AxumStatusCode};
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn parse_scan_args_defaults_and_flags() {
        let cfg = parse_scan_args_with_env(
            &s(&[
                "scan",
                "--server",
                "https://apex.internal:8443/",
                "--token",
                "jwt-secret-token",
                "--target",
                "https://app.example.com",
                "--repo",
                "/workspace/app",
                "--goal",
                "Test auth and SSRF flows",
                "--format",
                "json",
                "--output",
                "out/report.json",
                "--fail-on",
                "critical",
                "--timeout",
                "600",
                "--poll-interval",
                "2",
                "--turbo",
            ]),
            no_env,
        )
        .expect("valid scan args");

        assert_eq!(cfg.server, "https://apex.internal:8443");
        assert_eq!(
            cfg.token.as_ref().map(SecretToken::as_str),
            Some("jwt-secret-token")
        );
        assert_eq!(cfg.target.as_deref(), Some("https://app.example.com"));
        assert_eq!(cfg.repo.as_deref(), Some("/workspace/app"));
        assert_eq!(cfg.goal.as_deref(), Some("Test auth and SSRF flows"));
        assert_eq!(cfg.format, ExportFormat::Json);
        assert_eq!(cfg.output, Some(PathBuf::from("out/report.json")));
        assert_eq!(cfg.fail_on, FailOnThreshold::Critical);
        assert_eq!(cfg.timeout_secs, 600);
        assert_eq!(cfg.poll_interval_secs, 2);
        assert!(cfg.turbo);
        assert!(!cfg.show_help);
    }

    #[test]
    fn parse_scan_args_env_fallback_and_cli_override() {
        let env_map = |k: &str| match k {
            "APEX_SERVER_URL" => Some("http://ci-apex:9000/".to_string()),
            "APEX_API_TOKEN" => Some("env-jwt-123".to_string()),
            _ => None,
        };

        let from_env =
            parse_scan_args_with_env(&s(&["scan", "--repo", "./src"]), env_map).expect("env fallback");
        assert_eq!(from_env.server, "http://ci-apex:9000");
        assert_eq!(
            from_env.token.as_ref().map(SecretToken::as_str),
            Some("env-jwt-123")
        );
        assert_eq!(from_env.repo.as_deref(), Some("./src"));
        assert_eq!(from_env.target, None);
        assert_eq!(from_env.format, ExportFormat::Sarif);
        assert_eq!(from_env.fail_on, FailOnThreshold::High);
        assert_eq!(from_env.timeout_secs, 1800);
        assert_eq!(from_env.poll_interval_secs, 5);
        assert!(!from_env.turbo);

        let overridden = parse_scan_args_with_env(
            &s(&[
                "scan",
                "--server=https://override.local:8787",
                "--token=cli-jwt-456",
                "--target=10.0.0.5",
            ]),
            env_map,
        )
        .expect("cli overrides env");
        assert_eq!(overridden.server, "https://override.local:8787");
        assert_eq!(
            overridden.token.as_ref().map(SecretToken::as_str),
            Some("cli-jwt-456")
        );
    }

    #[test]
    fn parse_scan_args_help_and_validation_errors() {
        let help = parse_scan_args_with_env(&s(&["scan", "--help"]), no_env).expect("help");
        assert!(help.show_help);

        let short_help = parse_scan_args_with_env(&s(&["scan", "-h"]), no_env).expect("-h");
        assert!(short_help.show_help);

        assert!(parse_scan_args_with_env(&s(&["scan"]), no_env).is_err());
        assert!(parse_scan_args_with_env(&s(&["scan", "--unknown"]), no_env).is_err());
        assert!(
            parse_scan_args_with_env(&s(&["scan", "--target", "example.com", "--format", "xml"]), no_env)
                .is_err()
        );
        assert!(
            parse_scan_args_with_env(
                &s(&["scan", "--target", "example.com", "--fail-on", "urgent"]),
                no_env
            )
            .is_err()
        );
        assert!(
            parse_scan_args_with_env(&s(&["scan", "--target", "example.com", "--timeout", "0"]), no_env)
                .is_err()
        );
        assert!(
            parse_scan_args_with_env(
                &s(&["scan", "--target", "example.com", "--poll-interval", "0"]),
                no_env
            )
            .is_err()
        );
        assert!(
            parse_scan_args_with_env(
                &s(&["scan", "--target", "example.com", "--server", "ftp://bad:21"]),
                no_env
            )
            .is_err()
        );
        assert!(
            parse_scan_args_with_env(
                &s(&["scan", "--target", "example.com", "--token", ""]),
                no_env
            )
            .is_err()
        );
    }

    #[test]
    fn format_mapping_matches_server_api() {
        assert_eq!(ExportFormat::Sarif.api_format(), "sarif");
        assert_eq!(ExportFormat::Json.api_format(), "json");
        assert_eq!(ExportFormat::Md.api_format(), "md-single");
        assert_eq!(ExportFormat::Csv.api_format(), "csv");
        assert_eq!(ExportFormat::parse("SARIF").unwrap(), ExportFormat::Sarif);
        assert_eq!(ExportFormat::parse("Md").unwrap(), ExportFormat::Md);
    }

    #[test]
    fn severity_ordering_and_threshold_evaluation() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Info);

        let sample = vec![Severity::Info, Severity::Low, Severity::Medium, Severity::High];
        assert_eq!(FailOnThreshold::Critical.count_breaching(&sample), 0);
        assert_eq!(FailOnThreshold::High.count_breaching(&sample), 1);
        assert_eq!(FailOnThreshold::Medium.count_breaching(&sample), 2);
        assert_eq!(FailOnThreshold::Low.count_breaching(&sample), 3);
        assert_eq!(FailOnThreshold::None.count_breaching(&sample), 0);

        let with_crit = vec![Severity::Critical, Severity::Low];
        assert_eq!(FailOnThreshold::Critical.count_breaching(&with_crit), 1);
        assert_eq!(FailOnThreshold::High.count_breaching(&with_crit), 1);
    }

    #[test]
    fn parse_json_and_sarif_severities() {
        let json_payload = br#"[
            {"id":"1","severity":"critical","name":"RCE"},
            {"id":"2","severity":"HIGH","name":"SQLi"},
            {"id":"3","severity":"medium","name":"CSRF"},
            {"id":"4","severity":"low","name":"Verbose header"},
            {"id":"5","severity":"info","name":"Tech fingerprint"}
        ]"#;
        let json_sevs = parse_json_findings_severities(json_payload).expect("json severities");
        assert_eq!(
            json_sevs,
            vec![
                Severity::Critical,
                Severity::High,
                Severity::Medium,
                Severity::Low,
                Severity::Info,
            ]
        );

        let sarif_payload = br#"{
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "APEX",
                        "rules": [
                            {"id": "sqli", "defaultConfiguration": {"level": "error"}, "properties": {"security-severity": "9.8"}},
                            {"id": "xss", "defaultConfiguration": {"level": "warning"}}
                        ]
                    }
                },
                "results": [
                    {"ruleId": "sqli", "level": "error", "properties": {"severity": "critical"}},
                    {"ruleId": "ssrf", "level": "error", "properties": {"security-severity": "7.5"}},
                    {"ruleId": "xss"},
                    {"ruleId": "cookie", "level": "note"},
                    {"ruleId": "banner", "level": "none"}
                ]
            }]
        }"#;
        let sarif_sevs = parse_sarif_severities(sarif_payload).expect("sarif severities");
        assert_eq!(
            sarif_sevs,
            vec![
                Severity::Critical,
                Severity::High,
                Severity::Medium,
                Severity::Low,
                Severity::Info,
            ]
        );
    }

    #[test]
    fn json_to_sarif_conversion_preserves_severities_and_assets() {
        let json_payload = br#"[
            {
                "id": "12",
                "vulnclass": "ssrf",
                "name": "Server-Side Request Forgery",
                "severity": "critical",
                "status": "confirmed",
                "summary": "Metadata endpoint reachable",
                "assets": [{"id": "4", "type": "url", "label": "https://api.example.com/proxy"}]
            }
        ]"#;
        let sarif_bytes = json_findings_to_sarif(json_payload, 42).expect("convert to sarif");
        let sevs = parse_sarif_severities(&sarif_bytes).expect("reparse sarif");
        assert_eq!(sevs, vec![Severity::Critical]);
        let doc: Value = serde_json::from_slice(&sarif_bytes).expect("valid json");
        assert_eq!(doc["version"], "2.1.0");
        assert_eq!(
            doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "https://api.example.com/proxy"
        );
    }

    #[test]
    fn token_is_redacted_in_debug_display_and_errors() {
        let secret = "eyJhbGciOiJIUzI1NiJ9.super-secret-jwt.sig";
        let tok = SecretToken::new(secret);
        assert!(!format!("{tok:?}").contains(secret));
        assert!(!format!("{tok}").contains(secret));

        let args = parse_scan_args_with_env(
            &s(&[
                "scan",
                "--token",
                secret,
                "--target",
                "https://example.com",
            ]),
            no_env,
        )
        .expect("args");
        let debug_args = format!("{args:?}");
        assert!(!debug_args.contains(secret));
        assert!(debug_args.contains("[REDACTED]"));

        let err_msg = extract_api_error(
            StatusCode::UNAUTHORIZED,
            &format!(r#"{{"error":"bad token {secret}"}}"#),
            Some(&tok),
        );
        assert!(!err_msg.contains(secret));
        assert!(err_msg.contains("[REDACTED]"));

        let masked = redact_url_userinfo("https://alice:s3cr3t@apex.internal:8443/");
        assert!(!masked.contains("s3cr3t"));
        assert!(!masked.contains("alice"));
    }

    #[test]
    fn generated_task_request_passes_server_goal_gate() {
        for case in [
            s(&["scan", "--target", "https://example.com"]),
            s(&["scan", "--target", "example.com", "--goal", "Check SQLi"]),
            s(&["scan", "--target", "10.0.0.8"]),
            s(&["scan", "--repo", "/workspace/service"]),
            s(&["scan", "--repo", "."]),
            s(&[
                "scan",
                "--target",
                "localhost:3000",
                "--repo",
                "./backend",
                "--turbo",
            ]),
        ] {
            let args = parse_scan_args_with_env(&case, no_env).expect("parse case");
            let req = build_task_request(&args);
            assert!(
                !req.description.trim().is_empty(),
                "description empty for {case:?}"
            );
            assert_eq!(
                apex_server::goal_gate::goal_gate_check(&req.goal),
                Ok(()),
                "goal_gate_check failed for {case:?}: goal={:?}",
                req.goal
            );
        }
    }

    #[derive(Clone)]
    struct MockState {
        expected_token: String,
        polls_before_done: usize,
        poll_count: Arc<Mutex<usize>>,
        terminal_status: String,
        support_native_sarif: bool,
        findings_json: Value,
    }

    async fn start_mock_server(state: MockState) -> (String, tokio::task::JoinHandle<()>) {
        let shared = Arc::new(state);
        let app = Router::new()
            .route(
                "/api/tasks",
                post(
                    |State(st): State<Arc<MockState>>,
                     headers: AxumHeaderMap,
                     Json(body): Json<Value>| async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != format!("Bearer {}", st.expected_token) {
                            return (
                                AxumStatusCode::UNAUTHORIZED,
                                Json(json!({"error": "Unauthorized"})),
                            );
                        }
                        if body
                            .get("description")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .is_empty()
                        {
                            return (
                                AxumStatusCode::BAD_REQUEST,
                                Json(json!({"error": "description is required"})),
                            );
                        }
                        (
                            AxumStatusCode::CREATED,
                            Json(json!({
                                "id": 101,
                                "status": "running",
                                "paused": false,
                                "queued": false
                            })),
                        )
                    },
                ),
            )
            .route(
                "/api/tasks/{id}",
                get(
                    |State(st): State<Arc<MockState>>,
                     AxumPath(id): AxumPath<i64>,
                     headers: AxumHeaderMap| async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != format!("Bearer {}", st.expected_token) {
                            return (
                                AxumStatusCode::UNAUTHORIZED,
                                Json(json!({"error": "Unauthorized"})),
                            );
                        }
                        let mut guard = st.poll_count.lock().unwrap();
                        *guard += 1;
                        let status = if *guard >= st.polls_before_done {
                            st.terminal_status.clone()
                        } else {
                            "running".to_string()
                        };
                        (
                            AxumStatusCode::OK,
                            Json(json!({
                                "id": id,
                                "status": status,
                                "paused": status == "paused",
                                "queued": false
                            })),
                        )
                    },
                ),
            )
            .route(
                "/api/exploration/findings/export",
                get(
                    |State(st): State<Arc<MockState>>,
                     Query(q): Query<HashMap<String, String>>,
                     headers: AxumHeaderMap| async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != format!("Bearer {}", st.expected_token) {
                            return (
                                AxumStatusCode::UNAUTHORIZED,
                                Json(json!({"error": "Unauthorized"})),
                            )
                            .into_response();
                        }
                        assert_eq!(q.get("task_id").map(String::as_str), Some("101"));
                        match q.get("format").map(String::as_str) {
                            Some("json") => {
                                (AxumStatusCode::OK, Json(st.findings_json.clone())).into_response()
                            }
                            Some("md-single") => {
                                (AxumStatusCode::OK, "# Findings Report\n".to_string())
                                    .into_response()
                            }
                            Some("csv") => {
                                (AxumStatusCode::OK, "id,severity\n1,high\n".to_string())
                                    .into_response()
                            }
                            Some("sarif") if st.support_native_sarif => (
                                AxumStatusCode::OK,
                                Json(json!({
                                    "version": "2.1.0",
                                    "runs": [{
                                        "tool": {"driver": {"name": "APEX"}},
                                        "results": [{
                                            "ruleId": "sqli",
                                            "level": "error",
                                            "properties": {"severity": "high"}
                                        }]
                                    }]
                                })),
                            )
                                .into_response(),
                            Some("sarif") => (
                                AxumStatusCode::BAD_REQUEST,
                                Json(json!({"error": "bad format: sarif"})),
                            )
                                .into_response(),
                            other => (
                                AxumStatusCode::BAD_REQUEST,
                                Json(json!({"error": format!("bad format: {}", other.unwrap_or(""))})),
                            )
                                .into_response(),
                        }
                    },
                ),
            )
            .with_state(shared);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), handle)
    }

    #[tokio::test]
    async fn execute_scan_exit_codes_for_threshold_pass_breach_and_auth_error() {
        let dir = tempfile::tempdir().unwrap();
        let out_file = dir.path().join("report.sarif");

        let (server_url, handle) = start_mock_server(MockState {
            expected_token: "good-token".to_string(),
            polls_before_done: 2,
            poll_count: Arc::new(Mutex::new(0)),
            terminal_status: "done".to_string(),
            support_native_sarif: false,
            findings_json: json!([
                {"id": "1", "vulnclass": "xss", "name": "XSS", "severity": "high", "status": "confirmed"}
            ]),
        })
        .await;

        // 1. Threshold breached (`high` >= `--fail-on high`) -> exit code 2, SARIF written.
        let breach_args = parse_scan_args_with_env(
            &s(&[
                "scan",
                "--server",
                &server_url,
                "--token",
                "good-token",
                "--target",
                "https://target.test",
                "--format",
                "sarif",
                "--output",
                out_file.to_str().unwrap(),
                "--fail-on",
                "high",
                "--poll-interval",
                "1",
                "--turbo",
            ]),
            no_env,
        )
        .unwrap();
        assert_eq!(execute_scan(&breach_args).await, ExitCode::from(EXIT_THRESHOLD_BREACHED));
        let written = fs::read(&out_file).unwrap();
        assert_eq!(parse_sarif_severities(&written).unwrap(), vec![Severity::High]);

        // 2. Threshold not breached (`high` < `--fail-on critical`) -> exit code 0.
        let pass_args = ScanArgs {
            fail_on: FailOnThreshold::Critical,
            ..breach_args.clone()
        };
        assert_eq!(execute_scan(&pass_args).await, ExitCode::from(EXIT_OK));

        // 3. Invalid token -> exit code 1.
        let auth_fail_args = ScanArgs {
            token: Some(SecretToken::new("wrong-token")),
            ..breach_args
        };
        assert_eq!(execute_scan(&auth_fail_args).await, ExitCode::from(EXIT_ERROR));

        handle.abort();
    }

    #[tokio::test]
    async fn execute_scan_supports_native_sarif_md_export_and_terminal_failures() {
        let dir = tempfile::tempdir().unwrap();
        let md_file = dir.path().join("report.md");

        let (server_url, handle) = start_mock_server(MockState {
            expected_token: "tok".to_string(),
            polls_before_done: 1,
            poll_count: Arc::new(Mutex::new(0)),
            terminal_status: "completed".to_string(),
            support_native_sarif: true,
            findings_json: json!([
                {"id": "2", "vulnclass": "idor", "severity": "medium"}
            ]),
        })
        .await;

        // Native SARIF endpoint with high finding vs --fail-on high -> exit code 2.
        let native_sarif_args = parse_scan_args_with_env(
            &s(&[
                "scan",
                "--server",
                &server_url,
                "--token",
                "tok",
                "--target",
                "https://target.test",
                "--format",
                "sarif",
                "--output",
                dir.path().join("native.sarif").to_str().unwrap(),
                "--poll-interval",
                "1",
            ]),
            no_env,
        )
        .unwrap();
        assert_eq!(
            execute_scan(&native_sarif_args).await,
            ExitCode::from(EXIT_THRESHOLD_BREACHED)
        );

        // Markdown export (`md` -> `md-single`) + JSON threshold check (`medium` < `high` -> exit 0).
        let md_args = parse_scan_args_with_env(
            &s(&[
                "scan",
                "--server",
                &server_url,
                "--token",
                "tok",
                "--target",
                "https://target.test",
                "--format",
                "md",
                "--output",
                md_file.to_str().unwrap(),
                "--fail-on",
                "high",
                "--poll-interval",
                "1",
            ]),
            no_env,
        )
        .unwrap();
        assert_eq!(execute_scan(&md_args).await, ExitCode::from(EXIT_OK));
        assert_eq!(fs::read_to_string(&md_file).unwrap(), "# Findings Report\n");

        handle.abort();

        // Paused task terminates polling with exit code 1.
        let (paused_url, paused_handle) = start_mock_server(MockState {
            expected_token: "tok".to_string(),
            polls_before_done: 1,
            poll_count: Arc::new(Mutex::new(0)),
            terminal_status: "paused".to_string(),
            support_native_sarif: true,
            findings_json: json!([]),
        })
        .await;
        let paused_args = ScanArgs {
            server: paused_url,
            ..md_args
        };
        assert_eq!(execute_scan(&paused_args).await, ExitCode::from(EXIT_ERROR));
        paused_handle.abort();
    }
}

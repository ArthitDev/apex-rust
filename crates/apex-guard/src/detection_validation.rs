//! Detection Validation & SIEM Connector Import (C05):
//! - Authorized validation plans (owner, window, asset_scope, stop_conditions)
//! - Two-person or single-admin approval before execution
//! - Connector parsers for CSV, JSONL, and Syslog (RFC 5424 / RFC 3164)
//!   returning line-numbered parse errors instead of dropping malformed rows
//! - Detection rate, false-positive rate, missed cases, average alert latency,
//!   and evidence completeness — always reported with their denominators

use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{LazyLock, RwLock};
use uuid::Uuid;

static RE_SYSLOG_5424: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^<(\d{1,3})>(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$").unwrap()
});
static RE_SYSLOG_3164: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^<(\d{1,3})>([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\s]+)(?:\[\d+\])?:\s*(.*)$").unwrap()
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanStatus {
    Draft,
    Approved,
    Running,
    Completed,
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorFormat {
    Csv,
    Jsonl,
    Syslog,
}

impl ConnectorFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "csv" => Some(Self::Csv),
            "jsonl" | "ndjson" => Some(Self::Jsonl),
            "syslog" => Some(Self::Syslog),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorParseError {
    pub line_number: usize,
    pub reason: String,
    pub raw_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedDetectionEvent {
    pub event_id: String,
    pub case_id: String,
    pub detected: bool,
    pub false_positive: bool,
    pub latency_ms: Option<u64>,
    pub evidence_complete: bool,
    pub rule_name: String,
    pub message: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ValidationMetrics {
    pub expected_cases: usize,
    pub detected_cases: usize,
    pub missed_cases: usize,
    pub benign_cases: usize,
    pub false_positives: usize,
    pub detection_rate: f64,
    pub false_positive_rate: f64,
    pub avg_alert_latency_ms: f64,
    pub latency_samples: usize,
    pub evidence_complete_cases: usize,
    pub evidence_completeness_rate: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationPlan {
    pub id: String,
    pub title: String,
    pub owner: String,
    pub window_start: String,
    pub window_end: String,
    pub asset_scope: Vec<String>,
    pub stop_conditions: String,
    pub expected_cases: usize,
    pub benign_cases: usize,
    pub status: PlanStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_approver: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stop_reason: String,
    pub events: Vec<ImportedDetectionEvent>,
    pub parse_errors: Vec<ConnectorParseError>,
    pub metrics: ValidationMetrics,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn preview(s: &str) -> String {
    s.chars().take(200).collect()
}

fn parse_boolish(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "y" => Some(true),
        "false" | "0" | "no" | "n" | "" => Some(false),
        _ => None,
    }
}

/// Parses CSV, JSONL, or Syslog (RFC 5424 / RFC 3164) connector exports into
/// typed events, recording line-numbered errors for any unreadable row.
pub fn parse_connector_export(
    format: ConnectorFormat,
    raw_text: &str,
) -> (Vec<ImportedDetectionEvent>, Vec<ConnectorParseError>) {
    let mut events = Vec::new();
    let mut errors = Vec::new();

    match format {
        ConnectorFormat::Csv => {
            let mut lines = raw_text.lines().enumerate();
            let Some((_, header_line)) = lines.next() else {
                errors.push(ConnectorParseError {
                    line_number: 1,
                    reason: "empty CSV input".into(),
                    raw_preview: String::new(),
                });
                return (events, errors);
            };
            let headers: Vec<String> = header_line
                .split(',')
                .map(|h| h.trim().to_ascii_lowercase())
                .collect();
            let col = |name: &str| headers.iter().position(|h| h == name);

            for (idx, line) in lines {
                let line_no = idx + 1;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let cols: Vec<&str> = trimmed.split(',').map(|c| c.trim()).collect();
                if cols.len() != headers.len() {
                    errors.push(ConnectorParseError {
                        line_number: line_no,
                        reason: format!("expected {} CSV columns, got {}", headers.len(), cols.len()),
                        raw_preview: preview(trimmed),
                    });
                    continue;
                }
                let get = |name: &str| col(name).and_then(|i| cols.get(i).copied()).unwrap_or("");
                let detected = match parse_boolish(get("detected")) {
                    Some(b) => b,
                    None => {
                        errors.push(ConnectorParseError {
                            line_number: line_no,
                            reason: "invalid boolean in 'detected' column".into(),
                            raw_preview: preview(trimmed),
                        });
                        continue;
                    }
                };
                let false_positive = parse_boolish(get("false_positive")).unwrap_or(false);
                let evidence_complete = parse_boolish(get("evidence_complete")).unwrap_or(true);
                let latency_ms = {
                    let l = get("latency_ms");
                    if l.is_empty() {
                        None
                    } else {
                        match l.parse::<u64>() {
                            Ok(n) => Some(n),
                            Err(_) => {
                                errors.push(ConnectorParseError {
                                    line_number: line_no,
                                    reason: "invalid integer in 'latency_ms' column".into(),
                                    raw_preview: preview(trimmed),
                                });
                                continue;
                            }
                        }
                    }
                };
                events.push(ImportedDetectionEvent {
                    event_id: if get("event_id").is_empty() {
                        Uuid::new_v4().to_string()
                    } else {
                        get("event_id").to_string()
                    },
                    case_id: get("case_id").to_string(),
                    detected,
                    false_positive,
                    latency_ms,
                    evidence_complete,
                    rule_name: get("rule_name").to_string(),
                    message: get("message").to_string(),
                    timestamp: get("timestamp").to_string(),
                });
            }
        }
        ConnectorFormat::Jsonl => {
            for (idx, line) in raw_text.lines().enumerate() {
                let line_no = idx + 1;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let val: Value = match serde_json::from_str::<Value>(trimmed) {
                    Ok(v) if v.is_object() => v,
                    Ok(_) => {
                        errors.push(ConnectorParseError {
                            line_number: line_no,
                            reason: "JSONL line must be a JSON object".into(),
                            raw_preview: preview(trimmed),
                        });
                        continue;
                    }
                    Err(e) => {
                        errors.push(ConnectorParseError {
                            line_number: line_no,
                            reason: format!("invalid JSON: {e}"),
                            raw_preview: preview(trimmed),
                        });
                        continue;
                    }
                };
                events.push(ImportedDetectionEvent {
                    event_id: val
                        .get("event_id")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| Uuid::new_v4().to_string()),
                    case_id: val
                        .get("case_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    detected: val.get("detected").and_then(|v| v.as_bool()).unwrap_or(true),
                    false_positive: val
                        .get("false_positive")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    latency_ms: val.get("latency_ms").and_then(|v| v.as_u64()),
                    evidence_complete: val
                        .get("evidence_complete")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true),
                    rule_name: val
                        .get("rule_name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    message: val
                        .get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    timestamp: val
                        .get("timestamp")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                });
            }
        }
        ConnectorFormat::Syslog => {
            for (idx, line) in raw_text.lines().enumerate() {
                let line_no = idx + 1;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(caps) = RE_SYSLOG_5424.captures(trimmed) {
                    let ts = caps[3].to_string();
                    let app = caps[5].to_string();
                    let msgid = caps[7].to_string();
                    let msg = caps[8].trim().to_string();
                    let fp = msg.to_ascii_lowercase().contains("false_positive=true");
                    let detected = !msg.to_ascii_lowercase().contains("detected=false");
                    events.push(ImportedDetectionEvent {
                        event_id: if msgid == "-" {
                            Uuid::new_v4().to_string()
                        } else {
                            msgid
                        },
                        case_id: String::new(),
                        detected,
                        false_positive: fp,
                        latency_ms: None,
                        evidence_complete: !msg.is_empty(),
                        rule_name: app,
                        message: msg,
                        timestamp: ts,
                    });
                } else if let Some(caps) = RE_SYSLOG_3164.captures(trimmed) {
                    let ts = caps[2].to_string();
                    let tag = caps[4].to_string();
                    let msg = caps[5].trim().to_string();
                    let fp = msg.to_ascii_lowercase().contains("false_positive=true");
                    let detected = !msg.to_ascii_lowercase().contains("detected=false");
                    events.push(ImportedDetectionEvent {
                        event_id: Uuid::new_v4().to_string(),
                        case_id: String::new(),
                        detected,
                        false_positive: fp,
                        latency_ms: None,
                        evidence_complete: !msg.is_empty(),
                        rule_name: tag,
                        message: msg,
                        timestamp: ts,
                    });
                } else {
                    errors.push(ConnectorParseError {
                        line_number: line_no,
                        reason: "unrecognized Syslog format (expected RFC 5424 or RFC 3164)".into(),
                        raw_preview: preview(trimmed),
                    });
                }
            }
        }
    }

    (events, errors)
}

pub fn compute_metrics(
    expected_cases: usize,
    benign_cases: usize,
    events: &[ImportedDetectionEvent],
) -> ValidationMetrics {
    let detected_cases = events.iter().filter(|e| e.detected && !e.false_positive).count();
    let false_positives = events.iter().filter(|e| e.false_positive).count();
    let missed_cases = expected_cases.saturating_sub(detected_cases);
    let detection_rate = if expected_cases > 0 {
        detected_cases as f64 / expected_cases as f64
    } else {
        0.0
    };
    let false_positive_rate = if benign_cases > 0 {
        false_positives as f64 / benign_cases as f64
    } else {
        0.0
    };
    let latencies: Vec<u64> = events.iter().filter_map(|e| e.latency_ms).collect();
    let latency_samples = latencies.len();
    let avg_alert_latency_ms = if latency_samples > 0 {
        latencies.iter().sum::<u64>() as f64 / latency_samples as f64
    } else {
        0.0
    };
    let evidence_complete_cases = events
        .iter()
        .filter(|e| e.detected && !e.false_positive && e.evidence_complete)
        .count();
    let evidence_completeness_rate = if detected_cases > 0 {
        evidence_complete_cases as f64 / detected_cases as f64
    } else {
        0.0
    };

    ValidationMetrics {
        expected_cases,
        detected_cases,
        missed_cases,
        benign_cases,
        false_positives,
        detection_rate,
        false_positive_rate,
        avg_alert_latency_ms,
        latency_samples,
        evidence_complete_cases,
        evidence_completeness_rate,
    }
}

#[derive(Default)]
pub struct DetectionValidationStore {
    plans: RwLock<HashMap<String, ValidationPlan>>,
}

impl DetectionValidationStore {
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_plan(
        &self,
        title: String,
        owner: String,
        window_start: String,
        window_end: String,
        asset_scope: Vec<String>,
        stop_conditions: String,
        expected_cases: usize,
        benign_cases: usize,
    ) -> Result<ValidationPlan, String> {
        if title.trim().is_empty()
            || owner.trim().is_empty()
            || window_start.trim().is_empty()
            || window_end.trim().is_empty()
            || asset_scope.is_empty()
            || stop_conditions.trim().is_empty()
        {
            return Err("validation plan requires title, owner, window, asset_scope, and stop_conditions".into());
        }
        let now = Utc::now();
        let plan = ValidationPlan {
            id: Uuid::new_v4().to_string(),
            title: title.trim().to_string(),
            owner: owner.trim().to_string(),
            window_start: window_start.trim().to_string(),
            window_end: window_end.trim().to_string(),
            asset_scope,
            stop_conditions: stop_conditions.trim().to_string(),
            expected_cases: expected_cases.max(1),
            benign_cases,
            status: PlanStatus::Draft,
            approved_by: None,
            second_approver: None,
            stop_reason: String::new(),
            events: Vec::new(),
            parse_errors: Vec::new(),
            metrics: compute_metrics(expected_cases.max(1), benign_cases, &[]),
            created_at: now,
            updated_at: now,
        };
        self.plans
            .write()
            .unwrap()
            .insert(plan.id.clone(), plan.clone());
        Ok(plan)
    }

    pub fn list_plans(&self) -> Vec<ValidationPlan> {
        let mut out: Vec<_> = self.plans.read().unwrap().values().cloned().collect();
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        out
    }

    pub fn approve_plan(
        &self,
        plan_id: &str,
        approver: &str,
        require_two_person: bool,
    ) -> Result<ValidationPlan, String> {
        let mut g = self.plans.write().unwrap();
        let plan = g
            .get_mut(plan_id)
            .ok_or_else(|| "validation plan not found".to_string())?;
        if plan.owner.eq_ignore_ascii_case(approver) && require_two_person {
            return Err("plan owner cannot approve their own validation plan in two-person mode".into());
        }
        if !require_two_person {
            plan.approved_by = Some(approver.to_string());
            plan.status = PlanStatus::Approved;
            plan.updated_at = Utc::now();
            return Ok(plan.clone());
        }
        match &plan.approved_by {
            None => {
                plan.approved_by = Some(approver.to_string());
            }
            Some(first) if first.eq_ignore_ascii_case(approver) => {
                return Err("second approver must be a different account".into());
            }
            Some(_) => {
                plan.second_approver = Some(approver.to_string());
                plan.status = PlanStatus::Approved;
            }
        }
        plan.updated_at = Utc::now();
        Ok(plan.clone())
    }

    pub fn import_results(
        &self,
        plan_id: &str,
        format: ConnectorFormat,
        raw_text: &str,
    ) -> Result<ValidationPlan, String> {
        let mut g = self.plans.write().unwrap();
        let plan = g
            .get_mut(plan_id)
            .ok_or_else(|| "validation plan not found".to_string())?;
        if plan.status != PlanStatus::Approved && plan.status != PlanStatus::Running && plan.status != PlanStatus::Completed {
            return Err("validation plan must be approved before importing results".into());
        }
        let (events, errors) = parse_connector_export(format, raw_text);
        plan.events.extend(events);
        plan.parse_errors.extend(errors);
        plan.metrics = compute_metrics(plan.expected_cases, plan.benign_cases, &plan.events);
        plan.status = PlanStatus::Completed;
        plan.updated_at = Utc::now();
        Ok(plan.clone())
    }

    pub fn stop_plan(&self, plan_id: &str, reason: &str) -> Result<ValidationPlan, String> {
        let mut g = self.plans.write().unwrap();
        let plan = g
            .get_mut(plan_id)
            .ok_or_else(|| "validation plan not found".to_string())?;
        if reason.trim().is_empty() {
            return Err("stop_reason is required".into());
        }
        plan.status = PlanStatus::Stopped;
        plan.stop_reason = reason.trim().to_string();
        plan.updated_at = Utc::now();
        Ok(plan.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connector_parsers_keep_errors_and_compute_denominators() {
        let csv = "timestamp,event_id,case_id,detected,false_positive,latency_ms,evidence_complete,rule_name,message\n\
                   2026-12-14T00:00:00Z,e1,c1,true,false,120,true,sigma-1,hit\n\
                   2026-12-14T00:01:00Z,e2,c2,true,true,80,false,sigma-1,fp\n\
                   bad,row\n";
        let (events, errs) = parse_connector_export(ConnectorFormat::Csv, csv);
        assert_eq!(events.len(), 2);
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].line_number, 4);

        let metrics = compute_metrics(2, 5, &events);
        assert_eq!(metrics.detected_cases, 1);
        assert_eq!(metrics.missed_cases, 1);
        assert_eq!(metrics.false_positives, 1);
        assert!((metrics.detection_rate - 0.5).abs() < 1e-6);
        assert!((metrics.false_positive_rate - 0.2).abs() < 1e-6);
        assert!((metrics.avg_alert_latency_ms - 100.0).abs() < 1e-6);
    }

    #[test]
    fn syslog_rfc5424_and_rfc3164_parse_cleanly() {
        let logs = "<34>1 2026-12-14T01:02:03Z host1 apex-sensor 123 ID47 - matched c2 beacon\n\
                    <13>Dec 14 01:02:04 host1 suricata[99]: alert false_positive=true\n\
                    not a syslog line\n";
        let (events, errs) = parse_connector_export(ConnectorFormat::Syslog, logs);
        assert_eq!(events.len(), 2);
        assert!(!events[0].false_positive);
        assert!(events[1].false_positive);
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].line_number, 3);
    }
}

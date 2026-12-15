//! Semantic Memory REST API handlers.
//!
//! Axum route registrations to wire into `crates/apex-server/src/router.rs`
//! (all authenticated; import `memory` from `crate::handlers`):
//!
//! ```ignore
//! api = reg!(api, "/api/memory/search", get(memory::search_memory), Perm::Authenticated, "GET /api/memory/search");
//! api = reg!(api, "/api/memory/stats", get(memory::get_memory_stats), Perm::Authenticated, "GET /api/memory/stats");
//! api = reg!(api, "/api/memory/index-task/{id}", post(memory::index_task_memory), Perm::Authenticated, "POST /api/memory/index-task/{id}");
//! api = reg!(api, "/api/memory/{id}", delete(memory::delete_memory_entry), Perm::Authenticated, "DELETE /api/memory/{id}");
//! ```
//!
//! Route ordering matters: register the static `/api/memory/search` and
//! `/api/memory/stats` routes before the `/api/memory/{id}` parameter route.

use std::collections::HashSet;
use std::sync::Arc;

use apex_agent::semantic_memory::{Embedder, LocalHashEmbedder};
use apex_db::DbError;
use apex_db::findings::{DBFinding, FINDING_CONFIRMED, FindingFilter};
use apex_db::lessons::Lesson;
use apex_db::semantic_memory::{
    SemanticMemoryEntry, SemanticMemoryQuery, UpsertSemanticMemory, VALID_ENTRY_KINDS,
    valid_entry_kind,
};
use axum::Json;
use axum::extract::{Path, Query, State};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::warn;

use crate::Server;
use crate::error::{ApiError, ApiResult, ok_json};

pub const DEFAULT_MEMORY_SEARCH_LIMIT: i64 = 10;
pub const MIN_MEMORY_SEARCH_LIMIT: i64 = 1;
pub const MAX_MEMORY_SEARCH_LIMIT: i64 = 50;
pub const MAX_MEMORY_TECH_STACK_FILTERS: usize = 32;
pub const MAX_SEARCH_QUERY_CHARS: usize = 4000;
pub const MAX_TASK_MEMORY_FINDINGS: i64 = 200;
pub const MAX_TASK_MEMORY_LESSONS: i64 = 200;

const MAX_DISTILLED_TITLE_CHARS: usize = 200;
const MAX_DISTILLED_CONTENT_CHARS: usize = 4000;

/// Query parameters for `GET /api/memory/search`.
#[derive(Debug, Default, Deserialize)]
pub struct SearchMemoryQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub entry_kind: Option<String>,
    #[serde(default)]
    pub tech_stack: Option<String>,
    #[serde(default)]
    pub exclude_task_id: Option<String>,
    #[serde(default)]
    pub limit: Option<String>,
}

/// Parses the optional `limit` query parameter and clamps it to `1..=50`.
/// Missing, empty, or non-numeric values use the default of `10`.
pub fn parse_memory_limit(raw: Option<&str>) -> i64 {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => DEFAULT_MEMORY_SEARCH_LIMIT,
        Some(s) => match s.parse::<i64>() {
            Ok(n) => n.clamp(MIN_MEMORY_SEARCH_LIMIT, MAX_MEMORY_SEARCH_LIMIT),
            Err(_) => DEFAULT_MEMORY_SEARCH_LIMIT,
        },
    }
}

/// Validates and normalizes an optional `entry_kind` filter.
/// Empty values mean "all kinds"; unknown kinds return HTTP 400.
pub fn parse_entry_kind(raw: Option<&str>) -> ApiResult<Option<String>> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let normalized = trimmed.to_ascii_lowercase();
    if valid_entry_kind(&normalized) {
        Ok(Some(normalized))
    } else {
        Err(ApiError::bad_request(format!(
            "invalid entry_kind {:?}: expected one of {}",
            trimmed,
            VALID_ENTRY_KINDS.join(", ")
        )))
    }
}

/// Parses the optional comma-separated `tech_stack` query parameter into a
/// deduplicated, lowercase, bounded list of non-empty tokens.
pub fn parse_tech_stack(raw: Option<&str>) -> Vec<String> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for token in raw.split(',') {
        let cleaned = token.trim().to_ascii_lowercase();
        if cleaned.is_empty() {
            continue;
        }
        let bounded: String = cleaned.chars().take(64).collect();
        if seen.insert(bounded.clone()) {
            out.push(bounded);
            if out.len() >= MAX_MEMORY_TECH_STACK_FILTERS {
                break;
            }
        }
    }
    out
}

async fn embed_with_local(embedder: &LocalHashEmbedder, text: &str) -> ApiResult<Vec<f32>> {
    embedder
        .embed(text)
        .await
        .map_err(|err| ApiError::internal(format!("local embedding failed: {err}")))
}

fn map_memory_error(err: DbError, action: &str) -> ApiError {
    match err {
        DbError::InvalidArgument(msg) => ApiError::bad_request(msg),
        other => {
            warn!(err = %other, action, "[memory] semantic memory operation failed");
            ApiError::internal(format!("semantic memory {action} failed"))
        }
    }
}

fn collapse_whitespace(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn bounded_text(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    collapse_whitespace(raw).chars().take(max_chars).collect()
}

fn normalize_labels<I>(items: I) -> Vec<String>
where
    I: IntoIterator<Item = String>,
{
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        let cleaned = collapse_whitespace(&item).to_ascii_lowercase();
        if !cleaned.is_empty() && seen.insert(cleaned.clone()) {
            out.push(cleaned);
        }
    }
    out
}

const TECH_STACK_HINTS: &[(&str, &[&str])] = &[
    ("nextjs", &["next.js", "nextjs"]),
    ("react", &["react", "reactjs"]),
    ("nodejs", &["node", "nodejs", "express"]),
    ("php", &["php", "laravel", "wordpress", "drupal"]),
    ("python", &["python", "django", "flask", "fastapi"]),
    ("java", &["java", "spring", "springboot"]),
    ("golang", &["golang"]),
    ("rust", &["rust", "axum", "actix"]),
    ("dotnet", &[".net", "asp.net", "dotnet"]),
    ("postgresql", &["postgres", "postgresql"]),
    ("mysql", &["mysql", "mariadb"]),
    ("mongodb", &["mongodb", "mongo"]),
    ("redis", &["redis"]),
    ("graphql", &["graphql"]),
    ("nginx", &["nginx"]),
    ("apache", &["apache"]),
    ("kubernetes", &["kubernetes", "k8s"]),
    ("docker", &["docker"]),
];

fn contains_bounded_token(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack.match_indices(needle).any(|(idx, _)| {
        let before = haystack[..idx].chars().next_back();
        let after = haystack[idx + needle.len()..].chars().next();
        let is_boundary = |c: Option<char>| c.map_or(true, |ch| !ch.is_ascii_alphanumeric());
        is_boundary(before) && is_boundary(after)
    })
}

fn infer_tech_stack(text: &str) -> Vec<String> {
    let lowered = text.to_ascii_lowercase();
    let mut out = Vec::new();
    for (label, needles) in TECH_STACK_HINTS {
        if needles
            .iter()
            .any(|needle| contains_bounded_token(&lowered, needle))
        {
            out.push((*label).to_string());
        }
    }
    out
}

fn finding_confidence(severity: &str) -> f32 {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" => 1.0,
        "high" => 0.95,
        "medium" => 0.9,
        "low" => 0.85,
        _ => 0.8,
    }
}

fn lesson_confidence(kind: &str, support: i64) -> f32 {
    let base = match kind.trim().to_ascii_lowercase().as_str() {
        "positive" => 0.9,
        "caution" => 0.85,
        "negative" => 0.8,
        _ => 0.75,
    };
    let bonus = support.clamp(0, 5) as f32 * 0.02;
    (base + bonus).min(1.0)
}

fn finding_title(vuln_class: &str, name: &str, finding_id: i64) -> String {
    let title = match (vuln_class.is_empty(), name.is_empty()) {
        (false, false) => {
            if name
                .to_ascii_lowercase()
                .contains(&vuln_class.to_ascii_lowercase())
            {
                name.to_string()
            } else {
                format!("{vuln_class}: {name}")
            }
        }
        (false, true) => vuln_class.to_string(),
        (true, false) => name.to_string(),
        (true, true) => format!("Finding #{finding_id}"),
    };
    bounded_text(&title, MAX_DISTILLED_TITLE_CHARS)
}

async fn distill_finding(
    embedder: &LocalHashEmbedder,
    source_task_id: &str,
    finding: &DBFinding,
) -> ApiResult<UpsertSemanticMemory> {
    let vuln_class = bounded_text(&finding.vuln_class, 80);
    let name = bounded_text(&finding.name, 160);
    let title = finding_title(&vuln_class, &name, finding.id);
    let summary = bounded_text(&finding.summary, 1200);
    let evidence = bounded_text(&finding.evidence, 1600);
    let verification_note = bounded_text(&finding.verification_note, 500);

    let mut sections = Vec::new();
    if !summary.is_empty() {
        sections.push(format!("Summary: {summary}"));
    }
    if !evidence.is_empty() {
        sections.push(format!("Evidence: {evidence}"));
    }
    if !verification_note.is_empty() {
        sections.push(format!("Verification: {verification_note}"));
    }
    if sections.is_empty() {
        sections.push(format!(
            "Confirmed {} finding (severity={}) from task {}.",
            if vuln_class.is_empty() {
                "unspecified"
            } else {
                vuln_class.as_str()
            },
            finding.severity,
            source_task_id
        ));
    }
    let content = bounded_text(&sections.join(" "), MAX_DISTILLED_CONTENT_CHARS);
    let tags = normalize_labels([
        "finding".to_string(),
        finding.vuln_class.clone(),
        finding.severity.clone(),
        finding.status.clone(),
        finding.verification_status.clone(),
    ]);
    let tech_stack = infer_tech_stack(&format!("{title} {content}"));
    let embedding = embed_with_local(embedder, &format!("{title} {content}")).await?;
    let embedding_model = embedder.model_name().to_string();

    Ok(UpsertSemanticMemory {
        source_task_id: source_task_id.to_string(),
        entry_kind: "finding".to_string(),
        title,
        content,
        tags,
        tech_stack,
        embedding,
        embedding_model,
        confidence: finding_confidence(&finding.severity),
    })
}

async fn distill_lesson(
    embedder: &LocalHashEmbedder,
    source_task_id: &str,
    lesson: &Lesson,
) -> ApiResult<UpsertSemanticMemory> {
    let cue = bounded_text(&lesson.cue, 160);
    let title = if cue.is_empty() {
        format!("Lesson #{}", lesson.id)
    } else {
        bounded_text(&cue, MAX_DISTILLED_TITLE_CHARS)
    };
    let action = bounded_text(&lesson.action, 1400);
    let evidence = if lesson.evidence.is_empty() {
        String::new()
    } else {
        bounded_text(&lesson.evidence.join("; "), 1200)
    };

    let mut sections = vec![format!(
        "Lesson kind: {} (status={}, support={}).",
        lesson.kind, lesson.status, lesson.support
    )];
    if !action.is_empty() {
        sections.push(format!("Action: {action}"));
    }
    if !evidence.is_empty() {
        sections.push(format!("Evidence: {evidence}"));
    }
    let content = bounded_text(&sections.join(" "), MAX_DISTILLED_CONTENT_CHARS);
    let tags = normalize_labels([
        "lesson".to_string(),
        lesson.kind.clone(),
        lesson.status.clone(),
    ]);
    let tech_stack = infer_tech_stack(&format!("{title} {content}"));
    let embedding = embed_with_local(embedder, &format!("{title} {content}")).await?;
    let embedding_model = embedder.model_name().to_string();

    Ok(UpsertSemanticMemory {
        source_task_id: source_task_id.to_string(),
        entry_kind: "lesson".to_string(),
        title,
        content,
        tags,
        tech_stack,
        embedding,
        embedding_model,
        confidence: lesson_confidence(&lesson.kind, lesson.support),
    })
}

/// `GET /api/memory/search?q=&entry_kind=&tech_stack=&exclude_task_id=&limit=`
/// Searches cross-task semantic memory with hybrid vector + lexical ranking.
pub async fn search_memory(
    State(srv): State<Arc<Server>>,
    Query(q): Query<SearchMemoryQuery>,
) -> ApiResult<Json<Value>> {
    let query_text = q.q.as_deref().map(str::trim).unwrap_or("");
    if query_text.is_empty() {
        return Err(ApiError::bad_request("q is required"));
    }
    if query_text.chars().count() > MAX_SEARCH_QUERY_CHARS {
        return Err(ApiError::bad_request(format!(
            "q must be at most {MAX_SEARCH_QUERY_CHARS} characters"
        )));
    }

    let entry_kind = parse_entry_kind(q.entry_kind.as_deref())?;
    let tech_stack_any = parse_tech_stack(q.tech_stack.as_deref());
    let exclude_task_id = q
        .exclude_task_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let limit = parse_memory_limit(q.limit.as_deref());

    let embedder = LocalHashEmbedder::new();
    let query_embedding = embed_with_local(&embedder, query_text).await?;

    let req = SemanticMemoryQuery {
        query_text: query_text.to_string(),
        query_embedding,
        entry_kind,
        exclude_task_id,
        tech_stack_any,
        min_score: None,
        limit,
        ..Default::default()
    };

    let hits = srv
        .db()
        .semantic_memory()
        .search(&req)
        .await
        .map_err(|err| map_memory_error(err, "search"))?;

    ok_json(json!({
        "query": query_text,
        "limit": limit,
        "count": hits.len(),
        "hits": hits,
    }))
}

/// `POST /api/memory/index-task/{id}`
/// Distills a task's confirmed findings and non-withdrawn lessons into
/// semantic memory entries and returns the upserted records.
pub async fn index_task_memory(
    State(srv): State<Arc<Server>>,
    Path(task_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let trimmed = task_id.trim();
    let task_id_num: i64 = trimmed
        .parse::<i64>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or_else(|| ApiError::bad_request("invalid task id"))?;

    let _task = srv
        .db()
        .get_task(task_id_num)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;

    let source_task_id = task_id_num.to_string();
    let mut filter = FindingFilter::default();
    filter.task_id = source_task_id.clone();
    filter.status = FINDING_CONFIRMED.to_string();
    let findings = srv
        .db()
        .list_findings_filtered(filter, MAX_TASK_MEMORY_FINDINGS)
        .await?;
    let lessons = srv
        .db()
        .task_lessons(task_id_num, MAX_TASK_MEMORY_LESSONS)
        .await?;

    let embedder = LocalHashEmbedder::new();
    let store = srv.db().semantic_memory();
    let mut entries: Vec<SemanticMemoryEntry> = Vec::new();
    let mut indexed = 0usize;

    for finding in &findings {
        let input = distill_finding(&embedder, &source_task_id, finding).await?;
        let entry = store
            .upsert_entry(&input)
            .await
            .map_err(|err| map_memory_error(err, "upsert"))?;
        indexed += 1;
        entries.push(entry);
    }

    for lesson in lessons.iter().filter(|l| l.support > 0) {
        let input = distill_lesson(&embedder, &source_task_id, lesson).await?;
        let entry = store
            .upsert_entry(&input)
            .await
            .map_err(|err| map_memory_error(err, "upsert"))?;
        indexed += 1;
        entries.push(entry);
    }

    ok_json(json!({
        "task_id": source_task_id,
        "indexed": indexed,
        "entries": entries,
    }))
}

/// `GET /api/memory/stats`
/// Returns total entries, per-kind counts, distinct tasks, and embedding models.
pub async fn get_memory_stats(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let stats = srv
        .db()
        .semantic_memory()
        .stats()
        .await
        .map_err(|err| map_memory_error(err, "stats"))?;
    ok_json(stats)
}

/// `DELETE /api/memory/{id}`
/// Deletes a semantic memory entry by ID.
pub async fn delete_memory_entry(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if id <= 0 {
        return Err(ApiError::not_found("memory entry not found"));
    }
    let deleted = srv
        .db()
        .semantic_memory()
        .delete_entry(id)
        .await
        .map_err(|err| map_memory_error(err, "delete"))?;
    if !deleted {
        return Err(ApiError::not_found("memory entry not found"));
    }
    ok_json(json!({ "deleted": true, "id": id }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[test]
    fn parse_memory_limit_defaults_and_clamps_to_bounds() {
        assert_eq!(parse_memory_limit(None), DEFAULT_MEMORY_SEARCH_LIMIT);
        assert_eq!(parse_memory_limit(Some("")), DEFAULT_MEMORY_SEARCH_LIMIT);
        assert_eq!(parse_memory_limit(Some("   ")), DEFAULT_MEMORY_SEARCH_LIMIT);
        assert_eq!(parse_memory_limit(Some("abc")), DEFAULT_MEMORY_SEARCH_LIMIT);

        assert_eq!(parse_memory_limit(Some("0")), MIN_MEMORY_SEARCH_LIMIT);
        assert_eq!(parse_memory_limit(Some("-5")), MIN_MEMORY_SEARCH_LIMIT);
        assert_eq!(parse_memory_limit(Some("1")), 1);
        assert_eq!(parse_memory_limit(Some("25")), 25);
        assert_eq!(parse_memory_limit(Some("50")), MAX_MEMORY_SEARCH_LIMIT);
        assert_eq!(parse_memory_limit(Some("51")), MAX_MEMORY_SEARCH_LIMIT);
        assert_eq!(parse_memory_limit(Some("9999")), MAX_MEMORY_SEARCH_LIMIT);
    }

    #[test]
    fn parse_entry_kind_accepts_allowed_values_and_rejects_unknown() {
        assert_eq!(parse_entry_kind(None).unwrap(), None);
        assert_eq!(parse_entry_kind(Some("")).unwrap(), None);
        assert_eq!(parse_entry_kind(Some("   ")).unwrap(), None);

        for kind in ["lesson", "finding", "dreamer_batch", "technique"] {
            assert_eq!(parse_entry_kind(Some(kind)).unwrap().as_deref(), Some(kind));
        }
        assert_eq!(
            parse_entry_kind(Some("  FINDING ")).unwrap().as_deref(),
            Some("finding")
        );

        let err = parse_entry_kind(Some("bogus")).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(err.message.contains("invalid entry_kind"));
    }

    #[test]
    fn parse_tech_stack_splits_trims_dedupes_and_bounds() {
        assert!(parse_tech_stack(None).is_empty());
        assert!(parse_tech_stack(Some("")).is_empty());
        assert!(parse_tech_stack(Some(" , , ")).is_empty());

        assert_eq!(
            parse_tech_stack(Some(" Next.js, postgres , NODE, postgres,, ")),
            vec!["next.js", "postgres", "node"]
        );

        let many = (0..MAX_MEMORY_TECH_STACK_FILTERS + 10)
            .map(|i| format!("stack{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let parsed = parse_tech_stack(Some(&many));
        assert_eq!(parsed.len(), MAX_MEMORY_TECH_STACK_FILTERS);
        assert_eq!(parsed[0], "stack0");
        assert_eq!(
            parsed[MAX_MEMORY_TECH_STACK_FILTERS - 1],
            format!("stack{}", MAX_MEMORY_TECH_STACK_FILTERS - 1)
        );
    }

    #[test]
    fn tech_stack_inference_respects_word_boundaries() {
        assert_eq!(
            infer_tech_stack("SQL injection in JavaScript login on Next.js with PostgreSQL"),
            vec!["nextjs", "postgresql"]
        );
        assert_eq!(infer_tech_stack("plain text"), Vec::<String>::new());
    }

    #[tokio::test]
    async fn search_query_deserializes_all_parameters() {
        use axum::extract::FromRequestParts;
        use axum::http::Request;

        let req = Request::builder()
            .uri("/api/memory/search?q=ssrf&entry_kind=Finding&tech_stack=Next.js,postgres&exclude_task_id=7&limit=999")
            .body(())
            .unwrap();
        let (mut parts, _) = req.into_parts();
        let Query(q) = Query::<SearchMemoryQuery>::from_request_parts(&mut parts, &())
            .await
            .expect("memory search query should deserialize cleanly");

        assert_eq!(q.q.as_deref(), Some("ssrf"));
        assert_eq!(q.entry_kind.as_deref(), Some("Finding"));
        assert_eq!(q.tech_stack.as_deref(), Some("Next.js,postgres"));
        assert_eq!(q.exclude_task_id.as_deref(), Some("7"));
        assert_eq!(q.limit.as_deref(), Some("999"));
        assert_eq!(
            parse_memory_limit(q.limit.as_deref()),
            MAX_MEMORY_SEARCH_LIMIT
        );
    }
}

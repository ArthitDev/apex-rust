//! Cross-Task Semantic Memory persistence and hybrid scoring.
//!
//! Stores reusable lessons, findings, dreamer consolidations, and techniques in
//! PostgreSQL using standard `REAL[]` arrays for embeddings (compatible with
//! stock `postgres:16-alpine` without `pgvector`), paired with pure-Rust cosine
//! similarity, lexical overlap, and hybrid ranking.

use std::collections::{BTreeMap, HashSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::db::{DB, utf8_clean};
use crate::error::{DbError, Result};

pub const ENTRY_KIND_LESSON: &str = "lesson";
pub const ENTRY_KIND_FINDING: &str = "finding";
pub const ENTRY_KIND_DREAMER_BATCH: &str = "dreamer_batch";
pub const ENTRY_KIND_TECHNIQUE: &str = "technique";

pub const VALID_ENTRY_KINDS: &[&str] = &[
    ENTRY_KIND_LESSON,
    ENTRY_KIND_FINDING,
    ENTRY_KIND_DREAMER_BATCH,
    ENTRY_KIND_TECHNIQUE,
];

pub const DEFAULT_SEARCH_LIMIT: i64 = 10;
pub const MAX_SEARCH_LIMIT: i64 = 100;
pub const DEFAULT_CANDIDATE_LIMIT: i64 = 500;
pub const MAX_CANDIDATE_LIMIT: i64 = 2000;
pub const DEFAULT_LIST_LIMIT: i64 = 50;
pub const MAX_LIST_LIMIT: i64 = 500;

pub fn valid_entry_kind(kind: &str) -> bool {
    VALID_ENTRY_KINDS.contains(&kind)
}

fn default_confidence() -> f32 {
    1.0
}

fn default_search_limit() -> i64 {
    DEFAULT_SEARCH_LIMIT
}

fn default_candidate_limit() -> i64 {
    DEFAULT_CANDIDATE_LIMIT
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SemanticMemoryEntry {
    pub id: i64,
    pub source_task_id: String,
    pub entry_kind: String,
    pub title: String,
    pub content: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub tech_stack: Vec<String>,
    pub content_hash: String,
    #[serde(default)]
    pub embedding: Vec<f32>,
    pub embedding_dim: i32,
    pub embedding_model: String,
    pub confidence: f32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertSemanticMemory {
    #[serde(default)]
    pub source_task_id: String,
    pub entry_kind: String,
    pub title: String,
    pub content: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub tech_stack: Vec<String>,
    #[serde(default)]
    pub embedding: Vec<f32>,
    #[serde(default)]
    pub embedding_model: String,
    #[serde(default = "default_confidence")]
    pub confidence: f32,
}

impl Default for UpsertSemanticMemory {
    fn default() -> Self {
        Self {
            source_task_id: String::new(),
            entry_kind: String::new(),
            title: String::new(),
            content: String::new(),
            tags: Vec::new(),
            tech_stack: Vec::new(),
            embedding: Vec::new(),
            embedding_model: String::new(),
            confidence: 1.0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticMemoryQuery {
    #[serde(default)]
    pub query_text: String,
    #[serde(default)]
    pub query_embedding: Vec<f32>,
    #[serde(default)]
    pub entry_kind: Option<String>,
    #[serde(default)]
    pub exclude_task_id: Option<String>,
    #[serde(default)]
    pub tech_stack_any: Vec<String>,
    #[serde(default)]
    pub min_score: Option<f32>,
    #[serde(default = "default_search_limit")]
    pub limit: i64,
    #[serde(default = "default_candidate_limit")]
    pub candidate_limit: i64,
}

impl Default for SemanticMemoryQuery {
    fn default() -> Self {
        Self {
            query_text: String::new(),
            query_embedding: Vec::new(),
            entry_kind: None,
            exclude_task_id: None,
            tech_stack_any: Vec::new(),
            min_score: None,
            limit: DEFAULT_SEARCH_LIMIT,
            candidate_limit: DEFAULT_CANDIDATE_LIMIT,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SemanticMemoryHit {
    pub entry: SemanticMemoryEntry,
    pub score: f32,
    pub vector_score: f32,
    pub lexical_score: f32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SemanticMemoryStats {
    pub total_entries: i64,
    pub by_kind: BTreeMap<String, i64>,
    pub distinct_tasks: i64,
    pub distinct_embedding_models: Vec<String>,
}

/// Computes a deterministic SHA-256 hex digest for deduplicating entries by
/// `(entry_kind, title, content)`. Length-prefixed framing prevents boundary
/// collisions across adjacent fields.
pub fn compute_content_hash(entry_kind: &str, title: &str, content: &str) -> String {
    let kind_norm = entry_kind.trim().to_ascii_lowercase();
    let title_norm = title.trim();
    let content_norm = content.trim();

    let mut hasher = Sha256::new();
    hasher.update((kind_norm.len() as u64).to_le_bytes());
    hasher.update(kind_norm.as_bytes());
    hasher.update((title_norm.len() as u64).to_le_bytes());
    hasher.update(title_norm.as_bytes());
    hasher.update((content_norm.len() as u64).to_le_bytes());
    hasher.update(content_norm.as_bytes());
    hex::encode(hasher.finalize())
}

/// Computes cosine similarity in `[-1.0, 1.0]`, returning `0.0` on empty,
/// mismatched-length, zero-norm, or non-finite vectors.
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() || b.is_empty() || a.len() != b.len() {
        return 0.0;
    }

    let mut dot = 0.0_f64;
    let mut norm_a = 0.0_f64;
    let mut norm_b = 0.0_f64;

    for (&x, &y) in a.iter().zip(b.iter()) {
        if !x.is_finite() || !y.is_finite() {
            return 0.0;
        }
        let xf = x as f64;
        let yf = y as f64;
        dot += xf * yf;
        norm_a += xf * xf;
        norm_b += yf * yf;
    }

    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom <= 0.0 || !denom.is_finite() {
        return 0.0;
    }

    let sim = (dot / denom).clamp(-1.0, 1.0);
    if sim.is_finite() { sim as f32 } else { 0.0 }
}

fn tokenize_terms(text: &str) -> HashSet<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .map(|tok| tok.to_lowercase())
        .collect()
}

/// Computes a bounded `[0.0, 1.0]` lexical overlap score between `query` and an
/// entry's `title`, `content`, `tags`, and `tech_stack`, weighting matches in
/// `title`, `tags`, and `tech_stack` higher than body-only matches.
pub fn lexical_overlap_score(
    query: &str,
    title: &str,
    content: &str,
    tags: &[String],
    tech_stack: &[String],
) -> f32 {
    let query_tokens = tokenize_terms(query);
    if query_tokens.is_empty() {
        return 0.0;
    }

    let mut high_signal_tokens = tokenize_terms(title);
    for tag in tags {
        high_signal_tokens.extend(tokenize_terms(tag));
    }
    for tech in tech_stack {
        high_signal_tokens.extend(tokenize_terms(tech));
    }

    let mut all_tokens = high_signal_tokens.clone();
    all_tokens.extend(tokenize_terms(content));

    let q_len = query_tokens.len() as f32;
    let matched_all = query_tokens
        .iter()
        .filter(|tok| all_tokens.contains(*tok))
        .count() as f32;
    let matched_high = query_tokens
        .iter()
        .filter(|tok| high_signal_tokens.contains(*tok))
        .count() as f32;

    let base_recall = matched_all / q_len;
    let high_recall = matched_high / q_len;
    (0.65 * base_recall + 0.35 * high_recall).clamp(0.0, 1.0)
}

/// Combines vector similarity and lexical overlap scaled by entry `confidence`.
/// When `has_vector` is false, relies purely on `lexical_sim` so text-only
/// queries or entries without embeddings are not penalized.
pub fn hybrid_score(vector_sim: f32, lexical_sim: f32, confidence: f32, has_vector: bool) -> f32 {
    let v = if vector_sim.is_finite() {
        vector_sim.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let l = if lexical_sim.is_finite() {
        lexical_sim.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let conf = if confidence.is_finite() {
        confidence.clamp(0.0, 1.0)
    } else {
        1.0
    };

    let combined = if has_vector { 0.70 * v + 0.30 * l } else { l };
    (combined * conf).clamp(0.0, 1.0)
}

/// Scores and ranks candidate entries in Rust using `hybrid_score`.
pub fn rank_candidates(
    req: &SemanticMemoryQuery,
    entries: Vec<SemanticMemoryEntry>,
) -> Vec<SemanticMemoryHit> {
    let limit = if req.limit <= 0 {
        DEFAULT_SEARCH_LIMIT
    } else {
        req.limit.clamp(1, MAX_SEARCH_LIMIT)
    } as usize;

    let min_score = req.min_score.filter(|s| s.is_finite());

    let mut hits = Vec::with_capacity(entries.len());
    for entry in entries {
        let has_vector = !req.query_embedding.is_empty()
            && !entry.embedding.is_empty()
            && req.query_embedding.len() == entry.embedding.len();
        let vector_score = if has_vector {
            cosine_similarity(&req.query_embedding, &entry.embedding)
        } else {
            0.0
        };
        let lexical_score = lexical_overlap_score(
            &req.query_text,
            &entry.title,
            &entry.content,
            &entry.tags,
            &entry.tech_stack,
        );
        let score = hybrid_score(vector_score, lexical_score, entry.confidence, has_vector);

        if let Some(min) = min_score {
            if score < min {
                continue;
            }
        }

        hits.push(SemanticMemoryHit {
            entry,
            score,
            vector_score,
            lexical_score,
        });
    }

    hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b.entry.updated_at.cmp(&a.entry.updated_at))
            .then_with(|| b.entry.id.cmp(&a.entry.id))
    });
    hits.truncate(limit);
    hits
}

fn normalize_labels(items: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let cleaned = utf8_clean(item).trim().to_ascii_lowercase();
        if !cleaned.is_empty() && seen.insert(cleaned.clone()) {
            out.push(cleaned);
        }
    }
    out
}

fn scan_entry_row(row: &sqlx::postgres::PgRow) -> Result<SemanticMemoryEntry> {
    Ok(SemanticMemoryEntry {
        id: row.try_get(0)?,
        source_task_id: row.try_get(1)?,
        entry_kind: row.try_get(2)?,
        title: row.try_get(3)?,
        content: row.try_get(4)?,
        tags: row.try_get(5)?,
        tech_stack: row.try_get(6)?,
        content_hash: row.try_get(7)?,
        embedding: row.try_get(8)?,
        embedding_dim: row.try_get(9)?,
        embedding_model: row.try_get(10)?,
        confidence: row.try_get(11)?,
        created_at: row.try_get(12)?,
        updated_at: row.try_get(13)?,
    })
}

#[derive(Debug, Clone)]
pub struct SemanticMemoryStore<'a> {
    pub db: &'a DB,
}

impl DB {
    pub fn semantic_memory(&self) -> SemanticMemoryStore<'_> {
        SemanticMemoryStore { db: self }
    }
}

impl<'a> SemanticMemoryStore<'a> {
    pub async fn upsert_entry(&self, input: &UpsertSemanticMemory) -> Result<SemanticMemoryEntry> {
        let entry_kind = utf8_clean(&input.entry_kind).trim().to_ascii_lowercase();
        if !valid_entry_kind(&entry_kind) {
            return Err(DbError::InvalidArgument(format!(
                "invalid semantic memory entry_kind {:?}: expected one of {}",
                input.entry_kind,
                VALID_ENTRY_KINDS.join(", ")
            )));
        }

        let title = utf8_clean(&input.title).trim().to_string();
        let content = utf8_clean(&input.content).trim().to_string();
        if title.is_empty() {
            return Err(DbError::InvalidArgument(
                "semantic memory title must not be empty".into(),
            ));
        }
        if content.is_empty() {
            return Err(DbError::InvalidArgument(
                "semantic memory content must not be empty".into(),
            ));
        }

        if input.embedding.iter().any(|v| !v.is_finite()) {
            return Err(DbError::InvalidArgument(
                "semantic memory embedding must not contain NaN or infinite values".into(),
            ));
        }
        let embedding_dim = i32::try_from(input.embedding.len()).map_err(|_| {
            DbError::InvalidArgument("semantic memory embedding dimension overflow".into())
        })?;

        if !input.confidence.is_finite() {
            return Err(DbError::InvalidArgument(
                "semantic memory confidence must be finite".into(),
            ));
        }
        let confidence = input.confidence.clamp(0.0, 1.0);

        let source_task_id = utf8_clean(&input.source_task_id).trim().to_string();
        let embedding_model = utf8_clean(&input.embedding_model).trim().to_string();
        let tags = normalize_labels(&input.tags);
        let tech_stack = normalize_labels(&input.tech_stack);
        let content_hash = compute_content_hash(&entry_kind, &title, &content);

        let row = sqlx::query(
            "INSERT INTO semantic_memory_entries (
                 source_task_id, entry_kind, title, content,
                 tags, tech_stack, content_hash,
                 embedding, embedding_dim, embedding_model, confidence
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             ON CONFLICT (content_hash) DO UPDATE SET
                 source_task_id = CASE
                     WHEN EXCLUDED.source_task_id <> '' THEN EXCLUDED.source_task_id
                     ELSE semantic_memory_entries.source_task_id
                 END,
                 tags = ARRAY(
                     SELECT DISTINCT x
                     FROM unnest(semantic_memory_entries.tags || EXCLUDED.tags) AS x
                     WHERE x <> ''
                     ORDER BY x
                 ),
                 tech_stack = ARRAY(
                     SELECT DISTINCT x
                     FROM unnest(semantic_memory_entries.tech_stack || EXCLUDED.tech_stack) AS x
                     WHERE x <> ''
                     ORDER BY x
                 ),
                 embedding = CASE
                     WHEN EXCLUDED.embedding_dim > 0 THEN EXCLUDED.embedding
                     ELSE semantic_memory_entries.embedding
                 END,
                 embedding_dim = CASE
                     WHEN EXCLUDED.embedding_dim > 0 THEN EXCLUDED.embedding_dim
                     ELSE semantic_memory_entries.embedding_dim
                 END,
                 embedding_model = CASE
                     WHEN EXCLUDED.embedding_dim > 0 THEN EXCLUDED.embedding_model
                     ELSE semantic_memory_entries.embedding_model
                 END,
                 confidence = EXCLUDED.confidence,
                 updated_at = now()
             RETURNING id, source_task_id, entry_kind, title, content,
                       tags, tech_stack, content_hash,
                       embedding, embedding_dim, embedding_model, confidence,
                       created_at, updated_at",
        )
        .bind(&source_task_id)
        .bind(&entry_kind)
        .bind(&title)
        .bind(&content)
        .bind(&tags)
        .bind(&tech_stack)
        .bind(&content_hash)
        .bind(&input.embedding)
        .bind(embedding_dim)
        .bind(&embedding_model)
        .bind(confidence)
        .fetch_one(&self.db.pool)
        .await?;

        scan_entry_row(&row)
    }

    pub async fn search(&self, req: &SemanticMemoryQuery) -> Result<Vec<SemanticMemoryHit>> {
        if req.query_embedding.iter().any(|v| !v.is_finite()) {
            return Err(DbError::InvalidArgument(
                "query_embedding must not contain NaN or infinite values".into(),
            ));
        }

        let entry_kind = match req.entry_kind.as_deref() {
            Some(raw) => {
                let k = utf8_clean(raw).trim().to_ascii_lowercase();
                if k.is_empty() {
                    None
                } else if valid_entry_kind(&k) {
                    Some(k)
                } else {
                    return Err(DbError::InvalidArgument(format!(
                        "invalid semantic memory entry_kind {raw:?}"
                    )));
                }
            }
            None => None,
        };

        let exclude_task_id = req
            .exclude_task_id
            .as_deref()
            .map(|s| utf8_clean(s).trim().to_string())
            .filter(|s| !s.is_empty());

        let tech_stack_any = normalize_labels(&req.tech_stack_any);
        let skip_tech_filter = tech_stack_any.is_empty();

        let limit = if req.limit <= 0 {
            DEFAULT_SEARCH_LIMIT
        } else {
            req.limit.clamp(1, MAX_SEARCH_LIMIT)
        };
        let candidate_limit = if req.candidate_limit <= 0 {
            DEFAULT_CANDIDATE_LIMIT
        } else {
            req.candidate_limit.clamp(limit, MAX_CANDIDATE_LIMIT)
        };

        let rows = sqlx::query(
            "SELECT id, source_task_id, entry_kind, title, content,
                    tags, tech_stack, content_hash,
                    embedding, embedding_dim, embedding_model, confidence,
                    created_at, updated_at
             FROM semantic_memory_entries
             WHERE ($1::text IS NULL OR entry_kind = $1)
               AND ($2::text IS NULL OR source_task_id <> $2)
               AND ($3::bool OR tech_stack && $4::text[])
             ORDER BY updated_at DESC, id DESC
             LIMIT $5",
        )
        .bind(entry_kind.as_deref())
        .bind(exclude_task_id.as_deref())
        .bind(skip_tech_filter)
        .bind(&tech_stack_any)
        .bind(candidate_limit)
        .fetch_all(&self.db.pool)
        .await?;

        let mut entries = Vec::with_capacity(rows.len());
        for row in &rows {
            entries.push(scan_entry_row(row)?);
        }

        Ok(rank_candidates(req, entries))
    }

    pub async fn stats(&self) -> Result<SemanticMemoryStats> {
        let totals = sqlx::query(
            "SELECT COUNT(*), COUNT(DISTINCT NULLIF(source_task_id, ''))
             FROM semantic_memory_entries",
        )
        .fetch_one(&self.db.pool)
        .await?;

        let total_entries: i64 = totals.try_get(0)?;
        let distinct_tasks: i64 = totals.try_get(1)?;

        let kind_rows = sqlx::query(
            "SELECT entry_kind, COUNT(*)
             FROM semantic_memory_entries
             GROUP BY entry_kind
             ORDER BY entry_kind",
        )
        .fetch_all(&self.db.pool)
        .await?;

        let mut by_kind = BTreeMap::new();
        for r in kind_rows {
            let kind: String = r.try_get(0)?;
            let count: i64 = r.try_get(1)?;
            by_kind.insert(kind, count);
        }

        let distinct_embedding_models: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT embedding_model
             FROM semantic_memory_entries
             WHERE embedding_model <> ''
             ORDER BY embedding_model",
        )
        .fetch_all(&self.db.pool)
        .await?;

        Ok(SemanticMemoryStats {
            total_entries,
            by_kind,
            distinct_tasks,
            distinct_embedding_models,
        })
    }

    pub async fn delete_entry(&self, id: i64) -> Result<bool> {
        if id <= 0 {
            return Ok(false);
        }
        let res = sqlx::query("DELETE FROM semantic_memory_entries WHERE id = $1")
            .bind(id)
            .execute(&self.db.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn list_by_task(&self, task_id: i64, limit: i64) -> Result<Vec<SemanticMemoryEntry>> {
        self.list_by_source_task_id(&task_id.to_string(), limit)
            .await
    }

    pub async fn list_by_source_task_id(
        &self,
        source_task_id: &str,
        limit: i64,
    ) -> Result<Vec<SemanticMemoryEntry>> {
        let lim = if limit <= 0 {
            DEFAULT_LIST_LIMIT
        } else {
            limit.clamp(1, MAX_LIST_LIMIT)
        };
        let task_id_clean = utf8_clean(source_task_id).trim().to_string();
        let rows = sqlx::query(
            "SELECT id, source_task_id, entry_kind, title, content,
                    tags, tech_stack, content_hash,
                    embedding, embedding_dim, embedding_model, confidence,
                    created_at, updated_at
             FROM semantic_memory_entries
             WHERE source_task_id = $1
             ORDER BY updated_at DESC, id DESC
             LIMIT $2",
        )
        .bind(&task_id_clean)
        .bind(lim)
        .fetch_all(&self.db.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(scan_entry_row(row)?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrate::{EMBEDDED_MIGRATIONS, load_migrations};
    use chrono::Duration;

    fn make_entry(
        id: i64,
        title: &str,
        content: &str,
        tags: &[&str],
        tech_stack: &[&str],
        embedding: Vec<f32>,
        confidence: f32,
    ) -> SemanticMemoryEntry {
        let now = Utc::now();
        SemanticMemoryEntry {
            id,
            source_task_id: "1".into(),
            entry_kind: ENTRY_KIND_LESSON.into(),
            title: title.into(),
            content: content.into(),
            tags: tags.iter().map(|s| (*s).into()).collect(),
            tech_stack: tech_stack.iter().map(|s| (*s).into()).collect(),
            content_hash: compute_content_hash(ENTRY_KIND_LESSON, title, content),
            embedding_dim: embedding.len() as i32,
            embedding,
            embedding_model: "text-embedding-3-small".into(),
            confidence,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn content_hash_is_deterministic_and_collision_safe() {
        let h1 = compute_content_hash("lesson", "SQLi in login", "Use parameterized queries");
        let h2 = compute_content_hash(
            "  LESSON ",
            "  SQLi in login  ",
            " Use parameterized queries ",
        );
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
        assert!(h1.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));

        let h_kind = compute_content_hash("finding", "SQLi in login", "Use parameterized queries");
        assert_ne!(h1, h_kind);

        // Length-prefixed framing avoids boundary collisions.
        let h_split_1 = compute_content_hash("technique", "ab", "c");
        let h_split_2 = compute_content_hash("technique", "a", "bc");
        assert_ne!(h_split_1, h_split_2);
    }

    #[test]
    fn cosine_similarity_handles_normal_and_edge_cases() {
        assert!((cosine_similarity(&[1.0, 2.0, 3.0], &[1.0, 2.0, 3.0]) - 1.0).abs() < 1e-6);
        assert!((cosine_similarity(&[1.0, 2.0], &[2.0, 4.0]) - 1.0).abs() < 1e-6);
        assert!((cosine_similarity(&[1.0, 0.0], &[-1.0, 0.0]) + 1.0).abs() < 1e-6);
        assert!(cosine_similarity(&[1.0, 0.0], &[0.0, 1.0]).abs() < 1e-6);

        // Edge cases: empty, mismatched length, zero-norm, non-finite.
        assert_eq!(cosine_similarity(&[], &[]), 0.0);
        assert_eq!(cosine_similarity(&[1.0], &[]), 0.0);
        assert_eq!(cosine_similarity(&[1.0, 2.0], &[1.0]), 0.0);
        assert_eq!(cosine_similarity(&[0.0, 0.0], &[1.0, 2.0]), 0.0);
        assert_eq!(cosine_similarity(&[0.0, 0.0], &[0.0, 0.0]), 0.0);
        assert_eq!(cosine_similarity(&[f32::NAN, 1.0], &[1.0, 1.0]), 0.0);
        assert_eq!(cosine_similarity(&[f32::INFINITY, 1.0], &[1.0, 1.0]), 0.0);
    }

    #[test]
    fn lexical_overlap_weights_metadata_and_handles_empty_inputs() {
        assert_eq!(lexical_overlap_score("", "title", "content", &[], &[]), 0.0);
        assert_eq!(
            lexical_overlap_score("   ---  ", "title", "content", &[], &[]),
            0.0
        );
        assert_eq!(
            lexical_overlap_score("sqli postgres", "XSS", "stored xss", &[], &[]),
            0.0
        );

        let full = lexical_overlap_score(
            "SQLi Next.js",
            "SQLi in search endpoint",
            "Exploited via union select",
            &["sqli".into()],
            &["Next.js".into()],
        );
        assert!((full - 1.0).abs() < 1e-6);

        let title_match = lexical_overlap_score(
            "idor",
            "IDOR on invoice endpoint",
            "generic description",
            &[],
            &[],
        );
        let body_only = lexical_overlap_score(
            "idor",
            "Invoice endpoint check",
            "Tested idor on /api/invoices",
            &[],
            &[],
        );
        assert!(title_match > body_only);
        assert!((title_match - 1.0).abs() < 1e-6);
        assert!((body_only - 0.65).abs() < 1e-6);
    }

    #[test]
    fn hybrid_score_blends_and_falls_back_cleanly() {
        // Vector + lexical blend with confidence = 1.0
        let both = hybrid_score(0.8, 0.5, 1.0, true);
        assert!((both - (0.70 * 0.8 + 0.30 * 0.5)).abs() < 1e-6);

        // Negative vector similarity is floored at 0.0
        let neg_vec = hybrid_score(-0.5, 0.6, 1.0, true);
        assert!((neg_vec - (0.30 * 0.6)).abs() < 1e-6);

        // Lexical-only fallback when vector is unavailable
        let lex_only = hybrid_score(0.0, 0.8, 1.0, false);
        assert!((lex_only - 0.8).abs() < 1e-6);

        // Confidence scales score monotonically
        let high_conf = hybrid_score(0.9, 0.5, 1.0, true);
        let low_conf = hybrid_score(0.9, 0.5, 0.5, true);
        assert!(high_conf > low_conf);
        assert!((low_conf - high_conf * 0.5).abs() < 1e-6);

        // Non-finite inputs stay safe and bounded (mapped to 0.0)
        assert_eq!(hybrid_score(f32::NAN, f32::INFINITY, 1.0, true), 0.0);
        assert!((hybrid_score(f32::NAN, 1.0, 1.0, true) - 0.30).abs() < 1e-6);
    }

    #[test]
    fn rank_candidates_orders_filters_and_limits() {
        let mut e1 = make_entry(
            1,
            "GraphQL introspection bypass",
            "Bypassed disabled introspection via field suggestions",
            &["graphql"],
            &["apollo"],
            vec![0.9, 0.1, 0.0],
            1.0,
        );
        let e2 = make_entry(
            2,
            "SQL injection in login",
            "Union-based SQLi in PostgreSQL auth handler",
            &["sqli"],
            &["postgres"],
            vec![0.0, 0.1, 0.9],
            1.0,
        );
        let mut e3 = make_entry(
            3,
            "GraphQL batching DoS",
            "Alias overloading without rate limit",
            &["graphql"],
            &["apollo"],
            vec![0.85, 0.15, 0.0],
            0.4,
        );
        e1.updated_at = e2.updated_at - Duration::seconds(10);
        e3.updated_at = e2.updated_at;

        let req = SemanticMemoryQuery {
            query_text: "graphql introspection".into(),
            query_embedding: vec![1.0, 0.0, 0.0],
            limit: 2,
            ..Default::default()
        };

        let hits = rank_candidates(&req, vec![e2.clone(), e3.clone(), e1.clone()]);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].entry.id, 1);
        assert_eq!(hits[1].entry.id, 3);
        assert!(hits[0].score > hits[1].score);

        // min_score filters weak hits
        let strict_req = SemanticMemoryQuery {
            min_score: Some(0.8),
            ..req
        };
        let strict_hits = rank_candidates(&strict_req, vec![e2, e3, e1]);
        assert_eq!(strict_hits.len(), 1);
        assert_eq!(strict_hits[0].entry.id, 1);
    }

    #[test]
    fn rank_candidates_handles_lexical_only_when_embeddings_absent_or_mismatched() {
        let e_no_vec = make_entry(
            10,
            "SSRF via PDF renderer",
            "wkhtmltopdf fetches internal metadata endpoint",
            &["ssrf"],
            &["wkhtmltopdf"],
            vec![],
            1.0,
        );
        let e_mismatch = make_entry(
            11,
            "CORS misconfiguration",
            "Reflected Origin with Allow-Credentials",
            &["cors"],
            &["nginx"],
            vec![1.0, 0.0],
            1.0,
        );

        let req = SemanticMemoryQuery {
            query_text: "ssrf metadata".into(),
            query_embedding: vec![1.0, 0.0, 0.0],
            limit: 5,
            ..Default::default()
        };

        let hits = rank_candidates(&req, vec![e_mismatch, e_no_vec]);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].entry.id, 10);
        assert_eq!(hits[0].vector_score, 0.0);
        assert!(hits[0].lexical_score > 0.0);
        assert!((hits[0].score - hits[0].lexical_score).abs() < 1e-6);
    }

    #[test]
    fn migration_0033_is_registered_and_pgvector_free() {
        let migrations = load_migrations(EMBEDDED_MIGRATIONS).expect("load embedded migrations");
        let m = migrations
            .iter()
            .find(|m| m.name == "0033_semantic_memory.sql")
            .expect("0033_semantic_memory.sql must be registered");

        assert_eq!(m.version, 33);
        assert_eq!(m.checksum.len(), 64);
        assert!(
            m.sql
                .contains("CREATE TABLE IF NOT EXISTS semantic_memory_entries")
        );
        assert!(m.sql.contains("REAL[]"));

        // Ensure no uncommented CREATE EXTENSION statement breaks stock postgres:16-alpine.
        let uncommented: String = m
            .sql
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !uncommented
                .to_ascii_lowercase()
                .contains("create extension"),
            "0033_semantic_memory.sql must not execute CREATE EXTENSION unconditionally"
        );
    }
}

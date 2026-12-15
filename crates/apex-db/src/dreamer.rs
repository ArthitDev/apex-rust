use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::db::DB;
use crate::error::Result;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DreamerState {
    pub task_id: i64,
    pub enabled: bool,
    pub revision: i64,
    pub cursor_id: i64,
    pub budget_day: Option<NaiveDate>,
    pub passes_today: i32,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub last_error: String,
    pub last_run_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DreamerBatch {
    pub id: i64,
    pub task_id: i64,
    pub input_hash: String,
    pub payload: Value,
    #[serde(default)]
    pub record_ids: Vec<i64>,
    pub created_at: DateTime<Utc>,
}

impl DB {
    pub async fn get_dreamer_state(&self, task_id: i64) -> Result<DreamerState> {
        let row = sqlx::query(
            "SELECT task_id, enabled, revision, cursor_id, budget_day, passes_today, input_tokens, output_tokens, last_error, last_run_at
             FROM task_dreamer_state WHERE task_id=$1",
        )
        .bind(task_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(match row {
            Some(r) => DreamerState {
                task_id: r.try_get(0)?,
                enabled: r.try_get(1)?,
                revision: r.try_get(2)?,
                cursor_id: r.try_get(3)?,
                budget_day: r.try_get(4)?,
                passes_today: r.try_get(5)?,
                input_tokens: r.try_get(6)?,
                output_tokens: r.try_get(7)?,
                last_error: r.try_get(8)?,
                last_run_at: r.try_get(9)?,
            },
            None => DreamerState {
                task_id,
                enabled: false,
                revision: 1,
                ..Default::default()
            },
        })
    }

    pub async fn set_dreamer_enabled(&self, task_id: i64, enabled: bool) -> Result<DreamerState> {
        sqlx::query(
            "INSERT INTO task_dreamer_state(task_id, enabled)
             VALUES ($1, $2)
             ON CONFLICT (task_id) DO UPDATE SET enabled = EXCLUDED.enabled, revision = task_dreamer_state.revision + 1",
        )
        .bind(task_id)
        .bind(enabled)
        .execute(&self.pool)
        .await?;
        self.get_dreamer_state(task_id).await
    }

    /// Tasks whose dreamer is enabled and still running, as
    /// `(task_id, exploration_id)`, for the periodic pass.
    pub async fn list_enabled_dreamer_tasks(&self) -> Result<Vec<(i64, i64)>> {
        let rows = sqlx::query(
            "SELECT d.task_id, t.exploration_id
             FROM task_dreamer_state d
             JOIN tasks t ON t.id = d.task_id
             WHERE d.enabled = true AND t.status = 'running' AND t.deleted_at IS NULL
             ORDER BY d.task_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push((r.try_get(0)?, r.try_get(1)?));
        }
        Ok(out)
    }

    pub async fn list_dreamer_batches(
        &self,
        task_id: i64,
        limit: i64,
    ) -> Result<Vec<DreamerBatch>> {
        let lim = limit.clamp(1, 200);
        let rows = sqlx::query(
            "SELECT id, task_id, input_hash, payload, COALESCE(record_ids, ARRAY[]::bigint[]), created_at
             FROM task_dreamer_batches
             WHERE task_id=$1
             ORDER BY id DESC
             LIMIT $2",
        )
        .bind(task_id)
        .bind(lim)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(DreamerBatch {
                id: r.try_get(0)?,
                task_id: r.try_get(1)?,
                input_hash: r.try_get(2)?,
                payload: r.try_get(3)?,
                record_ids: r.try_get(4)?,
                created_at: r.try_get(5)?,
            });
        }
        Ok(out)
    }

    /// Runs a display-only memory consolidation pass over unconsumed task activity records,
    /// recording provenance `record_ids` and deduplicating via `input_hash`.
    pub async fn run_dreamer_pass(&self, task_id: i64, exploration_id: i64) -> Result<Option<DreamerBatch>> {
        let rows = sqlx::query(
            "SELECT a.id, a.kind, a.worker, LEFT(a.summary, 200)
             FROM activity a
             WHERE a.exploration_id = $1
               AND a.kind IN ('tool_result', 'result', 'fact', 'finding')
               AND NOT EXISTS (
                   SELECT 1 FROM task_dreamer_activity d
                   WHERE d.task_id = $2 AND d.activity_id = a.id
               )
             ORDER BY a.id ASC
             LIMIT 100",
        )
        .bind(exploration_id)
        .bind(task_id)
        .fetch_all(&self.pool)
        .await?;

        if rows.is_empty() {
            sqlx::query(
                "INSERT INTO task_dreamer_state(task_id, last_run_at)
                 VALUES ($1, now())
                 ON CONFLICT (task_id) DO UPDATE SET last_run_at = now()",
            )
            .bind(task_id)
            .execute(&self.pool)
            .await?;
            return Ok(None);
        }

        let mut record_ids = Vec::with_capacity(rows.len());
        let mut candidates = Vec::new();
        let mut hasher = Sha256::new();
        let mut max_id = 0i64;
        for r in &rows {
            let aid: i64 = r.try_get(0)?;
            let kind: String = r.try_get(1)?;
            let worker: String = r.try_get(2)?;
            let summary: String = r.try_get(3)?;
            record_ids.push(aid);
            if aid > max_id {
                max_id = aid;
            }
            hasher.update(aid.to_le_bytes());
            hasher.update(summary.as_bytes());
            if !summary.trim().is_empty() && candidates.len() < 12 {
                candidates.push(json!({
                    "activity_id": aid,
                    "kind": kind,
                    "worker": worker,
                    "summary": summary.trim(),
                }));
            }
        }
        let input_hash = hex::encode(hasher.finalize());
        let payload = json!({
            "version": 1,
            "activity_count": record_ids.len(),
            "candidates": candidates,
        });

        let mut tx = self.pool.begin().await?;
        let batch_row = sqlx::query(
            "INSERT INTO task_dreamer_batches(task_id, input_hash, payload, record_ids)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (task_id, input_hash) DO NOTHING
             RETURNING id, task_id, input_hash, payload, COALESCE(record_ids, ARRAY[]::bigint[]), created_at",
        )
        .bind(task_id)
        .bind(&input_hash)
        .bind(&payload)
        .bind(&record_ids)
        .fetch_optional(&mut *tx)
        .await?;

        for aid in &record_ids {
            sqlx::query(
                "INSERT INTO task_dreamer_activity(task_id, activity_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            )
            .bind(task_id)
            .bind(aid)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            "INSERT INTO task_dreamer_state(task_id, cursor_id, passes_today, last_run_at)
             VALUES ($1, $2, 1, now())
             ON CONFLICT (task_id) DO UPDATE
               SET cursor_id = GREATEST(task_dreamer_state.cursor_id, EXCLUDED.cursor_id),
                   passes_today = CASE WHEN task_dreamer_state.budget_day = CURRENT_DATE THEN task_dreamer_state.passes_today + 1 ELSE 1 END,
                   budget_day = CURRENT_DATE,
                   last_run_at = now()",
        )
        .bind(task_id)
        .bind(max_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(match batch_row {
            Some(r) => Some(DreamerBatch {
                id: r.try_get(0)?,
                task_id: r.try_get(1)?,
                input_hash: r.try_get(2)?,
                payload: r.try_get(3)?,
                record_ids: r.try_get(4)?,
                created_at: r.try_get(5)?,
            }),
            None => None,
        })
    }
}

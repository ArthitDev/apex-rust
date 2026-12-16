use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::db::DB;
use crate::error::{DbError, Result};

pub const MAX_TASK_TODOS: usize = 50;
pub const MAX_TASK_TODO_CONTENT_CHARS: usize = 1000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskTodo {
    pub id: i64,
    pub task_id: i64,
    pub position: i32,
    pub content: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskTodoInput {
    pub content: String,
    pub status: String,
}

pub fn normalize_task_todo_status(raw: &str) -> Result<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pending" => Ok("pending"),
        "in_progress" => Ok("in_progress"),
        "completed" => Ok("completed"),
        other => Err(DbError::InvalidArgument(format!(
            "invalid todo status {other:?}: must be pending, in_progress, or completed"
        ))),
    }
}

pub fn normalize_task_todo_content(raw: &str) -> Result<String> {
    let cleaned = raw.replace(['\r', '\n'], " ");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return Err(DbError::InvalidArgument(
            "todo content must not be empty".to_string(),
        ));
    }
    if trimmed.chars().count() > MAX_TASK_TODO_CONTENT_CHARS {
        return Err(DbError::InvalidArgument(format!(
            "todo content exceeds {MAX_TASK_TODO_CONTENT_CHARS} characters"
        )));
    }
    Ok(trimmed.to_string())
}

impl TaskTodoInput {
    pub fn normalize(&self) -> Result<(String, &'static str)> {
        let content = normalize_task_todo_content(&self.content)?;
        let status = normalize_task_todo_status(&self.status)?;
        Ok((content, status))
    }
}

fn row_to_task_todo(row: &sqlx::postgres::PgRow) -> Result<TaskTodo> {
    Ok(TaskTodo {
        id: row.try_get(0)?,
        task_id: row.try_get(1)?,
        position: row.try_get(2)?,
        content: row.try_get(3)?,
        status: row.try_get(4)?,
        created_at: row.try_get(5)?,
        updated_at: row.try_get(6)?,
    })
}

impl DB {
    pub async fn load_task_todos(&self, task_id: i64) -> Result<Vec<TaskTodo>> {
        if task_id <= 0 {
            return Err(DbError::InvalidArgument(
                "task_id must be positive".to_string(),
            ));
        }
        let rows = sqlx::query(
            "SELECT id, task_id, position, content, status, created_at, updated_at
             FROM task_todos
             WHERE task_id = $1
             ORDER BY position ASC",
        )
        .bind(task_id)
        .fetch_all(&self.pool)
        .await?;

        rows.iter().map(row_to_task_todo).collect()
    }

    pub async fn replace_task_todos(
        &self,
        task_id: i64,
        items: &[TaskTodoInput],
    ) -> Result<Vec<TaskTodo>> {
        if task_id <= 0 {
            return Err(DbError::InvalidArgument(
                "task_id must be positive".to_string(),
            ));
        }
        if items.len() > MAX_TASK_TODOS {
            return Err(DbError::InvalidArgument(format!(
                "todos exceeds maximum of {MAX_TASK_TODOS} items"
            )));
        }

        let mut normalized = Vec::with_capacity(items.len());
        for item in items {
            normalized.push(item.normalize()?);
        }

        let mut tx = self.pool.begin().await?;
        let exists: Option<i64> =
            sqlx::query_scalar("SELECT id FROM tasks WHERE id = $1 FOR UPDATE")
                .bind(task_id)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            return Err(DbError::NotFound(format!("task {task_id} not found")));
        }

        sqlx::query("DELETE FROM task_todos WHERE task_id = $1")
            .bind(task_id)
            .execute(&mut *tx)
            .await?;

        if normalized.is_empty() {
            tx.commit().await?;
            return Ok(Vec::new());
        }

        let positions: Vec<i32> = (0..normalized.len() as i32).collect();
        let contents: Vec<String> = normalized.iter().map(|(c, _)| c.clone()).collect();
        let statuses: Vec<&'static str> = normalized.iter().map(|(_, s)| *s).collect();

        let rows = sqlx::query(
            "INSERT INTO task_todos (task_id, position, content, status)
             SELECT $1, p, c, s
             FROM UNNEST($2::integer[], $3::text[], $4::text[]) AS t(p, c, s)
             ORDER BY p ASC
             RETURNING id, task_id, position, content, status, created_at, updated_at",
        )
        .bind(task_id)
        .bind(&positions)
        .bind(&contents)
        .bind(&statuses)
        .fetch_all(&mut *tx)
        .await?;

        tx.commit().await?;
        rows.iter().map(row_to_task_todo).collect()
    }

    pub async fn update_task_todo_status(
        &self,
        task_id: i64,
        position: i32,
        status: &str,
    ) -> Result<bool> {
        if task_id <= 0 {
            return Err(DbError::InvalidArgument(
                "task_id must be positive".to_string(),
            ));
        }
        if position < 0 {
            return Err(DbError::InvalidArgument(
                "position must be non-negative".to_string(),
            ));
        }
        let status = normalize_task_todo_status(status)?;
        let res = sqlx::query(
            "UPDATE task_todos
             SET status = $3, updated_at = now()
             WHERE task_id = $1 AND position = $2",
        )
        .bind(task_id)
        .bind(position)
        .bind(status)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn clear_task_todos(&self, task_id: i64) -> Result<u64> {
        if task_id <= 0 {
            return Err(DbError::InvalidArgument(
                "task_id must be positive".to_string(),
            ));
        }
        let res = sqlx::query("DELETE FROM task_todos WHERE task_id = $1")
            .bind(task_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_validates_status_and_content() {
        assert_eq!(normalize_task_todo_status("PENDING").unwrap(), "pending");
        assert_eq!(
            normalize_task_todo_status(" in_progress ").unwrap(),
            "in_progress"
        );
        assert_eq!(normalize_task_todo_status("completed").unwrap(), "completed");
        assert!(normalize_task_todo_status("done").is_err());

        assert_eq!(
            normalize_task_todo_content("  step 1\nstep 2  ").unwrap(),
            "step 1 step 2"
        );
        assert!(normalize_task_todo_content("   \n\t  ").is_err());
        let too_long = "a".repeat(MAX_TASK_TODO_CONTENT_CHARS + 1);
        assert!(normalize_task_todo_content(&too_long).is_err());
    }
}

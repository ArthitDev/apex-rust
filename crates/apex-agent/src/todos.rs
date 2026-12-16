use serde_json::{Value, json};

use crate::core::{ApexTodo, ApexTodoStatus};

pub const TODO_WRITE_TOOL_NAME: &str = "TodoWrite";
pub const MAX_TODO_ITEMS: usize = 50;
pub const MAX_TODO_CONTENT_CHARS: usize = 1000;

pub const TODO_WRITE_DESCRIPTION: &str = "Replace the current planning todo list so steps, serial exploit chains, and route portfolios persist across wake-ups. Provide the full ordered `todos` array where each item has `content` and `status` (`pending`, `in_progress`, or `completed`).";

pub fn todo_write_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "todos": {
                "type": "array",
                "description": "Complete ordered todo list replacing the previous list (max 50 items).",
                "items": {
                    "type": "object",
                    "properties": {
                        "content": {
                            "type": "string",
                            "description": "Concise step or route description (1-1000 characters)."
                        },
                        "status": {
                            "type": "string",
                            "enum": ["pending", "in_progress", "completed"],
                            "description": "Current status of this step."
                        },
                        "activeForm": {
                            "type": "string",
                            "description": "Optional present-continuous display label."
                        }
                    },
                    "required": ["content", "status"]
                }
            }
        },
        "required": ["todos"]
    })
}

pub fn normalize_todo_content(raw: &str) -> Result<String, String> {
    let cleaned = raw.replace(['\r', '\n'], " ");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return Err("todo content must not be empty".to_string());
    }
    if trimmed.chars().count() > MAX_TODO_CONTENT_CHARS {
        return Err(format!(
            "todo content exceeds {MAX_TODO_CONTENT_CHARS} characters"
        ));
    }
    Ok(trimmed.to_string())
}

pub fn parse_todo_write_input(input: &Value) -> Result<Vec<ApexTodo>, String> {
    let Some(raw_todos) = input.get("todos") else {
        return Err("todos array is required".to_string());
    };
    let Some(arr) = raw_todos.as_array() else {
        return Err("todos must be an array".to_string());
    };
    if arr.len() > MAX_TODO_ITEMS {
        return Err(format!(
            "todos exceeds maximum of {MAX_TODO_ITEMS} items"
        ));
    }

    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(format!("todos[{idx}] must be an object"));
        };
        let raw_content = obj
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("todos[{idx}].content must be a string"))?;
        let content = normalize_todo_content(raw_content)
            .map_err(|e| format!("todos[{idx}].content: {e}"))?;

        let raw_status = obj
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("todos[{idx}].status must be a string"))?;
        let status = ApexTodoStatus::parse(raw_status).ok_or_else(|| {
            format!(
                "todos[{idx}].status {raw_status:?} must be one of: pending, in_progress, completed"
            )
        })?;

        if let Some(af) = obj.get("activeForm") {
            if !af.is_null() {
                let Some(af_str) = af.as_str() else {
                    return Err(format!("todos[{idx}].activeForm must be a string"));
                };
                if af_str.trim().chars().count() > MAX_TODO_CONTENT_CHARS {
                    return Err(format!(
                        "todos[{idx}].activeForm exceeds {MAX_TODO_CONTENT_CHARS} characters"
                    ));
                }
            }
        }

        out.push(ApexTodo { content, status });
    }
    Ok(out)
}

pub fn format_todo_write_result(items: &[ApexTodo]) -> Value {
    let mut pending = 0usize;
    let mut in_progress = 0usize;
    let mut completed = 0usize;
    let mut rows = Vec::with_capacity(items.len());
    for it in items {
        match it.status {
            ApexTodoStatus::Pending => pending += 1,
            ApexTodoStatus::InProgress => in_progress += 1,
            ApexTodoStatus::Completed => completed += 1,
        }
        rows.push(json!({
            "content": it.content,
            "status": it.status.as_str(),
        }));
    }
    json!({
        "saved": items.len(),
        "pending": pending,
        "in_progress": in_progress,
        "completed": completed,
        "todos": rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_todo_write_validates_bounds_and_normalizes() {
        let parsed = parse_todo_write_input(&json!({
            "todos": [
                { "content": "Step 1:\nGet token", "status": "COMPLETED", "activeForm": "Getting token" },
                { "content": "Step 2: Use token", "status": "in_progress" },
                { "content": "Step 3: Dump admin", "status": "pending" }
            ]
        }))
        .unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].content, "Step 1: Get token");
        assert_eq!(parsed[0].status, ApexTodoStatus::Completed);
        assert_eq!(parsed[1].status, ApexTodoStatus::InProgress);
        assert_eq!(parsed[2].status, ApexTodoStatus::Pending);

        // Empty array is allowed (clears list)
        assert!(parse_todo_write_input(&json!({ "todos": [] })).unwrap().is_empty());

        // Missing or invalid fields fail
        assert!(parse_todo_write_input(&json!({})).is_err());
        assert!(parse_todo_write_input(&json!({ "todos": "bad" })).is_err());
        assert!(parse_todo_write_input(&json!({ "todos": [{ "content": "  ", "status": "pending" }] })).is_err());
        assert!(parse_todo_write_input(&json!({ "todos": [{ "content": "ok", "status": "done" }] })).is_err());

        // Over max items
        let too_many: Vec<Value> = (0..=MAX_TODO_ITEMS)
            .map(|i| json!({ "content": format!("item {i}"), "status": "pending" }))
            .collect();
        assert!(parse_todo_write_input(&json!({ "todos": too_many })).is_err());

        // Over max content length
        let too_long = "x".repeat(MAX_TODO_CONTENT_CHARS + 1);
        assert!(parse_todo_write_input(&json!({
            "todos": [{ "content": too_long, "status": "pending" }]
        })).is_err());
    }
}

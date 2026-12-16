-- Per-task persistent planning todo list (for live planner TodoWrite / cross-wake continuity).

CREATE TABLE IF NOT EXISTS task_todos (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    position   INTEGER NOT NULL CHECK (position >= 0),
    content    TEXT NOT NULL CHECK (char_length(content) > 0),
    status     TEXT NOT NULL CHECK (status IN ('pending', 'in_progress', 'completed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, position)
);

CREATE INDEX IF NOT EXISTS idx_task_todos_task_id
    ON task_todos(task_id, position);

DROP TRIGGER IF EXISTS trg_task_todos_upd ON task_todos;
CREATE TRIGGER trg_task_todos_upd BEFORE UPDATE ON task_todos
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

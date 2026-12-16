-- Per-task goals managed from the task Overview tab (/api/tasks/{id}/goals).

CREATE TABLE IF NOT EXISTS task_goals (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    title       TEXT NOT NULL CHECK (char_length(title) > 0),
    description TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'pending',
    achieved    BOOLEAN NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_task_goals_task_id
    ON task_goals(task_id, id);

DROP TRIGGER IF EXISTS trg_task_goals_upd ON task_goals;
CREATE TRIGGER trg_task_goals_upd BEFORE UPDATE ON task_goals
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

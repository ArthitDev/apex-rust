-- Turbo mode (auto-accept task approval requests recorded with decided_by='turbo';
-- target_gate and block/deny rules remain active) + Dreamer opt-in memory consolidation.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS turbo BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS task_dreamer_batches (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    input_hash TEXT NOT NULL CHECK (input_hash ~ '^[0-9a-f]{64}$'),
    payload JSON NOT NULL CHECK (json_typeof(payload) = 'object'),
    record_ids BIGINT[],
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, input_hash)
);
CREATE INDEX IF NOT EXISTS task_dreamer_batches_page ON task_dreamer_batches(task_id, id DESC);

CREATE TABLE IF NOT EXISTS task_dreamer_state (
    task_id BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT false,
    revision BIGINT NOT NULL DEFAULT 1,
    cursor_id BIGINT NOT NULL DEFAULT 0,
    lease_token TEXT NOT NULL DEFAULT '',
    lease_until TIMESTAMPTZ,
    next_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    budget_day DATE NOT NULL DEFAULT CURRENT_DATE,
    passes_today INTEGER NOT NULL DEFAULT 0,
    input_tokens BIGINT NOT NULL DEFAULT 0,
    output_tokens BIGINT NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    last_run_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS task_dreamer_activity (
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    activity_id BIGINT NOT NULL,
    PRIMARY KEY (task_id, activity_id)
);

CREATE OR REPLACE FUNCTION invalidate_dreamer_lease() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE task_dreamer_state
    SET revision = revision + 1, lease_token = '', lease_until = NULL
    WHERE task_id = NEW.id AND enabled;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS invalidate_dreamer_lease ON tasks;
CREATE TRIGGER invalidate_dreamer_lease
AFTER UPDATE OF paused, queued, status, deleted_at, archived_at ON tasks
FOR EACH ROW WHEN (
    OLD.status = 'running' AND NOT OLD.paused AND NOT OLD.queued
    AND OLD.deleted_at IS NULL AND OLD.archived_at IS NULL
    AND (NEW.paused OR NEW.queued OR NEW.status <> 'running'
         OR NEW.deleted_at IS NOT NULL OR NEW.archived_at IS NOT NULL)
)
EXECUTE FUNCTION invalidate_dreamer_lease();

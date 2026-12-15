-- White-Box Source Route Provenance: stores source-code routes extracted from
-- repositories/codebases and links them to assets and observed live traffic exchanges.

CREATE TABLE IF NOT EXISTS source_routes (
    id                  BIGSERIAL PRIMARY KEY,
    task_id             TEXT NOT NULL,
    asset_id            BIGINT,
    repo_name           TEXT NOT NULL DEFAULT '',
    file_path           TEXT NOT NULL,
    line_number         INTEGER NOT NULL DEFAULT 0,
    http_method         TEXT NOT NULL DEFAULT 'ANY',
    route_pattern       TEXT NOT NULL,
    normalized_template TEXT NOT NULL,
    handler_symbol      TEXT NOT NULL DEFAULT '',
    auth_middleware     TEXT NOT NULL DEFAULT '',
    params_json         JSONB NOT NULL DEFAULT '[]'::jsonb,
    linked_exchange_ids BIGINT[] NOT NULL DEFAULT '{}',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_source_routes_identity
    ON source_routes (task_id, http_method, normalized_template, file_path, line_number);

CREATE INDEX IF NOT EXISTS idx_source_routes_task_id
    ON source_routes (task_id);

CREATE INDEX IF NOT EXISTS idx_source_routes_normalized_template
    ON source_routes (normalized_template);

CREATE INDEX IF NOT EXISTS idx_source_routes_asset_id
    ON source_routes (asset_id);

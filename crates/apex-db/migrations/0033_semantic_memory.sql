-- Cross-Task Semantic Memory storage.
--
-- PostgreSQL compatibility note:
-- Standard postgres:16-alpine images do NOT ship pgvector pre-installed, so this
-- migration stores embeddings as standard PostgreSQL REAL[] (float4[]) and
-- evaluates cosine + lexical hybrid scoring in Rust over bounded candidate sets.
--
-- Optional pgvector upgrade path (for operators running a pgvector-enabled Postgres image):
--   CREATE EXTENSION IF NOT EXISTS vector;
--   ALTER TABLE semantic_memory_entries ADD COLUMN IF NOT EXISTS embedding_vec vector(1536);
--   UPDATE semantic_memory_entries
--      SET embedding_vec = embedding::vector
--    WHERE embedding_dim = 1536
--      AND array_length(embedding, 1) = 1536
--      AND embedding_vec IS NULL;
--   CREATE INDEX IF NOT EXISTS idx_semantic_memory_embedding_hnsw
--       ON semantic_memory_entries USING hnsw (embedding_vec vector_cosine_ops)
--       WHERE embedding_vec IS NOT NULL;

CREATE TABLE IF NOT EXISTS semantic_memory_entries (
    id              BIGSERIAL PRIMARY KEY,
    source_task_id  TEXT NOT NULL DEFAULT '',
    entry_kind      TEXT NOT NULL
                    CONSTRAINT semantic_memory_entries_kind_valid
                    CHECK (entry_kind IN ('lesson', 'finding', 'dreamer_batch', 'technique')),
    title           TEXT NOT NULL,
    content         TEXT NOT NULL,
    tags            TEXT[] NOT NULL DEFAULT '{}',
    tech_stack      TEXT[] NOT NULL DEFAULT '{}',
    content_hash    TEXT NOT NULL UNIQUE
                    CONSTRAINT semantic_memory_entries_hash_valid
                    CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    embedding       REAL[] NOT NULL DEFAULT '{}',
    embedding_dim   INTEGER NOT NULL DEFAULT 0 CHECK (embedding_dim >= 0),
    embedding_model TEXT NOT NULL DEFAULT '',
    confidence      REAL NOT NULL DEFAULT 1.0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_semantic_memory_entry_kind
    ON semantic_memory_entries (entry_kind);

CREATE INDEX IF NOT EXISTS idx_semantic_memory_source_task_id
    ON semantic_memory_entries (source_task_id);

CREATE INDEX IF NOT EXISTS idx_semantic_memory_tags
    ON semantic_memory_entries USING GIN (tags);

CREATE INDEX IF NOT EXISTS idx_semantic_memory_tech_stack
    ON semantic_memory_entries USING GIN (tech_stack);

CREATE INDEX IF NOT EXISTS idx_semantic_memory_created_at
    ON semantic_memory_entries (created_at DESC);

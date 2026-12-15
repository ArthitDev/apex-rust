import {
  normalizeDeleteMemoryResult,
  normalizeIndexTaskMemoryResult,
  normalizeMemoryHit,
  normalizeMemorySearchResponse,
  normalizeMemoryStats,
} from "@/lib/memory-api";

import assert from "node:assert/strict";
import test from "node:test";

test("normalizeMemorySearchResponse unwraps nested SemanticMemoryHit.entry from Rust search response", () => {
  const backendPayload = {
    query: "ssrf metadata",
    limit: 10,
    count: 1,
    hits: [
      {
        entry: {
          id: 42,
          source_task_id: "7",
          entry_kind: "finding",
          title: "SSRF via PDF renderer",
          content: "Summary: wkhtmltopdf fetches 169.254.169.254",
          tags: ["finding", "ssrf", "high"],
          tech_stack: ["wkhtmltopdf", "nginx"],
          content_hash: "deadbeef",
          embedding: [0.1, 0.2],
          embedding_dim: 2,
          embedding_model: "local-hash-v1",
          confidence: 0.95,
          created_at: "2026-04-01T12:00:00Z",
          updated_at: "2026-04-01T12:05:00Z",
        },
        score: 0.875,
        vector_score: 0.9,
        lexical_score: 0.82,
      },
    ],
  };

  const hits = normalizeMemorySearchResponse(backendPayload);
  assert.equal(hits.length, 1);
  assert.deepEqual(hits[0], {
    id: "42",
    source_task_id: "7",
    entry_kind: "finding",
    title: "SSRF via PDF renderer",
    content: "Summary: wkhtmltopdf fetches 169.254.169.254",
    tags: ["finding", "ssrf", "high"],
    tech_stack: ["wkhtmltopdf", "nginx"],
    confidence: 0.95,
    score: 0.875,
    vector_score: 0.9,
    lexical_score: 0.82,
    embedding_model: "local-hash-v1",
    created_at: "2026-04-01T12:00:00Z",
  });
});

test("normalizeMemoryHit preserves flat top-level fallback for legacy or direct entry shapes", () => {
  const flatHit = normalizeMemoryHit({
    id: "99",
    task_id: 12,
    kind: "lesson",
    title: "Check GraphQL introspection",
    content: "Try field suggestion bypasses",
    tags: ["graphql"],
    tech_stack: ["apollo"],
    confidence: 0.88,
    score: 0.72,
    vector_score: 0.7,
    lexical_score: 0.77,
    embedding_model: "text-embedding-3-small",
    created_at: "2026-04-02T00:00:00Z",
  });

  assert.equal(flatHit.id, "99");
  assert.equal(flatHit.source_task_id, "12");
  assert.equal(flatHit.entry_kind, "lesson");
  assert.equal(flatHit.title, "Check GraphQL introspection");
  assert.equal(flatHit.score, 0.72);
  assert.equal(flatHit.embedding_model, "text-embedding-3-small");
});

test("normalizeIndexTaskMemoryResult handles flat SemanticMemoryEntry array from index-task endpoint", () => {
  const payload = {
    task_id: "7",
    indexed: 2,
    entries: [
      {
        id: 101,
        source_task_id: "7",
        entry_kind: "finding",
        title: "SQLi in login",
        content: "Union select in username",
        tags: ["finding", "sqli"],
        tech_stack: ["postgresql"],
        embedding_model: "local-hash-v1",
        confidence: 1.0,
        created_at: "2026-04-03T10:00:00Z",
      },
      {
        id: 102,
        source_task_id: "7",
        entry_kind: "lesson",
        title: "Enumerate parameterized queries",
        content: "Lesson kind: positive (status=active, support=3).",
        tags: ["lesson", "positive"],
        tech_stack: [],
        embedding_model: "local-hash-v1",
        confidence: 0.96,
        created_at: "2026-04-03T10:01:00Z",
      },
    ],
  };

  const result = normalizeIndexTaskMemoryResult(payload);
  assert.equal(result.task_id, "7");
  assert.equal(result.indexed, 2);
  assert.equal(result.entries.length, 2);
  assert.equal(result.entries[0].id, "101");
  assert.equal(result.entries[0].entry_kind, "finding");
  assert.equal(result.entries[0].title, "SQLi in login");
  assert.equal(result.entries[1].id, "102");
  assert.equal(result.entries[1].entry_kind, "lesson");
});

test("normalizeMemoryStats reads distinct_embedding_models and falls back to embedding_models", () => {
  const backendStats = normalizeMemoryStats({
    total_entries: 15,
    by_kind: { finding: 9, lesson: 6 },
    distinct_tasks: 4,
    distinct_embedding_models: ["local-hash-v1", "text-embedding-3-small"],
  });

  assert.deepEqual(backendStats, {
    total_entries: 15,
    by_kind: { finding: 9, lesson: 6 },
    distinct_tasks: 4,
    embedding_models: ["local-hash-v1", "text-embedding-3-small"],
  });

  const legacyStats = normalizeMemoryStats({
    total_entries: 3,
    by_kind: { technique: 3 },
    distinct_tasks: 1,
    embedding_models: ["legacy-model"],
  });
  assert.deepEqual(legacyStats.embedding_models, ["legacy-model"]);
});

test("normalizeDeleteMemoryResult and malformed inputs behave safely", () => {
  assert.deepEqual(normalizeDeleteMemoryResult({ deleted: true, id: 42 }), {
    deleted: true,
    id: "42",
  });
  assert.deepEqual(normalizeMemorySearchResponse(null), []);
  assert.equal(normalizeMemoryHit(null).entry_kind, "unknown");
  assert.deepEqual(normalizeMemoryStats(undefined), {
    total_entries: 0,
    by_kind: {},
    distinct_tasks: 0,
    embedding_models: [],
  });
});

import { ApiError } from "@/lib/api-fetch";
import {
  getSourceSurfaceDiff,
  normalizeImportSourceRoutesResult,
  normalizeSourceRoute,
  normalizeSourceSurfaceDiff,
} from "@/lib/source-surface-api";

import assert from "node:assert/strict";
import test from "node:test";

test("normalizeSourceSurfaceDiff maps real Rust MatchedSourceRoute, SourceRoute, and TrafficSurfaceEndpoint shapes", () => {
  const backendPayload = {
    task_id: "task-7",
    host: "api.example.com",
    coverage_ratio: 0.5,
    matched: [
      {
        route: {
          id: 11,
          task_id: "task-7",
          asset_id: null,
          repo_name: "acme/api",
          file_path: "src/routes/users.ts",
          line_number: 42,
          http_method: "GET",
          route_pattern: "/api/users/:id",
          normalized_template: "/api/users/{param}",
          handler_symbol: "getUser",
          auth_middleware: "requireAuth",
          params_json: ["id"],
          linked_exchange_ids: [101, 102],
        },
        normalized_template: "/api/users/{param}",
        matched_endpoints: [
          {
            host: "api.example.com",
            method: "GET",
            url_template: "/api/users/{param}",
            count: 18,
            statuses: [200, 404],
            sample_ids: ["ex-1", "ex-2"],
            last_ts: 1700000100,
          },
          {
            host: "api.example.com",
            method: "GET",
            url_template: "/api/users/{param}",
            count: 4,
            statuses: [200],
            sample_ids: ["ex-3"],
            last_ts: 1700000200,
          },
        ],
        hit_count: 22,
        status_codes: [200, 404],
        sample_exchange_ids: ["ex-1", "ex-2", "ex-3"],
      },
    ],
    code_only: [
      {
        id: 12,
        task_id: "task-7",
        repo_name: "acme/api",
        file_path: "src/routes/admin.ts",
        line_number: 19,
        http_method: "DELETE",
        route_pattern: "/api/admin/users/:id",
        normalized_template: "/api/admin/users/{param}",
        handler_symbol: "deleteUser",
        auth_middleware: "requireAdmin",
      },
    ],
    traffic_only: [
      {
        host: "api.example.com",
        method: "POST",
        url_template: "/api/internal/debug",
        count: 9,
        statuses: [200, 403],
        sample_ids: ["ex-9"],
        last_ts: 1700000300,
      },
    ],
  };

  const diff = normalizeSourceSurfaceDiff(backendPayload);
  assert.equal(diff.task_id, "task-7");
  assert.equal(diff.host, "api.example.com");
  assert.equal(diff.coverage_ratio, 0.5);
  assert.equal(diff.coverage_percent, 50);

  assert.equal(diff.matched.length, 1);
  assert.deepEqual(diff.matched[0], {
    id: 11,
    repo_name: "acme/api",
    file_path: "src/routes/users.ts",
    line_number: 42,
    http_method: "GET",
    route_pattern: "/api/users/:id",
    normalized_template: "/api/users/{param}",
    handler_symbol: "getUser",
    auth_middleware: "requireAuth",
    host: "api.example.com",
    hit_count: 22,
    status_codes: [200, 404],
    last_seen_at: 1700000200,
  });

  assert.equal(diff.code_only.length, 1);
  assert.deepEqual(diff.code_only[0], {
    id: 12,
    repo_name: "acme/api",
    file_path: "src/routes/admin.ts",
    line_number: 19,
    http_method: "DELETE",
    route_pattern: "/api/admin/users/:id",
    normalized_template: "/api/admin/users/{param}",
    handler_symbol: "deleteUser",
    auth_middleware: "requireAdmin",
    host: undefined,
    hit_count: undefined,
    status_codes: undefined,
    last_seen_at: undefined,
  });

  assert.equal(diff.traffic_only.length, 1);
  assert.deepEqual(diff.traffic_only[0], {
    id: undefined,
    host: "api.example.com",
    http_method: "POST",
    route_pattern: "/api/internal/debug",
    normalized_template: "/api/internal/debug",
    hit_count: 9,
    status_codes: [200, 403],
    last_seen_at: 1700000300,
  });
});

test("normalizeSourceSurfaceDiff deduplicates multiple matched_endpoints hosts and falls back for legacy shapes", () => {
  const diff = normalizeSourceSurfaceDiff({
    coverage_ratio: 75,
    matched_routes: [
      {
        route: {
          id: 5,
          http_method: "PUT",
          route_pattern: "/v1/items/{id}",
          file_path: "app.py",
          line_number: 10,
        },
        matched_endpoints: [
          { host: "a.example.com", count: 3, statuses: [200], last_ts: 100 },
          { host: "b.example.com", count: 2, statuses: [204, 200], last_ts: 250 },
          { host: "a.example.com", count: 1, statuses: [500], last_ts: 150 },
        ],
      },
    ],
    untested_code_routes: [
      {
        method: "GET",
        route: "/legacy/ping",
      },
    ],
    shadow_live_endpoints: [
      {
        host: "a.example.com",
        http_method: "GET",
        path: "/robots.txt",
        hit_count: 4,
        status: 200,
      },
    ],
  });

  assert.equal(diff.coverage_percent, 75);
  assert.equal(diff.matched[0].host, "a.example.com, b.example.com");
  assert.equal(diff.matched[0].hit_count, 6);
  assert.deepEqual(diff.matched[0].status_codes, [200, 204, 500]);
  assert.equal(diff.matched[0].last_seen_at, 250);

  assert.equal(diff.code_only[0].http_method, "GET");
  assert.equal(diff.code_only[0].route_pattern, "/legacy/ping");

  assert.equal(diff.traffic_only[0].http_method, "GET");
  assert.equal(diff.traffic_only[0].route_pattern, "/robots.txt");
  assert.equal(diff.traffic_only[0].hit_count, 4);
  assert.deepEqual(diff.traffic_only[0].status_codes, [200]);
});

test("normalizeImportSourceRoutesResult reads backend ingested field and falls back cleanly", () => {
  assert.deepEqual(normalizeImportSourceRoutesResult({ task_id: "7", ingested: 3, routes: [] }, 5), { imported: 3 });
  assert.deepEqual(normalizeImportSourceRoutesResult({ task_id: "7", ingested: 0, routes: [] }, 5), { imported: 0 });
  assert.deepEqual(normalizeImportSourceRoutesResult({ imported: 2 }, 5), { imported: 2 });
  assert.deepEqual(normalizeImportSourceRoutesResult({}, 5), { imported: 5 });
});

test("normalizeSourceRoute handles flat SourceRoute and null safely", () => {
  assert.deepEqual(normalizeSourceRoute(null), {});
  const row = normalizeSourceRoute({
    id: 1,
    file_path: "src/index.ts",
    line_number: 8,
    http_method: "GET",
    route_pattern: "/health",
    handler_symbol: "",
    auth_middleware: "",
  });
  assert.equal(row.http_method, "GET");
  assert.equal(row.route_pattern, "/health");
  assert.equal(row.handler_symbol, undefined);
  assert.equal(row.auth_middleware, undefined);
});

test("getSourceSurfaceDiff rejects empty host before sending a request", async () => {
  await assert.rejects(
    () => getSourceSurfaceDiff("7", "   "),
    (err) => err instanceof ApiError && err.status === 400 && err.message === "host is required",
  );
});

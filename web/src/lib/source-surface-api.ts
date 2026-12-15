// Dedicated client for Pillar 3: white-box ↔ live traffic surface correlation.
//
// This lives in its own module beside `api.ts` (which it deliberately does NOT
// touch) so the feature can land without a merge conflict on the shared client.
// It reuses the exact same `apiFetch` transport and `ApiError` contract as the
// rest of the app, and normalizes the backend responses defensively: the shape
// names differ between the Rust backend and the legacy/mock endpoints
// (`untested_code_routes` vs `code_only`, `shadow_live_endpoints` vs
// `traffic_only`), and a missing/odd field must never crash the UI.

import { ApiError, apiFetch, errorMessage } from "@/lib/api-fetch";

// A permissive row type shared by every surface category. The backend shape is
// still settling, so every field is optional and the panel reads defensively.
export type SurfaceRow = {
  id?: number | string;
  // source provenance
  repo_name?: string;
  file_path?: string;
  line_number?: number;
  http_method?: string;
  route_pattern?: string;
  normalized_template?: string;
  handler_symbol?: string;
  auth_middleware?: string;
  // traffic provenance
  host?: string;
  hit_count?: number;
  status_codes?: number[];
  last_seen_at?: string | number;
  // tolerant aliases (mock / legacy shapes)
  method?: string;
  route?: string;
  path?: string;
  url?: string;
  status?: number | number[];
};

export type SourceRoute = SurfaceRow;
export type MatchedSurface = SurfaceRow;
export type TrafficOnlySurface = SurfaceRow;

export type SourceSurfaceDiff = {
  task_id?: string;
  host?: string;
  /** Raw value as sent by the backend (may be a 0..1 fraction or 0..100 percentage). */
  coverage_ratio: number | null;
  /** Normalized 0..100 percentage, safe to feed the <Progress /> bar directly. */
  coverage_percent: number;
  matched: MatchedSurface[];
  code_only: SourceRoute[];
  traffic_only: TrafficOnlySurface[];
};

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function oneOf<T>(rec: Record<string, unknown>, keys: string[]): T[] {
  for (const key of keys) {
    const candidate = rec[key];
    if (Array.isArray(candidate)) return candidate as T[];
  }
  return [];
}

// Accepts a bare JSON array or a wrapped object ({ routes } / { items } / …).
function unwrapList<T>(raw: unknown, keys: string[]): T[] {
  if (Array.isArray(raw)) return raw as T[];
  if (isRecord(raw)) return oneOf<T>(raw, keys);
  return [];
}

function str(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}

// The backend may send coverage as a 0..1 fraction or a 0..100 percentage;
// clamp both into a 0..100 percentage for the progress bar.
function coveragePercent(v: unknown): number {
  const n = typeof v === "number" ? v : Number(v);
  if (!Number.isFinite(n)) return 0;
  const pct = n <= 1 ? n * 100 : n;
  return Math.max(0, Math.min(100, pct));
}

function normalizeSourceSurfaceDiff(raw: unknown): SourceSurfaceDiff {
  const rec = isRecord(raw) ? raw : {};
  return {
    task_id: str(rec.task_id),
    host: str(rec.host),
    coverage_ratio: typeof rec.coverage_ratio === "number" ? rec.coverage_ratio : null,
    coverage_percent: coveragePercent(rec.coverage_ratio),
    matched: oneOf<MatchedSurface>(rec, ["matched", "matched_routes"]),
    code_only: oneOf<SourceRoute>(rec, ["code_only", "untested_code_routes", "code_only_routes"]),
    traffic_only: oneOf<TrafficOnlySurface>(rec, ["traffic_only", "shadow_live_endpoints", "traffic_only_endpoints"]),
  };
}

/** List the ingested source routes for a task. */
export async function listSourceRoutes(taskId: string, limit = 5000): Promise<SourceRoute[]> {
  const r = await apiFetch(`/tasks/${encodeURIComponent(taskId)}/source-routes?limit=${limit}`);
  if (!r.ok) {
    throw new ApiError(await errorMessage(r, `GET /tasks/${taskId}/source-routes: ${r.status}`), r.status);
  }
  const body: unknown = await r.json();
  return unwrapList<SourceRoute>(body, ["routes", "items", "source_routes"]);
}

/** Ingest source routes (the routes already ingested for `repo_name` are replaced). */
export async function importSourceRoutes(
  taskId: string,
  repoName: string,
  routes: unknown[],
): Promise<{ imported: number }> {
  const r = await apiFetch(`/tasks/${encodeURIComponent(taskId)}/source-routes`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ repo_name: repoName, routes }),
  });
  if (!r.ok) {
    throw new ApiError(await errorMessage(r, `POST /tasks/${taskId}/source-routes: ${r.status}`), r.status);
  }
  const body: unknown = await r.json();
  const imported = isRecord(body) && typeof body.imported === "number" ? body.imported : routes.length;
  return { imported };
}

/** Fetch the source↔traffic surface diff for a task, optionally scoped to a host. */
export async function getSourceSurfaceDiff(taskId: string, host = "", limit = 500): Promise<SourceSurfaceDiff> {
  const params = new URLSearchParams();
  if (host.trim()) params.set("host", host.trim());
  params.set("limit", String(limit));
  const r = await apiFetch(`/tasks/${encodeURIComponent(taskId)}/source-surface-diff?${params.toString()}`);
  if (!r.ok) {
    throw new ApiError(await errorMessage(r, `GET /tasks/${taskId}/source-surface-diff: ${r.status}`), r.status);
  }
  return normalizeSourceSurfaceDiff(await r.json());
}

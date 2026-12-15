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
  // tolerant aliases (mock / legacy / backend endpoint shapes)
  method?: string;
  url_template?: string;
  count?: number;
  statuses?: number[];
  route?: string;
  path?: string;
  url?: string;
  status?: number | number[];
};

export interface BackendSourceRoute {
  id?: number | string;
  task_id?: string;
  asset_id?: number | null;
  repo_name?: string;
  file_path?: string;
  line_number?: number;
  http_method?: string;
  route_pattern?: string;
  normalized_template?: string;
  handler_symbol?: string;
  auth_middleware?: string;
  method?: string;
  route?: string;
  path?: string;
  url?: string;
}

export interface BackendTrafficSurfaceEndpoint {
  id?: number | string;
  host?: string;
  method?: string;
  http_method?: string;
  url_template?: string;
  route_pattern?: string;
  normalized_template?: string;
  count?: number;
  hit_count?: number;
  statuses?: number[];
  status_codes?: number[];
  status?: number | number[];
  sample_ids?: string[];
  last_ts?: number;
  last_seen_at?: string | number;
  route?: string;
  path?: string;
  url?: string;
}

export interface BackendMatchedSourceRoute {
  id?: number | string;
  route?: BackendSourceRoute | string;
  normalized_template?: string;
  matched_endpoints?: BackendTrafficSurfaceEndpoint[];
  hit_count?: number;
  count?: number;
  status_codes?: number[];
  statuses?: number[];
  status?: number | number[];
  sample_exchange_ids?: string[];
  last_seen_at?: string | number;
  last_ts?: number;
  host?: string;
  repo_name?: string;
  file_path?: string;
  line_number?: number;
  http_method?: string;
  method?: string;
  route_pattern?: string;
  handler_symbol?: string;
  auth_middleware?: string;
  url_template?: string;
  path?: string;
  url?: string;
}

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

function oneOf(rec: Record<string, unknown>, keys: string[]): unknown[] {
  for (const key of keys) {
    const candidate = rec[key];
    if (Array.isArray(candidate)) return candidate;
  }
  return [];
}

// Accepts a bare JSON array or a wrapped object ({ routes } / { items } / …).
function unwrapList(raw: unknown, keys: string[]): unknown[] {
  if (Array.isArray(raw)) return raw;
  if (isRecord(raw)) return oneOf(raw, keys);
  return [];
}

function str(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const trimmed = v.trim();
  return trimmed ? trimmed : undefined;
}

function firstStr(...candidates: unknown[]): string | undefined {
  for (const c of candidates) {
    const s = str(c);
    if (s !== undefined) return s;
  }
  return undefined;
}

function finiteNum(v: unknown): number | undefined {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string" && v.trim() !== "") {
    const parsed = Number(v);
    if (Number.isFinite(parsed)) return parsed;
  }
  return undefined;
}

function idVal(v: unknown): number | string | undefined {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  return str(v);
}

function statusList(raw: unknown): number[] {
  if (Array.isArray(raw)) {
    const out: number[] = [];
    for (const item of raw) {
      const n = finiteNum(item);
      if (n !== undefined) out.push(n);
    }
    return out;
  }
  const single = finiteNum(raw);
  return single !== undefined ? [single] : [];
}

function lastSeen(v: unknown): string | number | undefined {
  const n = finiteNum(v);
  if (n !== undefined) return n;
  return str(v);
}

// The backend may send coverage as a 0..1 fraction or a 0..100 percentage;
// clamp both into a 0..100 percentage for the progress bar.
function coveragePercent(v: unknown): number {
  if (v === null || v === undefined) return 0;
  const n = typeof v === "number" ? v : Number(v);
  if (!Number.isFinite(n)) return 0;
  const pct = n <= 1 ? n * 100 : n;
  return Math.max(0, Math.min(100, pct));
}

export function normalizeSourceRoute(raw: unknown): SourceRoute {
  if (!isRecord(raw)) return {};
  const routeObj = isRecord(raw.route) ? raw.route : undefined;
  const routeStr = typeof raw.route === "string" ? str(raw.route) : undefined;
  const codes = statusList(raw.status_codes ?? raw.statuses ?? raw.status);
  return {
    id: idVal(routeObj?.id) ?? idVal(raw.id),
    repo_name: firstStr(routeObj?.repo_name, raw.repo_name),
    file_path: firstStr(routeObj?.file_path, raw.file_path),
    line_number: finiteNum(routeObj?.line_number) ?? finiteNum(raw.line_number),
    http_method: firstStr(routeObj?.http_method, routeObj?.method, raw.http_method, raw.method),
    route_pattern: firstStr(
      routeObj?.route_pattern,
      raw.route_pattern,
      routeObj?.normalized_template,
      raw.normalized_template,
      raw.url_template,
      routeStr,
      raw.path,
      raw.url,
    ),
    normalized_template: firstStr(raw.normalized_template, routeObj?.normalized_template, raw.url_template),
    handler_symbol: firstStr(routeObj?.handler_symbol, raw.handler_symbol),
    auth_middleware: firstStr(routeObj?.auth_middleware, raw.auth_middleware),
    host: firstStr(raw.host),
    hit_count: finiteNum(raw.hit_count) ?? finiteNum(raw.count),
    status_codes: codes.length > 0 ? codes : undefined,
    last_seen_at: lastSeen(raw.last_seen_at) ?? lastSeen(raw.last_ts),
  };
}

export function normalizeTrafficEndpoint(raw: unknown): TrafficOnlySurface {
  if (!isRecord(raw)) return {};
  const routeStr = typeof raw.route === "string" ? str(raw.route) : undefined;
  const codes = statusList(raw.status_codes ?? raw.statuses ?? raw.status);
  const template = firstStr(raw.normalized_template, raw.url_template);
  return {
    id: idVal(raw.id),
    host: firstStr(raw.host),
    http_method: firstStr(raw.http_method, raw.method),
    route_pattern: firstStr(raw.route_pattern, raw.url_template, raw.normalized_template, routeStr, raw.path, raw.url),
    normalized_template: template,
    hit_count: finiteNum(raw.hit_count) ?? finiteNum(raw.count),
    status_codes: codes.length > 0 ? codes : undefined,
    last_seen_at: lastSeen(raw.last_seen_at) ?? lastSeen(raw.last_ts),
  };
}

export function normalizeMatchedSurface(raw: unknown): MatchedSurface {
  if (!isRecord(raw)) return {};
  const base = normalizeSourceRoute(raw);
  const endpoints = Array.isArray(raw.matched_endpoints) ? raw.matched_endpoints.filter(isRecord) : [];

  const uniqueHosts: string[] = [];
  const seenHosts = new Set<string>();
  let endpointHitSum = 0;
  let hasEndpointHits = false;
  const endpointStatuses = new Set<number>();
  let maxEndpointTs: number | undefined;

  for (const ep of endpoints) {
    const h = str(ep.host);
    if (h && !seenHosts.has(h)) {
      seenHosts.add(h);
      uniqueHosts.push(h);
    }
    const cnt = finiteNum(ep.count) ?? finiteNum(ep.hit_count);
    if (cnt !== undefined) {
      endpointHitSum += cnt;
      hasEndpointHits = true;
    }
    for (const code of statusList(ep.statuses ?? ep.status_codes ?? ep.status)) {
      endpointStatuses.add(code);
    }
    const ts = finiteNum(ep.last_ts) ?? finiteNum(ep.last_seen_at);
    if (ts !== undefined && (maxEndpointTs === undefined || ts > maxEndpointTs)) {
      maxEndpointTs = ts;
    }
  }

  const host = uniqueHosts.length > 0 ? uniqueHosts.join(", ") : base.host;
  const hitCount = base.hit_count ?? (hasEndpointHits ? endpointHitSum : undefined);
  let statusCodes: number[] | undefined;
  if (base.status_codes && base.status_codes.length > 0) {
    statusCodes = base.status_codes;
  } else if (endpointStatuses.size > 0) {
    statusCodes = Array.from(endpointStatuses).sort((a, b) => a - b);
  }
  const lastSeenAt = base.last_seen_at ?? maxEndpointTs;

  return {
    ...base,
    host,
    hit_count: hitCount,
    status_codes: statusCodes,
    last_seen_at: lastSeenAt,
  };
}

export function normalizeSourceSurfaceDiff(raw: unknown): SourceSurfaceDiff {
  const rec = isRecord(raw) ? raw : {};
  return {
    task_id: str(rec.task_id),
    host: str(rec.host),
    coverage_ratio: typeof rec.coverage_ratio === "number" ? rec.coverage_ratio : null,
    coverage_percent: coveragePercent(rec.coverage_ratio),
    matched: oneOf(rec, ["matched", "matched_routes"]).map(normalizeMatchedSurface),
    code_only: oneOf(rec, ["code_only", "untested_code_routes", "code_only_routes"]).map(normalizeSourceRoute),
    traffic_only: oneOf(rec, ["traffic_only", "shadow_live_endpoints", "traffic_only_endpoints"]).map(
      normalizeTrafficEndpoint,
    ),
  };
}

export function normalizeImportSourceRoutesResult(raw: unknown, fallbackCount = 0): { imported: number } {
  if (!isRecord(raw)) return { imported: fallbackCount };
  const count = finiteNum(raw.ingested) ?? finiteNum(raw.imported);
  return { imported: count !== undefined && count >= 0 ? Math.floor(count) : fallbackCount };
}

/** List the ingested source routes for a task. */
export async function listSourceRoutes(taskId: string, limit = 5000): Promise<SourceRoute[]> {
  const r = await apiFetch(`/tasks/${encodeURIComponent(taskId)}/source-routes?limit=${limit}`);
  if (!r.ok) {
    throw new ApiError(await errorMessage(r, `GET /tasks/${taskId}/source-routes: ${r.status}`), r.status);
  }
  const body: unknown = await r.json();
  return unwrapList(body, ["routes", "items", "source_routes"]).map(normalizeSourceRoute);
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
  return normalizeImportSourceRoutesResult(body, routes.length);
}

/** Fetch the source↔traffic surface diff for a task, scoped to a required `host`. */
export async function getSourceSurfaceDiff(taskId: string, host = "", limit = 500): Promise<SourceSurfaceDiff> {
  const trimmedHost = host.trim();
  if (!trimmedHost) {
    throw new ApiError("host is required", 400);
  }
  const params = new URLSearchParams();
  params.set("host", trimmedHost);
  params.set("limit", String(limit));
  const r = await apiFetch(`/tasks/${encodeURIComponent(taskId)}/source-surface-diff?${params.toString()}`);
  if (!r.ok) {
    throw new ApiError(await errorMessage(r, `GET /tasks/${taskId}/source-surface-diff: ${r.status}`), r.status);
  }
  return normalizeSourceSurfaceDiff(await r.json());
}

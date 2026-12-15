import { unwrapList } from "./api-compat";
import { ApiError, apiFetch, errorMessage } from "./api-fetch";

export type MemoryEntryKind = "lesson" | "finding" | "dreamer_batch" | "technique" | (string & {});

export interface SemanticMemoryHit {
  id: string;
  source_task_id: string;
  entry_kind: MemoryEntryKind;
  title: string;
  content: string;
  tags: string[];
  tech_stack: string[];
  confidence: number | null;
  score: number | null;
  vector_score: number | null;
  lexical_score: number | null;
  embedding_model: string;
  created_at: string;
}

export interface SemanticMemorySearchParams {
  q?: string;
  entry_kind?: string;
  tech_stack?: string;
  exclude_task_id?: string;
  limit?: number;
}

export interface SemanticMemoryStats {
  total_entries: number;
  by_kind: Record<string, number>;
  distinct_tasks: number;
  embedding_models: string[];
}

export interface IndexTaskMemoryResult {
  task_id: string;
  indexed: number;
  entries: SemanticMemoryHit[];
}

export interface DeleteMemoryResult {
  deleted: boolean;
  id: string;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function toFiniteNumberOrNull(v: unknown): number | null {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string" && v.trim() !== "") {
    const parsed = Number(v);
    if (Number.isFinite(parsed)) return parsed;
  }
  return null;
}

function toNonNegativeInt(v: unknown, fallback = 0): number {
  const n = toFiniteNumberOrNull(v);
  if (n === null || n < 0) return fallback;
  return Math.floor(n);
}

function normalizeStringArray(raw: unknown): string[] {
  if (Array.isArray(raw)) {
    const out: string[] = [];
    for (const item of raw) {
      if (typeof item === "string") {
        const trimmed = item.trim();
        if (trimmed) out.push(trimmed);
      } else if (typeof item === "number" || typeof item === "boolean") {
        out.push(String(item));
      }
    }
    return out;
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) return [];
    if (trimmed.startsWith("[")) {
      try {
        const parsed = JSON.parse(trimmed);
        if (Array.isArray(parsed)) return normalizeStringArray(parsed);
      } catch {
        // Fall through to comma-split.
      }
    }
    return trimmed
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return [];
}

function normalizeCreatedAt(raw: unknown): string {
  if (typeof raw === "string") return raw;
  if (typeof raw === "number" && Number.isFinite(raw) && raw > 0) {
    // Handle both unix seconds (< 1e12) and unix milliseconds.
    const ms = raw < 1_000_000_000_000 ? raw * 1000 : raw;
    return new Date(ms).toISOString();
  }
  return "";
}

function firstNonEmptyString(...candidates: unknown[]): string {
  for (const c of candidates) {
    if (typeof c === "string" && c.trim()) return c.trim();
  }
  return "";
}

function firstString(...candidates: unknown[]): string {
  for (const c of candidates) {
    if (typeof c === "string") return c;
  }
  return "";
}

export function normalizeMemoryHit(raw: unknown): SemanticMemoryHit {
  if (!isRecord(raw)) {
    return {
      id: "",
      source_task_id: "",
      entry_kind: "unknown",
      title: "",
      content: "",
      tags: [],
      tech_stack: [],
      confidence: null,
      score: null,
      vector_score: null,
      lexical_score: null,
      embedding_model: "",
      created_at: "",
    };
  }
  const entry = isRecord(raw.entry) ? raw.entry : raw;
  let sourceTaskId = "";
  const rawTaskId = entry.source_task_id ?? entry.task_id ?? raw.source_task_id ?? raw.task_id;
  if (rawTaskId != null) sourceTaskId = String(rawTaskId);
  const entryKind = firstNonEmptyString(entry.entry_kind, entry.kind, raw.entry_kind, raw.kind) || "unknown";
  const rawId = entry.id ?? raw.id;
  return {
    id: rawId != null ? String(rawId) : "",
    source_task_id: sourceTaskId,
    entry_kind: entryKind,
    title: firstString(entry.title, raw.title),
    content: firstString(entry.content, raw.content),
    tags: normalizeStringArray(entry.tags ?? raw.tags),
    tech_stack: normalizeStringArray(entry.tech_stack ?? raw.tech_stack),
    confidence: toFiniteNumberOrNull(entry.confidence ?? raw.confidence),
    score: toFiniteNumberOrNull(raw.score ?? entry.score),
    vector_score: toFiniteNumberOrNull(raw.vector_score ?? entry.vector_score),
    lexical_score: toFiniteNumberOrNull(raw.lexical_score ?? entry.lexical_score),
    embedding_model: firstString(entry.embedding_model, raw.embedding_model),
    created_at: normalizeCreatedAt(entry.created_at ?? raw.created_at),
  };
}

export function normalizeMemorySearchResponse(raw: unknown): SemanticMemoryHit[] {
  return unwrapList<unknown>(raw, "hits", "items", "entries", "results").map(normalizeMemoryHit);
}

function normalizeByKind(raw: unknown): Record<string, number> {
  const out: Record<string, number> = {};
  if (isRecord(raw)) {
    for (const [key, val] of Object.entries(raw)) {
      const k = key.trim();
      if (!k) continue;
      out[k] = toNonNegativeInt(val);
    }
    return out;
  }
  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (!isRecord(item)) continue;
      const k = firstNonEmptyString(item.entry_kind, item.kind);
      if (!k) continue;
      out[k] = toNonNegativeInt(item.count ?? item.total);
    }
  }
  return out;
}

function normalizeEmbeddingModels(raw: unknown): string[] {
  if (Array.isArray(raw)) {
    const seen = new Set<string>();
    const out: string[] = [];
    for (const item of raw) {
      let name = "";
      if (typeof item === "string") {
        name = item.trim();
      } else if (isRecord(item)) {
        const candidate = item.embedding_model ?? item.model ?? item.name;
        if (typeof candidate === "string") name = candidate.trim();
      }
      if (name && !seen.has(name)) {
        seen.add(name);
        out.push(name);
      }
    }
    return out;
  }
  if (isRecord(raw)) {
    return Object.keys(raw)
      .map((k) => k.trim())
      .filter(Boolean);
  }
  return [];
}

export function normalizeMemoryStats(raw: unknown): SemanticMemoryStats {
  if (!isRecord(raw)) {
    return {
      total_entries: 0,
      by_kind: {},
      distinct_tasks: 0,
      embedding_models: [],
    };
  }
  const byKind = normalizeByKind(raw.by_kind);
  const byKindSum = Object.values(byKind).reduce((sum, n) => sum + n, 0);
  const totalEntries = raw.total_entries != null ? toNonNegativeInt(raw.total_entries) : byKindSum;
  return {
    total_entries: totalEntries,
    by_kind: byKind,
    distinct_tasks: toNonNegativeInt(raw.distinct_tasks),
    embedding_models: normalizeEmbeddingModels(raw.distinct_embedding_models ?? raw.embedding_models),
  };
}

export function normalizeIndexTaskMemoryResult(raw: unknown, fallbackTaskId = ""): IndexTaskMemoryResult {
  if (!isRecord(raw)) {
    return { task_id: fallbackTaskId, indexed: 0, entries: [] };
  }
  const entries = normalizeMemorySearchResponse(raw.entries ?? raw.items ?? raw.hits);
  const indexed = raw.indexed != null ? toNonNegativeInt(raw.indexed, entries.length) : entries.length;
  return {
    task_id: raw.task_id != null ? String(raw.task_id) : fallbackTaskId,
    indexed,
    entries,
  };
}

export function normalizeDeleteMemoryResult(raw: unknown, fallbackId = ""): DeleteMemoryResult {
  if (!isRecord(raw)) {
    return { deleted: true, id: fallbackId };
  }
  return {
    deleted: raw.deleted !== false,
    id: raw.id != null ? String(raw.id) : fallbackId,
  };
}

async function memoryJson<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await apiFetch(path, {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (!r.ok) {
    throw new ApiError(await errorMessage(r, `${init?.method ?? "GET"} ${path}: ${r.status}`), r.status);
  }
  if (r.status === 204) return undefined as T;
  return r.json() as Promise<T>;
}

export async function searchMemory(
  params: SemanticMemorySearchParams = {},
  signal?: AbortSignal,
): Promise<SemanticMemoryHit[]> {
  const sp = new URLSearchParams();
  if (params.q !== undefined && params.q.trim() !== "") sp.set("q", params.q.trim());
  if (params.entry_kind && params.entry_kind !== "all") sp.set("entry_kind", params.entry_kind);
  if (params.tech_stack !== undefined && params.tech_stack.trim() !== "") {
    sp.set("tech_stack", params.tech_stack.trim());
  }
  if (params.exclude_task_id !== undefined && params.exclude_task_id.trim() !== "") {
    sp.set("exclude_task_id", params.exclude_task_id.trim());
  }
  if (typeof params.limit === "number" && Number.isFinite(params.limit) && params.limit > 0) {
    sp.set("limit", String(Math.floor(params.limit)));
  }
  const qs = sp.toString();
  const raw = await memoryJson<unknown>(`/memory/search${qs ? `?${qs}` : ""}`, { signal });
  return normalizeMemorySearchResponse(raw);
}

export async function getMemoryStats(signal?: AbortSignal): Promise<SemanticMemoryStats> {
  const raw = await memoryJson<unknown>("/memory/stats", { signal });
  return normalizeMemoryStats(raw);
}

export async function indexTaskMemory(taskId: string): Promise<IndexTaskMemoryResult> {
  const trimmed = taskId.trim();
  const raw = await memoryJson<unknown>(`/memory/index-task/${encodeURIComponent(trimmed)}`, {
    method: "POST",
  });
  return normalizeIndexTaskMemoryResult(raw, trimmed);
}

export async function deleteMemoryEntry(id: string): Promise<DeleteMemoryResult> {
  const raw = await memoryJson<unknown>(`/memory/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
  return normalizeDeleteMemoryResult(raw, id);
}

export const memoryApi = {
  search: searchMemory,
  stats: getMemoryStats,
  indexTask: indexTaskMemory,
  deleteEntry: deleteMemoryEntry,
};

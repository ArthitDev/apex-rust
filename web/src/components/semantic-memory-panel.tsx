"use client";

import * as React from "react";

import Link from "next/link";

import {
  AlertCircleIcon,
  CheckCircle2Icon,
  ChevronDownIcon,
  ChevronUpIcon,
  CpuIcon,
  DatabaseIcon,
  ExternalLinkIcon,
  LayersIcon,
  Loader2Icon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  SparklesIcon,
  TagIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import {
  type IndexTaskMemoryResult,
  memoryApi,
  type SemanticMemoryHit,
  type SemanticMemoryStats,
} from "@/lib/memory-api";
import type { Task } from "@/lib/types";
import { cn } from "@/lib/utils";

const KNOWN_KINDS = ["lesson", "finding", "dreamer_batch", "technique"] as const;
const LIMIT_OPTIONS = ["10", "20", "50", "100"] as const;

function kindLabel(kind: string): string {
  switch (kind) {
    case "lesson":
      return t("Lesson");
    case "finding":
      return t("Finding");
    case "dreamer_batch":
      return t("Dreamer batch");
    case "technique":
      return t("Technique");
    default:
      return kind;
  }
}

function kindBadgeClass(kind: string): string {
  switch (kind) {
    case "lesson":
      return "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300";
    case "finding":
      return "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    case "dreamer_batch":
      return "border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300";
    case "technique":
      return "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
    default:
      return "border-border bg-muted text-muted-foreground";
  }
}

function formatScore(score: number): string {
  if (score >= 0 && score <= 1) {
    return `${Math.round(score * 100)}%`;
  }
  return score.toFixed(2);
}

function scoreBadgeClass(score: number): string {
  const normalized = score >= 0 && score <= 1 ? score : Math.min(1, Math.max(0, score));
  if (normalized >= 0.75) {
    return "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
  }
  if (normalized >= 0.45) {
    return "border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300";
  }
  return "border-border bg-muted text-muted-foreground";
}

function formatTimestamp(raw: string): string {
  if (!raw) return "";
  const ms = Date.parse(raw);
  if (Number.isNaN(ms)) return raw;
  return formatShortDateTime(ms, { year: true, seconds: false, empty: "" });
}

interface SearchFilters {
  q: string;
  entryKind: string;
  techStack: string;
  excludeTaskId: string;
  limit: number;
}

export interface SemanticMemoryPanelProps {
  defaultExcludeTaskId?: string;
  className?: string;
}

export function SemanticMemoryPanel({ defaultExcludeTaskId = "", className }: SemanticMemoryPanelProps) {
  // ---- stats state ----
  const [stats, setStats] = React.useState<SemanticMemoryStats | null>(null);
  const [statsLoading, setStatsLoading] = React.useState(true);
  const [statsError, setStatsError] = React.useState("");

  // ---- search & filter state ----
  const [draftQ, setDraftQ] = React.useState("");
  const [draftTechStack, setDraftTechStack] = React.useState("");
  const [draftExcludeTaskId, setDraftExcludeTaskId] = React.useState(defaultExcludeTaskId);
  const [appliedFilters, setAppliedFilters] = React.useState<SearchFilters>({
    q: "",
    entryKind: "all",
    techStack: "",
    excludeTaskId: defaultExcludeTaskId,
    limit: 20,
  });

  const [hits, setHits] = React.useState<SemanticMemoryHit[]>([]);
  const [searchLoading, setSearchLoading] = React.useState(false);
  const [searchError, setSearchError] = React.useState("");
  const [expandedIds, setExpandedIds] = React.useState<Set<string>>(() => new Set());

  // ---- delete state ----
  const [deleteTarget, setDeleteTarget] = React.useState<SemanticMemoryHit | null>(null);
  const [deleting, setDeleting] = React.useState(false);

  // ---- index task modal state ----
  const [indexOpen, setIndexOpen] = React.useState(false);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [tasksLoading, setTasksLoading] = React.useState(false);
  const [indexTaskId, setIndexTaskId] = React.useState("");
  const [indexing, setIndexing] = React.useState(false);
  const [indexResult, setIndexResult] = React.useState<IndexTaskMemoryResult | null>(null);
  const [indexError, setIndexError] = React.useState("");

  const searchAbortRef = React.useRef<AbortController | null>(null);

  const loadStats = React.useCallback(async (signal?: AbortSignal) => {
    setStatsLoading(true);
    setStatsError("");
    try {
      const next = await memoryApi.stats(signal);
      if (!signal?.aborted) setStats(next);
    } catch (err) {
      if (signal?.aborted) return;
      setStatsError(err instanceof Error ? err.message : t("Failed to load semantic memory statistics"));
    } finally {
      if (!signal?.aborted) setStatsLoading(false);
    }
  }, []);

  const runSearch = React.useCallback(async (filters: SearchFilters) => {
    searchAbortRef.current?.abort();
    const q = filters.q.trim();
    if (!q) {
      searchAbortRef.current = null;
      setHits([]);
      setSearchError("");
      setSearchLoading(false);
      return;
    }

    const ctl = new AbortController();
    searchAbortRef.current = ctl;

    setSearchLoading(true);
    setSearchError("");
    try {
      const results = await memoryApi.search(
        {
          q,
          entry_kind: filters.entryKind,
          tech_stack: filters.techStack,
          exclude_task_id: filters.excludeTaskId,
          limit: filters.limit,
        },
        ctl.signal,
      );
      if (!ctl.signal.aborted) {
        setHits(results);
      }
    } catch (err) {
      if (ctl.signal.aborted) return;
      setSearchError(err instanceof Error ? err.message : t("Failed to search semantic memory"));
    } finally {
      if (!ctl.signal.aborted) {
        setSearchLoading(false);
      }
    }
  }, []);

  React.useEffect(() => {
    const ctl = new AbortController();
    void loadStats(ctl.signal);
    return () => ctl.abort();
  }, [loadStats]);

  React.useEffect(() => {
    void runSearch(appliedFilters);
    return () => {
      searchAbortRef.current?.abort();
    };
  }, [appliedFilters, runSearch]);

  const handleRefreshAll = React.useCallback(async () => {
    await Promise.all([loadStats(), runSearch(appliedFilters)]);
  }, [appliedFilters, loadStats, runSearch]);

  function handleSubmitSearch(e: React.FormEvent) {
    e.preventDefault();
    setAppliedFilters((prev) => ({
      ...prev,
      q: draftQ.trim(),
      techStack: draftTechStack.trim(),
      excludeTaskId: draftExcludeTaskId.trim(),
    }));
  }

  function handleKindChange(nextKind: string) {
    setAppliedFilters((prev) => ({
      ...prev,
      q: draftQ.trim(),
      techStack: draftTechStack.trim(),
      excludeTaskId: draftExcludeTaskId.trim(),
      entryKind: nextKind,
    }));
  }

  function handleLimitChange(nextLimit: string) {
    const parsed = Number.parseInt(nextLimit, 10);
    if (!Number.isFinite(parsed) || parsed <= 0) return;
    setAppliedFilters((prev) => ({
      ...prev,
      q: draftQ.trim(),
      techStack: draftTechStack.trim(),
      excludeTaskId: draftExcludeTaskId.trim(),
      limit: parsed,
    }));
  }

  function handleResetFilters() {
    setDraftQ("");
    setDraftTechStack("");
    setDraftExcludeTaskId(defaultExcludeTaskId);
    setAppliedFilters({
      q: "",
      entryKind: "all",
      techStack: "",
      excludeTaskId: defaultExcludeTaskId,
      limit: 20,
    });
  }

  function toggleExpand(id: string) {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  async function handleConfirmDelete() {
    if (!deleteTarget) return;
    const target = deleteTarget;
    setDeleting(true);
    try {
      await memoryApi.deleteEntry(target.id);
      setHits((prev) => prev.filter((item) => item.id !== target.id));
      setDeleteTarget(null);
      toast.success(t("Memory entry deleted"));
      void loadStats();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Failed to delete memory entry"));
    } finally {
      setDeleting(false);
    }
  }

  function handleOpenIndexModal() {
    setIndexOpen(true);
    setIndexResult(null);
    setIndexError("");
    if (tasks.length === 0) {
      setTasksLoading(true);
      void api
        .tasks()
        .then((res) => {
          setTasks(res.tasks);
        })
        .catch(() => {
          // Manual task ID input remains available if task listing fails.
        })
        .finally(() => {
          setTasksLoading(false);
        });
    }
  }

  async function handleIndexTaskSubmit(e: React.FormEvent) {
    e.preventDefault();
    const id = indexTaskId.trim();
    if (!id) return;
    setIndexing(true);
    setIndexError("");
    setIndexResult(null);
    try {
      const res = await memoryApi.indexTask(id);
      setIndexResult(res);
      toast.success(
        t("Indexed {count} memory entries for task #{id}", {
          count: res.indexed,
          id: res.task_id || id,
        }),
      );
      void handleRefreshAll();
    } catch (err) {
      const msg = err instanceof Error ? err.message : t("Failed to index task memories");
      setIndexError(msg);
      toast.error(msg);
    } finally {
      setIndexing(false);
    }
  }

  const hasActiveFilters =
    appliedFilters.q !== "" ||
    appliedFilters.entryKind !== "all" ||
    appliedFilters.techStack !== "" ||
    appliedFilters.excludeTaskId !== defaultExcludeTaskId;

  // Preserve known kinds in canonical order, plus any extra kinds returned by the backend.
  const orderedKinds = React.useMemo(() => {
    const byKind = stats?.by_kind ?? {};
    const extras = Object.keys(byKind).filter((k) => !(KNOWN_KINDS as readonly string[]).includes(k));
    return [...KNOWN_KINDS, ...extras.sort()];
  }, [stats]);

  const anyRefreshing = statsLoading || searchLoading;

  let statsSection: React.ReactNode;
  if (statsError) {
    statsSection = (
      <Alert variant="destructive">
        <AlertCircleIcon />
        <AlertTitle>{t("Statistics unavailable")}</AlertTitle>
        <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
          <span>{statsError}</span>
          <Button variant="outline" size="xs" onClick={() => void loadStats()}>
            {t("Retry")}
          </Button>
        </AlertDescription>
      </Alert>
    );
  } else if (statsLoading && !stats) {
    statsSection = (
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Skeleton className="h-28 rounded-xl" />
        <Skeleton className="h-28 rounded-xl" />
        <Skeleton className="h-28 rounded-xl" />
        <Skeleton className="h-28 rounded-xl" />
      </div>
    );
  } else {
    statsSection = (
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Card size="sm">
          <CardHeader className="pb-0">
            <CardDescription className="flex items-center justify-between text-xs">
              <span>{t("Total Memories")}</span>
              <DatabaseIcon className="size-3.5 text-muted-foreground" />
            </CardDescription>
            <CardTitle className="font-semibold text-2xl tabular-nums">{stats?.total_entries ?? 0}</CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground text-xs">
            {t("Indexed cross-task knowledge entries")}
          </CardContent>
        </Card>

        <Card size="sm">
          <CardHeader className="pb-0">
            <CardDescription className="flex items-center justify-between text-xs">
              <span>{t("Distinct Tasks")}</span>
              <LayersIcon className="size-3.5 text-muted-foreground" />
            </CardDescription>
            <CardTitle className="font-semibold text-2xl tabular-nums">{stats?.distinct_tasks ?? 0}</CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground text-xs">
            {t("Source engagements contributing memories")}
          </CardContent>
        </Card>

        <Card size="sm">
          <CardHeader className="pb-0">
            <CardDescription className="flex items-center justify-between text-xs">
              <span>{t("Embedding Models")}</span>
              <CpuIcon className="size-3.5 text-muted-foreground" />
            </CardDescription>
            <CardTitle className="font-semibold text-2xl tabular-nums">{stats?.embedding_models.length ?? 0}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-1">
            {stats?.embedding_models.length ? (
              stats.embedding_models.map((model) => (
                <Badge key={model} variant="secondary" className="max-w-full truncate font-mono text-[10px]">
                  {model}
                </Badge>
              ))
            ) : (
              <span className="text-muted-foreground text-xs">{t("No embedding models recorded")}</span>
            )}
          </CardContent>
        </Card>

        <Card size="sm">
          <CardHeader className="pb-0">
            <CardDescription className="flex items-center justify-between text-xs">
              <span>{t("Breakdown by Kind")}</span>
              <SparklesIcon className="size-3.5 text-muted-foreground" />
            </CardDescription>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-1.5 pt-1">
            {orderedKinds.map((kind) => {
              const count = stats?.by_kind[kind] ?? 0;
              const active = appliedFilters.entryKind === kind;
              return (
                <button
                  key={kind}
                  type="button"
                  onClick={() => handleKindChange(active ? "all" : kind)}
                  className={cn(
                    "flex items-center justify-between gap-1 rounded-md border px-2 py-1 text-left text-xs transition-colors",
                    active
                      ? "border-primary bg-primary/10 text-foreground"
                      : "border-border/60 bg-muted/30 hover:bg-muted/60",
                  )}
                >
                  <span className="truncate">{kindLabel(kind)}</span>
                  <span className="font-medium font-mono tabular-nums">{count}</span>
                </button>
              );
            })}
          </CardContent>
        </Card>
      </div>
    );
  }

  let resultsSection: React.ReactNode;
  if (searchError) {
    resultsSection = (
      <Alert variant="destructive">
        <AlertCircleIcon />
        <AlertTitle>{t("Search failed")}</AlertTitle>
        <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
          <span>{searchError}</span>
          <Button variant="outline" size="xs" onClick={() => void runSearch(appliedFilters)}>
            {t("Retry")}
          </Button>
        </AlertDescription>
      </Alert>
    );
  } else if (searchLoading) {
    resultsSection = (
      <div className="flex flex-col gap-3">
        <Skeleton className="h-28 w-full rounded-xl" />
        <Skeleton className="h-28 w-full rounded-xl" />
        <Skeleton className="h-28 w-full rounded-xl" />
      </div>
    );
  } else if (!appliedFilters.q) {
    const emptyIndex = stats !== null && stats.total_entries === 0;
    resultsSection = (
      <Empty className="border bg-card/40 py-12">
        <EmptyHeader>
          <EmptyMedia variant="icon">{emptyIndex ? <DatabaseIcon /> : <SearchIcon />}</EmptyMedia>
          <EmptyTitle>{emptyIndex ? t("No semantic memories indexed yet") : t("Search semantic memory")}</EmptyTitle>
          <EmptyDescription>
            {emptyIndex
              ? t("Index a completed or active task to populate cross-task semantic memory.")
              : t("Enter a search query above to find matching lessons, findings, and techniques.")}
          </EmptyDescription>
        </EmptyHeader>
        <EmptyContent>
          {hasActiveFilters ? (
            <Button variant="outline" size="sm" onClick={handleResetFilters}>
              {t("Clear filters")}
            </Button>
          ) : (
            <Button size="sm" onClick={handleOpenIndexModal}>
              <PlusIcon className="size-3.5" />
              {t("Index Task")}
            </Button>
          )}
        </EmptyContent>
      </Empty>
    );
  } else if (hits.length === 0) {
    resultsSection = (
      <Empty className="border bg-card/40 py-12">
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <DatabaseIcon />
          </EmptyMedia>
          <EmptyTitle>{t("No matching memories")}</EmptyTitle>
          <EmptyDescription>{t("Try broadening your search query or clearing active filters.")}</EmptyDescription>
        </EmptyHeader>
        <EmptyContent>
          <Button variant="outline" size="sm" onClick={handleResetFilters}>
            {t("Clear filters")}
          </Button>
        </EmptyContent>
      </Empty>
    );
  } else {
    resultsSection = (
      <div className="flex flex-col gap-3">
        <div className="flex items-center justify-between px-0.5 text-muted-foreground text-xs">
          <span>{t("Showing {count} memory entries", { count: hits.length })}</span>
        </div>

        {hits.map((hit) => {
          const expanded = expandedIds.has(hit.id);
          const timestamp = formatTimestamp(hit.created_at);
          return (
            <Card key={hit.id || `${hit.source_task_id}-${hit.title}`} size="sm" className="transition-colors">
              <CardHeader className="gap-2 pb-0">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                    <Badge variant="outline" className={cn("text-[11px]", kindBadgeClass(hit.entry_kind))}>
                      {kindLabel(hit.entry_kind)}
                    </Badge>
                    <CardTitle className="min-w-0 truncate font-medium text-sm" title={hit.title}>
                      {hit.title || t("(untitled)")}
                    </CardTitle>
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                    {hit.score !== null && (
                      <Badge
                        variant="outline"
                        className={cn("font-mono text-[11px] tabular-nums", scoreBadgeClass(hit.score))}
                      >
                        {t("Match {score}", { score: formatScore(hit.score) })}
                      </Badge>
                    )}
                    {hit.confidence !== null && (
                      <Badge variant="outline" className="font-mono text-[11px] tabular-nums">
                        {t("Confidence {value}", { value: formatScore(hit.confidence) })}
                      </Badge>
                    )}
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() => toggleExpand(hit.id)}
                      aria-expanded={expanded}
                    >
                      {expanded ? <ChevronUpIcon className="size-3.5" /> : <ChevronDownIcon className="size-3.5" />}
                      {expanded ? t("Collapse") : t("Details")}
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-xs"
                      className="text-muted-foreground hover:text-destructive"
                      onClick={() => setDeleteTarget(hit)}
                      aria-label={t("Delete memory entry")}
                      title={t("Delete memory entry")}
                    >
                      <Trash2Icon className="size-3.5" />
                    </Button>
                  </div>
                </div>

                {/* Metadata line */}
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-muted-foreground text-xs">
                  {hit.source_task_id && (
                    <Link
                      href={`/function/tasks/detail?id=${encodeURIComponent(hit.source_task_id)}`}
                      className="inline-flex items-center gap-1 font-mono hover:text-foreground hover:underline"
                    >
                      <span>{t("Task #{id}", { id: hit.source_task_id })}</span>
                      <ExternalLinkIcon className="size-3" />
                    </Link>
                  )}
                  {hit.embedding_model && (
                    <span className="inline-flex items-center gap-1 font-mono text-[11px]">
                      <CpuIcon className="size-3" />
                      {hit.embedding_model}
                    </span>
                  )}
                  {timestamp && <span className="tabular-nums">{timestamp}</span>}
                </div>
              </CardHeader>

              <CardContent className="space-y-2.5">
                {/* Tags & Tech stack pills */}
                {(hit.tech_stack.length > 0 || hit.tags.length > 0) && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    {hit.tech_stack.map((tech) => (
                      <Badge key={`tech-${tech}`} variant="secondary" className="gap-1 font-mono text-[11px]">
                        <CpuIcon className="size-2.5" />
                        {tech}
                      </Badge>
                    ))}
                    {hit.tags.map((tag) => (
                      <Badge key={`tag-${tag}`} variant="outline" className="gap-1 text-[11px]">
                        <TagIcon className="size-2.5" />
                        {tag}
                      </Badge>
                    ))}
                  </div>
                )}

                {/* Content preview / expanded view */}
                {expanded ? (
                  <div className="space-y-2 rounded-lg border bg-muted/30 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2 text-muted-foreground text-xs">
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px]">
                        <span>{`ID: ${hit.id || "—"}`}</span>
                        {hit.vector_score !== null && (
                          <span>{t("Vector: {score}", { score: hit.vector_score.toFixed(3) })}</span>
                        )}
                        {hit.lexical_score !== null && (
                          <span>{t("Lexical: {score}", { score: hit.lexical_score.toFixed(3) })}</span>
                        )}
                      </div>
                      <CopyButton text={hit.content} size="xs" variant="ghost" />
                    </div>
                    <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-words font-sans text-foreground/90 text-xs leading-relaxed">
                      {hit.content || t("(no content)")}
                    </pre>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => toggleExpand(hit.id)}
                    className="line-clamp-3 w-full cursor-pointer whitespace-pre-wrap text-left text-muted-foreground text-xs leading-relaxed hover:text-foreground/90"
                  >
                    {hit.content || t("(no content)")}
                  </button>
                )}
              </CardContent>
            </Card>
          );
        })}
      </div>
    );
  }

  return (
    <div className={cn("flex flex-col gap-5", className)}>
      {/* ---- Header Actions ---- */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <DatabaseIcon className="mt-0.5 size-5 shrink-0 text-primary" />
          <div>
            <h1 className="font-semibold text-lg leading-tight">{t("Semantic Memory")}</h1>
            <p className="mt-0.5 text-muted-foreground text-sm">
              {t("Search cross-task lessons, findings, dreamer batches, and reusable techniques")}
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void handleRefreshAll()} disabled={anyRefreshing}>
            <RefreshCwIcon className={cn("size-3.5", anyRefreshing && "animate-spin")} />
            {t("Refresh")}
          </Button>
          <Button size="sm" onClick={handleOpenIndexModal}>
            <PlusIcon className="size-3.5" />
            {t("Index Task")}
          </Button>
        </div>
      </div>

      {/* ---- Summary KPI Cards ---- */}
      {statsSection}

      {/* ---- Search & Filters ---- */}
      <Card size="sm">
        <CardContent className="space-y-3 pt-1">
          <form onSubmit={handleSubmitSearch} className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-60 flex-1">
                <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  value={draftQ}
                  onChange={(e) => setDraftQ(e.target.value)}
                  placeholder={t("Search lessons, findings, techniques, or attack patterns…")}
                  className="pr-8 pl-8"
                  aria-label={t("Search semantic memory")}
                />
                {draftQ && (
                  <button
                    type="button"
                    onClick={() => {
                      setDraftQ("");
                      if (appliedFilters.q !== "") {
                        setAppliedFilters((prev) => ({ ...prev, q: "" }));
                      }
                    }}
                    className="absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                    aria-label={t("Clear search")}
                  >
                    <XIcon className="size-3.5" />
                  </button>
                )}
              </div>
              <Button type="submit" size="sm" disabled={searchLoading}>
                {searchLoading ? (
                  <Loader2Icon className="size-3.5 animate-spin" />
                ) : (
                  <SearchIcon className="size-3.5" />
                )}
                {t("Search")}
              </Button>
            </div>

            <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
              <div className="space-y-1">
                <Label className="text-muted-foreground text-xs">{t("Entry kind")}</Label>
                <Select value={appliedFilters.entryKind} onValueChange={handleKindChange}>
                  <SelectTrigger className="h-8 text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t("All kinds")}</SelectItem>
                    {orderedKinds.map((kind) => (
                      <SelectItem key={kind} value={kind}>
                        {kindLabel(kind)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-1">
                <Label className="text-muted-foreground text-xs">{t("Tech stack")}</Label>
                <Input
                  value={draftTechStack}
                  onChange={(e) => setDraftTechStack(e.target.value)}
                  placeholder={t("e.g. nginx, php, jwt")}
                  className="h-8 text-xs"
                />
              </div>

              <div className="space-y-1">
                <Label className="text-muted-foreground text-xs">{t("Exclude task ID")}</Label>
                <Input
                  value={draftExcludeTaskId}
                  onChange={(e) => setDraftExcludeTaskId(e.target.value)}
                  placeholder={t("Optional task ID")}
                  className="h-8 font-mono text-xs"
                />
              </div>

              <div className="space-y-1">
                <Label className="text-muted-foreground text-xs">{t("Result limit")}</Label>
                <div className="flex items-center gap-2">
                  <Select value={String(appliedFilters.limit)} onValueChange={handleLimitChange}>
                    <SelectTrigger className="h-8 flex-1 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {LIMIT_OPTIONS.map((opt) => (
                        <SelectItem key={opt} value={opt}>
                          {t("{count} results", { count: opt })}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {hasActiveFilters && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      className="h-8 px-2 text-xs"
                      onClick={handleResetFilters}
                    >
                      {t("Reset")}
                    </Button>
                  )}
                </div>
              </div>
            </div>
          </form>
        </CardContent>
      </Card>

      {/* ---- Results List ---- */}
      {resultsSection}

      {/* ---- Index Task Modal ---- */}
      <Dialog open={indexOpen} onOpenChange={setIndexOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t("Index Task into Semantic Memory")}</DialogTitle>
            <DialogDescription>
              {t("Extract and embed findings and lessons from a task so future engagements can retrieve them.")}
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={(e) => void handleIndexTaskSubmit(e)} className="space-y-4">
            {tasks.length > 0 && (
              <div className="space-y-1.5">
                <Label className="text-xs">{t("Select existing task")}</Label>
                <Select
                  value={tasks.some((task) => task.id === indexTaskId) ? indexTaskId : ""}
                  onValueChange={(val) => setIndexTaskId(val)}
                >
                  <SelectTrigger className="w-full text-xs">
                    <SelectValue placeholder={t("Choose a task…")} />
                  </SelectTrigger>
                  <SelectContent>
                    {tasks.map((task) => {
                      const label = task.name?.trim() || task.description?.trim() || t("(untitled)");
                      return (
                        <SelectItem key={task.id} value={task.id}>
                          {`#${task.id} — ${label.slice(0, 60)}`}
                        </SelectItem>
                      );
                    })}
                  </SelectContent>
                </Select>
              </div>
            )}

            <div className="space-y-1.5">
              <Label htmlFor="memory-index-task-id" className="text-xs">
                {t("Task ID")}
              </Label>
              <Input
                id="memory-index-task-id"
                value={indexTaskId}
                onChange={(e) => setIndexTaskId(e.target.value)}
                placeholder={tasksLoading ? t("Loading tasks…") : t("Enter task ID (e.g. 42)")}
                className="font-mono text-xs"
              />
            </div>

            {indexError && (
              <Alert variant="destructive">
                <AlertCircleIcon />
                <AlertDescription>{indexError}</AlertDescription>
              </Alert>
            )}

            {indexResult && (
              <Alert>
                <CheckCircle2Icon className="text-emerald-600 dark:text-emerald-400" />
                <AlertTitle>
                  {t("Indexed {count} memory entries for task #{id}", {
                    count: indexResult.indexed,
                    id: indexResult.task_id,
                  })}
                </AlertTitle>
                {indexResult.entries.length > 0 && (
                  <AlertDescription>
                    <ul className="mt-1.5 max-h-36 space-y-1 overflow-y-auto text-xs">
                      {indexResult.entries.map((entry) => (
                        <li key={entry.id || entry.title} className="flex items-center gap-1.5 truncate">
                          <Badge
                            variant="outline"
                            className={cn("shrink-0 text-[10px]", kindBadgeClass(entry.entry_kind))}
                          >
                            {kindLabel(entry.entry_kind)}
                          </Badge>
                          <span className="truncate">{entry.title || t("(untitled)")}</span>
                        </li>
                      ))}
                    </ul>
                  </AlertDescription>
                )}
              </Alert>
            )}

            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setIndexOpen(false)}>
                {t("Close")}
              </Button>
              <Button type="submit" disabled={indexing || !indexTaskId.trim()}>
                {indexing && <Loader2Icon className="size-3.5 animate-spin" />}
                {indexing ? t("Indexing…") : t("Index Task")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* ---- Delete Confirmation Dialog ---- */}
      <AlertDialog open={deleteTarget !== null} onOpenChange={(open) => !open && !deleting && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Delete memory entry?")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t(
                '"{title}" will be permanently removed from semantic memory and will no longer appear in cross-task searches. This action cannot be undone.',
                { title: deleteTarget?.title || deleteTarget?.id || t("(untitled)") },
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deleting}
              onClick={(e) => {
                e.preventDefault();
                void handleConfirmDelete();
              }}
            >
              {deleting && <Loader2Icon className="size-3.5 animate-spin" />}
              {t("Delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

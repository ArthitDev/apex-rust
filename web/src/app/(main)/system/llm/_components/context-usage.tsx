"use client";

// Context usage: how large the prompts sent to the model are and how much of them the provider cache served,
// from GET /llm/context/summary. Without a task it covers every recorded call; with one it covers only that task.

import * as React from "react";

import { Loader2Icon, RefreshCwIcon } from "lucide-react";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { formatTokens } from "@/lib/format";
import type { LLMContextSectionShares } from "@/lib/types";

import {
  CONTEXT_SECTIONS,
  contextUsageReducer,
  initialContextUsageState,
  sectionBarWidths,
  summarizeTotals,
} from "../_state/context-usage.reducer";

const ALL_TASKS = "__all__";

const SECTION_STYLE: Record<(typeof CONTEXT_SECTIONS)[number], { label: () => string; swatch: string }> = {
  system_static: { label: () => t("System prompt (static)"), swatch: "bg-sky-500" },
  system_dynamic: { label: () => t("System prompt (dynamic)"), swatch: "bg-cyan-500" },
  tools: { label: () => t("Tool definitions"), swatch: "bg-violet-500" },
  messages_user: { label: () => t("User messages"), swatch: "bg-emerald-500" },
  messages_assistant: { label: () => t("Assistant messages"), swatch: "bg-amber-500" },
  messages_other: { label: () => t("Other messages"), swatch: "bg-rose-500" },
};

function percent(fraction: number): string {
  return new Intl.NumberFormat(intlLocale, { style: "percent", maximumFractionDigits: 1 }).format(fraction);
}

function Stat({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className="rounded-lg border bg-muted/20 px-3 py-2">
      <div className="text-[10px] text-muted-foreground">{label}</div>
      <div className="mt-0.5 font-semibold text-lg tabular-nums">{value}</div>
      {hint && <div className="text-[11px] text-muted-foreground">{hint}</div>}
    </div>
  );
}

// Stacked bar of the input-token shares per context section, with the same numbers listed as text.
function SectionShares({ shares }: { shares: LLMContextSectionShares }) {
  const widths = sectionBarWidths(shares);
  return (
    <div className="space-y-2">
      <div className="flex h-3 w-full overflow-hidden rounded-full bg-muted">
        {widths.map(({ key, pct }) => (
          <div
            key={key}
            className={SECTION_STYLE[key].swatch}
            style={{ width: `${pct}%` }}
            title={`${SECTION_STYLE[key].label()} · ${percent(shares[key])}`}
          />
        ))}
      </div>
      <ul className="grid gap-x-6 gap-y-1 text-xs sm:grid-cols-2 lg:grid-cols-3">
        {CONTEXT_SECTIONS.map((key) => (
          <li key={key} className="flex items-center gap-2">
            <span className={`size-2 shrink-0 rounded-full ${SECTION_STYLE[key].swatch}`} aria-hidden />
            <span className="min-w-0 flex-1 truncate">{SECTION_STYLE[key].label()}</span>
            <span className="text-muted-foreground tabular-nums">{percent(shares[key])}</span>
          </li>
        ))}
      </ul>
      <p className="text-[11px] text-muted-foreground">
        {t("Tool results make up {share} of the input tokens, counted inside the message sections.", {
          share: percent(shares.tool_result_subset),
        })}
      </p>
    </div>
  );
}

export function ContextUsagePanel() {
  const [state, dispatch] = React.useReducer(contextUsageReducer, initialContextUsageState);
  const { task, tasks, summary, loading, error } = state;

  React.useEffect(() => {
    let cancelled = false;
    api
      .llmTasks()
      .then((res) => {
        if (!cancelled) dispatch({ type: "tasksLoaded", tasks: res.tasks });
      })
      .catch((e) => console.error("Failed to load LLM tasks for the context usage picker:", e));
    return () => {
      cancelled = true;
    };
  }, []);

  const [reloadTick, setReloadTick] = React.useState(0);
  React.useEffect(() => {
    // reloadTick only re-runs this effect (Refresh button).
    void reloadTick;
    let cancelled = false;
    dispatch({ type: "loadStarted" });
    api
      .llmContextSummary(task || undefined)
      .then((res) => {
        if (!cancelled) dispatch({ type: "loaded", task, summary: res });
      })
      .catch((e: Error) => {
        if (!cancelled) dispatch({ type: "loadFailed", task, error: e.message });
      });
    return () => {
      cancelled = true;
    };
  }, [task, reloadTick]);

  const totals = React.useMemo(() => (summary ? summarizeTotals(summary) : null), [summary]);
  const taskStat = task ? (summary?.top_tasks.find((s) => s.task_id === task) ?? null) : null;
  const empty = summary !== null && summary.by_worker_model.length === 0;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <p className="max-w-3xl text-muted-foreground text-xs">
          {t(
            "Size of the prompts sent to the model and how much of them the provider cache served. Pick a task to see only its calls.",
          )}
        </p>
        <div className="flex items-end gap-2">
          <div className="space-y-1">
            <Label htmlFor="context-task" className="text-[11px] text-muted-foreground">
              {t("Task")}
            </Label>
            <Select
              value={task === "" ? ALL_TASKS : task}
              onValueChange={(v) => dispatch({ type: "taskChanged", task: v === ALL_TASKS ? "" : v })}
            >
              <SelectTrigger id="context-task" size="sm" className="w-56 font-mono text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ALL_TASKS}>{t("All tasks")}</SelectItem>
                {task !== "" && !tasks.some((x) => x.task_id === task) && <SelectItem value={task}>{task}</SelectItem>}
                {tasks.map((x) => (
                  <SelectItem key={x.task_id} value={x.task_id} className="font-mono text-xs">
                    {x.task_id}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <Button variant="outline" size="sm" onClick={() => setReloadTick((n) => n + 1)} disabled={loading}>
            <RefreshCwIcon className={loading ? "animate-spin" : undefined} />
            {t("Refresh")}
          </Button>
        </div>
      </div>

      {error && (
        <Alert variant="destructive" className="py-2">
          <AlertDescription className="text-xs">{error}</AlertDescription>
        </Alert>
      )}

      {summary === null && loading && !error && (
        <div className="flex items-center justify-center gap-2 rounded-lg border border-dashed p-10 text-muted-foreground text-sm">
          <Loader2Icon className="size-4 animate-spin" />
          {t("Loading context usage…")}
        </div>
      )}

      {empty && (
        <div className="rounded-lg border border-dashed p-10 text-center text-muted-foreground text-sm">
          {task
            ? t("No context usage recorded for this task.")
            : t("No context usage recorded yet. Statistics appear after the agents make their first LLM calls.")}
        </div>
      )}

      {summary && totals && !empty && (
        <>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            <Stat label={t("Calls")} value={totals.calls.toLocaleString(intlLocale)} />
            <Stat label={t("Input tokens")} value={formatTokens(totals.inputTokens)} />
            <Stat label={t("Output tokens")} value={formatTokens(totals.outputTokens)} />
            <Stat
              label={t("Cache read")}
              value={formatTokens(totals.cacheReadTokens)}
              hint={t("{share} of input", { share: percent(totals.cacheReadRatio) })}
            />
            <Stat label={t("Cache write")} value={formatTokens(totals.cacheWriteTokens)} />
          </div>

          <Card className="overflow-auto p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("Worker")}</TableHead>
                  <TableHead>{t("Model")}</TableHead>
                  <TableHead className="text-right">{t("Calls")}</TableHead>
                  <TableHead className="text-right">{t("Input tokens")}</TableHead>
                  <TableHead className="text-right">{t("Output tokens")}</TableHead>
                  <TableHead className="text-right">{t("Cache hit")}</TableHead>
                  <TableHead className="text-right">{t("Input p90")}</TableHead>
                  <TableHead className="text-right">{t("Input max")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {summary.by_worker_model.map((g) => (
                  <TableRow key={`${g.worker}|${g.model}`}>
                    <TableCell className="font-mono text-xs">{g.worker}</TableCell>
                    <TableCell className="font-mono text-xs">{g.model}</TableCell>
                    <TableCell className="text-right tabular-nums">{g.calls}</TableCell>
                    <TableCell className="text-right tabular-nums">{formatTokens(g.input_tokens_total)}</TableCell>
                    <TableCell className="text-right tabular-nums">{formatTokens(g.output_tokens_total)}</TableCell>
                    <TableCell className="text-right tabular-nums">{percent(g.cache_read_ratio)}</TableCell>
                    <TableCell className="text-right tabular-nums">{formatTokens(Math.round(g.input_p90))}</TableCell>
                    <TableCell className="text-right tabular-nums">{formatTokens(g.input_max)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Card>

          {taskStat ? (
            <div className="space-y-2">
              <Label className="text-muted-foreground text-xs">{t("Context composition of this task")}</Label>
              <SectionShares shares={taskStat.shares} />
            </div>
          ) : (
            summary.top_tasks.length > 0 && (
              <div className="space-y-2">
                <Label className="text-muted-foreground text-xs">{t("Tasks with the most input tokens")}</Label>
                <Card className="overflow-auto p-0">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t("Task")}</TableHead>
                        <TableHead className="text-right">{t("Calls")}</TableHead>
                        <TableHead className="text-right">{t("Input tokens")}</TableHead>
                        <TableHead className="text-right">{t("Cache hit")}</TableHead>
                        <TableHead className="text-right">{t("Input p90")}</TableHead>
                        <TableHead className="text-right">{t("Input max")}</TableHead>
                        <TableHead className="w-24" />
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {summary.top_tasks.map((s) => (
                        <TableRow key={s.task_id}>
                          <TableCell className="font-mono text-xs">{s.task_id}</TableCell>
                          <TableCell className="text-right tabular-nums">{s.calls}</TableCell>
                          <TableCell className="text-right tabular-nums">
                            {formatTokens(s.input_tokens_total)}
                          </TableCell>
                          <TableCell className="text-right tabular-nums">{percent(s.cache_read_ratio)}</TableCell>
                          <TableCell className="text-right tabular-nums">
                            {formatTokens(Math.round(s.input_p90))}
                          </TableCell>
                          <TableCell className="text-right tabular-nums">{formatTokens(s.input_max)}</TableCell>
                          <TableCell className="text-right">
                            <Button
                              variant="ghost"
                              size="sm"
                              className="h-7"
                              onClick={() => dispatch({ type: "taskChanged", task: s.task_id })}
                            >
                              {t("Details")}
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </Card>
              </div>
            )
          )}
        </>
      )}
    </div>
  );
}

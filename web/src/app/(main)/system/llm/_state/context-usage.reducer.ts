import type { LLMContextSectionShares, LLMContextSummary, LLMTask } from "@/lib/types";

export type ContextUsageState = {
  /** Task id the summary is scoped to; "" = all tasks. */
  task: string;
  /** Task picker options. */
  tasks: LLMTask[];
  /** Last successful summary for `task`; null until the first load settles. */
  summary: LLMContextSummary | null;
  loading: boolean;
  error: string | null;
};

export type ContextUsageAction =
  | { type: "tasksLoaded"; tasks: LLMTask[] }
  | { type: "taskChanged"; task: string }
  | { type: "loadStarted" }
  | { type: "loaded"; task: string; summary: LLMContextSummary }
  | { type: "loadFailed"; task: string; error: string };

export const initialContextUsageState: ContextUsageState = {
  task: "",
  tasks: [],
  summary: null,
  loading: true,
  error: null,
};

export function contextUsageReducer(state: ContextUsageState, action: ContextUsageAction): ContextUsageState {
  switch (action.type) {
    case "tasksLoaded":
      return { ...state, tasks: action.tasks };
    case "taskChanged":
      // The old summary describes another task; drop it so it is never shown under the new selection.
      return action.task === state.task
        ? state
        : { ...state, task: action.task, summary: null, loading: true, error: null };
    case "loadStarted":
      return { ...state, loading: true, error: null };
    case "loaded":
      // A slow response for a previous selection must not overwrite the current one.
      return action.task === state.task ? { ...state, summary: action.summary, loading: false, error: null } : state;
    case "loadFailed":
      return action.task === state.task ? { ...state, loading: false, error: action.error } : state;
  }
}

export type ContextTotals = {
  calls: number;
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
  /** Cache-read share of the input tokens, 0..1 (0 without input). */
  cacheReadRatio: number;
};

/** Totals over every worker/model group of the summary (the groups partition the recorded calls). */
export function summarizeTotals(summary: LLMContextSummary): ContextTotals {
  let calls = 0;
  let inputTokens = 0;
  let outputTokens = 0;
  let cacheReadTokens = 0;
  let cacheWriteTokens = 0;
  for (const g of summary.by_worker_model) {
    calls += g.calls;
    inputTokens += g.input_tokens_total;
    outputTokens += g.output_tokens_total;
    cacheReadTokens += g.cache_read_total;
    cacheWriteTokens += g.cache_write_total;
  }
  return {
    calls,
    inputTokens,
    outputTokens,
    cacheReadTokens,
    cacheWriteTokens,
    cacheReadRatio: inputTokens > 0 ? cacheReadTokens / inputTokens : 0,
  };
}

export const CONTEXT_SECTIONS = [
  "system_static",
  "system_dynamic",
  "tools",
  "messages_user",
  "messages_assistant",
  "messages_other",
] as const satisfies readonly (keyof LLMContextSectionShares)[];

/**
 * The shares are fractions of the input tokens. They can sum to less than 1 (calls without measured bytes are
 * skipped) so the bar is scaled by the shares themselves, never padded to 100%.
 */
export function sectionBarWidths(
  shares: LLMContextSectionShares,
): { key: (typeof CONTEXT_SECTIONS)[number]; pct: number }[] {
  return CONTEXT_SECTIONS.map((key) => ({ key, pct: Math.max(0, Math.min(1, shares[key])) * 100 }));
}

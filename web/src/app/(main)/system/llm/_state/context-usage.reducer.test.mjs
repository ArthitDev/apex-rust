import {
  contextUsageReducer,
  initialContextUsageState,
  sectionBarWidths,
  summarizeTotals,
} from "./context-usage.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialContextUsageState) => actions.reduce(contextUsageReducer, state);
const shares = {
  system_static: 0.2,
  system_dynamic: 0.1,
  tools: 0.3,
  messages_user: 0.1,
  messages_assistant: 0.1,
  messages_other: 0.2,
  tool_result_subset: 0.15,
};
const group = (patch = {}) => ({
  worker: "w",
  model: "m",
  calls: 1,
  input_tokens_total: 100,
  output_tokens_total: 10,
  cache_read_total: 50,
  cache_write_total: 5,
  cache_read_ratio: 0.5,
  input_p50: 100,
  input_p90: 100,
  input_p99: 100,
  input_max: 100,
  avg_tool_count: 1,
  avg_message_count: 1,
  avg_last_message_bytes: 1,
  shares,
  ...patch,
});
const summary = (groups) => ({ by_worker_model: groups, top_tasks: [] });

test("changing the task drops the old summary and starts loading; re-selecting the same task is a no-op", () => {
  const loaded = reduce([{ type: "loaded", task: "", summary: summary([group()]) }]);
  assert.equal(loaded.loading, false);
  const changed = contextUsageReducer(loaded, { type: "taskChanged", task: "t-1" });
  assert.deepEqual([changed.task, changed.summary, changed.loading, changed.error], ["t-1", null, true, null]);
  assert.equal(contextUsageReducer(changed, { type: "taskChanged", task: "t-1" }), changed);
});

test("a response for a previous selection is ignored", () => {
  const s = reduce([{ type: "taskChanged", task: "t-2" }]);
  assert.equal(contextUsageReducer(s, { type: "loaded", task: "t-1", summary: summary([group()]) }), s);
  assert.equal(contextUsageReducer(s, { type: "loadFailed", task: "t-1", error: "late" }), s);
  const ok = contextUsageReducer(s, { type: "loaded", task: "t-2", summary: summary([group()]) });
  assert.equal(ok.loading, false);
  assert.equal(ok.summary.by_worker_model.length, 1);
});

test("a failure keeps the page usable and clears on the next load start", () => {
  const failed = reduce([{ type: "loadFailed", task: "", error: "boom" }]);
  assert.deepEqual([failed.loading, failed.error], [false, "boom"]);
  const retry = contextUsageReducer(failed, { type: "loadStarted" });
  assert.deepEqual([retry.loading, retry.error], [true, null]);
});

test("summarizeTotals adds every group and derives the cache ratio from the totals", () => {
  const totals = summarizeTotals(
    summary([
      group({ calls: 2, input_tokens_total: 300, output_tokens_total: 30, cache_read_total: 90, cache_write_total: 3 }),
      group({ calls: 1, input_tokens_total: 100, output_tokens_total: 20, cache_read_total: 10, cache_write_total: 7 }),
    ]),
  );
  assert.deepEqual(totals, {
    calls: 3,
    inputTokens: 400,
    outputTokens: 50,
    cacheReadTokens: 100,
    cacheWriteTokens: 10,
    cacheReadRatio: 0.25,
  });
  assert.equal(summarizeTotals(summary([])).cacheReadRatio, 0);
});

test("sectionBarWidths scales fractions to percent, clamps, and leaves the unmeasured remainder empty", () => {
  const widths = sectionBarWidths({ ...shares, tools: 1.4, messages_other: -0.2 });
  assert.deepEqual(
    widths.map((w) => w.key),
    ["system_static", "system_dynamic", "tools", "messages_user", "messages_assistant", "messages_other"],
  );
  assert.deepEqual(
    widths.map((w) => Math.round(w.pct)),
    [20, 10, 100, 10, 10, 0],
  );
});

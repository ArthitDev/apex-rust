import {
  coverageFrontierReducer,
  frontierCellKey,
  frontierClosedPercent,
  initialCoverageFrontierState,
  selectedFrontierKeys,
  waivableCells,
} from "./coverage-frontier.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialCoverageFrontierState) => actions.reduce(coverageFrontierReducer, state);
const cell = (surface, risk_area, patch = {}) => ({
  surface,
  risk_area,
  state: "untested",
  updated_at: "2026-12-01T00:00:00Z",
  ...patch,
});
const report = (cells, patch = {}) => ({
  task_mode: "coverage",
  coverage_risk_classes: ["idor_bola"],
  counts_by_state: {},
  open_count: cells.filter((c) => c.state === "untested" || c.state === "running").length,
  total_count: cells.length,
  top_uncovered: cells,
  ...patch,
});

test("cell keys separate actors and treat a missing actor as empty", () => {
  assert.equal(frontierCellKey(cell("/a", "idor")), frontierCellKey(cell("/a", "idor", { actor: "" })));
  assert.notEqual(frontierCellKey(cell("/a", "idor")), frontierCellKey(cell("/a", "idor", { actor: "admin" })));
});

test("only open cells are waivable or selectable", () => {
  const rep = report([cell("/a", "x"), cell("/b", "x", { state: "waived" }), cell("/c", "x", { state: "running" })]);
  assert.deepEqual(
    waivableCells(rep).map((c) => c.surface),
    ["/a", "/c"],
  );
  const s = reduce([
    { type: "loaded", report: rep },
    { type: "cellToggled", key: frontierCellKey(rep.top_uncovered[1]) },
  ]);
  assert.deepEqual(s.selected, []);
});

test("toggling all selects every open cell, then clears", () => {
  const rep = report([cell("/a", "x"), cell("/b", "y"), cell("/c", "z", { state: "vulnerable" })]);
  const all = reduce([{ type: "loaded", report: rep }, { type: "allToggled" }]);
  assert.equal(all.selected.length, 2);
  assert.deepEqual(coverageFrontierReducer(all, { type: "allToggled" }).selected, []);
});

test("a reload drops selections that are gone or closed", () => {
  const a = cell("/a", "x");
  const b = cell("/b", "x");
  const s = reduce([{ type: "loaded", report: report([a, b]) }, { type: "allToggled" }]);
  const after = coverageFrontierReducer(s, {
    type: "loaded",
    report: report([{ ...a, state: "waived" }, b]),
  });
  assert.deepEqual(after.selected, [frontierCellKey(b)]);
});

test("the waiver payload keeps report order and omits an empty actor", () => {
  const rep = report([cell("/a", "x"), cell("/b", "y", { actor: "user" })]);
  const s = reduce([
    { type: "loaded", report: rep },
    { type: "cellToggled", key: frontierCellKey(rep.top_uncovered[1]) },
    { type: "cellToggled", key: frontierCellKey(rep.top_uncovered[0]) },
  ]);
  assert.deepEqual(selectedFrontierKeys(s), [
    { surface: "/a", risk_area: "x" },
    { surface: "/b", risk_area: "y", actor: "user" },
  ]);
});

test("the waiver dialog needs a selection and drops the last waive error", () => {
  const rep = report([cell("/a", "x")]);
  const loaded = reduce([{ type: "loaded", report: rep }]);
  assert.equal(coverageFrontierReducer(loaded, { type: "waiverOpened" }), loaded);
  const failed = reduce(
    [
      { type: "allToggled" },
      { type: "waiverOpened" },
      { type: "waiverReasonChanged", reason: "out of scope" },
      { type: "request/failed", key: "waive", error: "reason required" },
    ],
    loaded,
  );
  assert.equal(failed.waiver.reason, "out of scope");
  assert.equal(failed.requests.waive.error, "reason required");
  const closed = coverageFrontierReducer(failed, { type: "waiverClosed" });
  assert.equal(closed.waiver, null);
  assert.equal(closed.requests.waive.error, "");
});

test("the closed percentage handles an empty frontier", () => {
  assert.equal(frontierClosedPercent({ open_count: 0, total_count: 0 }), 100);
  assert.equal(frontierClosedPercent({ open_count: 3, total_count: 4 }), 25);
  assert.equal(frontierClosedPercent({ open_count: 0, total_count: 7 }), 100);
});

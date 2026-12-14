import { initialLessonsTabState, lessonsTabReducer, sortLessons } from "./lessons-tab.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialLessonsTabState) => actions.reduce(lessonsTabReducer, state);
const lesson = (id, support, patch = {}) => ({
  id,
  kind: "pitfall",
  cue: `cue ${id}`,
  action: `action ${id}`,
  category_id: 0,
  company_id: 0,
  status: "active",
  support,
  evidence: [],
  ...patch,
});

test("lessons sort by support, then newest first", () => {
  assert.deepEqual(
    sortLessons([lesson(1, 2), lesson(2, 5), lesson(3, 2)]).map((l) => l.id),
    [2, 3, 1],
  );
});

test("a load sorts lessons and clears the previous error", () => {
  const failed = reduce([{ type: "loadStarted" }, { type: "loadFailed", error: "boom" }, { type: "loadFinished" }]);
  const retried = lessonsTabReducer(failed, { type: "loadStarted" });
  assert.deepEqual([retried.loading, retried.error], [true, null]);
  const loaded = reduce([{ type: "loaded", lessons: [lesson(1, 0), lesson(2, 3)] }, { type: "loadFinished" }], retried);
  assert.deepEqual(
    loaded.lessons.map((l) => l.id),
    [2, 1],
  );
  assert.equal(loaded.loading, false);
});

test("expanding toggles one lesson and a reload forgets a lesson that disappeared", () => {
  const s = reduce([{ type: "loaded", lessons: [lesson(1, 0), lesson(2, 0)] }, { type: "expandToggled", id: 2 }]);
  assert.equal(s.expandedId, 2);
  assert.equal(lessonsTabReducer(s, { type: "expandToggled", id: 2 }).expandedId, null);
  assert.equal(lessonsTabReducer(s, { type: "loaded", lessons: [lesson(1, 0), lesson(2, 0)] }).expandedId, 2);
  assert.equal(lessonsTabReducer(s, { type: "loaded", lessons: [lesson(1, 0)] }).expandedId, null);
});

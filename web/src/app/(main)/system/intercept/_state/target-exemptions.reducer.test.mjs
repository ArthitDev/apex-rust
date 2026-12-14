import {
  buildExemptions,
  diffExemptions,
  formatExemptionTarget,
  initialTargetExemptionsState,
  isDraftDirty,
  sameExemptions,
  targetExemptionsReducer,
} from "./target-exemptions.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialTargetExemptionsState) => actions.reduce(targetExemptionsReducer, state);
const ex = (host, port = 0, note) => (note ? { host, port, note } : { host, port });

test("a load fills the draft from the list and leaves it clean", () => {
  const s = reduce([{ type: "loaded", list: [ex("a.test", 443, "prod"), ex("b.test")] }]);
  assert.equal(s.loading, false);
  assert.deepEqual(
    s.rows.map(({ host, port, note }) => [host, port, note]),
    [
      ["a.test", "443", "prod"],
      ["b.test", "0", ""],
    ],
  );
  assert.equal(isDraftDirty(s), false);
  assert.equal(new Set(s.rows.map((r) => r.id)).size, 2);
});

test("editing, adding and removing rows makes the draft dirty; discarding restores the loaded list", () => {
  const loaded = reduce([{ type: "loaded", list: [ex("a.test", 443)] }]);
  const edited = reduce(
    [{ type: "rowAdded" }, { type: "rowChanged", id: loaded.rows[0].id, patch: { port: "8443" } }],
    loaded,
  );
  assert.equal(isDraftDirty(edited), true);
  const discarded = targetExemptionsReducer(edited, { type: "draftDiscarded" });
  assert.equal(isDraftDirty(discarded), false);
  assert.deepEqual(
    discarded.rows.map((r) => r.host),
    ["a.test"],
  );
  const removed = targetExemptionsReducer(loaded, { type: "rowRemoved", id: loaded.rows[0].id });
  assert.equal(isDraftDirty(removed), true);
  assert.equal(buildExemptions(removed.rows).list.length, 0);
});

test("row ids never repeat across loads, adds and saves", () => {
  const s = reduce([
    { type: "loaded", list: [ex("a.test")] },
    { type: "rowAdded" },
    { type: "saved", list: [ex("a.test"), ex("c.test")] },
    { type: "rowAdded" },
  ]);
  const ids = s.rows.map((r) => r.id);
  assert.equal(new Set(ids).size, ids.length);
});

test("a saved list becomes the baseline and closes the confirmation", () => {
  const s = reduce([
    { type: "loaded", list: [] },
    { type: "confirmOpenChanged", open: true },
    { type: "saved", list: [ex("a.test", 443)] },
  ]);
  assert.equal(s.confirmOpen, false);
  assert.deepEqual(s.loaded, [ex("a.test", 443)]);
  assert.equal(isDraftDirty(s), false);
});

test("a failed save keeps the draft and the confirmation so nothing is lost", () => {
  const s = reduce([
    { type: "loaded", list: [] },
    { type: "rowAdded" },
    { type: "rowChanged", id: 1, patch: { host: "x.test" } },
    { type: "confirmOpenChanged", open: true },
    { type: "request/started", key: "save" },
    { type: "request/failed", key: "save", error: "forbidden" },
    { type: "request/finished", key: "save" },
  ]);
  assert.equal(s.requests.save.error, "forbidden");
  assert.equal(s.requests.save.pending, false);
  assert.equal(s.confirmOpen, true);
  assert.equal(s.rows[0].host, "x.test");
});

test("buildExemptions trims, lower-cases, defaults the port to 0 and drops empty notes", () => {
  const { list, errors } = buildExemptions([
    { id: 1, host: "  Example.TEST ", port: "", note: "  " },
    { id: 2, host: "10.0.0.0/8", port: " 8080 ", note: " staging " },
  ]);
  assert.equal(errors.size, 0);
  assert.deepEqual(list, [
    { host: "example.test", port: 0 },
    { host: "10.0.0.0/8", port: 8080, note: "staging" },
  ]);
});

test("buildExemptions flags bad hosts, bad ports and duplicates per row", () => {
  const { errors } = buildExemptions([
    { id: 1, host: "", port: "1", note: "" },
    { id: 2, host: "has space.test", port: "1", note: "" },
    { id: 3, host: "https://a.test", port: "1", note: "" },
    { id: 4, host: "a.test", port: "70000", note: "" },
    { id: 5, host: "a.test", port: "-1", note: "" },
    { id: 6, host: "a.test", port: "1.5", note: "" },
    { id: 7, host: "ok.test", port: "443", note: "" },
    { id: 8, host: "OK.test", port: "443", note: "different note" },
  ]);
  assert.deepEqual(
    [...errors.entries()],
    [
      [1, "host"],
      [2, "host"],
      [3, "host"],
      [4, "port"],
      [5, "port"],
      [6, "port"],
      [8, "duplicate"],
    ],
  );
});

test("an invalid draft counts as changed so it cannot be mistaken for the saved list", () => {
  const s = reduce([{ type: "loaded", list: [] }, { type: "rowAdded" }]);
  assert.equal(isDraftDirty(s), true);
  assert.equal(buildExemptions(s.rows).errors.size, 1);
  assert.equal(isDraftDirty({ loaded: null, rows: s.rows }), false);
});

test("diffExemptions reports targets that gain or lose an exemption, not note edits", () => {
  const before = [ex("a.test", 443, "x"), ex("b.test")];
  const after = [ex("a.test", 443, "changed"), ex("c.test", 80)];
  assert.deepEqual(diffExemptions(before, after), { added: [ex("c.test", 80)], removed: [ex("b.test")] });
  assert.deepEqual(diffExemptions([], []), { added: [], removed: [] });
  assert.equal(sameExemptions(before, after), false);
  assert.equal(sameExemptions(before, [...before]), true);
});

test("formatExemptionTarget omits port 0 and brackets IPv6", () => {
  assert.equal(formatExemptionTarget(ex("a.test")), "a.test");
  assert.equal(formatExemptionTarget(ex("a.test", 443)), "a.test:443");
  assert.equal(formatExemptionTarget(ex("2001:db8::1", 443)), "[2001:db8::1]:443");
});

test("history loading tracks its own error without touching the list", () => {
  const s = reduce([
    { type: "loaded", list: [ex("a.test")] },
    { type: "historyLoadFailed", error: "nope" },
  ]);
  assert.equal(s.history.error, "nope");
  assert.equal(s.loaded.length, 1);
  const retry = targetExemptionsReducer(s, { type: "historyLoadStarted" });
  assert.deepEqual([retry.history.loading, retry.history.error], [true, null]);
  assert.equal(targetExemptionsReducer(retry, { type: "historyLoaded", items: [] }).history.items.length, 0);
});

test("reopening the confirmation drops the previous save error", () => {
  const failed = reduce([
    { type: "confirmOpenChanged", open: true },
    { type: "request/failed", key: "save", error: "forbidden" },
    { type: "confirmOpenChanged", open: false },
  ]);
  assert.equal(failed.requests.save.error, "");
});

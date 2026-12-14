import {
  formatPinTarget,
  initialTargetPinsPanelState,
  targetPinsPanelReducer,
  visiblePins,
} from "./target-pins-panel.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialTargetPinsPanelState) => actions.reduce(targetPinsPanelReducer, state);
const pin = (id, patch = {}) => ({
  id,
  task_id: 1,
  conversation_id: null,
  host: `h${id}.example.test`,
  port: 443,
  version: 1,
  pinned_ips: ["203.0.113.10"],
  resolver: "system",
  resolved_at: "2026-12-01T00:00:00Z",
  status: "active",
  intercept_id: null,
  decided_by: "admin",
  decided_from: "approval",
  name_only_effective: false,
  created_at: "2026-12-01T00:00:00Z",
  ...patch,
});

test("targets show the port, a wildcard for port 0, and bracket IPv6 hosts", () => {
  assert.equal(formatPinTarget({ host: "a.test", port: 8443 }), "a.test:8443");
  assert.equal(formatPinTarget({ host: "a.test", port: 0 }), "a.test:*");
  assert.equal(formatPinTarget({ host: "2001:db8::1", port: 443 }), "[2001:db8::1]:443");
});

test("only active pins are visible until inactive ones are requested", () => {
  const s = reduce([{ type: "loaded", pins: [pin(1), pin(2, { status: "revoked" }), pin(3, { status: "superseded" })] }]);
  assert.deepEqual(
    visiblePins(s).map((p) => p.id),
    [1],
  );
  const all = targetPinsPanelReducer(s, { type: "showInactiveChanged", value: true });
  assert.equal(visiblePins(all).length, 3);
});

test("a revoke confirmation opens only for an active pin", () => {
  const revoked = pin(2, { status: "revoked" });
  assert.equal(targetPinsPanelReducer(initialTargetPinsPanelState, { type: "revokeRequested", pin: revoked }).revokeTarget, null);
  const s = reduce([{ type: "revokeRequested", pin: pin(1) }]);
  assert.equal(s.revokeTarget.id, 1);
  assert.equal(targetPinsPanelReducer(s, { type: "revokeDialogClosed" }).revokeTarget, null);
});

test("a load clears the previous error and keeps loading until finished", () => {
  const failed = reduce([{ type: "loadStarted" }, { type: "loadFailed", error: "boom" }, { type: "loadFinished" }]);
  assert.deepEqual([failed.error, failed.loading], ["boom", false]);
  const retried = targetPinsPanelReducer(failed, { type: "loadStarted" });
  assert.deepEqual([retried.error, retried.loading], [null, true]);
});

import {
  activeProxyEntry,
  emptyProxyEditor,
  initialProxyPoolPanelState,
  proxyEditorFromEntry,
  proxyPoolPanelReducer,
  validateProxyForm,
} from "./proxy-pool-panel.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialProxyPoolPanelState) => actions.reduce(proxyPoolPanelReducer, state);
const entry = (id, patch = {}) => ({
  id,
  label: `proxy-${id}`,
  address: `http://p${id}.example.test:3128`,
  enabled: true,
  active: false,
  egress_ip: null,
  last_check_at: null,
  last_check_ok: null,
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  ...patch,
});

test("a load keeps the loading flag until it finishes and clears the previous error", () => {
  const failed = reduce([{ type: "loadStarted" }, { type: "loadFailed", error: "boom" }, { type: "loadFinished" }]);
  assert.equal(failed.list.error, "boom");
  assert.equal(failed.list.loading, false);
  const retried = proxyPoolPanelReducer(failed, { type: "loadStarted" });
  assert.deepEqual([retried.list.loading, retried.list.error], [true, null]);
  const loaded = reduce([{ type: "loaded", entries: [entry(1)] }, { type: "loadFinished" }], retried);
  assert.equal(loaded.list.entries.length, 1);
  assert.equal(loaded.list.loading, false);
});

test("opening or closing the editor drops the last save error", () => {
  const failed = reduce([
    { type: "editorOpened", form: emptyProxyEditor() },
    { type: "request/failed", key: "save", error: "address does not parse" },
  ]);
  assert.equal(failed.requests.save.error, "address does not parse");
  assert.equal(proxyPoolPanelReducer(failed, { type: "editorClosed" }).requests.save.error, "");
  assert.equal(
    proxyPoolPanelReducer(failed, { type: "editorOpened", form: emptyProxyEditor() }).requests.save.error,
    "",
  );
});

test("editor field changes are ignored while the dialog is closed and merged while open", () => {
  assert.equal(
    proxyPoolPanelReducer(initialProxyPoolPanelState, { type: "editorFieldsChanged", patch: { label: "x" } }),
    initialProxyPoolPanelState,
  );
  const s = reduce([
    { type: "editorOpened", form: proxyEditorFromEntry(entry(7, { enabled: false })) },
    { type: "editorFieldsChanged", patch: { label: "renamed" } },
  ]);
  assert.deepEqual(s.editor, {
    mode: "edit",
    id: 7,
    label: "renamed",
    address: "http://p7.example.test:3128",
    enabled: false,
  });
});

test("delete confirmation holds the entry until it is dismissed", () => {
  const target = entry(3);
  const s = proxyPoolPanelReducer(initialProxyPoolPanelState, { type: "deleteRequested", entry: target });
  assert.equal(s.deleteTarget, target);
  assert.equal(proxyPoolPanelReducer(s, { type: "deleteDialogClosed" }).deleteTarget, null);
});

test("the active entry is the one flagged active, or none", () => {
  assert.equal(activeProxyEntry([entry(1), entry(2)]), null);
  assert.equal(activeProxyEntry([entry(1), entry(2, { active: true })])?.id, 2);
});

test("validateProxyForm mirrors the server address rules", () => {
  const ok = (address) => validateProxyForm({ label: "p", address });
  assert.equal(ok("http://proxy.example.test:3128"), null);
  assert.equal(ok("https://proxy.example.test"), null);
  assert.equal(ok("socks5://user:pw@10.0.0.1:1080"), null);
  assert.equal(ok("  socks5://[2001:db8::1]:1080  "), null);
  assert.equal(validateProxyForm({ label: "  ", address: "http://a.test:1" }), "label");
  assert.equal(ok(""), "address");
  assert.equal(ok("not a url"), "address");
  assert.equal(ok("ftp://proxy.example.test:21"), "scheme");
  assert.equal(ok("http://proxy.example.test:3128/path"), "path");
  assert.equal(ok("http://proxy.example.test:3128?x=1"), "path");
  assert.equal(ok("http://proxy.example.test:3128#frag"), "path");
  assert.equal(ok("http://proxy.example.test:0"), "port");
});

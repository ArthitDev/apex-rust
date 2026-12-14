import {
  actionTypesForPhase,
  buildRuleInput,
  emptyRuleEditor,
  initialRewriteRulesPanelState,
  parseHeaderLines,
  rewriteRulesPanelReducer,
  ruleEditorFromRule,
  validateRuleEditor,
} from "./rewrite-rules-panel.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialRewriteRulesPanelState) => actions.reduce(rewriteRulesPanelReducer, state);
const storedRule = (patch = {}) => ({
  id: 7,
  name: "auth-inject",
  enabled: true,
  phase: "request",
  priority: 5,
  matchers: { host: "api.example.test", methods: ["GET", "POST"], headers: [{ name: "X-Env", value_regex: "^prod$" }] },
  actions: [
    { type: "set_header", name: "Authorization", sensitive: true, value_set: true },
    { type: "set_header", name: "X-Debug", value: "1" },
  ],
  note: "",
  created_at: "2026-12-01T00:00:00Z",
  updated_at: "2026-12-01T00:00:00Z",
  ...patch,
});

test("phases offer only the actions they can run", () => {
  assert.ok(!actionTypesForPhase("request").includes("set_status"));
  assert.ok(actionTypesForPhase("request").includes("set_method"));
  assert.ok(actionTypesForPhase("response").includes("set_status"));
  assert.ok(!actionTypesForPhase("response").includes("replace_url"));
});

test("header lines parse names with optional regexes and reject a missing name", () => {
  assert.deepEqual(parseHeaderLines("X-A: ^1$\n\nX-B"), [{ name: "X-A", value_regex: "^1$" }, { name: "X-B" }]);
  assert.deepEqual(parseHeaderLines("X-Url: https?://a:b"), [{ name: "X-Url", value_regex: "https?://a:b" }]);
  assert.equal(parseHeaderLines(": value"), null);
});

test("an edited rule round-trips and keeps a stored sensitive value by leaving it out", () => {
  const form = ruleEditorFromRule(storedRule());
  assert.equal(form.methods, "GET, POST");
  assert.equal(form.headers, "X-Env: ^prod$");
  assert.equal(validateRuleEditor(form), null);
  const body = buildRuleInput(form);
  assert.equal(body.enabled, true);
  assert.equal(body.priority, 5);
  assert.deepEqual(body.matchers, {
    host: "api.example.test",
    methods: ["GET", "POST"],
    headers: [{ name: "X-Env", value_regex: "^prod$" }],
  });
  assert.deepEqual(body.actions, [
    { type: "set_header", name: "Authorization", sensitive: true },
    { type: "set_header", name: "X-Debug", value: "1" },
  ]);
});

test("changing the header of a stored secret requires a new value", () => {
  const s = reduce([
    { type: "editorOpened", form: ruleEditorFromRule(storedRule()) },
    { type: "actionChanged", index: 0, patch: { name: "X-Api-Key" } },
  ]);
  assert.equal(s.editor.actions[0].valueSet, false);
  assert.equal(validateRuleEditor(s.editor), "actionValue");
});

test("new rules are always sent disabled and drop fields the action type ignores", () => {
  const s = reduce([
    { type: "editorOpened", form: emptyRuleEditor() },
    { type: "editorFieldsChanged", patch: { name: "strip", enabled: true } },
    { type: "actionChanged", index: 0, patch: { type: "delete_header", name: "Cookie", value: "ignored" } },
  ]);
  const body = buildRuleInput(s.editor);
  assert.equal(body.enabled, false);
  assert.deepEqual(body.actions, [{ type: "delete_header", name: "Cookie" }]);
  assert.deepEqual(body.matchers, {});
});

test("response matchers are sent only in the response phase", () => {
  const form = { ...emptyRuleEditor(), name: "r", status: "404, 5xx", respBodyRegex: "error" };
  assert.deepEqual(buildRuleInput(form).matchers, {});
  assert.deepEqual(buildRuleInput({ ...form, phase: "response" }).matchers, {
    status: ["404", "5xx"],
    resp_body_regex: "error",
  });
});

test("switching to the response phase replaces request-only actions", () => {
  const s = reduce([
    { type: "editorOpened", form: emptyRuleEditor() },
    { type: "actionChanged", index: 0, patch: { type: "set_method", value: "PUT" } },
    { type: "editorPhaseChanged", phase: "response" },
  ]);
  assert.equal(s.editor.phase, "response");
  assert.equal(s.editor.actions[0].type, "set_header");
});

test("validation catches a missing name, a bad priority, a header line without a name and no actions", () => {
  const base = { ...emptyRuleEditor(), name: "r" };
  assert.equal(validateRuleEditor({ ...base, name: " " }), "name");
  assert.equal(validateRuleEditor({ ...base, priority: "1.5" }), "priority");
  assert.equal(validateRuleEditor({ ...base, headers: ": x" }), "headers");
  assert.equal(validateRuleEditor({ ...base, actions: [] }), "actions");
  assert.equal(validateRuleEditor({ ...base, priority: "-3" }), null);
});

test("action rows are added and removed, and opening or closing the editor drops the save error", () => {
  const s = reduce([
    { type: "editorOpened", form: emptyRuleEditor() },
    { type: "actionAdded" },
    { type: "actionRemoved", index: 0 },
    { type: "request/failed", key: "save", error: "invalid rewrite rule" },
  ]);
  assert.equal(s.editor.actions.length, 1);
  assert.equal(s.requests.save.error, "invalid rewrite rule");
  assert.equal(rewriteRulesPanelReducer(s, { type: "editorClosed" }).requests.save.error, "");
});

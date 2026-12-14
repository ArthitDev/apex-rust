import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type {
  RewriteAction,
  RewriteActionType,
  RewriteHeaderMatcher,
  RewritePhase,
  RewriteRule,
  RewriteRuleInput,
} from "@/lib/types";

/** Which fields each action type reads; mirrors `compile_action` in apex-traffic's rewrite rules. */
export const REWRITE_ACTION_FIELDS: Record<RewriteActionType, { name: boolean; regex: boolean; value: boolean }> = {
  set_method: { name: false, regex: false, value: true },
  set_path_query: { name: false, regex: false, value: true },
  replace_url: { name: false, regex: true, value: true },
  delete_header: { name: true, regex: false, value: false },
  set_header: { name: true, regex: false, value: true },
  replace_header: { name: true, regex: true, value: true },
  set_body: { name: false, regex: false, value: true },
  replace_body: { name: false, regex: true, value: true },
  set_status: { name: false, regex: false, value: true },
};

const REQUEST_ONLY: readonly string[] = ["set_method", "set_path_query", "replace_url"];
const RESPONSE_ONLY: readonly string[] = ["set_status"];

export function actionTypesForPhase(phase: RewritePhase): RewriteActionType[] {
  const skip = phase === "request" ? RESPONSE_ONLY : REQUEST_ONLY;
  return (Object.keys(REWRITE_ACTION_FIELDS) as RewriteActionType[]).filter((type) => !skip.includes(type));
}

function fieldsOf(type: string) {
  return REWRITE_ACTION_FIELDS[type as RewriteActionType] ?? { name: true, regex: true, value: true };
}

export interface ActionDraft {
  type: RewriteActionType;
  name: string;
  regex: string;
  value: string;
  sensitive: boolean;
  /** The server holds a value for this sensitive action; an empty `value` keeps it. */
  valueSet: boolean;
}

export interface RuleEditorState {
  mode: "create" | "edit";
  id?: number;
  /** Edits keep the enabled flag; new rules are always stored disabled. */
  enabled: boolean;
  name: string;
  phase: RewritePhase;
  priority: string;
  note: string;
  methods: string;
  host: string;
  urlRegex: string;
  /** One `Name: value-regex` per line; the regex is optional. */
  headers: string;
  bodyRegex: string;
  /** Response phase: comma-separated codes or classes, e.g. `404, 5xx`. */
  status: string;
  respHeaders: string;
  respBodyRegex: string;
  actions: ActionDraft[];
}

/** set_header runs in both phases, so it is a safe default. */
export function emptyActionDraft(): ActionDraft {
  return {
    type: "set_header",
    name: "",
    regex: "",
    value: "",
    sensitive: false,
    valueSet: false,
  };
}

export function emptyRuleEditor(): RuleEditorState {
  return {
    mode: "create",
    enabled: false,
    name: "",
    phase: "request",
    priority: "0",
    note: "",
    methods: "",
    host: "",
    urlRegex: "",
    headers: "",
    bodyRegex: "",
    status: "",
    respHeaders: "",
    respBodyRegex: "",
    actions: [emptyActionDraft()],
  };
}

function headerLines(headers: readonly RewriteHeaderMatcher[] | undefined): string {
  return (headers ?? []).map((h) => (h.value_regex ? `${h.name}: ${h.value_regex}` : h.name)).join("\n");
}

export function ruleEditorFromRule(rule: RewriteRule): RuleEditorState {
  const m = rule.matchers;
  const phase: RewritePhase = rule.phase === "response" ? "response" : "request";
  return {
    mode: "edit",
    id: rule.id,
    enabled: rule.enabled,
    name: rule.name,
    phase,
    priority: String(rule.priority),
    note: rule.note,
    methods: (m.methods ?? []).join(", "),
    host: m.host ?? "",
    urlRegex: m.url_regex ?? "",
    headers: headerLines(m.headers),
    bodyRegex: m.body_regex ?? "",
    status: (m.status ?? []).join(", "),
    respHeaders: headerLines(m.resp_headers),
    respBodyRegex: m.resp_body_regex ?? "",
    actions: rule.actions.map((a) => ({
      type: a.type as RewriteActionType,
      name: a.name ?? "",
      regex: a.regex ?? "",
      value: a.value ?? "",
      sensitive: a.sensitive === true,
      valueSet: a.value_set === true,
    })),
  };
}

function splitList(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Parses `Name: value-regex` lines. Returns null when a line has no header name. */
export function parseHeaderLines(raw: string): RewriteHeaderMatcher[] | null {
  const out: RewriteHeaderMatcher[] = [];
  for (const line of raw.split("\n")) {
    if (!line.trim()) continue;
    const at = line.indexOf(":");
    const name = (at < 0 ? line : line.slice(0, at)).trim();
    const valueRegex = at < 0 ? "" : line.slice(at + 1).trim();
    if (!name) return null;
    out.push(valueRegex ? { name, value_regex: valueRegex } : { name });
  }
  return out;
}

export type RuleFormError = "name" | "priority" | "headers" | "actions" | "actionValue";

/** Client-side checks that spare a round trip; the server validates regexes, header names and values. */
export function validateRuleEditor(form: RuleEditorState): RuleFormError | null {
  if (!form.name.trim()) return "name";
  if (!/^-?\d+$/.test(form.priority.trim())) return "priority";
  if (parseHeaderLines(form.headers) === null) return "headers";
  if (form.phase === "response" && parseHeaderLines(form.respHeaders) === null) return "headers";
  if (form.actions.length === 0) return "actions";
  for (const a of form.actions) {
    // A new sensitive value is required unless the server already holds one to keep.
    if (a.sensitive && fieldsOf(a.type).value && !a.value && !a.valueSet) return "actionValue";
  }
  return null;
}

function buildAction(a: ActionDraft): RewriteAction {
  const fields = fieldsOf(a.type);
  const out: RewriteAction = { type: a.type };
  if (fields.name) out.name = a.name.trim();
  if (fields.regex) out.regex = a.regex;
  // An empty value on a stored sensitive action is left out so the server keeps the stored secret.
  if (fields.value && !(a.sensitive && a.valueSet && a.value === "")) out.value = a.value;
  if (a.sensitive) out.sensitive = true;
  return out;
}

/** The request body for a valid editor (see validateRuleEditor). Response-only matchers are dropped in the request phase. */
export function buildRuleInput(form: RuleEditorState): RewriteRuleInput {
  const response = form.phase === "response";
  const matchers: RewriteRuleInput["matchers"] = {};
  const methods = splitList(form.methods).map((m) => m.toUpperCase());
  if (methods.length) matchers.methods = methods;
  if (form.host.trim()) matchers.host = form.host.trim();
  if (form.urlRegex) matchers.url_regex = form.urlRegex;
  const headers = parseHeaderLines(form.headers) ?? [];
  if (headers.length) matchers.headers = headers;
  if (form.bodyRegex) matchers.body_regex = form.bodyRegex;
  if (response) {
    const status = splitList(form.status);
    if (status.length) matchers.status = status;
    const respHeaders = parseHeaderLines(form.respHeaders) ?? [];
    if (respHeaders.length) matchers.resp_headers = respHeaders;
    if (form.respBodyRegex) matchers.resp_body_regex = form.respBodyRegex;
  }
  return {
    name: form.name.trim(),
    enabled: form.mode === "edit" ? form.enabled : false,
    phase: form.phase,
    priority: Number.parseInt(form.priority.trim(), 10),
    matchers,
    actions: form.actions.map(buildAction),
    note: form.note.trim(),
  };
}

export type RewriteRulesRequestKey = "save" | "delete";

export type RewriteRulesPanelState = {
  rules: RewriteRule[];
  loading: boolean;
  error: string | null;
  /** Rule whose enabled switch is mid-request. */
  busyId: number | null;
  editor: RuleEditorState | null;
  deleteTarget: RewriteRule | null;
  requests: Requests<RewriteRulesRequestKey>;
};

export type RewriteRulesPanelAction =
  | RequestAction<RewriteRulesRequestKey>
  | { type: "loadStarted" }
  | { type: "loaded"; rules: RewriteRule[] }
  | { type: "loadFailed"; error: string }
  | { type: "loadFinished" }
  | { type: "busyChanged"; id: number | null }
  | { type: "editorOpened"; form: RuleEditorState }
  | { type: "editorFieldsChanged"; patch: Partial<Omit<RuleEditorState, "actions" | "phase">> }
  | { type: "editorPhaseChanged"; phase: RewritePhase }
  | { type: "actionAdded" }
  | { type: "actionChanged"; index: number; patch: Partial<ActionDraft> }
  | { type: "actionRemoved"; index: number }
  | { type: "editorClosed" }
  | { type: "deleteRequested"; rule: RewriteRule }
  | { type: "deleteDialogClosed" };

export const initialRewriteRulesPanelState: RewriteRulesPanelState = {
  rules: [],
  loading: true,
  error: null,
  busyId: null,
  editor: null,
  deleteTarget: null,
  requests: createRequests<RewriteRulesRequestKey>(["save", "delete"]),
};

function withoutSaveError(state: RewriteRulesPanelState): Requests<RewriteRulesRequestKey> {
  return requestReducer<RewriteRulesRequestKey>(state.requests, { type: "request/errorCleared", key: "save" });
}

function changeAction(draft: ActionDraft, patch: Partial<ActionDraft>): ActionDraft {
  const next = { ...draft, ...patch };
  // A different type, header or regex no longer identifies the stored secret, so a new value is needed.
  if (
    draft.valueSet &&
    (next.type !== draft.type || next.name !== draft.name || next.regex !== draft.regex || !next.sensitive)
  ) {
    next.valueSet = false;
  }
  return next;
}

export function rewriteRulesPanelReducer(
  state: RewriteRulesPanelState,
  action: RewriteRulesPanelAction,
): RewriteRulesPanelState {
  if (isRequestAction<RewriteRulesRequestKey>(action)) {
    return setSlice(state, "requests", requestReducer(state.requests, action));
  }
  switch (action.type) {
    case "loadStarted":
      return { ...state, loading: true, error: null };
    case "loaded":
      return { ...state, rules: action.rules };
    case "loadFailed":
      return { ...state, error: action.error };
    case "loadFinished":
      return { ...state, loading: false };
    case "busyChanged":
      return { ...state, busyId: action.id };
    case "editorOpened":
      return { ...state, editor: action.form, requests: withoutSaveError(state) };
    case "editorFieldsChanged":
      if (!state.editor) return state;
      return { ...state, editor: { ...state.editor, ...action.patch } };
    case "editorPhaseChanged": {
      if (!state.editor) return state;
      // Actions that the new phase cannot run fall back to a header action.
      const allowed = actionTypesForPhase(action.phase);
      const actions = state.editor.actions.map((a) =>
        allowed.includes(a.type) ? a : changeAction(a, { type: "set_header" }),
      );
      return { ...state, editor: { ...state.editor, phase: action.phase, actions } };
    }
    case "actionAdded":
      if (!state.editor) return state;
      return {
        ...state,
        editor: { ...state.editor, actions: [...state.editor.actions, emptyActionDraft()] },
      };
    case "actionChanged": {
      if (!state.editor?.actions[action.index]) return state;
      const actions = state.editor.actions.map((a, i) => (i === action.index ? changeAction(a, action.patch) : a));
      return { ...state, editor: { ...state.editor, actions } };
    }
    case "actionRemoved":
      if (!state.editor) return state;
      return {
        ...state,
        editor: { ...state.editor, actions: state.editor.actions.filter((_, i) => i !== action.index) },
      };
    case "editorClosed":
      return { ...state, editor: null, requests: withoutSaveError(state) };
    case "deleteRequested":
      return { ...state, deleteTarget: action.rule };
    case "deleteDialogClosed":
      return { ...state, deleteTarget: null };
  }
}

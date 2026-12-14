import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type { TargetExemption, TargetExemptionChange } from "@/lib/types";

/** One editable line of the exemption list. `port` stays text while typing; empty means 0 (no explicit port). */
export type ExemptionRow = { id: number; host: string; port: string; note: string };

export type ExemptionHistory = {
  items: TargetExemptionChange[] | null;
  loading: boolean;
  error: string | null;
};

export type TargetExemptionsState = {
  /** The list as the server last returned it; null until the first load settles. */
  loaded: TargetExemption[] | null;
  /** Editable copy of `loaded`. */
  rows: ExemptionRow[];
  nextRowId: number;
  loading: boolean;
  error: string | null;
  /** The "this lets targets bypass the gate" confirmation is open. */
  confirmOpen: boolean;
  history: ExemptionHistory;
  requests: Requests<"save">;
};

export type TargetExemptionsAction =
  | RequestAction<"save">
  | { type: "loadStarted" }
  | { type: "loaded"; list: TargetExemption[] }
  | { type: "loadFailed"; error: string }
  | { type: "rowAdded" }
  | { type: "rowChanged"; id: number; patch: Partial<Omit<ExemptionRow, "id">> }
  | { type: "rowRemoved"; id: number }
  | { type: "draftDiscarded" }
  | { type: "confirmOpenChanged"; open: boolean }
  /** The server accepted the list: it becomes both the baseline and the draft. */
  | { type: "saved"; list: TargetExemption[] }
  | { type: "historyLoadStarted" }
  | { type: "historyLoaded"; items: TargetExemptionChange[] }
  | { type: "historyLoadFailed"; error: string };

export const initialTargetExemptionsState: TargetExemptionsState = {
  loaded: null,
  rows: [],
  nextRowId: 1,
  loading: true,
  error: null,
  confirmOpen: false,
  history: { items: null, loading: true, error: null },
  requests: createRequests<"save">(["save"]),
};

function rowsFrom(list: readonly TargetExemption[], firstId: number): ExemptionRow[] {
  return list.map((e, i) => ({ id: firstId + i, host: e.host, port: String(e.port), note: e.note ?? "" }));
}

export function targetExemptionsReducer(
  state: TargetExemptionsState,
  action: TargetExemptionsAction,
): TargetExemptionsState {
  if (isRequestAction<"save">(action)) {
    return setSlice(state, "requests", requestReducer(state.requests, action));
  }
  switch (action.type) {
    case "loadStarted":
      return { ...state, loading: true, error: null };
    case "loaded":
      return {
        ...state,
        loaded: action.list,
        rows: rowsFrom(action.list, state.nextRowId),
        nextRowId: state.nextRowId + action.list.length,
        loading: false,
        error: null,
      };
    case "loadFailed":
      return { ...state, loading: false, error: action.error };
    case "rowAdded":
      return {
        ...state,
        rows: [...state.rows, { id: state.nextRowId, host: "", port: "", note: "" }],
        nextRowId: state.nextRowId + 1,
      };
    case "rowChanged":
      return { ...state, rows: state.rows.map((r) => (r.id === action.id ? { ...r, ...action.patch } : r)) };
    case "rowRemoved":
      return { ...state, rows: state.rows.filter((r) => r.id !== action.id) };
    case "draftDiscarded": {
      const list = state.loaded ?? [];
      return { ...state, rows: rowsFrom(list, state.nextRowId), nextRowId: state.nextRowId + list.length };
    }
    case "confirmOpenChanged":
      // Each confirmation starts without the previous attempt's error.
      return state.confirmOpen === action.open
        ? state
        : {
            ...state,
            confirmOpen: action.open,
            requests: requestReducer(state.requests, { type: "request/errorCleared", key: "save" }),
          };
    case "saved":
      return {
        ...state,
        loaded: action.list,
        rows: rowsFrom(action.list, state.nextRowId),
        nextRowId: state.nextRowId + action.list.length,
        confirmOpen: false,
        error: null,
      };
    case "historyLoadStarted":
      return { ...state, history: { ...state.history, loading: true, error: null } };
    case "historyLoaded":
      return { ...state, history: { items: action.items, loading: false, error: null } };
    case "historyLoadFailed":
      return { ...state, history: { ...state.history, loading: false, error: action.error } };
  }
}

export type RowError = "host" | "port" | "duplicate";

export type DraftResult = {
  /** The list to send; only meaningful while `errors` is empty. */
  list: TargetExemption[];
  /** First problem per row id. */
  errors: Map<number, RowError>;
};

/** The target gate matches a host and an exact port; 0 means the target names no port. */
export function exemptionKey(e: Pick<TargetExemption, "host" | "port">): string {
  return `${e.host}:${e.port}`;
}

/**
 * Turns the rows into the list to send. Hosts are trimmed and lower-cased (the gate compares normalized,
 * lower-case hosts, so a mixed-case entry would never match); an empty port means 0.
 */
export function buildExemptions(rows: readonly ExemptionRow[]): DraftResult {
  const list: TargetExemption[] = [];
  const errors = new Map<number, RowError>();
  const seen = new Set<string>();
  for (const row of rows) {
    const host = row.host.trim().toLowerCase();
    const portText = row.port.trim();
    if (!host || /\s/.test(host) || host.includes("://")) {
      errors.set(row.id, "host");
      continue;
    }
    const port = portText === "" ? 0 : Number(portText);
    if (!/^\d{0,5}$/.test(portText) || !Number.isInteger(port) || port > 65535) {
      errors.set(row.id, "port");
      continue;
    }
    const entry: TargetExemption = { host, port };
    const note = row.note.trim();
    if (note) entry.note = note;
    if (seen.has(exemptionKey(entry))) {
      errors.set(row.id, "duplicate");
      continue;
    }
    seen.add(exemptionKey(entry));
    list.push(entry);
  }
  return { list, errors };
}

export function sameExemptions(a: readonly TargetExemption[], b: readonly TargetExemption[]): boolean {
  return (
    a.length === b.length &&
    a.every((e, i) => e.host === b[i].host && e.port === b[i].port && (e.note ?? "") === (b[i].note ?? ""))
  );
}

/** True when the draft differs from what the server holds (an invalid draft counts as changed). */
export function isDraftDirty(state: Pick<TargetExemptionsState, "loaded" | "rows">): boolean {
  if (state.loaded === null) return false;
  const { list, errors } = buildExemptions(state.rows);
  return errors.size > 0 || !sameExemptions(list, state.loaded);
}

export type ExemptionDiff = { added: TargetExemption[]; removed: TargetExemption[] };

/** Targets that gain or lose their exemption (by host + port); note-only edits are neither. */
export function diffExemptions(before: readonly TargetExemption[], after: readonly TargetExemption[]): ExemptionDiff {
  const beforeKeys = new Set(before.map(exemptionKey));
  const afterKeys = new Set(after.map(exemptionKey));
  return {
    added: after.filter((e) => !beforeKeys.has(exemptionKey(e))),
    removed: before.filter((e) => !afterKeys.has(exemptionKey(e))),
  };
}

/** Display form of a target: `host` or `host:port` (IPv6 hosts are bracketed so the port stays readable). */
export function formatExemptionTarget(e: Pick<TargetExemption, "host" | "port">): string {
  if (e.port === 0) return e.host;
  return e.host.includes(":") ? `[${e.host}]:${e.port}` : `${e.host}:${e.port}`;
}

import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type { ProxyPoolEntry } from "@/lib/types";

/** Create / edit dialog form. */
export interface ProxyEditorState {
  mode: "create" | "edit";
  id?: number;
  label: string;
  address: string;
  enabled: boolean;
}

export type ProxyPoolList = {
  entries: ProxyPoolEntry[];
  loading: boolean;
  error: string | null;
  /** Entry whose enabled switch or Activate button is mid-request. */
  busyId: number | null;
};

/** Busy flags for the editor's save (with its error) and the delete confirmation. */
export type ProxyPoolRequestKey = "save" | "delete";

export type ProxyPoolPanelState = {
  list: ProxyPoolList;
  /** Create / edit dialog form; null = dialog closed. */
  editor: ProxyEditorState | null;
  /** Entry awaiting delete confirmation; null = confirmation closed. */
  deleteTarget: ProxyPoolEntry | null;
  requests: Requests<ProxyPoolRequestKey>;
};

export type ProxyPoolPanelAction =
  | RequestAction<ProxyPoolRequestKey>
  | { type: "loadStarted" }
  | { type: "loaded"; entries: ProxyPoolEntry[] }
  | { type: "loadFailed"; error: string }
  | { type: "loadFinished" }
  | { type: "busyChanged"; id: number | null }
  | { type: "editorOpened"; form: ProxyEditorState }
  | { type: "editorFieldsChanged"; patch: Partial<ProxyEditorState> }
  | { type: "editorClosed" }
  | { type: "deleteRequested"; entry: ProxyPoolEntry }
  | { type: "deleteDialogClosed" };

export const initialProxyPoolPanelState: ProxyPoolPanelState = {
  list: { entries: [], loading: true, error: null, busyId: null },
  editor: null,
  deleteTarget: null,
  requests: createRequests<ProxyPoolRequestKey>(["save", "delete"]),
};

export function emptyProxyEditor(): ProxyEditorState {
  return { mode: "create", label: "", address: "", enabled: true };
}

export function proxyEditorFromEntry(entry: ProxyPoolEntry): ProxyEditorState {
  return { mode: "edit", id: entry.id, label: entry.label, address: entry.address, enabled: entry.enabled };
}

/** The entry the capture proxy currently uses, if any. The server keeps at most one active. */
export function activeProxyEntry(entries: readonly ProxyPoolEntry[]): ProxyPoolEntry | null {
  return entries.find((entry) => entry.active) ?? null;
}

export type ProxyFormError = "label" | "address" | "scheme" | "path" | "port";

/**
 * Quick client-side check that mirrors the server's address rules (http://, https:// or socks5://, a host,
 * a port from 1 to 65535, no path, query or fragment). The server stays the authority; this only spares a round trip.
 */
export function validateProxyForm(form: Pick<ProxyEditorState, "label" | "address">): ProxyFormError | null {
  if (!form.label.trim()) return "label";
  const raw = form.address.trim();
  if (!raw) return "address";
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return "address";
  }
  if (!["http:", "https:", "socks5:"].includes(url.protocol)) return "scheme";
  if (!url.hostname) return "address";
  if ((url.pathname !== "" && url.pathname !== "/") || url.search || url.hash) return "path";
  if (url.port === "0") return "port";
  return null;
}

// Opening or closing the editor drops the last save error.
function withoutSaveError(state: ProxyPoolPanelState): Requests<ProxyPoolRequestKey> {
  return requestReducer<ProxyPoolRequestKey>(state.requests, { type: "request/errorCleared", key: "save" });
}

export function proxyPoolPanelReducer(state: ProxyPoolPanelState, action: ProxyPoolPanelAction): ProxyPoolPanelState {
  if (isRequestAction<ProxyPoolRequestKey>(action)) {
    return setSlice(state, "requests", requestReducer(state.requests, action));
  }
  switch (action.type) {
    case "loadStarted":
      return { ...state, list: { ...state.list, loading: true, error: null } };
    case "loaded":
      return { ...state, list: { ...state.list, entries: action.entries } };
    case "loadFailed":
      return { ...state, list: { ...state.list, error: action.error } };
    case "loadFinished":
      return { ...state, list: { ...state.list, loading: false } };
    case "busyChanged":
      return { ...state, list: { ...state.list, busyId: action.id } };
    case "editorOpened":
      return { ...state, editor: action.form, requests: withoutSaveError(state) };
    case "editorFieldsChanged":
      if (!state.editor) return state;
      return { ...state, editor: { ...state.editor, ...action.patch } };
    case "editorClosed":
      return { ...state, editor: null, requests: withoutSaveError(state) };
    case "deleteRequested":
      return { ...state, deleteTarget: action.entry };
    case "deleteDialogClosed":
      return { ...state, deleteTarget: null };
  }
}

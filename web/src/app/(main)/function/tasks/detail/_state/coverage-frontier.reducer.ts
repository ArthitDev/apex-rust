import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type { CoverageFrontierReport, FrontierCell, FrontierKey } from "@/lib/types";

/** Frontier states that still need testing; the backend counts these as `open_count`. */
export const OPEN_FRONTIER_STATES: readonly string[] = ["untested", "running"];

export type CoverageFrontierRequestKey = "waive";

export type CoverageFrontierState = {
  report: CoverageFrontierReport | null;
  loading: boolean;
  error: string | null;
  /** Keys (see frontierCellKey) of the cells picked for a waiver. */
  selected: string[];
  /** Waiver dialog; null = closed. */
  waiver: { reason: string } | null;
  requests: Requests<CoverageFrontierRequestKey>;
};

export type CoverageFrontierAction =
  | RequestAction<CoverageFrontierRequestKey>
  | { type: "loadStarted" }
  | { type: "loaded"; report: CoverageFrontierReport }
  | { type: "loadFailed"; error: string }
  | { type: "loadFinished" }
  | { type: "cellToggled"; key: string }
  | { type: "allToggled" }
  | { type: "waiverOpened" }
  | { type: "waiverReasonChanged"; reason: string }
  | { type: "waiverClosed" };

export const initialCoverageFrontierState: CoverageFrontierState = {
  report: null,
  loading: true,
  error: null,
  selected: [],
  waiver: null,
  requests: createRequests<CoverageFrontierRequestKey>(["waive"]),
};

/** Stable identity of a cell: the backend keys the frontier on (surface, risk_area, actor). */
export function frontierCellKey(cell: FrontierKey): string {
  return JSON.stringify([cell.surface, cell.risk_area, cell.actor ?? ""]);
}

export function isOpenFrontierCell(cell: Pick<FrontierCell, "state">): boolean {
  return OPEN_FRONTIER_STATES.includes(cell.state);
}

/** Open cells of the report that can be waived; closed rows are shown but not selectable. */
export function waivableCells(report: CoverageFrontierReport | null): FrontierCell[] {
  return (report?.top_uncovered ?? []).filter(isOpenFrontierCell);
}

/** The waiver payload for the current selection, in report order. */
export function selectedFrontierKeys(state: Pick<CoverageFrontierState, "report" | "selected">): FrontierKey[] {
  const picked = new Set(state.selected);
  return waivableCells(state.report)
    .filter((cell) => picked.has(frontierCellKey(cell)))
    .map((cell) =>
      cell.actor
        ? { surface: cell.surface, risk_area: cell.risk_area, actor: cell.actor }
        : {
            surface: cell.surface,
            risk_area: cell.risk_area,
          },
    );
}

/** Share of the frontier that is no longer open, as a whole percentage (100 when the frontier is empty). */
export function frontierClosedPercent(report: Pick<CoverageFrontierReport, "open_count" | "total_count">): number {
  if (report.total_count <= 0) return 100;
  const closed = Math.max(0, report.total_count - report.open_count);
  return Math.floor((closed / report.total_count) * 100);
}

function withoutWaiveError(state: CoverageFrontierState): Requests<CoverageFrontierRequestKey> {
  return requestReducer<CoverageFrontierRequestKey>(state.requests, { type: "request/errorCleared", key: "waive" });
}

export function coverageFrontierReducer(
  state: CoverageFrontierState,
  action: CoverageFrontierAction,
): CoverageFrontierState {
  if (isRequestAction<CoverageFrontierRequestKey>(action)) {
    return setSlice(state, "requests", requestReducer(state.requests, action));
  }
  switch (action.type) {
    case "loadStarted":
      return { ...state, loading: true, error: null };
    case "loaded": {
      // A reload drops selections whose cell is gone or no longer open.
      const still = new Set(waivableCells(action.report).map(frontierCellKey));
      return { ...state, report: action.report, selected: state.selected.filter((key) => still.has(key)) };
    }
    case "loadFailed":
      return { ...state, error: action.error };
    case "loadFinished":
      return { ...state, loading: false };
    case "cellToggled": {
      if (!waivableCells(state.report).some((cell) => frontierCellKey(cell) === action.key)) return state;
      const selected = state.selected.includes(action.key)
        ? state.selected.filter((key) => key !== action.key)
        : [...state.selected, action.key];
      return { ...state, selected };
    }
    case "allToggled": {
      const keys = waivableCells(state.report).map(frontierCellKey);
      const allPicked = keys.length > 0 && keys.every((key) => state.selected.includes(key));
      return { ...state, selected: allPicked ? [] : keys };
    }
    case "waiverOpened":
      if (state.selected.length === 0) return state;
      return { ...state, waiver: { reason: "" }, requests: withoutWaiveError(state) };
    case "waiverReasonChanged":
      if (!state.waiver) return state;
      return { ...state, waiver: { reason: action.reason } };
    case "waiverClosed":
      return { ...state, waiver: null, requests: withoutWaiveError(state) };
  }
}

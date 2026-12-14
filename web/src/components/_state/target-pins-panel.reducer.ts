import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type { TargetPin } from "@/lib/types";

export type TargetPinsRequestKey = "revoke";

export type TargetPinsPanelState = {
  pins: TargetPin[];
  loading: boolean;
  error: string | null;
  /** Show superseded and revoked pins as well as active ones. */
  showInactive: boolean;
  /** Pin awaiting revoke confirmation; null = confirmation closed. */
  revokeTarget: TargetPin | null;
  requests: Requests<TargetPinsRequestKey>;
};

export type TargetPinsPanelAction =
  | RequestAction<TargetPinsRequestKey>
  | { type: "loadStarted" }
  | { type: "loaded"; pins: TargetPin[] }
  | { type: "loadFailed"; error: string }
  | { type: "loadFinished" }
  | { type: "showInactiveChanged"; value: boolean }
  | { type: "revokeRequested"; pin: TargetPin }
  | { type: "revokeDialogClosed" };

export const initialTargetPinsPanelState: TargetPinsPanelState = {
  pins: [],
  loading: true,
  error: null,
  showInactive: false,
  revokeTarget: null,
  requests: createRequests<TargetPinsRequestKey>(["revoke"]),
};

export function isActivePin(pin: Pick<TargetPin, "status">): boolean {
  return pin.status === "active";
}

/** `host:port`, with IPv6 hosts bracketed; port 0 means every port. */
export function formatPinTarget(pin: Pick<TargetPin, "host" | "port">): string {
  const host = pin.host.includes(":") && !pin.host.startsWith("[") ? `[${pin.host}]` : pin.host;
  return pin.port > 0 ? `${host}:${pin.port}` : `${host}:*`;
}

export function visiblePins(state: Pick<TargetPinsPanelState, "pins" | "showInactive">): TargetPin[] {
  return state.showInactive ? state.pins : state.pins.filter(isActivePin);
}

export function targetPinsPanelReducer(
  state: TargetPinsPanelState,
  action: TargetPinsPanelAction,
): TargetPinsPanelState {
  if (isRequestAction<TargetPinsRequestKey>(action)) {
    return setSlice(state, "requests", requestReducer(state.requests, action));
  }
  switch (action.type) {
    case "loadStarted":
      return { ...state, loading: true, error: null };
    case "loaded":
      return { ...state, pins: action.pins };
    case "loadFailed":
      return { ...state, error: action.error };
    case "loadFinished":
      return { ...state, loading: false };
    case "showInactiveChanged":
      return { ...state, showInactive: action.value };
    case "revokeRequested":
      // Only an active pin can be revoked; the server ignores the others.
      if (!isActivePin(action.pin)) return state;
      return { ...state, revokeTarget: action.pin };
    case "revokeDialogClosed":
      return { ...state, revokeTarget: null };
  }
}

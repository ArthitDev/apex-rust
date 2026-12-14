"use client";

import * as React from "react";

import { Loader2Icon, PinOffIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import type { TargetPin } from "@/lib/types";

import {
  formatPinTarget,
  initialTargetPinsPanelState,
  isActivePin,
  targetPinsPanelReducer,
  visiblePins,
} from "./_state/target-pins-panel.reducer";

export type TargetPinScope = { kind: "task" | "conversation"; id: string };

function loadPins(scope: TargetPinScope): Promise<TargetPin[]> {
  return scope.kind === "task" ? api.taskTargetPins(scope.id) : api.conversationTargetPins(scope.id);
}

function revokePin(scope: TargetPinScope, pinId: number) {
  return scope.kind === "task"
    ? api.revokeTaskTargetPin(scope.id, pinId)
    : api.revokeConversationTargetPin(scope.id, pinId);
}

function pinStatusLabel(status: string): string {
  switch (status) {
    case "active":
      return t("Active");
    case "superseded":
      return t("Superseded");
    case "revoked":
      return t("Revoked");
    default:
      return status;
  }
}

/**
 * Target pins of one task or conversation: the hosts the target gate approved, each pinned to the IPs it resolved
 * at approval time. Revoking a pin makes the next connection to that host ask for approval again.
 */
export function TargetPinsPanel({ scope }: { scope: TargetPinScope }) {
  const [state, dispatch] = React.useReducer(targetPinsPanelReducer, initialTargetPinsPanelState);
  const { loading, showInactive, revokeTarget, requests } = state;
  const rows = visiblePins(state);
  const { kind, id } = scope;

  const load = React.useCallback(async () => {
    dispatch({ type: "loadStarted" });
    try {
      dispatch({ type: "loaded", pins: await loadPins({ kind, id }) });
    } catch (e) {
      dispatch({ type: "loadFailed", error: (e as Error).message });
    } finally {
      dispatch({ type: "loadFinished" });
    }
  }, [kind, id]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const handleRevoke = async () => {
    if (!revokeTarget) return;
    dispatch({ type: "request/started", key: "revoke" });
    try {
      await revokePin({ kind, id }, revokeTarget.id);
      toast.success(t("Pin for {target} revoked", { target: formatPinTarget(revokeTarget) }));
      dispatch({ type: "revokeDialogClosed" });
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      dispatch({ type: "request/finished", key: "revoke" });
    }
  };

  let tableBody: React.ReactNode;
  if (loading && state.pins.length === 0) {
    tableBody = (
      <TableRow>
        <TableCell colSpan={6} className="py-6 text-center text-muted-foreground text-xs">
          <Loader2Icon className="mx-auto size-4 animate-spin" />
        </TableCell>
      </TableRow>
    );
  } else if (rows.length === 0) {
    tableBody = (
      <TableRow>
        <TableCell colSpan={6} className="py-6 text-center text-muted-foreground text-xs">
          {showInactive ? t("No target pins.") : t("No active target pins.")}
        </TableCell>
      </TableRow>
    );
  } else {
    tableBody = rows.map((pin) => (
      <TableRow key={pin.id}>
        <TableCell className="font-mono text-xs">{formatPinTarget(pin)}</TableCell>
        <TableCell className="font-mono text-xs">
          {pin.name_only_effective ? (
            <span className="text-muted-foreground">{t("Name only")}</span>
          ) : (
            pin.pinned_ips.join(", ") || "—"
          )}
        </TableCell>
        <TableCell>
          <Badge variant={isActivePin(pin) ? "default" : "secondary"}>{pinStatusLabel(pin.status)}</Badge>
        </TableCell>
        <TableCell className="text-xs">{pin.decided_by || "—"}</TableCell>
        <TableCell className="whitespace-nowrap text-muted-foreground text-xs">
          {formatShortDateTime(pin.revoked_at ?? pin.created_at)}
        </TableCell>
        <TableCell className="text-right">
          {isActivePin(pin) && (
            <Button
              variant="ghost"
              size="sm"
              className="h-7 text-destructive"
              onClick={() => dispatch({ type: "revokeRequested", pin })}
            >
              <PinOffIcon className="size-3.5" />
              {t("Revoke")}
            </Button>
          )}
        </TableCell>
      </TableRow>
    ));
  }

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="font-medium text-sm">{t("Target pins")}</h3>
          <p className="max-w-3xl text-muted-foreground text-xs">
            {t(
              "Approved hosts, each pinned to the IPs resolved when it was approved. Revoking a pin makes the next connection to that host ask for approval again.",
            )}
          </p>
        </div>
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2">
            <Switch
              id={`target-pins-inactive-${kind}-${id}`}
              checked={showInactive}
              onCheckedChange={(value) => dispatch({ type: "showInactiveChanged", value })}
            />
            <Label htmlFor={`target-pins-inactive-${kind}-${id}`} className="text-xs">
              {t("Show revoked and superseded")}
            </Label>
          </div>
          <Button variant="outline" size="sm" className="h-8" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
            {t("Refresh")}
          </Button>
        </div>
      </div>

      {state.error && (
        <Alert variant="destructive" className="py-2">
          <AlertDescription className="text-xs">{state.error}</AlertDescription>
        </Alert>
      )}

      <Card className="overflow-auto p-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("Target")}</TableHead>
              <TableHead>{t("Pinned IPs")}</TableHead>
              <TableHead>{t("Status")}</TableHead>
              <TableHead>{t("Decided by")}</TableHead>
              <TableHead>{t("Time")}</TableHead>
              <TableHead className="w-24" />
            </TableRow>
          </TableHeader>
          <TableBody>{tableBody}</TableBody>
        </Table>
      </Card>

      <AlertDialog
        open={revokeTarget !== null}
        onOpenChange={(open) => !open && dispatch({ type: "revokeDialogClosed" })}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("Revoke the pin for {target}?", { target: revokeTarget ? formatPinTarget(revokeTarget) : "" })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("The agent will need a new approval before it connects to this host again.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                void handleRevoke();
              }}
              disabled={requests.revoke.pending}
            >
              {requests.revoke.pending && <Loader2Icon className="size-3.5 animate-spin" />}
              {t("Revoke")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

"use client";

import * as React from "react";

import { AlertTriangleIcon, Loader2Icon, RefreshCwIcon, ShieldOffIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";

import {
  coverageFrontierReducer,
  frontierCellKey,
  frontierClosedPercent,
  initialCoverageFrontierState,
  isOpenFrontierCell,
  selectedFrontierKeys,
  waivableCells,
} from "../_state/coverage-frontier.reducer";

const FRONTIER_LIMIT = 200;

function frontierStateLabel(state: string): string {
  switch (state) {
    case "untested":
      return t("Untested");
    case "running":
      return t("Running");
    case "verified_clean":
      return t("Verified clean");
    case "vulnerable":
      return t("Vulnerable");
    case "waived":
      return t("Waived");
    case "out_of_scope":
      return t("Out of scope");
    default:
      return state;
  }
}

function frontierStateVariant(state: string): "default" | "secondary" | "destructive" | "outline" {
  if (state === "vulnerable") return "destructive";
  if (state === "running") return "default";
  if (state === "untested") return "outline";
  return "secondary";
}

export function CoverageFrontierTab({ taskId }: { taskId: string }) {
  const [state, dispatch] = React.useReducer(coverageFrontierReducer, initialCoverageFrontierState);
  const { report, loading, selected, waiver, requests } = state;
  const open = waivableCells(report);
  const allPicked = open.length > 0 && open.every((cell) => selected.includes(frontierCellKey(cell)));

  const load = React.useCallback(async () => {
    dispatch({ type: "loadStarted" });
    try {
      dispatch({ type: "loaded", report: await api.taskCoverageFrontier(taskId, FRONTIER_LIMIT) });
    } catch (e) {
      dispatch({ type: "loadFailed", error: (e as Error).message });
    } finally {
      dispatch({ type: "loadFinished" });
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const handleWaive = async () => {
    if (!waiver) return;
    const reason = waiver.reason.trim();
    if (!reason) {
      dispatch({ type: "request/failed", key: "waive", error: t("A reason is required to waive cells") });
      return;
    }
    const cells = selectedFrontierKeys(state);
    dispatch({ type: "request/started", key: "waive" });
    try {
      const res = await api.waiveTaskCoverageFrontier(taskId, cells, reason);
      dispatch({ type: "loaded", report: res.frontier });
      dispatch({ type: "waiverClosed" });
      toast.success(t("{count} frontier cells waived", { count: res.waived }));
    } catch (e) {
      dispatch({ type: "request/failed", key: "waive", error: (e as Error).message });
    } finally {
      dispatch({ type: "request/finished", key: "waive" });
    }
  };

  const counts = Object.entries(report?.counts_by_state ?? {}).filter(([, n]) => n > 0);
  const rows = report?.top_uncovered ?? [];
  const goalMode = report !== null && report.task_mode !== "coverage";

  let tableBody: React.ReactNode;
  if (loading && !report) {
    tableBody = (
      <TableRow>
        <TableCell colSpan={6} className="py-8 text-center text-muted-foreground text-xs">
          <Loader2Icon className="mx-auto size-4 animate-spin" />
        </TableCell>
      </TableRow>
    );
  } else if (rows.length === 0) {
    tableBody = (
      <TableRow>
        <TableCell colSpan={6} className="py-8 text-center text-muted-foreground text-xs">
          {t("No uncovered frontier cells.")}
        </TableCell>
      </TableRow>
    );
  } else {
    tableBody = rows.map((cell) => {
      const key = frontierCellKey(cell);
      const openCell = isOpenFrontierCell(cell);
      return (
        <TableRow key={key}>
          <TableCell className="w-8">
            <Checkbox
              aria-label={t("Select {surface}", { surface: cell.surface })}
              checked={selected.includes(key)}
              disabled={!openCell}
              onCheckedChange={() => dispatch({ type: "cellToggled", key })}
            />
          </TableCell>
          <TableCell className="max-w-[360px] truncate font-mono text-xs" title={cell.surface}>
            {cell.surface}
          </TableCell>
          <TableCell className="font-mono text-xs">{cell.risk_area}</TableCell>
          <TableCell className="text-xs">{cell.actor || "—"}</TableCell>
          <TableCell>
            <Badge variant={frontierStateVariant(cell.state)}>{frontierStateLabel(cell.state)}</Badge>
          </TableCell>
          <TableCell className="whitespace-nowrap text-muted-foreground text-xs">
            {formatShortDateTime(cell.updated_at)}
          </TableCell>
        </TableRow>
      );
    });
  }

  return (
    <div className="flex flex-col gap-4">
      {state.error && (
        <Alert variant="destructive" className="py-2">
          <AlertDescription className="text-xs">{state.error}</AlertDescription>
        </Alert>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="max-w-3xl text-muted-foreground text-xs">
          {t(
            "Each cell pairs a surface with a risk area. A coverage-mode task keeps planning until every cell is tested, found vulnerable, or waived.",
          )}
        </p>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" className="h-8" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
            {t("Refresh")}
          </Button>
          <Button
            size="sm"
            className="h-8"
            disabled={selected.length === 0}
            onClick={() => dispatch({ type: "waiverOpened" })}
          >
            <ShieldOffIcon className="size-3.5" />
            {t("Waive selected ({count})", { count: selected.length })}
          </Button>
        </div>
      </div>

      {goalMode && (
        <Alert className="py-2">
          <AlertDescription className="text-xs">
            {t("This task runs in goal mode. The frontier only gates coverage-mode tasks.")}
          </AlertDescription>
        </Alert>
      )}

      {report && (
        <Card className="flex flex-col gap-3 p-4">
          <div className="flex flex-wrap items-baseline gap-x-6 gap-y-1 text-sm">
            <span>
              <span className="font-semibold tabular-nums">{report.open_count}</span>{" "}
              <span className="text-muted-foreground">{t("open")}</span>
            </span>
            <span>
              <span className="font-semibold tabular-nums">{report.total_count}</span>{" "}
              <span className="text-muted-foreground">{t("cells in total")}</span>
            </span>
            {report.coverage_profile && (
              <span className="text-muted-foreground text-xs">
                {t("Profile")}: <span className="font-mono">{report.coverage_profile}</span>
              </span>
            )}
          </div>
          <Progress value={frontierClosedPercent(report)} aria-label={t("Frontier closed")} />
          {counts.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {counts.map(([name, n]) => (
                <Badge key={name} variant={frontierStateVariant(name)} className="gap-1">
                  {frontierStateLabel(name)}
                  <span className="tabular-nums">{n}</span>
                </Badge>
              ))}
            </div>
          )}
          {report.capped && (
            <p className="flex items-center gap-1.5 text-amber-600 text-xs dark:text-amber-400">
              <AlertTriangleIcon className="size-3.5" />
              {t("This task reached the frontier cell limit; new surfaces are no longer added.")}
            </p>
          )}
        </Card>
      )}

      <Card className="overflow-auto p-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-8">
                <Checkbox
                  aria-label={t("Select all open cells")}
                  checked={allPicked}
                  disabled={open.length === 0}
                  onCheckedChange={() => dispatch({ type: "allToggled" })}
                />
              </TableHead>
              <TableHead>{t("Surface")}</TableHead>
              <TableHead>{t("Risk area")}</TableHead>
              <TableHead>{t("Actor")}</TableHead>
              <TableHead>{t("State")}</TableHead>
              <TableHead>{t("Updated")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>{tableBody}</TableBody>
        </Table>
      </Card>

      <Dialog open={waiver !== null} onOpenChange={(next) => !next && dispatch({ type: "waiverClosed" })}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("Waive {count} frontier cells", { count: selected.length })}</DialogTitle>
            <DialogDescription>
              {t("Waived cells stop blocking this task. The reason is recorded with the waiver.")}
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-2">
            <Label htmlFor="frontier-waive-reason">{t("Reason")}</Label>
            <Textarea
              id="frontier-waive-reason"
              value={waiver?.reason ?? ""}
              onChange={(e) => dispatch({ type: "waiverReasonChanged", reason: e.target.value })}
              placeholder={t("e.g. excluded by the engagement scope")}
            />
            {requests.waive.error && <p className="text-destructive text-xs">{requests.waive.error}</p>}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => dispatch({ type: "waiverClosed" })}>
              {t("Cancel")}
            </Button>
            <Button onClick={() => void handleWaive()} disabled={requests.waive.pending}>
              {requests.waive.pending && <Loader2Icon className="size-3.5 animate-spin" />}
              {t("Waive")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

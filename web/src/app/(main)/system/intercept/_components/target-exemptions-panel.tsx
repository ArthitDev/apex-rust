"use client";

// Target-gate exemptions: targets the gate lets through without approval. The list is edited as a draft and
// replaced as a whole (PUT) only after an explicit confirmation, because every entry widens what agents can reach.
// The server records each replacement (who, when, before, after); that audit trail is shown below the list.

import * as React from "react";

import { AlertTriangleIcon, Loader2Icon, PlusIcon, RefreshCwIcon, ShieldAlertIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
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
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import type { TargetExemption } from "@/lib/types";

import {
  buildExemptions,
  diffExemptions,
  formatExemptionTarget,
  initialTargetExemptionsState,
  isDraftDirty,
  type RowError,
  targetExemptionsReducer,
} from "../_state/target-exemptions.reducer";

const HISTORY_LIMIT = 50;

function rowErrorText(error: RowError): string {
  switch (error) {
    case "host":
      return t("Enter a host, IP address or CIDR range without a scheme or spaces");
    case "port":
      return t("Port must be a whole number from 0 to 65535");
    case "duplicate":
      return t("This host and port is already listed");
  }
}

function TargetBadges({ targets, tone }: { targets: TargetExemption[]; tone: "added" | "removed" }) {
  return (
    <div className="flex flex-wrap gap-1.5">
      {targets.map((e) => (
        <Badge
          key={`${e.host}:${e.port}`}
          variant="outline"
          className={
            tone === "added"
              ? "border-amber-500/50 font-mono font-normal text-amber-700 dark:text-amber-400"
              : "font-mono font-normal"
          }
        >
          {formatExemptionTarget(e)}
        </Badge>
      ))}
    </div>
  );
}

export function TargetExemptionsPanel() {
  const [state, dispatch] = React.useReducer(targetExemptionsReducer, initialTargetExemptionsState);
  const { loaded, rows, loading, error, confirmOpen, history, requests } = state;

  const loadList = React.useCallback(async () => {
    dispatch({ type: "loadStarted" });
    try {
      dispatch({ type: "loaded", list: await api.targetExemptions() });
    } catch (e) {
      dispatch({ type: "loadFailed", error: (e as Error).message });
    }
  }, []);

  const loadHistory = React.useCallback(async () => {
    dispatch({ type: "historyLoadStarted" });
    try {
      dispatch({ type: "historyLoaded", items: await api.targetExemptionHistory(HISTORY_LIMIT) });
    } catch (e) {
      dispatch({ type: "historyLoadFailed", error: (e as Error).message });
    }
  }, []);

  React.useEffect(() => {
    void loadList();
    void loadHistory();
  }, [loadList, loadHistory]);

  const draft = React.useMemo(() => buildExemptions(rows), [rows]);
  const dirty = isDraftDirty(state);
  const valid = draft.errors.size === 0;
  const diff = React.useMemo(() => diffExemptions(loaded ?? [], draft.list), [loaded, draft.list]);

  const handleSave = async () => {
    if (!valid) return;
    dispatch({ type: "request/started", key: "save" });
    try {
      const saved = await api.setTargetExemptions(draft.list);
      dispatch({ type: "saved", list: saved });
      toast.success(t("Exemptions saved"));
      await loadHistory();
    } catch (e) {
      dispatch({ type: "request/failed", key: "save", error: (e as Error).message });
    } finally {
      dispatch({ type: "request/finished", key: "save" });
    }
  };

  const saving = requests.save.pending;

  let tablePlaceholder: React.ReactNode = null;
  if (loaded === null) {
    tablePlaceholder = loading ? (
      <>
        <Loader2Icon className="mx-auto mb-2 size-5 animate-spin" />
        {t("Loading exemptions…")}
      </>
    ) : (
      t("The exemption list could not be loaded.")
    );
  } else if (rows.length === 0) {
    tablePlaceholder = t("No exemptions. Every target goes through the target gate.");
  }

  let historyPlaceholder: string | null = null;
  if (history.items === null) {
    historyPlaceholder = history.loading ? t("Loading history…") : t("The history could not be loaded.");
  } else if (history.items.length === 0) {
    historyPlaceholder = t("No changes recorded yet.");
  }

  return (
    <div className="flex flex-col gap-4">
      <Alert className="border-amber-500/50">
        <ShieldAlertIcon className="size-4 text-amber-600" />
        <AlertTitle>{t("Exemptions bypass the target gate")}</AlertTitle>
        <AlertDescription className="text-xs">
          {t(
            "An exemption lets a target that the target gate would otherwise block proceed without approval. Only exempt targets you are certain agents should reach. Exemptions never apply to targets that resolve to private, loopback, link-local or other non-public addresses.",
          )}
        </AlertDescription>
      </Alert>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="max-w-3xl text-muted-foreground text-xs">
          {t(
            "An exemption matches the exact host and port. Port 0 matches targets that name no port. The host can be a domain, an IP address or a CIDR range.",
          )}
        </p>
        <div className="flex items-center gap-2">
          {dirty && (
            <Badge variant="outline" className="border-amber-500/50 text-amber-700 dark:text-amber-400">
              {t("Unsaved changes")}
            </Badge>
          )}
          <Button variant="outline" size="sm" onClick={() => void loadList()} disabled={loading || saving}>
            <RefreshCwIcon className={loading ? "animate-spin" : undefined} />
            {t("Refresh")}
          </Button>
        </div>
      </div>

      {error && (
        <Alert variant="destructive" className="py-2">
          <AlertDescription className="text-xs">{error}</AlertDescription>
        </Alert>
      )}

      <Card className="overflow-auto p-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("Host")}</TableHead>
              <TableHead className="w-32">{t("Port")}</TableHead>
              <TableHead>{t("Note")}</TableHead>
              <TableHead className="w-14" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {tablePlaceholder !== null && (
              <TableRow>
                <TableCell colSpan={4} className="py-10 text-center text-muted-foreground text-sm">
                  {tablePlaceholder}
                </TableCell>
              </TableRow>
            )}
            {rows.map((row) => {
              const rowError = draft.errors.get(row.id);
              return (
                <TableRow key={row.id} className="align-top">
                  <TableCell>
                    <Input
                      value={row.host}
                      className="h-8 font-mono text-xs"
                      placeholder="example.com"
                      autoComplete="off"
                      spellCheck={false}
                      aria-label={t("Host")}
                      aria-invalid={rowError === "host" || rowError === "duplicate"}
                      disabled={saving}
                      onChange={(e) => dispatch({ type: "rowChanged", id: row.id, patch: { host: e.target.value } })}
                    />
                    {rowError && <p className="mt-1 text-destructive text-xs">{rowErrorText(rowError)}</p>}
                  </TableCell>
                  <TableCell>
                    <Input
                      value={row.port}
                      className="h-8 font-mono text-xs tabular-nums"
                      placeholder="0"
                      inputMode="numeric"
                      aria-label={t("Port")}
                      aria-invalid={rowError === "port" || rowError === "duplicate"}
                      disabled={saving}
                      onChange={(e) => dispatch({ type: "rowChanged", id: row.id, patch: { port: e.target.value } })}
                    />
                  </TableCell>
                  <TableCell>
                    <Input
                      value={row.note}
                      className="h-8 text-xs"
                      aria-label={t("Note")}
                      disabled={saving}
                      onChange={(e) => dispatch({ type: "rowChanged", id: row.id, patch: { note: e.target.value } })}
                    />
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      variant="ghost"
                      size="icon-xs"
                      title={t("Remove")}
                      aria-label={t("Remove")}
                      className="text-destructive hover:text-destructive"
                      disabled={saving}
                      onClick={() => dispatch({ type: "rowRemoved", id: row.id })}
                    >
                      <Trash2Icon className="size-3.5" />
                    </Button>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </Card>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <Button
          variant="outline"
          size="sm"
          disabled={loaded === null || saving}
          onClick={() => dispatch({ type: "rowAdded" })}
        >
          <PlusIcon />
          {t("Add row")}
        </Button>
        <div className="flex items-center gap-2">
          {!valid && <span className="text-destructive text-xs">{t("Fix the highlighted rows before saving.")}</span>}
          <Button
            variant="outline"
            size="sm"
            disabled={!dirty || saving}
            onClick={() => dispatch({ type: "draftDiscarded" })}
          >
            {t("Discard changes")}
          </Button>
          <Button
            size="sm"
            disabled={!dirty || !valid || saving}
            onClick={() => dispatch({ type: "confirmOpenChanged", open: true })}
          >
            {t("Review and save")}
          </Button>
        </div>
      </div>

      {/* ---- change history (audit trail) ---- */}
      <div className="space-y-2">
        <div className="flex items-center justify-between gap-2">
          <div>
            <Label className="text-sm">{t("Change history")}</Label>
            <p className="text-muted-foreground text-xs">
              {t(
                "Every replacement of the exemption list: who changed it, when, and which targets it added or removed.",
              )}
            </p>
          </div>
          <Button variant="outline" size="sm" onClick={() => void loadHistory()} disabled={history.loading}>
            <RefreshCwIcon className={history.loading ? "animate-spin" : undefined} />
            {t("Refresh")}
          </Button>
        </div>
        {history.error && (
          <Alert variant="destructive" className="py-2">
            <AlertDescription className="text-xs">
              {t("Failed to load history: {error}", { error: history.error })}
            </AlertDescription>
          </Alert>
        )}
        <Card className="overflow-auto p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-44">{t("When")}</TableHead>
                <TableHead className="w-40">{t("Changed by")}</TableHead>
                <TableHead>{t("Change")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {historyPlaceholder !== null && (
                <TableRow>
                  <TableCell colSpan={3} className="py-8 text-center text-muted-foreground text-sm">
                    {historyPlaceholder}
                  </TableCell>
                </TableRow>
              )}
              {history.items?.map((change) => {
                const d = diffExemptions(change.before ?? [], change.after);
                return (
                  <TableRow key={change.id} className="align-top">
                    <TableCell className="text-xs tabular-nums">
                      {formatShortDateTime(change.changed_at, { year: true })}
                    </TableCell>
                    <TableCell className="break-all text-xs">{change.changed_by || "—"}</TableCell>
                    <TableCell className="space-y-1.5">
                      {d.added.length > 0 && (
                        <div className="space-y-1">
                          <div className="text-[11px] text-muted-foreground">{t("Exempted")}</div>
                          <TargetBadges targets={d.added} tone="added" />
                        </div>
                      )}
                      {d.removed.length > 0 && (
                        <div className="space-y-1">
                          <div className="text-[11px] text-muted-foreground">{t("No longer exempted")}</div>
                          <TargetBadges targets={d.removed} tone="removed" />
                        </div>
                      )}
                      {d.added.length === 0 && d.removed.length === 0 && (
                        <span className="text-muted-foreground text-xs">
                          {t("No targets added or removed (notes only)")}
                        </span>
                      )}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </Card>
      </div>

      {/* ---- explicit confirmation ---- */}
      <AlertDialog
        open={confirmOpen}
        onOpenChange={(open) => {
          if (!saving) dispatch({ type: "confirmOpenChanged", open });
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Save target-gate exemptions?")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t(
                "This replaces the whole exemption list. It applies to the next target-gate check and is recorded in the change history.",
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <div className="space-y-3 text-sm">
            {requests.save.error && (
              <Alert variant="destructive">
                <AlertTriangleIcon className="size-4" />
                <AlertDescription className="text-xs">{requests.save.error}</AlertDescription>
              </Alert>
            )}
            {diff.added.length > 0 && (
              <div className="space-y-1.5 rounded-md border border-amber-500/50 p-3">
                <p className="font-medium text-xs">
                  {t("These targets will proceed without approval instead of being blocked:")}
                </p>
                <TargetBadges targets={diff.added} tone="added" />
              </div>
            )}
            {diff.removed.length > 0 && (
              <div className="space-y-1.5 rounded-md border p-3">
                <p className="font-medium text-xs">{t("These targets will go through the gate again:")}</p>
                <TargetBadges targets={diff.removed} tone="removed" />
              </div>
            )}
            {diff.added.length === 0 && diff.removed.length === 0 && (
              <p className="text-muted-foreground text-xs">
                {t("No targets are added or removed; only notes change.")}
              </p>
            )}
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={saving}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={saving}
              className={
                diff.added.length > 0 ? "bg-destructive text-destructive-foreground hover:bg-destructive/90" : undefined
              }
              onClick={(e) => {
                e.preventDefault();
                void handleSave();
              }}
            >
              {saving && <Loader2Icon className="size-3.5 animate-spin" />}
              {t("Save exemptions")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

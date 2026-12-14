"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  Loader2Icon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  Trash2Icon,
  ZapIcon,
} from "lucide-react";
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { ProxyPoolEntry } from "@/lib/types";

import {
  activeProxyEntry,
  emptyProxyEditor,
  initialProxyPoolPanelState,
  type ProxyFormError,
  proxyEditorFromEntry,
  proxyPoolPanelReducer,
  validateProxyForm,
} from "../_state/proxy-pool-panel.reducer";

function proxyFormErrorText(error: ProxyFormError): string {
  switch (error) {
    case "label":
      return t("Label is required");
    case "address":
      return t("Enter a valid proxy address such as socks5://host:1080");
    case "scheme":
      return t("Use an http://, https:// or socks5:// address");
    case "path":
      return t("A proxy address has no path, query or fragment");
    case "port":
      return t("The port must be between 1 and 65535");
  }
}

export function ProxyPoolPanel() {
  const [state, dispatch] = React.useReducer(proxyPoolPanelReducer, initialProxyPoolPanelState);
  const { list, editor, deleteTarget, requests } = state;
  const { entries, loading, busyId } = list;
  const active = activeProxyEntry(entries);

  const loadEntries = React.useCallback(async () => {
    dispatch({ type: "loadStarted" });
    try {
      dispatch({ type: "loaded", entries: await api.proxyPool() });
    } catch (e) {
      dispatch({ type: "loadFailed", error: (e as Error).message });
    } finally {
      dispatch({ type: "loadFinished" });
    }
  }, []);

  React.useEffect(() => {
    void loadEntries();
  }, [loadEntries]);

  // Runs one row action (enable switch or Activate) with that row marked busy, then reloads: activation
  // also changes the `active` flag of the previously active entry, so the whole list is the source of truth.
  const runRowAction = async (entry: ProxyPoolEntry, action: () => Promise<string>) => {
    dispatch({ type: "busyChanged", id: entry.id });
    try {
      toast.success(await action());
      await loadEntries();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      dispatch({ type: "busyChanged", id: null });
    }
  };

  const handleToggle = (entry: ProxyPoolEntry, next: boolean) =>
    runRowAction(entry, async () => {
      await api.updateProxyPoolEntry(entry.id, { enabled: next });
      return next
        ? t('Proxy "{label}" enabled', { label: entry.label })
        : t('Proxy "{label}" disabled', { label: entry.label });
    });

  const handleActivate = (entry: ProxyPoolEntry) =>
    runRowAction(entry, async () => {
      await api.activateProxyPoolEntry(entry.id);
      return t('Proxy "{label}" is now active', { label: entry.label });
    });

  const handleCheck = (entry: ProxyPoolEntry) =>
    runRowAction(entry, async () => {
      const res = await api.checkProxyPoolEntry(entry.id);
      if (!res.ok) {
        throw new Error(res.error || t("Proxy check failed"));
      }
      return t('Proxy "{label}" is reachable', { label: entry.label });
    });

  const handleSave = async () => {
    if (!editor) return;
    const invalid = validateProxyForm(editor);
    if (invalid) {
      dispatch({ type: "request/failed", key: "save", error: proxyFormErrorText(invalid) });
      return;
    }
    const body = { label: editor.label.trim(), address: editor.address.trim(), enabled: editor.enabled };
    dispatch({ type: "request/started", key: "save" });
    try {
      if (editor.mode === "create") {
        await api.createProxyPoolEntry(body);
        toast.success(t("Proxy added"));
      } else if (editor.id !== undefined) {
        await api.updateProxyPoolEntry(editor.id, body);
        toast.success(t("Proxy updated"));
      }
      dispatch({ type: "editorClosed" });
      await loadEntries();
    } catch (e) {
      dispatch({ type: "request/failed", key: "save", error: (e as Error).message });
    } finally {
      dispatch({ type: "request/finished", key: "save" });
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    dispatch({ type: "request/started", key: "delete" });
    try {
      await api.deleteProxyPoolEntry(deleteTarget.id);
      toast.success(t("Proxy deleted"));
      dispatch({ type: "deleteDialogClosed" });
      await loadEntries();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      dispatch({ type: "request/finished", key: "delete" });
    }
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      {list.error && (
        <Alert variant="destructive" className="py-2">
          <AlertDescription className="text-xs">{list.error}</AlertDescription>
        </Alert>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="max-w-3xl text-muted-foreground text-xs">
          {t(
            "Upstream proxies for the capture proxy. Activating an entry makes the capture proxy send its outgoing traffic through it; only one entry can be active at a time.",
          )}
        </p>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" className="h-8" onClick={() => void loadEntries()} disabled={loading}>
            <RefreshCwIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
            {t("Refresh")}
          </Button>
          <Button
            size="sm"
            className="h-8"
            onClick={() => dispatch({ type: "editorOpened", form: emptyProxyEditor() })}
          >
            <PlusIcon className="size-3.5" />
            {t("Add proxy")}
          </Button>
        </div>
      </div>

      <div className="flex items-center gap-2 text-xs" data-testid="proxy-pool-active">
        {active ? (
          <>
            <Badge className="gap-1">
              <ZapIcon className="size-3" />
              {t("Active")}
            </Badge>
            <span className="font-medium">{active.label}</span>
            <span className="font-mono text-muted-foreground">{active.address}</span>
          </>
        ) : (
          <span className="text-muted-foreground">{t("No pool entry is active.")}</span>
        )}
      </div>

      <Card className="min-h-0 flex-1 overflow-auto p-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-56">{t("Label")}</TableHead>
              <TableHead>{t("Address")}</TableHead>
              <TableHead className="w-24">{t("Enabled")}</TableHead>
              <TableHead className="w-32">{t("Status")}</TableHead>
              <TableHead className="w-28 text-right">{t("Actions")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {entries.length === 0 && (
              <TableRow>
                <TableCell colSpan={5} className="py-10 text-center text-muted-foreground text-sm">
                  {loading ? (
                    <>
                      <Loader2Icon className="mx-auto mb-2 size-5 animate-spin" />
                      {t("Loading proxies…")}
                    </>
                  ) : (
                    t("No proxies in the pool yet.")
                  )}
                </TableCell>
              </TableRow>
            )}
            {entries.map((entry) => {
              const rowBusy = busyId === entry.id;
              return (
                <TableRow key={entry.id}>
                  <TableCell className="max-w-56 truncate font-medium" title={entry.label}>
                    {entry.label}
                  </TableCell>
                  <TableCell className="max-w-md truncate font-mono text-xs" title={entry.address}>
                    {entry.address}
                  </TableCell>
                  <TableCell>
                    {entry.active ? (
                      <Tooltip>
                        <TooltipTrigger asChild>
                          {/* A disabled control swallows hover events; the wrapper keeps the tooltip reachable. */}
                          <span className="inline-flex">
                            <Switch
                              checked={entry.enabled}
                              disabled
                              aria-label={t("Toggle proxy {label}", { label: entry.label })}
                            />
                          </span>
                        </TooltipTrigger>
                        <TooltipContent className="max-w-xs text-xs">
                          {t("The active proxy cannot be disabled or deleted. Activate another proxy first.")}
                        </TooltipContent>
                      </Tooltip>
                    ) : (
                      <Switch
                        checked={entry.enabled}
                        disabled={rowBusy}
                        aria-label={t("Toggle proxy {label}", { label: entry.label })}
                        onCheckedChange={(checked) => void handleToggle(entry, checked)}
                      />
                    )}
                  </TableCell>
                  <TableCell>
                    {entry.active ? (
                      <Badge className="gap-1">
                        <ZapIcon className="size-3" />
                        {t("Active")}
                      </Badge>
                    ) : (
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-7"
                        disabled={rowBusy || !entry.enabled}
                        title={entry.enabled ? undefined : t("Enable this proxy before activating it")}
                        onClick={() => void handleActivate(entry)}
                      >
                        {rowBusy && <Loader2Icon className="size-3 animate-spin" />}
                        {t("Activate")}
                      </Button>
                    )}
                  </TableCell>
                  <TableCell className="text-right">
                    <div className="flex items-center justify-end gap-1">
                      <Button
                        variant="ghost"
                        size="icon-xs"
                        disabled={rowBusy}
                        title={t("Check connection")}
                        aria-label={t("Check connection")}
                        onClick={() => void handleCheck(entry)}
                      >
                        <ShieldCheckIcon className="size-3.5" />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon-xs"
                        title={t("Edit")}
                        aria-label={t("Edit")}
                        onClick={() => dispatch({ type: "editorOpened", form: proxyEditorFromEntry(entry) })}
                      >
                        <PencilIcon className="size-3.5" />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon-xs"
                        title={
                          entry.active
                            ? t("The active proxy cannot be disabled or deleted. Activate another proxy first.")
                            : t("Delete")
                        }
                        aria-label={t("Delete")}
                        className="text-destructive hover:text-destructive"
                        disabled={entry.active}
                        onClick={() => dispatch({ type: "deleteRequested", entry })}
                      >
                        <Trash2Icon className="size-3.5" />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </Card>

      {/* Create / Edit dialog */}
      <Dialog
        open={editor !== null}
        onOpenChange={(open) => {
          if (!open) dispatch({ type: "editorClosed" });
        }}
      >
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{editor?.mode === "edit" ? t("Edit proxy") : t("Add proxy")}</DialogTitle>
            <DialogDescription>
              {t("Use an http://, https:// or socks5:// address with a host and port, for example socks5://host:1080.")}
            </DialogDescription>
          </DialogHeader>

          {editor && (
            <div className="space-y-4 py-2">
              {requests.save.error && (
                <Alert variant="destructive">
                  <AlertTriangleIcon className="size-4" />
                  <AlertDescription className="whitespace-pre-wrap font-mono text-xs">
                    {requests.save.error}
                  </AlertDescription>
                </Alert>
              )}
              <div className="space-y-1.5">
                <Label htmlFor="proxy-label">{t("Label")}</Label>
                <Input
                  id="proxy-label"
                  value={editor.label}
                  maxLength={100}
                  onChange={(e) => dispatch({ type: "editorFieldsChanged", patch: { label: e.target.value } })}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="proxy-address">{t("Address")}</Label>
                <Input
                  id="proxy-address"
                  className="font-mono text-xs"
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="socks5://host:1080"
                  value={editor.address}
                  onChange={(e) => dispatch({ type: "editorFieldsChanged", patch: { address: e.target.value } })}
                />
              </div>
              <div className="flex items-center gap-2">
                <Switch
                  id="proxy-enabled"
                  checked={editor.enabled}
                  onCheckedChange={(checked) => dispatch({ type: "editorFieldsChanged", patch: { enabled: checked } })}
                />
                <Label htmlFor="proxy-enabled">{t("Enabled")}</Label>
              </div>
            </div>
          )}

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => dispatch({ type: "editorClosed" })}
              disabled={requests.save.pending}
            >
              {t("Cancel")}
            </Button>
            <Button type="button" onClick={() => void handleSave()} disabled={requests.save.pending}>
              {requests.save.pending && <Loader2Icon className="size-3.5 animate-spin" />}
              {editor?.mode === "edit" ? t("Save changes") : t("Add proxy")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Delete confirmation */}
      <AlertDialog
        open={deleteTarget !== null}
        onOpenChange={(open) => !open && dispatch({ type: "deleteDialogClosed" })}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Delete proxy?")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('This permanently removes "{label}" from the proxy pool.', { label: deleteTarget?.label ?? "" })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={requests.delete.pending}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                void handleDelete();
              }}
              disabled={requests.delete.pending}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {requests.delete.pending && <Loader2Icon className="size-3.5 animate-spin" />}
              {t("Delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

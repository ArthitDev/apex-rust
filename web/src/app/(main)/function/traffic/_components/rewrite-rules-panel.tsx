"use client";

import * as React from "react";

import { AlertTriangleIcon, Loader2Icon, PencilIcon, PlusIcon, RefreshCwIcon, Trash2Icon, XIcon } from "lucide-react";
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
import { Checkbox } from "@/components/ui/checkbox";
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
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { RewritePhase, RewriteRule } from "@/lib/types";

import {
  type ActionDraft,
  actionTypesForPhase,
  buildRuleInput,
  emptyRuleEditor,
  initialRewriteRulesPanelState,
  REWRITE_ACTION_FIELDS,
  type RuleEditorState,
  type RuleFormError,
  rewriteRulesPanelReducer,
  ruleEditorFromRule,
  validateRuleEditor,
} from "../_state/rewrite-rules-panel.reducer";

function ruleFormErrorText(error: RuleFormError): string {
  switch (error) {
    case "name":
      return t("Name is required");
    case "priority":
      return t("Priority must be a whole number");
    case "headers":
      return t("Each header line needs a name, as Name: value-regex");
    case "actions":
      return t("A rule needs at least one action");
    case "actionValue":
      return t("A sensitive action needs a value");
  }
}

function actionTypeLabel(type: string): string {
  switch (type) {
    case "set_method":
      return t("Set method");
    case "set_path_query":
      return t("Set path and query");
    case "replace_url":
      return t("Replace in URL");
    case "delete_header":
      return t("Delete header");
    case "set_header":
      return t("Set header");
    case "replace_header":
      return t("Replace in header");
    case "set_body":
      return t("Set body");
    case "replace_body":
      return t("Replace in body");
    case "set_status":
      return t("Set status");
    default:
      return type;
  }
}

function ruleMatchSummary(rule: RewriteRule): string {
  const m = rule.matchers;
  const parts: string[] = [];
  if (m.methods?.length) parts.push(m.methods.join("|"));
  parts.push(m.host ? m.host : "*");
  if (m.url_regex) parts.push(`~${m.url_regex}`);
  if (m.status?.length) parts.push(m.status.join(","));
  return parts.join(" ");
}

function ActionRow({
  draft,
  index,
  phase,
  dispatch,
}: {
  draft: ActionDraft;
  index: number;
  phase: RewritePhase;
  dispatch: React.Dispatch<Parameters<typeof rewriteRulesPanelReducer>[1]>;
}) {
  const fields = REWRITE_ACTION_FIELDS[draft.type];
  const change = (patch: Partial<ActionDraft>) => dispatch({ type: "actionChanged", index, patch });
  return (
    <div className="flex flex-col gap-2 rounded-md border p-2">
      <div className="flex flex-wrap items-center gap-2">
        <NativeSelect
          size="sm"
          aria-label={t("Action type")}
          value={draft.type}
          onChange={(e) => change({ type: e.target.value as ActionDraft["type"] })}
        >
          {actionTypesForPhase(phase).map((type) => (
            <NativeSelectOption key={type} value={type}>
              {actionTypeLabel(type)}
            </NativeSelectOption>
          ))}
        </NativeSelect>
        <div className="flex items-center gap-1.5">
          <Checkbox
            id={`rewrite-action-sensitive-${index}`}
            checked={draft.sensitive}
            onCheckedChange={(checked) => change({ sensitive: checked === true })}
          />
          <Label htmlFor={`rewrite-action-sensitive-${index}`} className="text-xs">
            {t("Sensitive")}
          </Label>
        </div>
        <Button
          variant="ghost"
          size="icon-sm"
          className="ml-auto"
          aria-label={t("Remove action")}
          onClick={() => dispatch({ type: "actionRemoved", index })}
        >
          <XIcon />
        </Button>
      </div>
      {fields.name && (
        <Input
          className="h-8 font-mono text-xs"
          placeholder={t("Header name")}
          aria-label={t("Header name")}
          value={draft.name}
          onChange={(e) => change({ name: e.target.value })}
        />
      )}
      {fields.regex && (
        <Input
          className="h-8 font-mono text-xs"
          placeholder={t("Regex")}
          aria-label={t("Regex")}
          value={draft.regex}
          onChange={(e) => change({ regex: e.target.value })}
        />
      )}
      {fields.value && (
        <Input
          className="h-8 font-mono text-xs"
          type={draft.sensitive ? "password" : "text"}
          autoComplete="off"
          placeholder={draft.valueSet ? t("Stored value kept; type to replace it") : t("Value")}
          aria-label={t("Value")}
          value={draft.value}
          onChange={(e) => change({ value: e.target.value })}
        />
      )}
    </div>
  );
}

function RuleEditorDialog({
  editor,
  saving,
  error,
  dispatch,
  onSave,
}: {
  editor: RuleEditorState | null;
  saving: boolean;
  error: string;
  dispatch: React.Dispatch<Parameters<typeof rewriteRulesPanelReducer>[1]>;
  onSave: () => void;
}) {
  const set = (patch: Partial<Omit<RuleEditorState, "actions" | "phase">>) =>
    dispatch({ type: "editorFieldsChanged", patch });
  return (
    <Dialog open={editor !== null} onOpenChange={(open) => !open && dispatch({ type: "editorClosed" })}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{editor?.mode === "edit" ? t("Edit rewrite rule") : t("New rewrite rule")}</DialogTitle>
          <DialogDescription>
            {t("Rules change traffic that passes through the capture proxy. New rules are saved disabled.")}
          </DialogDescription>
        </DialogHeader>
        {editor && (
          <div className="flex flex-col gap-4">
            <div className="grid gap-3 sm:grid-cols-[1fr_140px_100px]">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="rewrite-name">{t("Name")}</Label>
                <Input id="rewrite-name" value={editor.name} onChange={(e) => set({ name: e.target.value })} />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="rewrite-phase">{t("Phase")}</Label>
                <NativeSelect
                  id="rewrite-phase"
                  value={editor.phase}
                  onChange={(e) => dispatch({ type: "editorPhaseChanged", phase: e.target.value as RewritePhase })}
                >
                  <NativeSelectOption value="request">{t("Request")}</NativeSelectOption>
                  <NativeSelectOption value="response">{t("Response")}</NativeSelectOption>
                </NativeSelect>
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="rewrite-priority">{t("Priority")}</Label>
                <Input
                  id="rewrite-priority"
                  inputMode="numeric"
                  value={editor.priority}
                  onChange={(e) => set({ priority: e.target.value })}
                />
              </div>
            </div>

            <fieldset className="flex flex-col gap-3 rounded-md border p-3">
              <legend className="px-1 font-medium text-xs">{t("Match")}</legend>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="rewrite-host">{t("Host")}</Label>
                  <Input
                    id="rewrite-host"
                    className="font-mono text-xs"
                    placeholder="api.example.com, *.example.com"
                    value={editor.host}
                    onChange={(e) => set({ host: e.target.value })}
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="rewrite-methods">{t("Methods")}</Label>
                  <Input
                    id="rewrite-methods"
                    className="font-mono text-xs"
                    placeholder="GET, POST"
                    value={editor.methods}
                    onChange={(e) => set({ methods: e.target.value })}
                  />
                </div>
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="rewrite-url">{t("URL regex")}</Label>
                <Input
                  id="rewrite-url"
                  className="font-mono text-xs"
                  value={editor.urlRegex}
                  onChange={(e) => set({ urlRegex: e.target.value })}
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="rewrite-headers">{t("Request headers")}</Label>
                <Textarea
                  id="rewrite-headers"
                  className="min-h-14 font-mono text-xs"
                  placeholder="X-Env: ^prod$"
                  value={editor.headers}
                  onChange={(e) => set({ headers: e.target.value })}
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="rewrite-body">{t("Request body regex")}</Label>
                <Input
                  id="rewrite-body"
                  className="font-mono text-xs"
                  value={editor.bodyRegex}
                  onChange={(e) => set({ bodyRegex: e.target.value })}
                />
              </div>
              {editor.phase === "response" && (
                <>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="rewrite-status">{t("Status")}</Label>
                    <Input
                      id="rewrite-status"
                      className="font-mono text-xs"
                      placeholder="404, 5xx"
                      value={editor.status}
                      onChange={(e) => set({ status: e.target.value })}
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="rewrite-resp-headers">{t("Response headers")}</Label>
                    <Textarea
                      id="rewrite-resp-headers"
                      className="min-h-14 font-mono text-xs"
                      placeholder="Content-Type: json"
                      value={editor.respHeaders}
                      onChange={(e) => set({ respHeaders: e.target.value })}
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="rewrite-resp-body">{t("Response body regex")}</Label>
                    <Input
                      id="rewrite-resp-body"
                      className="font-mono text-xs"
                      value={editor.respBodyRegex}
                      onChange={(e) => set({ respBodyRegex: e.target.value })}
                    />
                  </div>
                </>
              )}
            </fieldset>

            <fieldset className="flex flex-col gap-2 rounded-md border p-3">
              <legend className="px-1 font-medium text-xs">{t("Actions")}</legend>
              {editor.actions.map((draft, index) => (
                <ActionRow
                  // biome-ignore lint/suspicious/noArrayIndexKey: action drafts have no identity; rows are edited in place.
                  key={index}
                  draft={draft}
                  index={index}
                  phase={editor.phase}
                  dispatch={dispatch}
                />
              ))}
              <Button
                variant="outline"
                size="sm"
                className="h-8 w-fit"
                onClick={() => dispatch({ type: "actionAdded" })}
              >
                <PlusIcon className="size-3.5" />
                {t("Add action")}
              </Button>
            </fieldset>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="rewrite-note">{t("Note")}</Label>
              <Input id="rewrite-note" value={editor.note} onChange={(e) => set({ note: e.target.value })} />
            </div>
            {error && <p className="text-destructive text-xs">{error}</p>}
          </div>
        )}
        <DialogFooter>
          <Button variant="outline" onClick={() => dispatch({ type: "editorClosed" })}>
            {t("Cancel")}
          </Button>
          <Button onClick={onSave} disabled={saving}>
            {saving && <Loader2Icon className="size-3.5 animate-spin" />}
            {t("Save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function RewriteRulesPanel() {
  const [state, dispatch] = React.useReducer(rewriteRulesPanelReducer, initialRewriteRulesPanelState);
  const { rules, loading, busyId, editor, deleteTarget, requests } = state;

  const load = React.useCallback(async () => {
    dispatch({ type: "loadStarted" });
    try {
      dispatch({ type: "loaded", rules: await api.trafficRewriteRules() });
    } catch (e) {
      dispatch({ type: "loadFailed", error: (e as Error).message });
    } finally {
      dispatch({ type: "loadFinished" });
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const handleToggle = async (rule: RewriteRule, enabled: boolean) => {
    dispatch({ type: "busyChanged", id: rule.id });
    try {
      await api.toggleTrafficRewriteRule(rule.id, enabled);
      toast.success(
        enabled ? t('Rule "{name}" enabled', { name: rule.name }) : t('Rule "{name}" disabled', { name: rule.name }),
      );
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      dispatch({ type: "busyChanged", id: null });
    }
  };

  const handleSave = async () => {
    if (!editor) return;
    const invalid = validateRuleEditor(editor);
    if (invalid) {
      dispatch({ type: "request/failed", key: "save", error: ruleFormErrorText(invalid) });
      return;
    }
    const body = buildRuleInput(editor);
    dispatch({ type: "request/started", key: "save" });
    try {
      if (editor.mode === "create") {
        await api.createTrafficRewriteRule(body);
        toast.success(t("Rule created. Enable it to apply it to traffic."));
      } else if (editor.id !== undefined) {
        await api.updateTrafficRewriteRule(editor.id, body);
        toast.success(t("Rule updated"));
      }
      dispatch({ type: "editorClosed" });
      await load();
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
      await api.deleteTrafficRewriteRule(deleteTarget.id);
      toast.success(t("Rule deleted"));
      dispatch({ type: "deleteDialogClosed" });
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      dispatch({ type: "request/finished", key: "delete" });
    }
  };

  let tableBody: React.ReactNode;
  if (loading && rules.length === 0) {
    tableBody = (
      <TableRow>
        <TableCell colSpan={7} className="py-8 text-center text-muted-foreground text-xs">
          <Loader2Icon className="mx-auto size-4 animate-spin" />
        </TableCell>
      </TableRow>
    );
  } else if (rules.length === 0) {
    tableBody = (
      <TableRow>
        <TableCell colSpan={7} className="py-8 text-center text-muted-foreground text-xs">
          {t("No rewrite rules yet.")}
        </TableCell>
      </TableRow>
    );
  } else {
    tableBody = rules.map((rule) => {
      const problem = rule.load_error || (rule.last_error ? `${rule.last_error.class} ×${rule.last_error.count}` : "");
      return (
        <TableRow key={rule.id}>
          <TableCell>
            <Switch
              aria-label={t('Enable rule "{name}"', { name: rule.name })}
              checked={rule.enabled}
              disabled={busyId === rule.id || Boolean(rule.load_error)}
              onCheckedChange={(next) => void handleToggle(rule, next)}
            />
          </TableCell>
          <TableCell className="text-xs tabular-nums">{rule.priority}</TableCell>
          <TableCell className="font-medium text-sm">
            <div className="flex items-center gap-1.5">
              {rule.name}
              {problem && (
                <Tooltip>
                  <TooltipTrigger asChild>
                    <AlertTriangleIcon className="size-3.5 text-amber-500" aria-label={problem} />
                  </TooltipTrigger>
                  <TooltipContent>{problem}</TooltipContent>
                </Tooltip>
              )}
            </div>
            {rule.note && <div className="text-muted-foreground text-xs">{rule.note}</div>}
          </TableCell>
          <TableCell>
            <Badge variant="outline">{rule.phase === "response" ? t("Response") : t("Request")}</Badge>
          </TableCell>
          <TableCell className="max-w-[280px] truncate font-mono text-xs" title={ruleMatchSummary(rule)}>
            {ruleMatchSummary(rule)}
          </TableCell>
          <TableCell className="text-xs">{rule.actions.map((a) => actionTypeLabel(a.type)).join(", ")}</TableCell>
          <TableCell className="text-right">
            <Button
              variant="ghost"
              size="icon-sm"
              aria-label={t('Edit rule "{name}"', { name: rule.name })}
              disabled={Boolean(rule.load_error)}
              onClick={() => dispatch({ type: "editorOpened", form: ruleEditorFromRule(rule) })}
            >
              <PencilIcon />
            </Button>
            <Button
              variant="ghost"
              size="icon-sm"
              className="text-destructive"
              aria-label={t('Delete rule "{name}"', { name: rule.name })}
              onClick={() => dispatch({ type: "deleteRequested", rule })}
            >
              <Trash2Icon />
            </Button>
          </TableCell>
        </TableRow>
      );
    });
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      {state.error && (
        <Alert variant="destructive" className="py-2">
          <AlertDescription className="text-xs">{state.error}</AlertDescription>
        </Alert>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="max-w-3xl text-muted-foreground text-xs">
          {t(
            "Rewrite rules edit requests and responses that pass through the capture proxy. Rules run in priority order. Values marked sensitive are stored encrypted and never shown again.",
          )}
        </p>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" className="h-8" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
            {t("Refresh")}
          </Button>
          <Button size="sm" className="h-8" onClick={() => dispatch({ type: "editorOpened", form: emptyRuleEditor() })}>
            <PlusIcon className="size-3.5" />
            {t("Add rule")}
          </Button>
        </div>
      </div>

      <Card className="min-h-0 flex-1 overflow-auto p-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-14">{t("On")}</TableHead>
              <TableHead className="w-16">{t("Priority")}</TableHead>
              <TableHead>{t("Name")}</TableHead>
              <TableHead>{t("Phase")}</TableHead>
              <TableHead>{t("Match")}</TableHead>
              <TableHead>{t("Actions")}</TableHead>
              <TableHead className="w-24" />
            </TableRow>
          </TableHeader>
          <TableBody>{tableBody}</TableBody>
        </Table>
      </Card>

      <RuleEditorDialog
        editor={editor}
        saving={requests.save.pending}
        error={requests.save.error}
        dispatch={dispatch}
        onSave={() => void handleSave()}
      />

      <AlertDialog
        open={deleteTarget !== null}
        onOpenChange={(open) => !open && dispatch({ type: "deleteDialogClosed" })}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('Delete rule "{name}"?', { name: deleteTarget?.name ?? "" })}</AlertDialogTitle>
            <AlertDialogDescription>{t("This action cannot be undone.")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                void handleDelete();
              }}
              disabled={requests.delete.pending}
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

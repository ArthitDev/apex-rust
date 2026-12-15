"use client";

import * as React from "react";

import { Loader2Icon, RefreshCwIcon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import {
  getSourceSurfaceDiff,
  importSourceRoutes,
  type SourceSurfaceDiff,
  type SurfaceRow,
} from "@/lib/source-surface-api";
import { httpStatusTone } from "@/lib/status";
import { cn } from "@/lib/utils";

const DIFF_LIMIT = 500;

type FilterTab = "matched" | "code_only" | "traffic_only";

// ---- defensive row accessors (field shapes vary across backends) ----

function text(v: unknown): string {
  return typeof v === "string" ? v : "";
}

function methodOf(row: SurfaceRow): string {
  return text(row.http_method) || text(row.method);
}

function routeOf(row: SurfaceRow): string {
  return (
    text(row.route_pattern) ||
    text(row.normalized_template) ||
    text(row.url_template) ||
    text(row.route) ||
    text(row.path) ||
    text(row.url)
  );
}

function fileLineOf(row: SurfaceRow): string {
  const file = text(row.file_path);
  if (!file) return "";
  return typeof row.line_number === "number" && row.line_number > 0 ? `${file}:${row.line_number}` : file;
}

function hitCountOf(row: SurfaceRow): number {
  const count = row.hit_count ?? row.count;
  return typeof count === "number" && Number.isFinite(count) ? count : 0;
}

function statusesOf(row: SurfaceRow): number[] {
  const v = row.status_codes ?? row.statuses ?? row.status;
  if (Array.isArray(v)) {
    return v.map((n) => (typeof n === "number" ? n : Number(n))).filter((n) => Number.isFinite(n));
  }
  if (typeof v === "number" && Number.isFinite(v)) return [v];
  return [];
}

function rowKey(row: SurfaceRow, index: number): string {
  return row.id != null && row.id !== 0 ? String(row.id) : `${index}-${routeOf(row)}-${methodOf(row)}`;
}

function MethodCell({ row }: { row: SurfaceRow }) {
  const method = methodOf(row);
  return method ? (
    <Badge className="shrink-0 font-mono">{method}</Badge>
  ) : (
    <span className="text-muted-foreground">—</span>
  );
}

function StatusCell({ row }: { row: SurfaceRow }) {
  const codes = statusesOf(row);
  if (codes.length === 0) return <span className="text-muted-foreground">—</span>;
  return (
    <div className="flex flex-wrap gap-1">
      {codes.slice(0, 6).map((code) => (
        <span key={code} className={cn("font-mono font-semibold text-xs tabular-nums", httpStatusTone(code))}>
          {code}
        </span>
      ))}
    </div>
  );
}

function EmptyRow({ colSpan, children }: { colSpan: number; children: React.ReactNode }) {
  return (
    <TableRow>
      <TableCell colSpan={colSpan} className="py-10 text-center text-muted-foreground text-sm">
        {children}
      </TableCell>
    </TableRow>
  );
}

function CountBadge({ label, count, toneClass }: { label: string; count: number; toneClass: string }) {
  return (
    <Badge variant="outline" className={cn("gap-1", toneClass)}>
      {label}
      <span className="tabular-nums">{count}</span>
    </Badge>
  );
}

// Renders the three states of a table body (loading / empty / rows) without a
// nested ternary.
function TableBodyState({
  loading,
  empty,
  colSpan,
  emptyText,
  children,
}: {
  loading: boolean;
  empty: boolean;
  colSpan: number;
  emptyText: string;
  children: React.ReactNode;
}) {
  if (loading) {
    return (
      <EmptyRow colSpan={colSpan}>
        <Loader2Icon className="mx-auto size-4 animate-spin" />
      </EmptyRow>
    );
  }
  if (empty) {
    return <EmptyRow colSpan={colSpan}>{emptyText}</EmptyRow>;
  }
  return <>{children}</>;
}

// ---- import drawer ----

function ImportDrawer({
  open,
  onOpenChange,
  taskId,
  onImported,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  taskId: string;
  onImported: () => void;
}) {
  const [repo, setRepo] = React.useState("");
  const [json, setJson] = React.useState("");
  const [importing, setImporting] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  const reset = () => {
    setRepo("");
    setJson("");
    setError(null);
  };

  const handleImport = async () => {
    let routes: unknown[];
    try {
      const parsed: unknown = JSON.parse(json);
      if (Array.isArray(parsed)) {
        routes = parsed;
      } else if (
        typeof parsed === "object" &&
        parsed !== null &&
        Array.isArray((parsed as { routes?: unknown[] }).routes)
      ) {
        routes = (parsed as { routes: unknown[] }).routes as unknown[];
      } else {
        routes = [];
      }
    } catch {
      setError(t("Invalid JSON. Expected an array of route objects."));
      return;
    }
    if (routes.length === 0) {
      setError(t("No routes to import."));
      return;
    }
    setImporting(true);
    setError(null);
    try {
      const res = await importSourceRoutes(taskId, repo.trim(), routes);
      onOpenChange(false);
      reset();
      toast.success(t("Imported {count} source routes", { count: res.imported }));
      onImported();
    } catch (e) {
      setError(t("Import failed: {error}", { error: (e as Error).message }));
    } finally {
      setImporting(false);
    }
  };

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="w-full sm:max-w-md">
        <SheetHeader>
          <SheetTitle>{t("Import source routes")}</SheetTitle>
          <SheetDescription>{t("Each route needs at least a route pattern and an HTTP method.")}</SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col gap-3 px-4">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ss-import-repo">{t("Repository name")}</Label>
            <Input
              id="ss-import-repo"
              value={repo}
              onChange={(e) => setRepo(e.target.value)}
              placeholder="acme/api"
              disabled={importing}
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ss-import-json">{t("Routes JSON")}</Label>
            <Textarea
              id="ss-import-json"
              value={json}
              onChange={(e) => setJson(e.target.value)}
              className="min-h-48 font-mono text-xs"
              placeholder={t("Paste a JSON array of route objects")}
              disabled={importing}
            />
          </div>
          {error ? <p className="text-destructive text-xs">{error}</p> : null}
        </div>
        <div className="flex justify-end gap-2 p-4 pt-0">
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={importing}>
            {t("Cancel")}
          </Button>
          <Button onClick={() => void handleImport()} disabled={importing || !json.trim()}>
            {importing ? <Loader2Icon className="size-3.5 animate-spin" /> : null}
            {importing ? t("Importing…") : t("Import")}
          </Button>
        </div>
      </SheetContent>
    </Sheet>
  );
}

// ---- main panel ----

export function SourceSurfaceDiffPanel({ taskId }: { taskId: string }) {
  const [host, setHost] = React.useState("");
  const [appliedHost, setAppliedHost] = React.useState("");
  const [reloadNonce, setReloadNonce] = React.useState(0);
  const [diff, setDiff] = React.useState<SourceSurfaceDiff | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [tab, setTab] = React.useState<FilterTab>("matched");
  const [importOpen, setImportOpen] = React.useState(false);

  const load = React.useCallback(
    async (hostFilter: string) => {
      if (!hostFilter.trim()) {
        setLoading(false);
        setError(null);
        setDiff(null);
        return;
      }
      setLoading(true);
      setError(null);
      try {
        setDiff(await getSourceSurfaceDiff(taskId, hostFilter, DIFF_LIMIT));
      } catch (e) {
        setError((e as Error).message);
      } finally {
        setLoading(false);
      }
    },
    [taskId],
  );

  const reload = React.useCallback(() => setReloadNonce((n) => n + 1), []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadNonce is an explicit manual-refetch trigger.
  React.useEffect(() => {
    void load(appliedHost);
  }, [load, appliedHost, reloadNonce]);

  const refresh = React.useCallback(() => {
    const trimmed = host.trim();
    setAppliedHost(trimmed);
    if (trimmed) {
      reload();
    }
  }, [host, reload]);

  const hasHost = appliedHost.trim() !== "";
  const matched = diff?.matched ?? [];
  const codeOnly = diff?.code_only ?? [];
  const trafficOnly = diff?.traffic_only ?? [];
  const coverage = diff?.coverage_percent ?? 0;
  const isEmpty = matched.length === 0 && codeOnly.length === 0 && trafficOnly.length === 0;
  let statusNotice: React.ReactNode = null;
  if (!hasHost) {
    statusNotice = (
      <Alert className="py-2">
        <AlertDescription className="text-xs">
          {t("Enter a host above and press Enter or Refresh to correlate source routes with live traffic.")}
        </AlertDescription>
      </Alert>
    );
  } else if (!loading && diff && isEmpty) {
    statusNotice = (
      <Alert className="py-2">
        <AlertDescription className="text-xs">
          {t("No source routes ingested yet. Import source routes, then capture live traffic to correlate.")}
        </AlertDescription>
      </Alert>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      {/* Header bar: host filter + refresh + import */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative w-64">
          <Input
            placeholder={t("Target host (e.g. api.example.com)")}
            value={host}
            onChange={(e) => setHost(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") refresh();
            }}
            className="h-8"
          />
        </div>
        <Button
          variant="outline"
          size="sm"
          className="h-8"
          onClick={refresh}
          disabled={loading || (!host.trim() && !hasHost)}
        >
          <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
          {t("Refresh")}
        </Button>
        <Button variant="outline" size="sm" className="h-8" onClick={() => setImportOpen(true)}>
          <UploadIcon className="size-3.5" />
          {t("Import Source Routes (JSON)")}
        </Button>
      </div>

      {error ? (
        <Alert variant="destructive" className="py-2">
          <AlertDescription className="text-xs">{error}</AlertDescription>
        </Alert>
      ) : null}

      {/* Coverage summary */}
      <Card className="flex flex-col gap-3 p-4">
        <div className="flex flex-wrap items-baseline gap-x-6 gap-y-1 text-sm">
          <span className="font-semibold text-2xl tabular-nums">{Math.round(coverage)}%</span>
          <span className="text-muted-foreground">{t("Code-to-Traffic Coverage")}</span>
          <div className="ml-auto flex flex-wrap items-center gap-1.5">
            <CountBadge
              label={t("Matched")}
              count={matched.length}
              toneClass="border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
            />
            <CountBadge
              label={t("Code Only")}
              count={codeOnly.length}
              toneClass="border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-400"
            />
            <CountBadge
              label={t("Traffic Only")}
              count={trafficOnly.length}
              toneClass="border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400"
            />
          </div>
        </div>
        <Progress value={coverage} aria-label={t("Code-to-Traffic Coverage")} />
      </Card>

      {statusNotice}

      {/* Filter tabs */}
      <Tabs value={tab} onValueChange={(v) => setTab(v as FilterTab)} className="flex min-h-0 flex-col gap-3">
        <TabsList className="w-fit">
          <TabsTrigger value="matched">
            {t("Matched")}
            <span className="ml-1 text-muted-foreground text-xs tabular-nums">{matched.length}</span>
          </TabsTrigger>
          <TabsTrigger value="code_only">
            {t("Code Only (Untested)")}
            <span className="ml-1 text-muted-foreground text-xs tabular-nums">{codeOnly.length}</span>
          </TabsTrigger>
          <TabsTrigger value="traffic_only">
            {t("Traffic Only (Shadow)")}
            <span className="ml-1 text-muted-foreground text-xs tabular-nums">{trafficOnly.length}</span>
          </TabsTrigger>
        </TabsList>

        {/* Matched */}
        <TabsContent value="matched" className="mt-0">
          <Card className="overflow-auto p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("Route")}</TableHead>
                  <TableHead className="w-20">{t("Method")}</TableHead>
                  <TableHead className="w-52">{t("File")}</TableHead>
                  <TableHead className="w-40">{t("Host")}</TableHead>
                  <TableHead className="w-16 text-right">{t("Hit count")}</TableHead>
                  <TableHead className="w-32">{t("Status")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                <TableBodyState
                  loading={loading && !diff}
                  empty={matched.length === 0}
                  colSpan={6}
                  emptyText={hasHost ? t("No matched endpoints.") : t("Enter a host to view correlation results.")}
                >
                  {matched.map((row, i) => (
                    <TableRow key={rowKey(row, i)}>
                      <TableCell className="max-w-0">
                        <span className="block truncate font-mono text-xs" title={routeOf(row)}>
                          {routeOf(row) || "—"}
                        </span>
                      </TableCell>
                      <TableCell>
                        <MethodCell row={row} />
                      </TableCell>
                      <TableCell className="font-mono text-xs">{fileLineOf(row) || "—"}</TableCell>
                      <TableCell className="font-mono text-xs">{text(row.host) || "—"}</TableCell>
                      <TableCell className="text-right text-xs tabular-nums">{hitCountOf(row)}</TableCell>
                      <TableCell>
                        <StatusCell row={row} />
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBodyState>
              </TableBody>
            </Table>
          </Card>
        </TabsContent>

        {/* Code Only (Untested) */}
        <TabsContent value="code_only" className="mt-0">
          <Card className="overflow-auto p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("Route")}</TableHead>
                  <TableHead className="w-20">{t("Method")}</TableHead>
                  <TableHead className="w-52">{t("File")}</TableHead>
                  <TableHead className="w-40">{t("Handler")}</TableHead>
                  <TableHead className="w-32">{t("Auth")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                <TableBodyState
                  loading={loading && !diff}
                  empty={codeOnly.length === 0}
                  colSpan={5}
                  emptyText={hasHost ? t("No code-only endpoints.") : t("Enter a host to view correlation results.")}
                >
                  {codeOnly.map((row, i) => (
                    <TableRow key={rowKey(row, i)}>
                      <TableCell className="max-w-0">
                        <span className="block truncate font-mono text-xs" title={routeOf(row)}>
                          {routeOf(row) || "—"}
                        </span>
                      </TableCell>
                      <TableCell>
                        <MethodCell row={row} />
                      </TableCell>
                      <TableCell className="font-mono text-xs">{fileLineOf(row) || "—"}</TableCell>
                      <TableCell className="font-mono text-xs">{text(row.handler_symbol) || "—"}</TableCell>
                      <TableCell>
                        {row.auth_middleware ? (
                          <Badge variant="secondary" className="font-mono">
                            {row.auth_middleware}
                          </Badge>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBodyState>
              </TableBody>
            </Table>
          </Card>
        </TabsContent>

        {/* Traffic Only (Shadow) */}
        <TabsContent value="traffic_only" className="mt-0">
          <Card className="overflow-auto p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-48">{t("Host")}</TableHead>
                  <TableHead className="w-20">{t("Method")}</TableHead>
                  <TableHead>{t("Path")}</TableHead>
                  <TableHead className="w-16 text-right">{t("Hit count")}</TableHead>
                  <TableHead className="w-32">{t("Status")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                <TableBodyState
                  loading={loading && !diff}
                  empty={trafficOnly.length === 0}
                  colSpan={5}
                  emptyText={hasHost ? t("No traffic-only endpoints.") : t("Enter a host to view correlation results.")}
                >
                  {trafficOnly.map((row, i) => (
                    <TableRow key={rowKey(row, i)}>
                      <TableCell className="font-mono text-xs">{text(row.host) || "—"}</TableCell>
                      <TableCell>
                        <MethodCell row={row} />
                      </TableCell>
                      <TableCell className="max-w-0">
                        <span className="block truncate font-mono text-xs" title={routeOf(row)}>
                          {routeOf(row) || "—"}
                        </span>
                      </TableCell>
                      <TableCell className="text-right text-xs tabular-nums">{hitCountOf(row)}</TableCell>
                      <TableCell>
                        <StatusCell row={row} />
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBodyState>
              </TableBody>
            </Table>
          </Card>
        </TabsContent>
      </Tabs>

      <ImportDrawer open={importOpen} onOpenChange={setImportOpen} taskId={taskId} onImported={reload} />
    </div>
  );
}

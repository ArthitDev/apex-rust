"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  FileCheck2Icon,
  KeyRoundIcon,
  PlayIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type {
  BundleVerificationResult,
  IocMatchResult,
  PolicyBundlesState,
  ThreatIntelState,
  ValidationPlan,
} from "@/lib/types";

import { shortHash } from "../_state/security-governance";

export function ThreatIntelTab() {
  const [state, setState] = React.useState<ThreatIntelState | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [intakeKind, setIntakeKind] = React.useState("stix");
  const [payload, setPayload] = React.useState("");
  const [submitting, setSubmitting] = React.useState(false);
  const [matchInput, setMatchInput] = React.useState("");
  const [matchResult, setMatchResult] = React.useState<IocMatchResult | null | undefined>(undefined);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      setState(await api.threatIntelState());
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Failed to load threat intelligence"));
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function handleIngest(e: React.FormEvent) {
    e.preventDefault();
    if (!payload.trim()) return;
    setSubmitting(true);
    try {
      const sum = await api.ingestThreatIntel({ kind: intakeKind, payload });
      toast.success(
        t("Imported {iocs} IOCs, {rules} rules ({quarantined} quarantined)", {
          iocs: sum.imported_iocs,
          rules: sum.imported_rules,
          quarantined: sum.quarantined,
        }),
      );
      setPayload("");
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Intake failed"));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleApproveIoc(id: string) {
    try {
      await api.approveThreatIoc(id);
      toast.success(t("IOC approval recorded"));
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Approval failed"));
    }
  }

  async function handleApproveRule(id: string) {
    try {
      await api.approveThreatRule(id);
      toast.success(t("Rule approval recorded"));
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Approval failed"));
    }
  }

  async function handleMatch() {
    if (!matchInput.trim()) return;
    try {
      const res = await api.matchThreatIoc(matchInput);
      setMatchResult(res.matched);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Match check failed"));
    }
  }

  return (
    <div className="flex flex-col gap-5">
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3">
          <div>
            <CardTitle className="text-base">{t("Threat-Intelligence Intake")}</CardTitle>
            <CardDescription>
              {t("Import STIX 2.1, MISP, Sigma, YARA, or Suricata content into quarantine and approval")}
            </CardDescription>
          </div>
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className="size-3.5" />
            {t("Refresh")}
          </Button>
        </CardHeader>
        <CardContent className="space-y-4">
          <form onSubmit={handleIngest} className="space-y-3">
            <div className="grid gap-3 md:grid-cols-4">
              <div className="space-y-1.5">
                <Label>{t("Format")}</Label>
                <Select value={intakeKind} onValueChange={setIntakeKind}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="stix">STIX 2.1</SelectItem>
                    <SelectItem value="misp">MISP</SelectItem>
                    <SelectItem value="sigma">Sigma</SelectItem>
                    <SelectItem value="yara">YARA</SelectItem>
                    <SelectItem value="suricata">Suricata</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5 md:col-span-3">
                <Label>{t("Payload")}</Label>
                <Textarea
                  rows={4}
                  value={payload}
                  onChange={(e) => setPayload(e.target.value)}
                  placeholder={t("Paste STIX bundle JSON, MISP export, or Sigma/YARA/Suricata rules")}
                  className="font-mono text-xs"
                />
              </div>
            </div>
            <div className="flex justify-end">
              <Button type="submit" size="sm" disabled={submitting || !payload.trim()}>
                <UploadIcon className="size-3.5" />
                {t("Ingest")}
              </Button>
            </div>
          </form>

          <div className="flex flex-wrap items-end gap-2 border-t pt-4">
            <div className="min-w-64 flex-1 space-y-1.5">
              <Label>{t("Test IOC Verdict Escalation")}</Label>
              <Input
                value={matchInput}
                onChange={(e) => setMatchInput(e.target.value)}
                placeholder={t("Enter target URL, domain, IP, or hash")}
                className="font-mono text-xs"
              />
            </div>
            <Button type="button" variant="secondary" size="sm" onClick={() => void handleMatch()}>
              {t("Check")}
            </Button>
          </div>
          {matchResult !== undefined ? (
            matchResult ? (
              <Alert variant="destructive">
                <ShieldAlertIcon className="size-4" />
                <AlertTitle>
                  {matchResult.escalated_risk.toUpperCase()} · {matchResult.normalized_value}
                </AlertTitle>
                <AlertDescription>{matchResult.reason}</AlertDescription>
              </Alert>
            ) : (
              <p className="text-muted-foreground text-xs">{t("No active IOC matched")}</p>
            )
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("Normalized IOCs")}</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("Kind")}</TableHead>
                <TableHead>{t("Value")}</TableHead>
                <TableHead>{t("Tags")}</TableHead>
                <TableHead>{t("Status")}</TableHead>
                <TableHead className="text-right">{t("Action")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {!state?.iocs.length ? (
                <TableRow>
                  <TableCell colSpan={5} className="text-center text-muted-foreground text-xs">
                    {t("No IOCs imported yet")}
                  </TableCell>
                </TableRow>
              ) : (
                state.iocs.map((ioc) => (
                  <TableRow key={ioc.id}>
                    <TableCell className="font-mono text-xs">{ioc.kind}</TableCell>
                    <TableCell className="font-mono text-xs">{ioc.normalized_value}</TableCell>
                    <TableCell className="text-xs">{ioc.tags.join(", ") || "—"}</TableCell>
                    <TableCell>
                      <Badge variant={ioc.status === "active" ? "default" : "secondary"}>{ioc.status}</Badge>
                    </TableCell>
                    <TableCell className="text-right">
                      {ioc.status !== "active" ? (
                        <Button size="xs" variant="outline" onClick={() => void handleApproveIoc(ioc.id)}>
                          {t("Approve")}
                        </Button>
                      ) : null}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("Detection Rules & Quarantine")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("Name")}</TableHead>
                <TableHead>{t("Format")}</TableHead>
                <TableHead>{t("Severity")}</TableHead>
                <TableHead>{t("Status")}</TableHead>
                <TableHead className="text-right">{t("Action")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {!state?.rules.length ? (
                <TableRow>
                  <TableCell colSpan={5} className="text-center text-muted-foreground text-xs">
                    {t("No detection rules imported yet")}
                  </TableCell>
                </TableRow>
              ) : (
                state.rules.map((r) => (
                  <TableRow key={r.id}>
                    <TableCell className="font-mono text-xs">{r.name}</TableCell>
                    <TableCell className="text-xs">{r.format}</TableCell>
                    <TableCell className="text-xs">{r.severity}</TableCell>
                    <TableCell>
                      <Badge variant={r.status === "active" ? "default" : "secondary"}>{r.status}</Badge>
                    </TableCell>
                    <TableCell className="text-right">
                      {r.status !== "active" ? (
                        <Button size="xs" variant="outline" onClick={() => void handleApproveRule(r.id)}>
                          {t("Approve")}
                        </Button>
                      ) : null}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>

          {state?.quarantine.length ? (
            <div className="space-y-2 border-t pt-3">
              <p className="font-medium text-xs text-destructive">
                {t("Quarantined items ({count})", { count: state.quarantine.length })}
              </p>
              {state.quarantine.map((q) => (
                <div key={q.id} className="rounded-md border border-destructive/40 bg-destructive/5 p-2 text-xs">
                  <span className="font-mono font-medium">{q.item_kind}</span>: {q.reason}
                </div>
              ))}
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}

export function DetectionValidationTab() {
  const [plans, setPlans] = React.useState<ValidationPlan[]>([]);
  const [title, setTitle] = React.useState("");
  const [scope, setScope] = React.useState("10.0.0.0/24");
  const [stopCond, setStopCond] = React.useState("Halt on service degradation");
  const [expectedCases, setExpectedCases] = React.useState("5");
  const [benignCases, setBenignCases] = React.useState("10");
  const [selectedPlanId, setSelectedPlanId] = React.useState("");
  const [connFmt, setConnFmt] = React.useState<"csv" | "jsonl" | "syslog">("jsonl");
  const [rawText, setRawText] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const res = await api.validationPlans();
      setPlans(res.plans);
      if (!selectedPlanId && res.plans[0]) setSelectedPlanId(res.plans[0].id);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Failed to load validation plans"));
    }
  }, [selectedPlanId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function handleCreatePlan(e: React.FormEvent) {
    e.preventDefault();
    if (!title.trim()) return;
    const now = new Date();
    const end = new Date(now.getTime() + 3600_000);
    try {
      const created = await api.createValidationPlan({
        title,
        window_start: now.toISOString(),
        window_end: end.toISOString(),
        asset_scope: scope
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        stop_conditions: stopCond,
        expected_cases: Number(expectedCases) || 1,
        benign_cases: Number(benignCases) || 0,
      });
      setTitle("");
      setSelectedPlanId(created.id);
      toast.success(t("Validation plan created"));
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Failed to create plan"));
    }
  }

  async function handleApprove(id: string) {
    try {
      await api.approveValidationPlan(id);
      toast.success(t("Validation plan approved"));
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Approval failed"));
    }
  }

  async function handleImport(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedPlanId || !rawText.trim()) return;
    try {
      const updated = await api.importValidationResults(selectedPlanId, { format: connFmt, raw_text: rawText });
      toast.success(t("Imported results ({errors} parse errors)", { errors: updated.parse_errors.length }));
      setRawText("");
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Import failed"));
    }
  }

  const activePlan = plans.find((p) => p.id === selectedPlanId) ?? plans[0] ?? null;

  return (
    <div className="flex flex-col gap-5">
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("Create Detection Validation Plan")}</CardTitle>
          <CardDescription>
            {t("Authorize an evaluation window, asset scope, and stop conditions before importing SIEM logs")}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleCreatePlan} className="grid gap-3 md:grid-cols-5">
            <div className="space-y-1.5 md:col-span-2">
              <Label>{t("Title")}</Label>
              <Input
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder={t("Q4 SIEM Detection Check")}
              />
            </div>
            <div className="space-y-1.5">
              <Label>{t("Asset Scope")}</Label>
              <Input value={scope} onChange={(e) => setScope(e.target.value)} />
            </div>
            <div className="space-y-1.5">
              <Label>{t("Expected Cases")}</Label>
              <Input type="number" min={1} value={expectedCases} onChange={(e) => setExpectedCases(e.target.value)} />
            </div>
            <div className="space-y-1.5">
              <Label>{t("Benign Cases")}</Label>
              <Input type="number" min={0} value={benignCases} onChange={(e) => setBenignCases(e.target.value)} />
            </div>
            <div className="space-y-1.5 md:col-span-4">
              <Label>{t("Stop Conditions")}</Label>
              <Input value={stopCond} onChange={(e) => setStopCond(e.target.value)} />
            </div>
            <div className="flex items-end">
              <Button type="submit" size="sm" className="w-full" disabled={!title.trim()}>
                {t("Create Plan")}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("Validation Plans & Connector Import")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("Title")}</TableHead>
                <TableHead>{t("Status")}</TableHead>
                <TableHead>{t("Detection Rate")}</TableHead>
                <TableHead>{t("FP Rate")}</TableHead>
                <TableHead>{t("Avg Latency")}</TableHead>
                <TableHead className="text-right">{t("Action")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {!plans.length ? (
                <TableRow>
                  <TableCell colSpan={6} className="text-center text-muted-foreground text-xs">
                    {t("No validation plans yet")}
                  </TableCell>
                </TableRow>
              ) : (
                plans.map((p) => (
                  <TableRow
                    key={p.id}
                    className={p.id === activePlan?.id ? "bg-muted/40" : undefined}
                    onClick={() => setSelectedPlanId(p.id)}
                  >
                    <TableCell className="font-medium text-xs">{p.title}</TableCell>
                    <TableCell>
                      <Badge variant={p.status === "completed" ? "default" : "secondary"}>{p.status}</Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {p.metrics.detected_cases}/{p.metrics.expected_cases} (
                      {(p.metrics.detection_rate * 100).toFixed(1)}%)
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {p.metrics.false_positives}/{p.metrics.benign_cases} (
                      {(p.metrics.false_positive_rate * 100).toFixed(1)}%)
                    </TableCell>
                    <TableCell className="font-mono text-xs">{p.metrics.avg_alert_latency_ms.toFixed(0)} ms</TableCell>
                    <TableCell className="text-right">
                      {p.status === "draft" ? (
                        <Button size="xs" variant="outline" onClick={() => void handleApprove(p.id)}>
                          {t("Approve")}
                        </Button>
                      ) : null}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>

          {activePlan ? (
            <form onSubmit={handleImport} className="space-y-3 border-t pt-4">
              <div className="grid gap-3 md:grid-cols-4">
                <div className="space-y-1.5">
                  <Label>{t("Connector Format")}</Label>
                  <Select value={connFmt} onValueChange={(v) => setConnFmt(v as "csv" | "jsonl" | "syslog")}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="jsonl">JSONL</SelectItem>
                      <SelectItem value="csv">CSV</SelectItem>
                      <SelectItem value="syslog">{t("Syslog (RFC5424/3164)")}</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1.5 md:col-span-3">
                  <Label>{t("Import Observed SIEM Events")}</Label>
                  <Textarea
                    rows={3}
                    value={rawText}
                    onChange={(e) => setRawText(e.target.value)}
                    placeholder={t("Paste CSV, JSONL, or Syslog lines")}
                    className="font-mono text-xs"
                  />
                </div>
              </div>
              <div className="flex justify-end">
                <Button type="submit" size="sm" disabled={!rawText.trim() || activePlan.status === "draft"}>
                  <PlayIcon className="size-3.5" />
                  {t("Import Results")}
                </Button>
              </div>
            </form>
          ) : null}

          {activePlan?.parse_errors.length ? (
            <div className="space-y-1.5 border-t pt-3">
              <p className="font-medium text-xs text-destructive">
                {t("Parse Errors ({count})", { count: activePlan.parse_errors.length })}
              </p>
              {activePlan.parse_errors.map((e) => (
                <div key={`${e.line_number}-${e.reason}`} className="font-mono text-xs text-muted-foreground">
                  L{e.line_number}: {e.reason}
                </div>
              ))}
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}

export function PolicyBundlesTab() {
  const [state, setState] = React.useState<PolicyBundlesState | null>(null);
  const [verifyMap, setVerifyMap] = React.useState<Record<string, BundleVerificationResult>>({});
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      setState(await api.policyBundles());
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Failed to load policy bundles"));
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function handleRelease() {
    setBusy(true);
    try {
      const b = await api.createPolicyBundle();
      toast.success(t("Released Ed25519-signed bundle v{version}", { version: b.version }));
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Regression gate refused release"));
    } finally {
      setBusy(false);
    }
  }

  async function handleRotateKey() {
    setBusy(true);
    try {
      const rec = await api.rotatePolicyKey();
      toast.success(t("Rotated signing key to {key}", { key: rec.new_key_id }));
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Key rotation failed"));
    } finally {
      setBusy(false);
    }
  }

  async function handleVerify(id: string) {
    try {
      const res = await api.verifyPolicyBundle(id);
      setVerifyMap((prev) => ({ ...prev, [id]: res }));
      if (res.valid) {
        toast.success(t("Ed25519 signature and SHA-256 verified"));
      } else {
        toast.error(res.error || t("Verification failed"));
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Verification failed"));
    }
  }

  async function handleRollback(id: string) {
    setBusy(true);
    try {
      const b = await api.rollbackPolicyBundle(id);
      toast.success(t("Rolled back as v{version}", { version: b.version }));
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Rollback failed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-5">
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyRoundIcon className="size-4" />
              {t("Ed25519 Signing Keys & Regression Gate")}
            </CardTitle>
            <CardDescription>
              {t("Every policy bundle runs the Safety Lab regression gate before signing and announces the next key")}
            </CardDescription>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" size="sm" disabled={busy} onClick={() => void handleRotateKey()}>
              <KeyRoundIcon className="size-3.5" />
              {t("Rotate Signing Key")}
            </Button>
            <Button size="sm" disabled={busy} onClick={() => void handleRelease()}>
              <ShieldCheckIcon className="size-3.5" />
              {t("Release Signed Bundle")}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="grid gap-3 md:grid-cols-2">
          <div className="rounded-md border p-3 text-xs">
            <div className="text-muted-foreground">{t("Active Key ID")}</div>
            <div className="mt-1 font-mono font-medium">{state?.keys.active_key_id || "—"}</div>
          </div>
          <div className="rounded-md border p-3 text-xs">
            <div className="text-muted-foreground">{t("Pinned Successor Key ID")}</div>
            <div className="mt-1 font-mono font-medium">{state?.keys.next_key_id || "—"}</div>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("Signed Policy Releases")}</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("Version")}</TableHead>
                <TableHead>{t("Key ID")}</TableHead>
                <TableHead>{t("Payload SHA-256")}</TableHead>
                <TableHead>{t("Verification")}</TableHead>
                <TableHead className="text-right">{t("Action")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {!state?.bundles.length ? (
                <TableRow>
                  <TableCell colSpan={5} className="text-center text-muted-foreground text-xs">
                    {t("No signed policy bundles released yet")}
                  </TableCell>
                </TableRow>
              ) : (
                state.bundles.map((b) => {
                  const vr = verifyMap[b.release_id];
                  const isActive = state.active_release_id === b.release_id;
                  return (
                    <TableRow key={b.release_id}>
                      <TableCell className="font-mono text-xs">
                        v{b.version} {isActive ? <Badge variant="default">{t("Active")}</Badge> : null}
                      </TableCell>
                      <TableCell className="font-mono text-xs">{b.key_id}</TableCell>
                      <TableCell className="font-mono text-xs">{shortHash(b.payload_sha256)}</TableCell>
                      <TableCell className="text-xs">
                        {vr ? (
                          vr.valid ? (
                            <span className="inline-flex items-center gap-1 text-emerald-600">
                              <CheckCircle2Icon className="size-3.5" />
                              {t("Verified")}
                            </span>
                          ) : (
                            <span className="text-destructive">{vr.error || t("Invalid")}</span>
                          )
                        ) : (
                          "—"
                        )}
                      </TableCell>
                      <TableCell className="space-x-2 text-right">
                        <Button size="xs" variant="outline" onClick={() => void handleVerify(b.release_id)}>
                          <FileCheck2Icon className="size-3" />
                          {t("Verify")}
                        </Button>
                        {!isActive ? (
                          <Button size="xs" variant="ghost" onClick={() => void handleRollback(b.release_id)}>
                            <RotateCcwIcon className="size-3" />
                            {t("Rollback")}
                          </Button>
                        ) : null}
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}

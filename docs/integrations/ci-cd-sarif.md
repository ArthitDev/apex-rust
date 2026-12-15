# CI/CD Integration: SARIF Export, `apex scan`, and GitHub Code Scanning

APEX can publish findings as **SARIF 2.1.0** for CI/CD pipelines and code-scanning
dashboards. There are two entry points:

| Entry point | Use when | Implementation |
| :--- | :--- | :--- |
| `GET /api/exploration/findings/export?format=sarif` | You already have findings in APEX and want a direct download | `crates/apex-report/src/sarif.rs`, `crates/apex-server/src/handlers/exploration.rs` |
| `apex scan` CLI + GitHub Action | You want a headless scan, threshold gate, and SARIF upload in one job | `crates/apex-cli/src/scan.rs`, `deploy/github-action/action.yml` |

[ไทย](ci-cd-sarif.th.md)

---

## 1. SARIF 2.1.0 export (`GET /api/exploration/findings/export?format=sarif`)

The endpoint requires authentication (`Perm::Authenticated`), applies the same
findings filters as the findings list/export, and returns a downloadable SARIF
document.

```sh
curl -sS \
  -H "Authorization: Bearer $APEX_API_TOKEN" \
  "http://127.0.0.1:8787/api/exploration/findings/export?scope=all&format=sarif" \
  -o findings.sarif
```

### Query parameters

| Parameter | Meaning |
| :--- | :--- |
| `format` | Must be `sarif` for SARIF output (other supported export formats: `json`, `csv`, `md-single`, `md-zip`). Missing or unknown values return HTTP 400 `bad format`. |
| `scope` | `all` exports every finding; `filtered` (or omitted/empty) applies the filters below; `selected` exports only the comma-separated `ids`. |
| `ids` | Comma-separated positive finding IDs, required when `scope=selected`. |
| `task_id` | Restrict to findings from one task. |
| `severity`, `status`, `report_state`, `verification_status`, `vulnclass`/`vuln_class` | Findings filters. The literal value `all` means "no filter". |
| `q`, `sort`, `asset_scope`, `company` | Search/sort and asset/company filters shared with the findings list. |

Response headers:

- `Content-Type: application/sarif+json; charset=utf-8`
- `Content-Disposition: attachment; filename="findings-<YYYYMMDD-HHMMSS>.sarif"` (local server time)

### Document shape

The document follows SARIF 2.1.0:

- `$schema`: `https://json.schemastore.org/sarif-2.1.0.json`
- `version`: `2.1.0`
- `runs[0].tool.driver`: name `APEX`, version from the crate build, `informationUri`, and a de-duplicated `rules` array
- `runs[0].invocations[0]`: `executionSuccessful: true` and `endTimeUtc`
- `runs[0].results`: one result per finding, ordered by severity (critical first), then creation time (newest first), then finding ID
- Output is pretty-printed JSON with a trailing newline

### Severity mapping

SARIF severity is mapped from the finding's `severity` field in
`crates/apex-report/src/sarif.rs`:

| APEX severity | SARIF `level` | `security-severity` (CVSS-style score) | Sort rank |
| :--- | :--- | :--- | :--- |
| `critical` | `error` | `9.5` | 0 |
| `high` | `error` | `8.0` | 1 |
| `medium` | `warning` | `5.5` | 2 |
| `low` | `note` | `3.0` | 3 |
| anything else / informational | `note` | `1.0` | 4 |

Each result also carries `properties.severity` with the raw APEX value, so
consumers do not have to infer it from the level.

### Rules, tags, locations, and fingerprints

- **Rule ID:** normalized from `vuln_class` (falling back to `name`, then
  `uncategorized`) into a lowercase hyphen-separated slug. Findings that share a
  rule ID share one rule entry; the highest severity among them wins for the
  rule's default level and `security-severity`.
- **Tags:** `CWE-*`, `CAPEC-*`, and `WSTG-*` identifiers found in the finding's
  class, name, summary, evidence, report, and task description are extracted,
  upper-cased, de-duplicated, sorted, and placed in
  `rules[].properties.tags`.
- **Locations:** `file:line[:column]` patterns in finding text are converted to
  `artifactLocation.uri` plus a `region` (`startLine`, optional `startColumn`).
  Traversal paths (`..`) and line `0` are rejected. If no file location exists,
  the first bound traffic URL or an `http(s)`/`ws(s)`/`file` URI in the finding
  text is used. The last-resort URI is `findings/finding-<id>.md` (or
  `findings/<rule-id>` when the ID is absent).
- **Fingerprints:** `partialFingerprints.primaryLocationLineHash` is a
  deterministic SHA-256 over the rule ID, finding ID, class, name, location,
  summary, and evidence. It does **not** depend on export time, so repeated
  scans map the same finding to the same GitHub code-scanning alert.
- **Result properties:** `finding_id`, `status`, `report_state`, `severity`,
  `security-severity`, `task_description`, `created_at`, `poe_level`,
  `verification_status`, `verification_note`, `confidence_rationale`,
  `counterevidence`, `traffic_count`, `evidence_version`, and
  `report_evidence_version`.

---

## 2. `apex scan` CLI

`apex scan` (`crates/apex-cli/src/scan.rs`, dispatched from
`crates/apex-cli/src/main.rs`) runs a headless assessment against a running
APEX server:

1. Creates a task with `POST /api/tasks` (description, goal, timeout, optional
   `turbo`).
2. Polls `GET /api/tasks/{id}` every `--poll-interval` seconds until the task
   reaches a terminal state.
3. Exports findings from
   `GET /api/exploration/findings/export?task_id=<id>&format=<format>`.
4. Writes the report to `--output` (or stdout), then evaluates `--fail-on` and
   exits with a deterministic CI exit code.

### Flags

| Flag | Default | Meaning |
| :--- | :--- | :--- |
| `--server <url>` | `http://127.0.0.1:8787` (env `APEX_SERVER_URL`) | APEX server base URL (`http`/`https` only; query strings and fragments rejected). |
| `--token <jwt>` | env `APEX_API_TOKEN` | Bearer JWT for the APEX API. Prefer the environment variable to keep the token out of process arguments; tokens are redacted from logs and errors. |
| `--target <url-or-host>` | — | Target URL, domain, IP, or host. Required unless `--repo` is provided. |
| `--repo <path>` | — | Repository/codebase path used for white-box `codeaudit` guidance. Required unless `--target` is provided. |
| `--goal <text>` | built-in assessment goal | Custom assessment objective. |
| `--format <fmt>` | `sarif` | `sarif`, `json`, `md`, or `csv`. (`md` is exported from the API as `md-single`.) |
| `--output <path>` | stdout | Write the exported report to this file. Parent directories are created as needed. |
| `--fail-on <severity>` | `high` | Threshold that triggers exit code `2`: `critical`, `high`, `medium`, `low`, or `none`. |
| `--timeout <seconds>` | `1800` | Maximum time to wait for the scan task. |
| `--poll-interval <seconds>` | `5` | Task status polling interval. |
| `--turbo` | off | Enables task turbo mode for unattended CI runs (auto-approves `ask` decisions with an audit trail; scope, target gate, deny rules, and operator blocks still apply). |
| `-h`, `--help` | — | Print usage and exit `0`. |

Both `--flag value` and `--flag=value` forms are accepted. CLI flags override
`APEX_SERVER_URL`/`APEX_API_TOKEN`. Either `--target` or `--repo` (or both) is
required.

### Example

```sh
apex scan \
  --server https://apex.example.com \
  --token "$APEX_API_TOKEN" \
  --target https://app.example.com \
  --repo . \
  --goal "Assess authentication and API authorization" \
  --format sarif \
  --output out/apex-results.sarif \
  --fail-on high
```

Progress, task status transitions, the findings summary, and errors are written
to stderr; the exported report goes to stdout unless `--output` is set.

### Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Scan completed and no finding met or exceeded the `--fail-on` threshold (also returned for `--help`). |
| `1` | Usage error, invalid arguments, network/auth failure, task failure/cancellation/pause/server timeout, export error, or local scan timeout. |
| `2` | Scan completed and at least one finding met or exceeded the `--fail-on` threshold. |

Threshold evaluation uses ordered severities (`critical > high > medium > low >
info`). With `--fail-on none`, the threshold never triggers exit code `2`, but
the report is still exported. For non-SARIF formats the CLI fetches the JSON
export to count severities when needed; if a server does not support
`format=sarif` (HTTP 400 `bad format`), the CLI falls back to exporting JSON and
converting it to SARIF 2.1.0 locally.

---

## 3. GitHub Action and GitHub Code Scanning

The reusable composite action lives at `deploy/github-action/action.yml`, with
an example workflow at
`deploy/github-action/examples/apex-security-scan.yml` and usage notes in
`deploy/github-action/README.md`.

### Setup

1. **Install the `apex` binary on the runner** so it is on `PATH` (or point
   `apex-binary` at it).
2. **Set the server URL** as a repository or organisation variable:

   ```sh
   gh variable set APEX_SERVER_URL --body "https://apex.example.com"
   ```

3. **Set the API token** as a repository or organisation secret:

   ```sh
   gh secret set APEX_API_TOKEN
   ```

4. **Add the action** to the repository: copy `deploy/github-action` to
   `.github/actions/apex-scan` and reference
   `./.github/actions/apex-scan`, or reference `./deploy/github-action` if that
   path exists in the checkout.
5. **Add a workflow** based on
   `examples/apex-security-scan.yml` under
   `.github/workflows/apex-security-scan.yml` and set the authorized `target`.

Minimal workflow permissions:

```yaml
permissions:
  contents: read
  security-events: write
```

### Inputs and outputs

| Input | Required | Default | Notes |
| :--- | :--- | :--- | :--- |
| `server-url` | yes | — | Passed as `--server`. |
| `api-token` | yes | — | Exported as `APEX_API_TOKEN`; never placed on the command line. |
| `target` | yes | — | Authorization scope (`--target`). |
| `repo-path` | no | `.` | Repository path (`--repo`). |
| `goal` | no | `''` | Optional `--goal`; omitted when empty. |
| `format` | no | `sarif` | `--format`. |
| `output-file` | no | `apex-results.sarif` | `--output` path. |
| `fail-on` | no | `high` | `--fail-on` threshold. |
| `timeout` | no | `1800` | `--timeout` seconds. |
| `poll-interval` | no | `''` | `--poll-interval`; omitted when empty. |
| `turbo` | no | `true` | `true` enables `--turbo`; `false` disables it. |
| `upload-sarif` | no | `true` | Upload the report to GitHub Code Scanning. |
| `apex-binary` | no | `apex` | Path or name of the CLI binary. |

| Output | Value |
| :--- | :--- |
| `report-file` | Path to the generated SARIF report. |
| `exit-code` | Exit code returned by `apex scan` (`0`, `1`, or `2`). |

### How the action handles failures and uploads

- The scan step captures the CLI exit code and exits `0` so the later steps can
  still run.
- When `upload-sarif` is `true` and the report file exists, the action uploads
  it with `github/codeql-action/upload-sarif@v3`, `category: apex-scan`. This
  happens even when the scan returned exit code `2` (findings above threshold),
  so the alerts appear in GitHub Code Scanning before the job fails.
- A final step propagates the original exit code, failing the job for `2`
  (threshold breached) or `1` (scan error).
- If the report file is missing, upload is skipped with a warning.
- All inputs are passed to shell steps through `env:` and quoted; the token is
  never interpolated into `argv`, `ps`, or command logs.

### Security notes

- **Fork pull requests:** repository secrets and variables are not available to
  workflows triggered from forks. Do not expose `APEX_API_TOKEN` to untrusted
  code, and avoid checking out untrusted PR code with secrets available.
- **Authorization scope:** `target` must be within the assessment authorization
  for the repository/branch running the scan.
- **Turbo mode:** the action defaults `turbo` to `true` for unattended runs.
  Every auto-approved `ask` is recorded (`decided_by='turbo'`), but deny rules,
  target gates, scope, and operator blocks still apply. Set
  `turbo: 'false'` when you want the scan to stop on approval prompts instead.
- **Upload gating:** set `upload-sarif: 'false'` when you only want the report
  file; use the `report-file` output in later steps.

# APEX Security Scan GitHub Action

Composite GitHub Action that runs `apex scan` in CI and uploads the resulting
SARIF 2.1.0 report to GitHub Code Scanning. The job fails when `apex scan`
returns a non-zero exit code, including exit code `2` (findings at or above the
configured threshold) after the SARIF report has been uploaded.

## Files

- `action.yml` — reusable composite action.
- `examples/apex-security-scan.yml` — example workflow for `pull_request` and
  `workflow_dispatch`.
- `README.md` — this guide.

## Setup

1. **Install the APEX CLI on the runner** so that `apex` is on `PATH` (or pass a
   custom `apex-binary` path). For example, place the `apex` binary in a
   directory on `PATH` in a prior workflow step.

2. **Configure the server URL** as a repository (or organisation) variable named
   `APEX_SERVER_URL`:

   ```sh
   gh variable set APEX_SERVER_URL --body "https://apex.example.com"
   ```

3. **Configure the API token** as a repository (or organisation) secret named
   `APEX_API_TOKEN`:

   ```sh
   gh secret set APEX_API_TOKEN
   ```

4. **Add the action** to your repository. Either copy `deploy/github-action` to
   `.github/actions/apex-scan` and reference `./.github/actions/apex-scan`, or
   reference the action directly at this path (`./deploy/github-action`).

5. **Add a workflow** based on `examples/apex-security-scan.yml` under
   `.github/workflows/apex-security-scan.yml`. Adjust `uses:` to point at the
   location you chose in step 4 and set the `target` input/`vars.APEX_TARGET`
   for your authorization scope.

## Example workflow

See [`examples/apex-security-scan.yml`](examples/apex-security-scan.yml). It
uses least-privilege permissions:

```yaml
permissions:
  contents: read
  security-events: write
```

and passes:

```yaml
with:
  server-url: ${{ vars.APEX_SERVER_URL }}
  api-token: ${{ secrets.APEX_API_TOKEN }}
  target: ${{ inputs.target || vars.APEX_TARGET }}
```

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `server-url` | yes | — | Base URL of the APEX server (`--server`). |
| `api-token` | yes | — | APEX API token. Exported to `apex scan` via the `APEX_API_TOKEN` environment variable; never placed on the command line. |
| `target` | yes | — | Authorization scope / target identifier (`--target`). |
| `repo-path` | no | `.` | Repository path to analyse (`--repo`). |
| `goal` | no | `''` | Optional scan goal (`--goal`). Omitted when empty. |
| `format` | no | `sarif` | Output format (`--format`). |
| `output-file` | no | `apex-results.sarif` | SARIF output path (`--output`). |
| `fail-on` | no | `high` | Minimum severity that triggers exit code `2` (`--fail-on`). |
| `timeout` | no | `1800` | Scan timeout in seconds (`--timeout`). |
| `poll-interval` | no | `''` | Optional polling interval in seconds (`--poll-interval`). Omitted when empty. |
| `turbo` | no | `true` | Enable `--turbo`; set to `false` to disable. |
| `upload-sarif` | no | `true` | Upload the SARIF report to GitHub Code Scanning. |
| `apex-binary` | no | `apex` | Path or name of the `apex` CLI binary. |

## Outputs

| Output | Description |
| --- | --- |
| `report-file` | Path to the generated SARIF report. |
| `exit-code` | Exit code returned by `apex scan` (`0`, `1`, or `2`). |

## Exit codes

| Exit code | Meaning |
| --- | --- |
| `0` | Scan passed: no findings at or above the `fail-on` threshold. |
| `2` | Findings at or above the `fail-on` threshold were detected. The SARIF report is still uploaded, then the job fails. |
| `1` | Scan error (invalid arguments, authentication failure, timeout, server error, etc.). |

## Security notes

- **Token handling:** `api-token` is passed only through the `APEX_API_TOKEN`
  environment variable. It is never interpolated into the shell command line,
  so it does not appear in `ps`, argv, or command logs.
- **Script injection:** every input is passed to shell steps through `env:`
  blocks and quoted inside the script; untrusted values such as `target`,
  `goal`, or `repo-path` are never interpolated directly into `run:`.
- **Least privilege:** the example workflow requests only `contents: read` and
  `security-events: write`.
- **Fork pull requests:** secrets and repository variables are not available to
  workflows triggered from forks. Handle untrusted PRs accordingly (for example
  restrict scanning to trusted branches or use `pull_request_target` carefully
  without checking out untrusted code with secrets available).
- **Fail after upload:** the scan step captures the `apex scan` exit code and
  exits `0` so the SARIF upload still runs; a final step then exits with the
  original code to fail the job.
- **Upload gating:** SARIF upload runs only when `upload-sarif` is `true` and
  the report file exists; missing reports produce a warning instead of a hard
  failure in the upload step.

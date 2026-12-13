<p align="center">
  <img src="docs/assets/apex-logo.png" width="104" alt="APEX logo">
</p>

# APEX

[ภาษาไทย](README.th.md) · [Documentation](docs/README.md) · [Contributing](CONTRIBUTING.th.md) · [Security](SECURITY.th.md)

APEX is a self-hosted, multi-agent platform for authorized security assessments. It keeps each task’s history, evidence, files and model usage together so reviewers can trace a reported finding back to its source and revisit the work later.

The backend uses Rust and PostgreSQL. The dashboard uses Next.js 16 and React 19. APEX began as a Rust port of [ARTEX](https://github.com/BaaRai/ARTEX).

![APEX dashboard](docs/assets/dashboard.png)

## Reviewing a task

| Question | Where to look |
| --- | --- |
| What happened during the assessment? | The task timeline records activity and status changes. |
| Which systems appear across tasks? | The asset graph groups shared inventory. The exploration graph records the history of one task. |
| What supports a finding? | The finding links to evidence and captured exchanges for review. |
| Where did the model budget go? | Usage records break down token consumption by task and session. |
| Can I reopen completed work? | The archive list shows storage, progress and failures for each task. |

Use APEX only on systems you own or have explicit permission to assess. See the [security policy](SECURITY.th.md) for reporting concerns privately.

## Archiving and recovery

A task archive contains a PostgreSQL snapshot, workspace files, spill files and matching transcripts. APEX stores the package locally by default or in an S3-compatible bucket. Original workspace files stay on disk. Budget space for both the source files and the archive.

1. **Archive a paused or finished task.** APEX writes a `.tar.gz` package, reads it back and checks its SHA-256 digest before marking it ready. The 1 GiB limit applies to the JSON snapshot.
2. **Check the result for each task.** A queued request can still fail during processing. In a batch, the dashboard identifies items that could not enter the queue.
3. **Restore missing files.** APEX accepts identical files and keeps files added after the backup. A conflicting file stops the restore and the error identifies its path. Save the edited copy elsewhere before retrying if you want the archived version.
4. **Confirm recovery.** Once the database restore commits, APEX removes the archive package. A retry after a cleanup failure resumes cleanup. Older packages containing only `snapshot.json` restore database records only.

The [storage guide](docs/operations/task-archive-storage.th.md) covers S3 configuration, file restrictions and recovery after interruption.

## Verifying changes

Run the following checks from the repository root. The Rust workspace uses edition 2024. The web tests require Node.js 20 or newer and npm.

```sh
cargo test -p apex-server --lib task_archives::
```

The integration suite creates and drops temporary databases on a dedicated PostgreSQL test instance. Set `APEX_TEST_DATABASE_URL` to a test role with permission to create databases. Without that variable the database tests skip.

```sh
cargo test -p apex-server --test pg_server task_archive_file_
```

For the optional S3 round trip, configure a disposable bucket on a loopback S3 endpoint using the storage guide. Set `APEX_TEST_LOCAL_S3=1` and run the `task_archive_s3_workspace_round_trip` test in `pg_server`.

```sh
cd web
npm ci
npm run test:i18n
node --import ./scripts/register-alias.mjs --test src/lib/api-compat.test.mjs
npx playwright install chromium
npm run test:e2e
```

Playwright starts a local web server and uses synthetic API responses for the sign-in and language tests. Set `PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH` to use an installed Chromium binary.

## Code and documentation

| Area | Entry point |
| --- | --- |
| Architecture and data model | [Architecture guide](docs/architecture/ARCHITECTURE.th.md) · [PostgreSQL schema](crates/apex-db/schema.sql) |
| Archive lifecycle | [Job manager](crates/apex-server/src/task_archives.rs) · [File handling](crates/apex-server/src/task_archives/workspace.rs) · [Object storage](crates/apex-archivestore) |
| Dashboard and API compatibility | [Web client](web/src) · [Response adapters](web/src/lib/api-compat.ts) · [API audit](docs/architecture/FRONTEND_PARITY_REPORT.md) |
| Test coverage | [PostgreSQL tests](crates/apex-server/tests/pg_server.rs) · [Browser tests](web/e2e) · [CI workflow](.github/workflows/ci.yml) |

## License and attribution

The repository’s [LICENSE](LICENSE) contains the GNU Affero General Public License v3. The workspace metadata in [Cargo.toml](Cargo.toml) declares `Apache-2.0`. These declarations conflict. See the [original port discussion](https://github.com/dek1billiontoken/apex/pull/1) for project history.

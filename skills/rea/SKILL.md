---
name: rea
description: "Reverse-engineer binaries and application packages (ELF, PE, Mach-O, APK, IPA, HAP, WASM, ZIP/JAR containers, JavaScript bundles) through the rea MCP server running on the host. Invoke when a task needs static analysis of a compiled or packaged target: embedded secrets, hardcoded endpoints, native library review, string and constant extraction, managed code structure, or deobfuscation."
mcps: rea
---

# rea: binary and application reverse engineering

The rea MCP server runs outside this agent container — either in its own sandboxed container (default `APEX_SANDBOX=required`; see `docs/security/MCP-CONTAINERS.th.md`) or on the host when an administrator runs it there. Its tools are named `mcp__rea__<tool>`. After this skill loads via `Skill`, APEX dynamically unlocks those `mcp__rea__<tool>` tools onto your session tool list on the next turn — invoke each tool directly by its `mcp__rea__<tool>` name (for example `mcp__rea__open_binary`, `mcp__rea__search_strings`, `mcp__rea__close_binary`). Use the tool that directly answers the question; do not enumerate the whole catalog.

## 1. File paths: where the MCP server runs

rea reads files through the MCP server, so paths must be visible to that server process.

- **Sandboxed container mode (default `APEX_SANDBOX=required`):** the `rea` MCP container bind-mounts the same Task workspace at `/workspace` as your Bash tool. Pass the container path shown by `pwd` in your run directory (for example `/workspace/main`), followed by the relative path (`/workspace/<relative path>`). Do **not** rewrite it to a host path: the host prefix does not exist inside the MCP container.
- **Host/remote MCP mode (administrator runs `rea` on the host, no sandbox container):** rea opens host paths. Take the absolute container path of your file (`pwd` plus the relative path) and replace the container data-directory prefix with the host prefix of the same bind mount; the prefix is deployment-specific (check the compose file or ask the operator).
- If `open_binary` reports the path as missing, you likely passed the path form for the other mode: retry with the matching form (`/workspace/...` vs host path) or ask the operator.

Rules:
- Save or download every target file inside your run directory, with a relative path such as `rea/` (your working directory is the run directory, and it sits under the mounted task workspace, so both sides can see it). Do not save to an absolute path outside the run directory: the Write tool refuses it. Files elsewhere in the container are invisible to rea.
- Verify the file exists on your side (`ls`) before opening it with rea.

## 2. Session lifecycle

1. `open_binary` with `path` (container path in sandboxed mode, host path in host mode). Packages and bundles (APK, IPA, HAP, zip, JAR, wasm, JavaScript) need no provider. Native binaries (ELF, PE, Mach-O) need a local deep provider (`ghidra`, `hopper`, `ida`, or `kuna`): call without `provider_id` first and retry with a candidate id the error lists, or use `provider_id: "ghidra"` only when the deployment has a local Ghidra installation configured via `GHIDRA_INSTALL_DIR`. `rea` does not connect to APEX's `APEX_GHIDRA_URL` HTTP sidecar (`docker-compose.ghidra.yml`), and the bundled `apex-mcp-rea` image installs JADX only (APK/JAR/Java static analysis, plus built-in format inspection such as `inspect_artifact`) with no Ghidra, so `open_binary` on native binaries returns `capability_unavailable` there — fall back to APEX's built-in `ghidra_*` tools (`skills/ghidra/SKILL.md`) when available, otherwise report the gap.
2. Run analysis tools (`search_strings`, `list_strings`, `search_procedures`, `inspect_native_*`, `project_managed_application_graph`, family-specific graph tools, ...). Results are Evidence objects: they carry an evidence id, a normalized result, and a limitations section. Record anything task-relevant as facts in the knowledge graph and cite the evidence id in findings.
3. `close_binary` when done. One open target per session; close before opening another. Never leave a binary open at the end of a run.

## 3. What to use it for (authorized targets only)

- Client-side artifacts fetched from an in-scope target: mobile apps (APK, IPA, HAP), desktop binaries, Electron app archives, obfuscated JavaScript bundles, wasm modules.
- Embedded secrets and configuration: API keys, tokens, endpoints, debug flags, test accounts (`search_strings` with patterns like `key`, `token`, `secret`, `password`, `http`, base64 blobs).
- Fingerprinting: sha256 and component inventories identify the exact build and its third-party libraries.
- Deep dives: strings and constants, imports and exports, procedures, managed type graphs, native API usage.

## 4. Practical notes

- Prefer scoped queries (one string pattern, one procedure) over whole-binary deep passes; some analyses take minutes. If the server is configured with a short request timeout, budget accordingly.
- Large results are truncated to the session output limit with spill to disk; narrow the query instead of paging through huge output.
- If a call fails with `capability_unavailable`, read the message: it usually lists the exact candidate provider ids or the remediation to apply.
- rea reads files only; it never executes the target.
- rea cannot see container-only paths; do not try to open files outside the shared data mount.

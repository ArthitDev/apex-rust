#!/usr/bin/env node
/**
 * verify-roadmap.mjs
 *
 * Cross-pillar verification & schema validation suite for the Wave 2 roadmap
 * deliverables. Zero external npm dependencies; pure Node.js 20+ ESM, so it
 * runs identically on Windows (Node.js 20+) and Linux CI.
 *
 * Modes:
 *   node scripts/verify-roadmap.mjs                  # --mode repo (default)
 *   node scripts/verify-roadmap.mjs --mode self-test # internal unit tests
 *   node scripts/verify-roadmap.mjs --sarif <path>   # validate one SARIF file
 *
 * Checks (see each validator below):
 *   1. SARIF 2.1.0 structural validator (GitHub Code Scanning rules)
 *   2. Migration integrity validator (append-only, sequential, registered)
 *   3. Docker digest pinning validator (external images must be @sha256:)
 *   4. GitHub Action security validator (no ${{ inputs.* }} in run: blocks)
 *   5. Bilingual docs & crate path validator (referenced crates/... exist)
 */

import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve, relative } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function usage() {
  return `Usage: node scripts/verify-roadmap.mjs [options]

Modes and options:
  --mode <repo|self-test>   repo (default) validates the merged repository;
                            self-test runs the internal validator unit tests.
  --sarif <path>            validate a specific SARIF JSON file instead of the
                            repository scan.
  -h, --help                show this help.
`;
}

function parseArgs(argv) {
  const opts = { mode: "repo", sarif: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-h" || a === "--help") {
      opts.help = true;
    } else if (a === "--mode") {
      opts.mode = argv[++i];
    } else if (a === "--sarif") {
      opts.sarif = argv[++i];
    } else {
      throw new Error(`unknown option: ${a}\n${usage()}`);
    }
  }
  if (opts.mode !== "repo" && opts.mode !== "self-test") {
    throw new Error(`--mode must be repo or self-test, got ${opts.mode}`);
  }
  return opts;
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

const SKIP_DIRS = new Set([".git", "node_modules", "target", ".next", "dist"]);

function walk(dir, matcher, out = []) {
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name)) continue;
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) walk(p, matcher, out);
    else if (matcher.test(name)) out.push(p);
  }
  return out;
}

function read(path) {
  return readFileSync(path, "utf8");
}

// Tolerate a leading UTF-8 BOM, which Windows tools sometimes emit.
function parseJson(text) {
  return JSON.parse(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text);
}

// ---------------------------------------------------------------------------
// 1. SARIF 2.1.0 structural validator
// ---------------------------------------------------------------------------

const SARIF_VALID_LEVELS = new Set(["error", "warning", "note", "none"]);
const SARIF_NUMERIC = /^(\d+(\.\d+)?|\.\d+)$/;

function validateSarif(doc, source = "sarif") {
  const errors = [];
  const err = (m) => errors.push(`${source}: ${m}`);

  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) {
    err("SARIF root must be a JSON object");
    return errors;
  }
  if (doc.version !== "2.1.0") {
    err(`version must be "2.1.0", got ${JSON.stringify(doc.version)}`);
  }
  if (typeof doc.$schema !== "string" || !doc.$schema.trim()) {
    err("$schema must be a non-empty string");
  }
  if (!Array.isArray(doc.runs) || doc.runs.length === 0) {
    err("runs must be a non-empty array");
    return errors;
  }

  doc.runs.forEach((run, i) => {
    const tag = `runs[${i}]`;
    const tool = run && run.tool;
    if (!tool || typeof tool !== "object") {
      err(`${tag}.tool is missing or not an object`);
      return;
    }
    const driver = tool.driver;
    if (!driver || typeof driver !== "object" || typeof driver.name !== "string" || !driver.name.trim()) {
      err(`${tag}.tool.driver.name must be a non-empty string`);
    }

    const rules = Array.isArray(driver && driver.rules) ? driver.rules : [];
    const ruleIds = new Set();
    rules.forEach((r, j) => {
      if (r && typeof r.id === "string" && r.id.trim()) {
        if (ruleIds.has(r.id)) {
          err(`${tag}.tool.driver.rules[${j}]: duplicate rule id ${JSON.stringify(r.id)}`);
        }
        ruleIds.add(r.id);
      } else {
        err(`${tag}.tool.driver.rules[${j}]: rule id must be a non-empty string`);
      }
    });

    const results = Array.isArray(run.results) ? run.results : [];
    results.forEach((res, j) => {
      const t = `${tag}.results[${j}]`;
      if (typeof res.ruleId !== "string" || !res.ruleId.trim()) {
        err(`${t}.ruleId must be a non-empty string`);
      } else if (rules.length > 0 && !ruleIds.has(res.ruleId)) {
        err(`${t}.ruleId ${JSON.stringify(res.ruleId)} is not declared in tool.driver.rules`);
      }

      if (res.level !== undefined && !SARIF_VALID_LEVELS.has(res.level)) {
        err(`${t}.level must be one of error|warning|note|none, got ${JSON.stringify(res.level)}`);
      }

      const severity = res.properties && res.properties["security-severity"];
      if (severity !== undefined) {
        const n = Number(severity);
        const bad =
          typeof severity !== "string" ||
          !SARIF_NUMERIC.test(severity) ||
          Number.isNaN(n) ||
          n < 0 ||
          n > 10;
        if (bad) {
          err(`${t}.properties["security-severity"] must be a numeric string in [0.0, 10.0], got ${JSON.stringify(severity)}`);
        }
      }

      if (
        !res.partialFingerprints ||
        typeof res.partialFingerprints !== "object" ||
        Array.isArray(res.partialFingerprints) ||
        Object.keys(res.partialFingerprints).length === 0
      ) {
        err(`${t}.partialFingerprints must be a non-empty object`);
      }

      if (!Array.isArray(res.locations) || res.locations.length === 0) {
        err(`${t}.locations must be a non-empty array`);
      }
    });
  });

  return errors;
}

// ---------------------------------------------------------------------------
// 2. Migration integrity validator
// ---------------------------------------------------------------------------

const MIGRATION_NAME_RE = /^(\d{4})_([a-z0-9_]+)\.sql$/;

function stripSqlComments(sql) {
  return sql.replace(/--[^\n]*/g, " ").replace(/\/\*[\s\S]*?\*\//g, " ");
}

/**
 * Returns a non-null message when `sql` unconditionally creates the `vector`
 * (or `pgvector`) extension, i.e. a CREATE EXTENSION that is neither guarded by
 * `IF NOT EXISTS` nor wrapped inside a `DO $$ ... $$` conditional block. Plain
 * `postgres:16-alpine` does not ship pgvector, so an unguarded CREATE EXTENSION
 * vector would break a standard deployment.
 */
function unconditionalVectorExtension(sql) {
  const body = stripSqlComments(sql);

  // Collect DO $$ ... $$ block ranges as approximate conditional guards.
  const doBlocks = [];
  const doRe = /DO\s+\$\$/g;
  let dm;
  while ((dm = doRe.exec(body))) {
    const end = body.indexOf("$$", dm.index + dm[0].length);
    if (end !== -1) doBlocks.push([dm.index, end + 2]);
  }
  const inDoBlock = (idx) => doBlocks.some(([s, e]) => idx >= s && idx < e);

  const extRe = /CREATE\s+EXTENSION(?:\s+IF\s+NOT\s+EXISTS)?\s+("?[a-z0-9_]+"?)/gi;
  let em;
  while ((em = extRe.exec(body))) {
    const extName = em[1].replace(/"/g, "").toLowerCase();
    if (extName !== "vector" && extName !== "pgvector") continue;
    const guarded = /IF\s+NOT\s+EXISTS/i.test(em[0]) || inDoBlock(em.index);
    if (!guarded) {
      return `unconditional CREATE EXTENSION ${extName}; wrap it in IF NOT EXISTS or a DO $$ guard so plain postgres:16-alpine never breaks`;
    }
  }
  return null;
}

/**
 * @param {{name:string, content:string}[]} migrationFiles
 * @param {string} migrateRsContent  content of crates/apex-db/src/migrate.rs
 */
function validateMigrations(migrationFiles, migrateRsContent) {
  const errors = [];
  const err = (m) => errors.push(m);

  const parsed = [];
  for (const f of migrationFiles) {
    const m = MIGRATION_NAME_RE.exec(f.name);
    if (!m) {
      err(`migration ${f.name}: name must be NNNN_slug.sql`);
      continue;
    }
    const version = Number(m[1]);
    if (!Number.isInteger(version) || version <= 0) {
      err(`migration ${f.name}: invalid version ${m[1]}`);
      continue;
    }
    parsed.push({ version, name: f.name, content: f.content });
  }

  const seen = new Map();
  for (const p of parsed) {
    if (seen.has(p.version)) {
      err(`migration version ${String(p.version).padStart(4, "0")} is used by both ${seen.get(p.version)} and ${p.name}`);
    }
    seen.set(p.version, p.name);
  }

  const versions = [...seen.keys()].sort((a, b) => a - b);
  for (let i = 0; i < versions.length; i++) {
    if (versions[i] !== i + 1) {
      err(`migration versions must be strictly sequential starting at 1 (append-only, no gaps); expected ${String(i + 1).padStart(4, "0")} but found ${String(versions[i]).padStart(4, "0")}`);
      break;
    }
  }

  for (const p of parsed) {
    if (!migrateRsContent.includes(`"${p.name}"`)) {
      err(`migration ${p.name} is not registered in EMBEDDED_MIGRATIONS (crates/apex-db/src/migrate.rs)`);
    }
  }

  const registered = [
    ...migrateRsContent.matchAll(/\("([0-9]{4}_[a-z0-9_]+\.sql)"\s*,\s*include_str!\(/g),
  ].map((m) => m[1]);
  const fileNames = new Set(parsed.map((p) => p.name));
  for (const name of registered) {
    if (!fileNames.has(name)) {
      err(`migration ${name} is registered in EMBEDDED_MIGRATIONS but the file is missing from crates/apex-db/migrations/`);
    }
  }

  const sem = parsed.find((p) => p.name === "0033_semantic_memory.sql");
  if (sem) {
    const offending = unconditionalVectorExtension(sem.content);
    if (offending) err(`0033_semantic_memory.sql: ${offending}`);
  }

  return errors;
}

// ---------------------------------------------------------------------------
// 3. Docker digest pinning validator
// ---------------------------------------------------------------------------

const SHA256_DIGEST = /@sha256:[a-f0-9]{64}/i;
const LOCAL_TAG = /:local(?:[^A-Za-z0-9].*)?$/;

function validateDockerImages(composeFiles, dockerFiles) {
  const errors = [];
  const err = (m) => errors.push(m);
  const isTemplated = (ref) => /\$/.test(ref);
  const isPinned = (ref) => SHA256_DIGEST.test(ref);

  for (const f of composeFiles) {
    const lines = f.content.split(/\r?\n/);
    lines.forEach((line, i) => {
      const m = /^\s*image:\s*(.+?)\s*$/.exec(line);
      if (!m) return;
      const ref = m[1].trim().replace(/^["']|["']$/g, "");
      if (!ref || isPinned(ref) || isTemplated(ref) || LOCAL_TAG.test(ref)) return;
      err(`${f.name}:${i + 1}: external image ${ref} is not digest-pinned (add @sha256:<digest>)`);
    });
  }

  for (const f of dockerFiles) {
    const lines = f.content.split(/\r?\n/);
    const stages = new Set();
    for (const line of lines) {
      const m = /^\s*FROM\b[^\n]*?\bAS\s+([A-Za-z0-9_.-]+)\s*$/i.exec(line);
      if (m) stages.add(m[1].toLowerCase());
    }
    lines.forEach((line, i) => {
      const m = /^\s*FROM\s+(.+)$/.exec(line);
      if (!m) return;
      let rest = m[1];
      const as = /\bAS\s+([A-Za-z0-9_.-]+)\s*$/i.exec(rest);
      if (as) rest = rest.slice(0, as.index);
      rest = rest.replace(/--platform=\S+/, "").trim();
      const ref = rest.replace(/^["']|["']$/g, "").trim();
      if (!ref || ref === "scratch") return;
      if (isPinned(ref) || isTemplated(ref) || stages.has(ref.toLowerCase())) return;
      err(`${f.name}:${i + 1}: base image ${ref} is not digest-pinned (add @sha256:<digest>)`);
    });
  }

  return errors;
}

// ---------------------------------------------------------------------------
// 4. GitHub Action security validator
// ---------------------------------------------------------------------------

/**
 * Flags dangerous direct `${{ inputs.* }}` / `${{ github.event.* }}`
 * interpolation inside `run:` blocks (script injection anti-pattern). Tokens
 * must instead be threaded through `env:` and referenced as shell variables.
 */
function validateAction(actionYmlContent) {
  const errors = [];
  const lines = actionYmlContent.split(/\r?\n/);

  let i = 0;
  while (i < lines.length) {
    // GitHub Actions step keys are list items: `- run: ...`. Match the
    // optional `- ` prefix and compute the `run:` key's own column so sibling
    // keys (`env:`, `with:`) at the same column are not swept into a block.
    const m = /^(\s*)(-\s*)?run:\s*(.*)$/.exec(lines[i]);
    if (!m) {
      i++;
      continue;
    }
    const keyIndent = m[1].length + (m[2] ? m[2].length : 0);
    let value = m[3];
    if (/^\|[+-]?\s*$/.test(value) || /^>[+-]?\s*$/.test(value)) {
      const block = [];
      let j = i + 1;
      while (j < lines.length) {
        const line = lines[j];
        if (line.trim() === "") {
          block.push("");
          j++;
          continue;
        }
        if ((line.match(/^\s*/) || [""])[0].length > keyIndent) {
          block.push(line);
          j++;
          continue;
        }
        break;
      }
      i = j;
      value = block.join("\n");
    } else {
      i++;
    }

    if (/\$\{\{\s*inputs\./.test(value)) {
      errors.push("action.yml: dangerous direct ${{ inputs.* }} interpolation inside a run: block; pass the value via env: and reference a shell variable instead");
    }
    if (/\$\{\{\s*github\.event\./.test(value)) {
      errors.push("action.yml: dangerous direct ${{ github.event.* }} interpolation inside a run: block; pass the value via env:");
    }
  }

  return errors;
}

// ---------------------------------------------------------------------------
// 5. Bilingual docs & crate path validator
// ---------------------------------------------------------------------------

const CRATE_REF_RE = /\bcrates\/[A-Za-z0-9_.\/-]+/g;

/** Extract normalized `crates/...` path references from markdown content. */
function extractCratePaths(content) {
  const out = new Set();
  let m;
  while ((m = CRATE_REF_RE.exec(content))) {
    let path = m[0];
    path = path.replace(/:\d+$/, "");
    path = path.replace(/[.,;:()"'`\]\[]+$/, "");
    if (!path) continue;
    if (/[*?]/.test(path)) continue; // glob patterns cannot be resolved to one path
    out.add(path);
  }
  return [...out];
}

function validateDocCratePaths(docFiles, rootPath = ROOT) {
  const errors = [];
  for (const f of docFiles) {
    for (const path of extractCratePaths(f.content)) {
      if (!existsSync(join(rootPath, path))) {
        errors.push(`${f.name}: referenced path ${path} does not exist`);
      }
    }
  }
  return errors;
}

// ---------------------------------------------------------------------------
// Sample fixtures (self-test only)
// ---------------------------------------------------------------------------

const SAMPLE_VALID_SARIF = {
  version: "2.1.0",
  $schema: "https://json.schemastore.org/sarif-2.1.0.json",
  runs: [
    {
      tool: {
        driver: {
          name: "APEX Scanner",
          rules: [
            { id: "xss-reflected", name: "Reflected XSS" },
            { id: "sqli", name: "SQL Injection" },
          ],
        },
      },
      results: [
        {
          ruleId: "xss-reflected",
          level: "error",
          message: { text: "Reflected XSS" },
          properties: { "security-severity": "8.8" },
          partialFingerprints: { primaryLocationLineHash: "abc123" },
          locations: [{ physicalLocation: { artifactLocation: { uri: "index.html" } } }],
        },
      ],
    },
  ],
};

// Generate a contiguous 0001..0033 migration set; 0033 is the semantic-memory
// migration that the vector-extension guard specifically targets.
function genMigrations(count) {
  const files = [];
  for (let k = 1; k <= count; k++) {
    const slug = k === 33 ? "semantic_memory" : "m";
    files.push({ name: `${String(k).padStart(4, "0")}_${slug}.sql`, content: "SELECT 1;" });
  }
  return files;
}

function genMigrateRs(files) {
  return [
    "pub const EMBEDDED_MIGRATIONS: &[(&str, &str)] = &[",
    ...files.map((f) => `    ("${f.name}", include_str!("../migrations/${f.name}")),`),
    "];",
  ].join("\n");
}

const SAMPLE_GOOD_COMPOSE = [
  {
    name: "docker-compose.yml",
    content: [
      "services:",
      "  postgres:",
      "    image: postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d",
      "  apex:",
      "    image: apex:local",
      "  runner:",
      "    image: apex-runner:local",
      "  released:",
      "    image: ghcr.io/org/apex:${APEX_IMAGE_TAG:-0.7.1}",
    ].join("\n"),
  },
];

const SAMPLE_GOOD_DOCKERFILE = [
  {
    name: "Dockerfile",
    content: [
      "FROM --platform=$BUILDPLATFORM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS web",
      "FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime",
      "FROM runtime AS final",
      "FROM scratch",
    ].join("\n"),
  },
];

const SAMPLE_GOOD_ACTION = [
  "name: deploy",
  "runs:",
  "  using: composite",
  "  steps:",
  "    - run: echo \"$TOKEN\"",
  "      env:",
  "        TOKEN: ${{ inputs.token }}",
].join("\n");

const SAMPLE_DOC_CONTENT = "see `crates/apex-db/src/assets.rs` and `crates/apex-db/src/missing.rs`";

// ---------------------------------------------------------------------------
// Self-test harness
// ---------------------------------------------------------------------------

function selfTest() {
  let passed = 0;
  let failed = 0;
  const failures = [];

  function ok(cond, label) {
    if (cond) passed++;
    else {
      failed++;
      failures.push(label);
    }
  }

  // --- SARIF ---
  ok(validateSarif(SAMPLE_VALID_SARIF).length === 0, "SARIF: valid document passes");
  ok(validateSarif({ ...SAMPLE_VALID_SARIF, version: "2.1.1" }).length === 1, "SARIF: wrong version rejected");
  const noSchema = JSON.parse(JSON.stringify(SAMPLE_VALID_SARIF));
  delete noSchema.$schema;
  ok(validateSarif(noSchema).some((e) => e.includes("$schema")), "SARIF: missing $schema rejected");
  const dupRule = JSON.parse(JSON.stringify(SAMPLE_VALID_SARIF));
  dupRule.runs[0].tool.driver.rules.push({ id: "xss-reflected", name: "dup" });
  ok(validateSarif(dupRule).some((e) => e.includes("duplicate rule id")), "SARIF: duplicate rule id rejected");
  const unknownRule = JSON.parse(JSON.stringify(SAMPLE_VALID_SARIF));
  unknownRule.runs[0].results[0].ruleId = "nope";
  ok(validateSarif(unknownRule).some((e) => e.includes("not declared")), "SARIF: unknown result.ruleId rejected");
  const badLevel = JSON.parse(JSON.stringify(SAMPLE_VALID_SARIF));
  badLevel.runs[0].results[0].level = "critical";
  ok(validateSarif(badLevel).some((e) => e.includes("level")), "SARIF: invalid level rejected");
  const badSev = JSON.parse(JSON.stringify(SAMPLE_VALID_SARIF));
  badSev.runs[0].results[0].properties["security-severity"] = "11.5";
  ok(validateSarif(badSev).some((e) => e.includes("security-severity")), "SARIF: out-of-range severity rejected");
  const noFp = JSON.parse(JSON.stringify(SAMPLE_VALID_SARIF));
  delete noFp.runs[0].results[0].partialFingerprints;
  ok(validateSarif(noFp).some((e) => e.includes("partialFingerprints")), "SARIF: missing partialFingerprints rejected");
  const emptyLoc = JSON.parse(JSON.stringify(SAMPLE_VALID_SARIF));
  emptyLoc.runs[0].results[0].locations = [];
  ok(validateSarif(emptyLoc).some((e) => e.includes("locations")), "SARIF: empty locations rejected");
  ok(validateSarif("not an object").some((e) => e.includes("object")), "SARIF: non-object root rejected");

  // --- Migrations ---
  const goodMig = genMigrations(33);
  goodMig[32].content = "CREATE EXTENSION IF NOT EXISTS vector;";
  ok(
    validateMigrations(goodMig, genMigrateRs(goodMig)).length === 0,
    "Migrations: clean sequential + registered passes",
  );
  const gap = [
    { name: "0001_a.sql", content: "SELECT 1;" },
    { name: "0003_c.sql", content: "SELECT 3;" },
  ];
  ok(
    validateMigrations(gap, '("0001_a.sql", include_str!("x")),\n("0003_c.sql", include_str!("x")),')
      .some((e) => e.includes("sequential")),
    "Migrations: version gap rejected",
  );
  const dup = [
    { name: "0001_a.sql", content: "SELECT 1;" },
    { name: "0001_b.sql", content: "SELECT 1;" },
  ];
  ok(
    validateMigrations(dup, '("0001_a.sql", include_str!("x")),').some((e) => e.includes("used by both")),
    "Migrations: duplicate version rejected",
  );
  const unregistered = [{ name: "0001_a.sql", content: "SELECT 1;" }];
  ok(
    validateMigrations(unregistered, "").some((e) => e.includes("not registered")),
    "Migrations: unregistered file rejected",
  );
  const bareVector = genMigrations(33);
  bareVector[32].content = "CREATE EXTENSION vector;";
  ok(
    validateMigrations(bareVector, genMigrateRs(bareVector)).some((e) =>
      e.includes("unconditional CREATE EXTENSION vector"),
    ),
    "Migrations: unconditional CREATE EXTENSION vector rejected",
  );
  const guardedVector = genMigrations(33);
  guardedVector[32].content =
    "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector') THEN CREATE EXTENSION vector; END IF; END $$;";
  ok(
    validateMigrations(guardedVector, genMigrateRs(guardedVector)).length === 0,
    "Migrations: DO $$ guarded vector accepted",
  );

  // --- Docker digest pinning ---
  ok(validateDockerImages(SAMPLE_GOOD_COMPOSE, SAMPLE_GOOD_DOCKERFILE).length === 0, "Docker: pinned + local + templated + stage refs pass");
  const badCompose = [
    { name: "docker-compose.yml", content: "services:\n  postgres:\n    image: postgres:16-alpine\n" },
  ];
  ok(validateDockerImages(badCompose, []).some((e) => e.includes("postgres:16-alpine")), "Docker: unpinned compose image rejected");
  const badDockerfile = [{ name: "Dockerfile", content: "FROM rust:1-bookworm AS build\n" }];
  ok(validateDockerImages([], badDockerfile).some((e) => e.includes("rust:1-bookworm")), "Docker: unpinned base image rejected");

  // --- GitHub Action security ---
  ok(validateAction(SAMPLE_GOOD_ACTION).length === 0, "Action: env:-threaded token passes");
  const badAction = ["runs:", "  steps:", '    - run: echo "${{ inputs.token }}"', "      env:", "        TOKEN: ${{ inputs.token }}",].join("\n");
  ok(validateAction(badAction).some((e) => e.includes("inputs.*")), "Action: direct ${{ inputs.* }} in run: rejected");
  const badEvent = ["runs:", "  steps:", '    - run: echo "${{ github.event.pull_request.title }}"'].join("\n");
  ok(validateAction(badEvent).some((e) => e.includes("github.event")), "Action: direct ${{ github.event.* }} in run: rejected");

  // --- Docs & crate paths ---
  const tmp = mkdtempSync(join(tmpdir(), "verify-roadmap-"));
  try {
    mkdirSync(join(tmp, "crates", "apex-db", "src"), { recursive: true });
    writeFileSync(join(tmp, "crates", "apex-db", "src", "assets.rs"), "");
    const docErr = validateDocCratePaths([{ name: "sample.md", content: SAMPLE_DOC_CONTENT }], tmp);
    ok(docErr.length === 1 && docErr[0].includes("missing.rs"), "Docs: missing crate path flagged");
    ok(!docErr.some((e) => e.includes("assets.rs")), "Docs: existing crate path not flagged");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  const extracted = extractCratePaths("a `crates/apex-db/src/auth.rs:471` and `crates/apex-server/src/handlers/**`");
  ok(extracted.includes("crates/apex-db/src/auth.rs"), "Docs: line-number suffix stripped");
  ok(extracted.includes("crates/apex-server/src/handlers/"), "Docs: glob suffix trimmed to directory");

  // --- summary ---
  const total = passed + failed;
  console.log(`\nself-test: ${passed}/${total} assertions passed`);
  if (failed > 0) {
    console.error("self-test failures:");
    for (const f of failures) console.error(`  - ${f}`);
    return false;
  }
  console.log("self-test: 100% pass");
  return true;
}

// ---------------------------------------------------------------------------
// Repo-mode runner
// ---------------------------------------------------------------------------

function runRepo(opts) {
  const failures = [];

  function check(name, errors) {
    console.log(`\n==> ${name}`);
    if (errors.length === 0) {
      console.log("PASS");
    } else {
      console.log(`FAIL (${errors.length} finding${errors.length === 1 ? "" : "s"})`);
      for (const e of errors) console.log(`  - ${e}`);
      failures.push(name);
    }
  }

  // 1. SARIF
  if (opts.sarif) {
    if (!existsSync(opts.sarif)) {
      check(`SARIF ${opts.sarif}`, [`file not found: ${opts.sarif}`]);
    } else {
      let doc;
      try {
        doc = parseJson(read(opts.sarif));
      } catch (e) {
        check(`SARIF ${opts.sarif}`, [`invalid JSON: ${e.message}`]);
        doc = undefined;
      }
      if (doc !== undefined) check(`SARIF ${opts.sarif}`, validateSarif(doc, opts.sarif));
    }
  } else {
    const sarifFiles = existsSync(ROOT) ? walk(ROOT, /\.sarif$/i).filter((p) => !p.includes("node_modules")) : [];
    if (sarifFiles.length === 0) {
      console.log("\n==> SARIF structural validator\nnote: no .sarif files found in the repository");
    } else {
      for (const p of sarifFiles) {
        let doc;
        try {
          doc = parseJson(read(p));
          check(`SARIF ${relative(ROOT, p)}`, validateSarif(doc, relative(ROOT, p)));
        } catch (e) {
          check(`SARIF ${relative(ROOT, p)}`, [`invalid JSON: ${e.message}`]);
        }
      }
    }
  }

  // 2. Migrations
  const migrationsDir = join(ROOT, "crates", "apex-db", "migrations");
  const migrateRs = join(ROOT, "crates", "apex-db", "src", "migrate.rs");
  if (!existsSync(migrationsDir) || !existsSync(migrateRs)) {
    check("Migration integrity", ["crates/apex-db/migrations or crates/apex-db/src/migrate.rs not found"]);
  } else {
    const files = readdirSync(migrationsDir)
      .filter((n) => n.endsWith(".sql"))
      .sort()
      .map((n) => ({ name: n, content: read(join(migrationsDir, n)) }));
    check("Migration integrity", validateMigrations(files, read(migrateRs)));
  }

  // 3. Docker digest pinning
  const composeFiles = existsSync(ROOT)
    ? readdirSync(ROOT)
        .filter((n) => /^docker-compose.*\.(yml|yaml)$/.test(n))
        .map((n) => ({ name: n, content: read(join(ROOT, n)) }))
    : [];
  const dockerFiles = walk(ROOT, /^Dockerfile/i)
    .filter((p) => !p.includes("node_modules"))
    .map((p) => ({ name: relative(ROOT, p), content: read(p) }));
  check("Docker digest pinning", validateDockerImages(composeFiles, dockerFiles));

  // 4. GitHub Action security
  const actionYml = join(ROOT, "deploy", "github-action", "action.yml");
  if (!existsSync(actionYml)) {
    console.log("\n==> GitHub Action security\nnote: deploy/github-action/action.yml not found");
  } else {
    check("GitHub Action security", validateAction(read(actionYml)));
  }

  // 5. Docs & crate paths
  const docsDir = join(ROOT, "docs");
  const docFiles = existsSync(docsDir)
    ? walk(docsDir, /\.(md|th\.md)$/i).map((p) => ({ name: relative(ROOT, p), content: read(p) }))
    : [];
  check("Bilingual docs & crate paths", validateDocCratePaths(docFiles, ROOT));

  console.log("");
  if (failures.length > 0) {
    console.error(`verification FAILED (${failures.length} failing check${failures.length === 1 ? "" : "s"})`);
    return false;
  }
  console.log("verification passed");
  return true;
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

let opts;
try {
  opts = parseArgs(process.argv.slice(2));
} catch (e) {
  console.error(e.message);
  process.exit(2);
}

if (opts.help) {
  console.log(usage());
  process.exit(0);
}

const ok = opts.mode === "self-test" ? selfTest() : runRepo(opts);
process.exit(ok ? 0 : 1);

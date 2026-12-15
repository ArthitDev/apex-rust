#!/usr/bin/env bash
# Verify APEX locally, reproducing the checks from .github/workflows/ci.yml.
#
# Usage:
#   scripts/verify.sh [--full] [--security] [--rust-only] [--web-only] [--keep-going]
#
#   --full       also run the full workspace test suite and the web static build
#   --security   run `cargo audit` (requires cargo-audit in PATH)
#   --rust-only  run only the Rust checks
#   --web-only   run only the web checks
#   --keep-going continue after a failed step and report every failure at the end
#   -h, --help   show this help
#
# The default is the fast set: cargo check, the core workspace crate tests,
# apex-server unit and HTTP goal flow tests, web i18n/unit/typecheck and the
# shell/python checks. It does not need Docker or PostgreSQL; the PostgreSQL
# archive test runs only when APEX_TEST_DATABASE_URL is set, and the Docker MCP
# isolation test runs only when APEX_TEST_DOCKER_MCP=1 is set.
set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

FULL=0
SECURITY=0
RUST_ONLY=0
WEB_ONLY=0
KEEP_GOING=0
while [ $# -gt 0 ]; do
  case "$1" in
    --full) FULL=1; shift ;;
    --security) SECURITY=1; shift ;;
    --rust-only) RUST_ONLY=1; shift ;;
    --web-only) WEB_ONLY=1; shift ;;
    --keep-going) KEEP_GOING=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
if [ "$RUST_ONLY" -eq 1 ] && [ "$WEB_ONLY" -eq 1 ]; then
  echo "--rust-only and --web-only are mutually exclusive" >&2
  exit 2
fi
if [ "$SECURITY" -eq 1 ] && [ "$WEB_ONLY" -eq 1 ]; then
  echo "--security requires the Rust checks and cannot be combined with --web-only" >&2
  exit 2
fi

FAILED=0
run_step() {
  local label="$1"
  shift
  printf '\n==> %s\n' "$label"
  if "$@"; then
    return 0
  fi
  printf 'FAILED: %s\n' "$label" >&2
  FAILED=1
  if [ "$KEEP_GOING" -eq 0 ]; then
    exit 1
  fi
  return 0
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    printf 'missing prerequisite: %s\n' "$1" >&2
    exit 127
  fi
}

# --rust-only and --web-only narrow the run; otherwise both halves are checked.
want_rust() { [ "$WEB_ONLY" -eq 0 ]; }
want_web() { [ "$RUST_ONLY" -eq 0 ]; }

if want_rust; then
  require_cmd cargo
  require_cmd git

  if [ -z "${APEX_TEST_DATABASE_URL:-}" ]; then
    printf 'note: APEX_TEST_DATABASE_URL is unset; the PostgreSQL archive test will be skipped\n'
  fi
  if [ "${APEX_TEST_DOCKER_MCP:-0}" != "1" ]; then
    printf 'note: APEX_TEST_DOCKER_MCP is not 1; the Docker MCP isolation test will be skipped\n'
  fi

  run_step "cargo check" cargo check --workspace --tests
  run_step "core crate tests" cargo test \
    -p apex-cli \
    -p apex-llmrec \
    -p apex-agent \
    -p apex-support \
    -p apex-traffic \
    -p apex-mcp-bridge \
    -p apex-mcphttp
  run_step "apex-server lib tests" cargo test -p apex-server --lib
  if [ -n "${APEX_TEST_DATABASE_URL:-}" ]; then
    run_step "apex-server PostgreSQL archive test" \
      cargo test -p apex-server --test pg_server task_archive_file_
  fi
  run_step "HTTP goal flow tests" cargo test -p apex-server --test http_goal_flow
  if [ "${APEX_TEST_DOCKER_MCP:-0}" = "1" ]; then
    run_step "Docker MCP isolation test" \
      cargo test -p apex-sandbox --test docker_mcp_isolation -- --nocapture
  fi

  if [ "$SECURITY" -eq 1 ]; then
    require_cmd cargo-audit
    run_step "cargo audit" cargo audit
  fi

  if [ "$FULL" -eq 1 ]; then
    run_step "workspace tests" cargo test --workspace
  fi
fi

if want_web; then
  require_cmd npm
  require_cmd node

  if [ ! -d web/node_modules ] || [ web/package-lock.json -nt web/node_modules ]; then
    run_step "npm ci" npm --prefix web ci
  fi
  run_step "web i18n check" bash -c 'cd web && node scripts/check-i18n.mjs'
  run_step "web script tests" bash -c 'cd web && node --test scripts/*.test.mjs'
  run_step "web source tests" bash -c \
    'cd web && mapfile -t t < <(find src -name "*.test.mjs" | sort) && node --import ./scripts/register-alias.mjs --test "${t[@]}"'
  run_step "next typegen" bash -c 'cd web && npx next typegen'
  run_step "tsc --noEmit" bash -c 'cd web && npx tsc --noEmit'
  if [ "$FULL" -eq 1 ]; then
    run_step "web static build" bash -c 'cd web && npm run build:static'
  fi
fi

# The shell/python checks are part of neither --rust-only nor --web-only: they
# are cheap and guard the install/update path used by every deployment.
if [ "$RUST_ONLY" -eq 0 ] && [ "$WEB_ONLY" -eq 0 ]; then
  require_cmd python3
  if command -v shellcheck >/dev/null 2>&1; then
    run_step "shellcheck" shellcheck -S warning \
      install.sh update.sh start.sh scripts/backup.sh scripts/verify.sh \
      wordlists/fetch-seclists.sh \
      reset-password.sh scripts/extract-changelog-section.sh \
      scripts/test-extract-changelog-section.sh \
      scripts/test-docker-sock.sh
  else
    printf 'note: shellcheck is not installed; skipping the shellcheck step\n'
  fi
  run_step "posture check" python3 scripts/posture_check_test.py
  run_step "benchmark tests" python3 -m unittest discover -s scripts/benchmark -p 'test_*.py' -v
  run_step "changelog section tests" bash scripts/test-extract-changelog-section.sh
  run_step "docker socket tests" bash scripts/test-docker-sock.sh
fi

printf '\n'
if [ "$FAILED" -ne 0 ]; then
  printf 'verification FAILED (one or more steps above)\n' >&2
  exit 1
fi
printf 'verification passed\n'

#!/usr/bin/env bash
# Cross-pillar roadmap verification: SARIF, migrations, Docker pinning, GitHub
# Action security and bilingual docs/crate-path checks, plus the quickstart
# script syntax and the web i18n parity check.
#
# Usage:
#   scripts/verify-roadmap.sh
#   scripts/verify-roadmap.sh --self-test   # run the .mjs internal unit tests
#
# The default runs the full `--mode repo` checks. Intended for Linux CI and
# local Linux workstations; the underlying Node checks run on Windows too.
set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

MODE=repo
while [ $# -gt 0 ]; do
  case "$1" in
    --self-test) MODE=self-test; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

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
  return 0
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    printf 'missing prerequisite: %s\n' "$1" >&2
    exit 127
  fi
}

require_cmd node

if [ "$MODE" = "self-test" ]; then
  run_step "verify-roadmap self-test" node scripts/verify-roadmap.mjs --mode self-test
else
  run_step "verify-roadmap repo checks" node scripts/verify-roadmap.mjs --mode repo

  if [ -f scripts/quickstart.sh ]; then
    run_step "quickstart.sh syntax" bash -n scripts/quickstart.sh
  else
    printf 'note: scripts/quickstart.sh is not present; skipping its syntax check\n'
  fi

  if [ -d web ] && [ -f web/scripts/check-i18n.mjs ]; then
    run_step "web i18n check" bash -c 'cd web && node scripts/check-i18n.mjs'
  else
    printf 'note: web/scripts/check-i18n.mjs is not present; skipping the web i18n check\n'
  fi
fi

printf '\n'
if [ "$FAILED" -ne 0 ]; then
  printf 'verification FAILED (one or more steps above)\n' >&2
  exit 1
fi
printf 'verification passed\n'

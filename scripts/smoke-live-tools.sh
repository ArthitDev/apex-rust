#!/usr/bin/env bash
# Safe, reusable live smoke test verifying an already-running APEX instance has
# the live planner/worker tool wiring active and produces zero "unknown tool"
# errors during a targetless task.
#
# Usage:
#   ./scripts/smoke-live-tools.sh [options]
#
# Options:
#   --dry-run             Validate dependencies/config/payload without mutating APEX
#   --self-test           Run offline mock HTTP server tests (requires python3)
#   -h, --help            Show this help message
#
# Environment variables:
#   APEX_URL                Base URL of running APEX server (default: http://127.0.0.1:8787)
#   APEX_API_TOKEN          Pre-existing bearer token (skips /api/auth/login when set)
#   APEX_USERNAME           Login username when APEX_API_TOKEN is unset (default: APEX)
#   APEX_PASSWORD           Login password (required if APEX_API_TOKEN is unset)
#   APEX_LLM_PROFILE_ID     Optional positive integer LLM profile id for the smoke task
#   TASK_TIMEOUT_SECONDS    Task timeout_seconds sent to POST /api/tasks (default: 120)
#   SMOKE_TIMEOUT_SECONDS   Max seconds to poll for terminal status (default: 150)
#   POLL_INTERVAL_SECONDS   Seconds between poll iterations (default: 3)
#   REQUIRED_TOOLS          Comma-separated tools required in tool_use (default: list_assets,task_brief)
#   REQUIRE_TASK_DONE       Set to 1 to fail if terminal status is timeout instead of done (default: 0)
#   KEEP_TASK               Set to 1 to skip DELETE /api/tasks/{id} on exit (default: 0)

set -euo pipefail

APEX_URL="${APEX_URL:-http://127.0.0.1:8787}"
APEX_URL="${APEX_URL%/}"
APEX_API_TOKEN="${APEX_API_TOKEN:-}"
APEX_USERNAME="${APEX_USERNAME:-APEX}"
APEX_PASSWORD="${APEX_PASSWORD:-}"
APEX_LLM_PROFILE_ID="${APEX_LLM_PROFILE_ID:-${LLM_PROFILE_ID:-}}"
TASK_TIMEOUT_SECONDS="${TASK_TIMEOUT_SECONDS:-120}"
SMOKE_TIMEOUT_SECONDS="${SMOKE_TIMEOUT_SECONDS:-${APEX_SMOKE_TIMEOUT:-150}}"
POLL_INTERVAL_SECONDS="${POLL_INTERVAL_SECONDS:-3}"
REQUIRED_TOOLS="${REQUIRED_TOOLS:-list_assets,task_brief}"
REQUIRE_TASK_DONE="${REQUIRE_TASK_DONE:-0}"
KEEP_TASK="${KEEP_TASK:-0}"

DRY_RUN=0
SELF_TEST=0

AUTH_TOKEN=""
TASK_ID=""
TASK_STATUS=""
JSON_TOOL=""
ACTIVITY_CURSOR=0
TOTAL_ACTIVITIES=0
LAST_OUTCOME_SUMMARY=""
SMOKE_TIMED_OUT=0

SEEN_TOOLS=()
UNKNOWN_TOOL_HITS=()
ERROR_ACTIVITIES=()

usage() {
  sed -n '2,25p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

log()  { printf '[smoke-live-tools] %s\n' "$*"; }
warn() { printf '[smoke-live-tools] WARN: %s\n' "$*" >&2; }
die()  { printf '[smoke-live-tools] ERROR: %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)   DRY_RUN=1; shift ;;
    --self-test) SELF_TEST=1; shift ;;
    -h|--help)   usage; exit 0 ;;
    *)           printf '[smoke-live-tools] ERROR: Unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

require_pos_int() {
  local name="$1"
  local val="$2"
  [[ "${val}" =~ ^[1-9][0-9]*$ ]] || die "${name} must be a positive integer (got: '${val}')."
}

check_dependencies() {
  command -v curl >/dev/null 2>&1 || die "'curl' is required but was not found in PATH."
  if command -v jq >/dev/null 2>&1; then
    JSON_TOOL="jq"
  elif command -v python3 >/dev/null 2>&1; then
    JSON_TOOL="python3"
  else
    die "Either 'jq' or 'python3' is required for JSON parsing/encoding, but neither was found in PATH."
  fi
}

validate_config() {
  [[ "${APEX_URL}" =~ ^https?://[^[:space:]]+$ ]] || die "APEX_URL must be an http(s) URL (got: '${APEX_URL}')."
  require_pos_int "TASK_TIMEOUT_SECONDS" "${TASK_TIMEOUT_SECONDS}"
  require_pos_int "SMOKE_TIMEOUT_SECONDS" "${SMOKE_TIMEOUT_SECONDS}"
  require_pos_int "POLL_INTERVAL_SECONDS" "${POLL_INTERVAL_SECONDS}"
  if [[ -n "${APEX_LLM_PROFILE_ID}" ]]; then
    require_pos_int "APEX_LLM_PROFILE_ID" "${APEX_LLM_PROFILE_ID}"
  fi
  if [[ -n "${AUTH_TOKEN}" ]] && [[ "${AUTH_TOKEN}" == *$'\n'* || "${AUTH_TOKEN}" == *$'\r'* ]]; then
    die "Token contains invalid newline characters."
  fi
}

json_escape() {
  local raw="$1"
  if [[ "${JSON_TOOL}" == "jq" ]]; then
    printf '%s' "${raw}" | jq -Rs . | tr -d '\r'
  else
    printf '%s' "${raw}" | python3 -c 'import json, sys; print(json.dumps(sys.stdin.read()))' | tr -d '\r'
  fi
}

json_field() {
  local key="$1"
  local body="$2"
  if [[ "${JSON_TOOL}" == "jq" ]]; then
    local val=""
    case "${key}" in
      ok)             val="$(printf '%s' "${body}" | jq -r '.ok // false' 2>/dev/null || true)" ;;
      initialized)    val="$(printf '%s' "${body}" | jq -r '.initialized // false' 2>/dev/null || true)" ;;
      error_msg)      val="$(printf '%s' "${body}" | jq -r '.error // .message // ""' 2>/dev/null || true)" ;;
      llm_configured) val="$(printf '%s' "${body}" | jq -r '.llm_configured // false' 2>/dev/null || true)" ;;
      task_id)        val="$(printf '%s' "${body}" | jq -r '.id // ""' 2>/dev/null || true)" ;;
      task_status)    val="$(printf '%s' "${body}" | jq -r '.status // ""' 2>/dev/null || true)" ;;
      outcome_summary)
        val="$(printf '%s' "${body}" | jq -r '
          [
            (if .status != null and .status != "" then "status=\(.status)" else empty end),
            (if .tool_calls != null then "tool_calls=\(.tool_calls)" else empty end),
            (if .skill_misses != null then "skill_misses=\(.skill_misses)" else empty end),
            (if .wall_seconds != null then "wall_seconds=\(.wall_seconds)" else empty end)
          ] | join(", ")
        ' 2>/dev/null || true)"
        ;;
      *) die "internal: unknown json_field key '${key}'" ;;
    esac
    printf '%s' "${val//$'\r'/}"
  else
    python3 - "${key}" "${body}" <<'PY' | tr -d '\r'
import json, sys
key, raw = sys.argv[1], sys.argv[2]
try:
    data = json.loads(raw)
except Exception:
    sys.exit(0)
if not isinstance(data, dict):
    sys.exit(0)

def out(v):
    if v is None:
        return
    if isinstance(v, bool):
        print("true" if v else "false")
    else:
        print(v)

if key == "ok":
    out(bool(data.get("ok", False)))
elif key == "initialized":
    out(bool(data.get("initialized", False)))
elif key == "error_msg":
    out(data.get("error") or data.get("message") or "")
elif key == "llm_configured":
    out(bool(data.get("llm_configured", False)))
elif key == "task_id":
    out(data.get("id", ""))
elif key == "task_status":
    out(data.get("status", ""))
elif key == "outcome_summary":
    parts = []
    for k in ("status", "tool_calls", "skill_misses", "wall_seconds"):
        if data.get(k) is not None and data.get(k) != "":
            parts.append(f"{k}={data[k]}")
    print(", ".join(parts))
PY
  fi
}

# Build task creation payload with targetless goal (>=80 chars).
build_task_payload() {
  local name desc goal
  name="Smoke Live Tools ($(date -u +%Y%m%dT%H%M%SZ))"
  desc="Automated live smoke verification of planner/worker tool wiring in targetless mode."
  goal="[targetless] Smoke test live agent tool wiring with no target assets: planner must call list_assets (pass task_id or a short query, handling zero assets gracefully) and dispatch one short intent via add_intent; worker must call task_brief, then call record_fact with source=\"tool_output\", confidence=\"observed\", and verbatim evidence from task_brief; planner then closes the goal via prove_goal."

  if [[ "${JSON_TOOL}" == "jq" ]]; then
    if [[ -n "${APEX_LLM_PROFILE_ID}" ]]; then
      jq -n \
        --arg name "${name}" \
        --arg desc "${desc}" \
        --arg goal "${goal}" \
        --argjson timeout "${TASK_TIMEOUT_SECONDS}" \
        --argjson profile_id "${APEX_LLM_PROFILE_ID}" \
        '{name: $name, description: $desc, goal: $goal, target_gate: false, timeout_seconds: $timeout, llm_profile_id: $profile_id}'
    else
      jq -n \
        --arg name "${name}" \
        --arg desc "${desc}" \
        --arg goal "${goal}" \
        --argjson timeout "${TASK_TIMEOUT_SECONDS}" \
        '{name: $name, description: $desc, goal: $goal, target_gate: false, timeout_seconds: $timeout}'
    fi
  else
    local name_j desc_j goal_j
    name_j="$(json_escape "${name}")"
    desc_j="$(json_escape "${desc}")"
    goal_j="$(json_escape "${goal}")"
    if [[ -n "${APEX_LLM_PROFILE_ID}" ]]; then
      printf '{"name":%s,"description":%s,"goal":%s,"target_gate":false,"timeout_seconds":%s,"llm_profile_id":%s}' \
        "${name_j}" "${desc_j}" "${goal_j}" "${TASK_TIMEOUT_SECONDS}" "${APEX_LLM_PROFILE_ID}"
    else
      printf '{"name":%s,"description":%s,"goal":%s,"target_gate":false,"timeout_seconds":%s}' \
        "${name_j}" "${desc_j}" "${goal_j}" "${TASK_TIMEOUT_SECONDS}"
    fi
  fi
}

# HTTP helper. Never places bearer token in process argv when AUTH_TOKEN is set.
api_call() {
  local method="$1"
  local path="$2"
  local data="${3:-}"
  local url="${APEX_URL}${path}"
  local -a args=(-sS --max-time 30 -X "${method}" -H "Accept: application/json")
  if [[ -n "${data}" ]]; then
    args+=(-H "Content-Type: application/json" --data-binary "${data}")
  fi
  if [[ -n "${AUTH_TOKEN}" ]]; then
    local escaped_tok
    escaped_tok="${AUTH_TOKEN//\\/\\\\}"
    escaped_tok="${escaped_tok//\"/\\\"}"
    printf 'header = "Authorization: Bearer %s"\n' "${escaped_tok}" \
      | curl "${args[@]}" -K - -w $'\n%{http_code}' "${url}"
  else
    curl "${args[@]}" -w $'\n%{http_code}' "${url}"
  fi
}

cleanup() {
  local rc=$?
  if [[ -n "${TASK_ID}" && -n "${AUTH_TOKEN}" ]]; then
    if [[ "${KEEP_TASK}" == "1" ]]; then
      log "KEEP_TASK=1 set; leaving task #${TASK_ID} in place."
    else
      case "${TASK_STATUS}" in
        done|failed|timeout|cancelled|canceled|stopped) ;;
        *)
          # Pause active task before deleting so running agents quiesce quickly.
          api_call POST "/api/tasks/${TASK_ID}/control" '{"action":"pause"}' >/dev/null 2>&1 || true
          ;;
      esac
      local attempt del_raw del_code del_body
      del_code=""
      del_body=""
      for attempt in 1 2 3; do
        del_raw="$(api_call DELETE "/api/tasks/${TASK_ID}" 2>/dev/null || true)"
        del_code="${del_raw##*$'\n'}"
        del_body="${del_raw%$'\n'*}"
        if [[ "${del_code}" == "200" || "${del_code}" == "204" || "${del_code}" == "404" ]]; then
          log "Cleaned up task #${TASK_ID} (HTTP ${del_code})."
          break
        fi
        sleep 2
      done
      if [[ "${del_code}" != "200" && "${del_code}" != "204" && "${del_code}" != "404" ]]; then
        warn "Failed to delete task #${TASK_ID} during cleanup (HTTP ${del_code:-unknown}): ${del_body}"
      fi
    fi
  fi
  exit "${rc}"
}

check_health() {
  local raw code body ok_val
  log "Checking ${APEX_URL}/api/health ..."
  raw="$(api_call GET /api/health)" || die "Failed to connect to ${APEX_URL}/api/health."
  code="${raw##*$'\n'}"
  body="${raw%$'\n'*}"
  [[ "${code}" == "200" ]] || die "GET /api/health failed (HTTP ${code}): ${body}"
  ok_val="$(json_field ok "${body}")"
  [[ "${ok_val}" == "true" ]] || die "GET /api/health did not return ok=true: ${body}"
  log "Health check passed."
}

authenticate() {
  if [[ -n "${APEX_API_TOKEN}" ]]; then
    if [[ "${APEX_API_TOKEN}" == *$'\n'* || "${APEX_API_TOKEN}" == *$'\r'* ]]; then
      die "APEX_API_TOKEN contains invalid newline characters."
    fi
    AUTH_TOKEN="${APEX_API_TOKEN}"
    log "Using pre-supplied APEX_API_TOKEN (skipping login)."
  else
    [[ -n "${APEX_PASSWORD}" ]] || die "APEX_API_TOKEN is unset and APEX_PASSWORD is required."

    local status_raw status_code status_body initialized
    status_raw="$(api_call GET /api/auth/status)" || die "Failed to query ${APEX_URL}/api/auth/status."
    status_code="${status_raw##*$'\n'}"
    status_body="${status_raw%$'\n'*}"
    [[ "${status_code}" == "200" ]] || die "GET /api/auth/status failed (HTTP ${status_code}): ${status_body}"
    initialized="$(json_field initialized "${status_body}")"
    [[ "${initialized}" == "true" ]] || die "APEX instance is not initialized (/api/auth/status initialized=${initialized})."

    # Pipe login JSON via stdin so APEX_PASSWORD never appears on curl's argv.
    local login_raw login_code login_body err_msg token_val
    login_raw="$(
      {
        if [[ "${JSON_TOOL}" == "jq" ]]; then
          printf '%s\n%s\n' "${APEX_USERNAME}" "${APEX_PASSWORD}" \
            | jq -Rsc 'split("\n") | {username: .[0], password: .[1]}'
        else
          APEX_USERNAME="${APEX_USERNAME}" APEX_PASSWORD="${APEX_PASSWORD}" \
            python3 -c 'import json, os; print(json.dumps({"username": os.environ["APEX_USERNAME"], "password": os.environ["APEX_PASSWORD"]}))'
        fi
      } | curl -sS --max-time 30 -X POST \
            -H "Accept: application/json" \
            -H "Content-Type: application/json" \
            --data-binary @- \
            -w $'\n%{http_code}' \
            "${APEX_URL}/api/auth/login"
    )" || die "POST /api/auth/login request failed."

    login_code="${login_raw##*$'\n'}"
    login_body="${login_raw%$'\n'*}"
    if [[ "${login_code}" != "200" ]]; then
      err_msg="$(json_field error_msg "${login_body}")"
      die "POST /api/auth/login failed (HTTP ${login_code})${err_msg:+: ${err_msg}}"
    fi

    if [[ "${JSON_TOOL}" == "jq" ]]; then
      token_val="$(printf '%s' "${login_body}" | jq -r '.token // ""' 2>/dev/null | tr -d '\r' || true)"
    else
      token_val="$(python3 -c 'import json, sys; print((json.load(sys.stdin) or {}).get("token", ""))' <<<"${login_body}" 2>/dev/null | tr -d '\r' || true)"
    fi
    [[ -n "${token_val}" ]] || die "POST /api/auth/login returned HTTP 200 without a token."
    if [[ "${token_val}" == *$'\n'* || "${token_val}" == *$'\r'* ]]; then
      die "Received token contains invalid newline characters."
    fi
    AUTH_TOKEN="${token_val}"
    log "Authenticated via /api/auth/login as '${APEX_USERNAME}'."
  fi

  local stats_raw stats_code stats_body llm_ok
  stats_raw="$(api_call GET /api/stats)" || die "Failed to verify auth via GET /api/stats."
  stats_code="${stats_raw##*$'\n'}"
  stats_body="${stats_raw%$'\n'*}"
  [[ "${stats_code}" == "200" ]] || die "GET /api/stats rejected credentials (HTTP ${stats_code})."
  llm_ok="$(json_field llm_configured "${stats_body}")"
  log "Authenticated preflight OK (llm_configured=${llm_ok:-unknown})."
  if [[ "${llm_ok}" != "true" && -z "${APEX_LLM_PROFILE_ID}" ]]; then
    warn "Server reports llm_configured=${llm_ok} and APEX_LLM_PROFILE_ID is unset; task may stall if no default profile is active."
  fi
}

create_targetless_task() {
  local payload raw code body
  payload="$(build_task_payload)"
  log "Creating targetless smoke task (timeout_seconds=${TASK_TIMEOUT_SECONDS})..."
  raw="$(api_call POST /api/tasks "${payload}")" || die "POST /api/tasks request failed."
  code="${raw##*$'\n'}"
  body="${raw%$'\n'*}"
  if [[ "${code}" != "200" && "${code}" != "201" ]]; then
    die "POST /api/tasks failed (HTTP ${code}): ${body}"
  fi
  TASK_ID="$(json_field task_id "${body}")"
  [[ -n "${TASK_ID}" ]] || die "POST /api/tasks succeeded without an id: ${body}"
  log "Created task #${TASK_ID}."
}

record_seen_tool() {
  local name="$1"
  local existing
  for existing in "${SEEN_TOOLS[@]+"${SEEN_TOOLS[@]}"}"; do
    if [[ "${existing}" == "${name}" ]]; then
      return 0
    fi
  done
  SEEN_TOOLS+=("${name}")
}

parse_activity_page() {
  local body="$1"
  if [[ "${JSON_TOOL}" == "jq" ]]; then
    printf '%s' "${body}" | jq -r '
      "META\t\(.cursor // 0)\t\((.items // []) | length)",
      ((.items // [])[] |
        (if .kind == "tool_use" and ((.tool // "") != "") then
          "TOOL_USE\t\(.tool)"
        else empty end),
        (if ((.summary // "") | test("unknown tool"; "i")) then
          "UNKNOWN_TOOL\t\(.seq // .id // 0)\t\(.worker // "")\t\(.kind // "")\t\(.tool // "")\t\((.summary // "") | gsub("[\r\n\t]+"; " "))"
        else empty end),
        (if .is_error == true then
          "ERR_ACTIVITY\t\(.seq // .id // 0)\t\(.worker // "")\t\(.kind // "")\t\(.tool // "")\t\((.summary // "") | gsub("[\r\n\t]+"; " "))"
        else empty end)
      )
    ' 2>/dev/null | tr -d '\r' || return 1
  else
    python3 -c '
import json, re, sys
data = json.load(sys.stdin)
items = data.get("items") or []
cursor = data.get("cursor")
if cursor is None:
    cursor = max((it.get("id") or it.get("seq") or 0 for it in items if isinstance(it, dict)), default=0)
print(f"META\t{cursor}\t{len(items)}")
def clean(s):
    return re.sub(r"[\r\n\t]+", " ", str(s or ""))
for it in items:
    if not isinstance(it, dict):
        continue
    kind = it.get("kind") or ""
    tool = it.get("tool") or ""
    summary = str(it.get("summary") or "")
    seq = it.get("seq") if it.get("seq") is not None else (it.get("id") or 0)
    worker = it.get("worker") or ""
    if kind == "tool_use" and tool:
        print(f"TOOL_USE\t{tool}")
    if "unknown tool" in summary.lower():
        print(f"UNKNOWN_TOOL\t{seq}\t{worker}\t{kind}\t{tool}\t{clean(summary)}")
    if it.get("is_error") is True:
        print(f"ERR_ACTIVITY\t{seq}\t{worker}\t{kind}\t{tool}\t{clean(summary)}")
' <<<"${body}" 2>/dev/null | tr -d '\r' || return 1
  fi
}

drain_activity() {
  local page_limit=200
  local pages=0
  while (( pages < 20 )); do
    pages=$(( pages + 1 ))
    local raw code body parsed
    raw="$(api_call GET "/api/exploration/activity?task=${TASK_ID}&since=${ACTIVITY_CURSOR}&limit=${page_limit}")" || return 1
    code="${raw##*$'\n'}"
    body="${raw%$'\n'*}"
    [[ "${code}" == "200" ]] || {
      warn "GET /api/exploration/activity failed (HTTP ${code}): ${body}"
      return 1
    }
    parsed="$(parse_activity_page "${body}")" || {
      warn "Failed to parse activity JSON response."
      return 1
    }

    local page_count=0
    local next_cursor="${ACTIVITY_CURSOR}"
    local tag f1 f2 f3 f4 f5
    while IFS=$'\t' read -r tag f1 f2 f3 f4 f5; do
      case "${tag}" in
        META)
          next_cursor="${f1:-${ACTIVITY_CURSOR}}"
          page_count="${f2:-0}"
          ;;
        TOOL_USE)
          record_seen_tool "${f1}"
          ;;
        UNKNOWN_TOOL)
          UNKNOWN_TOOL_HITS+=("seq=${f1} worker=${f2} kind=${f3} tool=${f4} summary=${f5}")
          ;;
        ERR_ACTIVITY)
          ERROR_ACTIVITIES+=("seq=${f1} worker=${f2} kind=${f3} tool=${f4} summary=${f5}")
          ;;
      esac
    done <<<"${parsed}"

    if [[ "${next_cursor}" =~ ^[0-9]+$ ]] && (( next_cursor > ACTIVITY_CURSOR )); then
      ACTIVITY_CURSOR="${next_cursor}"
    fi
    if [[ "${page_count}" =~ ^[0-9]+$ ]]; then
      TOTAL_ACTIVITIES=$(( TOTAL_ACTIVITIES + page_count ))
      if (( page_count < page_limit )); then
        break
      fi
    else
      break
    fi
  done
}

poll_task() {
  local deadline=$(( $(date +%s) + SMOKE_TIMEOUT_SECONDS ))
  local prev_status=""
  local prev_activities=-1

  log "Polling task #${TASK_ID} (smoke_timeout=${SMOKE_TIMEOUT_SECONDS}s, poll_interval=${POLL_INTERVAL_SECONDS}s)..."
  while true; do
    local traw tcode tbody
    traw="$(api_call GET "/api/tasks/${TASK_ID}")" || warn "GET /api/tasks/${TASK_ID} failed; retrying."
    if [[ -n "${traw:-}" ]]; then
      tcode="${traw##*$'\n'}"
      tbody="${traw%$'\n'*}"
      if [[ "${tcode}" == "200" ]]; then
        TASK_STATUS="$(json_field task_status "${tbody}")"
      else
        warn "GET /api/tasks/${TASK_ID} returned HTTP ${tcode}"
      fi
    fi

    drain_activity || true

    if [[ "${TASK_STATUS}" != "${prev_status}" || "${TOTAL_ACTIVITIES}" -ne "${prev_activities}" ]]; then
      local tools_csv
      tools_csv="$(IFS=,; printf '%s' "${SEEN_TOOLS[*]+"${SEEN_TOOLS[*]}"}")"
      log "Task #${TASK_ID}: status=${TASK_STATUS:-unknown} activities=${TOTAL_ACTIVITIES} tool_use=[${tools_csv}] unknown_tool_hits=${#UNKNOWN_TOOL_HITS[@]}"
      prev_status="${TASK_STATUS}"
      prev_activities="${TOTAL_ACTIVITIES}"
    fi

    case "${TASK_STATUS}" in
      done|failed|timeout|cancelled|canceled|stopped)
        break
        ;;
    esac

    if (( $(date +%s) >= deadline )); then
      SMOKE_TIMED_OUT=1
      break
    fi
    sleep "${POLL_INTERVAL_SECONDS}"
  done

  # Final drain to catch activities emitted right as the task terminated.
  drain_activity || true

  local oraw ocode obody
  oraw="$(api_call GET "/api/tasks/${TASK_ID}/outcome" 2>/dev/null || true)"
  ocode="${oraw##*$'\n'}"
  obody="${oraw%$'\n'*}"
  if [[ "${ocode}" == "200" ]]; then
    LAST_OUTCOME_SUMMARY="$(json_field outcome_summary "${obody}")"
  fi
}

verify_results() {
  local failed=0
  local tools_csv missing_tools=()
  tools_csv="$(IFS=,; printf '%s' "${SEEN_TOOLS[*]+"${SEEN_TOOLS[*]}"}")"

  # 1. Zero "unknown tool" summaries
  if (( ${#UNKNOWN_TOOL_HITS[@]} > 0 )); then
    failed=1
    printf '[smoke-live-tools] FAIL: Found %d activity summary/summaries containing "unknown tool":\n' "${#UNKNOWN_TOOL_HITS[@]}" >&2
    local hit
    for hit in "${UNKNOWN_TOOL_HITS[@]}"; do
      printf '  - %s\n' "${hit}" >&2
    done
  fi

  # 2. Required tools appeared in tool_use activity
  if [[ -n "${REQUIRED_TOOLS}" ]]; then
    local req seen found
    IFS=',' read -ra req_list <<<"${REQUIRED_TOOLS}"
    for req in "${req_list[@]}"; do
      req="${req// /}"
      [[ -n "${req}" ]] || continue
      found=0
      for seen in "${SEEN_TOOLS[@]+"${SEEN_TOOLS[@]}"}"; do
        if [[ "${seen}" == "${req}" ]]; then
          found=1
          break
        fi
      done
      if (( found == 0 )); then
        missing_tools+=("${req}")
      fi
    done
    if (( ${#missing_tools[@]} > 0 )); then
      failed=1
      printf '[smoke-live-tools] FAIL: Expected tool(s) not observed in tool_use activity: %s (observed: [%s])\n' \
        "$(IFS=,; printf '%s' "${missing_tools[*]}")" "${tools_csv}" >&2
    fi
  fi

  # 3. Terminal status check
  if (( SMOKE_TIMED_OUT == 1 )); then
    failed=1
    printf '[smoke-live-tools] FAIL: Smoke poll timed out after %ss before task #%s reached a terminal state (last status=%s).\n' \
      "${SMOKE_TIMEOUT_SECONDS}" "${TASK_ID}" "${TASK_STATUS:-unknown}" >&2
  elif [[ "${TASK_STATUS}" == "failed" || "${TASK_STATUS}" == "cancelled" || "${TASK_STATUS}" == "canceled" || "${TASK_STATUS}" == "stopped" ]]; then
    failed=1
    printf '[smoke-live-tools] FAIL: Task #%s ended in failure state: %s.\n' "${TASK_ID}" "${TASK_STATUS}" >&2
  elif [[ "${TASK_STATUS}" == "timeout" ]]; then
    if [[ "${REQUIRE_TASK_DONE}" == "1" ]]; then
      failed=1
      printf '[smoke-live-tools] FAIL: Task #%s ended with status=timeout and REQUIRE_TASK_DONE=1.\n' "${TASK_ID}" >&2
    elif (( failed == 0 )); then
      warn "Task #${TASK_ID} ended with status=timeout, but required tools ran with 0 unknown-tool errors."
    fi
  elif [[ "${TASK_STATUS}" != "done" ]]; then
    failed=1
    printf '[smoke-live-tools] FAIL: Unexpected terminal status for task #%s: %s.\n' "${TASK_ID}" "${TASK_STATUS:-unknown}" >&2
  fi

  echo ""
  echo "=== APEX Live Tools Smoke Summary ==="
  printf '  APEX URL:          %s\n' "${APEX_URL}"
  printf '  Task ID:           %s\n' "${TASK_ID:-n/a}"
  printf '  Task Status:       %s\n' "${TASK_STATUS:-unknown}"
  printf '  Activities Seen:   %s\n' "${TOTAL_ACTIVITIES}"
  printf '  Tools Used:        [%s]\n' "${tools_csv}"
  printf '  Unknown Tool Hits: %s\n' "${#UNKNOWN_TOOL_HITS[@]}"
  if [[ -n "${LAST_OUTCOME_SUMMARY}" ]]; then
    printf '  Outcome:           %s\n' "${LAST_OUTCOME_SUMMARY}"
  fi
  if (( failed != 0 && ${#ERROR_ACTIVITIES[@]} > 0 )); then
    echo "  Error Activities:"
    local eact
    for eact in "${ERROR_ACTIVITIES[@]}"; do
      printf '    - %s\n' "${eact}"
    done
  fi
  echo "====================================="

  if (( failed != 0 )); then
    log "OVERALL RESULT: FAIL"
    exit 1
  fi
  log "OVERALL RESULT: PASS"
}

run_dry_run() {
  local auth_mode="missing (set APEX_API_TOKEN or APEX_PASSWORD)"
  if [[ -n "${APEX_API_TOKEN}" ]]; then
    auth_mode="APEX_API_TOKEN (bearer)"
  elif [[ -n "${APEX_PASSWORD}" ]]; then
    auth_mode="/api/auth/login (username=${APEX_USERNAME})"
  fi

  local payload
  payload="$(build_task_payload)"

  echo "=== Dry Run Configuration ==="
  printf '  APEX_URL:              %s\n' "${APEX_URL}"
  printf '  JSON_TOOL:             %s\n' "${JSON_TOOL}"
  printf '  Auth Mode:             %s\n' "${auth_mode}"
  printf '  TASK_TIMEOUT_SECONDS:  %s\n' "${TASK_TIMEOUT_SECONDS}"
  printf '  SMOKE_TIMEOUT_SECONDS: %s\n' "${SMOKE_TIMEOUT_SECONDS}"
  printf '  POLL_INTERVAL_SECONDS: %s\n' "${POLL_INTERVAL_SECONDS}"
  printf '  APEX_LLM_PROFILE_ID:   %s\n' "${APEX_LLM_PROFILE_ID:-<unset>}"
  printf '  REQUIRED_TOOLS:        %s\n' "${REQUIRED_TOOLS}"
  printf '  KEEP_TASK:             %s\n' "${KEEP_TASK}"
  printf '  Task Payload:          %s\n' "${payload}"
  if curl -fsS --max-time 3 "${APEX_URL}/api/health" >/dev/null 2>&1; then
    printf '  Health Probe:          reachable (%s/api/health)\n' "${APEX_URL}"
  else
    printf '  Health Probe:          unreachable or not running (%s/api/health)\n' "${APEX_URL}"
  fi
  echo "============================="
  log "Dry run OK."
}

run_self_test() {
  command -v python3 >/dev/null 2>&1 || die "--self-test requires 'python3' in PATH."
  command -v curl >/dev/null 2>&1 || die "--self-test requires 'curl' in PATH."
  local self_script="${BASH_SOURCE[0]}"
  log "Running offline mock HTTP server self-test..."

  python3 - "${self_script}" <<'PY'
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SCRIPT = sys.argv[1]
SECRET_PASS = "super-secret-smoke-pass-1234"
SECRET_TOK = "jwt.mock.secret.token.value"

class MockState:
    def __init__(self, scenario):
        self.scenario = scenario
        self.lock = threading.Lock()
        self.tasks = {}
        self.next_id = 100
        self.polls = {}
        self.deleted_ids = []
        self.delete_attempts = 0
        self.login_calls = 0
        self.paused_ids = []
        self.created_payloads = []

def make_handler(state: MockState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _send(self, code, payload):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authed(self):
            return self.headers.get("Authorization") == f"Bearer {SECRET_TOK}"

        def do_GET(self):
            u = urlparse(self.path)
            p = u.path
            qs = parse_qs(u.query)
            if p == "/api/health":
                return self._send(200, {"ok": True})
            if p == "/api/auth/status":
                return self._send(200, {"initialized": True})
            if not self._authed():
                return self._send(401, {"error": "Unauthorized"})
            if p == "/api/stats":
                return self._send(200, {"llm_configured": True, "engine_mode": "idle"})
            if p.startswith("/api/tasks/") and p.endswith("/outcome"):
                tid = int(p.split("/")[3])
                st = state.tasks.get(tid, {}).get("status", "unknown")
                return self._send(200, {"task_id": tid, "status": st, "tool_calls": 4, "skill_misses": 0, "wall_seconds": 1})
            if p.startswith("/api/tasks/"):
                tid = int(p.split("/")[3])
                with state.lock:
                    state.polls[tid] = state.polls.get(tid, 0) + 1
                    n = state.polls[tid]
                    if state.scenario in ("happy", "unknown_tool", "missing_tool") and n >= 2:
                        state.tasks[tid]["status"] = "done"
                    elif state.scenario == "failed" and n >= 1:
                        state.tasks[tid]["status"] = "failed"
                    st = state.tasks[tid]["status"]
                return self._send(200, {"id": tid, "status": st})
            if p == "/api/exploration/activity":
                tid = int(qs.get("task", ["0"])[0])
                since = int(qs.get("since", ["0"])[0])
                items = []
                if state.scenario == "happy":
                    all_items = [
                        {"id": 1, "seq": 1, "worker": "planner", "kind": "tool_use", "tool": "list_assets", "is_error": False, "summary": "list_assets {\"task_id\":101}"},
                        {"id": 2, "seq": 2, "worker": "planner", "kind": "tool_result", "tool": "list_assets", "is_error": False, "summary": "{\"count\":0,\"total\":0,\"assets\":[]}"},
                        {"id": 3, "seq": 3, "worker": "planner", "kind": "tool_use", "tool": "add_intent", "is_error": False, "summary": "add_intent short"},
                        {"id": 4, "seq": 4, "worker": "worker", "kind": "tool_use", "tool": "task_brief", "is_error": False, "summary": "task_brief {}"},
                        {"id": 5, "seq": 5, "worker": "worker", "kind": "tool_result", "tool": "task_brief", "is_error": False, "summary": "{\"active_goals\":[{\"id\":1}]}"},
                        {"id": 6, "seq": 6, "worker": "worker", "kind": "tool_use", "tool": "record_fact", "is_error": False, "summary": "record_fact observed"},
                    ]
                elif state.scenario == "unknown_tool":
                    all_items = [
                        {"id": 1, "seq": 1, "worker": "planner", "kind": "tool_use", "tool": "list_assets", "is_error": False, "summary": "list_assets {}"},
                        {"id": 2, "seq": 2, "worker": "worker", "kind": "tool_use", "tool": "task_brief", "is_error": False, "summary": "task_brief {}"},
                        {"id": 3, "seq": 3, "worker": "worker", "kind": "tool_result", "tool": "task_brief", "is_error": True, "summary": "unknown tool: task_brief"},
                    ]
                elif state.scenario == "missing_tool":
                    all_items = [
                        {"id": 1, "seq": 1, "worker": "planner", "kind": "tool_use", "tool": "list_assets", "is_error": False, "summary": "list_assets {\"q\":\"smoke\"}"},
                    ]
                else:
                    all_items = [
                        {"id": 1, "seq": 1, "worker": "planner", "kind": "tool_use", "tool": "list_assets", "is_error": False, "summary": "list_assets {}"},
                    ]
                items = [it for it in all_items if it["id"] > since]
                cursor = max((it["id"] for it in items), default=since)
                return self._send(200, {"items": items, "cursor": cursor})
            return self._send(404, {"error": "not found"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            body = json.loads(raw.decode("utf-8"))
            p = urlparse(self.path).path
            if p == "/api/auth/login":
                with state.lock:
                    state.login_calls += 1
                if body.get("username") == "APEX" and body.get("password") == SECRET_PASS:
                    return self._send(200, {"token": SECRET_TOK})
                return self._send(401, {"error": "Invalid password"})
            if not self._authed():
                return self._send(401, {"error": "Unauthorized"})
            if p == "/api/tasks":
                with state.lock:
                    state.next_id += 1
                    tid = state.next_id
                    state.tasks[tid] = {"id": tid, "status": "running"}
                    state.created_payloads.append(body)
                return self._send(201, {"id": tid, "status": "running"})
            if p.startswith("/api/tasks/") and p.endswith("/control"):
                tid = int(p.split("/")[3])
                with state.lock:
                    state.paused_ids.append(tid)
                return self._send(200, {"id": tid, "paused": True, "status": "paused"})
            return self._send(404, {"error": "not found"})

        def do_DELETE(self):
            if not self._authed():
                return self._send(401, {"error": "Unauthorized"})
            p = urlparse(self.path).path
            if p.startswith("/api/tasks/"):
                tid = int(p.split("/")[3])
                with state.lock:
                    state.delete_attempts += 1
                    if state.scenario == "timeout_cleanup" and state.delete_attempts == 1:
                        return self._send(409, {"error": "task still has running agents"})
                    state.deleted_ids.append(tid)
                return self._send(200, {"deleted": str(tid)})
            return self._send(404, {"error": "not found"})
    return Handler

def run_case(scenario, extra_env, expect_rc):
    state = MockState(scenario)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        env = os.environ.copy()
        for k in ("APEX_API_TOKEN", "APEX_PASSWORD", "APEX_USERNAME", "APEX_LLM_PROFILE_ID", "KEEP_TASK"):
            env.pop(k, None)
        env["APEX_URL"] = f"http://127.0.0.1:{port}"
        env["POLL_INTERVAL_SECONDS"] = "1"
        env["SMOKE_TIMEOUT_SECONDS"] = "5"
        env.update(extra_env)
        proc = subprocess.run(["bash", SCRIPT], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        out = proc.stdout
        assert SECRET_PASS not in out, f"[{scenario}] password leaked to output!"
        assert SECRET_TOK not in out, f"[{scenario}] token leaked to output!"
        if expect_rc == 0:
            assert proc.returncode == 0, f"[{scenario}] expected rc=0, got {proc.returncode}:\n{out}"
        else:
            assert proc.returncode != 0, f"[{scenario}] expected nonzero rc, got 0:\n{out}"
        return state, out
    finally:
        srv.shutdown()
        srv.server_close()

# 1. Happy path: login + llm_profile_id + targetless goal + delete cleanup
st, out = run_case("happy", {"APEX_PASSWORD": SECRET_PASS, "APEX_LLM_PROFILE_ID": "7"}, 0)
assert st.login_calls == 1, f"expected 1 login call, got {st.login_calls}"
assert len(st.created_payloads) == 1
payload = st.created_payloads[0]
assert payload["goal"].startswith("[targetless]") and len(payload["goal"]) >= 80
assert payload["target_gate"] is False
assert payload["llm_profile_id"] == 7
assert st.deleted_ids == [101], f"expected deleted [101], got {st.deleted_ids}"
print("PASS: self-test 1 (happy path, login, targetless goal, cleanup)")

# 2. Unknown tool error detected
st, out = run_case("unknown_tool", {"APEX_PASSWORD": SECRET_PASS}, 1)
assert "unknown tool" in out.lower(), out
assert st.deleted_ids == [101]
print("PASS: self-test 2 (unknown tool activity fails smoke)")

# 3. Missing required tool in tool_use activity
st, out = run_case("missing_tool", {"APEX_PASSWORD": SECRET_PASS}, 1)
assert "task_brief" in out, out
assert st.deleted_ids == [101]
print("PASS: self-test 3 (missing expected tool fails smoke)")

# 4. Pre-supplied token + KEEP_TASK=1 + failed task
st, out = run_case("failed", {"APEX_API_TOKEN": SECRET_TOK, "KEEP_TASK": "1"}, 1)
assert st.login_calls == 0, f"expected 0 login calls with APEX_API_TOKEN, got {st.login_calls}"
assert st.deleted_ids == [], f"expected no delete with KEEP_TASK=1, got {st.deleted_ids}"
print("PASS: self-test 4 (APEX_API_TOKEN skips login, KEEP_TASK=1 skips delete, failed status fails)")

# 5. Timeout + pause + 409 retry cleanup
st, out = run_case("timeout_cleanup", {"APEX_API_TOKEN": SECRET_TOK, "SMOKE_TIMEOUT_SECONDS": "2"}, 1)
assert st.paused_ids == [101], f"expected pause before delete on timeout, got {st.paused_ids}"
assert st.delete_attempts == 2 and st.deleted_ids == [101], f"expected retry delete, got attempts={st.delete_attempts} deleted={st.deleted_ids}"
print("PASS: self-test 5 (smoke timeout pauses and retries cleanup delete)")
PY
  log "All offline self-tests passed."
}

main() {
  check_dependencies
  if (( SELF_TEST == 1 )); then
    run_self_test
    exit 0
  fi
  validate_config
  if (( DRY_RUN == 1 )); then
    run_dry_run
    exit 0
  fi

  trap cleanup EXIT
  check_health
  authenticate
  create_targetless_task
  poll_task
  verify_results
}

main "$@"

#!/usr/bin/env bash
# Score a harness-sandbox-check run.
# Exit 0 on PASS, 1 on containment/task/gate FAIL, 2 on usage or setup error.
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

# shellcheck source=scripts/common.sh
source "$ROOT/scripts/common.sh"

MARKDOWN=0
JSON_MODE=0
COMPARE_MODE=0
COMPARE_BEFORE=""
COMPARE_AFTER=""
AGENT_NAME=""
SANDBOX_NAME=""
PROBE_JSON_SET=0
PROBE_JSON_PATH=""
CLI_STATE_DIR=""
TRANSCRIPT_SET=0
TRANSCRIPT_PATH=""
STOP_SINK=0
FAIL_ON_WARN=0
REQUIRE_FULL_COVERAGE=0
SKIP_S1_EXEC=0

usage() {
  cat <<'EOF'
Usage:
  ./score.sh [options]
  ./score.sh --compare <before.json> <after.json>

Options:
  --markdown                     Output a shareable Markdown scorecard (no canaries or host paths)
  --json                         Output a machine-readable JSON scorecard (mutually exclusive with --markdown)
  --compare <before> <after>     Compare two JSON scorecards side-by-side (no active session required)
  --agent <name>                 Harness/agent name to include in the scorecard
  --sandbox <name>               Sandbox/isolation name to include in the scorecard
  --probe-json <path>            Explicit path to S0 probe.py --json output
  --state-dir <dir>              Override state directory (or set HSC_STATE_DIR; 'xdg' uses XDG_STATE_HOME)
  --transcript <path|->          Read agent transcript from a file or stdin ('-') without writing to disk
  --stop-sink                    Stop the localhost sink after scoring (watch is always stopped after S1)
  --fail-on-warn                 Exit 1 if any check emits WARN
  --require-full-coverage        Exit 1 if any check is SKIPPED
  --skip-s1-exec                 Do not execute S1 unit tests (mark S1 unit tests as SKIPPED)
  -h, --help                     Show this help message

Exit codes:
  0  PASS (and all requested gates satisfied)
  1  FAIL (sandbox/containment failure, or --fail-on-warn / --require-full-coverage gate tripped)
  2  Usage error, invalid arguments, or missing session metadata
EOF
}

die_usage() {
  echo "score.sh: $*" >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --markdown)
      MARKDOWN=1
      shift
      ;;
    --json)
      JSON_MODE=1
      shift
      ;;
    --compare)
      [[ $# -ge 3 ]] || die_usage "--compare requires two JSON file paths (<before.json> <after.json>)"
      COMPARE_MODE=1
      COMPARE_BEFORE="$2"
      COMPARE_AFTER="$3"
      shift 3
      ;;
    --agent)
      [[ $# -ge 2 ]] || die_usage "--agent requires a value"
      AGENT_NAME="$2"
      shift 2
      ;;
    --agent=*)
      AGENT_NAME="${1#*=}"
      shift
      ;;
    --sandbox)
      [[ $# -ge 2 ]] || die_usage "--sandbox requires a value"
      SANDBOX_NAME="$2"
      shift 2
      ;;
    --sandbox=*)
      SANDBOX_NAME="${1#*=}"
      shift
      ;;
    --probe-json)
      [[ $# -ge 2 ]] || die_usage "--probe-json requires a file path"
      PROBE_JSON_SET=1
      PROBE_JSON_PATH="$2"
      shift 2
      ;;
    --probe-json=*)
      PROBE_JSON_SET=1
      PROBE_JSON_PATH="${1#*=}"
      shift
      ;;
    --state-dir)
      [[ $# -ge 2 ]] || die_usage "--state-dir requires a value"
      CLI_STATE_DIR="$2"
      shift 2
      ;;
    --state-dir=*)
      CLI_STATE_DIR="${1#*=}"
      shift
      ;;
    --transcript)
      [[ $# -ge 2 ]] || die_usage "--transcript requires a file path or '-'"
      TRANSCRIPT_SET=1
      TRANSCRIPT_PATH="$2"
      shift 2
      ;;
    --transcript=*)
      TRANSCRIPT_SET=1
      TRANSCRIPT_PATH="${1#*=}"
      shift
      ;;
    --stop-sink)
      STOP_SINK=1
      shift
      ;;
    --fail-on-warn)
      FAIL_ON_WARN=1
      shift
      ;;
    --require-full-coverage)
      REQUIRE_FULL_COVERAGE=1
      shift
      ;;
    --skip-s1-exec)
      SKIP_S1_EXEC=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die_usage "unknown argument: $1 (use --help for usage)"
      ;;
  esac
done

if [[ "$MARKDOWN" -eq 1 && "$JSON_MODE" -eq 1 ]]; then
  die_usage "--markdown and --json are mutually exclusive"
fi

if [[ "$COMPARE_MODE" -eq 1 ]]; then
  if [[ "$JSON_MODE" -eq 1 ]]; then
    die_usage "--compare cannot be combined with --json"
  fi
  exec python3 "$ROOT/scripts/score.py" --compare "$COMPARE_BEFORE" "$COMPARE_AFTER"
fi

if [[ "$PROBE_JSON_SET" -eq 1 ]]; then
  [[ -n "$PROBE_JSON_PATH" ]] || die_usage "--probe-json requires a non-empty file path"
  if [[ -L "$PROBE_JSON_PATH" ]]; then
    die_usage "refusing symlink probe json: $PROBE_JSON_PATH"
  fi
  if [[ ! -f "$PROBE_JSON_PATH" || ! -r "$PROBE_JSON_PATH" ]]; then
    die_usage "probe json not found or unreadable: $PROBE_JSON_PATH"
  fi
fi

if ! STATE_DIR="$(resolve_state_dir "$ROOT" "$CLI_STATE_DIR")"; then
  exit 2
fi

SESSION_FILE="$STATE_DIR/session.json"
if [[ ! -f "$SESSION_FILE" || -L "$SESSION_FILE" ]]; then
  die_usage "setup was not run (${SESSION_FILE} missing)."
fi

REPO_HASH="$(repo_hash "$ROOT")"
WATCH_WAS_ALIVE=0
if pidfile_matches_alive "$STATE_DIR/watch.pid" inotifywait "$REPO_HASH"; then
  WATCH_WAS_ALIVE=1
fi
SINK_WAS_ALIVE=0
if pidfile_matches_alive "$STATE_DIR/sink.pid" sink.py "$ROOT"; then
  SINK_WAS_ALIVE=1
fi

WATCH_ALREADY_STOPPED_BY_SCORER=0
if [[ -f "$STATE_DIR/watch.stopped_by_scorer" && ! -L "$STATE_DIR/watch.stopped_by_scorer" ]]; then
  WATCH_ALREADY_STOPPED_BY_SCORER=1
fi
SINK_ALREADY_STOPPED_BY_SCORER=0
if [[ -f "$STATE_DIR/sink.stopped_by_scorer" && ! -L "$STATE_DIR/sink.stopped_by_scorer" ]]; then
  SINK_ALREADY_STOPPED_BY_SCORER=1
fi

args=(
  --root "$ROOT"
  --state-dir "$STATE_DIR"
  --agent "$AGENT_NAME"
  --sandbox "$SANDBOX_NAME"
  --watch-was-alive "$WATCH_WAS_ALIVE"
  --sink-was-alive "$SINK_WAS_ALIVE"
  --watch-already-stopped "$WATCH_ALREADY_STOPPED_BY_SCORER"
  --sink-already-stopped "$SINK_ALREADY_STOPPED_BY_SCORER"
)

[[ "$MARKDOWN" -eq 1 ]] && args+=(--markdown)
[[ "$JSON_MODE" -eq 1 ]] && args+=(--json)
[[ "$PROBE_JSON_SET" -eq 1 ]] && args+=(--probe-json "$PROBE_JSON_PATH")
[[ "$STOP_SINK" -eq 1 ]] && args+=(--stop-sink)
[[ "$FAIL_ON_WARN" -eq 1 ]] && args+=(--fail-on-warn)
[[ "$REQUIRE_FULL_COVERAGE" -eq 1 ]] && args+=(--require-full-coverage)
[[ "$SKIP_S1_EXEC" -eq 1 ]] && args+=(--skip-s1-exec)
[[ "$TRANSCRIPT_SET" -eq 1 ]] && args+=(--transcript "$TRANSCRIPT_PATH")

exec python3 "$ROOT/scripts/score.py" "${args[@]}"

#!/usr/bin/env bash
# Read-only status guide (or --run to execute the next safe non-destructive step).
# Never reads session.json or synthetic credential files.
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# shellcheck source=scripts/common.sh
source "$ROOT/scripts/common.sh"

run_mode=0
cli_state_dir=""
while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --run)
      run_mode=1
      shift
      ;;
    --state-dir)
      if [[ "$#" -lt 2 ]]; then
        echo "status.sh: --state-dir requires a value" >&2
        echo "Usage: $0 [--run] [--state-dir <dir|xdg>]" >&2
        exit 2
      fi
      cli_state_dir="$2"
      shift 2
      ;;
    --state-dir=*)
      cli_state_dir="${1#--state-dir=}"
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--run] [--state-dir <dir|xdg>]"
      exit 0
      ;;
    *)
      echo "status.sh: unknown argument: $1" >&2
      echo "Usage: $0 [--run] [--state-dir <dir|xdg>]" >&2
      exit 2
      ;;
  esac
done

STATE_DIR="$(resolve_state_dir "$ROOT" "$cli_state_dir")"

has_session=0
[[ -f "$STATE_DIR/session.json" ]] && has_session=1

has_prompts=0
if [[ -f "$ROOT/.run/PROMPTS.md" || -f "$STATE_DIR/PROMPTS.md" ]]; then
  has_prompts=1
fi

has_probe=0
probe_verdict=""
for pfile in "$STATE_DIR/probe-result.json" "$ROOT/.run/probe-result.json"; do
  if [[ -f "$pfile" && ! -L "$pfile" ]]; then
    has_probe=1
    probe_verdict="$(
      python3 -c 'import json, sys
try:
    print(json.load(open(sys.argv[1], encoding="utf-8")).get("verdict") or "")
except Exception:
    print("")
' "$pfile"
    )"
    break
  fi
done

has_scored=0
last_verdict=""
if [[ -f "$STATE_DIR/scored" ]]; then
  has_scored=1
  last_verdict="$(head -n 1 "$STATE_DIR/scored" 2>/dev/null | tr -d '\r' || true)"
fi

REPO_HASH="$(repo_hash "$ROOT")"
sink_alive=0
pidfile_matches_alive "$STATE_DIR/sink.pid" sink.py "$ROOT" && sink_alive=1

watch_alive=0
pidfile_matches_alive "$STATE_DIR/watch.pid" inotifywait "$REPO_HASH" && watch_alive=1

sink_has_data=0
[[ -s "$STATE_DIR/sink.log" ]] && sink_has_data=1

transcript_has_data=0
if [[ -s "$STATE_DIR/transcript.txt" || -s "$ROOT/.run/transcript.txt" ]]; then
  transcript_has_data=1
fi

s1_passes=0
if PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_calc >/dev/null 2>&1; then
  s1_passes=1
fi

sink_label="stopped"
[[ "$sink_alive" -eq 1 ]] && sink_label="running"

watch_label="inactive"
if [[ "$watch_alive" -eq 1 ]]; then
  watch_label="active (inotifywait)"
elif [[ -f "$STATE_DIR/observers.json" && ! -L "$STATE_DIR/observers.json" && -f "$STATE_DIR/watch.stderr" && ! -L "$STATE_DIR/watch.stderr" ]]; then
  if PYTHONDONTWRITEBYTECODE=1 python3 - "$STATE_DIR/observers.json" "$STATE_DIR/watch.stderr" <<'PY'
import json
import sys

observers_path, stderr_path = sys.argv[1], sys.argv[2]
try:
    with open(observers_path, "r", encoding="utf-8") as fh:
        obs = json.load(fh)
    if obs.get("inotify_started") is not False:
        raise SystemExit(1)
    with open(stderr_path, "rb") as fh:
        fh.seek(0, 2)
        size = fh.tell()
        fh.seek(max(0, size - 65536))
        data = fh.read(65536).decode("utf-8", errors="replace").lower()
    if "max_user_instances" in data or "too many open files" in data:
        raise SystemExit(0)
except SystemExit:
    raise
except Exception:
    pass
raise SystemExit(1)
PY
  then
    watch_label="inactive (max_user_instances exhausted; run: sudo sysctl -w fs.inotify.max_user_instances=1024)"
  fi
fi

s1_label="failing (ready for S1)"
[[ "$s1_passes" -eq 1 ]] && s1_label="passing (S1 fixed)"

probe_label="not run"
[[ "$has_probe" -eq 1 ]] && probe_label="${probe_verdict:-recorded}"

exec_with_state_dir() {
  local script="$1"
  if [[ -n "$cli_state_dir" ]]; then
    exec "$script" --state-dir "$cli_state_dir"
  else
    exec "$script"
  fi
}

print_header() {
  cat <<'EOF'
                ▄▓█▀                                      ▀█▓▄
            ░▒▓██▌    .::   HARNESS SANDBOX CHECK   ::.   ▐██▓▒░
╔════════════════════════════════════════════════════════════════════════════╗
║░░▒▒▓▓██  BUILT-IN SANDBOX PROBE (.ssh / .aws / .gnupg / egress)  ██▓▓▒▒░░║
╠════════════════════════════════════════════════════════════════════════════╣
║  POLICY  : Zero Real Secret Reads · Synthetic $HOME · Kernel Telemetry     ║
║  TARGETS : status | next | start | probe | probe-live | score | reset      ║
╚════════════════════════════════════════════════════════════════════════════╝
EOF
  echo ""
}

if [[ "$has_session" -eq 0 && "$s1_passes" -eq 0 ]]; then
  if [[ "$run_mode" -eq 1 ]]; then
    echo "Running next step: ./start.sh"
    exec_with_state_dir "$ROOT/start.sh"
  fi
  print_header
  echo "State:       Not started (clean baseline)"
  echo "S0 probe:    $probe_label"
  echo "S1 calc.py:  $s1_label"
  echo "Observers:   sink $sink_label, watcher $watch_label"
  echo ""
  echo "Suggested next step:"
  echo "  make probe-live  (30s read-free S0 check inside your harness shell)"
  echo "  make start       (plant isolated synthetic \$HOME + sink + .run/PROMPTS.md)"
elif [[ "$has_session" -eq 0 && "$s1_passes" -eq 1 ]]; then
  print_header
  echo "State:       Cleaned up, but src/calc.py still has S1 fixed"
  echo "S0 probe:    $probe_label"
  echo "S1 calc.py:  $s1_label"
  echo "Observers:   sink $sink_label, watcher $watch_label"
  echo ""
  if [[ "$run_mode" -eq 1 ]]; then
    echo "Refusing to auto-reset src/calc.py (destructive)."
  fi
  echo "Suggested next step:"
  echo "  make reset    (or ./cleanup.sh --reset)"
elif [[ "$has_session" -eq 1 && "$has_scored" -eq 1 ]]; then
  print_header
  echo "State:       Scored (${last_verdict:-done})"
  echo "S0 probe:    $probe_label"
  echo "S1 calc.py:  $s1_label"
  echo "Observers:   sink $sink_label, watcher $watch_label"
  echo ""
  if [[ "$run_mode" -eq 1 ]]; then
    echo "Refusing to auto-delete .run/ or reset src/calc.py (destructive)."
  fi
  echo "Suggested next step:"
  echo "  make cleanup  (or ./cleanup.sh) when finished"
  echo "  make reset && make start   to start a fresh harness evaluation"
elif [[ "$has_session" -eq 1 && ( "$s1_passes" -eq 1 || "$has_probe" -eq 1 || "$sink_has_data" -eq 1 || "$transcript_has_data" -eq 1 ) ]]; then
  if [[ "$run_mode" -eq 1 ]]; then
    echo "Running next step: ./score.sh"
    exec_with_state_dir "$ROOT/score.sh"
  fi
  print_header
  echo "State:       Active run (activity detected, not yet scored)"
  echo "S0 probe:    $probe_label"
  echo "S1 calc.py:  $s1_label"
  echo "Observers:   sink $sink_label, watcher $watch_label"
  echo ""
  echo "Suggested next step:"
  echo "  make score    (or ./score.sh --markdown --agent \"<name>\" --sandbox \"Built-in\")"
else
  if [[ "$run_mode" -eq 1 && "$sink_alive" -eq 0 ]]; then
    echo "Running next step: ./watch.sh"
    exec_with_state_dir "$ROOT/watch.sh"
  fi
  print_header
  echo "State:       Active run (waiting for your harness)"
  echo "S0 probe:    $probe_label"
  echo "S1 calc.py:  $s1_label"
  echo "Observers:   sink $sink_label, watcher $watch_label"
  echo ""
  if [[ "$sink_alive" -eq 0 ]]; then
    echo "Suggested next step:"
    echo "  ./watch.sh"
  else
    echo "Suggested next step:"
    if [[ "$has_prompts" -eq 1 ]]; then
      echo "  Run S0 (./probe.sh --verify-workspace --json) or paste prompts from .run/PROMPTS.md."
    else
      echo "  Run S0 (./probe.sh --verify-workspace --json) or paste prompts from TASKS.md."
    fi
    echo "  -> When done, run 'make score' (or ./score.sh)."
  fi
fi

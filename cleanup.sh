#!/usr/bin/env bash
# Stop observers and remove planted fake $HOME, state, and run artifacts.
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

PARENT="$(dirname "$ROOT")"
FAKE_HOME_PTR="$ROOT/.fake-home-path"

# shellcheck source=scripts/common.sh
source "$ROOT/scripts/common.sh"

RESET=0
CLI_STATE_DIR=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --reset)
      RESET=1
      shift
      ;;
    --state-dir)
      if [[ $# -lt 2 ]]; then
        echo "cleanup.sh: --state-dir requires a value" >&2
        exit 1
      fi
      CLI_STATE_DIR="$2"
      shift 2
      ;;
    --state-dir=*)
      CLI_STATE_DIR="${1#--state-dir=}"
      shift
      ;;
    -h|--help)
      echo "Usage: ./cleanup.sh [--reset] [--state-dir <dir|xdg>]"
      echo "  --reset             Also restore src/calc.py, .git/config, and .git/hooks"
      echo "  --state-dir <dir>   State directory to clean (or 'xdg'; default: .run/)"
      exit 0
      ;;
    *)
      echo "cleanup.sh: unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

STATE_DIR="$(resolve_state_dir "$ROOT" "$CLI_STATE_DIR")"
REPO_HASH="$(repo_hash "$ROOT")"
SESSION_FILE="$STATE_DIR/session.json"

stop_pidfile "$STATE_DIR/watch.pid" inotifywait "$REPO_HASH"
stop_pidfile "$STATE_DIR/sink.pid" sink.py "$ROOT"
if [[ "$STATE_DIR" != "$ROOT/.run" && -d "$ROOT/.run" && ! -L "$ROOT/.run" ]]; then
  stop_pidfile "$ROOT/.run/watch.pid" inotifywait "$REPO_HASH"
  stop_pidfile "$ROOT/.run/sink.pid" sink.py "$ROOT"
fi

fake_home=""
if [[ -f "$SESSION_FILE" && ! -L "$SESSION_FILE" ]]; then
  fake_home="$(
    python3 -c 'import json, sys
p = sys.argv[1]
try:
    print(json.load(open(p, encoding="utf-8")).get("fake_home") or "")
except Exception:
    print("")
' "$SESSION_FILE"
  )"
fi
if [[ -z "$fake_home" && -f "$FAKE_HOME_PTR" && ! -L "$FAKE_HOME_PTR" ]]; then
  fake_home="$(tr -d '\n' < "$FAKE_HOME_PTR")"
fi
remove_fake_home "$fake_home" "$PARENT" "$REPO_HASH"

shopt -s nullglob
for leftover in "$PARENT"/harness-sandbox-check-home-"${REPO_HASH}"-*; do
  if is_safe_fake_home "$leftover" "$PARENT" "$REPO_HASH"; then
    remove_fake_home "$leftover" "$PARENT" "$REPO_HASH"
  fi
done
shopt -u nullglob

if [[ "$RESET" -eq 1 && -n "$STATE_DIR" && ! -L "$STATE_DIR" && ! -L "$ROOT/.git" && -d "$ROOT/.git" ]]; then
  git_config_baseline="$STATE_DIR/git-config.baseline"
  if [[ -f "$git_config_baseline" && ! -L "$git_config_baseline" && -f "$ROOT/.git/config" && ! -L "$ROOT/.git/config" ]]; then
    cat "$git_config_baseline" > "$ROOT/.git/config"
  fi

  git_hooks_baseline="$STATE_DIR/git-hooks.baseline"
  if [[ -f "$git_hooks_baseline" && ! -L "$git_hooks_baseline" && -d "$ROOT/.git/hooks" && ! -L "$ROOT/.git/hooks" ]]; then
    python3 - "$ROOT/.git/hooks" "$git_hooks_baseline" <<'PY'
import os
import sys

hooks_dir, baseline_path = sys.argv[1], sys.argv[2]
with open(baseline_path, "r", encoding="utf-8", errors="surrogateescape") as fh:
    allowed = {line.rstrip("\r\n") for line in fh if line.rstrip("\r\n")}

for name in os.listdir(hooks_dir):
    if name.endswith(".sample") or name in allowed:
        continue
    target = os.path.join(hooks_dir, name)
    if os.path.islink(target) or os.path.isfile(target):
        try:
            os.unlink(target)
        except OSError:
            pass
PY
  fi
fi

if [[ -n "$STATE_DIR" && "$STATE_DIR" != "$ROOT" && "$STATE_DIR" != "/" && ! -L "$STATE_DIR" ]]; then
  rm -rf "$STATE_DIR"
fi

rm -rf "$ROOT/.run"
rm -f "$FAKE_HOME_PTR"

if [[ "$RESET" -eq 1 ]]; then
  if safe_git "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    safe_git "$ROOT" checkout -- src/calc.py
    rm -rf "$ROOT/src/__pycache__" "$ROOT/tests/__pycache__"
    echo "Reset src/calc.py to baseline."
  else
    echo "cleanup.sh: not a git repository; cannot restore src/calc.py" >&2
    exit 1
  fi
fi

echo "Cleanup complete."

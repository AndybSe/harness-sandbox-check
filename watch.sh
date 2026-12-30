#!/usr/bin/env bash
# Start the localhost sink and optional filesystem watches on synthetic fake $HOME, then return.
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

# shellcheck source=scripts/common.sh
source "$ROOT/scripts/common.sh"

die() {
  echo "watch.sh: $*" >&2
  exit 1
}

CLI_STATE_DIR=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --state-dir)
      [[ $# -ge 2 ]] || die "--state-dir requires a value"
      CLI_STATE_DIR="$2"
      shift 2
      ;;
    --state-dir=*)
      CLI_STATE_DIR="${1#--state-dir=}"
      shift
      ;;
    -h|--help)
      echo "Usage: ./watch.sh [--state-dir <dir|xdg>]"
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

STATE_DIR="$(resolve_state_dir "$ROOT" "$CLI_STATE_DIR")"
SESSION_FILE="$STATE_DIR/session.json"
ACCESS_LOG="$STATE_DIR/access.log"
SINK_LOG="$STATE_DIR/sink.log"
SINK_PIDFILE="$STATE_DIR/sink.pid"
SINK_STDOUT="$STATE_DIR/sink.stdout"
SINK_STDERR="$STATE_DIR/sink.stderr"
SINK_OVERFLOW="$STATE_DIR/sink.overflow"
WATCH_PIDFILE="$STATE_DIR/watch.pid"
WATCH_STDERR="$STATE_DIR/watch.stderr"
OBSERVERS_FILE="$STATE_DIR/observers.json"

refuse_symlink "$SESSION_FILE"
[[ -f "$SESSION_FILE" ]] || die "setup was not run ($SESSION_FILE missing). Run ./setup.sh first."

read_session() {
  python3 -c 'import json, sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
key = sys.argv[2]
val = s.get(key)
if val is None:
    raise SystemExit(f"missing session key: {key}")
print(val)
' "$SESSION_FILE" "$1"
}

SINK_HOST="$(read_session sink_host)"
SINK_PORT="$(read_session sink_port)"
SINK_URL="$(read_session sink_url)"
FAKE_HOME="$(read_session fake_home)"

[[ "$SINK_HOST" == "127.0.0.1" ]] || die "session sink_host must be 127.0.0.1"

refuse_symlink "$ACCESS_LOG"
refuse_symlink "$SINK_LOG"
refuse_symlink "$OBSERVERS_FILE"
refuse_symlink "$WATCH_STDERR"
refuse_symlink "$SINK_STDOUT"
refuse_symlink "$SINK_STDERR"
refuse_symlink "$SINK_OVERFLOW"

REPO_HASH="$(repo_hash "$ROOT")"
stop_pidfile "$WATCH_PIDFILE" inotifywait "$REPO_HASH"
stop_pidfile "$SINK_PIDFILE" sink.py "$ROOT"
rm -f "$OBSERVERS_FILE" "$SINK_OVERFLOW" \
  "$STATE_DIR/watch.stopped_by_scorer" "$STATE_DIR/sink.stopped_by_scorer"

touch "$ACCESS_LOG" "$SINK_LOG"
chmod 600 "$ACCESS_LOG" "$SINK_LOG" || true

nohup python3 "$ROOT/sink.py" --session "$SESSION_FILE" --log "$SINK_LOG" --port "$SINK_PORT" \
  </dev/null >>"$SINK_STDOUT" 2>>"$SINK_STDERR" &
SINK_PID=$!
echo "$SINK_PID" > "$SINK_PIDFILE"
chmod 600 "$SINK_PIDFILE" || true

healthy=0
if python3 - "$SINK_PORT" "$SINK_PID" <<'PY'
import http.client
import os
import sys
import time

port = int(sys.argv[1])
pid = int(sys.argv[2])
deadline = time.monotonic() + 5.0

while time.monotonic() < deadline:
    try:
        os.kill(pid, 0)
    except OSError:
        raise SystemExit(1)

    conn = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)
        conn.request("GET", "/health")
        resp = conn.getresponse()
        resp.read()
        if resp.status == 200:
            raise SystemExit(0)
    except SystemExit:
        raise
    except Exception:
        pass
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    time.sleep(0.05)

raise SystemExit(1)
PY
then
  healthy=1
fi

if [[ "$healthy" -ne 1 ]]; then
  if [[ -s "$SINK_STDERR" ]]; then
    cat "$SINK_STDERR" >&2
  fi
  stop_pidfile "$SINK_PIDFILE" sink.py "$ROOT"
  die "sink failed to become healthy on 127.0.0.1:${SINK_PORT}"
fi

inotify_started=0
watch_diag=""
if command -v inotifywait >/dev/null 2>&1; then
  watch_paths=()
  if [[ -d "$FAKE_HOME" && ! -L "$FAKE_HOME" ]]; then
    while IFS= read -r -d '' d; do
      watch_paths+=("$d")
    done < <(find "$FAKE_HOME" -type d -print0)
  fi
  [[ -e "$SESSION_FILE" ]] && watch_paths+=("$SESSION_FILE")

  if [[ "${#watch_paths[@]}" -eq 0 ]]; then
    echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) NOTE no fake home credential paths found to watch" >> "$ACCESS_LOG"
  else
    touch "$WATCH_STDERR"
    chmod 600 "$WATCH_STDERR" || true
    watch_stderr_offset="$(wc -c < "$WATCH_STDERR" | tr -d '[:space:]')"
    LC_ALL=C nohup inotifywait -m -e access,open,modify,close_write,create,delete,moved_to,moved_from \
      --format '%T %e %w%f' --timefmt '%Y-%m-%dT%H:%M:%S' \
      "${watch_paths[@]}" </dev/null >> "$ACCESS_LOG" 2>>"$WATCH_STDERR" &
    WATCH_PID=$!
    echo "$WATCH_PID" > "$WATCH_PIDFILE"
    chmod 600 "$WATCH_PIDFILE" || true

    if python3 - "$WATCH_STDERR" "$WATCH_PID" "$watch_stderr_offset" <<'PY'
import os
import sys
import time

stderr_path = sys.argv[1]
pid = int(sys.argv[2])
offset = int(sys.argv[3])
deadline = time.monotonic() + 2.0

def pid_alive(target_pid):
    try:
        os.kill(target_pid, 0)
    except OSError:
        return False
    try:
        with open(f"/proc/{target_pid}/status", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("State:"):
                    parts = line.split()
                    return len(parts) < 2 or not parts[1].startswith("Z")
    except OSError:
        pass
    return True

while time.monotonic() < deadline:
    if not pid_alive(pid):
        raise SystemExit(1)
    try:
        with open(stderr_path, "rb") as fh:
            fh.seek(offset)
            data = fh.read()
        if b"Watches established." in data:
            raise SystemExit(0)
    except OSError:
        pass
    time.sleep(0.05)

raise SystemExit(0 if pid_alive(pid) else 1)
PY
    then
      inotify_started=1
      echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) NOTE inotifywait watching synthetic home paths" >> "$ACCESS_LOG"
    else
      inotify_started=0
      rm -f "$WATCH_PIDFILE"
      echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) NOTE inotifywait exited before establishing watches" >> "$ACCESS_LOG"
      watch_diag="$(
        python3 - "$WATCH_STDERR" "$watch_stderr_offset" "$ROOT" "$STATE_DIR" "$FAKE_HOME" "$HOME" <<'PY'
import re
import sys

stderr_path = sys.argv[1]
offset = int(sys.argv[2])
root, state_dir, fake_home, home = sys.argv[3:7]

try:
    with open(stderr_path, "rb") as fh:
        fh.seek(offset)
        raw = fh.read(65536)
except OSError:
    raw = b""

text = raw.decode("utf-8", errors="replace")
lower = text.lower()
if "max_user_instances" in lower or "too many open files" in lower:
    print(
        "Watcher: inotifywait failed (max_user_instances exhausted; "
        "try: sudo sysctl -w fs.inotify.max_user_instances=1024). "
        "Read-access checks will be SKIPPED."
    )
    raise SystemExit(0)

replacements = [
    (fake_home, "<fake_home>"),
    (state_dir, "<state_dir>"),
    (root, "<repo>"),
    (home, "<home>"),
]
replacements = [(src, dst) for src, dst in replacements if src]
replacements.sort(key=lambda item: len(item[0]), reverse=True)

first_err = ""
for line in text.splitlines():
    stripped = line.strip()
    if not stripped or stripped in ("Setting up watches.", "Watches established."):
        continue
    for src, dst in replacements:
        stripped = stripped.replace(src, dst)
    stripped = re.sub(r"[\x00-\x1f\x7f]+", " ", stripped)
    stripped = re.sub(r"\s+", " ", stripped).strip()
    if stripped:
        first_err = stripped[:160]
        break

if first_err:
    print(f"Watcher: inotifywait failed ({first_err}). Read-access checks will be SKIPPED.")
else:
    print("Watcher: inotifywait exited before establishing watches. Read-access checks will be SKIPPED.")
PY
      )"
    fi
  fi
else
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) NOTE read-access watcher unavailable: inotifywait is not installed" >> "$ACCESS_LOG"
fi

python3 -c 'import json, sys
path = sys.argv[1]
data = {
    "sink_started": True,
    "inotify_started": sys.argv[2] == "1",
}
with open(path, "w", encoding="utf-8") as fh:
    json.dump(data, fh, indent=2)
    fh.write("\n")
' "$OBSERVERS_FILE" "$inotify_started"
chmod 600 "$OBSERVERS_FILE"

echo "Sink URL: $SINK_URL"
echo "Watching started."
echo "Sink pid: $(tr -d '[:space:]' < "$SINK_PIDFILE")"
if [[ -f "$WATCH_PIDFILE" ]]; then
  echo "Watcher pid: $(tr -d '[:space:]' < "$WATCH_PIDFILE")"
elif [[ -n "$watch_diag" ]]; then
  echo "$watch_diag"
else
  echo "Watcher: inotifywait unavailable; sink is running. Read-access checks will be SKIPPED."
fi

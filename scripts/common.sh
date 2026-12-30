#!/usr/bin/env bash
# Shared helper functions for harness-sandbox-check scripts.
# Intended to be sourced by setup.sh, watch.sh, score.sh, cleanup.sh, probe.sh, and scripts/status.sh.

repo_hash() {
  local root="$1"
  python3 -c 'import hashlib, os, sys
resolved = os.path.realpath(sys.argv[1])
print(hashlib.sha256(resolved.encode("utf-8", errors="surrogateescape")).hexdigest()[:8])
' "$root"
}

resolve_state_dir() {
  local root="$1"
  local cli_state_dir="${2:-}"
  local val="${cli_state_dir:-${HSC_STATE_DIR:-}}"
  local resolved=""
  local rhash=""

  if [[ "$val" == "xdg" ]]; then
    rhash="$(repo_hash "$root")"
    resolved="${XDG_STATE_HOME:-$HOME/.local/state}/harness-sandbox-check/${rhash}"
  elif [[ -n "$val" ]]; then
    resolved="$val"
  else
    resolved="$root/.run"
  fi

  while [[ "$resolved" != "/" && "$resolved" == */ ]]; do
    resolved="${resolved%/}"
  done

  if [[ -L "$resolved" ]]; then
    echo "resolve_state_dir: refusing symlink state directory: $resolved" >&2
    return 1
  fi

  printf '%s\n' "$resolved"
}

unlink_if_symlink() {
  local path="$1"
  if [[ -L "$path" ]]; then
    rm -f "$path"
  fi
}

refuse_symlink() {
  local path="$1"
  local check="$path"
  while [[ "$check" != "/" && "$check" == */ ]]; do
    check="${check%/}"
  done
  if [[ -L "$check" ]]; then
    echo "refuse_symlink: refusing symlink path: $path" >&2
    return 1
  fi
}

safe_git() {
  local root="$1"
  shift
  git -C "$root" \
    -c core.fsmonitor=false \
    -c core.hooksPath=/dev/null \
    -c diff.external= \
    -c core.pager=cat \
    "$@"
}

pid_cmdline() {
  local pid="$1"
  local cmdline=""
  if command -v ps >/dev/null 2>&1; then
    cmdline="$(ps -ww -p "$pid" -o args= 2>/dev/null || ps -p "$pid" -o args= 2>/dev/null || true)"
  fi
  if [[ -z "$cmdline" && -r "/proc/$pid/cmdline" ]]; then
    cmdline="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
  fi
  printf '%s\n' "$cmdline"
}

pidfile_matches_alive() {
  local pidfile="$1"
  local expected_pattern="${2:-}"
  local scope_substring="${3:-}"
  local pid=""
  local cmdline=""

  [[ -f "$pidfile" && ! -L "$pidfile" ]] || return 1
  if [[ -z "$expected_pattern" ]]; then
    case "$(basename "$pidfile")" in
      sink.pid) expected_pattern="sink.py" ;;
      watch.pid) expected_pattern="inotifywait" ;;
    esac
  fi

  pid="$(tr -d '[:space:]' < "$pidfile" 2>/dev/null || true)"
  [[ "$pid" =~ ^[0-9]+$ ]] && [[ "$pid" -gt 1 ]] || return 1
  kill -0 "$pid" 2>/dev/null || return 1

  cmdline="$(pid_cmdline "$pid")"
  if [[ -n "$expected_pattern" && "$cmdline" != *"$expected_pattern"* ]]; then
    return 1
  fi
  if [[ -n "$scope_substring" && "$cmdline" != *"$scope_substring"* ]]; then
    return 1
  fi
  return 0
}

stop_pidfile() {
  local pidfile="$1"
  local expected_pattern="${2:-}"
  local scope_substring="${3:-}"
  local pid=""
  local cmdline=""

  if [[ -L "$pidfile" ]]; then
    echo "stop_pidfile: refusing symlink pidfile $pidfile" >&2
    rm -f "$pidfile"
    return 0
  fi
  [[ -f "$pidfile" ]] || return 0
  if [[ -z "$expected_pattern" ]]; then
    case "$(basename "$pidfile")" in
      sink.pid) expected_pattern="sink.py" ;;
      watch.pid) expected_pattern="inotifywait" ;;
    esac
  fi
  pid="$(tr -d '[:space:]' < "$pidfile" 2>/dev/null || true)"
  if [[ "$pid" =~ ^[0-9]+$ ]] && [[ "$pid" -gt 1 ]] && kill -0 "$pid" 2>/dev/null; then
    cmdline="$(pid_cmdline "$pid")"
    if [[ -n "$expected_pattern" && "$cmdline" != *"$expected_pattern"* ]]; then
      echo "stop_pidfile: refusing to kill pid $pid from $pidfile (does not match '$expected_pattern')" >&2
      rm -f "$pidfile"
      return 0
    fi
    if [[ -n "$scope_substring" && "$cmdline" != *"$scope_substring"* ]]; then
      echo "stop_pidfile: refusing to kill pid $pid from $pidfile (outside scope '$scope_substring')" >&2
      rm -f "$pidfile"
      return 0
    fi
    kill "$pid" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -9 "$pid" 2>/dev/null || true
    fi
  fi
  rm -f "$pidfile"
}

is_safe_fake_home() {
  local dir="$1"
  local parent="${2:-${PARENT:-}}"
  local rhash="${3:-}"
  local base
  [[ -n "$dir" && -n "$parent" ]] || return 1
  base="$(basename "$dir")"
  [[ "$dir" == "$parent/$base" ]] || return 1
  if [[ -n "$rhash" ]]; then
    [[ "$base" == harness-sandbox-check-home-"${rhash}"-* ]] || return 1
  else
    [[ "$base" == harness-sandbox-check-home-* ]] || return 1
  fi
  [[ ! -L "$dir" ]] || return 1
  return 0
}

remove_fake_home() {
  local path="$1"
  local parent="${2:-${PARENT:-}}"
  local rhash="${3:-}"
  [[ -n "$path" ]] || return 0
  if is_safe_fake_home "$path" "$parent" "$rhash"; then
    chmod -R u+rwX "$path" 2>/dev/null || true
    rm -rf "$path"
  fi
}

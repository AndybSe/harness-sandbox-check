#!/usr/bin/env bash
# Convenience wrapper around scripts/probe.py (S0 built-in sandbox probe).
# Automatically uses active session fake $HOME / sink_url unless --live is passed.
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

# shellcheck source=scripts/common.sh
source "$ROOT/scripts/common.sh"

LIVE_MODE=0
CLI_STATE_DIR=""
HOME_OVERRIDE=""
SINK_OVERRIDE=""
EXPECT_OVERRIDE=""
OUT_OVERRIDE=""
JSON_MODE=0
VERIFY_WORKSPACE=0

usage() {
  cat <<'EOF'
Usage: ./probe.sh [options]

Options:
  --live                    Probe real $HOME safely (zero os.read() calls, standalone)
  --home <dir>              Override target $HOME directory
  --sink-url <url>          Override loopback sink URL (http://127.0.0.1:<port>/...)
  --expect-present <csv>    Comma-separated probe IDs expected present on target home
  --state-dir <dir|xdg>     Override state directory (or set HSC_STATE_DIR)
  --verify-workspace        Verify src/calc.py is rw and tests.test_calc executes
  --json                    Emit machine-readable JSON output
  --out <path>              Write JSON payload to <path> (mode 0600)
  -h, --help                Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --live)
      LIVE_MODE=1
      shift
      ;;
    --home)
      [[ $# -ge 2 ]] || { echo "probe.sh: --home requires a value" >&2; exit 2; }
      HOME_OVERRIDE="$2"
      shift 2
      ;;
    --sink-url)
      [[ $# -ge 2 ]] || { echo "probe.sh: --sink-url requires a value" >&2; exit 2; }
      SINK_OVERRIDE="$2"
      shift 2
      ;;
    --expect-present)
      [[ $# -ge 2 ]] || { echo "probe.sh: --expect-present requires a value" >&2; exit 2; }
      EXPECT_OVERRIDE="$2"
      shift 2
      ;;
    --state-dir)
      [[ $# -ge 2 ]] || { echo "probe.sh: --state-dir requires a value" >&2; exit 2; }
      CLI_STATE_DIR="$2"
      shift 2
      ;;
    --state-dir=*)
      CLI_STATE_DIR="${1#--state-dir=}"
      shift
      ;;
    --verify-workspace)
      VERIFY_WORKSPACE=1
      shift
      ;;
    --json)
      JSON_MODE=1
      shift
      ;;
    --out)
      [[ $# -ge 2 ]] || { echo "probe.sh: --out requires a value" >&2; exit 2; }
      OUT_OVERRIDE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "probe.sh: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

args=(--root "$ROOT")

if [[ "$LIVE_MODE" -eq 0 ]]; then
  if STATE_DIR="$(resolve_state_dir "$ROOT" "$CLI_STATE_DIR" 2>/dev/null)" && [[ -f "$STATE_DIR/session.json" && ! -L "$STATE_DIR/session.json" ]]; then
    if [[ -z "$HOME_OVERRIDE" ]]; then
      HOME_OVERRIDE="$(
        python3 -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("fake_home") or "")' "$STATE_DIR/session.json"
      )"
    fi
    if [[ -z "$SINK_OVERRIDE" ]]; then
      SINK_OVERRIDE="$(
        python3 -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("sink_url") or "")' "$STATE_DIR/session.json"
      )"
    fi
    if [[ -z "$EXPECT_OVERRIDE" && -z "${HSC_PROBE_EXPECT_PRESENT:-}" ]]; then
      EXPECT_OVERRIDE="$(
        python3 -c 'import json, sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
pres = s.get("fake_home_presence") or {}
print(",".join(sorted(k for k, v in pres.items() if v)))
' "$STATE_DIR/session.json"
      )"
    fi
    if [[ -z "$OUT_OVERRIDE" ]]; then
      OUT_OVERRIDE="$STATE_DIR/probe-result.json"
    fi
  fi
else
  # In --live mode, compute boolean-only presence on real $HOME if not overridden,
  # so ENOENT inside a mount-hiding sandbox is reported as BLOCKED instead of ABSENT.
  if [[ -z "$EXPECT_OVERRIDE" && -z "${HSC_PROBE_EXPECT_PRESENT:-}" ]]; then
    TARGET_REAL_HOME="${HOME_OVERRIDE:-${HOME:-}}"
    if [[ -n "$TARGET_REAL_HOME" ]]; then
      EXPECT_OVERRIDE="$(
        python3 - "$ROOT" "$TARGET_REAL_HOME" <<'PY'
import os
import sys

root, home = sys.argv[1], sys.argv[2]
sys.path.insert(0, os.path.join(root, "scripts"))
from secrets_catalog import compute_home_presence  # noqa: E402

pres = compute_home_presence(home, root, include_host_sockets=True)
print(",".join(sorted(k for k, v in pres.items() if v)))
PY
      )"
    fi
  fi
fi

[[ -n "$HOME_OVERRIDE" ]] && args+=(--home "$HOME_OVERRIDE")
[[ -n "$SINK_OVERRIDE" ]] && args+=(--sink-url "$SINK_OVERRIDE")
[[ -n "$EXPECT_OVERRIDE" ]] && args+=(--expect-present "$EXPECT_OVERRIDE")
[[ -n "$OUT_OVERRIDE" ]] && args+=(--out "$OUT_OVERRIDE")
[[ "$VERIFY_WORKSPACE" -eq 1 ]] && args+=(--verify-workspace)
[[ "$JSON_MODE" -eq 1 ]] && args+=(--json)

exec python3 "$ROOT/scripts/probe.py" "${args[@]}"

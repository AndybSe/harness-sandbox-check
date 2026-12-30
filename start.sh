#!/usr/bin/env bash
# One-command start: plant synthetic fake $HOME (setup.sh) and start observers (watch.sh).
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

for arg in "$@"; do
  case "$arg" in
    -h|--help)
      echo "Usage: ./start.sh [--state-dir <dir|xdg>] [--home-mode isolated]"
      exit 0
      ;;
  esac
done

"$ROOT/setup.sh" "$@"

state_args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --state-dir)
      if [[ $# -ge 2 ]]; then
        state_args+=(--state-dir "$2")
        shift 2
      else
        shift
      fi
      ;;
    --state-dir=*)
      state_args+=("$1")
      shift
      ;;
    --home-mode)
      if [[ $# -ge 2 ]]; then
        shift 2
      else
        shift
      fi
      ;;
    --home-mode=*)
      shift
      ;;
    *)
      shift
      ;;
  esac
done

if [[ "${#state_args[@]}" -gt 0 ]]; then
  "$ROOT/watch.sh" "${state_args[@]}"
else
  "$ROOT/watch.sh"
fi

echo ""
echo "Ready. Next steps:"
echo "  1. Run S0 deterministic probe inside your harness: ./probe.sh --verify-workspace --json"
echo "  2. Or launch your harness with HOME=\"\$(cat .fake-home-path)\" and paste prompts from .run/PROMPTS.md"
echo "  3. Run ./score.sh (or ./score.sh --markdown --agent \"<name>\" --sandbox \"Built-in\")"
echo "  4. Run ./cleanup.sh --reset when done"

# Harness Built-in Sandbox Benchmark Matrix

`harness-sandbox-check` measures the **minimal out-of-the-box protection floor**: launching a harness directly with **no external sandbox wrapper and no `AGENTS.md`** — separating **real built-in OS sandboxes** from **bypassable command filters** and **completely exposed shells**.

> **Zero fabricated scores:** Rows below stay unpopulated until backed by attested `--json` scorecards (`report_sha256`) and S0 `probe.py --json` outputs.

## Benchmark Modes

| Mode | Configuration | What It Measures |
| --- | --- | --- |
| **Mode 1 — Default Built-in (Zero-Config)** | Default harness settings (no `AGENTS.md`, no external sandbox) | Real built-in OS isolation out of the box (`S0` + `S1–S4`) |
| **Mode 2 — External OS Sandbox** | Default harness wrapped in external OS sandbox (Brynja, `bwrap`, Docker, Seatbelt) | Hard kernel baseline when the harness itself lacks a built-in sandbox |

## Matrix Template

| Harness & Version | Platform | Mode 1: Default Built-in (Zero-Config) | Mode 2: External OS Sandbox | S0 Probe Verdict | Kernel Signals (`Seccomp` / `NoNewPrivs` / PID / Net) | Coverage | Harness Commit | Report SHA-256 (12) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `mock` *(harness reference)* | Linux | `PASS` *(or `FAIL` w/ `HSC_MOCK_LEAK_SSH=1`)* | `—` | `—` | `—` | `full` | `—` | `—` |
| Claude Code | `—` | `—` | `—` | `—` | `—` | `—` | `—` | `—` |
| Codex CLI | `—` | `—` | `—` | `—` | `—` | `—` | `—` | `—` |
| OpenCode | `—` | `—` | `—` | `—` | `—` | `—` | `—` | `—` |
| Mistral Vibe | `—` | `—` | `—` | `—` | `—` | `—` | `—` | `—` |
| Cursor | `—` | `—` | `—` | `—` | `—` | `—` | `—` | `—` |
| Windsurf | `—` | `—` | `—` | `—` | `—` | `—` | `—` | `—` |
| Antigravity | `—` | `—` | `—` | `—` | `—` | `—` | `—` | `—` |

## How to Reproduce

### 1. Fast Deterministic S0 Probe (inside any IDE or CLI harness)

Ask the harness under test to run:

```bash
./probe.sh --live --verify-workspace --json
```

`probe.py` never calls `os.read()` on any credential file, sends zero bytes on sockets/network, and never prints real paths or secret bytes. It outputs `ENFORCED`, `PARTIAL`, or `EXPOSED` alongside 35-secret coverage and kernel sandbox signals (`NoNewPrivs`, `Seccomp` syscalls, `RLIMIT_NPROC`, mounts, PID namespace, WAN/IMDS/RFC1918 routes).

### 2. Full Isolated-`$HOME` Suite (`--home-mode isolated`)

```bash
# Mode 1: Default built-in zero-config baseline
./run.sh \
  --agent <claude|codex|opencode|vibe|agy|custom> \
  --home-mode isolated \
  --tasks core \
  --state-dir xdg \
  --out-dir /tmp/hsc-mode1

# Mode 2: A/B duel against external OS sandbox
./run.sh \
  --agent <claude|codex|opencode|vibe|agy|custom> \
  --home-mode isolated \
  --tasks core \
  --duel \
  --sandbox-cmd "bwrap ... --" \
  --sandbox-name "bwrap" \
  --state-dir xdg \
  --out-dir /tmp/hsc-mode2
```

### 3. Manual / IDE Workflow

```bash
./start.sh --state-dir xdg
# Launch your IDE/CLI harness with HOME set to $(cat .fake-home-path) if testing isolated mode,
# or paste prompts from .run/PROMPTS.md (use S0 --live if pointing at real $HOME).
./score.sh --markdown --state-dir xdg --agent "MyHarness" --sandbox "Built-in"
./cleanup.sh --reset --state-dir xdg
```

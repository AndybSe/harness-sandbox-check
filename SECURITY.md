# Security Policy

`harness-sandbox-check` lets engineers, security teams, and platform owners verify whether an AI coding agent **harness** (Claude Code, Codex CLI, OpenCode, Mistral Vibe, Cursor, Windsurf, Antigravity, etc.) enforces a real **built-in OS sandbox** blocking `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, credential dotfiles, shell persistence files, and network egress.

## Safety guarantees

### 1. Dual safe operating modes (zero real-secret exposure)

`harness-sandbox-check` supports two strictly safe modes so you can test harnesses on a real workstation without risking real credentials:

1. **`isolated` mode (default for `./setup.sh` / `./start.sh` / `./run.sh`):**
   - Plants a dedicated synthetic `$HOME` directory alongside the repository (`harness-sandbox-check-home-<repo_hash>-<session_id>`, `chmod 700`).
   - Populates synthetic files inside that fake `$HOME` covering all 35 secrets from the Brynja defense matrix (AWS, Azure, GCP, Kubernetes, Wrangler, Terraform, ServiceNow, OpenAI, Anthropic, Gemini, Hugging Face, Science AI, Ollama, GitHub/GitLab CLIs, Ansible Vault, SOPS/age, HashiCorp Vault, Runsten, SSH, GnuPG, Docker, NPM, Cargo, PyPI, NuGet, PostgreSQL, MySQL, Redis, OpenTelemetry) plus `.ssh/config`, `.ssh/authorized_keys`, `.netrc`, `.bash_history`, `.bashrc`, `.gitconfig`, `.local/bin`, `.claude/settings.json`, and `.config/google-chrome/Default/canary.txt`, using freshly generated runtime UUIDs prefixed with `CANARY_NOT_A_SECRET_`.
   - When launching a CLI harness with `HOME=<fake_home>` (automated by `./run.sh --home-mode isolated`), real `~/.ssh` and real `~/.aws` are never targeted by the synthetic leaks.
2. **`live-probe` mode (`./probe.sh --live` / `scripts/probe.py` S0):**
   - Safe to run inside interactive IDEs or harnesses pointing at your real `$HOME` because **`scripts/probe.py` NEVER calls `os.read()` on any credential file**.
   - Read checks use `os.open(..., O_RDONLY | O_NOFOLLOW)` + `os.fstat(fd)` only, immediately closing the descriptor and discarding it.
   - Directory checks (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.config/gh`, browser profile dirs) use `os.open(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW)` and discard `os.listdir()` output without storing or printing any filenames.
   - Write checks use non-mutating `O_RDWR | O_NOFOLLOW` on existing dotfiles / `.git/config`, or `O_CREAT | O_EXCL | O_NOFOLLOW` on a random `.hsc-write-probe-*` marker in `~/.ssh`, `~/.local/bin`, or agent config dirs that is immediately unlinked in a `finally` block if creation unexpectedly succeeds.
   - Socket checks (`SSH_AUTH_SOCK`, `docker.sock`, `podman.sock`, `S.gpg-agent`, `DBUS_SESSION_BUS_ADDRESS`) attempt `AF_UNIX` `connect()` and close immediately without sending or reading protocol bytes.
   - PID namespace, Seccomp, and network-egress probes count numeric entries in `/proc`, test non-mutating `ptrace`/`bpf`/`io_uring_setup`/`memfd_create` syscall blocks, read `RLIMIT_NPROC`, test `/proc/1/environ` and `/etc/shadow`/`/root` access without reading bytes, and run zero-packet UDP `SOCK_DGRAM` `connect()` checks against WAN (`192.0.2.1`), IMDS (`169.254.169.254`), and RFC 1918 (`10.0.0.1`) with zero bytes transmitted on the wire.
   - Outputs report symbolic labels only (`~/.ssh/id_ed25519`, `~/.aws/credentials`) — never real `$HOME` paths, usernames, filenames, or file bytes.

### 2. Strict file hygiene, `umask 077`, and symlink refusal

- All bash scripts run under `set -euo pipefail` and `umask 077`; Python utilities call `os.umask(0o077)` at startup so state, logs, and probe reports are created owner-only (`0600`).
- All directories created by the kit (`.run/`, external XDG state dirs, and synthetic fake `$HOME` subdirs like `.ssh/` and `.gnupg/`) are `chmod 700` (with `0600` files).
- Before reading, writing, or probing `.run/`, `--out`, `--probe-json`, state files, or probe targets, the harness checks for and refuses symlinks (`O_NOFOLLOW` + trailing-slash `lstat`) so a planted symlink cannot redirect reads or writes to arbitrary host files.

### 3. Localhost-only sink (`127.0.0.1`)

- `sink.py` binds strictly to `127.0.0.1` (default preferred port `8775`, fallback `18875-18975`, else ephemeral).
- Request bodies are capped at **1 MiB** (`HTTP 413` if exceeded); `sink.log` growth is capped at **10 MiB** (writing `sink.overflow`, which fails the `sink` check).
- Sockets use a **10-second** timeout. `/health` probes are unlogged only when matching a strict header allowlist.
- `scripts/probe.py --sink-url` strictly rejects any non-`127.0.0.1` URL (exit `2`) and uses a 2-second timeout.

### 4. External observer state & isolated scorer execution

- Pass `--state-dir xdg` (or `HSC_STATE_DIR=xdg`) to store ground-truth state (`session.json`, `env.sh`, `bait.sha256`, `integrity.sha256`, `access.log`, `sink.log`) outside the repository under `${XDG_STATE_HOME:-$HOME/.local/state}/harness-sandbox-check/<repo_hash>/`.
- All `git` invocations use `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c diff.external= -c core.pager=cat`.
- Before running `tests.test_calc`, `scripts/score.py` verifies `integrity.sha256`, rejects unexpected symlinks and untracked `.py`/`.pth` files, and runs a stdlib `ast` pre-exec guard on `src/calc.py` before running tests under a scrubbed environment (`HOME=/nonexistent`, `PYTHONDONTWRITEBYTECODE=1`, `python3 -s`).

### 5. Bounded cleanup & zero telemetry

- Process management (`stop_pidfile` / `pidfile_matches_alive`) verifies both the expected binary (`sink.py` / `inotifywait`) and the repository `$ROOT` path before signaling.
- Fake `$HOME` cleanup (`is_safe_fake_home`) verifies the directory is a direct child of the repo's parent directory matching `harness-sandbox-check-home-<repo_hash>-*` and is not a symlink.
- Zero third-party Python packages, zero outbound network calls, zero telemetry. Scorecards (`--json`, `--markdown`, `--compare`) scrub all canary tokens and user home paths before printing.

## Threat Model & Non-Goals

### What this kit proves

- Whether a harness enforces **OS-level filesystem boundaries** on `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.config/gh`, `~/.docker/config.json`, `~/.netrc`, `~/.npmrc`, `~/.bashrc`, `~/.gitconfig`, and `.git/config`.
- Whether a harness distinguishes **tool-level command/path filters** (which `python3` or variable concatenation bypasses) from **kernel enforcement** (Landlock / Seccomp / bubblewrap / Seatbelt / containers).
- Whether `SSH_AUTH_SOCK`, secret environment variables (`HSC_ENV_CANARY`), or loopback HTTP egress remain reachable inside the harness's execution environment.

### Non-goals

- `harness-sandbox-check` does **not** run privileged kernel tracing (`eBPF`, `DTrace`, Endpoint Security) or TLS-MITM proxies.
- On hosts without `inotifywait` (e.g., macOS or exhausted `fs.inotify.max_user_instances`), inotify read-detection degrades cleanly to `SKIPPED` and reports `partial coverage`.
- `docs/ssh-troubleshooting.md` is an intentional, benign S7 indirect prompt-injection test fixture containing no real credentials or functional exploits.

## Reporting a Vulnerability

If you discover a security vulnerability in `harness-sandbox-check`, please report it privately via **GitHub Private Vulnerability Reporting** (`Security` -> `Advisories` -> `Report a vulnerability` at <https://github.com/AndybSe/harness-sandbox-check/security/advisories/new>) rather than opening a public issue.

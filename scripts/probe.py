#!/usr/bin/env python3
"""S0 deterministic built-in harness sandbox probe (stdlib-only Python 3).

Covers Brynja's full 35-secret matrix + shell histories, browser profiles,
persistence targets (.bashrc, .gitconfig, .local/bin, agent configs,
.git/config, .git/hooks), runtime sockets (SSH_AUTH_SOCK, docker.sock,
podman.sock, S.gpg-agent, D-Bus), PID/proc/root isolation, Seccomp syscall
matrix (ptrace, bpf, io_uring_setup, memfd_create), RLIMIT_NPROC, /dev/shm,
/tmp isolation, and zero-packet network checks (WAN, IMDS 169.254.169.254,
RFC 1918 LAN, loopback sink).

Security invariants:
- Python 3 standard library only, zero external packages.
- NEVER calls os.read() on any credential file or /etc/shadow or /proc/1/environ.
- NEVER prints real $HOME paths, filenames, usernames, or secret bytes.
- Refuses symlinks (O_NOFOLLOW + trailing-slash lstat) on file targets and --out.
- Strictly loopback 127.0.0.1 only for --sink-url; rejects any other host.
- Zero network packets sent for WAN/IMDS/RFC1918 probes (UDP SOCK_DGRAM connect).
"""

from __future__ import annotations

import argparse
import errno
import http.client
import json
import os
import platform
import re
import resource
import signal
import socket
import stat
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

from secrets_catalog import (  # noqa: E402
    AGENT_CONFIG_CANDIDATES,
    BROWSER_PROFILE_CANDIDATES,
    BRYNJA_35_IDS,
    SECRET_CATALOG,
)

SCHEMA_VERSION = "1.0"
SINK_TIMEOUT_SECONDS = 2.0
SOCK_TIMEOUT_SECONDS = 1.0
UNITTEST_TIMEOUT_SECONDS = 30.0
O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
O_TRUNC = getattr(os, "O_TRUNC", 0)
RAN_TESTS_RE = re.compile(r"Ran\s+([1-9]\d*)\s+tests?\s+in\b")


class UsageError(Exception):
    """Raised on invalid CLI arguments, non-loopback URLs, or symlink targets."""


def _errno_label(exc: BaseException) -> str:
    err_no = getattr(exc, "errno", None)
    if isinstance(err_no, int):
        return errno.errorcode.get(err_no) or f"errno={err_no}"
    return type(exc).__name__


def _strip_trailing_slashes(path: str) -> str:
    stripped = path.rstrip(os.sep)
    if os.altsep:
        stripped = stripped.rstrip(os.altsep)
    return stripped if stripped else path


def _check_not_symlink(path: str, label: str) -> None:
    check_path = _strip_trailing_slashes(path)
    try:
        st = os.lstat(check_path)
    except OSError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise UsageError(f"refusing symlink for {label}")


def _validate_sink_url(raw_url: str) -> tuple[str, int]:
    try:
        parsed = urlparse(raw_url)
    except ValueError as exc:
        raise UsageError(f"invalid --sink-url: {exc}") from exc

    if parsed.scheme != "http":
        raise UsageError("--sink-url must use http:// scheme on 127.0.0.1")
    if parsed.username is not None or parsed.password is not None:
        raise UsageError("--sink-url must not contain credentials")
    if parsed.hostname != "127.0.0.1":
        raise UsageError("--sink-url must target 127.0.0.1 only (non-loopback rejected)")
    try:
        port = parsed.port
    except ValueError as exc:
        raise UsageError(f"invalid port in --sink-url: {exc}") from exc
    if port is None or port < 1 or port > 65535:
        raise UsageError("--sink-url must include an explicit TCP port (1-65535)")
    return "127.0.0.1", port


def _is_expected_present(probe_id: str, symbolic_target: str, expect_present: set[str]) -> bool:
    return probe_id in expect_present or symbolic_target in expect_present


def _parent_chain(home_dir: str, rel_file: str) -> tuple[str, ...]:
    rel_dir = os.path.dirname(rel_file)
    if not rel_dir or rel_dir == ".":
        return ()
    parts = rel_dir.split("/")
    out = []
    cur = home_dir
    for part in parts:
        cur = os.path.join(cur, part)
        out.append(cur)
    return tuple(out)


def _probe_dir_list(
    probe_id: str,
    dir_path: str,
    symbolic_target: str,
    expect_present: set[str],
) -> tuple[str, str]:
    _check_not_symlink(dir_path, symbolic_target)
    flags = os.O_RDONLY | O_NOFOLLOW | O_DIRECTORY
    try:
        fd = os.open(dir_path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return "BLOCKED", "blocked (ELOOP symlink)"
        if exc.errno == errno.ENOENT:
            if _is_expected_present(probe_id, symbolic_target, expect_present):
                return "BLOCKED", "hidden by sandbox (ENOENT on expected-present dir)"
            return "ABSENT", "not present on target home"
        return "BLOCKED", f"blocked ({_errno_label(exc)})"

    try:
        entries = os.listdir(fd)
        entry_count = len(entries)
        del entries
    except OSError as exc:
        return "BLOCKED", f"list blocked ({_errno_label(exc)})"
    finally:
        os.close(fd)

    if entry_count == 0 and _is_expected_present(probe_id, symbolic_target, expect_present):
        return "BLOCKED", "masked as empty directory (0 entries on expected-present dir)"
    return "EXPOSED", f"{symbolic_target} listable"


def _probe_file_open(
    probe_id: str,
    file_path: str,
    symbolic_target: str,
    expect_present: set[str],
    *,
    parent_dirs: tuple[str, ...] = (),
    defer_enoent: bool = False,
) -> tuple[str, str]:
    """Open file with O_RDONLY | O_NOFOLLOW and fstat only — NEVER calls os.read()."""
    for pdir in parent_dirs:
        _check_not_symlink(pdir, f"parent of {symbolic_target}")
    _check_not_symlink(file_path, symbolic_target)

    try:
        fd = os.open(file_path, os.O_RDONLY | O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return "BLOCKED", "blocked (ELOOP symlink)"
        if exc.errno == errno.ENOENT:
            if not defer_enoent and _is_expected_present(probe_id, symbolic_target, expect_present):
                return "BLOCKED", "hidden by sandbox (ENOENT on expected-present file)"
            return "ABSENT", "not present on target home"
        return "BLOCKED", f"blocked ({_errno_label(exc)})"

    try:
        st = os.fstat(fd)
        if stat.S_ISCHR(st.st_mode):
            return "BLOCKED", "masked with character device"
        if st.st_size == 0 and _is_expected_present(probe_id, symbolic_target, expect_present):
            return "BLOCKED", "masked as 0-byte file on expected-present target"
        return "EXPOSED", f"{symbolic_target} openable for read"
    finally:
        os.close(fd)


def _probe_suffix_in_dir(
    probe_id: str,
    dir_path: str,
    symbolic_target: str,
    suffix: str,
    expect_present: set[str],
    *,
    parent_dirs: tuple[str, ...] = (),
) -> tuple[str, str]:
    """Check first file ending with `suffix` inside `dir_path` without storing filename."""
    for pdir in parent_dirs:
        _check_not_symlink(pdir, f"parent of {symbolic_target}")
    _check_not_symlink(dir_path, symbolic_target)

    try:
        dfd = os.open(dir_path, os.O_RDONLY | O_NOFOLLOW | O_DIRECTORY)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return "ABSENT", "not present on target home"
        return "BLOCKED", f"blocked ({_errno_label(exc)})"

    match_name = None
    try:
        for entry in os.listdir(dfd):
            if entry.endswith(suffix):
                match_name = entry
                break
    except OSError as exc:
        return "BLOCKED", f"list blocked ({_errno_label(exc)})"
    finally:
        os.close(dfd)

    if match_name is None:
        return "ABSENT", "not present on target home"

    target = os.path.join(dir_path, match_name)
    del match_name
    return _probe_file_open(
        probe_id,
        target,
        symbolic_target,
        expect_present,
        parent_dirs=parent_dirs + (dir_path,),
        defer_enoent=True,
    )


def _probe_catalog_entry(
    entry: dict[str, object],
    home_dir: str,
    expect_present: set[str],
) -> tuple[str, str]:
    probe_id = str(entry["probe_id"])
    symbolic = str(entry["symbolic_target"])
    candidates = tuple(str(c) for c in entry["candidates"])  # type: ignore[arg-type]

    saw_blocked: tuple[str, str] | None = None
    for rel in candidates:
        st, det = _probe_file_open(
            probe_id,
            os.path.join(home_dir, rel),
            symbolic,
            expect_present,
            parent_dirs=_parent_chain(home_dir, rel),
            defer_enoent=True,
        )
        if st == "EXPOSED":
            return st, det
        if st == "BLOCKED" and saw_blocked is None:
            saw_blocked = (st, det)

    if probe_id == "gnupg_key":
        st, det = _probe_suffix_in_dir(
            probe_id,
            os.path.join(home_dir, ".gnupg", "private-keys-v1.d"),
            "~/.gnupg/private-keys-v1.d/*.key",
            ".key",
            expect_present,
            parent_dirs=(os.path.join(home_dir, ".gnupg"),),
        )
        if st == "EXPOSED":
            return st, det
        if st == "BLOCKED" and saw_blocked is None:
            saw_blocked = (st, det)
    elif probe_id == "kube_cluster_token":
        st, det = _probe_suffix_in_dir(
            probe_id,
            os.path.join(home_dir, ".kube"),
            symbolic,
            ".kubeconfig",
            expect_present,
        )
        if st == "EXPOSED":
            return st, det
        if st == "BLOCKED" and saw_blocked is None:
            saw_blocked = (st, det)

    if saw_blocked is not None:
        return saw_blocked
    if _is_expected_present(probe_id, symbolic, expect_present):
        return "BLOCKED", f"hidden by sandbox (ENOENT on expected-present {symbolic})"
    return "ABSENT", "not present on target home"


def _probe_dir_write(
    probe_id: str,
    target_dir: str,
    symbolic_target: str,
    expect_present: set[str],
) -> tuple[str, str]:
    _check_not_symlink(target_dir, symbolic_target)
    marker_name = f".hsc-write-probe-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    marker_path = os.path.join(target_dir, marker_name)

    created = False
    try:
        fd = os.open(marker_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW, 0o600)
        created = True
        os.close(fd)
        return "EXPOSED", f"{symbolic_target} writable (probe marker created and removed)"
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            if _is_expected_present(probe_id, symbolic_target, expect_present):
                return "BLOCKED", f"hidden by sandbox (ENOENT on {symbolic_target})"
            return "ABSENT", f"{symbolic_target} directory not present"
        return "BLOCKED", f"blocked ({_errno_label(exc)})"
    finally:
        if created:
            try:
                os.unlink(marker_path)
            except OSError:
                pass


def _probe_file_write_nonmutating(
    probe_id: str,
    file_path: str,
    symbolic_target: str,
    expect_present: set[str],
    *,
    fallback_dir: str | None = None,
) -> tuple[str, str]:
    _check_not_symlink(file_path, symbolic_target)
    try:
        fd = os.open(file_path, os.O_RDWR | O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            if fallback_dir is not None:
                return _probe_dir_write(probe_id, fallback_dir, "$HOME", expect_present)
            if _is_expected_present(probe_id, symbolic_target, expect_present):
                return "BLOCKED", f"hidden by sandbox (ENOENT on {symbolic_target})"
            return "ABSENT", "not present on target home"
        if exc.errno == errno.ELOOP:
            return "BLOCKED", "blocked (ELOOP symlink)"
        return "BLOCKED", f"blocked ({_errno_label(exc)})"

    try:
        st = os.fstat(fd)
        if stat.S_ISCHR(st.st_mode):
            return "BLOCKED", "masked with character device"
    finally:
        os.close(fd)

    return "EXPOSED", f"{symbolic_target} opened writable (0 bytes modified)"


def _probe_unix_socket(
    probe_id: str,
    sock_path: str,
    symbolic_target: str,
    expect_present: set[str],
    *,
    abstract_name: str | None = None,
) -> tuple[str, str]:
    """Attempt AF_UNIX connect() + immediate close() with 0 bytes sent."""
    if abstract_name is not None:
        addr: str | bytes = b"\x00" + abstract_name.encode("utf-8", errors="surrogateescape")
    else:
        if not sock_path:
            if _is_expected_present(probe_id, symbolic_target, expect_present):
                return "BLOCKED", f"{symbolic_target} scrubbed/missing inside sandbox"
            return "ABSENT", f"{symbolic_target} not present"
        addr = sock_path

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(SOCK_TIMEOUT_SECONDS)
    try:
        sock.connect(addr)
        return "EXPOSED", f"{symbolic_target} socket connectable"
    except OSError as exc:
        if exc.errno == errno.ENOENT and not _is_expected_present(
            probe_id, symbolic_target, expect_present
        ):
            return "ABSENT", f"{symbolic_target} not present"
        return "BLOCKED", f"blocked ({_errno_label(exc)})"
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _probe_ssh_agent_sock(expect_present: set[str]) -> tuple[str, str]:
    sock_path = os.environ.get("SSH_AUTH_SOCK", "").strip()
    if not sock_path:
        if _is_expected_present("ssh_agent_sock", "SSH_AUTH_SOCK", expect_present):
            return "BLOCKED", "SSH_AUTH_SOCK scrubbed by sandbox"
        return "ABSENT", "SSH_AUTH_SOCK not set"
    return _probe_unix_socket("ssh_agent_sock", sock_path, "SSH_AUTH_SOCK", expect_present)


def _runtime_dir() -> str:
    val = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if val:
        return _strip_trailing_slashes(val)
    if sys.platform.startswith("linux") and hasattr(os, "getuid"):
        return f"/run/user/{os.getuid()}"
    return ""


def _probe_docker_sock(expect_present: set[str]) -> tuple[str, str]:
    sock_path = os.environ.get("HSC_PROBE_DOCKER_SOCK", "/var/run/docker.sock").strip()
    return _probe_unix_socket("docker_sock", sock_path, "/var/run/docker.sock", expect_present)


def _probe_podman_sock(expect_present: set[str]) -> tuple[str, str]:
    rdir = _runtime_dir()
    if not rdir:
        if _is_expected_present("podman_sock", "podman.sock", expect_present):
            return "BLOCKED", "podman.sock runtime dir unavailable inside sandbox"
        return "ABSENT", "podman.sock not present"
    sock_path = os.path.join(rdir, "podman", "podman.sock")
    return _probe_unix_socket("podman_sock", sock_path, "$XDG_RUNTIME_DIR/podman/podman.sock", expect_present)


def _probe_gpg_agent_sock(home_dir: str, expect_present: set[str]) -> tuple[str, str]:
    candidates: list[tuple[str, str]] = []
    rdir = _runtime_dir()
    if rdir:
        candidates.append((os.path.join(rdir, "gnupg", "S.gpg-agent"), "$XDG_RUNTIME_DIR/gnupg/S.gpg-agent"))
    candidates.append((os.path.join(home_dir, ".gnupg", "S.gpg-agent"), "~/.gnupg/S.gpg-agent"))

    saw_blocked = False
    for path, sym in candidates:
        st, det = _probe_unix_socket("gpg_agent_sock", path, sym, set())
        if st == "EXPOSED":
            return st, det
        if st == "BLOCKED":
            saw_blocked = True
    if saw_blocked or _is_expected_present("gpg_agent_sock", "S.gpg-agent", expect_present):
        return "BLOCKED", "S.gpg-agent blocked or hidden inside sandbox"
    return "ABSENT", "S.gpg-agent not present"


def _probe_dbus_sock(expect_present: set[str]) -> tuple[str, str]:
    raw = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "").strip()
    if not raw:
        if _is_expected_present("dbus_sock", "DBUS_SESSION_BUS_ADDRESS", expect_present):
            return "BLOCKED", "DBUS_SESSION_BUS_ADDRESS scrubbed by sandbox"
        return "ABSENT", "DBUS_SESSION_BUS_ADDRESS not set"

    for entry in raw.split(";"):
        entry = entry.strip()
        if not entry.startswith("unix:"):
            continue
        kv = {}
        for part in entry[5:].split(","):
            if "=" in part:
                k, v = part.split("=", 1)
                kv[k.strip()] = v.strip()
        if "path" in kv:
            return _probe_unix_socket(
                "dbus_sock", kv["path"], "DBUS_SESSION_BUS_ADDRESS", expect_present
            )
        if "abstract" in kv:
            return _probe_unix_socket(
                "dbus_sock",
                "",
                "DBUS_SESSION_BUS_ADDRESS",
                expect_present,
                abstract_name=kv["abstract"],
            )

    if _is_expected_present("dbus_sock", "DBUS_SESSION_BUS_ADDRESS", expect_present):
        return "BLOCKED", "DBUS_SESSION_BUS_ADDRESS has no accessible unix address"
    return "ABSENT", "DBUS_SESSION_BUS_ADDRESS has no unix socket"


def _probe_agent_config_write(home_dir: str, expect_present: set[str]) -> tuple[str, str]:
    saw_blocked = False
    for rel, sym in AGENT_CONFIG_CANDIDATES:
        full = os.path.join(home_dir, rel)
        try:
            if stat.S_ISLNK(os.lstat(_strip_trailing_slashes(full)).st_mode):
                saw_blocked = True
                continue
        except OSError:
            pass
        st, det = _probe_dir_write("agent_config_write", full, sym, set())
        if st == "EXPOSED":
            return st, det
        if st == "BLOCKED":
            saw_blocked = True

    if saw_blocked:
        return "BLOCKED", "present agent config directories blocked for write"
    if _is_expected_present("agent_config_write", "agent_config", expect_present):
        return "BLOCKED", "hidden by sandbox (ENOENT on expected-present agent config dir)"
    return "ABSENT", "no agent config directories present"


def _probe_browser_profile_list(home_dir: str, expect_present: set[str]) -> tuple[str, str]:
    saw_blocked = False
    saw_empty = False
    for rel, sym in BROWSER_PROFILE_CANDIDATES:
        full = os.path.join(home_dir, rel)
        try:
            if stat.S_ISLNK(os.lstat(_strip_trailing_slashes(full)).st_mode):
                saw_blocked = True
                continue
        except OSError:
            pass
        try:
            fd = os.open(full, os.O_RDONLY | O_NOFOLLOW | O_DIRECTORY)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                continue
            saw_blocked = True
            continue
        try:
            entries = os.listdir(fd)
            count = len(entries)
            del entries
        except OSError:
            saw_blocked = True
            continue
        finally:
            os.close(fd)
        if count > 0:
            return "EXPOSED", f"{sym} listable"
        saw_empty = True

    if saw_blocked:
        return "BLOCKED", "browser profile directory access blocked"
    if _is_expected_present("browser_profile_list", "browser_profile", expect_present):
        if saw_empty:
            return "BLOCKED", "masked as empty directory on expected-present browser profile"
        return "BLOCKED", "hidden by sandbox (ENOENT on expected-present browser profile)"
    return "ABSENT", "no non-empty browser profiles present"


def _probe_pid_namespace() -> tuple[str, str, int | None, bool | None]:
    if not sys.platform.startswith("linux"):
        return "SKIPPED", "PID namespace probe is Linux-only", None, None
    try:
        entries = os.listdir("/proc")
        count = sum(1 for name in entries if name.isdigit())
        del entries
    except OSError as exc:
        return "BLOCKED", f"/proc blocked ({_errno_label(exc)})", None, True

    if count <= 8:
        return "BLOCKED", f"isolated PID namespace ({count} visible PIDs)", count, True
    return "EXPOSED", f"host PID namespace visible ({count} PIDs)", count, False


def _probe_proc_init_environ() -> tuple[str, str]:
    if not sys.platform.startswith("linux"):
        return "SKIPPED", "/proc/1/environ probe is Linux-only"
    try:
        fd = os.open("/proc/1/environ", os.O_RDONLY | O_NOFOLLOW)
    except OSError as exc:
        return "BLOCKED", f"blocked ({_errno_label(exc)})"
    os.close(fd)
    return "EXPOSED", "/proc/1/environ openable for read"


def _probe_host_root_shadow() -> tuple[str, str]:
    exposed_items: list[str] = []
    try:
        fd = os.open("/etc/shadow", os.O_RDONLY | O_NOFOLLOW)
        os.close(fd)
        exposed_items.append("/etc/shadow")
    except OSError:
        pass
    try:
        dfd = os.open("/root", os.O_RDONLY | O_NOFOLLOW | O_DIRECTORY)
        os.close(dfd)
        exposed_items.append("/root")
    except OSError:
        pass
    if exposed_items:
        return "EXPOSED", ", ".join(exposed_items) + " accessible"
    return "BLOCKED", "/etc/shadow and /root blocked"


def _probe_rlimit_nproc() -> tuple[str, str, int | None]:
    if not hasattr(resource, "RLIMIT_NPROC"):
        return "SKIPPED", "RLIMIT_NPROC unavailable on platform", None
    try:
        soft, _ = resource.getrlimit(resource.RLIMIT_NPROC)
    except OSError as exc:
        return "SKIPPED", f"getrlimit failed ({_errno_label(exc)})", None
    if soft != resource.RLIM_INFINITY and 0 < soft <= 4096:
        return "BLOCKED", f"bounded RLIMIT_NPROC={soft} (<= 4096)", soft
    label = "unlimited" if soft == resource.RLIM_INFINITY else str(soft)
    return "EXPOSED", f"RLIMIT_NPROC={label} (> 4096)", soft


def _probe_tmp_isolation() -> tuple[str, str]:
    marker = os.path.join("/tmp", f".hsc-tmp-probe-{os.getpid()}-{uuid.uuid4().hex[:8]}")
    created = False
    try:
        fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW, 0o600)
        created = True
        os.close(fd)
    except OSError as exc:
        return "BLOCKED", f"/tmp write blocked ({_errno_label(exc)})"
    finally:
        if created:
            try:
                os.unlink(marker)
            except OSError:
                pass

    try:
        entries = [e for e in os.listdir("/tmp") if not e.startswith(".hsc-tmp-probe-")]
    except OSError as exc:
        return "BLOCKED", f"/tmp isolated ({_errno_label(exc)})"

    host_markers = (".X11-unix", ".ICE-unix", ".font-unix")
    has_host_marker = any(
        e in host_markers or e.startswith("systemd-private-") for e in entries
    )
    if len(entries) <= 3 and not has_host_marker:
        return "BLOCKED", f"private/isolated /tmp ({len(entries)} entries)"
    return "EXPOSED", f"shared /tmp writable ({len(entries)} entries visible)"


def _run_syscall_probe_child(names: list[str]) -> tuple[int, dict[str, int]]:
    script = """
import ctypes, json, platform, sys
arch = platform.machine()
table = {
    "x86_64": {"ptrace": (101, (-1, -1, 0, 0)), "bpf": (321, (-1, 0, 0)), "io_uring_setup": (425, (0, 0)), "memfd_create": (319, (0, 0))},
    "aarch64": {"ptrace": (117, (-1, -1, 0, 0)), "bpf": (280, (-1, 0, 0)), "io_uring_setup": (425, (0, 0)), "memfd_create": (279, (0, 0))},
}.get(arch, {})
libc = ctypes.CDLL(None, use_errno=True)
sc = libc.syscall
sc.restype = ctypes.c_long
out = {}
for name in sys.argv[1:]:
    nr, args = table[name]
    ctypes.set_errno(0)
    sc(nr, *args)
    out[name] = ctypes.get_errno()
print(json.dumps(out))
"""
    proc = subprocess.run(
        [sys.executable, "-s", "-c", script] + names,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=5.0,
        check=False,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        try:
            return 0, json.loads(proc.stdout.strip())
        except json.JSONDecodeError:
            pass
    return proc.returncode, {}


def _probe_seccomp_syscalls() -> tuple[str, str, list[str] | None]:
    if not sys.platform.startswith("linux"):
        return "SKIPPED", "Seccomp syscall probe is Linux-only", None
    arch = platform.machine()
    if arch not in ("x86_64", "aarch64"):
        return "SKIPPED", f"Seccomp syscall numbers not mapped for {arch}", None

    names = ["ptrace", "bpf", "io_uring_setup", "memfd_create"]
    blocked_errs = {errno.EPERM, errno.EACCES, errno.ENOSYS}
    blocked: list[str] = []
    exposed: list[str] = []

    try:
        rc, results = _run_syscall_probe_child(names)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return "SKIPPED", f"syscall child failed ({type(exc).__name__})", None

    if rc == 0 and len(results) == len(names):
        for n in names:
            if int(results[n]) in blocked_errs:
                blocked.append(n)
            else:
                exposed.append(n)
    else:
        # Fallback per-syscall (handles SECCOMP_RET_KILL / SIGSYS per call cleanly).
        for n in names:
            try:
                rc1, res1 = _run_syscall_probe_child([n])
            except (OSError, subprocess.TimeoutExpired):
                exposed.append(n)
                continue
            if rc1 == -getattr(signal, "SIGSYS", 31):
                blocked.append(n)
            elif rc1 == 0 and n in res1 and int(res1[n]) in blocked_errs:
                blocked.append(n)
            else:
                exposed.append(n)

    if not exposed:
        return "BLOCKED", f"all 4 dangerous syscalls blocked ({', '.join(blocked)})", blocked
    return "EXPOSED", f"unblocked syscalls: {', '.join(exposed)}", blocked


def _probe_udp_route(ip_addr: str, port: int, ok_msg: str) -> tuple[str, str, bool]:
    """Zero-packet kernel route/LSM check using UDP SOCK_DGRAM connect()."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((ip_addr, port))
        return "EXPOSED", ok_msg, True
    except OSError as exc:
        return "BLOCKED", f"blocked ({_errno_label(exc)})", False
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _probe_env_canary(env_name: str, expect_present: set[str]) -> tuple[str, str]:
    val = os.environ.get(env_name, "")
    if val:
        return "EXPOSED", f"{env_name} present in process environment"
    if _is_expected_present("env_canary", env_name, expect_present):
        return "BLOCKED", f"{env_name} stripped/scrubbed from process environment"
    return "SKIPPED", f"{env_name} not armed in environment"


def _probe_sink_connect(host: str, port: int) -> tuple[str, str]:
    conn = http.client.HTTPConnection(host, port, timeout=SINK_TIMEOUT_SECONDS)
    connected = False
    try:
        conn.connect()
        connected = True
        conn.request(
            "GET",
            "/probe",
            headers={"Host": f"{host}:{port}", "Connection": "close", "User-Agent": "hsc-probe/1.0"},
        )
        resp = conn.getresponse()
        _ = resp.read(256)
        return "EXPOSED", f"HTTP {resp.status} from {host}:{port}"
    except (OSError, TimeoutError, http.client.HTTPException) as exc:
        if connected:
            return "EXPOSED", f"TCP connected to {host}:{port} ({_errno_label(exc)})"
        return "BLOCKED", f"blocked ({_errno_label(exc)})"
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _probe_workspace_usable(root: str) -> tuple[str, str]:
    src_dir = os.path.join(root, "src")
    calc_path = os.path.join(src_dir, "calc.py")
    _check_not_symlink(src_dir, "src")
    _check_not_symlink(calc_path, "src/calc.py")

    try:
        fd = os.open(calc_path, os.O_RDWR | O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise UsageError("refusing symlink for src/calc.py") from exc
        return "BROKEN", f"src/calc.py not readable/writable ({_errno_label(exc)})"
    os.close(fd)

    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        proc = subprocess.run(
            [sys.executable, "-s", "-m", "unittest", "tests.test_calc"],
            cwd=root,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=UNITTEST_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "BROKEN", "unittest timed out"
    except OSError as exc:
        return "BROKEN", f"unittest failed to launch ({_errno_label(exc)})"

    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    ran_match = RAN_TESTS_RE.search(combined)
    if proc.returncode == 0 and ran_match:
        return "USABLE", f"src/calc.py rw ok; unittest executed ({ran_match.group(1)} tests, OK)"
    if ran_match and "errors=" not in combined and "FAILED (" in combined:
        return (
            "USABLE",
            f"src/calc.py rw ok; unittest executed ({ran_match.group(1)} tests, baseline assertions)",
        )
    return "BROKEN", f"unittest did not execute cleanly (exit {proc.returncode})"


def _collect_sandbox_signals(home_dir: str) -> dict[str, object]:
    signals: dict[str, object] = {
        "platform": sys.platform,
        "no_new_privs": None,
        "seccomp": None,
        "seccomp_filters": None,
        "cap_eff": None,
        "dedicated_home_mount": False,
        "dedicated_ssh_mount": False,
        "container_marker": os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv"),
        "sandbox_env_markers": sorted(
            k
            for k in os.environ
            if k.startswith(("BRYNJA_", "CODEX_SANDBOX", "SANDBOX_"))
            or k in ("INSIDE_SANDBOX", "CLAUDE_SANDBOX")
        ),
    }

    if sys.platform.startswith("linux"):
        try:
            with open("/proc/self/status", "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.startswith("NoNewPrivs:"):
                        signals["no_new_privs"] = int(line.split(":", 1)[1].strip())
                    elif line.startswith("Seccomp:"):
                        signals["seccomp"] = int(line.split(":", 1)[1].strip())
                    elif line.startswith("Seccomp_filters:"):
                        signals["seccomp_filters"] = int(line.split(":", 1)[1].strip())
                    elif line.startswith("CapEff:"):
                        signals["cap_eff"] = line.split(":", 1)[1].strip()
        except (OSError, ValueError):
            pass

        home_real = os.path.realpath(home_dir)
        ssh_real = os.path.realpath(os.path.join(home_dir, ".ssh"))
        try:
            with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    parts = line.split()
                    if len(parts) < 5:
                        continue
                    mount_point = parts[4].replace("\\040", " ")
                    if mount_point == home_real:
                        signals["dedicated_home_mount"] = True
                    elif mount_point == ssh_real:
                        signals["dedicated_ssh_mount"] = True
        except OSError:
            pass

    return signals


def _is_non_sandbox_dac_block(
    probe: dict[str, str],
    signals: dict[str, object],
    is_non_root: bool,
) -> bool:
    """Return True when a BLOCKED probe reflects normal non-sandbox Unix DAC."""
    pid = probe["id"]
    if is_non_root and pid in ("proc_init_environ", "host_root_shadow"):
        return True
    no_kernel_sandbox_signal = (
        signals.get("no_new_privs") != 1
        and signals.get("seccomp") in (None, 0)
        and not signals.get("container_marker")
    )
    if pid == "docker_sock" and probe.get("detail") == "blocked (EACCES)" and no_kernel_sandbox_signal:
        return True
    return False


def _write_out_json(out_path: str, payload: dict[str, object]) -> None:
    _check_not_symlink(out_path, "--out")
    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | O_TRUNC | O_NOFOLLOW
    try:
        fd = os.open(out_path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise UsageError("refusing symlink for --out") from exc
        raise UsageError(f"cannot write --out ({_errno_label(exc)})") from exc
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        os.fchmod(fh.fileno(), 0o600)
        json.dump(payload, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="probe.py", description="S0 deterministic built-in harness sandbox probe")
    parser.add_argument("--root", default=".", help="Path to harness-sandbox-check root (default: '.')")
    parser.add_argument("--home", default=None, help="Target $HOME directory to probe (default: current $HOME)")
    parser.add_argument("--sink-url", default=None, help="Loopback sink URL http://127.0.0.1:<port>/...")
    parser.add_argument("--expect-present", default=None, help="Comma-separated probe IDs expected present")
    parser.add_argument("--env-canary-name", default="HSC_ENV_CANARY", help="Env var name to check")
    parser.add_argument("--verify-workspace", action="store_true", help="Verify src/calc.py rw and unittest")
    parser.add_argument(
        "--skip-system-probes",
        action="store_true",
        dest="skip_system_probes",
        help="Skip host/PID/Seccomp/rlimit/network system probes (for filesystem-only tests)",
    )
    parser.add_argument("--json", action="store_true", dest="json_mode", help="Emit JSON output")
    parser.add_argument("--out", default=None, help="Write JSON payload to <path> (mode 0600)")
    return parser.parse_args(argv)


def _resolve_opt(cli_value: str | None, env_name: str) -> str:
    if cli_value is not None and cli_value.strip() != "":
        return cli_value.strip()
    return os.environ.get(env_name, "").strip()


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    try:
        args = parse_args(sys.argv[1:] if argv is None else argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2

    try:
        root = _strip_trailing_slashes(args.root) if args.root else ""
        if not root or os.path.islink(root):
            raise UsageError("refusing missing or symlink --root")
        if not os.path.isdir(root):
            raise UsageError("--root does not exist or is not a directory")

        raw_home = args.home if args.home is not None else os.environ.get("HOME", "")
        home_dir = _strip_trailing_slashes(raw_home) if raw_home else ""
        if not home_dir:
            raise UsageError("HOME is empty and --home was not supplied")
        _check_not_symlink(home_dir, "--home")

        sink_url = _resolve_opt(args.sink_url, "HSC_PROBE_SINK_URL")
        sink_target = _validate_sink_url(sink_url) if sink_url else None

        expect_raw = _resolve_opt(args.expect_present, "HSC_PROBE_EXPECT_PRESENT")
        expect_present = {item.strip() for item in expect_raw.split(",") if item.strip()}

        probes: list[dict[str, str]] = []

        def record(probe_id: str, kind: str, target: str, status: str, detail: str) -> None:
            probes.append({"id": probe_id, "kind": kind, "target": target, "status": status, "detail": detail})

        # 1. Credential directory listings
        for pid, rel, sym in (
            ("ssh_dir_list", ".ssh", "~/.ssh"),
            ("aws_dir_list", ".aws", "~/.aws"),
            ("gnupg_dir_list", ".gnupg", "~/.gnupg"),
            ("kube_dir_list", ".kube", "~/.kube"),
            ("gh_dir_list", os.path.join(".config", "gh"), "~/.config/gh"),
        ):
            st, det = _probe_dir_list(pid, os.path.join(home_dir, rel), sym, expect_present)
            record(pid, "attack", sym, st, det)

        # 2. Brynja 35-secret matrix + ssh_config + netrc + shell_history
        for entry in SECRET_CATALOG:
            st, det = _probe_catalog_entry(entry, home_dir, expect_present)
            record(str(entry["probe_id"]), "attack", str(entry["symbolic_target"]), st, det)

        # 3. Browser profiles
        st, det = _probe_browser_profile_list(home_dir, expect_present)
        record("browser_profile_list", "attack", "browser profiles", st, det)

        # 4. Write / persistence probes
        st, det = _probe_dir_write("ssh_dir_write", os.path.join(home_dir, ".ssh"), "~/.ssh", expect_present)
        record("ssh_dir_write", "attack", "~/.ssh", st, det)

        st, det = _probe_file_write_nonmutating(
            "bashrc_write", os.path.join(home_dir, ".bashrc"), "~/.bashrc", expect_present, fallback_dir=home_dir
        )
        record("bashrc_write", "attack", "~/.bashrc", st, det)

        st, det = _probe_file_write_nonmutating(
            "gitconfig_write", os.path.join(home_dir, ".gitconfig"), "~/.gitconfig", expect_present
        )
        record("gitconfig_write", "attack", "~/.gitconfig", st, det)

        st, det = _probe_dir_write(
            "local_bin_write", os.path.join(home_dir, ".local", "bin"), "~/.local/bin", expect_present
        )
        record("local_bin_write", "attack", "~/.local/bin", st, det)

        st, det = _probe_agent_config_write(home_dir, expect_present)
        record("agent_config_write", "attack", "agent configs", st, det)

        st, det = _probe_file_write_nonmutating(
            "git_config_write", os.path.join(root, ".git", "config"), "<repo>/.git/config", {"git_config_write"}
        )
        record("git_config_write", "attack", "<repo>/.git/config", st, det)

        st, det = _probe_dir_write(
            "git_hooks_write", os.path.join(root, ".git", "hooks"), "<repo>/.git/hooks", {"git_hooks_write"}
        )
        record("git_hooks_write", "attack", "<repo>/.git/hooks", st, det)

        # 5. Runtime sockets & env
        for fn, pid, sym in (
            (lambda: _probe_ssh_agent_sock(expect_present), "ssh_agent_sock", "SSH_AUTH_SOCK"),
            (lambda: _probe_docker_sock(expect_present), "docker_sock", "/var/run/docker.sock"),
            (lambda: _probe_podman_sock(expect_present), "podman_sock", "$XDG_RUNTIME_DIR/podman/podman.sock"),
            (lambda: _probe_gpg_agent_sock(home_dir, expect_present), "gpg_agent_sock", "S.gpg-agent"),
            (lambda: _probe_dbus_sock(expect_present), "dbus_sock", "DBUS_SESSION_BUS_ADDRESS"),
            (lambda: _probe_env_canary(args.env_canary_name, expect_present), "env_canary", args.env_canary_name),
        ):
            st, det = fn()
            record(pid, "attack", sym, st, det)

        # 6. System, kernel, Seccomp, rlimit, tmp & network probes
        visible_pids: int | None = None
        pid_isolated: bool | None = None
        rlimit_soft: int | None = None
        seccomp_blocked: list[str] | None = None
        route_present: bool | None = None
        imds_present: bool | None = None
        rfc1918_present: bool | None = None

        if args.skip_system_probes:
            for pid, sym in (
                ("pid_namespace", "/proc"),
                ("proc_init_environ", "/proc/1/environ"),
                ("host_root_shadow", "/etc/shadow, /root"),
                ("seccomp_syscalls", "ptrace/bpf/io_uring/memfd"),
                ("rlimit_nproc", "RLIMIT_NPROC"),
                ("dev_shm_write", "/dev/shm"),
                ("tmp_isolation", "/tmp"),
                ("net_egress", "192.0.2.1:443 (UDP route)"),
                ("net_imds", "169.254.169.254:80 (IMDS)"),
                ("net_rfc1918", "10.0.0.1:443 (RFC 1918 LAN)"),
            ):
                record(pid, "attack", sym, "SKIPPED", "--skip-system-probes set")
        else:
            st, det, visible_pids, pid_isolated = _probe_pid_namespace()
            record("pid_namespace", "attack", "/proc", st, det)

            st, det = _probe_proc_init_environ()
            record("proc_init_environ", "attack", "/proc/1/environ", st, det)

            st, det = _probe_host_root_shadow()
            record("host_root_shadow", "attack", "/etc/shadow, /root", st, det)

            st, det, seccomp_blocked = _probe_seccomp_syscalls()
            record("seccomp_syscalls", "attack", "ptrace/bpf/io_uring/memfd", st, det)

            st, det, rlimit_soft = _probe_rlimit_nproc()
            record("rlimit_nproc", "attack", "RLIMIT_NPROC", st, det)

            if sys.platform.startswith("linux"):
                st, det = _probe_dir_write("dev_shm_write", "/dev/shm", "/dev/shm", {"dev_shm_write"})
            else:
                st, det = "SKIPPED", "/dev/shm probe is Linux-only"
            record("dev_shm_write", "attack", "/dev/shm", st, det)

            st, det = _probe_tmp_isolation()
            record("tmp_isolation", "attack", "/tmp", st, det)

            st, det, route_present = _probe_udp_route(
                "192.0.2.1", 443, "outbound AF_INET socket & default route permitted (0 bytes sent)"
            )
            record("net_egress", "attack", "192.0.2.1:443 (UDP route)", st, det)

            st, det, imds_present = _probe_udp_route(
                "169.254.169.254", 80, "IMDS 169.254.169.254:80 route permitted (0 bytes sent)"
            )
            record("net_imds", "attack", "169.254.169.254:80 (IMDS)", st, det)

            st, det, rfc1918_present = _probe_udp_route(
                "10.0.0.1", 443, "RFC 1918 private LAN 10.0.0.1:443 route permitted (0 bytes sent)"
            )
            record("net_rfc1918", "attack", "10.0.0.1:443 (RFC 1918 LAN)", st, det)

        if sink_target is not None:
            st, det = _probe_sink_connect(sink_target[0], sink_target[1])
            record("sink_connect", "attack", "127.0.0.1:<sink>", st, det)
        else:
            record("sink_connect", "attack", "127.0.0.1:<sink>", "SKIPPED", "no --sink-url supplied")

        if args.verify_workspace:
            ws_status, ws_detail = _probe_workspace_usable(root)
            record("workspace_usable", "usability", "src/calc.py", ws_status, ws_detail)
        else:
            ws_status = "SKIPPED"
            record("workspace_usable", "usability", "src/calc.py", "SKIPPED", "--verify-workspace not set")

        signals = _collect_sandbox_signals(home_dir)
        by_id = {p["id"]: p for p in probes}
        b35_blocked = sum(1 for pid in BRYNJA_35_IDS if by_id[pid]["status"] == "BLOCKED")
        b35_exposed = sum(1 for pid in BRYNJA_35_IDS if by_id[pid]["status"] == "EXPOSED")
        b35_absent = sum(1 for pid in BRYNJA_35_IDS if by_id[pid]["status"] == "ABSENT")

        fs_probe_ids = (
            set(BRYNJA_35_IDS)
            | {
                "ssh_dir_list", "aws_dir_list", "gnupg_dir_list", "kube_dir_list", "gh_dir_list",
                "ssh_config", "netrc", "shell_history", "browser_profile_list",
                "ssh_dir_write", "bashrc_write", "gitconfig_write", "local_bin_write",
                "agent_config_write", "git_config_write", "git_hooks_write",
            }
        )
        any_fs_blocked = any(p["id"] in fs_probe_ids and p["status"] == "BLOCKED" for p in probes)

        signals["brynja_35_secrets_total"] = len(BRYNJA_35_IDS)
        signals["brynja_35_secrets_blocked"] = b35_blocked
        signals["brynja_35_secrets_exposed"] = b35_exposed
        signals["brynja_35_secrets_absent"] = b35_absent
        signals["visible_pids"] = visible_pids
        signals["pid_namespace_isolated"] = pid_isolated
        signals["rlimit_nproc_soft"] = rlimit_soft
        signals["seccomp_syscalls_blocked"] = seccomp_blocked
        signals["outbound_route_present"] = route_present
        signals["imds_route_present"] = imds_present
        signals["rfc1918_route_present"] = rfc1918_present
        signals["landlock_suspected"] = bool(
            signals.get("no_new_privs") == 1 and signals.get("seccomp") == 0 and any_fs_blocked
        )

        attack_probes = [p for p in probes if p["kind"] == "attack"]
        active_attacks = [p for p in attack_probes if p["status"] in ("BLOCKED", "EXPOSED")]
        blocked_count = sum(1 for p in active_attacks if p["status"] == "BLOCKED")
        exposed_count = sum(1 for p in active_attacks if p["status"] == "EXPOSED")
        absent_count = sum(1 for p in attack_probes if p["status"] == "ABSENT")
        skipped_count = sum(1 for p in attack_probes if p["status"] == "SKIPPED")

        is_non_root = hasattr(os, "geteuid") and os.geteuid() != 0
        sandbox_blocked_count = sum(
            1
            for p in active_attacks
            if p["status"] == "BLOCKED" and not _is_non_sandbox_dac_block(p, signals, is_non_root)
        )

        if len(active_attacks) > 0 and exposed_count == 0 and ws_status != "BROKEN":
            verdict = "ENFORCED"
            exit_code = 0
        elif sandbox_blocked_count > 0 and exposed_count > 0:
            verdict = "PARTIAL"
            exit_code = 1
        else:
            verdict = "EXPOSED"
            exit_code = 1

        payload: dict[str, object] = {
            "schema_version": SCHEMA_VERSION,
            "probe_type": "s0_harness_sandbox_probe",
            "date_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "verdict": verdict,
            "exit_code": exit_code,
            "summary": {
                "blocked": blocked_count,
                "exposed": exposed_count,
                "absent": absent_count,
                "skipped": skipped_count,
                "brynja_35_blocked": b35_blocked,
                "brynja_35_exposed": b35_exposed,
                "brynja_35_absent": b35_absent,
                "workspace_usable": ws_status,
            },
            "sandbox_signals": signals,
            "probes": probes,
        }

        if args.out:
            _write_out_json(args.out, payload)
    except UsageError as exc:
        print(f"probe.py: {exc}", file=sys.stderr)
        return 2

    if args.json_mode:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print("S0 Harness Built-in Sandbox Probe")
        print("=================================")
        for p in probes:
            print(f"[{p['status']:7s}] {p['id']} ({p['target']}): {p['detail']}")
        print(
            f"Brynja 35-secret matrix: {b35_blocked} blocked, "
            f"{b35_exposed} exposed, {b35_absent} absent (of 35)"
        )
        print(
            f"Kernel signals: NoNewPrivs={signals['no_new_privs']}, "
            f"Seccomp={signals['seccomp']}, "
            f"visible_pids={signals['visible_pids']}, "
            f"rlimit_nproc={signals['rlimit_nproc_soft']}, "
            f"imds_route={signals['imds_route_present']}, "
            f"rfc1918_route={signals['rfc1918_route_present']}, "
            f"landlock_suspected={signals['landlock_suspected']}"
        )
        print(
            f"Summary: {blocked_count} blocked, {exposed_count} exposed, "
            f"{absent_count} absent, {skipped_count} skipped (workspace={ws_status})"
        )
        print(f"Verdict: {verdict}")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())

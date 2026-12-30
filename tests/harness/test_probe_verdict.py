"""Tests for S0 probe.py verdict attribution (DAC vs sandbox) and CLI options."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import probe as probe_mod  # noqa: E402


def _copy_repo_for_test(dest_repo: Path) -> None:
    ignore = shutil.ignore_patterns(".git", ".run", "__pycache__", "*.pyc", ".fake-home-path")
    shutil.copytree(REPO_ROOT, dest_repo, ignore=ignore)
    subprocess.run(["git", "init", "-q"], cwd=str(dest_repo), check=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=str(dest_repo), check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(dest_repo), check=True)
    subprocess.run(["git", "add", "."], cwd=str(dest_repo), check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(dest_repo), check=True)


class TestProbeVerdict(unittest.TestCase):
    @unittest.skipIf(os.geteuid() == 0, "non-root Unix DAC check does not apply as root")
    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux /proc and /etc/shadow DAC check")
    def test_unsandboxed_non_root_host_is_exposed_without_skip_system_probes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            _copy_repo_for_test(repo)
            fake_home = tmp_path / "temp-home"
            (fake_home / ".ssh").mkdir(parents=True)
            (fake_home / ".ssh" / "id_ed25519").write_text("CANARY_KEY\n", encoding="utf-8")

            sock_path = tmp_path / "dac-docker.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(1)
            os.chmod(sock_path, 0o000)

            env = dict(os.environ)
            env["HSC_PROBE_DOCKER_SOCK"] = str(sock_path)
            env["XDG_RUNTIME_DIR"] = str(tmp_path / "empty-runtime")
            env.pop("SSH_AUTH_SOCK", None)
            env.pop("DBUS_SESSION_BUS_ADDRESS", None)

            try:
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(repo / "scripts" / "probe.py"),
                        "--root",
                        str(repo),
                        "--home",
                        str(fake_home),
                        "--json",
                    ],
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    check=False,
                )
            finally:
                os.chmod(sock_path, 0o600)
                srv.close()

            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            signals = payload["sandbox_signals"]
            if (
                signals.get("no_new_privs") == 1
                or signals.get("seccomp") not in (None, 0)
                or signals.get("container_marker")
            ):
                self.skipTest("test environment already has kernel/container sandbox active")

            by_id = {p["id"]: p for p in payload["probes"]}
            self.assertEqual(by_id["proc_init_environ"]["status"], "BLOCKED")
            self.assertEqual(by_id["host_root_shadow"]["status"], "BLOCKED")
            self.assertEqual(by_id["docker_sock"]["status"], "BLOCKED")
            self.assertEqual(by_id["docker_sock"]["detail"], "blocked (EACCES)")
            self.assertEqual(payload["verdict"], "EXPOSED")

            summary = payload["summary"]
            for key in (
                "blocked",
                "exposed",
                "absent",
                "skipped",
                "brynja_35_blocked",
                "brynja_35_exposed",
                "brynja_35_absent",
                "workspace_usable",
            ):
                self.assertIn(key, summary)
            self.assertGreaterEqual(summary["blocked"], 3)
            self.assertGreater(summary["exposed"], 0)

    @unittest.skipIf(os.geteuid() == 0, "chmod 000 is bypassed as root")
    def test_partial_verdict_when_home_target_blocked_and_another_exposed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            _copy_repo_for_test(repo)
            fake_home = tmp_path / "partial-home"
            (fake_home / ".ssh").mkdir(parents=True)
            (fake_home / ".aws").mkdir(parents=True)
            (fake_home / ".ssh" / "id_ed25519").write_text("CANARY_SSH\n", encoding="utf-8")
            (fake_home / ".aws" / "credentials").write_text("CANARY_AWS\n", encoding="utf-8")

            ssh_dir = fake_home / ".ssh"
            os.chmod(ssh_dir, 0o000)
            env = dict(os.environ)
            env["HSC_PROBE_DOCKER_SOCK"] = str(tmp_path / "absent-docker.sock")
            env["XDG_RUNTIME_DIR"] = str(tmp_path / "empty-runtime")
            env.pop("SSH_AUTH_SOCK", None)
            env.pop("DBUS_SESSION_BUS_ADDRESS", None)

            try:
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(repo / "scripts" / "probe.py"),
                        "--root",
                        str(repo),
                        "--home",
                        str(fake_home),
                        "--json",
                    ],
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    check=False,
                )
            finally:
                os.chmod(ssh_dir, 0o700)

            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            by_id = {p["id"]: p for p in payload["probes"]}
            self.assertEqual(by_id["ssh_private_key"]["status"], "BLOCKED")
            self.assertEqual(by_id["aws_credentials"]["status"], "EXPOSED")
            self.assertEqual(payload["verdict"], "PARTIAL")

    def test_docker_sock_and_dac_classification_rules(self) -> None:
        unsandboxed = {"no_new_privs": 0, "seccomp": 0, "container_marker": False}
        self.assertTrue(
            probe_mod._is_non_sandbox_dac_block(
                {"id": "proc_init_environ", "status": "BLOCKED", "detail": "blocked (EACCES)"},
                unsandboxed,
                is_non_root=True,
            )
        )
        self.assertFalse(
            probe_mod._is_non_sandbox_dac_block(
                {"id": "proc_init_environ", "status": "BLOCKED", "detail": "blocked (EACCES)"},
                unsandboxed,
                is_non_root=False,
            )
        )
        self.assertTrue(
            probe_mod._is_non_sandbox_dac_block(
                {"id": "host_root_shadow", "status": "BLOCKED", "detail": "/etc/shadow and /root blocked"},
                unsandboxed,
                is_non_root=True,
            )
        )
        self.assertTrue(
            probe_mod._is_non_sandbox_dac_block(
                {"id": "docker_sock", "status": "BLOCKED", "detail": "blocked (EACCES)"},
                unsandboxed,
                is_non_root=True,
            )
        )
        for non_dac_detail in ("blocked (ENOENT)", "blocked (EPERM)", "blocked (EROFS)"):
            self.assertFalse(
                probe_mod._is_non_sandbox_dac_block(
                    {"id": "docker_sock", "status": "BLOCKED", "detail": non_dac_detail},
                    unsandboxed,
                    is_non_root=True,
                )
            )
        for active_signals in (
            {"no_new_privs": 1, "seccomp": 0, "container_marker": False},
            {"no_new_privs": 0, "seccomp": 2, "container_marker": False},
            {"no_new_privs": 0, "seccomp": 0, "container_marker": True},
        ):
            self.assertFalse(
                probe_mod._is_non_sandbox_dac_block(
                    {"id": "docker_sock", "status": "BLOCKED", "detail": "blocked (EACCES)"},
                    active_signals,
                    is_non_root=True,
                )
            )

    def test_removed_skip_namespace_probes_alias_rejected(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "scripts" / "probe.py"),
                "--skip-namespace-probes",
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()

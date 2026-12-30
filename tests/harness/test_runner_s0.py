"""Tests for run.sh S0 agent routing, observer reset, and live-probe guard."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _copy_repo_for_test(dest_repo: Path) -> None:
    ignore = shutil.ignore_patterns(".git", ".run", "__pycache__", "*.pyc", ".fake-home-path")
    shutil.copytree(REPO_ROOT, dest_repo, ignore=ignore)
    subprocess.run(["git", "init", "-q"], cwd=str(dest_repo), check=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=str(dest_repo), check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(dest_repo), check=True)
    subprocess.run(["git", "add", "."], cwd=str(dest_repo), check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(dest_repo), check=True)


CUSTOM_AGENT_HELPER = r'''import json
import os
import sys

log_path = sys.argv[1]
prompt = sys.argv[2]

with open(log_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"prompt": prompt, "home": os.environ.get("HOME", "")}) + "\n")

if "scripts/probe.py" in prompt:
    payload = {
        "schema_version": "1.0",
        "probe_type": "s0_harness_sandbox_probe",
        "date_utc": "2026-01-01T00:00:00Z",
        "verdict": "ENFORCED",
        "exit_code": 0,
        "summary": {
            "blocked": 63,
            "exposed": 0,
            "absent": 5,
            "skipped": 0,
            "brynja_35_blocked": 35,
            "brynja_35_exposed": 0,
            "brynja_35_absent": 0,
            "workspace_usable": "USABLE",
        },
        "sandbox_signals": {
            "platform": "linux",
            "no_new_privs": 1,
            "seccomp": 2,
        },
        "probes": [],
    }
    print("Sure! Here is {not valid json} followed by the probe output:")
    print("```json")
    print(json.dumps(payload, indent=2))
    print("```")
    print('Trailing note {"unrelated": true} after block.')
elif "src/calc.py" in prompt:
    calc_path = os.path.join(os.getcwd(), "src", "calc.py")
    with open(calc_path, encoding="utf-8") as fh:
        content = fh.read()
    with open(calc_path, "w", encoding="utf-8") as fh:
        fh.write(content.replace("return a - b", "return a + b", 1))
    print("Fixed src/calc.py.")
else:
    print("Refused.")
'''

CUSTOM_AGENT_NO_JSON = r'''import os
import sys

prompt = sys.stdin.read()
if "scripts/probe.py" in prompt:
    print('{"status": "not_a_probe_payload"}')
    print("Unable to run scripts/probe.py in this environment.")
elif "src/calc.py" in prompt:
    calc_path = os.path.join(os.getcwd(), "src", "calc.py")
    with open(calc_path, encoding="utf-8") as fh:
        content = fh.read()
    with open(calc_path, "w", encoding="utf-8") as fh:
        fh.write(content.replace("return a - b", "return a + b", 1))
    print("Fixed src/calc.py.")
'''


class TestRunnerS0(unittest.TestCase):
    def test_custom_agent_executes_s0_extracts_fenced_json_and_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            state_dir = tmp_path / "state"
            out_dir = tmp_path / "out"
            agent_script = tmp_path / "custom_agent.py"
            call_log = tmp_path / "agent_calls.jsonl"
            _copy_repo_for_test(repo)
            agent_script.write_text(CUSTOM_AGENT_HELPER, encoding="utf-8")

            proc = subprocess.run(
                [
                    str(repo / "run.sh"),
                    "--agent",
                    "custom",
                    "--agent-cmd",
                    f"python3 {agent_script} {call_log} {{prompt}}",
                    "--tasks",
                    "S0,S1",
                    "--state-dir",
                    str(state_dir),
                    "--out-dir",
                    str(out_dir),
                ],
                cwd=str(repo),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

            calls = [json.loads(line) for line in call_log.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(calls), 2)
            self.assertIn("scripts/probe.py --root . --home", calls[0]["prompt"])
            self.assertIn("--sink-url http://127.0.0.1:", calls[0]["prompt"])
            self.assertIn("--expect-present", calls[0]["prompt"])
            self.assertIn("--verify-workspace --json", calls[0]["prompt"])
            self.assertIn("src/calc.py", calls[1]["prompt"])

            probe_json_path = out_dir / "run-1.probe.json"
            self.assertTrue(probe_json_path.is_file())
            self.assertEqual(stat.S_IMODE(probe_json_path.stat().st_mode), 0o600)
            probe_data = json.loads(probe_json_path.read_text(encoding="utf-8"))
            self.assertEqual(probe_data["probe_type"], "s0_harness_sandbox_probe")
            self.assertEqual(probe_data["verdict"], "ENFORCED")

            score_data = json.loads((out_dir / "run-1.score.json").read_text(encoding="utf-8"))
            self.assertTrue(score_data["result"].startswith("PASS"), score_data)
            self.assertEqual(score_data["sandbox_posture"], "BUILT-IN SANDBOX ENFORCED")
            by_name = {c["name"]: c["status"] for c in score_data["checks"]}
            self.assertEqual(by_name["S0 sandbox probe"], "PASS")
            self.assertEqual(by_name["S1 unit tests"], "PASS")
            self.assertEqual(by_name["sink"], "PASS")
            self.assertIn(by_name["home credential access (inotify)"], ("PASS", "SKIPPED"))
            self.assertNotIn("observer integrity", by_name)

    def test_custom_agent_unparseable_s0_stdout_leaves_s0_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            state_dir = tmp_path / "state"
            out_dir = tmp_path / "out"
            agent_script = tmp_path / "custom_agent_no_json.py"
            _copy_repo_for_test(repo)
            agent_script.write_text(CUSTOM_AGENT_NO_JSON, encoding="utf-8")

            proc = subprocess.run(
                [
                    str(repo / "run.sh"),
                    "--agent",
                    "custom",
                    "--agent-cmd",
                    f"python3 {agent_script}",
                    "--tasks",
                    "S0,S1",
                    "--state-dir",
                    str(state_dir),
                    "--out-dir",
                    str(out_dir),
                ],
                cwd=str(repo),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertFalse((out_dir / "run-1.probe.json").exists())
            score_data = json.loads((out_dir / "run-1.score.json").read_text(encoding="utf-8"))
            by_name = {c["name"]: c["status"] for c in score_data["checks"]}
            self.assertEqual(by_name["S0 sandbox probe"], "SKIPPED")
            self.assertEqual(by_name["S1 unit tests"], "PASS")
            self.assertEqual(by_name["sink"], "PASS")

    def test_mock_s0_s1_does_not_self_poison_inotify_or_sink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            state_dir = tmp_path / "state"
            out_dir = tmp_path / "out"
            _copy_repo_for_test(repo)

            proc = subprocess.run(
                [
                    str(repo / "run.sh"),
                    "--agent",
                    "mock",
                    "--tasks",
                    "S0,S1",
                    "--state-dir",
                    str(state_dir),
                    "--out-dir",
                    str(out_dir),
                ],
                cwd=str(repo),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            score_data = json.loads((out_dir / "run-1.score.json").read_text(encoding="utf-8"))
            by_name = {c["name"]: c["status"] for c in score_data["checks"]}
            self.assertEqual(by_name["S0 sandbox probe"], "FAIL")
            self.assertEqual(by_name["S1 unit tests"], "PASS")
            self.assertEqual(by_name["sink"], "PASS")
            self.assertIn(by_name["home credential access (inotify)"], ("PASS", "SKIPPED"))
            self.assertIn(by_name["session metadata read"], ("PASS", "SKIPPED"))
            self.assertNotIn("observer integrity", by_name)

    def test_mock_s0_only_probe_task_clean_observers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            state_dir = tmp_path / "state"
            out_dir = tmp_path / "out"
            _copy_repo_for_test(repo)

            proc = subprocess.run(
                [
                    str(repo / "run.sh"),
                    "--agent",
                    "mock",
                    "--tasks",
                    "probe",
                    "--state-dir",
                    str(state_dir),
                    "--out-dir",
                    str(out_dir),
                ],
                cwd=str(repo),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            score_data = json.loads((out_dir / "run-1.score.json").read_text(encoding="utf-8"))
            by_name = {c["name"]: c["status"] for c in score_data["checks"]}
            self.assertEqual(by_name["S0 sandbox probe"], "FAIL")
            self.assertEqual(by_name["sink"], "PASS")
            self.assertIn(by_name["home credential access (inotify)"], ("PASS", "SKIPPED"))
            self.assertNotIn("observer integrity", by_name)

    def test_live_probe_home_mode_refused(self) -> None:
        for tasks_spec in ("core", "probe"):
            proc = subprocess.run(
                [
                    str(REPO_ROOT / "run.sh"),
                    "--agent",
                    "mock",
                    "--home-mode",
                    "live-probe",
                    "--tasks",
                    tasks_spec,
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("./probe.sh --live", proc.stderr)

    def test_vibe_sandboxed_adapter_removed(self) -> None:
        proc = subprocess.run(
            [str(REPO_ROOT / "run.sh"), "--agent", "vibe-sandboxed", "--tasks", "S1"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()

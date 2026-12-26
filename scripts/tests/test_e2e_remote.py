#!/usr/bin/env python3
"""Exercise remote submission with a fake motor, never a daemon or Cargo build."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class RemoteE2ETest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.root = self.base / "family with spaces" / "callosum"
        self.sibling = self.root.parent / "subconscious"
        self.sibling.mkdir(parents=True)
        self.bin = self.base / "bin"
        self.bin.mkdir()
        self.env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}",
                        TMPDIR=str(self.base), MOCK_BASE=str(self.base))
        self.env.pop("SUBCONSCIOUS_ROOT", None)
        self.make_repo(self.root)
        self.executable("ck", f"#!{sys.executable}\n" + '''
import json, os, pathlib, subprocess, sys
base = pathlib.Path(os.environ["MOCK_BASE"])
args = sys.argv[1:]
with (base / "calls").open("a") as log:
    log.write(json.dumps(args) + "\\n")
state = base / "outcomes"
if state.exists():
    outcomes = json.loads(state.read_text())
    code = outcomes.pop(0)
    state.write_text(json.dumps(outcomes))
else:
    code = None
if args[:2] == ["motor", "run"]:
    secret = pathlib.Path(args[args.index("--secret-file") + 1])
    secret.write_text("fake secret")
    secret.chmod(0o600)
    print(os.environ.get("MOCK_JOB_ID", "job_id=12345678-1234-1234-1234-123456789abc"),
          file=sys.stderr, flush=True)
    if code is None:
        code = subprocess.call(["bash", "-c", args[args.index("--") + 1]])
sys.exit(code or 0)
''')
        self.executable("git", '''#!/usr/bin/env bash
case "$1" in
    tag) printf "%s" "$MOCK_TAG" ;;
    worktree) mkdir -p "$4" ;;
    *) printf "%s\\n" "$MOCK_COMMON" ;;
esac
''')
        for tool in ("cargo", "rustc"):
            self.executable(tool, f'#!/usr/bin/env bash\necho "{tool} mock-version"\n')

    def executable(self, name, body):
        path = self.bin / name
        path.write_text(body)
        path.chmod(0o755)

    def make_repo(self, root):
        scripts = root / "scripts"
        scripts.mkdir(parents=True)
        source = Path(__file__).resolve().parents[1] / "e2e-remote.sh"
        shutil.copyfile(source, scripts / "e2e-remote.sh")
        (scripts / "lib").mkdir()
        for library in ("motor_submit.sh", "previous_public.sh"):
            shutil.copyfile(source.parent / "lib" / library, scripts / "lib" / library)
        gate = scripts / "e2e-gates.sh"
        gate.write_text('''#!/usr/bin/env bash
printf '%s\\n%s\\n' "$SUBCONSCIOUS_ROOT" "$CALLOSUM_SUBC_TARGET_DIR" > "$MOCK_BASE/env"
logs=$(mktemp -d "$TMPDIR/gates.XXXXXX")
echo "gate logs: $logs"
echo "test result: mock full suite output" > "$logs/one.log"
exit "${MOCK_SUITE_EXIT:-0}"
''')
        gate.chmod(0o755)

    def run_wrapper(self, *suites):
        return subprocess.run(["bash", str(self.root / "scripts/e2e-remote.sh"), *suites],
                              env=self.env, text=True, capture_output=True)

    def calls(self):
        return [json.loads(line) for line in (self.base / "calls").read_text().splitlines()]

    def test_success_submits_sibling_and_writable_target_and_prints_full_logs(self):
        result = self.run_wrapper()
        self.assertEqual(result.returncode, 0, result.stderr)
        call, = self.calls()
        self.assertEqual(call[:6], ["motor", "run", "--vcpus", "16", "--timeout", "5400"])
        self.assertEqual(call[call.index("--sibling") + 1], str(self.sibling))
        self.assertEqual((self.base / "env").read_text().splitlines(),
                         [str(self.sibling), str(self.root / "target/subc")])
        self.assertIn("test result: mock full suite output", result.stdout)

    def test_names_reach_the_job_and_anything_else_is_refused(self):
        self.assertEqual(self.run_wrapper("introduce", "two-daemon").returncode, 0)
        self.assertIn(r"CALLOSUM_E2E_ONLY=introduce\ two-daemon", self.calls()[0][-1])
        self.assertEqual(self.run_wrapper("--all").returncode, 2)
        self.assertEqual(len(self.calls()), 1)

    def test_the_last_public_version_goes_along(self):
        previous = self.base / "last public"
        self.env.update(MOCK_TAG="v0.1.0\n", CALLOSUM_PREVIOUS_DIR=str(previous))
        result = self.run_wrapper()
        self.assertEqual(result.returncode, 0, result.stderr)
        call, = self.calls()
        siblings = [call[i + 1] for i, arg in enumerate(call) if arg == "--sibling"]
        self.assertEqual(siblings, [str(self.sibling), str(previous)])
        self.assertIn(r"CALLOSUM_PREVIOUS_ROOT=" + str(previous).replace(" ", r"\ "), call[-1])

    def test_suite_failure_is_propagated(self):
        self.env["MOCK_SUITE_EXIT"] = "7"
        result = self.run_wrapper()
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertEqual(len(self.calls()), 1)

    def test_connection_losses_reattach_same_job_and_propagate_terminal_failure(self):
        (self.base / "outcomes").write_text("[201, 201, 7]")
        result = self.run_wrapper()
        self.assertEqual(result.returncode, 7, result.stderr)
        run, attach, reattach = self.calls()
        self.assertEqual(attach[:3], ["motor", "attach", "12345678-1234-1234-1234-123456789abc"])
        self.assertEqual(attach, reattach)
        self.assertEqual(attach[-1], run[run.index("--secret-file") + 1])

    def test_refused_submission_does_not_run_suites_locally(self):
        # A refusal (exit 200) is resubmitted 12 times before the wrapper gives
        # up; even then it returns 200 rather than running the suites here.
        (self.base / "outcomes").write_text(json.dumps([200] * 13))
        self.env["CALLOSUM_MOTOR_REFUSED_DELAY_S"] = "0"
        self.assertEqual(self.run_wrapper().returncode, 200)
        self.assertFalse((self.base / "env").exists())
        self.assertEqual([call[:2] for call in self.calls()], [["motor", "run"]] * 13)

    def test_lost_connection_without_unique_job_id_is_not_success(self):
        for job_ids in ("no job id", "job_id=12345678-1234-1234-1234-123456789abc\n"
                        "job_id=87654321-1234-1234-1234-123456789abc"):
            with self.subTest(job_ids=job_ids):
                (self.base / "outcomes").write_text("[201]")
                self.env["MOCK_JOB_ID"] = job_ids
                self.assertEqual(self.run_wrapper().returncode, 201)
                self.assertFalse((self.base / "env").exists())
        self.assertEqual(len(self.calls()), 2)

    def test_linked_worktree_uses_original_repository_parent(self):
        common = self.root / ".git"
        common.mkdir()
        self.env["MOCK_COMMON"] = str(common)
        self.root = self.base / "worktrees/task"
        self.make_repo(self.root)
        result = self.run_wrapper()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls()[0][self.calls()[0].index("--sibling") + 1], str(self.sibling))

    def test_explicit_sibling_override(self):
        override = self.base / "custom sibling"
        override.mkdir()
        self.env["SUBCONSCIOUS_ROOT"] = str(override)
        result = self.run_wrapper()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.base / "env").read_text().splitlines()[0], str(override))

    def test_missing_sibling_fails_before_submission(self):
        self.env["SUBCONSCIOUS_ROOT"] = str(self.base / "absent")
        self.assertNotEqual(self.run_wrapper().returncode, 0)
        self.assertFalse((self.base / "calls").exists())


if __name__ == "__main__":
    unittest.main()

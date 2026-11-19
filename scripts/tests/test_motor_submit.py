#!/usr/bin/env python3
"""Regression tests for build-server submission: refusal retries, bounded
reattach, and remote-gate's job-id capture and gate checkout location.

`ck` is replaced by a shim that replays a scripted list of exit statuses, so
no test reaches a real build server.
"""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
JOB_ID = "12345678-1234-1234-1234-123456789abc"

SHIM = '''import json, os, pathlib, subprocess, sys
args = sys.argv[1:]
trace = pathlib.Path(os.environ["TRACE"])
with trace.open("a") as log:
    log.write(json.dumps(args) + "\\n")
if "--status" in args:
    tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True).strip()
    terminal = {"job_id": args[2], "outcome": {"type": "exit", "code": 0},
                "ran": "remote", "tree_hash": tree}
    print(json.dumps({"job_id": args[2], "state": "terminal", "terminal": terminal}))
    sys.exit(0)
outcomes = trace.with_name("outcomes")
codes = json.loads(outcomes.read_text())
code = codes.pop(0) if codes else int(os.environ.get("REPEAT_CODE", "99"))
outcomes.write_text(json.dumps(codes))
if os.environ.get("PRINT_JOB_ID", "1") == "1" and code != 200:
    print("job_id=" + os.environ.get("JOB_ID", ""), file=sys.stderr, flush=True)
sys.exit(code)
'''


class SubmissionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = pathlib.Path(temp.name) / "repo"
        self.root.mkdir()
        shutil.copytree(ROOT / "scripts", self.root / "scripts")
        self.bin = pathlib.Path(temp.name) / "bin"
        self.bin.mkdir()
        self.trace = pathlib.Path(temp.name) / "trace"
        shim = self.bin / "ck"
        shim.write_text("#!" + sys.executable + "\n" + SHIM)
        shim.chmod(0o755)
        sibling = pathlib.Path(temp.name) / "subconscious"
        sibling.mkdir()
        self.env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ["PATH"],
                        TRACE=str(self.trace), TMPDIR=temp.name, JOB_ID=JOB_ID, HOME=temp.name,
                        SUBCONSCIOUS_ROOT=str(sibling), PYTHONDONTWRITEBYTECODE="1",
                        CALLOSUM_MOTOR_REFUSED_DELAY_S="0", CALLOSUM_MOTOR_REATTACH_DELAY_S="0")
        self.env.pop("CALLOSUM_GATE_DIR", None)

    def outcomes(self, codes, repeat=99):
        (self.trace.with_name("outcomes")).write_text(json.dumps(codes))
        self.env["REPEAT_CODE"] = str(repeat)

    def calls(self):
        if not self.trace.exists():
            return []
        return [json.loads(line) for line in self.trace.read_text().splitlines()]

    def kinds(self):
        return [call[1] for call in self.calls() if call[0] == "motor"]

    def submit(self):
        return subprocess.run(
            ["/bin/bash", "-c", "source scripts/lib/motor_submit.sh; motor_submit test 2 60 true"],
            cwd=self.root, env=self.env, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)

    def test_refused_job_is_submitted_again(self):
        self.outcomes([200, 200, 0])
        result = self.submit()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.kinds(), ["run", "run", "run"])
        self.assertIn("retry 2 of 12", result.stdout)

    def test_refusal_retries_stop_after_three_minutes_of_waits(self):
        self.outcomes([], repeat=200)
        result = self.submit()
        self.assertEqual(result.returncode, 200, result.stdout)
        # The first attempt plus 12 retries, 15 s apart at the default delay.
        self.assertEqual(self.kinds(), ["run"] * 13)

    def test_refusal_default_delay_is_fifteen_seconds(self):
        self.env.pop("CALLOSUM_MOTOR_REFUSED_DELAY_S")
        sleep = self.bin / "sleep"
        sleep.write_text("#!/bin/sh\necho \"sleep $*\" >>\"$TRACE.sleep\"\n")
        sleep.chmod(0o755)
        self.outcomes([200, 0])
        result = self.submit()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(pathlib.Path(str(self.trace) + ".sleep").read_text(), "sleep 15\n")

    def test_job_that_ran_and_failed_is_never_submitted_again(self):
        for code in (1, 7, 202, 203):
            with self.subTest(code=code):
                self.trace.unlink(missing_ok=True)
                self.outcomes([code, 0])
                result = self.submit()
                self.assertEqual(result.returncode, code, result.stdout)
                self.assertEqual(self.kinds(), ["run"])

    def test_lost_connection_reattaches_without_resubmitting(self):
        self.outcomes([201, 201, 5])
        result = self.submit()
        self.assertEqual(result.returncode, 5, result.stdout)
        self.assertEqual(self.kinds(), ["run", "attach", "attach"])
        self.assertTrue(all(call[2] == JOB_ID for call in self.calls()[1:]))

    def test_reattach_gives_up_after_eight_lost_connections(self):
        self.outcomes([], repeat=201)
        result = self.submit()
        self.assertEqual(result.returncode, 201, result.stdout)
        self.assertEqual(self.kinds(), ["run"] + ["attach"] * 8)
        self.assertIn("still no outcome for job " + JOB_ID, result.stdout)

    # remote-gate.sh

    def git(self, *args, cwd=None):
        return subprocess.check_output(["git", *args], cwd=cwd or self.root, text=True,
                                       stderr=subprocess.STDOUT).strip()

    def init_git(self):
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-qm", "base")

    def remote_gate(self):
        return subprocess.run(["/bin/bash", "scripts/remote-gate.sh", "HEAD"], cwd=self.root,
                              env=self.env, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=60)

    def test_remote_gate_passes_and_uses_its_checkout_outside_the_repository(self):
        self.init_git()
        gate = self.root.parent / (self.root.name + "-gate")
        self.env["CALLOSUM_GATE_DIR"] = str(gate)
        self.outcomes([0])
        result = self.remote_gate()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("passed build-server job " + JOB_ID, result.stdout)
        self.assertEqual(self.git("rev-parse", "HEAD", cwd=gate), self.git("rev-parse", "HEAD"))
        run = self.calls()[0]
        self.assertEqual(pathlib.Path(run[run.index("--cwd") + 1]).resolve(), gate.resolve())
        # The job runs the daemon e2e suites, which need the subconscious checkout.
        self.assertEqual(pathlib.Path(run[run.index("--sibling") + 1]).resolve(),
                         pathlib.Path(self.env["SUBCONSCIOUS_ROOT"]).resolve())
        # ...and builds ck-subc outside the read-only sibling.
        self.assertIn("CALLOSUM_SUBC_TARGET_DIR=", run[-1])
        self.assertIn("SUBCONSCIOUS_ROOT=", run[-1])

    def test_remote_gate_refuses_a_checkout_inside_the_repository(self):
        # The build server refuses a workspace nested in another one, and that
        # refusal blocks every job from the repository while the gate runs.
        self.init_git()
        self.env["CALLOSUM_GATE_DIR"] = str(self.root / ".git" / "callosum-remote-gate")
        self.outcomes([0])
        result = self.remote_gate()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("is inside the repository", result.stdout)
        self.assertEqual(self.calls(), [])

    def test_remote_gate_explains_a_missing_job_id(self):
        self.init_git()
        self.env["PRINT_JOB_ID"] = "0"
        self.outcomes([0])
        result = self.remote_gate()
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("missing or ambiguous build-server job id (run exit 0)", result.stdout)

    def test_remote_gate_retries_refusal_and_reattaches_lost_connection(self):
        self.init_git()
        self.outcomes([200, 201, 201, 0])
        result = self.remote_gate()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.kinds(), ["run", "run", "attach", "attach", "attach"])

    def test_remote_gate_reports_persistent_refusal(self):
        self.init_git()
        self.outcomes([], repeat=200)
        result = self.remote_gate()
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("kept refusing (exit 200)", result.stdout)
        self.assertEqual(self.kinds(), ["run"] * 13)


if __name__ == "__main__":
    unittest.main(verbosity=2)

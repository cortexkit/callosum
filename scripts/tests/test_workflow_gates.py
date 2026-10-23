#!/usr/bin/env python3
"""Regression tests for scripts/lib/workflow-gates.py, the workflow reader
shared by train-push.sh and check-train-preconditions.sh."""
import importlib.util
import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("workflow_gates", ROOT / "scripts/lib/workflow-gates.py")
assert spec is not None and spec.loader is not None
gates = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gates)


class BranchPatternTests(unittest.TestCase):
    def test_single_star_stops_at_slash(self):
        # GitHub's `*` never crosses '/', unlike fnmatch's.
        self.assertTrue(gates.github_glob_match("train/a", "train/*"))
        self.assertFalse(gates.github_glob_match("train/a/b", "train/*"),
                         "single star must not cross a slash")

    def test_double_star_crosses_slash(self):
        self.assertTrue(gates.github_glob_match("train/a/b", "train/**"))
        self.assertTrue(gates.github_glob_match("train/", "train/**"))
        self.assertFalse(gates.github_glob_match("trains/a", "train/**"))

    def test_question_mark_and_plus_quantify_the_preceding_character(self):
        self.assertTrue(gates.github_glob_match("color", "colou?r"))
        self.assertTrue(gates.github_glob_match("colour", "colou?r"))
        self.assertFalse(gates.github_glob_match("colouur", "colou?r"))
        self.assertFalse(gates.github_glob_match("colosr", "colo?r"),
                         "'?' is not a one-character wildcard")
        self.assertTrue(gates.github_glob_match("v1000", "v10+"))
        self.assertFalse(gates.github_glob_match("v1", "v10+"))

    def test_brackets_and_literals(self):
        self.assertTrue(gates.github_glob_match("release-7", "release-[0-9]"))
        self.assertFalse(gates.github_glob_match("release-x", "release-[0-9]"))
        self.assertFalse(gates.github_glob_match("masterX", "master"))
        self.assertFalse(gates.github_glob_match("a.b", "a\\*b"))
        self.assertTrue(gates.github_glob_match("a*b", "a\\*b"))
        self.assertFalse(gates.github_glob_match("axb", "a.b"), "'.' is literal")

    def test_ordered_negation(self):
        patterns = ["train/**", "!train/blocked/**", "train/blocked/ok"]
        self.assertTrue(gates.branch_patterns_include("train/x", patterns))
        self.assertFalse(gates.branch_patterns_include("train/blocked/x", patterns))
        self.assertTrue(gates.branch_patterns_include("train/blocked/ok", patterns))

    def test_push_trigger_with_single_star_misses_nested_train(self):
        workflow = gates.parse_workflow_text("on:\n  push:\n    branches: [master, 'train/*']\n")
        self.assertTrue(gates.push_matches(workflow, "train/one"))
        self.assertFalse(gates.push_matches(workflow, "train/one/two"))


class ReaderTests(unittest.TestCase):
    def test_comments_are_stripped_outside_quotes_only(self):
        self.assertEqual(gates._strip_comment("key: value # note"), "key: value ")
        self.assertEqual(gates._strip_comment("key: 'a # b'"), "key: 'a # b'")
        self.assertEqual(gates._strip_comment("key: ${{ a#b }}"), "key: ${{ a#b }}")
        self.assertEqual(gates._strip_comment("# whole line"), "")

    def test_repository_workflows_parse_into_jobs(self):
        for path in sorted((ROOT / ".github/workflows").glob("*.yml")):
            with self.subTest(path=path.name):
                workflow = gates.parse_workflow(str(path))
                jobs = workflow.get("jobs")
                self.assertIsInstance(jobs, dict)
                self.assertTrue(jobs)
                for job in jobs.values():
                    self.assertIsInstance(job.get("steps"), list)


class TrainPreconditionsTests(unittest.TestCase):
    def test_checker_runs_without_pyyaml_and_accepts_repository_workflows(self):
        # Hide PyYAML: the checker must use the shared reader, so a machine
        # without PyYAML still runs it, and runs it the same way everywhere.
        with tempfile.TemporaryDirectory() as blocker:
            pathlib.Path(blocker, "yaml.py").write_text("raise ImportError('PyYAML hidden by the test')\n")
            result = subprocess.run(["bash", "scripts/check-train-preconditions.sh"], cwd=ROOT,
                                    env=dict(os.environ, PYTHONPATH=blocker, PYTHONDONTWRITEBYTECODE="1"),
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("train preconditions hold: .github/workflows/ci.yml", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)

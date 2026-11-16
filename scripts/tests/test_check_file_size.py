#!/usr/bin/env python3
"""Exercise the file-size gate against tracked files in a small Git tree."""
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class FileSizeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        (self.root / "scripts").mkdir()
        shutil.copy(ROOT / "scripts/check-file-size.sh", self.root / "scripts")
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)

    def source(self, path, contents, tracked=True):
        dest = self.root / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(contents, encoding="utf-8")
        if tracked:
            subprocess.run(["git", "add", "--", path], cwd=self.root, check=True)

    def gate(self):
        return subprocess.run(["bash", "scripts/check-file-size.sh", "--counts"],
                              cwd=self.root, text=True, capture_output=True,
                              env=dict(os.environ, GIT_OPTIONAL_LOCKS="0"), check=False)

    def test_limit_and_warning_boundaries(self):
        self.source("crates/example/src/big.rs", "line\n" * 5000)
        self.source("crates/example/src/near.rs", "line\n" * 4501)
        result = self.gate()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("FAIL crates/example/src/big.rs: 5000 lines", result.stdout)
        self.assertIn("WARNING crates/example/src/near.rs: 4501 lines", result.stdout)

    def test_inline_module_is_excluded_but_following_code_is_counted(self):
        self.source("crates/example/src/production.rs", "line\n" * 3999 +
                    "#[cfg(test)]\nmod tests {\n" + "line\n" * 1998 +
                    "}\n" + "line\n")
        result = self.gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("4000 crates/example/src/production.rs", result.stdout)

    def test_exception_cannot_grow_and_shrinking_requests_lower_ceiling(self):
        path = "crates/fed-core/src/session.rs"
        self.source(path, "line\n" * 8341)
        result = self.gate()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("8341 lines exceeds ceiling 8340", result.stdout)
        self.source(path, "line\n" * 8339)
        result = self.gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("lower ceiling 8340", result.stdout)

    def test_test_generated_and_untracked_files_are_exempt(self):
        for path in ("crates/example/src/foo_test.rs", "crates/example/src/foo_tests.rs",
                     "crates/example/src/tests.rs", "crates/example/tests/nested/example.rs"):
            self.source(path, "line\n" * 5000)
        self.source("crates/example/src/generated.rs", "// @generated\n" + "line\n" * 5000)
        self.source("crates/example/src/untracked.rs", "line\n" * 5000, tracked=False)
        result = self.gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()

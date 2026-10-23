#!/usr/bin/env python3
"""Regression tests for scripts/check-cortexkit-layout.sh."""
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class LayoutTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = pathlib.Path(temp.name)
        (self.root / "scripts").mkdir()
        shutil.copy(ROOT / "scripts/check-cortexkit-layout.sh", self.root / "scripts")
        shutil.copy(ROOT / ".gitignore", self.root / ".gitignore")
        self.git("init", "-q")

    def git(self, *args):
        subprocess.check_output(["git", *args], cwd=self.root, stderr=subprocess.STDOUT)

    def check(self):
        return subprocess.run(["bash", "scripts/check-cortexkit-layout.sh"], cwd=self.root,
                              env=dict(os.environ, GIT_OPTIONAL_LOCKS="0"), text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)

    def test_clean_layout_passes(self):
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_each_tracked_name_is_listed_whole(self):
        folder = self.root / ".cortexkit/internal-docs"
        folder.mkdir(parents=True)
        for name in ("design notes.md", "star*.md", "starfish.md"):
            (folder / name).write_text("internal\n")
        self.git("--literal-pathspecs", "add", "-f", ".cortexkit/internal-docs/design notes.md",
                 ".cortexkit/internal-docs/star*.md")
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stdout)
        listed = [line[2:] for line in result.stdout.splitlines() if line.startswith("  ")]
        # Only the two tracked files, each as one line; the untracked starfish.md
        # must not appear through glob expansion of 'star*.md'.
        self.assertEqual(sorted(listed), [".cortexkit/internal-docs/design notes.md",
                                          ".cortexkit/internal-docs/star*.md"],
                         "each tracked name must be listed whole")


if __name__ == "__main__":
    unittest.main(verbosity=2)

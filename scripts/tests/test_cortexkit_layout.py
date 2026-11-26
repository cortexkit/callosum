#!/usr/bin/env python3
"""Regression tests for scripts/check-cortexkit-layout.sh."""
import os
import pathlib
import shlex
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

    def check(self, env=None):
        return subprocess.run(["bash", "scripts/check-cortexkit-layout.sh"], cwd=self.root,
                              env=dict(os.environ, GIT_OPTIONAL_LOCKS="0", **(env or {})),
                              text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              timeout=30)

    def track(self, path, force=False):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("content\n")
        self.git("add", *(["-f"] if force else []), "--", path)

    def test_clean_layout_passes(self):
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_each_tracked_name_is_listed_whole(self):
        folder = self.root / ".cortexkit/internal-docs"
        folder.mkdir(parents=True)
        for name in ("design notes.md", "star*.md", "starfish.md", "line\nbreak.md"):
            (folder / name).write_text("internal\n")
        self.git("--literal-pathspecs", "add", "-f", ".cortexkit/internal-docs/design notes.md",
                 ".cortexkit/internal-docs/star*.md", ".cortexkit/internal-docs/line\nbreak.md")
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stdout)
        listed = [line[2:] for line in result.stdout.splitlines() if line.startswith("  ")]
        # Only the tracked files, each as one line; the untracked starfish.md
        # must not appear through glob expansion of 'star*.md'.
        self.assertEqual(listed, [
            r".cortexkit/internal-docs/design\ notes.md",
            "$'.cortexkit/internal-docs/line\\nbreak.md'",
            r".cortexkit/internal-docs/star\*.md",
        ])

    def test_top_level_settings_passes(self):
        self.track(".cortexkit/callosum.jsonc")
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_nested_settings_fails(self):
        self.track(".cortexkit/sub/x.jsonc", force=True)
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(".cortexkit/sub/x.jsonc", result.stdout)

    def test_unignored_private_file_fails(self):
        with (self.root / ".gitignore").open("a") as ignore:
            ignore.write("\n!/.cortexkit/notes.md\n")
        self.track(".cortexkit/notes.md")
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(".cortexkit/notes.md", result.stdout)

    def test_release_notes_passes(self):
        self.track(".cortexkit/release-notes/note.md")
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_ls_files_failure_is_blind(self):
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        git = bin_dir / "git"
        real_git = shutil.which("git")
        self.assertIsNotNone(real_git)
        assert real_git is not None
        git.write_text('#!/bin/sh\nif [ "$1" = ls-files ]; then exit 42; fi\n'
                       f'exec {shlex.quote(real_git)} "$@"\n')
        git.chmod(0o755)
        result = self.check({"PATH": f'{bin_dir}{os.pathsep}{os.environ["PATH"]}'})
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("BLIND: git ls-files failed", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)

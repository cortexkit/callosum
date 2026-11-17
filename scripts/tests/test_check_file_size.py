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

    def test_comments_literals_and_lifetimes_do_not_end_inline_modules(self):
        traps = {
            "line comment": "// }",
            "doc comment": "/// A top-level item ends at `}`",
            "inner doc comment": "//! }",
            "string": r'''let value = "}";''',
            "opening brace string": r'''let value = "{";''',
            "escaped quote": r'''let value = "\"}";''',
            "escaped backslash": r'''let value = "\\"; let closer = "}";''',
            "multiline string": 'let value = "first\n}\nlast";',
            "char": "let value = '}';",
            "opening brace char": "let value = '{';",
            "escaped char": r'''let quote = '\''; let closer = '}';''',
            "unicode and hex chars": r'''let unicode = '\u{7d}'; let hex = '\x7d'; let closer = '}';''',
            "raw string": 'let value = r"}";',
            "hashed raw string": 'let value = r#"}"#;',
            "many hash raw string": 'let value = r####"} "# } "### }"####;',
            "multiline raw string": 'let value = r##"first\n}\nlast"##;',
            "byte string": 'let value = b"}";',
            "escaped byte string": r'''let value = b"\"}";''',
            "raw byte string": 'let value = br"}";',
            "hashed raw byte string": 'let value = br###"} "## }"###;',
            "byte char": "let value = b'}';",
            "escaped byte char": r'''let quote = b'\''; let closer = b'}';''',
            "block comment": "/* } */",
            "nested block comment": "/* outer /* nested */ } */",
            "multiline block comment": "/* outer\n/* nested } */\n} */",
            "lifetimes": "fn borrow<'a>(value: &'a str) -> &'a str {\nvalue\n}",
            "lifetime label": "'a: {\nbreak 'a;\n}",
        }
        path = "crates/example/src/production.rs"
        for label, trap in [*traps.items(), ("all traps", "\n".join(traps.values()))]:
            with self.subTest(trap=label):
                self.source(path, "before\n#[cfg(test)]\nmod tests {\n" + trap +
                            "\n" + "test_only\n" * 5000 + "}\nafter\n")
                result = self.gate()
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.stdout, f"2 {path}\n")

    def test_former_session_exception_uses_the_standard_limit(self):
        path = "crates/fed-core/src/session.rs"
        self.source(path, "line\n" * 5000)
        result = self.gate()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"FAIL {path}: 5000 lines (limit: under 5000)", result.stdout)
        self.source(path, "line\n" * 4999)
        result = self.gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"WARNING {path}: 4999 lines (limit: under 5000)", result.stdout)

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

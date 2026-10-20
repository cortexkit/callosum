#!/usr/bin/env python3
"""Regression tests for changed-file selection and gate exit propagation."""
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("quick_check", ROOT / "scripts/lib/quick_check.py")
assert spec is not None and spec.loader is not None
quick = importlib.util.module_from_spec(spec)
spec.loader.exec_module(quick)


class SelectionTests(unittest.TestCase):
    def test_critical_paths_require_daemons(self):
        for path in ("crates/fed-core/src/session.rs", "crates/fed-core/src/frame.rs",
                     "crates/fed-module/src/runtime.rs",
                     "crates/fed-module/src/forwarder.rs", "crates/fed-module/src/store.rs",
                     "crates/fed-module/migrations/008.sql", "crates/fed-module/tests/common/mod.rs",
                     "scripts/e2e-gates.sh", "scripts/e2e-remote.sh", "Cargo.lock"):
            with self.subTest(path=path):
                self.assertTrue(quick.plan([path], ROOT)[0])

    def test_one_library_module_is_filtered(self):
        e2e, commands = quick.plan(["crates/fed-core/src/catalog.rs"], ROOT)
        self.assertFalse(e2e)
        self.assertEqual(commands, [["cargo", "test", "--locked", "-p", "fed-core", "--lib", "catalog::"]])

    def test_qr_pairing_paths_require_daemons(self):
        for path in ("crates/fed-core/src/pairing/handshake.rs",
                     "crates/fed-module/src/qr_pairing.rs", "crates/fed-module/src/store_pairing.rs",
                     "crates/fed-module/src/cli/qr_pair.rs", "crates/fed-module/src/qr_pairing_tests.rs",
                     "crates/fed-module/src/rdv_control.rs"):
            with self.subTest(path=path):
                self.assertTrue(quick.plan([path], ROOT)[0])

    def test_shared_roots_and_deleted_files_fall_back_to_package(self):
        for path in ("crates/fed-core/src/lib.rs", "crates/fed-core/src/deleted.rs"):
            self.assertEqual(quick.plan([path], ROOT)[1], [["cargo", "test", "--locked", "-p", "fed-core"]])

    def test_manifest_supersedes_module_filter(self):
        _, commands = quick.plan(["Cargo.toml", "crates/fed-core/src/catalog.rs"], ROOT)
        self.assertEqual(commands, [["cargo", "test", "--locked", "-p", crate] for crate in quick.CRATES])

    def test_test_target_and_multiple_crates(self):
        _, commands = quick.plan(["crates/fed-module/tests/it/rig_ports.rs", "crates/fed-core/src/catalog.rs"], ROOT)
        self.assertIn(["cargo", "test", "--locked", "-p", "fed-module", "--test", "it", "rig_ports::"], commands)
        self.assertIn(["cargo", "test", "--locked", "-p", "fed-core", "--lib", "catalog::"], commands)
        self.assertEqual(len(commands), 2 + len(quick.FED_MODULE_SOURCE_GUARDS))

    def test_any_fed_module_change_runs_every_source_guard(self):
        # A guard scans every source or test file, so a change to an unrelated
        # test (here a CLI test) must still run it.
        _, commands = quick.plan(["crates/fed-module/tests/it/fed_cli.rs"], ROOT)
        for guard in quick.FED_MODULE_SOURCE_GUARDS:
            with self.subTest(guard=guard):
                self.assertIn(["cargo", "test", "--locked", "-p", "fed-module", "--test", "it", guard], commands)

    def test_listed_source_guards_exist(self):
        # A renamed or deleted guard would make its filter select zero tests and
        # pass silently, so every listed module must exist in the it binary.
        main = (ROOT / "crates/fed-module/tests/it/main.rs").read_text()
        for guard in quick.FED_MODULE_SOURCE_GUARDS:
            module = guard.removesuffix("::")
            with self.subTest(guard=guard):
                self.assertTrue((ROOT / "crates/fed-module/tests/it" / (module + ".rs")).is_file())
                self.assertRegex(main, r"\bmod\s+" + module + r"\s*;")

    def test_fed_core_only_change_runs_no_fed_module_guards(self):
        _, commands = quick.plan(["crates/fed-core/src/catalog.rs"], ROOT)
        self.assertEqual(len(commands), 1)

    def test_docs_do_not_select_rust_or_daemon_tests(self):
        self.assertEqual(quick.plan(["docs/runbook.md"], ROOT), (False, []))


class GateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        shutil.copytree(ROOT / "scripts", self.root / "scripts")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.trace = self.root / "trace"
        shim = self.bin / "shim"
        shim.write_text("#!" + sys.executable + "\n" + '''import json, os, pathlib, subprocess, sys
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ["TRACE"], "a") as log:
    log.write(json.dumps([name, *args]) + "\\n")
if os.environ.get("FAIL_MATCH", "NEVER MATCH") in " ".join([name, *args]):
    sys.exit(23)
if name == "python3" and args[0] == "scripts/lib/quick_check.py":
    os.execv(sys.executable, [sys.executable, *args])
if name == "bash" and (args[0] == "-c" or args[0] in ("scripts/e2e-gates.sh", "scripts/e2e-remote.sh")):
    os.execv("/bin/bash", ["bash", *args])
if name == "ck" and args[:2] == ["motor", "run"]:
    print("job_id=12345678-1234-1234-1234-123456789abc", file=sys.stderr)
    sys.exit(subprocess.call(["/bin/bash", "-c", args[args.index("--") + 1]]))
''')
        shim.chmod(0o755)
        for name in ("cargo", "rustc", "python3", "bash", "ckdev-mutate", "ck"):
            (self.bin / name).symlink_to(shim.name)
        sibling = self.root / "subconscious"
        sibling.mkdir()
        self.env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ["PATH"],
                        TRACE=str(self.trace), TMPDIR=str(self.root), PYTHONDONTWRITEBYTECODE="1",
                        SUBCONSCIOUS_ROOT=str(sibling))

    def run_gate(self, script, *args, fail="NEVER MATCH"):
        return subprocess.run(["/bin/bash", "scripts/" + script, *args], cwd=self.root,
                              env=dict(self.env, FAIL_MATCH=fail), text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)

    def calls(self):
        return [json.loads(line) for line in self.trace.read_text().splitlines()]

    def test_full_gate_preserves_failure_and_keeps_running(self):
        result = self.run_gate("local-gates.sh", fail="cargo clippy")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("gates FAILED: clippy", result.stdout)
        self.assertNotIn("all gates passed", result.stdout)
        self.assertIn(["cargo", "test", "--locked", "--workspace"], self.calls())

    def test_background_scan_failure_reaches_verdict(self):
        result = self.run_gate("local-gates.sh", fail="scripts/check-path-deps.py")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("gates FAILED: path-deps", result.stdout)

    def test_catalogue_runs_after_test_build(self):
        result = self.run_gate("local-gates.sh")
        self.assertEqual(result.returncode, 0, result.stdout)
        calls = self.calls()
        self.assertLess(calls.index(["cargo", "test", "--locked", "--workspace"]),
                        calls.index(["ckdev-mutate", "check"]))
        self.assertIn("all gates passed", result.stdout)

    def test_e2e_retains_every_suite_and_propagates_failure(self):
        result = self.run_gate("e2e-gates.sh", fail="--ignored two_daemon_e2e::")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        calls = [call for call in self.calls() if call[0] == "cargo" and "--ignored" in call]
        self.assertEqual(len(calls), 16)
        self.assertIn("qr_pairing::", [call[-1] for call in calls])
        self.assertEqual([call[-1] for call in calls[-4:]], ["fed_wire_conformance_origin_" + suffix + "::"
                                                          for suffix in ("smoke", "14", "14b", "14c")])

    def test_local_e2e_submits_remote_wrapper_and_fails_closed(self):
        result = self.run_gate("local-gates.sh", "--e2e", fail="bash scripts/e2e-remote.sh")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("gates FAILED: e2e", result.stdout)
        self.assertIn(["bash", "scripts/e2e-remote.sh"], self.calls())

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, stderr=subprocess.STDOUT)

    def init_git(self):
        self.git("init", "-q")
        (self.root / ".gitignore").write_text("bin/\ntrace\ncallosum-gates.*/\n")
        self.git("add", ".")
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-qm", "base")

    def test_quick_docs_skip_e2e_but_keep_scans_and_clippy(self):
        self.init_git()
        (self.root / "notes.md").write_text("docs only\n")
        result = self.run_gate("quick-check.sh", "HEAD")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("SKIP  e2e", result.stdout)
        self.assertIn(["python3", "test-vectors/scan-vendored-ids.py"], self.calls())
        self.assertIn(["cargo", "clippy", "--locked", "--workspace", "--all-targets", "--", "-D", "warnings"], self.calls())

    def test_quick_untracked_rig_selects_e2e_and_fails_closed(self):
        self.init_git()
        rig = self.root / "crates/fed-module/tests/new_rig.rs"
        rig.parent.mkdir(parents=True)
        rig.write_text("// rig\n")
        result = self.run_gate("quick-check.sh", "HEAD", fail="--ignored two_daemon_e2e::")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("gates FAILED: e2e", result.stdout)

    def test_quick_checks_the_mutation_catalogue_and_fails_on_it(self):
        self.init_git()
        (self.root / "notes.md").write_text("docs only\n")
        result = self.run_gate("quick-check.sh", "HEAD", fail="ckdev-mutate check")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("gates FAILED: mutation-catalogue", result.stdout)

    def test_bad_base_fails_before_checks(self):
        self.init_git()
        result = self.run_gate("quick-check.sh", "missing-base")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(call[0] == "cargo" for call in self.calls()))

    def test_quick_qr_path_selects_pairing_daemon_suite(self):
        self.init_git()
        source = self.root / "crates/fed-module/src/qr_pairing.rs"
        source.parent.mkdir(parents=True)
        source.write_text("// QR responder\n")
        result = self.run_gate("quick-check.sh", "HEAD", fail="--ignored qr_pairing::")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("gates FAILED: e2e", result.stdout)
        self.assertIn(["cargo", "test", "--locked", "-p", "fed-module", "--test", "it", "--", "--ignored", "qr_pairing::"], self.calls())

    def test_rename_from_session_keeps_e2e_selection(self):
        path = self.root / "crates/fed-core/src/session.rs"
        path.parent.mkdir(parents=True)
        path.write_text("// original\n")
        self.init_git()
        self.git("mv", "crates/fed-core/src/session.rs", "crates/fed-core/src/renamed.rs")
        result = self.run_gate("quick-check.sh", "HEAD")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertTrue(any("--ignored" in call for call in self.calls()))


if __name__ == "__main__":
    unittest.main(verbosity=2)

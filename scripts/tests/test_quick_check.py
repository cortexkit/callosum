#!/usr/bin/env python3
"""Regression tests for changed-file selection and gate exit propagation."""
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("quick_check", ROOT / "scripts/lib/quick_check.py")
assert spec is not None and spec.loader is not None
quick = importlib.util.module_from_spec(spec)
spec.loader.exec_module(quick)

MEMBERS = {
    "crates/fed-core": "cortexkit-fed-core",
    **{f"crates/{crate}": crate for crate in quick.PROGRAM_CRATES},
    "crates/fed-client": "cortexkit-fed-client",
    "crates/winnet": "winnet",
    "crates/app-stdio": "fed-app-stdio",
    "crates/add-computer": "cortexkit-add-computer",
}


def plan(paths):
    return quick.plan(paths, ROOT, MEMBERS)


class SelectionTests(unittest.TestCase):
    def test_critical_paths_require_daemons(self):
        for path in ("crates/fed-core/src/session.rs", "crates/fed-core/src/frame.rs",
                     "crates/fed-runtime/src/runtime.rs", "crates/fed-runtime/src/runtime/dial.rs",
                     "crates/fed-runtime/src/forwarder.rs", "crates/fed-store/src/store.rs",
                     "crates/fed-runtime/src/forwarder/audit_queue.rs",
                     "crates/fed-runtime/src/forwarder/canonical.rs",
                     "crates/fed-store/src/store/migrations.rs",
                     "crates/fed-module/tests/common/mod.rs",
                     "scripts/e2e-gates.sh", "scripts/e2e-remote.sh", "scripts/lib/motor_submit.sh", "Cargo.lock"):
            with self.subTest(path=path):
                self.assertTrue(plan([path])[0])

    def test_one_library_module_is_filtered(self):
        e2e, commands = plan(["crates/fed-core/src/catalog.rs"])
        self.assertFalse(e2e)
        self.assertEqual([cmd for cmd in commands if cmd[4] == "cortexkit-fed-core"],
                         [["cargo", "test", "--locked", "-p", "cortexkit-fed-core", "--lib", "catalog::"]])

    def test_fed_client_directory_uses_package_name(self):
        self.assertEqual(plan(["crates/fed-client/README.md"]),
                         (False, [["cargo", "test", "--locked", "-p", "cortexkit-fed-client"]]))

    def test_stdio_source_selects_the_app_without_daemons(self):
        e2e, commands = plan(["crates/app-stdio/src/server.rs"])
        self.assertFalse(e2e)
        self.assertIn(["cargo", "test", "--locked", "-p", "fed-app-stdio"], commands)

    def test_fed_client_source_requires_daemons(self):
        for path in ("crates/fed-client/src/lib.rs", "crates/fed-client/src/dial/relay.rs"):
            with self.subTest(path=path):
                e2e, commands = plan([path])
                self.assertTrue(e2e)
                self.assertIn(["cargo", "test", "--locked", "-p", "cortexkit-fed-client"], commands)
                self.assertIn(["cargo", "test", "--locked", "-p", "fed-app-stdio"], commands)
                for guard in ("runtime_makes_no_raw_network_write", "fed_client_does_not_recover_poisoned_locks"):
                    self.assertIn(["cargo", "test", "--locked", "-p", "fed-runtime", "--lib", "runtime::tests::" + guard],
                                  commands)

    def test_fed_core_session_and_handshake_paths_require_daemons(self):
        for path in ("session.rs", "session_close_tests.rs", "transport.rs", "transport/provider.rs", "pairing.rs",
                     "pairing/handshake.rs", "rdv.rs", "rdv/message.rs", "rdv/message/small_order_tests.rs"):
            with self.subTest(path=path):
                self.assertTrue(plan(["crates/fed-core/src/" + path])[0])

    def test_fed_core_provider_paths_run_both_full_library_suites(self):
        for path in ("identity.rs", "transport.rs", "transport/provider.rs",
                     "pairing/handshake.rs", "rdv/message.rs"):
            with self.subTest(path=path):
                _, commands = plan(["crates/fed-core/src/" + path, "crates/fed-core/src/catalog.rs"])
                self.assertEqual([cmd for cmd in commands if cmd[5:6] == ["--lib"]],
                                            [["cargo", "test", "--locked", "-p", "cortexkit-fed-core", "--lib"],
                                            *(["cargo", "test", "--locked", "-p", crate, "--lib"]
                                              for crate in quick.PROGRAM_CRATES)])

    def test_provider_full_library_suites_keep_selected_integration_tests(self):
        _, commands = plan(["crates/fed-core/src/transport/provider.rs",
                            "crates/fed-module/tests/it/rig_ports.rs"])
        self.assertIn(["cargo", "test", "--locked", "-p", "fed-module", "--lib"], commands)
        self.assertIn(["cargo", "test", "--locked", "-p", "fed-module", "--test", "it", "rig_ports::"], commands)

    def test_qr_pairing_paths_require_daemons(self):
        for path in ("crates/fed-core/src/pairing/handshake.rs",
                     "crates/fed-runtime/src/qr_pairing.rs", "crates/fed-store/src/store/pairing.rs",
                     "crates/fed-module/src/cli/qr_pair.rs", "crates/fed-runtime/src/runtime/qr_pairing_tests.rs",
                     "crates/fed-runtime/src/rdv_control.rs"):
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).is_file())
                self.assertTrue(plan([path])[0])

    def test_shared_roots_and_deleted_files_fall_back_to_package(self):
        for path in ("crates/fed-core/src/lib.rs", "crates/fed-core/src/deleted.rs"):
            self.assertIn(["cargo", "test", "--locked", "-p", "cortexkit-fed-core"], plan([path])[1])

    def test_manifest_supersedes_module_filter(self):
        _, commands = plan(["Cargo.toml", "crates/fed-core/src/catalog.rs"])
        self.assertEqual(commands, [["cargo", "test", "--locked", "-p", crate]
                                    for crate in MEMBERS.values() if crate != "cortexkit-add-computer"]
                         + [["cargo", "test", "--locked", "-p", "cortexkit-add-computer",
                             "--features", "verify"]])

    def test_each_member_manifest_selects_its_owner(self):
        for directory, package in MEMBERS.items():
            with self.subTest(directory=directory):
                e2e, commands = plan([directory + "/Cargo.toml"])
                self.assertTrue(e2e)
                features = ["--features", "verify"] if package == "cortexkit-add-computer" else []
                self.assertIn(["cargo", "test", "--locked", "-p", package, *features], commands)

    def test_unclassified_member_uses_metadata_package_name(self):
        e2e, commands = quick.plan(["examples/new-crate/README.md"], ROOT,
                                   {**MEMBERS, "examples/new-crate": "new-package"})
        self.assertFalse(e2e)
        self.assertEqual(commands, [["cargo", "test", "--locked", "-p", "new-package"]])

    def test_test_target_and_multiple_crates(self):
        _, commands = plan(["crates/fed-module/tests/it/rig_ports.rs", "crates/fed-core/src/catalog.rs"])
        self.assertIn(["cargo", "test", "--locked", "-p", "fed-module", "--test", "it", "rig_ports::"], commands)
        self.assertIn(["cargo", "test", "--locked", "-p", "cortexkit-fed-core", "--lib", "catalog::"], commands)
        self.assertEqual(len(commands), 2 + len(quick.fed_module_source_guards(ROOT)))

    def test_any_fed_module_change_runs_every_source_guard(self):
        # A guard scans every source or test file, so a change to an unrelated
        # test (here a CLI test) must still run it.
        for path in ("crates/fed-module/tests/it/fed_cli.rs",
                     *(f"{directory}/src/lib.rs" for directory in MEMBERS)):
            _, commands = plan([path])
            if path == "crates/fed-module/src/lib.rs":
                self.assertIn(["cargo", "test", "--locked", "-p", "fed-module"], commands)
                continue
            for guard in quick.fed_module_source_guards(ROOT):
                with self.subTest(path=path, guard=guard):
                    self.assertIn(["cargo", "test", "--locked", "-p", "fed-module", "--test", "it", guard], commands)

    def test_listed_source_guards_exist(self):
        # A renamed or deleted guard would make its filter select zero tests and
        # pass silently, so every listed module must exist in the it binary.
        main = (ROOT / "crates/fed-module/tests/it/main.rs").read_text()
        directory = ROOT / "crates/fed-module/tests/it"
        expected = {p.stem + "::" for pattern in ("*_guard.rs", "*_guards.rs") for p in directory.glob(pattern)}
        guards = quick.fed_module_source_guards(ROOT)
        self.assertCountEqual(guards, expected | {"launch_nonce_readers::"})
        for guard in guards:
            module = guard.removesuffix("::")
            with self.subTest(guard=guard):
                self.assertTrue((ROOT / "crates/fed-module/tests/it" / (module + ".rs")).is_file())
                self.assertRegex(main, r"\bmod\s+" + module + r"\s*;")

    def test_docs_do_not_select_rust_or_daemon_tests(self):
        self.assertEqual(plan(["docs/runbook.md"]), (False, []))

    def test_vector_change_runs_every_reading_crate_in_full(self):
        # These crates read test-vectors/ at test time, so editing a fixture can
        # break a test that no Rust change selected.
        for path in ("test-vectors/rdv-wire/vectors.json", "test-vectors/scan-vendored-ids.py",
                     "test-vectors/add-computer-v1-pretag/cases.json",
                     "test-vectors/room2-fed-exposure-carriage.json",
                     "test-vectors/device-approval-server/enroll-flow.json"):
            with self.subTest(path=path):
                self.assertEqual(plan([path]),
                                 (False, [["cargo", "test", "--locked", "-p", "cortexkit-fed-core"],
                                          *(["cargo", "test", "--locked", "-p", crate]
                                            for crate in quick.PROGRAM_CRATES),
                                          ["cargo", "test", "--locked", "-p", "cortexkit-fed-client"],
                                          ["cargo", "test", "--locked", "-p", "fed-app-stdio"],
                                          ["cargo", "test", "--locked", "-p", "cortexkit-add-computer",
                                           "--features", "verify"]]))

    def test_vector_policy_includes_all_literal_rust_consumers(self):
        consumers = {directory for directory in MEMBERS
                     if any('test-vectors' in path.read_text(encoding="utf-8")
                            for path in (ROOT / directory).rglob("*.rs"))}
        # A comment about a fixture also counts; conservative extra runs are fine.
        self.assertLessEqual(consumers, {f"crates/{crate}" for crate in quick.VECTOR_CRATES})

    def test_vector_change_supersedes_module_filter(self):
        _, commands = plan(["test-vectors/push-submit/x.json", "crates/fed-core/src/catalog.rs"])
        self.assertIn(["cargo", "test", "--locked", "-p", "cortexkit-fed-core"], commands)
        self.assertNotIn(["cargo", "test", "--locked", "-p", "cortexkit-fed-core", "--lib", "catalog::"], commands)


class GateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        shutil.copytree(ROOT / "scripts", self.root / "scripts")
        guard_dir = pathlib.Path("crates/fed-module/tests/it")
        guards = self.root / guard_dir
        guards.mkdir(parents=True)
        for filename in ("main.rs", *(guard.removesuffix("::") + ".rs" for guard in quick.fed_module_source_guards(ROOT))):
            shutil.copyfile(ROOT / guard_dir / filename, guards / filename)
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
if name == "bash" and (args[0] == "-c" or args[0] in ("scripts/e2e-gates.sh", "scripts/e2e-remote.sh",
                                                        "scripts/quick-check.sh", "scripts/local-gates.sh")):
    os.execv("/bin/bash", ["bash", *args])
if name == "ck" and args[:2] == ["motor", "run"]:
    if os.environ.get("MOCK_JOB_DEPTH") == "1":
        sys.exit("unexpected nested submission")
    if os.environ.get("DROP_REMOTE_REFS") == "1":
        subprocess.check_call(["git", "update-ref", "-d", "refs/remotes/origin/master"])
    os.environ["MOCK_JOB_DEPTH"] = "1"
if name == "ck":
    outcomes = pathlib.Path(os.environ["TRACE"]).with_name("outcomes")
    if outcomes.exists():
        codes = json.loads(outcomes.read_text())
        code = codes.pop(0)
        outcomes.write_text(json.dumps(codes))
        print("job_id=12345678-1234-1234-1234-123456789abc", file=sys.stderr, flush=True)
        sys.exit(code)
if name == "ck" and args[:2] == ["motor", "run"]:
    print("job_id=12345678-1234-1234-1234-123456789abc", file=sys.stderr, flush=True)
    sys.exit(subprocess.call(["/bin/bash", "-c", args[args.index("--") + 1]]))
if name in ("cargo", "rustc"):
    if os.environ.get("CALLOSUM_IN_JOB") != "1" and os.environ.get("CALLOSUM_LOCAL") != "1":
        sys.exit("compiler invoked on submitting machine")
    if name == "cargo" and args[0] == "metadata":
        members = json.loads(os.environ["MOCK_MEMBERS"])
        packages = [{"id": directory, "name": name,
                     "manifest_path": str(pathlib.Path.cwd() / directory / "Cargo.toml")}
                    for directory, name in members.items()]
        packages.append({"id": "external", "name": "external", "manifest_path": "/external/Cargo.toml"})
        print(json.dumps({"workspace_members": list(members), "packages": packages}))
        sys.exit(0)
    print(name + " mock-version")
if name == "cargo" and "ck-subc-under-test" in args:
    built = pathlib.Path(args[args.index("--target-dir") + 1]) / "debug" / "ck-subc-under-test"
    built.parent.mkdir(parents=True, exist_ok=True)
    built.touch()
if name == "cargo" and "--ignored" in args:
    if os.environ.get("EMPTY_SUITE_MATCH", "NEVER MATCH") in " ".join(args):
        print("running 0 tests")
    else:
        print("running 1 test")
''')
        shim.chmod(0o755)
        for name in ("cargo", "rustc", "python3", "bash", "ck"):
            (self.bin / name).symlink_to(shim.name)
        sibling = self.root / "subconscious"
        sibling.mkdir()
        self.env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ["PATH"],
                        TRACE=str(self.trace), TMPDIR=str(self.root), PYTHONDONTWRITEBYTECODE="1",
                        MOCK_MEMBERS=json.dumps(MEMBERS),
                        SUBCONSCIOUS_ROOT=str(sibling))
        # In a build job, CALLOSUM_SUBC_TARGET_DIR names the real build folder, and
        # the cargo stand-in above writes there.
        for key in ("CALLOSUM_IN_JOB", "CALLOSUM_LOCAL", "CALLOSUM_QUICK_BASE_SHA", "MOCK_JOB_DEPTH",
                    "CALLOSUM_SUBC_TARGET_DIR"):
            self.env.pop(key, None)

    def run_gate(self, script, *args, fail="NEVER MATCH"):
        return subprocess.run(["/bin/bash", "scripts/" + script, *args], cwd=self.root,
                              env=dict(self.env, FAIL_MATCH=fail), text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)

    def calls(self):
        if not self.trace.exists():
            return []
        return [json.loads(line) for line in self.trace.read_text().splitlines()]

    def test_full_gate_preserves_failure_and_keeps_running(self):
        result = self.run_gate("local-gates.sh", fail="cargo clippy")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("gates FAILED: clippy", result.stdout)
        self.assertNotIn("all gates passed", result.stdout)
        self.assertIn(["cargo", "test", "--locked", "--workspace"], self.calls())

    def test_file_size_failure_reaches_both_gate_verdicts(self):
        self.env["CALLOSUM_IN_JOB"] = "1"
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.com",
                        "commit", "--allow-empty", "-qm", "base"], cwd=self.root, check=True)
        for script, args in (("local-gates.sh", ()), ("quick-check.sh", ("HEAD",))):
            with self.subTest(script=script):
                result = self.run_gate(script, *args, fail="bash scripts/check-file-size.sh")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("gates FAILED: file-size", result.stdout)
                self.assertIn(["bash", "scripts/check-file-size.sh"], self.calls())

    def test_background_scan_failure_reaches_verdict(self):
        result = self.run_gate("local-gates.sh", fail="scripts/check-path-deps.py")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("gates FAILED: path-deps", result.stdout)

    def test_full_gate_still_passes_when_it_stops_after_its_last_selected_test(self):
        result = self.run_gate("local-gates.sh", fail="bash scripts/tests/deploy-local.test.sh")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("gates FAILED: deploy-local-script", result.stdout)
        self.assertIn(["python3", "test-vectors/scan-vendored-ids.py"], self.calls())

    def test_e2e_retains_every_suite_and_propagates_failure(self):
        self.env["CALLOSUM_IN_JOB"] = "1"
        self.env["CALLOSUM_PREVIOUS_ROOT"] = str(self.root)
        result = self.run_gate("e2e-gates.sh", fail="--ignored two_daemon_e2e::")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        calls = [call for call in self.calls() if call[0] == "cargo" and "--ignored" in call]
        suites = [call[-1].removesuffix("::") for call in calls if "it" in call]
        self.assertEqual(sorted(suites), sorted(self.daemon_suites()))
        self.assertEqual(len(calls), len(suites), "every daemon suite is a module of `it`")

    def daemon_suites(self, root=ROOT / "crates/fed-module/tests/it"):
        """Every integration module with an ignored test that is a suite entry point."""
        found = set()
        for path in root.rglob("*.rs"):
            ignores = re.findall(r'(?m)^\s*#\[ignore(?:\s*=\s*"([^"\n]*)")?\s*\]',
                                 path.read_text(encoding="utf-8"))
            # Child processes and fixture generators aren't suites; a reason
            # names the parent process or the fixture they produce.
            if any(not re.fullmatch(r"(?:child process|generator):\s*\S.*", reason) for reason in ignores):
                found.add(path.relative_to(root).parts[0].removesuffix(".rs"))
        return found

    def test_only_ignored_child_processes_and_generators_may_skip_the_daemon_gate(self):
        root = self.root / "crates/fed-module/tests/it"
        for name, ignore in [("child", '#[ignore = "child process: launched by the parent test"]'),
                             ("vector", '#[ignore = "generator: enrollment samples"]'),
                             ("unmarked", '#[ignore]'),
                             ("unused", '#[ignore = "needs another computer"]'),
                             ("empty_reason", '#[ignore = "generator:"]')]:
            (root / f"{name}.rs").write_text(f"{ignore}\n#[test]\nfn case() {{}}\n")
        self.assertEqual(self.daemon_suites(root), {"unmarked", "unused", "empty_reason"})

    def test_e2e_empty_suite_fails_and_names_suite(self):
        self.env["CALLOSUM_IN_JOB"] = "1"
        self.env["EMPTY_SUITE_MATCH"] = "federated_scopes::"
        result = self.run_gate("e2e-gates.sh")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("suite federated_scopes selected zero tests (running 0 tests)", result.stdout)
        self.assertIn("gates FAILED: federated_scopes", result.stdout)

    def test_local_e2e_submits_remote_wrapper_and_fails_closed(self):
        self.env["CALLOSUM_LOCAL"] = "1"
        result = self.run_gate("local-gates.sh", "--e2e", fail="bash scripts/e2e-remote.sh")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("gates FAILED: e2e", result.stdout)
        self.assertIn(["bash", "scripts/e2e-remote.sh"], self.calls())

    def test_submission_runs_once_and_in_job_never_resubmits(self):
        self.init_git()
        rig = self.root / "crates/fed-module/tests/new_rig.rs"
        rig.parent.mkdir(parents=True, exist_ok=True)
        rig.write_text("// rig\n")
        for script, args in (("quick-check.sh", ("HEAD",)), ("local-gates.sh", ("--e2e",))):
            for in_job in (False, True):
                with self.subTest(script=script, in_job=in_job):
                    self.trace.unlink(missing_ok=True)
                    self.env["CALLOSUM_IN_JOB"] = "1" if in_job else "0"
                    result = self.run_gate(script, *args)
                    self.assertEqual(result.returncode, 0, result.stdout)
                    calls = self.calls()
                    self.assertEqual(sum(call[:3] == ["ck", "motor", "run"] for call in calls),
                                     0 if in_job else 1)
                    self.assertIn(["bash", "scripts/e2e-gates.sh"], calls)
                    self.assertNotIn(["bash", "scripts/e2e-remote.sh"], calls)

    def test_args_and_base_survive_snapshot_without_remote_refs(self):
        self.init_git()
        sha = self.git("rev-parse", "HEAD").decode().strip()
        self.git("update-ref", "refs/remotes/origin/master", sha)
        self.env["DROP_REMOTE_REFS"] = "1"
        result = self.run_gate("quick-check.sh")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(["python3", "scripts/lib/quick_check.py", sha], self.calls())
        self.assertNotEqual(subprocess.run(["git", "rev-parse", "--verify", "origin/master"],
                                          cwd=self.root, capture_output=True).returncode, 0)
        self.trace.unlink()
        quoted_base = "base'quoted"
        self.git("branch", quoted_base)
        result = self.run_gate("quick-check.sh", quoted_base)
        self.assertEqual(result.returncode, 0, result.stdout)
        command = next(call[-1] for call in self.calls() if call[:3] == ["ck", "motor", "run"])
        self.assertIn("scripts/quick-check.sh base\\'quoted", command)
        self.assertIn(["python3", "scripts/lib/quick_check.py", sha], self.calls())
        self.trace.unlink()
        result = self.run_gate("local-gates.sh", "--e2e")
        self.assertEqual(result.returncode, 0, result.stdout)
        command = next(call[-1] for call in self.calls() if call[:3] == ["ck", "motor", "run"])
        self.assertIn("scripts/local-gates.sh --e2e", command)
        self.assertIn(["bash", "scripts/e2e-gates.sh"], self.calls())

    def test_terminal_codes_and_reattach_propagate(self):
        # Exit 200 (refused before the job started) is retried rather than
        # returned; scripts/tests/test_motor_submit.py covers that path.
        self.init_git()
        for script, args in (("quick-check.sh", ("HEAD",)), ("local-gates.sh", ("--e2e",))):
            for codes in ([7], [201, 201, 7], [201, 0]):
                with self.subTest(script=script, codes=codes):
                    self.trace.unlink(missing_ok=True)
                    (self.root / "outcomes").write_text(json.dumps(codes))
                    result = self.run_gate(script, *args)
                    self.assertEqual(result.returncode, codes[-1], result.stdout)
                    calls = self.calls()
                    self.assertEqual(len(calls), len(codes))
                    run = calls[0]
                    secret = run[run.index("--secret-file") + 1]
                    for attach in calls[1:]:
                        self.assertEqual(attach, ["ck", "motor", "attach",
                                                 "12345678-1234-1234-1234-123456789abc",
                                                 "--secret-file", secret])

    def test_local_opt_in_runs_checks_without_submission(self):
        self.init_git()
        self.env["CALLOSUM_LOCAL"] = "1"
        # A local run must not even need the sibling used by the submitter.
        self.env["SUBCONSCIOUS_ROOT"] = str(self.root / "absent")
        for script, args in (("quick-check.sh", ("HEAD",)), ("local-gates.sh", ())):
            with self.subTest(script=script):
                self.trace.unlink(missing_ok=True)
                result = self.run_gate(script, *args)
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertEqual(result.stdout.count("LOCAL opt-in:"), 1)
                self.assertIn("macOS-only", result.stdout)
                self.assertTrue(any(call[0] == "cargo" for call in self.calls()))
                self.assertFalse(any(call[0] == "ck" for call in self.calls()))

    def test_selection_disables_optional_locks_and_ignores_stat_only_changes(self):
        self.init_git()
        index = self.root / ".git/index"
        before = index.read_bytes(), index.stat().st_mtime_ns
        for path in (self.root / "scripts").rglob("*"):
            if path.is_file():
                os.utime(path, (1, 1))
        with mock.patch.object(quick.subprocess, "run", wraps=subprocess.run) as run, \
             mock.patch.object(quick.subprocess, "check_output", wraps=subprocess.check_output) as output:
            previous = pathlib.Path.cwd()
            try:
                os.chdir(self.root)
                self.assertEqual(quick.changed_files("HEAD"), [])
            finally:
                os.chdir(previous)
            for call in run.call_args_list + output.call_args_list:
                self.assertEqual(call.kwargs["env"]["GIT_OPTIONAL_LOCKS"], "0")
        self.assertEqual((index.read_bytes(), index.stat().st_mtime_ns), before)

    def test_readonly_selection_keeps_real_content_mode_and_untracked_changes(self):
        special = self.root / "name\twith\nwhitespace"
        special.write_text("before\n")
        binary = self.root / "binary"
        binary.write_bytes(b"\0before")
        self.init_git()
        special.write_text("after\n")
        binary.write_bytes(b"\0after")
        (self.root / "new-file").write_text("untracked\n")
        mode = self.root / "scripts/lib/quick_check.py"
        mode.chmod(mode.stat().st_mode ^ 0o111)
        deleted = self.root / "scripts/lib/gates.sh"
        deleted.unlink()
        previous = pathlib.Path.cwd()
        try:
            os.chdir(self.root)
            self.assertEqual(quick.changed_files("HEAD"),
                             ["binary", special.name, "new-file", "scripts/lib/gates.sh",
                              "scripts/lib/quick_check.py"])
        finally:
            os.chdir(previous)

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
        self.assertEqual(self.calls().count(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"]), 1)
        self.assertIn(["python3", "test-vectors/scan-vendored-ids.py"], self.calls())
        self.assertIn(["cargo", "clippy", "--locked", "--workspace", "--all-targets", "--", "-D", "warnings"], self.calls())
        self.assertIn(["cargo", "check", "--locked", "-p", "fed-module", "--lib", "--bins"], self.calls())

    def test_production_build_failure_fails_both_gates(self):
        for script, args in (("local-gates.sh", ()), ("quick-check.sh", ("HEAD",))):
            if script == "quick-check.sh":
                self.init_git()
            result = self.run_gate(script, *args, fail="cargo check --locked -p fed-module")
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn("gates FAILED: production-build", result.stdout)

    def test_quick_untracked_rig_selects_e2e_and_fails_closed(self):
        self.init_git()
        rig = self.root / "crates/fed-module/tests/new_rig.rs"
        rig.parent.mkdir(parents=True, exist_ok=True)
        rig.write_text("// rig\n")
        result = self.run_gate("quick-check.sh", "HEAD", fail="--ignored two_daemon_e2e::")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("gates FAILED: e2e", result.stdout)

    def test_bad_base_fails_before_checks(self):
        self.init_git()
        result = self.run_gate("quick-check.sh", "missing-base")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(call[0] == "cargo" for call in self.calls()))

    def test_quick_qr_path_selects_pairing_daemon_suite(self):
        self.init_git()
        source = self.root / "crates/fed-runtime/src/qr_pairing.rs"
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

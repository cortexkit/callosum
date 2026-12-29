#!/usr/bin/env python3
"""Exercise the release lane without Cargo builds, Apple services or GitHub."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.release import assets


REVISION = "0123456789abcdef0123456789abcdef01234567"
VERSION = "0.1.0"
NOTICES = "THIRD-PARTY-NOTICES.md"
NOTICE_TEXT = b"# Callosum third-party notices\n"
APP = "Connected Devices.app"
APP_PROGRAM = f"{APP}/Contents/MacOS/ck-callosum"
APP_NOTICES = f"{APP}/Contents/Resources/{NOTICES}"
MAC_TARGETS = ("darwin-arm64", "darwin-x64")
TARGETS = (*MAC_TARGETS, "linux-x64", "linux-arm64", "windows-x64", "windows-arm64")
WORKFLOW_PARSER = runpy.run_path(str(ROOT / "scripts/lib/workflow-gates.py"))["parse_workflow"]


def executable(path, body):
    path.write_text(body)
    path.chmod(0o755)
    return path


def unix_info(name, mode):
    info = ZipInfo(name)
    info.create_system = 3
    info.external_attr = mode << 16
    return info


class ReleaseAssetsTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / NOTICES).write_bytes(NOTICE_TEXT)
        self.built = self.root / "built"
        self.module_page = self.root / "docs/module/callosum.md"
        self.module_page.parent.mkdir(parents=True)
        self.module_page.write_bytes(b"# Connected Devices\n")
        self.causes_catalog = self.root / "crates/fed-core/causes-callosum.json"
        self.causes_catalog.parent.mkdir(parents=True)
        self.causes_catalog.write_bytes((ROOT / "crates/fed-core/causes-callosum.json").read_bytes())

    def archive(self, target):
        return self.built / f"ck-callosum-{target}.zip"

    def pack(self, target):
        assets.pack(argparse.Namespace(source=self.source, directory=self.built, target=target))
        return self.archive(target)

    def verify(self, target):
        assets.verify_target(argparse.Namespace(directory=self.built, target=target, revision=REVISION, version=VERSION))

    def fixture_binary(self, version=VERSION, stamp=REVISION[:12]):
        return executable(self.source / "ck-callosum", f'''#!/bin/sh
[ "$1" = --version ] || exit 2
printf '%s\\n' 'ck-callosum {version} ({stamp})'
''')

    def build_fixture(self, version=VERSION, stamp=REVISION[:12]):
        self.fixture_binary(version, stamp)
        executable(self.source / "ck-callosum-test-vault", "#!/bin/sh\nexit 9\n")
        return self.pack("linux-x64")

    def test_refuses_to_checksum_a_package_with_a_build_path(self):
        for leaked in (
            b"/Users/builduser/.cargo/registry/src/lib.rs",
            os.fsencode(assets.SCRIPTS.parent / "crates/fed-module/src/main.rs"),
            rb"C:\Users\builder\project\src\main.rs",
        ):
            with self.subTest(leaked=leaked[:40]):
                image = self.source / "ck-callosum"
                image.write_bytes(
                    (f"#!/bin/sh\n[ \"$1\" = --version ] || exit 2\n"
                     f"printf '%s\\n' 'ck-callosum {VERSION} ({REVISION[:12]})'\n").encode()
                    + b"# " + leaked + b"\n"
                )
                image.chmod(0o755)
                archive = self.archive("linux-x64")
                archive.unlink(missing_ok=True)
                archive = self.pack("linux-x64")
                with self.assertRaisesRegex(ValueError, "contains build paths") as failure:
                    self.verify("linux-x64")
                self.assertIn(leaked.decode(), str(failure.exception))
                self.assertIn(archive.name, str(failure.exception))
                self.assertFalse(archive.with_suffix(".zip.sha256").exists())

    def test_allows_placeholder_paths_in_package_text(self):
        executable(self.source / "ck-callosum", f'''#!/bin/sh
# Docs examples: /Users/<name>/project and C:\\Users\\<name>\\file and /home/<name>/x
[ "$1" = --version ] || exit 2
printf '%s\\n' 'ck-callosum {VERSION} ({REVISION[:12]})'
''')
        archive = self.pack("linux-x64")
        self.verify("linux-x64")
        self.assertTrue(archive.with_suffix(".zip.sha256").exists())

    def test_package_contains_only_the_main_binary_and_notices_and_checksums_its_zip(self):
        archive = self.build_fixture()
        with ZipFile(archive) as zipped:
            self.assertCountEqual(zipped.namelist(), ["ck-callosum", NOTICES])
            self.assertEqual(zipped.read(NOTICES), NOTICE_TEXT)
        self.assertFalse(archive.with_suffix(".zip.sha256").exists())
        self.verify("linux-x64")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        self.assertEqual(archive.with_suffix(".zip.sha256").read_bytes(),
                         f"{digest}  ck-callosum-linux-x64.zip\n".encode("ascii"))

    def test_rejects_wrong_packaged_version_or_revision_without_a_checksum(self):
        for version, stamp in (("0.2.0", REVISION[:12]), (VERSION, "0" * 12), (VERSION, "unknown")):
            with self.subTest(version=version, stamp=stamp):
                archive = self.build_fixture(version, stamp)
                with self.assertRaisesRegex(ValueError, "unexpected --version"):
                    self.verify("linux-x64")
                self.assertFalse(archive.with_suffix(".zip.sha256").exists())
                archive.unlink()

    def test_rejects_zip_with_the_test_vault_even_before_running_the_binary(self):
        archive = self.build_fixture()
        with ZipFile(archive, "a") as zipped:
            zipped.write(self.source / "ck-callosum-test-vault", "ck-callosum-test-vault")
        with self.assertRaisesRegex(ValueError, f"expected exactly ck-callosum and {NOTICES}"):
            self.verify("linux-x64")
        self.assertFalse(archive.with_suffix(".zip.sha256").exists())

    def test_rejects_zip_without_notices(self):
        self.built.mkdir()
        archive = self.archive("linux-x64")
        with ZipFile(archive, "w") as zipped:
            zipped.write(self.fixture_binary(), "ck-callosum")
        with self.assertRaisesRegex(ValueError, f"expected exactly ck-callosum and {NOTICES}"):
            self.verify("linux-x64")
        self.assertFalse(archive.with_suffix(".zip.sha256").exists())

    def test_rejects_zip_without_executable(self):
        self.built.mkdir()
        archive = self.archive("linux-x64")
        with ZipFile(archive, "w") as zipped:
            zipped.writestr(NOTICES, NOTICE_TEXT)
        with self.assertRaisesRegex(ValueError, f"expected exactly ck-callosum and {NOTICES}"):
            self.verify("linux-x64")
        self.assertFalse(archive.with_suffix(".zip.sha256").exists())

    def macos_app_archive(self, target, version=VERSION, stamp=REVISION[:12], extra=(), omit=(),
                          replace=None, program_mode=0o755):
        self.built.mkdir(exist_ok=True)
        archive = self.archive(target)
        # The program insists on running from inside the unpacked app with its Info.plist.
        program = (
            f"#!/bin/sh\n[ \"$1\" = --version ] || exit 2\n"
            f"case \"$0\" in */\"{APP}/Contents/MacOS/ck-callosum\") ;; *) exit 3 ;; esac\n"
            f"[ -f \"$(dirname \"$0\")/../Info.plist\" ] || exit 4\n"
            f"printf '%s\\n' 'ck-callosum {version} ({stamp})'\n"
        ).encode()
        files = {
            f"{APP}/Contents/Info.plist": b"<plist><dict/></plist>\n",
            APP_PROGRAM: program,
            f"{APP}/Contents/Resources/CortexKit.icns": b"icns fixture\n",
            APP_NOTICES: NOTICE_TEXT,
            f"{APP}/Contents/_CodeSignature/CodeResources": b"sealed resources fixture\n",
            f"{APP}/Contents/CodeResources": b"stapled ticket fixture\n",
        }
        for name in omit:
            files.pop(name)
        for name, content in (replace or {}).items():
            files[name] = content
        dirs = sorted({str(parent) + "/" for name in files for parent in PurePosixPath(name).parents
                       if parent.parts})
        with ZipFile(archive, "w", ZIP_DEFLATED) as zipped:
            for name in dirs:
                zipped.writestr(unix_info(name, stat.S_IFDIR | 0o755), b"")
            for name, content in sorted(files.items()):
                mode = program_mode if name == APP_PROGRAM else 0o644
                zipped.writestr(unix_info(name, stat.S_IFREG | mode), content)
            for name in extra:
                zipped.writestr(unix_info(name, stat.S_IFREG | 0o644), b"extra\n")
        return archive

    def assert_macos_refused(self, target, archive, error):
        with self.assertRaisesRegex(ValueError, error) as failure:
            self.verify(target)
        self.assertIn(archive.name, str(failure.exception))
        self.assertFalse(archive.with_suffix(".zip.sha256").exists())

    def test_macos_app_package_passes_verification_and_is_checksummed(self):
        for target in MAC_TARGETS:
            with self.subTest(target=target):
                archive = self.macos_app_archive(target)
                self.assertFalse(archive.with_suffix(".zip.sha256").exists())
                self.verify(target)
                digest = hashlib.sha256(archive.read_bytes()).hexdigest()
                self.assertEqual(archive.with_suffix(".zip.sha256").read_bytes(),
                                 f"{digest}  ck-callosum-{target}.zip\n".encode("ascii"))

    def test_macos_assembly_accepts_an_app_and_refuses_one_with_an_extra_file(self):
        self.make_inventory()
        output = self.assemble("with-apps")
        self.assertTrue((output / "release-manifest.json").is_file())
        for target in MAC_TARGETS:
            with self.subTest(target=target):
                archive = self.archive(target)
                sidecar = archive.with_suffix(".zip.sha256")
                self.assertEqual((output / archive.name).read_bytes(), archive.read_bytes())
                self.assertEqual((output / sidecar.name).read_bytes(), sidecar.read_bytes())
                original = archive.read_bytes(), sidecar.read_bytes()
                self.macos_app_archive(target, extra=["beside-the-app.txt"])
                digest = hashlib.sha256(archive.read_bytes()).hexdigest()
                sidecar.write_text(f"{digest}  {archive.name}\n")
                with self.assertRaisesRegex(ValueError, "expected only Connected Devices.app") as failure:
                    self.assemble("refused")
                self.assertIn(archive.name, str(failure.exception))
                self.assertFalse((self.root / "refused").exists())
                archive.write_bytes(original[0])
                sidecar.write_bytes(original[1])

    def test_macos_refuses_a_second_file_beside_the_app(self):
        for target in MAC_TARGETS:
            for extra in (["ck-callosum-test-vault"], ["README.txt"], [NOTICES],
                          ["Other.app/Contents/Info.plist"], ["__MACOSX/._ck-callosum"]):
                with self.subTest(target=target, extra=extra):
                    self.assert_macos_refused(target, self.macos_app_archive(target, extra=extra),
                                              "expected only Connected Devices.app")

    def test_macos_refuses_a_plain_layout_without_an_app(self):
        self.fixture_binary()
        for target in MAC_TARGETS:
            with self.subTest(target=target):
                self.assert_macos_refused(target, self.pack(target), "expected only Connected Devices.app")

    def test_macos_refuses_missing_or_empty_notices_and_missing_program(self):
        for target in MAC_TARGETS:
            for omit in ([APP_NOTICES], [APP_PROGRAM]):
                with self.subTest(target=target, omit=omit):
                    self.assert_macos_refused(target, self.macos_app_archive(target, omit=omit), "lacks ")
            with self.subTest(target=target):
                self.assert_macos_refused(target, self.macos_app_archive(target, replace={APP_NOTICES: b""}),
                                          "must not be empty")

    def test_macos_refuses_another_version_or_commit_inside_the_app(self):
        for target in MAC_TARGETS:
            for version, stamp in (("0.2.0", REVISION[:12]), (VERSION, "0" * 12)):
                with self.subTest(target=target, version=version, stamp=stamp):
                    self.assert_macos_refused(target, self.macos_app_archive(target, version=version, stamp=stamp),
                                              "unexpected --version")

    def test_macos_refuses_a_non_executable_or_linked_program_and_extra_files_inside(self):
        for target in MAC_TARGETS:
            with self.subTest(target=target):
                self.assert_macos_refused(target, self.macos_app_archive(target, program_mode=0o644),
                                          "must be a regular executable")
                extra = [f"{APP}/Contents/MacOS/ck-callosum-test-vault"]
                self.assert_macos_refused(target, self.macos_app_archive(target, extra=extra), "doesn't belong")
                archive = self.macos_app_archive(target)
                with ZipFile(archive, "a") as zipped:
                    zipped.writestr(unix_info(f"{APP}/Contents/link", stat.S_IFLNK | 0o777), b"MacOS/ck-callosum")
                self.assert_macos_refused(target, archive, "link or another special file")

    def test_macos_refuses_build_machine_paths_inside_the_app_program(self):
        body = (f"#!/bin/sh\nprintf '%s\\n' 'ck-callosum {VERSION} ({REVISION[:12]})'\n".encode()
                + b"# /Users/builduser/.cargo/registry/src/lib.rs\n")
        for target in MAC_TARGETS:
            with self.subTest(target=target):
                self.assert_macos_refused(target, self.macos_app_archive(target, replace={APP_PROGRAM: body}),
                                          "contains build paths")

    def make_inventory(self):
        for target in TARGETS:
            if target.startswith("darwin-"):
                archive = self.macos_app_archive(target)
                with ZipFile(archive) as zipped:
                    self.assertIn(APP_PROGRAM, zipped.namelist())
                    self.assertIn(APP_NOTICES, zipped.namelist())
            else:
                name = "ck-callosum.exe" if target.startswith("windows-") else "ck-callosum"
                executable(self.source / name, f"fixture for {target}\n")
                archive = self.pack(target)
                with ZipFile(archive) as zipped:
                    self.assertCountEqual(zipped.namelist(), [name, NOTICES])
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            archive.with_suffix(".zip.sha256").write_text(f"{digest}  {archive.name}\n")

    def assemble(self, name, *, floor="1.2.3"):
        output = self.root / name
        with patch.object(assets, "SCRIPTS", self.root / "scripts"), \
             patch.dict(os.environ, {"CALLOSUM_REQUIRES_CORE": floor}):
            assets.assemble(argparse.Namespace(directory=self.built, output=output, revision=REVISION))
        return output

    def test_module_page_and_checksum_are_release_assets(self):
        self.make_inventory()
        content = "# Connected Devices\r\n\r\nCafé\r\n".encode("utf-8")
        self.module_page.write_bytes(content)

        output = self.assemble("public")

        self.assertEqual((output / "module-callosum.md").read_bytes(), content)
        digest = hashlib.sha256(content).hexdigest()
        self.assertEqual((output / "module-callosum.md.sha256").read_bytes(),
                         f"{digest}  module-callosum.md\n".encode("ascii"))
        catalog = self.causes_catalog.read_bytes()
        self.assertEqual((output / "causes-callosum.json").read_bytes(), catalog)
        digest = hashlib.sha256(catalog).hexdigest()
        self.assertEqual((output / "causes-callosum.json.sha256").read_bytes(),
                         f"{digest}  causes-callosum.json\n".encode("ascii"))

    def test_missing_module_page_prevents_assembly(self):
        self.make_inventory()
        self.module_page.unlink()
        with self.assertRaises(FileNotFoundError) as missing:
            self.assemble("missing-page")
        self.assertEqual(missing.exception.filename, str(self.module_page))
        self.assertFalse((self.root / "missing-page").exists())

    def test_empty_module_page_prevents_assembly(self):
        self.make_inventory()
        self.module_page.write_bytes(b"")
        with self.assertRaisesRegex(ValueError, r"callosum\.md: module page is empty"):
            self.assemble("empty-page")
        self.assertFalse((self.root / "empty-page").exists())

    def test_core_floor_and_manifest_are_emitted_with_all_target_archives(self):
        self.make_inventory()
        with self.assertRaisesRegex(ValueError, "CALLOSUM_REQUIRES_CORE must be set"):
            self.assemble("missing-floor", floor="")
        with self.assertRaisesRegex(ValueError, "MAJOR.MINOR.PATCH"):
            self.assemble("bad-floor", floor="v1.2.3")
        public = self.assemble("public")
        stores = json.loads((ROOT / "scripts/release/stores.json").read_bytes())
        manifest = {
            "binaries": {"ck-callosum": {"reports": REVISION[:12]}},
            "stores": stores,
            "restore": {"how": "nothing", "keep_settings": ["/network/listen_address"]},
        }
        self.assertEqual(json.loads((public / "release-manifest.json").read_bytes()),
                         {**manifest, "requires_core": "1.2.3"})
        expected = {f"ck-callosum-{target}.zip{suffix}" for target in TARGETS for suffix in ("", ".sha256")}
        expected.update({"module-callosum.md", "module-callosum.md.sha256", "release-manifest.json"})
        expected.update({"causes-callosum.json", "causes-callosum.json.sha256"})
        self.assertEqual({path.name for path in public.iterdir()}, expected)

    def test_manifest_reports_what_a_verified_program_prints(self):
        # `ck setup` refuses a download whose --version output lacks this value.
        self.build_fixture()
        self.verify("linux-x64")
        printed = subprocess.check_output([self.source / "ck-callosum", "--version"], text=True)
        shutil.rmtree(self.built)
        self.make_inventory()
        manifest = json.loads((self.assemble("public") / "release-manifest.json").read_bytes())
        reports = manifest["binaries"]["ck-callosum"]["reports"]
        self.assertTrue(reports)
        self.assertIn(reports, printed)

    def test_missing_corrupt_or_unexpected_assets_prevent_assembly(self):
        self.make_inventory()
        extra = self.built / "ck-callosum-test-vault-linux-x64.zip"
        extra.write_bytes(b"unexpected")
        with self.assertRaisesRegex(ValueError, "wrong asset inventory:.*test-vault"):
            self.assemble("extra")
        extra.unlink()
        for target in ("windows-arm64", "darwin-x64"):
            archive = self.archive(target)
            sidecar = archive.with_suffix(".zip.sha256")
            with self.subTest(target=target):
                for missing in (archive, sidecar):
                    original = missing.read_bytes()
                    missing.unlink()
                    with self.assertRaisesRegex(ValueError, f"wrong asset inventory: missing .*{missing.name}"):
                        self.assemble("missing")
                    missing.write_bytes(original)
                original = archive.read_bytes()
                archive.write_bytes(b"changed after verification")
                with self.assertRaisesRegex(ValueError, f"{sidecar.name}: checksum does not match"):
                    self.assemble("corrupt")
                self.assertFalse((self.root / "corrupt").exists())
                archive.write_bytes(original)

    def test_release_requires_every_native_suite_and_the_loopback_step(self):
        programs = ("Clippy", "Test", "Documentation tests")
        suites = {"Checks (ubuntu)": ("Format check", "Clippy", "Clippy (release profile)"),
                  "Test (ubuntu)": ("Test", "Two-daemon e2e (loopback)"),
                  "Test (darwin-arm64)": ("Test",), "Test (darwin-x64)": ("Test",), "Test (linux-arm64)": ("Test",),
                  "Test (macos-15)": ("Test",),
                  "Test (windows-x64, libraries)": ("Test",), "Test (windows-x64, programs)": programs,
                  "Test (windows-arm64, libraries)": ("Test",), "Test (windows-arm64, programs)": programs}
        names = list(suites)
        jobs = [{"name": name, "conclusion": "success",
                 "steps": [{"name": step, "conclusion": "success"} for step in steps]}
                for name, steps in suites.items()]
        assets.check_ci(jobs)
        for index, name in enumerate(names):
            with self.subTest(job=name):
                with self.assertRaisesRegex(ValueError, "native CI did not pass") as failure:
                    assets.check_ci(jobs[:index] + jobs[index + 1:])
                self.assertIn(name, str(failure.exception))
        jobs[-1]["conclusion"] = "failure"
        with self.assertRaisesRegex(ValueError, "windows-arm64"):
            assets.check_ci(jobs)
        jobs[-1]["conclusion"] = "success"
        for job in jobs:
            for step in job["steps"]:
                with self.subTest(job=job["name"], skipped=step["name"]):
                    step["conclusion"] = "skipped"
                    with self.assertRaisesRegex(ValueError, "native CI did not pass") as failure:
                        assets.check_ci(jobs)
                    self.assertIn(job["name"], str(failure.exception))
                    step["conclusion"] = "success"
        assets.check_ci(jobs)

    def test_a_tag_publishes_the_one_tested_run_or_the_one_it_names(self):
        def tested(*runs, message=""):
            rehearsal = {"databaseId": 99, "displayTitle": "Rehearse publishing"}
            return assets.tested_run(
                [rehearsal, *({"databaseId": run, "displayTitle": "Release"} for run in runs)], message)

        self.assertEqual(tested(7), 7)
        self.assertEqual(tested(7, 8, message="v0.1.0\n\nTested-Run: 8\n"), 8)
        for runs, message, problem in (
            ((), "", "found \\[\\]"),
            ((7, 8), "Callosum 0.1.0", "found \\[7, 8\\]"),
            ((7,), "Tested-Run: 9", "names \\[9\\]"),
            ((7,), "Tested-Run: 99", "names \\[99\\]"),
            ((7, 8), "Tested-Run: 7\nTested-Run: 8", "names \\[7, 8\\]"),
        ):
            with self.subTest(runs=runs, message=message), self.assertRaisesRegex(ValueError, problem):
                tested(*runs, message=message)

    def test_a_tag_builds_nothing(self):
        workflow = WORKFLOW_PARSER(str(ROOT / ".github/workflows/release.yml"))
        jobs = workflow["jobs"]
        tag = "github.event_name == 'push' || inputs.rehearse_publishing"
        self.assertIn("'Rehearse publishing'", workflow["run-name"])
        needs = {name: [job["needs"]] if isinstance(job.get("needs"), str) else job.get("needs", [])
                 for name, job in jobs.items()}
        self.assertEqual({name for name, job in jobs.items() if job.get("if") == tag}, {"tested", "publish"})
        self.assertEqual(jobs["build"]["if"],
                         "github.event_name == 'workflow_dispatch' && !inputs.rehearse_publishing")
        # A job is skipped with the jobs it needs, so these come with every build and never with a tag.
        for name in ("start-on-oldest-macos", "assemble"):
            self.assertIn("build", needs[name])
            self.assertNotIn("if", jobs[name])
        self.assertEqual((needs["tested"], needs["publish"]), (["verify"], ["verify", "tested"]))

    def test_windows_ci_parts_cover_every_target(self):
        rows = WORKFLOW_PARSER(str(ROOT / ".github/workflows/ci.yml"))["jobs"]["windows-test"][
            "strategy"]["matrix"]["include"]
        parts = {(row["target"], row["part"]): row["tests"] for row in rows}
        self.assertEqual(len(rows), len(parts))
        self.assertEqual(parts, {
            (target, part): tests for target in ("windows-x64", "windows-arm64")
            for part, tests in (
                ("libraries", "--lib --features fault-hooks "
                 """--config 'target."cfg(all())".rustflags=["--cfg","library_tests_only"]'"""),
                ("programs", "--bins --examples --test '*'"))})
        # Neither selection runs benchmarks, so there mustn't be any.
        for manifest in ROOT.glob("crates/*/Cargo.toml"):
            self.assertNotIn("[[bench]]", manifest.read_text())
            self.assertFalse((manifest.parent / "benches").exists(), manifest)

    def test_release_matrix_matches_ci_native_runners(self):
        release = WORKFLOW_PARSER(str(ROOT / ".github/workflows/release.yml"))["jobs"]
        ci = WORKFLOW_PARSER(str(ROOT / ".github/workflows/ci.yml"))["jobs"]
        build_rows = release["build"]["strategy"]["matrix"]["include"]
        builds = {row["target"]: row for row in build_rows}
        self.assertEqual(set(builds), set(TARGETS))
        self.assertEqual(len(build_rows), len(builds))
        tested = {row["target"]: row for name in ("native-test", "windows-test")
                  for row in ci[name]["strategy"]["matrix"]["include"]}
        oldest_macos = tested.pop("macos-15")
        self.assertEqual(oldest_macos["rust_target"], builds["darwin-arm64"]["rust_target"])
        self.assertEqual(tested["darwin-x64"]["runner"], "macos-15-intel")
        self.assertEqual(tested["darwin-x64"]["rust_target"], "x86_64-apple-darwin")
        self.assertEqual(tested["darwin-x64"]["arch"], "X64")
        intel = builds["darwin-x64"]
        self.assertEqual(intel["runner"], builds["darwin-arm64"]["runner"])
        self.assertEqual(intel["runner"], "macos-latest")
        self.assertEqual(intel["toolchain_host"], "aarch64-apple-darwin")
        self.assertEqual(intel["release_dir"], "target/x86_64-apple-darwin/release")
        build_job = release["build"]
        self.assertEqual(build_job["env"]["RELEASE_DIR"], "${{ matrix.release_dir || 'target/release' }}")
        toolchain = next(step for step in build_job["steps"] if step.get("uses", "").startswith("dtolnay/rust-toolchain@"))
        self.assertEqual(toolchain["with"]["toolchain"], "1.100.1-${{ matrix.toolchain_host || matrix.rust_target }}")
        self.assertEqual(toolchain["with"]["targets"], "${{ matrix.toolchain_host && matrix.rust_target || '' }}")
        build_step = next(step for step in build_job["steps"] if step.get("name") == "Build and inspect the production binary")
        self.assertIn("if ! arch -x86_64 /usr/bin/true; then", build_step["run"])
        self.assertIn("::error::Rosetta is required", build_step["run"])
        release_workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertNotIn("--install-rosetta", release_workflow)
        self.assertNotIn("--agree-to-license", release_workflow)
        self.assertEqual(set(tested), set(TARGETS) - {"linux-x64"})
        self.assertEqual(tested["windows-arm64"]["runner"], "windows-11-arm")
        self.assertEqual(tested["linux-arm64"]["runner"], "ubuntu-24.04-arm")
        for target, row in tested.items():
            with self.subTest(target=target):
                if target != "darwin-x64":
                    self.assertEqual(builds[target]["runner"], row["runner"])
                self.assertEqual(builds[target]["rust_target"], row["rust_target"])
        self.assertEqual(release["build"]["needs"], "verify")
        verify = release["verify"]
        self.assertNotIn("if", verify)
        native_gate = next(step for step in verify["steps"] if " check-ci " in step.get("run", ""))
        self.assertNotIn("if", native_gate)
        steps = ci["native-test"]["steps"]
        native_check = next(step for step in steps if step.get("name") == "Require a native runner and toolchain")
        self.assertEqual(native_check["env"]["EXPECTED_ARCH"], "${{ matrix.arch }}")
        self.assertIn('"$RUNNER_ARCH" != "$EXPECTED_ARCH"', native_check["run"])
        self.assertIn('"$rust_host" != "$RUST_TARGET"', native_check["run"])
        native_tests = next(step for step in steps if step.get("name") == "Test")
        self.assertEqual(native_tests["run"], "cargo test --locked --workspace --all-targets --no-fail-fast")
        for step in (native_check, native_tests):
            self.assertNotIn("if", step)
            self.assertNotIn("continue-on-error", step)

        startup = release["start-on-oldest-macos"]
        self.assertEqual(startup["runs-on"], "${{ matrix.runner }}")
        self.assertEqual(startup["strategy"]["matrix"]["include"], [
            {"target": target, "runner": row["runner"], "arch": row["arch"]}
            for target, row in (("darwin-arm64", oldest_macos), ("darwin-x64", tested["darwin-x64"]))
        ])
        self.assertIn("start-on-oldest-macos", release["assemble"]["needs"])
        checkout, download, launch = startup["steps"]
        self.assertTrue(checkout["uses"].startswith("actions/checkout@"))
        self.assertEqual(checkout["with"]["ref"], "${{ needs.verify.outputs.revision }}")
        self.assertEqual(download["with"]["name"], "build-${{ matrix.target }}")
        self.assertEqual(launch["env"]["RELEASE_TARGET"], "${{ matrix.target }}")
        self.assertEqual(launch["env"]["EXPECTED_ARCH"], "${{ matrix.arch }}")
        self.assertNotIn("if", launch)
        self.assertNotIn("continue-on-error", launch)
        for check in ('[[ "$RUNNER_ARCH" == "$EXPECTED_ARCH" ]]', 'archive="ck-callosum-$RELEASE_TARGET.zip"',
                      'shasum -a 256 --check "$archive.sha256"', 'ditto -x -k "$archive" .',
                      "com.apple.quarantine", "codesign --verify --deep --strict", "spctl --assess",
                      'bash ../scripts/check-release-binaries.sh "$program"',
                      '"$program" --version', '"$program" --manifest', '"$program" --help'):
            self.assertIn(check, launch["run"])

    def test_release_generates_and_checks_notices_around_packaging(self):
        steps = WORKFLOW_PARSER(str(ROOT / ".github/workflows/release.yml"))["jobs"]["build"]["steps"]
        action = "cortexkit/commons/.github/actions/third-party-notices@"
        app_action = "cortexkit/commons/.github/actions/macos-module-app@"
        generate, check = [i for i, step in enumerate(steps) if step.get("uses", "").startswith(action)]
        macos = next(i for i, step in enumerate(steps)
                     if step.get("uses", "").startswith(app_action)
                     and step.get("with", {}).get("mode", "build") == "build")
        app_check = next(i for i, step in enumerate(steps)
                         if step.get("uses", "").startswith(app_action)
                         and step.get("with", {}).get("mode") == "check")
        pack = next(i for i, step in enumerate(steps) if "assets.py pack" in step.get("run", ""))
        verify = next(i for i, step in enumerate(steps) if "assets.py verify-target" in step.get("run", ""))
        self.assertLess(generate, min(macos, pack))
        self.assertLess(macos, app_check)
        self.assertLess(max(app_check, pack), check)
        self.assertLess(check, verify)
        self.assertEqual(steps[pack]["if"], "runner.os != 'macOS'")
        self.assertRegex(steps[generate]["uses"], rf"^{action}[a-f0-9]{{40}}$")
        self.assertEqual(steps[generate]["uses"], steps[check]["uses"])
        self.assertEqual(steps[generate]["with"]["output"],
                         "${{ runner.os == 'Linux' && format('target/{0}/release/THIRD-PARTY-NOTICES.md', "
                         "matrix.rust_target) || format('{0}/THIRD-PARTY-NOTICES.md', env.RELEASE_DIR) }}")
        for i in (generate, check):
            self.assertNotIn("if", steps[i])
            self.assertNotIn("continue-on-error", steps[i])
            inputs = steps[i]["with"]
            self.assertEqual(inputs["manifest-paths"], "crates/fed-module/Cargo.toml")
            # Linux is built with Zig for glibc 2.28, and both decide what the notices list.
            self.assertEqual(inputs["target"],
                             "${{ matrix.rust_target }}${{ runner.os == 'Linux' && '.2.28' || '' }}")
            self.assertEqual(inputs["linker"], "${{ runner.os == 'Linux' && 'zig' || '' }}")
            self.assertEqual(inputs["no-default-features"], "true")
            self.assertEqual(inputs["program-name"], "Callosum")
            self.assertNotIn("features", inputs)
        self.assertEqual(steps[check]["with"]["mode"], "check")
        self.assertEqual(steps[check]["with"]["archive"], "target/release-assets/ck-callosum-${{ matrix.target }}.zip")

    def test_release_packs_macos_as_an_app_with_the_shared_action(self):
        steps = WORKFLOW_PARSER(str(ROOT / ".github/workflows/release.yml"))["jobs"]["build"]["steps"]
        app_action = "cortexkit/commons/.github/actions/macos-module-app@7496e7d39c2d47b0b9532eefeb94333fb994ec15"
        build_steps = [i for i, step in enumerate(steps) if step.get("uses") == app_action]
        self.assertEqual(len(build_steps), 2)
        build, check = build_steps
        arch_check = next(i for i, step in enumerate(steps)
                          if step.get("name") == "Check macOS binary architecture before signing")
        self.assertLess(arch_check, build)
        self.assertEqual(steps[arch_check]["if"], "runner.os == 'macOS'")
        self.assertNotIn("continue-on-error", steps[arch_check])
        self.assertEqual(steps[build]["if"], "runner.os == 'macOS'")
        self.assertNotIn("continue-on-error", steps[build])
        self.assertNotIn("run", steps[build])
        inputs = steps[build]["with"]
        self.assertEqual(inputs["module-id"], "callosum")
        self.assertEqual(inputs["program"], "${{ env.RELEASE_DIR }}/ck-callosum")
        self.assertEqual(inputs["version"], "${{ needs.verify.outputs.version }}")
        self.assertEqual(inputs["notices"], "${{ env.RELEASE_DIR }}/THIRD-PARTY-NOTICES.md")
        self.assertEqual(inputs["output"], "target/release-assets")
        self.assertEqual(inputs["api-key-path"], "${{ runner.temp }}/notary-key.p8")
        self.assertEqual(inputs["api-key-id"], "${{ secrets.APP_STORE_CONNECT_API_KEY_ID }}")
        self.assertEqual(inputs["api-issuer-id"], "${{ secrets.APP_STORE_CONNECT_API_ISSUER_ID }}")

        self.assertEqual(steps[check]["if"], "runner.os == 'macOS'")
        self.assertNotIn("continue-on-error", steps[check])
        check_inputs = steps[check]["with"]
        self.assertEqual(check_inputs["mode"], "check")
        self.assertEqual(check_inputs["module-id"], "callosum")
        self.assertEqual(check_inputs["archive"], "target/release-assets/ck-callosum-${{ matrix.target }}.zip")
        self.assertEqual(check_inputs["version"], "${{ needs.verify.outputs.version }}")
        self.assertEqual(check_inputs["notices"], "${{ env.RELEASE_DIR }}/THIRD-PARTY-NOTICES.md")
        self.assertEqual(str(check_inputs["team-id"]), "5R5846NBPW")
        self.assertEqual(check_inputs.get("notarized", "true"), "true")

        key = next(i for i, step in enumerate(steps) if "notary-key.p8" in step.get("run", ""))
        self.assertLess(key, build)
        self.assertEqual(steps[key]["if"], "runner.os == 'macOS'")
        self.assertIn("umask 077", steps[key]["run"])
        self.assertEqual(steps[key]["env"]["APP_STORE_CONNECT_API_KEY"], "${{ secrets.APP_STORE_CONNECT_API_KEY }}")

        cleanup = next(i for i, step in enumerate(steps) if step.get("name") == "Remove signing credentials")
        self.assertLess(check, cleanup)
        self.assertEqual(steps[cleanup]["if"], "always() && runner.os == 'macOS'")
        self.assertIn("notary-key.p8", steps[cleanup]["run"])
        self.assertIn("delete-keychain", steps[cleanup]["run"])

        upload = next(step for step in steps if step.get("uses", "").startswith("actions/upload-artifact@"))
        paths = upload["with"]["path"].splitlines()
        self.assertTrue(paths)
        for line in paths:
            self.assertTrue(line.endswith((".zip", ".zip.sha256")), line)

        self.assertFalse((ROOT / "scripts/release/macos-sign-notarize.sh").exists())
        workflow_text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertNotIn("macos-sign-notarize.sh", workflow_text)


class BuildPathsTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.exe = Path(scratch.name) / "ck-callosum"

    def check(self, data, checkout=Path("/work/repo")):
        self.exe.write_bytes(data)
        assets.check_build_paths(self.exe, checkout)

    def test_reports_each_kind_of_build_machine_path(self):
        cases = (
            (b"\0/Users/runner/.cargo/registry/src/lib.rs\0", Path("/work/repo"), "/Users/runner/"),
            (b"\0/Users/ufukaltinok/src/main.rs\0", Path("/work/repo"), "/Users/ufukaltinok/"),
            (b"\0/home/runner/work/repo/src/main.rs\0", Path("/work/repo"), "/home/runner/"),
            (b"\0/home/ubuntu/.cargo/registry/src/lib.rs\0", Path("/work/repo"), "/home/ubuntu/"),
            (rb"C:\Users\runneradmin\.cargo\lib.rs", Path("/work/repo"), "C:\\Users\\runneradmin\\"),
            (b"C:/Users/Alice/AppData/cargo/lib.rs", Path("/work/repo"), "C:/Users/Alice/"),
            (rb"c:\users\RUNNER~1\.cargo\lib.rs", Path("/work/repo"), "c:\\users\\RUNNER~1\\"),
            (rb"D:\a\callosum\callosum\src\main.rs", Path("/work/repo"), "D:\\a\\callosum"),
            (b"e:/a/callosum/src/main.rs", Path("/work/repo"), "e:/a/callosum"),
            (b"\0/work/repo/src/main.rs\0", Path("/work/repo"), "/work/repo"),
            (b"\0/work/repo\0", Path("/work/repo"), "/work/repo"),
            (rb"E:\work\repo\src\main.rs", PureWindowsPath("E:/work/repo"), "E:\\work\\repo"),
            (rb"e:\WORK\REPO\src\main.rs", PureWindowsPath("E:/work/repo"), "e:\\WORK\\REPO"),
        )
        for data, checkout, expected in cases:
            with self.subTest(expected=expected, checkout=str(checkout)):
                self.exe.write_bytes(data)
                with self.assertRaisesRegex(ValueError, "contains build paths") as failure:
                    assets.check_build_paths(self.exe, checkout)
                self.assertIn(expected, str(failure.exception))
                self.assertIn("ck-callosum", str(failure.exception))

    def test_allows_remapped_paths_and_documentation_placeholders(self):
        self.check(b"\0".join((
            b"/cargo/registry/src/lib.rs",
            b"/callosum/crates/fed-module/src/main.rs",
            b"/rust/library/core/src/panicking.rs",
            b"/Users/<name>",
            b"/Users/<name>/project",
            rb"Use C:\Users\<name>\.config",
            b"C:/Users/<name>/x",
            rb"D:\a\<repo>\src\main.rs",
            b"E:/a/<repo>/src",
            b"/home/<name>/project",
            b"/home/<name>",
            b"/Users//project",
            b"/home//project",
            b"C:\\a",
            b"/work/repository/src/main.rs",
            b"/work/repo-notes/readme.md",
            b"/work/repo2/src/main.rs",
        )), checkout=Path("/work/repo"))
        self.check(rb"E:\work\repository\src\main.rs", checkout=PureWindowsPath("E:/work/repo"))


class ReleaseScriptsTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.scripts = self.root / "scripts"
        self.scripts.mkdir()
        for name in ("release-build.sh", "check-release-binaries.sh"):
            shutil.copyfile(ROOT / "scripts" / name, self.scripts / name)
        shutil.copytree(ROOT / "scripts/release", self.scripts / "release")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.target = self.root / "target/release"
        self.target.mkdir(parents=True)
        (self.target / NOTICES).write_bytes(NOTICE_TEXT)
        self.image = self.target / "ck-callosum"
        self.env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", PYTHON=sys.executable,
                        RELEASE_REVISION=REVISION, RELEASE_VERSION=VERSION, RELEASE_TAG=f"v{VERSION}",
                        CARGO_TARGET_DIR=str(self.target.parent), TMPDIR=str(self.root),
                        PYTHONDONTWRITEBYTECODE="1")
        self.tool("git", f'''case "$1" in
  rev-parse) echo {REVISION} ;;
  status) if [ -f dirty ]; then echo '?? dirty'; fi ;;
  *) exit 90 ;;
esac
''')
        self.tool("cargo", f'''case "$1" in
  metadata) printf '%s\\n' '{{"packages":[{{"name":"fed-module","version":"{VERSION}"}}]}}' ;;
  tree) for crate in {' '.join(sorted(assets.PROGRAM_CRATES))}; do
      [ "$crate" = "${{MISSING_CRATE:-}}" ] && continue
      features=; [ "$crate" = "${{FEATURE_CRATE:-}}" ] && features=fault-hooks
      printf '%s\\n' "$crate v{VERSION} (/checkout/crates/$crate)|$features"
    done
    printf '%s\\n' "cortexkit-fed-client v{VERSION} (/checkout/crates/fed-client)|daemon-host${{EXTRA_FEATURE:-}}" ;;
  build)
    case "${{RELEASE_TARGET:-}}:$*" in
      ':build --locked --release --no-default-features -p fed-module --bin ck-callosum') ;;
      'darwin-x64:build --locked --release --target x86_64-apple-darwin --no-default-features -p fed-module --bin ck-callosum') ;;
      *) exit 91 ;;
    esac
    [ "$CARGO_PROFILE_RELEASE_STRIP:$CARGO_PROFILE_RELEASE_DEBUG" = debuginfo:0 ] || exit 92
    printf '%s' "${{CARGO_ENCODED_RUSTFLAGS-}}" > flags.encoded
    printf '%s' "${{MSYS2_ENV_CONV_EXCL-}}" > flags.msys
    touch built
    ;;
  zigbuild)
    [ "$*" = "zigbuild --locked --release --target $RUST_TARGET.2.28 --no-default-features -p fed-module --bin ck-callosum" ] || exit 91
    [ "$CARGO_PROFILE_RELEASE_STRIP:$CARGO_PROFILE_RELEASE_DEBUG" = debuginfo:0 ] || exit 92
    printf '%s' "${{CARGO_ENCODED_RUSTFLAGS-}}" > flags.encoded
    touch zigbuilt
    ;;
  *) exit 93 ;;
esac
''')
        self.tool("rustc", '''case "$1" in
  -vV) printf 'host: x86_64-unknown-linux-gnu\\n' ;;
  --print) printf '%s\\n' "${MOCK_SYSROOT:-/mock/sysroot}" ;;
  *) exit 1 ;;
esac
''')
        self.tool("cygpath", '''[ "$1" = -am ] || exit 95
case "$2" in
  /*) printf 'D:%s\\n' "$2" ;;
  *) printf '%s\\n' "$2" ;;
esac
''')
        self.tool("uname", 'echo "${MOCK_PLATFORM:-Linux}"\n')
        self.tool("objdump", 'printf "%s\\n" "  0 .text  00000100" "${MOCK_DEBUG:-}"\n')
        self.tool("llvm-objdump", 'exec objdump "$@"\n')
        self.tool("nm", 'printf "%s\\n" "${MOCK_DEBUG:-}"\n')
        self.tool("otool", '''[ "$1" = -L ] && [ -x "$2" ]
printf '%s:\\n' "$2"
for path in /usr/lib/libSystem.B.dylib /System/Library/Frameworks/Foundation.framework/Versions/C/Foundation; do
    printf '\\t%s (compatibility version 1.0.0, current version 1.0.0)\\n' "$path"
done
if [ -n "${MOCK_LINKED_LIBRARY:-}" ]; then
    printf '\\t%s (compatibility version 1.0.0, current version 1.0.0)\\n' "$MOCK_LINKED_LIBRARY"
fi
''')
        self.tool("readelf", '''[ "$1 $2 $3" = '--wide --version-info --' ] && [ -s "$4" ] || exit 94
printf '  0x0010:   Name: GLIBC_%s  Flags: none  Version: 2\\n' "${MOCK_GLIBC:-2.28}"
printf '  0x0020:   Name: GLIBC_2.9  Flags: none  Version: 3\\n'
''')
        executable(self.image, f"#!/bin/sh\necho 'ck-callosum {VERSION} ({REVISION[:12]})'\n")

    def tool(self, name, script):
        return executable(self.bin / name, "#!/bin/sh\nset -eu\n" + script)

    def run_script(self, name, *args, **env):
        merged = {key: value for key, value in dict(self.env, **env).items() if value is not None}
        return subprocess.run(["bash", str(self.scripts / name), *map(str, args)], cwd=self.root,
                              env=merged, capture_output=True, text=True, timeout=15)

    def assert_failed(self, result, error):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(error, result.stderr)

    def test_release_build_tag_must_match_fed_module_before_building(self):
        result = self.run_script("release-build.sh", RELEASE_TAG="v0.2.0")
        self.assert_failed(result, "tag v0.2.0 does not match the fed-module crate version 0.1.0")
        self.assertFalse((self.root / "built").exists())

    def test_release_build_defaults_to_one_stripped_binary(self):
        result = self.run_script("release-build.sh", MOCK_PLATFORM="Darwin")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.root / "built").is_file())
        self.assertIn("no fault-hooks or test-probes", result.stdout)
        self.assertIn(f"ck-callosum {VERSION} ({REVISION[:12]})", result.stdout)

    def test_intel_macos_build_verifies_the_target_binary(self):
        triple = "x86_64-apple-darwin"
        image = self.target.parent / triple / "release" / self.image.name
        image.parent.mkdir(parents=True)
        self.image.replace(image)
        options = dict(MOCK_PLATFORM="Darwin", RELEASE_TARGET="darwin-x64")
        result = self.run_script("release-build.sh", **options, RUST_TARGET="aarch64-apple-darwin")
        self.assert_failed(result, "darwin-x64 requires RUST_TARGET=x86_64-apple-darwin")
        self.assertFalse((self.root / "built").exists())
        result = self.run_script("release-build.sh", **options, RUST_TARGET=triple)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.root / "built").is_file())
        self.assertIn(f"{image}: no test fault hooks or debug information found", result.stdout)
        self.assertIn(f"ck-callosum {VERSION} ({REVISION[:12]})", result.stdout)

    def test_release_rejects_mislabeled_macos_architecture_before_signing(self):
        steps = WORKFLOW_PARSER(str(ROOT / ".github/workflows/release.yml"))["jobs"]["build"]["steps"]
        step = next(step for step in steps if step.get("name") == "Check macOS binary architecture before signing")
        self.tool("lipo", '[ "$1" = -archs ] && [ "$2" = "$RELEASE_DIR/ck-callosum" ]\n'
                          'printf "%s\\n" "$MOCK_MACH_ARCHS"\n')
        for target, expected, other in (("darwin-x64", "x86_64", "arm64"), ("darwin-arm64", "arm64", "x86_64")):
            for archs in (expected, other, f"{expected} {other}"):
                with self.subTest(target=target, archs=archs):
                    result = subprocess.run(["bash", "-eo", "pipefail", "-c", step["run"]], cwd=self.root,
                                            env=dict(self.env, RELEASE_TARGET=target, RELEASE_DIR=str(self.target),
                                                     MOCK_MACH_ARCHS=archs), capture_output=True, text=True, timeout=15)
                    if archs == expected:
                        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(f"{target} must contain only {expected}, found {archs}", result.stdout)

    def test_macos_binary_checker_refuses_non_system_libraries(self):
        options = dict(MOCK_PLATFORM="Darwin")
        result = self.run_script("check-release-binaries.sh", self.image, **options)
        self.assertEqual(result.returncode, 0, result.stderr)
        for library in ("/opt/homebrew/opt/openssl/lib/libssl.dylib", "/usr/local/lib/libssl.dylib",
                        "@rpath/libssl.dylib", "/usr/lib/../../opt/custom/libssl.dylib"):
            with self.subTest(library=library):
                result = self.run_script("check-release-binaries.sh", self.image,
                                         **options, MOCK_LINKED_LIBRARY=library)
                self.assert_failed(result, f"links to non-system macOS libraries: {library}")

    def test_linux_build_uses_glibc_target_and_verifies_target_binary(self):
        for triple in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"):
            with self.subTest(triple=triple):
                image = self.target.parent / triple / "release" / self.image.name
                image.parent.mkdir(parents=True)
                self.image.replace(image)
                result = self.run_script("release-build.sh", RUST_TARGET=triple, CARGO_HOME=None)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue((self.root / "zigbuilt").is_file())
                (self.root / "zigbuilt").unlink()
                self.assertIn(f"ck-callosum {VERSION} ({REVISION[:12]})", result.stdout)
                flags = (self.root / "flags.encoded").read_text().split("\x1f")
                repo = os.path.realpath(self.root)
                self.assertIn(f"--remap-path-prefix={repo}=/callosum", flags)
                self.assertIn(f"--remap-path-prefix={Path.home()}/.cargo=/cargo", flags)
                self.assertIn("--remap-path-prefix=/mock/sysroot/lib/rustlib/src/rust/library=/rust/library", flags)
                image.replace(self.image)

    def test_remap_flags_preserve_caller_flags_and_paths_with_spaces(self):
        cargo_home = str(self.root / "cargo home")
        result = self.run_script("release-build.sh", MOCK_PLATFORM="Darwin",
                                 CARGO_HOME=cargo_home, CARGO_ENCODED_RUSTFLAGS="-C\x1flink-arg=--as-needed")
        self.assertEqual(result.returncode, 0, result.stderr)
        flags = (self.root / "flags.encoded").read_text().split("\x1f")
        self.assertEqual(flags[:2], ["-C", "link-arg=--as-needed"])
        repo = os.path.realpath(self.root)
        self.assertIn(f"--remap-path-prefix={repo}=/callosum", flags)
        self.assertIn(f"--remap-path-prefix={cargo_home}=/cargo", flags)
        self.assertIn("--remap-path-prefix=/mock/sysroot/lib/rustlib/src/rust/library=/rust/library", flags)
        self.assertNotIn("target-feature=+crt-static", flags)

    def test_remap_flags_read_space_separated_rustflags(self):
        result = self.run_script("release-build.sh", MOCK_PLATFORM="Darwin",
                                 CARGO_ENCODED_RUSTFLAGS=None, RUSTFLAGS="-C opt-level=3")
        self.assertEqual(result.returncode, 0, result.stderr)
        flags = (self.root / "flags.encoded").read_text().split("\x1f")
        self.assertEqual(flags[:2], ["-C", "opt-level=3"])

    def test_windows_remap_keeps_crt_static_and_maps_slash_and_backslash_paths(self):
        image = self.target / "ck-callosum.exe"
        self.image.replace(image)
        cargo_home = "D:/cargo home"
        result = self.run_script("release-build.sh", MOCK_PLATFORM="MINGW64_NT-10.0-20348",
                                 RUST_TARGET="x86_64-pc-windows-msvc", CARGO_HOME=cargo_home,
                                 CARGO_ENCODED_RUSTFLAGS="-C\x1fopt-level=3", MSYS2_ENV_CONV_EXCL="KEEP_ME")
        self.assertEqual(result.returncode, 0, result.stderr)
        flags = (self.root / "flags.encoded").read_text().split("\x1f")
        self.assertEqual(flags[:2], ["-C", "opt-level=3"])
        self.assertIn("-C", flags)
        self.assertIn("target-feature=+crt-static", flags)
        repo_win = "D:" + os.path.realpath(self.root)
        for source, target in ((repo_win, "/callosum"),
                               (cargo_home, "/cargo"),
                               ("D:/mock/sysroot/lib/rustlib/src/rust/library", "/rust/library")):
            self.assertIn(f"--remap-path-prefix={source}={target}", flags)
            self.assertIn(f"--remap-path-prefix={source.replace('/', chr(92))}={target}", flags)
        self.assertEqual((self.root / "flags.msys").read_text(), "KEEP_ME;CARGO_ENCODED_RUSTFLAGS")

    def test_release_build_stops_when_binary_contains_a_build_path(self):
        with self.image.open("a") as image:
            image.write("# /Users/builduser/.cargo/registry/src/lib.rs\n")
        result = self.run_script("release-build.sh", MOCK_PLATFORM="Darwin")
        self.assert_failed(result, "contains build paths")
        self.assertIn("/Users/builduser/", result.stderr)

    def test_dirty_tree_or_test_feature_is_rejected_before_build(self):
        dirty = self.root / "dirty"
        dirty.touch()
        self.assert_failed(self.run_script("release-build.sh"), "refusing to build from a dirty tree")
        dirty.unlink()
        for feature in ("fault-hooks", "test-probes"):
            with self.subTest(feature=feature):
                self.assert_failed(self.run_script("release-build.sh", EXTRA_FEATURE=f",{feature}"),
                                   "test features in release graph")
        for crate in assets.PROGRAM_CRATES:
            with self.subTest(crate=crate):
                self.assert_failed(self.run_script("release-build.sh", FEATURE_CRATE=crate),
                                   f"test features in release graph: {crate} ")
                self.assert_failed(self.run_script("release-build.sh", MISSING_CRATE=crate),
                                   f"incomplete release feature graph; missing {crate}")
        self.assertFalse((self.root / "built").exists())

    def test_binary_checker_rejects_fault_hook_marker(self):
        with self.image.open("ab") as image:
            image.write(b"\x00fault hook rejected roster read\x00")
        result = self.run_script("check-release-binaries.sh", self.image)
        self.assert_failed(result, "contains the fault-hooks marker")

    def test_binary_checker_rejects_unstripped_binary(self):
        for platform, debug in (("Linux", "  9 .debug_info 00004a00"),
                                ("Darwin", "0000000000000000 - 03 0001   OSO build/obj.o")):
            with self.subTest(platform=platform):
                result = self.run_script("check-release-binaries.sh", self.image,
                                         MOCK_PLATFORM=platform, MOCK_DEBUG=debug)
                self.assert_failed(result, "retained debug information")

    def test_linux_binary_checker_accepts_glibc_2_28(self):
        result = self.run_script("check-release-binaries.sh", self.image, MOCK_GLIBC="2.28")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("requires GLIBC_2.28", result.stdout)

    def test_linux_binary_checker_rejects_glibc_2_29(self):
        result = self.run_script("check-release-binaries.sh", self.image, MOCK_GLIBC="2.29")
        self.assert_failed(result, "requires GLIBC_2.29, exceeds GLIBC_2.28")

    def test_draft_is_published_only_after_download_and_tag_checks(self):
        workflow = WORKFLOW_PARSER(str(ROOT / ".github/workflows/release.yml"))
        publish = workflow["jobs"]["publish"]
        self.assertEqual(publish["if"], "github.event_name == 'push' || inputs.rehearse_publishing")
        self.assertEqual(workflow["permissions"]["contents"], "read")
        self.assertEqual(publish["permissions"]["contents"], "write")
        step = next(step for step in publish["steps"] if "run" in step)
        release = self.root / "release-assets"
        release.mkdir()
        (release / "release-manifest.json").write_text("mock manifest\n")
        text = self.root / "release-text"
        text.mkdir()
        (text / "title.txt").write_text("Connected Devices (Callosum) 0.1.0\n")
        (text / "text.md").write_text("mock text\n")
        self.tool("gh", '''case "$1 $2" in
  'release create')
    if [ "$3" = rehearsal-7 ]; then
      [ "$5 $6 $7" = "--draft --target $RELEASE_REVISION" ] && touch draft
      exit
    fi
    [ "$3" = v0.1.0 ] && [ "$5 $6" = '--draft --verify-tag' ] &&
      [ "$7 $8" = '--title Connected Devices (Callosum) 0.1.0' ] &&
      [ "$9 ${10}" = '--notes-file release-text/text.md' ] && [ -s "${10}" ]
    ;;
  'release download')
    cp -r release-assets draft-assets
    if [ "${MOCK_CORRUPT:-0}" = 1 ]; then
      echo corrupt >draft-assets/release-manifest.json
    fi
    ;;
  'api repos/test/repo/commits/refs%2Ftags%2Fv0.1.0') printf '%s\\n' "$MOCK_TAG_REVISION" ;;
  'release delete') [ "$3 $4" = 'rehearsal-7 --yes' ] && rm draft ;;
  'release edit') [ "$4" = --draft=false ] && touch published ;;
  *) exit 98 ;;
esac
''')
        for corrupt, revision in (("1", REVISION), ("0", "0" * 40), ("0", REVISION)):
            with self.subTest(corrupt=corrupt, revision=revision):
                result = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
                                        cwd=self.root, capture_output=True, text=True, timeout=15,
                                        env=dict(self.env, GITHUB_EVENT_NAME="push", RELEASE_REVISION=REVISION,
                                                 GITHUB_REF_NAME="v0.1.0", GITHUB_REPOSITORY="test/repo",
                                                 MOCK_CORRUPT=corrupt, MOCK_TAG_REVISION=revision))
                published = corrupt == "0" and revision == REVISION
                self.assertEqual(result.returncode == 0, published, result.stderr + result.stdout)
                self.assertEqual((self.root / "published").exists(), published)
                shutil.rmtree(self.root / "draft-assets")
        (self.root / "published").unlink()
        for corrupt in ("0", "1"):
            with self.subTest(rehearsal=True, corrupt=corrupt):
                result = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
                                        cwd=self.root, capture_output=True, text=True, timeout=15,
                                        env=dict(self.env, GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_RUN_ID="7",
                                                 RELEASE_REVISION=REVISION, GITHUB_REF_NAME="master",
                                                 GITHUB_REPOSITORY="test/repo", MOCK_CORRUPT=corrupt))
                self.assertEqual(result.returncode == 0, corrupt == "0", result.stderr + result.stdout)
                self.assertFalse((self.root / "draft").exists())
                self.assertFalse((self.root / "published").exists())
                shutil.rmtree(self.root / "draft-assets")


if __name__ == "__main__":
    unittest.main()

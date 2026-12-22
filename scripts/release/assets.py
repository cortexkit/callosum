"""Package and verify the Callosum installer assets."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from zipfile import ZIP_DEFLATED, BadZipFile, ZipFile


BINARY = "ck-callosum"
NOTICES = "THIRD-PARTY-NOTICES.md"
PACKAGE = "fed-module"
TARGETS = ("darwin-arm64", "linux-x64", "linux-arm64", "windows-x64", "windows-arm64")
TRIPLET = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
SCRIPTS = Path(__file__).resolve().parents[1]
# Our databases, by their path in the data folder, with the schema this version
# writes. A Rust test keeps the number equal to the last migration's.
STORES = json.loads((SCRIPTS / "release/stores.json").read_text(encoding="utf-8"))


def archive_path(directory, target):
    return directory / f"{BINARY}-{target}.zip"


def member_name(target):
    return f"{BINARY}.exe" if target.startswith("windows-") else BINARY


def pack(args):
    name = member_name(args.target)
    args.directory.mkdir(parents=True, exist_ok=True)
    with ZipFile(archive_path(args.directory, args.target), "x", ZIP_DEFLATED) as archive:
        archive.write(args.source / name, arcname=name)
        archive.write(args.source / NOTICES, arcname=NOTICES)


def checksum(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return f"{digest.hexdigest()}  {path.name}\n".encode("ascii")


def archive_member(archive, target):
    expected = member_name(target)
    names = archive.namelist()
    if len(names) != 2 or set(names) != {expected, NOTICES}:
        raise ValueError(f"{archive.filename}: expected exactly {expected} and {NOTICES} at the ZIP root")
    executable = archive.getinfo(expected)
    for entry in (executable, archive.getinfo(NOTICES)):
        if not entry.file_size:
            raise ValueError(f"{archive.filename}: {entry.filename} must not be empty")
    if not target.startswith("windows-"):
        mode = executable.external_attr >> 16
        if not stat.S_ISREG(mode) or not mode & stat.S_IXUSR:
            raise ValueError(f"{archive.filename}: {expected} must be a regular executable")
    return executable


def validate_revision(revision):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("expected a full 40-character Git commit SHA")


def release_version(tag):
    metadata = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], text=True
    )
    packages = [p for p in json.loads(metadata)["packages"] if p["name"] == PACKAGE]
    if len(packages) != 1:
        raise ValueError(f"expected exactly one workspace package named {PACKAGE}")
    version = packages[0]["version"]
    if tag is not None and tag != f"v{version}":
        raise ValueError(f"tag {tag} does not match the {PACKAGE} crate version {version} (expected v{version})")
    return version


def check_features():
    # Probe code may have no unique strings after optimization; also inspect
    # the feature graph for the same package and flags as the normal build.
    tree = subprocess.check_output(
        ["cargo", "tree", "--locked", "--edges", "normal,build", "--no-default-features",
         "--package", PACKAGE, "--prefix", "none", "--format", "{p}|{f}"], text=True
    )
    required = {PACKAGE, "cortexkit-fed-client"}
    seen = set()
    for line in tree.splitlines():
        package, features = line.removesuffix(" (*)").split("|", maxsplit=1)
        seen.add(package.split()[0])
        unexpected = {"fault-hooks", "test-probes"}.intersection(features.split(","))
        if unexpected:
            raise ValueError(f"test features in release graph: {package}: {', '.join(sorted(unexpected))}")
    if missing := required - seen:
        raise ValueError(f"incomplete release feature graph; missing {', '.join(sorted(missing))}")
    print("Release feature graph: no fault-hooks or test-probes")


def check_ci(jobs):
    required = {f"Test ({target})": {"Test"} for target in TARGETS if target != "linux-x64"}
    required["Test (ubuntu)"] = {"Test", "Two-daemon e2e (loopback)"}
    for job in jobs:
        name = job["name"]
        if name not in required or job["conclusion"] != "success":
            continue
        # A skipped test step can leave the job green.
        passed = {step["name"] for step in job["steps"] if step["conclusion"] == "success"}
        if required[name] <= passed:
            del required[name]
    if required:
        raise ValueError(f"native CI did not pass: {', '.join(sorted(required))}")


def reported_commit(revision):
    """The part of the commit that `ck-callosum --version` prints. `ck setup`
    installs a download only if that output contains the manifest's `reports`,
    so the version check and the manifest both use this."""
    validate_revision(revision)
    return revision[:12]


def check_build_paths(executable, checkout):
    # Help texts and docs show placeholders such as /Users/<name>; only a real
    # account folder name followed by a separator names a machine's folders.
    name = rb"[^/\\\x00-\x20\x7f<>\"']+[/\\]"
    boundary = rb"(?![A-Za-z0-9._-])"
    checkout_root = rb"[/\\]".join(re.escape(part) for part in os.fsencode(checkout.as_posix()).split(b"/"))
    roots = (
        ("/Users/", rb"(?<![A-Za-z]:)/Users/" + name, 0),
        ("/home/", rb"/home/" + name, 0),
        ("drive:\\Users\\", rb"[A-Za-z]:[/\\]Users[/\\]" + name, re.IGNORECASE),
        ("drive:\\a\\", rb"[A-Za-z]:[/\\]a[/\\](?=[^/\\\x00-\x20\x7f<>\"'])", re.IGNORECASE),
        ("build checkout", checkout_root + boundary, re.IGNORECASE if checkout.drive else 0),
    )
    data = executable.read_bytes()
    examples = []
    for label, root, flags in roots:
        if match := re.search(root + rb"[ -~]{0,120}", data, flags):
            examples.append(f"{label}: {match[0].decode('utf-8', errors='backslashreplace')}")
    if examples:
        raise ValueError(f"{executable.name} contains build paths ({'; '.join(examples)})")


def verify_version(executable, version, revision, label):
    reported = subprocess.check_output([str(executable), "--version"], text=True, timeout=15).strip()
    if reported != f"{BINARY} {version} ({reported_commit(revision)})":
        raise ValueError(f"{label}: unexpected --version for {version} at {revision}: {reported!r}")
    print(f"{label}: {reported}")


def verify_binary(args):
    executable = args.executable.resolve()
    check_build_paths(executable, SCRIPTS.parent)
    verify_version(executable, args.version, args.revision, str(args.executable))


def verify_target(args):
    path = archive_path(args.directory, args.target)
    with tempfile.TemporaryDirectory() as scratch, ZipFile(path) as archive:
        member = archive_member(archive, args.target)
        executable = Path(scratch) / member.filename
        with archive.open(member) as source, executable.open("xb") as destination:
            shutil.copyfileobj(source, destination)
        executable.chmod(0o755)
        try:
            check_build_paths(executable, SCRIPTS.parent)
        except ValueError as error:
            raise ValueError(f"{path}: {error}") from error
        if args.target.startswith("darwin-"):
            subprocess.run(["bash", str(SCRIPTS / "release/macos-sign-notarize.sh"), "verify", str(executable)],
                           check=True, timeout=30)
        verify_version(executable, args.version, args.revision, path.name)
    path.with_suffix(".zip.sha256").write_bytes(checksum(path))


def core_floor(dry_run):
    floor = os.environ.get("CALLOSUM_REQUIRES_CORE", "")
    if not floor and dry_run:
        return None
    if not re.fullmatch(TRIPLET, floor):
        raise ValueError("CALLOSUM_REQUIRES_CORE must be set to the confirmed MAJOR.MINOR.PATCH floor before publishing")
    return floor


def assemble(args):
    validate_revision(args.revision)
    floor = core_floor(args.dry_run)
    archives = [archive_path(args.directory, target) for target in TARGETS]
    files = {path.name for path in archives} | {f"{path.name}.sha256" for path in archives}
    actual = {path.name for path in args.directory.iterdir()}
    if actual != files:
        raise ValueError(f"wrong asset inventory: missing {sorted(files - actual)}; unexpected {sorted(actual - files)}")

    for target, path in zip(TARGETS, archives):
        sidecar = path.with_suffix(".zip.sha256")
        if sidecar.read_bytes() != checksum(path):
            raise ValueError(f"{sidecar}: checksum does not match the ZIP")
        with ZipFile(path) as archive:
            archive_member(archive, target)
            if archive.testzip() is not None:
                raise ValueError(f"{path}: ZIP integrity check failed")

    source = SCRIPTS.parent / "docs/module/callosum.md"
    content = source.read_bytes()
    if not content:
        raise ValueError(f"{source}: module page is empty")

    args.output.mkdir(parents=True)
    for name in sorted(files):
        shutil.copyfile(args.directory / name, args.output / name)
    page = args.output / "module-callosum.md"
    page.write_bytes(content)
    page.with_suffix(".md.sha256").write_bytes(checksum(page))
    # `ck upgrade` copies only the databases named here before an update. Without
    # them, its undo would leave the old program with a store it can't open.
    manifest: dict[str, object] = {
        "binaries": {BINARY: {"reports": reported_commit(args.revision)}},
        "stores": STORES,
    }
    if floor is not None:
        manifest["requires_core"] = floor
    (args.output / "release-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Verified {len(archives)} ZIPs and sidecars; prepared {len(files) + 3} files in {args.output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    source = commands.add_parser("release-version")
    source.add_argument("--tag")
    commands.add_parser("check-features")
    commands.add_parser("check-floor")
    commands.add_parser("check-ci")
    packaging = commands.add_parser("pack")
    packaging.add_argument("source", type=Path)
    packaging.add_argument("directory", type=Path)
    packaging.add_argument("target", choices=TARGETS)
    binary = commands.add_parser("verify-binary")
    binary.add_argument("executable", type=Path)
    binary.add_argument("version")
    binary.add_argument("revision")
    verification = commands.add_parser("verify-target")
    verification.add_argument("directory", type=Path)
    verification.add_argument("target", choices=TARGETS)
    verification.add_argument("version")
    verification.add_argument("revision")
    assembly = commands.add_parser("assemble")
    assembly.add_argument("directory", type=Path)
    assembly.add_argument("output", type=Path)
    assembly.add_argument("revision")
    assembly.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    try:
        if args.command == "release-version":
            print(release_version(args.tag))
        elif args.command == "check-features":
            check_features()
        elif args.command == "check-floor":
            print(f"requires_core: {core_floor(dry_run=False)}")
        elif args.command == "check-ci":
            check_ci(json.load(sys.stdin)["jobs"])
        elif args.command == "pack":
            pack(args)
        elif args.command == "verify-binary":
            verify_binary(args)
        elif args.command == "verify-target":
            verify_target(args)
        elif args.command == "assemble":
            assemble(args)
    except (BadZipFile, KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"release assets: {error}\n")


if __name__ == "__main__":
    main()

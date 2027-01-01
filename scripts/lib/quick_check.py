#!/usr/bin/env python3
"""Print shell-quoted test commands for changes against a local Git base."""
import fnmatch
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys


FED_CLIENT_SOURCE = "crates/fed-client/src/"
# These paths carry the federation session/call path, persistent schema, or the rigs
# that prove interoperability. Run real daemons before deploying their changes;
# unrelated modules can use their own tests and defer full rigs until afterward.
E2E_PATHS = (
    "Cargo.toml", "Cargo.lock", "rust-toolchain*", ".cargo/*",
    "crates/fed-core/src/session.rs", "crates/fed-core/src/transport.rs",
    "crates/fed-core/src/session/*", "crates/fed-core/src/session_*_tests.rs",
    "crates/fed-core/src/transport/*",
    "crates/fed-core/src/frame.rs", "crates/fed-core/src/pairing.rs", "crates/fed-core/src/pairing/*",
    "crates/fed-core/src/rdv.rs", "crates/fed-core/src/rdv/*",
    "crates/fed-core/src/remote_pair*.rs", "crates/fed-runtime/src/remote_pairing*.rs",
    FED_CLIENT_SOURCE + "*",
    "crates/fed-runtime/src/runtime.rs", "crates/fed-runtime/src/runtime/*", "crates/fed-runtime/src/forwarder.rs",
    "crates/fed-runtime/src/forwarder/*",
    "crates/fed-store/src/*.rs", "crates/fed-runtime/src/subc.rs",
    "crates/fed-base/src/sharing.rs", "crates/fed-base/src/device_access.rs",
    "crates/fed-module/examples/share_fixture.rs",
    "crates/fed-runtime/src/qr_pairing*.rs",
    "crates/fed-module/src/cli/qr_pair.rs", "crates/fed-runtime/src/rdv_control.rs",
    "crates/fed-module/src/main.rs",
    "crates/*/tests/*",
    "scripts/e2e-gates.sh", "scripts/e2e-remote.sh", "scripts/local-gates.sh", "scripts/lib/gates.sh",
    "scripts/lib/motor_submit.sh",
)
# The crates that the program ck-callosum is made of. Each has the name of its folder.
PROGRAM_CRATES = ("fed-base", "fed-store", "fed-runtime", "fed-module")
FED_CLIENT_SOURCE_GUARDS = (
    "runtime::tests::runtime_makes_no_raw_network_write",
    "runtime::tests::fed_client_does_not_recover_poisoned_locks",
)
# Provider traits, their Noise adapter and handshake/proof call sites affect
# both the protocol library and its daemon caller, not just the edited module.
PROVIDER_PATHS = (
    "crates/fed-core/src/identity.rs", "crates/fed-core/src/identity/*",
    "crates/fed-core/src/transport.rs", "crates/fed-core/src/transport/*",
    "crates/fed-core/src/pairing/handshake.rs", "crates/fed-core/src/pairing/handshake/*",
    "crates/fed-core/src/rdv/message.rs", "crates/fed-core/src/rdv/message/*",
)
# Shared vectors are read by tests by relative path rather than through Cargo,
# so a vector edit selects nothing by itself. Run the consuming crates in full.
VECTOR_PREFIX = "test-vectors/"
VECTOR_CRATES = ("fed-core", *PROGRAM_CRATES, "fed-client", "app-stdio", "add-computer")
TEST_FEATURES = {"crates/add-computer": ("--features", "verify")}


def workspace_members(root):
    """Map workspace-relative package directories to Cargo package names."""
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=root))
    members = set(metadata["workspace_members"])
    return {pathlib.Path(pkg["manifest_path"]).parent.relative_to(root).as_posix(): pkg["name"]
            for pkg in metadata["packages"] if pkg["id"] in members}


def fed_module_source_guards(root):
    directory = root / "crates/fed-module/tests/it"
    modules = {path.stem for path in directory.glob("*.rs") if path.stem.endswith(("_guard", "_guards"))}
    modules.add("launch_nonce_readers")
    registered = set(re.findall(r"(?m)^mod (\w+);", (directory / "main.rs").read_text()))
    if missing := modules - registered:
        raise ValueError(f"source guards not declared in the it target: {', '.join(sorted(missing))}")
    return sorted(module + "::" for module in modules)


def changed_files(base):
    # Git may refresh the index after diffing stat-only changes. Snapshot metadata
    # is read-only, so all selection commands must disable that optional write.
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0")
    # --no-renames includes both the old and new path, so moving a protected
    # file cannot bypass the daemon tests. Include untracked files as well.
    subprocess.run(["git", "rev-parse", "--verify", "--end-of-options", base + "^{commit}"],
                   check=True, stdout=subprocess.DEVNULL, env=env)
    # --name-only can report every stat-mismatched snapshot file without checking
    # its contents. --numstat compares contents without refreshing the index.
    diff = subprocess.check_output(["git", "-c", "diff.autoRefreshIndex=false", "diff",
                                    "--numstat", "--no-renames", "--no-ext-diff", "--no-textconv",
                                    "-z", base, "--"], env=env)
    tracked = [row.split(b"\t", 2)[2] for row in diff.split(b"\0") if row]
    untracked = subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "-z"], env=env)
    return sorted(set(p.decode() for p in tracked + untracked.split(b"\0") if p))


def plan(paths, root, members):
    manifests = {f"{directory}/Cargo.toml" for directory in members}
    e2e = any(path in manifests or any(fnmatch.fnmatchcase(path, pattern) for pattern in E2E_PATHS)
              for path in paths)
    selections = {directory: set() for directory in members}
    for path in paths:
        if path in ("Cargo.toml", "Cargo.lock") or path.startswith((".cargo/", "rust-toolchain")):
            for selected in selections.values():
                selected.add(())
        if path.startswith(VECTOR_PREFIX):
            for crate in VECTOR_CRATES:
                selections[f"crates/{crate}"].add(())
        if any(fnmatch.fnmatchcase(path, pattern) for pattern in PROVIDER_PATHS):
            for crate in ("fed-core", *PROGRAM_CRATES):
                selections[f"crates/{crate}"].add(("--lib",))
            continue
        # A member can be nested in another member; select the nearest owner.
        if directory := max((d for d in members if path.startswith(d + "/")), key=len, default=None):
            prefix = directory + "/"
            relative = path[len(prefix):]
            selection = ()
            if relative.startswith("src/") and relative.endswith(".rs"):
                module = relative.split("/")[1].removesuffix(".rs")
                lib = root / prefix / "src/lib.rs"
                # Only select modules actually owned by the library; binary-only
                # files, deleted files and shared roots need the whole package.
                if (module not in ("lib", "main") and (root / path).is_file() and lib.is_file()
                        and re.search(r"\bmod\s+" + re.escape(module) + r"\s*;", lib.read_text())
                        and re.search(r"#\[(?:tokio::)?test(?:\]|\()", (root / path).read_text())):
                    selection = ("--lib", module + "::")
            elif relative.startswith("tests/it/") and relative.endswith(".rs"):
                module = relative[len("tests/it/"):].removesuffix(".rs")
                if "/" not in module and module != "main" and (root / path).is_file():
                    selection = ("--test", "it", module + "::")
            elif relative.startswith("tests/") and relative.endswith(".rs"):
                target = relative[len("tests/"):].removesuffix(".rs")
                if "/" not in target and (root / path).is_file():
                    selection = ("--test", target)
            selections[directory].add(selection)
    # Some integration guards read every member's src/, while others also read
    # the program's fixtures and support files, so run all for either kind of edit.
    guarded_prefixes = tuple(f"{directory}/src/" for directory in members) + tuple(
        f"crates/{crate}/" for crate in PROGRAM_CRATES)
    if any(path.startswith(guarded_prefixes) for path in paths):
        for guard in fed_module_source_guards(root):
            selections["crates/fed-module"].add(("--test", "it", guard))
    if any(path.startswith(FED_CLIENT_SOURCE) for path in paths):
        selections["crates/app-stdio"].add(())
        for guard in FED_CLIENT_SOURCE_GUARDS:
            selections["crates/fed-runtime"].add(("--lib", guard))
    commands = []
    for directory, selected in selections.items():
        if () in selected:
            selected = {()}
        elif ("--lib",) in selected:
            selected = {s for s in selected if s[:1] != ("--lib",) or len(s) == 1}
        for selection in sorted(selected):
            commands.append(["cargo", "test", "--locked", "-p", members[directory],
                             *TEST_FEATURES.get(directory, ()), *selection])
    return e2e, commands


def main():
    if len(sys.argv) > 2:
        sys.exit("usage: quick-check.sh [base (default: origin/master)]")
    base = sys.argv[1] if len(sys.argv) == 2 else "origin/master"
    try:
        paths = changed_files(base)
        root = pathlib.Path.cwd()
        e2e, commands = plan(paths, root, workspace_members(root))
    except (subprocess.CalledProcessError, OSError, ValueError) as error:
        sys.exit("quick-check: cannot select changes: " + str(error))
    print("e2e" if e2e else "no-e2e")
    for command in commands:
        print(shlex.join(command))


if __name__ == "__main__":
    main()

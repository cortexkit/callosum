#!/usr/bin/env python3
"""Refuse any dependency that resolves to a directory outside this repository.

A path dependency on a sibling checkout (../subconscious, ../commons) writes
that sibling's exact version into Cargo.lock, so every sibling release breaks
`--locked` gates here until the lock is refreshed, and the build silently
depends on whatever the sibling's working tree holds. Published crates come
from crates.io; anything unpublished is a git dependency pinned to a commit.

The check reads the resolved graph from `cargo metadata --locked`, so it covers
[dependencies], [dev-dependencies], [build-dependencies] and [patch] entries
alike: every package that cargo resolved to a local directory has no `source`,
and its manifest must sit inside this repository. A [patch] entry that nothing
uses never enters the graph and cannot affect a build, so it is not checked.

Before reading the real graph, the check runs on planted graphs: a clean one
that must pass, and one with an outside path package that must be refused. If
either comes out wrong, the check itself is broken and exits 1 rather than
passing.
"""

import json
import os
import subprocess
import sys


def outside_path_packages(metadata, root):
    """Names and manifest paths of locally resolved packages outside `root`."""
    root = os.path.realpath(root)
    found = []
    for package in metadata["packages"]:
        if package.get("source") is not None:
            continue
        manifest = os.path.realpath(package["manifest_path"])
        if os.path.commonpath([root, manifest]) != root:
            found.append((package["name"], manifest))
    return found


def self_test(root):
    inside = os.path.join(root, "crates", "fed-core", "Cargo.toml")
    outside = os.path.join(os.path.dirname(root), "commons", "crates", "x", "Cargo.toml")
    registry = {"name": "serde", "source": "registry+https://github.com/rust-lang/crates.io-index",
                "manifest_path": "/somewhere/in/the/registry/serde/Cargo.toml"}
    clean = {"packages": [{"name": "fed-core", "source": None, "manifest_path": inside}, registry]}
    planted = {"packages": clean["packages"] + [
        {"name": "planted-sibling", "source": None, "manifest_path": outside}]}
    if outside_path_packages(clean, root):
        return "the check refuses a clean graph"
    if [name for name, _ in outside_path_packages(planted, root)] != ["planted-sibling"]:
        return "the check does not refuse a planted outside path dependency"
    return None


def main():
    root = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
    broken = self_test(root)
    if broken:
        print(f"check-path-deps: {broken}; the check cannot see violations", file=sys.stderr)
        return 1
    metadata = json.loads(subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        cwd=root, check=True, capture_output=True, text=True).stdout)
    local = [p for p in metadata["packages"] if p.get("source") is None]
    if not local:
        print("check-path-deps: no workspace packages resolved; refusing to pass on an empty graph",
              file=sys.stderr)
        return 1
    found = outside_path_packages(metadata, root)
    for name, manifest in found:
        print(f"check-path-deps: {name} resolves outside the repo: {manifest}", file=sys.stderr)
    if found:
        print("Take published crates from crates.io and anything unpublished as a git "
              "dependency pinned to a full commit.", file=sys.stderr)
        return 1
    print(f"check-path-deps: ok ({len(metadata['packages'])} packages, "
          f"{len(local)} local, all inside the repo)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

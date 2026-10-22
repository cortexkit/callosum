#!/usr/bin/env bash
# This script parses workflow YAML to keep CI complete on temporary
# `train/<name>` branches, which validate proposed changes before a fast-forward
# to `master`. GitHub branch protection is not yet configured to require those
# results, so these checks prevent missing or skipped runs from looking like
# approval while that protection is being established.
#
# Each check prevents a specific workflow failure:
#
#   1. push triggers include master and train/* -- otherwise a proposed change
#      can receive no CI result before it is fast-forwarded;
#   2. no job or step `if` depends on the branch or event -- otherwise the
#      workflow may report success while skipping its actual checks;
#   3. concurrency groups include the branch -- otherwise one branch's run can
#      cancel the other branch's in-flight check;
#   4. every job has a bounded timeout -- otherwise a stuck runner can occupy
#      its slot indefinitely;
#   5. the CI test jobs cache Rust artifacts by lockfile, compiler, and OS --
#      otherwise repeated checks rebuild without a safe, versioned cache key.
#
# Conditions are READ from parsed YAML, not grepped: a folded `if: >-` puts
# the condition on the lines below the key, and a line scan returns clean on
# a workflow that has two path-dependent jobs.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - <<'EOF'
import glob, re, sys, yaml

DEFAULT_BRANCH = "master"


def check(path, doc):
    """Return (failures, examined-line) for one parsed workflow."""
    failures = []
    on = doc.get(True, doc.get("on")) or {}
    push = on.get("push") if isinstance(on, dict) else None
    branches = (push or {}).get("branches") if isinstance(push, dict) else None
    if branches is not None:
        if "train/**" not in branches:
            failures.append(f"{path}: push trigger {branches} lacks 'train/**' -- a train push would produce no check")
        if DEFAULT_BRANCH not in branches:
            failures.append(f"{path}: push trigger {branches} lacks '{DEFAULT_BRANCH}' -- the only observer of an off-train push")

    for job_name, job in (doc.get("jobs") or {}).items():
        timeout = job.get("timeout-minutes")
        if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 360:
            failures.append(
                f"{path}: job {job_name} lacks bounded timeout-minutes (must be an integer from 1 to 360)"
            )

        if job_name in ("test", "windows-test"):
            cache_steps = [
                step for step in job.get("steps") or []
                if isinstance(step, dict) and str(step.get("uses", "")).startswith("actions/cache@")
            ]
            rust_cache = any(
                re.fullmatch(r"actions/cache@[0-9a-fA-F]{40}", str(step.get("uses", "")))
                and "Cargo.lock" in str((step.get("with") or {}).get("key", ""))
                and "runner.os" in str((step.get("with") or {}).get("key", ""))
                and "steps.rustc-version.outputs.version" in str((step.get("with") or {}).get("key", ""))
                for step in cache_steps
            )
            if not rust_cache:
                failures.append(
                    f"{path}: job {job_name} lacks a SHA-pinned Cargo cache keyed on Cargo.lock, rustc version, and OS"
                )

        sites = [("job", job.get("if"))]
        sites += [(f"step '{s.get('name', s.get('uses', '?'))}'", s.get("if")) for s in job.get("steps") or []]
        for where, cond in sites:
            if cond is None:
                continue
            text = str(cond)
            if "github.ref" in text or "github.event_name" in text:
                failures.append(f"{path}: job {job_name} {where} is path-dependent: {text.strip()!r}")

    conc = doc.get("concurrency")
    group = ""
    if isinstance(conc, dict):
        group = str(conc.get("group", ""))
        if "github.ref" not in group:
            failures.append(f"{path}: concurrency group {group!r} does not key on github.ref -- a train push would cancel the in-flight {DEFAULT_BRANCH} run")
    conditions_read = sum(
        1 + len(job.get("steps") or []) for job in (doc.get("jobs") or {}).values()
    )
    return failures, (
        f"{path}: branches={branches} jobs={list((doc.get('jobs') or {}).keys())} "
        f"if-sites-read={conditions_read} concurrency.group={group!r}"
    )


# These in-memory YAML examples exercise the checker before it reads repository
# workflows. `CLEAN` is an accepted sample; each deliberately invalid sample in
# `PLANTED` breaks one rule and must be refused. This catches a checker whose
# rules stop matching and would otherwise accept every real workflow. The
# folded `if: >-` example is a condition that a line scan would miss.
CLEAN = """
on:
  push:
    branches: [master, "train/**"]
concurrency:
  group: ci-${{ github.ref }}
jobs:
  test:
    timeout-minutes: 45
    steps:
      - name: Rust toolchain
        id: rustc-version
        run: rustc --version
      - name: Cargo cache
        uses: actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830
        with:
          path: target
          key: ${{ runner.os }}-${{ hashFiles('subc-federation/Cargo.lock') }}-${{ steps.rustc-version.outputs.version }}
      - run: true
"""
# This YAML fragment is the valid cache step in the accepted sample above. The
# checker builds a second sample without it and must reject that test job.
CARGO_CACHE_STEP = """      - name: Cargo cache
        uses: actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830
        with:
          path: target
          key: ${{ runner.os }}-${{ hashFiles('subc-federation/Cargo.lock') }}-${{ steps.rustc-version.outputs.version }}
"""
CLEAN_WINDOWS = CLEAN.replace("  test:\n", "  windows-test:\n")
PLANTED = {
    "lacks 'train/**'": CLEAN.replace(', "train/**"', ""),
    f"lacks '{DEFAULT_BRANCH}'": CLEAN.replace("master, ", ""),
    "job test job is path-dependent": CLEAN.replace(
        "  test:\n", "  test:\n    if: github.ref == 'refs/heads/master'\n"
    ),
    "is path-dependent: \"github.event_name": CLEAN.replace(
        "      - run: true\n",
        "      - run: true\n        if: >-\n          github.event_name == 'push'\n",
    ),
    "does not key on github.ref": CLEAN.replace("ci-${{ github.ref }}", "ci"),
    "job test lacks bounded timeout-minutes": CLEAN.replace("    timeout-minutes: 45\n", ""),
    "job test lacks a SHA-pinned Cargo cache keyed on Cargo.lock, rustc version, and OS": CLEAN.replace(
        CARGO_CACHE_STEP, ""
    ),
    "job windows-test lacks a SHA-pinned Cargo cache keyed on Cargo.lock, rustc version, and OS": CLEAN_WINDOWS.replace(
        CARGO_CACHE_STEP, ""
    ),
}
# `mutations.yml` runs full and broad Rust mutation replays on a nightly
# schedule or manual request, not on pushes. Keep those jobs unconditional so
# a branch or event condition cannot skip a requested replay.
SCHEDULE_ONLY = """
on:
  schedule:
    - cron: "41 2 * * *"
  workflow_dispatch:
concurrency:
  group: mutations-full-and-broad-${{ github.ref }}
jobs:
  full:
    timeout-minutes: 45
    steps:
      - run: ckdev-mutate --catalogue mutations.d run --all
"""
PLANTED["job full job is path-dependent"] = SCHEDULE_ONLY.replace(
    "  full:\n", "  full:\n    if: github.ref == 'refs/heads/master'\n"
)
blind = []
for name, clean in (("planted:clean", CLEAN), ("planted:windows", CLEAN_WINDOWS), ("planted:schedule-only", SCHEDULE_ONLY)):
    clean_failures, _ = check(name, yaml.safe_load(clean))
    if clean_failures:
        blind.append(f"clean control refused: {clean_failures}")
for reason, text in PLANTED.items():
    found, _ = check("planted", yaml.safe_load(text))
    if not any(reason in f for f in found):
        blind.append(f"planted violation not caught ({reason!r}); checker reported {found}")
if blind:
    print("train preconditions FAILED: the checker's own controls failed", file=sys.stderr)
    for b in blind:
        print(f"  {b}", file=sys.stderr)
    sys.exit(1)

failures = []
# What was examined, printed on success: a parse that silently found zero
# jobs or zero conditions would otherwise print the same reassuring line as a
# healthy workflow, and a step that never ran (a matrix leg sourcing this
# script under a different shell) prints nothing at all -- the count per leg
# is what distinguishes the two.
examined = []
for path in sorted(glob.glob(".github/workflows/*.yml")):
    found, line = check(path, yaml.safe_load(open(path)))
    failures += found
    examined.append(line)

if failures:
    print("train preconditions FAILED:", file=sys.stderr)
    for f in failures:
        print(f"  {f}", file=sys.stderr)
    sys.exit(1)
if not examined:
    print("train preconditions FAILED: no workflows found under .github/workflows", file=sys.stderr)
    sys.exit(1)
for line in examined:
    print(f"train preconditions hold: {line}")
EOF

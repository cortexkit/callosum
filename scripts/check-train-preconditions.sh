#!/usr/bin/env bash
# This script parses workflow YAML to keep CI complete on temporary
# `train/<name>` branches, which validate proposed changes before a fast-forward
# to `master`. GitHub branch protection is not yet configured to require those
# results, so these checks prevent missing or skipped runs from looking like
# approval while that protection is being established.
#
# Each check prevents a specific workflow failure:
#
#   1. push triggers include master and train/*, with no `paths`,
#      `paths-ignore` or `branches-ignore` filter -- otherwise a proposed
#      change can receive no CI result before it is fast-forwarded;
#   2. no job or step `if` depends on the branch or event (github.ref,
#      head_ref, base_ref, event_name, the event payload, or their GITHUB_*
#      variables) -- otherwise the workflow may report success while skipping
#      its actual checks;
#   3. workflow and job concurrency groups include the branch -- otherwise one
#      branch's run can cancel the other branch's in-flight check;
#   4. every job has a bounded timeout -- otherwise a stuck runner can occupy
#      its slot indefinitely;
#   5. the CI test jobs cache Rust artifacts by lockfile, compiler, and OS --
#      otherwise repeated checks rebuild without a safe, versioned cache key.
#
# Conditions are READ from parsed YAML, not grepped: a folded `if: >-` puts
# the condition on the lines below the key, and a line scan returns clean on
# a workflow that has two path-dependent jobs. The parser is the one in
# scripts/lib/workflow-gates.py, which train-push.sh also uses, so both read a
# workflow the same way and neither needs PyYAML installed.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - <<'EOF'
import glob, importlib.util, re, sys

spec = importlib.util.spec_from_file_location("workflow_gates", "scripts/lib/workflow-gates.py")
workflow_gates = importlib.util.module_from_spec(spec)
spec.loader.exec_module(workflow_gates)
parse = workflow_gates.parse_workflow_text

DEFAULT_BRANCH = "master"
PUBLISH_TAG_CONDITION = "github.event_name == 'push' || inputs.rehearse_publishing"
# The release workflow never runs for a branch push. Started by hand it builds the
# packages, and a tag publishes the ones that were tested. That second half can be
# rehearsed. So these jobs, with exactly these conditions, belong to one of the two.
RELEASE_JOBS = {
    "build": "github.event_name == 'workflow_dispatch' && !inputs.rehearse_publishing",
    "tested": PUBLISH_TAG_CONDITION,
    "publish": PUBLISH_TAG_CONDITION,
}
# Anything that differs between a train push and a master push, or between
# events. `github.ref` also covers `github.ref_name` and `github.ref_type`.
PATH_DEPENDENT = re.compile(
    r"\bgithub\.(?:ref|head_ref|base_ref|event_name|event)\b"
    r"|\bGITHUB_(?:REF|REF_NAME|HEAD_REF|BASE_REF|EVENT_NAME)\b"
)


def bounded_minutes(value):
    """The parser yields scalars as text, so accept only plain decimal digits."""
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        return 1 <= int(value) <= 360
    return False


def concurrency_group(value):
    if isinstance(value, dict):
        return str(value.get("group") or "")
    return "" if value is None else str(value)


def check(path, doc):
    """Return (failures, examined-line) for one parsed workflow."""
    failures = []
    on = workflow_gates.on_section(doc) or {}
    push = on.get("push") if isinstance(on, dict) else None
    branches = (push or {}).get("branches") if isinstance(push, dict) else None
    tag_push_only = isinstance(push, dict) and set(push) == {"tags"} and workflow_gates.as_list(push["tags"])
    if branches is not None:
        if "train/**" not in branches:
            failures.append(f"{path}: push trigger {branches} lacks 'train/**' -- a train push would produce no check")
        if DEFAULT_BRANCH not in branches:
            failures.append(f"{path}: push trigger {branches} lacks '{DEFAULT_BRANCH}' -- the only observer of an off-train push")
    for key in ("paths", "paths-ignore", "branches-ignore"):
        if isinstance(push, dict) and push.get(key) is not None:
            failures.append(f"{path}: push trigger filters on {key} -- a train push it excludes would produce no check")

    for job_name, job in (doc.get("jobs") or {}).items():
        if not isinstance(job, dict):
            failures.append(f"{path}: job {job_name} is not a mapping")
            continue
        if not bounded_minutes(job.get("timeout-minutes")):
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

        steps = [s for s in job.get("steps") or [] if isinstance(s, dict)]
        sites = [("job", job.get("if"))]
        sites += [(f"step '{s.get('name', s.get('uses', '?'))}'", s.get("if")) for s in steps]
        for where, cond in sites:
            if cond is None:
                continue
            text = str(cond)
            if tag_push_only and where == "job" and text.strip() == RELEASE_JOBS.get(job_name):
                continue
            if PATH_DEPENDENT.search(text):
                failures.append(f"{path}: job {job_name} {where} is path-dependent: {text.strip()!r}")

        job_conc = job.get("concurrency")
        if job_conc is not None and "github.ref" not in concurrency_group(job_conc):
            failures.append(
                f"{path}: job {job_name} concurrency group {concurrency_group(job_conc)!r} does not key on "
                f"github.ref -- a train push would cancel the in-flight {DEFAULT_BRANCH} job"
            )

    conc = doc.get("concurrency")
    group = concurrency_group(conc)
    if conc is not None and "github.ref" not in group:
        failures.append(f"{path}: concurrency group {group!r} does not key on github.ref -- a train push would cancel the in-flight {DEFAULT_BRANCH} run")
    conditions_read = sum(
        1 + len(job.get("steps") or []) for job in (doc.get("jobs") or {}).values() if isinstance(job, dict)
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
          key: ${{ runner.os }}-${{ hashFiles('callosum/Cargo.lock') }}-${{ steps.rustc-version.outputs.version }}
      - run: true
"""
# This YAML fragment is the valid cache step in the accepted sample above. The
# checker builds a second sample without it and must reject that test job.
CARGO_CACHE_STEP = """      - name: Cargo cache
        uses: actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830
        with:
          path: target
          key: ${{ runner.os }}-${{ hashFiles('callosum/Cargo.lock') }}-${{ steps.rustc-version.outputs.version }}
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
    "push trigger filters on paths --": CLEAN.replace(
        '    branches: [master, "train/**"]\n', '    branches: [master, "train/**"]\n    paths: ["crates/**"]\n'
    ),
    "push trigger filters on paths-ignore": CLEAN.replace(
        '    branches: [master, "train/**"]\n', '    branches: [master, "train/**"]\n    paths-ignore:\n      - "docs/**"\n'
    ),
    "push trigger filters on branches-ignore": CLEAN.replace(
        '    branches: [master, "train/**"]\n', '    branches: [master, "train/**"]\n    branches-ignore: ["train/wip/**"]\n'
    ),
    "is path-dependent: \"startsWith(github.head_ref": CLEAN.replace(
        "      - run: true\n", "      - run: true\n        if: startsWith(github.head_ref, 'train/')\n"
    ),
    "is path-dependent: \"env.GITHUB_REF": CLEAN.replace(
        "      - run: true\n", "      - run: true\n        if: env.GITHUB_REF != ''\n"
    ),
    "job test concurrency group 'test' does not key on github.ref": CLEAN.replace(
        "    timeout-minutes: 45\n", "    timeout-minutes: 45\n    concurrency: test\n"
    ),
}
# A scheduled workflow has no push trigger to widen, and its trigger selects
# its tier, so only the timeout, cache and condition rules apply to it. Keep
# those jobs unconditional so a branch or event condition cannot skip a run.
SCHEDULE_ONLY = """
on:
  schedule:
    - cron: "23 6 * * *"
  workflow_dispatch:
concurrency:
  group: nightly-${{ github.ref }}
jobs:
  nightly:
    timeout-minutes: 45
    steps:
      - run: echo nightly
""".strip()
PLANTED["job nightly job is path-dependent"] = SCHEDULE_ONLY.replace(
    "  nightly:\n", "  nightly:\n    if: github.ref == 'refs/heads/master'\n"
)
RELEASE_PUBLISH_JOB = f"""
  publish:
    if: {PUBLISH_TAG_CONDITION}
    timeout-minutes: 15
    steps:
      - run: echo publish
""".lstrip("\n")
TAG_RELEASE = """
on:
  push:
    tags: ["v*"]
  workflow_dispatch:
jobs:
  build:
    if: github.event_name == 'workflow_dispatch' && !inputs.rehearse_publishing
    timeout-minutes: 15
    steps:
      - run: echo build
""" + RELEASE_PUBLISH_JOB.replace("  publish:", "  tested:") + RELEASE_PUBLISH_JOB
PLANTED["job publish job is path-dependent"] = CLEAN + RELEASE_PUBLISH_JOB
PLANTED["job build job is path-dependent"] = TAG_RELEASE.replace("'workflow_dispatch'", "'push'")
PLANTED[f"job test job is path-dependent: {PUBLISH_TAG_CONDITION!r}"] = CLEAN.replace(
    "  test:\n", f"  test:\n    if: {PUBLISH_TAG_CONDITION}\n"
)
blind = []
for name, clean in (("planted:clean", CLEAN), ("planted:windows", CLEAN_WINDOWS),
                    ("planted:schedule-only", SCHEDULE_ONLY), ("planted:tag-release", TAG_RELEASE)):
    clean_failures, _ = check(name, parse(clean))
    if clean_failures:
        blind.append(f"clean control refused: {clean_failures}")
for reason, text in PLANTED.items():
    found, _ = check("planted", parse(text))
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
    with open(path, encoding="utf-8") as handle:
        found, line = check(path, parse(handle.read()))
    failures += found
    examined.append(line)

# The mutation-proof workflow was retired along with its catalogue; a copy that
# came back would start replays of a catalogue that no longer exists.
if glob.glob(".github/workflows/mutations*.yml"):
    failures.append("a mutation-proof workflow is present; that practice was retired with its catalogue")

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

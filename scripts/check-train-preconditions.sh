#!/usr/bin/env bash
# Asserts the CI-gated train-branch preconditions on every workflow, so a
# later edit cannot silently narrow them during the indefinite hold before
# branch protection exists. Each assertion names the failure it prevents:
#
#   1. the push trigger includes train/** -- else a train push produces no
#      check at all, and once protection is on, master becomes unpushable;
#   2. no job or step `if` keys on github.ref / github.event_name -- else the
#      workflow fires on a train and its gate skips, which reads exactly like
#      a job that keeps passing;
#   3. the concurrency group keys on github.ref -- else a train push cancels
#      the in-flight default-branch run.
#
# Conditions are READ from parsed YAML, not grepped: a folded `if: >-` puts
# the condition on the lines below the key, and a line scan returns clean on
# a workflow that has two path-dependent jobs.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - <<'EOF'
import glob, sys, yaml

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


# Positive controls, run before the real workflows: a checker whose rules
# stopped matching would report every real workflow as clean. Each planted
# workflow breaks exactly one precondition and must be refused for that
# reason; the clean one must pass. The folded `if: >-` case is the one a
# line scan misses.
CLEAN = """
on:
  push:
    branches: [master, "train/**"]
concurrency:
  group: ci-${{ github.ref }}
jobs:
  test:
    steps:
      - run: true
"""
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
}
# A schedule-only workflow (mutations.yml, the nightly full and broad
# mutation replays) has no push trigger, so only the condition and concurrency
# rules apply to it. Its clean shape must pass, and a job conditioned on the
# ref must still be refused: the tier is chosen by the trigger, never by an
# `if:` that could make a train run skip work master runs.
SCHEDULE_ONLY = """
on:
  schedule:
    - cron: "41 2 * * *"
  workflow_dispatch:
concurrency:
  group: mutations-full-and-broad-${{ github.ref }}
jobs:
  full:
    steps:
      - run: ckdev-mutate run --all
"""
PLANTED["job full job is path-dependent"] = SCHEDULE_ONLY.replace(
    "  full:\n", "  full:\n    if: github.ref == 'refs/heads/master'\n"
)
blind = []
for name, clean in (("planted:clean", CLEAN), ("planted:schedule-only", SCHEDULE_ONLY)):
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

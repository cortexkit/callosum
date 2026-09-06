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
failures = []

for path in sorted(glob.glob(".github/workflows/*.yml")):
    doc = yaml.safe_load(open(path))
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
    if isinstance(conc, dict):
        group = str(conc.get("group", ""))
        if "github.ref" not in group:
            failures.append(f"{path}: concurrency group {group!r} does not key on github.ref -- a train push would cancel the in-flight {DEFAULT_BRANCH} run")

if failures:
    print("train preconditions FAILED:", file=sys.stderr)
    for f in failures:
        print(f"  {f}", file=sys.stderr)
    sys.exit(1)
print(f"train preconditions ok: {len(glob.glob('.github/workflows/*.yml'))} workflow(s) checked")
EOF

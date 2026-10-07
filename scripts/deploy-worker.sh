#!/usr/bin/env bash
# Deploy the production rendezvous worker (rdv.cortexkit.io) from master's tip,
# and refuse unless that exact commit passed CI's Workers job.
#
# Why a script: the worker suite does not run in scripts/local-gates.sh, and a
# hand-typed `wrangler deploy` after an inline chain can ship a commit whose
# worker tests never gated anything (a subshell or a trailing echo swallows the
# failure). This makes the green CI run for the deployed sha the precondition.
#
# Steps: clean tree at origin/master; CI push run for HEAD on ci.yml concluded
# success with the "Workers (ubuntu)" job success; deploy preflight; deploy;
# then the negative-smoke battery from docs/runbook.md, failing on any mismatch.
#
# --check stops after the preconditions, without deploying.
set -euo pipefail

check_only=0
[[ "${1:-}" == "--check" ]] && check_only=1

cd "$(git rev-parse --show-toplevel)"

die() { echo "deploy-worker: $*" >&2; exit 1; }

[[ -z "$(git status --porcelain)" ]] || die "working tree is not clean"
git fetch -q origin master
head=$(git rev-parse HEAD)
[[ "$head" == "$(git rev-parse origin/master)" ]] || die "HEAD $head is not origin/master"

# The push run for this sha on ci.yml (a train branch run and the master run
# test the same tree; either green run proves it).
run=$(gh run list --workflow ci.yml --commit "$head" --json databaseId,conclusion \
    --jq '[.[] | select(.conclusion == "success")][0].databaseId // empty')
[[ -n "$run" ]] || die "no successful ci.yml run for $head"
workers=$(gh run view "$run" --json jobs \
    --jq '[.jobs[] | select(.name == "Workers (ubuntu)")][0].conclusion // empty')
[[ "$workers" == "success" ]] || die "CI run $run: Workers job is '${workers:-absent}', not success"
echo "deploy-worker: $head passed CI run $run (Workers job success)"
if [[ $check_only -eq 1 ]]; then
    echo "deploy-worker: --check, not deploying"
    exit 0
fi

(cd workers/rendezvous && bun run preflight:deploy && bunx wrangler deploy)

# Negative-smoke battery: every probe must return exactly this status.
base=https://rdv.cortexkit.io
fail=0
while read -r method path want; do
    got=$(curl -s -o /dev/null -w '%{http_code}' -X "$method" "$base$path")
    if [[ "$got" == "$want" ]]; then
        echo "deploy-worker: smoke $method $path -> $got"
    else
        echo "deploy-worker: SMOKE FAILED $method $path -> $got, expected $want" >&2
        fail=1
    fi
done <<'PROBES'
GET /healthz 200
GET /v1/ws 426
POST /v1/device/enroll/challenge 401
POST /v1/device/enroll 401
POST /v1/device/rotate-token 401
POST /v1/device/epoch-push 401
GET /v1/pipe/x 401
GET /v1/debug/pipe/x 404
GET /v1/device/record 401
POST /v1/push/submit 401
PROBES
[[ $fail -eq 0 ]] || die "smoke battery failed; roll back via Cloudflare deployment history"
echo "deploy-worker: done ($head)"

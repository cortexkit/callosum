#!/usr/bin/env bash
# Run callosum's local gates for one exact commit on the build server (Linux),
# and pass only if the server attests a successful remote run of that commit's
# tree. Pair with `scripts/e2e-remote.sh` for daemon rigs on the same commit;
# the Mac only deploys while GitHub CI cannot run.
#
#   scripts/remote-gate.sh <commit>
set -euo pipefail
die() { echo "remote-gate: $*" >&2; exit 1; }
[[ $# -eq 1 ]] || die "usage: $0 <commit>"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
commit=$(git rev-parse --verify --end-of-options "$1^{commit}") || die "could not resolve commit: $1"
tree=$(git rev-parse "$commit^{tree}")

# A clean detached checkout of exactly this commit, so the build server's
# snapshot cannot pick up edits from the working checkout.
gate=${CALLOSUM_GATE_DIR:-$HOME/Work/Projects/CortexKit-scratch/callosum-remote-gate}
if [[ ! -e "$gate" ]]; then
    git worktree add --detach "$gate" "$commit" >/dev/null || die "could not create $gate"
else
    git -C "$gate" checkout --detach -q "$commit" || die "could not check out $commit in $gate"
fi
[[ -z "$(git -C "$gate" status --porcelain --untracked-files=all)" ]] || die "gate checkout $gate is dirty"

tmp=$(mktemp -d)
chmod 700 "$tmp"
trap 'rm -rf "$tmp"' EXIT

code=0
ck motor run --vcpus 8 --timeout 3600 --secret-file "$tmp/secret" --cwd "$gate" \
    -- 'CALLOSUM_IN_JOB=1 GIT_OPTIONAL_LOCKS=0 scripts/local-gates.sh' 2> >(tee "$tmp/stderr" >&2) || code=$?
# Let tee flush before reading what it captured.
sleep 1
job_id=$(grep -oE 'job_id=[0-9a-f-]{36}' "$tmp/stderr" | sort -u | sed 's/job_id=//')
[[ $(printf '%s\n' "$job_id" | grep -c .) -eq 1 ]] || die "missing or ambiguous build-server job id (run exit $code)"
if [[ $code -eq 201 ]]; then
    echo "remote-gate: outcome unknown; attaching to $job_id" >&2
    code=0
    ck motor attach "$job_id" --secret-file "$tmp/secret" || code=$?
fi
[[ $code -eq 0 ]] || die "build-server gate failed with exit $code (job $job_id)"

# The exit code alone is not enough: the server must attest that this job ran
# remotely, ended with exit 0, and built exactly this commit's tree.
ck motor attach "$job_id" --status --secret-file "$tmp/secret" > "$tmp/status" || die "could not read job status"
python3 - "$tmp/status" "$job_id" "$tree" <<'PY' || exit 1
import json, sys
path, job, tree = sys.argv[1:]
r = json.load(open(path))
t = r.get("terminal") or {}
ok = (r.get("job_id") == job and t.get("job_id") == job and r.get("state") == "terminal"
      and (t.get("outcome") or {}).get("type") == "exit" and t["outcome"].get("code") == 0
      and t.get("ran") == "remote")
if not ok:
    sys.exit("remote-gate: status does not attest a successful remote run")
if t.get("tree_hash") != tree:
    sys.exit(f"remote-gate: job built tree {t.get('tree_hash')}, expected {tree}")
PY
[[ "$(git -C "$gate" rev-parse HEAD)" == "$commit" ]] || die "gate checkout moved during the run"
echo "remote-gate: $commit passed build-server job $job_id (tree $tree)"

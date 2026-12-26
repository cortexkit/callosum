#!/usr/bin/env bash
# Run callosum's local gates for one exact commit on the build server (Linux),
# and pass only if the server attests a successful remote run of that commit's
# tree. Pair with `scripts/e2e-remote.sh` for daemon rigs on the same commit;
# the local computer only deploys while GitHub CI cannot run.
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
# snapshot cannot pick up edits from the working checkout. It must sit outside
# the repository: the build server refuses a job whose workspace is nested
# inside another workspace it serves, and that refusal would also block every
# other job submitted from this repository's checkouts while the gate runs.
gate=${CALLOSUM_GATE_DIR:-$HOME/Work/Projects/CortexKit-scratch/callosum-remote-gate}
# Compare physical paths (pwd -P), so a symlinked temp or home directory
# cannot hide a gate path that is really inside the repository.
repo_root=$(git rev-parse --show-toplevel) || die "could not find the repository root"
repo_root=$(cd "$repo_root" && pwd -P) || die "could not resolve $repo_root"
common=$(git rev-parse --git-common-dir) || die "could not find the Git directory"
common=$(cd "$common" && pwd -P) || die "could not resolve the Git directory $common"
main_root=$(dirname "$common")
gate_parent=$(mkdir -p "$(dirname "$gate")" && cd "$(dirname "$gate")" && pwd -P) || die "could not create the parent of $gate"
gate_abs="$gate_parent/$(basename "$gate")"
for root in "$repo_root" "$main_root"; do
    case "$gate_abs/" in
        "$root"/*) die "gate checkout $gate_abs is inside the repository $root; set CALLOSUM_GATE_DIR to a path outside it" ;;
    esac
done
if [[ ! -e "$gate" ]]; then
    git worktree add --detach "$gate" "$commit" >/dev/null || die "could not create $gate"
else
    git -C "$gate" checkout --detach -q "$commit" || die "could not check out $commit in $gate"
fi
[[ -z "$(git -C "$gate" status --porcelain --untracked-files=all)" ]] || die "gate checkout $gate is dirty"

tmp=$(mktemp -d)
chmod 700 "$tmp"
# Set only after the final check passes. macOS's /bin/bash 3.2 exits with status
# 0, even inside the EXIT trap, when `set -u` trips on an unbound name, so a 0
# without this flag is turned into a failure instead of a silent pass.
finished=0
on_exit() {
    local status=$?
    rm -rf "$tmp"
    if [[ $status -eq 0 && $finished -ne 1 ]]; then
        echo "remote-gate: stopped before reaching a verdict; treating it as a failure" >&2
        status=1
    fi
    exit "$status"
}
trap on_exit EXIT

source scripts/lib/motor_submit.sh

# The job runs the daemon e2e suites, which build ck-subc from the subconscious
# checkout beside this repository. The build server copies only the job's
# working directory, so that checkout must be sent along as a sibling.
sibling="${SUBCONSCIOUS_ROOT:-$(dirname "$main_root")/subconscious}"
sibling=$(cd "$sibling" && pwd -P) || die "could not find the subconscious checkout at $sibling; set SUBCONSCIOUS_ROOT"
source scripts/lib/previous_public.sh
previous=$(previous_public_checkout "$commit") || die "could not check out the last public version"

# One submission attempt. Only the job's stderr is captured, because that is
# where ck prints the job id; the job's own output could contain the same text.
# Running tee inside the pipeline means the capture is complete when the
# pipeline returns, so the file can be read at once.
gate_run_once() {
    local status
    rm -f "$tmp/secret"
    # The sibling is mounted read-only in the job, so its ck-subc builds go to a
    # target directory inside this checkout instead (as motor_submit.sh does).
    local command
    printf -v command 'CALLOSUM_IN_JOB=1 GIT_OPTIONAL_LOCKS=0 SUBCONSCIOUS_ROOT=%q CALLOSUM_PREVIOUS_ROOT=%q CALLOSUM_SUBC_TARGET_DIR="$PWD/target/subc" scripts/local-gates.sh --e2e' "$sibling" "$previous"
    {
        ck motor run --vcpus 16 --timeout 5400 --queue-wait 14400 --secret-file "$tmp/secret" --cwd "$gate" \
            --sibling "$sibling" \
            ${previous:+--sibling "$previous"} \
            -- "$command" \
            2>&1 1>&3 3>&- | tee "$tmp/stderr" >&2 3>&-
        status=${PIPESTATUS[0]}
    } 3>&1
    return "$status"
}

code=0
motor_retry_refused gate_run_once || code=$?
[[ $code -ne 200 ]] || die "the build server refused the job before it started, and kept refusing (exit 200)"
# No match must reach the check below, not end the script silently under pipefail.
job_id=$(grep -oE 'job_id=[0-9a-f-]{36}' "$tmp/stderr" | sort -u | sed 's/job_id=//' || true)
[[ -n "$job_id" && $(printf '%s\n' "$job_id" | grep -c .) -eq 1 ]] || die "missing or ambiguous build-server job id (run exit $code)"
if [[ $code -eq 201 ]]; then
    echo "remote-gate: outcome unknown; attaching to $job_id" >&2
    code=0
    motor_reattach "$job_id" "$tmp/secret" "$tmp/attach.log" || code=$?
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
finished=1

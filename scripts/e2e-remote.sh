#!/usr/bin/env bash
# Run the daemon rigs on Linux; the local machine only submits and streams logs.
set -uo pipefail
[[ $# -eq 0 ]] || { echo "usage: $0" >&2; exit 2; }
root="$(cd "$(dirname "$0")/.." && pwd)" || exit 1
cd "$root" || exit 1

# Linked worktrees may live away from subconscious; use the original checkout's
# parent to find the sibling when it is not next to this worktree.
sibling="${SUBCONSCIOUS_ROOT:-$(dirname "$root")/subconscious}"
if [[ ! -d "$sibling" && -z "${SUBCONSCIOUS_ROOT:-}" ]]; then
    common="$(git rev-parse --git-common-dir)" || exit 1
    common="$(cd "$common" && pwd)" || exit 1
    sibling="$(dirname "$(dirname "$common")")/subconscious"
fi
sibling="$(cd "$sibling" && pwd -P)" || exit 1
logs="$(mktemp -d "${TMPDIR:-/tmp}/callosum-e2e-remote.XXXXXX")" || exit 1
echo "remote submission logs and reattach secret: $logs" >&2

# Keep every suite's output: the gate summary alone only tails failed logs.
printf -v command 'export SUBCONSCIOUS_ROOT=%q CALLOSUM_SUBC_TARGET_DIR="$PWD/target/subc";
mkdir -p target || exit 1;
rustc --version; cargo --version;
scripts/e2e-gates.sh > target/e2e.log 2>&1; status=$?;
cat target/e2e.log;
logs=$(sed -n "s/^gate logs: //p" target/e2e.log);
if [[ -n "$logs" ]]; then
    for log in "$logs"/*.log; do
        printf "\\n===== %%s =====\\n" "$log"; cat "$log";
    done;
fi;
exit "$status"' "$sibling"

ck motor run --vcpus 4 --timeout 5400 --secret-file "$logs/secret" \
    --sibling "$sibling" -- "$command" 2>&1 | tee "$logs/run.log"
code=${PIPESTATUS[0]}
if [[ $code -eq 201 ]]; then
    job_id=$(grep -oE 'job_id=[0-9a-f-]{36}' "$logs/run.log" | sort -u)
    if [[ -z "$job_id" || "$job_id" == *$'\n'* ]]; then
        echo "e2e-remote: missing or ambiguous job id; see $logs/run.log" >&2
        exit 201
    fi
    job_id=${job_id#job_id=}
    while [[ $code -eq 201 ]]; do
        echo "e2e-remote: connection lost; reattaching to $job_id" >&2
        ck motor attach "$job_id" --secret-file "$logs/secret" 2>&1 | tee -a "$logs/attach.log"
        code=${PIPESTATUS[0]}
    done
fi
exit "$code"

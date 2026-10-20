#!/usr/bin/env bash
# Submit a gate from the repository root and return its terminal motor exit code.
motor_submit() (
    local name="$1" vcpus="$2" timeout="$3"
    shift 3
    local root="$PWD" sibling common logs command run code job_id

    # Linked worktrees can live away from subconscious. The common Git directory
    # still identifies the original checkout whose parent contains the sibling.
    sibling="${SUBCONSCIOUS_ROOT:-$(dirname "$root")/subconscious}"
    if [[ ! -d "$sibling" && -z "${SUBCONSCIOUS_ROOT:-}" ]]; then
        common="$(git rev-parse --git-common-dir)" || exit 1
        common="$(cd "$common" && pwd)" || exit 1
        sibling="$(dirname "$(dirname "$common")")/subconscious"
    fi
    sibling="$(cd "$sibling" && pwd -P)" || exit 1
    logs="$(mktemp -d "${TMPDIR:-/tmp}/callosum-$name.XXXXXX")" || exit 1
    echo "remote submission logs and reattach secret: $logs" >&2

    printf -v run '%q ' "$@"
    # Stream gate progress, then print the full per-suite logs, not only the
    # failed-log tails in the summary. Keep build output outside read-only siblings.
    printf -v command 'set -o pipefail;
export CALLOSUM_IN_JOB=1 GIT_OPTIONAL_LOCKS=0 SUBCONSCIOUS_ROOT=%q CALLOSUM_SUBC_TARGET_DIR="$PWD/target/subc";
mkdir -p target || exit 1;
rustc --version; cargo --version;
%s 2>&1 | tee target/%s.log; status=${PIPESTATUS[0]};
logs=$(sed -n "s/^gate logs: //p" target/%s.log);
if [[ -n "$logs" ]]; then
    for log in "$logs"/*.log; do
        [[ -f "$log" ]] || continue;
        printf "\\n===== %%s =====\\n" "$log"; cat "$log";
    done;
fi;
exit "$status"' "$sibling" "$run" "$name" "$name"

    ck motor run --vcpus "$vcpus" --timeout "$timeout" --secret-file "$logs/secret" \
        --sibling "$sibling" -- "$command" 2>&1 | tee "$logs/run.log"
    code=${PIPESTATUS[0]}
    if [[ $code -eq 201 ]]; then
        job_id=$(grep -oE 'job_id=[0-9a-f-]{36}' "$logs/run.log" | sort -u)
        if [[ -z "$job_id" || "$job_id" == *$'\n'* ]]; then
            echo "$name: missing or ambiguous job id; see $logs/run.log" >&2
            exit 201
        fi
        job_id=${job_id#job_id=}
        while [[ $code -eq 201 ]]; do
            echo "$name: connection lost; reattaching to $job_id" >&2
            ck motor attach "$job_id" --secret-file "$logs/secret" 2>&1 | tee -a "$logs/attach.log"
            code=${PIPESTATUS[0]}
        done
    fi
    exit "$code"
)

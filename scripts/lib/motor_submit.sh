#!/usr/bin/env bash
# Submit a gate from the repository root and return its terminal motor exit code.

# `ck motor run` and `ck motor attach` exit statuses (`ck motor run --help`):
# 200 means the build server refused the job before it started, so nothing ran
# and submitting again is safe. 201 means the outcome is unknown because the
# connection was lost; the job may still be running, so it is reattached and
# never submitted a second time. Every other status is the job's own result.

# Run one submission attempt (the command in "$@"). While it exits 200, wait
# CALLOSUM_MOTOR_REFUSED_DELAY_S seconds (default 15) and try again, at most 12
# times: 3 minutes of waiting at the default delay, enough to ride out a busy
# or restarting build server. Any other status is returned at once, because a
# job that ran, even one that failed, must not run again.
motor_retry_refused() {
    local code retries=0 max=12 delay="${CALLOSUM_MOTOR_REFUSED_DELAY_S:-15}"
    while :; do
        code=0
        "$@" || code=$?
        if [[ $code -ne 200 || $retries -ge $max ]]; then
            return "$code"
        fi
        retries=$((retries + 1))
        echo "build server refused the job before it started (exit 200); retry $retries of $max in ${delay}s" >&2
        sleep "$delay"
    done
}

# Reattach to a job whose outcome is unknown: motor_reattach JOB_ID SECRET LOG.
# The first attempt is immediate; later ones wait CALLOSUM_MOTOR_REATTACH_DELAY_S
# seconds (default 5), doubling up to 60. After 8 attempts that all lose the
# connection, return 201 rather than loop forever on an unreachable server.
motor_reattach() {
    local job_id="$1" secret="$2" log="$3" code=201 attempt=0 max=8
    local delay="${CALLOSUM_MOTOR_REATTACH_DELAY_S:-5}"
    while [[ $code -eq 201 && $attempt -lt $max ]]; do
        if ((attempt > 0)); then
            sleep "$delay"
            delay=$((delay * 2 > 60 ? 60 : delay * 2))
        fi
        attempt=$((attempt + 1))
        echo "connection lost; reattaching to $job_id (attempt $attempt of $max)" >&2
        ck motor attach "$job_id" --secret-file "$secret" 2>&1 | tee -a "$log"
        code=${PIPESTATUS[0]}
    done
    return "$code"
}

# CALLOSUM_SECOND_SIBLING names one more checkout that the job needs.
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
    # With full debug information, one compiler process of the tests needs almost
    # 12 GB of memory; line tables are enough for a backtrace.
    printf -v command 'set -o pipefail;
export CARGO_PROFILE_DEV_DEBUG=line-tables-only;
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

    submit_once() {
        # --secret-file must name a new file, and a refused attempt's secret
        # belongs to no job, so each attempt starts without one.
        rm -f "$logs/secret"
        # A refused job starts again at the end of the line, and a busy server
        # can need more than the default 30 minutes, so wait up to 4 hours.
        ck motor run --vcpus "$vcpus" --timeout "$timeout" --queue-wait 14400 \
            --secret-file "$logs/secret" \
            --sibling "$sibling" \
            ${CALLOSUM_SECOND_SIBLING:+--sibling "$CALLOSUM_SECOND_SIBLING"} \
            -- "$command" 2>&1 | tee "$logs/run.log"
        return "${PIPESTATUS[0]}"
    }
    code=0
    motor_retry_refused submit_once || code=$?
    if [[ $code -eq 201 ]]; then
        job_id=$(grep -oE 'job_id=[0-9a-f-]{36}' "$logs/run.log" | sort -u)
        if [[ -z "$job_id" || "$job_id" == *$'\n'* ]]; then
            echo "$name: missing or ambiguous job id; see $logs/run.log" >&2
            exit 201
        fi
        job_id=${job_id#job_id=}
        code=0
        motor_reattach "$job_id" "$logs/secret" "$logs/attach.log" || code=$?
        if [[ $code -eq 201 ]]; then
            echo "$name: still no outcome for job $job_id; reattach with: ck motor attach $job_id --secret-file $logs/secret" >&2
        fi
    fi
    exit "$code"
)

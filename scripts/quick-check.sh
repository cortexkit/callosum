#!/usr/bin/env bash
# Usage: scripts/quick-check.sh [base (default: origin/master)]
# Includes committed, staged, unstaged and untracked changes against the base.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
[[ $# -le 1 ]] || { echo "usage: $0 [base (default: origin/master)]" >&2; exit 2; }
base="${1:-origin/master}"
if [[ "${CALLOSUM_IN_JOB:-}" != 1 && "${CALLOSUM_LOCAL:-}" != 1 ]]; then
    # Snapshot Git metadata need not contain remote refs. Resolve on the submitting
    # checkout, but preserve the original arguments for the script in the job.
    base_sha=$(git rev-parse --verify --end-of-options "$base^{commit}") || exit 1
    source scripts/lib/motor_submit.sh
    motor_submit quick-check "${CALLOSUM_VCPUS:-16}" 5400 env "CALLOSUM_QUICK_BASE_SHA=$base_sha" bash scripts/quick-check.sh "$@"
    exit $?
fi
if [[ "${CALLOSUM_IN_JOB:-}" == 1 ]]; then
    base="${CALLOSUM_QUICK_BASE_SHA:-$base}"
elif [[ "${CALLOSUM_LOCAL:-}" == 1 ]]; then
    echo "LOCAL opt-in: gates normally run on Linux; use this only for macOS-only code."
fi
source scripts/lib/gates.sh
init_gates || exit 1
run_gate file-size bash scripts/check-file-size.sh || :
python3 scripts/lib/quick_check.py "$base" >"$log_dir/plan" || exit 1
run_scans &
scans_pid=$!
run_gate fmt cargo fmt --check || :
run_gate clippy cargo clippy --locked --workspace --all-targets -- -D warnings || :
# Building tests turns on fed-module's test-only features (its dev-dependencies
# enable them), so clippy and the test run can't see production code that
# calls a test-only helper. Build the shipped library and binary alone.
run_gate production-build cargo check --locked -p fed-module --lib --bins || :
index=0
e2e=false
while IFS= read -r command; do
    case "$command" in
        e2e) e2e=true ;;
        no-e2e) ;;
        *) index=$((index + 1)); echo "RUN   $command"
           run_gate "test-$index" bash -c "$command" || : ;;
    esac
done <"$log_dir/plan"
wait "$scans_pid" || { touch "$log_dir/scans.failed"; }
if "$e2e"; then
    if [[ "${CALLOSUM_IN_JOB:-}" == 1 ]]; then
        run_gate e2e bash scripts/e2e-gates.sh || :
    else
        run_gate e2e bash scripts/e2e-remote.sh || :
    fi
else
    echo "SKIP  e2e (no session, call-path, store or rig changes)"
fi
finish_gates

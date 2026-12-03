#!/usr/bin/env bash
# By default, full gates run on Linux; the local machine only submits.
# Usage: scripts/local-gates.sh [--e2e]
# --e2e includes the daemon rigs in the same job.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
[[ $# -eq 0 || ( $# -eq 1 && "$1" == --e2e ) ]] || {
    echo "usage: $0 [--e2e]" >&2; exit 2;
}
if [[ "${CALLOSUM_IN_JOB:-}" != 1 && "${CALLOSUM_LOCAL:-}" != 1 ]]; then
    source scripts/lib/motor_submit.sh
    motor_submit local-gates "${CALLOSUM_VCPUS:-16}" 5400 bash scripts/local-gates.sh "$@"
    exit $?
fi
if [[ "${CALLOSUM_IN_JOB:-}" != 1 && "${CALLOSUM_LOCAL:-}" == 1 ]]; then
    echo "LOCAL opt-in: gates normally run on Linux; use this only for macOS-only code."
fi
source scripts/lib/gates.sh
init_gates || exit 1
run_gate file-size bash scripts/check-file-size.sh || :

# Scanners do not compile Rust, so they can overlap the single cargo lane.
run_scans &
scans_pid=$!
run_gate fmt cargo fmt --check || :
run_gate clippy cargo clippy --locked --workspace --all-targets -- -D warnings || :
# Building tests turns on fed-module's test-only features (its dev-dependencies
# enable them), so clippy and the test run can't see production code that
# calls a test-only helper. Build the shipped library and binary alone.
run_gate production-build cargo check --locked -p fed-module --lib --bins || :
run_gate test cargo test --locked --workspace || :
wait "$scans_pid" || { touch "$log_dir/scans.failed"; }
if [[ "${1:-}" == --e2e ]]; then
    if [[ "${CALLOSUM_IN_JOB:-}" == 1 ]]; then
        run_gate e2e bash scripts/e2e-gates.sh || :
    else
        run_gate e2e bash scripts/e2e-remote.sh || :
    fi
fi
finish_gates

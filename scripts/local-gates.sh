#!/usr/bin/env bash
# Local pre-push gates. Exits non-zero if ANY gate fails.
#
# Why this file exists: gate chains written inline as
#   { cargo test ... | grep FAILED; echo "failures above"; ...; } && push
# print a failure and then carry on, because the group's exit status is the
# LAST command's, not the test run's. A failing suite then reads as a gate
# that passed, and only the CI run behind the train stood between it and
# master. Each gate here is checked by its own exit status.
#
# Usage: scripts/local-gates.sh [--e2e]
#   --e2e  also run the ignored two-daemon, identity-read, serving-drain, and
#          fed-wire serving and origin conformance rigs, which build and spawn
#          ck-subc from ../subconscious.
set -uo pipefail

cd "$(dirname "$0")/.."

log_dir="$(mktemp -d "${TMPDIR:-/tmp}/callosum-gates.XXXXXX")"
failed=()

run_gate() {
    local name="$1"
    shift
    local log="$log_dir/$name.log"
    if "$@" >"$log" 2>&1; then
        echo "PASS  $name"
    else
        echo "FAIL  $name (log: $log)"
        grep -aE "FAILED|panicked at|^error" "$log" | head -20 | sed 's/^/      /'
        failed+=("$name")
    fi
}

run_gate fmt cargo fmt --check
run_gate clippy cargo clippy --locked --workspace --all-targets -- -D warnings
run_gate test cargo test --locked --workspace
run_gate vendored-ids python3 test-vectors/scan-vendored-ids.py
if [[ "${1:-}" == "--e2e" ]]; then
    run_gate e2e cargo test --locked -p fed-module --test two_daemon_e2e \
        --test identity_read_e2e \
        --test fed_wire_conformance_smoke \
        --test fed_wire_conformance_refusals \
        --test fed_wire_conformance_surface \
        --test fed_wire_conformance_dedup \
        --test fed_wire_conformance_budget \
        --test fed_wire_conformance_effects_v2 \
        --test serving_drain_e2e -- --ignored
    echo "RUN   fed_wire_conformance_origin_smoke -- --ignored"
    run_gate fed_wire_conformance_origin_smoke-ignored cargo test --locked -p fed-module \
        --test fed_wire_conformance_origin_smoke -- --ignored
    echo "RUN   fed_wire_conformance_origin_14 -- --ignored"
    run_gate fed_wire_conformance_origin_14-ignored cargo test --locked -p fed-module \
        --test fed_wire_conformance_origin_14 -- --ignored
    echo "RUN   fed_wire_conformance_origin_14b -- --ignored"
    run_gate fed_wire_conformance_origin_14b-ignored cargo test --locked -p fed-module \
        --test fed_wire_conformance_origin_14b -- --ignored
    echo "RUN   fed_wire_conformance_origin_14c -- --ignored"
    run_gate fed_wire_conformance_origin_14c-ignored cargo test --locked -p fed-module \
        --test fed_wire_conformance_origin_14c -- --ignored
fi

if ((${#failed[@]})); then
    echo "gates FAILED: ${failed[*]}"
    exit 1
fi
echo "all gates passed"

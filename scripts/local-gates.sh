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

cd "$(dirname "$0")/.." || exit 1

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

run_gate path-deps python3 scripts/check-path-deps.py
run_gate cortexkit-layout bash scripts/check-cortexkit-layout.sh
run_gate audit-verifier env PYTHONDONTWRITEBYTECODE=1 python3 scripts/tests/test_verify_audit_chain.py
run_gate local-gates-script bash scripts/tests/local-gates.test.sh
run_gate deploy-local-script bash scripts/tests/deploy-local.test.sh
# Each deliberate-break row anchors on exact source text, comments included, so
# rewording a comment can orphan a row. CI checks the catalogue too; checking it
# here catches the orphan before a train spends a full CI run on it.
run_gate mutation-catalogue ckdev-mutate check
run_gate fmt cargo fmt --check
run_gate clippy cargo clippy --locked --workspace --all-targets -- -D warnings
run_gate test cargo test --locked --workspace
run_gate vendored-ids python3 test-vectors/scan-vendored-ids.py
if [[ "${1:-}" == "--e2e" ]]; then
    run_e2e() {
        cargo test --locked -p fed-module --test it -- --ignored two_daemon_e2e:: || return
        cargo test --locked -p fed-module --test identity_read_e2e -- --ignored || return
        local suite
        for suite in fed_wire_conformance_smoke fed_wire_conformance_refusals \
            fed_wire_conformance_surface fed_wire_conformance_dedup \
            fed_wire_conformance_budget fed_wire_conformance_effects_v2 serving_drain_e2e device_class rig_ports; do
            cargo test --locked -p fed-module --test it -- --ignored "${suite}::" || return
        done
    }
    run_gate e2e run_e2e
    echo "RUN   fed_wire_conformance_origin_smoke -- --ignored"
    run_gate fed_wire_conformance_origin_smoke-ignored cargo test --locked -p fed-module \
        --test it -- --ignored fed_wire_conformance_origin_smoke::
    echo "RUN   fed_wire_conformance_origin_14 -- --ignored"
    run_gate fed_wire_conformance_origin_14-ignored cargo test --locked -p fed-module \
        --test it -- --ignored fed_wire_conformance_origin_14::
    echo "RUN   fed_wire_conformance_origin_14b -- --ignored"
    run_gate fed_wire_conformance_origin_14b-ignored cargo test --locked -p fed-module \
        --test it -- --ignored fed_wire_conformance_origin_14b::
    echo "RUN   fed_wire_conformance_origin_14c -- --ignored"
    run_gate fed_wire_conformance_origin_14c-ignored cargo test --locked -p fed-module \
        --test it -- --ignored fed_wire_conformance_origin_14c::
fi

if ((${#failed[@]})); then
    echo "gates FAILED: ${failed[*]}"
    exit 1
fi
echo "all gates passed"

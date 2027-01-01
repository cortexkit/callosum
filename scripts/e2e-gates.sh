#!/usr/bin/env bash
# Linux job entrypoint; submit from the local computer with scripts/e2e-remote.sh.
# Suites run concurrently (CALLOSUM_E2E_PARALLEL, default 4): each rig binds a
# port-0 listener, keeps its directories on tmpfs, and shares only the
# process-safe daemon build cache. Submit with enough vCPUs for that many rigs.
# CALLOSUM_E2E_ONLY names the suites to run instead of all, separated by spaces.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
source scripts/lib/gates.sh
init_gates || exit 1
# Pairing operator rigs need a daemon whose Touch ID provider is scripted;
# only the test-support build of ck-subc has one. Build it where the other rigs
# build ck-subc, and hand the test its path.
subc_root="${SUBCONSCIOUS_ROOT:-$(cd .. && pwd)/subconscious}"
subc_target="${CALLOSUM_SUBC_TARGET_DIR:-$subc_root/target}"
# The tests get a copy. One suite builds the same program again with other
# features beside it, and cargo then replaces the one in the target directory
# while another suite is reading it.
export CALLOSUM_OPERATOR_TEST_DAEMON="$subc_target/operator-test/ck-subc-under-test"
build_operator_test_daemon() {
    cargo build --locked --manifest-path "$subc_root/Cargo.toml" \
        --target-dir "$subc_target" -p subc-core --features test-support --bin ck-subc-under-test &&
        mkdir -p "$subc_target/operator-test" &&
        install -m 755 "$subc_target/debug/ck-subc-under-test" "$CALLOSUM_OPERATOR_TEST_DAEMON"
}
run_gate operator-test-daemon build_operator_test_daemon || :
# The update that people get: the last public version makes the store and the settings,
# and this version goes on with them.
update_suite=()
if [[ -n "${CALLOSUM_E2E_ONLY:-}" && " $CALLOSUM_E2E_ONLY " != *" update_from_public "* ]]; then
    : # Building the last public version takes minutes, and no suite here needs it.
elif [[ -n "${CALLOSUM_PREVIOUS_ROOT:-}" ]]; then
    export CALLOSUM_PREVIOUS_PROGRAM="$PWD/target/previous/debug/ck-callosum"
    run_gate previous-program cargo build --locked --manifest-path "$CALLOSUM_PREVIOUS_ROOT/Cargo.toml" \
        --target-dir "$PWD/target/previous" -p fed-module --bin ck-callosum || :
    update_suite=(update_from_public)
else
    echo "NOT RUN: update_from_public, because CALLOSUM_PREVIOUS_ROOT names no checkout of the last public version"
fi
# The test gates keep their temporary files in RAM on Linux. The build server
# is shared, and its disk was starved in measured runs: IO pressure "full" at
# 16-27% (every task on the host stalled on IO that share of the time), and
# callosum stuck in uninterruptible disk wait for 24-27 s inside its first
# store open, the fsynced migration chain, so it never bound its listener
# within the rig's setup budget. Rig directories, their SQLite stores and logs,
# and the published ckdev binaries all live under TMPDIR, so a tmpfs TMPDIR
# takes the starved disk out of the rigs' startup. The builds above keep the
# job's own TMPDIR.
rig_tmp=""
if [[ "$(uname -s)" == Linux && -d /dev/shm && -w /dev/shm ]] &&
    [[ "$(stat -f -c %T /dev/shm 2>/dev/null)" == tmpfs ]]; then
    rig_tmp="$(mktemp -d /dev/shm/callosum-e2e.XXXXXX)" || rig_tmp=""
fi
if [[ -n "$rig_tmp" ]]; then
    trap 'rm -rf "$rig_tmp"' EXIT
    export TMPDIR="$rig_tmp"
    echo "test gates TMPDIR: $rig_tmp (tmpfs)"
fi
# Suites are independent (port-0 rigs, per-rig XDG dirs on tmpfs, a
# process-safe daemon build cache), so run them concurrently. Build the test
# binary first so the concurrent cargo invocations only take the lock briefly.
parallel="${CALLOSUM_E2E_PARALLEL:-8}"
run_gate it-build cargo test --locked -p fed-module --test it --no-run || :
running=0
asked=0
run_nonempty_suite() {
    local name="$1" status=0
    shift
    local output="$log_dir/$name.output"
    "$@" >"$output" 2>&1 || status=$?
    cat "$output" || return 1
    # A misspelled filter succeeds in cargo while exercising no daemon test.
    if grep -Eq '^running 0 tests[[:space:]]*$' "$output"; then
        echo "suite $name selected zero tests (running 0 tests)" >&2
        return 1
    fi
    return "$status"
}
spawn() {
    local name="$1"
    shift
    if [[ -n "${CALLOSUM_E2E_ONLY:-}" ]]; then
        [[ " $CALLOSUM_E2E_ONLY " == *" $name "* ]] || return 0
        asked=$((asked + 1))
    fi
    if ((running >= parallel)); then wait -n; running=$((running - 1)); fi
    ( run_gate "$name" run_nonempty_suite "$name" "$@" ) &
    running=$((running + 1))
}
spawn two-daemon cargo test --locked -p fed-module --test it -- --ignored two_daemon_e2e::
for suite in fed_wire_conformance_smoke fed_wire_conformance_refusals \
    fed_wire_conformance_surface fed_wire_conformance_dedup \
    fed_wire_conformance_budget fed_wire_conformance_effects_v2 serving_drain_e2e device_class federated_scopes \
    provider_route_binds identity_read_e2e fleet_share_relay rig_ports qr_pairing reference_leaf \
    desktop_approval fed_wire_conformance_origin_smoke fed_wire_conformance_origin_14 \
    fed_wire_conformance_origin_14b fed_wire_conformance_origin_14c share_coexistence remote_pairing introduce restart_catalog \
    first_day add_computer ${update_suite[@]+"${update_suite[@]}"}; do
    spawn "$suite" cargo test --locked -p fed-module --test it -- --ignored "${suite}::"
done
wait
if [[ -n "${CALLOSUM_E2E_ONLY:-}" ]]; then
    read -ra only <<<"$CALLOSUM_E2E_ONLY"
    if ((asked != ${#only[@]})); then
        echo "unknown suite in: $CALLOSUM_E2E_ONLY" >&2
        exit 2
    fi
    echo "only ${CALLOSUM_E2E_ONLY}: this run is no gate"
fi
finish_gates

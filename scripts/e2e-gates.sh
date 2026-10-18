#!/usr/bin/env bash
# Usage: scripts/e2e-gates.sh
# Keep one cargo lane: the rigs share a daemon build and saturate the Mac under
# load. In particular, concurrent origin files have timed out despite isolated
# ports; run each origin file separately rather than raising test concurrency.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
source scripts/lib/gates.sh
init_gates || exit 1
run_gate two-daemon cargo test --locked -p fed-module --test it -- --ignored two_daemon_e2e:: || :
run_gate identity-read cargo test --locked -p fed-module --test identity_read_e2e -- --ignored || :
for suite in fed_wire_conformance_smoke fed_wire_conformance_refusals \
    fed_wire_conformance_surface fed_wire_conformance_dedup \
    fed_wire_conformance_budget fed_wire_conformance_effects_v2 serving_drain_e2e device_class rig_ports qr_pairing \
    fed_wire_conformance_origin_smoke fed_wire_conformance_origin_14 \
    fed_wire_conformance_origin_14b fed_wire_conformance_origin_14c; do
    run_gate "$suite" cargo test --locked -p fed-module --test it -- --ignored "${suite}::" || :
done
finish_gates

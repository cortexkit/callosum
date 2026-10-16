#!/usr/bin/env bash
# Full local gates; run after deploying and observing the narrow checked change.
# Usage: scripts/local-gates.sh [--e2e]
# --e2e also builds and spawns ck-subc from ../subconscious on macOS.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
[[ $# -eq 0 || ( $# -eq 1 && "$1" == --e2e ) ]] || {
    echo "usage: $0 [--e2e]" >&2; exit 2;
}
source scripts/lib/gates.sh
init_gates || exit 1

# Scanners do not compile Rust, so they can overlap the single cargo lane.
run_scans &
scans_pid=$!
run_gate fmt cargo fmt --check || :
run_gate clippy cargo clippy --locked --workspace --all-targets -- -D warnings || :
run_gate test cargo test --locked --workspace || :
# Catalogue validation lists test names with cargo; run it after tests so those
# executables are already built instead of making a separate cold build first.
run_gate mutation-catalogue ckdev-mutate check || :
wait "$scans_pid" || { touch "$log_dir/scans.failed"; }
if [[ "${1:-}" == --e2e ]]; then
    run_gate e2e bash scripts/e2e-gates.sh || :
fi
finish_gates

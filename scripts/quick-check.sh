#!/usr/bin/env bash
# Usage: scripts/quick-check.sh [base (default: origin/master)]
# Includes committed, staged, unstaged and untracked changes against the base.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
source scripts/lib/gates.sh
init_gates || exit 1
python3 scripts/lib/quick_check.py "$@" >"$log_dir/plan" || exit 1
run_scans &
scans_pid=$!
run_gate fmt cargo fmt --check || :
run_gate clippy cargo clippy --locked --workspace --all-targets -- -D warnings || :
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
# The deliberate-break catalogue takes seconds to check, and a bad merge of it
# (mutations.toml merges by union) otherwise reaches a deploy unnoticed.
run_gate mutation-catalogue ckdev-mutate check || :
wait "$scans_pid" || { touch "$log_dir/scans.failed"; }
if "$e2e"; then
    run_gate e2e bash scripts/e2e-remote.sh || :
else
    echo "SKIP  e2e (no session, call-path, store or rig changes)"
fi
finish_gates

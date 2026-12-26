#!/usr/bin/env bash
# Shared reporting keeps a failed background scan visible to the final verdict.
init_gates() {
    log_dir="$(mktemp -d "${TMPDIR:-/tmp}/callosum-gates.XXXXXX")" || return
    echo "gate logs: $log_dir"
}

run_gate() {
    local name="$1" status=0 start=$SECONDS
    shift
    local log="$log_dir/$name.log"
    "$@" >"$log" 2>&1 || status=$?
    if ((status == 0)); then
        echo "PASS  $name ($((SECONDS - start))s)"
    else
        echo "FAIL  $name ($((SECONDS - start))s, exit $status; log: $log)"
        touch "$log_dir/$name.failed"
        # Remote gate logs are gone once the job ends, so print what explains
        # the failure: every test panic with the lines after it, then the end of
        # the log. The end is long because a failed daemon test writes the logs
        # of all its programs there, and they name the reason.
        grep -E -A8 "panicked at|^---- .* stdout ----" "$log" | head -200 >&2
        tail -c 400000 "$log" >&2
    fi
    return "$status"
}

run_scans() {
    run_gate file-size-script env PYTHONDONTWRITEBYTECODE=1 python3 scripts/tests/test_check_file_size.py || :
    run_gate path-deps python3 scripts/check-path-deps.py || :
    run_gate cortexkit-layout bash scripts/check-cortexkit-layout.sh || :
    run_gate cortexkit-layout-script env PYTHONDONTWRITEBYTECODE=1 python3 scripts/tests/test_cortexkit_layout.py || :
    run_gate audit-verifier env PYTHONDONTWRITEBYTECODE=1 python3 scripts/tests/test_verify_audit_chain.py || :
    run_gate local-gates-script bash scripts/tests/local-gates.test.sh || :
    run_gate quick-check-script env PYTHONDONTWRITEBYTECODE=1 python3 scripts/tests/test_quick_check.py || :
    run_gate e2e-remote-script env PYTHONDONTWRITEBYTECODE=1 python3 scripts/tests/test_e2e_remote.py || :
    run_gate motor-submit-script env PYTHONDONTWRITEBYTECODE=1 python3 scripts/tests/test_motor_submit.py || :
    run_gate workflow-gates-script env PYTHONDONTWRITEBYTECODE=1 python3 scripts/tests/test_workflow_gates.py || :
    run_gate train-preconditions bash scripts/check-train-preconditions.sh || :
    run_gate deploy-local-script bash scripts/tests/deploy-local.test.sh || :
    run_gate release-script env PYTHONDONTWRITEBYTECODE=1 python3 scripts/tests/test_release.py || :
    run_gate windows-import-script env PYTHONDONTWRITEBYTECODE=1 python3 scripts/tests/test_check_windows_imports.py || :
    run_gate vendored-ids python3 test-vectors/scan-vendored-ids.py || :
}

finish_gates() {
    local marker failed=()
    for marker in "$log_dir"/*.failed; do
        [[ -e "$marker" ]] || continue
        marker="${marker##*/}"
        failed+=("${marker%.failed}")
    done
    if ((${#failed[@]})); then
        echo "gates FAILED: ${failed[*]}"
        return 1
    fi
    echo "all gates passed"
}

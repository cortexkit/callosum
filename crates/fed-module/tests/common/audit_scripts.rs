use std::path::Path;
use std::process::Command;

fn run_script(program: &str, path: &str, args: &[&str]) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = Command::new(program)
        .current_dir(root)
        .arg(path)
        .args(args)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .expect("run script regression");
    assert!(
        output.status.success(),
        "script regression failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn audit_verifier_boundary_regressions() {
    let python = if cfg!(windows) { "python" } else { "python3" };
    run_script(python, "scripts/tests/test_verify_audit_chain.py", &[]);
}

#[test]
fn windows_import_gate_regressions() {
    let python = if cfg!(windows) { "python" } else { "python3" };
    run_script(python, "scripts/tests/test_check_windows_imports.py", &[]);
}

// This deployment harness mocks macOS signing and uses POSIX chmod/symlinks;
// it verifies the Unix deployment script, not a Windows installation path.
#[cfg(unix)]
#[test]
fn deploy_local_security_regressions() {
    run_script("bash", "scripts/tests/deploy-local.test.sh", &[]);
}

// The gate-driver fixture uses POSIX shell tools and executable mode bits.
// Native Windows CI invokes Cargo directly rather than this Unix entry point.
#[cfg(unix)]
#[test]
fn local_gates_failed_cd_runs_no_checks() {
    run_script("bash", "scripts/tests/local-gates.test.sh", &[]);
}

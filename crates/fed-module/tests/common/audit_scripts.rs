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
        .expect("run audit script regression");
    assert!(
        output.status.success(),
        "script regression failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn audit_verifier_boundary_regressions() {
    run_script("python3", "scripts/tests/test_verify_audit_chain.py", &[]);
}

#[test]
fn deploy_local_security_regressions() {
    run_script("bash", "scripts/tests/deploy-local.test.sh", &[]);
}

#[test]
fn local_gates_failed_cd_runs_no_checks() {
    run_script("bash", "scripts/tests/local-gates.test.sh", &[]);
}

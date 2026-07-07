use std::path::{Path, PathBuf};
use std::process::Command;

use fed_core::identity::DeviceKeypair;
use fed_core::profile::Profile;

fn fed_cli() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_fed-cli"))
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fed-cli-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn fed_cli_pairs_and_gates_exposure_end_to_end() {
    let temp = TempDir::new("pair");
    let a_key = temp.path.join("a.key");
    let b_key = temp.path.join("b.key");
    let a_profile = temp.path.join("a-profile.json");
    let b_profile = temp.path.join("b-profile.json");

    let (a_pub, a_fp) = keygen(&a_key);
    let (b_pub, _b_fp) = keygen(&b_key);

    assert_eq!(fingerprint(&a_key), a_fp);

    run_ok(&[
        "add-peer",
        a_profile.to_str().unwrap(),
        "--device-key",
        a_key.to_str().unwrap(),
        "--name",
        "box-b",
        "--pubkey",
        &b_pub,
    ]);
    run_ok(&[
        "add-peer",
        b_profile.to_str().unwrap(),
        "--device-key",
        b_key.to_str().unwrap(),
        "--name",
        "box-a",
        "--pubkey",
        &a_pub,
        "--address",
        "127.0.0.1:7841",
    ]);

    assert_eq!(fingerprint(&a_profile), a_fp);

    let code_a = stdout(&[
        "verify-code",
        a_profile.to_str().unwrap(),
        "--peer",
        "box-b",
    ]);
    let code_b = stdout(&[
        "verify-code",
        b_profile.to_str().unwrap(),
        "--peer",
        "box-a",
    ]);
    assert_eq!(code_a, code_b);

    let refused = run(&[
        "expose",
        "add",
        a_profile.to_str().unwrap(),
        "--peer",
        "box-b",
        "--module",
        "stub",
        "--tool",
        "stub_echo",
    ]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("unverified"));

    let confirm_a = stdout(&[
        "verify-code",
        a_profile.to_str().unwrap(),
        "--peer",
        "box-b",
        "--confirm",
    ]);
    let confirm_b = stdout(&[
        "verify-code",
        b_profile.to_str().unwrap(),
        "--peer",
        "box-a",
        "--confirm",
    ]);
    assert_eq!(confirm_a, code_a);
    assert_eq!(confirm_b, code_b);

    run_ok(&[
        "expose",
        "add",
        a_profile.to_str().unwrap(),
        "--peer",
        "box-b",
        "--module",
        "stub",
        "--tool",
        "stub_echo",
    ]);
    run_ok(&[
        "expose",
        "add",
        b_profile.to_str().unwrap(),
        "--peer",
        "box-a",
        "--module",
        "stub",
        "--tool",
        "stub_echo",
    ]);

    let a_profile = load_profile(&a_profile);
    let a_peer = &a_profile.peers[0];
    assert!(a_peer.verified);
    assert!(a_peer.exposes_tool("stub", "stub_echo"));

    let b_profile = load_profile(&b_profile);
    let b_peer = &b_profile.peers[0];
    assert!(b_peer.verified);
    assert!(b_peer.exposes_tool("stub", "stub_echo"));
}

#[test]
fn fed_cli_key_upgrade_preserves_x25519_identity() {
    let temp = TempDir::new("key-upgrade");
    let key = temp.path.join("device.key");
    let (public_before, fingerprint_before) = keygen(&key);

    let mut doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&key).unwrap()).unwrap();
    doc.as_object_mut().unwrap().remove("ed25519_private_hex");
    std::fs::write(&key, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let output = run_ok(&["key", "upgrade", key.to_str().unwrap()]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains(&format!("public_key_hex: {public_before}")));
    assert!(stdout.contains(&format!("fingerprint:    {fingerprint_before}")));
    assert!(stdout.contains("ed25519_public_key_hex:"));

    let upgraded = DeviceKeypair::load(&key).unwrap();
    assert_eq!(upgraded.public().to_hex(), public_before);
    assert!(upgraded.has_cloud_signing_key());
}

#[test]
fn fed_cli_verify_code_detects_swapped_keys() {
    let temp = TempDir::new("mitm");
    let a_key = temp.path.join("a.key");
    let b_key = temp.path.join("b.key");
    let c_key = temp.path.join("c.key");
    let a_profile = temp.path.join("a-profile.json");
    let b_profile = temp.path.join("b-profile.json");

    let (a_pub, _) = keygen(&a_key);
    let (b_pub, _) = keygen(&b_key);
    let (c_pub, _) = keygen(&c_key);

    run_ok(&[
        "add-peer",
        a_profile.to_str().unwrap(),
        "--device-key",
        a_key.to_str().unwrap(),
        "--name",
        "box-b",
        "--pubkey",
        &c_pub,
    ]);
    run_ok(&[
        "add-peer",
        b_profile.to_str().unwrap(),
        "--device-key",
        b_key.to_str().unwrap(),
        "--name",
        "box-a",
        "--pubkey",
        &a_pub,
        "--address",
        "127.0.0.1:7841",
    ]);

    let code_a = stdout(&[
        "verify-code",
        a_profile.to_str().unwrap(),
        "--peer",
        "box-b",
    ]);
    let code_b = stdout(&[
        "verify-code",
        b_profile.to_str().unwrap(),
        "--peer",
        "box-a",
    ]);
    assert_ne!(code_a, code_b);
    assert_ne!(a_pub, b_pub);
}

fn keygen(path: &Path) -> (String, String) {
    let output = run_ok(&["keygen", path.to_str().unwrap()]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let mut public_key = None;
    let mut fingerprint = None;
    for line in stdout.lines() {
        if let Some(value) = line.strip_prefix("public_key_hex: ") {
            public_key = Some(value.to_string());
        }
        if let Some(value) = line.strip_prefix("fingerprint:    ") {
            fingerprint = Some(value.to_string());
        }
    }
    (public_key.unwrap(), fingerprint.unwrap())
}

fn fingerprint(path: &Path) -> String {
    stdout(&["fingerprint", path.to_str().unwrap()])
}

fn load_profile(path: &Path) -> Profile {
    let raw = std::fs::read_to_string(path).unwrap();
    let own_public_key = DeviceKeypair::load(path.with_extension("key").as_path())
        .ok()
        .map(|kp| kp.public())
        .unwrap_or_else(|| {
            let doc: serde_json::Value = serde_json::from_str(&raw).unwrap();
            let key_path = PathBuf::from(doc["device_key_path"].as_str().unwrap());
            DeviceKeypair::load(&key_path).unwrap().public()
        });
    Profile::parse(&raw, own_public_key).unwrap()
}

fn stdout(args: &[&str]) -> String {
    String::from_utf8(run_ok(args).stdout)
        .unwrap()
        .trim()
        .to_string()
}

fn run_ok(args: &[&str]) -> std::process::Output {
    let output = run(args);
    assert!(
        output.status.success(),
        "command {:?} failed\nstdout:\n{}\nstderr:\n{}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(fed_cli()).args(args).output().unwrap()
}

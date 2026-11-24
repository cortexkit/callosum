//! A key upgrade that loses a race to another upgrade of the same file.

use super::*;

/// Stands in for a second `key upgrade` whose rename lands right after this
/// one's: the file keeps its X25519 identity but now carries a different
/// signing key than the run under test generated.
fn replace_signing_key_on_disk(path: &Path) {
    let mut file: KeyFile = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    file.ed25519_private_hex = Some(CloudSigningKeypair::generate().private_key_hex().into());
    // `fs::write` truncates the existing file and keeps its 0600 mode.
    fs::write(path, serde_json::to_string_pretty(&file).unwrap()).unwrap();
}

fn legacy_key_file(tag: &str) -> (std::path::PathBuf, DeviceKeypair) {
    let dir = std::env::temp_dir().join(format!(
        "fed-upgrade-race-{tag}-{}-{}",
        std::process::id(),
        random::<u64>()
    ));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("device.key");
    let kp = DeviceKeypair::generate().unwrap();
    let legacy = KeyFile {
        private_key_hex: hex::encode(kp.private_bytes()).into(),
        public_key_hex: kp.public().to_hex(),
        ed25519_private_hex: None,
    };
    write_new_key_file(&path, &legacy).unwrap();
    (path, kp)
}

struct UpgradeHookReset;

impl Drop for UpgradeHookReset {
    fn drop(&mut self) {
        KEY_UPGRADE_PUBLISHED_HOOK.with(|hook| hook.set(None));
    }
}

#[test]
fn an_upgrade_whose_signing_key_was_replaced_on_disk_fails() {
    let (path, kp) = legacy_key_file("lost");
    let _reset = UpgradeHookReset;
    KEY_UPGRADE_PUBLISHED_HOOK.with(|hook| hook.set(Some(replace_signing_key_on_disk)));

    let error = DeviceKeypair::upgrade_with_signing_key(&path)
        .expect_err("a signing key that is no longer on disk must not be returned");
    assert!(
        matches!(&error, IdentityError::KeyFileIo(message) if message.contains("another key upgrade")),
        "unexpected error: {error}"
    );

    // Running the upgrade again adopts the key that won, unchanged.
    KEY_UPGRADE_PUBLISHED_HOOK.with(|hook| hook.set(None));
    let on_disk = DeviceKeypair::load(&path).unwrap();
    let again = DeviceKeypair::upgrade_with_signing_key(&path).unwrap();
    assert_eq!(again.public(), kp.public());
    assert_eq!(
        again.cloud_signing_public_hex(),
        on_disk.cloud_signing_public_hex()
    );
    fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn an_uncontended_upgrade_returns_the_key_it_wrote() {
    let (path, kp) = legacy_key_file("alone");
    let upgraded = DeviceKeypair::upgrade_with_signing_key(&path).unwrap();
    let on_disk = DeviceKeypair::load(&path).unwrap();
    assert_eq!(upgraded.public(), kp.public());
    assert!(upgraded.has_cloud_signing_key());
    assert_eq!(
        upgraded.cloud_signing_public_hex(),
        on_disk.cloud_signing_public_hex()
    );
    fs::remove_dir_all(path.parent().unwrap()).ok();
}

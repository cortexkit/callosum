use super::*;
use std::fs;

#[test]
fn failed_credential_write_removes_every_staging_file() {
    let root = std::env::temp_dir().join(format!(
        "credential-cleanup-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    fs::create_dir(&root).unwrap();
    let credential = RendezvousCredential {
        device_token: "bearer-secret".into(),
        account_signing_key: AccountSigningKeyPin {
            key_id: "key".into(),
            ed25519_pubkey_hex: "ab".repeat(32),
        },
        device_joined: Vec::new(),
        acked_device_fingerprints: Vec::new(),
        tombstones: Vec::new(),
    };
    let refused = write_credential_locked_with(&root.join("credential.json"), &credential, |_| {
        Err("protection denied".into())
    });
    assert_eq!(refused.unwrap_err(), "protection denied");
    assert_eq!(
        fs::read_dir(&root).unwrap().count(),
        0,
        "a failed credential write must remove every staging file"
    );

    let blocked = root.join("blocked.json");
    fs::create_dir_all(blocked.join("occupied")).unwrap();
    assert!(write_credential_locked_with(&blocked, &credential, |_| Ok(())).is_err());
    let names: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(
        names,
        [std::ffi::OsString::from("blocked.json")],
        "a failed credential publication must remove every staging file holding bearer bytes"
    );
    fs::remove_dir_all(root).unwrap();
}

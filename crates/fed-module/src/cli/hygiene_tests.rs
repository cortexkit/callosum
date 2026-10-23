use super::*;
use crate::store::FedStore;
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::rdv::{DecimalString, LocalTombstoneRecord};

fn temp_root(label: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("fed-cli-{label}-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&root).unwrap();
    root
}

fn args(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}

fn open_store(path: &Path) -> FedStore {
    FedStore::open(&StorageDescriptor {
        module_id: "fed-cli-hygiene".into(),
        storage_namespace: "fed-cli-hygiene".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    })
    .unwrap()
}

/// A missing store is reported, and the check leaves nothing behind at that
/// path: a mistyped `--store` must not become an empty database file.
#[test]
fn roster_check_does_not_create_a_missing_store() {
    let root = temp_root("roster-missing");
    let path = root.join("store.db");
    let error = ensure_roster_readable(&path).unwrap_err();
    assert!(
        !path.exists(),
        "checking the roster created a database at the missing store path"
    );
    assert!(
        error.message.contains("does not exist"),
        "{}",
        error.message
    );
    fs::remove_dir_all(root).unwrap();
}

/// The typed-code confirmation compares codes the way the registry pairing
/// flow does: spacing and dashes between the digit groups do not matter, but
/// the digits do.
#[test]
fn pair_confirmation_ignores_spacing_and_dashes_in_the_typed_code() {
    let root = temp_root("pair-normalized");
    let local_key = root.join("local.key");
    keygen(&local_key).unwrap();
    let profile = root.join("profile.json");
    let store_path = root.join("store.db");
    drop(open_store(&store_path));
    let profile_text = profile.to_str().unwrap();
    let store_text = store_path.to_str().unwrap();
    let mut peers = Vec::new();
    for name in ["joined", "dashed", "wrong"] {
        let key = DeviceKeypair::generate().unwrap().public();
        run(args(&[
            "add-peer",
            profile_text,
            "--device-key",
            local_key.to_str().unwrap(),
            "--name",
            name,
            "--pubkey",
            &key.to_hex(),
        ]))
        .unwrap();
        peers.push((name, key));
    }
    let own = load_profile(&profile).unwrap().own_public_key;
    let local_id = read_local_machine_id();

    for (name, key) in peers {
        let open = [
            "pair",
            profile_text,
            "--peer",
            name,
            "--class",
            "sim",
            "--window",
            "600",
            "--store",
            store_text,
        ];
        run(args(&open)).unwrap();
        let printed = pairing_code(own, local_id.as_ref(), key, None);
        assert!(
            printed.contains(' '),
            "code is printed in groups: {printed}"
        );
        let typed = match name {
            "joined" => printed.replace(' ', ""),
            "dashed" => printed.replace(' ', "-"),
            // Same layout, one digit changed: still a mismatch.
            _ => {
                let last = printed.chars().last().unwrap();
                let swapped = if last == '0' { '1' } else { '0' };
                format!("{}{swapped}", &printed[..printed.len() - 1])
            }
        };
        let mut confirm = open.to_vec();
        confirm.extend(["--confirm-code", typed.as_str()]);
        let result = run(args(&confirm));
        if name == "wrong" {
            let error = result.unwrap_err();
            assert_eq!(error.exit_code, EXIT_UNVERIFIED, "{}", error.message);
            assert!(error.message.contains("mismatch"), "{}", error.message);
        } else {
            result.unwrap_or_else(|error| {
                panic!("{name} code {typed:?} was refused: {}", error.message)
            });
            assert!(
                roster_cli_effective_verified(&store_path, &key.to_hex()).unwrap(),
                "{name} confirmation did not verify the peer"
            );
        }
    }
    fs::remove_dir_all(root).unwrap();
}

/// A profile kept behind a symbolic link (a dotfiles checkout, say) stays a
/// link after an edit, and the edit lands in the file the link points to.
#[cfg(unix)]
#[test]
fn atomic_replace_writes_through_a_symbolic_link() {
    let root = temp_root("atomic-symlink");
    let real_dir = root.join("dotfiles");
    fs::create_dir_all(&real_dir).unwrap();
    let real = real_dir.join("profile.json");
    fs::write(&real, b"old\n").unwrap();
    // A relative target, resolved against the link's own directory.
    let link = root.join("profile.json");
    std::os::unix::fs::symlink("dotfiles/profile.json", &link).unwrap();
    // A link to the link, so the chain is followed to its end.
    let outer = root.join("outer.json");
    std::os::unix::fs::symlink(&link, &outer).unwrap();

    atomic_replace(&outer, b"new\n").unwrap();

    assert!(fs::symlink_metadata(&outer)
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the edit replaced the symbolic link with a regular file"
    );
    assert_eq!(fs::read(&real).unwrap(), b"new\n");
    fs::remove_dir_all(root).unwrap();
}

/// The trust export replaces the output file rather than rewriting it in
/// place, so a reader holding the earlier export (here, a hard link to it)
/// never sees a half-written document.
#[cfg(unix)]
#[test]
fn trust_export_replaces_the_output_file_instead_of_truncating_it() {
    let root = temp_root("trust-export");
    let output = root.join("trust.json");
    fs::write(&output, b"earlier export\n").unwrap();
    let earlier = root.join("earlier.json");
    fs::hard_link(&output, &earlier).unwrap();

    write_trust_export(&output, b"new export\n").unwrap();

    assert_eq!(fs::read(&output).unwrap(), b"new export\n");
    assert_eq!(
        fs::read(&earlier).unwrap(),
        b"earlier export\n",
        "the export rewrote the earlier file in place"
    );
    fs::remove_dir_all(root).unwrap();
}

fn tombstone() -> LocalTombstoneRecord {
    LocalTombstoneRecord {
        x25519_pubkey_hex: "22".repeat(32),
        enrollment_id: "removed".into(),
        generation: DecimalString::from(1),
        supersession_generation: None,
        issued_at_ms: DecimalString::from(2),
    }
}

/// Signing in again replaces the token and the account-key pin and keeps
/// the lists the credential already carried, above all its tombstones, which
/// the daemon replays into its store at startup.
#[test]
fn login_keeps_the_lists_of_an_existing_credential() {
    let root = temp_root("login-merge");
    let path = root.join("credential.json");
    write_credential(
        &path,
        &RendezvousCredential {
            device_token: "old-token".into(),
            account_signing_key: AccountSigningKeyPin {
                key_id: "old-key".into(),
                ed25519_pubkey_hex: "aa".repeat(32),
            },
            device_joined: vec![DeviceJoinedNotice {
                fingerprint: "joined".into(),
                x25519_pubkey_hex: "11".repeat(32),
                name: "peer".into(),
                platform: "mac".into(),
                issued_at_ms: DecimalString::from(1),
            }],
            acked_device_fingerprints: vec!["acked".into()],
            tombstones: vec![tombstone()],
        },
    )
    .unwrap();

    let new_pubkey = "bb".repeat(32);
    run(args(&[
        "login",
        path.to_str().unwrap(),
        "--token",
        "new-token",
        "--account-key-id",
        "new-key",
        "--account-key-pubkey",
        &new_pubkey,
    ]))
    .unwrap();

    let current = crate::rdv_control::load_credential(&path).unwrap();
    assert_eq!(current.device_token, "new-token");
    assert_eq!(current.account_signing_key.key_id, "new-key");
    assert_eq!(current.account_signing_key.ed25519_pubkey_hex, new_pubkey);
    assert_eq!(
        current
            .tombstones
            .iter()
            .map(|record| record.x25519_pubkey_hex.clone())
            .collect::<Vec<_>>(),
        vec![tombstone().x25519_pubkey_hex],
        "signing in again dropped the credential's tombstones"
    );
    assert_eq!(current.device_joined.len(), 1);
    assert_eq!(current.acked_device_fingerprints, vec!["acked".to_string()]);
    fs::remove_dir_all(root).unwrap();
}

/// With no credential yet, or one that cannot be read, signing in writes a
/// fresh credential as before.
#[test]
fn login_writes_a_fresh_credential_when_none_is_readable() {
    let root = temp_root("login-fresh");
    let path = root.join("credential.json");
    for _ in 0..2 {
        run(args(&[
            "login",
            path.to_str().unwrap(),
            "--token",
            "token",
            "--account-key-id",
            "key",
            "--account-key-pubkey",
            &"cc".repeat(32),
        ]))
        .unwrap();
        let current = crate::rdv_control::load_credential(&path).unwrap();
        assert_eq!(current.device_token, "token");
        assert!(current.tombstones.is_empty());
        // The legacy plain-token form that `login` exists to repair.
        fs::write(&path, "legacy-token\n").unwrap();
    }
    fs::remove_dir_all(root).unwrap();
}

/// `ack` is the subcommand wherever it stands among the flags, and a stray
/// word that does not match an older release's shape gets the usage line.
#[test]
fn devices_reads_the_subcommand_after_flags_and_reports_real_usage() {
    let root = temp_root("devices-usage");
    let store = root.join("store.db");
    drop(open_store(&store));
    let store_text = store.to_str().unwrap();

    // Flag first, then `ack`: an ack request, not a stray credential path.
    let error = run(args(&[
        "devices", "--store", store_text, "ack", "a", "b", "c",
    ]))
    .unwrap_err();
    assert!(
        error.message.starts_with("usage: ck callosum devices"),
        "{}",
        error.message
    );
    run(args(&[
        "devices",
        "--store",
        store_text,
        "ack",
        "fingerprint",
    ]))
    .unwrap_or_else(|error| panic!("an ack after --store was refused: {}", error.message));

    for words in [
        vec!["devices", "one", "two", "--store", store_text],
        vec!["devices", "ack", "--store", store_text],
    ] {
        let error = run(args(&words)).unwrap_err();
        assert!(
            error.message.starts_with("usage: ck callosum devices"),
            "a stray word must get the usage line: {words:?}: {}",
            error.message
        );
    }
    // The two legacy shapes still point at the replacement flag.
    for words in [
        vec!["devices", "credential.json", "--store", store_text],
        vec![
            "devices",
            "ack",
            "credential.json",
            "fingerprint",
            "--store",
            store_text,
        ],
    ] {
        let error = run(args(&words)).unwrap_err();
        assert!(
            error
                .message
                .contains("devices no longer accepts a credential path"),
            "{words:?}: {}",
            error.message
        );
    }
    fs::remove_dir_all(root).unwrap();
}

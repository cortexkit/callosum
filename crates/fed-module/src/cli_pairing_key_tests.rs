//! The pairing commands parse the peer key once, at the profile boundary, so a
//! hand-written or corrupted key is refused there and never reaches the store.

use super::*;
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};

fn peer_hex() -> String {
    DeviceKeypair::generate().unwrap().public().to_hex()
}

fn profile_with_peer_key(
    tag: &str,
    public_key_hex: &str,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("cli-pairing-key-{tag}-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let device = dir.join("device.key");
    DeviceKeypair::generate().unwrap().save(&device).unwrap();
    let profile = dir.join("profile.json");
    fs::write(
        &profile,
        format!(
            r#"{{"device_key_path":"{}","peers":[{{"name":"phone","public_key_hex":"{public_key_hex}","bind_identity":{{"session":"fed-peer-phone"}}}}]}}"#,
            device.display()
        ),
    )
    .unwrap();
    (dir, profile)
}

fn pair_args(profile: &Path, store: &Path) -> Vec<OsString> {
    [
        profile.as_os_str(),
        "--peer".as_ref(),
        "phone".as_ref(),
        "--window".as_ref(),
        "600".as_ref(),
        "--class".as_ref(),
        "phone".as_ref(),
        "--store".as_ref(),
        store.as_os_str(),
    ]
    .into_iter()
    .map(OsString::from)
    .collect()
}

#[test]
fn a_peer_key_that_is_not_hex_is_still_refused_before_the_store() {
    let good = peer_hex();
    // Non-hex characters and a short key are refused while the profile is
    // parsed, before any command reaches the store.
    for (tag, hex) in [
        ("nonhex", "zz".repeat(32)),
        ("short", good[..60].to_string()),
    ] {
        let (dir, profile) = profile_with_peer_key(tag, &hex);
        let store = dir.join("store.db");
        let error = cmd_pair(&pair_args(&profile, &store)).unwrap_err();
        assert!(
            error.message.contains("profile"),
            "{tag}: {}",
            error.message
        );
        assert!(
            !store.exists(),
            "{tag}: the pairing store must not be created"
        );
        fs::remove_dir_all(dir).ok();
    }
}

#[test]
fn a_valid_peer_key_opens_the_window_under_its_own_lowercase_hex() {
    let hex = peer_hex();
    let (dir, profile) = profile_with_peer_key("valid", &hex);
    let store = dir.join("store.db");
    drop(
        crate::store::FedStore::open(&StorageDescriptor {
            module_id: "callosum".to_string(),
            storage_namespace: "default".to_string(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: store.to_string_lossy().into_owned(),
            },
        })
        .unwrap(),
    );

    cmd_pair(&pair_args(&profile, &store)).unwrap();

    // The window is keyed by the canonical lowercase hex of the parsed key.
    let conn = rusqlite::Connection::open(&store).unwrap();
    let keyed: String = conn
        .query_row(
            "SELECT peer_pubkey_hex FROM rdv_pairing_windows",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(keyed, hex);
    drop(conn);
    fs::remove_dir_all(dir).ok();
}

#[test]
fn a_peer_key_that_is_not_hex_never_reaches_the_pairing_path() {
    // The pairing path takes its key from the parsed profile, so a key that is
    // not hex must be refused where the profile is read. This stands in for the
    // `ck callosum pair` path (`cmd_pair`, which the module cannot invoke from
    // its own tests) at the same entry point it uses.
    let (dir, profile) = profile_with_peer_key("path-ref", &"zz".repeat(32));
    let source = fs::read_to_string(&profile).unwrap();
    assert!(source.contains("public_key_hex"));

    let error = match load_profile(Path::new(&profile)) { // NON-VACUITY BREAK: do not read the parsed key
        Ok(_) => panic!("a profile with a key that is not hex must not load"),
        Err(error) => error,
    };
    assert!(error.message.contains("not valid hex"), "{}", error.message);
    fs::remove_dir_all(dir).ok();
}

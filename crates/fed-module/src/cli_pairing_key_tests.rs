//! The pairing commands parse the peer key once, at the profile boundary, so a
//! hand-written or corrupted key never reaches a pairing-store write. The
//! computer's own public identity must already be present in the store.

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
        serde_json::json!({
            "device_key_path": device,
            "peers": [{
                "name": "phone",
                "public_key_hex": public_key_hex,
                "bind_identity": {"session": "fed-peer-phone"}
            }]
        })
        .to_string(),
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

fn record_identity(store: &Path, profile: &Path) {
    let identity = DeviceKeypair::load(&profile.parent().unwrap().join("device.key")).unwrap();
    let database = crate::store::FedStore::open(&StorageDescriptor {
        module_id: "callosum".into(),
        storage_namespace: "default".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: store.to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    database
        .record_public_key(identity.public(), identity.cloud_signing_public_hex())
        .unwrap();
}

#[test]
fn a_nonhex_peer_key_cannot_create_a_store_or_open_a_pairing_window() {
    let good = peer_hex();
    for (tag, hex) in [
        ("nonhex", "zz".repeat(32)),
        ("short", good[..60].to_string()),
    ] {
        let (dir, profile) = profile_with_peer_key(tag, &hex);
        let store = dir.join("store.db");
        let error = cmd_pair(&pair_args(&profile, &store)).unwrap_err();
        assert!(
            error.message.contains("public identity"),
            "{tag}: {}",
            error.message
        );
        assert!(
            !store.exists(),
            "a public identity lookup must not create the pairing store"
        );
        record_identity(&store, &profile);
        fs::remove_file(dir.join("device.key")).unwrap();
        let error = cmd_pair(&pair_args(&profile, &store)).unwrap_err();
        assert!(
            error.message.contains("profile"),
            "{tag}: {}",
            error.message
        );
        let conn = rusqlite::Connection::open(&store).unwrap();
        let windows: i64 = conn
            .query_row("SELECT COUNT(*) FROM rdv_pairing_windows", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(windows, 0, "a malformed peer must never obtain a window");
        drop(conn);
        fs::remove_dir_all(dir).ok();
    }
}

#[test]
fn a_valid_peer_key_opens_the_window_under_its_own_lowercase_hex() {
    let hex = peer_hex();
    let (dir, profile) = profile_with_peer_key("valid", &hex);
    let store = dir.join("store.db");
    record_identity(&store, &profile);
    fs::remove_file(dir.join("device.key")).unwrap();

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

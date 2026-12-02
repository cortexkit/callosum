use super::*;

fn key(byte: u8) -> [u8; 65] {
    let mut key = [byte; 65];
    key[0] = 0x04;
    key
}

fn pair_phone(path: &Path, phone: PublicKey) {
    rdv_cli_begin_pairing_ceremony_for_machine(path, phone, now_unix_ms() + 30_000, None).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(path, phone, None, "phone").unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
}

fn current_pairing(store: &FedStore, phone: PublicKey) -> String {
    let state = store.paired_device_snapshot(phone).unwrap().unwrap();
    pairing_id(store.incarnation(), state.ceremony_counter)
}

#[test]
fn registration_is_per_pairing_and_reports_what_changed() {
    let dir = temp_dir("consent-key-register");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let phone = DeviceKeypair::generate().unwrap().public();
    let stranger = DeviceKeypair::generate().unwrap().public();
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let pairing = current_pairing(&store, phone);

    let register = |byte| store.consent_key_register(phone, &key(byte), 1).unwrap();
    assert_eq!(
        register(1),
        Some((ConsentKeyRegistration::Registered, pairing.clone()))
    );
    assert_eq!(
        register(1),
        Some((ConsentKeyRegistration::AlreadyRegistered, pairing.clone()))
    );
    assert_eq!(
        register(2),
        Some((ConsentKeyRegistration::Replaced, pairing.clone()))
    );
    assert_eq!(store.consent_key(phone, &pairing).unwrap(), Some(key(2)));
    assert_eq!(store.consent_key(phone, "other:1").unwrap(), None);
    assert_eq!(
        store.consent_key_owners().unwrap(),
        vec![(phone, pairing.clone())]
    );
    assert_eq!(
        store.consent_key_register(stranger, &key(3), 1).unwrap(),
        None,
        "a peer with no roster row has no pairing to register under"
    );
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn re_pairing_unpairing_and_roster_deletion_drop_the_key() {
    let dir = temp_dir("consent-key-pairing");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let first = current_pairing(&store, phone);
    store.consent_key_register(phone, &key(1), 1).unwrap();
    drop(store);

    // Re-pairing starts a new pairing with no key.
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let second = current_pairing(&store, phone);
    assert_ne!(first, second);
    assert_eq!(store.consent_key(phone, &first).unwrap(), None);
    assert!(store.consent_key_owners().unwrap().is_empty());

    // Unpair retires the roster row through this path.
    store.consent_key_register(phone, &key(2), 1).unwrap();
    let version = store.roster_entry(phone).unwrap().unwrap().roster_version;
    drop(store);
    assert_eq!(
        rdv_cli_retire_roster_entry(&path, &phone.to_hex(), version, false).unwrap(),
        RosterRetirementOutcome::Retired
    );
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert!(store.consent_key_owners().unwrap().is_empty());
    drop(store);

    // The runtime's roster deletion drops it too.
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    store.consent_key_register(phone, &key(3), 1).unwrap();
    store.roster_delete(phone).unwrap();
    assert!(store.consent_key_owners().unwrap().is_empty());
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn trust_export_never_carries_keys_and_import_clears_them() {
    let source = temp_dir("consent-key-export");
    drop(FedStore::open(&descriptor(&source)).unwrap());
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&source.join("store.db"), phone);
    let store = FedStore::open(&descriptor(&source)).unwrap();
    store.consent_key_register(phone, &key(1), 1).unwrap();
    drop(store);
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let document: serde_json::Value = serde_json::from_slice(&artifact.bytes).unwrap();
    assert!(document["tables"].get("roster").is_some());
    assert!(document["tables"].get("consent_keys").is_none());

    // A target holding a stale key row (and no trust) loses it on import.
    let target = temp_dir("consent-key-import");
    let stale = FedStore::open(&descriptor(&target)).unwrap();
    stale
        .store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO consent_keys (peer_pubkey_hex, pairing_id, public_key, registered_ms)
                 VALUES (?1, 'old:1', ?2, 1)",
                rusqlite::params![phone.to_hex(), key(9).as_slice()],
            )
        })
        .unwrap();
    drop(stale);
    import_trust_document(&artifact.bytes, &target, None).unwrap();
    let imported = FedStore::open(&descriptor(&target)).unwrap();
    assert!(imported.consent_key_owners().unwrap().is_empty());
    drop(imported);
    std::fs::remove_dir_all(source).unwrap();
    std::fs::remove_dir_all(target).unwrap();
}

fn turn_off_declared_operation(store: &FedStore, phone: PublicKey) {
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO declared_operation_off (peer_pubkey_hex, module, surface, name)
             VALUES (?1, 'quota', 'management', 'usage.get')",
                [phone.to_hex()],
            )
        })
        .unwrap();
}

fn declared_operation_off_count(store: &FedStore) -> i64 {
    store
        .store
        .with_conn(|conn| {
            conn.query_row("SELECT count(*) FROM declared_operation_off", [], |row| {
                row.get(0)
            })
        })
        .unwrap()
}

#[test]
fn declared_operation_off_is_removed_on_repair_and_unpair() {
    let dir = temp_dir("declared-operation-off-reset");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    turn_off_declared_operation(&store, phone);
    drop(store);

    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert_eq!(declared_operation_off_count(&store), 0);
    turn_off_declared_operation(&store, phone);
    let version = store.roster_entry(phone).unwrap().unwrap().roster_version;
    drop(store);

    assert_eq!(
        rdv_cli_retire_roster_entry(&path, &phone.to_hex(), version, false).unwrap(),
        RosterRetirementOutcome::Retired
    );
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert_eq!(declared_operation_off_count(&store), 0);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn declared_operation_off_survives_trust_restore() {
    let source = temp_dir("declared-operation-off-export");
    drop(FedStore::open(&descriptor(&source)).unwrap());
    let path = source.join("store.db");
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&source)).unwrap();
    turn_off_declared_operation(&store, phone);
    drop(store);

    let artifact = export_trust_document(&path).unwrap();
    let target = temp_dir("declared-operation-off-import");
    import_trust_document(&artifact.bytes, &target, None).unwrap();
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    assert_eq!(declared_operation_off_count(&restored), 1);
    drop(restored);
    std::fs::remove_dir_all(source).unwrap();
    std::fs::remove_dir_all(target).unwrap();
}

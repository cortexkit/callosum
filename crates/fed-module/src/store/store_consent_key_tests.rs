use super::*;

#[test]
fn consent_key_migration_preserves_schema_and_accepts_both_lengths() {
    let dir = temp_dir("consent-key-migration");
    let sqlite = open_sqlite(&descriptor(&dir)).unwrap();
    let legacy = MIGRATIONS
        .iter()
        .position(|migration| migration.version == 93)
        .unwrap();
    sqlite.migrate("fed", &MIGRATIONS[..=legacy]).unwrap();
    let schema = || {
        sqlite
            .with_conn(|conn| {
                let mut query = conn
                    .prepare("SELECT name, coalesce(sql, '') FROM sqlite_schema ORDER BY name")?;
                let rows = query.query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
    };
    let mut before = schema();
    let (_, consent_table) = before
        .iter_mut()
        .find(|(name, _)| name == "consent_keys")
        .unwrap();
    *consent_table =
        consent_table.replace("length(public_key) = 65", "length(public_key) IN (65, 294)");
    let insert = |owner: &str, bytes: &[u8]| {
        sqlite.with_conn(|conn| {
            conn.execute(
                "INSERT INTO consent_keys VALUES (?1, 'pairing:1', ?2, 42)",
                rusqlite::params![owner, bytes],
            )
        })
    };
    let p256 = key(1);
    insert("phone", &p256).unwrap();
    sqlite.migrate("fed", MIGRATIONS).unwrap();
    let rsa = include_bytes!("../../tests/fixtures/approval-rsa/test-only-rsa-primary.spki.der");
    insert("app", rsa).expect("the migrated table must accept an RSA key");
    let mut after = schema();
    let (_, consent_table) = after
        .iter_mut()
        .find(|(name, _)| name == "consent_keys")
        .unwrap();
    *consent_table = consent_table.replace("\"consent_keys\"", "consent_keys");
    assert_eq!(before, after, "only the key length constraint changes");
    assert_eq!(
        sqlite
            .with_conn(|conn| {
                let mut query =
                    conn.prepare("SELECT * FROM consent_keys ORDER BY peer_pubkey_hex")?;
                let rows = query.query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap(),
        vec![
            ("app".into(), "pairing:1".into(), rsa.to_vec(), 42),
            ("phone".into(), "pairing:1".into(), p256.to_vec(), 42),
        ]
    );
    for len in [0, 64, 66, 293, 295] {
        assert!(
            insert("bad-length", &vec![0; len]).is_err(),
            "accepted length {len}"
        );
    }
    let rollback = sqlite.migrate("fed", &MIGRATIONS[..=legacy]).unwrap();
    assert!(rollback.store_ahead());
    assert_eq!((rollback.recorded, rollback.chain_max), (94, 93));
    drop(sqlite);
    std::fs::remove_dir_all(dir).unwrap();
}

fn key(byte: u8) -> [u8; 65] {
    let signer = p256::ecdsa::SigningKey::from_slice(&[byte; 32]).unwrap();
    signer
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .unwrap()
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

fn current_counter(store: &FedStore, phone: PublicKey) -> u64 {
    store
        .paired_device_snapshot(phone)
        .unwrap()
        .unwrap()
        .ceremony_counter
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

    let counter = current_counter(&store, phone);
    let register = |byte| {
        store
            .consent_key_register(phone, counter, &key(byte), 1)
            .unwrap()
    };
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
    assert_eq!(
        store.consent_key(phone, &pairing).unwrap(),
        Some(crate::approval_public_key::ApprovalKey::P256(key(2)))
    );
    assert_eq!(store.consent_key(phone, "other:1").unwrap(), None);
    assert_eq!(
        store.consent_key_owners().unwrap(),
        vec![(phone, pairing.clone())]
    );
    assert_eq!(
        store
            .consent_key_register(stranger, counter, &key(3), 1)
            .unwrap(),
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
    store
        .consent_key_register(phone, current_counter(&store, phone), &key(1), 1)
        .unwrap();
    drop(store);

    // Re-pairing starts a new pairing with no key.
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let second = current_pairing(&store, phone);
    assert_ne!(first, second);
    assert_eq!(store.consent_key(phone, &first).unwrap(), None);
    assert!(store.consent_key_owners().unwrap().is_empty());

    // Unpair retires the roster row through this path.
    store
        .consent_key_register(phone, current_counter(&store, phone), &key(2), 1)
        .unwrap();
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
    store
        .consent_key_register(phone, current_counter(&store, phone), &key(3), 1)
        .unwrap();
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
    store
        .consent_key_register(phone, current_counter(&store, phone), &key(1), 1)
        .unwrap();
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

fn turn_off_operation(store: &FedStore, phone: PublicKey) -> DeviceAccessChoices {
    let before = store.device_access_choices(phone).unwrap().unwrap();
    let choice = serde_json::from_value(serde_json::json!({"change":{
        "module":"quota", "surface":"management", "name":"usage.get", "enabled":false
    }}))
    .unwrap();
    let DeviceAccessWrite::Saved { choices, .. } = store
        .device_access_edit(phone, &before.pairing_id, before.revision, "off", 1, |_| {
            Some((DeviceAccessEdit::Append(vec![choice]), b"{}".to_vec()))
        })
        .unwrap()
    else {
        panic!("expected a choice write")
    };
    choices
}

#[test]
fn device_access_choices_are_cleared_on_repair_and_unpair_but_revision_does_not_alias() {
    let dir = temp_dir("declared-operation-off-reset");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let before_repair = turn_off_operation(&store, phone);
    drop(store);

    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let after_repair = store.device_access_choices(phone).unwrap().unwrap();
    assert!(after_repair.choices.is_empty());
    assert!(after_repair.revision > before_repair.revision);
    assert!(matches!(
        store.device_access_edit(
            phone,
            &after_repair.pairing_id,
            before_repair.revision,
            "stale",
            2,
            |_| panic!("a stale revision after re-pair must not run")
        ),
        Ok(DeviceAccessWrite::Conflict)
    ));
    let before_unpair = turn_off_operation(&store, phone);
    let version = store.roster_entry(phone).unwrap().unwrap().roster_version;
    drop(store);

    assert_eq!(
        rdv_cli_retire_roster_entry(&path, &phone.to_hex(), version, false).unwrap(),
        RosterRetirementOutcome::Retired
    );
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert!(store.device_access_choices(phone).unwrap().is_none());
    store
        .store
        .with_conn(|conn| {
            for table in ["device_access_choices", "device_access_replays"] {
                let count: i64 =
                    conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                        row.get(0)
                    })?;
                assert_eq!(count, 0, "{table}");
            }
            Ok(())
        })
        .unwrap();
    drop(store);
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert!(
        store
            .device_access_choices(phone)
            .unwrap()
            .unwrap()
            .revision
            > before_unpair.revision
    );
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn device_access_choices_survive_trust_restore_but_request_replays_do_not() {
    let source = temp_dir("declared-operation-off-export");
    drop(FedStore::open(&descriptor(&source)).unwrap());
    let path = source.join("store.db");
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&source)).unwrap();
    let saved = turn_off_operation(&store, phone);
    drop(store);

    let artifact = export_trust_document(&path).unwrap();
    let target = temp_dir("declared-operation-off-import");
    import_trust_document(&artifact.bytes, &target, None).unwrap();
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    let loaded = restored.device_access_choices(phone).unwrap().unwrap();
    assert_eq!(loaded.choices, saved.choices);
    assert_ne!(loaded.pairing_id, saved.pairing_id);
    assert!(loaded.revision > saved.revision);
    assert!(matches!(
        restored.device_access_edit(
            phone,
            &loaded.pairing_id,
            saved.revision,
            "off",
            2,
            |_| panic!("a restored reply must not cross trust import")
        ),
        Ok(DeviceAccessWrite::Conflict)
    ));
    drop(restored);
    std::fs::remove_dir_all(source).unwrap();
    std::fs::remove_dir_all(target).unwrap();
}

#[test]
fn device_access_migrates_old_off_rows_and_imports_old_trust_documents() {
    let source = temp_dir("device-access-legacy");
    drop(FedStore::open(&descriptor(&source)).unwrap());
    let phone = DeviceKeypair::generate().unwrap().public();
    let path = source.join("store.db");
    pair_phone(&path, phone);
    let legacy = open_sqlite(&descriptor(&source)).unwrap();
    legacy.with_conn(|conn| {
        undo_paired_device_schema_fixture(conn)?;
        conn.execute_batch("DROP TABLE device_access_choices; DROP TABLE device_access_revisions;
            DROP TABLE device_access_replays;
            DROP INDEX fed_enrollment_seal_intent_challenge;
            ALTER TABLE fed_enrollment_seal_intent DROP COLUMN challenge_id;
            DELETE FROM cortexkit_schema_version WHERE namespace = 'fed' AND version > 80;")?;
        conn.execute_batch(MIGRATIONS.iter().find(|migration| migration.version == DECLARED_OPERATION_OFF_SCHEMA).unwrap().statements)?;
        conn.execute("INSERT INTO declared_operation_off VALUES (?1, 'quota', 'management', 'usage.get')", [phone.to_hex()])?;
        Ok(())
    }).unwrap();
    drop(legacy);
    let artifact = export_trust_document(&path).unwrap();
    let upgraded = FedStore::open(&descriptor(&source)).unwrap();
    let migrated = upgraded.device_access_choices(phone).unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(&migrated.choices).unwrap(),
        serde_json::json!([{"change":{
            "module":"quota", "surface":"management", "name":"usage.get", "enabled":false
        }}])
    );
    assert!(!upgraded
        .store
        .with_conn(|conn| table_exists(conn, "declared_operation_off"))
        .unwrap());
    drop(upgraded);
    let target = temp_dir("device-access-legacy-import");
    import_trust_document(&artifact.bytes, &target, None).unwrap();
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    assert_eq!(
        restored
            .device_access_choices(phone)
            .unwrap()
            .unwrap()
            .choices,
        migrated.choices
    );
    drop(restored);
    std::fs::remove_dir_all(source).unwrap();
    std::fs::remove_dir_all(target).unwrap();
}

#[test]
fn device_access_replays_expire_and_keep_only_the_last_64() {
    let dir = temp_dir("device-access-replay-bounds");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let key = DeviceKeypair::generate().unwrap().public();
    pair_phone(&dir.join("store.db"), key);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let choices = store.device_access_choices(key).unwrap().unwrap();
    let write = |request_id: &str, now, body: &[u8]| {
        store
            .device_access_edit(
                key,
                &choices.pairing_id,
                choices.revision,
                request_id,
                now,
                |_| Some((DeviceAccessEdit::Unchanged, body.to_vec())),
            )
            .unwrap()
    };
    for position in 0..65 {
        assert!(matches!(
            write(&position.to_string(), 1, b"old"),
            DeviceAccessWrite::Saved { .. }
        ));
    }
    assert!(matches!(write("1", 1, b"new"), DeviceAccessWrite::Replay(body) if body == b"old"));
    assert!(
        matches!(write("0", 1, b"new"), DeviceAccessWrite::Saved { body, .. } if body == b"new")
    );
    assert!(
        matches!(write("64", 24 * 60 * 60 * 1_000 + 2, b"new"), DeviceAccessWrite::Saved { body, .. } if body == b"new")
    );
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

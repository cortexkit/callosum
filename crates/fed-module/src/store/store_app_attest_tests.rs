use super::*;
use fed_core::app_attest::{AttestedKey, Environment};

fn insert_roster(conn: &rusqlite::Connection, peer: PublicKey) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch)
         VALUES (?1, 'local_pending', 1, '0')",
        [peer.to_hex()],
    )?;
    Ok(())
}

fn proof(byte: u8, environment: Environment) -> AttestedKey {
    AttestedKey {
        public_key: [byte; 65],
        counter: 0,
        environment,
    }
}

fn empty() -> RosterAttestation {
    RosterAttestation {
        public_key: None,
        counter: None,
        build_class: None,
    }
}

#[test]
fn migration_app_attest_defaults_constraints_and_legacy_export() {
    let source = temp_dir("attest-legacy");
    let peer = DeviceKeypair::generate().unwrap().public();
    // Preserve the identity and open-time markers of a served store while
    // rewinding the attestation migrations for the legacy export.
    drop(FedStore::open(&descriptor(&source)).unwrap());
    let legacy = open_sqlite(&descriptor(&source)).unwrap();
    legacy
        .with_conn(|conn| {
            conn.execute_batch(
                "ALTER TABLE roster DROP COLUMN attest_public_key;
             ALTER TABLE roster DROP COLUMN attest_counter;
             ALTER TABLE roster DROP COLUMN build_class;
             ALTER TABLE qr_pairing_windows DROP COLUMN attest_public_key;
             ALTER TABLE qr_pairing_windows DROP COLUMN attest_target_pubkey;
             DROP TABLE cpair_windows;
             DROP TABLE consent_keys;
             DROP TABLE peer_sharing;
             ALTER TABLE send_log DROP COLUMN outcome_code;
             ALTER TABLE send_log DROP COLUMN outcome_binary;
             DROP TABLE rdv_own_registry_name;
             DROP TABLE cpair_peer_evidence;
              DROP TABLE federated_scope_epochs;
              DROP TRIGGER peer_catalogs_roster_update;
              DROP TRIGGER peer_catalogs_roster_delete;
              DROP TRIGGER peer_catalogs_tombstone;
              DROP TABLE peer_catalogs;
              DROP TRIGGER remote_pair_roster_update;
              DROP TRIGGER remote_pair_roster_delete;
              DROP TRIGGER remote_pair_tombstone;
              DROP TABLE remote_pair_permissions;
              DROP TABLE remote_pair_grants;
              DROP TABLE remote_pair_windows;
              DROP TABLE remote_pair_opens;
              DROP TABLE remote_pair_receipts;
              DROP TABLE remote_pair_profile_commits;
              ALTER TABLE rdv_registry_platform DROP COLUMN enrollment_id;
              ALTER TABLE rdv_registry_platform DROP COLUMN supersession_generation;
              ALTER TABLE rdv_registry_platform DROP COLUMN capabilities;
             DROP TRIGGER hub_roster_delete;
             DROP TABLE hub_peer_choices;
             DROP TABLE hub_joined;
             DROP TABLE hub;
             DROP TABLE device_removed_outbox;
             ALTER TABLE fed_identity DROP COLUMN public_key_hex;
             ALTER TABLE fed_identity DROP COLUMN ed25519_public_key_hex;
             DROP TABLE fed_enrollment_state;
              DROP TABLE device_access_choices;
              DROP TABLE device_access_revisions;
              DROP TABLE device_access_replays;
             DROP TABLE fed_enrollment_seal_intent;
             DROP TABLE fed_enrollment_previous_seal;
             DELETE FROM fed_migration_markers WHERE name = 'peer_sharing_hub_move_default_v1';
             DELETE FROM sqlite_sequence WHERE name = 'cpair_windows';
             DELETE FROM cortexkit_schema_version WHERE namespace = 'fed' AND version > 52;",
            )?;
            insert_roster(conn, peer)
        })
        .unwrap();
    drop(legacy);
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let target = temp_dir("attest-legacy-import");
    import_trust_document(&artifact.bytes, &target, None).unwrap();
    let imported = FedStore::open(&descriptor(&target)).unwrap();
    assert_eq!(imported.roster_attestation(peer).unwrap(), Some(empty()));
    drop(imported);

    let store = FedStore::open(&descriptor(&source)).unwrap();
    assert_eq!(store.roster_attestation(peer).unwrap(), Some(empty()));
    store
        .store
        .with_conn(|conn| {
            for update in [
                "attest_public_key = zeroblob(64)",
                "attest_public_key = printf('%065d', 1)",
                "attest_counter = -1",
                "attest_counter = 4294967296",
                "attest_counter = 1.5",
                "build_class = 'development'",
            ] {
                assert!(
                    conn.execute(&format!("UPDATE roster SET {update}"), [])
                        .is_err(),
                    "{update}"
                );
            }
            Ok(())
        })
        .unwrap();
    drop(store);
    std::fs::remove_dir_all(source).ok();
    std::fs::remove_dir_all(target).ok();
}

#[test]
fn app_attest_counter_cas_is_durable_and_fences_keys_and_replays() {
    let dir = temp_dir("attest-cas");
    let peer = DeviceKeypair::generate().unwrap().public();
    let absent = DeviceKeypair::generate().unwrap().public();
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    store
        .store
        .with_conn(|conn| insert_roster(conn, peer))
        .unwrap();
    let key = proof(4, Environment::Production);
    assert_eq!(store.roster_attestation(absent).unwrap(), None);
    assert!(!store.roster_set_attestation(absent, Some(&key)).unwrap());
    assert!(store.roster_set_attestation(peer, Some(&key)).unwrap());
    assert_eq!(
        store.roster_attestation(peer).unwrap(),
        Some(RosterAttestation {
            public_key: Some(key.public_key),
            counter: Some(0),
            build_class: Some(BuildClass::Production),
        })
    );
    assert!(store
        .roster_advance_attest_counter(peer, &key.public_key, 0, 1)
        .unwrap());
    assert!(!store
        .roster_advance_attest_counter(peer, &key.public_key, 0, 2)
        .unwrap());
    assert!(!store
        .roster_advance_attest_counter(peer, &key.public_key, 1, 1)
        .unwrap());
    assert!(!store
        .roster_advance_attest_counter(peer, &key.public_key, 1, 0)
        .unwrap());
    assert!(!store
        .roster_advance_attest_counter(peer, &[5; 65], 1, 2)
        .unwrap());
    assert!(store
        .roster_advance_attest_counter(peer, &key.public_key, 1, 2)
        .unwrap());
    let entry = store.roster_entry(peer).unwrap().unwrap();
    store.roster_commit(peer, entry).unwrap();
    assert_eq!(
        store.roster_attestation(peer).unwrap().unwrap().counter,
        Some(2)
    );
    drop(store);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert_eq!(
        store.roster_attestation(peer).unwrap().unwrap().counter,
        Some(2)
    );
    assert!(store
        .roster_set_attestation(peer, Some(&proof(5, Environment::Development)))
        .unwrap());
    assert_eq!(
        store.roster_attestation(peer).unwrap(),
        Some(RosterAttestation {
            public_key: Some([5; 65]),
            counter: Some(0),
            build_class: None,
        })
    );
    assert!(!store
        .roster_advance_attest_counter(peer, &key.public_key, 0, 3)
        .unwrap());
    assert!(store.roster_set_attestation(peer, None).unwrap());
    assert_eq!(store.roster_attestation(peer).unwrap(), Some(empty()));
    assert!(!store
        .roster_advance_attest_counter(peer, &[5; 65], 0, 1)
        .unwrap());
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn app_attest_trust_import_roundtrip_and_omitted_legacy_columns() {
    let source = temp_dir("attest-trust-export");
    let peer = DeviceKeypair::generate().unwrap().public();
    let store = FedStore::open(&descriptor(&source)).unwrap();
    store
        .store
        .with_conn(|conn| insert_roster(conn, peer))
        .unwrap();
    let key = proof(4, Environment::Production);
    store.roster_set_attestation(peer, Some(&key)).unwrap();
    store
        .roster_advance_attest_counter(peer, &key.public_key, 0, 2)
        .unwrap();
    let expected = store.roster_attestation(peer).unwrap();
    drop(store);
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let target = temp_dir("attest-trust-import");
    import_trust_document(&artifact.bytes, &target, None).unwrap();
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    assert_eq!(restored.roster_attestation(peer).unwrap(), expected);
    drop(restored);

    let mut document: TrustDocument = serde_json::from_slice(&artifact.bytes).unwrap();
    document.schema_version = 52;
    remove_paired_device_tables(&mut document);
    document.tables.remove("device_access_choices");
    document.tables.remove("device_access_revisions");
    for row in document.tables.get_mut("roster").unwrap() {
        for column in ["attest_public_key", "attest_counter", "build_class"] {
            row.remove(column);
        }
    }
    document.digest = trust_digest(&document).unwrap();
    let old_target = temp_dir("attest-trust-omitted");
    import_trust_document(&serde_json::to_vec(&document).unwrap(), &old_target, None).unwrap();
    let restored = FedStore::open(&descriptor(&old_target)).unwrap();
    assert_eq!(restored.roster_attestation(peer).unwrap(), Some(empty()));
    drop(restored);
    for dir in [source, target, old_target] {
        std::fs::remove_dir_all(dir).ok();
    }
}

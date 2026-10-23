use super::*;

// The device class for a paired computer was stored as `mac` up to schema 47
// and is `computer` from schema 49. These tests pin both ways an old spelling
// can reach a current store: a store opened after an upgrade, and a trust
// document exported before the upgrade.

fn insert_classed_roster_row(
    conn: &rusqlite::Connection,
    peer: PublicKey,
    class: Option<&str>,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO roster
             (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class)
         VALUES (?1, 'local_pending', 1, '0', ?2)",
        rusqlite::params![peer.to_hex(), class],
    )?;
    Ok(())
}

fn stored_class(store: &FedStore, peer: PublicKey) -> Option<DeviceClass> {
    store.roster_entry(peer).unwrap().unwrap().device_class
}

#[test]
fn upgrade_rewrites_a_stored_mac_class_as_computer() {
    let dir = temp_dir("device-class-computer-upgrade");
    let legacy = open_sqlite(&descriptor(&dir)).unwrap();
    legacy
        .migrate(
            "fed",
            &MIGRATIONS[..DEVICE_CLASS_COMPUTER_SCHEMA as usize - 1],
        )
        .unwrap();
    let [computer, phone, sim, unclassified] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    legacy
        .with_conn(|conn| {
            assert_eq!(
                current_schema_version(conn)?,
                DEVICE_CLASS_COMPUTER_SCHEMA - 1
            );
            insert_classed_roster_row(conn, computer, Some("mac"))?;
            insert_classed_roster_row(conn, phone, Some("phone"))?;
            insert_classed_roster_row(conn, sim, Some("sim"))?;
            insert_classed_roster_row(conn, unclassified, None)?;
            // A row that references the roster must survive the column swap.
            conn.execute(
                "INSERT INTO peer_facts (peer_pubkey_hex, name_withheld, updated_at_ms)
                 VALUES (?1, 1, 7)",
                [computer.to_hex()],
            )?;
            Ok(())
        })
        .unwrap();
    drop(legacy);

    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert_eq!(stored_class(&store, computer), Some(DeviceClass::Computer));
    assert_eq!(stored_class(&store, phone), Some(DeviceClass::Phone));
    assert_eq!(stored_class(&store, sim), Some(DeviceClass::Sim));
    assert_eq!(stored_class(&store, unclassified), None);
    store
        .store
        .with_conn(|conn| {
            // Opening runs every later migration too, so the store is at or
            // past the rename; this test only needs the rename to have run.
            assert!(current_schema_version(conn)? >= DEVICE_CLASS_COMPUTER_SCHEMA);
            let facts: i64 = conn.query_row(
                "SELECT COUNT(*) FROM peer_facts WHERE peer_pubkey_hex = ?1",
                [computer.to_hex()],
                |row| row.get(0),
            )?;
            assert_eq!(facts, 1, "peer_facts row must survive the migration");
            let last_column: String = conn.query_row(
                "SELECT name FROM pragma_table_info('roster') ORDER BY cid DESC LIMIT 1",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(last_column, "device_class");
            // The old spelling is no longer a storable class.
            let refused = conn.execute(
                "UPDATE roster SET device_class = 'mac' WHERE peer_pubkey_hex = ?1",
                [phone.to_hex()],
            );
            assert!(refused.is_err(), "the roster CHECK must refuse 'mac'");
            Ok(())
        })
        .unwrap();
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

/// Export a store holding one computer-class roster row, then rewrite the
/// document as if an older daemon had exported it: the given schema version
/// and the old `mac` spelling, with the digest recomputed so it still verifies.
fn document_with_mac_class(
    tag: &str,
    schema_version: u32,
) -> (std::path::PathBuf, PublicKey, Vec<u8>) {
    let source = temp_dir(tag);
    let peer = DeviceKeypair::generate().unwrap().public();
    let store = FedStore::open(&descriptor(&source)).unwrap();
    store
        .store
        .with_conn(|conn| insert_classed_roster_row(conn, peer, Some("computer")))
        .unwrap();
    drop(store);
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let mut document: TrustDocument = serde_json::from_slice(&artifact.bytes).unwrap();
    document.schema_version = schema_version;
    let rows = document.tables.get_mut("roster").unwrap();
    assert_eq!(rows.len(), 1);
    rows[0].insert("device_class".into(), TrustSqlValue::Text("mac".into()));
    document.digest = trust_digest(&document).unwrap();
    (source, peer, serde_json::to_vec(&document).unwrap())
}

#[test]
fn pre_rename_trust_document_imports_mac_class_as_computer() {
    let (source, peer, bytes) =
        document_with_mac_class("device-class-old-export", DEVICE_CLASS_COMPUTER_SCHEMA - 1);
    let target = temp_dir("device-class-old-import");
    import_trust_document(&bytes, &target, None).unwrap();
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    assert_eq!(stored_class(&restored, peer), Some(DeviceClass::Computer));
    drop(restored);
    std::fs::remove_dir_all(source).ok();
    std::fs::remove_dir_all(target).ok();
}

#[test]
fn current_trust_document_carrying_mac_class_is_refused() {
    let (source, _, bytes) =
        document_with_mac_class("device-class-new-export", DEVICE_CLASS_COMPUTER_SCHEMA);
    let target = temp_dir("device-class-new-import");
    assert!(
        import_trust_document(&bytes, &target, None).is_err(),
        "a document at the renamed schema must not import the old spelling"
    );
    std::fs::remove_dir_all(source).ok();
    std::fs::remove_dir_all(target).ok();
}

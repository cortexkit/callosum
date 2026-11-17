use super::*;

#[test]
fn hub_default_backfill_runs_once_and_only_for_verified_computers() {
    let dir = temp_dir("hub-default-upgrade");
    let legacy = open_sqlite(&descriptor(&dir)).unwrap();
    legacy.migrate("fed", &MIGRATIONS[..70]).unwrap();
    let [computer, off, pending, revoked, suspended, dissolved, tombstoned, phone, sim, unknown] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    legacy.with_conn(|conn| {
        for (peer, class, provenance) in [
            (computer, Some("computer"), "local_verified"),
            (off, Some("computer"), "org_member"),
            (pending, Some("computer"), "local_pending"),
            (revoked, Some("computer"), "local_revoked"),
            (suspended, Some("computer"), "org_suspended"),
            (dissolved, Some("computer"), "org_dissolved"),
            (tombstoned, Some("computer"), "org_tombstoned"),
            (phone, Some("phone"), "local_verified"),
            (sim, Some("sim"), "local_verified"),
            (unknown, None, "local_verified"),
        ] {
            conn.execute("INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class) VALUES (?1, ?2, 1, '0', ?3)", rusqlite::params![peer.to_hex(), provenance, class])?;
        }
        conn.execute("INSERT INTO peer_sharing (peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind) VALUES (?1, 'ckbus', 'hub', '[]', '', 'off')", [off.to_hex()])?;
        Ok(())
    }).unwrap();
    drop(legacy);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let hub = ("ckbus".into(), "hub".into());
    assert_eq!(
        store.sharing_approvals(computer).unwrap()[&hub],
        crate::sharing::Approval::Snapshot(BTreeSet::from(["ckbus.hub_leaf_issue".into()]))
    );
    assert_eq!(
        store.sharing_approvals(off).unwrap()[&hub],
        crate::sharing::Approval::Off
    );
    for peer in [
        pending, revoked, suspended, dissolved, tombstoned, phone, sim, unknown,
    ] {
        assert!(!store.sharing_approvals(peer).unwrap().contains_key(&hub));
    }
    store.sharing_set(computer, "ckbus", "hub", None).unwrap();
    let later = DeviceKeypair::generate().unwrap().public();
    store.store.with_conn(|conn| {
        conn.execute("INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class) VALUES (?1, 'local_verified', 1, '0', 'computer')", [later.to_hex()])?;
        // Rerun the hub-default backfill, not whichever migration is newest.
        conn.execute_batch(MIGRATIONS.iter().find(|migration| migration.version == 71).unwrap().statements)?;
        let markers: i64 = conn.query_row("SELECT COUNT(*) FROM fed_migration_markers WHERE name = 'peer_sharing_hub_default_v1'", [], |row| row.get(0))?;
        assert_eq!(markers, 1);
        Ok(())
    }).unwrap();
    drop(store);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert_eq!(
        store.sharing_approvals(computer).unwrap()[&hub],
        crate::sharing::Approval::Off
    );
    assert!(!store.sharing_approvals(later).unwrap().contains_key(&hub));
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn hub_default_legacy_pair_and_repair_but_not_phone_sim_or_reclass() {
    let dir = temp_dir("hub-default-legacy-pair");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let [computer, phone, sim, unknown] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    let pair = |peer, class| {
        rdv_cli_begin_pairing_ceremony(&path, peer, now_unix_ms() + 30_000).unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_for_device(&path, peer, None, class).unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
    };
    for (peer, class) in [(computer, "computer"), (phone, "phone"), (sim, "sim")] {
        pair(peer, class);
    }
    rdv_cli_begin_pairing_ceremony(&path, unknown, now_unix_ms() + 30_000).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony(&path, unknown).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let hub = ("ckbus".into(), "hub".into());
    let expected =
        crate::sharing::Approval::Snapshot(BTreeSet::from(["ckbus.hub_leaf_issue".into()]));
    assert_eq!(store.sharing_approvals(computer).unwrap()[&hub], expected);
    for peer in [phone, sim, unknown] {
        assert!(store.sharing_approvals(peer).unwrap().is_empty());
    }
    let row = store.roster_entry(unknown).unwrap().unwrap();
    roster_cli_set_class(&path, unknown, row.roster_version, None, "computer").unwrap();
    assert!(store.sharing_approvals(unknown).unwrap().is_empty());
    store.sharing_set(computer, "ckbus", "hub", None).unwrap();
    drop(store);
    pair(computer, "computer");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert_eq!(store.sharing_approvals(computer).unwrap()[&hub], expected);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn vault_default_backfill_runs_once_and_preserves_explicit_off() {
    let dir = temp_dir("vault-default-upgrade");
    let legacy = open_sqlite(&descriptor(&dir)).unwrap();
    legacy.migrate("fed", &MIGRATIONS[..66]).unwrap();
    let [computer, pending, phone, sim, unknown] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    legacy.with_conn(|conn| {
        for (peer, class, provenance) in [
            (computer, Some("computer"), "local_verified"),
            (pending, Some("computer"), "local_pending"),
            (phone, Some("phone"), "local_verified"),
            (sim, Some("sim"), "local_verified"),
            (unknown, None, "local_verified"),
        ] {
            conn.execute("INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class) VALUES (?1, ?2, 1, '0', ?3)", rusqlite::params![peer.to_hex(), provenance, class])?;
        }
        Ok(())
    }).unwrap();
    drop(legacy);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let vault = ("claustrum".into(), "vault".into());
    assert_eq!(
        store.sharing_approvals(computer).unwrap()[&vault],
        crate::sharing::Approval::AllDeclared
    );
    for peer in [pending, phone, sim, unknown] {
        assert!(store.sharing_approvals(peer).unwrap().is_empty());
    }
    store
        .sharing_set(computer, "claustrum", "vault", None)
        .unwrap();
    drop(store);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert_eq!(
        store.sharing_approvals(computer).unwrap()[&vault],
        crate::sharing::Approval::Off
    );
    store.store.with_conn(|conn| {
        let markers: i64 = conn.query_row("SELECT COUNT(*) FROM fed_migration_markers WHERE name = 'peer_sharing_vault_default_v1'", [], |row| row.get(0))?;
        assert_eq!(markers, 1);
        Ok(())
    }).unwrap();
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn vault_default_legacy_computer_pair_and_repair_but_not_phone_or_reclass() {
    let dir = temp_dir("vault-default-legacy-pair");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let [computer, phone, unknown] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    let mid = MachineId::from_bytes([0x77; 16]);
    let pair = |peer, class, machine_id| {
        rdv_cli_begin_pairing_ceremony_for_machine(&path, peer, now_unix_ms() + 30_000, machine_id)
            .unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_for_device(&path, peer, machine_id, class).unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
    };
    pair(computer, "computer", Some(&mid));
    pair(phone, "phone", None);
    rdv_cli_begin_pairing_ceremony(&path, unknown, now_unix_ms() + 30_000).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony(&path, unknown).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let vault = ("claustrum".into(), "vault".into());
    assert_eq!(
        store.sharing_approvals(computer).unwrap()[&vault],
        crate::sharing::Approval::AllDeclared
    );
    assert!(store.sharing_approvals(phone).unwrap().is_empty());
    store
        .sharing_set(computer, "claustrum", "vault", None)
        .unwrap();
    let row = store.roster_entry(unknown).unwrap().unwrap();
    roster_cli_set_class(&path, unknown, row.roster_version, None, "computer").unwrap();
    assert!(
        store.sharing_approvals(unknown).unwrap().is_empty(),
        "a class edit is not pairing approval"
    );
    drop(store);
    pair(computer, "computer", Some(&mid));
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert_eq!(
        store.sharing_approvals(computer).unwrap()[&vault],
        crate::sharing::Approval::AllDeclared
    );
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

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
            let class_columns: i64 = conn.query_row(
                "SELECT COUNT(*) FROM pragma_table_info('roster') WHERE name = 'device_class'",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(class_columns, 1);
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

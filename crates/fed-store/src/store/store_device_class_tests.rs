use super::*;

#[test]
fn alfonso_coordination_migration_enables_verified_computers_once_and_preserves_off() {
    check_fixed_share_migration(
        95,
        "prefrontal",
        "alfonso-coordination",
        &["fleet.board_item", "fleet.waits_on", "fleet.workspace_read"],
    );
}

#[test]
fn spending_figures_migration_enables_verified_computers_once_and_preserves_off() {
    check_fixed_share_migration(98, "astrocyte", "spending-figures", &["spend.share.read"]);
}

#[test]
fn backup_join_migration_enables_verified_computers_once_and_preserves_off() {
    check_fixed_share_migration(
        101,
        "engram",
        "backup-join",
        &["engram.join_request", "engram.join_status"],
    );
}

fn check_fixed_share_migration(version: u32, module: &str, share: &str, operations: &[&str]) {
    use crate::sharing::Approval;

    let dir = temp_dir(share);
    let legacy = store_at_schema(&dir, version - 1);
    let [computer, org, off, pending, phone, sim, app, unknown, later] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    let insert = |conn: &rusqlite::Connection, peer: PublicKey, class, provenance| {
        conn.execute(
            "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class)
             VALUES (?1, ?2, 1, '0', ?3)",
            rusqlite::params![peer.to_hex(), provenance, class],
        )
    };
    legacy.with_conn(|conn| {
        for (peer, class, provenance) in [
            (computer, Some("computer"), "local_verified"),
            (org, Some("computer"), "org_member"),
            (off, Some("computer"), "local_verified"),
            (pending, Some("computer"), "local_pending"),
            (phone, Some("phone"), "local_verified"),
            (sim, Some("sim"), "local_verified"),
            (app, Some("app"), "local_verified"),
            (unknown, None, "local_verified"),
        ] {
            insert(conn, peer, class, provenance)?;
        }
        conn.execute(
            "INSERT INTO peer_sharing (peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind)
             VALUES (?1, ?2, ?3, '[]', '', 'off')",
            rusqlite::params![off.to_hex(), module, share],
        )?;
        Ok(())
    }).unwrap();
    drop(legacy);

    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let key = (module.into(), share.into());
    let expected = Approval::Snapshot(operations.iter().map(|op| (*op).into()).collect());
    for peer in [computer, org] {
        assert_eq!(
            store.sharing_approvals(peer).unwrap().get(&key),
            Some(&expected)
        );
    }
    assert_eq!(
        store.sharing_approvals(off).unwrap().get(&key),
        Some(&Approval::Off)
    );
    for peer in [pending, phone, sim, app, unknown] {
        assert!(!store.sharing_approvals(peer).unwrap().contains_key(&key));
    }
    assert!(store.sharing_set(computer, module, share, None).unwrap());
    store
        .store
        .with_conn(|conn| {
            insert(conn, later, Some("computer"), "local_verified")?;
            conn.execute_batch(
                MIGRATIONS
                    .iter()
                    .find(|migration| migration.version == version)
                    .unwrap()
                    .statements,
            )
        })
        .unwrap();
    drop(store);

    let reopened = FedStore::open(&descriptor(&dir)).unwrap();
    for peer in [computer, off] {
        assert_eq!(
            reopened.sharing_approvals(peer).unwrap().get(&key),
            Some(&Approval::Off)
        );
    }
    assert!(!reopened
        .sharing_approvals(later)
        .unwrap()
        .contains_key(&key));
    drop(reopened);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn hub_move_status_backfill_runs_once_for_verified_computers_and_preserves_off() {
    use crate::sharing::Approval;

    let dir = temp_dir("hub-move-status-upgrade");
    let legacy = open_sqlite(&descriptor(&dir)).unwrap();
    legacy.migrate("fed", &MIGRATIONS[..76]).unwrap();
    let [computer, off, pending, phone, sim, app, later] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    let marker = "peer_sharing_hub_move_default_v1";
    let insert = |conn: &rusqlite::Connection, peer: PublicKey, class, provenance| {
        conn.execute("INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class) VALUES (?1, ?2, 1, '0', ?3)", rusqlite::params![peer.to_hex(), provenance, class])
    };
    legacy.with_conn(|conn| {
        for (peer, class, provenance) in [
            (computer, "computer", "local_verified"),
            (off, "computer", "org_member"),
            (pending, "computer", "local_pending"),
            (phone, "phone", "local_verified"),
            (sim, "sim", "local_verified"),
            (app, "app", "local_verified"),
        ] {
            insert(conn, peer, class, provenance)?;
        }
        conn.execute(
            "INSERT INTO peer_sharing (peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind)
             VALUES (?1, 'ckbus', 'hub', '[\"ckbus.hub_leaf_issue\"]', '299f6e57526e27dbabbb8dc72a9a3754270f882025202b62f4ea39152f1cc2b9', 'snapshot')",
            [computer.to_hex()],
        )?;
        for (module, share) in [("ckbus", "hub"), ("entorhinal", "hub-move")] {
            conn.execute("INSERT INTO peer_sharing (peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind) VALUES (?1, ?2, ?3, '[]', '', 'off')", rusqlite::params![off.to_hex(), module, share])?;
        }
        Ok(())
    }).unwrap();
    drop(legacy);

    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let hub = ("ckbus".into(), "hub".into());
    let hub_move = ("entorhinal".into(), "hub-move".into());
    let approvals = store.sharing_approvals(computer).unwrap();
    assert_eq!(
        approvals.get(&hub_move),
        Some(&Approval::Snapshot(BTreeSet::from([
            "hub.move_status".into()
        ])))
    );
    assert_eq!(
        approvals.get(&hub),
        Some(&Approval::Snapshot(BTreeSet::from([
            "ckbus.hub_leaf_issue".into(),
            "ckbus.hub_status".into()
        ])))
    );
    let off_approvals = store.sharing_approvals(off).unwrap();
    assert_eq!(off_approvals.get(&hub), Some(&Approval::Off));
    assert_eq!(off_approvals.get(&hub_move), Some(&Approval::Off));
    for peer in [pending, phone, sim, app] {
        assert!(store.sharing_approvals(peer).unwrap().is_empty());
    }
    assert!(store
        .sharing_set(computer, "entorhinal", "hub-move", None)
        .unwrap());
    store
        .store
        .with_conn(|conn| {
            insert(conn, later, "computer", "local_verified")?;
            conn.execute_batch(
                MIGRATIONS
                    .iter()
                    .find(|migration| migration.version == 77)
                    .unwrap()
                    .statements,
            )?;
            let markers: i64 = conn.query_row(
                "SELECT COUNT(*) FROM fed_migration_markers WHERE name = ?1",
                [marker],
                |row| row.get(0),
            )?;
            assert_eq!(markers, 1);
            Ok(())
        })
        .unwrap();
    drop(store);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert_eq!(
        store.sharing_approvals(computer).unwrap().get(&hub_move),
        Some(&Approval::Off)
    );
    assert!(store.sharing_approvals(later).unwrap().is_empty());
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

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
        crate::sharing::Approval::Snapshot(BTreeSet::from([
            "ckbus.hub_leaf_issue".into(),
            "ckbus.hub_status".into()
        ]))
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
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn automatic_shares_legacy_pair_and_repair_but_not_phone_sim_app_or_reclass() {
    let dir = temp_dir("hub-default-legacy-pair");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let [computer, phone, sim, app, unknown] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    let pair = |peer, class| {
        rdv_cli_begin_pairing_ceremony(&path, peer, now_unix_ms() + 30_000).unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_for_device(&path, peer, None, class).unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
    };
    for (peer, class) in [
        (computer, "computer"),
        (phone, "phone"),
        (sim, "sim"),
        (app, "app"),
    ] {
        pair(peer, class);
    }
    rdv_cli_begin_pairing_ceremony(&path, unknown, now_unix_ms() + 30_000).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony(&path, unknown).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let hub = ("ckbus".into(), "hub".into());
    let expected = crate::sharing::Approval::Snapshot(BTreeSet::from([
        "ckbus.hub_leaf_issue".into(),
        "ckbus.hub_status".into(),
    ]));
    let spending_figures = ("astrocyte".into(), "spending-figures".into());
    let expected_spending_figures =
        crate::sharing::Approval::Snapshot(BTreeSet::from(["spend.share.read".into()]));
    assert_eq!(store.sharing_approvals(computer).unwrap()[&hub], expected);
    assert_eq!(
        store
            .sharing_approvals(computer)
            .unwrap()
            .get(&spending_figures),
        Some(&expected_spending_figures)
    );
    for peer in [phone, sim, app, unknown] {
        assert!(store.sharing_approvals(peer).unwrap().is_empty());
    }
    let row = store.roster_entry(unknown).unwrap().unwrap();
    roster_cli_set_class(&path, unknown, row.roster_version, None, "computer").unwrap();
    assert!(store.sharing_approvals(unknown).unwrap().is_empty());
    store.sharing_set(computer, "ckbus", "hub", None).unwrap();
    store
        .sharing_set(computer, "astrocyte", "spending-figures", None)
        .unwrap();
    drop(store);
    pair(computer, "computer");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert_eq!(store.sharing_approvals(computer).unwrap()[&hub], expected);
    assert_eq!(
        store
            .sharing_approvals(computer)
            .unwrap()
            .get(&spending_figures),
        Some(&expected_spending_figures)
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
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
    std::fs::remove_dir_all(dir).ok();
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
    std::fs::remove_dir_all(dir).ok();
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
    if schema_version < APPROVAL_KEY_REMOVALS_SCHEMA {
        document.tables.remove("approval_key_removals");
    }
    if schema_version < PAIRED_DEVICE_SCHEMA {
        remove_paired_device_tables(&mut document);
    }
    document.tables.remove("device_access_choices");
    document.tables.remove("device_access_revisions");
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

#[test]
fn app_device_class_upgrade_preserves_roster_and_qr_state() {
    let dir = temp_dir("device-class-app-upgrade");
    let legacy = open_sqlite(&descriptor(&dir)).unwrap();
    legacy.migrate("fed", &MIGRATIONS[..73]).unwrap();
    let [computer, app] = std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    legacy.with_conn(|conn| {
        assert_eq!(current_schema_version(conn)?, 73);
        insert_classed_roster_row(conn, computer, Some("computer"))?;
        assert!(insert_classed_roster_row(conn, app, Some("app")).is_err());
        conn.execute(
            "INSERT INTO peer_catalogs VALUES (?1, 1, x'7b7d', 7, NULL)",
            [computer.to_hex()],
        )?;
        conn.execute_batch(
            "INSERT INTO qr_pairing_windows (id, psk, device_class, expose_group, opened_at_ms, expires_at_ms, state)
                 VALUES (1, zeroblob(32), 'sim', 'test', 1, 2, 'expired'),
                        (99, zeroblob(32), 'phone', 'test', 1, 2, 'expired');
             INSERT INTO qr_foreign_attempts VALUES (1, 'test-source');
             DELETE FROM qr_pairing_windows WHERE id = 99;",
        )?;
        Ok(())
    }).unwrap();
    drop(legacy);

    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert_eq!(stored_class(&store, computer), Some(DeviceClass::Computer));
    store.store.with_conn(|conn| {
        assert!(current_schema_version(conn)? >= 74);
        assert_eq!(conn.query_row("SELECT count(*) FROM peer_catalogs", [], |r| r.get::<_, i64>(0))?, 1);
        assert_eq!(conn.query_row(
            "SELECT window_id, source FROM qr_foreign_attempts", [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        )?, (1, "test-source".to_string()));
        assert!(conn.execute("INSERT INTO qr_foreign_attempts VALUES (99, 'orphan')", []).is_err());
        conn.execute(
            "INSERT INTO qr_pairing_windows (psk, device_class, expose_group, opened_at_ms, expires_at_ms, state)
                 VALUES (zeroblob(32), 'app', 'app', 1, 2, 'open')", [],
        )?;
        assert_eq!(conn.last_insert_rowid(), 100);
        conn.execute("UPDATE roster SET device_class = 'app' WHERE peer_pubkey_hex = ?1", [computer.to_hex()])?;
        assert_eq!(conn.query_row("SELECT count(*) FROM peer_catalogs", [], |r| r.get::<_, i64>(0))?, 0);
        insert_classed_roster_row(conn, app, Some("app"))?;
        Ok(())
    }).unwrap();
    assert_eq!(stored_class(&store, app), Some(DeviceClass::App));
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn app_device_class_survives_trust_export_and_import() {
    let source = temp_dir("device-class-app-export");
    let peer = DeviceKeypair::generate().unwrap().public();
    let store = FedStore::open(&descriptor(&source)).unwrap();
    store
        .store
        .with_conn(|conn| insert_classed_roster_row(conn, peer, Some("app")))
        .unwrap();
    drop(store);
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let document: TrustDocument = serde_json::from_slice(&artifact.bytes).unwrap();
    assert_eq!(
        document.tables["roster"][0]["device_class"],
        TrustSqlValue::Text("app".into())
    );
    let target = temp_dir("device-class-app-import");
    import_trust_document(&artifact.bytes, &target, None).unwrap();
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    assert_eq!(stored_class(&restored, peer), Some(DeviceClass::App));
    drop(restored);
    std::fs::remove_dir_all(source).ok();
    std::fs::remove_dir_all(target).ok();
}

#[test]
fn fleet_record_keys_seen_migration_copies_paired_computers_valid_keys() {
    let dir = temp_dir("fleet-record-keys-seen");
    let legacy = store_at_schema(&dir, FLEET_RECORD_KEYS_SEEN_SCHEMA - 1);
    let own = "f".repeat(32);
    let machine = |digit: u8| format!("{digit:032x}");
    let good = "ab".repeat(32);
    legacy
        .with_conn(|conn| {
            conn.execute("UPDATE fed_identity SET machine_id = ?1", [&own])?;
            for (machine, class, provenance, kind, key, withheld) in [
                // Written in upper case, which older versions stored as it came.
                (Some(machine(1)), "computer", "local_verified", "fleet_record_ed25519", good.to_uppercase(), 0),
                (Some(machine(2)), "computer", "local_revoked", "fleet_record_ed25519", good.clone(), 0),
                (Some(machine(3)), "computer", "local_verified", "fleet_record_ed25519", "abcd".into(), 0),
                (Some(machine(4)), "computer", "local_verified", "fleet_record_ed25519", "zz".repeat(32), 0),
                (Some(machine(5)), "computer", "local_verified", "seal_x25519", good.clone(), 0),
                (Some(machine(6)), "phone", "local_verified", "fleet_record_ed25519", good.clone(), 0),
                (Some(machine(7)), "computer", "local_verified", "fleet_record_ed25519", good.clone(), 1),
                (None, "computer", "org_member", "fleet_record_ed25519", good.clone(), 0),
                (Some(own.clone()), "computer", "local_verified", "fleet_record_ed25519", good.clone(), 0),
            ] {
                let peer = DeviceKeypair::generate().unwrap().public().to_hex();
                conn.execute(
                    "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class, peer_machine_id)
                     VALUES (?1, ?2, 1, '0', ?3, ?4)",
                    rusqlite::params![peer, provenance, class, machine],
                )?;
                conn.execute("INSERT INTO peer_facts VALUES (?1, ?2, 7)", rusqlite::params![peer, withheld])?;
                conn.execute("INSERT INTO peer_keys VALUES (?1, ?2, ?3, 1, 7)", rusqlite::params![peer, kind, key])?;
            }
            Ok(())
        })
        .unwrap();
    drop(legacy);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let keys = std::collections::BTreeSet::from([[0xab; 32]]);
    assert_eq!(
        store.fleet_record_keys_seen().unwrap(),
        BTreeMap::from([(machine(1), keys.clone()), (machine(2), keys)])
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();

    let dir = temp_dir("fleet-record-keys-seen-empty");
    drop(store_at_schema(&dir, FLEET_RECORD_KEYS_SEEN_SCHEMA - 1));
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert!(store.fleet_record_keys_seen().unwrap().is_empty());
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn the_send_queue_can_note_a_refused_revoke_and_keeps_its_rows() {
    let dir = temp_dir("fleet-revoke-refused-migration");
    let legacy = store_at_schema(&dir, FLEET_REVOKE_REFUSED_SCHEMA - 1);
    legacy
        .with_conn(|conn| {
            conn.execute_batch(
                "INSERT INTO fleet_outbox VALUES ('fleet', 'revoke', 'r', 'digest-r', 'guard', x'01', NULL, NULL);
                 INSERT INTO fleet_outbox VALUES ('fleet', 'answer', 'a', 'digest-a', 'guard', x'02', NULL, NULL);
                 INSERT INTO fleet_outbox VALUES ('fleet', 'deny', 'd', 'digest-d', 'guard', x'03', x'04', NULL);
                 INSERT INTO fleet_outbox VALUES ('fleet', 'deny', 'n', 'digest-n', 'guard', x'05', x'06', 'never');",
            )
        })
        .unwrap();
    drop(legacy);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let rows = store.fleet_publications("fleet").unwrap();
    let row = |row: &FleetPublication| (row.kind.clone(), row.value.clone(), row.payload.clone());
    assert_eq!(
        rows.iter().map(row).collect::<Vec<_>>(),
        [
            ("deny".into(), vec![3], Some(vec![4])),
            ("revoke".into(), vec![1], None),
            ("answer".into(), vec![2], None),
        ]
    );
    let refused = |id: &str, digest: &str| {
        let row = store.fleet_local_record("fleet", id, digest).unwrap();
        row.unwrap().refused
    };
    assert_eq!(refused("n", "digest-n").as_deref(), Some("never"));

    let revoke = &rows[1];
    assert!(store
        .fleet_removal_refused("fleet", revoke, "revoke.r", "unknown")
        .unwrap());
    assert_eq!(refused("r", "digest-r").as_deref(), Some("unknown"));
    assert_eq!(store.fleet_publications("fleet").unwrap().len(), 2);
    // An answer is never refused for good.
    assert!(store
        .fleet_removal_refused("fleet", &rows[2], "result", "unknown")
        .is_err());

    // The guard asks for it once more.
    store
        .fleet_queue_revoke("fleet", "r", "digest-r", "guard", &[1])
        .unwrap();
    assert_eq!(refused("r", "digest-r"), None);
    // One that was on a hub is only missing on this one, so it isn't refused for good.
    store
        .fleet_keep_removals(
            "fleet",
            &[FleetRemoval {
                key: "revoke.r",
                hash: "hash",
                record_digest: Some("digest-r"),
                container: &[7],
                is_checked: true,
            }],
            &[],
        )
        .unwrap();
    assert!(!store
        .fleet_removal_refused("fleet", revoke, "revoke.r", "unknown")
        .unwrap());
    assert_eq!(refused("r", "digest-r"), None);
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn fleet_deny_migration_keeps_what_waits_to_be_published() {
    let dir = temp_dir("fleet-deny-migration");
    let legacy = store_at_schema(&dir, FLEET_DENY_SCHEMA - 1);
    legacy
        .with_conn(|conn| {
            conn.execute_batch(
                "INSERT INTO fleet_outbox VALUES ('fleet', 'revoke', 'r', 'digest-r', 'guard', x'01');
                 INSERT INTO fleet_outbox VALUES ('fleet', 'answer', 'a', 'digest-a', 'guard', x'02');",
            )
        })
        .unwrap();
    drop(legacy);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let rows: Vec<_> = store
        .fleet_publications("fleet")
        .unwrap()
        .into_iter()
        .map(|row| {
            (
                row.kind,
                row.id,
                row.digest,
                row.issuer,
                row.value,
                row.payload,
            )
        })
        .collect();
    let row = |kind: &str, id: &str, value: u8| {
        let digest = format!("digest-{id}");
        (
            kind.into(),
            id.into(),
            digest,
            "guard".into(),
            vec![value],
            None,
        )
    };
    assert_eq!(rows, [row("revoke", "r", 1), row("answer", "a", 2)]);
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

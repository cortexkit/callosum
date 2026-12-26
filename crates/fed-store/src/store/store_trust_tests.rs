use super::*;

#[test]
fn restored_store_outbound_call_gets_its_own_result() {
    use cortexkit_fed_client::ClientStore;

    let origin_dir = temp_dir("restored-origin");
    let peer_dir = temp_dir("unrestored-peer");
    let origin_descriptor = descriptor(&origin_dir);
    let database = origin_dir.join("store.db");
    let backup = origin_dir.join("backup.db");
    let (pairing_incarnation, generation) = {
        let origin = FedStore::open_for_serving(&origin_descriptor).unwrap();
        (
            origin.incarnation().to_owned(),
            origin.next_catalog_generation().unwrap(),
        )
    };
    // The last SQLite connection checkpointed the database on close.
    std::fs::copy(&database, &backup).unwrap();
    let peer = FedStore::open_for_serving(&descriptor(&peer_dir)).unwrap();
    let call = |origin: &FedStore, body: &[u8]| {
        let effect = EffectRef {
            incarnation: origin.local_identity().unwrap().incarnation,
            seq: origin.next_sequence().unwrap(),
        };
        let admitted = peer
            .ledger_admit_typed("origin", &effect, 32, 4, 1024, 0, None, &mut || true)
            .unwrap();
        assert_eq!(admitted.decision, LedgerAdmitDecision::Admit);
        peer.ledger_record("origin", &effect, "response", body, false, 0)
            .unwrap();
        effect
    };
    let post_backup = {
        let origin = FedStore::open_for_serving(&origin_descriptor).unwrap();
        call(&origin, b"post-backup")
    };
    std::fs::copy(&backup, &database).unwrap();
    let restored = FedStore::open_for_serving(&origin_descriptor).unwrap();
    let after_restore = call(&restored, b"after restore");
    assert_eq!(after_restore.seq, post_backup.seq, "exercise seq reuse");
    assert_ne!(after_restore.incarnation, post_backup.incarnation);
    assert_eq!(restored.incarnation(), pairing_incarnation);
    assert!(restored.next_catalog_generation().unwrap() > generation);
    for (effect, body) in [
        (post_backup, b"post-backup".as_slice()),
        (after_restore.clone(), b"after restore".as_slice()),
    ] {
        assert_eq!(
            peer.ledger_lookup("origin", &effect).unwrap(),
            LedgerAnswer::Recorded {
                kind: "response".into(),
                body: body.to_vec(),
                binary: false,
            }
        );
    }
    let epoch = restored.ledger_epoch().to_owned();
    drop(restored);
    let offline = FedStore::open(&origin_descriptor).unwrap();
    assert_eq!(offline.effect_incarnation(), after_restore.incarnation);
    assert_eq!(offline.ledger_epoch(), epoch);
    drop((offline, peer));
    for path in [origin_dir, peer_dir] {
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn trust_export_omits_start_namespaces() {
    let source = temp_dir("serving-proof-trust-source");
    let target = temp_dir("serving-proof-trust-target");
    let (effect_incarnation, ledger_epoch) = {
        let serving = FedStore::open_for_serving(&descriptor(&source)).unwrap();
        assert_ne!(serving.effect_incarnation(), serving.incarnation());
        (
            serving.effect_incarnation().to_owned(),
            serving.ledger_epoch().to_owned(),
        )
    };
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let json = std::str::from_utf8(&artifact.bytes).unwrap();
    assert!(!json.contains(&effect_incarnation));
    assert!(!json.contains(&ledger_epoch));
    import_trust_document(&artifact.bytes, &target, None).unwrap();
    let restored = FedStore::open_for_serving(&descriptor(&target)).unwrap();
    assert_ne!(restored.effect_incarnation(), effect_incarnation);
    assert_ne!(restored.ledger_epoch(), ledger_epoch);
    drop(restored);
    for path in [source, target] {
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn paired_device_configuration_trust_round_trip_and_cli_commit() {
    let source = temp_dir("paired-device-config-trust");
    let store = FedStore::open(&descriptor(&source)).unwrap();
    let key = DeviceKeypair::generate().unwrap().public();
    let path = source.join("store.db");
    device_configuration_cli_write(&path, |state| {
        state.groups.insert(
            "phone".into(),
            PermissionGroup {
                expose: vec![serde_json::json!({"module":"calendar","tool":"read"})],
                share_operations: vec![serde_json::json!({"module":"notes","operation":"read"})],
            },
        );
        state.devices.push(PairedDevice {
            public_key: key,
            name: "My phone".into(),
            address: Some("phone.local:7841".into()),
            bind_session: "personal".into(),
            permission_group: Some("phone".into()),
        });
        state
            .remote_pair_groups
            .insert("phone".into(), "phone".into());
        Ok(())
    })
    .unwrap();
    let expected = store.device_configuration().unwrap();
    assert_eq!(expected.revision, 1);
    assert_eq!(device_configuration_cli_read(&path).unwrap(), expected);
    drop(store);
    let backup = export_trust_document(&path).unwrap();
    let target = temp_dir("paired-device-config-restored");
    import_trust_document(&backup.bytes, &target, None).unwrap();
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    assert_eq!(restored.device_configuration().unwrap(), expected);
    drop(restored);
    for path in [source, target] {
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn alfonso_coordination_trust_restore_applies_legacy_default_and_keeps_off() {
    check_fixed_share_trust_restore(
        94,
        "prefrontal",
        "alfonso-coordination",
        &["fleet.board_item", "fleet.waits_on", "fleet.workspace_read"],
        "peer_sharing_alfonso_coordination_default_v1",
    );
}

#[test]
fn spending_figures_trust_restore_applies_legacy_default_and_keeps_off() {
    check_fixed_share_trust_restore(
        97,
        "astrocyte",
        "spending-figures",
        &["spend.share.read"],
        "peer_sharing_spending_figures_default_v1",
    );
}

#[test]
fn backup_join_trust_restore_applies_legacy_default_and_keeps_off() {
    check_fixed_share_trust_restore(
        100,
        "engram",
        "backup-join",
        &["engram.join_request", "engram.join_status"],
        "peer_sharing_backup_join_default_v1",
    );
}

fn check_fixed_share_trust_restore(
    legacy_version: u32,
    module: &str,
    share: &str,
    operations: &[&str],
    marker: &str,
) {
    use crate::sharing::Approval;

    let source = temp_dir("fixed-share-legacy-trust");
    let legacy = store_at_schema(&source, legacy_version);
    let [computer, off, app] = std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    legacy.with_conn(|conn| {
        for (peer, class) in [(computer, "computer"), (off, "computer"), (app, "app")] {
            conn.execute(
                "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class)
                 VALUES (?1, 'local_verified', 1, '0', ?2)",
                rusqlite::params![peer.to_hex(), class],
            )?;
        }
        conn.execute(
            "INSERT INTO peer_sharing (peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind)
             VALUES (?1, ?2, ?3, '[]', '', 'off')",
            rusqlite::params![off.to_hex(), module, share],
        )?;
        Ok(())
    }).unwrap();
    drop(legacy);

    let key = (module.into(), share.into());
    let expected = Approval::Snapshot(operations.iter().map(|op| (*op).into()).collect());
    let assert_restored = |root: &Path| {
        let restored = FedStore::open(&descriptor(root)).unwrap();
        assert_eq!(
            restored.sharing_approvals(computer).unwrap().get(&key),
            Some(&expected)
        );
        assert_eq!(
            restored.sharing_approvals(off).unwrap().get(&key),
            Some(&Approval::Off)
        );
        assert!(!restored.sharing_approvals(app).unwrap().contains_key(&key));
    };

    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let target = temp_dir("fixed-share-legacy-import");
    import_trust_document(&artifact.bytes, &target, None).unwrap();
    assert_restored(&target);

    let artifact = export_trust_document(&target.join("store.db")).unwrap();
    let document: TrustDocument = serde_json::from_slice(&artifact.bytes).unwrap();
    assert!(document.tables["fed_migration_markers"]
        .iter()
        .any(|row| row.get("name") == Some(&TrustSqlValue::Text(marker.into()))));
    let roundtrip = temp_dir("fixed-share-trust-roundtrip");
    import_trust_document(&artifact.bytes, &roundtrip, None).unwrap();
    assert_restored(&roundtrip);

    let backup = temp_dir("fixed-share-backup-restore");
    std::fs::copy(target.join("store.db"), backup.join("store.db")).unwrap();
    assert_restored(&backup);

    for dir in [source, target, roundtrip, backup] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn hub_default_pre71_trust_import_and_current_opt_out_roundtrip() {
    let source = temp_dir("hub-default-old-trust");
    let store = FedStore::open(&descriptor(&source)).unwrap();
    let [computer, phone] = std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    store.store.with_conn(|conn| {
        for (peer, class) in [(computer, "computer"), (phone, "phone")] {
            conn.execute("INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class) VALUES (?1, 'local_verified', 1, '0', ?2)", rusqlite::params![peer.to_hex(), class])?;
        }
        Ok(())
    }).unwrap();
    drop(store);
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let mut document: TrustDocument = serde_json::from_slice(&artifact.bytes).unwrap();
    document.schema_version = 70;
    document.tables.remove("approval_key_removals");
    remove_paired_device_tables(&mut document);
    document.tables.remove("device_access_choices");
    document.tables.remove("device_access_revisions");
    document
        .tables
        .get_mut("fed_migration_markers")
        .unwrap()
        .retain(|row| {
            row.get("name") != Some(&TrustSqlValue::Text("peer_sharing_hub_default_v1".into()))
        });
    document.digest = trust_digest(&document).unwrap();
    let target = temp_dir("hub-default-old-restored");
    import_trust_document(&serde_json::to_vec(&document).unwrap(), &target, None).unwrap();
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    let hub = ("ckbus".into(), "hub".into());
    assert_eq!(
        restored.sharing_approvals(computer).unwrap()[&hub],
        crate::sharing::Approval::Snapshot(BTreeSet::from([
            "ckbus.hub_leaf_issue".into(),
            "ckbus.hub_status".into()
        ]))
    );
    assert!(!restored
        .sharing_approvals(phone)
        .unwrap()
        .contains_key(&hub));
    restored
        .sharing_set(computer, "ckbus", "hub", None)
        .unwrap();
    drop(restored);
    let artifact = export_trust_document(&target.join("store.db")).unwrap();
    let document: TrustDocument = serde_json::from_slice(&artifact.bytes).unwrap();
    assert!(document.tables["fed_migration_markers"]
        .iter()
        .any(|row| row.get("name")
            == Some(&TrustSqlValue::Text("peer_sharing_hub_default_v1".into()))));
    let roundtrip = temp_dir("hub-default-off-restored");
    import_trust_document(&artifact.bytes, &roundtrip, None).unwrap();
    let restored = FedStore::open(&descriptor(&roundtrip)).unwrap();
    assert_eq!(
        restored.sharing_approvals(computer).unwrap()[&hub],
        crate::sharing::Approval::Off
    );
    drop(restored);
    for dir in [source, target, roundtrip] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}
use std::{sync::mpsc, thread, time::Duration};

#[test]
fn vault_default_trust_restore_preserves_on_off_and_rollout_marker() {
    let source = temp_dir("vault-default-trust");
    let store = FedStore::open(&descriptor(&source)).unwrap();
    let [on, off] = std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    for peer in [on, off] {
        store.store.with_conn(|conn| {
            conn.execute("INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class) VALUES (?1, 'local_verified', 1, '0', 'computer')", [peer.to_hex()])?;
            Ok(())
        }).unwrap();
    }
    store
        .sharing_set(
            on,
            "claustrum",
            "vault",
            Some(&BTreeSet::from(["old".into()])),
        )
        .unwrap();
    store.sharing_set(off, "claustrum", "vault", None).unwrap();
    drop(store);
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let target = temp_dir("vault-default-restored");
    import_trust_document(&artifact.bytes, &target, None).unwrap();
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    let vault = ("claustrum".into(), "vault".into());
    assert_eq!(
        restored.sharing_approvals(on).unwrap()[&vault],
        crate::sharing::Approval::AllDeclared
    );
    assert_eq!(
        restored.sharing_approvals(off).unwrap()[&vault],
        crate::sharing::Approval::Off
    );
    drop(restored);
    let exported = export_trust_document(&target.join("store.db")).unwrap();
    let original: TrustDocument = serde_json::from_slice(&artifact.bytes).unwrap();
    let roundtrip: TrustDocument = serde_json::from_slice(&exported.bytes).unwrap();
    assert_eq!(
        original.tables["peer_sharing"],
        roundtrip.tables["peer_sharing"]
    );
    assert!(roundtrip.tables["fed_migration_markers"]
        .iter()
        .any(|row| row.get("name")
            == Some(&TrustSqlValue::Text("peer_sharing_vault_default_v1".into()))));
    for dir in [source, target] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn vault_default_pre67_trust_import_enables_verified_computers_once() {
    let source = temp_dir("vault-default-old-trust");
    let store = FedStore::open(&descriptor(&source)).unwrap();
    let [computer, unset, phone] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    store.store.with_conn(|conn| {
        for (peer, class) in [(computer, "computer"), (unset, "computer"), (phone, "phone")] {
            conn.execute("INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class) VALUES (?1, 'local_verified', 1, '0', ?2)", rusqlite::params![peer.to_hex(), class])?;
        }
        Ok(())
    }).unwrap();
    store
        .sharing_set(
            computer,
            "claustrum",
            "vault",
            Some(&BTreeSet::from(["old".into()])),
        )
        .unwrap();
    drop(store);
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let mut document: TrustDocument = serde_json::from_slice(&artifact.bytes).unwrap();
    document.schema_version = 66;
    document.tables.remove("approval_key_removals");
    remove_paired_device_tables(&mut document);
    document.tables.remove("device_access_choices");
    document.tables.remove("device_access_revisions");
    for row in document.tables.get_mut("peer_sharing").unwrap() {
        row.remove("approval_kind");
    }
    document
        .tables
        .get_mut("fed_migration_markers")
        .unwrap()
        .retain(|row| {
            row.get("name") != Some(&TrustSqlValue::Text("peer_sharing_vault_default_v1".into()))
        });
    document.digest = trust_digest(&document).unwrap();
    let target = temp_dir("vault-default-old-restored");
    import_trust_document(&serde_json::to_vec(&document).unwrap(), &target, None).unwrap();
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    let vault = ("claustrum".into(), "vault".into());
    assert_eq!(
        restored.sharing_approvals(computer).unwrap()[&vault],
        crate::sharing::Approval::AllDeclared
    );
    assert_eq!(
        restored.sharing_approvals(unset).unwrap()[&vault],
        crate::sharing::Approval::AllDeclared
    );
    assert!(restored.sharing_approvals(phone).unwrap().is_empty());
    restored
        .sharing_set(computer, "claustrum", "vault", None)
        .unwrap();
    drop(restored);
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    assert_eq!(
        restored.sharing_approvals(computer).unwrap()[&vault],
        crate::sharing::Approval::Off
    );
    drop(restored);
    for dir in [source, target] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}
fn exported_empty_trust_document(tag: &str) -> (std::path::PathBuf, Vec<u8>) {
    let source = temp_dir(tag);
    drop(FedStore::open(&descriptor(&source)).unwrap());
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    (source, artifact.bytes)
}

fn seed_join_notice(dir: &std::path::Path, with_outbox: bool) {
    let store = FedStore::open(&descriptor(dir)).unwrap();
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO rdv_join_notices
                     (join_event_id, device_pubkey, device_name, platform, issued_at_ms)
                 VALUES ('notice-1', ?1, 'Phone', 'macOS', '1')",
                ["a1".to_owned() + &"00".repeat(31)],
            )?;
            if with_outbox {
                conn.execute(
                    "INSERT INTO rdv_ack_outbox (join_event_id, requested_at_ms)
                     VALUES ('notice-1', 1)",
                    [],
                )?;
            }
            Ok(())
        })
        .unwrap();
}

fn ephemeral_notice_counts(dir: &std::path::Path) -> (i64, i64) {
    let store = FedStore::open(&descriptor(dir)).unwrap();
    let counts = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT (SELECT COUNT(*) FROM rdv_join_notices),
                        (SELECT COUNT(*) FROM rdv_ack_outbox)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
        })
        .unwrap();
    drop(store);
    counts
}

fn insert_pending_roster_row(conn: &rusqlite::Connection, peer: &str) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO roster
             (peer_pubkey_hex, provenance, roster_version, device_epoch)
         VALUES (?1, 'local_pending', 1, '0')",
        [peer],
    )?;
    Ok(())
}

#[test]
fn trust_import_serializes_pairing_across_check_and_commit() {
    let (source, document) = exported_empty_trust_document("trust-import-pair-lock-source");
    let target = temp_dir("trust-import-pair-lock-target");
    drop(FedStore::open(&descriptor(&target)).unwrap());
    let setup = rusqlite::Connection::open(target.join("store.db")).unwrap();
    let journal_mode: String = setup
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
    drop(setup);
    let (checked_tx, checked_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let hook_target = target.clone();
    *TRUST_IMPORT_AFTER_EMPTY_CHECK_HOOK.lock().unwrap() = Some((
        hook_target,
        Box::new(move || {
            checked_tx.send(()).unwrap();
            resume_rx.recv().unwrap();
        }),
    ));

    let import_target = target.clone();
    let import_thread =
        thread::spawn(move || import_trust_document(&document, &import_target, None));
    checked_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("import must reach its empty-target check");

    // This uncoordinated writer proves the check's SQLite transaction already
    // owns the write reservation while import pauses after checking emptiness.
    let direct_peer = DeviceKeypair::generate().unwrap().public().to_hex();
    let direct = rusqlite::Connection::open(target.join("store.db")).unwrap();
    direct.busy_timeout(Duration::ZERO).unwrap();
    let direct_write = insert_pending_roster_row(&direct, &direct_peer);
    let direct_writer_was_blocked = matches!(
        direct_write.as_ref().err(),
        Some(rusqlite::Error::SqliteFailure(error, _))
            if matches!(
                error.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            )
    );
    drop(direct);

    // The real pairing paths take this journal lock before their SQLite write.
    // They cannot commit a roster row until import finishes verification.
    let paired_peer = DeviceKeypair::generate().unwrap().public().to_hex();
    let pairing_target = target.clone();
    let paired_peer_for_thread = paired_peer.clone();
    let (pair_attempt_tx, pair_attempt_rx) = mpsc::channel();
    let (pair_result_tx, pair_result_rx) = mpsc::channel();
    let pairing_thread = thread::spawn(move || {
        pair_attempt_tx.send(()).unwrap();
        let result = (|| -> Result<(), String> {
            let _journal = lock_roster_retirement_journal(&pairing_target)
                .map_err(|error| error.to_string())?;
            let mut conn = rusqlite::Connection::open(pairing_target.join("store.db"))
                .map_err(|error| error.to_string())?;
            let transaction = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| error.to_string())?;
            insert_pending_roster_row(&transaction, &paired_peer_for_thread)
                .map_err(|error| error.to_string())?;
            transaction.commit().map_err(|error| error.to_string())
        })();
        pair_result_tx.send(result).unwrap();
    });
    pair_attempt_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("pairing writer must attempt the journal lock");
    let pair_result_while_import_locked =
        pair_result_rx.recv_timeout(Duration::from_millis(50)).ok();

    resume_tx.send(()).unwrap();
    let import_result = import_thread.join().unwrap();
    let pairing_waited_for_import = pair_result_while_import_locked.is_none();
    let pair_result = match pair_result_while_import_locked {
        Some(result) => result,
        None => pair_result_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("pairing writer must finish after import releases the journal lock"),
    };
    pairing_thread.join().unwrap();

    assert!(
        direct_writer_was_blocked,
        "the empty check and import write must share an IMMEDIATE transaction; got {direct_write:?}"
    );
    assert!(
        pairing_waited_for_import,
        "pairing must wait while import holds the retirement journal lock"
    );
    assert!(
        import_result.is_ok(),
        "the import must verify and commit before pairing can add its row: {import_result:?}"
    );
    assert!(
        pair_result.is_ok(),
        "serialized pairing should commit: {pair_result:?}"
    );

    let store = FedStore::open(&descriptor(&target)).unwrap();
    let rows = store
        .store
        .with_conn(|conn| {
            let paired: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM roster WHERE peer_pubkey_hex = ?1)",
                [&paired_peer],
                |row| row.get(0),
            )?;
            let direct: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM roster WHERE peer_pubkey_hex = ?1)",
                [&direct_peer],
                |row| row.get(0),
            )?;
            Ok((paired, direct))
        })
        .unwrap();
    assert_eq!(rows, (true, false));
    drop(store);
    std::fs::remove_dir_all(source).ok();
    std::fs::remove_dir_all(target).ok();
}

#[test]
fn probe_f05_04_import_over_pending_ack_outbox() {
    let (source, document) = exported_empty_trust_document("f05-04-source");

    let notice_only = temp_dir("f05-04-notice-only");
    seed_join_notice(&notice_only, false);
    assert!(import_trust_document(&document, &notice_only, None).is_ok());
    assert_eq!(ephemeral_notice_counts(&notice_only), (0, 0));

    let pending_ack = temp_dir("f05-04-pending-ack");
    seed_join_notice(&pending_ack, true);
    import_trust_document(&document, &pending_ack, None)
        .expect("child ack-outbox rows must be deleted before their join notices");
    assert_eq!(ephemeral_notice_counts(&pending_ack), (0, 0));

    std::fs::remove_dir_all(source).ok();
    std::fs::remove_dir_all(notice_only).ok();
    std::fs::remove_dir_all(pending_ack).ok();
}

#[test]
fn racing_journal_creator_is_treated_as_success() {
    let dir = temp_dir("journal-create-race");
    let journal_path = dir.join(ROSTER_RETIREMENTS_JOURNAL);
    let result = create_roster_retirement_journal_file(&journal_path, |path| {
        let created = OpenOptions::new().write(true).create_new(true).open(path)?;
        drop(created);
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "simulated competing creator",
        ))
    })
    .unwrap();

    assert!(
        result.is_none(),
        "a competing creator already ensured the file"
    );
    assert!(journal_path.exists());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn missing_store_refuses_journal_lock_without_creating_paths() {
    let parent = temp_dir("missing-store-parent");
    let missing_store_dir = parent.join("mistyped-store");
    let missing_store_path = missing_store_dir.join("store.db");

    let error = lock_roster_retirement_journal(&missing_store_dir)
        .expect_err("a missing store must be refused before the journal is created");
    assert!(
        error.to_string().contains("does not exist"),
        "refusal should identify the missing store, not a journal open failure: {error}"
    );
    assert!(!missing_store_path.exists());
    assert!(!missing_store_dir.exists());
    std::fs::remove_dir_all(parent).ok();
}

#[cfg(unix)]
#[test]
fn new_roster_retirement_journal_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("journal-owner-only");
    ensure_roster_retirement_journal(&dir).unwrap();
    let mode = std::fs::metadata(dir.join(ROSTER_RETIREMENTS_JOURNAL))
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode, 0o600, "the roster journal contains peer keys");
    std::fs::remove_dir_all(dir).ok();
}

/// A target directory with the store file an import writes into, plus the
/// trust document that import reads.
fn import_target(tag: &str) -> (std::path::PathBuf, Vec<u8>) {
    let source = temp_dir(&format!("{tag}-source"));
    drop(FedStore::open(&descriptor(&source)).unwrap());
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let target = temp_dir(&format!("{tag}-target"));
    drop(FedStore::open(&descriptor(&target)).unwrap());
    (target, artifact.bytes)
}

/// The import takes the target's lease before it reads the store, so a writer
/// that opens the store while the import runs is refused that lease and the
/// import still finishes cleanly.
#[test]
fn an_import_holds_its_lease_while_it_writes() {
    let (target, document) = import_target("trust-import-lease-held");
    let store_path = target.join("store.db");
    let refused_while_importing = Arc::new(std::sync::Mutex::new(None));
    let overlap = Arc::new(std::sync::Barrier::new(2));
    let refused_for_hook = Arc::clone(&refused_while_importing);
    let overlap_for_hook = Arc::clone(&overlap);
    arm_trust_import_fault(&target, TrustImportFaultPoint::AfterLease, move || {
        let opened = FedStore::open(&trust_store_descriptor(&store_path));
        *refused_for_hook.lock().unwrap() = Some(opened.is_err());
        overlap_for_hook.wait();
        None
    });

    let import = std::thread::spawn(move || import_trust_document(&document, &target, None));
    overlap.wait();
    let imported = import.join().unwrap();
    assert!(
        imported.is_ok(),
        "a store that nobody else opens must import: {imported:?}"
    );
    assert!(
        refused_while_importing
            .lock()
            .unwrap()
            .take()
            .expect("the hook ran"),
        "another handle must be refused the lease while the import holds it"
    );
}

/// A retirement whose commit fails must still leave its journal entry, so a
/// later import retires the peer again.
#[test]
fn a_failed_retirement_commit_keeps_its_journal_entry() {
    let dir = temp_dir("roster-retirement-fault");
    let peer = DeviceKeypair::generate().unwrap().public();
    let peer_hex = peer.to_hex();
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    store
        .store
        .with_conn(|connection| insert_pending_roster_row(connection, &peer_hex))
        .unwrap();
    let store_path = dir.join("store.db");
    drop(store);

    arm_roster_retirement_before_commit_fault(&peer_hex);
    let failed = rdv_cli_retire_roster_entry(&store_path, &peer_hex, 1, false).unwrap_err();
    assert_eq!(
        failed.to_string(),
        "storage backend: injected fault after journal append and before commit"
    );

    let journal = std::fs::read_to_string(dir.join("roster-retirements.jsonl")).unwrap();
    assert!(
        journal.contains(&peer_hex),
        "the journal entry must be on disk before the commit it guards"
    );
    let reopened = FedStore::open(&descriptor(&dir)).unwrap();
    assert!(
        reopened.roster_entry(peer).unwrap().is_some(),
        "the failed commit must have rolled the retirement back"
    );
}

/// A pairing confirmation that fails between its ceremony bookkeeping and its
/// commit must grant nothing and keep the window and ceremony it consumed.
#[test]
fn a_failed_pairing_confirmation_leaves_its_window_and_ceremony() {
    let dir = temp_dir("pairing-fault-before-commit");
    let peer = DeviceKeypair::generate().unwrap().public();
    let peer_hex = peer.to_hex();
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    store
        .store
        .with_conn(|connection| insert_pending_roster_row(connection, &peer_hex))
        .unwrap();
    let store_path = dir.join("store.db");
    rdv_cli_begin_pairing_ceremony(&store_path, peer, now_unix_ms() + 600_000).unwrap();
    let before = pairing_rows(&store);
    assert_eq!(
        before.len(),
        2,
        "a window and its ceremony must both be open"
    );

    arm_pairing_before_commit_fault(&peer.to_hex());
    let failed = rdv_cli_confirm_pairing_ceremony(&store_path, peer).unwrap_err();
    assert_eq!(
        failed.to_string(),
        "storage backend: injected pairing fault before commit"
    );
    assert_eq!(
        pairing_rows(&store),
        before,
        "a failed confirmation must leave the window and ceremony in place"
    );
    drop(store);
    let reopened = FedStore::open(&descriptor(&dir)).unwrap();
    assert!(
        reopened.roster_entry(peer).unwrap().is_some_and(|entry| {
            !matches!(entry.provenance, Provenance::Local(LocalTrust::Verified))
        }),
        "a failed confirmation must not have granted trust"
    );
}

/// The pairing window and ceremony rows, as a comparable listing.
fn pairing_rows(store: &FedStore) -> Vec<(String, String)> {
    store
        .store
        .with_conn(|connection| {
            let mut statement = connection.prepare(
                "SELECT 'window', peer_pubkey_hex FROM rdv_pairing_windows
                 UNION ALL
                 SELECT 'ceremony', peer_pubkey_hex FROM rdv_pairing_ceremonies
                 ORDER BY 1, 2",
            )?;
            let rows = statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .unwrap()
}

/// A pairing whose commit fails must not write the Repair record that would
/// cancel an earlier Retire: the import of an old or a post-retirement trust
/// document must both keep the retired peer out.
#[test]
fn failed_repair_does_not_unretire_an_old_trust_document() {
    let source = temp_dir("failed-repair-source");
    let path = source.join("store.db");
    let store = FedStore::open(&descriptor(&source)).unwrap();
    let peer = DeviceKeypair::generate().unwrap().public();
    let peer_hex = peer.to_hex();
    let entry = store
        .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    drop(store);
    let old = export_trust_document(&path).unwrap().bytes;
    rdv_cli_retire_roster_entry(&path, &peer_hex, entry.roster_version, false).unwrap();
    let post_retirement = export_trust_document(&path).unwrap().bytes;

    rdv_cli_begin_pairing_ceremony(&path, peer, now_unix_ms() + 600_000).unwrap();
    arm_pairing_before_commit_fault(&peer_hex);
    let failed = rdv_cli_confirm_pairing_ceremony(&path, peer).unwrap_err();
    assert_eq!(
        failed.to_string(),
        "storage backend: injected pairing fault before commit"
    );
    let source_store = FedStore::open(&descriptor(&source))
        .expect("store must be openable after the failed pairing");
    assert!(source_store.roster_entry(peer).unwrap().is_none());
    drop(source_store);

    for (name, bytes) in [("old", old), ("post", post_retirement)] {
        let target = temp_dir(&format!("failed-repair-{name}"));
        std::fs::copy(
            source.join("roster-retirements.jsonl"),
            target.join("roster-retirements.jsonl"),
        )
        .unwrap();
        import_trust_document(&bytes, &target, None).unwrap();
        let restored = FedStore::open(&descriptor(&target)).unwrap();
        assert!(
            restored.roster_entry(peer).unwrap().is_none(),
            "a failed Repair must not suppress retirement in the {name} document"
        );
    }
}

/// Trust already in the target must be refused in the lease window, and that
/// refusal must come from the re-check under the write handle rather than from
/// the preflight read: a row written after the preflight passes is only seen
/// by the re-check, so this asserts the refusal's reason, not just its exit.
#[test]
fn trust_import_rechecks_emptiness_under_its_lease() {
    let (target, document) = import_target("trust-import-lease-window");
    let store_path = target.join("store.db");
    // A key no document row carries, so the raced row can only be refused by
    // the emptiness gate.
    let raced_peer = format!("5a{}", "5a".repeat(31));
    let raced_for_hook = raced_peer.clone();
    let store_path_for_hook = store_path.clone();
    arm_trust_import_fault(&target, TrustImportFaultPoint::AfterLease, move || {
        let connection = rusqlite::Connection::open(&store_path_for_hook).unwrap();
        connection
            .execute(
                "INSERT INTO roster
                     (peer_pubkey_hex, provenance, roster_version, device_epoch)
                 VALUES (?1, 'local_pending', 1, '0')",
                [raced_for_hook.as_str()],
            )
            .unwrap();
        None
    });

    let refused = import_trust_document(&document, &target, None).unwrap_err();
    let message = refused.to_string();
    assert!(
        message.contains("roster") && message.contains("not empty"),
        "the re-check under the write handle must be what refuses the import: {message}"
    );
    let connection = rusqlite::Connection::open(&store_path).unwrap();
    let rows: i64 = connection
        .query_row("SELECT COUNT(*) FROM roster", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        rows, 1,
        "a refused import must leave only the row that landed in the window"
    );
}

#[test]
fn trust_import_fences_a_committed_empty_document() {
    let (target, document) = import_target("trust-empty-committed");
    arm_trust_import_fault(&target, TrustImportFaultPoint::AfterCommit, || {
        Some(trust_error("interrupted before writing receipt"))
    });
    let first = import_trust_document(&document, &target, None).unwrap_err();
    assert!(first
        .to_string()
        .contains("interrupted before writing receipt"));
    assert!(!target.join("trust-import.json").exists());
    let incarnation = || {
        let conn = rusqlite::Connection::open(target.join("store.db")).unwrap();
        conn.query_row("SELECT incarnation FROM fed_identity", [], |row| {
            row.get::<_, String>(0)
        })
        .unwrap()
    };
    let committed = incarnation();
    let replay = import_trust_document(&document, &target, None);
    assert!(replay.is_err_and(|error| error.to_string().contains("already committed")));
    assert_eq!(incarnation(), committed);
}

#[test]
fn trust_import_rechecks_the_commit_marker_under_its_lease() {
    let (target, document) = import_target("trust-empty-marker-race");
    let store_path = target.join("store.db");
    arm_trust_import_fault(&target, TrustImportFaultPoint::AfterLease, move || {
        let conn = rusqlite::Connection::open(&store_path).unwrap();
        conn.execute(
            "INSERT INTO fed_migration_markers (name, applied_ms) VALUES (?1, 0)",
            [TRUST_IMPORT_MARKER],
        )
        .unwrap();
        None
    });
    let error = import_trust_document(&document, &target, None).unwrap_err();
    assert!(error.to_string().contains("already committed"), "{error}");
    assert!(!target.join("trust-import.json").exists());
}

#[test]
fn receipt_failure_says_trust_import_committed_and_retry_is_unsafe() {
    let (target, document) = import_target("trust-receipt-failure");
    let receipt_path = target.join("trust-import.json");
    std::fs::create_dir(&receipt_path).unwrap();
    let error = import_trust_document(&document, &target, None).unwrap_err();
    let conn = rusqlite::Connection::open(target.join("store.db")).unwrap();
    let committed: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM fed_migration_markers WHERE name = ?1)",
            [TRUST_IMPORT_MARKER],
            |row| row.get(0),
        )
        .unwrap();
    assert!(committed);
    let message = error.to_string();
    assert!(message.contains("trust import committed"), "{message}");
    assert!(message.contains("write trust import sidecar"), "{message}");
    assert!(message.contains("do not retry on this target"), "{message}");
}

/// A refused post-commit verification must not look like a verified import.
#[test]
fn a_refused_verification_leaves_no_success_shaped_sidecar() {
    let (target, document) = import_target("trust-post-verify");
    let store_path = target.join("store.db");
    arm_trust_import_fault(&target, TrustImportFaultPoint::AfterCommit, move || {
        // The verification counts each imported table; a row that arrived
        // after the commit is exactly what it is there to catch.
        let connection = rusqlite::Connection::open(&store_path).unwrap();
        connection
            .execute(
                "INSERT INTO roster
                     (peer_pubkey_hex, provenance, roster_version, device_epoch)
                 VALUES (?1, 'local_pending', 1, '0')",
                ["ff".repeat(32)],
            )
            .unwrap();
        None
    });

    let refused = import_trust_document(&document, &target, None).unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("post-import verification failed"),
        "the refusal must come from the verification: {refused}"
    );
    assert!(refused.to_string().contains("trust import committed"));
    assert!(refused.to_string().contains("do not retry on this target"));
    assert!(
        !target.join("trust-import.json").exists(),
        "a refused verification must leave no success-shaped sidecar"
    );
}

/// The import verifies what it committed before it lets go of the store's
/// lease. A daemon can start the moment the lease is free, and the first
/// thing it writes (audit and counter rows) is exactly what the verification
/// refuses, so verifying after that point made a correct import report
/// "committed, but verification failed".
#[test]
fn a_daemon_starting_once_the_lease_is_free_does_not_fail_the_import() {
    let (target, document) = import_target("trust-import-daemon-start");
    let daemon_directory = target.clone();
    arm_trust_import_fault(&target, TrustImportFaultPoint::LeaseReleased, move || {
        // What a starting daemon does: take the lease and serve.
        let daemon = FedStore::open(&descriptor(&daemon_directory)).unwrap();
        daemon
            .append_audit(&AuditEvent {
                ts_unix_ms: now_unix_ms(),
                peer_fingerprint: "daemon".into(),
                incarnation: String::new(),
                seq: 1,
                module: "callosum".into(),
                tool: "startup".into(),
                decision: "allowed".into(),
                outcome: None,
                duration_ms: None,
                detail: None,
            })
            .unwrap();
        None
    });

    let receipt = import_trust_document(&document, &target, None);
    assert!(
        receipt.is_ok(),
        "a daemon that starts after the import let go of the lease must not \
         fail the import: {:?}",
        receipt.err()
    );
    assert!(target.join("trust-import.json").exists());
}

/// Unpairing a configured device that never reached the roster removes its
/// stored row, and that removal must reach the retirement journal like any
/// other: the device configuration is restored trust, so without the line a
/// restore from a backup taken before the unpair puts the device back.
#[test]
fn unpairing_a_device_with_no_roster_row_survives_a_trust_restore() {
    let source = temp_dir("unpair-configured-source");
    let store = FedStore::open(&descriptor(&source)).unwrap();
    let key = DeviceKeypair::generate().unwrap().public();
    let path = source.join("store.db");
    device_configuration_cli_write(&path, |state| {
        state.devices.push(PairedDevice {
            public_key: key,
            name: "Old laptop".into(),
            address: Some("laptop.local:7841".into()),
            bind_session: "fed-peer-old-laptop".into(),
            permission_group: None,
        });
        Ok(())
    })
    .unwrap();
    drop(store);
    let backup = export_trust_document(&path).unwrap();

    assert_eq!(
        rdv_cli_unpair_device(&path, key).unwrap(),
        RosterRetirementOutcome::Retired
    );
    let journal = std::fs::read_to_string(source.join("roster-retirements.jsonl")).unwrap();
    match parse_roster_retirement_journal(&journal)
        .unwrap()
        .as_slice()
    {
        // A key with no roster row has no roster version to record.
        [RosterJournalEntry::Retire {
            peer_pubkey_hex,
            roster_version_retired: 0,
            ..
        }] => assert_eq!(peer_pubkey_hex, &key.to_hex()),
        other => panic!("expected one Retire line for the unpaired key, got {other:?}"),
    }

    let target = temp_dir("unpair-configured-restored");
    std::fs::copy(
        source.join("roster-retirements.jsonl"),
        target.join("roster-retirements.jsonl"),
    )
    .unwrap();
    let receipt = import_trust_document(&backup.bytes, &target, None).unwrap();
    assert_eq!(receipt.retirements_reapplied, 1);
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    assert!(
        restored
            .device_configuration()
            .unwrap()
            .devices
            .iter()
            .all(|device| device.public_key != key),
        "an unpaired device must stay removed after a restore"
    );
    drop(restored);
    for path in [source, target] {
        std::fs::remove_dir_all(path).unwrap();
    }
}

/// A crash during a journal append can leave a final line with no newline.
/// It is treated as never written: the import applies the complete lines, and
/// the next append cuts the torn bytes off first. A torn line used to refuse
/// every later import and pairing until someone edited the journal by hand.
#[test]
fn a_torn_final_journal_line_is_dropped_and_cut_off_by_the_next_append() {
    let source = temp_dir("torn-journal-source");
    let store = FedStore::open(&descriptor(&source)).unwrap();
    let [retired, torn, next] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    for peer in [retired, torn] {
        store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
    }
    drop(store);
    let backup = export_trust_document(&source.join("store.db")).unwrap();

    let complete = format!(
        "{{\"peer_pubkey_hex\":\"{}\",\"roster_version_retired\":1,\"retired_at_ms\":5}}\n",
        retired.to_hex()
    );
    let torn_tail = format!("{{\"peer_pubkey_hex\":\"{}\",\"roster_ver", torn.to_hex());
    let target = temp_dir("torn-journal-target");
    let journal = target.join("roster-retirements.jsonl");
    std::fs::write(&journal, format!("{complete}{torn_tail}")).unwrap();

    let receipt = import_trust_document(&backup.bytes, &target, None).unwrap();
    assert_eq!(receipt.retirements_reapplied, 1);
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    assert!(restored.roster_entry(retired).unwrap().is_none());
    assert!(
        restored.roster_entry(torn).unwrap().is_some(),
        "a torn line was never a committed retirement"
    );
    drop(restored);

    append_roster_retirement_journal(
        &target,
        &RosterJournalEntry::Retire {
            peer_pubkey_hex: next.to_hex(),
            roster_version_retired: 1,
            retired_at_ms: 6,
        },
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(&journal).unwrap(),
        format!(
            "{complete}{{\"peer_pubkey_hex\":\"{}\",\"roster_version_retired\":1,\"retired_at_ms\":6}}\n",
            next.to_hex()
        ),
        "the next append cuts the torn bytes off before writing"
    );
    for path in [source, target] {
        std::fs::remove_dir_all(path).unwrap();
    }
}

/// A crash can leave bytes that are not UTF-8 after the last newline. They
/// are still only a torn append: the import applies the complete lines,
/// pairing repair reads the journal, and the next append cuts them off.
#[test]
fn a_torn_tail_that_is_not_utf8_blocks_no_reader() {
    let source = temp_dir("torn-journal-binary-source");
    let store = FedStore::open(&descriptor(&source)).unwrap();
    let [retired, next] = std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    store
        .roster_commit(retired, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    drop(store);
    let backup = export_trust_document(&source.join("store.db")).unwrap();

    let complete = format!(
        "{{\"peer_pubkey_hex\":\"{}\",\"roster_version_retired\":1,\"retired_at_ms\":5}}\n",
        retired.to_hex()
    );
    let target = temp_dir("torn-journal-binary-target");
    let journal = target.join("roster-retirements.jsonl");
    let mut bytes = complete.clone().into_bytes();
    bytes.extend_from_slice(&[b'{', 0xff, 0xfe, 0x80]);
    std::fs::write(&journal, &bytes).unwrap();

    assert_eq!(read_roster_retirement_journal(&target).unwrap().len(), 1);
    let receipt = import_trust_document(&backup.bytes, &target, None).unwrap();
    assert_eq!(receipt.retirements_reapplied, 1);
    append_roster_retirement_journal(
        &target,
        &RosterJournalEntry::Retire {
            peer_pubkey_hex: next.to_hex(),
            roster_version_retired: 1,
            retired_at_ms: 6,
        },
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(&journal).unwrap(),
        format!(
            "{complete}{{\"peer_pubkey_hex\":\"{}\",\"roster_version_retired\":1,\"retired_at_ms\":6}}\n",
            next.to_hex()
        )
    );
    for path in [source, target] {
        std::fs::remove_dir_all(path).unwrap();
    }
}

/// When a crash lost only the newline, the final line is a whole entry. It
/// counts as written, and the next append writes the missing newline first
/// instead of cutting the entry off.
#[test]
fn a_whole_final_entry_without_its_newline_is_kept() {
    let source = temp_dir("journal-missing-newline-source");
    let store = FedStore::open(&descriptor(&source)).unwrap();
    let [retired, unterminated, next] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    for peer in [retired, unterminated] {
        store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
    }
    drop(store);
    let backup = export_trust_document(&source.join("store.db")).unwrap();

    let line = |peer: PublicKey, at: u64| {
        format!(
            "{{\"peer_pubkey_hex\":\"{}\",\"roster_version_retired\":1,\"retired_at_ms\":{at}}}",
            peer.to_hex()
        )
    };
    let target = temp_dir("journal-missing-newline-target");
    let journal = target.join("roster-retirements.jsonl");
    std::fs::write(
        &journal,
        format!("{}\n{}", line(retired, 5), line(unterminated, 6)),
    )
    .unwrap();

    let receipt = import_trust_document(&backup.bytes, &target, None).unwrap();
    assert_eq!(receipt.retirements_reapplied, 2);
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    assert!(restored.roster_entry(unterminated).unwrap().is_none());
    drop(restored);

    append_roster_retirement_journal(
        &target,
        &RosterJournalEntry::Retire {
            peer_pubkey_hex: next.to_hex(),
            roster_version_retired: 1,
            retired_at_ms: 7,
        },
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(&journal).unwrap(),
        format!(
            "{}\n{}\n{}\n",
            line(retired, 5),
            line(unterminated, 6),
            line(next, 7)
        )
    );
    for path in [source, target] {
        std::fs::remove_dir_all(path).unwrap();
    }
}

/// The append path finds the last newline by reading back from the end, so
/// a torn tail longer than one read chunk is still cut at the right place.
#[test]
fn a_torn_tail_longer_than_a_read_chunk_is_cut_at_the_last_newline() {
    let dir = temp_dir("journal-long-torn-tail");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("store.db"), b"").unwrap();
    let peer = DeviceKeypair::generate().unwrap().public();
    let complete = format!(
        "{{\"peer_pubkey_hex\":\"{}\",\"roster_version_retired\":1,\"retired_at_ms\":5}}\n",
        peer.to_hex()
    );
    let journal = dir.join("roster-retirements.jsonl");
    let mut bytes = complete.clone().into_bytes();
    // Several 4 KiB read chunks of debris after the last newline.
    bytes.extend(std::iter::repeat_n(b'x', 3 * 4096 + 17));
    std::fs::write(&journal, &bytes).unwrap();

    append_roster_retirement_journal(
        &dir,
        &RosterJournalEntry::Repair {
            peer_pubkey_hex: peer.to_hex(),
            at_ms: 9,
        },
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(&journal).unwrap(),
        format!(
            "{complete}{{\"peer_pubkey_hex\":\"{}\",\"repaired\":true,\"at_ms\":9}}\n",
            peer.to_hex()
        )
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// Give a source store an account enrollment, the state that makes an
/// import hold its restored devices.
fn enroll_for_restore_hold(store: &FedStore) {
    store
        .set_enrollment_field("account_id", &serde_json::json!("account-restore"))
        .unwrap();
    store
        .set_enrollment_field(
            "account_signing_key",
            &serde_json::json!(fed_core::rdv::AccountSigningKeyPair::from_seed(
                "restore-hold",
                [9; 32]
            )
            .pin()),
        )
        .unwrap();
}

/// Account removals reach a computer once, so a store restored from an older
/// backup has forgotten the ones it received since. Every device an import
/// restores into an account-enrolled store is therefore held until a signed
/// registry snapshot lists it or the person pairs it again; a snapshot that
/// omits a device leaves it held.
#[test]
fn restored_devices_wait_for_the_account_registry_or_a_new_pairing() {
    let source = temp_dir("restore-hold-source");
    let store = FedStore::open(&descriptor(&source)).unwrap();
    enroll_for_restore_hold(&store);
    let [x, y, configured] = std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    for peer in [x, y] {
        store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
    }
    device_configuration_cli_write(&source.join("store.db"), |state| {
        state.devices.push(PairedDevice {
            public_key: configured,
            name: "Configured".into(),
            address: Some("configured.local:7841".into()),
            bind_session: "fed-peer-configured".into(),
            permission_group: None,
        });
        Ok(())
    })
    .unwrap();
    drop(store);
    let backup = export_trust_document(&source.join("store.db")).unwrap();

    let target = temp_dir("restore-hold-target");
    import_trust_document(&backup.bytes, &target, None).unwrap();
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    assert_eq!(
        restored.trust_restore_unconfirmed_keys().unwrap(),
        std::collections::HashSet::from([x, y, configured]),
        "every restored device row is held, whatever its class or roster state"
    );

    // A snapshot for another account, or one with no account binding,
    // releases nothing; one for this computer's account releases exactly the
    // keys it lists, whether or not they are in its stored rows.
    restored
        .qr_select_vault_credential(true, fed_core::time::now_ms())
        .unwrap();
    let binding = enrollment_cli_account_binding(&target.join("store.db"))
        .unwrap()
        .expect("the restored enrollment binds an account");
    for wrong in [None, Some("another-account")] {
        assert!(restored
            .trust_restore_release_listed(wrong, &[x, y, configured])
            .unwrap()
            .is_empty());
    }
    assert_eq!(
        restored
            .trust_restore_release_listed(Some(&binding), &[y])
            .unwrap(),
        vec![y]
    );
    assert_eq!(
        restored.trust_restore_unconfirmed_keys().unwrap(),
        std::collections::HashSet::from([x, configured]),
        "a signed snapshot releases only the devices it lists"
    );

    let current = restored.roster_entry(x).unwrap().unwrap();
    assert!(roster_cli_compare_and_grant(
        &target.join("store.db"),
        &x.to_hex(),
        None,
        current.roster_version,
    )
    .unwrap());
    assert_eq!(
        restored.trust_restore_unconfirmed_keys().unwrap(),
        std::collections::HashSet::from([configured]),
        "pairing a device again releases it"
    );
    drop(restored);
    for path in [source, target] {
        std::fs::remove_dir_all(path).unwrap();
    }
}

/// An import marks every restored device even when the backup records no
/// account enrollment: an older backup keeps its account only in a
/// credential file the daemon reads after the import. Startup then releases
/// the marks only when the computer is definitely not signed in.
#[test]
fn an_import_without_account_enrollment_still_marks_every_device() {
    let source = temp_dir("restore-hold-unenrolled-source");
    let store = FedStore::open(&descriptor(&source)).unwrap();
    let peer = DeviceKeypair::generate().unwrap().public();
    store
        .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    drop(store);
    let backup = export_trust_document(&source.join("store.db")).unwrap();
    let target = temp_dir("restore-hold-unenrolled-target");
    import_trust_document(&backup.bytes, &target, None).unwrap();
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    let held = std::collections::HashSet::from([peer]);
    assert_eq!(restored.trust_restore_unconfirmed_keys().unwrap(), held);

    for kept in [AccountPresence::SignedIn, AccountPresence::Unknown] {
        assert_eq!(
            restored
                .trust_restore_release_when_not_signed_in(kept)
                .unwrap(),
            held,
            "{kept:?} keeps the hold"
        );
    }
    assert!(restored
        .trust_restore_release_when_not_signed_in(AccountPresence::NotSignedIn)
        .unwrap()
        .is_empty());
    assert!(restored
        .trust_restore_unconfirmed_keys()
        .unwrap()
        .is_empty());
    drop(restored);
    for path in [source, target] {
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn trust_export_and_import_keep_departed_computers_fleet_record_keys() {
    let source = temp_dir("fleet-record-keys-export");
    let (machine, key) = ("1".repeat(32), "ab".repeat(32));
    let store = FedStore::open(&descriptor(&source)).unwrap();
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO fleet_record_keys_seen VALUES (?1, ?2, 7)",
                [&machine, &key],
            )
        })
        .unwrap();
    let seen = store.fleet_record_keys_seen().unwrap();
    assert_eq!(seen[&machine], BTreeSet::from([[0xab; 32]]));
    drop(store);
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let target = temp_dir("fleet-record-keys-import");
    import_trust_document(&artifact.bytes, &target, None).unwrap();
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    assert_eq!(restored.fleet_record_keys_seen().unwrap(), seen);
    drop(restored);

    // A backup from before the table existed.
    let mut document: TrustDocument = serde_json::from_slice(&artifact.bytes).unwrap();
    document.schema_version = FLEET_RECORD_KEYS_SEEN_SCHEMA - 1;
    document.tables.remove("fleet_record_keys_seen");
    document.tables.remove("rdv_peer_accounts");
    document.tables.remove("tap_key_removals");
    document.tables.remove("introduction_marks");
    document.tables.remove("introduced_computers");
    document.digest = trust_digest(&document).unwrap();
    let old_target = temp_dir("fleet-record-keys-import-old");
    import_trust_document(&serde_json::to_vec(&document).unwrap(), &old_target, None).unwrap();
    let restored = FedStore::open(&descriptor(&old_target)).unwrap();
    assert!(restored.fleet_record_keys_seen().unwrap().is_empty());
    drop(restored);
    for dir in [source, target, old_target] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// A store that serves, is signed in to an account, and has these devices paired. The account's
/// list names them.
fn serving_store_with(
    label: &str,
    devices: &[PublicKey],
) -> (std::path::PathBuf, FedStore, String) {
    let dir = temp_dir(label);
    let store = FedStore::open_for_serving(&descriptor(&dir)).unwrap();
    enroll_for_restore_hold(&store);
    store
        .qr_select_vault_credential(true, fed_core::time::now_ms())
        .unwrap();
    let binding = store.qr_account_binding().unwrap().unwrap();
    for device in devices {
        store
            .roster_commit(*device, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
    }
    apply_list(&store, &binding, 1, devices);
    (dir, store, binding)
}

fn apply_list(store: &FedStore, binding: &str, seq: u64, devices: &[PublicKey]) {
    let rows: Vec<_> = devices
        .iter()
        .map(|key| (*key, &[][..], Some(1), Some("enrollment"), false))
        .collect();
    store
        .rdv_apply_authoritative_registry_snapshot_bound(&rows, seq, &[], &[], Some(binding), &[])
        .unwrap();
}

/// A copy of the store as it is now, while it is in use.
fn copy_of_store(dir: &Path) -> std::path::PathBuf {
    let copy = dir.join(format!("copy-{}.db", uuid::Uuid::new_v4()));
    rusqlite::Connection::open(dir.join("store.db"))
        .unwrap()
        .execute("VACUUM INTO ?1", [copy.to_string_lossy().into_owned()])
        .unwrap();
    copy
}

fn put_back(copy: &Path, dir: &Path) {
    for left in ["store.db-wal", "store.db-shm"] {
        let _ = std::fs::remove_file(dir.join(left));
    }
    std::fs::copy(copy, dir.join("store.db")).unwrap();
}

/// Pair a device again: its row takes over the enrollment that the account names now, then it is
/// granted, as in the last transaction of a real pairing.
fn pair_again(dir: &Path, store: &FedStore, peer: PublicKey) {
    let hex = peer.to_hex();
    let version = store.roster_entry(peer).unwrap().unwrap().roster_version;
    let enrollment = store
        .rdv_supersession_for(peer)
        .unwrap()
        .map(|known| known.reenrollment_enrollment_id);
    let adopted = store
        .store
        .with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let adopted = crate::store::pairing::adopt_enrollment(
                &tx,
                &hex,
                version,
                enrollment.as_deref(),
            )?;
            tx.commit()?;
            Ok(adopted)
        })
        .unwrap();
    assert!(adopted);
    assert!(roster_cli_compare_and_grant(
        &dir.join("store.db"),
        &hex,
        enrollment.as_deref(),
        version
    )
    .unwrap());
}

fn held(store: &FedStore) -> Vec<PublicKey> {
    sorted(store.trust_restore_unconfirmed_keys().unwrap())
}

fn sorted(keys: impl IntoIterator<Item = PublicKey>) -> Vec<PublicKey> {
    let mut keys: Vec<_> = keys.into_iter().collect();
    keys.sort_by_key(|key| key.to_hex());
    keys
}

/// The account tells a computer once that a device was removed. A copy of the store from before
/// that still trusts the device, so all of its devices wait for the account's list. The copy may
/// be from the same run as the removal.
#[test]
fn an_older_copy_of_the_store_holds_its_devices_until_the_account_lists_them() {
    let [lost, kept] = std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    for stored_removal in [true, false] {
        let (dir, store, binding) = serving_store_with("older-copy", &[lost, kept]);
        let copy = copy_of_store(&dir);
        if stored_removal {
            let removal = LocalTombstoneRecord {
                x25519_pubkey_hex: lost.to_hex(),
                enrollment_id: "enrollment".into(),
                generation: DecimalString::from(1),
                supersession_generation: Some(DecimalString::from(1)),
                issued_at_ms: DecimalString::from(1),
            };
            assert!(matches!(
                store.rdv_append_tombstone_bound(&removal, Some(&binding)),
                Ok(TombstoneAppend::Stored)
            ));
        } else {
            apply_list(&store, &binding, 2, &[kept]);
            let entry = store.roster_entry(lost).unwrap().unwrap();
            assert!(entry.gone_from_account);
        }
        // The same news again is no news, so nothing is written for it.
        let file = dir.join(crate::store::instance::STORE_INSTANCE_FILE);
        let named = std::fs::read(&file).unwrap();
        apply_list(&store, &binding, 3, &[kept]);
        if !stored_removal {
            assert_eq!(std::fs::read(&file).unwrap(), named);
        }
        drop(store);

        put_back(&copy, &dir);
        let store = FedStore::open_for_serving(&descriptor(&dir)).unwrap();
        let entry = store.roster_entry(lost).unwrap().unwrap();
        assert!(entry.effective_verified(), "the copy knows no removal");
        assert_eq!(held(&store), sorted([lost, kept]));
        assert_eq!(
            store
                .trust_restore_release_listed(Some(&binding), &[kept])
                .unwrap(),
            [kept]
        );
        drop(store);
        let store = FedStore::open_for_serving(&descriptor(&dir)).unwrap();
        assert_eq!(held(&store), [lost], "only one start holds them");
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// Devices that no account lists would have to be paired again after a hold. So nothing but
/// another copy may cause one: no crash, and no earlier version that served the store meanwhile.
#[test]
fn a_store_that_nobody_replaced_is_not_held() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (dir, store, binding) = serving_store_with("same-store", &[peer]);
    drop(store);
    let file = dir.join(crate::store::instance::STORE_INSTANCE_FILE);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let sql = |sql: &str| {
        let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        conn.execute(sql, []).unwrap();
    };
    let named =
        || -> serde_json::Value { serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap() };
    let name = |instances: serde_json::Value| {
        let names = serde_json::json!({ "instances": instances });
        std::fs::write(&file, serde_json::to_vec(&names).unwrap()).unwrap();
    };
    let held_at_start = || {
        let store = FedStore::open_for_serving(&descriptor(&dir)).unwrap();
        held(&store)
    };
    assert!(held_at_start().is_empty());
    assert_eq!(named()["instances"].as_array().unwrap().len(), 1);

    let current = named()["instances"][0].clone();
    name(serde_json::json!([current, "never-saved-in-the-store"]));
    assert!(held_at_start().is_empty(), "a crash before the commit");
    let current = named()["instances"][0].clone();
    name(serde_json::json!(["the-former-one", current]));
    assert!(held_at_start().is_empty(), "a crash after the commit");
    sql("DELETE FROM fed_enrollment_state WHERE name = 'store_instance'");
    name(serde_json::json!([null, "never-saved-in-the-store"]));
    assert!(
        held_at_start().is_empty(),
        "a crash at the very first start"
    );
    sql("UPDATE fed_identity SET ledger_epoch = 'set-by-an-earlier-version'");
    assert!(held_at_start().is_empty(), "an earlier version served it");
    std::fs::remove_file(&file).unwrap();
    assert!(held_at_start().is_empty(), "without the file, no verdict");

    // The same store with a file that can't be understood is treated as a copy, once.
    std::fs::write(&file, b"{").unwrap();
    assert_eq!(held_at_start(), [peer]);
    let store = FedStore::open_for_serving(&descriptor(&dir)).unwrap();
    store
        .trust_restore_release_listed(Some(&binding), &[peer])
        .unwrap();
    drop(store);
    assert!(held_at_start().is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

/// An import holds the restored devices itself. The start after it must not hold again what a
/// new pairing has released meanwhile, although the folder still names the store before it.
#[test]
fn the_start_after_a_trust_import_adds_no_second_hold() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (source, store, _) = serving_store_with("import-hold-source", &[peer]);
    drop(store);
    let backup = export_trust_document(&source.join("store.db")).unwrap();
    assert!(!String::from_utf8_lossy(&backup.bytes).contains("store_instance"));
    let target = temp_dir("import-hold-target");
    let file = crate::store::instance::STORE_INSTANCE_FILE;
    std::fs::copy(source.join(file), target.join(file)).unwrap();
    // The id that a start gave the target is no reason to refuse the import.
    let fresh = FedStore::open(&descriptor(&target)).unwrap();
    fresh
        .set_enrollment_field(
            crate::store::instance::STORE_INSTANCE,
            &serde_json::json!("before-the-import"),
        )
        .unwrap();
    drop(fresh);
    import_trust_document(&backup.bytes, &target, None).unwrap();

    let restored = FedStore::open(&descriptor(&target)).unwrap();
    assert_eq!(held(&restored), [peer]);
    pair_again(&target, &restored, peer);
    drop(restored);
    let store = FedStore::open_for_serving(&descriptor(&target)).unwrap();
    assert!(held(&store).is_empty());
    drop(store);
    for path in [source, target] {
        std::fs::remove_dir_all(path).unwrap();
    }
}

/// The account knows nothing of an unpairing here. So if the journal can't be read, its list
/// must not release the devices of an older copy, and neither may a computer without an account.
#[test]
fn an_older_copy_with_an_unreadable_journal_waits_for_the_journal() {
    let [unpaired, listed, again] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    let all = [unpaired, listed, again];
    let (dir, store, binding) = serving_store_with("copy-without-journal", &all);
    let copy = copy_of_store(&dir);
    rdv_cli_unpair_device(&dir.join("store.db"), unpaired).unwrap();
    drop(store);
    let journal = dir.join(ROSTER_RETIREMENTS_JOURNAL);
    let lines = std::fs::read(&journal).unwrap();
    std::fs::write(&journal, [&lines[..], b"no entry\n"].concat()).unwrap();

    // The same store: nothing can have come back, and a hold of an import ends as always.
    let store = FedStore::open_for_serving(&descriptor(&dir)).unwrap();
    assert!(store.retirement_journal_unreadable());
    assert!(!store.devices_wait_for_retirement_journal());
    assert!(held(&store).is_empty());
    store.hold_restored_device_for_test(listed);
    let release = |store: &FedStore| {
        store
            .trust_restore_release_listed(Some(&binding), &all)
            .unwrap()
    };
    assert_eq!(release(&store), [listed]);
    drop(store);

    put_back(&copy, &dir);
    for start in 0..2 {
        let store = FedStore::open_for_serving(&descriptor(&dir)).unwrap();
        assert!(store.devices_wait_for_retirement_journal(), "{start}");
        assert!(release(&store).is_empty(), "{start}");
        let kept = store.trust_restore_release_when_not_signed_in(AccountPresence::NotSignedIn);
        assert_eq!(sorted(kept.unwrap()), sorted(all), "{start}");
    }
    let store = FedStore::open_for_serving(&descriptor(&dir)).unwrap();
    pair_again(&dir, &store, again);
    assert_eq!(held(&store), sorted([unpaired, listed]));
    drop(store);

    std::fs::write(&journal, &lines).unwrap();
    let store = FedStore::open_for_serving(&descriptor(&dir)).unwrap();
    assert!(!store.devices_wait_for_retirement_journal());
    assert!(store.roster_entry(unpaired).unwrap().is_none());
    assert_eq!(release(&store), [listed]);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Whether a signed-out computer keeps the devices of an older copy depends on whether an account
/// has ever removed one here. The copy can't say: it's from before the computer joined.
#[test]
fn a_signed_out_computer_keeps_an_older_copy_held_if_an_account_removed_a_device() {
    let [lost, kept] = std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    for removed in [true, false] {
        let dir = temp_dir("signed-out-copy");
        let start = || FedStore::open_for_serving(&descriptor(&dir)).unwrap();
        let store = start();
        for device in [lost, kept] {
            store
                .roster_commit(device, RosterEntry::local(LocalTrust::Verified, 0))
                .unwrap();
        }
        let copy = copy_of_store(&dir);
        enroll_for_restore_hold(&store);
        store
            .qr_select_vault_credential(true, fed_core::time::now_ms())
            .unwrap();
        let binding = store.qr_account_binding().unwrap().unwrap();
        apply_list(&store, &binding, 1, &[lost, kept]);
        if removed {
            apply_list(&store, &binding, 2, &[kept]);
        }
        store.record_removed_computer("account-restore", 1).unwrap();
        drop(store);
        // Later writes of the file keep the note, also after several starts.
        drop(start());

        put_back(&copy, &dir);
        for _ in 0..2 {
            let store = start();
            let left = store
                .trust_restore_release_when_not_signed_in(AccountPresence::NotSignedIn)
                .unwrap();
            let expected = if removed {
                sorted([lost, kept])
            } else {
                Vec::new()
            };
            assert_eq!(sorted(left), expected, "removed: {removed}");
        }

        // After a sign-in the account's list decides as always, and then the reason is gone.
        let store = start();
        enroll_for_restore_hold(&store);
        store
            .qr_select_vault_credential(true, fed_core::time::now_ms())
            .unwrap();
        store
            .trust_restore_release_listed(Some(&binding), &[lost, kept])
            .unwrap();
        assert!(held(&store).is_empty());
        drop(store);
        let store = start();
        assert_eq!(
            store
                .enrollment_field(crate::store::trust::HOLD_NEEDS_ACCOUNT)
                .unwrap(),
            None
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// A backup can be from before this computer joined the account that removed a device. The file in
/// the folder knows of that, so being signed out releases nothing. On a new computer nothing says
/// so, and its devices are released.
#[test]
fn a_signed_out_computer_keeps_imported_devices_held_if_an_account_removed_a_device() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (source, store, _) = serving_store_with("signed-out-import-source", &[peer]);
    drop(store);
    let backup = export_trust_document(&source.join("store.db")).unwrap();
    for (file, stays) in [
        (None, false),
        (Some(&br#"{"instances":["a"]}"#[..]), false),
        (
            Some(&br#"{"instances":["a"],"account_removed_devices":true}"#[..]),
            true,
        ),
        // It may have said so.
        (Some(&b"{"[..]), true),
    ] {
        let target = temp_dir("signed-out-import");
        if let Some(contents) = file {
            let path = target.join(crate::store::instance::STORE_INSTANCE_FILE);
            std::fs::write(path, contents).unwrap();
        }
        import_trust_document(&backup.bytes, &target, None).unwrap();
        let expected = if stays { vec![peer] } else { Vec::new() };
        for start in 0..2 {
            let store = FedStore::open_for_serving(&descriptor(&target)).unwrap();
            let left = store
                .trust_restore_release_when_not_signed_in(AccountPresence::NotSignedIn)
                .unwrap();
            assert_eq!(sorted(left), expected, "{file:?}, start {start}");
        }
        std::fs::remove_dir_all(target).unwrap();
    }
    std::fs::remove_dir_all(source).unwrap();
}

/// The note outlives a trust import, and an earlier version's store brings it along.
#[test]
fn the_file_remembers_that_an_account_removed_a_device() {
    let [lost, kept] = std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    let (dir, store, binding) = serving_store_with("removal-note", &[lost, kept]);
    let noted = |dir: &Path| {
        let file = dir.join(crate::store::instance::STORE_INSTANCE_FILE);
        let named: serde_json::Value =
            serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        named["account_removed_devices"].as_bool().unwrap()
    };
    assert!(!noted(&dir));
    apply_list(&store, &binding, 2, &[kept]);
    assert!(noted(&dir));
    drop(store);

    let file = crate::store::instance::STORE_INSTANCE_FILE;
    let source = temp_dir("removal-note-source");
    drop(FedStore::open(&descriptor(&source)).unwrap());
    let backup = export_trust_document(&source.join("store.db")).unwrap();
    let target = temp_dir("removal-note-target");
    std::fs::copy(dir.join(file), target.join(file)).unwrap();
    import_trust_document(&backup.bytes, &target, None).unwrap();
    assert!(noted(&target));
    drop(FedStore::open_for_serving(&descriptor(&target)).unwrap());
    assert!(noted(&target));

    // An update from a version without the file: the store itself knows the removal.
    std::fs::remove_file(dir.join(file)).unwrap();
    drop(FedStore::open_for_serving(&descriptor(&dir)).unwrap());
    assert!(noted(&dir));
    for path in [dir, source, target] {
        std::fs::remove_dir_all(path).unwrap();
    }
}

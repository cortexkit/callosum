use super::*;

#[test]
fn roster_revision_tracks_commits_from_another_connection_and_grace_deadlines() {
    let root = temp_dir("roster-revision");
    let store = FedStore::open(&descriptor(&root)).unwrap();
    let other = rusqlite::Connection::open(root.join("store.db")).unwrap();
    let initial = store.roster_revision().unwrap();
    let peer = "11".repeat(32);
    other
        .execute(
            "INSERT INTO trust_restore_unconfirmed VALUES (?1, 0)",
            [&peer],
        )
        .unwrap();
    assert_eq!(store.roster_revision().unwrap(), initial + 1);
    assert_eq!(store.next_assertion_grace_ms().unwrap(), None);
    other.execute(
        "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, session_assertion_anchor_ms)
         VALUES (?1, 'org_member', 1, 0, 1000)",
        [&peer],
    ).unwrap();
    assert_eq!(store.roster_revision().unwrap(), initial + 2);
    assert_eq!(
        store.next_assertion_grace_ms().unwrap(),
        Some(1001 + fed_core::rdv::ASSERTION_TTL_MS + fed_core::rdv::ASSERTION_GRACE_MS)
    );
    other
        .execute(
            "UPDATE roster SET session_assertion_anchor_ms = NULL WHERE peer_pubkey_hex = ?1",
            [&peer],
        )
        .unwrap();
    assert_eq!(store.roster_revision().unwrap(), initial + 3);
    assert_eq!(store.next_assertion_grace_ms().unwrap(), Some(0));
    drop((other, store));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn outbox_health_counts_pending_records_and_does_not_invent_legacy_age() {
    let root = temp_dir("outbox-health");
    let store = FedStore::open(&descriptor(&root)).unwrap();
    let peer = fed_core::identity::PublicKey::from_hex(&"11".repeat(32)).unwrap();
    store
        .rdv_insert_join_notice("join", peer, "Phone", "ios", "10", "")
        .unwrap();
    let mut changes = store.management_signals.join_ack_outbox_changes();
    assert_eq!(
        store
            .rdv_request_join_acks_for_fingerprint(&peer.fingerprint(), 50)
            .unwrap(),
        1
    );
    assert!(changes.has_changed().unwrap());
    changes.borrow_and_update();
    assert_eq!(
        store
            .rdv_request_join_acks_for_fingerprint(&peer.fingerprint(), 99)
            .unwrap(),
        0
    );
    assert!(!changes.has_changed().unwrap());
    store.store.with_conn(|conn| {
        conn.execute("INSERT INTO device_removed_outbox (fingerprint, removal_id, enqueued_at_ms) VALUES ('fp', 'new', 80)", [])?;
        Ok(())
    }).unwrap();
    assert_eq!(
        store.outbox_backlog_health(100).unwrap(),
        serde_json::json!({
            "join_ack":{"pending":1,"oldest_pending_age_ms":50},
            "device_removed":{"pending":1,"oldest_pending_age_ms":20},
        })
    );
    store.store.with_conn(|conn| {
        conn.execute("INSERT INTO device_removed_outbox (fingerprint, removal_id) VALUES ('fp', 'legacy')", [])?;
        Ok(())
    }).unwrap();
    assert_eq!(
        store.outbox_backlog_health(100).unwrap()["device_removed"],
        serde_json::json!({
            "pending":2,"oldest_pending_age_ms":null,
        })
    );
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn idle_batch_avoids_target_selection_and_write_transaction() {
    use rusqlite::hooks::AuthAction;
    let root = temp_dir("idle-retention");
    let store = FedStore::open(&descriptor(&root)).unwrap();
    append_audit_rows(&store, 20, 1000);
    let transactions = prepared_actions(
        &store,
        |a| matches!(a, AuthAction::Transaction { .. }),
        || {
            let outcome = store.fed_audit_prune_batch(1, 100, 75, 10, None).unwrap();
            assert_eq!(outcome.deleted_rows, 0);
        },
    );
    assert_eq!(
        transactions, 0,
        "idle audit retention must not open a transaction"
    );
    assert_eq!(store.audit_prune_target_selection_count(), 0);
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn idle_pairing_diagnostics_retention_does_not_open_writer() {
    use rusqlite::hooks::AuthAction;
    let root = temp_dir("idle-pairing-diagnostics");
    let store = FedStore::open(&descriptor(&root)).unwrap();
    store.store.with_conn(|conn| {
        conn.execute(
            "INSERT INTO qr_pairing_windows (psk, device_class, expose_group, opened_at_ms, expires_at_ms, state)
             VALUES (zeroblob(32), 'phone', 'phone', 1000, 2000, 'expired')", [],
        )?;
        Ok(())
    }).unwrap();
    let transactions = prepared_actions(
        &store,
        |action| matches!(action, AuthAction::Transaction { .. }),
        || {
            assert_eq!(
                store
                    .prune_pairing_diagnostics_batch(500, 500, 512)
                    .unwrap(),
                0
            )
        },
    );
    assert_eq!(
        transactions, 0,
        "fresh pairing rows must not take the writer slot"
    );
    let queries = capture_sql(&store, || {
        assert_eq!(
            store
                .prune_pairing_diagnostics_batch(500, 500, 512)
                .unwrap(),
            0
        );
    });
    for (table, index) in [
        ("rdv_join_notices", "rdv_join_notices_acknowledged_age"),
        ("qr_pairing_windows", "qr_pairing_windows_terminal_age"),
        ("cpair_windows", "cpair_windows_terminal_age"),
    ] {
        let query = queries.iter().find(|query| query.contains(table)).unwrap();
        let plan = store
            .store
            .with_conn(|conn| issued_query_plan(conn, query))
            .unwrap();
        assert!(plan.iter().any(|step| step.contains(index)), "{plan:?}");
        if table == "cpair_windows" {
            assert!(
                !plan.iter().any(|step| step.contains("TEMP B-TREE")),
                "{plan:?}"
            );
        }
    }
    assert_eq!(
        store
            .prune_pairing_diagnostics_batch(999_999, 999_999, 512)
            .unwrap(),
        1
    );
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

/// A QR window nobody claimed or watches is never retired by a session or a
/// watcher. The retention pass settles it once its lifetime has passed
/// (expired, secret cleared), then removes it after the diagnostics cutoff.
#[test]
fn pairing_retention_settles_an_expired_unwatched_qr_window() {
    use rusqlite::OptionalExtension;
    let root = temp_dir("unwatched-qr-window");
    let store = FedStore::open(&descriptor(&root)).unwrap();
    store.store.with_conn(|conn| {
        conn.execute(
            "INSERT INTO qr_pairing_windows (psk, device_class, expose_group, opened_at_ms, expires_at_ms, state)
             VALUES (randomblob(32), 'phone', 'phone', 1000, 2000, 'open')", [],
        )?;
        Ok(())
    }).unwrap();
    let row = |store: &FedStore| {
        store
            .store
            .with_conn(|conn| {
                conn.query_row("SELECT state, psk FROM qr_pairing_windows", [], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .optional()
            })
            .unwrap()
    };
    // Past the window's lifetime but not the diagnostics cutoff.
    store
        .prune_pairing_diagnostics_batch(500, 3000, 512)
        .unwrap();
    assert_eq!(row(&store), Some(("expired".to_owned(), vec![0; 32])));
    store
        .prune_pairing_diagnostics_batch(999_999, 999_999, 512)
        .unwrap();
    assert_eq!(row(&store), None);
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn append_notifications_are_batched_and_failed_appends_do_not_wake() {
    let root = temp_dir("append-wakes");
    let store = FedStore::open(&descriptor(&root)).unwrap();
    let wakes = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&wakes);
    store.register_audit_prune_wake(move || {
        counter.fetch_add(1, Ordering::SeqCst);
    });
    for seq in 0..1024 {
        store.append_audit(&audit_event(seq, 1000)).unwrap();
    }
    assert_eq!(
        wakes.load(Ordering::SeqCst),
        3,
        "audit wakes must be batched"
    );
    store.fault_hooks.arm(FaultPoint::BeforeAuditBatchCommit);
    assert!(store
        .append_audit_batch(&[audit_event(1025, 1000)])
        .is_err());
    assert_eq!(wakes.load(Ordering::SeqCst), 3);
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cached_relay_noop_does_not_wait_for_connection() {
    let root = temp_dir("relay-lock-fastpath");
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    assert_eq!(
        store.rdv_relay_attempt_prune_batch(1, 100, 75, 10).unwrap(),
        0
    );
    let (tx, rx) = std::sync::mpsc::channel();
    let worker_store = Arc::clone(&store);
    let handle = store
        .store
        .with_conn(|_| {
            let handle = std::thread::spawn(move || {
                tx.send(worker_store.rdv_relay_attempt_prune_batch(1, 100, 75, 10))
                    .unwrap();
            });
            let result = rx.recv_timeout(std::time::Duration::from_secs(30));
            assert!(
                matches!(result, Ok(Ok(0))),
                "cached relay noop must not wait for the connection mutex"
            );
            Ok(handle)
        })
        .unwrap();
    handle.join().unwrap();
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cap_warning_signal_is_exact_and_checkpoint_is_read_once() {
    use rusqlite::hooks::AuthAction;
    let root = temp_dir("cap-warning");
    let store = FedStore::open(&descriptor(&root)).unwrap();
    append_audit_rows(&store, 20, 1000);
    let reads = prepared_actions(
        &store,
        |a| {
            matches!(
                a,
                AuthAction::Read {
                    table_name: "fed_audit_checkpoint",
                    ..
                }
            )
        },
        || {
            let outcome = store.fed_audit_prune_batch(1, 10, 5, 10, None).unwrap();
            assert!(
                outcome.cap_pruned_within_window,
                "cap removal inside the age window must be reported"
            );
        },
    );
    assert_eq!(
        reads, 5,
        "checkpoint read prepares three fields plus two UPSERT reads, without repeated SELECTs"
    );
    assert_eq!(store.audit_retention_snapshot().unwrap(), (10, Some(1010)));
    let age = store
        .fed_audit_prune_batch(2000, 100, 75, 10, None)
        .unwrap();
    assert!(!age.cap_pruned_within_window);
    assert_eq!(store.audit_retention_snapshot().unwrap(), (0, None));
    assert_eq!(
        store.verify_audit_chain().unwrap(),
        AuditChainState::CheckpointOnly
    );
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn pairing_retention_preserves_obligations_and_recent_diagnostics() {
    let root = temp_dir("pairing-retention");
    let store = FedStore::open(&descriptor(&root)).unwrap();
    store.store.with_conn(|conn| {
        for (id, ack) in [("old", Some(1)), ("recent", Some(300000)), ("pending", None), ("outbox", Some(1))] {
            conn.execute("INSERT INTO rdv_join_notices (join_event_id, device_pubkey, platform, device_name, issued_at_ms, acked_at_ms) VALUES (?1, 'key', 'linux', 'name', '1', ?2)", rusqlite::params![id, ack])?;
        }
        conn.execute("INSERT INTO rdv_ack_outbox (join_event_id, requested_at_ms) VALUES ('outbox', 1), ('pending', 1)", [])?;
        for (state, stamp) in [("granted", 1), ("declined", 1), ("expired", 1), ("granted", 300000), ("pending", 1)] {
            conn.execute("INSERT INTO qr_pairing_windows (psk, device_class, expose_group, opened_at_ms, expires_at_ms, state) VALUES (zeroblob(32), 'phone', 'group', ?1, ?1 + 100, ?2)", rusqlite::params![stamp, state])?;
            conn.execute("INSERT INTO qr_foreign_attempts (window_id, source) VALUES (last_insert_rowid(), 'source')", [])?;
        }
        Ok(())
    }).unwrap();
    assert_eq!(
        store
            .prune_pairing_diagnostics_batch(200000, 200000, 2)
            .unwrap(),
        3
    );
    assert_eq!(
        store
            .prune_pairing_diagnostics_batch(200000, 200000, 2)
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .prune_pairing_diagnostics_batch(200000, 200000, 2)
            .unwrap(),
        0
    );
    store
        .store
        .with_conn(|conn| {
            assert_eq!(
                conn.query_row("SELECT count(*) FROM rdv_join_notices", [], |r| r
                    .get::<_, i64>(0))?,
                3
            );
            assert_eq!(
                conn.query_row("SELECT count(*) FROM rdv_ack_outbox", [], |r| r
                    .get::<_, i64>(0))?,
                2
            );
            assert_eq!(
                conn.query_row("SELECT count(*) FROM qr_pairing_windows", [], |r| r
                    .get::<_, i64>(0))?,
                2
            );
            assert_eq!(
                conn.query_row("SELECT count(*) FROM qr_foreign_attempts", [], |r| r
                    .get::<_, i64>(0))?,
                2
            );
            Ok(())
        })
        .unwrap();
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

/// Pruned audit rows leave their pages in the file, which backups copy whole.
/// Only opening the store to serve shrinks the file: an offline command must
/// not rewrite a store the daemon may be about to open.
#[test]
fn serving_open_returns_unused_pages_and_keeps_the_audit_chain() {
    let root = temp_dir("compaction");
    let size = || std::fs::metadata(root.join("store.db")).unwrap().len();
    let event = |seq| AuditEvent {
        ts_unix_ms: 1,
        peer_fingerprint: "peer".into(),
        incarnation: "incarnation".into(),
        seq,
        module: "module".into(),
        tool: "tool".into(),
        decision: "allowed".into(),
        outcome: Some("response".into()),
        duration_ms: Some(1),
        detail: None,
    };
    let store = FedStore::open(&descriptor(&root)).unwrap();
    for seq in 0..50 {
        store.append_audit(&event(seq)).unwrap();
    }
    store
        .store
        .with_conn(|conn| {
            conn.execute_batch(
                "CREATE TABLE filler (body BLOB);
                 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 80)
                 INSERT INTO filler SELECT zeroblob(1048576) FROM n;
                 DROP TABLE filler;",
            )
        })
        .unwrap();
    drop(store);
    let before = size();
    assert!(before > 80 * 1024 * 1024);
    drop(FedStore::open(&descriptor(&root)).unwrap());
    assert_eq!(size(), before, "an offline open leaves the file alone");

    let store = FedStore::open_for_serving(&descriptor(&root)).unwrap();
    assert!(size() < 8 * 1024 * 1024, "{} bytes are left", size());
    assert!(matches!(
        store.verify_audit_chain().unwrap(),
        AuditChainState::Intact
    ));
    store.append_audit(&event(50)).unwrap();
    assert!(matches!(
        store.verify_audit_chain().unwrap(),
        AuditChainState::Intact
    ));
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

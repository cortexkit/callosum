
    /// The trust import skips its OWN lease when taking shared handles on
    /// co-located leases (the store open takes it exclusively). That skip
    /// keys on a copied filename derivation; this pins the copy to the file
    /// cortexkit-store actually creates.
    #[cfg(test)]
    #[test]
    fn trust_store_lease_filename_matches_cortexkit_store() {
        let dir = temp_dir("lease-name");
        let store_path = dir.join("store.db");
        let store = FedStore::open(&trust_store_descriptor(&store_path)).unwrap();
        let leases: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".lease"))
            .collect();
        assert_eq!(
            leases,
            vec![trust_store_lease_filename()],
            "the copied derivation must name the lease cortexkit-store creates"
        );
        drop(store);
    }
    #[cfg(test)]
    use crate::ledger::{LedgerReachability, LedgerRetention};
    #[cfg(test)]
    use cortexkit_store::{open_sqlite, StorageBackend};
    #[cfg(test)]
    use fed_core::identity::DeviceKeypair;
    #[cfg(test)]
    use std::sync::{Arc, Barrier};
    #[cfg(test)]
    mod tombstone_append {
        include!("store_tombstone_tests.rs");
    }
    #[cfg(test)]
    mod trust_import_regressions {
        include!("store_trust_tests.rs");
    }
    #[cfg(test)]
    mod device_class_computer {
        include!("store_device_class_tests.rs");
    }
    #[cfg(test)]
    mod app_attest {
        include!("store_app_attest_tests.rs");
    }
    #[cfg(test)]
    mod consent_keys {
        include!("store_consent_key_tests.rs");
    }
    #[cfg(test)]
    mod schema_indexes {
        include!("store_schema_index_tests.rs");
    }
    #[cfg(test)]
    mod tombstoned_many {
        include!("store_tombstoned_many_tests.rs");
    }
    #[cfg(test)]
    mod retention_worker {
        include!("store_retention_tests.rs");
    }
    #[cfg(test)]
    mod ledger_read_and_audit {
        include!("store_ledger_read_tests.rs");
    }
    #[cfg(test)]
    mod registry_and_pairing_cleanup {
        include!("store_registry_cleanup_tests.rs");
    }
    #[cfg(test)]
    mod typed_errors {
        include!("store_typed_error_tests.rs");
    }
    #[cfg(test)]
    fn descriptor(dir: &std::path::Path) -> StorageDescriptor {
        StorageDescriptor {
            module_id: "callosum".to_string(),
            storage_namespace: "default".to_string(),
            isolation: cortexkit_store::Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        }
    }
    #[cfg(test)]
    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fed-store-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
    #[cfg(test)]
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct StoredAuditRow {
        row_id: i64,
        ts_unix_ms: i64,
        peer_fingerprint: String,
        incarnation: String,
        seq: i64,
        module: String,
        tool: String,
        decision: String,
        outcome: Option<String>,
        duration_ms: Option<i64>,
        detail: Option<String>,
        prev_hash: String,
        row_hash: String,
        hash_version: i64,
    }
    #[cfg(test)]
    fn stored_audit_rows(dir: &std::path::Path) -> Vec<StoredAuditRow> {
        let connection = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        let mut statement = connection
            .prepare(
                "SELECT row_id, ts_unix_ms, peer_fingerprint, incarnation, seq,
                        module, tool, decision, outcome, duration_ms, detail, prev_hash,
                        row_hash, hash_version
                   FROM fed_audit ORDER BY row_id ASC",
            )
            .unwrap();
        statement
            .query_map([], |row| {
                Ok(StoredAuditRow {
                    row_id: row.get(0)?,
                    ts_unix_ms: row.get(1)?,
                    peer_fingerprint: row.get(2)?,
                    incarnation: row.get(3)?,
                    seq: row.get(4)?,
                    module: row.get(5)?,
                    tool: row.get(6)?,
                    decision: row.get(7)?,
                    outcome: row.get(8)?,
                    duration_ms: row.get(9)?,
                    detail: row.get(10)?,
                    prev_hash: row.get(11)?,
                    row_hash: row.get(12)?,
                    hash_version: row.get(13)?,
                })
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    }
    #[cfg(test)]
    fn rdv_candidate(addr: &str, generation: u64, observed_at_ms: u64) -> Candidate {
        Candidate {
            kind: fed_core::rdv::CandidateKind::Public,
            provenance: fed_core::rdv::CandidateProvenance::Observed,
            addr: Some(addr.to_string()),
            generation: fed_core::rdv::DecimalString::from(generation),
            observed_at_ms: fed_core::rdv::DecimalString::from(observed_at_ms),
            expires_at_ms: fed_core::rdv::DecimalString::new("4102444800000").unwrap(),
        }
    }
    #[cfg(test)]
    fn age_ledger_wall_clock(store: &FedStore, peer_fp: &str, effect: &EffectRef, age_ms: u64) {
        let old_ms = now_unix_ms().saturating_sub(age_ms) as i64;
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE dedup_ledger
                     SET admitted_ms = ?4, recorded_ms = CASE WHEN recorded_ms IS NULL THEN NULL ELSE ?4 END
                     WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                    rusqlite::params![
                        peer_fp,
                        effect.incarnation,
                        effect.seq as i64,
                        old_ms,
                    ],
                )?;
                Ok(())
            })
            .unwrap();
    }
    #[cfg(test)]
    fn closed_retention(
        store: Arc<FedStore>,
        peer_fp: &str,
        retention_grace_ms: u64,
    ) -> LedgerRetention {
        let reachability = Arc::new(LedgerReachability::new(
            Arc::clone(&store),
            peer_fp.to_string(),
        ));
        reachability.close();
        LedgerRetention::with_reachability(
            store,
            peer_fp.to_string(),
            retention_grace_ms,
            reachability,
        )
    }
    #[cfg(test)]
    #[test]
    fn incarnation_persists_across_reopen_and_changes_on_recreate() {
        let dir = temp_dir("incarnation");
        let desc = descriptor(&dir);

        let first = {
            let store = FedStore::open(&desc).unwrap();
            store.incarnation().to_string()
        }; // store dropped → lease released

        let second = {
            let store = FedStore::open(&desc).unwrap();
            store.incarnation().to_string()
        };
        assert_eq!(first, second, "same database, same incarnation");

        // Recreate the database (store loss): a NEW incarnation must be minted.
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let store = FedStore::open(&desc).unwrap();
        assert_ne!(
            store.incarnation(),
            first,
            "recreated store, new incarnation"
        );
        assert!(fed_core::frame::valid_uuid(store.incarnation()));
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn seq_is_monotonic_within_a_run() {
        let dir = temp_dir("seq-mono");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let mut last = None;
        for _ in 0..2500 {
            // crosses two block boundaries
            let seq = store.next_seq().unwrap();
            if let Some(prev) = last {
                assert!(seq > prev, "seq regressed: {seq} after {prev}");
            }
            last = Some(seq);
        }
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    /// The crash-safety property (fed-wire §8.2 block reservation): a restart
    /// that loses in-memory counter state must never re-mint a seq. Dropping
    /// the store mid-block IS the crash simulation — the in-memory `next` is
    /// lost while the durable reservation survives.
    #[cfg(test)]
    #[test]
    fn seq_never_regresses_across_a_mid_block_crash() {
        let dir = temp_dir("seq-crash");
        let desc = descriptor(&dir);

        let minted_before: Vec<u64> = {
            let store = FedStore::open(&desc).unwrap();
            (0..37).map(|_| store.next_seq().unwrap()).collect()
        }; // "crash": in-memory next (37) is lost; reservation (1024) survives

        let store = FedStore::open(&desc).unwrap();
        let first_after = store.next_seq().unwrap();
        let max_before = *minted_before.iter().max().unwrap();
        assert!(
            first_after > max_before,
            "post-restart seq {first_after} must exceed every pre-crash seq (max {max_before})"
        );
        // And it skipped to the block boundary, proving the reservation
        // mechanism (not luck) provided the guarantee.
        assert_eq!(first_after, BLOCK);
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn catalog_generation_survives_restart_independently_of_seq() {
        let dir = temp_dir("generation");
        let desc = descriptor(&dir);

        let (gen_before, seq_before) = {
            let store = FedStore::open(&desc).unwrap();
            (
                store.next_catalog_generation().unwrap(),
                store.next_seq().unwrap(),
            )
        };

        let store = FedStore::open(&desc).unwrap();
        let gen_after = store.next_catalog_generation().unwrap();
        let seq_after = store.next_seq().unwrap();
        assert!(gen_after > gen_before);
        assert!(seq_after > seq_before);
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn counters_stop_at_the_fed_wire_safe_integer_ceiling() {
        let dir = temp_dir("counter-safe-int");
        let desc = descriptor(&dir);
        {
            let store = FedStore::open(&desc).unwrap();
            store
                .store
                .with_conn(|conn| {
                    for name in ["seq", "catalog_generation"] {
                        conn.execute(
                            "INSERT INTO fed_counters (name, reserved) VALUES (?1, ?2)
                             ON CONFLICT(name) DO UPDATE SET reserved = excluded.reserved",
                            rusqlite::params![name, (MAX_SAFE_INT - 1) as i64],
                        )?;
                    }
                    Ok(())
                })
                .unwrap();
        }

        let store = FedStore::open(&desc).unwrap();
        for mint in [
            FedStore::next_seq as fn(&FedStore) -> Result<u64, StoreError>,
            FedStore::next_catalog_generation,
        ] {
            assert_eq!(mint(&store).unwrap(), MAX_SAFE_INT - 1);
            assert_eq!(mint(&store).unwrap(), MAX_SAFE_INT);
            assert!(mint(&store).is_err(), "counter minted past MAX_SAFE_INT");
        }
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn audit_batch_matches_sequential_chain_and_commits_once() {
        let batch_dir = temp_dir("audit-batch");
        let sequential_dir = temp_dir("audit-sequential");
        let batch_store = FedStore::open(&descriptor(&batch_dir)).unwrap();
        let sequential_store = FedStore::open(&descriptor(&sequential_dir)).unwrap();
        let events = [
            AuditEvent {
                ts_unix_ms: 1_700_000_000_001,
                peer_fingerprint: "ae216c2ef5247a3782c135efa279a3e4".to_string(),
                incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                seq: 7,
                module: "stub".to_string(),
                tool: "stub_echo".to_string(),
                decision: "allowed".to_string(),
                outcome: None,
                duration_ms: None,
                detail: None,
            },
            AuditEvent {
                ts_unix_ms: 1_700_000_000_002,
                peer_fingerprint: "ae216c2ef5247a3782c135efa279a3e4".to_string(),
                incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                seq: 7,
                module: "stub".to_string(),
                tool: "stub_echo".to_string(),
                decision: "settled".to_string(),
                outcome: Some("response".to_string()),
                duration_ms: Some(42),
                detail: None,
            },
        ];

        let commits_before = batch_store.durable_transaction_commit_count();
        batch_store.append_audit_batch(&events).unwrap();
        assert_eq!(
            batch_store.durable_transaction_commit_count() - commits_before,
            1,
            "two audit rows must share one durable commit"
        );
        for event in &events {
            sequential_store.append_audit(event).unwrap();
        }

        let batch_rows = stored_audit_rows(&batch_dir);
        let sequential_rows = stored_audit_rows(&sequential_dir);
        assert_eq!(batch_rows, sequential_rows);
        assert_eq!(batch_rows[1].prev_hash, batch_rows[0].row_hash);
        assert_eq!(
            batch_store.verify_audit_chain().unwrap(),
            AuditChainState::Intact
        );

        drop(batch_store);
        drop(sequential_store);
        std::fs::remove_dir_all(batch_dir).ok();
        std::fs::remove_dir_all(sequential_dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn audit_chain_appends_and_verifies() {
        let dir = temp_dir("audit");
        let store = FedStore::open(&descriptor(&dir)).unwrap();

        for i in 0..5 {
            store
                .append_audit(&AuditEvent {
                    ts_unix_ms: 1_700_000_000_000 + i,
                    peer_fingerprint: "ae216c2ef5247a3782c135efa279a3e4".to_string(),
                    incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                    seq: i,
                    module: "stub".to_string(),
                    tool: "stub_echo".to_string(),
                    decision: if i == 3 { "fed_not_exposed" } else { "allowed" }.to_string(),
                    outcome: (i != 3).then(|| "response".to_string()),
                    duration_ms: (i != 3).then_some(42),
                    detail: None,
                })
                .unwrap();
        }
        assert_eq!(store.audit_len().unwrap(), 5);
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::Intact,
            "chain intact"
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    /// A break is preserved, not sealed over: the rows from the seal through
    /// the broken one are copied verbatim to an owner-only evidence file, an
    /// audit row names that file, the break is recorded for health, and only
    /// then does the seal move past it, so pruning can go on and the rows
    /// after the break verify again.
    #[cfg(test)]
    #[test]
    fn audit_prune_preserves_evidence_of_corrupt_prefix() {
        let dir = temp_dir("audit-corrupt-prefix");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 4, 1);
        let before = stored_audit_rows(&dir);
        store
            .store
            .with_conn(|conn| {
                conn.execute("UPDATE fed_audit SET tool = 'corrupt' WHERE row_id = 2", [])?;
                Ok(())
            })
            .unwrap();
        let outcome = store
            .fed_audit_prune_batch(10_000, 100, 75, 3, None)
            .unwrap();
        assert_eq!(outcome.chain_broken_at, Some(2));
        assert!(outcome.break_preserved);
        assert_eq!(outcome.deleted_rows, 2);
        assert_eq!(outcome.sealed_row_id, Some(2));

        let evidence_name = audit_break_file_name(store.incarnation(), 2, 0);
        let evidence_path = dir.join(AUDIT_BREAKS_DIR).join(&evidence_name);
        let evidence = std::fs::read_to_string(&evidence_path).unwrap();
        let lines: Vec<serde_json::Value> = evidence
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 3, "the seal, then rows 1 and 2");
        assert_eq!(lines[0]["break_row_id"], 2);
        assert_eq!(lines[0]["store_incarnation"], store.incarnation());
        assert_eq!(lines[0]["seal"]["row_id"], serde_json::Value::Null);
        assert_eq!(lines[1]["row_id"], 1);
        assert_eq!(lines[2]["row_id"], 2);
        assert_eq!(lines[2]["tool"], "corrupt", "the broken row is copied as stored");
        assert_eq!(
            lines[2]["row_hash"], before[1].row_hash,
            "the stored hash is copied verbatim"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&evidence_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        assert_eq!(
            store.audit_unacknowledged_breaks().unwrap(),
            AuditBreakStatus {
                count: 1,
                newest: Some((2, evidence_name.clone())),
            }
        );
        // Read through the store's own connection: a second connection left
        // open here keeps store.db in use, and Windows then refuses to remove
        // the directory at the end of the test.
        let recorded: String = store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT detail FROM fed_audit WHERE decision = 'audit_chain_break'",
                    [],
                    |row| row.get(0),
                )
            })
            .unwrap();
        let recorded: serde_json::Value = serde_json::from_str(&recorded).unwrap();
        assert_eq!(recorded["break_row_id"], 2);
        assert_eq!(recorded["evidence_file"], evidence_name.as_str());
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::Intact,
            "the rows after the break chain from the new seal"
        );

        // Acknowledging clears the health record only.
        assert_eq!(
            audit_cli_acknowledge_breaks(&dir.join("store.db")).unwrap(),
            vec![(2, evidence_name)]
        );
        assert_eq!(
            store.audit_unacknowledged_breaks().unwrap(),
            AuditBreakStatus::default()
        );
        assert!(evidence_path.exists(), "acknowledging deletes nothing");
        assert!(audit_cli_acknowledge_breaks(&dir.join("store.db"))
            .unwrap()
            .is_empty());
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// Make the evidence folder unusable: a file where it belongs.
    #[cfg(test)]
    fn block_audit_break_dir(dir: &std::path::Path) {
        let breaks = dir.join(AUDIT_BREAKS_DIR);
        std::fs::remove_dir(&breaks).unwrap();
        std::fs::write(&breaks, b"").unwrap();
    }
    /// When the evidence cannot be written, nothing is deleted or sealed and
    /// the caller is told to stop pruning, as before evidence files existed.
    #[cfg(test)]
    #[test]
    fn audit_prune_refuses_when_the_break_evidence_cannot_be_written() {
        let dir = temp_dir("audit-corrupt-prefix-unwritable");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 4, 1);
        store
            .store
            .with_conn(|conn| {
                conn.execute("UPDATE fed_audit SET tool = 'corrupt' WHERE row_id = 2", [])?;
                Ok(())
            })
            .unwrap();
        block_audit_break_dir(&dir);
        let outcome = store
            .fed_audit_prune_batch(10_000, 100, 75, 3, None)
            .unwrap();
        assert_eq!(outcome.chain_broken_at, Some(2));
        assert!(!outcome.break_preserved);
        assert_eq!(outcome.deleted_rows, 0);
        assert_eq!(store.audit_len().unwrap(), 4);
        assert!(
            audit_checkpoint(&dir).is_none(),
            "no new seal without evidence"
        );
        assert_eq!(store.audit_unacknowledged_breaks().unwrap().count, 0);
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::BrokenAt { row_id: 2 }
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// Only an age pass writes the age base. A row-cap prune run while the
    /// clock reads 1970 (before the network time arrives) used to store its
    /// cutoff of 0 as the base, pinning age pruning decades behind; and the
    /// stored base never moves back.
    #[cfg(test)]
    #[test]
    fn only_an_age_pass_moves_the_age_base_and_never_back() {
        let dir = temp_dir("audit-age-base-writers");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 10, 1_000);
        let stored = |store: &FedStore| -> Option<i64> {
            store
                .store
                .with_conn(|conn| {
                    conn.query_row(
                        "SELECT cutoff_unix_ms FROM fed_audit_age_cutoff WHERE id = 1",
                        [],
                        |row| row.get(0),
                    )
                    .optional()
                })
                .unwrap()
        };
        let outcome = store.fed_audit_prune_batch(0, 4, 3, 100, None).unwrap();
        assert!(outcome.deleted_rows > 0, "the row cap prunes");
        assert_eq!(stored(&store), None, "a cap prune writes no age base");

        store.audit_age_cutoff_advance(5_000).unwrap();
        store.audit_age_cutoff_advance(2_000).unwrap();
        assert_eq!(stored(&store), Some(5_000), "the base never moves back");
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn audit_prune_refuses_out_of_band_deletion() {
        let dir = temp_dir("audit-deleted-prefix");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 4, 1);
        store
            .store
            .with_conn(|conn| {
                conn.execute("DELETE FROM fed_audit WHERE row_id = 2", [])?;
                Ok(())
            })
            .unwrap();
        let outcome = store
            .fed_audit_prune_batch(10_000, 100, 75, 3, None)
            .unwrap();
        assert_eq!(
            outcome.chain_broken_at,
            Some(3),
            "the row after the missing one is where the links break"
        );
        assert!(outcome.break_preserved);
        let evidence = std::fs::read_to_string(
            dir.join(AUDIT_BREAKS_DIR)
                .join(audit_break_file_name(store.incarnation(), 3, 0)),
        )
        .unwrap();
        let row_ids: Vec<serde_json::Value> = evidence
            .lines()
            .skip(1)
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["row_id"].clone())
            .collect();
        assert_eq!(row_ids, vec![serde_json::json!(1), serde_json::json!(3)]);
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::Intact
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// The evidence lines after the header, as JSON.
    #[cfg(test)]
    fn audit_evidence_rows(dir: &std::path::Path, name: &str) -> Vec<serde_json::Value> {
        std::fs::read_to_string(dir.join(AUDIT_BREAKS_DIR).join(name))
            .unwrap()
            .lines()
            .skip(1)
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
    /// A damaged row whose columns cannot even be decoded (a negative
    /// sequence, text that is not UTF-8) is a break at that row, preserved
    /// with every column as stored, not an error that stops pruning with no
    /// evidence kept.
    #[cfg(test)]
    #[test]
    fn a_row_that_cannot_be_decoded_is_preserved_as_a_break() {
        let dir = temp_dir("audit-undecodable-row");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 4, 1);
        store
            .store
            .with_conn(|conn| {
                conn.execute_batch(
                    "PRAGMA ignore_check_constraints = ON;
                     UPDATE fed_audit SET seq = -5, tool = CAST(X'FF80' AS TEXT) WHERE row_id = 2;
                     PRAGMA ignore_check_constraints = OFF;",
                )
            })
            .unwrap();
        let outcome = store
            .fed_audit_prune_batch(10_000, 100, 75, 3, None)
            .unwrap();
        assert_eq!(outcome.chain_broken_at, Some(2));
        assert!(outcome.break_preserved);
        let rows = audit_evidence_rows(&dir, &audit_break_file_name(store.incarnation(), 2, 0));
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1]["row_id"], 2);
        assert_eq!(rows[1]["seq"], -5);
        assert_eq!(
            rows[1]["tool"],
            serde_json::json!({"invalid_utf8_hex": "ff80"})
        );
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// A row at or below the seal should not exist. The prune delete would
    /// remove it unverified, so it is a break: it is preserved, exactly the
    /// rows the delete removes go to the evidence file, and the seal stays.
    #[cfg(test)]
    #[test]
    fn a_row_present_again_below_the_seal_is_preserved_and_the_seal_stays() {
        let dir = temp_dir("audit-below-seal");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 6, 1);
        store
            .store
            .with_conn(|conn| {
                conn.execute_batch("CREATE TABLE saved_row AS SELECT * FROM fed_audit WHERE row_id = 2")
            })
            .unwrap();
        let first = store
            .fed_audit_prune_batch(10_000, 100, 75, 3, None)
            .unwrap();
        assert_eq!((first.chain_broken_at, first.sealed_row_id), (None, Some(3)));
        store
            .store
            .with_conn(|conn| {
                conn.execute_batch(
                    "INSERT INTO fed_audit SELECT * FROM saved_row; DROP TABLE saved_row;",
                )
            })
            .unwrap();

        let second = store
            .fed_audit_prune_batch(10_000, 100, 75, 3, None)
            .unwrap();
        assert_eq!(second.chain_broken_at, Some(2));
        assert!(second.break_preserved);
        assert_eq!(second.sealed_row_id, Some(3), "the seal stays");
        assert_eq!(second.deleted_rows, 1);
        let rows = audit_evidence_rows(&dir, &audit_break_file_name(store.incarnation(), 2, 0));
        assert_eq!(
            rows.iter().map(|row| row["row_id"].clone()).collect::<Vec<_>>(),
            vec![serde_json::json!(2)],
            "the file holds exactly the rows the delete removed"
        );
        assert_eq!(audit_checkpoint(&dir).unwrap().0, 3);
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// An existing evidence file is never replaced; the new one takes a
    /// suffixed name.
    #[cfg(test)]
    #[test]
    fn an_existing_evidence_file_is_never_replaced() {
        let dir = temp_dir("audit-evidence-no-replace");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 4, 1);
        store
            .store
            .with_conn(|conn| {
                conn.execute("UPDATE fed_audit SET tool = 'corrupt' WHERE row_id = 2", [])?;
                Ok(())
            })
            .unwrap();
        let taken = dir
            .join(AUDIT_BREAKS_DIR)
            .join(audit_break_file_name(store.incarnation(), 2, 0));
        std::fs::write(&taken, b"earlier evidence\n").unwrap();

        let outcome = store
            .fed_audit_prune_batch(10_000, 100, 75, 3, None)
            .unwrap();
        assert!(outcome.break_preserved);
        assert_eq!(std::fs::read_to_string(&taken).unwrap(), "earlier evidence\n");
        let suffixed = audit_break_file_name(store.incarnation(), 2, 1);
        assert_eq!(audit_evidence_rows(&dir, &suffixed).len(), 2);
        assert_eq!(
            store.audit_unacknowledged_breaks().unwrap().newest,
            Some((2, suffixed))
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// A damaged hash on the newest row does not stop the daemon from sealing
    /// past an earlier break: the marker row chains from the damaged value as
    /// stored, so the reseal commits and its evidence file is the only one.
    #[cfg(test)]
    #[test]
    fn a_break_is_preserved_when_the_newest_row_hash_is_damaged() {
        let dir = temp_dir("audit-break-damaged-tail");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 3, 1);
        store
            .store
            .with_conn(|conn| {
                conn.execute("UPDATE fed_audit SET tool = 'corrupt' WHERE row_id = 1", [])?;
                conn.execute("UPDATE fed_audit SET row_hash = x'ff' WHERE row_id = 3", [])?;
                Ok(())
            })
            .unwrap();
        let outcome = store
            .fed_audit_prune_batch(10_000, 100, 75, 1, None)
            .unwrap();
        assert_eq!(outcome.chain_broken_at, Some(1));
        assert!(outcome.break_preserved, "the reseal commits");
        let name = audit_break_file_name(store.incarnation(), 1, 0);
        assert_eq!(
            std::fs::read_dir(dir.join(AUDIT_BREAKS_DIR)).unwrap().count(),
            1
        );
        assert_eq!(store.audit_unacknowledged_breaks().unwrap().newest, Some((1, name)));
        // The damaged row breaks too once the prune reaches it, and is
        // preserved the same way; the rows after it then verify.
        let outcome = store
            .fed_audit_prune_batch(10_000, 100, 75, 512, None)
            .unwrap();
        assert_eq!(outcome.chain_broken_at, Some(3));
        assert!(outcome.break_preserved);
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// A break whose seal fails after its evidence file is written (here a
    /// trigger refuses the break record) leaves that file, and every retry
    /// reuses it instead of adding a copy. Once the seal commits, the record
    /// names that same file.
    #[cfg(test)]
    #[test]
    fn a_retried_break_reuses_its_matching_evidence_file() {
        let dir = temp_dir("audit-break-retry-reuse");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 4, 1);
        let sql = |statement: &'static str| {
            store
                .store
                .with_conn(|conn| {
                    conn.execute_batch(statement)?;
                    Ok(())
                })
                .unwrap()
        };
        sql("UPDATE fed_audit SET tool = 'corrupt' WHERE row_id = 2;
             CREATE TRIGGER refuse_breaks BEFORE INSERT ON fed_audit_breaks
             BEGIN SELECT RAISE(ABORT, 'refused by the test'); END;");
        for _ in 0..3 {
            let outcome = store
                .fed_audit_prune_batch(10_000, 100, 75, 3, None)
                .unwrap();
            assert_eq!(outcome.chain_broken_at, Some(2));
            assert!(!outcome.break_preserved);
        }
        let files = || std::fs::read_dir(dir.join(AUDIT_BREAKS_DIR)).unwrap().count();
        assert_eq!(files(), 1, "each retry reused the same evidence file");
        sql("DROP TRIGGER refuse_breaks;");
        let outcome = store
            .fed_audit_prune_batch(10_000, 100, 75, 3, None)
            .unwrap();
        assert!(outcome.break_preserved);
        assert_eq!(files(), 1);
        let name = audit_break_file_name(store.incarnation(), 2, 0);
        assert_eq!(audit_evidence_rows(&dir, &name).len(), 2);
        assert_eq!(store.audit_unacknowledged_breaks().unwrap().newest, Some((2, name)));
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// Health gets the count of unacknowledged breaks and the newest one, and
    /// acknowledging returns every break it cleared with its file.
    #[cfg(test)]
    #[test]
    fn every_unacknowledged_break_is_counted_and_acknowledged() {
        let dir = temp_dir("audit-break-count");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 8, 1);
        let corrupt = |row_id: i64| {
            store
                .store
                .with_conn(|conn| {
                    conn.execute(
                        "UPDATE fed_audit SET tool = 'corrupt' WHERE row_id = ?1",
                        [row_id],
                    )?;
                    Ok(())
                })
                .unwrap();
        };
        corrupt(2);
        assert_eq!(
            store
                .fed_audit_prune_batch(10_000, 100, 75, 3, None)
                .unwrap()
                .chain_broken_at,
            Some(2)
        );
        corrupt(4);
        assert_eq!(
            store
                .fed_audit_prune_batch(10_000, 100, 75, 3, None)
                .unwrap()
                .chain_broken_at,
            Some(4)
        );
        let first = audit_break_file_name(store.incarnation(), 2, 0);
        let second = audit_break_file_name(store.incarnation(), 4, 0);
        assert_eq!(
            store.audit_unacknowledged_breaks().unwrap(),
            AuditBreakStatus {
                count: 2,
                newest: Some((4, second.clone())),
            }
        );
        assert_eq!(
            audit_cli_acknowledge_breaks(&dir.join("store.db")).unwrap(),
            vec![(2, first), (4, second)]
        );
        assert_eq!(store.audit_unacknowledged_breaks().unwrap().count, 0);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// The store creates its evidence folder when it opens, owner-only, so a
    /// backup always finds it.
    #[cfg(test)]
    #[test]
    fn opening_the_store_creates_its_audit_break_folder() {
        let dir = temp_dir("audit-break-folder");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let breaks = dir.join(AUDIT_BREAKS_DIR);
        assert!(breaks.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&breaks).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// Non-vacuous tamper check: mutate a middle row directly in sqlite and
    /// assert the verifier pinpoints it — a verifier that never fails would
    /// pass the intact-chain test too.
    #[cfg(test)]
    #[test]
    fn audit_chain_detects_tampering() {
        let dir = temp_dir("audit-tamper");
        let desc = descriptor(&dir);
        {
            let store = FedStore::open(&desc).unwrap();
            for i in 0..4 {
                store
                    .append_audit(&AuditEvent {
                        ts_unix_ms: i,
                        peer_fingerprint: "fp".to_string(),
                        incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                        seq: i,
                        module: "m".to_string(),
                        tool: "t".to_string(),
                        decision: "allowed".to_string(),
                        outcome: None,
                        duration_ms: None,
                        detail: None,
                    })
                    .unwrap();
            }
        }

        // Tamper out-of-band: rewrite row 2's tool.
        {
            let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
            conn.execute("UPDATE fed_audit SET tool = 'bash' WHERE row_id = 2", [])
                .unwrap();
        }

        let store = FedStore::open(&desc).unwrap();
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::BrokenAt { row_id: 2 },
            "verifier must pinpoint the tampered row"
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn audit_checkpoint_verifies_retained_suffix_and_rejects_corrupt_seal() {
        let dir = temp_dir("audit-checkpoint-verify");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        for seq in 0..5 {
            store
                .append_audit(&AuditEvent {
                    ts_unix_ms: 1_700_000_000_000 + seq,
                    peer_fingerprint: "fp".to_string(),
                    incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                    seq,
                    module: "m".to_string(),
                    tool: "t".to_string(),
                    decision: "allowed".to_string(),
                    outcome: None,
                    duration_ms: None,
                    detail: None,
                })
                .unwrap();
        }
        let sealed = stored_audit_rows(&dir)[1].clone();
        let first_retained = stored_audit_rows(&dir)[2].row_id;
        store
            .store
            .with_conn(|connection| {
                let transaction = rusqlite::Transaction::new_unchecked(
                    connection,
                    TransactionBehavior::Immediate,
                )?;
                transaction.execute(
                    "DELETE FROM fed_audit WHERE row_id <= ?1",
                    rusqlite::params![sealed.row_id],
                )?;
                transaction.execute(
                    "INSERT INTO fed_audit_checkpoint
                     (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
                     VALUES (1, ?1, ?2, ?3, ?4)",
                    rusqlite::params![
                        sealed.row_id,
                        sealed.row_hash.as_bytes(),
                        1_700_000_100_000_i64,
                        2_i64
                    ],
                )?;
                transaction.commit()?;
                Ok(())
            })
            .unwrap();

        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        // A seal is the only predecessor available after its prefix is pruned;
        // corrupting it must fail at the first retained row.
        store
            .store
            .with_conn(|connection| {
                connection.execute(
                    "UPDATE fed_audit_checkpoint SET sealed_row_hash = ?1 WHERE id = 1",
                    rusqlite::params![b"corrupt-seal".as_slice()],
                )?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::BrokenAt {
                row_id: first_retained
            }
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn audit_checkpoint_anchors_partial_and_full_prune_appends() {
        let dir = temp_dir("audit-checkpoint-append");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        for seq in 0..4 {
            store
                .append_audit(&AuditEvent {
                    ts_unix_ms: 1_700_000_000_000 + seq,
                    peer_fingerprint: "fp".to_string(),
                    incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                    seq,
                    module: "m".to_string(),
                    tool: "t".to_string(),
                    decision: "allowed".to_string(),
                    outcome: None,
                    duration_ms: None,
                    detail: None,
                })
                .unwrap();
        }

        let sealed = stored_audit_rows(&dir)[1].clone();
        store
            .store
            .with_conn(|connection| {
                let transaction = rusqlite::Transaction::new_unchecked(
                    connection,
                    TransactionBehavior::Immediate,
                )?;
                transaction.execute(
                    "DELETE FROM fed_audit WHERE row_id <= ?1",
                    rusqlite::params![sealed.row_id],
                )?;
                transaction.execute(
                    "INSERT INTO fed_audit_checkpoint
                     (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
                     VALUES (1, ?1, ?2, ?3, ?4)",
                    rusqlite::params![
                        sealed.row_id,
                        sealed.row_hash.as_bytes(),
                        1_700_000_100_000_i64,
                        2_i64
                    ],
                )?;
                transaction.commit()?;
                Ok(())
            })
            .unwrap();

        store
            .append_audit(&AuditEvent {
                ts_unix_ms: 1_700_000_000_010,
                peer_fingerprint: "fp".to_string(),
                incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                seq: 4,
                module: "m".to_string(),
                tool: "t".to_string(),
                decision: "allowed".to_string(),
                outcome: None,
                duration_ms: None,
                detail: None,
            })
            .unwrap();
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        let newest = stored_audit_rows(&dir).last().unwrap().clone();
        store
            .store
            .with_conn(|connection| {
                let transaction = rusqlite::Transaction::new_unchecked(
                    connection,
                    TransactionBehavior::Immediate,
                )?;
                transaction.execute("DELETE FROM fed_audit", [])?;
                transaction.execute(
                    "INSERT OR REPLACE INTO fed_audit_checkpoint
                     (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
                     VALUES (1, ?1, ?2, ?3, ?4)",
                    rusqlite::params![
                        newest.row_id,
                        newest.row_hash.as_bytes(),
                        1_700_000_100_001_i64,
                        5_i64
                    ],
                )?;
                transaction.commit()?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::CheckpointOnly
        );

        store
            .append_audit(&AuditEvent {
                ts_unix_ms: 1_700_000_000_011,
                peer_fingerprint: "fp".to_string(),
                incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                seq: 5,
                module: "m".to_string(),
                tool: "t".to_string(),
                decision: "allowed".to_string(),
                outcome: None,
                duration_ms: None,
                detail: None,
            })
            .unwrap();
        let (prev_hash, sealed_hash): (String, Vec<u8>) = store
            .store
            .with_conn(|connection| {
                connection.query_row(
                    "SELECT audit.prev_hash, checkpoint.sealed_row_hash
                     FROM fed_audit AS audit
                     CROSS JOIN fed_audit_checkpoint AS checkpoint
                     ORDER BY audit.row_id DESC LIMIT 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
            })
            .unwrap();
        assert_eq!(prev_hash.as_bytes(), sealed_hash.as_slice());
        assert_ne!(prev_hash, GENESIS_HASH);
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn audit_chain_reports_empty_without_checkpoint_and_checkpoint_only() {
        let dir = temp_dir("audit-checkpoint-empty");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Empty);

        let event = AuditEvent {
            ts_unix_ms: 1,
            peer_fingerprint: "fp".to_string(),
            incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
            seq: 1,
            module: "m".to_string(),
            tool: "t".to_string(),
            decision: "allowed".to_string(),
            outcome: None,
            duration_ms: None,
            detail: None,
        };
        store.append_audit(&event).unwrap();
        let row = stored_audit_rows(&dir).pop().unwrap();
        store
            .store
            .with_conn(|connection| {
                let transaction = rusqlite::Transaction::new_unchecked(
                    connection,
                    TransactionBehavior::Immediate,
                )?;
                transaction.execute("DELETE FROM fed_audit", [])?;
                transaction.execute(
                    "INSERT INTO fed_audit_checkpoint
                     (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
                     VALUES (1, ?1, ?2, ?3, ?4)",
                    rusqlite::params![row.row_id, row.row_hash.as_bytes(), 2_i64, 1_i64],
                )?;
                transaction.commit()?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::CheckpointOnly
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn audit_chain_distinguishes_null_from_empty_outcome() {
        let dir = temp_dir("audit-null-outcome");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        store
            .append_audit(&AuditEvent {
                ts_unix_ms: 1,
                peer_fingerprint: "fp".to_string(),
                incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                seq: 1,
                module: "m".to_string(),
                tool: "t".to_string(),
                decision: "allowed".to_string(),
                outcome: None,
                duration_ms: None,
                detail: None,
            })
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute("UPDATE fed_audit SET outcome = '' WHERE row_id = 1", [])?;
                Ok(())
            })
            .unwrap();

        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::BrokenAt { row_id: 1 }
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// A binary rolled back behind the store's schema must refuse to open it.
    /// The migrator itself skips unknown versions and returns Ok, so without
    /// this check a rollback would serve a schema it cannot query; the refusal
    /// names both versions so the repair (a newer binary) is unambiguous.
    #[cfg(test)]
    #[test]
    fn open_refuses_a_store_whose_schema_is_ahead_of_the_binary() {
        let dir = temp_dir("store-ahead-refusal");
        let desc = descriptor(&dir);
        let ahead_version = MIGRATIONS.last().unwrap().version + 1;
        {
            // Simulate a newer binary: this chain plus one version it carries
            // and ours does not. The statement is harmless so the only
            // difference an older binary can see is the recorded version.
            let mut longer = MIGRATIONS.to_vec();
            longer.push(Migration {
                version: ahead_version,
                statements: "CREATE TABLE IF NOT EXISTS from_a_newer_build (x INTEGER);",
            });
            let newer = open_sqlite(&desc).unwrap();
            let outcome = newer.migrate("fed", &longer).unwrap();
            assert_eq!(outcome.recorded, ahead_version);
            assert!(
                !outcome.store_ahead(),
                "the writing binary is never ahead of itself"
            );
        }

        let message = match FedStore::open(&desc) {
            Ok(_) => panic!("an older binary must refuse a store ahead of its chain"),
            Err(error) => error.to_string(),
        };
        assert!(
            message.contains(&format!("v{ahead_version}"))
                && message.contains(&format!("max v{}", MIGRATIONS.last().unwrap().version)),
            "refusal must name both versions: {message}"
        );

        // Positive control: the same store opened by a binary carrying the
        // longer chain is fine, so the refusal keys on being BEHIND, not on
        // the store having been touched by another build.
        let mut longer = MIGRATIONS.to_vec();
        longer.push(Migration {
            version: ahead_version,
            statements: "CREATE TABLE IF NOT EXISTS from_a_newer_build (x INTEGER);",
        });
        let reopened = open_sqlite(&desc).unwrap();
        assert!(!reopened.migrate("fed", &longer).unwrap().store_ahead());
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn audit_hash_migration_keeps_legacy_rows_verifiable() {
        // This frozen v1 hash is the regression anchor for the legacy encoding.
        const LEGACY_ROW_HASH: &str =
            "c09e5efd6c4facd53f86d3c8cffb5c8076dd417aa5ea3a3e070dc4141677b57d";

        let dir = temp_dir("audit-legacy-hash");
        let desc = descriptor(&dir);
        let event = AuditEvent {
            ts_unix_ms: 1,
            peer_fingerprint: "fp".to_string(),
            incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
            seq: 1,
            module: "m".to_string(),
            tool: "t".to_string(),
            decision: "allowed".to_string(),
            outcome: None,
            duration_ms: None,
            detail: None,
        };
        {
            let legacy_store = open_sqlite(&desc).unwrap();
            legacy_store.migrate("fed", &MIGRATIONS[..7]).unwrap();
            let row_hash = hash_row(GENESIS_HASH, &event, LEGACY_AUDIT_HASH_VERSION);
            assert_eq!(row_hash, LEGACY_ROW_HASH);
            legacy_store
                .with_conn(|conn| {
                    conn.execute(
                        "INSERT INTO fed_audit
                         (ts_unix_ms, peer_fingerprint, incarnation, seq, module, tool,
                          decision, outcome, duration_ms, prev_hash, row_hash)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                        rusqlite::params![
                            event.ts_unix_ms as i64,
                            event.peer_fingerprint,
                            event.incarnation,
                            event.seq as i64,
                            event.module,
                            event.tool,
                            event.decision,
                            event.outcome,
                            event.duration_ms.map(|duration| duration as i64),
                            GENESIS_HASH,
                            row_hash,
                        ],
                    )?;
                    Ok(())
                })
                .unwrap();
        }

        let store = FedStore::open(&desc).unwrap();
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn audit_hash_v2_encoding_remains_frozen() {
        const V2_ROW_HASH: &str =
            "a6708071b1d4fd6df97e105c466aadb3fec8b47e1d563f96a1ea28a4f3aae10a";
        let event = AuditEvent {
            ts_unix_ms: 1,
            peer_fingerprint: "fp".to_string(),
            incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
            seq: 1,
            module: "m".to_string(),
            tool: "t".to_string(),
            decision: "allowed".to_string(),
            outcome: None,
            duration_ms: None,
            detail: None,
        };
        assert_eq!(
            hash_row(GENESIS_HASH, &event, PREVIOUS_AUDIT_HASH_VERSION),
            V2_ROW_HASH
        );
    }
    #[cfg(test)]
    #[test]
    fn audit_hash_chain_accepts_mixed_hash_versions() {
        let dir = temp_dir("audit-mixed-hash-versions");
        let store = FedStore::open(&descriptor(&dir)).unwrap();

        append_audit_with_hash_version(&store, &audit_event(1, 1_000), PREVIOUS_AUDIT_HASH_VERSION);
        store.append_audit(&audit_event(2, 1_001)).unwrap();

        let rows = stored_audit_rows(&dir);
        assert_eq!(
            rows.iter().map(|row| row.hash_version).collect::<Vec<_>>(),
            vec![PREVIOUS_AUDIT_HASH_VERSION, AUDIT_HASH_VERSION]
        );
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn audit_hash_v2_rejects_detail_added_after_hashing() {
        let dir = temp_dir("audit-v2-forged-detail");
        let store = FedStore::open(&descriptor(&dir)).unwrap();

        append_audit_with_hash_version(&store, &audit_event(1, 1_000), PREVIOUS_AUDIT_HASH_VERSION);
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE fed_audit SET detail = 'forged legacy detail' WHERE row_id = 1",
                    [],
                )?;
                Ok(())
            })
            .unwrap();

        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::BrokenAt { row_id: 1 }
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn audit_hash_v3_allows_detail() {
        let dir = temp_dir("audit-v3-detail");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let mut event = audit_event(1, 1_000);
        event.detail = Some("module_error".to_string());
        store.append_audit(&event).unwrap();

        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn audit_hash_v2_without_detail_remains_verifiable() {
        let dir = temp_dir("audit-v2-no-detail");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_with_hash_version(&store, &audit_event(1, 1_000), PREVIOUS_AUDIT_HASH_VERSION);

        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn audit_hash_v3_distinguishes_absent_and_empty_detail() {
        let dir = temp_dir("audit-detail-null-empty");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let mut event = audit_event(1, 1_000);
        event.detail = Some(String::new());
        store.append_audit(&event).unwrap();
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        store
            .store
            .with_conn(|conn| {
                conn.execute("UPDATE fed_audit SET detail = NULL WHERE row_id = 1", [])?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::BrokenAt { row_id: 1 }
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn pruned_mixed_audit_hash_versions_verify_from_the_seal() {
        let dir = temp_dir("audit-pruned-mixed-hash-versions");
        let store = FedStore::open(&descriptor(&dir)).unwrap();

        append_audit_with_hash_version(&store, &audit_event(1, 1_000), PREVIOUS_AUDIT_HASH_VERSION);
        store.append_audit(&audit_event(2, 1_001)).unwrap();
        append_audit_with_hash_version(&store, &audit_event(3, 2_000), PREVIOUS_AUDIT_HASH_VERSION);
        store.append_audit(&audit_event(4, 2_001)).unwrap();

        let outcome = store
            .fed_audit_prune_batch(1_500, NO_CAP, 0, 10, None)
            .unwrap();
        assert_eq!(outcome.deleted_rows, 2);
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        assert_eq!(
            stored_audit_rows(&dir)
                .iter()
                .map(|row| row.hash_version)
                .collect::<Vec<_>>(),
            vec![PREVIOUS_AUDIT_HASH_VERSION, AUDIT_HASH_VERSION]
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn recorded_sentinel_queries_return_only_existence_and_highest_identity() {
        const LEGACY_FULL_ROW_QUERY: &str =
            "SELECT incarnation, seq, peer_fp, peer_incarnation, peer_ledger_epoch,
                    state, module, name, mutating, outcome_kind, outcome_body,
                    created_ms, settled_ms, body_compacted, body_digest
               FROM send_log
              WHERE peer_fp = ?1 AND peer_ledger_epoch = ?2 AND state = 'recorded'
              ORDER BY seq DESC LIMIT 1";

        let dir = temp_dir("sentinel-metadata-only");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let projected_columns = store
            .store
            .with_conn(|connection| {
                let columns = |query: &str| -> rusqlite::Result<Vec<String>> {
                    Ok(connection
                        .prepare(query)?
                        .column_names()
                        .map(str::to_owned)
                        .collect())
                };
                Ok((
                    columns(LEGACY_FULL_ROW_QUERY)?,
                    columns(SEND_LOG_HAS_RECORDED_FOR_EPOCH_QUERY)?,
                    columns(SEND_LOG_RECORDED_SENTINEL_META_QUERY)?,
                ))
            })
            .unwrap();
        assert!(projected_columns
            .0
            .iter()
            .any(|column| column == "outcome_body"));
        assert!(!projected_columns
            .1
            .iter()
            .any(|column| column == "outcome_body"));
        assert!(!projected_columns
            .2
            .iter()
            .any(|column| column == "outcome_body"));

        let not_sent = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };
        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &not_sent,
                "mod",
                "op",
            )
            .unwrap();
        store.send_log_settle_state(&not_sent, "not_sent").unwrap();
        assert!(!store
            .send_log_has_recorded_for_epoch("peer-a", "peer-epoch")
            .unwrap());
        assert!(store
            .send_log_recorded_sentinel_meta("peer-a", "peer-epoch")
            .unwrap()
            .is_none());

        let migrated_recorded = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 2,
        };
        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &migrated_recorded,
                "mod",
                "op",
            )
            .unwrap();
        store
            .send_log_settle(&migrated_recorded, "response", b"old")
            .unwrap();
        store
            .store
            .with_conn(|connection| {
                connection.execute(
                    "UPDATE send_log SET peer_ledger_epoch = NULL WHERE incarnation = ?1 AND seq = ?2",
                    rusqlite::params![migrated_recorded.incarnation, migrated_recorded.seq as i64],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(!store
            .send_log_has_recorded_for_epoch("peer-a", "peer-epoch")
            .unwrap());
        assert!(store
            .send_log_recorded_sentinel_meta("peer-a", "peer-epoch")
            .unwrap()
            .is_none());

        let older_recorded = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 3,
        };
        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &older_recorded,
                "mod",
                "op",
            )
            .unwrap();
        store
            .send_log_settle(&older_recorded, "response", b"older")
            .unwrap();
        let newest_recorded = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 4,
        };
        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &newest_recorded,
                "mod",
                "op",
            )
            .unwrap();
        let large_body = vec![0x5a; 1024 * 1024];
        store
            .send_log_settle(&newest_recorded, "response", &large_body)
            .unwrap();

        let before = store.send_log_sentinel_read_counts();
        assert!(store
            .send_log_has_recorded_for_epoch("peer-a", "peer-epoch")
            .unwrap());
        assert_eq!(
            store
                .send_log_recorded_sentinel_meta("peer-a", "peer-epoch")
                .unwrap(),
            Some((newest_recorded.incarnation.clone(), newest_recorded.seq))
        );
        let after = store.send_log_sentinel_read_counts();
        assert_eq!(after, (before.0 + 1, before.1 + 1));
        assert_eq!(
            store
                .send_log_get(&newest_recorded)
                .unwrap()
                .unwrap()
                .outcome_body
                .as_deref(),
            Some(large_body.as_slice()),
            "the metadata-only reads must leave the retained large body untouched"
        );

        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn epoch_poison_survives_reopen_and_does_not_poison_a_fresh_epoch() {
        let dir = temp_dir("epoch-poison-reopen");
        let desc = descriptor(&dir);
        {
            let store = FedStore::open(&desc).unwrap();
            store
                .poison_peer_epoch("peer-a", "epoch-a", "sentinel complete miss")
                .unwrap();
            assert!(store.is_peer_epoch_poisoned("peer-a", "epoch-a"));
            assert!(!store.is_peer_epoch_poisoned("peer-a", "epoch-b"));
        }

        let reopened = FedStore::open(&desc).unwrap();
        // Poison is durable and scoped to the presented epoch; restart cannot clear it.
        assert!(reopened.is_peer_epoch_poisoned("peer-a", "epoch-a"));
        assert!(!reopened.is_peer_epoch_poisoned("peer-a", "epoch-b"));
        drop(reopened);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn send_log_settlement_preserves_the_first_terminal_winner() {
        let dir = temp_dir("send-log-transitions");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 7,
        };
        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &effect,
                "remote",
                "mutate",
            )
            .unwrap();
        assert_eq!(
            store
                .send_log_settle(&effect, "response", b"winner")
                .unwrap(),
            SettlementTransition::Applied
        );
        assert_eq!(
            store
                .send_log_settle(&effect, "response", b"winner")
                .unwrap(),
            SettlementTransition::AlreadyTerminal(Box::new(
                store.send_log_get(&effect).unwrap().unwrap()
            ))
        );
        assert_eq!(
            store.send_log_settle_state(&effect, "ambiguous").unwrap(),
            SettlementTransition::Conflict
        );
        let row = store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(row.state, "recorded");
        assert_eq!(row.outcome_body.as_deref(), Some(b"winner".as_slice()));
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn send_log_intent_survives_reopen() {
        let dir = temp_dir("send-log-reopen");
        let desc = descriptor(&dir);
        let effect = EffectRef {
            incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
            seq: 7,
        };

        {
            let store = FedStore::open(&desc).unwrap();
            store
                .send_log_intent(
                    "peer-a",
                    "peer-incarnation",
                    "peer-epoch",
                    &effect,
                    "remote",
                    "mutate",
                )
                .unwrap();
        }

        let store = FedStore::open(&desc).unwrap();
        let row = store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(row.state, "intent");
        assert_eq!(row.peer_fp, "peer-a");
        assert_eq!(row.module, "remote");
        assert_eq!(row.name, "mutate");
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn send_log_unsettled_returns_only_intent_and_sent() {
        let dir = temp_dir("send-log-unsettled");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let intent = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };
        let sent = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 2,
        };
        let recorded = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 3,
        };

        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &intent,
                "remote",
                "mutate",
            )
            .unwrap();
        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &sent,
                "remote",
                "mutate",
            )
            .unwrap();
        store.seed_legacy_sent(&sent).unwrap();
        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &recorded,
                "remote",
                "mutate",
            )
            .unwrap();
        store.send_log_settle(&recorded, "response", b"ok").unwrap();

        let unsettled = store.send_log_unsettled().unwrap();
        assert_eq!(unsettled.len(), 2);
        assert_eq!(unsettled[0].seq, intent.seq);
        assert_eq!(unsettled[0].state, "intent");
        assert_eq!(unsettled[1].seq, sent.seq);
        assert_eq!(unsettled[1].state, "sent");
        assert_eq!(
            store.send_log_settled_watermark("peer-a").unwrap(),
            None,
            "the first unsettled row holds the watermark back"
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn send_log_capacity_snapshot_uses_recorded_body_index() {
        let dir = temp_dir("send-log-capacity-plan");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let plans = store
            .store
            .with_conn(|conn| {
                let explain = format!("EXPLAIN QUERY PLAN {SEND_LOG_RECORDED_BODY_BYTES_QUERY}");
                let mut statement = conn.prepare(&explain)?;
                let plans = statement
                    .query_map(rusqlite::params!["peer-plan"], |row| {
                        row.get::<_, String>(3)
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(plans)
            })
            .unwrap();

        assert!(
            plans.iter().any(|plan| {
                plan.contains("SEARCH send_log USING INDEX send_log_recorded_body")
            }),
            "capacity reconstruction must seek the recorded-body partial index: {plans:?}"
        );
        assert!(
            plans
                .iter()
                .all(|plan| !plan.contains("send_log_unsettled") && !plan.contains("SCAN send_log")),
            "capacity reconstruction must not scan lifetime recorded history: {plans:?}"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn send_log_capacity_snapshot_sums_only_present_recorded_bodies() {
        let dir = temp_dir("send-log-capacity-value");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effects = std::array::from_fn::<_, 7, _>(|index| EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: index as u64 + 1,
        });
        for effect in &effects[..6] {
            store
                .send_log_intent(
                    "peer-capacity",
                    "peer-incarnation",
                    "peer-epoch",
                    effect,
                    "remote",
                    "mutate",
                )
                .unwrap();
        }
        store
            .send_log_intent(
                "other-peer",
                "peer-incarnation",
                "peer-epoch",
                &effects[6],
                "remote",
                "mutate",
            )
            .unwrap();
        store
            .send_log_settle(&effects[0], "response", b"abc")
            .unwrap();
        store
            .send_log_settle(&effects[1], "response", b"12345")
            .unwrap();
        store
            .send_log_settle(&effects[2], "response", b"compacted")
            .unwrap();
        store
            .send_log_settle(&effects[3], "response", b"also-compacted")
            .unwrap();
        store.seed_legacy_sent(&effects[5]).unwrap();
        store
            .send_log_settle(&effects[6], "response", b"other-peer-body")
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE send_log
                     SET outcome_body = NULL, body_compacted = 1
                     WHERE incarnation = ?1 AND seq IN (?2, ?3)",
                    rusqlite::params![
                        effects[2].incarnation,
                        effects[2].seq as i64,
                        effects[3].seq as i64
                    ],
                )?;
                Ok(())
            })
            .unwrap();

        let snapshot = store.send_log_capacity_snapshot("peer-capacity").unwrap();
        assert_eq!(snapshot.recorded_body_bytes, 8);
        assert_eq!(
            snapshot.unsettled_effects,
            vec![effects[4].clone(), effects[5].clone()]
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn send_log_recovery_states_are_terminal_for_peer_watermarks() {
        let dir = temp_dir("send-log-recovery-state-watermark");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let not_sent = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };
        let ambiguous = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 2,
        };
        let other_peer = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 3,
        };

        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &not_sent,
                "remote",
                "mutate",
            )
            .unwrap();
        store.send_log_settle_state(&not_sent, "not_sent").unwrap();
        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &ambiguous,
                "remote",
                "mutate",
            )
            .unwrap();
        store
            .send_log_settle_state(&ambiguous, "ambiguous")
            .unwrap();
        store
            .send_log_intent(
                "peer-b",
                "peer-incarnation",
                "peer-epoch",
                &other_peer,
                "remote",
                "mutate",
            )
            .unwrap();

        assert_eq!(
            store.send_log_settled_watermark("peer-a").unwrap(),
            Some(ambiguous.clone())
        );
        assert_eq!(
            store.send_log_unsettled_for_peer("peer-a").unwrap().len(),
            0
        );
        assert_eq!(
            store.send_log_unsettled_for_peer("peer-b").unwrap()[0].seq,
            other_peer.seq
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn send_log_watermark_ignores_gaps_for_other_peers() {
        let dir = temp_dir("send-log-watermark");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let a1 = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };
        let b2 = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 2,
        };
        let a3 = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 3,
        };

        for (peer, effect) in [("peer-a", &a1), ("peer-b", &b2), ("peer-a", &a3)] {
            store
                .send_log_intent(
                    peer,
                    "peer-incarnation",
                    "peer-epoch",
                    effect,
                    "remote",
                    "mutate",
                )
                .unwrap();
            store.send_log_settle(effect, "response", b"ok").unwrap();
        }

        assert_eq!(
            store.send_log_settled_watermark("peer-a").unwrap(),
            Some(a3)
        );
        assert_eq!(
            store.send_log_settled_watermark("peer-b").unwrap(),
            Some(b2)
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn watermark_uses_indexed_predecessor_of_first_unsettled_row() {
        let dir = temp_dir("send-log-watermark-predecessor");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effects = [1_u64, 3, 5].map(|seq| EffectRef {
            incarnation: store.incarnation().to_string(),
            seq,
        });
        for effect in &effects {
            store
                .send_log_intent(
                    "peer-a",
                    "peer-incarnation",
                    "peer-epoch",
                    effect,
                    "remote",
                    "mutate",
                )
                .unwrap();
        }
        store
            .send_log_settle(&effects[0], "response", b"first")
            .unwrap();
        store
            .send_log_settle(&effects[2], "response", b"later")
            .unwrap();

        assert_eq!(
            store.send_log_settled_watermark("peer-a").unwrap(),
            Some(effects[0].clone()),
            "a later terminal row cannot cross the first unsettled row"
        );

        let plans = store
            .store
            .with_conn(|conn| {
                let queries = [
                    "EXPLAIN QUERY PLAN SELECT seq FROM send_log
                     WHERE peer_fp = ?1 AND mutating = 1 AND state IN ('intent', 'sent')
                     ORDER BY seq ASC LIMIT 1",
                    "EXPLAIN QUERY PLAN SELECT incarnation, seq FROM send_log
                     WHERE peer_fp = ?1 AND mutating = 1 AND seq < ?2
                     ORDER BY seq DESC LIMIT 1",
                ];
                let mut plans = Vec::new();
                let mut first = conn.prepare(queries[0])?;
                plans.extend(
                    first
                        .query_map(rusqlite::params!["peer-a"], |row| row.get::<_, String>(3))?
                        .collect::<rusqlite::Result<Vec<_>>>()?,
                );
                let mut predecessor = conn.prepare(queries[1])?;
                plans.extend(
                    predecessor
                        .query_map(rusqlite::params!["peer-a", 3_i64], |row| {
                            row.get::<_, String>(3)
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()?,
                );
                Ok(plans)
            })
            .unwrap();
        assert!(plans
            .iter()
            .any(|plan| plan.contains("send_log_mutating_unsettled_peer_seq")));
        assert!(plans
            .iter()
            .any(|plan| plan.contains("send_log_mutating_peer_seq")));
        assert!(plans.iter().all(|plan| !plan.contains("USE TEMP B-TREE")));

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn ledger_epoch_persists_across_reopen_and_changes_on_recreate() {
        let dir = temp_dir("ledger-epoch");
        let desc = descriptor(&dir);

        let first = {
            let store = FedStore::open(&desc).unwrap();
            store.ledger_epoch().to_string()
        };
        let second = {
            let store = FedStore::open(&desc).unwrap();
            store.ledger_epoch().to_string()
        };
        assert_eq!(first, second, "same database, same ledger epoch");

        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let store = FedStore::open(&desc).unwrap();
        assert_ne!(
            store.ledger_epoch(),
            first,
            "recreated store, new ledger epoch"
        );
        assert!(fed_core::frame::valid_uuid(store.ledger_epoch()));
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn ledger_lookup_moves_recorded_body_and_preserves_fallthrough_semantics() {
        let dir = temp_dir("ledger-lookup-owned-row");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let incarnation = "11111111-1111-4111-8111-111111111111";
        let effect = |seq| EffectRef {
            incarnation: incarnation.to_string(),
            seq,
        };
        let recorded = effect(1);
        let missing_kind = effect(2);
        let missing_body = effect(3);
        let wrong_body_type = effect(4);
        let admitted = effect(5);
        let body = (0..4096)
            .map(|offset| (offset % 251) as u8)
            .collect::<Vec<_>>();

        store
            .ledger_admit_typed(
                "peer-a",
                &recorded,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record("peer-a", &recorded, "response", &body, false, 0)
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO dedup_ledger
                     (peer_fp, incarnation, seq, state, outcome_kind, outcome_body,
                      admitted_ms, recorded_ms, admitted_reachable_ms, recorded_reachable_ms)
                     VALUES (?1, ?2, ?3, 'recorded', NULL, X'01', 0, 0, 0, 0)",
                    rusqlite::params!["peer-a", missing_kind.incarnation, missing_kind.seq as i64],
                )?;
                conn.execute(
                    "INSERT INTO dedup_ledger
                     (peer_fp, incarnation, seq, state, outcome_kind, outcome_body,
                      admitted_ms, recorded_ms, admitted_reachable_ms, recorded_reachable_ms)
                     VALUES (?1, ?2, ?3, 'recorded', 'response', NULL, 0, 0, 0, 0)",
                    rusqlite::params!["peer-a", missing_body.incarnation, missing_body.seq as i64],
                )?;
                conn.execute(
                    "INSERT INTO dedup_ledger
                     (peer_fp, incarnation, seq, state, outcome_kind, outcome_body,
                      admitted_ms, recorded_ms, admitted_reachable_ms, recorded_reachable_ms)
                     VALUES (?1, ?2, ?3, 'recorded', 'response', 'not-a-blob', 0, 0, 0, 0)",
                    rusqlite::params![
                        "peer-a",
                        wrong_body_type.incarnation,
                        wrong_body_type.seq as i64
                    ],
                )?;
                Ok(())
            })
            .unwrap();
        store
            .ledger_admit_typed(
                "peer-a",
                &admitted,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();

        assert_eq!(
            store.ledger_lookup("peer-a", &recorded).unwrap(),
            LedgerAnswer::Recorded {
                binary: false,
                kind: "response".to_string(),
                body: body.clone(),
            },
            "moving the owned SQLite row must preserve every outcome byte"
        );
        for (malformed, index, column) in [
            (&missing_kind, 1, "outcome_kind"),
            (&missing_body, 2, "outcome_body"),
        ] {
            for error in [
                store.ledger_lookup("peer-a", malformed).unwrap_err(),
                store
                    .ledger_lookup_capped("peer-a", malformed, u64::MAX)
                    .unwrap_err(),
            ] {
                let message = error.to_string();
                assert!(
                    message.contains("Invalid column type Null")
                        && message.contains(&format!("index: {index}"))
                        && message.contains(&format!("name: {column}")),
                    "recorded NULL {column} must retain InvalidColumnType semantics: {error:?}"
                );
            }
        }
        for error in [
            store.ledger_lookup("peer-a", &wrong_body_type).unwrap_err(),
            store
                .ledger_lookup_capped("peer-a", &wrong_body_type, u64::MAX)
                .unwrap_err(),
        ] {
            let message = error.to_string();
            assert!(
                message.contains("Invalid column type Text")
                    && message.contains("index: 2")
                    && message.contains("name: outcome_body"),
                "recorded non-BLOB outcome_body must retain InvalidColumnType semantics: {error:?}"
            );
        }
        assert_eq!(
            store.ledger_lookup("peer-a", &admitted).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false,
            },
            "consuming the row must retain admitted-row metadata fallthrough"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }


    #[cfg(test)]
    thread_local! {
        pub(super) static ISSUED_SQL: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    #[cfg(test)]
    fn capture_sql(_store: &FedStore, operation: impl FnOnce()) -> Vec<String> {
        ISSUED_SQL.with(|trace| trace.borrow_mut().clear());
        operation();
        ISSUED_SQL.with(|trace| std::mem::take(&mut *trace.borrow_mut()))
    }
    #[cfg(test)]
    fn issued_query_plan(conn: &rusqlite::Connection, sql: &str) -> rusqlite::Result<Vec<String>> {
        let mut statement = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
        let mut rows = statement.raw_query();
        let mut plans = Vec::new();
        while let Some(row) = rows.next()? {
            plans.push(row.get(3)?);
        }
        Ok(plans)
    }
    #[cfg(test)]
    fn roster_selects(sql: &[String]) -> usize {
        sql.iter()
            .filter(|sql| sql.contains("FROM roster") && sql.trim_start().starts_with("SELECT"))
            .count()
    }
    #[cfg(test)]
    #[test]
    fn qr_registry_name_migration_preserves_absence() {
        let dir = temp_dir("qr-registry-null-name-migration");
        let legacy = open_sqlite(&descriptor(&dir)).unwrap();
        legacy.migrate("fed", &MIGRATIONS[..46]).unwrap();
        legacy
            .with_conn(|conn| {
                conn.execute_batch(
                    "INSERT INTO qr_account_devices VALUES
                        ('missing', 'Unnamed device'), ('named', 'Actual phone'), ('empty', '');
                     INSERT INTO qr_pairing_windows
                        (psk, device_class, expose_group, opened_at_ms, expires_at_ms, state, device_name)
                        VALUES (zeroblob(32), 'phone', 'mobile', 1, 300000, 'pending', 'Unnamed device');",
                )?;
                Ok(())
            })
            .unwrap();
        legacy.migrate("fed", &MIGRATIONS[46..]).unwrap();
        legacy
            .with_conn(|conn| {
                let name = |peer: &str| -> rusqlite::Result<Option<String>> {
                    conn.query_row(
                        "SELECT name FROM qr_account_devices WHERE peer_pubkey_hex = ?1",
                        [peer],
                        |row| row.get(0),
                    )
                };
                assert_eq!(name("missing")?, None);
                assert_eq!(name("named")?.as_deref(), Some("Actual phone"));
                assert_eq!(name("empty")?.as_deref(), Some(""));
                let pending_name: Option<String> =
                    conn.query_row("SELECT device_name FROM qr_pairing_windows", [], |row| {
                        row.get(0)
                    })?;
                assert_eq!(
                    pending_name, None,
                    "pending windows must not retain the old placeholder"
                );
                conn.execute(
                    "INSERT INTO qr_account_devices VALUES ('new-missing', NULL)",
                    [],
                )?;
                assert_eq!(name("new-missing")?, None);
                // Every later migration runs too; this test needs only v47's.
                assert!(current_schema_version(conn)? >= 47);
                assert!(conn
                    .execute(
                        "INSERT INTO qr_account_devices VALUES ('missing', NULL)",
                        []
                    )
                    .is_err());
                Ok(())
            })
            .unwrap();
        drop(legacy);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn verified_registry_snapshot_restores_an_explicit_legacy_placeholder_name() {
        let directory = TestDir::new("registry-legacy-placeholder-refresh");
        let peer = DeviceKeypair::generate().unwrap().public();
        let unnamed = DeviceKeypair::generate().unwrap().public();
        let legacy = open_sqlite(&descriptor(&directory)).unwrap();
        legacy.migrate("fed", &MIGRATIONS[..46]).unwrap();
        legacy.with_conn(|conn| {
            for key in [peer, unnamed] {
                conn.execute("INSERT INTO qr_account_devices VALUES (?1, 'Unnamed device')", [key.to_hex()])?;
            }
            Ok(())
        }).unwrap();
        drop(legacy);

        let store = FedStore::open(&descriptor(&directory)).unwrap();
        let names = |key: PublicKey| store.store.with_conn(|conn| {
            conn.query_row(
                "SELECT q.name, r.registry_name FROM qr_account_devices q
                 LEFT JOIN rdv_registry_platform r USING (peer_pubkey_hex)
                 WHERE q.peer_pubkey_hex = ?1",
                [key.to_hex()], |row| Ok((row.get::<_, Option<String>>(0)?, row.get::<_, Option<String>>(1)?)),
            )
        }).unwrap();
        assert_eq!(names(peer), (None, None));
        let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("legacy-registry", [7; 32]).pin();
        store.set_enrollment_fields(&[
            ("account_id", serde_json::json!("account")),
            ("account_signing_key", serde_json::json!(pin)),
        ]).unwrap();
        store.qr_select_vault_credential(true, 1).unwrap();
        let binding = store.qr_account_binding().unwrap().unwrap();
        store.rdv_apply_authoritative_registry_snapshot_bound(
            &[(peer, &[], None, None, false), (unnamed, &[], None, None, false)],
            1, &[(peer, "ios"), (unnamed, "ios")], &[(peer, "Unnamed device")], Some(&binding), &[],
        ).unwrap();
        assert_eq!(names(peer), (Some("Unnamed device".into()), Some("Unnamed device".into())));
        assert_eq!(names(unnamed), (None, None));
    }

    #[cfg(test)]
    #[test]
    fn maintenance_batches_prepare_repeated_statements_once() {
        use rusqlite::hooks::AuthAction;
        let dir = temp_dir("maintenance-prepare-counts");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        for seq in 1..=3 {
            let effect = intent_effect(&store, seq);
            store.send_log_settle(&effect, "response", b"abc").unwrap();
            store
                .age_send_log_settlement_for_test(&effect, BODY_RETENTION_FLOOR_MS + 1000)
                .unwrap();
        }
        let count = prepared_actions(
            &store,
            |action| {
                matches!(
                    action,
                    AuthAction::Update {
                        table_name: "send_log",
                        column_name: "outcome_body"
                    }
                )
            },
            || {
                assert_eq!(
                    store
                        .send_log_compact("peer-digest", "peer-epoch", 10)
                        .unwrap()
                        .rows,
                    3
                );
            },
        );
        assert_eq!(count, 1, "compaction batch must prepare update once");
        for seq in 1..=5 {
            let effect = EffectRef {
                incarnation: "range-incarnation".into(),
                seq,
            };
            store
                .ledger_admit_typed("peer", &effect, 10, 100, 1000, 0, None, &mut || true)
                .unwrap();
            store
                .ledger_record("peer", &effect, "response", b"abc", false, 0)
                .unwrap();
        }
        let ranges = [1, 3, 5].map(|seq| fed_core::frame::ConfirmedRange {
            incarnation: "range-incarnation".into(),
            from: seq,
            to: seq,
        });
        let count = prepared_actions(
            &store,
            |action| {
                matches!(
                    action,
                    AuthAction::Insert {
                        table_name: "ledger_confirmed_ranges"
                    }
                )
            },
            || {
                store
                    .ledger_apply_confirmed_ranges("peer", &ranges)
                    .unwrap();
            },
        );
        assert_eq!(count, 1, "confirmation batch must prepare insert once");
        for seq in 1..=3 {
            let effect = EffectRef {
                incarnation: "orphan-incarnation".into(),
                seq,
            };
            store
                .ledger_admit_typed("peer", &effect, 10, 100, 1000, 0, None, &mut || true)
                .unwrap();
        }
        for seq in 1..=3 {
            let effect = EffectRef {
                incarnation: "orphan-incarnation".into(),
                seq,
            };
            store.abandon_admitted("peer", &effect).unwrap();
        }
        let count = prepared_actions(
            &store,
            |action| {
                matches!(
                    action,
                    AuthAction::Read {
                        table_name: "dedup_ledger",
                        column_name: "state"
                    }
                )
            },
            || {
                store.ledger_flush_reachable_time("peer", 0).unwrap();
            },
        );
        assert_eq!(count, 2, "orphan batch must prepare read and release once");
        let peer = DeviceKeypair::generate().unwrap().public();
        let candidates = [
            rdv_candidate("one", 1, 1),
            rdv_candidate("two", 1, 1),
            rdv_candidate("three", 1, 1),
        ];
        let count = prepared_actions(
            &store,
            |action| {
                matches!(
                    action,
                    AuthAction::Insert {
                        table_name: "rdv_candidates"
                    }
                )
            },
            || {
                store
                    .rdv_apply_registry_snapshot(&[(peer, &candidates)], &[peer])
                    .unwrap();
            },
        );
        assert_eq!(count, 1, "candidate batch must prepare insert once");
        assert_eq!(store.rdv_candidates(peer).unwrap().len(), 3);
        for index in 1..=3 {
            let account = format!("account-{index}");
            store
                .authority_write_account_standing(&authority_member_write(
                    "org",
                    &account,
                    1,
                    1,
                    1,
                    authority_policy("owner"),
                ))
                .unwrap();
            store
                .authority_write_device_binding(&AuthorityDeviceBinding {
                    peer_static: DeviceKeypair::generate().unwrap().public().to_hex(),
                    account,
                    device_epoch: 1,
                    generation: 1,
                    last_seen_ms: 100,
                    retain_until_ms: 520,
                })
                .unwrap();
        }
        let count = prepared_actions(
            &store,
            |action| {
                matches!(
                    action,
                    AuthAction::Delete {
                        table_name: "device_binding"
                    }
                )
            },
            || {
                let result = store.authority_retention_sweep(1000).unwrap();
                assert_eq!(result.device_bindings_reclaimed, 3);
                assert_eq!(result.account_standings_reclaimed, 3);
            },
        );
        assert_eq!(count, 1, "authority batch must prepare delete once");
    }
    #[cfg(test)]
    #[test]
    fn bulk_bundle_freshness_uses_one_roster_select_for_all_subjects() {
        let dir = temp_dir("bulk-projection-selects");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let mut expected = Vec::new();
        for membership in [
            OrgMembership::Member,
            OrgMembership::Suspended,
            OrgMembership::Dissolved,
        ] {
            let peer = DeviceKeypair::generate().unwrap().public();
            let mut entry = migratable_legacy_org_grant();
            entry.provenance = Provenance::OrgGrant(membership);
            expected.push((peer, store.roster_commit(peer, entry).unwrap()));
        }
        expected.sort_by_key(|(peer, _)| peer.to_hex());
        let sql = capture_sql(&store, || {
            let marked = store.roster_mark_resync_required().unwrap();
            for ((peer, before), (actual_peer, after)) in expected.iter_mut().zip(&marked) {
                assert_eq!(peer, actual_peer);
                before.roster_version += 1;
                before.resync_required = true;
                assert_eq!(before, after);
            }
            assert_eq!(marked.len(), expected.len());
        });
        assert_eq!(
            roster_selects(&sql),
            1,
            "bulk resync must select roster once"
        );
        let sql = capture_sql(&store, || {
            for (_, entry) in &mut expected {
                entry.roster_version += 1;
                entry.resync_required = false;
            }
            assert_eq!(store.roster_confirm_bundle_freshness().unwrap(), expected);
        });
        assert_eq!(
            roster_selects(&sql),
            1,
            "bulk freshness must select roster once"
        );
        let sql = capture_sql(&store, || {
            assert_eq!(store.roster_confirm_bundle_freshness().unwrap(), expected)
        });
        assert_eq!(
            roster_selects(&sql),
            1,
            "idempotent freshness must select roster once"
        );
    }
    #[cfg(test)]
    #[test]
    fn learned_facts_projects_machine_id_in_one_roster_select() {
        let dir = temp_dir("facts-projection-selects");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        store.store.with_conn(|conn| {
            conn.execute("UPDATE roster SET peer_machine_id = '0123456789abcdef0123456789abcdef' WHERE peer_pubkey_hex = ?1", [peer.to_hex()])?;
            Ok(())
        }).unwrap();
        let sql = capture_sql(&store, || {
            let facts = store.learned_facts_read(peer).unwrap().unwrap();
            assert_eq!(
                facts.bound_machine_id.as_deref(),
                Some("0123456789abcdef0123456789abcdef")
            );
            assert!(facts.row_verified);
            assert!(!facts.row_tombstoned);
        });
        assert_eq!(
            roster_selects(&sql),
            1,
            "facts must project machine id with the roster entry"
        );
    }
    #[cfg(test)]
    #[test]
    fn audit_only_wakes_do_not_scan_unchanged_relay_attempts() {
        let dir = temp_dir("relay-independent-schedule");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let live = store.rdv_begin_relay_attempt("live", "1", 1).unwrap();
        let terminal = store
            .rdv_begin_relay_attempt("terminal", "100", 100)
            .unwrap();
        store
            .rdv_finish_relay_attempt(terminal, RelayAttemptOutcome::Success)
            .unwrap();
        assert_eq!(
            store.rdv_relay_attempt_prune_batch(50, 100, 90, 2).unwrap(),
            0
        );
        let sql = capture_sql(&store, || {
            for seq in 1..=3 {
                store.append_audit(&audit_event(seq, 50)).unwrap();
                assert_eq!(
                    store.rdv_relay_attempt_prune_batch(50, 100, 90, 2).unwrap(),
                    0
                );
            }
        });
        assert_eq!(
            sql.iter()
                .filter(|sql| sql.contains("rdv_relay_attempts"))
                .count(),
            0,
            "audit-only wakes must execute no relay SQL"
        );
        assert_eq!(
            store
                .rdv_relay_attempt_prune_batch(101, 100, 90, 2)
                .unwrap(),
            1
        );
        assert_eq!(store.rdv_relay_attempts().unwrap()[0].row_id, live);
        let dirty = store.rdv_begin_relay_attempt("dirty", "1", 1).unwrap();
        assert_eq!(
            store
                .rdv_relay_attempt_prune_batch(101, 100, 90, 2)
                .unwrap(),
            0
        );
        store
            .rdv_finish_relay_attempt(dirty, RelayAttemptOutcome::Success)
            .unwrap();
        assert_eq!(
            store
                .rdv_relay_attempt_prune_batch(101, 100, 90, 2)
                .unwrap(),
            1
        );
        assert_eq!(store.rdv_relay_attempts().unwrap()[0].row_id, live);
    }
    #[cfg(test)]
    #[test]
    fn relay_retention_candidates_use_limited_receipt_index() {
        let dir = temp_dir("relay-indexed-candidates");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        for stamp in 1..=8 {
            let row = store
                .rdv_begin_relay_attempt("terminal", "1", stamp)
                .unwrap();
            store
                .rdv_finish_relay_attempt(row, RelayAttemptOutcome::Success)
                .unwrap();
        }
        let sql = capture_sql(&store, || {
            assert_eq!(
                store.rdv_relay_attempt_prune_batch(9, 100, 90, 2).unwrap(),
                2
            )
        });
        let delete = sql
            .iter()
            .find(|sql| sql.contains("DELETE FROM rdv_relay_attempts"))
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                let plans = issued_query_plan(conn, delete)?;
                eprintln!("relay retention production plan: {plans:?}");
                assert!(
                    !plans
                        .iter()
                        .any(|plan| plan.contains("MATERIALIZE terminal")),
                    "relay retention must not materialize all terminal rows: {plans:?}"
                );
                assert!(
                    plans.iter().any(|plan| plan
                        .starts_with("SEARCH rdv_relay_attempts USING INTEGER PRIMARY KEY")),
                    "relay delete must seek selected row ids: {plans:?}"
                );
                assert!(
                    plans
                        .iter()
                        .any(|plan| plan.contains("rdv_relay_attempts_terminal_by_receipt")),
                    "relay retention must use receipt index: {plans:?}"
                );
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store
                .rdv_relay_attempts()
                .unwrap()
                .iter()
                .map(|row| row.local_grant_received_at_ms)
                .collect::<Vec<_>>(),
            vec![3, 4, 5, 6, 7, 8]
        );
    }
    #[cfg(test)]
    #[test]
    fn serving_ledger_retention_bounds_each_transaction_across_watermark_and_ranges() {
        let dir = temp_dir("retention-batch-limit");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = |seq| EffectRef {
            incarnation: "origin".into(),
            seq,
        };
        for seq in 1..=527 {
            store
                .ledger_admit_typed("peer", &effect(seq), 10, 600, 10_000, 0, None, &mut || true)
                .unwrap();
            store
                .ledger_record("peer", &effect(seq), "response", b"abc", false, 0)
                .unwrap();
        }
        store.ledger_note_confirmed_watermark("peer", &effect(300)).unwrap();
        store.ledger_apply_confirmed_ranges("peer", &[fed_core::frame::ConfirmedRange {
            incarnation: effect(0).incarnation,
            from: 302,
            to: 526,
        }]).unwrap();

        let commits = store.durable_transaction_commit_count();
        assert_eq!(store.ledger_prune_due("peer", 1, 0).unwrap(), LedgerRetentionResult::Committed {
            accrued_ms: 1,
            pruned_rows: 512,
        });
        assert_eq!(store.durable_transaction_commit_count(), commits + 1);
        assert_eq!(store.ledger_prune_due("peer", 0, 0).unwrap(), LedgerRetentionResult::Committed {
            accrued_ms: 0,
            pruned_rows: 13,
        });
        assert_eq!(store.ledger_meta_get("peer", "origin").unwrap().unwrap().expired_floor_seq, Some(300));
        let remaining = store.store.with_conn(|conn| {
            let mut query = conn.prepare("SELECT seq FROM dedup_ledger ORDER BY seq")?;
            let rows = query.query_map([], |row| row.get::<_, i64>(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
        }).unwrap();
        assert_eq!(remaining, [301, 527]);
    }

    #[cfg(test)]
    #[test]
    fn retention_commit_enumerates_candidates_once_and_reads_usage_constant_times() {
        let dir = temp_dir("retention-select-counts");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        for index in 1..=3 {
            let effect = EffectRef {
                incarnation: format!("incarnation-{index}"),
                seq: 1,
            };
            store
                .ledger_admit_typed("peer", &effect, 10, 100, 1000, 0, None, &mut || true)
                .unwrap();
            store
                .ledger_record("peer", &effect, "response", b"abc", false, 0)
                .unwrap();
            store
                .ledger_note_confirmed_watermark("peer", &effect)
                .unwrap();
        }
        let before = store.durable_transaction_commit_count();
        assert_eq!(
            store.ledger_prune_due("peer", 0, 10).unwrap(),
            LedgerRetentionResult::Noop
        );
        assert_eq!(store.durable_transaction_commit_count(), before);
        let sql = capture_sql(&store, || {
            assert_eq!(
                store.ledger_prune_due("peer", 10, 10).unwrap(),
                LedgerRetentionResult::Committed {
                    accrued_ms: 10,
                    pruned_rows: 3
                }
            );
        });
        assert_eq!(
            sql.iter()
                .filter(|sql| sql.contains("SELECT m.incarnation, m.high_water_seq, m.expired_floor_seq"))
                .count(),
            1,
            "retention must enumerate candidates once"
        );
        assert_eq!(
            sql.iter()
                .filter(|sql| sql.contains("FROM ledger_peer_usage")
                    && sql.trim_start().starts_with("SELECT"))
                .count(),
            1,
            "retention usage reads must be constant"
        );
        assert_eq!(store.ledger_usage("peer").unwrap(), LedgerUsage::default());
        assert_eq!(store.durable_transaction_commit_count(), before + 1);
        assert_eq!(
            store.ledger_prune_due("peer", 10, 10).unwrap(),
            LedgerRetentionResult::Noop
        );
    }
    #[cfg(test)]
    #[test]
    fn retention_rechecks_a_concurrent_change_without_committing_accrual() {
        let dir = temp_dir("retention-preflight-race");
        let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
        let effect = EffectRef {
            incarnation: "incarnation".into(),
            seq: 1,
        };
        store
            .ledger_admit_typed("peer", &effect, 10, 100, 1000, 0, None, &mut || true)
            .unwrap();
        store
            .ledger_record("peer", &effect, "response", b"abc", false, 0)
            .unwrap();
        store
            .ledger_note_confirmed_watermark("peer", &effect)
            .unwrap();
        let racing_store = Arc::clone(&store);
        let racing_effect = effect.clone();
        store
            .fault_hooks
            .arm_callback(FaultPoint::BeforeLedgerRetentionTransaction, move || {
                assert_eq!(
                    racing_store
                        .ledger_prune("peer", &racing_effect.incarnation, 1, 0)
                        .unwrap(),
                    Some(1)
                );
            });
        let before = store.durable_transaction_commit_count();
        assert_eq!(
            store.ledger_prune_due("peer", 10, 0).unwrap(),
            LedgerRetentionResult::Noop
        );
        assert_eq!(store.durable_transaction_commit_count(), before + 1);
        assert_eq!(
            store
                .ledger_meta_get("peer", &effect.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            0
        );
        assert_usage_matches_rows(&store, "peer");
    }
    #[cfg(test)]
    #[test]
    fn retention_preflight_is_an_indexed_existence_probe() {
        let dir = temp_dir("retention-preflight-plan");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = EffectRef {
            incarnation: "incarnation".into(),
            seq: 1,
        };
        store
            .ledger_admit_typed("peer", &effect, 10, 100, 1000, 0, None, &mut || true)
            .unwrap();
        store
            .ledger_record("peer", &effect, "response", b"abc", false, 0)
            .unwrap();
        store
            .ledger_note_confirmed_watermark("peer", &effect)
            .unwrap();
        let sql = capture_sql(&store, || {
            assert_eq!(
                store.ledger_prune_due("peer", 0, 10).unwrap(),
                LedgerRetentionResult::Noop
            )
        });
        let probe = sql
            .iter()
            .find(|sql| sql.contains("FROM ledger_meta AS m"))
            .unwrap();
        assert!(probe.starts_with("SELECT EXISTS("));
        store
            .store
            .with_conn(|conn| {
                let plans = issued_query_plan(conn, probe)?;
                assert!(
                    plans
                        .iter()
                        .any(|plan| plan.contains("SEARCH m USING INDEX")),
                    "preflight must seek peer metadata: {plans:?}"
                );
                assert!(
                    !plans
                        .iter()
                        .any(|plan| plan.contains("SCAN dedup_ledger") || plan.contains("SCAN d")),
                    "preflight must seek ledger rows: {plans:?}"
                );
                Ok(())
            })
            .unwrap();
    }
    #[cfg(test)]
    #[test]
    fn relay_cap_batches_count_once_and_preserve_live_rows() {
        let dir = temp_dir("relay-cap-counts");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let live = store.rdv_begin_relay_attempt("live", "0", 0).unwrap();
        for stamp in 1..=5 {
            let row = store
                .rdv_begin_relay_attempt("terminal", "1", stamp)
                .unwrap();
            store
                .rdv_finish_relay_attempt(row, RelayAttemptOutcome::Success)
                .unwrap();
        }
        let sql = capture_sql(&store, || {
            assert_eq!(store.rdv_relay_attempt_prune_batch(0, 3, 2, 1).unwrap(), 1);
            assert_eq!(store.rdv_relay_attempt_prune_batch(0, 3, 2, 1).unwrap(), 1);
            assert_eq!(store.rdv_relay_attempt_prune_batch(0, 3, 2, 1).unwrap(), 1);
            assert_eq!(store.rdv_relay_attempt_prune_batch(0, 3, 2, 1).unwrap(), 0);
        });
        assert_eq!(
            sql.iter()
                .filter(|sql| sql.contains("COUNT(*) FROM rdv_relay_attempts"))
                .count(),
            1,
            "relay backlog must count only once"
        );
        let rows = store.rdv_relay_attempts().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].row_id, live);
        assert_eq!(rows[1].local_grant_received_at_ms, 4);
        drop(store);
        // After a reopen, the attempt without an outcome belongs to the
        // previous process, which can no longer finish it. Once it is older
        // than the cutoff, the next batch reclaims it before any terminal row.
        let reopened = FedStore::open(&descriptor(&dir)).unwrap();
        assert_eq!(
            reopened.rdv_relay_attempt_prune_batch(5, 3, 2, 1).unwrap(),
            1
        );
        let rows = reopened.rdv_relay_attempts().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.row_id != live));
    }
    #[cfg(test)]
    #[test]
    fn audit_batch_prepares_insert_once() {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        let dir = temp_dir("audit-prepare-count");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let prepares = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&prepares);
        store
            .store
            .with_conn_mut(|conn| {
                conn.flush_prepared_statement_cache();
                conn.authorizer(Some(move |context: AuthContext<'_>| {
                    if matches!(
                        context.action,
                        AuthAction::Insert {
                            table_name: "fed_audit"
                        }
                    ) {
                        counter.fetch_add(1, Ordering::SeqCst);
                    }
                    Authorization::Allow
                }))
            })
            .unwrap();
        let before = store.durable_transaction_commit_count();
        let events = (1..=4).map(|seq| audit_event(seq, 10)).collect::<Vec<_>>();
        store.append_audit_batch(&events).unwrap();
        store
            .store
            .with_conn_mut(|conn| {
                conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
            })
            .unwrap();
        assert_eq!(store.durable_transaction_commit_count(), before + 1);
        assert_eq!(store.audit_len().unwrap(), 4);
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        assert_eq!(
            prepares.load(Ordering::SeqCst),
            1,
            "audit batch must prepare insert once"
        );
    }
    #[cfg(test)]
    #[test]
    fn production_unsettled_queries_use_unsettled_partial_index() {
        let dir = temp_dir("unsettled-production-plans");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        for seq in 1..=24 {
            let effect = EffectRef {
                incarnation: store.incarnation().to_string(),
                seq,
            };
            store
                .send_log_intent("peer", "remote", "epoch", &effect, "mod", "tool")
                .unwrap();
            if seq > 2 {
                store.send_log_settle(&effect, "response", b"ok").unwrap();
            }
        }
        store
            .store
            .with_conn(|conn| conn.execute_batch("ANALYZE"))
            .unwrap();
        let sql = capture_sql(&store, || {
            assert_eq!(
                store
                    .send_log_unsettled()
                    .unwrap()
                    .iter()
                    .map(|row| row.seq)
                    .collect::<Vec<_>>(),
                vec![1, 2]
            );
            assert_eq!(
                store
                    .send_log_unsettled_for_peer("peer")
                    .unwrap()
                    .iter()
                    .map(|row| row.seq)
                    .collect::<Vec<_>>(),
                vec![1, 2]
            );
            assert!(store.send_log_has_unsettled_for_peer("peer").unwrap());
            assert!(!store.send_log_has_unsettled_for_peer("other").unwrap());
        });
        store
            .store
            .with_conn(|conn| {
                for query in sql.iter().filter(|sql| {
                    sql.trim_start().starts_with("SELECT") && sql.contains("FROM send_log")
                }) {
                    let plans = issued_query_plan(conn, query)?;
                    assert!(
                        plans
                            .iter()
                            .any(|plan| plan.contains("send_log_mutating_unsettled_peer_seq")),
                        "unsettled query must use partial index: {query}; {plans:?}"
                    );
                }
                Ok(())
            })
            .unwrap();
    }
    #[cfg(test)]
    #[test]
    fn empty_authority_sweep_has_zero_commits() {
        let dir = temp_dir("authority-empty-sweep");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let before = store.durable_transaction_commit_count();
        assert_eq!(
            store.authority_retention_sweep(100).unwrap(),
            AuthorityRetentionResult::default()
        );
        assert_eq!(
            store.durable_transaction_commit_count(),
            before,
            "empty authority sweep must not commit"
        );
        store
            .store
            .with_conn(|conn| insert_empty_exposure(conn, 1))
            .unwrap();
        assert_eq!(
            store
                .authority_retention_sweep(100)
                .unwrap()
                .exposure_sets_collected,
            1
        );
        assert_eq!(store.durable_transaction_commit_count(), before + 1);
    }
    #[cfg(test)]
    #[test]
    fn exposure_reference_lookup_is_indexed() {
        let dir = temp_dir("authority-reference-plan");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        for index in 1..=3 {
            store
                .authority_write_account_standing(&authority_member_write(
                    "org",
                    &format!("account-{index}"),
                    1,
                    1,
                    1,
                    authority_policy("owner"),
                ))
                .unwrap();
        }
        store
            .store
            .with_conn(|conn| insert_empty_exposure(conn, 99))
            .unwrap();
        let sql = capture_sql(&store, || {
            assert_eq!(
                store
                    .authority_retention_sweep(100)
                    .unwrap()
                    .exposure_sets_collected,
                1
            );
        });
        let gc = sql
            .iter()
            .find(|sql| sql.contains("DELETE FROM exposure_set"))
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                let plans = issued_query_plan(conn, gc)?;
                assert!(
                    plans
                        .iter()
                        .any(|plan| plan.contains("account_standing_exposure_id")),
                    "exposure GC must use reference index: {plans:?}"
                );
                Ok(())
            })
            .unwrap();
        assert!(store
            .authority_account_standing("org", "account-1")
            .unwrap()
            .is_some());
    }
    #[cfg(test)]
    #[test]
    fn v41_adds_exposure_reference_index_without_changing_v40_rows() {
        let dir = temp_dir("exposure-index-upgrade");
        let old = open_sqlite(&descriptor(&dir)).unwrap();
        old.migrate("fed", &MIGRATIONS[..40]).unwrap();
        old.with_conn(|conn| insert_empty_exposure(conn, 7))
            .unwrap();
        drop(old);
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert_eq!(
            store
                .authority_exposure_set(7)
                .unwrap()
                .unwrap()
                .entry_count,
            0
        );
        store.store.with_conn(|conn| {
            let installed: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'account_standing_exposure_id')", [], |row| row.get(0))?;
            assert!(installed);
            Ok(())
        }).unwrap();
    }
    /// A schema-44 store, built by the release that recorded a vault push key,
    /// carrying such a record.
    #[cfg(test)]
    fn v44_store_with_vault_push_key(tag: &str) -> std::path::PathBuf {
        let dir = temp_dir(tag);
        let old = open_sqlite(&descriptor(&dir)).unwrap();
        old.migrate("fed", &MIGRATIONS[..44]).unwrap();
        old.with_conn(|conn| {
            assert_eq!(current_schema_version(conn)?, 44);
            conn.execute(
                "INSERT INTO vault_push_seal_key
                     (id, credential_id, public_key_hex, key_id, algorithm, recorded_at_ms)
                 VALUES (0, 'kem:mac-push:1', ?1, 'ab', 'x25519', 1)",
                ["44".repeat(32)],
            )?;
            Ok(())
        })
        .unwrap();
        drop(old);
        dir
    }
    #[cfg(test)]
    fn vault_push_seal_key_table_exists(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
        table_exists(conn, "vault_push_seal_key")
    }
    #[cfg(test)]
    #[test]
    fn v45_drops_the_vault_push_key_table_from_a_v44_store_with_a_row() {
        let dir = v44_store_with_vault_push_key("vault-push-key-drop");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        store
            .store
            .with_conn(|conn| {
                assert_eq!(current_schema_version(conn)? as usize, STORE_SCHEMA_VERSION);
                assert!(
                    !vault_push_seal_key_table_exists(conn)?,
                    "migration 45 must drop the recorded vault push key"
                );
                Ok(())
            })
            .unwrap();
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// A trust export taken from a schema-44 store, which still holds the
    /// vault push key table, imports into a store at the current schema: the
    /// table was never part of the trust document, and the import's target
    /// no longer has it.
    #[cfg(test)]
    #[test]
    fn v44_trust_export_imports_after_the_vault_push_key_table_is_dropped() {
        // The source must look like a store a schema-44 daemon served, with
        // the identity and migration markers its open wrote, because the
        // import checks those markers. Open it at the current schema, then
        // remove later migration markers and replay migration 44's table.
        let source = temp_dir("vault-push-key-export");
        let mut source_descriptor = descriptor(&source);
        source_descriptor.storage_namespace = "export-source".into();
        drop(FedStore::open(&source_descriptor).unwrap());
        let rewind = open_sqlite(&source_descriptor).unwrap();
        rewind
            .with_conn(|conn| {
                conn.execute(
                    "DELETE FROM cortexkit_schema_version WHERE namespace = 'fed' AND version > 44",
                    [],
                )?;
                conn.execute_batch(MIGRATIONS[43].statements)?;
                conn.execute(
                    "INSERT INTO vault_push_seal_key
                         (id, credential_id, public_key_hex, key_id, algorithm, recorded_at_ms)
                     VALUES (0, 'kem:mac-push:1', ?1, 'ab', 'x25519', 1)",
                    ["44".repeat(32)],
                )?;
                assert_eq!(current_schema_version(conn)?, 44);
                let owner: String = conn.query_row(
                    "SELECT storage_namespace FROM cortexkit_owner",
                    [],
                    |row| row.get(0),
                )?;
                assert_eq!(owner, "export-source");
                Ok(())
            })
            .unwrap();
        drop(rewind);
        let artifact = export_trust_document(&source.join("store.db")).unwrap();
        let document: serde_json::Value = serde_json::from_slice(&artifact.bytes).unwrap();
        assert_eq!(document["schema_version"], 44);
        assert!(document["tables"].get("vault_push_seal_key").is_none());
        assert!(document["tables"].get("cortexkit_owner").is_none());
        let target = temp_dir("vault-push-key-import");
        import_trust_document(&artifact.bytes, &target, None).unwrap();
        let restored = FedStore::open(&descriptor(&target)).unwrap();
        restored
            .store
            .with_conn(|conn| {
                assert_eq!(current_schema_version(conn)? as usize, STORE_SCHEMA_VERSION);
                assert!(!vault_push_seal_key_table_exists(conn)?);
                let owner: (String, String) = conn.query_row(
                    "SELECT module_id, storage_namespace FROM cortexkit_owner",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                assert_eq!(owner, (TRUST_STORE_MODULE_ID.into(), TRUST_STORE_NAMESPACE.into()));
                Ok(())
            })
            .unwrap();
        drop(restored);
        std::fs::remove_dir_all(source).ok();
        std::fs::remove_dir_all(target).ok();
    }
    #[cfg(test)]
    use super::*;
    #[cfg(test)]
    #[test]
    fn compatibility_admission_is_absent_from_the_production_api() {
        let matcher = |source: &str| {
            let compact = crate::source_scan::code(&store_trust_source(source))
                .split_whitespace()
                .collect::<String>();
            compact.contains("pubfnledger_admit(")
                || compact.contains("pub(crate)fnledger_admit_reserved(")
        };
        for signature in [
            "pub fn ledger_admit(",
            "pub(crate) fn ledger_admit_reserved(",
        ] {
            assert!(
                matcher(signature),
                "compatibility API matcher must recognize both old signatures"
            );
        }
        assert!(!matcher(
            "/* pub fn ledger_admit( */ let x = \"pub(crate) fn ledger_admit_reserved(\";"
        ));
        for (tests, production) in crate::source_scan_context::source_after_test_modules(
            "pub fn ledger_admit() {}",
        ) {
            assert!(!matcher(&tests), "test-only compatibility APIs must be ignored");
            assert!(
                matcher(&production),
                "production compatibility APIs after test modules must remain visible"
            );
        }
        assert!(
            !matcher(crate::source_scan_context::store_source()),
            "compatibility admission must not be available in the production API"
        );
    }
    #[cfg(test)]
    #[test]
    fn authority_payload_rederivation_rejects_invalid_tiers() {
        let exposure = digest_exposure_set(&[]).unwrap();
        let mut policy = AuthorityPolicyRecord {
            role: "member".into(),
            ceiling_tier: 1,
            ceiling_credential: AuthorityCeiling::Ask,
            ceiling_financial: AuthorityCeiling::Allowed,
            exposure_id: 1,
            payload_hash: [0; 32],
        };
        for tier in [0, 6] {
            policy.ceiling_tier = tier;
            assert!(
                rederive_authority_payload_hash(&policy, *exposure.hash()).is_err(),
                "invalid policy tier {tier} must be rejected"
            );
        }
        for tier in [1, 5] {
            policy.ceiling_tier = tier;
            let canonical = digest_authority_payload(
                AuthorityPayload {
                    role: "member",
                    ceiling_tier: tier,
                    ceiling_credential: 0,
                    ceiling_financial: 1,
                },
                &exposure,
            )
            .unwrap();
            assert_eq!(
                rederive_authority_payload_hash(&policy, *exposure.hash()).unwrap(),
                *canonical.hash()
            );
        }
    }
    #[cfg(test)]
    #[test]
    fn durable_numeric_readers_reject_negative_values() {
        let dir = temp_dir("negative-numeric");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let incarnation = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        for column in [
            "high_water_seq",
            "expired_floor_seq",
            "confirmed_watermark_seq",
            "reachable_time_ms",
        ] {
            store
                .ledger_meta_set("peer", incarnation, &LedgerMeta::default())
                .unwrap();
            let invalid = if column == "reachable_time_ms" {
                -1
            } else {
                -2
            };
            store
                .store
                .with_conn(|conn| {
                    conn.execute(&format!("UPDATE ledger_meta SET {column} = ?1"), [invalid])?;
                    Ok(())
                })
                .unwrap();
            assert!(
                store.ledger_meta_get("peer", incarnation).is_err(),
                "negative {column} must not decode as unsigned"
            );
            assert!(store.ledger_meta_for_peer("peer").is_err());
        }
        store
            .ledger_meta_set("peer", incarnation, &LedgerMeta::default())
            .unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_upsert_candidates(peer, &[rdv_candidate("192.0.2.1:1000", 1, 1)])
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute("UPDATE rdv_candidates SET received_at_ms = -1", [])?;
                Ok(())
            })
            .unwrap();
        assert!(store.rdv_candidates_with_timing(peer).is_err());
        store.rdv_begin_relay_attempt("pipe", "1", 1).unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.pragma_update(None, "ignore_check_constraints", true)?;
                conn.execute(
                    "UPDATE rdv_relay_attempts SET local_grant_received_at_ms = -1",
                    [],
                )?;
                conn.pragma_update(None, "ignore_check_constraints", false)?;
                Ok(())
            })
            .unwrap();
        assert!(store.rdv_relay_attempts().is_err());
        let effect = intent_effect(&store, 1);
        for column in ["created_ms", "settled_ms"] {
            store
                .store
                .with_conn(|conn| {
                    conn.execute(&format!("UPDATE send_log SET {column} = -1"), [])?;
                    Ok(())
                })
                .unwrap();
            assert!(store.send_log_get(&effect).is_err());
            store
                .store
                .with_conn(|conn| {
                    conn.execute(&format!("UPDATE send_log SET {column} = 1"), [])?;
                    Ok(())
                })
                .unwrap();
        }
        assert!(store
            .ledger_meta_set(
                "peer",
                incarnation,
                &LedgerMeta {
                    high_water_seq: Some(u64::MAX),
                    ..LedgerMeta::default()
                }
            )
            .is_err());
        assert!(store
            .ledger_meta_set(
                "peer",
                incarnation,
                &LedgerMeta {
                    reachable_time_ms: u64::MAX,
                    ..LedgerMeta::default()
                }
            )
            .is_err());
        let effect = EffectRef {
            incarnation: incarnation.into(),
            seq: 1,
        };
        store
            .ledger_admit_typed(
                "peer",
                &effect,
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
            .ledger_record("peer", &effect, "response", b"body", false, 0)
            .unwrap();
        store
            .ledger_note_confirmed_watermark("peer", &effect)
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE ledger_meta SET reachable_time_ms = -1 WHERE peer_fp = 'peer'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(store.ledger_prune_due("peer", 0, 0).is_err());
        assert!(matches!(
            store.ledger_lookup("peer", &effect).unwrap(),
            LedgerAnswer::Recorded { .. }
        ));
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn cli_readers_never_create_a_missing_store() {
        let dir = temp_dir("cli-no-create");
        for (name, result) in [
            (
                "notices",
                rdv_cli_unanswered_join_notices(&dir.join("notices.db")).map(|_| ()),
            ),
            (
                "roster",
                rdv_cli_roster_list(&dir.join("roster.db")).map(|_| ()),
            ),
            (
                "pending",
                roster_cli_reenrolled_pending(&dir.join("pending.db")).map(|_| ()),
            ),
            (
                "verified",
                roster_cli_effective_verified(&dir.join("verified.db"), &"11".repeat(32))
                    .map(|_| ()),
            ),
        ] {
            assert!(result.is_err());
            assert!(
                !dir.join(format!("{name}.db")).exists(),
                "CLI reader {name} must not create a missing store"
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn retirement_removes_the_peer_exposure_projection() {
        let dir = temp_dir("retire-exposure");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let exposure = DurableExposureRecord {
            org_grant_exposure: Some(Vec::new()),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 4,
            authority_generation: 9,
        };
        store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        store.exposure_record_set_for_test(peer, &exposure).unwrap();
        store.roster_delete(peer).unwrap();
        assert!(
            store.exposure_record(peer).unwrap().is_none(),
            "roster deletion must remove exposure"
        );
        let entry = store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        store.exposure_record_set_for_test(peer, &exposure).unwrap();
        drop(store);
        rdv_cli_retire_roster_entry(
            &dir.join("store.db"),
            &peer.to_hex(),
            entry.roster_version,
            false,
        )
        .unwrap();
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert!(
            store.exposure_record(peer).unwrap().is_none(),
            "retirement must remove exposure"
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn equal_generation_cannot_report_tombstone_cleared() {
        let dir = temp_dir("clear-equal");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 1, Some(10), "enrollment"))
            .unwrap();
        assert!(
            !store.clear_tombstone(peer, 10, 1).unwrap(),
            "equal generation must not report cleared"
        );
        assert!(store.rdv_supersession_for(peer).unwrap().is_none());
        assert!(store.clear_tombstone(peer, 11, 2).unwrap());
        assert!(!store.rdv_is_tombstoned(peer).unwrap());
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn clear_without_lineage_does_not_fabricate_an_enrollment() {
        let dir = temp_dir("clear-lineage");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        assert!(
            !store.clear_tombstone(peer, 10, 1).unwrap(),
            "clear without lineage must refuse"
        );
        assert!(store.rdv_supersession_for(peer).unwrap().is_none());
        store
            .rdv_apply_authoritative_registry_row(
                peer,
                &[],
                Some(10),
                Some("real-enrollment"),
                2,
                false,
            )
            .unwrap();
        assert_eq!(
            store
                .rdv_supersession_for(peer)
                .unwrap()
                .unwrap()
                .reenrollment_enrollment_id,
            "real-enrollment"
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn join_notice_order_is_numeric_across_decimal_widths() {
        let dir = temp_dir("notices-numeric");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        for time in ["100", "9", "10"] {
            store
                .rdv_insert_join_notice(time, peer, "peer", "macos", time, "")
                .unwrap();
        }
        let expected = ["9", "10", "100"];
        assert_eq!(
            store
                .rdv_join_notices()
                .unwrap()
                .iter()
                .map(|n| n.issued_at_ms.as_str())
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            rdv_cli_unanswered_join_notices(&dir.join("store.db"))
                .unwrap()
                .iter()
                .map(|n| n.issued_at_ms.as_str())
                .collect::<Vec<_>>(),
            expected
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn join_ack_request_is_all_or_nothing() {
        let dir = temp_dir("ack-atomic");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        for id in ["first", "second"] {
            store
                .rdv_insert_join_notice(id, peer, "peer", "macos", "10", "")
                .unwrap();
        }
        store.store.with_conn(|conn| conn.execute_batch("CREATE TRIGGER fail_second_ack BEFORE INSERT ON rdv_ack_outbox WHEN NEW.join_event_id = 'second' BEGIN SELECT RAISE(ABORT, 'second ack fault'); END")).unwrap();
        assert!(store
            .rdv_request_join_acks_for_fingerprint(&peer.fingerprint(), 100)
            .is_err());
        assert!(
            store.rdv_ack_outbox().unwrap().is_empty(),
            "failed acknowledgement batch must roll back all inserts"
        );
        store
            .store
            .with_conn(|conn| conn.execute_batch("DROP TRIGGER fail_second_ack"))
            .unwrap();
        assert_eq!(
            store
                .rdv_request_join_acks_for_fingerprint(&peer.fingerprint(), 100)
                .unwrap(),
            2
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn send_log_conflict_does_not_count_a_durable_write() {
        let dir = temp_dir("settlement-count");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let recorded = intent_effect(&store, 1);
        assert!(matches!(
            store
                .send_log_settle(&recorded, "response", b"one")
                .unwrap(),
            SettlementTransition::Applied
        ));
        let before = store.durable_transaction_commit_count();
        assert!(matches!(
            store.send_log_settle(&recorded, "error", b"two").unwrap(),
            SettlementTransition::Conflict
        ));
        assert_eq!(
            store.durable_transaction_commit_count(),
            before,
            "conflict must not count a durable write"
        );
        let missing = EffectRef {
            incarnation: store.incarnation().into(),
            seq: 999,
        };
        assert!(matches!(
            store.send_log_settle(&missing, "response", b"one").unwrap(),
            SettlementTransition::Conflict
        ));
        assert!(matches!(
            store.send_log_settle_state(&recorded, "ambiguous").unwrap(),
            SettlementTransition::Conflict
        ));
        assert!(matches!(
            store.send_log_settle_state(&missing, "ambiguous").unwrap(),
            SettlementTransition::Conflict
        ));
        assert_eq!(store.durable_transaction_commit_count(), before);
        let state = intent_effect(&store, 2);
        store.send_log_settle_state(&state, "not_sent").unwrap();
        let before = store.durable_transaction_commit_count();
        store.send_log_settle_state(&state, "not_sent").unwrap();
        assert_eq!(store.durable_transaction_commit_count(), before);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn recovery_state_api_rejects_bad_state_without_panicking() {
        let dir = temp_dir("settlement-validation");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = intent_effect(&store, 1);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.send_log_settle_state(&effect, "invalid")
        }));
        assert!(result.is_ok(), "invalid recovery state must not panic");
        assert!(result.unwrap().is_err());
        assert_eq!(
            store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// The epoch cache decides admission, so it is tier 2 in `lock_poison`: a
    /// poisoned cache refuses to change, reports every epoch as poisoned and
    /// refuses the listing. Nothing panics, and the durable alarms survive a
    /// restart, where the cache is rebuilt from the table.
    #[cfg(test)]
    #[test]
    fn poisoned_epoch_cache_fails_closed_without_panicking() {
        let dir = temp_dir("poisoned-cache");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        store
            .poison_peer_epoch("peer", "epoch", "durable fact")
            .unwrap();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = store.poisoned_epochs.lock().unwrap();
            panic!("poison cache");
        }));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert!(store.is_peer_epoch_poisoned("peer", "epoch"));
            assert!(store.is_peer_epoch_poisoned("unknown", "unknown"));
            assert!(store.poisoned_peer_epochs().is_err());
            assert!(store
                .poison_peer_epoch("peer", "second", "new fact")
                .is_err());
            assert!(store.is_peer_epoch_poisoned("peer", "second"));
        }));
        assert!(
            result.is_ok(),
            "poisoned epoch cache must not panic or lose durable facts"
        );
        drop(store);
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert!(store.is_peer_epoch_poisoned("peer", "second"));
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn registry_snapshot_prunes_orphan_platform_hints() {
        let dir = temp_dir("platform-prune");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let a = DeviceKeypair::generate().unwrap().public();
        let b = DeviceKeypair::generate().unwrap().public();
        store.rdv_upsert_registry_platform(a, "macos").unwrap();
        store.rdv_upsert_registry_platform(b, "ios").unwrap();
        store
            .rdv_apply_authoritative_registry_snapshot(&[(a, &[], None, None, false)], 1)
            .unwrap();
        assert!(
            store.rdv_registry_platform(b).unwrap().is_none(),
            "snapshot must prune absent peer platform hints"
        );
        assert_eq!(
            store.rdv_registry_platform(a).unwrap().as_deref(),
            Some("macos")
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn registry_snapshot_retains_rostered_offline_platform_hints() {
        let dir = temp_dir("platform-retain-rostered");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let phone = DeviceKeypair::generate().unwrap().public();
        store
            .roster_commit(phone, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        store.rdv_upsert_registry_platform(phone, "ios").unwrap();
        store
            .rdv_apply_authoritative_registry_snapshot(&[], 1)
            .unwrap();
        assert_eq!(
            store.rdv_registry_platform(phone).unwrap().as_deref(),
            Some("ios"),
            "a rostered offline phone must retain its platform hint"
        );
        store.roster_delete(phone).unwrap();
        assert!(store.rdv_registry_platform(phone).unwrap().is_none());
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// A later version may have stored an address of a kind that this one
    /// doesn't know.
    #[cfg(test)]
    #[test]
    fn a_candidate_that_cannot_be_decoded_hides_no_other_and_keeps_none_out() {
        let dir = temp_dir("candidate-unknown-kind");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let known = rdv_candidate("192.0.2.1:1000", 1, 1);
        store
            .rdv_upsert_candidates(peer, std::slice::from_ref(&known))
            .unwrap();
        let mut unknown = serde_json::to_value(&known).unwrap();
        unknown["kind"] = serde_json::json!("satellite");
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO rdv_candidates
                        (peer_pubkey_hex, candidate_key, candidate_json, updated_ms, received_at_ms)
                     VALUES (?1, 'satellite|', ?2, 9, 9)",
                    [peer.to_hex(), unknown.to_string()],
                )?;
                Ok(())
            })
            .unwrap();
        assert_eq!(store.rdv_candidates(peer).unwrap(), vec![known]);

        let next = rdv_candidate("192.0.2.2:1000", 2, 2);
        store
            .rdv_upsert_candidates(peer, std::slice::from_ref(&next))
            .unwrap();
        assert_eq!(store.rdv_candidates(peer).unwrap(), vec![next]);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[cfg(test)]
    #[test]
    fn stale_candidate_set_cannot_replace_newer_durable_candidates() {
        let dir = temp_dir("candidate-stale");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let newest = rdv_candidate("192.0.2.1:1000", 10, 1);
        store
            .rdv_upsert_candidates(peer, std::slice::from_ref(&newest))
            .unwrap();
        let original = store.rdv_candidates_with_timing(peer).unwrap();
        for candidate in [
            rdv_candidate("192.0.2.1:1000", 9, 2),
            rdv_candidate("192.0.2.2:1000", 9, 2),
        ] {
            store.rdv_upsert_candidates(peer, &[candidate]).unwrap();
            assert_eq!(
                store.rdv_candidates_with_timing(peer).unwrap(),
                original,
                "stale set must retain candidates and receipt anchors"
            );
        }
        store.rdv_upsert_candidates(peer, &[newest]).unwrap();
        assert_eq!(store.rdv_candidates_with_timing(peer).unwrap(), original);
        store.rdv_upsert_candidates(peer, &[]).unwrap();
        assert_eq!(store.rdv_candidates_with_timing(peer).unwrap(), original);
        let replacement = rdv_candidate("192.0.2.3:1000", 11, 3);
        store
            .rdv_upsert_candidates(peer, std::slice::from_ref(&replacement))
            .unwrap();
        assert_eq!(store.rdv_candidates(peer).unwrap(), vec![replacement]);
        store.rdv_purge_candidates_absent_from(&[]).unwrap();
        assert!(store.rdv_candidates(peer).unwrap().is_empty());
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn typed_admit_cannot_reinsert_an_expired_effect() {
        let dir = temp_dir("compat-expired");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into(),
            seq: 5,
        };
        store
            .ledger_meta_set(
                "peer",
                &effect.incarnation,
                &LedgerMeta {
                    expired_floor_seq: Some(5),
                    ..LedgerMeta::default()
                },
            )
            .unwrap();
        let result = store
            .ledger_admit_typed(
                "peer",
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .unwrap();
        assert_eq!(
            result.decision,
            LedgerAdmitDecision::Expired,
            "admission must refuse expired effects"
        );
        assert!(!result.committed);
        assert!(matches!(
            store.ledger_lookup("peer", &effect).unwrap(),
            LedgerAnswer::Expired
        ));
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn assertion_refresh_cannot_overwrite_a_concurrent_suspension() {
        let dir = temp_dir("assertion-refresh-cas");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let mut member = RosterEntry::local(LocalTrust::Verified, 0);
        member.provenance = Provenance::OrgGrant(OrgMembership::Member);
        member.org = Some("org".into());
        member.account = Some("account".into());
        member.membership_epoch = Some(7);
        member.resync_required = true;
        let member = store.roster_commit(peer, member).unwrap();
        let mut suspended = member.clone();
        suspended.provenance = Provenance::OrgGrant(OrgMembership::Suspended);
        suspended.membership_epoch = Some(8);
        let refreshed = store
            .roster_record_assertion_refresh_after_read(peer, 100, || {
                std::thread::scope(|scope| {
                    scope
                        .spawn(|| store.roster_commit(peer, suspended).unwrap())
                        .join()
                        .unwrap();
                });
            })
            .unwrap();
        assert!(
            refreshed.is_none(),
            "stale refresh must not publish a Member result"
        );
        let winner = store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(
            winner.provenance,
            Provenance::OrgGrant(OrgMembership::Suspended)
        );
        assert_eq!(winner.membership_epoch, Some(8));
        assert!(winner.resync_required);
        store.roster_commit(peer, member).unwrap();
        let fresh = store
            .roster_record_assertion_refresh(peer, 200)
            .unwrap()
            .unwrap();
        assert_eq!(fresh.session_assertion_anchor_ms, Some(200));
        assert!(!fresh.resync_required);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn store_sqlite_includes_the_wal_reset_fix() {
        let dir = temp_dir("sqlite-version");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let version: String = store
            .store
            .with_conn(|conn| conn.query_row("SELECT sqlite_version()", [], |row| row.get(0)))
            .unwrap();
        let components: Vec<u32> = version.split('.').map(|part| part.parse().unwrap()).collect();
        assert!(
            components.as_slice() >= &[3, 51, 3],
            "SQLite {version} is older than the WAL-reset fix in 3.51.3"
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The backup planner declares the journal as a portable file, and an
    /// absent portable path fails the fleet capture; so a store open must
    /// leave the journal present even when nothing has been retired.
    #[cfg(test)]
    #[test]
    fn opening_a_store_creates_an_empty_retirement_journal() {
        let dir = temp_dir("journal-ensure");
        let store = FedStore::open(&trust_store_descriptor(&dir.join("store.db"))).unwrap();
        let journal = dir.join(ROSTER_RETIREMENTS_JOURNAL);
        assert!(journal.exists(), "journal must exist after open");
        assert_eq!(std::fs::metadata(&journal).unwrap().len(), 0);
        drop(store);
    }
    /// The hello announces this machine's id from the stored `MachineId`
    /// (subc-protocol's parser), and every receiver checks it with fed-core's
    /// `valid_machine_id`, refusing the whole hello on a mismatch. If the
    /// parser ever accepted something the receiver refuses, callosum would
    /// emit hellos its own peers drop. This pins the two rules together.
    #[cfg(test)]
    #[test]
    fn every_storable_machine_id_passes_the_hello_receiver_check() {
        let candidates = [
            "853ecdb6e1681c3dc8c1c578d14c23a2",
            "0123456789abcdef0123456789abcdef",
            "853ECDB6E1681C3DC8C1C578D14C23A2",
            "853ecdb6e1681c3dc8c1c578d14c23a",
            "853ecdb6e1681c3dc8c1c578d14c23a2a",
            "853ecdb6e1681c3dc8c1c578d14c23g2",
            " 853ecdb6e1681c3dc8c1c578d14c23a",
            "",
        ];
        let mut accepted = 0;
        for candidate in candidates {
            if MachineId::parse(candidate).is_ok() {
                accepted += 1;
                assert!(
                    fed_core::frame::valid_machine_id(candidate),
                    "{candidate:?} is storable but a hello receiver refuses it"
                );
            }
        }
        // Positive control: the table exercises the accepting arm.
        assert_eq!(accepted, 2);
    }
    /// Every journal write goes through `append_locked_roster_retirement_journal`,
    /// which seeks to the end before writing: even with the handle moved to
    /// the start elsewhere, an append lands at the end and nothing earlier
    /// changes. Windows opens the journal without append mode (so a torn final
    /// line can be cut off), which makes that seek the only thing keeping old
    /// records intact there. The handle also keeps the read access Windows
    /// locking needs.
    #[cfg(test)]
    #[test]
    fn windows_journal_append_handle_supports_locking_without_overwriting() {
        use std::io::{Read, Seek, SeekFrom};

        let dir = temp_dir("windows-journal-lock");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(ROSTER_RETIREMENTS_JOURNAL);
        std::fs::write(&path, b"older\n").unwrap();
        let peer = DeviceKeypair::generate().unwrap().public().to_hex();
        let entry = |at| RosterJournalEntry::Repair {
            peer_pubkey_hex: peer.clone(),
            at_ms: at,
        };
        let line = |at| format!("{{\"peer_pubkey_hex\":\"{peer}\",\"repaired\":true,\"at_ms\":{at}}}\n");
        // Request the Windows access mode on every runner, so removing its
        // read access is caught on Unix too rather than only cross-compiled.
        let mut file = roster_retirement_journal_open_options(true)
            .open(&path)
            .unwrap();
        file.lock()
            .expect("Windows journal append handle must support locking and reading");
        file.seek(SeekFrom::Start(0)).unwrap();
        append_locked_roster_retirement_journal(&mut file, &entry(1)).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut contents = String::new();
        file.read_to_string(&mut contents)
            .expect("Windows journal append handle must support locking and reading");
        assert_eq!(
            contents,
            format!("older\n{}", line(1)),
            "append must not overwrite existing records"
        );
        drop(file);

        std::fs::write(dir.join("store.db"), b"").unwrap();
        let mut file = lock_roster_retirement_journal(&dir).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        append_locked_roster_retirement_journal(&mut file, &entry(2)).unwrap();
        drop(file);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("older\n{}{}", line(1), line(2))
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn journal_read_then_append_uses_the_same_locked_handle() {
        let dir = temp_dir("journal-lock-owner-read");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(ROSTER_RETIREMENTS_JOURNAL);
        let archived = dir.join("archived-retirements.jsonl");
        let peer = DeviceKeypair::generate().unwrap().public().to_hex();
        let retired = RosterJournalEntry::Retire {
            peer_pubkey_hex: peer.clone(),
            roster_version_retired: 1,
            retired_at_ms: 10,
        };
        let repaired = RosterJournalEntry::Repair {
            peer_pubkey_hex: peer,
            at_ms: 20,
        };
        let mut file = roster_retirement_journal_open_options(true)
            .open(&path)
            .unwrap();
        file.lock().unwrap();
        append_locked_roster_retirement_journal(&mut file, &retired).unwrap();
        assert_eq!(
            read_locked_roster_retirement_journal(&mut file, &dir)
                .expect("journal read must use the locked handle"),
            vec![retired.clone()],
            "journal read must use the locked handle"
        );
        // A pathname change must not redirect the lock owner's read. This
        // also catches a reopened-path mutation on Unix's advisory locks.
        std::fs::rename(&path, &archived).unwrap();
        assert_eq!(
            read_locked_roster_retirement_journal(&mut file, &dir)
                .expect("journal read must use the locked handle"),
            vec![retired.clone()],
            "journal read must use the locked handle"
        );
        append_locked_roster_retirement_journal(&mut file, &repaired).unwrap();
        assert_eq!(
            read_locked_roster_retirement_journal(&mut file, &dir).unwrap(),
            vec![retired.clone(), repaired.clone()],
            "reading under the lock must not overwrite earlier records on append"
        );
        drop(file);
        assert_eq!(
            parse_roster_retirement_journal(std::fs::read_to_string(&archived).unwrap()).unwrap(),
            vec![retired, repaired]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// Concurrent appenders must never tear a line. Each append is one
    /// O_APPEND write of the whole line, so writers interleave only BETWEEN
    /// lines; writing the body and the newline separately lets two writers
    /// produce `{a}{b}` on one line, which the production reader refuses.
    ///
    /// Asserted through the production reader rather than a line count,
    /// because a torn journal still has the right number of newlines.
    ///
    /// MUTATION: write the body and `\n` as two `write_all` calls. Whether
    /// that reddens depends on scheduling, so the thread and append counts are
    /// sized to make an interleave near-certain rather than possible.
    #[cfg(test)]
    #[test]
    fn concurrent_journal_appends_never_tear_a_line() {
        const THREADS: usize = 8;
        const APPENDS: usize = 200;
        let dir = temp_dir("journal-concurrent");
        std::fs::create_dir_all(&dir).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|thread| {
                let dir = dir.clone();
                let barrier = std::sync::Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    for n in 0..APPENDS {
                        // A fixed nonzero leading byte keeps every key off
                        // the small-order points the reader refuses, so the
                        // only way a line can fail to parse is by tearing.
                        let entry = RosterJournalEntry::Retire {
                            peer_pubkey_hex: format!("a1{thread:02x}{n:060x}"),
                            roster_version_retired: n as u64,
                            retired_at_ms: 1_700_000_000_000 + n as u64,
                        };
                        append_roster_retirement_journal(&dir, &entry).unwrap();
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }

        let entries = read_roster_retirement_journal(&dir)
            .expect("every concurrently appended line must parse");
        assert_eq!(entries.len(), THREADS * APPENDS);
    }

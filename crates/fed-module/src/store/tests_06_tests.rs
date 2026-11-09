
    #[cfg(test)]
    #[test]
    fn send_log_compaction_oversized_first_row_makes_forward_progress() {
        let dir = temp_dir("send-log-compaction-forward-progress");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let oversized = intent_effect(&store, 1);
        let tail = intent_effect(&store, 2);
        let oversized_len = DEFAULT_MAX_BODY_BYTES as usize + 1;
        let oversized_body = vec![0x33; oversized_len];
        store
            .send_log_settle(&oversized, "response", &oversized_body)
            .unwrap();
        store.send_log_settle(&tail, "response", b"tail").unwrap();
        for effect in [&oversized, &tail] {
            store
                .age_send_log_settlement_for_test(effect, BODY_RETENTION_FLOOR_MS + 1)
                .unwrap();
        }
        drop(oversized_body);

        let first = store
            .send_log_compact_with_byte_budget("peer-digest", "peer-epoch", 8, 1)
            .unwrap();
        assert_eq!(first.rows, 1);
        assert_eq!(first.released_body_bytes, oversized_len as u64);
        assert!(
            store
                .send_log_get(&oversized)
                .unwrap()
                .unwrap()
                .body_compacted
        );
        assert!(store
            .send_log_get(&tail)
            .unwrap()
            .unwrap()
            .outcome_body
            .is_some());

        let second = store
            .send_log_compact_with_byte_budget("peer-digest", "peer-epoch", 8, 1)
            .unwrap();
        assert_eq!(second.rows, 1);
        assert_eq!(second.released_body_bytes, 4);
        assert_eq!(store.compaction_body_reads.load(Ordering::SeqCst), 0);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn send_log_compaction_rejects_non_32_byte_digest_without_nulling_body() {
        let dir = temp_dir("send-log-compaction-invalid-digest");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = intent_effect(&store, 1);
        store
            .send_log_settle(&effect, "response", b"still-needed")
            .unwrap();
        store
            .age_send_log_settlement_for_test(&effect, BODY_RETENTION_FLOOR_MS + 1)
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE send_log SET body_digest = x'010203'
                     WHERE incarnation = ?1 AND seq = ?2",
                    rusqlite::params![effect.incarnation, effect.seq as i64],
                )?;
                Ok(())
            })
            .unwrap();

        let error = store
            .send_log_compact("peer-digest", "peer-epoch", 8)
            .expect_err("invalid non-NULL digest must abort compaction");
        assert!(error
            .to_string()
            .contains("recorded body has a non-32-byte body_digest before compaction"));
        let row = store.send_log_get(&effect).unwrap().unwrap();
        assert!(!row.body_compacted);
        assert_eq!(row.outcome_body.as_deref(), Some(&b"still-needed"[..]));
        assert_eq!(store.compaction_body_reads.load(Ordering::SeqCst), 0);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn compaction_partial_restart_preserves_watermark_and_digest_identity() {
        let dir = temp_dir("send-log-compaction-restart");
        let desc = descriptor(&dir);
        let bodies = [b"first-body".as_slice(), b"second-body", b"third-body"];
        let effects = {
            let store = FedStore::open(&desc).unwrap();
            let effects = [1_u64, 2, 3].map(|seq| intent_effect(&store, seq));
            for (effect, body) in effects.iter().zip(bodies) {
                store.send_log_settle(effect, "response", body).unwrap();
                store
                    .age_send_log_settlement_for_test(effect, BODY_RETENTION_FLOOR_MS + 1)
                    .unwrap();
            }
            assert_eq!(
                store
                    .send_log_compact("peer-digest", "peer-epoch", 1)
                    .unwrap()
                    .rows,
                1,
                "a bounded first batch simulates a crash during a longer compaction"
            );
            effects
        };

        let reopened = FedStore::open(&desc).unwrap();
        let first = reopened.send_log_get(&effects[0]).unwrap().unwrap();
        assert!(first.body_compacted);
        assert!(first.outcome_body.is_none());
        assert_eq!(first.body_digest.as_ref().map(Vec::len), Some(32));
        for effect in &effects[1..] {
            let row = reopened.send_log_get(effect).unwrap().unwrap();
            assert!(
                !row.body_compacted,
                "only the durable first batch was marked"
            );
            assert!(row.outcome_body.is_some());
        }
        assert_eq!(
            reopened.send_log_settled_watermark("peer-digest").unwrap(),
            Some(effects[2].clone()),
            "reopen keeps the settled anchor identity even after partial compaction"
        );
        assert!(matches!(
            reopened
                .send_log_settle(&effects[0], "response", bodies[0])
                .unwrap(),
            SettlementTransition::AlreadyTerminal(_)
        ));
        assert_eq!(
            reopened
                .send_log_compact("peer-digest", "peer-epoch", 8)
                .unwrap()
                .rows,
            2
        );
        drop(reopened);

        let reopened_again = FedStore::open(&desc).unwrap();
        for effect in &effects {
            let row = reopened_again.send_log_get(effect).unwrap().unwrap();
            assert_eq!(row.state, "recorded");
            assert!(row.body_compacted);
            assert!(row.outcome_body.is_none());
            assert_eq!(row.body_digest.as_ref().map(Vec::len), Some(32));
        }
        assert_eq!(
            reopened_again
                .send_log_settled_watermark("peer-digest")
                .unwrap(),
            Some(effects[2].clone())
        );
        drop(reopened_again);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn v15_migration_adds_body_columns_with_safe_defaults() {
        let dir = temp_dir("send-log-v15-migration");
        let desc = descriptor(&dir);
        let effect = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 7,
        };
        {
            // Stop at v14 so send_log lacks body_compacted / body_digest.
            let legacy = open_sqlite(&desc).unwrap();
            legacy.migrate("fed", &MIGRATIONS[..14]).unwrap();
            legacy
                .with_conn(|conn| {
                    conn.execute(
                        "INSERT INTO send_log
                         (incarnation, seq, peer_fp, peer_incarnation, peer_ledger_epoch,
                          state, module, name, mutating, outcome_kind, outcome_body,
                          created_ms, settled_ms)
                         VALUES (?1, ?2, 'peer-v15', 'peer-inc', 'peer-epoch',
                                 'recorded', 'mod', 'op', 1, 'response', x'6162',
                                 1, 2)",
                        rusqlite::params![effect.incarnation, effect.seq as i64],
                    )?;
                    Ok(())
                })
                .unwrap();
        }

        let store = FedStore::open(&desc).unwrap();
        let row = store.send_log_get(&effect).unwrap().unwrap();
        assert!(!row.body_compacted);
        assert!(row.body_digest.is_none());
        assert_eq!(row.outcome_body.as_deref(), Some(&b"ab"[..]));
        // Columns must exist for raw SQL too.
        let (compacted, digest): (i64, Option<Vec<u8>>) = store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT body_compacted, body_digest FROM send_log
                     WHERE incarnation = ?1 AND seq = ?2",
                    rusqlite::params![effect.incarnation, effect.seq as i64],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
            })
            .unwrap();
        assert_eq!(compacted, 0);
        assert!(digest.is_none());
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn v15_migration_runner_rolls_back_both_body_columns_on_failure() {
        let dir = temp_dir("send-log-v15-migration-atomic");
        let desc = descriptor(&dir);
        let legacy = open_sqlite(&desc).unwrap();
        legacy.migrate("fed", &MIGRATIONS[..14]).unwrap();

        let broken_v15 = [Migration {
            version: 15,
            statements: "
                ALTER TABLE send_log ADD COLUMN body_compacted INTEGER NOT NULL DEFAULT 0;
                ALTER TABLE send_log ADD COLUMN body_digest BLOB;
                this is intentionally invalid SQL;
            ",
        }];
        assert!(
            legacy.migrate("fed", &broken_v15).is_err(),
            "the test migration must fail after attempting both v15 ALTERs"
        );
        let columns = legacy
            .with_conn(|conn| {
                let mut stmt = conn.prepare("PRAGMA table_info(send_log)")?;
                let columns = stmt
                    .query_map([], |row| row.get::<_, String>(1))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(columns)
            })
            .unwrap();
        assert!(
            !columns.iter().any(|column| column == "body_compacted")
                && !columns.iter().any(|column| column == "body_digest"),
            "a failed v15 migration must leave neither body column behind"
        );

        legacy.migrate("fed", &MIGRATIONS[14..]).unwrap();
        let columns = legacy
            .with_conn(|conn| {
                let mut stmt = conn.prepare("PRAGMA table_info(send_log)")?;
                let columns = stmt
                    .query_map([], |row| row.get::<_, String>(1))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(columns)
            })
            .unwrap();
        assert!(
            columns.iter().any(|column| column == "body_compacted")
                && columns.iter().any(|column| column == "body_digest"),
            "a successful v15 migration must install both body columns together"
        );
        drop(legacy);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn registry_platform_is_ephemeral_and_not_trust_restore_state() {
        assert!(EPHEMERAL_TABLES.contains(&"rdv_candidates"));
        assert!(EPHEMERAL_TABLES.contains(&"rdv_registry_platform"));
        assert!(EPHEMERAL_TABLES.contains(&"peer_catalogs"));
        assert!(!TRUST_TABLES
            .iter()
            .any(|table| table.name == "rdv_registry_platform"));
        let (dir, store) = v26_schema_store("registry-platform-classification");
        store
            .with_conn(|conn| {
                assert!(table_exists(conn, "rdv_registry_platform")?);
                Ok(())
            })
            .unwrap();
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    fn fed_audit_index_names(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<String>> {
        let mut statement = conn.prepare(
            "SELECT name FROM sqlite_master
              WHERE type = 'index' AND tbl_name = 'fed_audit'
              ORDER BY name",
        )?;
        let names = statement
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(names)
    }
    #[cfg(test)]
    fn explain_query_plan(
        conn: &rusqlite::Connection,
        query: &str,
    ) -> rusqlite::Result<Vec<String>> {
        let explain = format!("EXPLAIN QUERY PLAN {query}");
        let mut statement = conn.prepare(&explain)?;
        let details = statement
            .query_map(rusqlite::params![2_000_i64], |row| row.get(3))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(details)
    }
    #[cfg(test)]
    fn v26_schema_store(tag: &str) -> (std::path::PathBuf, SqliteStore) {
        let dir = temp_dir(tag);
        let store = open_sqlite(&descriptor(&dir)).unwrap();
        store.migrate("fed", MIGRATIONS).unwrap();
        (dir, store)
    }
    #[cfg(test)]
    fn insert_empty_exposure(conn: &rusqlite::Connection, id: i64) -> rusqlite::Result<()> {
        conn.execute(
            "INSERT INTO exposure_set (id, content_hash, entry_count, payload)
             VALUES (?1, zeroblob(32), 0, x'')",
            [id],
        )?;
        Ok(())
    }
    #[cfg(test)]
    fn insert_account_standing(
        conn: &rusqlite::Connection,
        account: &str,
        severity: &str,
        exposure_id: Option<i64>,
        last_verified_ms: Option<i64>,
        fenced_at_ms: Option<i64>,
        retain_until_ms: Option<i64>,
    ) -> rusqlite::Result<usize> {
        let role = exposure_id.map(|_| "role");
        let ceiling_tier = exposure_id.map(|_| 1_i64);
        let ceiling_credential = exposure_id.map(|_| "ask");
        let ceiling_financial = exposure_id.map(|_| "allowed");
        let payload_hash = exposure_id.map(|_| vec![0_u8; 32]);
        conn.execute(
            "INSERT INTO account_standing (
                org, account, membership_epoch, authority_version,
                authority_version_floor, conflict_at_version, severity, generation,
                provenance, role, ceiling_tier, ceiling_credential, ceiling_financial,
                exposure_id, payload_hash, last_verified_ms, fenced_at_ms, retain_until_ms
             ) VALUES (
                'org', ?1, 0, 0, 0, NULL, ?2, 0, NULL, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11
             )",
            rusqlite::params![
                account,
                severity,
                role,
                ceiling_tier,
                ceiling_credential,
                ceiling_financial,
                exposure_id,
                payload_hash,
                last_verified_ms,
                fenced_at_ms,
                retain_until_ms,
            ],
        )
    }
    #[cfg(test)]
    #[test]
    fn v26_migration_installs_authority_schema_without_losing_v25_data() {
        let dir = temp_dir("authority-v26-migration");
        let desc = descriptor(&dir);
        let legacy = open_sqlite(&desc).unwrap();
        legacy.migrate("fed", &MIGRATIONS[..25]).unwrap();
        legacy
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO fed_audit_checkpoint
                     (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
                     VALUES (1, 7, x'01', 8, 9)",
                    [],
                )?;
                Ok(())
            })
            .unwrap();

        legacy.migrate("fed", &MIGRATIONS[25..26]).unwrap();
        legacy
            .with_conn(|conn| {
                let checkpoint: (i64, i64, i64) = conn.query_row(
                    "SELECT sealed_row_id, sealed_at_unix_ms, pruned_rows
                     FROM fed_audit_checkpoint WHERE id = 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?;
                assert_eq!(checkpoint, (7, 8, 9));

                for name in [
                    "account_standing",
                    "exposure_set",
                    "device_binding",
                    "local_org_authority",
                    "org_authority_floor",
                    "org_authority_regression",
                    "legacy_unattributed_fence",
                    "account_standing_by_org",
                    "account_standing_reclaimable",
                    "device_binding_by_account",
                    "device_binding_reclaimable",
                ] {
                    let exists: i64 = conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = ?1)",
                        [name],
                        |row| row.get(0),
                    )?;
                    assert_eq!(exists, 1, "v26 must install {name}");
                }
                Ok(())
            })
            .unwrap();

        drop(legacy);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn v26_migration_runner_rolls_back_partway_failure_to_v25() {
        let dir = temp_dir("authority-v26-migration-atomic");
        let desc = descriptor(&dir);
        let legacy = open_sqlite(&desc).unwrap();
        legacy.migrate("fed", &MIGRATIONS[..25]).unwrap();
        legacy
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO fed_audit_checkpoint
                     (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
                     VALUES (1, 7, x'01', 8, 9)",
                    [],
                )?;
                Ok(())
            })
            .unwrap();

        let broken_v26 = [Migration {
            version: 26,
            statements: "
                CREATE TABLE account_standing (org TEXT NOT NULL);
                CREATE TABLE exposure_set (id INTEGER PRIMARY KEY);
                this is intentionally invalid SQL;
            ",
        }];
        assert!(
            legacy.migrate("fed", &broken_v26).is_err(),
            "the test migration must fail after creating v26 tables"
        );
        legacy
            .with_conn(|conn| {
                for name in ["account_standing", "exposure_set"] {
                    let exists: i64 = conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = ?1)",
                        [name],
                        |row| row.get(0),
                    )?;
                    assert_eq!(exists, 0, "failed v26 migration must not leave {name}");
                }
                let pruned_rows: i64 = conn.query_row(
                    "SELECT pruned_rows FROM fed_audit_checkpoint WHERE id = 1",
                    [],
                    |row| row.get(0),
                )?;
                assert_eq!(pruned_rows, 9, "the v25 store must remain intact");
                Ok(())
            })
            .unwrap();

        legacy.migrate("fed", &MIGRATIONS[25..]).unwrap();
        legacy
            .with_conn(|conn| {
                let exists: i64 = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = 'account_standing')",
                    [],
                    |row| row.get(0),
                )?;
                assert_eq!(exists, 1, "the retry must still apply v26");
                Ok(())
            })
            .unwrap();

        drop(legacy);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn v28_drops_audit_timestamp_index_for_fresh_and_v27_stores() {
        let fresh_dir = temp_dir("audit-index-v28-fresh");
        {
            let fresh = FedStore::open(&descriptor(&fresh_dir)).unwrap();
            let indexes = fresh.store.with_conn(fed_audit_index_names).unwrap();
            assert!(
                indexes.is_empty(),
                "a fresh store must not retain fed_audit indexes: {indexes:?}"
            );
        }
        std::fs::remove_dir_all(fresh_dir).ok();

        let migrated_dir = temp_dir("audit-index-v28-migrated");
        let migrated = open_sqlite(&descriptor(&migrated_dir)).unwrap();
        migrated.migrate("fed", &MIGRATIONS[..27]).unwrap();
        let before = migrated.with_conn(fed_audit_index_names).unwrap();
        assert_eq!(
            before,
            vec!["fed_audit_ts"],
            "v27 must contain the old index"
        );

        migrated.migrate("fed", &MIGRATIONS[27..]).unwrap();
        let after = migrated.with_conn(fed_audit_index_names).unwrap();
        assert!(
            after.is_empty(),
            "v28 must remove every fed_audit index: {after:?}"
        );
        drop(migrated);
        std::fs::remove_dir_all(migrated_dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn audit_retention_query_plans_do_not_use_a_fed_audit_index() {
        let dir = temp_dir("audit-index-query-plans");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let plans = store
            .store
            .with_conn(|conn| {
                Ok::<_, rusqlite::Error>([
                    ("K_age", explain_query_plan(conn, AUDIT_K_AGE_QUERY)?),
                    (
                        "fed_audit_age_prefix_remains",
                        explain_query_plan(conn, AUDIT_AGE_PREFIX_REMAINS_QUERY)?,
                    ),
                ])
            })
            .unwrap();

        for (consumer, plan) in plans {
            let audit_details: Vec<&str> = plan
                .iter()
                .map(String::as_str)
                .filter(|detail| detail.contains("fed_audit"))
                .collect();
            assert!(
                !audit_details.is_empty(),
                "{consumer} plan must mention fed_audit: {plan:?}"
            );
            assert!(
                audit_details.iter().all(|detail| !detail.contains("INDEX")),
                "{consumer} must resolve without a fed_audit index: {plan:?}"
            );
        }

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// Enforces invariant `F12-POLICY-COMPLETE`.
    #[cfg(test)]
    #[test]
    fn a_member_row_cannot_exist_without_a_complete_policy() {
        let (dir, store) = v26_schema_store("authority-policy-complete");
        store
            .with_conn(|conn| {
                insert_empty_exposure(conn, 1)?;
                assert!(
                    insert_account_standing(
                        conn,
                        "member-with-policy",
                        "member",
                        Some(1),
                        Some(10),
                        None,
                        Some(20)
                    )
                    .is_ok(),
                    "a member with a complete policy must be admitted"
                );
                assert!(
                    insert_account_standing(
                        conn,
                        "suspended-without-policy",
                        "suspended",
                        None,
                        None,
                        Some(10),
                        Some(20)
                    )
                    .is_ok(),
                    "a refusal-first row without policy must be admitted"
                );
                assert!(
                    conn.execute(
                        "INSERT INTO account_standing (
                            org, account, membership_epoch, authority_version,
                            authority_version_floor, severity, generation, role,
                            last_verified_ms, fenced_at_ms, retain_until_ms
                         ) VALUES (
                            'org', 'partial-policy', 0, 0, 0, 'suspended', 0, 'role',
                            NULL, 10, 20
                         )",
                        [],
                    )
                    .is_err(),
                    "a partial policy tuple must be rejected"
                );
                assert!(
                    insert_account_standing(
                        conn,
                        "member-without-policy",
                        "member",
                        None,
                        Some(10),
                        None,
                        Some(20)
                    )
                    .is_err(),
                    "a member without a policy must be rejected"
                );
                Ok(())
            })
            .unwrap();
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// Enforces invariant `F12-SEVERITY-DERIVED`.
    #[cfg(test)]
    #[test]
    fn schema_rejects_contradictory_severity_and_fence() {
        let (dir, store) = v26_schema_store("authority-severity-derived");
        store
            .with_conn(|conn| {
                insert_empty_exposure(conn, 1)?;
                for (
                    account,
                    severity,
                    exposure_id,
                    last_verified_ms,
                    fenced_at_ms,
                    retain_until_ms,
                ) in [
                    ("member", "member", Some(1), Some(10), None, Some(20)),
                    ("suspended", "suspended", None, None, Some(10), Some(20)),
                    ("tombstoned", "tombstoned", None, None, Some(10), None),
                    ("dissolved", "dissolved", None, None, Some(10), None),
                ] {
                    assert!(
                        insert_account_standing(
                            conn,
                            account,
                            severity,
                            exposure_id,
                            last_verified_ms,
                            fenced_at_ms,
                            retain_until_ms,
                        )
                        .is_ok(),
                        "a valid {severity} row must be admitted"
                    );
                }
                assert!(
                    insert_account_standing(
                        conn,
                        "member-fenced",
                        "member",
                        Some(1),
                        Some(10),
                        Some(10),
                        Some(20)
                    )
                    .is_err(),
                    "a member must not carry a fence timestamp"
                );
                assert!(
                    insert_account_standing(
                        conn,
                        "suspended-unfenced",
                        "suspended",
                        None,
                        None,
                        None,
                        Some(20)
                    )
                    .is_err(),
                    "a suspended row must carry a fence timestamp"
                );
                assert!(
                    insert_account_standing(
                        conn,
                        "tombstoned-reclaimable",
                        "tombstoned",
                        None,
                        None,
                        Some(10),
                        Some(20)
                    )
                    .is_err(),
                    "a tombstoned row must not carry a reclamation deadline"
                );
                assert!(
                    insert_account_standing(
                        conn,
                        "dissolved-verified",
                        "dissolved",
                        None,
                        Some(10),
                        Some(10),
                        None
                    )
                    .is_err(),
                    "a dissolved row must not carry a verification timestamp"
                );
                assert!(
                    insert_account_standing(
                        conn,
                        "member-before-anchor",
                        "member",
                        Some(1),
                        Some(20),
                        None,
                        Some(10)
                    )
                    .is_err(),
                    "a deadline before its verification anchor must be rejected"
                );
                assert!(
                    conn.execute(
                        "INSERT INTO local_org_authority
                         (org, membership_epoch, authority_version, authority_version_floor,
                          severity, generation, fenced_at_ms)
                         VALUES ('member-local', 0, 0, 0, 'member', 0, NULL)",
                        [],
                    )
                    .is_ok(),
                    "an unfenced local member must be admitted"
                );
                assert!(
                    conn.execute(
                        "INSERT INTO local_org_authority
                         (org, membership_epoch, authority_version, authority_version_floor,
                          severity, generation, fenced_at_ms)
                         VALUES ('member-local-fenced', 0, 0, 0, 'member', 0, 10)",
                        [],
                    )
                    .is_err(),
                    "a fenced local member must be rejected"
                );
                Ok(())
            })
            .unwrap();
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// Enforces invariant `F12-EMPTY-NOT-NULL`.
    #[cfg(test)]
    #[test]
    fn empty_exposure_is_not_null_exposure() {
        let (dir, store) = v26_schema_store("authority-empty-exposure");
        store
            .with_conn(|conn| {
                insert_empty_exposure(conn, 1)?;
                assert!(
                    insert_account_standing(conn, "empty-exposure", "member", Some(1), Some(10), None, Some(20)).is_ok(),
                    "a complete policy may reference the canonical empty exposure set"
                );
                assert!(
                    insert_account_standing(conn, "absent-policy", "suspended", None, None, Some(10), Some(20)).is_ok(),
                    "a refusal-first row may have no policy"
                );
                assert!(
                    conn.execute(
                        "INSERT INTO account_standing (
                            org, account, membership_epoch, authority_version,
                            authority_version_floor, severity, generation, role,
                            ceiling_tier, ceiling_credential, ceiling_financial, payload_hash,
                            last_verified_ms, fenced_at_ms, retain_until_ms
                         ) VALUES (
                            'org', 'null-exposure', 0, 0, 0, 'member', 0, 'role', 1, 'ask',
                            'allowed', zeroblob(32), 10, NULL, 20
                         )",
                        [],
                    )
                    .is_err(),
                    "a policy with a NULL exposure reference must be rejected"
                );
                let empty_entry_count: i64 = conn.query_row(
                    "SELECT entry_count FROM exposure_set WHERE id = 1",
                    [],
                    |row| row.get(0),
                )?;
                assert_eq!(empty_entry_count, 0);
                let member_exposure_id: Option<i64> = conn.query_row(
                    "SELECT exposure_id FROM account_standing WHERE account = 'empty-exposure'",
                    [],
                    |row| row.get(0),
                )?;
                let absent_policy: (Option<String>, Option<i64>) = conn.query_row(
                    "SELECT role, exposure_id FROM account_standing WHERE account = 'absent-policy'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                assert_eq!(member_exposure_id, Some(1));
                assert_eq!(absent_policy, (None, None));
                Ok(())
            })
            .unwrap();
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    fn authority_store(tag: &str) -> (std::path::PathBuf, FedStore) {
        let dir = temp_dir(tag);
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        (dir, store)
    }
    #[cfg(test)]
    fn authority_policy(role: &str) -> AuthorityPolicyInput {
        AuthorityPolicyInput {
            role: role.to_string(),
            ceiling_tier: 3,
            ceiling_credential: AuthorityCeiling::Allowed,
            ceiling_financial: AuthorityCeiling::Ask,
            exposure: vec![ExposeEntry::Tool {
                module: "inventory".to_string(),
                tool: "read".to_string(),
            }],
        }
    }
    #[cfg(test)]
    fn authority_policy_with_tool(role: &str, module: &str, tool: &str) -> AuthorityPolicyInput {
        AuthorityPolicyInput {
            role: role.to_string(),
            ceiling_tier: 3,
            ceiling_credential: AuthorityCeiling::Allowed,
            ceiling_financial: AuthorityCeiling::Ask,
            exposure: vec![ExposeEntry::Tool {
                module: module.to_string(),
                tool: tool.to_string(),
            }],
        }
    }
    #[cfg(test)]
    fn authority_member_write(
        org: &str,
        account: &str,
        membership_epoch: u64,
        authority_version: u64,
        generation: u64,
        policy: AuthorityPolicyInput,
    ) -> AuthorityAccountStandingWrite {
        AuthorityAccountStandingWrite {
            org: org.to_string(),
            account: account.to_string(),
            membership_epoch,
            authority_version,
            authority_version_floor: authority_version,
            conflict_at_version: None,
            severity: AuthoritySeverity::Member,
            generation,
            provenance: Some("a2".to_string()),
            policy: Some(policy),
            last_verified_ms: Some(100),
            fenced_at_ms: None,
            retain_until_ms: Some(520),
        }
    }
    /// A row selected by content hash must be re-verified against the
    /// candidate's canonical bytes before it is reused.
    ///
    /// The shared-exposure table is keyed by a BLAKE3 hash and rows are reused
    /// by hash hit, so this check is the only thing standing between a hash
    /// collision -- or a corrupted or tampered payload column whose hash column
    /// still matches -- and an account silently adopting another account's
    /// exposure set. Every other test writes well-formed rows, under which the
    /// verification is unobservable: the write path cannot produce a row that
    /// fails it, so the check can only be reached by corrupting the table
    /// directly, which is exactly what a tampered store looks like.
    #[cfg(test)]
    #[test]
    fn a_hash_hit_whose_payload_disagrees_is_refused_rather_than_reused() {
        let (dir, store) = authority_store("authority-hash-hit-verify");

        // Seed one policy so its exposure row exists and is selectable by hash.
        store
            .authority_write_account_standing(&authority_member_write(
                "org-a",
                "acct-a",
                4,
                7,
                1,
                authority_policy("operator"),
            ))
            .expect("seed write must succeed");

        // Corrupt the stored payload while leaving the hash column intact, so
        // the row is still selected by hash but no longer describes the bytes
        // that produced it.
        store
            .store
            .with_conn(|conn| {
                let changed = conn.execute(
                    "UPDATE exposure_set SET payload = ?1",
                    [b"not the canonical bytes".as_slice()],
                )?;
                assert_eq!(changed, 1, "exactly one exposure row must be corrupted");
                Ok(())
            })
            .expect("corruption must apply");

        // A second account presenting the SAME policy hits that row by hash.
        let error = store
            .authority_write_account_standing(&authority_member_write(
                "org-a",
                "acct-b",
                4,
                7,
                1,
                authority_policy("operator"),
            ))
            .expect_err("a hash hit failing canonical verification must be refused");
        assert!(
            format!("{error}").contains("canonical verification"),
            "refusal must name the failed verification, got: {error}"
        );

        // Positive control: with the row intact the same write succeeds and
        // reuses the shared exposure row rather than inserting a second one.
        // Without this the test would pass against a store that refuses every
        // write.
        let (dir_ok, store_ok) = authority_store("authority-hash-hit-reuse");
        let first = store_ok
            .authority_write_account_standing(&authority_member_write(
                "org-a",
                "acct-a",
                4,
                7,
                1,
                authority_policy("operator"),
            ))
            .expect("first write must succeed");
        let second = store_ok
            .authority_write_account_standing(&authority_member_write(
                "org-a",
                "acct-b",
                4,
                7,
                1,
                authority_policy("operator"),
            ))
            .expect("second write must succeed");
        assert_eq!(
            first.policy.as_ref().map(|policy| policy.exposure_id),
            second.policy.as_ref().map(|policy| policy.exposure_id),
            "an identical policy must reuse the shared exposure row"
        );

        drop(store);
        drop(store_ok);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir_ok);
    }
    #[cfg(test)]
    #[test]
    fn authority_accessors_round_trip_every_v26_authority_row() {
        let (dir, store) = authority_store("authority-accessors");
        let policy = authority_policy("operator");
        let standing = store
            .authority_write_account_standing(&authority_member_write(
                "org-a",
                "account-a",
                2,
                4,
                1,
                policy.clone(),
            ))
            .unwrap();
        let stored_standing = store
            .authority_account_standing("org-a", "account-a")
            .unwrap()
            .unwrap();
        assert_eq!(stored_standing, standing);
        let exposure_id = stored_standing.policy.as_ref().unwrap().exposure_id;
        let exposure = store.authority_exposure_set(exposure_id).unwrap().unwrap();
        assert_eq!(exposure.entry_count, 1);
        assert_eq!(
            store
                .authority_exposure_set_by_hash(exposure.content_hash)
                .unwrap(),
            Some(exposure.clone())
        );
        assert_eq!(
            store
                .authority_write_device_binding(&AuthorityDeviceBinding {
                    peer_static: "peer-a".to_string(),
                    account: "account-a".to_string(),
                    device_epoch: 7,
                    generation: 3,
                    last_seen_ms: 50,
                    retain_until_ms: 60,
                })
                .unwrap(),
            store
                .authority_device_binding("peer-a", "account-a")
                .unwrap()
                .unwrap()
        );
        // Every field distinct: the reader maps columns BY POSITION, so a row
        // whose fields all share a value round-trips identically even if two
        // columns are transposed. `authority_version` and
        // `authority_version_floor` are the pair that matters -- same SQL type,
        // adjacent in the column list, and the floor is the regression
        // detector, so a transposition would compare a stale artifact against
        // the wrong bound and fail OPEN.
        let local = AuthorityLocalOrg {
            org: "org-a".to_string(),
            membership_epoch: 2,
            authority_version: 8,
            authority_version_floor: 7,
            severity: AuthoritySeverity::Member,
            generation: 4,
            fenced_at_ms: None,
        };
        assert_eq!(store.authority_write_local_org(&local).unwrap(), local);
        assert_eq!(store.authority_local_org("org-a").unwrap(), Some(local));
        // Seeded from the FLOOR, not the version -- distinct values are what
        // make that observable.
        assert_eq!(store.authority_org_floor("org-a").unwrap(), Some(7));
        let latch = AuthorityRegressionLatch {
            org: "org-a".to_string(),
            observed_version: 6,
            required_floor: 8,
            latched_at_ms: 70,
        };
        assert_eq!(store.authority_latch_regression(&latch).unwrap(), latch);
        assert_eq!(
            store
                .authority_latch_regression(&AuthorityRegressionLatch {
                    observed_version: 7,
                    required_floor: 9,
                    latched_at_ms: 80,
                    ..latch.clone()
                })
                .unwrap(),
            latch
        );
        assert_eq!(
            store.authority_regression_latch("org-a").unwrap(),
            Some(latch)
        );
        assert_eq!(
            store
                .authority_record_legacy_unattributed_fence(90)
                .unwrap(),
            90
        );
        assert_eq!(
            store
                .authority_record_legacy_unattributed_fence(100)
                .unwrap(),
            90
        );
        assert_eq!(
            store.authority_legacy_unattributed_fence().unwrap(),
            Some(90)
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn authority_version_comparison_checks_lineage_then_version_then_payload() {
        let policy = authority_policy("operator");
        let hash = policy.payload_hash().unwrap();
        let different_hash = authority_policy("auditor").payload_hash().unwrap();
        let current = AuthorityAccountStanding {
            org: "org".to_string(),
            account: "account".to_string(),
            membership_epoch: 4,
            authority_version: 9,
            authority_version_floor: 9,
            conflict_at_version: None,
            severity: AuthoritySeverity::Member,
            generation: 2,
            provenance: None,
            policy: Some(AuthorityPolicyRecord {
                role: policy.role.clone(),
                ceiling_tier: policy.ceiling_tier,
                ceiling_credential: policy.ceiling_credential,
                ceiling_financial: policy.ceiling_financial,
                exposure_id: 1,
                payload_hash: hash,
            }),
            last_verified_ms: Some(100),
            fenced_at_ms: None,
            retain_until_ms: Some(520),
        };
        assert_eq!(
            compare_authority_version(
                None,
                AuthorityVersionInput {
                    membership_epoch: 1,
                    authority_version: 1,
                    payload_hash: Some(hash),
                }
            ),
            AuthorityVersionComparison::NewLineage
        );
        assert_eq!(
            compare_authority_version(
                Some(&current),
                AuthorityVersionInput {
                    membership_epoch: 3,
                    authority_version: 99,
                    payload_hash: Some(hash),
                }
            ),
            AuthorityVersionComparison::StaleLineage
        );
        assert_eq!(
            compare_authority_version(
                Some(&current),
                AuthorityVersionInput {
                    membership_epoch: 5,
                    authority_version: 8,
                    payload_hash: Some(hash),
                }
            ),
            AuthorityVersionComparison::ProducerConflict
        );
        assert_eq!(
            compare_authority_version(
                Some(&current),
                AuthorityVersionInput {
                    membership_epoch: 4,
                    authority_version: 8,
                    payload_hash: Some(hash),
                }
            ),
            AuthorityVersionComparison::Stale
        );
        assert_eq!(
            compare_authority_version(
                Some(&current),
                AuthorityVersionInput {
                    membership_epoch: 4,
                    authority_version: 9,
                    payload_hash: Some(hash),
                }
            ),
            AuthorityVersionComparison::Refresh
        );
        assert_eq!(
            compare_authority_version(
                Some(&current),
                AuthorityVersionInput {
                    membership_epoch: 4,
                    authority_version: 9,
                    payload_hash: Some(different_hash),
                }
            ),
            AuthorityVersionComparison::AuthorityVersionConflict
        );
        assert_eq!(
            compare_authority_version(
                Some(&current),
                AuthorityVersionInput {
                    membership_epoch: 4,
                    authority_version: 10,
                    payload_hash: Some(hash),
                }
            ),
            AuthorityVersionComparison::AdvanceWatermark
        );
        assert_eq!(
            compare_authority_version(
                Some(&current),
                AuthorityVersionInput {
                    membership_epoch: 4,
                    authority_version: 10,
                    payload_hash: Some(different_hash),
                }
            ),
            AuthorityVersionComparison::ReplacePolicy
        );
    }
    #[cfg(test)]
    #[test]
    fn authority_account_write_enforces_the_version_generation_matrix() {
        let (dir, store) = authority_store("authority-write-matrix");
        let unchanged_policy = authority_policy("operator");
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "account",
                1,
                4,
                7,
                unchanged_policy.clone(),
            ))
            .unwrap();
        assert!(
            store
                .authority_write_account_standing(&authority_member_write(
                    "org",
                    "account",
                    1,
                    5,
                    8,
                    unchanged_policy.clone(),
                ))
                .is_err(),
            "an unchanged policy must not consume a generation"
        );
        let unchanged = store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "account",
                1,
                5,
                7,
                unchanged_policy,
            ))
            .unwrap();
        assert_eq!(unchanged.generation, 7);
        let changed_policy = authority_policy("auditor");
        assert!(
            store
                .authority_write_account_standing(&authority_member_write(
                    "org",
                    "account",
                    1,
                    6,
                    7,
                    changed_policy.clone(),
                ))
                .is_err(),
            "a changed policy must advance the generation"
        );
        let changed = store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "account",
                1,
                6,
                8,
                changed_policy,
            ))
            .unwrap();
        assert_eq!(changed.generation, 8);
        assert!(
            store
                .authority_write_account_standing(&authority_member_write(
                    "org",
                    "account",
                    1,
                    6,
                    8,
                    authority_policy("reader"),
                ))
                .is_err(),
            "a same-version policy conflict has no durable side winner"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// Enforces invariant `F12-CONFLICT-DURABLE`, defined in
    /// `.cortexkit/internal-docs/designs/f12-authority-domains.md`.
    #[cfg(test)]
    #[test]
    fn an_authority_version_conflict_survives_restart() {
        let (dir, store) = authority_store("authority-conflict-durable");
        let first_policy = authority_policy("operator");
        let conflicting_policy = authority_policy("auditor");
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "account",
                1,
                7,
                1,
                first_policy.clone(),
            ))
            .unwrap();
        let conflict = store
            .authority_record_version_conflict(
                "org",
                "account",
                AuthorityVersionInput {
                    membership_epoch: 1,
                    authority_version: 7,
                    payload_hash: Some(conflicting_policy.payload_hash().unwrap()),
                },
            )
            .unwrap();
        assert_eq!(
            conflict,
            AuthorityVersionComparison::AuthorityVersionConflict
        );
        drop(store);

        let reopened = FedStore::open(&descriptor(&dir)).unwrap();
        let conflicted = reopened
            .authority_account_standing("org", "account")
            .unwrap()
            .unwrap();
        assert_eq!(conflicted.conflict_at_version, Some(7));
        assert_eq!(
            compare_authority_version(
                Some(&conflicted),
                AuthorityVersionInput {
                    membership_epoch: 1,
                    authority_version: 7,
                    payload_hash: Some(first_policy.payload_hash().unwrap()),
                }
            ),
            AuthorityVersionComparison::AuthorityVersionConflict,
            "a stored conflict refuses even the first same-version payload after restart"
        );
        assert!(
            reopened
                .authority_write_account_standing(&authority_member_write(
                    "org",
                    "account",
                    1,
                    7,
                    2,
                    first_policy.clone(),
                ))
                .is_err(),
            "a same-version write cannot clear the durable conflict"
        );
        let mut resolution = authority_member_write("org", "account", 1, 8, 2, conflicting_policy);
        resolution.last_verified_ms = Some(110);
        resolution.retain_until_ms = Some(530);
        let resolved = reopened
            .authority_write_account_standing(&resolution)
            .unwrap();
        assert_eq!(resolved.conflict_at_version, None);
        assert_eq!(
            compare_authority_version(
                Some(&resolved),
                AuthorityVersionInput {
                    membership_epoch: 1,
                    authority_version: 8,
                    payload_hash: resolved.policy.as_ref().map(|policy| policy.payload_hash),
                }
            ),
            AuthorityVersionComparison::Refresh,
            "a strictly higher version positively resolves the durable conflict"
        );
        drop(reopened);
        std::fs::remove_dir_all(dir).ok();
    }
    /// Enforces invariant `F12-CLASS-FLOOR`, defined in
    /// `.cortexkit/internal-docs/designs/f12-authority-domains.md`.
    #[cfg(test)]
    #[test]
    fn concurrent_account_floor_advances_keep_the_org_max_consistent() {
        let (dir, store) = authority_store("authority-floor-concurrent");
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "a",
                1,
                1,
                0,
                authority_policy("operator"),
            ))
            .unwrap();
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "b",
                1,
                1,
                0,
                authority_policy("auditor"),
            ))
            .unwrap();
        let store = Arc::new(store);
        let barrier = Arc::new(Barrier::new(3));
        let left_store = Arc::clone(&store);
        let left_barrier = Arc::clone(&barrier);
        let left = std::thread::spawn(move || {
            left_barrier.wait();
            left_store.authority_write_account_standing(&authority_member_write(
                "org",
                "a",
                1,
                7,
                0,
                authority_policy("operator"),
            ))
        });
        let right_store = Arc::clone(&store);
        let right_barrier = Arc::clone(&barrier);
        let right = std::thread::spawn(move || {
            right_barrier.wait();
            right_store.authority_write_account_standing(&authority_member_write(
                "org",
                "b",
                1,
                9,
                0,
                authority_policy("auditor"),
            ))
        });
        barrier.wait();
        assert_eq!(left.join().unwrap().unwrap().authority_version_floor, 7);
        assert_eq!(right.join().unwrap().unwrap().authority_version_floor, 9);
        assert_eq!(store.authority_org_floor("org").unwrap(), Some(9));
        let local = AuthorityLocalOrg {
            org: "org".to_string(),
            membership_epoch: 1,
            authority_version: 11,
            authority_version_floor: 11,
            severity: AuthoritySeverity::Member,
            generation: 0,
            fenced_at_ms: None,
        };
        store.authority_write_local_org(&local).unwrap();
        assert_eq!(store.authority_org_floor("org").unwrap(), Some(11));
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// Enforces invariant `F12-CLASS-FLOOR`, defined in
    /// `.cortexkit/internal-docs/designs/f12-authority-domains.md`.
    #[cfg(test)]
    #[test]
    fn a_lower_account_floor_arriving_last_cannot_reduce_the_org_max() {
        let (dir, store) = authority_store("authority-floor-monotone");
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "high",
                1,
                9,
                0,
                authority_policy("operator"),
            ))
            .unwrap();
        assert_eq!(store.authority_org_floor("org").unwrap(), Some(9));
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "lower-arrives-last",
                1,
                5,
                0,
                authority_policy("auditor"),
            ))
            .unwrap();
        assert_eq!(
            store.authority_org_floor("org").unwrap(),
            Some(9),
            "a lower account floor must not clobber the org-wide receive watermark"
        );
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "higher-control",
                1,
                11,
                0,
                authority_policy("reader"),
            ))
            .unwrap();
        assert_eq!(
            store.authority_org_floor("org").unwrap(),
            Some(11),
            "a genuinely higher account floor must still advance the org watermark"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// Enforces invariant `F12-CLASS-FLOOR`, defined in
    /// `.cortexkit/internal-docs/designs/f12-authority-domains.md`.
    #[cfg(test)]
    #[test]
    fn lower_per_axis_floor_writes_cannot_regress_receive_watermarks() {
        let (dir, store) = authority_store("authority-per-axis-floor-monotone");
        let policy = authority_policy("operator");
        store
            .authority_write_account_standing(&authority_member_write(
                "account-org",
                "account",
                1,
                9,
                0,
                policy.clone(),
            ))
            .unwrap();
        let mut lower_account =
            authority_member_write("account-org", "account", 1, 9, 0, policy.clone());
        lower_account.authority_version_floor = 3;
        assert_eq!(
            store
                .authority_write_account_standing(&lower_account)
                .unwrap()
                .authority_version_floor,
            9
        );
        assert_eq!(
            store
                .authority_write_account_standing(&authority_member_write(
                    "account-org",
                    "account",
                    1,
                    10,
                    0,
                    policy,
                ))
                .unwrap()
                .authority_version_floor,
            10,
            "a higher account floor remains accepted"
        );

        let local = AuthorityLocalOrg {
            org: "local-org".to_string(),
            membership_epoch: 1,
            authority_version: 9,
            authority_version_floor: 9,
            severity: AuthoritySeverity::Member,
            generation: 0,
            fenced_at_ms: None,
        };
        store.authority_write_local_org(&local).unwrap();
        let lower_local = AuthorityLocalOrg {
            authority_version_floor: 3,
            ..local.clone()
        };
        assert_eq!(
            store
                .authority_write_local_org(&lower_local)
                .unwrap()
                .authority_version_floor,
            9
        );
        assert_eq!(
            store
                .authority_write_local_org(&AuthorityLocalOrg {
                    authority_version: 10,
                    authority_version_floor: 10,
                    ..local
                })
                .unwrap()
                .authority_version_floor,
            10,
            "a higher local floor remains accepted"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn a_lower_fence_cannot_regress_durable_authority_fields() {
        let (dir, store) = authority_store("authority-fence-monotone");
        let first = store
            .authority_fence_account(&AuthorityAccountFence {
                org: "org".to_string(),
                account: "account".to_string(),
                membership_epoch: 9,
                authority_version: 9,
                severity: AuthoritySeverity::Tombstoned,
                provenance: Some("epoch-push".to_string()),
                fenced_at_ms: 100,
                retain_until_ms: None,
            })
            .unwrap();
        assert_eq!(first.generation, 1);
        let lower = store
            .authority_fence_account(&AuthorityAccountFence {
                org: "org".to_string(),
                account: "account".to_string(),
                membership_epoch: 4,
                authority_version: 4,
                severity: AuthoritySeverity::Suspended,
                provenance: Some("epoch-push".to_string()),
                fenced_at_ms: 200,
                retain_until_ms: Some(620),
            })
            .unwrap();
        assert_eq!(lower.membership_epoch, 9);
        assert_eq!(lower.authority_version, 9);
        assert_eq!(lower.authority_version_floor, 9);
        assert_eq!(lower.severity, AuthoritySeverity::Tombstoned);
        assert_eq!(lower.generation, 1);
        let higher = store
            .authority_fence_account(&AuthorityAccountFence {
                org: "org".to_string(),
                account: "account".to_string(),
                membership_epoch: 10,
                authority_version: 10,
                severity: AuthoritySeverity::Dissolved,
                provenance: Some("epoch-push".to_string()),
                fenced_at_ms: 300,
                retain_until_ms: None,
            })
            .unwrap();
        assert_eq!(higher.membership_epoch, 10);
        assert_eq!(higher.authority_version_floor, 10);
        assert_eq!(higher.severity, AuthoritySeverity::Dissolved);
        assert_eq!(higher.generation, 2);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn authority_crash_windows_leave_no_partial_authority_state() {
        let (dir, store) = authority_store("authority-crash-windows");
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "account",
                1,
                4,
                3,
                authority_policy("operator"),
            ))
            .unwrap();
        store
            .fault_hooks()
            .arm(FaultPoint::AuthorityAfterAccountBeforeOrgFloor);
        assert!(store
            .authority_fence_account(&AuthorityAccountFence {
                org: "org".to_string(),
                account: "account".to_string(),
                membership_epoch: 2,
                authority_version: 8,
                severity: AuthoritySeverity::Suspended,
                provenance: Some("epoch-push".to_string()),
                fenced_at_ms: 200,
                retain_until_ms: Some(620),
            })
            .is_err());
        drop(store);

        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let before_fence = store
            .authority_account_standing("org", "account")
            .unwrap()
            .unwrap();
        assert_eq!(before_fence.severity, AuthoritySeverity::Member);
        assert_eq!(before_fence.membership_epoch, 1);
        assert_eq!(before_fence.generation, 3);
        assert_eq!(before_fence.authority_version_floor, 4);
        assert_eq!(store.authority_org_floor("org").unwrap(), Some(4));

        store
            .authority_write_local_org(&AuthorityLocalOrg {
                org: "local-org".to_string(),
                membership_epoch: 1,
                authority_version: 2,
                authority_version_floor: 2,
                severity: AuthoritySeverity::Member,
                generation: 0,
                fenced_at_ms: None,
            })
            .unwrap();
        store
            .fault_hooks()
            .arm(FaultPoint::AuthorityAfterLocalBeforeOrgFloor);
        assert!(store
            .authority_write_local_org(&AuthorityLocalOrg {
                org: "local-org".to_string(),
                membership_epoch: 2,
                authority_version: 6,
                authority_version_floor: 6,
                severity: AuthoritySeverity::Suspended,
                generation: 1,
                fenced_at_ms: Some(300),
            })
            .is_err());
        drop(store);

        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let before_local = store.authority_local_org("local-org").unwrap().unwrap();
        assert_eq!(before_local.authority_version_floor, 2);
        assert_eq!(before_local.generation, 0);
        assert_eq!(store.authority_org_floor("local-org").unwrap(), Some(2));
        store
            .fault_hooks()
            .arm(FaultPoint::AuthorityAfterRegressionBeforeCommit);
        assert!(store
            .authority_latch_regression(&AuthorityRegressionLatch {
                org: "org".to_string(),
                observed_version: 3,
                required_floor: 4,
                latched_at_ms: 400,
            })
            .is_err());
        drop(store);

        let reopened = FedStore::open(&descriptor(&dir)).unwrap();
        assert_eq!(reopened.authority_regression_latch("org").unwrap(), None);
        drop(reopened);
        std::fs::remove_dir_all(dir).ok();
    }
    // ---- T3 Slice 2: bounded-batch prune engine ----

    /// Sentinel for "no cap pressure" in tests: large enough that COUNT never
    /// exceeds it, while fitting in the i64 SQL bound.
    #[cfg(test)]
    const NO_CAP: u64 = i64::MAX as u64;
    #[cfg(test)]
    fn audit_checkpoint(dir: &std::path::Path) -> Option<(i64, String, i64)> {
        let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        conn.query_row(
            "SELECT sealed_row_id, sealed_row_hash, pruned_rows
               FROM fed_audit_checkpoint WHERE id = 1",
            [],
            |row| {
                let hash = audit_checkpoint_hash(row, 1).unwrap();
                Ok((row.get::<_, i64>(0)?, hash, row.get::<_, i64>(2)?))
            },
        )
        .optional()
        .unwrap()
    }
    #[cfg(test)]
    fn append_audit_rows(store: &FedStore, count: usize, base_ts: u64) {
        for i in 0..count as u64 {
            store
                .append_audit(&AuditEvent {
                    ts_unix_ms: base_ts + i,
                    peer_fingerprint: "fp".to_string(),
                    incarnation: "inc".to_string(),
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
    #[cfg(test)]
    fn honest_audit_len(store: &FedStore) -> u64 {
        store
            .store
            .with_conn(|conn| {
                conn.query_row("SELECT COUNT(*) FROM fed_audit", [], |row| {
                    row.get::<_, i64>(0).map(|count| count as u64)
                })
            })
            .unwrap()
    }
    #[cfg(test)]
    fn append_audit_with_hash_version(store: &FedStore, event: &AuditEvent, hash_version: i64) {
        store
            .store
            .with_conn(|connection| {
                let transaction = rusqlite::Transaction::new_unchecked(
                    connection,
                    TransactionBehavior::Immediate,
                )?;
                let prev_hash = audit_predecessor_hash(&transaction)?;
                let row_hash = hash_row(&prev_hash, event, hash_version);
                transaction.execute(
                    "INSERT INTO fed_audit
                     (ts_unix_ms, peer_fingerprint, incarnation, seq, module, tool,
                      decision, outcome, duration_ms, detail, prev_hash, row_hash, hash_version)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    rusqlite::params![
                        event.ts_unix_ms as i64,
                        &event.peer_fingerprint,
                        &event.incarnation,
                        event.seq as i64,
                        &event.module,
                        &event.tool,
                        &event.decision,
                        event.outcome.as_deref(),
                        event.duration_ms.map(|duration| duration as i64),
                        event.detail.as_deref(),
                        prev_hash,
                        row_hash,
                        hash_version,
                    ],
                )?;
                transaction.commit()?;
                Ok(())
            })
            .unwrap();
    }
    #[cfg(test)]
    #[test]
    fn audit_len_matches_count_after_prefix_prune() {
        let dir = temp_dir("audit-len-prefix-prune");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 7, 1_000);

        assert_eq!(store.audit_len().unwrap(), 7);
        assert_eq!(
            store.audit_len().unwrap(),
            honest_audit_len(&store),
            "endpoint count must agree with COUNT before pruning"
        );

        let outcome = store
            .fed_audit_prune_batch(2_000, NO_CAP, 0, 3, None)
            .unwrap();
        assert_eq!(outcome.deleted_rows, 3, "pruning removes the oldest prefix");
        assert_eq!(store.audit_len().unwrap(), 4);
        assert_eq!(
            store.audit_len().unwrap(),
            honest_audit_len(&store),
            "endpoint count must agree with COUNT after prefix pruning"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn peer_catalogs_are_computer_only_bounded_and_deleted_by_durable_revocation() {
        let root = temp_dir("peer-catalogs");
        let store = FedStore::open(&descriptor(&root)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let entry = store.roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 1)).unwrap();
        assert!(!store.save_peer_catalog(peer, entry.roster_version, b"{}", 10).unwrap());
        roster_cli_set_class(&root.join("store.db"), peer, entry.roster_version, None, "computer").unwrap();
        let entry = store.roster_entry(peer).unwrap().unwrap();
        assert!(store.save_peer_catalog(peer, entry.roster_version, b"{}", 10).unwrap());
        store.mark_peer_catalog_away(peer, 20).unwrap();
        assert_eq!(store.peer_catalog(peer).unwrap(), Some((b"{}".to_vec(), 20)));
        assert!(store.save_peer_catalog(peer, entry.roster_version, &vec![0; 1_048_577], 10).is_err());
        let revoked = store.roster_commit(peer, RosterEntry::local(LocalTrust::Revoked, 0)).unwrap();
        assert!(!store.save_peer_catalog(peer, entry.roster_version, b"{}", 10).unwrap());
        let row_count = || store.store.with_conn(|conn| conn.query_row("SELECT COUNT(*) FROM peer_catalogs", [], |row| row.get::<_,i64>(0))).unwrap();
        assert_eq!(row_count(), 0, "revocation must delete the stored observation, not only hide it");
        let verified = store.roster_commit(peer, RosterEntry::local(LocalTrust::Verified, revoked.roster_version)).unwrap();
        assert!(store.save_peer_catalog(peer, verified.roster_version, b"{}", 30).unwrap());
        store.roster_delete(peer).unwrap();
        assert_eq!(row_count(), 0);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }

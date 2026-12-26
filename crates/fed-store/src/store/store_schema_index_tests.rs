use super::*;
use rusqlite::{types::Value, Connection, StatementStatus};

// Read the SQL literals from the implementation, not copies of its queries.
// Excluding the migration chain avoids treating shipped DDL as live statements.
fn implementation_sql() -> Vec<String> {
    implementation_sql_from(crate::source_scan_context::store_source())
}

fn implementation_sql_from(source: &str) -> Vec<String> {
    let source = source.replace(include_str!("migrations.rs"), "");
    let source = crate::source_scan_context::without_test_modules(&source);
    let source = crate::source_scan::without_comments(&source);
    let bytes = source.as_bytes();
    let mut strings = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'"' {
            i += 1;
            continue;
        }
        let start = i + 1;
        i = start;
        while i < bytes.len() && bytes[i] != b'"' {
            i += if bytes[i] == b'\\' { 2 } else { 1 };
        }
        let text = source[start..i].trim();
        if ["SELECT ", "WITH ", "INSERT ", "UPDATE ", "DELETE "]
            .iter()
            .any(|prefix| text.starts_with(prefix))
        {
            strings.push(text.replace("\\n", "\n"));
        }
        i += 1;
    }
    strings
}

fn sql_containing(fragment: &str) -> String {
    let matches = implementation_sql()
        .into_iter()
        .filter(|sql| sql.contains(fragment))
        .collect::<Vec<_>>();
    assert_eq!(matches.len(), 1, "ambiguous SQL fragment: {fragment}");
    matches.into_iter().next().unwrap()
}

#[test]
fn device_access_choice_query_is_in_the_sql_inventory() {
    assert!(
        sql_containing("SELECT choice FROM device_access_choices").contains("ORDER BY position")
    );
}

fn rows_and_steps(conn: &Connection, sql: &str) -> (Vec<Vec<Value>>, i32) {
    rows_and_steps_bound(conn, sql, &[])
}

fn rows_and_steps_bound(
    conn: &Connection,
    sql: &str,
    bindings: &[&dyn rusqlite::ToSql],
) -> (Vec<Vec<Value>>, i32) {
    let mut statement = conn.prepare(sql).unwrap();
    for (index, value) in bindings.iter().enumerate() {
        statement.raw_bind_parameter(index + 1, value).unwrap();
    }
    let columns = statement.column_count();
    let mut rows = statement.raw_query();
    let mut values = Vec::new();
    while let Some(row) = rows.next().unwrap() {
        values.push((0..columns).map(|i| row.get(i).unwrap()).collect());
    }
    drop(rows);
    (values, statement.get_status(StatementStatus::VmStep))
}

fn v45_store(tag: &str) -> (std::path::PathBuf, SqliteStore) {
    let dir = temp_dir(tag);
    let store = open_sqlite(&descriptor(&dir)).unwrap();
    store.migrate("fed", &MIGRATIONS[..45]).unwrap();
    (dir, store)
}

fn index_names(conn: &Connection) -> Vec<String> {
    conn.prepare("SELECT name FROM sqlite_schema WHERE type = 'index' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[test]
fn v46_upgrade_preserves_rows_and_matches_fresh_schema() {
    let (_dir, old) = v45_store("schema-v46-upgrade");
    old.with_conn(|conn| {
        conn.execute_batch(
            "INSERT INTO rdv_join_notices VALUES ('notice', 'peer', 'name', 'linux', '1', NULL);
             INSERT INTO peer_epoch_poison VALUES ('peer', 'epoch', 1, 'reason');
             INSERT INTO fed_exposure VALUES ('peer', ' [ ] ', 'org_grant', 4, 9);
             INSERT INTO dedup_ledger
               (peer_fp, incarnation, seq, state, admitted_ms, reservation_bytes)
               VALUES ('peer', 'origin', 1, 'admitted', 0, 32);",
        )
    })
    .unwrap();
    let snapshot = |conn: &Connection| {
        [
            "rdv_join_notices",
            "peer_epoch_poison",
            "fed_exposure",
            "dedup_ledger",
        ]
        .map(|table| rows_and_steps(conn, &format!("SELECT * FROM {table}")).0)
    };
    let before = old.with_conn(|conn| Ok(snapshot(conn))).unwrap();
    // This test is about the v46 index migration, so it stops there: later
    // migrations add columns and tables that the snapshot and the fresh
    // comparison below would otherwise have to track.
    old.migrate("fed", &MIGRATIONS[..46]).unwrap();
    let upgraded = old
        .with_conn(|conn| {
            assert_eq!(current_schema_version(conn)?, 46);
            assert_eq!(snapshot(conn), before);
            Ok(index_names(conn))
        })
        .unwrap();
    for name in [
        "rdv_join_notices_unacked",
        "dedup_ledger_orphan_reservations",
        "dedup_ledger_retention_age",
    ] {
        assert!(upgraded.iter().any(|index| index == name), "missing {name}");
    }
    for name in [
        "account_standing_by_org",
        "send_log_compaction_eligible_by_age",
    ] {
        assert!(
            !upgraded.iter().any(|index| index == name),
            "redundant {name}"
        );
    }
    assert!(upgraded.iter().any(|name| name == "send_log_peer_seq"));
    let fresh = open_sqlite(&descriptor(&temp_dir("schema-v46-fresh"))).unwrap();
    fresh.migrate("fed", &MIGRATIONS[..46]).unwrap();
    assert_eq!(
        fresh.with_conn(|conn| Ok(index_names(conn))).unwrap(),
        upgraded
    );
}

#[test]
fn v48_upgrade_reads_existing_outcomes_as_non_binary() {
    let dir = temp_dir("schema-v48-binary");
    let old = open_sqlite(&descriptor(&dir)).unwrap();
    old.migrate("fed", &MIGRATIONS[..47]).unwrap();
    old.with_conn(|conn| {
        conn.execute_batch(
            "INSERT INTO dedup_ledger
                (peer_fp, incarnation, seq, state, outcome_kind, outcome_body, admitted_ms)
             VALUES ('peer', 'origin', 1, 'recorded', 'response', X'00ff', 0),
                    ('peer', 'origin', 2, 'recorded', 'error', X'7b7d', 0);",
        )
    })
    .unwrap();
    drop(old);
    let upgraded = FedStore::open(&descriptor(&dir)).unwrap();
    for (seq, kind, body) in [(1, "response", vec![0, 255]), (2, "error", b"{}".to_vec())] {
        assert_eq!(
            upgraded
                .ledger_lookup(
                    "peer",
                    &EffectRef {
                        incarnation: "origin".into(),
                        seq
                    }
                )
                .unwrap(),
            LedgerAnswer::Recorded {
                kind: kind.into(),
                body,
                binary: false
            },
            "existing outcomes must default to binary=false"
        );
    }
}

#[test]
fn a_hub_choice_from_before_after_pairing_was_recorded_counts_as_made_without_it() {
    let dir = temp_dir("schema-hub-after-pairing");
    let old = open_sqlite(&descriptor(&dir)).unwrap();
    let before = MIGRATIONS
        .iter()
        .position(|migration| migration.version == HUB_AFTER_PAIRING_SCHEMA)
        .unwrap();
    old.migrate("fed", &MIGRATIONS[..before]).unwrap();
    old.with_conn(|conn| {
        conn.execute(
            "INSERT INTO hub (singleton, kind, fingerprint, generation, set_by)
             VALUES (1, 'computer', ?1, 2, ?2)",
            ["1".repeat(32), "2".repeat(32)],
        )
    })
    .unwrap();
    drop(old);
    let upgraded = FedStore::open(&descriptor(&dir)).unwrap();
    let kept: (i64, bool) = upgraded
        .store
        .with_conn(|conn| {
            conn.query_row("SELECT generation, after_pairing FROM hub", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
        })
        .unwrap();
    assert_eq!(kept, (2, false));
}

#[test]
fn v46_failure_rolls_back_indexes_and_can_retry() {
    let (_dir, store) = v45_store("schema-v46-rollback");
    store
        .with_conn(|conn| {
            conn.execute_batch("CREATE TABLE dedup_ledger_orphan_reservations (conflict INTEGER);")
        })
        .unwrap();
    let before = store.with_conn(|conn| Ok(index_names(conn))).unwrap();
    assert!(store.migrate("fed", &MIGRATIONS[..46]).is_err());
    store
        .with_conn(|conn| {
            assert_eq!(current_schema_version(conn)?, 45);
            assert_eq!(index_names(conn), before);
            conn.execute_batch("DROP TABLE dedup_ledger_orphan_reservations;")
        })
        .unwrap();
    store.migrate("fed", &MIGRATIONS[..46]).unwrap();
    store
        .with_conn(|conn| {
            assert_eq!(current_schema_version(conn)?, 46);
            Ok(())
        })
        .unwrap();
}

#[test]
fn all_send_log_statements_keep_their_plans_without_redundant_indexes() {
    let forbidden = "fn forbidden_production() { let sql = \"SELECT forbidden_source_scan\"; }";
    for (tests, production) in crate::source_scan_context::source_after_test_modules(forbidden) {
        assert!(
            implementation_sql_from(&tests).is_empty(),
            "SQL inside test modules must not enter the inventory"
        );
        assert_eq!(
            implementation_sql_from(&production),
            vec!["SELECT forbidden_source_scan"],
            "production SQL after test modules must remain visible"
        );
    }
    let (_dir, store) = v45_store("send-log-all-plans");
    store.migrate("fed", MIGRATIONS).unwrap();
    // Exercise current statements against current columns, with the two
    // redundant indexes restored only for the before/after plan comparison.
    store
        .with_conn(|conn| {
            conn.execute_batch(
                "CREATE INDEX account_standing_by_org ON account_standing(org);
         CREATE INDEX send_log_compaction_eligible_by_age
         ON send_log(peer_fp, settled_ms, peer_ledger_epoch)
         WHERE state = 'recorded' AND body_compacted = 0
         AND outcome_body IS NOT NULL AND settled_ms IS NOT NULL
         AND peer_ledger_epoch IS NOT NULL;",
            )
        })
        .unwrap();
    store
        .with_conn(|conn| {
            conn.execute_batch(
                "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i < 4096)
         INSERT INTO send_log
           (incarnation, seq, peer_fp, peer_ledger_epoch, state, module, name, mutating,
            outcome_kind, outcome_body, created_ms, settled_ms)
         SELECT 'origin', i, 'peer', 'epoch', CASE WHEN i < 4 THEN 'intent' ELSE 'recorded' END,
                'mod', 'op', 1, CASE WHEN i < 4 THEN NULL ELSE 'response' END,
                CASE WHEN i < 4 THEN NULL ELSE x'616263' END, 0,
                CASE WHEN i < 4 THEN NULL ELSE 1 END FROM n;
         ANALYZE;",
            )
        })
        .unwrap();
    // The two cfg(test) aging/legacy updates are included too, so every embedded
    // send-log statement is checked even when it is not a shipping entry point.
    let queries = implementation_sql()
        .into_iter()
        .filter(|sql| sql.contains("send_log"))
        .collect::<Vec<_>>();
    assert_eq!(queries.len(), 26, "update the send-log statement inventory");
    let plans = |conn: &Connection| {
        queries
            .iter()
            .map(|sql| {
                let plan = issued_query_plan(conn, sql).unwrap();
                assert!(
                    !plan
                        .iter()
                        .any(|line| line.contains("send_log_compaction_eligible_by_age")),
                    "live statement depends on age index: {sql}; {plan:?}"
                );
                if !sql.starts_with("INSERT ") {
                    assert!(
                        plan.iter().any(|line| line.contains("USING INDEX")
                            || line.contains("USING COVERING INDEX")),
                        "statement must use an index: {sql}; {plan:?}"
                    );
                }
                assert!(
                    !plan.iter().any(|line| line == "SCAN send_log"),
                    "unindexed statement: {sql}; {plan:?}"
                );
                plan
            })
            .collect::<Vec<_>>()
    };
    let before = store.with_conn(|conn| Ok(plans(conn))).unwrap();
    store
        .with_conn(|conn| {
            conn.execute_batch(
        "DROP INDEX account_standing_by_org; DROP INDEX send_log_compaction_eligible_by_age;"
    )
        })
        .unwrap();
    let after = store.with_conn(|conn| Ok(plans(conn))).unwrap();
    assert_eq!(
        after, before,
        "index removal must not change any send-log access plan"
    );
    store
        .with_conn(|conn| {
            let plan = issued_query_plan(conn, "SELECT * FROM account_standing WHERE org = ?1")?;
            assert!(
                plan.iter()
                    .any(|line| line.contains("sqlite_autoindex_account_standing_1")),
                "{plan:?}"
            );
            Ok(())
        })
        .unwrap();
    eprintln!(
        "send_log statements pinned before/after index removal: {}",
        queries.len()
    );
}

fn sparse_lookup_steps(fragment: &str, seed: &str, expected_index: &str) {
    let (_dir, store) = v45_store(expected_index);
    let query = sql_containing(fragment);
    store.with_conn(|conn| conn.execute_batch(seed)).unwrap();
    let before = store
        .with_conn(|conn| Ok(rows_and_steps(conn, &query)))
        .unwrap();
    store.migrate("fed", MIGRATIONS).unwrap();
    store
        .with_conn(|conn| {
            let plan = issued_query_plan(conn, &query)?;
            assert!(
                plan.iter().any(|line| line.contains(expected_index)),
                "{query}; {plan:?}"
            );
            let after = rows_and_steps(conn, &query);
            assert_eq!(after.0, before.0);
            assert_eq!(after.0.len(), 1);
            eprintln!(
                "{expected_index}: VM steps {} -> {}; plan {plan:?}",
                before.1, after.1
            );
            assert!(
                after.1 * 10 < before.1,
                "sparse lookup must not visit historical rows"
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn pending_notices_seek_only_unacked_rows() {
    sparse_lookup_steps(
        "SELECT join_event_id, device_pubkey\n",
        "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i < 4096)
         INSERT INTO rdv_join_notices
         SELECT CAST(i AS TEXT), 'peer', 'name', 'linux', CAST(i AS TEXT), i FROM n;
         INSERT INTO rdv_join_notices VALUES ('pending', 'peer', 'name', 'linux', '4097', NULL);",
        "rdv_join_notices_unacked",
    );
}

#[test]
fn boot_orphan_scan_visits_only_positive_admitted_reservations() {
    sparse_lookup_steps(
        "SELECT peer_fp, incarnation, seq FROM dedup_ledger",
        "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i < 4096)
         INSERT INTO dedup_ledger (peer_fp, incarnation, seq, state, admitted_ms)
         SELECT 'peer', 'origin', i, 'recorded', 0 FROM n;
         INSERT INTO dedup_ledger (peer_fp, incarnation, seq, state, admitted_ms, reservation_bytes)
         VALUES ('peer', 'origin', 4097, 'admitted', 0, 0),
                ('peer', 'origin', 4098, 'admitted', 0, 32);",
        "dedup_ledger_orphan_reservations",
    );
}

#[test]
fn capacity_snapshot_uses_mutating_unsettled_partial_index() {
    let store = FedStore::open(&descriptor(&temp_dir("capacity-unsettled-plan"))).unwrap();
    let effect = |seq| EffectRef {
        incarnation: store.incarnation().into(),
        seq,
    };
    for seq in 1..=4 {
        store
            .send_log_intent("peer", "remote", "epoch", &effect(seq), "mod", "op")
            .unwrap();
    }
    store.seed_legacy_sent(&effect(2)).unwrap();
    store
        .send_log_settle(&effect(3), "response", b"abc")
        .unwrap();
    store.send_log_settle_state(&effect(4), "not_sent").unwrap();
    let snapshot = store.send_log_capacity_snapshot("peer").unwrap();
    assert_eq!(snapshot.unsettled_effects, vec![effect(1), effect(2)]);
    assert_eq!(snapshot.recorded_body_bytes, 3);
    assert!(store
        .send_log_capacity_snapshot("other")
        .unwrap()
        .unsettled_effects
        .is_empty());
    let query = sql_containing("SELECT incarnation, seq\n");
    store
        .store
        .with_conn(|conn| {
            let old_query = query
                .replace(" INDEXED BY send_log_mutating_unsettled_peer_seq", "")
                .replace(" AND mutating = 1", "");
            let before = rows_and_steps_bound(conn, &old_query, &[&"peer"]);
            let after = rows_and_steps_bound(conn, &query, &[&"peer"]);
            assert_eq!(after.0, before.0);
            eprintln!("capacity unsettled VM steps {} -> {}", before.1, after.1);
            let plan = issued_query_plan(conn, &query)?;
            assert!(
                plan.iter()
                    .any(|line| line.contains("send_log_mutating_unsettled_peer_seq")),
                "capacity snapshot must use unsettled partial index: {plan:?}"
            );
            assert!(
                !plan.iter().any(|line| line.contains("TEMP B-TREE")),
                "{plan:?}"
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn exposure_carry_forward_preserves_bytes_and_performs_no_update() {
    let store = FedStore::open(&descriptor(&temp_dir("exposure-no-rewrite"))).unwrap();
    let peer = DeviceKeypair::generate().unwrap().public();
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO fed_exposure VALUES (?1, ' [ ] ', 'org_grant', 4, 9)",
                [peer.to_hex()],
            )?;
            Ok(())
        })
        .unwrap();
    let (entry, exposure) = store
        .roster_commit_with_exposure(peer, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    assert_eq!(exposure.org_grant_exposure, Some(Vec::new()));
    assert_eq!(exposure.exposure_provenance, ExposureProvenance::OrgGrant);
    assert_eq!(
        (exposure.exposure_generation, exposure.authority_generation),
        (4, 9)
    );
    store
        .store
        .with_conn(|conn| {
            let insert = sql_containing("VALUES (?1, NULL, 'local', 0, 0)");
            assert!(
                issued_query_plan(conn, &insert)?.is_empty(),
                "single-row insert has no scan plan"
            );
            let read = sql_containing("SELECT org_grant_exposure, exposure_provenance,\n");
            let plan = issued_query_plan(conn, &read)?;
            assert!(
                plan.iter()
                    .any(|line| line.contains("sqlite_autoindex_fed_exposure_1")),
                "{plan:?}"
            );
            let before = conn.total_changes();
            carry_forward_exposure_conn(conn, &peer.to_hex())?;
            let writes = conn.total_changes() - before;
            eprintln!("existing exposure carry-forward writes: {writes}");
            assert_eq!(writes, 0, "existing exposure must not be rewritten");
            let json: String = conn.query_row(
                "SELECT org_grant_exposure FROM fed_exposure WHERE peer_pubkey_hex = ?1",
                [peer.to_hex()],
                |r| r.get(0),
            )?;
            assert_eq!(
                json, " [ ] ",
                "carry-forward must preserve stored JSON bytes"
            );
            Ok(())
        })
        .unwrap();
    let mut desired = entry.clone();
    desired.provenance = Provenance::Local(LocalTrust::Pending);
    assert!(matches!(
        store
            .roster_commit_if_current_with_exposure(peer, desired, Some(&entry))
            .unwrap(),
        RosterCasCommit::Applied { .. }
    ));
    let absent = DeviceKeypair::generate().unwrap().public();
    let (_, default) = store
        .roster_commit_with_exposure(absent, RosterEntry::local(LocalTrust::Pending, 0))
        .unwrap();
    assert_eq!(default.org_grant_exposure, None);
    assert_eq!(default.exposure_provenance, ExposureProvenance::Local);
    assert_eq!(
        (default.exposure_generation, default.authority_generation),
        (0, 0)
    );
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "UPDATE fed_exposure SET org_grant_exposure = 'invalid' WHERE peer_pubkey_hex = ?1",
                [peer.to_hex()],
            )?;
            Ok(())
        })
        .unwrap();
    let predecessor = store.roster_entry(peer).unwrap().unwrap();
    assert!(store
        .roster_commit_with_exposure(peer, predecessor.clone())
        .is_err());
    assert_eq!(store.roster_entry(peer).unwrap(), Some(predecessor));
}

#[test]
fn retention_probes_seek_reachable_age_without_scanning_recent_history() {
    let (_dir, store) = v45_store("retention-age-plans");
    store.with_conn(|conn| conn.execute_batch(
        "INSERT INTO ledger_meta VALUES ('peer', 'origin', 4096, -1, 4096, 100);
         INSERT INTO ledger_confirmed_ranges VALUES ('peer', 'origin', 1, 4096);
         WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i < 4096)
         INSERT INTO dedup_ledger
           (peer_fp, incarnation, seq, state, admitted_ms, admitted_reachable_ms, recorded_reachable_ms)
         SELECT 'peer', 'origin', i, 'recorded', 0, 90, 90 FROM n;"
    )).unwrap();
    let queries = implementation_sql()
        .into_iter()
        .filter(|sql| sql.contains("INDEXED BY dedup_ledger_retention_age"))
        .collect::<Vec<_>>();
    assert_eq!(
        queries.len(),
        3,
        "pin both preflight arms and both candidate probes"
    );
    let measure = |conn: &Connection, query: &str| {
        if query.contains("FROM ledger_meta AS m") {
            rows_and_steps_bound(conn, query, &[&"peer", &0_i64, &50_i64])
        } else if query.contains("JOIN ledger_confirmed_ranges") {
            rows_and_steps_bound(conn, query, &[&"peer", &"origin", &-1_i64, &50_i64])
        } else {
            rows_and_steps_bound(conn, query, &[&"peer", &"origin", &4096_i64, &50_i64])
        }
    };
    let before = store
        .with_conn(|conn| {
            Ok(queries
                .iter()
                .map(|sql| {
                    measure(
                        conn,
                        &sql.replace(" INDEXED BY dedup_ledger_retention_age", ""),
                    )
                })
                .collect::<Vec<_>>())
        })
        .unwrap();
    store.migrate("fed", MIGRATIONS).unwrap();
    store
        .with_conn(|conn| {
            for (query, before) in queries.iter().zip(before.iter()) {
                let plan = issued_query_plan(conn, query)?;
                let expected_seeks = if query.contains("FROM ledger_meta AS m") {
                    2
                } else {
                    1
                };
                assert_eq!(
                    plan.iter()
                        .filter(|line| line.contains("dedup_ledger_retention_age")
                            && line.contains("<expr>"))
                        .count(),
                    expected_seeks,
                    "retention must seek reachable age in each ledger probe: {plan:?}"
                );
                let after = measure(conn, query);
                assert_eq!(after.0, before.0);
                assert_eq!(after.0, vec![vec![Value::Integer(0)]]);
                eprintln!(
                    "retention probe VM steps {} -> {}; plan {plan:?}",
                    before.1, after.1
                );
                assert!(
                    after.1 * 10 < before.1,
                    "retention must not scan recent history"
                );
            }
            Ok(())
        })
        .unwrap();
}

/// An app can use a new incarnation at every start, and `ledger_meta` keeps an
/// entry for each. Retention plans its next wake after every change, so none of
/// its queries may read the entries that have no rows left.
#[test]
fn retention_costs_nothing_for_past_starts_without_rows() {
    let store = FedStore::open(&descriptor(&temp_dir("retention-past-starts"))).unwrap();
    let effect = EffectRef {
        incarnation: "zz-present".into(),
        seq: 1,
    };
    store
        .ledger_admit_typed("peer", &effect, 8, 100, 1000, 0, None, &mut || true)
        .unwrap();
    store
        .ledger_record("peer", &effect, "response", b"one", false, 0)
        .unwrap();
    store
        .ledger_note_confirmed_watermark("peer", &effect)
        .unwrap();
    let steps = || {
        let issued = capture_sql(&store, || {
            assert_eq!(
                store.ledger_retention_delay_ms("peer", 0, 10).unwrap(),
                Some(10)
            );
            store
                .store
                .with_conn(|conn| {
                    assert!(has_eligible_retention_rows(conn, "peer", 10, 10)?);
                    assert_eq!(
                        eligible_retention_candidates(conn, "peer", 10, 10)?.len(),
                        1
                    );
                    Ok(())
                })
                .unwrap();
        });
        let queries: Vec<_> = issued
            .iter()
            .filter(|sql| sql.contains("ledger_meta"))
            .collect();
        assert_eq!(queries.len(), 3, "{queries:?}");
        let bindings: [&[&dyn rusqlite::ToSql]; 3] = [
            &[&"peer"],
            &[&"peer", &10_i64, &10_i64],
            &[&"peer", &-1_i64],
        ];
        store
            .store
            .with_conn(|conn| {
                Ok([0, 1, 2]
                    .map(|query| rows_and_steps_bound(conn, queries[query], bindings[query]).1))
            })
            .unwrap()
    };
    let one_start = steps();
    store
        .store
        .with_conn(|conn| {
            conn.execute_batch(
                "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i < 2000)
                 INSERT INTO ledger_meta SELECT 'peer', 'past-' || i, i, i, i, 100 FROM n;",
            )
        })
        .unwrap();
    assert_eq!(steps(), one_start, "steps of the three queries");
}

#[test]
fn retention_prunes_exactly_eligible_out_of_order_completions() {
    use fed_core::frame::ConfirmedRange;
    for use_range in [false, true] {
        let store = FedStore::open(&descriptor(&temp_dir("retention-out-of-order"))).unwrap();
        let effect = |seq| EffectRef {
            incarnation: "origin".into(),
            seq,
        };
        for seq in 1..=2 {
            store
                .ledger_admit_typed("peer", &effect(seq), 8, 100, 1000, 10, None, &mut || true)
                .unwrap();
        }
        store
            .ledger_record("peer", &effect(2), "response", b"two", false, 0)
            .unwrap();
        store
            .ledger_record("peer", &effect(1), "response", b"one", false, 10)
            .unwrap();
        assert_eq!(
            store
                .ledger_row_reachable_stamps("peer", &effect(1))
                .unwrap(),
            (0, Some(20))
        );
        assert_eq!(
            store
                .ledger_row_reachable_stamps("peer", &effect(2))
                .unwrap(),
            (10, Some(10))
        );
        if use_range {
            store
                .ledger_apply_confirmed_ranges(
                    "peer",
                    &[ConfirmedRange {
                        incarnation: "origin".into(),
                        from: 1,
                        to: 2,
                    }],
                )
                .unwrap();
        } else {
            store
                .ledger_note_confirmed_watermark("peer", &effect(2))
                .unwrap();
        }
        store
            .store
            .with_conn(|conn| {
                assert!(has_eligible_retention_rows(conn, "peer", 0, 10)?);
                assert_eq!(eligible_retention_candidates(conn, "peer", 0, 10)?.len(), 1);
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            store.ledger_prune_due("peer", 0, 10).unwrap(),
            LedgerRetentionResult::Committed { pruned_rows: 1, .. }
        ));
        store
            .store
            .with_conn(|conn| {
                let rows = rows_and_steps(
                    conn,
                    "SELECT seq FROM dedup_ledger WHERE peer_fp = 'peer' ORDER BY seq",
                )
                .0;
                assert_eq!(
                    rows,
                    vec![vec![Value::Integer(1)]],
                    "only the older second completion is eligible"
                );
                assert!(!has_eligible_retention_rows(conn, "peer", 0, 10)?);
                Ok(())
            })
            .unwrap();
    }
}

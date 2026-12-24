
    #[cfg(test)]
    #[test]
    fn audit_len_is_zero_for_empty_table_before_and_after_full_prune() {
        let dir = temp_dir("audit-len-empty");
        let store = FedStore::open(&descriptor(&dir)).unwrap();

        assert_eq!(store.audit_len().unwrap(), 0);
        assert_eq!(
            store.audit_len().unwrap(),
            honest_audit_len(&store),
            "endpoint count must agree with COUNT for a new empty table"
        );

        append_audit_rows(&store, 3, 1_000);
        let outcome = store
            .fed_audit_prune_batch(2_000, NO_CAP, 0, 3, None)
            .unwrap();
        assert_eq!(outcome.deleted_rows, 3, "full prune removes every row");
        assert_eq!(store.audit_len().unwrap(), 0);
        assert_eq!(
            store.audit_len().unwrap(),
            honest_audit_len(&store),
            "endpoint count must agree with COUNT after a full prune"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// T2 (bounded batch): 5×batch_rows age-eligible rows -> each call deletes
    /// exactly batch_rows, the seal advances monotonically, the chain is Intact
    /// after every batch, and target_exhausted flips true only on the last.
    /// Mutation anchor: a `DELETE WHERE row_id <= K_target` (the unbounded bug)
    /// would delete everything on the first call.
    #[cfg(test)]
    #[test]
    fn audit_prune_batch_is_bounded_and_advances_the_seal() {
        let dir = temp_dir("audit-prune-bounded");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        const BATCH: u64 = 4;
        const MULT: usize = 5;
        append_audit_rows(&store, BATCH as usize * MULT, 1_000);

        let mut last_seal: Option<i64> = None;
        let mut batches = 0u64;
        loop {
            let outcome = store
                .fed_audit_prune_batch(2_000, NO_CAP, 0, BATCH, None)
                .unwrap();
            if outcome.deleted_rows == 0 {
                assert!(outcome.target_exhausted, "a no-op must report exhaustion");
                break;
            }
            batches += 1;
            assert_eq!(
                outcome.deleted_rows, BATCH,
                "every draining batch must delete exactly batch_rows"
            );
            let sealed = outcome.sealed_row_id.expect("draining batch seals");
            assert!(
                last_seal.is_none_or(|prev| sealed > prev),
                "seal must advance monotonically"
            );
            last_seal = Some(sealed);
            // While retained rows remain the chain is Intact; the final batch
            // that empties the table leaves only the seal (CheckpointOnly).
            let state = store.verify_audit_chain().unwrap();
            assert!(
                state == AuditChainState::Intact || state == AuditChainState::CheckpointOnly,
                "chain must stay verifiable after every batch (got {state:?})"
            );
            if batches == MULT as u64 {
                assert!(
                    outcome.target_exhausted,
                    "the final draining batch must report target exhaustion"
                );
            } else {
                assert!(
                    !outcome.target_exhausted,
                    "an intermediate batch must not report exhaustion"
                );
            }
        }
        assert_eq!(batches, MULT as u64, "all age-eligible rows drained");
        assert_eq!(store.audit_len().unwrap(), 0);
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::CheckpointOnly,
            "a full prune leaves only the seal"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// T3 (crash-atomicity): arm the fault between DELETE and UPSERT -> the
    /// transaction rolls back, so all rows stay intact, the checkpoint is
    /// unchanged, and the chain is still Intact.
    /// Mutation anchor: moving the UPSERT out of the transaction would orphan
    /// the delete (rows gone, seal stale) -> BrokenAt.
    #[cfg(test)]
    #[test]
    fn audit_prune_batch_crash_between_delete_and_upsert_rolls_back() {
        let dir = temp_dir("audit-prune-crash");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 6, 1_000);
        assert!(audit_checkpoint(&dir).is_none(), "no checkpoint yet");

        store
            .fault_hooks
            .arm(FaultPoint::BeforeAuditPruneCheckpointUpsert);
        let result = store.fed_audit_prune_batch(2_000, NO_CAP, 0, 2, None);
        assert!(result.is_err(), "the faulted batch must fail");

        assert_eq!(
            store.audit_len().unwrap(),
            6,
            "rollback must leave all rows intact"
        );
        assert!(
            audit_checkpoint(&dir).is_none(),
            "rollback must leave no checkpoint"
        );
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::Intact,
            "rollback must leave the chain verifiable from genesis"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// T6 (out-of-order ts): a later row_id with an OLDER ts, and an earlier
    /// row_id inside the retention window. Age pruning must never delete the
    /// within-window row; it over-retains the newer-positioned older-ts row.
    /// Mutation anchor: r1's `max(row_id where ts<cutoff)` rule would delete
    /// the within-window row.
    #[cfg(test)]
    #[test]
    fn audit_prune_age_never_deletes_a_within_window_row() {
        let dir = temp_dir("audit-prune-out-of-order-ts");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        // row_id 1: ts=500 (older ts, later position is NOT this one).
        // row_id 2: ts=2000 (within window — must survive age pruning).
        // row_id 3: ts=100  (older ts, later position — over-retained).
        store.append_audit(&audit_event(1, 500)).unwrap();
        store.append_audit(&audit_event(2, 2_000)).unwrap();
        store.append_audit(&audit_event(3, 100)).unwrap();

        // cutoff=1500: the earliest within-window row is row_id 2 (ts=2000).
        // K_age = greatest existing row strictly below row_id 2 = row_id 1.
        // row_id 3 (older ts, later position) is NOT age-eligible.
        let outcome = store
            .fed_audit_prune_batch(1_500, NO_CAP, 0, 10, None)
            .unwrap();
        assert_eq!(outcome.deleted_rows, 1, "only the age-eligible prefix");
        assert_eq!(outcome.sealed_row_id, Some(1));
        assert!(outcome.target_exhausted, "K_age reached in one batch");

        let remaining: Vec<i64> = stored_audit_rows(&dir).iter().map(|r| r.row_id).collect();
        assert_eq!(remaining, vec![2, 3], "within-window row 2 survives");
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// A mutating call writes TWO rows (pre-dispatch `allowed`, then `settled`)
    /// while pruning deletes a pair-unaware row_id prefix, so an age boundary
    /// can land strictly between the halves of one call. That split must be
    /// safe: the settled half survives with the chain verifiable from the seal.
    /// No production reader assumes the pair is co-retained; this test is the
    /// fence that keeps the split HONEST rather than preventing it.
    #[cfg(test)]
    #[test]
    fn audit_prune_boundary_may_split_a_mutating_pair_and_the_chain_stays_honest() {
        let dir = temp_dir("audit-prune-split-pair");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        // One mutating call: allowed at ts=1000, settled at ts=3000, same
        // (incarnation, seq). A neighboring pure call's single terminal row
        // sits before it so the prefix is non-trivial.
        store.append_audit(&audit_event(1, 500)).unwrap();
        let mut allowed = audit_event(2, 1_000);
        allowed.decision = "allowed".to_string();
        store.append_audit(&allowed).unwrap();
        let mut settled = audit_event(2, 3_000);
        settled.decision = "settled".to_string();
        settled.outcome = Some("ok".to_string());
        store.append_audit(&settled).unwrap();

        // cutoff=2000 lands strictly between the pair's timestamps: rows 1-2
        // (the pure row and the allowed half) are age-eligible, row 3 is not.
        let outcome = store
            .fed_audit_prune_batch(2_000, NO_CAP, 0, 10, None)
            .unwrap();
        assert_eq!(outcome.deleted_rows, 2, "prefix through the allowed half");
        assert_eq!(outcome.sealed_row_id, Some(2), "seal is the allowed row");

        let remaining = stored_audit_rows(&dir);
        assert_eq!(remaining.len(), 1, "only the settled half survives");
        assert_eq!(remaining[0].row_id, 3);
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::Intact,
            "the surviving settled half must chain from the seal (its \
             back-pointer is the pruned allowed row's hash)"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// T9 (large backlog): a big pre-existing chain drains to exhaustion across
    /// repeated bounded batches, every batch <= batch_rows, no single giant
    /// DELETE.
    #[cfg(test)]
    #[test]
    fn audit_prune_drains_a_large_backlog_in_bounded_batches() {
        let dir = temp_dir("audit-prune-large-backlog");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        const BATCH: u64 = 8;
        const TOTAL: usize = 100;
        append_audit_rows(&store, TOTAL, 1_000);

        let mut total_deleted = 0u64;
        let mut max_batch = 0u64;
        loop {
            let outcome = store
                .fed_audit_prune_batch(2_000, NO_CAP, 0, BATCH, None)
                .unwrap();
            if outcome.deleted_rows == 0 {
                break;
            }
            assert!(
                outcome.deleted_rows <= BATCH,
                "no batch may exceed batch_rows"
            );
            max_batch = max_batch.max(outcome.deleted_rows);
            total_deleted += outcome.deleted_rows;
            let state = store.verify_audit_chain().unwrap();
            assert!(
                state == AuditChainState::Intact || state == AuditChainState::CheckpointOnly,
                "chain must stay verifiable after every batch (got {state:?})"
            );
        }
        assert_eq!(total_deleted, TOTAL as u64);
        assert_eq!(max_batch, BATCH);
        assert_eq!(store.audit_len().unwrap(), 0);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// T10 (gappy row_ids): a prior prune left a gap before the earliest
    /// within-window row. K_age must be the greatest EXISTING row below the
    /// gap, and its row_hash read must always find a row.
    /// Mutation anchor: a `MIN(row_id)-1` rule would name the hole and the
    /// row_hash read would find nothing.
    #[cfg(test)]
    #[test]
    fn audit_prune_age_boundary_picks_an_existing_row_below_a_gap() {
        let dir = temp_dir("audit-prune-gappy-ids");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        // Skip an allocated ID without deleting a hashed event: this fixture
        // tests boundary selection on a valid chain, not erased evidence.
        append_audit_rows(&store, 1, 1_000);
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE sqlite_sequence SET seq = 2 WHERE name = 'fed_audit'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        store.append_audit(&audit_event(3, 1_002)).unwrap();
        store.append_audit(&audit_event(4, 2_000)).unwrap();

        // cutoff=1500: earliest within-window row is row_id 4. The greatest
        // existing row strictly below 4 is row_id 3 (row_id 2 is a hole).
        let outcome = store
            .fed_audit_prune_batch(1_500, NO_CAP, 0, 10, None)
            .unwrap();
        assert_eq!(outcome.deleted_rows, 2, "rows 1 and 3 pruned");
        assert_eq!(outcome.sealed_row_id, Some(3), "seal is the real row 3");
        let remaining: Vec<i64> = stored_audit_rows(&dir).iter().map(|r| r.row_id).collect();
        assert_eq!(remaining, vec![4], "within-window row survives");
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// T12 (cap into window): max_rows below the within-window count -> cap
    /// pressure prunes within-window rows, the seal advances, and the chain is
    /// Intact. Storage-safety wins over holding the age window.
    #[cfg(test)]
    #[test]
    fn audit_prune_cap_pressure_prunes_into_the_age_window() {
        let dir = temp_dir("audit-prune-cap-into-window");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        // 6 rows, all within the age window (ts >= cutoff).
        append_audit_rows(&store, 6, 5_000);

        // max_rows=4, low_water=2: count(6) > max_rows, so K_cap = the
        // (6 - 2)-th oldest row = row_id 4. K_age is None (all within window).
        // K_target = K_cap = 4, which is inside the window — cap wins.
        let outcome = store.fed_audit_prune_batch(1_000, 4, 2, 10, None).unwrap();
        assert_eq!(outcome.deleted_rows, 4, "cap prunes down to low_water");
        assert_eq!(outcome.sealed_row_id, Some(4));
        assert!(outcome.target_exhausted);
        assert_eq!(store.audit_len().unwrap(), 2);
        let remaining = stored_audit_rows(&dir)
            .into_iter()
            .map(|row| row.row_id)
            .collect::<Vec<_>>();
        assert_eq!(
            remaining,
            vec![5, 6],
            "a completed cap drain must retain one contiguous suffix"
        );
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// T14 (age bounded, cap untripped): cap NOT tripped, a large age prefix ->
    /// every transaction <= batch_rows, repeated calls exhaust the prefix, and
    /// the chain is Intact throughout with intermediate seals on real rows.
    /// This is the r4 blocker regression: feeding K_target directly into one
    /// DELETE would delete the whole age prefix in one transaction.
    #[cfg(test)]
    #[test]
    fn audit_prune_age_backlog_drains_in_bounded_batches_with_cap_untripped() {
        let dir = temp_dir("audit-prune-age-bounded");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        const BATCH: u64 = 5;
        const TOTAL: usize = 40;
        append_audit_rows(&store, TOTAL, 1_000);

        // max_rows well above TOTAL so the cap never trips; only age drives.
        let mut total_deleted = 0u64;
        let mut seals: Vec<i64> = Vec::new();
        loop {
            let outcome = store
                .fed_audit_prune_batch(2_000, NO_CAP, 0, BATCH, None)
                .unwrap();
            if outcome.deleted_rows == 0 {
                break;
            }
            assert!(
                outcome.deleted_rows <= BATCH,
                "age-driven batch must be bounded"
            );
            seals.push(outcome.sealed_row_id.expect("real seal"));
            total_deleted += outcome.deleted_rows;
            // Every intermediate seal references a row that existed (just
            // deleted); verify stays Intact from the seal, or CheckpointOnly
            // once the table is emptied by the final batch.
            let state = store.verify_audit_chain().unwrap();
            assert!(
                state == AuditChainState::Intact || state == AuditChainState::CheckpointOnly,
                "chain must stay verifiable throughout (got {state:?})"
            );
        }
        assert_eq!(total_deleted, TOTAL as u64);
        assert_eq!(seals.len() as u64, TOTAL as u64 / BATCH);
        // Seals are strictly increasing (monotonic advance).
        for window in seals.windows(2) {
            assert!(window[1] > window[0], "seals advance monotonically");
        }
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// Monotonic-seal guard: a checkpoint already sealed at or past the computed
    /// K_batch makes the batch a stale duplicate -> no-op, nothing deleted.
    #[cfg(test)]
    #[test]
    fn audit_prune_skips_a_stale_duplicate_batch_past_the_seal() {
        let dir = temp_dir("audit-prune-monotonic-seal");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 6, 1_000);
        // Manually advance the seal to row_id 6 (the newest) — ahead of any
        // K_batch a fresh prune would compute.
        let newest = stored_audit_rows(&dir).last().unwrap().clone();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO fed_audit_checkpoint
                        (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
                     VALUES (1, ?1, ?2, ?3, ?4)",
                    rusqlite::params![newest.row_id, newest.row_hash.as_bytes(), 1_i64, 0_i64],
                )?;
                Ok(())
            })
            .unwrap();

        let outcome = store
            .fed_audit_prune_batch(2_000, NO_CAP, 0, 2, None)
            .unwrap();
        assert_eq!(outcome.deleted_rows, 0, "stale duplicate is a no-op");
        assert_eq!(outcome.sealed_row_id, None, "no-op does not touch the seal");
        assert_eq!(store.audit_len().unwrap(), 6, "nothing deleted");
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// Full prune + append chains from the seal: age target covers everything ->
    /// drain to CheckpointOnly, then append_audit chains from the seal (Slice-1
    /// behavior stays green).
    #[cfg(test)]
    #[test]
    fn audit_prune_full_then_append_chains_from_the_seal() {
        let dir = temp_dir("audit-prune-full-then-append");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 3, 1_000);

        loop {
            let outcome = store
                .fed_audit_prune_batch(2_000, NO_CAP, 0, 2, None)
                .unwrap();
            if outcome.deleted_rows == 0 {
                break;
            }
        }
        assert_eq!(store.audit_len().unwrap(), 0);
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::CheckpointOnly
        );

        store.append_audit(&audit_event(10, 3_000)).unwrap();
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::Intact,
            "append after a full prune chains from the seal"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// NULL-tolerant max: age-only (cap none) and cap-only (age none) each prune
    /// correctly. With only one target present, K_target selects the non-NULL.
    #[cfg(test)]
    #[test]
    fn audit_prune_null_tolerant_max_handles_age_only_and_cap_only() {
        // Age-only: all rows old, cap not tripped -> K_age set, K_cap None.
        let age_dir = temp_dir("audit-prune-age-only");
        {
            let store = FedStore::open(&descriptor(&age_dir)).unwrap();
            append_audit_rows(&store, 3, 1_000);
            let outcome = store
                .fed_audit_prune_batch(2_000, NO_CAP, 0, 10, None)
                .unwrap();
            assert_eq!(outcome.deleted_rows, 3, "age-only prunes the prefix");
            assert_eq!(outcome.sealed_row_id, Some(3));
            assert_eq!(
                store.verify_audit_chain().unwrap(),
                AuditChainState::CheckpointOnly
            );
        }
        std::fs::remove_dir_all(age_dir).ok();

        // Cap-only: all rows within the age window, cap tripped -> K_cap set,
        // K_age None. Cap prunes into the window.
        let cap_dir = temp_dir("audit-prune-cap-only");
        {
            let store = FedStore::open(&descriptor(&cap_dir)).unwrap();
            append_audit_rows(&store, 5, 5_000);
            let outcome = store.fed_audit_prune_batch(1_000, 3, 1, 10, None).unwrap();
            assert_eq!(outcome.deleted_rows, 4, "cap-only prunes to low_water");
            assert_eq!(outcome.sealed_row_id, Some(4));
            assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        }
        std::fs::remove_dir_all(cap_dir).ok();
    }
    /// fed_audit_age_prefix_remains: the self-reschedule predicate reports an
    /// age-eligible prefix while one exists and false once the prefix is drained.
    #[cfg(test)]
    #[test]
    fn audit_age_prefix_remains_predicate_tracks_the_age_prefix() {
        let dir = temp_dir("audit-prune-age-prefix-remains");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 6, 1_000);
        // cutoff=2000: rows 1..=6 (ts 1000..1005) are all age-eligible.
        assert!(
            store.fed_audit_age_prefix_remains(2_000).unwrap(),
            "prefix remains before pruning"
        );

        // Drain two batches of 2.
        store
            .fed_audit_prune_batch(2_000, NO_CAP, 0, 2, None)
            .unwrap();
        store
            .fed_audit_prune_batch(2_000, NO_CAP, 0, 2, None)
            .unwrap();
        assert!(
            store.fed_audit_age_prefix_remains(2_000).unwrap(),
            "prefix remains while age-eligible rows exist"
        );

        // Drain the rest.
        loop {
            let outcome = store
                .fed_audit_prune_batch(2_000, NO_CAP, 0, 2, None)
                .unwrap();
            if outcome.deleted_rows == 0 {
                break;
            }
        }
        assert!(
            !store.fed_audit_age_prefix_remains(2_000).unwrap(),
            "no prefix remains after exhaustion"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// A zero batch_rows is rejected loudly rather than no-op'ing forever. In
    /// debug builds the debug_assert panics; in release the validated Err
    /// fires. Both paths reject the bad input.
    #[cfg(test)]
    #[test]
    fn audit_prune_batch_rejects_zero_batch_rows() {
        let dir = temp_dir("audit-prune-zero-batch");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 2, 1_000);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.fed_audit_prune_batch(2_000, NO_CAP, 0, 0, None)
        }));
        if cfg!(debug_assertions) {
            assert!(result.is_err(), "debug build must panic on zero batch_rows");
        } else {
            let outcome = result.unwrap();
            assert!(
                outcome.is_err(),
                "release build must Err on zero batch_rows"
            );
        }
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    fn audit_event(seq: u64, ts: u64) -> AuditEvent {
        AuditEvent {
            ts_unix_ms: ts,
            peer_fingerprint: "fp".to_string(),
            incarnation: "inc".to_string(),
            seq,
            module: "m".to_string(),
            tool: "t".to_string(),
            decision: "allowed".to_string(),
            outcome: None,
            duration_ms: None,
            detail: None,
        }
    }
    #[cfg(test)]
    fn legacy_test_peer() -> PublicKey {
        DeviceKeypair::generate().unwrap().public()
    }
    #[cfg(test)]
    fn legacy_org_grant(
        membership: OrgMembership,
        org: Option<&str>,
        account: Option<&str>,
        membership_epoch: Option<u64>,
        grant_ref: Option<&str>,
        device_epoch: u64,
    ) -> RosterEntry {
        RosterEntry {
            provenance: Provenance::OrgGrant(membership),
            roster_version: 0,
            device_epoch,
            org: org.map(str::to_string),
            account: account.map(str::to_string),
            membership_epoch,
            grant_ref: grant_ref.map(str::to_string),
            session_assertion_anchor_ms: None,
            reenrollment_enrollment_id: None,
            resync_required: false,
            device_class: None,
            gone_from_account: false,
        }
    }
    #[cfg(test)]
    fn migratable_legacy_org_grant() -> RosterEntry {
        legacy_org_grant(
            OrgMembership::Suspended,
            Some("org"),
            Some("account"),
            Some(7),
            Some("epoch-push:7"),
            3,
        )
    }
    #[cfg(test)]
    fn assert_classifier_refusal_with_control(entry: RosterEntry, reason: LegacyOrgGrantBlock) {
        assert_eq!(
            classify_legacy_orggrant(&migratable_legacy_org_grant()),
            LegacyOrgGrantClassification::Migratable {
                severity: AuthoritySeverity::Suspended,
            },
            "the refusal control must retain the one migratable legacy shape"
        );
        assert_eq!(
            classify_legacy_orggrant(&entry),
            LegacyOrgGrantClassification::Blocks(reason)
        );
    }
    #[cfg(test)]
    #[test]
    fn legacy_orggrant_classifier_admits_only_the_migratable_shape() {
        assert_eq!(
            classify_legacy_orggrant(&migratable_legacy_org_grant()),
            LegacyOrgGrantClassification::Migratable {
                severity: AuthoritySeverity::Suspended,
            }
        );
        assert_eq!(
            classify_legacy_orggrant(&legacy_org_grant(
                OrgMembership::Tombstoned,
                Some("org"),
                Some("account"),
                Some(8),
                Some("epoch-push:8"),
                0,
            )),
            LegacyOrgGrantClassification::Migratable {
                severity: AuthoritySeverity::Tombstoned,
            }
        );
        assert_eq!(
            classify_legacy_orggrant(&legacy_org_grant(
                OrgMembership::Dissolved,
                Some("org"),
                Some("account"),
                Some(9),
                Some("epoch-push:9"),
                0,
            )),
            LegacyOrgGrantClassification::Migratable {
                severity: AuthoritySeverity::Dissolved,
            }
        );
    }
    #[cfg(test)]
    #[test]
    fn legacy_orggrant_classifier_blocks_member_with_a_restrictive_control() {
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Member,
                Some("org"),
                Some("account"),
                Some(7),
                Some("epoch-push:7"),
                0,
            ),
            LegacyOrgGrantBlock::Member,
        );
    }
    #[cfg(test)]
    #[test]
    fn legacy_orggrant_classifier_blocks_missing_org_with_a_restrictive_control() {
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Suspended,
                None,
                Some("account"),
                Some(7),
                Some("epoch-push:7"),
                0,
            ),
            LegacyOrgGrantBlock::MissingOrg,
        );
    }
    #[cfg(test)]
    #[test]
    fn legacy_orggrant_classifier_blocks_missing_account_with_a_restrictive_control() {
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Suspended,
                Some("org"),
                None,
                Some(7),
                Some("epoch-push:7"),
                0,
            ),
            LegacyOrgGrantBlock::MissingAccount,
        );
    }
    #[cfg(test)]
    #[test]
    fn legacy_orggrant_classifier_blocks_missing_epoch_with_a_restrictive_control() {
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Suspended,
                Some("org"),
                Some("account"),
                None,
                Some("epoch-push:7"),
                0,
            ),
            LegacyOrgGrantBlock::MissingMembershipEpoch,
        );
    }
    #[cfg(test)]
    #[test]
    fn legacy_orggrant_classifier_blocks_missing_grant_ref_with_a_restrictive_control() {
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Suspended,
                Some("org"),
                Some("account"),
                Some(7),
                None,
                0,
            ),
            LegacyOrgGrantBlock::MissingGrantRef,
        );
    }
    #[cfg(test)]
    #[test]
    fn legacy_orggrant_classifier_blocks_foreign_grant_ref_with_a_restrictive_control() {
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Suspended,
                Some("org"),
                Some("account"),
                Some(7),
                Some("other:7"),
                0,
            ),
            LegacyOrgGrantBlock::GrantRefMismatch,
        );
    }
    #[cfg(test)]
    #[test]
    fn legacy_orggrant_classifier_blocks_invalid_identity_with_a_restrictive_control() {
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Suspended,
                Some(""),
                Some("account"),
                Some(7),
                Some("epoch-push:7"),
                0,
            ),
            LegacyOrgGrantBlock::InvalidOrg,
        );
    }
    #[cfg(test)]
    #[test]
    fn legacy_orggrant_classifier_blocks_invalid_account_with_a_restrictive_control() {
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Suspended,
                Some("org"),
                Some(""),
                Some(7),
                Some("epoch-push:7"),
                0,
            ),
            LegacyOrgGrantBlock::InvalidAccount,
        );
    }
    #[cfg(test)]
    #[test]
    fn legacy_orggrant_classifier_blocks_out_of_range_epoch_with_a_restrictive_control() {
        let epoch = MAX_SAFE_INT + 1;
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Suspended,
                Some("org"),
                Some("account"),
                Some(epoch),
                Some(&format!("epoch-push:{epoch}")),
                0,
            ),
            LegacyOrgGrantBlock::InvalidMembershipEpoch,
        );
    }
    #[cfg(test)]
    #[test]
    fn migration_blocks_an_out_of_range_device_epoch_with_a_restrictive_control() {
        let (control_dir, control_store) = authority_store("authority-legacy-device-control");
        control_store
            .roster_commit(legacy_test_peer(), migratable_legacy_org_grant())
            .unwrap();
        assert!(
            control_store
                .migrate_legacy_authority(None, 1)
                .unwrap()
                .migrated,
            "a device epoch in the durable authority range must migrate"
        );
        drop(control_store);
        std::fs::remove_dir_all(control_dir).ok();

        let (dir, store) = authority_store("authority-legacy-device-range");
        let peer = legacy_test_peer();
        store
            .roster_commit(
                peer,
                legacy_org_grant(
                    OrgMembership::Suspended,
                    Some("org"),
                    Some("account"),
                    Some(7),
                    Some("epoch-push:7"),
                    MAX_SAFE_INT + 1,
                ),
            )
            .unwrap();
        assert!(
            store.migrate_legacy_authority(None, 1).is_err(),
            "an unrepresentable device epoch must block rather than truncate"
        );
        assert_eq!(
            store.authority_account_standing("org", "account").unwrap(),
            None
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn migration_merges_consistent_rows_and_fails_conflicting_ones() {
        let (dir, store) = authority_store("authority-legacy-merge");
        let high_epoch_peer = legacy_test_peer();
        let lower_epoch_peer = legacy_test_peer();
        store
            .roster_commit(
                high_epoch_peer,
                legacy_org_grant(
                    OrgMembership::Suspended,
                    Some("org"),
                    Some("account"),
                    Some(9),
                    Some("epoch-push:9"),
                    9,
                ),
            )
            .unwrap();
        // The lower epoch arrives last. This distinguishes max severity from a
        // last-write implementation while retaining the greater epoch.
        store
            .roster_commit(
                lower_epoch_peer,
                legacy_org_grant(
                    OrgMembership::Tombstoned,
                    Some("org"),
                    Some("account"),
                    Some(5),
                    Some("epoch-push:5"),
                    5,
                ),
            )
            .unwrap();
        let outcome = store.migrate_legacy_authority(None, 1_000).unwrap();
        assert_eq!(outcome.account_standings, 1);
        assert_eq!(outcome.device_bindings, 2);
        let standing = store
            .authority_account_standing("org", "account")
            .unwrap()
            .unwrap();
        assert_eq!(standing.membership_epoch, 9);
        assert_eq!(standing.severity, AuthoritySeverity::Tombstoned);
        assert_eq!(standing.policy, None);
        assert_eq!(standing.provenance, None);
        let migrated_exposure_sets: i64 = store
            .store
            .with_conn(|conn| {
                conn.query_row("SELECT COUNT(*) FROM exposure_set", [], |row| row.get(0))
            })
            .unwrap();
        assert_eq!(
            migrated_exposure_sets, 0,
            "no-policy legacy migration must not synthesize an exposure set"
        );
        assert_eq!(standing.fenced_at_ms, Some(1_000));
        assert_eq!(standing.retain_until_ms, None);
        assert_eq!(store.authority_org_floor("org").unwrap(), Some(0));
        assert_eq!(
            store
                .authority_device_binding(&high_epoch_peer.to_hex(), "account")
                .unwrap()
                .unwrap()
                .device_epoch,
            9
        );
        assert_eq!(
            store
                .authority_device_binding(&lower_epoch_peer.to_hex(), "account")
                .unwrap()
                .unwrap()
                .device_epoch,
            5
        );
        assert!(
            !store
                .migrate_legacy_authority(None, 2_000)
                .unwrap()
                .migrated
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();

        let (conflict_dir, conflict_store) = authority_store("authority-legacy-tied-conflict");
        conflict_store
            .roster_commit(
                legacy_test_peer(),
                legacy_org_grant(
                    OrgMembership::Suspended,
                    Some("org"),
                    Some("account"),
                    Some(9),
                    Some("epoch-push:9"),
                    0,
                ),
            )
            .unwrap();
        conflict_store
            .roster_commit(
                legacy_test_peer(),
                legacy_org_grant(
                    OrgMembership::Tombstoned,
                    Some("org"),
                    Some("account"),
                    Some(9),
                    Some("epoch-push:9"),
                    0,
                ),
            )
            .unwrap();
        assert!(
            conflict_store
                .migrate_legacy_authority(None, 1_000)
                .is_err(),
            "equal maximum epochs with conflicting authority must block migration"
        );
        assert_eq!(
            conflict_store
                .authority_account_standing("org", "account")
                .unwrap(),
            None,
            "a failed merge must roll back every target row"
        );
        drop(conflict_store);
        std::fs::remove_dir_all(conflict_dir).ok();
    }
    /// Members expire from their last verification, suspended rows from their
    /// fence time. Tombstoned and dissolved rows have no expiry.
    #[cfg(test)]
    #[test]
    fn retention_anchors_hold_for_every_severity() {
        let (dir, store) = authority_store("authority-legacy-retention-anchors");
        for (membership, account, epoch) in [
            (OrgMembership::Suspended, "suspended", 1),
            (OrgMembership::Tombstoned, "tombstoned", 2),
            (OrgMembership::Dissolved, "dissolved", 3),
        ] {
            store
                .roster_commit(
                    legacy_test_peer(),
                    legacy_org_grant(
                        membership,
                        Some("org"),
                        Some(account),
                        Some(epoch),
                        Some(&format!("epoch-push:{epoch}")),
                        0,
                    ),
                )
                .unwrap();
        }
        // A value far behind the wall clock proves migration uses the supplied
        // durable anchor rather than silently repairing a rolled-back clock.
        store.migrate_legacy_authority(None, 17).unwrap();
        let suspended = store
            .authority_account_standing("org", "suspended")
            .unwrap()
            .unwrap();
        assert_eq!(suspended.last_verified_ms, None);
        assert_eq!(suspended.fenced_at_ms, Some(17));
        assert_eq!(suspended.retain_until_ms, Some(17 + AUTHORITY_RETAIN_MS));
        for account in ["tombstoned", "dissolved"] {
            let permanent = store
                .authority_account_standing("org", account)
                .unwrap()
                .unwrap();
            assert_eq!(permanent.last_verified_ms, None);
            assert_eq!(permanent.fenced_at_ms, Some(17));
            assert_eq!(permanent.retain_until_ms, None);
        }
        let member = store
            .authority_write_account_standing(&authority_member_write(
                "member-org",
                "member",
                1,
                1,
                0,
                authority_policy("operator"),
            ))
            .unwrap();
        assert_eq!(member.last_verified_ms, Some(100));
        assert_eq!(member.fenced_at_ms, None);
        assert_eq!(member.retain_until_ms, Some(520));
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// Positive controls prove each reclaimable class is
    /// swept; negative controls prove each permanent class remains.
    #[cfg(test)]
    #[test]
    fn authority_retention_sweep_covers_every_class() {
        let (dir, store) = authority_store("authority-retention-sweep-classes");
        let member = store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "member",
                1,
                1,
                1,
                authority_policy("member"),
            ))
            .unwrap();
        let member_exposure_id = member.policy.as_ref().unwrap().exposure_id;
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "live-account",
                1,
                2,
                1,
                authority_policy_with_tool("live", "inventory", "list"),
            ))
            .unwrap();
        store
            .authority_fence_account(&AuthorityAccountFence {
                org: "org".to_string(),
                account: "suspended".to_string(),
                membership_epoch: 1,
                authority_version: 1,
                severity: AuthoritySeverity::Suspended,
                provenance: None,
                fenced_at_ms: 100,
                retain_until_ms: Some(200),
            })
            .unwrap();
        for (account, severity) in [
            ("tombstoned", AuthoritySeverity::Tombstoned),
            ("dissolved", AuthoritySeverity::Dissolved),
        ] {
            store
                .authority_fence_account(&AuthorityAccountFence {
                    org: "org".to_string(),
                    account: account.to_string(),
                    membership_epoch: 1,
                    authority_version: 1,
                    severity,
                    provenance: None,
                    fenced_at_ms: 100,
                    retain_until_ms: None,
                })
                .unwrap();
        }
        store
            .authority_write_device_binding(&AuthorityDeviceBinding {
                peer_static: "expired-device".to_string(),
                account: "member".to_string(),
                device_epoch: 1,
                generation: 1,
                last_seen_ms: 100,
                retain_until_ms: 200,
            })
            .unwrap();
        store
            .authority_write_device_binding(&AuthorityDeviceBinding {
                peer_static: "live-device".to_string(),
                account: "live-account".to_string(),
                device_epoch: 1,
                generation: 1,
                last_seen_ms: 100,
                retain_until_ms: 2_000,
            })
            .unwrap();
        store
            .authority_write_local_org(&AuthorityLocalOrg {
                org: "local-org".to_string(),
                membership_epoch: 1,
                authority_version: 1,
                authority_version_floor: 1,
                severity: AuthoritySeverity::Member,
                generation: 1,
                fenced_at_ms: None,
            })
            .unwrap();
        store
            .authority_latch_regression(&AuthorityRegressionLatch {
                org: "latched-org".to_string(),
                observed_version: 1,
                required_floor: 2,
                latched_at_ms: 100,
            })
            .unwrap();
        store
            .authority_record_legacy_unattributed_fence(100)
            .unwrap();

        let commits_before_sweep = store.durable_transaction_commit_count();
        let result = store.authority_retention_sweep(1_000).unwrap();
        assert_eq!(
            store.durable_transaction_commit_count(),
            commits_before_sweep + 1,
            "retention and exposure collection must commit once"
        );
        assert_eq!(result.account_standings_reclaimed, 2);
        assert_eq!(result.device_bindings_reclaimed, 1);
        assert_eq!(result.exposure_sets_collected, 1);
        assert!(store
            .authority_account_standing("org", "member")
            .unwrap()
            .is_none());
        assert!(store
            .authority_account_standing("org", "suspended")
            .unwrap()
            .is_none());
        for account in ["tombstoned", "dissolved"] {
            assert!(store
                .authority_account_standing("org", account)
                .unwrap()
                .is_some());
        }
        assert!(store
            .authority_device_binding("expired-device", "member")
            .unwrap()
            .is_none());
        assert!(store
            .authority_device_binding("live-device", "live-account")
            .unwrap()
            .is_some());
        assert!(store
            .authority_account_standing("org", "live-account")
            .unwrap()
            .is_some());
        assert!(store.authority_local_org("local-org").unwrap().is_some());
        assert!(store
            .authority_regression_latch("latched-org")
            .unwrap()
            .is_some());
        assert!(store
            .authority_legacy_unattributed_fence()
            .unwrap()
            .is_some());
        assert!(store
            .authority_exposure_set(member_exposure_id)
            .unwrap()
            .is_none());
        assert_eq!(store.authority_org_floor("org").unwrap(), Some(2));
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn authority_retention_sweep_retains_on_clock_rollback() {
        let (dir, store) = authority_store("authority-retention-clock-rollback");
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "member",
                1,
                1,
                1,
                authority_policy("member"),
            ))
            .unwrap();
        store
            .authority_fence_account(&AuthorityAccountFence {
                org: "org".to_string(),
                account: "suspended".to_string(),
                membership_epoch: 1,
                authority_version: 1,
                severity: AuthoritySeverity::Suspended,
                provenance: None,
                fenced_at_ms: 100,
                retain_until_ms: Some(520),
            })
            .unwrap();
        store
            .authority_write_device_binding(&AuthorityDeviceBinding {
                peer_static: "rollback-device".to_string(),
                account: "rollback".to_string(),
                device_epoch: 1,
                generation: 1,
                last_seen_ms: 100,
                retain_until_ms: 520,
            })
            .unwrap();
        let result = store.authority_retention_sweep(99).unwrap();
        assert_eq!(result, AuthorityRetentionResult::default());
        let before_horizon = store.authority_retention_sweep(300).unwrap();
        assert_eq!(before_horizon, AuthorityRetentionResult::default());
        assert!(store
            .authority_account_standing("org", "member")
            .unwrap()
            .is_some());
        assert!(store
            .authority_account_standing("org", "suspended")
            .unwrap()
            .is_some());
        assert!(store
            .authority_device_binding("rollback-device", "rollback")
            .unwrap()
            .is_some());
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// The deadline is a consistency field, not the permanent-row marker.
    #[cfg(test)]
    #[test]
    fn retention_disposition_reads_severity_not_null() {
        let (dir, store) = authority_store("authority-retention-corruption");
        store
            .store
            .with_conn(|conn| {
                conn.execute("PRAGMA ignore_check_constraints = ON", [])?;
                insert_account_standing(
                    conn,
                    "bad-suspended",
                    "suspended",
                    None,
                    None,
                    Some(100),
                    None,
                )?;
                insert_account_standing(
                    conn,
                    "bad-terminal",
                    "tombstoned",
                    None,
                    None,
                    Some(100),
                    Some(200),
                )?;
                Ok(())
            })
            .unwrap();
        assert!(store.authority_retention_sweep(1_000).is_err());
        let rows: i64 = store
            .store
            .with_conn(|conn| {
                conn.query_row("SELECT COUNT(*) FROM account_standing", [], |row| {
                    row.get(0)
                })
            })
            .unwrap();
        assert_eq!(
            rows, 2,
            "corrupt rows must be retained after a failed sweep"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// A referenced set remains protected by the foreign key, while
    /// dropping its last reference collects it in that same write transaction.
    #[cfg(test)]
    #[test]
    fn exposure_set_gc_never_drops_a_referenced_set() {
        let (dir, store) = authority_store("authority-exposure-gc");
        let first = store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "account",
                1,
                1,
                1,
                authority_policy_with_tool("one", "inventory", "read"),
            ))
            .unwrap();
        let first_id = first.policy.as_ref().unwrap().exposure_id;
        let commits_before = store.durable_transaction_commit_count();
        let second = store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "account",
                1,
                2,
                2,
                authority_policy_with_tool("two", "inventory", "write"),
            ))
            .unwrap();
        let second_id = second.policy.as_ref().unwrap().exposure_id;
        assert_ne!(first_id, second_id);
        assert_eq!(
            store.durable_transaction_commit_count(),
            commits_before + 1,
            "replacing the last reference and collecting it must commit once"
        );
        assert!(store.authority_exposure_set(first_id).unwrap().is_none());
        assert!(store.authority_exposure_set(second_id).unwrap().is_some());
        let delete_referenced = store
            .store
            .with_conn(|conn| conn.execute("DELETE FROM exposure_set WHERE id = ?1", [second_id]));
        assert!(
            delete_referenced.is_err(),
            "ON DELETE RESTRICT must protect references"
        );
        assert!(store.authority_exposure_set(second_id).unwrap().is_some());
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn authority_byte_budget_rolls_back_over_limit() {
        let (dir, store) = authority_store("authority-byte-budget");
        let current_bytes = store.store.with_conn(measure_authority_bytes).unwrap();
        store.set_authority_byte_limit_for_test(current_bytes + 1);
        let exposure = (0..256)
            .map(|index| ExposeEntry::Tool {
                module: format!("module-{index}-{}", "x".repeat(512)),
                tool: format!("tool-{index}-{}", "y".repeat(512)),
            })
            .collect();
        let mut write = authority_member_write(
            "org",
            "over-budget",
            1,
            1,
            1,
            AuthorityPolicyInput {
                role: "over-budget".to_string(),
                ceiling_tier: 3,
                ceiling_credential: AuthorityCeiling::Allowed,
                ceiling_financial: AuthorityCeiling::Ask,
                exposure,
            },
        );
        write.retain_until_ms = Some(520);
        assert!(store.authority_write_account_standing(&write).is_err());
        assert!(store
            .authority_account_standing("org", "over-budget")
            .unwrap()
            .is_none());
        let exposure_sets: i64 = store
            .store
            .with_conn(|conn| {
                conn.query_row("SELECT COUNT(*) FROM exposure_set", [], |row| row.get(0))
            })
            .unwrap();
        assert_eq!(
            exposure_sets, 0,
            "the candidate exposure must roll back with the row"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn budget_measurement_unavailable_fails_closed() {
        let (dir, store) = authority_store("authority-budget-probe");
        let result = store.store.with_conn(|conn| {
            probe_authority_byte_budget_from_source(conn, "dbstat_unavailable", MAX_AUTHORITY_BYTES)
        });
        assert!(
            result.is_err(),
            "an unavailable budget probe must not fall back"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn a_local_trust_row_never_becomes_org_authority() {
        let (dir, store) = authority_store("authority-legacy-local-trust");
        let local_peer = legacy_test_peer();
        let local_entry = store
            .roster_commit(local_peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        let remote_peer = legacy_test_peer();
        store
            .roster_commit(remote_peer, migratable_legacy_org_grant())
            .unwrap();
        let outcome = store
            .migrate_legacy_authority(Some(local_peer), 100)
            .unwrap();
        assert_eq!(outcome.local_org_authorities, 0);
        assert_eq!(store.roster_entry(local_peer).unwrap(), Some(local_entry));
        assert_eq!(store.authority_local_org("org").unwrap(), None);
        assert!(
            store
                .authority_account_standing("org", "account")
                .unwrap()
                .is_some(),
            "the remote restrictive control must still migrate"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();

        let (member_dir, member_store) = authority_store("authority-legacy-local-member");
        let member_peer = legacy_test_peer();
        member_store
            .roster_commit(
                member_peer,
                legacy_org_grant(
                    OrgMembership::Member,
                    Some("org"),
                    Some("account"),
                    Some(1),
                    Some("epoch-push:1"),
                    0,
                ),
            )
            .unwrap();
        member_store
            .roster_commit(legacy_test_peer(), migratable_legacy_org_grant())
            .unwrap();
        assert!(
            member_store
                .migrate_legacy_authority(Some(member_peer), 100)
                .is_err(),
            "an OrgGrant(Member) local row blocks rather than inventing local authority"
        );
        assert_eq!(member_store.authority_local_org("org").unwrap(), None);
        drop(member_store);
        std::fs::remove_dir_all(member_dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn legacy_tombstoned_local_row_records_the_unattributed_fence() {
        let (dir, store) = authority_store("authority-legacy-sentinel");
        let local_peer = legacy_test_peer();
        store
            .roster_commit(
                local_peer,
                legacy_org_grant(
                    OrgMembership::Tombstoned,
                    Some("org"),
                    Some("account"),
                    Some(1),
                    Some("epoch-push:1"),
                    0,
                ),
            )
            .unwrap();
        let outcome = store
            .migrate_legacy_authority(Some(local_peer), 55)
            .unwrap();
        assert!(outcome.legacy_unattributed_fence);
        assert_eq!(
            store.authority_legacy_unattributed_fence().unwrap(),
            Some(55)
        );
        drop(store);
        let reopened = FedStore::open(&descriptor(&dir)).unwrap();
        assert_eq!(
            reopened.authority_legacy_unattributed_fence().unwrap(),
            Some(55),
            "the legacy sentinel remains durable across restart"
        );
        drop(reopened);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    fn write_legacy_exposure_for_test(store: &FedStore, peer: PublicKey, exposure_json: &str) {
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO fed_exposure
                        (peer_pubkey_hex, org_grant_exposure, exposure_provenance,
                         exposure_generation, authority_generation)
                     VALUES (?1, ?2, 'org_grant', 0, 0)",
                    rusqlite::params![peer.to_hex(), exposure_json],
                )?;
                Ok(())
            })
            .unwrap();
    }
    #[cfg(test)]
    #[test]
    fn exposure_preflight_rejects_invalid_entry_shape_with_a_clean_control() {
        let (control_dir, control_store) = authority_store("authority-legacy-exposure-control");
        let control_peer = legacy_test_peer();
        control_store
            .roster_commit(control_peer, migratable_legacy_org_grant())
            .unwrap();
        write_legacy_exposure_for_test(
            &control_store,
            control_peer,
            r#"[{"module":"inventory","tool":"read"}]"#,
        );
        assert!(
            control_store
                .migrate_legacy_authority(None, 1)
                .unwrap()
                .migrated,
            "a complete non-duplicate exposure entry must pass preflight"
        );
        drop(control_store);
        std::fs::remove_dir_all(control_dir).ok();

        let (dir, store) = authority_store("authority-legacy-exposure-shape");
        let peer = legacy_test_peer();
        store
            .roster_commit(peer, migratable_legacy_org_grant())
            .unwrap();
        write_legacy_exposure_for_test(&store, peer, r#"[{"module":"bad module","tool":"read"}]"#);
        assert!(
            store.migrate_legacy_authority(None, 1).is_err(),
            "an entry whose identifier parser rejects must block migration"
        );
        assert_eq!(
            store.authority_account_standing("org", "account").unwrap(),
            None
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn exposure_preflight_rejects_duplicates_with_a_clean_control() {
        let (control_dir, control_store) = authority_store("authority-legacy-duplicate-control");
        let control_peer = legacy_test_peer();
        control_store
            .roster_commit(control_peer, migratable_legacy_org_grant())
            .unwrap();
        write_legacy_exposure_for_test(&control_store, control_peer, "[]");
        assert!(
            control_store
                .migrate_legacy_authority(None, 1)
                .unwrap()
                .migrated,
            "an empty, clean exposure set must pass preflight"
        );
        drop(control_store);
        std::fs::remove_dir_all(control_dir).ok();

        let (dir, store) = authority_store("authority-legacy-exposure-duplicate");
        let peer = legacy_test_peer();
        store
            .roster_commit(peer, migratable_legacy_org_grant())
            .unwrap();
        write_legacy_exposure_for_test(
            &store,
            peer,
            r#"[{"module":"inventory","tool":"read"},{"module":"inventory","tool":"read"}]"#,
        );
        assert!(
            store.migrate_legacy_authority(None, 1).is_err(),
            "duplicate exposure entries must block rather than being deduplicated"
        );
        assert_eq!(
            store.authority_account_standing("org", "account").unwrap(),
            None
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn exposure_preflight_rejects_over_limit_entries_with_a_clean_control() {
        let (control_dir, control_store) =
            authority_store("authority-legacy-exposure-limit-control");
        let control_peer = legacy_test_peer();
        control_store
            .roster_commit(control_peer, migratable_legacy_org_grant())
            .unwrap();
        write_legacy_exposure_for_test(&control_store, control_peer, "[]");
        assert!(
            control_store
                .migrate_legacy_authority(None, 1)
                .unwrap()
                .migrated
        );
        drop(control_store);
        std::fs::remove_dir_all(control_dir).ok();

        let (dir, store) = authority_store("authority-legacy-exposure-limit");
        let peer = legacy_test_peer();
        store
            .roster_commit(peer, migratable_legacy_org_grant())
            .unwrap();
        let entries = (0..257)
            .map(
                |index| serde_json::json!({"module": "inventory", "tool": format!("read-{index}")}),
            )
            .collect::<Vec<_>>();
        write_legacy_exposure_for_test(&store, peer, &serde_json::to_string(&entries).unwrap());
        assert!(
            store.migrate_legacy_authority(None, 1).is_err(),
            "an over-limit set must block even though every individual entry is shaped correctly"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn migration_reconstruction_checks_only_policy_bearing_rows() {
        let (dir, store) = authority_store("authority-migration-reconstruction");
        store
            .authority_fence_account(&AuthorityAccountFence {
                org: "fence-org".to_string(),
                account: "fence-account".to_string(),
                membership_epoch: 1,
                authority_version: 1,
                severity: AuthoritySeverity::Suspended,
                provenance: None,
                fenced_at_ms: 100,
                retain_until_ms: Some(520),
            })
            .unwrap();
        store
            .authority_write_account_standing(&authority_member_write(
                "policy-org",
                "policy-account",
                1,
                1,
                0,
                authority_policy("operator"),
            ))
            .unwrap();
        with_write_transaction(&store, verify_authority_migration_reconstruction_tx).unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE account_standing SET payload_hash = zeroblob(32)
                     WHERE org = 'policy-org' AND account = 'policy-account'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            with_write_transaction(&store, verify_authority_migration_reconstruction_tx).is_err(),
            "a policy-bearing row must re-derive its durable payload hash"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn migration_reconstruction_rejects_exposure_hash_and_floor_mismatches() {
        let (dir, store) = authority_store("authority-migration-reconstruction-corruption");
        let standing = store
            .authority_write_account_standing(&authority_member_write(
                "policy-org",
                "policy-account",
                1,
                1,
                0,
                authority_policy("operator"),
            ))
            .unwrap();
        with_write_transaction(&store, verify_authority_migration_reconstruction_tx).unwrap();
        let exposure_id = standing.policy.unwrap().exposure_id;
        let original_canonical_bytes = store
            .authority_exposure_set(exposure_id)
            .unwrap()
            .unwrap()
            .canonical_bytes;
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE exposure_set SET payload = x'' WHERE id = ?1",
                    [exposure_id],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            with_write_transaction(&store, verify_authority_migration_reconstruction_tx).is_err(),
            "a policy exposure hash must cover its canonical bytes"
        );
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE exposure_set SET payload = ?2 WHERE id = ?1",
                    rusqlite::params![exposure_id, original_canonical_bytes],
                )?;
                conn.execute(
                    "UPDATE org_authority_floor SET max_floor = 0 WHERE org = 'policy-org'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            with_write_transaction(&store, verify_authority_migration_reconstruction_tx).is_err(),
            "the durable org floor must equal the recomputed account maximum"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn authority_boot_snapshot_reads_every_runtime_axis_and_boot_guard() {
        let (dir, store) = authority_store("authority-boot-snapshot");
        let account = store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "account",
                1,
                7,
                11,
                authority_policy("member"),
            ))
            .unwrap();
        store
            .authority_write_device_binding(&AuthorityDeviceBinding {
                peer_static: "peer-static".to_string(),
                account: "account".to_string(),
                device_epoch: 3,
                generation: 13,
                last_seen_ms: 100,
                retain_until_ms: 200,
            })
            .unwrap();
        store
            .authority_write_local_org(&AuthorityLocalOrg {
                org: "org".to_string(),
                membership_epoch: 1,
                authority_version: 9,
                authority_version_floor: 9,
                severity: AuthoritySeverity::Member,
                generation: 17,
                fenced_at_ms: None,
            })
            .unwrap();
        let regression = store
            .authority_latch_regression(&AuthorityRegressionLatch {
                org: "regressed-org".to_string(),
                observed_version: 4,
                required_floor: 5,
                latched_at_ms: 101,
            })
            .unwrap();
        store
            .authority_record_legacy_unattributed_fence(102)
            .unwrap();

        let snapshot = store.authority_boot_snapshot().unwrap();
        assert_eq!(
            snapshot.accounts,
            vec![AuthorityBootAccount {
                org: "org".to_string(),
                account: "account".to_string(),
                conflict_at_version: None,
                severity: AuthoritySeverity::Member,
                generation: 11,
            }]
        );
        assert_eq!(snapshot.devices.len(), 1);
        assert_eq!(snapshot.devices[0].generation, 13);
        assert_eq!(snapshot.local_orgs.len(), 1);
        assert_eq!(snapshot.local_orgs[0].generation, 17);
        assert!(snapshot
            .org_floors
            .contains(&("org".to_string(), account.authority_version_floor.max(9))));
        assert_eq!(snapshot.regressions, vec![regression]);
        assert_eq!(snapshot.legacy_unattributed_fence, Some(102));

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn authority_boot_snapshot_rejects_each_invalid_runtime_key_with_positive_control() {
        let (dir, store) = authority_store("authority-boot-invalid-keys");
        assert_eq!(
            store.authority_boot_snapshot().unwrap(),
            AuthorityBootSnapshot {
                accounts: Vec::new(),
                devices: Vec::new(),
                local_orgs: Vec::new(),
                org_floors: Vec::new(),
                regressions: Vec::new(),
                legacy_unattributed_fence: None,
            }
        );
        let clean_authority = crate::runtime::AuthorityDomains::reconstruct(&store);
        assert_eq!(
            clean_authority.boot_status(),
            crate::runtime::AuthorityBootStatus::Ready
        );
        let cases = [
            (
                "INSERT INTO account_standing
                    (org, account, membership_epoch, authority_version, authority_version_floor,
                     severity, generation, fenced_at_ms, retain_until_ms)
                 VALUES ('', 'account', 0, 0, 0, 'suspended', 0, 1, 2)",
                "DELETE FROM account_standing",
                "account_standing.org",
            ),
            (
                "INSERT INTO account_standing
                    (org, account, membership_epoch, authority_version, authority_version_floor,
                     severity, generation, fenced_at_ms, retain_until_ms)
                 VALUES ('org', '', 0, 0, 0, 'suspended', 0, 1, 2)",
                "DELETE FROM account_standing",
                "account_standing.account",
            ),
            (
                "INSERT INTO device_binding
                    (peer_static, account, device_epoch, generation, last_seen_ms, retain_until_ms)
                 VALUES ('', 'account', 0, 0, 0, 1)",
                "DELETE FROM device_binding",
                "device_binding.peer_static",
            ),
            (
                "INSERT INTO device_binding
                    (peer_static, account, device_epoch, generation, last_seen_ms, retain_until_ms)
                 VALUES ('peer', '', 0, 0, 0, 1)",
                "DELETE FROM device_binding",
                "device_binding.account",
            ),
            (
                "INSERT INTO local_org_authority
                    (org, membership_epoch, authority_version, authority_version_floor,
                     severity, generation, fenced_at_ms)
                 VALUES ('', 0, 0, 0, 'suspended', 0, 1)",
                "DELETE FROM local_org_authority",
                "local_org_authority.org",
            ),
            (
                "INSERT INTO org_authority_floor (org, max_floor) VALUES ('', 0)",
                "DELETE FROM org_authority_floor",
                "org_authority_floor.org",
            ),
            (
                "INSERT INTO org_authority_regression
                    (org, observed_version, required_floor, latched_at_ms)
                 VALUES ('', 0, 1, 1)",
                "DELETE FROM org_authority_regression",
                "org_authority_regression.org",
            ),
        ];
        for (insert, delete, field) in cases {
            store
                .store
                .with_conn(|conn| {
                    conn.execute(insert, [])?;
                    Ok(())
                })
                .unwrap();
            let error = store
                .authority_boot_snapshot()
                .expect_err("an invalid authority key must fail boot reconstruction");
            assert!(
                error.to_string().contains(field),
                "wrong invalid-key error for {field}: {error}"
            );
            let authority = crate::runtime::AuthorityDomains::reconstruct(&store);
            assert!(matches!(
                authority.boot_status(),
                crate::runtime::AuthorityBootStatus::Failed(_)
            ));
            assert!(authority.snapshot("org", "account", "peer").is_none());
            store
                .store
                .with_conn(|conn| {
                    conn.execute(delete, [])?;
                    Ok(())
                })
                .unwrap();
        }

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }


    #[cfg(test)]
    #[test]
    fn ledger_lookup_capped_omits_over_cap_blob_and_preserves_in_cap_bytes() {
        let dir = temp_dir("ledger-lookup-capped");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = EffectRef {
            incarnation: "11111111-1111-4111-8111-111111111111".to_string(),
            seq: 1,
        };
        let body = (0..4096)
            .map(|offset| ((offset * 17) % 251) as u8)
            .collect::<Vec<_>>();

        store
            .ledger_admit_typed(
                "peer-capped",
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
            .ledger_record("peer-capped", &effect, "response", &body, false, 0)
            .unwrap();

        assert_eq!(
            store
                .ledger_lookup_capped("peer-capped", &effect, 1)
                .unwrap(),
            CappedLedgerAnswer::Recorded {
                kind: "response".to_string(),
                body: CappedLedgerBody::Omitted { body_len: 4096 },
            },
            "an over-cap lookup must return only metadata, never the outcome bytes"
        );
        assert_eq!(
            store
                .ledger_lookup_capped("peer-capped", &effect, 8192)
                .unwrap(),
            CappedLedgerAnswer::Recorded {
                kind: "response".to_string(),
                body: CappedLedgerBody::Present(body.clone()),
            },
            "an in-cap lookup must preserve every outcome byte"
        );
        assert_eq!(
            store.ledger_lookup("peer-capped", &effect).unwrap(),
            LedgerAnswer::Recorded {
                binary: false,
                kind: "response".to_string(),
                body,
            },
            "the capped and uncapped lookups must agree when the body is in cap"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// An origin may carry the same confirmations on every call. Once they are
    /// stored, repeating them must cost no write and no commit, while a frame
    /// that does extend the stored ranges still commits once.
    #[cfg(test)]
    #[test]
    fn repeated_unchanged_confirmations_make_no_commit() {
        let dir = temp_dir("ledger-confirmed-unchanged");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "peer-confirmed-unchanged";
        let incarnation = "11111111-1111-4111-8111-111111111111";
        for seq in 1..=4 {
            let effect = EffectRef {
                incarnation: incarnation.into(),
                seq,
            };
            store
                .ledger_admit_typed(
                    peer,
                    &effect,
                    4096,
                    fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                    fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                    0,
                    None,
                    &mut || true,
                )
                .unwrap();
            store
                .ledger_record(peer, &effect, "response", b"ok", false, 0)
                .unwrap();
        }
        let range = |to| {
            [fed_core::frame::ConfirmedRange {
                incarnation: incarnation.into(),
                from: 1,
                to,
            }]
        };
        store.ledger_apply_confirmed_ranges(peer, &range(3)).unwrap();
        let commits = store.count_writer_commits();
        for _ in 0..5 {
            store.ledger_apply_confirmed_ranges(peer, &range(3)).unwrap();
        }
        assert_eq!(
            commits.load(Ordering::SeqCst),
            0,
            "an unchanged confirmation must not commit"
        );
        store.ledger_apply_confirmed_ranges(peer, &range(4)).unwrap();
        assert_eq!(
            commits.load(Ordering::SeqCst),
            1,
            "a confirmation that extends the stored ranges commits once"
        );
        store.ledger_prune_due(peer, 100, 100).unwrap();
        for seq in 1..=4 {
            let effect = EffectRef {
                incarnation: incarnation.into(),
                seq,
            };
            assert_eq!(
                store.ledger_lookup_capped(peer, &effect, 4096).unwrap(),
                CappedLedgerAnswer::Confirmed,
                "seq {seq} must stay confirmed"
            );
        }
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn capped_lookup_keeps_range_pruned_rows_confirmed_and_orphans_incomplete() {
        let dir = temp_dir("ledger-capped-confirmed");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "peer-capped-confirmed";
        let incarnation = "11111111-1111-4111-8111-111111111111";
        let orphan = EffectRef {
            incarnation: incarnation.into(),
            seq: 5,
        };
        let recorded = EffectRef {
            incarnation: incarnation.into(),
            seq: 7,
        };
        store
            .ledger_admit_typed(
                peer,
                &orphan,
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
            .ledger_admit_typed(
                peer,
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
            .ledger_record(peer, &recorded, "response", b"ok", false, 0)
            .unwrap();
        store
            .ledger_apply_confirmed_ranges(
                peer,
                &[fed_core::frame::ConfirmedRange {
                    incarnation: incarnation.into(),
                    from: 5,
                    to: 7,
                }],
            )
            .unwrap();
        assert_eq!(
            store.ledger_lookup_capped(peer, &recorded, 4096).unwrap(),
            CappedLedgerAnswer::Recorded {
                kind: "response".into(),
                body: CappedLedgerBody::Present(b"ok".to_vec()),
            }
        );
        store.ledger_prune_due(peer, 100, 100).unwrap();
        assert_eq!(
            store.ledger_lookup_capped(peer, &recorded, 4096).unwrap(),
            CappedLedgerAnswer::Confirmed
        );
        assert_eq!(
            store.ledger_lookup_capped(peer, &orphan, 4096).unwrap(),
            CappedLedgerAnswer::NotFound {
                ledger_complete: false,
            }
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn commit_failure_rolls_back_and_leaves_connection_in_autocommit() {
        let dir = temp_dir("ledger-commit-rollback");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute_batch(
                    "CREATE TABLE tx_parent (id INTEGER PRIMARY KEY);
                     CREATE TABLE tx_child (
                         parent_id INTEGER NOT NULL,
                         FOREIGN KEY (parent_id) REFERENCES tx_parent(id)
                             DEFERRABLE INITIALLY DEFERRED
                     );",
                )
            })
            .unwrap();

        let commit = with_write_transaction(&store, |transaction| {
            transaction.execute("INSERT INTO tx_child (parent_id) VALUES (1)", [])?;
            Ok(())
        });
        assert!(
            commit.is_err(),
            "deferred foreign-key failure must reject commit"
        );
        assert!(store
            .store
            .with_conn(|conn| Ok(conn.is_autocommit()))
            .unwrap());
        // A watermark is recorded only for an incarnation with ledger state,
        // so give it some; the write after the failed commit is what matters.
        store
            .ledger_meta_set(
                "peer-a",
                "11111111-1111-4111-8111-111111111111",
                &crate::store::LedgerMeta::default(),
            )
            .unwrap();
        assert_eq!(
            store
                .ledger_note_confirmed_watermark(
                    "peer-a",
                    &EffectRef {
                        incarnation: "11111111-1111-4111-8111-111111111111".to_string(),
                        seq: 1,
                    },
                )
                .unwrap(),
            Some(1),
            "the next ledger transaction must begin and commit normally"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn admitted_rows_reopen_as_orphans_and_lookup_is_incomplete() {
        let dir = temp_dir("ledger-orphan");
        let desc = descriptor(&dir);
        let effect = EffectRef {
            incarnation: "11111111-1111-4111-8111-111111111111".to_string(),
            seq: 7,
        };

        {
            let store = FedStore::open(&desc).unwrap();
            store
                .ledger_admit_typed(
                    "peer-a",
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
        }

        let store = FedStore::open(&desc).unwrap();
        assert_eq!(
            store.ledger_orphans("peer-a", &effect.incarnation).unwrap(),
            BTreeSet::from([7])
        );
        assert_eq!(
            store.ledger_lookup("peer-a", &effect).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false,
            }
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn ledger_writes_stamp_post_accrual_reachable_time() {
        let dir = temp_dir("ledger-reachable-stamps");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-stamps";
        let effect = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 1,
        };
        store
            .ledger_meta_set(
                peer_fp,
                &effect.incarnation,
                &LedgerMeta {
                    reachable_time_ms: 10,
                    ..LedgerMeta::default()
                },
            )
            .unwrap();

        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                7,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        let admitted_stamp = store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT admitted_reachable_ms FROM dedup_ledger
                     WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                    rusqlite::params![peer_fp, effect.incarnation, effect.seq as i64],
                    |row| row.get::<_, i64>(0).map(|value| value as u64),
                )
            })
            .unwrap();
        assert_eq!(admitted_stamp, 17);
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            17
        );

        store
            .ledger_record(peer_fp, &effect, "response", b"ok", false, 5)
            .unwrap();
        let (admitted_stamp, recorded_stamp) = store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT admitted_reachable_ms, recorded_reachable_ms FROM dedup_ledger
                     WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                    rusqlite::params![peer_fp, effect.incarnation, effect.seq as i64],
                    |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as u64)),
                )
            })
            .unwrap();
        assert_eq!((admitted_stamp, recorded_stamp), (17, 22));
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            22
        );

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn ledger_admit_accrues_reachable_time_for_incarnations_with_rows() {
        let dir = temp_dir("ledger-all-incarnations-accrual");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-incarnations";
        let inc_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let inc_b = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        store
            .ledger_meta_set(
                peer_fp,
                inc_a,
                &LedgerMeta {
                    reachable_time_ms: 11,
                    ..LedgerMeta::default()
                },
            )
            .unwrap();
        store
            .ledger_meta_set(
                peer_fp,
                inc_b,
                &LedgerMeta {
                    reachable_time_ms: 23,
                    ..LedgerMeta::default()
                },
            )
            .unwrap();

        // Incarnation A has an outcome whose retention clock is still needed.
        let earlier = EffectRef { incarnation: inc_a.into(), seq: 1024 };
        let result = store
            .ledger_admit_typed(peer_fp, &earlier, 32, 4, 1024, 0, None, &mut || true)
            .unwrap();
        assert_eq!(result.decision, LedgerAdmitDecision::Admit);

        store
            .ledger_admit_typed(
                peer_fp,
                &EffectRef {
                    incarnation: inc_b.to_string(),
                    seq: 1,
                },
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                7,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();

        // This assertion fails if admission accrues time only for the effect's incarnation.
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, inc_a)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            18
        );
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, inc_b)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            30
        );

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn finished_incarnation_cleanup_keeps_replay_fences_and_unfinished_rows() {
        let dir = temp_dir("finished-ledger-incarnation");
        let store = FedStore::open_for_serving(&descriptor(&dir)).unwrap();
        let peer = "peer";
        let finished = EffectRef { incarnation: "earlier".into(), seq: 2048 };
        let unfinished = EffectRef { incarnation: "later".into(), seq: 4096 };
        for effect in [&finished, &unfinished] {
            store.ledger_note_incarnation_generation(peer, &effect.incarnation, 1)
                .unwrap();
            // A new namespace can start in a later reservation block.
            let result = store
                .ledger_admit_typed(peer, effect, 32, 4, 1024, 0, None, &mut || true)
                .unwrap();
            assert_eq!(result.decision, LedgerAdmitDecision::Admit);
        }
        store.ledger_record(peer, &finished, "response", b"old outcome", false, 0).unwrap();
        store.ledger_apply_confirmed_ranges(peer, &[fed_core::frame::ConfirmedRange {
            incarnation: finished.incarnation.clone(), from: finished.seq, to: finished.seq,
        }]).unwrap();
        let confirm = |effect: &EffectRef, seq| {
            store.ledger_note_confirmed_watermark(peer, &EffectRef { seq, ..effect.clone() }).unwrap()
        };
        assert_eq!(confirm(&unfinished, 4000), Some(4000));
        assert_eq!(confirm(&finished, 2048), Some(2048));
        assert_eq!(confirm(&finished, 1024), Some(2048));
        assert_eq!(confirm(&unfinished, 3000), Some(4000));
        store.poison_peer_epoch(peer, "old-serving-epoch", "fixture regression").unwrap();

        store.ledger_prune_due(peer, 10, 5).unwrap();
        assert_eq!(store.ledger_lookup(peer, &finished).unwrap(), LedgerAnswer::Expired);
        assert_eq!(
            store.ledger_lookup(peer, &unfinished).unwrap(),
            LedgerAnswer::NotFound { ledger_complete: false },
        );
        let usage = store.ledger_usage(peer).unwrap();
        assert_eq!((usage.row_count, usage.reserved_bytes, usage.settled_bytes), (1, 32, 0));
        let meta = |effect: &EffectRef| store.ledger_meta_get(peer, &effect.incarnation).unwrap().unwrap();
        let finished_meta = meta(&finished);
        assert_eq!(finished_meta.high_water_seq, Some(2048));
        assert_eq!(finished_meta.expired_floor_seq, Some(2048));
        assert_eq!(finished_meta.reachable_time_ms, 0);
        let unfinished_meta = meta(&unfinished);
        assert_eq!(unfinished_meta.confirmed_watermark_seq, Some(4000));
        assert_eq!(unfinished_meta.reachable_time_ms, 10);
        assert!(store.is_peer_epoch_poisoned(peer, "old-serving-epoch"));
        store.store.with_read(|conn| {
            assert_eq!(ledger_incarnation_generations(conn, peer)?.len(), 2);
            let ranges = conn.query_row(
                "SELECT count(*) FROM ledger_confirmed_ranges WHERE peer_fp = ?1",
                [peer], |row| row.get::<_, i64>(0),
            )?;
            assert_eq!(ranges, 0, "the floor supersedes the old confirmation range");
            Ok(())
        }).unwrap();
        store.ledger_accrue_reachable_time(peer, 5).unwrap();
        assert_eq!(meta(&finished).reachable_time_ms, 0);
        assert_eq!(meta(&unfinished).reachable_time_ms, 15);
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn ledger_admit_folds_same_incarnation_watermark_without_clobbering_metadata() {
        let dir = temp_dir("ledger-admit-watermark-merge");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-admit-watermark";
        let effect = EffectRef {
            incarnation: "cccccccc-cccc-4ccc-8ccc-cccccccccccc".to_string(),
            seq: 11,
        };
        let watermark = EffectRef {
            incarnation: effect.incarnation.clone(),
            seq: 7,
        };
        store
            .ledger_meta_set(
                peer_fp,
                &effect.incarnation,
                &LedgerMeta {
                    expired_floor_seq: Some(2),
                    reachable_time_ms: 4,
                    ..LedgerMeta::default()
                },
            )
            .unwrap();

        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                6,
                Some(&watermark),
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();

        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap(),
            LedgerMeta {
                high_water_seq: Some(11),
                expired_floor_seq: Some(2),
                confirmed_watermark_seq: Some(7),
                reachable_time_ms: 10,
            },
            "admission accrual and the folded watermark must survive one metadata write"
        );

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn ledger_admit_ignores_a_regressed_confirmed_watermark() {
        let dir = temp_dir("ledger-admit-watermark-regression");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-admit-regression";
        let effect = EffectRef {
            incarnation: "dddddddd-dddd-4ddd-8ddd-dddddddddddd".to_string(),
            seq: 12,
        };
        let regressed = EffectRef {
            incarnation: effect.incarnation.clone(),
            seq: 5,
        };
        store
            .ledger_meta_set(
                peer_fp,
                &effect.incarnation,
                &LedgerMeta {
                    confirmed_watermark_seq: Some(9),
                    reachable_time_ms: 3,
                    ..LedgerMeta::default()
                },
            )
            .unwrap();

        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                2,
                Some(&regressed),
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();

        let meta = store
            .ledger_meta_get(peer_fp, &effect.incarnation)
            .unwrap()
            .unwrap();
        assert_eq!(meta.confirmed_watermark_seq, Some(9));
        assert_eq!(meta.high_water_seq, Some(12));
        assert_eq!(meta.reachable_time_ms, 5);

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn admit_reachability_and_row_write_share_one_transaction() {
        let dir = temp_dir("ledger-admit-transaction");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-transaction";
        let effect = EffectRef {
            incarnation: "cccccccc-cccc-4ccc-8ccc-cccccccccccc".to_string(),
            seq: 1,
        };
        store
            .ledger_meta_set(
                peer_fp,
                &effect.incarnation,
                &LedgerMeta {
                    reachable_time_ms: 4,
                    ..LedgerMeta::default()
                },
            )
            .unwrap();
        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                6,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();

        // Admission writes the reachable-time accrual and the admitted row in one
        // transaction. A re-sent seq 1 can't test that: admission refuses a
        // duplicate before it accrues anything. So admit a fresh seq 2 and fail
        // the commit; both the accrual and the row must roll back.
        store.fault_hooks().arm(FaultPoint::BeforeLedgerCommit);
        let second = EffectRef {
            seq: 2,
            ..effect.clone()
        };
        assert!(store
            .ledger_admit_typed(
                peer_fp,
                &second,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                9,
                None,
                &mut || true
            )
            .is_err());
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .high_water_seq,
            Some(1)
        );
        assert!(matches!(
            store.ledger_lookup(peer_fp, &second).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true
            }
        ));
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            10
        );

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn watermark_pruning_advances_the_floor_and_regressions_are_ignored_per_incarnation() {
        let dir = temp_dir("ledger-watermark");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let inc_a = "11111111-1111-4111-8111-111111111111";
        let inc_b = "22222222-2222-4222-8222-222222222222";
        let a1 = EffectRef {
            incarnation: inc_a.to_string(),
            seq: 1,
        };

        store
            .ledger_admit_typed(
                "peer-a",
                &a1,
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
            .ledger_record("peer-a", &a1, "response", b"ok", false, 0)
            .unwrap();
        store
            .ledger_note_confirmed_watermark("peer-a", &a1)
            .unwrap();
        assert_eq!(store.ledger_prune("peer-a", inc_a, 1, 0).unwrap(), Some(1));
        assert_eq!(
            store.ledger_lookup("peer-a", &a1).unwrap(),
            LedgerAnswer::Expired
        );
        let meta_a = store.ledger_meta_get("peer-a", inc_a).unwrap().unwrap();
        assert_eq!(meta_a.expired_floor_seq, Some(1));
        assert_eq!(meta_a.confirmed_watermark_seq, Some(1));

        store
            .ledger_note_confirmed_watermark(
                "peer-a",
                &EffectRef {
                    incarnation: inc_a.to_string(),
                    seq: 0,
                },
            )
            .unwrap();
        assert_eq!(
            store
                .ledger_meta_get("peer-a", inc_a)
                .unwrap()
                .unwrap()
                .confirmed_watermark_seq,
            Some(1),
            "regressed watermark must be ignored"
        );

        let b7 = EffectRef {
            incarnation: inc_b.to_string(),
            seq: 7,
        };
        // A watermark only bounds pruning of rows this server holds, so the
        // second incarnation needs an admitted row before its watermark lands.
        store
            .ledger_admit_typed(
                "peer-a",
                &b7,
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
            .ledger_note_confirmed_watermark("peer-a", &b7)
            .unwrap();
        let meta_b = store.ledger_meta_get("peer-a", inc_b).unwrap().unwrap();
        assert_eq!(meta_b.confirmed_watermark_seq, Some(7));
        assert_eq!(meta_b.expired_floor_seq, None);
        assert_eq!(
            store.ledger_meta_for_peer("peer-a").unwrap().len(),
            2,
            "each origin incarnation tracks its own watermark state"
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A confirmed watermark only bounds the pruning of rows this server
    /// holds. One that names an incarnation with no ledger state must write
    /// nothing: otherwise a paired peer adds a never-deleted `ledger_meta` row
    /// for every fresh incarnation it names, on keepalives and calls alike.
    #[cfg(test)]
    #[test]
    fn a_watermark_for_an_incarnation_with_no_ledger_state_writes_nothing() {
        let dir = temp_dir("ledger-watermark-unknown-incarnation");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-unknown-incarnations";
        let unknown = |seq| EffectRef {
            incarnation: uuid::Uuid::new_v4().to_string(),
            seq,
        };
        for seq in 1..=50 {
            assert_eq!(
                store
                    .ledger_note_confirmed_watermark(peer_fp, &unknown(seq))
                    .unwrap(),
                None
            );
        }
        assert!(
            store.ledger_meta_for_peer(peer_fp).unwrap().is_empty(),
            "watermarks for incarnations with no rows must not create ledger state"
        );

        // An admission whose watermark names another, unknown incarnation
        // creates state for its own incarnation only.
        let known = EffectRef {
            incarnation: "44444444-4444-4444-8444-444444444444".to_string(),
            seq: 1,
        };
        let other = unknown(9);
        store
            .ledger_admit_typed(
                peer_fp,
                &known,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                Some(&other),
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        let metas = store.ledger_meta_for_peer(peer_fp).unwrap();
        assert_eq!(
            metas
                .iter()
                .map(|meta| meta.incarnation.as_str())
                .collect::<Vec<_>>(),
            vec![known.incarnation.as_str()]
        );

        // The incarnation that has rows still records its watermark.
        assert_eq!(
            store
                .ledger_note_confirmed_watermark(peer_fp, &known)
                .unwrap(),
            Some(1)
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn rdv_candidates_and_tombstones_survive_reopen() {
        let dir = temp_dir("rdv-overlay");
        let desc = descriptor(&dir);
        let peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let candidate = Candidate {
            kind: fed_core::rdv::CandidateKind::Public,
            provenance: fed_core::rdv::CandidateProvenance::Observed,
            addr: Some("8.8.8.8:7841".to_string()),
            generation: fed_core::rdv::DecimalString::new("1").unwrap(),
            observed_at_ms: fed_core::rdv::DecimalString::new("1000").unwrap(),
            expires_at_ms: fed_core::rdv::DecimalString::new("2000").unwrap(),
        };
        let tombstone = LocalTombstoneRecord {
            x25519_pubkey_hex: peer.to_hex(),
            enrollment_id: "enroll-a".to_string(),
            generation: fed_core::rdv::DecimalString::new("7").unwrap(),
            supersession_generation: None,
            issued_at_ms: fed_core::rdv::DecimalString::new("3000").unwrap(),
        };

        {
            let store = FedStore::open(&desc).unwrap();
            store
                .rdv_upsert_candidates(peer, std::slice::from_ref(&candidate))
                .unwrap();
            store.rdv_append_tombstone(&tombstone).unwrap();
        }

        let store = FedStore::open(&desc).unwrap();
        assert_eq!(store.rdv_candidates(peer).unwrap(), vec![candidate]);
        assert_eq!(store.rdv_tombstone_for(peer).unwrap(), Some(tombstone));
        assert!(store.rdv_is_tombstoned(peer).unwrap());
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    fn supersession_tombstone(
        peer: PublicKey,
        revoke_generation: u64,
        supersession_generation: Option<u64>,
        enrollment_id: &str,
    ) -> LocalTombstoneRecord {
        LocalTombstoneRecord {
            x25519_pubkey_hex: peer.to_hex(),
            enrollment_id: enrollment_id.to_string(),
            generation: fed_core::rdv::DecimalString::from(revoke_generation),
            supersession_generation: supersession_generation
                .map(fed_core::rdv::DecimalString::from),
            issued_at_ms: fed_core::rdv::DecimalString::from(1_000),
        }
    }
    /// Serve `peer_fp` three recorded mutating effects under `incarnation`.
    #[cfg(test)]
    fn serve_three_effects(store: &FedStore, peer_fp: &str, incarnation: &str) {
        for seq in 1..=3 {
            let effect = EffectRef {
                incarnation: incarnation.to_string(),
                seq,
            };
            store
                .ledger_admit_typed(
                    peer_fp,
                    &effect,
                    4096,
                    fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                    fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                    0,
                    None,
                    &mut || true,
                )
                .map(|result| {
                    assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit)
                })
                .unwrap();
            store
                .ledger_record(peer_fp, &effect, "response", b"done", false, 0)
                .unwrap();
        }
        assert_eq!(store.ledger_usage(peer_fp).unwrap().row_count, 3);
    }
    /// A removed peer's serving ledger is gone, its usage is zero, and its
    /// metadata stays with the expired floor raised to the high-water mark, so
    /// a re-paired key replaying an old effect id is told the outcome expired,
    /// never that the effect was not sent.
    #[cfg(test)]
    fn assert_serving_ledger_retired(store: &FedStore, peer_fp: &str, incarnation: &str) {
        let rows: i64 = store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM dedup_ledger WHERE peer_fp = ?1",
                    [peer_fp],
                    |row| row.get(0),
                )
            })
            .unwrap();
        assert_eq!(rows, 0, "a removed peer's ledger rows and bodies must go");
        assert_eq!(store.ledger_usage(peer_fp).unwrap(), LedgerUsage::default());
        let meta = store
            .ledger_meta_get(peer_fp, incarnation)
            .unwrap()
            .expect("the ledger metadata is kept");
        assert_eq!(meta.high_water_seq, Some(3));
        assert_eq!(meta.expired_floor_seq, Some(3));

        let old = EffectRef {
            incarnation: incarnation.to_string(),
            seq: 2,
        };
        assert_eq!(
            store.ledger_lookup(peer_fp, &old).unwrap(),
            LedgerAnswer::Expired
        );
        let replay = store
            .ledger_admit_typed(
                peer_fp,
                &old,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .unwrap();
        assert_eq!(
            replay.decision,
            crate::store::LedgerAdmitDecision::Expired,
            "a replayed old effect id must be refused as expired, never run again"
        );
    }
    #[cfg(test)]
    #[test]
    fn retiring_a_peer_drops_its_serving_ledger_and_expires_its_effects() {
        let dir = temp_dir("ledger-retirement-cleanup");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let entry = store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        let incarnation = "55555555-5555-4555-8555-555555555555";
        serve_three_effects(&store, &peer.fingerprint(), incarnation);

        assert_eq!(
            rdv_cli_retire_roster_entry(
                &dir.join("store.db"),
                &peer.to_hex(),
                entry.roster_version,
                false
            )
            .unwrap(),
            RosterRetirementOutcome::Retired
        );
        assert_serving_ledger_retired(&store, &peer.fingerprint(), incarnation);
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn a_durable_tombstone_drops_the_serving_ledger_and_expires_its_effects() {
        let dir = temp_dir("ledger-tombstone-cleanup");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let incarnation = "66666666-6666-4666-8666-666666666666";
        serve_three_effects(&store, &peer.fingerprint(), incarnation);

        assert_eq!(
            store
                .rdv_append_tombstone_classified(&supersession_tombstone(
                    peer,
                    1,
                    None,
                    "enrollment"
                ))
                .unwrap(),
            TombstoneAppend::Stored
        );
        assert_serving_ledger_retired(&store, &peer.fingerprint(), incarnation);
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    /// Admit one ledgered effect for a real, paired `peer` and leave it
    /// running (state `admitted`).
    #[cfg(test)]
    fn admit_running(
        store: &FedStore,
        peer: PublicKey,
        effect: &EffectRef,
    ) -> crate::store::LedgerAdmitDecision {
        store
            .ledger_admit_claim(
                peer,
                &peer.fingerprint(),
                effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
                None,
            )
            .unwrap()
            .decision
    }
    #[cfg(test)]
    fn ledger_rows(store: &FedStore, peer_fp: &str) -> Vec<(u64, String)> {
        store
            .store
            .with_conn(|conn| {
                let mut rows = conn.prepare(
                    "SELECT seq, state FROM dedup_ledger WHERE peer_fp = ?1 ORDER BY seq",
                )?;
                let rows = rows
                    .query_map([peer_fp], |row| Ok((row.get::<_, i64>(0)? as u64, row.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>();
                rows
            })
            .unwrap()
    }
    /// A tombstone that is already superseded by the key's re-enrollment is
    /// only history. Storing it must not wipe the serving ledger of the device
    /// that was paired again.
    #[cfg(test)]
    #[test]
    fn a_superseded_tombstone_keeps_the_serving_ledger() {
        let dir = temp_dir("ledger-superseded-tombstone");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        store
            .rdv_apply_authoritative_registry_snapshot(
                &[(peer, &[], Some(5), Some("enrollment-new"), false)],
                1,
            )
            .unwrap();
        let effect = EffectRef {
            incarnation: "77777777-7777-4777-8777-777777777777".to_string(),
            seq: 1,
        };
        assert_eq!(
            admit_running(&store, peer, &effect),
            crate::store::LedgerAdmitDecision::Admit
        );

        store
            .rdv_append_tombstone_classified(&supersession_tombstone(
                peer,
                1,
                Some(3),
                "enrollment-old",
            ))
            .unwrap();
        assert!(
            !store.rdv_is_tombstoned(peer).unwrap(),
            "the re-enrollment supersedes the older tombstone"
        );
        assert_eq!(
            ledger_rows(&store, &peer.fingerprint()),
            vec![(1, "admitted".to_string())],
            "superseded history must not retire the ledger"
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    /// Retirement leaves running dispatches alone. When one settles, its
    /// outcome and audit rows commit as usual and the row goes in the same
    /// commit; a new effect from the removed device is refused before it runs.
    #[cfg(test)]
    #[test]
    fn retirement_settles_running_effects_and_refuses_new_ones() {
        let dir = temp_dir("ledger-retire-running");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let fp = peer.fingerprint();
        let entry = store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        let effect = |seq| EffectRef {
            incarnation: "88888888-8888-4888-8888-888888888888".to_string(),
            seq,
        };
        assert_eq!(
            admit_running(&store, peer, &effect(1)),
            crate::store::LedgerAdmitDecision::Admit
        );

        assert_eq!(
            rdv_cli_retire_roster_entry(
                &dir.join("store.db"),
                &peer.to_hex(),
                entry.roster_version,
                false
            )
            .unwrap(),
            RosterRetirementOutcome::Retired
        );
        assert_eq!(
            ledger_rows(&store, &fp),
            vec![(1, "admitted".to_string())],
            "a running dispatch keeps its row until it settles"
        );
        assert_eq!(store.ledger_usage(&fp).unwrap().row_count, 1);

        assert_eq!(
            admit_running(&store, peer, &effect(2)),
            crate::store::LedgerAdmitDecision::PeerRemoved,
            "a removed device's new effect is refused before it runs"
        );

        let audit_before = store.audit_len().unwrap();
        let settled = AuditEvent {
            ts_unix_ms: 1,
            peer_fingerprint: fp.clone(),
            incarnation: effect(1).incarnation,
            seq: 1,
            module: "m".into(),
            tool: "t".into(),
            decision: "allowed".into(),
            outcome: Some("ok".into()),
            duration_ms: None,
            detail: None,
        };
        store
            .ledger_record_audited(peer, &fp, &effect(1), "response", b"done", false, 0, &[settled])
            .unwrap();
        assert_eq!(store.audit_len().unwrap(), audit_before + 1, "the audit row commits");
        assert!(ledger_rows(&store, &fp).is_empty(), "the settled row goes");
        assert_eq!(store.ledger_usage(&fp).unwrap(), LedgerUsage::default());
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[test]
    fn retirement_before_repair_expires_a_late_result_but_not_the_new_call() {
        use crate::store::LedgerAdmitDecision::*;
        let dir = temp_dir("ledger-retire-repair-running");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let fp = peer.fingerprint();
        let pair = || store.roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0)).unwrap();
        let entry = pair();
        let effect = |seq| EffectRef {
            incarnation: "88888888-8888-4888-8888-888888888888".to_string(),
            seq,
        };
        assert_eq!(admit_running(&store, peer, &effect(1)), Admit);
        assert_eq!(rdv_cli_retire_roster_entry(&dir.join("store.db"), &peer.to_hex(), entry.roster_version, false).unwrap(), RosterRetirementOutcome::Retired);
        pair();
        assert_eq!(admit_running(&store, peer, &effect(2)), Admit);
        assert_eq!(admit_running(&store, peer, &effect(1)), Expired);
        let before = store.audit_len().unwrap();
        let audit = AuditEvent {
            ts_unix_ms: 1, peer_fingerprint: fp.clone(), incarnation: effect(1).incarnation,
            seq: 1, module: "m".into(), tool: "t".into(), decision: "settled".into(),
            outcome: Some("ok".into()), duration_ms: None, detail: None,
        };
        store.ledger_record_audited(peer, &fp, &effect(1), "response", b"old", false, 0, &[audit]).unwrap();
        assert_eq!(admit_running(&store, peer, &effect(1)), Expired);
        assert_eq!(store.audit_len().unwrap(), before + 1);
        assert_eq!(ledger_rows(&store, &fp), vec![(2, "admitted".into())]);
        assert_eq!(store.ledger_usage(&fp).unwrap().row_count, 1);
        store.ledger_record_audited(peer, &fp, &effect(2), "response", b"new", false, 0, &[]).unwrap();
        assert!(matches!(admit_running(&store, peer, &effect(2)), ReplayRecorded { body, .. } if body == b"new"));
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A device with only its configuration row (paired, never verified on
    /// the roster) is still paired, so ledger admission accepts it; a
    /// tombstoned key is refused.
    #[cfg(test)]
    #[test]
    fn ledger_admission_reads_the_removal_facts() {
        let dir = temp_dir("ledger-admission-removal-facts");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let configured = DeviceKeypair::generate().unwrap().public();
        device_configuration_cli_write(&dir.join("store.db"), |state| {
            state.devices.push(PairedDevice {
                public_key: configured,
                name: "Configured".into(),
                address: None,
                bind_session: "fed-peer-configured".into(),
                permission_group: None,
            });
            Ok(())
        })
        .unwrap();
        let effect = EffectRef {
            incarnation: "99999999-9999-4999-8999-999999999999".to_string(),
            seq: 1,
        };
        assert_eq!(
            admit_running(&store, configured, &effect),
            crate::store::LedgerAdmitDecision::Admit
        );

        let tombstoned = DeviceKeypair::generate().unwrap().public();
        store
            .roster_commit(tombstoned, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        store
            .rdv_append_tombstone_classified(&supersession_tombstone(tombstoned, 1, None, "e"))
            .unwrap();
        assert_eq!(
            admit_running(&store, tombstoned, &effect),
            crate::store::LedgerAdmitDecision::PeerRemoved
        );
        let unknown = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            admit_running(&store, unknown, &effect),
            crate::store::LedgerAdmitDecision::PeerRemoved
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn v21_migration_backfills_validated_tombstone_summaries_with_parity() {
        let dir = temp_dir("rdv-tombstone-summary-migration");
        let desc = descriptor(&dir);
        let empty = DeviceKeypair::generate().unwrap().public();
        let single = DeviceKeypair::generate().unwrap().public();
        let multiple = DeviceKeypair::generate().unwrap().public();
        let legacy_peer = DeviceKeypair::generate().unwrap().public();
        let tie = DeviceKeypair::generate().unwrap().public();
        let malformed = DeviceKeypair::generate().unwrap().public();

        let legacy = open_sqlite(&desc).unwrap();
        legacy.migrate("fed", &MIGRATIONS[..19]).unwrap();
        legacy
            .with_conn(|conn| {
                let insert = |record: &LocalTombstoneRecord| -> rusqlite::Result<()> {
                    conn.execute(
                        "INSERT INTO rdv_tombstones
                         (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
                          record_json, created_ms, supersession_generation)
                         VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
                        rusqlite::params![
                            record.x25519_pubkey_hex,
                            record.enrollment_id,
                            record.generation.as_str(),
                            record.issued_at_ms.as_str(),
                            serde_json::to_string(record).unwrap(),
                            record
                                .supersession_generation
                                .as_ref()
                                .map(DecimalString::as_str),
                        ],
                    )?;
                    Ok(())
                };
                insert(&supersession_tombstone(single, 1, Some(3), "single"))?;
                insert(&supersession_tombstone(multiple, 1, Some(4), "multiple"))?;
                insert(&supersession_tombstone(multiple, 2, Some(9), "multiple"))?;
                insert(&supersession_tombstone(legacy_peer, 1, None, "legacy"))?;
                insert(&supersession_tombstone(tie, 1, Some(9), "tie-first"))?;
                insert(&supersession_tombstone(tie, 2, Some(9), "tie-second"))?;
                conn.execute(
                    "INSERT INTO rdv_tombstones
                     (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
                      record_json, created_ms, supersession_generation)
                     VALUES (?1, 'bad', '1', '1', 'not-json', 0, '7')",
                    rusqlite::params![malformed.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        legacy.migrate("fed", &MIGRATIONS[..20]).unwrap();
        legacy
            .with_conn(|conn| {
                let insert_old_summary = |peer: PublicKey,
                                          maximum: Option<&str>,
                                          permanent: i64|
                 -> rusqlite::Result<()> {
                    conn.execute(
                        "INSERT INTO rdv_tombstone_revision
                            (peer_pubkey_hex, history_revision) VALUES (?1, 0)",
                        rusqlite::params![peer.to_hex()],
                    )?;
                    conn.execute(
                        "INSERT INTO rdv_tombstone_summary
                            (peer_pubkey_hex, max_supersession_generation,
                             permanently_tombstoned, history_revision)
                         VALUES (?1, ?2, ?3, 0)",
                        rusqlite::params![peer.to_hex(), maximum, permanent],
                    )?;
                    Ok(())
                };
                insert_old_summary(single, Some("3"), 0)?;
                insert_old_summary(multiple, Some("9"), 0)?;
                insert_old_summary(legacy_peer, None, 1)?;
                insert_old_summary(tie, Some("9"), 0)?;
                insert_old_summary(malformed, None, 1)?;
                conn.execute(
                    "INSERT INTO fed_migration_markers (name, applied_ms)
                     VALUES ('rdv_tombstone_summary_v20', 0)",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        drop(legacy);

        let store = FedStore::open(&desc).unwrap();
        let summaries = store
            .store
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT peer_pubkey_hex, max_supersession_generation,
                            permanently_tombstoned, classification,
                            max_enrollment_id, legacy_enrollment_id,
                            validation_failure
                     FROM rdv_tombstone_summary ORDER BY peer_pubkey_hex",
                )?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, Option<String>>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, Option<String>>(4)?,
                            row.get::<_, Option<String>>(5)?,
                            row.get::<_, Option<String>>(6)?,
                        ))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows)
            })
            .unwrap()
            .into_iter()
            .map(
                |(peer, maximum, permanent, class, max_id, legacy_id, failure)| {
                    (
                        peer,
                        (maximum, permanent, class, max_id, legacy_id, failure),
                    )
                },
            )
            .collect::<std::collections::HashMap<_, _>>();

        assert_eq!(
            summaries.get(&single.to_hex()),
            Some(&(
                Some("3".into()),
                0,
                "generational".into(),
                Some("single".into()),
                None,
                None,
            ))
        );
        assert_eq!(
            summaries.get(&multiple.to_hex()),
            Some(&(
                Some("9".into()),
                0,
                "generational".into(),
                Some("multiple".into()),
                None,
                None,
            ))
        );
        assert_eq!(
            summaries.get(&legacy_peer.to_hex()),
            Some(&(None, 1, "legacy".into(), None, Some("legacy".into()), None,))
        );
        assert_eq!(
            summaries.get(&tie.to_hex()),
            Some(&(
                Some("9".into()),
                0,
                "generational".into(),
                Some("tie-first".into()),
                None,
                None,
            )),
            "equal maxima retain the first row_id enrollment identity"
        );
        let malformed_summary = summaries.get(&malformed.to_hex()).unwrap();
        assert_eq!(malformed_summary.1, 1);
        assert_eq!(malformed_summary.2, "validation_failed");
        assert!(malformed_summary
            .5
            .as_deref()
            .is_some_and(|reason| { reason.starts_with("tombstone deserialization:") }));
        assert!(!summaries.contains_key(&empty.to_hex()));
        store
            .store
            .with_conn(|conn| {
                for peer in [empty, single, multiple, legacy_peer, tie, malformed] {
                    assert_eq!(
                        tombstone_summary_conn(conn, &peer.to_hex(), false)?,
                        validate_tombstone_history_conn(conn, &peer.to_hex())?,
                        "summary classification must exactly match the full-history validator for {}",
                        peer.fingerprint()
                    );
                }
                Ok(())
            })
            .unwrap();

        let disposition = |peer, generation, enrollment: &str| {
            store
                .rdv_apply_authoritative_registry_row(
                    peer,
                    &[],
                    Some(generation),
                    Some(enrollment),
                    1,
                    false,
                )
                .unwrap()
                .unwrap()
                .disposition
        };
        assert_eq!(
            disposition(single, 2, "single-new"),
            RdvSupersessionDisposition::Tombstoned {
                supersession_generation: Some(3),
                enrollment_id: "single".into(),
            }
        );
        assert_eq!(
            disposition(tie, 9, "tie-new"),
            RdvSupersessionDisposition::Tombstoned {
                supersession_generation: Some(9),
                enrollment_id: "tie-first".into(),
            }
        );
        assert_eq!(
            disposition(legacy_peer, 99, "legacy-new"),
            RdvSupersessionDisposition::Tombstoned {
                supersession_generation: None,
                enrollment_id: "legacy".into(),
            }
        );
        assert!(matches!(
            disposition(malformed, 8, "malformed-new"),
            RdvSupersessionDisposition::ValidationFailed { .. }
        ));
        assert_eq!(
            disposition(empty, 7, "empty-new"),
            RdvSupersessionDisposition::Clearable {
                superseded_through_generation: 7,
            }
        );
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(legacy_peer, 100, "legacy-new", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired
        );
        assert!(matches!(
            store
                .rdv_reenrollment_reset_requirement(malformed, 9, "malformed-new", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::ValidationFailed { .. }
        ));
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(empty, 8, "empty-new", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired
        );

        assert!(!store.rdv_is_tombstoned(empty).unwrap());
        store
            .rdv_record_supersession(single, 4, "single-new", 1)
            .unwrap();
        assert!(!store.rdv_is_tombstoned(single).unwrap());
        store
            .rdv_record_supersession(multiple, 9, "multiple-equal", 1)
            .unwrap();
        assert!(store.rdv_is_tombstoned(multiple).unwrap());
        store
            .rdv_record_supersession(multiple, 10, "multiple-new", 2)
            .unwrap();
        assert!(!store.rdv_is_tombstoned(multiple).unwrap());
        assert!(store.rdv_is_tombstoned(legacy_peer).unwrap());
        assert!(store.rdv_is_tombstoned(malformed).unwrap());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn tombstone_append_and_summary_commit_atomically() {
        let dir = temp_dir("rdv-tombstone-summary-atomic");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let first = supersession_tombstone(peer, 1, Some(3), "first");

        store
            .fault_hooks()
            .arm(FaultPoint::AfterRdvTombstoneBeforeSummary);
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.rdv_append_tombstone(&first)
        }));
        assert!(failed.is_err(), "the transaction fault must fire");
        assert!(store.rdv_tombstones(peer).unwrap().is_empty());
        assert!(!store.rdv_is_tombstoned(peer).unwrap());

        store.rdv_append_tombstone(&first).unwrap();
        assert!(store.rdv_is_tombstoned(peer).unwrap());
        store
            .rdv_record_supersession(peer, 4, "replacement", 1)
            .unwrap();
        assert!(!store.rdv_is_tombstoned(peer).unwrap());

        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 2, Some(5), "second"))
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(peer).unwrap(),
            "the appended generation must be visible through the summary immediately"
        );
        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 3, Some(5), "tie"))
            .unwrap();
        assert_eq!(
            store
                .store
                .with_conn(|conn| tombstone_summary_conn(conn, &peer.to_hex(), false))
                .unwrap(),
            ValidatedTombstoneHistory::Generational {
                max_generation: 5,
                enrollment_id: "second".into(),
            },
            "an equal maximum must preserve the earlier row_id identity"
        );
        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 4, None, "legacy"))
            .unwrap();
        store.rdv_record_supersession(peer, 99, "later", 2).unwrap();
        assert!(store.rdv_is_tombstoned(peer).unwrap());
        assert_eq!(
            store
                .store
                .with_conn(|conn| tombstone_summary_conn(conn, &peer.to_hex(), false))
                .unwrap(),
            ValidatedTombstoneHistory::Legacy {
                enrollment_id: "legacy".into(),
            }
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn a_removal_is_over_only_for_an_enrollment_that_came_after_it() {
        let dir = temp_dir("rdv-removal-superseded");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let over = |removal: &LocalTombstoneRecord| {
            store.rdv_removal_is_superseded(removal, None).unwrap()
        };
        let old = supersession_tombstone(peer, 1, Some(3), "old");
        assert!(!over(&old), "no list has named the device");
        store.rdv_record_supersession(peer, 4, "new", 1).unwrap();
        assert!(over(&old), "it isn't stored yet, and it's older than the list");
        for (removal, why) in [
            (supersession_tombstone(peer, 2, Some(4), "new"), "it's as new"),
            (supersession_tombstone(peer, 1, None, "old"), "it's final"),
        ] {
            assert!(!over(&removal), "{why}");
        }

        // A pairing from before the removal, that nothing has reset, is no new one.
        let mut pairing = RosterEntry::local(LocalTrust::Verified, 1);
        for (enrollment, paired_again) in [(None, false), (Some("old"), false), (Some("new"), true)]
        {
            pairing.reenrollment_enrollment_id = enrollment.map(str::to_owned);
            store.roster_commit(peer, pairing.clone()).unwrap();
            assert_eq!(over(&old), paired_again, "{enrollment:?}");
        }

        store.rdv_append_tombstone(&old).unwrap();
        assert!(over(&old), "the same one a second time");
        let mut other = old.clone();
        other.enrollment_id = "other".into();
        assert!(!over(&other), "it contradicts the stored one");
        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 2, Some(5), "new"))
            .unwrap();
        assert!(!over(&old), "the device is removed once more");

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn missing_or_corrupt_tombstone_summary_fails_closed_and_is_not_cached() {
        let dir = temp_dir("rdv-tombstone-summary-corrupt");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 1, Some(3), "old"))
            .unwrap();
        store
            .rdv_record_supersession(peer, 4, "replacement", 1)
            .unwrap();
        assert!(!store.rdv_is_tombstoned(peer).unwrap());

        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE rdv_tombstones SET record_json = 'not-json'
                      WHERE x25519_pubkey_hex = ?1",
                    rusqlite::params![peer.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(peer).unwrap(),
            "a history mutation must stale the summary and fail closed"
        );
        assert!(matches!(
            store
                .rdv_reenrollment_reset_requirement(peer, 5, "replacement", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::ValidationFailed { .. }
        ));
        assert!(matches!(
            store
                .rdv_apply_authoritative_registry_row(
                    peer,
                    &[],
                    Some(5),
                    Some("replacement"),
                    2,
                    false,
                )
                .unwrap()
                .unwrap()
                .disposition,
            RdvSupersessionDisposition::ValidationFailed { .. }
        ));

        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "DELETE FROM rdv_tombstone_summary WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![peer.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(peer).unwrap(),
            "a missing summary for present history must fail closed"
        );

        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO rdv_tombstone_summary
                        (peer_pubkey_hex, max_supersession_generation,
                         permanently_tombstoned, history_revision)
                     VALUES (?1, 'not-decimal', 0, 2)",
                    rusqlite::params![peer.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(peer).unwrap(),
            "an unparseable durable summary must fail closed"
        );
        assert!(matches!(
            store
                .rdv_reenrollment_reset_requirement(peer, 6, "replacement", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::ValidationFailed { .. }
        ));

        let impossible = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(impossible, 1, Some(3), "old"))
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE rdv_tombstone_summary SET max_enrollment_id = NULL
                      WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![impossible.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            store
                .rdv_reenrollment_reset_requirement(impossible, 4, "replacement", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::ValidationFailed { .. }
        ));

        let summary_without_history = DeviceKeypair::generate().unwrap().public();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO rdv_tombstone_summary
                        (peer_pubkey_hex, max_supersession_generation,
                         permanently_tombstoned, history_revision)
                     VALUES (?1, '1', 0, 0)",
                    rusqlite::params![summary_without_history.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(summary_without_history).unwrap(),
            "a summary without append-only history is inconsistent and must fail closed"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn tombstone_predicate_and_reconciliation_vm_steps_do_not_scale_with_history_depth() {
        let dir = temp_dir("rdv-tombstone-summary-scaling");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let (history_rows, predicate_vm_steps, reconciliation_vm_steps) = store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "WITH digits(d) AS (
                         VALUES (0), (1), (2), (3), (4), (5), (6), (7), (8), (9)
                     ), history(n) AS (
                         SELECT ones.d + 10 * tens.d + 100 * hundreds.d
                              + 1000 * thousands.d + 1
                           FROM digits AS ones
                           CROSS JOIN digits AS tens
                           CROSS JOIN digits AS hundreds
                           CROSS JOIN digits AS thousands
                     )
                     INSERT INTO rdv_tombstones
                         (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
                          record_json, created_ms, supersession_generation)
                     SELECT ?1, 'history', CAST(n AS TEXT), '1',
                            json_object(
                                'x25519_pubkey_hex', ?1,
                                'enrollment_id', 'history',
                                'generation', CAST(n AS TEXT),
                                'supersession_generation', CAST(n AS TEXT),
                                'issued_at_ms', '1'
                            ),
                            0, CAST(n AS TEXT)
                       FROM history",
                    rusqlite::params![peer.to_hex()],
                )?;
                conn.execute(
                    "INSERT INTO rdv_tombstone_summary
                        (peer_pubkey_hex, max_supersession_generation,
                         permanently_tombstoned, history_revision, classification,
                         max_enrollment_id)
                     VALUES (?1, '10000', 0, 10000, 'generational', 'history')",
                    rusqlite::params![peer.to_hex()],
                )?;
                conn.execute(
                    "INSERT INTO rdv_supersession
                        (peer_pubkey_hex, superseded_through_generation,
                         reenrollment_enrollment_id, authoritative_server_seq)
                     VALUES (?1, '10001', 'replacement', '1')",
                    rusqlite::params![peer.to_hex()],
                )?;
                let history_rows = conn.query_row(
                    "SELECT COUNT(*) FROM rdv_tombstones WHERE x25519_pubkey_hex = ?1",
                    rusqlite::params![peer.to_hex()],
                    |row| row.get::<_, i64>(0),
                )?;
                let mut statement = conn.prepare(RDV_TOMBSTONE_PREDICATE_QUERY)?;
                let _: TombstonePredicateRow = statement
                    .query_row(rusqlite::params![peer.to_hex()], row_to_tombstone_predicate)?;
                let predicate_vm_steps = statement.get_status(rusqlite::StatementStatus::VmStep);
                let mut reconciliation = conn.prepare(RDV_TOMBSTONE_RECONCILIATION_QUERY)?;
                let _: TombstoneSummarySqlRow = reconciliation
                    .query_row(rusqlite::params![peer.to_hex()], row_to_tombstone_summary)?;
                let reconciliation_vm_steps =
                    reconciliation.get_status(rusqlite::StatementStatus::VmStep);
                Ok((history_rows, predicate_vm_steps, reconciliation_vm_steps))
            })
            .unwrap();
        assert_eq!(history_rows, 10_000, "the scaling fixture must be deep");
        assert!(
            predicate_vm_steps < 200,
            "the O(1) predicate took {predicate_vm_steps} VM steps over {history_rows} rows"
        );
        assert!(
            reconciliation_vm_steps < 200,
            "the O(1) reconciliation summary took {reconciliation_vm_steps} VM steps over {history_rows} rows"
        );
        assert!(!store.rdv_is_tombstoned(peer).unwrap());
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(peer, 10_002, "replacement", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn rdv_supersession_predicate_is_numeric_and_fail_closed() {
        let dir = temp_dir("rdv-supersession-predicate");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();

        assert!(
            !store.rdv_is_tombstoned(peer).unwrap(),
            "empty tombstone history is live"
        );
        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 1, Some(4), "old"))
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(peer).unwrap(),
            "missing state fails closed"
        );

        store.rdv_record_supersession(peer, 4, "new", 10).unwrap();
        assert!(
            store.rdv_is_tombstoned(peer).unwrap(),
            "equal generation must remain tombstoned"
        );
        store.rdv_record_supersession(peer, 5, "new", 11).unwrap();
        assert!(
            !store.rdv_is_tombstoned(peer).unwrap(),
            "the tombstone maximum, not the registry row generation, controls the predicate"
        );

        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 2, None, "legacy"))
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(peer).unwrap(),
            "a present legacy tombstone is permanently enforced"
        );

        let missing_state = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(missing_state, 1, Some(2), "old"))
            .unwrap();
        assert!(store.rdv_is_tombstoned(missing_state).unwrap());

        let corrupt = DeviceKeypair::generate().unwrap().public();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO rdv_tombstones
                 (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
                  record_json, created_ms, supersession_generation)
                 VALUES (?1, 'bad', '1', '1', 'not-json', 0, '2')",
                    rusqlite::params![corrupt.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(corrupt).unwrap(),
            "malformed history without a trustworthy summary must fail closed"
        );

        let state_corrupt = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(state_corrupt, 1, Some(2), "old"))
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO rdv_supersession
                 (peer_pubkey_hex, superseded_through_generation,
                  reenrollment_enrollment_id, authoritative_server_seq)
                 VALUES (?1, 'not-decimal', 'new', '1')",
                    rusqlite::params![state_corrupt.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(store.rdv_is_tombstoned(state_corrupt).is_err());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn reenrollment_reset_requirement_preserves_only_safe_same_lineage_advances() {
        let dir = temp_dir("rdv-lineage-reset-requirement");
        let store = FedStore::open(&descriptor(&dir)).unwrap();

        let same_lineage = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(same_lineage, 1, Some(3), "old"))
            .unwrap();
        store
            .rdv_record_supersession(same_lineage, 5, "enrollment-a", 10)
            .unwrap();
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(same_lineage, 6, "enrollment-a", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired,
            "a candidate-generation advance in the durable lineage preserves trust"
        );
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(same_lineage, 6, "enrollment-b", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::Required,
            "a genuinely new enrollment lineage requires a trust reset"
        );
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(same_lineage, 4, "older-lineage", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired,
            "a stale row must not downgrade current trust"
        );
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(same_lineage, 5, "conflict", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired,
            "the authoritative upsert rejects equal-generation enrollment conflicts"
        );
        let conflict = store
            .rdv_apply_authoritative_registry_row(
                same_lineage,
                &[],
                Some(5),
                Some("conflict"),
                11,
                false,
            )
            .unwrap_err();
        assert!(conflict
            .to_string()
            .contains("conflicting authoritative enrollment at the same supersession generation"));
        assert_eq!(
            store
                .rdv_supersession_for(same_lineage)
                .unwrap()
                .unwrap()
                .reenrollment_enrollment_id,
            "enrollment-a"
        );

        let missing = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(missing, 1, Some(3), "old"))
            .unwrap();
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(missing, 5, "enrollment-a", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::Required,
            "an absent durable lineage fails closed"
        );

        let corrupt = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(corrupt, 1, Some(3), "old"))
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute_batch("PRAGMA ignore_check_constraints = ON")?;
                conn.execute(
                    "INSERT INTO rdv_supersession
                     (peer_pubkey_hex, superseded_through_generation,
                      reenrollment_enrollment_id, authoritative_server_seq)
                     VALUES (?1, '5', '', '10')",
                    rusqlite::params![corrupt.to_hex()],
                )?;
                conn.execute_batch("PRAGMA ignore_check_constraints = OFF")?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(corrupt, 6, "enrollment-a", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::Required,
            "an empty durable lineage fails closed"
        );

        let guarded = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(guarded, 1, Some(5), "newer"))
            .unwrap();
        store
            .rdv_record_supersession(guarded, 4, "enrollment-a", 10)
            .unwrap();
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(guarded, 6, "enrollment-a", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::Required,
            "same-lineage trust is preserved only after the stored watermark clears the tombstone"
        );

        let legacy = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(legacy, 1, None, "legacy"))
            .unwrap();
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(legacy, 99, "enrollment-a", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired,
            "legacy tombstones remain permanent bans rather than resettable lineages"
        );
        assert!(store.rdv_is_tombstoned(legacy).unwrap());
        let empty = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(empty, 99, "enrollment-a", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired,
            "an empty tombstone history preserves the ordinary live path"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn authoritative_commit_revalidates_lineage_after_preflight() {
        let dir = temp_dir("rdv-lineage-commit-revalidation");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 1, Some(3), "old"))
            .unwrap();
        store
            .rdv_record_supersession(peer, 5, "enrollment-a", 10)
            .unwrap();
        let mut verified = RosterEntry::local(LocalTrust::Verified, 1);
        verified.reenrollment_enrollment_id = Some("enrollment-a".into());
        store.roster_commit(peer, verified).unwrap();
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(peer, 6, "enrollment-a", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired
        );

        // Simulate another authoritative row winning after preflight but before
        // this row's IMMEDIATE transaction begins.
        store
            .rdv_record_supersession(peer, 7, "enrollment-b", 11)
            .unwrap();
        let error = store
            .rdv_apply_authoritative_registry_row(
                peer,
                &[],
                Some(8),
                Some("enrollment-a"),
                12,
                false,
            )
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("lineage changed after trust-reset preflight"));
        let retained = store.rdv_supersession_for(peer).unwrap().unwrap();
        assert_eq!(retained.superseded_through_generation, 7);
        assert_eq!(retained.reenrollment_enrollment_id, "enrollment-b");

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn sticky_empty_history_commit_revalidates_durable_roster_lineage() {
        let dir = temp_dir("rdv-sticky-empty-history-revalidation");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        assert!(store.rdv_tombstones(peer).unwrap().is_empty());
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(peer, 5, "enrollment-a", true)
                .unwrap(),
            RdvReenrollmentResetRequirement::Required
        );

        let mut pending = RosterEntry::local(LocalTrust::Pending, 2);
        pending.reenrollment_enrollment_id = Some("enrollment-a".into());
        store.roster_commit(peer, pending).unwrap();
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(peer, 5, "enrollment-a", true)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired
        );

        // A different reset wins after preflight but before the authoritative
        // transaction. The transaction must roll back its candidate write too.
        let mut competing = RosterEntry::local(LocalTrust::Pending, 3);
        competing.reenrollment_enrollment_id = Some("enrollment-b".into());
        store.roster_commit(peer, competing).unwrap();
        let candidates = vec![rdv_candidate("192.0.2.93:7841", 1, 1_000)];
        let error = store
            .rdv_apply_authoritative_registry_row(
                peer,
                &candidates,
                Some(5),
                Some("enrollment-a"),
                10,
                true,
            )
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("sticky re-enrollment lineage changed after trust-reset preflight"));
        assert!(store.rdv_candidates(peer).unwrap().is_empty());
        assert!(store.rdv_supersession_for(peer).unwrap().is_none());
        assert_eq!(
            store
                .roster_entry(peer)
                .unwrap()
                .unwrap()
                .reenrollment_enrollment_id
                .as_deref(),
            Some("enrollment-b")
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// A tombstone carrying no supersession generation is PERMANENT: no later
    /// re-enrollment may lift it.
    ///
    /// This is the key-compromise class. An ordinary revocation records the
    /// generation it superseded, so a genuinely re-enrolled device can overtake
    /// it and pair again -- that is the recovery path. A compromise carries no
    /// generation precisely so that path is closed: the transport key itself is
    /// burned, and re-enrolling the same key must not un-ban it. Recovery is a
    /// fresh keypair.
    ///
    /// The whole distinction rests on one branch in the admission predicate,
    /// which no other test reaches: every existing tombstone test uses the
    /// supersedable form, so the permanent arm was unexercised and could be
    /// removed with the suite green. The failure direction is the bad one --
    /// a compromised key silently regains admission by re-enrolling.
    #[cfg(test)]
    #[test]
    fn a_permanent_tombstone_is_never_lifted_by_re_enrollment() {
        let dir = temp_dir("permanent-tombstone");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let burned = DeviceKeypair::generate().unwrap().public();
        let ordinary = DeviceKeypair::generate().unwrap().public();

        // Compromise: no supersession generation.
        store
            .rdv_append_tombstone(&supersession_tombstone(burned, 1, None, "enroll-1"))
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(burned).unwrap(),
            "a compromise tombstone must fence immediately"
        );

        // Re-enrollment at a far higher generation: the exact move that lifts
        // an ordinary revocation.
        assert!(
            !store.clear_tombstone(burned, 99, 10).unwrap(),
            "re-enrollment must not clear a permanent tombstone"
        );
        assert!(
            store.rdv_is_tombstoned(burned).unwrap(),
            "the peer must remain fenced after re-enrollment"
        );

        // POSITIVE CONTROL, and the reason this test is not just "everything
        // stays banned": the supersedable form MUST be liftable by the same
        // move. Without this the test passes against a predicate that fences
        // every peer forever, which is a total pairing outage rather than a
        // working compromise fence.
        store
            .rdv_append_tombstone(&supersession_tombstone(ordinary, 1, Some(3), "enroll-1"))
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(ordinary).unwrap(),
            "an ordinary revocation must fence too"
        );
        assert!(
            store.clear_tombstone(ordinary, 4, 10).unwrap(),
            "a genuine re-enrollment must lift an ordinary revocation"
        );
        assert!(
            !store.rdv_is_tombstoned(ordinary).unwrap(),
            "the re-enrolled peer must be admissible again"
        );
    }
    #[cfg(test)]
    #[test]
    fn clear_tombstone_is_versioned_and_append_only() {
        let dir = temp_dir("rdv-clear-tombstone");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 1, Some(3), "old"))
            .unwrap();
        assert!(store.clear_tombstone(peer, 4, 10).unwrap());
        assert!(!store.rdv_is_tombstoned(peer).unwrap());
        assert!(!store.clear_tombstone(peer, 4, 10).unwrap());
        assert_eq!(store.rdv_tombstones(peer).unwrap().len(), 1);

        let newer = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(newer, 1, Some(3), "old"))
            .unwrap();
        store
            .rdv_append_tombstone(&supersession_tombstone(newer, 2, Some(5), "old"))
            .unwrap();
        assert!(!store.clear_tombstone(newer, 4, 11).unwrap());
        assert!(store.rdv_is_tombstoned(newer).unwrap());
        assert!(store.rdv_supersession_for(newer).unwrap().is_none());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn authoritative_snapshot_isolates_invalid_tombstone_history_in_one_commit() {
        let dir = temp_dir("rdv-authoritative-snapshot-isolation");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let invalid = DeviceKeypair::generate().unwrap().public();
        let valid = DeviceKeypair::generate().unwrap().public();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO rdv_tombstones
                     (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
                      record_json, created_ms, supersession_generation)
                     VALUES (?1, 'old', '1', '1', 'not-json', 0, '2')",
                    rusqlite::params![invalid.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        let valid_candidates = vec![rdv_candidate("192.0.2.40:7841", 1, 1_000)];
        let rows = vec![
            (invalid, &[][..], Some(3), Some("invalid-new"), false),
            (
                valid,
                valid_candidates.as_slice(),
                Some(3),
                Some("valid-new"),
                false,
            ),
        ];
        let commits_before = store.durable_transaction_commit_count();

        let reconciliations = store
            .rdv_apply_authoritative_registry_snapshot(&rows, 10)
            .unwrap();

        assert_eq!(
            store.durable_transaction_commit_count() - commits_before,
            1,
            "validation and reconciliation must stay inside the bulk transaction"
        );
        assert!(matches!(
            reconciliations
                .iter()
                .find(|result| result.pubkey == invalid)
                .map(|result| &result.disposition),
            Some(RdvSupersessionDisposition::ValidationFailed { .. })
        ));
        assert!(matches!(
            reconciliations
                .iter()
                .find(|result| result.pubkey == valid)
                .map(|result| &result.disposition),
            Some(RdvSupersessionDisposition::Clearable {
                superseded_through_generation: 3
            })
        ));
        assert_eq!(store.rdv_candidates(valid).unwrap(), valid_candidates);
        assert_eq!(
            store
                .rdv_supersession_for(valid)
                .unwrap()
                .unwrap()
                .superseded_through_generation,
            3
        );
        assert!(store.rdv_is_tombstoned(invalid).unwrap());
        assert!(!store.rdv_is_tombstoned(valid).unwrap());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[test]
    fn not_dispatched_transition_is_guarded_durable_and_releases_once() {
        let dir = temp_dir("not-dispatched");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = EffectRef {
            incarnation: "11111111-1111-4111-8111-111111111111".into(),
            seq: 1,
        };
        store
            .ledger_admit_typed("peer", &effect, 64, 10, 1000, 0, None, &mut || true)
            .unwrap();
        let before = store.ledger_lookup("peer", &effect).unwrap();
        assert_eq!(
            before,
            LedgerAnswer::NotFound {
                ledger_complete: false
            }
        );
        store
            .ledger_record_not_dispatched_audited(store.ledger_test_peer_key("peer").unwrap(), "peer", &effect, 7, &[])
            .unwrap();
        assert_eq!(store.ledger_quota_usage("peer").unwrap(), (1, 0));
        assert_eq!(
            store.ledger_lookup("peer", &effect).unwrap(),
            LedgerAnswer::NotDispatched
        );
        assert_eq!(
            store.ledger_lookup_capped("peer", &effect, 0).unwrap(),
            CappedLedgerAnswer::NotDispatched
        );
        assert_eq!(
            store
                .ledger_record_not_dispatched_audited(store.ledger_test_peer_key("peer").unwrap(), "peer", &effect, 0, &[])
                .unwrap(),
            LedgerApplyResult::Noop
        );
        assert!(matches!(
            store.ledger_record("peer", &effect, "response", b"ran", false, 0),
            Err(LedgerRecordError::Conflict)
        ));
        let mut acquired = false;
        assert_eq!(
            store
                .ledger_admit_typed("peer", &effect, 64, 0, 0, 0, None, &mut || {
                    acquired = true;
                    true
                })
                .unwrap()
                .decision,
            LedgerAdmitDecision::Fenced
        );
        assert!(!acquired);
        store.abandon_admitted("peer", &effect).unwrap();
        store
            .ledger_record_not_dispatched_audited(store.ledger_test_peer_key("peer").unwrap(), "peer", &effect, 0, &[])
            .unwrap();
        assert!(!store.has_queued_orphan_releases("peer").unwrap());
        assert_eq!(store.ledger_quota_usage("peer").unwrap(), (1, 0));
        assert!(store
            .ledger_orphans("peer", &effect.incarnation)
            .unwrap()
            .is_empty());
        drop(store);
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert_eq!(
            store.ledger_lookup("peer", &effect).unwrap(),
            LedgerAnswer::NotDispatched
        );
        store.store.with_conn(|conn| {
                let row: (Option<String>, Option<Vec<u8>>, i64, i64, i64) = conn.query_row(
                    "SELECT outcome_kind, outcome_body, reservation_bytes, recorded_reachable_ms, outcome_binary FROM dedup_ledger", [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)))?;
                assert_eq!(row, (None, None, 0, 7, 0));
                Ok(())
            }).unwrap();
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn not_dispatched_confirmation_and_watermark_retention_preserve_answer_order() {
        let dir = temp_dir("not-dispatched-retention");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = EffectRef {
            incarnation: "11111111-1111-4111-8111-111111111111".into(),
            seq: 1,
        };
        store
            .ledger_admit_typed("peer", &effect, 64, 10, 1000, 0, None, &mut || true)
            .unwrap();
        store
            .ledger_record_not_dispatched_audited(store.ledger_test_peer_key("peer").unwrap(), "peer", &effect, 0, &[])
            .unwrap();
        store
            .ledger_apply_confirmed_ranges(
                "peer",
                &[fed_core::frame::ConfirmedRange {
                    incarnation: effect.incarnation.clone(),
                    from: 1,
                    to: 1,
                }],
            )
            .unwrap();
        assert_eq!(
            store.ledger_lookup("peer", &effect).unwrap(),
            LedgerAnswer::Confirmed
        );
        assert_eq!(
            store
                .ledger_lookup_for_session("peer", &effect, false)
                .unwrap(),
            LedgerAnswer::Expired
        );
        assert_eq!(
            store.ledger_lookup_capped("peer", &effect, 0).unwrap(),
            CappedLedgerAnswer::Confirmed
        );
        store.ledger_prune_due("peer", 99, 100).unwrap();
        assert_eq!(store.ledger_quota_usage("peer").unwrap(), (1, 0));
        store.ledger_prune_due("peer", 100, 100).unwrap();
        assert_eq!(store.ledger_quota_usage("peer").unwrap(), (0, 0));
        assert_eq!(
            store
                .ledger_meta_get("peer", &effect.incarnation)
                .unwrap()
                .unwrap()
                .expired_floor_seq,
            None
        );
        assert_eq!(
            store.ledger_lookup("peer", &effect).unwrap(),
            LedgerAnswer::Confirmed
        );
        let next = EffectRef {
            seq: 2,
            ..effect.clone()
        };
        store
            .ledger_admit_typed("peer", &next, 64, 10, 1000, 0, None, &mut || true)
            .unwrap();
        store
            .ledger_record_not_dispatched_audited(store.ledger_test_peer_key("peer").unwrap(), "peer", &next, 0, &[])
            .unwrap();
        store
            .ledger_note_confirmed_watermark("peer", &next)
            .unwrap();
        store.ledger_prune_due("peer", 100, 100).unwrap();
        assert_eq!(
            store.ledger_lookup("peer", &next).unwrap(),
            LedgerAnswer::Expired
        );
        assert_eq!(
            store
                .ledger_meta_get("peer", &next.incarnation)
                .unwrap()
                .unwrap()
                .expired_floor_seq,
            Some(2)
        );
        assert_eq!(store.ledger_quota_usage("peer").unwrap(), (0, 0));
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn not_dispatched_cannot_overwrite_a_recorded_terminal_or_an_unreserved_orphan() {
        let dir = temp_dir("not-dispatched-conflict");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = EffectRef {
            incarnation: "11111111-1111-4111-8111-111111111111".into(),
            seq: 1,
        };
        store
            .ledger_admit_typed("peer", &effect, 64, 10, 1000, 0, None, &mut || true)
            .unwrap();
        store
            .ledger_record("peer", &effect, "response", b"ran", false, 0)
            .unwrap();
        assert!(matches!(
            store.ledger_record_not_dispatched_audited(store.ledger_test_peer_key("peer").unwrap(), "peer", &effect, 0, &[]),
            Err(LedgerRecordError::Conflict)
        ));
        let next = EffectRef {
            seq: 2,
            ..effect.clone()
        };
        store
            .ledger_admit_typed("peer", &next, 64, 10, 1000, 0, None, &mut || true)
            .unwrap();
        store.abandon_admitted("peer", &next).unwrap();
        assert!(matches!(
            store.ledger_record_not_dispatched_audited(store.ledger_test_peer_key("peer").unwrap(), "peer", &next, 0, &[]),
            Err(LedgerRecordError::UnreservedOrphan)
        ));
        assert_eq!(
            store.ledger_lookup("peer", &next).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false
            }
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn not_dispatched_migration_preserves_existing_rows_binary_flags_and_indexes() {
        let dir = temp_dir("not-dispatched-migration");
        let store = open_sqlite(&descriptor(&dir)).unwrap();
        store.migrate("fed", &MIGRATIONS[..59]).unwrap();
        store.with_conn(|conn| conn.execute_batch(
            "INSERT INTO dedup_ledger
             (peer_fp, incarnation, seq, state, outcome_kind, outcome_body, admitted_ms,
              recorded_ms, admitted_reachable_ms, recorded_reachable_ms, reservation_bytes, outcome_binary)
             VALUES ('peer','inc',1,'admitted',NULL,NULL,4,NULL,6,NULL,64,0),
                    ('peer','inc',2,'recorded','response',X'00ff',4,5,6,7,0,1);
             INSERT INTO rdv_own_registry_name (id, own_pubkey_hex, name, binding)
             VALUES (1, 'own-key', 'registry-name', 'binding');"
        )).unwrap();
        let snapshot = |conn: &rusqlite::Connection| -> rusqlite::Result<Vec<Vec<rusqlite::types::Value>>> {
            let mut statement = conn.prepare("SELECT * FROM dedup_ledger ORDER BY seq")?;
            let count = statement.column_count();
            let rows = statement.query_map([], |row| (0..count).map(|i| row.get(i)).collect())?.collect();
            rows
        };
        let mut expected = store.with_conn(snapshot).unwrap();
        // The current schema retains the added claim column, not the retired waiting-call flag.
        for row in &mut expected {
            row.push(rusqlite::types::Value::Null);
        }
        assert_eq!(MIGRATIONS[59].version, 60);
        store.migrate("fed", &MIGRATIONS[59..]).unwrap();
        assert_eq!(store.with_conn(snapshot).unwrap(), expected);
        store.with_conn(|conn| {
            assert_eq!(conn.query_row("SELECT COUNT(*) FROM sqlite_schema WHERE type='index' AND name IN ('dedup_ledger_peer_state_seq','dedup_ledger_orphan_reservations','dedup_ledger_retention_age')", [], |row| row.get::<_, i64>(0))?, 3);
            assert_eq!(conn.execute(
                "INSERT INTO dedup_ledger
                 (peer_fp, incarnation, seq, state, outcome_kind, outcome_body, admitted_ms,
                  recorded_ms, admitted_reachable_ms, recorded_reachable_ms, reservation_bytes, outcome_binary)
                 VALUES ('peer','inc',3,'not_dispatched',NULL,NULL,4,5,6,7,0,0)", []
            )?, 1, "migration 60 must accept a fully valid non-dispatch proof");
            assert!(conn.execute("INSERT INTO dedup_ledger (peer_fp,incarnation,seq,state,admitted_ms) VALUES ('peer','inc',4,'not_dispatched',0)", []).is_err());
            assert_eq!(conn.query_row(
                "SELECT own_pubkey_hex, name, binding FROM rdv_own_registry_name WHERE id = 1", [],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?))
            )?, ("own-key".into(), "registry-name".into(), "binding".into()));
            Ok(())
        }).unwrap();
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[cfg(feature = "fault-hooks")]
    #[test]
    fn not_dispatched_failed_commit_preserves_admission_reservation_and_clock() {
        let dir = temp_dir("not-dispatched-rollback");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = EffectRef { incarnation: "11111111-1111-4111-8111-111111111111".into(), seq: 1 };
        store.ledger_admit_typed("peer", &effect, 64, 10, 1000, 0, None, &mut || true).unwrap();
        store.fault_hooks().arm(FaultPoint::AfterLedgerRecordRowBeforeCounter);
        assert!(store.ledger_record_not_dispatched_audited(store.ledger_test_peer_key("peer").unwrap(), "peer", &effect, 7, &[]).is_err());
        store.fault_hooks().clear();
        assert_eq!(store.ledger_lookup("peer", &effect).unwrap(), LedgerAnswer::NotFound { ledger_complete: false });
        assert_eq!(store.ledger_quota_usage("peer").unwrap(), (1, 64));
        assert_eq!(store.ledger_meta_get("peer", &effect.incarnation).unwrap().unwrap().reachable_time_ms, 0);
        store.ledger_record_not_dispatched_audited(store.ledger_test_peer_key("peer").unwrap(), "peer", &effect, 7, &[]).unwrap();
        assert_eq!(store.ledger_lookup("peer", &effect).unwrap(), LedgerAnswer::NotDispatched);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

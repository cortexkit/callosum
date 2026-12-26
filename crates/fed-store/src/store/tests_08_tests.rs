    #[test]
    fn pairing_upkeep_reclaims_old_computer_windows_and_expired_receipts() {
        let dir = temp_dir("pairing-upkeep");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        store.store.with_conn(|conn| conn.execute_batch(
            "INSERT INTO cpair_windows (generation, target_pubkey_hex, role, pinned_roster_version,
                opened_at_ms, expires_at_ms, state, ended_at_ms) VALUES
                (1, lower(hex(zeroblob(32))), 'dialer', 0, 1, 200, 'granted', 150),
                (2, lower(hex(zeroblob(32))), 'dialer', 0, 1, 1000, 'granted', 900),
                (3, lower(hex(zeroblob(32))), 'dialer', 0, 1, 200, 'open', NULL);
             INSERT INTO remote_pair_receipts (device, window_id, generation, expires_ms) VALUES
                ('device', zeroblob(16), 1, 250), ('device', zeroblob(16), 2, 1000);",
        )).unwrap();
        // The receipt expires at its own deadline, not at the diagnostics cutoff.
        assert_eq!(store.prune_pairing_diagnostics_batch(200, 250, 8).unwrap(), 2);
        let survivors = store.store.with_conn(|conn| conn.query_row(
            "SELECT (SELECT group_concat(generation, ',') FROM (SELECT generation FROM cpair_windows ORDER BY generation)),
                    (SELECT group_concat(generation, ',') FROM (SELECT generation FROM remote_pair_receipts ORDER BY generation))",
            [],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )).unwrap();
        assert_eq!(survivors, ("2,3".into(), "2".into()));
    }

    #[cfg(test)]
    #[test]
    fn wan_reachability_verdict_round_trip_preserves_distinct_columns() {
        let dir = temp_dir("wan-reachability-verdict-round-trip");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let expected = WanReachabilityVerdictRow {
            fingerprint: [0x31; 32],
            verdict: WanReachabilityVerdict::UnreachableFromProbeVantage,
            observed_ip: "203.0.113.47".to_string(),
            port: 41_237,
            verified_unix_ms: 1_789_123_456_701,
            expires_unix_ms: 1_789_209_856_799,
        };

        store.wan_upsert_reachability_verdict(&expected).unwrap();
        assert_eq!(
            store
                .wan_reachability_verdict(&expected.fingerprint)
                .unwrap(),
            Some(expected.clone())
        );

        let replacement = WanReachabilityVerdictRow {
            verdict: WanReachabilityVerdict::Reachable,
            observed_ip: "198.51.100.29".to_string(),
            port: 52_019,
            verified_unix_ms: 1_789_123_499_003,
            expires_unix_ms: 1_789_123_499_007,
            ..expected
        };
        store.wan_upsert_reachability_verdict(&replacement).unwrap();
        assert_eq!(
            store
                .wan_reachability_verdict(&replacement.fingerprint)
                .unwrap(),
            Some(replacement)
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn authority_store_refuses_an_over_limit_boot_population_without_truncating() {
        let (dir, raw_store) = v26_schema_store("authority-boot-row-bound");
        raw_store
            .with_conn(|conn| {
                conn.execute_batch(
                    "WITH RECURSIVE rows(value) AS (
                         VALUES(0)
                         UNION ALL
                         SELECT value + 1 FROM rows WHERE value < 100000
                     )
                     INSERT INTO device_binding
                         (peer_static, account, device_epoch, generation, last_seen_ms, retain_until_ms)
                     SELECT printf('peer-%06d', value), 'account', 0, 0, 0, 1 FROM rows;",
                )?;
                Ok(())
            })
            .unwrap();
        let snapshot_error = raw_store
            .with_conn(authority_boot_snapshot_conn)
            .expect_err("the boot snapshot must refuse rather than truncate");
        assert!(
            snapshot_error
                .to_string()
                .contains("device_binding has 100001 rows"),
            "unexpected snapshot-bound error: {snapshot_error}"
        );
        drop(raw_store);

        let error = FedStore::open(&descriptor(&dir))
            .err()
            .expect("an over-limit authority population must fail store open");
        assert!(
            error.to_string().contains("device_binding has 100001 rows"),
            "unexpected boot-bound error: {error}"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    /// The rules that `cortexkit-fed-client` publishes for every store also hold
    /// for this one, which keeps the changes that this computer sends.
    mod client_store_rules {
        use std::{path::PathBuf, sync::Arc};

        use cortexkit_fed_client::{store_rules::StoreFiles, store_tests};

        use super::{descriptor, temp_dir, FedStore};

        struct Folder(PathBuf);

        impl StoreFiles for Folder {
            type Store = FedStore;

            /// Not `open_for_serving`: at each start of the module that gives this
            /// computer a new incarnation and epoch, so that a restored backup
            /// never repeats a number. The rules here hold within one of them.
            ///
            /// The answers of a computer that isn't paired are recorded without
            /// their bodies, so the two computers of the rules are paired.
            fn open(&self) -> Arc<FedStore> {
                let store = FedStore::open(&descriptor(&self.0)).unwrap();
                for key in cortexkit_fed_client::store_rules::computer_keys() {
                    store.pair_device_for_test(key).unwrap();
                }
                Arc::new(store)
            }
        }

        impl Drop for Folder {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).ok();
            }
        }

        store_tests!(ClientStore, Folder(temp_dir("client-store-rules")));
    }

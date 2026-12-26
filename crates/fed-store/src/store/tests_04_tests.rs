
    #[cfg(test)]
    #[test]
    fn authoritative_disposition_uses_resulting_watermark_and_preserves_permanent_bans() {
        let dir = temp_dir("rdv-authoritative-dispositions");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let newer = DeviceKeypair::generate().unwrap().public();
        let legacy = DeviceKeypair::generate().unwrap().public();
        let retained = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(newer, 1, Some(5), "newer"))
            .unwrap();
        store
            .rdv_append_tombstone(&supersession_tombstone(legacy, 1, None, "legacy"))
            .unwrap();
        store
            .rdv_append_tombstone(&supersession_tombstone(retained, 1, Some(7), "old"))
            .unwrap();
        store
            .rdv_record_supersession(retained, 8, "retained-lineage", 20)
            .unwrap();

        let newer_result = store
            .rdv_apply_authoritative_registry_row(newer, &[], Some(4), Some("incoming"), 10, false)
            .unwrap()
            .unwrap();
        assert_eq!(
            newer_result.disposition,
            RdvSupersessionDisposition::Tombstoned {
                supersession_generation: Some(5),
                enrollment_id: "newer".into(),
            }
        );
        assert!(store.rdv_is_tombstoned(newer).unwrap());

        let legacy_result = store
            .rdv_apply_authoritative_registry_row(
                legacy,
                &[],
                Some(99),
                Some("incoming"),
                11,
                false,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            legacy_result.disposition,
            RdvSupersessionDisposition::Tombstoned {
                supersession_generation: None,
                enrollment_id: "legacy".into(),
            }
        );
        assert!(store.rdv_is_tombstoned(legacy).unwrap());

        let retained_result = store
            .rdv_apply_authoritative_registry_row(
                retained,
                &[],
                Some(6),
                Some("stale-lineage"),
                21,
                false,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            retained_result.disposition,
            RdvSupersessionDisposition::Clearable {
                superseded_through_generation: 8,
            },
            "clearance must use the retained greater watermark, not the incoming generation"
        );
        assert!(!store.rdv_is_tombstoned(retained).unwrap());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn cli_pairing_confirmation_requires_live_window_and_preserves_coordinates() {
        let dir = temp_dir("cli-pairing-confirmation");
        let path = dir.join("store.db");
        let store = FedStore::open(&descriptor(&dir)).unwrap();

        let expired = DeviceKeypair::generate().unwrap().public();
        drop(store);
        rdv_cli_begin_pairing_ceremony(&path, expired, 100).unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_with_clock(&path, expired, None, None, || 101)
                .unwrap(),
            RdvPairingConfirmationOutcome::Expired
        );
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert!(store.roster_entry(expired).unwrap().is_none());
        drop(store);
        assert!(rdv_cli_pairing_ceremony(&path, expired).unwrap().is_none());

        let boundary = DeviceKeypair::generate().unwrap().public();
        rdv_cli_begin_pairing_ceremony(&path, boundary, 200).unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_with_clock(&path, boundary, None, None, || 200)
                .unwrap(),
            RdvPairingConfirmationOutcome::Expired
        );
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert!(store.roster_entry(boundary).unwrap().is_none());
        drop(store);

        let unexpired = DeviceKeypair::generate().unwrap().public();
        rdv_cli_begin_pairing_ceremony(&path, unexpired, 300).unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_with_clock(&path, unexpired, None, None, || 299)
                .unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let unexpired_grant = store.roster_entry(unexpired).unwrap().unwrap();
        assert_eq!(
            unexpired_grant.provenance,
            Provenance::Local(LocalTrust::Verified)
        );

        let modern = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_apply_authoritative_registry_row(
                modern,
                &[],
                Some(1),
                Some("first-enrollment"),
                1,
                false,
            )
            .unwrap();
        drop(store);
        rdv_cli_begin_pairing_ceremony(&path, modern, 400).unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_with_clock(&path, modern, None, None, || 399).unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let modern_grant = store.roster_entry(modern).unwrap().unwrap();
        assert_eq!(modern_grant.roster_version, 1);
        assert_eq!(
            modern_grant.reenrollment_enrollment_id.as_deref(),
            Some("first-enrollment")
        );

        let stale = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_apply_authoritative_registry_row(
                stale,
                &[],
                Some(1),
                Some("enrollment-a"),
                1,
                false,
            )
            .unwrap();
        drop(store);
        rdv_cli_begin_pairing_ceremony(&path, stale, 500).unwrap();
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        store
            .rdv_apply_authoritative_registry_row(
                stale,
                &[],
                Some(2),
                Some("enrollment-b"),
                2,
                false,
            )
            .unwrap();
        drop(store);
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_with_clock(&path, stale, None, None, || 499).unwrap(),
            RdvPairingConfirmationOutcome::Stale
        );
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert!(store.roster_entry(stale).unwrap().is_none());
        drop(store);

        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn pairing_confirmation_uses_transaction_time_after_replacement() {
        let dir = temp_dir("cli-pairing-transaction-time");
        let path = dir.join("store.db");
        let peer = DeviceKeypair::generate().unwrap().public();
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        drop(store);

        let caller_sampled_at = 100;
        let replacement_expiry = 200;
        let transaction_time = 201;
        assert!(caller_sampled_at < replacement_expiry);
        rdv_cli_begin_pairing_ceremony(&path, peer, replacement_expiry).unwrap();

        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_with_clock(&path, peer, None, None, || transaction_time)
                .unwrap(),
            RdvPairingConfirmationOutcome::Expired,
            "a replacement window that expired before the confirmation transaction must not grant trust"
        );
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert!(store.roster_entry(peer).unwrap().is_none());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn cli_pairing_grant_handles_modern_legacy_moved_and_present_coordinates() {
        let dir = temp_dir("cli-pairing-grant-coordinates");
        let path = dir.join("store.db");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let modern = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_apply_authoritative_registry_row(
                modern,
                &[],
                Some(1),
                Some("first-enrollment"),
                1,
                false,
            )
            .unwrap();
        assert!(store.roster_entry(modern).unwrap().is_none());
        drop(store);

        rdv_cli_begin_pairing_ceremony(&path, modern, 1_000).unwrap();
        let ceremony = rdv_cli_pairing_ceremony(&path, modern).unwrap().unwrap();
        assert_eq!(ceremony.expected_roster_version, 0);
        assert_eq!(
            ceremony.expected_enrollment_id.as_deref(),
            Some("first-enrollment")
        );
        assert!(roster_cli_compare_and_grant(
            &path,
            &modern.to_hex(),
            ceremony.expected_enrollment_id.as_deref(),
            ceremony.expected_roster_version,
        )
        .unwrap());
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let modern_grant = store.roster_entry(modern).unwrap().unwrap();
        assert_eq!(modern_grant.roster_version, 1);
        assert_eq!(
            modern_grant.reenrollment_enrollment_id.as_deref(),
            Some("first-enrollment")
        );

        let moved = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_apply_authoritative_registry_row(
                moved,
                &[],
                Some(1),
                Some("enrollment-a"),
                1,
                false,
            )
            .unwrap();
        drop(store);
        rdv_cli_begin_pairing_ceremony(&path, moved, 1_000).unwrap();
        let stale = rdv_cli_pairing_ceremony(&path, moved).unwrap().unwrap();
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        store
            .rdv_apply_authoritative_registry_row(
                moved,
                &[],
                Some(2),
                Some("enrollment-b"),
                2,
                false,
            )
            .unwrap();
        drop(store);
        assert!(!roster_cli_compare_and_grant(
            &path,
            &moved.to_hex(),
            stale.expected_enrollment_id.as_deref(),
            stale.expected_roster_version,
        )
        .unwrap());
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert!(store.roster_entry(moved).unwrap().is_none());

        let legacy = DeviceKeypair::generate().unwrap().public();
        drop(store);
        rdv_cli_begin_pairing_ceremony(&path, legacy, 1_000).unwrap();
        let legacy_ceremony = rdv_cli_pairing_ceremony(&path, legacy).unwrap().unwrap();
        assert_eq!(legacy_ceremony.expected_enrollment_id, None);
        assert!(roster_cli_compare_and_grant(
            &path,
            &legacy.to_hex(),
            None,
            legacy_ceremony.expected_roster_version,
        )
        .unwrap());
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let legacy_grant = store.roster_entry(legacy).unwrap().unwrap();
        assert_eq!(legacy_grant.roster_version, 1);
        assert_eq!(legacy_grant.reenrollment_enrollment_id, None);

        let present = DeviceKeypair::generate().unwrap().public();
        let mut pending = RosterEntry::local(LocalTrust::Pending, 0);
        pending.reenrollment_enrollment_id = Some("present-enrollment".into());
        store.roster_commit(present, pending).unwrap();
        store
            .rdv_record_supersession(present, 1, "present-enrollment", 1)
            .unwrap();
        drop(store);
        rdv_cli_begin_pairing_ceremony(&path, present, 1_000).unwrap();
        let present_ceremony = rdv_cli_pairing_ceremony(&path, present).unwrap().unwrap();
        assert!(roster_cli_compare_and_grant(
            &path,
            &present.to_hex(),
            present_ceremony.expected_enrollment_id.as_deref(),
            present_ceremony.expected_roster_version,
        )
        .unwrap());
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let present_grant = store.roster_entry(present).unwrap().unwrap();
        assert_eq!(
            present_grant.provenance,
            Provenance::Local(LocalTrust::Verified)
        );
        assert_eq!(present_grant.roster_version, 2);

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn roster_compare_and_grant_refuses_stale_enrollment_or_version() {
        let dir = temp_dir("roster-compare-grant");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let mut pending = RosterEntry::local(LocalTrust::Pending, 0);
        pending.reenrollment_enrollment_id = Some("enrollment-a".into());
        let pending = store.roster_commit(peer, pending).unwrap();
        assert_eq!(pending.roster_version, 1);

        assert!(store
            .roster_compare_and_grant(
                peer,
                "enrollment-a",
                1,
                RosterEntry::local(LocalTrust::Pending, 1),
            )
            .unwrap());
        let granted = store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(granted.provenance, Provenance::Local(LocalTrust::Verified));
        assert_eq!(granted.roster_version, 2);
        assert_eq!(
            granted.reenrollment_enrollment_id.as_deref(),
            Some("enrollment-a")
        );

        assert!(!store
            .roster_compare_and_grant(
                peer,
                "wrong-enrollment",
                2,
                RosterEntry::local(LocalTrust::Pending, 2),
            )
            .unwrap());
        assert_eq!(store.roster_entry(peer).unwrap().unwrap().roster_version, 2);
        assert!(!store
            .roster_compare_and_grant(
                peer,
                "enrollment-a",
                1,
                RosterEntry::local(LocalTrust::Pending, 1),
            )
            .unwrap());
        assert_eq!(store.roster_entry(peer).unwrap().unwrap().roster_version, 2);

        let mut second = RosterEntry::local(LocalTrust::Pending, 0);
        second.reenrollment_enrollment_id = Some("enrollment-b".into());
        let second = store.roster_commit(peer, second).unwrap();
        assert_eq!(second.roster_version, 3);
        assert!(!store
            .roster_compare_and_grant(
                peer,
                "enrollment-a",
                2,
                RosterEntry::local(LocalTrust::Pending, 2),
            )
            .unwrap());
        let current = store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(current.roster_version, 3);
        assert!(!current.effective_verified());
        assert_eq!(
            current.reenrollment_enrollment_id.as_deref(),
            Some("enrollment-b")
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn roster_retirement_removes_roster_and_supersession_and_supports_list_cycle() {
        let dir = temp_dir("roster-retirement-cycle");
        let path = dir.join("store.db");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_record_supersession(peer, 7, "enrollment-a", 11)
            .unwrap();
        drop(store);
        rdv_cli_begin_pairing_ceremony(&path, peer, now_unix_ms().checked_add(60_000).unwrap())
            .unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony(&path, peer).unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let granted = store.roster_get(peer).unwrap().unwrap();

        let listed = rdv_cli_roster_list(&path).unwrap();
        assert_eq!(listed, vec![(peer, granted.clone())]);
        assert_eq!(
            rdv_cli_retire_roster_entry(&path, &peer.to_hex(), granted.roster_version, false)
                .unwrap(),
            RosterRetirementOutcome::Retired
        );
        assert!(rdv_cli_roster_list(&path).unwrap().is_empty());
        assert!(store.roster_get(peer).unwrap().is_none());
        assert!(store.rdv_supersession_for(peer).unwrap().is_none());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn roster_retirement_version_mismatch_preserves_row() {
        let dir = temp_dir("roster-retirement-version");
        let path = dir.join("store.db");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let original = store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();

        assert_eq!(
            rdv_cli_retire_roster_entry(&path, &peer.to_hex(), original.roster_version + 1, false)
                .unwrap(),
            RosterRetirementOutcome::VersionMismatch {
                expected: original.roster_version + 1,
                actual: original.roster_version,
            }
        );
        assert_eq!(store.roster_get(peer).unwrap(), Some(original));

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn roster_retirement_still_configured_preserves_row() {
        let dir = temp_dir("roster-retirement-configured");
        let path = dir.join("store.db");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let original = store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        store
            .rdv_record_supersession(peer, 3, "enrollment-a", 5)
            .unwrap();

        assert_eq!(
            rdv_cli_retire_roster_entry(&path, &peer.to_hex(), original.roster_version, true)
                .unwrap(),
            RosterRetirementOutcome::StillConfigured
        );
        assert_eq!(store.roster_get(peer).unwrap(), Some(original));
        assert!(store.rdv_supersession_for(peer).unwrap().is_some());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn roster_retirement_reports_no_such_row() {
        let dir = temp_dir("roster-retirement-missing");
        let path = dir.join("store.db");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();

        assert_eq!(
            rdv_cli_retire_roster_entry(&path, &peer.to_hex(), 1, false).unwrap(),
            RosterRetirementOutcome::NoSuchRow
        );
        assert!(store.roster_get(peer).unwrap().is_none());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn roster_retirement_preserves_tombstone() {
        let dir = temp_dir("roster-retirement-tombstone");
        let path = dir.join("store.db");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let original = store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        let tombstone = supersession_tombstone(peer, 5, None, "enrollment-a");
        store.rdv_append_tombstone(&tombstone).unwrap();

        assert_eq!(
            rdv_cli_retire_roster_entry(&path, &peer.to_hex(), original.roster_version, false)
                .unwrap(),
            RosterRetirementOutcome::Retired
        );
        assert!(store.roster_get(peer).unwrap().is_none());
        assert_eq!(store.rdv_tombstone_for(peer).unwrap(), Some(tombstone));
        assert!(store.rdv_is_tombstoned(peer).unwrap());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn pairing_window_is_per_peer_replaceable_and_expires_strictly() {
        let dir = temp_dir("pairing-window");
        let desc = descriptor(&dir);
        let store = FedStore::open(&desc).unwrap();
        let first = "11".repeat(32);
        let second = "22".repeat(32);

        store.rdv_upsert_pairing_window(&first, 200).unwrap();
        assert!(store.rdv_pairing_window_open(&first, 199).unwrap());
        assert!(!store.rdv_pairing_window_open(&first, 200).unwrap());
        assert!(!store.rdv_pairing_window_open(&second, 199).unwrap());

        store.rdv_upsert_pairing_window(&first, 400).unwrap();
        assert!(store.rdv_pairing_window_open(&first, 399).unwrap());
        store.rdv_delete_pairing_window(&first).unwrap();
        assert!(!store.rdv_pairing_window_open(&first, 399).unwrap());

        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }
    #[cfg(test)]
    #[test]
    fn rdv_candidate_updates_replace_the_previous_set_and_keep_newest_generation() {
        let dir = temp_dir("rdv-replace");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let old = Candidate {
            kind: fed_core::rdv::CandidateKind::Public,
            provenance: fed_core::rdv::CandidateProvenance::Observed,
            addr: Some("192.0.2.1:7841".to_string()),
            generation: fed_core::rdv::DecimalString::new("1").unwrap(),
            observed_at_ms: fed_core::rdv::DecimalString::new("1000").unwrap(),
            expires_at_ms: fed_core::rdv::DecimalString::new("4102444800000").unwrap(),
        };
        let newest = Candidate {
            generation: fed_core::rdv::DecimalString::new("2").unwrap(),
            addr: Some("192.0.2.2:7841".to_string()),
            ..old.clone()
        };
        store
            .rdv_upsert_candidates(peer, std::slice::from_ref(&old))
            .unwrap();
        store
            .rdv_upsert_candidates(peer, std::slice::from_ref(&newest))
            .unwrap();
        assert_eq!(store.rdv_candidates(peer).unwrap(), vec![newest]);
        assert_eq!(store.rdv_candidates_with_timing(peer).unwrap().len(), 1);
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn rdv_bulk_snapshot_matches_serial_replacement_and_authoritative_purge() {
        let serial_dir = temp_dir("rdv-snapshot-serial");
        let bulk_dir = temp_dir("rdv-snapshot-bulk");
        let serial = FedStore::open(&descriptor(&serial_dir)).unwrap();
        let bulk = FedStore::open(&descriptor(&bulk_dir)).unwrap();
        let new_peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let updated_peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let stale_peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let absent_peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();

        let seed = rdv_candidate("192.0.2.1:7841", 1, 1000);
        for store in [&serial, &bulk] {
            for peer in [updated_peer, stale_peer, absent_peer] {
                store
                    .rdv_upsert_candidates(peer, std::slice::from_ref(&seed))
                    .unwrap();
            }
        }

        let snapshot_candidates = vec![
            vec![rdv_candidate("192.0.2.2:7841", 1, 2000)],
            vec![rdv_candidate("192.0.2.3:7841", 2, 2000)],
            vec![
                rdv_candidate("192.0.2.4:7841", 9, 2000),
                rdv_candidate("192.0.2.4:7841", 3, 3000),
            ],
        ];
        let present = vec![new_peer, updated_peer, stale_peer];
        let rows = present
            .iter()
            .zip(&snapshot_candidates)
            .map(|(peer, candidates)| (*peer, candidates.as_slice()))
            .collect::<Vec<_>>();

        serial.rdv_purge_candidates_absent_from(&present).unwrap();
        for (peer, candidates) in &rows {
            serial.rdv_upsert_candidates(*peer, candidates).unwrap();
        }
        bulk.rdv_apply_registry_snapshot(&rows, &present).unwrap();

        for peer in [new_peer, updated_peer, stale_peer, absent_peer] {
            assert_eq!(
                bulk.rdv_candidates(peer).unwrap(),
                serial.rdv_candidates(peer).unwrap(),
                "bulk snapshot state differs for {}",
                peer.fingerprint()
            );
        }
        assert_eq!(
            bulk.rdv_candidates(stale_peer).unwrap(),
            vec![snapshot_candidates[2][0].clone()],
            "a stale duplicate must not replace the newest candidate generation"
        );
        assert!(bulk.rdv_candidates(absent_peer).unwrap().is_empty());
        assert!(!bulk.rdv_is_tombstoned(absent_peer).unwrap());

        drop(serial);
        drop(bulk);
        std::fs::remove_dir_all(serial_dir).ok();
        std::fs::remove_dir_all(bulk_dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn rdv_bulk_snapshot_uses_one_durable_transaction() {
        let dir = temp_dir("rdv-snapshot-one-commit");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peers = (0..5)
            .map(|_| {
                fed_core::identity::DeviceKeypair::generate()
                    .unwrap()
                    .public()
            })
            .collect::<Vec<_>>();
        let candidates = (0..5)
            .map(|index| {
                vec![rdv_candidate(
                    &format!("192.0.2.{}:7841", index + 10),
                    1,
                    1000,
                )]
            })
            .collect::<Vec<_>>();
        let rows = peers
            .iter()
            .zip(&candidates)
            .map(|(peer, candidates)| (*peer, candidates.as_slice()))
            .collect::<Vec<_>>();
        let commits_before = store.durable_transaction_commit_count();

        store.rdv_apply_registry_snapshot(&rows, &peers).unwrap();

        assert_eq!(
            store.durable_transaction_commit_count() - commits_before,
            1,
            "one registry snapshot must have one durable transaction boundary"
        );
        for (peer, candidates) in rows {
            assert_eq!(store.rdv_candidates(peer).unwrap(), candidates);
        }
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn rdv_snapshot_purge_removes_absent_candidates_without_tombstoning() {
        let dir = temp_dir("rdv-purge");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let present = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let absent = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let candidate = Candidate {
            kind: fed_core::rdv::CandidateKind::Public,
            provenance: fed_core::rdv::CandidateProvenance::Observed,
            addr: Some("192.0.2.3:7841".to_string()),
            generation: fed_core::rdv::DecimalString::new("1").unwrap(),
            observed_at_ms: fed_core::rdv::DecimalString::new("1000").unwrap(),
            expires_at_ms: fed_core::rdv::DecimalString::new("4102444800000").unwrap(),
        };
        store
            .rdv_upsert_candidates(absent, std::slice::from_ref(&candidate))
            .unwrap();
        store
            .rdv_upsert_candidates(present, std::slice::from_ref(&candidate))
            .unwrap();
        store.rdv_purge_candidates_absent_from(&[present]).unwrap();
        assert!(store.rdv_candidates(absent).unwrap().is_empty());
        assert_eq!(store.rdv_candidates(present).unwrap(), vec![candidate]);
        assert!(!store.rdv_is_tombstoned(absent).unwrap());
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn rdv_join_ack_outbox_clears_only_after_receipt() {
        let dir = temp_dir("rdv-ack-outbox");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let device = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        store
            .rdv_insert_join_notice("join-1", device, "phone", "ios", "1000", "")
            .unwrap();
        let shown = || rdv_cli_unanswered_join_notices(&dir.join("store.db")).unwrap();
        assert_eq!(shown().len(), 1);
        assert_eq!(
            rdv_cli_request_join_acks(&dir.join("store.db"), &device.fingerprint(), 2000,).unwrap(),
            1
        );
        assert!(
            shown().is_empty(),
            "the person has answered, although the service hasn't confirmed it yet"
        );
        assert_eq!(store.rdv_ack_outbox().unwrap().len(), 1);
        assert!(store.rdv_join_notices().unwrap()[0].acked_at_ms.is_none());
        store.rdv_mark_join_receipt("join-1", 3000).unwrap();
        assert!(store.rdv_ack_outbox().unwrap().is_empty());
        assert_eq!(store.rdv_join_notices().unwrap()[0].acked_at_ms, Some(3000));
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn successful_relay_attempt_records_service_and_local_clock_stamps() {
        let dir = temp_dir("relay-attempt-success");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let row_id = store
            .rdv_begin_relay_attempt("pipe-success", "1000", 1001)
            .unwrap();
        store
            .rdv_mark_relay_attempt_dial_started(row_id, 1002, 1)
            .unwrap();
        store
            .rdv_finish_relay_attempt(row_id, RelayAttemptOutcome::Success)
            .unwrap();

        let rows = store.rdv_relay_attempts().unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.pipe_id, "pipe-success");
        assert_eq!(row.service_issued_at_ms, "1000");
        assert_eq!(row.local_grant_received_at_ms, 1001);
        assert_eq!(row.local_dial_started_at_ms, Some(1002));
        assert_eq!(row.receipt_to_dial_monotonic_ms, Some(1));
        assert_eq!(row.outcome.as_deref(), Some("success"));
        assert!(row.failure_class.is_none());
        assert!(row.relay_close_code.is_none());
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn relay_attempt_pipe_stamps_round_trip_and_remain_null_when_unset() {
        let dir = temp_dir("relay-attempt-pipe-stamps");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let row_id = store
            .rdv_begin_relay_attempt("pipe-ready", "1000", 1001)
            .unwrap();
        store
            .rdv_mark_relay_attempt_dial_started(row_id, 1002, 1)
            .unwrap();
        store
            .rdv_mark_relay_attempt_stage(row_id, RelayAttemptStage::PipeOpen, 1003)
            .unwrap();
        store
            .rdv_mark_relay_attempt_stage(row_id, RelayAttemptStage::RelayReady, 1004)
            .unwrap();
        store
            .rdv_finish_relay_attempt(row_id, RelayAttemptOutcome::Success)
            .unwrap();
        store
            .rdv_begin_relay_attempt("pipe-unset", "2000", 2001)
            .unwrap();
        drop(store);

        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let rows = store.rdv_relay_attempts().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].local_pipe_open_at_ms, Some(1003));
        assert_eq!(rows[0].local_relay_ready_at_ms, Some(1004));
        assert_eq!(rows[1].local_pipe_open_at_ms, None);
        assert_eq!(rows[1].local_relay_ready_at_ms, None);
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn refused_relay_attempt_records_4004_site_not_only_code() {
        let dir = temp_dir("relay-attempt-refusal");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let row_id = store
            .rdv_begin_relay_attempt("pipe-refused", "1000", 1001)
            .unwrap();
        store
            .rdv_finish_relay_attempt(
                row_id,
                RelayAttemptOutcome::Failure {
                    class: "relay_closed".to_string(),
                    relay_close_code: Some(4004),
                    relay_refusal_site: Some("consumed".to_string()),
                    relay_close_stage: Some("challenge".to_string()),
                },
            )
            .unwrap();

        let row = store.rdv_relay_attempts().unwrap().pop().unwrap();
        assert_eq!(row.outcome.as_deref(), Some("failure"));
        assert_eq!(row.failure_class.as_deref(), Some("relay_closed"));
        assert_eq!(row.relay_close_code, Some(4004));
        assert_eq!(row.relay_refusal_site.as_deref(), Some("consumed"));
        assert_eq!(row.relay_close_stage.as_deref(), Some("challenge"));
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn two_relay_attempts_in_one_session_append_two_rows() {
        let dir = temp_dir("relay-attempt-per-attempt");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let first = store
            .rdv_begin_relay_attempt("pipe-reused", "1000", 1001)
            .unwrap();
        let second = store
            .rdv_begin_relay_attempt("pipe-reused", "1000", 1002)
            .unwrap();
        store
            .rdv_finish_relay_attempt(first, RelayAttemptOutcome::Success)
            .unwrap();
        store
            .rdv_finish_relay_attempt(second, RelayAttemptOutcome::Success)
            .unwrap();

        let rows = store.rdv_relay_attempts().unwrap();
        assert_eq!(
            rows.len(),
            2,
            "attempts must append instead of upserting by session"
        );
        assert_eq!(
            rows.iter().map(|row| row.row_id).collect::<Vec<_>>(),
            vec![first, second]
        );
        assert!(rows.iter().all(|row| row.pipe_id == "pipe-reused"));
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn relay_retention_reclaims_only_stale_prior_process_attempts_without_outcomes() {
        let dir = temp_dir("orphaned-relay-retention");
        let descriptor = descriptor(&dir);
        let store = FedStore::open(&descriptor).unwrap();
        let orphan = store.rdv_begin_relay_attempt("orphan", "1", 1).unwrap();
        let recent = store.rdv_begin_relay_attempt("recent", "2", 200).unwrap();
        drop(store);

        let store = FedStore::open(&descriptor).unwrap();
        let current = store.rdv_begin_relay_attempt("current", "1", 1).unwrap();
        assert_eq!(store.rdv_relay_attempt_prune_batch(100, 10, 7, 1).unwrap(), 1);
        let remaining = store.rdv_relay_attempts().unwrap();
        assert_eq!(remaining.len(), 2);
        assert!(remaining.iter().all(|row| row.row_id != orphan));
        assert!(remaining.iter().any(|row| row.row_id == recent));
        assert!(remaining.iter().any(|row| row.row_id == current));
        assert_eq!(store.rdv_relay_attempt_prune_batch(300, 10, 7, 1).unwrap(), 1);
        let remaining = store.rdv_relay_attempts().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].row_id, current);
    }

    #[test]
    fn relay_attempt_retention_evicts_oldest_terminal_rows_and_keeps_live_attempts() {
        let dir = temp_dir("relay-attempt-retention");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let live = store
            .rdv_begin_relay_attempt("live-oldest", "1000", 1)
            .unwrap();
        let oldest_terminal = store
            .rdv_begin_relay_attempt("terminal-oldest", "1000", 2)
            .unwrap();
        let newer_terminal = store
            .rdv_begin_relay_attempt("terminal-newer", "1000", 3)
            .unwrap();
        let newest_terminal = store
            .rdv_begin_relay_attempt("terminal-newest", "1000", 4)
            .unwrap();
        for row_id in [oldest_terminal, newer_terminal, newest_terminal] {
            store
                .rdv_finish_relay_attempt(row_id, RelayAttemptOutcome::Success)
                .unwrap();
        }

        // Age-based pruning selects the oldest completed row while leaving the
        // older live row alone; only terminal rows are eligible for eviction.
        assert_eq!(
            store.rdv_relay_attempt_prune_batch(3, 10, 8, 10).unwrap(),
            1
        );
        assert_eq!(
            store
                .rdv_relay_attempts()
                .unwrap()
                .iter()
                .map(|row| row.row_id)
                .collect::<Vec<_>>(),
            vec![live, newer_terminal, newest_terminal]
        );
        // Cap pressure then removes the remaining completed rows in their local
        // receipt order, even though the live attempt is the oldest row overall.
        assert_eq!(store.rdv_relay_attempt_prune_batch(0, 2, 1, 10).unwrap(), 2);
        let rows = store.rdv_relay_attempts().unwrap();
        assert_eq!(
            rows.iter().map(|row| row.row_id).collect::<Vec<_>>(),
            vec![live]
        );
        assert!(
            rows[0].outcome.is_none(),
            "a live attempt must never be evicted"
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    fn assert_usage_matches_rows(store: &FedStore, peer_fp: &str) {
        let expected = store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*),
                            COALESCE(SUM(CASE WHEN state = 'admitted' THEN reservation_bytes ELSE 0 END), 0),
                            COALESCE(SUM(CASE WHEN state = 'recorded' THEN LENGTH(outcome_body) ELSE 0 END), 0)
                     FROM dedup_ledger WHERE peer_fp = ?1",
                    rusqlite::params![peer_fp],
                    |row| {
                        Ok(LedgerUsage {
                            row_count: row.get::<_, i64>(0)? as u64,
                            reserved_bytes: row.get::<_, i64>(1)? as u64,
                            settled_bytes: row.get::<_, i64>(2)? as u64,
                        })
                    },
                )
            })
            .unwrap();
        assert_eq!(store.ledger_usage(peer_fp).unwrap(), expected);
    }
    #[cfg(test)]
    #[test]
    fn ledger_counter_reserves_converts_and_prunes_exactly_once() {
        let dir = temp_dir("ledger-counter-lifecycle");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-counter";
        let effect = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 1,
        };

        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                10,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        assert_eq!(
            store.ledger_usage(peer_fp).unwrap(),
            LedgerUsage {
                row_count: 1,
                reserved_bytes: 10,
                settled_bytes: 0,
            }
        );
        store
            .ledger_record(peer_fp, &effect, "response", b"abc", false, 0)
            .unwrap();
        assert_eq!(
            store.ledger_usage(peer_fp).unwrap(),
            LedgerUsage {
                row_count: 1,
                reserved_bytes: 0,
                settled_bytes: 3,
            }
        );
        store
            .ledger_record(peer_fp, &effect, "response", b"abc", false, 0)
            .unwrap();
        assert!(matches!(
            store.ledger_record(peer_fp, &effect, "response", b"different", false, 0),
            Err(LedgerRecordError::Conflict)
        ));
        store
            .ledger_note_confirmed_watermark(peer_fp, &effect)
            .unwrap();
        assert_eq!(
            store
                .ledger_prune(peer_fp, &effect.incarnation, effect.seq, 0)
                .unwrap(),
            Some(effect.seq)
        );
        assert_eq!(store.ledger_usage(peer_fp).unwrap(), LedgerUsage::default());
        assert_usage_matches_rows(&store, peer_fp);

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn abandonment_releases_reservation_but_retains_unrecordable_row() {
        let dir = temp_dir("ledger-counter-abandon");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-abandon";
        let effect = EffectRef {
            incarnation: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_string(),
            seq: 7,
        };
        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                8,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store.abandon_admitted(peer_fp, &effect).unwrap();
        store
            .ledger_note_confirmed_watermark(
                peer_fp,
                &EffectRef {
                    incarnation: effect.incarnation.clone(),
                    seq: 0,
                },
            )
            .unwrap();

        assert_eq!(
            store.ledger_usage(peer_fp).unwrap(),
            LedgerUsage {
                row_count: 1,
                reserved_bytes: 0,
                settled_bytes: 0,
            }
        );
        assert_eq!(
            store.ledger_lookup(peer_fp, &effect).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false
            }
        );
        assert!(matches!(
            store.ledger_record(peer_fp, &effect, "response", b"ok", false, 0),
            Err(LedgerRecordError::UnreservedOrphan)
        ));
        assert_eq!(store.queued_orphan_releases(peer_fp), 0);
        assert_usage_matches_rows(&store, peer_fp);

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn queued_orphan_existence_uses_the_peer_contiguous_range() {
        let dir = temp_dir("queued-orphan-existence");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = EffectRef {
            incarnation: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_string(),
            seq: 1,
        };

        assert!(!store.has_queued_orphan_releases("peer-b").unwrap());
        store.abandon_admitted("peer-b", &effect).unwrap();
        assert!(store.has_queued_orphan_releases("peer-b").unwrap());
        assert!(!store.has_queued_orphan_releases("peer-a").unwrap());
        assert!(!store.has_queued_orphan_releases("peer-c").unwrap());

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn pending_release_keys_returns_only_one_peers_contiguous_range() {
        let dir = temp_dir("pending-release-range");
        let store = FedStore::open(&descriptor(&dir)).unwrap();

        for seq in 1..=2 {
            store
                .abandon_admitted(
                    "aa",
                    &EffectRef {
                        incarnation: format!("aa-{seq}"),
                        seq,
                    },
                )
                .unwrap();
        }
        for seq in 1..=3 {
            store
                .abandon_admitted(
                    "bb",
                    &EffectRef {
                        incarnation: format!("bb-{seq}"),
                        seq,
                    },
                )
                .unwrap();
        }
        store
            .abandon_admitted(
                "bb0",
                &EffectRef {
                    incarnation: "bb0-1".to_string(),
                    seq: 1,
                },
            )
            .unwrap();
        store
            .abandon_admitted(
                "bbx",
                &EffectRef {
                    incarnation: "bbx-1".to_string(),
                    seq: 1,
                },
            )
            .unwrap();
        store
            .abandon_admitted(
                "cc",
                &EffectRef {
                    incarnation: "cc-1".to_string(),
                    seq: 1,
                },
            )
            .unwrap();

        let actual = store.pending_release_keys("bb").unwrap();
        let expected = BTreeSet::from([
            LedgerKey {
                peer_fp: "bb".to_string(),
                incarnation: "bb-1".to_string(),
                seq: 1,
            },
            LedgerKey {
                peer_fp: "bb".to_string(),
                incarnation: "bb-2".to_string(),
                seq: 2,
            },
            LedgerKey {
                peer_fp: "bb".to_string(),
                incarnation: "bb-3".to_string(),
                seq: 3,
            },
        ]);

        assert_eq!(actual.len(), 3);
        assert_eq!(actual.into_iter().collect::<BTreeSet<_>>(), expected);

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn reopen_rebuilds_orphan_release_queue_and_next_transaction_drains_it() {
        let dir = temp_dir("ledger-counter-rebuild");
        let desc = descriptor(&dir);
        let peer_fp = "peer-rebuild";
        let effect = EffectRef {
            incarnation: "cccccccc-cccc-4ccc-8ccc-cccccccccccc".to_string(),
            seq: 2,
        };
        {
            let store = FedStore::open(&desc).unwrap();
            store
                .ledger_admit_typed(
                    peer_fp,
                    &effect,
                    12,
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
        assert_eq!(store.queued_orphan_releases(peer_fp), 1);
        store
            .ledger_meta_set(peer_fp, &effect.incarnation, &LedgerMeta::default())
            .unwrap();
        assert_eq!(store.queued_orphan_releases(peer_fp), 0);
        assert_eq!(store.ledger_usage(peer_fp).unwrap().reserved_bytes, 0);
        assert_eq!(
            store.ledger_lookup(peer_fp, &effect).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false
            }
        );
        assert_usage_matches_rows(&store, peer_fp);

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn migration_backfills_actual_settled_bytes_and_zero_legacy_reservations() {
        let dir = temp_dir("ledger-counter-migration");
        let desc = descriptor(&dir);
        let legacy = open_sqlite(&desc).unwrap();
        legacy.migrate("fed", &MIGRATIONS[..8]).unwrap();
        legacy
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO dedup_ledger
                     (peer_fp, incarnation, seq, state, outcome_kind, outcome_body,
                      admitted_ms, recorded_ms, admitted_reachable_ms, recorded_reachable_ms)
                     VALUES ('peer-migration', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 1,
                             'recorded', 'response', x'010203', 0, 0, 0, 0)",
                    [],
                )?;
                conn.execute(
                    "INSERT INTO dedup_ledger
                     (peer_fp, incarnation, seq, state, outcome_kind, outcome_body,
                      admitted_ms, recorded_ms, admitted_reachable_ms, recorded_reachable_ms)
                     VALUES ('peer-migration', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 2,
                             'admitted', NULL, NULL, 0, NULL, 0, NULL)",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        drop(legacy);

        let store = FedStore::open(&desc).unwrap();
        assert_eq!(
            store.ledger_usage("peer-migration").unwrap(),
            LedgerUsage {
                row_count: 2,
                reserved_bytes: 0,
                settled_bytes: 3,
            }
        );
        let reservations = store
            .store
            .with_conn(|conn| {
                let mut statement = conn.prepare(
                    "SELECT reservation_bytes FROM dedup_ledger
                     WHERE peer_fp = 'peer-migration' ORDER BY seq",
                )?;
                let values = statement
                    .query_map([], |row| row.get::<_, i64>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(values)
            })
            .unwrap();
        assert_eq!(reservations, vec![0, 0]);

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn v29_maps_incarnations_without_touching_dedup_rows() {
        let dir = temp_dir("ledger-incarnation-generation-v29");
        let desc = descriptor(&dir);
        let legacy = open_sqlite(&desc).unwrap();
        legacy.migrate("fed", &MIGRATIONS[..28]).unwrap();
        legacy
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO dedup_ledger
                     (peer_fp, incarnation, seq, state, outcome_kind, outcome_body, admitted_ms,
                      recorded_ms, admitted_reachable_ms, recorded_reachable_ms, reservation_bytes)
                     VALUES ('peer-v29', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 1,
                             'recorded', 'response', x'01', 0, 0, 0, 0, 0)",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        legacy.migrate("fed", &MIGRATIONS[28..]).unwrap();
        legacy
            .with_conn(|conn| {
                let mapped: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM ledger_incarnation_generation",
                    [],
                    |row| row.get(0),
                )?;
                let dedup_rows: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM dedup_ledger WHERE peer_fp = 'peer-v29'",
                    [],
                    |row| row.get(0),
                )?;
                let dedup_columns = conn
                    .prepare("PRAGMA table_info(dedup_ledger)")?
                    .query_map([], |row| row.get::<_, String>(1))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                assert_eq!(mapped, 0, "v29 must not backfill incarnation mappings");
                assert_eq!(dedup_rows, 1, "v29 must retain existing dedup rows");
                assert!(
                    !dedup_columns.contains(&"attested_generation".to_string()),
                    "v29 must not add a per-row generation stamp"
                );
                Ok(())
            })
            .unwrap();

        drop(legacy);
        std::fs::remove_dir_all(dir).ok();
    }
    /// A store an older daemon migrated may already hold the ceremony table the
    /// CLI used to create, with or without the pinned machine-id column. The
    /// v34 migration must apply on either and leave the shape the ceremony
    /// writes; before it, the ceremony refuses by name instead of creating the
    /// table itself.
    #[cfg(test)]
    #[test]
    fn v34_owns_the_pairing_ceremony_table_whatever_an_older_cli_left() {
        for (tag, cli_created) in [
            ("v34-no-table", None),
            (
                "v34-pre-pin-table",
                Some(
                    "CREATE TABLE rdv_pairing_ceremonies (
                         peer_pubkey_hex TEXT PRIMARY KEY,
                         expected_enrollment_id TEXT NULL,
                         expected_roster_version INTEGER NOT NULL
                     )",
                ),
            ),
            (
                "v34-pinned-table",
                Some(
                    "CREATE TABLE rdv_pairing_ceremonies (
                         peer_pubkey_hex TEXT PRIMARY KEY,
                         expected_enrollment_id TEXT NULL,
                         expected_roster_version INTEGER NOT NULL,
                         expected_machine_id TEXT NULL
                     )",
                ),
            ),
        ] {
            let dir = temp_dir(tag);
            let path = dir.join("store.db");
            let peer = DeviceKeypair::generate().unwrap().public();
            let legacy = open_sqlite(&descriptor(&dir)).unwrap();
            legacy.migrate("fed", &MIGRATIONS[..33]).unwrap();
            if let Some(ddl) = cli_created {
                legacy
                    .with_conn(|conn| {
                        conn.execute_batch(ddl)?;
                        Ok(())
                    })
                    .unwrap();
            }
            if cli_created.is_none() {
                let error = rdv_cli_begin_pairing_ceremony(&path, peer, u64::MAX >> 2)
                    .unwrap_err()
                    .to_string();
                assert!(error.contains("predates schema v34"), "{tag}: {error}");
            }
            legacy.migrate("fed", &MIGRATIONS[33..]).unwrap();
            drop(legacy);

            rdv_cli_begin_pairing_ceremony(&path, peer, u64::MAX >> 2).unwrap();
            assert_eq!(
                rdv_cli_confirm_pairing_ceremony(&path, peer).unwrap(),
                RdvPairingConfirmationOutcome::Granted,
                "{tag}"
            );
            std::fs::remove_dir_all(dir).ok();
        }
    }
    /// v36 keeps a withheld name and drops a record in the replaced
    /// single-generation shape, which cannot be split into per-kind versions
    /// without inventing them; a row left with nothing to hold goes.
    #[cfg(test)]
    #[test]
    fn v36_keeps_withheld_names_and_drops_single_generation_records() {
        let dir = temp_dir("v36-migration");
        let legacy = open_sqlite(&descriptor(&dir)).unwrap();
        legacy.migrate("fed", &MIGRATIONS[..35]).unwrap();
        let (withheld, recorded, orphan) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        legacy
            .with_conn(|conn| {
                for peer in [&withheld, &recorded] {
                    conn.execute(
                        "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch)
                         VALUES (?1, 'local_verified', 1, 0)",
                        [peer],
                    )?;
                }
                // An orphan, as a connection not enforcing the cascade could
                // have left one: its roster row is gone.
                conn.execute_batch("PRAGMA foreign_keys = OFF")?;
                conn.execute(
                    "INSERT INTO peer_facts VALUES (?1, NULL, NULL, 1, 30)",
                    [&orphan],
                )?;
                conn.execute(
                    "INSERT INTO peer_facts VALUES (?1, NULL, NULL, 1, 10)",
                    [&withheld],
                )?;
                conn.execute(
                    "INSERT INTO peer_facts VALUES (?1, '{\"seal_x25519\":\"00\"}', 3, 0, 20)",
                    [&recorded],
                )?;
                conn.execute_batch("PRAGMA foreign_keys = ON")
            })
            .unwrap();
        legacy.migrate("fed", &MIGRATIONS[35..]).unwrap();
        let (facts, keys): (Vec<(String, i64, i64)>, i64) = legacy
            .with_conn(|conn| {
                let mut statement = conn.prepare(
                    "SELECT peer_pubkey_hex, name_withheld, updated_at_ms FROM peer_facts",
                )?;
                let facts = statement
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let keys =
                    conn.query_row("SELECT COUNT(*) FROM peer_keys", [], |row| row.get(0))?;
                Ok((facts, keys))
            })
            .unwrap();
        assert_eq!(facts, vec![(withheld, 1, 10)]);
        assert_eq!(keys, 0);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn record_rejects_oversize_and_counter_underflow_without_mutation() {
        let dir = temp_dir("ledger-counter-invariants");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-invariants";
        let effect = EffectRef {
            incarnation: "dddddddd-dddd-4ddd-8ddd-dddddddddddd".to_string(),
            seq: 1,
        };
        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                2,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        assert!(matches!(
            store.ledger_record(peer_fp, &effect, "response", b"abc", false, 0),
            Err(LedgerRecordError::ReservationExceeded {
                reservation: 2,
                actual: 3
            })
        ));
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE ledger_peer_usage SET reserved_bytes = 0 WHERE peer_fp = ?1",
                    rusqlite::params![peer_fp],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            store.ledger_record(peer_fp, &effect, "response", b"ok", false, 0),
            Err(LedgerRecordError::Store(_))
        ));
        assert_eq!(
            store.ledger_lookup(peer_fp, &effect).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false
            }
        );

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn intra_transaction_faults_leave_rows_and_counters_equal_after_reopen() {
        let dir = temp_dir("ledger-counter-atomicity");
        let desc = descriptor(&dir);
        let peer_fp = "peer-atomicity";
        let effect = EffectRef {
            incarnation: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee".to_string(),
            seq: 1,
        };
        let store = FedStore::open(&desc).unwrap();
        store
            .fault_hooks()
            .arm(FaultPoint::AfterLedgerAdmitRowBeforeCounter);
        assert!(store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                9,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true
            )
            .is_err());
        assert_eq!(store.ledger_usage(peer_fp).unwrap(), LedgerUsage::default());
        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                9,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .fault_hooks()
            .arm(FaultPoint::AfterLedgerRecordRowBeforeCounter);
        assert!(matches!(
            store.ledger_record(peer_fp, &effect, "response", b"ok", false, 0),
            Err(LedgerRecordError::Store(_))
        ));
        assert_eq!(store.ledger_usage(peer_fp).unwrap().reserved_bytes, 9);
        store
            .ledger_record(peer_fp, &effect, "response", b"ok", false, 0)
            .unwrap();
        store
            .ledger_note_confirmed_watermark(peer_fp, &effect)
            .unwrap();
        store
            .fault_hooks()
            .arm(FaultPoint::AfterLedgerPruneRowsBeforeCounter);
        assert!(store
            .ledger_prune(peer_fp, &effect.incarnation, effect.seq, 0)
            .is_err());
        drop(store);

        let store = FedStore::open(&desc).unwrap();
        assert_usage_matches_rows(&store, peer_fp);
        assert!(matches!(
            store.ledger_lookup(peer_fp, &effect).unwrap(),
            LedgerAnswer::Recorded { .. }
        ));
        store.fault_hooks().arm(FaultPoint::BeforeLedgerCommit);
        let second = EffectRef { seq: 2, ..effect };
        assert!(store
            .ledger_admit_typed(
                peer_fp,
                &second,
                9,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true
            )
            .is_err());
        assert_usage_matches_rows(&store, peer_fp);

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn typed_admission_makes_reserved_bytes_a_real_quota() {
        let dir = temp_dir("typed-byte-quota");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let boot_commits = store.durable_transaction_commit_count();
        let peer = "peer-byte-quota";
        let incarnation = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let mut acquired = 0_u64;

        for seq in 1..=2 {
            let effect = EffectRef {
                incarnation: incarnation.to_string(),
                seq,
            };
            let result = store
                .ledger_admit_typed(peer, &effect, 10, 10, 20, 0, None, &mut || {
                    acquired += 1;
                    true
                })
                .unwrap();
            assert_eq!(result.decision, LedgerAdmitDecision::Admit);
            assert!(result.committed);
        }
        let refused = EffectRef {
            incarnation: incarnation.to_string(),
            seq: 3,
        };
        let result = store
            .ledger_admit_typed(peer, &refused, 10, 10, 20, 0, None, &mut || {
                acquired += 1;
                true
            })
            .unwrap();
        assert_eq!(
            result,
            LedgerAdmitResult {
                decision: LedgerAdmitDecision::LedgerFull {
                    reservation_driven: true,
                    lasting: false,
                },
                committed: false,
            }
        );
        assert_eq!(acquired, 2, "quota refusal must not acquire a permit");
        assert_eq!(
            store.ledger_usage(peer).unwrap(),
            LedgerUsage {
                row_count: 2,
                reserved_bytes: 20,
                settled_bytes: 0,
            }
        );
        assert_eq!(
            store.ledger_lookup(peer, &refused).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true
            },
            "quota refusal must not create a dedup row"
        );
        assert_eq!(store.durable_transaction_commit_count(), boot_commits + 2);
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn typed_quota_check_is_serialized_across_distinct_origin_incarnations() {
        let dir = temp_dir("typed-byte-quota-race");
        let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
        let start = Arc::new(Barrier::new(3));
        let acquired = Arc::new(AtomicUsize::new(0));
        let mut workers = Vec::new();
        for (seq, incarnation) in [
            (1, "11111111-1111-4111-8111-111111111111"),
            (2, "22222222-2222-4222-8222-222222222222"),
        ] {
            let store = Arc::clone(&store);
            let start = Arc::clone(&start);
            let acquired = Arc::clone(&acquired);
            workers.push(std::thread::spawn(move || {
                let effect = EffectRef {
                    incarnation: incarnation.to_string(),
                    seq,
                };
                start.wait();
                store
                    .ledger_admit_typed("peer-race", &effect, 10, 10, 10, 0, None, &mut || {
                        acquired.fetch_add(1, Ordering::SeqCst);
                        true
                    })
                    .unwrap()
            }));
        }
        start.wait();
        let results = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            results
                .iter()
                .filter(|result| result.decision == LedgerAdmitDecision::Admit)
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(
                    result.decision,
                    LedgerAdmitDecision::LedgerFull {
                        reservation_driven: true,
                        lasting: false,
                    }
                ))
                .count(),
            1
        );
        assert_eq!(acquired.load(Ordering::SeqCst), 1);
        assert_eq!(store.ledger_usage("peer-race").unwrap().reserved_bytes, 10);
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn typed_admission_moves_replayed_body_and_fences_exact_admitted_row() {
        let dir = temp_dir("typed-admission-owned-row");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "peer-owned-row";
        let incarnation = "abababab-abab-4bab-8bab-abababababab";
        let recorded = EffectRef {
            incarnation: incarnation.to_string(),
            seq: 1,
        };
        let body = (0..4096)
            .map(|offset| ((offset * 17 + 3) % 251) as u8)
            .collect::<Vec<_>>();
        let body_len = body.len() as u64;

        let first = store
            .ledger_admit_typed(
                peer,
                &recorded,
                body_len,
                10,
                body_len,
                0,
                None,
                &mut || true,
            )
            .unwrap();
        assert_eq!(first.decision, LedgerAdmitDecision::Admit);
        assert!(first.committed);
        store
            .ledger_record(peer, &recorded, "response", &body, false, 0)
            .unwrap();

        let replay = store
            .ledger_admit_typed(peer, &recorded, body_len, 0, 0, 0, None, &mut || {
                panic!("recorded replay must precede quota and slot acquisition")
            })
            .unwrap();
        assert!(!replay.committed);
        match replay.decision {
            LedgerAdmitDecision::ReplayRecorded {
                kind,
                body: replayed_body,
                ..
            } => {
                assert_eq!(kind, "response");
                assert_eq!(
                    replayed_body, body,
                    "moving the owned SQLite row must preserve every outcome byte"
                );
            }
            decision => panic!("recorded duplicate returned {decision:?} instead of replay"),
        }

        let admitted = EffectRef {
            incarnation: incarnation.to_string(),
            seq: 2,
        };
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO dedup_ledger
                     (peer_fp, incarnation, seq, state, outcome_kind, outcome_body,
                      admitted_ms, recorded_ms, admitted_reachable_ms, recorded_reachable_ms,
                      reservation_bytes)
                     VALUES (?1, ?2, ?3, 'admitted', NULL, NULL, 0, NULL, 0, NULL, 37)",
                    rusqlite::params![peer, admitted.incarnation, admitted.seq as i64],
                )?;
                conn.execute(
                    "UPDATE ledger_peer_usage
                     SET row_count = row_count + 1, reserved_bytes = reserved_bytes + 37
                     WHERE peer_fp = ?1",
                    rusqlite::params![peer],
                )?;
                Ok(())
            })
            .unwrap();

        let duplicate = store
            .ledger_admit_typed(peer, &admitted, 37, 0, 0, 0, None, &mut || {
                panic!("exact admitted duplicate must be fenced before quota and slot acquisition")
            })
            .unwrap();
        assert_eq!(duplicate.decision, LedgerAdmitDecision::Fenced);
        assert!(!duplicate.committed);

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn typed_admission_orders_dedup_quota_and_slot_before_insert() {
        let dir = temp_dir("typed-admission-order");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let first = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 1,
        };
        let mut acquire = || true;
        assert!(
            store
                .ledger_admit_typed("peer-order", &first, 5, 10, 5, 0, None, &mut acquire)
                .unwrap()
                .committed
        );
        store
            .ledger_record("peer-order", &first, "response", b"ok", false, 0)
            .unwrap();

        let replay = store
            .ledger_admit_typed("peer-order", &first, 5, 0, 0, 0, None, &mut || {
                panic!("replay must precede quota and slot acquisition")
            })
            .unwrap();
        assert!(matches!(
            replay.decision,
            LedgerAdmitDecision::ReplayRecorded { .. }
        ));
        let second = EffectRef {
            incarnation: first.incarnation.clone(),
            seq: 2,
        };
        let full = store
            .ledger_admit_typed("peer-order", &second, 5, 10, 2, 0, None, &mut || {
                panic!("quota refusal must precede slot acquisition")
            })
            .unwrap();
        assert!(matches!(
            full.decision,
            LedgerAdmitDecision::LedgerFull { .. }
        ));
        let busy = store
            .ledger_admit_typed("peer-order", &second, 5, 10, 10, 0, None, &mut || false)
            .unwrap();
        assert_eq!(busy.decision, LedgerAdmitDecision::Busy);
        assert!(!busy.committed);
        assert_eq!(
            store.ledger_lookup("peer-order", &second).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true
            }
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

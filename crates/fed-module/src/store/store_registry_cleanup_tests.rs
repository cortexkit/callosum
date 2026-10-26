// Registry hints, account membership, roster writers, ledger pruning and
// tombstone summaries: regressions for the store's rendezvous-registry and
// pairing paths.

use super::*;
use std::sync::Mutex as StdMutex;

fn store_at(tag: &str) -> (std::path::PathBuf, FedStore) {
    let dir = temp_dir(tag);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    (dir, store)
}

fn listed_devices(dir: &std::path::Path) -> Vec<(PublicKey, String, String)> {
    rdv_cli_registry_pairing_devices(&dir.join("store.db"))
        .unwrap()
        .into_iter()
        .map(|device| (device.public_key, device.name, device.platform))
        .collect()
}

fn candidate_of(kind: fed_core::rdv::CandidateKind, addr: &str) -> Candidate {
    Candidate {
        kind,
        ..rdv_candidate(addr, 1, 1)
    }
}

#[test]
fn an_unusable_platform_hint_keeps_the_device_selectable_by_name() {
    let (dir, store) = store_at("registry-invalid-platform");
    let good = DeviceKeypair::generate().unwrap().public();
    let empty = DeviceKeypair::generate().unwrap().public();
    let non_ascii = DeviceKeypair::generate().unwrap().public();
    let by_row = DeviceKeypair::generate().unwrap().public();
    store
        .rdv_apply_authoritative_registry_snapshot_with_names(
            &[
                (good, &[], None, None, false),
                (empty, &[], None, None, false),
                (non_ascii, &[], None, None, false),
            ],
            1,
            &[(good, "macos"), (empty, ""), (non_ascii, "macOS \u{2013} Sequoia")],
            &[(good, "Good"), (empty, "Empty"), (non_ascii, "Dash")],
        )
        .unwrap();
    store
        .rdv_apply_authoritative_registry_row_with_name(
            (by_row, &[], None, None, false),
            2,
            Some(""),
            Some("Row"),
        )
        .unwrap();
    assert_eq!(store.rdv_registry_platform(good).unwrap().as_deref(), Some("macos"));
    for unknown in [empty, non_ascii, by_row] {
        assert_eq!(
            store.rdv_registry_platform(unknown).unwrap(),
            None,
            "an unusable platform hint reads as unknown"
        );
    }
    drop(store);
    let mut listed = listed_devices(&dir);
    listed.sort_by(|a, b| a.1.cmp(&b.1));
    assert_eq!(
        listed,
        vec![
            (non_ascii, "Dash".to_string(), String::new()),
            (empty, "Empty".to_string(), String::new()),
            (good, "Good".to_string(), "macos".to_string()),
            (by_row, "Row".to_string(), String::new()),
        ],
        "a device whose platform hint is unusable must stay selectable by its registry name"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_removed_delta_keeps_a_rostered_peers_platform_hint_like_a_snapshot_does() {
    let (dir, store) = store_at("registry-withdraw-rostered");
    let rostered = DeviceKeypair::generate().unwrap().public();
    let stranger = DeviceKeypair::generate().unwrap().public();
    store
        .roster_commit(rostered, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    store
        .rdv_apply_authoritative_registry_snapshot_with_names(
            &[
                (rostered, &[], None, None, false),
                (stranger, &[], None, None, false),
            ],
            1,
            &[(rostered, "macos"), (stranger, "linux")],
            &[(rostered, "Paired"), (stranger, "Stranger")],
        )
        .unwrap();
    store.rdv_withdraw_registry_peer(rostered).unwrap();
    store.rdv_withdraw_registry_peer(stranger).unwrap();
    assert_eq!(
        store.rdv_registry_platform(rostered).unwrap().as_deref(),
        Some("macos"),
        "a removed delta must keep a rostered peer's platform hint"
    );
    assert_eq!(store.rdv_registry_platform(stranger).unwrap(), None);
    drop(store);
    let after_delta = listed_devices(&dir);
    assert!(
        after_delta.is_empty(),
        "a withdrawn device is no longer offered for pairing: {after_delta:?}"
    );

    // A snapshot that no longer lists either peer leaves the same state.
    let (snapshot_dir, snapshot_store) = store_at("registry-absent-rostered");
    snapshot_store
        .roster_commit(rostered, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    snapshot_store
        .rdv_apply_authoritative_registry_snapshot_with_names(
            &[
                (rostered, &[], None, None, false),
                (stranger, &[], None, None, false),
            ],
            1,
            &[(rostered, "macos"), (stranger, "linux")],
            &[(rostered, "Paired"), (stranger, "Stranger")],
        )
        .unwrap();
    snapshot_store
        .rdv_apply_authoritative_registry_snapshot_with_names(&[], 2, &[], &[])
        .unwrap();
    assert_eq!(
        snapshot_store
            .rdv_registry_platform(rostered)
            .unwrap()
            .as_deref(),
        Some("macos")
    );
    assert_eq!(snapshot_store.rdv_registry_platform(stranger).unwrap(), None);
    drop(snapshot_store);
    assert!(listed_devices(&snapshot_dir).is_empty());
    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&snapshot_dir).ok();
}

#[test]
fn a_bound_snapshot_naming_a_key_twice_still_commits() {
    let f = crate::runtime::qr_pairing_tests::Fixture::new();
    let binding = crate::rdv_control::selected_qr_credential_binding(&f.credential)
        .unwrap()
        .unwrap();
    let candidate = rdv_candidate("203.0.113.9:7841", 2, 1);
    let candidates = [candidate.clone()];
    let result = f.store.rdv_apply_authoritative_registry_snapshot_bound(
        &[
            (f.phone, &candidates, None, None, false),
            (f.phone, &candidates, None, None, false),
        ],
        2,
        &[],
        &[(f.phone, "First"), (f.phone, "Second")],
        Some(&binding),
        &[],
    );
    assert!(
        result.is_ok(),
        "a repeated key in a bound snapshot must not roll back the snapshot: {result:?}"
    );
    let members = f
        .store
        .store
        .with_conn(|conn| {
            let mut statement =
                conn.prepare("SELECT peer_pubkey_hex, name FROM qr_account_devices")?;
            let rows = statement
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>();
            rows
        })
        .unwrap();
    assert_eq!(members, vec![(f.phone.to_hex(), Some("First".to_string()))]);
    assert_eq!(f.store.rdv_candidates(f.phone).unwrap(), vec![candidate]);
}

#[test]
fn ledger_prune_never_passes_the_confirmed_watermark() {
    let (dir, store) = store_at("ledger-prune-watermark");
    let peer = "peer-prune-watermark";
    let effects = (1..=2)
        .map(|seq| EffectRef {
            incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
            seq,
        })
        .collect::<Vec<_>>();
    for effect in &effects {
        store
            .ledger_admit_typed(peer, effect, 4096, 1_000, u64::MAX, 0, None, &mut || true)
            .unwrap();
        store
            .ledger_record(peer, effect, "response", b"ok", false, 0)
            .unwrap();
    }
    assert_eq!(
        store
            .ledger_prune(peer, &effects[0].incarnation, 2, 0)
            .unwrap(),
        None,
        "nothing is pruned before a watermark is confirmed"
    );
    store
        .ledger_note_confirmed_watermark(peer, &effects[0])
        .unwrap();
    assert_eq!(
        store
            .ledger_prune(peer, &effects[0].incarnation, 2, 0)
            .unwrap(),
        Some(1),
        "pruning must stop at the confirmed watermark"
    );
    assert!(matches!(
        store.ledger_lookup(peer, &effects[1]).unwrap(),
        LedgerAnswer::Recorded { .. }
    ));
    drop(store);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn roster_commits_never_overwrite_the_operator_declared_class() {
    let (dir, store) = store_at("roster-commit-class");
    let peer = DeviceKeypair::generate().unwrap().public();
    store
        .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "UPDATE roster SET device_class = 'phone' WHERE peer_pubkey_hex = ?1",
                [peer.to_hex()],
            )
        })
        .unwrap();
    let returned = store
        .roster_commit(
            peer,
            RosterEntry {
                device_class: Some(DeviceClass::Computer),
                ..RosterEntry::local(LocalTrust::Verified, 0)
            },
        )
        .unwrap();
    assert_eq!(returned.device_class, Some(DeviceClass::Phone));
    assert_eq!(
        store.roster_entry(peer).unwrap().unwrap().device_class,
        Some(DeviceClass::Phone)
    );
    drop(store);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn provenance_spellings_and_sql_lists_follow_the_enum() {
    for provenance in PROVENANCES {
        assert_eq!(
            decode_provenance(encode_provenance(provenance)).unwrap(),
            provenance
        );
    }
    assert!(decode_provenance("org_unknown").is_err());
    let listed = |sql: &str| {
        sql.trim_matches(|c| c == '(' || c == ')')
            .split(',')
            .map(|item| decode_provenance(item.trim().trim_matches('\'')).unwrap())
            .collect::<Vec<_>>()
    };
    let expected = |keep: fn(&Provenance) -> bool| {
        PROVENANCES
            .into_iter()
            .filter(keep)
            .collect::<Vec<_>>()
    };
    let mut org = listed(ORG_PROVENANCES_SQL);
    let mut unavailable = listed(UNAVAILABLE_PROVENANCES_SQL);
    let order = |provenance: &Provenance| PROVENANCES.iter().position(|p| p == provenance);
    org.sort_by_key(order);
    unavailable.sort_by_key(order);
    assert_eq!(
        org,
        expected(|provenance| matches!(provenance, Provenance::OrgGrant(_))),
        "the org provenance SQL list must name every org-grant provenance"
    );
    assert_eq!(
        unavailable,
        expected(|provenance| matches!(
            provenance,
            Provenance::Local(LocalTrust::Revoked)
                | Provenance::OrgGrant(OrgMembership::Tombstoned)
                | Provenance::OrgGrant(OrgMembership::Dissolved)
        )),
        "the unavailable provenance SQL list must name exactly the revoked, tombstoned and dissolved provenances"
    );
}

#[test]
fn candidate_keys_use_the_wire_spelling_of_the_kind() {
    use fed_core::rdv::CandidateKind;
    let (dir, store) = store_at("candidate-key-spelling");
    let peer = DeviceKeypair::generate().unwrap().public();
    let candidates = [
        candidate_of(CandidateKind::Lan, "192.168.1.9:7841"),
        candidate_of(CandidateKind::Public, "203.0.113.9:7841"),
        candidate_of(CandidateKind::Relay, "relay.example:443"),
    ];
    store.rdv_upsert_candidates(peer, &candidates).unwrap();
    let keys = store
        .store
        .with_conn(|conn| {
            let mut statement = conn.prepare(
                "SELECT candidate_key FROM rdv_candidates WHERE peer_pubkey_hex = ?1
                 ORDER BY candidate_key",
            )?;
            let rows = statement
                .query_map([peer.to_hex()], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>();
            rows
        })
        .unwrap();
    let expected = candidates
        .iter()
        .map(|candidate| {
            let kind = serde_json::to_value(candidate.kind).unwrap();
            format!(
                "{}|{}",
                kind.as_str().unwrap(),
                candidate.addr.as_deref().unwrap()
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        keys, expected,
        "stored candidate keys must spell the kind as the wire does"
    );
    drop(store);
    std::fs::remove_dir_all(&dir).ok();
}

#[derive(Clone)]
struct LogBuffer(Arc<StdMutex<Vec<u8>>>);

impl std::io::Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_corrupt_tombstone_summary_maximum_is_reported() {
    let (dir, store) = store_at("tombstone-corrupt-maximum");
    let peer = DeviceKeypair::generate().unwrap().public();
    assert_eq!(
        store
            .rdv_append_tombstone_classified(&supersession_tombstone(
                peer,
                3,
                Some(7),
                "enrollment"
            ))
            .unwrap(),
        TombstoneAppend::Stored
    );
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "UPDATE rdv_tombstone_summary SET max_supersession_generation = 'seven'
                 WHERE peer_pubkey_hex = ?1",
                [peer.to_hex()],
            )
        })
        .unwrap();
    let output = LogBuffer(Arc::new(StdMutex::new(Vec::new())));
    let writer = output.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    let tombstoned = tracing::subscriber::with_default(subscriber, || {
        store.rdv_is_tombstoned(peer).unwrap()
    });
    assert!(tombstoned, "a corrupt summary must still fail closed");
    let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    assert!(
        logs.contains("invalid maximum generation"),
        "a corrupt tombstone summary maximum must be logged: {logs:?}"
    );
    drop(store);
    std::fs::remove_dir_all(&dir).ok();
}

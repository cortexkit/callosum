//! What a session may record about a peer from its hello: the per-kind
//! receive table, the fences on the session writer, and who may have facts
//! stored at all.
//!
//! These tests drive the store's session writer directly and read the
//! `peer_facts` and `peer_keys` tables themselves, not the accessor: the
//! accessor's read-time gate would hide a wrongly stored row, so only the
//! tables can show that the writer refused to write it.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};

    use super::super::TestDir as TempDir;
    use crate::fleet_carrier::FLEET_RECORD_KIND;
    use crate::roster::{LocalTrust, OrgMembership, Provenance, RosterEntry};
    use crate::store::{
        rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
        rdv_cli_confirm_pairing_ceremony_for_machine, FedStore, HubHelloAttempt, KeyOutcome,
        MachineIdConflict, RdvPairingConfirmationOutcome, SessionFactsOutcome, SessionFactsSkip,
    };
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use fed_core::frame::{HelloAnnouncement, KeyRecord, VersionedKey};
    use fed_core::identity::{DeviceKeypair, PublicKey};
    use subc_protocol::MachineId;

    fn temp_dir(tag: &str) -> TempDir {
        TempDir::new(&format!("fed-n1-facts-{tag}"))
    }

    fn now_ms() -> u64 {
        u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
    }

    fn new_key() -> PublicKey {
        DeviceKeypair::generate().unwrap().public()
    }

    fn open_store(directory: &Path) -> (FedStore, PathBuf) {
        let path = directory.join("store.db");
        let store = FedStore::open(&StorageDescriptor {
            module_id: "callosum".to_string(),
            storage_namespace: "default".to_string(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        (store, path)
    }

    /// Pair `key` through the real ceremony, as a matching code comparison does.
    /// Every ceremony stamps the row with the next ceremony-sequence value.
    fn pair(store: &Path, key: PublicKey) {
        rdv_cli_begin_pairing_ceremony_for_machine(store, key, now_ms() + 600_000, None).unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_for_machine(store, key, None).unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
    }

    /// A record from `(kind, pub, version)` triples, each kind at its own version.
    fn record(keys: &[(&str, &str, u64)]) -> KeyRecord {
        KeyRecord::new(keys.iter().map(|(kind, public, version)| {
            (kind.to_string(), VersionedKey::new(*public, *version))
        }))
        .unwrap()
    }

    fn announcing(record: Option<KeyRecord>) -> HelloAnnouncement {
        HelloAnnouncement {
            machine_id: None,
            key_record: record,
            key_record_seen: None,
            hub: None,
            hub_detached: false,
            lets_you_add: None,
        }
    }

    /// The raw `peer_facts` row: (name_withheld, updated_at_ms), or `None`
    /// without one.
    fn facts_row(store: &Path, key: PublicKey) -> Option<(i64, i64)> {
        let conn = rusqlite::Connection::open(store).unwrap();
        conn.query_row(
            "SELECT name_withheld, updated_at_ms FROM peer_facts WHERE peer_pubkey_hex = ?1",
            [key.to_hex()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map(Some)
        .or_else(|error| match error {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })
        .unwrap()
    }

    /// The raw `peer_keys` rows of one peer: (kind, pub, version, updated_at_ms),
    /// sorted by kind.
    fn key_rows(store: &Path, key: PublicKey) -> Vec<(String, String, i64, i64)> {
        let conn = rusqlite::Connection::open(store).unwrap();
        let mut statement = conn
            .prepare(
                "SELECT kind, pub, version, updated_at_ms FROM peer_keys
              WHERE peer_pubkey_hex = ?1 ORDER BY kind",
            )
            .unwrap();
        let rows = statement
            .query_map([key.to_hex()], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        rows
    }

    /// A verified row whose facts the session writer may record, with the
    /// ceremony counter a session would have captured.
    struct VerifiedPeer {
        _temp: TempDir,
        store: FedStore,
        path: PathBuf,
        key: PublicKey,
        captured: i64,
    }

    fn verified_peer(tag: &str) -> VerifiedPeer {
        let temp = temp_dir(tag);
        let (store, path) = open_store(&temp.path);
        let key = new_key();
        pair(&path, key);
        let captured = store.roster_ceremony_counter(key).unwrap().unwrap();
        VerifiedPeer {
            _temp: temp,
            store,
            path,
            key,
            captured,
        }
    }

    impl VerifiedPeer {
        fn announce(&self, record: Option<KeyRecord>) -> SessionFactsOutcome {
            self.store
                .record_session_facts(
                    self.key,
                    self.captured,
                    HubHelloAttempt {
                        role_revision: 0,
                        pairing: Some(self.captured),
                    },
                    &announcing(record),
                    now_ms(),
                )
                .unwrap()
        }

        fn stored_record(&self) -> Option<KeyRecord> {
            self.store
                .learned_facts_read(self.key)
                .unwrap()
                .unwrap()
                .key_record
        }
    }

    fn applied(outcomes: &[(&str, KeyOutcome)]) -> SessionFactsOutcome {
        SessionFactsOutcome::Applied {
            name_conflict: None,
            hub_changed: false,
            hub_announcement_changed: false,
            hub_peer_aligned: false,
            remote_hub_change: None,
            keys: outcomes
                .iter()
                .map(|(kind, outcome)| (kind.to_string(), *outcome))
                .collect::<BTreeMap<_, _>>(),
        }
    }

    const SEAL: &str = "seal_x25519";
    const SIG: &str = "msgsig_ed25519";
    const SEAL_A: &str = "aa01";
    const SEAL_B: &str = "bb02";
    const SIG_A: &str = "cc03";
    const SIG_B: &str = "dd04";

    // ---------------------------------------------------------------------------
    // T6: the per-kind receive table, one test per row
    // ---------------------------------------------------------------------------

    /// Stored none, announced v: store it, one `peer_keys` row per kind, each
    /// with its own version.
    #[test]
    fn t6_nothing_stored_stores_each_announced_kind() {
        let peer = verified_peer("t6-store");
        let announced = record(&[(SEAL, SEAL_A, 3), (SIG, SIG_A, 7)]);
        assert_eq!(
            peer.announce(Some(announced.clone())),
            applied(&[(SEAL, KeyOutcome::Stored), (SIG, KeyOutcome::Stored)])
        );
        assert_eq!(peer.stored_record(), Some(announced));
        let rows: Vec<(String, String, i64)> = key_rows(&peer.path, peer.key)
            .into_iter()
            .map(|(kind, public, version, _)| (kind, public, version))
            .collect();
        assert_eq!(
            rows,
            vec![
                (SIG.to_string(), SIG_A.to_string(), 7),
                (SEAL.to_string(), SEAL_A.to_string(), 3),
            ]
        );
        assert_eq!(
            facts_row(&peer.path, peer.key).map(|(withheld, _)| withheld),
            Some(0)
        );
    }

    /// Stored s, announced v > s: replace.
    #[test]
    fn t6_higher_version_replaces() {
        let peer = verified_peer("t6-replace");
        peer.announce(Some(record(&[(SEAL, SEAL_A, 3)])));
        let newer = record(&[(SEAL, SEAL_B, 4)]);
        assert_eq!(
            peer.announce(Some(newer.clone())),
            applied(&[(SEAL, KeyOutcome::Replaced)])
        );
        assert_eq!(peer.stored_record(), Some(newer));
    }

    /// Stored s, announced v = s with the same key: nothing, not even a rewrite
    /// of either row.
    #[test]
    fn t6_same_version_same_key_changes_nothing() {
        let peer = verified_peer("t6-same");
        let stored = record(&[(SEAL, SEAL_A, 3), (SIG, SIG_A, 3)]);
        peer.announce(Some(stored.clone()));
        let before = (
            facts_row(&peer.path, peer.key),
            key_rows(&peer.path, peer.key),
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert_eq!(
            peer.announce(Some(stored.clone())),
            applied(&[(SEAL, KeyOutcome::Unchanged), (SIG, KeyOutcome::Unchanged)])
        );
        assert_eq!(
            (
                facts_row(&peer.path, peer.key),
                key_rows(&peer.path, peer.key)
            ),
            before
        );
        assert_eq!(peer.stored_record(), Some(stored));
    }

    /// Two kinds in one hello, one at a higher version and one at a lower one:
    /// each is judged on its own, so one is replaced and the other kept.
    #[test]
    fn t6_each_kind_is_applied_on_its_own() {
        let peer = verified_peer("t6-per-kind");
        peer.announce(Some(record(&[(SEAL, SEAL_A, 3), (SIG, SIG_A, 5)])));
        let outcome = peer.announce(Some(record(&[(SEAL, SEAL_B, 4), (SIG, SIG_B, 2)])));
        assert_eq!(
            outcome,
            applied(&[
                (SEAL, KeyOutcome::Replaced),
                (SIG, KeyOutcome::KeptStored { keys_differ: true }),
            ])
        );
        assert_eq!(
            peer.stored_record(),
            Some(record(&[(SEAL, SEAL_B, 4), (SIG, SIG_A, 5)])),
            "the higher seal key replaced the stored one, and the stored msgsig key was kept"
        );
    }

    /// Stored s, announced v = s with a different key: that kind is dropped and
    /// warned about; the other kind is kept.
    #[test]
    fn t6_same_version_different_key_drops_that_kind_only() {
        let peer = verified_peer("t6-drop");
        peer.announce(Some(record(&[(SEAL, SEAL_A, 3), (SIG, SIG_A, 3)])));
        let outcome = peer.announce(Some(record(&[(SEAL, SEAL_B, 3), (SIG, SIG_A, 3)])));
        assert_eq!(
            outcome,
            applied(&[
                (SEAL, KeyOutcome::DroppedConflict),
                (SIG, KeyOutcome::Unchanged)
            ])
        );
        assert!(KeyOutcome::DroppedConflict.warns());
        assert_eq!(peer.stored_record(), Some(record(&[(SIG, SIG_A, 3)])));
        assert_eq!(
            key_rows(&peer.path, peer.key)
                .into_iter()
                .map(|(kind, ..)| kind)
                .collect::<Vec<_>>(),
            vec![SIG.to_string()]
        );
    }

    /// Dropping the only kind held leaves nothing, so the facts row goes too.
    #[test]
    fn t6_dropping_the_last_kind_deletes_the_row() {
        let peer = verified_peer("t6-drop-last");
        peer.announce(Some(record(&[(SEAL, SEAL_A, 3)])));
        assert_eq!(
            peer.announce(Some(record(&[(SEAL, SEAL_B, 3)]))),
            applied(&[(SEAL, KeyOutcome::DroppedConflict)])
        );
        assert_eq!(peer.stored_record(), None);
        assert_eq!(facts_row(&peer.path, peer.key), None);
        assert!(key_rows(&peer.path, peer.key).is_empty());
    }

    /// Stored s, announced v < s: keep the stored key; warn only when the keys
    /// differ.
    #[test]
    fn t6_lower_version_keeps_the_stored_key() {
        let peer = verified_peer("t6-lower");
        let stored = record(&[(SEAL, SEAL_A, 5)]);
        peer.announce(Some(stored.clone()));

        let differing = peer.announce(Some(record(&[(SEAL, SEAL_B, 4)])));
        assert_eq!(
            differing,
            applied(&[(SEAL, KeyOutcome::KeptStored { keys_differ: true })])
        );
        assert!(KeyOutcome::KeptStored { keys_differ: true }.warns());

        let same_key = peer.announce(Some(record(&[(SEAL, SEAL_A, 4)])));
        assert_eq!(
            same_key,
            applied(&[(SEAL, KeyOutcome::KeptStored { keys_differ: false })])
        );
        assert!(!KeyOutcome::KeptStored { keys_differ: false }.warns());
        assert_eq!(peer.stored_record(), Some(stored));
    }

    /// A hello naming only kind A leaves stored kind B exactly as it was: a kind
    /// absent from a hello is never cleared.
    #[test]
    fn t6_a_kind_absent_from_the_hello_is_left_intact() {
        let peer = verified_peer("t6-absent-kind");
        peer.announce(Some(record(&[(SEAL, SEAL_A, 3), (SIG, SIG_A, 3)])));
        let before_sig: Vec<_> = key_rows(&peer.path, peer.key)
            .into_iter()
            .filter(|(kind, ..)| kind == SIG)
            .collect();
        assert_eq!(
            peer.announce(Some(record(&[(SEAL, SEAL_B, 4)]))),
            applied(&[(SEAL, KeyOutcome::Replaced)])
        );
        assert_eq!(
            peer.stored_record(),
            Some(record(&[(SEAL, SEAL_B, 4), (SIG, SIG_A, 3)]))
        );
        let after_sig: Vec<_> = key_rows(&peer.path, peer.key)
            .into_iter()
            .filter(|(kind, ..)| kind == SIG)
            .collect();
        assert_eq!(after_sig, before_sig, "the absent kind's row was rewritten");
    }

    /// Stored anything, announced no record at all: nothing, and never a clear.
    #[test]
    fn t6_absent_record_never_clears() {
        let peer = verified_peer("t6-absent");
        let stored = record(&[(SEAL, SEAL_A, 3)]);
        peer.announce(Some(stored.clone()));
        assert_eq!(peer.announce(None), applied(&[]));
        assert_eq!(peer.stored_record(), Some(stored));

        let empty = verified_peer("t6-absent-empty");
        assert_eq!(empty.announce(None), applied(&[]));
        assert_eq!(facts_row(&empty.path, empty.key), None);
    }

    /// A peer never holds more kinds than a record may carry: a new kind
    /// announced while eight are held is refused and warned about, and a held
    /// kind is still updated in the same hello.
    #[test]
    fn t6_a_new_kind_past_the_kind_limit_is_not_stored() {
        let peer = verified_peer("t6-kind-limit");
        let four = record(&[
            ("a", "01", 1),
            ("b", "02", 1),
            ("c", "03", 1),
            ("d", "04", 1),
        ]);
        peer.announce(Some(four));
        peer.announce(Some(record(&[
            ("e", "05", 1),
            ("f", "06", 1),
            ("g", "07", 1),
            ("h", "08", 1),
        ])));
        let outcome = peer.announce(Some(record(&[("a", "0a", 2), ("i", "09", 1)])));
        assert_eq!(
            outcome,
            applied(&[
                ("a", KeyOutcome::Replaced),
                ("i", KeyOutcome::RefusedOverKindLimit)
            ])
        );
        assert!(KeyOutcome::RefusedOverKindLimit.warns());
        assert_eq!(
            peer.stored_record(),
            Some(record(&[
                ("a", "0a", 2),
                ("b", "02", 1),
                ("c", "03", 1),
                ("d", "04", 1),
                ("e", "05", 1),
                ("f", "06", 1),
                ("g", "07", 1),
                ("h", "08", 1)
            ]))
        );
    }

    /// A withheld name survives a dropped key: the facts row keeps
    /// `name_withheld` with no `peer_keys` row under it.
    #[test]
    fn withheld_name_survives_a_dropped_key() {
        let temp = temp_dir("withheld-drop");
        let (store, path) = open_store(&temp.path);
        store
            .record_machine_id(&MachineId::parse("fedcba9876543210fedcba9876543210").unwrap())
            .unwrap();
        let key = new_key();
        let bound = MachineId::parse("0123456789abcdef0123456789abcdef").unwrap();
        rdv_cli_begin_pairing_ceremony_for_machine(&path, key, now_ms() + 600_000, Some(&bound))
            .unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_for_machine(&path, key, Some(&bound)).unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
        let captured = store.roster_ceremony_counter(key).unwrap().unwrap();
        let contradicting = HelloAnnouncement {
            machine_id: Some("11111111111111111111111111111111".to_string()),
            key_record: Some(record(&[(SEAL, SEAL_A, 3)])),
            key_record_seen: None,
            hub: None,
            hub_detached: false,
            lets_you_add: None,
        };
        assert_eq!(
            store
                .record_session_facts(
                    key,
                    captured,
                    store.hub_hello_attempt(key).unwrap(),
                    &contradicting,
                    now_ms()
                )
                .unwrap(),
            SessionFactsOutcome::Applied {
                name_conflict: Some(MachineIdConflict {
                    bound: bound.as_str().to_string(),
                    announced: "11111111111111111111111111111111".to_string(),
                }),
                hub_changed: false,
                hub_announcement_changed: false,
                hub_peer_aligned: false,
                remote_hub_change: None,
                keys: [(SEAL.to_string(), KeyOutcome::Stored)]
                    .into_iter()
                    .collect(),
            }
        );
        let dropped = store
            .record_session_facts(
                key,
                captured,
                HubHelloAttempt {
                    role_revision: 0,
                    pairing: Some(captured),
                },
                &announcing(Some(record(&[(SEAL, SEAL_B, 3)]))),
                now_ms(),
            )
            .unwrap();
        assert_eq!(dropped, applied(&[(SEAL, KeyOutcome::DroppedConflict)]));
        let (withheld, _) = facts_row(&path, key).expect("the row stays");
        assert_eq!(withheld, 1);
        assert!(key_rows(&path, key).is_empty());
        let read = store.learned_facts_read(key).unwrap().unwrap();
        assert!(read.name_withheld);
        assert_eq!(read.key_record, None);
        assert_eq!(read.bound_machine_id.as_deref(), Some(bound.as_str()));
    }

    // ---------------------------------------------------------------------------
    // v36: the record lives in a per-kind child table
    // ---------------------------------------------------------------------------

    /// Every column of a table as (name, declared type, not null, primary-key
    /// position), in declaration order.
    fn columns(conn: &rusqlite::Connection, table: &str) -> Vec<(String, String, bool, i64)> {
        let mut statement = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .unwrap();
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)? != 0,
                    row.get::<_, i64>(5)?,
                ))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        rows
    }

    /// The migrated schema is v36's: `peer_facts` holds only the withheld name,
    /// and `peer_keys` holds one row per (peer, kind) with its own version,
    /// referencing `peer_facts` with a cascading delete.
    #[test]
    fn v36_schema_has_a_per_kind_peer_keys_table() {
        let temp = temp_dir("v36-schema");
        let (_store, path) = open_store(&temp.path);
        let conn = rusqlite::Connection::open(&path).unwrap();
        let owned = |rows: &[(&str, &str, bool, i64)]| -> Vec<(String, String, bool, i64)> {
            rows.iter()
                .map(|(name, ty, not_null, pk)| (name.to_string(), ty.to_string(), *not_null, *pk))
                .collect()
        };
        assert_eq!(
            columns(&conn, "peer_facts"),
            owned(&[
                ("peer_pubkey_hex", "TEXT", false, 1),
                ("name_withheld", "INTEGER", true, 0),
                ("updated_at_ms", "INTEGER", true, 0),
            ])
        );
        assert_eq!(
            columns(&conn, "peer_keys"),
            owned(&[
                ("peer_pubkey_hex", "TEXT", true, 1),
                ("kind", "TEXT", true, 2),
                ("pub", "TEXT", true, 0),
                ("version", "INTEGER", true, 0),
                ("updated_at_ms", "INTEGER", true, 0),
            ])
        );
        let foreign_keys: Vec<(String, String, String, String)> = conn
            .prepare("PRAGMA foreign_key_list(peer_keys)")
            .unwrap()
            .query_map([], |row| {
                Ok((row.get(2)?, row.get(3)?, row.get(4)?, row.get(6)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            foreign_keys,
            vec![(
                "peer_facts".to_string(),
                "peer_pubkey_hex".to_string(),
                "peer_pubkey_hex".to_string(),
                "CASCADE".to_string()
            )]
        );
    }

    // ---------------------------------------------------------------------------
    // T12: a late write after a downgrade, or across a re-pair
    // ---------------------------------------------------------------------------

    /// The session decided to write while the row was verified; the row is
    /// downgraded before the write lands. The writer's in-transaction re-read
    /// sees the downgrade and writes nothing. The table is asserted, not the
    /// accessor: the read-time gate would hide a stored record either way.
    #[test]
    fn t12_downgrade_while_the_writer_is_held_stores_nothing() {
        let peer = verified_peer("t12-downgrade");
        assert_eq!(facts_row(&peer.path, peer.key), None);
        let outcome = peer
            .store
            .record_session_facts_with_barrier(
                peer.key,
                peer.captured,
                HubHelloAttempt {
                    role_revision: 0,
                    pairing: Some(peer.captured),
                },
                &announcing(Some(record(&[(SEAL, SEAL_A, 1)]))),
                now_ms(),
                || {
                    peer.store
                        .roster_commit(peer.key, RosterEntry::local(LocalTrust::Pending, 0))
                        .unwrap();
                },
            )
            .unwrap();
        assert_eq!(
            outcome,
            SessionFactsOutcome::Skipped(SessionFactsSkip::NotVerified)
        );
        assert_eq!(facts_row(&peer.path, peer.key), None);
    }

    /// The same interleaving across a same-key RE-PAIR: the row stays verified
    /// throughout and keeps its key, so only the ceremony counter can tell that
    /// this session's facts predate the ceremony that cleared them.
    #[test]
    fn t12_repair_while_the_writer_is_held_stores_nothing() {
        let peer = verified_peer("t12-repair");
        assert_eq!(facts_row(&peer.path, peer.key), None);
        let outcome = peer
            .store
            .record_session_facts_with_barrier(
                peer.key,
                peer.captured,
                HubHelloAttempt {
                    role_revision: 0,
                    pairing: Some(peer.captured),
                },
                &announcing(Some(record(&[(SEAL, SEAL_A, 1)]))),
                now_ms(),
                || pair(&peer.path, peer.key),
            )
            .unwrap();
        let entry = peer.store.roster_entry(peer.key).unwrap().unwrap();
        assert!(
            entry.effective_verified(),
            "the re-pair leaves the row verified, so no other check can refuse"
        );
        assert_ne!(
            peer.store.roster_ceremony_counter(peer.key).unwrap(),
            Some(peer.captured)
        );
        assert_eq!(
            outcome,
            SessionFactsOutcome::Skipped(SessionFactsSkip::CeremonySinceCapture)
        );
        assert_eq!(facts_row(&peer.path, peer.key), None);
    }

    // ---------------------------------------------------------------------------
    // T13: non-verified peers get nothing
    // ---------------------------------------------------------------------------

    /// Every provenance that is not effectively verified announces a record and
    /// a machine id, and nothing is stored or served. The list covers each
    /// non-verified variant, so a gate written as a list of named variants misses
    /// one of them.
    #[test]
    fn t13_non_verified_peers_get_nothing_stored_or_served() {
        let temp = temp_dir("t13");
        let (store, path) = open_store(&temp.path);
        let cases = [
            Provenance::Local(LocalTrust::Pending),
            Provenance::Local(LocalTrust::Revoked),
            Provenance::OrgGrant(OrgMembership::Suspended),
            Provenance::OrgGrant(OrgMembership::Dissolved),
            Provenance::OrgGrant(OrgMembership::Tombstoned),
        ];
        for provenance in cases {
            let key = new_key();
            let mut entry = RosterEntry::local(LocalTrust::Verified, 0);
            entry.provenance = provenance;
            if matches!(provenance, Provenance::OrgGrant(_)) {
                entry.org = Some("org-test".to_string());
                entry.account = Some("account-test".to_string());
                entry.membership_epoch = Some(1);
                entry.grant_ref = Some("grant-test".to_string());
            }
            store.roster_commit(key, entry).unwrap();
            let captured = store.roster_ceremony_counter(key).unwrap().unwrap();
            let outcome = store
                .record_session_facts(
                    key,
                    captured,
                    HubHelloAttempt {
                        role_revision: 0,
                        pairing: Some(captured),
                    },
                    &HelloAnnouncement {
                        machine_id: Some("0123456789abcdef0123456789abcdef".to_string()),
                        key_record: Some(record(&[(SEAL, SEAL_A, 1)])),
                        key_record_seen: None,
                        hub: None,
                        hub_detached: false,
                        lets_you_add: None,
                    },
                    now_ms(),
                )
                .unwrap();
            assert_eq!(
                outcome,
                SessionFactsOutcome::Skipped(SessionFactsSkip::NotVerified),
                "{provenance:?}"
            );
            assert_eq!(facts_row(&path, key), None, "{provenance:?} stored facts");
            let read = store.learned_facts_read(key).unwrap().unwrap();
            assert!(!read.row_verified, "{provenance:?}");
            assert_eq!(read.key_record, None, "{provenance:?} would be served");
        }
    }

    // ---------------------------------------------------------------------------
    // Fleet-record keys outlive the pairing they were learned in
    // ---------------------------------------------------------------------------

    const OWN_MACHINE: &str = "fedcba9876543210fedcba9876543210";
    const PEER_MACHINE: &str = "0123456789abcdef0123456789abcdef";

    fn pair_computer(path: &Path, key: PublicKey, machine: Option<&str>) {
        let machine = machine.map(|id| MachineId::parse(id).unwrap());
        let expires = now_ms() + 600_000;
        rdv_cli_begin_pairing_ceremony_for_machine(path, key, expires, machine.as_ref()).unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_for_device(path, key, machine.as_ref(), "computer")
                .unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
    }

    #[test]
    fn hub_detached_only_forgets_a_verified_computers_current_pairing() {
        let temp = temp_dir("hub-detached-pairing");
        let (store, path) = open_store(&temp.path);
        let peer = new_key();
        pair_computer(&path, peer, None);
        let pairing = store.roster_ceremony_counter(peer).unwrap().unwrap();
        let marker = HelloAnnouncement {
            hub_detached: true,
            ..Default::default()
        };
        let conflict = peer.fingerprint();
        let sql = rusqlite::Connection::open(&path).unwrap();
        let seed = || {
            sql.execute("INSERT INTO hub_joined VALUES (?1)", [peer.to_hex()])
                .unwrap();
            sql.execute(
                "INSERT INTO hub_peer_choices VALUES (?1, ?2)",
                [&peer.to_hex(), &conflict],
            )
            .unwrap();
        };
        let assert_rows = |present| {
            assert_eq!(store.hub_joined().unwrap().contains(&peer), present);
            assert_eq!(
                sql.query_row(
                    "SELECT EXISTS (SELECT 1 FROM hub_peer_choices WHERE peer_key_hex = ?1)",
                    [peer.to_hex()],
                    |row| row.get::<_, bool>(0),
                )
                .unwrap(),
                present
            );
        };
        let record = |captured| {
            store
                .record_session_facts(
                    peer,
                    captured,
                    HubHelloAttempt {
                        role_revision: 0,
                        pairing: Some(captured),
                    },
                    &marker,
                    now_ms(),
                )
                .unwrap()
        };
        seed();
        assert_eq!(
            record(pairing - 1),
            SessionFactsOutcome::Skipped(SessionFactsSkip::CeremonySinceCapture)
        );
        assert_rows(true);

        let set_class = |class: &str| {
            sql.execute(
                "UPDATE roster SET device_class = ?1 WHERE peer_pubkey_hex = ?2",
                [class, &peer.to_hex()],
            )
            .unwrap();
        };
        set_class("phone");
        assert_eq!(record(pairing), applied(&[]));
        assert_rows(true);
        set_class("computer");
        assert_eq!(record(pairing), applied(&[]));
        assert_rows(false);

        store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Pending, 0))
            .unwrap();
        let pairing = store.roster_ceremony_counter(peer).unwrap().unwrap();
        seed();
        assert_eq!(
            record(pairing),
            SessionFactsOutcome::Skipped(SessionFactsSkip::NotVerified)
        );
        assert_rows(true);
        assert_eq!(
            store
                .record_session_facts(
                    new_key(),
                    pairing,
                    HubHelloAttempt {
                        role_revision: 0,
                        pairing: None
                    },
                    &marker,
                    now_ms()
                )
                .unwrap(),
            SessionFactsOutcome::Skipped(SessionFactsSkip::RowAbsent)
        );
        assert_rows(true);
    }

    fn announce_fleet_key(store: &FedStore, peer: PublicKey, public: &str, version: u64, at: u64) {
        let announced = announcing(Some(record(&[(FLEET_RECORD_KIND, public, version)])));
        let counter = store.roster_ceremony_counter(peer).unwrap().unwrap();
        store
            .record_session_facts(
                peer,
                counter,
                HubHelloAttempt {
                    role_revision: 0,
                    pairing: Some(counter),
                },
                &announced,
                at,
            )
            .unwrap();
    }

    fn fleet_key(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    fn seen(store: &FedStore) -> BTreeMap<String, BTreeSet<[u8; 32]>> {
        store.fleet_record_keys_seen().unwrap()
    }

    fn seen_for_peer(keys: impl IntoIterator<Item = u8>) -> BTreeMap<String, BTreeSet<[u8; 32]>> {
        let keys = keys.into_iter().map(|byte| [byte; 32]).collect();
        BTreeMap::from([(PEER_MACHINE.to_string(), keys)])
    }

    #[test]
    fn fleet_record_keys_survive_unpairing_and_pairing_the_machine_again() {
        let temp = temp_dir("fleet-keys-kept");
        let (store, path) = open_store(&temp.path);
        let first = new_key();
        pair_computer(&path, first, Some(PEER_MACHINE));
        announce_fleet_key(&store, first, &fleet_key(1), 1, now_ms());
        announce_fleet_key(&store, first, &fleet_key(2), 2, now_ms());
        store.roster_delete(first).unwrap();
        assert_eq!(seen(&store), seen_for_peer([1, 2]));

        let second = new_key();
        pair_computer(&path, second, Some(PEER_MACHINE));
        announce_fleet_key(&store, second, &fleet_key(3), 1, now_ms());
        pair_computer(&path, second, Some(PEER_MACHINE));
        assert_eq!(seen(&store), seen_for_peer([1, 2, 3]));
    }

    #[test]
    fn fleet_record_keys_are_not_kept_when_dropped_kept_back_or_malformed() {
        let temp = temp_dir("fleet-keys-refused");
        let (store, path) = open_store(&temp.path);
        let peer = new_key();
        pair_computer(&path, peer, Some(PEER_MACHINE));
        announce_fleet_key(&store, peer, &fleet_key(5), 5, now_ms());
        // An older version is kept back; the same version with another key is
        // a conflict and drops both.
        announce_fleet_key(&store, peer, &fleet_key(4), 4, now_ms());
        announce_fleet_key(&store, peer, &fleet_key(6), 5, now_ms());
        announce_fleet_key(&store, peer, "aabb", 7, now_ms());
        assert_eq!(seen(&store), seen_for_peer([5]));

        // A computer that contradicts the machine id bound at its pairing no
        // longer speaks for that id.
        let mut contradicting = announcing(Some(record(&[(FLEET_RECORD_KIND, &fleet_key(8), 8)])));
        contradicting.machine_id = Some("1".repeat(32));
        let counter = store.roster_ceremony_counter(peer).unwrap().unwrap();
        store
            .record_session_facts(
                peer,
                counter,
                HubHelloAttempt {
                    role_revision: 0,
                    pairing: Some(counter),
                },
                &contradicting,
                now_ms(),
            )
            .unwrap();
        announce_fleet_key(&store, peer, &fleet_key(9), 9, now_ms());
        assert_eq!(seen(&store), seen_for_peer([5]));
    }

    #[test]
    fn fleet_record_keys_are_kept_for_other_paired_computers_only() {
        let temp = temp_dir("fleet-keys-classes");
        let (store, path) = open_store(&temp.path);
        let set_class = |peer: PublicKey, class: &str| {
            let conn = rusqlite::Connection::open(&path).unwrap();
            let changed = conn.execute(
                "UPDATE roster SET device_class = ?2 WHERE peer_pubkey_hex = ?1",
                [peer.to_hex().as_str(), class],
            );
            assert_eq!(changed.unwrap(), 1);
        };
        for (class, machine) in [
            ("phone", Some("1".repeat(32))),
            ("app", Some("2".repeat(32))),
            ("sim", Some("3".repeat(32))),
            ("computer", None),
        ] {
            let peer = new_key();
            // Not every class can pair with a machine id, so set the class after.
            pair_computer(&path, peer, machine.as_deref());
            set_class(peer, class);
            announce_fleet_key(&store, peer, &fleet_key(1), 1, now_ms());
        }
        // An organization vouches for a computer that no person paired here, so
        // no machine id was bound to it.
        let org = new_key();
        let mut entry = RosterEntry::local(LocalTrust::Verified, 0);
        entry.provenance = Provenance::OrgGrant(OrgMembership::Member);
        entry.org = Some("org-test".to_string());
        entry.account = Some("account-test".to_string());
        entry.membership_epoch = Some(1);
        entry.grant_ref = Some("grant-test".to_string());
        store.roster_commit(org, entry).unwrap();
        set_class(org, "computer");
        announce_fleet_key(&store, org, &fleet_key(1), 1, now_ms());
        assert_eq!(
            key_rows(&path, org).len(),
            1,
            "the key itself is accepted from an organization's computer"
        );

        // A row bound to this computer's own id, as after its id was copied.
        let own = new_key();
        pair_computer(&path, own, Some(OWN_MACHINE));
        store
            .record_machine_id(&MachineId::parse(OWN_MACHINE).unwrap())
            .unwrap();
        announce_fleet_key(&store, own, &fleet_key(1), 1, now_ms());
        assert!(seen(&store).is_empty());
    }

    #[test]
    fn fleet_record_keys_keep_the_newest_sixteen_of_each_computer() {
        let temp = temp_dir("fleet-keys-cap");
        let (store, path) = open_store(&temp.path);
        let peer = new_key();
        pair_computer(&path, peer, Some(PEER_MACHINE));
        let other = new_key();
        let other_machine = "1".repeat(32);
        pair_computer(&path, other, Some(&other_machine));
        announce_fleet_key(&store, other, &fleet_key(99), 1, 1);
        // The clock runs backwards, and the order must hold all the same.
        for version in 1..=20 {
            let at = 1_000_000 - u64::from(version);
            announce_fleet_key(&store, peer, &fleet_key(version), version.into(), at);
        }
        // Announced again, the oldest key is the newest once more.
        announce_fleet_key(&store, peer, &fleet_key(5), 21, 1);
        announce_fleet_key(&store, peer, &fleet_key(21), 22, 1);
        let mut expected = seen_for_peer([5].into_iter().chain(7..=21));
        expected.insert(other_machine, BTreeSet::from([[99; 32]]));
        assert_eq!(seen(&store), expected);
    }

    #[test]
    fn fleet_record_key_and_announcement_are_stored_together_or_not_at_all() {
        let temp = temp_dir("fleet-keys-atomic");
        let (store, path) = open_store(&temp.path);
        let peer = new_key();
        pair_computer(&path, peer, Some(PEER_MACHINE));
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER reject_seen BEFORE INSERT ON fleet_record_keys_seen
                 BEGIN SELECT RAISE(FAIL, 'test write failed'); END;",
            )
            .unwrap();
        let announced = announcing(Some(record(&[(FLEET_RECORD_KIND, &fleet_key(1), 1)])));
        let counter = store.roster_ceremony_counter(peer).unwrap().unwrap();
        assert!(store
            .record_session_facts(
                peer,
                counter,
                store.hub_hello_attempt(peer).unwrap(),
                &announced,
                now_ms()
            )
            .is_err());
        assert!(key_rows(&path, peer).is_empty());
    }
}

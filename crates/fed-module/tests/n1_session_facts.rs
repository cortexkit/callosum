//! What a session may record about a peer from its hello: the key-record
//! generation table, the fences on the session writer, and who may have facts
//! stored at all (N1 design §3.3, §4.1, §4.3, T6, T12, T13).
//!
//! These tests drive the store's session writer directly and read the
//! `peer_facts` table itself, not the accessor: the accessor's read-time gate
//! would hide a wrongly stored row, so only the table can show that the writer
//! refused to write it.

use std::path::{Path, PathBuf};

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::frame::{HelloAnnouncement, KeyRecord};
use fed_core::identity::{DeviceKeypair, PublicKey};
use fed_module::roster::{LocalTrust, OrgMembership, Provenance, RosterEntry};
use fed_module::store::{
    rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_machine,
    FedStore, KeyRecordOutcome, MachineIdConflict, RdvPairingConfirmationOutcome,
    SessionFactsOutcome, SessionFactsSkip,
};
use subc_protocol::MachineId;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fed-n1-facts-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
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
    rdv_cli_begin_pairing_ceremony_for_machine(store, &key.to_hex(), now_ms() + 600_000, None)
        .unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_machine(store, &key.to_hex(), None).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
}

fn record(generation: u64, keys: &[(&str, &str)]) -> KeyRecord {
    KeyRecord::new(
        generation,
        keys.iter()
            .map(|(kind, value)| (kind.to_string(), value.to_string())),
    )
    .unwrap()
}

fn announcing(record: Option<KeyRecord>) -> HelloAnnouncement {
    HelloAnnouncement {
        machine_id: None,
        key_record: record,
        key_record_seen: None,
    }
}

/// The raw `peer_facts` row: (key_record, key_record_generation,
/// name_withheld, updated_at_ms), or `None` without one.
type FactsRow = (Option<String>, Option<i64>, i64, i64);

fn facts_row(store: &Path, key: PublicKey) -> Option<FactsRow> {
    let conn = rusqlite::Connection::open(store).unwrap();
    conn.query_row(
        "SELECT key_record, key_record_generation, name_withheld, updated_at_ms
           FROM peer_facts WHERE peer_pubkey_hex = ?1",
        [key.to_hex()],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )
    .map(Some)
    .or_else(|error| match error {
        rusqlite::Error::QueryReturnedNoRows => Ok(None),
        other => Err(other),
    })
    .unwrap()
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
    let temp = TempDir::new(tag);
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
            .record_session_facts(self.key, self.captured, &announcing(record), now_ms())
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

fn applied(key_record: KeyRecordOutcome) -> SessionFactsOutcome {
    SessionFactsOutcome::Applied {
        name_conflict: None,
        key_record,
    }
}

const SEAL_A: &str = "aa01";
const SEAL_B: &str = "bb02";
const SIG_A: &str = "cc03";

// ---------------------------------------------------------------------------
// T6: the generation table, one test per row
// ---------------------------------------------------------------------------

/// Stored none, announced g: store it.
#[test]
fn t6_nothing_stored_stores_the_announced_record() {
    let peer = verified_peer("t6-store");
    let announced = record(3, &[("seal_x25519", SEAL_A)]);
    assert_eq!(
        peer.announce(Some(announced.clone())),
        applied(KeyRecordOutcome::Stored)
    );
    assert_eq!(peer.stored_record(), Some(announced));
    let (json, generation, withheld, _) = facts_row(&peer.path, peer.key).unwrap();
    assert_eq!(json.as_deref(), Some(r#"{"seal_x25519":"aa01"}"#));
    assert_eq!(generation, Some(3));
    assert_eq!(withheld, 0);
}

/// Stored s, announced g > s: replace.
#[test]
fn t6_higher_generation_replaces() {
    let peer = verified_peer("t6-replace");
    peer.announce(Some(record(3, &[("seal_x25519", SEAL_A)])));
    let newer = record(4, &[("seal_x25519", SEAL_B)]);
    assert_eq!(
        peer.announce(Some(newer.clone())),
        applied(KeyRecordOutcome::Replaced)
    );
    assert_eq!(peer.stored_record(), Some(newer));
}

/// Stored s, announced g = s with the same canonical keys: nothing, not even
/// a rewrite of the row.
#[test]
fn t6_same_generation_same_keys_changes_nothing() {
    let peer = verified_peer("t6-same");
    let stored = record(3, &[("seal_x25519", SEAL_A), ("msgsig_ed25519", SIG_A)]);
    peer.announce(Some(stored.clone()));
    let before = facts_row(&peer.path, peer.key);
    std::thread::sleep(std::time::Duration::from_millis(5));
    assert_eq!(
        peer.announce(Some(stored.clone())),
        applied(KeyRecordOutcome::Unchanged)
    );
    assert_eq!(facts_row(&peer.path, peer.key), before);
    assert_eq!(peer.stored_record(), Some(stored));
}

/// The same keys in a different map order are the same record: comparison
/// is by canonical content, not by the order a peer happened to send.
#[test]
fn t6_same_keys_in_a_different_order_count_as_the_same() {
    let peer = verified_peer("t6-order");
    peer.announce(Some(record(
        3,
        &[("msgsig_ed25519", SIG_A), ("seal_x25519", SEAL_A)],
    )));
    let reordered = record(3, &[("seal_x25519", SEAL_A), ("msgsig_ed25519", SIG_A)]);
    assert_eq!(
        peer.announce(Some(reordered)),
        applied(KeyRecordOutcome::Unchanged)
    );
    assert!(peer.stored_record().is_some(), "reordering must not drop");
}

/// Stored s, announced g = s with different keys: drop the stored record,
/// and warn.
#[test]
fn t6_same_generation_different_keys_drops_the_record() {
    let peer = verified_peer("t6-drop");
    peer.announce(Some(record(3, &[("seal_x25519", SEAL_A)])));
    let outcome = peer.announce(Some(record(3, &[("seal_x25519", SEAL_B)])));
    assert_eq!(outcome, applied(KeyRecordOutcome::DroppedConflict));
    assert!(KeyRecordOutcome::DroppedConflict.warns());
    assert_eq!(peer.stored_record(), None);
    // Nothing else is held for the row, so the row itself goes.
    assert_eq!(facts_row(&peer.path, peer.key), None);
}

/// Stored s, announced g < s: keep the stored record; warn only when the
/// keys differ.
#[test]
fn t6_lower_generation_keeps_the_stored_record() {
    let peer = verified_peer("t6-lower");
    let stored = record(5, &[("seal_x25519", SEAL_A)]);
    peer.announce(Some(stored.clone()));

    let differing = peer.announce(Some(record(4, &[("seal_x25519", SEAL_B)])));
    assert_eq!(
        differing,
        applied(KeyRecordOutcome::KeptStored { keys_differ: true })
    );
    assert!(KeyRecordOutcome::KeptStored { keys_differ: true }.warns());

    let same_keys = peer.announce(Some(record(4, &[("seal_x25519", SEAL_A)])));
    assert_eq!(
        same_keys,
        applied(KeyRecordOutcome::KeptStored { keys_differ: false })
    );
    assert!(!KeyRecordOutcome::KeptStored { keys_differ: false }.warns());
    assert_eq!(peer.stored_record(), Some(stored));
}

/// Stored anything, announced nothing: nothing, and never a clear.
#[test]
fn t6_absent_record_never_clears() {
    let peer = verified_peer("t6-absent");
    let stored = record(3, &[("seal_x25519", SEAL_A)]);
    peer.announce(Some(stored.clone()));
    assert_eq!(peer.announce(None), applied(KeyRecordOutcome::NotAnnounced));
    assert_eq!(peer.stored_record(), Some(stored));

    let empty = verified_peer("t6-absent-empty");
    assert_eq!(
        empty.announce(None),
        applied(KeyRecordOutcome::NotAnnounced)
    );
    assert_eq!(facts_row(&empty.path, empty.key), None);
}

/// A withheld name survives a dropped record: the row keeps
/// `name_withheld` with no record and no generation, which is exactly the
/// state v35 made representable.
#[test]
fn withheld_name_survives_a_dropped_record() {
    let temp = TempDir::new("withheld-drop");
    let (store, path) = open_store(&temp.path);
    store
        .record_machine_id(&MachineId::parse("fedcba9876543210fedcba9876543210").unwrap())
        .unwrap();
    let key = new_key();
    let bound = MachineId::parse("0123456789abcdef0123456789abcdef").unwrap();
    rdv_cli_begin_pairing_ceremony_for_machine(
        &path,
        &key.to_hex(),
        now_ms() + 600_000,
        Some(&bound),
    )
    .unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_machine(&path, &key.to_hex(), Some(&bound)).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    let captured = store.roster_ceremony_counter(key).unwrap().unwrap();
    let contradicting = HelloAnnouncement {
        machine_id: Some("11111111111111111111111111111111".to_string()),
        key_record: Some(record(3, &[("seal_x25519", SEAL_A)])),
        key_record_seen: None,
    };
    assert_eq!(
        store
            .record_session_facts(key, captured, &contradicting, now_ms())
            .unwrap(),
        SessionFactsOutcome::Applied {
            name_conflict: Some(MachineIdConflict {
                bound: bound.as_str().to_string(),
                announced: "11111111111111111111111111111111".to_string(),
            }),
            key_record: KeyRecordOutcome::Stored,
        }
    );
    let dropped = store
        .record_session_facts(
            key,
            captured,
            &announcing(Some(record(3, &[("seal_x25519", SEAL_B)]))),
            now_ms(),
        )
        .unwrap();
    assert_eq!(dropped, applied(KeyRecordOutcome::DroppedConflict));
    let (json, generation, withheld, _) = facts_row(&path, key).expect("the row stays");
    assert_eq!((json, generation, withheld), (None, None, 1));
    let read = store.learned_facts_read(key).unwrap().unwrap();
    assert!(read.name_withheld);
    assert_eq!(read.bound_machine_id.as_deref(), Some(bound.as_str()));
}

// ---------------------------------------------------------------------------
// v35: a record and its generation are held together or not at all
// ---------------------------------------------------------------------------

/// The CHECK refuses a row holding a record without its generation, or a
/// generation without its record. Both-NULL (a withheld name with no record)
/// and both-set are accepted.
#[test]
fn v35_refuses_a_half_set_key_record_pair() {
    let peer = verified_peer("v35-check");
    let conn = rusqlite::Connection::open(&peer.path).unwrap();
    let insert = |record: Option<&str>, generation: Option<i64>| {
        conn.execute(
            "INSERT OR REPLACE INTO peer_facts
                 (peer_pubkey_hex, key_record, key_record_generation, name_withheld, updated_at_ms)
             VALUES (?1, ?2, ?3, 1, 0)",
            rusqlite::params![peer.key.to_hex(), record, generation],
        )
    };
    for (record, generation) in [(Some("{}"), None), (None, Some(1))] {
        let error = insert(record, generation)
            .expect_err("a half-set record pair must be refused")
            .to_string();
        assert!(error.contains("CHECK constraint failed"), "{error}");
    }
    insert(None, None).expect("no record, name withheld");
    insert(Some("{}"), Some(1)).expect("record and generation");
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
            &announcing(Some(record(1, &[("seal_x25519", SEAL_A)]))),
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
            &announcing(Some(record(1, &[("seal_x25519", SEAL_A)]))),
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
    let temp = TempDir::new("t13");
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
                &HelloAnnouncement {
                    machine_id: Some("0123456789abcdef0123456789abcdef".to_string()),
                    key_record: Some(record(1, &[("seal_x25519", SEAL_A)])),
                    key_record_seen: None,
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

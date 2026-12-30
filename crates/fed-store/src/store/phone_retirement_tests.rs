use super::*;
use crate::fixture::Fixture;
use crate::store::trust::{
    export_trust_document, import_trust_document, read_roster_retirement_journal,
    trust_store_descriptor,
};
use crate::store::{
    add_unpaired_device, LedgerAdmitDecision, PairedDevice, ROSTER_RETIREMENTS_JOURNAL,
};
use fed_core::{frame::EffectRef, remote_pair_batch::LowerHex};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use rusqlite::{params, types::Value};
use std::{cell::Cell, path::Path, time::Duration};

const COUNTER: u64 = 7;
const NOW: u64 = 1_790_000_000_000;
const TARGET: u8 = 33;
const TWIN: u8 = 34;

fn key(byte: u8) -> PublicKey {
    PublicKey::try_from_bytes([byte; 32]).unwrap()
}

fn fingerprint(key: PublicKey) -> Fingerprint {
    LowerHex(hex::decode(key.fingerprint()).unwrap().try_into().unwrap())
}

fn journal(f: &Fixture) -> Vec<u8> {
    std::fs::read(f.dir.join(ROSTER_RETIREMENTS_JOURNAL)).unwrap()
}

#[test]
fn phone_retirement_approval_statement_has_exact_canonical_bytes() {
    let bytes = phone_unpair_approval_statement(
        key(31),
        key(32),
        "test:7",
        key(33),
        "test:8",
        1790000000000,
    )
    .unwrap();
    assert_eq!(
        bytes,
        br#"{"computer":"bd706ed14485e080f660ca1bc9865cfb","issued_at_ms":1790000000000,"phone":"85e7eac2862f1cbd85bc18769c75172c","phone_pairing_id":"test:7","target":"de1349c105ffe29ab10b68492986aa6c","target_pairing_id":"test:8","v":"ck-phone-unpair/v1"}"#
    );
}

struct Rig {
    f: Fixture,
    conn: Connection,
    pairing: String,
    signer: SigningKey,
}

impl Rig {
    fn new() -> Self {
        let f = Fixture::new();
        let conn = Connection::open(&f.path).unwrap();
        for (peer, name, class, build) in [
            (f.phone, "caller", "phone", Some("production")),
            (key(TARGET), "target", "app", None),
            (key(TWIN), "other", "app", None),
        ] {
            add_unpaired_device(
                &f.path,
                f.local.public(),
                PairedDevice {
                    public_key: peer,
                    name: name.into(),
                    address: None,
                    bind_session: format!("fed-peer-{name}"),
                    permission_group: None,
                },
            )
            .unwrap();
            conn.execute(
                "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch,
                                     device_class, ceremony_counter, build_class)
                 VALUES (?1, 'local_verified', 1, '0', ?2, ?3, ?4)",
                params![peer.to_hex(), class, COUNTER as i64, build],
            )
            .unwrap();
        }
        let pairing = format!("{}:{COUNTER}", f.store.incarnation());
        Self {
            f,
            conn,
            pairing,
            signer: SigningKey::from_slice(&[21; 32]).unwrap(),
        }
    }

    fn install_key(&self, peer: PublicKey, source: &str, readable: bool) {
        let point = self.signer.verifying_key().to_encoded_point(false);
        let bytes = if readable { point.as_bytes() } else { &[0; 65] };
        self.conn.execute(
            "INSERT INTO consent_keys (peer_pubkey_hex, pairing_id, public_key, registered_ms, source)
             VALUES (?1, ?2, ?3, 0, ?4)
             ON CONFLICT(peer_pubkey_hex, pairing_id) DO UPDATE SET public_key = excluded.public_key",
            params![peer.to_hex(), self.pairing, bytes, source],
        ).unwrap();
    }

    fn approval(&self, target: PublicKey, pairing: &str, issued_at_ms: i64) -> PhoneUnpairApproval {
        let statement = phone_unpair_approval_statement(
            self.f.local.public(),
            self.f.phone,
            &self.pairing,
            target,
            pairing,
            issued_at_ms,
        )
        .unwrap();
        let sig: Signature = self.signer.sign(&statement);
        PhoneUnpairApproval {
            issued_at_ms,
            signature_b64url: URL_SAFE_NO_PAD.encode(sig.to_der()),
        }
    }

    fn request<'a>(&'a self, proof: Option<&'a PhoneUnpairApproval>) -> Unpair<'a> {
        Unpair {
            computer: self.f.local.public(),
            caller: self.f.phone,
            expected_counter: COUNTER,
            target: fingerprint(key(TARGET)),
            pairing_id: &self.pairing,
            proof,
        }
    }

    fn unpair(
        &self,
        proof: Option<&PhoneUnpairApproval>,
        now: u64,
    ) -> Result<PublicKey, PhoneRetirementError> {
        self.f
            .store
            .retire_phone_pairing(
                || now,
                |tx, now| {
                    self.request(proof)
                        .authorize(tx, self.f.store.incarnation(), now, || true)
                },
                || (),
            )
            .map(|(key, ())| key)
    }

    fn admit(&self, peer: PublicKey) {
        let effect = EffectRef {
            incarnation: "88888888-8888-4888-8888-888888888888".into(),
            seq: 1,
        };
        assert_eq!(
            self.f
                .store
                .ledger_admit_claim(
                    peer,
                    &peer.fingerprint(),
                    &effect,
                    4096,
                    fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                    fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                    0,
                    None,
                    &mut || true,
                    None,
                )
                .unwrap()
                .decision,
            LedgerAdmitDecision::Admit
        );
    }

    fn rows(&self) -> Vec<Vec<Value>> {
        [
            "SELECT * FROM roster ORDER BY peer_pubkey_hex",
            "SELECT * FROM paired_devices ORDER BY public_key_hex",
            "SELECT * FROM dedup_ledger ORDER BY peer_fp, incarnation, seq",
            "SELECT * FROM ledger_meta ORDER BY peer_fp, incarnation",
        ]
        .iter()
        .flat_map(|sql| {
            let mut query = self.conn.prepare(sql).unwrap();
            let count = query.column_count();
            query
                .query_map([], |row| {
                    (0..count).map(|i| row.get::<_, Value>(i)).collect()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        })
        .collect()
    }

    fn refuses(&self, code: &str, call: impl FnOnce() -> Result<PublicKey, PhoneRetirementError>) {
        let saved = self.rows();
        let lines = journal(&self.f);
        let error = call().unwrap_err();
        assert_eq!(
            code,
            match error {
                PhoneRetirementError::PairingChanged => "pairing_changed",
                PhoneRetirementError::NotAvailable | PhoneRetirementError::BeforeRetirement(_) =>
                    "not_available",
                PhoneRetirementError::ApprovalRequired => "approval_required",
                PhoneRetirementError::ApprovalInvalid => "approval_invalid",
                PhoneRetirementError::TakenBack | PhoneRetirementError::Unknown =>
                    panic!("expected a refusal, got {error:?}"),
            }
        );
        assert_eq!(
            self.rows(),
            saved,
            "refusal changed saved device, roster or ledgers"
        );
        assert_eq!(
            journal(&self.f),
            lines,
            "refusal changed the retirement journal"
        );
    }
}

#[test]
fn phone_retirement_unpair_checks_exact_pairings_then_class_key_and_proof() {
    let rig = Rig::new();
    let caller = rig.f.phone;
    let target = key(TARGET);
    rig.admit(caller);
    rig.admit(target);
    rig.install_key(target, "vouched", true);
    let now = NOW as i64;
    let valid = rig.approval(target, &rig.pairing, now);
    let expired = rig.approval(target, &rig.pairing, now - 120_001);

    for proof in [None, Some(&valid)] {
        rig.refuses("approval_invalid", || rig.unpair(proof, NOW));
    }
    rig.install_key(caller, "self", true);
    rig.refuses("approval_required", || rig.unpair(None, NOW));

    for proof in [
        expired,
        rig.approval(target, &rig.pairing, now + 1),
        rig.approval(key(TWIN), &rig.pairing, now),
        PhoneUnpairApproval {
            issued_at_ms: now,
            signature_b64url: "wrong+alphabet".into(),
        },
        PhoneUnpairApproval {
            issued_at_ms: now,
            signature_b64url: URL_SAFE_NO_PAD.encode(b"not DER"),
        },
        PhoneUnpairApproval {
            issued_at_ms: now,
            signature_b64url: format!("{}=", valid.signature_b64url),
        },
    ] {
        rig.refuses("approval_invalid", || rig.unpair(Some(&proof), NOW));
    }

    let expired = rig.approval(target, &rig.pairing, now - 120_001);
    rig.conn
        .execute(
            "UPDATE roster SET ceremony_counter = 8 WHERE peer_pubkey_hex = ?1",
            [target.to_hex()],
        )
        .unwrap();
    rig.refuses("pairing_changed", || rig.unpair(Some(&expired), NOW));
    let next_pairing = format!("{}:8", rig.f.store.incarnation());
    let old_proof = Unpair {
        pairing_id: &next_pairing,
        ..rig.request(Some(&valid))
    };
    rig.refuses("approval_invalid", || {
        rig.f
            .store
            .retire_phone_pairing(
                || NOW,
                |tx, now| old_proof.authorize(tx, rig.f.store.incarnation(), now, || true),
                || (),
            )
            .map(|(key, ())| key)
    });
    rig.conn
        .execute(
            "UPDATE roster SET ceremony_counter = 7 WHERE peer_pubkey_hex = ?1",
            [target.to_hex()],
        )
        .unwrap();

    rig.conn.execute(
        "INSERT INTO trust_restore_unconfirmed (peer_pubkey_hex, restored_at_ms) VALUES (?1, 0)",
        [target.to_hex()],
    ).unwrap();
    rig.refuses("pairing_changed", || rig.unpair(Some(&valid), NOW));
    rig.conn
        .execute("DELETE FROM trust_restore_unconfirmed", [])
        .unwrap();
    assert_eq!(
        rig.f
            .store
            .paired_device_snapshot(target)
            .unwrap()
            .unwrap()
            .ceremony_counter,
        COUNTER
    );

    // A changed caller pairing takes precedence over a target that cannot be read.
    rig.conn
        .execute(
            "UPDATE roster SET ceremony_counter = 8 WHERE peer_pubkey_hex = ?1",
            [caller.to_hex()],
        )
        .unwrap();
    rig.install_key(target, "vouched", false);
    rig.refuses("pairing_changed", || rig.unpair(Some(&valid), NOW));
    rig.conn
        .execute(
            "UPDATE roster SET ceremony_counter = 7, build_class = NULL WHERE peer_pubkey_hex = ?1",
            [caller.to_hex()],
        )
        .unwrap();
    rig.refuses("not_available", || rig.unpair(Some(&valid), NOW));
    rig.conn
        .execute(
            "UPDATE roster SET build_class = 'production' WHERE peer_pubkey_hex = ?1",
            [caller.to_hex()],
        )
        .unwrap();
    rig.refuses("not_available", || rig.unpair(Some(&valid), NOW));
    rig.install_key(target, "vouched", true);
    rig.install_key(caller, "self", false);
    rig.refuses("not_available", || rig.unpair(None, NOW));
    rig.install_key(caller, "self", true);

    assert_eq!(rig.unpair(Some(&valid), NOW).unwrap(), target);
    assert!(rig.f.store.roster_entry(target).unwrap().is_none());
    assert!(rig.f.store.paired_device_name(target).unwrap().is_none());
    assert!(rig.f.store.roster_entry(key(TWIN)).unwrap().is_some());
    assert!(rig.f.store.paired_device_name(key(TWIN)).unwrap().is_some());
    assert!(rig.f.store.roster_entry(caller).unwrap().is_some());
}

#[test]
fn phone_retirement_ordinary_target_checks_supplied_proof_but_needs_no_key() {
    let rig = Rig::new();
    let target = key(TARGET);
    let caller = rig.f.phone;
    let proof = rig.approval(target, &rig.pairing, NOW as i64);
    rig.refuses("approval_invalid", || rig.unpair(Some(&proof), NOW));
    rig.install_key(caller, "self", false);
    rig.refuses("not_available", || rig.unpair(None, NOW));
    rig.conn
        .execute(
            "DELETE FROM consent_keys WHERE peer_pubkey_hex = ?1",
            [caller.to_hex()],
        )
        .unwrap();
    let request = |target, allowed| {
        rig.f.store.guarded_phone_unpair(
            rig.f.local.public(),
            (caller, COUNTER),
            fingerprint(target),
            &rig.pairing,
            None,
            || allowed,
        )
    };
    rig.refuses("not_available", || request(caller, true));
    let unknown = key(199);
    rig.refuses("pairing_changed", || request(unknown, true));
    rig.refuses("not_available", || request(unknown, false));
    rig.refuses("not_available", || request(target, false));
    assert_eq!(request(target, true).unwrap(), target);
}

#[test]
fn phone_retirement_ages_proof_only_at_the_locked_authorization_instant() {
    use std::sync::atomic::{AtomicU64, Ordering};

    let rig = Rig::new();
    let target = key(TARGET);
    rig.install_key(rig.f.phone, "self", true);
    let expires = rig.approval(target, &rig.pairing, NOW as i64 - 120_000);

    rig.refuses("approval_invalid", || {
        let tick = AtomicU64::new(NOW);
        let journal = lock_roster_retirement_journal_file(&rig.f.dir).unwrap();
        let request = rig.request(Some(&expires));
        let store = &rig.f.store;
        let path = &rig.f.path;
        let dir = &rig.f.dir;
        let tick = &tick;
        std::thread::scope(|scope| {
            let (started, ready) = std::sync::mpsc::channel();
            let worker = scope.spawn(move || {
                started.send(()).unwrap();
                store.retire_phone_pairing(
                    || {
                        assert_retirement_locks(path, dir);
                        tick.load(Ordering::SeqCst)
                    },
                    |tx, now| request.authorize(tx, store.incarnation(), now, || true),
                    || (),
                )
            });
            ready.recv_timeout(Duration::from_secs(30)).unwrap();
            tick.store(NOW + 1, Ordering::SeqCst);
            drop(journal);
            worker.join().unwrap().map(|(key, ())| key)
        })
    });

    let tick = Cell::new(NOW);
    let store = &rig.f.store;
    let retired = store
        .retire_phone_pairing(
            || {
                assert_retirement_locks(&rig.f.path, &rig.f.dir);
                tick.get()
            },
            |tx, now| {
                rig.request(Some(&expires))
                    .authorize(tx, store.incarnation(), now, || true)
            },
            || tick.set(NOW + 1),
        )
        .unwrap();
    assert_eq!(
        retired,
        (target, ()),
        "a proof accepted at exactly 120000 ms still counts"
    );
    assert_eq!(tick.get(), NOW + 1);
}

fn assert_retirement_locks(path: &Path, dir: &Path) {
    let probe = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join(ROSTER_RETIREMENTS_JOURNAL))
        .unwrap();
    assert!(matches!(
        probe.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    let conn = Connection::open(path).unwrap();
    conn.busy_timeout(Duration::ZERO).unwrap();
    let error = conn.execute_batch("BEGIN IMMEDIATE").unwrap_err();
    assert_eq!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy)
    );
}

#[test]
fn phone_retirement_leave_pins_own_pairing_and_hands_off_the_precommit_hold() {
    let rig = Rig::new();
    let phone = rig.f.phone;
    let store = &rig.f.store;
    let old_pairing = format!("{}:{}", store.incarnation(), COUNTER - 1);
    rig.admit(phone);
    rig.refuses("pairing_changed", || {
        store.guarded_phone_leave(
            phone,
            COUNTER,
            &old_pairing,
            || false,
            || panic!("a refused leave must not hold teardown"),
        )
    });
    rig.refuses("not_available", || {
        store.guarded_phone_leave(
            phone,
            COUNTER,
            &rig.pairing,
            || false,
            || panic!("a pending account removal must not hold teardown"),
        )
    });

    struct Hold<'a>(&'a Cell<bool>);
    impl Drop for Hold<'_> {
        fn drop(&mut self) {
            self.0.set(false);
        }
    }
    let active = Cell::new(false);
    let hold = store
        .guarded_phone_leave(
            phone,
            COUNTER,
            &rig.pairing,
            || true,
            || {
                assert_retirement_locks(&rig.f.path, &rig.f.dir);
                // A separate connection still sees the phone before commit.
                assert!(rig
                    .conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM roster WHERE peer_pubkey_hex = ?1)",
                        [phone.to_hex()],
                        |row| row.get::<_, bool>(0),
                    )
                    .unwrap());
                active.set(true);
                Hold(&active)
            },
        )
        .unwrap();
    assert!(active.get(), "the hold outlives the SQLite commit");
    assert!(store.roster_entry(phone).unwrap().is_none());
    assert!(store.paired_device_name(phone).unwrap().is_none());
    assert!(store.roster_entry(key(TARGET)).unwrap().is_some());
    assert_eq!(
        store.ledger_usage(&phone.fingerprint()).unwrap().row_count,
        1
    );
    drop(hold);
    assert!(!active.get());
}

fn restart_with<T>(mut rig: Rig, offline: impl FnOnce(&Path) -> T) -> (Rig, T) {
    let path = rig.f.path.clone();
    // Close the fixture's store and release its lease without deleting the database.
    let dir = std::mem::take(&mut rig.f.dir);
    let (credential, local, phone, secret) = (
        rig.f.credential.clone(),
        rig.f.local.clone(),
        rig.f.phone,
        rig.f.secret,
    );
    drop((rig.f, rig.conn));
    let offline = offline(&path);
    let mut descriptor = trust_store_descriptor(&path);
    descriptor.module_id = "qr-test".into();
    rig.f = Fixture {
        dir,
        path: path.clone(),
        credential,
        store: std::sync::Arc::new(FedStore::open_for_serving(&descriptor).unwrap()),
        local,
        phone,
        secret,
    };
    rig.conn = Connection::open(path).unwrap();
    (rig, offline)
}

fn restart(rig: Rig) -> Rig {
    restart_with(rig, |_| ()).0
}

fn assert_current_target(rig: &Rig, store: &FedStore, counter: u64) {
    let target = key(TARGET);
    let page = store
        .phone_management_snapshot(rig.f.phone, COUNTER)
        .unwrap();
    assert_eq!(page.caller, CurrentPhoneStatus::Current);
    let row = page
        .devices
        .iter()
        .find(|row| row.pairing.key == target)
        .unwrap();
    assert_eq!(row.pairing.ceremony_counter, counter);
    assert_eq!(row.name.as_deref(), Some("target"));
}

#[test]
fn phone_retirement_before_append_refuses_without_change() {
    let rig = Rig::new();
    rig.admit(rig.f.phone);
    rig.admit(key(TARGET));
    let rows = rig.rows();
    let path = rig.f.dir.join(ROSTER_RETIREMENTS_JOURNAL);
    let moved = rig.f.dir.join("held-journal.jsonl");
    std::fs::rename(&path, &moved).unwrap();
    assert!(matches!(
        rig.unpair(None, NOW),
        Err(PhoneRetirementError::BeforeRetirement(_))
    ));
    assert!(
        !path.exists(),
        "a refused retirement must not create a journal"
    );
    assert_eq!(rig.rows(), rows);
    std::fs::rename(moved, path).unwrap();

    rig.conn
        .execute_batch(
            "CREATE TRIGGER stop_retirement BEFORE DELETE ON roster
             BEGIN SELECT RAISE(ABORT, 'stopped before the journal append'); END;",
        )
        .unwrap();
    rig.refuses("not_available", || rig.unpair(None, NOW));
    rig.conn
        .execute_batch("DROP TRIGGER stop_retirement")
        .unwrap();
    assert_eq!(rig.unpair(None, NOW).unwrap(), key(TARGET));
}

#[test]
fn phone_retirement_failed_appends_are_taken_back_across_restart_and_import() {
    use faults::Fault::*;
    let target = key(TARGET);
    let target_hex = target.to_hex();
    for fault in [PartialLine, Sync, BeforeCommit] {
        let (mut rig, backup) = restart_with(Rig::new(), |path| {
            export_trust_document(path).unwrap().bytes
        });
        rig.admit(rig.f.phone);
        rig.admit(target);
        let rows = rig.rows();
        faults::arm(&[fault]);
        let result = rig.unpair(None, NOW);
        assert!(
            matches!(result, Err(PhoneRetirementError::TakenBack)),
            "{fault:?}: {result:?}"
        );
        faults::assert_used();
        assert_eq!(rig.rows(), rows, "{fault:?}: retirement changed store rows");
        assert_current_target(&rig, &rig.f.store, COUNTER);

        assert!(journal(&rig.f).ends_with(b"\n"));
        let lines = read_roster_retirement_journal(&rig.f.dir).unwrap();
        if fault == PartialLine {
            assert_eq!(lines.len(), 1, "the torn line must be cut off");
        } else {
            assert!(
                matches!(lines.as_slice(), [RosterJournalEntry::Retire { peer_pubkey_hex, .. }, _]
                if *peer_pubkey_hex == target_hex)
            );
        }
        assert!(
            matches!(lines.last(), Some(RosterJournalEntry::Repair { peer_pubkey_hex, .. })
            if *peer_pubkey_hex == target_hex)
        );

        rig = restart(rig);
        assert!(!rig.f.store.retirement_journal_unreadable());
        assert_current_target(&rig, &rig.f.store, COUNTER);

        // Import the same backup with each version of the journal. Only the
        // retirement after the Repair may take the pairing out of the backup.
        for (dir, should_keep) in [("repaired", true), ("unpaired", false)] {
            if !should_keep {
                assert_eq!(rig.unpair(None, NOW).unwrap(), target);
                rig = restart(rig);
                assert!(rig.f.store.roster_entry(target).unwrap().is_none());
                assert!(rig.f.store.paired_device_name(target).unwrap().is_none());
            }
            let import_dir = rig.f.dir.join(dir);
            std::fs::create_dir(&import_dir).unwrap();
            std::fs::copy(
                rig.f.dir.join(ROSTER_RETIREMENTS_JOURNAL),
                import_dir.join(ROSTER_RETIREMENTS_JOURNAL),
            )
            .unwrap();
            import_trust_document(&backup, &import_dir, None).unwrap();
            let imported =
                FedStore::open(&trust_store_descriptor(&import_dir.join("store.db"))).unwrap();
            assert_eq!(
                imported.roster_entry(target).unwrap().is_some(),
                should_keep
            );
            assert_eq!(
                imported.paired_device_name(target).unwrap().is_some(),
                should_keep
            );
        }
    }
}

#[test]
fn phone_retirement_readback_keeps_the_leave_hold_only_after_commit() {
    use faults::Fault::*;

    struct Hold<'a>(&'a Cell<bool>);
    impl Drop for Hold<'_> {
        fn drop(&mut self) {
            self.0.set(false);
        }
    }

    for (points, committed, taken_back) in [
        (&[AfterCommit][..], true, false),
        (&[BeforeCommit][..], false, true),
        (&[BeforeCommit, RepairSync][..], false, false),
        (&[BeforeCommit, RecoveryRead][..], false, false),
    ] {
        let rig = restart(Rig::new());
        let store = &rig.f.store;
        let phone = rig.f.phone;
        rig.admit(phone);
        let rows = rig.rows();
        let name_path = rig.f.dir.join(instance::STORE_INSTANCE_FILE);
        let names = || {
            let file: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&name_path).unwrap()).unwrap();
            file["instances"].as_array().unwrap().clone()
        };
        let old_names = names();
        assert_eq!(old_names.len(), 1);
        faults::arm(points);
        let active = Cell::new(false);
        let result = store.guarded_phone_leave(
            phone,
            COUNTER,
            &rig.pairing,
            || true,
            || {
                active.set(true);
                Hold(&active)
            },
        );
        faults::assert_used();
        let named = names();
        if committed {
            let hold = result.unwrap();
            assert!(active.get(), "commit readback must hand the hold back");
            assert!(store.roster_entry(phone).unwrap().is_none());
            assert!(store.paired_device_name(phone).unwrap().is_none());
            assert_eq!(named.len(), 1, "the former store ID must be removed");
            assert_ne!(named, old_names);
            assert!(matches!(
                read_roster_retirement_journal(&rig.f.dir)
                    .unwrap()
                    .as_slice(),
                [RosterJournalEntry::Retire { .. }]
            ));
            drop(hold);
        } else {
            assert!(
                if taken_back {
                    matches!(result, Err(PhoneRetirementError::TakenBack))
                } else {
                    matches!(result, Err(PhoneRetirementError::Unknown))
                },
                "{points:?}"
            );
            assert_eq!(rig.rows(), rows, "{points:?}");
            assert_eq!(named.len(), 2);
            assert_eq!(
                named[0], old_names[0],
                "rollback must still name this store"
            );
            assert_eq!(
                store.current_phone(phone, COUNTER).unwrap(),
                CurrentPhoneStatus::Current
            );
        }
        assert!(!active.get(), "the hold outlived {points:?}");
    }
}

#[test]
fn phone_retirement_restart_replays_crash_only_against_the_old_local_pairing() {
    use crate::store::pairing_cli::note_known_retirement_tx;

    let target = key(TARGET);
    let target_hex = target.to_hex();
    for (provenance, re_paired) in [
        ("local_verified", false),
        ("org_member", false),
        ("local_verified", true),
    ] {
        let mut rig = restart(Rig::new());
        rig.conn
            .execute(
                "UPDATE roster SET provenance = ?2 WHERE peer_pubkey_hex = ?1",
                params![target_hex, provenance],
            )
            .unwrap();

        // A crash skips in-process recovery. Leave the actual
        // synced retirement line on disk without committing the SQLite writes.
        {
            let mut file = lock_roster_retirement_journal_file(&rig.f.dir).unwrap();
            let tx = rig
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            let (outcome, _) = retire_roster_entry_tx(
                &tx,
                &mut RetirementJournal::new(&mut file),
                &rig.f.dir,
                &target_hex,
                None,
                false,
                true,
            )
            .unwrap();
            assert_eq!(outcome, RosterRetirementOutcome::Retired);
            tx.rollback().unwrap();
        }
        assert!(
            matches!(read_roster_retirement_journal(&rig.f.dir).unwrap().as_slice(),
            [RosterJournalEntry::Retire { peer_pubkey_hex, .. }] if *peer_pubkey_hex == target_hex)
        );
        assert_current_target(&rig, &rig.f.store, COUNTER);

        if re_paired {
            // A new pairing records the retirement it follows in its own
            // transaction. Its own Repair is not required for local startup.
            let mut file = lock_roster_retirement_journal_file(&rig.f.dir).unwrap();
            let tx = rig
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            note_known_retirement_tx(&tx, &mut file, &rig.f.dir, &target_hex).unwrap();
            tx.execute(
                "UPDATE roster SET ceremony_counter = ceremony_counter + 1,
                       roster_version = roster_version + 1 WHERE peer_pubkey_hex = ?1",
                [&target_hex],
            )
            .unwrap();
            tx.commit().unwrap();
        }

        let rig = restart(rig);
        let reopened = &rig.f.store;
        assert!(!reopened.retirement_journal_unreadable());
        if provenance == "local_verified" && !re_paired {
            assert!(reopened.roster_entry(target).unwrap().is_none());
            assert!(reopened.paired_device_name(target).unwrap().is_none());
            assert_eq!(reopened.unpaired_again(), ["target"]);
        } else {
            assert!(reopened.unpaired_again().is_empty());
            assert_current_target(&rig, reopened, COUNTER + u64::from(re_paired));
        }
    }
}

use super::*;
use crate::fixture::Fixture;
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
                        .authorize(tx, self.f.store.incarnation(), now)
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
                PhoneRetirementError::RetirementFailed(_) =>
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
                |tx, now| old_proof.authorize(tx, rig.f.store.incarnation(), now),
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
    let request = |target| {
        rig.f.store.guarded_phone_unpair(
            rig.f.local.public(),
            caller,
            COUNTER,
            fingerprint(target),
            &rig.pairing,
            None,
        )
    };
    rig.refuses("not_available", || request(caller));
    assert_eq!(request(target).unwrap(), target);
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
                    |tx, now| request.authorize(tx, store.incarnation(), now),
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
                    .authorize(tx, store.incarnation(), now)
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
        store.guarded_phone_leave(phone, COUNTER, &old_pairing, || {
            panic!("a refused leave must not hold teardown")
        })
    });

    struct Hold<'a>(&'a Cell<bool>);
    impl Drop for Hold<'_> {
        fn drop(&mut self) {
            self.0.set(false);
        }
    }
    let active = Cell::new(false);
    let hold = store
        .guarded_phone_leave(phone, COUNTER, &rig.pairing, || {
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
        })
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

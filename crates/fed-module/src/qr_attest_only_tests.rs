//! Attest-only QR windows: an already-paired phone proves its release build
//! without being unpaired, and nothing but the proof changes.
use super::*;
use crate::{
    qr_pairing::attestation_tests::production_key,
    runtime::qr_pairing_tests::{Fixture, Phone},
    store::*,
};
use fed_core::{
    pairing::{declined_frame, derive_psk, granted_frame, PAIRING_PATTERN},
    rdv::{DecimalString, LocalTombstoneRecord},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const WORDS: &str = "river apple cloud lamp";

/// Make the fixture's phone a verified, rostered phone, as a finished
/// pairing leaves it.
fn paired_phone(f: &Fixture) {
    rdv_cli_begin_pairing_ceremony_for_machine(&f.path, f.phone, now_ms() + 60_000, None).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&f.path, f.phone, None, "phone").unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
}

fn open_attest(f: &Fixture, fingerprint: &str, profile_peers: &[PublicKey]) -> Result<i64, String> {
    qr_cli_open_attest(
        &f.path,
        &derive_psk(f.local.public(), &f.secret),
        fingerprint,
        profile_peers,
        &f.credential,
        now_ms(),
    )
    .map_err(|error| error.to_string())
}

fn sql(f: &Fixture, statement: &str) {
    rusqlite::Connection::open(&f.path)
        .unwrap()
        .execute_batch(statement)
        .unwrap();
}

/// Every roster and peer-key column for the phone except the three proof
/// columns, plus the retirements journal: what an attest-only commit must
/// leave exactly as it was.
fn untouched_state(f: &Fixture) -> (Vec<String>, Vec<String>, Option<Vec<u8>>) {
    let conn = rusqlite::Connection::open(&f.path).unwrap();
    let dump = |query: &str| -> Vec<String> {
        let mut statement = conn.prepare(query).unwrap();
        let columns: Vec<String> = statement.column_names().map(String::from).collect();
        statement
            .query_map([f.phone.to_hex()], |row| {
                let mut fields = Vec::new();
                for (index, name) in columns.iter().enumerate() {
                    if matches!(
                        name.as_str(),
                        "attest_public_key" | "attest_counter" | "build_class"
                    ) {
                        continue;
                    }
                    let value: rusqlite::types::Value = row.get(index)?;
                    fields.push(format!("{name}={value:?}"));
                }
                Ok(fields.join(","))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    let roster = dump("SELECT * FROM roster WHERE peer_pubkey_hex = ?1");
    let keys = dump("SELECT * FROM peer_keys WHERE peer_pubkey_hex = ?1 ORDER BY 1, 2");
    assert_eq!(roster.len(), 1, "the phone has one roster row");
    let journal = std::fs::read(f.dir.join("roster-retirements.jsonl")).ok();
    (roster, keys, journal)
}

fn assert_no_proof(f: &Fixture) {
    let proof = f.store.roster_attestation(f.phone).unwrap().unwrap();
    assert_eq!(proof.public_key, None);
    assert_eq!(proof.counter, None);
    assert_eq!(proof.build_class, None);
}

#[test]
fn attest_open_refuses_ineligible_devices_and_keeps_the_open_window() {
    let unrelated = PublicKey::try_from_bytes([9; 32]).unwrap();
    for case in [
        "unknown",
        "profile_only",
        "unverified",
        "nonphone",
        "tombstoned",
    ] {
        let f = Fixture::new();
        let mut fingerprint = f.phone.fingerprint();
        let mut profile_peers = vec![];
        match case {
            "unknown" => {
                paired_phone(&f);
                fingerprint = unrelated.fingerprint();
            }
            "profile_only" => profile_peers.push(f.phone),
            "unverified" => {
                paired_phone(&f);
                sql(&f, "UPDATE roster SET provenance = 'local_revoked'");
            }
            "nonphone" => {
                paired_phone(&f);
                sql(&f, "UPDATE roster SET device_class = 'computer'");
            }
            _ => {
                paired_phone(&f);
                f.store
                    .rdv_append_tombstone(&LocalTombstoneRecord {
                        x25519_pubkey_hex: f.phone.to_hex(),
                        enrollment_id: "old".into(),
                        generation: DecimalString::from(1),
                        supersession_generation: None,
                        issued_at_ms: DecimalString::from(1),
                    })
                    .unwrap();
            }
        }
        let open = f.open();
        let error = open_attest(&f, &fingerprint, &profile_peers).unwrap_err();
        let expected = match case {
            "unknown" => "no paired device has fingerprint",
            "profile_only" | "unverified" => "isn't verified",
            "nonphone" => "isn't a phone",
            _ => "tombstoned",
        };
        assert!(error.contains(expected), "{case}: {error}");
        assert_eq!(f.row(open).state, "open", "{case}: a refusal opens nothing");
        let latest: i64 = rusqlite::Connection::open(&f.path)
            .unwrap()
            .query_row("SELECT MAX(id) FROM qr_pairing_windows", [], |r| r.get(0))
            .unwrap();
        assert_eq!(latest, open, "{case}: no window was inserted");
    }
}

#[test]
fn attest_window_is_a_phone_window_naming_its_target() {
    let f = Fixture::new();
    paired_phone(&f);
    let old = f.open();
    // A profile peer resolves the same key as the roster row does.
    let id = open_attest(&f, &f.phone.fingerprint(), &[f.phone]).unwrap();
    assert_eq!(
        f.row(old).state,
        "expired",
        "a new window replaces the open one"
    );
    let row = f.row(id);
    assert_eq!(row.class, "phone");
    assert_eq!(row.attest_target, Some(f.phone));
    assert_eq!(f.row(f.open()).attest_target, None);
    let conn = rusqlite::Connection::open(&f.path).unwrap();
    let stored: String = conn
        .query_row(
            "SELECT attest_target_pubkey FROM qr_pairing_windows WHERE id = ?1",
            [id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored, f.phone.to_hex());
    for bad in [f.phone.to_hex().to_uppercase(), "ab".repeat(31)] {
        assert!(
            conn.execute(
                "UPDATE qr_pairing_windows SET attest_target_pubkey = ?1 WHERE id = ?2",
                rusqlite::params![bad, id],
            )
            .is_err(),
            "the column holds 64 lowercase hex digits only"
        );
    }
}

/// The first pairing message from an initiator with static key `private`.
fn first_from(f: &Fixture, private: &[u8; 32]) -> Vec<u8> {
    let mut state = snow::Builder::new(PAIRING_PATTERN.parse().unwrap())
        .prologue(b"subc-fed/1")
        .unwrap()
        .local_private_key(private)
        .unwrap()
        .remote_public_key(f.local.public().as_bytes())
        .unwrap()
        .psk(1, &derive_psk(f.local.public(), &f.secret))
        .unwrap()
        .build_initiator()
        .unwrap();
    let mut message = vec![0; 96];
    assert_eq!(state.write_message(&[], &mut message).unwrap(), 96);
    message
}

#[tokio::test]
async fn attest_window_gives_another_account_device_zero_bytes() {
    let f = Fixture::new();
    let keypair = snow::Builder::new(PAIRING_PATTERN.parse().unwrap())
        .generate_keypair()
        .unwrap();
    let other_private: [u8; 32] = keypair.private.as_slice().try_into().unwrap();
    let other = PublicKey::try_from_bytes(keypair.public.as_slice().try_into().unwrap()).unwrap();
    // Both phones are live devices on the account; only one is the target.
    f.seed(&[f.phone, other]);
    paired_phone(&f);
    let id = open_attest(&f, &f.phone.fingerprint(), &[]).unwrap();
    let (addr, shutdown, task, _) = f.listener(TrialLimits::default()).await;
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let message = first_from(&f, &other_private);
    let mut framed = (message.len() as u32).to_le_bytes().to_vec();
    framed.extend_from_slice(&message);
    stream.write_all(&framed).await.unwrap();
    let mut byte = [0];
    let read = tokio::time::timeout(Duration::from_secs(30), stream.read(&mut byte))
        .await
        .expect("refusal must close");
    assert!(
        matches!(read, Ok(0)) || read.is_err(),
        "a non-target device gets zero bytes"
    );
    tokio::time::timeout(Duration::from_secs(30), async {
        while qr_cli_foreign_sources(&f.path, id).unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the attempt was recorded");
    let row = f.row(id);
    assert_eq!(row.state, "open", "the window stays open");
    assert!(row.peer.is_none(), "the non-target key never claimed it");
    assert!(row.failed_trials >= 1);
    // The target itself still can.
    let _phone = Phone::dial(&f, addr).await;
    assert_eq!(f.row(id).peer, Some(f.phone));
    qr_cli_decline(&f.path, id, now_ms()).unwrap();
    shutdown.cancel();
    task.await.unwrap();
}

async fn pending_window(f: &Fixture, id: i64) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while f.row(id).state != "pending" {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the window became pending");
}

#[tokio::test]
async fn attest_confirm_records_only_the_proof() {
    let f = Fixture::new();
    paired_phone(&f);
    let approved = ["federation.secret_use".to_string()].into_iter().collect();
    assert!(f
        .store
        .sharing_set(f.phone, "claustrum", "vault", Some(&approved))
        .unwrap());
    let switches = f.store.sharing_approvals(f.phone).unwrap();
    let profile = f.dir.join("profile.json");
    std::fs::write(
        &profile,
        b"{\"not\":\"read by an attest-only confirmation\"}",
    )
    .unwrap();
    std::fs::write(f.dir.join("roster-retirements.jsonl"), b"").unwrap();
    let before = untouched_state(&f);
    let counter = f.store.roster_ceremony_counter(f.phone).unwrap();
    let id = open_attest(&f, &f.phone.fingerprint(), &[]).unwrap();
    let (addr, shutdown, task, _) = f.listener(TrialLimits::default()).await;
    let mut phone = Phone::dial(&f, addr).await;
    pending_window(&f, id).await;
    let key = production_key();
    assert!(f
        .store
        .qr_record_attestation(id, Some(&key), now_ms())
        .unwrap());
    let (row, approval) = qr_pending_approval(&f.path, id).unwrap().unwrap();
    assert_eq!(
        crate::pairing_qr::confirm_managed(&f.path, &row, &phone.words, &approval).unwrap(),
        crate::store::QrConfirmation::Granted {
            replaced: false,
            journal_error: None
        }
    );
    phone.result(&granted_frame()).await;
    assert_eq!(f.row(id).state, "granted");
    let proof = f.store.roster_attestation(f.phone).unwrap().unwrap();
    assert_eq!(proof.public_key, Some(key.public_key));
    assert_eq!(proof.counter, Some(0));
    assert_eq!(proof.build_class, Some(BuildClass::Production));
    assert_eq!(
        untouched_state(&f),
        before,
        "class, keys and journal unchanged"
    );
    assert_eq!(f.store.roster_ceremony_counter(f.phone).unwrap(), counter);
    assert_eq!(f.store.sharing_approvals(f.phone).unwrap(), switches);
    assert_eq!(
        std::fs::read(&profile).unwrap(),
        b"{\"not\":\"read by an attest-only confirmation\"}",
        "the profile file is never touched"
    );
    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn attest_confirm_without_a_staged_proof_declines() {
    let f = Fixture::new();
    paired_phone(&f);
    let before = untouched_state(&f);
    let id = open_attest(&f, &f.phone.fingerprint(), &[]).unwrap();
    let (addr, shutdown, task, _) = f.listener(TrialLimits::default()).await;
    let mut phone = Phone::dial(&f, addr).await;
    pending_window(&f, id).await;
    assert_eq!(
        qr_cli_confirm_attest(&f.path, id, &phone.words, now_ms()).unwrap(),
        QrAttestOutcome::NoProof
    );
    phone.result(&declined_frame()).await;
    assert_eq!(f.row(id).state, "declined");
    assert_no_proof(&f);
    assert_eq!(untouched_state(&f), before);
    shutdown.cancel();
    task.await.unwrap();
}

#[test]
fn attest_confirm_declines_a_target_retired_after_pending() {
    for retire in ["revoked", "tombstoned", "deleted"] {
        let f = Fixture::new();
        paired_phone(&f);
        let id = open_attest(&f, &f.phone.fingerprint(), &[]).unwrap();
        assert!(f
            .store
            .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
            .unwrap());
        f.store
            .qr_pending(id, &fed_core::pairing::typed_words_audit_hash(WORDS))
            .unwrap();
        assert!(f
            .store
            .qr_record_attestation(id, Some(&production_key()), now_ms())
            .unwrap());
        match retire {
            "revoked" => sql(&f, "UPDATE roster SET provenance = 'local_revoked'"),
            "tombstoned" => f
                .store
                .rdv_append_tombstone(&LocalTombstoneRecord {
                    x25519_pubkey_hex: f.phone.to_hex(),
                    enrollment_id: "old".into(),
                    generation: DecimalString::from(1),
                    supersession_generation: None,
                    issued_at_ms: DecimalString::from(1),
                })
                .unwrap(),
            _ => f.store.roster_delete(f.phone).unwrap(),
        }
        assert_eq!(
            qr_cli_confirm_attest(&f.path, id, WORDS, now_ms()).unwrap(),
            QrAttestOutcome::Ineligible,
            "{retire}"
        );
        assert_eq!(f.row(id).state, "declined", "{retire}");
        assert!(
            f.store
                .roster_attestation(f.phone)
                .unwrap()
                .is_none_or(|proof| proof.public_key.is_none() && proof.build_class.is_none()),
            "{retire}: no proof recorded"
        );
    }
}

#[test]
fn attest_window_is_never_granted_as_a_new_pairing() {
    let f = Fixture::new();
    paired_phone(&f);
    let before = untouched_state(&f);
    let id = open_attest(&f, &f.phone.fingerprint(), &[]).unwrap();
    assert!(f
        .store
        .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
        .unwrap());
    f.store
        .qr_pending(id, &fed_core::pairing::typed_words_audit_hash(WORDS))
        .unwrap();
    // The ordinary confirmation routes an attest-only window to the
    // proof-only commit, which declines without a proof.
    assert_eq!(
        qr_cli_confirm(&f.path, id, WORDS, now_ms()).unwrap(),
        RdvPairingConfirmationOutcome::Stale
    );
    assert_eq!(f.row(id).state, "declined");
    assert_eq!(untouched_state(&f), before);
}

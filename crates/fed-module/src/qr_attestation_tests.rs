use super::*;
use crate::{runtime::qr_pairing_tests::Fixture, store::*};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fed_core::pairing::derive_psk;
use sha2::{Digest, Sha256};

const WORDS: &str = "river apple cloud lamp";

fn sample() -> ([u8; 32], PairingAttestation) {
    let raw: serde_json::Value = serde_json::from_str(include_str!(
        "../../../test-vectors/app-attest-v1/sample-323.json"
    ))
    .unwrap();
    (
        Sha256::digest(b"ck-attest-vector-h-v1").into(),
        PairingAttestation {
            key_id: URL_SAFE_NO_PAD
                .decode(raw["key_id"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            attestation: URL_SAFE_NO_PAD
                .decode(raw["attestation"].as_str().unwrap())
                .unwrap(),
        },
    )
}

pub(crate) fn production_key() -> AttestedKey {
    let (h, frame) = sample();
    verify_pairing_attestation(&h, &frame, "phone")
        .unwrap()
        .unwrap()
}

fn pending(f: &Fixture, class: &str) -> i64 {
    let id = qr_cli_open(
        &f.path,
        &derive_psk(f.local.public(), &f.secret),
        class,
        "mobile",
        &f.credential,
        now_ms(),
    )
    .unwrap();
    assert!(f
        .store
        .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
        .unwrap());
    assert!(f
        .store
        .qr_pending(id, &typed_words_audit_hash(WORDS))
        .unwrap());
    id
}

fn stage(f: &Fixture, id: i64, outcome: Result<AttestedKey, AttestError>) {
    let (h, frame) = sample();
    // The sample was signed over a fixed transcript, not a live Noise handshake.
    // Inject its verified result while exercising the class and recording path.
    let proof = verify_pairing_attestation_with(&h, &frame, &f.row(id).class, |_, _, _, _| outcome)
        .ok()
        .flatten();
    f.store
        .qr_record_attestation(id, proof.as_ref(), now_ms())
        .unwrap();
}

fn grant(f: &Fixture, id: i64) {
    assert!(matches!(
        qr_cli_confirm(&f.path, id, WORDS, now_ms()).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    ));
}

fn assert_no_proof(f: &Fixture) {
    let proof = f.store.roster_attestation(f.phone).unwrap().unwrap();
    assert_eq!(proof.public_key, None);
    assert_eq!(proof.counter, None);
    assert_eq!(proof.build_class, None);
}

#[test]
fn pairing_attestation_seam_uses_double_hashed_transcript_and_app_id() {
    let (h, frame) = sample();
    let key =
        verify_pairing_attestation_with(&h, &frame, "phone", |bytes, key_id, hash, app_id| {
            assert_eq!(app_id, "5R5846NBPW.io.cortexkit.alfonso");
            assert_eq!(
                hex::encode(hash),
                "04adea2ece801561117ef55d7d76d3725d7a69c100e06d38261a07978fdfcf03"
            );
            verify_attestation(bytes, key_id, hash, app_id, &RootCa::apple().unwrap())
        })
        .unwrap()
        .unwrap();
    assert_eq!(key.environment, Environment::Production);
    assert_eq!(
        verify_pairing_attestation(&[0; 32], &frame, "phone"),
        Err(AttestError::Nonce)
    );
}

#[test]
fn qr_attestation_production_grant_then_plain_cli_repair_clears_all_proof() {
    let f = Fixture::new();
    let id = pending(&f, "phone");
    let key = production_key();
    stage(&f, id, Ok(key.clone()));
    assert!(f.store.roster_entry(f.phone).unwrap().is_none());
    grant(&f, id);
    let proof = f.store.roster_attestation(f.phone).unwrap().unwrap();
    assert_eq!(proof.public_key, Some(key.public_key));
    assert_eq!(proof.counter, Some(0));
    assert_eq!(proof.build_class, Some(BuildClass::Production));

    rusqlite::Connection::open(&f.path)
        .unwrap()
        .execute("UPDATE roster SET device_class = NULL", [])
        .unwrap();
    let version = f
        .store
        .roster_entry(f.phone)
        .unwrap()
        .unwrap()
        .roster_version;
    roster_cli_set_class(&f.path, f.phone, version, None, "phone").unwrap();
    assert_eq!(f.store.roster_attestation(f.phone).unwrap().unwrap(), proof);
    // Both pair --confirm-code and verify-code --confirm consume this ceremony.
    rdv_cli_begin_pairing_ceremony(&f.path, f.phone, now_ms() + 60_000).unwrap();
    assert!(matches!(
        rdv_cli_confirm_pairing_ceremony(&f.path, f.phone).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    ));
    assert_no_proof(&f);
}

#[test]
fn qr_attestation_absent_failed_development_and_nonphone_grants_have_no_proof() {
    for case in ["absent", "failed", "development", "nonphone"] {
        let f = Fixture::new();
        let class = if case == "nonphone" { "sim" } else { "phone" };
        let id = pending(&f, class);
        let mut key = production_key();
        if case == "development" {
            key.environment = Environment::Development;
        }
        if case != "absent" {
            stage(
                &f,
                id,
                if case == "failed" {
                    Err(AttestError::Nonce)
                } else {
                    Ok(key)
                },
            );
        }
        grant(&f, id);
        assert_no_proof(&f);
        assert_eq!(
            f.store
                .roster_entry(f.phone)
                .unwrap()
                .unwrap()
                .device_class
                .map(|class| class.as_str()),
            Some(class)
        );
    }
}

#[test]
fn qr_attestation_decline_and_expiry_never_roster_or_accept_late_proof() {
    for expired in [false, true] {
        let f = Fixture::new();
        let id = pending(&f, "phone");
        stage(&f, id, Ok(production_key()));
        if expired {
            f.store
                .qr_expire_session(id, now_ms() + QR_PENDING_MS)
                .unwrap();
        } else {
            qr_cli_decline(&f.path, id, now_ms()).unwrap();
        }
        assert!(!f
            .store
            .qr_record_attestation(id, Some(&production_key()), now_ms())
            .unwrap());
        assert!(f.store.roster_attestation(f.phone).unwrap().is_none());
    }
}

#[test]
fn qr_attestation_and_cli_clearing_are_atomic_with_roster_grants() {
    let f = Fixture::new();
    let id = pending(&f, "phone");
    stage(&f, id, Ok(production_key()));
    let conn = rusqlite::Connection::open(&f.path).unwrap();
    conn.execute_batch("CREATE TRIGGER refuse_proof BEFORE UPDATE OF attest_public_key ON roster WHEN NEW.attest_public_key IS NOT NULL BEGIN SELECT RAISE(ABORT, 'proof write refused'); END;").unwrap();
    assert!(qr_cli_confirm(&f.path, id, WORDS, now_ms()).is_err());
    assert_eq!(f.row(id).state, "pending");
    assert!(f.store.roster_entry(f.phone).unwrap().is_none());
    conn.execute_batch("DROP TRIGGER refuse_proof;").unwrap();
    grant(&f, id);
    let before = f.store.roster_entry(f.phone).unwrap().unwrap();
    rdv_cli_begin_pairing_ceremony(&f.path, f.phone, now_ms() + 60_000).unwrap();
    conn.execute_batch("CREATE TRIGGER refuse_clear BEFORE UPDATE OF attest_public_key ON roster WHEN NEW.attest_public_key IS NULL BEGIN SELECT RAISE(ABORT, 'proof clear refused'); END;").unwrap();
    assert!(rdv_cli_confirm_pairing_ceremony(&f.path, f.phone).is_err());
    assert_eq!(
        f.store
            .roster_entry(f.phone)
            .unwrap()
            .unwrap()
            .roster_version,
        before.roster_version
    );
    assert_eq!(
        f.store
            .roster_attestation(f.phone)
            .unwrap()
            .unwrap()
            .build_class,
        Some(BuildClass::Production)
    );
}

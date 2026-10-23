//! A4 device records are verified strictly: a small-order fed cloud key pin is
//! refused as a key, and a signature whose `R` is a small-order point is
//! refused even when the non-strict Ed25519 equation holds.

use super::*;
use crate::rdv::message::signature_strictness_tests::{
    identity_r_signature, universal_forgery_for_identity_key, IDENTITY_POINT,
};

const SEED: [u8; 32] = [0x42; 32];
const IAT_MS: u64 = 1_000_000;

fn record_payload() -> Value {
    let record = DeviceRecord::new("acct", "11".repeat(32), 3, IAT_MS).unwrap();
    serde_json::to_value(record).unwrap()
}

fn envelope(key_id: &str, sig_hex: String) -> Value {
    serde_json::json!({
        "type": "signed",
        "key_id": key_id,
        "payload": record_payload(),
        "sig_hex": sig_hex,
    })
}

#[test]
fn a_small_order_fed_cloud_key_pin_is_refused_as_a_key() {
    let pin = FedCloudKeyPin::new("fed", hex::encode(IDENTITY_POINT));
    let forged = envelope("fed", universal_forgery_for_identity_key());
    let error = verify_device_record(&forged, &pin, IAT_MS).unwrap_err();
    assert!(
        matches!(
            &error,
            DeviceRecordError::WrongKey { field, reason }
                if field == "ed25519_pubkey_hex" && reason.contains("small-order")
        ),
        "the key itself must be refused, got {error:?}"
    );
}

#[test]
fn a_device_record_signature_with_a_small_order_r_is_refused() {
    let key = FedCloudSigningKeyPair::from_seed("fed", SEED);
    let digest = canonical_payload_digest(&record_payload()).unwrap();

    // Control: the ordinary signature over the same record verifies.
    let ordinary = DeviceRecordEnvelope::sign(
        DeviceRecord::new("acct", "11".repeat(32), 3, IAT_MS).unwrap(),
        &key,
    )
    .unwrap()
    .to_value()
    .unwrap();
    verify_device_record(&ordinary, &key.pin(), IAT_MS).unwrap();

    let crafted = envelope("fed", identity_r_signature(SEED, &digest));
    assert_eq!(
        verify_device_record(&crafted, &key.pin(), IAT_MS),
        Err(DeviceRecordError::BadSignature),
        "a device record signature whose R is small-order must be refused"
    );
}

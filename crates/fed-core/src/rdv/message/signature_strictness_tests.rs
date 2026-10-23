//! Account-signed envelopes are verified strictly: a small-order pinned key is
//! refused as a key, and a signature whose `R` is a small-order point is
//! refused even when the non-strict Ed25519 equation holds.

use super::*;
use curve25519_dalek::{
    edwards::CompressedEdwardsY,
    scalar::{clamp_integer, Scalar},
};
use sha2::Sha512;

/// The Ed25519 identity point: the canonical small-order public key.
pub(crate) const IDENTITY_POINT: [u8; 32] = {
    let mut bytes = [0u8; 32];
    bytes[0] = 1;
    bytes
};

/// A signature over `message` that the holder of `seed` can make but no
/// RFC 8032 signer would: `R` is the identity point and `s = k·a`. Plain
/// verification recomputes `[s]B - [k]A = [k·a]B - [k·a]B`, which is the
/// identity, so it accepts this; strict verification refuses the small-order
/// `R`.
pub(crate) fn identity_r_signature(seed: [u8; 32], message: &[u8]) -> String {
    let expanded = Sha512::digest(seed);
    let secret_scalar = Scalar::from_bytes_mod_order(clamp_integer(
        expanded[..32].try_into().expect("32-byte half"),
    ));
    let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let challenge: [u8; 64] = Sha512::new()
        .chain_update(IDENTITY_POINT)
        .chain_update(public)
        .chain_update(message)
        .finalize()
        .into();
    let s = Scalar::from_bytes_mod_order_wide(&challenge) * secret_scalar;
    let mut signature = IDENTITY_POINT.to_vec();
    signature.extend_from_slice(&s.to_bytes());
    hex::encode(signature)
}

/// Signature `(R = identity, s = 0)`, which a non-strict verifier accepts for
/// every message under the identity public key.
pub(crate) fn universal_forgery_for_identity_key() -> String {
    let mut signature = IDENTITY_POINT.to_vec();
    signature.extend_from_slice(&[0u8; 32]);
    hex::encode(signature)
}

fn payload() -> Value {
    serde_json::json!({ "type": "resync_required", "server_seq": "7" })
}

#[test]
fn identity_point_is_small_order() {
    // Precondition for the tests below: the constant really is the identity.
    let point = CompressedEdwardsY(IDENTITY_POINT).decompress().unwrap();
    assert!(point.is_small_order());
}

#[test]
fn a_small_order_account_key_pin_is_refused_before_any_signature_check() {
    let pin = AccountSigningKeyPin {
        key_id: "pin".into(),
        ed25519_pubkey_hex: hex::encode(IDENTITY_POINT),
    };
    let error = verify_payload_signature(
        &pin,
        "pin",
        &payload(),
        &universal_forgery_for_identity_key(),
    )
    .expect_err("a small-order key accepts forgeries and is never a signer");
    assert!(
        matches!(
            &error,
            EnvelopeVerificationError::Message(MessageError::Crypto(message))
                if message.contains("small-order")
        ),
        "the key itself must be refused, got {error:?}"
    );
}

#[test]
fn a_signature_with_a_small_order_r_is_refused() {
    let seed = [9u8; 32];
    let account = AccountSigningKeyPair::from_seed("pin", seed);
    let digest = canonical_payload_digest(&payload()).unwrap();

    // Control: an ordinary signature from the same key verifies.
    let ordinary = account.sign_value(&payload()).unwrap();
    verify_payload_signature(&account.pin(), "pin", &payload(), &ordinary).unwrap();

    let crafted = identity_r_signature(seed, &digest);
    assert_eq!(
        verify_payload_signature(&account.pin(), "pin", &payload(), &crafted),
        Err(EnvelopeVerificationError::BadSignature),
        "a signature whose R is small-order must be refused"
    );
}

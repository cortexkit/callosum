//! Pure QR codec, secret proof and transcript confirmation for federation pairing.
//! No wire I/O, account lookup, window claim or enrollment is performed here.

mod attestation;
mod handshake;
mod proof;
mod qr;
mod verdict;

pub use attestation::{PairingAttestation, PendingFrames, ReceivedProof};
pub use handshake::{
    authenticate_plain_message1, computer_pairing_trial, pairing_trial, plain_ik_trial,
    remote_pairing_trial, responder_trial, responder_trial_diagnosed, CompletedHandshake,
    PlainIkTrial, ResponderHandshake, TrialOutcome,
};
pub(crate) use proof::{app_attest_pairing_header, decode_nonempty};
pub use proof::{
    decode_android_chain, PairingProof, ProofChallenge, ProofFrameError, SessionProof,
    ANDROID_PROOF_FORMAT, MAX_ANDROID_CHAIN, MAX_PROOF_HEADER,
};
pub use qr::{
    display_escaped, display_safe, QrError, QrPayload, MAX_PAYLOAD_BYTES, MAX_SCAN_CHARACTERS,
    QR_PREFIX,
};
pub use verdict::{PairingVerdict, VerdictReader, VerdictViolation};

use snow::{
    params::HashChoice,
    resolvers::{CryptoResolver, DefaultResolver},
    types::Hash,
};
use std::sync::LazyLock;

use crate::identity::PublicKey;

pub const PAIRING_PATTERN: &str = "Noise_IKpsk1_25519_ChaChaPoly_BLAKE2s";
const PLAIN_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE: &[u8] = b"subc-fed/1";
const PSK_LABEL: &[u8] = b"ck-fed-pair-v1";
const WORDS_LABEL: &[u8] = b"ck-fed-pair-words-v1";
const AUDIT_LABEL: &[u8] = b"ck-fed-pair-words-audit-v1";
const DUMMY_PSK: [u8; 32] = [0xd0; 32];
const WORDLIST_BYTES: &str = include_str!("../../data/bip39-english.txt");
static WORDLIST: LazyLock<Vec<&'static str>> = LazyLock::new(|| WORDLIST_BYTES.lines().collect());

fn blake2s() -> Box<dyn Hash> {
    DefaultResolver
        .resolve_hash(&HashChoice::Blake2s)
        .expect("transport enables BLAKE2s")
}

/// RFC 5869 extract/expand using Snow's HMAC-BLAKE2s-256, the same hash/HMAC
/// family as the Noise transport (not keyed BLAKE2s). Noise's info-less HKDF
/// cannot directly encode the application label, so expansion supplies it here.
pub fn derive_psk(computer_key: PublicKey, secret: &[u8; 32]) -> [u8; 32] {
    let mut hash = blake2s();
    let mut prk = [0; 32];
    hash.hmac(computer_key.as_bytes(), secret, &mut prk);
    let mut info = PSK_LABEL.to_vec();
    info.push(1);
    let mut psk = [0; 32];
    hash.hmac(&prk, &info, &mut psk);
    psk
}

fn labeled_hash(label: &[u8], input: &[u8]) -> [u8; 32] {
    blake2s_256(&[label, input])
}

pub(crate) fn blake2s_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = blake2s();
    for part in parts {
        hash.input(part);
    }
    let mut digest = [0; 32];
    hash.result(&mut digest);
    digest
}

/// Decode exactly `2 × N` lowercase hex characters from a pairing frame.
pub(crate) fn decode_lower_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0; N];
    hex::decode_to_slice(text, &mut out).ok()?;
    Some(out)
}

fn word_indices(digest: [u8; 32]) -> [usize; 4] {
    let bits = u64::from_be_bytes(digest[..8].try_into().expect("eight bytes")) >> 20;
    [33, 22, 11, 0].map(|shift| ((bits >> shift) & 2047) as usize)
}

/// Four words bind both peers and ephemerals to the verified secret. Use only
/// the final hash after message 2, never the intermediate message-1 hash.
pub fn confirmation_words(final_handshake_hash: &[u8; 32]) -> [&'static str; 4] {
    word_indices(labeled_hash(WORDS_LABEL, final_handshake_hash)).map(|index| WORDLIST[index])
}

/// Audit only this domain-separated digest, never the words. Unicode whitespace
/// is collapsed and case is normalized before hashing; no storage occurs here.
pub fn typed_words_audit_hash(typed: &str) -> [u8; 32] {
    let normalized = typed
        .split_whitespace()
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ");
    labeled_hash(AUDIT_LABEL, normalized.as_bytes())
}

/// The computer's sole success frame, generated only after durable enrollment.
/// Pairing has no hello or additive fields, so the builder fixes the full schema.
pub fn granted_frame() -> Vec<u8> {
    result_frame(serde_json::json!({"type": "pairing_result", "outcome": "granted"}))
}

/// Refuse a verified pairing session without an ordinary bye's message field.
pub fn declined_frame() -> Vec<u8> {
    result_frame(serde_json::json!({"type": "bye", "code": "fed_pairing_declined"}))
}

/// End a verified pairing session whose confirmation deadline or window expired.
pub fn expired_frame() -> Vec<u8> {
    result_frame(serde_json::json!({"type": "bye", "code": "fed_pairing_expired"}))
}

fn result_frame(header: serde_json::Value) -> Vec<u8> {
    crate::frame::encode_frame(
        &serde_json::to_vec(&header).expect("fixed JSON header"),
        &[],
    )
    .expect("fixed, bodyless pairing frame")
}

#[cfg(test)]
mod counting;
#[cfg(test)]
mod tests;

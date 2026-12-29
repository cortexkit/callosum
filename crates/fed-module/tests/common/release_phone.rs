use std::path::Path;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fed_core::{app_attest::session_client_data_hash, identity::PublicKey};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::conformance_peer::ConformancePeer;

const APP_ID: &[u8] = b"5R5846NBPW.io.cortexkit.alfonso";

/// Stage the key that production enrollment would have saved. Each session
/// still has to prove possession against its own Noise handshake.
pub(crate) fn seed_phone_key(store: &Path, peer: PublicKey) -> SigningKey {
    let key = SigningKey::from_slice(&[42; 32]).unwrap();
    let conn = rusqlite::Connection::open(store).unwrap();
    assert_eq!(conn.execute(
        "UPDATE roster SET attest_public_key = ?1, attest_counter = 0, build_class = 'production' WHERE peer_pubkey_hex = ?2",
        rusqlite::params![key.verifying_key().to_encoded_point(false).as_bytes(), peer.to_hex()],
    ).unwrap(), 1);
    key
}

pub(crate) async fn prove_release_build(peer: &mut ConformancePeer, key: &SigningKey) {
    let mut auth = Sha256::digest(APP_ID).to_vec();
    auth.push(0);
    auth.extend_from_slice(&1u32.to_be_bytes());
    let nonce = Sha256::new()
        .chain_update(&auth)
        .chain_update(session_client_data_hash(&peer.handshake_hash()))
        .finalize();
    let signature: Signature = key.sign(&nonce);
    let der = signature.to_der();
    // App Attest takes a CBOR map with two byte-string values. The test only
    // needs these definite-length strings, both shorter than 256 bytes.
    let mut assertion = b"\xa2\x69signature\x58".to_vec();
    assertion.push(der.as_bytes().len().try_into().unwrap());
    assertion.extend_from_slice(der.as_bytes());
    assertion.extend_from_slice(b"\x71authenticatorData\x58");
    assertion.push(auth.len().try_into().unwrap());
    assertion.extend(auth);
    let header = json!({"type":"session_assertion", "assertion":URL_SAFE_NO_PAD.encode(assertion)});
    peer.send_frame(&serde_json::to_vec(&header).unwrap(), &[])
        .await;
}

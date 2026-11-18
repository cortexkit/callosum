//! Rendezvous key inputs that arrive as raw bytes refuse small-order points:
//! the server's ephemeral key for proof of possession, and the device key a
//! relay pipe token names.

use super::*;
use crate::identity::{
    key_hygiene_tests::ORDER_EIGHT_POINT, DeviceKeypair, Ed25519Public, IdentityError,
    SharedSecret, Signature,
};
use curve25519_dalek::montgomery::MontgomeryPoint;

const SMALL_ORDER_SAMPLES: [[u8; KEY_LEN]; 2] = [[0; KEY_LEN], ORDER_EIGHT_POINT];

struct DhOverride(PublicKey, Result<[u8; KEY_LEN], ProviderError>);

impl IdentityProvider for DhOverride {
    fn public_key(&self) -> PublicKey {
        self.0
    }

    fn dh(&self, _: PublicKey) -> Result<SharedSecret, ProviderError> {
        self.1.map(SharedSecret::from_bytes)
    }
}

struct FailSign(Ed25519Public);

impl CloudSigner for FailSign {
    fn public_key(&self) -> Result<Ed25519Public, ProviderError> {
        Ok(self.0)
    }

    fn sign(&self, _: &[u8]) -> Result<Signature, ProviderError> {
        Err(ProviderError::SigningFailed)
    }
}

fn relay_context(device: &DeviceKeypair, server_eph: [u8; KEY_LEN]) -> RelayPopContext {
    RelayPopContext {
        domain: "rdv-v1/relay".into(),
        account_id: "account".into(),
        pipe_id: "a".repeat(26),
        side: PipeSide::A,
        pipe_token_hash: "00".repeat(32),
        challenge_id: "challenge".into(),
        nonce: "11".repeat(16),
        server_eph_x25519_pubkey: hex::encode(server_eph),
        x25519_pubkey_hex: device.public().to_hex(),
    }
}

#[test]
fn proof_of_possession_refuses_a_small_order_server_key() {
    let device = DeviceKeypair::generate().unwrap();
    for small_order in SMALL_ORDER_SAMPLES {
        let nonzero = DhOverride(device.public(), Ok([1; KEY_LEN]));
        let result = prove_relay_context(&nonzero, &device, &relay_context(&device, small_order));
        assert_eq!(
            result.err(),
            Some(MessageError::Identity(IdentityError::SmallOrderKey)),
            "proved under small-order server key {}",
            hex::encode(small_order)
        );
    }

    // Control: an ordinary server key proves, and the server, holding its own
    // private half, derives the same proof key from the device's public key.
    let server = DeviceKeypair::generate().unwrap();
    let context = relay_context(&device, *server.public().as_bytes());
    let proof =
        prove_relay_context(&device, &device, &context).expect("ordinary server key proves");
    let shared = MontgomeryPoint(*device.public().as_bytes())
        .mul_clamped(*server.private_bytes())
        .to_bytes();
    let pop_key = Sha256::digest([POP_HMAC_DOMAIN, shared.as_slice()].concat());
    let mut mac = HmacSha256::new_from_slice(&pop_key).unwrap();
    mac.update(&hex::decode(&proof.context_hash_hex).unwrap());
    assert_eq!(
        proof.x25519_proof_hex,
        hex::encode(mac.finalize().into_bytes())
    );
}

#[test]
fn provider_errors_abort_all_three_possession_proofs() {
    let device = DeviceKeypair::generate().unwrap();
    let server = DeviceKeypair::generate().unwrap();
    let challenge = ChallengeBody {
        challenge_id: "challenge".into(),
        nonce: "nonce".into(),
        server_eph_x25519_pubkey: server.public().to_hex(),
        expires_at_ms: 1_000u64.into(),
    };
    let fails_to_sign = FailSign(CloudSigner::public_key(&device).unwrap());
    let enroll = EnrollPopContext::new(
        &device,
        &fails_to_sign,
        "account",
        &challenge,
        "device",
        "test",
        None,
    )
    .unwrap();
    let hello = HelloPopContext::new(&device, "account", "token", "1", &challenge);
    let relay = relay_context(&device, *server.public().as_bytes());
    let test = |dh: &dyn IdentityProvider, signer: &dyn CloudSigner, expected| {
        for proof in [
            prove_enroll_context(dh, signer, &enroll),
            prove_hello_context(dh, signer, &hello),
            prove_relay_context(dh, signer, &relay),
        ] {
            assert_eq!(proof.err(), Some(MessageError::Provider(expected)));
        }
    };
    let fails_dh = DhOverride(device.public(), Err(ProviderError::DhFailed));
    let zeros = DhOverride(device.public(), Ok([0; KEY_LEN]));
    test(&fails_dh, &device, ProviderError::DhFailed);
    test(&device, &fails_to_sign, ProviderError::SigningFailed);
    test(&zeros, &device, ProviderError::AllZeroSharedSecret);
}

fn token_for(device: PublicKey) -> PipeToken {
    PipeToken {
        pipe_id: "b".repeat(26),
        side: PipeSide::B,
        device_x25519_pubkey: device,
        token_version: 1,
        exp_ms: u64::MAX,
        nonce: [7; 16],
    }
}

#[test]
fn a_pipe_token_naming_a_small_order_device_is_refused() {
    let relay_key = [0x33u8; 32];
    for small_order in SMALL_ORDER_SAMPLES {
        // A correctly authenticated token: the refusal is about the key, not
        // the MAC.
        let token = token_for(PublicKey::from_bytes_unchecked(small_order))
            .encode(&relay_key)
            .unwrap();
        match PipeToken::decode(&token, &relay_key) {
            Err(PipeTokenError::Malformed(message)) if message.contains("small-order") => {}
            other => panic!(
                "pipe token for small-order device {} was not refused: {other:?}",
                hex::encode(small_order)
            ),
        }
    }

    let device = DeviceKeypair::generate().unwrap().public();
    let original = token_for(device);
    let token = original.encode(&relay_key).unwrap();
    assert_eq!(PipeToken::decode(&token, &relay_key), Ok(original));
}

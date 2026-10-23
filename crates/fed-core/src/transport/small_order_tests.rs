//! A Noise initiator can claim a small-order static key without knowing any
//! matching private key: every honest Diffie-Hellman against it is all zero,
//! and snow accepts that result. These tests build exactly that initiator and
//! check that each place turning a remote static into a [`PublicKey`] refuses
//! it, on the main IK accept path and on both pairing trials, while ordinary
//! keys still complete with the 96-byte message 1 and 48-byte message 2 that
//! phones send and expect.

use snow::{
    params::{CipherChoice, DHChoice, HashChoice},
    resolvers::{CryptoResolver, DefaultResolver},
    types::{Cipher, Dh, Hash, Random},
};
use tokio::io::AsyncReadExt;

use super::*;
use crate::identity::key_hygiene_tests::ORDER_EIGHT_POINT;
use crate::pairing::{
    pairing_trial, plain_ik_trial, responder_trial, PlainIkTrial, TrialOutcome, PAIRING_PATTERN,
};

/// Small-order samples: the all-zero point and an order-8 point.
const SMALL_ORDER_SAMPLES: [[u8; KEY_LEN]; 2] = [[0; KEY_LEN], ORDER_EIGHT_POINT];

const PAIRING_PSK: [u8; 32] = [0x5a; 32];

/// A Diffie-Hellman slot that, once it is given a static private key,
/// advertises a chosen public key and answers every exchange with 32 zero
/// bytes: what an honest party computes against a small-order point. It
/// models an initiator that holds no private key for the key it claims.
/// snow calls `set` only for the static slot; the ephemeral slot is generated
/// and stays honest.
struct ClaimedStaticDh {
    inner: Box<dyn Dh>,
    is_static: bool,
    claimed: [u8; KEY_LEN],
}

impl Dh for ClaimedStaticDh {
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn pub_len(&self) -> usize {
        self.inner.pub_len()
    }
    fn priv_len(&self) -> usize {
        self.inner.priv_len()
    }
    fn set(&mut self, privkey: &[u8]) {
        self.is_static = true;
        self.inner.set(privkey);
    }
    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        self.inner.generate(rng)
    }
    fn pubkey(&self) -> &[u8] {
        if self.is_static {
            &self.claimed
        } else {
            self.inner.pubkey()
        }
    }
    fn privkey(&self) -> &[u8] {
        self.inner.privkey()
    }
    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        if self.is_static {
            out[..KEY_LEN].fill(0);
            Ok(())
        } else {
            self.inner.dh(pubkey, out)
        }
    }
}

struct ClaimedStaticResolver {
    claimed: [u8; KEY_LEN],
}

impl CryptoResolver for ClaimedStaticResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }
    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        Some(Box::new(ClaimedStaticDh {
            inner: DefaultResolver.resolve_dh(choice)?,
            is_static: false,
            claimed: self.claimed,
        }))
    }
    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }
    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(choice)
    }
}

/// Message 1 from an initiator claiming `claimed` as its static key.
fn claimed_static_message1(
    pattern: &str,
    responder: PublicKey,
    claimed: [u8; KEY_LEN],
    psk: Option<&[u8; 32]>,
) -> Vec<u8> {
    let mut builder = Builder::with_resolver(
        pattern.parse().unwrap(),
        Box::new(ClaimedStaticResolver { claimed }),
    )
    .prologue(PROLOGUE)
    .unwrap()
    .local_private_key(&[0x11; KEY_LEN])
    .unwrap()
    .remote_public_key(responder.as_bytes())
    .unwrap();
    if let Some(psk) = psk {
        builder = builder.psk(1, psk).unwrap();
    }
    let mut initiator = builder.build_initiator().unwrap();
    let mut message1 = vec![0u8; 256];
    let n = initiator.write_message(&[], &mut message1).unwrap();
    message1.truncate(n);
    message1
}

/// An ordinary initiator holding the private key of the key it presents.
fn honest_initiator(
    pattern: &str,
    responder: PublicKey,
    initiator: &DeviceKeypair,
    psk: Option<&[u8; 32]>,
) -> (HandshakeState, Vec<u8>) {
    let mut builder = Builder::new(pattern.parse().unwrap())
        .prologue(PROLOGUE)
        .unwrap()
        .local_private_key(initiator.private_bytes())
        .unwrap()
        .remote_public_key(responder.as_bytes())
        .unwrap();
    if let Some(psk) = psk {
        builder = builder.psk(1, psk).unwrap();
    }
    let mut state = builder.build_initiator().unwrap();
    let mut message1 = vec![0u8; 256];
    let n = state.write_message(&[], &mut message1).unwrap();
    message1.truncate(n);
    (state, message1)
}

#[tokio::test]
async fn respond_refuses_a_small_order_initiator_even_when_pinned() {
    let local = DeviceKeypair::generate().unwrap();
    for claimed in SMALL_ORDER_SAMPLES {
        let message1 = claimed_static_message1(NOISE_PATTERN, local.public(), claimed, None);
        assert_eq!(message1.len(), 96);
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        write_outer_record(&mut client, &message1).await.unwrap();

        // The key is pinned on purpose: refusal must not depend on the pin
        // set happening not to contain it.
        let result = respond(
            &mut server,
            &local,
            &[PublicKey::from_bytes_unchecked(claimed)],
        )
        .await;
        match result {
            Err(TransportError::Noise(message)) if message.contains("small-order") => {}
            Err(other) => panic!("small-order initiator refused for the wrong reason: {other:?}"),
            Ok(_) => panic!(
                "small-order initiator {} completed the handshake without a private key",
                hex::encode(claimed)
            ),
        }
        drop(server);
        let mut written = Vec::new();
        client.read_to_end(&mut written).await.unwrap();
        assert!(written.is_empty(), "no message 2 may be sent on refusal");
    }
}

#[tokio::test]
async fn respond_still_completes_for_a_pinned_well_formed_initiator() {
    let local = DeviceKeypair::generate().unwrap();
    let phone = DeviceKeypair::generate().unwrap();
    let (mut initiator, message1) = honest_initiator(NOISE_PATTERN, local.public(), &phone, None);
    assert_eq!(message1.len(), 96, "message 1 size is part of the wire");
    let (mut client, mut server) = tokio::io::duplex(1 << 16);
    write_outer_record(&mut client, &message1).await.unwrap();

    let session = respond(&mut server, &local, &[phone.public()])
        .await
        .expect("a pinned ordinary key completes");
    assert_eq!(session.peer_static(), phone.public());

    let message2 = read_handshake_record::<48>(&mut client)
        .await
        .expect("message 2 is exactly 48 bytes");
    initiator.read_message(&message2, &mut []).unwrap();
    assert!(initiator.is_handshake_finished());

    // An unpinned ordinary key still gets the unknown-initiator refusal.
    let stranger = DeviceKeypair::generate().unwrap();
    let (_, message1) = honest_initiator(NOISE_PATTERN, local.public(), &stranger, None);
    let (mut client, mut server) = tokio::io::duplex(1 << 16);
    write_outer_record(&mut client, &message1).await.unwrap();
    match respond(&mut server, &local, &[phone.public()]).await {
        Err(TransportError::UnknownInitiator { key }) => assert_eq!(key, stranger.public()),
        Err(other) => panic!("unpinned key refused for the wrong reason: {other:?}"),
        Ok(_) => panic!("unpinned key was admitted"),
    }
}

#[test]
fn plain_ik_trial_refuses_a_small_order_static_even_when_pinned() {
    let local = DeviceKeypair::generate().unwrap();
    for claimed in SMALL_ORDER_SAMPLES {
        let message1 = claimed_static_message1(NOISE_PATTERN, local.public(), claimed, None);
        let pinned = [PublicKey::from_bytes_unchecked(claimed)];
        assert!(
            matches!(
                plain_ik_trial(&message1, &local, &pinned).unwrap(),
                PlainIkTrial::Failed
            ),
            "plain IK accepted small-order static {}",
            hex::encode(claimed)
        );
        assert!(matches!(
            responder_trial(&message1, &local, &pinned, Some(&PAIRING_PSK)).unwrap(),
            TrialOutcome::Refused
        ));
    }

    let phone = DeviceKeypair::generate().unwrap();
    let (_, message1) = honest_initiator(NOISE_PATTERN, local.public(), &phone, None);
    match plain_ik_trial(&message1, &local, &[phone.public()]).unwrap() {
        PlainIkTrial::Pinned(handshake) => {
            assert_eq!(handshake.initiator_static, phone.public());
            let completed = handshake.finish().unwrap();
            assert_eq!(completed.message2.len(), 48);
        }
        _ => panic!("a pinned ordinary key must pass plain IK"),
    }
    assert!(matches!(
        plain_ik_trial(&message1, &local, &[]).unwrap(),
        PlainIkTrial::Unknown(key) if key == phone.public()
    ));
}

#[test]
fn pairing_trial_refuses_a_small_order_static() {
    let local = DeviceKeypair::generate().unwrap();
    for claimed in SMALL_ORDER_SAMPLES {
        let message1 =
            claimed_static_message1(PAIRING_PATTERN, local.public(), claimed, Some(&PAIRING_PSK));
        assert_eq!(message1.len(), 96);
        assert!(
            pairing_trial(&message1, &local, Some(&PAIRING_PSK))
                .unwrap()
                .is_none(),
            "pairing produced a candidate for small-order static {}",
            hex::encode(claimed)
        );
        assert!(matches!(
            responder_trial(&message1, &local, &[], Some(&PAIRING_PSK)).unwrap(),
            TrialOutcome::Refused
        ));
    }

    let phone = DeviceKeypair::generate().unwrap();
    let (_, message1) =
        honest_initiator(PAIRING_PATTERN, local.public(), &phone, Some(&PAIRING_PSK));
    assert_eq!(message1.len(), 96);
    let candidate = pairing_trial(&message1, &local, Some(&PAIRING_PSK))
        .unwrap()
        .expect("an ordinary key with the window secret is a candidate");
    assert_eq!(candidate.initiator_static, phone.public());
    assert_eq!(candidate.finish().unwrap().message2.len(), 48);
}

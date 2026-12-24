//! The second key exchange of a link, ML-KEM-768 (fed-wire §3.11).
//!
//! It runs inside the two hellos of an authenticated Noise session. The
//! accepting side offers a fresh encapsulation key, the dialing side answers
//! with a ciphertext, and both derive one key per direction from the ML-KEM
//! secret, a random value of each side and the Noise handshake hash. A
//! recording stays closed as long as either X25519 or ML-KEM holds.
//!
//! This module holds the values and their derivation, and nothing about when
//! they are sent: the hello exchange decides that. Every secret it owns is
//! wiped when it is dropped, also when the exchange breaks off.

use std::fmt;

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use rand::TryRngCore as _;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize as _, Zeroizing};

use crate::frame::HelloLinkKem;

/// An ML-KEM-768 encapsulation key on the wire.
const ENCAPSULATION_KEY_LEN: usize = 1184;
/// An ML-KEM-768 ciphertext on the wire.
const CIPHERTEXT_LEN: usize = 1088;
/// The random value each side adds, and every key and secret here.
const SECRET_LEN: usize = 32;

const DIALER_TO_ACCEPTOR: &[u8] = b"ck-link-pq-v1 dialer to acceptor";
const ACCEPTOR_TO_DIALER: &[u8] = b"ck-link-pq-v1 acceptor to dialer";

type Secret = Zeroizing<[u8; SECRET_LEN]>;

/// Why the exchange can't go on. The texts never quote a received value: a
/// `link_kem` carries a secret of this connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LinkKemError {
    /// The peer's `link_kem` is not what its role has to send, or its key
    /// fails the check that comes with encapsulating.
    Malformed,
    /// This side could not make its own values.
    Unavailable,
}

impl fmt::Display for LinkKemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "hello link_kem is malformed",
            Self::Unavailable => "could not make the values of the second key exchange",
        })
    }
}

/// The two keys that replace the Noise keys behind the hellos.
pub(crate) struct LinkKeys {
    pub(crate) dialer_to_acceptor: Secret,
    pub(crate) acceptor_to_dialer: Secret,
}

/// Every value of the derivation, by the names fed-wire §3.11 gives them.
struct Schedule {
    #[cfg_attr(not(test), allow(dead_code))] // Only the vectors show it.
    prk: Secret,
    #[cfg_attr(not(test), allow(dead_code))] // Only the vectors show it.
    transcript: [u8; SECRET_LEN],
    keys: LinkKeys,
}

/// The inputs of the derivation, all as raw bytes.
struct Inputs<'a> {
    handshake_hash: &'a [u8; SECRET_LEN],
    shared_secret: &'a [u8],
    acceptor_random: &'a [u8; SECRET_LEN],
    dialer_random: &'a [u8; SECRET_LEN],
    encapsulation_key: &'a [u8],
    ciphertext: &'a [u8],
}

fn derive(inputs: &Inputs<'_>) -> Schedule {
    // HKDF-Extract (RFC 5869) with the handshake hash as salt.
    let prk = hmac_sha256(
        inputs.handshake_hash,
        &[
            inputs.shared_secret,
            inputs.acceptor_random,
            inputs.dialer_random,
        ],
    );
    let transcript: [u8; SECRET_LEN] = Sha256::new()
        .chain_update(inputs.encapsulation_key)
        .chain_update(inputs.ciphertext)
        .finalize()
        .into();
    // HKDF-Expand of 32 bytes is its first block, which ends in the byte 1.
    let expand = |label: &[u8]| hmac_sha256(&prk, &[label, &transcript, &[1]]);
    let keys = LinkKeys {
        dialer_to_acceptor: expand(DIALER_TO_ACCEPTOR),
        acceptor_to_dialer: expand(ACCEPTOR_TO_DIALER),
    };
    Schedule {
        prk,
        transcript,
        keys,
    }
}

fn hmac_sha256(key: &[u8; SECRET_LEN], parts: &[&[u8]]) -> Secret {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
    for part in parts {
        mac.update(part);
    }
    let mut tag = mac.finalize().into_bytes();
    let mut secret = Secret::default();
    secret.copy_from_slice(&tag);
    tag.as_mut_slice().zeroize();
    secret
}

fn fresh_random() -> Result<Secret, LinkKemError> {
    let mut random = Secret::default();
    rand::rngs::OsRng
        .try_fill_bytes(random.as_mut_slice())
        .map_err(|_| LinkKemError::Unavailable)?;
    Ok(random)
}

/// The accepting side's half: a key pair made for this one connection.
pub(super) struct Offer {
    private_key: DecapsulationKey,
    encapsulation_key: Vec<u8>,
    random: Secret,
}

impl Offer {
    pub(super) fn generate() -> Result<Self, LinkKemError> {
        let private_key =
            DecapsulationKey::generate(&ML_KEM_768).map_err(|_| LinkKemError::Unavailable)?;
        let encapsulation_key = private_key
            .encapsulation_key()
            .and_then(|key| key.key_bytes())
            .map_err(|_| LinkKemError::Unavailable)?
            .as_ref()
            .to_vec();
        Ok(Self {
            private_key,
            encapsulation_key,
            random: fresh_random()?,
        })
    }

    /// The `link_kem` member of the accepting side's hello, as JSON.
    pub(super) fn member(&self) -> Zeroizing<String> {
        member("ek", &self.encapsulation_key, &self.random)
    }

    /// Read the dialing side's answer and derive the new keys. A ciphertext
    /// of the right length always gives a secret, so a wrong one shows only
    /// when the next Noise message doesn't decrypt.
    pub(super) fn accept(
        self,
        answer: &HelloLinkKem,
        handshake_hash: &[u8; SECRET_LEN],
    ) -> Result<LinkKeys, LinkKemError> {
        self.schedule(answer, handshake_hash)
            .map(|schedule| schedule.keys)
    }

    fn schedule(
        &self,
        answer: &HelloLinkKem,
        handshake_hash: &[u8; SECRET_LEN],
    ) -> Result<Schedule, LinkKemError> {
        let (ciphertext, dialer_random) = received(answer, "ct", CIPHERTEXT_LEN, "ek")?;
        let shared_secret = self
            .private_key
            .decapsulate(Ciphertext::from(ciphertext.as_slice()))
            .map_err(|_| LinkKemError::Malformed)?;
        Ok(derive(&Inputs {
            handshake_hash,
            shared_secret: shared_secret.as_ref(),
            acceptor_random: &self.random,
            dialer_random: &dialer_random,
            encapsulation_key: &self.encapsulation_key,
            ciphertext: &ciphertext,
        }))
    }
}

/// The dialing side's half: the member for its hello, and the keys both
/// directions change to once that hello is written.
pub(super) struct Answer {
    pub(super) member: Zeroizing<String>,
    pub(super) keys: LinkKeys,
}

/// Answer the accepting side's offer.
pub(super) fn answer(
    offer: &HelloLinkKem,
    handshake_hash: &[u8; SECRET_LEN],
) -> Result<Answer, LinkKemError> {
    let (encapsulation_key, acceptor_random) = received(offer, "ek", ENCAPSULATION_KEY_LEN, "ct")?;
    // `new` checks only the length. FIPS 203's check of the key itself comes
    // with encapsulating.
    let (ciphertext, shared_secret) = EncapsulationKey::new(&ML_KEM_768, &encapsulation_key)
        .map_err(|_| LinkKemError::Malformed)?
        .encapsulate()
        .map_err(|_| LinkKemError::Malformed)?;
    let dialer_random = fresh_random()?;
    let (member, schedule) = answer_from(&Inputs {
        handshake_hash,
        shared_secret: shared_secret.as_ref(),
        acceptor_random: &acceptor_random,
        dialer_random: &dialer_random,
        encapsulation_key: &encapsulation_key,
        ciphertext: ciphertext.as_ref(),
    });
    Ok(Answer {
        member,
        keys: schedule.keys,
    })
}

/// Everything of the answer that follows from its random parts. Encapsulating
/// can't be repeated with chosen randomness, so the test against the published
/// samples (`test-vectors/link-kem-v1`) calls this with their ciphertext and
/// shared secret.
fn answer_from(inputs: &Inputs<'_>) -> (Zeroizing<String>, Schedule) {
    (
        member("ct", inputs.ciphertext, inputs.dialer_random),
        derive(inputs),
    )
}

/// `{"<name>":"<public value>","r":"<random value>"}`. The text is written
/// into one buffer of its final size, so no unwiped copy of the random value
/// is left behind.
fn member(name: &str, public: &[u8], random: &[u8; SECRET_LEN]) -> Zeroizing<String> {
    let encoded_len = |len: usize| (len * 4).div_ceil(3);
    let framing = r#"{"":"","r":""}"#.len();
    let mut text = Zeroizing::new(String::with_capacity(
        framing + name.len() + encoded_len(public.len()) + encoded_len(random.len()),
    ));
    text.push_str("{\"");
    text.push_str(name);
    text.push_str("\":\"");
    URL_SAFE_NO_PAD.encode_string(public, &mut text);
    text.push_str("\",\"r\":\"");
    URL_SAFE_NO_PAD.encode_string(random, &mut text);
    text.push_str("\"}");
    text
}

/// The public value `name` and the random value of a received `link_kem`.
/// `other` is what only the other role sends; carrying it is malformed.
/// Members nobody knows are ignored.
fn received(
    member: &HelloLinkKem,
    name: &str,
    len: usize,
    other: &str,
) -> Result<(Vec<u8>, Secret), LinkKemError> {
    let object = member.value().as_object().ok_or(LinkKemError::Malformed)?;
    if object.contains_key(other) {
        return Err(LinkKemError::Malformed);
    }
    let public = decode(object.get(name), len)?.to_vec();
    let mut random = Secret::default();
    random.copy_from_slice(&decode(object.get("r"), SECRET_LEN)?);
    Ok((public, random))
}

/// Canonical base64url without padding, of exactly `len` bytes.
fn decode(value: Option<&Value>, len: usize) -> Result<Zeroizing<Vec<u8>>, LinkKemError> {
    let text = value
        .and_then(Value::as_str)
        .filter(|text| text.len() == (len * 4).div_ceil(3))
        .ok_or(LinkKemError::Malformed)?;
    // The decoder asks for room in whole groups of three bytes.
    let mut bytes = Zeroizing::new(vec![0; len.next_multiple_of(3)]);
    let written = URL_SAFE_NO_PAD
        .decode_slice(text, &mut bytes)
        .map_err(|_| LinkKemError::Malformed)?;
    if written != len {
        return Err(LinkKemError::Malformed);
    }
    bytes.truncate(len);
    Ok(bytes)
}

#[cfg(test)]
#[path = "link_kem_tests.rs"]
pub(super) mod tests;

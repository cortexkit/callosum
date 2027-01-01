//! What a phone proves about its build, and the frames that carry it
//! (fed-wire §3.6, §3.6.1 and §3.10). Nothing here checks a proof.

use std::fmt;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{Digest, Sha256};

use crate::identity::PublicKey;

/// Largest header of a `pairing_attestation` or `session_assertion` frame. A
/// computer drops a larger one, and in remote pairing it ends the ceremony.
pub const MAX_PROOF_HEADER: usize = 16 * 1024;
/// The `format` member of an Android Key Attestation proof, at pairing and in a
/// session. A proof without that member is App Attest.
pub const ANDROID_PROOF_FORMAT: &str = "android-key-attestation";

/// Most certificates in the chain of an Android proof. Real chains have 3 to 5.
pub const MAX_ANDROID_CHAIN: usize = 10;

/// The 32 bytes that a proof must cover. Each use has its own label, so a
/// proof made for one can't serve for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofChallenge([u8; 32]);

impl ProofChallenge {
    /// For `pairing_attestation` in a pairing by QR code (§3.6).
    pub fn qr_pairing(handshake_hash: &[u8]) -> Self {
        Self::new(b"ckpair-attest-v1", handshake_hash)
    }

    /// For an add-computer approval. The exchange has already hashed its
    /// transcript with the add-computer label to produce `challenge`.
    pub fn add_computer(challenge: [u8; 32]) -> Self {
        Self(challenge)
    }

    /// For `pairing_attestation` in a remote pairing (§3.10).
    pub fn remote_pairing(handshake_hash: &[u8]) -> Self {
        Self::new(crate::remote_pair::ATTEST_LABEL, handshake_hash)
    }

    /// For `session_assertion` in an ordinary session (§3.6.1).
    pub fn session(handshake_hash: &[u8]) -> Self {
        Self::new(b"ck-session-assert-v1", handshake_hash)
    }

    /// For the certificates of an Android phone's approval key (§8.3).
    /// `phone_key` is the public key that the phone connects with. Android
    /// fixes the challenge when the key is made, and one approval key serves
    /// for every computer, so nothing of a connection or a computer is in it.
    pub fn approval_key(phone_key: &PublicKey) -> Self {
        Self::new(b"ckapprove-attest-v1", phone_key.as_bytes())
    }

    /// For the certificates of an Android phone's second key (§8.3), the one
    /// that signs without asking the person. `phone_key` is as in
    /// [`Self::approval_key`]; the label keeps the two chains apart.
    pub fn tap_key(phone_key: &PublicKey) -> Self {
        Self::new(b"cktap-attest-v1", phone_key.as_bytes())
    }

    fn new(label: &[u8], bound_to: &[u8]) -> Self {
        Self(
            Sha256::new()
                .chain_update(label)
                .chain_update(bound_to)
                .finalize()
                .into(),
        )
    }

    /// The challenge itself, for Android. At pairing it goes into
    /// `KeyGenParameterSpec.Builder.setAttestationChallenge`. In a session it
    /// is the message for `Signature.getInstance("SHA256withECDSA")`, which
    /// hashes it once more by itself.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The challenge hashed once more, for App Attest. Pass it unchanged as the
    /// `clientDataHash` of `attestKey` or `generateAssertion`.
    pub fn client_data_hash(&self) -> [u8; 32] {
        Sha256::digest(self.0).into()
    }
}

/// A phone's proof for one pairing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingProof {
    /// Apple App Attest, made with [`ProofChallenge::client_data_hash`].
    AppAttest {
        /// The decoded key identifier.
        key_id: [u8; 32],
        /// The CBOR attestation object from `attestKey`.
        attestation: Vec<u8>,
    },
    /// Android Key Attestation of a new key whose attestation challenge is
    /// [`ProofChallenge::as_bytes`].
    AndroidKey {
        /// The DER certificates as `KeyStore.getCertificateChain` returns them:
        /// the key's own certificate first, the root last.
        chain: Vec<Vec<u8>>,
    },
}

/// A phone's proof for one ordinary session, made with the key of its pairing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionProof {
    /// Apple App Attest, made with [`ProofChallenge::client_data_hash`].
    AppAttest {
        /// The CBOR assertion object from `generateAssertion`.
        assertion: Vec<u8>,
    },
    /// An `SHA256withECDSA` signature by the attested Android key, with
    /// [`ProofChallenge::as_bytes`] as the message.
    AndroidKey {
        /// The DER signature.
        signature: Vec<u8>,
    },
}

/// Why a proof can't be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofFrameError {
    /// A proof without contents.
    Empty,
    /// The frame's header would exceed [`MAX_PROOF_HEADER`], or an Android
    /// chain [`MAX_ANDROID_CHAIN`].
    TooLong,
}

impl fmt::Display for ProofFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "the proof is empty",
            Self::TooLong => "the proof is too long to send",
        })
    }
}

impl std::error::Error for ProofFrameError {}

impl PairingProof {
    /// Encode the bodyless `pairing_attestation` frame, the same for a pairing
    /// by QR code and a remote pairing.
    pub fn frame(&self) -> Result<Vec<u8>, ProofFrameError> {
        match self {
            Self::AppAttest {
                key_id,
                attestation,
            } => {
                refuse_empty(attestation)?;
                encode(app_attest_pairing_header(key_id, attestation))
            }
            Self::AndroidKey { chain } => {
                if chain.is_empty() {
                    return Err(ProofFrameError::Empty);
                }
                if chain.len() > MAX_ANDROID_CHAIN {
                    return Err(ProofFrameError::TooLong);
                }
                let mut certificates = Vec::with_capacity(chain.len());
                for certificate in chain {
                    refuse_empty(certificate)?;
                    certificates.push(format!(r#""{}""#, URL_SAFE_NO_PAD.encode(certificate)));
                }
                encode(android_pairing_header(&certificates.join(",")))
            }
        }
    }
}

impl SessionProof {
    /// Encode the bodyless `session_assertion` frame.
    pub fn frame(&self) -> Result<Vec<u8>, ProofFrameError> {
        match self {
            Self::AppAttest { assertion } => {
                refuse_empty(assertion)?;
                encode(format!(
                    r#"{{"type":"session_assertion","assertion":"{}"}}"#,
                    URL_SAFE_NO_PAD.encode(assertion)
                ))
            }
            Self::AndroidKey { signature } => {
                refuse_empty(signature)?;
                encode(format!(
                    r#"{{"type":"session_assertion","format":"{ANDROID_PROOF_FORMAT}","signature":"{}"}}"#,
                    URL_SAFE_NO_PAD.encode(signature)
                ))
            }
        }
    }
}

pub(crate) fn app_attest_pairing_header(key_id: &[u8; 32], attestation: &[u8]) -> String {
    format!(
        r#"{{"type":"pairing_attestation","key_id":"{}","attestation":"{}"}}"#,
        URL_SAFE_NO_PAD.encode(key_id),
        URL_SAFE_NO_PAD.encode(attestation),
    )
}

fn android_pairing_header(certificates: &str) -> String {
    format!(
        r#"{{"type":"pairing_attestation","format":"{ANDROID_PROOF_FORMAT}","chain":[{certificates}]}}"#
    )
}

/// The certificates of a `chain` member, in a `pairing_attestation` frame or
/// beside an approval key. `None` if there are none or too many, if one isn't
/// non-empty unpadded base64url, or if they wouldn't fit into the frame
/// ([`MAX_PROOF_HEADER`]): both places take the same chains.
pub fn decode_android_chain<'a>(
    encoded: impl ExactSizeIterator<Item = &'a str> + Clone,
) -> Option<Vec<Vec<u8>>> {
    if !(1..=MAX_ANDROID_CHAIN).contains(&encoded.len()) {
        return None;
    }
    // Two quotes for each certificate, and a comma between two.
    let members = encoded.clone().map(|text| text.len() + 2).sum::<usize>() + encoded.len() - 1;
    if android_pairing_header("").len() + members > MAX_PROOF_HEADER {
        return None;
    }
    encoded.map(decode_nonempty).collect()
}

pub(crate) fn decode_nonempty(encoded: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .ok()
        .filter(|bytes| !bytes.is_empty())
}

fn refuse_empty(bytes: &[u8]) -> Result<(), ProofFrameError> {
    if bytes.is_empty() {
        Err(ProofFrameError::Empty)
    } else {
        Ok(())
    }
}

fn encode(header: String) -> Result<Vec<u8>, ProofFrameError> {
    if header.len() > MAX_PROOF_HEADER {
        return Err(ProofFrameError::TooLong);
    }
    crate::frame::encode_frame(header.as_bytes(), &[]).map_err(|_| ProofFrameError::TooLong)
}

#[cfg(test)]
#[path = "proof_tests.rs"]
mod tests;

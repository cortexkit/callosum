//! The statement that joins a device's second key to its first one, checked for
//! its form. What the keys are for and who may register one is in the module of
//! the same name that serves the operations.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::approval_public_key::{key_fingerprint, uncompressed_p256_key, ApprovalKey};

const STATEMENT_VERSION: &str = "ck-tap-key/v1";
/// Far more than the statement needs, which has one fixed length.
const MAX_STATEMENT_BYTES: usize = 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    approval_key_fingerprint: String,
    tap_public_key_b64url: String,
    v: String,
}

/// A well-formed statement and the signatures of both keys. Whether the first
/// one is that of the registered first key is decided where that key is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTapKey {
    approval_key_fingerprint: String,
    public_key: [u8; 65],
    statement: Vec<u8>,
    signature: Vec<u8>,
    tap_key_signature: Vec<u8>,
}

impl SignedTapKey {
    /// Read `statement`, `signature` and `tap_key_signature` from a call's
    /// parameters.
    pub fn from_params(params: &Map<String, Value>) -> Result<Self, &'static str> {
        let bytes = |name: &str| {
            params
                .get(name)
                .and_then(Value::as_str)
                .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
        };
        let (Some(statement), Some(signature), Some(tap_key_signature)) = (
            bytes("statement"),
            bytes("signature"),
            bytes("tap_key_signature"),
        ) else {
            return Err("statement, signature and tap_key_signature must be unpadded base64url");
        };
        Self::parse(statement, signature, tap_key_signature)
    }

    fn parse(
        statement: Vec<u8>,
        signature: Vec<u8>,
        tap_key_signature: Vec<u8>,
    ) -> Result<Self, &'static str> {
        const MALFORMED: &str = "the statement is not a canonical ck-tap-key/v1 statement";
        if statement.len() > MAX_STATEMENT_BYTES {
            return Err(MALFORMED);
        }
        let parsed: Statement = serde_json::from_slice(&statement).map_err(|_| MALFORMED)?;
        let public_key = URL_SAFE_NO_PAD
            .decode(&parsed.tap_public_key_b64url)
            .ok()
            .and_then(|bytes| uncompressed_p256_key(&bytes))
            .ok_or("the second key must be an uncompressed P-256 point in unpadded base64url")?;
        // Comparing the bytes also refuses other spellings of the same values,
        // another order, a repeated member and white space.
        let is_canonical =
            statement_bytes(&parsed.approval_key_fingerprint, &public_key) == statement;
        let is_fingerprint = parsed.approval_key_fingerprint.len() == 64
            && parsed
                .approval_key_fingerprint
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        if parsed.v != STATEMENT_VERSION || !is_fingerprint || !is_canonical {
            return Err(MALFORMED);
        }
        if key_fingerprint(&public_key) == parsed.approval_key_fingerprint {
            return Err("the second key must not be the first one");
        }
        Ok(Self {
            approval_key_fingerprint: parsed.approval_key_fingerprint,
            public_key,
            statement,
            signature,
            tap_key_signature,
        })
    }

    pub fn public_key(&self) -> &[u8; 65] {
        &self.public_key
    }

    /// Whether the statement is about this first key.
    pub fn names(&self, first: &ApprovalKey) -> bool {
        key_fingerprint(first.as_bytes()) == self.approval_key_fingerprint
    }

    pub fn signed_by(&self, first: &ApprovalKey) -> bool {
        first.verify(&self.statement, Some(&self.signature))
    }

    /// Whether the second key itself signed the statement that names it.
    pub fn signed_by_itself(&self) -> bool {
        ApprovalKey::parse(&self.public_key)
            .is_some_and(|key| key.verify(&self.statement, Some(&self.tap_key_signature)))
    }

    pub fn fingerprint(&self) -> String {
        key_fingerprint(&self.public_key)
    }
}

/// The exact bytes that both keys sign.
fn statement_bytes(approval_key_fingerprint: &str, tap_public_key: &[u8]) -> Vec<u8> {
    serde_jcs::to_vec(&json!({
        "approval_key_fingerprint": approval_key_fingerprint,
        "tap_public_key_b64url": URL_SAFE_NO_PAD.encode(tap_public_key),
        "v": STATEMENT_VERSION,
    }))
    .expect("strings serialize")
}

/// Statements as an app makes them. The operations are tested beside those of
/// the first key, with the same paired devices.
#[cfg(any(test, feature = "fault-hooks"))]
pub mod fixture {
    use super::*;
    use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};

    pub fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    pub fn public_key(seed: u8) -> [u8; 65] {
        let point = signing_key(seed).verifying_key().to_encoded_point(false);
        point.as_bytes().try_into().unwrap()
    }

    pub fn sign(seed: u8, message: &[u8]) -> Vec<u8> {
        let signature: Signature = signing_key(seed).sign(message);
        signature.to_der().as_bytes().to_vec()
    }

    /// The parameters for the second key `tap` of the first key `first`, which
    /// signs with `sign_first`.
    pub fn params(first: &[u8], tap: u8, sign_first: impl FnOnce(&[u8]) -> Vec<u8>) -> Value {
        let statement = statement_bytes(&key_fingerprint(first), &public_key(tap));
        json!({
            "statement": URL_SAFE_NO_PAD.encode(&statement),
            "signature": URL_SAFE_NO_PAD.encode(sign_first(&statement)),
            "tap_key_signature": URL_SAFE_NO_PAD.encode(sign(tap, &statement)),
        })
    }

    /// The same for two P-256 keys, already read.
    pub fn signed(first: u8, tap: u8) -> SignedTapKey {
        let params = params(&public_key(first), tap, |bytes| sign(first, bytes));
        SignedTapKey::from_params(params.as_object().unwrap()).unwrap()
    }
}

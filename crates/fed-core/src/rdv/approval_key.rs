//! The P-256 key with which a phone answers device-approval cards, and the one signature form
//! the account service accepts from it.
//!
//! A phone's key store returns ASN.1 DER and either of the two valid `s` values. The service
//! takes 64 bytes, `r` then `s`, with the lower `s` only. [`P256Signature`] can hold nothing
//! else, so a signature that was parsed here is in the form that is sent.

use std::str::FromStr;

use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};

use super::device_approval::Error;

const UNCOMPRESSED_POINT_BYTES: usize = 65;

/// A point on the curve, written as an uncompressed SEC1 point in lowercase hex.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct P256PublicKey(VerifyingKey);

impl P256PublicKey {
    /// Reads an uncompressed SEC1 point: `04`, then x and y.
    pub fn from_sec1(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != UNCOMPRESSED_POINT_BYTES {
            return Err(Error::P256Key);
        }
        VerifyingKey::from_sec1_bytes(bytes)
            .map(Self)
            .map_err(|_| Error::P256Key)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0.to_encoded_point(false).as_bytes())
    }

    /// Checks a signature over the SHA-256 of `message`.
    pub fn verify(&self, message: &[u8], signature: &P256Signature) -> Result<(), Error> {
        self.0
            .verify(message, &signature.0)
            .map_err(|_| Error::Signature)
    }
}

impl FromStr for P256PublicKey {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        lowercase_hex(s)
            .ok_or(Error::P256Key)
            .and_then(|bytes| Self::from_sec1(&bytes))
    }
}

/// A signature in the form the service accepts: 64 bytes, `r` then the lower `s`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct P256Signature(Signature);

impl P256Signature {
    /// Converts a key store's DER signature. If it holds the higher of the two valid `s`
    /// values, the lower one replaces it.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let signature = Signature::from_der(der).map_err(|_| Error::Signature)?;
        Ok(Self(signature.normalize_s().unwrap_or(signature)))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0.to_bytes())
    }
}

/// Reads the sent form and nothing else: DER, a zero or oversized number and the higher `s`
/// are refused, never converted.
impl FromStr for P256Signature {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        let bytes = lowercase_hex(s).ok_or(Error::Signature)?;
        let signature = Signature::from_slice(&bytes).map_err(|_| Error::Signature)?;
        if signature.normalize_s().is_some() {
            return Err(Error::Signature);
        }
        Ok(Self(signature))
    }
}

fn lowercase_hex(s: &str) -> Option<Vec<u8>> {
    s.bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        .then(|| hex::decode(s).ok())
        .flatten()
}

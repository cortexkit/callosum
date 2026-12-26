//! Accepted approval key forms and fingerprints over their original bytes.

use aws_lc_rs::signature::{UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
use der::asn1::{BitStringRef, Null, ObjectIdentifier, UintRef};
use der::{Decode, Encode, Sequence};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

pub const RSA_SPKI_LEN: usize = 294;
pub const RSA_SIGNATURE_LEN: usize = 256;
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

/// A parsed public key for a device's approval signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalKey(Key);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Key {
    P256([u8; 65]),
    Rsa2048(Box<Rsa2048>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rsa2048 {
    spki: [u8; RSA_SPKI_LEN],
    pkcs1_offset: usize,
}

#[derive(Sequence)]
struct AlgorithmIdentifier {
    oid: ObjectIdentifier,
    params: Null,
}

#[derive(Sequence)]
struct RsaSpki<'a> {
    algorithm: AlgorithmIdentifier,
    public_key: BitStringRef<'a>,
}

#[derive(Sequence)]
struct RsaPublicKey<'a> {
    modulus: UintRef<'a>,
    exponent: u32,
}

impl Rsa2048 {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let spki = <[u8; RSA_SPKI_LEN]>::try_from(bytes).ok()?;
        let outer = RsaSpki::from_der(bytes).ok()?;
        if outer.algorithm.oid != RSA_ENCRYPTION {
            return None;
        }
        let pkcs1 = outer.public_key.as_bytes()?;
        let inner = RsaPublicKey::from_der(pkcs1).ok()?;
        let modulus = inner.modulus.as_bytes();
        if modulus.len() != RSA_SIGNATURE_LEN || modulus[0] & 0x80 == 0 || inner.exponent != 65537 {
            return None;
        }
        // The BIT STRING's payload is itself DER, so compare both encodings.
        let mut canonical = [0; RSA_SPKI_LEN];
        if inner.encode_to_slice(&mut canonical).ok()? != pkcs1
            || outer.encode_to_slice(&mut canonical).ok()? != bytes
        {
            return None;
        }
        Some(Self {
            spki,
            pkcs1_offset: bytes.len() - pkcs1.len(),
        })
    }
}

impl ApprovalKey {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        match bytes.len() {
            65 => uncompressed_p256_key(bytes).map(Key::P256).map(Self),
            RSA_SPKI_LEN => Rsa2048::parse(bytes)
                .map(Box::new)
                .map(Key::Rsa2048)
                .map(Self),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            Key::P256(key) => key,
            Key::Rsa2048(key) => &key.spki,
        }
    }

    pub fn is_rsa(&self) -> bool {
        matches!(&self.0, Key::Rsa2048(_))
    }

    pub fn verify(&self, statement: &[u8], signature: Option<&[u8]>) -> bool {
        match &self.0 {
            Key::P256(key) => p256_signature_verifies(key, statement, signature),
            Key::Rsa2048(key) => signature.is_some_and(|signature| {
                signature.len() == RSA_SIGNATURE_LEN
                    && UnparsedPublicKey::new(
                        &RSA_PKCS1_2048_8192_SHA256,
                        &key.spki[key.pkcs1_offset..],
                    )
                    .verify(statement, signature)
                    .is_ok()
            }),
        }
    }
}

/// A P-256 point in the 65-byte uncompressed SEC1 form phones register.
pub fn uncompressed_p256_key(bytes: &[u8]) -> Option<[u8; 65]> {
    let key = <[u8; 65]>::try_from(bytes).ok()?;
    if key[0] != 0x04 || VerifyingKey::from_sec1_bytes(&key).is_err() {
        return None;
    }
    Some(key)
}

/// DER ECDSA P-256 with SHA-256 over the exact statement bytes.
pub(crate) fn p256_signature_verifies(
    key: &[u8; 65],
    statement: &[u8],
    signature: Option<&[u8]>,
) -> bool {
    // Two P-256 scalars can each need one sign byte in a DER INTEGER.
    let Some(signature) = signature.filter(|signature| signature.len() <= 72) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_sec1_bytes(key) else {
        return false;
    };
    let Ok(signature) = Signature::from_der(signature) else {
        return false;
    };
    key.verify(statement, &signature).is_ok()
}

pub fn fingerprint(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The registered key's fingerprint: SHA-256 of its SEC1 or DER bytes, lowercase hex.
pub fn key_fingerprint(bytes: &[u8]) -> String {
    hex::encode(fingerprint(bytes))
}

#[cfg(any(test, feature = "fault-hooks"))]
pub mod fixture {
    use aws_lc_rs::{
        rand::SystemRandom,
        signature::{RsaKeyPair, RSA_PKCS1_SHA256},
    };

    pub const SPKI: &[u8] = include_bytes!(
        "../../fed-module/tests/fixtures/approval-rsa/test-only-rsa-primary.spki.der"
    );
    pub const FINGERPRINT: &str =
        "67261d9a3a5483bbbe22eee2d6b3561dc31d8eb45615b0585e34f10344e246e3";
    const PKCS8: &[u8] = include_bytes!(
        "../../fed-module/tests/fixtures/approval-rsa/test-only-rsa-primary.pk8.der"
    );
    const WRONG_PKCS8: &[u8] =
        include_bytes!("../../fed-module/tests/fixtures/approval-rsa/test-only-rsa-wrong.pk8.der");

    pub fn sign(statement: &[u8], wrong_key: bool) -> [u8; super::RSA_SIGNATURE_LEN] {
        let signer = RsaKeyPair::from_pkcs8(if wrong_key { WRONG_PKCS8 } else { PKCS8 }).unwrap();
        let mut signature = [0; super::RSA_SIGNATURE_LEN];
        signer
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                statement,
                &mut signature,
            )
            .unwrap();
        signature
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let length = value.len() as u16;
        let mut encoded = vec![tag];
        match length {
            0..=127 => encoded.push(length as u8),
            128..=255 => encoded.extend_from_slice(&[0x81, length as u8]),
            _ => encoded.extend_from_slice(&[0x82, (length >> 8) as u8, length as u8]),
        }
        encoded.extend_from_slice(value);
        encoded
    }

    fn spki(algorithm: &[u8], modulus: &[u8], exponent: &[u8], suffix: &[u8]) -> Vec<u8> {
        let integers = [tlv(0x02, modulus), tlv(0x02, exponent), suffix.to_vec()].concat();
        let bits = [vec![0], tlv(0x30, &integers)].concat();
        tlv(0x30, &[tlv(0x30, algorithm), tlv(0x03, &bits)].concat())
    }

    #[test]
    fn rsa_spki_only_accepts_the_strict_key_form() {
        let algorithm = &fixture::SPKI[6..19];
        let modulus = &fixture::SPKI[32..289];
        let exponent = &[1, 0, 1];
        let good = spki(algorithm, modulus, exponent, &[]);
        assert_eq!(good, fixture::SPKI);

        let mut wrong_oid = algorithm.to_vec();
        wrong_oid[10] = 0x0a; // id-RSASSA-PSS instead of rsaEncryption.
        let mut wrong_params = algorithm.to_vec();
        wrong_params[11] = 0x04;
        let mut short_modulus = modulus[1..].to_vec();
        short_modulus[0] = 0x7f;
        let mut long_modulus = modulus.to_vec();
        long_modulus[0] = 1;
        let mut negative = modulus.to_vec();
        negative[0] = 0x80;
        let redundant_zero = [vec![0], modulus.to_vec()].concat();
        let mut nonminimal_length = good.clone();
        nonminimal_length.splice(1..4, [0x83, 0, 1, 0x22]);
        let mut unused_bit = good.clone();
        unused_bit[23] = 1;
        unused_bit[293] &= 0xfe;
        let mut trailing_outer = good.clone();
        trailing_outer.push(0);

        for (case, input) in [
            (
                "wrong algorithm OID",
                spki(&wrong_oid, modulus, exponent, &[]),
            ),
            (
                "missing NULL",
                spki(&algorithm[..11], modulus, exponent, &[]),
            ),
            (
                "non-NULL parameters",
                spki(&wrong_params, modulus, exponent, &[]),
            ),
            (
                "2047-bit modulus",
                spki(algorithm, &short_modulus, exponent, &[]),
            ),
            (
                "2049-bit modulus",
                spki(algorithm, &long_modulus, exponent, &[]),
            ),
            (
                "negative modulus",
                spki(algorithm, &negative, exponent, &[]),
            ),
            ("wrong exponent", spki(algorithm, modulus, &[1, 0, 3], &[])),
            (
                "redundant INTEGER zero",
                spki(algorithm, &redundant_zero, exponent, &[]),
            ),
            ("nonminimal DER length", nonminimal_length),
            ("nonzero unused bits", unused_bit),
            (
                "trailing bytes in RSA sequence",
                spki(algorithm, modulus, exponent, &[5, 0]),
            ),
            ("trailing bytes after SPKI", trailing_outer),
        ] {
            assert!(
                matches!(
                    ApprovalKey::parse(&good),
                    Some(ApprovalKey(Key::Rsa2048(_)))
                ),
                "control for {case}"
            );
            assert!(ApprovalKey::parse(&input).is_none(), "accepted {case}");
        }
    }
}

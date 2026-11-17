//! Offline Apple App Attest verification. Receipts and local-clock expiry checks
//! are deliberately outside this verifier; callers decide how to use the proof.
//! This is the iOS release-build proof verifier; there is no Android path yet.

use ciborium::value::Value;
use der::{
    asn1::OctetString,
    oid::{AssociatedOid, ObjectIdentifier},
    Decode, Encode, Sequence,
};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::signature::Verifier;
use sha2::{Digest, Sha256, Sha384};
use x509_cert::{
    ext::pkix::{BasicConstraints, KeyUsage},
    Certificate,
};

/// Apple's App Attestation trust anchor, pinned independently of the OS roots.
pub const APPLE_ROOT_CA_DER: &[u8] =
    include_bytes!("../../../test-vectors/app-attest-v1/apple-app-attestation-root-ca.der");

#[derive(Debug, Clone)]
pub struct RootCa(Certificate);

impl RootCa {
    /// Load a self-signed EC CA. Supplying a root is an explicit trust decision.
    pub fn from_der(der: &[u8]) -> Result<Self, AttestError> {
        let cert = Certificate::from_der(der).map_err(|_| AttestError::CertificateChain)?;
        check_ca(&cert, 1)?;
        verify_certificate(&cert, &cert)?;
        Ok(Self(cert))
    }

    pub fn apple() -> Result<Self, AttestError> {
        Self::from_der(APPLE_ROOT_CA_DER)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    Production,
    Development,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestedKey {
    /// SEC1 uncompressed P-256 point, including the 0x04 prefix.
    pub public_key: [u8; 65],
    pub counter: u32,
    pub environment: Environment,
}

/// Errors carry only a check name, never attestation bytes or certificate data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestError {
    Cbor,
    Format,
    CertificateChain,
    Nonce,
    PublicKey,
    KeyId,
    CredentialId,
    AuthenticatorData,
    RpIdHash,
    Counter,
    Aaguid,
    Signature,
}

impl std::fmt::Display for AttestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for AttestError {}

pub fn pairing_client_data_hash(handshake_hash: &[u8]) -> [u8; 32] {
    client_data_hash(b"ckpair-attest-v1", handshake_hash)
}

pub fn session_client_data_hash(handshake_hash: &[u8]) -> [u8; 32] {
    client_data_hash(b"ck-session-assert-v1", handshake_hash)
}

fn client_data_hash(domain: &[u8], handshake_hash: &[u8]) -> [u8; 32] {
    Sha256::digest(
        Sha256::new()
            .chain_update(domain)
            .chain_update(handshake_hash)
            .finalize(),
    )
    .into()
}

pub fn verify_attestation(
    attestation: &[u8],
    key_id: &[u8; 32],
    client_data_hash: &[u8; 32],
    app_id: &str,
    root: &RootCa,
) -> Result<AttestedKey, AttestError> {
    let value = decode_cbor(attestation)?;
    if field(&value, "fmt")?.as_text() != Some("apple-appattest") {
        return Err(AttestError::Format);
    }
    let chain = field(field(&value, "attStmt")?, "x5c")?
        .as_array()
        .ok_or(AttestError::CertificateChain)?;
    // App Attest supplies exactly a leaf and Apple's issuing intermediate.
    if chain.len() != 2 {
        return Err(AttestError::CertificateChain);
    }
    let certificate = |value: &Value| {
        Certificate::from_der(value.as_bytes().ok_or(AttestError::CertificateChain)?)
            .map_err(|_| AttestError::CertificateChain)
    };
    let leaf = certificate(&chain[0])?;
    let intermediate = certificate(&chain[1])?;
    check_ca(&intermediate, 0)?;
    verify_certificate(&intermediate, &root.0)?;
    verify_certificate(&leaf, &intermediate)?;
    // Never judge another party's expiry against the local clock. The pinned
    // chain's signatures, not local wall time, establish trust here.
    let auth_data = bytes(field(&value, "authData")?)?;
    let nonce = Sha256::new()
        .chain_update(auth_data)
        .chain_update(client_data_hash)
        .finalize();
    let (_, leaf_nonce) = leaf
        .tbs_certificate
        .get::<AppleNonce>()
        .map_err(|_| AttestError::Nonce)?
        .ok_or(AttestError::Nonce)?;
    if leaf_nonce.nonce.as_bytes() != nonce.as_slice() {
        return Err(AttestError::Nonce);
    }
    let public_key: [u8; 65] = ec_public_key(&leaf, "1.2.840.10045.3.1.7")
        .map_err(|_| AttestError::PublicKey)?
        .try_into()
        .map_err(|_| AttestError::PublicKey)?;
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&public_key).map_err(|_| AttestError::PublicKey)?;
    if public_key[0] != 4 {
        return Err(AttestError::PublicKey);
    }
    if Sha256::digest(public_key).as_slice() != key_id {
        return Err(AttestError::KeyId);
    }
    let auth = AuthData::parse(auth_data)?;
    let (aaguid, credential_id) = auth.attested_fields()?;
    if credential_id != key_id {
        return Err(AttestError::CredentialId);
    }
    auth.check_app_id(app_id)?;
    if auth.counter != 0 {
        return Err(AttestError::Counter);
    }
    Ok(AttestedKey {
        public_key,
        counter: 0,
        environment: classify_aaguid(aaguid)?,
    })
}

pub fn verify_assertion(
    assertion: &[u8],
    public_key: &[u8; 65],
    prev_counter: u32,
    client_data_hash: &[u8; 32],
    app_id: &str,
) -> Result<u32, AttestError> {
    let value = decode_cbor(assertion)?;
    let signature = p256::ecdsa::Signature::from_der(bytes(field(&value, "signature")?)?)
        .map_err(|_| AttestError::Signature)?;
    let auth_data = bytes(field(&value, "authenticatorData")?)?;
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
        .map_err(|_| AttestError::PublicKey)?;
    let nonce = Sha256::new()
        .chain_update(auth_data)
        .chain_update(client_data_hash)
        .finalize();
    // Apple signs the nonce as a message: ECDSA hashes this SHA-256 digest
    // again. verify_prehash(nonce) would omit that second hash and reject iOS.
    key.verify(&nonce, &signature)
        .map_err(|_| AttestError::Signature)?;
    let auth = AuthData::parse(auth_data)?;
    auth.check_app_id(app_id)?;
    if auth.counter <= prev_counter {
        return Err(AttestError::Counter);
    }
    Ok(auth.counter)
}

fn classify_aaguid(aaguid: &[u8]) -> Result<Environment, AttestError> {
    match aaguid {
        b"appattest\0\0\0\0\0\0\0" => Ok(Environment::Production),
        b"appattestdevelop" => Ok(Environment::Development),
        _ => Err(AttestError::Aaguid),
    }
}

struct AuthData<'a> {
    data: &'a [u8],
    counter: u32,
}

impl<'a> AuthData<'a> {
    fn parse(data: &'a [u8]) -> Result<Self, AttestError> {
        let counter = data.get(33..37).ok_or(AttestError::AuthenticatorData)?;
        // ED and trailing CBOR extensions are normal on real iPhones. Only the
        // fixed fields are needed; the signed tail is intentionally opaque.
        Ok(Self {
            data,
            counter: u32::from_be_bytes(counter.try_into().expect("four-byte slice")),
        })
    }

    fn attested_fields(&self) -> Result<(&'a [u8], &'a [u8]), AttestError> {
        if self.data[32] & 0x40 == 0 || self.data.len() < 55 {
            return Err(AttestError::AuthenticatorData);
        }
        let length = u16::from_be_bytes([self.data[53], self.data[54]]) as usize;
        let credential = self
            .data
            .get(55..55 + length)
            .ok_or(AttestError::AuthenticatorData)?;
        Ok((&self.data[37..53], credential))
    }

    fn check_app_id(&self, app_id: &str) -> Result<(), AttestError> {
        if self.data[..32] != Sha256::digest(app_id.as_bytes())[..] {
            return Err(AttestError::RpIdHash);
        }
        Ok(())
    }
}

#[derive(Sequence)]
struct AppleNonce {
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT")]
    nonce: OctetString,
}

impl AssociatedOid for AppleNonce {
    const OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113635.100.8.2");
}

fn decode_cbor(bytes: &[u8]) -> Result<Value, AttestError> {
    let mut input = bytes;
    let value = ciborium::from_reader(&mut input).map_err(|_| AttestError::Cbor)?;
    if !input.is_empty() {
        return Err(AttestError::Cbor);
    }
    Ok(value)
}

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a Value, AttestError> {
    let mut fields = value
        .as_map()
        .ok_or(AttestError::Cbor)?
        .iter()
        .filter(|(key, _)| key.as_text() == Some(name));
    let (_, value) = fields.next().ok_or(AttestError::Cbor)?;
    if fields.next().is_some() {
        return Err(AttestError::Cbor);
    }
    Ok(value)
}

fn bytes(value: &Value) -> Result<&[u8], AttestError> {
    value.as_bytes().map(Vec::as_slice).ok_or(AttestError::Cbor)
}

fn ec_public_key<'a>(certificate: &'a Certificate, curve: &str) -> Result<&'a [u8], AttestError> {
    let spki = &certificate.tbs_certificate.subject_public_key_info;
    if spki.algorithm.oid.to_string() != "1.2.840.10045.2.1"
        || spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.decode_as::<x509_cert::der::asn1::ObjectIdentifier>().ok())
            .is_none_or(|oid| oid.to_string() != curve)
    {
        return Err(AttestError::CertificateChain);
    }
    spki.subject_public_key
        .as_bytes()
        .ok_or(AttestError::CertificateChain)
}

fn check_ca(cert: &Certificate, subordinate_cas: u8) -> Result<(), AttestError> {
    let (_, constraints) = cert
        .tbs_certificate
        .get::<BasicConstraints>()
        .map_err(|_| AttestError::CertificateChain)?
        .ok_or(AttestError::CertificateChain)?;
    if !constraints.ca
        || constraints
            .path_len_constraint
            .is_some_and(|limit| limit < subordinate_cas)
    {
        return Err(AttestError::CertificateChain);
    }
    if let Some((_, usage)) = cert
        .tbs_certificate
        .get::<KeyUsage>()
        .map_err(|_| AttestError::CertificateChain)?
    {
        if !usage.key_cert_sign() {
            return Err(AttestError::CertificateChain);
        }
    }
    Ok(())
}

fn verify_certificate(cert: &Certificate, issuer: &Certificate) -> Result<(), AttestError> {
    let fail = |_| AttestError::CertificateChain;
    if cert.tbs_certificate.issuer != issuer.tbs_certificate.subject
        || cert.signature_algorithm != cert.tbs_certificate.signature
        || cert.signature_algorithm.parameters.is_some()
    {
        return Err(AttestError::CertificateChain);
    }
    let tbs = cert.tbs_certificate.to_der().map_err(fail)?;
    let digest = match cert.signature_algorithm.oid.to_string().as_str() {
        "1.2.840.10045.4.3.2" => Sha256::digest(tbs).to_vec(),
        "1.2.840.10045.4.3.3" => Sha384::digest(tbs).to_vec(),
        _ => return Err(AttestError::CertificateChain),
    };
    let signature = cert
        .signature
        .as_bytes()
        .ok_or(AttestError::CertificateChain)?;
    if let Ok(public_key) = ec_public_key(issuer, "1.3.132.0.34") {
        let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
            .map_err(|_| AttestError::CertificateChain)?;
        let signature = p384::ecdsa::Signature::from_der(signature)
            .map_err(|_| AttestError::CertificateChain)?;
        key.verify_prehash(&digest, &signature)
            .map_err(|_| AttestError::CertificateChain)
    } else {
        let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(ec_public_key(
            issuer,
            "1.2.840.10045.3.1.7",
        )?)
        .map_err(|_| AttestError::CertificateChain)?;
        let signature = p256::ecdsa::Signature::from_der(signature)
            .map_err(|_| AttestError::CertificateChain)?;
        key.verify_prehash(&digest, &signature)
            .map_err(|_| AttestError::CertificateChain)
    }
}

#[cfg(test)]
mod tests;

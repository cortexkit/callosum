//! The certificate chain of an attested key, from the key up to Google's root.
//!
//! Real chains don't follow the X.509 rules closely enough for a general path
//! validator. The exceptions made here are the ones that chains recorded from
//! real phones need.

use aws_lc_rs::signature::{
    UnparsedPublicKey, VerificationAlgorithm, ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA384_ASN1,
    ECDSA_P384_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, RSA_PKCS1_2048_8192_SHA256,
};
use der::{asn1::ObjectIdentifier, Decode, Encode};
use x509_cert::{
    ext::{
        pkix::{BasicConstraints, KeyUsage},
        Extension,
    },
    name::Name,
    Certificate,
};

use super::{
    reader::{magnitude, Reader, INTEGER, SEQUENCE},
    status_list::{serial_from_bytes, StatusList},
    AndroidAttestError as Error,
};

const MAX_CERTIFICATES: usize = 10;
/// A key, the certificate that signs it, and a root.
const MIN_CERTIFICATES: usize = 3;
const MAX_CHAIN_BYTES: usize = 16 * 1024;
/// Certificates in a chain whose signing key was put into the phone at the
/// factory: the key, the phone series, the maker, the root.
const FACTORY_CERTIFICATES: usize = 4;
const TOLERANCE_SECONDS: u64 = 24 * 60 * 60;

const KEY_DESCRIPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.1.17");
const PROVISIONING_INFO: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.1.30");
const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");

const COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const SERIAL_NUMBER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.5");
const ORGANIZATION: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.10");

const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const RSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");

/// The public key of a root that the caller trusts. Google has reissued the
/// certificate of its RSA root several times with the same key, and older
/// phones still send the older ones, so only the key is compared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrustedRoot(Vec<u8>);

impl TrustedRoot {
    /// Naming a root is a decision to trust it.
    pub(crate) fn from_der(certificate: &[u8]) -> Result<Self, Error> {
        ParsedCertificate::parse(certificate).map(|certificate| Self(certificate.public_key))
    }
}

/// Who put the signing key into the phone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Provisioning {
    /// The maker, at the factory. These certificates can't be renewed, so many
    /// have expired on phones that are still in use.
    Factory,
    /// Google, over the network, for a few weeks at a time.
    Google,
    /// Neither for certain. Treated as strictly as Google's.
    Unknown,
}

pub(super) struct ParsedCertificate<'a> {
    certificate: Certificate,
    /// The bytes that the issuer signed, exactly as received.
    signed: &'a [u8],
    public_key: Vec<u8>,
    serial: String,
}

impl<'a> ParsedCertificate<'a> {
    fn parse(encoded: &'a [u8]) -> Result<Self, Error> {
        let certificate = Certificate::from_der(encoded).map_err(|_| Error::CertificateEncoding)?;
        let signed = Reader::only(encoded, SEQUENCE)
            .and_then(|mut outer| outer.element())
            .map_err(|_| Error::CertificateEncoding)?
            .encoded;
        let public_key = certificate
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(|_| Error::CertificateEncoding)?;
        let parsed = Self {
            serial: serial(signed).ok_or(Error::SerialNumber)?,
            certificate,
            signed,
            public_key,
        };
        let extensions = parsed.extensions();
        for (index, extension) in extensions.iter().enumerate() {
            // Two extensions of one kind could be read in two ways.
            if extensions[..index]
                .iter()
                .any(|earlier| earlier.extn_id == extension.extn_id)
            {
                return Err(Error::CertificateEncoding);
            }
            if extension.critical
                && ![
                    KEY_DESCRIPTION,
                    PROVISIONING_INFO,
                    BASIC_CONSTRAINTS,
                    KEY_USAGE,
                ]
                .contains(&extension.extn_id)
            {
                return Err(Error::CriticalExtension);
            }
        }
        Ok(parsed)
    }

    fn extensions(&self) -> &[Extension] {
        self.certificate
            .tbs_certificate
            .extensions
            .as_deref()
            .unwrap_or_default()
    }

    fn extension(&self, id: ObjectIdentifier) -> Option<&[u8]> {
        self.extensions()
            .iter()
            .find(|extension| extension.extn_id == id)
            .map(|extension| extension.extn_value.as_bytes())
    }

    pub(super) fn key_description(&self) -> Option<&[u8]> {
        self.extension(KEY_DESCRIPTION)
    }

    fn subject(&self) -> &Name {
        &self.certificate.tbs_certificate.subject
    }

    fn issuer(&self) -> &Name {
        &self.certificate.tbs_certificate.issuer
    }

    fn is_self_issued(&self) -> bool {
        self.subject() == self.issuer()
    }

    fn subject_has(&self, attribute: ObjectIdentifier, value: Option<&[u8]>) -> bool {
        self.subject()
            .0
            .iter()
            .flat_map(|part| part.0.iter())
            .any(|part| {
                part.oid == attribute && value.is_none_or(|value| part.value.value() == value)
            })
    }

    /// The point of an elliptic-curve key in uncompressed form.
    fn curve_point(&self, curve: ObjectIdentifier) -> Option<&[u8]> {
        let info = &self.certificate.tbs_certificate.subject_public_key_info;
        let parameters = info.algorithm.parameters.as_ref()?;
        if info.algorithm.oid != EC_PUBLIC_KEY
            || parameters.decode_as::<ObjectIdentifier>().ok()? != curve
        {
            return None;
        }
        let coordinate = if curve == P384 { 48 } else { 32 };
        info.subject_public_key
            .as_bytes()
            .filter(|point| point.len() == 1 + 2 * coordinate && point[0] == 4)
    }

    pub(super) fn p256_point(&self) -> Option<&[u8]> {
        self.curve_point(P256)
    }

    fn rsa_key(&self) -> Option<&[u8]> {
        let info = &self.certificate.tbs_certificate.subject_public_key_info;
        if info.algorithm.oid != RSA_ENCRYPTION
            || !info
                .algorithm
                .parameters
                .as_ref()
                .is_some_and(|parameters| parameters.is_null())
        {
            return None;
        }
        info.subject_public_key.as_bytes()
    }

    fn check_signature(&self, issuer: &Self) -> Result<(), Error> {
        let algorithm = &self.certificate.signature_algorithm;
        if *algorithm != self.certificate.tbs_certificate.signature {
            return Err(Error::SignatureAlgorithm);
        }
        let no_parameters = algorithm.parameters.is_none();
        let null_parameters = algorithm
            .parameters
            .as_ref()
            .is_some_and(|parameters| parameters.is_null());
        let (scheme, key): (&'static dyn VerificationAlgorithm, _) = match algorithm.oid {
            RSA_WITH_SHA256 if null_parameters => (&RSA_PKCS1_2048_8192_SHA256, issuer.rsa_key()),
            ECDSA_WITH_SHA256 if no_parameters => match issuer.curve_point(P384) {
                Some(point) => (&ECDSA_P384_SHA256_ASN1, Some(point)),
                None => (&ECDSA_P256_SHA256_ASN1, issuer.curve_point(P256)),
            },
            ECDSA_WITH_SHA384 if no_parameters => match issuer.curve_point(P384) {
                Some(point) => (&ECDSA_P384_SHA384_ASN1, Some(point)),
                None => (&ECDSA_P256_SHA384_ASN1, issuer.curve_point(P256)),
            },
            _ => return Err(Error::SignatureAlgorithm),
        };
        let key = key.ok_or(Error::SignatureAlgorithm)?;
        let signature = self
            .certificate
            .signature
            .as_bytes()
            .ok_or(Error::CertificateSignature)?;
        UnparsedPublicKey::new(scheme, key)
            .verify(self.signed, signature)
            .map_err(|_| Error::CertificateSignature)
    }

    /// Whether this certificate says that it may issue others, with `below`
    /// more issuing certificates between it and the key.
    fn check_may_issue(&self, below: usize) -> Result<(), Error> {
        let constraints = self
            .extension(BASIC_CONSTRAINTS)
            .and_then(|value| BasicConstraints::from_der(value).ok())
            .filter(|constraints| constraints.ca)
            .ok_or(Error::IssuerNotAllowed)?;
        if constraints
            .path_len_constraint
            .is_some_and(|limit| usize::from(limit) < below)
        {
            return Err(Error::IssuerNotAllowed);
        }
        match self.extension(KEY_USAGE).map(KeyUsage::from_der) {
            None => Ok(()),
            Some(Ok(usage)) if usage.key_cert_sign() => Ok(()),
            Some(_) => Err(Error::IssuerNotAllowed),
        }
    }

    fn check_not_before(&self, now: u64) -> Result<(), Error> {
        let start = self.certificate.tbs_certificate.validity.not_before;
        if start.to_unix_duration().as_secs() > now.saturating_add(TOLERANCE_SECONDS) {
            return Err(Error::NotYetValid);
        }
        Ok(())
    }

    fn check_not_after(&self, now: u64) -> Result<(), Error> {
        let end = self.certificate.tbs_certificate.validity.not_after;
        let end = end.to_unix_duration().as_secs();
        if end.saturating_add(TOLERANCE_SECONDS) < now {
            return Err(Error::Expired);
        }
        Ok(())
    }
}

/// The serial number from the signed part of a certificate, in the form of
/// Google's status list. Negative numbers have no such form.
fn serial(signed: &[u8]) -> Option<String> {
    let mut fields = Reader::only(signed, SEQUENCE).ok()?;
    let mut field = fields.element().ok()?;
    // The version comes first, tagged with 0; it's missing in version 1.
    if field.is_context(0) {
        field = fields.element().ok()?;
    }
    serial_from_bytes(magnitude(field.expect(INTEGER).ok()?).ok()?)
}

/// A chain that holds together, starts at a trusted root and ends at the first
/// certificate with a key description. Whether it's revoked or expired is
/// checked separately.
pub(super) struct Chain<'a> {
    certificates: Vec<ParsedCertificate<'a>>,
    pub(super) provisioning: Provisioning,
}

impl<'a> Chain<'a> {
    /// `encoded` holds the key's certificate first and the root last.
    pub(super) fn check(encoded: &'a [Vec<u8>], roots: &[TrustedRoot]) -> Result<Self, Error> {
        if !(MIN_CERTIFICATES..=MAX_CERTIFICATES).contains(&encoded.len())
            || encoded.iter().map(Vec::len).sum::<usize>() > MAX_CHAIN_BYTES
        {
            return Err(Error::ChainSize);
        }
        let certificates = encoded
            .iter()
            .map(|certificate| ParsedCertificate::parse(certificate))
            .collect::<Result<Vec<_>, _>>()?;
        check_links(&certificates, roots)?;
        check_key_position(&certificates)?;
        let provisioning = provisioning(&certificates);
        check_issuers(&certificates, provisioning)?;
        Ok(Self {
            certificates,
            provisioning,
        })
    }

    pub(super) fn key(&self) -> &ParsedCertificate<'a> {
        &self.certificates[0]
    }

    pub(super) fn serials(&self) -> Vec<String> {
        self.certificates
            .iter()
            .map(|certificate| certificate.serial.clone())
            .collect()
    }

    pub(super) fn check_not_listed(&self, status: &StatusList) -> Result<(), Error> {
        if self
            .certificates
            .iter()
            .any(|certificate| status.contains(&certificate.serial))
        {
            return Err(Error::Revoked);
        }
        Ok(())
    }

    /// An expired factory chain is still good: nobody can renew it, and Google
    /// asks to trust it until it's revoked. One that isn't valid yet has no
    /// such excuse.
    pub(super) fn check_validity(&self, now: u64) -> Result<(), Error> {
        for certificate in &self.certificates {
            certificate.check_not_before(now)?;
            if self.provisioning != Provisioning::Factory {
                certificate.check_not_after(now)?;
            }
        }
        Ok(())
    }
}

fn check_links(certificates: &[ParsedCertificate<'_>], roots: &[TrustedRoot]) -> Result<(), Error> {
    let (root, below) = certificates.split_last().ok_or(Error::ChainSize)?;
    if !roots.iter().any(|trusted| trusted.0 == root.public_key) {
        return Err(Error::UntrustedRoot);
    }
    // Anybody can write a certificate around Google's public key. Without the
    // root's own signature it could carry an invented serial number, and a
    // revoked root would pass.
    if !root.is_self_issued() {
        return Err(Error::IssuerName);
    }
    root.check_signature(root)?;
    // The certificate below the root tells how the phone got its key. A root
    // sent twice would stand in that place itself.
    if below[1..].iter().any(|certificate| {
        certificate.is_self_issued() || certificate.public_key == root.public_key
    }) {
        return Err(Error::RepeatedRoot);
    }
    for pair in certificates.windows(2) {
        let [certificate, issuer] = pair else {
            continue;
        };
        if certificate.issuer() != issuer.subject() {
            return Err(Error::IssuerName);
        }
        certificate.check_signature(issuer)?;
    }
    Ok(())
}

/// Only the key description nearest to the root comes from secure hardware. An
/// attested key can sign another certificate with an invented one, so a chain
/// that goes on after the first is refused.
fn check_key_position(certificates: &[ParsedCertificate<'_>]) -> Result<(), Error> {
    match certificates
        .iter()
        .rposition(|certificate| certificate.key_description().is_some())
    {
        None => return Err(Error::NoKeyDescription),
        Some(0) => {}
        Some(_) => return Err(Error::ContinuesAfterKey),
    }
    let provisioned =
        |certificate: &ParsedCertificate<'_>| certificate.extension(PROVISIONING_INFO).is_some();
    if certificates
        .iter()
        .enumerate()
        .any(|(index, certificate)| index != 1 && provisioned(certificate))
    {
        return Err(Error::ProvisioningPosition);
    }
    Ok(())
}

/// Google signs the certificate directly below its root, so its subject can be
/// believed: makers get one with a serial number, Google's own provisioning
/// service one that is called "Droid CA2". The names say nothing about chains
/// of another length, because factory chains always have the same one.
fn provisioning(certificates: &[ParsedCertificate<'_>]) -> Provisioning {
    let [.., below_root, _] = certificates else {
        return Provisioning::Unknown;
    };
    if certificates
        .iter()
        .any(|certificate| certificate.extension(PROVISIONING_INFO).is_some())
        || below_root.subject_has(COMMON_NAME, Some(b"Droid CA2"))
            && below_root.subject_has(ORGANIZATION, Some(b"Google LLC"))
    {
        Provisioning::Google
    } else if certificates.len() == FACTORY_CERTIFICATES
        && below_root.subject_has(SERIAL_NUMBER, None)
    {
        Provisioning::Factory
    } else {
        Provisioning::Unknown
    }
}

/// Some phones from 2017 to 2021, such as the Pixel 2 and the Sony Xperia 10
/// III, got a certificate for their signing key that says it may not issue
/// others. The key it signs has a key description, and the chain ends there, so
/// nothing can hide behind this exception.
fn check_issuers(
    certificates: &[ParsedCertificate<'_>],
    provisioning: Provisioning,
) -> Result<(), Error> {
    for (index, issuer) in certificates.iter().enumerate().skip(1) {
        if index == 1 && provisioning == Provisioning::Factory {
            continue;
        }
        issuer.check_may_issue(index - 1)?;
    }
    Ok(())
}

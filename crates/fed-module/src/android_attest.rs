//! Offline verification of Android key attestation: proof that a phone runs the
//! genuine Alfonso app on an intact system.
//!
//! The phone's secure hardware makes a key and signs a certificate for it. That
//! certificate says where the key lives, which app owns it and whether the
//! system is unmodified; its chain ends in one of Google's roots. The iPhone's
//! counterpart is `fed_core::app_attest`. This one lives here because Google's
//! older root needs RSA, and the apps that use fed-core don't need to verify.
//!
//! Nothing here reads the clock, the network or the store: the caller passes
//! the time and Google's status list. Every check refuses when in doubt, and
//! no error carries bytes of a certificate.

mod chain;
mod extension;
mod reader;
mod status_list;

#[cfg(test)]
pub(crate) mod tests;

pub(crate) use chain::{Provisioning, TrustedRoot};
pub(crate) use extension::SecurityLevel;
pub(crate) use status_list::{StatusList, StatusListError, MAX_STATUS_LIST_BYTES};

use crate::approval_public_key::{p256_signature_verifies, uncompressed_p256_key};
use chain::Chain;
use extension::{tag, BootState, KeyDescription};

const ALGORITHM_EC: u64 = 3;
const CURVE_P256: u64 = 1;
const PURPOSE_SIGN: u64 = 2;
const DIGEST_SHA256: u64 = 4;
const ORIGIN_GENERATED: u64 = 0;
/// Password, PIN or pattern (1) and strong biometrics (2). Any other bit names
/// a check that this code doesn't know.
const USER_AUTH_KNOWN: u64 = 1 | 2;

/// The RSA root and the ECDSA root that began signing in February 2026.
/// Google's third root signs only post-quantum keys, which aren't accepted.
const GOOGLE_ROOTS: [&[u8]; 2] = [
    include_bytes!("../data/google-attestation-root-rsa.der"),
    include_bytes!("../data/google-attestation-root-ecdsa.der"),
];

const APP_PACKAGE: &str = "io.cortexkit.alfonso";
/// SHA-256 of each certificate that may sign the app, the first being
/// `data/alfonso-android-signing-certificate.der`. A list, so that a new
/// signing key can be added before the app changes to it.
const APP_SIGNING_DIGESTS: &[[u8; 32]] = &[[
    0x34, 0x2c, 0x61, 0x27, 0x5f, 0x6b, 0xfa, 0xe5, 0x3c, 0x85, 0x72, 0x01, 0x4b, 0x22, 0x59, 0xbe,
    0xeb, 0xff, 0xb1, 0x35, 0x00, 0x3c, 0xec, 0xe9, 0xf2, 0x74, 0xac, 0x6a, 0x1c, 0x67, 0x3c, 0x0d,
]];

pub(crate) fn google_roots() -> Result<Vec<TrustedRoot>, AndroidAttestError> {
    GOOGLE_ROOTS
        .iter()
        .map(|root| TrustedRoot::from_der(root))
        .collect()
}

/// The app that must own an attested key.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ExpectedApp<'a> {
    pub(crate) package: &'a str,
    pub(crate) signing_digests: &'a [[u8; 32]],
}

pub(crate) fn expected_app() -> ExpectedApp<'static> {
    ExpectedApp {
        package: APP_PACKAGE,
        signing_digests: APP_SIGNING_DIGESTS,
    }
}

/// What the attested key is for, which decides who must confirm its use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyProfile {
    /// Proves the genuine app at each connection, so it signs without asking.
    ReleaseProof,
    /// Signs approvals: the person confirms every single use. The validity
    /// period doesn't count, because the phone shows this chain to further
    /// computers months later, always in a session that also carries a fresh
    /// release proof.
    Approval,
    /// Signs everyday lasting permissions without asking. The phone shows this
    /// chain months later as well, so the validity period doesn't count either.
    Tap,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Attestation<'a> {
    /// DER certificates, the key's own first and the root last.
    pub(crate) chain: &'a [Vec<u8>],
    pub(crate) challenge: &'a [u8; 32],
    pub(crate) app: ExpectedApp<'a>,
    pub(crate) roots: &'a [TrustedRoot],
    /// Seconds since 1970.
    pub(crate) now: u64,
    pub(crate) status: &'a StatusList,
    pub(crate) profile: KeyProfile,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedKey {
    /// SEC1 uncompressed P-256 point, including the 0x04 prefix.
    pub(crate) public_key: [u8; 65],
    /// Serial numbers of the whole chain in the form of Google's status list,
    /// to be kept: they can't be recovered when one is revoked later.
    pub(crate) serials: Vec<String>,
    pub(crate) security_level: SecurityLevel,
    pub(crate) provisioning: Provisioning,
    /// For the log, as Android writes them: 140000 is Android 14, 202408 the
    /// patches of August 2024.
    pub(crate) os_version: Option<u64>,
    pub(crate) os_patch_level: Option<u64>,
    /// For the log: the phone deviated from strict DER in a harmless way.
    pub(crate) written_loosely: bool,
}

/// Each names the check that failed, never what was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AndroidAttestError {
    ChainSize,
    CertificateEncoding,
    SerialNumber,
    CriticalExtension,
    UntrustedRoot,
    RepeatedRoot,
    IssuerName,
    SignatureAlgorithm,
    CertificateSignature,
    IssuerNotAllowed,
    NoKeyDescription,
    ContinuesAfterKey,
    ProvisioningPosition,
    Revoked,
    NotYetValid,
    Expired,
    KeyDescriptionEncoding,
    SoftwareKey,
    MixedSecurityLevels,
    Algorithm,
    Challenge,
    NoRootOfTrust,
    DeviceUnlocked,
    BootNotVerified,
    NoApplicationId,
    Package,
    SigningDigest,
    Purpose,
    Digest,
    Origin,
    AuthRequired,
    AuthNotRequired,
    AuthTimeout,
    UserAuthType,
    PublicKey,
    SessionSignature,
}

impl std::fmt::Display for AndroidAttestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for AndroidAttestError {}

impl From<reader::Malformed> for AndroidAttestError {
    fn from(_: reader::Malformed) -> Self {
        Self::KeyDescriptionEncoding
    }
}

/// The few reasons that the phone can explain to its user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    Unlocked,
    NotHardware,
    Revoked,
    OtherApp,
    Invalid,
}

impl Refusal {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Unlocked => "unlocked",
            Self::NotHardware => "not_hardware",
            Self::Revoked => "revoked",
            Self::OtherApp => "other_app",
            Self::Invalid => "invalid",
        }
    }
}

impl AndroidAttestError {
    /// The reason for an approval key or a second key. Beside those of a
    /// release proof, the former may fail to ask the person before every single
    /// use, and the latter may ask although it must not.
    pub(crate) fn approval_refusal(self) -> &'static str {
        match self {
            Self::AuthRequired | Self::AuthNotRequired | Self::AuthTimeout | Self::UserAuthType => {
                "person_check"
            }
            _ => self.refusal().as_str(),
        }
    }

    pub(crate) fn refusal(self) -> Refusal {
        match self {
            Self::DeviceUnlocked | Self::BootNotVerified => Refusal::Unlocked,
            // An emulator's chain ends in a root that isn't Google's hardware
            // root, and very old hardware reports no boot state.
            Self::UntrustedRoot
            | Self::SoftwareKey
            | Self::MixedSecurityLevels
            | Self::NoRootOfTrust => Refusal::NotHardware,
            Self::Revoked => Refusal::Revoked,
            Self::NoApplicationId | Self::Package | Self::SigningDigest => Refusal::OtherApp,
            Self::ChainSize
            | Self::CertificateEncoding
            | Self::SerialNumber
            | Self::CriticalExtension
            | Self::RepeatedRoot
            | Self::IssuerName
            | Self::SignatureAlgorithm
            | Self::CertificateSignature
            | Self::IssuerNotAllowed
            | Self::NoKeyDescription
            | Self::ContinuesAfterKey
            | Self::ProvisioningPosition
            | Self::NotYetValid
            | Self::Expired
            | Self::KeyDescriptionEncoding
            | Self::Algorithm
            | Self::Challenge
            | Self::Purpose
            | Self::Digest
            | Self::Origin
            | Self::AuthRequired
            | Self::AuthNotRequired
            | Self::AuthTimeout
            | Self::UserAuthType
            | Self::PublicKey
            | Self::SessionSignature => Refusal::Invalid,
        }
    }
}

pub(crate) fn verify_attestation(
    attestation: &Attestation<'_>,
) -> Result<VerifiedKey, AndroidAttestError> {
    verify_with_challenge(attestation, attestation.challenge)
}

/// The challenge comes separately because Google's recorded chains, which the
/// tests verify, carry challenges of other lengths.
fn verify_with_challenge(
    attestation: &Attestation<'_>,
    challenge: &[u8],
) -> Result<VerifiedKey, AndroidAttestError> {
    let chain = Chain::check(attestation.chain, attestation.roots)?;
    chain.check_not_listed(attestation.status)?;
    if attestation.profile == KeyProfile::ReleaseProof {
        chain.check_validity(attestation.now)?;
    }
    let description = chain
        .key()
        .key_description()
        .ok_or(AndroidAttestError::NoKeyDescription)?;
    let facts =
        check_key_description(description, challenge, attestation.app, attestation.profile)?;
    let public_key = chain
        .key()
        .p256_point()
        .and_then(uncompressed_p256_key)
        .ok_or(AndroidAttestError::PublicKey)?;
    Ok(VerifiedKey {
        public_key,
        serials: chain.serials(),
        security_level: facts.security_level,
        provisioning: chain.provisioning,
        os_version: facts.os_version,
        os_patch_level: facts.os_patch_level,
        written_loosely: facts.written_loosely,
    })
}

/// Checks a session's DER signature by an attested key. The phone signs with
/// `SHA256withECDSA`, so the challenge is the message and is hashed once more.
pub(crate) fn verify_session_signature(
    public_key: &[u8; 65],
    challenge: &[u8; 32],
    signature: &[u8],
) -> Result<(), AndroidAttestError> {
    if p256_signature_verifies(public_key, challenge, Some(signature)) {
        Ok(())
    } else {
        Err(AndroidAttestError::SessionSignature)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct KeyFacts {
    security_level: SecurityLevel,
    os_version: Option<u64>,
    os_patch_level: Option<u64>,
    written_loosely: bool,
}

/// Everything about the key itself is read from the hardware's list. The
/// system can write into the software list, so a statement there counts only
/// against the key. The app's identity is the exception: the hardware doesn't
/// know apps, and the verified system that reports it is itself checked here.
fn check_key_description(
    extension: &[u8],
    challenge: &[u8],
    app: ExpectedApp<'_>,
    profile: KeyProfile,
) -> Result<KeyFacts, AndroidAttestError> {
    use AndroidAttestError as Error;

    let description = KeyDescription::parse(extension)?;
    let (hardware, software) = (&description.hardware, &description.software);

    let security_level = description.keymint_level;
    if [description.attestation_level, security_level].contains(&SecurityLevel::Software) {
        return Err(Error::SoftwareKey);
    }
    if description.attestation_level != security_level {
        return Err(Error::MixedSecurityLevels);
    }
    if hardware.integer(tag::ALGORITHM)? != Some(ALGORITHM_EC)
        || hardware.integer(tag::EC_CURVE)? != Some(CURVE_P256)
    {
        return Err(Error::Algorithm);
    }
    if description.challenge != challenge {
        return Err(Error::Challenge);
    }

    let root_of_trust = hardware.root_of_trust()?.ok_or(Error::NoRootOfTrust)?;
    if !root_of_trust.device_locked {
        return Err(Error::DeviceUnlocked);
    }
    if root_of_trust.boot_state != BootState::Verified {
        return Err(Error::BootNotVerified);
    }

    let application = software.application_id()?.ok_or(Error::NoApplicationId)?;
    let [(package, _version)] = application.packages.members[..] else {
        return Err(Error::Package);
    };
    if package != app.package.as_bytes() {
        return Err(Error::Package);
    }
    let digests = &application.signing_digests.members;
    if digests.is_empty()
        || !digests.iter().all(|digest| {
            app.signing_digests
                .iter()
                .any(|allowed| allowed.as_slice() == *digest)
        })
    {
        return Err(Error::SigningDigest);
    }

    let purposes = hardware.integers(tag::PURPOSE)?.ok_or(Error::Purpose)?;
    if purposes.members != [PURPOSE_SIGN] {
        return Err(Error::Purpose);
    }
    let key_digests = hardware.integers(tag::DIGEST)?.ok_or(Error::Digest)?;
    if !key_digests.members.contains(&DIGEST_SHA256) {
        return Err(Error::Digest);
    }
    if hardware.integer(tag::ORIGIN)? != Some(ORIGIN_GENERATED) {
        return Err(Error::Origin);
    }
    match profile {
        KeyProfile::ReleaseProof | KeyProfile::Tap => {
            if !hardware.flag(tag::NO_AUTH_REQUIRED)? {
                return Err(Error::AuthRequired);
            }
        }
        KeyProfile::Approval => {
            let either = |number| hardware.contains(number) || software.contains(number);
            if either(tag::NO_AUTH_REQUIRED) {
                return Err(Error::AuthNotRequired);
            }
            if either(tag::AUTH_TIMEOUT) {
                return Err(Error::AuthTimeout);
            }
            let kinds = hardware
                .integer(tag::USER_AUTH_TYPE)?
                .ok_or(Error::UserAuthType)?;
            if kinds == 0 || kinds & !USER_AUTH_KNOWN != 0 {
                return Err(Error::UserAuthType);
            }
        }
    }

    Ok(KeyFacts {
        security_level,
        os_version: hardware.integer(tag::OS_VERSION)?,
        os_patch_level: hardware.integer(tag::OS_PATCH_LEVEL)?,
        written_loosely: hardware.written_loosely
            || software.written_loosely
            || root_of_trust.written_loosely
            || application.written_loosely()
            || purposes.written_loosely
            || key_digests.written_loosely,
    })
}

//! The proof that an account's signing key comes from CortexKit.
//!
//! A device believes everything that the key in the enrollment reply signs from
//! then on. HTTPS alone doesn't prove that key on a computer that also accepts
//! the certificates of a company network, so the service sends a certificate
//! that is signed with a key on CortexKit's signed key list.

use async_trait::async_trait;
use cortexkit_trust::{check_successor, Purpose, VerifiedKeyList};
use ed25519_dalek::Signature;
use fed_core::rdv::{
    approval_wire::{ActiveEnrollment, CertifiedEnrollment, EnrollmentSuccess},
    AccountSigningKeyPin,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{install::enrollment_account, EnrollmentClient, EnrollmentError};

const FORMAT: &str = "ck-account-key/v1";

/// Where the app gets CortexKit's signed list of signing keys from.
///
/// Verify each list with `cortexkit_trust` against the root key that is built
/// into your app, and keep it in a `KeyListState`, which never goes back to an
/// older list. An app for a test service carries the root of the test service.
#[async_trait]
pub trait SigningKeyList: Send + Sync + 'static {
    /// The newest list that this device has, without a request to the network.
    /// `None` if it has none that it can use.
    async fn stored(&self) -> Option<VerifiedKeyList>;
    /// Look for a newer list first, then answer like [`Self::stored`]. The
    /// library asks at most once for each reply, and only if the stored list
    /// can't prove it. Give up after a while: a person is waiting.
    async fn refreshed(&self) -> Option<VerifiedKeyList>;
}

/// Why an account's signing key isn't proven, for a log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnprovenReason {
    /// The reply has no certificate.
    Missing,
    /// The certificate doesn't have the expected form.
    Malformed,
    /// The newest list has no active key with the certificate's key ID that may
    /// certify account keys, or there is no list.
    NoActiveKey,
    /// The signature isn't the one of the certifying key.
    BadSignature,
    /// The signed text doesn't have the expected form.
    BadDocument,
    /// The certificate is for another account or another key.
    Mismatch,
}

impl std::fmt::Display for UnprovenReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Missing => "the certificate is missing",
            Self::Malformed => "the certificate is malformed",
            Self::NoActiveKey => "no active key on the signing key list certifies it",
            Self::BadSignature => "the certificate's signature is wrong",
            Self::BadDocument => "the certificate's document is malformed",
            Self::Mismatch => "the certificate is for another account or key",
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Certificate {
    document: String,
    key_id: String,
    signature: String,
}

// Serialized in this order, which is the one of the canonical form.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document {
    account_id: String,
    format: String,
    key_id: String,
    public_key: String,
}

/// Whether `certificate` proves the account key of `reply` for the account that
/// the person signed in to.
fn check(
    reply: &ActiveEnrollment,
    certificate: Option<&Value>,
    account_id: &str,
    list: Option<&VerifiedKeyList>,
) -> Result<(), UnprovenReason> {
    let certificate = certificate.ok_or(UnprovenReason::Missing)?;
    let certificate =
        Certificate::deserialize(certificate).map_err(|_| UnprovenReason::Malformed)?;
    let signature = lower_hex(&certificate.signature).ok_or(UnprovenReason::Malformed)?;
    let key = list
        .and_then(|list| list.for_new(&Purpose::AccountKey, &certificate.key_id).ok())
        .ok_or(UnprovenReason::NoActiveKey)?;
    key.verify_strict(
        &signed_bytes(&certificate.document),
        &Signature::from_bytes(&signature),
    )
    .map_err(|_| UnprovenReason::BadSignature)?;
    let document = parse_document(&certificate.document).ok_or(UnprovenReason::BadDocument)?;
    let AccountSigningKeyPin {
        key_id,
        ed25519_pubkey_hex,
    } = &reply.account_signing_key;
    let proven = document.account_id == account_id
        && enrollment_account(&reply.device_token).is_ok_and(|account| account == account_id)
        && document.key_id == *key_id
        && document.public_key == *ed25519_pubkey_hex;
    proven.then_some(()).ok_or(UnprovenReason::Mismatch)
}

/// [`check`] with the stored list, and once more with the newest one if the
/// stored list has no active key for it. A list that doesn't follow the stored
/// one, such as an older one, is never used.
async fn prove(
    keys: &dyn SigningKeyList,
    reply: &ActiveEnrollment,
    certificate: Option<&Value>,
    account_id: &str,
) -> Result<(), UnprovenReason> {
    let stored = keys.stored().await;
    match check(reply, certificate, account_id, stored.as_ref()) {
        Err(UnprovenReason::NoActiveKey) => {}
        checked => return checked,
    }
    let newest = keys.refreshed().await.filter(|newest| {
        stored
            .as_ref()
            .is_none_or(|stored| check_successor(stored, newest).is_ok())
    });
    check(reply, certificate, account_id, newest.as_ref())
}

fn signed_bytes(document: &str) -> Vec<u8> {
    let mut bytes = FORMAT.as_bytes().to_vec();
    bytes.push(0);
    bytes.extend_from_slice(&Sha256::digest(document.as_bytes()));
    bytes
}

/// The four members, if the text is their canonical form (RFC 8785). For an
/// object of strings that is the compact one with sorted members, and serde_json
/// escapes only what RFC 8785 does.
fn parse_document(text: &str) -> Option<Document> {
    let value = fed_core::strict_json::parse(text.as_bytes()).ok()?;
    let document: Document = serde_json::from_value(value).ok()?;
    let canonical = serde_json::to_string(&document).ok()? == text;
    (canonical && document.format == FORMAT && lower_hex::<32>(&document.public_key).is_some())
        .then_some(document)
}

fn lower_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let mut bytes = [0; N];
    hex::decode_to_slice(text, &mut bytes).ok()?;
    (hex::encode(bytes) == text).then_some(bytes)
}

impl EnrollmentClient {
    /// Take the reply apart, but only once its account key is proven. Without a
    /// key list there is nothing to prove it with, and the reply goes on as it is.
    pub(super) async fn proven(
        &self,
        reply: CertifiedEnrollment,
        account_id: &str,
    ) -> Result<EnrollmentSuccess, EnrollmentError> {
        let (Some(keys), EnrollmentSuccess::Active(active)) = (&self.signing_keys, &reply.reply)
        else {
            return Ok(reply.reply);
        };
        let certificate = reply.certificate.as_ref();
        if let Err(reason) = prove(keys.as_ref(), active, certificate, account_id).await {
            tracing::warn!(%reason, "refused an enrollment whose account key isn't proven");
            return Err(EnrollmentError::AccountKeyUnproven(reason));
        }
        tracing::info!("the account's signing key is proven by CortexKit's certificate");
        Ok(reply.reply)
    }
}

#[cfg(test)]
#[path = "account_key_tests.rs"]
mod tests;

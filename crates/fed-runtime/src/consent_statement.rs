//! A device's signed answer to a settings-change card, and the checks
//! callosum runs on it before it tells the daemon a person approved.
//!
//! The daemon's `consent/v1` reply carries only `approved` or `declined`, so
//! callosum alone verifies the approval key of a paired production phone,
//! paired Desktop, or this computer's trusted local Desktop. Cingulate carries the
//! device's statement bytes and signature unchanged and checks neither.
//!
//! The statement is RFC 8785 (JCS) canonical JSON with exactly these members,
//! every value a JSON string:
//!
//! ```json
//! {"base_revision":"7","computer":"<64 hex>",
//!  "decision":"approved","device_fingerprint":"<32 hex>",
//!  "elicitation_id":"<card id>",
//!  "issued_at_ms":"1700000000000","pairing_id":"<incarnation>:<counter>",
//!  "plan_digest":"sha256:<64 hex>","round":"0","v":"ck-config-consent/v3"}
//! ```
//!
//! A local answer instead uses `ck-config-consent-local/v1` and replaces
//! `device_fingerprint` and `pairing_id` with `local_key_fingerprint`.
//! The key in the answering device's current pairing or local slot determines
//! the signature: DER ECDSA P-256 or, for Desktop, 256-byte RSA-2048 PKCS#1 v1.5.
//! Both sign those exact bytes with SHA-256.

use std::fmt;

use cortexkit_approval_statement::settings::{self, Asked, Refusal, Signer};
use fed_core::identity::PublicKey;

use crate::approval_public_key::{fingerprint, KeyKind};
pub use crate::approval_public_key::{key_fingerprint, uncompressed_p256_key, ApprovalKey};
pub use settings::PAIRED_VERSION as STATEMENT_VERSION;
pub use settings::{CLOCK_SKEW_MS, LOCAL_VERSION as LOCAL_STATEMENT_VERSION};

/// The exact signed approval and the digest of the registered key that verified it.
pub struct VerifiedProof {
    pub statement: Vec<u8>,
    pub signature: Vec<u8>,
    pub key_sha256: [u8; 32],
}

impl fmt::Debug for VerifiedProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedProof").finish_non_exhaustive()
    }
}

/// The card option a person picks to approve.
pub const APPROVE_OPTION: &str = "approve";

/// Answering route reported by Approvals on the requester record.
pub enum AnsweringSurface {
    Paired(String),
    LocalDesktop,
}

/// One verification step, in the order they run. The first that fails is
/// the reason an approval is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// Exactly the statement's members, all strings, canonical bytes, the
    /// right `v`, and canonical decimal `round` and `issued_at_ms`.
    Parse,
    /// `computer` is this computer's static key.
    Computer,
    /// `elicitation_id`, `plan_digest` and `base_revision` match the open card.
    Binding,
    /// The signed round equals the answered card's reopen count.
    Round,
    /// The answering route matches the statement, and a paired answer names
    /// a currently paired, verified phone or app and its current pairing.
    Device,
    /// The current paired or local approval key is missing or does not match.
    Key,
    /// The signature verifies under that key.
    Signature,
    /// `issued_at_ms` lies within the card's lifetime, with skew allowed.
    Time,
    /// The statement approves, and the person chose the approve option.
    Decision,
    /// The card has content that it can't explain, so nobody can approve it.
    DeclineOnly,
    Unreadable,
}

impl Check {
    /// The check's own name, used in logs and test vectors.
    pub fn name(self) -> &'static str {
        match self {
            Self::Parse => "parse",
            Self::Computer => "computer",
            Self::Binding => "binding",
            Self::Round => "round",
            Self::Device => "device",
            Self::Key => "key",
            Self::Signature => "signature",
            Self::Time => "time",
            Self::Decision => "decision",
            Self::DeclineOnly => "decline_only",
            Self::Unreadable => "unreadable",
        }
    }

    /// The code reported to Cingulate's `consent.report_unverified`, which
    /// accepts only `time`, `plan`, `decision`, `signature` and `key`.
    /// Malformed signed bytes count as a bad signature; a statement for
    /// another computer binds the wrong plan, as a mismatched binding does;
    /// an answer from the wrong route has no usable key.
    pub fn report_code(self) -> Option<&'static str> {
        Some(match self {
            Self::Parse | Self::Signature => "signature",
            Self::Computer | Self::Binding | Self::Round => "plan",
            Self::Device | Self::Key => "key",
            Self::Time => "time",
            Self::Decision | Self::DeclineOnly => "decision",
            Self::Unreadable => return None,
        })
    }
}

impl From<Refusal> for Check {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Computer => Self::Computer,
            Refusal::Plan => Self::Binding,
            Refusal::Round => Self::Round,
            Refusal::Key => Self::Key,
            Refusal::Signature => Self::Signature,
            Refusal::Time => Self::Time,
            Refusal::Declined => Self::Decision,
            Refusal::Form => Self::Parse,
            _ => Self::Parse,
        }
    }
}

/// What callosum filed on the card, which an approval must match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardBinding {
    /// The id returned by Cingulate when callosum filed this card.
    pub elicitation_id: String,
    /// Cingulate's reopen count, zero on the initial round.
    pub round: u64,
    pub plan_digest: String,
    /// Decimal string, as the statement carries it.
    pub base_revision: String,
    /// Unix milliseconds just before the card was filed.
    pub filed_at_ms: u64,
    /// `filed_at_ms` plus the card's lifetime.
    pub expires_at_ms: u64,
    /// The card has content that it can't explain, so no approval counts.
    pub decline_only: bool,
}

/// A paired approving device as the store currently records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentPhone {
    pub peer: PublicKey,
    pub pairing_id: String,
}

/// The pairing facts the checks read. Implementations read the store, so
/// callers run them off the async workers.
pub trait PhoneDirectory: Send + Sync {
    /// The peer whose fingerprint this is, when it is currently paired,
    /// verified, not tombstoned and of class `phone`.
    fn current_phone(
        &self,
        device_fingerprint: &str,
    ) -> Result<Option<CurrentPhone>, cortexkit_store::StoreError>;
    /// The peer whose fingerprint this is, when it is a current, verified app pairing.
    fn current_app(
        &self,
        _device_fingerprint: &str,
    ) -> Result<Option<CurrentPhone>, cortexkit_store::StoreError> {
        Ok(None)
    }
    /// The approval key registered for exactly this pairing of the peer.
    fn approval_key(
        &self,
        peer: PublicKey,
        pairing_id: &str,
    ) -> Result<Option<ApprovalKey>, cortexkit_store::StoreError>;
    /// The key registered in this computer's local Desktop slot.
    fn local_approval_key(&self) -> Result<Option<ApprovalKey>, cortexkit_store::StoreError> {
        Ok(None)
    }
    /// Whether any current key can answer, including the local slot only when
    /// the live Approvals registration supports local settings answers.
    fn any_current_key(&self, local_supported: bool) -> Result<bool, cortexkit_store::StoreError>;
}

fn unreadable(error: cortexkit_store::StoreError) -> Check {
    tracing::debug!(target: "consent", %error, "could not read a stored record that a settings approval needs");
    Check::Unreadable
}

/// Run every check in order on one answer. `computer_hex` is this computer's
/// static public key as 64 lowercase hex; `chosen_option` is the card option
/// the person picked. Returns the first check that failed.
/// A decision other than `approved` or `declined` fails the parse before the
/// binding and signature checks.
pub fn verify(
    statement: &[u8],
    signature: Option<&[u8]>,
    chosen_option: &str,
    answering: Option<AnsweringSurface>,
    computer_hex: &str,
    card: &CardBinding,
    directory: &dyn PhoneDirectory,
) -> Result<(), Check> {
    verify_with_proof(
        statement,
        signature,
        chosen_option,
        answering,
        computer_hex,
        card,
        directory,
    )
    .map(drop)
}

/// Run the same checks as [`verify`], returning proof only for a valid approval.
pub fn verify_with_proof(
    statement: &[u8],
    signature: Option<&[u8]>,
    chosen_option: &str,
    answering: Option<AnsweringSurface>,
    computer_hex: &str,
    card: &CardBinding,
    directory: &dyn PhoneDirectory,
) -> Result<VerifiedProof, Check> {
    let asked = Asked {
        computer: computer_hex,
        plan_digest: &card.plan_digest,
        base_revision: &card.base_revision,
        card: Some((&card.elicitation_id, card.round)),
        issued_ms: card.filed_at_ms..=card.expires_at_ms,
    };
    // Neither supported algorithm accepts an empty signature, so a missing
    // signature still fails after the statement and key checks.
    let signature = signature.unwrap_or_default();
    let mut key_sha256 = None;
    settings::verify_approval(statement, signature, &asked, |signer| {
        let key = match (signer, answering) {
            (
                Signer::Paired {
                    device_fingerprint,
                    pairing_id,
                },
                Some(AnsweringSurface::Paired(fingerprint)),
            ) if fingerprint == *device_fingerprint => {
                paired_key(directory, device_fingerprint, pairing_id)
            }
            (Signer::Local { .. }, Some(AnsweringSurface::LocalDesktop)) => {
                directory.local_approval_key().map_err(unreadable)
            }
            _ => Err(Check::Device),
        }?;
        key_sha256 = key.as_ref().map(|key| fingerprint(key.as_bytes()));
        Ok::<_, Check>(key)
    })?;
    if chosen_option != APPROVE_OPTION {
        return Err(Check::Decision);
    }
    if card.decline_only {
        return Err(Check::DeclineOnly);
    }
    Ok(VerifiedProof {
        statement: statement.to_vec(),
        signature: signature.to_vec(),
        key_sha256: key_sha256.ok_or(Check::Key)?,
    })
}

fn paired_key(
    directory: &dyn PhoneDirectory,
    fingerprint: &str,
    pairing_id: &str,
) -> Result<Option<ApprovalKey>, Check> {
    let (device, is_phone) =
        if let Some(phone) = directory.current_phone(fingerprint).map_err(unreadable)? {
            (phone, true)
        } else {
            (
                directory
                    .current_app(fingerprint)
                    .map_err(unreadable)?
                    .ok_or(Check::Device)?,
                false,
            )
        };
    if device.pairing_id != pairing_id {
        return Err(Check::Device);
    }
    let key = directory
        .approval_key(device.peer, &device.pairing_id)
        .map_err(unreadable)?;
    Ok(key.filter(|key| !is_phone || key.kind() == KeyKind::P256))
}

#[cfg(test)]
#[path = "consent_statement_tests.rs"]
mod tests;

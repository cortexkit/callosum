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

use std::collections::BTreeMap;

use fed_core::identity::PublicKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use crate::approval_public_key::{key_fingerprint, uncompressed_p256_key, ApprovalKey};

/// The statement's `v` member.
pub const STATEMENT_VERSION: &str = "ck-config-consent/v3";
pub const LOCAL_STATEMENT_VERSION: &str = "ck-config-consent-local/v1";

/// Clock skew allowed between the approving device and this computer on each side of the
/// card's lifetime.
pub const CLOCK_SKEW_MS: u64 = 30_000;

/// The card option a person picks to approve.
pub const APPROVE_OPTION: &str = "approve";

/// The statement, after the strict parse. Field order is irrelevant: the
/// canonical form sorts members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub v: String,
    pub computer: String,
    pub device_fingerprint: String,
    pub pairing_id: String,
    pub elicitation_id: String,
    pub round: String,
    pub plan_digest: String,
    pub base_revision: String,
    pub decision: String,
    pub issued_at_ms: String,
}

const COMMON_MEMBERS: [&str; 8] = [
    "v",
    "computer",
    "elicitation_id",
    "round",
    "plan_digest",
    "base_revision",
    "decision",
    "issued_at_ms",
];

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
pub fn verify(
    statement: &[u8],
    signature: Option<&[u8]>,
    chosen_option: &str,
    answering: Option<AnsweringSurface>,
    computer_hex: &str,
    card: &CardBinding,
    directory: &dyn PhoneDirectory,
) -> Result<(), Check> {
    let (parsed, issued_at_ms) = parse_members(statement).ok_or(Check::Parse)?;
    // The strict parser guarantees that the common members and the members
    // specific to the indicated version exist and are strings.
    let field = |name: &str| parsed[name].as_str();
    if field("computer") != computer_hex {
        return Err(Check::Computer);
    }
    if field("elicitation_id") != card.elicitation_id
        || field("plan_digest") != card.plan_digest
        || field("base_revision") != card.base_revision
    {
        return Err(Check::Binding);
    }
    if decimal_u64(field("round")) != Some(card.round) {
        return Err(Check::Round);
    }
    let key = match (field("v"), answering) {
        (STATEMENT_VERSION, Some(AnsweringSurface::Paired(fingerprint)))
            if fingerprint == field("device_fingerprint") =>
        {
            paired_key(directory, &fingerprint, field("pairing_id"))?
        }
        (LOCAL_STATEMENT_VERSION, Some(AnsweringSurface::LocalDesktop)) => directory
            .local_approval_key()
            .map_err(unreadable)?
            .filter(|key| key_fingerprint(key.as_bytes()) == field("local_key_fingerprint"))
            .ok_or(Check::Key)?,
        _ => return Err(Check::Device),
    };
    if !key.verify(statement, signature) {
        return Err(Check::Signature);
    }
    let earliest = card.filed_at_ms.saturating_sub(CLOCK_SKEW_MS);
    let latest = card.expires_at_ms.saturating_add(CLOCK_SKEW_MS);
    if !(earliest..=latest).contains(&issued_at_ms) {
        return Err(Check::Time);
    }
    if field("decision") != "approved" || chosen_option != APPROVE_OPTION {
        return Err(Check::Decision);
    }
    if card.decline_only {
        return Err(Check::DeclineOnly);
    }
    Ok(())
}

fn paired_key(
    directory: &dyn PhoneDirectory,
    fingerprint: &str,
    pairing_id: &str,
) -> Result<ApprovalKey, Check> {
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
    directory
        .approval_key(device.peer, &device.pairing_id)
        .map_err(unreadable)?
        .filter(|key| !is_phone || !key.is_rsa())
        .ok_or(Check::Key)
}

/// Parse a paired-device statement. The verifier also accepts the independently
/// bound local Desktop version.
pub fn parse(bytes: &[u8]) -> Option<(Statement, u64)> {
    let (members, issued_at_ms) = parse_members(bytes)?;
    let statement = serde_json::from_value(serde_json::to_value(members).ok()?).ok()?;
    Some((statement, issued_at_ms))
}

/// The strict parse: a JSON object with exactly the statement's members, each
/// a string, whose bytes are already its JCS canonical form. Re-serializing
/// the parsed members and comparing bytes also refuses duplicate members,
/// whitespace and any other encoding of the same values.
fn parse_members(bytes: &[u8]) -> Option<(BTreeMap<String, String>, u64)> {
    let members: BTreeMap<String, String> = serde_json::from_slice(bytes).ok()?;
    let identity: &[&str] = match members.get("v")?.as_str() {
        STATEMENT_VERSION => &["device_fingerprint", "pairing_id"],
        LOCAL_STATEMENT_VERSION => &["local_key_fingerprint"],
        _ => return None,
    };
    if members.len() != COMMON_MEMBERS.len() + identity.len()
        || !COMMON_MEMBERS
            .iter()
            .chain(identity)
            .all(|name| members.contains_key(*name))
        || !serde_jcs::to_vec(&members).is_ok_and(|canonical| canonical == bytes)
    {
        return None;
    }
    let issued_at_ms = decimal_u64(&members["issued_at_ms"])?;
    decimal_u64(&members["round"])?;
    Some((members, issued_at_ms))
}

pub(crate) fn string_members(bytes: &[u8], names: &[&str]) -> Option<BTreeMap<String, Value>> {
    let members: BTreeMap<String, Value> = serde_json::from_slice(bytes).ok()?;
    (members.len() == names.len()
        && names.iter().all(|name| members.contains_key(*name))
        && members.values().all(Value::is_string))
    .then_some(members)
}

pub(crate) fn is_canonical(bytes: &[u8], members: &BTreeMap<String, Value>) -> bool {
    serde_jcs::to_vec(members).is_ok_and(|canonical| canonical == bytes)
}

/// A canonical unsigned decimal: digits only, no leading zero except `0`
/// itself, within `u64`.
fn decimal_u64(text: &str) -> Option<u64> {
    if text.is_empty()
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse().ok()
}

#[cfg(test)]
#[path = "consent_statement_tests.rs"]
mod tests;

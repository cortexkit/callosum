//! The phone's signed answer to a settings-change card, and the checks
//! callosum runs on it before it tells the daemon a person approved.
//!
//! The daemon's `consent/v1` reply carries only `approved` or `declined`, so
//! callosum alone vouches that a paired production phone and a fresh user-presence
//! check (biometric or device passcode) stood behind an approval. Cingulate
//! carries the phone's statement bytes and signature unchanged and checks
//! neither; everything is checked here.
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
//! The signature is DER ECDSA P-256 with SHA-256 over those exact bytes, by
//! the consent key the phone registered for its current pairing.

use std::collections::BTreeMap;

use fed_core::identity::PublicKey;
use p256::ecdsa::signature::Verifier;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The statement's `v` member.
pub const STATEMENT_VERSION: &str = "ck-config-consent/v3";

/// Clock skew allowed between the phone and this computer on each side of the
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

const MEMBERS: [&str; 10] = [
    "v",
    "computer",
    "device_fingerprint",
    "pairing_id",
    "elicitation_id",
    "round",
    "plan_digest",
    "base_revision",
    "decision",
    "issued_at_ms",
];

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
    /// `device_fingerprint` is a currently paired, verified phone and
    /// `pairing_id` is its current pairing.
    Device,
    /// A consent key is registered for that phone's current pairing.
    Key,
    /// The signature verifies under that key.
    Signature,
    /// `issued_at_ms` lies within the card's lifetime, with skew allowed.
    Time,
    /// The statement approves, and the person chose the approve option.
    Decision,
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
        }
    }

    /// The code reported to Cingulate's `consent.report_unverified`, which
    /// accepts only `time`, `plan`, `decision`, `signature` and `key`.
    /// Malformed signed bytes count as a bad signature; a statement for
    /// another computer binds the wrong plan, as a mismatched binding does;
    /// a phone that isn't currently paired has no usable key.
    pub fn report_code(self) -> &'static str {
        match self {
            Self::Parse | Self::Signature => "signature",
            Self::Computer | Self::Binding | Self::Round => "plan",
            Self::Device | Self::Key => "key",
            Self::Time => "time",
            Self::Decision => "decision",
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
    fn current_phone(&self, device_fingerprint: &str) -> Option<CurrentPhone>;
    /// Presence can also use an app pairing, but settings cards keep using phones.
    fn current_app(&self, _device_fingerprint: &str) -> Option<CurrentPhone> {
        None
    }
    /// The consent key registered for exactly this pairing of the peer.
    fn consent_key(&self, peer: PublicKey, pairing_id: &str) -> Option<[u8; 65]>;
    /// Whether any currently paired phone has a key for its current pairing,
    /// that is, whether a card could be approved at all.
    fn any_current_key(&self) -> bool;
}

/// Run every check in order on one answer. `computer_hex` is this computer's
/// static public key as 64 lowercase hex; `chosen_option` is the card option
/// the person picked. Returns the first check that failed.
pub fn verify(
    statement: &[u8],
    signature: Option<&[u8]>,
    chosen_option: &str,
    computer_hex: &str,
    card: &CardBinding,
    directory: &dyn PhoneDirectory,
) -> Result<(), Check> {
    let (parsed, issued_at_ms) = parse(statement).ok_or(Check::Parse)?;
    if parsed.computer != computer_hex {
        return Err(Check::Computer);
    }
    if parsed.elicitation_id != card.elicitation_id
        || parsed.plan_digest != card.plan_digest
        || parsed.base_revision != card.base_revision
    {
        return Err(Check::Binding);
    }
    if decimal_u64(&parsed.round) != Some(card.round) {
        return Err(Check::Round);
    }
    let phone = directory
        .current_phone(&parsed.device_fingerprint)
        .filter(|phone| phone.pairing_id == parsed.pairing_id)
        .ok_or(Check::Device)?;
    let key = directory
        .consent_key(phone.peer, &phone.pairing_id)
        .ok_or(Check::Key)?;
    if !signature_verifies(&key, statement, signature) {
        return Err(Check::Signature);
    }
    let earliest = card.filed_at_ms.saturating_sub(CLOCK_SKEW_MS);
    let latest = card.expires_at_ms.saturating_add(CLOCK_SKEW_MS);
    if !(earliest..=latest).contains(&issued_at_ms) {
        return Err(Check::Time);
    }
    if parsed.decision != "approved" || chosen_option != APPROVE_OPTION {
        return Err(Check::Decision);
    }
    Ok(())
}

/// The strict parse: a JSON object with exactly the statement's members, each
/// a string, whose bytes are already its JCS canonical form. Re-serializing
/// the parsed members and comparing bytes also refuses duplicate members,
/// whitespace and any other encoding of the same values.
pub fn parse(bytes: &[u8]) -> Option<(Statement, u64)> {
    let members = string_members(bytes, &MEMBERS)?;
    if !is_canonical(bytes, &members) {
        return None;
    }
    let statement: Statement = serde_json::from_value(serde_json::to_value(members).ok()?).ok()?;
    if statement.v != STATEMENT_VERSION {
        return None;
    }
    let issued_at_ms = decimal_u64(&statement.issued_at_ms)?;
    decimal_u64(&statement.round)?;
    Some((statement, issued_at_ms))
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

/// DER ECDSA P-256 over the exact statement bytes (SHA-256 inside).
pub(crate) fn signature_verifies(
    key: &[u8; 65],
    statement: &[u8],
    signature: Option<&[u8]>,
) -> bool {
    let Some(signature) = signature else {
        return false;
    };
    let Ok(key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(key) else {
        return false;
    };
    let Ok(signature) = p256::ecdsa::Signature::from_der(signature) else {
        return false;
    };
    key.verify(statement, &signature).is_ok()
}

/// Whether `bytes` is a P-256 public key in uncompressed SEC1 form (65 bytes,
/// `0x04` prefix, on the curve). Phones register keys in this form, and the
/// key's fingerprint is the SHA-256 of exactly these bytes.
pub fn uncompressed_p256_key(bytes: &[u8]) -> Option<[u8; 65]> {
    let key = <[u8; 65]>::try_from(bytes).ok()?;
    if key[0] != 0x04 || p256::ecdsa::VerifyingKey::from_sec1_bytes(&key).is_err() {
        return None;
    }
    Some(key)
}

/// The registered key's fingerprint: SHA-256 of its SEC1 bytes, lowercase hex.
pub fn key_fingerprint(key: &[u8; 65]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(key))
}

#[cfg(test)]
#[path = "consent_statement_tests.rs"]
mod tests;

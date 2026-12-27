//! Verification of a device's signed answer to a single presence request.

pub(crate) use cortexkit_approval_statement::presence::Answer;
use cortexkit_approval_statement::presence::{self, Asked, Question, Refusal, Scope};

use crate::approval_public_key::ApprovalKey;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Check {
    Members,
    Value,
    Canonical,
    Signature,
}

impl Check {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Members => "members",
            Self::Value => "value",
            Self::Canonical => "canonical",
            Self::Signature => "signature",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    Device,
    AnyDevice,
    Review(ReviewScope),
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReviewScope {
    Any,
    Device,
}

pub(crate) struct Binding<'a> {
    pub purpose: Purpose,
    pub computer: &'a str,
    pub device_fingerprint: &'a str,
    pub expires_at_ms: u64,
    pub pairing_id: &'a str,
    pub request_id: &'a str,
    pub digest: &'a str,
}

impl<'a> Binding<'a> {
    pub(crate) fn asked(&self) -> Asked<'a> {
        let question = match self.purpose {
            Purpose::Device => Question::Device {
                summary_sha256: self.digest,
            },
            Purpose::AnyDevice => Question::AnyDevice {
                summary_sha256: self.digest,
            },
            Purpose::Review(scope) => Question::Review {
                scope: match scope {
                    ReviewScope::Any => Scope::Any,
                    ReviewScope::Device => Scope::Device,
                },
                review_digest: self.digest,
            },
        };
        Asked {
            question,
            computer: self.computer,
            device_fingerprint: self.device_fingerprint,
            expires_at_ms: self.expires_at_ms,
            pairing_id: self.pairing_id,
            request_id: self.request_id,
        }
    }
}

/// Verify a signed answer against the request; with no registered key it fails
/// with `Signature` before the statement checks because verification needs a key.
pub(crate) fn verify(
    bytes: &[u8],
    signature: Option<&[u8]>,
    key: Option<&ApprovalKey>,
    binding: &Binding<'_>,
) -> Result<Answer, Check> {
    let key = key.ok_or(Check::Signature)?;
    presence::verify(bytes, signature.unwrap_or_default(), key, &binding.asked()).map_err(
        |refusal| match refusal {
            Refusal::Members => Check::Members,
            Refusal::Value => Check::Value,
            Refusal::Canonical => Check::Canonical,
            Refusal::Signature => Check::Signature,
            _ => Check::Signature,
        },
    )
}

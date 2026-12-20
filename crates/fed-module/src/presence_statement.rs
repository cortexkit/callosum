//! Verification of a device's signed answer to a single presence request.

use crate::approval_public_key::ApprovalKey;
use crate::consent_statement::{is_canonical, string_members};

const MEMBERS: [&str; 8] = [
    "answer",
    "computer",
    "device_fingerprint",
    "expires_at_ms",
    "pairing_id",
    "request_id",
    "summary_sha256",
    "v",
];
const REVIEW_MEMBERS: [&str; 9] = [
    "answer",
    "computer",
    "device_fingerprint",
    "expires_at_ms",
    "pairing_id",
    "request_id",
    "review_digest",
    "scope",
    "v",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    Approve,
    Decline,
}

impl Answer {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "approve" => Some(Self::Approve),
            "decline" => Some(Self::Decline),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Decline => "decline",
        }
    }
}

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

impl ReviewScope {
    fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Device => "device",
        }
    }
}

impl Purpose {
    fn version(self) -> &'static str {
        match self {
            Self::Device => "cortexkit-operator-presence-v1",
            Self::AnyDevice => "cortexkit-operator-presence-any-v1",
            Self::Review(_) => "cortexkit-operator-presence-review-v1",
        }
    }

    fn members(self) -> &'static [&'static str] {
        match self {
            Self::Review(_) => &REVIEW_MEMBERS,
            _ => &MEMBERS,
        }
    }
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

impl Binding<'_> {
    fn entries<'b>(
        &'b self,
        answer: Answer,
        expires_at_ms: &'b str,
    ) -> impl Iterator<Item = (&'static str, &'b str)> {
        let version = self.purpose.version();
        let (scope_or_version, review_version) = match self.purpose {
            Purpose::Review(scope) => (scope.as_str(), version),
            _ => (version, ""),
        };
        self.purpose.members().iter().copied().zip([
            answer.as_str(),
            self.computer,
            self.device_fingerprint,
            expires_at_ms,
            self.pairing_id,
            self.request_id,
            self.digest,
            scope_or_version,
            review_version,
        ])
    }

    #[cfg(test)]
    pub(crate) fn canonical_statement(&self, answer: Answer) -> String {
        let expires_at_ms = self.expires_at_ms.to_string();
        let members: std::collections::BTreeMap<_, _> =
            self.entries(answer, &expires_at_ms).collect();
        String::from_utf8(serde_jcs::to_vec(&members).expect("serialize presence statement"))
            .expect("canonical JSON is UTF-8")
    }
}

pub(crate) fn verify(
    bytes: &[u8],
    signature: Option<&[u8]>,
    key: Option<&ApprovalKey>,
    binding: &Binding<'_>,
) -> Result<Answer, Check> {
    let members = string_members(bytes, binding.purpose.members()).ok_or(Check::Members)?;
    let answer = members["answer"]
        .as_str()
        .and_then(Answer::parse)
        .ok_or(Check::Value)?;
    let expires_at_ms = binding.expires_at_ms.to_string();
    if binding
        .entries(answer, &expires_at_ms)
        .any(|(name, value)| members[name].as_str() != Some(value))
    {
        return Err(Check::Value);
    }
    if !is_canonical(bytes, &members) {
        return Err(Check::Canonical);
    }
    if !key.is_some_and(|key| key.verify(bytes, signature)) {
        return Err(Check::Signature);
    }
    Ok(answer)
}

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
}

impl Purpose {
    fn version(self) -> &'static str {
        match self {
            Self::Device => "cortexkit-operator-presence-v1",
            Self::AnyDevice => "cortexkit-operator-presence-any-v1",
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
    pub summary_sha256: &'a str,
}

impl Binding<'_> {
    fn values<'b>(&'b self, answer: Answer, expires_at_ms: &'b str) -> [&'b str; MEMBERS.len()] {
        [
            answer.as_str(),
            self.computer,
            self.device_fingerprint,
            expires_at_ms,
            self.pairing_id,
            self.request_id,
            self.summary_sha256,
            self.purpose.version(),
        ]
    }

    #[cfg(test)]
    pub(crate) fn canonical_statement(&self, answer: Answer) -> String {
        let expires_at_ms = self.expires_at_ms.to_string();
        let members: std::collections::BTreeMap<_, _> = MEMBERS
            .into_iter()
            .zip(self.values(answer, &expires_at_ms))
            .collect();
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
    let members = string_members(bytes, &MEMBERS).ok_or(Check::Members)?;
    let answer = members["answer"]
        .as_str()
        .and_then(Answer::parse)
        .ok_or(Check::Value)?;
    let expires_at_ms = binding.expires_at_ms.to_string();
    if MEMBERS
        .into_iter()
        .zip(binding.values(answer, &expires_at_ms))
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

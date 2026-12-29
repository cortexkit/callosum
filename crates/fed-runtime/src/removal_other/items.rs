use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ItemKind {
    Hand,
    Url,
    Code,
    Proof,
    Body,
}

impl ItemKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Hand => "hand",
            Self::Url => "url",
            Self::Code => "code",
            Self::Proof => "proof",
            Self::Body => "body",
        }
    }
}

pub(crate) fn valid_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn item_name(id: &str, attempt: &str, kind: ItemKind) -> String {
    let name = format!("rm-other.{id}.{attempt}.{}", kind.as_str());
    debug_assert!(matches!(parse_item_name(&name), Some((_, _, parsed)) if parsed == kind));
    name
}

pub(crate) fn parse_item_name(name: &str) -> Option<(&str, &str, ItemKind)> {
    let mut parts = name.strip_prefix("rm-other.")?.split('.');
    let id = parts.next()?;
    let attempt = parts.next()?;
    if !valid_hex(id, 32) || !valid_hex(attempt, 16) {
        return None;
    }
    let kind = match parts.next()? {
        "hand" => ItemKind::Hand,
        "url" => ItemKind::Url,
        "code" => ItemKind::Code,
        "proof" => ItemKind::Proof,
        "body" => ItemKind::Body,
        _ => return None,
    };
    parts.next().is_none().then_some((id, attempt, kind))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HandItem {
    #[serde(deserialize_with = "version_one")]
    pub v: u8,
    pub port: u16,
    pub handoff_secret: String,
    pub ed25519_seed: [u8; 32],
}

/// Erased when the callback wait ends. The completion code item also saves
/// `flow_id`, allowing recovery after the URL is erased.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UrlItem {
    #[serde(deserialize_with = "version_one")]
    pub v: u8,
    pub flow_id: String,
    pub approval_url: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CodeItem {
    #[serde(deserialize_with = "version_one")]
    pub v: u8,
    pub flow_id: String,
    pub code: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProofItem {
    #[serde(deserialize_with = "version_one")]
    pub v: u8,
    pub attestation: String,
}

fn version_one<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u8, D::Error> {
    match u8::deserialize(deserializer)? {
        1 => Ok(1),
        _ => Err(serde::de::Error::custom("unsupported vault item version")),
    }
}

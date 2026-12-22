//! Google's list of attestation certificates that no longer count, published at
//! `https://android.googleapis.com/attestation/status`.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;

/// The list has about 190 KB at the end of 2026.
pub(crate) const MAX_STATUS_LIST_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StatusListError {
    TooLarge,
    /// Not JSON, a needed member is missing or has another type, or a serial
    /// number isn't hexadecimal.
    Malformed,
}

impl std::fmt::Display for StatusListError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for StatusListError {}

#[derive(Deserialize)]
struct File {
    entries: HashMap<String, Entry>,
}

#[derive(Deserialize)]
struct Entry {
    /// Read only to insist on its type: every listed certificate is refused,
    /// whatever its status says, so a status added later is covered too.
    #[serde(rename = "status")]
    _status: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct StatusList {
    serials: HashSet<String>,
}

impl StatusList {
    pub(crate) fn parse(json: &[u8]) -> Result<Self, StatusListError> {
        if json.len() > MAX_STATUS_LIST_BYTES {
            return Err(StatusListError::TooLarge);
        }
        let file: File = serde_json::from_slice(json).map_err(|_| StatusListError::Malformed)?;
        let serials = file
            .entries
            .into_keys()
            .map(|serial| list_form(&serial).ok_or(StatusListError::Malformed))
            .collect::<Result<_, _>>()?;
        Ok(Self { serials })
    }

    /// Whether a certificate with this serial number, in the form of
    /// [`super::VerifiedKey::serials`], is on the list.
    pub(crate) fn contains(&self, serial: &str) -> bool {
        self.serials.contains(serial)
    }
}

/// A serial number in lower-case hexadecimal without leading zeros. More than
/// half of Google's entries consist of decimal digits only. They are
/// hexadecimal all the same, so nothing is ever converted from decimal: the
/// factory certificates of real phones have such serial numbers (the recorded
/// Pixel 2, Pixel 3 and Xperia chains, for example). An entry that couldn't
/// match any certificate makes the whole list unusable, because skipping it
/// would accept a certificate that Google meant to refuse.
fn list_form(serial: &str) -> Option<String> {
    if serial.is_empty() || !serial.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let digits = serial.trim_start_matches('0');
    Some(if digits.is_empty() { "0" } else { digits }.to_ascii_lowercase())
}

/// The list form of an X.509 serial number, given as its bytes without a sign
/// byte.
pub(super) fn serial_from_bytes(magnitude: &[u8]) -> Option<String> {
    list_form(&hex::encode(magnitude))
}

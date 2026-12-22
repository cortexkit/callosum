//! The phone's strict reading of the one frame that ends a pairing by QR code.

use serde_json::Value;

/// The three allowed headers have less than 64 bytes. This leaves room for JSON
/// whitespace, and a longer header is refused before it is stored.
const MAX_HEADER: usize = 1024;

/// How the computer ended a pairing by QR code (fed-wire §3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingVerdict {
    /// The phone is durably paired on the computer.
    Granted,
    /// The operator declined, or typed other words.
    Declined,
    /// Nobody decided in time, or a newer code replaced this one.
    Expired,
}

/// The computer sent something other than one of the three allowed frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerdictViolation;

impl std::fmt::Display for VerdictViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unexpected frame on a pairing session")
    }
}

impl std::error::Error for VerdictViolation {}

/// Collects decrypted bytes until they hold the computer's only frame. Any
/// other frame, member, code, body or trailing byte is a violation, after which
/// the phone closes without pinning.
#[derive(Default)]
pub struct VerdictReader {
    bytes: Vec<u8>,
}

impl VerdictReader {
    /// Add decrypted bytes. After a verdict or an error the reader is finished.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Option<PairingVerdict>, VerdictViolation> {
        self.bytes.extend_from_slice(bytes);
        let Some(header_len) = read_len(&self.bytes, 0) else {
            return Ok(None);
        };
        if header_len > MAX_HEADER {
            return Err(VerdictViolation);
        }
        let Some(body_len) = read_len(&self.bytes, 4 + header_len) else {
            return Ok(None);
        };
        if body_len != 0 || self.bytes.len() != 8 + header_len {
            return Err(VerdictViolation);
        }
        parse(&self.bytes[4..4 + header_len])
            .map(Some)
            .ok_or(VerdictViolation)
    }
}

fn read_len(bytes: &[u8], at: usize) -> Option<usize> {
    let field = bytes.get(at..at + 4)?;
    Some(u32::from_le_bytes(field.try_into().ok()?) as usize)
}

fn parse(header: &[u8]) -> Option<PairingVerdict> {
    let Value::Object(members) = crate::strict_json::parse(header).ok()? else {
        return None;
    };
    if members.len() != 2 {
        return None;
    }
    let text = |name: &str| members.get(name).and_then(Value::as_str);
    match (text("type")?, text("outcome"), text("code")) {
        ("pairing_result", Some("granted"), None) => Some(PairingVerdict::Granted),
        ("bye", None, Some("fed_pairing_declined")) => Some(PairingVerdict::Declined),
        ("bye", None, Some("fed_pairing_expired")) => Some(PairingVerdict::Expired),
        _ => None,
    }
}

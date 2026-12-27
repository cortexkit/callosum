use std::{fmt, net::SocketAddrV4};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

use crate::identity::PublicKey;

pub const QR_PREFIX: &str = "ckpair:1/";
pub const MAX_SCAN_CHARACTERS: usize = 221;
pub const MAX_PAYLOAD_BYTES: usize = 159;
const MAX_NAME_BYTES: usize = 64;
const MIN_NAME_BYTES: usize = 0;
const MAX_HINTS: usize = 4;

/// A scan's dial-only hints and label are not authenticated account metadata.
/// Deliberately has no Debug implementation: the secret must not enter logs.
#[derive(Clone, PartialEq, Eq)]
pub struct QrPayload {
    pub computer_key: PublicKey,
    pub secret: [u8; 32],
    pub expiry_unix: u32,
    pub name: String,
    pub hints: Vec<SocketAddrV4>,
}

macro_rules! qr_errors {
    ($($variant:ident => $label:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum QrError { $($variant),+ }
        impl QrError {
            /// Stable refusal labels shared with the independent QR corpus.
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $label),+ }
            }
        }
    };
}

qr_errors! {
    ScanTooLong => "scan_too_long",
    WrongPrefix => "wrong_prefix",
    BadBase64url => "bad_base64url",
    Oversize => "oversize",
    TruncatedVersion => "truncated_version",
    BadVersion => "bad_version",
    TruncatedKey => "truncated_key",
    SmallOrderKey => "small_order_key",
    TruncatedSecret => "truncated_secret",
    TruncatedExpiry => "truncated_expiry",
    PastExpiry => "past_expiry",
    TruncatedNameLength => "truncated_name_length",
    NameTooLong => "name_too_long",
    TruncatedName => "truncated_name",
    InvalidUtf8 => "invalid_utf8",
    TruncatedHintCount => "truncated_hint_count",
    TooManyHints => "too_many_hints",
    TruncatedHint => "truncated_hint",
    PortZero => "port_zero",
    LoopbackAddress => "loopback_address",
    BroadcastAddress => "broadcast_address",
    MulticastAddress => "multicast_address",
    UnspecifiedAddress => "unspecified_address",
    TrailingBytes => "trailing_bytes",
}

impl fmt::Display for QrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl std::error::Error for QrError {}

impl QrPayload {
    /// Check the scan cap before even examining the prefix or decoding base64.
    /// `now_unix` is supplied by the caller so expiry checks are deterministic.
    pub fn parse(scan: &str, now_unix: u64) -> Result<Self, QrError> {
        if scan_exceeds_cap(scan.chars()) {
            return Err(QrError::ScanTooLong);
        }
        let encoded = scan.strip_prefix(QR_PREFIX).ok_or(QrError::WrongPrefix)?;
        if encoded.is_empty() {
            return Err(QrError::BadBase64url);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| QrError::BadBase64url)?;
        // Reject alternate spellings, including padding and nonzero unused bits.
        if URL_SAFE_NO_PAD.encode(&bytes) != encoded {
            return Err(QrError::BadBase64url);
        }
        Self::decode(&bytes, now_unix)
    }

    /// Decode the binary layer; scanner callers must use `parse` for its text cap.
    pub fn decode(mut bytes: &[u8], now_unix: u64) -> Result<Self, QrError> {
        if bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(QrError::Oversize);
        }
        if take::<1>(&mut bytes, QrError::TruncatedVersion)? != [1] {
            return Err(QrError::BadVersion);
        }
        // A small-order key is not a key anyone holds: every honest
        // Diffie-Hellman against it is all zero, so it can never name a real
        // computer and a scan carrying one is refused outright.
        let computer_key = PublicKey::try_from_bytes(take(&mut bytes, QrError::TruncatedKey)?)
            .map_err(|_| QrError::SmallOrderKey)?;
        let secret = take(&mut bytes, QrError::TruncatedSecret)?;
        let expiry_unix = u32::from_be_bytes(take(&mut bytes, QrError::TruncatedExpiry)?);
        if u64::from(expiry_unix) <= now_unix {
            return Err(QrError::PastExpiry);
        }
        let name_len = take::<1>(&mut bytes, QrError::TruncatedNameLength)?[0] as usize;
        if !(MIN_NAME_BYTES..=MAX_NAME_BYTES).contains(&name_len) {
            return Err(QrError::NameTooLong);
        }
        let name_bytes = take_slice(&mut bytes, name_len, QrError::TruncatedName)?;
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| QrError::InvalidUtf8)?
            .to_owned();
        let count = take::<1>(&mut bytes, QrError::TruncatedHintCount)?[0] as usize;
        if count > MAX_HINTS {
            return Err(QrError::TooManyHints);
        }
        let mut hints = Vec::with_capacity(count);
        for _ in 0..count {
            let ip = take::<4>(&mut bytes, QrError::TruncatedHint)?.into();
            let port = decode_port(take(&mut bytes, QrError::TruncatedHint)?);
            let hint = SocketAddrV4::new(ip, port);
            validate_hint(&hint)?;
            hints.push(hint);
        }
        if !bytes.is_empty() {
            return Err(QrError::TrailingBytes);
        }
        Ok(Self {
            computer_key,
            secret,
            expiry_unix,
            name,
            hints,
        })
    }

    /// Encode only representable v1 fields. Expiry is checked when scanning, not
    /// when rendering a window whose lifetime is owned by the caller.
    pub fn encode(&self) -> Result<String, QrError> {
        if !(MIN_NAME_BYTES..=MAX_NAME_BYTES).contains(&self.name.len()) {
            return Err(QrError::NameTooLong);
        }
        if self.hints.len() > MAX_HINTS {
            return Err(QrError::TooManyHints);
        }
        let mut bytes = Vec::with_capacity(MAX_PAYLOAD_BYTES);
        bytes.push(1);
        bytes.extend_from_slice(self.computer_key.as_bytes());
        bytes.extend_from_slice(&self.secret);
        bytes.extend_from_slice(&self.expiry_unix.to_be_bytes());
        bytes.push(self.name.len() as u8);
        bytes.extend_from_slice(self.name.as_bytes());
        write_hint_count(&mut bytes, self.hints.len());
        for hint in &self.hints {
            validate_hint(hint)?;
            bytes.extend_from_slice(&hint.ip().octets());
            bytes.extend_from_slice(&encode_port(hint.port()));
        }
        Ok(format!("{QR_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes)))
    }

    /// Return plain display text; see [`display_safe`]. Keep the original
    /// UTF-8 label intact for byte-for-byte re-encoding.
    pub fn display_name(&self) -> String {
        display_safe(&self.name)
    }
}

fn scan_exceeds_cap(mut chars: impl Iterator<Item = char>) -> bool {
    chars.nth(MAX_SCAN_CHARACTERS).is_some()
}

/// Strip characters that can disguise a device or computer name on screen.
/// Without this, "iPhone" and "iPh\u{200B}one" would look identical in a
/// pairing prompt. `hides_or_disguises_text` below has the exact set.
pub fn display_safe(label: &str) -> String {
    label
        .chars()
        .filter(|&c| !hides_or_disguises_text(c))
        .collect()
}

/// Show the characters that [`display_safe`] strips as `\u{202e}` instead, for text
/// whose exact value matters. Different texts stay different: a `\u{` that stands in
/// the text itself becomes `\u{5c}u{`.
pub fn display_escaped(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for (at, c) in text.char_indices() {
        if hides_or_disguises_text(c) || text[at..].starts_with("\\u{") {
            shown.extend(c.escape_unicode());
        } else {
            shown.push(c);
        }
    }
    shown
}

/// True for a character that renders as nothing, or as blank space that is not
/// a real space, or that reorders, joins or restyles the text around it.
///
/// The set is Unicode's own: every control (Cc), format (Cf), line separator
/// (Zl) and paragraph separator (Zp) character, and every
/// `Default_Ignorable_Code_Point` (which adds, among others, the combining
/// grapheme joiner U+034F, the Hangul fillers and variation selectors). The
/// tables are from Unicode 16.0, written out because the standard library has
/// no general-category or derived-property lookup. U+2800 BRAILLE PATTERN
/// BLANK is in neither set but draws as an empty cell, so it is added too.
fn hides_or_disguises_text(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            // General category Cf.
            '\u{00ad}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061c}'
                | '\u{06dd}'
                | '\u{070f}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08e2}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0001}'
                | '\u{e0020}'..='\u{e007f}'
                // General categories Zl and Zp.
                | '\u{2028}'
                | '\u{2029}'
                // Default_Ignorable_Code_Point, where not already above.
                | '\u{034f}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{2065}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fff8}'
                | '\u{e0000}'..='\u{e0fff}'
                // Draws as an empty cell.
                | '\u{2800}'
        )
}

#[cfg(test)]
mod key_and_label_tests;

// Network byte order is part of the QR contract, not the host's endianness.
fn decode_port(bytes: [u8; 2]) -> u16 {
    u16::from_be_bytes(bytes)
}
fn encode_port(port: u16) -> [u8; 2] {
    port.to_be_bytes()
}
// Even an empty hint list has a count byte; it cannot be omitted.
fn write_hint_count(bytes: &mut Vec<u8>, count: usize) {
    bytes.push(count as u8);
}

fn validate_hint(hint: &SocketAddrV4) -> Result<(), QrError> {
    let ip = hint.ip();
    if hint.port() == 0 {
        return Err(QrError::PortZero);
    }
    if ip.is_loopback() {
        return Err(QrError::LoopbackAddress);
    }
    if ip.is_broadcast() {
        return Err(QrError::BroadcastAddress);
    }
    if ip.is_multicast() {
        return Err(QrError::MulticastAddress);
    }
    if ip.is_unspecified() {
        return Err(QrError::UnspecifiedAddress);
    }
    Ok(())
}

fn take_slice<'a>(bytes: &mut &'a [u8], n: usize, error: QrError) -> Result<&'a [u8], QrError> {
    if bytes.len() < n {
        return Err(error);
    }
    let (head, tail) = bytes.split_at(n);
    *bytes = tail;
    Ok(head)
}
fn take<const N: usize>(bytes: &mut &[u8], error: QrError) -> Result<[u8; N], QrError> {
    Ok(take_slice(bytes, N, error)?
        .try_into()
        .expect("fixed-size slice"))
}

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::Error;

const LINK: &str = "https://cortexkit.io/add#";

/// A show-once request code in both forms. Clear it from the screen as soon
/// as the request's first answer arrives. Never send it to the service.
pub struct Code {
    /// The finder and eight secret digits, grouped in fours for the person.
    pub typed: CodeText,
    /// The exact link to encode as the QR code on the new computer's screen.
    pub scan: CodeText,
}

/// Secret screen text. It does not implement `Debug` or `Display`, and wipes
/// its allocation when dropped. Avoid making copies that outlive the request.
pub struct CodeText(Zeroizing<String>);

impl CodeText {
    /// Borrow the text just long enough to show it or make the QR code.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// How the person provided the code. This chooses the corresponding share.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CodeKind {
    /// Twelve typed digits: four for the finder, then eight secret digits.
    Digits,
    /// An exact QR link containing the finder and a separate 32-byte secret.
    Qr,
}

impl CodeKind {
    pub(crate) fn label(self) -> &'static [u8] {
        match self {
            Self::Digits => b"digits",
            Self::Qr => b"qr",
        }
    }
}

pub(crate) enum Secret {
    Digits(Zeroizing<[u8; 8]>),
    Qr(Zeroizing<[u8; 32]>),
}

impl Secret {
    pub(crate) fn kind(&self) -> CodeKind {
        match self {
            Self::Digits(_) => CodeKind::Digits,
            Self::Qr(_) => CodeKind::Qr,
        }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Self::Digits(digits) => &digits[..],
            Self::Qr(qr) => &qr[..],
        }
    }
}

/// A code provided by the person. Read its finder to look up the request, then
/// spend it once with [`crate::Approver::begin`].
pub struct Entered {
    finder: String,
    pub(crate) secret: Secret,
}

impl Entered {
    /// Read typed input. Drops ASCII spaces and hyphens; the rest must be
    /// exactly twelve ASCII digits. The first four are the finder.
    pub fn typed(text: &str) -> Result<Self, Error> {
        let mut cleaned = Zeroizing::new([0; 12]);
        let mut count = 0;
        for b in text.bytes().filter(|b| !matches!(b, b' ' | b'-')) {
            if count == cleaned.len() || !b.is_ascii_digit() {
                return Err(Error::NotAllowed);
            }
            cleaned[count] = b;
            count += 1;
        }
        if count != cleaned.len() {
            return Err(Error::NotAllowed);
        }
        let mut secret = Zeroizing::new([0; 8]);
        secret.copy_from_slice(&cleaned[4..]);
        Ok(Self {
            finder: std::str::from_utf8(&cleaned[..4])
                .expect("ASCII finder")
                .into(),
            secret: Secret::Digits(secret),
        })
    }

    /// Read exactly the QR link seen by your own camera. If an external link
    /// opens the app, ignore its fragment and open the camera instead.
    pub fn scanned(text: &str) -> Result<Self, Error> {
        let (finder, part) = text
            .strip_prefix(LINK)
            .and_then(|text| text.split_once('.'))
            .ok_or(Error::NotAllowed)?;
        if !is_finder(finder) || part.len() != 43 {
            return Err(Error::NotAllowed);
        }
        let mut secret = Zeroizing::new([0; 32]);
        let len = URL_SAFE_NO_PAD
            .decode_slice(part, &mut *secret)
            .map_err(|_| Error::NotAllowed)?;
        if len != secret.len() {
            return Err(Error::NotAllowed);
        }
        Ok(Self {
            finder: finder.into(),
            secret: Secret::Qr(secret),
        })
    }

    /// The four ASCII digits to send to the service to look up this request.
    pub fn finder(&self) -> &str {
        &self.finder
    }

    /// Whether this was typed or read from a QR code.
    pub fn kind(&self) -> CodeKind {
        self.secret.kind()
    }
}

fn is_finder(text: &str) -> bool {
    text.len() == 4 && text.bytes().all(|b| b.is_ascii_digit())
}

pub(crate) fn make(finder: &str, digits: &[u8; 8], qr: &[u8; 32]) -> Result<Code, Error> {
    if !is_finder(finder) {
        return Err(Error::NotAllowed);
    }
    let digits = std::str::from_utf8(digits).expect("ASCII digits");
    let mut typed = Zeroizing::new(String::with_capacity(14));
    typed.push_str(finder);
    typed.push(' ');
    typed.push_str(&digits[..4]);
    typed.push(' ');
    typed.push_str(&digits[4..]);
    let mut scan = Zeroizing::new(String::with_capacity(LINK.len() + 4 + 1 + 43));
    scan.push_str(LINK);
    scan.push_str(finder);
    scan.push('.');
    URL_SAFE_NO_PAD.encode_string(qr, &mut scan);
    Ok(Code {
        typed: CodeText(typed),
        scan: CodeText(scan),
    })
}

pub(crate) fn random_digits(rng: &mut (impl RngCore + CryptoRng)) -> Zeroizing<[u8; 8]> {
    const MODULUS: u32 = 100_000_000;
    const LIMIT: u32 = u32::MAX - u32::MAX % MODULUS;
    let mut n = Zeroizing::new(rng.next_u32());
    while *n >= LIMIT {
        *n = rng.next_u32();
    }
    let mut digits = Zeroizing::new([b'0'; 8]);
    for digit in digits.iter_mut().rev() {
        *digit += (*n % 10) as u8;
        *n /= 10;
    }
    digits
}

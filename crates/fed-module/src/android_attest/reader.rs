//! A small strict DER reader for the parts of a certificate chain that the
//! `der` crate can't read: Android's key description uses tag numbers above 30,
//! which that crate refuses.

/// The first byte of an element for the universal types read here.
pub(super) const BOOLEAN: u8 = 0x01;
pub(super) const INTEGER: u8 = 0x02;
pub(super) const OCTET_STRING: u8 = 0x04;
pub(super) const NULL: u8 = 0x05;
pub(super) const ENUMERATED: u8 = 0x0a;
pub(super) const SEQUENCE: u8 = 0x30;
pub(super) const SET: u8 = 0x31;

/// Class and form of an explicitly tagged, context-specific element.
const CONTEXT_CONSTRUCTED: u8 = 0xa0;
const TAG_NUMBER_MASK: u8 = 0x1f;

/// The bytes aren't the expected DER. It says nothing about their contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Malformed;

#[derive(Debug, Clone, Copy)]
pub(super) struct Element<'a> {
    first: u8,
    number: u32,
    pub(super) content: &'a [u8],
    /// Tag, length and content together.
    pub(super) encoded: &'a [u8],
}

impl<'a> Element<'a> {
    /// The content, if this element has the given universal type.
    pub(super) fn expect(&self, universal: u8) -> Result<&'a [u8], Malformed> {
        if self.first == universal {
            Ok(self.content)
        } else {
            Err(Malformed)
        }
    }

    /// The tag number and the one element inside an explicit context tag.
    pub(super) fn explicit(&self) -> Result<(u32, Element<'a>), Malformed> {
        if self.first & !TAG_NUMBER_MASK != CONTEXT_CONSTRUCTED {
            return Err(Malformed);
        }
        let mut inner = Reader::new(self.content);
        let element = inner.element()?;
        inner.finish()?;
        Ok((self.number, element))
    }

    pub(super) fn is_context(&self, number: u32) -> bool {
        self.first & !TAG_NUMBER_MASK == CONTEXT_CONSTRUCTED && self.number == number
    }

    pub(super) fn unsigned(&self) -> Result<u64, Malformed> {
        unsigned(self.expect(INTEGER)?)
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// The contents of one element that fills all of `bytes`.
    pub(super) fn only(bytes: &'a [u8], universal: u8) -> Result<Self, Malformed> {
        let mut reader = Self::new(bytes);
        let content = reader.take(universal)?;
        reader.finish()?;
        Ok(Self::new(content))
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub(super) fn finish(&self) -> Result<(), Malformed> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Malformed)
        }
    }

    pub(super) fn take(&mut self, universal: u8) -> Result<&'a [u8], Malformed> {
        self.element()?.expect(universal)
    }

    pub(super) fn element(&mut self) -> Result<Element<'a>, Malformed> {
        let start = self.rest;
        let first = self.byte()?;
        let number = if first & TAG_NUMBER_MASK == TAG_NUMBER_MASK {
            self.long_tag_number()?
        } else {
            u32::from(first & TAG_NUMBER_MASK)
        };
        let length = self.length()?;
        let content = self.rest.get(..length).ok_or(Malformed)?;
        self.rest = &self.rest[length..];
        Ok(Element {
            first,
            number,
            content,
            encoded: &start[..start.len() - self.rest.len()],
        })
    }

    fn byte(&mut self) -> Result<u8, Malformed> {
        let (&first, rest) = self.rest.split_first().ok_or(Malformed)?;
        self.rest = rest;
        Ok(first)
    }

    /// A tag number above 30: seven bits per byte, most significant first, in
    /// the fewest bytes.
    fn long_tag_number(&mut self) -> Result<u32, Malformed> {
        let mut number = 0_u32;
        loop {
            let byte = self.byte()?;
            if number == 0 && byte == 0x80 {
                return Err(Malformed);
            }
            number = number.checked_mul(1 << 7).ok_or(Malformed)? | u32::from(byte & 0x7f);
            if byte & 0x80 == 0 {
                break;
            }
        }
        if number < u32::from(TAG_NUMBER_MASK) {
            return Err(Malformed);
        }
        Ok(number)
    }

    /// A definite length in the fewest bytes.
    fn length(&mut self) -> Result<usize, Malformed> {
        let first = self.byte()?;
        if first < 0x80 {
            return Ok(usize::from(first));
        }
        let count = usize::from(first & 0x7f);
        if !(1..=4).contains(&count) {
            return Err(Malformed);
        }
        let mut length = 0_u32;
        for index in 0..count {
            let byte = self.byte()?;
            if index == 0 && byte == 0 {
                return Err(Malformed);
            }
            length = length << 8 | u32::from(byte);
        }
        if length < 0x80 {
            return Err(Malformed);
        }
        usize::try_from(length).map_err(|_| Malformed)
    }
}

/// The content of an INTEGER or ENUMERATED that isn't negative, written in the
/// fewest bytes and without its sign byte.
pub(super) fn magnitude(content: &[u8]) -> Result<&[u8], Malformed> {
    match content {
        [] => Err(Malformed),
        [0] => Ok(content),
        [0, next, ..] if next & 0x80 == 0 => Err(Malformed),
        [0, rest @ ..] => Ok(rest),
        [first, ..] if first & 0x80 != 0 => Err(Malformed),
        _ => Ok(content),
    }
}

/// A number that doesn't fit is refused, never cut to size.
pub(super) fn unsigned(content: &[u8]) -> Result<u64, Malformed> {
    let bytes = magnitude(content)?;
    if bytes.len() > 8 {
        return Err(Malformed);
    }
    Ok(bytes
        .iter()
        .fold(0, |value, byte| value << 8 | u64::from(*byte)))
}

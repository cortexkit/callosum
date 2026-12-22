//! Android's key description, the certificate extension in which the phone's
//! secure hardware says what it knows about a key.
//!
//! The hardware signs these bytes, so nobody can choose how they're written.
//! Three deviations from DER are accepted and reported in `written_loosely`:
//! tags out of order, sets out of order, and a true BOOLEAN that isn't 0xff.
//! Google's own verifier accepts them by default, each has exactly one meaning,
//! and refusing them would lock out genuine phones. Everything that could be
//! read in two ways is refused: a repeated tag or set member, a number that
//! doesn't fit, trailing bytes.

use super::reader::{
    unsigned, Element, Malformed, Reader, BOOLEAN, ENUMERATED, NULL, OCTET_STRING, SEQUENCE, SET,
};

/// Tag numbers in Android's `AuthorizationList`.
pub(super) mod tag {
    pub(crate) const PURPOSE: u32 = 1;
    pub(crate) const ALGORITHM: u32 = 2;
    pub(crate) const DIGEST: u32 = 5;
    pub(crate) const EC_CURVE: u32 = 10;
    pub(crate) const NO_AUTH_REQUIRED: u32 = 503;
    pub(crate) const USER_AUTH_TYPE: u32 = 504;
    pub(crate) const AUTH_TIMEOUT: u32 = 505;
    pub(crate) const ORIGIN: u32 = 702;
    pub(crate) const ROOT_OF_TRUST: u32 = 704;
    pub(crate) const OS_VERSION: u32 = 705;
    pub(crate) const OS_PATCH_LEVEL: u32 = 706;
    pub(crate) const ATTESTATION_APPLICATION_ID: u32 = 709;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecurityLevel {
    Software,
    TrustedEnvironment,
    StrongBox,
}

impl SecurityLevel {
    fn read(reader: &mut Reader<'_>) -> Result<Self, Malformed> {
        match unsigned(reader.take(ENUMERATED)?)? {
            0 => Ok(Self::Software),
            1 => Ok(Self::TrustedEnvironment),
            2 => Ok(Self::StrongBox),
            _ => Err(Malformed),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BootState {
    Verified,
    SelfSigned,
    Unverified,
    Failed,
}

#[derive(Debug)]
pub(super) struct KeyDescription<'a> {
    pub(super) attestation_version: u32,
    pub(super) attestation_level: SecurityLevel,
    pub(super) keymint_version: u32,
    pub(super) keymint_level: SecurityLevel,
    pub(super) challenge: &'a [u8],
    pub(super) unique_id: &'a [u8],
    pub(super) software: AuthorizationList<'a>,
    pub(super) hardware: AuthorizationList<'a>,
}

impl<'a> KeyDescription<'a> {
    pub(super) fn parse(extension: &'a [u8]) -> Result<Self, Malformed> {
        let mut fields = Reader::only(extension, SEQUENCE)?;
        let version = |element: Element<'_>| {
            element
                .unsigned()
                .and_then(|version| u32::try_from(version).map_err(|_| Malformed))
        };
        let description = Self {
            attestation_version: version(fields.element()?)?,
            attestation_level: SecurityLevel::read(&mut fields)?,
            keymint_version: version(fields.element()?)?,
            keymint_level: SecurityLevel::read(&mut fields)?,
            challenge: fields.take(OCTET_STRING)?,
            unique_id: fields.take(OCTET_STRING)?,
            software: AuthorizationList::parse(fields.take(SEQUENCE)?)?,
            hardware: AuthorizationList::parse(fields.take(SEQUENCE)?)?,
        };
        fields.finish()?;
        Ok(description)
    }
}

/// The statements of one side, by tag number. Tags that this code doesn't know
/// stay in the list unread, because newer Android versions add them.
#[derive(Debug)]
pub(super) struct AuthorizationList<'a> {
    entries: Vec<(u32, Element<'a>)>,
    pub(super) written_loosely: bool,
}

impl<'a> AuthorizationList<'a> {
    fn parse(content: &'a [u8]) -> Result<Self, Malformed> {
        let mut reader = Reader::new(content);
        let mut entries = Vec::new();
        while !reader.is_empty() {
            entries.push(reader.element()?.explicit()?);
        }
        let written_loosely = !entries.is_sorted_by_key(|(number, _)| *number);
        entries.sort_by_key(|(number, _)| *number);
        if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(Malformed);
        }
        Ok(Self {
            entries,
            written_loosely,
        })
    }

    fn get(&self, number: u32) -> Option<&Element<'a>> {
        self.entries
            .iter()
            .find(|(entry, _)| *entry == number)
            .map(|(_, element)| element)
    }

    pub(super) fn contains(&self, number: u32) -> bool {
        self.get(number).is_some()
    }

    pub(super) fn integer(&self, number: u32) -> Result<Option<u64>, Malformed> {
        self.get(number).map(Element::unsigned).transpose()
    }

    /// A statement without a value: the tag alone, around a NULL.
    pub(super) fn flag(&self, number: u32) -> Result<bool, Malformed> {
        match self.get(number) {
            None => Ok(false),
            Some(element) if element.expect(NULL)?.is_empty() => Ok(true),
            Some(_) => Err(Malformed),
        }
    }

    pub(super) fn octets(&self, number: u32) -> Result<Option<&'a [u8]>, Malformed> {
        self.get(number)
            .map(|element| element.expect(OCTET_STRING))
            .transpose()
    }

    pub(super) fn integers(&self, number: u32) -> Result<Option<Set<u64>>, Malformed> {
        self.get(number)
            .map(|element| Set::parse(element.expect(SET)?, Element::unsigned))
            .transpose()
    }

    pub(super) fn root_of_trust(&self) -> Result<Option<RootOfTrust<'a>>, Malformed> {
        self.get(tag::ROOT_OF_TRUST)
            .map(|element| RootOfTrust::parse(element.expect(SEQUENCE)?))
            .transpose()
    }

    pub(super) fn application_id(&self) -> Result<Option<ApplicationId<'a>>, Malformed> {
        self.octets(tag::ATTESTATION_APPLICATION_ID)?
            .map(ApplicationId::parse)
            .transpose()
    }
}

/// The members of a SET OF, each different from the others.
#[derive(Debug)]
pub(super) struct Set<T> {
    pub(super) members: Vec<T>,
    pub(super) written_loosely: bool,
}

impl<T> Set<T> {
    fn parse<'a>(
        content: &'a [u8],
        member: impl Fn(&Element<'a>) -> Result<T, Malformed>,
    ) -> Result<Self, Malformed> {
        let mut reader = Reader::new(content);
        let mut encoded = Vec::new();
        let mut members = Vec::new();
        while !reader.is_empty() {
            let element = reader.element()?;
            members.push(member(&element)?);
            encoded.push(element.encoded);
        }
        let written_loosely = !encoded.is_sorted();
        encoded.sort_unstable();
        if encoded.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Malformed);
        }
        Ok(Self {
            members,
            written_loosely,
        })
    }
}

#[derive(Debug)]
pub(super) struct RootOfTrust<'a> {
    pub(super) boot_key: &'a [u8],
    pub(super) device_locked: bool,
    pub(super) boot_state: BootState,
    /// Missing on phones from before Android 9.
    pub(super) boot_hash: Option<&'a [u8]>,
    pub(super) written_loosely: bool,
}

impl<'a> RootOfTrust<'a> {
    fn parse(content: &'a [u8]) -> Result<Self, Malformed> {
        let mut fields = Reader::new(content);
        let boot_key = fields.take(OCTET_STRING)?;
        // Some phones write true as 0x01. Any value but zero is true in the
        // looser BER rules, so it has one meaning.
        let &[locked] = fields.take(BOOLEAN)? else {
            return Err(Malformed);
        };
        let boot_state = match unsigned(fields.take(ENUMERATED)?)? {
            0 => BootState::Verified,
            1 => BootState::SelfSigned,
            2 => BootState::Unverified,
            3 => BootState::Failed,
            _ => return Err(Malformed),
        };
        let boot_hash = if fields.is_empty() {
            None
        } else {
            Some(fields.take(OCTET_STRING)?)
        };
        fields.finish()?;
        Ok(Self {
            boot_key,
            device_locked: locked != 0,
            boot_state,
            boot_hash,
            written_loosely: !matches!(locked, 0 | 0xff),
        })
    }
}

/// The app that owns the key, as Android's system tells the hardware. All
/// packages that share the app's user id are listed.
#[derive(Debug)]
pub(super) struct ApplicationId<'a> {
    pub(super) packages: Set<(&'a [u8], u64)>,
    pub(super) signing_digests: Set<&'a [u8]>,
}

impl<'a> ApplicationId<'a> {
    fn parse(encoded: &'a [u8]) -> Result<Self, Malformed> {
        let mut fields = Reader::only(encoded, SEQUENCE)?;
        let packages = Set::parse(fields.take(SET)?, |element| {
            let mut package = Reader::new(element.expect(SEQUENCE)?);
            let name = package.take(OCTET_STRING)?;
            let version = package.element()?.unsigned()?;
            package.finish()?;
            Ok((name, version))
        })?;
        let signing_digests =
            Set::parse(fields.take(SET)?, |element| element.expect(OCTET_STRING))?;
        fields.finish()?;
        Ok(Self {
            packages,
            signing_digests,
        })
    }

    pub(super) fn written_loosely(&self) -> bool {
        self.packages.written_loosely || self.signing_digests.written_loosely
    }
}

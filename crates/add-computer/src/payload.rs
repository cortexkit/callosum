use std::collections::HashSet;

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use unicode_normalization::{char::canonical_combining_class, is_nfc, UnicodeNormalization};

use crate::{
    wire::{check, decode, fixed, present, DECISION_LIMIT},
    Error,
};

pub(crate) fn ulid(id: &str) -> bool {
    id.len() == 26
        && matches!(id.as_bytes()[0], b'0'..=b'7')
        && id
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
}

pub(crate) fn lowercase_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn id_chars(text: &str, max: usize, punctuation: &[u8]) -> bool {
    (1..=max).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || punctuation.contains(&b))
}

pub(crate) fn pairing_id(text: &str) -> bool {
    id_chars(text, 96, b":._-")
}

fn allowed_char(c: char) -> bool {
    !c.is_control() && c != '|'
}

pub(crate) fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len()) && name.chars().all(allowed_char) && is_nfc(name)
}

/// Make a display name from OS or user text. Drops control characters and `|`,
/// normalizes to NFC and cuts at 64 UTF-8 bytes without splitting a character.
/// Returns `Computer` if no usable name remains. Received names are validated,
/// not repaired; a peer's name is never proof of its identity.
pub fn clean_name(text: &str) -> String {
    let mut name = String::new();
    let mut sequence_start = 0;
    for ch in text.chars().filter(|ch| allowed_char(*ch)).nfc() {
        let starter = canonical_combining_class(ch) == 0;
        if name.len() + ch.len_utf8() > 64 {
            if !starter {
                name.truncate(sequence_start);
            }
            break;
        }
        if starter {
            sequence_start = name.len();
        }
        name.push(ch);
    }
    if name.is_empty() {
        "Computer".into()
    } else {
        name
    }
}

/// The new computer's operating system, as shown on the approval screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    /// Apple macOS.
    Macos,
    /// Microsoft Windows.
    Windows,
    /// Linux.
    Linux,
}

/// The information authenticated in `m2` and displayed before the person decides.
/// Keys are checked for wire form, not for whether they are valid points.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AboutNewComputer {
    /// Connected Devices X25519 public key, 64 lowercase hex characters.
    pub device_key: String,
    /// Connected Devices Ed25519 public key, 64 lowercase hex characters.
    pub ed25519: String,
    /// Computer ID, 32 lowercase hex characters.
    pub machine_id: String,
    /// Vault account machine public key, 64 lowercase hex characters.
    pub machine_key: String,
    /// A peer-supplied display name, not proof of identity. See [`clean_name`].
    pub name: String,
    /// Operating system.
    pub platform: Platform,
    /// Existing membership, if this computer is already in an account.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub member: Option<Membership>,
}

impl AboutNewComputer {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        check(
            lowercase_hex(&self.device_key, 64)
                && lowercase_hex(&self.ed25519, 64)
                && lowercase_hex(&self.machine_id, 32)
                && lowercase_hex(&self.machine_key, 64)
                && valid_name(&self.name)
                && self
                    .member
                    .as_ref()
                    .is_none_or(|m| ulid(&m.account) && ulid(&m.enrollment_id)),
        )
    }
}

/// A pre-existing enrollment that can be connected only within its own account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Membership {
    /// Canonical ULID of the account the computer already belongs to.
    pub account: String,
    /// Canonical ULID from the account's signed device list.
    pub enrollment_id: String,
}

/// The account and signing key the approver already verified. The new computer
/// must not join an account if the service names different values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    /// Account ID, a canonical ULID.
    pub id: String,
    /// Signing key ID, 1–64 ASCII letters, digits, dots, underscores or hyphens.
    pub key_id: String,
    /// Account signing public key, 64 lowercase hex characters.
    pub public_key: String,
}

/// Which kind of paired device the person is using to approve.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApproverClass {
    /// A computer that introduces the new computer to its peers.
    Computer,
    /// A phone that issues signed statements to its paired computers.
    Phone,
}

/// Identity of the approving device, authenticated in `m3`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovingDevice {
    /// Connected Devices X25519 public key, 64 lowercase hex characters.
    pub device_key: String,
    /// Connected Devices Ed25519 public key, 64 lowercase hex characters.
    pub ed25519: String,
    /// Whether this is a computer or a phone.
    pub class: ApproverClass,
    /// Display name. See [`clean_name`].
    pub name: String,
    /// Computer ID, 32 lowercase hex characters. Required for a computer and
    /// forbidden for a phone.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub machine_id: Option<String>,
}

/// One computer the person was shown, from an existing pairing on the approver.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedComputer {
    /// Connected Devices X25519 public key, 64 lowercase hex characters.
    pub device_key: String,
    /// Computer ID, 32 lowercase hex characters.
    pub machine_id: String,
    /// Display name. See [`clean_name`].
    pub name: String,
}

/// A phone's optional release-build proof. Its encoding is checked here, but
/// only the receiving application can verify the attestations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "kebab-case")]
pub enum Proof {
    /// Apple App Attest; its client data hash is SHA-256 of the proof challenge.
    AppAttest {
        /// The unpadded base64url encoding of the 32-byte App Attest key ID.
        key_id: String,
        /// The unpadded base64url encoding of the non-empty CBOR attestation.
        attestation: String,
    },
    /// Android Key Attestation, made with the proof challenge for this exchange.
    AndroidKeyAttestation {
        /// One to ten non-empty DER certificates, leaf first, as unpadded base64url.
        chain: Vec<String>,
    },
}

impl Proof {
    fn validate(&self) -> Result<(), Error> {
        fn nonempty(text: &str) -> bool {
            !text.is_empty() && text.len() <= DECISION_LIMIT && decode(text).is_ok()
        }
        check(match self {
            Self::AppAttest {
                key_id,
                attestation,
            } => key_id.len() == 43 && fixed::<32>(key_id).is_ok() && nonempty(attestation),
            Self::AndroidKeyAttestation { chain } => {
                (1..=10).contains(&chain.len()) && chain.iter().all(|text| nonempty(text))
            }
        })
    }
}

/// The account and computers the person approved. The exchange checks these
/// fields before sending or accepting them. Supply the actual choices the
/// person saw; do not copy computer records from the service's list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// Fresh, random 16-byte identifier, as 32 lowercase hex characters.
    pub approval_id: String,
    /// Account and signing key that were verified by the approving device.
    pub account: Account,
    /// Identity of the approving device.
    pub approver: ApprovingDevice,
    /// Zero to 50 distinct paired computers, excluding the approving device.
    pub computers: Vec<PairedComputer>,
    /// Device key of an earlier entry for the same computer, if being replaced.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub replaces: Option<String>,
    /// `0` only when the service says both are on the same network; otherwise `600000`.
    pub effective_after_ms: u64,
    /// Optional release-build proof; only a phone can supply one.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub proof: Option<Proof>,
}

impl Approval {
    /// Draw a fresh approval ID from the system random generator.
    pub fn random_id() -> String {
        let mut bytes = [0; 16];
        OsRng.fill_bytes(&mut bytes);
        hex::encode(bytes)
    }

    /// Whether it names this key as a computer to pair with, to replace, or as the approver.
    /// An approval of a new computer must not do that with the new computer's own key.
    pub(crate) fn names(&self, device_key: &str) -> bool {
        self.approver.device_key == device_key
            || self.replaces.as_deref() == Some(device_key)
            || self.computers.iter().any(|c| c.device_key == device_key)
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        check(
            lowercase_hex(&self.approval_id, 32)
                && ulid(&self.account.id)
                && id_chars(&self.account.key_id, 64, b"._-")
                && lowercase_hex(&self.account.public_key, 64)
                && lowercase_hex(&self.approver.device_key, 64)
                && lowercase_hex(&self.approver.ed25519, 64)
                && valid_name(&self.approver.name)
                && effective_after(self.effective_after_ms)
                && self
                    .replaces
                    .as_deref()
                    .is_none_or(|key| lowercase_hex(key, 64))
                && self.computers.len() <= 50,
        )?;
        match self.approver.class {
            ApproverClass::Computer => check(
                self.proof.is_none()
                    && self
                        .approver
                        .machine_id
                        .as_deref()
                        .is_some_and(|id| lowercase_hex(id, 32)),
            )?,
            ApproverClass::Phone => check(self.approver.machine_id.is_none())?,
        }
        if let Some(proof) = &self.proof {
            proof.validate()?;
        }
        let mut keys = HashSet::new();
        let mut machines = HashSet::new();
        keys.insert(&self.approver.device_key);
        if let Some(id) = &self.approver.machine_id {
            machines.insert(id);
        }
        for computer in &self.computers {
            check(
                lowercase_hex(&computer.device_key, 64)
                    && lowercase_hex(&computer.machine_id, 32)
                    && valid_name(&computer.name)
                    && keys.insert(&computer.device_key)
                    && machines.insert(&computer.machine_id),
            )?;
        }
        Ok(())
    }
}

pub(crate) fn effective_after(ms: u64) -> bool {
    matches!(ms, 0 | 600_000)
}

/// Why the approving device's decision was not saved on the new computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotStoredReason {
    /// The account or signing key was not accepted.
    AccountNotAccepted,
    /// The new computer could not persist the approval.
    Storage,
    /// The request expired before the approval could be stored.
    Expired,
}

/// The authenticated result of storing a pending approval on the new computer.
#[derive(Debug)]
pub enum Receipt {
    /// The pending approval is durable. The approver can now approve at the service.
    Stored(crate::StoredApproval),
    /// No approval can follow at the service.
    NotStored(NotStoredReason),
}

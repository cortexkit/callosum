//! The exact pipe-separated lines a computer signs or hashes in CortexKit Account's device
//! approval protocol: the approval fingerprint (F) whose digest gives a device's 12-digit code,
//! approve and cancel lines (A), possession lines (P), removal lines, the line that stops the
//! merge of two accounts (M), and the computer pair's possession line (Q). The account service's
//! published test vectors pin every one.
//!
//! A computer pair is one enrollment that adds a new computer's account machine key and its
//! Connected Devices keys together, behind one code and one approval. `pair` appears only as a
//! target roster (in views, notices and approval transcripts), never as an approver, actor,
//! removal target or predecessor roster.
//!
//! A computer answers a card with its Ed25519 device key. A phone answers with a P-256 key in
//! its secure hardware, under its own `ck-phone-` tags; [`ActorKeyId`] says which of the two
//! signs. The phone's registration lines tie that P-256 key to the phone's enrolled device.
//!
//! These builders encode bytes, not authorization decisions. Callers must still bind the
//! fields to stored challenge context and check eligibility, expiry and single use.

use std::{collections::BTreeMap, fmt, str::FromStr};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use super::approval_key::P256PublicKey;
use crate::strict_json::MAX_SAFE_INT;

const FINGERPRINT_DOMAIN: &str = "ck-device-fingerprint-v1";

/// A field failed the canonical grammar, or a tuple has incompatible members.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Ulid,
    Hex,
    Ed25519Key,
    X25519Key,
    Decimal,
    PositiveDecimal,
    Nonce,
    Roster,
    ActorKeyId,
    Predecessor,
    RemovalKind,
    RotationRoster,
    /// A computer pair used where only a single-roster device is allowed.
    PairRoster,
    /// A computer pair whose machine key equals its Connected Devices Ed25519 key.
    PairKeys,
    /// A computer name outside the machine label grammar.
    PairName,
    /// A platform other than `macos`, `linux` or `windows`.
    PairPlatform,
    /// Capabilities that are not sorted, unique and non-empty.
    PairCapabilities,
    /// A P-256 key that isn't an uncompressed point on the curve.
    P256Key,
    /// A signature in another form than the one the service accepts, or by another key.
    Signature,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid device-approval field: {self:?}")
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ulid(String);

impl FromStr for Ulid {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        if s.len() != 26
            || !matches!(s.as_bytes()[0], b'0'..=b'7')
            || !s.bytes().all(|b| ALPHABET.contains(&b))
        {
            return Err(Error::Ulid);
        }
        Ok(Self(s.to_owned()))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hex32(String);

impl FromStr for Hex32 {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(Error::Hex);
        }
        Ok(Self(s.to_owned()))
    }
}

impl Hex32 {
    fn bytes(&self) -> [u8; 32] {
        hex::decode(&self.0)
            .expect("validated hex")
            .try_into()
            .expect("32 bytes")
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ed25519PublicKey(Hex32);

impl FromStr for Ed25519PublicKey {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        let hex: Hex32 = s.parse()?;
        let key = VerifyingKey::from_bytes(&hex.bytes()).map_err(|_| Error::Ed25519Key)?;
        // The library also reads y values above the field's prime. The account service refuses
        // those second spellings of a point, and one key must have one fingerprint.
        let canonical = CompressedEdwardsY(hex.bytes())
            .decompress()
            .is_some_and(|point| point.compress().0 == hex.bytes());
        if !canonical || key.is_weak() {
            return Err(Error::Ed25519Key);
        }
        Ok(Self(hex))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct X25519PublicKey(Hex32);

impl FromStr for X25519PublicKey {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        let hex: Hex32 = s.parse()?;
        crate::identity::PublicKey::from_hex(s).map_err(|_| Error::X25519Key)?;
        Ok(Self(hex))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decimal(u64);

impl TryFrom<u64> for Decimal {
    type Error = Error;
    fn try_from(value: u64) -> Result<Self, Error> {
        if value > MAX_SAFE_INT {
            return Err(Error::Decimal);
        }
        Ok(Self(value))
    }
}

impl FromStr for Decimal {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        if s.is_empty()
            || !s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            return Err(Error::Decimal);
        }
        s.parse::<u64>().map_err(|_| Error::Decimal)?.try_into()
    }
}

/// State versions and approval/owner generations must be positive; lifecycle generations may be zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PositiveDecimal(Decimal);

impl FromStr for PositiveDecimal {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        let value: Decimal = s.parse()?;
        if value.0 == 0 {
            return Err(Error::PositiveDecimal);
        }
        Ok(Self(value))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Nonce(String);

impl FromStr for Nonce {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        let bytes = URL_SAFE_NO_PAD.decode(s).map_err(|_| Error::Nonce)?;
        if bytes.len() != 32 || URL_SAFE_NO_PAD.encode(&bytes) != s {
            return Err(Error::Nonce);
        }
        Ok(Self(s.to_owned()))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Roster {
    Rendezvous,
    Machine,
    /// A computer pair: a target only. Its device id is the Connected Devices X25519 key.
    Pair,
}

impl FromStr for Roster {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        match s {
            "rendezvous" => Ok(Self::Rendezvous),
            "machine" => Ok(Self::Machine),
            "pair" => Ok(Self::Pair),
            _ => Err(Error::Roster),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ComputerActorKeyId;

impl FromStr for ComputerActorKeyId {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        if s == "-" {
            Ok(Self)
        } else {
            Err(Error::ActorKeyId)
        }
    }
}

/// The key that signs an approval or removal line, as the line's `actor_key_id` names it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ActorKeyId {
    /// The computer's Ed25519 device key, written as `-`.
    Computer,
    /// The phone's registered P-256 approval key.
    Phone(Ulid),
}

impl From<ComputerActorKeyId> for ActorKeyId {
    fn from(_: ComputerActorKeyId) -> Self {
        Self::Computer
    }
}

impl FromStr for ActorKeyId {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        if s == "-" {
            return Ok(Self::Computer);
        }
        s.parse().map(Self::Phone).map_err(|_| Error::ActorKeyId)
    }
}

impl ActorKeyId {
    fn as_str(&self) -> &str {
        match self {
            Self::Computer => "-",
            Self::Phone(id) => &id.0,
        }
    }
}

/// The roster determines the identifier grammar, including for predecessors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeviceId {
    Rendezvous(X25519PublicKey),
    Machine(Ulid),
    /// A computer pair, named by its Connected Devices X25519 key (the rendezvous grammar).
    Pair(X25519PublicKey),
}

impl DeviceId {
    pub fn parse(roster: Roster, id: &str) -> Result<Self, Error> {
        match roster {
            Roster::Rendezvous => Ok(Self::Rendezvous(id.parse()?)),
            Roster::Machine => Ok(Self::Machine(id.parse()?)),
            Roster::Pair => Ok(Self::Pair(id.parse()?)),
        }
    }

    fn roster(&self) -> &'static str {
        match self {
            Self::Rendezvous(_) => "rendezvous",
            Self::Machine(_) => "machine",
            Self::Pair(_) => "pair",
        }
    }

    fn id(&self) -> &str {
        match self {
            Self::Rendezvous(key) | Self::Pair(key) => &key.0 .0,
            Self::Machine(id) => &id.0,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Predecessor {
    Addition,
    Replacement {
        device: DeviceId,
        approval_generation: PositiveDecimal,
        approval_fingerprint: Hex32,
    },
}

impl Predecessor {
    pub fn parse(
        roster: Roster,
        device: &str,
        generation: &str,
        approval_fingerprint: &str,
    ) -> Result<Self, Error> {
        match (
            device == "-",
            generation == "-",
            approval_fingerprint == "-",
        ) {
            (true, true, true) => Ok(Self::Addition),
            // A computer pair only ever adds a computer; it never replaces one.
            (false, false, false) if roster == Roster::Pair => Err(Error::PairRoster),
            (false, false, false) => Ok(Self::Replacement {
                device: DeviceId::parse(roster, device)?,
                approval_generation: generation.parse()?,
                approval_fingerprint: approval_fingerprint.parse()?,
            }),
            _ => Err(Error::Predecessor),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Challenge {
    pub id: Ulid,
    pub nonce: Nonce,
    pub expires_at_ms: Decimal,
}

/// Exact UTF-8 bytes; signatures use these bytes directly, not their SHA-256.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transcript(String);

impl Transcript {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
    pub fn sha256_hex(&self) -> String {
        hex::encode(Sha256::digest(self.as_bytes()))
    }
    pub fn verify(
        &self,
        key: &VerifyingKey,
        signature: &Signature,
    ) -> Result<(), ed25519_dalek::SignatureError> {
        key.verify_strict(self.as_bytes(), signature)
    }

    /// Checks raw Ed25519 bytes, for callers that hold a device key as bytes.
    pub fn verify_ed25519(&self, key: &[u8; 32], signature: &[u8; 64]) -> Result<(), Error> {
        let key = VerifyingKey::from_bytes(key).map_err(|_| Error::Ed25519Key)?;
        self.verify(&key, &Signature::from_bytes(signature))
            .map_err(|_| Error::Signature)
    }
}

fn transcript(fields: &[&str]) -> Transcript {
    Transcript(fields.join("|"))
}

/// Builds the rendezvous F digest used as the target or predecessor approval fingerprint.
pub struct ApprovalFingerprint {
    pub x25519: X25519PublicKey,
    pub ed25519: Ed25519PublicKey,
}

impl ApprovalFingerprint {
    pub fn build(&self) -> Transcript {
        transcript(&[
            FINGERPRINT_DOMAIN,
            "rendezvous",
            &self.x25519.0 .0,
            &self.ed25519.0 .0,
        ])
    }

    pub fn approval_fingerprint_hex(&self) -> String {
        self.build().sha256_hex()
    }

    pub fn code(&self) -> String {
        display_code(&self.build())
    }
}

/// Builds the pair approval fingerprint: one code over every key a new computer adds.
///
/// The order is fixed: the account machine key, then the Connected Devices X25519 key, then
/// its Ed25519 key, which keeps the rendezvous line's X25519-before-Ed25519 order.
pub struct PairApprovalFingerprint {
    machine: Ed25519PublicKey,
    x25519: X25519PublicKey,
    ed25519: Ed25519PublicKey,
}

impl PairApprovalFingerprint {
    /// Refuses a machine key equal to the Connected Devices Ed25519 key: the two halves must
    /// be separate keys held by separate owners.
    pub fn new(
        machine: Ed25519PublicKey,
        x25519: X25519PublicKey,
        ed25519: Ed25519PublicKey,
    ) -> Result<Self, Error> {
        if machine == ed25519 {
            return Err(Error::PairKeys);
        }
        Ok(Self {
            machine,
            x25519,
            ed25519,
        })
    }

    pub fn build(&self) -> Transcript {
        transcript(&[
            FINGERPRINT_DOMAIN,
            "pair",
            &self.machine.0 .0,
            &self.x25519.0 .0,
            &self.ed25519.0 .0,
        ])
    }

    pub fn approval_fingerprint_hex(&self) -> String {
        self.build().sha256_hex()
    }

    pub fn code(&self) -> String {
        display_code(&self.build())
    }
}

/// Machine approval cards hash the domain-tagged public-key text, not the older
/// machine key fingerprint (which hashes decoded key bytes).
pub struct MachineApprovalFingerprint {
    pub ed25519: Ed25519PublicKey,
}

impl MachineApprovalFingerprint {
    pub fn build(&self) -> Transcript {
        transcript(&[FINGERPRINT_DOMAIN, "machine", &self.ed25519.0 .0])
    }

    pub fn approval_fingerprint_hex(&self) -> String {
        self.build().sha256_hex()
    }

    pub fn code(&self) -> String {
        display_code(&self.build())
    }
}

/// What a computer pair binds into its possession lines besides the keys (device approval r4
/// §5): the computer's one name, its platform, and Connected Devices' push-seal key and
/// capabilities. The lines carry its hash, so free text never sits between delimiters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairMetadata {
    name: String,
    platform: String,
    push_seal_pubkey_hex: Option<Hex32>,
    capabilities: Vec<String>,
}

impl PairMetadata {
    /// Refuses a name outside the machine label grammar (1 to 64 UTF-8 bytes, no control
    /// characters, no `|`), a platform other than `macos`, `linux` or `windows`, and
    /// capabilities that are not sorted, unique and non-empty strings.
    pub fn new(
        name: &str,
        platform: &str,
        push_seal_pubkey_hex: Option<&str>,
        capabilities: Vec<String>,
    ) -> Result<Self, Error> {
        if name.is_empty()
            || name.len() > 64
            || name.contains('|')
            || name.chars().any(char::is_control)
        {
            return Err(Error::PairName);
        }
        if !matches!(platform, "macos" | "linux" | "windows") {
            return Err(Error::PairPlatform);
        }
        if capabilities.iter().any(String::is_empty)
            || capabilities.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::PairCapabilities);
        }
        Ok(Self {
            name: name.to_owned(),
            platform: platform.to_owned(),
            push_seal_pubkey_hex: push_seal_pubkey_hex.map(str::parse).transpose()?,
            capabilities,
        })
    }

    /// Lowercase hex SHA-256 of the RFC 8785 canonical JSON of exactly `capabilities`, `name`,
    /// `platform` and `push_seal_pubkey_hex`, leaving out `capabilities` when empty and the
    /// push-seal key when absent.
    pub fn sha256_hex(&self) -> String {
        hex::encode(Sha256::digest(self.canonical_json().as_bytes()))
    }

    /// Every value is a string or a list of strings, so sorted keys are all that
    /// RFC 8785 asks of this object; serde_json escapes only what RFC 8785 does. A
    /// `serde_json::Map` would keep the order of insertion if any crate in the
    /// build switches on `preserve_order`.
    pub fn canonical_json(&self) -> String {
        let mut object = BTreeMap::<&str, serde_json::Value>::new();
        if !self.capabilities.is_empty() {
            object.insert("capabilities", self.capabilities.clone().into());
        }
        object.insert("name", self.name.clone().into());
        object.insert("platform", self.platform.clone().into());
        if let Some(key) = &self.push_seal_pubkey_hex {
            object.insert("push_seal_pubkey_hex", key.0.clone().into());
        }
        serde_json::to_string(&object).expect("strings serialize")
    }
}

/// The approver's network decision, not a location guessed by the service.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AddComputerNetwork {
    Same,
    SameProved,
    Other,
}

impl AddComputerNetwork {
    pub fn wait_ms(self) -> u64 {
        match self {
            Self::Same | Self::SameProved => 0,
            Self::Other => 600_000,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Same => "same",
            Self::SameProved => "same_proved",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AddComputerAction {
    Approve,
    Cancel,
}

/// A computer's add or cancellation line. The caller binds these fields to the exchange or
/// to the add being cancelled. The computer's actor key id and the issuer are fixed.
pub struct AddComputerTranscript {
    pub action: AddComputerAction,
    pub account: Ulid,
    pub lifecycle_generation: Decimal,
    pub request_id: Ulid,
    pub m0_sha256: Hex32,
    pub target_approval_fingerprint: Hex32,
    pub metadata_sha256: Hex32,
    pub network: AddComputerNetwork,
    pub approver_device_id: X25519PublicKey,
    pub approver_generation: PositiveDecimal,
    pub challenge: Challenge,
}

impl AddComputerTranscript {
    pub fn build(&self) -> Transcript {
        let tag = match self.action {
            AddComputerAction::Approve => "ck-device-add-v1",
            AddComputerAction::Cancel => "ck-device-add-cancel-v1",
        };
        transcript(&[
            tag,
            "account.cortexkit.io",
            &self.account.0,
            &self.lifecycle_generation.0.to_string(),
            &self.request_id.0,
            &self.m0_sha256.0,
            &self.target_approval_fingerprint.0,
            &self.metadata_sha256.0,
            self.network.as_str(),
            &self.network.wait_ms().to_string(),
            &self.approver_device_id.0 .0,
            &self.approver_generation.0 .0.to_string(),
            "-",
            &self.challenge.id.0,
            &self.challenge.nonce.0,
            &self.challenge.expires_at_ms.0.to_string(),
        ])
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairProofTag {
    /// Signed by the account machine key, which the vault holds.
    Machine,
    /// Signed by Connected Devices' Ed25519 key.
    DeviceEd25519,
    /// Proved with Connected Devices' X25519 key.
    DeviceX25519,
}

/// The computer pair possession line (family Q): one body under three tags, each proved by
/// its own key's owner.
pub struct PairProof {
    pub account: Ulid,
    pub flow_id: Ulid,
    pub challenge: Challenge,
    pub server_eph_x25519: X25519PublicKey,
    pub fingerprint: PairApprovalFingerprint,
    pub metadata_sha256: Hex32,
}

impl PairProof {
    pub fn build(&self, tag: PairProofTag) -> Transcript {
        let tag = match tag {
            PairProofTag::Machine => "ck-pair-machine-v1",
            PairProofTag::DeviceEd25519 => "ck-pair-device-ed25519-v1",
            PairProofTag::DeviceX25519 => "ck-pair-device-x25519-v1",
        };
        transcript(&[
            tag,
            "account.cortexkit.io",
            &self.account.0,
            &self.flow_id.0,
            &self.challenge.id.0,
            &self.challenge.nonce.0,
            &self.challenge.expires_at_ms.0.to_string(),
            &self.server_eph_x25519.0 .0,
            &self.fingerprint.approval_fingerprint_hex(),
            &self.fingerprint.machine.0 .0,
            &self.fingerprint.x25519.0 .0,
            &self.fingerprint.ed25519.0 .0,
            &self.metadata_sha256.0,
        ])
    }
}

fn display_code(transcript: &Transcript) -> String {
    let digest = Sha256::digest(transcript.as_bytes());
    let number =
        u64::from_be_bytes(digest[..8].try_into().expect("eight digest bytes")) % 1_000_000_000_000;
    let digits = format!("{number:012}");
    format!("{}-{}-{}", &digits[..4], &digits[4..8], &digits[8..])
}

#[derive(Clone, Copy, Debug)]
pub enum ApprovalAction {
    Approve,
    Cancel,
}

pub struct Approval {
    pub account: Ulid,
    pub lifecycle_generation: Decimal,
    pub target: DeviceId,
    pub enrollment_id: Ulid,
    pub enrollment_version: PositiveDecimal,
    pub target_approval_fingerprint: Hex32,
    pub predecessor: Predecessor,
    pub approver: X25519PublicKey,
    pub approver_generation: PositiveDecimal,
    pub actor_key_id: ActorKeyId,
    pub challenge: Challenge,
}

impl Approval {
    pub fn build(&self, action: ApprovalAction) -> Result<Transcript, Error> {
        let tag = match (action, &self.actor_key_id) {
            (ApprovalAction::Approve, ActorKeyId::Computer) => "ck-device-approval-v1",
            (ApprovalAction::Cancel, ActorKeyId::Computer) => "ck-device-cancel-v1",
            (ApprovalAction::Approve, ActorKeyId::Phone(_)) => "ck-phone-device-approval-v1",
            (ApprovalAction::Cancel, ActorKeyId::Phone(_)) => "ck-phone-device-cancel-v1",
        };
        let (predecessor_id, generation, approval_fingerprint) = match &self.predecessor {
            Predecessor::Addition => ("-", "-".to_owned(), "-"),
            Predecessor::Replacement {
                device,
                approval_generation,
                approval_fingerprint,
            } => {
                if matches!(self.target, DeviceId::Pair(_)) {
                    return Err(Error::PairRoster);
                }
                if device.roster() != self.target.roster() {
                    return Err(Error::Predecessor);
                }
                (
                    device.id(),
                    approval_generation.0 .0.to_string(),
                    approval_fingerprint.0.as_str(),
                )
            }
        };
        Ok(transcript(&[
            tag,
            "account.cortexkit.io",
            &self.account.0,
            &self.lifecycle_generation.0.to_string(),
            self.target.roster(),
            &self.enrollment_id.0,
            &self.enrollment_version.0 .0.to_string(),
            self.target.id(),
            &self.target_approval_fingerprint.0,
            predecessor_id,
            &generation,
            approval_fingerprint,
            "rendezvous",
            &self.approver.0 .0,
            &self.approver_generation.0 .0.to_string(),
            self.actor_key_id.as_str(),
            &self.challenge.id.0,
            &self.challenge.nonce.0,
            &self.challenge.expires_at_ms.0.to_string(),
        ]))
    }
}

#[derive(Clone, Copy, Debug)]
pub enum PossessionPurpose {
    Collect,
    Refresh,
    Withdraw,
}

pub struct Possession {
    pub account: Ulid,
    pub lifecycle_generation: Decimal,
    pub enrollment_id: Ulid,
    pub enrollment_version: PositiveDecimal,
    pub target_approval_generation: PositiveDecimal,
    pub owner_generation: PositiveDecimal,
    pub target_approval_fingerprint: Hex32,
    pub challenge: Challenge,
}

impl Possession {
    pub fn build(&self, purpose: PossessionPurpose) -> Transcript {
        let tag = match purpose {
            PossessionPurpose::Collect => "ck-device-collect-v1",
            PossessionPurpose::Refresh => "ck-device-refresh-v1",
            PossessionPurpose::Withdraw => "ck-device-withdraw-v1",
        };
        transcript(&[
            tag,
            "account.cortexkit.io",
            &self.account.0,
            &self.lifecycle_generation.0.to_string(),
            &self.enrollment_id.0,
            &self.enrollment_version.0 .0.to_string(),
            &self.target_approval_generation.0 .0.to_string(),
            &self.owner_generation.0 .0.to_string(),
            &self.target_approval_fingerprint.0,
            &self.challenge.id.0,
            &self.challenge.nonce.0,
            &self.challenge.expires_at_ms.0.to_string(),
        ])
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RemovalKind {
    Revoke,
    RotateToken,
}

impl FromStr for RemovalKind {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        match s {
            "revoke" => Ok(Self::Revoke),
            "rotate-token" => Ok(Self::RotateToken),
            _ => Err(Error::RemovalKind),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum RemovalAction {
    Authorize,
    Cancel,
}

pub struct Removal {
    pub account: Ulid,
    pub lifecycle_generation: Decimal,
    pub removal_id: Ulid,
    pub removal_version: PositiveDecimal,
    pub kind: RemovalKind,
    pub target: DeviceId,
    pub target_approval_generation: PositiveDecimal,
    pub target_approval_fingerprint: Hex32,
    pub actor: X25519PublicKey,
    pub actor_approval_generation: PositiveDecimal,
    pub actor_key_id: ActorKeyId,
    pub challenge: Challenge,
}

impl Removal {
    pub fn build(&self, action: RemovalAction) -> Result<Transcript, Error> {
        // Removing a computer stays two removals, one per half, so a pair is never a
        // removal target.
        if matches!(self.target, DeviceId::Pair(_)) {
            return Err(Error::PairRoster);
        }
        if self.kind == RemovalKind::RotateToken && matches!(self.target, DeviceId::Machine(_)) {
            return Err(Error::RotationRoster);
        }
        let tag = match (action, &self.actor_key_id) {
            (RemovalAction::Authorize, ActorKeyId::Computer) => "ck-device-removal-authorize-v1",
            (RemovalAction::Cancel, ActorKeyId::Computer) => "ck-device-removal-cancel-v1",
            (RemovalAction::Authorize, ActorKeyId::Phone(_)) => {
                "ck-phone-device-removal-authorize-v1"
            }
            (RemovalAction::Cancel, ActorKeyId::Phone(_)) => "ck-phone-device-removal-cancel-v1",
        };
        let kind = match self.kind {
            RemovalKind::Revoke => "revoke",
            RemovalKind::RotateToken => "rotate-token",
        };
        Ok(transcript(&[
            tag,
            "account.cortexkit.io",
            &self.account.0,
            &self.lifecycle_generation.0.to_string(),
            &self.removal_id.0,
            &self.removal_version.0 .0.to_string(),
            kind,
            self.target.roster(),
            self.target.id(),
            &self.target_approval_generation.0 .0.to_string(),
            &self.target_approval_fingerprint.0,
            "rendezvous",
            &self.actor.0 .0,
            &self.actor_approval_generation.0 .0.to_string(),
            self.actor_key_id.as_str(),
            &self.challenge.id.0,
            &self.challenge.nonce.0,
            &self.challenge.expires_at_ms.0.to_string(),
        ]))
    }
}

/// Stops the merge of two accounts that still waits. A device of either account may sign it,
/// so the line names both accounts and the one the signer belongs to. Only phones sign it here.
pub struct MergeCancel {
    pub merge_id: Ulid,
    pub merge_version: PositiveDecimal,
    pub primary_account: Ulid,
    pub primary_lifecycle_generation: Decimal,
    pub secondary_account: Ulid,
    pub secondary_lifecycle_generation: Decimal,
    pub actor_account: Ulid,
    pub actor: X25519PublicKey,
    pub actor_approval_generation: PositiveDecimal,
    pub phone_key_id: Ulid,
    pub challenge: Challenge,
}

impl MergeCancel {
    pub fn build(&self) -> Transcript {
        transcript(&[
            "ck-phone-device-merge-cancel-v1",
            "account.cortexkit.io",
            &self.merge_id.0,
            &self.merge_version.0 .0.to_string(),
            &self.primary_account.0,
            &self.primary_lifecycle_generation.0.to_string(),
            &self.secondary_account.0,
            &self.secondary_lifecycle_generation.0.to_string(),
            &self.actor_account.0,
            "rendezvous",
            &self.actor.0 .0,
            &self.actor_approval_generation.0 .0.to_string(),
            &self.phone_key_id.0,
            &self.challenge.id.0,
            &self.challenge.nonce.0,
            &self.challenge.expires_at_ms.0.to_string(),
        ])
    }
}

/// The key that signs one of the two lines of a phone's approval-key registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PhoneKeyProof {
    /// The phone's enrolled Ed25519 device key.
    Device,
    /// The new P-256 approval key. The tag says `enclave` for every phone.
    ApprovalKey,
}

/// Registers a phone's P-256 approval key: one body under two tags, each signed by its own
/// key, so neither key can be registered without the other's consent.
pub struct PhoneKeyRegistration {
    pub account: Ulid,
    pub lifecycle_generation: Decimal,
    pub device: X25519PublicKey,
    pub approval_generation: PositiveDecimal,
    pub phone_key_id: Ulid,
    pub key: P256PublicKey,
    pub challenge: Challenge,
}

impl PhoneKeyRegistration {
    pub fn build(&self, proof: PhoneKeyProof) -> Transcript {
        let tag = match proof {
            PhoneKeyProof::Device => "ck-phone-action-key-register-device-v1",
            PhoneKeyProof::ApprovalKey => "ck-phone-action-key-register-enclave-v1",
        };
        transcript(&[
            tag,
            "account.cortexkit.io",
            &self.account.0,
            &self.lifecycle_generation.0.to_string(),
            &self.device.0 .0,
            &self.approval_generation.0 .0.to_string(),
            &self.phone_key_id.0,
            &self.key.to_hex(),
            &self.challenge.id.0,
            &self.challenge.nonce.0,
            &self.challenge.expires_at_ms.0.to_string(),
        ])
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod pair_vectors_tests;

#[cfg(test)]
mod phone_vectors_tests;

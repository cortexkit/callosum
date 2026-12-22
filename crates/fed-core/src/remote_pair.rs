//! Remote pairing (fed-wire §3.10): deterministic wire pieces only.
//!
//! Parsing does not admit a session, prove an attestation, validate the order
//! of the exchange, or authorize a grant. Those checks need live state.

use std::{fmt, num::NonZeroU64};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;

use crate::cpair::{render_pairing_code, MachineId, PairingCode};
use crate::frame::valid_machine_id;
use crate::pairing::{blake2s_256, decode_lower_hex};

pub const FEATURE: &str = "remote-pair-v1";
pub const PAIR_PROLOGUE: &[u8] = b"ck-remote-pair/v1";
pub const STATUS_PROLOGUE: &[u8] = b"ck-remote-pair-status/v1";
pub const COMMIT_LABEL: &[u8] = b"ck-remote-pair-commit-v1";
pub const TRANSCRIPT_LABEL: &[u8] = b"ck-remote-pair-transcript-v1";
pub const CODE_LABEL: &[u8] = b"ck-remote-pair-code-v1";
pub const ATTEST_LABEL: &[u8] = b"ck-remote-pair-attest-v1";

pub const HEADER_MAX: usize = 1024;
pub const ATTESTATION_HEADER_MAX: usize = crate::pairing::MAX_PROOF_HEADER;
pub const CONFIRMER_NAME_MAX_CHARS: usize = 80;
pub const WINDOW_LIFETIME_S: u64 = 120;
pub const HOLD_S: u64 = 10;
pub const OPENS_PER_HOUR: usize = 5;
pub const OPEN_RATE_WINDOW_S: u16 = 3600;
pub const RECEIPT_LIFETIME_S: u64 = 86_400;
pub const STATUS_INTERVAL_S: u64 = 60;
pub const STATUS_FIRST_REQUEST_S: u64 = 5;
pub const TARGET_RELAY_DELAY_S: u64 = 3;

pub type Key = [u8; 32];
pub type Hash = [u8; 32];
pub type Nonce = [u8; 32];
pub type WindowId = [u8; 16];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leg {
    Direct,
    Relay,
}

/// This byte identifies the carrier and fixes both Noise roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    Direct = 0,
    DeviceRelay = 1,
    TargetRelay = 2,
}

impl Mode {
    pub fn device_initiates(self) -> bool {
        self != Self::TargetRelay
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Pair,
    Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeError {
    OwnKey,
    StatusRequiresDeviceInitiator,
}

/// Direct always starts at D. On a relay the lower key opens the pipe.
pub fn mode(leg: Leg, device_key: &Key, target_key: &Key) -> Result<Mode, ModeError> {
    use std::cmp::Ordering;
    match (leg, device_key.cmp(target_key)) {
        (_, Ordering::Equal) => Err(ModeError::OwnKey),
        (Leg::Direct, _) => Ok(Mode::Direct),
        (Leg::Relay, Ordering::Less) => Ok(Mode::DeviceRelay),
        (Leg::Relay, Ordering::Greater) => Ok(Mode::TargetRelay),
    }
}

/// The receiving listener can build this without knowing the initiator key.
/// Noise itself binds both authenticated keys into its final hash.
pub fn prologue(purpose: Purpose, mode: Mode) -> Result<Vec<u8>, ModeError> {
    let label = match (purpose, mode) {
        (Purpose::Pair, _) => PAIR_PROLOGUE,
        (Purpose::Status, Mode::TargetRelay) => {
            return Err(ModeError::StatusRequiresDeviceInitiator)
        }
        (Purpose::Status, _) => STATUS_PROLOGUE,
    };
    let mut bytes = label.to_vec();
    bytes.push(mode as u8);
    Ok(bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub id: WindowId,
    pub generation: NonZeroU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    pub window: Window,
    pub transcript_hash: Hash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Class {
    Phone = 1,
    App = 2,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Phone => "phone",
            Self::App => "app",
        }
    }

    fn parse(text: &str) -> Result<Self, FrameError> {
        match text {
            "phone" => Ok(Self::Phone),
            "app" => Ok(Self::App),
            _ => Err(FrameError::BadField),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmerName(String);

impl ConfirmerName {
    pub fn new(name: String) -> Result<Self, FrameError> {
        if name.trim().is_empty()
            || name.chars().count() > CONFIRMER_NAME_MAX_CHARS
            || crate::pairing::display_safe(&name) != name
        {
            return Err(FrameError::BadField);
        }
        Ok(Self(name))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub window: Window,
    pub class: Class,
    pub confirmer_key: Key,
    pub confirmer_name: ConfirmerName,
}

/// The exact values authenticated on one transport, with no machine ids.
pub struct Exchange<'a> {
    pub binding: &'a Binding,
    pub device_key: &'a Key,
    pub target_key: &'a Key,
    pub mode: Mode,
    pub handshake_hash: &'a Hash,
}

impl Exchange<'_> {
    fn context(&self) -> Vec<u8> {
        let binding = self.binding;
        let name = binding.confirmer_name.as_str().as_bytes();
        let mut bytes = PAIR_PROLOGUE.to_vec();
        bytes.extend(binding.window.id);
        bytes.extend(binding.window.generation.get().to_be_bytes());
        bytes.extend(binding.confirmer_key);
        bytes.extend(self.device_key);
        bytes.extend(self.target_key);
        bytes.extend([binding.class as u8, self.mode as u8]);
        bytes.extend((name.len() as u16).to_be_bytes());
        bytes.extend(name);
        bytes.extend(self.handshake_hash);
        bytes
    }

    pub fn commitment(&self, nonce_i: &Nonce) -> Hash {
        blake2s_256(&[COMMIT_LABEL, &self.context(), nonce_i])
    }

    /// Reject a bad reveal or the reflected/equal nonce case before computing a code.
    pub fn verify_reveal(&self, commit: &Hash, nonce_r: &Nonce, nonce_i: &Nonce) -> bool {
        nonce_i != nonce_r && bool::from(self.commitment(nonce_i).ct_eq(commit))
    }

    /// `commit`, responder nonce, and initiator reveal in wire order.
    /// Call this only after checking the reveal and the nonce inequality.
    pub fn transcript_hash(&self, commit: &Hash, nonce_r: &Nonce, nonce_i: &Nonce) -> Hash {
        blake2s_256(&[TRANSCRIPT_LABEL, &self.context(), commit, nonce_r, nonce_i])
    }
}

pub fn code_digest(transcript_hash: &Hash) -> Hash {
    blake2s_256(&[CODE_LABEL, transcript_hash])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Code(u32);

impl Code {
    pub fn value(self) -> u32 {
        self.0
    }

    pub fn digits(self) -> String {
        format!("{:06}", self.0)
    }

    pub fn render(self) -> String {
        render_pairing_code(self.0)
    }

    fn parse(text: &str) -> Result<Self, FrameError> {
        if text.len() != 6 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(FrameError::BadField);
        }
        Ok(Self(text.parse().expect("six ASCII digits")))
    }
}

pub fn code(transcript_hash: &Hash) -> Code {
    Code(PairingCode::from_digest(&code_digest(transcript_hash)).value())
}

/// Same double SHA-256 construction as QR attestation, in a separate domain.
pub fn attestation_client_data_hash(handshake_hash: &Hash) -> Hash {
    crate::pairing::ProofChallenge::remote_pairing(handshake_hash).client_data_hash()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Confirm,
    Decline,
}

impl Decision {
    fn as_str(self) -> &'static str {
        match self {
            Self::Confirm => "confirm",
            Self::Decline => "decline",
        }
    }
}

macro_rules! closed_codes {
    ($name:ident { $($variant:ident => $wire:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name { $($variant),+ }

        impl $name {
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $wire),+ }
            }

            fn parse(text: &str) -> Result<Self, FrameError> {
                match text {
                    $($wire => Ok(Self::$variant),)+
                    _ => Err(FrameError::BadField),
                }
            }
        }
    };
}

closed_codes!(RefusalCode {
    Declined => "fed_pairing_declined",
    Expired => "fed_pairing_expired",
    Busy => "fed_pairing_busy",
    TargetUnavailable => "fed_target_unavailable",
    NotPaired => "fed_not_paired",
    NotAllowed => "fed_not_allowed",
    NotAccountDevice => "fed_not_account_device",
    ClassNotAllowed => "fed_class_not_allowed",
});

closed_codes!(ByeCode {
    Failed => "fed_pairing_failed",
    Declined => "fed_pairing_declined",
    Expired => "fed_pairing_expired",
    ClassNotAllowed => "fed_class_not_allowed",
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryAfter(u16);

impl RetryAfter {
    pub fn new(seconds: u16) -> Result<Self, FrameError> {
        if !(1..=OPEN_RATE_WINDOW_S).contains(&seconds) {
            return Err(FrameError::BadField);
        }
        Ok(Self(seconds))
    }

    pub fn seconds(self) -> u16 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenRefusal {
    Plain(RefusalCode),
    HourlyLimit(RetryAfter),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlRefusal {
    Open(OpenRefusal),
    Window { window: Window, code: RefusalCode },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Granted {
        target_key: Key,
        /// The target daemon's machine name, bound at pairing when present.
        machine_id: Option<MachineId>,
    },
    NotGranted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoneOutcome {
    Granted,
    NotGranted,
}

impl DoneOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Granted => "granted",
            Self::NotGranted => "not_granted",
        }
    }
}

/// Only the encoding is checked here. The proof still needs App Attest verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    key_id: Hash,
    proof: Vec<u8>,
}

impl Attestation {
    pub fn new(key_id: Hash, proof: Vec<u8>) -> Result<Self, FrameError> {
        let overhead = crate::pairing::app_attest_pairing_header(&key_id, &[]).len();
        if 3 * (ATTESTATION_HEADER_MAX - overhead) / 4 < proof.len() {
            return Err(FrameError::HeaderTooLong);
        }
        Ok(Self { key_id, proof })
    }

    pub fn key_id(&self) -> &Hash {
        &self.key_id
    }

    pub fn proof(&self) -> &[u8] {
        &self.proof
    }
}

/// §3.10 frames, including the optional §3.6 phone attestation in its remote slot.
/// The ordinary-session frame types are not legal on pairing or status sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Open {
        device_key: Key,
        class: Class,
    },
    Opened(Window),
    Code {
        attempt: Attempt,
        code: Code,
    },
    Confirm {
        attempt: Attempt,
        decision: Decision,
    },
    Cancel(Window),
    Done {
        window: Window,
        outcome: DoneOutcome,
    },
    OpenRefused(OpenRefusal),
    WindowRefused {
        window: Window,
        code: RefusalCode,
    },
    Window(Binding),
    Commit(Hash),
    Nonce(Nonce),
    Reveal(Nonce),
    Attestation(Attestation),
    Match(bool),
    Status(Attempt),
    Result(Outcome),
    Bye(ByeCode),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Session {
    Computer,
    Ceremony(Mode),
    Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Participant {
    Confirmer,
    Device,
    Target,
}

/// Syntax errors, not refusal codes. Session state determines what to do with them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    Truncated,
    TrailingBytes,
    HeaderTooLong,
    Body,
    StrictJson,
    UnknownType,
    Members,
    BadField,
    UnexpectedAttestation,
    InvalidSlotTransition,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "remote pairing frame: {self:?}")
    }
}

impl std::error::Error for FrameError {}

fn window_fields(window: Window) -> String {
    format!(
        r#""window_id":"{}","generation":"{}""#,
        hex::encode(window.id),
        window.generation,
    )
}

fn attempt_fields(attempt: Attempt) -> String {
    format!(
        r#"{},"transcript_hash":"{}""#,
        window_fields(attempt.window),
        hex::encode(attempt.transcript_hash),
    )
}

impl Frame {
    /// Static vocabulary and direction check. Order, negotiated feature and
    /// roster class are separate checks that require session state.
    pub fn allowed_from(&self, session: Session, from: Participant) -> bool {
        use Participant::{Confirmer, Device, Target};
        match (session, self, from) {
            (Session::Ceremony(_), Self::Bye(ByeCode::ClassNotAllowed), Target) => false,
            (
                Session::Computer,
                Self::Open { .. } | Self::Confirm { .. } | Self::Cancel(_),
                Confirmer,
            )
            | (
                Session::Computer,
                Self::Opened(_)
                | Self::Code { .. }
                | Self::Done { .. }
                | Self::OpenRefused(_)
                | Self::WindowRefused { .. },
                Target,
            )
            | (Session::Ceremony(_), Self::Window(_) | Self::Result(_), Target)
            | (Session::Ceremony(_), Self::Attestation(_) | Self::Match(_), Device)
            | (Session::Ceremony(_), Self::Bye(_), Device | Target)
            | (Session::Status, Self::Result(_), Target)
            | (Session::Status, Self::Status(_), Device) => true,
            (Session::Ceremony(mode), Self::Commit(_) | Self::Reveal(_), Device | Target) => {
                (from == Device) == mode.device_initiates()
            }
            (Session::Ceremony(mode), Self::Nonce(_), Device | Target) => {
                (from == Target) == mode.device_initiates()
            }
            _ => false,
        }
    }

    pub fn header(&self) -> String {
        match self {
            Self::Open { device_key, class } => format!(
                r#"{{"type":"remote_pair_open","device_key":"{}","class":"{}"}}"#,
                hex::encode(device_key),
                class.as_str(),
            ),
            Self::Opened(window) => format!(
                r#"{{"type":"remote_pair_opened",{}}}"#,
                window_fields(*window)
            ),
            Self::Code { attempt, code } => format!(
                r#"{{"type":"remote_pair_code",{},"code":"{}"}}"#,
                attempt_fields(*attempt),
                code.digits(),
            ),
            Self::Confirm { attempt, decision } => format!(
                r#"{{"type":"remote_pair_confirm",{},"decision":"{}"}}"#,
                attempt_fields(*attempt),
                decision.as_str(),
            ),
            Self::Cancel(window) => format!(
                r#"{{"type":"remote_pair_cancel",{}}}"#,
                window_fields(*window)
            ),
            Self::Done { window, outcome } => format!(
                r#"{{"type":"remote_pair_done",{},"outcome":"{}"}}"#,
                window_fields(*window),
                outcome.as_str(),
            ),
            Self::OpenRefused(OpenRefusal::Plain(code)) => format!(
                r#"{{"type":"remote_pair_refused","code":"{}"}}"#,
                code.as_str(),
            ),
            Self::OpenRefused(OpenRefusal::HourlyLimit(retry)) => format!(
                r#"{{"type":"remote_pair_refused","code":"fed_pairing_busy","retry_after_s":{}}}"#,
                retry.0,
            ),
            Self::WindowRefused { window, code } => format!(
                r#"{{"type":"remote_pair_refused",{},"code":"{}"}}"#,
                window_fields(*window),
                code.as_str(),
            ),
            Self::Window(binding) => format!(
                r#"{{"type":"remote_pair_window",{},"class":"{}","confirmer_key":"{}","confirmer_name":{}}}"#,
                window_fields(binding.window),
                binding.class.as_str(),
                hex::encode(binding.confirmer_key),
                serde_json::to_string(binding.confirmer_name.as_str()).expect("JSON string"),
            ),
            Self::Commit(commit) => format!(
                r#"{{"type":"pair_commit","commit":"{}"}}"#,
                hex::encode(commit)
            ),
            Self::Nonce(nonce) => format!(
                r#"{{"type":"pair_nonce","nonce":"{}"}}"#,
                hex::encode(nonce)
            ),
            Self::Reveal(nonce) => format!(
                r#"{{"type":"pair_reveal","nonce":"{}"}}"#,
                hex::encode(nonce)
            ),
            Self::Attestation(attest) => {
                crate::pairing::app_attest_pairing_header(&attest.key_id, &attest.proof)
            }
            Self::Match(matched) => format!(r#"{{"type":"remote_pair_match","match":{matched}}}"#),
            Self::Status(attempt) => format!(
                r#"{{"type":"remote_pair_status",{}}}"#,
                attempt_fields(*attempt)
            ),
            Self::Result(Outcome::Granted {
                target_key,
                machine_id,
            }) => {
                let mut header = format!(
                    r#"{{"type":"remote_pair_result","outcome":"granted","target_key":"{}""#,
                    hex::encode(target_key),
                );
                if let Some(id) = machine_id {
                    header.push_str(r#","machine_id":""#);
                    header.push_str(&hex::encode(id));
                    header.push('"');
                }
                header.push('}');
                header
            }
            Self::Result(Outcome::NotGranted) => {
                r#"{"type":"remote_pair_result","outcome":"not_granted"}"#.into()
            }
            Self::Bye(code) => format!(r#"{{"type":"bye","code":"{}"}}"#, code.as_str()),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        crate::frame::encode_frame(self.header().as_bytes(), &[])
            .expect("bounded bodyless remote pairing frame")
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, FrameError> {
        let mut decoder = Decoder::new();
        let (used, frame) = decoder.feed(bytes)?;
        let Some(ReceivedFrame::Frame(frame)) = frame else {
            return Err(FrameError::Truncated);
        };
        if used != bytes.len() {
            return Err(FrameError::TrailingBytes);
        }
        Ok(frame)
    }

    /// For a frame whose caller already checked that `body_len` is zero.
    pub fn decode_header(header: &[u8]) -> Result<Self, FrameError> {
        let members = read_header(header, HEADER_MAX)?;
        let kind = text(&members, "type").map_err(|_| FrameError::UnknownType)?;
        parse_frame(kind, &members)
    }
}

fn read_header(header: &[u8], limit: usize) -> Result<Map<String, Value>, FrameError> {
    if header.len() > limit {
        return Err(FrameError::HeaderTooLong);
    }
    match crate::strict_json::parse(header).map_err(|_| FrameError::StrictJson)? {
        Value::Object(members) => Ok(members),
        _ => Err(FrameError::StrictJson),
    }
}

/// A frame that is a proof but can't earn the release-build mark is not a
/// malformed frame. That is an App Attest proof with invalid base64, or an
/// Android one with invalid base64, no certificate or too many. The receiver
/// consumes the proof slot, and the pairing is granted without the mark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceivedFrame {
    Frame(Frame),
    /// An Android proof in the slot, of which only the encoding is checked:
    /// DER certificates, the key's own first and the root last. Not a
    /// [`Frame`], because this module never writes one
    /// ([`crate::pairing::PairingProof::frame`] does).
    AndroidProof {
        chain: Vec<Vec<u8>>,
    },
    InvalidAttestation,
}

/// One bodyless frame at a time from the decrypted stream. The slot state
/// controls the header allocation before any header bytes are read.
#[derive(Default)]
pub struct Decoder {
    bytes: Vec<u8>,
    slot: AttestationSlot,
}

#[derive(Default, PartialEq, Eq)]
enum AttestationSlot {
    #[default]
    Unopened,
    Open,
    Spent,
}

impl Decoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Open T's receive slot after the reveal for a phone. The caller owns
    /// the handshake and reveal ordering; the decoder owns the slot budget.
    pub fn open_attestation_slot(&mut self, class: Class) -> Result<(), FrameError> {
        if class != Class::Phone || self.slot != AttestationSlot::Unopened || !self.bytes.is_empty()
        {
            return Err(FrameError::InvalidSlotTransition);
        }
        self.slot = AttestationSlot::Open;
        Ok(())
    }

    /// Return the consumed prefix and at most one decoded frame. Errors are
    /// terminal: the session closes without granting.
    pub fn feed(&mut self, mut input: &[u8]) -> Result<(usize, Option<ReceivedFrame>), FrameError> {
        let available = input.len();
        self.fill(&mut input, 4);
        let Ok(len) = read_u32(&self.bytes, 0) else {
            return Ok((available, None));
        };
        let len = len as usize;
        let in_slot = self.slot == AttestationSlot::Open;
        let max = if in_slot {
            ATTESTATION_HEADER_MAX
        } else {
            HEADER_MAX
        };
        if len > max {
            return Err(FrameError::HeaderTooLong);
        }
        self.fill(&mut input, 8 + len);
        let Ok(body_len) = read_u32(&self.bytes, 4 + len) else {
            return Ok((available, None));
        };
        if body_len != 0 {
            return Err(FrameError::Body);
        }
        let members = read_header(&self.bytes[4..4 + len], max)?;
        let kind = text(&members, "type").map_err(|_| FrameError::UnknownType)?;
        if kind != "pairing_attestation" && len > HEADER_MAX {
            return Err(FrameError::HeaderTooLong);
        }
        let frame = match (in_slot, kind) {
            (true, "pairing_attestation") => decode_attestation(&members)?,
            (true, "remote_pair_match" | "bye") | (false, _) => {
                ReceivedFrame::Frame(parse_frame(kind, &members)?)
            }
            (true, _) => return Err(FrameError::UnknownType),
        };
        if in_slot {
            self.slot = AttestationSlot::Spent;
        }
        self.bytes.clear();
        Ok((available - input.len(), Some(frame)))
    }

    fn fill(&mut self, input: &mut &[u8], len: usize) {
        let take = len.saturating_sub(self.bytes.len()).min(input.len());
        self.bytes.extend_from_slice(&input[..take]);
        *input = &input[take..];
    }
}

const WINDOW_FIELDS: &[&str] = &["type", "window_id", "generation"];
const ATTEMPT_FIELDS: &[&str] = &["type", "window_id", "generation", "transcript_hash"];

pub(crate) const CONTROL_TYPES: &[&str] = &[
    "remote_pair_open",
    "remote_pair_opened",
    "remote_pair_code",
    "remote_pair_confirm",
    "remote_pair_cancel",
    "remote_pair_done",
    "remote_pair_refused",
];

pub(crate) fn parse_frame(kind: &str, members: &Map<String, Value>) -> Result<Frame, FrameError> {
    match kind {
        "remote_pair_open" => {
            exact(members, &["type", "device_key", "class"])?;
            Ok(Frame::Open {
                device_key: hex_field(members, "device_key")?,
                class: Class::parse(text(members, "class")?)?,
            })
        }
        "remote_pair_opened" => {
            exact(members, WINDOW_FIELDS)?;
            Ok(Frame::Opened(parse_window(members)?))
        }
        "remote_pair_code" => {
            exact(
                members,
                &["type", "window_id", "generation", "transcript_hash", "code"],
            )?;
            Ok(Frame::Code {
                attempt: parse_attempt(members)?,
                code: Code::parse(text(members, "code")?)?,
            })
        }
        "remote_pair_confirm" => {
            exact(
                members,
                &[
                    "type",
                    "window_id",
                    "generation",
                    "transcript_hash",
                    "decision",
                ],
            )?;
            let decision = match text(members, "decision")? {
                "confirm" => Decision::Confirm,
                "decline" => Decision::Decline,
                _ => return Err(FrameError::BadField),
            };
            Ok(Frame::Confirm {
                attempt: parse_attempt(members)?,
                decision,
            })
        }
        "remote_pair_cancel" => {
            exact(members, WINDOW_FIELDS)?;
            Ok(Frame::Cancel(parse_window(members)?))
        }
        "remote_pair_done" => {
            exact(members, &["type", "window_id", "generation", "outcome"])?;
            let outcome = match text(members, "outcome")? {
                "granted" => DoneOutcome::Granted,
                "not_granted" => DoneOutcome::NotGranted,
                _ => return Err(FrameError::BadField),
            };
            Ok(Frame::Done {
                window: parse_window(members)?,
                outcome,
            })
        }
        "remote_pair_refused" => parse_refusal(members),
        "remote_pair_window" => {
            exact(
                members,
                &[
                    "type",
                    "window_id",
                    "generation",
                    "class",
                    "confirmer_key",
                    "confirmer_name",
                ],
            )?;
            Ok(Frame::Window(Binding {
                window: parse_window(members)?,
                class: Class::parse(text(members, "class")?)?,
                confirmer_key: hex_field(members, "confirmer_key")?,
                confirmer_name: ConfirmerName::new(text(members, "confirmer_name")?.to_owned())?,
            }))
        }
        "pair_commit" => {
            exact(members, &["type", "commit"])?;
            Ok(Frame::Commit(hex_field(members, "commit")?))
        }
        "pair_nonce" | "pair_reveal" => {
            exact(members, &["type", "nonce"])?;
            let nonce = hex_field(members, "nonce")?;
            Ok(if kind == "pair_nonce" {
                Frame::Nonce(nonce)
            } else {
                Frame::Reveal(nonce)
            })
        }
        "pairing_attestation" => Err(FrameError::UnexpectedAttestation),
        "remote_pair_match" => {
            exact(members, &["type", "match"])?;
            Ok(Frame::Match(
                members["match"].as_bool().ok_or(FrameError::BadField)?,
            ))
        }
        "remote_pair_status" => {
            exact(members, ATTEMPT_FIELDS)?;
            Ok(Frame::Status(parse_attempt(members)?))
        }
        "remote_pair_result" => match text(members, "outcome")? {
            "granted" => {
                let machine_id = if members.contains_key("machine_id") {
                    exact(members, &["type", "outcome", "target_key", "machine_id"])?;
                    let id = text(members, "machine_id")?;
                    if !valid_machine_id(id) {
                        return Err(FrameError::BadField);
                    }
                    Some(decode_lower_hex(id).ok_or(FrameError::BadField)?)
                } else {
                    exact(members, &["type", "outcome", "target_key"])?;
                    None
                };
                Ok(Frame::Result(Outcome::Granted {
                    target_key: hex_field(members, "target_key")?,
                    machine_id,
                }))
            }
            "not_granted" => {
                exact(members, &["type", "outcome"])?;
                Ok(Frame::Result(Outcome::NotGranted))
            }
            _ => Err(FrameError::BadField),
        },
        "bye" => {
            exact(members, &["type", "code"])?;
            Ok(Frame::Bye(ByeCode::parse(text(members, "code")?)?))
        }
        _ => Err(FrameError::UnknownType),
    }
}

fn parse_refusal(members: &Map<String, Value>) -> Result<Frame, FrameError> {
    if members.contains_key("retry_after_s") {
        exact(members, &["type", "code", "retry_after_s"])?;
        if text(members, "code")? != RefusalCode::Busy.as_str() {
            return Err(FrameError::BadField);
        }
        let seconds = members["retry_after_s"]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .ok_or(FrameError::BadField)?;
        return Ok(Frame::OpenRefused(OpenRefusal::HourlyLimit(
            RetryAfter::new(seconds)?,
        )));
    }
    if members.contains_key("window_id") || members.contains_key("generation") {
        exact(members, &["type", "window_id", "generation", "code"])?;
        Ok(Frame::WindowRefused {
            window: parse_window(members)?,
            code: RefusalCode::parse(text(members, "code")?)?,
        })
    } else {
        exact(members, &["type", "code"])?;
        Ok(Frame::OpenRefused(OpenRefusal::Plain(RefusalCode::parse(
            text(members, "code")?,
        )?)))
    }
}

fn parse_window(members: &Map<String, Value>) -> Result<Window, FrameError> {
    let generation = text(members, "generation")?;
    if generation.starts_with('0') || !generation.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FrameError::BadField);
    }
    Ok(Window {
        id: hex_field(members, "window_id")?,
        generation: generation.parse().map_err(|_| FrameError::BadField)?,
    })
}

fn parse_attempt(members: &Map<String, Value>) -> Result<Attempt, FrameError> {
    Ok(Attempt {
        window: parse_window(members)?,
        transcript_hash: hex_field(members, "transcript_hash")?,
    })
}

fn read_u32(bytes: &[u8], at: usize) -> Result<u32, FrameError> {
    let field = bytes.get(at..at + 4).ok_or(FrameError::Truncated)?;
    Ok(u32::from_le_bytes(field.try_into().expect("four bytes")))
}

fn exact(members: &Map<String, Value>, names: &[&str]) -> Result<(), FrameError> {
    if members.len() == names.len() && names.iter().all(|key| members.contains_key(*key)) {
        Ok(())
    } else {
        Err(FrameError::Members)
    }
}

fn text<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a str, FrameError> {
    members
        .get(name)
        .and_then(Value::as_str)
        .ok_or(FrameError::BadField)
}

fn hex_field<const N: usize>(
    members: &Map<String, Value>,
    name: &str,
) -> Result<[u8; N], FrameError> {
    decode_lower_hex(text(members, name)?).ok_or(FrameError::BadField)
}

fn decode_attestation(members: &Map<String, Value>) -> Result<ReceivedFrame, FrameError> {
    // A proof without `format` is App Attest.
    if members.contains_key("format") {
        exact(members, &["type", "format", "chain"])?;
        if text(members, "format")? != crate::pairing::ANDROID_PROOF_FORMAT {
            return Err(FrameError::BadField);
        }
        let chain = members["chain"]
            .as_array()
            .and_then(|chain| chain.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
            .ok_or(FrameError::BadField)?;
        return Ok(
            match crate::pairing::decode_android_chain(chain.into_iter()) {
                Some(chain) => ReceivedFrame::AndroidProof { chain },
                None => ReceivedFrame::InvalidAttestation,
            },
        );
    }
    exact(members, &["type", "key_id", "attestation"])?;
    let key_id = text(members, "key_id")?;
    let proof = text(members, "attestation")?;
    let (Ok(key_id), Ok(proof)) = (
        URL_SAFE_NO_PAD.decode(key_id),
        URL_SAFE_NO_PAD.decode(proof),
    ) else {
        return Ok(ReceivedFrame::InvalidAttestation);
    };
    let Ok(key_id) = key_id.try_into() else {
        return Ok(ReceivedFrame::InvalidAttestation);
    };
    Ok(ReceivedFrame::Frame(Frame::Attestation(Attestation::new(
        key_id, proof,
    )?)))
}

#[cfg(test)]
#[path = "remote_pair_tests.rs"]
mod tests;

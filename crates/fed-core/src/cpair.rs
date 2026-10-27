//! Computer pairing sessions (fed-wire §3.8): the pure parts.
//!
//! Two computers pair by comparing a six-digit code. The code comes from a
//! commit/reveal exchange run inside a Noise IK session under its own prologue:
//! the dialer commits to a random nonce before it sees the acceptor's, so a man
//! in the middle gets one blind guess per run.
//!
//! This module holds only what both ends must compute identically: the
//! commitment and code derivations, the code's rendering, the dialer-role rule
//! and the strict codec for the session's frames. It performs no I/O, keeps no
//! window and writes no store; the session runtime owns all of that.
//!
//! The `computer-pairing-v1` vectors (`test-vectors/computer-pairing-v1/`) pin
//! every output here, and an independent Python implementation checks them.

use std::fmt;

use serde_json::{Map, Value};
use snow::{
    params::HashChoice,
    resolvers::{CryptoResolver, DefaultResolver},
};

/// Same Noise pattern as an ordinary session (fed-wire §3.1).
pub const CPAIR_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
/// The prologue that keeps a computer pairing session from ever being taken for
/// an ordinary one, in either direction (24 ASCII bytes, no NUL).
pub const CPAIR_PROLOGUE: &[u8] = b"subc-fed/1 computer-pair";
/// Handshake message sizes with empty payloads, as for §3.1.
pub const MESSAGE_1_LEN: usize = 96;
pub const MESSAGE_2_LEN: usize = 48;

/// Domain label for the dialer's commitment.
pub const COMMIT_LABEL: &[u8] = b"ck-cpair-commit-v1";
/// Domain label for the six-digit code.
pub const CODE_LABEL: &[u8] = b"ck-cpair-code-v1";

pub const HASH_LEN: usize = 32;
pub const NONCE_LEN: usize = 32;
pub const MACHINE_ID_LEN: usize = 16;
/// `COMMIT_LABEL ‖ h ‖ N_I ‖ mid_I`.
pub const COMMIT_INPUT_LEN: usize = 18 + HASH_LEN + NONCE_LEN + MACHINE_ID_LEN;
/// `CODE_LABEL ‖ h ‖ N_I ‖ N_R ‖ mid_I ‖ mid_R`.
pub const CODE_INPUT_LEN: usize = 16 + HASH_LEN + 2 * NONCE_LEN + 2 * MACHINE_ID_LEN;
/// The code is the digest prefix reduced modulo this value: six digits.
pub const CODE_MODULUS: u64 = 1_000_000;

/// A pairing frame header longer than this is refused before it is parsed.
/// The longest legal header is well under half of it.
pub const CPAIR_HEADER_MAX: usize = 512;
/// A window's lifetime from opening.
pub const WINDOW_LIFETIME_MS: u64 = 300_000;
/// Time allowed for both operators to answer, measured from the claim.
pub const CONFIRM_DEADLINE_MS: u64 = 120_000;

pub type HandshakeHash = [u8; HASH_LEN];
pub type Nonce = [u8; NONCE_LEN];
pub type MachineId = [u8; MACHINE_ID_LEN];
pub type Commitment = [u8; HASH_LEN];

fn blake2s_256(input: &[u8]) -> [u8; 32] {
    let mut hash = DefaultResolver
        .resolve_hash(&HashChoice::Blake2s)
        .expect("transport enables BLAKE2s");
    hash.input(input);
    let mut digest = [0; 32];
    hash.result(&mut digest);
    digest
}

/// The exact bytes the commitment hashes: raw bytes, the label without a
/// terminator.
pub fn commit_input(h: &HandshakeHash, n_i: &Nonce, mid_i: &MachineId) -> [u8; COMMIT_INPUT_LEN] {
    let mut out = [0; COMMIT_INPUT_LEN];
    let parts: [&[u8]; 4] = [COMMIT_LABEL, h, n_i, mid_i];
    fill(&mut out, &parts);
    out
}

/// The exact bytes the code hashes.
pub fn code_input(
    h: &HandshakeHash,
    n_i: &Nonce,
    n_r: &Nonce,
    mid_i: &MachineId,
    mid_r: &MachineId,
) -> [u8; CODE_INPUT_LEN] {
    let mut out = [0; CODE_INPUT_LEN];
    let parts: [&[u8]; 6] = [CODE_LABEL, h, n_i, n_r, mid_i, mid_r];
    fill(&mut out, &parts);
    out
}

fn fill(out: &mut [u8], parts: &[&[u8]]) {
    let mut at = 0;
    for part in parts {
        out[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    assert_eq!(at, out.len(), "fixed-length derivation input");
}

/// `c = BLAKE2s-256("ck-cpair-commit-v1" ‖ h ‖ N_I ‖ mid_I)`, unkeyed.
pub fn commitment(h: &HandshakeHash, n_i: &Nonce, mid_i: &MachineId) -> Commitment {
    blake2s_256(&commit_input(h, n_i, mid_i))
}

/// The acceptor's check of the dialer's reveal against its earlier commitment.
/// A mismatch ends the attempt with `fed_pairing_failed`. The comparison reads
/// every byte whatever the first difference is.
pub fn commit_matches(
    commit: &Commitment,
    h: &HandshakeHash,
    n_i: &Nonce,
    mid_i: &MachineId,
) -> bool {
    let expected = commitment(h, n_i, mid_i);
    expected
        .iter()
        .zip(commit)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// The six-digit code both operators compare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingCode(u32);

impl PairingCode {
    /// Reduce a code digest: its first 8 bytes as a big-endian u64, modulo
    /// 10^6. The rest of the digest is unused.
    pub fn from_digest(digest: &[u8; 32]) -> Self {
        let prefix = u64::from_be_bytes(digest[..8].try_into().expect("eight bytes"));
        Self((prefix % CODE_MODULUS) as u32)
    }

    pub fn value(self) -> u32 {
        self.0
    }

    /// Two zero-padded groups of three digits, for example `082 917`.
    pub fn render(self) -> String {
        format!("{:03} {:03}", self.0 / 1000, self.0 % 1000)
    }
}

impl fmt::Display for PairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render())
    }
}

/// The code digest, `BLAKE2s-256("ck-cpair-code-v1" ‖ h ‖ N_I ‖ N_R ‖ mid_I ‖ mid_R)`.
pub fn code_digest(
    h: &HandshakeHash,
    n_i: &Nonce,
    n_r: &Nonce,
    mid_i: &MachineId,
    mid_r: &MachineId,
) -> [u8; 32] {
    blake2s_256(&code_input(h, n_i, n_r, mid_i, mid_r))
}

/// The code for one exchange. `I` is always the dialer (Noise initiator) and
/// `R` the acceptor, on both ends.
pub fn code(
    h: &HandshakeHash,
    n_i: &Nonce,
    n_r: &Nonce,
    mid_i: &MachineId,
    mid_r: &MachineId,
) -> PairingCode {
    PairingCode::from_digest(&code_digest(h, n_i, n_r, mid_i, mid_r))
}

/// Which end of a computer pairing a computer plays, frozen when its window opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Dials the peer and never accepts an inbound pairing session.
    Dialer,
    /// Accepts the peer's pairing session and never dials.
    Acceptor,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dialer => "dialer",
            Self::Acceptor => "acceptor",
        }
    }
}

/// A window naming this computer's own key is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnKeyError;

impl fmt::Display for OwnKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a computer cannot pair with its own key")
    }
}

impl std::error::Error for OwnKeyError {}

/// The computer whose static public key is lower, compared bytewise as
/// unsigned bytes from the first, dials; the other accepts. Equal keys mean the
/// window names this computer itself, which is refused.
pub fn role(own_key: &[u8; 32], peer_key: &[u8; 32]) -> Result<Role, OwnKeyError> {
    match own_key.cmp(peer_key) {
        std::cmp::Ordering::Less => Ok(Role::Dialer),
        std::cmp::Ordering::Greater => Ok(Role::Acceptor),
        std::cmp::Ordering::Equal => Err(OwnKeyError),
    }
}

/// The codes a `bye` may carry on a computer pairing session. A session that
/// never exchanged `hello` has no ordinary close codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByeCode {
    /// Any failure of the exchange: an out-of-order, repeated or malformed
    /// frame, a commitment that does not match, lost window ownership, or a
    /// grant whose pinned coordinates no longer hold.
    Failed,
    /// An operator answered "They don't match".
    Declined,
    /// No answer within the confirmation deadline, or the window ended.
    Expired,
}

impl ByeCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "fed_pairing_failed",
            Self::Declined => "fed_pairing_declined",
            Self::Expired => "fed_pairing_expired",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "fed_pairing_failed" => Some(Self::Failed),
            "fed_pairing_declined" => Some(Self::Declined),
            "fed_pairing_expired" => Some(Self::Expired),
            _ => None,
        }
    }
}

/// One frame of a computer pairing session. Every frame is bodyless.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpairFrame {
    /// Dialer → acceptor, first: the commitment `c`.
    Commit { commit: Commitment },
    /// Acceptor → dialer: `N_R` and `mid_R`.
    Nonce { nonce: Nonce, machine_id: MachineId },
    /// Dialer → acceptor: `N_I` and `mid_I`.
    Reveal { nonce: Nonce, machine_id: MachineId },
    /// Either way, once: the sender's operator's answer.
    Confirm { matched: bool },
    /// Either way, informational: the sender's grant is durably committed.
    Granted,
    /// Either way: the attempt ended.
    Bye(ByeCode),
}

/// Why a pairing frame was refused. Every refusal ends the attempt with
/// `fed_pairing_failed`; the variants only name the reason for tests and logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpairFrameError {
    /// Fewer bytes than the length fields declare.
    Truncated,
    /// Bytes after the one frame.
    TrailingBytes,
    /// `header_len` above [`CPAIR_HEADER_MAX`].
    HeaderTooLong,
    /// A nonzero `body_len`.
    Body,
    /// The header is not §5.0 strict JSON with an object at the top.
    StrictJson,
    /// `type` is missing, not a string, or not a pairing type.
    UnknownType,
    /// A member is missing or an extra member is present.
    Members,
    /// A member has the wrong JSON type or a value outside its rule.
    BadField,
}

impl CpairFrameError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Truncated => "truncated",
            Self::TrailingBytes => "trailing_bytes",
            Self::HeaderTooLong => "header_too_long",
            Self::Body => "body",
            Self::StrictJson => "strict_json",
            Self::UnknownType => "unknown_type",
            Self::Members => "members",
            Self::BadField => "bad_field",
        }
    }
}

impl fmt::Display for CpairFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "computer pairing frame refused: {}", self.as_str())
    }
}

impl std::error::Error for CpairFrameError {}

impl CpairFrame {
    /// The frame's `type` member.
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Commit { .. } => "pair_commit",
            Self::Nonce { .. } => "pair_nonce",
            Self::Reveal { .. } => "pair_reveal",
            Self::Confirm { .. } => "pair_confirm",
            Self::Granted => "pairing_result",
            Self::Bye(_) => "bye",
        }
    }

    /// The canonical header bytes: members in the order fed-wire §3.8 lists
    /// them, no whitespace, lowercase hex.
    pub fn header(&self) -> String {
        let kind = self.type_name();
        match self {
            Self::Commit { commit } => {
                format!(r#"{{"type":"{kind}","commit":"{}"}}"#, hex::encode(commit))
            }
            Self::Nonce { nonce, machine_id } | Self::Reveal { nonce, machine_id } => format!(
                r#"{{"type":"{kind}","nonce":"{}","machine_id":"{}"}}"#,
                hex::encode(nonce),
                hex::encode(machine_id)
            ),
            Self::Confirm { matched } => format!(r#"{{"type":"{kind}","match":{matched}}}"#),
            Self::Granted => format!(r#"{{"type":"{kind}","outcome":"granted"}}"#),
            Self::Bye(code) => format!(r#"{{"type":"{kind}","code":"{}"}}"#, code.as_str()),
        }
    }

    /// One whole fed-frame: `u32 header_len (LE) ‖ header ‖ u32 body_len (LE)`
    /// with `body_len` 0.
    pub fn encode(&self) -> Vec<u8> {
        crate::frame::encode_frame(self.header().as_bytes(), &[])
            .expect("fixed, bodyless pairing frame")
    }

    /// Decode exactly one fed-frame of a computer pairing session.
    pub fn decode(bytes: &[u8]) -> Result<Self, CpairFrameError> {
        let header_len = read_u32(bytes, 0)? as usize;
        if header_len > CPAIR_HEADER_MAX {
            return Err(CpairFrameError::HeaderTooLong);
        }
        let header = bytes
            .get(4..4 + header_len)
            .ok_or(CpairFrameError::Truncated)?;
        let body_len = read_u32(bytes, 4 + header_len)?;
        if body_len != 0 {
            return Err(CpairFrameError::Body);
        }
        if bytes.len() != 8 + header_len {
            return Err(CpairFrameError::TrailingBytes);
        }
        Self::decode_header(header)
    }

    /// Decode a header already split from its frame, whose `body_len` the
    /// caller has checked is 0.
    pub fn decode_header(header: &[u8]) -> Result<Self, CpairFrameError> {
        if header.len() > CPAIR_HEADER_MAX {
            return Err(CpairFrameError::HeaderTooLong);
        }
        let value = crate::strict_json::parse(header).map_err(|_| CpairFrameError::StrictJson)?;
        let Value::Object(members) = value else {
            return Err(CpairFrameError::StrictJson);
        };
        let kind = match members.get("type") {
            Some(Value::String(kind)) => kind.as_str(),
            _ => return Err(CpairFrameError::UnknownType),
        };
        match kind {
            "pair_commit" => {
                exact_members(&members, &["type", "commit"])?;
                Ok(Self::Commit {
                    commit: hex_field(&members, "commit")?,
                })
            }
            "pair_nonce" | "pair_reveal" => {
                exact_members(&members, &["type", "nonce", "machine_id"])?;
                let nonce = hex_field(&members, "nonce")?;
                let machine_id = hex_field(&members, "machine_id")?;
                Ok(if kind == "pair_nonce" {
                    Self::Nonce { nonce, machine_id }
                } else {
                    Self::Reveal { nonce, machine_id }
                })
            }
            "pair_confirm" => {
                exact_members(&members, &["type", "match"])?;
                match members.get("match") {
                    Some(Value::Bool(matched)) => Ok(Self::Confirm { matched: *matched }),
                    _ => Err(CpairFrameError::BadField),
                }
            }
            "pairing_result" => {
                exact_members(&members, &["type", "outcome"])?;
                match members.get("outcome") {
                    Some(Value::String(outcome)) if outcome == "granted" => Ok(Self::Granted),
                    _ => Err(CpairFrameError::BadField),
                }
            }
            "bye" => {
                exact_members(&members, &["type", "code"])?;
                match members.get("code") {
                    Some(Value::String(code)) => ByeCode::parse(code)
                        .map(Self::Bye)
                        .ok_or(CpairFrameError::BadField),
                    _ => Err(CpairFrameError::BadField),
                }
            }
            _ => Err(CpairFrameError::UnknownType),
        }
    }
}

fn read_u32(bytes: &[u8], at: usize) -> Result<u32, CpairFrameError> {
    let field = bytes.get(at..at + 4).ok_or(CpairFrameError::Truncated)?;
    Ok(u32::from_le_bytes(field.try_into().expect("four bytes")))
}

fn exact_members(members: &Map<String, Value>, names: &[&str]) -> Result<(), CpairFrameError> {
    if members.len() == names.len() && names.iter().all(|name| members.contains_key(*name)) {
        Ok(())
    } else {
        Err(CpairFrameError::Members)
    }
}

/// A fixed-length byte field: exactly `2 × N` lowercase hex characters.
fn hex_field<const N: usize>(
    members: &Map<String, Value>,
    name: &str,
) -> Result<[u8; N], CpairFrameError> {
    let Some(Value::String(text)) = members.get(name) else {
        return Err(CpairFrameError::BadField);
    };
    if text.len() != 2 * N || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(CpairFrameError::BadField);
    }
    let mut out = [0; N];
    hex::decode_to_slice(text, &mut out).map_err(|_| CpairFrameError::BadField)?;
    Ok(out)
}

#[cfg(test)]
mod tests;

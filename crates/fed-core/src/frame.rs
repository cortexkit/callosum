//! Fed-frame codec and binding header schemas (fed-wire §5, §6).
//!
//! Frames ride the decrypted logical byte stream one [`NoiseSession`]
//! (crate::transport) produces per direction:
//!
//! ```text
//! u32 header_len (LE) || header JSON || u32 body_len (LE) || body bytes
//! ```
//!
//! [`FrameAssembler`] is a pure push-parser: feed it decrypted bytes, take
//! completed frames out. It enforces the §5 caps *before buffering past
//! them* and knows nothing about sessions, IO, or time — the assembly
//! timeout (§9) is the caller's clock, exposed via [`FrameAssembler::in_progress`].

use std::{error::Error, fmt};

use serde_json::Value;

use crate::strict_json::{self, StrictJsonError, MAX_SAFE_INT};

/// Hard cap on the header segment (fed-wire §5).
pub const MAX_HEADER_LEN: usize = 65_536;

/// One decoded fed-frame: a validated header and its raw body bytes.
#[derive(Debug, Clone, PartialEq)]
pub struct FedFrame {
    pub header: FedHeader,
    pub body: Vec<u8>,
}

/// End-to-end effect correlation key (fed-wire §8.2). The origin pubkey
/// component is the session's authenticated static, never a wire field.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EffectRef {
    pub incarnation: String,
    pub seq: u64,
}

/// Non-terminal / terminal relay kinds for `call_frame` (fed-wire §8.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallFrameKind {
    Response,
    Error,
    Push,
    StreamData,
    StreamEnd,
}

impl CallFrameKind {
    /// Terminal frames settle the effect (§8.5).
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Response | Self::Error)
    }

    fn from_str(s: &str) -> Option<Self> {
        Some(match s {
            "response" => Self::Response,
            "error" => Self::Error,
            "push" => Self::Push,
            "stream_data" => Self::StreamData,
            "stream_end" => Self::StreamEnd,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Response => "response",
            Self::Error => "error",
            Self::Push => "push",
            Self::StreamData => "stream_data",
            Self::StreamEnd => "stream_end",
        }
    }
}

/// A validated fed-frame header (fed-wire §5.1 registry + §5.0 schemas).
///
/// `Unknown` survives validation by design: unknown types are ignored, not
/// errors (§5) — but their body_len is still cap-checked by the assembler.
#[derive(Debug, Clone, PartialEq)]
pub enum FedHeader {
    Hello(HelloHeader),
    Bye {
        code: String,
        message: Option<String>,
    },
    Keepalive,
    Catalog {
        generation: u64,
    },
    Call {
        effect: EffectRef,
        module: String,
        deadline_ms: u64,
    },
    CallFrame {
        effect: EffectRef,
        kind: CallFrameKind,
        binary: bool,
        last: bool,
    },
    CallCancel {
        effect: EffectRef,
    },
    /// A type this implementation does not know. Ignored per §5/§11.
    Unknown {
        type_name: String,
    },
}

impl FedHeader {
    /// Whether this type carries a body (fed-wire §5.1). Unknown types may
    /// carry one (a future feature-gated type could); the assembler only
    /// cap-checks it.
    pub fn allows_body(&self) -> bool {
        matches!(
            self,
            Self::Catalog { .. }
                | Self::Call { .. }
                | Self::CallFrame { .. }
                | Self::Unknown { .. }
        )
    }
}

/// hello negotiation payload (fed-wire §6).
#[derive(Debug, Clone, PartialEq)]
pub struct HelloHeader {
    pub versions: Vec<u64>,
    pub features: Vec<String>,
    pub max_body_bytes: u64,
    pub max_in_flight: u64,
    pub keepalive_interval_ms: u64,
    pub incarnation: String,
    pub device_name: Option<String>,
}

/// The inner protocol version this implementation speaks.
pub const INNER_VERSION: u64 = 1;

impl HelloHeader {
    /// Range-validate an inbound hello (fed-wire §6 valid ranges). A failure
    /// here answers `bye {code:"fed_limits_unsupported"}`.
    pub fn validate_ranges(&self) -> Result<(), HelloRangeError> {
        fn range(field: &'static str, v: u64, min: u64, max: u64) -> Result<(), HelloRangeError> {
            if (min..=max).contains(&v) {
                Ok(())
            } else {
                Err(HelloRangeError::OutOfRange { field, value: v })
            }
        }
        use crate::profile::{
            MAX_KEEPALIVE_MS, MAX_MAX_BODY_BYTES, MAX_MAX_IN_FLIGHT, MIN_KEEPALIVE_MS,
            MIN_MAX_BODY_BYTES, MIN_MAX_IN_FLIGHT,
        };
        range(
            "max_body_bytes",
            self.max_body_bytes,
            MIN_MAX_BODY_BYTES,
            MAX_MAX_BODY_BYTES,
        )?;
        range(
            "max_in_flight",
            self.max_in_flight,
            MIN_MAX_IN_FLIGHT,
            MAX_MAX_IN_FLIGHT,
        )?;
        range(
            "keepalive_interval_ms",
            self.keepalive_interval_ms,
            MIN_KEEPALIVE_MS,
            MAX_KEEPALIVE_MS,
        )?;
        if self.versions.is_empty() || self.versions.len() > 16 {
            return Err(HelloRangeError::BadVersions);
        }
        if self.features.len() > 64 {
            return Err(HelloRangeError::TooManyFeatures);
        }
        if let Some(name) = &self.device_name {
            if name.len() > 256 {
                return Err(HelloRangeError::DeviceNameTooLong);
            }
        }
        if !valid_uuid(&self.incarnation) {
            return Err(HelloRangeError::BadIncarnation);
        }
        Ok(())
    }

    /// Effective inner version: highest common entry (fed-wire §6), or None →
    /// `bye {code:"fed_version_unsupported"}`.
    pub fn negotiate_version(&self, ours: &[u64]) -> Option<u64> {
        self.versions
            .iter()
            .filter(|v| ours.contains(v))
            .max()
            .copied()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloRangeError {
    OutOfRange { field: &'static str, value: u64 },
    BadVersions,
    TooManyFeatures,
    DeviceNameTooLong,
    BadIncarnation,
}

impl fmt::Display for HelloRangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfRange { field, value } => {
                write!(f, "hello {field} = {value} outside the accepted range")
            }
            Self::BadVersions => write!(f, "hello versions must have 1-16 entries"),
            Self::TooManyFeatures => write!(f, "hello features exceed 64 entries"),
            Self::DeviceNameTooLong => write!(f, "hello device_name exceeds 256 bytes"),
            Self::BadIncarnation => write!(f, "hello incarnation is not a UUID"),
        }
    }
}

impl Error for HelloRangeError {}

/// Lowercase hyphenated UUID shape: 8-4-4-4-12 lowercase hex.
pub fn valid_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, b) in bytes.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if *b != b'-' {
                    return false;
                }
            }
            _ => {
                if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
                    return false;
                }
            }
        }
    }
    true
}

/// Parse and schema-validate a header document (fed-wire §5.0: binding
/// schemas — a known type missing a required field or failing a type/range
/// check is a protocol violation, never a guess).
pub fn parse_header(bytes: &[u8]) -> Result<FedHeader, HeaderError> {
    let doc = strict_json::parse(bytes).map_err(HeaderError::Json)?;
    let obj = doc.as_object().expect("strict parse guarantees an object");

    let type_name = require_str(obj, "type")?;
    Ok(match type_name {
        "hello" => FedHeader::Hello(HelloHeader {
            versions: require_u64_array(obj, "versions")?,
            features: require_str_array(obj, "features")?,
            max_body_bytes: require_safe_int(obj, "max_body_bytes")?,
            max_in_flight: require_safe_int(obj, "max_in_flight")?,
            keepalive_interval_ms: require_safe_int(obj, "keepalive_interval_ms")?,
            incarnation: require_str(obj, "incarnation")?.to_string(),
            device_name: optional_str(obj, "device_name")?.map(str::to_string),
        }),
        "bye" => FedHeader::Bye {
            code: require_str(obj, "code")?.to_string(),
            message: optional_str(obj, "message")?.map(str::to_string),
        },
        "keepalive" => FedHeader::Keepalive,
        "catalog" => FedHeader::Catalog {
            generation: require_safe_int(obj, "generation")?,
        },
        "call" => FedHeader::Call {
            effect: require_effect(obj)?,
            module: require_str(obj, "module")?.to_string(),
            deadline_ms: {
                let v = require_safe_int(obj, "deadline_ms")?;
                if !(crate::profile::MIN_DEADLINE_MS..=crate::profile::MAX_DEADLINE_MS).contains(&v)
                {
                    return Err(HeaderError::FieldRange {
                        field: "deadline_ms",
                    });
                }
                v
            },
        },
        "call_frame" => FedHeader::CallFrame {
            effect: require_effect(obj)?,
            kind: {
                let k = require_str(obj, "k")?;
                CallFrameKind::from_str(k).ok_or(HeaderError::FieldRange { field: "k" })?
            },
            binary: require_bool(obj, "binary")?,
            last: require_bool(obj, "last")?,
        },
        "call_cancel" => FedHeader::CallCancel {
            effect: require_effect(obj)?,
        },
        other => FedHeader::Unknown {
            type_name: other.to_string(),
        },
    })
}

type Obj = serde_json::Map<String, Value>;

fn require_field<'a>(obj: &'a Obj, field: &'static str) -> Result<&'a Value, HeaderError> {
    obj.get(field).ok_or(HeaderError::MissingField { field })
}

fn require_str<'a>(obj: &'a Obj, field: &'static str) -> Result<&'a str, HeaderError> {
    require_field(obj, field)?
        .as_str()
        .ok_or(HeaderError::FieldType { field })
}

fn optional_str<'a>(obj: &'a Obj, field: &'static str) -> Result<Option<&'a str>, HeaderError> {
    match obj.get(field) {
        None => Ok(None),
        Some(v) => v.as_str().map(Some).ok_or(HeaderError::FieldType { field }),
    }
}

fn require_bool(obj: &Obj, field: &'static str) -> Result<bool, HeaderError> {
    require_field(obj, field)?
        .as_bool()
        .ok_or(HeaderError::FieldType { field })
}

/// §5.0: non-negative integer < 2^53. Floats, negatives, and big ints all
/// fail the same way — never clamped.
fn require_safe_int(obj: &Obj, field: &'static str) -> Result<u64, HeaderError> {
    let v = require_field(obj, field)?;
    let n = v.as_u64().ok_or(HeaderError::FieldType { field })?;
    if n > MAX_SAFE_INT {
        return Err(HeaderError::FieldRange { field });
    }
    Ok(n)
}

fn require_u64_array(obj: &Obj, field: &'static str) -> Result<Vec<u64>, HeaderError> {
    let arr = require_field(obj, field)?
        .as_array()
        .ok_or(HeaderError::FieldType { field })?;
    arr.iter()
        .map(|v| {
            v.as_u64()
                .filter(|n| *n <= MAX_SAFE_INT)
                .ok_or(HeaderError::FieldType { field })
        })
        .collect()
}

fn require_str_array(obj: &Obj, field: &'static str) -> Result<Vec<String>, HeaderError> {
    let arr = require_field(obj, field)?
        .as_array()
        .ok_or(HeaderError::FieldType { field })?;
    arr.iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .ok_or(HeaderError::FieldType { field })
        })
        .collect()
}

fn require_effect(obj: &Obj) -> Result<EffectRef, HeaderError> {
    let effect = require_field(obj, "effect")?
        .as_object()
        .ok_or(HeaderError::FieldType { field: "effect" })?;
    let incarnation = require_str(effect, "incarnation")?;
    if !valid_uuid(incarnation) {
        return Err(HeaderError::FieldRange {
            field: "effect.incarnation",
        });
    }
    let seq = require_safe_int(effect, "seq")?;
    Ok(EffectRef {
        incarnation: incarnation.to_string(),
        seq,
    })
}

/// Encode a fed-frame from an already-serialized header and raw body.
pub fn encode_frame(header_json: &[u8], body: &[u8]) -> Vec<u8> {
    debug_assert!(header_json.len() <= MAX_HEADER_LEN);
    let mut out = Vec::with_capacity(8 + header_json.len() + body.len());
    out.extend_from_slice(&(header_json.len() as u32).to_le_bytes());
    out.extend_from_slice(header_json);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// Push-parser for the per-direction logical byte stream.
///
/// Enforces the §5 caps at the length fields (never buffering past a cap) and
/// the §5.1 body rules (a bodyless type declaring a body is a violation).
/// Feed decrypted bytes with [`feed`](Self::feed); it returns every frame the
/// bytes completed. IO and timers live with the caller.
pub struct FrameAssembler {
    max_body_bytes: usize,
    state: AssemblerState,
    /// Bytes buffered toward the incomplete frame (assembly-budget input, §9).
    buffered: Vec<u8>,
}

enum AssemblerState {
    /// Collecting the 4-byte header length.
    HeaderLen,
    /// Collecting `header_len` header bytes.
    Header { header_len: usize },
    /// Header parsed; collecting the 4-byte body length.
    BodyLen { header: FedHeader },
    /// Collecting `body_len` body bytes.
    Body { header: FedHeader, body_len: usize },
}

impl FrameAssembler {
    /// `max_body_bytes` is OUR advertised receive cap (fed-wire §6: the
    /// receiver enforces its own).
    pub fn new(max_body_bytes: usize) -> Self {
        Self {
            max_body_bytes,
            state: AssemblerState::HeaderLen,
            buffered: Vec::new(),
        }
    }

    /// True while a frame is partially assembled (drives the caller's §9
    /// assembly-timeout clock).
    pub fn in_progress(&self) -> bool {
        !self.buffered.is_empty() || !matches!(self.state, AssemblerState::HeaderLen)
    }

    /// Bytes currently buffered toward an incomplete frame (§9 buffer cap).
    pub fn buffered_len(&self) -> usize {
        self.buffered.len()
    }

    /// Consume decrypted stream bytes, returning completed frames in order.
    pub fn feed(&mut self, mut bytes: &[u8]) -> Result<Vec<FedFrame>, FrameError> {
        let mut frames = Vec::new();
        while !bytes.is_empty() {
            let needed = self.needed();
            let take = needed.saturating_sub(self.buffered.len()).min(bytes.len());
            let (chunk, rest) = bytes.split_at(take);
            self.buffered.extend_from_slice(chunk);
            bytes = rest;

            if self.buffered.len() < needed {
                debug_assert!(bytes.is_empty());
                break;
            }

            // A segment completed: advance the state machine.
            let segment = std::mem::take(&mut self.buffered);
            match std::mem::replace(&mut self.state, AssemblerState::HeaderLen) {
                AssemblerState::HeaderLen => {
                    let header_len =
                        u32::from_le_bytes(segment.try_into().expect("4-byte segment")) as usize;
                    if header_len > MAX_HEADER_LEN {
                        return Err(FrameError::HeaderTooLarge {
                            declared: header_len,
                        });
                    }
                    if header_len == 0 {
                        return Err(FrameError::EmptyHeader);
                    }
                    self.state = AssemblerState::Header { header_len };
                }
                AssemblerState::Header { .. } => {
                    let header = parse_header(&segment).map_err(FrameError::Header)?;
                    self.state = AssemblerState::BodyLen { header };
                }
                AssemblerState::BodyLen { header } => {
                    let body_len =
                        u32::from_le_bytes(segment.try_into().expect("4-byte segment")) as usize;
                    if body_len > self.max_body_bytes {
                        return Err(FrameError::BodyTooLarge { declared: body_len });
                    }
                    if body_len > 0 && !header.allows_body() {
                        return Err(FrameError::UnexpectedBody {
                            type_name: header_type_name(&header),
                        });
                    }
                    if body_len == 0 {
                        frames.push(FedFrame {
                            header,
                            body: Vec::new(),
                        });
                        self.state = AssemblerState::HeaderLen;
                    } else {
                        self.state = AssemblerState::Body { header, body_len };
                    }
                }
                AssemblerState::Body { header, .. } => {
                    frames.push(FedFrame {
                        header,
                        body: segment,
                    });
                    self.state = AssemblerState::HeaderLen;
                }
            }
        }
        Ok(frames)
    }

    /// Total bytes the current segment needs before the state advances.
    fn needed(&self) -> usize {
        match &self.state {
            AssemblerState::HeaderLen | AssemblerState::BodyLen { .. } => 4,
            AssemblerState::Header { header_len } => *header_len,
            AssemblerState::Body { body_len, .. } => *body_len,
        }
    }
}

fn header_type_name(header: &FedHeader) -> String {
    match header {
        FedHeader::Hello(_) => "hello".to_string(),
        FedHeader::Bye { .. } => "bye".to_string(),
        FedHeader::Keepalive => "keepalive".to_string(),
        FedHeader::Catalog { .. } => "catalog".to_string(),
        FedHeader::Call { .. } => "call".to_string(),
        FedHeader::CallFrame { .. } => "call_frame".to_string(),
        FedHeader::CallCancel { .. } => "call_cancel".to_string(),
        FedHeader::Unknown { type_name } => type_name.clone(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderError {
    Json(StrictJsonError),
    MissingField { field: &'static str },
    FieldType { field: &'static str },
    FieldRange { field: &'static str },
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(e) => write!(f, "header json: {e}"),
            Self::MissingField { field } => write!(f, "header missing required field '{field}'"),
            Self::FieldType { field } => write!(f, "header field '{field}' has the wrong type"),
            Self::FieldRange { field } => write!(f, "header field '{field}' is out of range"),
        }
    }
}

impl Error for HeaderError {}

#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    HeaderTooLarge {
        declared: usize,
    },
    EmptyHeader,
    BodyTooLarge {
        declared: usize,
    },
    /// A bodyless type declared a nonzero body (fed-wire §5).
    UnexpectedBody {
        type_name: String,
    },
    Header(HeaderError),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeaderTooLarge { declared } => {
                write!(f, "header declared {declared} bytes (cap {MAX_HEADER_LEN})")
            }
            Self::EmptyHeader => write!(f, "header length is zero"),
            Self::BodyTooLarge { declared } => {
                write!(f, "body declared {declared} bytes over the negotiated cap")
            }
            Self::UnexpectedBody { type_name } => {
                write!(f, "bodyless type '{type_name}' declared a body")
            }
            Self::Header(e) => write!(f, "{e}"),
        }
    }
}

impl Error for FrameError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed_all(assembler: &mut FrameAssembler, bytes: &[u8]) -> Vec<FedFrame> {
        assembler.feed(bytes).expect("feed")
    }

    /// fed-wire §15 byte-exact keepalive example.
    #[test]
    fn keepalive_wire_example_is_byte_exact() {
        let frame = encode_frame(br#"{"type":"keepalive"}"#, &[]);
        let expected: Vec<u8> = [
            &[0x14, 0x00, 0x00, 0x00][..],
            br#"{"type":"keepalive"}"#,
            &[0x00, 0x00, 0x00, 0x00],
        ]
        .concat();
        assert_eq!(frame, expected);

        let mut assembler = FrameAssembler::new(1024);
        let frames = feed_all(&mut assembler, &frame);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].header, FedHeader::Keepalive);
        assert!(frames[0].body.is_empty());
        assert!(!assembler.in_progress());
    }

    #[test]
    fn call_frame_round_trips_with_body() {
        let header = br#"{"type":"call","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"module":"stub","deadline_ms":300000}"#;
        let body = br#"{"name":"stub_echo","arguments":{"text":"hi"}}"#;
        let wire = encode_frame(header, body);

        let mut assembler = FrameAssembler::new(1 << 20);
        let frames = feed_all(&mut assembler, &wire);
        assert_eq!(frames.len(), 1);
        match &frames[0].header {
            FedHeader::Call {
                effect,
                module,
                deadline_ms,
            } => {
                assert_eq!(effect.incarnation, "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42");
                assert_eq!(effect.seq, 1);
                assert_eq!(module, "stub");
                assert_eq!(*deadline_ms, 300_000);
            }
            other => panic!("expected call header, got {other:?}"),
        }
        assert_eq!(frames[0].body, body);
    }

    #[test]
    fn frames_reassemble_across_arbitrary_chunk_boundaries() {
        // Two frames, delivered one byte at a time: message boundaries carry
        // no meaning (fed-wire §5).
        let f1 = encode_frame(br#"{"type":"keepalive"}"#, &[]);
        let f2 = encode_frame(
            br#"{"type":"catalog","generation":7}"#,
            br#"{"modules":[]}"#,
        );
        let wire: Vec<u8> = [f1, f2].concat();

        let mut assembler = FrameAssembler::new(1024);
        let mut frames = Vec::new();
        for byte in &wire {
            frames.extend(feed_all(&mut assembler, &[*byte]));
        }
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].header, FedHeader::Keepalive);
        assert_eq!(frames[1].header, FedHeader::Catalog { generation: 7 });
        assert_eq!(frames[1].body, br#"{"modules":[]}"#);
    }

    #[test]
    fn oversize_header_rejected_at_the_length_field() {
        let mut assembler = FrameAssembler::new(1024);
        let declared = (MAX_HEADER_LEN as u32 + 1).to_le_bytes();
        let err = assembler.feed(&declared).unwrap_err();
        assert_eq!(
            err,
            FrameError::HeaderTooLarge {
                declared: MAX_HEADER_LEN + 1
            }
        );
        // Nothing was buffered toward the oversize declaration.
        assert_eq!(assembler.buffered_len(), 0);
    }

    #[test]
    fn oversize_body_rejected_at_the_length_field() {
        let mut assembler = FrameAssembler::new(1024);
        let header = br#"{"type":"catalog","generation":1}"#;
        let mut wire = Vec::new();
        wire.extend_from_slice(&(header.len() as u32).to_le_bytes());
        wire.extend_from_slice(header);
        wire.extend_from_slice(&2048u32.to_le_bytes());
        let err = assembler.feed(&wire).unwrap_err();
        assert_eq!(err, FrameError::BodyTooLarge { declared: 2048 });
    }

    #[test]
    fn bodyless_type_with_body_is_a_violation() {
        let mut assembler = FrameAssembler::new(1024);
        let header = br#"{"type":"keepalive"}"#;
        let mut wire = Vec::new();
        wire.extend_from_slice(&(header.len() as u32).to_le_bytes());
        wire.extend_from_slice(header);
        wire.extend_from_slice(&5u32.to_le_bytes());
        let err = assembler.feed(&wire).unwrap_err();
        assert_eq!(
            err,
            FrameError::UnexpectedBody {
                type_name: "keepalive".to_string()
            }
        );
    }

    #[test]
    fn unknown_types_pass_through_for_the_caller_to_ignore() {
        let wire = encode_frame(br#"{"type":"ledger.query","x":1}"#, br#"{"whatever":true}"#);
        let mut assembler = FrameAssembler::new(1024);
        let frames = feed_all(&mut assembler, &wire);
        assert_eq!(
            frames[0].header,
            FedHeader::Unknown {
                type_name: "ledger.query".to_string()
            }
        );
    }

    #[test]
    fn header_schema_violations_are_typed() {
        // Missing required field.
        assert_eq!(
            parse_header(br#"{"type":"catalog"}"#),
            Err(HeaderError::MissingField {
                field: "generation"
            })
        );
        // Wrong type.
        assert_eq!(
            parse_header(br#"{"type":"catalog","generation":"7"}"#),
            Err(HeaderError::FieldType {
                field: "generation"
            })
        );
        // Negative int.
        assert_eq!(
            parse_header(br#"{"type":"catalog","generation":-1}"#),
            Err(HeaderError::FieldType {
                field: "generation"
            })
        );
        // Above safe range.
        assert_eq!(
            parse_header(br#"{"type":"catalog","generation":9007199254740992}"#),
            Err(HeaderError::FieldRange {
                field: "generation"
            })
        );
        // Bad uuid.
        assert_eq!(
            parse_header(
                br#"{"type":"call_cancel","effect":{"incarnation":"NOT-A-UUID","seq":1}}"#
            ),
            Err(HeaderError::FieldRange {
                field: "effect.incarnation"
            })
        );
        // Unknown k value.
        assert_eq!(
            parse_header(
                br#"{"type":"call_frame","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"k":"telepathy","binary":false,"last":true}"#
            ),
            Err(HeaderError::FieldRange { field: "k" })
        );
        // deadline over the 1h cap.
        assert_eq!(
            parse_header(
                br#"{"type":"call","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"module":"m","deadline_ms":3600001}"#
            ),
            Err(HeaderError::FieldRange {
                field: "deadline_ms"
            })
        );
        // Duplicate keys in a header are a §5.0 violation.
        assert!(matches!(
            parse_header(br#"{"type":"keepalive","type":"call"}"#),
            Err(HeaderError::Json(StrictJsonError::DuplicateKey { .. }))
        ));
    }

    #[test]
    fn unknown_fields_in_known_types_are_ignored() {
        let header = parse_header(br#"{"type":"keepalive","future_field":{"nested":true}}"#)
            .expect("additive evolution");
        assert_eq!(header, FedHeader::Keepalive);
    }

    #[test]
    fn hello_parses_validates_and_negotiates() {
        let bytes = br#"{
            "type": "hello",
            "versions": [1, 2],
            "features": ["ledger"],
            "max_body_bytes": 16777216,
            "max_in_flight": 64,
            "keepalive_interval_ms": 15000,
            "incarnation": "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42",
            "device_name": "alex-laptop"
        }"#;
        let FedHeader::Hello(hello) = parse_header(bytes).expect("hello parses") else {
            panic!("expected hello");
        };
        hello.validate_ranges().expect("in range");
        // We speak only v1; the peer offers 1 and 2 → 1.
        assert_eq!(hello.negotiate_version(&[INNER_VERSION]), Some(1));
        // No overlap → None.
        assert_eq!(hello.negotiate_version(&[3]), None);
    }

    #[test]
    fn hello_range_violations_are_rejected() {
        let mut hello = HelloHeader {
            versions: vec![1],
            features: vec![],
            max_body_bytes: 16 * 1024 * 1024,
            max_in_flight: 64,
            keepalive_interval_ms: 15_000,
            incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
            device_name: None,
        };
        hello.validate_ranges().expect("baseline valid");

        hello.keepalive_interval_ms = 999;
        assert!(matches!(
            hello.validate_ranges(),
            Err(HelloRangeError::OutOfRange {
                field: "keepalive_interval_ms",
                ..
            })
        ));
        hello.keepalive_interval_ms = 10u64.pow(15);
        assert!(hello.validate_ranges().is_err(), "unreapable keepalive");
        hello.keepalive_interval_ms = 15_000;

        hello.versions = vec![];
        assert_eq!(hello.validate_ranges(), Err(HelloRangeError::BadVersions));
        hello.versions = vec![1];

        hello.incarnation = "not-a-uuid".to_string();
        assert_eq!(
            hello.validate_ranges(),
            Err(HelloRangeError::BadIncarnation)
        );
        hello.incarnation = "1C56CF6C-6D3D-4A9E-9D3A-2F6E9A1D4B42".to_string();
        assert_eq!(
            hello.validate_ranges(),
            Err(HelloRangeError::BadIncarnation),
            "uppercase uuid is rejected (spec pins lowercase)"
        );
    }

    #[test]
    fn call_frame_kind_terminality() {
        assert!(CallFrameKind::Response.is_terminal());
        assert!(CallFrameKind::Error.is_terminal());
        assert!(!CallFrameKind::Push.is_terminal());
        assert!(!CallFrameKind::StreamData.is_terminal());
        assert!(!CallFrameKind::StreamEnd.is_terminal());
    }

    #[test]
    fn in_progress_tracks_partial_frames() {
        let mut assembler = FrameAssembler::new(1024);
        assert!(!assembler.in_progress());
        let wire = encode_frame(br#"{"type":"keepalive"}"#, &[]);
        // Feed all but the last byte.
        let frames = feed_all(&mut assembler, &wire[..wire.len() - 1]);
        assert!(frames.is_empty());
        assert!(assembler.in_progress());
        // Complete it.
        let frames = feed_all(&mut assembler, &wire[wire.len() - 1..]);
        assert_eq!(frames.len(), 1);
        assert!(!assembler.in_progress());
    }
}

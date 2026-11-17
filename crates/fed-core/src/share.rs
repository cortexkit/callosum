//! Share sessions (fed-wire §3.7): the wire vocabulary of the short-lived
//! second connection a phone's share extension opens beside the app's own
//! session to the same computer.
//!
//! This module holds only pure protocol pieces: the hello's `session_kind`,
//! the `share_id` form, the three share frame headers and their builders, the
//! named limits, the bye and error codes, and the phone's disposition table as
//! a function. Admitting, dispatching and recording share calls belongs to the
//! serving runtime, not here.
//!
//! Frame decoding lives with every other header in [`crate::frame`]:
//! [`crate::frame::parse_header`] checks the three closed share headers and
//! [`crate::frame::FrameAssembler`] applies their body rules.

use std::time::Duration;

use serde::Serialize;

use crate::frame::{parse_header, valid_uuid, FedHeader, HeaderError};

/// The hello `session_kind` value that opens a share session (fed-wire §6).
pub const SESSION_KIND_SHARE: &str = "share";

/// What a hello's optional `session_kind` member asks for (fed-wire §6).
/// An absent member means [`SessionKind::Ordinary`], exactly as before the
/// member existed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SessionKind {
    #[default]
    Ordinary,
    Share,
    /// A leaf bridge (fed-wire §3.9): a second computer session that carries
    /// a NATS leaf link's bytes. See [`crate::bridge`].
    LeafBridge,
}

impl SessionKind {
    /// The value written on the wire, or `None` for an ordinary session, whose
    /// hello omits the member.
    pub fn wire_value(self) -> Option<&'static str> {
        match self {
            Self::Ordinary => None,
            Self::Share => Some(SESSION_KIND_SHARE),
            Self::LeafBridge => Some(crate::bridge::SESSION_KIND_LEAF_BRIDGE),
        }
    }

    /// Whether a hello asking for this kind may come only from the Noise
    /// initiator. Every session kind other than an ordinary one is opened by
    /// the side that dials.
    pub fn initiator_only(self) -> bool {
        self != Self::Ordinary
    }
}

/// `share_call` request bodies are at most this many bytes, and never more
/// than the receiver's negotiated `max_body_bytes` (fed-wire §5's type-dependent
/// cap; §10 `SHARE_CALL_BODY_MAX`).
pub const SHARE_CALL_BODY_MAX: usize = 65_536;
/// Framed head prefix, maximum JSON head, and maximum operation payload (§10).
pub const SHARE_FRAMED_BODY_MAX: usize = 4 + 65_536 + 8_388_608;
pub const SHARE_V2_CALLS_MAX: u32 = 64;
pub const SHARE_V2_BYTES_MAX: usize = 88_080_384;
pub const SHARE_V2_LIFETIME: Duration = Duration::from_secs(300);
/// Shared by all sessions and detached calls of one phone key.
pub const SHARE_PEER_BYTES_MAX: usize = 4 * SHARE_FRAMED_BODY_MAX;
/// The largest outcome body callosum records, and so the largest
/// `share_result` body (fed-wire §10 `SHARE_RESULT_BODY_MAX`). It equals the
/// smallest legal negotiated `max_body_bytes`, so a recorded body always fits
/// any session that replays it.
pub const SHARE_RESULT_BODY_MAX: usize = 4_096;
/// `share_call`s one share session carries (fed-wire §10 `SHARE_CALLS_MAX`).
pub const SHARE_CALLS_MAX: u32 = 8;
/// A share session's lifetime, counted from `share_ready` (fed-wire §10
/// `SHARE_LIFETIME`).
pub const SHARE_LIFETIME: Duration = Duration::from_secs(60);
/// How far a new `share_id`'s time may sit from the serving clock at first
/// admission (fed-wire §10 `SHARE_ID_WINDOW`).
pub const SHARE_ID_WINDOW: Duration = Duration::from_secs(60 * 60);
/// Bound on one admission transaction, and on one settlement write (fed-wire
/// §10 `SHARE_STORE_BOUND`).
pub const SHARE_STORE_BOUND: Duration = Duration::from_secs(10);
/// Bound on one share call's dispatch, from the admission commit (fed-wire
/// §10 `SHARE_DISPATCH_BOUND`).
pub const SHARE_DISPATCH_BOUND: Duration = Duration::from_secs(30);
/// Once-only rows kept per peer, of every state (fed-wire §10
/// `SHARE_ROWS_MAX`).
pub const SHARE_ROWS_MAX: usize = 16_384;
/// Share calls of one peer that may hold execution permits at once (fed-wire
/// §10 `SHARE_PERMITS_MAX`).
pub const SHARE_PERMITS_MAX: usize = 2;
/// A settled row is kept at least this long after it was created (fed-wire
/// §10 `SHARE_ROW_RETENTION`).
pub const SHARE_ROW_RETENTION: Duration = Duration::from_secs(50 * 60 * 60);
/// A recorded body is kept this long after settlement (fed-wire §10
/// `SHARE_BODY_RETENTION`).
pub const SHARE_BODY_RETENTION: Duration = Duration::from_secs(25 * 60 * 60);
/// How often a failed boot sweep is retried (fed-wire §10
/// `SHARE_SWEEP_RETRY`).
pub const SHARE_SWEEP_RETRY: Duration = Duration::from_secs(60);

/// Callosum replaced this share session with a newer one from the same peer.
pub const BYE_SHARE_REPLACED: &str = "fed_share_replaced";
/// The share session reached its lifetime; its last call has its answer.
pub const BYE_SHARE_EXPIRED: &str = "fed_share_expired";
/// The phone's close after its last `share_result`.
pub const BYE_SHARE_DONE: &str = "fed_share_done";
/// The share hello arrived over a relay pipe; v1 serves share sessions on
/// direct connections only.
pub const BYE_SHARE_UNSUPPORTED_TRANSPORT: &str = "fed_share_unsupported_transport";
/// Callosum cannot serve share sessions right now (its boot sweep has not
/// succeeded).
pub const BYE_SHARE_UNAVAILABLE: &str = "fed_share_unavailable";
/// Every bye code share sessions add, in fed-wire §3.7 order.
pub const SHARE_BYE_CODES: [&str; 5] = [
    BYE_SHARE_REPLACED,
    BYE_SHARE_EXPIRED,
    BYE_SHARE_DONE,
    BYE_SHARE_UNSUPPORTED_TRANSPORT,
    BYE_SHARE_UNAVAILABLE,
];

/// The id's time is more than [`SHARE_ID_WINDOW`] from callosum's clock. Always
/// sent with `never_ran: true`.
pub const ERR_SHARE_CLOCK: &str = "fed_share_clock";
/// The id is at or below the peer's prune boundary: it may have run and been
/// pruned.
pub const ERR_SHARE_EXPIRED_ID: &str = "fed_share_expired_id";
/// The id already has a row for a different request.
pub const ERR_SHARE_ID_CONFLICT: &str = "fed_share_id_conflict";
/// The module ran, and its answer is not available.
pub const ERR_SHARE_OUTCOME_WITHHELD: &str = "fed_share_outcome_withheld";
/// The existing fed-wire §8.5 code for an outcome callosum cannot prove.
pub const ERR_DISPATCH_AMBIGUOUS: &str = "fed_dispatch_ambiguous";
/// The existing fed-wire §8.3 code for a body that is not a management call.
pub const ERR_BAD_CALL: &str = "fed_bad_call";
/// Every error code share calls add, in fed-wire §3.7 order.
pub const SHARE_ERROR_CODES: [&str; 4] = [
    ERR_SHARE_CLOCK,
    ERR_SHARE_EXPIRED_ID,
    ERR_SHARE_ID_CONFLICT,
    ERR_SHARE_OUTCOME_WITHHELD,
];

/// fed-layer codes that never carry `never_ran: true` (fed-wire §3.7). Four say
/// an attempt of the id may have run, or did run. `fed_bad_call` is decided
/// before the id's record is read, so it cannot know whether an earlier
/// attempt ran.
const NEVER_RAN_FORBIDDEN: [&str; 5] = [
    ERR_BAD_CALL,
    ERR_DISPATCH_AMBIGUOUS,
    ERR_SHARE_ID_CONFLICT,
    ERR_SHARE_EXPIRED_ID,
    ERR_SHARE_OUTCOME_WITHHELD,
];

/// Whether an `error` `share_result` with this body `code` may carry
/// `never_ran: true`. Only a federation refusal (`fed_` prefix) can prove that
/// no attempt ran; a module's own error, rewrapped or not, proves it did.
pub fn never_ran_allowed(code: &str) -> bool {
    code.starts_with("fed_") && !NEVER_RAN_FORBIDDEN.contains(&code)
}

/// A canonical `share_id`: a lowercase, hyphenated UUID whose version digit
/// is 7 and whose variant is RFC 9562's (`8`, `9`, `a` or `b`). Any other
/// spelling of the same UUID is refused, so one id has exactly one wire form.
pub fn valid_share_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    valid_uuid(id) && bytes[14] == b'7' && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
}

/// The Unix time in milliseconds a canonical `share_id` carries in its first
/// 48 bits, or `None` for an id that is not canonical.
pub fn share_id_unix_ms(id: &str) -> Option<u64> {
    if !valid_share_id(id) {
        return None;
    }
    let digits: String = id[..8].chars().chain(id[9..13].chars()).collect();
    u64::from_str_radix(&digits, 16).ok()
}

/// `share_result.k` (fed-wire §3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareResultKind {
    /// The module's recorded response.
    Response,
    /// The module's recorded error (rewrapped under fed-wire §8.5), or a
    /// federation refusal.
    Error,
    /// Another attempt of this id is still running; there is no body.
    InProgress,
}

impl ShareResultKind {
    pub(crate) fn from_str(raw: &str) -> Option<Self> {
        Some(match raw {
            "response" => Self::Response,
            "error" => Self::Error,
            "in_progress" => Self::InProgress,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Response => "response",
            Self::Error => "error",
            Self::InProgress => "in_progress",
        }
    }
}

/// The `share_ready` header (fed-wire §3.7): exactly `{"type":"share_ready"}`.
pub fn share_ready_header() -> Vec<u8> {
    br#"{"type":"share_ready"}"#.to_vec()
}

/// The `share_call` header for `share_id` and `module`. Refuses a
/// non-canonical id or an invalid module id, because the receiver would close
/// the session for either.
pub fn share_call_header(share_id: &str, module: &str) -> Result<Vec<u8>, HeaderError> {
    // A struct keeps the members in the order fed-wire §3.7 shows them; a
    // `json!` object would sort them.
    #[derive(Serialize)]
    struct Wire<'a> {
        #[serde(rename = "type")]
        kind: &'static str,
        share_id: &'a str,
        module: &'a str,
    }
    checked(&Wire {
        kind: "share_call",
        share_id,
        module,
    })
}

/// Build the only additional header form permitted on a negotiated v2 session.
pub fn share_framed_call_header(share_id: &str, module: &str) -> Result<Vec<u8>, HeaderError> {
    let mut bytes = share_call_header(share_id, module)?;
    bytes.pop();
    bytes.extend_from_slice(br#","framed":true}"#);
    crate::frame::parse_header_for_session(&bytes, true)?;
    Ok(bytes)
}

/// The `share_result` header. `never_ran: true` is written only when
/// `never_ran` is set, and is refused on any `k` other than `error`.
pub fn share_result_header(
    share_id: &str,
    kind: ShareResultKind,
    never_ran: bool,
) -> Result<Vec<u8>, HeaderError> {
    #[derive(Serialize)]
    struct Wire<'a> {
        #[serde(rename = "type")]
        kind: &'static str,
        share_id: &'a str,
        k: &'static str,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        never_ran: bool,
    }
    checked(&Wire {
        kind: "share_result",
        share_id,
        k: kind.as_str(),
        never_ran,
    })
}

/// A federation error body, `{"code":…,"message":…}`: the shape every
/// serving-authored refusal uses (fed-wire §8.5).
pub fn share_error_body(code: &str, message: &str) -> Vec<u8> {
    #[derive(Serialize)]
    struct Wire<'a> {
        code: &'a str,
        message: &'a str,
    }
    serde_json::to_vec(&Wire { code, message }).expect("error body serialization cannot fail")
}

/// Serialize a share header and run it through the receiver's own parser, so
/// a builder can never emit a header its peer would close the session for.
fn checked(wire: &impl Serialize) -> Result<Vec<u8>, HeaderError> {
    let bytes = serde_json::to_vec(wire).expect("share header serialization cannot fail");
    match parse_header(&bytes)? {
        FedHeader::ShareCall { .. } | FedHeader::ShareResult { .. } => Ok(bytes),
        _ => Err(HeaderError::FieldRange { field: "type" }),
    }
}

/// How a phone treats what it learned about one attempt of a share call: the
/// fed-wire §3.7 disposition table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareAnswer<'a> {
    /// A decoded `share_result`. `error_code` is the `code` of an `error`
    /// body, and `None` for the other kinds.
    Result {
        kind: ShareResultKind,
        never_ran: bool,
        error_code: Option<&'a str>,
    },
    /// The session closed after the phone wrote the call's mark and before
    /// the call's `share_result` arrived.
    ClosedAfterMark,
    /// The session closed before `share_ready`. `marked` says whether an
    /// earlier attempt already wrote this id's mark.
    ClosedBeforeReady { marked: bool },
}

/// The phone's outcome for one attempt (fed-wire §3.7 disposition table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareDisposition {
    /// The module ran, and its answer is shown.
    Sent,
    /// The module ran, and its answer is not available.
    SentAnswerUnavailable,
    /// No attempt of this id ran. The id may move to the app's outbox.
    RefusedNeverRan,
    /// The answer belongs to a superseded claim and is ignored.
    Discarded,
    /// The call may have run. The phone reports it as sent and retries it
    /// only as a share under the same id, destination, own key and epoch.
    Unknown,
    /// Nothing of this id was attempted; it goes to the app's outbox.
    FallBackToOutbox,
}

impl ShareDisposition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::SentAnswerUnavailable => "sent_answer_unavailable",
            Self::RefusedNeverRan => "refused_never_ran",
            Self::Discarded => "discarded",
            Self::Unknown => "unknown",
            Self::FallBackToOutbox => "fall_back_to_outbox",
        }
    }
}

/// Classify one attempt's answer. `newest_claim` says whether the attempt's
/// claim is still the newest for its id when the answer is read; the caller
/// checks it and acts under the same shared-store lock (fed-wire §3.7, rule T).
pub fn share_disposition(answer: ShareAnswer<'_>, newest_claim: bool) -> ShareDisposition {
    if !newest_claim {
        return ShareDisposition::Discarded;
    }
    match answer {
        ShareAnswer::Result {
            kind: ShareResultKind::Response,
            ..
        } => ShareDisposition::Sent,
        ShareAnswer::Result {
            kind: ShareResultKind::InProgress,
            ..
        } => ShareDisposition::Unknown,
        ShareAnswer::Result {
            kind: ShareResultKind::Error,
            never_ran,
            error_code,
        } => match error_code {
            Some(ERR_SHARE_OUTCOME_WITHHELD) => ShareDisposition::SentAnswerUnavailable,
            Some(code) if code.starts_with("fed_") => {
                if never_ran && never_ran_allowed(code) {
                    ShareDisposition::RefusedNeverRan
                } else {
                    ShareDisposition::Unknown
                }
            }
            // A module error, rewrapped under fed-wire §8.5 when it squatted
            // on the `fed_` prefix: the module ran.
            Some(_) => ShareDisposition::Sent,
            // A decoded `error` result always has a code; treat a caller that
            // lost it as knowing nothing.
            None => ShareDisposition::Unknown,
        },
        ShareAnswer::ClosedAfterMark => ShareDisposition::Unknown,
        ShareAnswer::ClosedBeforeReady { marked: false } => ShareDisposition::FallBackToOutbox,
        ShareAnswer::ClosedBeforeReady { marked: true } => ShareDisposition::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0192f3a4-5b6c-7d8e-9f01-23456789abcd";

    #[test]
    fn share_id_must_be_a_canonical_lowercase_uuidv7() {
        assert!(valid_share_id(ID));
        for bad in [
            "0192F3A4-5B6C-7D8E-9F01-23456789ABCD",
            "0192f3a4-5b6c-4d8e-9f01-23456789abcd",
            "0192f3a4-5b6c-7d8e-cf01-23456789abcd",
            "0192f3a4-5b6c-7d8e-7f01-23456789abcd",
            "0192f3a45b6c7d8e9f0123456789abcd",
            "{0192f3a4-5b6c-7d8e-9f01-23456789abcd}",
            "",
        ] {
            assert!(!valid_share_id(bad), "{bad} must be refused");
        }
    }

    #[test]
    fn share_id_time_is_its_first_48_bits() {
        assert_eq!(share_id_unix_ms(ID), Some(0x0192_f3a4_5b6c));
        assert_eq!(
            share_id_unix_ms("0192f3a4-5b6c-4d8e-9f01-23456789abcd"),
            None
        );
    }

    #[test]
    fn never_ran_belongs_only_to_refusals_that_prove_no_attempt_ran() {
        for code in [
            "fed_busy",
            "fed_not_exposed",
            "fed_target_unavailable",
            ERR_SHARE_CLOCK,
        ] {
            assert!(never_ran_allowed(code), "{code}");
        }
        for code in [
            ERR_BAD_CALL,
            ERR_DISPATCH_AMBIGUOUS,
            ERR_SHARE_ID_CONFLICT,
            ERR_SHARE_EXPIRED_ID,
            ERR_SHARE_OUTCOME_WITHHELD,
            "executor_error",
            "message_too_long",
        ] {
            assert!(!never_ran_allowed(code), "{code}");
        }
    }
}

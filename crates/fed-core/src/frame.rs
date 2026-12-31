//! Fed-frame codec and binding header schemas (fed-wire §5, §6).
//!
//! Frames ride the decrypted logical byte stream that one
//! [`NoiseSession`](crate::transport::NoiseSession) produces per direction:
//!
//! ```text
//! u32 header_len (LE) || header JSON || u32 body_len (LE) || body bytes
//! ```
//!
//! [`FrameAssembler`] is a pure push-parser: feed it decrypted bytes, take
//! completed frames out. It enforces the §5 caps *before buffering past
//! them* and knows nothing about sessions, IO, or time — the assembly
//! timeout (§9) is the caller's clock, exposed via [`FrameAssembler::in_progress`].

use std::{collections::BTreeMap, error::Error, fmt};

use serde_json::Value;
use zeroize::Zeroize as _;

use crate::{
    app_version::AppVersion,
    bridge::{valid_bridge_id, BRIDGE_REFUSAL_CODES, SESSION_KIND_LEAF_BRIDGE},
    share::{
        never_ran_allowed, valid_share_id, SessionKind, ShareResultKind, SESSION_KIND_SHARE,
        SHARE_CALL_BODY_MAX, SHARE_RESULT_BODY_MAX,
    },
    strict_json::{self, StrictJsonError, MAX_SAFE_INT},
};

/// Hard cap on the header segment (fed-wire §5).
pub const MAX_HEADER_LEN: usize = 65_536;

/// Hard cap on a `catalog` frame body (fed-wire §5 / §7.2).
pub const MAX_CATALOG_BODY_BYTES: u32 = 1_048_576;

const MAX_HELLO_VERSIONS: usize = 16;
const MAX_HELLO_FEATURES: usize = 64;
pub(crate) const MAX_HELLO_DEVICE_NAME_BYTES: usize = 256;

/// Most effects one `effect_status_list` query names, and most items its
/// result carries (fed-wire §8.8). Encoders and the decoder share it.
pub const MAX_LIST_EFFECTS: usize = 32;

/// Most ranges one `confirmed_effects` array carries on a `call` or
/// `keepalive` (fed-wire §8.8). Encoders and the decoder share it.
pub const MAX_CONFIRMED_RANGES: usize = 64;

/// Whether an authenticated unary reply proves the mutation was never dispatched.
/// `docs/fed-wire.md` §8.8 lists the codes. `fed_target_unavailable` counts on
/// this path because the serving side records “never dispatched” before sending
/// it (§8.5). A plain `fed_internal` can happen after dispatch, so it isn't proof.
/// The serving side and the client both use this list: only a proven refusal
/// makes retrying a change safe. Watches and recovery have their own rules.
pub fn ledgered_refusal_proves_never_ran(code: &str) -> bool {
    matches!(
        code,
        "fed_not_exposed"
            | "fed_unknown_module"
            | "fed_bad_call"
            | "fed_claim_unsupported"
            | "fed_payload_not_accepted"
            | "fed_payload_too_large"
            | "fed_busy"
            | "fed_duplicate_effect"
            | "fed_ledger_full"
            | "fed_not_ready"
            | "fed_target_unavailable"
    )
}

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

/// `incarnation:seq`, the form in which logs name an effect.
impl std::fmt::Display for EffectRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.incarnation, self.seq)
    }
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

/// Call surface discriminator (fed-wire §8.1 r4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallSurface {
    Tool,
    Management,
    Unknown(String),
}

impl CallSurface {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Tool => "tool",
            Self::Management => "management",
            Self::Unknown(raw) => raw.as_str(),
        }
    }

    fn from_optional_str(raw: Option<&str>) -> Self {
        match raw {
            None | Some("tool") => Self::Tool,
            Some("management") => Self::Management,
            Some(other) => Self::Unknown(other.to_string()),
        }
    }
}

/// `effect_status_result.status` vocabulary (fed-wire §8.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectStatusKind {
    Recorded,
    NotFound,
    Expired,
    Confirmed,
    Busy,
}

impl EffectStatusKind {
    fn from_str(s: &str) -> Option<Self> {
        Some(match s {
            "recorded" => Self::Recorded,
            "not_found" => Self::NotFound,
            "expired" => Self::Expired,
            "confirmed" => Self::Confirmed,
            "busy" => Self::Busy,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Recorded => "recorded",
            Self::NotFound => "not_found",
            Self::Expired => "expired",
            Self::Confirmed => "confirmed",
            Self::Busy => "busy",
        }
    }
}

/// One inclusive confirmation interval for an origin incarnation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedRange {
    pub incarnation: String,
    pub from: u64,
    pub to: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectStatusListItem {
    pub effect: EffectRef,
    pub status: EffectStatusKind,
    pub ledger_complete: bool,
    /// As in [`FedHeader::EffectStatusResult`].
    pub running: bool,
    pub k: Option<CallFrameKind>,
    pub body_omitted: bool,
    pub body_deferred: bool,
    pub body_len: u64,
}

/// A validated fed-frame header (fed-wire §5.1 registry + §5.0 schemas).
/// Unknown types survive validation so the caller can ignore them.
#[derive(Debug, Clone, PartialEq)]
pub enum FedHeader {
    Hello(HelloHeader),
    Subscribe {
        id: u64,
        module: String,
        op: String,
    },
    Open {
        id: u64,
    },
    SubscriptionRefused {
        id: u64,
        code: String,
    },
    Notice {
        id: u64,
    },
    End {
        id: u64,
        reason: String,
    },
    Unsubscribe {
        id: u64,
    },
    Bye {
        code: String,
        message: Option<String>,
        /// The sender stops now and expects to be back within a minute
        /// (fed-wire §9). Only `true` beside `fed_shutdown` counts; every
        /// other value, and the member beside another code, reads as absent.
        restarting: bool,
    },
    Keepalive {
        confirmed_watermark: Option<EffectRef>,
        confirmed_effects: Option<Vec<ConfirmedRange>>,
        /// Asks the receiver to send this value back in `echoed` (fed-wire
        /// §9, requires `echo-v1`). A malformed value reads as absent.
        echo: Option<String>,
        /// Answers the `echo` request that carried this value. A malformed
        /// value reads as absent.
        echoed: Option<String>,
    },
    Catalog {
        generation: u64,
    },
    Call {
        effect: EffectRef,
        /// Object contents are validated at admission, after the ledger read.
        on_behalf_of: Option<Value>,
        /// Preserve every JSON type so invalid origin values are admission errors.
        origin: Option<Value>,
        /// Retired marker. Preserve presence even for `null` so a receiver
        /// can refuse the call instead of treating it as an ordinary one.
        deferred: Option<Value>,
        module: String,
        surface: CallSurface,
        mutating: Option<bool>,
        confirmed_watermark: Option<EffectRef>,
        confirmed_effects: Option<Vec<ConfirmedRange>>,
        deadline_ms: u64,
        /// `framed: true` (fed-wire §8.1, requires `framed-calls-v1`): the
        /// body is a 4-byte big-endian head length, the JSON head, then raw
        /// payload bytes. Absent means false.
        framed: bool,
    },
    CallFrame {
        effect: EffectRef,
        kind: CallFrameKind,
        binary: bool,
        last: bool,
        body_omitted: bool,
    },
    CallCancel {
        effect: EffectRef,
    },
    EffectStatus {
        effect: EffectRef,
    },
    EffectStatusList {
        query_id: u64,
        effects: Vec<EffectRef>,
    },
    EffectStatusListResult {
        query_id: u64,
        ledger_epoch: String,
        busy: bool,
        items: Vec<EffectStatusListItem>,
    },
    EffectStatusResult {
        effect: EffectRef,
        status: EffectStatusKind,
        k: Option<CallFrameKind>,
        body_omitted: bool,
        ledger_complete: bool,
        /// The change has no outcome yet because it still runs. Set only with
        /// `not_found` and an incomplete ledger. Without it such an answer
        /// says that nobody will learn the outcome from this computer, or that
        /// the computer is too old to tell.
        running: bool,
        ledger_epoch: String,
    },
    /// Share sessions (fed-wire §3.7): the serving side took the share slot,
    /// and calls may follow. Header exactly `{"type":"share_ready"}`, no body.
    ShareReady,
    /// One share call: the header names the id and module, and the body is
    /// the management call `{"method", "params"}`.
    ShareCall {
        share_id: String,
        module: String,
        framed: bool,
    },
    /// The single answer to one `share_call`. `never_ran` is true only when
    /// the header carried `never_ran: true`, which only an `error` may carry.
    ShareResult {
        share_id: String,
        kind: ShareResultKind,
        never_ran: bool,
    },
    /// The phone's optional release-build proof (App Attest on iOS) for this
    /// session (fed-wire §3.6.1). `assertion` holds the decoded bytes, or `None` when the header
    /// is malformed: a member other than `type` and `assertion`, an assertion
    /// that is not non-empty unpadded base64url, or a header over
    /// [`MAX_SESSION_ASSERTION_HEADER`]. A malformed one is ignored, never a
    /// violation, so it parses rather than failing the frame.
    SessionAssertion {
        assertion: Option<Vec<u8>>,
    },
    /// The same frame in its Android form: a well-formed `session_assertion`
    /// with `format` and `signature` (fed-wire §3.6.1). A malformed one
    /// parses as [`FedHeader::SessionAssertion`] without an assertion.
    AndroidSessionSignature {
        /// The DER signature, not empty.
        signature: Vec<u8>,
    },
    /// Leaf bridges (fed-wire §3.9): the hub computer reached its leaf port,
    /// and every later Noise record on the bridge carries raw leaf bytes.
    /// Header exactly `{"type":"bridge_ready"}`, no body.
    BridgeReady,
    /// On an ordinary computer session: the bridging computer asks the hub
    /// computer to dial a leaf bridge to it, because only the hub may open the
    /// relay pipe between them.
    BridgeRequest {
        bridge_id: String,
    },
    /// On an ordinary computer session: the hub computer refused a
    /// `bridge_request` before dialing.
    BridgeRefused {
        bridge_id: String,
        code: String,
    },
    RemotePairOpen {
        device_key: crate::remote_pair::Key,
        class: crate::remote_pair::Class,
    },
    RemotePairOpened(crate::remote_pair::Window),
    RemotePairCode {
        attempt: crate::remote_pair::Attempt,
        code: crate::remote_pair::Code,
    },
    RemotePairConfirm {
        attempt: crate::remote_pair::Attempt,
        decision: crate::remote_pair::Decision,
    },
    RemotePairCancel(crate::remote_pair::Window),
    RemotePairDone {
        window: crate::remote_pair::Window,
        outcome: crate::remote_pair::DoneOutcome,
    },
    RemotePairRefused(crate::remote_pair::ControlRefusal),
    ApprovalKey(crate::approval_key::Frame),
    OwnAppKey(crate::approval_key::OwnAppFrame),
    Introduce(crate::introduce::Frame),
    /// A type this implementation does not know. Ignored per §5/§11.
    Unknown {
        type_name: String,
    },
}

/// Largest `session_assertion` header the receiver uses (fed-wire §3.6.1).
/// A larger one is ignored like any other malformed assertion.
pub const MAX_SESSION_ASSERTION_HEADER: usize = crate::pairing::MAX_PROOF_HEADER;

impl FedHeader {
    pub fn is_remote_pair_control(&self) -> bool {
        matches!(
            self,
            Self::RemotePairOpen { .. }
                | Self::RemotePairOpened(_)
                | Self::RemotePairCode { .. }
                | Self::RemotePairConfirm { .. }
                | Self::RemotePairCancel(_)
                | Self::RemotePairDone { .. }
                | Self::RemotePairRefused(_)
        )
    }

    /// Subscription traffic is asymmetric: only origins send subscribe/unsubscribe.
    /// Non-subscription types have their own direction rules at the caller.
    pub fn subscription_direction_allowed(&self, receiving_server: bool) -> bool {
        match self {
            Self::Subscribe { .. } | Self::Unsubscribe { .. } => receiving_server,
            Self::Open { .. }
            | Self::SubscriptionRefused { .. }
            | Self::Notice { .. }
            | Self::End { .. } => !receiving_server,
            _ => true,
        }
    }

    /// Whether this specific header value allows a non-empty body.
    pub fn allows_nonempty_body(&self) -> bool {
        match self {
            Self::Subscribe { .. } | Self::Notice { .. } => true,
            // Unknown reasons retain their opaque payload for forward compatibility.
            Self::End { reason, .. } => !known_bodyless_end(reason),
            Self::Catalog { .. } | Self::Call { .. } | Self::Unknown { .. } => true,
            Self::CallFrame { body_omitted, .. } => !*body_omitted,
            Self::ShareCall { .. } => true,
            // A body makes the assertion malformed, which the session ignores
            // instead of closing (fed-wire §3.6.1), so it must not fail framing.
            Self::SessionAssertion { .. } | Self::AndroidSessionSignature { .. } => true,
            Self::ShareResult { kind, .. } => *kind != ShareResultKind::InProgress,
            Self::EffectStatusListResult { busy, .. } => !*busy,
            Self::EffectStatusResult {
                status,
                body_omitted,
                ..
            } => matches!(status, EffectStatusKind::Recorded) && !*body_omitted,
            _ => false,
        }
    }

    /// The list body is the concatenation of included recorded item bodies.
    ///
    /// Item lengths are 64-bit safe integers, so the sum is taken in 64 bits
    /// with checked additions. A sum that overflows is returned as `u64::MAX`,
    /// which no four-byte frame length can equal, so the frame is a mismatch.
    pub fn declared_body_len(&self) -> Option<u64> {
        match self {
            Self::EffectStatusListResult { busy: true, .. } => Some(0),
            Self::EffectStatusListResult { items, .. } => Some(
                items
                    .iter()
                    .filter(|item| {
                        item.status == EffectStatusKind::Recorded
                            && !item.body_omitted
                            && !item.body_deferred
                    })
                    .try_fold(0u64, |sum, item| sum.checked_add(item.body_len))
                    .unwrap_or(u64::MAX),
            ),
            _ => None,
        }
    }
}

/// hello negotiation payload (fed-wire §6).
#[derive(Debug, Clone, PartialEq)]
pub struct HelloHeader {
    pub versions: Vec<u64>,
    pub features: Vec<String>,
    pub max_body_bytes: u64,
    pub max_in_flight: u64,
    /// Kept raw so invalid caps receive `fed_limits_unsupported`, not a schema error.
    pub max_subscriptions: Option<Value>,
    pub keepalive_interval_ms: u64,
    pub incarnation: String,
    pub ledger_epoch: String,
    pub device_name: Option<String>,
    /// fed-wire r5 duplicate-session arbitration token: 16 bytes as lowercase hex.
    pub connection_attempt_id: Option<String>,
    /// fed-wire r6.5 optional `machine_id`, exactly as received. It is kept
    /// raw so that a malformed value is refused by [`Self::validate_ranges`]
    /// with `fed_limits_unsupported`, as r6.5 requires, rather than by the
    /// header parser with a generic protocol violation.
    pub machine_id: Option<Value>,
    /// fed-wire r6.6 optional `key_record`, exactly as received (see `machine_id`).
    pub key_record: Option<Value>,
    /// fed-wire r6.6 optional `key_record_seen`, exactly as received (see `machine_id`).
    pub key_record_seen: Option<Value>,
    /// Kept raw so malformed hub announcements receive `fed_limits_unsupported`.
    pub hub: Option<Value>,
    /// True only when the hello carries the top-level boolean `hub_detached: true`.
    pub hub_detached: bool,
    pub lets_you_add: Option<LetsYouAdd>,
    /// fed-wire §6 optional `session_kind`, exactly as received (see
    /// `machine_id`); read it through [`HelloHeader::session_kind`].
    pub session_kind: Option<Value>,
    /// fed-wire §3.9 optional `bridge_id`, exactly as received (see
    /// `machine_id`); read it through [`HelloHeader::bridge_id`].
    pub bridge_id: Option<Value>,
    /// fed-wire §3.11 optional `link_kem`, exactly as received. What it must
    /// hold depends on the sender's Noise role, so the hello exchange checks it.
    pub link_kem: Option<HelloLinkKem>,
    /// fed-wire §6 optional `app_version`. A malformed one is `None`, as if it
    /// were absent, and never refuses the hello. Boxed, because every
    /// [`FedHeader`] is as large as this one.
    pub app_version: Option<Box<AppVersion>>,
}

/// A received `link_kem` (fed-wire §3.11). It carries a secret of this one
/// connection, so its text is wiped when this value is dropped and never
/// appears in `Debug` output.
#[derive(Clone, PartialEq)]
pub struct HelloLinkKem(Value);

impl HelloLinkKem {
    pub(crate) fn value(&self) -> &Value {
        &self.0
    }
}

impl fmt::Debug for HelloLinkKem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HelloLinkKem(..)")
    }
}

impl Drop for HelloLinkKem {
    fn drop(&mut self) {
        strict_json::wipe(&mut self.0);
    }
}

/// At most this many kinds in a `key_record` or a `key_record_seen` (fed-wire
/// §6 r6.6).
/// Callosum's readers accept eight kinds. Its vault-backed hello sends five:
/// `msgsig_ed25519`, `vault_transfer_x25519`, `fleet_epoch_wrap_x25519`,
/// `fleet_record_ed25519` and `bus_seal_x25519`. Callosum readers older than
/// the eight-kind limit accept at most four kinds, and senders must not send
/// them more.
pub const KEY_RECORD_MAX_KINDS: usize = 8;
/// A `key_record` kind name is 1 to this many bytes of `[a-z0-9_]`.
pub const KEY_RECORD_MAX_KIND_BYTES: usize = 32;
/// A key's `pub` is 1 to this many lowercase hex characters, and of even
/// length.
pub const KEY_RECORD_MAX_VALUE_HEX: usize = 256;

/// One announced key: its public half as lowercase hex, and that key's own
/// version in the sender's vault (fed-wire §6 r6.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionedKey {
    pub public: String,
    pub version: u64,
}

impl VersionedKey {
    pub fn new(public: impl Into<String>, version: u64) -> Self {
        Self {
            public: public.into(),
            version,
        }
    }
}

/// A peer's operational public keys as a hello carries them (fed-wire §6
/// r6.6): a map from kind to `{pub, version}`, each key versioned on its own.
/// There is no record-wide generation. callosum treats `pub` as opaque bytes;
/// it enforces only the bounds.
///
/// The kinds are held sorted, so comparison, including `==`, never depends on
/// the order a peer, a parser or a caller happened to produce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRecord {
    keys: BTreeMap<String, VersionedKey>,
}

/// For each kind, the version the sender holds of the RECEIVER's key
/// (`key_record_seen`, fed-wire §6 r6.6). A kind absent from the map means
/// "not held", never "version zero".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRecordSeen {
    versions: BTreeMap<String, u64>,
}

/// Why a key record, a `key_record_seen` map or a version is outside its
/// r6.6 bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyRecordError {
    TooManyKinds(usize),
    /// A map with no kinds: a sender with nothing to say omits the field.
    NoKinds,
    BadKind(String),
    DuplicateKind(String),
    BadPub {
        kind: String,
    },
    BadVersion {
        kind: String,
    },
    /// An entry that is not exactly `{"pub": ..., "version": ...}`: not an
    /// object, a field missing, or a field other than those two.
    BadEntry {
        kind: String,
    },
    /// The record is not exactly `{"keys": {...}}`, or the map is not an
    /// object. A record-wide `generation` (the r6.5 shape) lands here.
    NotAnObject,
}

impl fmt::Display for KeyRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyKinds(count) => {
                write!(f, "{count} kinds, more than {KEY_RECORD_MAX_KINDS}")
            }
            Self::NoKinds => {
                f.write_str("no kinds; a sender with nothing to announce omits the field instead")
            }
            Self::BadKind(kind) => write!(
                f,
                "kind {kind:?} is not 1 to {KEY_RECORD_MAX_KIND_BYTES} bytes of [a-z0-9_]"
            ),
            Self::DuplicateKind(kind) => write!(f, "kind {kind:?} named twice"),
            Self::BadPub { kind } => write!(
                f,
                "pub for {kind:?} is not even-length lowercase hex of 1 to \
                 {KEY_RECORD_MAX_VALUE_HEX} characters"
            ),
            Self::BadVersion { kind } => write!(
                f,
                "version for {kind:?} is not a decimal string without leading zeros, at most \
                 2^63-1"
            ),
            Self::BadEntry { kind } => write!(
                f,
                "entry for {kind:?} is not exactly an object with string pub and version"
            ),
            Self::NotAnObject => f.write_str("must be exactly an object {\"keys\": {...}}"),
        }
    }
}

impl Error for KeyRecordError {}

/// Check a kind name: 1 to 32 bytes of `[a-z0-9_]`.
fn check_kind(kind: &str) -> Result<(), KeyRecordError> {
    if kind.is_empty()
        || kind.len() > KEY_RECORD_MAX_KIND_BYTES
        || !kind
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
    {
        return Err(KeyRecordError::BadKind(kind.to_string()));
    }
    Ok(())
}

/// Collect kind-keyed entries into a bounded map, refusing the whole set on
/// any bound: 1 to `KEY_RECORD_MAX_KINDS` kinds, valid names, no kind twice.
fn bounded_kinds<T>(
    entries: impl IntoIterator<Item = (String, T)>,
) -> Result<BTreeMap<String, T>, KeyRecordError> {
    let mut map = BTreeMap::new();
    let mut count = 0usize;
    for (kind, value) in entries {
        count += 1;
        check_kind(&kind)?;
        if map.contains_key(&kind) {
            return Err(KeyRecordError::DuplicateKind(kind));
        }
        map.insert(kind, value);
    }
    if count > KEY_RECORD_MAX_KINDS {
        return Err(KeyRecordError::TooManyKinds(count));
    }
    // An empty map would be a second spelling of "nothing to say", which the
    // sender says by omitting the field.
    if map.is_empty() {
        return Err(KeyRecordError::NoKinds);
    }
    Ok(map)
}

fn check_version(kind: &str, version: u64) -> Result<(), KeyRecordError> {
    if i64::try_from(version).is_err() {
        return Err(KeyRecordError::BadVersion {
            kind: kind.to_string(),
        });
    }
    Ok(())
}

impl KeyRecord {
    /// Build a record, refusing it whole if any bound is exceeded: a record is
    /// never partially accepted.
    pub fn new(
        keys: impl IntoIterator<Item = (String, VersionedKey)>,
    ) -> Result<Self, KeyRecordError> {
        let keys = bounded_kinds(keys)?;
        for (kind, key) in &keys {
            let public = &key.public;
            if public.is_empty()
                || public.len() > KEY_RECORD_MAX_VALUE_HEX
                || public.len() % 2 != 0
                || !public
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(KeyRecordError::BadPub { kind: kind.clone() });
            }
            check_version(kind, key.version)?;
        }
        Ok(Self { keys })
    }

    /// The kinds and their keys, sorted by kind.
    pub fn keys(&self) -> &BTreeMap<String, VersionedKey> {
        &self.keys
    }

    pub fn get(&self, kind: &str) -> Option<&VersionedKey> {
        self.keys.get(kind)
    }

    /// This record with only the kinds `keep` accepts, or `None` when no kind
    /// is left: a record with no kinds is never announced.
    pub fn retain(&self, mut keep: impl FnMut(&str, &VersionedKey) -> bool) -> Option<Self> {
        let keys: BTreeMap<String, VersionedKey> = self
            .keys
            .iter()
            .filter(|(kind, key)| keep(kind, key))
            .map(|(kind, key)| (kind.clone(), key.clone()))
            .collect();
        (!keys.is_empty()).then_some(Self { keys })
    }

    /// The wire shape: `{"keys": {kind: {"pub": hex, "version": "<decimal>"}}}`.
    pub fn to_wire(&self) -> Value {
        let keys: serde_json::Map<String, Value> = self
            .keys
            .iter()
            .map(|(kind, key)| {
                (
                    kind.clone(),
                    serde_json::json!({
                        "pub": key.public,
                        "version": key.version.to_string(),
                    }),
                )
            })
            .collect();
        serde_json::json!({ "keys": keys })
    }

    /// Parse and bound the wire shape. The record is closed: exactly one
    /// field, `keys`, so the r6.5 shape with a record-wide `generation` is
    /// refused rather than read as something it is not. Each entry is closed
    /// too, as fed-wire §6 requires.
    pub fn from_wire(value: &Value) -> Result<Self, KeyRecordError> {
        let object = value.as_object().ok_or(KeyRecordError::NotAnObject)?;
        if object.len() != 1 {
            return Err(KeyRecordError::NotAnObject);
        }
        let keys = object
            .get("keys")
            .and_then(Value::as_object)
            .ok_or(KeyRecordError::NotAnObject)?;
        let mut entries = Vec::with_capacity(keys.len());
        for (kind, entry) in keys {
            let bad_entry = || KeyRecordError::BadEntry { kind: kind.clone() };
            let fields = entry.as_object().ok_or_else(bad_entry)?;
            if fields.len() != 2 {
                return Err(bad_entry());
            }
            let public = fields
                .get("pub")
                .and_then(Value::as_str)
                .ok_or_else(bad_entry)?;
            let version = fields.get("version").ok_or_else(bad_entry)?;
            let version = parse_decimal_version(version)
                .ok_or_else(|| KeyRecordError::BadVersion { kind: kind.clone() })?;
            entries.push((kind.clone(), VersionedKey::new(public, version)));
        }
        Self::new(entries)
    }
}

impl KeyRecordSeen {
    /// Build the map, refusing it whole on any bound (the same kind and
    /// version bounds as [`KeyRecord`]).
    pub fn new(versions: impl IntoIterator<Item = (String, u64)>) -> Result<Self, KeyRecordError> {
        let versions = bounded_kinds(versions)?;
        for (kind, version) in &versions {
            check_version(kind, *version)?;
        }
        Ok(Self { versions })
    }

    /// The kinds and the versions held of them, sorted by kind.
    pub fn versions(&self) -> &BTreeMap<String, u64> {
        &self.versions
    }

    pub fn get(&self, kind: &str) -> Option<u64> {
        self.versions.get(kind).copied()
    }

    /// The wire shape: `{kind: "<decimal>"}`.
    pub fn to_wire(&self) -> Value {
        let map: serde_json::Map<String, Value> = self
            .versions
            .iter()
            .map(|(kind, version)| (kind.clone(), Value::String(version.to_string())))
            .collect();
        Value::Object(map)
    }

    pub fn from_wire(value: &Value) -> Result<Self, KeyRecordError> {
        let map = value.as_object().ok_or(KeyRecordError::NotAnObject)?;
        let mut entries = Vec::with_capacity(map.len());
        for (kind, version) in map {
            let version = parse_decimal_version(version)
                .ok_or_else(|| KeyRecordError::BadVersion { kind: kind.clone() })?;
            entries.push((kind.clone(), version));
        }
        Self::new(entries)
    }
}

/// A version on the wire: a non-negative integer written as a decimal string
/// (fed-wire §6), so receivers in any language compare it exactly. It must
/// fit a signed 64-bit integer, because the store keeps it as an SQLite
/// INTEGER.
pub fn parse_decimal_version(value: &Value) -> Option<u64> {
    let text = value.as_str()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // One number, one spelling: "0" is valid, "007" is not, so two peers can
    // never hold the same version under different strings.
    if text.len() > 1 && text.starts_with('0') {
        return None;
    }
    let parsed: u64 = text.parse().ok()?;
    i64::try_from(parsed).ok()?;
    Some(parsed)
}

/// An echo value on the wire (fed-wire §9): exactly 32 lowercase hex characters.
pub fn valid_echo_value(text: &str) -> bool {
    valid_machine_id(text)
}

/// A machine id on the wire: exactly 32 lowercase hex characters.
pub fn valid_machine_id(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// An account's convergent hub choice. Hosted hubs are reserved, not applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubChoice {
    pub kind: String,
    pub fingerprint: Option<String>,
    pub generation: u64,
    pub set_by: String,
}

impl HubChoice {
    pub fn supersedes(&self, other: &Self) -> bool {
        self.generation > other.generation
            || (self.generation == other.generation && self.set_by < other.set_by)
    }

    pub fn to_wire(&self) -> Value {
        let mut value = serde_json::json!({
            "kind": self.kind, "generation": self.generation.to_string(), "set_by": self.set_by
        });
        if let Some(fingerprint) = &self.fingerprint {
            value["fingerprint"] = Value::String(fingerprint.clone());
        }
        value
    }
}

/// The TLS authority and leaf port, vouched for only by the hub's own session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubPin {
    pub spki_sha256: String,
    pub leaf_port: u16,
}

impl HubPin {
    pub fn from_wire(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        if object.len() != 2 {
            return None;
        }
        let spki_sha256 = object.get("spki_sha256")?.as_str()?;
        if spki_sha256.len() != 64
            || !spki_sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        let leaf_port = u16::try_from(object.get("leaf_port")?.as_u64()?).ok()?;
        (leaf_port != 0).then(|| Self {
            spki_sha256: spki_sha256.into(),
            leaf_port,
        })
    }

    pub fn to_wire(&self) -> Value {
        serde_json::json!({"spki_sha256": self.spki_sha256, "leaf_port": self.leaf_port})
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubAnnouncement {
    pub choice: HubChoice,
    pub pin: Option<HubPin>,
}

impl HubAnnouncement {
    /// Closed objects keep malformed known fields from being silently ignored.
    pub fn from_wire(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        if object.len() != 1 + usize::from(object.contains_key("pin")) {
            return None;
        }
        let choice = object.get("choice")?.as_object()?;
        let kind = choice.get("kind")?.as_str()?;
        let fingerprint = match kind {
            "computer" => {
                let fingerprint = choice.get("fingerprint")?.as_str()?;
                if !valid_machine_id(fingerprint) || choice.len() != 4 {
                    return None;
                }
                Some(fingerprint.to_string())
            }
            "none" | "hosted" if choice.len() == 3 => None,
            _ => return None,
        };
        let generation = parse_decimal_version(choice.get("generation")?)?;
        let set_by = choice.get("set_by")?.as_str()?;
        if !valid_machine_id(set_by) {
            return None;
        }
        let pin = match object.get("pin") {
            Some(value) => Some(HubPin::from_wire(value)?),
            None => None,
        };
        Some(Self {
            choice: HubChoice {
                kind: kind.into(),
                fingerprint,
                generation,
                set_by: set_by.into(),
            },
            pin,
        })
    }

    pub fn to_wire(&self) -> Value {
        let mut value = serde_json::json!({"choice": self.choice.to_wire()});
        if let Some(pin) = &self.pin {
            value["pin"] = pin.to_wire();
        }
        value
    }
}

/// The identity fields of a hello (r6.5 `machine_id`, r6.6 `key_record` and
/// `key_record_seen`), validated. Absent means exactly what a peer that
/// predates the field means.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HelloAnnouncement {
    pub machine_id: Option<String>,
    pub key_record: Option<KeyRecord>,
    /// The versions the sender holds of the RECEIVER's keys, per kind.
    pub key_record_seen: Option<KeyRecordSeen>,
    pub hub: Option<HubAnnouncement>,
    pub hub_detached: bool,
    /// What the sender says this peer may add, for display only.
    pub lets_you_add: Option<LetsYouAdd>,
}

/// Device classes in the display-only `lets_you_add` announcement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LetsYouAdd {
    pub app: bool,
    pub computer: bool,
    pub phone: bool,
}

impl LetsYouAdd {
    pub fn classes(self) -> Vec<&'static str> {
        [
            self.app.then_some("app"),
            self.computer.then_some("computer"),
            self.phone.then_some("phone"),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    fn from_wire(value: &Value) -> Option<Self> {
        let mut classes = Self::default();
        for item in value.as_array()? {
            match item.as_str()? {
                "app" => classes.app = true,
                "computer" => classes.computer = true,
                "phone" => classes.phone = true,
                _ => {}
            }
        }
        Some(classes)
    }
}

/// The inner protocol version this implementation speaks. Production code
/// negotiates from `session::SUPPORTED_VERSIONS`; only the tests use this.
#[cfg(test)]
pub const INNER_VERSION: u64 = 1;

impl HelloHeader {
    /// Range-validate an inbound hello (fed-wire §6 valid ranges). A failure
    /// here answers `bye {code:"fed_limits_unsupported"}`.
    pub fn validate_ranges(&self) -> Result<(), HelloRangeError> {
        self.validated_announcement().map(drop)
    }

    /// [`validate_ranges`](Self::validate_ranges), returning the validated
    /// identity fields it had to decode anyway, so a caller that needs both
    /// decodes them once.
    pub fn validated_announcement(&self) -> Result<HelloAnnouncement, HelloRangeError> {
        self.validate_common_limits()?;
        self.session_kind()?;
        self.bridge_id()?;
        self.announcement()
    }

    /// Check the bounds shared by all hello kinds, without decoding identity fields.
    pub(crate) fn validate_common_limits(&self) -> Result<(), HelloRangeError> {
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
        self.validate_subscription_limit(false)?;
        range(
            "keepalive_interval_ms",
            self.keepalive_interval_ms,
            MIN_KEEPALIVE_MS,
            MAX_KEEPALIVE_MS,
        )?;
        if self.versions.is_empty() || self.versions.len() > MAX_HELLO_VERSIONS {
            return Err(HelloRangeError::BadVersions);
        }
        if self.features.len() > MAX_HELLO_FEATURES {
            return Err(HelloRangeError::TooManyFeatures);
        }
        if let Some(name) = &self.device_name {
            if name.len() > MAX_HELLO_DEVICE_NAME_BYTES {
                return Err(HelloRangeError::DeviceNameTooLong);
            }
        }
        if !valid_uuid(&self.incarnation) {
            return Err(HelloRangeError::BadIncarnation);
        }
        // The serving-ledger proof boundary. An empty epoch never reaches the
        // ledger: this runs before any negotiated session is built.
        if self.ledger_epoch.is_empty() {
            return Err(HelloRangeError::EmptyLedgerEpoch);
        }
        Ok(())
    }

    /// The session this hello asks for (fed-wire §6). Absent means an
    /// ordinary session. Any value other than `"share"` or `"leaf_bridge"`
    /// is refused, and so is a share or bridge hello that carries
    /// `connection_attempt_id`, because that id exists only for
    /// duplicate-session arbitration, which neither kind ever enters. Every
    /// refusal answers `fed_limits_unsupported`.
    pub fn session_kind(&self) -> Result<SessionKind, HelloRangeError> {
        let kind = match &self.session_kind {
            None => return Ok(SessionKind::Ordinary),
            Some(value) if value.as_str() == Some(SESSION_KIND_SHARE) => SessionKind::Share,
            Some(value) if value.as_str() == Some(SESSION_KIND_LEAF_BRIDGE) => {
                SessionKind::LeafBridge
            }
            Some(_) => return Err(HelloRangeError::BadSessionKind),
        };
        if self.connection_attempt_id.is_some() {
            return Err(match kind {
                SessionKind::LeafBridge => HelloRangeError::BridgeWithAttemptId,
                _ => HelloRangeError::ShareWithAttemptId,
            });
        }
        Ok(kind)
    }

    /// The bridge request this bridge hello answers (fed-wire §3.9), or `None`
    /// when the hello carries no `bridge_id`. The member is legal only on a
    /// `leaf_bridge` hello and only as 32 lowercase hex characters; anything
    /// else answers `fed_limits_unsupported`.
    pub fn bridge_id(&self) -> Result<Option<String>, HelloRangeError> {
        let Some(value) = &self.bridge_id else {
            return Ok(None);
        };
        if self.session_kind()? != SessionKind::LeafBridge {
            return Err(HelloRangeError::BridgeIdOutsideBridge);
        }
        match value.as_str() {
            Some(id) if valid_bridge_id(id) => Ok(Some(id.to_string())),
            _ => Err(HelloRangeError::BadBridgeId),
        }
    }

    /// The validated identity fields. A malformed machine ID, key claim or
    /// hub choice fails the whole hello with `fed_limits_unsupported`, except
    /// that a detached sender's hub choice is ignored entirely.
    pub fn announcement(&self) -> Result<HelloAnnouncement, HelloRangeError> {
        let machine_id = match &self.machine_id {
            None => None,
            Some(value) => match value.as_str() {
                Some(text) if valid_machine_id(text) => Some(text.to_string()),
                _ => return Err(HelloRangeError::BadMachineId),
            },
        };
        let key_record = self
            .key_record
            .as_ref()
            .map(KeyRecord::from_wire)
            .transpose()
            .map_err(HelloRangeError::BadKeyRecord)?;
        let key_record_seen = self
            .key_record_seen
            .as_ref()
            .map(KeyRecordSeen::from_wire)
            .transpose()
            .map_err(HelloRangeError::BadKeyRecordSeen)?;
        Ok(HelloAnnouncement {
            machine_id,
            key_record,
            key_record_seen,
            hub: match (self.hub_detached, &self.hub) {
                (false, Some(value)) => {
                    Some(HubAnnouncement::from_wire(value).ok_or(HelloRangeError::BadHub)?)
                }
                _ => None,
            },
            hub_detached: self.hub_detached,
            lets_you_add: self.lets_you_add,
        })
    }

    /// A negotiated serving hello must announce its cap. Origin-only peers may
    /// omit it; any cap they do send is still checked, including on legacy hellos.
    pub fn validate_subscription_limit(&self, require_cap: bool) -> Result<(), HelloRangeError> {
        let valid = match &self.max_subscriptions {
            None => !require_cap,
            Some(value) => value.as_u64().is_some_and(|cap| {
                (crate::profile::MIN_MAX_SUBSCRIPTIONS..=crate::profile::MAX_MAX_SUBSCRIPTIONS)
                    .contains(&cap)
            }),
        };
        if valid {
            Ok(())
        } else {
            Err(HelloRangeError::BadMaxSubscriptions)
        }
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
    BadMaxSubscriptions,
    TooManyFeatures,
    DeviceNameTooLong,
    BadIncarnation,
    EmptyLedgerEpoch,
    BadMachineId,
    BadKeyRecord(KeyRecordError),
    BadKeyRecordSeen(KeyRecordError),
    BadHub,
    BadSessionKind,
    ShareWithAttemptId,
    BridgeWithAttemptId,
    BridgeIdOutsideBridge,
    BadBridgeId,
}

impl fmt::Display for HelloRangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMaxSubscriptions => write!(
                f,
                "hello max_subscriptions must be an integer in {}..={}",
                crate::profile::MIN_MAX_SUBSCRIPTIONS,
                crate::profile::MAX_MAX_SUBSCRIPTIONS
            ),
            Self::OutOfRange { field, value } => {
                write!(f, "hello {field} = {value} outside the accepted range")
            }
            Self::BadVersions => {
                write!(f, "hello versions must have 1-{MAX_HELLO_VERSIONS} entries")
            }
            Self::TooManyFeatures => {
                write!(f, "hello features exceed {MAX_HELLO_FEATURES} entries")
            }
            Self::DeviceNameTooLong => write!(
                f,
                "hello device_name exceeds {MAX_HELLO_DEVICE_NAME_BYTES} bytes"
            ),
            Self::BadIncarnation => write!(f, "hello incarnation is not a UUID"),
            Self::EmptyLedgerEpoch => write!(f, "hello ledger_epoch is empty"),
            Self::BadMachineId => {
                write!(f, "hello machine_id is not 32 lowercase hex characters")
            }
            Self::BadKeyRecord(error) => write!(f, "hello key_record: {error}"),
            Self::BadKeyRecordSeen(error) => write!(f, "hello key_record_seen: {error}"),
            Self::BadHub => write!(f, "hello hub is outside the accepted bounds"),
            Self::BadSessionKind => {
                write!(f, "hello session_kind is not \"share\" or \"leaf_bridge\"")
            }
            Self::ShareWithAttemptId => {
                write!(f, "share hello carries connection_attempt_id")
            }
            Self::BridgeWithAttemptId => {
                write!(f, "leaf_bridge hello carries connection_attempt_id")
            }
            Self::BridgeIdOutsideBridge => {
                write!(f, "bridge_id on a hello that is not a leaf_bridge hello")
            }
            Self::BadBridgeId => write!(f, "hello bridge_id is not 32 lowercase hex characters"),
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

fn parse_remote_pair_header(
    kind: &str,
    obj: &serde_json::Map<String, Value>,
) -> Result<FedHeader, HeaderError> {
    use crate::remote_pair::{ControlRefusal, Frame};
    Ok(
        match crate::remote_pair::parse_frame(kind, obj).map_err(|_| HeaderError::FieldRange {
            field: "remote pairing header",
        })? {
            Frame::Open { device_key, class } => FedHeader::RemotePairOpen { device_key, class },
            Frame::Opened(window) => FedHeader::RemotePairOpened(window),
            Frame::Code { attempt, code } => FedHeader::RemotePairCode { attempt, code },
            Frame::Confirm { attempt, decision } => {
                FedHeader::RemotePairConfirm { attempt, decision }
            }
            Frame::Cancel(window) => FedHeader::RemotePairCancel(window),
            Frame::Done { window, outcome } => FedHeader::RemotePairDone { window, outcome },
            Frame::OpenRefused(code) => FedHeader::RemotePairRefused(ControlRefusal::Open(code)),
            Frame::WindowRefused { window, code } => {
                FedHeader::RemotePairRefused(ControlRefusal::Window { window, code })
            }
            _ => {
                return Err(HeaderError::FieldRange {
                    field: "pairing-only type",
                })
            }
        },
    )
}

/// Parse and schema-validate a header document (fed-wire §5.0: binding
/// schemas — a known type missing a required field or failing a type/range
/// check is a protocol violation, never a guess).
pub fn parse_header(bytes: &[u8]) -> Result<FedHeader, HeaderError> {
    parse_header_for_session(bytes, false)
}

/// Share headers remain closed; only a mutually negotiated v2 session adds `framed`.
pub fn parse_header_for_session(bytes: &[u8], share_v2: bool) -> Result<FedHeader, HeaderError> {
    let mut doc = strict_json::parse(bytes).map_err(HeaderError::Json)?;
    // Taken out before any check can fail, so that its text is wiped in every
    // case. Only a hello has it: other types keep the member and judge it.
    let link_kem = if doc["type"] == "hello" {
        doc.as_object_mut()
            .and_then(|obj| obj.remove("link_kem"))
            .map(HelloLinkKem)
    } else {
        None
    };
    let obj = doc.as_object().expect("strict parse guarantees an object");

    let type_name = require_str(obj, "type")?;
    Ok(match type_name {
        kind if crate::remote_pair::CONTROL_TYPES.contains(&kind) => {
            parse_remote_pair_header(kind, obj)?
        }
        kind @ (crate::approval_key::VOUCH | crate::approval_key::RESULT) => {
            FedHeader::ApprovalKey(crate::approval_key::Frame::parse(kind, obj).ok_or(
                HeaderError::FieldRange {
                    field: "approval key header",
                },
            )?)
        }
        kind @ (crate::approval_key::OWN_APP_KEY | crate::approval_key::OWN_APP_RESULT) => {
            FedHeader::OwnAppKey(crate::approval_key::OwnAppFrame::parse(kind, obj).ok_or(
                HeaderError::FieldRange {
                    field: "own app key header",
                },
            )?)
        }
        kind if crate::introduce::TYPES.contains(&kind) => FedHeader::Introduce(
            crate::introduce::Frame::parse(kind, obj).ok_or(HeaderError::FieldRange {
                field: "introduction header",
            })?,
        ),
        "pairing_result"
        | "pair_commit"
        | "pair_nonce"
        | "pair_reveal"
        | "pair_confirm"
        | "pairing_attestation"
        | "remote_pair_window"
        | "remote_pair_match"
        | "remote_pair_status"
        | "remote_pair_result" => {
            return Err(HeaderError::FieldRange {
                field: "pairing-only type",
            })
        }
        "hello" => FedHeader::Hello(HelloHeader {
            versions: require_u64_array(obj, "versions")?,
            features: require_str_array(obj, "features")?,
            max_body_bytes: require_safe_int(obj, "max_body_bytes")?,
            max_in_flight: require_safe_int(obj, "max_in_flight")?,
            max_subscriptions: obj.get("max_subscriptions").cloned(),
            keepalive_interval_ms: require_safe_int(obj, "keepalive_interval_ms")?,
            incarnation: require_str(obj, "incarnation")?.to_string(),
            // Presence and type only. Emptiness is a range check in
            // `validate_ranges`, so an empty epoch is answered with
            // `fed_limits_unsupported` as fed-wire section 6 lists it, not as
            // a malformed header that closes with no reason.
            ledger_epoch: require_str(obj, "ledger_epoch")?.to_string(),
            device_name: optional_str(obj, "device_name")?.map(str::to_string),
            connection_attempt_id: optional_connection_attempt_id(obj)?,
            machine_id: obj.get("machine_id").cloned(),
            key_record: obj.get("key_record").cloned(),
            key_record_seen: obj.get("key_record_seen").cloned(),
            hub: obj.get("hub").cloned(),
            hub_detached: obj.get("hub_detached").and_then(Value::as_bool) == Some(true),
            lets_you_add: obj.get("lets_you_add").and_then(LetsYouAdd::from_wire),
            session_kind: obj.get("session_kind").cloned(),
            bridge_id: obj.get("bridge_id").cloned(),
            link_kem,
            app_version: obj
                .get("app_version")
                .and_then(AppVersion::from_wire)
                .map(Box::new),
        }),
        "share_ready" | "share_call" | "share_result" => {
            parse_share_header(type_name, obj, share_v2)?
        }
        "bridge_ready" | "bridge_request" | "bridge_refused" => {
            parse_bridge_header(type_name, obj)?
        }
        "session_assertion" => match parse_android_signature(bytes.len(), obj) {
            Some(signature) => FedHeader::AndroidSessionSignature { signature },
            None => FedHeader::SessionAssertion {
                assertion: parse_session_assertion(bytes.len(), obj),
            },
        },
        "subscribe" | "open" | "subscription_refused" | "notice" | "end" | "unsubscribe" => {
            let keys: &[&str] = match type_name {
                "subscribe" => &["type", "id", "module", "op"],
                "subscription_refused" => &["type", "id", "code"],
                "end" => &["type", "id", "reason"],
                _ => &["type", "id"],
            };
            if obj.keys().any(|key| !keys.contains(&key.as_str())) {
                return Err(HeaderError::FieldRange {
                    field: "header keys",
                });
            }
            let id = require_safe_int(obj, "id")?;
            match type_name {
                "subscribe" => {
                    let module = require_str(obj, "module")?;
                    let op = require_str(obj, "op")?;
                    if !crate::profile::valid_identifier(module) {
                        return Err(HeaderError::FieldRange { field: "module" });
                    }
                    if !crate::profile::valid_operation_name(op) {
                        return Err(HeaderError::FieldRange { field: "op" });
                    }
                    FedHeader::Subscribe {
                        id,
                        module: module.into(),
                        op: op.into(),
                    }
                }
                "open" => FedHeader::Open { id },
                "subscription_refused" => FedHeader::SubscriptionRefused {
                    id,
                    code: require_nonempty_str(obj, "code")?.into(),
                },
                "notice" => FedHeader::Notice { id },
                "end" => FedHeader::End {
                    id,
                    reason: require_nonempty_str(obj, "reason")?.into(),
                },
                _ => FedHeader::Unsubscribe { id },
            }
        }
        "bye" => {
            let code = require_str(obj, "code")?;
            FedHeader::Bye {
                code: code.to_string(),
                message: optional_str(obj, "message")?.map(str::to_string),
                restarting: code == "fed_shutdown"
                    && obj.get("restarting") == Some(&Value::Bool(true)),
            }
        }
        "keepalive" => FedHeader::Keepalive {
            confirmed_watermark: optional_effect(obj, "confirmed_watermark")?,
            confirmed_effects: optional_confirmed_effects(obj)?,
            echo: optional_echo(obj, "echo"),
            echoed: optional_echo(obj, "echoed"),
        },
        "catalog" => FedHeader::Catalog {
            generation: require_safe_int(obj, "generation")?,
        },
        "call" => FedHeader::Call {
            effect: require_effect(obj, "effect")?,
            origin: obj.get("origin").cloned(),
            deferred: obj.get("deferred").cloned(),
            on_behalf_of: match obj.get("on_behalf_of") {
                None => None,
                Some(value) if value.is_object() => Some(value.clone()),
                Some(_) => {
                    return Err(HeaderError::FieldType {
                        field: "on_behalf_of",
                    })
                }
            },
            module: require_str(obj, "module")?.to_string(),
            surface: CallSurface::from_optional_str(optional_str(obj, "surface")?),
            mutating: optional_bool(obj, "mutating")?,
            confirmed_watermark: optional_effect(obj, "confirmed_watermark")?,
            confirmed_effects: optional_confirmed_effects(obj)?,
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
            framed: optional_bool(obj, "framed")?.unwrap_or(false),
        },
        "call_frame" => FedHeader::CallFrame {
            effect: require_effect(obj, "effect")?,
            kind: {
                let k = require_str(obj, "k")?;
                CallFrameKind::from_str(k).ok_or(HeaderError::FieldRange { field: "k" })?
            },
            binary: require_bool(obj, "binary")?,
            last: require_bool(obj, "last")?,
            body_omitted: optional_bool(obj, "body_omitted")?.unwrap_or(false),
        },
        "call_cancel" => FedHeader::CallCancel {
            effect: require_effect(obj, "effect")?,
        },
        "effect_status" => FedHeader::EffectStatus {
            effect: require_effect(obj, "effect")?,
        },
        "effect_status_list" => {
            let query_id = require_query_id(obj)?;
            let entries = require_field(obj, "effects")?
                .as_array()
                .ok_or(HeaderError::FieldRange { field: "effects" })?;
            if !(1..=MAX_LIST_EFFECTS).contains(&entries.len()) {
                return Err(HeaderError::FieldRange { field: "effects" });
            }
            let mut effects = Vec::with_capacity(entries.len());
            for entry in entries {
                let mut wrapper = Obj::new();
                wrapper.insert("effect".into(), entry.clone());
                let effect = require_effect(&wrapper, "effect")?;
                if effects.contains(&effect) {
                    return Err(HeaderError::FieldRange { field: "effects" });
                }
                effects.push(effect);
            }
            FedHeader::EffectStatusList { query_id, effects }
        }
        "effect_status_list_result" => {
            let query_id = require_query_id(obj)?;
            let ledger_epoch = require_nonempty_str(obj, "ledger_epoch")?.to_string();
            let busy = optional_bool(obj, "busy")?.unwrap_or(false);
            let entries = require_field(obj, "items")?
                .as_array()
                .ok_or(HeaderError::FieldRange { field: "items" })?;
            if entries.len() > MAX_LIST_EFFECTS || (busy == !entries.is_empty()) {
                return Err(HeaderError::FieldRange { field: "items" });
            }
            let items = entries
                .iter()
                .map(parse_list_item)
                .collect::<Result<Vec<_>, _>>()?;
            FedHeader::EffectStatusListResult {
                query_id,
                ledger_epoch,
                busy,
                items,
            }
        }
        "effect_status_result" => {
            let status = EffectStatusKind::from_str(require_str(obj, "status")?)
                .ok_or(HeaderError::FieldRange { field: "status" })?;
            let raw_k = optional_str(obj, "k")?
                .map(|k| CallFrameKind::from_str(k).ok_or(HeaderError::FieldRange { field: "k" }))
                .transpose()?;
            let k = match status {
                EffectStatusKind::Recorded => match raw_k {
                    Some(kind) if kind.is_terminal() => Some(kind),
                    Some(_) => return Err(HeaderError::FieldRange { field: "k" }),
                    None => return Err(HeaderError::MissingField { field: "k" }),
                },
                _ => {
                    if raw_k.is_some() {
                        return Err(HeaderError::FieldRange { field: "k" });
                    }
                    None
                }
            };
            let ledger_complete = require_bool(obj, "ledger_complete")?;
            require_confirmed_complete(status, ledger_complete)?;
            if status != EffectStatusKind::Recorded && obj.contains_key("body_omitted") {
                return Err(HeaderError::FieldRange {
                    field: "body_omitted",
                });
            }
            FedHeader::EffectStatusResult {
                effect: require_effect(obj, "effect")?,
                status,
                k,
                body_omitted: optional_bool(obj, "body_omitted")?.unwrap_or(false),
                ledger_complete,
                running: optional_running(obj, status, ledger_complete)?,
                ledger_epoch: require_nonempty_str(obj, "ledger_epoch")?.to_string(),
            }
        }
        other => FedHeader::Unknown {
            type_name: other.to_string(),
        },
    })
}

type Obj = serde_json::Map<String, Value>;

/// The decoded assertion of a well-formed `session_assertion` header, or
/// `None` when the header breaks its closed schema (fed-wire §3.6.1).
fn parse_session_assertion(header_len: usize, obj: &Obj) -> Option<Vec<u8>> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    // `type` is already present, so two members means exactly `type` and `assertion`.
    if header_len > MAX_SESSION_ASSERTION_HEADER || obj.len() != 2 {
        return None;
    }
    let assertion = URL_SAFE_NO_PAD
        .decode(obj.get("assertion")?.as_str()?)
        .ok()?;
    (!assertion.is_empty()).then_some(assertion)
}

/// The decoded signature of a well-formed `session_assertion` header in its
/// Android form, whose schema is closed too.
fn parse_android_signature(header_len: usize, obj: &Obj) -> Option<Vec<u8>> {
    // `type` is already present, so three members means exactly these two more.
    if header_len > MAX_SESSION_ASSERTION_HEADER
        || obj.len() != 3
        || obj.get("format")?.as_str()? != crate::pairing::ANDROID_PROOF_FORMAT
    {
        return None;
    }
    crate::pairing::decode_nonempty(obj.get("signature")?.as_str()?)
}

/// The three bridge headers are closed (fed-wire §3.9): a missing member, an
/// extra member, a `bridge_id` that is not 32 lowercase hex characters, or a
/// refusal code outside the two §3.9 names is a header-schema violation.
fn parse_bridge_header(type_name: &str, obj: &Obj) -> Result<FedHeader, HeaderError> {
    let members: &[&str] = match type_name {
        "bridge_ready" => &["type"],
        "bridge_request" => &["type", "bridge_id"],
        _ => &["type", "bridge_id", "code"],
    };
    if obj.keys().any(|key| !members.contains(&key.as_str())) {
        return Err(HeaderError::FieldRange {
            field: "header keys",
        });
    }
    if type_name == "bridge_ready" {
        return Ok(FedHeader::BridgeReady);
    }
    let bridge_id = require_str(obj, "bridge_id")?;
    if !valid_bridge_id(bridge_id) {
        return Err(HeaderError::FieldRange { field: "bridge_id" });
    }
    let bridge_id = bridge_id.to_string();
    if type_name == "bridge_request" {
        return Ok(FedHeader::BridgeRequest { bridge_id });
    }
    let code = require_str(obj, "code")?;
    if !BRIDGE_REFUSAL_CODES.contains(&code) {
        return Err(HeaderError::FieldRange { field: "code" });
    }
    Ok(FedHeader::BridgeRefused {
        bridge_id,
        code: code.to_string(),
    })
}

/// The three share headers are closed (fed-wire §3.7): a missing member, an
/// extra member, a non-canonical `share_id`, or a `never_ran` other than an
/// `error`'s `true` is a header-schema violation, never ignored.
fn parse_share_header(
    type_name: &str,
    obj: &Obj,
    share_v2: bool,
) -> Result<FedHeader, HeaderError> {
    let (required, optional): (&[&str], &[&str]) = match type_name {
        "share_ready" => (&["type"], &[]),
        "share_call" if share_v2 => (&["type", "share_id", "module"], &["framed"]),
        "share_call" => (&["type", "share_id", "module"], &[]),
        _ => (&["type", "share_id", "k"], &["never_ran"]),
    };
    if obj
        .keys()
        .any(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
    {
        return Err(HeaderError::FieldRange {
            field: "header keys",
        });
    }
    if type_name == "share_ready" {
        return Ok(FedHeader::ShareReady);
    }
    let share_id = require_str(obj, "share_id")?;
    if !valid_share_id(share_id) {
        return Err(HeaderError::FieldRange { field: "share_id" });
    }
    let share_id = share_id.to_string();
    if type_name == "share_call" {
        let module = require_str(obj, "module")?;
        if !crate::profile::valid_identifier(module) {
            return Err(HeaderError::FieldRange { field: "module" });
        }
        return Ok(FedHeader::ShareCall {
            share_id,
            module: module.to_string(),
            framed: match obj.get("framed") {
                None => false,
                Some(Value::Bool(true)) => true,
                Some(_) => return Err(HeaderError::FieldRange { field: "framed" }),
            },
        });
    }
    let kind = ShareResultKind::from_str(require_str(obj, "k")?)
        .ok_or(HeaderError::FieldRange { field: "k" })?;
    // One encoding only: the member is absent, or `true` on an `error`.
    let never_ran = match obj.get("never_ran") {
        None => false,
        Some(Value::Bool(true)) if kind == ShareResultKind::Error => true,
        Some(_) => return Err(HeaderError::FieldRange { field: "never_ran" }),
    };
    Ok(FedHeader::ShareResult {
        share_id,
        kind,
        never_ran,
    })
}

/// A `share_result` `error` body is a fed-wire §8.5 error object: strict JSON
/// with a non-empty string `code` and, if present, a string `message`. With
/// `never_ran`, the code must be a federation refusal that can prove no
/// attempt ran: a `fed_` code other than `fed_bad_call`,
/// `fed_dispatch_ambiguous`, `fed_share_id_conflict`, `fed_share_expired_id`
/// and `fed_share_outcome_withheld` ([`never_ran_allowed`]).
fn validate_share_result_body(header: &FedHeader, body: &[u8]) -> Result<(), FrameError> {
    let FedHeader::ShareResult {
        kind: ShareResultKind::Error,
        never_ran,
        ..
    } = header
    else {
        return Ok(());
    };
    let code = strict_json::parse(body).ok().and_then(|value| {
        let obj = value.as_object().expect("strict parse guarantees object");
        let code = obj.get("code").and_then(Value::as_str)?;
        (!code.is_empty() && obj.get("message").is_none_or(Value::is_string))
            .then(|| code.to_string())
    });
    match code {
        Some(code) if !*never_ran || never_ran_allowed(&code) => Ok(()),
        Some(_) => Err(FrameError::Header(HeaderError::FieldRange {
            field: "never_ran",
        })),
        None => Err(FrameError::Header(HeaderError::FieldRange {
            field: "share_result error body",
        })),
    }
}

fn known_bodyless_end(reason: &str) -> bool {
    matches!(
        reason,
        "completed"
            | "unsubscribed"
            | "lagged"
            | "module_restarted"
            | "not_exposed"
            | "revoked"
            | "rotating"
            | "draining"
    )
}

/// Encode the exact subscription header schema, preserving decimal safe-integer IDs.
pub fn subscription_header(header: &FedHeader) -> Result<Vec<u8>, HeaderError> {
    #[derive(serde::Serialize)]
    #[serde(tag = "type", rename_all = "snake_case")]
    enum Wire<'a> {
        Subscribe {
            id: u64,
            module: &'a str,
            op: &'a str,
        },
        Open {
            id: u64,
        },
        SubscriptionRefused {
            id: u64,
            code: &'a str,
        },
        Notice {
            id: u64,
        },
        End {
            id: u64,
            reason: &'a str,
        },
        Unsubscribe {
            id: u64,
        },
    }
    let wire = match header {
        FedHeader::Subscribe { id, module, op } => Wire::Subscribe {
            id: *id,
            module,
            op,
        },
        FedHeader::Open { id } => Wire::Open { id: *id },
        FedHeader::SubscriptionRefused { id, code } => Wire::SubscriptionRefused { id: *id, code },
        FedHeader::Notice { id } => Wire::Notice { id: *id },
        FedHeader::End { id, reason } => Wire::End { id: *id, reason },
        FedHeader::Unsubscribe { id } => Wire::Unsubscribe { id: *id },
        _ => return Err(HeaderError::FieldRange { field: "type" }),
    };
    let bytes = serde_json::to_vec(&wire).expect("subscription header serialization cannot fail");
    parse_header(&bytes)?;
    Ok(bytes)
}

fn validate_subscription_body(header: &FedHeader, body: &[u8]) -> Result<(), FrameError> {
    if matches!(header, FedHeader::End { reason, .. } if reason == "module_error") {
        // The body may be as large as the negotiated body cap and only its
        // validity and two members matter, so it is checked without building
        // a JSON tree of it.
        use strict_json::TopLevelMember;
        let valid = strict_json::validate_top_level_strings(body, ["code", "message"]).is_ok_and(
            |[code, message]| {
                matches!(code, TopLevelMember::String(code) if !code.is_empty())
                    && !matches!(message, TopLevelMember::Other)
            },
        );
        if !valid {
            return Err(FrameError::Header(HeaderError::FieldRange {
                field: "module_error body",
            }));
        }
    }
    Ok(())
}

fn require_query_id(obj: &Obj) -> Result<u64, HeaderError> {
    require_safe_int(obj, "query_id").map_err(|err| match err {
        HeaderError::FieldType { .. } => HeaderError::FieldRange { field: "query_id" },
        other => other,
    })
}

fn require_confirmed_complete(status: EffectStatusKind, complete: bool) -> Result<(), HeaderError> {
    if status == EffectStatusKind::Confirmed && !complete {
        return Err(HeaderError::FieldRange {
            field: "ledger_complete",
        });
    }
    Ok(())
}

/// The `running` member of a status answer. An answer that knows how the
/// change ended, or proves that it never ran, can't also say that it runs.
fn optional_running(
    obj: &Obj,
    status: EffectStatusKind,
    ledger_complete: bool,
) -> Result<bool, HeaderError> {
    let running = optional_bool(obj, "running")?.unwrap_or(false);
    if running && (status != EffectStatusKind::NotFound || ledger_complete) {
        return Err(HeaderError::FieldRange { field: "running" });
    }
    Ok(running)
}

fn parse_list_item(value: &Value) -> Result<EffectStatusListItem, HeaderError> {
    let obj = value
        .as_object()
        .ok_or(HeaderError::FieldRange { field: "items" })?;
    let effect = require_effect(obj, "effect")?;
    let status = EffectStatusKind::from_str(require_str(obj, "status")?)
        .filter(|s| *s != EffectStatusKind::Busy)
        .ok_or(HeaderError::FieldRange { field: "status" })?;
    let ledger_complete = require_bool(obj, "ledger_complete")?;
    require_confirmed_complete(status, ledger_complete)?;
    let running = optional_running(obj, status, ledger_complete)?;
    let k = optional_str(obj, "k")?
        .map(|raw| CallFrameKind::from_str(raw).ok_or(HeaderError::FieldRange { field: "k" }))
        .transpose()?;
    if status == EffectStatusKind::Recorded {
        match k {
            None => return Err(HeaderError::MissingField { field: "k" }),
            Some(kind) if !kind.is_terminal() => {
                return Err(HeaderError::FieldRange { field: "k" })
            }
            _ => {}
        }
    } else if k.is_some() {
        return Err(HeaderError::FieldRange { field: "k" });
    }
    let body_omitted = optional_bool(obj, "body_omitted")?.unwrap_or(false);
    let body_deferred = optional_bool(obj, "body_deferred")?.unwrap_or(false);
    if status != EffectStatusKind::Recorded
        && (obj.contains_key("body_omitted") || obj.contains_key("body_deferred"))
        || body_omitted && body_deferred
    {
        return Err(HeaderError::FieldRange {
            field: "body_omitted",
        });
    }
    let body_len = require_safe_int(obj, "body_len")?;
    if body_len != 0 && (status != EffectStatusKind::Recorded || body_omitted || body_deferred) {
        return Err(HeaderError::FieldRange { field: "body_len" });
    }
    Ok(EffectStatusListItem {
        effect,
        status,
        ledger_complete,
        running,
        k,
        body_omitted,
        body_deferred,
        body_len,
    })
}

#[cfg(test)]
mod audit_status_tests {
    use super::*;

    #[test]
    fn single_status_omission_bit_requires_recorded_status() {
        for status in ["not_found", "expired", "confirmed", "busy"] {
            for omitted in [true, false] {
                let header = serde_json::json!({"type":"effect_status_result", "effect":{"incarnation":"00000000-0000-0000-0000-000000000001","seq":1}, "status":status, "body_omitted":omitted, "ledger_complete":true, "ledger_epoch":"epoch"});
                assert!(
                    matches!(
                        parse_header(&serde_json::to_vec(&header).unwrap()),
                        Err(HeaderError::FieldRange {
                            field: "body_omitted"
                        })
                    ),
                    "non-recorded omission bit accepted: {status}/{omitted}"
                );
            }
        }
        let recorded = br#"{"type":"effect_status_result","effect":{"incarnation":"00000000-0000-0000-0000-000000000001","seq":1},"status":"recorded","k":"response","body_omitted":true,"ledger_complete":true,"ledger_epoch":"epoch"}"#;
        assert!(FrameAssembler::new(4096)
            .feed(&encode_frame(recorded, &[]).unwrap())
            .is_ok());
    }
}

fn optional_confirmed_effects(obj: &Obj) -> Result<Option<Vec<ConfirmedRange>>, HeaderError> {
    let Some(value) = obj.get("confirmed_effects") else {
        return Ok(None);
    };
    let entries = value.as_array().ok_or(HeaderError::FieldRange {
        field: "confirmed_effects",
    })?;
    if !(1..=MAX_CONFIRMED_RANGES).contains(&entries.len()) {
        return Err(HeaderError::FieldRange {
            field: "confirmed_effects",
        });
    }
    entries
        .iter()
        .map(|entry| {
            let range = entry.as_object().ok_or(HeaderError::FieldRange {
                field: "confirmed_effects",
            })?;
            let incarnation = require_str(range, "incarnation")?;
            if !valid_uuid(incarnation) {
                return Err(HeaderError::FieldRange {
                    field: "incarnation",
                });
            }
            let from = require_safe_int(range, "from")?;
            let to = require_safe_int(range, "to")?;
            if from > to {
                return Err(HeaderError::FieldRange { field: "to" });
            }
            Ok(ConfirmedRange {
                incarnation: incarnation.to_string(),
                from,
                to,
            })
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

fn require_field<'a>(obj: &'a Obj, field: &'static str) -> Result<&'a Value, HeaderError> {
    obj.get(field).ok_or(HeaderError::MissingField { field })
}

fn require_str<'a>(obj: &'a Obj, field: &'static str) -> Result<&'a str, HeaderError> {
    require_field(obj, field)?
        .as_str()
        .ok_or(HeaderError::FieldType { field })
}

fn require_nonempty_str<'a>(obj: &'a Obj, field: &'static str) -> Result<&'a str, HeaderError> {
    let value = require_str(obj, field)?;
    if value.is_empty() {
        return Err(HeaderError::FieldRange { field });
    }
    Ok(value)
}

fn optional_str<'a>(obj: &'a Obj, field: &'static str) -> Result<Option<&'a str>, HeaderError> {
    match obj.get(field) {
        None => Ok(None),
        Some(v) => v.as_str().map(Some).ok_or(HeaderError::FieldType { field }),
    }
}

fn optional_connection_attempt_id(obj: &Obj) -> Result<Option<String>, HeaderError> {
    let Some(raw) = optional_str(obj, "connection_attempt_id")? else {
        return Ok(None);
    };
    // Checked, not normalized: fed-wire §6 says lowercase hex, every producer
    // mints lowercase, and the Swift receiver refuses uppercase. Lowercasing
    // here would also make the two sides of duplicate-session arbitration
    // compare different strings for a peer that minted uppercase, because
    // uppercase and lowercase letters sort differently against digits.
    if raw.len() == 32 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(Some(raw.to_string()))
    } else {
        Err(HeaderError::FieldRange {
            field: "connection_attempt_id",
        })
    }
}

fn require_bool(obj: &Obj, field: &'static str) -> Result<bool, HeaderError> {
    require_field(obj, field)?
        .as_bool()
        .ok_or(HeaderError::FieldType { field })
}

fn optional_bool(obj: &Obj, field: &'static str) -> Result<Option<bool>, HeaderError> {
    match obj.get(field) {
        None => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or(HeaderError::FieldType { field }),
    }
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

/// An array of §5.0 safe integers. As in [`require_safe_int`], an entry that
/// is not a non-negative integer is a type error and one at or above 2^53 is
/// a range error.
fn require_u64_array(obj: &Obj, field: &'static str) -> Result<Vec<u64>, HeaderError> {
    let arr = require_field(obj, field)?
        .as_array()
        .ok_or(HeaderError::FieldType { field })?;
    arr.iter()
        .map(|v| {
            let n = v.as_u64().ok_or(HeaderError::FieldType { field })?;
            if n > MAX_SAFE_INT {
                return Err(HeaderError::FieldRange { field });
            }
            Ok(n)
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

fn require_effect(obj: &Obj, field: &'static str) -> Result<EffectRef, HeaderError> {
    let effect = require_field(obj, field)?
        .as_object()
        .ok_or(HeaderError::FieldType { field })?;
    let incarnation = require_str(effect, "incarnation")?;
    if !valid_uuid(incarnation) {
        return Err(HeaderError::FieldRange {
            field: match field {
                "effect" => "effect.incarnation",
                "confirmed_watermark" => "confirmed_watermark.incarnation",
                _ => "effect.incarnation",
            },
        });
    }
    let seq = require_safe_int(effect, "seq")?;
    Ok(EffectRef {
        incarnation: incarnation.to_string(),
        seq,
    })
}

/// An echo value, or `None` when it is absent or malformed. A malformed one is
/// ignored like an unknown member instead of ending the session.
fn optional_echo(obj: &Obj, field: &'static str) -> Option<String> {
    obj.get(field)
        .and_then(Value::as_str)
        .filter(|value| valid_echo_value(value))
        .map(str::to_owned)
}

fn optional_effect(obj: &Obj, field: &'static str) -> Result<Option<EffectRef>, HeaderError> {
    match obj.get(field) {
        None => Ok(None),
        Some(_) => require_effect(obj, field).map(Some),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameEncodeError {
    HeaderTooLarge { actual: usize, limit: usize },
    BodyTooLarge { actual: usize, limit: u32 },
}

impl fmt::Display for FrameEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeaderTooLarge { actual, limit } => {
                write!(f, "outbound header has {actual} bytes (cap {limit})")
            }
            Self::BodyTooLarge { actual, limit } => {
                write!(f, "outbound body has {actual} bytes (wire cap {limit})")
            }
        }
    }
}

impl std::error::Error for FrameEncodeError {}

/// Validate lengths without allocating a frame, including on a 64-bit host
/// whose body length can exceed the wire's four-byte field.
pub fn checked_frame_lengths(
    header_len: usize,
    body_len: usize,
) -> Result<(u32, u32), FrameEncodeError> {
    if header_len > MAX_HEADER_LEN {
        return Err(FrameEncodeError::HeaderTooLarge {
            actual: header_len,
            limit: MAX_HEADER_LEN,
        });
    }
    let header = u32::try_from(header_len).map_err(|_| FrameEncodeError::HeaderTooLarge {
        actual: header_len,
        limit: MAX_HEADER_LEN,
    })?;
    let body = u32::try_from(body_len).map_err(|_| FrameEncodeError::BodyTooLarge {
        actual: body_len,
        limit: u32::MAX,
    })?;
    Ok((header, body))
}

/// Encode a fed-frame from an already-serialized header and raw body.
pub fn encode_frame(header_json: &[u8], body: &[u8]) -> Result<Vec<u8>, FrameEncodeError> {
    let (header_len, body_len) = checked_frame_lengths(header_json.len(), body.len())?;
    let mut out = Vec::with_capacity(8 + header_json.len() + body.len());
    out.extend_from_slice(&header_len.to_le_bytes());
    out.extend_from_slice(header_json);
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

/// Push-parser for the per-direction logical byte stream.
///
/// Enforces the §5 caps at the length fields (never buffering past a cap),
/// including the lower cap for `catalog` bodies, and the §5.1 body rules (a
/// bodyless type declaring a body is a violation).
/// Feed decrypted bytes with [`feed`](Self::feed); it returns every frame the
/// bytes completed. IO and timers live with the caller.
pub struct FrameAssembler {
    hello_only: bool,
    /// A hello-only assembler that also takes a `bye` as the first frame.
    accept_bye: bool,
    share_v2: bool,
    pause_share: bool,
    max_body_bytes: usize,
    state: AssemblerState,
    length_buf: [u8; 4],
    length_filled: usize,
    /// The header length declared by the frame being assembled.
    header_len: usize,
    header_buf: Vec<u8>,
    body_buf: Vec<u8>,
}

enum AssemblerState {
    /// Collecting the 4-byte header length.
    HeaderLen,
    /// Collecting `header_len` header bytes.
    Header { header_len: usize },
    /// Header parsed; collecting the 4-byte body length.
    BodyLen { header: FedHeader },
    /// The declared body length satisfies the configured size limits, but no body bytes are buffered yet.
    BodyPending { header: FedHeader, body_len: usize },
    /// Collecting `body_len` body bytes.
    Body { header: FedHeader, body_len: usize },
}

impl FrameAssembler {
    /// `max_body_bytes` is OUR advertised receive cap (fed-wire §6: the
    /// receiver enforces its own).
    pub fn new(max_body_bytes: usize) -> Self {
        Self {
            hello_only: false,
            accept_bye: false,
            share_v2: false,
            pause_share: false,
            max_body_bytes,
            state: AssemblerState::HeaderLen,
            length_buf: [0; 4],
            length_filled: 0,
            header_len: 0,
            header_buf: Vec::new(),
            body_buf: Vec::new(),
        }
    }

    /// Set the mode from the two hellos, never from the incoming call header.
    pub fn with_share_v2(mut self, enabled: bool) -> Self {
        self.share_v2 = enabled;
        self
    }

    pub(crate) fn pause_share_bodies(&mut self) {
        self.pause_share = true;
    }

    /// A validated declaration, before any body byte is buffered.
    pub fn pending_share_body_len(&self) -> Option<usize> {
        match &self.state {
            AssemblerState::BodyPending {
                header: FedHeader::ShareCall { .. },
                body_len,
            } => Some(*body_len),
            _ => None,
        }
    }

    pub(crate) fn pending_share_is_framed(&self) -> bool {
        matches!(
            &self.state,
            AssemblerState::BodyPending {
                header: FedHeader::ShareCall { framed: true, .. },
                ..
            }
        )
    }

    /// An assembler for the hello exchange: it refuses any first frame that
    /// is not a hello, and stops after the hello so the bytes behind it are
    /// left for the session (see [`feed_hello`](Self::feed_hello)). With
    /// `accept_bye` the first frame may also be a `bye`, which a dialing side
    /// sends instead of its hello when it can't use the other one (fed-wire
    /// §6). It wipes the header bytes it held, because a hello can carry a
    /// secret (fed-wire §3.11).
    pub(crate) fn hello_only(accept_bye: bool) -> Self {
        let mut assembler = Self::new(0);
        assembler.hello_only = true;
        assembler.accept_bye = accept_bye;
        assembler
    }

    /// Feed a hello-only assembler. Returns how many bytes it consumed and
    /// the first frame once it is complete. Bytes after it are not consumed:
    /// a peer may send its first frames in the same Noise message as its
    /// hello (fed-wire §5: message boundaries carry no meaning), and those
    /// belong to the session that follows.
    pub(crate) fn feed_hello(
        &mut self,
        bytes: &[u8],
    ) -> Result<(usize, Option<FedFrame>), FrameError> {
        debug_assert!(self.hello_only);
        let mut frames = Vec::new();
        let consumed = self.feed_inner(bytes, false, &mut frames)?;
        debug_assert!(frames.len() <= 1);
        Ok((consumed, frames.pop()))
    }

    /// True while a frame is partially assembled (drives the caller's §9
    /// assembly-timeout clock).
    pub fn in_progress(&self) -> bool {
        self.length_filled != 0 || !matches!(self.state, AssemblerState::HeaderLen)
    }

    /// Bytes currently buffered toward an incomplete frame (§9 buffer cap).
    pub fn buffered_len(&self) -> usize {
        match &self.state {
            AssemblerState::HeaderLen | AssemblerState::BodyLen { .. } => self.length_filled,
            AssemblerState::Header { .. } => self.header_buf.len(),
            AssemblerState::BodyPending { .. } => 0,
            AssemblerState::Body { .. } => self.body_buf.len(),
        }
    }

    /// The wire length of the frame being assembled, as far as its length
    /// fields have arrived: both length fields and the header once the
    /// header length is known, plus the body once the body length is known.
    /// Zero before a header length is complete. Drives the §9 assembly budget,
    /// which grows with a frame's declared size.
    ///
    /// Counted in 64 bits: on a 32-bit target, a body declared near the
    /// four-byte maximum plus the framing would overflow `usize`.
    pub fn declared_frame_len(&self) -> u64 {
        let framing = 8 + self.header_len as u64;
        match &self.state {
            AssemblerState::HeaderLen => 0,
            AssemblerState::Header { .. } | AssemblerState::BodyLen { .. } => framing,
            AssemblerState::BodyPending { body_len, .. }
            | AssemblerState::Body { body_len, .. } => framing + *body_len as u64,
        }
    }

    /// Consume decrypted stream bytes, returning completed frames in order.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<FedFrame>, FrameError> {
        let mut frames = Vec::new();
        let consumed = self.feed_inner(bytes, false, &mut frames)?;
        debug_assert_eq!(consumed, bytes.len());
        Ok(frames)
    }

    /// Consume bytes until a catalog body, or an enabled share body, is ready to start.
    ///
    /// The returned byte count identifies the consumed prefix; the caller must
    /// retain the suffix and call [`resume_catalog_body`](Self::resume_catalog_body)
    /// before feeding it. This lets session-level transport policy acquire byte
    /// credit after validating the declared length but before buffering body bytes.
    pub fn feed_until_catalog_body(
        &mut self,
        bytes: &[u8],
    ) -> Result<(usize, Vec<FedFrame>), FrameError> {
        let mut frames = Vec::new();
        let consumed = self.feed_inner(bytes, true, &mut frames)?;
        Ok((consumed, frames))
    }

    /// [`feed_until_catalog_body`](Self::feed_until_catalog_body) that keeps
    /// the frames completed before a malformed one. On an error it returns
    /// them with the error, and the consumed count is meaningless because the
    /// stream is unusable. Noise record boundaries carry no meaning (fed-wire
    /// §5), so a frame must still be delivered when garbage follows it in the
    /// same record, exactly as when the garbage arrives in a later one.
    pub(crate) fn feed_until_catalog_body_keeping_completed(
        &mut self,
        bytes: &[u8],
    ) -> (usize, Vec<FedFrame>, Option<FrameError>) {
        let mut frames = Vec::new();
        match self.feed_inner(bytes, true, &mut frames) {
            Ok(consumed) => (consumed, frames, None),
            Err(error) => (0, frames, Some(error)),
        }
    }

    /// The validated catalog body length currently waiting for session credit.
    pub fn pending_catalog_body_len(&self) -> Option<usize> {
        match &self.state {
            AssemblerState::BodyPending {
                header: FedHeader::Catalog { .. },
                body_len,
            } => Some(*body_len),
            _ => None,
        }
    }

    /// Resume a pending catalog or share body after acquiring its scheduling credit.
    /// Empty bodies complete immediately and are returned from this call.
    pub fn resume_catalog_body(&mut self) -> Option<FedFrame> {
        let AssemblerState::BodyPending { header, body_len } =
            std::mem::replace(&mut self.state, AssemblerState::HeaderLen)
        else {
            panic!("resume_catalog_body called without a pending body");
        };
        assert!(matches!(
            &header,
            FedHeader::Catalog { .. } | FedHeader::ShareCall { .. }
        ));
        self.start_body(header, body_len)
    }

    /// Feed `bytes`, appending each frame they complete to `frames`, and
    /// return how many bytes were consumed. On an error `frames` keeps the
    /// frames completed before it.
    fn feed_inner(
        &mut self,
        bytes: &[u8],
        pause_before_catalog_body: bool,
        frames: &mut Vec<FedFrame>,
    ) -> Result<usize, FrameError> {
        let mut consumed = 0;

        loop {
            if let AssemblerState::BodyPending { header, .. } = &self.state {
                if pause_before_catalog_body
                    && (matches!(header, FedHeader::Catalog { .. })
                        || self.pause_share && matches!(header, FedHeader::ShareCall { .. }))
                {
                    break;
                }
                let AssemblerState::BodyPending { header, body_len } =
                    std::mem::replace(&mut self.state, AssemblerState::HeaderLen)
                else {
                    unreachable!();
                };
                if let Some(frame) = self.start_body(header, body_len) {
                    frames.push(frame);
                }
            }
            if self.hello_only && !frames.is_empty() {
                break;
            }

            let remaining = &bytes[consumed..];
            if remaining.is_empty() {
                break;
            }
            let needed = self.needed();
            let take = needed
                .saturating_sub(self.buffered_len())
                .min(remaining.len());
            let chunk = &remaining[..take];
            match &self.state {
                AssemblerState::HeaderLen | AssemblerState::BodyLen { .. } => {
                    let end = self.length_filled + chunk.len();
                    self.length_buf[self.length_filled..end].copy_from_slice(chunk);
                    self.length_filled = end;
                }
                AssemblerState::Header { header_len } => {
                    if self.hello_only {
                        // Growing in steps would leave unwiped copies behind.
                        // The peer is authenticated and the header cap is small.
                        self.header_buf
                            .reserve_exact(*header_len - self.header_buf.len());
                    }
                    reserve_for_received(&mut self.header_buf, *header_len, chunk.len());
                    self.header_buf.extend_from_slice(chunk);
                }
                AssemblerState::Body { body_len, .. } => {
                    reserve_for_received(&mut self.body_buf, *body_len, chunk.len());
                    self.body_buf.extend_from_slice(chunk);
                }
                AssemblerState::BodyPending { .. } => unreachable!(),
            }
            consumed += take;

            if self.buffered_len() < needed {
                debug_assert_eq!(consumed, bytes.len());
                break;
            }

            // A segment completed: advance the state machine.
            match std::mem::replace(&mut self.state, AssemblerState::HeaderLen) {
                AssemblerState::HeaderLen => {
                    let header_len = u32::from_le_bytes(self.length_buf) as usize;
                    self.length_filled = 0;
                    if header_len > MAX_HEADER_LEN {
                        return Err(FrameError::HeaderTooLarge {
                            declared: header_len,
                        });
                    }
                    if header_len == 0 {
                        return Err(FrameError::EmptyHeader);
                    }
                    self.header_len = header_len;
                    self.state = AssemblerState::Header { header_len };
                }
                AssemblerState::Header { .. } => {
                    let parsed = parse_header_for_session(&self.header_buf, self.share_v2)
                        .map_err(FrameError::Header);
                    if self.hello_only {
                        self.header_buf.zeroize();
                    }
                    self.header_buf.clear();
                    let header = parsed?;
                    let first_frame_allowed = match header {
                        FedHeader::Hello(_) => true,
                        FedHeader::Bye { .. } => self.accept_bye,
                        _ => false,
                    };
                    if self.hello_only && !first_frame_allowed {
                        return Err(FrameError::Header(HeaderError::FieldRange {
                            field: "type",
                        }));
                    }
                    self.state = AssemblerState::BodyLen { header };
                }
                AssemblerState::BodyLen { header } => {
                    let body_len = u32::from_le_bytes(self.length_buf) as usize;
                    self.length_filled = 0;
                    // Type-dependent caps (fed-wire §5): checked against the
                    // declared length, before any body byte is buffered.
                    let effective_body_cap = match &header {
                        FedHeader::Catalog { .. } => {
                            self.max_body_bytes.min(MAX_CATALOG_BODY_BYTES as usize)
                        }
                        FedHeader::ShareCall { framed: true, .. } => {
                            self.max_body_bytes.min(crate::share::SHARE_FRAMED_BODY_MAX)
                        }
                        FedHeader::ShareCall { .. } => self.max_body_bytes.min(SHARE_CALL_BODY_MAX),
                        FedHeader::ShareResult { .. } => {
                            self.max_body_bytes.min(SHARE_RESULT_BODY_MAX)
                        }
                        _ => self.max_body_bytes,
                    };
                    if body_len > effective_body_cap {
                        return Err(FrameError::BodyTooLarge { declared: body_len });
                    }
                    if body_len == 0 {
                        validate_subscription_body(&header, &[])?;
                        validate_share_result_body(&header, &[])?;
                    }
                    if body_len > 0 && !header.allows_nonempty_body()
                        || header
                            .declared_body_len()
                            .is_some_and(|declared| declared != body_len as u64)
                    {
                        return Err(FrameError::UnexpectedBody {
                            type_name: header_type_name(&header),
                        });
                    }
                    self.state = AssemblerState::BodyPending { header, body_len };
                }
                AssemblerState::Body { header, .. } => {
                    validate_subscription_body(&header, &self.body_buf)?;
                    validate_share_result_body(&header, &self.body_buf)?;
                    frames.push(FedFrame {
                        header,
                        body: std::mem::take(&mut self.body_buf),
                    });
                }
                AssemblerState::BodyPending { .. } => unreachable!(),
            }
        }
        Ok(consumed)
    }

    fn start_body(&mut self, header: FedHeader, body_len: usize) -> Option<FedFrame> {
        if body_len == 0 {
            Some(FedFrame {
                header,
                body: Vec::new(),
            })
        } else {
            self.state = AssemblerState::Body { header, body_len };
            None
        }
    }

    /// Total bytes the current segment needs before the state advances.
    fn needed(&self) -> usize {
        match &self.state {
            AssemblerState::HeaderLen | AssemblerState::BodyLen { .. } => 4,
            AssemblerState::Header { header_len } => *header_len,
            AssemblerState::Body { body_len, .. } => *body_len,
            AssemblerState::BodyPending { .. } => unreachable!(),
        }
    }
}

impl Drop for FrameAssembler {
    fn drop(&mut self) {
        if self.hello_only {
            self.header_buf.zeroize();
        }
    }
}

fn reserve_for_received(buffer: &mut Vec<u8>, declared_len: usize, incoming_len: usize) {
    // Declared lengths can approach 4 GiB, so capacity follows authenticated bytes
    // that actually arrived instead of turning a length field into an allocation.
    let required = buffer.len() + incoming_len;
    if buffer.capacity() >= required {
        return;
    }
    let target = declared_len.min(required.checked_next_power_of_two().unwrap_or(declared_len));
    buffer.reserve_exact(target - buffer.len());
}

pub(crate) fn header_type_name(header: &FedHeader) -> String {
    match header {
        FedHeader::Subscribe { .. } => "subscribe".into(),
        FedHeader::Open { .. } => "open".into(),
        FedHeader::SubscriptionRefused { .. } => "subscription_refused".into(),
        FedHeader::Notice { .. } => "notice".into(),
        FedHeader::End { .. } => "end".into(),
        FedHeader::Unsubscribe { .. } => "unsubscribe".into(),
        FedHeader::Hello(_) => "hello".to_string(),
        FedHeader::Bye { .. } => "bye".to_string(),
        FedHeader::Keepalive { .. } => "keepalive".to_string(),
        FedHeader::Catalog { .. } => "catalog".to_string(),
        FedHeader::Call { .. } => "call".to_string(),
        FedHeader::CallFrame { .. } => "call_frame".to_string(),
        FedHeader::CallCancel { .. } => "call_cancel".to_string(),
        FedHeader::EffectStatus { .. } => "effect_status".to_string(),
        FedHeader::EffectStatusResult { .. } => "effect_status_result".to_string(),
        FedHeader::EffectStatusList { .. } => "effect_status_list".to_string(),
        FedHeader::EffectStatusListResult { .. } => "effect_status_list_result".to_string(),
        FedHeader::ShareReady => "share_ready".to_string(),
        FedHeader::ShareCall { .. } => "share_call".to_string(),
        FedHeader::ShareResult { .. } => "share_result".to_string(),
        FedHeader::SessionAssertion { .. } | FedHeader::AndroidSessionSignature { .. } => {
            "session_assertion".to_string()
        }
        FedHeader::BridgeReady => "bridge_ready".to_string(),
        FedHeader::BridgeRequest { .. } => "bridge_request".to_string(),
        FedHeader::BridgeRefused { .. } => "bridge_refused".to_string(),
        FedHeader::RemotePairOpen { .. } => "remote_pair_open".into(),
        FedHeader::RemotePairOpened(_) => "remote_pair_opened".into(),
        FedHeader::RemotePairCode { .. } => "remote_pair_code".into(),
        FedHeader::RemotePairConfirm { .. } => "remote_pair_confirm".into(),
        FedHeader::RemotePairCancel(_) => "remote_pair_cancel".into(),
        FedHeader::RemotePairDone { .. } => "remote_pair_done".into(),
        FedHeader::RemotePairRefused(_) => "remote_pair_refused".into(),
        FedHeader::ApprovalKey(frame) => frame.type_name().into(),
        FedHeader::OwnAppKey(frame) => frame.type_name().into(),
        FedHeader::Introduce(frame) => frame.type_name().into(),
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
    /// This header value declared a nonzero body where the registry forbids
    /// one (fed-wire §5.1 / §8.8).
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
                write!(
                    f,
                    "header '{type_name}' declared a body where none is allowed"
                )
            }
            Self::Header(e) => write!(f, "{e}"),
        }
    }
}

impl Error for FrameError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversize_outbound_header_is_rejected_in_release() {
        let header = vec![b' '; MAX_HEADER_LEN + 1];
        assert!(
            matches!(
            encode_frame(&header, b"x"),
            Err(FrameEncodeError::HeaderTooLarge { actual, limit }) if actual == MAX_HEADER_LEN + 1 && limit == MAX_HEADER_LEN),
            "oversize outbound header must be refused before allocation or sending"
        );
        assert!(encode_frame(&header[..MAX_HEADER_LEN], b"x").is_ok());
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn checked_wire_lengths_refuse_u32_overflow_without_allocation() {
        assert_eq!(
            checked_frame_lengths(MAX_HEADER_LEN, u32::MAX as usize),
            Ok((MAX_HEADER_LEN as u32, u32::MAX))
        );
        assert_eq!(
            checked_frame_lengths(1, u32::MAX as usize + 1),
            Err(FrameEncodeError::BodyTooLarge {
                actual: u32::MAX as usize + 1,
                limit: u32::MAX
            }),
            "body length above u32::MAX must not truncate"
        );
    }
    use crate::transport::MAX_PLAINTEXT;

    fn feed_all(assembler: &mut FrameAssembler, bytes: &[u8]) -> Vec<FedFrame> {
        assembler.feed(bytes).expect("feed")
    }

    /// A zero-length header is refused AS a zero-length header.
    ///
    /// Effect-deletion found this guard surviving, and the interesting part is
    /// what deleting it does NOT do: nothing is admitted. A zero-length header
    /// yields an empty slice, and the JSON parser refuses it one step later with
    /// `EOF while parsing a value`. So this is not a hole -- it is a guard whose
    /// value is the ERROR IDENTITY rather than the refusal.
    ///
    /// That identity is consumed: `frame_error_label` in session.rs maps each
    /// FrameError variant to the close diagnostic a peer receives, so without
    /// this guard a malformed length prefix would close the session reporting a
    /// "header schema violation" -- pointing whoever debugs it at the sender's
    /// JSON rather than at a framing bug. That is the same class of misdirection
    /// as a phase label naming a state the code never observed.
    ///
    /// Tested here rather than left implicit, because the guard reads as
    /// redundant and the reason it is not lives one file away.
    #[test]
    fn zero_length_header_is_refused_as_empty_not_as_bad_json() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&0u32.to_le_bytes());
        wire.extend_from_slice(&0u32.to_le_bytes());

        let mut assembler = FrameAssembler::new(1024);
        let error = assembler
            .feed(&wire)
            .expect_err("a zero-length header must be refused");
        assert!(
            matches!(error, FrameError::EmptyHeader),
            "a zero-length header must be refused AS EmptyHeader, not as a header \
             schema violation: the variant is what the peer's close diagnostic \
             reports, and a framing bug misreported as bad JSON sends the reader \
             to the wrong layer. Got {error:?}"
        );

        // Positive control: the assembler still accepts a well-formed frame, so
        // the refusal above is not satisfied by one that refuses everything.
        let mut assembler = FrameAssembler::new(1024);
        let frames = feed_all(
            &mut assembler,
            &encode_frame(br#"{"type":"keepalive"}"#, &[]).unwrap(),
        );
        assert_eq!(frames.len(), 1);
    }

    /// fed-wire §15 byte-exact keepalive example.
    #[test]
    fn keepalive_wire_example_is_byte_exact() {
        let frame = encode_frame(br#"{"type":"keepalive"}"#, &[]).unwrap();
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
        assert_eq!(
            frames[0].header,
            FedHeader::Keepalive {
                confirmed_watermark: None,
                confirmed_effects: None,
                echo: None,
                echoed: None
            }
        );
        assert!(frames[0].body.is_empty());
        assert!(!assembler.in_progress());
    }

    #[test]
    fn f3_wire_vocabulary_vectors_are_byte_exact() {
        let vectors: [(&[u8], [u8; 4]); 3] = [
            (
                br#"{"type":"hello","versions":[1],"features":["effects-v1"],"max_body_bytes":16777216,"max_in_flight":64,"keepalive_interval_ms":15000,"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","ledger_epoch":"9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e"}"#,
                [0xef, 0x00, 0x00, 0x00],
            ),
            (
                br#"{"type":"call_frame","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"k":"response","binary":false,"last":true,"body_omitted":true}"#,
                [0x9b, 0x00, 0x00, 0x00],
            ),
            (
                br#"{"type":"effect_status_result","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"status":"recorded","k":"response","ledger_complete":true,"ledger_epoch":"9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e"}"#,
                [0xd7, 0x00, 0x00, 0x00],
            ),
        ];

        for (header, header_len) in vectors {
            let expected: Vec<u8> = [&header_len[..], header, &[0x00, 0x00, 0x00, 0x00]].concat();
            assert_eq!(encode_frame(header, &[]).unwrap(), expected);
        }
    }

    #[test]
    fn call_frame_round_trips_with_body() {
        let header = br#"{"type":"call","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"module":"stub","deadline_ms":300000}"#;
        let body = br#"{"name":"stub_echo","arguments":{"text":"hi"}}"#;
        let wire = encode_frame(header, body).unwrap();

        let mut assembler = FrameAssembler::new(1 << 20);
        let frames = feed_all(&mut assembler, &wire);
        assert_eq!(frames.len(), 1);
        match &frames[0].header {
            FedHeader::Call {
                effect,
                on_behalf_of,
                origin,
                deferred,
                module,
                surface,
                mutating,
                confirmed_watermark,
                confirmed_effects,
                deadline_ms,
                framed,
            } => {
                assert!(on_behalf_of.is_none());
                assert!(origin.is_none());
                assert!(deferred.is_none());
                assert_eq!(effect.incarnation, "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42");
                assert_eq!(effect.seq, 1);
                assert_eq!(module, "stub");
                assert_eq!(surface, &CallSurface::Tool);
                assert_eq!(mutating, &None);
                assert_eq!(confirmed_watermark, &None);
                assert_eq!(confirmed_effects, &None);
                assert_eq!(*deadline_ms, 300_000);
                assert!(!framed, "an absent `framed` is false");
            }
            other => panic!("expected call header, got {other:?}"),
        }
        assert_eq!(frames[0].body, body);
    }

    #[test]
    fn frames_reassemble_across_arbitrary_chunk_boundaries() {
        // Two frames, delivered one byte at a time: message boundaries carry
        // no meaning (fed-wire §5).
        let f1 = encode_frame(br#"{"type":"keepalive"}"#, &[]).unwrap();
        let f2 = encode_frame(
            br#"{"type":"catalog","generation":7}"#,
            br#"{"modules":[]}"#,
        )
        .unwrap();
        let wire: Vec<u8> = [f1, f2].concat();

        let mut assembler = FrameAssembler::new(1024);
        let mut frames = Vec::new();
        for byte in &wire {
            frames.extend(feed_all(&mut assembler, &[*byte]));
        }
        assert_eq!(frames.len(), 2);
        assert_eq!(
            frames[0].header,
            FedHeader::Keepalive {
                confirmed_watermark: None,
                confirmed_effects: None,
                echo: None,
                echoed: None
            }
        );
        assert_eq!(frames[1].header, FedHeader::Catalog { generation: 7 });
        assert_eq!(frames[1].body, br#"{"modules":[]}"#);
    }

    #[test]
    fn reassembles_patterned_frame_across_segment_and_record_cuts() {
        let header = br#"{"type":"call","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"module":"stub","deadline_ms":300000}"#;
        let body: Vec<u8> = (0..MAX_PLAINTEXT * 3 + 123)
            .map(|index| (index % 251) as u8)
            .collect();
        let wire = encode_frame(header, &body).unwrap();
        let header_end = 4 + header.len();
        let body_start = header_end + 4;
        let cuts = [
            2,
            header_end - 1,
            header_end + 2,
            body_start + MAX_PLAINTEXT - 2,
            body_start + MAX_PLAINTEXT * 2 - 2,
            body_start + MAX_PLAINTEXT * 3 - 2,
            wire.len(),
        ];

        let mut assembler = FrameAssembler::new(body.len());
        let mut frames = Vec::new();
        let mut start = 0;
        for end in cuts {
            frames.extend(feed_all(&mut assembler, &wire[start..end]));
            start = end;
        }

        assert_eq!(frames.len(), 1);
        let frame = frames.pop().unwrap();
        assert!(matches!(frame.header, FedHeader::Call { .. }));
        assert_eq!(frame.body, body);
        assert_eq!(encode_frame(header, &frame.body).unwrap(), wire);
    }

    #[test]
    fn body_capacity_grows_from_received_bytes() {
        let header = br#"{"type":"call","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"module":"stub","deadline_ms":300000}"#;
        let body = vec![b'x'; 1024 * 1024];
        let wire = encode_frame(header, &body).unwrap();
        let body_start = 4 + header.len() + 4;
        let mut assembler = FrameAssembler::new(body.len());

        let frames = feed_all(&mut assembler, &wire[..body_start]);
        assert!(frames.is_empty());
        assert!(matches!(
            assembler.state,
            AssemblerState::Body { body_len, .. } if body_len == body.len()
        ));
        assert_eq!(assembler.body_buf.capacity(), 0);

        let mut frames = Vec::new();
        for chunk in wire[body_start..].chunks(MAX_PLAINTEXT) {
            frames.extend(feed_all(&mut assembler, chunk));
        }
        assert_eq!(frames.len(), 1);
        let frame = frames.pop().unwrap();
        assert_eq!(frame.body, body);
        assert!(frame.body.capacity() <= frame.body.len() + MAX_PLAINTEXT);
    }

    #[test]
    fn one_byte_body_drip_does_not_reserve_the_declared_length() {
        // The declared body length is attacker-controlled (up to the cap), so
        // capacity must follow bytes that actually arrived. Reserving the full
        // declaration on the first byte would let a peer hold megabytes of
        // capacity per session with a single dripped byte.
        let header = br#"{"type":"call","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"module":"stub","deadline_ms":300000}"#;
        let body = vec![b'x'; 1024 * 1024];
        let wire = encode_frame(header, &body).unwrap();
        let body_start = 4 + header.len() + 4;
        let mut assembler = FrameAssembler::new(body.len());

        assert!(feed_all(&mut assembler, &wire[..body_start + 1]).is_empty());
        assert_eq!(assembler.buffered_len(), 1);
        assert!(
            assembler.body_buf.capacity() < 4096,
            "one dripped byte reserved {} bytes of the 1 MiB declaration",
            assembler.body_buf.capacity()
        );
    }

    #[test]
    fn header_capacity_is_reused_between_frames() {
        let first_header = br#"{"type":"call","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"module":"stub","deadline_ms":300000}"#;
        let second_header = br#"{"type":"keepalive"}"#;
        let mut assembler = FrameAssembler::new(1024);

        let frames = feed_all(&mut assembler, &encode_frame(first_header, &[]).unwrap());
        assert_eq!(frames.len(), 1);
        let retained_capacity = assembler.header_buf.capacity();
        assert!(retained_capacity >= first_header.len());

        let frames = feed_all(&mut assembler, &encode_frame(second_header, &[]).unwrap());
        assert_eq!(frames.len(), 1);
        assert_eq!(assembler.header_buf.capacity(), retained_capacity);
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
    fn catalog_body_at_type_dependent_cap_is_accepted() {
        let header = br#"{"type":"catalog","generation":1}"#;
        let body = vec![b'x'; MAX_CATALOG_BODY_BYTES as usize];
        let wire = encode_frame(header, &body).unwrap();
        let mut assembler = FrameAssembler::new(body.len() + 1);

        let frames = feed_all(&mut assembler, &wire[..wire.len() - 1]);
        assert!(frames.is_empty());
        assert!(matches!(
            assembler.state,
            AssemblerState::Body { body_len, .. } if body_len == body.len()
        ));
        assert_eq!(assembler.buffered_len(), body.len() - 1);

        let frames = feed_all(&mut assembler, &wire[wire.len() - 1..]);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].header, FedHeader::Catalog { generation: 1 });
        assert_eq!(frames[0].body, body);
        assert!(!assembler.in_progress());
    }

    #[test]
    fn catalog_body_over_type_dependent_cap_is_rejected_before_buffering_body() {
        let header = br#"{"type":"catalog","generation":1}"#;
        let declared = MAX_CATALOG_BODY_BYTES as usize + 1;
        let mut wire = Vec::new();
        wire.extend_from_slice(&(header.len() as u32).to_le_bytes());
        wire.extend_from_slice(header);
        wire.extend_from_slice(&(declared as u32).to_le_bytes());
        // Include a body byte in the same input so the state assertions prove it
        // was not copied into the assembler before the length violation.
        wire.push(b'x');
        let mut assembler = FrameAssembler::new(declared + 1);

        let err = assembler.feed(&wire).unwrap_err();
        assert_eq!(err, FrameError::BodyTooLarge { declared });
        assert!(matches!(assembler.state, AssemblerState::HeaderLen));
        assert_eq!(assembler.buffered_len(), 0);
        assert!(!assembler.in_progress());
    }

    #[test]
    fn non_catalog_body_above_catalog_cap_is_accepted_within_negotiated_cap() {
        let header = br#"{"type":"call","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"module":"stub","deadline_ms":300000}"#;
        let body = vec![b'x'; MAX_CATALOG_BODY_BYTES as usize + 1];
        let mut assembler = FrameAssembler::new(body.len() + 1);

        let frames = feed_all(&mut assembler, &encode_frame(header, &body).unwrap());
        assert_eq!(frames.len(), 1);
        assert!(matches!(frames[0].header, FedHeader::Call { .. }));
        assert_eq!(frames[0].body, body);
    }

    #[test]
    fn catalog_body_cap_uses_smaller_negotiated_limit() {
        let header = br#"{"type":"catalog","generation":1}"#;
        let negotiated_cap = 64 * 1024;
        let declared = negotiated_cap + 1;
        let mut wire = Vec::new();
        wire.extend_from_slice(&(header.len() as u32).to_le_bytes());
        wire.extend_from_slice(header);
        wire.extend_from_slice(&(declared as u32).to_le_bytes());
        let mut assembler = FrameAssembler::new(negotiated_cap);

        let err = assembler.feed(&wire).unwrap_err();
        assert_eq!(err, FrameError::BodyTooLarge { declared });
        assert!(matches!(assembler.state, AssemblerState::HeaderLen));
        assert_eq!(assembler.buffered_len(), 0);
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
    fn keepalive_with_confirmed_watermark_round_trips() {
        let header = br#"{"type":"keepalive","confirmed_watermark":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":9}}"#;
        let wire = encode_frame(header, &[]).unwrap();

        let mut assembler = FrameAssembler::new(1024);
        let frames = feed_all(&mut assembler, &wire);
        assert_eq!(frames.len(), 1);
        assert_eq!(
            frames[0].header,
            FedHeader::Keepalive {
                confirmed_watermark: Some(EffectRef {
                    incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                    seq: 9,
                }),
                confirmed_effects: None,
                echo: None,
                echoed: None
            }
        );
    }

    #[test]
    fn effect_status_result_body_rules_are_enforced_by_assembler() {
        let recorded = encode_frame(br#"{"type":"effect_status_result","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"status":"recorded","k":"response","ledger_complete":true,"ledger_epoch":"epoch-a"}"#,
        b"recorded-body",).unwrap();
        let mut assembler = FrameAssembler::new(1024);
        let frames = feed_all(&mut assembler, &recorded);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].body, b"recorded-body");
        assert!(matches!(
            frames[0].header,
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::Recorded,
                k: Some(CallFrameKind::Response),
                body_omitted: false,
                ledger_complete: true,
                ..
            }
        ));

        let not_found = encode_frame(br#"{"type":"effect_status_result","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":2},"status":"not_found","ledger_complete":true,"ledger_epoch":"epoch-a"}"#,
        b"x",).unwrap();
        let mut assembler = FrameAssembler::new(1024);
        assert_eq!(
            assembler.feed(&not_found),
            Err(FrameError::UnexpectedBody {
                type_name: "effect_status_result".to_string(),
            })
        );

        let omitted = encode_frame(br#"{"type":"effect_status_result","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":3},"status":"recorded","k":"error","body_omitted":true,"ledger_complete":true,"ledger_epoch":"epoch-a"}"#,
        b"x",).unwrap();
        let mut assembler = FrameAssembler::new(1024);
        assert_eq!(
            assembler.feed(&omitted),
            Err(FrameError::UnexpectedBody {
                type_name: "effect_status_result".to_string(),
            })
        );
    }

    #[test]
    fn call_frame_body_omitted_round_trips_and_forbids_a_body() {
        let header = br#"{"type":"call_frame","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":4},"k":"response","binary":false,"last":true,"body_omitted":true}"#;
        let mut assembler = FrameAssembler::new(1024);
        let frames = feed_all(&mut assembler, &encode_frame(header, &[]).unwrap());
        assert_eq!(frames.len(), 1);
        assert!(matches!(
            frames[0].header,
            FedHeader::CallFrame {
                body_omitted: true,
                ..
            }
        ));
        assert!(frames[0].body.is_empty());

        let mut assembler = FrameAssembler::new(1024);
        assert_eq!(
            assembler.feed(&encode_frame(header, b"not-allowed").unwrap()),
            Err(FrameError::UnexpectedBody {
                type_name: "call_frame".to_string(),
            })
        );
    }

    #[test]
    fn effect_status_result_requires_and_round_trips_ledger_epoch() {
        let header = br#"{"type":"effect_status_result","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":5},"status":"recorded","k":"response","ledger_complete":true,"ledger_epoch":"epoch-a"}"#;
        assert!(matches!(
            parse_header(header).unwrap(),
            FedHeader::EffectStatusResult { ledger_epoch, .. } if ledger_epoch == "epoch-a"
        ));

        let without_epoch = br#"{"type":"effect_status_result","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":5},"status":"recorded","k":"response","ledger_complete":true}"#;
        assert_eq!(
            parse_header(without_epoch),
            Err(HeaderError::MissingField {
                field: "ledger_epoch",
            })
        );
    }

    #[test]
    fn r3_call_header_defaults_surface_and_mutating() {
        let header = parse_header(
            br#"{"type":"call","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":7},"module":"stub","deadline_ms":300000}"#,
        )
        .expect("r3 call header parses");
        assert!(matches!(
            header,
            FedHeader::Call {
                surface: CallSurface::Tool,
                mutating: None,
                confirmed_watermark: None,
                ..
            }
        ));
    }

    #[test]
    fn unknown_call_surface_is_preserved_without_rejecting_the_header() {
        let header = parse_header(
            br#"{"type":"call","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":8},"module":"stub","surface":"quantum","deadline_ms":300000}"#,
        )
        .expect("unknown surface should still parse");
        assert!(matches!(
            header,
            FedHeader::Call {
                surface: CallSurface::Unknown(raw),
                ..
            } if raw == "quantum"
        ));
    }

    #[test]
    fn unknown_types_pass_through_for_the_caller_to_ignore() {
        let wire =
            encode_frame(br#"{"type":"ledger.query","x":1}"#, br#"{"whatever":true}"#).unwrap();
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
        // present-but-non-string surface is a schema violation.
        assert_eq!(
            parse_header(
                br#"{"type":"call","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"module":"m","surface":false,"deadline_ms":1000}"#
            ),
            Err(HeaderError::FieldType { field: "surface" })
        );
        // A recorded effect_status_result must include the final call-frame kind field k.
        assert_eq!(
            parse_header(
                br#"{"type":"effect_status_result","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"status":"recorded","ledger_complete":true,"ledger_epoch":"epoch-a"}"#
            ),
            Err(HeaderError::MissingField { field: "k" })
        );
        assert_eq!(
            parse_header(
                br#"{"type":"effect_status_result","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"status":"recorded","k":"push","ledger_complete":true,"ledger_epoch":"epoch-a"}"#
            ),
            Err(HeaderError::FieldRange { field: "k" })
        );
        assert_eq!(
            parse_header(
                br#"{"type":"effect_status_result","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"status":"expired","k":"error","ledger_complete":true,"ledger_epoch":"epoch-a"}"#
            ),
            Err(HeaderError::FieldRange { field: "k" })
        );
        // The serving-ledger proof boundary is required and cannot be empty.
        assert_eq!(
            parse_header(
                br#"{"type":"hello","versions":[1],"features":[],"max_body_bytes":16777216,"max_in_flight":64,"keepalive_interval_ms":15000,"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42"}"#
            ),
            Err(HeaderError::MissingField {
                field: "ledger_epoch",
            })
        );
        assert_eq!(
            parse_header(
                br#"{"type":"hello","versions":[1],"features":[],"max_body_bytes":16777216,"max_in_flight":64,"keepalive_interval_ms":15000,"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","ledger_epoch":"x"}"#
            )
            .map(|_| ()),
            Ok(()),
            "control: a non-empty epoch parses"
        );
        // An empty epoch parses as a header and is refused as a RANGE, so the
        // peer is answered with fed_limits_unsupported (fed-wire section 6).
        let FedHeader::Hello(empty) = parse_header(
            br#"{"type":"hello","versions":[1],"features":[],"max_body_bytes":16777216,"max_in_flight":64,"keepalive_interval_ms":15000,"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","ledger_epoch":""}"#,
        )
        .expect("an empty epoch is a range failure, not a malformed header") else {
            panic!("expected hello");
        };
        assert!(matches!(
            empty.validate_ranges(),
            Err(HelloRangeError::EmptyLedgerEpoch)
        ));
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
        assert_eq!(
            header,
            FedHeader::Keepalive {
                confirmed_watermark: None,
                confirmed_effects: None,
                echo: None,
                echoed: None
            }
        );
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
            "ledger_epoch": "epoch-a",
            "device_name": "example-laptop"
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

    /// A hello carrying a field this build does not know still parses as a
    /// hello, and the fields it does know keep their values. New optional hello
    /// fields are added by shipping the parser before the emitter, and that
    /// order is only safe while every deployed parser ignores keys it does not
    /// recognise. `parse_header` reads named fields, so it does today; this pins
    /// it, because nothing else would notice if a strict key check were added.
    ///
    /// The unknown value is a nested object, not a scalar, so a parser that
    /// tolerated only unknown scalars would still fail here.
    ///
    /// The regression this catches: `parse_header` refusing any key outside the
    /// hello schema. Adding that check must turn this test red.
    #[test]
    fn hello_ignores_unknown_fields() {
        let bytes = br#"{
            "type":"hello",
            "versions":[1],
            "features":[],
            "max_body_bytes":16777216,
            "max_in_flight":64,
            "keepalive_interval_ms":15000,
            "incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42",
            "ledger_epoch":"epoch-a",
            "device_name":"example-laptop",
            "zz_field_from_a_later_build":{"nested":[1,"two",null]}
        }"#;
        let FedHeader::Hello(hello) =
            parse_header(bytes).expect("an unknown field must not fail the hello")
        else {
            panic!("expected hello");
        };
        assert_eq!(hello.ledger_epoch, "epoch-a");
        assert_eq!(hello.device_name.as_deref(), Some("example-laptop"));
    }

    #[test]
    fn hello_accepts_optional_connection_attempt_id() {
        let bytes = br#"{
            "type":"hello",
            "versions":[1],
            "features":[],
            "max_body_bytes":16777216,
            "max_in_flight":64,
            "keepalive_interval_ms":15000,
            "incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42",
            "ledger_epoch":"epoch-a",
            "connection_attempt_id":"abcdef0123456789abcdef0123456789"
        }"#;
        let FedHeader::Hello(hello) = parse_header(bytes).expect("hello parses") else {
            panic!("expected hello");
        };
        assert_eq!(
            hello.connection_attempt_id.as_deref(),
            Some("abcdef0123456789abcdef0123456789")
        );

        // Uppercase is refused, not lowercased: the spec says lowercase, and a
        // receiver that normalizes compares a different string in arbitration
        // than the peer that minted it.
        let upper = br#"{
            "type":"hello",
            "versions":[1],
            "features":[],
            "max_body_bytes":16777216,
            "max_in_flight":64,
            "keepalive_interval_ms":15000,
            "incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42",
            "ledger_epoch":"epoch-a",
            "connection_attempt_id":"ABCDEF0123456789ABCDEF0123456789"
        }"#;
        assert!(
            matches!(
                parse_header(upper),
                Err(HeaderError::FieldRange {
                    field: "connection_attempt_id",
                    ..
                })
            ),
            "an uppercase connection_attempt_id must be refused, not normalized"
        );

        let bad = br#"{
            "type":"hello",
            "versions":[1],
            "features":[],
            "max_body_bytes":16777216,
            "max_in_flight":64,
            "keepalive_interval_ms":15000,
            "incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42",
            "ledger_epoch":"epoch-a",
            "connection_attempt_id":"not-16-bytes"
        }"#;
        assert!(matches!(
            parse_header(bad),
            Err(HeaderError::FieldRange {
                field: "connection_attempt_id"
            })
        ));
    }

    #[test]
    fn hello_range_violations_are_rejected() {
        let mut hello = HelloHeader {
            versions: vec![1],
            features: vec![],
            max_body_bytes: 16 * 1024 * 1024,
            max_in_flight: 64,
            max_subscriptions: None,
            keepalive_interval_ms: 15_000,
            incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
            ledger_epoch: "epoch-a".to_string(),
            device_name: None,
            connection_attempt_id: None,
            machine_id: None,
            key_record: None,
            key_record_seen: None,
            hub: None,
            hub_detached: false,
            lets_you_add: None,
            session_kind: None,
            bridge_id: None,
            link_kem: None,
            app_version: None,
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
        let wire = encode_frame(br#"{"type":"keepalive"}"#, &[]).unwrap();
        // Feed all but the last byte.
        let frames = feed_all(&mut assembler, &wire[..wire.len() - 1]);
        assert!(frames.is_empty());
        assert!(assembler.in_progress());
        // Complete it.
        let frames = feed_all(&mut assembler, &wire[wire.len() - 1..]);
        assert_eq!(frames.len(), 1);
        assert!(!assembler.in_progress());
    }

    /// The declared length grows as each length field arrives, and starts
    /// again at zero for the next frame.
    #[test]
    fn declared_frame_len_follows_the_length_fields() {
        let mut assembler = FrameAssembler::new(1024);
        let header = br#"{"type":"catalog","generation":1}"#;
        let wire = encode_frame(header, b"body").unwrap();
        assert_eq!(assembler.declared_frame_len(), 0);
        feed_all(&mut assembler, &wire[..2]);
        assert_eq!(assembler.declared_frame_len(), 0);
        feed_all(&mut assembler, &wire[2..6]);
        assert_eq!(assembler.declared_frame_len(), 8 + header.len() as u64);
        feed_all(&mut assembler, &wire[6..4 + header.len() + 4 + 1]);
        assert_eq!(assembler.declared_frame_len(), wire.len() as u64);
        assert_eq!(
            feed_all(&mut assembler, &wire[4 + header.len() + 4 + 1..]).len(),
            1
        );
        assert_eq!(assembler.declared_frame_len(), 0);
    }

    /// The declared length is counted in 64 bits, so a frame declaring the
    /// largest body the wire allows cannot overflow it on a 32-bit target.
    #[test]
    fn declared_frame_len_counts_the_largest_body_in_64_bits() {
        let mut assembler = FrameAssembler::new(u32::MAX as usize);
        let header =
            crate::session::call_frame_header(TEST_INCARNATION, 1, "response", false, true, false);
        let mut prefix = (header.len() as u32).to_le_bytes().to_vec();
        prefix.extend_from_slice(&header);
        prefix.extend_from_slice(&u32::MAX.to_le_bytes());
        feed_all(&mut assembler, &prefix);
        let declared: u64 = assembler.declared_frame_len();
        assert_eq!(declared, 8 + header.len() as u64 + u64::from(u32::MAX));
    }

    const TEST_INCARNATION: &str = "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42";

    fn object(value: Value) -> serde_json::Map<String, Value> {
        match value {
            Value::Object(map) => map,
            other => panic!("expected a JSON object, got {other}"),
        }
    }

    fn parse_object_header(map: &serde_json::Map<String, Value>) -> Result<FedHeader, HeaderError> {
        parse_header(&serde_json::to_vec(map).unwrap())
    }

    /// Parse `base` with `field` removed.
    fn parse_without(
        base: &serde_json::Map<String, Value>,
        field: &str,
    ) -> Result<FedHeader, HeaderError> {
        let mut map = base.clone();
        assert!(
            map.remove(field).is_some(),
            "base header has no field {field}"
        );
        parse_object_header(&map)
    }

    /// Parse `base` with `field` set to `value`.
    fn parse_with(
        base: &serde_json::Map<String, Value>,
        field: &str,
        value: Value,
    ) -> Result<FedHeader, HeaderError> {
        let mut map = base.clone();
        map.insert(field.to_string(), value);
        parse_object_header(&map)
    }

    fn valid_hello_object() -> serde_json::Map<String, Value> {
        object(serde_json::json!({
            "type": "hello",
            "versions": [1],
            "features": [],
            "max_body_bytes": 16_777_216,
            "max_in_flight": 64,
            "keepalive_interval_ms": 15_000,
            "incarnation": TEST_INCARNATION,
            "ledger_epoch": "epoch-a",
            "device_name": "example-laptop",
        }))
    }

    fn valid_hello() -> HelloHeader {
        let Ok(FedHeader::Hello(hello)) = parse_object_header(&valid_hello_object()) else {
            panic!("the base hello must parse");
        };
        hello.validate_ranges().expect("the base hello is in range");
        hello
    }

    /// Every pre-r6.5 hello field is required with its stated type
    /// (fed-wire §5.0: "Header schemas are binding ... never a guess, never a
    /// default"). Each field is read by its own call, so each is removed and
    /// mistyped on its own.
    #[test]
    fn hello_refuses_a_missing_or_mistyped_field_by_name() {
        let base = valid_hello_object();
        assert!(matches!(
            parse_object_header(&base),
            Ok(FedHeader::Hello(_))
        ));

        for field in [
            "versions",
            "features",
            "max_body_bytes",
            "max_in_flight",
            "keepalive_interval_ms",
            "incarnation",
        ] {
            assert_eq!(
                parse_without(&base, field),
                Err(HeaderError::MissingField { field }),
                "missing {field}"
            );
        }

        for (field, wrong) in [
            ("versions", serde_json::json!("1")),
            ("versions", serde_json::json!(["1"])),
            ("features", serde_json::json!("ledger")),
            ("features", serde_json::json!([1])),
            ("max_body_bytes", serde_json::json!("16777216")),
            ("max_in_flight", serde_json::json!("64")),
            ("keepalive_interval_ms", serde_json::json!("15000")),
            ("incarnation", serde_json::json!(7)),
            ("device_name", serde_json::json!(false)),
            ("connection_attempt_id", serde_json::json!(7)),
        ] {
            assert_eq!(
                parse_with(&base, field, wrong.clone()),
                Err(HeaderError::FieldType { field }),
                "{field} = {wrong}"
            );
        }

        // An integer at 2^53, one above the safe-integer range (fed-wire
        // §5.0), has the right type and the wrong value. A version list
        // reports it the way a single integer field does.
        assert_eq!(
            parse_with(
                &base,
                "versions",
                serde_json::json!([9_007_199_254_740_992_u64])
            ),
            Err(HeaderError::FieldRange { field: "versions" })
        );
        assert_eq!(
            parse_with(
                &base,
                "max_in_flight",
                serde_json::json!(9_007_199_254_740_992_u64)
            ),
            Err(HeaderError::FieldRange {
                field: "max_in_flight"
            })
        );
    }

    /// `connection_attempt_id` is 16 bytes as 32 hex characters (fed-wire §6
    /// r5). Its length and its alphabet are checked separately, so a value
    /// failing only one of them is refused.
    #[test]
    fn hello_refuses_a_connection_attempt_id_of_the_wrong_length_or_alphabet() {
        let base = valid_hello_object();
        let valid = "0123456789abcdef0123456789abcdef";
        assert!(parse_with(&base, "connection_attempt_id", valid.into()).is_ok());

        for bad in [&valid[..31], "0123456789abcdef0123456789abcdeg"] {
            assert_eq!(
                parse_with(&base, "connection_attempt_id", bad.into()),
                Err(HeaderError::FieldRange {
                    field: "connection_attempt_id"
                }),
                "{bad}"
            );
        }
    }

    /// Every header must carry a string `type` (fed-wire §5).
    #[test]
    fn header_refuses_a_missing_or_mistyped_type() {
        assert!(parse_header(br#"{"type":"keepalive"}"#).is_ok());

        assert_eq!(
            parse_header(br#"{"generation":1}"#),
            Err(HeaderError::MissingField { field: "type" })
        );
        assert_eq!(
            parse_header(br#"{"type":7}"#),
            Err(HeaderError::FieldType { field: "type" })
        );
    }

    /// The required fields of the non-hello types (fed-wire §5.1, bound by
    /// §5.0), each removed or mistyped on its own.
    #[test]
    fn non_hello_headers_refuse_missing_or_mistyped_fields_by_name() {
        let effect = serde_json::json!({ "incarnation": TEST_INCARNATION, "seq": 1 });
        let bye = object(serde_json::json!({ "type": "bye", "code": "fed_shutdown" }));
        let call = object(serde_json::json!({
            "type": "call",
            "effect": effect,
            "module": "m",
            "mutating": true,
            "deadline_ms": 1000,
        }));
        let call_frame = object(serde_json::json!({
            "type": "call_frame",
            "effect": effect,
            "k": "response",
            "binary": false,
            "last": true,
        }));
        let status_result = object(serde_json::json!({
            "type": "effect_status_result",
            "effect": effect,
            "status": "recorded",
            "k": "response",
            "ledger_complete": true,
            "ledger_epoch": "epoch-a",
        }));
        // The `status` checks use a result without `k`. Only a `recorded`
        // result may carry `k`, so if the parser ever stopped refusing a bad
        // status and read it as some other status instead, a base carrying `k`
        // would still be refused (for the `k`), hiding the lost status check.
        let not_found_result = object(serde_json::json!({
            "type": "effect_status_result",
            "effect": effect,
            "status": "not_found",
            "ledger_complete": true,
            "ledger_epoch": "epoch-a",
        }));
        for base in [&bye, &call, &call_frame, &status_result, &not_found_result] {
            assert!(parse_object_header(base).is_ok(), "{base:?} must parse");
        }

        let missing = [
            (&bye, "code"),
            (&call, "module"),
            (&call, "deadline_ms"),
            (&call_frame, "binary"),
            (&call_frame, "last"),
            (&not_found_result, "status"),
            (&status_result, "ledger_complete"),
        ];
        for (base, field) in missing {
            assert_eq!(
                parse_without(base, field),
                Err(HeaderError::MissingField { field }),
                "missing {field}"
            );
        }

        let mistyped = [
            (&call, "effect", serde_json::json!("not-an-object")),
            (&call, "mutating", serde_json::json!("yes")),
            (&call_frame, "binary", serde_json::json!("no")),
        ];
        for (base, field, wrong) in mistyped {
            assert_eq!(
                parse_with(base, field, wrong),
                Err(HeaderError::FieldType { field }),
                "mistyped {field}"
            );
        }

        assert_eq!(
            parse_with(
                &call,
                "effect",
                serde_json::json!({ "incarnation": TEST_INCARNATION })
            ),
            Err(HeaderError::MissingField { field: "seq" })
        );

        let out_of_range = [
            (&not_found_result, "status", serde_json::json!("pending")),
            (&status_result, "k", serde_json::json!("telepathy")),
            (&status_result, "ledger_epoch", serde_json::json!("")),
        ];
        for (base, field, wrong) in out_of_range {
            assert_eq!(
                parse_with(base, field, wrong),
                Err(HeaderError::FieldRange { field }),
                "out-of-range {field}"
            );
        }
    }

    /// `incarnation` must be a lowercase hyphenated 8-4-4-4-12 UUID (fed-wire
    /// §6). Length and hyphen positions are checked separately from the hex
    /// alphabet, so each is broken on its own.
    #[test]
    fn hello_refuses_an_incarnation_of_the_wrong_length_or_hyphenation() {
        let mut hello = valid_hello();
        for bad in [
            "1c56cf6c",
            "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b420",
            "1c56cf6c06d3d04a9e09d3a02f6e9a1d4b42",
        ] {
            hello.incarnation = bad.to_string();
            assert_eq!(
                hello.validate_ranges(),
                Err(HelloRangeError::BadIncarnation),
                "{bad}"
            );
        }
    }

    /// The fed-wire §6 valid ranges for the hello limits, pinned at each
    /// edge: the bound itself is accepted and one step past it is refused.
    #[test]
    fn hello_limits_are_refused_one_step_outside_each_bound() {
        use crate::profile::{
            MAX_MAX_BODY_BYTES, MAX_MAX_IN_FLIGHT, MIN_MAX_BODY_BYTES, MIN_MAX_IN_FLIGHT,
        };
        type Setter = fn(&mut HelloHeader, u64);
        let limits: [(&str, Setter, u64, u64); 2] = [
            (
                "max_body_bytes",
                |hello, value| hello.max_body_bytes = value,
                MIN_MAX_BODY_BYTES,
                MAX_MAX_BODY_BYTES,
            ),
            (
                "max_in_flight",
                |hello, value| hello.max_in_flight = value,
                MIN_MAX_IN_FLIGHT,
                MAX_MAX_IN_FLIGHT,
            ),
        ];
        for (field, set, min, max) in limits {
            for inside in [min, max] {
                let mut hello = valid_hello();
                set(&mut hello, inside);
                assert_eq!(hello.validate_ranges(), Ok(()), "{field} = {inside}");
            }
            for outside in [min - 1, max + 1] {
                let mut hello = valid_hello();
                set(&mut hello, outside);
                assert_eq!(
                    hello.validate_ranges(),
                    Err(HelloRangeError::OutOfRange {
                        field,
                        value: outside
                    }),
                    "{field} = {outside}"
                );
            }
        }
    }

    /// The fed-wire §6 caps on hello list and string sizes: `versions` ≤ 16
    /// entries, `features` ≤ 64 entries, `device_name` ≤ 256 bytes. Each is
    /// accepted at the cap and refused one past it.
    #[test]
    fn hello_list_and_name_caps_are_refused_one_past_the_cap() {
        assert_eq!(
            HelloRangeError::BadVersions.to_string(),
            format!("hello versions must have 1-{MAX_HELLO_VERSIONS} entries")
        );
        assert_eq!(
            HelloRangeError::TooManyFeatures.to_string(),
            format!("hello features exceed {MAX_HELLO_FEATURES} entries")
        );
        assert_eq!(
            HelloRangeError::DeviceNameTooLong.to_string(),
            format!("hello device_name exceeds {MAX_HELLO_DEVICE_NAME_BYTES} bytes")
        );

        let mut hello = valid_hello();
        hello.versions = (1..=16).collect();
        hello.features = (0..64).map(|i| format!("f{i}")).collect();
        hello.device_name = Some("n".repeat(256));
        assert_eq!(hello.validate_ranges(), Ok(()));

        let mut versions = hello.clone();
        versions.versions.push(17);
        assert_eq!(
            versions.validate_ranges(),
            Err(HelloRangeError::BadVersions)
        );

        let mut features = hello.clone();
        features.features.push("f64".to_string());
        assert_eq!(
            features.validate_ranges(),
            Err(HelloRangeError::TooManyFeatures)
        );

        let mut name = hello;
        name.device_name = Some("n".repeat(257));
        assert_eq!(
            name.validate_ranges(),
            Err(HelloRangeError::DeviceNameTooLong)
        );
    }

    /// An `effect_status_list_result` frame must carry exactly the sum of its
    /// included item lengths (fed-wire §5.1 note 1). Item lengths are 64-bit,
    /// so the sum is taken in 64 bits and an overflow is a mismatch: no
    /// four-byte frame length can equal it. Summing in `usize` panicked on
    /// overflow in debug builds and, on a 32-bit target, truncated each item.
    #[test]
    fn list_result_body_sum_overflow_is_a_mismatch_not_a_panic() {
        let item = |seq, body_len| EffectStatusListItem {
            effect: EffectRef {
                incarnation: TEST_INCARNATION.into(),
                seq,
            },
            status: EffectStatusKind::Recorded,
            ledger_complete: true,
            running: false,
            k: Some(CallFrameKind::Response),
            body_omitted: false,
            body_deferred: false,
            body_len,
        };
        let header = |items| FedHeader::EffectStatusListResult {
            query_id: 1,
            ledger_epoch: "epoch".into(),
            busy: false,
            items,
        };
        let overflowing = header(vec![item(1, u64::MAX), item(2, 1)])
            .declared_body_len()
            .expect("a list result declares its body length");
        assert_eq!(overflowing, u64::MAX);
        // One item of 4 GiB: a 32-bit `usize` would truncate it to 0 and match
        // an empty body.
        let four_gib = header(vec![item(1, 1 << 32)])
            .declared_body_len()
            .expect("a list result declares its body length");
        assert_eq!(four_gib, 1 << 32);
    }
}

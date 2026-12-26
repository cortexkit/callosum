//! Leaf bridges (fed-wire §3.9): a second, short-lived computer session that
//! carries the bytes of a NATS leaf link between a computer and the hub
//! computer, when the hub's leaf port cannot be reached directly.
//!
//! Two roles take part. The bridging computer is the one whose local ck-bus
//! (the module that runs this computer's NATS server and its leaf link)
//! asked for the bridge; the hub computer is the one the account's current hub
//! choice names (the hello's `hub` field, fed-wire §6), and
//! it connects the bridge to its own NATS leaf port. These roles are separate
//! from the Noise roles: either computer may dial, under the ordinary dial
//! rules, and the bridge works the same way once both hellos are exchanged.
//!
//! The session has two phases. Before `bridge_ready` it carries fed-frames,
//! but only a handful: the hub computer sends `bridge_ready` or `bye`, and the
//! bridging computer sends only `bye`. From `bridge_ready` on, every Noise
//! transport record carries opaque leaf bytes and no frames at all. The hub's
//! TLS runs end to end inside those bytes, so callosum never sees plaintext.
//!
//! This module holds the pure protocol pieces, the two pre-ready waits, and
//! the byte pump. Admission, dialing and the local listener belong to the
//! runtime.

use std::{future::Future, sync::Arc, time::Duration};

use serde::Serialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{sleep_until, Instant},
};

use crate::{
    frame::{parse_header, FedHeader, FrameAssembler, HeaderError},
    time::LastHeard,
    transport::{NoiseSession, RecordReader, TransportError, MAX_PLAINTEXT},
};

/// The hello feature that says a computer serves and opens leaf bridges.
/// Computers list it only in hellos to other computers.
pub const FEATURE_LEAF_BRIDGE_V1: &str = "leaf-bridge-v1";

/// The hello `session_kind` value that opens a leaf bridge.
pub const SESSION_KIND_LEAF_BRIDGE: &str = "leaf_bridge";

/// The hub computer cannot carry this bridge: it is not the hub, does not
/// know its leaf port, could not reach it, or the requester is not a paired
/// computer. The bridging computer uses the same code to refuse a bridge it
/// did not ask for.
pub const BYE_BRIDGE_UNAVAILABLE: &str = "fed_bridge_unavailable";
/// The existing busy code: the peer already holds the most bridges allowed.
pub const BYE_BUSY: &str = "fed_busy";
/// Every code a `bridge_refused` may carry.
pub const BRIDGE_REFUSAL_CODES: [&str; 2] = [BYE_BRIDGE_UNAVAILABLE, BYE_BUSY];

/// Bridges one hub computer carries for one peer at once. Two lets a
/// reconnecting leaf overlap the bridge it is replacing.
pub const BRIDGES_PER_PEER_MAX: usize = 2;
/// How long the hub computer may take to connect to its leaf port once the
/// leaf's first bytes have arrived.
pub const BRIDGE_LEAF_CONNECT: Duration = Duration::from_secs(5);
/// How long the bridging computer waits for `bridge_ready` after the hellos:
/// the hub's connect budget plus room for the frame to arrive.
pub const BRIDGE_READY_WAIT: Duration = Duration::from_secs(10);
/// How long the bridging computer's loopback listener waits for its one
/// connection.
pub const BRIDGE_ACCEPT_WINDOW: Duration = Duration::from_secs(10);
/// How long the hub computer waits after `bridge_ready` for the leaf's first
/// bytes: the bridging computer's accept window plus room for them to cross.
pub const BRIDGE_FIRST_BYTES_WAIT: Duration = Duration::from_secs(15);
/// How long a `bridge_request` stays answerable by an inbound bridge.
pub const BRIDGE_REQUEST_TTL: Duration = Duration::from_secs(30);
/// How long one pending write in the byte pump may make no progress before
/// the bridge closes. A side that stops reading for this long is gone.
pub const BRIDGE_WRITE_STALL: Duration = Duration::from_secs(30);
/// How long each closing shutdown may take once the pump has stopped.
const BRIDGE_SHUTDOWN: Duration = Duration::from_secs(1);

/// A `bridge_id` is 16 random bytes as 32 lowercase hex characters.
pub fn valid_bridge_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Mint a fresh `bridge_id` from the thread's cryptographically secure RNG.
pub fn mint_bridge_id() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

/// The `bridge_ready` header: exactly `{"type":"bridge_ready"}`.
pub fn bridge_ready_header() -> Vec<u8> {
    br#"{"type":"bridge_ready"}"#.to_vec()
}

/// The `bridge_request` header for `bridge_id`. Refuses an id the receiver
/// would close the session for.
pub fn bridge_request_header(bridge_id: &str) -> Result<Vec<u8>, HeaderError> {
    #[derive(Serialize)]
    struct Wire<'a> {
        #[serde(rename = "type")]
        kind: &'static str,
        bridge_id: &'a str,
    }
    checked(&Wire {
        kind: "bridge_request",
        bridge_id,
    })
}

/// The `bridge_refused` header. `code` must be one of
/// [`BRIDGE_REFUSAL_CODES`].
pub fn bridge_refused_header(bridge_id: &str, code: &str) -> Result<Vec<u8>, HeaderError> {
    #[derive(Serialize)]
    struct Wire<'a> {
        #[serde(rename = "type")]
        kind: &'static str,
        bridge_id: &'a str,
        code: &'a str,
    }
    checked(&Wire {
        kind: "bridge_refused",
        bridge_id,
        code,
    })
}

/// Serialize a bridge header and run it through the receiver's own parser,
/// so a builder can never emit a header its peer would close the session for.
fn checked(wire: &impl Serialize) -> Result<Vec<u8>, HeaderError> {
    let bytes = serde_json::to_vec(wire).expect("bridge header serialization cannot fail");
    match parse_header(&bytes)? {
        FedHeader::BridgeRequest { .. } | FedHeader::BridgeRefused { .. } => Ok(bytes),
        _ => Err(HeaderError::FieldRange { field: "type" }),
    }
}

/// Which side of a bridge this computer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeRole {
    /// The computer whose ck-bus asked for the bridge. It receives
    /// `bridge_ready`.
    Bridging,
    /// The hub computer. It connects to its leaf port and sends
    /// `bridge_ready`.
    Hub,
}

/// Why a bridge ended before `bridge_ready` switched it to raw bytes.
#[derive(Debug)]
pub enum BridgeSetupError {
    /// The peer closed with this `bye` code.
    Bye(String),
    /// The peer broke the pre-ready rules. The caller answers
    /// `bye {code:"fed_protocol_violation"}` and closes.
    Violation(String),
    Transport(TransportError),
    /// `bridge_ready` did not arrive in time.
    Timeout,
}

impl std::fmt::Display for BridgeSetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bye(code) => write!(f, "peer closed the bridge with {code}"),
            Self::Violation(what) => write!(f, "bridge protocol violation: {what}"),
            Self::Transport(error) => write!(f, "bridge transport: {error}"),
            Self::Timeout => f.write_str("bridge_ready did not arrive in time"),
        }
    }
}

impl std::error::Error for BridgeSetupError {}

/// What one decrypted pre-ready record told the receiver.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PreReady {
    Pending,
    Ready,
}

/// Apply the pre-ready rules to one decrypted record. The bridging computer
/// may receive only `bye`, or `bridge_ready` as the last frame of its record.
/// The hub computer may receive only `bye`: once it has sent `bridge_ready`
/// it cannot tell a frame from leaf bytes, so the bridging computer sends no
/// other frame at all.
pub(crate) fn pre_ready_record(
    role: BridgeRole,
    assembler: &mut FrameAssembler,
    plaintext: &[u8],
) -> Result<PreReady, BridgeSetupError> {
    let frames = assembler
        .feed(plaintext)
        .map_err(|error| BridgeSetupError::Violation(error.to_string()))?;
    // Every legal pre-ready frame ends this phase, so only the first frame of
    // the record is read; anything behind it is judged by that frame's rule.
    let count = frames.len();
    let Some(frame) = frames.into_iter().next() else {
        return Ok(PreReady::Pending);
    };
    match frame.header {
        FedHeader::Bye { code, .. } => Err(BridgeSetupError::Bye(code)),
        FedHeader::BridgeReady if role == BridgeRole::Bridging => {
            if count != 1 || assembler.in_progress() {
                return Err(BridgeSetupError::Violation(
                    "bytes follow bridge_ready in its record".into(),
                ));
            }
            Ok(PreReady::Ready)
        }
        other => Err(BridgeSetupError::Violation(format!(
            "{} before bridge_ready",
            crate::frame::header_type_name(&other)
        ))),
    }
}

/// The bridging computer's wait for `bridge_ready`, after both hellos. Bytes
/// the hub sent behind its hello are read first. On success the next record
/// is the first one carrying leaf bytes, and `reader` holds any part of it
/// already read.
pub async fn await_bridge_ready<S: AsyncRead + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    reader: &mut RecordReader,
    deadline: Instant,
) -> Result<(), BridgeSetupError> {
    let mut assembler = FrameAssembler::new(0);
    let leftover = std::mem::take(&mut noise.unread_plaintext);
    if !leftover.is_empty()
        && pre_ready_record(BridgeRole::Bridging, &mut assembler, &leftover)? == PreReady::Ready
    {
        return Ok(());
    }
    loop {
        let mut plaintext = Vec::new();
        tokio::select! {
            received = reader.recv_chunk(noise, stream, &mut plaintext) => {
                received.map_err(BridgeSetupError::Transport)?;
            }
            () = sleep_until(deadline) => return Err(BridgeSetupError::Timeout),
        }
        if !plaintext.is_empty()
            && pre_ready_record(BridgeRole::Bridging, &mut assembler, &plaintext)?
                == PreReady::Ready
        {
            return Ok(());
        }
    }
}

/// The hub computer's pre-ready phase: run `work` (connecting to the leaf
/// port, under its own budget) while watching the bridging computer, whose
/// only legal frame here is a `bye`. Returns `work`'s output once it
/// finishes; a `bye`, a violation or a lost transport ends the wait first and
/// drops `work`.
pub async fn hub_pre_ready<S, T, F>(
    stream: &mut S,
    noise: &mut NoiseSession,
    reader: &mut RecordReader,
    work: F,
) -> Result<T, BridgeSetupError>
where
    S: AsyncRead + Unpin,
    F: Future<Output = T>,
{
    let mut assembler = FrameAssembler::new(0);
    let leftover = std::mem::take(&mut noise.unread_plaintext);
    if !leftover.is_empty() {
        pre_ready_record(BridgeRole::Hub, &mut assembler, &leftover)?;
    }
    tokio::pin!(work);
    loop {
        let mut plaintext = Vec::new();
        tokio::select! {
            biased;
            output = &mut work => return Ok(output),
            received = reader.recv_chunk(noise, stream, &mut plaintext) => {
                received.map_err(BridgeSetupError::Transport)?;
            }
        }
        if !plaintext.is_empty() {
            pre_ready_record(BridgeRole::Hub, &mut assembler, &plaintext)?;
        }
    }
}

/// The hub computer's wait after `bridge_ready`: read records until one
/// carries leaf bytes, and keep them for [`pump_bridge`] to write to the leaf
/// first. The hub connects to its leaf port only after this returns, so the
/// leaf listener's TLS handshake timer starts with the ClientHello in hand.
/// An error means the bridging computer closed or the transport failed.
pub async fn hub_await_first_leaf_bytes<S>(
    stream: &mut S,
    noise: &mut NoiseSession,
    reader: &mut RecordReader,
) -> Result<(), TransportError>
where
    S: AsyncRead + Unpin,
{
    loop {
        let mut plaintext = Vec::new();
        reader.recv_chunk(noise, stream, &mut plaintext).await?;
        if !plaintext.is_empty() {
            noise.unread_plaintext = plaintext;
            return Ok(());
        }
    }
}

/// Bytes a bridge carried, counted at the leaf connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BridgeTraffic {
    /// Bytes received from the peer and handed to the leaf connection.
    pub to_leaf: u64,
    /// Bytes read from the leaf connection and sent to the peer.
    pub from_leaf: u64,
}

/// Why a running bridge stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeEnd {
    /// The local leaf connection closed.
    LeafClosed,
    /// The peer closed the Noise transport.
    PeerClosed,
    /// The caller asked the bridge to stop (shutdown, unpair).
    Stopped,
    /// A pending write made no progress for [`BRIDGE_WRITE_STALL`].
    WriteStalled,
    /// The local leaf connection failed.
    LeafError(String),
    /// The Noise transport failed: a bad record, a carrier error or nonce
    /// exhaustion.
    TransportError(String),
}

impl BridgeEnd {
    fn from_transport(error: TransportError) -> Self {
        match &error {
            TransportError::WsClosed { .. } => Self::PeerClosed,
            TransportError::Io(io)
                if matches!(
                    io.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                Self::PeerClosed
            }
            _ => Self::TransportError(error.to_string()),
        }
    }

    /// A short stable label for audit rows and logs.
    pub fn label(&self) -> &'static str {
        match self {
            Self::LeafClosed => "leaf_closed",
            Self::PeerClosed => "peer_closed",
            Self::Stopped => "stopped",
            Self::WriteStalled => "write_stalled",
            Self::LeafError(_) => "leaf_error",
            Self::TransportError(_) => "transport_error",
        }
    }
}

/// How a bridge ended, with the bytes it carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeClosed {
    pub traffic: BridgeTraffic,
    pub end: BridgeEnd,
}

/// Carry bytes between the Noise transport and the leaf connection until
/// either closes, a write stalls, or `stop` resolves. Each Noise record's
/// payload is written to the leaf as read, and each read from the leaf
/// becomes one record.
///
/// Memory is bounded by backpressure: the pump reads the next record only
/// after the previous one has been written to the leaf in full, and reads
/// the leaf again only after the previous record has been written to the
/// carrier. So each direction holds at most one record, and a slow reader
/// on either side stops the other side's reads rather than growing a
/// buffer. When the pump stops, both ends are shut down at once.
///
/// `heard` is touched at every record from the peer. The pump itself doesn't
/// judge its silence: a leaf link can be quiet for minutes.
pub async fn pump_bridge<S, L, F>(
    carrier: S,
    mut noise: NoiseSession,
    mut reader: RecordReader,
    leaf: L,
    stop: F,
    heard: Arc<LastHeard>,
) -> BridgeClosed
where
    S: AsyncRead + AsyncWrite + Unpin,
    L: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = ()>,
{
    let (mut carrier_rd, mut carrier_wr) = tokio::io::split(carrier);
    let (mut leaf_rd, mut leaf_wr) = tokio::io::split(leaf);
    let mut traffic = BridgeTraffic::default();
    // On the hub computer this holds the leaf's first bytes, which arrived
    // before it connected to its leaf port; elsewhere it is empty. Taking it
    // keeps any byte from being lost.
    let mut to_leaf = std::mem::take(&mut noise.unread_plaintext);
    let mut to_leaf_at = 0usize;
    let mut leaf_flush = false;
    let mut incoming = Vec::new();
    let mut to_peer: Vec<u8> = Vec::new();
    let mut to_peer_at = 0usize;
    let mut peer_flush = false;
    let mut leaf_chunk = vec![0u8; MAX_PLAINTEXT];
    let mut leaf_stall = (!to_leaf.is_empty()).then(|| Instant::now() + BRIDGE_WRITE_STALL);
    let mut peer_stall: Option<Instant> = None;
    tokio::pin!(stop);
    let end = loop {
        let leaf_busy = to_leaf_at < to_leaf.len() || leaf_flush;
        let peer_busy = to_peer_at < to_peer.len() || peer_flush;
        let stall_at = match (leaf_stall, peer_stall) {
            (Some(leaf), Some(peer)) => Some(leaf.min(peer)),
            (leaf, peer) => leaf.or(peer),
        };
        tokio::select! {
            biased;
            () = &mut stop => break BridgeEnd::Stopped,
            () = sleep_until(stall_at.unwrap_or_else(Instant::now)), if stall_at.is_some() => {
                break BridgeEnd::WriteStalled;
            }
            written = async {
                if to_leaf_at < to_leaf.len() {
                    leaf_wr.write(&to_leaf[to_leaf_at..]).await.map(Some)
                } else {
                    leaf_wr.flush().await.map(|()| None)
                }
            }, if leaf_busy => match written {
                Ok(Some(0)) => break BridgeEnd::LeafClosed,
                Ok(Some(count)) => {
                    to_leaf_at += count;
                    traffic.to_leaf += count as u64;
                    leaf_flush = to_leaf_at == to_leaf.len();
                    leaf_stall = Some(Instant::now() + BRIDGE_WRITE_STALL);
                }
                Ok(None) => {
                    leaf_flush = false;
                    to_leaf.clear();
                    to_leaf_at = 0;
                    leaf_stall = None;
                }
                Err(error) => break BridgeEnd::LeafError(error.to_string()),
            },
            written = async {
                if to_peer_at < to_peer.len() {
                    carrier_wr.write(&to_peer[to_peer_at..]).await.map(Some)
                } else {
                    carrier_wr.flush().await.map(|()| None)
                }
            }, if peer_busy => match written {
                Ok(Some(0)) => break BridgeEnd::PeerClosed,
                Ok(Some(count)) => {
                    to_peer_at += count;
                    peer_flush = to_peer_at == to_peer.len();
                    peer_stall = Some(Instant::now() + BRIDGE_WRITE_STALL);
                }
                Ok(None) => {
                    peer_flush = false;
                    to_peer.clear();
                    to_peer_at = 0;
                    peer_stall = None;
                }
                Err(error) => break BridgeEnd::from_transport(TransportError::Io(error)),
            },
            received = reader.recv_chunk(&mut noise, &mut carrier_rd, &mut incoming), if !leaf_busy => {
                match received {
                    Ok(_) => {
                        heard.touch();
                        // An empty record carries nothing for the leaf.
                        if !incoming.is_empty() {
                            std::mem::swap(&mut to_leaf, &mut incoming);
                            to_leaf_at = 0;
                            leaf_stall = Some(Instant::now() + BRIDGE_WRITE_STALL);
                        }
                        incoming.clear();
                    }
                    Err(error) => break BridgeEnd::from_transport(error),
                }
            }
            read = leaf_rd.read(&mut leaf_chunk), if !peer_busy => match read {
                Ok(0) => break BridgeEnd::LeafClosed,
                Ok(count) => {
                    if let Err(error) = noise.encrypt_outer_record_into(&leaf_chunk[..count], &mut to_peer) {
                        break BridgeEnd::TransportError(error.to_string());
                    }
                    to_peer_at = 0;
                    traffic.from_leaf += count as u64;
                    peer_stall = Some(Instant::now() + BRIDGE_WRITE_STALL);
                }
                Err(error) => break BridgeEnd::LeafError(error.to_string()),
            },
        }
    };
    // Closing one end closes the other at once: the leaf sees the drop
    // without waiting on its pings, and the peer's pump sees the transport
    // end. Each shutdown is bounded; the halves are dropped either way.
    let _ = tokio::time::timeout(BRIDGE_SHUTDOWN, leaf_wr.shutdown()).await;
    let _ = tokio::time::timeout(BRIDGE_SHUTDOWN, carrier_wr.shutdown()).await;
    BridgeClosed { traffic, end }
}

//! Account-scoped rdv-wire control WebSocket client.
//!
//! This task is deliberately outside every peer session: cloud discovery can
//! add candidates or tombstone a peer, but a control-plane failure must not
//! touch the data-plane SessionDriver or its staleness reaper.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt, fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::{Arc, LazyLock},
    time::Duration,
};

use fed_core::rdv::message::{CandidateKind, MAX_LAN_CANDIDATES, MAX_PUBLIC_CANDIDATES};
use fed_core::time::now_ms as unix_now_ms;
use fed_core::{
    identity::PublicKey,
    rdv::{
        canonical_json, is_global_unicast, parse_epoch_push_jws, parse_server_message,
        parse_signed_payload_value_tolerating_oversized_snapshot_rows, prove_hello_context,
        verify_payload_signature, AccountSigningKeyPin, Candidate, CandidateUpdate, ChallengeBody,
        ClientMessage, ConnectAccept, ConnectRequest, DecimalString, DeviceJoinedAck,
        DeviceJoinedReceipt, EnvelopeVerificationError, Hello, HelloPopContext, LanCandidate,
        LocalTombstoneRecord, MessageError, PrivateSubnet, PublicCandidate, RawSignedEnvelope,
        Refusal, RegistryRow, RelayOpen, ServerMessage, SignedPayload, TombstoneAck,
    },
};
use futures_util::{FutureExt, Sink, SinkExt, Stream, StreamExt};
use mdns_sd::{ServiceDaemon, ServiceInfo};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::{
    sync::watch,
    time::{sleep, sleep_until, Instant},
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{
        client::IntoClientRequest,
        http::header::{AUTHORIZATION, SEC_WEBSOCKET_PROTOCOL},
        protocol::frame::coding::CloseCode,
        Message,
    },
};

use crate::{
    rdv_relay::{RelayControlError, RelayControlReceiver, RelayGrantTicket, RelayOpenRequest},
    rdv_renew::{CheckOutcome, Renewal},
    runtime::{CandidatePublicationHealth, RendezvousHealth, RendezvousRuntime, Shared},
    wan_mapping::{
        BoundInterface, IgdPortMapper, NativeIgdPortMapper, ObservedAddressEcho,
        PortMappingController, ReachabilityMemory, ReachabilityProbe, RendezvousAddressEcho,
        StoredReachabilityMemory,
    },
};

#[path = "rdv_control/default_route.rs"]
mod default_route;

#[path = "rdv_control/device_notices.rs"]
mod device_notices;

// The upgrade is a TCP and TLS handshake plus an HTTP round trip to a cloud
// edge. On a slow or lossy uplink (tethering, congested Wi-Fi) that can take
// several seconds, and every timeout costs a backoff step, so the budget is
// sized for a slow link rather than a good one.
const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
// After the upgrade the service sends `hello_challenge` at once; the only
// work in this wait is waking the account's durable object. It gets its own,
// shorter budget so a server that accepts the socket and stays silent is
// noticed quickly.
const CONTROL_CHALLENGE_TIMEOUT: Duration = Duration::from_secs(5);
const CAPABILITIES_UPDATE_TIMEOUT: Duration = Duration::from_secs(10);
const FED_SERVE_CAPABILITY: &str = "fed-serve";
const DEVICE_APPROVAL_CAPABILITY: &str = "device-approval-v1";

/// The advertiser and dialers share one observed interface view. An empty
/// snapshot keeps LAN dialing closed until an enumeration succeeds.
pub(crate) fn own_private_subnets() -> &'static watch::Sender<Vec<PrivateSubnet>> {
    static SUBNETS: LazyLock<watch::Sender<Vec<PrivateSubnet>>> =
        LazyLock::new(|| watch::channel(Vec::new()).0);
    &SUBNETS
}
// Established writes get substantially more time than the connect handshake: even the
// largest candidate advertisement is small, while 30 seconds tolerates a very slow uplink.
const CONTROL_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
// The long-lived control WebSocket is usually idle. Probe it every 30 seconds,
// then give its Pong one 10-second scheduler tick to arrive before reconnecting.
const CONTROL_PING_INTERVAL: Duration = Duration::from_secs(30);
const CONTROL_PONG_STALENESS: Duration = Duration::from_secs(10);
const CONTROL_BACKOFF_INITIAL: Duration = crate::backoff::CONTROL_RECONNECT.initial;
const CONTROL_BACKOFF_CAP: Duration = crate::backoff::CONTROL_RECONNECT.cap;
/// A session that stayed up this long was healthy, however it ended, so the
/// reconnect after it starts again from `CONTROL_BACKOFF_INITIAL`. Two daemons
/// sharing one device key evict each other (close 4002) as soon as the other
/// reconnects, which is within the jittered cap (at most 72s), so their
/// sessions never last this long and their backoff still climbs to the cap.
const CONTROL_HEALTHY_SESSION: Duration = Duration::from_secs(300);

/// The backoff to wait with after a control session ends.
///
/// Only a session that stayed connected for at least `CONTROL_HEALTHY_SESSION`
/// resets it, even on clean EOF: accepting and closing immediately is still a
/// failure loop. Without a healthy-session reset, a connection lost after
/// hours of healthy service waited as long as the last failure streak left
/// the backoff, and on a long-running daemon that ratchets to the 60s cap and
/// stays there, keeping this computer out of the directory (and unreachable by
/// relay) for about a minute after every network blip.
fn backoff_after_session(current: Duration, _ended_ok: bool, lasted: Duration) -> Duration {
    if lasted >= CONTROL_HEALTHY_SESSION {
        CONTROL_BACKOFF_INITIAL
    } else {
        current
    }
}
const RDV_SUBPROTOCOL: &str = "rdv-v1";
// How often the control loop re-enumerates local interfaces to detect an address
// change (e.g. DHCP reassignment). The cadence is deliberately short (tens of
// seconds) so a moved address is re-advertised within a minute, but publication is
// gated on the candidate SET actually changing, so an unchanged set produces no
// traffic -- this is a change detector, not a keepalive.
const CANDIDATE_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
// The rendezvous worker stamps every published candidate with a 24h TTL.
// Only a candidate_update refreshes expiry; hello/last_seen does not. A
// connected daemon must republish well inside that window or it expires out
// of discovery while last_seen stays fresh. 6h is TTL/4: four refresh
// opportunities per TTL window. The producer change-gate is the churn fix
// and stays untouched; this timer lives in the session loop because
// republish only matters while a socket is connected.
const CANDIDATE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const ACK_OUTBOX_POLL_INTERVAL: Duration = Duration::from_secs(5);
// Resend timing after a transient candidate_update refusal: the service's
// `retry_after_ms` when it gives one, otherwise one refresh interval, and
// never sooner than a second so a zero hint cannot become a tight loop.
const CANDIDATE_UPDATE_RETRY_DEFAULT: Duration = CANDIDATE_REFRESH_INTERVAL;
const CANDIDATE_UPDATE_RETRY_FLOOR: Duration = Duration::from_secs(1);
// How long an offer-triggered accept waits for the echo of the
// `candidate_update` that is currently in flight. The cloud stamps every
// candidate entry anew on each update, so no pre-update entry is byte-equal
// to the new row; the sequenced echo carries the usable entries. Past this
// bound a lost echo must not stall accepts, so the queued accept goes out
// from the mirror anyway so a lost echo cannot stall the accept.
const SELF_ROW_ECHO_TIMEOUT: Duration = Duration::from_secs(3);
const PENDING_RELAY_TTL: Duration = Duration::from_secs(60);
const REQUEST_RETRY_TTL: Duration = Duration::from_secs(60);
const CONNECT_RETRY_PACE: Duration = Duration::from_millis(6_000);
// A target answers nothing to a connect_request it will not accept (an
// unpaired sibling outside its pairing window, or an offline device), so an
// unanswered request is retried with a growing delay instead of once a minute
// for the life of the session. The delay is capped so a peer that starts
// answering is found again within a quarter of an hour.
const UNANSWERED_REQUEST_BACKOFF_CAP: Duration = Duration::from_secs(15 * 60);
const MAX_CONNECT_RETRY_PEERS: usize = 50;
const SERVER_CURSOR_WINDOW: usize = 4096;
const DETERMINISTIC_REFUSAL_THRESHOLD: usize = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RendezvousCredential {
    pub device_token: String,
    pub account_signing_key: AccountSigningKeyPin,
    #[serde(default)]
    pub device_joined: Vec<DeviceJoinedNotice>,
    #[serde(default)]
    pub acked_device_fingerprints: Vec<String>,
    #[serde(default)]
    pub tombstones: Vec<LocalTombstoneRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceJoinedNotice {
    pub fingerprint: String,
    pub x25519_pubkey_hex: String,
    pub name: String,
    pub platform: String,
    pub issued_at_ms: DecimalString,
}

#[derive(Debug, Clone, Deserialize)]
struct DeviceTokenClaims {
    account_id: String,
    x25519_pubkey_hex: String,
    token_id: String,
    token_version: String,
    expires_at_ms: DecimalString,
}

#[derive(Debug, Clone)]
struct RequestedConnect {
    sent_at: Instant,
    seq: u64,
    /// The nonce this request offered. A `connect_accepted` answers exactly
    /// one request, so an accept carrying another nonce is stale and must not
    /// replace the peer's fresher candidates.
    offer_nonce: String,
}

/// The service expires a candidate 24h after it was observed, so a registry row
/// whose device has not been seen for longer than that is guaranteed to carry no
/// candidates whatever the device is doing. Past this age an empty candidate list
/// reports absence rather than reachability, which is the only local signal that
/// separates a departed device from a quiet one.
const REGISTRY_ROW_STALE_AFTER_MS: u64 = 24 * 60 * 60 * 1000;

/// Whether a registry row belongs to a peer that only ever dials outward.
///
/// The relay candidate is minted by the rendezvous service itself, so a row
/// carrying nothing else means the device contributed no addresses — there is
/// no publication that could have expired, and the row is COMPLETE rather than
/// degraded. The phone client is exactly this by design: a mobile address changes
/// with every network, is unreachable outside its NAT, and is absent on
/// cellular, so publishing one would store a value stale within hours and
/// actionable by nobody.
///
/// A property of the row rather than a list of devices, so it needs no
/// configuration and cannot drift out of date.
fn is_dial_only_row(candidates: &[Candidate]) -> bool {
    matches!(candidates, [only] if only.kind == CandidateKind::Relay)
}

struct SessionState {
    qr_binding: Option<String>,
    seq: u64,
    local_candidates: Vec<Candidate>,
    /// When the last `candidate_update` of this session was sent and its echo
    /// has not yet arrived as an own-row registry delta. While set,
    /// offer-triggered accepts stay queued: every pre-update mirror entry is
    /// stale once the cloud applies the update, since it re-stamps
    /// generation and expiry on each entry. Cleared by the next own-row
    /// delta or, if the echo is lost, by the timeout in the accept path.
    self_row_in_flight_since: Option<Instant>,
    /// Whether any registry row in this session matched this device's own key.
    /// Absence is the silent failure the `local_candidates` comment describes:
    /// the field stays empty for the whole session, every accept offers the peer
    /// nothing to dial, and no code path errors. Tracking it lets the snapshot
    /// boundary say so out loud.
    saw_self_row: bool,
    /// At most one capability update attempt per connection, including when the
    /// token already exists or the eight-token limit leaves no room to add it.
    capability_update_checked: bool,
    /// When to resend the current advertisement after the service refused one
    /// for a reason that may pass (`rate_limited`, `internal`).
    candidate_republish_at: Option<Instant>,
    requested: HashMap<PublicKey, RequestedConnect>,
    /// How many connect_requests in a row each peer has left unanswered in
    /// this session; it sets the delay before the next retry.
    unanswered_requests: HashMap<PublicKey, u32>,
    inflight_seq: HashMap<u64, PublicKey>,
    connect_retries: VecDeque<PublicKey>,
    connect_retry_set: HashSet<PublicKey>,
    connect_retry_due: HashMap<PublicKey, Instant>,
    retry_not_before: Option<Instant>,
    last_retry_sent_at: Option<Instant>,
    authoritative_peers: HashSet<PublicKey>,
    server_cursor: ServerCursor,
    pending_candidates: HashMap<PublicKey, PendingCandidates>,
    /// Devices whose rows the parser cut from the registry snapshot being
    /// handled because their candidate lists exceed this build's caps. The
    /// rendezvous still lists them, so the snapshot must not withdraw them;
    /// see `RendezvousRuntime::apply_registry_snapshot_retaining`.
    dropped_snapshot_peers: HashSet<PublicKey>,
}

struct PendingCandidates {
    candidates: Vec<Candidate>,
    offer_nonce: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FrameDigest {
    hash: blake3::Hash,
    len: usize,
}

impl FrameDigest {
    fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            hash: blake3::hash(bytes),
            len: bytes.len(),
        }
    }
}

#[derive(Debug, Default)]
struct ServerCursor {
    /// Unset until the session's registry_snapshot barrier verifies.
    expected_next: Option<u64>,
    seen: HashMap<u64, FrameDigest>,
    seen_order: VecDeque<u64>,
    duplicate_count: u64,
}

impl ServerCursor {
    fn reset_seen(&mut self) {
        self.seen.clear();
        self.seen_order.clear();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CursorAction {
    Process,
    Drop,
    Close,
}

impl SessionState {
    fn new() -> Self {
        Self {
            qr_binding: None,
            seq: 0,
            local_candidates: Vec::new(),
            self_row_in_flight_since: None,
            saw_self_row: false,
            capability_update_checked: false,
            candidate_republish_at: None,
            requested: HashMap::new(),
            unanswered_requests: HashMap::new(),
            inflight_seq: HashMap::new(),
            connect_retries: VecDeque::new(),
            connect_retry_set: HashSet::new(),
            connect_retry_due: HashMap::new(),
            retry_not_before: None,
            last_retry_sent_at: None,
            authoritative_peers: HashSet::new(),
            server_cursor: ServerCursor::default(),
            pending_candidates: HashMap::new(),
            dropped_snapshot_peers: HashSet::new(),
        }
    }

    fn record_connect_request(&mut self, peer: PublicKey, seq: u64, offer_nonce: String) {
        if let Some(previous) = self.requested.insert(
            peer,
            RequestedConnect {
                sent_at: Instant::now(),
                seq,
                offer_nonce,
            },
        ) {
            self.inflight_seq.remove(&previous.seq);
        }
        self.inflight_seq.insert(seq, peer);
    }

    fn clear_requested_peer(&mut self, peer: PublicKey) {
        if let Some(requested) = self.requested.remove(&peer) {
            self.inflight_seq.remove(&requested.seq);
        }
    }

    fn clear_requested_seq(&mut self, seq: u64) -> Option<PublicKey> {
        let peer = self.inflight_seq.get(&seq).copied()?;
        if self.requested.get(&peer).map(|request| request.seq) != Some(seq) {
            self.inflight_seq.remove(&seq);
            return None;
        }
        self.requested.remove(&peer);
        self.inflight_seq.remove(&seq);
        Some(peer)
    }

    fn earliest_requested_deadline(&self) -> Option<Instant> {
        self.requested
            .values()
            .map(|requested| {
                requested
                    .sent_at
                    .checked_add(REQUEST_RETRY_TTL)
                    .unwrap_or(requested.sent_at)
            })
            .min()
    }

    fn expire_requested_into_retries(&mut self, local_pubkey: PublicKey) {
        let now = Instant::now();
        let expired = self
            .requested
            .iter()
            .filter_map(|(peer, requested)| {
                (now.saturating_duration_since(requested.sent_at) >= REQUEST_RETRY_TTL)
                    .then_some((*peer, requested.seq))
            })
            .collect::<Vec<_>>();
        for (peer, seq) in expired {
            if self.requested.get(&peer).map(|requested| requested.seq) != Some(seq) {
                continue;
            }
            self.clear_requested_peer(peer);
            if lower_pubkey_initiates(local_pubkey, peer)
                && self.authoritative_peers.contains(&peer)
            {
                let unanswered = self.unanswered_requests.entry(peer).or_insert(0);
                *unanswered = unanswered.saturating_add(1);
                let delay = unanswered_request_retry_delay(*unanswered);
                let due = now.checked_add(delay).unwrap_or(now);
                self.enqueue_connect_retry(peer, due, false);
            }
        }
    }

    /// The peer answered, or its registry row changed, so the next request is
    /// worth sending without the delay its earlier silence earned. A retry
    /// already waiting out that delay is withdrawn so the caller can send at
    /// once; an outstanding request is left alone.
    fn forget_unanswered_requests(&mut self, peer: PublicKey) {
        if self.unanswered_requests.remove(&peer).is_some() && self.connect_retry_set.remove(&peer)
        {
            self.connect_retries.retain(|queued| *queued != peer);
            self.connect_retry_due.remove(&peer);
            self.recompute_retry_not_before();
        }
    }

    fn replace_authoritative_peers(&mut self, peers: HashSet<PublicKey>) {
        let removed = self
            .authoritative_peers
            .difference(&peers)
            .copied()
            .collect::<Vec<_>>();
        self.authoritative_peers = peers;
        for peer in removed {
            self.drop_connect_peer(peer);
        }
    }

    fn set_authoritative_peer(&mut self, peer: PublicKey, present: bool) {
        if present {
            self.authoritative_peers.insert(peer);
        } else {
            self.authoritative_peers.remove(&peer);
            self.drop_connect_peer(peer);
        }
    }

    fn clear_connect_state(&mut self, peer: PublicKey) {
        self.clear_requested_peer(peer);
        if self.connect_retry_set.remove(&peer) {
            self.connect_retries.retain(|queued| *queued != peer);
            self.connect_retry_due.remove(&peer);
            self.recompute_retry_not_before();
        }
    }

    fn drop_connect_peer(&mut self, peer: PublicKey) {
        self.clear_connect_state(peer);
        self.unanswered_requests.remove(&peer);
        self.pending_candidates.remove(&peer);
    }

    fn enqueue_connect_retry(&mut self, peer: PublicKey, due: Instant, front: bool) {
        if self.connect_retry_set.contains(&peer) {
            self.connect_retry_due
                .entry(peer)
                .and_modify(|existing| *existing = (*existing).min(due));
            self.recompute_retry_not_before();
            return;
        }
        if self.connect_retry_set.len() >= MAX_CONNECT_RETRY_PEERS {
            tracing::warn!(target: "rdv-control",
                "dropping connect_request retry for {} because the session queue reached its roster bound",
                peer.fingerprint()
            );
            return;
        }
        self.connect_retry_set.insert(peer);
        self.connect_retry_due.insert(peer, due);
        if front {
            self.connect_retries.push_front(peer);
        } else {
            self.connect_retries.push_back(peer);
        }
        self.recompute_retry_not_before();
    }

    fn pop_connect_retry(&mut self) -> Option<(PublicKey, Instant)> {
        let peer = self.connect_retries.pop_front()?;
        self.connect_retry_set.remove(&peer);
        let due = self
            .connect_retry_due
            .remove(&peer)
            .unwrap_or_else(Instant::now);
        Some((peer, due))
    }

    fn recompute_retry_not_before(&mut self) {
        if self.connect_retries.is_empty() {
            self.retry_not_before = None;
            return;
        }
        let earliest_due = self
            .connect_retries
            .iter()
            .filter_map(|peer| self.connect_retry_due.get(peer).copied())
            .min()
            .unwrap_or_else(Instant::now);
        let pace_floor = self
            .last_retry_sent_at
            .and_then(|sent| sent.checked_add(CONNECT_RETRY_PACE))
            .unwrap_or(earliest_due);
        self.retry_not_before = Some(earliest_due.max(pace_floor));
    }

    fn next_seq(&mut self) -> Result<DecimalString, ControlError> {
        self.seq += 1;
        DecimalString::new(self.seq.to_string()).map_err(ControlError::Message)
    }

    fn observe_server_frame(
        &mut self,
        server_seq: Option<u64>,
        is_snapshot: bool,
        bytes: &[u8],
    ) -> CursorAction {
        // The worker sets server_seq on every signed payload it dispatches
        // (rdv-wire.md section 4). A payload without one is processed without
        // touching the cursor, so it cannot switch sequence checking off for
        // the frames after it.
        let Some(server_seq) = server_seq else {
            return CursorAction::Process;
        };

        let Some(expected) = self.server_cursor.expected_next else {
            // The first server_seq frame of a session must be the verified
            // registry_snapshot barrier. Anything else arrived ahead of the
            // state it depends on, so the session restarts for a fresh barrier
            // rather than acting on it.
            if !is_snapshot {
                tracing::warn!(target: "rdv-control",
                    "rendezvous server_seq {} arrived before the registry_snapshot barrier; closing control WS",
                    server_seq
                );
                return CursorAction::Close;
            }
            self.server_cursor.expected_next = Some(server_seq.saturating_add(1));
            self.remember_server_frame(server_seq, bytes);
            return CursorAction::Process;
        };

        // An exact redelivery of a frame already acted on is dropped before the
        // snapshot rule below, so a redelivered snapshot is not applied twice.
        if server_seq < expected
            && self.server_cursor.seen.get(&server_seq) == Some(&FrameDigest::from_bytes(bytes))
        {
            self.server_cursor.duplicate_count =
                self.server_cursor.duplicate_count.saturating_add(1);
            tracing::debug!(target: "rdv-control",
                "dropping exact duplicate rendezvous server_seq {} (duplicate count {})",
                server_seq,
                self.server_cursor.duplicate_count
            );
            return CursorAction::Drop;
        }

        // A verified registry snapshot defines the sequence baseline for this
        // connection, even after a gap.
        if is_snapshot {
            self.server_cursor.expected_next = Some(server_seq.saturating_add(1));
            self.server_cursor.reset_seen();
            self.remember_server_frame(server_seq, bytes);
            return CursorAction::Process;
        }

        if server_seq == expected {
            self.server_cursor.expected_next = Some(expected.saturating_add(1));
            self.remember_server_frame(server_seq, bytes);
            return CursorAction::Process;
        }

        if server_seq < expected {
            self.server_cursor.duplicate_count =
                self.server_cursor.duplicate_count.saturating_add(1);
            if self.server_cursor.seen.contains_key(&server_seq) {
                tracing::error!(target: "rdv-control",
                    "rendezvous server_seq {} carried different bytes on a repeated frame; closing control WS",
                    server_seq
                );
                return CursorAction::Close;
            }
            tracing::debug!(target: "rdv-control",
                "dropping regressed rendezvous server_seq {} (duplicate count {})",
                server_seq,
                self.server_cursor.duplicate_count
            );
            return CursorAction::Drop;
        }

        // Closing ends the session, so no frame past the gap is ever acted on;
        // the reconnect's barrier snapshot is the recovery.
        tracing::warn!(target: "rdv-control",
            "rendezvous server_seq gap: expected {}, received {}; closing control WS",
            expected,
            server_seq
        );
        CursorAction::Close
    }

    fn remember_server_frame(&mut self, server_seq: u64, bytes: &[u8]) {
        let previous = self
            .server_cursor
            .seen
            .insert(server_seq, FrameDigest::from_bytes(bytes));
        debug_assert!(
            previous.is_none(),
            "only new monotonic frames are remembered"
        );
        self.server_cursor.seen_order.push_back(server_seq);
        if self.server_cursor.seen_order.len() > SERVER_CURSOR_WINDOW {
            let oldest = self
                .server_cursor
                .seen_order
                .pop_front()
                .expect("cursor window exceeded only after an insertion");
            let removed = self.server_cursor.seen.remove(&oldest);
            debug_assert!(removed.is_some(), "cursor order and digest map must agree");
        }
    }
}

type PendingRelay = (
    PublicKey,
    tokio::sync::oneshot::Sender<Result<RelayGrantTicket, RelayControlError>>,
    Instant,
);

struct PendingRelayGrants {
    by_seq: HashMap<String, PendingRelay>,
    by_peer: HashMap<PublicKey, String>,
}

impl PendingRelayGrants {
    fn new() -> Self {
        Self {
            by_seq: HashMap::new(),
            by_peer: HashMap::new(),
        }
    }

    fn prune_expired(&mut self) {
        let now = Instant::now();
        let expired = self
            .by_seq
            .iter()
            .filter_map(|(seq, (_, _, deadline))| (*deadline <= now).then_some(seq.clone()))
            .collect::<Vec<_>>();
        for seq in expired {
            if let Some((peer, response, _)) = self.by_seq.remove(&seq) {
                self.by_peer.remove(&peer);
                let _ = response.send(Err(RelayControlError::GrantWaitExpired));
            }
        }
    }

    fn contains_live_peer(&mut self, peer: PublicKey) -> bool {
        self.prune_expired();
        let Some(seq) = self.by_peer.get(&peer).cloned() else {
            return false;
        };
        let closed = self
            .by_seq
            .get(&seq)
            .map(|(_, response, _)| response.is_closed())
            .unwrap_or(true);
        if closed {
            self.by_seq.remove(&seq);
            self.by_peer.remove(&peer);
            false
        } else {
            true
        }
    }

    fn insert(
        &mut self,
        seq: DecimalString,
        request: RelayOpenRequest,
    ) -> Result<(), RelayOpenRequest> {
        self.prune_expired();
        if self.by_peer.contains_key(&request.peer) {
            return Err(request);
        }
        let seq = seq.as_str().to_string();
        self.by_peer.insert(request.peer, seq.clone());
        self.by_seq.insert(
            seq,
            (
                request.peer,
                request.response,
                Instant::now() + PENDING_RELAY_TTL,
            ),
        );
        Ok(())
    }

    /// Decides where a relay_grant goes. Only the opener's copy carries
    /// `of_seq` (rdv-wire.md section 6.6); the target side's copy omits it by
    /// design and answers no relay_open of ours, so it is never matched to a
    /// pending open, even one for the same peer.
    fn route(&mut self, ticket: RelayGrantTicket, of_seq: Option<&str>) -> GrantRoute {
        // An event that logs only on failure cannot distinguish "did not happen" from "happened and succeeded": both read as silence, and the silence looks like evidence.
        self.prune_expired();
        let Some(of_seq) = of_seq else {
            if PublicKey::from_hex(&ticket.grant.peer).is_err() {
                return GrantRoute::Discarded;
            }
            return GrantRoute::Unsolicited(ticket);
        };
        let Some((stored_peer, _, _)) = self.by_seq.get(of_seq) else {
            let grant_peer = PublicKey::from_hex(&ticket.grant.peer)
                .map(|p| p.fingerprint())
                .unwrap_or_else(|_| "<unparseable>".to_string());
            tracing::info!(target: "rdv-control",
                "relay_grant discarded as stale for peer {grant_peer} answering relay_open seq {of_seq}"
            );
            return GrantRoute::Discarded;
        };
        let Ok(grant_peer) = PublicKey::from_hex(&ticket.grant.peer) else {
            return GrantRoute::Discarded;
        };
        if grant_peer != *stored_peer {
            tracing::info!(target: "rdv-control",
                "relay_grant discarded for relay_open seq {of_seq}: grant peer {} does not match pending peer {}",
                grant_peer.fingerprint(),
                stored_peer.fingerprint()
            );
            return GrantRoute::Discarded;
        }
        let Some((peer, response, _)) = self.by_seq.remove(of_seq) else {
            return GrantRoute::Discarded;
        };
        self.by_peer.remove(&peer);
        GrantRoute::Waiter(GrantWaiter {
            seq: of_seq.to_string(),
            peer,
            response,
            ticket,
        })
    }

    fn refusal(&mut self, refusal: &Refusal) -> bool {
        self.prune_expired();
        if refusal.of_type != "relay_open" {
            return false;
        }
        let seq = refusal.of_seq.as_str();
        let Some((peer, response, _)) = self.by_seq.remove(seq) else {
            return false;
        };
        self.by_peer.remove(&peer);
        let _ = response.send(Err(RelayControlError::Refused {
            code: refusal.code.clone(),
            message: refusal.message.clone(),
        }));
        true
    }
}

impl Drop for PendingRelayGrants {
    fn drop(&mut self) {
        for (_, (_, response, _)) in self.by_seq.drain() {
            let _ = response.send(Err(RelayControlError::Disconnected));
        }
        self.by_peer.clear();
    }
}

/// A grant that answers one of this device's pending relay_opens.
struct GrantWaiter {
    seq: String,
    peer: PublicKey,
    response: tokio::sync::oneshot::Sender<Result<RelayGrantTicket, RelayControlError>>,
    ticket: RelayGrantTicket,
}

impl GrantWaiter {
    fn deliver(self) {
        let _ = self.response.send(Ok(self.ticket));
        tracing::info!(target: "rdv-control",
            "relay_grant routed to waiter for peer {} answering relay_open seq {}",
            self.peer.fingerprint(),
            self.seq
        );
    }
}

enum GrantRoute {
    Waiter(GrantWaiter),
    /// The target side's copy, redeemed through the runtime.
    Unsolicited(RelayGrantTicket),
    Discarded,
}

/// Routes a relay_grant and returns it when it is the target side's
/// unsolicited copy. Only the attempt-receipt write runs on the blocking pool:
/// the waiter map stays with the session, so a failed write can cost at most
/// the one grant it was writing for, never the other pending opens.
async fn route_relay_grant<C>(
    pending: &mut PendingRelayGrants,
    ticket: RelayGrantTicket,
    of_seq: Option<&str>,
    capture_receipt: C,
) -> Result<Option<RelayGrantTicket>, ControlError>
where
    C: FnOnce(&mut RelayGrantTicket) + Send + 'static,
{
    let GrantWaiter {
        seq,
        peer,
        response,
        ticket,
    } = match pending.route(ticket, of_seq) {
        GrantRoute::Waiter(waiter) => waiter,
        GrantRoute::Unsolicited(ticket) => return Ok(Some(ticket)),
        GrantRoute::Discarded => return Ok(None),
    };
    match blocking_control_unit(move || {
        let mut ticket = ticket;
        capture_receipt(&mut ticket);
        ticket
    })
    .await
    {
        Ok(ticket) => {
            GrantWaiter {
                seq,
                peer,
                response,
                ticket,
            }
            .deliver();
            Ok(None)
        }
        Err(error) => {
            let _ = response.send(Err(RelayControlError::Disconnected));
            Err(error)
        }
    }
}

#[derive(Debug)]
enum ControlError {
    /// The local credential file or the token in it cannot be used. Retrying
    /// cannot fix it, so it counts as a deterministic refusal.
    LocalCredential(String),
    Protocol(String),
    SignedPayloadParse(MessageError),
    Message(fed_core::rdv::MessageError),
    AccountKeyMismatch,
    TombstoneNotDurable,
    RegistrySnapshotNotDurable,
    RegistryDeltaNotDurable,
    RosterResyncNotDurable,
    SequenceViolation,
    ControlWriteTimeout,
    ControlPongStale,
    CandidateUpdateRefused(String),
    CredentialExpired,
    /// The service refused this device: close 4001 (revoked), a close 4003
    /// other than credential expiry, or HTTP 401, 403 or 426 on the upgrade.
    /// The label is built from the code alone, never from server text.
    ServerRefused(&'static str),
    /// A signed control frame failed verification against the pinned account
    /// key. The frame is dropped and the session closes.
    BadSignature(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DeterministicRefusalReason {
    SignedPayload(MessageError),
    CandidateUpdate(String),
    LocalCredential(String),
    ServerRefused(&'static str),
    BadSignature,
}

#[derive(Debug, Default)]
struct ConsecutiveDeterministicRefusal {
    reason: Option<DeterministicRefusalReason>,
    count: usize,
}

impl ConsecutiveDeterministicRefusal {
    fn observe(&mut self, error: &ControlError) -> bool {
        let reason = match error {
            ControlError::SignedPayloadParse(error) => {
                Some(DeterministicRefusalReason::SignedPayload(error.clone()))
            }
            ControlError::CandidateUpdateRefused(message) => {
                Some(DeterministicRefusalReason::CandidateUpdate(message.clone()))
            }
            ControlError::LocalCredential(message) => {
                Some(DeterministicRefusalReason::LocalCredential(message.clone()))
            }
            ControlError::ServerRefused(label) => {
                Some(DeterministicRefusalReason::ServerRefused(label))
            }
            // Verification detail can vary between frames; any repeated bad
            // signature is the same operator-visible problem.
            ControlError::BadSignature(_) => Some(DeterministicRefusalReason::BadSignature),
            _ => None,
        };
        let Some(reason) = reason else {
            self.reason = None;
            self.count = 0;
            return false;
        };

        if self.reason.as_ref() == Some(&reason) {
            self.count += 1;
        } else {
            self.reason = Some(reason);
            self.count = 1;
        }
        self.count >= DETERMINISTIC_REFUSAL_THRESHOLD
    }

    fn reset(&mut self) {
        self.reason = None;
        self.count = 0;
    }
}

fn record_control_failure_health(
    tracker: &mut ConsecutiveDeterministicRefusal,
    health: &crate::runtime::HealthState,
    error: &ControlError,
) -> bool {
    // Credential expiry never reaches here: the control loop handles it with
    // renewal before any other failure accounting.
    let deterministic = tracker.observe(error);
    health.set_rendezvous(if deterministic {
        RendezvousHealth::Refused
    } else {
        RendezvousHealth::Unreachable
    });
    deterministic
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CredentialExpired => write!(
                f,
                "rendezvous device credential expired; replace the credential"
            ),
            Self::LocalCredential(e) => write!(f, "{e}"),
            Self::ServerRefused(label) => write!(f, "rendezvous refused this device: {label}"),
            Self::BadSignature(e) => write!(f, "bad signed rendezvous message: {e}"),
            Self::Protocol(e) => write!(f, "{e}"),
            Self::SignedPayloadParse(e) => write!(f, "signed payload parse: {e}"),
            Self::Message(e) => write!(f, "{e}"),
            Self::AccountKeyMismatch => write!(f, "account signing key mismatch"),
            Self::TombstoneNotDurable => {
                write!(
                    f,
                    "tombstone append was not durable; reconnecting for redelivery"
                )
            }
            Self::RegistrySnapshotNotDurable => write!(
                f,
                "authoritative registry snapshot application failed; reconnecting for replay"
            ),
            Self::RegistryDeltaNotDurable => write!(
                f,
                "authoritative registry delta application failed; reconnecting for replay"
            ),
            Self::RosterResyncNotDurable => write!(
                f,
                "mandatory org roster resync mark failed; reconnecting fail-closed"
            ),
            Self::SequenceViolation => {
                write!(f, "rendezvous server sequence requires a fresh barrier")
            }
            Self::ControlWriteTimeout => {
                write!(f, "rendezvous control websocket write timed out")
            }
            Self::ControlPongStale => {
                write!(f, "rendezvous control websocket pong became stale")
            }
            Self::CandidateUpdateRefused(message) => {
                write!(f, "rendezvous refused candidate_update: {message}")
            }
        }
    }
}

pub fn spawn_control_client(
    shared: Arc<Shared>,
    runtime: Arc<RendezvousRuntime>,
    relay_requests: RelayControlReceiver,
    candidate_updates: watch::Receiver<CandidateSet>,
    renewal: Arc<Renewal>,
) -> Option<tokio::task::JoinHandle<()>> {
    spawn_control_client_with_renewal(shared, runtime, relay_requests, candidate_updates, renewal)
}

fn spawn_control_client_with_renewal(
    shared: Arc<Shared>,
    runtime: Arc<RendezvousRuntime>,
    mut relay_requests: RelayControlReceiver,
    mut candidate_updates: watch::Receiver<CandidateSet>,
    renewal: Arc<Renewal>,
) -> Option<tokio::task::JoinHandle<()>> {
    let config = shared.profile.rendezvous.clone()?;
    Some(tokio::spawn(async move {
        let control = async {
            let mut backoff = CONTROL_BACKOFF_INITIAL;
            let mut deterministic_refusal = ConsecutiveDeterministicRefusal::default();
            loop {
                if shared.shutdown.is_cancelled() {
                    return;
                }
                let path = config.device_token_path.clone();
                let keypair = Arc::clone(&shared.keypair);
                let waiting = blocking_control_unit(move || {
                    crate::rdv_pending::waiting_for_approval(&path, &keypair)
                })
                .await;
                if matches!(waiting, Ok(Ok(true))) {
                    shared
                        .health
                        .set_rendezvous(RendezvousHealth::WaitingForApproval);
                    deterministic_refusal.reset();
                    tokio::select! {
                        () = sleep(ACK_OUTBOX_POLL_INTERVAL) => continue,
                        () = shared.shutdown.cancelled() => return,
                    }
                }
                let mut healthy_since = None;
                let outcome = run_control_session_with_health(
                    Arc::clone(&shared),
                    Arc::clone(&runtime),
                    &config,
                    &mut relay_requests,
                    &mut candidate_updates,
                    &mut healthy_since,
                )
                .await;
                backoff = backoff_after_session(
                    backoff,
                    outcome.is_ok(),
                    healthy_since.map_or(Duration::ZERO, |since: Instant| since.elapsed()),
                );
                match outcome {
                    Ok(()) => {
                        deterministic_refusal.reset();
                        shared.health.set_rendezvous(RendezvousHealth::Unreachable);
                    }
                    Err(ControlError::AccountKeyMismatch) => {
                        tracing::error!(target: "rdv-control",
                            "rendezvous account signing key mismatch; cloud state is locked out until interactive reset"
                        );
                        shared
                            .health
                            .set_rendezvous(RendezvousHealth::AccountKeyMismatch);
                        return;
                    }
                    Err(ControlError::CredentialExpired) => {
                        shared.health.set_rendezvous(RendezvousHealth::Refused);
                        if !resume_after_credential_expired(
                            &renewal,
                            &config.device_token_path,
                            &shared.shutdown,
                        )
                        .await
                        {
                            return;
                        }
                        // Redial after the ordinary backoff below rather than
                        // at once: if the service keeps refusing the renewed
                        // credential, this would otherwise be a tight loop.
                    }
                    Err(e) => {
                        tracing::warn!(target: "rdv-control", "rendezvous control websocket unavailable: {e}");
                        let deterministic = record_control_failure_health(
                            &mut deterministic_refusal,
                            &shared.health,
                            &e,
                        );
                        if deterministic {
                            tracing::error!(target: "rdv-control",
                                "rendezvous control plane is down after {} consecutive identical refusals: {e}",
                                DETERMINISTIC_REFUSAL_THRESHOLD
                            );
                        }
                    }
                }

                let wait = crate::backoff::CONTROL_RECONNECT.delay(backoff);
                backoff = (backoff * 2).min(CONTROL_BACKOFF_CAP);
                tokio::select! {
                    () = sleep(wait) => {}
                    () = shared.shutdown.cancelled() => return,
                }
            }
        };
        tokio::select! {
            () = control => {},
            () = renewal.run(&shared.shutdown) => {},
        }
    }))
}

async fn resume_after_credential_expired(
    renewal: &Renewal,
    path: &Path,
    shutdown: &tokio_util::sync::CancellationToken,
) -> bool {
    let rejected_token = load_credential_off_worker(path)
        .await
        .ok()
        .map(|credential| credential.device_token);
    loop {
        if load_credential_off_worker(path)
            .await
            .ok()
            .is_some_and(|credential| {
                Some(&credential.device_token) != rejected_token.as_ref()
                    && decode_device_token_claims(&credential.device_token).is_ok()
            })
        {
            return true;
        }
        let outcome = tokio::select! {
            () = shutdown.cancelled() => return false,
            outcome = renewal.check(true) => outcome,
        };
        let deadline = match outcome {
            CheckOutcome::Usable => return true,
            CheckOutcome::RetryAt(deadline) => {
                deadline.min(Instant::now() + ACK_OUTBOX_POLL_INTERVAL)
            }
            CheckOutcome::Terminal => {
                // Local expiry is diagnostic, not authorization. A hand-replaced
                // credential still has to authenticate with the service.
                Instant::now() + ACK_OUTBOX_POLL_INTERVAL
            }
        };
        tokio::select! {
            () = shutdown.cancelled() => return false,
            () = sleep_until(deadline) => {},
        }
    }
}

async fn commit_reconnect_resync(
    runtime: &RendezvousRuntime,
    generation: u64,
) -> Result<(), ControlError> {
    runtime
        .mark_org_resync_required(generation)
        .await
        .map_err(|error| {
            tracing::error!(target: "rdv-control", "could not persist org roster resync mark: {error}");
            ControlError::RosterResyncNotDurable
        })
}

async fn send_connect_request<W>(
    ws: &mut W,
    state: &mut SessionState,
    peer: PublicKey,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let seq = state.next_seq()?;
    let seq_number = state.seq;
    let offer_nonce = mint_offer_nonce();
    let request = ClientMessage::ConnectRequest(ConnectRequest {
        seq,
        to: peer.to_hex(),
        offer_nonce: offer_nonce.clone(),
    });
    state.record_connect_request(peer, seq_number, offer_nonce);
    if let Err(error) = send_client_message(ws, &request).await {
        state.clear_requested_seq(seq_number);
        return Err(error);
    }
    Ok(())
}

async fn send_next_connect_retry<W>(
    ws: &mut W,
    local_pubkey: PublicKey,
    state: &mut SessionState,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let Some((peer, due)) = state.pop_connect_retry() else {
        state.retry_not_before = None;
        return Ok(());
    };
    let now = Instant::now();
    if due > now {
        state.enqueue_connect_retry(peer, due, false);
        return Ok(());
    }
    if !lower_pubkey_initiates(local_pubkey, peer)
        || !state.authoritative_peers.contains(&peer)
        || state.requested.contains_key(&peer)
    {
        state.recompute_retry_not_before();
        if !state.connect_retries.is_empty() {
            let pace_floor = state
                .last_retry_sent_at
                .and_then(|sent| sent.checked_add(CONNECT_RETRY_PACE))
                .unwrap_or(now);
            state.retry_not_before = Some(now.max(pace_floor));
        }
        return Ok(());
    }

    if let Err(error) = send_connect_request(ws, state, peer).await {
        let retry_at = Instant::now()
            .checked_add(CONNECT_RETRY_PACE)
            .unwrap_or_else(Instant::now);
        state.enqueue_connect_retry(peer, retry_at, true);
        return Err(error);
    }
    state.last_retry_sent_at = Some(Instant::now());
    state.recompute_retry_not_before();
    Ok(())
}

async fn run_control_session_with_health(
    shared: Arc<Shared>,
    runtime: Arc<RendezvousRuntime>,
    config: &fed_core::profile::RendezvousConfig,
    relay_requests: &mut RelayControlReceiver,
    candidate_updates: &mut watch::Receiver<CandidateSet>,
    healthy_since: &mut Option<Instant>,
) -> Result<(), ControlError> {
    let reconnect_generation = runtime.begin_control_reconnect();
    let credential = load_credential_off_worker(&config.device_token_path)
        .await
        .map_err(ControlError::LocalCredential)?;
    // Dial even when the token's expiry is in the local past: the service
    // judges expiry, and a 401 or 4003 device_token_expired enters renewal.
    let claims = decode_device_token_claims(&credential.device_token)?;
    let local_pubkey = shared.keypair.public();
    if claims.x25519_pubkey_hex != local_pubkey.to_hex() {
        return Err(ControlError::Protocol(
            "device token is bound to a different X25519 public key".to_string(),
        ));
    }

    let mut request = config
        .control_url
        .as_str()
        .into_client_request()
        .map_err(|e| ControlError::Protocol(format!("bad rendezvous URL: {e}")))?;
    request.headers_mut().insert(
        AUTHORIZATION,
        format!("Bearer {}", credential.device_token)
            .parse()
            .map_err(|e| ControlError::Protocol(format!("bad Authorization header: {e}")))?,
    );
    request.headers_mut().insert(
        SEC_WEBSOCKET_PROTOCOL,
        RDV_SUBPROTOCOL
            .parse()
            .map_err(|e| ControlError::Protocol(format!("bad websocket protocol header: {e}")))?,
    );

    let (mut ws, response) = tokio::time::timeout(CONTROL_CONNECT_TIMEOUT, connect_async(request))
        .await
        .map_err(|_| ControlError::Protocol("connect timeout".to_string()))?
        .map_err(control_connect_error)?;
    if !negotiated_rdv_subprotocol(response.headers().get(SEC_WEBSOCKET_PROTOCOL)) {
        return Err(ControlError::Protocol(
            "rendezvous server did not negotiate rdv-v1".to_string(),
        ));
    }

    let challenge = tokio::time::timeout(CONTROL_CHALLENGE_TIMEOUT, async {
        loop {
            let first = ws
                .next()
                .await
                .ok_or_else(|| {
                    ControlError::Protocol("websocket closed before hello challenge".into())
                })?
                .map_err(|e| ControlError::Protocol(format!("websocket read: {e}")))?;
            match first {
                Message::Ping(_) | Message::Pong(_) => continue,
                first => {
                    let bytes = message_bytes(first)?;
                    return match parse_server_message(&bytes).map_err(ControlError::Message)? {
                        ServerMessage::HelloChallenge(challenge) => Ok(ChallengeBody {
                            challenge_id: challenge.challenge_id,
                            nonce: challenge.nonce,
                            server_eph_x25519_pubkey: challenge.server_eph_x25519_pubkey,
                            expires_at_ms: challenge.expires_at_ms,
                        }),
                        other => Err(ControlError::Protocol(format!(
                            "expected hello_challenge, got {other:?}"
                        ))),
                    };
                }
            }
        }
    })
    .await
    .map_err(|_| ControlError::Protocol("hello challenge timeout".to_string()))??;

    run_authenticated_control_session(
        &mut ws,
        &shared,
        &runtime,
        config,
        &credential,
        &claims,
        challenge,
        reconnect_generation,
        relay_requests,
        candidate_updates,
        healthy_since,
    )
    .await
}

/// rdv-wire.md requires the upgrade to select exactly one subprotocol the
/// client offered. This client offers only `rdv-v1`, so any other answer,
/// including a list that merely contains it, is a server speaking something
/// else.
fn negotiated_rdv_subprotocol(
    header: Option<&tokio_tungstenite::tungstenite::http::HeaderValue>,
) -> bool {
    header.is_some_and(|value| value.as_bytes() == RDV_SUBPROTOCOL.as_bytes())
}

struct ControlSocketLiveness {
    last_ping_at: Instant,
    last_pong_at: Instant,
}

impl ControlSocketLiveness {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            last_ping_at: now,
            last_pong_at: now,
        }
    }

    fn record_pong(&mut self) {
        self.last_pong_at = Instant::now();
    }

    // Returns whether this scheduler tick must send a Ping. A Pong only updates
    // `last_pong_at`; it is never awaited, so a swallowed response cannot stall
    // the session loop.
    fn ping_due(&mut self) -> Result<bool, ControlError> {
        let now = Instant::now();
        if self.last_pong_at < self.last_ping_at
            && now.duration_since(self.last_ping_at) >= CONTROL_PONG_STALENESS
        {
            return Err(ControlError::ControlPongStale);
        }
        if now.duration_since(self.last_ping_at) >= CONTROL_PING_INTERVAL {
            self.last_ping_at = now;
            return Ok(true);
        }
        Ok(false)
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_authenticated_control_session<W, E>(
    ws: &mut W,
    shared: &Arc<Shared>,
    runtime: &Arc<RendezvousRuntime>,
    config: &fed_core::profile::RendezvousConfig,
    credential: &RendezvousCredential,
    claims: &DeviceTokenClaims,
    challenge: ChallengeBody,
    reconnect_generation: u64,
    relay_requests: &mut RelayControlReceiver,
    candidate_updates: &mut watch::Receiver<CandidateSet>,
    healthy_since: &mut Option<Instant>,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Stream<Item = Result<Message, E>> + Unpin,
    W::Error: fmt::Display,
    E: fmt::Display,
{
    let result = async {
        let local_pubkey = shared.keypair.public();
        let mut state = SessionState::new();
        let context = HelloPopContext::new(
            &shared.keypair,
            claims.account_id.clone(),
            claims.token_id.clone(),
            claims.token_version.clone(),
            &challenge,
        );
        let proof = prove_hello_context(&shared.keypair, &context).map_err(ControlError::Message)?;
        let hello = ClientMessage::Hello(Hello {
            seq: state.next_seq()?,
            challenge_id: challenge.challenge_id,
            ed25519_sig_hex: proof.ed25519_sig_hex,
            x25519_proof_hex: proof.x25519_proof_hex,
        });
        send_client_message(ws, &hello).await?;
        let initial_candidates = candidate_updates.borrow_and_update().clone();
        let advertised = send_candidate_update(ws, &mut state, &initial_candidates).await?;
        let mut next_candidate_keepalive = Instant::now() + CANDIDATE_KEEPALIVE_INTERVAL;
        // The reconnect-generation guard is installed before handshaking. Its roster
        // resync mark must be durable before the loop accepts freshness or reports Connected.
        commit_reconnect_resync(runtime, reconnect_generation).await?;
        shared.health.set_rendezvous(RendezvousHealth::Connected);
        *healthy_since = Some(Instant::now());
        // The count is what this node SENT, returned by send_candidate_update.
        // `state.local_candidates` is NOT that: it is the service's mirror of us,
        // assigned only from the registry row matching our own key, which arrives
        // later in the message loop. Reading it here printed 0 unconditionally on
        // every connect regardless of what was advertised — a mislabelled read that
        // agreed with a real defect while being unable to observe it.
        tracing::info!(target: "rdv-control", 
            "rendezvous control-WS connected (account {}), advertised {} local candidate(s)",
            claims.account_id,
            advertised
        );

        let mut pending_relay = PendingRelayGrants::new();
        let mut ack_outbox_poll = tokio::time::interval(ACK_OUTBOX_POLL_INTERVAL);
        // Tokio intervals fire once immediately; drop the ACK tick so polling waits
        // for reconnect setup and the first verified snapshot.
        ack_outbox_poll.tick().await;
        let mut heartbeat_tick = tokio::time::interval(CONTROL_PONG_STALENESS);
        heartbeat_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // The first probe is due after the full ping interval, not immediately
        // after authentication.
        heartbeat_tick.tick().await;
        let mut liveness = ControlSocketLiveness::new();
        let mut candidate_retry = tokio::time::interval(Duration::from_secs(1));
        candidate_retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // The advertiser closes its channel only by dying. Reconnecting cannot
        // revive it, and ending the session would also stop tombstones and
        // signaling, so the session keeps running and goes on republishing the
        // last advertisement it received.
        let mut candidate_producer_open = true;
        loop {
            tokio::select! {
                () = shared.shutdown.cancelled() => return Ok(()),
                _ = candidate_retry.tick(), if !state.pending_candidates.is_empty() => {
                    retry_pending_candidates(ws, shared, runtime, &mut state).await?;
                }
                changed = candidate_updates.changed(), if candidate_producer_open => {
                    if changed.is_err() {
                        candidate_producer_open = false;
                        tracing::error!(target: "rdv-control",
                            "local candidate advertiser stopped; keeping the last advertisement until the daemon restarts"
                        );
                        shared
                            .health
                            .set_candidate_publication(CandidatePublicationHealth::CannotEnumerate);
                        continue;
                    }
                    let candidates = candidate_updates.borrow_and_update().clone();
                    let advertised = send_candidate_update(ws, &mut state, &candidates).await?;
                    next_candidate_keepalive = Instant::now() + CANDIDATE_KEEPALIVE_INTERVAL;
                    tracing::info!(target: "rdv-control", 
                        "local address change detected; re-advertised {} candidate(s)",
                        advertised
                    );
                }
                // Re-send the last settled advertisement so a stable address set
                // cannot expire out of discovery while this socket stays up, and
                // sooner when the service asked for a retry after a transient
                // refusal.
                _ = sleep_until(
                    state
                        .candidate_republish_at
                        .map_or(next_candidate_keepalive, |at| at.min(next_candidate_keepalive)),
                ) => {
                    let candidates = candidate_updates.borrow().clone();
                    let advertised = send_candidate_update(ws, &mut state, &candidates).await?;
                    next_candidate_keepalive = Instant::now() + CANDIDATE_KEEPALIVE_INTERVAL;
                    tracing::debug!(target: "rdv-control", 
                        "candidate advertisement keepalive; re-advertised {} candidate(s)",
                        advertised
                    );
                }
                _ = ack_outbox_poll.tick(), if state.server_cursor.expected_next.is_some() => {
                    pending_relay.prune_expired();
                    drain_ack_outbox(ws, shared, &mut state).await?;
                }
                _ = sleep_until(state.earliest_requested_deadline().unwrap_or_else(Instant::now)),
                    if state.earliest_requested_deadline().is_some() => {
                    state.expire_requested_into_retries(local_pubkey);
                }
                _ = sleep_until(state.retry_not_before.unwrap_or_else(Instant::now)),
                    if state.retry_not_before.is_some() && !state.connect_retries.is_empty() => {
                    send_next_connect_retry(ws, local_pubkey, &mut state).await?;
                }
                _ = heartbeat_tick.tick() => {
                    // Read only already-buffered frames, with a fixed budget so
                    // continuous input cannot starve heartbeat adjudication.
                    for _ in 0..32 {
                        let Some(message) = ws.next().now_or_never() else { break; };
                        let context = ControlSessionContext { shared, runtime, config, credential, claims };
                        if !process_control_message(ws, context, &mut state, &mut pending_relay, &mut liveness, message).await? {
                            return Ok(());
                        }
                    }
                    if liveness.ping_due()? {
                        write_control_message(ws, Message::Ping(Vec::new().into())).await?;
                    }
                }
                message = ws.next() => {
                    let context = ControlSessionContext { shared, runtime, config, credential, claims };
                    if !process_control_message(ws, context, &mut state, &mut pending_relay, &mut liveness, message).await? {
                        break;
                    }
                }
                request = relay_requests.recv() => {
                    let Some(request) = request else { return Err(ControlError::Protocol("relay request producer closed".into())); };
                    send_relay_open(ws, &mut state, &mut pending_relay, request).await?;
                }
            }
        }
        Ok(())
    }
    .await;

    // Once the authenticated loop has ended, the socket cannot carry authority
    // updates. Clear Connected before the caller enters reconnect backoff.
    shared.health.set_rendezvous(RendezvousHealth::Unreachable);
    result
}

async fn process_control_message<W, E>(
    ws: &mut W,
    context: ControlSessionContext<'_>,
    state: &mut SessionState,
    pending_relay: &mut PendingRelayGrants,
    liveness: &mut ControlSocketLiveness,
    message: Option<Result<Message, E>>,
) -> Result<bool, ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
    E: fmt::Display,
{
    let Some(message) = message else {
        return Ok(false);
    };
    let message = message.map_err(|e| ControlError::Protocol(format!("websocket read: {e}")))?;
    if let Message::Close(Some(frame)) = &message {
        if frame.code == CloseCode::from(4008) {
            tracing::warn!(target: "rdv-control",
                "rendezvous control closed with 4008; retaining ACK outbox rows and reconnecting with backoff"
            );
            return Err(ControlError::Protocol(
                "rendezvous control closed with 4008".into(),
            ));
        }
        if frame.code == CloseCode::from(4002) {
            // A short superseded session must retain its failure backoff.
            // Log the device-key collision separately from network failures.
            //
            // Logged specifically because the generic text is
            // "websocket closed", which reads as a network fault. The
            // AccountDO evicts on 4002 only when another connection
            // completes hello with THIS device key, so the cause is
            // always a second holder of the key, never the network.
            tracing::warn!(target: "rdv-control",
                "rendezvous evicted this control session (4002 superseded): another \
                 connection authenticated with this device key. Each daemon needs its \
                 own enrolled key -- two sharing one device_key_path will evict each \
                 other indefinitely. Reconnecting with backoff."
            );
        }
    }
    let bytes = match message {
        Message::Ping(_) => return Ok(true),
        Message::Pong(_) => {
            liveness.record_pong();
            return Ok(true);
        }
        message => message_bytes(message)?,
    };
    let server = match parse_server_message(&bytes) {
        Ok(server) => server,
        // The AccountDO answers a text `ping` with a text `pong` at the
        // WebSocket layer, outside its dispatcher, so the reply carries no
        // server_seq and can arrive at any moment, even before the barrier.
        // It is not a control message: it never reaches the cursor.
        Err(_) if is_unsequenced_pong(&bytes) => return Ok(true),
        Err(error) => return Err(ControlError::Message(error)),
    };
    handle_server_message(ws, context, state, pending_relay, server, &bytes).await?;
    Ok(true)
}

/// Whether a data frame is the service's WebSocket-layer `pong`, sent either
/// as the bare text `pong` or as a JSON object of type `pong`.
fn is_unsequenced_pong(bytes: &[u8]) -> bool {
    if bytes.trim_ascii() == b"pong" {
        return true;
    }
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .is_some_and(|value| value.get("type").and_then(Value::as_str) == Some("pong"))
}

struct ControlSessionContext<'a> {
    shared: &'a Arc<Shared>,
    runtime: &'a Arc<RendezvousRuntime>,
    config: &'a fed_core::profile::RendezvousConfig,
    credential: &'a RendezvousCredential,
    claims: &'a DeviceTokenClaims,
}

struct ParsedSignedPayload {
    payload: SignedPayload,
    dropped_registry_rows: Vec<RegistryRow>,
}

fn parse_control_signed_payload(value: Value) -> Result<ParsedSignedPayload, MessageError> {
    parse_signed_payload_value_tolerating_oversized_snapshot_rows(value).map(
        |(payload, dropped_registry_rows)| ParsedSignedPayload {
            payload,
            dropped_registry_rows,
        },
    )
}

struct AuthenticatedSignedPayload {
    payload: SignedPayload,
    dropped_registry_rows: Vec<RegistryRow>,
    is_snapshot: bool,
}

fn authenticate_signed_payload<P>(
    pin: &AccountSigningKeyPin,
    state: &mut SessionState,
    raw: RawSignedEnvelope,
    bytes: &[u8],
    parse_payload: P,
) -> Result<Option<AuthenticatedSignedPayload>, ControlError>
where
    P: FnOnce(Value) -> Result<ParsedSignedPayload, MessageError>,
{
    // Authentication must precede cursor mutation and typed payload parsing.
    verify_signed_payload(pin, &raw.key_id, &raw.payload, &raw.sig_hex)?;
    let server_seq = signed_server_seq(&raw.payload)?;
    let is_snapshot = raw.payload.get("type").and_then(Value::as_str) == Some("registry_snapshot");
    match state.observe_server_frame(server_seq, is_snapshot, bytes) {
        CursorAction::Process => {}
        CursorAction::Drop => return Ok(None),
        CursorAction::Close => return Err(ControlError::SequenceViolation),
    }
    if is_device_joined_without_event_id(&raw.payload) {
        // Backlog replay sends stored payloads verbatim, and rows stored
        // before join_event_id existed lack it. Refusing the frame would close
        // the session, and the reconnect would replay the same row and close
        // again, forever. Without an id the notice can be neither stored nor
        // acknowledged, so this one frame is dropped; its sequence slot is
        // consumed, so the frames after it are processed normally.
        warn_device_joined_without_event_id(&raw.payload);
        return Ok(None);
    }
    let ParsedSignedPayload {
        payload,
        dropped_registry_rows,
    } = parse_payload(raw.payload).map_err(ControlError::SignedPayloadParse)?;
    Ok(Some(AuthenticatedSignedPayload {
        payload,
        dropped_registry_rows,
        is_snapshot,
    }))
}

fn is_device_joined_without_event_id(payload: &Value) -> bool {
    payload.get("type").and_then(Value::as_str) == Some("device_joined")
        && payload
            .get("join_event_id")
            .and_then(Value::as_str)
            .is_none()
}

/// Devices already warned about, so a notice replayed on every reconnect
/// logs once per device for the life of the process. Bounded because the
/// key comes from the frame; past the bound the warning is no longer logged.
static WARNED_JOINS_WITHOUT_EVENT_ID: LazyLock<std::sync::Mutex<HashSet<String>>> =
    LazyLock::new(|| std::sync::Mutex::new(HashSet::new()));
const WARNED_JOINS_WITHOUT_EVENT_ID_LIMIT: usize = 1024;

fn warn_device_joined_without_event_id(payload: &Value) {
    let device = payload.get("device");
    let field = |name: &str| {
        device
            .and_then(|device| device.get(name))
            .and_then(Value::as_str)
            .unwrap_or("<missing>")
            .to_string()
    };
    let pubkey = field("x25519_pubkey_hex");
    let first = {
        let mut warned = WARNED_JOINS_WITHOUT_EVENT_ID
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        warned.len() < WARNED_JOINS_WITHOUT_EVENT_ID_LIMIT && warned.insert(pubkey.clone())
    };
    if first {
        tracing::warn!(target: "rdv-control",
            "dropping device_joined for device '{}' ({pubkey}) without join_event_id: it cannot be stored or acknowledged",
            field("name")
        );
    }
}

fn log_dropped_registry_rows(rows: &[RegistryRow], local_pubkey: PublicKey) {
    for row in rows {
        tracing::warn!(target: "rdv-control",
            "dropped registry row for device '{}' ({}): candidate list exceeds protocol caps",
            row.name,
            row.x25519_pubkey_hex
        );
        if row.x25519_pubkey_hex == local_pubkey.to_hex() {
            tracing::warn!(target: "rdv-control",
                "dropped our own registry row for device '{}': rendezvous is holding more candidates than this daemon published",
                row.name
            );
        }
    }
}

async fn handle_server_message<W>(
    ws: &mut W,
    context: ControlSessionContext<'_>,
    state: &mut SessionState,
    pending_relay: &mut PendingRelayGrants,
    server: ServerMessage,
    bytes: &[u8],
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    match server {
        ServerMessage::Signed(raw) => {
            let Some(authenticated) = authenticate_signed_payload(
                &context.credential.account_signing_key,
                state,
                raw,
                bytes,
                parse_control_signed_payload,
            )?
            else {
                return Ok(());
            };
            let AuthenticatedSignedPayload {
                payload,
                dropped_registry_rows,
                is_snapshot,
            } = authenticated;
            log_dropped_registry_rows(&dropped_registry_rows, context.shared.keypair.public());
            state.dropped_snapshot_peers = dropped_registry_rows
                .iter()
                .filter_map(|row| PublicKey::from_hex(&row.x25519_pubkey_hex).ok())
                .collect();
            // The credential and claims are fixed for the whole session, so the
            // binding is hashed once, on the first authenticated frame.
            if state.qr_binding.is_none() {
                state.qr_binding = Some(qr_binding_for_account(
                    context.credential,
                    &context.claims.account_id,
                ));
            }
            let local_pubkey = context.shared.keypair.public();
            let self_row_capabilities = match &payload {
                SignedPayload::RegistrySnapshot(snapshot) => {
                    registry_self_row_capabilities(&snapshot.devices, local_pubkey)
                }
                _ => None,
            };
            handle_signed_payload(ws, context.shared, context.runtime, state, payload).await?;
            if let Some(capabilities) = self_row_capabilities {
                // Callosum stores no copy of its own registry row, so this one
                // line per connection is the operator's only view of what the
                // rendezvous currently lists for this device.
                tracing::info!(target: "rdv-control",
                    "rendezvous lists this device's capabilities: {capabilities:?}"
                );
                maybe_announce_capabilities(
                    state,
                    &capabilities,
                    &context.config.control_url,
                    &context.credential.device_token,
                    &context.shared.shutdown,
                );
            }
            if is_snapshot {
                drain_ack_outbox(ws, context.shared, state).await?;
            }
        }
        ServerMessage::Refusal(refusal) => {
            match state.observe_server_frame(
                Some(decimal_u64(
                    "refusal server_seq",
                    refusal.server_seq.as_str(),
                )?),
                false,
                bytes,
            ) {
                CursorAction::Process => {}
                CursorAction::Drop => return Ok(()),
                CursorAction::Close => return Err(ControlError::SequenceViolation),
            }
            if pending_relay.refusal(&refusal) {
                // Relay-open refusals retain their existing one-shot completion path.
            } else if refusal.of_type == "connect_request" {
                let of_seq = match decimal_u64("refusal of_seq", refusal.of_seq.as_str()) {
                    Ok(of_seq) => of_seq,
                    Err(error) => {
                        tracing::warn!(target: "rdv-control",
                            "rendezvous returned an invalid connect_request refusal sequence: {error}"
                        );
                        return Ok(());
                    }
                };
                let Some(peer) = state.clear_requested_seq(of_seq) else {
                    tracing::debug!(target: "rdv-control", "ignoring stale connect_request refusal for cleared seq {of_seq}");
                    return Ok(());
                };
                if refusal.code == "rate_limited" {
                    let retry_after = refusal
                        .retry_after_ms
                        .as_ref()
                        .and_then(|value| value.parse_u64().ok())
                        .map(Duration::from_millis)
                        .unwrap_or(CONNECT_RETRY_PACE)
                        .max(CONNECT_RETRY_PACE);
                    let now = Instant::now();
                    let due = now
                        .checked_add(retry_after)
                        .or_else(|| now.checked_add(CONNECT_RETRY_PACE))
                        .unwrap_or(now);
                    state.enqueue_connect_retry(peer, due, false);
                } else {
                    tracing::warn!(target: "rdv-control",
                        "rendezvous refused connect_request seq {} with {}: {}",
                        refusal.of_seq.as_str(),
                        refusal.code,
                        refusal.message
                    );
                }
            } else if refusal.of_type == "candidate_update" {
                if !candidate_update_refusal_is_transient(&refusal.code) {
                    // The rendezvous refuses a candidate_update only with
                    // `bad_request` (rdv-wire.md section 8.1): the same
                    // advertisement would be refused again, so the session
                    // restarts, and repeated refusals mark the rendezvous
                    // health state `refused`.
                    return Err(ControlError::CandidateUpdateRefused(format!(
                        "{}: {}",
                        refusal.code, refusal.message
                    )));
                }
                let retry_after = refusal
                    .retry_after_ms
                    .as_ref()
                    .and_then(|value| value.parse_u64().ok())
                    .map(Duration::from_millis)
                    .unwrap_or(CANDIDATE_UPDATE_RETRY_DEFAULT)
                    .max(CANDIDATE_UPDATE_RETRY_FLOOR);
                tracing::warn!(target: "rdv-control",
                    "rendezvous refused candidate_update seq {} with {}: {}; resending in {:?}",
                    refusal.of_seq.as_str(),
                    refusal.code,
                    refusal.message,
                    retry_after
                );
                let now = Instant::now();
                state.candidate_republish_at = Some(now.checked_add(retry_after).unwrap_or(now));
            } else {
                tracing::warn!(target: "rdv-control",
                    "rendezvous refused {} seq {} with {}: {}",
                    refusal.of_type,
                    refusal.of_seq.as_str(),
                    refusal.code,
                    refusal.message
                );
            }
        }
        ServerMessage::RelayGrant(grant) => {
            match state.observe_server_frame(
                Some(decimal_u64(
                    "relay_grant server_seq",
                    grant.server_seq.as_str(),
                )?),
                false,
                bytes,
            ) {
                CursorAction::Process => {}
                CursorAction::Drop => return Ok(()),
                CursorAction::Close => return Err(ControlError::SequenceViolation),
            }
            let of_seq = grant.of_seq.clone();
            let ticket = RelayGrantTicket::received_now(
                context.claims.account_id.clone(),
                context.config.relay_base_url.clone(),
                context.config.allow_insecure_relay,
                grant,
            );
            let store = Arc::clone(&context.shared.store);
            let unsolicited =
                route_relay_grant(pending_relay, ticket, of_seq.as_deref(), move |ticket| {
                    crate::runtime::capture_relay_attempt_receipt(&store, ticket);
                })
                .await?;
            if let Some(ticket) = unsolicited {
                context.runtime.apply_relay_grant(ticket).await;
            }
        }
        ServerMessage::RelayChallenge(_) | ServerMessage::RelayReady(_) => {
            return Err(ControlError::Protocol(
                "relay messages are only valid on the relay data websocket".to_string(),
            ));
        }
        ServerMessage::HelloChallenge(_) => {
            return Err(ControlError::Protocol(
                "unexpected hello_challenge after hello".to_string(),
            ));
        }
    }
    Ok(())
}

/// The rendezvous refuses a candidate_update only with `bad_request`, which a
/// resend cannot fix. `rate_limited` and `internal` would pass with time, so
/// they keep the session and resend instead of reconnecting.
fn candidate_update_refusal_is_transient(code: &str) -> bool {
    matches!(code, "rate_limited" | "internal")
}

/// rdv-wire §4: `seq` and `server_seq` never exceed 2^53 − 1.
const MAX_RENDEZVOUS_SEQ: u64 = 9_007_199_254_740_991;

/// Parses a decimal sequence number, naming `field` in the error so a bad
/// value is reported against the field that carried it.
fn decimal_u64(field: &str, value: &str) -> Result<u64, ControlError> {
    let parsed = value.parse::<u64>().map_err(|e| {
        ControlError::Protocol(format!("invalid rendezvous {field} '{value}': {e}"))
    })?;
    if parsed > MAX_RENDEZVOUS_SEQ {
        return Err(ControlError::Protocol(format!(
            "invalid rendezvous {field} '{value}': above 2^53 - 1"
        )));
    }
    Ok(parsed)
}

#[cfg(test)]
mod seq_bound_tests {
    use super::*;

    #[test]
    fn sequence_numbers_stop_at_two_to_the_53_minus_one() {
        assert_eq!(
            decimal_u64("server_seq", "9007199254740991").unwrap(),
            MAX_RENDEZVOUS_SEQ
        );
        assert!(matches!(
            decimal_u64("server_seq", "9007199254740992"),
            Err(ControlError::Protocol(message)) if message.contains("above 2^53 - 1")
        ));
    }
}

fn signed_server_seq(payload: &Value) -> Result<Option<u64>, ControlError> {
    payload
        .get("server_seq")
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| ControlError::Protocol("signed server_seq is not a string".into()))
                .and_then(|value| decimal_u64("signed server_seq", value))
        })
        .transpose()
}

async fn send_relay_open<W>(
    ws: &mut W,
    state: &mut SessionState,
    pending_relay: &mut PendingRelayGrants,
    request: RelayOpenRequest,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    if request.response.is_closed() {
        return Ok(());
    }
    if pending_relay.contains_live_peer(request.peer) {
        let _ = request
            .response
            .send(Err(RelayControlError::DuplicatePending));
        return Ok(());
    }
    let seq = state.next_seq()?;
    let message = ClientMessage::RelayOpen(RelayOpen {
        seq: seq.clone(),
        to: request.peer.to_hex(),
        nonce: mint_offer_nonce(),
    });
    send_client_message(ws, &message).await?;
    let _ = pending_relay.insert(seq, request);
    Ok(())
}

async fn blocking_control_unit<T, F>(operation: F) -> Result<T, ControlError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    // Await each operation before the continuing handler processes its next
    // message. Cancellation can detach a started worker, so any store write and
    // publication that must be atomic belong together inside the closure.
    crate::blocking::run_blocking("rendezvous control store", operation)
        .await
        .map_err(|error| ControlError::Protocol(format!("blocking control work failed: {error}")))
}

async fn handle_join_receipt(
    shared: &Arc<Shared>,
    receipt: &DeviceJoinedReceipt,
) -> Result<(), ControlError> {
    handle_join_receipt_with(shared, receipt, || {}).await
}

async fn handle_join_receipt_with<F>(
    shared: &Arc<Shared>,
    receipt: &DeviceJoinedReceipt,
    before_store: F,
) -> Result<(), ControlError>
where
    F: FnOnce() + Send + 'static,
{
    let store = Arc::clone(&shared.store);
    let join_event_id = receipt.join_event_id.clone();
    blocking_control_unit(move || {
        before_store();
        store.rdv_mark_join_receipt(&join_event_id, unix_now_ms())
    })
    .await?
    .map_err(|e| ControlError::Protocol(format!("persist device_joined receipt: {e}")))?;
    Ok(())
}

async fn drain_ack_outbox<W>(
    ws: &mut W,
    shared: &Arc<Shared>,
    state: &mut SessionState,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let store = Arc::clone(&shared.store);
    let rows = blocking_control_unit(move || store.rdv_ack_outbox())
        .await?
        .map_err(|e| ControlError::Protocol(format!("read rendezvous ack outbox: {e}")))?;
    for row in rows {
        let ack = ClientMessage::DeviceJoinedAck(DeviceJoinedAck {
            seq: state.next_seq()?,
            join_event_id: row.join_event_id,
        });
        send_client_message(ws, &ack).await?;
    }
    Ok(())
}

async fn write_control_message<W>(ws: &mut W, message: Message) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    tokio::time::timeout(CONTROL_WRITE_TIMEOUT, ws.send(message))
        .await
        .map_err(|_| ControlError::ControlWriteTimeout)?
        .map_err(|e| ControlError::Protocol(format!("websocket write: {e}")))
}

async fn candidate_exchange_allowed(
    shared: &Shared,
    runtime: &RendezvousRuntime,
    peer: PublicKey,
) -> bool {
    runtime.refresh_roster_entry_from_store(peer).await;
    runtime.effective_verified(peer) == Some(true) || pairing_window_open(shared, peer).await
}

/// One retry pass over candidate handoffs still waiting for a full peer control
/// channel. A peer whose channel is still full is skipped without touching the
/// store. Otherwise authority (the roster row and, for an unverified peer, the
/// pairing window) is re-read immediately before a non-blocking send, so a
/// window that closed or a trust downgrade made since the offer still drops the
/// candidates. A send that finds the channel full again leaves them pending.
async fn retry_pending_candidates<W>(
    ws: &mut W,
    shared: &Shared,
    runtime: &RendezvousRuntime,
    state: &mut SessionState,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let peers = state.pending_candidates.keys().copied().collect::<Vec<_>>();
    for peer in peers {
        if !runtime.live_candidates_send_ready(peer) {
            continue;
        }
        if !candidate_exchange_allowed(shared, runtime, peer).await {
            state.drop_connect_peer(peer);
            continue;
        }
        flush_pending_candidates(ws, runtime, state, peer).await?;
    }
    Ok(())
}

async fn pairing_window_open(shared: &Shared, peer: PublicKey) -> bool {
    let store = Arc::clone(&shared.store);
    match blocking_control_unit(move || {
        store.rdv_pairing_window_open(&peer.to_hex(), unix_now_ms())
    })
    .await
    {
        Ok(Ok(open)) => open,
        error => {
            tracing::warn!(target: "rdv-control", "pairing-window lookup failed for peer {}: {error:?}", peer.fingerprint());
            false
        }
    }
}

fn queue_pending_candidates(
    state: &mut SessionState,
    peer: PublicKey,
    candidates: Vec<Candidate>,
    offer_nonce: Option<String>,
) -> Result<(), ControlError> {
    if !state.pending_candidates.contains_key(&peer)
        && state.pending_candidates.len() >= MAX_CONNECT_RETRY_PEERS
    {
        return Err(ControlError::Protocol(
            "pending candidate handoffs reached the roster bound; reconnecting".into(),
        ));
    }
    // Only the latest set matters. Keep it in this session until handoff succeeds;
    // never acknowledge an offer just because it was saved here.
    state.pending_candidates.insert(
        peer,
        PendingCandidates {
            candidates,
            offer_nonce,
        },
    );
    Ok(())
}

async fn flush_pending_candidates<W>(
    ws: &mut W,
    runtime: &RendezvousRuntime,
    state: &mut SessionState,
    peer: PublicKey,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let Some(pending) = state.pending_candidates.get(&peer) else {
        return Ok(());
    };
    // While a `candidate_update` is in flight, the mirror still holds the
    // pre-update row, but the cloud has already re-stamped every entry of the
    // new row (generation and expiry), so no pre-update entry is byte-equal
    // to the current row anymore. An accept must stay queued until the echo
    // arrives as an own-row delta; the sequenced stream delivers it after the
    // cloud applied the update. Past the echo bound a lost echo must not stall
    // accepts, so the queued accept proceeds from the mirror if the echo is
    // lost. Handoffs without an offer nonce
    // carry only the peer's candidates and are never queued here.
    if pending.offer_nonce.is_some() {
        if let Some(sent_at) = state.self_row_in_flight_since {
            if Instant::now().saturating_duration_since(sent_at) >= SELF_ROW_ECHO_TIMEOUT {
                state.self_row_in_flight_since = None;
                tracing::debug!(target: "rdv-control",
                    "self row echo bound fired; answering queued offer from the current mirror"
                );
            } else {
                return Ok(());
            }
        }
    }
    // Poll the real bounded channel once. Dropping a pending Tokio send is
    // cancellation-safe, and the retained set is retried after authority checks.
    if runtime
        .apply_live_candidates(peer, pending.candidates.clone())
        .now_or_never()
        .is_none()
    {
        return Ok(());
    }
    let pending = state
        .pending_candidates
        .remove(&peer)
        .expect("handoff still pending");
    if let Some(offer_nonce) = pending.offer_nonce {
        // The mirror (`state.local_candidates`) is populated ONLY by our own
        // row in `apply_registry_row`. While no update is in flight it is the
        // cloud's current row; while one is in flight the offer stayed queued
        // above until the echo replaced it, so it is the echoed row here.
        let accept = ClientMessage::ConnectAccept(ConnectAccept {
            seq: state.next_seq()?,
            offer_nonce,
            candidates: state.local_candidates.clone(),
        });
        send_client_message(ws, &accept).await?;
    } else {
        state.clear_connect_state(peer);
    }
    Ok(())
}

fn needs_computer_capabilities_update(capabilities: &[String]) -> bool {
    [FED_SERVE_CAPABILITY, DEVICE_APPROVAL_CAPABILITY]
        .iter()
        .any(|required| !capabilities.iter().any(|capability| capability == required))
}

fn registry_self_row_capabilities(
    rows: &[RegistryRow],
    local_pubkey: PublicKey,
) -> Option<Vec<String>> {
    rows.iter().find_map(|row| {
        (PublicKey::from_hex(&row.x25519_pubkey_hex).ok() == Some(local_pubkey))
            .then(|| row.capabilities.clone())
    })
}

fn capabilities_update_url(control_url: &str) -> Result<reqwest::Url, String> {
    let mut url = reqwest::Url::parse(control_url).map_err(|error| error.to_string())?;
    let scheme = match url.scheme() {
        "wss" | "https" => "https",
        "ws" | "http" => "http",
        other => return Err(format!("unsupported control URL scheme {other}")),
    };
    url.set_scheme(scheme)
        .map_err(|_| "could not set HTTP scheme".to_string())?;
    url.set_path("/v1/device/capabilities");
    url.set_query(None);
    url.set_fragment(None);
    Ok(url)
}

fn maybe_announce_capabilities(
    state: &mut SessionState,
    current: &[String],
    control_url: &str,
    device_token: &str,
    shutdown: &tokio_util::sync::CancellationToken,
) -> Option<tokio::task::JoinHandle<()>> {
    if state.capability_update_checked {
        return None;
    }
    state.capability_update_checked = true;
    if !needs_computer_capabilities_update(current) {
        return None;
    }

    let mut capabilities = current.to_vec();
    capabilities.push(FED_SERVE_CAPABILITY.to_string());
    capabilities.push(DEVICE_APPROVAL_CAPABILITY.to_string());
    capabilities.sort_unstable();
    capabilities.dedup();
    if capabilities.len() > 8 {
        tracing::warn!(target: "rdv-control",
            "cannot add computer capabilities to rendezvous: the sorted union exceeds eight tokens"
        );
        return None;
    }
    let url = match capabilities_update_url(control_url) {
        Ok(url) => url,
        Err(error) => {
            tracing::warn!(target: "rdv-control", "could not build capabilities update URL: {error}");
            return None;
        }
    };
    let device_token = device_token.to_string();
    let shutdown = shutdown.clone();

    // This detached request is deliberately bounded so an HTTP refusal or a
    // stalled endpoint cannot interrupt the authenticated control websocket.
    // It also stops at daemon shutdown rather than outliving it. A `ws://`
    // control URL maps to plain `http://` here, which carries the bearer token
    // in clear; profile validation allows `ws://` only for a loopback host.
    Some(tokio::spawn(async move {
        let client = match reqwest::Client::builder()
            .timeout(CAPABILITIES_UPDATE_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
        {
            Ok(client) => client,
            Err(error) => {
                tracing::warn!(target: "rdv-control", "could not build capabilities update client: {error}");
                return;
            }
        };
        let request = client
            .put(url)
            .bearer_auth(device_token)
            .json(&serde_json::json!({"capabilities": capabilities}))
            .send();
        let response = tokio::select! {
            () = shutdown.cancelled() => {
                tracing::debug!(target: "rdv-control", "rendezvous capabilities update abandoned at shutdown");
                return;
            }
            response = tokio::time::timeout(CAPABILITIES_UPDATE_TIMEOUT, request) => response,
        };
        let response = match response {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                tracing::warn!(target: "rdv-control", "rendezvous capabilities update failed: {error}");
                return;
            }
            Err(_) => {
                tracing::warn!(target: "rdv-control", "rendezvous capabilities update timed out");
                return;
            }
        };
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            tracing::info!(target: "rdv-control",
                "rendezvous does not support capability updates yet (404); will retry on the next control connection"
            );
        } else if !status.is_success() {
            tracing::warn!(target: "rdv-control",
                "rendezvous refused capabilities update with HTTP {status}; will retry on the next control connection"
            );
        } else {
            tracing::info!(target: "rdv-control",
                "rendezvous accepted capabilities update: {capabilities:?}"
            );
        }
    }))
}

async fn handle_signed_payload<W>(
    ws: &mut W,
    shared: &Arc<Shared>,
    runtime: &Arc<RendezvousRuntime>,
    state: &mut SessionState,
    payload: SignedPayload,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    match payload {
        notice @ (SignedPayload::DeviceApprovalPending(_)
        | SignedPayload::DeviceApprovalResolved(_)
        | SignedPayload::DeviceRemovalPending(_)
        | SignedPayload::DeviceRemovalResolved(_)
        | SignedPayload::DeviceMergePending(_)
        | SignedPayload::DeviceMergeResolved(_)) => {
            device_notices::handle(ws, shared, state, notice).await?;
        }
        SignedPayload::RegistrySnapshot(snapshot) => {
            let store = Arc::clone(&shared.store);
            blocking_control_unit(move || store.rdv_prune_device_notice_marks(unix_now_ms()))
                .await?
                .map_err(|e| ControlError::Protocol(format!("prune device notice marks: {e}")))?;
            let server_seq =
                decimal_u64("registry_snapshot server_seq", snapshot.server_seq.as_str())?;
            let dropped = std::mem::take(&mut state.dropped_snapshot_peers);
            if !runtime
                .apply_registry_snapshot_retaining(
                    &snapshot.devices,
                    server_seq,
                    state.qr_binding.clone(),
                    &dropped,
                )
                .await
            {
                return Err(ControlError::RegistrySnapshotNotDurable);
            }
            let authoritative_peers = snapshot
                .devices
                .iter()
                .filter_map(|row| PublicKey::from_hex(&row.x25519_pubkey_hex).ok())
                .filter(|peer| *peer != shared.keypair.public())
                .collect::<HashSet<_>>();
            state.replace_authoritative_peers(authoritative_peers);
            state.saw_self_row = false;
            let row_count = snapshot.devices.len();
            for row in snapshot.devices {
                apply_registry_row(
                    ws,
                    shared,
                    runtime,
                    state,
                    row,
                    RegistryRowPersistence::SnapshotCommitted,
                    server_seq,
                )
                .await?;
            }
            if !state.saw_self_row {
                // The barrier snapshot is authoritative and carries every live
                // device, so this device's absence from it means the service is
                // not holding a row for us at all. Nothing downstream fails:
                // `local_candidates` simply stays empty and every ConnectAccept
                // offers the peer no address, which presents to the far end as a
                // peer that cannot be dialled rather than as an error here.
                tracing::warn!(target: "rdv-control",
                    "registry snapshot carried {row_count} row(s) and none was this device; \
                     the rendezvous service is holding no row for us, so peers will be \
                     offered no address to dial"
                );
            }
        }
        SignedPayload::RegistryDelta(delta) => {
            let server_seq = decimal_u64("registry_delta server_seq", delta.server_seq.as_str())?;
            let removed = matches!(delta.change, fed_core::rdv::RegistryChange::Removed);
            let peer = PublicKey::from_hex(&delta.device.x25519_pubkey_hex).map_err(|error| {
                ControlError::Protocol(format!("registry row has invalid public key: {error}"))
            })?;
            if peer != shared.keypair.public() {
                state.set_authoritative_peer(
                    peer,
                    !matches!(delta.change, fed_core::rdv::RegistryChange::Removed),
                );
                if matches!(
                    delta.change,
                    fed_core::rdv::RegistryChange::Added
                        | fed_core::rdv::RegistryChange::Updated
                        | fed_core::rdv::RegistryChange::Online
                ) {
                    // The peer is back or changed, so a request it ignored
                    // earlier may now be answered: ask again without waiting.
                    state.forget_unanswered_requests(peer);
                }
            }
            if removed {
                let store = Arc::clone(&shared.store);
                runtime
                    .run_peer_publication(peer, "registry withdrawal", move || {
                        store.rdv_withdraw_registry_peer(peer)
                    })
                    .await
                    .map_err(|error| {
                        ControlError::Protocol(format!("registry withdrawal task failed: {error}"))
                    })?
                    .map_err(|_| ControlError::RegistryDeltaNotDurable)?;
            }
            apply_registry_row(
                ws,
                shared,
                runtime,
                state,
                delta.device,
                if removed {
                    RegistryRowPersistence::SnapshotCommitted
                } else {
                    RegistryRowPersistence::PerRow
                },
                server_seq,
            )
            .await?;
        }
        SignedPayload::ConnectOffer(offer) => {
            let pubkey = PublicKey::from_hex(&offer.from).map_err(|e| {
                ControlError::Protocol(format!("connect_offer.from is not a public key: {e}"))
            })?;
            runtime.refresh_roster_entry_from_store(pubkey).await;
            let verified = runtime.effective_verified(pubkey) == Some(true);
            let window_open = verified || pairing_window_open(shared, pubkey).await;
            if !window_open {
                // An unverified peer may exchange candidates only during its
                // durable pairing window. A closed window drops the offer before
                // candidate state or wire output can change.
                shared.health.observe_unverified_offer_drop();
                return Ok(());
            }
            queue_pending_candidates(state, pubkey, offer.candidates, Some(offer.offer_nonce))?;
            flush_pending_candidates(ws, runtime, state, pubkey).await?;
        }
        SignedPayload::ConnectAccepted(accepted) => {
            let pubkey = PublicKey::from_hex(&accepted.from).map_err(|e| {
                ControlError::Protocol(format!("connect_accepted.from is not a public key: {e}"))
            })?;
            let answers_outstanding_request = state
                .requested
                .get(&pubkey)
                .is_some_and(|requested| requested.offer_nonce == accepted.offer_nonce);
            if !answers_outstanding_request {
                // An accept answers one connect_request by its offer nonce. One
                // for a request this session no longer holds (superseded,
                // expired, or from an earlier session) carries an older
                // candidate set than the peer's current one, so it is dropped.
                tracing::debug!(target: "rdv-control",
                    "dropping connect_accepted from {} that answers no outstanding connect_request",
                    pubkey.fingerprint()
                );
                return Ok(());
            }
            let allowed = candidate_exchange_allowed(shared, runtime, pubkey).await;
            if !allowed {
                // Pairing approval can expire while a connect_request is in
                // flight. Drop the accepted candidates and clear this peer's
                // outstanding request and queued connect_request retries.
                state.drop_connect_peer(pubkey);
                return Ok(());
            }
            state.forget_unanswered_requests(pubkey);
            queue_pending_candidates(state, pubkey, accepted.candidates, None)?;
            flush_pending_candidates(ws, runtime, state, pubkey).await?;
        }
        SignedPayload::DeviceJoined(joined) => {
            let pubkey = PublicKey::from_hex(&joined.device.x25519_pubkey_hex).map_err(|e| {
                ControlError::Protocol(format!("device_joined has invalid public key: {e}"))
            })?;
            let store = Arc::clone(&shared.store);
            blocking_control_unit(move || {
                store.rdv_insert_join_notice(
                    &joined.join_event_id,
                    pubkey,
                    &joined.device.name,
                    &joined.device.platform,
                    joined.issued_at_ms.as_str(),
                )
            })
            .await?
            .map_err(|e| ControlError::Protocol(format!("persist device_joined: {e}")))?;
        }
        SignedPayload::DeviceJoinedReceipt(receipt) => {
            handle_join_receipt(shared, &receipt).await?;
        }
        SignedPayload::Tombstone(tombstone) => {
            let record = LocalTombstoneRecord {
                x25519_pubkey_hex: tombstone.x25519_pubkey_hex.clone(),
                enrollment_id: tombstone.enrollment_id,
                generation: tombstone.generation.clone(),
                supersession_generation: tombstone.supersession_generation.clone(),
                issued_at_ms: tombstone.issued_at_ms,
            };
            // A tombstone the store refused permanently (a different record
            // already stored for this key and generation, or a malformed one)
            // is still acknowledged: its refusal stays in force, and an
            // unacknowledged record would be redelivered and refused again on
            // every reconnect, wedging the control session. Only a storage
            // failure that a retry may fix withholds the acknowledgement.
            if !runtime.apply_tombstone(&record).await {
                return Err(ControlError::TombstoneNotDurable);
            }
            if let Ok(peer) = PublicKey::from_hex(&tombstone.x25519_pubkey_hex) {
                state.set_authoritative_peer(peer, false);
            }
            let ack = ClientMessage::TombstoneAck(TombstoneAck {
                seq: state.next_seq()?,
                x25519_pubkey_hex: tombstone.x25519_pubkey_hex,
                generation: tombstone.generation,
            });
            send_client_message(ws, &ack).await?;
        }
        SignedPayload::ResyncRequired(_) => {
            // `resync_required` carries server_seq, and the cursor refuses any
            // such frame before the session's barrier snapshot, so that snapshot
            // has already been applied here. It is the resync the service asks
            // for (rdv-wire.md section 4): peers absent from it were withdrawn
            // when it was applied. Reconnecting would only fetch the same
            // snapshot again.
            tracing::info!(target: "rdv-control",
                "rendezvous sent resync_required; the barrier snapshot already applied in this session is the resync"
            );
        }
        SignedPayload::EpochPush(push) => {
            let claims = parse_epoch_push_jws(&push.jws).map_err(|error| {
                ControlError::Protocol(format!("epoch push payload refused: {error}"))
            })?;
            let disposition = runtime
                .apply_epoch_push(shared.keypair.public(), claims)
                .await;
            match disposition {
                crate::runtime::EpochPushDisposition::Applied
                | crate::runtime::EpochPushDisposition::Idempotent => {}
                crate::runtime::EpochPushDisposition::Refused => {
                    tracing::error!(target: "rdv-control", "epoch push refused; no new authority was admitted");
                }
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum RegistryRowPersistence {
    PerRow,
    SnapshotCommitted,
}

async fn apply_registry_row<W>(
    ws: &mut W,
    shared: &Arc<Shared>,
    runtime: &Arc<RendezvousRuntime>,
    state: &mut SessionState,
    row: RegistryRow,
    persistence: RegistryRowPersistence,
    authoritative_server_seq: u64,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let pubkey = PublicKey::from_hex(&row.x25519_pubkey_hex)
        .map_err(|e| ControlError::Protocol(format!("registry row has invalid public key: {e}")))?;
    if pubkey == shared.keypair.public() {
        if matches!(persistence, RegistryRowPersistence::PerRow) {
            runtime
                .apply_registry_row_bound(&row, authoritative_server_seq, state.qr_binding.clone())
                .await
                .map_err(|error| {
                    tracing::warn!(target: "rdv-control", "could not persist this computer's registry name: {error}");
                    ControlError::RegistryDeltaNotDurable
                })?;
        }
        // Load-bearing beyond bookkeeping: this is the ONLY writer of
        // `local_candidates`, and a ConnectAccept advertises that field to the
        // peer. If the registry snapshot ever stopped carrying this device's own
        // row, the field would stay empty for the whole session and every accept
        // would offer the peer no address to dial — with nothing here failing.
        //
        // This log is the ONLY view anyone has of what the rendezvous service
        // STORED for this device, as distinct from what this device SENT. The
        // two are logged separately and deliberately: the send count comes from
        // `send_candidate_update`, this comes back from the service, and a
        // discrepancy between them is invisible without both. During a relay
        // outage the send count was the only number available, and it could not
        // distinguish "we published nothing" from "we published and the service
        // kept nothing" — the two failures with completely different owners.
        let kinds = row
            .candidates
            .iter()
            .map(|candidate| match candidate.kind {
                CandidateKind::Lan => "lan",
                CandidateKind::Public => "public",
                CandidateKind::Relay => "relay",
            })
            .collect::<Vec<_>>()
            .join(",");
        tracing::info!(target: "rdv-control",
            "rendezvous mirror of this device: {} candidate(s) [{}]",
            row.candidates.len(),
            if kinds.is_empty() { "none" } else { &kinds }
        );
        state.local_candidates = row.candidates;
        state.saw_self_row = true;
        // The sequenced echo of the in-flight update. Any content clears the
        // marker: the new mirror holds fresh stamps, so queued accepts can go
        // out from it. Snapshots never clear it; at startup the snapshot still
        // carries the pre-update row, and only the later delta is the echo.
        if matches!(persistence, RegistryRowPersistence::PerRow)
            && state.self_row_in_flight_since.take().is_some()
        {
            retry_pending_candidates(ws, shared, runtime, state).await?;
        }
        return Ok(());
    }
    // Name the peer, not only its fingerprint. The fingerprint is a hash of the
    // public key, so it matches NOTHING an operator can grep for: the profile
    // lists peers by name and by `public_key_hex`, and neither is a substring of
    // it. During a relay outage I read this line, compared its fingerprint
    // against the profile's key prefixes, and reported the peer as unrecognised
    // — it was the phone. That cost another seat a build. A diagnostic that
    // prints an identifier absent from every configuration file invites exactly
    // that comparison.
    let peer_name = shared
        .profile
        .peers
        .iter()
        .find(|peer| peer.public_key == pubkey)
        .map(|peer| peer.name.as_str())
        .unwrap_or("unconfigured");
    // A registry row with no candidates has two very different causes, and the
    // row alone does not separate them: a peer that is merely quiet, or a peer
    // that LEFT THIS ACCOUNT and whose row is a permanent phantom. Device
    // identity is a keypair while the registry is partitioned by account, so a
    // device can enroll elsewhere and its row here survives forever — nothing
    // prunes it, because "left" is not an event this account can observe.
    //
    // `last_seen_ms` separates the two without any cross-account view. The
    // service expires candidates after CANDIDATE_TTL_MS (24h), so a row whose
    // device has not been seen for longer than that is GUARANTEED candidate-less
    // whatever the device is doing: it carries no information about
    // reachability, only about absence. Below that age, empty means quiet.
    //
    // THIRD CASE, and the reason this warns rather than errors: a DIAL-ONLY
    // client never publishes candidates at all. The phone client sends no
    // candidate_update by design — a mobile device's address changes with every
    // network, is unreachable outside its NAT, and is absent on cellular — so
    // its row is COMPLETE at the one relay candidate the service mints. Such a
    // peer is healthy and unreachable-by-us simultaneously, which is the normal
    // and intended state for a client that only ever dials outward.
    //
    // The warning therefore means "this peer cannot be dialled and has been
    // absent long enough that its candidates could not have expired into this
    // state", NOT "something is wrong". For a dial-only peer that has been away
    // more than the TTL it will fire and be correct about the facts while
    // implying a fault that does not exist.
    //
    // Worth the words because the ambiguity cost a two-day outage: a phantom row
    // reads as a live sibling that publishes nothing, which is exactly what a
    // healthy phone looks like, so the stale row was unfalsifiable and four
    // hypotheses died against it before anyone doubted the premise.
    let last_seen = row.last_seen_ms.as_str().parse::<u64>().ok();
    let now_ms = unix_now_ms();
    // A row whose ONLY candidate is the service-minted relay marker is
    // dial-only BY CONSTRUCTION: the service mints that marker itself, so the
    // device contributed nothing, and there is no publication that could have
    // expired. Such a row cannot go stale in the sense this warning means, and
    // warning about it every night on a healthy phone is how a signal stops
    // being read — including on the night it is right.
    //
    // A property of the row rather than a list of devices, so it needs no
    // configuration and cannot drift out of date.
    let dial_only = is_dial_only_row(&row.candidates);
    let stale_hours = last_seen
        .filter(|_| !dial_only)
        .filter(|seen| now_ms.saturating_sub(*seen) > REGISTRY_ROW_STALE_AFTER_MS)
        .map(|seen| now_ms.saturating_sub(seen) / (60 * 60 * 1000));
    match stale_hours {
        Some(hours) if row.candidates.is_empty() => tracing::warn!(target: "rdv-control",
            "rendezvous peer {peer_name} ({}…, fp {}…) has no candidates and has not been \
             seen for {hours}h; past the {}h candidate lifetime this row cannot become \
             dialable on its own, so the device may have enrolled into another account \
             — which this account cannot observe",
            &row.x25519_pubkey_hex[..8.min(row.x25519_pubkey_hex.len())],
            &pubkey.fingerprint()[..8],
            REGISTRY_ROW_STALE_AFTER_MS / (60 * 60 * 1000),
        ),
        _ => tracing::info!(target: "rdv-control",
            "rendezvous discovered peer {peer_name} ({}…, fp {}…) with {} candidate(s)",
            &row.x25519_pubkey_hex[..8.min(row.x25519_pubkey_hex.len())],
            &pubkey.fingerprint()[..8],
            row.candidates.len()
        ),
    }
    match persistence {
        RegistryRowPersistence::PerRow => {
            if let Err(error) = runtime
                .apply_registry_row_bound(&row, authoritative_server_seq, state.qr_binding.clone())
                .await
            {
                tracing::warn!(target: "rdv-control",
                    "could not persist authoritative rendezvous delta for {}: {error}",
                    pubkey.fingerprint()
                );
                return Err(ControlError::RegistryDeltaNotDurable);
            }
        }
        RegistryRowPersistence::SnapshotCommitted => runtime.notify_registry_row(&row).await,
    }
    if lower_pubkey_initiates(shared.keypair.public(), pubkey)
        && state.authoritative_peers.contains(&pubkey)
        && !state.requested.contains_key(&pubkey)
        && !state.connect_retry_set.contains(&pubkey)
    {
        send_connect_request(ws, state, pubkey).await?;
    }
    Ok(())
}

/// Sends a candidate set produced by the single local publication gate and
/// returns how many candidates it carried for connection logging.
async fn send_candidate_update<W>(
    ws: &mut W,
    state: &mut SessionState,
    candidates: &CandidateSet,
) -> Result<usize, ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let listen_port = candidates.listen_port;
    let found_lan = candidates.lan_candidates.len();
    let found_public = candidates.public_candidates.len();
    let lan_candidates = candidates
        .lan_candidates
        .iter()
        .take(MAX_LAN_CANDIDATES)
        .cloned()
        .collect::<Vec<_>>();
    let public_candidates = candidates
        .public_candidates
        .iter()
        .take(MAX_PUBLIC_CANDIDATES)
        .cloned()
        .collect::<Vec<_>>();
    if found_lan != lan_candidates.len() || found_public != public_candidates.len() {
        tracing::warn!(target: "rdv-control",
            "truncated local candidate advertisement: found {found_lan} lan and {found_public} public candidates; sent {} lan and {} public",
            lan_candidates.len(),
            public_candidates.len()
        );
    }
    // The only local record that this node advertised anything. What we publish is
    // built here and handed straight to the socket, so nothing durable holds it:
    // `rdv_candidates` stores what PEERS sent us, and the rendezvous registry that
    // receives this lives in the cloud.
    tracing::debug!(target: "rdv-control",
        "publishing candidate advertisement: port {listen_port}, {} lan, {} public",
        lan_candidates.len(),
        public_candidates.len()
    );
    // The guard names the same target the line below is emitted under, so a
    // `CK_LOG` that enables trace for this component is what pays for the
    // address lists.
    if tracing::enabled!(target: "rdv-control", tracing::Level::TRACE) {
        tracing::trace!(target: "rdv-control",
            "candidate advertisement addresses: lan {:?}, public {:?}",
            lan_candidates
                .iter()
                .map(|candidate| candidate.addr.as_str())
                .collect::<Vec<_>>(),
            public_candidates
                .iter()
                .map(|candidate| candidate.addr.as_str())
                .collect::<Vec<_>>()
        );
    }
    let update = ClientMessage::CandidateUpdate(CandidateUpdate {
        seq: state.next_seq()?,
        listen_port: DecimalString::new(listen_port.to_string()).map_err(ControlError::Message)?,
        lan_candidates,
        public_candidates,
    });
    let ClientMessage::CandidateUpdate(ref sent) = update else {
        unreachable!("candidate update was just constructed")
    };
    let advertised = sent.lan_candidates.len() + sent.public_candidates.len();
    send_client_message(ws, &update).await?;
    // Mark the self row as in flight. The cloud re-stamps every entry on
    // each update, so until the sequenced echo arrives as an own-row delta,
    // offer-triggered accepts stay queued in `flush_pending_candidates`.
    state.self_row_in_flight_since = Some(Instant::now());
    // Any advertisement sent supersedes a resend still waiting on a refusal.
    state.candidate_republish_at = None;
    Ok(advertised)
}

const TAILNET_ULA_PREFIX: [u8; 6] = [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0];
/// Twelve 30-second refreshes give a network transition six minutes to recover,
/// well beyond the observed 90-second default-route outage.
const CANDIDATE_ENUMERATION_FAILURE_BOUND: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
enum CandidateEnumerationError {
    Other(String),
}

impl fmt::Display for CandidateEnumerationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Other(error) => f.write_str(error),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InterfaceTable {
    default_interface: String,
    interfaces: Vec<InterfaceRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InterfaceRecord {
    name: String,
    index: u32,
    addresses: Vec<IpAddr>,
    ipv4_subnets: Vec<Ipv4Subnet>,
    ipv6_subnets: Vec<PrivateSubnet>,
    deprecated_addresses: HashSet<IpAddr>,
    temporary_addresses: HashSet<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ipv4Subnet {
    address: Ipv4Addr,
    netmask: Ipv4Addr,
}

impl Ipv4Subnet {
    fn contains(self, address: Ipv4Addr) -> bool {
        let mask = u32::from(self.netmask);
        u32::from(self.address) & mask == u32::from(address) & mask
    }

    fn network(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.address) & u32::from(self.netmask))
    }

    fn prefix_len(self) -> u8 {
        u32::from(self.netmask).count_ones() as u8
    }

    fn is_network_or_broadcast(self) -> bool {
        if self.prefix_len() > 30 {
            return false;
        }
        let address = u32::from(self.address);
        let mask = u32::from(self.netmask);
        let network = address & mask;
        address == network || address == (network | !mask)
    }
}

/// The candidate advertisement this node would publish: the listen port plus the
/// LAN and public candidate vectors. Compared as a SET (order-independent) so that
/// a reordering of the OS interface table does not look like a change, while two
/// addresses swapping simultaneously -- the DHCP-reassignment shape -- still does.
#[derive(Debug, Clone)]
pub struct CandidateSet {
    listen_port: u16,
    lan_candidates: Vec<LanCandidate>,
    public_candidates: Vec<PublicCandidate>,
    inventory_lan_addrs: Vec<String>,
}

impl CandidateSet {
    /// Current advertised LAN socket addresses, without enumerating interfaces again.
    pub fn lan_addrs(&self) -> Vec<String> {
        sorted_candidate_addrs(&self.lan_candidates)
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    /// LAN addresses for the local inventory, preferring the OS default-route interface.
    pub fn devices_read_lan_addrs(&self) -> Vec<String> {
        self.inventory_lan_addrs.clone()
    }

    fn empty() -> Self {
        Self {
            listen_port: 0,
            lan_candidates: Vec::new(),
            public_candidates: Vec::new(),
            inventory_lan_addrs: Vec::new(),
        }
    }
}

impl PartialEq for CandidateSet {
    fn eq(&self, other: &Self) -> bool {
        self.listen_port == other.listen_port
            && sorted_candidate_addrs(&self.lan_candidates)
                == sorted_candidate_addrs(&other.lan_candidates)
            && sorted_public_candidate_addrs(&self.public_candidates)
                == sorted_public_candidate_addrs(&other.public_candidates)
    }
}

impl Eq for CandidateSet {}

/// Tracks the last cloud and mDNS advertisement plus a candidate set awaiting
/// confirmation by the next interface poll.
#[derive(Default)]
struct CandidatePublicationState {
    last_published: Option<CandidateSet>,
    pending: Option<CandidateSet>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CandidatePublicationMode {
    /// Interface polls wait one interval to absorb a one-poll address flap.
    Settle,
    /// A sustained route-enumeration failure withdraws candidates for safety.
    Immediate,
}

const MDNS_SERVICE_TYPE: &str = "_cortexkit._tcp.local.";
const MDNS_TXT_FINGERPRINT: &str = "fingerprint";

#[derive(Debug, Clone, PartialEq, Eq)]
struct MdnsAdvertisement {
    port: u16,
    addresses: Vec<IpAddr>,
    txt_fingerprint: String,
}

impl MdnsAdvertisement {
    fn from_candidates(candidates: &CandidateSet, transport_pubkey: PublicKey) -> Option<Self> {
        if candidates.listen_port == 0 {
            return None;
        }
        // mDNS is link-scoped by definition: only addresses a same-segment
        // peer can reach belong in the record. A public candidate resolves to
        // the WAN side and would send a LAN resolver out through the edge
        // router and back, or into a void where hairpin NAT is unsupported.
        let mut addresses = Vec::new();
        for candidate in candidates
            .lan_candidates
            .iter()
            .map(|candidate| candidate.addr.as_str())
        {
            let Ok(address) = candidate.parse::<SocketAddr>() else {
                continue;
            };
            if !addresses.contains(&address.ip()) {
                addresses.push(address.ip());
            }
        }
        if addresses.is_empty() {
            return None;
        }

        // Use the same transport-key fingerprint derivation everywhere so one
        // identity cannot silently acquire incompatible truncation schemes.
        Some(Self {
            port: candidates.listen_port,
            addresses,
            txt_fingerprint: transport_pubkey.fingerprint(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MdnsPublicationOutcome {
    Registered,
    Withdrawn,
    Disabled,
    Failed,
}

trait MdnsPublisher {
    fn set_advertisement(
        &mut self,
        advertisement: Option<MdnsAdvertisement>,
    ) -> MdnsPublicationOutcome;

    fn shutdown(&mut self) {}
}

enum LocalMdnsPublisher {
    Disabled,
    Active(MdnsSdPublisher),
}

impl LocalMdnsPublisher {
    fn new(enabled: bool) -> Self {
        if !enabled {
            return Self::Disabled;
        }
        match MdnsSdPublisher::new() {
            Ok(publisher) => Self::Active(publisher),
            Err(error) => {
                tracing::warn!(target: "rdv-control", "could not start local mDNS advertiser: {error}");
                Self::Disabled
            }
        }
    }
}

impl MdnsPublisher for LocalMdnsPublisher {
    fn set_advertisement(
        &mut self,
        advertisement: Option<MdnsAdvertisement>,
    ) -> MdnsPublicationOutcome {
        match self {
            Self::Active(publisher) => publisher.set_advertisement(advertisement),
            Self::Disabled => MdnsPublicationOutcome::Disabled,
        }
    }

    fn shutdown(&mut self) {
        if let Self::Active(publisher) = self {
            publisher.shutdown();
        }
    }
}

struct MdnsSdPublisher {
    daemon: ServiceDaemon,
    fullname: Option<String>,
}

impl MdnsSdPublisher {
    fn new() -> Result<Self, mdns_sd::Error> {
        Ok(Self {
            daemon: ServiceDaemon::new()?,
            fullname: None,
        })
    }

    fn set_advertisement(
        &mut self,
        advertisement: Option<MdnsAdvertisement>,
    ) -> MdnsPublicationOutcome {
        let Some(advertisement) = advertisement else {
            return self.withdraw();
        };
        let instance_name = format!("cortexkit-{}", advertisement.txt_fingerprint);
        let host_name = format!("{instance_name}.local.");
        let properties = [(MDNS_TXT_FINGERPRINT, advertisement.txt_fingerprint.as_str())];
        let service = match ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &instance_name,
            &host_name,
            advertisement.addresses.as_slice(),
            advertisement.port,
            properties.as_slice(),
        ) {
            Ok(service) => service,
            Err(error) => {
                tracing::warn!(target: "rdv-control", "could not construct local mDNS advertisement: {error}");
                return MdnsPublicationOutcome::Failed;
            }
        };
        let fullname = service.get_fullname().to_string();
        if let Err(error) = self.daemon.register(service) {
            tracing::warn!(target: "rdv-control", "could not publish local mDNS advertisement: {error}");
            return MdnsPublicationOutcome::Failed;
        }
        self.fullname = Some(fullname);
        MdnsPublicationOutcome::Registered
    }

    fn withdraw(&mut self) -> MdnsPublicationOutcome {
        let Some(fullname) = self.fullname.take() else {
            return MdnsPublicationOutcome::Withdrawn;
        };
        if let Err(error) = self.daemon.unregister(&fullname) {
            tracing::warn!(target: "rdv-control", "could not withdraw local mDNS advertisement: {error}");
            return MdnsPublicationOutcome::Failed;
        }
        MdnsPublicationOutcome::Withdrawn
    }

    fn shutdown(&mut self) {
        let _ = self.withdraw();
        if let Err(error) = self.daemon.shutdown() {
            tracing::warn!(target: "rdv-control", "could not stop local mDNS advertiser: {error}");
        }
    }
}

/// Enumerates once and publishes the resulting set to both consumers. The first
/// successful enumeration publishes immediately; later enumerated changes must
/// remain unchanged for one full poll interval. mDNS is a hint, so failure to
/// announce it cannot block cloud candidate publication.
fn publish_changed_local_candidates<M, F>(
    state: &mut CandidatePublicationState,
    mode: CandidatePublicationMode,
    mdns_advertise: bool,
    transport_pubkey: PublicKey,
    mdns: &mut M,
    enumerate: F,
) -> Result<Option<CandidateSet>, CandidateEnumerationError>
where
    M: MdnsPublisher,
    F: FnOnce() -> Result<CandidateSet, CandidateEnumerationError>,
{
    let current = enumerate()?;
    let had_previous_candidates = state.last_published.is_some();
    if state.last_published.as_ref() == Some(&current) {
        // Route-only changes update the local inventory, not cloud or mDNS data.
        state.last_published = Some(current);
        state.pending = None;
        return Ok(None);
    }
    if had_previous_candidates
        && mode == CandidatePublicationMode::Settle
        && state.pending.as_ref() != Some(&current)
    {
        state.pending = Some(current);
        return Ok(None);
    }

    state.pending = None;
    if mdns_advertise {
        let advertisement = MdnsAdvertisement::from_candidates(&current, transport_pubkey);
        let registration = advertisement.as_ref().map(|advertisement| {
            (
                format!("cortexkit-{}", advertisement.txt_fingerprint),
                advertisement.port,
                advertisement.addresses.len(),
            )
        });
        let absence_reason = registration
            .is_none()
            .then_some(if current.listen_port == 0 {
                "the listen port is zero"
            } else {
                "there are no usable candidate addresses"
            });
        match (mdns.set_advertisement(advertisement), registration) {
            (MdnsPublicationOutcome::Registered, Some((service_name, port, address_count))) => {
                tracing::info!(target: "rdv-control",
                    "registered local mDNS advertisement: service_name={service_name} service_type={MDNS_SERVICE_TYPE} port={port} address_count={address_count}"
                );
            }
            (MdnsPublicationOutcome::Withdrawn, None) if had_previous_candidates => {
                tracing::info!(target: "rdv-control",
                    "withdrew local mDNS advertisement: {}",
                    absence_reason.expect("an absent advertisement has a reason")
                );
            }
            (MdnsPublicationOutcome::Withdrawn, None) => {
                tracing::info!(target: "rdv-control",
                    "did not register local mDNS advertisement: {}",
                    absence_reason.expect("an absent advertisement has a reason")
                );
            }
            (MdnsPublicationOutcome::Disabled, _) | (MdnsPublicationOutcome::Failed, _) => {}
            (outcome, registration) => {
                tracing::warn!(target: "rdv-control",
                    "local mDNS publisher returned unexpected outcome {outcome:?} for registration={}",
                    registration.is_some()
                );
            }
        }
    }
    state.last_published = Some(current.clone());
    Ok(Some(current))
}

/// Starts the one local interface enumeration loop used by cloud candidate
/// publication and mDNS. It runs before control-WS connection attempts, so LAN
/// discovery remains available when the internet is not.
pub async fn spawn_local_candidate_advertiser(
    shared: Arc<Shared>,
    listener_families: ListenerFamilies,
) -> (watch::Receiver<CandidateSet>, tokio::task::JoinHandle<()>) {
    let mdns_advertise = shared.profile.mdns_advertise && shared.profile.listen_addr.is_some();
    let transport_pubkey = shared.keypair.public();
    let (updates, receiver) = watch::channel(CandidateSet::empty());
    let (ready, ready_receiver) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut mdns = LocalMdnsPublisher::new(mdns_advertise);
        let mut candidate_publication = CandidatePublicationState::default();
        let mut consecutive_failures = 0;
        let mut candidate_refresh = tokio::time::interval(CANDIDATE_REFRESH_INTERVAL);
        let mut mapping = mapping_controller(&shared);
        candidate_refresh.tick().await;
        // The caller waits for `ready` before starting the control client, so it
        // fires after the first enumeration pass has been handed to
        // publication, without waiting for the WAN mapping refresh that
        // follows it.
        let _ = advertiser_refresh(
            &shared.shutdown,
            refresh_local_candidates_with_mapping(
                &shared,
                &mut candidate_publication,
                mdns_advertise,
                transport_pubkey,
                &mut mdns,
                &updates,
                &mut consecutive_failures,
                mapping.as_mut(),
                listener_families,
                Some(ready),
            ),
        )
        .await;
        loop {
            tokio::select! {
                biased;
                () = shared.shutdown.cancelled() => break,
                _ = candidate_refresh.tick() => {
                    if !advertiser_refresh(&shared.shutdown, refresh_local_candidates_with_mapping(
                        &shared, &mut candidate_publication, mdns_advertise, transport_pubkey,
                        &mut mdns, &updates, &mut consecutive_failures, mapping.as_mut(), listener_families,
                        None,
                    )).await { break; }
                }
            }
        }
        if let Some(mapping) = mapping.as_mut() {
            mapping.shutdown().await;
        }
        mdns.shutdown();
    });
    let _ = ready_receiver.await;
    (receiver, task)
}

/// How long teardown waits for the advertiser before aborting it. After the
/// advertiser leaves its loop it deletes any WAN mapping it holds, and that
/// delete may itself take a full `SOAP_TIMEOUT`. An equal outer budget could
/// abort the advertiser while a router is still answering the delete, leaving
/// the mapping active until its lease expires, so the outer budget adds a
/// margin.
pub const ADVERTISER_SHUTDOWN_TIMEOUT: Duration =
    crate::wan_mapping::SOAP_TIMEOUT.saturating_add(ADVERTISER_SHUTDOWN_MARGIN);

/// Time beyond the mapping delete for the advertiser to leave its loop and
/// stop mDNS.
const ADVERTISER_SHUTDOWN_MARGIN: Duration = Duration::from_secs(1);

async fn advertiser_refresh(
    shutdown: &tokio_util::sync::CancellationToken,
    operation: impl std::future::Future<Output = ()>,
) -> bool {
    tokio::select! {
        biased;
        () = shutdown.cancelled() => false,
        () = operation => true,
    }
}

fn mapping_controller(
    shared: &Shared,
) -> Option<
    PortMappingController<NativeIgdPortMapper, RendezvousAddressEcho, StoredReachabilityMemory>,
> {
    let listen_port = shared
        .profile
        .wan_port_mapping
        .then(|| {
            shared
                .profile
                .listen_addr
                .as_deref()?
                .parse::<SocketAddr>()
                .ok()
        })
        .flatten()
        .map(|address| address.port())
        .filter(|port| *port != 0)?;
    let rendezvous = shared.profile.rendezvous.as_ref()?;
    let echo = RendezvousAddressEcho::from_control_url(
        &rendezvous.control_url,
        &rendezvous.device_token_path,
    )
    .map_err(
        |error| tracing::debug!(target: "rdv-control", "WAN mapping echo unavailable: {error}"),
    )
    .ok()?;
    Some(PortMappingController::new(
        NativeIgdPortMapper::new(),
        echo,
        StoredReachabilityMemory::new(Arc::clone(&shared.store)),
        shared.probe_watch.clone(),
        listen_port,
        Instant::now(),
    ))
}

#[allow(clippy::too_many_arguments)]
async fn refresh_local_candidates_with_mapping<M>(
    shared: &Shared,
    candidate_publication: &mut CandidatePublicationState,
    mdns_advertise: bool,
    transport_pubkey: PublicKey,
    mdns: &mut M,
    updates: &watch::Sender<CandidateSet>,
    consecutive_failures: &mut usize,
    mapping: Option<
        &mut PortMappingController<
            NativeIgdPortMapper,
            RendezvousAddressEcho,
            StoredReachabilityMemory,
        >,
    >,
    listener_families: ListenerFamilies,
    published: Option<tokio::sync::oneshot::Sender<()>>,
) where
    M: MdnsPublisher,
{
    let listen_addr = shared.profile.listen_addr.clone();
    let base = enumerate_local_candidates_with(move || {
        local_candidate_advertisement(listen_addr.as_deref(), listener_families)
    })
    .await;
    publish_candidates_around_mapping_refresh(
        shared,
        candidate_publication,
        mdns_advertise,
        transport_pubkey,
        mdns,
        updates,
        consecutive_failures,
        mapping,
        base,
        published,
    )
    .await;
}

/// Publishes one enumeration's candidates, then refreshes the WAN mapping and
/// publishes again only if the mapped public candidate changed.
///
/// A mapping refresh can take up to `MAPPING_REFRESH_TIMEOUT` (UPnP discovery
/// alone can take about eleven seconds on a network without a router that
/// answers), so publishing only after it would hold back a LAN address change,
/// and at startup the whole first advertisement, for that long. The first
/// publication therefore carries the mapped candidate as it stood before the
/// refresh, which is what was already published, so a stable mapping causes no
/// extra change and each enumeration still counts once towards the one-interval
/// settle rule. `published` fires right after that first publication.
#[allow(clippy::too_many_arguments)]
async fn publish_candidates_around_mapping_refresh<M, C, E, R>(
    shared: &Shared,
    candidate_publication: &mut CandidatePublicationState,
    mdns_advertise: bool,
    transport_pubkey: PublicKey,
    mdns: &mut M,
    updates: &watch::Sender<CandidateSet>,
    consecutive_failures: &mut usize,
    mapping: Option<&mut PortMappingController<C, E, R>>,
    base: Result<CandidateSet, CandidateEnumerationError>,
    published: Option<tokio::sync::oneshot::Sender<()>>,
) where
    M: MdnsPublisher,
    C: IgdPortMapper,
    E: ObservedAddressEcho + ReachabilityProbe + Sync,
    R: ReachabilityMemory,
{
    let signal_published = |published: Option<tokio::sync::oneshot::Sender<()>>| {
        if let Some(published) = published {
            let _ = published.send(());
        }
    };
    let (base, mapping) = match (base, mapping) {
        (Ok(base), Some(mapping)) => (base, mapping),
        (base, _) => {
            refresh_local_candidates_with(
                shared,
                candidate_publication,
                CandidatePublicationMode::Settle,
                mdns_advertise,
                transport_pubkey,
                mdns,
                updates,
                consecutive_failures,
                || base,
            );
            signal_published(published);
            return;
        }
    };
    // Nothing has been published yet, so the first publication goes out
    // without settling. If the refresh that follows then finds a mapped
    // public candidate, publish it at once too rather than after another
    // settle interval, so startup advertises the mapping as soon as it exists.
    let first_publication = candidate_publication.last_published.is_none();
    let with_mapped = |candidate: Option<PublicCandidate>| {
        let mut candidates = base.clone();
        candidates.public_candidates.extend(candidate);
        candidates
    };
    let mapped_before = mapping.candidate();
    let before_refresh = with_mapped(mapped_before.clone());
    refresh_local_candidates_with(
        shared,
        candidate_publication,
        CandidatePublicationMode::Settle,
        mdns_advertise,
        transport_pubkey,
        mdns,
        updates,
        consecutive_failures,
        || Ok(before_refresh),
    );
    signal_published(published);

    let update = mapping
        .refresh(Instant::now(), &mapping_lan_ips(&base))
        .await;
    shared
        .health
        .set_wan_port_mapping(mapping.state().clone(), mapping.reachability());
    let mapped_after = mapping.candidate();
    if mapped_after == mapped_before {
        return;
    }
    let mode = if update.withdraw_immediately || first_publication {
        CandidatePublicationMode::Immediate
    } else {
        CandidatePublicationMode::Settle
    };
    let after_refresh = with_mapped(mapped_after);
    refresh_local_candidates_with(
        shared,
        candidate_publication,
        mode,
        mdns_advertise,
        transport_pubkey,
        mdns,
        updates,
        consecutive_failures,
        || Ok(after_refresh),
    );
}

fn mapping_lan_ips(candidates: &CandidateSet) -> Vec<IpAddr> {
    // A stable first IPv4 (for example, a tailnet address) can hide a newly
    // available Wi-Fi interface, so discovery backoff uses the entire LAN set.
    candidates
        .lan_candidates
        .iter()
        .filter_map(|candidate| candidate.addr.parse::<SocketAddr>().ok())
        .map(|address| address.ip())
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn refresh_local_candidates_with<M, F>(
    shared: &Shared,
    candidate_publication: &mut CandidatePublicationState,
    mode: CandidatePublicationMode,
    mdns_advertise: bool,
    transport_pubkey: PublicKey,
    mdns: &mut M,
    updates: &watch::Sender<CandidateSet>,
    consecutive_failures: &mut usize,
    enumerate: F,
) where
    M: MdnsPublisher,
    F: FnOnce() -> Result<CandidateSet, CandidateEnumerationError>,
{
    let previously_had_no_candidates = candidate_publication
        .pending
        .as_ref()
        .or(candidate_publication.last_published.as_ref())
        .is_some_and(configured_listener_has_no_candidates);
    match publish_changed_local_candidates(
        candidate_publication,
        mode,
        mdns_advertise,
        transport_pubkey,
        mdns,
        enumerate,
    ) {
        Ok(Some(candidates)) => {
            update_candidate_publication_health(shared, &candidates, previously_had_no_candidates);
            *consecutive_failures = 0;
            let _ = updates.send(candidates);
        }
        Ok(None) => {
            if let Some(published) = &candidate_publication.last_published {
                updates.send_if_modified(|snapshot| {
                    snapshot.inventory_lan_addrs = published.inventory_lan_addrs.clone();
                    // The advertised endpoints are unchanged; do not wake cloud publication.
                    false
                });
            }
            if let Some(candidates) = candidate_publication
                .pending
                .as_ref()
                .or(candidate_publication.last_published.as_ref())
            {
                update_candidate_publication_health(
                    shared,
                    candidates,
                    previously_had_no_candidates,
                );
            }
            *consecutive_failures = 0;
        }
        Err(error) => {
            *consecutive_failures = consecutive_failures.saturating_add(1);
            tracing::warn!(target: "rdv-control", "could not enumerate local interfaces for candidate publication: {error}");
            if *consecutive_failures >= CANDIDATE_ENUMERATION_FAILURE_BOUND {
                shared
                    .health
                    .set_candidate_publication(CandidatePublicationHealth::CannotEnumerate);
                if *consecutive_failures == CANDIDATE_ENUMERATION_FAILURE_BOUND {
                    tracing::error!(target: "rdv-control",
                        "local candidate enumeration reached the failure bound after {} consecutive failures; candidate publication health is being escalated",
                        CANDIDATE_ENUMERATION_FAILURE_BOUND
                    );
                }
            }
        }
    }
}

fn configured_listener_has_no_candidates(candidates: &CandidateSet) -> bool {
    candidates.listen_port != 0
        && candidates.lan_candidates.is_empty()
        && candidates.public_candidates.is_empty()
}

fn candidate_publication_health(candidates: &CandidateSet) -> CandidatePublicationHealth {
    if configured_listener_has_no_candidates(candidates) {
        CandidatePublicationHealth::NoCandidates
    } else {
        CandidatePublicationHealth::Healthy
    }
}

fn update_candidate_publication_health(
    shared: &Shared,
    candidates: &CandidateSet,
    previously_had_no_candidates: bool,
) {
    if configured_listener_has_no_candidates(candidates) && !previously_had_no_candidates {
        tracing::warn!(target: "rdv-control", "configured listener has no usable candidates to advertise");
    }
    shared
        .health
        .set_candidate_publication(candidate_publication_health(candidates));
}

fn sorted_candidate_addrs(candidates: &[LanCandidate]) -> Vec<&str> {
    let mut addrs: Vec<&str> = candidates
        .iter()
        .map(|candidate| candidate.addr.as_str())
        .collect();
    addrs.sort_unstable();
    addrs
}

fn sorted_public_candidate_addrs(candidates: &[PublicCandidate]) -> Vec<&str> {
    let mut addrs: Vec<&str> = candidates
        .iter()
        .map(|candidate| candidate.addr.as_str())
        .collect();
    addrs.sort_unstable();
    addrs
}

/// Enumerates this machine's interfaces once, publishes their private subnets to
/// the dialer, and builds the candidate set. Synchronous: callers run it on the
/// blocking pool through `enumerate_local_candidates_with`.
fn local_candidate_advertisement(
    listen_addr: Option<&str>,
    listener_families: ListenerFamilies,
) -> Result<CandidateSet, CandidateEnumerationError> {
    // Outbound LAN policy needs every interface even when the listener is
    // concrete or disabled. Publishing prefixes never advertises extra endpoints.
    let table = match enumerate_interface_table() {
        Ok(table) => table,
        Err(error) => {
            own_private_subnets().send_replace(Vec::new());
            return Err(error);
        }
    };
    publish_private_subnets(own_private_subnets(), &table);
    // Keep the route-table preference separate from the existing advertisement
    // ranking hint so this display change cannot reorder cloud or mDNS data.
    let default_interface = default_route::interface_name(&table.interfaces);
    local_candidate_advertisement_from_table(
        listen_addr,
        listener_families,
        table,
        default_interface.as_deref(),
    )
}

fn local_candidate_advertisement_from_table(
    listen_addr: Option<&str>,
    listener_families: ListenerFamilies,
    table: InterfaceTable,
    default_interface: Option<&str>,
) -> Result<CandidateSet, CandidateEnumerationError> {
    let mut candidates =
        candidate_advertisement_from_listen_addr(listen_addr, || Ok(table.clone()))?;
    retain_listener_families(&mut candidates, listener_families);
    cache_inventory_lan_addrs(&mut candidates, default_interface, &table.interfaces);
    Ok(candidates)
}

fn cache_inventory_lan_addrs(
    candidates: &mut CandidateSet,
    default_interface: Option<&str>,
    interfaces: &[InterfaceRecord],
) {
    candidates.inventory_lan_addrs = prioritize_default_route_addresses(
        candidates.lan_addrs(),
        default_interface.unwrap_or_default(),
        interfaces,
    );
}

/// QR hints use the same interface and endpoint filters as rendezvous LAN
/// publication, but are transient IPv4 dial hints rather than saved addresses.
pub(crate) fn qr_lan_hints(
    listen_addr: Option<&str>,
) -> Result<Vec<std::net::SocketAddrV4>, String> {
    let candidates =
        candidate_advertisement_from_listen_addr(listen_addr, enumerate_interface_table)
            .map_err(|e| e.to_string())?;
    Ok(candidates
        .lan_candidates
        .iter()
        .filter_map(|candidate| candidate.addr.parse().ok())
        .take(4)
        .collect())
}

fn publish_private_subnets(updates: &watch::Sender<Vec<PrivateSubnet>>, table: &InterfaceTable) {
    updates.send_replace(private_subnets_from_interface_table(table));
}

fn private_subnets_from_interface_table(table: &InterfaceTable) -> Vec<PrivateSubnet> {
    let mut subnets = Vec::new();
    for interface in &table.interfaces {
        for subnet in &interface.ipv4_subnets {
            if subnet.address.is_private() {
                let prefix = subnet.prefix_len();
                // A non-contiguous mask cannot describe a CIDR subnet.
                if u32::from(subnet.netmask)
                    != u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0)
                {
                    continue;
                }
                if let Ok(subnet) = PrivateSubnet::new(IpAddr::V4(subnet.address), prefix) {
                    if !subnets.contains(&subnet) {
                        subnets.push(subnet);
                    }
                }
            }
        }
        for subnet in &interface.ipv6_subnets {
            if matches!(subnet.network, IpAddr::V6(ip) if ip.segments()[0] & 0xfe00 == 0xfc00)
                && !subnets.contains(subnet)
            {
                subnets.push(subnet.clone());
            }
        }
    }
    subnets
}

async fn enumerate_local_candidates_with<F>(
    enumerate: F,
) -> Result<CandidateSet, CandidateEnumerationError>
where
    F: FnOnce() -> Result<CandidateSet, CandidateEnumerationError> + Send + 'static,
{
    blocking_control_unit(enumerate)
        .await
        .map_err(|error| CandidateEnumerationError::Other(error.to_string()))?
}

/// Families accepted by the bound socket, rather than inferred from OS defaults.
#[derive(Clone, Copy, Default)]
pub struct ListenerFamilies {
    ipv4: bool,
    ipv6: bool,
}

impl ListenerFamilies {
    pub fn from_listener(listener: &tokio::net::TcpListener) -> std::io::Result<Self> {
        let address = listener.local_addr()?;
        Ok(Self {
            ipv4: address.is_ipv4()
                || (address.ip().is_unspecified()
                    && !socket2::SockRef::from(listener).only_v6()?),
            ipv6: address.is_ipv6(),
        })
    }

    fn accepts(self, address: &str) -> bool {
        address.parse::<SocketAddr>().is_ok_and(|address| {
            if address.is_ipv4() {
                self.ipv4
            } else {
                self.ipv6
            }
        })
    }
}

fn retain_listener_families(candidates: &mut CandidateSet, families: ListenerFamilies) {
    candidates
        .lan_candidates
        .retain(|c| families.accepts(&c.addr));
    candidates
        .public_candidates
        .retain(|c| families.accepts(&c.addr));
}

/// Request dual-stack explicitly; if the OS refuses, advertise only what the
/// resulting socket accepts. Concrete IPv6 binds remain IPv6-only.
pub async fn bind_candidate_listener(address: &str) -> std::io::Result<tokio::net::TcpListener> {
    let address: SocketAddr = address
        .parse()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    if address.is_ipv6() {
        if let Err(error) = socket.set_only_v6(!address.ip().is_unspecified()) {
            tracing::warn!(target: "rdv-control", "could not set listener IPv6-only policy: {error}");
        }
    }
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    tokio::net::TcpListener::from_std(socket.into())
}

fn candidate_advertisement_from_listen_addr<F>(
    listen_addr: Option<&str>,
    enumerate: F,
) -> Result<CandidateSet, CandidateEnumerationError>
where
    F: FnOnce() -> Result<InterfaceTable, CandidateEnumerationError>,
{
    let Some(addr) = listen_addr else {
        return Ok(CandidateSet::empty());
    };
    let Ok(socket) = addr.parse::<SocketAddr>() else {
        return Ok(CandidateSet::empty());
    };
    if socket.port() == 0 {
        // An ephemeral port cannot be dialled across a restart, so it has no
        // stable endpoint to advertise.
        return Ok(CandidateSet::empty());
    }

    if !socket.ip().is_unspecified() && socket.is_ipv4() {
        let (lan, public) = candidates_for_ip(socket.ip(), socket.port(), false);
        return Ok(CandidateSet {
            listen_port: socket.port(),
            lan_candidates: lan,
            public_candidates: public,
            inventory_lan_addrs: Vec::new(),
        });
    }

    match enumerate() {
        Ok(table) => {
            let (port, lan, public) = candidates_from_interface_table(socket.port(), &table);
            let mut candidates = CandidateSet {
                listen_port: port,
                lan_candidates: lan,
                public_candidates: public,
                inventory_lan_addrs: Vec::new(),
            };
            // An IPv4 wildcard is never dual-stack. IPv6 wildcards request
            // dual-stack at bind time; the live option is checked separately.
            retain_listener_families(
                &mut candidates,
                ListenerFamilies {
                    ipv4: true,
                    ipv6: socket.is_ipv6(),
                },
            );
            if !socket.ip().is_unspecified() {
                // A configured IPv6 address still needs authoritative privacy
                // flags. Explicit configuration cannot make unknown status stable.
                let bound = socket.to_string();
                candidates.lan_candidates.retain(|c| c.addr == bound);
                candidates.public_candidates.retain(|c| c.addr == bound);
            }
            Ok(candidates)
        }
        Err(error) => Err(error),
    }
}

fn enumerate_interface_table() -> Result<InterfaceTable, CandidateEnumerationError> {
    #[cfg(test)]
    assert!(
        !INTERFACE_ENUMERATION_FORBIDDEN.get(),
        "device inventory must not enumerate interfaces on the request thread"
    );
    let interfaces = default_net::get_interfaces();
    interface_table_with_optional_default(
        interfaces,
        default_net::get_default_interface().map(|i| i.name),
    )
}

#[cfg(test)]
thread_local! {
    static INTERFACE_ENUMERATION_FORBIDDEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn prioritize_default_route_addresses(
    addresses: Vec<String>,
    default_interface: &str,
    interfaces: &[InterfaceRecord],
) -> Vec<String> {
    if default_interface.is_empty() {
        return addresses;
    }
    let Some(default_addresses) = interfaces
        .iter()
        .find(|interface| interface.name == default_interface)
        .map(|interface| interface.addresses.iter().copied().collect::<HashSet<_>>())
    else {
        return addresses;
    };
    if default_addresses.is_empty() {
        return addresses;
    }

    let mut preferred = Vec::new();
    let mut remaining = Vec::new();
    for address in addresses {
        if address
            .parse::<SocketAddr>()
            .is_ok_and(|socket_addr| default_addresses.contains(&socket_addr.ip()))
        {
            preferred.push(address);
        } else {
            remaining.push(address);
        }
    }
    preferred.extend(remaining);
    preferred
}

fn interface_table_with_optional_default(
    interfaces: Vec<default_net::Interface>,
    default_interface: Result<String, String>,
) -> Result<InterfaceTable, CandidateEnumerationError> {
    // A route to an unrelated public IPv4 address is only a ranking hint.
    // LAN-only hosts and gateway subnet matching still need the full table.
    let flags = ipv6_address_flags_by_interface(&interfaces);
    Ok(InterfaceTable {
        default_interface: default_interface.unwrap_or_default(),
        interfaces: interface_records(interfaces, flags),
    })
}

/// Unknown per-address flags are not evidence of stability. Withhold IPv6
/// when the flag source is unavailable, leaving IPv4 and relay usable.
fn interface_records(
    interfaces: Vec<default_net::Interface>,
    address_flags: Result<Ipv6AddressFlagsByInterface, String>,
) -> Vec<InterfaceRecord> {
    let (address_flags, flags_unreadable) = match address_flags {
        Ok(flags) => (flags, false),
        Err(error) => {
            warn_ipv6_flags_unavailable(&error);
            (Ipv6AddressFlagsByInterface::default(), true)
        }
    };
    interfaces
        .into_iter()
        .map(|interface| {
            let name = interface.name;
            let index = interface.index;
            let ipv4_subnets = interface
                .ipv4
                .iter()
                .map(|network| Ipv4Subnet {
                    address: network.addr,
                    netmask: network.netmask,
                })
                .collect();
            let ipv6_addresses: Vec<IpAddr> = interface
                .ipv6
                .iter()
                .map(|network| IpAddr::V6(network.addr))
                .collect();
            let ipv6_subnets = interface
                .ipv6
                .iter()
                .filter_map(|network| {
                    PrivateSubnet::new(IpAddr::V6(network.addr), network.prefix_len).ok()
                })
                .collect();
            let addresses = interface
                .ipv4
                .into_iter()
                .map(|network| IpAddr::V4(network.addr))
                .chain(ipv6_addresses.iter().copied())
                .collect();
            let mut temporary_addresses = if flags_unreadable {
                ipv6_addresses.into_iter().collect()
            } else {
                address_flags
                    .temporary
                    .get(&name)
                    .cloned()
                    .unwrap_or_default()
            };
            if let Some(observed) = &address_flags.observed {
                // The interface and flag snapshots can race an address change.
                // An address missing from the flag snapshot has unknown status.
                temporary_addresses.extend(interface.ipv6.iter().filter_map(|network| {
                    let ip = IpAddr::V6(network.addr);
                    (!observed
                        .get(&name)
                        .is_some_and(|addresses| addresses.contains(&ip)))
                    .then(|| {
                        warn_ipv6_flags_unavailable("address absent from the native flag snapshot");
                        ip
                    })
                }));
            }
            InterfaceRecord {
                deprecated_addresses: address_flags
                    .deprecated
                    .get(&name)
                    .cloned()
                    .unwrap_or_default(),
                temporary_addresses,
                name,
                index,
                addresses,
                ipv4_subnets,
                ipv6_subnets,
            }
        })
        .collect()
}

fn warn_ipv6_flags_unavailable(error: &str) {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        tracing::warn!(target: "rdv-control",
            "could not read IPv6 address flags; withholding unclassified IPv6 addresses from candidate publication until the read succeeds: {error}"
        );
    }
}

/// Privacy and deprecation belong to individual IPv6 addresses, not the
/// interface flags returned by `getifaddrs`.
#[derive(Default)]
struct Ipv6AddressFlagsByInterface {
    deprecated: HashMap<String, HashSet<IpAddr>>,
    temporary: HashMap<String, HashSet<IpAddr>>,
    observed: Option<HashMap<String, HashSet<IpAddr>>>,
}

/// A command for a fixed system binary, by absolute path, with the module's
/// supervisor launch nonce removed from its environment. The nonce is a bearer
/// credential: any process holding it can open a daemon connection as
/// `reserved:callosum`, so nothing callosum spawns may inherit it, even a
/// system tool that would never use it. The descriptor variable goes too: once
/// the nonce has been read the pipe it names is closed, so a child would only
/// inherit a dangling number. Only macOS code spawns tools today; the test gate
/// keeps the helper and its test compiling on every platform.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn system_tool_command(absolute_path: &str) -> std::process::Command {
    let mut command = std::process::Command::new(absolute_path);
    command.env_remove("SUBC_LAUNCH_NONCE");
    command.env_remove("SUBC_LAUNCH_NONCE_FD");
    command
}

#[cfg(target_os = "macos")]
fn ipv6_address_flags_by_interface(
    _interfaces: &[default_net::Interface],
) -> Result<Ipv6AddressFlagsByInterface, String> {
    let output = system_tool_command("/sbin/ifconfig")
        .arg("-a")
        .output()
        .map_err(|error| format!("run /sbin/ifconfig: {error}"))?;
    if !output.status.success() {
        return Err(format!("/sbin/ifconfig exited with {}", output.status));
    }
    let output = std::str::from_utf8(&output.stdout)
        .map_err(|error| format!("decode /sbin/ifconfig output: {error}"))?;
    Ok(parse_ipv6_address_flags_by_interface(output))
}

#[cfg(any(target_os = "macos", test))]
fn parse_ipv6_address_flags_by_interface(output: &str) -> Ipv6AddressFlagsByInterface {
    let mut address_flags = Ipv6AddressFlagsByInterface::default();
    let mut current_interface = None;
    for line in output.lines() {
        if !line.chars().next().is_some_and(char::is_whitespace) {
            current_interface = line
                .split_once(':')
                .map(|(interface, _)| interface.to_string());
            continue;
        }
        let mut fields = line.split_whitespace();
        if fields.next() != Some("inet6") {
            continue;
        }
        let Some(raw_address) = fields.next() else {
            continue;
        };
        let flags: HashSet<_> = fields.collect();
        if !flags.contains("deprecated") && !flags.contains("temporary") {
            continue;
        }
        let Some(interface) = current_interface.as_ref() else {
            continue;
        };
        let Ok(address) = raw_address.split('%').next().unwrap_or(raw_address).parse() else {
            continue;
        };
        let address = IpAddr::V6(address);
        if flags.contains("deprecated") {
            address_flags
                .deprecated
                .entry(interface.clone())
                .or_default()
                .insert(address);
        }
        if flags.contains("temporary") {
            address_flags
                .temporary
                .entry(interface.clone())
                .or_default()
                .insert(address);
        }
    }
    address_flags
}

#[cfg(windows)]
fn ipv6_address_flags_by_interface(
    _interfaces: &[default_net::Interface],
) -> Result<Ipv6AddressFlagsByInterface, String> {
    // Windows exposes IPv6 privacy origin and deprecation lifetime through
    // the IP Helper API. That reader is deferred until it can be executed on
    // a Windows test runner. Without those flags rotating privacy addresses
    // cannot be distinguished from stable dial targets, so withhold IPv6
    // rather than guess; IPv4 and relay remain usable.
    Err("Windows IPv6 address flags are unavailable".into())
}

#[cfg(any(target_os = "linux", test))]
fn classify_linux_ipv6_flags(flags: u32, preferred_lifetime: Option<u32>) -> (bool, bool) {
    // Linux IFA_F_TEMPORARY aliases IFA_F_SECONDARY, but the reader calls
    // this classifier only for IPv6. A zero preferred lifetime is deprecated
    // even if the kernel has not yet updated IFA_F_DEPRECATED.
    const TEMPORARY: u32 = 0x01;
    const DEPRECATED: u32 = 0x20;
    (
        flags & TEMPORARY != 0,
        flags & DEPRECATED != 0 || preferred_lifetime == Some(0),
    )
}

#[cfg(target_os = "linux")]
fn ipv6_address_flags_by_interface(
    interfaces: &[default_net::Interface],
) -> Result<Ipv6AddressFlagsByInterface, String> {
    read_linux_ipv6_flags(interfaces).map_err(|error| format!("read rtnetlink IPv6 flags: {error}"))
}

#[cfg(target_os = "linux")]
fn read_linux_ipv6_flags(
    interfaces: &[default_net::Interface],
) -> Result<Ipv6AddressFlagsByInterface, String> {
    use netlink_packet_core::{
        NetlinkMessage, NetlinkPayload, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST,
    };
    use netlink_packet_route::{address::nlas::Nla, AddressMessage, RtnlMessage, AF_INET6};
    use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr as NetlinkAddr};

    let mut socket = Socket::new(NETLINK_ROUTE).map_err(|e| e.to_string())?;
    socket.bind_auto().map_err(|e| e.to_string())?;
    socket
        .connect(&NetlinkAddr::new(0, 0))
        .map_err(|e| e.to_string())?;
    socket2::SockRef::from(&socket)
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    let mut address = AddressMessage::default();
    address.header.family = AF_INET6 as u8;
    let mut request = NetlinkMessage::from(RtnlMessage::GetAddress(address));
    request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.header.sequence_number = 1;
    request.finalize();
    let mut bytes = vec![0; request.buffer_len()];
    request.serialize(&mut bytes);
    if socket.send(&bytes, 0).map_err(|e| e.to_string())? != bytes.len() {
        return Err("short netlink request".into());
    }
    let names: HashMap<_, _> = interfaces
        .iter()
        .map(|i| (i.index, i.name.as_str()))
        .collect();
    let mut result = Ipv6AddressFlagsByInterface {
        observed: Some(HashMap::new()),
        ..Default::default()
    };
    // Bound both receive time and total work. A truncated, interrupted or
    // incomplete dump must not be mistaken for an authoritative empty set.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut buffer = vec![0; 64 * 1024];
    for _ in 0..1024 {
        if std::time::Instant::now() >= deadline {
            break;
        }
        let (length, sender) = socket
            .recv_from(&mut &mut buffer[..], 0)
            .map_err(|e| e.to_string())?;
        if sender.port_number() != 0 || length == 0 || length >= buffer.len() {
            return Err("invalid or truncated netlink datagram".into());
        }
        let mut offset = 0;
        while offset < length {
            let message = NetlinkMessage::<RtnlMessage>::deserialize(&buffer[offset..length])
                .map_err(|e| e.to_string())?;
            let size = message.header.length as usize;
            if size < 16
                || size > length - offset
                || message.header.sequence_number != 1
                || message.header.flags & NLM_F_DUMP_INTR != 0
            {
                return Err("invalid or interrupted netlink dump".into());
            }
            offset += (size + 3) & !3;
            match message.payload {
                NetlinkPayload::Done(done) => {
                    if done.code != 0 {
                        return Err(format!("netlink dump error: {}", done.code));
                    }
                    return Ok(result);
                }
                NetlinkPayload::Error(error) => return Err(format!("netlink error: {error:?}")),
                NetlinkPayload::InnerMessage(RtnlMessage::NewAddress(address)) => {
                    if address.header.family != AF_INET6 as u8 {
                        continue;
                    }
                    let Some(name) = names.get(&address.header.index) else {
                        continue;
                    };
                    let mut flags = u32::from(address.header.flags);
                    let mut preferred = None;
                    let mut ip = None;
                    for nla in address.nlas {
                        match nla {
                            Nla::Address(bytes) => {
                                let octets: [u8; 16] =
                                    bytes.try_into().map_err(|_| "invalid IPv6 address")?;
                                ip = Some(IpAddr::V6(octets.into()));
                            }
                            Nla::Flags(value) => flags = value,
                            Nla::CacheInfo(bytes) => {
                                let bytes: [u8; 16] =
                                    bytes.try_into().map_err(|_| "invalid IPv6 cache info")?;
                                preferred =
                                    Some(u32::from_ne_bytes(bytes[..4].try_into().unwrap()));
                            }
                            _ => {}
                        }
                    }
                    let ip = ip.ok_or("missing IPv6 address")?;
                    let (temporary, deprecated) = classify_linux_ipv6_flags(flags, preferred);
                    result
                        .observed
                        .as_mut()
                        .unwrap()
                        .entry((*name).into())
                        .or_default()
                        .insert(ip);
                    if temporary {
                        result
                            .temporary
                            .entry((*name).into())
                            .or_default()
                            .insert(ip);
                    }
                    if deprecated {
                        result
                            .deprecated
                            .entry((*name).into())
                            .or_default()
                            .insert(ip);
                    }
                }
                _ => return Err("unexpected netlink dump message".into()),
            }
        }
    }
    Err("incomplete netlink address dump".into())
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn ipv6_address_flags_by_interface(
    _interfaces: &[default_net::Interface],
) -> Result<Ipv6AddressFlagsByInterface, String> {
    Err("IPv6 address flags are unsupported on this operating system".into())
}

pub(crate) async fn bound_interface_for_gateway(
    gateway: Ipv4Addr,
) -> Result<BoundInterface, String> {
    blocking_control_unit(move || {
        let table = enumerate_interface_table().map_err(|error| error.to_string())?;
        table
            .interfaces
            .iter()
            .find_map(|interface| {
                interface
                    .ipv4_subnets
                    .iter()
                    .copied()
                    .find(|subnet| subnet.contains(gateway))
                    .map(|subnet| BoundInterface {
                        name: interface.name.clone(),
                        index: interface.index,
                        gateway_ip: gateway,
                        subnet: subnet.network(),
                        prefix_len: subnet.prefix_len(),
                    })
            })
            .ok_or_else(|| format!("no interface contains IGD gateway {gateway}"))
    })
    .await
    .map_err(|error| error.to_string())?
}

fn candidates_from_interface_table(
    port: u16,
    table: &InterfaceTable,
) -> (u16, Vec<LanCandidate>, Vec<PublicCandidate>) {
    let tailnet_interfaces: HashSet<&str> = table
        .interfaces
        .iter()
        .filter(|interface| interface.addresses.iter().copied().any(is_tailnet_address))
        .map(|interface| interface.name.as_str())
        .collect();
    let mut seen = HashSet::new();
    let mut lan = Vec::new();
    let mut public = Vec::new();

    // The control WebSocket's local address is not retained at this point, so
    // using it as a first-choice signal would require invasive connection-state
    // plumbing. Prefer the operating system's deprecation flag, then its known
    // default-route interface, before deterministic address order.
    //
    // Enumerate every interface. The default route ranks candidates but must not
    // admit them exclusively: a peer only dials LAN candidates on its own subnet,
    // and a non-default bridge can be that peer's only reachable link.
    for interface in &table.interfaces {
        let is_default_route = interface.name == table.default_interface;
        for &ip in &interface.addresses {
            // A bridge interface can hold its subnet's network address (all
            // host bits 0) or broadcast address (all host bits 1), and no peer
            // can dial either. Decide that from the interface's own netmask,
            // not from the address's last octet. /31 and /32 subnets have no
            // network or broadcast address (RFC 3021), so they are kept.
            if let IpAddr::V4(address) = ip {
                if interface
                    .ipv4_subnets
                    .iter()
                    .any(|subnet| subnet.address == address && subnet.is_network_or_broadcast())
                {
                    continue;
                }
            }
            // RFC 4941 privacy addresses rotate by design, so they cannot remain
            // dependable inbound dial candidates for either cloud discovery or mDNS.
            if interface.temporary_addresses.contains(&ip) || !seen.insert(ip) {
                continue;
            }
            let is_tailnet_interface = tailnet_interfaces.contains(interface.name.as_str());
            let (address_lan, address_public) = candidates_for_ip(ip, port, is_tailnet_interface);
            let is_deprecated = interface.deprecated_addresses.contains(&ip);
            lan.extend(
                address_lan
                    .into_iter()
                    .map(|candidate| (candidate, is_deprecated, is_default_route)),
            );
            public.extend(
                address_public
                    .into_iter()
                    .map(|candidate| (candidate, is_deprecated, is_default_route)),
            );
        }
    }

    lan.sort_by(|left, right| {
        (left.1, !left.2, left.0.addr.as_str()).cmp(&(right.1, !right.2, right.0.addr.as_str()))
    });
    public.sort_by(|left, right| {
        (left.1, !left.2, left.0.addr.as_str()).cmp(&(right.1, !right.2, right.0.addr.as_str()))
    });

    (
        port,
        lan.into_iter().map(|(candidate, _, _)| candidate).collect(),
        public
            .into_iter()
            .map(|(candidate, _, _)| candidate)
            .collect(),
    )
}

fn candidates_for_ip(
    ip: IpAddr,
    port: u16,
    is_tailnet_interface: bool,
) -> (Vec<LanCandidate>, Vec<PublicCandidate>) {
    let addr = SocketAddr::new(ip, port).to_string();
    // A tailnet CGNAT address goes out as `lan` (rdv-wire.md section 6.5.1):
    // the rendezvous accepts 100.64.0.0/10 there and refuses it as `public`.
    let lan = if (is_lan_advertisable(ip) || (is_tailnet_interface && is_carrier_grade_nat(ip)))
        && !is_link_local(ip)
    {
        vec![LanCandidate { addr: addr.clone() }]
    } else {
        Vec::new()
    };
    let public = if is_global_unicast(ip) {
        vec![PublicCandidate { addr }]
    } else {
        Vec::new()
    };
    (lan, public)
}

fn is_carrier_grade_nat(ip: IpAddr) -> bool {
    const CGNAT_NETWORK: u32 = (100 << 24) | (64 << 16);
    const CGNAT_MASK: u32 = 0xffc0_0000;

    matches!(ip, IpAddr::V4(v4) if u32::from(v4) & CGNAT_MASK == CGNAT_NETWORK)
}

fn is_tailnet_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(_) => false,
        IpAddr::V6(v6) => v6.octets()[..TAILNET_ULA_PREFIX.len()] == TAILNET_ULA_PREFIX,
    }
}

// Link-local addresses of either family are never advertised. An IPv4
// 169.254/16 address is self-assigned when DHCP failed, so nothing else on the
// segment can be assumed to share it; a peer that also self-assigned would pass
// its own-subnet filter and dial a dead address. IPv6 fe80:: needs a scope id
// the wire cannot carry. `is_lan_advertisable` still classifies both as LAN so
// the exclusion stays explicit here rather than hidden in the predicate.
fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

fn is_lan_advertisable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_unspecified() && (v4.is_private() || v4.is_link_local()),
        IpAddr::V6(v6) => {
            !v6.is_unspecified() && (v6.is_unicast_link_local() || v6.is_unique_local())
        }
    }
}

fn verify_signed_payload(
    pin: &AccountSigningKeyPin,
    key_id: &str,
    payload: &serde_json::Value,
    sig_hex: &str,
) -> Result<(), ControlError> {
    verify_payload_signature(pin, key_id, payload, sig_hex).map_err(|e| match e {
        EnvelopeVerificationError::AccountKeyMismatch { .. } => ControlError::AccountKeyMismatch,
        other => ControlError::BadSignature(other.to_string()),
    })
}

async fn send_client_message<W>(ws: &mut W, message: &ClientMessage) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let text = canonical_json(message).map_err(ControlError::Message)?;
    write_control_message(ws, Message::Text(text.into())).await
}

fn message_bytes(message: Message) -> Result<Vec<u8>, ControlError> {
    match message {
        Message::Text(text) => Ok(text.to_string().into_bytes()),
        Message::Binary(bytes) => Ok(bytes.to_vec()),
        Message::Ping(_) | Message::Pong(_) => Ok(Vec::new()),
        Message::Close(Some(frame))
            if frame.code == CloseCode::from(4003) && frame.reason == "device_token_expired" =>
        {
            Err(ControlError::CredentialExpired)
        }
        Message::Close(Some(frame)) if frame.code == CloseCode::from(4001) => {
            Err(ControlError::ServerRefused("close 4001 (revoked)"))
        }
        Message::Close(Some(frame)) if frame.code == CloseCode::from(4003) => Err(
            ControlError::ServerRefused("close 4003 (authentication refused)"),
        ),
        Message::Close(_) => Err(ControlError::Protocol("websocket closed".to_string())),
        Message::Frame(_) => Ok(Vec::new()),
    }
}

fn control_connect_error(error: tokio_tungstenite::tungstenite::Error) -> ControlError {
    if let tokio_tungstenite::tungstenite::Error::Http(response) = &error {
        let status = response.status().as_u16();
        if status == 401
            && response.body().as_ref().is_some_and(|body| {
                serde_json::from_slice::<Value>(body)
                    .ok()
                    .is_some_and(|body| body["error"] == "device_token_expired")
            })
        {
            return ControlError::CredentialExpired;
        }
        match status {
            401 => return ControlError::ServerRefused("HTTP 401 on the control upgrade"),
            403 => return ControlError::ServerRefused("HTTP 403 on the control upgrade"),
            426 => {
                return ControlError::ServerRefused(
                    "HTTP 426 on the control upgrade (no common rdv-wire version)",
                )
            }
            _ => {}
        }
    }
    ControlError::Protocol(format!("websocket connect: {error}"))
}

enum CredentialFileError {
    NotFound(String),
    Invalid(String),
}

impl CredentialFileError {
    fn into_string(self) -> String {
        match self {
            Self::NotFound(message) | Self::Invalid(message) => message,
        }
    }
}

fn load_credential_file(path: &Path) -> Result<RendezvousCredential, CredentialFileError> {
    match fs::metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(CredentialFileError::NotFound(format!(
                "could not stat rendezvous token '{}': {error}",
                path.display()
            )));
        }
        Err(error) => {
            return Err(CredentialFileError::Invalid(format!(
                "could not stat rendezvous token '{}': {error}",
                path.display()
            )));
        }
    }
    check_secret_file_permissions(path).map_err(CredentialFileError::Invalid)?;
    let raw = fs::read_to_string(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            CredentialFileError::NotFound(format!(
                "could not read rendezvous token '{}': {error}",
                path.display()
            ))
        } else {
            CredentialFileError::Invalid(format!(
                "could not read rendezvous token '{}': {error}",
                path.display()
            ))
        }
    })?;
    parse_credential_file(path, &raw).map_err(CredentialFileError::Invalid)
}

fn parse_credential_file(path: &Path, raw: &str) -> Result<RendezvousCredential, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        serde_json::from_str(trimmed).map_err(|e| {
            format!(
                "rendezvous credential '{}' is invalid JSON: {e}",
                path.display()
            )
        })
    } else {
        Err(format!(
            "rendezvous token '{}' is missing account_signing_key; rerun ck callosum login",
            path.display()
        ))
    }
}

pub fn load_credential(path: &Path) -> Result<RendezvousCredential, String> {
    #[cfg(test)]
    record_credential_load_thread(path);
    load_credential_file(path).map_err(CredentialFileError::into_string)
}

/// Load the credential on the blocking pool. The load stats, permission-checks,
/// reads and parses a file, so on an async worker a slow disk would also stall
/// every other task scheduled there, including control-session heartbeats.
async fn load_credential_off_worker(path: &Path) -> Result<RendezvousCredential, String> {
    let path = path.to_path_buf();
    blocking_control_unit(move || load_credential(&path))
        .await
        .map_err(|error| error.to_string())?
}

/// Which thread each credential load ran on, keyed by path, so a test can tell
/// whether a load ran on the async worker that awaited it.
#[cfg(test)]
static CREDENTIAL_LOAD_THREADS: std::sync::Mutex<Vec<(std::path::PathBuf, std::thread::ThreadId)>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
fn record_credential_load_thread(path: &Path) {
    CREDENTIAL_LOAD_THREADS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push((path.to_path_buf(), std::thread::current().id()));
}

#[cfg(test)]
fn credential_load_threads(path: &Path) -> Vec<std::thread::ThreadId> {
    CREDENTIAL_LOAD_THREADS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .filter(|(loaded, _)| loaded == path)
        .map(|(_, thread)| *thread)
        .collect()
}

pub(crate) fn selected_qr_credential_binding(path: &Path) -> Result<Option<String>, String> {
    match load_credential_file(path) {
        Ok(credential) => qr_binding(&credential).map(Some),
        Err(CredentialFileError::NotFound(_)) => Ok(None),
        Err(error) => Err(error.into_string()),
    }
}

fn qr_binding(credential: &RendezvousCredential) -> Result<String, String> {
    let account = decode_device_token_account_id(&credential.device_token)?;
    Ok(qr_binding_for_account(credential, &account))
}

fn qr_binding_for_account(credential: &RendezvousCredential, account: &str) -> String {
    #[cfg(test)]
    QR_BINDING_COMPUTATIONS.with(|count| count.set(count.get() + 1));
    let identity = serde_json::to_vec(&(account, &credential.account_signing_key))
        .expect("string tuple serializes");
    blake3::hash(&identity).to_hex().to_string()
}

// Counts binding hashes on this thread, so a single-threaded test can see how
// many signed frames recomputed it.
#[cfg(test)]
thread_local! {
    static QR_BINDING_COMPUTATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Read the enrolled account id without treating token expiry as account loss.
/// The bearer credential is reloaded for each call, so re-enrollment takes
/// effect without restarting the module.
pub fn account_id_from_credential_file(path: &Path) -> Result<Option<String>, String> {
    let credential = match load_credential_file(path) {
        Ok(credential) => credential,
        Err(CredentialFileError::NotFound(_)) => return Ok(None),
        Err(CredentialFileError::Invalid(error)) => return Err(error),
    };
    if credential.device_token.trim().is_empty() {
        return Ok(None);
    }
    decode_device_token_account_id(&credential.device_token).map(Some)
}

/// Read both enrollment pins from one credential snapshot, never from a refresh.
pub fn account_pin_from_credential_file(path: &Path) -> Result<Option<serde_json::Value>, String> {
    let credential = match load_credential_file(path) {
        Ok(credential) => credential,
        Err(CredentialFileError::NotFound(_)) => return Ok(None),
        Err(CredentialFileError::Invalid(error)) => return Err(error),
    };
    if credential.device_token.trim().is_empty() {
        return Ok(None);
    }
    let account_id = decode_device_token_account_id(&credential.device_token)?;
    Ok(Some(
        serde_json::json!({"account_id": account_id, "account_signing_key": credential.account_signing_key}),
    ))
}

pub fn write_credential(path: &Path, credential: &RendezvousCredential) -> Result<(), String> {
    let _writer = credential_writer(path)?;
    write_credential_locked(path, credential)
}

/// Mutate the latest credential rather than publishing a session's stale copy.
/// The stable sidecar lock also serializes daemon renewal with operator writes
/// across processes; locking the credential inode would not survive rename.
pub fn update_credential<F>(path: &Path, update: F) -> Result<(), String>
where
    F: FnOnce(&mut RendezvousCredential) -> Result<(), String>,
{
    let _writer = credential_writer(path)?;
    let mut current = load_credential(path)?;
    update(&mut current)?;
    write_credential_locked(path, &current)
}

fn credential_writer(path: &Path) -> Result<fs::File, String> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|e| format!("credential directory: {e}"))?;
    }
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    let mut options = fs::OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(name)
        .map_err(|e| format!("credential writer lock: {e}"))?;
    file.lock()
        .map_err(|e| format!("credential writer lock: {e}"))?;
    Ok(file)
}

fn write_credential_locked(path: &Path, credential: &RendezvousCredential) -> Result<(), String> {
    write_credential_locked_with(path, credential, protect_credential_file)
}

#[cfg(test)]
#[path = "rdv_control_shared_helpers_tests.rs"]
mod shared_helpers_tests;

fn write_credential_locked_with(
    path: &Path,
    credential: &RendezvousCredential,
    protect: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    let rendered = serde_json::to_vec_pretty(credential)
        .map_err(|e| format!("rendezvous credential serialization failed: {e}"))?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("could not create '{}': {e}", parent.display()))?;
        }
    }
    use fed_core::atomic_file::{AtomicFile, FileMode};

    let mut staged = AtomicFile::new(path, FileMode::OwnerOnly).map_err(|e| {
        format!(
            "could not create temporary credential for '{}': {e}",
            path.display()
        )
    })?;
    let temp = staged.temporary_path().to_owned();
    protect(&temp)?;
    staged
        .write_all(&rendered)
        .map_err(|e| format!("could not write '{}': {e}", temp.display()))?;
    staged.publish(false).map_err(|e| {
        format!(
            "could not replace '{}' with '{}': {e}",
            path.display(),
            temp.display()
        )
    })
}

fn check_secret_file_permissions(path: &Path) -> Result<(), String> {
    #[cfg(not(any(unix, windows)))]
    let _ = path;
    #[cfg(windows)]
    protect_credential_file(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::metadata(path)
            .map_err(|e| format!("could not stat rendezvous token '{}': {e}", path.display()))?;
        let mode = metadata.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(format!(
                "rendezvous token '{}' must have 0600 permissions (found {mode:o})",
                path.display()
            ));
        }
    }
    Ok(())
}

fn protect_credential_file(path: &Path) -> Result<(), String> {
    // Restrict the empty temporary file before writing bearer credentials.
    // On Windows the same primitive repairs inherited ACLs before a read.
    cortexkit_lease::protect_file(path).map_err(|e| {
        format!(
            "could not protect rendezvous token '{}': {e}",
            path.display()
        )
    })
}

fn parse_device_token_claims(token: &str) -> Result<DeviceTokenClaims, ControlError> {
    // Renewal reads the same token with the same decoder, so the control
    // session never dials with a token renewal would refuse to read, or the
    // reverse.
    crate::rdv_renew::decode_token_claims(token)
        .map_err(|defect| ControlError::Protocol(format!("invalid device token {defect}")))
}

/// Decode the account claim with the same schema as rendezvous control. Token
/// expiry is intentionally not checked because it ends cloud access, not the
/// identity of the account this device was enrolled into.
pub fn decode_device_token_account_id(token: &str) -> Result<String, String> {
    parse_device_token_claims(token)
        .map(|claims| claims.account_id)
        .map_err(|error| format!("{error}"))
}

fn decode_device_token_claims(token: &str) -> Result<DeviceTokenClaims, ControlError> {
    // The expiry is parsed for shape only. It is never compared with local
    // time: rdv-wire.md leaves expiry to the service, and a device clock that
    // runs fast would otherwise refuse to dial with a token the service still
    // accepts, and no renewal would follow.
    let claims = parse_device_token_claims(token)
        .map_err(|error| ControlError::LocalCredential(error.to_string()))?;
    claims.expires_at_ms.parse_u64().map_err(|_| {
        ControlError::LocalCredential("invalid device token expires_at_ms".to_string())
    })?;
    Ok(claims)
}

fn mint_offer_nonce() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill(&mut bytes);
    hex::encode(bytes)
}

fn lower_pubkey_initiates(local: PublicKey, peer: PublicKey) -> bool {
    fed_core::rdv::lower_pubkey_initiates(local, peer)
}

/// The delay before retrying a connect_request a peer has now left unanswered
/// `unanswered` times in a row. The first retry follows the request's expiry
/// at once, as a single lost offer is common; later ones wait twice as long
/// each time, up to the cap.
fn unanswered_request_retry_delay(unanswered: u32) -> Duration {
    if unanswered <= 1 {
        return Duration::ZERO;
    }
    let doublings = (unanswered - 2).min(16);
    REQUEST_RETRY_TTL
        .saturating_mul(1 << doublings)
        .min(UNANSWERED_REQUEST_BACKOFF_CAP)
}

// Other modules' tests share this module's mark-based log reader and its one
// process-wide sink. A second global subscriber would fight over the sink.
// The `fault-hooks` gate (not bare `test`) is what lets the `ck-callosum`
// binary's own unit tests reach the same sink: the binary links the library
// without `cfg(test)`, and the self dev-dependency turns the feature on for
// every test build without touching production builds.
#[cfg(test)]
pub(crate) use test_log::{install_test_logger, test_records_since};

/// Process-wide `tracing` sink for unit tests, shared by every test module
/// (and by the `ck-callosum` binary's tests) in this crate's test builds.
///
/// A test installs the sink once and reads only what was recorded after its
/// own mark. Reads never remove lines: every test in the binary shares this
/// sink and tests run in parallel, so a reading test that cleared the log
/// would take lines another test had emitted but not yet read. Other tests'
/// lines can still appear after a mark, so assertions match on content unique
/// to the test (a peer fingerprint, a name).
///
/// DEBUG is captured only from our own component targets (no `::` in the
/// target): dependency chatter through the `tracing` facade stays out, while
/// the DEBUG lines under test are all emitted with explicit short targets.
#[cfg(any(test, feature = "fault-hooks"))]
pub mod test_log {
    /// One captured `tracing` event: its target, severity and rendered message.
    #[derive(Clone, Debug)]
    pub struct TestLogRecord {
        pub target: String,
        pub level: tracing::Level,
        pub message: String,
    }

    /// A process-wide sink that records every event the filter keeps, so tests
    /// can assert on what the control path SAYS. It is installed as the GLOBAL
    /// subscriber because the lines under test may be emitted from spawned
    /// tasks on other threads, which a thread-scoped subscriber would miss.
    static TEST_LOG: std::sync::Mutex<Vec<TestLogRecord>> = std::sync::Mutex::new(Vec::new());

    struct TestLogLayer;

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for TestLogLayer {
        fn enabled(
            &self,
            metadata: &tracing::Metadata<'_>,
            _context: tracing_subscriber::layer::Context<'_, S>,
        ) -> bool {
            if metadata.is_span() || *metadata.level() <= tracing::Level::INFO {
                return true;
            }
            // Our components log with explicit short targets (`runtime`,
            // `callosum`, ...); dependency crates carry their module path
            // (`hyper::...`), which always contains `::`.
            *metadata.level() == tracing::Level::DEBUG && !metadata.target().contains("::")
        }

        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _context: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut message = MessageVisitor(String::new());
            event.record(&mut message);
            TEST_LOG.lock().unwrap().push(TestLogRecord {
                target: event.metadata().target().to_owned(),
                level: *event.metadata().level(),
                message: message.0,
            });
        }
    }

    /// Collects the `message` field, which is where `tracing`'s macros put
    /// the formatted text.
    struct MessageVisitor(String);

    impl tracing::field::Visit for MessageVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}");
            }
        }
    }

    /// Installs the sink once and returns the current end of the shared log.
    /// A test reads only what was recorded after its own mark.
    pub fn install_test_logger() -> usize {
        use tracing_subscriber::layer::SubscriberExt;
        static INSTALL: std::sync::Once = std::sync::Once::new();
        // Only the first caller installs; every later caller shares the same
        // static sink, so parallel tests all capture into TEST_LOG.
        INSTALL.call_once(|| {
            let subscriber = tracing_subscriber::Registry::default().with(TestLogLayer);
            tracing::subscriber::set_global_default(subscriber)
                .expect("no other global subscriber in the unit-test binary");
        });
        TEST_LOG.lock().unwrap().len()
    }

    pub fn test_records_since(mark: usize) -> Vec<TestLogRecord> {
        TEST_LOG.lock().unwrap()[mark..].to_vec()
    }

    #[cfg(test)]
    pub(crate) fn test_log_since(mark: usize) -> Vec<String> {
        test_records_since(mark)
            .into_iter()
            .map(|record| record.message)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    mod device_notices {
        include!("rdv_control_device_notices_tests.rs");
    }
    mod devices_read_lan_order {
        include!("rdv_control_devices_read_tests.rs");
    }

    mod snapshot_retention {
        include!("rdv_snapshot_retention_tests.rs");
    }
    // Candidate availability has a separate suite because its health is distinct
    // from both rendezvous control and interface-enumeration failures.
    mod candidate_health {
        include!("rdv_control_candidate_health_tests.rs");
    }
    // The service, not the device clock, decides credential expiry; failures
    // that retrying cannot fix reach health. Kept in its own file.
    mod credential_clock {
        include!("rdv_control_credential_tests.rs");
    }
    // Where repeated control work runs and what the first candidate
    // advertisement waits for. Kept in its own file.
    mod startup_cost {
        include!("rdv_control_startup_cost_tests.rs");
    }
    // Session sequencing, signaling correlation and refusal handling on the
    // control socket. Kept in its own file.
    mod session_protocol {
        include!("rdv_control_session_protocol_tests.rs");
    }

    async fn run_control_session(
        shared: Arc<Shared>,
        runtime: Arc<RendezvousRuntime>,
        config: &fed_core::profile::RendezvousConfig,
        relay_requests: &mut RelayControlReceiver,
        candidate_updates: &mut watch::Receiver<CandidateSet>,
    ) -> Result<(), ControlError> {
        run_control_session_with_health(
            shared,
            runtime,
            config,
            relay_requests,
            candidate_updates,
            &mut None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn test_authenticated_control_session<W, E>(
        ws: &mut W,
        shared: &Arc<Shared>,
        runtime: &Arc<RendezvousRuntime>,
        config: &fed_core::profile::RendezvousConfig,
        credential: &RendezvousCredential,
        claims: &DeviceTokenClaims,
        challenge: ChallengeBody,
        reconnect_generation: u64,
        relay_requests: &mut RelayControlReceiver,
        candidate_updates: &mut watch::Receiver<CandidateSet>,
    ) -> Result<(), ControlError>
    where
        W: Sink<Message> + Stream<Item = Result<Message, E>> + Unpin,
        W::Error: fmt::Display,
        E: fmt::Display,
    {
        run_authenticated_control_session(
            ws,
            shared,
            runtime,
            config,
            credential,
            claims,
            challenge,
            reconnect_generation,
            relay_requests,
            candidate_updates,
            &mut None,
        )
        .await
    }

    fn parse_strict_signed_payload(value: Value) -> Result<ParsedSignedPayload, MessageError> {
        fed_core::rdv::message::parse_signed_payload_value(value).map(|payload| {
            ParsedSignedPayload {
                payload,
                dropped_registry_rows: Vec::new(),
            }
        })
    }

    impl PendingRelayGrants {
        /// Routes a grant and delivers it to its waiter in one synchronous
        /// step, running `capture_receipt` inline.
        fn grant<F>(
            &mut self,
            ticket: RelayGrantTicket,
            of_seq: Option<&str>,
            capture_receipt: F,
        ) -> Option<RelayGrantTicket>
        where
            F: FnOnce(&mut RelayGrantTicket),
        {
            match self.route(ticket, of_seq) {
                GrantRoute::Waiter(mut waiter) => {
                    capture_receipt(&mut waiter.ticket);
                    waiter.deliver();
                    None
                }
                GrantRoute::Unsolicited(ticket) => Some(ticket),
                GrantRoute::Discarded => None,
            }
        }
    }

    async fn assert_blocking_unit_keeps_heartbeat_running<F, Fut>(run: F)
    where
        F: FnOnce(Box<dyn FnOnce() + Send>) -> Fut,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let async_thread = std::thread::current().id();
        let (entered, waiting) = tokio::sync::oneshot::channel();
        let (release, gate) = std::sync::mpsc::channel();
        let task = tokio::spawn(run(Box::new(move || {
            assert_ne!(
                std::thread::current().id(),
                async_thread,
                "blocking control work must not occupy the async heartbeat thread"
            );
            entered.send(()).unwrap();
            gate.recv().unwrap();
        })));
        let progress = tokio::time::timeout(Duration::from_secs(30), async {
            waiting.await.unwrap();
            tokio::spawn(async { 1 }).await.unwrap()
        })
        .await;
        // Release even after a failed heartbeat so a failed test cannot strand a worker.
        let _ = release.send(());
        assert_eq!(progress.unwrap(), 1);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn candidate_enumeration_wait_does_not_block_control_heartbeat() {
        assert_blocking_unit_keeps_heartbeat_running(|gate| async move {
            enumerate_local_candidates_with(move || {
                gate();
                Ok(CandidateSet::empty())
            })
            .await
            .unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn receipt_store_wait_does_not_block_control_heartbeat() {
        let (root, shared, runtime) = test_runtime("receipt-heartbeat");
        let receipt_shared = Arc::clone(&shared);
        assert_blocking_unit_keeps_heartbeat_running(move |gate| async move {
            handle_join_receipt_with(
                &receipt_shared,
                &DeviceJoinedReceipt {
                    server_seq: DecimalString::from(1),
                    join_event_id: "receipt-heartbeat".into(),
                },
                gate,
            )
            .await
            .unwrap();
        })
        .await;
        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn relay_grant_of_seq_is_extracted_by_single_decode() {
        let wire = serde_json::json!({
            "type": "relay_grant", "server_seq": "8", "of_seq": "7",
            "pipe_id": "pipe", "relay_url": "wss://relay.example/v1/pipe/pipe",
            "pipe_token": "dummy-token", "side": "a", "peer": "00".repeat(32),
            "issued_at_ms": "1000", "expires_at_ms": "61000"
        });
        let ServerMessage::RelayGrant(grant) =
            parse_server_message(&serde_json::to_vec(&wire).unwrap()).unwrap()
        else {
            panic!("expected typed grant");
        };
        assert_eq!(
            serde_json::to_value(&grant).unwrap().get("of_seq"),
            Some(&Value::String("7".into())),
            "typed grant must retain of_seq from the message decode"
        );
        let peer = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) = test_runtime("typed-grant-sequence");
        let credential = RendezvousCredential {
            device_token: "unused-test-token".into(),
            account_signing_key: AccountSigningKeyPair::from_seed("key", [1; 32]).pin(),
            device_joined: Vec::new(),
            acked_device_fingerprints: Vec::new(),
            tombstones: Vec::new(),
        };
        let claims = DeviceTokenClaims {
            account_id: "account".into(),
            x25519_pubkey_hex: shared.keypair.public().to_hex(),
            token_id: "token".into(),
            token_version: "1".into(),
            expires_at_ms: DecimalString::from(4_102_444_800_000_u64),
        };
        let config = fed_core::profile::RendezvousConfig {
            account: true,
            control_url: "wss://control.example/v1/ws".into(),
            relay_base_url: "wss://relay.example".into(),
            allow_insecure_relay: false,
            device_token_path: PathBuf::from("/tmp/unused-typed-grant"),
        };
        let (response, mut receive) = tokio::sync::oneshot::channel();
        let mut pending = PendingRelayGrants::new();
        assert!(pending
            .insert(DecimalString::from(7), RelayOpenRequest { peer, response })
            .is_ok());
        let mut state = SessionState::new();
        assert_eq!(
            state.observe_server_frame(Some(1), true, b"snapshot"),
            CursorAction::Process
        );
        let mut sink = RecordingSink::default();
        for (server_seq, typed_seq, raw_seq) in [(2, "6", "7"), (3, "7", "6")] {
            let mut grant = grant.clone();
            grant.server_seq = DecimalString::from(server_seq as u64);
            grant.peer = peer.to_hex();
            grant.of_seq = Some(typed_seq.into());
            // Raw bytes remain available for replay detection, not another grant decode.
            let raw = serde_json::to_vec(&serde_json::json!({"of_seq": raw_seq})).unwrap();
            handle_server_message(
                &mut sink,
                ControlSessionContext {
                    shared: &shared,
                    runtime: &runtime,
                    config: &config,
                    credential: &credential,
                    claims: &claims,
                },
                &mut state,
                &mut pending,
                ServerMessage::RelayGrant(grant),
                &raw,
            )
            .await
            .unwrap();
            if typed_seq == "6" {
                assert!(
                    pending.by_seq.contains_key("7"),
                    "stale typed of_seq must not complete a different waiter"
                );
                assert!(matches!(
                    receive.try_recv(),
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                ));
            }
        }
        let ticket = receive.await.unwrap().unwrap();
        assert_eq!(ticket.grant.of_seq.as_deref(), Some("7"));
        assert!(ticket.receipt.relay_attempt_row_id().is_some());
        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }
    use super::*;

    #[tokio::test]
    async fn advertiser_refresh_cancellation_interrupts_mute_soap_request() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/control", listener.local_addr().unwrap());
        let shutdown = CancellationToken::new();
        let (seen, received) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            use tokio::io::AsyncReadExt;
            let mut bytes = [0; 1024];
            assert!(socket.read(&mut bytes).await.unwrap() > 0);
            let _ = seen.send(());
            std::future::pending::<()>().await;
        });
        let cancellation = shutdown.clone();
        let task = tokio::spawn(async move {
            advertiser_refresh(&cancellation, async {
                let _ = reqwest::Client::new()
                    .post(url)
                    .body("<SOAP request />")
                    .send()
                    .await;
            })
            .await
        });
        received.await.unwrap();
        shutdown.cancel();
        let result = tokio::time::timeout(Duration::from_secs(30), task).await;
        server.abort();
        let _ = server.await;
        assert!(
            result.is_ok(),
            "advertiser cancellation must interrupt an in-progress SOAP refresh"
        );
        assert!(!result.unwrap().unwrap());
    }
    use std::{
        cell::Cell,
        convert::Infallible,
        future::Future,
        path::PathBuf,
        pin::Pin,
        sync::atomic::{AtomicBool, Ordering},
        task::{Context, Poll},
    };

    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use fed_core::{
        identity::DeviceKeypair,
        profile::Profile,
        rdv::{
            parse_client_message, AccountSigningKeyPair, CandidateKind, CandidateProvenance,
            ConnectAccepted, ConnectOffer, DeviceJoined, EpochPush, EpochPushClaims,
            EpochPushReason, HelloChallenge, LocalTombstoneRecord, RawSignedEnvelope, Refusal,
            RegistryChange, RegistryDelta, RegistryRow, RegistrySnapshot, RelayGrant,
            SignedEnvelope, Tombstone,
        },
    };
    use futures_util::{Sink, SinkExt};
    use tokio::{net::TcpListener, time::timeout};
    use tokio_tungstenite::{
        accept_hdr_async,
        tungstenite::handshake::server::{ErrorResponse, Request, Response},
    };
    use tokio_util::sync::CancellationToken;

    use crate::{
        roster::{OrgMembership, Provenance, RosterEntry},
        runtime::{build_runtimes_with_control, EpochPushDisposition, HealthState},
        store::{
            rdv_cli_begin_pairing_ceremony, rdv_cli_confirm_pairing_ceremony,
            rdv_cli_upsert_pairing_window, FaultPoint, FedStore, RdvPairingConfirmationOutcome,
        },
        subc::{CatalogClient, ConsumerDispatchShared},
    };

    mod tombstone_ack {
        include!("rdv_control_tombstone_tests.rs");
    }

    async fn mock_capabilities_server(
        status: u16,
    ) -> (String, tokio::task::JoinHandle<(String, serde_json::Value)>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let header_end = loop {
                let mut chunk = [0; 2048];
                let count = socket.read(&mut chunk).await.unwrap();
                assert_ne!(count, 0, "client closed before sending the request");
                bytes.extend_from_slice(&chunk[..count]);
                let Some(header_end) = bytes.windows(4).position(|window| window == b"\r\n\r\n")
                else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&bytes[..header_end]);
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if bytes.len() >= header_end + 4 + content_length {
                    break header_end;
                }
            };
            let headers = String::from_utf8_lossy(&bytes[..header_end]).into_owned();
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            let body_start = header_end + 4;
            let body = serde_json::from_slice(&bytes[body_start..body_start + content_length])
                .expect("capabilities request must contain JSON");
            let (reason, response_body) = if status == 404 {
                ("Not Found", "")
            } else {
                ("OK", r#"{"ok":true}"#)
            };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                response_body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            (headers, body)
        });
        (address, task)
    }

    #[tokio::test]
    async fn missing_fed_serve_capability_is_announced_with_sorted_union() {
        let (base, server) = mock_capabilities_server(200).await;
        let mut state = SessionState::new();
        let local_pubkey = DeviceKeypair::generate().unwrap().public();
        let mut peer_row = registry_row(DeviceKeypair::generate().unwrap().public(), Vec::new());
        peer_row.capabilities = vec![FED_SERVE_CAPABILITY.to_string()];
        let mut self_row = registry_row(local_pubkey, Vec::new());
        self_row.capabilities = vec!["alpha".to_string(), "z-other".to_string()];
        let rows = [peer_row, self_row];
        let current = registry_self_row_capabilities(&rows, local_pubkey)
            .expect("snapshot must locate this device's row");
        let request = maybe_announce_capabilities(
            &mut state,
            &current,
            &format!("ws://{}/v1/ws", base.trim_start_matches("http://")),
            "device-token-test",
            &CancellationToken::new(),
        )
        .expect("missing fed-serve must schedule a PUT");
        assert!(
            maybe_announce_capabilities(
                &mut state,
                &current,
                &format!("ws://{}/v1/ws", base.trim_start_matches("http://")),
                "device-token-test",
                &CancellationToken::new(),
            )
            .is_none(),
            "a session must schedule at most one PUT"
        );

        let (headers, body) = server.await.unwrap();
        request.await.unwrap();
        let lower_headers = headers.to_ascii_lowercase();
        assert!(lower_headers.starts_with("put /v1/device/capabilities http/1.1"));
        assert!(lower_headers.contains("authorization: bearer device-token-test"));
        assert_eq!(
            body["capabilities"],
            serde_json::json!(["alpha", "device-approval-v1", "fed-serve", "z-other"])
        );
    }

    #[test]
    fn existing_reader_and_fed_serve_capabilities_need_no_announcement() {
        let mut state = SessionState::new();
        let local_pubkey = DeviceKeypair::generate().unwrap().public();
        let mut peer_row = registry_row(DeviceKeypair::generate().unwrap().public(), Vec::new());
        peer_row.capabilities = vec!["alpha".to_string()];
        let mut self_row = registry_row(local_pubkey, Vec::new());
        self_row.capabilities = vec![
            DEVICE_APPROVAL_CAPABILITY.to_string(),
            FED_SERVE_CAPABILITY.to_string(),
        ];
        let rows = [peer_row, self_row];
        let current = registry_self_row_capabilities(&rows, local_pubkey)
            .expect("snapshot must locate this device's row");
        assert!(maybe_announce_capabilities(
            &mut state,
            &current,
            "https://control.example/v1/ws",
            "device-token-test",
            &CancellationToken::new(),
        )
        .is_none());
        assert!(state.capability_update_checked);
    }

    #[tokio::test]
    async fn capabilities_404_is_harmless_to_the_control_session() {
        let (base, server) = mock_capabilities_server(404).await;
        let mut state = SessionState::new();
        let request = maybe_announce_capabilities(
            &mut state,
            &[],
            &format!("ws://{}/v1/ws", base.trim_start_matches("http://")),
            "device-token-test",
            &CancellationToken::new(),
        )
        .expect("missing fed-serve must schedule a PUT");
        server.await.unwrap();
        request.await.unwrap();
        assert_eq!(state.next_seq().unwrap().as_str(), "1");
    }

    /// Replays the reconnect loop's backoff arithmetic (minus jitter) over a
    /// series of session lengths, returning the base wait before each redial.
    fn backoff_waits(sessions: &[(bool, Duration)]) -> Vec<Duration> {
        let mut backoff = CONTROL_BACKOFF_INITIAL;
        let mut waits = Vec::new();
        for &(ended_ok, lasted) in sessions {
            backoff = backoff_after_session(backoff, ended_ok, lasted);
            waits.push(backoff);
            backoff = (backoff * 2).min(CONTROL_BACKOFF_CAP);
        }
        waits
    }

    #[test]
    fn a_reset_after_a_long_healthy_session_redials_quickly() {
        // A failure streak first, ratcheting the backoff up to the cap.
        let mut sessions = vec![(false, Duration::from_secs(2)); 8];
        // Then hours of healthy service that end in a network reset.
        sessions.push((false, Duration::from_secs(3 * 3600)));
        let waits = backoff_waits(&sessions);
        assert_eq!(waits[7], CONTROL_BACKOFF_CAP, "the streak reaches the cap");
        assert_eq!(
            waits[8], CONTROL_BACKOFF_INITIAL,
            "a reset after a long healthy session must not wait out the old streak"
        );
        // A fast clean EOF is a failure loop too, not proof of health.
        assert_eq!(
            backoff_after_session(CONTROL_BACKOFF_CAP, true, Duration::ZERO),
            CONTROL_BACKOFF_CAP
        );
        assert_eq!(
            backoff_after_session(CONTROL_BACKOFF_CAP, true, CONTROL_HEALTHY_SESSION),
            CONTROL_BACKOFF_INITIAL
        );
    }

    #[test]
    fn sessions_evicted_by_a_twin_daemon_still_back_off_to_the_cap() {
        // Two daemons sharing a device key evict each other within the
        // jittered cap, so each session is short and the backoff must keep
        // climbing rather than reset into a hot loop.
        let evicted = (false, CONTROL_BACKOFF_CAP.mul_f64(1.2));
        let waits = backoff_waits(&[evicted; 10]);
        assert_eq!(waits[0], CONTROL_BACKOFF_INITIAL);
        assert!(
            waits.windows(2).all(|w| w[1] >= w[0]),
            "never resets: {waits:?}"
        );
        assert_eq!(*waits.last().unwrap(), CONTROL_BACKOFF_CAP);
        // At the threshold itself the session counts as healthy.
        assert_eq!(
            backoff_after_session(CONTROL_BACKOFF_CAP, false, CONTROL_HEALTHY_SESSION),
            CONTROL_BACKOFF_INITIAL
        );
        assert_eq!(
            backoff_after_session(
                CONTROL_BACKOFF_CAP,
                false,
                CONTROL_HEALTHY_SESSION - Duration::from_millis(1)
            ),
            CONTROL_BACKOFF_CAP
        );
    }

    #[tokio::test]
    async fn control_4008_and_closed_inputs_preserve_failure_backoff() {
        let (root, shared, runtime) = test_runtime("control-failure-backoff");
        let account_key = AccountSigningKeyPair::from_seed("account-test", [7; 32]);
        // A closed candidate producer no longer ends the session; see
        // `session_protocol::closed_candidate_producer_keeps_the_session_and_reports_health`.
        for case in ["4008", "relay", "eof"] {
            let (relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
            let (_candidate_sender, mut candidate_updates) = watch::channel(CandidateSet::empty());
            let (credential, claims, config, challenge) =
                authenticated_session_inputs(&shared, &account_key);
            let mut socket = if case == "4008" {
                ScriptedControlSocket::replay(vec![Message::Close(Some(
                    tokio_tungstenite::tungstenite::protocol::CloseFrame {
                        code: CloseCode::from(4008),
                        reason: "internal failure".into(),
                    },
                ))])
            } else if case == "eof" {
                ScriptedControlSocket::replay(vec![])
            } else {
                ScriptedControlSocket::silent()
            };
            if case == "relay" {
                drop(relay_handle);
            }
            let outcome = test_authenticated_control_session(
                &mut socket,
                &shared,
                &runtime,
                &config,
                &credential,
                &claims,
                challenge,
                runtime.begin_control_reconnect(),
                &mut relay_requests,
                &mut candidate_updates,
            )
            .await;
            let waits = backoff_waits(&[(outcome.is_ok(), Duration::ZERO); 8]);
            if case != "eof" {
                assert!(
                    outcome.is_err(),
                    "{case}: an unexpected control close is a failure"
                );
            }
            assert_eq!(
                *waits.last().unwrap(),
                CONTROL_BACKOFF_CAP,
                "{case}: fast failures must escalate to the cap"
            );
            assert_eq!(
                backoff_after_session(
                    CONTROL_BACKOFF_CAP,
                    outcome.is_ok(),
                    CONTROL_HEALTHY_SESSION
                ),
                CONTROL_BACKOFF_INITIAL
            );
        }
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn pending_relay_ttl_reports_timeout_while_control_remains_connected() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let (response, receive) = tokio::sync::oneshot::channel();
        let mut pending = PendingRelayGrants::new();
        assert!(pending
            .insert(
                DecimalString::new("1").unwrap(),
                RelayOpenRequest { peer, response }
            )
            .is_ok());
        pending.by_seq.get_mut("1").unwrap().2 = Instant::now();
        pending.prune_expired();
        let error = receive.await.unwrap().unwrap_err();
        assert_eq!(
            error.to_string(),
            "rendezvous relay grant wait expired",
            "healthy control TTL is a timeout, not disconnection"
        );
        assert!(matches!(error, RelayControlError::GrantWaitExpired));
        assert!(pending.by_seq.is_empty());
        assert!(pending.by_peer.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn long_connected_clean_eof_resets_backoff_after_authentication() {
        let (root, shared, runtime) = test_runtime("healthy-clean-eof");
        let key = AccountSigningKeyPair::from_seed("account-test", [11; 32]);
        let (credential, claims, config, challenge) = authenticated_session_inputs(&shared, &key);
        let (_relay, mut relay_requests) = crate::rdv_relay::relay_control_channel();
        let (_sender, mut updates) = watch::channel(CandidateSet::empty());
        let mut socket = ScriptedControlSocket::ponging(Duration::ZERO, 10);
        let mut healthy_since = None;
        run_authenticated_control_session(
            &mut socket,
            &shared,
            &runtime,
            &config,
            &credential,
            &claims,
            challenge,
            runtime.begin_control_reconnect(),
            &mut relay_requests,
            &mut updates,
            &mut healthy_since,
        )
        .await
        .unwrap();
        let connected_for = healthy_since.unwrap().elapsed();
        assert!(connected_for >= CONTROL_HEALTHY_SESSION);
        assert_eq!(
            backoff_after_session(CONTROL_BACKOFF_CAP, true, connected_for),
            CONTROL_BACKOFF_INITIAL
        );
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    // When the service reports the credential expired and renewal is refused
    // for good, recovery waits for an operator to replace the credential and
    // resumes as soon as one appears. The service's 401 or 4003 starts this
    // wait; a token's expiry in the local past no longer does (it dials, see
    // `credential_clock::locally_expired_credential_still_dials`), so the wait
    // is driven directly here.
    #[tokio::test(start_paused = true)]
    async fn expired_credential_wait_resumes_on_replacement_and_observes_shutdown() {
        use crate::rdv_renew::tests::{reply, token, Harness};
        for replace in [true, false] {
            let harness = Harness::new(-1);
            harness.http.push(Ok(reply(
                401,
                serde_json::json!({"error":"device_removed"}),
            )));
            let shutdown = tokio_util::sync::CancellationToken::new();
            let renewal = Arc::clone(&harness.renewal);
            let path = harness.path.clone();
            let cancel = shutdown.clone();
            let task = tokio::spawn(async move {
                resume_after_credential_expired(&renewal, &path, &cancel).await
            });
            // Tokio time is paused, so wait in wall-clock time for the
            // refused renewal while its blocking credential read runs.
            let http = Arc::clone(&harness.http);
            tokio::task::spawn_blocking(move || {
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                while http.count() != 1 && std::time::Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(1));
                }
            })
            .await
            .unwrap();
            tokio::time::advance(CONTROL_BACKOFF_CAP * 3).await;
            assert!(!task.is_finished(), "terminal refusal must wait");
            assert_eq!(harness.http.count(), 1, "terminal refusal must not retry");
            if replace {
                let mut replacement = harness.original.clone();
                replacement.device_token =
                    token(&harness.keypair, 1_800_000_000_000 + 90 * 86_400_000);
                write_credential(&harness.path, &replacement).unwrap();
                tokio::time::advance(ACK_OUTBOX_POLL_INTERVAL).await;
                assert!(
                    timeout(Duration::from_secs(10), task)
                        .await
                        .expect("replacement must resume dialing")
                        .unwrap(),
                    "a replaced credential resumes dialing"
                );
            } else {
                shutdown.cancel();
                assert!(
                    !timeout(Duration::from_secs(10), task)
                        .await
                        .expect("credential wait must observe shutdown")
                        .unwrap(),
                    "shutdown ends the wait without resuming"
                );
            }
        }
    }

    #[tokio::test]
    async fn cloud_vendored_renewal_websocket_vector() {
        use crate::rdv_renew::tests::{cloud_vectors, vector_harness, vector_reply};
        let fixture = cloud_vectors();
        let close = &fixture["websocket"];
        let message = Message::Close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
            code: CloseCode::from(u16::try_from(close["code"].as_u64().unwrap()).unwrap()),
            reason: close["reason"].as_str().unwrap().into(),
        }));
        assert!(
            matches!(message_bytes(message), Err(ControlError::CredentialExpired)),
            "CLOUD WebSocket expiry must enter renewal, not plain auth failure"
        );
        let h = vector_harness(&fixture);
        for step in ["challenge", "renew"] {
            let vector = fixture["vectors"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["step"] == step && v["name"] == "accepted")
                .unwrap();
            h.http.push(Ok(vector_reply(vector)));
        }
        let shutdown = tokio_util::sync::CancellationToken::new();
        assert!(timeout(
            Duration::from_secs(10),
            resume_after_credential_expired(&h.renewal, &h.path, &shutdown)
        )
        .await
        .expect("CLOUD expiry recovery must not wait for manual replacement"));
        assert_eq!(
            h.http.count(),
            2,
            "CLOUD close must drive a real renewal exchange"
        );
        assert_ne!(
            load_credential(&h.path).unwrap().device_token,
            h.original.device_token
        );
        println!("CLOUD renewal-vectors-v1: WebSocket 4003 device_token_expired recovery passed");
    }

    #[tokio::test(start_paused = true)]
    async fn expired_renewal_resumes_dialing_and_terminal_refusal_waits() {
        use crate::rdv_renew::tests::{reply, Harness};
        let harness = Harness::new(-1);
        let replacement = harness.success();
        let shutdown = tokio_util::sync::CancellationToken::new();
        assert!(timeout(
            Duration::from_secs(10),
            resume_after_credential_expired(&harness.renewal, &harness.path, &shutdown,)
        )
        .await
        .expect("expired-state renewal must resume dialing"));
        assert_eq!(
            harness.http.count(),
            2,
            "expired state must attempt renewal before waiting"
        );
        assert_eq!(
            load_credential(&harness.path).unwrap().device_token,
            replacement
        );

        let harness = Harness::new(-1);
        harness.http.push(Ok(reply(
            401,
            serde_json::json!({"error":"device_removed"}),
        )));
        let renewal = Arc::clone(&harness.renewal);
        let path = harness.path.clone();
        let cancel = shutdown.clone();
        let task =
            tokio::spawn(
                async move { resume_after_credential_expired(&renewal, &path, &cancel).await },
            );
        // Tokio time is paused here, so use a wall-clock bound while the blocking credential load runs.
        let http = Arc::clone(&harness.http);
        tokio::task::spawn_blocking(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while http.count() != 1 && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
        })
        .await
        .expect("HTTP request wait task must complete");
        assert_eq!(harness.http.count(), 1);
        tokio::time::advance(ACK_OUTBOX_POLL_INTERVAL * 3).await;
        assert!(
            !task.is_finished(),
            "terminal refusal must retain the replacement wait"
        );
        assert_eq!(
            harness.http.count(),
            1,
            "terminal refusal must not renew again"
        );
        shutdown.cancel();
        assert!(
            !task.await.unwrap(),
            "credential wait must observe shutdown"
        );
    }

    #[test]
    fn expired_control_close_and_http_401_are_classified_precisely() {
        use tokio_tungstenite::tungstenite::protocol::CloseFrame;
        for (code, reason, expired) in [
            (4003, "device_token_expired", true),
            (4003, "auth_failed", false),
            (4001, "revoked", false),
            (4001, "device_token_expired", false),
        ] {
            let error = message_bytes(Message::Close(Some(CloseFrame {
                code: CloseCode::from(code),
                reason: reason.into(),
            })))
            .unwrap_err();
            assert_eq!(
                matches!(error, ControlError::CredentialExpired),
                expired,
                "{code} {reason}"
            );
        }
        for (status, code, expired) in [
            (401, "device_token_expired", true),
            (401, "revoked", false),
            (403, "device_token_expired", false),
        ] {
            let response = tokio_tungstenite::tungstenite::http::Response::builder()
                .status(status)
                .body(Some(
                    serde_json::to_vec(&serde_json::json!({"error":code})).unwrap(),
                ))
                .unwrap();
            assert_eq!(
                matches!(
                    control_connect_error(tokio_tungstenite::tungstenite::Error::Http(response)),
                    ControlError::CredentialExpired
                ),
                expired
            );
        }
    }

    /// Every production function in `source` that calls `ws.send(` directly,
    /// sorted. Everything from the last test module on is skipped, and so is a
    /// helper gated by its own `#[cfg(test)]`.
    fn raw_control_write_sites(source: &str) -> Vec<String> {
        let boundary = source
            .rfind("\n#[cfg(test)]\nmod tests {")
            .expect("last test module boundary");
        let production = &source[..boundary];

        let raw_write = "ws.send(";
        let mut sites: Vec<String> = Vec::new();
        for (offset, _) in production.match_indices(raw_write) {
            let fn_offset = production[..offset]
                .rfind("fn ")
                .expect("every raw control write sits inside a named function");
            let name: String = production[fn_offset + 3..]
                .chars()
                .take_while(|character| character.is_alphanumeric() || *character == '_')
                .collect();
            assert!(
                !name.is_empty(),
                "could not name the function containing a raw control write"
            );

            // A test-gated helper can precede the test module. Its raw write
            // cannot execute in a production build, so omit it from this set.
            let fn_line_start = production[..fn_offset]
                .rfind('\n')
                .map_or(0, |line| line + 1);
            let test_gated = production[..fn_line_start]
                .lines()
                .rev()
                .take_while(|line| {
                    let line = line.trim();
                    line.starts_with('#') || line.starts_with("///") || line.starts_with("//")
                })
                .any(|line| line.trim() == "#[cfg(test)]");
            if !test_gated {
                sites.push(name);
            }
        }
        sites.sort();
        sites
    }

    /// Keep every raw control-WebSocket write inside the one helper that bounds
    /// it with the write timeout (the allowed sites this test lists).
    /// An unbounded `.await` in a `select!` arm's body suspends that select and
    /// disables its other arms, including its deadlines.
    #[test]
    fn every_raw_control_websocket_write_is_bounded() {
        // Planted control, checked before the real file: the scanner must find
        // a raw write planted in a production function, and skip the same write
        // in a test-only helper and in the test module.
        let planted = "fn planted_unbounded_write(ws: &mut W) {\n    ws.send(message);\n}\n\
                       #[cfg(test)]\nfn planted_test_helper(ws: &mut W) {\n    ws.send(message);\n}\n\
                       \n#[cfg(test)]\nmod tests {\n    fn planted_test(ws: &mut W) {\n        ws.send(message);\n    }\n}\n";
        assert_eq!(
            raw_control_write_sites(planted),
            vec!["planted_unbounded_write".to_string()],
            "the raw-write scanner must find a planted production write and skip test-only code"
        );

        let sites = raw_control_write_sites(include_str!("rdv_control.rs"));
        let expected = vec!["write_control_message".to_string()];
        assert_eq!(
            sites, expected,
            "the raw control WebSocket write set changed: found {sites:?}. Route each new \
             `ws.send(..)` through `write_control_message` so `CONTROL_WRITE_TIMEOUT` bounds it. \
             Extending this list only to make this test pass is the WRONG response by default. If \
             a write genuinely cannot be bounded, explain why at its call site and deliberately \
             extend this list."
        );
    }

    #[derive(Default)]
    struct RecordingSink {
        sent: Vec<Message>,
    }

    impl Sink<Message> for RecordingSink {
        type Error = Infallible;

        fn poll_ready(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
            self.sent.push(item);
            Ok(())
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum LivenessEvent {
        Ready,
        Ping,
        Pong,
    }

    struct ScriptedControlSocket {
        liveness_events: Option<tokio::sync::mpsc::UnboundedSender<LivenessEvent>>,
        liveness_started: bool,
        sent: Vec<Message>,
        incoming: VecDeque<Message>,
        reads_released: bool,
        close_when_drained: bool,
        block_after_sends: Option<usize>,
        write_blocked: Option<tokio::sync::oneshot::Sender<()>>,
        pong_delay: Option<Duration>,
        pending_pong: Option<Pin<Box<tokio::time::Sleep>>>,
        close_after_pongs: Option<usize>,
        ping_flush_delay: Option<Duration>,
        pending_flush: Option<Pin<Box<tokio::time::Sleep>>>,
    }

    impl ScriptedControlSocket {
        fn observe_liveness(
            mut self,
            sender: tokio::sync::mpsc::UnboundedSender<LivenessEvent>,
        ) -> Self {
            self.liveness_events = Some(sender);
            self
        }

        fn blocked_after(
            completed_sends: usize,
            incoming: Vec<Message>,
        ) -> (Self, tokio::sync::oneshot::Receiver<()>) {
            let (write_blocked, receive_blocked) = tokio::sync::oneshot::channel();
            (
                Self {
                    sent: Vec::new(),
                    incoming: incoming.into(),
                    reads_released: false,
                    close_when_drained: false,
                    block_after_sends: Some(completed_sends),
                    write_blocked: Some(write_blocked),
                    pong_delay: None,
                    pending_pong: None,
                    close_after_pongs: None,
                    ping_flush_delay: None,
                    pending_flush: None,
                    liveness_events: None,
                    liveness_started: false,
                },
                receive_blocked,
            )
        }

        fn replay(incoming: Vec<Message>) -> Self {
            Self {
                sent: Vec::new(),
                incoming: incoming.into(),
                reads_released: true,
                close_when_drained: true,
                block_after_sends: None,
                write_blocked: None,
                pong_delay: None,
                pending_pong: None,
                close_after_pongs: None,
                ping_flush_delay: None,
                pending_flush: None,
                liveness_events: None,
                liveness_started: false,
            }
        }

        fn pending_writer() -> Self {
            Self {
                sent: Vec::new(),
                incoming: VecDeque::new(),
                reads_released: false,
                close_when_drained: false,
                block_after_sends: Some(0),
                write_blocked: None,
                pong_delay: None,
                pending_pong: None,
                close_after_pongs: None,
                ping_flush_delay: None,
                pending_flush: None,
                liveness_events: None,
                liveness_started: false,
            }
        }

        fn silent() -> Self {
            Self {
                sent: Vec::new(),
                incoming: VecDeque::new(),
                reads_released: false,
                close_when_drained: false,
                block_after_sends: None,
                write_blocked: None,
                pong_delay: None,
                pending_pong: None,
                close_after_pongs: None,
                ping_flush_delay: None,
                pending_flush: None,
                liveness_events: None,
                liveness_started: false,
            }
        }

        fn ponging(pong_delay: Duration, close_after_pongs: usize) -> Self {
            Self {
                sent: Vec::new(),
                incoming: VecDeque::new(),
                reads_released: true,
                close_when_drained: false,
                block_after_sends: None,
                write_blocked: None,
                pong_delay: Some(pong_delay),
                pending_pong: None,
                close_after_pongs: Some(close_after_pongs),
                ping_flush_delay: None,
                pending_flush: None,
                liveness_events: None,
                liveness_started: false,
            }
        }
    }

    impl Sink<Message> for ScriptedControlSocket {
        type Error = Infallible;

        fn poll_ready(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            if self
                .block_after_sends
                .is_some_and(|completed| self.sent.len() >= completed)
            {
                self.reads_released = true;
                if let Some(write_blocked) = self.write_blocked.take() {
                    let _ = write_blocked.send(());
                }
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }

        fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
            if matches!(&item, Message::Ping(_)) {
                if let Some(events) = &self.liveness_events {
                    let _ = events.send(LivenessEvent::Ping);
                }
                if let Some(delay) = self.ping_flush_delay {
                    self.pending_flush = Some(Box::pin(sleep(delay)));
                }
                if let Some(delay) = self.pong_delay {
                    self.pending_pong = Some(Box::pin(sleep(delay)));
                }
            }
            self.sent.push(item);
            Ok(())
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            if let Some(flush) = self.pending_flush.as_mut() {
                if flush.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.pending_flush = None;
            }
            Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Stream for ScriptedControlSocket {
        type Item = Result<Message, Infallible>;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            if !self.liveness_started {
                self.liveness_started = true;
                // The session finishes its reconnect roster update and starts
                // the heartbeat timer before polling for socket input.
                if let Some(events) = &self.liveness_events {
                    let _ = events.send(LivenessEvent::Ready);
                }
            }
            if let Some(pending_pong) = self.pending_pong.as_mut() {
                if pending_pong.as_mut().poll(cx).is_ready() {
                    self.pending_pong = None;
                    if let Some(remaining) = self.close_after_pongs.as_mut() {
                        *remaining -= 1;
                        if *remaining == 0 {
                            self.close_when_drained = true;
                        }
                    }
                    if let Some(events) = &self.liveness_events {
                        let _ = events.send(LivenessEvent::Pong);
                    }
                    return Poll::Ready(Some(Ok(Message::Pong(Vec::new().into()))));
                }
            }
            if !self.reads_released {
                return Poll::Pending;
            }
            match self.incoming.pop_front() {
                Some(message) => Poll::Ready(Some(Ok(message))),
                None if self.close_when_drained => Poll::Ready(None),
                None => Poll::Pending,
            }
        }
    }

    struct SlowProgressSink {
        ready: Pin<Box<tokio::time::Sleep>>,
        flush: Pin<Box<tokio::time::Sleep>>,
        accepted: bool,
    }

    impl SlowProgressSink {
        fn new() -> Self {
            Self {
                ready: Box::pin(sleep(Duration::from_secs(10))),
                flush: Box::pin(sleep(Duration::from_secs(20))),
                accepted: false,
            }
        }
    }

    impl Sink<Message> for SlowProgressSink {
        type Error = Infallible;

        fn poll_ready(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            self.ready.as_mut().poll(cx).map(|()| Ok(()))
        }

        fn start_send(mut self: Pin<&mut Self>, _item: Message) -> Result<(), Self::Error> {
            self.accepted = true;
            Ok(())
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            assert!(self.accepted, "flush must follow an accepted control frame");
            self.flush.as_mut().poll(cx).map(|()| Ok(()))
        }

        fn poll_close(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
    }

    fn test_runtime(tag: &str) -> (PathBuf, Arc<Shared>, Arc<RendezvousRuntime>) {
        test_runtime_with_peer_and_control(tag, None, None)
    }

    #[test]
    fn write_credential_writes_expected_content() {
        let temp_dir = std::env::temp_dir().join(format!(
            "fed-rdv-credential-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&temp_dir).unwrap();
        let path = temp_dir.join("rendezvous.json");
        let credential = RendezvousCredential {
            device_token: "device-token".to_string(),
            account_signing_key: AccountSigningKeyPin {
                key_id: "account-key".to_string(),
                ed25519_pubkey_hex: "ab".repeat(32),
            },
            device_joined: Vec::new(),
            acked_device_fingerprints: Vec::new(),
            tombstones: Vec::new(),
        };
        let expected = serde_json::to_vec_pretty(&credential).unwrap();

        write_credential(&path, &credential).expect("credential replacement");

        assert_eq!(fs::read(&path).unwrap(), expected);
        fs::remove_dir_all(temp_dir).unwrap();
    }

    /// Concurrent writers must each publish a whole credential, or fail.
    ///
    /// A shared temp path breaks this two ways, and the test covers both
    /// because it requires EVERY write to succeed AND the published bytes to
    /// equal one writer's whole rendering:
    ///
    /// 1. LOST TEMP — writer A renames the shared temp onto the target, then
    ///    writer B renames the same path and finds nothing there. B's write
    ///    fails after reporting its earlier steps fine. This is the arm that
    ///    fires here, deterministically, since the rename window is wide.
    /// 2. BLEND — both truncate and interleave before either renames, so what
    ///    is published atomically is a complete-looking document assembled
    ///    from two, which no writer ever held.
    ///
    /// The published-bytes assertion is EQUALITY WITH ONE WHOLE RENDERING
    /// rather than "parses": two credentials share a structure, so a blend can
    /// still be valid JSON and a parse check would pass over the corruption at
    /// issue. Distinct token lengths keep a blend from coincidentally matching.
    #[test]
    fn concurrent_credential_writes_never_publish_a_blend() {
        let temp_dir = std::env::temp_dir().join(format!(
            "fed-rdv-credential-race-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&temp_dir).unwrap();
        let path = temp_dir.join("rendezvous.json");

        // Distinct lengths, so a blend cannot coincidentally equal either one.
        let credentials: Vec<RendezvousCredential> = (0..4)
            .map(|index| RendezvousCredential {
                device_token: "t".repeat(64 * (index + 1)),
                account_signing_key: AccountSigningKeyPin {
                    key_id: format!("account-key-{index}"),
                    ed25519_pubkey_hex: "ab".repeat(32),
                },
                device_joined: Vec::new(),
                acked_device_fingerprints: Vec::new(),
                tombstones: Vec::new(),
            })
            .collect();
        let renderings: Vec<Vec<u8>> = credentials
            .iter()
            .map(|credential| serde_json::to_vec_pretty(credential).unwrap())
            .collect();

        for _ in 0..40 {
            std::thread::scope(|scope| {
                for credential in &credentials {
                    let path = path.clone();
                    scope.spawn(move || {
                        write_credential(&path, credential).expect("credential replacement");
                    });
                }
            });

            let published = fs::read(&path).unwrap();
            assert!(
                renderings.iter().any(|rendering| rendering == &published),
                "published credential is not byte-identical to any single writer's \
                 rendering, so concurrent writers blended into one file"
            );
        }

        // Only the credential and stable writer lock survive. The lock must
        // keep its inode across renames; it is not a leftover temporary file.
        let leftovers: Vec<_> = fs::read_dir(&temp_dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name != "rendezvous.json" && name != "rendezvous.json.lock")
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );

        fs::remove_dir_all(temp_dir).unwrap();
    }

    fn org_member(epoch: u64, resync_required: bool) -> RosterEntry {
        RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Member),
            roster_version: 0,
            device_epoch: 1,
            org: Some("org".into()),
            account: Some("account".into()),
            membership_epoch: Some(epoch),
            grant_ref: Some(format!("grant-{epoch}")),
            session_assertion_anchor_ms: Some(unix_now_ms()),
            reenrollment_enrollment_id: None,
            resync_required,
            device_class: None,
        }
    }

    fn test_runtime_with_peer(
        tag: &str,
        peer: Option<(PublicKey, bool)>,
    ) -> (PathBuf, Arc<Shared>, Arc<RendezvousRuntime>) {
        test_runtime_with_peer_and_control(tag, peer, None)
    }

    fn test_runtime_with_control(
        tag: &str,
        control_address: std::net::SocketAddr,
    ) -> (PathBuf, Arc<Shared>, Arc<RendezvousRuntime>) {
        test_runtime_with_peer_and_control(tag, None, Some(control_address))
    }

    fn test_runtime_with_peer_and_control(
        tag: &str,
        peer: Option<(PublicKey, bool)>,
        control_address: Option<std::net::SocketAddr>,
    ) -> (PathBuf, Arc<Shared>, Arc<RendezvousRuntime>) {
        let root = std::env::temp_dir().join(format!(
            "fed-rdv-control-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let keypair = Arc::new(DeviceKeypair::generate().unwrap());
        let peers = peer
            .as_ref()
            .map(|(public_key, _verified)| {
                vec![serde_json::json!({
                    "name": "peer",
                    "public_key_hex": public_key.to_hex(),
                    "bind_identity": {
                        "project_root": "/tmp",
                        "session": "rdv-control-test"
                    }
                })]
            })
            .unwrap_or_default();
        let mut profile_raw = serde_json::json!({
            "device_key_path": "/tmp/fed-rdv-control.key",
            "peers": peers
        });
        if let Some(control_address) = control_address {
            profile_raw["rendezvous"] = serde_json::json!({
                "account": true,
                "control_url": format!("ws://{control_address}/v1/ws"),
                "relay_base_url": "ws://relay.example",
                "allow_insecure_relay": true,
                "device_token_path": root.join("device-token.json"),
            });
        }
        let profile_raw = profile_raw.to_string();
        let profile = Profile::parse(&profile_raw, keypair.public()).unwrap();
        let store = Arc::new(
            FedStore::open(&StorageDescriptor {
                module_id: "fed-rdv-control-test".to_string(),
                storage_namespace: tag.to_string(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: root.join("store.db").to_string_lossy().into_owned(),
                },
            })
            .unwrap(),
        );
        let authority_domains = crate::runtime::AuthorityDomains::reconstruct(&store);
        let shared = Arc::new(Shared {
            keypair,
            profile,
            store,
            roster: crate::roster::RosterAuthority::new(),
            local_membership: crate::roster::LocalMembershipAuthority::new(),
            authority_domains,
            catalog: CatalogClient::new(&root.join("missing-connection.json")),
            catalog_tx: crate::runtime::new_catalog_watch(),
            active_peers: Default::default(),
            sharing: Default::default(),
            catalog_hub_wake: Default::default(),
            dispatch: ConsumerDispatchShared::disconnected(),
            relay_control: None,
            connection_file: root.join("missing-connection.json"),
            own_module_id: "fed-rdv-control-test".to_string(),
            health: Arc::new(HealthState::default()),
            probe_watch: crate::reachability::ProbeWatch::default(),
            shutdown: CancellationToken::new(),
            catalog_credit_pool: crate::runtime::new_catalog_credit_pool(),
            catalog_parse_permits: crate::runtime::new_catalog_parse_permits(),
            startup_buffer_budget: crate::runtime::new_startup_buffer_budget(),
            leaf_bridges: Default::default(),
        });
        let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
        if let Some((public_key, verified)) = peer {
            let entry = crate::roster::RosterEntry::local(
                if verified {
                    crate::roster::LocalTrust::Verified
                } else {
                    crate::roster::LocalTrust::Pending
                },
                1,
            );
            let entry = if verified {
                shared.store.roster_commit(public_key, entry).unwrap()
            } else {
                entry
            };
            runtime.publish_roster_entry_startup(public_key, entry);
        }
        (root, shared, runtime)
    }

    fn signed_tombstone(account_key: &AccountSigningKeyPair, peer: PublicKey) -> ServerMessage {
        signed_tombstone_at_seq(account_key, peer, 7)
    }

    fn signed_tombstone_at_seq(
        account_key: &AccountSigningKeyPair,
        peer: PublicKey,
        server_seq: u64,
    ) -> ServerMessage {
        let payload = SignedPayload::Tombstone(Tombstone {
            server_seq: DecimalString::from(server_seq),
            x25519_pubkey_hex: peer.to_hex(),
            enrollment_id: "enrollment-test".to_string(),
            generation: DecimalString::new("3").unwrap(),
            supersession_generation: Some(DecimalString::new("3").unwrap()),
            issued_at_ms: DecimalString::new("1700000000000").unwrap(),
        });
        ServerMessage::Signed(
            SignedEnvelope::sign(payload, account_key)
                .unwrap()
                .to_raw()
                .unwrap(),
        )
    }

    fn server_message_frame(message: &ServerMessage) -> Message {
        Message::Text(canonical_json(message).unwrap().into())
    }

    fn authenticated_session_inputs(
        shared: &Shared,
        account_key: &AccountSigningKeyPair,
    ) -> (
        RendezvousCredential,
        DeviceTokenClaims,
        fed_core::profile::RendezvousConfig,
        ChallengeBody,
    ) {
        (
            RendezvousCredential {
                device_token: "unused-test-token".to_string(),
                account_signing_key: account_key.pin(),
                device_joined: Vec::new(),
                acked_device_fingerprints: Vec::new(),
                tombstones: Vec::new(),
            },
            DeviceTokenClaims {
                account_id: "account-test".to_string(),
                x25519_pubkey_hex: shared.keypair.public().to_hex(),
                token_id: "token-test".to_string(),
                token_version: "1".to_string(),
                expires_at_ms: DecimalString::new("4102444800000").unwrap(),
            },
            fed_core::profile::RendezvousConfig {
                account: true,
                control_url: "wss://control.example/v1/ws".to_string(),
                relay_base_url: "wss://relay.example".to_string(),
                allow_insecure_relay: false,
                device_token_path: PathBuf::from("/tmp/fed-rdv-control.token"),
            },
            ChallengeBody {
                challenge_id: "01J4K9M3T2D0RZ1P1A9P7D6V5Q".to_string(),
                nonce: "55".repeat(32),
                server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                expires_at_ms: DecimalString::new("4102444800000").unwrap(),
            },
        )
    }

    async fn run_liveness_session(
        socket: &mut ScriptedControlSocket,
        shared: &Arc<Shared>,
        runtime: &Arc<RendezvousRuntime>,
        account_key: &AccountSigningKeyPair,
    ) -> Result<(), ControlError> {
        let (_relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
        let (_candidate_sender, mut candidate_updates) = watch::channel(CandidateSet::empty());
        let (credential, claims, config, challenge) =
            authenticated_session_inputs(shared, account_key);
        test_authenticated_control_session(
            socket,
            shared,
            runtime,
            &config,
            &credential,
            &claims,
            challenge,
            runtime.begin_control_reconnect(),
            &mut relay_requests,
            &mut candidate_updates,
        )
        .await
    }

    async fn deliver_signed_value(
        runtime: &Arc<RendezvousRuntime>,
        shared: &Arc<Shared>,
        account_key: &AccountSigningKeyPair,
        state: &mut SessionState,
        sink: &mut RecordingSink,
        payload: Value,
    ) -> Result<(), ControlError> {
        deliver_server_message(
            runtime,
            shared,
            account_key,
            state,
            sink,
            ServerMessage::Signed(RawSignedEnvelope {
                key_id: account_key.key_id().to_string(),
                sig_hex: account_key.sign_value(&payload).unwrap(),
                payload,
            }),
        )
        .await
    }

    /// Most handler tests start mid-session with a fresh `SessionState`. When
    /// the first frame delivered is not a registry_snapshot, seed the cursor as
    /// though this session's barrier had just been applied, so that frame is
    /// next in sequence instead of arriving ahead of the barrier.
    fn seed_cursor_before_first_frame(state: &mut SessionState, server: &ServerMessage) {
        if state.server_cursor.expected_next.is_some() {
            return;
        }
        let server_seq = match server {
            ServerMessage::Signed(raw)
                if raw.payload.get("type").and_then(Value::as_str) != Some("registry_snapshot") =>
            {
                raw.payload.get("server_seq").and_then(Value::as_str)
            }
            ServerMessage::Refusal(refusal) => Some(refusal.server_seq.as_str()),
            ServerMessage::RelayGrant(grant) => Some(grant.server_seq.as_str()),
            _ => None,
        };
        if let Some(server_seq) = server_seq.and_then(|seq| seq.parse::<u64>().ok()) {
            state.server_cursor.expected_next = Some(server_seq);
        }
    }

    async fn deliver_server_message(
        runtime: &Arc<RendezvousRuntime>,
        shared: &Arc<Shared>,
        account_key: &AccountSigningKeyPair,
        state: &mut SessionState,
        sink: &mut RecordingSink,
        wire: ServerMessage,
    ) -> Result<(), ControlError> {
        let bytes = canonical_json(&wire).unwrap().into_bytes();
        let server = parse_server_message(&bytes).map_err(ControlError::Message)?;
        seed_cursor_before_first_frame(state, &server);
        let credential = RendezvousCredential {
            device_token: "unused-test-token".to_string(),
            account_signing_key: account_key.pin(),
            device_joined: Vec::new(),
            acked_device_fingerprints: Vec::new(),
            tombstones: Vec::new(),
        };
        let claims = DeviceTokenClaims {
            account_id: "account-test".to_string(),
            x25519_pubkey_hex: shared.keypair.public().to_hex(),
            token_id: "token-test".to_string(),
            token_version: "1".to_string(),
            expires_at_ms: DecimalString::new("4102444800000").unwrap(),
        };
        let config = fed_core::profile::RendezvousConfig {
            account: true,
            control_url: "wss://control.example/v1/ws".to_string(),
            relay_base_url: "wss://relay.example".to_string(),
            allow_insecure_relay: false,
            device_token_path: PathBuf::from("/tmp/fed-rdv-control.token"),
        };
        let context = ControlSessionContext {
            shared,
            runtime,
            config: &config,
            credential: &credential,
            claims: &claims,
        };
        handle_server_message(
            sink,
            context,
            state,
            &mut PendingRelayGrants::new(),
            server,
            &bytes,
        )
        .await
    }

    #[test]
    fn only_a_service_minted_relay_candidate_marks_a_row_dial_only() {
        let relay = registry_candidate(CandidateKind::Relay, None, 1);
        let lan = registry_candidate(CandidateKind::Lan, Some("192.168.1.44:7841"), 1);
        let public = registry_candidate(CandidateKind::Public, Some("203.0.113.7:7841"), 1);

        // The case this exists for: a mobile client that publishes nothing, so
        // the service's own relay marker is the whole row.
        assert!(
            is_dial_only_row(std::slice::from_ref(&relay)),
            "a lone relay candidate is the complete row of a peer that only dials"
        );

        // A peer that published anything is not dial-only, even while its
        // published addresses sit beside the relay marker the service always
        // adds. Without these, the predicate would exempt every peer.
        assert!(!is_dial_only_row(&[relay.clone(), lan.clone()]));
        assert!(!is_dial_only_row(&[relay, public]));
        assert!(!is_dial_only_row(std::slice::from_ref(&lan)));

        // An empty row is NOT dial-only: it is the departed-or-expired case the
        // staleness warning exists to report, and exempting it would silence
        // the signal entirely.
        assert!(
            !is_dial_only_row(&[]),
            "an empty row must stay eligible for the staleness warning"
        );
    }

    fn registry_candidate(kind: CandidateKind, addr: Option<&str>, generation: u64) -> Candidate {
        Candidate {
            kind,
            provenance: CandidateProvenance::Observed,
            addr: addr.map(str::to_string),
            generation: DecimalString::from(generation),
            observed_at_ms: DecimalString::new("4102444700000").unwrap(),
            expires_at_ms: DecimalString::new("4102444800000").unwrap(),
        }
    }

    fn registry_row(peer: PublicKey, candidates: Vec<Candidate>) -> RegistryRow {
        RegistryRow {
            x25519_pubkey_hex: peer.to_hex(),
            ed25519_pubkey_hex: "22".repeat(32),
            name: "peer".to_string(),
            platform: "test".to_string(),
            capabilities: Vec::new(),
            candidates,
            last_seen_ms: DecimalString::new("4102444700000").unwrap(),
            online: true,
            reenrolled_after_tombstone: false,
            enrollment_id: "enrollment-test".to_string(),
            supersession_generation: Some(DecimalString::new("2").unwrap()),
        }
    }

    #[tokio::test]
    async fn own_registry_name_follows_snapshot_delta_and_withdrawal_without_becoming_pairable() {
        let f = crate::runtime::qr_pairing_tests::Fixture::new();
        let inventory = crate::devices_read::fixture::InventoryFixture::with_store(
            "own-registry-name",
            f.phone,
            Arc::clone(&f.store),
            Arc::clone(&f.local),
        );
        let own = f.local.public();
        let binding = selected_qr_credential_binding(&f.credential)
            .unwrap()
            .unwrap();
        let mut state = SessionState::new();
        state.qr_binding = Some(binding);
        let mut sink = RecordingSink::default();
        let mut row = registry_row(own, refreshed_self_candidates(1));
        row.platform = "macos".into();
        row.name = "This\u{200b} Mac".into();
        let name = || inventory.runtime.devices_read().unwrap()["self"]["account_name"].clone();
        let configured_peer_count = inventory.runtime.peer_count();

        handle_signed_payload(
            &mut sink,
            &inventory.shared,
            &inventory.runtime,
            &mut state,
            SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: vec![row.clone()],
            }),
        )
        .await
        .unwrap();
        assert_eq!(name(), "This Mac", "snapshot name must be display-safe");
        assert!(state.saw_self_row);
        assert_eq!(state.local_candidates, row.candidates);
        assert!(f.store.rdv_candidates(own).unwrap().is_empty());
        assert!(f.store.rdv_registry_platform(own).unwrap().is_none());
        assert!(crate::store::rdv_cli_registry_pairing_devices(&f.path)
            .unwrap()
            .is_empty());
        let candidates = crate::store::rdv_cli_pairing_candidates(&f.path, own).unwrap();
        assert!(candidates.registry_synced);
        assert!(candidates.devices.is_empty());
        assert_eq!(inventory.runtime.peer_count(), configured_peer_count);
        assert!(inventory.runtime.peer_keys(own).is_none());
        assert!(f.store.roster_get(own).unwrap().is_none());

        row.name = "Renamed Mac".into();
        for (seq, change, expected) in [
            (2, RegistryChange::Updated, serde_json::json!("Renamed Mac")),
            (3, RegistryChange::Removed, serde_json::Value::Null),
            (4, RegistryChange::Added, serde_json::json!("Renamed Mac")),
        ] {
            handle_signed_payload(
                &mut sink,
                &inventory.shared,
                &inventory.runtime,
                &mut state,
                SignedPayload::RegistryDelta(RegistryDelta {
                    server_seq: DecimalString::from(seq),
                    device: row.clone(),
                    change,
                }),
            )
            .await
            .unwrap();
            assert_eq!(name(), expected);
            assert!(crate::store::rdv_cli_registry_pairing_devices(&f.path)
                .unwrap()
                .is_empty());
            assert!(crate::store::rdv_cli_pairing_candidates(&f.path, own)
                .unwrap()
                .devices
                .is_empty());
        }

        assert!(
            inventory
                .runtime
                .apply_registry_snapshot_bound(&[], 5, state.qr_binding.clone())
                .await
        );
        assert_eq!(name(), serde_json::Value::Null);

        inventory
            .runtime
            .apply_registry_row_bound(&row, 6, state.qr_binding.clone())
            .await
            .unwrap();
        assert_eq!(name(), "Renamed Mac");
        assert_eq!(f.store.rdv_own_registry_name(f.phone).unwrap(), None);
        f.store.rdv_withdraw_registry_peer(own).unwrap();
        assert_eq!(name(), serde_json::Value::Null);

        inventory
            .runtime
            .apply_registry_row_bound(&row, 7, state.qr_binding.clone())
            .await
            .unwrap();
        f.change_account("account-b", "22");
        assert_eq!(name(), serde_json::Value::Null);
        f.store
            .qr_select_credential(Some(&f.credential), unix_now_ms())
            .unwrap();
        f.change_account("account-a", "11");
        f.seed(&[own]);
        assert_eq!(
            name(),
            serde_json::Value::Null,
            "rebinding clears the old label"
        );
    }

    fn initiator_peers(local: PublicKey, count: usize) -> Vec<PublicKey> {
        let mut peers = Vec::with_capacity(count);
        let mut seen = HashSet::new();
        while peers.len() < count {
            let peer = DeviceKeypair::generate().unwrap().public();
            if lower_pubkey_initiates(local, peer) && seen.insert(peer) {
                peers.push(peer);
            }
        }
        peers
    }

    fn sent_connect_requests(sink: &RecordingSink) -> Vec<ConnectRequest> {
        sink.sent
            .iter()
            .filter_map(|message| {
                let Message::Text(text) = message else {
                    return None;
                };
                match parse_client_message(text.as_bytes()).unwrap() {
                    ClientMessage::ConnectRequest(request) => Some(request),
                    _ => None,
                }
            })
            .collect()
    }

    fn rate_limited_connect_refusal(server_seq: u64, of_seq: u64, retry_after_ms: u64) -> Refusal {
        Refusal {
            server_seq: DecimalString::from(server_seq),
            of_type: "connect_request".to_string(),
            of_seq: DecimalString::from(of_seq),
            code: "rate_limited".to_string(),
            message: "source rate limit exceeded".to_string(),
            retry_after_ms: Some(DecimalString::from(retry_after_ms)),
        }
    }

    struct FakeConnectServer {
        source_tokens: usize,
        offers: HashMap<PublicKey, ConnectOffer>,
    }

    impl FakeConnectServer {
        fn with_source_tokens(source_tokens: usize) -> Self {
            Self {
                source_tokens,
                offers: HashMap::new(),
            }
        }

        fn handle_request(
            &mut self,
            from: PublicKey,
            request: &ConnectRequest,
            refusal_server_seq: u64,
        ) -> Result<(), Box<Refusal>> {
            if self.source_tokens == 0 {
                return Err(Box::new(rate_limited_connect_refusal(
                    refusal_server_seq,
                    request.seq.parse_u64().unwrap(),
                    6_000,
                )));
            }
            self.source_tokens -= 1;
            let target = PublicKey::from_hex(&request.to).unwrap();
            self.offers.insert(
                target,
                ConnectOffer {
                    server_seq: DecimalString::from(1),
                    from: from.to_hex(),
                    candidates: Vec::new(),
                    offer_nonce: request.offer_nonce.clone(),
                    snapshot_hash: "00".repeat(32),
                    issued_at_ms: DecimalString::from(1_000),
                    expires_at_ms: DecimalString::from(31_000),
                },
            );
            Ok(())
        }
    }

    fn refreshed_self_candidates(generation: u64) -> Vec<Candidate> {
        let mut lan = registry_candidate(CandidateKind::Lan, Some("192.168.1.70:7841"), generation);
        lan.provenance = CandidateProvenance::SelfReported;
        vec![
            lan,
            registry_candidate(CandidateKind::Public, Some("203.0.113.70:7841"), generation),
            registry_candidate(CandidateKind::Relay, None, generation),
        ]
    }

    async fn deliver_self_delta(
        runtime: &Arc<RendezvousRuntime>,
        shared: &Arc<Shared>,
        state: &mut SessionState,
        sink: &mut RecordingSink,
        candidates: Vec<Candidate>,
    ) {
        deliver_payload(
            runtime,
            shared,
            state,
            sink,
            SignedPayload::RegistryDelta(RegistryDelta {
                server_seq: DecimalString::new("1").unwrap(),
                device: registry_row(shared.keypair.public(), candidates),
                change: RegistryChange::Updated,
            }),
        )
        .await;
    }

    fn sent_connect_accept(sink: &RecordingSink) -> ConnectAccept {
        assert_eq!(sink.sent.len(), 1);
        let Message::Text(text) = &sink.sent[0] else {
            panic!("connect_accept must be sent as text");
        };
        match parse_client_message(text.as_bytes()).unwrap() {
            ClientMessage::ConnectAccept(accept) => accept,
            other => panic!("expected connect_accept, got {other:?}"),
        }
    }

    fn connect_offer(peer: PublicKey, candidates: Vec<Candidate>) -> SignedPayload {
        SignedPayload::ConnectOffer(ConnectOffer {
            server_seq: DecimalString::new("2").unwrap(),
            from: peer.to_hex(),
            candidates,
            offer_nonce: "00112233445566778899aabbccddeeff".to_string(),
            snapshot_hash: "11".repeat(32),
            issued_at_ms: DecimalString::new("4102444700000").unwrap(),
            expires_at_ms: DecimalString::new("4102444800000").unwrap(),
        })
    }

    async fn deliver_payload(
        runtime: &Arc<RendezvousRuntime>,
        shared: &Arc<Shared>,
        state: &mut SessionState,
        sink: &mut RecordingSink,
        payload: SignedPayload,
    ) {
        handle_signed_payload(sink, shared, runtime, state, payload)
            .await
            .unwrap();
    }

    fn signed_raw(
        account_key: &AccountSigningKeyPair,
        payload: Value,
    ) -> (RawSignedEnvelope, Vec<u8>) {
        let raw = RawSignedEnvelope {
            key_id: account_key.key_id().to_string(),
            sig_hex: account_key.sign_value(&payload).unwrap(),
            payload,
        };
        let bytes = canonical_json(&ServerMessage::Signed(raw.clone()))
            .unwrap()
            .into_bytes();
        (raw, bytes)
    }

    #[test]
    fn authenticated_signed_payload_parses_once_and_carries_join_event_id() {
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [31; 32]);
        let peer = DeviceKeypair::generate().unwrap().public();
        let payload = serde_json::to_value(SignedPayload::DeviceJoined(DeviceJoined {
            server_seq: DecimalString::from(1),
            device: registry_row(peer, Vec::new()),
            issued_at_ms: DecimalString::new("4102444700000").unwrap(),
            join_event_id: "join-event-parse-once".to_string(),
        }))
        .unwrap();
        let (_, bytes) = signed_raw(&account_key, payload);
        let ServerMessage::Signed(raw) = parse_server_message(&bytes).unwrap() else {
            panic!("expected signed device_joined");
        };
        let parse_count = Cell::new(0);
        let mut state = SessionState::new();
        // As if this session's barrier snapshot had been applied at seq 0.
        state.server_cursor.expected_next = Some(1);

        let authenticated =
            authenticate_signed_payload(&account_key.pin(), &mut state, raw, &bytes, |value| {
                parse_count.set(parse_count.get() + 1);
                parse_strict_signed_payload(value)
            })
            .unwrap()
            .unwrap();

        assert_eq!(parse_count.get(), 1);
        assert!(matches!(
            authenticated.payload,
            SignedPayload::DeviceJoined(ref joined) if joined.join_event_id == "join-event-parse-once"
        ));
    }

    /// A wrong `key_id` must reach the LOCKOUT, not the generic protocol error.
    ///
    /// The sibling test below proves a bad SIGNATURE refuses. This proves the
    /// refusal keeps its IDENTITY, which is a separate property and the one that
    /// carries the rdv-wire §2.2 behaviour: `AccountKeyMismatch` drives
    /// `account_key_mismatch` lockout -- the control loop RETURNS, stops acting
    /// on all cloud-delivered state for the account, and requires an interactive
    /// reset. Every other `ControlError` is transient: log, mark unreachable,
    /// reconnect with backoff.
    ///
    /// So collapsing this arm into `ControlError::Protocol` would turn a
    /// permanent, loud, spec-mandated lockout into a reconnect loop that retries
    /// against a substituted account key forever. Found unfenced by
    /// effect-deletion: rewriting the arm to `Protocol` left all 495 tests green.
    #[test]
    fn wrong_account_key_id_locks_out_rather_than_failing_generically() {
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [34; 32]);
        let payload = serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: Vec::new(),
        }))
        .unwrap();
        let (mut raw, _) = signed_raw(&account_key, payload);
        // A DIFFERENT key_id, with the signature left genuine: the envelope is
        // well-formed and only the key identity disagrees, which is exactly the
        // substituted-key case §2.2 describes.
        raw.key_id = "ffffffffffffffff".into();
        let bytes = canonical_json(&ServerMessage::Signed(raw.clone()))
            .unwrap()
            .into_bytes();
        let mut state = SessionState::new();

        let result = authenticate_signed_payload(
            &account_key.pin(),
            &mut state,
            raw,
            &bytes,
            parse_strict_signed_payload,
        );

        // Describe the outcome without requiring Debug on the success type,
        // which is not derived and is not worth widening for a test.
        let outcome = match &result {
            Err(ControlError::AccountKeyMismatch) => "AccountKeyMismatch".to_string(),
            Err(other) => format!("other error: {other}"),
            Ok(_) => "ACCEPTED".to_string(),
        };
        assert!(
            matches!(result, Err(ControlError::AccountKeyMismatch)),
            "a mismatched key_id must surface as AccountKeyMismatch so the control \
             loop enters lockout; a generic Protocol error would retry forever \
             against a substituted key. Got {outcome}"
        );

        // Positive control: the same envelope under its real key_id authenticates,
        // so the assertion above is not satisfied by a verifier that refuses
        // everything.
        let (good, _) = signed_raw(
            &account_key,
            serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: Vec::new(),
            }))
            .unwrap(),
        );
        let good_bytes = canonical_json(&ServerMessage::Signed(good.clone()))
            .unwrap()
            .into_bytes();
        let mut fresh = SessionState::new();
        assert!(
            authenticate_signed_payload(
                &account_key.pin(),
                &mut fresh,
                good,
                &good_bytes,
                parse_strict_signed_payload,
            )
            .is_ok(),
            "a correctly keyed envelope must still authenticate"
        );
    }

    #[test]
    fn invalid_signature_prevents_typed_parse_and_cursor_mutation() {
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [32; 32]);
        let payload = serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: Vec::new(),
        }))
        .unwrap();
        let (mut raw, _) = signed_raw(&account_key, payload);
        raw.sig_hex = "00".repeat(64);
        let bytes = canonical_json(&ServerMessage::Signed(raw.clone()))
            .unwrap()
            .into_bytes();
        let parse_count = Cell::new(0);
        let mut state = SessionState::new();

        let result =
            authenticate_signed_payload(&account_key.pin(), &mut state, raw, &bytes, |value| {
                parse_count.set(parse_count.get() + 1);
                parse_strict_signed_payload(value)
            });

        // A bad signature is its own error kind, counted towards a refusal on
        // health, not a generic protocol fault.
        assert!(matches!(result, Err(ControlError::BadSignature(_))));
        assert_eq!(parse_count.get(), 0);
        assert_eq!(state.server_cursor.expected_next, None);
        assert!(state.server_cursor.seen.is_empty());
    }

    #[tokio::test]
    async fn oversized_snapshot_row_is_dropped_and_valid_rows_are_applied() {
        let (root, shared, runtime) = test_runtime("snapshot-row-tolerance");
        let account_key = AccountSigningKeyPair::from_seed("snapshot-row-tolerance", [35; 32]);
        let oversized_peer = DeviceKeypair::generate().unwrap().public();
        let valid_peer = DeviceKeypair::generate().unwrap().public();
        let oversized_addresses = (1..=MAX_PUBLIC_CANDIDATES + 1)
            .map(|octet| format!("203.0.113.{octet}:7841"))
            .collect::<Vec<_>>();
        let oversized = registry_row(
            oversized_peer,
            oversized_addresses
                .iter()
                .enumerate()
                .map(|(index, address)| {
                    registry_candidate(CandidateKind::Public, Some(address), (index + 1) as u64)
                })
                .collect(),
        );
        let valid = registry_row(
            valid_peer,
            vec![registry_candidate(
                CandidateKind::Public,
                Some("203.0.113.20:7841"),
                1,
            )],
        );
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();

        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: vec![oversized, valid.clone()],
            }))
            .unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(
            shared.store.rdv_candidates(valid_peer).unwrap(),
            valid.candidates
        );
        assert!(shared
            .store
            .rdv_candidates(oversized_peer)
            .unwrap()
            .is_empty());
        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn malformed_signed_payload_is_rejected_by_single_post_signature_parse() {
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [33; 32]);
        let peer = DeviceKeypair::generate().unwrap().public();
        let mut payload = serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: vec![registry_row(peer, Vec::new())],
        }))
        .unwrap();
        payload["devices"][0]
            .as_object_mut()
            .unwrap()
            .remove("name");
        let (_, bytes) = signed_raw(&account_key, payload);
        let ServerMessage::Signed(raw) = parse_server_message(&bytes).unwrap() else {
            panic!("outer parser must retain the signed envelope");
        };
        let parse_count = Cell::new(0);
        let mut state = SessionState::new();

        let result =
            authenticate_signed_payload(&account_key.pin(), &mut state, raw, &bytes, |value| {
                parse_count.set(parse_count.get() + 1);
                parse_control_signed_payload(value)
            });

        assert!(matches!(
            result,
            Err(ControlError::SignedPayloadParse(MessageError::Serde(message))) if message.contains("decode signed payload")
        ));
        assert_eq!(parse_count.get(), 1);
        assert_eq!(state.server_cursor.expected_next, Some(2));
    }

    #[tokio::test]
    async fn epoch_push_control_handler_publishes_latch_before_commit() {
        let (root, shared, runtime) = test_runtime("epoch-push-handler-latch");
        let peer = shared.keypair.public();
        let member = RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Member),
            roster_version: 1,
            device_epoch: 0,
            org: Some("org".into()),
            account: Some("account-test".into()),
            membership_epoch: Some(1),
            grant_ref: Some("grant-1".into()),
            session_assertion_anchor_ms: Some(unix_now_ms()),
            reenrollment_enrollment_id: None,
            resync_required: false,
            device_class: None,
        };
        let member = shared.store.roster_commit(peer, member).unwrap();
        shared.roster.publish(peer, member);

        let (observed_tx, observed_rx) = std::sync::mpsc::channel();
        let roster = Arc::clone(&shared.roster);
        let local_membership = Arc::clone(&shared.local_membership);
        shared
            .store
            .fault_hooks()
            .arm_callback(FaultPoint::RosterCommit, move || {
                observed_tx
                    .send((
                        roster.effective_verified(peer),
                        local_membership.allows_new(),
                    ))
                    .unwrap();
            });

        let account_key = AccountSigningKeyPair::from_seed("epoch-push-test", [7u8; 32]);
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();
        let mut payload = serde_json::to_value(SignedPayload::EpochPush(EpochPush {
            jws: compact_epoch_push_jws("org", "account-test", 2, "revoked"),
        }))
        .unwrap();
        payload
            .as_object_mut()
            .unwrap()
            .insert("server_seq".into(), serde_json::json!("1"));
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            payload,
        )
        .await
        .unwrap();

        assert_eq!(
            observed_rx.recv_timeout(Duration::from_secs(30)).unwrap(),
            (false, false),
            "the control-handler commit hook must observe both local latches already published"
        );
        timeout(Duration::from_secs(30), async {
            loop {
                if matches!(
                    shared.store.roster_entry(peer).unwrap().unwrap().provenance,
                    Provenance::OrgGrant(OrgMembership::Suspended)
                ) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("durable retry did not preserve the handler latch");
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn local_epoch_push_latches_shared_gate_without_tombstoning_remote_authority() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) =
            test_runtime_with_peer("local-membership-authority", Some((peer, true)));
        assert!(shared.local_membership.allows_new());
        assert_eq!(runtime.new_session_allowed_for_test(peer), Some(true));

        assert_eq!(
            runtime
                .apply_epoch_push(
                    shared.keypair.public(),
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 7,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        assert!(!shared.local_membership.allows_new());
        let generation = shared.local_membership.generation();
        assert_eq!(
            runtime
                .apply_epoch_push(
                    shared.keypair.public(),
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 7,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Idempotent
        );
        assert_eq!(shared.local_membership.generation(), generation);
        assert_eq!(runtime.new_session_allowed_for_test(peer), Some(false));
        assert!(runtime.effective_verified(peer).unwrap());
        assert!(!shared
            .store
            .rdv_is_tombstoned(peer)
            .expect("remote tombstone lookup"));
        assert_eq!(
            runtime
                .apply_epoch_push(
                    shared.keypair.public(),
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 8,
                        reason: EpochPushReason::Compromised,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        assert!(shared.local_membership.gate().hard_fenced);
        assert!(!shared
            .store
            .rdv_is_tombstoned(peer)
            .expect("remote tombstone lookup after local compromise"));
        assert!(matches!(
            shared
                .store
                .roster_entry(shared.keypair.public())
                .unwrap()
                .unwrap()
                .provenance,
            Provenance::OrgGrant(OrgMembership::Tombstoned)
        ));
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn local_dissolution_can_be_replaced_by_newer_member_epoch() {
        let (root, shared, runtime) = test_runtime("local-dissolution-replacement");
        let local = shared.keypair.public();
        assert_eq!(
            runtime
                .apply_epoch_push(
                    local,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 3,
                        reason: EpochPushReason::OrgDissolved,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        assert!(!shared.local_membership.allows_new());
        assert_eq!(
            runtime
                .ingest_org_grant(
                    local,
                    "org".into(),
                    "account".into(),
                    4,
                    "grant-4".into(),
                    unix_now_ms(),
                )
                .await,
            EpochPushDisposition::Applied
        );
        assert!(shared.local_membership.allows_new());
        assert!(matches!(
            shared.local_membership.snapshot().entry.unwrap().provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        ));
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    fn compact_epoch_push_jws(org: &str, account: &str, epoch: u64, reason: &str) -> String {
        let payload = serde_json::json!({
            "typ": "epoch_push",
            "org": org,
            "account": account,
            "new_epoch": epoch.to_string(),
            "reason": reason,
        });
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        format!("e30.{encoded}.sig")
    }

    #[tokio::test]
    async fn unverified_offer_without_window_is_silent_and_side_effect_free() {
        let (root, shared, runtime) = test_runtime("offer-window-closed");
        let peer = DeviceKeypair::generate().unwrap().public();
        runtime
            .apply_registry_row(&registry_row(peer, vec![]), 0)
            .await
            .unwrap();
        let offered = registry_candidate(CandidateKind::Public, Some("203.0.113.8:7841"), 2);
        let self_candidates = refreshed_self_candidates(7);
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();
        deliver_self_delta(
            &runtime,
            &shared,
            &mut state,
            &mut sink,
            self_candidates.clone(),
        )
        .await;
        assert_eq!(state.local_candidates, self_candidates);

        deliver_payload(
            &runtime,
            &shared,
            &mut state,
            &mut sink,
            connect_offer(peer, vec![offered]),
        )
        .await;

        assert!(sink.sent.is_empty(), "drop-quietly must emit no wire frame");
        assert_eq!(runtime.live_candidate_application_count(), 0);
        assert!(shared.store.rdv_candidates(peer).unwrap().is_empty());
        assert_eq!(shared.health.snapshot()["unverified_offers_dropped"], 1);
        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn unverified_connect_accepted_without_window_has_no_candidate_side_effect() {
        let (root, shared, runtime) = test_runtime("accepted-window-closed");
        let peer = DeviceKeypair::generate().unwrap().public();
        runtime
            .apply_registry_row(&registry_row(peer, vec![]), 0)
            .await
            .unwrap();
        let mut state = SessionState::new();
        state.record_connect_request(peer, 1, "ab".repeat(16));
        let mut sink = RecordingSink::default();
        deliver_payload(
            &runtime,
            &shared,
            &mut state,
            &mut sink,
            SignedPayload::ConnectAccepted(ConnectAccepted {
                from: peer.to_hex(),
                server_seq: DecimalString::new("1").unwrap(),
                issued_at_ms: DecimalString::new("1").unwrap(),
                candidates: vec![registry_candidate(
                    CandidateKind::Public,
                    Some("203.0.113.8:7841"),
                    2,
                )],
                offer_nonce: "ab".repeat(16),
            }),
        )
        .await;
        assert_eq!(
            runtime.live_candidate_application_count(),
            0,
            "unverified accepted must not change candidates outside a pairing window"
        );
        assert!(sink.sent.is_empty());
        assert!(
            state.requested.is_empty(),
            "expired approval cannot leave an outstanding retry"
        );
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn full_peer_candidate_queue_does_not_stall_control_pongs_or_other_peer() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let other = DeviceKeypair::generate().unwrap().public();
        let key = AccountSigningKeyPair::from_seed("account-test", [10; 32]);
        let (root, shared, old_runtime) =
            test_runtime_with_peer("candidate-full", Some((peer, true)));
        drop(old_runtime);
        let (mut peers, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
        for _ in 0..16 {
            runtime.apply_live_candidates(peer, vec![]).await;
        }
        let first = registry_candidate(CandidateKind::Public, Some("203.0.113.8:7841"), 2);
        let latest = registry_candidate(CandidateKind::Public, Some("203.0.113.9:7841"), 3);
        let signed_text = |payload: SignedPayload| {
            Message::Text(
                serde_json::to_string(&ServerMessage::Signed(
                    SignedEnvelope::sign(payload, &key)
                        .unwrap()
                        .to_raw()
                        .unwrap(),
                ))
                .unwrap()
                .into(),
            )
        };
        // The session's barrier snapshot comes first, then two offers from the
        // verified peer. Offers rather than accepts: an accept is applied only
        // when it answers a request this session sent, and these replayed
        // frames cannot know that request's random nonce.
        let barrier = signed_text(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: vec![registry_row(peer, Vec::new())],
        }));
        let frames =
            std::iter::once(barrier)
                .chain([first.clone(), latest.clone()].into_iter().enumerate().map(
                    |(i, candidate)| {
                        let SignedPayload::ConnectOffer(mut offer) =
                            connect_offer(peer, vec![candidate])
                        else {
                            unreachable!("connect_offer builds an offer")
                        };
                        offer.server_seq = DecimalString::from(i as u64 + 2);
                        signed_text(SignedPayload::ConnectOffer(offer))
                    },
                ))
                .chain([
                    Message::Pong(Vec::new().into()),
                    Message::Text(
                        serde_json::to_string(&signed_tombstone_at_seq(&key, other, 4))
                            .unwrap()
                            .into(),
                    ),
                ])
                .collect();
        let task = tokio::spawn({
            let shared = Arc::clone(&shared);
            let runtime = Arc::clone(&runtime);
            async move {
                let mut socket = ScriptedControlSocket::replay(frames);
                socket.close_when_drained = false;
                run_liveness_session(&mut socket, &shared, &runtime, &key).await
            }
        });
        timeout(Duration::from_secs(30), async {
            while !shared.store.rdv_is_tombstoned(other).unwrap() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("full peer queue must not stall buffered Pong and another peer's tombstone");
        assert_eq!(peers[0].drain_live_candidates_for_test(), vec![vec![]; 16]);
        let updates = timeout(Duration::from_secs(30), async {
            loop {
                let updates = peers[0].drain_live_candidates_for_test();
                if !updates.is_empty() {
                    break updates;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("latest candidates must arrive after the peer queue frees");
        assert_eq!(
            updates,
            vec![vec![latest]],
            "recover latest candidates, never stale intermediate sets"
        );
        task.abort();
        let _ = task.await;
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn full_peer_offer_is_not_accepted_before_candidate_handoff() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let (root, shared, old_runtime) = test_runtime_with_peer("offer-full", Some((peer, true)));
        drop(old_runtime);
        let (mut peers, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
        for _ in 0..16 {
            runtime.apply_live_candidates(peer, vec![]).await;
        }
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();
        let latest = vec![registry_candidate(
            CandidateKind::Public,
            Some("203.0.113.9:7841"),
            3,
        )];
        timeout(
            Duration::from_secs(30),
            deliver_payload(
                &runtime,
                &shared,
                &mut state,
                &mut sink,
                connect_offer(peer, latest.clone()),
            ),
        )
        .await
        .expect("full candidate queue must not park an offer handler");
        assert!(
            sink.sent.is_empty(),
            "do not accept an offer before handing off its candidates"
        );
        peers[0].drain_live_candidates_for_test();
        flush_pending_candidates(&mut sink, &runtime, &mut state, peer)
            .await
            .unwrap();
        assert_eq!(peers[0].drain_live_candidates_for_test(), vec![latest]);
        assert!(matches!(
            parse_client_message(&message_bytes(sink.sent.pop().unwrap()).unwrap()).unwrap(),
            ClientMessage::ConnectAccept(_)
        ));
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn live_pairing_window_is_read_per_offer_without_reconnect() {
        let (root, shared, runtime) = test_runtime("offer-window-open");
        let peer = DeviceKeypair::generate().unwrap().public();
        runtime
            .apply_registry_row(&registry_row(peer, vec![]), 0)
            .await
            .unwrap();
        rdv_cli_upsert_pairing_window(
            &root.join("store.db"),
            peer,
            unix_now_ms().saturating_add(60_000),
        )
        .unwrap();
        let self_candidates = refreshed_self_candidates(8);
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();
        deliver_self_delta(
            &runtime,
            &shared,
            &mut state,
            &mut sink,
            self_candidates.clone(),
        )
        .await;

        deliver_payload(
            &runtime,
            &shared,
            &mut state,
            &mut sink,
            connect_offer(
                peer,
                vec![registry_candidate(
                    CandidateKind::Public,
                    Some("203.0.113.9:7841"),
                    2,
                )],
            ),
        )
        .await;

        assert_eq!(sent_connect_accept(&sink).candidates, self_candidates);
        assert_eq!(runtime.live_candidate_application_count(), 1);
        assert_eq!(shared.health.snapshot()["unverified_offers_dropped"], 0);
        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn connect_offer_refreshes_only_sender_and_reconciles_cli_authority_changes() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) =
            test_runtime_with_peer("offer-targeted-roster", Some((peer, false)));
        let pending = shared
            .store
            .roster_commit(
                peer,
                RosterEntry::local(crate::roster::LocalTrust::Pending, 0),
            )
            .unwrap();
        assert_eq!(pending.roster_version, 1);
        // Grants trust through the ceremony the operator CLI runs, rather than
        // through a shortcut that reaches the same conditional update without a
        // pairing window. A setup helper that can grant permanent trust with no
        // live window is the thing the ceremony exists to prevent, so the test
        // tree should not keep one available.
        rdv_cli_begin_pairing_ceremony(
            &root.join("store.db"),
            peer,
            unix_now_ms().saturating_add(60_000),
        )
        .unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony(&root.join("store.db"), peer).unwrap(),
            RdvPairingConfirmationOutcome::Granted,
        );

        let account_key = AccountSigningKeyPair::from_seed("offer-targeted-roster", [19u8; 32]);
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();
        let reads_before_grant = shared.store.roster_read_counts();
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(connect_offer(peer, Vec::new())).unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(
            shared.store.roster_read_counts(),
            (reads_before_grant.0, reads_before_grant.1 + 1),
            "an offer must use one indexed sender lookup and no full-roster scan"
        );
        assert_eq!(runtime.effective_verified(peer), Some(true));
        assert_eq!(
            sent_connect_accept(&sink).offer_nonce,
            "00112233445566778899aabbccddeeff"
        );

        let mut downgraded = pending;
        downgraded.provenance = Provenance::Local(crate::roster::LocalTrust::Pending);
        shared.store.roster_commit(peer, downgraded).unwrap();
        sink.sent.clear();
        let reads_before_downgrade = shared.store.roster_read_counts();
        // The next frame of the same session carries the next server_seq.
        let SignedPayload::ConnectOffer(mut next_offer) = connect_offer(peer, Vec::new()) else {
            unreachable!("connect_offer builds an offer")
        };
        next_offer.server_seq = DecimalString::from(3);
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::ConnectOffer(next_offer)).unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(
            shared.store.roster_read_counts(),
            (reads_before_downgrade.0, reads_before_downgrade.1 + 1),
            "a sender downgrade must also reconcile through one indexed lookup"
        );
        assert_eq!(runtime.effective_verified(peer), Some(false));
        assert!(
            sink.sent.is_empty(),
            "the downgraded sender must not be accepted"
        );

        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn connect_offer_point_refresh_withdraws_retired_peer() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) =
            test_runtime_with_peer("offer-retired-roster", Some((peer, true)));
        shared.store.roster_delete(peer).unwrap();
        let account_key = AccountSigningKeyPair::from_seed("offer-retired-roster", [20u8; 32]);
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();

        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(connect_offer(peer, Vec::new())).unwrap(),
        )
        .await
        .unwrap();

        assert!(
            sink.sent.is_empty(),
            "an offer from a peer whose roster row vanished must be refused"
        );
        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn connect_offer_roster_read_error_retains_current_admission() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) =
            test_runtime_with_peer("offer-roster-read-error", Some((peer, true)));
        shared.store.fault_hooks().arm(FaultPoint::RosterRead);
        let account_key = AccountSigningKeyPair::from_seed("offer-roster-read-error", [21u8; 32]);
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();

        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(connect_offer(peer, Vec::new())).unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(
            sent_connect_accept(&sink).offer_nonce,
            "00112233445566778899aabbccddeeff",
            "a roster read error must retain the current admission authority"
        );
        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn org_resync_bulk_publishes_returned_rows_without_full_roster_reload() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) =
            test_runtime_with_peer("resync-bulk-publication", Some((peer, false)));
        let before = shared
            .store
            .roster_commit(
                peer,
                RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Member),
                    roster_version: 0,
                    device_epoch: 1,
                    org: Some("org".into()),
                    account: Some("account".into()),
                    membership_epoch: Some(1),
                    grant_ref: Some("grant".into()),
                    session_assertion_anchor_ms: Some(unix_now_ms()),
                    reenrollment_enrollment_id: None,
                    resync_required: false,
                    device_class: None,
                },
            )
            .unwrap();
        let reads_before = shared.store.roster_read_counts();

        let generation = runtime.begin_control_reconnect();
        runtime.mark_org_resync_required(generation).await.unwrap();

        let marked = shared.store.roster_entry(peer).unwrap().unwrap();
        assert!(marked.resync_required);
        assert_eq!(marked.roster_version, before.roster_version + 1);
        assert_eq!(shared.roster.entry(peer), Some(marked.clone()));
        assert_eq!(shared.store.roster_read_counts().0, reads_before.0);

        runtime.confirm_bundle_freshness(generation).await.unwrap();

        let cleared = shared.store.roster_entry(peer).unwrap().unwrap();
        assert!(!cleared.resync_required);
        assert_eq!(cleared.roster_version, marked.roster_version + 1);
        assert_eq!(shared.roster.entry(peer), Some(cleared));
        assert_eq!(shared.store.roster_read_counts().0, reads_before.0);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn failed_reconnect_mark_keeps_all_org_admission_closed_and_tears_down() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let store_only_peer = DeviceKeypair::generate().unwrap().public();
        let local_peer = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) =
            test_runtime_with_peer("resync-failure-backstop", Some((peer, false)));

        let mut member = org_member(1, false);
        member.roster_version = 2;
        let member = shared.store.roster_commit(peer, member).unwrap();
        runtime.refresh_roster_entry_from_store(peer).await;
        assert_eq!(runtime.new_session_allowed_for_test(peer), Some(true));

        let generation = runtime.begin_control_reconnect();
        assert_eq!(runtime.new_session_allowed_for_test(peer), Some(false));

        // This identity appears only in the durable store after the generation
        // backstop is active; it must not escape through a missing map entry.
        let store_only = shared
            .store
            .roster_commit(store_only_peer, org_member(1, false))
            .unwrap();
        shared
            .store
            .fault_hooks()
            .arm(FaultPoint::BeforeRosterResyncBulkCommit);
        let result = commit_reconnect_resync(&runtime, generation).await;
        assert!(matches!(result, Err(ControlError::RosterResyncNotDurable)));
        assert!(
            !shared
                .store
                .roster_entry(peer)
                .unwrap()
                .unwrap()
                .resync_required
        );

        // The failed write and ordinary stale publication cannot reopen either
        // a loaded admission or an identity that was store-only during marking.
        runtime.refresh_roster_entry_from_store(peer).await;
        assert!(!shared.roster.org_session_admission_fresh(
            store_only_peer,
            &store_only,
            unix_now_ms(),
        ));
        shared.roster.publish(store_only_peer, store_only.clone());
        assert_eq!(runtime.new_session_allowed_for_test(peer), Some(false));
        assert!(!shared.roster.org_session_admission_fresh(
            store_only_peer,
            &store_only,
            unix_now_ms(),
        ));

        // The overlay is only a new-session backstop: established authority
        // remains verified and therefore keeps its assertion-grace behavior.
        assert_eq!(runtime.effective_verified(peer), Some(true));
        assert!(shared.roster.org_session_admission_fresh(
            local_peer,
            &RosterEntry::local(crate::roster::LocalTrust::Verified, 1),
            unix_now_ms(),
        ));
        assert_eq!(shared.roster.entry(peer), Some(member));

        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn reconnect_freshness_clears_per_peer_for_push_and_all_peers_for_bundle() {
        let peer_one = DeviceKeypair::generate().unwrap().public();
        let peer_two = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) = test_runtime("resync-generation-clearing");
        for peer in [peer_one, peer_two] {
            let entry = shared
                .store
                .roster_commit(peer, org_member(1, false))
                .unwrap();
            shared.roster.publish(peer, entry);
        }

        let generation = runtime.begin_control_reconnect();
        runtime.mark_org_resync_required(generation).await.unwrap();
        for peer in [peer_one, peer_two] {
            let entry = shared.store.roster_entry(peer).unwrap().unwrap();
            assert!(!shared
                .roster
                .org_session_admission_fresh(peer, &entry, unix_now_ms(),));
        }

        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer_one,
                    fed_core::rdv::EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 1,
                        reason: fed_core::rdv::EpochPushReason::Revoked,
                    },
                )
                .await,
            crate::runtime::EpochPushDisposition::Idempotent
        );
        let peer_one_entry = shared.store.roster_entry(peer_one).unwrap().unwrap();
        let peer_two_entry = shared.store.roster_entry(peer_two).unwrap().unwrap();
        assert!(shared.roster.org_session_admission_fresh(
            peer_one,
            &peer_one_entry,
            unix_now_ms(),
        ));
        assert!(!shared.roster.org_session_admission_fresh(
            peer_two,
            &peer_two_entry,
            unix_now_ms(),
        ));

        runtime.confirm_bundle_freshness(generation).await.unwrap();
        for peer in [peer_one, peer_two] {
            let entry = shared.store.roster_entry(peer).unwrap().unwrap();
            assert!(shared
                .roster
                .org_session_admission_fresh(peer, &entry, unix_now_ms(),));
        }

        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn verified_static_peer_bypasses_pairing_window() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) = test_runtime_with_peer("offer-verified", Some((peer, true)));
        let self_candidates = refreshed_self_candidates(9);
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();
        deliver_self_delta(
            &runtime,
            &shared,
            &mut state,
            &mut sink,
            self_candidates.clone(),
        )
        .await;

        deliver_payload(
            &runtime,
            &shared,
            &mut state,
            &mut sink,
            connect_offer(peer, vec![]),
        )
        .await;

        assert_eq!(sent_connect_accept(&sink).candidates, self_candidates);
        assert_eq!(runtime.live_candidate_application_count(), 1);
        assert_eq!(shared.health.snapshot()["unverified_offers_dropped"], 0);
        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn connect_accept_waits_for_the_echoed_row() {
        // Startup shape: the first advertisement is in flight while an offer
        // arrives. The mirror still holds generation-7 entries, but the cloud
        // re-stamps every entry on each update, so no pre-update entry is
        // byte-equal to the new row. The accept stays queued until the echo
        // arrives as an own-row delta, then goes out from the echoed row with
        // the new generation entries.
        let peer = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) =
            test_runtime_with_peer("accept-echoed-row", Some((peer, true)));
        let old_self = refreshed_self_candidates(7);
        assert_eq!(old_self.len(), 3);
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();
        deliver_self_delta(&runtime, &shared, &mut state, &mut sink, old_self.clone()).await;
        let advertised = lan_candidate_set("192.168.1.70:7841");
        send_candidate_update(&mut sink, &mut state, &advertised)
            .await
            .unwrap();
        assert!(state.self_row_in_flight_since.is_some());
        sink.sent.clear();
        deliver_payload(
            &runtime,
            &shared,
            &mut state,
            &mut sink,
            connect_offer(
                peer,
                vec![registry_candidate(
                    CandidateKind::Public,
                    Some("203.0.113.9:7841"),
                    3,
                )],
            ),
        )
        .await;
        assert!(
            sink.sent.is_empty(),
            "the offer must stay queued while the update is in flight"
        );
        assert!(state.pending_candidates.contains_key(&peer));
        assert_eq!(runtime.live_candidate_application_count(), 0);
        let mut expected_lan = registry_candidate(CandidateKind::Lan, Some("192.168.1.70:7841"), 8);
        expected_lan.provenance = CandidateProvenance::SelfReported;
        let echoed = vec![
            expected_lan.clone(),
            registry_candidate(CandidateKind::Relay, None, 8),
        ];
        deliver_self_delta(&runtime, &shared, &mut state, &mut sink, echoed.clone()).await;
        let accept = sent_connect_accept(&sink);
        assert_eq!(
            accept.candidates, echoed,
            "the queued offer must be answered from the echoed row, not the stale mirror"
        );
        assert!(
            accept
                .candidates
                .iter()
                .all(|candidate| candidate.generation.as_str() == "8"),
            "the accept must carry the new generation entries from the echo"
        );
        assert!(state.pending_candidates.is_empty());
        assert!(state.self_row_in_flight_since.is_none());
        assert_eq!(runtime.live_candidate_application_count(), 1);
        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test(start_paused = true)]
    async fn connect_accept_echo_bound_sends_from_mirror() {
        // A lost echo must never stall accepts. With no own-row delta, the
        // bound clears the in-flight marker and the queued offer goes out
        // from the current mirror even if the echo is lost.
        let peer = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) =
            test_runtime_with_peer("accept-echo-bound", Some((peer, true)));
        let old_self = refreshed_self_candidates(7);
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();
        deliver_self_delta(&runtime, &shared, &mut state, &mut sink, old_self.clone()).await;
        let advertised = lan_candidate_set("192.168.1.70:7841");
        send_candidate_update(&mut sink, &mut state, &advertised)
            .await
            .unwrap();
        sink.sent.clear();
        deliver_payload(
            &runtime,
            &shared,
            &mut state,
            &mut sink,
            connect_offer(
                peer,
                vec![registry_candidate(
                    CandidateKind::Public,
                    Some("203.0.113.9:7841"),
                    3,
                )],
            ),
        )
        .await;
        assert!(sink.sent.is_empty());
        tokio::time::advance(SELF_ROW_ECHO_TIMEOUT + Duration::from_millis(10)).await;
        retry_pending_candidates(&mut sink, &shared, &runtime, &mut state)
            .await
            .unwrap();
        let accept = sent_connect_accept(&sink);
        assert_eq!(
            accept.candidates, old_self,
            "past the echo bound the queued offer falls back to the current mirror"
        );
        assert!(state.self_row_in_flight_since.is_none());
        assert!(state.pending_candidates.is_empty());
        assert_eq!(runtime.live_candidate_application_count(), 1);
        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn pairing_window_expiring_now_drops_the_offer_again() {
        let (root, shared, runtime) = test_runtime("offer-window-expired");
        let peer = DeviceKeypair::generate().unwrap().public();
        runtime
            .apply_registry_row(&registry_row(peer, vec![]), 0)
            .await
            .unwrap();
        shared
            .store
            .rdv_upsert_pairing_window(&peer.to_hex(), unix_now_ms())
            .unwrap();
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();

        deliver_payload(
            &runtime,
            &shared,
            &mut state,
            &mut sink,
            connect_offer(peer, vec![]),
        )
        .await;

        assert!(sink.sent.is_empty());
        assert_eq!(runtime.live_candidate_application_count(), 0);
        assert_eq!(shared.health.snapshot()["unverified_offers_dropped"], 1);
        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }

    async fn deliver_tombstone(
        runtime: &Arc<RendezvousRuntime>,
        shared: &Arc<Shared>,
        account_key: &AccountSigningKeyPair,
        peer: PublicKey,
        sink: &mut RecordingSink,
    ) -> Result<(), ControlError> {
        let credential = RendezvousCredential {
            device_token: "unused-test-token".to_string(),
            account_signing_key: account_key.pin(),
            device_joined: Vec::new(),
            acked_device_fingerprints: Vec::new(),
            tombstones: Vec::new(),
        };
        let claims = DeviceTokenClaims {
            account_id: "account-test".to_string(),
            x25519_pubkey_hex: shared.keypair.public().to_hex(),
            token_id: "token-test".to_string(),
            token_version: "1".to_string(),
            expires_at_ms: DecimalString::new("4102444800000").unwrap(),
        };
        let config = fed_core::profile::RendezvousConfig {
            account: true,
            control_url: "wss://control.example/v1/ws".to_string(),
            relay_base_url: "wss://relay.example".to_string(),
            allow_insecure_relay: false,
            device_token_path: PathBuf::from("/tmp/fed-rdv-control.token"),
        };
        let context = ControlSessionContext {
            shared,
            runtime,
            config: &config,
            credential: &credential,
            claims: &claims,
        };
        let message = signed_tombstone(account_key, peer);
        let mut state = SessionState::new();
        seed_cursor_before_first_frame(&mut state, &message);
        handle_server_message(
            sink,
            context,
            &mut state,
            &mut PendingRelayGrants::new(),
            message,
            &[],
        )
        .await
    }

    #[allow(clippy::result_large_err)]
    fn negotiate_rdv_subprotocol(
        _: &Request,
        mut response: Response,
    ) -> Result<Response, ErrorResponse> {
        response.headers_mut().insert(
            SEC_WEBSOCKET_PROTOCOL,
            RDV_SUBPROTOCOL
                .parse()
                .expect("valid websocket protocol header"),
        );
        Ok(response)
    }

    fn control_test_config(
        root: &std::path::Path,
        shared: &Shared,
        account_key: &AccountSigningKeyPair,
        address: std::net::SocketAddr,
    ) -> fed_core::profile::RendezvousConfig {
        let token_body = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "account_id": "account-test",
                "x25519_pubkey_hex": shared.keypair.public().to_hex(),
                "token_id": "token-test",
                "token_version": "1",
                "expires_at_ms": "4102444800000",
            }))
            .unwrap(),
        );
        let device_token_path = root.join("device-token.json");
        write_credential(
            &device_token_path,
            &RendezvousCredential {
                device_token: format!("{token_body}.test-signature"),
                account_signing_key: account_key.pin(),
                device_joined: Vec::new(),
                acked_device_fingerprints: Vec::new(),
                tombstones: Vec::new(),
            },
        )
        .unwrap();
        fed_core::profile::RendezvousConfig {
            account: true,
            control_url: format!("ws://{address}/v1/ws"),
            relay_base_url: "ws://relay.example".to_string(),
            allow_insecure_relay: true,
            device_token_path,
        }
    }

    fn hello_challenge_frame() -> Message {
        let challenge = HelloChallenge {
            challenge_id: "01J4K9M3T2D0RZ1P1A9P7D6V5Q".to_string(),
            nonce: "55".repeat(32),
            server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
            expires_at_ms: DecimalString::new("4102444800000").unwrap(),
        };
        Message::Text(
            canonical_json(&ServerMessage::HelloChallenge(challenge))
                .unwrap()
                .into(),
        )
    }

    /// A data frame the session processes without ending: this session's
    /// signed registry_snapshot barrier.
    fn barrier_snapshot_frame(account_key: &AccountSigningKeyPair) -> Message {
        let payload = SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: Vec::new(),
        });
        server_message_frame(&ServerMessage::Signed(
            SignedEnvelope::sign(payload, account_key)
                .unwrap()
                .to_raw()
                .unwrap(),
        ))
    }

    async fn assert_control_frame_is_skipped(tag: &str, frame: Message) {
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [9; 32]);
        let (root, shared, runtime) = test_runtime(tag);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let config =
            control_test_config(&root, &shared, &account_key, listener.local_addr().unwrap());
        let (_relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
        let (_candidate_sender, mut candidate_updates) = watch::channel(CandidateSet::empty());
        let data_frame = barrier_snapshot_frame(&account_key);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_hdr_async(stream, negotiate_rdv_subprotocol)
                .await
                .unwrap();
            let _ = ws.send(hello_challenge_frame()).await;
            for _ in 0..2 {
                let _ = timeout(std::time::Duration::from_secs(30), ws.next()).await;
            }
            // Ping has a reply to wait for; Pong does not. Keep the no-reply
            // observation short rather than exhausting the session's hang guard.
            let reply_wait = if matches!(&frame, Message::Ping(_)) {
                std::time::Duration::from_secs(30)
            } else {
                std::time::Duration::from_secs(1)
            };
            let _ = ws.send(frame).await;
            let _ = ws.send(data_frame).await;
            let _ = timeout(reply_wait, ws.next()).await;
            let _ = ws.send(Message::Close(None)).await;
        });
        let result = timeout(
            CONTROL_CONNECT_TIMEOUT * 2,
            run_control_session(
                Arc::clone(&shared),
                Arc::clone(&runtime),
                &config,
                &mut relay_requests,
                &mut candidate_updates,
            ),
        )
        .await
        .expect("control session should not hang after receiving a control frame");
        if let Err(error) = result {
            assert!(
                matches!(error, ControlError::Protocol(ref message) if message == "websocket closed"),
                "the server closed only after the barrier data frame: {error:?}"
            );
        }
        server.await.unwrap();
        assert_eq!(shared.health.snapshot()["rendezvous"], "unreachable");

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn ping_mid_session_is_skipped_and_next_data_frame_is_processed() {
        assert_control_frame_is_skipped("ping-control-frame", Message::Ping(vec![1].into())).await;
    }

    #[tokio::test]
    async fn pong_mid_session_is_skipped_and_next_data_frame_is_processed() {
        assert_control_frame_is_skipped("pong-control-frame", Message::Pong(vec![1].into())).await;
    }

    async fn liveness_wait<T>(
        future: impl std::future::Future<Output = T>,
        message: &'static str,
    ) -> T {
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let watchdog =
            tokio::task::spawn_blocking(move || stop_rx.recv_timeout(Duration::from_secs(30)));
        tokio::pin!(future);
        tokio::select! {
            result = &mut future => { let _ = stop_tx.send(()); result },
            _ = watchdog => panic!("{message}"),
        }
    }

    async fn liveness_event(
        events: &mut tokio::sync::mpsc::UnboundedReceiver<LivenessEvent>,
        expected: LivenessEvent,
        message: &'static str,
    ) {
        liveness_wait(
            async {
                loop {
                    match events.recv().await {
                        Some(event) if event == expected => return,
                        Some(_) => {}
                        None => panic!("{message}"),
                    }
                }
            },
            message,
        )
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn missing_pong_exits_authenticated_session_with_staleness_error() {
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [26; 32]);
        let (root, shared, runtime) = test_runtime("pong-stale");
        let (events_tx, mut events_rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn({
            let shared = Arc::clone(&shared);
            let runtime = Arc::clone(&runtime);
            async move {
                let mut socket = ScriptedControlSocket::silent().observe_liveness(events_tx);
                let result =
                    run_liveness_session(&mut socket, &shared, &runtime, &account_key).await;
                (result, socket)
            }
        });

        liveness_event(
            &mut events_rx,
            LivenessEvent::Ready,
            "authenticated heartbeat loop never armed",
        )
        .await;
        tokio::time::advance(CONTROL_PING_INTERVAL).await;
        liveness_event(
            &mut events_rx,
            LivenessEvent::Ping,
            "authenticated session never sent its first Ping",
        )
        .await;
        tokio::time::advance(CONTROL_PONG_STALENESS).await;
        let (result, socket) = liveness_wait(
            task,
            "a missing Pong must end the authenticated session after its staleness window",
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(ControlError::ControlPongStale)));
        assert_eq!(
            socket
                .sent
                .iter()
                .filter(|message| matches!(message, Message::Ping(_)))
                .count(),
            1,
            "the stale session must have sent exactly one liveness Ping"
        );

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_heartbeat_consumes_buffered_pong_before_stale_close() {
        let key = AccountSigningKeyPair::from_seed("account-test", [9; 32]);
        let (root, shared, runtime) = test_runtime("buffered-pong");
        for _ in 0..64 {
            let mut socket = ScriptedControlSocket::ponging(Duration::ZERO, 1);
            socket.ping_flush_delay = Some(CONTROL_PONG_STALENESS + Duration::from_secs(5));
            let result = run_liveness_session(&mut socket, &shared, &runtime, &key).await;
            assert!(
                result.is_ok(),
                "buffered Pong must be consumed before stale adjudication: {result:?}"
            );
            assert_eq!(
                socket.close_after_pongs,
                Some(0),
                "the buffered Pong was actually read"
            );
        }
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn pongs_across_several_heartbeat_intervals_keep_session_alive() {
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [27; 32]);
        let (root, shared, runtime) = test_runtime("pong-healthy");
        let (events_tx, mut events_rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn({
            let shared = Arc::clone(&shared);
            let runtime = Arc::clone(&runtime);
            async move {
                let mut socket = ScriptedControlSocket::ponging(Duration::from_secs(5), 3)
                    .observe_liveness(events_tx);
                let result =
                    run_liveness_session(&mut socket, &shared, &runtime, &account_key).await;
                (result, socket)
            }
        });

        const MESSAGE: &str =
            "three promptly answered heartbeat intervals must not declare the socket stale";
        liveness_event(&mut events_rx, LivenessEvent::Ready, MESSAGE).await;
        for interval in 0..3 {
            tokio::time::advance(if interval == 0 {
                CONTROL_PING_INTERVAL
            } else {
                CONTROL_PING_INTERVAL - Duration::from_secs(5)
            })
            .await;
            liveness_event(&mut events_rx, LivenessEvent::Ping, MESSAGE).await;
            tokio::time::advance(Duration::from_secs(5)).await;
            liveness_event(&mut events_rx, LivenessEvent::Pong, MESSAGE).await;
        }
        let (result, socket) = liveness_wait(task, MESSAGE).await.unwrap();
        assert!(result.is_ok());
        assert_eq!(
            socket
                .sent
                .iter()
                .filter(|message| matches!(message, Message::Ping(_)))
                .count(),
            3
        );

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn pong_within_staleness_window_keeps_session_alive() {
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [28; 32]);
        let (root, shared, runtime) = test_runtime("pong-late");
        let (events_tx, mut events_rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn({
            let shared = Arc::clone(&shared);
            let runtime = Arc::clone(&runtime);
            async move {
                let mut socket = ScriptedControlSocket::ponging(
                    CONTROL_PONG_STALENESS - Duration::from_secs(1),
                    2,
                )
                .observe_liveness(events_tx);
                let result =
                    run_liveness_session(&mut socket, &shared, &runtime, &account_key).await;
                (result, socket)
            }
        });

        const MESSAGE: &str =
            "a second late-but-valid Pong must also avoid a false-positive staleness exit";
        liveness_event(&mut events_rx, LivenessEvent::Ready, MESSAGE).await;
        tokio::time::advance(CONTROL_PING_INTERVAL).await;
        liveness_event(&mut events_rx, LivenessEvent::Ping, MESSAGE).await;
        tokio::time::advance(CONTROL_PONG_STALENESS - Duration::from_secs(1)).await;
        liveness_event(&mut events_rx, LivenessEvent::Pong, MESSAGE).await;
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(
            !task.is_finished(),
            "a Pong just inside the staleness window must keep the session alive"
        );
        tokio::time::advance(CONTROL_PING_INTERVAL - CONTROL_PONG_STALENESS).await;
        liveness_event(&mut events_rx, LivenessEvent::Ping, MESSAGE).await;
        tokio::time::advance(CONTROL_PONG_STALENESS - Duration::from_secs(1)).await;
        liveness_event(&mut events_rx, LivenessEvent::Pong, MESSAGE).await;
        let (result, _) = liveness_wait(task, MESSAGE).await.unwrap();
        assert!(result.is_ok());

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn stale_pong_reconnects_through_the_existing_control_client_loop() {
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [29; 32]);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let (root, shared, runtime) =
            test_runtime_with_control("pong-stale-reconnect", listener.local_addr().unwrap());
        let config =
            control_test_config(&root, &shared, &account_key, listener.local_addr().unwrap());
        let (first_authenticated, first_authenticated_rx) = tokio::sync::oneshot::channel();
        let (session_loop_ready, session_loop_ready_rx) = tokio::sync::oneshot::channel();
        let (second_dial_seen, second_dial_seen_rx) = tokio::sync::oneshot::channel();
        let first_ping_seen = Arc::new(AtomicBool::new(false));
        let server_hold_cancel = CancellationToken::new();
        let server = tokio::spawn({
            let first_ping_seen = Arc::clone(&first_ping_seen);
            let server_hold_cancel = server_hold_cancel.clone();
            async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut first = accept_hdr_async(stream, negotiate_rdv_subprotocol)
                    .await
                    .unwrap();
                first.send(hello_challenge_frame()).await.unwrap();
                for _ in 0..2 {
                    first.next().await.unwrap().unwrap();
                }
                first_authenticated.send(()).unwrap();
                // The extra candidate update is sent only after the client has entered
                // its select loop, which also means the heartbeat interval is installed.
                first.next().await.unwrap().unwrap();
                session_loop_ready.send(()).unwrap();
                assert!(matches!(
                    first.next().await.unwrap().unwrap(),
                    Message::Ping(_)
                ));
                first_ping_seen.store(true, Ordering::SeqCst);

                // Reading another server-side frame would flush tungstenite's automatic
                // Pong. Keep this socket parked after its Ping so the client observes
                // the same half-open condition as an evicted durable object.
                let first_holder = tokio::spawn({
                    let server_hold_cancel = server_hold_cancel.clone();
                    async move {
                        server_hold_cancel.cancelled().await;
                        drop(first);
                    }
                });

                let (second, _) = listener.accept().await.unwrap();
                second_dial_seen.send(()).unwrap();
                server_hold_cancel.cancelled().await;
                drop(second);
                first_holder.await.unwrap();
            }
        });
        let (_relay_handle, relay_requests) = crate::rdv_relay::relay_control_channel();
        let (candidate_sender, candidate_updates) = watch::channel(CandidateSet::empty());
        let control = spawn_control_client(
            Arc::clone(&shared),
            Arc::clone(&runtime),
            relay_requests,
            candidate_updates,
            Arc::new(Renewal::production(
                config.device_token_path.clone(),
                &config.control_url,
                Arc::clone(&shared.keypair),
            )),
        )
        .expect("test profile configures control");

        first_authenticated_rx.await.unwrap();
        candidate_sender.send(CandidateSet::empty()).unwrap();
        session_loop_ready_rx.await.unwrap();
        tokio::time::pause();
        tokio::time::advance(CONTROL_PING_INTERVAL).await;
        // The Ping crosses a real loopback socket to the server task, and how many
        // scheduler passes that takes depends on host load. Step paused time in small
        // increments and yield each step so the I/O driver can deliver the frame.
        // Stepping by hand keeps time from auto-advancing, and the total budget stays
        // far below CONTROL_PONG_STALENESS so the client's staleness check cannot
        // fire while this loop is still waiting for the first Ping.
        const PING_WAIT_STEP: Duration = Duration::from_millis(10);
        const PING_WAIT_STEPS: u32 = 200;
        const {
            assert!(
                PING_WAIT_STEP.as_millis() * PING_WAIT_STEPS as u128
                    <= CONTROL_PONG_STALENESS.as_millis() / 4
            );
        }
        let mut ping_wait_steps = 0;
        while !first_ping_seen.load(Ordering::SeqCst) {
            assert!(
                ping_wait_steps < PING_WAIT_STEPS,
                "the heartbeat must send its first Ping after the configured interval"
            );
            tokio::time::advance(PING_WAIT_STEP).await;
            tokio::task::yield_now().await;
            ping_wait_steps += 1;
        }
        tokio::time::advance(CONTROL_PONG_STALENESS).await;
        tokio::task::yield_now().await;
        assert_eq!(
            shared.health.snapshot()["rendezvous"],
            "unreachable",
            "the missing Pong must end the first authenticated session before backoff"
        );
        // Reconnect checks enrollment custody on the blocking pool before the
        // next generation begins. Advancing timers and yielding twice does not
        // guarantee that disk work has run. Resume real time and wait for the
        // server to accept the next dial, retaining both sockets until teardown.
        tokio::time::resume();
        liveness_wait(
            second_dial_seen_rx,
            "the stale-Pong session must redial after backoff",
        )
        .await
        .unwrap();
        assert!(
            !control.is_finished(),
            "the stale-Pong error must not terminate the control client task"
        );
        assert_eq!(
            shared.roster.reconnect_generation(),
            2,
            "the stale session must begin a fresh reconnect generation"
        );

        shared.shutdown.cancel();
        server_hold_cancel.cancel();
        server.await.unwrap();
        control.abort();
        let _ = control.await;
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn first_challenge_read_times_out() {
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [9; 32]);
        let (root, shared, runtime) = test_runtime("hello-timeout");
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let config =
            control_test_config(&root, &shared, &account_key, listener.local_addr().unwrap());
        let (_relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
        let (_candidate_sender, mut candidate_updates) = watch::channel(CandidateSet::empty());
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_hdr_async(stream, negotiate_rdv_subprotocol)
                .await
                .unwrap();
            let _ = timeout(CONTROL_CONNECT_TIMEOUT * 2, ws.next()).await;
        });

        // The challenge wait has its own, shorter budget than the upgrade.
        let error = timeout(
            CONTROL_CHALLENGE_TIMEOUT * 2,
            run_control_session(
                Arc::clone(&shared),
                Arc::clone(&runtime),
                &config,
                &mut relay_requests,
                &mut candidate_updates,
            ),
        )
        .await
        .expect("hello challenge read must be bounded")
        .unwrap_err();
        assert!(matches!(
            error,
            ControlError::Protocol(message) if message == "hello challenge timeout"
        ));
        server.await.unwrap();

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_control_write_reconnects_through_snapshot_and_applies_queued_tombstone() {
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [20; 32]);
        let peer = DeviceKeypair::generate().unwrap().public();
        let authority_peer = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) =
            test_runtime_with_peer("control-write-reconnect", Some((peer, true)));
        let authority_entry = shared
            .store
            .roster_commit(authority_peer, org_member(1, false))
            .unwrap();
        shared.roster.publish(authority_peer, authority_entry);
        assert_eq!(runtime.new_session_allowed_for_test(peer), Some(true));

        let queued_tombstone =
            server_message_frame(&signed_tombstone_at_seq(&account_key, peer, 2));
        let (mut stalled, write_blocked) =
            ScriptedControlSocket::blocked_after(2, vec![queued_tombstone]);
        let (relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
        let (_candidate_sender, mut candidate_updates) = watch::channel(CandidateSet::empty());
        let (credential, claims, config, challenge) =
            authenticated_session_inputs(&shared, &account_key);
        let first_generation = runtime.begin_control_reconnect();
        let (session_result, relay_result, blocked_result) =
            timeout(CONTROL_WRITE_TIMEOUT + Duration::from_secs(1), async {
                tokio::join!(
                    test_authenticated_control_session(
                        &mut stalled,
                        &shared,
                        &runtime,
                        &config,
                        &credential,
                        &claims,
                        challenge,
                        first_generation,
                        &mut relay_requests,
                        &mut candidate_updates,
                    ),
                    relay_handle.request_grant(peer),
                    write_blocked,
                )
            })
            .await
            .expect("a stalled relay-open write must return before the test bound");
        blocked_result.expect("the relay-open write never reached the pending sink");
        assert!(matches!(
            session_result,
            Err(ControlError::ControlWriteTimeout)
        ));
        assert!(matches!(relay_result, Err(RelayControlError::Disconnected)));
        assert_eq!(
            stalled.sent.len(),
            2,
            "hello and candidate update must finish"
        );
        assert_eq!(shared.health.snapshot()["rendezvous"], "unreachable");
        assert_eq!(runtime.tombstoned_for_test(peer), Some(false));
        assert_eq!(runtime.new_session_allowed_for_test(peer), Some(true));
        assert!(
            shared
                .store
                .roster_entry(authority_peer)
                .unwrap()
                .unwrap()
                .resync_required,
            "the first authenticated session must commit its reconnect barrier"
        );

        let stranded_tombstone = stalled
            .incoming
            .pop_front()
            .expect("the inbound tombstone must remain queued behind the stalled write");
        runtime
            .confirm_bundle_freshness(first_generation)
            .await
            .unwrap();
        assert!(
            !shared
                .store
                .roster_entry(authority_peer)
                .unwrap()
                .unwrap()
                .resync_required
        );

        let snapshot = ServerMessage::Signed(
            SignedEnvelope::sign(
                SignedPayload::RegistrySnapshot(RegistrySnapshot {
                    server_seq: DecimalString::from(1),
                    devices: vec![registry_row(shared.keypair.public(), Vec::new())],
                }),
                &account_key,
            )
            .unwrap()
            .to_raw()
            .unwrap(),
        );
        let mut replay = ScriptedControlSocket::replay(vec![
            server_message_frame(&snapshot),
            stranded_tombstone,
        ]);
        let (_relay_handle, mut replay_relay_requests) = crate::rdv_relay::relay_control_channel();
        let (_candidate_sender, mut candidate_updates) = watch::channel(CandidateSet::empty());
        let (credential, claims, config, challenge) =
            authenticated_session_inputs(&shared, &account_key);
        let replay_generation = runtime.begin_control_reconnect();
        timeout(
            CONTROL_WRITE_TIMEOUT + Duration::from_secs(1),
            test_authenticated_control_session(
                &mut replay,
                &shared,
                &runtime,
                &config,
                &credential,
                &claims,
                challenge,
                replay_generation,
                &mut replay_relay_requests,
                &mut candidate_updates,
            ),
        )
        .await
        .expect("the reconnect replay must finish")
        .expect("the reconnect replay must apply the snapshot and tombstone");

        assert!(
            shared
                .store
                .roster_entry(authority_peer)
                .unwrap()
                .unwrap()
                .resync_required,
            "the timeout-driven reconnect must commit a fresh authority barrier"
        );
        assert_eq!(runtime.tombstoned_for_test(peer), Some(true));
        assert_eq!(runtime.new_session_allowed_for_test(peer), Some(false));
        assert!(replay.sent.iter().any(|message| {
            message_bytes(message.clone())
                .ok()
                .and_then(|bytes| parse_client_message(&bytes).ok())
                .is_some_and(|message| matches!(message, ClientMessage::TombstoneAck(_)))
        }));

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn timed_out_control_write_clears_connected_health() {
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [21; 32]);
        let peer = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) = test_runtime("control-write-health");
        let (mut stalled, write_blocked) = ScriptedControlSocket::blocked_after(2, Vec::new());
        let (relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
        let (_candidate_sender, mut candidate_updates) = watch::channel(CandidateSet::empty());
        let (credential, claims, config, challenge) =
            authenticated_session_inputs(&shared, &account_key);
        let reconnect_generation = runtime.begin_control_reconnect();

        let (session_result, _relay_result, blocked_result) =
            timeout(CONTROL_WRITE_TIMEOUT + Duration::from_secs(1), async {
                tokio::join!(
                    test_authenticated_control_session(
                        &mut stalled,
                        &shared,
                        &runtime,
                        &config,
                        &credential,
                        &claims,
                        challenge,
                        reconnect_generation,
                        &mut relay_requests,
                        &mut candidate_updates,
                    ),
                    relay_handle.request_grant(peer),
                    write_blocked,
                )
            })
            .await
            .expect("a stalled control write must return before the test bound");
        blocked_result.expect("the control write never reached the pending sink");
        assert!(matches!(
            session_result,
            Err(ControlError::ControlWriteTimeout)
        ));
        assert_eq!(
            shared.health.snapshot()["rendezvous"],
            "unreachable",
            "health must be cleared before reconnect backoff"
        );

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn slow_progressing_control_write_finishes_before_established_deadline() {
        let mut sink = SlowProgressSink::new();
        let started = Instant::now();
        write_control_message(
            &mut sink,
            Message::Text(r#"{"seq":"1","type":"candidate_update"}"#.into()),
        )
        .await
        .expect("a progressing 20-second write must not be treated as stalled");
        let elapsed = Instant::now().duration_since(started);
        assert_eq!(elapsed, Duration::from_secs(20));
        assert!(elapsed < CONTROL_WRITE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn ack_drain_and_relay_open_share_the_control_write_deadline() {
        let (root, shared, _runtime) = test_runtime("control-write-paths");
        let joined = DeviceKeypair::generate().unwrap().public();
        shared
            .store
            .rdv_insert_join_notice("join-write-paths", joined, "tablet", "ios", "1000")
            .unwrap();
        shared
            .store
            .rdv_request_join_acks_for_fingerprint(&joined.fingerprint(), 2000)
            .unwrap();

        let mut ack_sink = ScriptedControlSocket::pending_writer();
        let mut ack_state = SessionState::new();
        let ack_error = timeout(
            CONTROL_WRITE_TIMEOUT + Duration::from_secs(1),
            drain_ack_outbox(&mut ack_sink, &shared, &mut ack_state),
        )
        .await
        .expect("ACK drain bypassed the shared control-write deadline")
        .unwrap_err();
        assert!(matches!(ack_error, ControlError::ControlWriteTimeout));

        let mut relay_sink = ScriptedControlSocket::pending_writer();
        let mut relay_state = SessionState::new();
        let mut pending_relay = PendingRelayGrants::new();
        let (response, receive_response) = tokio::sync::oneshot::channel();
        let relay_error = timeout(
            CONTROL_WRITE_TIMEOUT + Duration::from_secs(1),
            send_relay_open(
                &mut relay_sink,
                &mut relay_state,
                &mut pending_relay,
                RelayOpenRequest {
                    peer: DeviceKeypair::generate().unwrap().public(),
                    response,
                },
            ),
        )
        .await
        .expect("relay open bypassed the shared control-write deadline")
        .unwrap_err();
        assert!(matches!(relay_error, ControlError::ControlWriteTimeout));
        drop(receive_response);

        shared.shutdown.cancel();
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn ack_outbox_is_retained_until_signed_receipt() {
        let (root, shared, _runtime) = test_runtime("ack-outbox");
        let device = DeviceKeypair::generate().unwrap().public();
        shared
            .store
            .rdv_insert_join_notice("join-test", device, "tablet", "ios", "1000")
            .unwrap();
        shared
            .store
            .rdv_request_join_acks_for_fingerprint(&device.fingerprint(), 2000)
            .unwrap();
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();
        drain_ack_outbox(&mut sink, &shared, &mut state)
            .await
            .unwrap();
        assert_eq!(sink.sent.len(), 1);
        assert_eq!(shared.store.rdv_ack_outbox().unwrap().len(), 1);
        handle_join_receipt(
            &shared,
            &DeviceJoinedReceipt {
                server_seq: DecimalString::from(1),
                join_event_id: "join-test".to_string(),
            },
        )
        .await
        .unwrap();
        assert!(shared.store.rdv_ack_outbox().unwrap().is_empty());
        // Find the notice by its join_event_id rather than by position. The
        // query behind this has no ORDER BY -- the set genuinely is unordered, so
        // adding one to production would be cargo-culting -- and indexing [0]
        // passes only because SQLite happens to scan in rowid order, which it
        // never promised. Identity is what this assertion means.
        assert!(
            shared
                .store
                .rdv_join_notices()
                .unwrap()
                .iter()
                .any(|notice| notice.join_event_id == "join-test" && notice.acked_at_ms.is_some()),
            "the notice for this join event must be acked"
        );
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn device_joined_receipt_survives_wire_parse_and_acks() {
        let (root, shared, runtime) = test_runtime("ack-outbox-wire");
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [18; 32]);
        let device = DeviceKeypair::generate().unwrap().public();
        shared
            .store
            .rdv_insert_join_notice("join-wire-test", device, "tablet", "ios", "1000")
            .unwrap();
        shared
            .store
            .rdv_request_join_acks_for_fingerprint(&device.fingerprint(), 2000)
            .unwrap();

        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::json!({
                "type": "registry_snapshot",
                "server_seq": "1",
                "devices": []
            }),
        )
        .await
        .unwrap();
        assert_eq!(state.server_cursor.expected_next, Some(2));
        assert_eq!(sink.sent.len(), 1, "snapshot must drain the ACK outbox");

        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::json!({
                "type": "device_joined_receipt",
                "server_seq": "2",
                "join_event_id": "join-wire-test"
            }),
        )
        .await
        .unwrap();

        assert_eq!(state.server_cursor.expected_next, Some(3));
        assert!(shared.store.rdv_ack_outbox().unwrap().is_empty());
        // By identity, not position -- see the note on the sibling test above.
        assert!(
            shared
                .store
                .rdv_join_notices()
                .unwrap()
                .iter()
                .any(|notice| notice.join_event_id == "join-wire-test"
                    && notice.acked_at_ms.is_some()),
            "the notice for this join event must be acked"
        );
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn historical_device_joined_preserves_snapshot_candidates_and_receipt_time() {
        let (root, shared, runtime) = test_runtime("joined-notice-only");
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [10; 32]);
        let peer = DeviceKeypair::generate().unwrap().public();
        let current_candidates = vec![
            registry_candidate(CandidateKind::Public, Some("203.0.113.9:7841"), 2),
            registry_candidate(CandidateKind::Relay, None, 2),
        ];
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();

        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: vec![registry_row(peer, current_candidates.clone())],
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        let before = shared.store.rdv_candidates_with_timing(peer).unwrap();
        assert!(before.iter().any(|(candidate, _)| {
            candidate.generation == DecimalString::from(2)
                && candidate.addr.as_deref() == Some("203.0.113.9:7841")
        }));

        let mut joined_payload = serde_json::to_value(SignedPayload::DeviceJoined(DeviceJoined {
            server_seq: DecimalString::from(2),
            device: registry_row(
                peer,
                vec![registry_candidate(CandidateKind::Relay, None, 1)],
            ),
            issued_at_ms: DecimalString::new("4102444700000").unwrap(),
            join_event_id: "join-event-test".to_string(),
        }))
        .unwrap();
        joined_payload.as_object_mut().unwrap().insert(
            "join_event_id".to_string(),
            Value::String("join-event-test".to_string()),
        );
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            joined_payload,
        )
        .await
        .unwrap();

        let notices = shared.store.rdv_join_notices().unwrap();
        assert!(notices.iter().any(|notice| {
            notice.join_event_id == "join-event-test" && notice.device_pubkey == peer.to_hex()
        }));
        assert_eq!(
            shared.store.rdv_candidates_with_timing(peer).unwrap(),
            before,
            "historical join evidence must not replace candidates or refresh receipt times"
        );

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn failed_authoritative_snapshot_forces_reconnect_and_fresh_barrier_replay() {
        let (root, shared, runtime) = test_runtime("failed-snapshot-replay");
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [13; 32]);
        let peer = DeviceKeypair::generate().unwrap().public();
        let payload = serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: vec![registry_row(peer, Vec::new())],
        }))
        .unwrap();
        shared
            .store
            .fault_hooks()
            .arm(FaultPoint::RdvApplyAuthoritativeSnapshot);

        let mut failed_state = SessionState::new();
        let error = deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut failed_state,
            &mut RecordingSink::default(),
            payload.clone(),
        )
        .await
        .expect_err("a failed authoritative snapshot must terminate the control session");
        assert!(matches!(error, ControlError::RegistrySnapshotNotDurable));
        assert_eq!(
            failed_state.server_cursor.expected_next,
            Some(2),
            "the old session consumed the barrier before persistence failed"
        );
        assert_eq!(runtime.peer_count(), 0, "failed rows must not be published");

        // Each control reconnect constructs a fresh SessionState, so the replayed
        // snapshot is a new barrier rather than a duplicate of the failed one.
        let mut replay_state = SessionState::new();
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut replay_state,
            &mut RecordingSink::default(),
            payload,
        )
        .await
        .expect("the fresh control session must apply the replayed snapshot");
        assert_eq!(replay_state.server_cursor.expected_next, Some(2));
        assert_eq!(runtime.peer_count(), 1, "replayed rows must be published");

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn failed_authoritative_delta_forces_reconnect_and_snapshot_replay() {
        let (root, shared, runtime) = test_runtime("failed-delta-replay");
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [14; 32]);
        let peer = loop {
            let candidate = DeviceKeypair::generate().unwrap().public();
            if lower_pubkey_initiates(shared.keypair.public(), candidate) {
                break candidate;
            }
        };
        let candidates = vec![registry_candidate(
            CandidateKind::Public,
            Some("203.0.113.12:7841"),
            1,
        )];
        let row = registry_row(peer, candidates.clone());
        let mut failed_state = SessionState::new();
        let mut failed_sink = RecordingSink::default();
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut failed_state,
            &mut failed_sink,
            serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: Vec::new(),
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        shared
            .store
            .fault_hooks()
            .arm(FaultPoint::RdvApplyAuthoritativeRow);

        let error = deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut failed_state,
            &mut failed_sink,
            serde_json::to_value(SignedPayload::RegistryDelta(RegistryDelta {
                server_seq: DecimalString::from(2),
                device: row.clone(),
                change: RegistryChange::Updated,
            }))
            .unwrap(),
        )
        .await
        .expect_err("a failed authoritative delta must terminate the control session");
        assert!(matches!(error, ControlError::RegistryDeltaNotDurable));
        assert_eq!(failed_state.server_cursor.expected_next, Some(3));
        assert_eq!(
            runtime.peer_count(),
            0,
            "an uncommitted row must not publish"
        );
        assert!(
            shared.store.rdv_candidates(peer).unwrap().is_empty(),
            "an uncommitted row must not replace durable candidates"
        );
        assert!(
            shared.store.rdv_supersession_for(peer).unwrap().is_none(),
            "an uncommitted row must not advance the supersession watermark"
        );
        assert!(
            failed_sink.sent.is_empty(),
            "an uncommitted row must not send connect_request"
        );

        let mut replay_state = SessionState::new();
        let mut replay_sink = RecordingSink::default();
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut replay_state,
            &mut replay_sink,
            serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: vec![row],
            }))
            .unwrap(),
        )
        .await
        .expect("a fresh control session must apply the replayed row");
        assert_eq!(runtime.peer_count(), 1);
        assert_eq!(shared.store.rdv_candidates(peer).unwrap(), candidates);
        assert_eq!(
            shared
                .store
                .rdv_supersession_for(peer)
                .unwrap()
                .unwrap()
                .superseded_through_generation,
            2
        );
        assert_eq!(replay_state.server_cursor.expected_next, Some(2));
        assert_eq!(
            replay_sink.sent.len(),
            1,
            "replay may now request a connection"
        );
        let bytes = message_bytes(replay_sink.sent.pop().unwrap()).unwrap();
        assert!(matches!(
            parse_client_message(&bytes).unwrap(),
            ClientMessage::ConnectRequest(_)
        ));

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn snapshot_candidate_wake_observes_the_committed_bulk_state() {
        let (root, shared, runtime) = test_runtime("snapshot-wake-after-commit");
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [12; 32]);
        let peer = DeviceKeypair::generate().unwrap().public();
        let old = registry_candidate(CandidateKind::Public, Some("203.0.113.20:7841"), 1);
        let newest = registry_candidate(CandidateKind::Public, Some("203.0.113.21:7841"), 2);
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();

        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: vec![registry_row(peer, vec![old])],
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(runtime.peer_count(), 1);

        let wake_checked = Arc::new(AtomicBool::new(false));
        runtime.set_before_candidate_refresh_hook({
            let store = Arc::clone(&shared.store);
            let newest = newest.clone();
            let wake_checked = Arc::clone(&wake_checked);
            move || {
                assert_eq!(
                    store.rdv_candidates(peer).unwrap(),
                    vec![newest],
                    "CandidatesRefreshed must not precede the snapshot commit"
                );
                wake_checked.store(true, Ordering::SeqCst);
            }
        });

        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(2),
                devices: vec![registry_row(peer, vec![newest])],
            }))
            .unwrap(),
        )
        .await
        .unwrap();

        assert!(wake_checked.load(Ordering::SeqCst));
        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn removed_delta_withdraws_candidates_and_platform_but_empty_update_does_not() {
        let (root, shared, runtime) = test_runtime("delta-withdrawal");
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [12; 32]);
        let peer = DeviceKeypair::generate().unwrap().public();
        let initial = registry_candidate(CandidateKind::Public, Some("203.0.113.20:7841"), 1);
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: vec![registry_row(peer, vec![initial.clone()])],
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        let original_platform = shared.store.rdv_registry_platform(peer).unwrap();
        assert!(original_platform.is_some());
        for (seq, change) in [(2, RegistryChange::Updated), (3, RegistryChange::Removed)] {
            deliver_signed_value(
                &runtime,
                &shared,
                &account_key,
                &mut state,
                &mut sink,
                serde_json::to_value(SignedPayload::RegistryDelta(RegistryDelta {
                    server_seq: DecimalString::from(seq),
                    device: registry_row(peer, vec![]),
                    change,
                }))
                .unwrap(),
            )
            .await
            .unwrap();
            if seq == 2 {
                assert_eq!(
                    shared.store.rdv_candidates(peer).unwrap(),
                    vec![initial.clone()]
                );
                assert_eq!(
                    shared.store.rdv_registry_platform(peer).unwrap(),
                    original_platform
                );
            } else {
                assert!(
                    shared.store.rdv_candidates(peer).unwrap().is_empty(),
                    "Removed delta must durably withdraw candidates"
                );
                assert!(
                    shared.store.rdv_registry_platform(peer).unwrap().is_none(),
                    "Removed delta must durably withdraw an unrostered peer's platform hint"
                );
            }
        }
        let replacement = registry_candidate(CandidateKind::Public, Some("203.0.113.21:7841"), 2);
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistryDelta(RegistryDelta {
                server_seq: DecimalString::from(4),
                device: registry_row(peer, vec![replacement.clone()]),
                change: RegistryChange::Added,
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            shared.store.rdv_candidates(peer).unwrap(),
            vec![replacement]
        );
        assert_eq!(
            shared.store.rdv_registry_platform(peer).unwrap(),
            original_platform
        );
        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn updated_registry_delta_discovers_an_unknown_peer() {
        let (root, shared, runtime) = test_runtime("updated-delta-discovery");
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [11; 32]);
        let peer = DeviceKeypair::generate().unwrap().public();
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();

        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: Vec::new(),
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(runtime.peer_count(), 0);

        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistryDelta(RegistryDelta {
                server_seq: DecimalString::from(2),
                device: registry_row(
                    peer,
                    vec![registry_candidate(
                        CandidateKind::Public,
                        Some("203.0.113.10:7841"),
                        1,
                    )],
                ),
                change: RegistryChange::Updated,
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(runtime.peer_count(), 1);

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn rate_limited_eleventh_connect_request_retries_with_fresh_identity_after_pace() {
        let (root, shared, runtime) = test_runtime("connect-retry-eleventh");
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [21; 32]);
        let local = shared.keypair.public();
        let peers = initiator_peers(local, 11);
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();

        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: peers
                    .iter()
                    .map(|peer| registry_row(*peer, Vec::new()))
                    .collect(),
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        let initial = sent_connect_requests(&sink);
        assert_eq!(
            initial.len(),
            11,
            "the snapshot must exercise the 11-into-10 burst"
        );
        let mut fake_server = FakeConnectServer::with_source_tokens(10);
        for request in &initial[..10] {
            fake_server.handle_request(local, request, 2).unwrap();
        }
        let refused = initial.last().unwrap().clone();
        let refused_seq = refused.seq.parse_u64().unwrap();
        let refused_peer = PublicKey::from_hex(&refused.to).unwrap();
        let refusal = fake_server
            .handle_request(local, &refused, 2)
            .expect_err("the eleventh request must exhaust the 10-token source bucket");

        deliver_server_message(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            ServerMessage::Refusal(*refusal),
        )
        .await
        .unwrap();
        assert!(!state.requested.contains_key(&refused_peer));
        assert!(!state.inflight_seq.contains_key(&refused_seq));
        assert_eq!(
            state.connect_retries.iter().copied().collect::<Vec<_>>(),
            vec![refused_peer]
        );
        assert!(state.connect_retry_set.contains(&refused_peer));

        let deadline = state.retry_not_before.unwrap();
        let retry_task = tokio::spawn(async move {
            sleep_until(deadline).await;
            send_next_connect_retry(&mut sink, local, &mut state)
                .await
                .unwrap();
            (state, sink)
        });
        tokio::task::yield_now().await;
        assert!(
            !retry_task.is_finished(),
            "a refusal must not retry immediately"
        );
        tokio::time::advance(Duration::from_millis(5_999)).await;
        tokio::task::yield_now().await;
        assert!(
            !retry_task.is_finished(),
            "the 6-second server delay is authoritative"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        let (state, sink) = retry_task.await.unwrap();

        let after_retry = sent_connect_requests(&sink);
        assert_eq!(after_retry.len(), 12, "one paced retry must be emitted");
        let retry = after_retry.last().unwrap();
        assert_eq!(retry.to, refused.to);
        assert!(retry.seq.parse_u64().unwrap() > refused_seq);
        assert_ne!(retry.offer_nonce, refused.offer_nonce);
        assert_eq!(
            state.requested[&refused_peer].seq,
            retry.seq.parse_u64().unwrap()
        );
        assert_eq!(
            state.inflight_seq[&retry.seq.parse_u64().unwrap()],
            refused_peer
        );
        assert!(state.connect_retries.is_empty());

        fake_server.source_tokens = 1;
        fake_server.handle_request(local, retry, 3).unwrap();
        let offered = fake_server.offers.get(&refused_peer).unwrap();
        assert_eq!(offered.from, local.to_hex());
        assert_eq!(offered.offer_nonce, retry.offer_nonce);

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn rate_limited_connect_retry_batch_drains_fifo_without_rebursting() {
        let (root, shared, runtime) = test_runtime("connect-retry-batch");
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [22; 32]);
        let local = shared.keypair.public();
        let peers = initiator_peers(local, 5);
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();

        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: peers
                    .iter()
                    .map(|peer| registry_row(*peer, Vec::new()))
                    .collect(),
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        let initial = sent_connect_requests(&sink);
        assert_eq!(initial.len(), peers.len());
        for (index, request) in initial.iter().enumerate() {
            deliver_server_message(
                &runtime,
                &shared,
                &account_key,
                &mut state,
                &mut sink,
                ServerMessage::Refusal(rate_limited_connect_refusal(
                    index as u64 + 2,
                    request.seq.parse_u64().unwrap(),
                    6_000,
                )),
            )
            .await
            .unwrap();
        }
        assert_eq!(state.connect_retries.len(), peers.len());

        let mut retry_times = Vec::new();
        for (index, expected_peer) in peers.iter().enumerate() {
            let deadline = state.retry_not_before.unwrap();
            tokio::time::advance(deadline.saturating_duration_since(Instant::now())).await;
            let sent_before = sent_connect_requests(&sink).len();
            let queued_before = state.connect_retries.len();
            send_next_connect_retry(&mut sink, local, &mut state)
                .await
                .unwrap();
            retry_times.push(Instant::now());
            assert_eq!(sent_connect_requests(&sink).len(), sent_before + 1);
            assert_eq!(state.connect_retries.len(), queued_before - 1);
            assert_eq!(
                PublicKey::from_hex(&sent_connect_requests(&sink).last().unwrap().to).unwrap(),
                *expected_peer,
                "FIFO retry order must break deterministic tail starvation"
            );
            if index + 1 < peers.len() {
                assert!(state.retry_not_before.is_some());
            }
        }
        assert!(state.connect_retries.is_empty());
        assert!(state.connect_retry_set.is_empty());
        assert!(state.retry_not_before.is_none());
        for times in retry_times.windows(2) {
            assert!(
                times[1].duration_since(times[0]) >= CONNECT_RETRY_PACE,
                "queued retries must never flush in one burst"
            );
        }

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn queued_retry_blocks_registry_resend_and_revalidates_before_send() {
        let (root, shared, runtime) = test_runtime("connect-retry-revalidation");
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [24; 32]);
        let local = shared.keypair.public();
        let peer = initiator_peers(local, 1)[0];
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();

        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: vec![registry_row(peer, Vec::new())],
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        let refused_seq = sent_connect_requests(&sink)[0].seq.parse_u64().unwrap();
        deliver_server_message(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            ServerMessage::Refusal(rate_limited_connect_refusal(2, refused_seq, 6_000)),
        )
        .await
        .unwrap();

        let mut offline_row = registry_row(peer, Vec::new());
        offline_row.online = false;
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistryDelta(RegistryDelta {
                server_seq: DecimalString::from(3),
                device: offline_row,
                change: RegistryChange::Offline,
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(sent_connect_requests(&sink).len(), 1);
        assert!(state.connect_retry_set.contains(&peer));

        let deadline = state.retry_not_before.unwrap();
        tokio::time::advance(deadline.saturating_duration_since(Instant::now())).await;
        send_next_connect_retry(&mut sink, local, &mut state)
            .await
            .unwrap();
        assert_eq!(sent_connect_requests(&sink).len(), 2);
        assert_eq!(
            sent_connect_requests(&sink).last().unwrap().to,
            peer.to_hex()
        );

        let non_initiator = loop {
            let candidate = DeviceKeypair::generate().unwrap().public();
            if !lower_pubkey_initiates(local, candidate) && candidate != local {
                break candidate;
            }
        };
        state.authoritative_peers.insert(non_initiator);
        state.enqueue_connect_retry(non_initiator, Instant::now(), false);
        let deadline = state.retry_not_before.unwrap();
        tokio::time::advance(deadline.saturating_duration_since(Instant::now())).await;
        let sent_before = sent_connect_requests(&sink).len();
        send_next_connect_retry(&mut sink, local, &mut state)
            .await
            .unwrap();
        assert_eq!(sent_connect_requests(&sink).len(), sent_before);
        assert!(!state.connect_retry_set.contains(&non_initiator));

        let removed_peer = initiator_peers(local, 1)[0];
        state.authoritative_peers.insert(removed_peer);
        state.enqueue_connect_retry(removed_peer, Instant::now(), false);
        state.authoritative_peers.remove(&removed_peer);
        send_next_connect_retry(&mut sink, local, &mut state)
            .await
            .unwrap();
        assert_eq!(sent_connect_requests(&sink).len(), sent_before);
        assert!(!state.connect_retry_set.contains(&removed_peer));

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn stale_connect_refusal_cannot_clear_a_newer_request_for_the_peer() {
        let (root, shared, runtime) = test_runtime("connect-retry-stale-refusal");
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [23; 32]);
        let peer = initiator_peers(shared.keypair.public(), 1)[0];
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();

        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: vec![registry_row(peer, Vec::new())],
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        let old_seq = state.requested[&peer].seq;
        assert_eq!(state.clear_requested_seq(old_seq), Some(peer));
        let newer_seq = old_seq + 1;
        state.seq = newer_seq;
        state.record_connect_request(peer, newer_seq, mint_offer_nonce());

        deliver_server_message(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            ServerMessage::Refusal(rate_limited_connect_refusal(2, old_seq, 6_000)),
        )
        .await
        .unwrap();
        assert_eq!(state.requested[&peer].seq, newer_seq);
        assert_eq!(state.inflight_seq.get(&newer_seq), Some(&peer));
        assert!(!state.inflight_seq.contains_key(&old_seq));
        assert!(state.connect_retries.is_empty());

        state.requested.get_mut(&peer).unwrap().sent_at = Instant::now() - REQUEST_RETRY_TTL;
        state.expire_requested_into_retries(shared.keypair.public());
        assert!(!state.requested.contains_key(&peer));
        assert!(!state.inflight_seq.contains_key(&newer_seq));
        assert_eq!(
            state.connect_retries.iter().copied().collect::<Vec<_>>(),
            vec![peer]
        );

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    /// Whether the production half of `source` (everything before its first
    /// `#[cfg(test)]`) calls `expire_requested_into_retries`, which turns an
    /// expired relay request into a retry, and whether it still calls
    /// `prune_requested`, which silently dropped it instead and must stay gone.
    fn requested_expiry_wiring(source: &str) -> (bool, bool) {
        let production = source.split("#[cfg(test)]").next().unwrap();
        (
            production.contains("state.expire_requested_into_retries(local_pubkey);"),
            production.contains("state.prune_requested();"),
        )
    }

    #[test]
    fn requested_expiry_driver_is_wired_into_the_control_select() {
        // Self-test before scanning the real file, so a blind check fails here
        // instead of passing: a `prune_requested()` call in production code
        // must be detected, and the same call in test-only code ignored.
        let planted = "fn select() {\n    state.expire_requested_into_retries(local_pubkey);\n    state.prune_requested();\n}\n";
        assert_eq!(requested_expiry_wiring(planted), (true, true));
        let test_only = "fn select() {\n    state.expire_requested_into_retries(local_pubkey);\n}\n#[cfg(test)]\nfn t() { state.prune_requested(); }\n";
        assert_eq!(requested_expiry_wiring(test_only), (true, false));

        assert_eq!(
            requested_expiry_wiring(include_str!("rdv_control.rs")),
            (true, false)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn silent_offer_expiry_retries_once_and_accept_clears_connect_state() {
        let (root, shared, runtime) = test_runtime("connect-retry-silent-expiry");
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [25; 32]);
        let local = shared.keypair.public();
        let peer = initiator_peers(local, 1)[0];
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();

        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: vec![registry_row(peer, Vec::new())],
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        let initial = sent_connect_requests(&sink);
        assert_eq!(initial.len(), 1);
        let initial_request = initial[0].clone();
        let initial_seq = initial_request.seq.parse_u64().unwrap();
        assert_eq!(state.requested[&peer].seq, initial_seq);

        let mut fake_server = FakeConnectServer::with_source_tokens(1);
        fake_server
            .handle_request(local, &initial_request, 2)
            .unwrap();
        tokio::time::advance(Duration::from_secs(31)).await;
        assert!(
            fake_server.offers.remove(&peer).is_some(),
            "the server offer must die silently after its 30-second TTL"
        );

        tokio::time::advance(Duration::from_secs(24)).await;
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistryDelta(RegistryDelta {
                server_seq: DecimalString::from(2),
                device: registry_row(peer, Vec::new()),
                change: RegistryChange::Updated,
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(sent_connect_requests(&sink).len(), 1);
        assert_eq!(state.requested[&peer].seq, initial_seq);

        tokio::time::advance(Duration::from_secs(5)).await;
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistryDelta(RegistryDelta {
                server_seq: DecimalString::from(3),
                device: registry_row(peer, Vec::new()),
                change: RegistryChange::Updated,
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            sent_connect_requests(&sink).len(),
            1,
            "a post-TTL registry row must not bypass the paced retry queue"
        );
        assert_eq!(state.requested[&peer].seq, initial_seq);

        state.last_retry_sent_at = Some(Instant::now());
        assert_eq!(state.earliest_requested_deadline(), Some(Instant::now()));
        state.expire_requested_into_retries(local);
        assert!(!state.requested.contains_key(&peer));
        assert!(!state.inflight_seq.contains_key(&initial_seq));
        assert_eq!(
            state.connect_retries.iter().copied().collect::<Vec<_>>(),
            vec![peer]
        );
        assert!(state.connect_retry_set.contains(&peer));

        let deadline = state.retry_not_before.unwrap();
        let retry_task = tokio::spawn(async move {
            sleep_until(deadline).await;
            send_next_connect_retry(&mut sink, local, &mut state)
                .await
                .unwrap();
            (state, sink)
        });
        tokio::time::advance(CONNECT_RETRY_PACE - Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert!(
            !retry_task.is_finished(),
            "silent-expiry retries must use the existing six-second pace"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        let (mut state, mut sink) = retry_task.await.unwrap();

        let requests = sent_connect_requests(&sink);
        assert_eq!(requests.len(), 2);
        let retry = requests.last().unwrap().clone();
        let retry_seq = retry.seq.parse_u64().unwrap();
        assert!(retry_seq > initial_seq);
        assert_ne!(retry.offer_nonce, initial_request.offer_nonce);
        assert_eq!(state.requested[&peer].seq, retry_seq);
        assert!(state.connect_retries.is_empty());

        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::ConnectAccepted(ConnectAccepted {
                server_seq: DecimalString::from(4),
                from: peer.to_hex(),
                candidates: Vec::new(),
                offer_nonce: retry.offer_nonce,
                issued_at_ms: DecimalString::from(1_000),
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        assert!(!state.requested.contains_key(&peer));
        assert!(!state.inflight_seq.contains_key(&retry_seq));
        assert!(!state.connect_retry_set.contains(&peer));
        assert!(state.connect_retries.is_empty());
        assert!(!state.connect_retry_due.contains_key(&peer));

        tokio::time::advance(REQUEST_RETRY_TTL).await;
        state.expire_requested_into_retries(local);
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistryDelta(RegistryDelta {
                server_seq: DecimalString::from(5),
                device: registry_row(local, Vec::new()),
                change: RegistryChange::Updated,
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            sent_connect_requests(&sink).len(),
            2,
            "a completed candidate exchange must not be re-driven by TTL expiry"
        );

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn refusal_and_requested_ttl_expiry_commute_without_rebursting() {
        let (root, shared, runtime) = test_runtime("connect-retry-expiry-commute");
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [26; 32]);
        let local = shared.keypair.public();
        let peers = initiator_peers(local, 3);
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();

        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: peers
                    .iter()
                    .map(|peer| registry_row(*peer, Vec::new()))
                    .collect(),
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        let initial = sent_connect_requests(&sink);
        assert_eq!(initial.len(), peers.len());
        let initial_by_peer = initial
            .iter()
            .map(|request| {
                (
                    PublicKey::from_hex(&request.to).unwrap(),
                    request.seq.parse_u64().unwrap(),
                )
            })
            .collect::<HashMap<_, _>>();

        let refusal_first = peers[0];
        deliver_server_message(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            ServerMessage::Refusal(rate_limited_connect_refusal(
                2,
                initial_by_peer[&refusal_first],
                6_000,
            )),
        )
        .await
        .unwrap();
        assert_eq!(state.connect_retries.len(), 1);

        tokio::time::advance(REQUEST_RETRY_TTL).await;
        state.expire_requested_into_retries(local);
        let expiry_first = peers[1];
        assert!(!state.requested.contains_key(&expiry_first));
        assert!(!state.requested.contains_key(&peers[2]));
        assert_eq!(state.connect_retries.len(), 3);
        assert_eq!(state.connect_retry_set.len(), 3);

        deliver_server_message(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            ServerMessage::Refusal(rate_limited_connect_refusal(
                3,
                initial_by_peer[&expiry_first],
                6_000,
            )),
        )
        .await
        .unwrap();
        state.expire_requested_into_retries(local);
        assert_eq!(state.connect_retries.len(), 3);
        assert_eq!(state.connect_retry_set.len(), 3);

        let expected_retry_order = state.connect_retries.iter().copied().collect::<Vec<_>>();
        let mut retry_times = Vec::new();
        for expected_peer in expected_retry_order {
            let deadline = state.retry_not_before.unwrap();
            tokio::time::advance(deadline.saturating_duration_since(Instant::now())).await;
            send_next_connect_retry(&mut sink, local, &mut state)
                .await
                .unwrap();
            retry_times.push(Instant::now());
            assert_eq!(
                PublicKey::from_hex(&sent_connect_requests(&sink).last().unwrap().to).unwrap(),
                expected_peer
            );
        }
        assert!(state.connect_retries.is_empty());
        assert!(state.connect_retry_set.is_empty());
        for times in retry_times.windows(2) {
            assert!(
                times[1].duration_since(times[0]) >= CONNECT_RETRY_PACE,
                "TTL-expired peers must drain through the existing pace"
            );
        }
        assert_eq!(
            sent_connect_requests(&sink).len(),
            initial.len() + peers.len(),
            "each refusal/TTL ordering must produce exactly one retry"
        );

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn server_cursor_seeds_only_from_verified_snapshot_barrier() {
        // A server_seq frame ahead of the barrier is never acted on and does not
        // seed the cursor; the session restarts for a fresh barrier.
        let mut state = SessionState::new();
        assert_eq!(
            state.observe_server_frame(Some(9), false, b"before-barrier"),
            CursorAction::Close
        );
        assert_eq!(state.server_cursor.expected_next, None);

        let mut state = SessionState::new();
        assert_eq!(
            state.observe_server_frame(Some(9), true, b"snapshot"),
            CursorAction::Process
        );
        assert_eq!(state.server_cursor.expected_next, Some(10));
    }

    #[test]
    fn server_cursor_quarantines_gaps_until_authoritative_snapshot() {
        let mut state = SessionState::new();
        assert_eq!(
            state.observe_server_frame(Some(1), true, b"snapshot-1"),
            CursorAction::Process
        );
        assert_eq!(
            state.observe_server_frame(Some(3), false, b"gap"),
            CursorAction::Close
        );
        // The gap closes the session, so a later frame is never acted on
        // either: it reads as the same gap.
        assert_eq!(
            state.observe_server_frame(Some(4), false, b"after-gap"),
            CursorAction::Close
        );
        assert_eq!(
            state.observe_server_frame(Some(20), true, b"snapshot-20"),
            CursorAction::Process
        );
        assert_eq!(state.server_cursor.expected_next, Some(21));
    }

    #[tokio::test]
    async fn relay_grant_of_seq_targets_exact_pending_open_and_stale_grants_drop() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let (response, mut receive) = tokio::sync::oneshot::channel();
        let mut pending = PendingRelayGrants::new();
        assert!(pending
            .insert(
                DecimalString::new("7").unwrap(),
                RelayOpenRequest { peer, response },
            )
            .is_ok());
        let ticket = RelayGrantTicket::received_now(
            "account".to_string(),
            "wss://relay.example".to_string(),
            false,
            RelayGrant {
                of_seq: None,
                server_seq: DecimalString::new("8").unwrap(),
                pipe_id: "pipe".to_string(),
                relay_url: "wss://relay.example/v1/pipe/pipe".to_string(),
                pipe_token: "token".to_string(),
                side: fed_core::rdv::PipeSide::A,
                peer: peer.to_hex(),
                issued_at_ms: DecimalString::new("1000").unwrap(),
                expires_at_ms: DecimalString::new("61000").unwrap(),
            },
        );
        assert!(pending
            .grant(ticket.clone(), Some("stale"), |_| {})
            .is_none());
        assert!(pending.by_seq.contains_key("7"));

        let wrong_peer = DeviceKeypair::generate().unwrap().public();
        let mut wrong_ticket = ticket.clone();
        wrong_ticket.grant.peer = wrong_peer.to_hex();
        assert!(pending.grant(wrong_ticket, Some("7"), |_| {}).is_none());
        assert!(pending.by_seq.contains_key("7"));
        assert_eq!(pending.by_peer.get(&peer).map(String::as_str), Some("7"));
        assert!(matches!(
            receive.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));

        assert!(pending.grant(ticket, Some("7"), |_| {}).is_none());
        assert!(receive.await.unwrap().is_ok());
    }

    use super::test_log::{install_test_logger, test_log_since, test_records_since};

    #[test]
    fn signed_payload_refusal_classification_is_structural() {
        let typed = ControlError::SignedPayloadParse(MessageError::Validation(
            "wording is not a refusal tag".into(),
        ));
        let lookalike = ControlError::Protocol(typed.to_string());
        let mut tracker = ConsecutiveDeterministicRefusal::default();
        for _ in 0..DETERMINISTIC_REFUSAL_THRESHOLD {
            assert!(
                !tracker.observe(&lookalike),
                "display text cannot classify a protocol error"
            );
        }
        for count in 1..=DETERMINISTIC_REFUSAL_THRESHOLD {
            assert_eq!(
                tracker.observe(&typed),
                count == DETERMINISTIC_REFUSAL_THRESHOLD
            );
        }
        assert_eq!(
            typed.to_string(),
            "signed payload parse: rdv validation: wording is not a refusal tag"
        );
    }

    #[test]
    fn repeated_identical_control_plane_refusals_surface_a_health_signal() {
        let health = crate::runtime::HealthState::default();
        let mut tracker = ConsecutiveDeterministicRefusal::default();
        let error = ControlError::SignedPayloadParse(MessageError::Validation(
            "candidate list allows at most 4 public".to_string(),
        ));

        assert!(!record_control_failure_health(
            &mut tracker,
            &health,
            &error
        ));
        assert_eq!(
            health.snapshot()["rendezvous"].as_str(),
            Some("unreachable")
        );
        assert!(!record_control_failure_health(
            &mut tracker,
            &health,
            &error
        ));
        assert_eq!(
            health.snapshot()["rendezvous"].as_str(),
            Some("unreachable")
        );
        assert!(record_control_failure_health(&mut tracker, &health, &error));
        assert_eq!(health.snapshot()["rendezvous"].as_str(), Some("refused"));
        assert_eq!(health.status(), (true, true));
    }

    #[tokio::test]
    async fn candidate_update_refusal_reaches_rendezvous_health_after_persistent_retries() {
        let (root, shared, runtime) = test_runtime("candidate-update-refusal-health");
        let account_key = AccountSigningKeyPair::from_seed("test-key", [0x55; 32]);
        let mut state = SessionState::new();
        let mut sink = RecordingSink::default();
        let error = deliver_server_message(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            ServerMessage::Refusal(Refusal {
                server_seq: DecimalString::from(1),
                of_type: "candidate_update".to_string(),
                of_seq: DecimalString::from(2),
                code: "bad_request".to_string(),
                message: "public_candidates must be an array with at most 4 entries".to_string(),
                retry_after_ms: None,
            }),
        )
        .await
        .expect_err("candidate_update refusal must end the session for retry");
        assert!(matches!(error, ControlError::CandidateUpdateRefused(_)));

        let mut tracker = ConsecutiveDeterministicRefusal::default();
        for attempt in 1..DETERMINISTIC_REFUSAL_THRESHOLD {
            assert!(!record_control_failure_health(
                &mut tracker,
                &shared.health,
                &error
            ));
            assert_eq!(
                shared.health.snapshot()["rendezvous"].as_str(),
                Some("unreachable"),
                "attempt {attempt} must surface the failed publication before it is persistent"
            );
        }
        assert!(record_control_failure_health(
            &mut tracker,
            &shared.health,
            &error
        ));
        assert_eq!(
            shared.health.snapshot()["rendezvous"].as_str(),
            Some("refused")
        );
        assert_eq!(shared.health.status(), (true, true));
        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn a_single_transport_failure_does_not_surface_as_a_deterministic_refusal() {
        let health = crate::runtime::HealthState::default();
        let mut tracker = ConsecutiveDeterministicRefusal::default();
        let error = ControlError::Protocol("websocket connect: connection reset".to_string());

        assert!(!record_control_failure_health(
            &mut tracker,
            &health,
            &error
        ));
        assert_eq!(
            health.snapshot()["rendezvous"].as_str(),
            Some("unreachable")
        );
        assert_eq!(health.status(), (false, false));
    }

    /// The shared sink must survive being read: a second read, standing in
    /// for a concurrent test reading the same log, still sees the line.
    ///
    /// MUTATION: make `test_records_since` take and clear the log instead of
    /// copying it; the second read comes back empty and this fails.
    #[test]
    fn reading_the_shared_test_log_does_not_consume_it() {
        let log_mark = install_test_logger();
        let marker = format!("log-read-marker-{}", std::process::id());
        tracing::info!(target: "rdv-control", "{marker}");
        let first = test_log_since(log_mark);
        let second = test_log_since(log_mark);
        assert!(first.iter().any(|line| line.contains(&marker)));
        assert!(
            second.iter().any(|line| line.contains(&marker)),
            "a read consumed the line: {second:?}"
        );
    }

    #[test]
    fn dropped_registry_row_is_named_in_warning() {
        let log_mark = install_test_logger();
        let local = DeviceKeypair::generate().unwrap().public();
        let mut row = registry_row(local, Vec::new());
        row.name = "oversized-device".to_string();

        log_dropped_registry_rows(std::slice::from_ref(&row), local);
        let records = test_records_since(log_mark);
        let named = records
            .iter()
            .find(|record| {
                record.message.contains("oversized-device")
                    && record.message.contains(&row.x25519_pubkey_hex)
            })
            .expect("the dropped row is named in a log line");
        // The component target is what the fleet logger renders as
        // `callosum.rdv-control` and what `CK_LOG` filters on.
        assert_eq!(named.target, "rdv-control");
        assert!(records
            .iter()
            .any(|record| record.message.contains("dropped our own registry row")));
    }

    fn make_relay_ticket(peer: PublicKey) -> RelayGrantTicket {
        RelayGrantTicket::received_now(
            "account".to_string(),
            "wss://relay.example".to_string(),
            false,
            RelayGrant {
                of_seq: None,
                server_seq: DecimalString::new("8").unwrap(),
                pipe_id: "pipe".to_string(),
                relay_url: "wss://relay.example/v1/pipe/pipe".to_string(),
                pipe_token: "token".to_string(),
                side: fed_core::rdv::PipeSide::A,
                peer: peer.to_hex(),
                issued_at_ms: DecimalString::new("1000").unwrap(),
                expires_at_ms: DecimalString::new("61000").unwrap(),
            },
        )
    }

    #[tokio::test]
    async fn relay_grant_routed_to_waiter_logs_peer_and_seq() {
        let log_mark = install_test_logger();
        let peer = DeviceKeypair::generate().unwrap().public();
        let (response, receive) = tokio::sync::oneshot::channel();
        let mut pending = PendingRelayGrants::new();
        assert!(pending
            .insert(
                DecimalString::new("7").unwrap(),
                RelayOpenRequest { peer, response },
            )
            .is_ok());

        assert!(pending
            .grant(make_relay_ticket(peer), Some("7"), |_| {})
            .is_none());
        assert!(receive.await.unwrap().is_ok());

        let logs = test_log_since(log_mark);
        let routed = logs
            .iter()
            .find(|line| line.contains("relay_grant routed") && line.contains(&peer.fingerprint()))
            .unwrap_or_else(|| {
                panic!("expected a routed relay_grant log line for this peer, got {logs:?}")
            });
        assert!(
            routed.contains("7"),
            "routed line must name the relay_open seq: {routed}"
        );
    }

    #[test]
    fn relay_grant_with_no_waiter_logs_distinct_stale_line() {
        let log_mark = install_test_logger();
        let peer = DeviceKeypair::generate().unwrap().public();
        let mut pending = PendingRelayGrants::new();

        assert!(pending
            .grant(make_relay_ticket(peer), Some("99"), |_| {})
            .is_none());

        let logs = test_log_since(log_mark);
        let stale = logs
            .iter()
            .find(|line| {
                line.contains("relay_grant discarded") && line.contains(&peer.fingerprint())
            })
            .unwrap_or_else(|| {
                panic!("expected a discarded relay_grant log line for this peer, got {logs:?}")
            });
        assert!(
            !stale.contains("routed"),
            "the stale line must be distinct from the routed line: {stale}"
        );
    }

    #[tokio::test]
    async fn relay_grant_logging_does_not_change_routing_outcome() {
        // Logging must be live for this to test anything; nothing here reads it.
        install_test_logger();
        // Routed path: the ticket is consumed by the oneshot, and grant returns None.
        let peer = DeviceKeypair::generate().unwrap().public();
        let (response, receive) = tokio::sync::oneshot::channel();
        let mut pending = PendingRelayGrants::new();
        assert!(pending
            .insert(
                DecimalString::new("7").unwrap(),
                RelayOpenRequest { peer, response },
            )
            .is_ok());
        assert!(pending
            .grant(make_relay_ticket(peer), Some("7"), |_| {})
            .is_none());
        assert!(receive.await.unwrap().is_ok());

        // Discarded path: no waiter, grant returns None and nothing is delivered.
        let mut pending = PendingRelayGrants::new();
        assert!(pending
            .grant(make_relay_ticket(peer), Some("99"), |_| {})
            .is_none());
    }

    #[test]
    fn server_cursor_drops_exact_digest_duplicates_and_closes_on_a_byte_flip() {
        let mut state = SessionState::new();
        assert_eq!(
            state.observe_server_frame(Some(1), true, b"snapshot"),
            CursorAction::Process
        );
        assert_eq!(
            state.observe_server_frame(Some(2), false, b"next"),
            CursorAction::Process
        );
        let retained = state.server_cursor.seen[&2];
        assert_eq!(retained, FrameDigest::from_bytes(b"next"));
        assert_eq!(
            state.observe_server_frame(Some(2), false, b"next"),
            CursorAction::Drop
        );

        let mut changed = *b"next";
        changed[0] ^= 1;
        assert_eq!(changed.len(), retained.len);
        assert_ne!(FrameDigest::from_bytes(&changed), retained);
        assert_eq!(
            state.observe_server_frame(Some(2), false, &changed),
            CursorAction::Close
        );
    }

    #[test]
    fn server_cursor_window_evicts_oldest_sequence_and_retains_only_fixed_metadata() {
        let mut state = SessionState::new();
        let large_snapshot = vec![b'x'; 64 * 1024];
        assert_eq!(
            state.observe_server_frame(Some(1), true, &large_snapshot),
            CursorAction::Process
        );
        assert_eq!(state.server_cursor.seen[&1].len, large_snapshot.len());
        drop(large_snapshot);
        assert_eq!(std::mem::size_of::<blake3::Hash>(), 32);
        assert_eq!(
            std::mem::size_of::<FrameDigest>(),
            32 + std::mem::size_of::<usize>()
        );

        for server_seq in 2..=(SERVER_CURSOR_WINDOW as u64 + 1) {
            assert_eq!(
                state.observe_server_frame(Some(server_seq), false, &server_seq.to_le_bytes()),
                CursorAction::Process
            );
        }

        assert_eq!(state.server_cursor.seen.len(), SERVER_CURSOR_WINDOW);
        assert_eq!(state.server_cursor.seen_order.len(), SERVER_CURSOR_WINDOW);
        assert_eq!(state.server_cursor.seen_order.front(), Some(&2));
        assert_eq!(
            state.server_cursor.seen_order.back(),
            Some(&(SERVER_CURSOR_WINDOW as u64 + 1))
        );
        assert!(!state.server_cursor.seen.contains_key(&1));
        assert!(state.server_cursor.seen.contains_key(&2));
        assert_eq!(
            state.server_cursor.seen.len() * std::mem::size_of::<FrameDigest>(),
            SERVER_CURSOR_WINDOW * (32 + std::mem::size_of::<usize>())
        );
        assert_eq!(
            state.observe_server_frame(Some(1), false, b"evicted-regression"),
            CursorAction::Drop
        );
    }

    #[test]
    fn server_cursor_snapshot_reset_clears_digest_window_and_order() {
        let mut state = SessionState::new();
        assert_eq!(
            state.observe_server_frame(Some(1), true, b"snapshot-1"),
            CursorAction::Process
        );
        assert_eq!(
            state.observe_server_frame(Some(2), false, b"frame-2"),
            CursorAction::Process
        );
        assert_eq!(
            state.observe_server_frame(Some(4), false, b"gap"),
            CursorAction::Close
        );

        assert_eq!(
            state.observe_server_frame(Some(20), true, b"snapshot-20"),
            CursorAction::Process
        );
        assert_eq!(state.server_cursor.expected_next, Some(21));
        assert_eq!(state.server_cursor.seen.len(), 1);
        assert_eq!(state.server_cursor.seen_order.len(), 1);
        assert_eq!(state.server_cursor.seen_order.front(), Some(&20));
        assert!(state.server_cursor.seen.contains_key(&20));
        assert!(!state.server_cursor.seen.contains_key(&1));
        assert!(!state.server_cursor.seen.contains_key(&2));
    }

    #[tokio::test]
    async fn tombstone_ack_requires_initial_durable_append() {
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [9; 32]);
        let peer = DeviceKeypair::generate().unwrap().public();

        let (failed_root, failed_shared, failed_runtime) = test_runtime("append-failed");
        failed_shared
            .store
            .fault_hooks()
            .arm(FaultPoint::RdvAppendTombstone);
        let mut failed_sink = RecordingSink::default();
        let error = deliver_tombstone(
            &failed_runtime,
            &failed_shared,
            &account_key,
            peer,
            &mut failed_sink,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, ControlError::TombstoneNotDurable));
        assert!(
            failed_sink.sent.is_empty(),
            "a non-durable tombstone must tear down the control session without an ACK"
        );
        failed_shared.shutdown.cancel();
        drop(failed_runtime);
        drop(failed_shared);
        std::fs::remove_dir_all(failed_root).ok();

        let (durable_root, durable_shared, durable_runtime) = test_runtime("append-durable");
        let mut durable_sink = RecordingSink::default();
        deliver_tombstone(
            &durable_runtime,
            &durable_shared,
            &account_key,
            peer,
            &mut durable_sink,
        )
        .await
        .unwrap();
        assert_eq!(durable_sink.sent.len(), 1);
        let bytes = message_bytes(durable_sink.sent.pop().unwrap()).unwrap();
        assert!(matches!(
            parse_client_message(&bytes).unwrap(),
            ClientMessage::TombstoneAck(_)
        ));
        durable_shared.shutdown.cancel();
        drop(durable_runtime);
        drop(durable_shared);
        std::fs::remove_dir_all(durable_root).ok();
    }

    #[tokio::test]
    async fn authoritative_registry_snapshot_and_delta_each_use_one_transaction() {
        let first = DeviceKeypair::generate().unwrap().public();
        let second = DeviceKeypair::generate().unwrap().public();
        let third = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) =
            test_runtime_with_peer("t1-single-transaction", Some((first, false)));
        let mut local_row = registry_row(shared.keypair.public(), Vec::new());
        local_row.reenrolled_after_tombstone = true;
        local_row.enrollment_id = "local-reenrollment".into();
        local_row.supersession_generation = Some(DecimalString::from(3));
        let rows = vec![
            registry_row(first, Vec::new()),
            registry_row(second, Vec::new()),
            registry_row(third, Vec::new()),
            local_row,
        ];
        let commits_before = shared.store.durable_transaction_commit_count();

        assert!(runtime.apply_registry_snapshot(&rows, 10).await);

        assert_eq!(
            shared.store.durable_transaction_commit_count() - commits_before,
            1,
            "a multi-peer authoritative snapshot must not open per-peer clear transactions"
        );
        let commits_before = shared.store.durable_transaction_commit_count();
        runtime.apply_registry_row(&rows[0], 11).await.unwrap();
        assert_eq!(
            shared.store.durable_transaction_commit_count() - commits_before,
            1,
            "an authoritative delta must reconcile in its existing transaction"
        );

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn malformed_tombstone_history_refuses_only_its_peer_in_a_bulk_snapshot() {
        let malformed = DeviceKeypair::generate().unwrap().public();
        let valid = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) =
            test_runtime_with_peer("t1-peer-local-validation", Some((malformed, false)));
        let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
        conn.execute(
            "INSERT INTO rdv_tombstones
             (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
              record_json, created_ms, supersession_generation)
             VALUES (?1, 'old', '1', '1', 'not-json', 0, '2')",
            rusqlite::params![malformed.to_hex()],
        )
        .unwrap();
        drop(conn);
        let valid_candidates = vec![registry_candidate(
            CandidateKind::Public,
            Some("203.0.113.90:7841"),
            1,
        )];
        let rows = vec![
            registry_row(malformed, Vec::new()),
            registry_row(valid, valid_candidates.clone()),
        ];

        assert!(runtime.apply_registry_snapshot(&rows, 10).await);

        assert_eq!(runtime.tombstoned_for_test(malformed), Some(true));
        assert!(shared.store.rdv_is_tombstoned(malformed).unwrap());
        assert_eq!(
            shared.store.rdv_candidates(valid).unwrap(),
            valid_candidates
        );
        assert_eq!(
            shared
                .store
                .rdv_supersession_for(valid)
                .unwrap()
                .unwrap()
                .superseded_through_generation,
            2,
            "the valid peer in the same snapshot must still commit"
        );
        assert!(!shared.store.rdv_is_tombstoned(valid).unwrap());

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn snapshot_before_backlog_tombstone_resets_empty_history_before_signaling_and_restart() {
        let (root, shared, runtime, peer) = loop {
            let peer = DeviceKeypair::generate().unwrap().public();
            let tag = format!("t1-snapshot-before-backlog-{}", peer.fingerprint());
            let (root, shared, runtime) = test_runtime_with_peer(&tag, Some((peer, true)));
            if lower_pubkey_initiates(shared.keypair.public(), peer) {
                break (root, shared, runtime, peer);
            }
            shared.shutdown.cancel();
            drop(runtime);
            drop(shared);
            std::fs::remove_dir_all(root).ok();
        };
        shared
            .store
            .roster_commit(
                peer,
                RosterEntry::local(crate::roster::LocalTrust::Verified, 1),
            )
            .unwrap();
        assert!(shared.store.rdv_tombstones(peer).unwrap().is_empty());

        let pending_before_publication = Arc::new(AtomicBool::new(false));
        runtime.set_before_candidate_refresh_hook({
            let store = Arc::clone(&shared.store);
            let observed = Arc::clone(&pending_before_publication);
            move || {
                let roster = store.roster_entry(peer).unwrap().unwrap();
                assert_eq!(
                    roster.provenance,
                    Provenance::Local(crate::roster::LocalTrust::Pending)
                );
                assert_eq!(
                    roster.reenrollment_enrollment_id.as_deref(),
                    Some("replacement-enrollment")
                );
                observed.store(true, Ordering::SeqCst);
            }
        });
        let candidates = vec![registry_candidate(
            CandidateKind::Public,
            Some("203.0.113.91:7841"),
            1,
        )];
        let mut row = registry_row(peer, candidates.clone());
        row.reenrolled_after_tombstone = true;
        row.enrollment_id = "replacement-enrollment".into();
        row.supersession_generation = Some(DecimalString::from(5));
        let mut sink = RecordingSink::default();
        let mut state = SessionState::new();

        handle_signed_payload(
            &mut sink,
            &shared,
            &runtime,
            &mut state,
            SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: vec![row],
            }),
        )
        .await
        .unwrap();

        assert!(pending_before_publication.load(Ordering::SeqCst));
        assert_eq!(runtime.effective_verified(peer), Some(false));
        assert_eq!(shared.store.rdv_candidates(peer).unwrap(), candidates);
        assert_eq!(
            shared
                .store
                .rdv_supersession_for(peer)
                .unwrap()
                .unwrap()
                .superseded_through_generation,
            5
        );
        assert!(sink.sent.iter().any(|message| {
            let Message::Text(text) = message else {
                return false;
            };
            matches!(
                parse_client_message(text.as_bytes()),
                Ok(ClientMessage::ConnectRequest(_))
            )
        }));

        deliver_payload(
            &runtime,
            &shared,
            &mut state,
            &mut sink,
            SignedPayload::Tombstone(Tombstone {
                server_seq: DecimalString::from(2),
                x25519_pubkey_hex: peer.to_hex(),
                enrollment_id: "revoked-enrollment".into(),
                generation: DecimalString::from(1),
                supersession_generation: Some(DecimalString::from(3)),
                issued_at_ms: DecimalString::from(1),
            }),
        )
        .await;
        assert!(!shared.store.rdv_is_tombstoned(peer).unwrap());
        assert!(!shared
            .store
            .roster_entry(peer)
            .unwrap()
            .unwrap()
            .effective_verified());

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        let reopened = FedStore::open(&StorageDescriptor {
            module_id: "fed-rdv-control-test".into(),
            storage_namespace: "restart-check".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        let restarted_roster = reopened.roster_entry(peer).unwrap().unwrap();
        assert_eq!(
            restarted_roster.provenance,
            Provenance::Local(crate::roster::LocalTrust::Pending)
        );
        assert_eq!(
            restarted_roster.reenrollment_enrollment_id.as_deref(),
            Some("replacement-enrollment")
        );
        assert!(!reopened.rdv_is_tombstoned(peer).unwrap());
        drop(reopened);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn malformed_sticky_rows_publish_no_candidates_or_signaling() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) =
            test_runtime_with_peer("t1-malformed-sticky", Some((peer, true)));
        shared
            .store
            .roster_commit(
                peer,
                RosterEntry::local(crate::roster::LocalTrust::Verified, 1),
            )
            .unwrap();
        let candidates = vec![registry_candidate(
            CandidateKind::Public,
            Some("203.0.113.92:7841"),
            1,
        )];
        let mut sink = RecordingSink::default();
        let mut state = SessionState::new();

        let mut missing_generation = registry_row(peer, candidates.clone());
        missing_generation.reenrolled_after_tombstone = true;
        missing_generation.enrollment_id = "replacement-enrollment".into();
        missing_generation.supersession_generation = None;
        let snapshot_error = handle_signed_payload(
            &mut sink,
            &shared,
            &runtime,
            &mut state,
            SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: vec![missing_generation],
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            snapshot_error,
            ControlError::RegistrySnapshotNotDurable
        ));

        let mut invalid_generation = registry_row(peer, candidates.clone());
        invalid_generation.reenrolled_after_tombstone = true;
        invalid_generation.enrollment_id = "replacement-enrollment".into();
        invalid_generation.supersession_generation =
            Some(DecimalString::new("18446744073709551616").unwrap());
        let delta_error = handle_signed_payload(
            &mut sink,
            &shared,
            &runtime,
            &mut state,
            SignedPayload::RegistryDelta(RegistryDelta {
                server_seq: DecimalString::from(2),
                device: invalid_generation,
                change: RegistryChange::Updated,
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(delta_error, ControlError::RegistryDeltaNotDurable));

        let mut empty_enrollment = registry_row(peer, candidates);
        empty_enrollment.reenrolled_after_tombstone = true;
        empty_enrollment.enrollment_id.clear();
        let delta_error = handle_signed_payload(
            &mut sink,
            &shared,
            &runtime,
            &mut state,
            SignedPayload::RegistryDelta(RegistryDelta {
                server_seq: DecimalString::from(3),
                device: empty_enrollment,
                change: RegistryChange::Updated,
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(delta_error, ControlError::RegistryDeltaNotDurable));

        assert!(sink.sent.is_empty());
        assert!(shared.store.rdv_candidates(peer).unwrap().is_empty());
        assert!(shared.store.rdv_supersession_for(peer).unwrap().is_none());
        assert!(shared
            .store
            .roster_entry(peer)
            .unwrap()
            .unwrap()
            .effective_verified());

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn authoritative_reenrollment_resets_trust_before_supersession_and_survives_revoke() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) =
            test_runtime_with_peer("t1-ordered-reset", Some((peer, true)));
        shared
            .store
            .roster_commit(
                peer,
                RosterEntry::local(crate::roster::LocalTrust::Verified, 1),
            )
            .unwrap();
        let tombstone = LocalTombstoneRecord {
            x25519_pubkey_hex: peer.to_hex(),
            enrollment_id: "old-enrollment".into(),
            generation: DecimalString::from(1),
            supersession_generation: Some(DecimalString::from(3)),
            issued_at_ms: DecimalString::from(1),
        };
        assert!(runtime.apply_tombstone(&tombstone).await);
        assert!(shared.store.rdv_is_tombstoned(peer).unwrap());

        let mut row = registry_row(peer, Vec::new());
        row.enrollment_id = "new-enrollment".into();
        row.supersession_generation = Some(DecimalString::from(5));
        row.reenrolled_after_tombstone = true;
        runtime.apply_registry_row(&row, 10).await.unwrap();
        let pending = shared.store.roster_entry(peer).unwrap().unwrap();
        assert!(!pending.effective_verified());
        assert_eq!(
            pending.reenrollment_enrollment_id.as_deref(),
            Some("new-enrollment")
        );
        assert!(!shared.store.rdv_is_tombstoned(peer).unwrap());
        assert_eq!(runtime.effective_verified(peer), Some(false));

        let ceremony_version = pending.roster_version;
        assert!(shared
            .store
            .roster_compare_and_grant(peer, "new-enrollment", ceremony_version, pending.clone(),)
            .unwrap());
        runtime.refresh_roster_from_store().await;
        assert_eq!(runtime.effective_verified(peer), Some(true));

        let mut candidate_advance = row.clone();
        candidate_advance.supersession_generation = Some(DecimalString::from(6));
        runtime
            .apply_registry_row(&candidate_advance, 11)
            .await
            .unwrap();
        let same_lineage = shared.store.roster_entry(peer).unwrap().unwrap();
        assert!(
            same_lineage.effective_verified(),
            "a same-enrollment candidate generation must not reset re-paired trust"
        );
        assert_eq!(
            shared
                .store
                .rdv_supersession_for(peer)
                .unwrap()
                .unwrap()
                .superseded_through_generation,
            6,
            "the same-lineage row must still advance the durable watermark"
        );

        let mut second = row;
        second.enrollment_id = "second-enrollment".into();
        second.supersession_generation = Some(DecimalString::from(7));
        runtime.apply_registry_row(&second, 11).await.unwrap();
        let pending = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(
            pending.reenrollment_enrollment_id.as_deref(),
            Some("second-enrollment")
        );
        let second_tombstone = LocalTombstoneRecord {
            x25519_pubkey_hex: peer.to_hex(),
            enrollment_id: "second-enrollment".into(),
            generation: DecimalString::from(2),
            supersession_generation: Some(DecimalString::from(8)),
            issued_at_ms: DecimalString::from(2),
        };
        assert!(runtime.apply_tombstone(&second_tombstone).await);
        assert!(shared.store.rdv_is_tombstoned(peer).unwrap());

        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        let reopened = FedStore::open(&StorageDescriptor {
            module_id: "fed-rdv-control-test".into(),
            storage_namespace: "t1-ordered-reset".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        let persisted = reopened.roster_entry(peer).unwrap().unwrap();
        assert!(!persisted.effective_verified());
        assert!(reopened.rdv_is_tombstoned(peer).unwrap());
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn crash_boundary_after_pending_commit_remains_tombstoned_and_unverified() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let (root, shared, runtime) =
            test_runtime_with_peer("t1-crash-boundary", Some((peer, true)));
        shared
            .store
            .roster_commit(
                peer,
                RosterEntry::local(crate::roster::LocalTrust::Verified, 1),
            )
            .unwrap();
        runtime
            .apply_tombstone(&LocalTombstoneRecord {
                x25519_pubkey_hex: peer.to_hex(),
                enrollment_id: "old-enrollment".into(),
                generation: DecimalString::from(1),
                supersession_generation: Some(DecimalString::from(3)),
                issued_at_ms: DecimalString::from(1),
            })
            .await;
        runtime.set_after_roster_downgrade_hook(|| {
            panic!("simulated crash between durable trust reset and supersession clear")
        });
        let mut row = registry_row(peer, Vec::new());
        row.enrollment_id = "new-enrollment".into();
        row.supersession_generation = Some(DecimalString::from(5));
        row.reenrolled_after_tombstone = true;
        let task_runtime = Arc::clone(&runtime);
        let crashed =
            tokio::spawn(async move { task_runtime.apply_registry_row(&row, 10).await }).await;
        assert!(crashed.is_err());
        let persisted = shared.store.roster_entry(peer).unwrap().unwrap();
        assert!(!persisted.effective_verified());
        assert!(shared.store.rdv_is_tombstoned(peer).unwrap());
        assert!(shared.store.rdv_supersession_for(peer).unwrap().is_none());
        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    fn fake_interface_table(
        default_interface: &str,
        entries: &[(&str, &[&str])],
    ) -> InterfaceTable {
        InterfaceTable {
            default_interface: default_interface.to_string(),
            interfaces: entries
                .iter()
                .enumerate()
                .map(|(position, (name, addresses))| InterfaceRecord {
                    name: (*name).to_string(),
                    index: position as u32 + 1,
                    addresses: addresses
                        .iter()
                        .map(|address| address.parse().unwrap())
                        .collect(),
                    ipv4_subnets: Vec::new(),
                    ipv6_subnets: Vec::new(),
                    deprecated_addresses: HashSet::new(),
                    temporary_addresses: HashSet::new(),
                })
                .collect(),
        }
    }

    fn private_test_interface() -> default_net::Interface {
        default_net::Interface {
            index: 4,
            name: "lan0".into(),
            friendly_name: None,
            description: None,
            if_type: default_net::interface::InterfaceType::Ethernet,
            mac_addr: None,
            ipv4: vec![default_net::ip::Ipv4Net::new(
                "192.168.1.44".parse().unwrap(),
                24,
            )],
            ipv6: Vec::new(),
            flags: 0,
            transmit_speed: None,
            receive_speed: None,
            gateway: None,
        }
    }

    #[test]
    fn no_default_route_still_publishes_private_interfaces() {
        let table = interface_table_with_optional_default(
            vec![private_test_interface()],
            Err("no route to 1.1.1.1".into()),
        )
        .expect("LAN enumeration must not require an external route");
        assert!(table.default_interface.is_empty());
        assert_eq!(
            table.interfaces[0].ipv4_subnets[0].network(),
            "192.168.1.0".parse::<Ipv4Addr>().unwrap()
        );
        assert!(table.interfaces[0].ipv4_subnets[0].contains("192.168.1.1".parse().unwrap()));
        let set = set_for_table(table);
        assert_eq!(lan_addresses(&set.lan_candidates), ["192.168.1.44:7841"]);
    }

    #[test]
    fn linux_ipv6_flag_classification_covers_temporary_and_deprecated_lifetimes() {
        assert_eq!(classify_linux_ipv6_flags(0, Some(60)), (false, false));
        assert_eq!(classify_linux_ipv6_flags(0x01, Some(60)), (true, false));
        assert_eq!(classify_linux_ipv6_flags(0x20, Some(60)), (false, true));
        assert_eq!(classify_linux_ipv6_flags(0, Some(0)), (false, true));
        assert_eq!(classify_linux_ipv6_flags(0x21, None), (true, true));
        assert_eq!(classify_linux_ipv6_flags(0x80, None), (false, false));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_native_ipv6_flag_dump_is_complete() {
        let interfaces = default_net::get_interfaces();
        let flags =
            ipv6_address_flags_by_interface(&interfaces).expect("native rtnetlink dump succeeds");
        let observed = flags
            .observed
            .expect("native reader records address coverage");
        // Loopback is stable on isolated hosts too, so this assertion cannot
        // pass solely because the candidate list happens to be empty.
        assert!(observed
            .values()
            .any(|addresses| addresses.contains(&"::1".parse::<IpAddr>().unwrap())));
    }

    #[test]
    fn ipv4_wildcard_never_publishes_ipv6() {
        let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
            Ok(fake_interface_table(
                "lan0",
                &[(
                    "lan0",
                    &["192.168.1.44", "fd00::1", "2606:4700::1", "8.8.8.8"],
                )],
            ))
        })
        .unwrap();
        assert_eq!(lan_addresses(&set.lan_candidates), ["192.168.1.44:7841"]);
        assert_eq!(public_addresses(&set.public_candidates), ["8.8.8.8:7841"]);
    }

    #[tokio::test]
    async fn dual_stack_wildcard_accepts_ipv4_connection() {
        let listener = bind_candidate_listener("[::]:0").await.unwrap();
        let families = ListenerFamilies::from_listener(&listener).unwrap();
        assert!(
            families.ipv4 && families.ipv6,
            "IPv6 wildcard must explicitly request dual-stack"
        );
        let port = listener.local_addr().unwrap().port();
        let client = tokio::time::timeout(
            Duration::from_secs(30),
            tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)),
        )
        .await
        .expect("IPv4 loopback test client did not connect")
        .unwrap();
        let (_, peer) = tokio::time::timeout(Duration::from_secs(30), listener.accept())
            .await
            .expect("dual-stack listener did not accept the IPv4 loopback client")
            .unwrap();
        assert!(peer.ip().to_canonical().is_loopback());
        drop(client);
        let client = tokio::time::timeout(
            Duration::from_secs(30),
            tokio::net::TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, port)),
        )
        .await
        .expect("IPv6 loopback test client did not connect")
        .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(30), listener.accept())
            .await
            .expect("dual-stack listener did not accept the IPv6 loopback client")
            .unwrap();
        drop(client);
    }

    #[tokio::test]
    async fn live_ipv6_only_socket_withholds_ipv4_candidates() {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        socket.set_only_v6(true).unwrap();
        socket.set_nonblocking(true).unwrap();
        socket
            .bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        socket.listen(16).unwrap();
        let listener = tokio::net::TcpListener::from_std(socket.into()).unwrap();
        let mut candidates = set_for_table(fake_interface_table(
            "lan0",
            &[("lan0", &["192.168.1.44", "fd00::1"])],
        ));
        retain_listener_families(
            &mut candidates,
            ListenerFamilies::from_listener(&listener).unwrap(),
        );
        assert_eq!(
            lan_addresses(&candidates.lan_candidates),
            ["[fd00::1]:7841"]
        );
    }

    #[test]
    fn credential_protection_precedes_secret_write_and_replacement() {
        let root =
            std::env::temp_dir().join(format!("rdv-protect-{}", rand::rng().random::<u64>()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("credential.json");
        fs::write(&path, b"previous credential").unwrap();
        let credential = RendezvousCredential {
            device_token: "bearer-secret".into(),
            account_signing_key: AccountSigningKeyPin {
                key_id: "key".into(),
                ed25519_pubkey_hex: "ab".repeat(32),
            },
            device_joined: Vec::new(),
            acked_device_fingerprints: Vec::new(),
            tombstones: Vec::new(),
        };
        let result = write_credential_locked_with(&path, &credential, |temporary| {
            assert!(
                fs::read(temporary).unwrap().is_empty(),
                "protection must precede any secret bytes"
            );
            Err("injected protection failure".into())
        });
        assert_eq!(result.unwrap_err(), "injected protection failure");
        assert_eq!(fs::read(&path).unwrap(), b"previous credential");
        fs::remove_dir_all(root).unwrap();
    }

    fn lan_addresses(candidates: &[LanCandidate]) -> Vec<&str> {
        candidates
            .iter()
            .map(|candidate| candidate.addr.as_str())
            .collect()
    }

    #[test]
    fn observed_private_subnets_publish_all_interfaces_and_ula_prefixes() {
        let make_interface = |index, name: &str, ipv4: &str, ipv6: &str| default_net::Interface {
            index,
            name: name.into(),
            friendly_name: None,
            description: None,
            if_type: default_net::interface::InterfaceType::Ethernet,
            mac_addr: None,
            ipv4: vec![default_net::ip::Ipv4Net::new(ipv4.parse().unwrap(), 24)],
            ipv6: vec![default_net::ip::Ipv6Net::new(ipv6.parse().unwrap(), 64)],
            flags: 0,
            transmit_speed: None,
            receive_speed: None,
            gateway: None,
        };
        let table = InterfaceTable {
            default_interface: "en0".into(),
            interfaces: interface_records(
                vec![
                    make_interface(1, "en0", "192.168.1.44", "fd12:3456:789a::44"),
                    make_interface(2, "bridge0", "10.20.3.8", "fd12:3456:789b::8"),
                    make_interface(3, "en1", "8.8.8.8", "2606:4700::8"),
                    make_interface(4, "en2", "127.0.0.1", "fe80::8"),
                ],
                Ok(Ipv6AddressFlagsByInterface::default()),
            ),
        };
        let expected = vec![
            PrivateSubnet::new("192.168.1.0".parse().unwrap(), 24).unwrap(),
            PrivateSubnet::new("fd12:3456:789a::".parse().unwrap(), 64).unwrap(),
            PrivateSubnet::new("10.20.3.0".parse().unwrap(), 24).unwrap(),
            PrivateSubnet::new("fd12:3456:789b::".parse().unwrap(), 64).unwrap(),
        ];
        let (updates, receiver) = watch::channel(Vec::new());
        publish_private_subnets(&updates, &table);
        assert_eq!(
            *receiver.borrow(),
            expected,
            "dialer must observe every private interface prefix from the advertiser's table"
        );
        publish_private_subnets(
            &updates,
            &InterfaceTable {
                default_interface: String::new(),
                interfaces: Vec::new(),
            },
        );
        assert!(
            receiver.borrow().is_empty(),
            "old private subnets must be withdrawn when interfaces disappear"
        );
    }

    fn public_addresses(candidates: &[PublicCandidate]) -> Vec<&str> {
        candidates
            .iter()
            .map(|candidate| candidate.addr.as_str())
            .collect()
    }

    /// Runs the advertisement against THIS MACHINE'S REAL INTERFACES, not a
    /// fixture.
    ///
    /// Every other test here supplies a hand-written interface table, so they
    /// all verify the FILTERING RULES against what their author believed the
    /// machine looks like. None of them execute `enumerate_interface_table`,
    /// which is the half that reads the operating system -- so a change that
    /// broke real enumeration (a dependency behaving differently, a default
    /// route that cannot be resolved) would leave all of them green while the
    /// daemon advertised nothing.
    ///
    /// The assertions are deliberately environment-independent, because a test
    /// that pins this machine's addresses would fail on any other host and be
    /// deleted rather than fixed. What is asserted is the SHAPE the rules must
    /// produce whatever the machine looks like:
    ///   - enumeration succeeds even without a default route;
    ///   - the declared port is carried through;
    ///   - nothing loopback, link-local, or unspecified is ever advertised;
    ///   - every advertised address is one the machine actually holds.
    ///
    /// The last one is the load-bearing assertion: it fails if the builder ever
    /// synthesises an address rather than reporting a real one.
    ///
    /// KNOWN LIMIT, because this test's strength varies by host: on a machine
    /// whose only addresses are loopback or link-local the advertised list is
    /// legitimately empty, and the per-candidate assertions below never
    /// execute. What still holds everywhere is the part above the loop --
    /// enumeration succeeds without requiring a default route, which is the half
    /// no fixture test reaches. Do not repair that by asserting a non-empty
    /// list: that pins an environment rather than a rule, and the next person
    /// to run this on a container would delete the test instead of fixing it.
    #[test]
    fn advertisement_against_the_real_interface_table_is_well_formed() {
        let table = match enumerate_interface_table() {
            Ok(table) => table,
            Err(error) => panic!("real interface enumeration must succeed: {error}"),
        };
        assert!(
            !table.interfaces.is_empty(),
            "the OS interface list includes loopback"
        );

        let held: HashSet<IpAddr> = table
            .interfaces
            .iter()
            .flat_map(|interface| interface.addresses.iter().copied())
            .collect();

        let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
            Ok::<_, CandidateEnumerationError>(table)
        })
        .unwrap();
        assert_eq!(
            set.listen_port, 7841,
            "the declared port must be carried through"
        );

        let advertised: Vec<&str> = lan_addresses(&set.lan_candidates)
            .into_iter()
            .chain(public_addresses(&set.public_candidates))
            .collect();

        for addr in &advertised {
            let socket: SocketAddr = addr
                .parse()
                .unwrap_or_else(|_| panic!("advertised candidate must parse as a socket: {addr}"));
            assert_eq!(socket.port(), 7841, "advertised port must match: {addr}");
            let ip = socket.ip();
            assert!(!ip.is_loopback(), "loopback must never be advertised: {ip}");
            assert!(
                !ip.is_unspecified(),
                "the wildcard must never be advertised: {ip}"
            );
            if let IpAddr::V6(v6) = ip {
                assert!(
                    !(v6.segments()[0] & 0xffc0 == 0xfe80),
                    "link-local must never be advertised: {ip}"
                );
            }
            assert!(
                held.contains(&ip),
                "advertised an address this machine does not hold: {ip}"
            );
        }
    }

    #[test]
    fn non_default_wifi_address_is_published_when_a_tunnel_has_the_default_route() {
        let table = fake_interface_table(
            "utun6",
            &[("utun6", &["198.18.0.1"]), ("en0", &["192.168.3.4"])],
        );
        let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
            Ok::<_, CandidateEnumerationError>(table)
        })
        .unwrap();

        assert_eq!(set.listen_port, 7841);
        assert_eq!(lan_addresses(&set.lan_candidates), ["192.168.3.4:7841"]);
        assert!(set.public_candidates.is_empty());

        let advertisement =
            MdnsAdvertisement::from_candidates(&set, DeviceKeypair::generate().unwrap().public())
                .expect("the Wi-Fi candidate must make an mDNS advertisement");
        assert_eq!(
            advertisement.addresses,
            ["192.168.3.4".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn default_route_candidates_rank_above_non_default_candidates() {
        let table = fake_interface_table("en0", &[("en0", &["10.0.0.9"]), ("en1", &["10.0.0.8"])]);
        let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
            Ok::<_, CandidateEnumerationError>(table)
        })
        .unwrap();

        assert_eq!(
            lan_addresses(&set.lan_candidates),
            ["10.0.0.9:7841", "10.0.0.8:7841"],
            "the default-route address must win before deterministic address order"
        );
    }

    #[test]
    fn non_default_bridge_addresses_are_published_for_bridge_peers() {
        let table = fake_interface_table(
            "en0",
            &[("en0", &["10.0.0.8"]), ("docker0", &["172.17.0.1"])],
        );
        let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
            Ok::<_, CandidateEnumerationError>(table)
        })
        .unwrap();

        // A peer dials only candidates on its own subnet. Publishing the bridge
        // address therefore serves peers on that bridge without causing peers on
        // another LAN to try it.
        assert_eq!(
            lan_addresses(&set.lan_candidates),
            ["10.0.0.8:7841", "172.17.0.1:7841"]
        );
    }

    #[test]
    fn ipv4_network_and_broadcast_addresses_are_not_lan_candidates() {
        for (address, prefix, should_publish) in [
            ("192.168.215.0", 24, false),
            ("192.168.215.255", 24, false),
            ("192.168.215.42", 24, true),
            ("192.168.215.0", 30, false),
            ("192.168.215.3", 30, false),
            ("192.168.215.0", 31, true),
            ("192.168.215.1", 31, true),
            ("192.168.215.254", 31, true),
            ("192.168.215.255", 31, true),
            ("192.168.215.0", 32, true),
            ("192.168.215.255", 32, true),
            ("192.168.215.0", 16, true),
            ("192.168.215.255", 16, true),
            ("192.168.0.0", 16, false),
            ("192.168.255.255", 16, false),
        ] {
            let interfaces = interface_records(
                vec![default_net::Interface {
                    index: 103,
                    name: "bridge103".to_string(),
                    friendly_name: None,
                    description: None,
                    if_type: default_net::interface::InterfaceType::Ethernet,
                    mac_addr: None,
                    ipv4: vec![default_net::ip::Ipv4Net::new(
                        address.parse().unwrap(),
                        prefix,
                    )],
                    ipv6: Vec::new(),
                    flags: 0,
                    transmit_speed: None,
                    receive_speed: None,
                    gateway: None,
                }],
                Ok(Ipv6AddressFlagsByInterface::default()),
            );
            assert_eq!(interfaces[0].addresses.len(), 1);
            assert_eq!(interfaces[0].ipv4_subnets[0].prefix_len(), prefix);
            let table = InterfaceTable {
                default_interface: "en0".to_string(),
                interfaces,
            };
            let (port, lan, public) = candidates_from_interface_table(7841, &table);
            assert_eq!(port, 7841);
            assert!(public.is_empty());
            if should_publish {
                assert_eq!(
                    lan_addresses(&lan),
                    [format!("{address}:7841")],
                    "host address must remain published: {address}/{prefix}"
                );
            } else {
                assert!(
                    lan.is_empty(),
                    "IPv4 network or broadcast address must not be published: {address}/{prefix}"
                );
            }
        }
    }

    #[test]
    fn ipv4_link_local_is_excluded_even_when_lan_predicate_accepts_it() {
        let link_local: IpAddr = "169.254.168.3".parse().unwrap();
        assert!(is_lan_advertisable(link_local));
        let table = fake_interface_table("en0", &[("en0", &["169.254.168.3"])]);

        let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
            Ok::<_, CandidateEnumerationError>(table)
        })
        .unwrap();

        assert!(set.lan_candidates.is_empty());
        assert!(set.public_candidates.is_empty());
    }

    #[test]
    fn mdns_advertisement_carries_lan_addresses_only() {
        let set = CandidateSet {
            listen_port: 7841,
            lan_candidates: vec![LanCandidate {
                addr: "192.168.3.29:7841".to_string(),
            }],
            public_candidates: vec![PublicCandidate {
                addr: "203.0.113.219:7841".to_string(),
            }],
            inventory_lan_addrs: Vec::new(),
        };
        let advert =
            MdnsAdvertisement::from_candidates(&set, DeviceKeypair::generate().unwrap().public())
                .unwrap();
        assert_eq!(
            advert.addresses,
            vec!["192.168.3.29".parse::<IpAddr>().unwrap()],
            "a public candidate must not resolve from a link-scoped record"
        );
    }

    #[test]
    fn ipv6_link_local_is_excluded_even_when_lan_predicate_accepts_it() {
        let link_local: IpAddr = "fe80::1".parse().unwrap();
        assert!(is_lan_advertisable(link_local));
        let table = fake_interface_table("en0", &[("en0", &["fe80::1"])]);

        let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
            Ok::<_, CandidateEnumerationError>(table)
        })
        .unwrap();

        assert!(set.lan_candidates.is_empty());
        assert!(set.public_candidates.is_empty());
    }

    #[test]
    fn concrete_listen_addr_skips_enumeration() {
        let enumerated = Cell::new(false);
        let set = candidate_advertisement_from_listen_addr(Some("192.168.1.44:7841"), || {
            enumerated.set(true);
            Err(CandidateEnumerationError::Other(
                "must not enumerate a concrete address".to_string(),
            ))
        })
        .unwrap();

        assert_eq!(set.listen_port, 7841);
        assert_eq!(lan_addresses(&set.lan_candidates), ["192.168.1.44:7841"]);
        assert!(set.public_candidates.is_empty());
        assert!(!enumerated.get());
    }

    #[test]
    fn enumeration_failure_is_reported_as_an_error() {
        let result = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
            Err(CandidateEnumerationError::Other(
                "synthetic enumeration failure".to_string(),
            ))
        });

        assert!(result.is_err());
    }

    #[test]
    fn ephemeral_port_publishes_no_candidates() {
        let table = fake_interface_table("en0", &[("en0", &["192.168.1.44", "2606:4700::1"])]);
        let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:0"), || {
            Ok::<_, CandidateEnumerationError>(table)
        })
        .unwrap();

        assert_eq!(set.listen_port, 0);
        assert!(set.lan_candidates.is_empty());
        assert!(set.public_candidates.is_empty());
    }

    #[test]
    fn refresh_reenumerates_changed_interface_table() {
        let first = fake_interface_table("en0", &[("en0", &["192.168.1.44"])]);
        let second = fake_interface_table("en0", &[("en0", &["192.168.1.45"])]);
        let first_advertisement =
            candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
                Ok::<_, CandidateEnumerationError>(first)
            })
            .unwrap();
        let second_advertisement =
            candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
                Ok::<_, CandidateEnumerationError>(second)
            })
            .unwrap();

        assert_eq!(
            lan_addresses(&first_advertisement.lan_candidates),
            ["192.168.1.44:7841"]
        );
        assert_eq!(
            lan_addresses(&second_advertisement.lan_candidates),
            ["192.168.1.45:7841"]
        );
        assert!(!lan_addresses(&second_advertisement.lan_candidates).contains(&"192.168.1.44:7841"));
    }

    #[derive(Default)]
    struct RecordingMdnsPublisher {
        advertisements: Vec<MdnsAdvertisement>,
        withdrawals: usize,
    }

    impl MdnsPublisher for RecordingMdnsPublisher {
        fn set_advertisement(
            &mut self,
            advertisement: Option<MdnsAdvertisement>,
        ) -> MdnsPublicationOutcome {
            match advertisement {
                Some(advertisement) => {
                    self.advertisements.push(advertisement);
                    MdnsPublicationOutcome::Registered
                }
                None => {
                    self.withdrawals += 1;
                    MdnsPublicationOutcome::Withdrawn
                }
            }
        }
    }

    /// Builds the `CandidateSet` the real enumeration path would produce for a
    /// given interface table, so mDNS and cloud publication exercise the same
    /// builder rather than a hand-rolled second one.
    fn set_for_table(table: InterfaceTable) -> CandidateSet {
        candidate_advertisement_from_listen_addr(Some("[::]:7841"), || {
            Ok::<_, CandidateEnumerationError>(table)
        })
        .unwrap()
    }

    /// A failed IPv6 flag read withholds every IPv6 address (unknown status
    /// is not "not temporary") while IPv4 publishes unchanged; a successful
    /// read with no flags withholds nothing. Both arms, so a builder that
    /// withheld everything or nothing cannot pass.
    #[test]
    fn unreadable_ipv6_flags_withhold_every_ipv6_address_but_keep_ipv4() {
        let interface = || default_net::Interface {
            index: 4,
            name: "en0".to_string(),
            friendly_name: None,
            description: None,
            if_type: default_net::interface::InterfaceType::Ethernet,
            mac_addr: None,
            ipv4: vec![default_net::ip::Ipv4Net::new(
                "192.168.1.44".parse().unwrap(),
                24,
            )],
            ipv6: vec![
                default_net::ip::Ipv6Net::new("2606:4700::591".parse().unwrap(), 64),
                default_net::ip::Ipv6Net::new("2606:4700::140c".parse().unwrap(), 64),
            ],
            flags: 0,
            transmit_speed: None,
            receive_speed: None,
            gateway: None,
        };

        let failed = interface_records(vec![interface()], Err("ifconfig exited 1".to_string()));
        let withheld = &failed[0].temporary_addresses;
        assert_eq!(
            withheld.len(),
            2,
            "every IPv6 address is withheld: {withheld:?}"
        );
        assert!(withheld.contains(&"2606:4700::591".parse::<IpAddr>().unwrap()));
        assert!(withheld.contains(&"2606:4700::140c".parse::<IpAddr>().unwrap()));
        assert!(
            !withheld.contains(&"192.168.1.44".parse::<IpAddr>().unwrap()),
            "IPv4 is unaffected by an IPv6 flag read failure"
        );
        assert_eq!(
            failed[0].addresses.len(),
            3,
            "the address list itself is intact"
        );
        let table = InterfaceTable {
            default_interface: "en0".into(),
            interfaces: failed,
        };
        assert_eq!(
            lan_addresses(&set_for_table(table.clone()).lan_candidates),
            ["192.168.1.44:7841"]
        );
        let concrete =
            candidate_advertisement_from_listen_addr(Some("[2606:4700::591]:7841"), || Ok(table))
                .unwrap();
        assert!(
            concrete.public_candidates.is_empty(),
            "concrete IPv6 also requires readable flags"
        );

        let succeeded = interface_records(
            vec![interface()],
            Ok(Ipv6AddressFlagsByInterface::default()),
        );
        assert!(
            succeeded[0].temporary_addresses.is_empty(),
            "a successful read reporting no flags withholds nothing"
        );
        let stable: IpAddr = "2606:4700::591".parse().unwrap();
        let raced = interface_records(
            vec![interface()],
            Ok(Ipv6AddressFlagsByInterface {
                observed: Some(HashMap::from([("en0".into(), HashSet::from([stable]))])),
                ..Default::default()
            }),
        );
        assert!(!raced[0].temporary_addresses.contains(&stable));
        assert!(
            raced[0]
                .temporary_addresses
                .contains(&"2606:4700::140c".parse::<IpAddr>().unwrap()),
            "an address added after the flag snapshot still has unknown status"
        );
    }

    #[test]
    fn temporary_ipv6_addresses_are_excluded_from_candidates() {
        let stable = "2606:4700::591";
        let temporary = "2606:4700::140c";
        let mut table = fake_interface_table("en0", &[("en0", &[stable, temporary])]);
        table.interfaces[0]
            .temporary_addresses
            .insert(temporary.parse().unwrap());

        let set = set_for_table(table);
        let public = public_addresses(&set.public_candidates);
        assert!(public.contains(&"[2606:4700::591]:7841"));
        assert!(
            !public.contains(&"[2606:4700::140c]:7841"),
            "temporary IPv6 addresses must not be cloud dial candidates"
        );
    }

    #[test]
    fn temporary_ipv6_addresses_are_excluded_from_mdns_advertisements() {
        // Unique-local addresses: the mDNS record is LAN-only, so a global
        // (public-class) fixture would never reach it regardless of the
        // temporary flag and the assertion would test the wrong exclusion.
        let stable = "fd34:46ec:986e:6900::591";
        let temporary = "fd34:46ec:986e:6900::140c";
        let mut table = fake_interface_table("en0", &[("en0", &[stable, temporary])]);
        table.interfaces[0]
            .temporary_addresses
            .insert(temporary.parse().unwrap());
        let keypair = DeviceKeypair::generate().unwrap();
        let mut candidate_publication = CandidatePublicationState::default();
        let mut mdns = RecordingMdnsPublisher::default();

        let published = publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            || Ok(set_for_table(table)),
        )
        .unwrap();

        assert!(
            published.is_some(),
            "the initial candidate set must publish"
        );
        assert_eq!(
            mdns.advertisements[0].addresses,
            [stable.parse::<IpAddr>().unwrap()],
            "mDNS must consume the same filtered candidate set as cloud publication"
        );
    }

    #[test]
    fn initial_candidate_enumeration_publishes_immediately() {
        let keypair = DeviceKeypair::generate().unwrap();
        let mut candidate_publication = CandidatePublicationState::default();
        let mut mdns = RecordingMdnsPublisher::default();
        let initial = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.44"])]));

        assert!(publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            false,
            keypair.public(),
            &mut mdns,
            || Ok(initial.clone()),
        )
        .unwrap()
        .is_some());
        assert_eq!(candidate_publication.last_published, Some(initial));
        assert!(candidate_publication.pending.is_none());
    }

    #[test]
    fn candidate_set_flap_does_not_publish() {
        let keypair = DeviceKeypair::generate().unwrap();
        let first = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.44"])]));
        let changed = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.45"])]));
        let mut candidate_publication = CandidatePublicationState::default();
        let mut mdns = RecordingMdnsPublisher::default();

        assert!(publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            || Ok(first.clone()),
        )
        .unwrap()
        .is_some());
        assert!(publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            || Ok(changed),
        )
        .unwrap()
        .is_none());
        assert!(publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            || Ok(first.clone()),
        )
        .unwrap()
        .is_none());

        assert_eq!(candidate_publication.last_published, Some(first));
        assert!(candidate_publication.pending.is_none());
        assert_eq!(mdns.advertisements.len(), 1);
    }

    #[test]
    fn candidate_set_publishes_after_two_identical_enumerations() {
        let keypair = DeviceKeypair::generate().unwrap();
        let first = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.44"])]));
        let changed = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.45"])]));
        let mut candidate_publication = CandidatePublicationState::default();
        let mut mdns = RecordingMdnsPublisher::default();

        assert!(publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            || Ok(first),
        )
        .unwrap()
        .is_some());
        assert!(publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            || Ok(changed.clone()),
        )
        .unwrap()
        .is_none());
        assert!(publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            || Ok(changed.clone()),
        )
        .unwrap()
        .is_some());

        assert_eq!(candidate_publication.last_published, Some(changed));
        assert!(candidate_publication.pending.is_none());
        assert_eq!(mdns.advertisements.len(), 2);
    }

    #[test]
    fn mdns_advertises_listener_port_by_default() {
        let keypair = DeviceKeypair::generate().unwrap();
        let profile = Profile::parse(
            r#"{"device_key_path":"/tmp/fed.key","listen_addr":"0.0.0.0:7841"}"#,
            keypair.public(),
        )
        .unwrap();
        let table = fake_interface_table("en0", &[("en0", &["192.168.1.44"])]);
        let mut candidate_publication = CandidatePublicationState::default();
        let mut mdns = RecordingMdnsPublisher::default();

        let published = publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            profile.mdns_advertise,
            keypair.public(),
            &mut mdns,
            || {
                candidate_advertisement_from_listen_addr(profile.listen_addr.as_deref(), || {
                    Ok(table)
                })
            },
        )
        .unwrap();

        assert!(
            published.is_some(),
            "the initial candidate set must publish"
        );
        assert_eq!(mdns.advertisements.len(), 1);
        let advertisement = &mdns.advertisements[0];
        assert_eq!(advertisement.port, 7841, "mDNS must use the profile port");
        assert_eq!(
            advertisement.addresses,
            ["192.168.1.44".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn mdns_registration_and_withdrawal_log_transitions() {
        let log_mark = install_test_logger();
        let keypair = DeviceKeypair::generate().unwrap();
        let mut candidate_publication = CandidatePublicationState::default();
        let mut mdns = RecordingMdnsPublisher::default();

        publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            || {
                Ok(set_for_table(fake_interface_table(
                    "en0",
                    &[("en0", &["192.168.1.44"])],
                )))
            },
        )
        .unwrap();
        publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            || Ok(CandidateSet::empty()),
        )
        .unwrap();
        publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            || Ok(CandidateSet::empty()),
        )
        .unwrap();

        let fingerprint = keypair.public().fingerprint();
        let logs = test_log_since(log_mark);
        assert!(logs.iter().any(|line| {
            line.contains("registered local mDNS advertisement")
                && line.contains(&format!("service_name=cortexkit-{fingerprint}"))
                && line.contains("port=7841")
                && line.contains("address_count=1")
        }));
        assert!(logs.iter().any(|line| {
            line.contains("withdrew local mDNS advertisement")
                && line.contains("the listen port is zero")
        }));
    }

    #[test]
    fn mdns_absence_logs_whether_the_port_or_addresses_are_missing() {
        let log_mark = install_test_logger();
        let keypair = DeviceKeypair::generate().unwrap();
        let no_addresses = CandidateSet {
            listen_port: 7841,
            lan_candidates: Vec::new(),
            public_candidates: Vec::new(),
            inventory_lan_addrs: Vec::new(),
        };

        let mut no_port_candidate_publication = CandidatePublicationState::default();
        let mut no_port_mdns = RecordingMdnsPublisher::default();
        publish_changed_local_candidates(
            &mut no_port_candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut no_port_mdns,
            || Ok(CandidateSet::empty()),
        )
        .unwrap();

        let mut no_address_candidate_publication = CandidatePublicationState::default();
        let mut no_address_mdns = RecordingMdnsPublisher::default();
        publish_changed_local_candidates(
            &mut no_address_candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut no_address_mdns,
            || Ok(no_addresses),
        )
        .unwrap();

        let logs = test_log_since(log_mark);
        assert!(logs.iter().any(
            |line| line.contains("did not register local mDNS advertisement")
                && line.contains("the listen port is zero")
        ));
        assert!(logs.iter().any(
            |line| line.contains("did not register local mDNS advertisement")
                && line.contains("there are no usable candidate addresses")
        ));
    }

    #[test]
    fn mdns_opt_out_advertises_nothing() {
        let keypair = DeviceKeypair::generate().unwrap();
        let profile = Profile::parse(
            r#"{"device_key_path":"/tmp/fed.key","listen_addr":"0.0.0.0:7841","mdns_advertise":false}"#,
            keypair.public(),
        )
        .unwrap();
        let table = fake_interface_table("en0", &[("en0", &["192.168.1.44"])]);
        let mut candidate_publication = CandidatePublicationState::default();
        let mut mdns = RecordingMdnsPublisher::default();

        let published = publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            profile.mdns_advertise,
            keypair.public(),
            &mut mdns,
            || {
                candidate_advertisement_from_listen_addr(profile.listen_addr.as_deref(), || {
                    Ok(table)
                })
            },
        )
        .unwrap();

        assert!(
            published.is_some(),
            "cloud publication still receives the set"
        );
        assert!(
            mdns.advertisements.is_empty() && mdns.withdrawals == 0,
            "mDNS opt-out must leave no advertised record"
        );
    }

    #[test]
    fn mdns_txt_fingerprint_uses_transport_key_fingerprint() {
        let keypair = DeviceKeypair::generate().unwrap();
        let mut candidate_publication = CandidatePublicationState::default();
        let mut mdns = RecordingMdnsPublisher::default();
        let table = fake_interface_table("en0", &[("en0", &["192.168.1.44"])]);

        publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            || Ok(set_for_table(table)),
        )
        .unwrap();

        assert_eq!(
            mdns.advertisements[0].txt_fingerprint,
            keypair.public().fingerprint(),
            "the TXT identity must share the transport fingerprint helper"
        );
    }

    #[test]
    fn mdns_address_set_change_updates_once_and_unchanged_set_does_not_re_advertise() {
        let keypair = DeviceKeypair::generate().unwrap();
        let first = fake_interface_table("en0", &[("en0", &["192.168.1.44"])]);
        let second = fake_interface_table("en0", &[("en0", &["192.168.1.45"])]);
        let mut candidate_publication = CandidatePublicationState::default();
        let mut mdns = RecordingMdnsPublisher::default();

        assert!(publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            || Ok(set_for_table(first.clone())),
        )
        .unwrap()
        .is_some());
        assert_eq!(mdns.advertisements.len(), 1);

        assert!(publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            || Ok(set_for_table(first)),
        )
        .unwrap()
        .is_none());
        assert_eq!(
            mdns.advertisements.len(),
            1,
            "an unchanged address set must not re-advertise"
        );

        assert!(publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            || Ok(set_for_table(second.clone())),
        )
        .unwrap()
        .is_none());
        assert_eq!(mdns.advertisements.len(), 1);

        assert!(publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            || Ok(set_for_table(second)),
        )
        .unwrap()
        .is_some());
        assert_eq!(mdns.advertisements.len(), 2);
        assert_eq!(
            mdns.advertisements[1].addresses,
            ["192.168.1.45".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn mdns_record_never_contains_raw_transport_public_key() {
        let keypair = DeviceKeypair::generate().unwrap();
        let raw_pubkey = keypair.public().to_hex();
        let record = MdnsAdvertisement::from_candidates(
            &set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.44"])])),
            keypair.public(),
        )
        .unwrap();

        assert!(
            !format!("{record:?}").contains(&raw_pubkey),
            "the raw transport pubkey must not appear in an mDNS record"
        );
    }

    #[test]
    fn enumeration_failure_keeps_the_last_mdns_candidate_set() {
        let keypair = DeviceKeypair::generate().unwrap();
        let table = fake_interface_table("en0", &[("en0", &["192.168.1.44"])]);
        let mut candidate_publication = CandidatePublicationState::default();
        let mut mdns = RecordingMdnsPublisher::default();

        publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            || Ok(set_for_table(table.clone())),
        )
        .unwrap();
        let failed = publish_changed_local_candidates(
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            || {
                Err(CandidateEnumerationError::Other(
                    "synthetic enumeration failure".to_string(),
                ))
            },
        );

        assert!(failed.is_err());
        assert_eq!(mdns.advertisements.len(), 1);
        assert_eq!(
            candidate_publication.last_published,
            Some(set_for_table(table))
        );
    }

    fn exercise_candidate_refresh(
        error: CandidateEnumerationError,
        failures: usize,
    ) -> (
        PathBuf,
        Arc<Shared>,
        watch::Sender<CandidateSet>,
        watch::Receiver<CandidateSet>,
        CandidatePublicationState,
        RecordingMdnsPublisher,
    ) {
        exercise_candidate_refresh_with_tag("candidate-refresh-bound", error, failures)
    }

    fn exercise_candidate_refresh_with_tag(
        tag: &str,
        error: CandidateEnumerationError,
        failures: usize,
    ) -> (
        PathBuf,
        Arc<Shared>,
        watch::Sender<CandidateSet>,
        watch::Receiver<CandidateSet>,
        CandidatePublicationState,
        RecordingMdnsPublisher,
    ) {
        let (root, shared, _) = test_runtime(tag);
        let keypair = DeviceKeypair::generate().unwrap();
        let published = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.44"])]));
        let mut candidate_publication = CandidatePublicationState {
            last_published: Some(published.clone()),
            pending: None,
        };
        let mut mdns = RecordingMdnsPublisher::default();
        let (updates, receiver) = watch::channel(CandidateSet::empty());
        let mut consecutive_failures = 0;
        for _ in 0..failures {
            refresh_local_candidates_with(
                &shared,
                &mut candidate_publication,
                CandidatePublicationMode::Settle,
                true,
                keypair.public(),
                &mut mdns,
                &updates,
                &mut consecutive_failures,
                || Err(error.clone()),
            );
        }
        (root, shared, updates, receiver, candidate_publication, mdns)
    }

    #[test]
    fn candidate_enumeration_failures_below_bound_keep_last_set() {
        let (root, shared, _updates, receiver, last_published, mdns) = exercise_candidate_refresh(
            CandidateEnumerationError::Other("no route".to_string()),
            CANDIDATE_ENUMERATION_FAILURE_BOUND - 1,
        );
        assert_eq!(
            last_published.last_published.as_ref().unwrap().listen_port,
            7841
        );
        assert_eq!(receiver.borrow().listen_port, 0);
        assert_eq!(mdns.withdrawals, 0);
        let health = shared.health.snapshot();
        assert_eq!(health["rendezvous"].as_str(), Some("disabled"));
        assert_eq!(health["candidate_publication"].as_str(), Some("healthy"));
        shared.shutdown.cancel();
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn candidate_enumeration_failure_bound_sets_health_without_withdrawing_candidates() {
        let (root, shared, _updates, receiver, last_published, mdns) = exercise_candidate_refresh(
            CandidateEnumerationError::Other("interface lookup failed".to_string()),
            CANDIDATE_ENUMERATION_FAILURE_BOUND,
        );
        assert_eq!(
            last_published.last_published.as_ref().unwrap().listen_port,
            7841
        );
        assert_eq!(receiver.borrow().listen_port, 0);
        assert!(
            !receiver.has_changed().unwrap(),
            "enumeration errors must not publish a withdrawal"
        );
        assert_eq!(mdns.withdrawals, 0);
        let health = shared.health.snapshot();
        assert_eq!(health["rendezvous"].as_str(), Some("disabled"));
        assert_eq!(
            health["candidate_publication"].as_str(),
            Some("cannot_enumerate")
        );
        shared.shutdown.cancel();
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn candidate_enumeration_recovery_republishes_and_clears_enumeration_health() {
        let (root, shared, updates, mut receiver, mut last_published, mut mdns) =
            exercise_candidate_refresh(
                CandidateEnumerationError::Other("no route".to_string()),
                CANDIDATE_ENUMERATION_FAILURE_BOUND,
            );
        let keypair = DeviceKeypair::generate().unwrap();
        receiver.borrow_and_update();
        let mut consecutive_failures = CANDIDATE_ENUMERATION_FAILURE_BOUND;
        let recovered = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.45"])]));
        refresh_local_candidates_with(
            &shared,
            &mut last_published,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            &updates,
            &mut consecutive_failures,
            || Ok(recovered.clone()),
        );
        assert!(last_published.pending.is_some());
        assert!(!receiver.has_changed().unwrap());
        refresh_local_candidates_with(
            &shared,
            &mut last_published,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            &updates,
            &mut consecutive_failures,
            || Ok(recovered.clone()),
        );
        assert_eq!(last_published.last_published, Some(recovered));
        assert!(receiver.has_changed().unwrap());
        assert_eq!(mdns.advertisements.len(), 1);
        assert_eq!(
            mdns.advertisements[0].addresses,
            ["192.168.1.45".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(receiver.borrow().listen_port, 7841);
        let health = shared.health.snapshot();
        assert_eq!(health["rendezvous"].as_str(), Some("disabled"));
        assert_eq!(health["candidate_publication"].as_str(), Some("healthy"));
        shared.shutdown.cancel();
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn account_key_mismatch_survives_candidate_enumeration_failure_and_recovery() {
        let error = CandidateEnumerationError::Other("no route".to_string());
        let (root, shared, updates, mut receiver, mut last_published, mut mdns) =
            exercise_candidate_refresh_with_tag(
                "candidate-refresh-account-mismatch",
                error.clone(),
                0,
            );
        shared
            .health
            .set_rendezvous(RendezvousHealth::AccountKeyMismatch);
        let keypair = DeviceKeypair::generate().unwrap();
        let mut consecutive_failures = 0;
        for _ in 0..CANDIDATE_ENUMERATION_FAILURE_BOUND {
            refresh_local_candidates_with(
                &shared,
                &mut last_published,
                CandidatePublicationMode::Settle,
                true,
                keypair.public(),
                &mut mdns,
                &updates,
                &mut consecutive_failures,
                || Err(error.clone()),
            );
        }
        let health = shared.health.snapshot();
        assert_eq!(health["rendezvous"].as_str(), Some("account_key_mismatch"));
        assert_eq!(
            health["candidate_publication"].as_str(),
            Some("cannot_enumerate")
        );

        receiver.borrow_and_update();
        let recovered = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.45"])]));
        refresh_local_candidates_with(
            &shared,
            &mut last_published,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            &updates,
            &mut consecutive_failures,
            || Ok(recovered.clone()),
        );
        refresh_local_candidates_with(
            &shared,
            &mut last_published,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            &updates,
            &mut consecutive_failures,
            || Ok(recovered),
        );
        let health = shared.health.snapshot();
        assert_eq!(health["rendezvous"].as_str(), Some("account_key_mismatch"));
        assert_eq!(health["candidate_publication"].as_str(), Some("healthy"));
        shared.shutdown.cancel();
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn health_snapshot_distinguishes_control_plane_and_candidate_publication() {
        let health = HealthState::default();
        health.set_rendezvous(RendezvousHealth::AccountKeyMismatch);
        health.set_candidate_publication(CandidatePublicationHealth::CannotEnumerate);

        let metrics = health.snapshot();
        assert_eq!(metrics["rendezvous"].as_str(), Some("account_key_mismatch"));
        assert_eq!(
            metrics["candidate_publication"].as_str(),
            Some("cannot_enumerate")
        );
    }

    #[test]
    fn candidate_enumeration_give_up_log_is_distinct_from_failure_warning() {
        let log_mark = install_test_logger();
        let (root, shared, _updates, _receiver, _last_published, _mdns) =
            exercise_candidate_refresh(
                CandidateEnumerationError::Other("no route".to_string()),
                CANDIDATE_ENUMERATION_FAILURE_BOUND,
            );
        let logs = test_log_since(log_mark);
        assert!(logs
            .iter()
            .any(|line| line.contains("could not enumerate local interfaces")));
        assert!(logs
            .iter()
            .any(|line| line.contains("reached the failure bound")));
        shared.shutdown.cancel();
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn non_route_candidate_enumeration_failures_escalate_without_withdrawing() {
        let (root, shared, _updates, receiver, last_published, mdns) = exercise_candidate_refresh(
            CandidateEnumerationError::Other("permission denied".to_string()),
            CANDIDATE_ENUMERATION_FAILURE_BOUND,
        );
        assert!(last_published
            .last_published
            .is_some_and(|set| set.listen_port == 7841));
        assert_eq!(receiver.borrow().listen_port, 0);
        assert_eq!(mdns.withdrawals, 0);
        let health = shared.health.snapshot();
        assert_eq!(health["rendezvous"].as_str(), Some("disabled"));
        assert_eq!(
            health["candidate_publication"].as_str(),
            Some("cannot_enumerate")
        );
        shared.shutdown.cancel();
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn tailnet_ula_is_lan_only_and_carrier_nat_needs_tailnet_interface() {
        let table = fake_interface_table(
            "en0",
            &[
                ("en0", &["192.168.1.44", "2606:4700::1", "100.80.1.2"]),
                ("utun7", &["fd7a:115c:a1e0::1234", "100.64.42.73"]),
                ("wan0", &["100.80.1.3"]),
                ("other-v6", &["fd00::1"]),
            ],
        );
        let set = candidate_advertisement_from_listen_addr(Some("[::]:7841"), || {
            Ok::<_, CandidateEnumerationError>(table)
        })
        .unwrap();

        assert!(is_lan_advertisable("fd7a:115c:a1e0::1234".parse().unwrap()));
        assert!(!is_global_unicast("fd7a:115c:a1e0::1234".parse().unwrap()));
        assert_eq!(
            lan_addresses(&set.lan_candidates),
            [
                "192.168.1.44:7841",
                "100.64.42.73:7841",
                "[fd00::1]:7841",
                "[fd7a:115c:a1e0::1234]:7841",
            ]
        );
        assert!(!lan_addresses(&set.lan_candidates).contains(&"100.80.1.2:7841"));
        assert!(lan_addresses(&set.lan_candidates).contains(&"100.64.42.73:7841"));
        assert!(!lan_addresses(&set.lan_candidates).contains(&"100.80.1.3:7841"));
        // The old default-route gate excluded this ULA incidentally. It is
        // address-level LAN-advertisable and can be a peer's reachable link.
        assert!(lan_addresses(&set.lan_candidates).contains(&"[fd00::1]:7841"));
        assert_eq!(
            public_addresses(&set.public_candidates),
            ["[2606:4700::1]:7841"]
        );
        assert!(!public_addresses(&set.public_candidates).contains(&"[fd7a:115c:a1e0::1234]:7841"));
        assert!(!public_addresses(&set.public_candidates).contains(&"100.64.42.73:7841"));
        assert!(!public_addresses(&set.public_candidates).contains(&"[fd00::1]:7841"));
    }

    #[test]
    fn carrier_nat_range_is_exact() {
        assert!(is_carrier_grade_nat("100.64.0.0".parse().unwrap()));
        assert!(is_carrier_grade_nat("100.127.255.255".parse().unwrap()));
        assert!(!is_carrier_grade_nat("100.63.255.255".parse().unwrap()));
        assert!(!is_carrier_grade_nat("100.128.0.0".parse().unwrap()));
        assert!(!is_carrier_grade_nat("192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn carrier_nat_on_non_tailnet_interface_is_not_published() {
        let table = fake_interface_table(
            "en0",
            &[("en0", &["192.168.1.44"]), ("wan0", &["100.80.1.3"])],
        );
        let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
            Ok::<_, CandidateEnumerationError>(table)
        })
        .unwrap();

        assert_eq!(lan_addresses(&set.lan_candidates), ["192.168.1.44:7841"]);
        assert!(!lan_addresses(&set.lan_candidates).contains(&"100.80.1.3:7841"));
        assert!(!public_addresses(&set.public_candidates).contains(&"100.80.1.3:7841"));
    }

    #[test]
    fn duplicate_interface_addresses_are_published_once() {
        let table = fake_interface_table(
            "en0",
            &[
                ("en0", &["192.168.1.44"]),
                ("utun7", &["fd7a:115c:a1e0::1234", "192.168.1.44"]),
            ],
        );
        let set = candidate_advertisement_from_listen_addr(Some("[::]:7841"), || {
            Ok::<_, CandidateEnumerationError>(table)
        })
        .unwrap();

        assert_eq!(
            lan_addresses(&set.lan_candidates),
            ["192.168.1.44:7841", "[fd7a:115c:a1e0::1234]:7841"]
        );
    }

    #[test]
    fn macos_ipv6_address_flag_parser_reads_authoritative_ifconfig_markers() {
        let parsed = parse_ipv6_address_flags_by_interface(
            "en0: flags=8863<UP,BROADCAST>\n\
\tinet6 2606:4700::591 prefixlen 64 deprecated autoconf secured\n\
\tinet6 2606:4700::140c prefixlen 64 autoconf temporary\n",
        );
        let deprecated = parsed
            .deprecated
            .get("en0")
            .expect("en0 has one deprecated address");
        let temporary = parsed
            .temporary
            .get("en0")
            .expect("en0 has one temporary address");
        assert!(deprecated.contains(&"2606:4700::591".parse().unwrap()));
        assert!(!deprecated.contains(&"2606:4700::140c".parse().unwrap()));
        assert!(temporary.contains(&"2606:4700::140c".parse().unwrap()));
        assert!(!temporary.contains(&"2606:4700::591".parse().unwrap()));
    }

    #[tokio::test]
    async fn enumeration_over_the_cap_sends_only_imported_candidate_limits() {
        let log_mark = install_test_logger();
        let addresses = (1..=MAX_LAN_CANDIDATES + 1)
            .map(|octet| format!("10.0.0.{octet}"))
            .collect::<Vec<_>>();
        let address_refs = addresses.iter().map(String::as_str).collect::<Vec<_>>();
        let table = fake_interface_table("en0", &[("en0", &address_refs)]);
        let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
            Ok::<_, CandidateEnumerationError>(table)
        })
        .unwrap();
        assert_eq!(set.lan_candidates.len(), MAX_LAN_CANDIDATES + 1);

        let mut sink = RecordingSink::default();
        let mut state = SessionState::new();
        let advertised = send_candidate_update(&mut sink, &mut state, &set)
            .await
            .unwrap();
        let Message::Text(text) = sink.sent.pop().expect("candidate update was sent") else {
            panic!("candidate update must be text")
        };
        let ClientMessage::CandidateUpdate(update) = parse_client_message(text.as_bytes()).unwrap()
        else {
            panic!("sent message must be candidate_update")
        };
        assert_eq!(advertised, MAX_LAN_CANDIDATES);
        assert_eq!(update.lan_candidates.len(), MAX_LAN_CANDIDATES);
        assert!(update.public_candidates.len() <= MAX_PUBLIC_CANDIDATES);
        assert!(test_log_since(log_mark).iter().any(|line| {
            line.contains("found 17 lan and 0 public candidates; sent 16 lan and 0 public")
        }));
    }

    #[tokio::test]
    async fn truncation_prefers_non_deprecated_and_default_route_public_addresses() {
        let log_mark = install_test_logger();
        let deprecated = (1..=16)
            .map(|host| format!("2606:4700::{host}"))
            .collect::<Vec<_>>();
        let default_addresses = deprecated
            .iter()
            .map(String::as_str)
            .chain(std::iter::once("2606:4700::100"))
            .collect::<Vec<_>>();
        let mut table = fake_interface_table(
            "en0",
            &[
                ("en0", &default_addresses),
                (
                    "utun7",
                    &[
                        "fd7a:115c:a1e0::1234",
                        "2606:4700::200",
                        "2606:4700::201",
                        "2606:4700::202",
                    ],
                ),
            ],
        );
        table.interfaces[0].deprecated_addresses = deprecated
            .iter()
            .map(|address| address.parse().unwrap())
            .collect();
        let set = candidate_advertisement_from_listen_addr(Some("[::]:7841"), || {
            Ok::<_, CandidateEnumerationError>(table)
        })
        .unwrap();
        assert_eq!(set.public_candidates.len(), 20);

        let mut sink = RecordingSink::default();
        let mut state = SessionState::new();
        send_candidate_update(&mut sink, &mut state, &set)
            .await
            .unwrap();
        let Message::Text(text) = sink.sent.pop().expect("candidate update was sent") else {
            panic!("candidate update must be text")
        };
        let ClientMessage::CandidateUpdate(update) = parse_client_message(text.as_bytes()).unwrap()
        else {
            panic!("sent message must be candidate_update")
        };
        let sent = public_addresses(&update.public_candidates);
        let default_route_address = "[2606:4700::100]:7841";
        assert!(sent.contains(&default_route_address));
        for address in [
            "[2606:4700::200]:7841",
            "[2606:4700::201]:7841",
            "[2606:4700::202]:7841",
        ] {
            assert!(
                sent.contains(&address),
                "non-deprecated address was dropped: {address}"
            );
        }
        let sent_deprecated = sent
            .iter()
            .filter(|sent_address| {
                deprecated
                    .iter()
                    .any(|address| format!("[{address}]:7841") == **sent_address)
            })
            .count();
        assert_eq!(sent_deprecated, MAX_PUBLIC_CANDIDATES - 4);
        assert!(update.public_candidates.len() <= MAX_PUBLIC_CANDIDATES);
        let logs = test_log_since(log_mark);
        assert!(
            logs.iter().any(|line| {
                line.contains(&format!(
                    "found 1 lan and 20 public candidates; sent 1 lan and {} public",
                    MAX_PUBLIC_CANDIDATES
                ))
            }),
            "truncation log missing from {logs:?}"
        );
    }

    /// Wraps `ScriptedControlSocket` so a test can read frames while the
    /// authenticated session still holds the sink. Pings are answered on the
    /// next read so a 6h virtual-time jump cannot trip pong-staleness before
    /// the keepalive arm runs.
    struct ObservingControlSocket {
        inner: ScriptedControlSocket,
        sent: Arc<std::sync::Mutex<Vec<Message>>>,
        pending_pong: bool,
    }

    impl ObservingControlSocket {
        fn auto_ponging() -> (Self, Arc<std::sync::Mutex<Vec<Message>>>) {
            let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
            (
                Self {
                    inner: ScriptedControlSocket::silent(),
                    sent: Arc::clone(&sent),
                    pending_pong: false,
                },
                sent,
            )
        }
    }

    impl Sink<Message> for ObservingControlSocket {
        type Error = Infallible;

        fn poll_ready(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Pin::new(&mut self.inner).poll_ready(cx)
        }

        fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
            if matches!(&item, Message::Ping(_)) {
                self.pending_pong = true;
            }
            self.sent.lock().unwrap().push(item.clone());
            Pin::new(&mut self.inner).start_send(item)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_close(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Pin::new(&mut self.inner).poll_close(cx)
        }
    }

    impl Stream for ObservingControlSocket {
        type Item = Result<Message, Infallible>;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            if self.pending_pong {
                self.pending_pong = false;
                return Poll::Ready(Some(Ok(Message::Pong(Vec::new().into()))));
            }
            Pin::new(&mut self.inner).poll_next(cx)
        }
    }

    fn lan_candidate_set(addr: &str) -> CandidateSet {
        CandidateSet {
            listen_port: 7841,
            lan_candidates: vec![LanCandidate {
                addr: addr.to_string(),
            }],
            public_candidates: Vec::new(),
            inventory_lan_addrs: vec![addr.to_string()],
        }
    }

    #[test]
    fn devices_read_lan_addrs_project_the_current_advertisement() {
        let (tx, rx) = watch::channel(CandidateSet::empty());
        assert!(rx.borrow().lan_addrs().is_empty());
        tx.send_replace(lan_candidate_set("192.168.2.3:7841"));
        assert_eq!(rx.borrow().lan_addrs(), vec!["192.168.2.3:7841"]);
        tx.send_replace(lan_candidate_set("[fd00::123]:7841"));
        assert_eq!(rx.borrow().lan_addrs(), vec!["[fd00::123]:7841"]);
    }

    fn wire_candidate_updates(sent: &[Message]) -> Vec<CandidateUpdate> {
        sent.iter()
            .filter_map(|message| {
                let Message::Text(text) = message else {
                    return None;
                };
                match parse_client_message(text.as_bytes()) {
                    Ok(ClientMessage::CandidateUpdate(update)) => Some(update),
                    _ => None,
                }
            })
            .collect()
    }

    fn snapshot_candidate_updates(sent: &std::sync::Mutex<Vec<Message>>) -> Vec<CandidateUpdate> {
        wire_candidate_updates(&sent.lock().unwrap())
    }

    async fn wait_for_wire_candidate_updates(
        sent: &std::sync::Mutex<Vec<Message>>,
        count: usize,
    ) -> Vec<CandidateUpdate> {
        for _ in 0..10_000 {
            let updates = snapshot_candidate_updates(sent);
            if updates.len() >= count {
                return updates;
            }
            tokio::task::yield_now().await;
        }
        let updates = snapshot_candidate_updates(sent);
        panic!(
            "timed out waiting for {count} candidate_update(s); had {}",
            updates.len()
        );
    }

    async fn settle_wire_candidate_updates(
        sent: &std::sync::Mutex<Vec<Message>>,
    ) -> Vec<CandidateUpdate> {
        let mut last = snapshot_candidate_updates(sent).len();
        let mut stable_rounds = 0;
        for _ in 0..256 {
            tokio::task::yield_now().await;
            let now = snapshot_candidate_updates(sent).len();
            if now == last {
                stable_rounds += 1;
                if stable_rounds == 64 {
                    break;
                }
            } else {
                last = now;
                stable_rounds = 0;
            }
        }
        snapshot_candidate_updates(sent)
    }

    async fn advance_authenticated_session(duration: Duration) {
        tokio::time::advance(duration).await;
    }

    struct CandidateKeepaliveHarness {
        root: PathBuf,
        shared: Arc<Shared>,
        runtime: Arc<RendezvousRuntime>,
        candidate_sender: watch::Sender<CandidateSet>,
        sent: Arc<std::sync::Mutex<Vec<Message>>>,
        session: tokio::task::JoinHandle<Result<(), ControlError>>,
    }

    fn spawn_candidate_keepalive_session(
        tag: &str,
        initial: CandidateSet,
        account_seed: u8,
    ) -> CandidateKeepaliveHarness {
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [account_seed; 32]);
        let (root, shared, runtime) = test_runtime(tag);
        let (candidate_sender, candidate_updates) = watch::channel(initial);
        let (socket, sent) = ObservingControlSocket::auto_ponging();
        let session = tokio::spawn({
            let shared = Arc::clone(&shared);
            let runtime = Arc::clone(&runtime);
            async move {
                let mut socket = socket;
                let mut candidate_updates = candidate_updates;
                let (_relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
                let (credential, claims, config, challenge) =
                    authenticated_session_inputs(&shared, &account_key);
                test_authenticated_control_session(
                    &mut socket,
                    &shared,
                    &runtime,
                    &config,
                    &credential,
                    &claims,
                    challenge,
                    runtime.begin_control_reconnect(),
                    &mut relay_requests,
                    &mut candidate_updates,
                )
                .await
            }
        });
        CandidateKeepaliveHarness {
            root,
            shared,
            runtime,
            candidate_sender,
            sent,
            session,
        }
    }

    async fn finish_candidate_keepalive_session(harness: CandidateKeepaliveHarness) {
        let CandidateKeepaliveHarness {
            root,
            shared,
            runtime,
            session,
            ..
        } = harness;
        if session.is_finished() {
            panic!(
                "keepalive must keep the authenticated session connected: {:?}",
                session.await
            );
        }
        shared.shutdown.cancel();
        session.abort();
        let _ = session.await;
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    fn lan_addrs(update: &CandidateUpdate) -> Vec<&str> {
        lan_addresses(&update.lan_candidates)
    }

    #[tokio::test(start_paused = true)]
    async fn unchanged_candidate_set_keepalive_republishes_after_six_hours() {
        let harness = spawn_candidate_keepalive_session(
            "candidate-keepalive-fires",
            lan_candidate_set("192.168.1.10:7841"),
            40,
        );

        let first = wait_for_wire_candidate_updates(&harness.sent, 1).await;
        assert_eq!(first.len(), 1);
        assert_eq!(lan_addrs(&first[0]), ["192.168.1.10:7841"]);

        advance_authenticated_session(CANDIDATE_KEEPALIVE_INTERVAL).await;
        let _ = wait_for_wire_candidate_updates(&harness.sent, 2).await;
        let after_first = {
            let settled = settle_wire_candidate_updates(&harness.sent).await;
            assert_eq!(
                settled.len(),
                2,
                "keepalive must re-arm itself rather than repeatedly firing"
            );
            settled
        };
        assert_eq!(lan_addrs(&after_first[1]), ["192.168.1.10:7841"]);

        advance_authenticated_session(CANDIDATE_KEEPALIVE_INTERVAL).await;
        let _ = wait_for_wire_candidate_updates(&harness.sent, 3).await;
        let after_second = {
            let settled = settle_wire_candidate_updates(&harness.sent).await;
            assert_eq!(
                settled.len(),
                3,
                "keepalive must fire again 6h after the previous keepalive send"
            );
            settled
        };
        assert_eq!(lan_addrs(&after_second[2]), ["192.168.1.10:7841"]);

        finish_candidate_keepalive_session(harness).await;
    }

    #[tokio::test(start_paused = true)]
    async fn candidate_keepalive_does_not_fire_before_the_interval() {
        let harness = spawn_candidate_keepalive_session(
            "candidate-keepalive-early",
            lan_candidate_set("192.168.1.10:7841"),
            41,
        );

        let first = wait_for_wire_candidate_updates(&harness.sent, 1).await;
        assert_eq!(first.len(), 1);

        advance_authenticated_session(CANDIDATE_KEEPALIVE_INTERVAL - Duration::from_secs(1)).await;
        let settled = settle_wire_candidate_updates(&harness.sent).await;
        assert_eq!(
            settled.len(),
            1,
            "only the connect-time candidate_update may be on the wire before 6h"
        );

        finish_candidate_keepalive_session(harness).await;
    }

    #[tokio::test(start_paused = true)]
    async fn address_change_resets_candidate_keepalive_clock() {
        let harness = spawn_candidate_keepalive_session(
            "candidate-keepalive-reset",
            lan_candidate_set("192.168.1.10:7841"),
            42,
        );

        let first = wait_for_wire_candidate_updates(&harness.sent, 1).await;
        assert_eq!(lan_addrs(&first[0]), ["192.168.1.10:7841"]);

        advance_authenticated_session(Duration::from_secs(3 * 60 * 60)).await;
        harness
            .candidate_sender
            .send(lan_candidate_set("192.168.1.20:7841"))
            .unwrap();
        let after_change = wait_for_wire_candidate_updates(&harness.sent, 2).await;
        assert_eq!(lan_addrs(&after_change[1]), ["192.168.1.20:7841"]);

        // Connect+6h is only 3h after the change; keepalive is anchored to the
        // last send, so this instant must not produce a third update.
        advance_authenticated_session(Duration::from_secs(3 * 60 * 60)).await;
        let at_connect_plus_six = settle_wire_candidate_updates(&harness.sent).await;
        assert_eq!(
            at_connect_plus_six.len(),
            2,
            "keepalive must not fire 6h after connect when a change reset the clock"
        );

        advance_authenticated_session(Duration::from_secs(3 * 60 * 60)).await;
        let _ = wait_for_wire_candidate_updates(&harness.sent, 3).await;
        let after_keepalive = {
            let settled = settle_wire_candidate_updates(&harness.sent).await;
            assert_eq!(settled.len(), 3);
            settled
        };
        assert_eq!(lan_addrs(&after_keepalive[2]), ["192.168.1.20:7841"]);

        finish_candidate_keepalive_session(harness).await;
    }

    #[tokio::test(start_paused = true)]
    async fn empty_candidate_set_keepalive_reasserts_withdrawal() {
        let harness = spawn_candidate_keepalive_session(
            "candidate-keepalive-empty",
            CandidateSet::empty(),
            43,
        );

        let first = wait_for_wire_candidate_updates(&harness.sent, 1).await;
        assert!(first[0].lan_candidates.is_empty());
        assert!(first[0].public_candidates.is_empty());

        advance_authenticated_session(CANDIDATE_KEEPALIVE_INTERVAL).await;
        let _ = wait_for_wire_candidate_updates(&harness.sent, 2).await;
        let after_keepalive = {
            let settled = settle_wire_candidate_updates(&harness.sent).await;
            assert_eq!(settled.len(), 2);
            settled
        };
        assert!(
            after_keepalive[1].lan_candidates.is_empty()
                && after_keepalive[1].public_candidates.is_empty(),
            "keepalive must re-send the empty withdrawal rather than skipping"
        );

        finish_candidate_keepalive_session(harness).await;
    }

    #[test]
    fn system_tools_never_inherit_the_launch_nonce() {
        let command = super::system_tool_command("/sbin/ifconfig");
        assert!(
            command
                .get_envs()
                .any(|(key, value)| key == "SUBC_LAUNCH_NONCE" && value.is_none()),
            "the launch nonce must be removed from a spawned system tool's environment"
        );
        assert!(
            command
                .get_envs()
                .any(|(key, value)| key == "SUBC_LAUNCH_NONCE_FD" && value.is_none()),
            "the launch-nonce descriptor variable must be removed from a spawned system tool's environment"
        );
        assert_eq!(command.get_program(), "/sbin/ifconfig");
    }
}

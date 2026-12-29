//! Leaf bridges (fed-wire §3.9): callosum carries the bytes of a NATS leaf
//! link between this computer and the hub computer inside a paired Noise
//! session, when ck-bus cannot reach the hub's leaf port directly.
//!
//! Both roles live here. The hub computer admits a bridge, connects it to its
//! own leaf port and sends `bridge_ready`. The bridging computer opens the
//! bridge for `callosum.leaf_bridge_open`, then gives ck-bus a loopback port
//! that accepts one connection. Which computer dials follows the ordinary
//! dial rules: either side may dial directly, but only the lower-key
//! computer may open a relay pipe. The bridging computer can ask the hub
//! to dial back with `bridge_request`.
//!
//! A bridge touches no call, ledger, catalog or subscription state, and
//! counts toward none of their limits.

use super::*;
use fed_core::{
    bridge::{
        await_bridge_ready, bridge_refused_header, bridge_request_header,
        hub_await_first_leaf_bytes, hub_pre_ready, mint_bridge_id, pump_bridge, BridgeClosed,
        BridgeEnd, BridgeRole, BridgeSetupError, BRIDGES_PER_PEER_MAX, BRIDGE_ACCEPT_WINDOW,
        BRIDGE_FIRST_BYTES_WAIT, BRIDGE_LEAF_CONNECT, BRIDGE_READY_WAIT, BRIDGE_REQUEST_TTL,
        BYE_BRIDGE_UNAVAILABLE, BYE_BUSY, FEATURE_LEAF_BRIDGE_V1,
    },
    session::{exchange_leaf_bridge_hello, send_bridge_ready_bounded},
    transport::RecordReader,
};
use std::future::Future;
use tokio::time::Instant as TokioInstant;

const BRIDGE_OPEN_BOUND: Duration = Duration::from_secs(44);
const BRIDGE_DIRECT_BOUND: Duration = Duration::from_secs(5);
const BRIDGE_RELAY_BOUND: Duration = Duration::from_secs(10);
// Leave time for the refusal or bridge_ready to arrive before the request expires.
const BRIDGE_REVERSE_SETUP_BOUND: Duration = Duration::from_secs(20);

/// The bridging computer's refusal of `callosum.leaf_bridge_open`. Each code
/// is answered to ck-bus as a typed error; a refused bridge never leaves a
/// listening port behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafBridgeRefusal {
    /// The fingerprint is not this computer's current peer hub.
    NotHub,
    /// The ordinary session with the hub computer did not negotiate
    /// `leaf-bridge-v1`.
    Unsupported,
    /// There is no ordinary session with the hub computer now. ck-bus gets the
    /// code of `Unsupported` with the reason, so that it can tell a person.
    Away(HubAway),
    /// The hub computer refused, every dial failed, or `bridge_ready` never
    /// came.
    Unavailable,
    /// The hub computer already carries the most bridges for this computer.
    Busy,
}

/// Why this computer isn't connected to the hub computer, as far as it can
/// know that itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubAway {
    /// This computer is signed out, so it reaches the hub computer only over a
    /// direct connection.
    SignedOut,
    /// Everything else: the hub computer is off, signed out itself, or out of
    /// reach.
    PeerAway,
}

impl HubAway {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SignedOut => "signed_out",
            Self::PeerAway => "peer_away",
        }
    }
}

impl LeafBridgeRefusal {
    pub fn code(self) -> &'static str {
        match self {
            Self::NotHub => "fed_not_hub",
            Self::Unsupported | Self::Away(_) => "fed_bridge_unsupported",
            Self::Unavailable => BYE_BRIDGE_UNAVAILABLE,
            Self::Busy => BYE_BUSY,
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::NotHub => "the fingerprint is not this computer's current peer hub",
            Self::Unsupported => "the session with the hub computer does not support leaf bridges",
            Self::Away(_) => "this computer is not connected to the hub computer",
            Self::Unavailable => "the hub computer could not open a leaf bridge",
            Self::Busy => "the hub computer already carries the most bridges for this computer",
        }
    }

    /// Map the hub computer's `bye` or `bridge_refused` code.
    fn from_code(code: &str) -> Self {
        if code == BYE_BUSY {
            Self::Busy
        } else {
            Self::Unavailable
        }
    }
}

/// The peer a bridge connects to: its key, and its name for logs.
#[derive(Clone)]
pub(super) struct BridgePeer {
    pub(super) public_key: PublicKey,
    pub(super) name: String,
}

/// A dialed, handshaken connection handed to a waiting
/// `leaf_bridge_open`: the hub computer dialed it on our request.
struct DialedBridge {
    stream: BoxedSessionStream,
    noise: NoiseSession,
}

enum RequestAnswer {
    Dialed(Box<DialedBridge>),
    Refused(String),
}

struct PendingRequest {
    peer: PublicKey,
    expires_at: tokio::time::Instant,
    answer: oneshot::Sender<RequestAnswer>,
}

/// A test stand-in for opening a relay pipe: it returns the dialing side's
/// handshaken connection to `peer`.
#[cfg(test)]
pub(super) type TestRelayDial = Arc<
    dyn Fn(PublicKey) -> std::pin::Pin<Box<dyn Future<Output = Option<RawConnection>> + Send>>
        + Send
        + Sync,
>;

#[derive(Default)]
struct BridgeState {
    /// Bridges this hub computer carries, per peer.
    serving: HashMap<PublicKey, usize>,
    /// Reverse requests still in admission, including timed-out reads.
    reverse_preparing: HashMap<PublicKey, usize>,
    /// This computer's outstanding `bridge_request`s, by `bridge_id`.
    pending: HashMap<String, PendingRequest>,
    /// The ordinary session to each connected peer, used to send
    /// `bridge_request` if its hellos negotiated `leaf-bridge-v1`.
    ordinary: HashMap<PublicKey, OrdinarySession>,
    /// The signals that end the bridges to a peer: all of them when it is
    /// unpaired, removed or withdrawn, and the silent ones when its ordinary
    /// session went stale. An entry lives only while a bridge to the peer
    /// holds it.
    stops: HashMap<PublicKey, StopEntry>,
    /// Tells a replaced stop entry from the one a [`StopHold`] took, so a
    /// bridge ending after `close_peer` never releases a newer entry.
    next_stop_id: u64,
}

/// One peer's stop token and how many bridges hold it.
struct StopEntry {
    token: CancellationToken,
    /// Tells the bridges to this peer that the ordinary session beside them has
    /// ended because the peer fell silent, and how long it could be silent there.
    stale: watch::Sender<Duration>,
    id: u64,
    holders: usize,
}

/// A bridge's hold on its peer's stop token. Dropping the last hold removes
/// the entry, so peers that are gone leave nothing behind.
pub(super) struct StopHold {
    bridges: Arc<LeafBridges>,
    peer: PublicKey,
    id: u64,
}

impl Drop for StopHold {
    fn drop(&mut self) {
        let mut state = self.bridges.lock();
        let Some(entry) = state
            .stops
            .get_mut(&self.peer)
            .filter(|entry| entry.id == self.id)
        else {
            return;
        };
        entry.holders -= 1;
        if entry.holders == 0 {
            state.stops.remove(&self.peer);
        }
    }
}

/// Process-wide leaf bridge bookkeeping, shared by every peer.
struct OrdinarySession {
    handle: SessionHandle,
    carrier: CarrierKind,
    /// Its hellos negotiated `leaf-bridge-v1`.
    bridges: bool,
}

#[derive(Default)]
pub struct LeafBridges {
    state: StdMutex<BridgeState>,
    runtime: std::sync::OnceLock<std::sync::Weak<RendezvousRuntime>>,
    #[cfg(test)]
    test_relay_dial: StdMutex<Option<TestRelayDial>>,
    #[cfg(test)]
    test_before_hub_stop: StdMutex<Option<Arc<tokio::sync::Barrier>>>,
    #[cfg(test)]
    test_before_audit_append: StdMutex<Option<Arc<tokio::sync::Barrier>>>,
    #[cfg(test)]
    test_reverse_admissions: std::sync::atomic::AtomicUsize,
    /// Answers for ck-bus on this computer.
    #[cfg(test)]
    test_ckbus: StdMutex<Option<Arc<dyn crate::subc::LocalManagementCall>>>,
}

/// One of a peer's [`BRIDGES_PER_PEER_MAX`] slots on the hub computer,
/// released when the bridge ends.
pub(super) struct ServingSlot {
    bridges: Arc<LeafBridges>,
    peer: PublicKey,
}

impl Drop for ServingSlot {
    fn drop(&mut self) {
        let mut state = crate::lock_poison::lock(&self.bridges.state);
        if let Some(count) = state.serving.get_mut(&self.peer) {
            *count -= 1;
            if *count == 0 {
                state.serving.remove(&self.peer);
            }
        }
    }
}

const REVERSE_PREPARATIONS_PER_PEER_MAX: usize = 2;

struct ReversePreparation {
    bridges: Arc<LeafBridges>,
    peer: PublicKey,
}

impl Drop for ReversePreparation {
    fn drop(&mut self) {
        let mut state = self.bridges.lock();
        if let Some(count) = state.reverse_preparing.get_mut(&self.peer) {
            *count -= 1;
            if *count == 0 {
                state.reverse_preparing.remove(&self.peer);
            }
        }
    }
}

impl LeafBridges {
    pub(super) fn attach_runtime(&self, runtime: &Arc<RendezvousRuntime>) {
        let _ = self.runtime.set(Arc::downgrade(runtime));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BridgeState> {
        crate::lock_poison::lock(&self.state)
    }

    /// Record the ordinary session to `peer`, or its end.
    pub(super) fn note_ordinary_session(
        &self,
        peer: PublicKey,
        session: Option<(&SessionHandle, &NegotiatedSession, CarrierKind)>,
    ) {
        let mut state = self.lock();
        match session {
            Some((handle, negotiated, carrier)) => {
                state.ordinary.insert(
                    peer,
                    OrdinarySession {
                        handle: handle.clone(),
                        carrier,
                        bridges: negotiated.peer_supports_leaf_bridge(),
                    },
                );
            }
            None => {
                state.ordinary.remove(&peer);
            }
        }
    }

    /// The session over which `peer` can be asked for a bridge. `signed_out`,
    /// about this computer, tells the reason when there is no session.
    fn ordinary_session(
        &self,
        peer: PublicKey,
        signed_out: bool,
    ) -> Result<(SessionHandle, CarrierKind), LeafBridgeRefusal> {
        match self.lock().ordinary.get(&peer) {
            Some(session) if !session.handle.is_closed() => session
                .bridges
                .then(|| (session.handle.clone(), session.carrier))
                .ok_or(LeafBridgeRefusal::Unsupported),
            _ => Err(LeafBridgeRefusal::Away(if signed_out {
                HubAway::SignedOut
            } else {
                HubAway::PeerAway
            })),
        }
    }

    pub(super) fn serving_slot(self: &Arc<Self>, peer: PublicKey) -> Option<ServingSlot> {
        let mut state = self.lock();
        let count = state.serving.entry(peer).or_insert(0);
        if *count >= BRIDGES_PER_PEER_MAX {
            return None;
        }
        *count += 1;
        Some(ServingSlot {
            bridges: Arc::clone(self),
            peer,
        })
    }

    fn reverse_preparation(self: &Arc<Self>, peer: PublicKey) -> Option<Arc<ReversePreparation>> {
        let mut state = self.lock();
        if state.serving.get(&peer).copied().unwrap_or(0) >= BRIDGES_PER_PEER_MAX {
            return None;
        }
        let count = state.reverse_preparing.entry(peer).or_insert(0);
        if *count >= REVERSE_PREPARATIONS_PER_PEER_MAX {
            return None;
        }
        *count += 1;
        Some(Arc::new(ReversePreparation {
            bridges: Arc::clone(self),
            peer,
        }))
    }

    #[cfg(test)]
    pub(super) fn serving_count(&self, peer: PublicKey) -> usize {
        self.lock().serving.get(&peer).copied().unwrap_or(0)
    }

    fn register_request(
        &self,
        peer: PublicKey,
        expires_at: tokio::time::Instant,
    ) -> (String, oneshot::Receiver<RequestAnswer>) {
        let (answer, receiver) = oneshot::channel();
        let mut state = self.lock();
        let now = tokio::time::Instant::now();
        state.pending.retain(|_, pending| pending.expires_at > now);
        let bridge_id = loop {
            let id = mint_bridge_id();
            if !state.pending.contains_key(&id) {
                break id;
            }
        };
        state.pending.insert(
            bridge_id.clone(),
            PendingRequest {
                peer,
                expires_at,
                answer,
            },
        );
        (bridge_id, receiver)
    }

    /// Take the request a requested bridge answers. A request is single use,
    /// belongs to the one peer it was sent to, and expires.
    fn claim_request(
        &self,
        bridge_id: &str,
        peer: PublicKey,
    ) -> Option<oneshot::Sender<RequestAnswer>> {
        let mut state = self.lock();
        let pending = state.pending.get(bridge_id)?;
        if pending.peer != peer {
            return None;
        }
        let pending = state.pending.remove(bridge_id)?;
        (pending.expires_at > tokio::time::Instant::now()).then_some(pending.answer)
    }

    /// The hub computer refused our `bridge_request` before dialing.
    pub(super) fn refuse_request(&self, bridge_id: &str, peer: PublicKey, code: String) {
        if let Some(answer) = self.claim_request(bridge_id, peer) {
            let _ = answer.send(RequestAnswer::Refused(code));
        }
    }

    fn forget_request(&self, bridge_id: &str) {
        self.lock().pending.remove(bridge_id);
    }

    #[cfg(test)]
    pub(super) fn pending_requests(&self) -> usize {
        self.lock().pending.len()
    }

    /// The peer's stop token, the signal that the ordinary session to it went
    /// stale, and a hold that keeps their entry for as long as the bridge that
    /// took it runs.
    pub(super) fn stop_signals(
        self: &Arc<Self>,
        peer: PublicKey,
    ) -> (CancellationToken, watch::Receiver<Duration>, StopHold) {
        let mut state = self.lock();
        state.next_stop_id += 1;
        let fresh = state.next_stop_id;
        let entry = state.stops.entry(peer).or_insert_with(|| StopEntry {
            token: CancellationToken::new(),
            stale: watch::channel(Duration::ZERO).0,
            id: fresh,
            holders: 0,
        });
        entry.holders += 1;
        let hold = StopHold {
            bridges: Arc::clone(self),
            peer,
            id: entry.id,
        };
        (entry.token.clone(), entry.stale.subscribe(), hold)
    }

    /// The ordinary session to `peer` has ended because nothing came from there
    /// for `limit`. Bridges that receive nothing for as long end, too.
    pub(super) fn ordinary_session_stale(&self, peer: PublicKey, limit: Duration) {
        if let Some(entry) = self.lock().stops.get(&peer) {
            entry.stale.send_replace(limit);
        }
    }

    #[cfg(test)]
    pub(super) fn has_stop_entry(&self, peer: PublicKey) -> bool {
        self.lock().stops.contains_key(&peer)
    }

    /// End every bridge to `peer`: it was unpaired, removed or withdrawn.
    pub(super) fn close_peer(&self, peer: PublicKey) {
        let entry = {
            let mut state = self.lock();
            state.ordinary.remove(&peer);
            state.pending.retain(|_, pending| pending.peer != peer);
            state.stops.remove(&peer)
        };
        if let Some(entry) = entry {
            entry.token.cancel();
        }
    }

    #[cfg(test)]
    pub(super) fn set_test_relay_dial(&self, dial: TestRelayDial) {
        *crate::lock_poison::lock(&self.test_relay_dial) = Some(dial);
    }
}

/// Resolves when a bridge to `peer` must end: shutdown, the peer's tombstone
/// or membership loss, its unpairing or withdrawal, or its silence after the
/// ordinary session went stale.
struct BridgeStop {
    ended: std::pin::Pin<Box<dyn Future<Output = ()> + Send>>,
    /// When the bridge last received something. The byte pump notes it.
    heard: Arc<LastHeard>,
}

impl Future for BridgeStop {
    type Output = ();

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        self.ended.as_mut().poll(context)
    }
}

/// Resolves when the ordinary session to the peer has gone stale and this
/// bridge has received nothing for as long. A bridge that isn't silent for that
/// long yet gets the rest of the time; if something arrives, it stays.
async fn silent_beside_stale_session(
    peer: PublicKey,
    heard: Arc<LastHeard>,
    mut stale: watch::Receiver<Duration>,
) {
    let mut limit: Option<Duration> = None;
    loop {
        let left = limit.map(|limit| limit.saturating_sub(heard.age()));
        if left == Some(Duration::ZERO) {
            tracing::info!(target: "runtime", peer_id = %peer.fingerprint(),
                "a leaf bridge has received nothing since the connection beside it went silent; ending it");
            return;
        }
        tokio::select! {
            changed = stale.changed() => {
                if changed.is_err() {
                    // The entry is gone, and its stop token has ended the bridge.
                    return std::future::pending().await;
                }
                limit = Some(*stale.borrow_and_update());
            }
            // The two clocks round differently.
            () = sleep(left.unwrap_or_default() + Duration::from_millis(10)), if left.is_some() => {
                limit = limit.filter(|limit| heard.age() >= *limit);
            }
        }
    }
}

fn bridge_stop(shared: &Shared, admission: &PeerAdmission, peer: PublicKey) -> BridgeStop {
    let shutdown = shared.shutdown.clone();
    let tombstone = admission.tombstone_token();
    let membership = admission.membership_token();
    let (unpaired, stale, hold) = shared.leaf_bridges.stop_signals(peer);
    let heard = Arc::new(LastHeard::new(super::wake::sleep_clock()));
    let silent = silent_beside_stale_session(peer, Arc::clone(&heard), stale);
    let ended = Box::pin(async move {
        // Owned by the future, so the peer's entry goes when the bridge ends.
        let _hold = hold;
        tokio::select! {
            () = shutdown.cancelled() => {}
            () = tombstone.cancelled() => {}
            () = membership.cancelled() => {}
            () = unpaired.cancelled() => {}
            () = silent => {}
        }
    });
    BridgeStop { ended, heard }
}

/// The hello a bridge's dialer sends. A bridge carries no calls, so it
/// announces the smallest legal limits and only the bridge feature.
fn bridge_hello_params(shared: &Shared) -> HelloParams {
    HelloParams {
        max_body_bytes: fed_core::profile::MIN_MAX_BODY_BYTES,
        max_in_flight: fed_core::profile::MIN_MAX_IN_FLIGHT,
        max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
        keepalive_interval_ms: fed_core::profile::MAX_KEEPALIVE_MS,
        incarnation: shared.store.effect_incarnation().to_string(),
        ledger_epoch: shared.store.ledger_epoch().to_string(),
        device_name: session_preparation::hostname(),
        features: vec![FEATURE_LEAF_BRIDGE_V1.to_string()],
        connection_attempt_id: None,
        quantum_safe_link: shared
            .link_limits()
            .is_none_or(|limits| limits.quantum_safe_link),
        app_version: None,
    }
}

/// How long a bridge admission waits for the stored hub row before refusing.
const HUB_ROW_READ_BOUND: Duration = Duration::from_secs(5);

/// The effective hub role, read on the blocking pool so a slow store never
/// holds an async worker. A read that fails, or takes longer than
/// [`HUB_ROW_READ_BOUND`], counts as no hub, which refuses the bridge.
async fn stored_hub(
    shared: &Shared,
    preparation: Option<Arc<ReversePreparation>>,
) -> Option<crate::store::EffectiveHubRole> {
    let store = Arc::clone(&shared.store);
    let own = shared.keypair.public().fingerprint();
    let read = run_blocking("leaf bridge hub row", move || {
        // Timing out the await does not cancel queued or running store work.
        let _preparation = preparation;
        store.hub_effective_role(&own)
    });
    match tokio::time::timeout(HUB_ROW_READ_BOUND, read).await {
        Ok(Ok(Ok(hub))) => Some(hub),
        _ => None,
    }
}

fn paired_bridge_peer(admission: &PeerAdmission) -> bool {
    admission
        .roster_entry()
        .is_some_and(|entry| entry.device_class == Some(DeviceClass::Computer))
        && admission.new_session_allowed()
        && admission.effective_verified()
}

/// Whether this computer may carry a bridge for `peer` as the hub computer,
/// and its leaf port if so: the peer is a verified, currently paired computer
/// admitted for sessions, this computer (`own`) is the shared hub, and it
/// knows its leaf port. A detached hub is for this computer alone.
fn hub_admission(
    admission: &PeerAdmission,
    own: &str,
    role: Option<&crate::store::EffectiveHubRole>,
) -> Result<u16, &'static str> {
    if !paired_bridge_peer(admission) {
        return Err(BYE_BRIDGE_UNAVAILABLE);
    }
    role.filter(|role| {
        matches!(&role.choice, crate::store::EffectiveHubChoice::Shared(_))
            && role.fingerprint() == Some(own)
    })
    .and_then(|role| role.pin())
    .map(|pin| pin.leaf_port)
    .ok_or(BYE_BRIDGE_UNAVAILABLE)
}

/// Whether `peer` is the hub this computer uses.
fn peer_is_hub(role: Option<&crate::store::EffectiveHubRole>, peer: PublicKey) -> bool {
    role.and_then(|role| role.fingerprint()) == Some(peer.fingerprint().as_str())
}

/// A bridge's session has no line of its own about its hellos, unlike an
/// ordinary one, so note here what they settled.
fn log_bridge_hello(peer: PublicKey, negotiated: &NegotiatedSession) {
    tracing::info!(target: "runtime", peer_id = %peer.fingerprint(),
        is_quantum_safe = negotiated.quantum_safe,
        "the hellos of a leaf bridge with a peer are done");
}

/// Admit a bridge hello that arrived on an accepted or redeemed connection,
/// after the hellos. With a `bridge_id`, the hub computer dialed on our
/// request; without one, the peer asks this computer, as the hub, to carry
/// its leaf link.
pub(super) async fn prepare(
    context: &SessionPreparation,
    raw: RawConnection,
    negotiated: NegotiatedSession,
    ours: &HelloParams,
) {
    let RawConnection {
        mut stream,
        mut noise,
        ..
    } = raw;
    let shared = Arc::clone(&context.shared);
    let peer = context.peer.public_key;
    log_bridge_hello(peer, &negotiated);
    let offered = ours
        .features
        .iter()
        .any(|feature| feature == FEATURE_LEAF_BRIDGE_V1);
    let hub = if offered {
        stored_hub(&shared, None).await
    } else {
        None
    };
    if let Some(bridge_id) = negotiated.peer_bridge_id {
        let answer =
            (offered && context.admission.new_session_allowed() && peer_is_hub(hub.as_ref(), peer))
                .then(|| shared.leaf_bridges.claim_request(&bridge_id, peer))
                .flatten();
        let refused = match answer {
            Some(answer) => answer
                .send(RequestAnswer::Dialed(Box::new(DialedBridge {
                    stream,
                    noise,
                })))
                .err()
                .and_then(|unsent| match unsent {
                    RequestAnswer::Dialed(dialed) => Some(*dialed),
                    RequestAnswer::Refused(_) => None,
                }),
            None => Some(DialedBridge { stream, noise }),
        };
        if let Some(mut dialed) = refused {
            let _ = send_bye_bounded(
                &mut dialed.stream,
                &mut dialed.noise,
                BYE_BRIDGE_UNAVAILABLE,
                "no matching bridge request",
            )
            .await;
        }
        return;
    }
    let own = shared.keypair.public().fingerprint();
    let admitted = if offered {
        hub_admission(&context.admission, &own, hub.as_ref()).and_then(|port| {
            shared
                .leaf_bridges
                .serving_slot(peer)
                .map(|slot| (port, slot))
                .ok_or(BYE_BUSY)
        })
    } else {
        Err(BYE_BRIDGE_UNAVAILABLE)
    };
    match admitted {
        Ok((port, slot)) => {
            let admission = Arc::clone(&context.admission);
            tokio::spawn(serve_hub_bridge(
                shared,
                admission,
                peer,
                stream,
                noise,
                port,
                slot,
                mint_bridge_id(),
                None,
            ));
        }
        Err(code) => {
            let _ = send_bye_bounded(&mut stream, &mut noise, code, code).await;
        }
    }
}

/// How long a bridge waits for ck-bus to name the port that its hub has now.
const HUB_PORT_READ: Duration = Duration::from_secs(2);

/// The leaf port of this computer's hub now, or `None` if ck-bus says that it
/// has no hub. ck-bus moves its hub to another port when a different program,
/// such as the hub of somebody else on this computer, holds the old one, and it
/// doesn't announce that. A connection to the old port could even succeed there.
/// Without an answer it is `known`, the port that ck-bus named last.
async fn current_leaf_port(shared: &Arc<Shared>, known: u16) -> Option<u16> {
    #[cfg(not(test))]
    let ckbus: Option<Arc<dyn crate::subc::LocalManagementCall>> = None;
    #[cfg(test)]
    let ckbus = crate::lock_poison::lock(&shared.leaf_bridges.test_ckbus).clone();
    let Ok(Ok((request, pin))) = tokio::time::timeout(HUB_PORT_READ, async {
        let request = super::hub::HubPinRead::capture(shared).await?;
        let pin = request.read(shared, ckbus.as_deref()).await?;
        Ok::<_, String>((request, pin))
    })
    .await
    else {
        return Some(known);
    };
    let port = pin.as_ref().map(|pin| pin.leaf_port);
    if port != Some(known) {
        tracing::info!(target: "runtime", "ck-bus named another port for its hub, or no hub any more");
    }
    // In a task of its own, so that a bridge that ends meanwhile can't cut it
    // off between the store and the other computers. Also with the same port:
    // the hub's key can be a new one, and then the other computers' leaves
    // refuse it until they hear of it.
    let shared = Arc::clone(shared);
    tokio::spawn(async move {
        if let Err(error) = request.publish(&shared, pin).await {
            tracing::warn!(target: "runtime", %error, "could not store the port and key of this computer's hub");
        }
    });
    port
}

/// The hub computer's side after admission: send `bridge_ready`, wait for the
/// leaf's first bytes, and only then connect to the leaf port and carry bytes.
///
/// The hub's NATS leaf listener expects the leaf's TLS ClientHello within a
/// short handshake timeout (2 s) of the TCP connect. The bridging computer's
/// leaf can dial its loopback port several seconds after `bridge_ready`
/// (ck-bus tries direct addresses first), so connecting at `bridge_ready`
/// let the hub time the handshake out before the leaf existed. Connecting on
/// the first bytes starts that timer when the ClientHello is in hand.
#[allow(clippy::too_many_arguments)] // The bridge's transport, identity and slot.
async fn serve_hub_bridge(
    shared: Arc<Shared>,
    admission: Arc<PeerAdmission>,
    peer: PublicKey,
    mut stream: BoxedSessionStream,
    mut noise: NoiseSession,
    leaf_port: u16,
    slot: ServingSlot,
    bridge_id: String,
    stop: Option<BridgeStop>,
) {
    let mut reader = RecordReader::new();
    // Frames that arrived with the hellos are still checked: the bridging
    // computer may only have sent a `bye` before `bridge_ready`.
    match hub_pre_ready(&mut stream, &mut noise, &mut reader, std::future::ready(())).await {
        Ok(()) => {}
        Err(BridgeSetupError::Violation(what)) => {
            let _ =
                send_bye_bounded(&mut stream, &mut noise, "fed_protocol_violation", &what).await;
            return;
        }
        Err(_) => return,
    }
    if send_bridge_ready_bounded(&mut stream, &mut noise)
        .await
        .is_err()
    {
        return;
    }
    #[cfg(test)]
    {
        let barrier = crate::lock_poison::lock(&shared.leaf_bridges.test_before_hub_stop).clone();
        if let Some(barrier) = barrier {
            barrier.wait().await;
        }
    }
    let stop = stop.unwrap_or_else(|| bridge_stop(&shared, &admission, peer));
    // Unpairing may have closed the old stop token before we registered.
    // Check the roster now; later unpairing will cancel the registered token.
    if !paired_bridge_peer(&admission) {
        return;
    }
    let heard = Arc::clone(&stop.heard);
    tokio::pin!(stop);
    let (first, leaf_port) = tokio::select! {
        biased;
        () = &mut stop => (false, None),
        (first, port) = async {
            tokio::join!(
                tokio::time::timeout(
                    BRIDGE_FIRST_BYTES_WAIT,
                    hub_await_first_leaf_bytes(&mut stream, &mut noise, &mut reader),
                ),
                current_leaf_port(&shared, leaf_port),
            )
        } => (matches!(first, Ok(Ok(()))), port),
    };
    if !first {
        tracing::info!(target: "runtime", peer_id = %peer.fingerprint(),
            "leaf bridge ended before the leaf sent anything");
        return;
    };
    let connected = tokio::select! {
        biased;
        () = &mut stop => return,
        connected = tokio::time::timeout(
            BRIDGE_LEAF_CONNECT,
            async {
                let port = leaf_port.ok_or(std::io::ErrorKind::NotConnected)?;
                TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await
            },
        ) => connected,
    };
    let leaf = match connected {
        Ok(Ok(leaf)) => {
            let _ = leaf.set_nodelay(true);
            Some(leaf)
        }
        _ => {
            tracing::info!(target: "runtime", peer_id = %peer.fingerprint(),
                "leaf bridge closed: the leaf port did not accept a connection");
            None
        }
    };
    run_bridge(
        &shared,
        peer,
        BridgeRole::Hub,
        &bridge_id,
        stream,
        noise,
        reader,
        leaf,
        Some(slot),
        stop,
        heard,
    )
    .await;
}

/// Record the bridge as opened, carry bytes until it ends, then record it as
/// closed with its byte counts. `leaf` is `None` when the bridging computer's
/// local listener got no connection in time, or the hub computer's leaf port
/// refused its connection.
#[allow(clippy::too_many_arguments)] // The bridge's identity, transport and leaf.
async fn run_bridge(
    shared: &Arc<Shared>,
    peer: PublicKey,
    role: BridgeRole,
    bridge_id: &str,
    stream: BoxedSessionStream,
    noise: NoiseSession,
    reader: RecordReader,
    leaf: Option<TcpStream>,
    slot: Option<ServingSlot>,
    stop: impl Future<Output = ()>,
    heard: Arc<LastHeard>,
) -> BridgeClosed {
    let opened_at = tokio::time::Instant::now();
    let opened = append_bridge_audit(shared, bridge_audit(peer, role, bridge_id, None));
    let pump = async move {
        let closed = match leaf {
            Some(leaf) => pump_bridge(stream, noise, reader, leaf, stop, heard).await,
            None => {
                drop(stream);
                BridgeClosed {
                    traffic: Default::default(),
                    end: BridgeEnd::LeafClosed,
                }
            }
        };
        drop(slot);
        let duration_ms = u64::try_from(opened_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        (closed, duration_ms)
    };
    // The hub's TLS handshake timer is already running. A slow audit writer
    // must not delay the first bytes or keep a slot after the sockets close.
    let ((), (closed, duration_ms)) = tokio::join!(opened, pump);
    tracing::info!(target: "runtime", peer_id = %peer.fingerprint(), outcome = closed.end.label(),
        to_leaf_bytes = closed.traffic.to_leaf, from_leaf_bytes = closed.traffic.from_leaf,
        "leaf bridge closed");
    append_bridge_audit(
        shared,
        bridge_audit(peer, role, bridge_id, Some((&closed, duration_ms))),
    )
    .await;
    closed
}

/// The audit rows of one bridge: `bridge_opened` when bytes start to flow,
/// and `bridge_closed` with the end and the bytes carried each way.
fn bridge_audit(
    peer: PublicKey,
    role: BridgeRole,
    bridge_id: &str,
    closed: Option<(&BridgeClosed, u64)>,
) -> crate::store::AuditEvent {
    let role = match role {
        BridgeRole::Bridging => "bridging",
        BridgeRole::Hub => "hub",
    };
    crate::store::AuditEvent {
        ts_unix_ms: unix_now_ms(),
        peer_fingerprint: peer.fingerprint(),
        incarnation: bridge_id.to_string(),
        seq: 0,
        module: "callosum".to_string(),
        tool: "leaf_bridge".to_string(),
        decision: if closed.is_some() {
            "bridge_closed"
        } else {
            "bridge_opened"
        }
        .to_string(),
        outcome: closed.map(|(closed, _)| closed.end.label().to_string()),
        duration_ms: closed.map(|(_, duration_ms)| duration_ms),
        detail: Some(
            match closed {
                Some((closed, _)) => serde_json::json!({
                    "role": role,
                    "to_leaf": closed.traffic.to_leaf,
                    "from_leaf": closed.traffic.from_leaf,
                }),
                None => serde_json::json!({"role": role}),
            }
            .to_string(),
        ),
    }
}

/// Bound the wait for each audit write independently of the bridge lifetime.
async fn append_bridge_audit(shared: &Arc<Shared>, event: crate::store::AuditEvent) {
    #[cfg(test)]
    {
        let barrier =
            crate::lock_poison::lock(&shared.leaf_bridges.test_before_audit_append).take();
        if let Some(barrier) = barrier {
            barrier.wait().await;
            barrier.wait().await;
        }
    }
    let store = Arc::clone(&shared.store);
    let _ = tokio::time::timeout(
        Duration::from_secs(10),
        run_blocking("leaf bridge audit", move || store.append_audit(&event)),
    )
    .await;
}

/// Admit and dial a requested bridge in its own task, keeping store reads
/// and connection setup off the ordinary session's frame loop.
pub(super) async fn on_request(
    shared: Arc<Shared>,
    admission: Arc<PeerAdmission>,
    peer: BridgePeer,
    bridge_id: String,
    session: SessionHandle,
) {
    let Some(preparation) = shared.leaf_bridges.reverse_preparation(peer.public_key) else {
        // Use the ordinary session's bounded queue instead of spawning a
        // waiter for every request that arrived while at capacity.
        send_refused(&session, &bridge_id, BYE_BUSY).await;
        return;
    };
    #[cfg(test)]
    shared
        .leaf_bridges
        .test_reverse_admissions
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let deadline = TokioInstant::now() + BRIDGE_REVERSE_SETUP_BOUND;
    tokio::spawn(async move {
        let own = shared.keypair.public();
        let runtime = shared
            .leaf_bridges
            .runtime
            .get()
            .and_then(std::sync::Weak::upgrade);
        let direct = if let Some(runtime) = &runtime {
            let candidates = bridge_direct_candidates(
                RendezvousRuntime::clone(runtime),
                peer.public_key,
                Some(Arc::clone(&preparation)),
            );
            tokio::time::timeout_at(deadline, candidates)
                .await
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let relay = lower_pubkey_initiates(own, peer.public_key) && relay_dial_possible(&shared);
        if (direct.is_empty() && !relay) || TokioInstant::now() >= deadline {
            send_refused(&session, &bridge_id, BYE_BRIDGE_UNAVAILABLE).await;
            return;
        }
        let hub = tokio::time::timeout_at(
            deadline,
            stored_hub(&shared, Some(Arc::clone(&preparation))),
        )
        .await
        .ok()
        .flatten();
        let admitted =
            hub_admission(&admission, &own.fingerprint(), hub.as_ref()).and_then(|port| {
                shared
                    .leaf_bridges
                    .serving_slot(peer.public_key)
                    .map(|slot| (port, slot))
                    .ok_or(BYE_BUSY)
            });
        let (port, slot) = match admitted {
            Ok(admitted) => admitted,
            Err(code) => {
                send_refused(&session, &bridge_id, code).await;
                return;
            }
        };
        drop(preparation);
        let mut stop = bridge_stop(&shared, &admission, peer.public_key);
        // A withdrawal before stop registration may already have cancelled
        // the old token, so check the live admission again before dialing.
        if !paired_bridge_peer(&admission)
            || runtime
                .as_ref()
                .is_some_and(|runtime| !runtime.bridge_peer_listed(peer.public_key, &admission))
        {
            drop(slot);
            send_refused(&session, &bridge_id, BYE_BRIDGE_UNAVAILABLE).await;
            return;
        }
        let dial = async {
            let raw = dial_bridge_candidates(&shared, &admission, &peer, direct, relay).await?;
            bridge_dialer_hello(&shared, &peer, raw, Some(&bridge_id)).await
        };
        let dialed = tokio::select! {
            biased;
            () = &mut stop => None,
            result = tokio::time::timeout_at(deadline, dial) => result.ok().flatten(),
        };
        let Some(DialedBridge { stream, noise }) = dialed else {
            // Return serving capacity before waiting for a congested session.
            drop(slot);
            send_refused(&session, &bridge_id, BYE_BRIDGE_UNAVAILABLE).await;
            return;
        };
        serve_hub_bridge(
            shared,
            admission,
            peer.public_key,
            stream,
            noise,
            port,
            slot,
            bridge_id,
            Some(stop),
        )
        .await;
    });
}

async fn send_refused(session: &SessionHandle, bridge_id: &str, code: &str) {
    let Ok(header_json) = bridge_refused_header(bridge_id, code) else {
        return;
    };
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        session.send(OutboundFrame {
            header_json,
            body: Vec::new(),
        }),
    )
    .await;
}

fn relay_dial_possible(shared: &Shared) -> bool {
    #[cfg(test)]
    if crate::lock_poison::lock(&shared.leaf_bridges.test_relay_dial).is_some() {
        return true;
    }
    shared.relay_control.is_some() && shared.health.signed_in()
}

async fn bridge_direct_candidates(
    runtime: RendezvousRuntime,
    key: PublicKey,
    preparation: Option<Arc<ReversePreparation>>,
) -> Vec<DirectCandidate> {
    run_blocking("leaf bridge candidates", move || {
        // A cancelled or timed-out await must not free a blocking-read slot.
        let _preparation = preparation;
        runtime.peer_direct_candidates(key)
    })
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or_default()
    .into_iter()
    .filter(|candidate| candidate.addr.is_some())
    .collect()
}

/// `relay`: whether this computer may open a relay pipe, by key order and
/// [`relay_dial_possible`]. Direct candidates get a head start before it.
async fn dial_bridge_candidates(
    shared: &Shared,
    admission: &Arc<PeerAdmission>,
    peer: &BridgePeer,
    mut candidates: Vec<DirectCandidate>,
    relay: bool,
) -> Option<RawConnection> {
    #[cfg(test)]
    if relay && candidates.is_empty() {
        let dial = crate::lock_poison::lock(&shared.leaf_bridges.test_relay_dial).clone();
        if let Some(dial) = dial {
            return dial(peer.public_key).await;
        }
    }
    let control = relay.then(|| shared.relay_control.clone()).flatten();
    if control.is_some() {
        candidates.push(DirectCandidate {
            source: CandidateSource::PersistedDiscovery,
            kind: DirectCandidateKind::Rendezvous(CandidateKind::Relay),
            provenance: None,
            addr: None,
        });
    }
    ConnectionManager::dial_candidates_with(
        Arc::clone(&shared.keypair),
        Arc::clone(&shared.store),
        peer.public_key,
        peer.name.clone(),
        &candidates,
        (control, shared.shutdown.clone()),
        Arc::clone(admission),
    )
    .await
}

async fn bridge_dialer_hello(
    shared: &Shared,
    peer: &BridgePeer,
    mut raw: RawConnection,
    bridge_id: Option<&str>,
) -> Option<DialedBridge> {
    if !raw.noise.is_initiator() {
        return None;
    }
    match exchange_leaf_bridge_hello(
        &mut raw.stream,
        &mut raw.noise,
        &bridge_hello_params(shared),
        bridge_id,
    )
    .await
    {
        Ok(negotiated) => log_bridge_hello(peer.public_key, &negotiated),
        Err(error) => {
            let _ = send_hello_refusal_bye(&mut raw.stream, &mut raw.noise, &error).await;
            return None;
        }
    }
    Some(DialedBridge {
        stream: raw.stream,
        noise: raw.noise,
    })
}

impl RendezvousRuntime {
    /// `callosum.leaf_bridge_open`: open a bridge to the current peer hub and
    /// answer the loopback port ck-bus dials, only once the hub computer has
    /// sent `bridge_ready`. The port accepts one connection within
    /// [`BRIDGE_ACCEPT_WINDOW`] and then closes.
    pub async fn leaf_bridge_open(&self, fingerprint: &str) -> Result<u16, LeafBridgeRefusal> {
        let deadline = TokioInstant::now() + BRIDGE_OPEN_BOUND;
        let runtime = self.clone();
        let target = fingerprint.to_string();
        let resolved = tokio::time::timeout_at(
            deadline,
            run_blocking("leaf bridge target", move || {
                runtime.leaf_bridge_target(&target)
            }),
        )
        .await
        .map_err(|_| LeafBridgeRefusal::Unavailable)?
        .map_err(|_| LeafBridgeRefusal::Unavailable)??;
        let (peer, admission) = resolved;
        let shared = Arc::clone(&self.shared);
        let (session, carrier) = shared
            .leaf_bridges
            .ordinary_session(peer.public_key, shared.health.signed_out())?;

        let (stream, noise, reader) = self
            .dial_bridge(&peer, &admission, (&session, carrier), deadline)
            .await?;
        let stop = bridge_stop(&shared, &admission, peer.public_key);
        // Unpairing, revoking or withdrawing the hub while the dial ran found
        // no stop token to cancel, because none was registered yet. Each of
        // those publishes the change to the admission or the peer table before
        // it closes the peer's bridges, so a check made after registration
        // sees any change the registered token would miss.
        if !paired_bridge_peer(&admission) || !self.bridge_peer_listed(peer.public_key, &admission)
        {
            // Dropping the transport ends the hub computer's side too, and
            // dropping `stop` releases its hold on the peer's stop entry.
            return Err(LeafBridgeRefusal::Unavailable);
        }
        let listener = tokio::time::timeout_at(
            deadline,
            TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)),
        )
        .await
        .map_err(|_| LeafBridgeRefusal::Unavailable)?
        .map_err(|_| LeafBridgeRefusal::Unavailable)?;
        let port = listener
            .local_addr()
            .map_err(|_| LeafBridgeRefusal::Unavailable)?
            .port();
        let bridge_id = mint_bridge_id();
        tokio::spawn(async move {
            let heard = Arc::clone(&stop.heard);
            tokio::pin!(stop);
            let accepted = tokio::select! {
                accepted = tokio::time::timeout(BRIDGE_ACCEPT_WINDOW, listener.accept()) => {
                    accepted.ok().and_then(Result::ok)
                }
                () = &mut stop => None,
            };
            // One connection only: no other local program may reuse the port.
            drop(listener);
            let leaf = accepted.map(|(leaf, _)| {
                let _ = leaf.set_nodelay(true);
                leaf
            });
            run_bridge(
                &shared,
                peer.public_key,
                BridgeRole::Bridging,
                &bridge_id,
                stream,
                noise,
                reader,
                leaf,
                None,
                stop,
                heard,
            )
            .await;
        });
        Ok(port)
    }

    /// Whether `peer` is still in the peer table under `admission` and not
    /// being withdrawn.
    fn bridge_peer_listed(&self, peer: PublicKey, admission: &Arc<PeerAdmission>) -> bool {
        self.peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&peer)
            .is_some_and(|entry| Arc::ptr_eq(&entry.admission, admission) && !entry.withdrawing)
    }

    /// The paired computer `fingerprint` names when it is this computer's
    /// current peer hub, with its admission.
    fn leaf_bridge_target(
        &self,
        fingerprint: &str,
    ) -> Result<(BridgePeer, Arc<PeerAdmission>), LeafBridgeRefusal> {
        let hub = self
            .hub_read()
            .map_err(|_| LeafBridgeRefusal::Unavailable)?;
        if hub["hub"]["source"] != "peer" || hub["hub"]["fingerprint"] != fingerprint {
            return Err(LeafBridgeRefusal::NotHub);
        }
        let peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        let (key, entry) = peers
            .iter()
            .find(|(key, entry)| key.fingerprint() == fingerprint && !entry.withdrawing)
            .ok_or(LeafBridgeRefusal::Unavailable)?;
        let name = self
            .paired_name(*key)
            .unwrap_or_else(|| fingerprint.to_string());
        Ok((
            BridgePeer {
                public_key: *key,
                name,
            },
            Arc::clone(&entry.admission),
        ))
    }

    /// Reach the hub computer and wait for `bridge_ready`. If direct dialing
    /// fails, a direct ordinary session favors asking the hub to dial back;
    /// a relayed session favors opening a pipe ourselves when permitted.
    async fn dial_bridge(
        &self,
        peer: &BridgePeer,
        admission: &Arc<PeerAdmission>,
        (session, carrier): (&SessionHandle, CarrierKind),
        deadline: TokioInstant,
    ) -> Result<(BoxedSessionStream, NoiseSession, RecordReader), LeafBridgeRefusal> {
        let shared = &self.shared;
        let direct = async {
            let candidates = bridge_direct_candidates(self.clone(), peer.public_key, None).await;
            dial_bridge_candidates(shared, admission, peer, candidates, false).await
        };
        let raw = tokio::time::timeout_at(
            deadline.min(TokioInstant::now() + BRIDGE_DIRECT_BOUND),
            direct,
        )
        .await
        .ok()
        .flatten();
        let DialedBridge {
            mut stream,
            mut noise,
        } = if let Some(raw) = raw {
            tokio::time::timeout_at(deadline, bridge_dialer_hello(shared, peer, raw, None))
                .await
                .ok()
                .flatten()
                .ok_or(LeafBridgeRefusal::Unavailable)?
        } else {
            self.dial_bridge_fallback(peer, admission, (session, carrier), deadline)
                .await?
        };
        let mut reader = RecordReader::new();
        let ready = await_bridge_ready(
            &mut stream,
            &mut noise,
            &mut reader,
            deadline.min(TokioInstant::now() + BRIDGE_READY_WAIT),
        )
        .await;
        match ready {
            Ok(()) => Ok((stream, noise, reader)),
            Err(BridgeSetupError::Bye(code)) => Err(LeafBridgeRefusal::from_code(&code)),
            Err(BridgeSetupError::Violation(what)) => {
                let _ = tokio::time::timeout_at(
                    deadline,
                    send_bye_bounded(&mut stream, &mut noise, "fed_protocol_violation", &what),
                )
                .await;
                Err(LeafBridgeRefusal::Unavailable)
            }
            Err(_) => Err(LeafBridgeRefusal::Unavailable),
        }
    }

    async fn dial_bridge_fallback(
        &self,
        peer: &BridgePeer,
        admission: &Arc<PeerAdmission>,
        (session, carrier): (&SessionHandle, CarrierKind),
        deadline: TokioInstant,
    ) -> Result<DialedBridge, LeafBridgeRefusal> {
        let shared = &self.shared;
        let relay = async {
            if !lower_pubkey_initiates(shared.keypair.public(), peer.public_key)
                || !relay_dial_possible(shared)
            {
                return None;
            }
            let dial = dial_bridge_candidates(shared, admission, peer, Vec::new(), true);
            tokio::time::timeout_at(deadline.min(TokioInstant::now() + BRIDGE_RELAY_BOUND), dial)
                .await
                .ok()
                .flatten()
        };
        let request = self.request_bridge(peer.public_key, session, deadline);
        let raw = if carrier == CarrierKind::Tcp {
            match request.await {
                Ok(dialed) => return Ok(dialed),
                Err(refusal) => relay.await.ok_or(refusal)?,
            }
        } else if let Some(raw) = relay.await {
            raw
        } else {
            return request.await;
        };
        tokio::time::timeout_at(deadline, bridge_dialer_hello(shared, peer, raw, None))
            .await
            .ok()
            .flatten()
            .ok_or(LeafBridgeRefusal::Unavailable)
    }

    /// Ask the hub computer to dial the bridge, and wait for its connection
    /// or its refusal until the request expires.
    async fn request_bridge(
        &self,
        peer: PublicKey,
        session: &SessionHandle,
        deadline: TokioInstant,
    ) -> Result<DialedBridge, LeafBridgeRefusal> {
        let bridges = &self.shared.leaf_bridges;
        let now = TokioInstant::now();
        if now >= deadline {
            return Err(LeafBridgeRefusal::Unavailable);
        }
        let expires_at = deadline.min(now + BRIDGE_REQUEST_TTL);
        let (bridge_id, answer) = bridges.register_request(peer, expires_at);
        let header_json =
            bridge_request_header(&bridge_id).map_err(|_| LeafBridgeRefusal::Unavailable)?;
        let sent = tokio::time::timeout_at(
            expires_at,
            session.send(OutboundFrame {
                header_json,
                body: Vec::new(),
            }),
        )
        .await;
        if !matches!(sent, Ok(Ok(()))) {
            bridges.forget_request(&bridge_id);
            return Err(LeafBridgeRefusal::Unavailable);
        }
        match tokio::time::timeout_at(expires_at, answer).await {
            Ok(Ok(RequestAnswer::Dialed(dialed))) => Ok(*dialed),
            Ok(Ok(RequestAnswer::Refused(code))) => Err(LeafBridgeRefusal::from_code(&code)),
            _ => {
                bridges.forget_request(&bridge_id);
                Err(LeafBridgeRefusal::Unavailable)
            }
        }
    }
}

#[cfg(test)]
#[path = "leaf_bridge_tests.rs"]
mod tests;

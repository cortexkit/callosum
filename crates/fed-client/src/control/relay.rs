use super::*;
use crate::LinkCheck;
use fed_core::rdv::RelayGrant;
use std::{future::Future, pin::Pin};
use tokio::sync::{mpsc, oneshot};

/// Local receipt evidence carried from the control socket to the dial worker.
///
/// The wall-clock stamp is durable and inspectable beside the service clock.
/// The monotonic instant only measures local reaction from receipt to dial; it
/// cannot measure grant delivery across the network or the peer's abandonment.
#[derive(Debug, Clone)]
pub struct RelayGrantReceipt {
    /// Wall-clock time at which the control socket received the grant.
    pub local_received_at_ms: u64,
    received_at: Instant,
    relay_attempt_row_id: Option<i64>,
}

impl RelayGrantReceipt {
    /// Monotonic arrival time, used to bound relay setup by the grant lifetime.
    pub fn received_at(&self) -> Instant {
        self.received_at
    }

    /// Record receipt on both local clocks.
    pub fn now() -> Self {
        let local_received_at_ms = fed_core::time::now_ms();
        Self {
            local_received_at_ms,
            received_at: Instant::now(),
            relay_attempt_row_id: None,
        }
    }

    /// Attach a local diagnostic record ID to this receipt.
    pub fn set_relay_attempt_row_id(&mut self, row_id: i64) {
        self.relay_attempt_row_id = Some(row_id);
    }

    /// Return the attached diagnostic record ID, if any.
    pub fn relay_attempt_row_id(&self) -> Option<i64> {
        self.relay_attempt_row_id
    }

    /// Measure local reaction time to the start of a dial.
    pub fn receipt_to_dial_monotonic_ms(&self, dial_started_at: Instant) -> u64 {
        dial_started_at
            .saturating_duration_since(self.received_at)
            .as_millis()
            .min(u128::from(u64::MAX)) as u64
    }
}

#[derive(Clone)]
/// A verified control-session relay grant and the coordinates needed to redeem it.
///
/// ```compile_fail
/// use cortexkit_fed_client::control::RelayGrantTicket;
/// let _ = RelayGrantTicket::received_now;
/// ```
///
/// ```compile_fail
/// use cortexkit_fed_client::control::RelayGrantTicket;
/// fn change_origin(ticket: &mut RelayGrantTicket) {
///     ticket.relay_base_url = "wss://relay.example".into();
/// }
/// ```
pub struct RelayGrantTicket {
    account_id: String,
    relay_base_url: String,
    allow_insecure_relay: bool,
    grant: RelayGrant,
    receipt: RelayGrantReceipt,
    #[cfg(feature = "daemon-host")]
    pub(crate) lifetime: Option<RelayAccountLifetime>,
}

#[cfg(feature = "daemon-host")]
#[derive(Clone)]
pub(crate) struct RelayAccountLifetime {
    pub(crate) fence: CancellationToken,
    pub(crate) terminal: Arc<dyn Fn(TerminalReason) + Send + Sync>,
}

impl fmt::Debug for RelayGrantTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Use the grant's redacting formatter rather than exposing its bearer token.
        f.debug_struct("RelayGrantTicket")
            .field("account_id", &self.account_id)
            .field("relay_base_url", &self.relay_base_url)
            .field("allow_insecure_relay", &self.allow_insecure_relay)
            .field("grant", &self.grant)
            .field("receipt", &self.receipt)
            .finish()
    }
}

impl RelayGrantTicket {
    /// Capture a grant and timestamp its arrival.
    pub(crate) fn received_now(
        account_id: String,
        relay_base_url: String,
        allow_insecure_relay: bool,
        grant: RelayGrant,
    ) -> Self {
        Self {
            account_id,
            relay_base_url,
            allow_insecure_relay,
            grant,
            receipt: RelayGrantReceipt::now(),
            #[cfg(feature = "daemon-host")]
            lifetime: None,
        }
    }

    /// Account named by the authenticated control credential.
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// Configured base URL for the relay pipe.
    pub fn relay_base_url(&self) -> &str {
        &self.relay_base_url
    }

    /// Whether the caller explicitly allows an insecure relay endpoint.
    pub fn allow_insecure_relay(&self) -> bool {
        self.allow_insecure_relay
    }

    /// The grant as received from the service.
    pub fn grant(&self) -> &RelayGrant {
        &self.grant
    }

    /// Local receipt evidence, independent of the cloud clock.
    pub fn receipt(&self) -> &RelayGrantReceipt {
        &self.receipt
    }

    /// Attach the trusted host's local diagnostic record ID.
    #[cfg(feature = "daemon-host")]
    pub fn set_relay_attempt_row_id(&mut self, row_id: i64) {
        self.receipt.set_relay_attempt_row_id(row_id);
    }

    /// Bind redemption and the resulting carrier to the authenticated
    /// account. The observer must only enqueue the terminal event.
    #[cfg(feature = "daemon-host")]
    pub fn bind_account_lifetime(
        &mut self,
        fence: CancellationToken,
        terminal: impl Fn(TerminalReason) + Send + Sync + 'static,
    ) {
        self.lifetime = Some(RelayAccountLifetime {
            fence,
            terminal: Arc::new(terminal),
        });
    }
}

/// Construct a synthetic grant without a control connection, for test fixtures.
#[cfg(feature = "test-probes")]
pub fn relay_ticket_for_test(
    account_id: String,
    relay_base_url: String,
    allow_insecure_relay: bool,
    grant: RelayGrant,
) -> RelayGrantTicket {
    RelayGrantTicket::received_now(account_id, relay_base_url, allow_insecure_relay, grant)
}

/// Change a synthetic grant without restamping its local arrival time.
#[cfg(feature = "test-probes")]
pub fn edit_relay_ticket_for_test(
    ticket: &mut RelayGrantTicket,
    edit: impl FnOnce(&mut String, &mut bool, &mut RelayGrant),
) {
    edit(
        &mut ticket.relay_base_url,
        &mut ticket.allow_insecure_relay,
        &mut ticket.grant,
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Why a relay open did not yield a grant.
pub enum RelayControlError {
    /// The request receiver has stopped.
    Unavailable,
    /// The socket disconnected before a grant could be delivered.
    Disconnected,
    /// Another open for this peer is in flight.
    DuplicatePending,
    /// The service refused this particular open.
    Refused {
        /// Stable service refusal code.
        code: String,
        /// Service diagnostic.
        message: String,
        /// Minimum delay requested by the service before another relay open.
        retry_after_ms: Option<u64>,
    },
    /// A control message could not be processed.
    Protocol(String),
    /// The pending open did not get a grant in time.
    GrantWaitExpired,
    /// The local admission check refused the open, or the grant belongs to an
    /// account that is no longer this computer's current account.
    AdmissionRefused,
}

impl fmt::Display for RelayControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => write!(f, "rendezvous control websocket is unavailable"),
            Self::Disconnected => write!(f, "rendezvous control websocket disconnected"),
            Self::DuplicatePending => write!(f, "relay_open already pending for this peer"),
            Self::Refused { code, message, .. } => {
                write!(f, "relay_open refused with {code}: {message}")
            }
            Self::Protocol(message) => {
                write!(f, "rendezvous relay control protocol error: {message}")
            }
            Self::AdmissionRefused => write!(f, "rendezvous relay admission refused"),
            Self::GrantWaitExpired => write!(f, "rendezvous relay grant wait expired"),
        }
    }
}

pub struct RelayOpenRequest {
    pub peer: PublicKey,
    pub response: oneshot::Sender<Result<RelayGrantTicket, RelayControlError>>,
}

type RelayAdmission = Pin<Box<dyn Future<Output = bool> + Send>>;

pub(super) struct QueuedRelayOpen {
    pub(super) request: RelayOpenRequest,
    pub(super) admission: Option<RelayAdmission>,
}

#[derive(Clone)]
/// Sends relay-open requests to the running control engine.
pub struct RelayControlHandle {
    tx: mpsc::Sender<QueuedRelayOpen>,
    check: Arc<CheckGate>,
}

/// Relay-open input consumed by a single control engine.
pub struct RelayControlReceiver {
    rx: mpsc::Receiver<QueuedRelayOpen>,
    pub(super) check: Arc<CheckGate>,
}

impl Drop for RelayControlReceiver {
    fn drop(&mut self) {
        self.check.ended();
    }
}

/// Make a bounded channel for relay-open requests.
pub fn relay_control_channel() -> (RelayControlHandle, RelayControlReceiver) {
    channel_with_gate(CheckGate::default())
}

#[cfg(test)]
pub(crate) fn relay_control_channel_with_clock(
    clock: Arc<dyn fed_core::time::SleepClock>,
) -> (RelayControlHandle, RelayControlReceiver) {
    channel_with_gate(CheckGate::with_clock(clock))
}

fn channel_with_gate(gate: CheckGate) -> (RelayControlHandle, RelayControlReceiver) {
    let (tx, rx) = mpsc::channel(16);
    let check = Arc::new(gate);
    (
        RelayControlHandle {
            tx,
            check: Arc::clone(&check),
        },
        RelayControlReceiver { rx, check },
    )
}

impl RelayControlHandle {
    /// Request one control grant for a peer; concurrent pending opens for that peer are refused.
    pub async fn request_grant(
        &self,
        peer: PublicKey,
    ) -> Result<RelayGrantTicket, RelayControlError> {
        self.request(peer, None).await
    }

    pub(crate) async fn request_checked_grant(
        &self,
        peer: PublicKey,
        admission: impl Future<Output = bool> + Send + 'static,
    ) -> Result<RelayGrantTicket, RelayControlError> {
        self.request(peer, Some(Box::pin(admission))).await
    }

    /// Find out now whether the account connection still works, and replace it
    /// at once if it doesn't.
    ///
    /// Call this when your app comes to the front and when the device's
    /// network changes, together with
    /// [`ReconnectingSession::check_now`](crate::ReconnectingSession::check_now)
    /// for each computer. Without a connection, a waiting engine connects
    /// immediately. A connection that has been silent for too long, sleep
    /// included, is replaced. Otherwise the service is asked and has 2 seconds
    /// to answer.
    ///
    /// You can call this as often as you like: calls during a running check
    /// join it, and you may drop the returned future at any time. It doesn't
    /// hurry a device that hasn't joined an account, or one whose sign-in the
    /// service refused.
    pub async fn check_now(&self) -> LinkCheck {
        self.check.check().await
    }

    /// Whether the account connection is up now.
    pub(crate) fn is_connected(&self) -> bool {
        self.check.is_connected()
    }

    /// Wait until the account connection is up.
    pub(crate) async fn connected(&self) {
        self.check.wait_connected().await;
    }

    /// What is known now about this peer being online.
    pub(crate) fn look_at(&self, peer: &PublicKey) -> Seen {
        self.check.peers.look(peer)
    }

    /// Wait until the account service says that the peer has come online after
    /// `seen`. A hint to dial now, and nothing more.
    pub(crate) async fn came_online(&self, peer: PublicKey, seen: Seen) {
        self.check.peers.came_online(peer, seen).await;
    }

    async fn request(
        &self,
        peer: PublicKey,
        admission: Option<RelayAdmission>,
    ) -> Result<RelayGrantTicket, RelayControlError> {
        let (response, receive) = oneshot::channel();
        self.tx
            .send(QueuedRelayOpen {
                request: RelayOpenRequest { peer, response },
                admission,
            })
            .await
            .map_err(|_| RelayControlError::Unavailable)?;
        receive.await.map_err(|_| RelayControlError::Disconnected)?
    }
}

impl RelayControlReceiver {
    pub(super) async fn recv_request(&mut self) -> Option<QueuedRelayOpen> {
        self.rx.recv().await
    }

    /// Stand in for an engine whose account connection is up.
    #[cfg(test)]
    pub(crate) fn mark_connected(&self) {
        self.check.connected();
    }

    /// Stand in for an engine that got a row for this peer.
    #[cfg(test)]
    pub(crate) fn report_peer(&self, peer: PublicKey, online: bool) {
        self.check.peers.update(peer, online, false);
    }

    /// Stand in for an engine whose account connection ended.
    #[cfg(test)]
    pub(crate) fn mark_disconnected(&self) {
        self.check.disconnected();
    }

    #[cfg(any(test, feature = "test-probes"))]
    #[doc(hidden)]
    pub async fn recv(&mut self) -> Option<RelayOpenRequest> {
        self.recv_request().await.map(|queued| queued.request)
    }
}
pub type PendingRelay = (
    PublicKey,
    tokio::sync::oneshot::Sender<Result<RelayGrantTicket, RelayControlError>>,
    Instant,
);

#[derive(Default)]
pub struct PendingRelayGrants {
    pub by_seq: HashMap<String, PendingRelay>,
    pub by_peer: HashMap<PublicKey, String>,
}

impl PendingRelayGrants {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn prune_expired(&mut self) {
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

    pub fn insert(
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
    pub fn route(&mut self, ticket: RelayGrantTicket, of_seq: Option<&str>) -> GrantRoute {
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
            tracing::info!(target: "rdv-control", peer_id = %grant_peer, of_seq = %of_seq, "relay_grant discarded as stale");
            return GrantRoute::Discarded;
        };
        let Ok(grant_peer) = PublicKey::from_hex(&ticket.grant.peer) else {
            return GrantRoute::Discarded;
        };
        if grant_peer != *stored_peer {
            tracing::info!(target: "rdv-control", peer_id = %grant_peer.fingerprint(), expected_peer = %stored_peer.fingerprint(), of_seq = %of_seq, "relay_grant discarded because its peer differs from the pending relay_open");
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

    pub fn refusal(&mut self, refusal: &Refusal) -> bool {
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
            retry_after_ms: refusal
                .retry_after_ms
                .as_ref()
                .and_then(|delay| delay.parse_u64().ok()),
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
pub struct GrantWaiter {
    seq: String,
    peer: PublicKey,
    response: tokio::sync::oneshot::Sender<Result<RelayGrantTicket, RelayControlError>>,
    pub ticket: RelayGrantTicket,
}

impl GrantWaiter {
    pub fn deliver(self) {
        let _ = self.response.send(Ok(self.ticket));
        tracing::info!(target: "rdv-control", peer_id = %self.peer.fingerprint(), seq = %self.seq, "relay_grant routed to waiter");
    }
}

pub enum GrantRoute {
    Waiter(GrantWaiter),
    /// The target side's copy, redeemed through the runtime.
    Unsolicited(RelayGrantTicket),
    Discarded,
}

/// Routes a relay grant or returns an unsolicited copy for the target side.
/// A grant for an account that is no longer current refuses only its waiter.
/// Other capture failures disconnect that waiter and propagate to the control
/// loop, which ends the session and disconnects the other pending opens.
pub async fn route_relay_grant_with<C, F>(
    pending: &mut PendingRelayGrants,
    ticket: RelayGrantTicket,
    of_seq: Option<&str>,
    capture_receipt: C,
) -> Result<Option<RelayGrantTicket>, ControlError>
where
    C: FnOnce(RelayGrantTicket) -> F,
    F: std::future::Future<Output = Result<RelayGrantTicket, ControlError>>,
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
    match capture_receipt(ticket).await {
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
        Err(ControlError::NotEnrolled) => {
            let _ = response.send(Err(RelayControlError::AdmissionRefused));
            Ok(None)
        }
        Err(error) => {
            let _ = response.send(Err(RelayControlError::Disconnected));
            Err(error)
        }
    }
}
pub async fn send_relay_open<W>(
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

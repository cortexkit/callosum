//! Client-side relay data-plane helpers for rdv-wire relay pipes.

#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fmt, future::Future, net::IpAddr, sync::Arc, time::Duration};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fed_core::{
    identity::{DeviceKeypair, IdentityProvider, ProviderError, PublicKey},
    pairing::{plain_ik_trial, PlainIkTrial, ResponderHandshake},
    rdv::{
        canonical_json, parse_server_message, prove_relay_context, ChallengeBody, ClientMessage,
        MessageError, PipeSide, RelayChallenge, RelayGrant, RelayHello, RelayPopContext,
        RelayReady, ServerMessage,
    },
    transport::{initiate, respond, NoiseSession, TransportError, WsCarrier, MAX_NOISE_MESSAGE},
};
use futures_util::{SinkExt, StreamExt};
use tokio::{
    net::TcpStream,
    sync::{mpsc, oneshot},
    time::Instant,
};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{
        client::IntoClientRequest,
        http::{header::AUTHORIZATION, Uri},
        protocol::WebSocketConfig,
        Message,
    },
    MaybeTlsStream, WebSocketStream,
};

use crate::store::{FedStore, RelayAttemptStage};

// High-latency routes need more than a single 3 s round trip; grant expiry
// still bounds the dial through setup_stage_deadline.
const RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RELAY_POP_TIMEOUT: Duration = Duration::from_secs(5);
const RELAY_READY_TIMEOUT_CAP: Duration = Duration::from_secs(60);
const RELAY_MAX_WS_RECORD_SIZE: usize = MAX_NOISE_MESSAGE + 4;

pub(crate) type RelayWebSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;
pub(crate) type RelayCarrier = WsCarrier<RelayWebSocket>;

/// Local receipt evidence carried from the control socket to the dial worker.
///
/// The wall-clock stamp is durable and inspectable beside the service clock.
/// The monotonic instant only measures local reaction from receipt to dial; it
/// cannot measure grant delivery across the network or the peer's abandonment.
#[derive(Debug, Clone)]
pub struct RelayGrantReceipt {
    pub local_received_at_ms: u64,
    received_at: Instant,
    relay_attempt_row_id: Option<i64>,
}

impl RelayGrantReceipt {
    pub fn now() -> Self {
        let local_received_at_ms = fed_core::time::now_ms();
        Self {
            local_received_at_ms,
            received_at: Instant::now(),
            relay_attempt_row_id: None,
        }
    }

    pub(crate) fn set_relay_attempt_row_id(&mut self, row_id: i64) {
        self.relay_attempt_row_id = Some(row_id);
    }

    pub(crate) fn relay_attempt_row_id(&self) -> Option<i64> {
        self.relay_attempt_row_id
    }

    pub(crate) fn receipt_to_dial_monotonic_ms(&self, dial_started_at: Instant) -> u64 {
        dial_started_at
            .saturating_duration_since(self.received_at)
            .as_millis()
            .min(u128::from(u64::MAX)) as u64
    }
}

#[derive(Clone)]
pub struct RelayGrantTicket {
    pub account_id: String,
    pub relay_base_url: String,
    pub allow_insecure_relay: bool,
    pub grant: RelayGrant,
    pub receipt: RelayGrantReceipt,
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
    pub fn received_now(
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
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayControlError {
    Unavailable,
    Disconnected,
    DuplicatePending,
    Refused { code: String, message: String },
    Protocol(String),
    GrantWaitExpired,
}

impl fmt::Display for RelayControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => write!(f, "rendezvous control websocket is unavailable"),
            Self::Disconnected => write!(f, "rendezvous control websocket disconnected"),
            Self::DuplicatePending => write!(f, "relay_open already pending for this peer"),
            Self::Refused { code, message } => {
                write!(f, "relay_open refused with {code}: {message}")
            }
            Self::Protocol(message) => {
                write!(f, "rendezvous relay control protocol error: {message}")
            }
            Self::GrantWaitExpired => write!(f, "rendezvous relay grant wait expired"),
        }
    }
}

pub(crate) struct RelayOpenRequest {
    pub(crate) peer: PublicKey,
    pub(crate) response: oneshot::Sender<Result<RelayGrantTicket, RelayControlError>>,
}

#[derive(Clone)]
pub struct RelayControlHandle {
    tx: mpsc::Sender<RelayOpenRequest>,
}

pub struct RelayControlReceiver {
    rx: mpsc::Receiver<RelayOpenRequest>,
}

pub fn relay_control_channel() -> (RelayControlHandle, RelayControlReceiver) {
    let (tx, rx) = mpsc::channel(16);
    (RelayControlHandle { tx }, RelayControlReceiver { rx })
}

impl RelayControlHandle {
    pub async fn request_grant(
        &self,
        peer: PublicKey,
    ) -> Result<RelayGrantTicket, RelayControlError> {
        let (response, receive) = oneshot::channel();
        self.tx
            .send(RelayOpenRequest { peer, response })
            .await
            .map_err(|_| RelayControlError::Unavailable)?;
        receive.await.map_err(|_| RelayControlError::Disconnected)?
    }
}

impl RelayControlReceiver {
    pub(crate) async fn recv(&mut self) -> Option<RelayOpenRequest> {
        self.rx.recv().await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayNoiseRole {
    Initiator,
    Responder,
}

impl RelayNoiseRole {
    pub fn for_side(side: PipeSide) -> Self {
        match side {
            PipeSide::A => Self::Initiator,
            PipeSide::B => Self::Responder,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayDialError {
    BadGrant(String),
    WebSocket(String),
    Protocol(String),
    RelayClosed {
        code: Option<u16>,
        /// The relay's close reason when it is one of the reasons rdv-wire
        /// §7 defines (for example, `retired` or `consumed`); any other
        /// non-empty reason reads `unrecognized`. See `known_close_reason`.
        reason: Option<String>,
        stage: &'static str,
    },
    ReadyTimeout,
    Pop(String),
    Noise(String),
    NoiseProvider(ProviderError),
    PopProvider(ProviderError),
}

impl fmt::Display for RelayDialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadGrant(message) => write!(f, "bad relay grant: {message}"),
            Self::WebSocket(message) => write!(f, "relay websocket: {message}"),
            Self::Protocol(message) => write!(f, "relay protocol: {message}"),
            Self::RelayClosed {
                code,
                reason,
                stage,
            } => match (code, reason.as_deref()) {
                (Some(code), Some(reason)) => {
                    write!(
                        f,
                        "relay closed with code {code} at {reason} during {stage}"
                    )
                }
                (Some(code), None) => write!(f, "relay closed with code {code} during {stage}"),
                (None, Some(reason)) => write!(f, "relay closed at {reason} during {stage}"),
                (None, None) => write!(f, "relay closed without a close code during {stage}"),
            },
            Self::ReadyTimeout => write!(f, "relay timed out waiting for relay_ready"),
            Self::Pop(message) => write!(f, "relay PoP: {message}"),
            Self::Noise(message) => write!(f, "relay Noise handshake: {message}"),
            Self::NoiseProvider(error) => write!(f, "relay Noise identity provider: {error}"),
            Self::PopProvider(error) => write!(f, "relay PoP key provider: {error}"),
        }
    }
}

#[cfg(test)]
async fn connect_relay_noise(
    keypair: &DeviceKeypair,
    peer_key: PublicKey,
    ticket: &RelayGrantTicket,
    role: RelayNoiseRole,
) -> Result<(RelayCarrier, NoiseSession), RelayDialError> {
    connect_relay_noise_with_store(keypair, peer_key, ticket, role, None).await
}

#[cfg(test)]
pub(crate) async fn connect_relay_noise_with_store(
    keypair: &DeviceKeypair,
    peer_key: PublicKey,
    ticket: &RelayGrantTicket,
    role: RelayNoiseRole,
    store: Option<&Arc<FedStore>>,
) -> Result<(RelayCarrier, NoiseSession), RelayDialError> {
    connect_relay_granted(
        &Arc::new(keypair.clone()),
        peer_key,
        ticket,
        role,
        store,
        None,
    )
    .await?
    .ok_or_else(|| RelayDialError::Noise("unexpected standalone session".into()))
}

pub(crate) async fn connect_relay_granted(
    keypair: &Arc<DeviceKeypair>,
    peer_key: PublicKey,
    ticket: &RelayGrantTicket,
    role: RelayNoiseRole,
    store: Option<&Arc<FedStore>>,
    remote_pairing: Option<&Arc<crate::remote_pair_runtime::RemotePairHub>>,
) -> Result<Option<(RelayCarrier, NoiseSession)>, RelayDialError> {
    let grant_peer = PublicKey::from_hex(&ticket.grant.peer)
        .map_err(|e| RelayDialError::BadGrant(format!("grant peer is not a public key: {e}")))?;
    if grant_peer != peer_key {
        return Err(RelayDialError::BadGrant(
            "grant peer does not match the requested peer".to_string(),
        ));
    }

    let mut stamps = RelayStageStamps::new(store, ticket);
    let result = async {
        let ready_deadline = relay_setup_deadline(ticket)?;
        let mut carrier =
            connect_relay_carrier_with_ready_deadline(keypair, ticket, ready_deadline, &mut stamps)
                .await?;
        let noise = match role {
            RelayNoiseRole::Initiator => initiate(&mut carrier, keypair.clone(), peer_key)
                .await
                .map_err(map_noise_error)?,
            RelayNoiseRole::Responder => {
                if let Some(hub) = remote_pairing.filter(|hub| hub.ready()) {
                    use fed_core::transport::{read_handshake_record, HANDSHAKE_TIMEOUT};
                    let accepted = tokio::time::Instant::now();
                    let verified = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                        let msg1 = read_handshake_record::<96>(&mut carrier)
                            .await
                            .map_err(map_noise_error)?;
                        let trial =
                            relay_responder_trial(&msg1, keypair.clone(), peer_key, async {
                                hub.try_remote_accept(
                                    &mut carrier,
                                    &msg1,
                                    keypair,
                                    fed_core::remote_pair::Mode::DeviceRelay,
                                    accepted,
                                    Some(peer_key),
                                )
                                .await
                            })
                            .await?;
                        match trial {
                            RelayTrial::Plain(handshake) => {
                                let complete = handshake.finish().map_err(map_noise_error)?;
                                Ok((
                                    complete
                                        .send_message2(&mut carrier)
                                        .await
                                        .map_err(map_noise_error)?,
                                    None,
                                ))
                            }
                            RelayTrial::Remote((noise, slot)) => Ok((noise, Some(slot))),
                        }
                    })
                    .await
                    .map_err(|_| RelayDialError::Noise("handshake timed out".into()))??;
                    if let Some(slot) = verified.1 {
                        let worker = Arc::clone(hub);
                        hub.spawn_tracked(async move {
                            worker.run_accepted(carrier, verified.0, slot).await;
                        });
                        return Ok(None);
                    }
                    verified.0
                } else {
                    respond(&mut carrier, keypair.clone(), &[peer_key])
                        .await
                        .map_err(map_noise_error)?
                }
            }
        };
        Ok(Some((carrier, noise)))
    }
    .await;
    // The caller records the attempt's outcome next, and a stage stamp written
    // after the outcome is refused, so the stamps land first. By now the setup
    // and Noise handshake are finished, so waiting here costs the dial nothing.
    stamps.settle().await;
    result
}

fn relay_pipe_url(ticket: &RelayGrantTicket) -> Result<String, RelayDialError> {
    let pinned: Uri = ticket
        .relay_base_url
        .parse()
        .map_err(|e| RelayDialError::BadGrant(format!("bad pinned relay base URL: {e}")))?;
    let granted: Uri = ticket
        .grant
        .relay_url
        .parse()
        .map_err(|e| RelayDialError::BadGrant(format!("bad relay_url: {e}")))?;

    let pinned_scheme = pinned
        .scheme_str()
        .ok_or_else(|| RelayDialError::BadGrant("pinned relay base has no scheme".to_string()))?
        .to_ascii_lowercase();
    let pinned_authority = pinned.authority().ok_or_else(|| {
        RelayDialError::BadGrant("pinned relay base has no authority".to_string())
    })?;
    let base_path = pinned
        .path_and_query()
        .map(|path| path.as_str())
        .unwrap_or("/");
    if base_path != "/" {
        return Err(RelayDialError::BadGrant(
            "pinned relay base must be an origin without a path or query".to_string(),
        ));
    }
    if pinned_authority.as_str().contains('@') {
        return Err(RelayDialError::BadGrant(
            "pinned relay base must not contain userinfo".to_string(),
        ));
    }
    match pinned_scheme.as_str() {
        "wss" => {}
        "ws" if ticket.allow_insecure_relay => {}
        "ws" => {
            return Err(RelayDialError::BadGrant(
                "insecure relay URL requires allow_insecure_relay".to_string(),
            ));
        }
        _ => {
            return Err(RelayDialError::BadGrant(
                "relay URL scheme must be wss".to_string(),
            ));
        }
    }

    let granted_scheme = granted
        .scheme_str()
        .ok_or_else(|| RelayDialError::BadGrant("relay_url has no scheme".to_string()))?;
    let granted_authority = granted
        .authority()
        .ok_or_else(|| RelayDialError::BadGrant("relay_url has no authority".to_string()))?;
    if !same_relay_origin(
        &pinned_scheme,
        pinned_authority,
        granted_scheme,
        granted_authority,
    ) {
        return Err(RelayDialError::BadGrant(
            "relay_url origin does not match the pinned relay origin".to_string(),
        ));
    }

    if !valid_relay_pipe_id(&ticket.grant.pipe_id) {
        return Err(RelayDialError::BadGrant(
            "pipe_id must be a valid ULID".to_string(),
        ));
    }

    let expected_path = format!("/v1/pipe/{}", ticket.grant.pipe_id);
    let granted_path = granted
        .path_and_query()
        .map(|path| path.as_str())
        .unwrap_or("/");
    if granted_path != expected_path {
        return Err(RelayDialError::BadGrant(
            "relay_url path does not match the granted pipe".to_string(),
        ));
    }

    Ok(format!(
        "{pinned_scheme}://{pinned_authority}/v1/pipe/{}",
        ticket.grant.pipe_id
    ))
}

fn valid_relay_pipe_id(value: &str) -> bool {
    value.len() == 26
        && matches!(value.as_bytes()[0], b'0'..=b'7')
        && value
            .bytes()
            .all(|byte| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&byte))
}

fn same_relay_origin(
    left_scheme: &str,
    left: &tokio_tungstenite::tungstenite::http::uri::Authority,
    right_scheme: &str,
    right: &tokio_tungstenite::tungstenite::http::uri::Authority,
) -> bool {
    let left_scheme = left_scheme.to_ascii_lowercase();
    let right_scheme = right_scheme.to_ascii_lowercase();
    if left_scheme != right_scheme {
        return false;
    }

    let parse_ip = |host: &str| {
        host.strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host)
            .parse::<IpAddr>()
            .ok()
    };
    let same_host = match (parse_ip(left.host()), parse_ip(right.host())) {
        (Some(left), Some(right)) => left == right,
        (None, None) => left.host().eq_ignore_ascii_case(right.host()),
        _ => false,
    };
    if !same_host {
        return false;
    }

    let default_port = |scheme: &str| match scheme {
        "wss" => Some(443),
        "ws" => Some(80),
        _ => None,
    };
    left.port_u16().or_else(|| default_port(&left_scheme))
        == right.port_u16().or_else(|| default_port(&right_scheme))
}

/// Open a granted relay pipe up to `relay_ready`, without a Noise handshake,
/// for a computer pairing session (fed-wire §3.8). The caller runs that
/// session's own handshake over the carrier: the dialer initiates under the
/// computer pairing prologue, and the acceptor follows the §3.8 responder
/// order. The grant must name `peer_key`, as for an ordinary relay dial.
pub(crate) async fn connect_relay_carrier_for_pairing(
    keypair: &DeviceKeypair,
    peer_key: PublicKey,
    ticket: &RelayGrantTicket,
    store: Option<&Arc<FedStore>>,
) -> Result<RelayCarrier, RelayDialError> {
    let grant_peer = PublicKey::from_hex(&ticket.grant.peer)
        .map_err(|e| RelayDialError::BadGrant(format!("grant peer is not a public key: {e}")))?;
    if grant_peer != peer_key {
        return Err(RelayDialError::BadGrant(
            "grant peer does not match the requested peer".to_string(),
        ));
    }
    let ready_deadline = relay_setup_deadline(ticket)?;
    let mut stamps = RelayStageStamps::new(store, ticket);
    let result =
        connect_relay_carrier_with_ready_deadline(keypair, ticket, ready_deadline, &mut stamps)
            .await;
    stamps.settle().await;
    result
}

#[cfg(test)]
async fn connect_relay_carrier(
    keypair: &DeviceKeypair,
    ticket: &RelayGrantTicket,
    store: Option<&Arc<FedStore>>,
) -> Result<RelayCarrier, RelayDialError> {
    let ready_deadline = relay_setup_deadline(ticket)?;
    let mut stamps = RelayStageStamps::new(store, ticket);
    let result =
        connect_relay_carrier_with_ready_deadline(keypair, ticket, ready_deadline, &mut stamps)
            .await;
    stamps.settle().await;
    result
}

fn relay_setup_deadline(ticket: &RelayGrantTicket) -> Result<Instant, RelayDialError> {
    let expires_at_ms = ticket
        .grant
        .expires_at_ms
        .parse_u64()
        .map_err(|e| RelayDialError::BadGrant(format!("invalid expires_at_ms: {e}")))?;
    let issued_at_ms = ticket
        .grant
        .issued_at_ms
        .parse_u64()
        .map_err(|e| RelayDialError::BadGrant(format!("invalid issued_at_ms: {e}")))?;
    let lifetime_ms = expires_at_ms.checked_sub(issued_at_ms);
    let Some(lifetime_ms) = lifetime_ms.filter(|lifetime_ms| *lifetime_ms > 0) else {
        return Err(RelayDialError::BadGrant(
            "relay grant expiry must follow its issue time".to_string(),
        ));
    };
    let lifetime = Duration::from_millis(lifetime_ms).min(RELAY_READY_TIMEOUT_CAP);
    Ok(ticket.receipt.received_at + lifetime)
}

fn setup_stage_deadline(
    grant_deadline: Instant,
    stage_started_at: Instant,
    cap: Duration,
) -> Instant {
    grant_deadline.min(stage_started_at + cap)
}

fn relay_pop_deadline(grant_deadline: Instant, websocket_opened_at: Instant) -> Instant {
    setup_stage_deadline(grant_deadline, websocket_opened_at, RELAY_POP_TIMEOUT)
}

fn relay_websocket_config() -> WebSocketConfig {
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(RELAY_MAX_WS_RECORD_SIZE);
    config.max_frame_size = Some(RELAY_MAX_WS_RECORD_SIZE);
    config
}

async fn connect_relay_carrier_with_ready_deadline(
    keypair: &DeviceKeypair,
    ticket: &RelayGrantTicket,
    ready_deadline: Instant,
    stamps: &mut RelayStageStamps,
) -> Result<RelayCarrier, RelayDialError> {
    let relay_pipe_url = relay_pipe_url(ticket)?;
    let raw_token = URL_SAFE_NO_PAD
        .decode(ticket.grant.pipe_token.as_bytes())
        .map_err(|e| RelayDialError::BadGrant(format!("pipe_token is not base64url: {e}")))?;
    let mut request = relay_pipe_url
        .into_client_request()
        .map_err(|e| RelayDialError::BadGrant(format!("bad constructed relay URL: {e}")))?;
    request.headers_mut().insert(
        AUTHORIZATION,
        format!("Bearer {}", ticket.grant.pipe_token)
            .parse()
            .map_err(|e| RelayDialError::BadGrant(format!("bad pipe token header: {e}")))?,
    );

    let (mut ws, _) = tokio::time::timeout_at(
        setup_stage_deadline(ready_deadline, Instant::now(), RELAY_CONNECT_TIMEOUT),
        connect_async_with_config(request, Some(relay_websocket_config()), false),
    )
    .await
    .map_err(|_| RelayDialError::WebSocket("connect timeout".to_string()))?
    .map_err(|e| RelayDialError::WebSocket(format!("connect: {e}")))?;
    let pop_deadline = relay_pop_deadline(ready_deadline, Instant::now());
    stamps.stamp(RelayAttemptStage::PipeOpen);

    let challenge = tokio::time::timeout_at(pop_deadline, read_relay_challenge(&mut ws))
        .await
        .map_err(|_| RelayDialError::Protocol("relay challenge timeout".to_string()))??;
    let challenge_body = ChallengeBody {
        challenge_id: challenge.challenge_id.clone(),
        nonce: challenge.nonce.clone(),
        server_eph_x25519_pubkey: challenge.server_eph_x25519_pubkey.clone(),
        expires_at_ms: challenge.expires_at_ms.clone(),
    };
    let context = RelayPopContext::new(
        keypair,
        ticket.account_id.clone(),
        ticket.grant.pipe_id.clone(),
        ticket.grant.side,
        &raw_token,
        &challenge_body,
    );
    let proof = prove_relay_context(keypair, keypair, &context).map_err(|e| match e {
        MessageError::Provider(error) => RelayDialError::PopProvider(error),
        other => RelayDialError::Pop(other.to_string()),
    })?;
    let hello = ClientMessage::RelayHello(RelayHello {
        challenge_id: challenge.challenge_id,
        ed25519_sig_hex: proof.ed25519_sig_hex,
        x25519_proof_hex: proof.x25519_proof_hex,
    });
    let text = canonical_json(&hello).map_err(|e| RelayDialError::Protocol(e.to_string()))?;
    tokio::time::timeout_at(pop_deadline, ws.send(Message::Text(text.into())))
        .await
        .map_err(|_| RelayDialError::Protocol("relay_hello send timeout".to_string()))?
        .map_err(|e| RelayDialError::WebSocket(format!("relay_hello send: {e}")))?;

    tokio::time::timeout_at(ready_deadline, read_relay_ready(&mut ws))
        .await
        .map_err(|_| RelayDialError::ReadyTimeout)??;
    stamps.stamp(RelayAttemptStage::RelayReady);

    Ok(WsCarrier::new(ws))
}

#[cfg(test)]
async fn connect_relay_carrier_with_ready_timeout(
    keypair: &DeviceKeypair,
    ticket: &RelayGrantTicket,
    ready_timeout: Duration,
) -> Result<RelayCarrier, RelayDialError> {
    let mut stamps = RelayStageStamps::new(None, ticket);
    connect_relay_carrier_with_ready_deadline(
        keypair,
        ticket,
        Instant::now() + ready_timeout,
        &mut stamps,
    )
    .await
}

/// Diagnostic timestamps for one relay attempt's setup stages.
///
/// Each stamp is an immediate SQLite write transaction, and the first one falls
/// between the relay websocket opening and the PoP `relay_hello`, which the
/// server allows only a few seconds for. Writing it on the dialing task would
/// spend that window waiting for the store, so each stamp takes its time when
/// the stage is reached and is written on the blocking pool while the dial
/// carries on. `settle` waits for the writes once the dial is over.
struct RelayStageStamps {
    target: Option<(Arc<FedStore>, i64)>,
    pipe_id: String,
    writes: Vec<crate::blocking::BlockingTask<()>>,
}

impl RelayStageStamps {
    fn new(store: Option<&Arc<FedStore>>, ticket: &RelayGrantTicket) -> Self {
        Self {
            target: store
                .zip(ticket.receipt.relay_attempt_row_id())
                .map(|(store, row_id)| (Arc::clone(store), row_id)),
            pipe_id: ticket.grant.pipe_id.clone(),
            writes: Vec::new(),
        }
    }

    fn stamp(&mut self, stage: RelayAttemptStage) {
        let Some((store, row_id)) = &self.target else {
            return;
        };
        let local_at_ms = fed_core::time::now_ms();
        let store = Arc::clone(store);
        let row_id = *row_id;
        let pipe_id = self.pipe_id.clone();
        let write = move || {
            if let Err(error) = store.rdv_mark_relay_attempt_stage(row_id, stage, local_at_ms) {
                // These timestamps only diagnose slow relay dials. Failing to
                // store one must not stop the dial from using the relay grant.
                tracing::warn!(target: "rdv-relay",
                    "dropping relay-attempt {stage:?} stamp for pipe {pipe_id}: {error}"
                );
            }
        };
        self.writes
            .push(crate::blocking::start_blocking("relay stage stamp", write));
    }

    async fn settle(self) {
        for write in self.writes {
            if let Err(error) = write.await {
                tracing::warn!(target: "rdv-relay",
                    "relay-attempt stamp write for pipe {} did not finish: {error}",
                    self.pipe_id
                );
            }
        }
    }
}

async fn read_relay_challenge(ws: &mut RelayWebSocket) -> Result<RelayChallenge, RelayDialError> {
    let bytes = read_relay_server_message(ws, "challenge", "relay_challenge").await?;
    match parse_server_message(&bytes).map_err(|e| RelayDialError::Protocol(e.to_string()))? {
        ServerMessage::RelayChallenge(challenge) => Ok(challenge),
        other => Err(RelayDialError::Protocol(format!(
            "expected relay_challenge, got {}",
            server_message_type(&other)
        ))),
    }
}

async fn read_relay_ready(ws: &mut RelayWebSocket) -> Result<RelayReady, RelayDialError> {
    let bytes = read_relay_server_message(ws, "ready", "relay_ready").await?;
    match parse_server_message(&bytes).map_err(|e| RelayDialError::Protocol(e.to_string()))? {
        ServerMessage::RelayReady(ready) => Ok(ready),
        other => Err(RelayDialError::Protocol(format!(
            "expected relay_ready, got {}",
            server_message_type(&other)
        ))),
    }
}

/// The wire `type` of a server message. An unexpected message is reported by
/// its type alone: its fields are server-supplied, and some (a relay grant's
/// `pipe_token`, for one) are bearer credentials that must not reach logs.
fn server_message_type(message: &ServerMessage) -> &'static str {
    match message {
        ServerMessage::HelloChallenge(_) => "hello_challenge",
        ServerMessage::RelayChallenge(_) => "relay_challenge",
        ServerMessage::RelayGrant(_) => "relay_grant",
        ServerMessage::RelayReady(_) => "relay_ready",
        ServerMessage::Refusal(_) => "refusal",
        ServerMessage::Signed(_) => "signed",
    }
}

/// Close reasons the relay sends (rdv-wire §7.2, §7.3), plus `retired` for a
/// pipe that was torn down. The reason text is server-supplied and is logged
/// and stored with the dial attempt, so only these fixed names pass through;
/// any other text becomes `unrecognized` and the close code still says what
/// happened.
fn known_close_reason(reason: &str) -> Option<&'static str> {
    Some(match reason {
        "" => return None,
        "idle" => "idle",
        "revoked" => "revoked",
        "auth_failed" => "auth_failed",
        "consumed" => "consumed",
        "retired" => "retired",
        "peer_closed" => "peer_closed",
        "violation" => "violation",
        "cap" => "cap",
        "pressure" => "pressure",
        _ => "unrecognized",
    })
}

async fn read_relay_server_message(
    ws: &mut RelayWebSocket,
    stage: &'static str,
    expected: &str,
) -> Result<Vec<u8>, RelayDialError> {
    loop {
        let message = ws
            .next()
            .await
            .ok_or(RelayDialError::RelayClosed {
                code: None,
                reason: None,
                stage,
            })?
            .map_err(|e| RelayDialError::WebSocket(format!("{stage} read: {e}")))?;
        match message {
            Message::Text(text) => return Ok(text.to_string().into_bytes()),
            Message::Binary(bytes) => return Ok(bytes.to_vec()),
            Message::Close(frame) => {
                return Err(RelayDialError::RelayClosed {
                    code: frame.as_ref().map(|frame| u16::from(frame.code)),
                    reason: frame.and_then(|frame| {
                        known_close_reason(frame.reason.as_str()).map(str::to_string)
                    }),
                    stage,
                })
            }
            Message::Ping(_) => ws.flush().await.map_err(|error| {
                RelayDialError::WebSocket(format!("{stage} pong flush: {error}"))
            })?,
            Message::Pong(_) => {}
            Message::Frame(_) => {
                return Err(RelayDialError::Protocol(format!(
                    "relay sent a control frame before {expected}"
                )))
            }
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum RelayTrial<T> {
    Plain(ResponderHandshake),
    Remote(T),
}

async fn relay_responder_trial<T>(
    msg1: &[u8; 96],
    identity: Arc<dyn IdentityProvider>,
    peer: PublicKey,
    remote: impl Future<Output = Option<T>>,
) -> Result<RelayTrial<T>, RelayDialError> {
    // Only a peer's failed authentication may try another prologue. An
    // unknown pin or a local provider failure cannot enter remote pairing.
    match plain_ik_trial(msg1, identity, &[peer]).map_err(map_noise_error)? {
        PlainIkTrial::Pinned(handshake) => Ok(RelayTrial::Plain(handshake)),
        PlainIkTrial::Failed => remote
            .await
            .map(RelayTrial::Remote)
            .ok_or_else(refused_first_message),
        PlainIkTrial::Unknown(_) => Err(refused_first_message()),
    }
}

fn refused_first_message() -> RelayDialError {
    RelayDialError::Noise("first message refused".into())
}

fn map_noise_error(error: TransportError) -> RelayDialError {
    match error {
        TransportError::WsClosed { code } => RelayDialError::RelayClosed {
            code,
            reason: None,
            stage: "noise",
        },
        TransportError::Provider(error) => RelayDialError::NoiseProvider(error),
        other => RelayDialError::Noise(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn relay_responder_provider_error_skips_remote_pairing_trial() {
        use fed_core::{identity::SharedSecret, transport::read_handshake_record};

        struct FailingDh(PublicKey);
        impl IdentityProvider for FailingDh {
            fn public_key(&self) -> PublicKey {
                self.0
            }

            fn dh(&self, _: PublicKey) -> Result<SharedSecret, ProviderError> {
                Err(ProviderError::DhFailed)
            }
        }

        let local = Arc::new(DeviceKeypair::generate().unwrap());
        let peer = Arc::new(DeviceKeypair::generate().unwrap());
        let (mut a, mut b) = tokio::io::duplex(256);
        let (_, msg1) = tokio::join!(initiate(&mut a, peer.clone(), local.public()), async move {
            read_handshake_record::<96>(&mut b).await.unwrap()
        },);

        let fallback_called = std::cell::Cell::new(false);
        let fallback = || async {
            fallback_called.set(true);
            Some(())
        };
        let result = relay_responder_trial(
            &msg1,
            Arc::new(FailingDh(local.public())),
            peer.public(),
            fallback(),
        )
        .await;
        assert!(matches!(
            result,
            Err(RelayDialError::NoiseProvider(ProviderError::DhFailed))
        ));
        assert!(!fallback_called.get());

        let mut invalid = msg1;
        invalid[95] ^= 1;
        let result = relay_responder_trial(&invalid, local, peer.public(), fallback()).await;
        assert!(matches!(result, Ok(RelayTrial::Remote(()))));
        assert!(fallback_called.get());
    }

    #[test]
    fn relay_ticket_debug_redacts_pipe_token() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let mut ticket = ticket_for(
            &client,
            &peer,
            format!("wss://relay.example/v1/pipe/{PIPE_ID}"),
        );
        ticket.grant.pipe_token = "recognizable-dummy-bearer-secret".into();
        for diagnostic in [format!("{:?}", ticket.grant), format!("{ticket:?}")] {
            assert!(
                !diagnostic.contains(&ticket.grant.pipe_token),
                "relay Debug must redact pipe_token"
            );
            assert!(
                diagnostic.contains(PIPE_ID),
                "relay Debug must retain pipe id"
            );
        }
    }
    use super::*;
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use fed_core::{
        profile::{DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_IN_FLIGHT},
        rdv::{parse_client_message, DecimalString},
        session::{exchange_hello, HelloParams, SUPPORTED_FEATURES},
    };
    use tokio::{
        net::TcpListener,
        time::{sleep, timeout},
    };
    use tokio_tungstenite::{accept_async, tungstenite::Message};

    const PIPE_ID: &str = "01JTESTREAYZPJPE0000000000";
    const CLIENT_INCARNATION: &str = "1777d7c4-4245-476a-b5b0-658f375c8df6";
    const PEER_INCARNATION: &str = "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e";

    fn attempt_store() -> (std::path::PathBuf, Arc<FedStore>) {
        let dir = std::env::temp_dir().join(format!("relay-stamps-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = FedStore::open(&StorageDescriptor {
            module_id: "callosum".to_string(),
            storage_namespace: "default".to_string(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        (dir, Arc::new(store))
    }

    fn track_ticket(store: &FedStore, ticket: &mut RelayGrantTicket) {
        let row_id = store
            .rdv_begin_relay_attempt(
                &ticket.grant.pipe_id,
                ticket.grant.issued_at_ms.as_str(),
                ticket.receipt.local_received_at_ms,
            )
            .unwrap();
        ticket.receipt.set_relay_attempt_row_id(row_id);
        store
            .rdv_mark_relay_attempt_dial_started(row_id, ticket.receipt.local_received_at_ms, 0)
            .unwrap();
    }

    // In-crate INTEGRATION proof of the relay dial sequence (grant → WS →
    // relay_challenge → dual-PoP relay_hello → relay_ready → Noise → hello) and
    // the typed refusal/timeout paths. This is NOT the live-workerd floor: the
    // local server is a spec-derived stand-in, so it can only prove the client
    // drives the sequence correctly, not that real workerd accepts it. The
    // Rust↔TS relay-PoP contract is closed transitively (RelayPopContext is
    // KAT-pinned to exact bytes in fed-core
    // dual_pop_known_answer_vectors_match_expected_bytes, and the workerd
    // RelayDO is asserted to accept/reject exactly those constructions in the
    // TS suite; canonical JSON is golden both ways). What this test cannot
    // show is the real thing: the Rust dialer completing this sequence
    // against the deployed relay over the real network. That is checked by a
    // manual relay drill (docs/runbook.md, "Relay + dormant drills").
    //
    // The stand-in server's framing is SPEC-DERIVED: it emits RelayChallenge and
    // relay_ready and parses relay_hello through fed-core's own
    // ServerMessage/ClientMessage canonical_json, so it cannot silently drift
    // from rdv-wire §7.2. Any §7.2 upgrade/challenge/ready/hello framing change
    // MUST be reflected through those types (and will break this test if it is
    // not) — keep it that way.
    #[test]
    fn case_equivalent_relay_origin_is_accepted() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let mut ticket = ticket_for(
            &client,
            &peer,
            format!("wss://example.com:443/v1/pipe/{PIPE_ID}"),
        );
        ticket.relay_base_url = "WSS://EXAMPLE.COM".to_string();
        ticket.allow_insecure_relay = false;

        assert_eq!(
            relay_pipe_url(&ticket).unwrap(),
            format!("wss://EXAMPLE.COM/v1/pipe/{PIPE_ID}")
        );
    }

    #[test]
    fn equivalent_ipv6_relay_hosts_are_compared_as_ip_literals() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let mut ticket = ticket_for(&client, &peer, format!("wss://[::1]:443/v1/pipe/{PIPE_ID}"));
        ticket.relay_base_url = "wss://[0:0:0:0:0:0:0:1]".to_string();
        ticket.allow_insecure_relay = false;

        assert_eq!(
            relay_pipe_url(&ticket).unwrap(),
            format!("wss://[0:0:0:0:0:0:0:1]/v1/pipe/{PIPE_ID}")
        );
    }

    #[tokio::test]
    async fn mismatched_relay_origin_is_rejected_before_connect() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut ticket = ticket_for(&client, &peer, format!("ws://{addr}/v1/pipe/{PIPE_ID}"));
        ticket.relay_base_url = "ws://127.0.0.1:1".to_string();

        let error = match connect_relay_carrier(&client, &ticket, None).await {
            Ok(_) => panic!("mismatched relay origin unexpectedly connected"),
            Err(error) => error,
        };
        assert!(matches!(
            error,
            RelayDialError::BadGrant(message)
                if message == "relay_url origin does not match the pinned relay origin"
        ));
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "a mismatched grant origin must be rejected before any connection reaches it"
        );
    }

    #[tokio::test]
    async fn relay_grant_connects_redeems_pop_and_carries_noise() {
        relay_roundtrip(false, None, false).await;
    }

    #[tokio::test]
    async fn successful_relay_dial_records_pipe_open_and_ready() {
        let (dir, store) = attempt_store();
        relay_roundtrip(false, Some(&store), false).await;
        let row = store.rdv_relay_attempts().unwrap().pop().unwrap();
        let open = row
            .local_pipe_open_at_ms
            .expect("successful relay dial must record pipe-open timestamp");
        let ready = row
            .local_relay_ready_at_ms
            .expect("successful relay dial must record relay-ready timestamp");
        assert!(open >= row.local_dial_started_at_ms.unwrap());
        assert!(open <= ready, "pipe must open no later than relay-ready");
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn relay_setup_stamp_write_failures_do_not_fail_dial() {
        let (dir, store) = attempt_store();
        relay_roundtrip(false, Some(&store), true).await;
        let row = store.rdv_relay_attempts().unwrap().pop().unwrap();
        assert_eq!(row.local_pipe_open_at_ms, None);
        assert_eq!(row.local_relay_ready_at_ms, None);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn relay_setup_tolerates_ping_and_pong_before_challenge_and_ready() {
        relay_roundtrip(true, None, false).await;
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let ticket = ticket_for(
            &client,
            &peer,
            format!("ws://{}/v1/pipe/{PIPE_ID}", listener.local_addr().unwrap()),
        );
        let (done_tx, done_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            ws.send(Message::Ping(vec![1].into())).await.unwrap();
            ws.send(Message::Pong(vec![2].into())).await.unwrap();
            let _ = done_rx.await;
        });
        let result =
            connect_relay_carrier_with_ready_timeout(&client, &ticket, Duration::from_millis(100))
                .await;
        assert!(
            matches!(result, Err(RelayDialError::Protocol(ref message)) if message == "relay challenge timeout"),
            "control-only setup must respect its absolute deadline"
        );
        let _ = done_tx.send(());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn malformed_pipe_token_is_rejected_before_any_network_connect() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut ticket = ticket_for(
            &client,
            &peer,
            format!("ws://{}/v1/pipe/{PIPE_ID}", listener.local_addr().unwrap()),
        );
        ticket.grant.pipe_token = "%%%".into();
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_accepted = accepted.clone();
        let server = tokio::spawn(async move {
            if let Ok(Ok((stream, _))) =
                timeout(Duration::from_millis(500), listener.accept()).await
            {
                server_accepted.store(true, std::sync::atomic::Ordering::SeqCst);
                let mut ws = accept_async(stream).await.unwrap();
                let challenge = RelayChallenge {
                    challenge_id: "01JCHALLENGE000000000000000".into(),
                    nonce: "55".repeat(32),
                    server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                    expires_at_ms: DecimalString::from(4102444800000_u64),
                };
                ws.send(Message::Text(
                    canonical_json(&ServerMessage::RelayChallenge(challenge))
                        .unwrap()
                        .into(),
                ))
                .await
                .unwrap();
            }
        });
        let result = connect_relay_carrier(&client, &ticket, None).await;
        assert!(
            matches!(result, Err(RelayDialError::BadGrant(ref message)) if message.contains("base64url"))
        );
        server.await.unwrap();
        assert!(
            !accepted.load(std::sync::atomic::Ordering::SeqCst),
            "malformed token must be rejected before any network connection"
        );
    }

    async fn relay_roundtrip(
        with_controls: bool,
        store: Option<&Arc<FedStore>>,
        fail_stage_writes: bool,
    ) {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut ticket = ticket_for(&client, &peer, format!("ws://{addr}/v1/pipe/{PIPE_ID}"));
        if let Some(store) = store {
            track_ticket(store, &mut ticket);
            if fail_stage_writes {
                store
                    .fault_hooks()
                    .arm_times(crate::store::FaultPoint::RdvRelayAttemptWrite, 2);
            }
        }
        let server_ticket = ticket.clone();
        let peer_pub = peer.public();
        let client_pub = client.public();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            if with_controls {
                ws.send(Message::Ping(vec![1].into())).await.unwrap();
                ws.send(Message::Pong(vec![2].into())).await.unwrap();
            }
            let challenge = RelayChallenge {
                challenge_id: "01JCHALLENGE000000000000000".to_string(),
                nonce: "55".repeat(32),
                server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                expires_at_ms: DecimalString::new("4102444800000").unwrap(),
            };
            ws.send(Message::Text(
                canonical_json(&ServerMessage::RelayChallenge(challenge.clone()))
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
            let hello = loop {
                let message = ws.next().await.unwrap().unwrap();
                if matches!(message, Message::Pong(_)) {
                    continue;
                }
                break message;
            };
            let bytes = match hello {
                Message::Text(text) => text.to_string().into_bytes(),
                other => panic!("expected relay_hello text, got {other:?}"),
            };
            match parse_client_message(&bytes).unwrap() {
                ClientMessage::RelayHello(hello) => {
                    assert_eq!(hello.challenge_id, challenge.challenge_id);
                    assert_eq!(hello.ed25519_sig_hex.len(), 128);
                    assert_eq!(hello.x25519_proof_hex.len(), 64);
                }
                other => panic!("expected relay_hello, got {other:?}"),
            }
            assert!(
                timeout(Duration::from_millis(100), ws.next())
                    .await
                    .is_err(),
                "dialer sent Noise before relay_ready"
            );
            if with_controls {
                ws.send(Message::Ping(vec![3].into())).await.unwrap();
                ws.send(Message::Pong(vec![4].into())).await.unwrap();
            }
            ws.send(Message::Text(
                canonical_json(&ServerMessage::RelayReady(RelayReady {
                    server_seq: Some(DecimalString::from(2)),
                }))
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();
            let mut carrier = WsCarrier::new(ws);
            let pinned = [client_pub];
            let mut noise = respond(&mut carrier, Arc::new(peer.clone()), &pinned)
                .await
                .unwrap();
            let ours = hello_params("peer");
            let negotiated = exchange_hello(&mut carrier, &mut noise, &ours)
                .await
                .unwrap();
            assert_eq!(negotiated.peer_incarnation, CLIENT_INCARNATION);
            (server_ticket, carrier, noise)
        });

        let (mut carrier, mut noise) = connect_relay_noise_with_store(
            &client,
            peer_pub,
            &ticket,
            RelayNoiseRole::Initiator,
            store,
        )
        .await
        .unwrap();
        let ours = hello_params("client");
        let negotiated = exchange_hello(&mut carrier, &mut noise, &ours)
            .await
            .unwrap();
        assert_eq!(negotiated.peer_incarnation, PEER_INCARNATION);

        let (server_ticket, _, _) = timeout(Duration::from_secs(30), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(server_ticket.grant.pipe_id, PIPE_ID);
    }

    #[tokio::test]
    async fn relay_ready_wait_uses_the_absolute_grant_deadline() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut ticket = ticket_for(&client, &peer, format!("ws://{addr}/v1/pipe/{PIPE_ID}"));
        let expires_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
            + 1_200;
        ticket.grant.issued_at_ms =
            DecimalString::new((expires_at_ms - 1_200).to_string()).unwrap();
        ticket.grant.expires_at_ms = DecimalString::new(expires_at_ms.to_string()).unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            sleep(Duration::from_millis(900)).await;
            let challenge = RelayChallenge {
                challenge_id: "01JCHALLENGE000000000000005".to_string(),
                nonce: "99".repeat(32),
                server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                expires_at_ms: DecimalString::new("4102444800000").unwrap(),
            };
            ws.send(Message::Text(
                canonical_json(&ServerMessage::RelayChallenge(challenge))
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
            let hello = ws.next().await.unwrap().unwrap();
            let bytes = match hello {
                Message::Text(text) => text.to_string().into_bytes(),
                other => panic!("expected relay_hello, got {other:?}"),
            };
            assert!(matches!(
                parse_client_message(&bytes).unwrap(),
                ClientMessage::RelayHello(_)
            ));
            let _ = ws.next().await;
        });

        let started = Instant::now();
        let error = match connect_relay_carrier(&client, &ticket, None).await {
            Ok(_) => panic!("relay dial unexpectedly succeeded without relay_ready"),
            Err(error) => error,
        };
        let elapsed = started.elapsed();
        assert_eq!(error, RelayDialError::ReadyTimeout);
        assert!(
            elapsed >= Duration::from_millis(800),
            "relay deadline fired before the delayed challenge: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(1_700),
            "relay_ready used a stale relative timeout: {elapsed:?}"
        );
        timeout(Duration::from_secs(30), server)
            .await
            .expect("relay server did not observe the timed-out client")
            .unwrap();
    }

    #[tokio::test]
    async fn relay_ready_after_pop_timeout_still_uses_remaining_grant_ttl() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut ticket = ticket_for(&client, &peer, format!("ws://{addr}/v1/pipe/{PIPE_ID}"));
        let expires_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
            + 7_000;
        ticket.grant.issued_at_ms =
            DecimalString::new((expires_at_ms - 7_000).to_string()).unwrap();
        ticket.grant.expires_at_ms = DecimalString::new(expires_at_ms.to_string()).unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            let challenge = RelayChallenge {
                challenge_id: "01JCHALLENGE000000000000004".to_string(),
                nonce: "88".repeat(32),
                server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                expires_at_ms: DecimalString::new("4102444800000").unwrap(),
            };
            ws.send(Message::Text(
                canonical_json(&ServerMessage::RelayChallenge(challenge))
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
            let hello = ws.next().await.unwrap().unwrap();
            let bytes = match hello {
                Message::Text(text) => text.to_string().into_bytes(),
                other => panic!("expected relay_hello, got {other:?}"),
            };
            assert!(matches!(
                parse_client_message(&bytes).unwrap(),
                ClientMessage::RelayHello(_)
            ));
            sleep(Duration::from_millis(5_200)).await;
            ws.send(Message::Text(
                canonical_json(&ServerMessage::RelayReady(RelayReady {
                    server_seq: Some(DecimalString::from(2)),
                }))
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();
        });

        let carrier = connect_relay_carrier(&client, &ticket, None)
            .await
            .expect("relay_ready within the remaining grant TTL must be accepted");
        drop(carrier);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn missing_relay_ready_times_out_with_typed_error() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ticket = ticket_for(&client, &peer, format!("ws://{addr}/v1/pipe/{PIPE_ID}"));
        // The server must keep the socket open until the client has given up.
        // A fixed server-side sleep races the client's ready timeout on a
        // loaded machine: if the client's timer fires late, the server has
        // already hung up and the dial fails as a closed relay, not the
        // ReadyTimeout this test is about.
        let (client_done_tx, client_done_rx) = oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            let challenge = RelayChallenge {
                challenge_id: "01JCHALLENGE000000000000001".to_string(),
                nonce: "66".repeat(32),
                server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                expires_at_ms: DecimalString::new("4102444800000").unwrap(),
            };
            ws.send(Message::Text(
                canonical_json(&ServerMessage::RelayChallenge(challenge))
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
            let _ = client_done_rx.await;
            drop(ws);
        });

        let error = match connect_relay_carrier_with_ready_timeout(
            &client,
            &ticket,
            Duration::from_millis(20),
        )
        .await
        {
            Ok(_) => panic!("relay dial unexpectedly succeeded"),
            Err(error) => error,
        };
        let _ = client_done_tx.send(());
        assert_eq!(error, RelayDialError::ReadyTimeout);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn relay_close_while_waiting_for_ready_is_typed() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut ticket = ticket_for(&client, &peer, format!("ws://{addr}/v1/pipe/{PIPE_ID}"));
        let (dir, store) = attempt_store();
        track_ticket(&store, &mut ticket);

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            let challenge = RelayChallenge {
                challenge_id: "01JCHALLENGE000000000000002".to_string(),
                nonce: "77".repeat(32),
                server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                expires_at_ms: DecimalString::new("4102444800000").unwrap(),
            };
            ws.send(Message::Text(
                canonical_json(&ServerMessage::RelayChallenge(challenge))
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
            let _hello = ws.next().await.unwrap().unwrap();
            ws.close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Library(
                    4003,
                ),
                reason: "auth_failed".into(),
            }))
            .await
            .unwrap();
        });

        let error = match connect_relay_noise_with_store(
            &client,
            peer.public(),
            &ticket,
            RelayNoiseRole::Initiator,
            Some(&store),
        )
        .await
        {
            Ok(_) => panic!("relay dial unexpectedly succeeded"),
            Err(error) => error,
        };
        assert_eq!(
            error,
            RelayDialError::RelayClosed {
                code: Some(4003),
                reason: Some("auth_failed".to_string()),
                stage: "ready"
            }
        );
        server.await.unwrap();
        let row = store.rdv_relay_attempts().unwrap().pop().unwrap();
        assert!(row.local_pipe_open_at_ms.is_some());
        assert_eq!(
            row.local_relay_ready_at_ms, None,
            "dial closed before relay-ready must leave its timestamp NULL"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn relay_close_before_challenge_is_typed() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ticket = ticket_for(&client, &peer, format!("ws://{addr}/v1/pipe/{PIPE_ID}"));

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            ws.close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Library(
                    4003,
                ),
                reason: "auth_failed".into(),
            }))
            .await
            .unwrap();
        });

        let error =
            match connect_relay_noise(&client, peer.public(), &ticket, RelayNoiseRole::Initiator)
                .await
            {
                Ok(_) => panic!("relay dial unexpectedly succeeded"),
                Err(error) => error,
            };
        assert_eq!(
            error,
            RelayDialError::RelayClosed {
                code: Some(4003),
                reason: Some("auth_failed".to_string()),
                stage: "challenge"
            }
        );
        server.await.unwrap();
    }

    fn ticket_for(
        _client: &DeviceKeypair,
        peer: &DeviceKeypair,
        relay_url: String,
    ) -> RelayGrantTicket {
        let token = URL_SAFE_NO_PAD.encode(b"pipe-token");
        let relay_base_url = relay_url
            .split("/v1/pipe/")
            .next()
            .expect("test relay URL has a base origin")
            .to_string();
        RelayGrantTicket::received_now(
            "acct-test".to_string(),
            relay_base_url,
            true,
            RelayGrant {
                of_seq: None,
                server_seq: DecimalString::new("1").unwrap(),
                pipe_id: PIPE_ID.to_string(),
                relay_url,
                pipe_token: token,
                side: PipeSide::A,
                peer: peer.public().to_hex(),
                issued_at_ms: DecimalString::new("1700000000000").unwrap(),
                expires_at_ms: DecimalString::new("4102444800000").unwrap(),
            },
        )
    }

    fn hello_params(name: &str) -> HelloParams {
        HelloParams {
            max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            keepalive_interval_ms: 1_000,
            incarnation: match name {
                "client" => CLIENT_INCARNATION,
                "peer" => PEER_INCARNATION,
                _ => "d048fd71-7a35-4569-9b42-7743da6fe1c5",
            }
            .to_string(),
            ledger_epoch: format!("ledger-{name}"),
            device_name: name.to_string(),
            features: SUPPORTED_FEATURES
                .iter()
                .map(|feature| (*feature).to_string())
                .collect(),
            connection_attempt_id: None,
        }
    }

    #[tokio::test]
    async fn remote_pair_receipt_does_not_steal_an_ordinary_relay_reconnect() {
        let (dir, store) = attempt_store();
        let mut keys = [
            DeviceKeypair::generate().unwrap(),
            DeviceKeypair::generate().unwrap(),
        ];
        keys.sort_by_key(DeviceKeypair::public);
        let [device, target] = keys;
        let device_key = device.public();
        let target_key = target.public();
        store
            .migrate_profile_verified(&[(device_key, true)])
            .unwrap();
        let db = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        db.execute(
            "INSERT INTO remote_pair_receipts VALUES(?1, zeroblob(16), 1, zeroblob(32), NULL, ?2)",
            rusqlite::params![device_key.to_hex(), fed_core::time::now_ms() + 60_000],
        )
        .unwrap();
        let hub = crate::remote_pair_runtime::RemotePairHub::new(Arc::clone(&store));
        let target = Arc::new(target);
        hub.configure(crate::cpair_runtime::CpairConfig {
            keypair: Arc::clone(&target),
            relay_control: None,
            profile: None,
            shutdown: tokio_util::sync::CancellationToken::new(),
        });
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut ticket = ticket_for(&target, &device, format!("ws://{addr}/v1/pipe/{PIPE_ID}"));
        ticket.grant.side = PipeSide::B;
        assert!(
            hub.redeem(&ticket, device_key).await,
            "the stored receipt also admits a status trial"
        );
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            let challenge = ServerMessage::RelayChallenge(RelayChallenge {
                challenge_id: "01JCHALLENGE000000000000000".into(),
                nonce: "55".repeat(32),
                server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                expires_at_ms: DecimalString::from(4_102_444_800_000),
            });
            ws.send(Message::Text(canonical_json(&challenge).unwrap().into()))
                .await
                .unwrap();
            let hello = ws.next().await.unwrap().unwrap();
            assert!(matches!(
                parse_client_message(hello.to_text().unwrap().as_bytes()),
                Ok(ClientMessage::RelayHello(_))
            ));
            let ready = ServerMessage::RelayReady(RelayReady {
                server_seq: Some(DecimalString::from(2)),
            });
            ws.send(Message::Text(canonical_json(&ready).unwrap().into()))
                .await
                .unwrap();
            let mut carrier = WsCarrier::new(ws);
            let mut noise = initiate(&mut carrier, Arc::new(device.clone()), target_key)
                .await
                .unwrap();
            let hello = exchange_hello(&mut carrier, &mut noise, &hello_params("peer"))
                .await
                .unwrap();
            assert_eq!(hello.peer_incarnation, CLIENT_INCARNATION);
        });
        timeout(Duration::from_secs(30), async {
            let (mut carrier, mut noise) = connect_relay_granted(
                &target,
                device_key,
                &ticket,
                RelayNoiseRole::Responder,
                Some(&store),
                Some(&hub),
            )
            .await
            .unwrap()
            .expect("ordinary Noise carrier");
            let hello = exchange_hello(&mut carrier, &mut noise, &hello_params("client"))
                .await
                .unwrap();
            assert_eq!(hello.peer_incarnation, PEER_INCARNATION);
            server.await.unwrap();
        })
        .await
        .unwrap();
        drop((db, hub, store));
        std::fs::remove_dir_all(dir).unwrap();
    }

    // Setup-stage stamps are written beside the dial, not in its way. Kept in
    // its own file.
    mod stage_stamps {
        include!("rdv_relay_stage_stamp_tests.rs");
    }
}

#[cfg(test)]
#[path = "rdv_relay_w1_09_tests.rs"]
mod w1_09_tests;

// Close reasons and unexpected messages from the relay are reduced to fixed
// names before they reach logs or the store.
#[cfg(test)]
#[path = "rdv_relay_hygiene_tests.rs"]
mod hygiene_tests;

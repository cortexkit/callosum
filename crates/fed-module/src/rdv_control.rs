//! Account-scoped rdv-wire control WebSocket client.
//!
//! This task is deliberately outside every peer session: cloud discovery can
//! add candidates or tombstone a peer, but a control-plane failure must not
//! touch the data-plane SessionDriver or its staleness reaper.

use std::{
    collections::{HashMap, HashSet},
    fmt, fs,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fed_core::{
    identity::PublicKey,
    rdv::{
        canonical_json, is_global_unicast, parse_server_message, prove_hello_context,
        verify_payload_signature, AccountSigningKeyPin, Candidate, CandidateUpdate, ChallengeBody,
        ClientMessage, ConnectAccept, ConnectRequest, DecimalString, EnvelopeVerificationError,
        Hello, HelloPopContext, LanCandidate, LocalTombstoneRecord, PublicCandidate, Refusal,
        RegistryRow, RelayOpen, ServerMessage, SignedPayload, TombstoneAck,
    },
};
use futures_util::{Sink, SinkExt, StreamExt};
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::time::sleep;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{
        client::IntoClientRequest,
        http::header::{AUTHORIZATION, SEC_WEBSOCKET_PROTOCOL},
        Message,
    },
};

use crate::{
    rdv_relay::{RelayControlError, RelayControlReceiver, RelayGrantTicket, RelayOpenRequest},
    runtime::{RendezvousHealth, RendezvousRuntime, Shared},
};

const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const CONTROL_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
const CONTROL_BACKOFF_CAP: Duration = Duration::from_secs(60);
const RDV_SUBPROTOCOL: &str = "rdv-v1";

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

struct SessionState {
    seq: u64,
    local_candidates: Vec<Candidate>,
    requested: HashSet<PublicKey>,
}

impl SessionState {
    fn new() -> Self {
        Self {
            seq: 0,
            local_candidates: Vec::new(),
            requested: HashSet::new(),
        }
    }

    fn next_seq(&mut self) -> Result<DecimalString, ControlError> {
        self.seq += 1;
        DecimalString::new(self.seq.to_string()).map_err(ControlError::Message)
    }
}

struct PendingRelayGrants {
    by_seq: HashMap<
        String,
        (
            PublicKey,
            tokio::sync::oneshot::Sender<Result<RelayGrantTicket, RelayControlError>>,
        ),
    >,
    by_peer: HashMap<PublicKey, String>,
}

impl PendingRelayGrants {
    fn new() -> Self {
        Self {
            by_seq: HashMap::new(),
            by_peer: HashMap::new(),
        }
    }

    fn contains_live_peer(&mut self, peer: PublicKey) -> bool {
        let Some(seq) = self.by_peer.get(&peer).cloned() else {
            return false;
        };
        let closed = self
            .by_seq
            .get(&seq)
            .map(|(_, response)| response.is_closed())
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
        if self.by_peer.contains_key(&request.peer) {
            return Err(request);
        }
        let seq = seq.as_str().to_string();
        self.by_peer.insert(request.peer, seq.clone());
        self.by_seq.insert(seq, (request.peer, request.response));
        Ok(())
    }

    fn grant(&mut self, ticket: RelayGrantTicket) -> Option<RelayGrantTicket> {
        let Ok(peer) = PublicKey::from_hex(&ticket.grant.peer) else {
            return Some(ticket);
        };
        let Some(seq) = self.by_peer.remove(&peer) else {
            return Some(ticket);
        };
        if let Some((_, response)) = self.by_seq.remove(&seq) {
            let _ = response.send(Ok(ticket));
            None
        } else {
            Some(ticket)
        }
    }

    fn refusal(&mut self, refusal: &Refusal) -> bool {
        if refusal.of_type != "relay_open" {
            return false;
        }
        let seq = refusal.of_seq.as_str();
        let Some((peer, response)) = self.by_seq.remove(seq) else {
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
        for (_, (_, response)) in self.by_seq.drain() {
            let _ = response.send(Err(RelayControlError::Disconnected));
        }
        self.by_peer.clear();
    }
}

#[derive(Debug)]
enum ControlError {
    Io(String),
    Protocol(String),
    Message(fed_core::rdv::MessageError),
    AccountKeyMismatch,
    TombstoneNotDurable,
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Protocol(e) => write!(f, "{e}"),
            Self::Message(e) => write!(f, "{e}"),
            Self::AccountKeyMismatch => write!(f, "account signing key mismatch"),
            Self::TombstoneNotDurable => {
                write!(
                    f,
                    "tombstone append was not durable; reconnecting for redelivery"
                )
            }
        }
    }
}

pub fn spawn_control_client(
    shared: Arc<Shared>,
    runtime: Arc<RendezvousRuntime>,
    mut relay_requests: RelayControlReceiver,
) -> Option<tokio::task::JoinHandle<()>> {
    let config = shared.profile.rendezvous.clone()?;
    Some(tokio::spawn(async move {
        let mut backoff = CONTROL_BACKOFF_INITIAL;
        loop {
            if shared.shutdown.is_cancelled() {
                return;
            }
            match run_control_session(
                Arc::clone(&shared),
                Arc::clone(&runtime),
                &config,
                &mut relay_requests,
            )
            .await
            {
                Ok(()) => {
                    shared.health.set_rendezvous(RendezvousHealth::Unreachable);
                    backoff = CONTROL_BACKOFF_INITIAL;
                }
                Err(ControlError::AccountKeyMismatch) => {
                    log::error!(
                        "rendezvous account signing key mismatch; cloud state is locked out until interactive reset"
                    );
                    shared
                        .health
                        .set_rendezvous(RendezvousHealth::AccountKeyMismatch);
                    return;
                }
                Err(e) => {
                    log::warn!("rendezvous control websocket unavailable: {e}");
                    shared.health.set_rendezvous(RendezvousHealth::Unreachable);
                }
            }

            let jitter = 1.0 + (rand_f64() - 0.5) * 0.4;
            let wait = backoff.mul_f64(jitter);
            backoff = (backoff * 2).min(CONTROL_BACKOFF_CAP);
            tokio::select! {
                () = sleep(wait) => {}
                () = shared.shutdown.cancelled() => return,
            }
        }
    }))
}

async fn run_control_session(
    shared: Arc<Shared>,
    runtime: Arc<RendezvousRuntime>,
    config: &fed_core::profile::RendezvousConfig,
    relay_requests: &mut RelayControlReceiver,
) -> Result<(), ControlError> {
    let credential = load_credential(&config.device_token_path).map_err(ControlError::Io)?;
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
        .map_err(|e| ControlError::Protocol(format!("websocket connect: {e}")))?;
    let protocol_ok = response
        .headers()
        .get(SEC_WEBSOCKET_PROTOCOL)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(',').any(|p| p.trim() == RDV_SUBPROTOCOL))
        .unwrap_or(false);
    if !protocol_ok {
        return Err(ControlError::Protocol(
            "rendezvous server did not negotiate rdv-v1".to_string(),
        ));
    }

    let challenge = tokio::time::timeout(CONTROL_CONNECT_TIMEOUT, async {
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
    send_client_message(&mut ws, &hello).await?;
    send_candidate_update(&mut ws, &shared, &mut state).await?;
    shared.health.set_rendezvous(RendezvousHealth::Connected);
    log::info!(
        "rendezvous control-WS connected (account {}), advertised {} local candidate(s)",
        claims.account_id,
        state.local_candidates.len()
    );

    let mut pending_relay = PendingRelayGrants::new();
    loop {
        tokio::select! {
            message = ws.next() => {
                let Some(message) = message else { break; };
                let message = message
                    .map_err(|e| ControlError::Protocol(format!("websocket read: {e}")))?;
                let bytes = match message {
                    Message::Ping(_) | Message::Pong(_) => continue,
                    message => message_bytes(message)?,
                };
                let server = parse_server_message(&bytes).map_err(ControlError::Message)?;
                let context = ControlSessionContext {
                    shared: &shared,
                    runtime: &runtime,
                    config,
                    credential: &credential,
                    claims: &claims,
                };
                handle_server_message(&mut ws, context, &mut state, &mut pending_relay, server)
                    .await?;
            }
            request = relay_requests.recv() => {
                let Some(request) = request else { break; };
                send_relay_open(&mut ws, &mut state, &mut pending_relay, request).await?;
            }
        }
    }
    Ok(())
}

struct ControlSessionContext<'a> {
    shared: &'a Arc<Shared>,
    runtime: &'a Arc<RendezvousRuntime>,
    config: &'a fed_core::profile::RendezvousConfig,
    credential: &'a RendezvousCredential,
    claims: &'a DeviceTokenClaims,
}

async fn handle_server_message<W>(
    ws: &mut W,
    context: ControlSessionContext<'_>,
    state: &mut SessionState,
    pending_relay: &mut PendingRelayGrants,
    server: ServerMessage,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    match server {
        ServerMessage::Signed(raw) => {
            verify_signed_payload(
                &context.credential.account_signing_key,
                &raw.key_id,
                &raw.payload,
                &raw.sig_hex,
            )?;
            let payload: SignedPayload = serde_json::from_value(raw.payload)
                .map_err(|e| ControlError::Protocol(format!("signed payload parse: {e}")))?;
            handle_signed_payload(ws, context.shared, context.runtime, state, payload).await?;
        }
        ServerMessage::Refusal(refusal) => {
            if !pending_relay.refusal(&refusal) {
                log::warn!(
                    "rendezvous refused {} seq {} with {}: {}",
                    refusal.of_type,
                    refusal.of_seq.as_str(),
                    refusal.code,
                    refusal.message
                );
            }
            if refusal.code == "rendezvous_unreachable" {
                context
                    .shared
                    .health
                    .set_rendezvous(RendezvousHealth::Unreachable);
            }
        }
        ServerMessage::RelayGrant(grant) => {
            let ticket = RelayGrantTicket {
                account_id: context.claims.account_id.clone(),
                relay_base_url: context.config.relay_base_url.clone(),
                allow_insecure_relay: context.config.allow_insecure_relay,
                grant,
            };
            if let Some(ticket) = pending_relay.grant(ticket) {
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
        SignedPayload::RegistrySnapshot(snapshot) => {
            for row in snapshot.devices {
                apply_registry_row(ws, shared, runtime, state, row).await?;
            }
        }
        SignedPayload::RegistryDelta(delta) => {
            apply_registry_row(ws, shared, runtime, state, delta.device).await?;
        }
        SignedPayload::ConnectOffer(offer) => {
            let pubkey = PublicKey::from_hex(&offer.from).map_err(|e| {
                ControlError::Protocol(format!("connect_offer.from is not a public key: {e}"))
            })?;
            runtime
                .apply_live_candidates(pubkey, offer.candidates.clone())
                .await;
            let accept = ClientMessage::ConnectAccept(ConnectAccept {
                seq: state.next_seq()?,
                offer_nonce: offer.offer_nonce,
                candidates: state.local_candidates.clone(),
            });
            send_client_message(ws, &accept).await?;
        }
        SignedPayload::ConnectAccepted(accepted) => {
            let pubkey = PublicKey::from_hex(&accepted.from).map_err(|e| {
                ControlError::Protocol(format!("connect_accepted.from is not a public key: {e}"))
            })?;
            runtime
                .apply_live_candidates(pubkey, accepted.candidates)
                .await;
        }
        SignedPayload::DeviceJoined(joined) => {
            apply_registry_row(ws, shared, runtime, state, joined.device).await?;
        }
        SignedPayload::Tombstone(tombstone) => {
            let record = LocalTombstoneRecord {
                x25519_pubkey_hex: tombstone.x25519_pubkey_hex.clone(),
                enrollment_id: tombstone.enrollment_id,
                generation: tombstone.generation.clone(),
                issued_at_ms: tombstone.issued_at_ms,
            };
            if !runtime.apply_tombstone(&record).await {
                return Err(ControlError::TombstoneNotDurable);
            }
            let ack = ClientMessage::TombstoneAck(TombstoneAck {
                seq: state.next_seq()?,
                x25519_pubkey_hex: tombstone.x25519_pubkey_hex,
                generation: tombstone.generation,
            });
            send_client_message(ws, &ack).await?;
        }
        SignedPayload::ResyncRequired(_) => {
            log::warn!("rendezvous requested resync; waiting for the next snapshot");
        }
    }
    Ok(())
}

async fn apply_registry_row<W>(
    ws: &mut W,
    shared: &Arc<Shared>,
    runtime: &Arc<RendezvousRuntime>,
    state: &mut SessionState,
    row: RegistryRow,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let pubkey = PublicKey::from_hex(&row.x25519_pubkey_hex)
        .map_err(|e| ControlError::Protocol(format!("registry row has invalid public key: {e}")))?;
    if pubkey == shared.keypair.public() {
        state.local_candidates = row.candidates;
        return Ok(());
    }
    log::info!(
        "rendezvous discovered peer {} with {} candidate(s)",
        pubkey.fingerprint(),
        row.candidates.len()
    );
    runtime.apply_registry_row(&row).await;
    if lower_pubkey_initiates(shared.keypair.public(), pubkey) && state.requested.insert(pubkey) {
        let request = ClientMessage::ConnectRequest(ConnectRequest {
            seq: state.next_seq()?,
            to: row.x25519_pubkey_hex,
            offer_nonce: mint_offer_nonce(),
        });
        send_client_message(ws, &request).await?;
    }
    Ok(())
}

async fn send_candidate_update<W>(
    ws: &mut W,
    shared: &Arc<Shared>,
    state: &mut SessionState,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let (listen_port, lan_candidates, public_candidates) = local_candidate_advertisement(shared);
    let update = ClientMessage::CandidateUpdate(CandidateUpdate {
        seq: state.next_seq()?,
        listen_port: DecimalString::new(listen_port.to_string()).map_err(ControlError::Message)?,
        lan_candidates,
        public_candidates,
    });
    send_client_message(ws, &update).await
}

fn local_candidate_advertisement(
    shared: &Shared,
) -> (u16, Vec<LanCandidate>, Vec<PublicCandidate>) {
    let Some(addr) = shared.profile.listen_addr.as_deref() else {
        return (0, Vec::new(), Vec::new());
    };
    let Ok(socket) = addr.parse::<SocketAddr>() else {
        return (0, Vec::new(), Vec::new());
    };
    let mut lan = Vec::new();
    let mut public = Vec::new();
    if is_lan_advertisable(socket.ip()) {
        lan.push(LanCandidate {
            addr: socket.to_string(),
        });
    }
    if is_global_unicast(socket.ip()) {
        public.push(PublicCandidate {
            addr: socket.to_string(),
        });
    }
    (socket.port(), lan, public)
}

fn is_lan_advertisable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_unspecified() && (v4.is_private() || v4.is_link_local()),
        IpAddr::V6(v6) => !v6.is_unspecified() && v6.is_unicast_link_local(),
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
        other => ControlError::Protocol(format!("bad signed rendezvous message: {other}")),
    })
}

async fn send_client_message<W>(ws: &mut W, message: &ClientMessage) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let text = canonical_json(message).map_err(ControlError::Message)?;
    ws.send(Message::Text(text.into()))
        .await
        .map_err(|e| ControlError::Protocol(format!("websocket write: {e}")))
}

fn message_bytes(message: Message) -> Result<Vec<u8>, ControlError> {
    match message {
        Message::Text(text) => Ok(text.to_string().into_bytes()),
        Message::Binary(bytes) => Ok(bytes.to_vec()),
        Message::Ping(_) | Message::Pong(_) => Ok(Vec::new()),
        Message::Close(_) => Err(ControlError::Protocol("websocket closed".to_string())),
        Message::Frame(_) => Ok(Vec::new()),
    }
}

pub fn load_credential(path: &Path) -> Result<RendezvousCredential, String> {
    check_secret_file_permissions(path)?;
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("could not read rendezvous token '{}': {e}", path.display()))?;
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
            "rendezvous token '{}' is missing account_signing_key; rerun ck fed login",
            path.display()
        ))
    }
}

pub fn write_credential(path: &Path, credential: &RendezvousCredential) -> Result<(), String> {
    let rendered = serde_json::to_vec_pretty(credential)
        .map_err(|e| format!("rendezvous credential serialization failed: {e}"))?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("could not create '{}': {e}", parent.display()))?;
        }
    }
    let temp = path.with_extension("tmp-fed-rdv");
    {
        let mut options = fs::OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        use std::io::Write as _;
        let mut file = options
            .open(&temp)
            .map_err(|e| format!("could not create '{}': {e}", temp.display()))?;
        file.write_all(&rendered)
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("could not write '{}': {e}", temp.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("could not chmod '{}': {e}", temp.display()))?;
    }
    fs::rename(&temp, path).map_err(|e| {
        format!(
            "could not replace '{}' with '{}': {e}",
            path.display(),
            temp.display()
        )
    })
}

fn check_secret_file_permissions(path: &Path) -> Result<(), String> {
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

fn decode_device_token_claims(token: &str) -> Result<DeviceTokenClaims, ControlError> {
    let (body, _) = token
        .split_once('.')
        .ok_or_else(|| ControlError::Protocol("invalid device token shape".to_string()))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(body.as_bytes())
        .map_err(|e| ControlError::Protocol(format!("invalid device token body: {e}")))?;
    let claims: DeviceTokenClaims = serde_json::from_slice(&bytes)
        .map_err(|e| ControlError::Protocol(format!("invalid device token claims: {e}")))?;
    let _ = claims.expires_at_ms.as_str();
    Ok(claims)
}

fn mint_offer_nonce() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill(&mut bytes);
    hex::encode(bytes)
}

fn rand_f64() -> f64 {
    rand::rng().random()
}

fn lower_pubkey_initiates(local: PublicKey, peer: PublicKey) -> bool {
    fed_core::rdv::lower_pubkey_initiates(local, peer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        convert::Infallible,
        path::PathBuf,
        pin::Pin,
        task::{Context, Poll},
    };

    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use fed_core::{
        identity::DeviceKeypair,
        profile::Profile,
        rdv::{
            parse_client_message, AccountSigningKeyPair, HelloChallenge, SignedEnvelope, Tombstone,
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
        runtime::{build_runtimes_with_control, HealthState},
        store::{FaultPoint, FedStore},
        subc::{CatalogClient, ConsumerDispatchShared},
    };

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

    fn test_runtime(tag: &str) -> (PathBuf, Arc<Shared>, Arc<RendezvousRuntime>) {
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
        let profile = Profile::parse(
            r#"{
              "device_key_path": "/tmp/fed-rdv-control.key",
              "peers": []
            }"#,
            keypair.public(),
        )
        .unwrap();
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
        let shared = Arc::new(Shared {
            keypair,
            profile,
            store,
            catalog: CatalogClient::new(&root.join("missing-connection.json")),
            dispatch: ConsumerDispatchShared::disconnected(),
            relay_control: None,
            connection_file: root.join("missing-connection.json"),
            own_module_id: "fed-rdv-control-test".to_string(),
            health: Arc::new(HealthState::default()),
            shutdown: CancellationToken::new(),
        });
        let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
        (root, shared, runtime)
    }

    fn signed_tombstone(account_key: &AccountSigningKeyPair, peer: PublicKey) -> ServerMessage {
        let payload = SignedPayload::Tombstone(Tombstone {
            server_seq: DecimalString::new("7").unwrap(),
            x25519_pubkey_hex: peer.to_hex(),
            enrollment_id: "enrollment-test".to_string(),
            generation: DecimalString::new("3").unwrap(),
            issued_at_ms: DecimalString::new("1700000000000").unwrap(),
        });
        ServerMessage::Signed(
            SignedEnvelope::sign(payload, account_key)
                .unwrap()
                .to_raw()
                .unwrap(),
        )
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
        handle_server_message(
            sink,
            context,
            &mut SessionState::new(),
            &mut PendingRelayGrants::new(),
            signed_tombstone(account_key, peer),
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

    fn rendezvous_unreachable_frame() -> Message {
        let refusal = Refusal {
            server_seq: DecimalString::new("1").unwrap(),
            of_type: "candidate_update".to_string(),
            of_seq: DecimalString::new("2").unwrap(),
            code: "rendezvous_unreachable".to_string(),
            message: "test refusal".to_string(),
            retry_after_ms: None,
        };
        Message::Text(
            canonical_json(&ServerMessage::Refusal(refusal))
                .unwrap()
                .into(),
        )
    }

    async fn assert_control_frame_is_skipped(tag: &str, frame: Message) {
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [9; 32]);
        let (root, shared, runtime) = test_runtime(tag);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let config =
            control_test_config(&root, &shared, &account_key, listener.local_addr().unwrap());
        let (_relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_hdr_async(stream, negotiate_rdv_subprotocol)
                .await
                .unwrap();
            let _ = ws.send(hello_challenge_frame()).await;
            for _ in 0..2 {
                let _ = timeout(std::time::Duration::from_secs(1), ws.next()).await;
            }
            let _ = ws.send(frame).await;
            let _ = ws.send(rendezvous_unreachable_frame()).await;
            let _ = timeout(std::time::Duration::from_secs(1), ws.next()).await;
            let _ = ws.send(Message::Close(None)).await;
        });

        let result = timeout(
            CONTROL_CONNECT_TIMEOUT * 2,
            run_control_session(
                Arc::clone(&shared),
                Arc::clone(&runtime),
                &config,
                &mut relay_requests,
            ),
        )
        .await
        .expect("control session should not hang after receiving a control frame");
        if let Err(error) = result {
            assert!(
                matches!(error, ControlError::Protocol(ref message) if message == "websocket closed"),
                "the server closed only after the refusal data frame: {error:?}"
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

    #[tokio::test]
    async fn first_challenge_read_times_out() {
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [9; 32]);
        let (root, shared, runtime) = test_runtime("hello-timeout");
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let config =
            control_test_config(&root, &shared, &account_key, listener.local_addr().unwrap());
        let (_relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_hdr_async(stream, negotiate_rdv_subprotocol)
                .await
                .unwrap();
            let _ = timeout(CONTROL_CONNECT_TIMEOUT * 2, ws.next()).await;
        });

        let error = timeout(
            CONTROL_CONNECT_TIMEOUT * 2,
            run_control_session(
                Arc::clone(&shared),
                Arc::clone(&runtime),
                &config,
                &mut relay_requests,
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
}

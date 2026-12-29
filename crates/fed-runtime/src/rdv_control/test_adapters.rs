//! Keep the daemon's socket and storage fixtures pointed at the production engine.

pub(super) use super::spawn_control_client as spawn_control_client_with_renewal;
use super::*;
use cortexkit_fed_client::control::probes;
pub(super) use cortexkit_fed_client::control::probes::{
    authenticate_signed_payload, backoff_after_session, control_connect_error, is_dial_only_row,
    log_dropped_registry_rows, lower_pubkey_initiates, message_bytes, mint_offer_nonce,
    negotiated_rdv_subprotocol, parse_control_signed_payload, registry_self_row_capabilities,
    send_candidate_update, send_next_connect_retry, send_relay_open,
    unanswered_request_retry_delay, verify_signed_payload, write_control_message,
    ConsecutiveDeterministicRefusal, ControlSocketLiveness, CursorAction, DeviceTokenClaims,
    FrameDigest, GrantRoute, ParsedSignedPayload, PendingRelayGrants, RelayOpenRequest,
    SessionState, ACK_OUTBOX_POLL_INTERVAL, CANDIDATE_KEEPALIVE_INTERVAL, CONNECT_RETRY_PACE,
    CONTROL_BACKOFF_CAP, CONTROL_BACKOFF_INITIAL, CONTROL_CHALLENGE_TIMEOUT,
    CONTROL_CONNECT_TIMEOUT, CONTROL_HEALTHY_SESSION, CONTROL_PING_INTERVAL,
    CONTROL_PONG_STALENESS, CONTROL_WRITE_TIMEOUT, DETERMINISTIC_REFUSAL_THRESHOLD,
    QR_BINDING_COMPUTATIONS, RDV_SUBPROTOCOL, REQUEST_RETRY_TTL, SELF_ROW_ECHO_TIMEOUT,
    SERVER_CURSOR_WINDOW, UNANSWERED_REQUEST_BACKOFF_CAP,
};
pub(super) use fed_core::rdv::message::{MAX_LAN_CANDIDATES, MAX_PUBLIC_CANDIDATES};
pub(super) use fed_core::rdv::{
    canonical_json, parse_server_message, CandidateUpdate, ChallengeBody, ClientMessage,
    ConnectAccept, ConnectRequest, MessageError, ServerMessage,
};
pub(super) use futures_util::{Sink, Stream, StreamExt};
pub(super) use rand::Rng;
pub(super) use serde_json::Value;
pub(super) use std::collections::VecDeque;
pub(super) use tokio::time::{sleep, sleep_until};
pub(super) use tokio_tungstenite::tungstenite::{
    http::header::SEC_WEBSOCKET_PROTOCOL, protocol::frame::coding::CloseCode, Message,
};

pub(super) struct ControlSessionContext<'a> {
    pub(super) shared: &'a Arc<Shared>,
    pub(super) runtime: &'a RendezvousRuntime,
    pub(super) config: &'a RendezvousConfig,
    pub(super) credential: &'a RendezvousCredential,
    pub(super) claims: &'a DeviceTokenClaims,
}

fn client<'a>(
    shared: &Arc<Shared>,
    config: &'a RendezvousConfig,
    host: &'a CallosumControl<'a>,
) -> ControlClient<'a, CallosumControl<'a>> {
    ControlClient::new(
        config,
        host.shared.keypair.as_ref(),
        host.shared.keypair.as_ref(),
        Arc::new(CallosumCredentials(Arc::clone(shared))),
        host,
        &host.shared.shutdown,
    )
}

pub(super) async fn run_control_session_with_health(
    shared: Arc<Shared>,
    runtime: Arc<RendezvousRuntime>,
    config: &RendezvousConfig,
    relay_requests: &mut RelayControlReceiver,
    candidate_updates: &mut watch::Receiver<CandidateSet>,
    _healthy_since: &mut Option<Instant>,
) -> Result<(), ControlError> {
    let host = CallosumControl {
        shared: &shared,
        runtime: &runtime,
    };
    client(&shared, config, &host)
        .run_once(relay_requests, Some(candidate_updates))
        .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_authenticated_control_session<W, E>(
    ws: &mut W,
    shared: &Arc<Shared>,
    runtime: &RendezvousRuntime,
    config: &RendezvousConfig,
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
    let host = CallosumControl { shared, runtime };
    probes::run_authenticated_control_session(
        ws,
        &client(shared, config, &host),
        &control_credential(credential.clone()),
        claims,
        challenge,
        reconnect_generation,
        relay_requests,
        Some(candidate_updates),
        healthy_since,
    )
    .await
}

pub(super) async fn handle_server_message<W>(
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
    let host = CallosumControl {
        shared: context.shared,
        runtime: context.runtime,
    };
    let client = client(context.shared, context.config, &host);
    let credential = control_credential(context.credential.clone());
    probes::handle_server_message(
        ws,
        probes::ControlSessionContext {
            client: &client,
            credential: &credential,
            claims: context.claims,
            serving: true,
        },
        state,
        pending_relay,
        server,
        bytes,
    )
    .await
}

pub(super) async fn process_control_message<W, E>(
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
    let host = CallosumControl {
        shared: context.shared,
        runtime: context.runtime,
    };
    let client = client(context.shared, context.config, &host);
    let credential = control_credential(context.credential.clone());
    probes::process_control_message(
        ws,
        probes::ControlSessionContext {
            client: &client,
            credential: &credential,
            claims: context.claims,
            serving: true,
        },
        state,
        pending_relay,
        liveness,
        message,
    )
    .await
}

pub(super) async fn handle_signed_payload<W>(
    ws: &mut W,
    shared: &Arc<Shared>,
    runtime: &RendezvousRuntime,
    state: &mut SessionState,
    payload: SignedPayload,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let host = CallosumControl { shared, runtime };
    probes::handle_signed_payload(
        ws,
        &host,
        shared.keypair.public(),
        true,
        state,
        payload,
        None,
    )
    .await
}

pub(super) async fn retry_pending_candidates<W>(
    ws: &mut W,
    shared: &Arc<Shared>,
    runtime: &RendezvousRuntime,
    state: &mut SessionState,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    probes::retry_pending_candidates(ws, &CallosumControl { shared, runtime }, state).await
}

pub(super) async fn flush_pending_candidates<W>(
    ws: &mut W,
    shared: &Arc<Shared>,
    runtime: &RendezvousRuntime,
    state: &mut SessionState,
    peer: PublicKey,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    probes::flush_pending_candidates(ws, &CallosumControl { shared, runtime }, state, peer).await
}

pub(super) async fn drain_ack_outbox<W>(
    ws: &mut W,
    shared: &Arc<Shared>,
    state: &mut SessionState,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    probes::write_join_acks(ws, state, read_join_ack_outbox(shared).await?).await
}

pub(super) async fn route_relay_grant<C>(
    pending: &mut PendingRelayGrants,
    ticket: RelayGrantTicket,
    of_seq: Option<&str>,
    capture_receipt: C,
) -> Result<Option<RelayGrantTicket>, ControlError>
where
    C: FnOnce(&mut RelayGrantTicket) + Send + 'static,
{
    probes::route_relay_grant_with(pending, ticket, of_seq, |mut ticket| async move {
        blocking_control_unit(move || {
            capture_receipt(&mut ticket);
            ticket
        })
        .await
    })
    .await
}

struct FixtureCredentials(Arc<crate::secret_source::SecretSource>);

impl ControlCredentials for FixtureCredentials {
    fn credential(&self) -> Result<ControlCredential, ControlError> {
        self.0
            .authentication_credential()
            .map(control_credential)
            .map_err(ControlError::LocalCredential)
    }

    fn current_token(&self) -> Result<String, ControlError> {
        self.0.token().map_err(ControlError::LocalCredential)
    }
}

pub(super) async fn resume_after_credential_expired(
    renewal: &Renewal,
    secrets: &Arc<crate::secret_source::SecretSource>,
    shutdown: &CancellationToken,
) -> bool {
    let credentials: Arc<dyn ControlCredentials> =
        Arc::new(FixtureCredentials(Arc::clone(secrets)));
    probes::resume_after_credential_expired(renewal, &credentials, shutdown).await
}

pub(super) fn maybe_announce_capabilities(
    state: &mut SessionState,
    current: &[String],
    control_url: &str,
    token: &str,
    shutdown: &CancellationToken,
) -> Option<tokio::task::JoinHandle<()>> {
    if state.capability_update_checked {
        return None;
    }
    state.capability_update_checked = true;
    announce_capabilities(current, control_url, token, shutdown)
}

pub(super) fn record_control_failure_health(
    tracker: &mut ConsecutiveDeterministicRefusal,
    health: &crate::runtime::HealthState,
    error: &ControlError,
) -> bool {
    if matches!(error, ControlError::LocalCredential(_)) {
        health.set_rendezvous_credential_error(true);
    }
    let deterministic = tracker.observe(error);
    health.set_rendezvous(if deterministic {
        RendezvousHealth::Refused
    } else {
        RendezvousHealth::Unreachable
    });
    deterministic
}

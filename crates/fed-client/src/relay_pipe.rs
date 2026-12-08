//! Opening the data carrier shared by ordinary and pairing relay sessions.

use crate::control::RelayGrantTicket;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fed_core::{
    identity::{CloudSigner, IdentityProvider, ProviderError, PublicKey},
    rdv::{
        canonical_json, parse_server_message, prove_relay_context, ChallengeBody, ClientMessage,
        MessageError, RelayChallenge, RelayHello, RelayPopContext, RelayReady, ServerMessage,
    },
    transport::{initiate, NoiseSession, TransportError, WsCarrier, MAX_NOISE_MESSAGE},
};
use futures_util::{SinkExt, StreamExt};
use std::{fmt, net::IpAddr, sync::Arc, time::Duration};
use tokio::{net::TcpStream, time::Instant};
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

// High-latency routes need more than a single 3 s round trip; grant expiry
// still bounds the dial through setup_stage_deadline.
pub const RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const RELAY_POP_TIMEOUT: Duration = Duration::from_secs(5);
const RELAY_READY_TIMEOUT_CAP: Duration = Duration::from_secs(60);
const RELAY_MAX_WS_RECORD_SIZE: usize = MAX_NOISE_MESSAGE + 4;

pub(crate) type RelayWebSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;
/// A duplex Noise record carrier on a rendezvous relay websocket.
pub type RelayCarrier = WsCarrier<RelayWebSocket>;

/// Failure to open an authenticated relay carrier or run Noise over it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayDialError {
    /// Invalid relay coordinates, peer, or grant lifetime.
    BadGrant(String),
    /// Websocket connection or I/O failure.
    WebSocket(String),
    /// Unexpected or malformed relay control message.
    Protocol(String),
    /// The relay stopped because the account can no longer be used.
    Terminal(crate::renewal::TerminalReason),
    /// Relay ended the pipe.
    RelayClosed {
        /// Websocket status code, when present.
        code: Option<u16>,
        /// A protocol close reason such as `retired` or `consumed`. Any other
        /// non-empty reason reads `unrecognized` so server text cannot leak
        /// into diagnostics.
        reason: Option<String>,
        /// Setup phase in which the pipe was closed.
        stage: &'static str,
    },
    /// No ready message before the grant deadline.
    ReadyTimeout,
    /// Invalid proof-of-possession inputs.
    Pop(String),
    /// Noise handshake failed or was refused.
    Noise(String),
    /// The identity provider failed during Noise.
    NoiseProvider(ProviderError),
    /// A key provider failed during proof of possession.
    PopProvider(ProviderError),
}

impl fmt::Display for RelayDialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadGrant(message) => write!(f, "bad relay grant: {message}"),
            Self::WebSocket(message) => write!(f, "relay websocket: {message}"),
            Self::Protocol(message) => write!(f, "relay protocol: {message}"),
            Self::Terminal(reason) => write!(f, "relay account credential stopped: {reason:?}"),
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

impl std::error::Error for RelayDialError {}

/// A relay open phase observable by a host's diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayPipeStage {
    /// The websocket upgrade completed.
    PipeOpen,
    /// The relay accepted the proof and both endpoints can exchange Noise records.
    Ready,
}

/// Redeem the grant for the named peer through relay_ready, without starting Noise.
/// The caller must apply purpose-specific admission immediately before calling.
/// The stage observer must not block: the grant's deadline continues to run.
pub async fn open_relay_pipe(
    identity: &dyn IdentityProvider,
    signer: &dyn CloudSigner,
    peer: PublicKey,
    ticket: &RelayGrantTicket,
    observe: impl FnMut(RelayPipeStage),
) -> Result<RelayCarrier, RelayDialError> {
    let grant_peer = PublicKey::from_hex(&ticket.grant().peer)
        .map_err(|e| RelayDialError::BadGrant(format!("grant peer is not a public key: {e}")))?;
    if grant_peer != peer {
        return Err(RelayDialError::BadGrant(
            "grant peer does not match the requested peer".into(),
        ));
    }
    let deadline = relay_setup_deadline(ticket)?;
    // Keep the WebSocket handshake state out of the account-fence select and
    // the futures that await pipe setup. Moving those futures in debug builds
    // can otherwise exhaust the smaller stack on Windows threads.
    let connect = Box::pin(connect_relay_carrier_with_ready_deadline(
        identity, signer, ticket, deadline, observe,
    ));
    #[cfg(feature = "daemon-host")]
    if let Some(lifetime) = &ticket.lifetime {
        use crate::renewal::TerminalReason;
        let result = tokio::select! {
            biased;
            () = lifetime.fence.cancelled() => return Err(RelayDialError::Terminal(TerminalReason::AccountDeleted)),
            result = connect => result,
        };
        return match result {
            Ok(mut carrier) => {
                let terminal = lifetime.terminal.clone();
                carrier.bind_close_fence(
                    lifetime.fence.clone().cancelled_owned(),
                    4011,
                    move |code| {
                        if let Some(reason) = TerminalReason::from_close_code(code) {
                            terminal(reason);
                        }
                    },
                );
                Ok(carrier)
            }
            Err(error) => {
                if let RelayDialError::Terminal(reason) = &error {
                    (lifetime.terminal)(reason.clone());
                }
                Err(error)
            }
        };
    }
    connect.await
}

pub fn relay_pipe_url(ticket: &RelayGrantTicket) -> Result<String, RelayDialError> {
    let pinned: Uri = ticket
        .relay_base_url()
        .parse()
        .map_err(|e| RelayDialError::BadGrant(format!("bad pinned relay base URL: {e}")))?;
    let granted: Uri = ticket
        .grant()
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
        "ws" if ticket.allow_insecure_relay() => {}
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

    if !valid_relay_pipe_id(&ticket.grant().pipe_id) {
        return Err(RelayDialError::BadGrant(
            "pipe_id must be a valid ULID".to_string(),
        ));
    }

    let expected_path = format!("/v1/pipe/{}", ticket.grant().pipe_id);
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
        ticket.grant().pipe_id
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

pub fn relay_setup_deadline(ticket: &RelayGrantTicket) -> Result<Instant, RelayDialError> {
    let expires_at_ms = ticket
        .grant()
        .expires_at_ms
        .parse_u64()
        .map_err(|e| RelayDialError::BadGrant(format!("invalid expires_at_ms: {e}")))?;
    let issued_at_ms = ticket
        .grant()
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
    Ok(ticket.receipt().received_at() + lifetime)
}

pub fn setup_stage_deadline(
    grant_deadline: Instant,
    stage_started_at: Instant,
    cap: Duration,
) -> Instant {
    grant_deadline.min(stage_started_at + cap)
}

pub fn relay_pop_deadline(grant_deadline: Instant, websocket_opened_at: Instant) -> Instant {
    setup_stage_deadline(grant_deadline, websocket_opened_at, RELAY_POP_TIMEOUT)
}

pub fn relay_websocket_config() -> WebSocketConfig {
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(RELAY_MAX_WS_RECORD_SIZE);
    config.max_frame_size = Some(RELAY_MAX_WS_RECORD_SIZE);
    config
}

pub async fn connect_relay_carrier_with_ready_deadline(
    identity: &dyn IdentityProvider,
    signer: &dyn CloudSigner,
    ticket: &RelayGrantTicket,
    ready_deadline: Instant,
    mut observe: impl FnMut(RelayPipeStage),
) -> Result<RelayCarrier, RelayDialError> {
    let relay_pipe_url = relay_pipe_url(ticket)?;
    let raw_token = URL_SAFE_NO_PAD
        .decode(ticket.grant().pipe_token.as_bytes())
        .map_err(|e| RelayDialError::BadGrant(format!("pipe_token is not base64url: {e}")))?;
    let mut request = relay_pipe_url
        .into_client_request()
        .map_err(|e| RelayDialError::BadGrant(format!("bad constructed relay URL: {e}")))?;
    request.headers_mut().insert(
        AUTHORIZATION,
        format!("Bearer {}", ticket.grant().pipe_token)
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
    observe(RelayPipeStage::PipeOpen);

    let challenge =
        tokio::time::timeout_at(pop_deadline, read_relay_challenge(&mut ws, pop_deadline))
            .await
            .map_err(|_| RelayDialError::Protocol("relay challenge timeout".to_string()))??;
    let challenge_body = ChallengeBody {
        challenge_id: challenge.challenge_id.clone(),
        nonce: challenge.nonce.clone(),
        server_eph_x25519_pubkey: challenge.server_eph_x25519_pubkey.clone(),
        expires_at_ms: challenge.expires_at_ms.clone(),
    };
    let context = RelayPopContext::new(
        identity,
        ticket.account_id().to_owned(),
        ticket.grant().pipe_id.clone(),
        ticket.grant().side,
        &raw_token,
        &challenge_body,
    );
    let proof = prove_relay_context(identity, signer, &context).map_err(|e| match e {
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

    tokio::time::timeout_at(ready_deadline, read_relay_ready(&mut ws, ready_deadline))
        .await
        .map_err(|_| RelayDialError::ReadyTimeout)??;
    observe(RelayPipeStage::Ready);

    Ok(WsCarrier::new(ws))
}

async fn read_relay_challenge(
    ws: &mut RelayWebSocket,
    deadline: Instant,
) -> Result<RelayChallenge, RelayDialError> {
    let bytes = read_relay_server_message(ws, "challenge", "relay_challenge", deadline).await?;
    match parse_server_message(&bytes).map_err(|e| RelayDialError::Protocol(e.to_string()))? {
        ServerMessage::RelayChallenge(challenge) => Ok(challenge),
        other => Err(RelayDialError::Protocol(format!(
            "expected relay_challenge, got {}",
            server_message_type(&other)
        ))),
    }
}

async fn read_relay_ready(
    ws: &mut RelayWebSocket,
    deadline: Instant,
) -> Result<RelayReady, RelayDialError> {
    let bytes = read_relay_server_message(ws, "ready", "relay_ready", deadline).await?;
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

/// Keep only fixed protocol close reasons in logs and stored diagnostics.
/// The server can send arbitrary text here, which may contain credentials;
/// the close code remains available even when the text is unrecognized.
pub fn known_close_reason(reason: &str) -> Option<&'static str> {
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
    deadline: Instant,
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
                let code = frame.as_ref().map(|frame| u16::from(frame.code));
                if let Some(reason) = code.and_then(crate::renewal::TerminalReason::from_close_code)
                {
                    return Err(RelayDialError::Terminal(reason));
                }
                return Err(RelayDialError::RelayClosed {
                    code,
                    reason: frame.and_then(|frame| {
                        known_close_reason(frame.reason.as_str()).map(str::to_string)
                    }),
                    stage,
                });
            }
            // Tungstenite queued an automatic pong. Flushing it shares the
            // original stage deadline instead of granting more time per ping.
            Message::Ping(_) => tokio::time::timeout_at(deadline, ws.flush())
                .await
                .map_err(|_| {
                    if stage == "challenge" {
                        RelayDialError::Protocol("relay challenge timeout".into())
                    } else {
                        RelayDialError::ReadyTimeout
                    }
                })?
                .map_err(|error| {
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

/// Authenticate the expected peer as initiator on an already opened ordinary relay.
pub async fn initiate_relay_noise(
    carrier: &mut RelayCarrier,
    identity: Arc<dyn IdentityProvider>,
    peer: PublicKey,
) -> Result<NoiseSession, RelayDialError> {
    initiate(carrier, identity, peer)
        .await
        .map_err(map_relay_noise_error)
}

/// Preserve provider errors and relay close codes from the Noise exchange.
pub fn map_relay_noise_error(error: TransportError) -> RelayDialError {
    match error {
        TransportError::WsClosed { code } => code
            .and_then(crate::renewal::TerminalReason::from_close_code)
            .map_or(
                RelayDialError::RelayClosed {
                    code,
                    reason: None,
                    stage: "noise",
                },
                RelayDialError::Terminal,
            ),
        TransportError::Provider(error) => RelayDialError::NoiseProvider(error),
        other => RelayDialError::Noise(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fed_core::{
        identity::DeviceKeypair,
        rdv::{DecimalString, PipeSide, RelayGrant},
    };
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn relay_prefers_hybrid_tls_with_x25519_fallback() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("wss://{}", listener.local_addr().unwrap());
        let pipe_id = "01JTESTREAYZPJPE0000000000";
        let key = DeviceKeypair::generate().unwrap();
        let ticket = RelayGrantTicket::received_now(
            "test-account".into(),
            origin.clone(),
            false,
            RelayGrant {
                of_seq: None,
                server_seq: DecimalString::new("1").unwrap(),
                pipe_id: pipe_id.into(),
                relay_url: format!("{origin}/v1/pipe/{pipe_id}"),
                pipe_token: URL_SAFE_NO_PAD.encode(b"relay-test-token"),
                side: PipeSide::A,
                peer: key.public().to_hex(),
                issued_at_ms: DecimalString::new("1").unwrap(),
                expires_at_ms: DecimalString::new("60001").unwrap(),
            },
        );
        let dial = connect_relay_carrier_with_ready_deadline(
            &key,
            &key,
            &ticket,
            relay_setup_deadline(&ticket).unwrap(),
            |_| {},
        );
        let (_, result) = tokio::join!(
            crate::hybrid_tls::assert_loopback_client_hello(listener),
            dial
        );
        assert!(matches!(result, Err(RelayDialError::WebSocket(_))));
    }
}

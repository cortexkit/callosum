//! Shared outbound connection and ordinary hello mechanics.

use std::{future::Future, io, sync::Arc, time::Duration};

use async_trait::async_trait;
use fed_core::{
    frame::HelloAnnouncement,
    identity::{IdentityProvider, PublicKey},
    session::{
        exchange_hello_announcing_checked, exchange_leaf_hello, send_hello_refusal_bye, HelloError,
        HelloParams, HelloWriteFence, NegotiatedSession,
    },
    share::SessionKind,
    transport::{initiate, NoiseSession, TransportError},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};

use crate::control::{RelayControlError, RelayControlHandle, RelayGrantTicket};

/// Timeout for each direct socket connect and its Noise handshake.
pub const DIRECT_CANDIDATE_BUDGET: Duration = Duration::from_secs(2);
const RELAY_GRANT_BUDGET: Duration = Duration::from_secs(5);

/// Initial delay for attempts to reconnect an ordinary peer.
pub const DIAL_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
/// Maximum base reconnect delay, before jitter.
pub(crate) const DIAL_BACKOFF_CAP: Duration = Duration::from_secs(60);

/// Apply the ordinary peer retry jitter, and advance the caller's base delay.
pub fn next_dial_delay(base: &mut Duration, cap: Duration) -> Duration {
    let delay = base.mul_f64(1.0 + (rand::random::<f64>() - 0.5) * 0.4);
    *base = (*base * 2).min(cap);
    delay
}

/// Failure to acquire an ordinary outbound transport.
#[derive(Debug)]
pub enum DialError {
    /// The peer is not admitted at the current network boundary.
    NotAdmitted,
    /// The TCP connection could not be opened.
    Connect(io::Error),
    /// The Noise exchange failed.
    Noise(TransportError),
    /// A direct socket connect or Noise exchange expired.
    DirectTimeout,
    /// The control connection could not supply a grant.
    Grant(RelayControlError),
}

impl std::fmt::Display for DialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAdmitted => f.write_str("peer not admitted"),
            Self::Connect(err) => write!(f, "direct connect: {err}"),
            Self::Noise(err) => write!(f, "direct Noise handshake: {err}"),
            Self::DirectTimeout => f.write_str("direct connect or Noise handshake timed out"),
            Self::Grant(err) => write!(f, "relay grant: {err}"),
        }
    }
}

impl std::error::Error for DialError {}

/// Connect one direct candidate and authenticate the expected peer using ordinary Noise.
/// `admitted` is checked immediately before socket creation. Pass a fresh check for
/// every candidate, not a cached decision from when the addresses were obtained.
pub async fn connect_direct_candidate(
    identity: Arc<dyn IdentityProvider>,
    peer: PublicKey,
    address: &str,
    admitted: impl Future<Output = bool>,
) -> Result<(TcpStream, NoiseSession), DialError> {
    let mut stream = connect_direct_socket(address, admitted).await?;
    let noise = authenticate_direct(&mut stream, identity, peer).await?;
    Ok((stream, noise))
}

pub(crate) async fn authenticate_direct<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    identity: Arc<dyn IdentityProvider>,
    peer: PublicKey,
) -> Result<NoiseSession, DialError> {
    timeout(DIRECT_CANDIDATE_BUDGET, initiate(stream, identity, peer))
        .await
        .map_err(|_| DialError::DirectTimeout)?
        .map_err(DialError::Noise)
}

/// A byte stream to a direct address.
pub(crate) trait DirectIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> DirectIo for T {}
pub(crate) type DirectStream = Box<dyn DirectIo>;

/// How a leaf link or a pairing by QR code reaches a direct address. Tests replace TCP with streams in
/// memory, because a paused clock runs ahead of real sockets.
#[async_trait]
pub(crate) trait DirectConnector: Send + Sync {
    async fn connect(&self, address: &str) -> io::Result<DirectStream>;
}

/// Device-to-device sockets go directly to the peer's advertised address,
/// without sending private network addresses to the computer's Internet proxy.
pub(crate) struct TcpConnector;

#[async_trait]
impl DirectConnector for TcpConnector {
    async fn connect(&self, address: &str) -> io::Result<DirectStream> {
        Ok(Box::new(open_tcp(address).await?))
    }
}

/// Open one direct address within the time for one, without a handshake.
pub(crate) async fn connect_through(
    connector: &dyn DirectConnector,
    address: &str,
) -> Result<DirectStream, DialError> {
    timeout(DIRECT_CANDIDATE_BUDGET, connector.connect(address))
        .await
        .map_err(|_| DialError::DirectTimeout)?
        .map_err(DialError::Connect)
}

/// [`connect_direct_candidate`] for a leaf link, over its own connector.
pub(crate) async fn connect_leaf_candidate(
    connector: &dyn DirectConnector,
    identity: Arc<dyn IdentityProvider>,
    peer: PublicKey,
    address: &str,
    admitted: impl Future<Output = bool>,
) -> Result<(DirectStream, NoiseSession), DialError> {
    if !admitted.await {
        return Err(DialError::NotAdmitted);
    }
    let mut stream = connect_through(connector, address).await?;
    let noise = authenticate_direct(&mut stream, identity, peer).await?;
    Ok((stream, noise))
}

/// Like [`TcpConnector`], connect straight to the peer, not an Internet proxy.
pub(crate) async fn connect_direct_socket(
    address: &str,
    admitted: impl Future<Output = bool>,
) -> Result<TcpStream, DialError> {
    if !admitted.await {
        return Err(DialError::NotAdmitted);
    }
    timeout(DIRECT_CANDIDATE_BUDGET, open_tcp(address))
        .await
        .map_err(|_| DialError::DirectTimeout)?
        .map_err(DialError::Connect)
}

/// Every direct connection is opened here. It sends small packets at once, so
/// that the end of a hello never waits for the other side's acknowledgement.
async fn open_tcp(address: &str) -> io::Result<TcpStream> {
    let stream = TcpStream::connect(address).await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

#[cfg(test)]
#[tokio::test]
async fn direct_connections_send_small_packets_at_once() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let stream = open_tcp(&address).await.unwrap();
    assert!(stream.nodelay().unwrap());
}

/// Acquire an outbound relay grant only while admission is current. Admission is
/// read before the control request and again after its response. If the caller
/// awaits further work before connecting the pipe it must recheck admission.
pub async fn request_admitted_relay_grant<F: Future<Output = bool>>(
    control: &RelayControlHandle,
    peer: PublicKey,
    admitted: impl Fn() -> F,
) -> Result<RelayGrantTicket, DialError> {
    admitted_relay_grant(control.request_grant(peer), admitted).await
}

/// [`request_admitted_relay_grant`] for a leaf link. A request that was on its
/// way when the account connection broke is made again on the next connection,
/// within the same time limit.
pub(crate) async fn request_leaf_relay_grant<F: Future<Output = bool>>(
    control: &RelayControlHandle,
    peer: PublicKey,
    admitted: impl Fn() -> F,
) -> Result<RelayGrantTicket, DialError> {
    let grant = async {
        loop {
            match control.request_grant(peer).await {
                Err(RelayControlError::Disconnected) => {}
                result => return result,
            }
        }
    };
    admitted_relay_grant(grant, admitted).await
}

async fn admitted_relay_grant<F: Future<Output = bool>>(
    grant: impl Future<Output = Result<RelayGrantTicket, RelayControlError>>,
    admitted: impl Fn() -> F,
) -> Result<RelayGrantTicket, DialError> {
    if !admitted().await {
        return Err(DialError::NotAdmitted);
    }
    let ticket = timeout(RELAY_GRANT_BUDGET, grant)
        .await
        .map_err(|_| DialError::Grant(RelayControlError::GrantWaitExpired))?
        .map_err(DialError::Grant)?;
    if !admitted().await {
        return Err(DialError::NotAdmitted);
    }
    Ok(ticket)
}

/// A failure during hello or a fresh refusal at either ordinary admission check.
#[derive(Debug)]
pub enum AdmittedHelloError {
    /// The session lost its authority to connect or install.
    NotAdmitted,
    /// Hello negotiation failed, with a refusal sent when supported.
    Hello(HelloError),
}

/// The boundary at which ordinary hello admission is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloAdmissionStage {
    /// No hello bytes have been sent yet.
    BeforeHello,
    /// Hello negotiated an ordinary session, which is not yet installed.
    AfterHello,
}

/// Exchange hello with fresh ordinary admission checks immediately before and
/// after it. Pass an announcement for a serving host or `None` for a leaf.
/// Non-ordinary peer session kinds need their own admission after hello and must
/// not be installed as ordinary sessions.
pub async fn exchange_admitted_hello<T, F>(
    stream: &mut T,
    noise: &mut NoiseSession,
    ours: &HelloParams,
    serving: Option<&HelloAnnouncement>,
    admitted: impl Fn(HelloAdmissionStage) -> F,
) -> Result<NegotiatedSession, AdmittedHelloError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = bool>,
{
    exchange_admitted_hello_checked(
        stream,
        noise,
        ours,
        serving,
        admitted,
        std::future::ready(Ok(None)),
    )
    .await
}

/// Also validate the serving host's prepared hello just before encrypting it.
/// Only the dialing side waits to read the peer's hello first. A leaf that
/// only dials has no serving announcement to validate.
pub async fn exchange_admitted_hello_checked<T, F>(
    stream: &mut T,
    noise: &mut NoiseSession,
    ours: &HelloParams,
    serving: Option<&HelloAnnouncement>,
    admitted: impl Fn(HelloAdmissionStage) -> F,
    before_send: impl Future<Output = Result<Option<HelloWriteFence>, HelloError>>,
) -> Result<NegotiatedSession, AdmittedHelloError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = bool>,
{
    if !admitted(HelloAdmissionStage::BeforeHello).await {
        return Err(AdmittedHelloError::NotAdmitted);
    }
    let result = match serving {
        Some(announcement) => {
            exchange_hello_announcing_checked(stream, noise, ours, announcement, before_send).await
        }
        None => exchange_leaf_hello(stream, noise, ours).await,
    };
    let negotiated = match result {
        Ok(negotiated) => negotiated,
        Err(error) => {
            if let Err(write_error) = send_hello_refusal_bye(stream, noise, &error).await {
                tracing::debug!(target: "fed_client", error = %write_error, "could not send hello refusal");
            }
            return Err(AdmittedHelloError::Hello(error));
        }
    };
    if negotiated.peer_session_kind == SessionKind::Ordinary
        && !admitted(HelloAdmissionStage::AfterHello).await
    {
        return Err(AdmittedHelloError::NotAdmitted);
    }
    Ok(negotiated)
}

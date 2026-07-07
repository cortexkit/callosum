//! Noise IK session layer over outer records (fed-wire §2–§3).
//!
//! This module owns: outer-record framing (u32 LE length || Noise message),
//! the IK handshake against pinned peer statics, and the post-handshake
//! encrypt/decrypt of the logical byte stream that fed-frames (§5) ride on.
//! It is generic over `AsyncRead + AsyncWrite` so tests run on in-memory
//! duplex pipes and production runs on TCP — the address-agnostic invariant
//! (I6) by construction.

use std::{
    error::Error,
    fmt, io,
    pin::Pin,
    task::{ready, Context, Poll},
    time::Duration,
};

use futures_util::{Sink, Stream};
use snow::{Builder, HandshakeState, TransportState};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_tungstenite::tungstenite::Message;

use crate::identity::{DeviceKeypair, PublicKey, KEY_LEN};

/// The one Noise pattern fed-wire speaks (§3.1).
pub const NOISE_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

/// Handshake-hash binding of protocol identity + outer version (§3.2).
pub const PROLOGUE: &[u8] = b"subc-fed/1";

/// Noise message size ceiling; outer records may never declare more (§2).
pub const MAX_NOISE_MESSAGE: usize = 65_535;

/// AEAD tag overhead per Noise transport message.
const NOISE_TAG_LEN: usize = 16;

/// Max plaintext per transport message.
pub const MAX_PLAINTEXT: usize = MAX_NOISE_MESSAGE - NOISE_TAG_LEN;

/// Handshake wall-clock budget (§3.4).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Sent-message count that triggers rekey (§3.5).
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 32;

/// Send-nonce hard backstop (§3.5): fail-loud close if rekey never happened.
pub const NONCE_HARD_LIMIT: u64 = 1 << 48;

/// Outcome of responder-side pin checking during msg1 processing.
///
/// `Unknown` deliberately carries nothing: fed-wire I2 — no error oracle, the
/// caller drops the connection without a wire response.
enum PinCheck {
    Pinned(PublicKey),
    Unknown,
}

/// Typed framing violations for the WebSocket outer carrier (fed-wire r5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsFramingError {
    EmptyMessage,
    PrefixMismatch { declared: usize, actual: usize },
    NonBinaryMessage { kind: &'static str },
}

impl fmt::Display for WsFramingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyMessage => {
                write!(f, "websocket carrier received an empty message")
            }
            Self::PrefixMismatch { declared, actual } => write!(
                f,
                "websocket carrier expected {} record bytes from the length prefix, got {}",
                4 + declared,
                actual
            ),
            Self::NonBinaryMessage { kind } => {
                write!(f, "websocket carrier requires binary messages, got {kind}")
            }
        }
    }
}

impl Error for WsFramingError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WsClosed {
    code: Option<u16>,
}

impl fmt::Display for WsClosed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.code {
            Some(code) => write!(f, "websocket closed with code {code}"),
            None => write!(f, "websocket closed without a close code"),
        }
    }
}

impl Error for WsClosed {}

/// Message-aware WebSocket outer carrier.
///
/// One fed outer record MUST occupy exactly one binary WebSocket message.
/// This adapter enforces the invariant before any bytes reach the Noise or
/// fed-frame layers, then exposes the validated record bytes through the
/// familiar `AsyncRead + AsyncWrite` seam the rest of the session stack already
/// speaks.
pub struct WsCarrier<S> {
    stream: S,
    read_buf: Vec<u8>,
    read_pos: usize,
    write_buf: Vec<u8>,
    eof: bool,
    close_code: Option<u16>,
}

impl<S> WsCarrier<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            read_buf: Vec::new(),
            read_pos: 0,
            write_buf: Vec::new(),
            eof: false,
            close_code: None,
        }
    }

    pub fn into_inner(self) -> S {
        self.stream
    }

    fn take_message(&mut self, message: Message) -> Result<(), WsFramingError> {
        match message {
            Message::Binary(bytes) => {
                validate_ws_message(&bytes)?;
                self.read_buf = bytes.to_vec();
                self.read_pos = 0;
                Ok(())
            }
            Message::Close(frame) => {
                self.eof = true;
                self.close_code = frame.map(|frame| u16::from(frame.code));
                Ok(())
            }
            Message::Ping(_) => Ok(()),
            Message::Pong(_) => Ok(()),
            Message::Text(_) => Err(WsFramingError::NonBinaryMessage { kind: "text" }),
            Message::Frame(_) => Ok(()),
        }
    }

    fn write_is_empty(&self) -> bool {
        self.write_buf.is_empty()
    }
}

impl<S> AsyncRead for WsCarrier<S>
where
    S: Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.read_pos < self.read_buf.len() {
                let remaining = &self.read_buf[self.read_pos..];
                let take = remaining.len().min(buf.remaining());
                buf.put_slice(&remaining[..take]);
                self.read_pos += take;
                if self.read_pos == self.read_buf.len() {
                    self.read_buf.clear();
                    self.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            if self.eof {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    WsClosed {
                        code: self.close_code,
                    },
                )));
            }

            match Pin::new(&mut self.stream).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        WsClosed { code: None },
                    )));
                }
                Poll::Ready(Some(Ok(message))) => {
                    if let Err(error) = self.take_message(message) {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)));
                    }
                }
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(io::Error::other(error.to_string())));
                }
            }
        }
    }
}

impl<S> AsyncWrite for WsCarrier<S>
where
    S: Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_buf.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_is_empty() {
            return match Pin::new(&mut self.stream).poll_flush(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
                Poll::Ready(Err(error)) => Poll::Ready(Err(io::Error::other(error.to_string()))),
                Poll::Pending => Poll::Pending,
            };
        }

        validate_ws_message(&self.write_buf)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;

        match Pin::new(&mut self.stream).poll_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => {
                return Poll::Ready(Err(io::Error::other(error.to_string())));
            }
            Poll::Pending => return Poll::Pending,
        }
        let payload = std::mem::take(&mut self.write_buf);
        Pin::new(&mut self.stream)
            .start_send(Message::Binary(payload.into()))
            .map_err(|error| io::Error::other(error.to_string()))?;
        match Pin::new(&mut self.stream).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(io::Error::other(error.to_string()))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        match Pin::new(&mut self.stream).poll_close(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(io::Error::other(error.to_string()))),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn validate_ws_message(bytes: &[u8]) -> Result<(), WsFramingError> {
    if bytes.is_empty() {
        return Err(WsFramingError::EmptyMessage);
    }
    if bytes.len() < 4 {
        return Err(WsFramingError::PrefixMismatch {
            declared: 0,
            actual: bytes.len(),
        });
    }
    let declared = u32::from_le_bytes(bytes[..4].try_into().expect("prefix width")) as usize;
    if bytes.len() != 4 + declared {
        return Err(WsFramingError::PrefixMismatch {
            declared,
            actual: bytes.len(),
        });
    }
    Ok(())
}

/// An established Noise session: the encrypted, authenticated byte pipe.
///
/// The peer's static key is exposed because every identity-bearing decision
/// keys on it (I5). Send/recv work in whole plaintext chunks of at most
/// [`MAX_PLAINTEXT`]; the fed-frame layer above reassembles its own framing
/// from the concatenated stream.
pub struct NoiseSession {
    transport: TransportState,
    peer_static: PublicKey,
    /// Whether we were the Noise initiator (drives §2.1/§3.5 precedence rules).
    initiator: bool,
    messages_sent: u64,
}

impl fmt::Debug for NoiseSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Session keys live in `transport`; never let Debug walk into them.
        f.debug_struct("NoiseSession")
            .field("peer", &self.peer_static.fingerprint())
            .field("initiator", &self.initiator)
            .field("messages_sent", &self.messages_sent)
            .finish_non_exhaustive()
    }
}

impl NoiseSession {
    pub fn peer_static(&self) -> PublicKey {
        self.peer_static
    }

    pub fn is_initiator(&self) -> bool {
        self.initiator
    }

    /// Messages sent on this session (rekey accounting, §3.5).
    pub fn messages_sent(&self) -> u64 {
        self.messages_sent
    }

    pub fn needs_rekey(&self) -> bool {
        self.messages_sent >= REKEY_AFTER_MESSAGES
    }

    /// Encrypt one plaintext chunk (≤ MAX_PLAINTEXT) into one outer-record
    /// payload. Synchronous by design: the session engine runs one task that
    /// selects across inbound I/O, outbound sends, and timers — crypto must
    /// not hold `&mut self` across an await, so I/O happens on the raw halves
    /// and this method only transforms bytes.
    pub fn encrypt_message(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, TransportError> {
        debug_assert!(plaintext.len() <= MAX_PLAINTEXT);
        if self.messages_sent >= NONCE_HARD_LIMIT {
            return Err(TransportError::NonceExhausted);
        }
        let mut ciphertext = vec![0u8; plaintext.len() + NOISE_TAG_LEN];
        let n = self
            .transport
            .write_message(plaintext, &mut ciphertext)
            .map_err(TransportError::noise)?;
        ciphertext.truncate(n);
        self.messages_sent += 1;
        Ok(ciphertext)
    }

    /// Decrypt one outer-record payload. A failure is terminal for the
    /// session (nonce desync is unrecoverable by design).
    pub fn decrypt_message(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut plaintext = vec![0u8; ciphertext.len()];
        let n = self
            .transport
            .read_message(ciphertext, &mut plaintext)
            .map_err(TransportError::noise)?;
        plaintext.truncate(n);
        Ok(plaintext)
    }

    /// Encrypt and write one plaintext chunk (≤ MAX_PLAINTEXT) as one outer
    /// record. Callers split larger buffers; `send_all` does it for them.
    pub async fn send_chunk<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        plaintext: &[u8],
    ) -> Result<(), TransportError> {
        let ciphertext = self.encrypt_message(plaintext)?;
        write_outer_record(writer, &ciphertext).await
    }

    /// Split an arbitrary buffer across as many transport messages as needed.
    pub async fn send_all<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        mut data: &[u8],
    ) -> Result<(), TransportError> {
        // Zero-length data still sends one (empty) message so callers can use
        // it as a liveness signal if ever needed; loop bodies below always run.
        loop {
            let take = data.len().min(MAX_PLAINTEXT);
            let (chunk, rest) = data.split_at(take);
            self.send_chunk(writer, chunk).await?;
            data = rest;
            if data.is_empty() {
                return Ok(());
            }
        }
    }

    /// Read and decrypt the next transport message, appending plaintext to
    /// `out`. Returns the plaintext length.
    pub async fn recv_chunk<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<usize, TransportError> {
        let ciphertext = read_outer_record(reader).await?;
        let plaintext = self.decrypt_message(&ciphertext)?;
        out.extend_from_slice(&plaintext);
        Ok(plaintext.len())
    }
}

/// Dial-side handshake: initiate IK against a pinned responder static.
///
/// The responder's static is authenticated by IK construction — if the far
/// side does not hold the matching private key, the handshake fails before
/// completion (§3.3).
pub async fn initiate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    local: &DeviceKeypair,
    responder_static: PublicKey,
) -> Result<NoiseSession, TransportError> {
    let result = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut hs = builder()
            .local_private_key(local.private_bytes())
            .map_err(TransportError::noise)?
            .remote_public_key(&responder_static.0)
            .map_err(TransportError::noise)?
            .build_initiator()
            .map_err(TransportError::noise)?;

        // -> e, es, s, ss   (no payload, §3.1)
        let mut msg1 = vec![0u8; MAX_NOISE_MESSAGE];
        let n = hs
            .write_message(&[], &mut msg1)
            .map_err(TransportError::noise)?;
        write_outer_record(stream, &msg1[..n]).await?;

        // <- e, ee, se   (no payload)
        let msg2 = read_outer_record(stream).await?;
        let mut payload = vec![0u8; MAX_NOISE_MESSAGE];
        let n = hs
            .read_message(&msg2, &mut payload)
            .map_err(TransportError::noise)?;
        if n != 0 {
            // fed-wire §3.1: handshake payloads are empty; data here is a
            // protocol violation from an authenticated peer.
            return Err(TransportError::HandshakePayload);
        }

        finish(hs, responder_static, true)
    })
    .await
    .map_err(|_| TransportError::HandshakeTimeout)??;
    Ok(result)
}

/// Listen-side handshake: respond to IK, admitting only pinned initiators.
///
/// `pinned` is the profile's peer-key set. An unknown initiator static ends
/// the handshake with `TransportError::UnknownInitiator` and the caller MUST
/// close the connection without writing anything (I2) — msg2 is only sent for
/// pinned peers, so an unpinned prober learns nothing (not even "wrong key").
pub async fn respond<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    local: &DeviceKeypair,
    pinned: &[PublicKey],
) -> Result<NoiseSession, TransportError> {
    let result = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut hs = builder()
            .local_private_key(local.private_bytes())
            .map_err(TransportError::noise)?
            .build_responder()
            .map_err(TransportError::noise)?;

        // -> e, es, s, ss
        let msg1 = read_outer_record(stream).await?;
        let mut payload = vec![0u8; MAX_NOISE_MESSAGE];
        let n = hs
            .read_message(&msg1, &mut payload)
            .map_err(TransportError::noise)?;
        if n != 0 {
            return Err(TransportError::HandshakePayload);
        }

        // Pin check BEFORE msg2: unknown static → drop, no response bytes.
        let initiator_static = match pin_check(&hs, pinned)? {
            PinCheck::Pinned(key) => key,
            PinCheck::Unknown => return Err(TransportError::UnknownInitiator),
        };

        // <- e, ee, se
        let mut msg2 = vec![0u8; MAX_NOISE_MESSAGE];
        let n = hs
            .write_message(&[], &mut msg2)
            .map_err(TransportError::noise)?;
        write_outer_record(stream, &msg2[..n]).await?;

        finish(hs, initiator_static, false)
    })
    .await
    .map_err(|_| TransportError::HandshakeTimeout)??;
    Ok(result)
}

fn builder() -> Builder<'static> {
    Builder::new(NOISE_PATTERN.parse().expect("static pattern string parses"))
        .prologue(PROLOGUE)
        .expect("static prologue accepted")
}

fn pin_check(hs: &HandshakeState, pinned: &[PublicKey]) -> Result<PinCheck, TransportError> {
    let remote = hs
        .get_remote_static()
        .ok_or(TransportError::MissingRemoteStatic)?;
    let remote: [u8; KEY_LEN] = remote
        .try_into()
        .map_err(|_| TransportError::MissingRemoteStatic)?;
    let key = PublicKey(remote);
    if pinned.contains(&key) {
        Ok(PinCheck::Pinned(key))
    } else {
        Ok(PinCheck::Unknown)
    }
}

fn finish(
    hs: HandshakeState,
    peer_static: PublicKey,
    initiator: bool,
) -> Result<NoiseSession, TransportError> {
    let transport = hs.into_transport_mode().map_err(TransportError::noise)?;
    Ok(NoiseSession {
        transport,
        peer_static,
        initiator,
        messages_sent: 0,
    })
}

/// Write one outer record: u32 LE length || payload (§2).
///
/// Length and payload go out in ONE write: two separate writes would hand
/// the kernel a lone 4-byte segment, and on a real WAN the Nagle +
/// delayed-ACK interaction between that runt segment and the payload write
/// stalls each record by up to an ACK-timer tick (measured ~4x call latency
/// on the first cross-WAN run).
pub(crate) async fn write_outer_record<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), TransportError> {
    debug_assert!(payload.len() <= MAX_NOISE_MESSAGE);
    let len = payload.len() as u32;
    let mut record = Vec::with_capacity(4 + payload.len());
    record.extend_from_slice(&len.to_le_bytes());
    record.extend_from_slice(payload);
    writer
        .write_all(&record)
        .await
        .map_err(TransportError::io)?;
    writer.flush().await.map_err(TransportError::io)?;
    Ok(())
}

/// Read one outer record, rejecting oversize declarations before allocating.
pub(crate) async fn read_outer_record<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Vec<u8>, TransportError> {
    let mut len_bytes = [0u8; 4];
    reader
        .read_exact(&mut len_bytes)
        .await
        .map_err(TransportError::io)?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len > MAX_NOISE_MESSAGE {
        return Err(TransportError::OversizeRecord { declared: len });
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(TransportError::io)?;
    Ok(payload)
}

#[derive(Debug)]
pub enum TransportError {
    /// Initiator static not in the pinned set — caller drops silently (I2).
    UnknownInitiator,
    /// Handshake message carried a payload where the spec requires none.
    HandshakePayload,
    HandshakeTimeout,
    /// Outer record declared a length above the Noise message cap.
    OversizeRecord {
        declared: usize,
    },
    /// Send-nonce hard backstop hit (rekey failed to happen).
    NonceExhausted,
    MissingRemoteStatic,
    /// WebSocket peer closed the outer carrier; code is present when the close
    /// frame carried one.
    WsClosed {
        code: Option<u16>,
    },
    /// WebSocket outer-carrier framing invariant failed before decrypt.
    WsFraming(WsFramingError),
    /// Noise-level failure: bad MAC, wrong key, malformed message. The inner
    /// error is deliberately reduced to a string without key material.
    Noise(String),
    Io(std::io::Error),
}

impl TransportError {
    fn noise(e: snow::Error) -> Self {
        Self::Noise(e.to_string())
    }

    fn io(e: std::io::Error) -> Self {
        if let Some(inner) = e.get_ref() {
            if let Some(closed) = inner.downcast_ref::<WsClosed>() {
                return Self::WsClosed { code: closed.code };
            }
            if let Some(framing) = inner.downcast_ref::<WsFramingError>() {
                return Self::WsFraming(framing.clone());
            }
        }
        Self::Io(e)
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownInitiator => write!(f, "initiator static key is not pinned"),
            Self::HandshakePayload => write!(f, "handshake message carried a payload"),
            Self::HandshakeTimeout => write!(f, "handshake did not complete in time"),
            Self::OversizeRecord { declared } => {
                write!(
                    f,
                    "outer record declared {declared} bytes (cap {MAX_NOISE_MESSAGE})"
                )
            }
            Self::NonceExhausted => write!(f, "send nonce hard limit reached without rekey"),
            Self::MissingRemoteStatic => write!(f, "handshake exposed no remote static key"),
            Self::WsClosed { code: Some(code) } => write!(f, "websocket closed with code {code}"),
            Self::WsClosed { code: None } => write!(f, "websocket closed without a close code"),
            Self::WsFraming(error) => write!(f, "websocket framing: {error}"),
            Self::Noise(e) => write!(f, "noise: {e}"),
            Self::Io(e) => write!(f, "io: {e}"),
        }
    }
}

impl Error for TransportError {}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::SinkExt;
    use tokio_tungstenite::{tungstenite::protocol::Role, WebSocketStream};

    /// Run initiator and responder concurrently over an in-memory duplex.
    async fn establish(
        initiator_kp: &DeviceKeypair,
        responder_kp: &DeviceKeypair,
        pinned_on_responder: Vec<PublicKey>,
    ) -> (
        Result<NoiseSession, TransportError>,
        Result<NoiseSession, TransportError>,
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
    ) {
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        let responder_static = responder_kp.public();
        let (init_res, resp_res) = tokio::join!(
            initiate(&mut a, initiator_kp, responder_static),
            respond(&mut b, responder_kp, &pinned_on_responder),
        );
        (init_res, resp_res, a, b)
    }

    async fn websocket_pair() -> (
        WsCarrier<WebSocketStream<tokio::io::DuplexStream>>,
        WsCarrier<WebSocketStream<tokio::io::DuplexStream>>,
    ) {
        let (a, b) = tokio::io::duplex(1 << 20);
        (
            WsCarrier::new(WebSocketStream::from_raw_socket(a, Role::Client, None).await),
            WsCarrier::new(WebSocketStream::from_raw_socket(b, Role::Server, None).await),
        )
    }

    #[tokio::test]
    async fn handshake_completes_between_pinned_peers_and_carries_data() {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let (init, resp, mut a, mut b) = establish(&alice, &bob, vec![alice.public()]).await;
        let mut init = init.expect("initiator side");
        let mut resp = resp.expect("responder side");

        // Mutual identity from the session (I5).
        assert_eq!(init.peer_static(), bob.public());
        assert_eq!(resp.peer_static(), alice.public());
        assert!(init.is_initiator());
        assert!(!resp.is_initiator());

        // Round-trip both directions.
        init.send_all(&mut a, b"hello from alice").await.unwrap();
        let mut buf = Vec::new();
        resp.recv_chunk(&mut b, &mut buf).await.unwrap();
        assert_eq!(buf, b"hello from alice");

        resp.send_all(&mut b, b"hello from bob").await.unwrap();
        let mut buf = Vec::new();
        init.recv_chunk(&mut a, &mut buf).await.unwrap();
        assert_eq!(buf, b"hello from bob");
    }

    #[tokio::test]
    async fn websocket_carrier_preserves_handshake_and_message_boundaries() {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let (mut a, mut b) = websocket_pair().await;
        let responder_static = bob.public();
        let pinned = [alice.public()];
        let (init, resp) = tokio::join!(
            initiate(&mut a, &alice, responder_static),
            respond(&mut b, &bob, &pinned),
        );
        let mut init = init.unwrap();
        let mut resp = resp.unwrap();

        init.send_all(&mut a, b"hello over websocket")
            .await
            .unwrap();
        let mut buf = Vec::new();
        resp.recv_chunk(&mut b, &mut buf).await.unwrap();
        assert_eq!(buf, b"hello over websocket");
    }

    #[tokio::test]
    async fn responder_refuses_unpinned_initiator_without_responding() {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let mallory = DeviceKeypair::generate().unwrap();

        // Bob pins only Alice; Mallory dials.
        let (mut m, mut b) = tokio::io::duplex(1 << 20);
        let bob_static = bob.public();
        let pinned = [alice.public()];
        let (mal_res, bob_res) = tokio::join!(
            async {
                let r = initiate(&mut m, &mallory, bob_static).await;
                // Close mallory's write half so bob's read can't block forever
                // if the assertion setup is wrong.
                drop(m);
                r
            },
            respond(&mut b, &bob, &pinned),
        );

        assert!(
            matches!(bob_res, Err(TransportError::UnknownInitiator)),
            "responder must classify the unpinned initiator: {bob_res:?}"
        );
        // Mallory never gets a msg2: her handshake cannot complete. (The read
        // fails on stream close — no response bytes were written.)
        assert!(mal_res.is_err(), "unpinned initiator must not complete");
    }

    #[tokio::test]
    async fn initiator_fails_against_wrong_responder_static() {
        // Alice dials expecting Carol's key, but Bob answers. IK must fail.
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let carol = DeviceKeypair::generate().unwrap();

        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        let carol_static = carol.public();
        let pinned = [alice.public()];
        let (alice_res, bob_res) = tokio::join!(
            initiate(&mut a, &alice, carol_static),
            respond(&mut b, &bob, &pinned),
        );
        assert!(
            alice_res.is_err(),
            "initiator must reject a responder that is not the pinned static"
        );
        // Bob's side fails too: msg1 was encrypted to Carol's static, which
        // Bob cannot decrypt.
        assert!(bob_res.is_err());
    }

    #[tokio::test]
    async fn tampered_ciphertext_fails_decryption() {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let (init, resp, mut a, mut b) = establish(&alice, &bob, vec![alice.public()]).await;
        let mut init = init.unwrap();
        let mut resp = resp.unwrap();

        // Send a message, but flip a ciphertext bit in transit by writing a
        // corrupted copy manually.
        let mut ciphertext = vec![0u8; 32 + NOISE_TAG_LEN];
        let n = init
            .transport
            .write_message(&[0u8; 32], &mut ciphertext)
            .unwrap();
        ciphertext.truncate(n);
        ciphertext[5] ^= 0x01;
        write_outer_record(&mut a, &ciphertext).await.unwrap();

        let mut buf = Vec::new();
        let err = resp.recv_chunk(&mut b, &mut buf).await;
        assert!(matches!(err, Err(TransportError::Noise(_))));
    }

    #[tokio::test]
    async fn oversize_outer_record_is_rejected_before_allocation() {
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        // Declare a 16 MiB record: must be refused at the length field.
        let declared: u32 = 16 * 1024 * 1024;
        a.write_all(&declared.to_le_bytes()).await.unwrap();
        a.write_all(&[0u8; 8]).await.unwrap();

        let err = read_outer_record(&mut b).await;
        assert!(matches!(
            err,
            Err(TransportError::OversizeRecord { declared: d }) if d == declared as usize
        ));
    }

    #[tokio::test]
    async fn large_buffer_spans_multiple_noise_messages() {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let (init, resp, mut a, mut b) = establish(&alice, &bob, vec![alice.public()]).await;
        let mut init = init.unwrap();
        let mut resp = resp.unwrap();

        // 150 KiB spans three transport messages; the receiver reassembles the
        // logical stream across chunks (fed-wire §5: message boundaries carry
        // no meaning).
        let data: Vec<u8> = (0..150 * 1024).map(|i| (i % 251) as u8).collect();
        let expected = data.clone();
        let send = tokio::spawn(async move {
            init.send_all(&mut a, &data).await.unwrap();
            init.messages_sent()
        });

        let mut received = Vec::new();
        while received.len() < expected.len() {
            resp.recv_chunk(&mut b, &mut received).await.unwrap();
        }
        let sent_count = send.await.unwrap();
        assert_eq!(received, expected);
        assert_eq!(sent_count, 3, "150 KiB must span exactly 3 messages");
    }

    #[tokio::test]
    async fn different_prologue_fails_handshake() {
        // Simulates a cross-protocol/cross-version peer: same keys, different
        // prologue → handshake hash diverges → msg2 unreadable.
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();

        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        let bob_static = bob.public();
        let alice_pub = alice.public();

        // Responder owns its stream in a task: when respond() fails, the
        // stream drops and closes, so the initiator's msg2 read errors instead
        // of blocking forever (respond's failure alone does not close `b`).
        let responder_task = tokio::spawn(async move {
            let pinned = [alice_pub];
            let res = respond(&mut b, &bob, &pinned).await;
            drop(b);
            res
        });

        let initiator_task = async {
            // Hand-rolled initiator with a WRONG prologue.
            let mut hs = Builder::new(NOISE_PATTERN.parse().unwrap())
                .prologue(b"subc-fed/999")
                .unwrap()
                .local_private_key(alice.private_bytes())
                .unwrap()
                .remote_public_key(&bob_static.0)
                .unwrap()
                .build_initiator()
                .unwrap();
            let mut msg1 = vec![0u8; MAX_NOISE_MESSAGE];
            let n = hs.write_message(&[], &mut msg1).unwrap();
            write_outer_record(&mut a, &msg1[..n]).await.unwrap();
            read_outer_record(&mut a).await
        };

        let init_msg2 = initiator_task.await;
        let resp_res = responder_task.await.unwrap();
        // The responder fails while reading msg1 (prologue is bound into the
        // handshake hash, so ss/es decryption diverges) — before any pin check.
        assert!(matches!(resp_res, Err(TransportError::Noise(_))));
        // And the initiator never got a msg2.
        assert!(init_msg2.is_err());
    }

    #[tokio::test]
    async fn websocket_carrier_rejects_empty_message() {
        let (client, mut server) = websocket_pair().await;
        let mut client = client.into_inner();
        client
            .send(Message::Binary(Vec::new().into()))
            .await
            .unwrap();

        let err = read_outer_record(&mut server).await;
        assert!(matches!(
            err,
            Err(TransportError::WsFraming(WsFramingError::EmptyMessage))
        ));
    }

    #[tokio::test]
    async fn websocket_carrier_rejects_two_records_in_one_message() {
        let (client, mut server) = websocket_pair().await;
        let mut client = client.into_inner();
        let mut message = Vec::new();
        message.extend_from_slice(&1u32.to_le_bytes());
        message.push(0xaa);
        message.extend_from_slice(&1u32.to_le_bytes());
        message.push(0xbb);
        client.send(Message::Binary(message.into())).await.unwrap();

        let err = read_outer_record(&mut server).await;
        assert!(matches!(
            err,
            Err(TransportError::WsFraming(WsFramingError::PrefixMismatch {
                declared: 1,
                actual: 10,
            }))
        ));
    }

    #[tokio::test]
    async fn websocket_carrier_rejects_prefix_mismatch() {
        let (client, mut server) = websocket_pair().await;
        let mut client = client.into_inner();
        let mut message = Vec::new();
        message.extend_from_slice(&2u32.to_le_bytes());
        message.push(0xaa);
        client.send(Message::Binary(message.into())).await.unwrap();

        let err = read_outer_record(&mut server).await;
        assert!(matches!(
            err,
            Err(TransportError::WsFraming(WsFramingError::PrefixMismatch {
                declared: 2,
                actual: 5,
            }))
        ));
    }

    #[tokio::test]
    async fn websocket_carrier_rejects_record_split_across_messages() {
        let (client, mut server) = websocket_pair().await;
        let mut client = client.into_inner();
        let mut first = Vec::new();
        first.extend_from_slice(&4u32.to_le_bytes());
        first.extend_from_slice(&[0xaa, 0xbb]);
        client.send(Message::Binary(first.into())).await.unwrap();
        client
            .send(Message::Binary(vec![0xcc, 0xdd].into()))
            .await
            .unwrap();

        let err = read_outer_record(&mut server).await;
        assert!(matches!(
            err,
            Err(TransportError::WsFraming(WsFramingError::PrefixMismatch {
                declared: 4,
                actual: 6,
            }))
        ));
    }
}

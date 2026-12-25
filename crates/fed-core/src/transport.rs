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
    fmt,
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
    time::Duration,
};

use bytes::BytesMut;
use futures_util::{Sink, Stream};
use snow::{HandshakeState, TransportState};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_tungstenite::tungstenite::{Bytes, Message};

use crate::identity::{IdentityProvider, ProviderError, PublicKey, KEY_LEN};
#[cfg(test)]
use {crate::identity::DeviceKeypair, snow::Builder};

pub(crate) mod provider;
use provider::ProviderHandshake;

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
/// `Unknown` carries the initiator static for local observability. fed-wire I2
/// still requires the caller to drop the connection without a wire response.
enum PinCheck {
    Pinned(PublicKey),
    Unknown(PublicKey),
}

/// Typed framing violations for the WebSocket outer carrier (fed-wire r5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsFramingError {
    EmptyMessage,
    PrefixMismatch { declared: usize, actual: usize },
    OversizeRecord { declared: usize },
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
            Self::OversizeRecord { declared } => write!(
                f,
                "websocket carrier record declared {declared} bytes (cap {MAX_NOISE_MESSAGE})"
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

/// Maximum ignored WebSocket control messages consumed in one read poll.
const WS_CONTROL_MESSAGES_PER_POLL: usize = 32;

/// Message-aware WebSocket outer carrier.
///
/// One fed outer record MUST occupy exactly one binary WebSocket message.
/// This adapter enforces the invariant before any bytes reach the Noise or
/// fed-frame layers, then exposes the validated record bytes through the
/// familiar `AsyncRead + AsyncWrite` seam the rest of the session stack already
/// speaks.
pub struct WsCarrier<S> {
    stream: S,
    read_buf: Bytes,
    read_pos: usize,
    /// Bytes written since the last flush. A `BytesMut` rather than a `Vec`
    /// so a flush can hand the record to the sink as `Bytes` without giving up
    /// the storage: the sink copies the message into its own frame buffer and
    /// drops it, after which the next record reuses the same allocation.
    write_buf: BytesMut,
    eof: bool,
    close_code: Option<u16>,
    fence: Option<WsFence>,
}

struct WsFence {
    end: Pin<Box<dyn Future<Output = ()> + Send + Sync>>,
    code: u16,
    on_close: Option<Box<dyn FnOnce(u16) + Send + Sync>>,
}

impl<S> WsCarrier<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            read_buf: Bytes::new(),
            read_pos: 0,
            write_buf: BytesMut::new(),
            eof: false,
            close_code: None,
            fence: None,
        }
    }

    pub fn into_inner(self) -> S {
        self.stream
    }

    /// End the read side when the owner fences the carrier. Report a remote
    /// close code once; a local fence never calls the observer.
    pub fn bind_close_fence(
        &mut self,
        end: impl Future<Output = ()> + Send + Sync + 'static,
        code: u16,
        on_close: impl FnOnce(u16) + Send + Sync + 'static,
    ) {
        self.fence = Some(WsFence {
            end: Box::pin(end),
            code,
            on_close: Some(Box::new(on_close)),
        });
    }

    fn take_message(&mut self, message: Message) -> Result<(), WsFramingError> {
        match message {
            Message::Binary(bytes) => {
                validate_ws_message(&bytes)?;
                self.read_buf = bytes;
                self.read_pos = 0;
                Ok(())
            }
            Message::Close(frame) => {
                self.eof = true;
                self.close_code = frame.map(|frame| u16::from(frame.code));
                if let Some(code) = self.close_code {
                    if let Some(notify) =
                        self.fence.as_mut().and_then(|fence| fence.on_close.take())
                    {
                        notify(code);
                    }
                }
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
        if let Some(fence) = self.fence.as_mut() {
            if fence.end.as_mut().poll(cx).is_ready() {
                let code = fence.code;
                self.fence = None;
                self.read_buf = Bytes::new();
                self.read_pos = 0;
                self.eof = true;
                self.close_code = Some(code);
            }
        }
        let mut ignored_messages = 0;
        loop {
            if self.read_pos < self.read_buf.len() {
                let remaining = &self.read_buf[self.read_pos..];
                let take = remaining.len().min(buf.remaining());
                buf.put_slice(&remaining[..take]);
                self.read_pos += take;
                if self.read_pos == self.read_buf.len() {
                    self.read_buf = Bytes::new();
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
                    let ignored = matches!(
                        message,
                        Message::Ping(_) | Message::Pong(_) | Message::Frame(_)
                    );
                    if let Err(error) = self.take_message(message) {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)));
                    }
                    if ignored {
                        ignored_messages += 1;
                        if ignored_messages >= WS_CONTROL_MESSAGES_PER_POLL {
                            // Yield even when more controls are ready so sibling deadlines can run.
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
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
        // `split` leaves the buffer empty but sharing the payload's storage.
        // Once the sink has copied and dropped the payload, the next write
        // reclaims that storage instead of allocating a fresh buffer.
        let payload = self.write_buf.split().freeze();
        Pin::new(&mut self.stream)
            .start_send(Message::Binary(payload))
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
    if declared > MAX_NOISE_MESSAGE {
        return Err(WsFramingError::OversizeRecord { declared });
    }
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
    /// Plaintext already decrypted but not yet consumed: what a peer sent in
    /// the same Noise message right after its hello. The hello exchange stores
    /// it here and the session driver reads it before the next record.
    pub(crate) unread_plaintext: Vec<u8>,
    transport: TransportState,
    /// The final Noise handshake hash `h`, the same on both sides. Session
    /// proofs such as the App Attest assertion (fed-wire §3.6.1) bind to it.
    handshake_hash: [u8; 32],
    peer_static: PublicKey,
    /// Whether we were the Noise initiator (drives §2.1/§3.5 precedence rules).
    initiator: bool,
    messages_sent: u64,
    rekey_after: u64,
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

    /// This session's final handshake hash `h` (fed-wire §3.6.1).
    pub fn handshake_hash(&self) -> [u8; 32] {
        self.handshake_hash
    }

    /// Messages sent on this session (rekey accounting, §3.5).
    #[cfg(test)]
    pub fn messages_sent(&self) -> u64 {
        self.messages_sent
    }

    /// Set the message count at which this engine asks its owner to rotate.
    /// The nonce exhaustion backstop is independent of this notification threshold.
    #[cfg(test)]
    pub fn with_rekey_after(mut self, rekey_after: u64) -> Self {
        self.rekey_after = rekey_after;
        self
    }

    /// Change both directions to the keys of the second key exchange (fed-wire
    /// §3.11). The nonce counters go on. In snow, "initiator" names the
    /// direction from the dialing to the accepting side on both ends.
    pub(crate) fn use_link_keys(&mut self, keys: &crate::session::LinkKeys) {
        self.transport.rekey_manually(
            Some(&keys.dialer_to_acceptor),
            Some(&keys.acceptor_to_dialer),
        );
    }

    pub fn needs_rekey(&self) -> bool {
        self.messages_sent >= self.rekey_after
    }

    /// Encrypt one plaintext chunk (≤ MAX_PLAINTEXT) into one outer-record
    /// payload. Synchronous by design: the session engine runs one task that
    /// selects across inbound I/O, outbound sends, and timers — crypto must
    /// not hold `&mut self` across an await, so I/O happens on the raw halves
    /// and this method only transforms bytes. Production code encrypts with
    /// [`encrypt_outer_record_into`](Self::encrypt_outer_record_into).
    #[cfg(test)]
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

    /// Encrypt one plaintext chunk directly into a reusable prefixed outer record.
    ///
    /// The first four bytes are reserved for the little-endian ciphertext length,
    /// allowing the caller to write the complete record without copying the
    /// ciphertext into a second allocation.
    pub fn encrypt_outer_record_into(
        &mut self,
        plaintext: &[u8],
        record: &mut Vec<u8>,
    ) -> Result<(), TransportError> {
        debug_assert!(plaintext.len() <= MAX_PLAINTEXT);
        if self.messages_sent >= NONCE_HARD_LIMIT {
            return Err(TransportError::NonceExhausted);
        }

        record.resize(4 + plaintext.len() + NOISE_TAG_LEN, 0);
        match self.transport.write_message(plaintext, &mut record[4..]) {
            Ok(ciphertext_len) => {
                debug_assert!(ciphertext_len <= MAX_NOISE_MESSAGE);
                record[..4].copy_from_slice(&(ciphertext_len as u32).to_le_bytes());
                record.truncate(4 + ciphertext_len);
                self.messages_sent += 1;
                Ok(())
            }
            Err(error) => {
                record.clear();
                Err(TransportError::noise(error))
            }
        }
    }

    /// Decrypt one outer-record payload. A failure is terminal for the
    /// session (nonce desync is unrecoverable by design).
    pub fn decrypt_message(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut plaintext = Vec::new();
        self.decrypt_message_into(ciphertext, &mut plaintext)?;
        Ok(plaintext)
    }

    /// Decrypt into caller-owned storage so a session can retain its allocation.
    pub fn decrypt_message_into(
        &mut self,
        ciphertext: &[u8],
        plaintext: &mut Vec<u8>,
    ) -> Result<usize, TransportError> {
        plaintext.resize(ciphertext.len(), 0);
        match self.transport.read_message(ciphertext, plaintext) {
            Ok(len) => {
                plaintext.truncate(len);
                Ok(len)
            }
            Err(error) => {
                plaintext.clear();
                Err(TransportError::noise(error))
            }
        }
    }

    /// Encrypt and write one plaintext chunk (≤ MAX_PLAINTEXT) as one outer
    /// record. Callers split larger buffers; `send_all` does it for them.
    pub async fn send_chunk<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        plaintext: &[u8],
    ) -> Result<(), TransportError> {
        let mut record = Vec::new();
        self.encrypt_outer_record_into(plaintext, &mut record)?;
        write_preframed_outer_record(writer, &record).await
    }

    /// Split an arbitrary buffer across as many transport messages as needed.
    pub async fn send_all<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        mut data: &[u8],
    ) -> Result<(), TransportError> {
        // Zero-length data still sends one empty message, so the loop body
        // always runs. An empty message is not a liveness signal: fed-wire
        // §9 says empty records never renew the peer's staleness window.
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
    ///
    /// This read is NOT cancel-safe. It keeps the partly read record in its
    /// own future, so dropping that future (a losing `tokio::select!` arm, an
    /// expired `tokio::time::timeout`) discards whatever bytes it already took
    /// from `reader`. The next read then starts in the middle of a record and
    /// the session is lost. Only await it to completion. To race a receive
    /// against anything else, use [`RecordReader::recv_chunk`], which keeps
    /// that progress across cancellation.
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
    local: Arc<dyn IdentityProvider>,
    responder_static: PublicKey,
) -> Result<NoiseSession, TransportError> {
    initiate_with(
        stream,
        local,
        responder_static,
        NOISE_PATTERN,
        PROLOGUE,
        None,
    )
    .await
}

/// The phone's side of a pairing by QR code (fed-wire §3.6): IKpsk1 with the
/// key derived from the secret in the code. A computer that refuses sends
/// nothing, so a wrong or used secret can't be told from a lost connection.
/// `handshake_hash` of the returned session is the input of
/// [`confirmation_words`](crate::pairing::confirmation_words).
pub async fn initiate_qr_pairing<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    local: Arc<dyn IdentityProvider>,
    computer: PublicKey,
    window_secret: &[u8; 32],
) -> Result<NoiseSession, TransportError> {
    let psk = crate::pairing::derive_psk(computer, window_secret);
    initiate_with(
        stream,
        local,
        computer,
        crate::pairing::PAIRING_PATTERN,
        PROLOGUE,
        Some(&psk),
    )
    .await
}

/// Dial-side handshake of a computer pairing session (fed-wire §3.8): the
/// same IK as [`initiate`], under the `subc-fed/1 computer-pair` prologue, so
/// neither side can take it for an ordinary session.
pub async fn initiate_computer_pairing<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    local: Arc<dyn IdentityProvider>,
    responder_static: PublicKey,
) -> Result<NoiseSession, TransportError> {
    initiate_with(
        stream,
        local,
        responder_static,
        crate::cpair::CPAIR_PATTERN,
        crate::cpair::CPAIR_PROLOGUE,
        None,
    )
    .await
}

/// Initiate a standalone remote pairing handshake. Callers enforce the
/// carrier and key order specified by the Noise role table in fed-wire §3.10.
pub async fn initiate_remote_pairing<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    local: Arc<dyn IdentityProvider>,
    responder_static: PublicKey,
    purpose: crate::remote_pair::Purpose,
    mode: crate::remote_pair::Mode,
) -> Result<NoiseSession, TransportError> {
    let prologue = crate::remote_pair::prologue(purpose, mode)
        .map_err(|_| TransportError::HandshakePayload)?;
    initiate_with(
        stream,
        local,
        responder_static,
        NOISE_PATTERN,
        &prologue,
        None,
    )
    .await
}

async fn initiate_with<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    local: Arc<dyn IdentityProvider>,
    responder_static: PublicKey,
    pattern: &str,
    prologue: &[u8],
    psk: Option<&[u8; 32]>,
) -> Result<NoiseSession, TransportError> {
    let result = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut hs = ProviderHandshake::build(local, pattern, prologue, |builder| {
            let builder = builder.remote_public_key(responder_static.as_bytes())?;
            match psk {
                Some(psk) => builder.psk(1, psk)?.build_initiator(),
                None => builder.build_initiator(),
            }
        })?;

        // -> e, es, s, ss   (no payload, §3.1)
        let mut msg1 = [0u8; 96];
        let n = hs.write_message(&[], &mut msg1)?;
        write_outer_record(stream, &msg1[..n]).await?;

        // <- e, ee, se   (no payload)
        let msg2 = read_handshake_record::<48>(stream).await?;
        // docs/fed-wire.md §3 (no handshake payload) requires empty payloads,
        // so this handshake needs no plaintext scratch buffer.
        let mut payload = [];
        let n = hs.read_message(&msg2, &mut payload)?;
        if n != 0 {
            // fed-wire §3.1: handshake payloads are empty; data here is a
            // protocol violation from an authenticated peer.
            return Err(TransportError::HandshakePayload);
        }

        finish(hs.state, responder_static, true)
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
/// The key is retained in the local error for refusal logging.
pub async fn respond<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    local: Arc<dyn IdentityProvider>,
    pinned: &[PublicKey],
) -> Result<NoiseSession, TransportError> {
    let result = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut hs = ProviderHandshake::build(
            local,
            NOISE_PATTERN,
            PROLOGUE,
            snow::Builder::build_responder,
        )?;

        // -> e, es, s, ss
        let msg1 = read_handshake_record::<96>(stream).await?;
        // docs/fed-wire.md §3 (no handshake payload) requires empty payloads,
        // so this handshake needs no plaintext scratch buffer.
        let mut payload = [];
        let n = hs.read_message(&msg1, &mut payload)?;
        if n != 0 {
            return Err(TransportError::HandshakePayload);
        }

        // Pin check BEFORE msg2: unknown static → drop, no response bytes.
        let initiator_static = match pin_check(&hs.state, pinned)? {
            PinCheck::Pinned(key) => key,
            PinCheck::Unknown(key) => return Err(TransportError::UnknownInitiator { key }),
        };

        // <- e, ee, se
        let mut msg2 = [0u8; 48];
        let n = hs.write_message(&[], &mut msg2)?;
        write_outer_record(stream, &msg2[..n]).await?;

        finish(hs.state, initiator_static, false)
    })
    .await
    .map_err(|_| TransportError::HandshakeTimeout)??;
    Ok(result)
}

#[cfg(test)]
fn builder() -> Builder<'static> {
    Builder::new(NOISE_PATTERN.parse().expect("static pattern string parses"))
        .prologue(PROLOGUE)
        .expect("static prologue accepted")
}

// docs/fed-wire.md §3 (no handshake payload): every shipped iOS client sends
// a 96-byte msg1 and requires a 48-byte msg2. Sizes exclude outer record framing.
pub async fn read_handshake_record<const N: usize>(
    stream: &mut (impl AsyncRead + Unpin),
) -> Result<[u8; N], TransportError> {
    let mut prefix = [0; 4];
    stream
        .read_exact(&mut prefix)
        .await
        .map_err(TransportError::io)?;
    if u32::from_le_bytes(prefix) as usize != N {
        return Err(TransportError::HandshakeRecordLength {
            expected: N,
            declared: u32::from_le_bytes(prefix) as usize,
        });
    }
    let mut record = [0; N];
    stream
        .read_exact(&mut record)
        .await
        .map_err(TransportError::io)?;
    Ok(record)
}

fn pin_check(hs: &HandshakeState, pinned: &[PublicKey]) -> Result<PinCheck, TransportError> {
    let remote = hs
        .get_remote_static()
        .ok_or(TransportError::MissingRemoteStatic)?;
    let remote: [u8; KEY_LEN] = remote
        .try_into()
        .map_err(|_| TransportError::MissingRemoteStatic)?;
    // snow completes IK against a small-order static without the initiator
    // knowing a matching static private key, so such a key must never reach
    // the pin set comparison, even if one were somehow pinned.
    let key = PublicKey::try_from_bytes(remote)
        .map_err(|error| TransportError::Noise(format!("initiator static refused: {error}")))?;
    if pinned.contains(&key) {
        Ok(PinCheck::Pinned(key))
    } else {
        Ok(PinCheck::Unknown(key))
    }
}

/// An ordinary handshake from chosen private keys, for tests that need the
/// same session twice or a recorded one.
#[cfg(test)]
pub(crate) struct FixedHandshake {
    pub(crate) message1: Vec<u8>,
    pub(crate) message2: Vec<u8>,
    pub(crate) dialer: NoiseSession,
    pub(crate) acceptor: NoiseSession,
}

#[cfg(test)]
impl FixedHandshake {
    pub(crate) fn run(
        dialer_static: &DeviceKeypair,
        dialer_ephemeral: &[u8; 32],
        acceptor_static: &DeviceKeypair,
        acceptor_ephemeral: &[u8; 32],
    ) -> Self {
        let dialer_private = dialer_static.secret_bytes().unwrap();
        let acceptor_private = acceptor_static.secret_bytes().unwrap();
        let mut dialer = builder()
            .local_private_key(&dialer_private[1..33])
            .unwrap()
            .remote_public_key(acceptor_static.public().as_bytes())
            .unwrap()
            .fixed_ephemeral_key_for_testing_only(dialer_ephemeral)
            .build_initiator()
            .unwrap();
        let mut acceptor = builder()
            .local_private_key(&acceptor_private[1..33])
            .unwrap()
            .fixed_ephemeral_key_for_testing_only(acceptor_ephemeral)
            .build_responder()
            .unwrap();
        let (mut message1, mut message2) = (vec![0; 96], vec![0; 48]);
        dialer.write_message(&[], &mut message1).unwrap();
        acceptor.read_message(&message1, &mut []).unwrap();
        acceptor.write_message(&[], &mut message2).unwrap();
        dialer.read_message(&message2, &mut []).unwrap();
        Self {
            message1,
            message2,
            dialer: finish(dialer, acceptor_static.public(), true).unwrap(),
            acceptor: finish(acceptor, dialer_static.public(), false).unwrap(),
        }
    }
}

#[cfg(test)]
mod small_order_tests;

fn finish(
    hs: HandshakeState,
    peer_static: PublicKey,
    initiator: bool,
) -> Result<NoiseSession, TransportError> {
    let handshake_hash: [u8; 32] = hs
        .get_handshake_hash()
        .try_into()
        .map_err(|_| TransportError::Noise("handshake hash is not 32 bytes".into()))?;
    let transport = hs.into_transport_mode().map_err(TransportError::noise)?;
    Ok(NoiseSession {
        unread_plaintext: Vec::new(),
        transport,
        handshake_hash,
        peer_static,
        initiator,
        messages_sent: 0,
        rekey_after: REKEY_AFTER_MESSAGES,
    })
}

impl crate::pairing::CompletedHandshake {
    /// Send the admitted responder message using the ordinary outer-record
    /// writer. The listener's accept deadline also bounds the preceding gates.
    pub async fn send_message2<S: AsyncRead + AsyncWrite + Unpin>(
        self,
        stream: &mut S,
    ) -> Result<NoiseSession, TransportError> {
        tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            write_outer_record(stream, &self.message2),
        )
        .await
        .map_err(|_| TransportError::HandshakeTimeout)??;
        Ok(NoiseSession {
            unread_plaintext: Vec::new(),
            transport: self.transport,
            handshake_hash: self.handshake_hash,
            peer_static: self.initiator_static,
            initiator: false,
            messages_sent: 0,
            rekey_after: REKEY_AFTER_MESSAGES,
        })
    }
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
    write_preframed_outer_record(writer, &record).await
}

/// Write a complete length-prefixed outer record in one operation.
///
/// Keeping the prefix and ciphertext in one `write_all` avoids the Nagle plus
/// delayed-ACK stall caused by handing TCP a separate four-byte segment.
pub(crate) async fn write_preframed_outer_record<W: AsyncWrite + Unpin>(
    writer: &mut W,
    record: &[u8],
) -> Result<(), TransportError> {
    debug_assert!(record.len() >= 4);
    debug_assert!(record.len() <= 4 + MAX_NOISE_MESSAGE);
    debug_assert_eq!(
        u32::from_le_bytes(record[..4].try_into().expect("outer record prefix")) as usize,
        record.len() - 4
    );
    writer.write_all(record).await.map_err(TransportError::io)?;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OuterRecordReadPhase {
    Header,
    Payload,
    Complete,
}

/// Bytes a buffered [`OuterRecordReadState`] asks the carrier for at once.
const READ_AHEAD_LEN: usize = 64 * 1024;

/// A record remainder at least this long is read straight into the record
/// when nothing is buffered, instead of through the read-ahead buffer and a
/// second copy.
const DIRECT_READ_MIN: usize = 16 * 1024;

/// Resumable outer-record reader for a byte-stream session.
///
/// Every successful `read` is committed to this object before the next await.
/// The session's `select!` may therefore cancel and recreate [`read_next`](Self::read_next)
/// without discarding bytes already removed from the carrier.
///
/// A [`buffered`](Self::buffered) reader asks the carrier for up to 64 KiB at
/// a time and keeps what follows the current record for the next ones, so
/// small records waiting back to back cost one carrier read between them
/// rather than two each (length prefix, then payload). Those bytes belong to
/// this reader: only a reader that consumes the stream to its end may buffer,
/// never one whose stream is handed on to another reader afterwards.
pub(crate) struct OuterRecordReadState {
    prefix: [u8; 4],
    prefix_filled: usize,
    ciphertext: Vec<u8>,
    expected_len: usize,
    payload_filled: usize,
    phase: OuterRecordReadPhase,
    /// Carrier bytes read ahead of the record being assembled; empty when
    /// the reader is unbuffered. `ahead[ahead_start..ahead_end]` are unused.
    ahead: Vec<u8>,
    ahead_start: usize,
    ahead_end: usize,
}

impl OuterRecordReadState {
    pub(crate) fn new() -> Self {
        Self {
            prefix: [0; 4],
            prefix_filled: 0,
            ciphertext: Vec::new(),
            expected_len: 0,
            payload_filled: 0,
            phase: OuterRecordReadPhase::Header,
            ahead: Vec::new(),
            ahead_start: 0,
            ahead_end: 0,
        }
    }

    /// A reader that reads ahead; see the type's documentation.
    pub(crate) fn buffered() -> Self {
        Self {
            ahead: vec![0; READ_AHEAD_LEN],
            ..Self::new()
        }
    }

    fn buffered_bytes(&self) -> usize {
        self.ahead_end - self.ahead_start
    }

    /// Refill the empty read-ahead buffer with one carrier read. The read
    /// either completes, and its bytes are recorded before this returns, or
    /// is cancelled having taken nothing.
    async fn fill_ahead<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<(), TransportError> {
        debug_assert_eq!(self.buffered_bytes(), 0);
        let count = reader
            .read(&mut self.ahead)
            .await
            .map_err(TransportError::io)?;
        if count == 0 {
            return Err(unexpected_eof());
        }
        self.ahead_start = 0;
        self.ahead_end = count;
        Ok(())
    }

    /// Move up to `out.len()` read-ahead bytes into `out`.
    fn take_ahead(&mut self, out: &mut [u8]) -> usize {
        let count = out.len().min(self.buffered_bytes());
        out[..count].copy_from_slice(&self.ahead[self.ahead_start..self.ahead_start + count]);
        self.ahead_start += count;
        count
    }

    /// Read until one record is complete. Progress survives cancellation.
    pub(crate) async fn read_next<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<usize, TransportError> {
        let buffered = !self.ahead.is_empty();
        loop {
            match self.phase {
                OuterRecordReadPhase::Header => {
                    let count = if buffered {
                        if self.buffered_bytes() == 0 {
                            self.fill_ahead(reader).await?;
                        }
                        let mut prefix = self.prefix;
                        let count = self.take_ahead(&mut prefix[self.prefix_filled..]);
                        self.prefix = prefix;
                        count
                    } else {
                        let count = reader
                            .read(&mut self.prefix[self.prefix_filled..])
                            .await
                            .map_err(TransportError::io)?;
                        if count == 0 {
                            return Err(unexpected_eof());
                        }
                        count
                    };
                    self.prefix_filled += count;
                    if self.prefix_filled < self.prefix.len() {
                        continue;
                    }

                    let declared = u32::from_le_bytes(self.prefix) as usize;
                    if declared > MAX_NOISE_MESSAGE {
                        return Err(TransportError::OversizeRecord { declared });
                    }
                    self.expected_len = declared;
                    self.ciphertext.resize(declared, 0);
                    self.payload_filled = 0;
                    self.phase = if declared == 0 {
                        OuterRecordReadPhase::Complete
                    } else {
                        OuterRecordReadPhase::Payload
                    };
                }
                OuterRecordReadPhase::Payload => {
                    let remaining = self.expected_len - self.payload_filled;
                    let count = if buffered
                        && (self.buffered_bytes() > 0 || remaining < DIRECT_READ_MIN)
                    {
                        if self.buffered_bytes() == 0 {
                            self.fill_ahead(reader).await?;
                        }
                        let mut ciphertext = std::mem::take(&mut self.ciphertext);
                        let count = self
                            .take_ahead(&mut ciphertext[self.payload_filled..self.expected_len]);
                        self.ciphertext = ciphertext;
                        count
                    } else {
                        let count = reader
                            .read(&mut self.ciphertext[self.payload_filled..self.expected_len])
                            .await
                            .map_err(TransportError::io)?;
                        if count == 0 {
                            return Err(unexpected_eof());
                        }
                        count
                    };
                    self.payload_filled += count;
                    if self.payload_filled == self.expected_len {
                        self.phase = OuterRecordReadPhase::Complete;
                    }
                }
                OuterRecordReadPhase::Complete => return Ok(self.expected_len),
            }
        }
    }

    pub(crate) fn ciphertext(&self) -> &[u8] {
        debug_assert_eq!(self.phase, OuterRecordReadPhase::Complete);
        &self.ciphertext[..self.expected_len]
    }

    pub(crate) fn finish_record(&mut self) {
        debug_assert_eq!(self.phase, OuterRecordReadPhase::Complete);
        self.prefix_filled = 0;
        self.expected_len = 0;
        self.payload_filled = 0;
        self.phase = OuterRecordReadPhase::Header;
    }

    #[cfg(test)]
    pub(crate) fn ciphertext_capacity(&self) -> usize {
        self.ciphertext.capacity()
    }
}

/// Cancel-safe receive side of a [`NoiseSession`] over a byte stream.
///
/// Keep one `RecordReader` per session for as long as the session lives, and
/// receive only through it. A partly read record is held here rather than in
/// the receive future, so a `tokio::select!` or `tokio::time::timeout` may drop
/// [`recv_chunk`](Self::recv_chunk) at any await point and the next call picks
/// up where the dropped one stopped.
pub struct RecordReader {
    state: OuterRecordReadState,
}

impl RecordReader {
    pub fn new() -> Self {
        Self {
            state: OuterRecordReadState::new(),
        }
    }

    /// Read and decrypt the next transport message, appending plaintext to
    /// `out`. Returns the plaintext length.
    ///
    /// Cancel-safe: if the future is dropped before it completes, `out` is
    /// unchanged, no bytes taken from `reader` are lost, and the next call
    /// continues the same record. The only await is the record read itself;
    /// decryption and the hand-off to `out` happen after it without yielding,
    /// so a cancelled call has never consumed a nonce. Any error is terminal
    /// for the session, as with [`NoiseSession::recv_chunk`].
    pub async fn recv_chunk<R: AsyncRead + Unpin>(
        &mut self,
        noise: &mut NoiseSession,
        reader: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<usize, TransportError> {
        self.state.read_next(reader).await?;
        let ciphertext = self.state.ciphertext();
        let start = out.len();
        out.resize(start + ciphertext.len(), 0);
        let decrypted = noise.transport.read_message(ciphertext, &mut out[start..]);
        // The whole record has been taken off the carrier whether or not it
        // decrypts, so reset the read state to expect the next length prefix.
        self.state.finish_record();
        match decrypted {
            Ok(len) => {
                out.truncate(start + len);
                Ok(len)
            }
            Err(error) => {
                out.truncate(start);
                Err(TransportError::noise(error))
            }
        }
    }
}

impl Default for RecordReader {
    fn default() -> Self {
        Self::new()
    }
}

fn unexpected_eof() -> TransportError {
    TransportError::io(io::Error::new(io::ErrorKind::UnexpectedEof, "early eof"))
}

#[derive(Debug)]
pub enum TransportError {
    /// Initiator static not in the pinned set; the caller logs locally and
    /// drops without writing a response (I2).
    UnknownInitiator {
        key: PublicKey,
    },
    /// Handshake message carried a payload where the spec requires none.
    HandshakePayload,
    /// A handshake record's length prefix was not the one fixed length that
    /// handshake message has (96 bytes for msg1, 48 for msg2; fed-wire §3).
    HandshakeRecordLength {
        expected: usize,
        declared: usize,
    },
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
    /// A local key provider could not complete a handshake operation.
    Provider(ProviderError),
    Io(std::io::Error),
}

impl TransportError {
    pub(crate) fn noise(e: snow::Error) -> Self {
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
            Self::UnknownInitiator { .. } => write!(f, "initiator static key is not pinned"),
            Self::HandshakePayload => write!(f, "handshake message carried a payload"),
            Self::HandshakeRecordLength { expected, declared } => write!(
                f,
                "handshake record declared {declared} bytes (expected exactly {expected})"
            ),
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
            Self::Provider(e) => write!(f, "noise identity provider: {e}"),
            Self::Io(e) => write!(f, "io: {e}"),
        }
    }
}

impl Error for TransportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Provider(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::SinkExt;
    use std::{
        pin::Pin,
        sync::{Arc, Mutex},
        task::{Context, Poll, Waker},
    };
    use tokio::io::ReadBuf;
    use tokio_tungstenite::{tungstenite::protocol::Role, WebSocketStream};

    #[derive(Default)]
    struct ScriptedWebSocket {
        incoming: std::collections::VecDeque<Message>,
        read_polls: usize,
        ready: bool,
        flushed: bool,
        sent: Vec<Message>,
        flush_polls: usize,
    }

    impl Stream for ScriptedWebSocket {
        type Item = Result<Message, tokio_tungstenite::tungstenite::Error>;

        fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.read_polls += 1;
            match self.incoming.pop_front() {
                Some(message) => Poll::Ready(Some(Ok(message))),
                None => Poll::Pending,
            }
        }
    }

    impl Sink<Message> for ScriptedWebSocket {
        type Error = tokio_tungstenite::tungstenite::Error;

        fn poll_ready(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            if self.ready {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }

        fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
            self.sent.push(item);
            Ok(())
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            self.flush_polls += 1;
            if self.flushed {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }

        fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            self.poll_flush(cx)
        }
    }

    #[derive(Default)]
    struct WakeCounter(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for WakeCounter {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn websocket_control_flood_yields_after_bounded_work() {
        let mut stream = ScriptedWebSocket::default();
        // A finite flood makes removing the bound fail instead of hanging the test.
        for index in 0..96 {
            stream.incoming.push_back(match index % 3 {
                0 => Message::Ping(Bytes::new()),
                1 => Message::Pong(Bytes::new()),
                _ => Message::Frame(
                    tokio_tungstenite::tungstenite::protocol::frame::Frame::ping(Bytes::new()),
                ),
            });
        }
        let record = [1, 0, 0, 0, 42];
        stream
            .incoming
            .push_back(Message::Binary(record.to_vec().into()));
        let mut carrier = WsCarrier::new(stream);
        let wakes = Arc::new(WakeCounter::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);
        let mut output = [0; 5];
        let mut buf = ReadBuf::new(&mut output);
        for turn in 1..=3 {
            assert!(Pin::new(&mut carrier)
                .poll_read(&mut cx, &mut buf)
                .is_pending());
            assert_eq!(carrier.stream.read_polls, turn * 32);
            assert!(buf.filled().is_empty());
            assert_eq!(wakes.0.load(std::sync::atomic::Ordering::SeqCst), turn);
        }
        assert!(matches!(
            Pin::new(&mut carrier).poll_read(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled(), record);
        assert_eq!(carrier.stream.read_polls, 97);
    }

    #[test]
    fn websocket_cancelled_flush_retains_buffer_and_sink_flush_phase() {
        use std::future::Future;

        let record = [1, 0, 0, 0, 42];
        for ready_before_cancel in [false, true] {
            let mut carrier = WsCarrier::new(ScriptedWebSocket {
                ready: ready_before_cancel,
                ..Default::default()
            });
            let waker = Waker::from(Arc::new(WakeCounter::default()));
            let mut cx = Context::from_waker(&waker);
            assert!(matches!(
                Pin::new(&mut carrier).poll_write(&mut cx, &record),
                Poll::Ready(Ok(5))
            ));
            {
                let mut flush = std::pin::pin!(carrier.flush());
                assert!(flush.as_mut().poll(&mut cx).is_pending());
            }
            assert_eq!(carrier.stream.sent.len(), usize::from(ready_before_cancel));
            assert_eq!(carrier.write_buf.is_empty(), ready_before_cancel);
            carrier.stream.ready = true;
            carrier.stream.flushed = true;
            let previous_flush_polls = carrier.stream.flush_polls;
            {
                let mut flush = std::pin::pin!(carrier.flush());
                assert!(matches!(flush.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
            }
            assert_eq!(carrier.stream.flush_polls, previous_flush_polls + 1);
            assert_eq!(
                carrier.stream.sent,
                vec![Message::Binary(record.to_vec().into())]
            );
            assert!(carrier.write_buf.is_empty());
        }
    }

    #[test]
    fn websocket_cancelled_read_resumes_and_preserves_buffered_message() {
        use std::future::Future;

        let mut carrier = WsCarrier::new(ScriptedWebSocket::default());
        let waker = Waker::from(Arc::new(WakeCounter::default()));
        let mut cx = Context::from_waker(&waker);
        let mut prefix = [0; 2];
        {
            let mut read = std::pin::pin!(carrier.read_exact(&mut prefix));
            assert!(read.as_mut().poll(&mut cx).is_pending());
        }
        let record = [1, 0, 0, 0, 42];
        carrier
            .stream
            .incoming
            .push_back(Message::Binary(record.to_vec().into()));
        {
            let mut read = std::pin::pin!(carrier.read_exact(&mut prefix));
            assert!(matches!(read.as_mut().poll(&mut cx), Poll::Ready(Ok(2))));
        }
        // A cancelled flush must not discard the unread tail of an inbound message.
        {
            let mut flush = std::pin::pin!(carrier.flush());
            assert!(flush.as_mut().poll(&mut cx).is_pending());
        }
        let mut tail = [0; 3];
        {
            let mut read = std::pin::pin!(carrier.read_exact(&mut tail));
            assert!(matches!(read.as_mut().poll(&mut cx), Poll::Ready(Ok(3))));
        }
        assert_eq!([prefix.as_slice(), tail.as_slice()].concat(), record);
        assert_eq!(carrier.stream.read_polls, 2);
    }

    struct ReadGateState {
        allowed: usize,
        waker: Option<Waker>,
    }

    struct GatedReader {
        bytes: Vec<u8>,
        cursor: usize,
        gate: Arc<Mutex<ReadGateState>>,
        consumed: Option<tokio::sync::oneshot::Sender<()>>,
    }

    struct ReadGate {
        gate: Arc<Mutex<ReadGateState>>,
        total_len: usize,
    }

    impl GatedReader {
        fn new(
            bytes: Vec<u8>,
            initially_allowed: usize,
        ) -> (Self, ReadGate, tokio::sync::oneshot::Receiver<()>) {
            let gate = Arc::new(Mutex::new(ReadGateState {
                allowed: initially_allowed,
                waker: None,
            }));
            let (consumed, receive_consumed) = tokio::sync::oneshot::channel();
            (
                Self {
                    bytes,
                    cursor: 0,
                    gate: Arc::clone(&gate),
                    consumed: Some(consumed),
                },
                ReadGate {
                    gate,
                    total_len: initially_allowed,
                },
                receive_consumed,
            )
        }
    }

    impl ReadGate {
        fn release(&self, full_len: usize) {
            let mut gate = self.gate.lock().unwrap();
            debug_assert_eq!(gate.allowed, self.total_len);
            gate.allowed = full_len;
            if let Some(waker) = gate.waker.take() {
                waker.wake();
            }
        }
    }

    impl AsyncRead for GatedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let allowed = self.gate.lock().unwrap().allowed.min(self.bytes.len());
            if self.cursor >= allowed {
                if let Some(consumed) = self.consumed.take() {
                    let _ = consumed.send(());
                }
                self.gate.lock().unwrap().waker = Some(context.waker().clone());
                return Poll::Pending;
            }

            let count = (allowed - self.cursor).min(output.remaining());
            output.put_slice(&self.bytes[self.cursor..self.cursor + count]);
            self.cursor += count;
            Poll::Ready(Ok(()))
        }
    }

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
            initiate(
                &mut a,
                std::sync::Arc::new(initiator_kp.clone()),
                responder_static
            ),
            respond(
                &mut b,
                std::sync::Arc::new(responder_kp.clone()),
                &pinned_on_responder
            ),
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
    async fn ordinary_session_pairing_frame_vectors() {
        use crate::{
            frame::{FedHeader, FrameAssembler},
            session::{
                exchange_hello, send_hello_refusal_bye, CloseReason, HelloError, HelloParams,
                SessionDriver, SessionEvent,
            },
        };
        use serde_json::Value;
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../test-vectors/fed-pairing-v1/frames.json"
        ))
        .unwrap();
        // Version 1.2 replaces the case in which the computer sends no hello,
        // because the phone now waits for that hello before it sends its own.
        let replaced: Value = serde_json::from_str(include_str!(
            "../../../test-vectors/fed-pairing-v1.2/frames.json"
        ))
        .unwrap();
        let handshakes: Value = serde_json::from_str(include_str!(
            "../../../test-vectors/fed-pairing-v1/handshakes.json"
        ))
        .unwrap();
        let hs = &handshakes["plain_ik_control"];
        let hex_bytes = |value: &Value| hex::decode(value.as_str().unwrap()).unwrap();
        let after = vectors["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["id"] == "pairing_result_after_plain_ik_hello")
            .unwrap();
        let header = &after["records"][1]["header"];
        let params = HelloParams {
            max_subscriptions: crate::profile::DEFAULT_MAX_SUBSCRIPTIONS,
            max_body_bytes: header["max_body_bytes"].as_u64().unwrap(),
            max_in_flight: header["max_in_flight"].as_u64().unwrap(),
            keepalive_interval_ms: header["keepalive_interval_ms"].as_u64().unwrap(),
            incarnation: header["incarnation"].as_str().unwrap().into(),
            ledger_epoch: header["ledger_epoch"].as_str().unwrap().into(),
            device_name: header["device_name"].as_str().unwrap().into(),
            features: vec![],
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
        };
        for (id, file) in [
            ("pairing_result_on_plain_ik", &replaced),
            ("pairing_result_after_plain_ik_hello", &vectors),
        ] {
            let case = file["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|case| case["id"] == id)
                .unwrap();
            assert_eq!(case["expected"]["phone_outcome"], "protocol_violation");
            let si = hex_bytes(&hs["initiator_static"]["private"]);
            let sr = hex_bytes(&hs["responder_static"]["private"]);
            let ei = hex_bytes(&hs["initiator_ephemeral"]["private"]);
            let er = hex_bytes(&hs["responder_ephemeral"]["private"]);
            let remote = hex_bytes(&hs["responder_static"]["public"]);
            let mut initiator = Builder::new(NOISE_PATTERN.parse().unwrap())
                .prologue(PROLOGUE)
                .unwrap()
                .local_private_key(&si)
                .unwrap()
                .remote_public_key(&remote)
                .unwrap()
                .fixed_ephemeral_key_for_testing_only(&ei)
                .build_initiator()
                .unwrap();
            let mut responder = Builder::new(NOISE_PATTERN.parse().unwrap())
                .prologue(PROLOGUE)
                .unwrap()
                .local_private_key(&sr)
                .unwrap()
                .fixed_ephemeral_key_for_testing_only(&er)
                .build_responder()
                .unwrap();
            let mut msg1 = [0; 96];
            initiator.write_message(&[], &mut msg1).unwrap();
            assert_eq!(msg1.as_slice(), hex_bytes(&hs["message1"]));
            responder.read_message(&msg1, &mut []).unwrap();
            let mut msg2 = [0; 48];
            responder.write_message(&[], &mut msg2).unwrap();
            assert_eq!(msg2.as_slice(), hex_bytes(&hs["message2"]));
            initiator.read_message(&msg2, &mut []).unwrap();
            let remote_key = PublicKey::from_bytes_unchecked(remote.try_into().unwrap());
            let phone_key = PublicKey::from_bytes_unchecked(
                hex_bytes(&hs["initiator_static"]["public"])
                    .try_into()
                    .unwrap(),
            );
            let mut phone = finish(initiator, remote_key, true).unwrap();
            let mut computer = finish(responder, phone_key, false).unwrap();
            let (mut stream, mut peer) = tokio::io::duplex(1 << 20);
            peer.write_all(&hex_bytes(&case["records"][0]["transport_record_hex"]))
                .await
                .unwrap();
            let negotiation = exchange_hello(&mut stream, &mut phone, &params).await;
            let task = if id == "pairing_result_on_plain_ik" {
                let error = negotiation.expect_err("a pairing result cannot replace hello");
                assert!(matches!(error, HelloError::Protocol { .. }));
                assert!(send_hello_refusal_bye(&mut stream, &mut phone, &error)
                    .await
                    .unwrap());
                drop(stream);
                None
            } else {
                let (driver, _handle, mut events) =
                    SessionDriver::new(stream, phone, negotiation.unwrap(), params.clone());
                let task = tokio::spawn(driver.run());
                peer.write_all(&hex_bytes(&case["records"][2]["transport_record_hex"]))
                    .await
                    .unwrap();
                let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
                    .await
                    .expect("pairing_result after hello must close as protocol violation")
                    .unwrap();
                assert!(
                    matches!(event, SessionEvent::Closed(CloseReason::Violation { .. })),
                    "{id}: {event:?}"
                );
                Some(task)
            };
            // After a hello, ours consumes nonce 0 and the violation bye
            // nonce 1. Without one, the bye is our only frame.
            if case["expected"]["phone_sends_hello"] != false {
                let hello_ciphertext = read_outer_record(&mut peer).await.unwrap();
                assert_eq!(
                    hello_ciphertext,
                    hex_bytes(&after["records"][1]["ciphertext_hex"])
                );
                let hello_plaintext = computer.decrypt_message(&hello_ciphertext).unwrap();
                assert_eq!(
                    hello_plaintext,
                    hex_bytes(&after["records"][1]["plaintext_frame_hex"])
                );
            }
            let mut bye = Vec::new();
            computer.recv_chunk(&mut peer, &mut bye).await.unwrap();
            let frames = FrameAssembler::new(4096).feed(&bye).unwrap();
            assert!(
                matches!(&frames[0].header, FedHeader::Bye { code, .. } if code == "fed_protocol_violation")
            );
            if let Some(task) = task {
                task.await.unwrap();
            }
            let mut byte = [0];
            assert_eq!(
                tokio::io::AsyncReadExt::read(&mut peer, &mut byte)
                    .await
                    .unwrap(),
                0
            );
        }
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
    async fn reusable_prefixed_records_match_legacy_wire_bytes_and_nonce_accounting() {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let (init, resp, _a, _b) = establish(&alice, &bob, vec![alice.public()]).await;
        let mut sender = init.expect("initiator side");
        let mut receiver = resp.expect("responder side");
        let mut record = Vec::with_capacity(4 + MAX_NOISE_MESSAGE);
        let original_capacity = record.capacity();
        let original_ptr = record.as_ptr();

        for (index, plaintext_len) in [0, 1, 31, MAX_PLAINTEXT].into_iter().enumerate() {
            let plaintext = (0..plaintext_len)
                .map(|offset| (offset % 251) as u8)
                .collect::<Vec<_>>();
            sender
                .encrypt_outer_record_into(&plaintext, &mut record)
                .unwrap();

            let ciphertext_len = u32::from_le_bytes(record[..4].try_into().unwrap()) as usize;
            assert_eq!(ciphertext_len, plaintext_len + NOISE_TAG_LEN);
            assert_eq!(record.len(), 4 + ciphertext_len);
            assert_eq!(record.capacity(), original_capacity);
            assert_eq!(record.as_ptr(), original_ptr);

            let mut legacy_wire = Vec::new();
            write_outer_record(&mut legacy_wire, &record[4..])
                .await
                .unwrap();
            assert_eq!(record, legacy_wire);
            assert_eq!(sender.messages_sent(), (index + 1) as u64);
            assert_eq!(receiver.decrypt_message(&record[4..]).unwrap(), plaintext);
        }
    }

    #[tokio::test]
    async fn websocket_carrier_preserves_handshake_and_message_boundaries() {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let (mut a, mut b) = websocket_pair().await;
        let responder_static = bob.public();
        let pinned = [alice.public()];
        let (init, resp) = tokio::join!(
            initiate(&mut a, std::sync::Arc::new(alice.clone()), responder_static),
            respond(&mut b, std::sync::Arc::new(bob.clone()), &pinned),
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
    async fn websocket_carrier_retains_partial_record_between_small_reads() {
        let (sender, mut receiver) = websocket_pair().await;
        let mut sender = sender.into_inner();
        let payload = b"split across reads";
        let mut record = Vec::with_capacity(4 + payload.len());
        record.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        record.extend_from_slice(payload);
        sender
            .send(Message::Binary(record.clone().into()))
            .await
            .unwrap();

        let mut received = Vec::with_capacity(record.len());
        while received.len() < record.len() {
            let mut chunk = [0_u8; 3];
            let count = std::future::poll_fn(|context| {
                let mut read_buf = ReadBuf::new(&mut chunk);
                match Pin::new(&mut receiver).poll_read(context, &mut read_buf) {
                    Poll::Ready(result) => Poll::Ready(result.map(|()| read_buf.filled().len())),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await
            .unwrap();
            assert!(count > 0);
            received.extend_from_slice(&chunk[..count]);

            if received.len() < record.len() {
                assert_eq!(receiver.read_pos, received.len());
                assert_eq!(receiver.read_buf.len(), record.len());
            } else {
                assert_eq!(receiver.read_pos, 0);
                assert!(receiver.read_buf.is_empty());
            }
        }
        assert_eq!(received, record);
    }

    #[tokio::test]
    async fn unpinned_initiator_receives_zero_bytes_not_a_hello_refusal() {
        let local = DeviceKeypair::generate().unwrap();
        let unpinned = DeviceKeypair::generate().unwrap();
        let (mut peer, mut stream) = tokio::io::duplex(1 << 20);
        let mut hs = builder()
            .local_private_key(unpinned.private_bytes())
            .unwrap()
            .remote_public_key(local.public().as_bytes())
            .unwrap()
            .build_initiator()
            .unwrap();
        let mut msg = [0u8; 96];
        let len = hs.write_message(&[], &mut msg).unwrap();
        write_outer_record(&mut peer, &msg[..len]).await.unwrap();
        assert!(matches!(
            respond(&mut stream, std::sync::Arc::new(local.clone()), &[]).await,
            Err(TransportError::UnknownInitiator { .. })
        ));
        drop(stream);
        let mut response = Vec::new();
        peer.read_to_end(&mut response).await.unwrap();
        assert!(
            response.is_empty(),
            "pre-auth refusal must write zero bytes"
        );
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
        let responder = tokio::spawn(async move {
            let result = respond(&mut b, std::sync::Arc::new(bob.clone()), &pinned).await;
            drop(b);
            result
        });
        let (mal_res, bob_res) = tokio::join!(
            async {
                let r = initiate(&mut m, std::sync::Arc::new(mallory.clone()), bob_static).await;
                // Close mallory's write half so bob's read can't block forever
                // if the assertion setup is wrong.
                drop(m);
                r
            },
            responder,
        );
        let bob_res = bob_res.unwrap();

        assert!(
            matches!(bob_res, Err(TransportError::UnknownInitiator { .. })),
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
        let responder = tokio::spawn(async move {
            let result = respond(&mut b, std::sync::Arc::new(bob.clone()), &pinned).await;
            drop(b);
            result
        });
        let (alice_res, bob_res) = tokio::join!(
            initiate(&mut a, std::sync::Arc::new(alice.clone()), carol_static),
            responder,
        );
        let bob_res = bob_res.unwrap();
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
    async fn decrypt_into_clears_plaintext_after_authentication_failure() {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let (init, resp, _a, _b) = establish(&alice, &bob, vec![alice.public()]).await;
        let mut init = init.unwrap();
        let mut resp = resp.unwrap();
        let mut ciphertext = init.encrypt_message(b"authenticated payload").unwrap();
        ciphertext[0] ^= 1;
        let mut plaintext = b"stale plaintext".to_vec();

        let result = resp.decrypt_message_into(&ciphertext, &mut plaintext);

        assert!(matches!(result, Err(TransportError::Noise(_))));
        assert!(
            plaintext.is_empty(),
            "failed authentication must clear output"
        );
    }

    #[tokio::test]
    async fn outer_record_reader_resumes_after_cancelled_partial_reads() {
        let payload = (0..97).map(|index| (index % 251) as u8).collect::<Vec<_>>();
        let mut record = Vec::with_capacity(4 + payload.len());
        record.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        record.extend_from_slice(&payload);
        let boundaries = [1, 2, 3, 4, 5, 17, 4 + payload.len() / 2, record.len() - 1];

        for boundary in boundaries {
            let (mut reader, gate, mut consumed) = GatedReader::new(record.clone(), boundary);
            let mut state = OuterRecordReadState::new();
            {
                let read = state.read_next(&mut reader);
                tokio::pin!(read);
                tokio::select! {
                    biased;
                    result = &mut read => panic!("read unexpectedly completed at {boundary}: {result:?}"),
                    result = &mut consumed => result.expect("reader reached the gate"),
                }
            }

            gate.release(record.len());
            assert_eq!(state.read_next(&mut reader).await.unwrap(), payload.len());
            assert_eq!(state.ciphertext(), payload, "boundary={boundary}");
        }
    }

    /// A buffered reader keeps the bytes it read ahead across a cancelled
    /// read, whichever byte the carrier stopped at.
    #[tokio::test]
    async fn buffered_record_reader_resumes_after_cancelled_partial_reads() {
        let payload = (0..97).map(|index| (index % 251) as u8).collect::<Vec<_>>();
        let mut record = Vec::with_capacity(4 + payload.len());
        record.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        record.extend_from_slice(&payload);
        let boundaries = [1, 2, 3, 4, 5, 17, 4 + payload.len() / 2, record.len() - 1];

        for boundary in boundaries {
            let (mut reader, gate, mut consumed) = GatedReader::new(record.clone(), boundary);
            let mut state = OuterRecordReadState::buffered();
            {
                let read = state.read_next(&mut reader);
                tokio::pin!(read);
                tokio::select! {
                    biased;
                    result = &mut read => panic!("read unexpectedly completed at {boundary}: {result:?}"),
                    result = &mut consumed => result.expect("reader reached the gate"),
                }
            }

            gate.release(record.len());
            assert_eq!(state.read_next(&mut reader).await.unwrap(), payload.len());
            assert_eq!(state.ciphertext(), payload, "boundary={boundary}");
        }
    }

    /// Records that arrive together are served from what one read brought in:
    /// the ones behind the first still arrive after the carrier has ended.
    #[tokio::test]
    async fn buffered_record_reader_serves_queued_records_from_its_buffer() {
        let payloads: Vec<Vec<u8>> = (1..=3u8).map(|n| vec![n; 10 * n as usize]).collect();
        let mut wire = Vec::new();
        for payload in &payloads {
            wire.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            wire.extend_from_slice(payload);
        }
        let (mut sender, mut receiver) = tokio::io::duplex(1 << 16);
        tokio::io::AsyncWriteExt::write_all(&mut sender, &wire)
            .await
            .unwrap();
        drop(sender);
        let mut state = OuterRecordReadState::buffered();
        for payload in &payloads {
            assert_eq!(state.read_next(&mut receiver).await.unwrap(), payload.len());
            assert_eq!(state.ciphertext(), payload.as_slice());
            state.finish_record();
        }
        assert!(
            state.read_next(&mut receiver).await.is_err(),
            "the carrier has ended"
        );
    }

    /// Two encrypted records over a duplex whose sending half the test writes
    /// raw bytes into, so it can stop partway through the first record.
    struct CutRecordSetup {
        receiver: NoiseSession,
        writer: tokio::io::DuplexStream,
        reader: tokio::io::DuplexStream,
        first_plaintext: Vec<u8>,
        first_record: Vec<u8>,
        second_plaintext: Vec<u8>,
        second_record: Vec<u8>,
    }

    async fn cut_record_setup() -> CutRecordSetup {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let (init, resp, writer, reader) = establish(&alice, &bob, vec![alice.public()]).await;
        let mut sender = init.unwrap();
        let first_plaintext = (0..200)
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        let second_plaintext = b"the record after the cut".to_vec();
        let mut first_record = Vec::new();
        sender
            .encrypt_outer_record_into(&first_plaintext, &mut first_record)
            .unwrap();
        let mut second_record = Vec::new();
        sender
            .encrypt_outer_record_into(&second_plaintext, &mut second_record)
            .unwrap();
        CutRecordSetup {
            receiver: resp.unwrap(),
            writer,
            reader,
            first_plaintext,
            first_record,
            second_plaintext,
            second_record,
        }
    }

    /// Cut points inside the length prefix, at its end, and inside the payload.
    fn cut_points(record_len: usize) -> [usize; 6] {
        [1, 3, 4, 5, record_len / 2, record_len - 1]
    }

    /// A receive cancelled after taking part of a record must not lose it.
    ///
    /// The receive is polled first in a biased `select!`, so it drains the
    /// partial record from the duplex and parks; the always-ready arm then wins
    /// and the receive future is dropped mid-record. The rest of the record and
    /// a following one are then written, and both must decode exactly.
    #[tokio::test]
    async fn record_reader_keeps_a_record_cancelled_mid_read() {
        let probe = cut_record_setup().await;
        for cut in cut_points(probe.first_record.len()) {
            let mut setup = cut_record_setup().await;
            setup
                .writer
                .write_all(&setup.first_record[..cut])
                .await
                .unwrap();
            let mut records = RecordReader::new();
            let mut out = Vec::new();
            tokio::select! {
                biased;
                result = records.recv_chunk(&mut setup.receiver, &mut setup.reader, &mut out) => {
                    panic!("receive completed from a partial record at cut {cut}: {result:?}")
                }
                () = std::future::ready(()) => {}
            }
            assert!(out.is_empty(), "a cancelled receive must not touch out");

            setup
                .writer
                .write_all(&setup.first_record[cut..])
                .await
                .unwrap();
            setup.writer.write_all(&setup.second_record).await.unwrap();
            // Closing the writer turns any lost byte into an error rather than
            // a receive that waits forever for bytes that will never come.
            drop(setup.writer);

            let len = records
                .recv_chunk(&mut setup.receiver, &mut setup.reader, &mut out)
                .await
                .unwrap_or_else(|error| panic!("cut {cut}: {error:?}"));
            assert_eq!(len, setup.first_plaintext.len(), "cut {cut}");
            assert_eq!(out, setup.first_plaintext, "cut {cut}");

            out.clear();
            records
                .recv_chunk(&mut setup.receiver, &mut setup.reader, &mut out)
                .await
                .unwrap_or_else(|error| panic!("cut {cut}, next record: {error:?}"));
            assert_eq!(out, setup.second_plaintext, "cut {cut}");
        }
    }

    /// The same cancellation against [`NoiseSession::recv_chunk`] loses the
    /// record, which is why test peers that race a receive must not use it.
    /// It also shows the scenario above really does cancel mid-record.
    #[tokio::test]
    async fn noise_session_recv_chunk_loses_a_record_cancelled_mid_read() {
        let probe = cut_record_setup().await;
        for cut in cut_points(probe.first_record.len()) {
            let mut setup = cut_record_setup().await;
            setup
                .writer
                .write_all(&setup.first_record[..cut])
                .await
                .unwrap();
            let mut out = Vec::new();
            tokio::select! {
                biased;
                result = setup.receiver.recv_chunk(&mut setup.reader, &mut out) => {
                    panic!("receive completed from a partial record at cut {cut}: {result:?}")
                }
                () = std::future::ready(()) => {}
            }

            setup
                .writer
                .write_all(&setup.first_record[cut..])
                .await
                .unwrap();
            setup.writer.write_all(&setup.second_record).await.unwrap();
            drop(setup.writer);

            // The bytes taken before the cancel are gone, so this read starts
            // inside the first record: a bogus length, a short read, or a
            // failed decrypt, but never the first plaintext.
            let result = setup.receiver.recv_chunk(&mut setup.reader, &mut out).await;
            assert!(
                result.is_err(),
                "cut {cut}: expected the cancelled record to be lost, got {result:?} with {} bytes",
                out.len()
            );
            assert!(out.is_empty(), "cut {cut}");
        }
    }

    #[tokio::test]
    async fn resumable_outer_record_rejects_oversize_before_resizing() {
        let declared: u32 = 16 * 1024 * 1024;
        let bytes = declared.to_le_bytes();
        let mut reader = &bytes[..];
        let mut state = OuterRecordReadState::new();

        let result = state.read_next(&mut reader).await;

        assert!(matches!(
            result,
            Err(TransportError::OversizeRecord { declared: value })
                if value == declared as usize
        ));
        assert_eq!(state.ciphertext.capacity(), 0);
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
            let res = respond(&mut b, std::sync::Arc::new(bob.clone()), &pinned).await;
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
                .remote_public_key(bob_static.as_bytes())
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

    #[tokio::test]
    async fn websocket_carrier_rejects_oversize_before_copying_payload() {
        let (client, mut server) = websocket_pair().await;
        let mut client = client.into_inner();
        let declared: u32 = 16 * 1024 * 1024;
        client
            .send(Message::Binary(declared.to_le_bytes().to_vec().into()))
            .await
            .unwrap();

        let error = read_outer_record(&mut server).await;

        assert!(matches!(
            error,
            Err(TransportError::WsFraming(WsFramingError::OversizeRecord {
                declared: value
            })) if value == declared as usize
        ));
    }
}

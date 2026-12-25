#![allow(dead_code)]
//! Dial-only fed-wire peer. Noise, header serialization and record I/O belong to fed-core.

use std::{
    collections::VecDeque,
    path::Path,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use fed_core::{
    frame::{
        encode_frame, CallSurface, EffectRef, FedFrame, FedHeader, FrameAssembler,
        HelloAnnouncement, HelloHeader,
    },
    identity::{DeviceKeypair, PublicKey},
    session::{
        bye_header, call_header, catalog_header, effect_status_header, encode_hello,
        exchange_hello, exchange_hello_announcing, exchange_share_hello, keepalive_header,
        HelloError, HelloParams, NegotiatedSession,
    },
    transport::{initiate, NoiseSession, RecordReader, TransportError},
};
use serde_json::Value;
use tokio::{
    io::{AsyncRead, ReadBuf},
    net::TcpStream,
    time::Instant,
};

/// Safety net for real-daemon and peer events, not a protocol timing assertion.
/// Leave scheduling slack even when the advertised keepalive interval is 1 s.
pub(crate) const HANG_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub(crate) enum ReadOutcome {
    Frame(Box<FedFrame>),
    Bye(String),
    Eof,
    Silence,
}

pub(crate) struct ConformancePeer {
    stream: TcpStream,
    noise: NoiseSession,
    /// Every receive after the hello exchange goes through this one reader.
    /// `read` can cancel a receive when its deadline passes or a keepalive is
    /// due, so the reader must outlive that receive to keep a partly read
    /// record.
    records: RecordReader,
    record_bytes: usize,
    eof_was_clean: bool,
    assembler: FrameAssembler,
    queued: VecDeque<FedFrame>,
    pub(crate) negotiated: Option<NegotiatedSession>,
    pub(crate) ours: HelloParams,
    send_keepalives: bool,
    next_keepalive: Instant,
}

impl ConformancePeer {
    /// The listener readiness poll is the caller's responsibility before each first dial.
    pub(crate) async fn dial(
        address: &str,
        key_path: &Path,
        server_key_hex: &str,
        ours: HelloParams,
    ) -> Self {
        match Self::try_dial(address, key_path, server_key_hex, ours).await {
            Ok(peer) => peer,
            // Name who answered the dial: a reset or close from a listener that
            // is not this rig's daemon reads exactly like a daemon refusal.
            Err((error, local)) => panic!(
                "Noise IK initiator: {error:?} (dialled {address} from {local:?}; {})",
                super::describe_listener_owner(address)
            ),
        }
    }

    /// [`Self::dial`], returning a Noise handshake failure instead of
    /// panicking, with the local address it was dialled from. A failed TCP
    /// connect or a responder that never answers still panics: neither is a
    /// refusal a caller can retry.
    pub(crate) async fn try_dial(
        address: &str,
        key_path: &Path,
        server_key_hex: &str,
        ours: HelloParams,
    ) -> Result<Self, (TransportError, std::io::Result<std::net::SocketAddr>)> {
        let mut stream = tokio::time::timeout(HANG_TIMEOUT, TcpStream::connect(address))
            .await
            .expect("timed out awaiting fed TCP connection")
            .expect("fed TCP dial");
        let key = DeviceKeypair::load(key_path).expect("peer private key");
        let server_key = PublicKey::from_hex(server_key_hex).expect("pinned server public key");
        let noise = match tokio::time::timeout(
            HANG_TIMEOUT,
            initiate(&mut stream, std::sync::Arc::new(key.clone()), server_key),
        )
        .await
        .expect("timed out awaiting Noise IK responder")
        {
            Ok(noise) => noise,
            Err(error) => return Err((error, stream.local_addr())),
        };
        let next_keepalive = Instant::now() + Duration::from_millis(ours.keepalive_interval_ms);
        Ok(Self {
            stream,
            noise,
            records: RecordReader::new(),
            record_bytes: 0,
            eof_was_clean: false,
            assembler: FrameAssembler::new(ours.max_body_bytes as usize),
            queued: VecDeque::new(),
            negotiated: None,
            ours,
            send_keepalives: false,
            next_keepalive,
        })
    }

    pub(crate) async fn hello(&mut self) -> &NegotiatedSession {
        self.try_hello().await.expect("fed hello")
    }

    pub(crate) fn handshake_hash(&self) -> [u8; 32] {
        self.noise.handshake_hash()
    }

    /// [`Self::hello`], returning a failed exchange instead of panicking. A
    /// server that never answers still panics.
    pub(crate) async fn try_hello(&mut self) -> Result<&NegotiatedSession, HelloError> {
        self.try_hello_announcing(&HelloAnnouncement::default())
            .await
    }

    pub(crate) async fn try_hello_announcing(
        &mut self,
        announce: &HelloAnnouncement,
    ) -> Result<&NegotiatedSession, HelloError> {
        let negotiated = tokio::time::timeout(
            HANG_TIMEOUT,
            exchange_hello_announcing(&mut self.stream, &mut self.noise, &self.ours, announce),
        )
        .await
        .expect("timed out awaiting fed hello exchange")?;
        Ok(self.negotiated.insert(negotiated))
    }

    /// Open a share session as the current library does it.
    pub(crate) async fn share_hello(&mut self) -> &NegotiatedSession {
        let negotiated = tokio::time::timeout(
            HANG_TIMEOUT,
            exchange_share_hello(
                &mut self.stream,
                &mut self.noise,
                &self.ours,
                &Default::default(),
            ),
        )
        .await
        .expect("timed out awaiting fed share hello exchange")
        .expect("share hello");
        self.negotiated.insert(negotiated)
    }

    /// For a caller-authored hello, do not call exchange_hello: it would send a second hello.
    pub(crate) async fn raw_hello(&mut self, header: &[u8], timeout: Duration) -> ReadOutcome {
        self.send_frame(header, &[]).await;
        self.read(timeout).await
    }

    pub(crate) async fn ordinary_raw_hello(&mut self, timeout: Duration) -> ReadOutcome {
        let header = encode_hello(&self.ours, &Default::default());
        self.raw_hello(&header, timeout).await
    }

    pub(crate) fn limits_and_features(&self) -> (u64, u64, &[String]) {
        let session = self.negotiated.as_ref().expect("negotiated hello required");
        (
            session.peer_max_body_bytes,
            session.peer_max_in_flight,
            &session.peer_features,
        )
    }

    pub(crate) async fn send_plaintext(&mut self, bytes: &[u8]) {
        self.noise
            .send_all(&mut self.stream, bytes)
            .await
            .expect("Noise record write");
    }

    pub(crate) async fn send_frame(&mut self, header: &[u8], body: &[u8]) {
        self.send_plaintext(&encode_frame(header, body).unwrap())
            .await;
    }

    #[allow(clippy::too_many_arguments)] // Keep each controllable call-header field explicit.
    pub(crate) async fn call(
        &mut self,
        seq: u64,
        module: &str,
        surface: Option<&CallSurface>,
        mutating: Option<bool>,
        watermark: Option<&EffectRef>,
        deadline_ms: u64,
        body: &Value,
    ) {
        let header = call_header(
            &self.ours.incarnation,
            seq,
            module,
            surface,
            mutating,
            watermark,
            deadline_ms,
        );
        self.send_frame(&header, &serde_json::to_vec(body).unwrap())
            .await;
    }

    pub(crate) async fn catalog(&mut self, generation: u64, body: &Value) {
        self.send_frame(
            &catalog_header(generation),
            &serde_json::to_vec(body).unwrap(),
        )
        .await;
    }

    pub(crate) async fn effect_status(&mut self, seq: u64) {
        self.send_frame(&effect_status_header(&self.ours.incarnation, seq), &[])
            .await;
    }

    pub(crate) async fn bye(&mut self, code: &str) {
        self.send_frame(&bye_header(code, "peer closing"), &[])
            .await;
    }

    pub(crate) async fn keepalive(&mut self, watermark: Option<&EffectRef>) {
        self.send_frame(&keepalive_header(watermark), &[]).await;
        self.next_keepalive =
            Instant::now() + Duration::from_millis(self.ours.keepalive_interval_ms);
    }

    /// Enable while dispatches are held; disabling it deliberately withholds keepalives.
    pub(crate) fn keepalives_during_hold(&mut self, enabled: bool) {
        self.send_keepalives = enabled;
        self.next_keepalive =
            Instant::now() + Duration::from_millis(self.ours.keepalive_interval_ms);
    }

    /// Send only a short body fragment following an arbitrary declared header, then
    /// read for a typed refusal before sending more. Stop immediately on a close.
    pub(crate) async fn partial_body_until_close(
        &mut self,
        header: &[u8],
        first: &[u8],
        rest: &[u8],
        timeout: Duration,
    ) -> ReadOutcome {
        assert!(!first.is_empty() && !rest.is_empty());
        // fed-core owns the framing. Only the transport-record boundary is
        // chosen here, so the receiver sees a declaration before the full body.
        let frame = encode_frame(header, &[first, rest].concat()).unwrap();
        let cut = 4 + header.len() + 4 + first.len();
        self.send_plaintext(&frame[..cut]).await;
        match self.read(timeout).await {
            close @ (ReadOutcome::Bye(_) | ReadOutcome::Eof) => close,
            other => {
                self.send_plaintext(&frame[cut..]).await;
                other
            }
        }
    }

    /// Each inbound post-hello byte is decrypted by C1; the fed-core assembler
    /// handles framing across transport record boundaries and multiple frames.
    pub(crate) async fn read(&mut self, timeout: Duration) -> ReadOutcome {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(frame) = self.queued.pop_front() {
                return match frame.header {
                    FedHeader::Bye { code, .. } => ReadOutcome::Bye(code),
                    _ => ReadOutcome::Frame(Box::new(frame)),
                };
            }
            let mut plaintext = Vec::new();
            let next_keepalive = self.next_keepalive;
            let received = if self.send_keepalives {
                tokio::select! {
                    result = tokio::time::timeout_at(deadline, self.recv_plaintext(&mut plaintext)) => result,
                    _ = tokio::time::sleep_until(next_keepalive) => {
                        self.keepalive(None).await;
                        continue;
                    }
                }
            } else {
                tokio::time::timeout_at(deadline, self.recv_plaintext(&mut plaintext)).await
            };
            match received {
                Err(_) => return ReadOutcome::Silence,
                Ok(Err(error)) => {
                    self.eof_was_clean =
                        clean_eof(&error, self.record_bytes, self.assembler.in_progress());
                    eprintln!("scripted peer receive ended: {error:?}");
                    return ReadOutcome::Eof;
                }
                Ok(Ok(_)) => self
                    .queued
                    .extend(self.assembler.feed(&plaintext).expect("fed frame parse")),
            }
        }
    }

    async fn recv_plaintext(&mut self, plaintext: &mut Vec<u8>) -> Result<usize, TransportError> {
        let mut reader = CountRead {
            reader: &mut self.stream,
            bytes: &mut self.record_bytes,
        };
        let result = self
            .records
            .recv_chunk(&mut self.noise, &mut reader, plaintext)
            .await;
        if result.is_ok() {
            self.record_bytes = 0;
            self.eof_was_clean = false;
        }
        result
    }

    pub(crate) fn eof_was_clean(&self) -> bool {
        self.eof_was_clean
    }

    pub(crate) fn hello_frame(outcome: ReadOutcome) -> HelloHeader {
        match outcome {
            ReadOutcome::Frame(frame) if matches!(frame.header, FedHeader::Hello(_)) => {
                let FedHeader::Hello(hello) = frame.header else {
                    unreachable!()
                };
                hello
            }
            other => panic!("expected peer hello, got {other:?}"),
        }
    }
}

// The transport API reports the same UnexpectedEof for a clean close and a
// truncated record. Keep progress outside each cancelable receive so a close
// check cannot mistake a partial record for a clean boundary.
struct CountRead<'a, R> {
    reader: &'a mut R,
    bytes: &'a mut usize,
}

impl<R: AsyncRead + Unpin> AsyncRead for CountRead<'_, R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut *this.reader).poll_read(cx, buf);
        *this.bytes += buf.filled().len() - before;
        result
    }
}

fn clean_eof(error: &TransportError, record_bytes: usize, frame_in_progress: bool) -> bool {
    matches!(error, TransportError::Io(error) if error.kind() == std::io::ErrorKind::UnexpectedEof)
        && record_bytes == 0
        && !frame_in_progress
}

#[cfg(test)]
mod close_boundary_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn eof() -> TransportError {
        TransportError::Io(std::io::ErrorKind::UnexpectedEof.into())
    }

    #[test]
    fn clean_eof_accepts_only_a_complete_boundary() {
        assert!(clean_eof(&eof(), 0, false));
        assert!(
            !clean_eof(&eof(), 1, false),
            "a partial record is not a clean close"
        );
        assert!(
            !clean_eof(&eof(), 0, true),
            "a partial frame is not a clean close"
        );
    }

    #[test]
    fn clean_eof_rejects_reset_and_decryption_errors() {
        assert!(!clean_eof(
            &TransportError::Io(std::io::ErrorKind::ConnectionReset.into()),
            0,
            false
        ));
        assert!(!clean_eof(
            &TransportError::Noise("bad tag".into()),
            0,
            false
        ));
    }

    #[test]
    fn clean_eof_rejects_a_body_pending_logical_frame() {
        let body = br#"{"modules":[]}"#;
        let frame = encode_frame(&catalog_header(1), body).unwrap();
        let split = frame.len() - body.len();
        let mut assembler = FrameAssembler::new(4096);
        assert!(assembler.feed(&frame[..split]).unwrap().is_empty());
        assert_eq!(assembler.buffered_len(), 0);
        assert!(assembler.in_progress());
        assert!(!clean_eof(&eof(), 0, assembler.in_progress()));
        assert_eq!(assembler.feed(body).unwrap().len(), 1);
        assert!(clean_eof(&eof(), 0, assembler.in_progress()));
    }

    #[tokio::test]
    async fn record_byte_counter_survives_cancelled_reads() {
        let (mut writer, mut reader) = tokio::io::duplex(16);
        writer.write_all(&[0]).await.unwrap();
        let mut bytes = 0;
        {
            let mut counted = CountRead {
                reader: &mut reader,
                bytes: &mut bytes,
            };
            let mut buf = [0; 2];
            tokio::select! {
                biased;
                result = counted.read_exact(&mut buf) => panic!("partial record completed: {result:?}"),
                _ = std::future::ready(()) => {}
            }
        }
        assert_eq!(bytes, 1, "the cancelled receive must retain read progress");
        writer.shutdown().await.unwrap();
        let mut counted = CountRead {
            reader: &mut reader,
            bytes: &mut bytes,
        };
        let error = counted.read_exact(&mut [0; 1]).await.unwrap_err();
        assert!(!clean_eof(&TransportError::Io(error), bytes, false));
    }

    #[tokio::test]
    async fn peer_read_distinguishes_clean_eof_from_truncation_and_corruption() {
        for (mode, name) in [
            "complete frame",
            "partial length prefix",
            "partial ciphertext",
            "partial logical frame",
            "corrupt ciphertext",
        ]
        .into_iter()
        .enumerate()
        {
            let client_key = DeviceKeypair::generate().unwrap();
            let server_key = DeviceKeypair::generate().unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (client, server) = tokio::join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept()
            );
            let mut client = client.unwrap();
            let (mut server, _) = server.unwrap();
            let pinned = [client_key.public()];
            let (client_noise, server_noise) = tokio::join!(
                initiate(
                    &mut client,
                    std::sync::Arc::new(client_key.clone()),
                    server_key.public()
                ),
                fed_core::transport::respond(
                    &mut server,
                    std::sync::Arc::new(server_key.clone()),
                    &pinned
                )
            );
            let ours = crate::common::conformance::serving::hello_params(
                &uuid::Uuid::new_v4().to_string(),
                &[],
                "close-boundary-epoch",
            );
            let mut peer = ConformancePeer {
                stream: client,
                noise: client_noise.unwrap(),
                records: RecordReader::new(),
                record_bytes: 0,
                eof_was_clean: false,
                assembler: FrameAssembler::new(ours.max_body_bytes as usize),
                queued: VecDeque::new(),
                negotiated: None,
                ours: ours.clone(),
                send_keepalives: false,
                next_keepalive: Instant::now(),
            };
            let mut server_noise = server_noise.unwrap();
            {
                let (_, result) = tokio::join!(
                    peer.hello(),
                    exchange_hello(&mut server, &mut server_noise, &ours)
                );
                result.unwrap();
            }
            peer.keepalives_during_hold(false);
            let plaintext = if mode == 3 {
                let body = br#"{"modules":[]}"#;
                let mut frame = encode_frame(&catalog_header(1), body).unwrap();
                frame.truncate(frame.len() - body.len());
                frame
            } else {
                encode_frame(&keepalive_header(None), &[]).unwrap()
            };
            let mut record = Vec::new();
            server_noise
                .encrypt_outer_record_into(&plaintext, &mut record)
                .unwrap();
            match mode {
                1 => record.truncate(2),
                2 => record.truncate(6),
                4 => *record.last_mut().unwrap() ^= 1,
                _ => {}
            }
            server.write_all(&record).await.unwrap();
            server.shutdown().await.unwrap();
            if mode == 0 {
                assert!(matches!(
                    peer.read(HANG_TIMEOUT).await,
                    ReadOutcome::Frame(_)
                ));
            }
            assert!(
                matches!(peer.read(HANG_TIMEOUT).await, ReadOutcome::Eof),
                "{name}"
            );
            assert_eq!(peer.eof_was_clean(), mode == 0, "{name}");
        }
    }
}

// Keep the listening peer separate from the dialer test helper so the dialer's
// single-stream and opt-in keepalive fixtures remain unchanged.
use fed_core::frame::{CallFrameKind, EffectStatusKind};
use fed_core::session::{
    call_frame_header, effect_status_result_header, effect_status_running_header,
};
use fed_core::transport::respond;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::{
    net::TcpListener,
    sync::{mpsc, Notify},
    task::JoinHandle,
};

const LISTENING_T: Duration = Duration::from_millis(1000);

#[derive(Debug, Clone)]
pub(crate) enum WireEvent {
    Accepted,
    RejectedHandshake,
    Hello,
    Received(FedFrame),
    Sent(FedFrame),
    Eof,
    Partition,
}

#[derive(Debug, Clone)]
pub(crate) struct WireRecord {
    pub session_id: u64,
    pub at: Instant,
    pub event: WireEvent,
}

/// A per-call or per-effect response; `Delay` schedules a send without blocking
/// reads or keepalives on the session.
#[derive(Debug, Clone)]
pub(crate) enum ServeAction {
    Response(Value),
    Error(String),
    ReplyBodyOmitted,
    EffectStatusResult {
        status: EffectStatusKind,
        kind: Option<CallFrameKind>,
        body_omitted: bool,
        ledger_complete: bool,
        body: Option<Value>,
    },
    /// The change has no outcome yet, because the peer still runs it.
    EffectStillRuns,
    Delay(Duration, Box<ServeAction>),
    Silence,
    DropStream,
}

#[derive(Debug)]
enum SessionCommand {
    Frame(Vec<u8>, Vec<u8>),
    Answer(EffectRef, ServeAction),
    Partition,
    Drop,
}

struct SettlementHold {
    effect: EffectRef,
    consumer_returned: bool,
    pending: Vec<(u64, ServeAction)>,
}

struct ListeningState {
    hello_catalog: Option<Value>,
    log: Vec<WireRecord>,
    sessions: HashMap<u64, mpsc::UnboundedSender<SessionCommand>>,
    next_id: u64,
    hellos: VecDeque<HelloParams>,
    calls: VecDeque<ServeAction>,
    statuses: HashMap<EffectRef, ServeAction>,
    hold: Option<SettlementHold>,
    hello_gate: Option<Arc<tokio::sync::Semaphore>>,
    reject_successors: bool,
}

/// A reserved loopback listener: it remains bound across drops, redials and
/// make-before-break sessions, all authenticated against the same static key.
pub(crate) struct ListeningPeer {
    address: std::net::SocketAddr,
    state: Arc<Mutex<ListeningState>>,
    changed: Arc<Notify>,
    supervisor: JoinHandle<()>,
}

impl Drop for ListeningPeer {
    fn drop(&mut self) {
        self.supervisor.abort();
    }
}

impl ListeningPeer {
    pub(crate) async fn bind(
        key_path: &Path,
        origin_key_hex: &str,
        mut hello: HelloParams,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("reserve peer listener");
        let address = listener.local_addr().expect("listener address");
        let key = Arc::new(DeviceKeypair::load(key_path).expect("peer private key"));
        let origin = PublicKey::from_hex(origin_key_hex).expect("pinned origin key");
        hello.keepalive_interval_ms = LISTENING_T.as_millis() as u64;
        let state = Arc::new(Mutex::new(ListeningState {
            hello_catalog: None,
            log: Vec::new(),
            sessions: HashMap::new(),
            next_id: 0,
            hellos: VecDeque::new(),
            calls: VecDeque::new(),
            statuses: HashMap::new(),
            hold: None,
            hello_gate: None,
            reject_successors: false,
        }));
        let changed = Arc::new(Notify::new());
        let shared = state.clone();
        let notice = changed.clone();
        let supervisor = tokio::spawn(async move {
            let mut sessions = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (stream, _) = accepted.expect("peer accept");
                        let (id, params) = {
                            let mut s = shared.lock().unwrap();
                            s.next_id += 1;
                            (s.next_id, s.hellos.pop_front().unwrap_or_else(|| hello.clone()))
                        };
                        sessions.spawn(serve_session(stream, key.clone(), origin, params, id, shared.clone(), notice.clone()));
                    }
                    Some(result) = sessions.join_next(), if !sessions.is_empty() => {
                        result.expect("peer session task");
                    }
                }
            }
        });
        Self {
            address,
            state,
            changed,
            supervisor,
        }
    }

    pub(crate) fn address(&self) -> std::net::SocketAddr {
        self.address
    }

    pub(crate) fn log(&self) -> Vec<WireRecord> {
        self.state.lock().unwrap().log.clone()
    }

    /// Re-export fixtures must republish their catalog after a real reconnect.
    /// Conformance peers leave this disabled to retain scripted wire control.
    pub(crate) fn catalog_on_hello(&self, catalog: Value) {
        self.state.lock().unwrap().hello_catalog = Some(catalog);
    }

    pub(crate) fn only_open_session(&self) -> u64 {
        let state = self.state.lock().unwrap();
        assert_eq!(
            state.sessions.len(),
            1,
            "expected one live wire session: {:?}",
            state.sessions.keys()
        );
        *state.sessions.keys().next().unwrap()
    }

    pub(crate) fn open_session_ids(&self) -> Vec<u64> {
        self.state
            .lock()
            .unwrap()
            .sessions
            .keys()
            .copied()
            .collect()
    }

    /// A bounded event barrier, rather than a sleep that assumes scheduling order.
    pub(crate) async fn wait_for(
        &self,
        what: &str,
        predicate: impl Fn(&[WireRecord]) -> bool,
    ) -> Vec<WireRecord> {
        let deadline = Instant::now() + HANG_TIMEOUT;
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let snapshot = self.log();
            if predicate(&snapshot) {
                return snapshot;
            }
            tokio::time::timeout_at(deadline, notified)
                .await
                .unwrap_or_else(|_| {
                    panic!("timed out awaiting {what}; peer wire log: {:?}", self.log())
                });
        }
    }

    pub(crate) fn script_call(&self, action: ServeAction) {
        self.state.lock().unwrap().calls.push_back(action);
    }

    pub(crate) fn script_status(&self, effect: EffectRef, action: ServeAction) {
        self.state.lock().unwrap().statuses.insert(effect, action);
    }

    /// The peer cannot prove a missing outcome means the call did not run.
    /// Hold that answer until the original local call has timed out.
    pub(crate) fn hold_incomplete_recovery(&self, effect: &EffectRef) {
        self.withhold_settlement(effect.clone());
        self.script_status(
            effect.clone(),
            ServeAction::EffectStatusResult {
                status: EffectStatusKind::NotFound,
                kind: None,
                body_omitted: false,
                ledger_complete: false,
                body: None,
            },
        );
    }

    pub(crate) async fn release_incomplete_recovery(
        &self,
        initial_session: u64,
        effect: &EffectRef,
    ) {
        self.wait_for("successor queries the unanswered effect", |log| log.iter().any(|r|
            r.session_id > initial_session && matches!(&r.event, WireEvent::Received(f)
                if matches!(&f.header, FedHeader::EffectStatus { effect: queried } if queried == effect)))).await;
        self.consumer_attempt_returned();
        self.release_settlement();
        self.wait_for("successor confirms the reconciled effect", |log| log.iter().any(|r|
            r.session_id > initial_session && matches!(&r.event, WireEvent::Received(f)
                if matches!(&f.header, FedHeader::Keepalive { confirmed_watermark: Some(w), .. } if w == effect)))).await;
    }

    /// Pause hello on new connections while this gate is installed; the current session
    /// keeps reading and TCP accepts still appear in the wire log. This lets a
    /// test observe retained exports before a replacement session is usable.
    /// Adding a permit to the returned semaphore lets waiting hellos proceed.
    pub(crate) fn hold_successor_hello(&self) -> Arc<tokio::sync::Semaphore> {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        self.state.lock().unwrap().hello_gate = Some(gate.clone());
        gate
    }

    /// Keep the address reserved but close every new connection before Noise.
    /// Record each accepted connection and its handshake rejection so tests can
    /// observe failed redials without sleeps.
    pub(crate) fn reject_successor_handshakes(&self) {
        self.state.lock().unwrap().reject_successors = true;
    }

    pub(crate) fn next_hello(&self, mut hello: HelloParams) {
        hello.keepalive_interval_ms = LISTENING_T.as_millis() as u64;
        self.state.lock().unwrap().hellos.push_back(hello);
    }

    /// Settlement withholding persists across redials and is released only
    /// after the origin's effect-status query and the consumer attempt's return,
    /// never by a timer.
    pub(crate) fn withhold_settlement(&self, effect: EffectRef) {
        self.state.lock().unwrap().hold = Some(SettlementHold {
            effect,
            consumer_returned: false,
            pending: Vec::new(),
        });
    }

    pub(crate) fn consumer_attempt_returned(&self) {
        let mut s = self.state.lock().unwrap();
        s.hold.as_mut().expect("settlement hold").consumer_returned = true;
    }

    pub(crate) fn release_settlement(&self) {
        let mut s = self.state.lock().unwrap();
        let hold = s.hold.as_ref().expect("settlement hold");
        // The daemon's clock cannot be paused by this peer. Its actual recovery
        // abort, not time spent scheduling the test, decides whether release is
        // still valid. The query and consumer-return barriers below must precede
        // release. The peer smoke test checks the reply on each side of release.
        assert!(
            !s.log.iter().enumerate().any(|(index, query)| {
                matches!(&query.event,
                    WireEvent::Received(FedFrame { header: FedHeader::EffectStatus { effect }, .. })
                    if effect == &hold.effect)
                    && s.log[index + 1..].iter().any(|later| {
                        later.session_id == query.session_id && matches!(&later.event,
                            WireEvent::Received(FedFrame { header: FedHeader::Bye { code, .. }, .. })
                            if code == "fed_recovery_incomplete")
                    })
            }),
            "origin abandoned the held effect_status query"
        );
        assert!(hold.consumer_returned, "consumer attempt has not returned");
        assert!(
            s.log.iter().any(|r| matches!(&r.event,
            WireEvent::Received(FedFrame { header: FedHeader::EffectStatus { effect }, .. })
            if effect == &hold.effect)),
            "origin has not queried the held effect"
        );
        let hold = s.hold.take().unwrap();
        for (id, action) in hold.pending {
            if let Some(tx) = s.sessions.get(&id) {
                let _ = tx.send(SessionCommand::Answer(hold.effect.clone(), action));
            }
        }
    }

    #[track_caller]
    pub(crate) fn send(&self, session_id: u64, header: Vec<u8>, body: Vec<u8>) {
        self.command(session_id, SessionCommand::Frame(header, body));
    }

    #[track_caller]
    pub(crate) fn catalog(&self, session_id: u64, generation: u64, body: &Value) {
        self.send(
            session_id,
            catalog_header(generation),
            serde_json::to_vec(body).unwrap(),
        );
    }

    #[track_caller]
    pub(crate) fn rekey(&self, session_id: u64) {
        self.send(
            session_id,
            bye_header("fed_rekey_needed", "rekey"),
            Vec::new(),
        );
    }

    #[track_caller]
    pub(crate) fn partition(&self, session_id: u64) {
        self.command(session_id, SessionCommand::Partition);
    }

    #[track_caller]
    pub(crate) fn drop_stream(&self, session_id: u64) {
        self.command(session_id, SessionCommand::Drop);
    }

    // Track the caller so a command to a session that has already closed
    // panics at the test line that sent it, not at this helper.
    #[track_caller]
    fn command(&self, id: u64, command: SessionCommand) {
        let state = self.state.lock().unwrap();
        let Some(session) = state.sessions.get(&id) else {
            panic!(
                "peer session {id} is no longer open (open sessions: {:?})",
                state.sessions.keys().collect::<Vec<_>>()
            );
        };
        session.send(command).expect("session command");
    }

    pub(crate) fn catalog_entry(id: &str, tool: bool, management: bool) -> Value {
        let mut module = serde_json::json!({
            "module_id": id, "module_version": "1.0.0"
        });
        // `tools` and `concurrency` travel together: fed-wire §7 requires both
        // exactly when the module has a tool surface, and the receiver drops a
        // module that declares one without the other (fed-core catalog.rs).
        // A management-only entry must therefore carry neither.
        if tool {
            module["concurrency"] = serde_json::json!("serial");
            module["tools"] = serde_json::json!([{
                "name": "write", "execution_mode": "mutating", "schema": {"type": "object"}
            }]);
        }
        if management {
            module["management"] = serde_json::json!({
                "operations": [{"name": "usage.get", "kind": "query"}],
                "config_schema": {"type": "object"}
            });
        }
        module
    }
}

fn record(state: &Arc<Mutex<ListeningState>>, changed: &Notify, id: u64, event: WireEvent) {
    state.lock().unwrap().log.push(WireRecord {
        session_id: id,
        at: Instant::now(),
        event,
    });
    changed.notify_waiters();
}

#[allow(clippy::too_many_arguments)] // Keep the session's transport and wire-log dependencies explicit.
async fn transmit(
    stream: &mut TcpStream,
    noise: &mut NoiseSession,
    assembler: &mut FrameAssembler,
    state: &Arc<Mutex<ListeningState>>,
    changed: &Notify,
    id: u64,
    header: &[u8],
    body: &[u8],
) -> bool {
    let bytes = encode_frame(header, body).unwrap();
    if noise.send_all(stream, &bytes).await.is_err() {
        return false;
    }
    for frame in assembler.feed(&bytes).expect("outbound peer frame") {
        record(state, changed, id, WireEvent::Sent(frame));
    }
    true
}

async fn serve_session(
    mut stream: TcpStream,
    key: Arc<DeviceKeypair>,
    origin: PublicKey,
    hello: HelloParams,
    id: u64,
    state: Arc<Mutex<ListeningState>>,
    changed: Arc<Notify>,
) {
    record(&state, &changed, id, WireEvent::Accepted);
    if state.lock().unwrap().reject_successors {
        record(&state, &changed, id, WireEvent::RejectedHandshake);
        return;
    }
    let Ok(mut noise) = respond(&mut stream, std::sync::Arc::new(key.clone()), &[origin]).await
    else {
        return;
    };
    let hello_gate = state.lock().unwrap().hello_gate.clone();
    if let Some(gate) = hello_gate {
        let _permit = gate.acquire().await.expect("successor hello gate");
    }
    if exchange_hello(&mut stream, &mut noise, &hello)
        .await
        .is_err()
    {
        return;
    }
    let (tx, mut rx) = mpsc::unbounded_channel();
    state.lock().unwrap().sessions.insert(id, tx.clone());
    if let Some(catalog) = &state.lock().unwrap().hello_catalog {
        tx.send(SessionCommand::Frame(
            catalog_header(1),
            serde_json::to_vec(catalog).unwrap(),
        ))
        .expect("new session command channel");
    }
    // Hello is the fixture's readiness barrier. Register the command channel
    // before waking callers that may immediately send a catalog on this session.
    record(&state, &changed, id, WireEvent::Hello);
    let mut incoming = FrameAssembler::new(hello.max_body_bytes as usize);
    let mut outgoing = FrameAssembler::new(hello.max_body_bytes as usize);
    let mut next_tick = Instant::now() + LISTENING_T;
    let mut partitioned = false;
    // A tick or command can win the select below and cancel the pending
    // receive. One reader kept across iterations retains any partly read
    // record.
    let mut records = RecordReader::new();
    // Dropping the session cancels its delayed replies too; no detached timer
    // may survive a failed test's peer teardown.
    let mut delayed = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(next_tick) => {
                next_tick += LISTENING_T;
                if !partitioned && !transmit(&mut stream, &mut noise, &mut outgoing,
                    &state, &changed, id, &keepalive_header(None), &[]).await { break; }
            }
            command = rx.recv() => match command {
                Some(SessionCommand::Frame(header, body)) if !partitioned => {
                    if !transmit(&mut stream, &mut noise, &mut outgoing,
                        &state, &changed, id, &header, &body).await { break; }
                }
                Some(SessionCommand::Answer(effect, action)) if !partitioned => {
                    let (header, body) = match action {
                        ServeAction::Response(body) => (call_frame_header(&effect.incarnation, effect.seq,
                            "response", false, true, false), serde_json::to_vec(&body).unwrap()),
                        ServeAction::Error(code) => (call_frame_header(&effect.incarnation, effect.seq,
                            "error", false, true, false), serde_json::to_vec(&serde_json::json!({"code":code,"message":code})).unwrap()),
                        ServeAction::ReplyBodyOmitted => (call_frame_header(&effect.incarnation, effect.seq,
                            "response", false, true, true), Vec::new()),
                        ServeAction::EffectStatusResult { status, kind, body_omitted, ledger_complete, body } =>
                            (effect_status_result_header(&effect.incarnation, effect.seq, &hello.ledger_epoch,
                                status, kind, body_omitted, ledger_complete),
                             body.map(|v| serde_json::to_vec(&v).unwrap()).unwrap_or_default()),
                        ServeAction::EffectStillRuns =>
                            (effect_status_running_header(&effect.incarnation, effect.seq, &hello.ledger_epoch),
                             Vec::new()),
                        ServeAction::Delay(delay, later) => {
                            let tx = tx.clone();
                            delayed.spawn(async move {
                                tokio::time::sleep(delay).await;
                                let _ = tx.send(SessionCommand::Answer(effect, *later));
                            });
                            continue;
                        }
                        ServeAction::Silence => continue,
                        ServeAction::DropStream => break,
                    };
                    if !transmit(&mut stream, &mut noise, &mut outgoing,
                        &state, &changed, id, &header, &body).await { break; }
                }
                Some(SessionCommand::Partition) => {
                    partitioned = true;
                    record(&state, &changed, id, WireEvent::Partition);
                },
                Some(SessionCommand::Drop) | None => break,
                _ => {}
            },
            result = async {
                let mut plaintext = Vec::new();
                let result = records.recv_chunk(&mut noise, &mut stream, &mut plaintext).await;
                (result, plaintext)
            } => {
                let (result, plaintext) = result;
                if result.is_err() {
                    record(&state, &changed, id, WireEvent::Eof);
                    break;
                }
                for frame in incoming.feed(&plaintext).expect("inbound peer frame") {
                    let action = {
                        let mut s = state.lock().unwrap();
                        match &frame.header {
                            FedHeader::Call { .. } => s.calls.pop_front(),
                            FedHeader::EffectStatus { effect } => s.statuses.get(effect).cloned(),
                            _ => None,
                        }
                    };
                    let effect = match &frame.header {
                        FedHeader::Call { effect, .. } | FedHeader::EffectStatus { effect } => Some(effect.clone()),
                        _ => None,
                    };
                    record(&state, &changed, id, WireEvent::Received(frame));
                    if let (Some(effect), Some(action)) = (effect, action) {
                        let withheld = {
                            let mut s = state.lock().unwrap();
                            if let Some(hold) = s.hold.as_mut().filter(|h| h.effect == effect) {
                                hold.pending.push((id, action.clone()));
                                true
                            } else { false }
                        };
                        if !withheld { let _ = tx.send(SessionCommand::Answer(effect, action)); }
                    }
                }
            }
        }
    }
    state.lock().unwrap().sessions.remove(&id);
}

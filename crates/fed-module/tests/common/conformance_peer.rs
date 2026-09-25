#![allow(dead_code)]
//! Dial-only fed-wire peer. Noise, header serialization and record I/O belong to fed-core.

use std::{collections::VecDeque, path::Path, time::Duration};

use fed_core::{
    frame::{
        encode_frame, CallSurface, EffectRef, FedFrame, FedHeader, FrameAssembler, HelloHeader,
    },
    identity::{DeviceKeypair, PublicKey},
    session::{
        bye_header, call_header, catalog_header, effect_status_header, encode_hello,
        exchange_hello, keepalive_header, HelloParams, NegotiatedSession,
    },
    transport::{initiate, NoiseSession},
};
use serde_json::Value;
use tokio::{net::TcpStream, time::Instant};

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
        let mut stream = TcpStream::connect(address).await.expect("fed TCP dial");
        let key = DeviceKeypair::load(key_path).expect("peer private key");
        let server_key = PublicKey::from_hex(server_key_hex).expect("pinned server public key");
        let noise = initiate(&mut stream, &key, server_key)
            .await
            .expect("Noise IK initiator");
        let next_keepalive = Instant::now() + Duration::from_millis(ours.keepalive_interval_ms);
        Self {
            stream,
            noise,
            assembler: FrameAssembler::new(ours.max_body_bytes as usize),
            queued: VecDeque::new(),
            negotiated: None,
            ours,
            send_keepalives: false,
            next_keepalive,
        }
    }

    pub(crate) async fn hello(&mut self) -> &NegotiatedSession {
        self.negotiated = Some(
            exchange_hello(&mut self.stream, &mut self.noise, &self.ours)
                .await
                .expect("fed hello"),
        );
        self.negotiated.as_ref().unwrap()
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
        self.send_plaintext(&encode_frame(header, body)).await;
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
        let frame = encode_frame(header, &[first, rest].concat());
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
            let received = if self.send_keepalives {
                tokio::select! {
                    result = tokio::time::timeout_at(deadline, self.noise.recv_chunk(&mut self.stream, &mut plaintext)) => result,
                    _ = tokio::time::sleep_until(self.next_keepalive) => {
                        self.keepalive(None).await;
                        continue;
                    }
                }
            } else {
                tokio::time::timeout_at(
                    deadline,
                    self.noise.recv_chunk(&mut self.stream, &mut plaintext),
                )
                .await
            };
            match received {
                Err(_) => return ReadOutcome::Silence,
                Ok(Err(_)) => return ReadOutcome::Eof,
                Ok(Ok(_)) => self
                    .queued
                    .extend(self.assembler.feed(&plaintext).expect("fed frame parse")),
            }
        }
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

// Keep the listening peer separate from the dialer test helper so the dialer's
// single-stream and opt-in keepalive fixtures remain unchanged.
use fed_core::frame::{CallFrameKind, EffectStatusKind};
use fed_core::session::{call_frame_header, effect_status_result_header};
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
    Hello,
    Received(FedFrame),
    Sent(FedFrame),
    Eof,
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
    Delay(Duration, Box<ServeAction>),
    Silence,
    DropStream,
}

#[derive(Debug)]
enum SessionCommand {
    Frame(Vec<u8>, Vec<u8>),
    Answer(EffectRef, ServeAction),
    Keepalives(bool),
    Partition,
    Drop,
}

struct SettlementHold {
    effect: EffectRef,
    since: Instant,
    consumer_returned: bool,
    pending: Vec<(u64, ServeAction)>,
}

struct ListeningState {
    log: Vec<WireRecord>,
    sessions: HashMap<u64, mpsc::UnboundedSender<SessionCommand>>,
    next_id: u64,
    hellos: VecDeque<HelloParams>,
    calls: VecDeque<ServeAction>,
    statuses: HashMap<EffectRef, ServeAction>,
    hold: Option<SettlementHold>,
    keepalives: bool,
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
            log: Vec::new(),
            sessions: HashMap::new(),
            next_id: 0,
            hellos: VecDeque::new(),
            calls: VecDeque::new(),
            statuses: HashMap::new(),
            hold: None,
            keepalives: true,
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

    /// A bounded event barrier, rather than a sleep that assumes scheduling order.
    pub(crate) async fn wait_for(
        &self,
        bound: Duration,
        predicate: impl Fn(&[WireRecord]) -> bool,
    ) -> Vec<WireRecord> {
        let deadline = Instant::now() + bound;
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
                .expect("peer wire barrier timed out");
        }
    }

    pub(crate) fn script_call(&self, action: ServeAction) {
        self.state.lock().unwrap().calls.push_back(action);
    }

    pub(crate) fn script_status(&self, effect: EffectRef, action: ServeAction) {
        self.state.lock().unwrap().statuses.insert(effect, action);
    }

    pub(crate) fn next_hello(&self, mut hello: HelloParams) {
        hello.keepalive_interval_ms = LISTENING_T.as_millis() as u64;
        self.state.lock().unwrap().hellos.push_back(hello);
    }

    pub(crate) fn withhold_keepalives(&self, withhold: bool) {
        let mut s = self.state.lock().unwrap();
        s.keepalives = !withhold;
        for tx in s.sessions.values() {
            let _ = tx.send(SessionCommand::Keepalives(!withhold));
        }
    }

    /// Settlement withholding persists across all redials. Its cap is a failure
    /// bound, never a timer-triggered release.
    pub(crate) fn withhold_settlement(&self, effect: EffectRef) {
        self.state.lock().unwrap().hold = Some(SettlementHold {
            effect,
            since: Instant::now(),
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
        assert!(
            hold.since.elapsed() <= 3 * LISTENING_T,
            "settlement hold exceeded 3T"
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

    pub(crate) fn send(&self, session_id: u64, header: Vec<u8>, body: Vec<u8>) {
        self.command(session_id, SessionCommand::Frame(header, body));
    }

    pub(crate) fn catalog(&self, session_id: u64, generation: u64, body: &Value) {
        self.send(
            session_id,
            catalog_header(generation),
            serde_json::to_vec(body).unwrap(),
        );
    }

    pub(crate) fn rekey(&self, session_id: u64) {
        self.send(
            session_id,
            bye_header("fed_rekey_needed", "rekey"),
            Vec::new(),
        );
    }

    pub(crate) fn partition(&self, session_id: u64) {
        self.command(session_id, SessionCommand::Partition);
    }

    pub(crate) fn drop_stream(&self, session_id: u64) {
        self.command(session_id, SessionCommand::Drop);
    }

    fn command(&self, id: u64, command: SessionCommand) {
        self.state
            .lock()
            .unwrap()
            .sessions
            .get(&id)
            .expect("open peer session")
            .send(command)
            .expect("session command");
    }

    pub(crate) fn catalog_entry(id: &str, tool: bool, management: bool) -> Value {
        let mut module = serde_json::json!({
            "module_id": id, "module_version": "1.0.0", "concurrency": "serial"
        });
        if tool {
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
    let bytes = encode_frame(header, body);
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
    let Ok(mut noise) = respond(&mut stream, &key, &[origin]).await else {
        return;
    };
    if exchange_hello(&mut stream, &mut noise, &hello)
        .await
        .is_err()
    {
        return;
    }
    record(&state, &changed, id, WireEvent::Hello);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut keepalives = {
        let mut s = state.lock().unwrap();
        s.sessions.insert(id, tx.clone());
        s.keepalives
    };
    let mut incoming = FrameAssembler::new(hello.max_body_bytes as usize);
    let mut outgoing = FrameAssembler::new(hello.max_body_bytes as usize);
    let mut next_tick = Instant::now() + LISTENING_T;
    let mut partitioned = false;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(next_tick) => {
                next_tick += LISTENING_T;
                if keepalives && !partitioned && !transmit(&mut stream, &mut noise, &mut outgoing,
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
                        ServeAction::Delay(delay, later) => {
                            let tx = tx.clone();
                            tokio::spawn(async move {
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
                Some(SessionCommand::Keepalives(enabled)) => keepalives = enabled,
                Some(SessionCommand::Partition) => partitioned = true,
                Some(SessionCommand::Drop) | None => break,
                _ => {}
            },
            result = async {
                let mut plaintext = Vec::new();
                let result = noise.recv_chunk(&mut stream, &mut plaintext).await;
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

#[cfg(test)]
mod listening_tests {
    use super::*;

    #[tokio::test]
    async fn listening_peer_reuses_listener_and_key_for_concurrent_sessions() {
        let path = std::env::temp_dir().join(format!("fed-listener-{}", uuid::Uuid::new_v4()));
        let server = DeviceKeypair::generate().unwrap();
        let client = DeviceKeypair::generate().unwrap();
        server.save(&path).unwrap();
        let params = HelloParams {
            max_body_bytes: 16 * 1024 * 1024,
            max_in_flight: 64,
            keepalive_interval_ms: 1000,
            incarnation: uuid::Uuid::new_v4().to_string(),
            ledger_epoch: uuid::Uuid::new_v4().to_string(),
            device_name: "fixture".into(),
            features: vec!["effects-v1".into()],
            connection_attempt_id: None,
        };
        let peer = ListeningPeer::bind(&path, &client.public().to_hex(), params.clone()).await;
        let connect = |address| {
            let server_key = server.public();
            let client = &client;
            let params = &params;
            async move {
                let mut stream = TcpStream::connect(address).await.unwrap();
                let mut noise = initiate(&mut stream, client, server_key).await.unwrap();
                exchange_hello(&mut stream, &mut noise, params)
                    .await
                    .unwrap();
                (stream, noise)
            }
        };
        let (mut first, mut second) = tokio::time::timeout(Duration::from_secs(5), async {
            let first = connect(peer.address()).await;
            let second = connect(peer.address()).await;
            (first, second)
        })
        .await
        .unwrap();
        peer.wait_for(Duration::from_secs(5), |log| {
            log.iter()
                .filter(|r| matches!(r.event, WireEvent::Hello))
                .count()
                == 2
        })
        .await;
        peer.script_call(ServeAction::Response(serde_json::json!({"ok": true})));
        let header = call_header(
            &params.incarnation,
            1,
            "module",
            None,
            Some(false),
            None,
            1000,
        );
        first
            .1
            .send_all(&mut first.0, &encode_frame(&header, b"{}"))
            .await
            .unwrap();
        peer.wait_for(Duration::from_secs(5), |log| {
            log.iter().any(|r| {
                r.session_id == 1
                    && matches!(
                        &r.event,
                        WireEvent::Sent(FedFrame {
                            header: FedHeader::CallFrame {
                                kind: CallFrameKind::Response,
                                ..
                            },
                            ..
                        })
                    )
            })
        })
        .await;
        peer.rekey(1);
        peer.wait_for(Duration::from_secs(5), |log| {
            log.iter().any(|r| {
                r.session_id == 1
                    && matches!(&r.event, WireEvent::Sent(FedFrame {
                header: FedHeader::Bye { code, .. }, ..
            }) if code == "fed_rekey_needed")
            })
        })
        .await;
        assert_eq!(
            peer.log()
                .iter()
                .filter(|r| matches!(r.event, WireEvent::Accepted))
                .count(),
            2
        );
        peer.script_call(ServeAction::Response(serde_json::json!({"second": true})));
        second
            .1
            .send_all(
                &mut second.0,
                &encode_frame(
                    &call_header(
                        &params.incarnation,
                        2,
                        "module",
                        None,
                        Some(false),
                        None,
                        1000,
                    ),
                    b"{}",
                ),
            )
            .await
            .unwrap();
        peer.wait_for(Duration::from_secs(5), |log| {
            log.iter().any(|r| {
                r.session_id == 2
                    && matches!(
                        &r.event,
                        WireEvent::Sent(FedFrame {
                            header: FedHeader::CallFrame {
                                kind: CallFrameKind::Response,
                                ..
                            },
                            ..
                        })
                    )
            })
        })
        .await;
        peer.wait_for(Duration::from_secs(3), |log| {
            [1, 2].iter().all(|id| {
                log.iter().any(|r| {
                    r.session_id == *id
                        && matches!(
                            &r.event,
                            WireEvent::Sent(FedFrame {
                                header: FedHeader::Keepalive { .. },
                                ..
                            })
                        )
                })
            })
        })
        .await;
        peer.partition(1);
        drop(first);
        peer.wait_for(Duration::from_secs(3), |log| {
            log.iter()
                .any(|r| r.session_id == 1 && matches!(r.event, WireEvent::Eof))
        })
        .await;
        drop(peer);
        std::fs::remove_file(path).unwrap();
    }
}

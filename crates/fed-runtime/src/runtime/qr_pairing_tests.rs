use super::listener::{by_handshake_deadline, ListenerPairing};
use super::*;

mod polling {
    include!("qr_polling_tests.rs");
}
mod integrity {
    include!("qr_pairing_integrity_tests.rs");
}
pub(crate) mod client {
    include!("qr_client_pairing_tests.rs");
}
pub(crate) use crate::fixture::Fixture;
use crate::{
    qr_pairing::{now_ms, TrialLimits},
    store::*,
};
use fed_core::pairing::{confirmation_words, derive_psk, PAIRING_PATTERN};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Condvar,
};
use tokio::io::AsyncWriteExt;
use tokio::time::{timeout, Instant};

impl Fixture {
    pub(crate) async fn listener(
        &self,
        limits: TrialLimits,
    ) -> (
        SocketAddr,
        CancellationToken,
        tokio::task::JoinHandle<()>,
        Arc<AcceptRouter>,
    ) {
        self.listener_with(limits, ProbeWatch::default()).await
    }

    async fn listener_with(
        &self,
        limits: TrialLimits,
        probe_watch: ProbeWatch,
    ) -> (
        SocketAddr,
        CancellationToken,
        tokio::task::JoinHandle<()>,
        Arc<AcceptRouter>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Arc::new(AcceptRouter::new(self.store.clone()));
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(run_listener_with_pairing_limits(
            listener,
            self.local.clone(),
            vec![],
            router.clone(),
            probe_watch,
            shutdown.clone(),
            Arc::new(limits),
            Arc::new(HealthState::default()),
        ));
        (addr, shutdown, task, router)
    }

    async fn pending(&self, id: i64) -> QrWindow {
        tokio::time::timeout(Duration::from_secs(30), async {
            let mut poll = tokio::time::interval(Duration::from_millis(10));
            loop {
                poll.tick().await;
                let row = self.row(id);
                if row.state == "pending" {
                    return row;
                }
            }
        })
        .await
        .expect("operator prompt became pending")
    }
}

async fn send_record(stream: &mut (impl tokio::io::AsyncWrite + Unpin), bytes: &[u8]) {
    let mut framed = (bytes.len() as u32).to_le_bytes().to_vec();
    framed.extend_from_slice(bytes);
    stream.write_all(&framed).await.unwrap();
}

async fn record(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> std::io::Result<Vec<u8>> {
    let len = stream.read_u32_le().await?;
    assert!(len < 65536);
    let mut bytes = vec![0; len as usize];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn zero_bytes(addr: SocketAddr, msg: &[u8]) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    send_record(&mut stream, msg).await;
    let mut byte = [0];
    let read = tokio::time::timeout(Duration::from_secs(30), stream.read(&mut byte))
        .await
        .expect("refusal must close");
    assert!(
        matches!(read, Ok(0)) || read.is_err(),
        "refusals before message 2 must send zero bytes"
    );
}

pub(crate) struct Phone {
    stream: TcpStream,
    transport: snow::TransportState,
    pub(crate) words: String,
}
impl Phone {
    pub(crate) async fn dial(fixture: &Fixture, addr: SocketAddr) -> Self {
        Self::dial_computer(fixture.local.public(), &fixture.secret, addr).await
    }
    pub(crate) async fn dial_computer(
        computer: PublicKey,
        secret: &[u8; 32],
        addr: SocketAddr,
    ) -> Self {
        let (mut state, msg) = first_to(computer, secret);
        let mut stream = TcpStream::connect(addr).await.unwrap();
        send_record(&mut stream, &msg).await;
        let msg2 = tokio::time::timeout(Duration::from_secs(30), record(&mut stream))
            .await
            .unwrap()
            .expect("right secret gets message 2");
        assert_eq!(msg2.len(), 48);
        state.read_message(&msg2, &mut []).unwrap();
        let words = confirmation_words(state.get_handshake_hash().try_into().unwrap()).join(" ");
        Self {
            stream,
            transport: state.into_transport_mode().unwrap(),
            words,
        }
    }
    /// A scan that the computer must not answer.
    pub(crate) async fn scan_is_refused(computer: PublicKey, secret: &[u8; 32], addr: SocketAddr) {
        let (_, msg) = first_to(computer, secret);
        zero_bytes(addr, &msg).await;
    }
    async fn stray(&mut self) {
        let frame = fed_core::frame::encode_frame(
            br#"{"type":"call","id":"stray","module":"private","tool":"mutate"}"#,
            &[],
        )
        .unwrap();
        let mut ciphertext = vec![0; frame.len() + 16];
        let n = self
            .transport
            .write_message(&frame, &mut ciphertext)
            .unwrap();
        send_record(&mut self.stream, &ciphertext[..n]).await;
    }
    pub(crate) async fn result(&mut self, expected: &[u8]) {
        let ciphertext = tokio::time::timeout(Duration::from_secs(30), record(&mut self.stream))
            .await
            .unwrap()
            .expect("pairing result frame");
        let mut plain = vec![0; ciphertext.len()];
        let n = self
            .transport
            .read_message(&ciphertext, &mut plain)
            .unwrap();
        assert_eq!(&plain[..n], expected);
        let mut byte = [0];
        assert_eq!(
            self.stream.read(&mut byte).await.unwrap(),
            0,
            "exactly one terminal frame then close"
        );
    }
}

fn first(fixture: &Fixture) -> (snow::HandshakeState, Vec<u8>) {
    first_to(fixture.local.public(), &fixture.secret)
}

fn first_to(computer: PublicKey, secret: &[u8; 32]) -> (snow::HandshakeState, Vec<u8>) {
    let private: [u8; 32] = std::array::from_fn(|i| i as u8);
    let psk = derive_psk(computer, secret);
    let mut state = snow::Builder::new(PAIRING_PATTERN.parse().unwrap())
        .prologue(b"subc-fed/1")
        .unwrap()
        .local_private_key(&private)
        .unwrap()
        .remote_public_key(computer.as_bytes())
        .unwrap()
        .psk(1, &psk)
        .unwrap()
        .build_initiator()
        .unwrap();
    let mut msg = vec![0; 96];
    assert_eq!(state.write_message(&[], &mut msg).unwrap(), 96);
    (state, msg)
}

#[tokio::test]
async fn responder_vectors_refuse_through_real_listener() {
    let corpus: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/fed-pairing-v1/responder.json"
    ))
    .unwrap();
    for case in corpus["cases"].as_array().unwrap() {
        let fixture = Fixture::new();
        let id = fixture.open();
        let state = case["responder_state"]["window"]["status"]
            .as_str()
            .unwrap();
        if state == "claimed" {
            assert!(fixture
                .store
                .qr_claim(id, fixture.phone, "original", now_ms())
                .unwrap());
        }
        if state == "expired" {
            qr_cli_window(&fixture.path, id, now_ms() + QR_WINDOW_MS + 1).unwrap();
        }
        if state == "absent" {
            fixture.store.qr_expire_session(id, now_ms()).unwrap();
            qr_cli_decline(&fixture.path, id, now_ms()).unwrap();
        }
        if case["id"] == "removed_account_device" {
            fixture
                .store
                .rdv_withdraw_registry_peer(fixture.phone)
                .unwrap();
        }
        let (addr, shutdown, task, _) = fixture.listener(TrialLimits::default()).await;
        zero_bytes(
            addr,
            &hex::decode(case["message1"].as_str().unwrap()).unwrap(),
        )
        .await;
        let row = fixture.row(id);
        assert_eq!(
            row.state,
            if state == "absent" { "declined" } else { state },
            "{} must not claim or prompt",
            case["id"]
        );
        assert!(
            row.words_hash.is_none(),
            "refused first messages must not prompt"
        );
        shutdown.cancel();
        task.await.unwrap();
    }
}

#[tokio::test]
async fn foreign_then_legitimate_preserves_window() {
    let log_mark = crate::rdv_control::install_test_logger();
    let fixture = Fixture::new();
    let id = fixture.open_with_distinct_log_id();
    let (addr, shutdown, task, _) = fixture.listener(TrialLimits::default()).await;
    let corpus: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/fed-pairing-v1/responder.json"
    ))
    .unwrap();
    zero_bytes(
        addr,
        &hex::decode(
            corpus["sequences"][0]["steps"][0]["message1"]
                .as_str()
                .unwrap(),
        )
        .unwrap(),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(30), async {
        while fixture.row(id).failed_trials < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("first foreign attempt was recorded");
    let refusal_prefix = format!(
        "refused a QR pairing with a device that isn't on this account; the window stays open window_id={id} peer_id="
    );
    let refusal_records = || {
        crate::rdv_control::test_records_since(log_mark)
            .into_iter()
            .filter(|record| {
                record.target == "runtime" && record.message.starts_with(&refusal_prefix)
            })
            .collect::<Vec<_>>()
    };
    let first_refusal = refusal_records();
    assert_eq!(first_refusal.len(), 1, "first foreign attempt logs once");
    assert_eq!(first_refusal[0].level, tracing::Level::WARN);
    assert!(first_refusal[0].message.ends_with(" address=127.0.0.1"));
    zero_bytes(
        addr,
        &hex::decode(
            corpus["sequences"][0]["steps"][0]["message1"]
                .as_str()
                .unwrap(),
        )
        .unwrap(),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(30), async {
        while fixture.row(id).failed_trials < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("second foreign attempt was processed");
    assert_eq!(
        refusal_records().len(),
        1,
        "a repeated foreign attempt from the same IP does not log again"
    );
    assert_eq!(
        fixture.row(id).state,
        "open",
        "foreign key must not consume the window"
    );
    assert!(
        fixture.row(id).peer.is_none(),
        "foreign key must not prompt"
    );
    let mut phone = Phone::dial(&fixture, addr).await;
    fixture.pending(id).await;
    assert_eq!(
        qr_cli_confirm(&fixture.path, id, &phone.words, now_ms()).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    phone.result(&fed_core::pairing::granted_frame()).await;
    // The recorded phone key sorts above the recorded computer key.
    assert!(fixture.phone > fixture.local.public());
    let higher_key = format!("pairing=\"QR pairing window {id}\"");
    assert_eq!(
        crate::rdv_control::test_records_since(log_mark)
            .iter()
            .filter(|record| record.level == tracing::Level::WARN
                && record
                    .message
                    .starts_with("the key of a paired device is higher ")
                && record.message.contains(&higher_key))
            .count(),
        1,
        "a phone whose key can't open a relay is named once"
    );
    assert!(crate::rdv_control::test_records_since(log_mark)
        .iter()
        .all(|record| !record.message.contains(&phone.words)));
    assert_eq!(qr_cli_foreign_sources(&fixture.path, id).unwrap().len(), 1);
    assert_eq!(
        fixture.store.verify_audit_chain().unwrap(),
        AuditChainState::Intact
    );
    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn atomic_claim_precedes_message2_for_two_racing_dialers() {
    let fixture = Fixture::new();
    let id = fixture.open();
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let (addr, shutdown, task, _) = fixture.listener(TrialLimits::with_barrier(barrier)).await;
    let (_, a) = first(&fixture);
    let (_, b) = first(&fixture);
    let race = |msg: Vec<u8>| async move {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        send_record(&mut stream, &msg).await;
        let reply = tokio::time::timeout(Duration::from_secs(30), record(&mut stream))
            .await
            .unwrap()
            .ok();
        (reply, stream)
    };
    // Both connections stay open until the window was read: a phone that hangs
    // up ends it.
    let ((a, _a), (b, _b)) = tokio::join!(race(a), race(b));
    assert_eq!(
        usize::from(a.is_some()) + usize::from(b.is_some()),
        1,
        "exactly one atomic claimant may receive message 2"
    );
    assert_eq!(a.as_ref().or(b.as_ref()).unwrap().len(), 48);
    assert_eq!(fixture.row(id).state, "pending");
    qr_cli_decline(&fixture.path, id, now_ms()).unwrap();
    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn qr_grant_records_the_operator_declared_app_class() {
    let fixture = Fixture::new();
    let id = qr_cli_open(
        &fixture.path,
        &derive_psk(fixture.local.public(), &fixture.secret),
        "app",
        "app",
        &fixture.credential,
        now_ms(),
    )
    .unwrap();
    let (addr, shutdown, task, _) = fixture.listener(TrialLimits::default()).await;
    let mut client = Phone::dial(&fixture, addr).await;
    assert_eq!(fixture.pending(id).await.class, "app");
    assert_eq!(
        qr_cli_confirm(&fixture.path, id, &client.words, now_ms()).unwrap(),
        RdvPairingConfirmationOutcome::Granted,
    );
    client.result(&fed_core::pairing::granted_frame()).await;
    let row = fixture.store.roster_entry(fixture.phone).unwrap().unwrap();
    assert!(row.effective_verified());
    assert_eq!(row.device_class, Some(crate::roster::DeviceClass::App));

    assert_eq!(
        rdv_cli_unpair_device(&fixture.path, fixture.phone).unwrap(),
        RosterRetirementOutcome::Retired
    );
    fixture.store.refresh_unpaired_devices(now_ms()).unwrap();
    assert!(fixture
        .store
        .unpaired_device_candidates()
        .contains(&fixture.phone));
    let id = fixture.open();
    let mut client = Phone::dial(&fixture, addr).await;
    fixture.pending(id).await;
    assert_eq!(
        qr_cli_confirm(&fixture.path, id, &client.words, now_ms()).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    client.result(&fed_core::pairing::granted_frame()).await;
    fixture.store.refresh_unpaired_devices(now_ms()).unwrap();
    assert!(!fixture
        .store
        .unpaired_device_candidates()
        .contains(&fixture.phone));
    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn remembered_direct_goodbyes_obey_the_first_message_budget_and_tombstones() {
    let fixture = Fixture::new();
    let computer = Arc::new(DeviceKeypair::generate().unwrap());
    let never_paired = Arc::new(DeviceKeypair::generate().unwrap());
    rdv_cli_begin_pairing_ceremony(&fixture.path, computer.public(), now_ms() + 60_000).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(
            &fixture.path,
            computer.public(),
            None,
            "computer"
        )
        .unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    assert_eq!(
        rdv_cli_unpair_device(&fixture.path, computer.public()).unwrap(),
        RosterRetirementOutcome::Retired
    );

    let dial = |addr, key: Arc<DeviceKeypair>| {
        let computer = fixture.local.public();
        async move {
            let mut socket = TcpStream::connect(addr).await.unwrap();
            let outcome = timeout(
                Duration::from_secs(30),
                fed_core::transport::initiate(&mut socket, key, computer),
            )
            .await
            .expect("direct handshake finishes");
            (socket, outcome)
        }
    };
    // The settings' own listener loads this list when it starts; this one doesn't.
    fixture.store.refresh_unpaired_devices(now_ms()).unwrap();
    let no_message_two = |outcome| {
        assert!(
            matches!(outcome, Err(fed_core::transport::TransportError::Io(error))
            if matches!(error.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset))
        );
    };
    let (addr, shutdown, task, _) = fixture.listener(TrialLimits::default()).await;
    for _ in 0..MSG1_RATE_BURST {
        let (mut socket, result) = dial(addr, computer.clone()).await;
        let mut noise = result.unwrap();
        let mut plain = Vec::new();
        timeout(
            Duration::from_secs(30),
            noise.recv_chunk(&mut socket, &mut plain),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            plain,
            encode_frame(
                &fed_core::session::bye_header(RECIPIENT_TOMBSTONED_BYE, ""),
                &[]
            )
            .unwrap()
        );
        assert_eq!(
            timeout(Duration::from_secs(30), socket.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
    no_message_two(dial(addr, computer.clone()).await.1);
    shutdown.cancel();
    task.await.unwrap();

    // A fresh listener has its full message budget, so neither of these failures is rate limiting.
    let (addr, shutdown, task, _) = fixture.listener(TrialLimits::default()).await;
    assert!(dial(addr, computer.clone()).await.1.is_ok());
    no_message_two(dial(addr, never_paired).await.1);
    fixture
        .store
        .rdv_append_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: computer.public().to_hex(),
            enrollment_id: "old".into(),
            generation: DecimalString::from(1),
            supersession_generation: None,
            issued_at_ms: DecimalString::from(1),
        })
        .unwrap();
    no_message_two(dial(addr, computer).await.1);
    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn remembered_direct_goodbye_cannot_hold_half_open_slots_past_the_handshake_deadline() {
    let fixture = Fixture::new();
    rdv_cli_begin_pairing_ceremony(&fixture.path, fixture.phone, now_ms() + 60_000).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&fixture.path, fixture.phone, None, "phone")
            .unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    assert_eq!(
        rdv_cli_unpair_device(&fixture.path, fixture.phone).unwrap(),
        RosterRetirementOutcome::Retired
    );
    fixture.store.refresh_unpaired_devices(now_ms()).unwrap();

    let private: [u8; 32] = std::array::from_fn(|i| i as u8);
    let mut initiator = snow::Builder::new(fed_core::transport::NOISE_PATTERN.parse().unwrap())
        .prologue(fed_core::transport::PROLOGUE)
        .unwrap()
        .local_private_key(&private)
        .unwrap()
        .remote_public_key(fixture.local.public().as_bytes())
        .unwrap()
        .build_initiator()
        .unwrap();
    let mut msg1 = [0; 96];
    assert_eq!(initiator.write_message(&[], &mut msg1).unwrap(), msg1.len());

    // Unlike TCP's kernel buffers, this stream can force message 2 itself
    // to wait for the other end to read. The goodbye write is bounded too.
    let (server, mut client) = tokio::io::duplex(16);
    let source = SocketAddr::from(([127, 0, 0, 1], 1234));
    let limits = SourceLimits::new(
        1,
        MSG1_RATE_PER_MINUTE,
        MSG1_RATE_BURST,
        MSG1_SOURCE_TABLE_CAP,
    );
    let permits = Arc::new(Semaphore::new(1));
    let (server, slot, permit) =
        admit_inbound(server, source.ip(), &limits, &permits, Instant::now()).unwrap();
    let accepted_at = Instant::now() - Duration::from_secs(5);
    let deadline = accepted_at + HANDSHAKE_TIMEOUT;
    let router = AcceptRouter::new(fixture.store.clone());
    let key = fixture.local.clone();
    let store = fixture.store.clone();
    let handshake = tokio::spawn(async move {
        let _permit = permit;
        let result = by_handshake_deadline(
            accepted_at,
            inspect_listener_stream(
                server,
                &key,
                &[],
                &ProbeWatch::default(),
                &slot,
                Some(ListenerPairing {
                    store,
                    limits: &TrialLimits::default(),
                    source,
                    cpair: None,
                    remote_pairing: None,
                    router: &router,
                }),
            ),
        )
        .await;
        assert!(
            result.is_err(),
            "message 2 should still be waiting for the dialer to read"
        );
    });
    send_record(&mut client, &msg1).await;
    let first_byte = timeout(Duration::from_secs(30), client.read_u8())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        first_byte, 48,
        "message 2 started before the dialer stopped reading"
    );
    assert_eq!(permits.available_permits(), 0);
    assert!(admit_inbound((), source.ip(), &limits, &permits, Instant::now()).is_none());
    tokio::time::pause();
    tokio::time::timeout_at(deadline + Duration::from_millis(100), handshake)
        .await
        .unwrap()
        .unwrap();
    assert!(admit_inbound((), source.ip(), &limits, &permits, Instant::now()).is_some());
}

#[tokio::test]
async fn granted_requires_committed_roster() {
    let log_mark = crate::rdv_control::install_test_logger();
    let fixture = Fixture::new();
    let id = fixture.open_with_distinct_log_id();
    let (addr, shutdown, task, _) = fixture.listener(TrialLimits::default()).await;
    let mut phone = Phone::dial(&fixture, addr).await;
    fixture.pending(id).await;
    assert!(fixture.store.roster_entry(fixture.phone).unwrap().is_none());
    assert!(
        tokio::time::timeout(Duration::from_millis(300), record(&mut phone.stream))
            .await
            .is_err(),
        "no grant may be sent before the roster commit"
    );
    assert_eq!(
        qr_cli_confirm(&fixture.path, id, &phone.words, now_ms()).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    phone.result(&fed_core::pairing::granted_frame()).await;
    let roster = fixture
        .store
        .roster_entry(fixture.phone)
        .unwrap()
        .expect("grant requires durable roster");
    assert!(roster.effective_verified());
    assert_eq!(roster.device_class, Some(crate::roster::DeviceClass::Phone));
    let conn = rusqlite::Connection::open(&fixture.path).unwrap();
    let detail: String = conn
        .query_row(
            "SELECT detail FROM fed_audit WHERE outcome = 'granted'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!detail.contains(&phone.words));
    assert!(
        detail.contains(&hex::encode(fed_core::pairing::typed_words_audit_hash(
            &phone.words
        )))
    );
    shutdown.cancel();
    task.await.unwrap();
    let records = crate::rdv_control::test_records_since(log_mark);
    let claim_prefix = format!(
        "a device claimed a QR pairing window; waiting up to 120 s for the operator to type the words window_id={id} peer_id={} name=\"Test phone\" address=",
        fixture.phone.fingerprint()
    );
    let claim_lines = records
        .iter()
        .filter(|record| {
            record.target == "runtime"
                && record.level == tracing::Level::INFO
                && record.message.starts_with(&claim_prefix)
        })
        .count();
    assert_eq!(claim_lines, 1, "a claimed window has exactly one INFO line");
    let ended_line = format!("a QR pairing window ended; the result was sent to the phone window_id={id} outcome=granted");
    assert_eq!(
        records
            .iter()
            .filter(|record| {
                record.target == "runtime"
                    && record.level == tracing::Level::INFO
                    && record.message == ended_line
            })
            .count(),
        1,
        "a granted window has exactly one result line"
    );
    assert!(records
        .iter()
        .all(|record| !record.message.contains(&phone.words)));
}

#[tokio::test]
async fn quarantine_drops_phone_frames_without_routing_or_extending_deadline() {
    let fixture = Fixture::new();
    rdv_cli_begin_pairing_ceremony_for_machine(
        &fixture.path,
        fixture.phone,
        now_ms() + 60_000,
        None,
    )
    .unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&fixture.path, fixture.phone, None, "phone")
            .unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    let id = fixture.open();
    let (addr, shutdown, task, router) = fixture.listener(TrialLimits::default()).await;
    let (tx, mut routed) = mpsc::channel(2);
    router.register(fixture.phone, tx);
    let mut phone = Phone::dial(&fixture, addr).await;
    let claimed_at = fixture.pending(id).await.claimed_at_ms;
    phone.stray().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(300), routed.recv())
            .await
            .is_err(),
        "pairing frames must never reach ordinary dispatch"
    );
    assert_eq!(
        fixture.row(id).claimed_at_ms,
        claimed_at,
        "stray frames cannot move the deadline"
    );
    assert_eq!(
        qr_cli_confirm(&fixture.path, id, &phone.words, now_ms()).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    phone.result(&fed_core::pairing::granted_frame()).await;
    shutdown.cancel();
    task.await.unwrap();
}

/// A phone that pairs from outside holds back the replacement of the router's
/// port mapping like a paired one, until its connection ends.
#[tokio::test]
async fn an_outside_pairing_session_counts_until_it_ends() {
    let fixture = Fixture::new();
    let id = fixture.open();
    let watch = ProbeWatch::counting_loopback();
    let (addr, shutdown, task, _) = fixture
        .listener_with(TrialLimits::default(), watch.clone())
        .await;
    let mut phone = Phone::dial(&fixture, addr).await;
    fixture.pending(id).await;
    assert!(watch.outside_sessions().any());
    qr_cli_decline(&fixture.path, id, now_ms()).unwrap();
    phone.result(&fed_core::pairing::declined_frame()).await;
    drop(phone);
    tokio::time::timeout(Duration::from_secs(30), async {
        while watch.outside_sessions().any() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("an ended pairing session must stop counting");
    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn pairing_terminal_byes_and_replacement() {
    for outcome in ["declined", "words_mismatch", "expired", "replacement"] {
        let fixture = Fixture::new();
        let id = fixture.open();
        let (addr, shutdown, task, _) = fixture.listener(TrialLimits::default()).await;
        let mut phone = Phone::dial(&fixture, addr).await;
        fixture.pending(id).await;
        match outcome {
            "declined" => qr_cli_decline(&fixture.path, id, now_ms()).unwrap(),
            "words_mismatch" => assert_eq!(
                qr_cli_confirm(&fixture.path, id, "wrong four confirmation words", now_ms())
                    .unwrap(),
                RdvPairingConfirmationOutcome::Stale
            ),
            "expired" => {
                fixture.store.qr_expire_session(id, now_ms()).unwrap();
            }
            _ => {
                fixture.open();
            }
        }
        phone
            .result(&if matches!(outcome, "declined" | "words_mismatch") {
                fed_core::pairing::declined_frame()
            } else {
                fed_core::pairing::expired_frame()
            })
            .await;
        assert!(!fixture
            .store
            .roster_entry(fixture.phone)
            .unwrap()
            .is_some_and(|row| row.effective_verified()));
        shutdown.cancel();
        task.await.unwrap();
    }
}

#[tokio::test]
async fn tombstoned_device_and_tombstone_lookup_error_refuse() {
    for broken_lookup in [false, true] {
        let fixture = Fixture::new();
        let id = fixture.open();
        if broken_lookup {
            rusqlite::Connection::open(&fixture.path)
                .unwrap()
                .execute("DROP TABLE rdv_tombstone_summary", [])
                .unwrap();
        } else {
            fixture
                .store
                .rdv_append_tombstone(&LocalTombstoneRecord {
                    x25519_pubkey_hex: fixture.phone.to_hex(),
                    enrollment_id: "old".into(),
                    generation: DecimalString::from(1),
                    supersession_generation: None,
                    issued_at_ms: DecimalString::from(1),
                })
                .unwrap();
        }
        let (addr, shutdown, task, _) = fixture.listener(TrialLimits::default()).await;
        let (_, msg) = first(&fixture);
        zero_bytes(addr, &msg).await;
        assert_eq!(
            fixture.row(id).state,
            "open",
            "tombstone failures cannot consume the window"
        );
        assert!(fixture.row(id).peer.is_none());
        shutdown.cancel();
        task.await.unwrap();
    }
}

#[tokio::test]
async fn account_rebinding_expires_pending_and_requires_fresh_snapshot() {
    let fixture = Fixture::new();
    let id = fixture.open();
    let (addr, shutdown, task, _) = fixture.listener(TrialLimits::default()).await;
    let mut phone = Phone::dial(&fixture, addr).await;
    fixture.pending(id).await;
    fixture.change_account("account-b", "22");
    phone.result(&fed_core::pairing::expired_frame()).await;
    assert!(
        qr_cli_open(
            &fixture.path,
            &[3; 32],
            "phone",
            "mobile",
            &fixture.credential,
            now_ms()
        )
        .is_err(),
        "old signed list must not authorize a new account"
    );
    let other = PublicKey::try_from_bytes([7; 32]).unwrap();
    fixture.seed(&[other]);
    let next = fixture.open();
    let (_, msg) = first(&fixture);
    zero_bytes(addr, &msg).await;
    assert_eq!(
        fixture.row(next).state,
        "open",
        "previous-account member is foreign after a fresh binding"
    );
    fixture.clear_account_binding();
    assert_eq!(
        fixture.row(next).state,
        "expired",
        "removing the public account binding must expire the open window"
    );
    shutdown.cancel();
    task.await.unwrap();
}

#[test]
fn words_match_only_after_normalization_and_mismatch_declines() {
    for typed in ["River\tAPPLE\n cloud   LAMP", "y", "river apple cloud lamb"] {
        let fixture = Fixture::new();
        let id = fixture.open();
        assert!(fixture
            .store
            .qr_claim(id, fixture.phone, "192.0.2.1:33", now_ms())
            .unwrap());
        fixture
            .store
            .qr_pending(
                id,
                &fed_core::pairing::typed_words_audit_hash("river apple cloud lamp"),
            )
            .unwrap();
        let grant = qr_cli_confirm(&fixture.path, id, typed, now_ms()).unwrap()
            == RdvPairingConfirmationOutcome::Granted;
        assert_eq!(grant, typed.starts_with("River"));
        assert_eq!(
            fixture.row(id).state,
            if grant { "granted" } else { "declined" }
        );
    }
}

#[test]
fn account_binding_identity_changes_expire_every_active_window_state() {
    for state in ["open", "claimed", "pending"] {
        for change in ["account", "key", "removed"] {
            let fixture = Fixture::new();
            let id = fixture.open();
            if state != "open" {
                assert!(fixture
                    .store
                    .qr_claim(id, fixture.phone, "192.0.2.1:3", now_ms())
                    .unwrap());
            }
            if state == "pending" {
                fixture.store.qr_pending(id, &[7; 32]).unwrap();
            }
            match change {
                "account" => fixture.change_account("account-b", "11"),
                "key" => fixture.change_account("account-a", "22"),
                _ => fixture.clear_account_binding(),
            }
            assert_eq!(
                fixture.row(id).state,
                "expired",
                "{change} invalidates {state}"
            );
            assert!(qr_cli_open(
                &fixture.path,
                &[0; 32],
                "phone",
                "mobile",
                &fixture.credential,
                now_ms()
            )
            .is_err());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn quarantine_deadline_is_fixed_at_claim_even_with_late_bytes() {
    let fixture = Fixture::new();
    let id = fixture.open();
    let (mut phone, mut responder) = tokio::io::duplex(4096);
    let (mut state, msg) = first(&fixture);
    send_record(&mut phone, &msg).await;
    let accepted = crate::qr_pairing::accept(
        &mut responder,
        &fixture.local,
        &[],
        fixture.store.clone(),
        "192.0.2.1:3".parse().unwrap(),
        &TrialLimits::default(),
    )
    .await
    .unwrap();
    let msg2 = record(&mut phone).await.unwrap();
    state.read_message(&msg2, &mut []).unwrap();
    let mut transport = state.into_transport_mode().unwrap();
    let pending = accepted.pending.unwrap();
    let deadline = pending.deadline;
    assert_eq!(deadline - Instant::now(), Duration::from_secs(120));
    let task = tokio::spawn(crate::qr_pairing::quarantine(
        responder,
        accepted.noise,
        pending,
        fixture.store.clone(),
        Arc::default(),
    ));
    tokio::time::advance(Duration::from_secs(119)).await;
    // The start of a well-formed record that never completes: the reader
    // keeps waiting for the rest, so only the deadline can end the window.
    // Bytes that do not parse as a record header would end the connection
    // at once instead, and whether that read or the deadline came first
    // would depend on scheduling.
    let mut late = 100u32.to_le_bytes().to_vec();
    late.extend_from_slice(b"late bytes must not buy another two minutes");
    phone.write_all(&late).await.unwrap();
    // Let the quarantine read the late bytes before the deadline arrives.
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(1)).await;
    let cipher = record(&mut phone).await.unwrap();
    let mut plain = vec![0; cipher.len()];
    let n = transport.read_message(&cipher, &mut plain).unwrap();
    assert_eq!(&plain[..n], fed_core::pairing::expired_frame());
    task.await.unwrap();
    assert_eq!(fixture.row(id).state, "expired");
}

#[tokio::test]
async fn failed_trial_caps_refuse_without_consuming_window() {
    let fixture = Fixture::new();
    let id = fixture.open();
    let (addr, shutdown, task, _) = fixture.listener(TrialLimits::default()).await;
    let corpus: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/fed-pairing-v1/responder.json"
    ))
    .unwrap();
    let wrong = hex::decode(corpus["cases"][0]["message1"].as_str().unwrap()).unwrap();
    for _ in 0..6 {
        zero_bytes(addr, &wrong).await;
    }
    let (_, msg) = first(&fixture);
    zero_bytes(addr, &msg).await;
    assert_eq!(fixture.row(id).state, "open");
    shutdown.cancel();
    task.await.unwrap();
    let (addr, shutdown, task, _) = fixture.listener(TrialLimits::default()).await;
    rusqlite::Connection::open(&fixture.path)
        .unwrap()
        .execute(
            "UPDATE qr_pairing_windows SET failed_trials = 64 WHERE id = ?1",
            [id],
        )
        .unwrap();
    zero_bytes(addr, &msg).await;
    assert_eq!(fixture.row(id).state, "open");
    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn pinned_plain_dial_uses_zero_store_statements() {
    let fixture = Fixture::new();
    fixture.open();
    let accesses = Arc::new(AtomicUsize::new(0));
    let observed = accesses.clone();
    fixture
        .store
        .observe_sql_for_test(move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
            rusqlite::hooks::Authorization::Allow
        })
        .unwrap();
    fixture.store.qr_trial_window(now_ms()).unwrap();
    assert!(
        accesses.swap(0, Ordering::SeqCst) > 0,
        "observer must see real store reads"
    );
    let private: [u8; 32] = std::array::from_fn(|i| i as u8);
    let mut initiator = snow::Builder::new(fed_core::transport::NOISE_PATTERN.parse().unwrap())
        .prologue(b"subc-fed/1")
        .unwrap()
        .local_private_key(&private)
        .unwrap()
        .remote_public_key(fixture.local.public().as_bytes())
        .unwrap()
        .build_initiator()
        .unwrap();
    let mut msg1 = [0; 96];
    initiator.write_message(&[], &mut msg1).unwrap();
    let (mut phone, mut responder) = tokio::io::duplex(4096);
    send_record(&mut phone, &msg1).await;
    let accepted = crate::qr_pairing::accept(
        &mut responder,
        &fixture.local,
        &[fixture.phone],
        fixture.store.clone(),
        "192.0.2.1:3".parse().unwrap(),
        &TrialLimits::default(),
    )
    .await
    .unwrap();
    initiator
        .read_message(&record(&mut phone).await.unwrap(), &mut [])
        .unwrap();
    assert!(accepted.pending.is_none());
    assert_eq!(
        accesses.load(Ordering::SeqCst),
        0,
        "pinned reconnect must not access the store"
    );
}

#[test]
fn trial_lookup_is_read_only_and_checks_expiry_and_binding() {
    use rusqlite::hooks::{AuthAction, Authorization};
    let fixture = Fixture::new();
    let id = fixture.open();
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = reads.clone();
    fixture
        .store
        .observe_sql_for_test(move |context| {
            if matches!(
                context.action,
                AuthAction::Read {
                    table_name: "qr_pairing_windows",
                    ..
                }
            ) {
                counted.fetch_add(1, Ordering::SeqCst);
            }
            match context.action {
                AuthAction::Select | AuthAction::Read { .. } | AuthAction::Function { .. } => {
                    Authorization::Allow
                }
                _ => Authorization::Deny,
            }
        })
        .unwrap();
    assert!(
        fixture.store.qr_failed_trial(id, 1).is_err(),
        "read-only observer must reject a real write"
    );
    reads.store(0, Ordering::SeqCst);
    assert!(fixture.store.qr_trial_window(now_ms()).unwrap().is_some());
    let open_reads = reads.swap(0, Ordering::SeqCst);
    assert!(open_reads > 0);
    assert!(fixture
        .store
        .qr_trial_window(now_ms() + QR_WINDOW_MS + 1)
        .unwrap()
        .is_none());
    assert_eq!(
        reads.swap(0, Ordering::SeqCst),
        open_reads,
        "expired trial must issue the same read"
    );
    // A separate writer updates public account state; the observed connection
    // remains read-only throughout the trial lookups.
    rusqlite::Connection::open(&fixture.path)
        .unwrap()
        .execute(
            "UPDATE fed_enrollment_state SET value_json = ?1 WHERE name = 'account_id'",
            [serde_json::json!("account-b").to_string()],
        )
        .unwrap();
    assert!(fixture.store.qr_trial_window(now_ms()).unwrap().is_none());
    assert_eq!(
        reads.swap(0, Ordering::SeqCst),
        open_reads,
        "unbound trial must still read the window"
    );
    let conn = rusqlite::Connection::open(&fixture.path).unwrap();
    let state: String = conn
        .query_row(
            "SELECT state FROM qr_pairing_windows WHERE id = ?1",
            [id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(state, "open", "trial lookup must not retire a window");
    conn.execute("DELETE FROM qr_pairing_windows WHERE id = ?1", [id])
        .unwrap();
    assert!(fixture.store.qr_trial_window(now_ms()).unwrap().is_none());
    assert_eq!(
        reads.load(Ordering::SeqCst),
        open_reads,
        "absent window must issue the same read"
    );
}

struct WriteGate {
    open: StdMutex<bool>,
    changed: Condvar,
}

impl WriteGate {
    fn release(&self) {
        *self.open.lock().unwrap() = true;
        self.changed.notify_all();
    }
    fn wait(&self) {
        drop(
            self.changed
                .wait_while(self.open.lock().unwrap(), |open| !*open)
                .unwrap(),
        );
    }
}

struct ReleaseWriteGate(Arc<WriteGate>);
impl Drop for ReleaseWriteGate {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[tokio::test]
async fn refusal_closes_before_failed_trial_store_write() {
    let fixture = Fixture::new();
    let id = fixture.open();
    let gate = Arc::new(WriteGate {
        open: StdMutex::new(false),
        changed: Condvar::new(),
    });
    let release = ReleaseWriteGate(gate.clone());
    let started = Arc::new(tokio::sync::Notify::new());
    let reached = started.clone();
    fixture
        .store
        .observe_sql_for_test(move |context| {
            if matches!(
                context.action,
                rusqlite::hooks::AuthAction::Update {
                    table_name: "qr_pairing_windows",
                    ..
                }
            ) {
                reached.notify_one();
                gate.wait();
            }
            rusqlite::hooks::Authorization::Allow
        })
        .unwrap();
    let (addr, shutdown, task, _) = fixture.listener(TrialLimits::default()).await;
    let corpus: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/fed-pairing-v1/responder.json"
    ))
    .unwrap();
    let msg = hex::decode(corpus["cases"][0]["message1"].as_str().unwrap()).unwrap();
    zero_bytes(addr, &msg).await;
    tokio::time::timeout(Duration::from_secs(30), started.notified())
        .await
        .expect("detached counter write reached the gate");
    drop(release);
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        loop {
            tick.tick().await;
            if fixture.row(id).failed_trials == 1 {
                break;
            }
        }
    })
    .await
    .expect("counter persists after the socket is closed");
    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn idle_listener_has_no_background_store_work() {
    let fixture = Fixture::new();
    fixture.open();
    let observed = Arc::new(tokio::sync::Notify::new());
    let signal = observed.clone();
    fixture
        .store
        .observe_sql_for_test(move |_| {
            signal.notify_one();
            rusqlite::hooks::Authorization::Allow
        })
        .unwrap();
    let (_, shutdown, task, _) = fixture.listener(TrialLimits::default()).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(700), observed.notified())
            .await
            .is_err(),
        "idle listener must not poll the store"
    );
    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn quarantine_retries_store_errors_and_still_sends_committed_grant() {
    let fixture = Fixture::new();
    let id = fixture.open();
    let (addr, shutdown, task, _) = fixture.listener(TrialLimits::default()).await;
    let mut phone = Phone::dial(&fixture, addr).await;
    fixture.pending(id).await;
    let fail = Arc::new(AtomicBool::new(true));
    let deny = fail.clone();
    let reached = Arc::new(tokio::sync::Notify::new());
    let notify = reached.clone();
    fixture
        .store
        .observe_sql_for_test(move |context| {
            if deny.load(Ordering::SeqCst)
                && matches!(context.action, rusqlite::hooks::AuthAction::Select)
            {
                notify.notify_one();
                rusqlite::hooks::Authorization::Deny
            } else {
                rusqlite::hooks::Authorization::Allow
            }
        })
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), reached.notified())
        .await
        .expect("quarantine read failed");
    assert_eq!(
        qr_cli_confirm(&fixture.path, id, &phone.words, now_ms()).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(300), record(&mut phone.stream))
            .await
            .is_err(),
        "store error must not silently close a granted session"
    );
    fail.store(false, Ordering::SeqCst);
    phone.result(&fed_core::pairing::granted_frame()).await;
    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn quarantine_store_error_at_deadline_sends_expired_frame() {
    let fixture = Fixture::new();
    fixture.open();
    let (mut phone, mut responder) = tokio::io::duplex(4096);
    let (mut state, msg) = first(&fixture);
    send_record(&mut phone, &msg).await;
    let accepted = crate::qr_pairing::accept(
        &mut responder,
        &fixture.local,
        &[],
        fixture.store.clone(),
        "192.0.2.1:3".parse().unwrap(),
        &TrialLimits::default(),
    )
    .await
    .unwrap();
    state
        .read_message(&record(&mut phone).await.unwrap(), &mut [])
        .unwrap();
    let mut transport = state.into_transport_mode().unwrap();
    fixture
        .store
        .observe_sql_for_test(|_| rusqlite::hooks::Authorization::Deny)
        .unwrap();
    let task = tokio::spawn(crate::qr_pairing::quarantine(
        responder,
        accepted.noise,
        accepted.pending.unwrap(),
        fixture.store.clone(),
        Arc::default(),
    ));
    tokio::time::advance(Duration::from_secs(120)).await;
    let cipher = record(&mut phone).await.unwrap();
    let mut plain = vec![0; cipher.len()];
    let n = transport.read_message(&cipher, &mut plain).unwrap();
    assert_eq!(
        &plain[..n],
        fed_core::pairing::expired_frame(),
        "unknown store outcome must send a terminal expiry"
    );
    task.await.unwrap();
}

#[tokio::test]
async fn quarantine_missing_window_sends_expired_frame() {
    let fixture = Fixture::new();
    let id = fixture.open();
    let (addr, shutdown, task, _) = fixture.listener(TrialLimits::default()).await;
    let mut phone = Phone::dial(&fixture, addr).await;
    fixture.pending(id).await;
    rusqlite::Connection::open(&fixture.path)
        .unwrap()
        .execute("DELETE FROM qr_pairing_windows WHERE id = ?1", [id])
        .unwrap();
    phone.result(&fed_core::pairing::expired_frame()).await;
    shutdown.cancel();
    task.await.unwrap();
}

/// A grant whose device is no longer on the roster by the time its admission
/// is published is withdrawn: the phone is told declined, and the window
/// records the same, with an audit row naming the withdrawal.
#[tokio::test]
async fn quarantine_withdrawn_grant_declines_the_phone_and_the_window() {
    let fixture = Fixture::new();
    let id = fixture.open();
    let (addr, shutdown, task, _) = fixture.listener(TrialLimits::default()).await;
    let mut phone = Phone::dial(&fixture, addr).await;
    fixture.pending(id).await;
    // Granted with no roster row: as if the device was unpaired between the
    // grant and the publication of its admission.
    let conn = rusqlite::Connection::open(&fixture.path).unwrap();
    conn.execute(
        "UPDATE qr_pairing_windows SET state = 'granted' WHERE id = ?1",
        [id],
    )
    .unwrap();
    phone.result(&fed_core::pairing::declined_frame()).await;
    shutdown.cancel();
    task.await.unwrap();
    assert_eq!(fixture.row(id).state, "declined");
    let withdrawn: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM fed_audit WHERE tool = 'pair_qr' AND decision = 'grant_withdrawn'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(withdrawn, 1);
}

#[tokio::test]
async fn window_trial_cap_holds_while_refusal_writes_are_deferred() {
    let fixture = Fixture::new();
    let id = fixture.open();
    let limits = TrialLimits::default();
    let corpus: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/fed-pairing-v1/responder.json"
    ))
    .unwrap();
    let wrong = hex::decode(corpus["cases"][0]["message1"].as_str().unwrap()).unwrap();
    for source in 0..64 {
        let (mut phone, mut responder) = tokio::io::duplex(4096);
        send_record(&mut phone, &wrong).await;
        let outcome = crate::qr_pairing::accept(
            &mut responder,
            &fixture.local,
            &[],
            fixture.store.clone(),
            format!("192.0.2.{source}:3").parse().unwrap(),
            &limits,
        )
        .await;
        assert!(matches!(
            outcome,
            Err(crate::qr_pairing::AcceptError::Refused { counter: Some(_) })
        ));
    }
    assert_eq!(
        fixture.row(id).failed_trials,
        0,
        "counter persistence is deliberately deferred"
    );
    let (mut phone, mut responder) = tokio::io::duplex(4096);
    let (_, msg) = first(&fixture);
    send_record(&mut phone, &msg).await;
    let outcome = crate::qr_pairing::accept(
        &mut responder,
        &fixture.local,
        &[],
        fixture.store.clone(),
        "192.0.2.100:3".parse().unwrap(),
        &limits,
    )
    .await;
    assert!(
        matches!(
            outcome,
            Err(crate::qr_pairing::AcceptError::Refused { counter: None })
        ),
        "in-memory trial budget must enforce the window cap without queuing more counter writes"
    );
    let next = fixture.open();
    let (mut phone, mut responder) = tokio::io::duplex(4096);
    send_record(&mut phone, &msg).await;
    let accepted = crate::qr_pairing::accept(
        &mut responder,
        &fixture.local,
        &[],
        fixture.store.clone(),
        "192.0.2.101:3".parse().unwrap(),
        &limits,
    )
    .await
    .unwrap();
    assert_eq!(
        accepted.pending.unwrap().id,
        next,
        "new window gets its own budget"
    );
}

#[test]
fn delayed_refusal_counter_does_not_double_count_a_claim_flush() {
    let fixture = Fixture::new();
    let id = fixture.open();
    let foreign =
        PublicKey::from_hex("d3337e4d4ee503a66976feb1fadf5bd21ba96fc2b1571b3e980d87cf49797510")
            .unwrap();
    assert!(
        !fixture
            .store
            .qr_claim_with_failed_trials(id, foreign, "192.0.2.1:3", now_ms(), 5)
            .unwrap()
            .claimed
    );
    assert_eq!(fixture.row(id).failed_trials, 6);
    fixture.store.qr_failed_trial(id, 2).unwrap();
    fixture.store.qr_failed_trial(id, 5).unwrap();
    assert_eq!(
        fixture.row(id).failed_trials,
        6,
        "late counter writes cannot double count the flushed budget"
    );
}

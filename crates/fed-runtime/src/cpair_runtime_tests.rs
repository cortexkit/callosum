//! Computer pairing sessions (fed-wire §3.8) against the real runtime: the
//! listener's responder order, both roles' sessions, the store's window
//! rules, and the state-machine cases in
//! `test-vectors/computer-pairing-v1/state-machine.json`, one test per case.
//!
//! A computer here is a real store, a real hub and the production listener on
//! loopback. Where a case needs a peer that misbehaves (a replayer, a
//! reflected nonce, a repeated frame), that peer is scripted with the same
//! fed-core handshake and frame codec the runtime uses.

use super::*;
use crate::store::{QrConfirmation, QrRefusal};
use crate::{
    reachability::ProbeWatch,
    runtime::{build_runtimes_with_control, RendezvousRuntime, Shared},
    store::CpairState,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::cpair::{commitment, CpairFrame, MESSAGE_2_LEN};
use rusqlite::OptionalExtension;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

const WAIT: Duration = Duration::from_secs(10);

/// One computer: a store bound to a signed account device list that names
/// both computers, a configured hub, and the production listener.
pub(crate) struct Computer {
    pub(crate) dir: PathBuf,
    pub(crate) store_path: PathBuf,
    pub(crate) store: Arc<FedStore>,
    pub(crate) keypair: Arc<DeviceKeypair>,
    pub(crate) hub: Arc<CpairHub>,
    pub(crate) addr: SocketAddr,
    pub(crate) mid: MachineId,
    /// The writer lock used only by the legacy-grant deadline fixture.
    shutdown: CancellationToken,
    runtime: Arc<RendezvousRuntime>,
}

impl Drop for Computer {
    fn drop(&mut self) {
        self.shutdown.cancel();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn store_at(path: &Path) -> Arc<FedStore> {
    Arc::new(
        FedStore::open(&StorageDescriptor {
            module_id: "cpair-test".into(),
            storage_namespace: "default".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_string_lossy().into_owned(),
            },
        })
        .unwrap(),
    )
}

/// The two computers' keypairs, lower key first: the first dials.
fn ordered_keys() -> (DeviceKeypair, DeviceKeypair) {
    loop {
        let a = DeviceKeypair::generate().unwrap();
        let b = DeviceKeypair::generate().unwrap();
        match a.public().as_bytes().cmp(b.public().as_bytes()) {
            std::cmp::Ordering::Less => return (a, b),
            std::cmp::Ordering::Greater => return (b, a),
            std::cmp::Ordering::Equal => {}
        }
    }
}

impl Computer {
    async fn new(keypair: DeviceKeypair, peers: &[(PublicKey, &str)], mid: u8) -> Self {
        Self::with_relay(keypair, peers, mid, None).await
    }

    async fn with_relay(
        keypair: DeviceKeypair,
        peers: &[(PublicKey, &str)],
        mid: u8,
        relay_control: Option<crate::rdv_relay::RelayControlHandle>,
    ) -> Self {
        Self::with_policy_watch(keypair, peers, mid, relay_control, true).await
    }

    async fn with_policy_watch(
        keypair: DeviceKeypair,
        peers: &[(PublicKey, &str)],
        mid: u8,
        relay_control: Option<crate::rdv_relay::RelayControlHandle>,
        watch_policy: bool,
    ) -> Self {
        let dir = std::env::temp_dir().join(format!("cpair-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("key.json");
        keypair.save(&key_path).unwrap();
        let store_path = dir.join("store.db");
        let store = store_at(&store_path);
        let credential = dir.join("credential.json");
        let own = keypair.public();
        let body = URL_SAFE_NO_PAD.encode(serde_json::json!({"account_id":"account-a","x25519_pubkey_hex":own.to_hex(),"token_id":"test","token_version":"1","expires_at_ms":"4102444800000"}).to_string());
        std::fs::write(&credential, serde_json::json!({"device_token":format!("{body}.test"),"account_signing_key":{"key_id":"account-a","ed25519_pubkey_hex":"11".repeat(32)}}).to_string()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&credential, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        store
            .qr_select_credential(Some(&credential), now_ms())
            .unwrap();
        let mut devices = vec![(own, "This computer")];
        devices.extend_from_slice(peers);
        let rows: Vec<_> = devices
            .iter()
            .map(|(key, _)| (*key, &[][..], None, None, false))
            .collect();
        let platforms: Vec<_> = devices.iter().map(|(key, _)| (*key, "linux")).collect();
        let keypair = Arc::new(keypair);
        let secrets =
            crate::secret_source::SecretSource::from_keypair(keypair.clone(), store.clone());
        secrets.initialize_credential(&credential).unwrap();
        store
            .record_public_key(keypair.public(), keypair.cloud_signing_public_hex())
            .unwrap();
        let binding = store.qr_account_binding().unwrap().unwrap();
        store
            .rdv_apply_authoritative_registry_snapshot_bound(
                &rows,
                1,
                &platforms,
                &devices,
                Some(&binding),
                &[],
            )
            .unwrap();
        let mid = MachineId::from_bytes([mid; 16]);
        store.record_machine_id(&mid).unwrap();
        let shutdown = CancellationToken::new();
        let parsed = fed_core::profile::Profile::parse("{}", own).unwrap();
        let shared = Arc::new(Shared {
            settings: None,
            shutdown: shutdown.clone(),
            ..Shared::for_test(Arc::clone(&keypair), parsed, Arc::clone(&store), &dir)
        });
        let (_, router, runtime) = build_runtimes_with_control(Arc::clone(&shared));
        if watch_policy {
            drop(runtime.spawn_device_configuration_changes(0));
        }
        let hub = router.cpair();
        hub.test_hooks.no_dial.store(true, Ordering::SeqCst);
        hub.configure(CpairConfig {
            keypair: Arc::clone(&keypair),
            relay_control,
            shutdown: shutdown.clone(),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(crate::runtime::run_listener(
            listener,
            Arc::clone(&keypair),
            vec![],
            Arc::new(router),
            ProbeWatch::default(),
            shutdown.clone(),
            Arc::clone(&shared.health),
        ));
        Self {
            dir,
            store_path,
            store,
            keypair,
            hub,
            addr,
            mid,
            shutdown,
            runtime,
        }
    }

    fn key(&self) -> PublicKey {
        self.keypair.public()
    }

    fn open(&self, target: PublicKey) -> CpairWindow {
        self.hub.open(target).unwrap()
    }

    fn window(&self, id: i64) -> CpairWindow {
        self.store.cpair_window(id, now_ms()).unwrap().unwrap()
    }

    fn status(&self, id: i64) -> WatchState {
        self.hub.watch(id).unwrap().unwrap().borrow().clone()
    }

    async fn wait_status(&self, id: i64, done: impl Fn(&WatchState) -> bool) -> WatchState {
        tokio::time::timeout(WAIT, async {
            loop {
                let state = self.status(id);
                if done(&state) {
                    return state;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("window {id} stuck at {:?}", self.status(id)))
    }

    async fn wait_window(&self, id: i64, done: impl Fn(&CpairWindow) -> bool) -> CpairWindow {
        tokio::time::timeout(WAIT, async {
            loop {
                let row = self.window(id);
                if done(&row) {
                    return row;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("window {id} stuck at {:?}", self.window(id)))
    }

    /// The roster row for `peer`, as `(provenance, device_class, machine id)`.
    fn roster(&self, peer: PublicKey) -> Option<(String, Option<String>, Option<String>)> {
        let conn = rusqlite::Connection::open(&self.store_path).unwrap();
        rusqlite::OptionalExtension::optional(conn.query_row(
            "SELECT provenance, device_class, peer_machine_id FROM roster WHERE peer_pubkey_hex = ?1",
            [peer.to_hex()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ))
        .unwrap()
    }

    fn paired_devices(&self) -> Vec<crate::store::PairedDevice> {
        self.store.device_configuration().unwrap().devices
    }

    /// A process restart, as far as the window is concerned: the startup
    /// recovery runs on the store (the store is single-open, so on the same
    /// handle), and a fresh hub with no live sessions serves the window.
    fn restart(&self) -> (Arc<FedStore>, Arc<CpairHub>) {
        let store = Arc::clone(&self.store);
        store.cpair_recover_after_restart(now_ms()).unwrap();
        let hub = CpairHub::new(Arc::clone(&store));
        hub.test_hooks.no_dial.store(true, Ordering::SeqCst);
        hub.configure(CpairConfig {
            keypair: Arc::clone(&self.keypair),
            relay_control: None,
            shutdown: self.shutdown.clone(),
        });
        (store, hub)
    }

    /// [`Self::dial`] in a task of its own, for a session that goes on to
    /// wait for the operators.
    fn spawn_dial(
        &self,
        window: &CpairWindow,
        addr: SocketAddr,
    ) -> tokio::task::JoinHandle<Option<SessionResult>> {
        let (hub, keypair, window) = (
            Arc::clone(&self.hub),
            Arc::clone(&self.keypair),
            window.clone(),
        );
        tokio::spawn(async move {
            let (stream, noise) = dial_direct(&keypair, window.target, &addr.to_string()).await?;
            Some(attempt(&hub, &window, Via::Direct, stream, noise).await)
        })
    }

    /// A test-driven dial of `addr` for this computer's window: the same
    /// connect, handshake and session the dial loop runs for one candidate.
    async fn dial(&self, window: &CpairWindow, addr: SocketAddr) -> Option<SessionResult> {
        let (stream, noise) = dial_direct(&self.keypair, window.target, &addr.to_string()).await?;
        Some(attempt(&self.hub, window, Via::Direct, stream, noise).await)
    }
}

/// A (the dialer) and B (the acceptor), each listing the other.
async fn pair() -> (Computer, Computer) {
    let (a, b) = ordered_keys();
    let (key_a, key_b) = (a.public(), b.public());
    let a = Computer::new(a, &[(key_b, "Computer B")], 0xaa).await;
    let b = Computer::new(b, &[(key_a, "Computer A")], 0xbb).await;
    (a, b)
}

/// [`try_accept_trial`] for a test that only asks whether the window was held.
async fn try_accept<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    message1: &[u8; MESSAGE_1_LEN],
    local: &Arc<DeviceKeypair>,
    hub: &CpairHub,
    accepted_at: Instant,
    admitted: bool,
) -> Option<(NoiseSession, CpairAccepted)> {
    match try_accept_trial(stream, message1, local, hub, accepted_at, admitted).await {
        CpairTrial::Accepted(accepted) => Some(*accepted),
        CpairTrial::RefusedAccountDevice | CpairTrial::Refused => None,
    }
}

async fn send_record(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) {
    let mut framed = (bytes.len() as u32).to_le_bytes().to_vec();
    framed.extend_from_slice(bytes);
    stream.write_all(&framed).await.unwrap();
    stream.flush().await.unwrap();
}

/// Every byte the far side sends until it closes, or `None` if it keeps
/// the connection open past the wait.
async fn read_to_close(stream: &mut TcpStream, wait: Duration) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    tokio::time::timeout(wait, stream.read_to_end(&mut bytes))
        .await
        .ok()
        .map(|_| bytes)
}

/// A message 1 `from` sent to `to` under the computer pairing prologue, as
/// someone on the network would have recorded it. Its ephemeral private key
/// is gone with the handshake state.
async fn recorded_message_1(from: &DeviceKeypair, to: PublicKey) -> [u8; MESSAGE_1_LEN] {
    recorded_ik_message_1(from, to, false).await
}

async fn recorded_ik_message_1(
    from: &DeviceKeypair,
    to: PublicKey,
    ordinary: bool,
) -> [u8; MESSAGE_1_LEN] {
    let (mut ours, mut theirs) = tokio::io::duplex(4096);
    let dial = async {
        let from = Arc::new(from.clone());
        if ordinary {
            let _ = fed_core::transport::initiate(&mut ours, from, to).await;
        } else {
            let _ = fed_core::transport::initiate_computer_pairing(&mut ours, from, to).await;
        }
    };
    let read = async {
        let message = fed_core::transport::read_handshake_record::<MESSAGE_1_LEN>(&mut theirs)
            .await
            .unwrap();
        drop(theirs);
        message
    };
    let ((), message) = tokio::join!(dial, read);
    message
}

/// A dialer that speaks whatever frames the test says.
struct ScriptedDialer {
    stream: TcpStream,
    noise: NoiseSession,
    frames: FrameReader,
}

impl ScriptedDialer {
    async fn connect(keypair: &DeviceKeypair, addr: SocketAddr, to: PublicKey) -> Option<Self> {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let noise = tokio::time::timeout(
            WAIT,
            fed_core::transport::initiate_computer_pairing(
                &mut stream,
                std::sync::Arc::new(keypair.clone()),
                to,
            ),
        )
        .await
        .ok()?
        .ok()?;
        Some(Self {
            stream,
            noise,
            frames: FrameReader::new(),
        })
    }

    async fn send(&mut self, frame: CpairFrame) {
        assert!(send(&mut self.noise, &mut self.stream, frame).await);
    }

    /// The next frame, or `None` when the far side closed.
    async fn recv(&mut self) -> Option<CpairFrame> {
        tokio::time::timeout(WAIT, self.frames.next(&mut self.noise, &mut self.stream))
            .await
            .expect("a frame or a close")
            .ok()
    }
}

/// An acceptor that answers one computer pairing handshake and then speaks
/// whatever frames the test says.
struct ScriptedAcceptor {
    listener: TcpListener,
    keypair: DeviceKeypair,
}

impl ScriptedAcceptor {
    async fn new(keypair: DeviceKeypair) -> Self {
        Self {
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            keypair,
        }
    }

    fn addr(&self) -> SocketAddr {
        self.listener.local_addr().unwrap()
    }

    async fn accept(&self) -> ScriptedDialer {
        let (mut stream, _) = self.listener.accept().await.unwrap();
        let message1 = fed_core::transport::read_handshake_record::<MESSAGE_1_LEN>(&mut stream)
            .await
            .unwrap();
        let completed = fed_core::pairing::computer_pairing_trial(
            &message1,
            std::sync::Arc::new(self.keypair.clone()),
        )
        .unwrap()
        .unwrap()
        .finish()
        .unwrap();
        let noise = completed.send_message2(&mut stream).await.unwrap();
        ScriptedDialer {
            stream,
            noise,
            frames: FrameReader::new(),
        }
    }
}

fn set_nonce(hub: &CpairHub, nonce: Nonce) {
    *hub.test_hooks.next_nonce.lock().unwrap() = Some(nonce);
}

fn shorten_hold(hub: &CpairHub, deadline: Duration) {
    *hub.test_hooks.hold_deadline.lock().unwrap() = Some(deadline);
}

fn failed(reason: &str) -> WatchState {
    WatchState::Failed {
        reason: reason.into(),
        old_device: None,
        this_computer: false,
    }
}

// ---- state-machine.json, one test per case ----

/// `replayed_message_1_never_consumes_window`: a replayed message 1 gets
/// message 2 and a hold, never the window; garbage on the held connection
/// gets nothing; the real dialer then takes the window.
#[tokio::test]
async fn state_machine_replayed_message_1_never_consumes_window() {
    let (a, b) = pair().await;
    let window_a = a.open(b.key());
    let window_b = b.open(a.key());
    let replay = recorded_message_1(&a.keypair, b.key()).await;

    let mut m = TcpStream::connect(b.addr).await.unwrap();
    send_record(&mut m, &replay).await;
    let mut message2 = [0; 4 + MESSAGE_2_LEN];
    tokio::time::timeout(WAIT, m.read_exact(&mut message2))
        .await
        .unwrap()
        .unwrap();
    let held = b.window(window_b.id);
    assert_eq!(held.state, CpairState::Held, "the replay holds the window");
    assert_eq!(held.owner, None);
    // The replayer can't speak the transport: one record of garbage.
    send_record(&mut m, &[0x55; 64]).await;
    assert_eq!(
        read_to_close(&mut m, WAIT).await,
        Some(Vec::new()),
        "garbage gets zero bytes and a close"
    );
    let row = b
        .wait_window(window_b.id, |row| row.state == CpairState::Open)
        .await;
    assert_eq!(row.owner, None);
    assert_eq!(row.generation, window_b.generation, "generation unchanged");

    let dial = a.spawn_dial(&window_a, b.addr);
    let owned = b
        .wait_window(window_b.id, |row| row.state == CpairState::Consumed)
        .await;
    assert!(owned.owner.is_some(), "the real dial owns the window");
    a.wait_window(window_a.id, |row| row.state == CpairState::Consumed)
        .await;
    dial.abort();
}

/// `replay_hold_delays_but_never_takes_window`: while a replay holds the
/// window the real dialer gets zero bytes and keeps its window open; after
/// the hold lapses the next dial takes it.
#[tokio::test]
async fn state_machine_replay_hold_delays_but_never_takes_window() {
    let (a, b) = pair().await;
    shorten_hold(&b.hub, Duration::from_millis(600));
    let window_a = a.open(b.key());
    let window_b = b.open(a.key());
    let replay = recorded_message_1(&a.keypair, b.key()).await;
    let mut m = TcpStream::connect(b.addr).await.unwrap();
    send_record(&mut m, &replay).await;
    let mut message2 = [0; 4 + MESSAGE_2_LEN];
    m.read_exact(&mut message2).await.unwrap();
    assert_eq!(b.window(window_b.id).state, CpairState::Held);

    assert_eq!(
        a.dial(&window_a, b.addr).await,
        None,
        "a second handshake gets zero bytes while the hold stands"
    );
    assert_eq!(
        a.window(window_a.id).state,
        CpairState::Open,
        "A keeps dialing"
    );

    // The hold lapses at its deadline without pair_commit; M sent nothing.
    let row = b
        .wait_window(window_b.id, |row| row.state == CpairState::Open)
        .await;
    assert_eq!(row.owner, None);
    assert_eq!(read_to_close(&mut m, WAIT).await, Some(Vec::new()));

    // Only the replay needs a short hold; the real dial must not race that
    // artificial deadline while its handshake and store writes are scheduled.
    *b.hub.test_hooks.hold_deadline.lock().unwrap() = None;
    let dial = a.spawn_dial(&window_a, b.addr);
    let row = b
        .wait_window(window_b.id, |row| row.state == CpairState::Consumed)
        .await;
    assert!(row.owner.is_some());
    a.wait_window(window_a.id, |row| row.state == CpairState::Consumed)
        .await;
    dial.abort();
}

/// `acceptor_refuses_reflected_nonce`: a reveal that carries the acceptor's
/// own nonce is refused with `fed_pairing_failed` and no code is shown.
#[tokio::test]
async fn state_machine_acceptor_refuses_reflected_nonce() {
    let (a, b) = pair().await;
    let window_b = b.open(a.key());
    let n_r = [0x42; 32];
    set_nonce(&b.hub, n_r);
    let mut dialer = ScriptedDialer::connect(&a.keypair, b.addr, b.key())
        .await
        .unwrap();
    let mid_a = [0xaa; 16];
    let h = dialer.noise.handshake_hash();
    dialer
        .send(CpairFrame::Commit {
            commit: commitment(&h, &n_r, &mid_a),
        })
        .await;
    assert!(matches!(dialer.recv().await, Some(CpairFrame::Nonce { nonce, .. }) if nonce == n_r));
    assert_eq!(b.window(window_b.id).state, CpairState::Consumed);
    dialer
        .send(CpairFrame::Reveal {
            nonce: n_r,
            machine_id: mid_a,
        })
        .await;
    assert_eq!(dialer.recv().await, Some(CpairFrame::Bye(ByeCode::Failed)));
    assert_eq!(dialer.recv().await, None, "closed");
    let state = b.wait_status(window_b.id, WatchState::is_terminal).await;
    assert_eq!(state, failed("protocol"));
    assert_eq!(b.window(window_b.id).state, CpairState::Failed);
    assert_eq!(b.roster(a.key()), None, "no roster write");
}

/// Step 4 of the exchange: a reveal that doesn't open the commitment ends
/// the attempt with `fed_pairing_failed` before any code is shown.
#[tokio::test]
async fn a_reveal_that_does_not_match_the_commitment_is_refused() {
    let (a, b) = pair().await;
    let window_b = b.open(a.key());
    let mut dialer = ScriptedDialer::connect(&a.keypair, b.addr, b.key())
        .await
        .unwrap();
    let h = dialer.noise.handshake_hash();
    let mid_a = [0xaa; 16];
    dialer
        .send(CpairFrame::Commit {
            commit: commitment(&h, &[0x01; 32], &mid_a),
        })
        .await;
    assert!(matches!(
        dialer.recv().await,
        Some(CpairFrame::Nonce { .. })
    ));
    // A man in the middle that learned the acceptor's nonce reveals a nonce
    // other than the one it committed to.
    dialer
        .send(CpairFrame::Reveal {
            nonce: [0x02; 32],
            machine_id: mid_a,
        })
        .await;
    assert_eq!(dialer.recv().await, Some(CpairFrame::Bye(ByeCode::Failed)));
    assert_eq!(
        b.wait_status(window_b.id, WatchState::is_terminal).await,
        failed("commit_mismatch")
    );
    assert_eq!(b.roster(a.key()), None);
}

/// `dialer_refuses_reflected_nonce`: a `pair_nonce` equal to the dialer's
/// own nonce is refused before `pair_reveal` and before any code.
#[tokio::test]
async fn state_machine_dialer_refuses_reflected_nonce() {
    let (a, b_keys) = ordered_keys();
    let b_key = b_keys.public();
    let a = Computer::new(a, &[(b_key, "Computer B")], 0xaa).await;
    let acceptor = ScriptedAcceptor::new(b_keys).await;
    let window_a = a.open(b_key);
    let n_i = [0x17; 32];
    set_nonce(&a.hub, n_i);
    let dial = a.dial(&window_a, acceptor.addr());
    let script = async {
        let mut peer = acceptor.accept().await;
        assert!(matches!(peer.recv().await, Some(CpairFrame::Commit { .. })));
        peer.send(CpairFrame::Nonce {
            nonce: n_i,
            machine_id: [0xbb; 16],
        })
        .await;
        let mut seen = Vec::new();
        while let Some(frame) = peer.recv().await {
            seen.push(frame);
        }
        seen
    };
    let (result, seen) = tokio::join!(dial, script);
    assert_eq!(result, Some(SessionResult::Owned));
    assert_eq!(
        seen,
        vec![CpairFrame::Bye(ByeCode::Failed)],
        "no pair_reveal"
    );
    assert_eq!(a.status(window_a.id), failed("protocol"));
    let row = a.window(window_a.id);
    assert_eq!(row.state, CpairState::Failed);
    assert_eq!(a.roster(b_key), None);
}

/// `second_nonce_frame_refused`: once the reveal is accepted and the code
/// shown, a second `pair_reveal` is refused, not read as a new nonce.
#[tokio::test]
async fn state_machine_second_nonce_frame_refused() {
    let (a, b) = pair().await;
    let window_b = b.open(a.key());
    let mut dialer = ScriptedDialer::connect(&a.keypair, b.addr, b.key())
        .await
        .unwrap();
    let (n_i, mid_a) = ([0x01; 32], [0xaa; 16]);
    let h = dialer.noise.handshake_hash();
    dialer
        .send(CpairFrame::Commit {
            commit: commitment(&h, &n_i, &mid_a),
        })
        .await;
    assert!(matches!(
        dialer.recv().await,
        Some(CpairFrame::Nonce { .. })
    ));
    dialer
        .send(CpairFrame::Reveal {
            nonce: n_i,
            machine_id: mid_a,
        })
        .await;
    b.wait_status(window_b.id, |state| {
        matches!(state, WatchState::Code { .. })
    })
    .await;
    dialer
        .send(CpairFrame::Reveal {
            nonce: [0x02; 32],
            machine_id: mid_a,
        })
        .await;
    assert_eq!(dialer.recv().await, Some(CpairFrame::Bye(ByeCode::Failed)));
    assert_eq!(
        b.wait_status(window_b.id, WatchState::is_terminal).await,
        failed("protocol")
    );
    assert_eq!(b.roster(a.key()), None);
}

/// `crash_after_pair_nonce_leaves_window_consumed`: the acceptor's window is
/// consumed before `pair_nonce` goes out, and a restart after it fails the
/// window for good; a later dial gets zero bytes.
#[tokio::test]
async fn state_machine_crash_after_pair_nonce_leaves_window_consumed() {
    let (a, b) = pair().await;
    let window_b = b.open(a.key());
    let mut dialer = ScriptedDialer::connect(&a.keypair, b.addr, b.key())
        .await
        .unwrap();
    let h = dialer.noise.handshake_hash();
    dialer
        .send(CpairFrame::Commit {
            commit: commitment(&h, &[1; 32], &[0xaa; 16]),
        })
        .await;
    assert!(matches!(
        dialer.recv().await,
        Some(CpairFrame::Nonce { .. })
    ));
    // Durable before pair_nonce: the frame is here, so the mark is too.
    assert_eq!(b.window(window_b.id).state, CpairState::Consumed);

    // B crashes and restarts.
    let (store, hub) = b.restart();
    let row = store.cpair_window(window_b.id, now_ms()).unwrap().unwrap();
    assert_eq!(row.state, CpairState::Failed);
    assert_eq!(row.end_detail.as_deref(), Some("interrupted"));
    assert_eq!(
        *hub.watch(window_b.id).unwrap().unwrap().borrow(),
        failed("interrupted")
    );
    assert_eq!(store.cpair_active(now_ms()).unwrap(), None, "not reopened");
    drop(dialer);

    // A test-only redial: zero bytes.
    let replay = recorded_message_1(&a.keypair, b.key()).await;
    let mut redial = TcpStream::connect(b.addr).await.unwrap();
    send_record(&mut redial, &replay).await;
    assert_eq!(read_to_close(&mut redial, WAIT).await, Some(Vec::new()));
    assert_eq!(b.roster(a.key()), None);
}

/// `crash_after_consume_before_pair_nonce`: a crash between the consumed
/// mark and `pair_nonce` still restarts into a failed window.
#[tokio::test]
async fn state_machine_crash_after_consume_before_pair_nonce() {
    let (a, b) = pair().await;
    let window_b = b.open(a.key());
    b.hub
        .test_hooks
        .stop_after_consume
        .store(true, Ordering::SeqCst);
    let mut dialer = ScriptedDialer::connect(&a.keypair, b.addr, b.key())
        .await
        .unwrap();
    let h = dialer.noise.handshake_hash();
    dialer
        .send(CpairFrame::Commit {
            commit: commitment(&h, &[1; 32], &[0xaa; 16]),
        })
        .await;
    assert_eq!(dialer.recv().await, None, "no pair_nonce was sent");
    let (store, hub) = b.restart();
    let row = store.cpair_window(window_b.id, now_ms()).unwrap().unwrap();
    assert_eq!(row.state, CpairState::Failed, "never reusable");
    assert_eq!(
        *hub.watch(window_b.id).unwrap().unwrap().borrow(),
        failed("interrupted")
    );
    assert_eq!(b.roster(a.key()), None);
}

/// `dialer_crash_after_pair_reveal`: the dialer's window is consumed before
/// `pair_reveal`, a restart fails it, and an acceptor whose dialer vanished
/// fails its window and grants nothing.
#[tokio::test]
async fn state_machine_dialer_crash_after_pair_reveal() {
    // The dialer's half: consumed durably before the reveal arrives.
    let (a_keys, b_keys) = ordered_keys();
    let b_key = b_keys.public();
    let a = Computer::new(a_keys, &[(b_key, "Computer B")], 0xaa).await;
    let acceptor = ScriptedAcceptor::new(b_keys).await;
    let window_a = a.open(b_key);
    let dial = a.dial(&window_a, acceptor.addr());
    let script = async {
        let mut peer = acceptor.accept().await;
        assert!(matches!(peer.recv().await, Some(CpairFrame::Commit { .. })));
        peer.send(CpairFrame::Nonce {
            nonce: [0x33; 32],
            machine_id: [0xbb; 16],
        })
        .await;
        assert!(matches!(peer.recv().await, Some(CpairFrame::Reveal { .. })));
        let row = a.window(window_a.id);
        assert_eq!(
            row.state,
            CpairState::Consumed,
            "consumed before the reveal"
        );
        // A crashes now.
        let (store, hub) = a.restart();
        let row = store.cpair_window(window_a.id, now_ms()).unwrap().unwrap();
        assert_eq!(row.state, CpairState::Failed);
        assert_eq!(
            *hub.watch(window_a.id).unwrap().unwrap().borrow(),
            failed("interrupted")
        );
    };
    tokio::select! {
        _ = dial => panic!("the dialer's session waits for the operators"),
        () = script => {}
    }
    assert_eq!(a.roster(b_key), None);

    // The acceptor's half: its dialer is gone after the reveal.
    let (a, b) = pair().await;
    let window_b = b.open(a.key());
    let mut dialer = ScriptedDialer::connect(&a.keypair, b.addr, b.key())
        .await
        .unwrap();
    let h = dialer.noise.handshake_hash();
    let (n_i, mid_a) = ([0x05; 32], [0xaa; 16]);
    dialer
        .send(CpairFrame::Commit {
            commit: commitment(&h, &n_i, &mid_a),
        })
        .await;
    assert!(matches!(
        dialer.recv().await,
        Some(CpairFrame::Nonce { .. })
    ));
    dialer
        .send(CpairFrame::Reveal {
            nonce: n_i,
            machine_id: mid_a,
        })
        .await;
    b.wait_status(window_b.id, |state| {
        matches!(state, WatchState::Code { .. })
    })
    .await;
    drop(dialer);
    assert_eq!(
        b.wait_status(window_b.id, WatchState::is_terminal).await,
        failed("peer_failed")
    );
    assert_eq!(b.window(window_b.id).state, CpairState::Failed);
    assert_eq!(b.roster(a.key()), None);
}

/// `one_owner_per_window`: of two completed handshakes for one dialer
/// window, the first to send `pair_commit` owns it; the other is closed
/// with `fed_pairing_failed` and the window keeps its owner.
#[tokio::test]
async fn state_machine_one_owner_per_window() {
    let (a_keys, b_keys) = ordered_keys();
    let b_key = b_keys.public();
    let b_copy = DeviceKeypair::load(&{
        let path = std::env::temp_dir().join(format!("cpair-key-{}", uuid::Uuid::new_v4()));
        b_keys.save(&path).unwrap();
        path
    })
    .unwrap();
    let a = Computer::new(a_keys, &[(b_key, "Computer B")], 0xaa).await;
    let lan = ScriptedAcceptor::new(b_keys).await;
    let relay = ScriptedAcceptor::new(b_copy).await;
    let window_a = a.open(b_key);

    let first = a.spawn_dial(&window_a, lan.addr());
    let mut lan_peer = lan.accept().await;
    assert!(matches!(
        lan_peer.recv().await,
        Some(CpairFrame::Commit { .. })
    ));
    let owner = a.window(window_a.id).owner.clone();
    assert!(owner.is_some(), "the lan attempt owns the window");

    // The relay attempt completes its handshake after that.
    let second = a.dial(&window_a, relay.addr());
    let relay_script = async {
        let mut peer = relay.accept().await;
        peer.recv().await
    };
    let (second, relay_frame) = tokio::join!(second, relay_script);
    assert_eq!(second, Some(SessionResult::NotOwned));
    assert_eq!(relay_frame, Some(CpairFrame::Bye(ByeCode::Failed)));
    assert_eq!(a.window(window_a.id).owner, owner, "owner unchanged");
    first.abort();
}

/// `both_dialers_end_with_no_pairing`: a dialer answers every inbound
/// computer pairing message 1 with zero bytes, so two dialers never pair,
/// and both windows expire.
#[tokio::test]
async fn state_machine_both_dialers_end_with_no_pairing() {
    let (a, b) = pair().await;
    let window_a = a.open(b.key());
    let window_b = b.open(a.key());
    // B's higher key makes it the acceptor; force its stored role to dialer,
    // as a registry that showed it a higher peer key would have.
    rusqlite::Connection::open(&b.store_path)
        .unwrap()
        .execute(
            "UPDATE cpair_windows SET role = 'dialer' WHERE id = ?1",
            [window_b.id],
        )
        .unwrap();
    for (from, to, window) in [(&a, &b, &window_b), (&b, &a, &window_a)] {
        let message1 = recorded_message_1(&from.keypair, to.key()).await;
        let mut stream = TcpStream::connect(to.addr).await.unwrap();
        send_record(&mut stream, &message1).await;
        assert_eq!(read_to_close(&mut stream, WAIT).await, Some(Vec::new()));
        assert_eq!(to.window(window.id).state, CpairState::Open);
    }
    for (computer, window) in [(&a, &window_a), (&b, &window_b)] {
        let later = window.opened_at_ms + fed_core::cpair::WINDOW_LIFETIME_MS;
        let row = computer
            .store
            .cpair_window(window.id, later)
            .unwrap()
            .unwrap();
        assert_eq!(row.state, CpairState::Expired);
        assert_eq!(
            WatchState::from_window(&row),
            WatchState::Expired { by: "here".into() }
        );
        assert_eq!(computer.roster(window.target), None);
    }
}

/// `both_acceptors_end_with_no_pairing`: an acceptor never dials, so two
/// acceptors never pair, and both windows expire.
#[tokio::test]
async fn state_machine_both_acceptors_end_with_no_pairing() {
    let (a, b) = pair().await;
    // A real dial loop would start for a dialer window; let it.
    a.hub.test_hooks.no_dial.store(false, Ordering::SeqCst);
    b.hub.test_hooks.no_dial.store(false, Ordering::SeqCst);
    // A's lower key makes its window a dialer; force the stored role to
    // acceptor, as a registry that showed it a lower peer key would have.
    // Open B (an acceptor) first, then A's window straight in the store,
    // override its role, and register it with the hub.
    let window_b = b.open(a.key());
    let row = a
        .store
        .cpair_open(a.key(), b.key(), now_ms())
        .unwrap()
        .unwrap();
    rusqlite::Connection::open(&a.store_path)
        .unwrap()
        .execute(
            "UPDATE cpair_windows SET role = 'acceptor' WHERE id = ?1",
            [row.id],
        )
        .unwrap();
    let window_a = a.window(row.id);
    a.hub.register(window_a.clone());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(a.hub.test_hooks.dial_passes.load(Ordering::SeqCst), 0);
    assert_eq!(b.hub.test_hooks.dial_passes.load(Ordering::SeqCst), 0);
    for (computer, window) in [(&a, &window_a), (&b, &window_b)] {
        let later = window.opened_at_ms + fed_core::cpair::WINDOW_LIFETIME_MS;
        let row = computer
            .store
            .cpair_window(window.id, later)
            .unwrap()
            .unwrap();
        assert_eq!(row.state, CpairState::Expired);
        assert_eq!(computer.roster(window.target), None);
    }
}

/// The computer that waits to be called learns only from the window's timer that the time is
/// over. If the store couldn't be written at that moment, its screen must not wait for good. It
/// can stay so for hours, and then it must not fill the log.
#[tokio::test]
async fn a_failed_write_at_the_end_of_a_window_is_tried_again_quietly() {
    const FAILURES: usize = 3;
    let (a, b) = pair().await;
    let window = b.open(a.key());
    let failures = &b.hub.test_hooks.fail_window_expiry;
    failures.store(FAILURES, Ordering::SeqCst);
    let cancel = tokio_util::sync::CancellationToken::new();
    let log = crate::rdv_control::test_log::CapturedLog::up_to(tracing::Level::WARN);
    let guard = log.start();
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    assert!(b.hub.end_when_over(window.id, &cancel).await);
    let waited = started.elapsed();
    tokio::time::resume();
    drop(guard);
    assert_eq!(failures.load(Ordering::SeqCst), 0);
    assert_eq!(b.window(window.id).state, CpairState::Expired);
    assert!(waited >= Duration::from_secs(30) * 3, "{waited:?}");
    let lines = log.text();
    assert_eq!(lines.matches("whose time is over").count(), 1, "{lines}");
}

/// One failed read of the window says nothing about it. Only the dialer dials,
/// so if it gave up, both computers would wait until the window ends.
#[tokio::test]
async fn a_failed_read_of_the_window_does_not_stop_the_dialer() {
    let (a, b) = pair().await;
    a.hub.test_hooks.no_dial.store(false, Ordering::SeqCst);
    *a.hub.test_hooks.direct_candidates.lock().unwrap() = Some(Vec::new());
    a.hub
        .test_hooks
        .fail_window_read
        .store(true, Ordering::SeqCst);
    let window = a.open(b.key());
    tokio::time::timeout(Duration::from_secs(30), async {
        while a.hub.test_hooks.dial_passes.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the dialer must go on after the failed read");
    assert!(!a.hub.test_hooks.fail_window_read.load(Ordering::SeqCst));
    assert_eq!(a.window(window.id).state, CpairState::Open);
}

/// Every case in state-machine.json has a test here, by name.
#[test]
fn every_state_machine_case_is_replayed() {
    let cases: serde_json::Value = serde_json::from_str(include_str!(
        "../../../test-vectors/computer-pairing-v1/state-machine.json"
    ))
    .unwrap();
    let source = include_str!("cpair_runtime_tests.rs");
    for case in cases["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        assert!(
            source.contains(&format!("fn state_machine_{name}()")),
            "no test replays {name}"
        );
    }
}

// ---- end to end and the remaining safety properties ----

fn direct() -> subc_protocol::Principal {
    subc_protocol::Principal::Direct
}

async fn confirm(computer: &Computer, id: i64, matched: bool) -> subc_client_rs::HandlerOutcome {
    crate::computer_pairing::confirm(
        Some(&computer.hub),
        Some(&direct()),
        &serde_json::json!({"method": "callosum.pairing_computer_confirm",
            "params": {"window_id": id, "match": matched}}),
        None,
        |_| async { Ok(()) },
        std::future::pending(),
    )
    .await
}

async fn first_ordinary_dial(computer: &Computer, remote: &DeviceKeypair) {
    use fed_core::session::{exchange_hello, HelloParams};
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut stream = TcpStream::connect(computer.addr).await.unwrap();
        let mut noise =
            fed_core::transport::initiate(&mut stream, Arc::new(remote.clone()), computer.key())
                .await
                .expect("first ordinary Noise dial immediately after the computer grant");
        exchange_hello(
            &mut stream,
            &mut noise,
            &HelloParams {
                max_subscriptions: 8,
                max_body_bytes: 64 * 1024,
                max_in_flight: 8,
                keepalive_interval_ms: 60_000,
                incarnation: "a1a1a1a1-a1a1-41a1-81a1-a1a1a1a1a1a1".into(),
                ledger_epoch: "e1e1e1e1-e1e1-41e1-81e1-e1e1e1e1e1e1".into(),
                device_name: "Ordinary peer".into(),
                features: Vec::new(),
                connection_attempt_id: None,
                quantum_safe_link: true,
                app_version: None,
            },
        )
        .await
        .expect("first ordinary hello immediately after the computer grant");
    })
    .await
    .expect("first ordinary dial did not finish");
}

async fn confirm_scripted(computer: &Computer, id: i64, peer: &mut ScriptedDialer) {
    computer
        .wait_status(id, |state| matches!(state, WatchState::Code { .. }))
        .await;
    peer.send(CpairFrame::Confirm { matched: true }).await;
    assert!(matches!(
        confirm(computer, id, true).await,
        subc_client_rs::HandlerOutcome::Response(_)
    ));
    assert_eq!(
        peer.recv().await,
        Some(CpairFrame::Confirm { matched: true })
    );
}

async fn scripted_dialer_with_code(
    computer: &Computer,
    key: &DeviceKeypair,
) -> (i64, ScriptedDialer) {
    let window = computer.open(key.public());
    let mut peer = ScriptedDialer::connect(key, computer.addr, computer.key())
        .await
        .unwrap();
    let (nonce, machine_id) = ([0x05; 32], [0xaa; 16]);
    peer.send(CpairFrame::Commit {
        commit: commitment(&peer.noise.handshake_hash(), &nonce, &machine_id),
    })
    .await;
    assert!(matches!(peer.recv().await, Some(CpairFrame::Nonce { .. })));
    peer.send(CpairFrame::Reveal { nonce, machine_id }).await;
    (window.id, peer)
}

#[tokio::test]
async fn acceptor_admits_first_ordinary_dial_after_cpair_grant() {
    let (a, b) = pair().await;
    let (id, mut peer) = scripted_dialer_with_code(&b, &a.keypair).await;
    confirm_scripted(&b, id, &mut peer).await;
    assert_eq!(peer.recv().await, Some(CpairFrame::Granted));
    first_ordinary_dial(&b, &a.keypair).await;
    peer.send(CpairFrame::Granted).await;
}

#[tokio::test]
async fn dialer_admits_first_ordinary_dial_after_cpair_grant() {
    let (a_keys, b_keys) = ordered_keys();
    let b_key = b_keys.public();
    let a = Computer::new(a_keys, &[(b_key, "Computer B")], 0xaa).await;
    let acceptor = ScriptedAcceptor::new(b_keys).await;
    let window = a.open(b_key);
    let dial = a.spawn_dial(&window, acceptor.addr());
    let mut peer = tokio::time::timeout(Duration::from_secs(30), acceptor.accept())
        .await
        .unwrap();
    assert!(matches!(peer.recv().await, Some(CpairFrame::Commit { .. })));
    peer.send(CpairFrame::Nonce {
        nonce: [0x33; 32],
        machine_id: [0xbb; 16],
    })
    .await;
    assert!(matches!(peer.recv().await, Some(CpairFrame::Reveal { .. })));
    confirm_scripted(&a, window.id, &mut peer).await;
    assert_eq!(peer.recv().await, Some(CpairFrame::Granted));
    first_ordinary_dial(&a, &acceptor.keypair).await;
    peer.send(CpairFrame::Granted).await;
    dial.await.unwrap();
}

async fn recv_terminal(peer: &mut ScriptedDialer) -> CpairFrame {
    tokio::time::timeout(
        Duration::from_secs(30),
        peer.frames.next(&mut peer.noise, &mut peer.stream),
    )
    .await
    .expect("a terminal frame after waiting for publication")
    .unwrap_or_else(|_| panic!("pairing transport closed before a terminal frame"))
}

#[test]
fn cpair_grant_publication_timeout_sends_granted_and_warns_once() {
    let logs = crate::rdv_control::test_log::CapturedLog::up_to(tracing::Level::WARN);
    logs.during(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (a, b) = ordered_keys();
                let key = a.public();
                let computer =
                    Computer::with_policy_watch(b, &[(key, "Computer A")], 0xbb, None, false).await;
                let (id, mut peer) = scripted_dialer_with_code(&computer, &a).await;
                let started = tokio::time::Instant::now();
                confirm_scripted(&computer, id, &mut peer).await;
                assert_eq!(recv_terminal(&mut peer).await, CpairFrame::Granted);
                assert!(
                    started.elapsed() >= Duration::from_secs(10),
                    "grant escaped the publication wait"
                );
                assert_eq!(
                    computer.runtime.peer_count(),
                    0,
                    "the stored device policy was not applied"
                );
                assert_eq!(computer.roster(key).unwrap().0, "local_verified");
                let text = logs.text();
                let warning: Vec<_> = text
                    .lines()
                    .filter(|line| line.contains("ordinary admission publication timed out"))
                    .collect();
                assert_eq!(warning.len(), 1, "{text}");
                assert!(
                    warning[0].contains("WARN") && warning[0].contains(&key.fingerprint()),
                    "{text}"
                );
            });
    });
}

/// The peer is told a withdrawn grant failed, and this computer's watchers
/// see the same failure, now and after a restart, not `paired`.
#[tokio::test]
async fn cpair_withdrawn_grant_is_reported_failed_to_local_watchers() {
    let (a, b) = ordered_keys();
    let key = a.public();
    let computer = Computer::with_policy_watch(b, &[(key, "Computer A")], 0xbb, None, false).await;
    let (id, mut peer) = scripted_dialer_with_code(&computer, &a).await;
    let mut watch = computer.hub.watch(id).unwrap().unwrap();
    confirm_scripted(&computer, id, &mut peer).await;
    computer
        .wait_window(id, |row| row.state == CpairState::Granted)
        .await;
    computer.store.roster_delete(key).unwrap();
    assert_eq!(
        recv_terminal(&mut peer).await,
        CpairFrame::Bye(ByeCode::Failed)
    );
    let withdrawn = failed("grant_withdrawn");
    let status = tokio::time::timeout(
        Duration::from_secs(30),
        watch.wait_for(WatchState::is_terminal),
    )
    .await
    .unwrap()
    .unwrap()
    .clone();
    assert_eq!(status, withdrawn);
    assert!(computer.roster(key).is_none());
    // What a watcher sees once no session is live, as after a restart.
    let row = computer.window(id);
    assert_eq!(row.end_detail.as_deref(), Some("grant_withdrawn"));
    assert_eq!(WatchState::from_window(&row), withdrawn);
}

/// Both computers, through their real listeners and the dial loop, reach
/// the same code; both operators confirm; each rosters the other as a
/// verified computer with the transcript's machine id, and stores the device
/// without assigning a permission group.
#[tokio::test]
async fn two_computers_pair_end_to_end_over_loopback() {
    let (a, b) = pair().await;
    *a.hub.test_hooks.direct_candidates.lock().unwrap() = Some(vec![b.addr.to_string()]);
    a.hub.test_hooks.no_dial.store(false, Ordering::SeqCst);
    let pairing_a = crate::computer_pairing::LocalPairing::from_store(
        a.store_path.clone(),
        Arc::clone(&a.store),
        a.key(),
    );
    let pairing_b = crate::computer_pairing::LocalPairing::from_store(
        b.store_path.clone(),
        Arc::clone(&b.store),
        b.key(),
    );
    let id_b = open_via_op(&pairing_b, &b.hub, a.key()).await;
    let stranger = DeviceKeypair::generate().unwrap();
    for (from, expected) in [(&stranger, false), (&*a.keypair, true)] {
        let mut stream = TcpStream::connect(b.addr).await.unwrap();
        send_record(
            &mut stream,
            &recorded_ik_message_1(from, b.key(), true).await,
        )
        .await;
        assert_eq!(
            read_to_close(&mut stream, Duration::from_secs(30)).await,
            Some(vec![])
        );
        assert_eq!(
            b.status(id_b),
            WatchState::WaitingForDevice {
                peer_still_paired: expected
            }
        );
    }
    let id_a = open_via_op(&pairing_a, &a.hub, b.key()).await;

    let is_code = |state: &WatchState| matches!(state, WatchState::Code { .. });
    let code_a = a.wait_status(id_a, is_code).await;
    let code_b = b.wait_status(id_b, is_code).await;
    assert!(serde_json::to_value(&code_b)
        .unwrap()
        .get("peer_still_paired")
        .is_none());
    let (
        WatchState::Code {
            code: ca,
            confirm_by_ms: by_a,
            ..
        },
        WatchState::Code {
            code: cb,
            confirm_by_ms: by_b,
            ..
        },
    ) = (code_a, code_b)
    else {
        unreachable!()
    };
    assert_eq!(ca, cb, "both screens show the same code");

    // The first yes starts the clock anew on both screens. Without a pause both times
    // could be the same millisecond.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(matches!(
        confirm(&b, id_b, true).await,
        subc_client_rs::HandlerOutcome::Response(_)
    ));
    a.wait_status(id_a, |state| {
        matches!(state, WatchState::PeerConfirmed { code, confirm_by_ms, .. }
            if *code == ca && *confirm_by_ms > by_a)
    })
    .await;
    b.wait_status(id_b, |state| {
        matches!(state, WatchState::Code { code, confirm_by_ms, .. }
            if *code == cb && *confirm_by_ms > by_b)
    })
    .await;
    assert!(matches!(
        confirm(&a, id_a, true).await,
        subc_client_rs::HandlerOutcome::Response(_)
    ));
    for (computer, id, name) in [(&a, id_a, "Computer B"), (&b, id_b, "Computer A")] {
        assert_eq!(
            computer.wait_status(id, WatchState::is_terminal).await,
            WatchState::Paired {
                name: name.into(),
                confirmed_with: "prompt".into(),
                took_place_of: None,
            }
        );
    }
    assert_eq!(
        a.roster(b.key()),
        Some((
            "local_verified".into(),
            Some("computer".into()),
            Some(b.mid.as_str().into())
        ))
    );
    assert_eq!(
        b.roster(a.key()),
        Some((
            "local_verified".into(),
            Some("computer".into()),
            Some(a.mid.as_str().into())
        ))
    );
    for (computer, peer, name) in [(&a, b.key(), "Computer B"), (&b, a.key(), "Computer A")] {
        let peers = computer.paired_devices();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].public_key, peer);
        assert_eq!(peers[0].name, name);
        assert!(peers[0].permission_group.is_none(), "no permission group");
    }
    assert_eq!(a.window(id_a).end_detail.as_deref(), Some("prompt"));
}

async fn open_via_op(
    pairing: &Arc<crate::computer_pairing::LocalPairing>,
    hub: &Arc<CpairHub>,
    key: PublicKey,
) -> i64 {
    let outcome = crate::computer_pairing::open(
        Some(pairing),
        Some(hub),
        Some(&direct()),
        &serde_json::json!({"method": "callosum.pairing_computer_open",
            "params": {"fingerprint": key.fingerprint()}}),
    )
    .await;
    let subc_client_rs::HandlerOutcome::Response(bytes) = outcome else {
        panic!("open refused: {outcome:?}");
    };
    serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["window_id"]
        .as_i64()
        .unwrap()
}

impl Computer {
    fn pairing(&self) -> Arc<crate::computer_pairing::LocalPairing> {
        crate::computer_pairing::LocalPairing::from_store(
            self.store_path.clone(),
            Arc::clone(&self.store),
            self.key(),
        )
    }

    /// How `peer` is offered, in the list and when it is looked up alone.
    fn offered(&self, peer: PublicKey) -> String {
        let listed = crate::store::rdv_cli_pairing_candidates(&self.store_path, self.key())
            .unwrap()
            .devices
            .into_iter()
            .find(|device| device.public_key == peer)
            .unwrap();
        let single = crate::store::rdv_cli_pairing_candidate(
            &self.store_path,
            self.key(),
            &peer.fingerprint(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(listed, single);
        listed.state.as_str().to_owned()
    }

    fn ceremony(&self, peer: PublicKey) -> i64 {
        self.store.roster_ceremony_counter(peer).unwrap().unwrap()
    }

    fn sign_in_token(&self, token_id: &str) -> String {
        let claims = serde_json::json!({
            "account_id": "account-a", "x25519_pubkey_hex": self.key().to_hex(),
            "token_id": token_id, "token_version": "1", "expires_at_ms": "4102444800000",
        });
        format!("{}.test", URL_SAFE_NO_PAD.encode(claims.to_string()))
    }

    /// Sign in again to the same account, as after `ending` ended the first sign-in.
    fn sign_in_again(
        &self,
        ending: impl FnOnce(&crate::secret_source::SecretSource),
        token_id: &str,
    ) {
        let secrets = crate::secret_source::SecretSource::from_keypair(
            Arc::clone(&self.keypair),
            Arc::clone(&self.store),
        );
        secrets
            .initialize_credential(&self.dir.join("credential.json"))
            .unwrap();
        let pin = secrets
            .authentication_credential()
            .unwrap()
            .account_signing_key;
        ending(&secrets);
        secrets
            .publish_sign_in(self.sign_in_token(token_id), pin)
            .unwrap();
    }

    fn rejoin_after_removal(&self) {
        self.sign_in_again(
            |secrets| assert!(secrets.sign_out_removed_computer(&secrets.token().unwrap(), None)),
            "after-removal",
        );
    }

    /// What this computer receives when `peer` is removed and joins again: the
    /// tombstone, then a snapshot whose row says so.
    async fn observe_rejoin_of(&self, peer: PublicKey, name: &str, platform: &str) {
        use fed_core::rdv::{DecimalString, LocalTombstoneRecord, RegistryRow};
        assert!(
            self.runtime
                .apply_tombstone(&LocalTombstoneRecord {
                    x25519_pubkey_hex: peer.to_hex(),
                    enrollment_id: "enrollment-old".into(),
                    generation: DecimalString::from(1),
                    supersession_generation: Some(DecimalString::from(3)),
                    issued_at_ms: DecimalString::from(1),
                })
                .await
        );
        assert!(self.store.rdv_is_tombstoned(peer).unwrap());
        let row = |key: PublicKey, name: &str, platform: &str, rejoined: bool| RegistryRow {
            x25519_pubkey_hex: key.to_hex(),
            ed25519_pubkey_hex: "22".repeat(32),
            name: name.into(),
            platform: platform.into(),
            capabilities: if platform == "linux" {
                vec![fed_core::rdv::FED_SERVE_CAPABILITY.into()]
            } else {
                Vec::new()
            },
            candidates: Vec::new(),
            last_seen_ms: DecimalString::from(4_102_444_700_000),
            online: true,
            reenrolled_after_tombstone: rejoined,
            enrollment_id: if rejoined {
                "enrollment-new"
            } else {
                "enrollment-own"
            }
            .into(),
            supersession_generation: Some(DecimalString::from(if rejoined { 5 } else { 1 })),
        };
        let binding = self.store.qr_account_binding().unwrap();
        assert!(
            self.runtime
                .apply_registry_snapshot_retaining(
                    &[
                        row(self.key(), "This computer", "linux", false),
                        row(peer, name, platform, true)
                    ],
                    2,
                    binding,
                    &Default::default(),
                )
                .await
        );
    }
}

impl Computer {
    /// A signed snapshot that lists this computer and `devices`, none of which
    /// was ever removed.
    async fn observe_account(&self, devices: &[(PublicKey, &str, &str)]) {
        self.observe_account_at(1, devices).await;
    }

    /// The same, after the service raised every device's supersession
    /// generation to `generation`, as it does when a device changes its addresses.
    async fn observe_account_at(&self, generation: u64, devices: &[(PublicKey, &str, &str)]) {
        use fed_core::rdv::{DecimalString, RegistryRow};
        let row = |key: PublicKey, name: &str, platform: &str| RegistryRow {
            x25519_pubkey_hex: key.to_hex(),
            ed25519_pubkey_hex: "22".repeat(32),
            name: name.into(),
            platform: platform.into(),
            capabilities: if platform == "linux" {
                vec![fed_core::rdv::FED_SERVE_CAPABILITY.into()]
            } else {
                Vec::new()
            },
            candidates: Vec::new(),
            last_seen_ms: DecimalString::from(4_102_444_700_000),
            online: true,
            reenrolled_after_tombstone: false,
            enrollment_id: format!("enrollment-{}", &key.to_hex()[..8]),
            supersession_generation: Some(DecimalString::from(generation)),
        };
        let mut rows = vec![row(self.key(), "This computer", "linux")];
        rows.extend(
            devices
                .iter()
                .map(|(key, name, platform)| row(*key, name, platform)),
        );
        let binding = self.store.qr_account_binding().unwrap();
        assert!(
            self.runtime
                .apply_registry_snapshot_retaining(&rows, 2, binding, &Default::default())
                .await
        );
    }
}

/// Both operators confirm. Returns the windows of `a` and `b`.
async fn confirm_on_both(a: &Computer, b: &Computer) -> (i64, i64) {
    *a.hub.test_hooks.direct_candidates.lock().unwrap() = Some(vec![b.addr.to_string()]);
    a.hub.test_hooks.no_dial.store(false, Ordering::SeqCst);
    // The operations a person uses, so every check in front of the store runs too.
    let id_b = open_via_op(&b.pairing(), &b.hub, a.key()).await;
    let id_a = open_via_op(&a.pairing(), &a.hub, b.key()).await;
    let is_code = |state: &WatchState| matches!(state, WatchState::Code { .. });
    a.wait_status(id_a, is_code).await;
    b.wait_status(id_b, is_code).await;
    for (computer, id) in [(b, id_b), (a, id_a)] {
        assert!(matches!(
            confirm(computer, id, true).await,
            subc_client_rs::HandlerOutcome::Response(_)
        ));
    }
    (id_a, id_b)
}

/// Both operators confirm; returns once both computers report the pairing.
async fn pair_computers(a: &Computer, b: &Computer) {
    let (id_a, id_b) = confirm_on_both(a, b).await;
    for (computer, id) in [(a, id_a), (b, id_b)] {
        let state = computer.wait_status(id, WatchState::is_terminal).await;
        assert!(matches!(state, WatchState::Paired { .. }), "{state:?}");
    }
}

/// One of two paired computers is removed and joins the account again. Its own
/// row still says verified, and the other one still has its paired device, so
/// both halves have to let a new ceremony through. Either computer can be the
/// one that dials.
#[tokio::test]
async fn paired_computers_pair_again_after_one_of_them_rejoined_the_account() {
    for dialer_rejoins in [true, false] {
        let (a, b) = pair().await;
        pair_computers(&a, &b).await;
        assert_eq!(
            (a.offered(b.key()), b.offered(a.key())),
            ("paired".into(), "paired".into())
        );
        let (rejoined, other) = if dialer_rejoins { (&a, &b) } else { (&b, &a) };
        let before = [
            rejoined.ceremony(other.key()),
            other.ceremony(rejoined.key()),
        ];
        // A switch and an access choice of the old pairing.
        for (computer, peer) in [(rejoined, other.key()), (other, rejoined.key())] {
            let conn = rusqlite::Connection::open(&computer.store_path).unwrap();
            for insert in [
                "INSERT INTO peer_sharing (peer_pubkey_hex, module, share, approved_operations, approved_digest) VALUES (?1, 'notes', 'list', '[]', 'digest')",
                "INSERT INTO device_access_choices (peer_pubkey_hex, pairing_id, position, choice) VALUES (?1, 'old-pairing', 1, '{}')",
            ] {
                conn.execute(insert, [peer.to_hex()]).unwrap();
            }
        }

        rejoined.rejoin_after_removal();
        other
            .observe_rejoin_of(rejoined.key(), "Rejoined computer", "linux")
            .await;
        assert_eq!(
            rejoined.roster(other.key()).unwrap().0,
            "local_verified",
            "only what is offered changes, not the row"
        );
        assert_eq!(rejoined.offered(other.key()), "available");
        assert_eq!(other.offered(rejoined.key()), "available");
        assert_eq!(
            other.paired_devices().len(),
            1,
            "its device row is still there"
        );

        pair_computers(&a, &b).await;
        for ((computer, peer), old) in [(rejoined, other.key()), (other, rejoined.key())]
            .into_iter()
            .zip(before)
        {
            assert!(computer.ceremony(peer) > old, "a new pairing has a new id");
            assert_eq!(computer.offered(peer), "paired");
            assert_eq!(
                computer.roster(peer).unwrap().1.as_deref(),
                Some("computer")
            );
            assert_eq!(computer.paired_devices().len(), 1);
            let left: i64 = rusqlite::Connection::open(&computer.store_path)
                .unwrap()
                .query_row(
                    "SELECT (SELECT COUNT(*) FROM peer_sharing WHERE peer_pubkey_hex = ?1 AND module = 'notes')
                          + (SELECT COUNT(*) FROM device_access_choices WHERE peer_pubkey_hex = ?1)",
                    [peer.to_hex()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                left, 0,
                "sharing and access start over, as at any new pairing"
            );
        }
    }
}

/// After an older store was put back, one computer holds the other back, and that one knows
/// nothing of it. The person unpairs the restored computer there. On the restored one nothing has
/// to be unpaired, although the other computer is still saved there.
#[tokio::test]
async fn a_restored_computer_is_paired_again_after_the_other_one_unpaired_it() {
    let (a, b) = pair().await;
    pair_computers(&a, &b).await;
    let before = a.ceremony(b.key());
    a.store.hold_restored_device_for_test(b.key());
    assert_eq!(a.offered(b.key()), "available");
    assert_eq!(b.offered(a.key()), "paired");
    assert!(b.hub.open(a.key()).is_err());

    crate::store::rdv_cli_unpair_device(&b.store_path, a.key()).unwrap();
    pair_computers(&a, &b).await;
    assert!(a.ceremony(b.key()) > before);
    for (computer, peer) in [(&a, b.key()), (&b, a.key())] {
        assert_eq!(computer.offered(peer), "paired");
        assert_eq!(computer.paired_devices().len(), 1);
    }
    assert!(a.store.trust_restore_unconfirmed_keys().unwrap().is_empty());
}

/// Only a removal ends the pairings here. Another sign-in, also one after the
/// account was deleted, leaves them as they are, and a computer that is still
/// paired can't be paired over.
#[tokio::test]
async fn a_sign_in_without_a_removal_keeps_computers_paired() {
    for deleted in [false, true] {
        let (a, b) = pair().await;
        pair_computers(&a, &b).await;
        a.sign_in_again(
            |secrets| {
                if deleted {
                    assert!(secrets.sign_out_deleted_account("account-a"));
                    // The account can't come back, so only its record is dropped here to
                    // sign in to an account whose list has the same computers.
                    a.store
                        .record_deleted_account("another-account", now_ms())
                        .unwrap();
                }
            },
            "another-sign-in",
        );
        assert_eq!(a.offered(b.key()), "paired");
        assert!(matches!(
            a.hub.open(b.key()),
            Err(CpairOpenError::Refused(
                crate::store::CpairOpenRefusal::NotAvailable
            ))
        ));
    }
}

/// A later sign-in that isn't a rejoin keeps what the rejoin remembered, and a
/// desktop app or a revoked computer is never offered because of it.
#[tokio::test]
async fn a_remembered_pairing_opens_nothing_else() {
    let (a, b) = pair().await;
    pair_computers(&a, &b).await;
    a.rejoin_after_removal();
    a.sign_in_again(|_| {}, "repaired-token");
    assert_eq!(a.offered(b.key()), "available");
    let set = |sql: &str| {
        rusqlite::Connection::open(&a.store_path)
            .unwrap()
            .execute(sql, [b.key().to_hex()])
            .unwrap();
    };
    set("UPDATE roster SET device_class = 'app' WHERE peer_pubkey_hex = ?1");
    assert_eq!(a.offered(b.key()), "unavailable");
    assert!(a.hub.open(b.key()).is_err());
    // A phone pairs by QR code, so it is no candidate here either.
    set("UPDATE roster SET device_class = 'phone' WHERE peer_pubkey_hex = ?1");
    assert_ne!(a.offered(b.key()), "available");
    assert!(a.hub.open(b.key()).is_err());
    set("UPDATE roster SET device_class = 'computer', provenance = 'local_revoked' WHERE peer_pubkey_hex = ?1");
    assert_eq!(a.offered(b.key()), "unavailable");
    assert!(a.hub.open(b.key()).is_err());
}

async fn computer_with_phone() -> (Computer, PublicKey) {
    // The key that the QR tests' phone dials with.
    let phone = crate::runtime::qr_pairing_tests::Fixture::new().phone;
    let computer = Computer::new(
        DeviceKeypair::generate().unwrap(),
        &[(phone, "Test phone")],
        0xaa,
    )
    .await;
    (computer, phone)
}

/// The whole QR pairing with the phone, through the real listener and the commit
/// behind `callosum.pairing_qr_confirm`. Checks that the phone hears the same
/// answer, and returns whether it was granted.
async fn pair_by_qr(computer: &Computer, class: &str) -> bool {
    let outcome = confirm_by_qr(computer, class, None).await;
    matches!(outcome, QrConfirmation::Granted { .. })
}

/// [`pair_by_qr`], returning what the person at the computer gets.
async fn confirm_by_qr(computer: &Computer, class: &str, group: Option<&str>) -> QrConfirmation {
    use fed_core::pairing::{declined_frame, derive_psk, granted_frame};
    let secret = [9; 32];
    let id = crate::store::qr_cli_open_managed(
        &computer.store_path,
        &derive_psk(computer.key(), &secret),
        class,
        group,
        None,
        now_ms(),
    )
    .unwrap();
    let mut phone = crate::runtime::qr_pairing_tests::Phone::dial_computer(
        computer.key(),
        &secret,
        computer.addr,
    )
    .await;
    let (row, approval) = crate::store::qr_pending_approval(&computer.store_path, id)
        .unwrap()
        .expect("the phone has its words only once the window is pending");
    let outcome =
        crate::pairing_qr::confirm_managed(&computer.store_path, &row, &phone.words, &approval)
            .unwrap();
    let answer = match &outcome {
        QrConfirmation::Granted { .. } => granted_frame(),
        QrConfirmation::Refused(_) => declined_frame(),
        QrConfirmation::AskAgain => panic!("nothing changed since the approval was read"),
    };
    phone.result(&answer).await;
    outcome
}

/// Settings of a pairing that a new one must not have.
fn personalize(computer: &Computer, phone: PublicKey) {
    let conn = rusqlite::Connection::open(&computer.store_path).unwrap();
    for change in [
        "UPDATE paired_devices SET name = 'Renamed', address = '192.0.2.7:7000', bind_session = 'old-session' WHERE public_key_hex = ?1",
        "INSERT INTO peer_sharing (peer_pubkey_hex, module, share, approved_operations, approved_digest) VALUES (?1, 'notes', 'list', '[]', 'digest')",
        "INSERT INTO device_access_choices (peer_pubkey_hex, pairing_id, position, choice) VALUES (?1, 'old-pairing', 1, '{}')",
    ] {
        assert_eq!(conn.execute(change, [phone.to_hex()]).unwrap(), 1);
    }
}

/// A phone, a simulator or a desktop app is removed and joins again, or this
/// computer does. In both cases the old device row is still here, and pairing by
/// QR code replaces it with what a first pairing would have saved.
#[tokio::test]
async fn a_device_pairs_by_qr_again_after_a_rejoin() {
    for (class, platform) in [("phone", "ios"), ("sim", "ios"), ("app", "macos")] {
        for device_rejoins in [true, false] {
            let case = format!("{class}, device rejoins: {device_rejoins}");
            let (computer, phone) = computer_with_phone().await;
            assert!(pair_by_qr(&computer, class).await, "{case}");
            let old = computer.ceremony(phone);
            personalize(&computer, phone);
            let name = if device_rejoins {
                computer
                    .observe_rejoin_of(phone, "Rejoined phone", platform)
                    .await;
                assert_eq!(computer.roster(phone).unwrap().0, "local_pending", "{case}");
                "Rejoined phone"
            } else {
                computer.rejoin_after_removal();
                assert_eq!(
                    computer.roster(phone).unwrap().0,
                    "local_verified",
                    "{case}"
                );
                "Test phone"
            };
            assert_eq!(computer.paired_devices()[0].name, "Renamed", "{case}");

            assert!(pair_by_qr(&computer, class).await, "{case}");
            assert!(computer.ceremony(phone) > old, "{case}");
            let (provenance, stored_class, _) = computer.roster(phone).unwrap();
            assert_eq!(
                (provenance.as_str(), stored_class.as_deref()),
                ("local_verified", Some(class)),
                "{case}"
            );
            assert_eq!(
                computer.paired_devices(),
                [crate::store::PairedDevice {
                    public_key: phone,
                    name: name.into(),
                    address: None,
                    bind_session: format!("fed-peer-{name}"),
                    permission_group: None,
                }],
                "{case}"
            );
            let left: i64 = rusqlite::Connection::open(&computer.store_path)
                .unwrap()
                .query_row(
                    "SELECT (SELECT COUNT(*) FROM peer_sharing WHERE peer_pubkey_hex = ?1 AND module = 'notes')
                          + (SELECT COUNT(*) FROM device_access_choices WHERE peer_pubkey_hex = ?1)",
                    [phone.to_hex()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(left, 0, "{case}");
        }
    }
}

/// Every row that this computer keeps about `phone`, as table and count, with
/// the saved device and what the roster says of it.
fn everything_about(computer: &Computer, phone: PublicKey) -> (Vec<(String, i64)>, Vec<String>) {
    let conn = rusqlite::Connection::open(&computer.store_path).unwrap();
    let columns: Vec<(String, String)> = conn
        .prepare(
            "SELECT t.name, c.name FROM sqlite_master t, pragma_table_info(t.name) c
             WHERE t.type = 'table' AND t.name NOT IN
                   -- The windows themselves, and exposure that the runtime writes
                   -- at a moment of its own.
                   ('qr_pairing_windows', 'fed_exposure')
             ORDER BY t.name, c.name",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let mut counts = Vec::new();
    for (table, column) in columns {
        let count: i64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM \"{table}\" WHERE \"{column}\" = ?1"),
                [phone.to_hex()],
                |row| row.get(0),
            )
            .unwrap();
        if count > 0 {
            counts.push((format!("{table}.{column}"), count));
        }
    }
    let saved = conn
        .prepare(
            "SELECT json_array(d.name, d.address, d.bind_session, d.permission_group,
                    r.provenance, r.device_class, r.reenrollment_enrollment_id, r.resync_required,
                    r.build_class, hex(r.attest_public_key))
             FROM paired_devices d JOIN roster r ON r.peer_pubkey_hex = d.public_key_hex
             WHERE d.public_key_hex = ?1",
        )
        .unwrap()
        .query_map([phone.to_hex()], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    (counts, saved)
}

/// A device that is paired already is paired again, because the person at the
/// computer typed its words. Nothing of the old pairing is left: it ends as if
/// the person had unpaired the device first.
#[tokio::test]
async fn a_paired_device_pairs_by_qr_again_and_starts_afresh() {
    for (class, platform) in [("phone", "ios"), ("sim", "ios"), ("app", "macos")] {
        let mut ends = Vec::new();
        for unpair_first in [false, true] {
            let (computer, phone) = computer_with_phone().await;
            computer
                .observe_account(&[(phone, "Test phone", platform)])
                .await;
            for group in ["old", "new"] {
                computer
                    .store
                    .edit_device_configuration(|state| {
                        state.groups.entry(group.into()).or_default();
                        Ok(())
                    })
                    .unwrap();
            }
            // Another kind, which the new pairing replaces, too.
            let old_class = if class == "app" { "phone" } else { "app" };
            assert_eq!(
                confirm_by_qr(&computer, old_class, Some("old")).await,
                QrConfirmation::Granted {
                    replaced: false,
                    journal_error: None
                }
            );
            personalize(&computer, phone);
            rusqlite::Connection::open(&computer.store_path)
                .unwrap()
                .execute(
                    "INSERT INTO consent_keys (peer_pubkey_hex, pairing_id, public_key, registered_ms)
                     VALUES (?1, 'old-pairing', zeroblob(65), 1)",
                    [phone.to_hex()],
                )
                .unwrap();
            let old = computer.ceremony(phone);
            if unpair_first {
                crate::cli::unpair::unpair(&computer.store_path, &phone.fingerprint()).unwrap();
            }
            assert_eq!(
                confirm_by_qr(&computer, class, Some("new")).await,
                QrConfirmation::Granted {
                    replaced: !unpair_first,
                    journal_error: None
                },
                "{class}"
            );
            assert!(computer.ceremony(phone) > old, "{class}: a new pairing id");
            assert_eq!(
                computer.paired_devices(),
                [crate::store::PairedDevice {
                    public_key: phone,
                    name: "Test phone".into(),
                    address: None,
                    bind_session: "fed-peer-Test phone".into(),
                    permission_group: Some("new".into()),
                }],
                "{class}"
            );
            ends.push(everything_about(&computer, phone));
        }
        assert_eq!(ends[0], ends[1], "{class}: as after an unpair");
    }
}

/// The account's list can come only after a device was paired, or name a newer
/// enrollment of it. That doesn't stand in the way of pairing it again.
#[tokio::test]
async fn a_device_pairs_by_qr_again_after_its_enrollment_became_known() {
    let (computer, phone) = computer_with_phone().await;
    assert!(pair_by_qr(&computer, "phone").await);
    computer
        .observe_account(&[(phone, "Test phone", "ios")])
        .await;
    assert!(pair_by_qr(&computer, "phone").await);
    let enrollment = computer
        .store
        .roster_entry(phone)
        .unwrap()
        .unwrap()
        .reenrollment_enrollment_id;
    assert_eq!(
        enrollment,
        Some(format!("enrollment-{}", &phone.to_hex()[..8])),
        "the new pairing belongs to the enrollment of now"
    );
}

/// A code replaces only a pairing of its own kind. A device that is paired as a
/// computer, through an organization, or in a way that isn't known any more is
/// declined, and the reason says so instead of blaming the words.
#[tokio::test]
async fn qr_pairing_declines_a_device_that_is_paired_in_another_way() {
    let (computer, phone) = computer_with_phone().await;
    assert!(pair_by_qr(&computer, "phone").await);
    let paired = (computer.ceremony(phone), computer.paired_devices());
    computer.rejoin_after_removal();
    for change in [
        "UPDATE roster SET device_class = 'computer' WHERE peer_pubkey_hex = ?1",
        "UPDATE roster SET device_class = NULL WHERE peer_pubkey_hex = ?1",
        "UPDATE roster SET device_class = 'phone', provenance = 'org_member', org = 'org', account = 'account', membership_epoch = 1, grant_ref = 'grant' WHERE peer_pubkey_hex = ?1",
    ] {
        rusqlite::Connection::open(&computer.store_path)
            .unwrap()
            .execute(change, [phone.to_hex()])
            .unwrap();
        assert_eq!(
            confirm_by_qr(&computer, "phone", None).await,
            QrConfirmation::Refused(QrRefusal::PairedOtherwise),
            "{change}"
        );
    }
    assert_eq!(
        (computer.ceremony(phone), computer.paired_devices()),
        paired,
        "a declined pairing changes nothing"
    );
}

async fn to_code(a: &Computer, b: &Computer) -> (i64, i64) {
    *a.hub.test_hooks.direct_candidates.lock().unwrap() = Some(vec![b.addr.to_string()]);
    a.hub.test_hooks.no_dial.store(false, Ordering::SeqCst);
    let id_b = b.open(a.key()).id;
    let id_a = a.open(b.key()).id;
    let is_code = |state: &WatchState| matches!(state, WatchState::Code { .. });
    a.wait_status(id_a, is_code).await;
    b.wait_status(id_b, is_code).await;
    (id_a, id_b)
}

#[tokio::test]
async fn peer_granted_receipt_is_durable_for_both_roles() {
    let (a, b) = pair().await;
    let (id_a, id_b) = to_code(&a, &b).await;
    confirm(&b, id_b, true).await;
    confirm(&a, id_a, true).await;
    let recorded =
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let mut confirmed = true;
                for (computer, peer) in [(&a, b.key()), (&b, a.key())] {
                    // A separate connection observes committed disk state, not a
                    // watch's terminal state or an in-memory session flag.
                    let conn = rusqlite::Connection::open(&computer.store_path).unwrap();
                    let result: Option<bool> = conn.query_row(
                    "SELECT peer_granted FROM cpair_peer_evidence WHERE peer_pubkey_hex = ?1",
                    [peer.to_hex()], |row| row.get(0),
                ).optional().unwrap();
                    confirmed &= result == Some(true);
                }
                if confirmed {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    assert!(
        recorded.is_ok(),
        "both roles must durably record the peer pairing_result on receipt"
    );
}

/// An operator who answers "They don't match" ends both sides with nothing
/// granted, whatever the other operator said.
#[tokio::test]
async fn mismatching_codes_grant_nothing_on_either_side() {
    let (a, b) = pair().await;
    let (id_a, id_b) = to_code(&a, &b).await;
    confirm(&b, id_b, true).await;
    confirm(&a, id_a, false).await;
    assert_eq!(
        a.wait_status(id_a, WatchState::is_terminal).await,
        WatchState::Declined { by: "here".into() }
    );
    assert_eq!(
        b.wait_status(id_b, WatchState::is_terminal).await,
        WatchState::Declined { by: "peer".into() }
    );
    assert_eq!(a.roster(b.key()), None);
    assert_eq!(b.roster(a.key()), None);
    assert!(a.paired_devices().is_empty());
    assert!(b.paired_devices().is_empty());
}

/// The peer's own answer can be on its way when this side says no. Closing at once
/// would reset the connection, and the peer would only see that it was lost.
#[tokio::test]
async fn the_connection_stays_until_the_peer_has_read_a_no() {
    let (a, b) = pair().await;
    let window = b.open(a.key());
    let mut dialer = ScriptedDialer::connect(&a.keypair, b.addr, b.key())
        .await
        .unwrap();
    let h = dialer.noise.handshake_hash();
    let (n_i, mid_a) = ([0x05; 32], [0xaa; 16]);
    dialer
        .send(CpairFrame::Commit {
            commit: commitment(&h, &n_i, &mid_a),
        })
        .await;
    assert!(matches!(
        dialer.recv().await,
        Some(CpairFrame::Nonce { .. })
    ));
    dialer
        .send(CpairFrame::Reveal {
            nonce: n_i,
            machine_id: mid_a,
        })
        .await;
    b.wait_status(window.id, |state| matches!(state, WatchState::Code { .. }))
        .await;
    confirm(&b, window.id, false).await;
    assert_eq!(
        b.wait_status(window.id, WatchState::is_terminal).await,
        WatchState::Declined { by: "here".into() }
    );
    dialer.send(CpairFrame::Confirm { matched: true }).await;
    assert!(matches!(
        dialer.recv().await,
        Some(CpairFrame::Confirm { matched: false })
    ));
    assert!(matches!(
        dialer.recv().await,
        Some(CpairFrame::Bye(ByeCode::Declined))
    ));
    let closed = tokio::time::timeout(Duration::from_millis(200), dialer.recv()).await;
    assert!(closed.is_err(), "the peer closes first");
}

/// The grant compares the coordinates pinned at opening: a roster change
/// for the target after message 2 refuses B's grant however both operators
/// answered, and B ends `failed {device_changed}` with nothing granted.
#[tokio::test]
async fn grant_is_refused_when_the_pinned_coordinates_change() {
    let (a, b) = pair().await;
    let (id_a, id_b) = to_code(&a, &b).await;
    rusqlite::Connection::open(&b.store_path)
        .unwrap()
        .execute(
            "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch)
             VALUES (?1, 'local_pending', 1, 0)",
            [a.key().to_hex()],
        )
        .unwrap();
    confirm(&a, id_a, true).await;
    confirm(&b, id_b, true).await;
    assert_eq!(
        b.wait_status(id_b, WatchState::is_terminal).await,
        failed("device_changed")
    );
    assert_eq!(
        b.roster(a.key()).map(|(provenance, ..)| provenance),
        Some("local_pending".into()),
        "B granted nothing"
    );
    assert!(
        b.paired_devices().is_empty(),
        "the pending entry was removed"
    );
}

/// The same refusal at the store, for each pinned coordinate: the
/// supersession lineage and the target's liveness.
#[tokio::test]
async fn store_grant_compares_lineage_and_liveness() {
    for change in ["enrollment", "tombstone"] {
        let (a, b) = pair().await;
        // B was enrolled once already, so the window pins a lineage.
        rusqlite::Connection::open(&a.store_path)
            .unwrap()
            .execute(
                "INSERT INTO rdv_supersession VALUES (?1, '1', 'enrollment-1', '1')",
                [b.key().to_hex()],
            )
            .unwrap();
        let window = a
            .store
            .cpair_open(a.key(), b.key(), now_ms())
            .unwrap()
            .unwrap();
        assert_eq!(window.pinned_enrollment_id.as_deref(), Some("enrollment-1"));
        assert!(a
            .store
            .cpair_take_ownership(window.id, window.generation, "a1", None, now_ms())
            .unwrap());
        assert!(a
            .store
            .cpair_consume(window.id, window.generation, "a1")
            .unwrap());
        let conn = rusqlite::Connection::open(&a.store_path).unwrap();
        match change {
            "enrollment" => conn
                .execute(
                    "UPDATE rdv_supersession SET superseded_through_generation = '2',
                         reenrollment_enrollment_id = 'enrollment-2'
                     WHERE peer_pubkey_hex = ?1",
                    [b.key().to_hex()],
                )
                .unwrap(),
            _ => conn
                .execute(
                    "DELETE FROM qr_account_devices WHERE peer_pubkey_hex = ?1",
                    [b.key().to_hex()],
                )
                .unwrap(),
        };
        let outcome = a
            .store
            .cpair_grant(
                window.id,
                window.generation,
                "a1",
                b.key(),
                &a.mid,
                &b.mid,
                "prompt",
                false,
                now_ms(),
            )
            .unwrap();
        assert!(matches!(outcome, CpairGrantOutcome::Refused(_)), "{change}");
        let row = a.window(window.id);
        assert_eq!(row.state, CpairState::Failed, "{change}");
        assert_eq!(row.end_detail.as_deref(), Some("device_changed"));
        assert_eq!(a.roster(b.key()), None, "{change}");
    }
}

/// The other computer changes its addresses while somebody confirms the pairing,
/// as in the first seconds after it joined the account. It's still the same
/// enrollment, so the pairing succeeds.
#[tokio::test]
async fn a_computer_that_changes_its_addresses_meanwhile_is_paired() {
    let (a, b) = pair().await;
    let listed = [(b.key(), "Computer B", "linux")];
    a.observe_account(&listed).await;
    let window = a
        .store
        .cpair_open(a.key(), b.key(), now_ms())
        .unwrap()
        .unwrap();
    assert!(a
        .store
        .cpair_take_ownership(window.id, window.generation, "a1", None, now_ms())
        .unwrap());
    assert!(a
        .store
        .cpair_consume(window.id, window.generation, "a1")
        .unwrap());
    a.observe_account_at(3, &listed).await;
    let known = a.store.rdv_supersession_for(b.key()).unwrap().unwrap();
    assert_eq!(known.superseded_through_generation, 3);
    let outcome = a
        .store
        .cpair_grant(
            window.id,
            window.generation,
            "a1",
            b.key(),
            &a.mid,
            &b.mid,
            "prompt",
            false,
            now_ms(),
        )
        .unwrap();
    assert_eq!(outcome, CpairGrantOutcome::Granted);
}

/// A question that this computer isn't set up to ask fails the attempt, and
/// the caller learns why.
#[tokio::test]
async fn a_missing_prompt_setup_fails_the_attempt_and_is_named() {
    let (a, b) = pair().await;
    let (id_a, id_b) = to_code(&a, &b).await;
    let outcome = crate::computer_pairing::confirm(
        Some(&a.hub),
        Some(&direct()),
        &serde_json::json!({"method": "callosum.pairing_computer_confirm",
            "params": {"window_id": id_a, "match": true}}),
        None,
        |_| async { Err(subc_client_rs::OperatorConfirmError::PresenceSetupRequired) },
        std::future::pending(),
    )
    .await;
    crate::trust_confirmation::test_support::assert_setup_required(&outcome, "The pairing failed.");
    assert_eq!(
        a.wait_status(id_a, WatchState::is_terminal).await,
        failed("confirm_failed")
    );
    assert_eq!(
        b.wait_status(id_b, WatchState::is_terminal).await,
        failed("peer_failed")
    );
    assert_eq!(a.roster(b.key()), None);
    assert_eq!(b.roster(a.key()), None);
}

/// Only the daemon's "this platform has no prompt" counts as the typed
/// operator act; every other refusal fails closed.
#[test]
fn only_an_unsupported_platform_counts_as_the_typed_act() {
    use subc_client_rs::OperatorConfirmError as E;
    assert!(presence_unavailable_is_platform_absence(
        &E::PresenceUnsupportedPlatform
    ));
    for refusal in [
        E::Declined,
        E::Backoff {
            retry_after_ms: None,
        },
        E::PresenceAppOnly,
        E::PresenceUnavailable,
        E::SummaryInvalid,
        E::OperationInvalid,
        E::NotPermitted,
        E::Unsupported,
    ] {
        assert!(
            !presence_unavailable_is_platform_absence(&refusal),
            "{refusal:?}"
        );
    }
}

async fn confirm_with(
    computer: &Computer,
    id: i64,
    outcome: Result<(), subc_client_rs::OperatorConfirmError>,
) -> subc_client_rs::HandlerOutcome {
    crate::computer_pairing::confirm(
        Some(&computer.hub),
        Some(&direct()),
        &serde_json::json!({"method": "callosum.pairing_computer_confirm",
            "params": {"window_id": id, "match": true}}),
        None,
        move |_| async move { outcome },
        std::future::pending(),
    )
    .await
}

/// Where the platform has no prompt, the direct caller's typed "they
/// match" stands, and the grant records that it was typed.
#[tokio::test]
async fn an_unsupported_platform_pairs_with_the_typed_answer() {
    let (a, b) = pair().await;
    let (id_a, id_b) = to_code(&a, &b).await;
    confirm(&b, id_b, true).await;
    assert!(matches!(
        confirm_with(
            &a,
            id_a,
            Err(subc_client_rs::OperatorConfirmError::PresenceUnsupportedPlatform)
        )
        .await,
        subc_client_rs::HandlerOutcome::Response(_)
    ));
    assert_eq!(
        a.wait_status(id_a, WatchState::is_terminal).await,
        WatchState::Paired {
            name: "Computer B".into(),
            confirmed_with: "typed".into(),
            took_place_of: None,
        }
    );
    assert_eq!(
        b.wait_status(id_b, WatchState::is_terminal).await,
        WatchState::Paired {
            name: "Computer A".into(),
            confirmed_with: "prompt".into(),
            took_place_of: None,
        }
    );
    assert_eq!(
        a.roster(b.key()).map(|(provenance, ..)| provenance),
        Some("local_verified".into())
    );
}

/// A declined prompt fails the attempt like any other refusal.
#[tokio::test]
async fn a_declined_prompt_fails_the_attempt() {
    let (a, b) = pair().await;
    let (id_a, id_b) = to_code(&a, &b).await;
    assert!(matches!(
        confirm_with(
            &a,
            id_a,
            Err(subc_client_rs::OperatorConfirmError::Declined)
        )
        .await,
        subc_client_rs::HandlerOutcome::ErrorWithDetail { ref detail, .. }
            if detail["reason"] == "declined"
    ));
    assert_eq!(
        a.wait_status(id_a, WatchState::is_terminal).await,
        failed("confirm_failed")
    );
    assert_eq!(
        b.wait_status(id_b, WatchState::is_terminal).await,
        failed("peer_failed")
    );
    assert_eq!(a.roster(b.key()), None);
}

/// Pair a phone that takes this computer's questions.
fn add_answering_phone(computer: &Computer) {
    use fed_core::app_attest::{AttestedKey, Environment};
    let phone = DeviceKeypair::generate().unwrap().public();
    crate::store::rdv_cli_begin_pairing_ceremony_for_machine(
        &computer.store_path,
        phone,
        i64::MAX as u64,
        None,
    )
    .unwrap();
    assert_eq!(
        crate::store::rdv_cli_confirm_pairing_ceremony_for_device(
            &computer.store_path,
            phone,
            None,
            "phone"
        )
        .unwrap(),
        crate::store::RdvPairingConfirmationOutcome::Granted
    );
    let counter = computer
        .store
        .remote_pair_verified_generation(phone, "phone")
        .unwrap()
        .unwrap();
    let signing = p256::ecdsa::SigningKey::from_slice(&[0x5a; 32]).unwrap();
    let point: [u8; 65] = signing
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .unwrap();
    assert!(computer
        .store
        .roster_set_attestation(
            phone,
            Some(&AttestedKey {
                public_key: point,
                counter: 0,
                environment: Environment::Production,
            }),
        )
        .unwrap());
    computer
        .store
        .consent_key_register(phone, counter, &point, || 1)
        .unwrap()
        .expect("the phone's approval key is saved");
    assert!(computer
        .store
        .presence_set_opt_in(phone, counter, true, None)
        .unwrap());
}

/// At the Locked safety level the daemon refuses without prompting. The attempt
/// fails like any other refusal, but the reply says where it can be confirmed,
/// and what to do if nothing that could confirm it is paired yet.
#[tokio::test]
async fn at_the_locked_level_the_refusal_says_how_to_go_on() {
    for (answering_phone, expected) in [
        (true, "At the safety level Locked, this can be confirmed only in the Alfonso app or on a phone."),
        (false, "At the safety level Locked, this can be confirmed only in the Alfonso app or on a phone, and none is paired with this computer yet. Choose another level first with ck safety, pair, then go back to Locked."),
    ] {
        locked_refusal(answering_phone, expected).await;
    }
}

async fn locked_refusal(answering_phone: bool, expected: &str) {
    let (a, b) = pair().await;
    if answering_phone {
        add_answering_phone(&a);
    }
    let (id_a, id_b) = to_code(&a, &b).await;
    match confirm_with(
        &a,
        id_a,
        Err(subc_client_rs::OperatorConfirmError::PresenceAppOnly),
    )
    .await
    {
        subc_client_rs::HandlerOutcome::Error { code, message } => {
            assert_eq!(code, "fed_operator_app_only");
            assert_eq!(message, expected);
        }
        other => panic!("unexpected confirm outcome: {other:?}"),
    }
    assert_eq!(
        a.wait_status(id_a, WatchState::is_terminal).await,
        failed("confirm_failed")
    );
    assert_eq!(
        b.wait_status(id_b, WatchState::is_terminal).await,
        failed("peer_failed")
    );
    assert_eq!(a.roster(b.key()), None);
}

/// Zero bytes for a key the window doesn't name, with and without a
/// window, and for the named key with no window or under the ordinary
/// prologue.
#[tokio::test]
async fn unnamed_keys_get_zero_bytes_with_and_without_a_window() {
    let (a, b) = pair().await;
    let stranger = DeviceKeypair::generate().unwrap();
    let probe = |message: [u8; MESSAGE_1_LEN]| async move {
        let mut stream = TcpStream::connect(b.addr).await.unwrap();
        send_record(&mut stream, &message).await;
        read_to_close(&mut stream, WAIT).await
    };
    // No window at all.
    assert_eq!(
        probe(recorded_message_1(&stranger, b.key()).await).await,
        Some(Vec::new())
    );
    assert_eq!(
        probe(recorded_message_1(&a.keypair, b.key()).await).await,
        Some(Vec::new()),
        "the account key gets nothing without a window"
    );
    // A window naming A.
    let window_b = b.open(a.key());
    assert_eq!(
        probe(recorded_message_1(&stranger, b.key()).await).await,
        Some(Vec::new())
    );
    assert_eq!(b.window(window_b.id).state, CpairState::Open);
    // B's own key, as the initiator.
    assert_eq!(
        probe(recorded_message_1(&b.keypair, b.key()).await).await,
        Some(Vec::new())
    );
    assert_eq!(b.window(window_b.id).state, CpairState::Open);
}

/// A live device of the same account that the window doesn't name gets
/// zero bytes too, and the window stays open for the computer it names.
#[tokio::test]
async fn another_account_computer_gets_zero_bytes() {
    let (a, b) = ordered_keys();
    let c = DeviceKeypair::generate().unwrap();
    let (key_a, key_c) = (a.public(), c.public());
    let b = Computer::new(b, &[(key_a, "Computer A"), (key_c, "Computer C")], 0xbb).await;
    let window_b = b.open(key_a);
    let mut stream = TcpStream::connect(b.addr).await.unwrap();
    send_record(&mut stream, &recorded_message_1(&c, b.key()).await).await;
    assert_eq!(read_to_close(&mut stream, WAIT).await, Some(Vec::new()));
    let row = b.window(window_b.id);
    assert_eq!(row.state, CpairState::Open);
    assert_eq!(row.target, key_a);
    drop(a);
}

/// Opening a window ends the older one and its live session, and a window
/// for this computer's own key, or for a key that isn't an available
/// computer, is refused.
#[tokio::test]
async fn computer_pairing_refuses_a_pending_app_with_a_computer_platform() {
    let (app, computer) = pair().await;
    let pending = computer
        .store
        .roster_commit(
            app.key(),
            crate::roster::RosterEntry::local(crate::roster::LocalTrust::Pending, 1),
        )
        .unwrap();
    crate::store::roster_cli_set_class(
        &computer.store_path,
        app.key(),
        pending.roster_version,
        None,
        "app",
    )
    .unwrap();
    let candidates =
        crate::store::rdv_cli_pairing_candidates(&computer.store_path, computer.key()).unwrap();
    let candidate = candidates
        .devices
        .iter()
        .find(|candidate| candidate.public_key == app.key())
        .unwrap();
    assert_eq!(
        candidate.state,
        crate::store::PairingCandidateState::Unavailable
    );
    assert_eq!(
        computer.hub.open(app.key()).unwrap_err(),
        CpairOpenError::Refused(CpairOpenRefusal::NotAvailable)
    );
    assert!(computer.store.cpair_active(now_ms()).unwrap().is_none());
}

#[tokio::test]
async fn opening_replaces_the_older_window_and_refuses_bad_targets() {
    let (a, b) = pair().await;
    let first = b.open(a.key());
    let second = b.open(a.key());
    assert_ne!(first.id, second.id);
    assert_eq!(b.window(first.id).state, CpairState::Expired);
    assert_eq!(
        b.status(first.id),
        WatchState::Expired { by: "here".into() }
    );
    assert_eq!(
        b.hub.open(b.key()).unwrap_err(),
        CpairOpenError::Refused(CpairOpenRefusal::OwnKey)
    );
    let stranger = DeviceKeypair::generate().unwrap().public();
    assert_eq!(
        b.hub.open(stranger).unwrap_err(),
        CpairOpenError::Refused(CpairOpenRefusal::NotAvailable)
    );
    assert_eq!(
        b.window(second.id).state,
        CpairState::Open,
        "refusals change nothing"
    );
    assert_eq!(b.hub.cancel(second.id).unwrap(), Some(true));
    assert_eq!(
        b.status(second.id),
        WatchState::Expired { by: "here".into() }
    );
}

/// Strictness on the acceptor before the claim: a frame other than
/// `pair_commit` releases the hold with `fed_pairing_failed`, and the
/// window stays open and unowned.
#[tokio::test]
async fn a_wrong_first_frame_releases_the_hold() {
    let (a, b) = pair().await;
    let window_b = b.open(a.key());
    let mut dialer = ScriptedDialer::connect(&a.keypair, b.addr, b.key())
        .await
        .unwrap();
    dialer.send(CpairFrame::Confirm { matched: true }).await;
    assert_eq!(dialer.recv().await, Some(CpairFrame::Bye(ByeCode::Failed)));
    let row = b
        .wait_window(window_b.id, |row| row.state == CpairState::Open)
        .await;
    assert_eq!(row.owner, None);
}

/// Waits until `count` acceptor attempts have released their hold and
/// finished publishing.
async fn hold_lapses_settled(computer: &Computer, count: usize) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while computer
            .hub
            .test_hooks
            .hold_lapses_settled
            .load(Ordering::SeqCst)
            < count
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

/// An attempt that lost its connection before `pair_commit` finishes its
/// cleanup only after a second attempt already shows its code. The code
/// stays on screen and the operator can still answer it.
#[tokio::test]
async fn a_late_hold_release_keeps_the_next_attempts_code() {
    let (a, b) = pair().await;
    let id = b.open(a.key()).id;
    let first = ScriptedDialer::connect(&a.keypair, b.addr, b.key())
        .await
        .unwrap();
    let (parked, saw_release) = tokio::sync::oneshot::channel();
    let (continue_cleanup, resume) = std::sync::mpsc::channel::<()>();
    *b.hub.test_hooks.window_end_read_park.lock().unwrap() = Some(Box::new(move || {
        parked.send(()).unwrap();
        resume.recv_timeout(Duration::from_secs(30)).unwrap();
    }));
    drop(first);
    tokio::time::timeout(Duration::from_secs(30), saw_release)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(b.window(id).state, CpairState::Open);
    let mut second = ScriptedDialer::connect(&a.keypair, b.addr, b.key())
        .await
        .unwrap();
    let (nonce, machine_id) = ([0x05; 32], [0xaa; 16]);
    second
        .send(CpairFrame::Commit {
            commit: commitment(&second.noise.handshake_hash(), &nonce, &machine_id),
        })
        .await;
    assert!(matches!(
        second.recv().await,
        Some(CpairFrame::Nonce { .. })
    ));
    second.send(CpairFrame::Reveal { nonce, machine_id }).await;
    let mut receiver = b.hub.watch(id).unwrap().unwrap();
    tokio::time::timeout(
        Duration::from_secs(30),
        receiver.wait_for(|state| matches!(state, WatchState::Code { .. })),
    )
    .await
    .unwrap()
    .unwrap();
    continue_cleanup.send(()).unwrap();
    hold_lapses_settled(&b, 1).await;
    assert!(
        matches!(b.status(id), WatchState::Code { .. }),
        "{:?}",
        b.status(id)
    );
    assert_eq!(b.window(id).state, CpairState::Consumed);
    let slot = b
        .hub
        .take_answer_slot(id)
        .expect("the code can be answered");
    assert!(slot.answer(OperatorAnswer::NoMatch));
    assert_eq!(
        recv_terminal(&mut second).await,
        CpairFrame::Confirm { matched: false }
    );
    assert_eq!(
        recv_terminal(&mut second).await,
        CpairFrame::Bye(ByeCode::Declined)
    );
}

/// An attempt that lost its connection before `pair_commit` puts the watch
/// back to waiting even when another handshake holds the window by then:
/// that handshake has sent no message 2 and may never send one, so the
/// watch must not stay at connecting for an attempt that no longer exists.
#[tokio::test]
async fn a_hold_release_waits_again_while_another_handshake_holds_the_window() {
    let (a, b) = pair().await;
    let id = b.open(a.key()).id;
    let first = ScriptedDialer::connect(&a.keypair, b.addr, b.key())
        .await
        .unwrap();
    let mut receiver = b.hub.watch(id).unwrap().unwrap();
    tokio::time::timeout(
        Duration::from_secs(30),
        receiver.wait_for(|state| *state == WatchState::Connecting),
    )
    .await
    .unwrap()
    .unwrap();
    let (parked, saw_release) = tokio::sync::oneshot::channel();
    let (continue_cleanup, resume) = std::sync::mpsc::channel::<()>();
    *b.hub.test_hooks.window_end_read_park.lock().unwrap() = Some(Box::new(move || {
        parked.send(()).unwrap();
        resume.recv_timeout(Duration::from_secs(30)).unwrap();
    }));
    drop(first);
    tokio::time::timeout(Duration::from_secs(30), saw_release)
        .await
        .unwrap()
        .unwrap();
    // A second handshake takes the hold and then fails before message 2:
    // its hold is never released here and only lapses by its deadline.
    let held = b
        .store
        .cpair_hold(b.key(), a.key(), "failed-handshake", now_ms(), 60_000)
        .unwrap();
    assert_eq!(held.map(|row| row.state), Some(CpairState::Held));
    continue_cleanup.send(()).unwrap();
    hold_lapses_settled(&b, 1).await;
    assert_eq!(b.status(id), WatchState::WAITING);
}

/// The person at the other computer starts later. The pipe that waits for it is
/// given up long before its grant ends, so that the next one finds it.
#[tokio::test]
async fn a_pipe_without_the_other_computer_is_given_up_soon() {
    use crate::runtime::stand_in_relay::{relay_ticket, signing, stand_in_relay};
    let (a, b) = pair().await;
    let (relay, task) = stand_in_relay().await;
    let ticket = relay_ticket(relay, fed_core::rdv::PipeSide::A, b.key());
    let started = Instant::now();
    let keypair = signing(&a.keypair);
    let wait = Duration::from_millis(500);
    let pipe = shared_pipe(&keypair, b.key(), &ticket, &a.store, wait).await;
    assert_eq!(
        pipe.err(),
        Some(RelayFailure::because("other_computer_absent"))
    );
    assert!(started.elapsed() >= wait, "it did wait for the other one");
    task.abort();
}

mod audit {
    include!("cpair_runtime_audit_tests.rs");
}

mod relay {
    include!("cpair_runtime_relay_tests.rs");
}

/// One computer pairing message 1 from `from` to `to`, through the
/// listener's admission with `limits` and a QR window open on `to`.
async fn admit_computer_pairing(
    to: &Computer,
    from: Arc<DeviceKeypair>,
    limits: &crate::qr_pairing::TrialLimits,
) -> Result<crate::qr_pairing::Accepted, crate::qr_pairing::AcceptError> {
    let (mut dialer, mut acceptor) = tokio::io::duplex(4096);
    let target = to.key();
    let dial = tokio::spawn(async move {
        let _ = fed_core::transport::initiate_computer_pairing(&mut dialer, from, target).await;
    });
    let outcome = crate::qr_pairing::accept_with_computer_pairing(
        &mut acceptor,
        &to.keypair,
        &[],
        Arc::clone(&to.store),
        "192.0.2.7:4000".parse().unwrap(),
        limits,
        Some((&*to.hub, Instant::now())),
        None,
    )
    .await;
    drop(acceptor);
    dial.await.unwrap();
    outcome
}

fn open_qr_window(computer: &Computer) -> i64 {
    crate::store::qr_cli_open_managed(
        &computer.store_path,
        &[7; 32],
        "phone",
        None,
        None,
        now_ms(),
    )
    .unwrap()
}

/// A message 1 that computer pairing accepts was never a guess at the open
/// QR window's secret, so it leaves the QR window's trial budget as it was.
#[tokio::test]
async fn an_accepted_computer_pairing_leaves_the_qr_trial_budget() {
    let (a, b) = pair().await;
    let qr = open_qr_window(&b);
    b.open(a.key());
    let limits = crate::qr_pairing::TrialLimits::default();
    let accepted = admit_computer_pairing(&b, Arc::clone(&a.keypair), &limits)
        .await
        .expect("computer pairing accepts the dialer");
    assert!(accepted.cpair.is_some());
    assert_eq!(limits.window_trials_for_test(qr), Some(0));
}

/// An account computer that dials before its window is open has proved who
/// it is: it is not counted as a failed trial, so it isn't locked out once
/// the window opens, and the QR window's budget is untouched. A key that
/// isn't an account device is still counted.
#[tokio::test]
async fn an_early_account_computer_is_not_a_failed_trial() {
    let (a, b) = pair().await;
    let qr = open_qr_window(&b);
    let source: std::net::IpAddr = "192.0.2.7".parse().unwrap();
    let limits = crate::qr_pairing::TrialLimits::default();
    for _ in 0..8 {
        let refused = admit_computer_pairing(&b, Arc::clone(&a.keypair), &limits).await;
        assert!(matches!(
            refused,
            Err(crate::qr_pairing::AcceptError::Refused { counter: None })
        ));
    }
    assert!(limits.allowed_for_test(source, false));
    assert_eq!(limits.window_trials_for_test(qr), Some(0));
    b.open(a.key());
    let accepted = admit_computer_pairing(&b, Arc::clone(&a.keypair), &limits)
        .await
        .expect("the early computer is admitted once its window is open");
    assert!(accepted.cpair.is_some());

    let stranger = Arc::new(DeviceKeypair::generate().unwrap());
    let limits = crate::qr_pairing::TrialLimits::default();
    for _ in 0..6 {
        let refused = admit_computer_pairing(&b, Arc::clone(&stranger), &limits).await;
        assert!(matches!(
            refused,
            Err(crate::qr_pairing::AcceptError::Refused { .. })
        ));
    }
    assert!(!limits.allowed_for_test(source, false));
}

/// A device that was removed and joined the account again, was paired
/// again and is then unpaired, must be offered for pairing like any other
/// device of the account.
#[tokio::test]
async fn a_rejoined_computer_can_be_paired_again_after_an_unpair() {
    let (a, b) = pair().await;
    pair_computers(&a, &b).await;
    b.rejoin_after_removal();
    a.observe_rejoin_of(b.key(), "Rejoined computer", "linux")
        .await;
    pair_computers(&a, &b).await;
    assert!(!a.store.rdv_is_tombstoned(b.key()).unwrap());
    crate::cli::unpair::unpair(&a.store_path, &b.key().fingerprint()).unwrap();
    assert_eq!(
        (
            a.offered(b.key()),
            a.store.rdv_is_tombstoned(b.key()).unwrap()
        ),
        ("available".into(), false)
    );
}

/// The same for a phone, with a real scan of the QR code. A removal that comes
/// after the unpair still counts.
#[tokio::test]
async fn a_rejoined_phone_pairs_again_after_an_unpair_but_not_after_a_new_removal() {
    use fed_core::rdv::{DecimalString, LocalTombstoneRecord};
    let (computer, phone) = computer_with_phone().await;
    assert!(pair_by_qr(&computer, "phone").await);
    computer
        .observe_rejoin_of(phone, "Rejoined phone", "ios")
        .await;
    assert!(pair_by_qr(&computer, "phone").await);
    let unpair = || crate::cli::unpair::unpair(&computer.store_path, &phone.fingerprint()).unwrap();
    unpair();
    assert!(!computer.store.rdv_is_tombstoned(phone).unwrap());
    assert!(pair_by_qr(&computer, "phone").await);
    unpair();
    assert!(
        computer
            .runtime
            .apply_tombstone(&LocalTombstoneRecord {
                x25519_pubkey_hex: phone.to_hex(),
                enrollment_id: "enrollment-new".into(),
                generation: DecimalString::from(2),
                supersession_generation: Some(DecimalString::from(6)),
                issued_at_ms: DecimalString::from(2),
            })
            .await
    );
    assert!(computer.store.rdv_is_tombstoned(phone).unwrap());
    let secret = [8; 32];
    crate::store::qr_cli_open_managed(
        &computer.store_path,
        &fed_core::pairing::derive_psk(computer.key(), &secret),
        "phone",
        None,
        None,
        now_ms(),
    )
    .unwrap();
    crate::runtime::qr_pairing_tests::Phone::scan_is_refused(
        computer.key(),
        &secret,
        computer.addr,
    )
    .await;
}

/// The device's enrollment in the account stays known after an unpair, because a
/// new pairing compares it. It goes if the account doesn't list the device any
/// more, unless the account once removed the device.
#[tokio::test]
async fn an_unpair_keeps_the_enrollment_only_while_the_account_lists_the_device() {
    for listed in [true, false] {
        let (a, b) = pair().await;
        a.observe_account(&[(b.key(), "Computer B", "linux")]).await;
        pair_computers(&a, &b).await;
        assert!(a.store.rdv_supersession_for(b.key()).unwrap().is_some());
        if !listed {
            a.store.rdv_withdraw_registry_peer(b.key()).unwrap();
        }
        crate::cli::unpair::unpair(&a.store_path, &b.key().fingerprint()).unwrap();
        assert_eq!(
            a.store.rdv_supersession_for(b.key()).unwrap().is_some(),
            listed
        );
        let list = a.store.removal_other_device_list().unwrap();
        let target = list
            .rows
            .iter()
            .find(|row| row.x25519_pubkey_hex == b.key().to_hex());
        if listed {
            let target = target.and_then(|row| row.target()).unwrap();
            assert_eq!(target.keys.ed25519_pubkey_hex, "22".repeat(32));
            assert_eq!(
                target.enrollment_id,
                format!("enrollment-{}", &b.key().to_hex()[..8])
            );
            assert_eq!(
                target.kind,
                crate::store::removal_other::RemovalOtherKind::Computer
            );
        } else {
            assert!(target.is_none());
        }
    }
}

/// A computer has a new device key and its old machine id, and the row of its
/// old key is still here. The pairing fails here with a reason of its own that
/// names the old device, and the old row stays. After the person unpairs what
/// the texts name, on both computers, it works.
#[tokio::test]
async fn a_computer_with_a_new_key_names_its_old_device_and_pairs_once_that_is_gone() {
    let (a, b) = pair().await;
    pair_computers(&a, &b).await;
    // `a` was set up again: another key, the same machine id, listed by the
    // account.
    let again = loop {
        let key = DeviceKeypair::generate().unwrap();
        if key.public().as_bytes() < b.key().as_bytes() {
            break key;
        }
    };
    let new_key = again.public();
    let a2 = Computer::new(again, &[(b.key(), "Computer B")], 0xaa).await;
    b.observe_account(&[(new_key, "Computer A again", "linux")])
        .await;

    let (id_a, id_b) = confirm_on_both(&a2, &b).await;
    let ended = b.wait_status(id_b, WatchState::is_terminal).await;
    let expected = WatchState::Failed {
        reason: crate::store::MACHINE_ALREADY_PAIRED.into(),
        old_device: Some(crate::store::OldDevice {
            name: "Computer A".into(),
            fingerprint: a.key().fingerprint(),
        }),
        this_computer: false,
    };
    assert_eq!(ended, expected);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&ended.to_bytes()).unwrap(),
        serde_json::json!({
            "state": "failed", "reason": "machine_already_paired",
            "old_device": {"name": "Computer A", "fingerprint": a.key().fingerprint()},
        })
    );
    assert_eq!(b.roster(a.key()).unwrap().0, "local_verified");
    assert!(b.roster(new_key).is_none());
    // The same after a restart, and without the device once it's gone.
    let (_, hub) = b.restart();
    assert_eq!(*hub.watch(id_b).unwrap().unwrap().borrow(), expected);
    // The other computer has saved its half and hears of no failure, as its
    // text says.
    assert!(matches!(
        a2.wait_status(id_a, WatchState::is_terminal).await,
        WatchState::Paired { .. }
    ));

    crate::cli::unpair::unpair(&b.store_path, &a.key().fingerprint()).unwrap();
    assert_eq!(
        *b.restart().1.watch(id_b).unwrap().unwrap().borrow(),
        failed("machine_already_paired")
    );
    crate::cli::unpair::unpair(&a2.store_path, &b.key().fingerprint()).unwrap();
    pair_computers(&a2, &b).await;
}

#[tokio::test]
async fn cpair_replacement_rechecks_a_session_that_arrives_after_the_question() {
    let (a, b) = pair().await;
    pair_computers(&a, &b).await;
    let new = std::iter::from_fn(|| Some(DeviceKeypair::generate().unwrap()))
        .find(|key| key.public().as_bytes() < b.key().as_bytes())
        .unwrap();
    let a2 = Computer::new(new, &[(b.key(), "Computer B")], 0xaa).await;
    b.observe_account(&[(a2.key(), "Computer A again", "linux")])
        .await;
    for late_session in [true, false] {
        let (id_a, id_b) = to_code(&a2, &b).await;
        let notice = b.hub.watch_notice(id_b, &b.status(id_b)).await;
        let notice: serde_json::Value = serde_json::from_slice(&notice).unwrap();
        assert_eq!(
            notice["takes_place_of"]["fingerprint"],
            a.key().fingerprint()
        );
        let answer = crate::computer_pairing::confirm(
            Some(&b.hub),
            Some(&direct()),
            &serde_json::json!({"method": "callosum.pairing_computer_confirm", "params": {
                "window_id": id_b, "match": true, "take_place_of": a.key().fingerprint(),
            }}),
            None,
            |question| {
                assert!(question
                    .english()
                    .contains("and end the pairing with \"Computer A\"?"));
                async { Ok(()) }
            },
            std::future::pending(),
        )
        .await;
        assert!(matches!(
            answer,
            subc_client_rs::HandlerOutcome::Response(_)
        ));
        let disconnect = if late_session {
            Some(crate::runtime::tests::install_pairing_sample_session(&b.runtime, a.key()).await)
        } else {
            None
        };
        assert!(matches!(
            confirm(&a2, id_a, true).await,
            subc_client_rs::HandlerOutcome::Response(_)
        ));
        let ended = b.wait_status(id_b, WatchState::is_terminal).await;
        a2.wait_status(id_a, WatchState::is_terminal).await;
        if let Some(disconnect) = disconnect {
            assert!(
                matches!(ended, WatchState::Failed { ref reason, .. } if reason == crate::store::MACHINE_ALREADY_PAIRED)
            );
            assert!(b.roster(a.key()).is_some());
            assert!(b.roster(a2.key()).is_none());
            disconnect.await;
            if a2.roster(b.key()).is_some() {
                crate::cli::unpair::unpair(&a2.store_path, &b.key().fingerprint()).unwrap();
            }
        } else {
            assert!(
                matches!(ended, WatchState::Paired { took_place_of: Some(old), .. } if old.fingerprint == a.key().fingerprint())
            );
            assert!(b.roster(a.key()).is_none());
            assert!(b.roster(a2.key()).is_some());
        }
    }
}

/// A copy of this computer has its machine id. Neither of the two may save the other, because it
/// would be missing wherever computers are listed by that id.
#[tokio::test]
async fn a_computer_is_not_paired_with_its_own_copy() {
    let (_, b) = pair().await;
    let key = loop {
        let key = DeviceKeypair::generate().unwrap();
        if key.public().as_bytes() < b.key().as_bytes() {
            break key;
        }
    };
    let copy = Computer::new(key, &[(b.key(), "Computer B")], 0xbb).await;
    b.observe_account(&[(copy.key(), "Copy of B", "linux")])
        .await;
    assert_eq!(copy.mid, b.mid);

    let (id_copy, id_b) = confirm_on_both(&copy, &b).await;
    let ended = [
        copy.wait_status(id_copy, WatchState::is_terminal).await,
        b.wait_status(id_b, WatchState::is_terminal).await,
    ];
    // The first one to refuse tells the other, which may not get to its own check then.
    let refused = WatchState::Failed {
        reason: crate::store::MACHINE_ALREADY_PAIRED.into(),
        old_device: None,
        this_computer: true,
    };
    assert!(ended.contains(&refused), "{ended:?}");
    assert!(
        ended
            .iter()
            .all(|state| *state == refused || *state == failed("peer_failed")),
        "{ended:?}"
    );
    assert_eq!(copy.roster(b.key()), None);
    assert_eq!(b.roster(copy.key()), None);
}

/// The window ends after its five minutes also if the clock was set back, so
/// that the store alone would keep it open. Its watchers hear it.
#[tokio::test]
async fn a_window_ends_after_its_lifetime_even_if_the_clock_was_set_back() {
    let (a, b) = pair().await;
    let id = a.open(b.key()).id;
    let mut watch = a.hub.watch(id).unwrap().unwrap();
    // The time of the timer runs; the clock that the store asks doesn't.
    tokio::time::pause();
    tokio::time::timeout(
        Duration::from_secs(600),
        watch.wait_for(WatchState::is_terminal),
    )
    .await
    .expect("a watcher hears that the window ended")
    .unwrap();
    assert_eq!(*watch.borrow(), WatchState::Expired { by: "here".into() });
    assert_eq!(a.window(id).state, CpairState::Expired);
}

/// The window's five minutes ran out while the computer slept. Its timer still has almost
/// all of them to go, but the code on the screen is worth nothing any more.
#[tokio::test]
async fn a_window_that_expired_during_sleep_ends_at_the_next_look() {
    let (a, b) = pair().await;
    let window = a.open(b.key());
    let mut watch = a.hub.watch(window.id).unwrap().unwrap();
    let look_at = |now| {
        *a.hub.test_hooks.now_ms.lock().unwrap() = Some(now);
        a.hub.look_at_clock();
    };
    look_at(window.expires_at_ms - 1);
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            watch.wait_for(WatchState::is_terminal),
        )
        .await
        .is_err(),
        "a short sleep ended the window"
    );
    look_at(window.expires_at_ms);
    tokio::time::timeout(
        Duration::from_secs(30),
        watch.wait_for(WatchState::is_terminal),
    )
    .await
    .expect("a watcher hears that the window ended")
    .unwrap();
    assert_eq!(*watch.borrow(), WatchState::Expired { by: "here".into() });
    assert_eq!(a.window(window.id).state, CpairState::Expired);
}

/// Unpairing a computer and pairing it again, with nothing else in
/// between, as the texts of `ck callosum pair --computer` tell a person to do.
#[tokio::test]
async fn an_unpaired_computer_is_offered_and_pairs_again_at_once() {
    let (a, b) = pair().await;
    pair_computers(&a, &b).await;
    for (computer, peer) in [(&a, &b), (&b, &a)] {
        let request = serde_json::json!({
            "method": crate::UNPAIR_OPERATION,
            "params": {"fingerprint": peer.key().fingerprint()},
        });
        let reply = crate::computer_pairing::handle_value(
            Some(&computer.pairing()),
            Some(&subc_protocol::Principal::Direct),
            &request,
        )
        .await;
        assert!(matches!(reply, subc_client_rs::HandlerOutcome::Response(_)));
        assert!(computer.roster(peer.key()).is_none());
        assert_eq!(computer.offered(peer.key()), "available");
    }
    pair_computers(&a, &b).await;
}

/// What the account says about a device outlives an unpair only as long as the
/// account has the device.
#[tokio::test]
async fn an_unpaired_computer_is_forgotten_when_the_account_removes_it() {
    for by_snapshot in [true, false] {
        let (a, b) = pair().await;
        let account = [(b.key(), "Computer B", "linux")];
        a.observe_account(&account).await;
        pair_computers(&a, &b).await;
        let saved = || -> i64 {
            rusqlite::Connection::open(&a.store_path)
                .unwrap()
                .query_row(
                    "SELECT (SELECT COUNT(*) FROM rdv_registry_platform WHERE peer_pubkey_hex = ?1)
                          + (SELECT COUNT(*) FROM rdv_registry_approval_keys WHERE peer_pubkey_hex = ?1)",
                    [b.key().to_hex()],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert_eq!(saved(), 2);
        crate::cli::unpair::unpair(&a.store_path, &b.key().fingerprint()).unwrap();
        assert_eq!(saved(), 2, "the account still lists it");
        if by_snapshot {
            a.observe_account(&[]).await;
        } else {
            a.store.rdv_withdraw_registry_peer(b.key()).unwrap();
        }
        assert_eq!(saved(), 0, "by snapshot: {by_snapshot}");
    }
}

/// A phone that is unpaired here can be added again through another
/// computer without waiting for the next connection to the account service.
#[tokio::test]
async fn an_unpaired_phone_can_be_added_again_through_another_computer() {
    let (computer, phone) = computer_with_phone().await;
    computer
        .observe_account(&[(phone, "Test phone", "ios")])
        .await;
    let known = |computer: &Computer| {
        computer
            .store
            .remote_pair_devices(computer.key())
            .unwrap()
            .into_iter()
            .any(|device| device.key == phone)
    };
    assert!(known(&computer));
    assert!(pair_by_qr(&computer, "phone").await);
    crate::cli::unpair::unpair(&computer.store_path, &phone.fingerprint()).unwrap();
    assert!(known(&computer), "the account still lists the phone");
}

impl Computer {
    /// The account service says that `peer` came online or changed its
    /// addresses: one row for a device that never left the account.
    async fn observe_row(&self, peer: PublicKey, name: &str, platform: &str) {
        use fed_core::rdv::{DecimalString, RegistryRow};
        let row = RegistryRow {
            x25519_pubkey_hex: peer.to_hex(),
            ed25519_pubkey_hex: "22".repeat(32),
            name: name.into(),
            platform: platform.into(),
            capabilities: if platform == "linux" {
                vec![fed_core::rdv::FED_SERVE_CAPABILITY.into()]
            } else {
                Vec::new()
            },
            candidates: Vec::new(),
            last_seen_ms: DecimalString::from(4_102_444_700_001),
            online: true,
            reenrolled_after_tombstone: false,
            enrollment_id: format!("enrollment-{}", &peer.to_hex()[..8]),
            supersession_generation: Some(DecimalString::from(1)),
        };
        let binding = self.store.qr_account_binding().unwrap();
        self.runtime
            .apply_registry_row_bound(
                &row,
                3,
                binding,
                Some(fed_core::rdv::RegistryChange::Updated),
            )
            .await
            .unwrap();
    }
}

/// A phone is unpaired and paired again at once. Its app has just been opened,
/// so the account's row that says it is online arrives between the scan and the
/// words. Nothing about the phone has changed, so the pairing must succeed.
#[tokio::test]
async fn an_unpaired_phone_pairs_again_although_its_account_row_arrives_meanwhile() {
    let mut granted = Vec::new();
    for unpaired_before in [false, true] {
        let (computer, phone) = computer_with_phone().await;
        computer
            .observe_account(&[(phone, "Test phone", "ios")])
            .await;
        if unpaired_before {
            assert!(pair_by_qr(&computer, "phone").await);
            crate::cli::unpair::unpair(&computer.store_path, &phone.fingerprint()).unwrap();
        }
        let secret = [8; 32];
        let id = crate::store::qr_cli_open_managed(
            &computer.store_path,
            &fed_core::pairing::derive_psk(computer.key(), &secret),
            "phone",
            None,
            None,
            now_ms(),
        )
        .unwrap();
        let scanned = crate::runtime::qr_pairing_tests::Phone::dial_computer(
            computer.key(),
            &secret,
            computer.addr,
        )
        .await;
        computer.observe_row(phone, "Test phone", "ios").await;
        let (row, approval) = crate::store::qr_pending_approval(&computer.store_path, id)
            .unwrap()
            .unwrap();
        let answer = crate::pairing_qr::confirm_managed(
            &computer.store_path,
            &row,
            &scanned.words,
            &approval,
        )
        .unwrap();
        granted.push((
            unpaired_before,
            matches!(answer, QrConfirmation::Granted { .. }),
        ));
    }
    assert_eq!(granted, [(false, true), (true, true)]);
}

/// The same for two computers. A computer's row arrives whenever its addresses
/// change, for example because it gave up its router port when it unpaired its
/// only device.
#[tokio::test]
async fn unpaired_computers_pair_again_although_an_account_row_arrives_meanwhile() {
    let (a, b) = pair().await;
    a.observe_account(&[(b.key(), "Computer B", "linux")]).await;
    b.observe_account(&[(a.key(), "Computer A", "linux")]).await;
    let mut ends = Vec::new();
    for unpaired_before in [false, true] {
        if unpaired_before {
            crate::cli::unpair::unpair(&a.store_path, &b.key().fingerprint()).unwrap();
            crate::cli::unpair::unpair(&b.store_path, &a.key().fingerprint()).unwrap();
        }
        *a.hub.test_hooks.direct_candidates.lock().unwrap() = Some(vec![b.addr.to_string()]);
        a.hub.test_hooks.no_dial.store(false, Ordering::SeqCst);
        let id_b = open_via_op(&b.pairing(), &b.hub, a.key()).await;
        let id_a = open_via_op(&a.pairing(), &a.hub, b.key()).await;
        let is_code = |state: &WatchState| matches!(state, WatchState::Code { .. });
        a.wait_status(id_a, is_code).await;
        b.wait_status(id_b, is_code).await;
        a.observe_row(b.key(), "Computer B", "linux").await;
        for (computer, id) in [(&b, id_b), (&a, id_a)] {
            confirm(computer, id, true).await;
        }
        ends.push((
            unpaired_before,
            a.wait_status(id_a, WatchState::is_terminal).await,
        ));
    }
    assert!(
        ends.iter()
            .all(|(_, end)| matches!(end, WatchState::Paired { .. })),
        "{ends:?}"
    );
}

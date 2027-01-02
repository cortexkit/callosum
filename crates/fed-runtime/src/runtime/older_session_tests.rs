// Two established sessions with one device: the older one takes part in the
// choice only while the device still answers on it. The first tests run over the
// real listener, session manager and client library.

use super::{restart_goodbye_tests::Instance, *};
use cortexkit_fed_client::{ClientCoordinator, ClientStore, LeafDialConfig, LinkStatus};
use fed_app_stdio::MemoryStore;
use fed_core::{session::FEATURE_ECHO_V1, time::SleepClock};
use std::{future::Future, net::SocketAddr, sync::atomic::AtomicUsize};

const LIMIT: Duration = Duration::from_secs(30);

/// What happens to the connections that are open at that moment. New ones work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    None,
    /// Nothing passes any more, and neither end hears of it: a phone left its
    /// Wi-Fi.
    Lost,
    /// Only the end that had dialed hears of it.
    LostForTheDialer,
}

/// Stands for the network on the way to one computer.
struct Network {
    address: SocketAddr,
    events: watch::Sender<Event>,
    /// Nothing from the computer passes any more, but it doesn't notice.
    stalled: Arc<watch::Sender<bool>>,
    /// How many connections were made, and how many are open now.
    made: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
    /// How many of them still carry data.
    moving: Arc<AtomicUsize>,
}

impl Network {
    fn to(computer: SocketAddr, listener: TcpListener) -> Self {
        let network = Self {
            address: listener.local_addr().unwrap(),
            events: watch::channel(Event::None).0,
            stalled: Arc::new(watch::channel(false).0),
            made: Arc::default(),
            open: Arc::default(),
            moving: Arc::default(),
        };
        let (events, stalled) = (network.events.subscribe(), Arc::clone(&network.stalled));
        let (made, open) = (Arc::clone(&network.made), Arc::clone(&network.open));
        let moving = Arc::clone(&network.moving);
        tokio::spawn(async move {
            loop {
                let (near, _) = listener.accept().await.unwrap();
                made.fetch_add(1, Ordering::SeqCst);
                let (mut events, stalled) = (events.clone(), stalled.subscribe());
                events.mark_unchanged();
                let (open, moving) = (Arc::clone(&open), Arc::clone(&moving));
                tokio::spawn(async move {
                    open.fetch_add(1, Ordering::SeqCst);
                    Self::carry(near, computer, events, stalled, &moving).await;
                    open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        network
    }

    async fn carry(
        mut near: TcpStream,
        computer: SocketAddr,
        mut events: watch::Receiver<Event>,
        mut stalled: watch::Receiver<bool>,
        moving: &AtomicUsize,
    ) {
        // Long enough that two computers that dial at the same moment are both
        // under way before either connection arrives.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let Ok(mut far) = TcpStream::connect(computer).await else {
            return;
        };
        moving.fetch_add(1, Ordering::SeqCst);
        let event = {
            let (mut near_read, mut near_write) = near.split();
            let (mut far_read, mut far_write) = far.split();
            let up = async {
                let _ = tokio::io::copy(&mut near_read, &mut far_write).await;
                let _ = far_write.shutdown().await;
            };
            let down = async {
                tokio::select! {
                    _ = tokio::io::copy(&mut far_read, &mut near_write) => {
                        let _ = near_write.shutdown().await;
                    }
                    _ = async { stalled.wait_for(|stalled| *stalled).await.map(drop) } => {
                        std::future::pending::<()>().await;
                    }
                }
            };
            tokio::select! {
                _ = async { tokio::join!(up, down) } => None,
                _ = events.changed() => Some(*events.borrow()),
            }
        };
        moving.fetch_sub(1, Ordering::SeqCst);
        match event {
            None => {}
            Some(Event::LostForTheDialer) => {
                drop(near);
                let _ = tokio::io::copy(&mut far, &mut tokio::io::sink()).await;
            }
            // Both ends stay open, and nothing is read any more.
            Some(_) => std::future::pending().await,
        }
    }

    /// Returns once nothing passes on the connections any more. Until then, a
    /// check of the connection could still get its answer.
    async fn lose(&self, event: Event) {
        self.events.send_replace(event);
        timeout(Duration::from_secs(60), async {
            while self.moving.load(Ordering::SeqCst) != 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("every connection stops");
        self.stalled.send_replace(false);
    }
}

async fn port() -> TcpListener {
    TcpListener::bind(("127.0.0.1", 0)).await.unwrap()
}

fn paired_store(name: &str, device: PublicKey, class: DeviceClass) -> (PathBuf, Arc<FedStore>) {
    let root = temp_dir(name);
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    let paired = store
        .roster_upsert(device, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    // An upsert never writes the class; only a pairing does.
    let (path, version) = (root.join("store.db"), paired.roster_version);
    crate::store::roster_cli_set_class(&path, device, version, None, class.as_str()).unwrap();
    let paired = store.roster_entry(device).unwrap().unwrap();
    assert_eq!(paired.device_class, Some(class));
    (root, store)
}

/// How long an app is without a connection after its network changed, and how
/// many connections it made meanwhile.
///
/// With `downloading`, a long answer is on its way to the app at that moment.
async fn time_away_after_a_network_change(downloading: bool) -> (Duration, usize) {
    let computer = Arc::new(DeviceKeypair::generate().unwrap());
    let app = Arc::new(DeviceKeypair::generate().unwrap());
    let (root, store) = paired_store("network-change", app.public(), DeviceClass::App);
    let any_port = SocketAddr::from(([127, 0, 0, 1], 0));
    let running = Instance::start(&computer, &store, &root, app.public(), any_port).await;
    let network = Network::to(running.address, port().await);

    let app_store = Arc::new(MemoryStore::new());
    app_store.pin_peer(computer.public()).unwrap();
    let mut config = LeafDialConfig::new(app.clone(), "app".into(), computer.public());
    config.direct = vec![network.address.to_string()].into();
    let library = Arc::new(ClientCoordinator::new(Arc::clone(&app_store)));
    let link = library.reconnect_leaf(config).unwrap();
    let session = link.session().await.unwrap();
    running.session_is_open(app.public()).await;
    let mut effect = EffectRef {
        incarnation: app_store.local_identity().unwrap().incarnation,
        seq: app_store.next_sequence().unwrap(),
    };
    if downloading {
        // The computer has the long answer to the next change already.
        effect.seq += 1;
        let fingerprint = app.public().fingerprint();
        store
            .ledger_admit_typed(
                &fingerprint,
                &effect,
                1 << 24,
                4096,
                1 << 30,
                0,
                None,
                &mut || true,
            )
            .unwrap();
        store
            .ledger_record(
                &fingerprint,
                &effect,
                "response",
                &vec![b'x'; 12 << 20],
                false,
                0,
            )
            .unwrap();
        session.wait_for_catalog_change(None).await.unwrap();
        network.stalled.send_replace(true);
        let (library, session) = (Arc::clone(&library), session.clone());
        tokio::spawn(async move {
            let request = cortexkit_fed_client::OriginRequest::Unary {
                surface: CallSurface::Management,
                body: br#"{"method":"photos.get","params":{}}"#.to_vec(),
            };
            let order = cortexkit_fed_client::ChangeOrder::Now;
            library
                .call_mutating(&session, "photos", request, order, 300_000)
                .await
        });
        // The answer fills the connection.
        tokio::time::sleep(Duration::from_secs(1)).await;
    } else {
        app_store
            .record_intent(session.peer_epoch(), &effect, "module", "change")
            .unwrap();
    }

    network.lose(Event::Lost).await;
    let before = network.made.load(Ordering::SeqCst);
    let start = tokio::time::Instant::now();
    assert_eq!(
        link.check_now().await,
        cortexkit_fed_client::LinkCheck::Dialing
    );
    // It counts only if the connection stays.
    const STAYS: Duration = Duration::from_millis(500);
    loop {
        let status = link.status();
        let connected = status == LinkStatus::Connected;
        let wait = if connected {
            STAYS
        } else {
            Duration::from_secs(120)
        };
        let changed = timeout(wait, link.wait_for_status_change(&status)).await;
        if connected && changed.is_err() {
            break;
        }
        changed.expect("the link comes back");
    }
    let took = start.elapsed() - STAYS;
    let dials = network.made.load(Ordering::SeqCst) - before;
    link.shutdown().await;
    running.stop(&[]).await;
    drop(store);
    let _ = std::fs::remove_dir_all(root);
    (took, dials)
}

/// A phone that leaves its Wi-Fi reaches the computer at once over another
/// path. The computer still holds the old connection and can't know that it is
/// dead. The first attempt must win, although each one has a random id, and also
/// while the computer's write of a long answer stands still.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_is_back_at_its_first_attempt_after_its_network_changed() {
    let mut results = Vec::new();
    // Twelve at once carry so much data on a slow computer that a first attempt
    // can reach its own time limit, which says nothing about who wins.
    for _ in 0..4 {
        let mut runs = tokio::task::JoinSet::new();
        for downloading in [true, false, false] {
            runs.spawn(time_away_after_a_network_change(downloading));
        }
        results.extend(runs.join_all().await);
    }
    results.sort();
    // Most of the time is the long answer, which the app gets again on the new
    // connection. The computer would give the old one up after 45 seconds.
    assert!(
        results
            .iter()
            .all(|(took, dials)| *dials == 1 && *took < LIMIT),
        "time without a connection, and attempts: {results:?}"
    );
}

/// Two computers that are paired with each other, each behind a network of its
/// own. Both know the other's address, so both dial.
struct Pair {
    computers: Vec<(Instance, PublicKey, PathBuf)>,
    networks: [Network; 2],
}

impl Pair {
    /// Starts so many pairs at the same moment. Their stores are made before
    /// that, because it takes seconds on a slow disk and holds up the threads on
    /// which the other pairs dial.
    async fn start_many<const N: usize>() -> [Self; N] {
        let stores = [(); N].map(|()| {
            let keys = [(); 2].map(|()| Arc::new(DeviceKeypair::generate().unwrap()));
            let stores = [1, 0].map(|other: usize| {
                paired_store("two-computers", keys[other].public(), DeviceClass::Computer)
            });
            (keys, stores)
        });
        let mut pairs = Vec::new();
        for (keys, stores) in stores {
            pairs.push(Self::start(keys, stores).await);
        }
        pairs.try_into().ok().unwrap()
    }

    async fn start(keys: [Arc<DeviceKeypair>; 2], stores: [(PathBuf, Arc<FedStore>); 2]) -> Self {
        let listeners = [port().await, port().await];
        let networks = [
            Network::to(listeners[0].local_addr().unwrap(), port().await),
            Network::to(listeners[1].local_addr().unwrap(), port().await),
        ];
        let mut computers = Vec::new();
        for (index, (listener, (root, store))) in listeners.into_iter().zip(stores).enumerate() {
            let other = keys[1 - index].public();
            let address = networks[1 - index].address;
            let running =
                Instance::serve(&keys[index], &store, &root, other, Some(address), listener).await;
            computers.push((running, other, root));
        }
        Self {
            computers,
            networks,
        }
    }

    fn connected(&self) -> bool {
        self.computers.iter().all(|(running, other, _)| {
            running.shared.health.peer_snapshot(*other)["tunnel"] == "established"
        })
    }

    fn open_connections(&self) -> usize {
        self.networks
            .iter()
            .map(|network| network.open.load(Ordering::SeqCst))
            .sum()
    }

    /// Wait until both computers have been connected by one and the same
    /// connection for two seconds, and return when that began.
    async fn settled(&self) -> Duration {
        let start = tokio::time::Instant::now();
        let settled = timeout(Duration::from_secs(60), async {
            let mut since = None;
            loop {
                if self.connected() && self.open_connections() == 1 {
                    let since = *since.get_or_insert_with(tokio::time::Instant::now);
                    if since.elapsed() >= Duration::from_secs(2) {
                        return since - start;
                    }
                } else {
                    since = None;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        settled
            .await
            .expect("the computers never agreed on one connection")
    }

    async fn stop(self) {
        for (running, _, root) in self.computers {
            running.stop(&[]).await;
            let _ = std::fs::remove_dir_all(root);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_computers_that_dial_each_other_at_once_agree_on_one_connection() {
    let mut runs = tokio::task::JoinSet::new();
    for pair in Pair::start_many::<8>().await {
        runs.spawn(async move {
            let took = pair.settled().await;
            let made = [0, 1].map(|to| pair.networks[to].made.load(Ordering::SeqCst));
            pair.stop().await;
            (took, made)
        });
    }
    let mut results = runs.join_all().await;
    results.sort();
    assert!(
        results.iter().all(|(took, _)| *took < Duration::from_secs(10)),
        "time until they agreed, and connections made to each: {results:?}"
    );
    // On a slow machine, a pair can be connected before its second computer gets to dial. The
    // test says nothing only if that happened to all of them.
    assert!(
        results.iter().any(|(_, made)| made.iter().all(|made| *made > 0)),
        "no two computers dialled each other at once: {results:?}"
    );
}

/// A laptop changes its network. The other computer isn't told.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_computers_are_connected_again_soon_after_one_changed_its_network() {
    let mut runs = tokio::task::JoinSet::new();
    for pair in Pair::start_many::<8>().await {
        runs.spawn(async move {
            pair.settled().await;
            for network in &pair.networks {
                network.lose(Event::LostForTheDialer).await;
            }
            let took = pair.settled().await;
            pair.stop().await;
            took
        });
    }
    let mut results = runs.join_all().await;
    results.sort();
    assert!(
        results.iter().all(|took| *took < Duration::from_secs(12)),
        "time without a connection: {results:?}"
    );
}

const LOWER: &str = "0000000000000000000000000000000a";
const HIGHER: &str = "0000000000000000000000000000000b";

/// The two ends of an established connection that `id` names.
async fn connection(id: &str) -> [PreparedSession; 2] {
    let keys = [(); 2].map(|()| Arc::new(DeviceKeypair::generate().unwrap()));
    let initiator = keys[0].public();
    let (mut near, mut far) = tokio::io::duplex(1 << 20);
    let pinned = [initiator];
    let (near_noise, far_noise) = tokio::join!(
        initiate(&mut near, keys[0].clone(), keys[1].public()),
        respond(&mut far, keys[1].clone(), &pinned),
    );
    let (mut near_noise, mut far_noise) = (near_noise.unwrap(), far_noise.unwrap());
    let features = [FEATURE_EFFECTS_V1, FEATURE_ECHO_V1];
    let mut near_ours = params(
        "near",
        "1777d7c4-4245-476a-b5b0-658f375c8df6",
        &features,
        15_000,
    );
    near_ours.connection_attempt_id = Some(id.into());
    let far_ours = params("far", INC_B, &features, 15_000);
    let (near_agreed, far_agreed) = tokio::join!(
        exchange_hello(&mut near, &mut near_noise, &near_ours),
        exchange_hello(&mut far, &mut far_noise, &far_ours),
    );
    let end = |stream, noise, negotiated, ours| PreparedSession {
        hub_pairing: None,
        limits: None,
        settled_hello_log: None,
        remote_pairing_generation: None,
        stream,
        noise,
        negotiated,
        ours,
        candidate: SessionCandidate {
            connection_attempt_id_hex: Some(id.into()),
            initiator_pubkey: initiator,
        },
        source: CandidateSource::StaticProfile,
        carrier: CarrierKind::Tcp,
        own_record_hello: OwnRecordHello::default(),
    };
    [
        end(Box::new(near), near_noise, near_agreed.unwrap(), near_ours),
        end(Box::new(far), far_noise, far_agreed.unwrap(), far_ours),
    ]
}

/// One of two computers, with its real session manager.
struct Computer {
    harness: Harness,
    manager: ConnectionManager,
    active: Option<ActivePeerSession>,
    dormant: Option<DormantPeerState>,
}

impl Computer {
    async fn new() -> Self {
        let SilentPeer {
            harness,
            manager,
            session,
            ..
        } = SilentPeer::new(&[], DeviceClass::Computer).await;
        session.task.abort();
        Self {
            harness,
            manager,
            active: None,
            dormant: None,
        }
    }

    async fn gets(&mut self, connection: PreparedSession) {
        self.manager
            .admit_prepared(&mut self.active, &mut self.dormant, connection)
            .await;
    }

    /// Get `connection`, and then each other one whose hello is finished, as the
    /// manager's own loop does.
    async fn gets_first(&mut self, connection: PreparedSession) {
        self.gets(connection).await;
        while let Some(joined) = self.manager.preparations.join_next_with_id().await {
            if let Some(connection) = self.manager.finish_preparation(joined) {
                self.gets(connection).await;
            }
        }
    }

    /// The hello of `connection` finishes while the manager does something else.
    fn finishes(&mut self, connection: impl Future<Output = PreparedSession> + Send + 'static) {
        let hello = async move { Some(connection.await) };
        self.manager.preparations.spawn(hello);
    }

    /// The name of the other computer in this one's store.
    fn peer(&self) -> String {
        self.manager.peer().public_key.fingerprint()
    }

    /// This computer sent `other` its change `seq` and doesn't know the outcome.
    fn has_open_change(&self, other: &Computer, seq: u64) -> EffectRef {
        let store = &self.harness.store;
        let effect = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq,
        };
        let epoch = other.harness.store.ledger_epoch();
        store
            .send_log_intent(&self.peer(), INC_B, epoch, &effect, "remote", "mutate")
            .unwrap();
        effect
    }

    /// This computer ran `effect` for the other one and recorded `outcome`.
    fn ran(&self, effect: &EffectRef, outcome: &[u8]) {
        let (store, peer) = (&self.harness.store, self.peer());
        store
            .ledger_admit_typed(&peer, effect, 1 << 24, 4096, 1 << 30, 0, None, &mut || true)
            .unwrap();
        store
            .ledger_record(&peer, effect, "response", outcome, false, 0)
            .unwrap();
    }

    /// What this computer knows about its own change.
    fn knows(&self, effect: &EffectRef) -> (String, Option<Vec<u8>>) {
        let row = self.harness.store.send_log_get(effect).unwrap().unwrap();
        (row.state, row.outcome_body)
    }

    async fn end(mut self) {
        if let Some(active) = self.active.take() {
            active.handle.fence();
            let _ = active.task.await;
        }
        self.harness.cleanup();
    }

    fn kept(&self) -> Option<&str> {
        self.active
            .as_ref()?
            .candidate
            .connection_attempt_id_hex
            .as_deref()
    }
}

/// As [`connection`], between these two computers: each hello names the ledger
/// that then answers.
async fn connection_between(dialer: &Computer, other: &Computer, id: &str) -> [PreparedSession; 2] {
    let [mut near, mut far] = connection(id).await;
    near.negotiated.peer_ledger_epoch = other.harness.store.ledger_epoch().into();
    far.negotiated.peer_ledger_epoch = dialer.harness.store.ledger_epoch().into();
    [near, far]
}

/// The other end of a connection, where the test plays the peer.
struct PlayedEnd {
    end: PreparedSession,
    records: RecordReader,
    frames: FrameAssembler,
    arrived: VecDeque<FedFrame>,
}

impl PlayedEnd {
    fn new(end: PreparedSession) -> Self {
        Self {
            end,
            records: RecordReader::new(),
            frames: FrameAssembler::new(1 << 20),
            arrived: VecDeque::new(),
        }
    }

    /// The next frame that isn't a keepalive.
    async fn next(&mut self) -> FedHeader {
        loop {
            while let Some(frame) = self.arrived.pop_front() {
                if !matches!(frame.header, FedHeader::Keepalive { .. }) {
                    return frame.header;
                }
            }
            let mut bytes = Vec::new();
            let (noise, stream) = (&mut self.end.noise, &mut self.end.stream);
            timeout(secs(5), self.records.recv_chunk(noise, stream, &mut bytes))
                .await
                .expect("nothing arrived")
                .expect("the connection ended");
            self.arrived.extend(self.frames.feed(&bytes).unwrap());
        }
    }

    async fn is_asked_about(&mut self, effect: &EffectRef) {
        let asked = self.next().await;
        assert!(
            matches!(&asked, FedHeader::EffectStatus { effect: about } if about == effect),
            "{asked:?}"
        );
    }

    async fn is_refused_as_duplicate(&mut self) {
        let last = self.next().await;
        assert!(
            matches!(&last, FedHeader::Bye { code, .. } if code == DUPLICATE_SESSION_BYE),
            "{last:?}"
        );
    }

    async fn answers(&mut self, effect: &EffectRef, epoch: &str, outcome: &[u8]) {
        let header = fed_core::session::effect_status_result_header(
            &effect.incarnation,
            effect.seq,
            epoch,
            EffectStatusKind::Recorded,
            Some(CallFrameKind::Response),
            false,
            true,
        );
        let frame = fed_core::frame::encode_frame(&header, outcome).unwrap();
        self.end
            .noise
            .send_chunk(&mut self.end.stream, &frame)
            .await
            .unwrap();
    }
}

/// Each computer has sent the other one a change whose outcome it doesn't know
/// yet, so each asks about it first on the connection that it dialed. The first
/// one's change ran, and the second one's never arrived.
#[tokio::test(start_paused = true)]
async fn two_computers_with_open_changes_that_dial_at_once_keep_the_same_connection() {
    for (dialed_by_first, dialed_by_second) in [(LOWER, HIGHER), (HIGHER, LOWER)] {
        let (mut first, mut second) = (Computer::new().await, Computer::new().await);
        let ran = first.has_open_change(&second, 1);
        second.ran(&ran, b"done");
        let lost = second.has_open_change(&first, 1);
        let [near, far] = connection_between(&first, &second, dialed_by_first).await;
        let [other_near, other_far] = connection_between(&second, &first, dialed_by_second).await;
        first.finishes(async { other_far });
        second.finishes(async { far });

        let start = tokio::time::Instant::now();
        tokio::join!(first.gets_first(near), second.gets_first(other_near));
        assert!(start.elapsed() < secs(1), "{:?}", start.elapsed());
        assert_eq!((first.kept(), second.kept()), (Some(LOWER), Some(LOWER)));
        assert_eq!(
            first.knows(&ran),
            ("recorded".into(), Some(b"done".to_vec()))
        );
        assert_eq!(second.knows(&lost), ("not_sent".into(), None));
        for computer in [first, second] {
            computer.end().await;
        }
    }
}

/// The connection on which the computer already asked about two changes loses.
/// The questions say nothing then, and the winner gets them again.
#[tokio::test(start_paused = true)]
async fn a_recovery_on_the_losing_connection_settles_nothing() {
    let (mut computer, mut other) = (Computer::new().await, Computer::new().await);
    let ran = computer.has_open_change(&other, 1);
    other.ran(&ran, b"done");
    let lost = computer.has_open_change(&other, 2);
    let [loser, loser_far] = connection_between(&computer, &other, HIGHER).await;
    let [winner_far, winner] = connection_between(&other, &computer, LOWER).await;
    let (finish, finished) = oneshot::channel();
    computer.finishes(async { finished.await.unwrap() });

    let start = tokio::time::Instant::now();
    tokio::join!(computer.gets(loser), async {
        let mut loser_far = PlayedEnd::new(loser_far);
        loser_far.is_asked_about(&ran).await;
        loser_far.is_asked_about(&lost).await;
        assert!(finish.send(winner).is_ok());
        loser_far.is_refused_as_duplicate().await;
    });
    assert!(start.elapsed() < secs(1), "{:?}", start.elapsed());
    assert_eq!(computer.kept(), None);
    for effect in [&ran, &lost] {
        assert_eq!(computer.knows(effect), ("intent".into(), None));
    }

    let waiting = computer.manager.preparations.join_next_with_id().await;
    let winner = computer.manager.finish_preparation(waiting.unwrap());
    tokio::join!(computer.gets(winner.unwrap()), other.gets(winner_far));
    assert_eq!((computer.kept(), other.kept()), (Some(LOWER), Some(LOWER)));
    assert_eq!(
        computer.knows(&ran),
        ("recorded".into(), Some(b"done".to_vec()))
    );
    assert_eq!(computer.knows(&lost), ("not_sent".into(), None));
    for computer in [computer, other] {
        computer.end().await;
    }
}

/// The peer answers only after its second connection was refused, so the
/// refusal can't have waited for the recovery, and the one question that was
/// asked is enough.
#[tokio::test(start_paused = true)]
async fn a_second_connection_that_loses_leaves_the_recovery_alone() {
    let (mut computer, other) = (Computer::new().await, Computer::new().await);
    let open = computer.has_open_change(&other, 1);
    let epoch = other.harness.store.ledger_epoch().to_owned();
    let [winner, winner_far] = connection_between(&computer, &other, LOWER).await;
    let [loser_far, loser] = connection_between(&other, &computer, HIGHER).await;
    let (finish, finished) = oneshot::channel();
    computer.finishes(async { finished.await.unwrap() });
    let (mut winner_far, mut loser_far) = (PlayedEnd::new(winner_far), PlayedEnd::new(loser_far));

    tokio::join!(computer.gets(winner), async {
        winner_far.is_asked_about(&open).await;
        assert!(finish.send(loser).is_ok());
        loser_far.is_refused_as_duplicate().await;
        winner_far.answers(&open, &epoch, b"done").await;
    });
    assert_eq!(computer.kept(), Some(LOWER));
    assert_eq!(
        computer.knows(&open),
        ("recorded".into(), Some(b"done".to_vec()))
    );
    assert!(computer.manager.preparations.is_empty());
    assert!(timeout(secs(1), winner_far.next()).await.is_err());
    for computer in [computer, other] {
        computer.end().await;
    }
}

/// Each computer gets the other's connection while its own waits at the other
/// end for the same choice. Nobody would answer there. If each took that for
/// silence, each would keep a different one and cut off the other's.
#[tokio::test(start_paused = true)]
async fn two_computers_that_choose_at_the_same_moment_keep_the_same_connection() {
    for (dialed_by_first, dialed_by_second) in [(LOWER, HIGHER), (HIGHER, LOWER)] {
        let (mut first, mut second) = (Computer::new().await, Computer::new().await);
        let [near, far] = connection(dialed_by_first).await;
        let [other_near, other_far] = connection(dialed_by_second).await;
        first.gets(near).await;
        second.gets(other_near).await;

        let start = tokio::time::Instant::now();
        tokio::join!(first.gets(other_far), second.gets(far));
        assert_eq!((first.kept(), second.kept()), (Some(LOWER), Some(LOWER)));
        assert!(start.elapsed() < secs(1), "{:?}", start.elapsed());
        for computer in [&first, &second] {
            let kept = computer.active.as_ref().unwrap();
            assert_eq!(kept.handle.echo(secs(2), secs(2)).await, Ok(()));
        }
        for mut computer in [first, second] {
            computer.active.take().unwrap().handle.fence();
            computer.harness.cleanup();
        }
    }
}

/// A clock that the test sets.
#[derive(Default)]
struct SetClock(StdMutex<Duration>);

impl SleepClock for SetClock {
    fn now(&self) -> Duration {
        *self.0.lock().unwrap()
    }
}

/// A manager, and its session with a peer that never answers anything.
struct SilentPeer {
    harness: Harness,
    manager: ConnectionManager,
    session: ActivePeerSession,
    clock: Arc<SetClock>,
    /// The driver runs only as long as somebody can take its events.
    _events: mpsc::Receiver<SessionEvent>,
}

impl SilentPeer {
    async fn new(features: &[&str], class: DeviceClass) -> Self {
        let phone = PhoneHello::Params(params("peer", INC_B, features, 60_000));
        let mut harness = Harness::new_with_phone_hello(features, false, phone).await;
        let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
        entry.device_class = Some(class);
        harness.admission.publish_roster_entry(entry);
        let (session, events, _, _) = harness.peer_session(None, None);
        let manager = ConnectionManager::new(PeerRuntime {
            shared: Arc::clone(&session.shared),
            peer: Arc::clone(&session.peer),
            origin: PeerOrigin::StaticProfile,
            admission: Arc::clone(&harness.admission),
            mutating_lane: Arc::clone(&harness.lane),
            accepted_rx: mpsc::channel(1).1,
            control_rx: mpsc::channel(1).1,
        });
        let clock = Arc::new(SetClock::default());
        let session = ActivePeerSession {
            hub_pairing: None,
            candidate: SessionCandidate {
                connection_attempt_id_hex: None,
                initiator_pubkey: harness.peer_public,
            },
            handle: harness.handle.clone(),
            last_heard: Arc::new(LastHeard::new(clock.clone())),
            task: tokio::spawn(std::future::pending()),
            notices: mpsc::channel(1).1,
            carrier: CarrierKind::Tcp,
            negotiated: harness.negotiated.clone(),
        };
        Self {
            harness,
            manager,
            session,
            clock,
            _events: events,
        }
    }

    /// What the manager makes of the session when the peer was last heard
    /// `silent` ago, and how long it waited for that.
    async fn asked_after(&self, silent: Duration) -> (bool, Duration) {
        *self.clock.0.lock().unwrap() = silent;
        let start = tokio::time::Instant::now();
        let answers = self.manager.still_answers(&self.session).await;
        (answers, start.elapsed())
    }

    fn end(self) {
        self.session.task.abort();
        self.harness.cleanup();
    }
}

const NOW: Duration = Duration::ZERO;

#[tokio::test(start_paused = true)]
async fn a_session_that_can_be_asked_has_two_seconds_to_answer() {
    let peer = SilentPeer::new(&[FEATURE_ECHO_V1], DeviceClass::Phone).await;
    // The peer was heard this moment, and still it must answer.
    for silent in [NOW, Duration::from_secs(300)] {
        let (answers, took) = peer.asked_after(silent).await;
        assert!(!answers);
        assert!(
            (Duration::from_secs(2)..Duration::from_millis(2_100)).contains(&took),
            "{took:?}"
        );
    }
    peer.end();
}

#[tokio::test(start_paused = true)]
async fn a_session_that_cannot_be_asked_answers_if_it_was_heard_within_20_seconds() {
    let peer = SilentPeer::new(&[], DeviceClass::Phone).await;
    for (silent, expected) in [(NOW, true), (secs(20), true), (secs(21), false)] {
        assert_eq!(
            peer.asked_after(silent).await,
            (expected, NOW),
            "{silent:?}"
        );
    }
    peer.end();
}

#[tokio::test(start_paused = true)]
async fn a_computer_that_said_nothing_yet_may_still_be_choosing() {
    let peer = SilentPeer::new(&[FEATURE_ECHO_V1], DeviceClass::Computer).await;
    assert_eq!(peer.asked_after(secs(20)).await, (true, NOW));
    assert!(!peer.asked_after(secs(21)).await.0);
    // Once it spoke here, it has chosen this session, and silence means that it
    // is gone.
    *peer.clock.0.lock().unwrap() = NOW;
    peer.session.last_heard.touch();
    assert!(!peer.asked_after(secs(1)).await.0);
    peer.end();
}

const fn secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// The peer can't be asked and was heard a moment ago, so the ids decide, and
/// the older session loses. The goodbye there stands behind a frame that the
/// peer no longer takes.
#[tokio::test(start_paused = true)]
async fn a_goodbye_that_is_stuck_holds_up_the_new_session_for_two_seconds() {
    let SilentPeer {
        mut harness,
        manager,
        session,
        _events,
        ..
    } = SilentPeer::new(&[], DeviceClass::Phone).await;
    session.task.abort();
    let handle = harness.handle.clone();
    let driver = std::mem::replace(
        &mut harness.driver_task,
        tokio::spawn(std::future::pending()),
    );
    // More than the connection holds.
    handle
        .send(OutboundFrame {
            header_json: call_header(INC_B, 1, "module", None, None, None, 300_000),
            body: vec![b'x'; 8 << 20],
        })
        .await
        .unwrap();
    let older = ActivePeerSession {
        hub_pairing: None,
        candidate: SessionCandidate {
            connection_attempt_id_hex: Some("0000000000000000000000000000000b".into()),
            initiator_pubkey: harness.peer_public,
        },
        last_heard: just_heard(),
        task: tokio::spawn(async move {
            driver.await.unwrap();
            CloseReason::Stale
        }),
        ..session
    };
    let start = tokio::time::Instant::now();
    manager
        .close_replaced(older, DUPLICATE_SESSION_BYE, "a test")
        .await;
    let took = start.elapsed();
    assert!(
        (secs(2)..secs(3)).contains(&took),
        "the new session waited {took:?}"
    );
    harness.cleanup();
}

/// Computers that were paired before there were classes have none. Nobody
/// answers on their connection either while they choose.
#[tokio::test(start_paused = true)]
async fn two_computers_without_a_class_that_dial_at_once_keep_the_same_connection() {
    let (mut first, mut second) = (Computer::new().await, Computer::new().await);
    for computer in [&first, &second] {
        let entry = RosterEntry::local(LocalTrust::Verified, 2);
        assert_eq!(entry.device_class, None);
        computer.harness.admission.publish_roster_entry(entry);
    }
    let [near, far] = connection("0000000000000000000000000000000a").await;
    let [other_near, other_far] = connection("0000000000000000000000000000000b").await;
    first.gets(near).await;
    second.gets(other_near).await;
    assert!(first.kept().is_some() && second.kept().is_some());

    tokio::join!(first.gets(other_far), second.gets(far));
    assert!(first.kept().is_some());
    assert_eq!(first.kept(), second.kept());
    for mut computer in [first, second] {
        computer.active.take().unwrap().handle.fence();
        computer.harness.cleanup();
    }
}

/// These devices never dial a computer that dials them, so silence means that
/// they are gone.
#[tokio::test(start_paused = true)]
async fn a_phone_or_an_app_that_said_nothing_yet_has_to_answer() {
    for class in [DeviceClass::Phone, DeviceClass::Sim, DeviceClass::App] {
        let peer = SilentPeer::new(&[FEATURE_ECHO_V1], class).await;
        assert!(!peer.asked_after(NOW).await.0, "{class:?}");
        peer.end();
    }
}

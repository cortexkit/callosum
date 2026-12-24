// Two established sessions with one device: the older one takes part in the
// choice only while the device still answers on it. The first tests run over the
// real listener, session manager and client library.

use super::{restart_goodbye_tests::Instance, *};
use cortexkit_fed_client::{ClientCoordinator, ClientStore, LeafDialConfig, LinkStatus};
use fed_app_stdio::MemoryStore;
use fed_core::{session::FEATURE_ECHO_V1, time::SleepClock};
use std::{net::SocketAddr, sync::atomic::AtomicUsize};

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
}

impl Network {
    fn to(computer: SocketAddr, listener: TcpListener) -> Self {
        let network = Self {
            address: listener.local_addr().unwrap(),
            events: watch::channel(Event::None).0,
            stalled: Arc::new(watch::channel(false).0),
            made: Arc::default(),
            open: Arc::default(),
        };
        let (events, stalled) = (network.events.subscribe(), Arc::clone(&network.stalled));
        let (made, open) = (Arc::clone(&network.made), Arc::clone(&network.open));
        tokio::spawn(async move {
            loop {
                let (near, _) = listener.accept().await.unwrap();
                made.fetch_add(1, Ordering::SeqCst);
                let (mut events, stalled) = (events.clone(), stalled.subscribe());
                events.mark_unchanged();
                let open = Arc::clone(&open);
                tokio::spawn(async move {
                    open.fetch_add(1, Ordering::SeqCst);
                    Self::carry(near, computer, events, stalled).await;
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
    ) {
        // Long enough that two computers that dial at the same moment are both
        // under way before either connection arrives.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let Ok(mut far) = TcpStream::connect(computer).await else {
            return;
        };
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
                _ = async { tokio::join!(up, down) } => return,
                _ = events.changed() => *events.borrow(),
            }
        };
        match event {
            Event::LostForTheDialer => {
                drop(near);
                let _ = tokio::io::copy(&mut far, &mut tokio::io::sink()).await;
            }
            // Both ends stay open, and nothing is read any more.
            _ => std::future::pending().await,
        }
    }

    fn lose(&self, event: Event) {
        self.events.send_replace(event);
        self.stalled.send_replace(false);
    }
}

async fn port() -> TcpListener {
    TcpListener::bind(("127.0.0.1", 0)).await.unwrap()
}

fn paired_store(name: &str, device: PublicKey, class: DeviceClass) -> (PathBuf, Arc<FedStore>) {
    let root = temp_dir(name);
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    let mut paired = RosterEntry::local(LocalTrust::Verified, 1);
    paired.device_class = Some(class);
    store.roster_upsert(device, paired).unwrap();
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

    network.lose(Event::Lost);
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
    let mut runs = tokio::task::JoinSet::new();
    for run in 0..12 {
        runs.spawn(time_away_after_a_network_change(run % 3 == 0));
    }
    let mut results = runs.join_all().await;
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
    async fn start() -> Self {
        let keys = [(); 2].map(|()| Arc::new(DeviceKeypair::generate().unwrap()));
        let listeners = [port().await, port().await];
        let networks = [
            Network::to(listeners[0].local_addr().unwrap(), port().await),
            Network::to(listeners[1].local_addr().unwrap(), port().await),
        ];
        let mut computers = Vec::new();
        for (index, listener) in listeners.into_iter().enumerate() {
            let other = keys[1 - index].public();
            let (root, store) = paired_store("two-computers", other, DeviceClass::Computer);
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
    for _ in 0..8 {
        runs.spawn(async {
            let pair = Pair::start().await;
            let took = pair.settled().await;
            let made = [0, 1].map(|to| pair.networks[to].made.load(Ordering::SeqCst));
            pair.stop().await;
            (took, made)
        });
    }
    let mut results = runs.join_all().await;
    results.sort();
    assert!(
        results.iter().all(|(took, made)| {
            *took < Duration::from_secs(10) && made.iter().all(|made| *made > 0)
        }),
        "time until they agreed, and connections made to each: {results:?}"
    );
}

/// A laptop changes its network. The other computer isn't told.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_computers_are_connected_again_soon_after_one_changed_its_network() {
    let mut runs = tokio::task::JoinSet::new();
    for _ in 0..8 {
        runs.spawn(async {
            let pair = Pair::start().await;
            pair.settled().await;
            for network in &pair.networks {
                network.lose(Event::LostForTheDialer);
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

    fn kept(&self) -> Option<&str> {
        self.active
            .as_ref()?
            .candidate
            .connection_attempt_id_hex
            .as_deref()
    }
}

/// Each computer gets the other's connection while its own waits at the other
/// end for the same choice. Nobody would answer there. If each took that for
/// silence, each would keep a different one and cut off the other's.
#[tokio::test(start_paused = true)]
async fn two_computers_that_choose_at_the_same_moment_keep_the_same_connection() {
    const LOWER: &str = "0000000000000000000000000000000a";
    const HIGHER: &str = "0000000000000000000000000000000b";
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

/// Two computers get each other's connection at the same moment, as in
/// [`two_computers_that_choose_at_the_same_moment_keep_the_same_connection`],
/// after `prepare` has changed both.
async fn kept_after_both_dialed(prepare: impl Fn(&Computer)) -> [Option<String>; 2] {
    let (mut first, mut second) = (Computer::new().await, Computer::new().await);
    prepare(&first);
    prepare(&second);
    let [near, far] = connection("0000000000000000000000000000000a").await;
    let [other_near, other_far] = connection("0000000000000000000000000000000b").await;
    tokio::join!(first.gets(near), second.gets(other_near));
    tokio::join!(first.gets(other_far), second.gets(far));
    let kept = [&first, &second].map(|computer| computer.kept().map(str::to_owned));
    for mut computer in [first, second] {
        if let Some(session) = computer.active.take() {
            session.handle.fence();
        }
        computer.harness.cleanup();
    }
    kept
}

/// A computer that was paired before classes existed has none. Nobody answers on
/// its connection either while it chooses.
#[tokio::test(start_paused = true)]
async fn two_computers_without_a_class_that_dial_at_once_keep_the_same_connection() {
    let without_a_class = |computer: &Computer| {
        let entry = RosterEntry::local(LocalTrust::Verified, 2);
        assert_eq!(entry.device_class, None);
        computer.harness.admission.publish_roster_entry(entry);
    };
    // One connection alone is admitted, so a failure below is about the choice.
    let mut alone = Computer::new().await;
    without_a_class(&alone);
    let [near, _far] = connection("0000000000000000000000000000000c").await;
    alone.gets(near).await;
    assert!(alone.kept().is_some());
    alone.active.take().unwrap().handle.fence();
    alone.harness.cleanup();

    let kept = kept_after_both_dialed(without_a_class).await;
    assert!(
        kept[0].is_some() && kept[0] == kept[1],
        "each computer kept: {kept:?}"
    );
}

/// Each computer has sent the other one a change whose outcome it doesn't know
/// yet, so each asks about it first on the connection that it dialed.
#[tokio::test(start_paused = true)]
async fn two_computers_with_open_changes_that_dial_at_once_keep_the_same_connection() {
    let kept = kept_after_both_dialed(|computer| {
        let store = &computer.harness.store;
        let effect = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };
        store
            .send_log_intent(
                &computer.manager.peer().public_key.fingerprint(),
                "peer-incarnation",
                "peer-ledger-epoch",
                &effect,
                "remote",
                "mutate",
            )
            .unwrap();
    })
    .await;
    assert!(
        kept[0].is_some() && kept[0] == kept[1],
        "each computer kept: {kept:?}"
    );
}

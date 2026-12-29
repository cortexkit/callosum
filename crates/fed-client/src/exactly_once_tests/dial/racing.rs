//! A leaf link's addresses and the relay, tried at the same time. Everything
//! runs on in-memory streams and a paused clock, so the times are exact.

use super::*;
use crate::{
    dial::{DirectConnector, DirectStream},
    exactly_once::dial_ordinary::ordered_keys,
};
use cortexkit_fed_client::{
    control::{relay_control_channel, RelayControlReceiver},
    LeafDialConfig,
};
use fed_core::session::FEATURE_ECHO_V1;
use tokio::{io::AsyncWriteExt, time::Instant};

/// What answers at an address.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Site {
    /// Packets vanish: the connect never finishes.
    Dead,
    /// Nothing listens there.
    Refused,
    /// This device has no route there.
    NoRoute,
    /// A router says that the host doesn't answer.
    HostDown,
    /// Something accepts the connection and closes it without a word.
    Closes,
    /// Another program accepts the connection and says nothing.
    Silent,
    /// Another program accepts and answers in its own protocol.
    Foreign,
    /// The computer.
    Computer,
    /// The computer, a hundred milliseconds of travel away.
    Far,
}

/// The network around one leaf: its sites, and what was opened when.
pub(super) struct Net {
    sites: Mutex<HashMap<String, Site>>,
    pub(super) opened: Mutex<Vec<(String, Instant)>>,
    incoming: mpsc::UnboundedSender<DuplexStream>,
    /// Streams that silent sites hold open.
    held: Mutex<Vec<DuplexStream>>,
}

impl Net {
    pub(super) fn set(&self, address: &str, site: Site) {
        self.sites.lock().unwrap().insert(address.into(), site);
    }

    pub(super) fn opened_after(&self, start: Instant) -> Vec<(String, u128)> {
        let opened = self.opened.lock().unwrap();
        opened
            .iter()
            .map(|(address, at)| (address.clone(), (*at - start).as_millis()))
            .collect()
    }
}

#[async_trait::async_trait]
impl DirectConnector for Net {
    async fn connect(&self, address: &str) -> std::io::Result<DirectStream> {
        self.opened
            .lock()
            .unwrap()
            .push((address.into(), Instant::now()));
        let site = self.sites.lock().unwrap()[address];
        if site == Site::Far {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let (local, mut remote) = tokio::io::duplex(1 << 20);
        match site {
            Site::Dead => std::future::pending().await,
            Site::Refused => return Err(std::io::ErrorKind::ConnectionRefused.into()),
            Site::NoRoute => return Err(std::io::ErrorKind::NetworkUnreachable.into()),
            Site::HostDown => return Err(std::io::ErrorKind::HostUnreachable.into()),
            Site::Closes => {}
            Site::Silent => self.held.lock().unwrap().push(remote),
            Site::Foreign => {
                remote
                    .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    .await?;
                self.held.lock().unwrap().push(remote);
            }
            Site::Computer | Site::Far => self.incoming.send(remote).unwrap(),
        }
        Ok(Box::new(local))
    }
}

/// A client whose addresses lead into a [`Net`], and the computer's side.
pub(super) struct Rig {
    pub(super) store: Arc<MemoryStore>,
    pub(super) client: Arc<Client>,
    pub(super) net: Arc<Net>,
    pub(super) config: LeafDialConfig,
    pub(super) incoming: mpsc::UnboundedReceiver<DuplexStream>,
    pub(super) leaf: DeviceKeypair,
    pub(super) computer: DeviceKeypair,
}

impl Rig {
    pub(super) fn new(sites: &[(&str, Site)]) -> Self {
        Self::with_client(sites, |_| {})
    }

    pub(super) fn with_client(sites: &[(&str, Site)], change: impl FnOnce(&mut Client)) -> Self {
        Self::with_keys(sites, ordered_keys(), change)
    }

    pub(super) fn with_keys(
        sites: &[(&str, Site)],
        (leaf, computer): (DeviceKeypair, DeviceKeypair),
        change: impl FnOnce(&mut Client),
    ) -> Self {
        let store = MemoryStore::new();
        store.pin_peer(computer.public()).unwrap();
        let (send, incoming) = mpsc::unbounded_channel();
        let net = Arc::new(Net {
            sites: Mutex::default(),
            opened: Mutex::default(),
            incoming: send,
            held: Mutex::default(),
        });
        for (address, site) in sites {
            net.set(address, *site);
        }
        let mut client = Client::new(Arc::clone(&store));
        client.connector = net.clone();
        change(&mut client);
        let mut config =
            LeafDialConfig::new(Arc::new(leaf.clone()), "leaf".into(), computer.public());
        let addresses: Vec<String> = sites.iter().map(|(address, _)| (*address).into()).collect();
        config.direct = addresses.into();
        Self {
            store,
            client: Arc::new(client),
            net,
            config,
            incoming,
            leaf,
            computer,
        }
    }

    pub(super) fn with_relay(&mut self) -> RelayControlReceiver {
        let (control, requests) = relay_control_channel();
        self.config.relay = Some((control, Arc::new(self.leaf.clone())));
        requests
    }

    /// Accept the next connection up to the end of its handshake.
    pub(super) async fn authenticate(&mut self) -> (DuplexStream, NoiseSession) {
        let mut stream = timeout(GUARD, self.incoming.recv()).await.unwrap().unwrap();
        let noise = respond(
            &mut stream,
            Arc::new(self.computer.clone()),
            &[self.leaf.public()],
        )
        .await
        .unwrap();
        (stream, noise)
    }

    /// Accept the next connection as a computer of today.
    pub(super) async fn accept(&mut self) -> LeafPeer {
        self.accept_with(modern_hello()).await.0
    }

    /// Accept with this hello, and return gates that cut the computer off.
    pub(super) async fn accept_with(&mut self, params: HelloParams) -> (LeafPeer, Gate, Gate) {
        let (mut stream, mut noise) = self.authenticate().await;
        let hello = exchange_hello(&mut stream, &mut noise, &params)
            .await
            .unwrap();
        let (reads, writes) = (Gate::default(), Gate::default());
        let stream = GatedStream {
            inner: stream,
            reads: reads.clone(),
            writes: writes.clone(),
        };
        let (driver, handle, events) = SessionDriver::new(stream, noise, hello.clone(), params);
        let mut peer = LeafPeer {
            handle,
            events,
            driver: tokio::spawn(driver.run()),
            hello,
        };
        peer.empty_catalog().await;
        (peer, reads, writes)
    }

    /// Dial once while the computer accepts one connection, and return the
    /// milliseconds the dial took.
    async fn connect(&mut self) -> (LeafPeer, u128) {
        let start = Instant::now();
        let dial = tokio::spawn({
            let (client, config) = (Arc::clone(&self.client), self.config.clone());
            async move {
                let session = client.dial_leaf(&config).await;
                (session, start.elapsed().as_millis())
            }
        });
        let peer = self.accept().await;
        let (session, took) = dial.await.unwrap();
        session.unwrap();
        (peer, took)
    }
}

pub(super) fn modern_hello() -> HelloParams {
    let mut hello = serving_hello();
    hello.features.push(FEATURE_ECHO_V1.into());
    hello
}

fn addresses(count: usize) -> Vec<(&'static str, Site)> {
    ["a", "b", "c", "d", "e", "f"][..count]
        .iter()
        .map(|address| (*address, Site::Dead))
        .collect()
}

/// The app sets its version once in the configuration, and every session that
/// is dialed with it names that version.
#[tokio::test(start_paused = true)]
async fn leaf_dial_names_the_app_version_of_the_configuration() {
    let named = crate::AppVersion::new("1.1", "553").unwrap();
    for app_version in [None, Some(named)] {
        let mut rig = Rig::new(&[("good", Site::Computer)]);
        assert_eq!(rig.config.app_version, None, "nothing is sent by default");
        rig.config.app_version = app_version.clone();
        for _ in 0..2 {
            let (peer, _) = rig.connect().await;
            assert_eq!(peer.hello.peer_app_version, app_version);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn leaf_race_a_dead_first_address_costs_only_the_stagger() {
    let mut rig = Rig::new(&[("dead", Site::Dead), ("good", Site::Computer)]);
    let (_peer, took) = rig.connect().await;
    assert!((250..300).contains(&took), "connected after {took} ms");
}

#[tokio::test(start_paused = true)]
async fn leaf_race_another_program_neither_wins_nor_blocks() {
    let mut rig = Rig::new(&[("silent", Site::Silent), ("good", Site::Computer)]);
    let (_peer, took) = rig.connect().await;
    assert!((250..300).contains(&took), "connected after {took} ms");

    // One that answers at once is out at once, and the next address starts.
    let mut rig = Rig::new(&[("foreign", Site::Foreign), ("good", Site::Computer)]);
    let (_peer, took) = rig.connect().await;
    assert!(took < 50, "connected after {took} ms");
}

#[tokio::test(start_paused = true)]
async fn leaf_race_a_good_address_opens_nothing_else() {
    let mut rig = Rig::new(&[("good", Site::Far), ("spare", Site::Computer)]);
    let mut requests = rig.with_relay();
    let (_peer, took) = rig.connect().await;
    assert!((100..150).contains(&took), "connected after {took} ms");
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(requests.recv().now_or_never().is_none(), "relay requested");
    assert_eq!(rig.net.opened.lock().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn leaf_race_a_slow_hello_on_a_good_address_opens_no_relay() {
    let mut rig = Rig::new(&[("good", Site::Computer), ("spare", Site::Computer)]);
    let mut requests = rig.with_relay();
    let dial = tokio::spawn({
        let (client, config) = (Arc::clone(&rig.client), rig.config.clone());
        async move { client.dial_leaf(&config).await }
    });
    let (mut stream, mut noise) = rig.authenticate().await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let params = modern_hello();
    let hello = exchange_hello(&mut stream, &mut noise, &params)
        .await
        .unwrap();
    let (driver, _handle, _events) = SessionDriver::new(stream, noise, hello, params);
    tokio::spawn(driver.run());
    dial.await.unwrap().unwrap();
    assert!(requests.recv().now_or_never().is_none(), "relay requested");
    assert_eq!(rig.net.opened.lock().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn leaf_race_asks_for_the_relay_after_its_head_start_or_when_nothing_is_left() {
    for (site, expected) in [(Site::Dead, 500..550), (Site::Refused, 0..50)] {
        let mut rig = Rig::new(&[("a", site), ("b", site)]);
        let mut requests = rig.with_relay();
        let start = Instant::now();
        let dial = tokio::spawn({
            let (client, config) = (Arc::clone(&rig.client), rig.config.clone());
            async move { client.dial_leaf(&config).await }
        });
        let request = timeout(GUARD, requests.recv()).await.unwrap().unwrap();
        let took = start.elapsed().as_millis();
        assert!(expected.contains(&took), "relay requested after {took} ms");
        assert_eq!(request.peer, rig.computer.public());
        // A relay that can't be had leaves the last failure as the result.
        request
            .response
            .send(Err(
                cortexkit_fed_client::control::RelayControlError::Unavailable,
            ))
            .unwrap();
        assert!(matches!(
            dial.await.unwrap(),
            Err(LeafSessionError::Dial(_))
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn leaf_race_goes_on_after_the_winners_hello_is_cut() {
    let mut rig = Rig::new(&[("first", Site::Computer), ("second", Site::Computer)]);
    let dial = tokio::spawn({
        let (client, config) = (Arc::clone(&rig.client), rig.config.clone());
        async move { client.dial_leaf(&config).await }
    });
    drop(rig.authenticate().await);
    let _peer = rig.accept().await;
    dial.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn leaf_race_uses_an_attempt_that_finished_during_a_failing_hello() {
    let mut rig = Rig::new(&[("slow", Site::Computer), ("quick", Site::Computer)]);
    // The first computer holds its handshake back until the second address,
    // started 250 ms later, has won.
    let dial = tokio::spawn({
        let (client, config) = (Arc::clone(&rig.client), rig.config.clone());
        async move { client.dial_leaf(&config).await }
    });
    let mut first = timeout(GUARD, rig.incoming.recv()).await.unwrap().unwrap();
    let mut second = timeout(GUARD, rig.incoming.recv()).await.unwrap().unwrap();
    let key = Arc::new(rig.computer.clone());
    let pins = [rig.leaf.public()];
    let winner = respond(&mut second, key.clone(), &pins).await.unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    let mut noise = respond(&mut first, key, &pins).await.unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    drop((second, winner));
    let hello = exchange_hello(&mut first, &mut noise, &modern_hello())
        .await
        .unwrap();
    let (driver, _handle, _events) = SessionDriver::new(first, noise, hello, modern_hello());
    tokio::spawn(driver.run());
    dial.await.unwrap().unwrap();
    assert_eq!(rig.net.opened.lock().unwrap().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn leaf_race_runs_four_direct_attempts_at_most() {
    let rig = Rig::new(&addresses(6));
    let start = Instant::now();
    let result = rig.client.dial_leaf(&rig.config).await;
    assert!(matches!(result, Err(LeafSessionError::Dial(_))));
    let times: Vec<_> = rig
        .net
        .opened_after(start)
        .into_iter()
        .map(|(_, at)| at / 10 * 10)
        .collect();
    // Each attempt gives up after two seconds, and its place is filled at once.
    assert_eq!(times, [0, 250, 500, 750, 2000, 2250]);
}

#[tokio::test(start_paused = true)]
async fn leaf_race_without_admission_opens_no_socket() {
    let mut rig = Rig::new(&[("a", Site::Computer), ("b", Site::Computer)]);
    let mut requests = rig.with_relay();
    rig.store.state.lock().unwrap().pins.clear();
    let start = Instant::now();
    assert!(matches!(
        rig.client.dial_leaf(&rig.config).await,
        Err(LeafSessionError::NotAdmitted)
    ));
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert!(rig.net.opened.lock().unwrap().is_empty());
    assert!(requests.recv().now_or_never().is_none());
}

#[tokio::test(start_paused = true)]
async fn leaf_race_ends_when_admission_is_withdrawn_midway() {
    let rig = Rig::new(&addresses(3));
    let start = Instant::now();
    let dial = tokio::spawn({
        let (client, config) = (Arc::clone(&rig.client), rig.config.clone());
        async move { client.dial_leaf(&config).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    rig.store.state.lock().unwrap().pins.clear();
    assert!(matches!(
        dial.await.unwrap(),
        Err(LeafSessionError::NotAdmitted)
    ));
    assert!(start.elapsed() < Duration::from_millis(300));
    assert_eq!(rig.net.opened.lock().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn leaf_hello_carries_the_configured_body_limit() {
    const MIB: u64 = 1024 * 1024;
    let mut rig = Rig::new(&[("good", Site::Computer)]);
    assert_eq!(rig.config.max_body_bytes, 16 * MIB);
    for (configured, sent) in [
        (16 * MIB, 16 * MIB),
        (2 * MIB, 2 * MIB),
        (4096, 4096),
        (0, 4096),
        (u64::MAX, 16 * MIB),
    ] {
        rig.config.max_body_bytes = configured;
        let (peer, _) = rig.connect().await;
        assert_eq!(peer.hello.peer_max_body_bytes, sent);
        // The computer's own driver refuses what the phone can't take.
        if sent == 4096 {
            assert!(peer
                .handle
                .check_frame(&OutboundFrame {
                    header_json: call_frame_header(
                        ORIGIN_INCARNATION,
                        1,
                        "response",
                        false,
                        true,
                        false
                    ),
                    body: vec![0; 4097],
                })
                .is_err());
        }
    }
}

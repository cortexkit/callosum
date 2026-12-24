use super::*;
use crate::exactly_once::check_now::HandClock;
use cortexkit_fed_client::{
    control::{relay_control_channel_with_clock, RelayControlHandle},
    LinkCheck,
};
use std::{future::Future, time::Duration};
use tokio::{sync::mpsc, time::Instant};

/// Run the account engine against `script`, which gets the handle and a signal
/// for every snapshot the engine has applied.
async fn with_engine<F: Future<Output = ()>>(
    cloud: &CloudScript,
    clock: Arc<HandClock>,
    script: impl FnOnce(RelayControlHandle, mpsc::UnboundedReceiver<String>) -> F,
) {
    let stop = CancellationToken::new();
    let (registry, commits) = mpsc::unbounded_channel();
    let host = super::lifecycle::HookSignals::reporting_registry(registry);
    let renewal = cloud.renewal();
    let client = cloud.client(&host, &stop);
    let (relay, mut requests) = relay_control_channel_with_clock(clock);
    let script = async {
        script(relay, commits).await;
        stop.cancel();
    };
    timeout(GUARD, async {
        tokio::join!(client.run(&renewal, &mut requests, None), script)
    })
    .await
    .unwrap();
}

/// Accept the engine's connection and wait until it is up.
async fn connect(
    cloud: &CloudScript,
    commits: &mut mpsc::UnboundedReceiver<String>,
) -> WebSocketStream<TcpStream> {
    let mut ws = cloud.accept_hello().await;
    send_server(&mut ws, cloud.signed(cloud.snapshot())).await;
    commits.recv().await.unwrap();
    ws
}

#[tokio::test]
async fn control_check_keeps_an_answering_connection() {
    let cloud = &CloudScript::new().await;
    with_engine(cloud, Arc::default(), |relay, mut commits| async move {
        let mut ws = connect(cloud, &mut commits).await;
        // Reading the socket also answers its pings.
        tokio::select! {
            checks = async {
                (relay.check_now().await, tokio::join!(relay.check_now(), relay.check_now()))
            } => assert_eq!(checks, (LinkCheck::Kept, (LinkCheck::Kept, LinkCheck::Kept))),
            () = async { while ws.next().await.is_some() {} } => panic!("a working connection was replaced"),
        }
    })
    .await;
}

#[tokio::test]
async fn control_check_replaces_a_silent_connection() {
    let cloud = &CloudScript::new().await;
    with_engine(cloud, Arc::default(), |relay, mut commits| async move {
        let _silent = connect(cloud, &mut commits).await;
        tokio::time::pause();
        let start = Instant::now();
        assert_eq!(relay.check_now().await, LinkCheck::Dialing);
        assert_eq!(start.elapsed().as_secs(), 2);
        tokio::time::resume();
        let _next = connect(cloud, &mut commits).await;
    })
    .await;
}

#[tokio::test]
async fn control_check_replaces_a_connection_that_slept() {
    let cloud = &CloudScript::new().await;
    let clock = Arc::new(HandClock::default());
    let hand = clock.clone();
    with_engine(cloud, clock, |relay, mut commits| async move {
        let _old = connect(cloud, &mut commits).await;
        hand.sleep_for(Duration::from_secs(3_600));
        tokio::time::pause();
        let start = Instant::now();
        assert_eq!(relay.check_now().await, LinkCheck::Dialing);
        assert_eq!(
            start.elapsed(),
            Duration::ZERO,
            "a dead connection was asked"
        );
        tokio::time::resume();
        let _next = connect(cloud, &mut commits).await;
    })
    .await;
}

#[tokio::test]
async fn relay_request_outlives_a_broken_account_connection() {
    let mut cloud = CloudScript::new().await;
    if !fed_core::rdv::lower_pubkey_initiates(cloud.identity.public(), cloud.peer.public()) {
        std::mem::swap(&mut cloud.identity, &mut cloud.peer);
    }
    let cloud = &cloud;
    with_engine(cloud, Arc::default(), |relay, mut commits| async move {
        let peer = cloud.peer.public();
        let service = async {
            let mut ws = connect(cloud, &mut commits).await;
            let first = ws.next().await.unwrap().unwrap();
            assert!(first.to_text().unwrap().contains("relay_open"));
            drop(ws);
            // Whether or not the engine has noticed yet, it dials at once.
            relay.check_now().await;
            let mut ws = connect(cloud, &mut commits).await;
            let again = loop {
                if let Message::Text(text) = ws.next().await.unwrap().unwrap() {
                    break text;
                }
            };
            let ClientMessage::RelayOpen(open) = serde_json::from_str(&again).unwrap() else {
                panic!("expected relay_open");
            };
            send_server(
                &mut ws,
                ServerMessage::RelayGrant(fed_core::rdv::RelayGrant {
                    server_seq: DecimalString::from(2_u64),
                    of_seq: Some(open.seq.to_string()),
                    pipe_id: "01JTESTREAYZPJPE0000000000".into(),
                    relay_url: "wss://relay.example/v1/pipe/01JTESTREAYZPJPE0000000000".into(),
                    pipe_token: "dGVzdC10b2tlbg".into(),
                    side: fed_core::rdv::PipeSide::A,
                    peer: peer.to_hex(),
                    issued_at_ms: DecimalString::from(1_u64),
                    expires_at_ms: DecimalString::from(60_001_u64),
                }),
            )
            .await;
            ws
        };
        let request =
            crate::dial::request_leaf_relay_grant(&relay, peer, || std::future::ready(true));
        let (ticket, _ws) = tokio::join!(request, service);
        assert_eq!(ticket.unwrap().grant().peer, peer.to_hex());
    })
    .await;
}

fn delta(cloud: &CloudScript, seq: u64, change: RegistryChange, online: bool) -> ServerMessage {
    cloud.signed(SignedPayload::RegistryDelta(RegistryDelta {
        server_seq: DecimalString::from(seq),
        device: RegistryRow {
            online,
            ..cloud.row()
        },
        change,
    }))
}

/// A device comes online when its row turns from offline to online, whatever the
/// service calls the change, or when the service announces it.
#[tokio::test]
async fn the_engine_tells_waiting_links_when_a_device_comes_online() {
    let cloud = &CloudScript::new().await;
    with_engine(cloud, Arc::default(), |relay, mut commits| async move {
        let peer = cloud.peer.public();
        let mut seen = relay.look_at(&peer);
        let mut ws = connect(cloud, &mut commits).await;
        let mut seq = 1;
        for change in [RegistryChange::Online, RegistryChange::Updated] {
            for (change, online) in [
                (RegistryChange::Updated, true),
                (RegistryChange::Offline, false),
            ] {
                seq += 1;
                send_server(&mut ws, delta(cloud, seq, change, online)).await;
                commits.recv().await.unwrap();
            }
            // The engine has finished the first row when it starts the second.
            assert!(relay.came_online(peer, seen).now_or_never().is_none());
            seq += 1;
            send_server(&mut ws, delta(cloud, seq, change, true)).await;
            commits.recv().await.unwrap();
            relay.came_online(peer, seen).await;
            seen = relay.look_at(&peer);
        }

        // After a restart of the service, a device can be announced that is
        // still listed as online.
        seq += 1;
        send_server(&mut ws, delta(cloud, seq, RegistryChange::Online, true)).await;
        commits.recv().await.unwrap();
        relay.came_online(peer, seen).await;

        // Then it goes offline, and the next connection's device list says that
        // it is back.
        seq += 1;
        send_server(&mut ws, delta(cloud, seq, RegistryChange::Offline, false)).await;
        seq += 1;
        send_server(&mut ws, delta(cloud, seq, RegistryChange::Updated, false)).await;
        commits.recv().await.unwrap();
        commits.recv().await.unwrap();
        let seen = relay.look_at(&peer);
        drop(ws);
        let _next = connect(cloud, &mut commits).await;
        relay.came_online(peer, seen).await;
    })
    .await;
}

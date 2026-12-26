//! What a link says about its computer. Everything but the end of an account
//! runs on in-memory streams and a paused clock, so the times are exact.

use super::{
    check_now::HandClock,
    dial_ordinary::{ordered_keys, seed_leaf_recovery, ticket_for},
    racing::{modern_hello, Rig, Site},
    *,
};
use cortexkit_fed_client::{
    control::{relay_control_channel, RelayControlError},
    renewal::TerminalReason,
    AwayReason, LeafDialConfig, LinkCheck, LinkStatus, OlderSide, ReconnectingSession,
};
use fed_core::{
    frame::{encode_frame, HelloAnnouncement},
    rdv::PipeSide,
    session::{encode_hello, RECIPIENT_TOMBSTONED_BYE},
};
use futures_util::SinkExt;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::{net::TcpListener, time::Instant};
use tokio_tungstenite::{
    accept_async,
    tungstenite::{
        protocol::{frame::coding::CloseCode, CloseFrame},
        Message,
    },
};

type Link = ReconnectingSession<MemoryStore>;

const RESTARTING: LinkStatus = LinkStatus::Away(AwayReason::Restarting);
const NOT_ANSWERING: LinkStatus = LinkStatus::Away(AwayReason::NotAnswering);
const REMOVED: LinkStatus = LinkStatus::Away(AwayReason::RemovedByComputer);

/// The next status after `seen`. The limit is simulated time.
async fn next(link: &Link, seen: &LinkStatus) -> LinkStatus {
    timeout(Duration::from_secs(300), link.wait_for_status_change(seen))
        .await
        .expect("the status never changed")
}

/// A link that is connected, and the computer's side of its session.
async fn connected(rig: &mut Rig) -> (Link, LeafPeer) {
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    assert_eq!(link.status(), LinkStatus::Connecting);
    let peer = rig.accept().await;
    assert_eq!(
        next(&link, &LinkStatus::Connecting).await,
        LinkStatus::Connected
    );
    (link, peer)
}

/// The first reason the link gives when its first round has failed.
async fn first_reason(rig: &Rig) -> AwayReason {
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    match next(&link, &LinkStatus::Connecting).await {
        LinkStatus::Away(reason) => reason,
        status => panic!("expected a reason, got {status:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn a_failed_round_names_its_most_telling_reason() {
    use AwayReason::*;
    let cases: [(&[Site], AwayReason); 12] = [
        (&[], NotAnswering),
        (&[Site::Refused], NotAnswering),
        (&[Site::Dead], NotAnswering),
        (&[Site::Silent], NotAnswering),
        (&[Site::Foreign], NotAnswering),
        // A computer that is off looks like this from its own network.
        (&[Site::HostDown], NotAnswering),
        (&[Site::NoRoute], NoNetwork),
        (&[Site::NoRoute, Site::NoRoute], NoNetwork),
        (&[Site::NoRoute, Site::Refused], NotAnswering),
        (&[Site::Closes], ClosedWithoutAnswer),
        (&[Site::Closes, Site::Dead], ClosedWithoutAnswer),
        (&[Site::Refused, Site::Closes], ClosedWithoutAnswer),
    ];
    for (sites, expected) in cases {
        let named: Vec<_> = ["a", "b"].into_iter().zip(sites.iter().copied()).collect();
        let reason = first_reason(&Rig::new(&named)).await;
        assert_eq!(
            reason,
            expected,
            "case {:?}",
            cases.iter().position(|case| case.0 == sites)
        );
    }
}

/// The computer proves its key and then drops the connection, beside a second
/// address with another failure.
#[tokio::test(start_paused = true)]
async fn a_failed_setup_ranks_between_a_silent_close_and_no_answer() {
    for (other, expected) in [
        (Site::Refused, AwayReason::Failed),
        (Site::Closes, AwayReason::ClosedWithoutAnswer),
    ] {
        let mut rig = Rig::new(&[("computer", Site::Computer), ("other", other)]);
        let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
        drop(rig.authenticate().await);
        assert_eq!(
            next(&link, &LinkStatus::Connecting).await,
            LinkStatus::Away(expected)
        );
    }
}

/// The computer proves its key, and its hello has no version of this library's.
#[tokio::test(start_paused = true)]
async fn a_missing_common_version_says_who_is_older() {
    for (theirs, older) in [(2, OlderSide::Us), (0, OlderSide::Them)] {
        // The other address closes without a word, which says less.
        let mut rig = Rig::new(&[("computer", Site::Computer), ("other", Site::Closes)]);
        let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
        let (mut stream, mut noise) = rig.authenticate().await;
        let hello = encode_hello(&modern_hello(), &HelloAnnouncement::default());
        let mut hello: serde_json::Value = serde_json::from_slice(&hello).unwrap();
        hello["versions"] = serde_json::json!([theirs]);
        let frame = encode_frame(&serde_json::to_vec(&hello).unwrap(), &[]).unwrap();
        noise.send_chunk(&mut stream, &frame).await.unwrap();
        assert_eq!(
            next(&link, &LinkStatus::Connecting).await,
            LinkStatus::Away(AwayReason::NoCommonVersion(older))
        );
    }
}

/// Without a network the account connection is down as well, and the relay
/// can't be asked. An account connection that is up proves that there is one.
#[tokio::test(start_paused = true)]
async fn no_network_needs_a_missing_route_and_no_account_connection() {
    let cases = [
        (Some(Site::NoRoute), false, AwayReason::NoNetwork),
        (Some(Site::NoRoute), true, AwayReason::NotAnswering),
        (Some(Site::Refused), false, AwayReason::AccountUnreachable),
        (None, false, AwayReason::AccountUnreachable),
    ];
    for (site, account_connected, expected) in cases {
        let sites: Vec<_> = site.map(|site| ("home", site)).into_iter().collect();
        let mut rig = Rig::new(&sites);
        let mut requests = rig.with_relay();
        if account_connected {
            requests.mark_connected();
        }
        // Without an account connection nobody takes the request.
        let service = tokio::spawn(async move {
            if !account_connected {
                std::future::pending::<()>().await;
            }
            while let Some(request) = requests.recv().await {
                let _ = request.response.send(Err(RelayControlError::Refused {
                    code: "peer_offline".into(),
                    message: String::new(),
                    retry_after_ms: None,
                }));
            }
        });
        assert_eq!(first_reason(&rig).await, expected);
        service.abort();
    }

    // The device with the higher key never opens a relay, but its account
    // connection proves the network all the same.
    let mut rig = Rig::new(&[("home", Site::NoRoute)]);
    let (control, requests) = relay_control_channel();
    requests.mark_connected();
    let (computer, leaf) = ordered_keys();
    rig.store.pin_peer(computer.public()).unwrap();
    rig.config = LeafDialConfig::new(Arc::new(leaf.clone()), "leaf".into(), computer.public());
    rig.config.direct = vec!["home".into()].into();
    rig.config.relay = Some((control, Arc::new(leaf)));
    assert_eq!(first_reason(&rig).await, AwayReason::NotAnswering);
}

#[tokio::test(start_paused = true)]
async fn a_missing_pairing_is_named_only_if_the_store_says_so() {
    let rig = Rig::new(&[("home", Site::Computer)]);
    rig.store.state.lock().unwrap().pins.clear();
    assert_eq!(first_reason(&rig).await, AwayReason::NotPaired);

    let rig = Rig::new(&[("home", Site::Computer)]);
    let computer = rig.computer.public();
    rig.store.state.lock().unwrap().remove_for_good(computer);
    assert_eq!(first_reason(&rig).await, AwayReason::NotPaired);

    // An app would offer to pair again, so an unreadable store must not look
    // like a missing pairing.
    let rig = Rig::new(&[("home", Site::Computer)]);
    rig.store.state.lock().unwrap().tombstone_lookup_failed = true;
    assert_eq!(first_reason(&rig).await, AwayReason::Failed);
}

#[tokio::test(start_paused = true)]
async fn a_session_that_ends_shows_connecting_until_a_round_fails() {
    let mut rig = Rig::new(&[("home", Site::Computer)]);
    let (link, peer) = connected(&mut rig).await;
    // A short cut never looks like an absence.
    peer.handle.fence();
    assert_eq!(
        next(&link, &LinkStatus::Connected).await,
        LinkStatus::Connecting
    );
    let peer = rig.accept().await;
    assert_eq!(
        next(&link, &LinkStatus::Connecting).await,
        LinkStatus::Connected
    );

    // An ordinary goodbye announces no restart.
    rig.net.set("home", Site::Refused);
    peer.handle.bye("fed_shutdown").await.unwrap();
    assert_eq!(
        next(&link, &LinkStatus::Connected).await,
        LinkStatus::Connecting
    );
    assert_eq!(next(&link, &LinkStatus::Connecting).await, NOT_ANSWERING);
}

#[tokio::test(start_paused = true)]
async fn the_reason_stays_while_the_app_hurries_the_link() {
    let mut rig = Rig::new(&[("home", Site::Refused), ("new", Site::Far)]);
    rig.config.direct = vec!["home".into()].into();
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    assert_eq!(next(&link, &LinkStatus::Connecting).await, NOT_ANSWERING);

    // Another round begins at once. It says nothing new until it ends.
    rig.net.set("home", Site::Dead);
    let mut waiting = Box::pin(link.wait_for_status_change(&NOT_ANSWERING));
    assert!(waiting.as_mut().now_or_never().is_none());
    assert_eq!(link.check_now().await, LinkCheck::Dialing);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(link.status(), NOT_ANSWERING);
    link.update_direct_candidates(vec!["new".into()].into());
    assert_eq!(link.status(), NOT_ANSWERING);
    let _peer = rig.accept().await;
    assert_eq!(waiting.await, LinkStatus::Connected);
}

#[tokio::test(start_paused = true)]
async fn a_session_that_check_now_replaces_shows_connecting() {
    let mut rig = Rig::new(&[("home", Site::Computer)]);
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    let (_peer, reads, writes) = rig.accept_with(modern_hello()).await;
    assert_eq!(
        next(&link, &LinkStatus::Connecting).await,
        LinkStatus::Connected
    );
    reads.close();
    writes.close();
    assert_eq!(link.check_now().await, LinkCheck::Dialing);
    assert_eq!(
        next(&link, &LinkStatus::Connected).await,
        LinkStatus::Connecting
    );
    let _successor = rig.accept().await;
    assert_eq!(
        next(&link, &LinkStatus::Connecting).await,
        LinkStatus::Connected
    );
}

#[tokio::test(start_paused = true)]
async fn a_restart_shows_at_once_and_for_a_minute_at_most() {
    let mut rig = Rig::new(&[("home", Site::Computer)]);
    let (link, peer) = connected(&mut rig).await;
    rig.net.set("home", Site::Refused);
    let start = Instant::now();
    peer.handle.bye_restarting().await.unwrap();
    // Not `Connecting` first: that would be a change of its own.
    assert_eq!(next(&link, &LinkStatus::Connected).await, RESTARTING);
    assert!(start.elapsed() < Duration::from_millis(50));

    assert_eq!(next(&link, &RESTARTING).await, NOT_ANSWERING);
    let took = start.elapsed();
    assert!(
        (60_000..60_050).contains(&took.as_millis()),
        "shown for {took:?}"
    );
    let dials: Vec<_> = rig
        .net
        .opened_after(start - Duration::from_secs(1))
        .into_iter()
        .map(|(_, at)| at)
        .skip(1)
        .collect();
    assert!((29..=30).contains(&dials.len()), "{dials:?}");
    assert!(
        dials
            .windows(2)
            .all(|pair| (2000..2010).contains(&(pair[1] - pair[0]))),
        "{dials:?}"
    );
}

/// The minute ends on time, also while the link waits and no round begins or
/// fails.
#[tokio::test(start_paused = true)]
async fn a_restart_ends_on_time_while_nothing_else_happens() {
    let mut rig = Rig::new(&[("home", Site::Computer), ("other", Site::Dead)]);
    let (link, peer) = connected(&mut rig).await;
    // Every round now takes 2.25 seconds, so the minute ends within a wait.
    rig.net.set("home", Site::Dead);
    let start = Instant::now();
    peer.handle.bye_restarting().await.unwrap();
    assert_eq!(next(&link, &LinkStatus::Connected).await, RESTARTING);
    tokio::time::sleep_until(start + Duration::from_millis(59_700)).await;
    let rounds = rig.net.opened.lock().unwrap().len();
    assert_eq!(next(&link, &RESTARTING).await, NOT_ANSWERING);
    let took = start.elapsed();
    assert!(
        (60_000..60_050).contains(&took.as_millis()),
        "shown for {took:?}"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(rig.net.opened.lock().unwrap().len(), rounds);
}

#[tokio::test(start_paused = true)]
async fn a_connection_ends_the_restart_for_good() {
    let mut rig = Rig::new(&[("home", Site::Computer)]);
    let (link, peer) = connected(&mut rig).await;
    peer.handle.bye_restarting().await.unwrap();
    assert_eq!(next(&link, &LinkStatus::Connected).await, RESTARTING);
    let peer = rig.accept().await;
    assert_eq!(next(&link, &RESTARTING).await, LinkStatus::Connected);
    peer.handle.fence();
    assert_eq!(
        next(&link, &LinkStatus::Connected).await,
        LinkStatus::Connecting
    );

    // The first restart's minute must not cut a later one short.
    let peer = rig.accept().await;
    assert_eq!(
        next(&link, &LinkStatus::Connecting).await,
        LinkStatus::Connected
    );
    tokio::time::sleep(Duration::from_secs(30)).await;
    rig.net.set("home", Site::Refused);
    let start = Instant::now();
    peer.handle.bye_restarting().await.unwrap();
    assert_eq!(next(&link, &LinkStatus::Connected).await, RESTARTING);
    assert_eq!(next(&link, &RESTARTING).await, NOT_ANSWERING);
    assert!(start.elapsed() >= Duration::from_secs(60));
}

/// A device that slept has no use for an announcement from hours ago, even if
/// its timers stood still meanwhile.
#[tokio::test(start_paused = true)]
async fn sleep_counts_towards_the_minute_of_a_restart() {
    let clock = Arc::new(HandClock::default());
    let mut rig = Rig::with_client(&[("home", Site::Computer)], |client| {
        client.sleep_clock = clock.clone();
    });
    let (link, peer) = connected(&mut rig).await;
    rig.net.set("home", Site::Refused);
    let start = Instant::now();
    peer.handle.bye_restarting().await.unwrap();
    assert_eq!(next(&link, &LinkStatus::Connected).await, RESTARTING);
    clock.sleep_for(Duration::from_secs(3600));
    assert_eq!(next(&link, &RESTARTING).await, NOT_ANSWERING);
    assert!(start.elapsed() < Duration::from_secs(3));
}

/// The computer can say goodbye while this device still asks it about an
/// earlier change, before the session counts as connected.
#[tokio::test(start_paused = true)]
async fn a_restart_during_the_setup_of_a_session_counts_too() {
    let mut rig = Rig::new(&[("home", Site::Computer)]);
    let effect = seed_leaf_recovery(&rig.client, rig.computer.public()).await;
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    let mut peer = rig.accept().await;
    assert!(
        matches!(peer.next_frame().await.header, FedHeader::EffectStatus { effect: asked } if asked == effect)
    );
    assert_eq!(link.status(), LinkStatus::Connecting);
    peer.handle.bye_restarting().await.unwrap();
    assert_eq!(next(&link, &LinkStatus::Connecting).await, RESTARTING);
}

/// An unpaired device goes on dialling, and the computer closes each attempt
/// without a word. What the computer said once explains that better.
#[tokio::test(start_paused = true)]
async fn an_ended_pairing_stays_the_reason_until_there_is_a_connection() {
    const NO_NETWORK: LinkStatus = LinkStatus::Away(AwayReason::NoNetwork);
    let mut rig = Rig::new(&[("home", Site::Computer)]);
    let (link, peer) = connected(&mut rig).await;
    rig.net.set("home", Site::Closes);
    peer.handle.bye(RECIPIENT_TOMBSTONED_BYE).await.unwrap();
    assert_eq!(next(&link, &LinkStatus::Connected).await, REMOVED);
    for site in [Site::Closes, Site::Refused] {
        rig.net.set("home", site);
        let rounds = rig.net.opened.lock().unwrap().len();
        // The pauses between attempts grow to a minute, so two fit in here.
        tokio::time::sleep(Duration::from_secs(150)).await;
        assert!(rig.net.opened.lock().unwrap().len() > rounds + 1);
        assert_eq!(link.status(), REMOVED, "{site:?}");
    }

    rig.net.set("home", Site::NoRoute);
    assert_eq!(next(&link, &REMOVED).await, NO_NETWORK);
    rig.net.set("home", Site::Refused);
    assert_eq!(next(&link, &NO_NETWORK).await, REMOVED);

    // Paired again: the next absence has nothing to do with the old removal.
    // The person opens the app, so it asks at once.
    rig.net.set("home", Site::Computer);
    assert_eq!(link.check_now().await, LinkCheck::Dialing);
    let peer = rig.accept().await;
    assert_eq!(next(&link, &REMOVED).await, LinkStatus::Connected);
    rig.net.set("home", Site::Refused);
    peer.handle.fence();
    assert_eq!(
        next(&link, &LinkStatus::Connected).await,
        LinkStatus::Connecting
    );
    assert_eq!(next(&link, &LinkStatus::Connecting).await, NOT_ANSWERING);
}

/// The person can unpair the device while it connects, here while it still asks
/// about an earlier change.
#[tokio::test(start_paused = true)]
async fn a_pairing_that_ends_during_the_setup_of_a_session_counts_too() {
    let mut rig = Rig::new(&[("home", Site::Computer)]);
    seed_leaf_recovery(&rig.client, rig.computer.public()).await;
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    let mut peer = rig.accept().await;
    assert!(matches!(
        peer.next_frame().await.header,
        FedHeader::EffectStatus { .. }
    ));
    peer.handle.bye(RECIPIENT_TOMBSTONED_BYE).await.unwrap();
    assert_eq!(next(&link, &LinkStatus::Connecting).await, REMOVED);
}

#[tokio::test(start_paused = true)]
async fn a_dropped_wait_loses_no_change() {
    let mut rig = Rig::new(&[("home", Site::Computer)]);
    let (link, peer) = connected(&mut rig).await;
    let seen = LinkStatus::Connected;
    for _ in 0..3 {
        assert!(link.wait_for_status_change(&seen).now_or_never().is_none());
    }
    // Nobody waits while it changes.
    rig.net.set("home", Site::Refused);
    peer.handle.fence();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        link.wait_for_status_change(&seen).now_or_never(),
        Some(NOT_ANSWERING)
    );
}

fn is_goodbye(reason: &Option<CloseReason>) -> bool {
    matches!(reason, Some(CloseReason::PeerBye { code }) if code == "fed_shutdown")
}

/// An app that only drops its link has left on purpose, too, even if it still
/// holds a session of the link.
#[tokio::test(start_paused = true)]
async fn dropping_the_last_handle_says_goodbye() {
    let mut rig = Rig::new(&[("home", Site::Computer)]);
    let (link, mut peer) = connected(&mut rig).await;
    let session = link.session().await.unwrap();
    drop(link);
    let reason = peer_close_reason(&mut peer).await;
    assert!(is_goodbye(&reason), "the computer saw {reason:?}");
    assert!(matches!(
        session.wait_for_catalog_change(Some(u64::MAX)).await,
        Err(OriginCallError::SessionClosed)
    ));
}

#[tokio::test(start_paused = true)]
async fn close_stops_the_link_for_all_handles_and_waits_for_the_goodbye() {
    let mut rig = Rig::new(&[("home", Site::Computer)]);
    let (link, mut peer) = connected(&mut rig).await;
    let other = link.clone();
    link.close().await;
    let reason = peer_close_reason(&mut peer).await;
    assert!(is_goodbye(&reason), "the computer saw {reason:?}");
    assert_eq!(other.status(), LinkStatus::Stopped);
    assert_eq!(other.check_now().await, LinkCheck::Ended);
    assert!(matches!(
        other.session().await,
        Err(CoordinatorError::Stopped)
    ));
    // Nothing is left to wait for.
    other.close().await;

    // The coordinator goes on, and a new link to the same computer connects.
    connected(&mut rig).await;
}

#[tokio::test(start_paused = true)]
async fn a_stopped_library_says_so_and_changes_no_more() {
    let mut rig = Rig::new(&[("home", Site::Computer)]);
    let (link, _peer) = connected(&mut rig).await;
    let other = link.clone();
    let waiting =
        tokio::spawn(async move { other.wait_for_status_change(&LinkStatus::Connected).await });
    link.shutdown().await;
    assert_eq!(waiting.await.unwrap(), LinkStatus::Stopped);
    assert_eq!(link.status(), LinkStatus::Stopped);
    assert!(timeout(
        Duration::from_secs(300),
        link.wait_for_status_change(&LinkStatus::Stopped)
    )
    .await
    .is_err());
}

/// Over a real relay socket, because only its close code says that the account
/// is gone.
#[tokio::test]
async fn a_link_that_ended_for_good_gives_the_terminal_reason() {
    let store = MemoryStore::new();
    let client = Arc::new(Client::new(Arc::clone(&store)));
    let (leaf, computer) = ordered_keys();
    store.pin_peer(computer.public()).unwrap();
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (control, mut requests) = relay_control_channel();
    let mut config = LeafDialConfig::new(Arc::new(leaf.clone()), "leaf".into(), computer.public());
    config.relay = Some((control, Arc::new(leaf)));
    let link = client.reconnect_leaf(config).unwrap();
    let request = requests.recv().await.unwrap();
    let _ = request
        .response
        .send(Ok(ticket_for(&relay, computer.public(), PipeSide::A)));
    let (tcp, _) = relay.accept().await.unwrap();
    let mut pipe = accept_async(tcp).await.unwrap();
    pipe.send(Message::Close(Some(CloseFrame {
        code: CloseCode::from(4011),
        reason: "account_deleted".into(),
    })))
    .await
    .unwrap();

    let ended = LinkStatus::Ended(TerminalReason::AccountDeleted);
    let status = timeout(GUARD, link.wait_for_status_change(&LinkStatus::Connecting));
    assert_eq!(status.await.unwrap(), ended);
    assert!(matches!(
        link.session().await,
        Err(CoordinatorError::Terminal(TerminalReason::AccountDeleted))
    ));
    // Its task is gone, but stopping the library is still a change.
    let mut waiting = Box::pin(link.wait_for_status_change(&ended));
    assert!(waiting.as_mut().now_or_never().is_none());
    link.shutdown().await;
    assert_eq!(timeout(GUARD, waiting).await.unwrap(), LinkStatus::Stopped);
}

/// Counts every log line of the library that this thread writes about a link's
/// attempts.
#[derive(Clone, Default)]
struct LinkLines(Arc<AtomicU64>);

impl LinkLines {
    fn count(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl tracing::Subscriber for LinkLines {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target() == "fed_client"
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, _: &tracing::Event<'_>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test(start_paused = true)]
async fn the_log_gets_a_line_for_each_new_reason_and_none_for_each_attempt() {
    let lines = LinkLines::default();
    let _logging = tracing::subscriber::set_default(lines.clone());
    // With only one subscriber in the process, tracing keeps the answer of the
    // first thread that reaches a log line for all threads. Another test
    // without a subscriber could switch the line off. A second one prevents it.
    let _second = tracing::Dispatch::new(lines.clone());

    let rig = Rig::new(&[("home", Site::Refused)]);
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    assert_eq!(next(&link, &LinkStatus::Connecting).await, NOT_ANSWERING);
    assert_eq!(lines.count(), 1);
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert!(rig.net.opened.lock().unwrap().len() > 10);
    assert_eq!(lines.count(), 1);

    rig.net.set("home", Site::Closes);
    let closed = LinkStatus::Away(AwayReason::ClosedWithoutAnswer);
    assert_eq!(next(&link, &NOT_ANSWERING).await, closed);
    assert_eq!(lines.count(), 2);
}

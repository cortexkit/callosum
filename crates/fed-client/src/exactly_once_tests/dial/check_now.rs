//! An app asking whether its link to a computer still works. Everything runs
//! on in-memory streams and a paused clock, so the times are exact.

use super::{
    racing::{modern_hello, Rig, Site},
    *,
};
use cortexkit_fed_client::{
    control::RelayControlReceiver, LeafDialConfig, LinkCheck, ReconnectingSession,
};
use fed_core::time::SleepClock;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::time::Instant;

const MUTATING_CATALOG: &[u8] = br#"{"modules":[{"module_id":"remote","management":{"operations":[{"name":"put","kind":"mutate"}]}}]}"#;

/// A sleep-counting clock the test moves by hand.
#[derive(Default)]
pub(super) struct HandClock(AtomicU64);

impl HandClock {
    pub(super) fn sleep_for(&self, time: Duration) {
        self.0.fetch_add(time.as_millis() as u64, Ordering::SeqCst);
    }
}

impl SleepClock for HandClock {
    fn now(&self) -> Duration {
        Duration::from_millis(self.0.load(Ordering::SeqCst))
    }
}

/// Start a change on the link's session and wait until the computer has it.
async fn start_change(
    client: &Arc<Client>,
    session: &OriginSession,
    peer: &mut LeafPeer,
) -> (
    EffectRef,
    JoinHandle<Result<(Terminal, MutationVerdict), OriginCallError>>,
) {
    session.apply_catalog(10, MUTATING_CATALOG).unwrap();
    let (client, session) = (Arc::clone(client), session.clone());
    let change = tokio::spawn(async move {
        client
            .call_mutating_with_verdict(
                &session,
                "remote",
                OriginRequest::Unary {
                    surface: CallSurface::Management,
                    body: br#"{"method":"put","params":{}}"#.to_vec(),
                },
                in_turn(),
                ORIGIN_DEADLINE_MS,
            )
            .await
    });
    let FedHeader::Call { effect, .. } = peer.next_frame().await.header else {
        panic!("expected the change on the wire");
    };
    (effect, change)
}

async fn session(link: &ReconnectingSession<MemoryStore>) -> OriginSession {
    timeout(GUARD, link.session()).await.unwrap().unwrap()
}

#[tokio::test(start_paused = true)]
async fn check_now_keeps_an_answering_session_and_its_running_call() {
    let mut rig = Rig::new(&[("good", Site::Computer)]);
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    let mut peer = rig.accept().await;
    let current = session(&link).await;
    let (effect, change) = start_change(&rig.client, &current, &mut peer).await;

    let start = Instant::now();
    for _ in 0..3 {
        assert_eq!(link.check_now().await, LinkCheck::Kept);
    }
    assert!(start.elapsed() < Duration::from_millis(100));
    assert!(!change.is_finished());

    peer.handle
        .send(OutboundFrame {
            header_json: call_frame_header(
                &effect.incarnation,
                effect.seq,
                "response",
                false,
                true,
                false,
            ),
            body: b"{}".to_vec(),
        })
        .await
        .unwrap();
    let (_, verdict) = change.await.unwrap().unwrap();
    assert_eq!(verdict, MutationVerdict::Ran);
    assert_eq!(rig.net.opened.lock().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn check_now_replaces_a_silent_session_and_reconciles_its_change() {
    let mut rig = Rig::new(&[("good", Site::Computer)]);
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    let (mut peer, reads, writes) = rig.accept_with(modern_hello()).await;
    let current = session(&link).await;
    let (effect, change) = start_change(&rig.client, &current, &mut peer).await;
    reads.close();
    writes.close();

    // Calls made while the check runs join it.
    let start = Instant::now();
    let other = link.clone();
    let (first, second) = tokio::join!(link.check_now(), async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        other.check_now().await
    });
    assert_eq!((first, second), (LinkCheck::Dialing, LinkCheck::Dialing));
    let took = start.elapsed().as_millis();
    assert!((1500..1600).contains(&took), "gave up after {took} ms");
    assert!(matches!(
        row_state(&rig.client, effect.clone()).await,
        SendLogState::Unsettled
    ));

    // The reconnect starts at once and asks about the change instead of
    // sending it again.
    let mut successor = rig.accept().await;
    assert!(start.elapsed() < Duration::from_millis(1700));
    assert!(
        matches!(successor.next_frame().await.header, FedHeader::EffectStatus { effect: asked } if asked == effect)
    );
    let answer = effect_status_result_header(
        &effect.incarnation,
        effect.seq,
        EPOCH,
        EffectStatusKind::Recorded,
        Some(CallFrameKind::Response),
        false,
        true,
    );
    successor
        .handle
        .send(OutboundFrame {
            header_json: answer,
            body: b"{}".to_vec(),
        })
        .await
        .unwrap();
    session(&link).await;
    assert!(matches!(
        row_state(&rig.client, effect).await,
        SendLogState::Recorded { .. }
    ));
    let (_, verdict) = change.await.unwrap().unwrap();
    assert_eq!(verdict, MutationVerdict::Ran);
    tokio::time::sleep(Duration::from_secs(1)).await;
    while let Ok(event) = successor.events.try_recv() {
        assert!(
            !matches!(
                event,
                SessionEvent::Frame(FedFrame {
                    header: FedHeader::Call { .. },
                    ..
                })
            ),
            "the change was sent twice"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn check_now_replaces_the_session_of_a_computer_that_cannot_answer() {
    let mut rig = Rig::new(&[("good", Site::Computer)]);
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    let _old = rig.accept_with(serving_hello()).await;
    session(&link).await;
    let start = Instant::now();
    assert_eq!(link.check_now().await, LinkCheck::Dialing);
    let _new = rig.accept_with(serving_hello()).await;
    session(&link).await;
    assert!(start.elapsed() < Duration::from_millis(100));
}

#[tokio::test(start_paused = true)]
async fn check_now_replaces_a_session_that_slept_past_the_staleness_window() {
    let clock = Arc::new(HandClock::default());
    let mut rig = Rig::with_client(&[("good", Site::Computer)], |client| {
        client.sleep_clock = clock.clone();
    });
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    let (_peer, _, _) = rig.accept_with(modern_hello()).await;
    session(&link).await;
    let window = Duration::from_millis(3 * fed_core::profile::MAX_KEEPALIVE_MS);

    // Within the window the computer is asked, and it answers.
    clock.sleep_for(window);
    assert_eq!(link.check_now().await, LinkCheck::Kept);
    // The answer was itself a sign of life.
    clock.sleep_for(window);
    assert_eq!(link.check_now().await, LinkCheck::Kept);

    // Past it, the computer has ended the session, even though this one
    // would still answer.
    clock.sleep_for(window + Duration::from_millis(1));
    let start = Instant::now();
    assert_eq!(link.check_now().await, LinkCheck::Dialing);
    assert_eq!(start.elapsed(), Duration::ZERO);
    let _successor = rig.accept().await;
    session(&link).await;
}

#[tokio::test(start_paused = true)]
async fn check_now_ends_the_backoff_of_a_waiting_link() {
    let mut rig = Rig::new(&[("home", Site::Refused)]);
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    // After a minute of failures the link waits much longer than a second.
    tokio::time::sleep(Duration::from_secs(60)).await;
    let failures = rig.net.opened.lock().unwrap().len();
    rig.net.set("home", Site::Computer);
    let start = Instant::now();
    assert_eq!(link.check_now().await, LinkCheck::Dialing);
    let _peer = rig.accept().await;
    session(&link).await;
    assert!(start.elapsed() < Duration::from_millis(50));
    assert_eq!(rig.net.opened.lock().unwrap().len(), failures + 1);
}

#[tokio::test(start_paused = true)]
async fn check_now_finishes_when_its_caller_goes_away() {
    let mut rig = Rig::new(&[("good", Site::Computer)]);
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    let (_peer, reads, writes) = rig.accept_with(modern_hello()).await;
    session(&link).await;
    reads.close();
    writes.close();
    assert!(link.check_now().now_or_never().is_none());
    let _successor = rig.accept().await;
    session(&link).await;

    link.shutdown().await;
    assert_eq!(link.check_now().await, LinkCheck::Ended);
}

/// A connected link, and the computer's end of it to play by hand.
async fn connected_by_hand() -> (
    Rig,
    ReconnectingSession<MemoryStore>,
    DuplexStream,
    NoiseSession,
) {
    let mut rig = Rig::new(&[("good", Site::Computer)]);
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    let (mut stream, mut noise) = rig.authenticate().await;
    let mut hello = modern_hello();
    hello.max_body_bytes = 8 << 20;
    exchange_hello(&mut stream, &mut noise, &hello)
        .await
        .unwrap();
    session(&link).await;
    (rig, link, stream, noise)
}

/// Check the link while the computer sends a part of a large reply after each
/// of these pauses, and return the result and how long the check took.
async fn check_while_a_reply_arrives(
    pauses: impl IntoIterator<Item = u64>,
) -> (LinkCheck, Duration) {
    let (_rig, link, mut stream, mut noise) = connected_by_hand().await;
    let start = Instant::now();
    let check = tokio::spawn(async move { (link.check_now().await, start.elapsed()) });
    let header = call_frame_header(ORIGIN_INCARNATION, 1, "response", true, true, false);
    let wire = encode_frame(&header, &vec![7; 1 << 20]).unwrap();
    for (part, pause) in wire.chunks(60 * 1024).zip(pauses) {
        tokio::time::sleep(Duration::from_secs(pause)).await;
        if check.is_finished() {
            break;
        }
        noise.send_all(&mut stream, part).await.unwrap();
    }
    check.await.unwrap()
}

fn assert_took(took: Duration, seconds: u64) {
    let expected = Duration::from_secs(seconds);
    assert!(
        took >= expected && took < expected + Duration::from_millis(50),
        "took {took:?} instead of {expected:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn check_now_keeps_a_session_on_which_a_large_reply_still_arrives() {
    let (result, took) = check_while_a_reply_arrives([1; 15]).await;
    assert_eq!(result, LinkCheck::Kept);
    assert_took(took, 10);
    // On a very slow connection a record takes seconds.
    let (result, took) = check_while_a_reply_arrives([1, 4, 4, 4]).await;
    assert_eq!(result, LinkCheck::Kept);
    assert_took(took, 10);
}

#[tokio::test(start_paused = true)]
async fn check_now_replaces_a_session_whose_large_reply_stops() {
    let (result, took) = check_while_a_reply_arrives([1; 3]).await;
    assert_eq!(result, LinkCheck::Dialing);
    assert_took(took, 3 + 5);
}

#[tokio::test(start_paused = true)]
async fn check_now_takes_no_proof_from_its_own_upload() {
    let (_rig, link, mut stream, mut noise) = connected_by_hand().await;
    let upload = OutboundFrame {
        header_json: call_header(
            ORIGIN_INCARNATION,
            1,
            "remote",
            None,
            None,
            None,
            ORIGIN_DEADLINE_MS,
        ),
        body: vec![7; 4 << 20],
    };
    session(&link).await.handle.send(upload).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1)).await;
    let start = Instant::now();
    let check = tokio::spawn(async move { (link.check_now().await, start.elapsed()) });
    // The network takes a part of the upload every second.
    while !check.is_finished() {
        let mut bytes = Vec::new();
        noise.recv_chunk(&mut stream, &mut bytes).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let (result, took) = check.await.unwrap();
    assert_eq!(result, LinkCheck::Dialing);
    assert_took(took, 10);
}

/// The times in milliseconds since `start` at which rounds of a link with one
/// address began.
fn rounds_after(rig: &Rig, start: Instant) -> Vec<u128> {
    let opened = rig.net.opened.lock().unwrap();
    opened
        .iter()
        .filter(|(_, at)| *at >= start)
        .map(|(_, at)| (*at - start).as_millis())
        .collect()
}

/// Let six rounds fail, and return within the long wait after them.
async fn wait_out_six_rounds(rig: &Rig) {
    while rig.net.opened.lock().unwrap().len() < 6 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // The relay is given up 5 seconds after a round began.
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(rig.net.opened.lock().unwrap().len(), 6);
}

#[tokio::test(start_paused = true)]
async fn a_link_dials_as_soon_as_the_account_connection_is_up() {
    let mut rig = Rig::new(&[("home", Site::Refused)]);
    let requests = rig.with_relay();
    let _link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    wait_out_six_rounds(&rig).await;

    let start = Instant::now();
    requests.mark_connected();
    tokio::time::sleep(Duration::from_secs(8)).await;
    // The pause after the first round is a short one again.
    let rounds = rounds_after(&rig, start);
    assert!(rounds[0] < 50, "{rounds:?}");
    assert!((5800..6300).contains(&rounds[1]), "{rounds:?}");
}

#[tokio::test(start_paused = true)]
async fn the_account_connection_does_not_disturb_a_link_that_has_no_use_for_it() {
    // A connected link, whose last round had failed before.
    let mut rig = Rig::new(&[("home", Site::Refused)]);
    let requests = rig.with_relay();
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    rig.net.set("home", Site::Computer);
    let _peer = rig.accept().await;
    let current = session(&link).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let start = Instant::now();
    requests.mark_connected();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(rounds_after(&rig, start).is_empty());
    assert!(!current.handle.is_closed());

    // A round that is running asks the relay itself. When it fails with the
    // account connection up, the link waits as usual.
    let mut rig = Rig::new(&[("home", Site::Dead)]);
    let requests = rig.with_relay();
    let start = Instant::now();
    let _link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    requests.mark_connected();
    tokio::time::sleep(Duration::from_secs(6)).await;
    let rounds = rounds_after(&rig, start);
    assert_eq!(rounds.len(), 2, "{rounds:?}");
    assert!((6300..6800).contains(&rounds[1]), "{rounds:?}");

    // The device with the higher key never opens a relay.
    let mut rig = Rig::new(&[("home", Site::Refused)]);
    let requests = rig.with_relay();
    let relay = rig.config.relay.take();
    let (computer, leaf) = super::dial_ordinary::ordered_keys();
    rig.store.pin_peer(computer.public()).unwrap();
    rig.config = LeafDialConfig::new(Arc::new(leaf), "leaf".into(), computer.public());
    rig.config.direct = vec!["home".to_owned()].into();
    rig.config.relay = relay;
    let _link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    wait_out_six_rounds(&rig).await;
    let start = Instant::now();
    requests.mark_connected();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(rounds_after(&rig, start).is_empty());
}

/// A device whose account connection is up and says that the computer is
/// offline. Every round lasts 5 seconds, until the relay is given up.
fn away() -> (Rig, RelayControlReceiver, PublicKey) {
    let mut rig = Rig::new(&[("home", Site::Refused)]);
    let requests = rig.with_relay();
    let computer = rig.computer.public();
    requests.mark_connected();
    requests.report_peer(computer, false);
    (rig, requests, computer)
}

#[tokio::test(start_paused = true)]
async fn a_link_dials_as_soon_as_its_computer_comes_online() {
    let (rig, requests, computer) = away();
    let _link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    wait_out_six_rounds(&rig).await;

    // Nothing of this says that the computer has come online.
    let other = DeviceKeypair::generate().unwrap().public();
    requests.report_peer(other, false);
    requests.report_peer(other, true);
    requests.report_peer(computer, false);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(rig.net.opened.lock().unwrap().len(), 6);

    let start = Instant::now();
    requests.report_peer(computer, true);
    tokio::time::sleep(Duration::from_secs(8)).await;
    // The pause after the first round is a short one again.
    let rounds = rounds_after(&rig, start);
    assert!(rounds[0] < 50, "{rounds:?}");
    assert!((5800..6300).contains(&rounds[1]), "{rounds:?}");

    // It is still online. That ends no further pause.
    wait_out_a_long_pause(&rig).await;
    let start = Instant::now();
    requests.report_peer(computer, true);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(rounds_after(&rig, start).is_empty());
}

/// Let rounds fail until a pause of at least 12 seconds has begun.
async fn wait_out_a_long_pause(rig: &Rig) {
    let last = || rig.net.opened.lock().unwrap().last().unwrap().1;
    loop {
        let before = last();
        while last() == before {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if last() - before > Duration::from_secs(5 + 6) {
            break;
        }
    }
    tokio::time::sleep(Duration::from_secs(6)).await;
}

#[tokio::test(start_paused = true)]
async fn a_link_dials_again_at_once_if_its_computer_came_online_during_the_round() {
    let (rig, requests, computer) = away();
    let _link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    wait_out_six_rounds(&rig).await;
    while rig.net.opened.lock().unwrap().len() == 6 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let start = rig.net.opened.lock().unwrap().last().unwrap().1;
    // The round began when the computer was still offline.
    tokio::time::sleep(Duration::from_secs(1)).await;
    requests.report_peer(computer, true);
    tokio::time::sleep(Duration::from_secs(11)).await;
    // The round isn't cut short, and only one follows without a pause.
    let rounds = rounds_after(&rig, start);
    assert_eq!(rounds.len(), 3, "{rounds:?}");
    assert!((5000..5100).contains(&rounds[1]), "{rounds:?}");
    assert!((10_800..11_300).contains(&rounds[2]), "{rounds:?}");
}

#[tokio::test(start_paused = true)]
async fn a_link_notices_a_computer_that_came_back_while_the_account_connection_was_down() {
    let (rig, requests, computer) = away();
    let _link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    wait_out_six_rounds(&rig).await;
    requests.mark_disconnected();
    requests.mark_connected();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(rig.net.opened.lock().unwrap().len(), 6);
    let start = Instant::now();
    requests.report_peer(computer, true);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let rounds = rounds_after(&rig, start);
    assert!(matches!(rounds[..], [0..50]), "{rounds:?}");
}

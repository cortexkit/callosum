//! An app asking whether its link to a computer still works. Everything runs
//! on in-memory streams and a paused clock, so the times are exact.

use super::{
    racing::{modern_hello, Rig, Site},
    *,
};
use cortexkit_fed_client::{LinkCheck, ReconnectingSession};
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

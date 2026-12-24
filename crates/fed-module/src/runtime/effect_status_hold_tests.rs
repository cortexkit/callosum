// Effect-status queries that name a change still running in this process: the
// answer waits for the outcome, for at most three seconds per query, and the
// session keeps working meanwhile (fed-wire §8.8).
//
// These tests play the dispatch themselves: they write the ledger rows and
// hold the running-dispatch guard, so each one decides when the outcome is
// recorded. How the forwarder holds that guard has its own tests.
//
// Times are simulated. The harness session sends a keepalive every second, so
// a stray clock jump stays below one second and the bounds below allow for it.

use super::*;
use crate::effect_status_hold::RunningDispatch;

const HOLD: Duration = Duration::from_secs(3);

fn change(seq: u64) -> EffectRef {
    EffectRef {
        incarnation: INC_B.to_string(),
        seq,
    }
}

fn admit(store: &FedStore, peer_fp: &str, effect: &EffectRef) {
    let result = store
        .ledger_admit_typed(
            peer_fp,
            effect,
            4096,
            fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
            fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
            0,
            None,
            &mut || true,
        )
        .unwrap();
    assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit);
}

fn record(store: &FedStore, peer_fp: &str, effect: &EffectRef, body: &[u8]) {
    store
        .ledger_record(peer_fp, effect, "response", body, false, 0)
        .unwrap();
}

/// Mark `effect` as running for `peer_fp`, as its dispatch does.
fn running(shared: &Shared, peer_fp: &str, effect: &EffectRef) -> RunningDispatch {
    shared
        .health
        .serving_drain()
        .running_dispatches()
        .begin(peer_fp, effect)
}

fn waiting(shared: &Shared, peer_fp: &str, effect: &EffectRef) -> Option<usize> {
    shared
        .health
        .serving_drain()
        .running_dispatches()
        .waiting(peer_fp, effect)
}

/// Record the outcome of a running change after `delay`, then end it.
fn finish_after(
    harness: &Harness,
    delay: Duration,
    effect: &EffectRef,
    running: RunningDispatch,
    body: &'static [u8],
) {
    let store = Arc::clone(&harness.store);
    let peer_fp = harness.peer_fp.clone();
    let effect = effect.clone();
    tokio::spawn(async move {
        tokio::time::sleep(delay).await;
        record(&store, &peer_fp, &effect, body);
        drop(running);
    });
}

async fn wait_for_free_slot(limiter: &Mutex<EffectStatusLimiter>) {
    timeout(Duration::from_secs(30), async {
        while limiter.lock().await.outstanding != 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the query did not give its outstanding slot back");
}

fn assert_recorded(frame: &FedFrame, wanted: &EffectRef, body: &[u8]) {
    assert!(
        matches!(
            &frame.header,
            FedHeader::EffectStatusResult {
                effect,
                status: EffectStatusKind::Recorded,
                k: Some(CallFrameKind::Response),
                body_omitted: false,
                ledger_complete: true,
                ..
            } if effect == wanted
        ),
        "expected the recorded outcome of {wanted:?}, got {:?}",
        frame.header
    );
    assert_eq!(frame.body, body);
}

/// `still_runs` is whether the answer must say that the change runs, so that
/// the peer knows an outcome can still come.
fn assert_outcome_unknown(frame: &FedFrame, wanted: &EffectRef, still_runs: bool) {
    assert!(
        matches!(
            &frame.header,
            FedHeader::EffectStatusResult {
                effect,
                status: EffectStatusKind::NotFound,
                ledger_complete: false,
                running,
                ..
            } if effect == wanted && *running == still_runs
        ),
        "expected an unknown outcome for {wanted:?}, got {:?}",
        frame.header
    );
    assert!(frame.body.is_empty());
}

/// Assert that the answer came after `expected`, give or take less than one
/// of the session's keepalive intervals.
fn assert_took(started: tokio::time::Instant, expected: Duration) {
    let elapsed = started.elapsed();
    assert!(
        elapsed >= expected && elapsed < expected + Duration::from_millis(900),
        "expected the answer after {expected:?}, got it after {elapsed:?}"
    );
}

async fn v2_harness() -> Harness {
    Harness::new(&[FEATURE_EFFECTS_V1, fed_core::session::FEATURE_EFFECTS_V2]).await
}

#[tokio::test(start_paused = true)]
async fn a_running_change_that_finishes_in_time_is_answered_once_with_its_outcome() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    let asked = change(1);
    admit(&harness.store, &harness.peer_fp, &asked);
    let guard = running(&session.shared, &harness.peer_fp, &asked);
    let tokens = session.effect_status_limiter.lock().await.tokens;

    let started = tokio::time::Instant::now();
    session.on_effect_status(asked.clone()).await;
    {
        let limiter = session.effect_status_limiter.lock().await;
        assert_eq!(limiter.outstanding, 1, "a held query keeps its slot");
        assert_eq!(limiter.tokens, tokens - 1.0, "the query paid on arrival");
    }
    finish_after(
        &harness,
        Duration::from_secs(1),
        &asked,
        guard,
        b"the full answer",
    );

    let frame = harness.next_peer_non_keepalive().await;
    assert_recorded(&frame, &asked, b"the full answer");
    assert_took(started, Duration::from_secs(1));
    wait_for_free_slot(&session.effect_status_limiter).await;
    assert!(
        harness.no_peer_frame_for(Duration::from_secs(10)).await,
        "a held query is answered exactly once"
    );
    drop(session);
    harness.cleanup();
}

#[tokio::test(start_paused = true)]
async fn a_change_running_past_the_hold_is_unknown_now_and_recorded_later() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    let asked = change(1);
    admit(&harness.store, &harness.peer_fp, &asked);
    let guard = running(&session.shared, &harness.peer_fp, &asked);

    let started = tokio::time::Instant::now();
    session.on_effect_status(asked.clone()).await;
    assert_outcome_unknown(&harness.next_peer_non_keepalive().await, &asked, true);
    assert_took(started, HOLD);

    record(&harness.store, &harness.peer_fp, &asked, b"late");
    drop(guard);
    let started = tokio::time::Instant::now();
    session.on_effect_status(asked.clone()).await;
    assert_recorded(&harness.next_peer_non_keepalive().await, &asked, b"late");
    assert_took(started, Duration::ZERO);
    drop(session);
    harness.cleanup();
}

/// The single reply to list query `query_id`: each item's effect, status and
/// `ledger_complete`, and the reply body. Checks that exactly the changes in
/// `still_run` are said to run.
async fn list_reply(
    harness: &mut Harness,
    query_id: u64,
    still_run: &[EffectRef],
) -> (Vec<(EffectRef, EffectStatusKind, bool)>, Vec<u8>) {
    let frame = harness.next_peer_non_keepalive().await;
    let FedHeader::EffectStatusListResult {
        query_id: answered,
        busy: false,
        items,
        ..
    } = frame.header
    else {
        panic!("expected a list result, got {:?}", frame.header);
    };
    assert_eq!(answered, query_id);
    let said_to_run: Vec<_> = items
        .iter()
        .filter(|item| item.running)
        .map(|item| item.effect.clone())
        .collect();
    assert_eq!(said_to_run, still_run);
    let items = items
        .into_iter()
        .map(|item| (item.effect, item.status, item.ledger_complete))
        .collect();
    (items, frame.body)
}

#[tokio::test(start_paused = true)]
async fn a_mixed_list_gets_one_reply_with_every_item_in_request_order() {
    // The running change either finishes during the hold or outlasts it.
    for finishes in [true, false] {
        let mut harness = v2_harness().await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let (unknown, asked, finished) = (change(3), change(2), change(1));
        for effect in [&finished, &asked] {
            admit(&harness.store, &harness.peer_fp, effect);
        }
        record(&harness.store, &harness.peer_fp, &finished, b"first");
        let guard = running(&session.shared, &harness.peer_fp, &asked);

        let started = tokio::time::Instant::now();
        session
            .on_effect_status_list(7, vec![unknown.clone(), asked.clone(), finished.clone()])
            .await;
        let guard = if finishes {
            finish_after(&harness, Duration::from_secs(2), &asked, guard, b"second");
            None
        } else {
            Some(guard)
        };
        let still_run = if finishes {
            vec![]
        } else {
            vec![asked.clone()]
        };
        let (items, body) = list_reply(&mut harness, 7, &still_run).await;
        let (asked_item, wanted_body, took) = if finishes {
            (
                (asked, EffectStatusKind::Recorded, true),
                &b"secondfirst"[..],
                Duration::from_secs(2),
            )
        } else {
            (
                (asked, EffectStatusKind::NotFound, false),
                &b"first"[..],
                HOLD,
            )
        };
        assert_eq!(
            items,
            vec![
                (unknown, EffectStatusKind::NotFound, true),
                asked_item,
                (finished, EffectStatusKind::Recorded, true),
            ]
        );
        assert_eq!(body, wanted_body);
        assert_took(started, took);
        assert!(
            harness.no_peer_frame_for(Duration::from_secs(10)).await,
            "a held list is answered exactly once"
        );
        drop(guard);
        drop(session);
        harness.cleanup();
    }
}

#[tokio::test(start_paused = true)]
async fn a_list_of_running_changes_shares_one_hold() {
    let mut harness = v2_harness().await;
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    let asked = (1..=4).map(change).collect::<Vec<_>>();
    let mut guards = Vec::new();
    for effect in &asked {
        admit(&harness.store, &harness.peer_fp, effect);
        guards.push(running(&session.shared, &harness.peer_fp, effect));
    }

    let started = tokio::time::Instant::now();
    session.on_effect_status_list(8, asked.clone()).await;
    // Finishing one late in the hold must not start another hold for the rest.
    finish_after(
        &harness,
        Duration::from_millis(2_500),
        &asked[0],
        guards.remove(0),
        b"one",
    );
    let (items, body) = list_reply(&mut harness, 8, &asked[1..]).await;
    assert_took(started, HOLD);
    assert_eq!(body, b"one");
    assert_eq!(items.len(), 4);
    assert_eq!(
        items[0],
        (asked[0].clone(), EffectStatusKind::Recorded, true)
    );
    for (item, effect) in items[1..].iter().zip(&asked[1..]) {
        assert_eq!(*item, (effect.clone(), EffectStatusKind::NotFound, false));
    }
    drop(guards);
    drop(session);
    harness.cleanup();
}

#[tokio::test(start_paused = true)]
async fn an_admitted_row_without_a_running_dispatch_is_answered_at_once() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    let orphan = change(1);
    admit(&harness.store, &harness.peer_fp, &orphan);

    let started = tokio::time::Instant::now();
    session.on_effect_status(orphan.clone()).await;
    assert_outcome_unknown(&harness.next_peer_non_keepalive().await, &orphan, false);
    assert_took(started, Duration::ZERO);
    drop(session);
    harness.cleanup();
}

#[tokio::test(start_paused = true)]
async fn another_peers_running_change_with_the_same_id_delays_nothing() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    let asked = change(1);
    admit(&harness.store, &harness.peer_fp, &asked);
    let _other = running(&session.shared, "another-peer", &asked);

    let started = tokio::time::Instant::now();
    session.on_effect_status(asked.clone()).await;
    assert_eq!(waiting(&session.shared, "another-peer", &asked), Some(0));
    assert_outcome_unknown(&harness.next_peer_non_keepalive().await, &asked, false);
    assert_took(started, Duration::ZERO);
    drop(session);
    harness.cleanup();
}

/// `on_effect_status` registers the wait before it returns, and its answer
/// task cannot run on this single-threaded runtime until the test yields. So
/// the outcome recorded here falls after the registration and before the
/// ledger read.
#[tokio::test(start_paused = true)]
async fn an_outcome_recorded_between_registering_and_reading_is_not_missed() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    let asked = change(1);
    admit(&harness.store, &harness.peer_fp, &asked);
    let guard = running(&session.shared, &harness.peer_fp, &asked);

    let started = tokio::time::Instant::now();
    session.on_effect_status(asked.clone()).await;
    assert_eq!(
        waiting(&session.shared, &harness.peer_fp, &asked),
        Some(1),
        "the wait is registered before the ledger is read"
    );
    record(&harness.store, &harness.peer_fp, &asked, b"in between");
    drop(guard);

    assert_recorded(
        &harness.next_peer_non_keepalive().await,
        &asked,
        b"in between",
    );
    assert_took(started, Duration::ZERO);
    drop(session);
    harness.cleanup();
}

/// What makes a session answer at once instead of holding.
#[derive(Clone, Copy, Debug)]
enum Release {
    Rotation,
    DaemonDrain,
    Shutdown,
}

#[tokio::test(start_paused = true)]
async fn a_drain_answers_held_queries_and_holds_no_new_ones() {
    for release in [Release::Rotation, Release::DaemonDrain, Release::Shutdown] {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, forwarder, retention, mut outputs) = serving_path(&mut harness);
        let asked = change(1);
        admit(&harness.store, &harness.peer_fp, &asked);
        let guard = running(&session.shared, &harness.peer_fp, &asked);

        let started = tokio::time::Instant::now();
        session.on_effect_status(asked.clone()).await;
        assert_eq!(
            waiting(&session.shared, &harness.peer_fp, &asked),
            Some(1),
            "{release:?}"
        );
        match release {
            Release::Rotation => {
                let close = session
                    .handle_session_event(
                        Some(SessionEvent::RekeyDue {
                            triggered_at: tokio::time::Instant::now(),
                        }),
                        &forwarder,
                        &retention,
                        &mut outputs,
                        &mut PeerSessionState::Active,
                        None,
                    )
                    .await;
                assert!(close.is_none());
            }
            Release::DaemonDrain => {
                assert!(session.shared.health.serving_drain().begin_draining());
            }
            Release::Shutdown => session.shared.shutdown.cancel(),
        }
        assert_outcome_unknown(&harness.next_peer_non_keepalive().await, &asked, true);
        session.on_effect_status(asked.clone()).await;
        assert_outcome_unknown(&harness.next_peer_non_keepalive().await, &asked, true);
        assert_took(started, Duration::ZERO);
        drop(guard);
        drop(session);
        harness.cleanup();
    }
}

async fn send_from_peer(harness: &mut Harness, header: &[u8]) {
    harness
        .peer_noise
        .send_all(
            &mut harness.peer_stream,
            &encode_frame(header, &[]).unwrap(),
        )
        .await
        .unwrap();
}

async fn ask_from_peer(harness: &mut Harness, effect: &EffectRef) {
    send_from_peer(
        harness,
        &effect_status_header(&effect.incarnation, effect.seq),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn the_session_keeps_working_while_a_query_is_held() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, events, _dispatch, _link) = harness.peer_session(None, None);
    let shared = Arc::clone(&session.shared);
    let (asked, finished) = (change(1), change(2));
    for effect in [&asked, &finished] {
        admit(&harness.store, &harness.peer_fp, effect);
    }
    record(&harness.store, &harness.peer_fp, &finished, b"done");
    let guard = running(&shared, &harness.peer_fp, &asked);
    let task = harness.spawn_production_session(session, events);

    let started = tokio::time::Instant::now();
    ask_from_peer(&mut harness, &asked).await;
    // Another query, a keepalive and a call all come after the held query.
    ask_from_peer(&mut harness, &finished).await;
    assert_recorded(&harness.next_peer_non_keepalive().await, &finished, b"done");
    send_from_peer(&mut harness, &fed_core::session::keepalive_header(None)).await;
    harness
        .send_call_to_module(9, "no-such-module", call_body("mutate"))
        .await;
    let reply = harness.next_peer_non_keepalive().await;
    assert!(
        matches!(
            &reply.header,
            FedHeader::CallFrame { effect, kind: CallFrameKind::Error, .. } if effect.seq == 9
        ),
        "the call must be answered while the query is held: {:?}",
        reply.header
    );
    let keepalive = harness.next_peer_frame(Duration::from_secs(2)).await;
    assert!(
        matches!(keepalive.header, FedHeader::Keepalive { .. }),
        "the session keeps sending keepalives: {:?}",
        keepalive.header
    );
    assert_eq!(
        waiting(&shared, &harness.peer_fp, &asked),
        Some(1),
        "the first query is still held"
    );

    record(&harness.store, &harness.peer_fp, &asked, b"held");
    drop(guard);
    assert_recorded(&harness.next_peer_non_keepalive().await, &asked, b"held");
    assert!(started.elapsed() < HOLD);
    shared.shutdown.cancel();
    timeout(Duration::from_secs(30), task)
        .await
        .expect("the session did not end")
        .unwrap();
    harness.cleanup();
}

#[tokio::test(start_paused = true)]
async fn a_session_that_ends_drops_its_held_query_without_an_answer() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, events, _dispatch, _link) = harness.peer_session(None, None);
    let shared = Arc::clone(&session.shared);
    let limiter = Arc::clone(&session.effect_status_limiter);
    let asked = change(1);
    admit(&harness.store, &harness.peer_fp, &asked);
    let _guard = running(&shared, &harness.peer_fp, &asked);
    let task = harness.spawn_production_session(session, events);
    ask_from_peer(&mut harness, &asked).await;
    timeout(Duration::from_secs(30), async {
        while waiting(&shared, &harness.peer_fp, &asked) != Some(1) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the query was not held");

    let started = tokio::time::Instant::now();
    harness.send_peer_bye("fed_test_close").await;
    timeout(Duration::from_secs(30), task)
        .await
        .expect("the session did not end")
        .unwrap();
    wait_for_free_slot(&limiter).await;
    assert_eq!(
        waiting(&shared, &harness.peer_fp, &asked),
        Some(0),
        "the change still runs, but nothing waits for it any more"
    );
    assert!(started.elapsed() < Duration::from_secs(1));

    // Everything the session wrote before its stream ended.
    let mut frames = std::mem::take(&mut harness.peer_pending);
    loop {
        let mut plaintext = Vec::new();
        let read = timeout(
            Duration::from_secs(30),
            harness.peer_records.recv_chunk(
                &mut harness.peer_noise,
                &mut harness.peer_stream,
                &mut plaintext,
            ),
        )
        .await
        .expect("the closed session must end its stream");
        if read.is_err() {
            break;
        }
        frames.extend(harness.peer_assembler.feed(&plaintext).unwrap());
    }
    assert!(
        !frames
            .iter()
            .any(|frame| matches!(frame.header, FedHeader::EffectStatusResult { .. })),
        "an ended session must not answer: {frames:?}"
    );
    harness.cleanup();
}

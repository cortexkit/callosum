//! A change that the computer is still working on stays open, also across
//! connections. The computer is played by hand on a paused clock.

use super::{
    arriving_answers::{assert_took, recorded, reply, secs, too_long, Change, SlowComputer},
    several_changes::{
        named, not_found, questions, told_that_it_failed, told_that_it_ran, Pair, LATE_ANSWER,
        LONG_MS, SHORT_MS,
    },
    *,
};
use tokio::time::{sleep, Instant};

/// A computer holds each answer for up to 3 seconds.
const HELD: Duration = Duration::from_secs(3);

fn still_running(effect: &EffectRef) -> Vec<u8> {
    fed_core::session::effect_status_running_header(&effect.incarnation, effect.seq, EPOCH)
}

/// The caller gives up, and it hears that the computer hadn't answered.
async fn gives_up(change: Change) {
    let error = told_that_it_failed(change, MutationVerdict::Unknown).await;
    assert_eq!(unknown_cause(&error), UnknownCause::DeadlinePassed);
}

async fn never_sent(change: Change) {
    told_that_it_failed(change, MutationVerdict::DidNotRun).await;
}

impl Pair {
    /// The app asks about this change, and the computer still works on it.
    async fn asks_and_it_runs(&mut self, effect: &EffectRef) {
        self.computer.asked_about(effect).await;
        sleep(HELD).await;
        self.computer.send(&still_running(effect), b"").await;
    }

    async fn asks_and_it_ran(&mut self, effect: &EffectRef) {
        self.computer.asked_about(effect).await;
        self.computer.send(&recorded(effect), b"done").await;
    }

    async fn open(&mut self, opening: super::arriving_answers::Opening) {
        self.catalogs += 1;
        self.session = self.computer.opened(opening, self.catalogs).await;
    }

    /// The connection breaks and comes back while this change runs.
    async fn reconnect_while_it_runs(&mut self, effect: &EffectRef) {
        let opening = self.reconnect().await;
        self.asks_and_it_runs(effect).await;
        self.open(opening).await;
    }

    async fn is_recorded(&self, effect: &EffectRef) -> bool {
        matches!(
            row_state(&self.client, effect.clone()).await,
            SendLogState::Recorded { .. }
        )
    }

    /// The change arrives next, and no change arrived twice.
    async fn arrives_as(&mut self, number: u64) -> EffectRef {
        let effect = self.arrives().await;
        assert_eq!(effect.seq, number);
        let numbers: HashSet<_> = self.ran.iter().map(|(effect, _)| effect.seq).collect();
        assert_eq!(numbers.len(), self.ran.len(), "{:?}", self.ran);
        effect
    }
}

#[tokio::test(start_paused = true)]
async fn a_change_in_turn_waits_for_one_that_runs_longer_than_its_caller() {
    let mut pair = Pair::new().await;
    let first = pair.change_with(named("volume"), 0, SHORT_MS);
    let effect = pair.arrives().await;
    let second = pair.change(named("volume"));
    let third = pair.change_with(named("volume"), 0, 20_000);
    gives_up(first).await;

    // The pauses between the questions grow.
    let mut answered = Instant::now() + LATE_ANSWER;
    for pause in [0, 1, 2, 4, 8, 15, 15] {
        pair.computer.asked_about(&effect).await;
        assert_took(answered.elapsed(), secs(pause));
        sleep(HELD).await;
        pair.computer.send(&still_running(&effect), b"").await;
        answered = Instant::now();
        assert!(pair.is_unsettled(&effect).await);
    }
    never_sent(third).await;
    // Changes with other names don't wait.
    let (other, other_effect) = pair.out(named("mail")).await;
    pair.answered(other, &other_effect).await;
    let (now, now_effect) = pair.out(ChangeOrder::Now).await;
    pair.answered(now, &now_effect).await;

    assert!(!second.is_finished());
    pair.computer.asked_about(&effect).await;
    assert!(
        pair.computer.confirmed.is_empty(),
        "a confirmation would let the computer forget the open change"
    );
    pair.computer.send(&recorded(&effect), b"done").await;
    let second_effect = pair.arrives_as(4).await;
    assert!(pair.is_recorded(&effect).await);
    // Now all three are settled, and the fourth says so.
    assert_eq!(pair.computer.confirmed.last().unwrap().seq, 3);
    pair.answered(second, &second_effect).await;
    pair.nothing_arrives().await;
    assert_eq!(pair.computer.confirmed.last().unwrap().seq, 4);
}

#[tokio::test(start_paused = true)]
async fn a_caller_hears_the_outcome_of_a_change_that_ran_on_after_a_reconnect() {
    let mut pair = Pair::new().await;
    let start = Instant::now();
    let (change, effect) = pair.out(named("a")).await;
    sleep(secs(5)).await;
    pair.reconnect_while_it_runs(&effect).await;
    // The session was open as soon as the computer had answered.
    assert_took(start.elapsed(), secs(8));
    pair.asks_and_it_runs(&effect).await;
    assert!(!change.is_finished());
    pair.asks_and_it_ran(&effect).await;
    told_that_it_ran(change).await;
    assert!(pair.is_recorded(&effect).await);
    pair.nothing_arrives().await;
    assert_eq!(pair.computer.confirmed.last().unwrap(), &effect);
}

#[tokio::test(start_paused = true)]
async fn a_change_that_runs_on_after_a_reconnect_keeps_its_turn_and_its_place() {
    let mut pair = Pair::new().await;
    let (first, effect) = pair.out(named("volume")).await;
    pair.reconnect_while_it_runs(&effect).await;
    let second = pair.change_with(named("volume"), 2, LONG_MS);
    let too_late = pair.change_with(named("volume"), 3, SHORT_MS);
    // Two others in turn and one without an order find a place beside it, and
    // no more than that.
    let mut others = Vec::new();
    for order in [named("mail"), named("files"), ChangeOrder::Now] {
        others.push(pair.out(order).await);
    }
    let waiting = [named("notes"), ChangeOrder::Now].map(|order| pair.change(order));
    for _ in 0..2 {
        pair.asks_and_it_runs(&effect).await;
    }
    never_sent(too_late).await;
    assert_eq!(pair.ran.len(), 4);

    pair.asks_and_it_ran(&effect).await;
    told_that_it_ran(first).await;
    // Its turn and its place are free. One of the three that wait gets it.
    pair.arrives_as(5).await;
    pair.nothing_arrives().await;
    for (change, effect) in others {
        pair.answered(change, &effect).await;
    }
    for number in 6..=7 {
        pair.arrives_as(number).await;
    }
    for effect in [5, 6, 7].map(|number| effect_with(&effect, number)) {
        pair.computer.send(&reply(&effect), b"done").await;
    }
    for change in waiting.into_iter().chain([second]) {
        told_that_it_ran(change).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_caller_that_gives_up_after_a_reconnect_hears_what_its_connection_was_like() {
    let mut pair = Pair::new().await;
    let start = Instant::now();
    let change = pair.change_with(named("a"), 0, SHORT_MS);
    let effect = pair.arrives().await;
    pair.reconnect_while_it_runs(&effect).await;
    // The computer is there and hasn't finished the change.
    gives_up(change).await;
    assert_took(start.elapsed(), Duration::from_millis(SHORT_MS));
    pair.asks_and_it_runs(&effect).await;
    let second = pair.change_with(named("a"), 0, SHORT_MS * 2);
    pair.asks_and_it_ran(&effect).await;
    let second_effect = pair.arrives_as(2).await;
    assert!(pair.is_recorded(&effect).await);

    // The connection is gone.
    let opening = pair.reconnect().await;
    pair.asks_and_it_ran(&effect).await;
    pair.asks_and_it_runs(&second_effect).await;
    pair.open(opening).await;
    pair.computer.hang_up();
    let error = told_that_it_failed(second, MutationVerdict::Unknown).await;
    assert_eq!(unknown_cause(&error), UnknownCause::ConnectionEnded);
}

#[tokio::test(start_paused = true)]
async fn an_open_change_keeps_its_turn_over_several_lost_connections() {
    let mut pair = Pair::new().await;
    let (first, effect) = pair.out(named("a")).await;
    for _ in 0..3 {
        // Its session is gone, so this one can't be sent any more. It doesn't
        // wait for the first one to find that out.
        let waiting = pair.change(named("a"));
        tokio::task::yield_now().await;
        let lost = Instant::now();
        pair.computer.hang_up();
        never_sent(waiting).await;
        assert_took(lost.elapsed(), Duration::ZERO);

        // A connection to another computer drops the lanes that nobody needs.
        let mut other = Pair {
            client: Arc::clone(&pair.client),
            ..Pair::new().await
        };
        let opening = other.reconnect().await;
        other.open(opening).await;

        pair.reconnect_while_it_runs(&effect).await;
        pair.asks_and_it_runs(&effect).await;
    }
    let second = pair.change(named("a"));
    pair.asks_and_it_runs(&effect).await;
    pair.asks_and_it_ran(&effect).await;
    told_that_it_ran(first).await;
    let second_effect = pair.arrives_as(2).await;

    // The next one is lost, too, and its outcome is there after the reconnect.
    let opening = pair.reconnect().await;
    pair.asks_and_it_ran(&effect).await;
    pair.asks_and_it_ran(&second_effect).await;
    told_that_it_ran(second).await;
    pair.goes_on(opening, 3).await;
    let (last, last_effect) = pair.out(named("a")).await;
    pair.answered(last, &last_effect).await;
}

#[tokio::test(start_paused = true)]
async fn an_open_change_does_not_hold_up_a_session_that_rotates() {
    let mut pair = Pair::new().await;
    let first = pair.change_with(named("a"), 0, SHORT_MS);
    let effect = pair.arrives().await;
    gives_up(first).await;
    pair.asks_and_it_runs(&effect).await;
    pair.asks_and_it_runs(&effect).await;
    pair.session.start_rotation().unwrap();
    timeout(secs(1), pair.session.calls_drained())
        .await
        .expect("the open change is no call of this session any more")
        .unwrap();
    // The session is about to end, so nothing more is asked on it.
    pair.nothing_arrives().await;
    assert!(!pair.session.handle.is_closed());
    pair.reconnect_while_it_runs(&effect).await;
    let second = pair.change(named("a"));
    pair.asks_and_it_runs(&effect).await;
    pair.asks_and_it_ran(&effect).await;
    let second_effect = pair.arrives_as(2).await;
    pair.answered(second, &second_effect).await;
}

#[tokio::test(start_paused = true)]
async fn a_new_session_does_not_wait_for_a_change_that_runs_on_an_older_one() {
    let mut pair = Pair::new().await;
    let (change, effect) = pair.out(named("a")).await;
    let lost_result =
        call_frame_header(&effect.incarnation, effect.seq, "error", false, true, false);
    let body = br#"{"code":"fed_dispatch_ambiguous","message":"unknown"}"#;
    pair.computer.send(&lost_result, body).await;
    for _ in 0..5 {
        pair.asks_and_it_runs(&effect).await;
    }
    // The old connection still works, and the next question on it is due only
    // in 15 seconds.
    let start = Instant::now();
    let (opening, computer) = SlowComputer::connect(&pair.client, &pair.keys).await;
    let _old = std::mem::replace(&mut pair.computer, computer);
    pair.asks_and_it_runs(&effect).await;
    pair.open(opening).await;
    assert_took(start.elapsed(), HELD);
    pair.asks_and_it_ran(&effect).await;
    told_that_it_ran(change).await;
}

#[tokio::test(start_paused = true)]
async fn an_app_that_ends_leaves_an_open_change_to_its_next_start() {
    let mut pair = Pair::new().await;
    let (first, effect) = pair.out(named("a")).await;
    pair.reconnect_while_it_runs(&effect).await;
    let stopping = Instant::now();
    let ends = async {
        assert!(matches!(pair.computer.next().await, FedHeader::Bye { .. }));
        pair.computer.hang_up();
    };
    tokio::join!(pair.client.shutdown(), ends);
    assert_took(stopping.elapsed(), Duration::ZERO);
    let error = told_that_it_failed(first, MutationVerdict::Unknown).await;
    assert_eq!(unknown_cause(&error), UnknownCause::Stopped);
    let row = pair.client.store.effect(&effect).unwrap().unwrap();
    assert!(matches!(row.state, SendLogState::Unsettled));

    pair.client = Arc::new(Client::new(Arc::clone(&pair.client.store)));
    pair.reconnect_while_it_runs(&effect).await;
    // Nobody knows the order name of the open change any more.
    let (second, second_effect) = pair.out(named("a")).await;
    pair.answered(second, &second_effect).await;
    pair.asks_and_it_runs(&effect).await;
    pair.asks_and_it_ran(&effect).await;
    pair.nothing_arrives().await;
    assert!(pair.is_recorded(&effect).await);
    assert_eq!(pair.computer.confirmed, [effect_with(&effect, 2)]);
}

#[tokio::test(start_paused = true)]
async fn more_open_changes_than_places_do_not_keep_the_session_from_starting() {
    let mut pair = Pair::new().await;
    let peer = pair.session.peer_epoch().clone();
    let effects = [1, 2, 3, 4, 5, 6].map(|seq| EffectRef {
        incarnation: ORIGIN_INCARNATION.into(),
        seq,
    });
    for effect in &effects {
        let store = &pair.client.store;
        assert_eq!(store.next_sequence().unwrap(), effect.seq);
        store.record_intent(&peer, effect, "remote", "put").unwrap();
    }
    let opening = pair.reconnect().await;
    assert_eq!(questions(&mut pair.computer, 6).await, effects);
    for effect in &effects {
        pair.computer.send(&still_running(effect), b"").await;
    }
    pair.open(opening).await;
    // They have all places, so the next change waits until enough have ended.
    let change = pair.change(ChangeOrder::Now);
    assert_eq!(questions(&mut pair.computer, 6).await, effects);
    pair.computer.send(&recorded(&effects[0]), b"done").await;
    for effect in &effects[1..] {
        pair.computer.send(&still_running(effect), b"").await;
    }
    assert_eq!(questions(&mut pair.computer, 5).await, effects[1..]);
    pair.computer.send(&recorded(&effects[1]), b"done").await;
    let effect = pair.arrives_as(7).await;
    pair.answered(change, &effect).await;
    for effect in &effects[2..] {
        pair.computer.send(&recorded(effect), b"done").await;
    }
    pair.nothing_arrives().await;
    assert_eq!(pair.computer.confirmed.last().unwrap(), &effect);
}

#[tokio::test(start_paused = true)]
async fn a_change_whose_caller_is_gone_stays_open_too() {
    let mut pair = Pair::new().await;
    let first = pair.change_with(named("a"), 0, SHORT_MS);
    let effect = pair.arrives().await;
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    assert!(matches!(pair.computer.next().await,
        FedHeader::CallCancel { effect: cancelled } if cancelled == effect));
    pair.asks_and_it_runs(&effect).await;
    let second = pair.change(named("a"));
    pair.reconnect_while_it_runs(&effect).await;
    never_sent(second).await;
    let third = pair.change(named("a"));
    pair.asks_and_it_runs(&effect).await;
    pair.asks_and_it_ran(&effect).await;
    let third_effect = pair.arrives_as(2).await;
    assert!(pair.is_recorded(&effect).await);
    pair.answered(third, &third_effect).await;
}

/// A computer that was started again doesn't work on the change any more, and
/// it can't say how far the change got.
#[tokio::test(start_paused = true)]
async fn an_open_change_that_the_computer_lost_is_settled() {
    let mut pair = Pair::new().await;
    let (first, effect) = pair.out(named("a")).await;
    pair.reconnect_while_it_runs(&effect).await;
    let second = pair.change(named("a"));
    pair.asks_and_it_runs(&effect).await;
    let opening = pair.reconnect().await;
    never_sent(second).await;
    pair.computer.asked_about(&effect).await;
    pair.computer.send(&not_found(&effect, false), b"").await;
    let error = told_that_it_failed(first, MutationVerdict::Unknown).await;
    assert_eq!(unknown_cause(&error), UnknownCause::NobodyKnows);
    assert!(matches!(
        row_state(&pair.client, effect.clone()).await,
        SendLogState::Ambiguous
    ));
    pair.goes_on(opening, 2).await;
    let (third, third_effect) = pair.out(named("a")).await;
    pair.answered(third, &third_effect).await;
}

/// The computer's records contradict what the app has saved, so a missing
/// record proves nothing any more. That the change runs is still true.
#[tokio::test(start_paused = true)]
async fn an_open_change_stays_open_when_the_computers_records_are_wrong() {
    let mut pair = Pair::new().await;
    let (known, known_effect) = pair.out(named("known")).await;
    pair.answered(known, &known_effect).await;
    let (first, effect) = pair.out(named("a")).await;
    let opening = pair.reconnect().await;
    pair.computer.asked_about(&known_effect).await;
    pair.computer
        .send(&not_found(&known_effect, true), b"")
        .await;
    pair.asks_and_it_runs(&effect).await;
    pair.open(opening).await;
    let second = pair.change(named("a"));
    pair.asks_and_it_runs(&effect).await;
    pair.computer.asked_about(&effect).await;
    assert_eq!(pair.ran.len(), 2);
    pair.computer.send(&not_found(&effect, true), b"").await;
    let error = told_that_it_failed(first, MutationVerdict::Unknown).await;
    assert_eq!(unknown_cause(&error), UnknownCause::NobodyKnows);
    let second_effect = pair.arrives_as(3).await;
    pair.answered(second, &second_effect).await;
    pair.nothing_arrives().await;
    assert!(pair.computer.confirmed.is_empty());
}

/// The answer to the question and the outcome itself cross.
#[tokio::test(start_paused = true)]
async fn a_change_that_finishes_while_the_app_asks_is_settled_once() {
    let mut pair = Pair::new().await;
    let first = pair.change_with(named("a"), 0, SHORT_MS);
    let effect = pair.arrives().await;
    let second = pair.change(named("a"));
    gives_up(first).await;
    pair.computer.asked_about(&effect).await;
    pair.computer.send(&still_running(&effect), b"").await;
    pair.computer.send(&reply(&effect), b"done").await;
    pair.asks_and_it_ran(&effect).await;
    let second_effect = pair.arrives_as(2).await;
    assert!(pair.is_recorded(&effect).await);
    pair.answered(second, &second_effect).await;

    // The outcome comes as the answer to a question, and the connection breaks
    // right after it.
    let (third, third_effect) = pair.out(named("a")).await;
    let opening = pair.reconnect().await;
    pair.asks_and_it_ran(&second_effect).await;
    pair.asks_and_it_runs(&third_effect).await;
    pair.open(opening).await;
    pair.asks_and_it_ran(&third_effect).await;
    let opening = pair.reconnect().await;
    told_that_it_ran(third).await;
    pair.asks_and_it_ran(&third_effect).await;
    pair.goes_on(opening, 4).await;
}

/// The change ends with an answer that is longer than this device allows. A
/// later connection may bring it, and this one has other things to do.
#[tokio::test(start_paused = true)]
async fn a_change_that_ends_with_a_too_long_answer_frees_its_turn_and_keeps_the_session() {
    let mut pair = Pair::new().await;
    let (first, effect) = pair.out(named("a")).await;
    pair.reconnect_while_it_runs(&effect).await;
    let second = pair.change(named("a"));
    pair.asks_and_it_runs(&effect).await;
    pair.computer.asked_about(&effect).await;
    assert!(!first.is_finished());
    pair.computer.send(&too_long(&effect), b"").await;
    let error = told_that_it_failed(first, MutationVerdict::Unknown).await;
    assert_eq!(unknown_cause(&error), UnknownCause::AnswerLeftOut);

    let second_effect = pair.arrives_as(2).await;
    pair.answered(second, &second_effect).await;
    pair.nothing_arrives().await;
    assert!(!pair.session.handle.is_closed());
    assert!(pair.is_unsettled(&effect).await);
    assert!(pair.computer.confirmed.is_empty());
}

/// The answer was saved, but the connection ended before the caller got it, and
/// the store doesn't keep the text of answers. The next connection opens at
/// once, and the caller hears that the change ran.
#[tokio::test(start_paused = true)]
async fn a_saved_answer_without_its_text_does_not_keep_the_next_session_from_opening() {
    let mut pair = Pair::new().await;
    let (change, effect) = pair.out(named("a")).await;
    pair.computer.hang_up();
    let without_text = SendLogState::Recorded {
        kind: Some(CallFrameKind::Response.as_str().into()),
        body: None,
        binary: false,
    };
    let saved = effect.clone();
    let transition = pair
        .client
        .store_call(move |store| Ok(store.settle(&saved, without_text)))
        .await
        .unwrap();
    assert_eq!(transition, SettlementTransition::Applied);
    let opening = pair.reconnect().await;
    // The newest saved change is always asked about, as a check of the computer.
    pair.asks_and_it_ran(&effect).await;
    pair.open(opening).await;

    let error = told_that_it_failed(change, MutationVerdict::Unknown).await;
    assert_eq!(unknown_cause(&error), UnknownCause::AnswerLeftOut);
    assert!(
        error.to_string().contains("ran and ended without an error"),
        "{error}"
    );
    let (next, next_effect) = pair.out(named("a")).await;
    pair.answered(next, &next_effect).await;
}

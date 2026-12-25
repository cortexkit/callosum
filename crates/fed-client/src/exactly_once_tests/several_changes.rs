//! Several changes out at once to one computer. The computer is played by hand
//! on a paused clock, and it notes every change that reaches it.

use super::{
    arriving_answers::{
        assert_took, read, recorded, reply, reply_without_body, secs, too_long, Change, Keys,
        Opening, SlowComputer,
    },
    *,
};
use tokio::time::{advance, sleep, Instant};

/// Long enough that no change gives up unless a test wants it to.
pub(super) const LONG_MS: u64 = 600_000;
pub(super) const SHORT_MS: u64 = 5_000;
/// A question follows this long after the deadline of a change.
pub(super) const LATE_ANSWER: Duration = Duration::from_secs(2);
const ROOM: usize = 1 << 20;

pub(super) fn named(name: &str) -> ChangeOrder {
    ChangeOrder::InTurn(name.to_owned())
}

pub(super) fn not_found(effect: &EffectRef, complete: bool) -> Vec<u8> {
    effect_status_result_header(
        &effect.incarnation,
        effect.seq,
        EPOCH,
        EffectStatusKind::NotFound,
        None,
        false,
        complete,
    )
}

/// A change that carries a text of this length.
fn put(length: usize) -> OriginRequest {
    let params = serde_json::json!({ "text": "x".repeat(length) });
    OriginRequest::Unary {
        surface: CallSurface::Management,
        body: serde_json::to_vec(&serde_json::json!({"method": "put", "params": params})).unwrap(),
    }
}

/// An app and the computer it is connected to.
pub(super) struct Pair {
    pub(super) client: Arc<Client>,
    pub(super) keys: Keys,
    pub(super) session: OriginSession,
    pub(super) computer: SlowComputer,
    pub(super) catalogs: u64,
    /// The changes that reached the computer, on any connection, with the
    /// length of their text.
    pub(super) ran: Vec<(EffectRef, usize)>,
}

impl Pair {
    pub(super) async fn new() -> Self {
        Self::with_hello(serving_hello(), ROOM).await
    }

    pub(super) async fn with_hello(hello: HelloParams, room: usize) -> Self {
        let client = Arc::new(Client::new(MemoryStore::new()));
        let keys = Keys::new();
        let (opening, mut computer) = SlowComputer::connect_as(&client, &keys, hello, room).await;
        let session = computer.opened(opening, 1).await;
        Self {
            client,
            keys,
            session,
            computer,
            catalogs: 1,
            ran: Vec::new(),
        }
    }

    pub(super) fn change(&self, order: ChangeOrder) -> Change {
        self.change_with(order, 0, LONG_MS)
    }

    pub(super) fn change_with(
        &self,
        order: ChangeOrder,
        length: usize,
        deadline_ms: u64,
    ) -> Change {
        let (client, session) = (Arc::clone(&self.client), self.session.clone());
        tokio::spawn(async move {
            client
                .call_mutating_with_verdict(&session, "remote", put(length), order, deadline_ms)
                .await
        })
    }

    /// The computer gets the next change.
    pub(super) async fn arrives(&mut self) -> EffectRef {
        let frame = self.computer.next_frame().await;
        let FedHeader::Call { effect, .. } = frame.header else {
            panic!("expected a change, got {:?}", frame.header);
        };
        let request: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
        let text = request["params"]["text"].as_str().unwrap();
        self.ran.push((effect.clone(), text.len()));
        effect
    }

    /// Send a change that the computer gets at once.
    pub(super) async fn out(&mut self, order: ChangeOrder) -> (Change, EffectRef) {
        let change = self.change(order);
        let effect = self.arrives().await;
        (change, effect)
    }

    /// The app sends nothing in the next 20 seconds but a keepalive.
    pub(super) async fn nothing_arrives(&mut self) {
        let frame = timeout(secs(20), self.computer.next_frame()).await;
        assert!(frame.is_err(), "the computer got {frame:?}");
    }

    /// The computer answers, and the caller hears it.
    pub(super) async fn answered(&mut self, change: Change, effect: &EffectRef) {
        self.computer.send(&reply(effect), b"done").await;
        told_that_it_ran(change).await;
    }

    pub(super) async fn is_unsettled(&self, effect: &EffectRef) -> bool {
        matches!(
            row_state(&self.client, effect.clone()).await,
            SendLogState::Unsettled
        )
    }

    /// The connection breaks, and the app connects again.
    pub(super) async fn reconnect(&mut self) -> Opening {
        self.computer.hang_up();
        let (opening, computer) = SlowComputer::connect(&self.client, &self.keys).await;
        self.computer = computer;
        opening
    }

    /// The new connection opens, its first change has the number `next` and is
    /// answered, and no change ever reached the computer twice.
    pub(super) async fn goes_on(&mut self, opening: Opening, next: u64) {
        self.catalogs += 1;
        self.session = self.computer.opened(opening, self.catalogs).await;
        let (change, effect) = self.out(named("next")).await;
        assert_eq!(effect.seq, next);
        self.answered(change, &effect).await;
        let numbers: HashSet<_> = self.ran.iter().map(|(effect, _)| effect.seq).collect();
        assert_eq!(numbers.len(), self.ran.len(), "{:?}", self.ran);
    }
}

pub(super) async fn told_that_it_ran(change: Change) {
    let (_, verdict) = change.await.unwrap().unwrap();
    assert_eq!(verdict, MutationVerdict::Ran);
}

pub(super) async fn told_that_it_failed(
    change: Change,
    expected: MutationVerdict,
) -> OriginCallError {
    let error = change.await.unwrap().unwrap_err();
    assert_eq!(error.verdict(), expected, "{error:?}");
    error
}

/// The changes that the next questions are about, in the order of their
/// numbers.
pub(super) async fn questions(computer: &mut SlowComputer, count: usize) -> Vec<EffectRef> {
    let mut asked = Vec::new();
    for _ in 0..count {
        match computer.next().await {
            FedHeader::EffectStatus { effect } => asked.push(effect),
            other => panic!("expected a question, got {other:?}"),
        }
    }
    asked.sort_by_key(|effect| effect.seq);
    asked
}

#[tokio::test(start_paused = true)]
async fn changes_with_two_names_go_side_by_side_and_those_with_one_name_in_turn() {
    let mut pair = Pair::new().await;
    let (first, first_effect) = pair.out(named("mail")).await;
    let second = pair.change_with(named("mail"), 2, LONG_MS);
    pair.nothing_arrives().await;
    let (other, other_effect) = pair.out(named("files")).await;

    // The second waits until the outcome of the first is saved, and not only
    // until the answer is there.
    let (saving, save) = pair.client.store.pause_settlement();
    pair.computer.send(&reply(&first_effect), b"done").await;
    saving.await.unwrap();
    let (now, now_effect) = pair.out(ChangeOrder::Now).await;
    assert_eq!(pair.ran.last().unwrap().1, 0, "the second one still waits");
    save.send(()).unwrap();
    told_that_it_ran(first).await;
    let second_effect = pair.arrives().await;
    assert_eq!(pair.ran.last().unwrap().1, 2);
    for (change, effect) in [
        (second, second_effect),
        (other, other_effect),
        (now, now_effect),
    ] {
        pair.answered(change, &effect).await;
    }
    assert_eq!(pair.ran.len(), 4);
}

#[tokio::test(start_paused = true)]
async fn changes_with_an_empty_name_go_out_one_at_a_time_in_the_order_of_their_calls() {
    let mut pair = Pair::new().await;
    let mut changes = Vec::new();
    for length in 1..=5 {
        changes.push(pair.change_with(in_turn(), length, LONG_MS));
        // Let it get in line before the next one.
        tokio::task::yield_now().await;
    }
    for (number, change) in (1..).zip(changes) {
        let effect = pair.arrives().await;
        assert_eq!(effect.seq, number);
        assert_eq!(pair.ran.last().unwrap().1 as u64, number);
        pair.nothing_arrives().await;
        pair.answered(change, &effect).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_computer_that_allows_fewer_changes_gets_fewer_at_once() {
    for (allowed, in_turn, at_once) in [(1, 1, 1), (2, 1, 2), (3, 2, 3), (4, 3, 4), (64, 3, 4)] {
        let mut hello = serving_hello();
        hello.max_in_flight = allowed;
        let mut pair = Pair::with_hello(hello, ROOM).await;
        let _in_turn = ["a", "b", "c", "d", "e"].map(|name| pair.change(named(name)));
        for _ in 0..in_turn {
            pair.arrives().await;
        }
        pair.nothing_arrives().await;
        let _now = [(); 5].map(|()| pair.change(ChangeOrder::Now));
        for _ in in_turn..at_once {
            pair.arrives().await;
        }
        pair.nothing_arrives().await;
        assert_eq!(pair.ran.len(), at_once, "the computer allows {allowed}");
    }
}

#[tokio::test(start_paused = true)]
async fn now_passes_three_slow_changes_and_four_do_not_hold_up_the_next_connection() {
    let mut pair = Pair::new().await;
    let mut slow = Vec::new();
    for name in ["mail", "files", "calendar"] {
        slow.push(pair.out(named(name)).await);
    }
    let waiting = pair.change(named("notes"));
    pair.nothing_arrives().await;
    let (stop, stopped) = pair.out(ChangeOrder::Now).await;
    pair.answered(stop, &stopped).await;
    pair.nothing_arrives().await;
    slow.push(pair.out(ChangeOrder::Now).await);

    let lost = Instant::now();
    let opening = pair.reconnect().await;
    // The newest change with a recorded outcome shows that the computer still
    // has its records.
    pair.computer.asked_about(&stopped).await;
    assert_took(lost.elapsed(), Duration::ZERO);
    pair.computer.send(&recorded(&stopped), b"done").await;
    let asked = questions(&mut pair.computer, 4).await;
    let (slow, effects): (Vec<_>, Vec<_>) = slow.into_iter().unzip();
    assert_eq!(asked, effects);
    for effect in &asked {
        pair.computer.send(&recorded(effect), b"done").await;
    }
    for change in slow {
        told_that_it_ran(change).await;
    }
    // The one that waited was never sent.
    told_that_it_failed(waiting, MutationVerdict::DidNotRun).await;
    pair.goes_on(opening, 6).await;
}

/// Changes and answers cross in every way that they can when a connection
/// breaks, and each caller hears what is true for its own change.
#[tokio::test(start_paused = true)]
async fn a_connection_that_breaks_in_a_frame_leaves_each_of_four_changes_its_own_outcome() {
    let mut pair = Pair::with_hello(serving_hello(), 4 * 1024).await;
    let (first, first_effect) = pair.out(named("a")).await;
    let (second, second_effect) = pair.out(named("b")).await;
    let (third, third_effect) = pair.out(named("c")).await;
    let fourth = pair.change_with(ChangeOrder::Now, 200 * 1024, LONG_MS);
    let waiting = pair.change(named("a"));
    // The computer gets only the first part of the fourth change.
    pair.computer.read_record().await;
    assert!(pair.computer.take_frame().is_none());

    let opening = pair.reconnect().await;
    let error = told_that_it_failed(waiting, MutationVerdict::DidNotRun).await;
    assert!(
        matches!(
            error,
            OriginCallError::Coordinator(CoordinatorError::RecoveryRequired)
        ),
        "{error:?}"
    );
    let asked = questions(&mut pair.computer, 4).await;
    let fourth_effect = effect_with(&first_effect, 4);
    assert_eq!(
        asked,
        [&first_effect, &second_effect, &third_effect, &fourth_effect].map(Clone::clone)
    );
    // The answers to the later three don't have to wait for the first.
    let computer = &mut pair.computer;
    computer.send(&not_found(&fourth_effect, true), b"").await;
    let error = told_that_it_failed(fourth, MutationVerdict::DidNotRun).await;
    assert!(matches!(error, OriginCallError::NotSent), "{error:?}");
    // The computer was started again and isn't working on this one any more.
    computer.send(&not_found(&third_effect, false), b"").await;
    let error = told_that_it_failed(third, MutationVerdict::Unknown).await;
    assert_eq!(unknown_cause(&error), UnknownCause::NobodyKnows);
    computer.send(&recorded(&second_effect), b"done").await;
    told_that_it_ran(second).await;
    assert!(!first.is_finished() && !opening.is_finished());
    computer.send(&recorded(&first_effect), b"done").await;
    told_that_it_ran(first).await;
    pair.goes_on(opening, 5).await;
}

#[tokio::test(start_paused = true)]
async fn an_open_change_is_not_confirmed_when_later_ones_settle_first() {
    let mut pair = Pair::new().await;
    let mut out = Vec::new();
    for name in ["a", "b", "c"] {
        out.push(pair.out(named(name)).await);
    }
    out.push(pair.out(ChangeOrder::Now).await);
    let first_effect = out[0].1.clone();
    let last_effect = out[3].1.clone();
    for (change, effect) in out.drain(1..).rev() {
        pair.answered(change, &effect).await;
    }
    pair.nothing_arrives().await;
    assert!(
        pair.computer.confirmed.is_empty(),
        "a confirmation would let the computer forget the open change"
    );

    // The app ends and starts again.
    let ends = async {
        assert!(matches!(pair.computer.next().await, FedHeader::Bye { .. }));
        pair.computer.hang_up();
    };
    tokio::join!(pair.client.shutdown(), ends);
    let (first, _) = out.pop().unwrap();
    let error = told_that_it_failed(first, MutationVerdict::Unknown).await;
    assert_eq!(unknown_cause(&error), UnknownCause::Stopped);
    pair.client = Arc::new(Client::new(Arc::clone(&pair.client.store)));
    let opening = pair.reconnect().await;
    pair.computer.asked_about(&last_effect).await;
    pair.computer.send(&recorded(&last_effect), b"done").await;
    pair.computer.asked_about(&first_effect).await;
    assert!(pair.is_unsettled(&first_effect).await);
    pair.computer.send(&recorded(&first_effect), b"done").await;
    pair.goes_on(opening, 5).await;
    assert!(!pair.is_unsettled(&first_effect).await);
    pair.nothing_arrives().await;
    assert_eq!(pair.computer.confirmed.last().unwrap().seq, 5);
    assert_eq!(pair.ran.len(), 5);
}

#[tokio::test(start_paused = true)]
async fn a_change_that_was_saved_in_spite_of_an_error_ends_the_session_and_is_settled_by_the_next()
{
    for fault in [AfterSave::ReportsAnError, AfterSave::Panics] {
        let mut pair = Pair::new().await;
        let store = Arc::clone(&pair.client.store);
        *store.next_intent_fault.lock().unwrap() = Some(fault);
        let (saving, save) = MemoryStore::pause_commit(&store.next_intent_pause);
        let change = pair.change(named("a"));
        saving.await.unwrap();
        let waiting = pair.change(named("a"));
        // Let it get in line behind the first.
        tokio::task::yield_now().await;
        save.send(()).unwrap();
        told_that_it_failed(change, MutationVerdict::Unknown).await;
        let error = told_that_it_failed(waiting, MutationVerdict::DidNotRun).await;
        assert!(
            matches!(
                error,
                OriginCallError::Coordinator(CoordinatorError::RecoveryRequired)
            ),
            "{fault:?}: {error:?}"
        );
        timeout(GUARD, async {
            while !pair.session.handle.is_closed() {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the session ends");

        let opening = pair.reconnect().await;
        let effect = EffectRef {
            incarnation: ORIGIN_INCARNATION.into(),
            seq: 1,
        };
        pair.computer.asked_about(&effect).await;
        assert!(pair.is_unsettled(&effect).await);
        pair.computer.send(&not_found(&effect, true), b"").await;
        pair.goes_on(opening, 2).await;
        assert!(matches!(
            row_state(&pair.client, effect).await,
            SendLogState::NotSent
        ));
        assert_eq!(pair.ran.len(), 1, "the first change never got out");
    }
}

#[tokio::test(start_paused = true)]
async fn a_question_behind_a_long_outgoing_change_does_not_end_the_session() {
    let mut pair = Pair::with_hello(serving_hello(), 64 * 1024).await;
    let start = Instant::now();
    let unanswered = pair.change_with(named("a"), 0, SHORT_MS);
    let effect = pair.arrives().await;
    sleep(secs(4)).await;
    let piece = pair.change_with(named("b"), 600 * 1024, LONG_MS);
    let mut answer = Some(unanswered);
    while pair.ran.len() < 2 {
        sleep(secs(5)).await;
        if let Some(unanswered) = answer.take() {
            told_that_it_failed(unanswered, MutationVerdict::Unknown).await;
        }
        pair.computer.read_record().await;
        if pair.computer.has_frame() {
            pair.arrives().await;
        }
    }
    let piece_effect = pair.ran[1].0.clone();
    pair.computer.asked_about(&effect).await;
    assert!(
        start.elapsed() > Duration::from_millis(SHORT_MS) + LATE_ANSWER + secs(20),
        "the question waited longer than an answer may take: {:?}",
        start.elapsed()
    );
    pair.computer.send(&recorded(&effect), b"done").await;
    pair.answered(piece, &piece_effect).await;
    assert!(!pair.is_unsettled(&effect).await);
    assert!(!pair.session.handle.is_closed());
    let (next, next_effect) = pair.out(named("a")).await;
    assert_eq!(next_effect.seq, 3);
    pair.answered(next, &next_effect).await;
}

#[tokio::test(start_paused = true)]
async fn the_questions_about_several_changes_share_one_allowance() {
    let mut pair = Pair::new().await;
    let orders = [named("a"), named("b"), named("c"), ChangeOrder::Now];
    let changes = orders.map(|order| pair.change_with(order, 0, SHORT_MS));
    for _ in 0..4 {
        pair.arrives().await;
    }
    for change in changes {
        told_that_it_failed(change, MutationVerdict::Unknown).await;
    }
    sleep(LATE_ANSWER - Duration::from_millis(100)).await;
    let mut times = Vec::new();
    for _ in 0..4 {
        questions(&mut pair.computer, 1).await;
        times.push(Instant::now());
    }
    let spread = times[3] - times[0];
    assert!(
        spread >= Duration::from_millis(92) && spread < Duration::from_millis(120),
        "four questions came within {spread:?}"
    );
}

/// The computer forgets what is confirmed. So the confirmed prefix must never
/// pass a number that is given out but not saved yet.
#[tokio::test(start_paused = true)]
async fn no_confirmation_passes_a_change_that_is_being_saved() {
    let mut pair = Pair::new().await;
    let store = Arc::clone(&pair.client.store);
    let (first, first_effect) = pair.out(named("a")).await;
    let (saving, save) = MemoryStore::pause_commit(&store.next_intent_pause);
    let second = pair.change_with(ChangeOrder::Now, 2, LONG_MS);
    saving.await.unwrap();
    let third = pair.change_with(ChangeOrder::Now, 3, LONG_MS);
    pair.answered(first, &first_effect).await;
    // The clock stands still by itself while the store is busy. The client reads
    // what is confirmed on a thread of its own, which takes real time, and says
    // it with its next keepalive.
    for round in 0..10 {
        let real = Duration::from_millis(5 << round);
        tokio::task::spawn_blocking(move || std::thread::sleep(real))
            .await
            .unwrap();
        advance(secs(15)).await;
        pair.computer.read_record().await;
        assert!(pair.computer.take_frame().is_none());
        if !pair.computer.confirmed.is_empty() {
            break;
        }
    }
    assert_eq!(pair.computer.confirmed, [first_effect]);
    assert_eq!(
        store.state.lock().unwrap().journal,
        [(Step::Number, 1), (Step::Save, 1), (Step::Number, 2)],
        "the third change gets no number before the second is saved"
    );

    save.send(()).unwrap();
    for (change, number) in [(second, 2), (third, 3)] {
        let effect = pair.arrives().await;
        assert_eq!(effect.seq, number);
        assert_eq!(pair.ran.last().unwrap().1 as u64, number);
        pair.answered(change, &effect).await;
    }
    pair.nothing_arrives().await;
    assert_eq!(pair.computer.confirmed.last().unwrap().seq, 3);
}

#[tokio::test(start_paused = true)]
async fn a_new_connection_waits_for_the_store_work_of_a_session_that_is_gone() {
    let mut pair = Pair::new().await;
    let store = Arc::clone(&pair.client.store);
    let (saving, save) = MemoryStore::pause_commit(&store.next_intent_pause);
    *store.next_intent_fault.lock().unwrap() = Some(AfterSave::ReportsAnError);
    let change = pair.change(named("a"));
    saving.await.unwrap();
    let peer = pair.session.peer_epoch().fingerprint.clone();
    pair.computer.hang_up();

    // The first connection to another computer drops the lanes that nobody
    // holds any more. The store still works for this one.
    let mut other = Pair {
        client: Arc::clone(&pair.client),
        ..Pair::new().await
    };
    let opening = other.reconnect().await;
    other.catalogs += 1;
    pair.session = other.computer.opened(opening, other.catalogs).await;
    assert!(pair.client.has_lane(&peer));

    let opening = pair.reconnect().await;
    save.send(()).unwrap();
    told_that_it_failed(change, MutationVerdict::Unknown).await;
    let effect = EffectRef {
        incarnation: ORIGIN_INCARNATION.into(),
        seq: 1,
    };
    pair.computer.asked_about(&effect).await;
    pair.computer.send(&not_found(&effect, true), b"").await;
    pair.goes_on(opening, 2).await;
}

/// The other causes are checked where the tests above and those of a single
/// change bring them about.
#[tokio::test(start_paused = true)]
async fn an_unknown_outcome_tells_a_lost_connection_from_a_failure_of_this_device() {
    let mut pair = Pair::new().await;
    // The answer can't be saved.
    let (change, effect) = pair.out(named("a")).await;
    pair.client
        .store
        .state
        .lock()
        .unwrap()
        .recorded_settlement_failures = 1;
    pair.computer.send(&reply(&effect), b"done").await;
    let error = told_that_it_failed(change, MutationVerdict::Unknown).await;
    assert_eq!(unknown_cause(&error), UnknownCause::DeviceFailed);
    let opening = pair.reconnect().await;
    pair.computer.asked_about(&effect).await;
    pair.computer.send(&recorded(&effect), b"done").await;
    pair.goes_on(opening, 2).await;

    // No new connection comes before the deadline.
    let start = Instant::now();
    let change = pair.change_with(named("a"), 0, SHORT_MS);
    pair.arrives().await;
    pair.computer.hang_up();
    let error = told_that_it_failed(change, MutationVerdict::Unknown).await;
    assert_took(start.elapsed(), Duration::from_millis(SHORT_MS));
    assert_eq!(unknown_cause(&error), UnknownCause::ConnectionEnded);
}

#[tokio::test(start_paused = true)]
async fn a_read_whose_answer_was_left_out_says_so() {
    let mut pair = Pair::new().await;
    let reading = read(&pair.client, &pair.session);
    let effect = pair.computer.call().await;
    pair.computer.send(&reply_without_body(&effect), b"").await;
    let error = reading.await.unwrap().0.unwrap_err();
    assert_eq!(unknown_cause(&error), UnknownCause::AnswerLeftOut);
}

impl Pair {
    /// Nothing but keepalives comes from the app for this long.
    async fn is_quiet_for(&mut self, time: Duration) {
        let frame = timeout(time, self.computer.next_frame()).await;
        assert!(frame.is_err(), "the computer got {frame:?}");
    }
}

/// A computer keeps every change until the device confirms it, and refuses all
/// new ones once it holds 4,096. So an app that sends something every few
/// seconds, such as the pieces of an upload, has to confirm its changes, too.
#[tokio::test(start_paused = true)]
async fn an_app_that_is_never_quiet_for_long_still_confirms_its_changes() {
    let mut pair = Pair::new().await;
    for number in 1..=200 {
        let (change, effect) = pair.out(named("upload")).await;
        let confirmed = pair.computer.confirmed.last().map(|settled| settled.seq);
        assert_eq!(confirmed, (number > 1).then(|| number - 1));
        pair.answered(change, &effect).await;
        pair.is_quiet_for(secs(5)).await;
    }
}

/// The same for an app that is open for a few seconds each time. Its store keeps
/// the same incarnation after a restart, as `ClientStore` allows for a phone, so
/// no change here belongs to an earlier start.
#[tokio::test(start_paused = true)]
async fn an_app_that_is_open_for_seconds_only_still_confirms_its_changes() {
    let mut pair = Pair::new().await;
    for _ in 0..3 {
        let (change, effect) = pair.out(named("a")).await;
        pair.answered(change, &effect).await;
        pair.is_quiet_for(secs(10)).await;
        assert_ne!(pair.computer.confirmed.last(), Some(&effect));
        let opening = pair.reconnect().await;
        // The library checks that the computer still has the newest change.
        pair.computer.asked_about(&effect).await;
        pair.computer.send(&recorded(&effect), b"done").await;
        pair.catalogs += 1;
        pair.session = pair.computer.opened(opening, pair.catalogs).await;
        pair.is_quiet_for(secs(1)).await;
        assert_eq!(pair.computer.confirmed, [effect]);
    }
}

/// An app may lower the largest answer that it takes, for example in an update
/// for devices with little memory. An open change whose recorded outcome is
/// larger can't be settled then, but the app must still be able to connect.
#[tokio::test(start_paused = true)]
async fn an_outcome_that_no_longer_fits_does_not_keep_the_app_from_connecting() {
    let mut pair = Pair::new().await;
    let (change, effect) = pair.out(named("a")).await;
    let opening = pair.reconnect().await;
    pair.computer.asked_about(&effect).await;
    pair.computer.send(&too_long(&effect), b"").await;
    let error = told_that_it_failed(change, MutationVerdict::Unknown).await;
    assert_eq!(unknown_cause(&error), UnknownCause::AnswerLeftOut);
    assert!(error.to_string().contains("the change ran"), "{error}");

    // Other changes go on, also one that waited for this one.
    pair.goes_on(opening, 2).await;
    let (after, after_effect) = pair.out(named("a")).await;
    pair.answered(after, &after_effect).await;
    // It isn't asked about again on this connection, and it isn't confirmed.
    pair.nothing_arrives().await;
    assert!(pair.is_unsettled(&effect).await);
    assert!(pair.computer.confirmed.is_empty());

    // The app allows long answers again.
    let opening = pair.reconnect().await;
    pair.computer.asked_about(&after_effect).await;
    pair.computer.send(&recorded(&after_effect), b"done").await;
    pair.computer.asked_about(&effect).await;
    pair.computer.send(&recorded(&effect), b"long").await;
    pair.goes_on(opening, 4).await;
    let state = row_state(&pair.client, effect).await;
    assert!(matches!(state, SendLogState::Recorded { body: Some(body), .. } if body == b"long"));
}

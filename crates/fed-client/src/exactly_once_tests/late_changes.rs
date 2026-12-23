//! What becomes of a change that isn't answered by its deadline, and of the
//! session that carried it. The computer is played by hand on a paused clock.

use super::{
    arriving_answers::{
        assert_given_up, assert_took, change, recorded, reply, secs, Change, Keys, SlowComputer,
        PATIENCE,
    },
    *,
};
use tokio::time::{sleep, Instant};

/// How long the computer's answer may come after the caller's deadline.
const LATE_ANSWER: Duration = Duration::from_secs(2);
/// How long the library waits for the answer to a status question.
const STATUS_ANSWER: Duration = Duration::from_secs(10);

fn deadline_error(effect: &EffectRef) -> (Vec<u8>, &'static [u8]) {
    let header = call_frame_header(&effect.incarnation, effect.seq, "error", false, true, false);
    (
        header,
        br#"{"code":"fed_deadline","message":"deadline exceeded"}"#,
    )
}

fn not_found(effect: &EffectRef, complete: bool) -> Vec<u8> {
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

/// The outcome in the store once the row is settled.
async fn settled(client: &Client, effect: &EffectRef) -> SendLogState {
    timeout(GUARD, async {
        loop {
            let state = row_state(client, effect.clone()).await;
            if !matches!(state, SendLogState::Unsettled) {
                break state;
            }
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the row is settled")
}

/// The computer can't tell the outcome, so the library asks for it at once.
fn lost_result(effect: &EffectRef) -> (Vec<u8>, &'static [u8]) {
    let header = call_frame_header(&effect.incarnation, effect.seq, "error", false, true, false);
    (
        header,
        br#"{"code":"fed_dispatch_ambiguous","message":"local dispatch outcome is unknown"}"#,
    )
}

/// One change, sent to a computer that hasn't answered yet.
struct Unanswered {
    client: Arc<Client>,
    keys: Keys,
    session: OriginSession,
    computer: SlowComputer,
    start: Instant,
    pending: Change,
    effect: EffectRef,
}

impl Unanswered {
    async fn start() -> Self {
        let client = Arc::new(Client::new(MemoryStore::new()));
        let keys = Keys::new();
        let (session, mut computer) = SlowComputer::ready(&client, &keys).await;
        let start = Instant::now();
        let pending = change(&client, &session);
        let effect = computer.call().await;
        Self {
            client,
            keys,
            session,
            computer,
            start,
            pending,
            effect,
        }
    }

    /// The caller hears at its deadline that the outcome is unknown.
    async fn give_up(&mut self) {
        let result = (&mut self.pending).await.unwrap();
        assert_took(self.start.elapsed(), PATIENCE);
        assert_given_up(result, &self.effect);
        assert!(matches!(
            row_state(&self.client, self.effect.clone()).await,
            SendLogState::Unsettled
        ));
        assert!(!self.session.handle.is_closed());
    }

    /// The next change goes out on the same session and directly after this
    /// one, and it is answered.
    async fn next_change_works(&mut self) {
        let next = change(&self.client, &self.session);
        let effect = self.computer.call().await;
        assert_eq!(effect.seq, self.effect.seq + 1);
        self.computer.send(&reply(&effect), b"next").await;
        let (answer, verdict) = next.await.unwrap().unwrap();
        assert_eq!(
            (&answer.body[..], verdict),
            (&b"next"[..], MutationVerdict::Ran)
        );
        assert!(!self.session.handle.is_closed());
    }
}

#[tokio::test(start_paused = true)]
async fn a_change_without_an_answer_leaves_the_session_and_its_other_calls_alone() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let keys = Keys::new();
    let (session, mut computer) = SlowComputer::ready(&client, &keys).await;
    let mut watch = session
        .open_watch("remote", "get.watch", b"{}".to_vec())
        .await
        .unwrap();
    assert!(matches!(
        computer.next().await,
        FedHeader::Subscribe { id: 1, .. }
    ));
    computer.send(br#"{"type":"open","id":1}"#, b"").await;
    let read = tokio::spawn({
        let (client, session) = (Arc::clone(&client), session.clone());
        async move {
            let body = br#"{"method":"get","params":{}}"#.to_vec();
            client
                .call_unary(&session, "remote", CallSurface::Management, body, 20_000)
                .await
        }
    });
    let read_call = computer.call().await;

    let start = Instant::now();
    let pending = change(&client, &session);
    let effect = computer.call().await;
    let mut unanswered = Unanswered {
        client,
        keys,
        session,
        computer,
        start,
        pending,
        effect,
    };
    unanswered.give_up().await;
    let computer = &mut unanswered.computer;
    computer.asked_about(&unanswered.effect).await;
    assert_took(start.elapsed(), PATIENCE + LATE_ANSWER);

    computer.send(&reply(&read_call), b"page").await;
    assert_eq!(read.await.unwrap().unwrap().body, b"page");
    computer
        .send(br#"{"type":"notice","id":1}"#, br#"{"n":1}"#)
        .await;
    assert_eq!(watch.next().await.unwrap().unwrap(), br#"{"n":1}"#);

    computer.send(&recorded(&unanswered.effect), b"{}").await;
    assert!(matches!(
        settled(&unanswered.client, &unanswered.effect).await,
        SendLogState::Recorded { .. }
    ));
    unanswered.next_change_works().await;
}

#[tokio::test(start_paused = true)]
async fn the_computers_own_late_deadline_leads_to_the_question_at_once() {
    let mut unanswered = Unanswered::start().await;
    unanswered.give_up().await;
    sleep(secs(1)).await;
    let (header, body) = deadline_error(&unanswered.effect);
    unanswered.computer.send(&header, body).await;
    unanswered.computer.asked_about(&unanswered.effect).await;
    assert_took(unanswered.start.elapsed(), PATIENCE + secs(1));

    // The computer isn't working on the change and has no outcome of it.
    let lost = not_found(&unanswered.effect, false);
    unanswered.computer.send(&lost, b"").await;
    assert!(matches!(
        settled(&unanswered.client, &unanswered.effect).await,
        SendLogState::Ambiguous
    ));
    unanswered.next_change_works().await;
}

#[tokio::test(start_paused = true)]
async fn a_late_answer_settles_the_change_without_a_question() {
    let mut unanswered = Unanswered::start().await;
    unanswered.give_up().await;
    sleep(Duration::from_millis(1_900)).await;
    let answer = reply(&unanswered.effect);
    unanswered.computer.send(&answer, b"late").await;
    assert!(matches!(
        settled(&unanswered.client, &unanswered.effect).await,
        SendLogState::Recorded { body, .. } if body.as_deref() == Some(b"late")
    ));
    // The next frame is the next change and not a status question.
    unanswered.next_change_works().await;
}

#[tokio::test(start_paused = true)]
async fn a_question_that_nobody_answers_ends_the_session() {
    let mut unanswered = Unanswered::start().await;
    unanswered.give_up().await;
    unanswered.computer.asked_about(&unanswered.effect).await;
    timeout(GUARD, async {
        while !unanswered.session.handle.is_closed() {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert_took(
        unanswered.start.elapsed(),
        PATIENCE + LATE_ANSWER + STATUS_ANSWER,
    );
    assert!(matches!(
        row_state(&unanswered.client, unanswered.effect.clone()).await,
        SendLogState::Unsettled
    ));

    let (opening, mut next) = SlowComputer::connect(&unanswered.client, &unanswered.keys).await;
    next.asked_about(&unanswered.effect).await;
    next.send(&recorded(&unanswered.effect), b"{}").await;
    opening.await.unwrap().unwrap();
    assert!(matches!(
        row_state(&unanswered.client, unanswered.effect).await,
        SendLogState::Recorded { .. }
    ));
}

#[tokio::test(start_paused = true)]
async fn a_lost_connection_ends_the_question_and_frees_the_next_session() {
    let mut unanswered = Unanswered::start().await;
    unanswered.give_up().await;
    unanswered.computer.asked_about(&unanswered.effect).await;
    let Unanswered {
        client,
        keys,
        computer,
        effect,
        ..
    } = unanswered;
    let lost = Instant::now();
    drop(computer);
    let (opening, mut next) = SlowComputer::connect(&client, &keys).await;
    // The old question's own ten seconds don't hold the next one up.
    next.asked_about(&effect).await;
    assert_took(lost.elapsed(), Duration::ZERO);
    next.send(&recorded(&effect), b"{}").await;
    opening.await.unwrap().unwrap();
}

/// The same while the caller of the change still waits.
#[tokio::test(start_paused = true)]
async fn a_lost_connection_ends_the_question_of_a_waiting_caller_too() {
    let mut unanswered = Unanswered::start().await;
    let (header, body) = lost_result(&unanswered.effect);
    unanswered.computer.send(&header, body).await;
    unanswered.computer.asked_about(&unanswered.effect).await;
    unanswered.computer.hang_up();
    let lost = Instant::now();
    let (opening, mut next) = SlowComputer::connect(&unanswered.client, &unanswered.keys).await;
    next.asked_about(&unanswered.effect).await;
    assert_took(lost.elapsed(), Duration::ZERO);
    next.send(&recorded(&unanswered.effect), b"done").await;
    opening.await.unwrap().unwrap();
    let (answer, verdict) = unanswered.pending.await.unwrap().unwrap();
    assert_eq!(
        (&answer.body[..], verdict),
        (&b"done"[..], MutationVerdict::Ran)
    );
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_came_before_the_connection_broke_counts() {
    for caller_waits in [true, false] {
        let mut unanswered = Unanswered::start().await;
        if caller_waits {
            let (header, body) = lost_result(&unanswered.effect);
            unanswered.computer.send(&header, body).await;
        } else {
            unanswered.give_up().await;
        }
        unanswered.computer.asked_about(&unanswered.effect).await;
        let answer = recorded(&unanswered.effect);
        unanswered.computer.send(&answer, b"done").await;
        unanswered.computer.hang_up();
        assert!(matches!(
            settled(&unanswered.client, &unanswered.effect).await,
            SendLogState::Recorded { body, .. } if body.as_deref() == Some(b"done")
        ));
        if caller_waits {
            let (answer, verdict) = unanswered.pending.await.unwrap().unwrap();
            assert_eq!(
                (&answer.body[..], verdict),
                (&b"done"[..], MutationVerdict::Ran)
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_dropped_change_is_settled_on_its_session_too() {
    let mut unanswered = Unanswered::start().await;
    unanswered.pending.abort();
    assert!((&mut unanswered.pending).await.unwrap_err().is_cancelled());
    assert!(matches!(unanswered.computer.next().await,
        FedHeader::CallCancel { effect } if effect == unanswered.effect));
    unanswered.computer.asked_about(&unanswered.effect).await;
    assert_took(unanswered.start.elapsed(), PATIENCE + LATE_ANSWER);
    let never_ran = not_found(&unanswered.effect, true);
    unanswered.computer.send(&never_ran, b"").await;
    assert!(matches!(
        settled(&unanswered.client, &unanswered.effect).await,
        SendLogState::NotSent
    ));
    unanswered.next_change_works().await;
}

#[tokio::test(start_paused = true)]
async fn a_change_that_waits_behind_an_unsettled_one_past_its_deadline_is_never_sent() {
    let mut unanswered = Unanswered::start().await;
    sleep(secs(1)).await;
    let waiting = change(&unanswered.client, &unanswered.session);
    unanswered.give_up().await;
    unanswered.computer.asked_about(&unanswered.effect).await;
    // Its deadline passed a second after the first one's, while the first was
    // still unsettled.
    let error = waiting.await.unwrap().unwrap_err();
    assert!(matches!(error, OriginCallError::Deadline), "{error:?}");
    assert_eq!(error.verdict(), MutationVerdict::DidNotRun);
    assert!(!unanswered.session.handle.is_closed());
    let answer = recorded(&unanswered.effect);
    unanswered.computer.send(&answer, b"{}").await;
    settled(&unanswered.client, &unanswered.effect).await;
    // The computer sees the third change next, with the number after the first.
    unanswered.next_change_works().await;
}

#[tokio::test(start_paused = true)]
async fn a_rotating_session_leaves_the_change_to_its_successor() {
    let mut unanswered = Unanswered::start().await;
    unanswered.session.start_rotation().unwrap();
    unanswered.give_up().await;
    // The lane is free at once, and the computer isn't asked.
    unanswered.session.calls_drained().await.unwrap();
    assert_took(unanswered.start.elapsed(), PATIENCE);
    let mut bytes = Vec::new();
    assert!(
        timeout(secs(8), unanswered.computer.receive(&mut bytes))
            .await
            .is_err(),
        "a rotating session sends nothing more"
    );
    assert!(!unanswered.session.handle.is_closed());
}

#[tokio::test(start_paused = true)]
async fn a_shutdown_does_not_wait_for_a_late_answer() {
    let mut unanswered = Unanswered::start().await;
    unanswered.give_up().await;
    let stopping = Instant::now();
    // The computer hangs up as soon as it has read the goodbye.
    let computer = async {
        assert!(matches!(
            unanswered.computer.next().await,
            FedHeader::Bye { .. }
        ));
        assert_took(stopping.elapsed(), Duration::ZERO);
        drop(unanswered.computer);
    };
    tokio::join!(unanswered.client.shutdown(), computer);
    assert_took(stopping.elapsed(), Duration::ZERO);
    let store = &unanswered.client.store;
    let row = store.effect(&unanswered.effect).unwrap().unwrap();
    assert!(matches!(row.state, SendLogState::Unsettled));
}

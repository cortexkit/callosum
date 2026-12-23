//! Throwaway tests of an audit before the release. Each asserts what a caller
//! may expect, so a red test here is a finding and no broken build.

use super::{
    arriving_answers::{recorded, secs, Keys, SlowComputer},
    *,
};
use tokio::time::{sleep, Instant};

const LONG_MS: u64 = 600_000;

fn status_unknown(effect: &EffectRef) -> Vec<u8> {
    effect_status_result_header(
        &effect.incarnation,
        effect.seq,
        EPOCH,
        EffectStatusKind::NotFound,
        None,
        false,
        false,
    )
}

fn error_frame(effect: &EffectRef) -> Vec<u8> {
    call_frame_header(&effect.incarnation, effect.seq, "error", false, true, false)
}

fn spawn_change(
    client: &Arc<Client>,
    session: &OriginSession,
    order: &str,
    deadline_ms: u64,
) -> JoinHandle<Result<(Terminal, MutationVerdict), OriginCallError>> {
    let (client, session) = (Arc::clone(client), session.clone());
    let order = ChangeOrder::InTurn(order.to_owned());
    tokio::spawn(async move {
        let request = OriginRequest::Unary {
            surface: CallSurface::Management,
            body: br#"{"method":"put","params":{}}"#.to_vec(),
        };
        client
            .call_mutating_with_verdict(&session, "remote", request, order, deadline_ms)
            .await
    })
}

/// A watch that nobody reads must not end one that is read at once.
#[tokio::test(start_paused = true)]
async fn an_unread_watch_does_not_end_another_one() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let mut hello = serving_hello();
    hello.max_subscriptions = 4;
    let (opening, mut computer) =
        SlowComputer::connect_as(&client, &Keys::new(), hello, 1 << 20).await;
    let session = computer.opened(opening, 1).await;
    let mut watches = Vec::new();
    for id in 1..=2 {
        let watch = session
            .open_watch("remote", "get.watch", b"{}".to_vec())
            .await
            .unwrap();
        assert!(matches!(computer.next().await, FedHeader::Subscribe { .. }));
        computer
            .send(format!(r#"{{"type":"open","id":{id}}}"#).as_bytes(), b"")
            .await;
        watches.push(watch);
    }
    let mut read_at_once = watches.pop().unwrap();
    let _unread = watches.pop().unwrap();
    // 32 notices of the largest size that a computer relays, all for the watch
    // that the app doesn't read.
    let notice = vec![b' '; 256 * 1024];
    for _ in 0..32 {
        computer.send(br#"{"type":"notice","id":1}"#, &notice).await;
    }
    computer.send(br#"{"type":"notice","id":2}"#, b"{}").await;
    let got = timeout(GUARD, read_at_once.next()).await.expect("an item");
    assert!(
        matches!(&got, Some(Ok(body)) if body == b"{}"),
        "the watch that is read got {got:?}"
    );
}

/// The app asked for the second change to wait for the first. The computer
/// says that the first has no outcome yet, which is also its answer while the
/// change is still running.
#[tokio::test(start_paused = true)]
async fn a_change_in_turn_does_not_overtake_one_that_still_runs() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (session, mut computer) = SlowComputer::ready(&client, &Keys::new()).await;
    let first = spawn_change(&client, &session, "volume", 5_000);
    let first_effect = computer.call().await;
    let second = spawn_change(&client, &session, "volume", LONG_MS);
    let error = first.await.unwrap().unwrap_err();
    assert_eq!(error.verdict(), MutationVerdict::Unknown);
    computer.asked_about(&first_effect).await;
    sleep(secs(3)).await;
    computer.send(&status_unknown(&first_effect), b"").await;
    let next = timeout(secs(10), computer.next()).await;
    assert!(
        next.is_err(),
        "the second change went out while the first may still run: {next:?}"
    );
    drop(second);
}

/// The connection breaks while a change runs that has ten minutes to finish.
#[tokio::test(start_paused = true)]
async fn a_change_that_finishes_after_a_reconnect_tells_its_caller() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let keys = Keys::new();
    let (session, mut computer) = SlowComputer::ready(&client, &keys).await;
    let start = Instant::now();
    let change = spawn_change(&client, &session, "a", LONG_MS);
    let effect = computer.call().await;
    sleep(secs(5)).await;
    computer.hang_up();
    let (opening, mut computer) = SlowComputer::connect(&client, &keys).await;
    computer.asked_about(&effect).await;
    // A computer holds its answer for 3 seconds and then says that it knows no
    // outcome yet.
    sleep(secs(3)).await;
    computer.send(&status_unknown(&effect), b"").await;
    let _session = computer.opened(opening, 2).await;
    sleep(secs(1)).await;
    assert!(
        !change.is_finished(),
        "after {:?} of 600 s the caller was told {:?}",
        start.elapsed(),
        change.await.unwrap()
    );
    // The change finishes ten seconds later.
    sleep(secs(10)).await;
    if let Ok(FedHeader::EffectStatus { effect }) = timeout(secs(120), computer.next()).await {
        computer.send(&recorded(&effect), b"done").await;
    }
    let result = change.await.unwrap();
    assert!(
        matches!(&result, Ok((_, MutationVerdict::Ran))),
        "after {:?} of 600 s the caller was told {result:?}",
        start.elapsed()
    );
}

/// The connection breaks while the library asks about a change whose caller
/// still waits.
#[tokio::test(start_paused = true)]
async fn a_question_of_a_lost_connection_does_not_hold_up_the_next_one() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let keys = Keys::new();
    let (session, mut computer) = SlowComputer::ready(&client, &keys).await;
    let change = spawn_change(&client, &session, "a", LONG_MS);
    let effect = computer.call().await;
    computer
        .send(
            &error_frame(&effect),
            br#"{"code":"fed_dispatch_ambiguous","message":"local dispatch outcome is unknown"}"#,
        )
        .await;
    computer.asked_about(&effect).await;
    computer.hang_up();
    let lost = Instant::now();
    let (opening, mut computer) = SlowComputer::connect(&client, &keys).await;
    computer.asked_about(&effect).await;
    let waited = lost.elapsed();
    computer.send(&recorded(&effect), b"done").await;
    opening.await.unwrap().unwrap();
    change.await.unwrap().unwrap();
    assert!(
        waited < secs(1),
        "the next connection waited {waited:?} before it could ask"
    );
}

/// The same after a reconnect, long before the deadline of the first change.
/// The computer keeps running a change whose connection is gone.
#[tokio::test(start_paused = true)]
async fn a_change_in_turn_does_not_overtake_one_that_still_runs_after_a_reconnect() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let keys = Keys::new();
    let (session, mut computer) = SlowComputer::ready(&client, &keys).await;
    let first = spawn_change(&client, &session, "volume", LONG_MS);
    let effect = computer.call().await;
    sleep(secs(5)).await;
    computer.hang_up();
    let (opening, mut computer) = SlowComputer::connect(&client, &keys).await;
    computer.asked_about(&effect).await;
    sleep(secs(3)).await;
    computer.send(&status_unknown(&effect), b"").await;
    let session = computer.opened(opening, 2).await;
    let second = spawn_change(&client, &session, "volume", LONG_MS);
    let overtook = loop {
        match timeout(secs(10), computer.next()).await {
            Ok(FedHeader::Call { effect, .. }) => break Some(effect),
            Ok(_) => {}
            Err(_) => break None,
        }
    };
    assert!(
        overtook.is_none(),
        "{overtook:?} went out while {effect:?} still runs"
    );
    drop((first, second));
}

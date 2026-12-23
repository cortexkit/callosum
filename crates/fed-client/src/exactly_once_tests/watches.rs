//! Several watches on one connection. The computer is played by hand.

use super::{
    arriving_answers::{Keys, SlowComputer},
    *,
};

#[tokio::test(start_paused = true)]
async fn an_unread_watch_does_not_end_one_that_is_read() {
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
    let mut unread = watches.pop().unwrap();
    // 32 notices of the largest size that a computer relays, all for the watch
    // that the app doesn't read, use up the room.
    let notice = vec![b' '; 256 * 1024];
    for _ in 0..32 {
        computer.send(br#"{"type":"notice","id":1}"#, &notice).await;
    }
    for _ in 0..2 {
        computer.send(br#"{"type":"notice","id":2}"#, b"{}").await;
        let got = timeout(GUARD, read_at_once.next()).await.expect("an item");
        assert!(
            matches!(&got, Some(Ok(body)) if body == b"{}"),
            "the watch that is read got {got:?}"
        );
    }
    // The app learns that it missed notices, and the computer is asked to stop.
    let got = timeout(GUARD, unread.next()).await.expect("an item");
    assert!(
        matches!(&got, Some(Err(WatchError::Ended { reason, .. })) if reason == "lagged"),
        "{got:?}"
    );
    assert!(matches!(
        computer.next().await,
        FedHeader::Unsubscribe { id: 1 }
    ));
}

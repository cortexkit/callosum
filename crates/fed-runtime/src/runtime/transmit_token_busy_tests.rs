// How a transmit token reports a session whose command queue stays full.

use super::*;

/// A transmit token whose session queue never frees a slot before the call's
/// deadline answers `Busy`, like an origin call parked on the peer link. The
/// session is still up, so reporting it closed would turn a full queue into
/// `fed_partition`.
#[tokio::test]
async fn transmit_token_on_a_full_session_queue_is_busy_not_closed() {
    let (driver, handle, _remote) = unpolled_session().await;
    // Nothing runs the driver, so queued frames stay queued until it is full.
    loop {
        // Tokio's cooperative budget can make a send report Pending while the
        // queue still has room; `unconstrained` lifts it so Pending means full.
        let send = tokio::task::unconstrained(handle.send(outbound_catalog(1)));
        tokio::pin!(send);
        if futures_util::poll!(send.as_mut()).is_pending() {
            break;
        }
    }
    let token = TransmitToken {
        handle: handle.clone(),
        generation: 1,
    };
    let call = OutboundFrame {
        header_json: br#"{"type":"call"}"#.to_vec(),
        body: Vec::new(),
    };
    let outcome = timeout(
        Duration::from_secs(10),
        token.send(call, Duration::from_millis(100)),
    )
    .await
    .expect("the token held the call past its deadline");
    assert!(
        matches!(outcome, Err(PeerLinkSendError::Busy)),
        "a full but live session is busy, not closed"
    );
    assert!(!handle.is_closed());
    drop(driver);
}

// How a pure (never ledgered) call's terminal reaches the local caller.
//
// A pure call has no send-log row, so `await_outcome` hands its terminal
// straight to `terminal_to_handler_outcome` without the settlement checks a
// mutating call goes through. These tests pin what that shorter path must
// still refuse or format.

use super::*;

/// A paired peer that answers a pure call with `body_omitted:true` is not
/// following fed-wire: the bit is only legal on a recorded replay, and a pure
/// call is never recorded. The local caller must see `fed_internal`, not an
/// empty successful response the peer never actually produced.
#[tokio::test]
async fn pure_call_terminal_with_omitted_body_is_fed_internal_not_empty_success() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let pump = harness.spawn_origin_pump();
    let handler = harness.handler(true, 300_000);
    let task = tokio::spawn(async move {
        handler
            .handle_request(CancellationToken::new(), call_body("pure"))
            .await
    });
    let (effect, mutating, _) =
        take_call(harness.next_peer_call_frame(Duration::from_secs(30)).await);
    assert_eq!(mutating, Some(false), "the call under test must be pure");

    // An empty `response` terminal with the omitted-body bit set. fed-core
    // accepts the header: it rejects only a NON-empty omitted body.
    let header = call_frame_header(&effect.incarnation, effect.seq, "response", false, true, true);
    let frame = encode_frame(&header, &[]).unwrap();
    harness
        .peer_noise
        .send_all(&mut harness.peer_stream, &frame)
        .await
        .unwrap();

    let outcome = timeout(Duration::from_secs(30), task)
        .await
        .expect("the omitted-body terminal should complete the local call")
        .unwrap();
    assert_eq!(
        outcome,
        subc_client_rs::HandlerOutcome::Error {
            code: "fed_internal".to_string(),
            message: "peer omitted a pure-call body".to_string(),
        },
        "an omitted pure-call body must not become an empty success"
    );
    assert!(
        harness.store.send_log_get(&effect).unwrap().is_none(),
        "a pure call must leave no send-log row"
    );
    pump.abort();
    harness.cleanup();
}

/// Session rotation fails only non-mutating waiters (`complete_rotation`
/// skips mutating ones). Those calls have no send-log row, so the error must
/// read exactly like the same "session lost" error a pure call gets from a
/// plain session close: no `[effect:inc:seq]` suffix pointing an operator at a
/// ledgered effect that does not exist.
#[tokio::test]
async fn rotation_error_on_pure_call_has_no_effect_suffix() {
    let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let handler = harness.handler(true, 300_000);
    let effect = EffectRef {
        incarnation: harness.store.incarnation().to_string(),
        seq: 1,
    };
    let lost = || {
        subc_protocol::ErrorBody::new(
            "fed_partition".to_string(),
            "session to origin peer lost before terminal".to_string(),
        )
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);

    let (rotation_tx, rotation_rx) = oneshot::channel();
    rotation_tx
        .send(OutboundReply::RotationError(lost()))
        .unwrap_or_else(|_| panic!("rotation reply receiver dropped"));
    let rotation = handler
        .await_outcome(
            effect.clone(),
            rotation_rx,
            CancellationToken::new(),
            None,
            None,
            deadline,
        )
        .await;

    let (close_tx, close_rx) = oneshot::channel();
    close_tx
        .send(OutboundReply::LocalError(lost()))
        .unwrap_or_else(|_| panic!("close reply receiver dropped"));
    let close = handler
        .await_outcome(
            effect,
            close_rx,
            CancellationToken::new(),
            None,
            None,
            deadline,
        )
        .await;

    let expected = subc_client_rs::HandlerOutcome::Error {
        code: "fed_partition".to_string(),
        message: "session to origin peer lost before terminal".to_string(),
    };
    assert_eq!(
        rotation, expected,
        "a pure call's rotation error must not carry a ledgered effect suffix"
    );
    assert_eq!(
        close, expected,
        "rotation and session close must report the same pure-call error"
    );
    harness.cleanup();
}

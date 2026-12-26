use super::*;

// A call's `deadline_ms` budget runs from when the session read its frame
// (fed-wire §8.4, "enforced serving-side from receipt"). Work the session does
// before handing the call to the forwarder, here applying the confirmed ranges
// the frame carries, is charged to the call: one whose budget ran out during
// that work is refused `fed_deadline` before ledger admission, so no admitted
// row is written for a call the origin has already given up on.
#[tokio::test]
async fn call_deadline_runs_from_frame_receipt_not_from_forwarder_entry() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1, FEATURE_EFFECTS_V2]).await;
    let effect = EffectRef {
        incarnation: INC_B.to_string(),
        seq: 21,
    };
    let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
    // Hold the confirmation step for longer than the call's whole budget.
    *session.before_confirmation_store.lock().unwrap() = Some(Box::new(|| {
        std::thread::sleep(Duration::from_millis(300));
    }));
    let mut frame = inbound_call_frame(
        effect.clone(),
        "remote",
        true,
        EffectRef {
            incarnation: INC_B.to_string(),
            seq: 1,
        },
    );
    let FedHeader::Call {
        confirmed_effects,
        deadline_ms,
        ..
    } = &mut frame.header
    else {
        unreachable!("inbound_call_frame builds a call");
    };
    *confirmed_effects = Some(vec![fed_core::frame::ConfirmedRange {
        incarnation: INC_B.to_string(),
        from: 1,
        to: 1,
    }]);
    *deadline_ms = 100;

    session
        .on_frame(frame, &forwarder, &retention, &mut incoming)
        .await;
    let terminal = timeout(Duration::from_secs(30), incoming.recv())
        .await
        .expect("the call's terminal must arrive")
        .expect("the forwarder output channel stays open");
    assert_eq!(terminal.kind, "error");
    let body: serde_json::Value = serde_json::from_slice(&terminal.body).unwrap();
    assert_eq!(
        body["code"], "fed_deadline",
        "the budget ran out before admission, so the call must be refused fed_deadline: {body}"
    );
    assert_eq!(
        harness
            .store
            .ledger_lookup(&harness.peer_fp, &effect)
            .unwrap(),
        LedgerAnswer::NotFound {
            ledger_complete: true
        },
        "the call must be refused fed_deadline before ledger admission, leaving no admitted row"
    );

    forwarder.shutdown();
    harness.cleanup();
}

// framed-calls-v1 at the session layer (fed-wire §6, §7.1, §8.1): a framed
// call on a session that did not negotiate the feature is a protocol
// violation, and only a negotiated session's catalog carries an operation's
// `payload` declaration. Included into `runtime::tests`.

use super::*;
use fed_core::session::FEATURE_FRAMED_CALLS_V1;

/// A session whose callosum side announces `ours` (on top of the effects
/// features) and whose phone announces `phone`.
async fn framed_harness(ours: &[&str], phone: &[&str]) -> Harness {
    Harness::new_with_phone_hello(
        ours,
        false,
        PhoneHello::Params(params("peer", INC_B, phone, 60_000)),
    )
    .await
}

/// Sends one framed management call to the default test module and returns
/// the first frame the phone gets back.
async fn send_framed_call(harness: &mut Harness) -> FedFrame {
    let header = serde_json::to_vec(&serde_json::json!({
        "type": "call",
        "effect": {"incarnation": INC_B, "seq": 1},
        "module": "remote",
        "surface": "management",
        "mutating": false,
        "deadline_ms": 30_000,
        "framed": true,
    }))
    .unwrap();
    let head = br#"{"method":"chunk","params":{}}"#;
    let mut body = (head.len() as u32).to_be_bytes().to_vec();
    body.extend_from_slice(head);
    body.extend_from_slice(b"payload");
    let frame = encode_frame(&header, &body).unwrap();
    harness
        .peer_noise
        .send_all(&mut harness.peer_stream, &frame)
        .await
        .unwrap();
    // Callosum's idle keepalives may come first; they answer nothing.
    loop {
        let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
        if !matches!(frame.header, FedHeader::Keepalive { .. }) {
            return frame;
        }
    }
}

#[tokio::test]
async fn a_framed_call_without_negotiated_framed_calls_closes_the_session() {
    let mgmt_effects = [FEATURE_MGMT_V1, FEATURE_EFFECTS_V1];
    let mgmt_effects_framed = [FEATURE_MGMT_V1, FEATURE_EFFECTS_V1, FEATURE_FRAMED_CALLS_V1];
    // Neither one-sided advertisement negotiates the feature.
    for (ours, phone) in [
        (&[FEATURE_MGMT_V1, FEATURE_FRAMED_CALLS_V1][..], &mgmt_effects[..]),
        (&[FEATURE_MGMT_V1][..], &mgmt_effects_framed[..]),
    ] {
        let mut harness = framed_harness(ours, phone).await;
        let (session, events, dispatch, _link) = harness.peer_session(None, None);
        assert!(!session.negotiated.peer_supports_framed_calls());
        let session_task = harness.spawn_production_session(session, events);
        let frame = send_framed_call(&mut harness).await;
        assert!(
            matches!(
                frame.header,
                FedHeader::Bye { ref code, .. } if code == "fed_protocol_violation"
            ),
            "ours {ours:?}, phone {phone:?}: {:?}",
            frame.header
        );
        timeout(Duration::from_secs(30), session_task)
            .await
            .expect("the protocol violation did not close the peer session")
            .unwrap();
        assert_eq!(dispatch.dispatched_calls(), 0);
        harness.cleanup();
    }
}

#[tokio::test]
async fn a_framed_call_on_a_negotiated_session_is_answered_not_closed() {
    let mut harness = framed_harness(
        &[FEATURE_MGMT_V1, FEATURE_FRAMED_CALLS_V1],
        &[FEATURE_MGMT_V1, FEATURE_EFFECTS_V1, FEATURE_FRAMED_CALLS_V1],
    )
    .await;
    let (session, events, dispatch, _link) = harness.peer_session(None, None);
    assert!(session.negotiated.peer_supports_framed_calls());
    let session_task = harness.spawn_production_session(session, events);
    // The same call as above reaches the forwarder, which answers it with a
    // call frame; the test exposure names no `chunk` operation, so it is a
    // refusal, but the session stays open.
    let frame = send_framed_call(&mut harness).await;
    assert!(
        matches!(frame.header, FedHeader::CallFrame { .. }),
        "{:?}",
        frame.header
    );
    assert_eq!(dispatch.dispatched_calls(), 0);
    harness.send_peer_bye("test_complete").await;
    timeout(Duration::from_secs(30), session_task)
        .await
        .expect("the session did not close on the peer's bye")
        .unwrap();
    harness.cleanup();
}

#[tokio::test]
async fn the_catalog_payload_declaration_follows_negotiated_framed_calls() {
    let exposure = [ExposeEntry::Operation {
        module: "upload".into(),
        operation: "chunk".into(),
    }];
    let mut bodies = Vec::new();
    for (ours, phone) in [
        (&[FEATURE_MGMT_V1][..], &[FEATURE_MGMT_V1][..]),
        (
            &[FEATURE_MGMT_V1, FEATURE_FRAMED_CALLS_V1][..],
            &[FEATURE_MGMT_V1][..],
        ),
        (
            &[FEATURE_MGMT_V1, FEATURE_FRAMED_CALLS_V1][..],
            &[FEATURE_MGMT_V1, FEATURE_FRAMED_CALLS_V1][..],
        ),
    ] {
        let mut module = sender_local_module("upload".into(), vec![], vec!["chunk".into()]);
        module.operation_payload.insert("chunk".into(), 1_048_576);
        let mut harness = framed_harness(ours, phone).await;
        // Keep the schema-inclusive byte assertions focused on payload negotiation.
        let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
        entry.device_class = Some(DeviceClass::Computer);
        assert!(harness.admission.publish_roster_entry(entry));
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (session, _events, _dispatch, _link) =
            harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog);
        session
            .send_snapshot(&sender_local_catalog(1, vec![module]), &mut None)
            .await;
        let frame = harness.next_peer_catalog_frame().await;
        bodies.push(frame.body.clone());
        harness.cleanup();
    }
    // Without negotiation the bytes are those of a module that declares
    // nothing, exactly as before payload declarations existed.
    let undeclared = serde_json::to_vec(&serde_json::json!({"modules": [{
        "module_id": "upload",
        "module_version": "1",
        "management": {
            "operations": [{"name": "chunk", "kind": "query"}],
            "config_schema": {"type": "object"}
        }
    }]}))
    .unwrap();
    assert_eq!(bodies[0], undeclared);
    assert_eq!(bodies[1], undeclared, "one-sided advertisement");
    let framed: serde_json::Value = serde_json::from_slice(&bodies[2]).unwrap();
    assert_eq!(
        framed["modules"][0]["management"]["operations"],
        serde_json::json!([
            {"name": "chunk", "kind": "query", "payload": {"max_bytes": 1_048_576}}
        ])
    );
}

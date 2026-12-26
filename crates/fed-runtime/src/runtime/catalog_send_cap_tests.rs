// The sender side of the catalog body-byte cap (fed-wire §7.2). A receiver
// closes the session on a `catalog` body larger than the smaller of its own
// body cap and 1 MiB, so a sender must never put such a body on the wire. It
// sends the empty snapshot instead, as it does for a cardinality violation,
// and names the cause in the peer's health row.

use super::*;

const EMPTY_SNAPSHOT: &[u8] = br#"{"modules":[]}"#;

/// A catalog holding the default test exposure (`remote`/`mutate`) whose tool
/// description is `padding` bytes long, which sets the snapshot's size.
fn padded_catalog(generation: u64, padding: usize) -> LocalCatalog {
    let mut module = sender_local_module("remote".to_string(), vec!["mutate".to_string()], vec![]);
    module.tools[0].description = Some("x".repeat(padding));
    sender_local_catalog(generation, vec![module])
}

/// The serialized size of the snapshot this session would build for `catalog`.
fn snapshot_len(session: &PeerSession, catalog: &LocalCatalog) -> usize {
    let authority = session.link.admission.authority_snapshot();
    let body = build_snapshot_with_exposure(
        &catalog.modules,
        session.peer(),
        authority.effective_verified && !authority.exposure_indeterminate,
        &authority.static_expose,
        authority.org_grant_exposure.as_deref(),
        session.negotiated.peer_supports_mgmt(),
        session.negotiated.peer_supports_subscriptions(),
        session.negotiated.peer_supports_framed_calls(),
        authority.device_class == Some(DeviceClass::Computer),
        peer_receives_provides(authority.device_class),
    );
    serde_json::to_vec(&body).unwrap().len()
}

/// A catalog whose snapshot for this session is exactly `target` bytes.
fn catalog_of_len(session: &PeerSession, generation: u64, target: usize) -> LocalCatalog {
    let base = snapshot_len(session, &padded_catalog(generation, 0));
    let catalog = padded_catalog(generation, target - base);
    assert_eq!(
        snapshot_len(session, &catalog),
        target,
        "padding the description must grow the snapshot byte for byte"
    );
    catalog
}

fn refusal_reason(session: &PeerSession) -> serde_json::Value {
    session.shared.health.snapshot()["peers"]["peer"]["catalog_refusal_reason"].clone()
}

#[tokio::test]
async fn catalog_over_the_one_mib_cap_sends_the_empty_snapshot_and_reports_health() {
    // The peer's own body cap (16 MiB) is far above 1 MiB, so only the fixed
    // catalog cap can stop this body. The peer side of the harness assembles
    // frames under the same receiver rules, so an over-cap frame would fail
    // there instead of arriving.
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    assert!(session.negotiated.peer_max_body_bytes > u64::from(MAX_CATALOG_BODY_BYTES));
    let cap = MAX_CATALOG_BODY_BYTES as usize;
    let catalog = catalog_of_len(&session, 1, cap + 1);
    let before = harness.store.next_catalog_generation().unwrap();
    let mut last_sent = None;

    session.send_snapshot(&catalog, &mut last_sent).await;

    let reason = refusal_reason(&session);
    let reason = reason
        .as_str()
        .expect("suppression must set a health reason");
    assert!(
        reason.starts_with("catalog_sender_suppression:"),
        "reason was {reason}"
    );
    assert!(
        reason.contains("dimension=catalog_body_bytes"),
        "reason was {reason}"
    );
    assert!(
        reason.contains(&format!("observed={}", cap + 1)),
        "reason was {reason}"
    );
    assert!(
        reason.contains(&format!("limit={cap}")),
        "reason was {reason}"
    );
    let frame = harness.next_peer_catalog_frame().await;
    assert_eq!(
        frame.body, EMPTY_SNAPSHOT,
        "an over-cap catalog must be replaced by the empty snapshot"
    );
    let (generation, _) = catalog_frame(frame);
    assert!(
        generation > before,
        "suppression must mint a fresh generation"
    );
    assert_eq!(
        session.shared.health.sender_catalog_suppression_log_count(),
        1,
        "entering suppression logs once"
    );
    harness.cleanup();
}

#[tokio::test]
async fn catalog_exactly_at_the_one_mib_cap_is_sent() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    let cap = MAX_CATALOG_BODY_BYTES as usize;
    let catalog = catalog_of_len(&session, 1, cap);
    let mut last_sent = None;

    session.send_snapshot(&catalog, &mut last_sent).await;

    let frame = harness.next_peer_catalog_frame().await;
    assert_eq!(
        frame.body.len(),
        cap,
        "a catalog exactly at the cap must be sent whole"
    );
    let (_, body) = catalog_frame(frame);
    assert_eq!(body["modules"][0]["module_id"], "remote");
    assert!(
        refusal_reason(&session).is_null(),
        "a catalog at the cap is not suppressed"
    );
    harness.cleanup();
}

#[tokio::test]
async fn catalog_over_a_smaller_peer_body_cap_sends_the_empty_snapshot() {
    // A peer announcing a body cap below 1 MiB lowers the catalog cap with it.
    // Sending nothing here would leave the peer's previous catalog live.
    let peer_cap = 4096;
    let mut harness = Harness::new_with_peer_body_cap(&[FEATURE_EFFECTS_V1], false, peer_cap).await;
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    assert_eq!(session.negotiated.peer_max_body_bytes, peer_cap);
    let catalog = catalog_of_len(&session, 1, peer_cap as usize + 1);
    let mut last_sent = None;

    session.send_snapshot(&catalog, &mut last_sent).await;

    // The sent key is recorded after a successful send, so this fails fast
    // when the session refused an over-cap frame; a snapshot that was never
    // attempted fails at the frame wait below instead.
    assert!(
        last_sent.is_some(),
        "the empty snapshot must be sent in place of the over-cap catalog"
    );
    let frame = harness.next_peer_catalog_frame().await;
    assert_eq!(
        frame.body, EMPTY_SNAPSHOT,
        "a catalog over the peer's body cap must be replaced by the empty snapshot"
    );
    let reason = refusal_reason(&session);
    let reason = reason
        .as_str()
        .expect("suppression must set a health reason");
    assert!(
        reason.contains("dimension=catalog_body_bytes"),
        "reason was {reason}"
    );
    assert!(
        reason.contains(&format!("limit={peer_cap}")),
        "reason was {reason}"
    );
    harness.cleanup();
}

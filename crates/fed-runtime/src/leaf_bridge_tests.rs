use super::*;
use crate::runtime::{HubAway, LeafBridgeRefusal};

const HUB: &str = "0123456789abcdef0123456789abcdef";

fn request(params: Value) -> Value {
    json!({"method": crate::LEAF_BRIDGE_OPEN_OPERATION, "params": params})
}

fn code(outcome: &HandlerOutcome) -> &str {
    match outcome {
        HandlerOutcome::Error { code, .. } | HandlerOutcome::ErrorWithDetail { code, .. } => code,
        other => panic!("expected a refusal: {other:?}"),
    }
}

#[tokio::test]
async fn leaf_bridge_open_refuses_every_caller_but_ckbus_before_reading_params() {
    for caller in [
        None,
        Some(Principal::Direct),
        Some(Principal::Unverified),
        Some(Principal::Reserved {
            module_id: "claustrum".into(),
        }),
    ] {
        // Bad params and no runtime: the caller check must come first.
        let outcome = open(None, caller.as_ref(), &request(json!({"x": 1}))).await;
        assert_eq!(code(&outcome), "fed_not_authorized", "{caller:?}");
    }
}

#[tokio::test]
async fn leaf_bridge_open_requires_exactly_one_fingerprint() {
    let ckbus = Principal::Reserved {
        module_id: "ckbus".into(),
    };
    for params in [
        json!({}),
        json!({"fingerprint": HUB.to_uppercase()}),
        json!({"fingerprint": HUB, "extra": true}),
        json!({"fingerprint": 7}),
        json!([HUB]),
    ] {
        let outcome = open(None, Some(&ckbus), &request(params.clone())).await;
        assert_eq!(code(&outcome), "fed_bad_request", "{params}");
    }
    let outcome = open(None, Some(&ckbus), &request(json!({"fingerprint": HUB}))).await;
    assert_eq!(code(&outcome), "fed_not_ready");
}

#[tokio::test]
async fn leaf_bridge_open_refuses_a_fingerprint_that_is_not_the_peer_hub() {
    let peer = fed_core::identity::PublicKey::from_hex(&"42".repeat(32)).unwrap();
    let fixture = crate::sharing::tests::setup(peer);
    let ckbus = Principal::Reserved {
        module_id: "ckbus".into(),
    };
    let outcome = open(
        Some(Arc::clone(&fixture.runtime)),
        Some(&ckbus),
        &request(json!({"fingerprint": peer.fingerprint()})),
    )
    .await;
    assert_eq!(code(&outcome), "fed_not_hub");
}

/// The bodies ck-bus reads from `callosum.leaf_bridge_open`, generated from
/// the production builders.
fn ops_vectors() -> Value {
    let refusals = [
        ("fed_not_authorized", "caller may not open a leaf bridge"),
        (
            "fed_bad_request",
            "params must be exactly {\"fingerprint\": \"<32 lowercase hex>\"}",
        ),
        ("fed_not_ready", "peer runtimes are not ready"),
    ]
    .into_iter()
    .map(|(code, message)| refusal(code, message))
    .chain(
        [
            LeafBridgeRefusal::NotHub,
            LeafBridgeRefusal::Unsupported,
            LeafBridgeRefusal::Unavailable,
            LeafBridgeRefusal::Busy,
        ]
        .into_iter()
        .map(refused),
    )
    .map(|outcome| match outcome {
        HandlerOutcome::Error { code, message } => json!({"code": code, "message": message}),
        other => panic!("{other:?}"),
    })
    .collect::<Vec<_>>();
    json!({
        "description": "callosum.leaf_bridge_open (fed-wire §3.9, push-wire local management). The request is {\"fingerprint\": \"<32 lowercase hex>\"} from reserved:ckbus only. The reply comes only after bridge_ready; every refusal is a typed error and leaves no port listening.",
        "request": request(json!({"fingerprint": HUB})),
        "reply": reply_body(49_152),
        "refusals": refusals,
    })
}

#[test]
fn leaf_bridge_v1_ops_vectors_match_the_production_builders() {
    let mut bytes = serde_json::to_vec_pretty(&ops_vectors()).unwrap();
    bytes.push(b'\n');
    if let Some(dir) = std::env::var_os("LEAF_BRIDGE_VECTOR_OUTPUT") {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(std::path::Path::new(&dir).join("ops.json"), &bytes).unwrap();
        return;
    }
    let committed = std::fs::read("../../test-vectors/leaf-bridge-v1/ops.json").unwrap();
    assert!(
        committed == bytes,
        "ops.json differs from the production builders; regenerate with \
         LEAF_BRIDGE_VECTOR_OUTPUT=<dir> cargo test -p fed-runtime --lib leaf_bridge_v1_ops"
    );
}

/// The refusals that say why the hub computer isn't connected.
fn away_vectors() -> Value {
    let refusals = [HubAway::SignedOut, HubAway::PeerAway].map(|why| {
        match refused(LeafBridgeRefusal::Away(why)) {
            HandlerOutcome::ErrorWithDetail {
                code,
                message,
                detail,
            } => json!({"code": code, "message": message, "detail": detail}),
            other => panic!("{other:?}"),
        }
    });
    json!({
        "description": "callosum.leaf_bridge_open while this computer has no session with the hub computer (push-wire, Leaf bridges). The code is the one of leaf-bridge-v1; detail.reason says why.",
        "refusals": refusals,
    })
}

#[test]
fn leaf_bridge_away_vectors_match_the_production_builders() {
    let mut bytes = serde_json::to_vec_pretty(&away_vectors()).unwrap();
    bytes.push(b'\n');
    if let Some(dir) = std::env::var_os("LEAF_BRIDGE_AWAY_VECTOR_OUTPUT") {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(std::path::Path::new(&dir).join("refusals.json"), &bytes).unwrap();
        return;
    }
    let committed = std::fs::read("../../test-vectors/leaf-bridge-away-v1/refusals.json").unwrap();
    assert!(
        committed == bytes,
        "refusals.json differs from the production builders"
    );
}

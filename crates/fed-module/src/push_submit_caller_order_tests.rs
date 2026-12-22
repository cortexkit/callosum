// `callosum.push_submit` checks its caller before it validates the params, so
// for any request that parsed as JSON, a caller that may not submit gets
// `fed_not_authorized` and learns nothing about which params would have been
// accepted.

use super::*;
use crate::tests::{temp_dir, test_push_device_reader};
use serde_json::json;
use std::time::Duration;

fn valid_params() -> Value {
    json!({
        "target_x25519_pubkey_hex": "ab".repeat(32),
        "environment": "sandbox",
        "sealed_payload_base64": "AgICAgICAgICAg==",
        "kind": "delivery",
        "collapse_id": "thread:1",
        "interruption_level": "active",
    })
}

/// Requests an authorized caller would see refused as `fed_bad_request`.
fn malformed_requests() -> Vec<Value> {
    let mut requests = vec![
        json!({"method": PUSH_SUBMIT_OPERATION}),
        json!({"method": PUSH_SUBMIT_OPERATION, "params": []}),
        json!({"method": "callosum.other", "params": valid_params()}),
    ];
    for (key, bad_value) in [
        ("target_x25519_pubkey_hex", json!("ab")),
        ("environment", json!("Production")),
        ("sealed_payload_base64", json!("")),
        ("kind", json!("other")),
        ("collapse_id", json!("")),
        ("interruption_level", json!("passive")),
        ("title", json!("forbidden")),
    ] {
        let mut params = valid_params();
        params[key] = bad_value;
        requests.push(json!({"method": PUSH_SUBMIT_OPERATION, "params": params}));
    }
    requests
}

fn refusal_code(outcome: HandlerOutcome) -> String {
    match outcome {
        HandlerOutcome::Error { code, .. } => code,
        other => panic!("expected a typed refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn unauthorized_caller_is_refused_before_its_params_are_validated() {
    let root = temp_dir("submit-caller-order");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reader = test_push_device_reader(
        &format!("ws://{}/v1/ws", listener.local_addr().unwrap()),
        &root,
    );
    let other_module = Principal::Reserved {
        module_id: "other".into(),
    };
    for caller in [
        None,
        Some(&Principal::Direct),
        Some(&Principal::Unverified),
        Some(&other_module),
    ] {
        for request in malformed_requests() {
            assert_eq!(
                refusal_code(handle_value(Some(&reader), caller, &request).await),
                "fed_not_authorized",
                "caller {} sent {request}",
                caller_name(caller)
            );
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "a refused caller must never reach the worker"
    );
    drop(reader);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn push_submit_refuses_retired_prefrontal_caller() {
    let caller = Principal::Reserved {
        module_id: "prefrontal-core".into(),
    };
    let request = json!({"method": PUSH_SUBMIT_OPERATION, "params": valid_params()});
    let outcome = handle_value(None, Some(&caller), &request).await;
    match outcome {
        HandlerOutcome::Error { code, message } => {
            assert_eq!(code, "fed_not_authorized");
            assert_eq!(
                message,
                "callosum.push_submit refuses caller reserved:prefrontal-core"
            );
        }
        other => panic!("expected a typed refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn authorized_caller_still_gets_bad_request_for_malformed_params() {
    let caller = Principal::Reserved {
        module_id: "prefrontal".into(),
    };
    for request in malformed_requests() {
        assert_eq!(
            refusal_code(handle_value(None, Some(&caller), &request).await),
            "fed_bad_request",
            "{request}"
        );
    }
}

#[test]
fn target_fingerprint_names_only_valid_keys() {
    let key = "ab".repeat(32);
    let expected = {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(hex::decode(&key).unwrap()))[..8].to_string()
    };
    assert_eq!(
        target_fingerprint(&json!({"params": {"target_x25519_pubkey_hex": key}})),
        expected
    );
    for invalid in [
        json!({}),
        json!({"params": {"target_x25519_pubkey_hex": "ab"}}),
    ] {
        assert_eq!(target_fingerprint(&invalid), "unknown", "{invalid}");
    }
}

//! The push device route's replies captured from production must keep
//! decoding as the states this daemon accepts. Each captured line pins one
//! state the route really returns, so a decoder change that refuses one of
//! them, or a state renamed on one side only, fails here.

use super::*;
use std::collections::BTreeSet;

#[test]
fn malformed_hosted_push_device_reply_bodies_are_rejected() {
    let key = "e1".repeat(32);
    let cases = [
        serde_json::json!({"state":"ready", "push_seal_pubkey":"ab", "routes":[{"environment":"production", "platform_token":"token"}]}),
        serde_json::json!({"state":"ready", "push_seal_pubkey":key, "routes":[]}),
        serde_json::json!({"state":"ready", "push_seal_pubkey":key, "routes":[{"environment":"Unknown", "platform_token":"token"}]}),
        serde_json::json!({"state":"ready", "push_seal_pubkey":key, "routes":[{"environment":"sandbox"}]}),
        serde_json::json!({"state":"ready", "push_seal_pubkey":key, "routes":[{"environment":"sandbox", "platform_token":""}]}),
        serde_json::json!({"state":"no_device", "reason":"delivery_fenced"}),
        serde_json::json!({"state":"no_route", "reason":null}),
        serde_json::json!({"state":"needs_reenrollment", "routes":null}),
    ];
    for body in cases {
        assert!(
            validate_push_device_reply(&serde_json::to_vec(&body).unwrap()).is_err(),
            "accepted malformed reply: {body}"
        );
    }
}

/// The service may add a platform before this computer is updated. Refusing its
/// name would hide the device's other routes as well.
#[test]
fn a_route_of_a_new_platform_is_kept() {
    let body = serde_json::json!({"state":"ready", "push_seal_pubkey":"e1".repeat(32), "routes":[
        {"environment":"production", "platform_token":"token"},
        {"environment":"new_platform", "platform_token":"token"},
    ]});
    validate_push_device_reply(&serde_json::to_vec(&body).unwrap()).unwrap();
}

#[test]
fn every_captured_push_device_reply_is_an_accepted_state() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/push-device-read/live-states.jsonl");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let mut cases = BTreeSet::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        // The file opens with `//` lines that explain where the captures came from.
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let entry: Value = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("line {}: not JSON: {error}", index + 1));
        let case = entry["case"]
            .as_str()
            .unwrap_or_else(|| panic!("line {}: no case name", index + 1));
        let reply = serde_json::to_vec(&entry["reply"]).unwrap();
        validate_push_device_reply(&reply)
            .unwrap_or_else(|error| panic!("captured {case} reply was refused: {error}"));
        assert_eq!(
            entry["reply"]["state"].as_str(),
            Some(case),
            "line {}: the case name must be the reply's state",
            index + 1
        );
        cases.insert(case.to_string());
    }
    // An empty or unreadable capture must not pass as a clean one.
    assert_eq!(
        cases,
        BTreeSet::from(["needs_reenrollment", "no_device", "ready"].map(String::from)),
        "the captured states changed"
    );
}

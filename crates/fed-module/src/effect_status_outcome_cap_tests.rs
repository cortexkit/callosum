//! The 1 MiB cap on the recorded body in a local `fed.effect_status` answer.
//! A body at the cap is served; one byte more is left out and the answer says
//! so with `outcome_omitted`, so a caller can tell it apart from a recorded
//! row that has no body.

use super::*;
use serde_json::json;

fn recorded_row(body: Vec<u8>) -> SendLogRow {
    SendLogRow {
        outcome_binary: false,
        outcome_code: None,
        deferred_request_id: None,
        incarnation: "origin-incarnation".to_string(),
        seq: 7,
        peer_fp: "peer".to_string(),
        peer_incarnation: Some("peer-incarnation".to_string()),
        peer_ledger_epoch: Some("peer-epoch".to_string()),
        state: "recorded".to_string(),
        module: "remote".to_string(),
        name: "mutate".to_string(),
        mutating: true,
        outcome_kind: Some("response".to_string()),
        outcome_body: Some(body),
        created_ms: 1,
        settled_ms: Some(2),
        body_compacted: false,
        body_digest: Some(vec![0; 32]),
    }
}

fn answer(body: Vec<u8>) -> Value {
    local_effect_status_response(
        Some(recorded_row(body)),
        "origin-incarnation",
        "origin-incarnation",
    )
}

#[test]
fn a_body_at_the_cap_is_served_without_an_omission_marker() {
    let body = vec![b'x'; LOCAL_STATUS_BODY_CAP];
    let response = answer(body.clone());
    assert_eq!(
        response["outcome"],
        json!(String::from_utf8(body).unwrap()),
        "a body exactly at the cap must be served"
    );
    assert!(
        response.get("outcome_omitted").is_none(),
        "a served body must not also be marked omitted: {}",
        response.get("outcome_omitted").unwrap_or(&Value::Null)
    );
}

#[test]
fn a_body_over_the_cap_is_marked_too_large_instead_of_served() {
    let response = answer(vec![b'x'; LOCAL_STATUS_BODY_CAP + 1]);
    assert!(response.get("outcome").is_none());
    assert_eq!(response["outcome_omitted"], json!("too_large"));
    assert_eq!(response["status"], json!("recorded"));
    assert_eq!(response["outcome_kind"], json!("response"));
}

#[test]
fn a_recorded_row_without_a_body_is_not_marked_omitted() {
    let mut row = recorded_row(Vec::new());
    row.outcome_body = None;
    let response =
        local_effect_status_response(Some(row), "origin-incarnation", "origin-incarnation");
    assert!(response.get("outcome").is_none());
    assert!(
        response.get("outcome_omitted").is_none(),
        "no body is not an omitted body"
    );
}

use super::*;
use crate::rdv::{
    approval_wire::{fingerprint_code, PredecessorView},
    parse_client_message, parse_server_message, parse_signed_payload_value, AccountSigningKeyPair,
    ServerMessage, SignedEnvelope,
};
use serde_json::{json, Value};
use std::path::PathBuf;

const NOTICE: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAX";
const OPERATION: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

fn enrollment() -> EnrollmentView {
    let ed = "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394";
    let x = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    EnrollmentView {
        enrollment_id: OPERATION.into(),
        account: ACCOUNT.into(),
        roster: "rendezvous".into(),
        device_id: x.into(),
        fingerprint: fingerprint_code("rendezvous", x, ed, Some(x)).unwrap().0,
        ed25519_pubkey_hex: ed.into(),
        x25519_pubkey_hex: Some(x.into()),
        device_name: "Office computer".into(),
        platform: "linux".into(),
        signin_method: "email".into(),
        created_at_ms: "1000".into(),
        activate_after_ms: "172801000".into(),
        state: "pending".into(),
        state_version: "1".into(),
        installation_acknowledged: false,
        access_ready: false,
        automatic_hold: None,
        predecessor: None,
        projection_failure: None,
        machine: None,
    }
}

fn payloads() -> Vec<SignedPayload> {
    let e = enrollment();
    let removal = RemovalView {
        removal_id: OPERATION.into(),
        account: ACCOUNT.into(),
        target_roster: e.roster.clone(),
        target_device_id: e.device_id.clone(),
        target_approval_generation: "1".into(),
        target_approval_fingerprint: e.fingerprint.clone(),
        ed25519_pubkey_hex: e.ed25519_pubkey_hex.clone(),
        x25519_pubkey_hex: e.x25519_pubkey_hex.clone(),
        kind: "revoke".into(),
        device_name: e.device_name.clone(),
        platform: e.platform.clone(),
        signin_method: e.signin_method.clone(),
        created_at_ms: "1000".into(),
        execute_after_ms: "172801000".into(),
        state: "pending".into(),
        state_version: "1".into(),
        automatic_hold: None,
        owner_fenced: false,
        external_cleanup_pending: false,
    };
    let merge = MergeView {
        merge_id: OPERATION.into(),
        primary_account: ACCOUNT.into(),
        primary_lifecycle_generation: "0".into(),
        secondary_account: "01ARZ3NDEKTSV4RRFFQ69G5FAY".into(),
        secondary_lifecycle_generation: "2".into(),
        state: "pending".into(),
        state_version: "1".into(),
        created_at_ms: "1000".into(),
        execute_after_ms: "172801000".into(),
        automatic_hold: None,
        owner_fenced: false,
        external_cleanup_pending: false,
    };
    let mut machine = e.clone();
    machine.roster = "machine".into();
    machine.device_id = "01ARZ3NDEKTSV4RRFFQ69G5FB4".into();
    machine.x25519_pubkey_hex = None;
    machine.fingerprint = fingerprint_code(
        "machine",
        &machine.device_id,
        &machine.ed25519_pubkey_hex,
        None,
    )
    .unwrap()
    .0;
    let mut machine_removal = removal.clone();
    machine_removal.target_roster = machine.roster.clone();
    machine_removal.target_device_id = machine.device_id.clone();
    machine_removal.x25519_pubkey_hex = None;
    machine_removal.target_approval_fingerprint = machine.fingerprint.clone();
    let mut replacement = e.clone();
    replacement.predecessor = Some(PredecessorView {
        device_id: "11".repeat(32),
        approval_generation: "7".into(),
        approval_fingerprint: "33".repeat(32),
    });
    let mut machine_replacement = machine.clone();
    machine_replacement.predecessor = Some(PredecessorView {
        device_id: "01ARZ3NDEKTSV4RRFFQ69G5FB8".into(),
        approval_generation: "9".into(),
        approval_fingerprint: "44".repeat(32),
    });
    vec![
        SignedPayload::DeviceApprovalPending(
            DeviceApprovalPending::new(NOTICE.into(), 101.into(), e).unwrap(),
        ),
        SignedPayload::DeviceApprovalResolved(
            DeviceApprovalResolved::new(
                NOTICE.into(),
                102.into(),
                OPERATION.into(),
                "active".into(),
                "2".into(),
            )
            .unwrap(),
        ),
        SignedPayload::DeviceRemovalPending(
            DeviceRemovalPending::new("01ARZ3NDEKTSV4RRFFQ69G5FAZ".into(), 103.into(), removal)
                .unwrap(),
        ),
        SignedPayload::DeviceRemovalResolved(
            DeviceRemovalResolved::new(
                "01ARZ3NDEKTSV4RRFFQ69G5FAZ".into(),
                104.into(),
                OPERATION.into(),
                "removed".into(),
                "2".into(),
            )
            .unwrap(),
        ),
        SignedPayload::DeviceMergePending(
            DeviceMergePending::new("01ARZ3NDEKTSV4RRFFQ69G5FB0".into(), 105.into(), merge)
                .unwrap(),
        ),
        SignedPayload::DeviceMergeResolved(
            DeviceMergeResolved::new(
                "01ARZ3NDEKTSV4RRFFQ69G5FB0".into(),
                106.into(),
                OPERATION.into(),
                "merged".into(),
                "2".into(),
            )
            .unwrap(),
        ),
        SignedPayload::DeviceApprovalPending(
            DeviceApprovalPending::new("01ARZ3NDEKTSV4RRFFQ69G5FB2".into(), 107.into(), machine)
                .unwrap(),
        ),
        SignedPayload::DeviceRemovalPending(
            DeviceRemovalPending::new(
                "01ARZ3NDEKTSV4RRFFQ69G5FB3".into(),
                108.into(),
                machine_removal,
            )
            .unwrap(),
        ),
        SignedPayload::DeviceApprovalPending(
            DeviceApprovalPending::new(
                "01ARZ3NDEKTSV4RRFFQ69G5FB6".into(),
                109.into(),
                replacement,
            )
            .unwrap(),
        ),
        SignedPayload::DeviceApprovalPending(
            DeviceApprovalPending::new(
                "01ARZ3NDEKTSV4RRFFQ69G5FB7".into(),
                110.into(),
                machine_replacement,
            )
            .unwrap(),
        ),
    ]
}

fn generated_vectors() -> String {
    let key = AccountSigningKeyPair::from_seed("approval-notice-vector", [42; 32]);
    let lines: Vec<_> = payloads().into_iter().enumerate().map(|(i, payload)| {
        let ack = payload.notice_context().unwrap().ack((i as u64 + 1).into());
        let envelope = SignedEnvelope::sign(payload, &key).unwrap();
        serde_json::to_string(&json!({
            "account_signing_key": key.pin(), "frame": ServerMessage::Signed(envelope.to_raw().unwrap()), "ack": ack,
        })).unwrap()
    }).collect();
    lines.join("\n") + "\n"
}

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/rdv-wire/device-approval-notices.jsonl")
}

#[test]
fn notice_vectors_match_production_builders_and_verify() {
    let committed = std::fs::read_to_string(vectors_path()).unwrap();
    assert_eq!(committed, generated_vectors());
    for line in committed.lines() {
        let row: Value = serde_json::from_str(line).unwrap();
        let pin = serde_json::from_value(row["account_signing_key"].clone()).unwrap();
        let ServerMessage::Signed(raw) =
            parse_server_message(&serde_json::to_vec(&row["frame"]).unwrap()).unwrap()
        else {
            panic!("signed vector")
        };
        assert!(raw.verify(&pin).unwrap().payload.notice_context().is_some());
        parse_client_message(&serde_json::to_vec(&row["ack"]).unwrap()).unwrap();
    }
}

#[test]
#[ignore = "regenerates and prints the downstream JSONL corpus from production builders"]
fn print_device_approval_notice_vectors() {
    let generated = generated_vectors();
    std::fs::write(vectors_path(), &generated).unwrap();
    print!("{generated}");
}

#[test]
fn all_six_notice_payloads_and_three_receipts_are_closed_and_validated() {
    for payload in payloads() {
        let value = serde_json::to_value(&payload).unwrap();
        assert_eq!(parse_signed_payload_value(value.clone()).unwrap(), payload);
        let mut extra = value.clone();
        extra["unexpected"] = json!(true);
        assert!(parse_signed_payload_value(extra).is_err());
        for seq in [
            json!("0"),
            json!("01"),
            json!(1),
            Value::Null,
            json!("18446744073709551616"),
        ] {
            let mut bad = value.clone();
            bad["server_seq"] = seq;
            assert!(parse_signed_payload_value(bad).is_err());
        }
        for field in value.as_object().unwrap().keys() {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(
                parse_signed_payload_value(missing).is_err(),
                "missing {field}"
            );
        }
        let ack = serde_json::to_value(payload.notice_context().unwrap().ack(1.into())).unwrap();
        for field in ack.as_object().unwrap().keys() {
            let mut missing = ack.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(
                parse_client_message(&serde_json::to_vec(&missing).unwrap()).is_err(),
                "missing {field}"
            );
        }
        let mut bad = ack.clone();
        bad["other_id"] = json!(OPERATION);
        assert!(parse_client_message(&serde_json::to_vec(&bad).unwrap()).is_err());
        for field in ["notice_id", "state_version"] {
            let mut bad = ack.clone();
            bad[field] = json!("bad");
            assert!(parse_client_message(&serde_json::to_vec(&bad).unwrap()).is_err());
        }
    }
}

#[test]
fn notices_refuse_fingerprints_that_do_not_match_full_keys() {
    for payload in payloads() {
        let mut value = serde_json::to_value(payload).unwrap();
        let (view, field) = if value.get("enrollment").is_some() {
            ("enrollment", "fingerprint")
        } else if value.get("removal").is_some() {
            ("removal", "target_approval_fingerprint")
        } else {
            continue;
        };
        value[view][field] = json!("00".repeat(32));
        assert!(
            parse_signed_payload_value(value).is_err(),
            "{view} fingerprint must bind its full keys"
        );
    }
}

#[test]
fn embedded_views_refuse_missing_extra_and_malformed_fields() {
    for payload in payloads() {
        let value = serde_json::to_value(payload).unwrap();
        let Some(view) = ["enrollment", "removal", "merge"]
            .into_iter()
            .find(|field| value.get(field).is_some())
        else {
            continue;
        };
        for field in value[view].as_object().unwrap().keys() {
            let mut bad = value.clone();
            bad[view].as_object_mut().unwrap().remove(field);
            assert!(
                parse_signed_payload_value(bad).is_err(),
                "missing {view}.{field}"
            );
            let mut bad = value.clone();
            bad[view][field] = json!({});
            assert!(
                parse_signed_payload_value(bad).is_err(),
                "malformed {view}.{field}"
            );
        }
        let mut extra = value.clone();
        extra[view]["verification_code"] = json!("123456789012");
        assert!(parse_signed_payload_value(extra).is_err());
        for (field, invalid) in [
            ("state", "unknown"),
            ("state_version", "0"),
            ("state_version", "9007199254740992"),
            ("created_at_ms", "-1"),
        ] {
            let mut bad = value.clone();
            bad[view][field] = json!(invalid);
            assert!(
                parse_signed_payload_value(bad).is_err(),
                "invalid {view}.{field}"
            );
        }
    }
}

#[test]
fn resolved_notices_validate_family_specific_ids_states_and_versions() {
    for payload in payloads()
        .into_iter()
        .filter(|p| p.notice_context().unwrap().resolved)
    {
        let value = serde_json::to_value(payload).unwrap();
        for (field, invalid) in [
            ("notice_id", "not-a-ulid"),
            ("state", "pending"),
            ("state", "unknown"),
            ("state_version", "0"),
            ("state_version", "01"),
            ("state_version", "9007199254740992"),
        ] {
            let mut bad = value.clone();
            bad[field] = json!(invalid);
            assert!(parse_signed_payload_value(bad).is_err());
        }
        let id = ["enrollment_id", "removal_id", "merge_id"]
            .into_iter()
            .find(|field| value.get(field).is_some())
            .unwrap();
        let mut bad = value.clone();
        bad[id] = json!("invalid");
        assert!(parse_signed_payload_value(bad).is_err());
        let mut wrong_family = value;
        wrong_family.as_object_mut().unwrap().remove(id);
        wrong_family["operation_id"] = json!(OPERATION);
        assert!(parse_signed_payload_value(wrong_family).is_err());
    }
}

#[test]
fn notice_predecessors_use_the_enclosing_roster_and_closed_tuple() {
    let replacements: Vec<_> = payloads().into_iter().filter(|payload| {
        matches!(payload, SignedPayload::DeviceApprovalPending(n) if n.enrollment.predecessor.is_some())
    }).collect();
    assert_eq!(replacements.len(), 2);
    for payload in replacements {
        let value = serde_json::to_value(&payload).unwrap();
        assert_eq!(parse_signed_payload_value(value.clone()).unwrap(), payload);
        for field in ["device_id", "approval_generation", "approval_fingerprint"] {
            let mut bad = value.clone();
            bad["enrollment"]["predecessor"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(
                parse_signed_payload_value(bad).is_err(),
                "missing predecessor {field}"
            );
        }
        for field in [
            "roster",
            "fingerprint",
            "ed25519_pubkey_hex",
            "x25519_pubkey_hex",
            "device_name",
        ] {
            let mut bad = value.clone();
            bad["enrollment"]["predecessor"][field] = json!("forbidden");
            assert!(
                parse_signed_payload_value(bad).is_err(),
                "extra predecessor {field}"
            );
        }
        let mut wrong_roster = value.clone();
        wrong_roster["enrollment"]["predecessor"]["device_id"] =
            if value["enrollment"]["roster"] == "machine" {
                json!("11".repeat(32))
            } else {
                json!("01ARZ3NDEKTSV4RRFFQ69G5FB8")
            };
        assert!(parse_signed_payload_value(wrong_roster).is_err());
        for (field, invalid) in [
            ("approval_generation", "0"),
            ("approval_generation", "01"),
            ("approval_fingerprint", "bad"),
        ] {
            let mut bad = value.clone();
            bad["enrollment"]["predecessor"][field] = json!(invalid);
            assert!(parse_signed_payload_value(bad).is_err());
        }
    }
}

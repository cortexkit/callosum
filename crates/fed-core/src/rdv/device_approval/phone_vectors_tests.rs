//! The account service's recorded phone set, read at the level of lines, keys and signatures.
//! The client library's tests replay the same set over HTTP. A phone's removal of itself
//! (`selfRevoke`) stays out: `approval_wire.rs` and the client library's `own_removal` tests
//! cover it.

use super::*;
use crate::rdv::{
    approval_key::P256Signature,
    approval_wire::{
        target_fingerprint_code, ActionChallenge, EnrollmentView, MergeChallenge, MergeView,
        PhoneRegistration, PossessionChallenge, RegistrationChallenge, RemovalChallenge,
        RemovalView,
    },
};
use serde_json::{json, Value};

fn phone() -> Value {
    serde_json::from_str(include_str!(
        "../../../../../test-vectors/device-approval-phone/phone.json"
    ))
    .unwrap()
}

fn routes() -> Value {
    serde_json::from_str(include_str!(
        "../../../../../test-vectors/device-approval-phone/routes.json"
    ))
    .unwrap()
}

fn rows<'a>(set: &'a Value, name: &str) -> &'a Vec<Value> {
    set[name].as_array().unwrap()
}

fn text<'a>(row: &'a Value, name: &str) -> &'a str {
    row[name].as_str().unwrap()
}

/// The card a recorded challenge belongs to; the set records challenges without their cards.
fn enrollment_card(challenge: &Value) -> EnrollmentView {
    let mut view = json!({
        "enrollment_id": challenge["enrollment_id"], "account": challenge["account"],
        "roster": challenge["target_roster"], "device_id": challenge["target_device_id"],
        "fingerprint": challenge["target_approval_fingerprint"],
        "ed25519_pubkey_hex": challenge["ed25519_pubkey_hex"], "device_name": "Example device",
        "platform": "linux", "signin_method": "email", "created_at_ms": "1", "activate_after_ms": "2",
        "state": "pending", "state_version": challenge["enrollment_version"],
        "installation_acknowledged": false, "access_ready": false, "automatic_hold": null,
        "predecessor": challenge["predecessor"], "projection_failure": null,
    });
    if let Some(x25519) = challenge.get("x25519_pubkey_hex") {
        view["x25519_pubkey_hex"] = x25519.clone();
    }
    serde_json::from_value(view).unwrap()
}

fn removal_card(challenge: &Value) -> RemovalView {
    let mut view = json!({
        "device_name": "Example device", "platform": "linux", "signin_method": "email",
        "created_at_ms": "1", "execute_after_ms": "2", "state": "pending",
        "state_version": challenge["removal_version"], "automatic_hold": null,
        "owner_fenced": false, "external_cleanup_pending": false,
    });
    for name in [
        "removal_id",
        "account",
        "target_roster",
        "target_device_id",
        "target_approval_generation",
        "target_approval_fingerprint",
        "ed25519_pubkey_hex",
        "x25519_pubkey_hex",
        "kind",
    ] {
        if let Some(value) = challenge.get(name) {
            view[name] = value.clone();
        }
    }
    serde_json::from_value(view).unwrap()
}

fn merge_card(challenge: &Value) -> MergeView {
    serde_json::from_value(json!({
        "merge_id": challenge["merge_id"], "primary_account": challenge["primary_account"],
        "primary_lifecycle_generation": challenge["primary_lifecycle_generation"],
        "secondary_account": challenge["secondary_account"],
        "secondary_lifecycle_generation": challenge["secondary_lifecycle_generation"],
        "state": "pending", "state_version": challenge["merge_version"], "created_at_ms": "1",
        "execute_after_ms": "2", "automatic_hold": null, "owner_fenced": false,
        "external_cleanup_pending": false,
    }))
    .unwrap()
}

/// The recorded phone belongs to the primary account of the recorded merge.
fn merge_registration(challenge: &Value, key: &str) -> PhoneRegistration {
    PhoneRegistration {
        account: text(challenge, "actor_account").into(),
        lifecycle_generation: text(challenge, "primary_lifecycle_generation").into(),
        device_id: text(challenge, "actor_device_id").into(),
        approval_generation: text(challenge, "actor_approval_generation").into(),
        phone_key_id: text(challenge, "actor_key_id").into(),
        p256_pubkey_hex: key.into(),
    }
}

fn registration(challenge: &Value, key: &str) -> PhoneRegistration {
    let prefix = if challenge.get("approver_device_id").is_some() {
        ("approver_device_id", "approver_generation")
    } else {
        ("actor_device_id", "actor_approval_generation")
    };
    PhoneRegistration {
        account: text(challenge, "account").into(),
        lifecycle_generation: text(challenge, "lifecycle_generation").into(),
        device_id: text(challenge, prefix.0).into(),
        approval_generation: text(challenge, prefix.1).into(),
        phone_key_id: text(challenge, "actor_key_id").into(),
        p256_pubkey_hex: key.into(),
    }
}

#[test]
fn recorded_phone_lines_and_signatures_match() {
    let set = phone();
    let mut merges = 0;
    for row in rows(&set, "valid") {
        let (name, challenge) = (text(row, "name"), &row["challenge"]);
        let key = text(row, "public_key_hex");
        let line = match text(row, "family") {
            "R" => {
                let challenge: RegistrationChallenge =
                    serde_json::from_value(challenge.clone()).unwrap();
                let lines = challenge
                    .build(
                        &challenge.account,
                        &challenge.device_id,
                        &challenge.p256_pubkey_hex.parse().unwrap(),
                    )
                    .unwrap();
                match name {
                    "register-device" => lines.device,
                    "register-enclave" => lines.approval_key,
                    _ => panic!("unknown registration {name}"),
                }
            }
            "A" => serde_json::from_value::<ActionChallenge>(challenge.clone())
                .unwrap()
                .build_for_phone(
                    &enrollment_card(challenge),
                    text(challenge, "action"),
                    &registration(challenge, key),
                )
                .unwrap(),
            "D" => serde_json::from_value::<RemovalChallenge>(challenge.clone())
                .unwrap()
                .build_for_phone(
                    &removal_card(challenge),
                    text(challenge, "action"),
                    &registration(challenge, key),
                )
                .unwrap(),
            "M" => {
                merges += 1;
                serde_json::from_value::<MergeChallenge>(challenge.clone())
                    .unwrap()
                    .build_for_phone(&merge_card(challenge), &merge_registration(challenge, key))
                    .unwrap()
            }
            other => panic!("unknown family {other}"),
        };
        assert_eq!(line.as_str(), text(row, "transcript"), "{name}");
        assert_eq!(line.sha256_hex(), text(row, "sha256_hex"), "{name}");
        let signature = text(row, "signature_hex");
        if text(row, "algorithm") == "ed25519" {
            let bytes = |hex: &str| hex::decode(hex).unwrap();
            line.verify_ed25519(
                &bytes(key).try_into().unwrap(),
                &bytes(signature).try_into().unwrap(),
            )
            .unwrap();
            continue;
        }
        let key: P256PublicKey = key.parse().unwrap();
        key.verify(line.as_bytes(), &signature.parse().unwrap())
            .unwrap();
        // A signature is valid with either of two `s` numbers. A key store may return the
        // higher one; the service accepts only the lower one.
        let raw = hex::decode(text(row, "raw_signature_hex")).unwrap();
        let der = p256::ecdsa::Signature::from_slice(&raw).unwrap().to_der();
        let sent = P256Signature::from_der(der.as_bytes()).unwrap();
        assert_eq!(sent.to_hex(), signature, "{name}");
    }
    assert_eq!(merges, 1);
}

#[test]
fn a_merge_line_is_built_only_for_a_phone_of_one_of_the_two_accounts() {
    let set = phone();
    let row = rows(&set, "valid")
        .iter()
        .find(|row| text(row, "family") == "M")
        .unwrap();
    let recorded = &row["challenge"];
    let view = merge_card(recorded);
    let primary = merge_registration(recorded, text(row, "public_key_hex"));
    let challenge_of = |phone: &PhoneRegistration| -> MergeChallenge {
        // The line as the service would write it for this phone's account.
        let mut fields: Vec<_> = text(recorded, "transcript").split('|').collect();
        fields[8] = &phone.account;
        let mut challenge = recorded.clone();
        challenge["transcript"] = json!(fields.join("|"));
        challenge["actor_account"] = json!(phone.account);
        serde_json::from_value(challenge).unwrap()
    };
    let secondary = PhoneRegistration {
        account: view.secondary_account.clone(),
        lifecycle_generation: view.secondary_lifecycle_generation.clone(),
        ..primary.clone()
    };
    for phone in [&primary, &secondary] {
        let challenge = challenge_of(phone);
        let line = challenge.build_for_phone(&view, phone).unwrap();
        assert_eq!(line.as_str(), challenge.transcript);
    }
    let other_lifecycle = PhoneRegistration {
        lifecycle_generation: primary.lifecycle_generation.clone(),
        ..secondary.clone()
    };
    let third_account = PhoneRegistration {
        account: "01ARZ3NDEKTSV4RRFFQ69G5FAZ".into(),
        ..primary.clone()
    };
    for phone in [&other_lifecycle, &third_account] {
        challenge_of(phone)
            .build_for_phone(&view, phone)
            .unwrap_err();
    }
}

#[test]
fn recorded_possession_lines_match_and_numbers_are_refused() {
    let set = routes();
    let mut possessions = 0;
    for route in rows(&set, "routes") {
        if text(route, "family") != "P" {
            continue;
        }
        possessions += 1;
        let challenge: PossessionChallenge =
            serde_json::from_str(text(route, "challenge_body")).unwrap();
        let view: EnrollmentView = serde_json::from_value(route["view"].clone()).unwrap();
        let line = challenge.build(&view, text(route, "route")).unwrap();
        assert_eq!(line.as_str(), text(&route["proofs"][0], "transcript"));
    }
    assert_eq!(possessions, 3);
    let set = phone();
    let numeric: Vec<_> = rows(&set, "numeric_rejections")
        .iter()
        .filter(|row| text(row, "family") == "P")
        .collect();
    assert_eq!(numeric.len(), 5);
    for row in numeric {
        serde_json::from_value::<PossessionChallenge>(row["challenge"].clone()).unwrap_err();
    }
}

#[test]
fn recorded_signature_forms_are_refused() {
    let set = phone();
    for row in rows(&set, "verifier_rejections") {
        let name = text(row, "name");
        let key: P256PublicKey = text(row, "public_key_hex").parse().unwrap();
        let parsed = text(row, "signature_hex").parse::<P256Signature>();
        match name {
            // Good forms, but over another line than the one given.
            "wrong-domain" | "trailing-pipe" => assert_eq!(
                key.verify(text(row, "transcript").as_bytes(), &parsed.unwrap()),
                Err(Error::Signature),
                "{name}"
            ),
            "der" | "high-s" | "zero-r" | "zero-s" | "r-equals-order" | "wrong-length" => {
                assert_eq!(parsed, Err(Error::Signature), "{name}");
            }
            _ => panic!("unknown case {name}"),
        }
    }
    let vector = &set["protocol_verifier"];
    let key: P256PublicKey = text(vector, "p256_pubkey_hex").parse().unwrap();
    let low: P256Signature = text(vector, "low_s_sig_hex").parse().unwrap();
    key.verify(text(vector, "transcript").as_bytes(), &low)
        .unwrap();
    assert_eq!(
        text(vector, "high_s_sig_hex").parse::<P256Signature>(),
        Err(Error::Signature)
    );
}

#[test]
fn recorded_grammar_and_keys_are_refused() {
    let set = phone();
    for row in rows(&set, "grammar_rejections") {
        let value = row["value"].as_str().unwrap_or("");
        let refused = match text(row, "validator") {
            "ulid" => value.parse::<Ulid>().is_err(),
            "roster" => value.parse::<Roster>().is_err(),
            "hex32" => value.parse::<Hex32>().is_err(),
            "ed25519" => value.parse::<Ed25519PublicKey>().is_err(),
            "x25519" => value.parse::<X25519PublicKey>().is_err(),
            "decimal" => value.parse::<Decimal>().is_err(),
            "positive" => value.parse::<PositiveDecimal>().is_err(),
            "nonce" => value.parse::<Nonce>().is_err(),
            "actor_key_id" => value.parse::<ActorKeyId>().is_err(),
            "p256" => value.parse::<P256PublicKey>().is_err(),
            "kind" => match value.parse::<RemovalKind>() {
                Ok(kind) => kind == RemovalKind::RotateToken && text(row, "roster") == "machine",
                Err(_) => true,
            },
            "predecessor" => {
                let v = row["value"].as_array().unwrap();
                let part = |i: usize| v[i].as_str().unwrap();
                Predecessor::parse(Roster::Rendezvous, part(0), part(1), part(2)).is_err()
            }
            other => panic!("unknown validator {other}"),
        };
        assert!(refused, "{row}");
    }
    let mut fingerprints = 0;
    for row in rows(&set, "key_rejections") {
        if text(row, "family") != "F" {
            continue;
        }
        fingerprints += 1;
        let input = &row["input"];
        let x25519 = input.get("x25519_hex").and_then(Value::as_str);
        let id = x25519.unwrap_or("01ARZ3NDEKTSV4RRFFQ69G5FAW");
        target_fingerprint_code(
            text(input, "roster"),
            id,
            text(input, "ed25519_hex"),
            x25519,
            None,
        )
        .unwrap_err();
    }
    assert_eq!(fingerprints, 44);
    for key in rows(&set, "ed25519_weak_encodings") {
        assert!(key.as_str().unwrap().parse::<Ed25519PublicKey>().is_err());
    }
    for key in rows(&set, "x25519_low_order_encodings") {
        assert!(key.as_str().unwrap().parse::<X25519PublicKey>().is_err());
    }
    for key in rows(&set, "valid_ed25519_keys") {
        key.as_str().unwrap().parse::<Ed25519PublicKey>().unwrap();
    }
    let machine = &set["machine_fingerprint"];
    let (fingerprint, code) = target_fingerprint_code(
        "machine",
        "01ARZ3NDEKTSV4RRFFQ69G5FAW",
        text(machine, "ed25519_hex"),
        None,
        None,
    )
    .unwrap();
    assert_eq!(fingerprint, text(machine, "fingerprint_hex"));
    assert_eq!(code, text(machine, "code"));
}

use super::*;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};

const X_TARGET: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
const X_ACTOR: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const REQUEST: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
const CHALLENGE: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAX";

fn ed_hex(seed: u8) -> String {
    hex::encode(
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .as_bytes(),
    )
}

fn approval_fingerprint(x25519: &str, seed: u8) -> ApprovalFingerprint {
    ApprovalFingerprint {
        x25519: x25519.parse().unwrap(),
        ed25519: ed_hex(seed).parse().unwrap(),
    }
}

fn challenge() -> Challenge {
    Challenge {
        id: CHALLENGE.parse().unwrap(),
        nonce: URL_SAFE_NO_PAD.encode([0xfb; 32]).parse().unwrap(),
        expires_at_ms: "1900000000123".parse().unwrap(),
    }
}

fn approval(predecessor: bool, machine: bool) -> Approval {
    let roster = if machine {
        Roster::Machine
    } else {
        Roster::Rendezvous
    };
    let id = if machine { REQUEST } else { X_TARGET };
    Approval {
        account: ACCOUNT.parse().unwrap(),
        lifecycle_generation: "0".parse().unwrap(),
        target: DeviceId::parse(roster, id).unwrap(),
        enrollment_id: REQUEST.parse().unwrap(),
        enrollment_version: "2".parse().unwrap(),
        target_approval_fingerprint: approval_fingerprint(X_TARGET, 2)
            .approval_fingerprint_hex()
            .parse()
            .unwrap(),
        predecessor: if predecessor {
            Predecessor::parse(
                roster,
                if machine { CHALLENGE } else { X_ACTOR },
                "3",
                &approval_fingerprint(X_ACTOR, 1).approval_fingerprint_hex(),
            )
            .unwrap()
        } else {
            Predecessor::Addition
        },
        approver: X_ACTOR.parse().unwrap(),
        approver_generation: "4".parse().unwrap(),
        actor_key_id: ComputerActorKeyId,
        challenge: challenge(),
    }
}

fn possession() -> Possession {
    Possession {
        account: ACCOUNT.parse().unwrap(),
        lifecycle_generation: "9007199254740991".parse().unwrap(),
        enrollment_id: REQUEST.parse().unwrap(),
        enrollment_version: "2".parse().unwrap(),
        target_approval_generation: "3".parse().unwrap(),
        owner_generation: "4".parse().unwrap(),
        target_approval_fingerprint: approval_fingerprint(X_TARGET, 2)
            .approval_fingerprint_hex()
            .parse()
            .unwrap(),
        challenge: challenge(),
    }
}

fn removal(kind: RemovalKind, self_revoke: bool, machine: bool) -> Removal {
    Removal {
        account: ACCOUNT.parse().unwrap(),
        lifecycle_generation: "7".parse().unwrap(),
        removal_id: REQUEST.parse().unwrap(),
        removal_version: "2".parse().unwrap(),
        kind,
        target: if machine {
            DeviceId::Machine(CHALLENGE.parse().unwrap())
        } else {
            DeviceId::Rendezvous(X_TARGET.parse().unwrap())
        },
        target_approval_generation: "3".parse().unwrap(),
        target_approval_fingerprint: approval_fingerprint(X_TARGET, 2)
            .approval_fingerprint_hex()
            .parse()
            .unwrap(),
        actor: if self_revoke { X_TARGET } else { X_ACTOR }
            .parse()
            .unwrap(),
        actor_approval_generation: if self_revoke { "3" } else { "4" }.parse().unwrap(),
        actor_key_id: ComputerActorKeyId,
        challenge: challenge(),
    }
}

fn field_names(family: &str) -> &'static str {
    match family {
        "F" => "roster x25519_hex ed25519_hex",
        "A" => "audience account lifecycle_generation target_roster enrollment_id enrollment_version target_device_id target_approval_fingerprint predecessor_device_id_or_dash predecessor_approval_generation_or_dash predecessor_approval_fingerprint_or_dash approver_roster approver_device_id approver_generation actor_key_id challenge_id nonce expires_at_ms",
        "P" => "audience account lifecycle_generation enrollment_id enrollment_version target_approval_generation owner_generation target_approval_fingerprint challenge_id nonce expires_at_ms",
        "D" => "audience account lifecycle_generation removal_id removal_version kind target_roster target_device_id target_approval_generation target_approval_fingerprint actor_roster actor_device_id actor_approval_generation actor_key_id challenge_id nonce expires_at_ms",
        _ => unreachable!(),
    }
}

fn row(family: &str, name: &str, transcript: &Transcript) -> Value {
    let values: Vec<_> = transcript.as_str().split('|').skip(1).collect();
    let names: Vec<_> = field_names(family).split(' ').collect();
    assert_eq!(names.len(), values.len());
    let fields: serde_json::Map<_, _> = names
        .into_iter()
        .zip(values)
        .map(|(k, v)| (k.to_owned(), json!(v)))
        .collect();
    json!({"family": family, "name": name, "fields": fields,
        "transcript": transcript.as_str(), "sha256_hex": transcript.sha256_hex()})
}

fn signed(family: &str, name: &str, transcript: Transcript, seed: u8, wrong_key: bool) -> Value {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let signer = if wrong_key {
        SigningKey::from_bytes(&[3; 32])
    } else {
        key.clone()
    };
    let signature = signer.sign(transcript.as_bytes());
    assert_eq!(
        transcript.verify(&key.verifying_key(), &signature).is_ok(),
        !wrong_key
    );
    assert!(transcript
        .verify(&signer.verifying_key(), &signature)
        .is_ok());
    let mut value = row(family, name, &transcript);
    value["public_key_hex"] = json!(hex::encode(key.verifying_key().as_bytes()));
    value["signature_hex"] = json!(hex::encode(signature.to_bytes()));
    value["verify"] = json!(!wrong_key);
    if wrong_key {
        value["signing_public_key_hex"] = json!(hex::encode(signer.verifying_key().as_bytes()));
    }
    value
}

fn cases(family: &str) -> Vec<Value> {
    let mut rows = Vec::new();
    match family {
        "F" => {
            for (name, seed, target) in [
                ("shared-harness-key", 2, X_TARGET.to_owned()),
                ("leading-zero-code", 10, X_TARGET.to_owned()),
                ("ordinary-key-high-bit", 2, high_bit_alias(X_TARGET)),
            ] {
                let fp = approval_fingerprint(&target, seed);
                let mut value = row("F", name, &fp.build());
                value["fingerprint_hex"] = json!(fp.approval_fingerprint_hex());
                value["code"] = json!(fp.code());
                value["ed25519_seed_hex"] = json!(hex::encode([seed; 32]));
                rows.push(value);
            }
        }
        "A" => {
            for (action_name, action) in [
                ("approve", ApprovalAction::Approve),
                ("cancel", ApprovalAction::Cancel),
            ] {
                for predecessor in [false, true] {
                    let name = format!(
                        "{action_name}-{}",
                        if predecessor {
                            "replacement"
                        } else {
                            "addition"
                        }
                    );
                    rows.push(signed(
                        "A",
                        &name,
                        approval(predecessor, false).build(action).unwrap(),
                        1,
                        false,
                    ));
                }
            }
            rows.push(signed(
                "A",
                "wrong-key",
                approval(false, false)
                    .build(ApprovalAction::Approve)
                    .unwrap(),
                1,
                true,
            ));
        }
        "P" => {
            for (name, purpose) in [
                ("collect", PossessionPurpose::Collect),
                ("refresh", PossessionPurpose::Refresh),
                ("withdraw", PossessionPurpose::Withdraw),
            ] {
                rows.push(signed("P", name, possession().build(purpose), 2, false));
            }
            rows.push(signed(
                "P",
                "wrong-key",
                possession().build(PossessionPurpose::Collect),
                2,
                true,
            ));
        }
        "D" => {
            for (kind_name, kind) in [
                ("revoke", RemovalKind::Revoke),
                ("rotate-token", RemovalKind::RotateToken),
            ] {
                for (action_name, action) in [
                    ("authorize", RemovalAction::Authorize),
                    ("cancel", RemovalAction::Cancel),
                ] {
                    rows.push(signed(
                        "D",
                        &format!("{action_name}-{kind_name}"),
                        removal(kind, false, false).build(action).unwrap(),
                        1,
                        false,
                    ));
                }
            }
            rows.push(signed(
                "D",
                "self-revoke",
                removal(RemovalKind::Revoke, true, false)
                    .build(RemovalAction::Authorize)
                    .unwrap(),
                2,
                false,
            ));
            rows.push(signed(
                "D",
                "wrong-key",
                removal(RemovalKind::Revoke, false, false)
                    .build(RemovalAction::Authorize)
                    .unwrap(),
                1,
                true,
            ));
        }
        _ => unreachable!(),
    }
    rows
}

fn high_bit_alias(key: &str) -> String {
    let mut bytes = hex::decode(key).unwrap();
    bytes[31] |= 0x80;
    hex::encode(bytes)
}

fn target_key_refusals() -> Vec<Value> {
    // libsodium's seven blocked u-coordinates, plus each high-bit alias.
    const POINTS: [(&str, &str); 7] = [
        (
            "0",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "1",
            "0100000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "order-8-e0eb7a7c",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        ),
        (
            "order-8-5f9c95bc",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        ),
        (
            "p-minus-1",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ),
        (
            "p",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ),
        (
            "p-plus-1",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ),
    ];
    let mut rows = Vec::new();
    for family in ["F", "A", "D"] {
        let template = cases(family).remove(0);
        let points = if family == "F" {
            &POINTS[..]
        } else {
            &POINTS[..1]
        };
        for (point, key) in points {
            for (suffix, key) in [("", (*key).to_owned()), ("-high-bit", high_bit_alias(key))] {
                let mut fields = template["fields"].clone();
                if family == "F" {
                    fields["x25519_hex"] = json!(key);
                } else {
                    fields["target_device_id"] = json!(key);
                    // Keep F consistent with the refused target so no unrelated
                    // fingerprint mismatch can explain the A or D refusal.
                    let raw_f =
                        transcript(&["ck-device-fingerprint-v1", "rendezvous", &key, &ed_hex(2)]);
                    fields["target_approval_fingerprint"] = json!(raw_f.sha256_hex());
                }
                rows.push(
                    json!({"family": family, "name": format!("low-order-{point}{suffix}"),
                    "fields": fields, "error": "X25519Key"}),
                );
            }
        }
    }
    rows
}

fn refusals() -> Value {
    let mut rows = target_key_refusals();
    rows.extend(json!([
        {"name":"lowercase-ulid", "field":"ulid", "value":"01arz3ndektsv4rrffq69g5fav", "error":"Ulid"},
        {"name":"overflow-ulid", "field":"ulid", "value":"81ARZ3NDEKTSV4RRFFQ69G5FAV", "error":"Ulid"},
        {"name":"alias-ulid", "field":"ulid", "value":"01ARZ3NDEKTSV4RRFFQ69G5FAI", "error":"Ulid"},
        {"name":"uppercase-hex", "field":"hex", "value":"ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB", "error":"Hex"},
        {"name":"short-hex", "field":"hex", "value":"ab", "error":"Hex"},
        {"name":"leading-zero-decimal", "field":"decimal", "value":"01", "error":"Decimal"},
        {"name":"above-safe-integer", "field":"decimal", "value":"9007199254740992", "error":"Decimal"},
        {"name":"zero-generation", "field":"positive", "value":"0", "error":"PositiveDecimal"},
        {"name":"signed-decimal", "field":"decimal", "value":"+1", "error":"Decimal"},
        {"name":"fraction-decimal", "field":"decimal", "value":"1.0", "error":"Decimal"},
        {"name":"exponent-decimal", "field":"decimal", "value":"1e3", "error":"Decimal"},
        {"name":"padded-base64url", "field":"nonce", "value":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "error":"Nonce"},
        {"name":"noncanonical-base64url-bits", "field":"nonce", "value":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB", "error":"Nonce"},
        {"name":"short-nonce", "field":"nonce", "value":"AA", "error":"Nonce"},
        {"name":"mixed-predecessor", "field":"predecessor", "value":["-","1","-"], "error":"Predecessor"},
        {"name":"pipe-in-field", "field":"ulid", "value":"01ARZ3NDEKTSV4RRFFQ69G5FA|", "error":"Ulid"},
        {"name":"unknown-roster", "field":"roster", "value":"phone", "error":"Roster"},
        {"name":"computer-actor-key", "field":"actor_key_id", "value":"01ARZ3NDEKTSV4RRFFQ69G5FAV", "error":"ActorKeyId"},
        {"name":"unknown-kind", "field":"kind", "value":"rotate", "error":"RemovalKind"},
        {"name":"weak-ed25519", "field":"ed25519", "value":"0100000000000000000000000000000000000000000000000000000000000000", "error":"Ed25519Key"},
        {"name":"small-order-x25519", "field":"x25519", "value":"0000000000000000000000000000000000000000000000000000000000000000", "error":"X25519Key"}
    ]).as_array().unwrap().iter().cloned());
    json!(rows)
}

fn committed() -> Value {
    serde_json::from_str(include_str!(
        "../../../../../test-vectors/device-approval/rendezvous.json"
    ))
    .unwrap()
}

fn check_family(family: &str) {
    let generated = cases(family);
    let committed = committed();
    let stored: Vec<_> = committed["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["family"] == family)
        .cloned()
        .collect();
    assert_eq!(
        stored, generated,
        "device-approval {family} vectors diverged"
    );
    for row in stored {
        let text = row["transcript"].as_str().unwrap();
        assert!(!text.ends_with(['|', '\n']));
        let transcript = Transcript(text.to_owned());
        assert_eq!(transcript.sha256_hex(), row["sha256_hex"]);
        if family != "F" {
            let public: [u8; 32] = hex::decode(row["public_key_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let key = VerifyingKey::from_bytes(&public).unwrap();
            let signature = Signature::from_slice(
                &hex::decode(row["signature_hex"].as_str().unwrap()).unwrap(),
            )
            .unwrap();
            assert_eq!(
                transcript.verify(&key, &signature).is_ok(),
                row["verify"].as_bool().unwrap(),
                "{}",
                row["name"]
            );
            assert!(
                key.verify_strict(&Sha256::digest(transcript.as_bytes()), &signature)
                    .is_err(),
                "Ed25519 must not sign an extra hash"
            );
        }
    }
}

#[test]
fn fingerprint_vectors_match_builders() {
    check_family("F");
}
#[test]
fn approval_vectors_match_builders() {
    check_family("A");
}
#[test]
fn possession_vectors_match_builders() {
    check_family("P");
}
#[test]
fn removal_vectors_match_builders() {
    check_family("D");
}

fn refusal_error(row: &Value) -> Error {
    let s = row["value"].as_str().unwrap_or("");
    match row["field"].as_str().unwrap() {
        "ulid" => s.parse::<Ulid>().unwrap_err(),
        "hex" => s.parse::<Hex32>().unwrap_err(),
        "decimal" => s.parse::<Decimal>().unwrap_err(),
        "positive" => s.parse::<PositiveDecimal>().unwrap_err(),
        "nonce" => s.parse::<Nonce>().unwrap_err(),
        "roster" => s.parse::<Roster>().unwrap_err(),
        "actor_key_id" => s.parse::<ComputerActorKeyId>().unwrap_err(),
        "kind" => s.parse::<RemovalKind>().unwrap_err(),
        "ed25519" => s.parse::<Ed25519PublicKey>().unwrap_err(),
        "x25519" => s.parse::<X25519PublicKey>().unwrap_err(),
        "predecessor" => {
            let v = row["value"].as_array().unwrap();
            Predecessor::parse(
                Roster::Rendezvous,
                v[0].as_str().unwrap(),
                v[1].as_str().unwrap(),
                v[2].as_str().unwrap(),
            )
            .unwrap_err()
        }
        _ => panic!("unknown refusal field"),
    }
}

#[test]
fn grammar_refusals_match_vectors() {
    assert_eq!(committed()["refusals"], refusals());
    for row in committed()["refusals"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["family"].is_null())
    {
        assert_eq!(
            format!("{:?}", refusal_error(row)),
            row["error"].as_str().unwrap(),
            "{}",
            row["name"]
        );
    }
}

fn build_target_refusal(row: &Value) -> Result<Transcript, Error> {
    let fields = &row["fields"];
    match row["family"].as_str().unwrap() {
        "F" => Ok(ApprovalFingerprint {
            x25519: fields["x25519_hex"].as_str().unwrap().parse()?,
            ed25519: fields["ed25519_hex"].as_str().unwrap().parse()?,
        }
        .build()),
        "A" => {
            let mut input = approval(false, false);
            input.target = DeviceId::parse(
                Roster::Rendezvous,
                fields["target_device_id"].as_str().unwrap(),
            )?;
            input.target_approval_fingerprint = fields["target_approval_fingerprint"]
                .as_str()
                .unwrap()
                .parse()?;
            input.build(ApprovalAction::Approve)
        }
        "D" => {
            let mut input = removal(RemovalKind::Revoke, false, false);
            input.target = DeviceId::parse(
                Roster::Rendezvous,
                fields["target_device_id"].as_str().unwrap(),
            )?;
            input.target_approval_fingerprint = fields["target_approval_fingerprint"]
                .as_str()
                .unwrap()
                .parse()?;
            input.build(RemovalAction::Authorize)
        }
        _ => panic!("unknown refusal family"),
    }
}

#[test]
fn low_order_targets_are_refused() {
    let stored: Vec<_> = committed()["refusals"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["family"].is_string())
        .cloned()
        .collect();
    assert_eq!(stored, target_key_refusals());
    let failures: Vec<_> = stored
        .iter()
        .filter_map(|row| {
            let error = build_target_refusal(row)
                .err()
                .map(|error| format!("{error:?}"));
            (error.as_deref() != row["error"].as_str())
                .then(|| format!("{}:{}: {error:?}", row["family"], row["name"]))
        })
        .collect();
    assert!(
        failures.is_empty(),
        "low-order target refusals diverged: {}",
        failures.join(", ")
    );
}

#[test]
fn every_scalar_refuses_delimiters_and_normalization() {
    for s in ["", "|", "-|-", " a ", "a\n", "é"] {
        assert!(s.parse::<Ulid>().is_err());
        assert!(s.parse::<Hex32>().is_err());
        assert!(s.parse::<Decimal>().is_err());
        assert!(s.parse::<PositiveDecimal>().is_err());
        assert!(s.parse::<Nonce>().is_err());
        assert!(s.parse::<Roster>().is_err());
        assert!(s.parse::<ComputerActorKeyId>().is_err());
        assert!(s.parse::<RemovalKind>().is_err());
        assert!(s.parse::<X25519PublicKey>().is_err());
        assert!(s.parse::<Ed25519PublicKey>().is_err());
    }
    assert_eq!(
        "9007199254740991".parse::<Decimal>().unwrap().0,
        9_007_199_254_740_991
    );
    assert_eq!(
        Decimal::try_from(9_007_199_254_740_992),
        Err(Error::Decimal)
    );
    let mut a = approval(true, true);
    assert!(a.build(ApprovalAction::Approve).is_ok());
    a.target = DeviceId::Rendezvous(X_TARGET.parse().unwrap());
    assert_eq!(a.build(ApprovalAction::Approve), Err(Error::Predecessor));
    assert_eq!(
        removal(RemovalKind::RotateToken, false, true).build(RemovalAction::Authorize),
        Err(Error::RotationRoster)
    );
    assert!(removal(RemovalKind::Revoke, false, true)
        .build(RemovalAction::Authorize)
        .is_ok());
}

#[test]
fn predecessor_is_all_present_or_all_absent() {
    for mask in 0..8 {
        let device = if mask & 1 == 0 { "-" } else { X_ACTOR };
        let generation = if mask & 2 == 0 { "-" } else { "1" };
        let hex = "ab".repeat(32);
        let fp = if mask & 4 == 0 { "-" } else { &hex };
        assert_eq!(
            Predecessor::parse(Roster::Rendezvous, device, generation, fp).is_ok(),
            mask == 0 || mask == 7
        );
    }
    assert!(DeviceId::parse(Roster::Machine, X_TARGET).is_err());
    assert!(DeviceId::parse(Roster::Rendezvous, ACCOUNT).is_err());
}

#[test]
fn shared_key_and_self_revoke_tuple_are_pinned() {
    let harness = include_str!("../../../../../test-vectors/device-class-harness/harness.jsonl");
    let harness_row: Value = serde_json::from_str(harness.lines().next().unwrap()).unwrap();
    assert_eq!(harness_row["public_key_hex"], X_TARGET);
    assert_eq!(approval_fingerprint(X_TARGET, 10).code(), "0772-8973-4556");
    let self_revoke = removal(RemovalKind::Revoke, true, false);
    assert_eq!(self_revoke.target.id(), self_revoke.actor.0 .0);
    assert_eq!(
        self_revoke.target_approval_generation,
        self_revoke.actor_approval_generation
    );
    assert_eq!(
        self_revoke.target_approval_fingerprint,
        approval_fingerprint(X_TARGET, 2)
            .approval_fingerprint_hex()
            .parse()
            .unwrap()
    );
}

#[test]
fn signed_vectors_use_f_approval_fingerprints() {
    let target = approval_fingerprint(X_TARGET, 2).approval_fingerprint_hex();
    let predecessor = approval_fingerprint(X_ACTOR, 1).approval_fingerprint_hex();
    for row in committed()["cases"].as_array().unwrap() {
        if row["family"] == "F" {
            continue;
        }
        assert_eq!(
            row["fields"]["target_approval_fingerprint"], target,
            "{}",
            row["name"]
        );
        if row["family"] == "A" && row["fields"]["predecessor_device_id_or_dash"] != "-" {
            assert_eq!(row["fields"]["predecessor_device_id_or_dash"], X_ACTOR);
            assert_eq!(
                row["fields"]["predecessor_approval_fingerprint_or_dash"], predecessor,
                "{}",
                row["name"]
            );
        }
    }
}

fn generated_corpus() -> String {
    let cases: Vec<_> = ["F", "A", "P", "D"].into_iter().flat_map(cases).collect();
    let corpus = json!({"design_revision": 3, "cases": cases, "refusals": refusals()});
    format!("{}\n", serde_json::to_string_pretty(&corpus).unwrap())
}

#[test]
fn committed_file_matches_builder_generated_bytes() {
    let published = include_str!("../../../../../test-vectors/device-approval/rendezvous.json");
    assert_eq!(
        hex::encode(Sha256::digest(published.as_bytes())),
        "931da5aefc104993d21d66f674caf1b41fa62c0c97c6f7a49bf783c942e2ddf0",
        "device-approval corpus digest diverged"
    );
    assert_eq!(
        published,
        generated_corpus(),
        "device-approval corpus bytes diverged"
    );
}

#[test]
#[ignore = "prints the builder-generated corpus for publication"]
fn print_generated_device_approval_vectors() {
    println!("BEGIN_VECTORS\n{}END_VECTORS", generated_corpus());
}

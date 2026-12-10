//! Checks the computer pair builders against the account service's published vectors
//! (`device-approval-pair-vectors-v3`, vendored in `test-vectors/device-approval-pair/`).
use super::*;
use crate::rdv::message::prove_pair_lines;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;

fn vector(name: &str) -> Value {
    let text = match name {
        "fingerprint" => {
            include_str!("../../../../../test-vectors/device-approval-pair/pair-fingerprint.json")
        }
        "proofs" => {
            include_str!("../../../../../test-vectors/device-approval-pair/pair-proofs.json")
        }
        "actions" => {
            include_str!("../../../../../test-vectors/device-approval-pair/pair-actions.json")
        }
        "possession" => {
            include_str!("../../../../../test-vectors/device-approval-pair/pair-possession.json")
        }
        other => panic!("no vector {other}"),
    };
    serde_json::from_str(text).unwrap()
}

fn s<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} missing"))
}

fn seed(value: &Value, key: &str) -> [u8; 32] {
    hex::decode(s(value, key)).unwrap().try_into().unwrap()
}

fn fingerprint(
    machine: &str,
    x25519: &str,
    ed25519: &str,
) -> Result<PairApprovalFingerprint, Error> {
    PairApprovalFingerprint::new(machine.parse()?, x25519.parse()?, ed25519.parse()?)
}

#[test]
fn pair_fingerprint_matches_cloud_vectors() {
    let cases = vector("fingerprint")["cases"].as_array().unwrap().clone();
    assert!(cases.iter().any(|case| case["ok"] == true));
    for case in &cases {
        let built = fingerprint(
            s(case, "machine_ed25519_hex"),
            s(case, "x25519_hex"),
            s(case, "ed25519_hex"),
        );
        let name = s(case, "name");
        match (case["ok"].as_bool().unwrap(), built) {
            (true, Ok(built)) => {
                assert_eq!(built.build().as_str(), s(case, "preimage"), "{name}");
                assert_eq!(
                    built.approval_fingerprint_hex(),
                    s(case, "fingerprint_hex"),
                    "{name}"
                );
                assert_eq!(built.code(), s(case, "code"), "{name}");
            }
            (false, Err(_)) => {}
            // The device id must equal the X25519 key. That is a view rule, checked where a
            // view names both (`EnrollmentView::validate`), not by the key-only builder.
            (false, Ok(_)) => assert_ne!(s(case, "device_id"), s(case, "x25519_hex"), "{name}"),
            (true, Err(error)) => panic!("{name}: {error}"),
        }
    }
}

fn pair_proof(fields: &Value, device: &Value) -> PairProof {
    PairProof {
        account: s(fields, "account").parse().unwrap(),
        flow_id: s(fields, "flow_id").parse().unwrap(),
        challenge: Challenge {
            id: s(fields, "challenge_id").parse().unwrap(),
            nonce: s(fields, "nonce").parse().unwrap(),
            expires_at_ms: s(fields, "expires_at_ms").parse().unwrap(),
        },
        server_eph_x25519: s(fields, "server_eph_x25519_hex").parse().unwrap(),
        fingerprint: fingerprint(
            s(device, "machine_ed25519_hex"),
            s(device, "x25519_hex"),
            s(device, "ed25519_hex"),
        )
        .unwrap(),
        metadata_sha256: s(fields, "metadata_sha256").parse().unwrap(),
    }
}

#[test]
fn pair_proofs_match_cloud_vectors() {
    let v = vector("proofs");
    let (keys, device, fields) = (&v["keys"], &v["device"], &v["fields"]);
    let metadata = &v["metadata"];
    let capabilities = metadata["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect();
    let built = PairMetadata::new(
        s(metadata, "name"),
        s(metadata, "platform"),
        Some(s(metadata, "push_seal_pubkey_hex")),
        capabilities,
    )
    .unwrap();
    assert_eq!(built.canonical_json(), s(&v, "metadata_json"));
    assert_eq!(built.sha256_hex(), s(fields, "metadata_sha256"));
    assert_eq!(
        built.sha256_hex(),
        hex::encode(Sha256::digest(s(&v, "metadata_json").as_bytes()))
    );

    let proof = pair_proof(fields, device);
    assert_eq!(
        proof.fingerprint.approval_fingerprint_hex(),
        s(fields, "pair_approval_fingerprint")
    );
    let transcripts = &v["transcripts"];
    for (tag, name) in [
        (PairProofTag::Machine, "ck-pair-machine-v1"),
        (PairProofTag::DeviceEd25519, "ck-pair-device-ed25519-v1"),
        (PairProofTag::DeviceX25519, "ck-pair-device-x25519-v1"),
    ] {
        assert_eq!(proof.build(tag).as_str(), s(transcripts, name), "{name}");
    }

    // Connected Devices' two proofs, from its fixed keys. Ed25519 signatures are
    // deterministic, so both proofs must equal the published bytes exactly.
    let mut secret = vec![1];
    secret.extend_from_slice(&seed(keys, "device_x25519_private_hex"));
    secret.extend_from_slice(&seed(keys, "device_ed25519_seed_hex"));
    let device_keys = crate::identity::DeviceKeypair::from_secret_bytes(&secret).unwrap();
    assert_eq!(device_keys.public().to_hex(), s(device, "x25519_hex"));
    assert_eq!(
        device_keys.cloud_signing_public_hex().as_deref(),
        Some(s(device, "ed25519_hex"))
    );
    let proofs = prove_pair_lines(
        &device_keys,
        &device_keys,
        proof.build(PairProofTag::DeviceEd25519).as_bytes(),
        proof.build(PairProofTag::DeviceX25519).as_bytes(),
        s(fields, "server_eph_x25519_hex"),
    )
    .unwrap();
    let expected = &v["proofs"];
    assert_eq!(
        proofs.device_ed25519_sig_hex,
        s(expected, "device_ed25519_sig_hex")
    );
    assert_eq!(
        proofs.device_x25519_proof_hex,
        s(expected, "device_x25519_proof_hex")
    );

    // The machine line is the vault's to sign; check the published signature is over it.
    let machine = SigningKey::from_bytes(&seed(keys, "machine_ed25519_seed_hex"));
    assert_eq!(
        hex::encode(machine.verifying_key().as_bytes()),
        s(device, "machine_ed25519_hex")
    );
    assert_eq!(
        hex::encode(
            machine
                .sign(proof.build(PairProofTag::Machine).as_bytes())
                .to_bytes()
        ),
        s(expected, "machine_sig_hex")
    );
}

#[test]
fn pair_metadata_refuses_names_platforms_and_capabilities_outside_the_grammar() {
    let ok = |name: &str, platform: &str, caps: &[&str]| {
        PairMetadata::new(
            name,
            platform,
            None,
            caps.iter().map(|c| c.to_string()).collect(),
        )
    };
    assert!(ok("Office", "linux", &["fed-serve"]).is_ok());
    assert!(ok(&"a".repeat(64), "windows", &[]).is_ok());
    assert_eq!(ok("", "macos", &[]), Err(Error::PairName));
    assert_eq!(ok(&"a".repeat(65), "macos", &[]), Err(Error::PairName));
    assert_eq!(ok("a|b", "macos", &[]), Err(Error::PairName));
    assert_eq!(ok("a\u{7}b", "macos", &[]), Err(Error::PairName));
    assert_eq!(ok("Office", "darwin", &[]), Err(Error::PairPlatform));
    assert_eq!(
        ok("Office", "macos", &["b", "a"]),
        Err(Error::PairCapabilities)
    );
    assert_eq!(
        ok("Office", "macos", &["a", "a"]),
        Err(Error::PairCapabilities)
    );
    // Absent capabilities and push-seal key leave their members out of the hash input.
    assert_eq!(
        ok("Office", "macos", &[]).unwrap().canonical_json(),
        r#"{"name":"Office","platform":"macos"}"#
    );
}

#[test]
fn pair_approval_transcripts_match_cloud_vectors() {
    let v = vector("actions");
    let target = &v["target"];
    let mut checked = 0;
    for case in v["cases"].as_array().unwrap() {
        let fields = &case["fields"];
        // Only the computer (rendezvous) actor's lines are built in fed-core; the
        // machine and phone actors' lines are the vault's and the phone's.
        if case["actor"]["algorithm"] != "ed25519"
            || case["actor"]["device"]["roster"] != "rendezvous"
        {
            continue;
        }
        let action = match s(case, "tag") {
            "ck-device-approval-v1" => ApprovalAction::Approve,
            "ck-device-cancel-v1" => ApprovalAction::Cancel,
            other => panic!("unexpected tag {other}"),
        };
        let approval = Approval {
            account: s(fields, "account").parse().unwrap(),
            lifecycle_generation: s(fields, "lifecycle_generation").parse().unwrap(),
            target: DeviceId::parse(Roster::Pair, s(target, "device_id")).unwrap(),
            enrollment_id: s(fields, "enrollment_id").parse().unwrap(),
            enrollment_version: s(fields, "enrollment_version").parse().unwrap(),
            target_approval_fingerprint: s(fields, "target_approval_fingerprint").parse().unwrap(),
            predecessor: Predecessor::Addition,
            approver: s(fields, "approver_device_id").parse().unwrap(),
            approver_generation: s(fields, "approver_generation").parse().unwrap(),
            actor_key_id: "-".parse().unwrap(),
            challenge: Challenge {
                id: s(fields, "challenge_id").parse().unwrap(),
                nonce: s(fields, "nonce").parse().unwrap(),
                expires_at_ms: s(fields, "expires_at_ms").parse().unwrap(),
            },
        };
        assert_eq!(
            approval.build(action).unwrap().as_str(),
            s(case, "transcript")
        );
        checked += 1;
    }
    assert_eq!(
        checked, 2,
        "the approve and cancel lines of a computer actor"
    );
}

#[test]
fn pair_possession_transcripts_match_cloud_vectors() {
    let v = vector("possession");
    let fields = &v["fields"];
    let possession = Possession {
        account: s(fields, "account").parse().unwrap(),
        lifecycle_generation: s(fields, "lifecycle_generation").parse().unwrap(),
        enrollment_id: s(fields, "enrollment_id").parse().unwrap(),
        enrollment_version: s(fields, "enrollment_version").parse().unwrap(),
        target_approval_generation: s(fields, "target_approval_generation").parse().unwrap(),
        owner_generation: s(fields, "owner_generation").parse().unwrap(),
        target_approval_fingerprint: s(fields, "target_approval_fingerprint").parse().unwrap(),
        challenge: Challenge {
            id: s(fields, "challenge_id").parse().unwrap(),
            nonce: s(fields, "nonce").parse().unwrap(),
            expires_at_ms: s(fields, "expires_at_ms").parse().unwrap(),
        },
    };
    let device = SigningKey::from_bytes(&seed(&v["keys"], "device_ed25519_seed_hex"));
    let mut device_cases = 0;
    for case in v["cases"].as_array().unwrap() {
        let purpose = match s(case, "tag") {
            "ck-device-collect-v1" => PossessionPurpose::Collect,
            "ck-device-refresh-v1" => PossessionPurpose::Refresh,
            "ck-device-withdraw-v1" => PossessionPurpose::Withdraw,
            // The machine half's lines are the vault's.
            _ => continue,
        };
        let line = possession.build(purpose);
        assert_eq!(line.as_str(), s(case, "transcript"));
        assert_eq!(
            hex::encode(device.sign(line.as_bytes()).to_bytes()),
            s(case, "signature_hex")
        );
        device_cases += 1;
    }
    assert_eq!(device_cases, 3);
}

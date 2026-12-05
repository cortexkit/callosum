//! Replays the account service's recorded computer pair routes (`device-approval-pair-vectors-v2`,
//! `test-vectors/device-approval-pair/pair-flow.json`) through this side's decoders and
//! builders: the joining computer's proofs, the views and challenges it reads, and an
//! approving computer's card and signature.
use super::*;
use crate::{
    identity::DeviceKeypair,
    rdv::{
        device_approval::{
            Challenge, PairApprovalFingerprint, PairMetadata, PairProof, PairProofTag,
        },
        message::prove_pair_lines,
    },
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;

fn flow() -> Value {
    serde_json::from_str(include_str!(
        "../../../../test-vectors/device-approval-pair/pair-flow.json"
    ))
    .unwrap()
}

/// The parsed request or reply body of the named recorded exchange.
fn body(flow: &Value, name: &str, side: &str) -> Value {
    let case = flow["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("no recorded exchange {name:?}"));
    serde_json::from_str(case[side]["body"].as_str().unwrap()).unwrap()
}

fn s<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} missing"))
}

fn seed(value: &Value, key: &str) -> [u8; 32] {
    hex::decode(s(value, key)).unwrap().try_into().unwrap()
}

fn device_keys(computer: &Value) -> DeviceKeypair {
    let mut secret = vec![1];
    secret.extend_from_slice(&seed(computer, "device_x25519_private_hex"));
    secret.extend_from_slice(&seed(computer, "device_ed25519_seed_hex"));
    DeviceKeypair::from_secret_bytes(&secret).unwrap()
}

#[test]
fn connected_devices_proofs_equal_the_recorded_registrations() {
    let flow = flow();
    for mode in ["off", "enforced"] {
        let computer = &flow["computers"][mode];
        let request = body(&flow, &format!("{mode}: pair challenge"), "request");
        let challenge = body(&flow, &format!("{mode}: pair challenge"), "reply");
        let capabilities = request["capabilities"]
            .as_array()
            .map_or_else(Vec::new, |list| {
                list.iter()
                    .map(|c| c.as_str().unwrap().to_owned())
                    .collect()
            });
        let metadata = PairMetadata::new(
            s(computer, "name"),
            s(&request, "platform"),
            request["push_seal_pubkey_hex"].as_str(),
            capabilities,
        )
        .unwrap();
        assert_eq!(
            metadata.sha256_hex(),
            s(&challenge, "metadata_sha256"),
            "{mode}"
        );
        let fingerprint = PairApprovalFingerprint::new(
            s(&request, "machine_ed25519_pubkey_hex").parse().unwrap(),
            s(&request, "x25519_pubkey_hex").parse().unwrap(),
            s(&request, "ed25519_pubkey_hex").parse().unwrap(),
        )
        .unwrap();
        assert_eq!(
            fingerprint.approval_fingerprint_hex(),
            s(&challenge, "pair_approval_fingerprint"),
            "{mode}"
        );
        let proof = PairProof {
            account: s(&challenge, "account").parse().unwrap(),
            flow_id: s(&challenge, "flow_id").parse().unwrap(),
            challenge: Challenge {
                id: s(&challenge, "challenge_id").parse().unwrap(),
                nonce: s(&challenge, "nonce").parse().unwrap(),
                expires_at_ms: s(&challenge, "expires_at_ms").parse().unwrap(),
            },
            server_eph_x25519: s(&challenge, "server_eph_x25519_pubkey").parse().unwrap(),
            fingerprint,
            metadata_sha256: s(&challenge, "metadata_sha256").parse().unwrap(),
        };
        // The server's debug copy of the body agrees with the line built here.
        assert_eq!(
            proof.build(PairProofTag::DeviceEd25519).as_str(),
            format!(
                "ck-pair-device-ed25519-v1|{}",
                s(&challenge, "transcript_body")
            )
        );
        let keys = device_keys(computer);
        let proofs = prove_pair_lines(
            &keys,
            &keys,
            proof.build(PairProofTag::DeviceEd25519).as_bytes(),
            proof.build(PairProofTag::DeviceX25519).as_bytes(),
            s(&challenge, "server_eph_x25519_pubkey"),
        )
        .unwrap();
        let registration = body(&flow, &format!("{mode}: pair"), "request");
        assert_eq!(
            proofs.device_ed25519_sig_hex,
            s(&registration, "device_ed25519_sig_hex"),
            "{mode}"
        );
        assert_eq!(
            proofs.device_x25519_proof_hex,
            s(&registration, "device_x25519_proof_hex"),
            "{mode}"
        );
    }
}

#[test]
fn the_joining_computer_reads_its_pair_view_and_collects_with_its_own_proof() {
    let flow = flow();
    let computer = &flow["computers"]["off"];
    let registered = body(&flow, "off: pair", "reply");
    assert_eq!(registered["status"], "active");
    let view: EnrollmentView = serde_json::from_value(registered["enrollment"].clone()).unwrap();
    view.validate().unwrap();
    assert_eq!(view.roster, "pair");
    assert_eq!(
        view.machine.as_ref().unwrap().ed25519_pubkey_hex,
        s(&computer["device"], "machine_ed25519_hex")
    );

    let challenge: PossessionChallenge =
        serde_json::from_value(body(&flow, "off: device collect challenge", "reply")).unwrap();
    let line = challenge.build(&view, "collect").unwrap();
    let signer = SigningKey::from_bytes(&seed(computer, "device_ed25519_seed_hex"));
    let collect = body(&flow, "off: device collect", "request");
    assert_eq!(
        hex::encode(signer.sign(line.as_bytes()).to_bytes()),
        s(&collect, "ed25519_sig_hex")
    );
    let collected: EnrollmentSuccess =
        serde_json::from_value(body(&flow, "off: device collect", "reply")).unwrap();
    assert!(matches!(collected, EnrollmentSuccess::Active(_)));

    // In enforced mode the registration waits; its view and the final status decode too.
    let pending = body(&flow, "enforced: pair", "reply");
    assert_eq!(pending["status"], "pending");
    let view: EnrollmentView = serde_json::from_value(pending["enrollment"].clone()).unwrap();
    view.validate().unwrap();
    let status: EnrollmentStatus = serde_json::from_value(body(
        &flow,
        "enforced: status after both halves collected",
        "reply",
    ))
    .unwrap();
    status.enrollment.validate().unwrap();
    assert!(status.enrollment.access_ready);
}

#[test]
fn an_approving_computer_reads_the_pair_card_and_signs_its_approval() {
    let flow = flow();
    let approver = &flow["approver"];
    let list: Approvals =
        serde_json::from_value(body(&flow, "approver: list approvals", "reply")).unwrap();
    let card = list
        .enrollments
        .iter()
        .find(|view| view.roster == "pair")
        .expect("the recorded list carries a pair card");
    card.validate().unwrap();
    let challenge: ActionChallenge =
        serde_json::from_value(body(&flow, "approver: approval challenge", "reply")).unwrap();
    assert_eq!(challenge.machine, card.machine);
    let line = challenge
        .build(card, "approve", s(approver, "x25519_pubkey_hex"))
        .unwrap();
    let signer = SigningKey::from_bytes(&seed(approver, "ed25519_seed_hex"));
    let approve = body(&flow, "approver: approve", "request");
    assert_eq!(
        hex::encode(signer.sign(line.as_bytes()).to_bytes()),
        s(&approve, "signature")
    );
}

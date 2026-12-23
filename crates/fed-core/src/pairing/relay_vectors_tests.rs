use super::{builder, fixed_initiator, trial_with};
use crate::{
    identity::DeviceKeypair,
    pairing::{
        confirmation_words, declined_frame, derive_psk, granted_frame, PairingProof, QrPayload,
        TrialOutcome,
    },
    rdv::{
        canonical_json, prove_relay_context, ChallengeBody, ClientMessage, PipeSide, PipeToken,
        Refusal, RelayChallenge, RelayGrant, RelayHello, RelayOpen, RelayPopContext, RelayReady,
        ServerMessage,
    },
    transport::write_outer_record,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::Serialize;
use serde_json::{json, Value};
use std::{fs, path::PathBuf};
use tokio::io::AsyncReadExt as _;

const ACCOUNT: &str = "test-account";
const DIRECT: &str = "192.0.2.1:4141";
const PIPE_ID: &str = "01JTESTREAYZPJPE0000000000";
const NOW_UNIX: u64 = 2_000_000_000;
const WINDOW_SECRET: [u8; 32] = [0x5a; 32];
const RELAY_KEY: [u8; 32] = [0x91; 32];
const E_SERVICE: [u8; 32] = [0x92; 32];

struct TestDevice {
    key: DeviceKeypair,
    static_private: [u8; 32],
    signing_seed: [u8; 32],
}

impl TestDevice {
    fn new(static_private: [u8; 32], signing_seed: [u8; 32]) -> Self {
        let mut vault = vec![1];
        vault.extend(static_private);
        vault.extend(signing_seed);
        Self {
            key: DeviceKeypair::from_secret_bytes(&vault).unwrap(),
            static_private,
            signing_seed,
        }
    }

    fn inputs(&self) -> Value {
        json!({
            "x25519_private_hex": hex::encode(self.static_private),
            "x25519_public_hex": self.key.public().to_hex(),
            "ed25519_seed_hex": hex::encode(self.signing_seed),
            "ed25519_public_hex": self.key.cloud_signing_public_hex().unwrap(),
        })
    }
}

fn text(from: &str, to: &str, connection: &str, msg: &impl Serialize) -> Value {
    let text = canonical_json(msg).unwrap();
    let parsed: Value = serde_json::from_str(&text).unwrap();
    json!({"from": from, "to": to, "connection": connection, "kind": parsed["type"], "text": text})
}

fn binary(from: &str, connection: &str, kind: &str, record: &[u8]) -> Value {
    json!({"from": from, "connection": connection, "kind": kind, "wire_hex": hex::encode(record)})
}

async fn message1(connection: &str, initiator: &mut snow::HandshakeState) -> (Value, [u8; 96]) {
    let mut msg = [0; 96];
    assert_eq!(initiator.write_message(&[], &mut msg).unwrap(), msg.len());
    let mut record = Vec::new();
    write_outer_record(&mut record, &msg).await.unwrap();
    (binary("phone", connection, "message_1", &record), msg)
}

fn grant(
    side: PipeSide,
    device: &TestDevice,
    peer: &TestDevice,
    seq: u64,
    open_seq: &str,
) -> RelayGrant {
    let issued = NOW_UNIX * 1000;
    let expires = issued + 60_000;
    let token = PipeToken {
        pipe_id: PIPE_ID.into(),
        side,
        device_x25519_pubkey: device.key.public(),
        token_version: 1,
        exp_ms: expires,
        nonce: [if side == PipeSide::A { 0xa1 } else { 0xb1 }; 16],
    };
    RelayGrant {
        server_seq: seq.into(),
        of_seq: (side == PipeSide::A).then(|| open_seq.into()),
        pipe_id: PIPE_ID.into(),
        relay_url: format!("wss://relay.example.test/v1/pipe/{PIPE_ID}"),
        pipe_token: token.encode(&RELAY_KEY).unwrap(),
        side,
        peer: peer.key.public().to_hex(),
        issued_at_ms: issued.into(),
        expires_at_ms: expires.into(),
    }
}

fn pipe_setup(steps: &mut Vec<Value>, phone: &TestDevice, computer: &TestDevice, open_seq: &str) {
    let a = grant(PipeSide::A, phone, computer, 2, open_seq);
    let b = grant(PipeSide::B, computer, phone, 4, open_seq);
    let challenge = ChallengeBody {
        challenge_id: "01J4K9M3T2D0RZ1P1A9P7D6V5Q".into(),
        nonce: hex::encode([0xa2; 32]),
        server_eph_x25519_pubkey: TestDevice::new(E_SERVICE, [0; 32]).key.public().to_hex(),
        expires_at_ms: (NOW_UNIX * 1000 + 5000).into(),
    };
    let token = URL_SAFE_NO_PAD.decode(&a.pipe_token).unwrap();
    let context = RelayPopContext::new(&phone.key, ACCOUNT, PIPE_ID, a.side, &token, &challenge);
    let proof = prove_relay_context(&phone.key, &phone.key, &context).unwrap();
    steps.extend([
        text("service", "phone", "account", &ServerMessage::RelayGrant(a)),
        text(
            "service",
            "computer",
            "account",
            &ServerMessage::RelayGrant(b),
        ),
        text(
            "service",
            "phone",
            "pipe",
            &ServerMessage::RelayChallenge(RelayChallenge {
                challenge_id: challenge.challenge_id.clone(),
                nonce: challenge.nonce,
                server_eph_x25519_pubkey: challenge.server_eph_x25519_pubkey,
                expires_at_ms: challenge.expires_at_ms,
            }),
        ),
        text(
            "phone",
            "service",
            "pipe",
            &ClientMessage::RelayHello(RelayHello {
                challenge_id: challenge.challenge_id,
                ed25519_sig_hex: proof.ed25519_sig_hex,
                x25519_proof_hex: proof.x25519_proof_hex,
            }),
        ),
        text(
            "service",
            "phone",
            "pipe",
            &ServerMessage::RelayReady(RelayReady { server_seq: None }),
        ),
    ]);
}

#[derive(Clone, Copy)]
enum Scenario {
    RelayOnly,
    DirectFallback,
    AppAttest,
    Declined,
    TargetOffline,
}

impl Scenario {
    fn id(self) -> &'static str {
        match self {
            Self::RelayOnly => "relay_only",
            Self::DirectFallback => "direct_fallback",
            Self::AppAttest => "app_attest",
            Self::Declined => "declined",
            Self::TargetOffline => "target_offline",
        }
    }
}

async fn transcript(phone: &TestDevice, computer: &TestDevice, scenario: Scenario) -> Value {
    let direct = matches!(scenario, Scenario::DirectFallback);
    let qr = QrPayload {
        computer_key: computer.key.public(),
        secret: WINDOW_SECRET,
        expiry_unix: u32::MAX,
        name: "computer".into(),
        hints: direct
            .then(|| DIRECT.parse().unwrap())
            .into_iter()
            .collect(),
    }
    .encode()
    .unwrap();
    let mut steps = Vec::new();
    let psk = derive_psk(computer.key.public(), &WINDOW_SECRET);
    let open = RelayOpen {
        seq: 3_u64.into(),
        to: computer.key.public().to_hex(),
        nonce: hex::encode([0xa3; 16]),
    };
    let open_seq = open.seq.as_str().to_owned();
    let remote = computer.key.public();
    let ei_direct = [0x21; 32];
    if direct {
        let mut phone = fixed_initiator(
            &phone.static_private,
            &ei_direct,
            remote.as_bytes(),
            Some(&psk),
        );
        steps.push(message1("direct", &mut phone).await.0);
    }
    steps.push(text(
        "phone",
        "service",
        "account",
        &ClientMessage::RelayOpen(open),
    ));
    if matches!(scenario, Scenario::TargetOffline) {
        let refusal = ServerMessage::Refusal(Refusal {
            server_seq: 2_u64.into(),
            of_type: "relay_open".into(),
            of_seq: 3_u64.into(),
            code: "target_offline".into(),
            message: "computer is offline".into(),
            retry_after_ms: None,
        });
        steps.push(text("service", "phone", "account", &refusal));
        return json!({"id": scenario.id(), "qr": qr, "outcome": "target_offline", "steps": steps});
    }
    pipe_setup(&mut steps, phone, computer, &open_seq);
    if direct {
        steps.push(json!({"from": "phone", "connection": "direct", "kind": "eof"}));
    }

    let ei = [0x31 + scenario as u8; 32];
    let er = [0x41 + scenario as u8; 32];
    let mut initiator = fixed_initiator(&phone.static_private, &ei, remote.as_bytes(), Some(&psk));
    let (step, msg1) = message1("pipe", &mut initiator).await;
    steps.push(step);
    let TrialOutcome::PairingCandidate(handshake) =
        trial_with(&msg1, &computer.static_private, &[], Some(&psk), |pair| {
            builder(pair).fixed_ephemeral_key_for_testing_only(&er)
        })
        .unwrap()
    else {
        panic!("the phone's pairing proof did not authenticate");
    };
    assert_eq!(handshake.initiator_static, phone.key.public());
    let handshake = handshake.finish().unwrap();
    assert_eq!(
        initiator
            .read_message(&handshake.message2, &mut [])
            .unwrap(),
        0
    );
    assert_eq!(initiator.get_handshake_hash(), handshake.handshake_hash);
    let words = confirmation_words(&handshake.handshake_hash);
    let (mut writer, mut reader) = tokio::io::duplex(128);
    let mut computer_noise = handshake.send_message2(&mut writer).await.unwrap();
    drop(writer);
    let mut record = Vec::new();
    reader.read_to_end(&mut record).await.unwrap();
    steps.push(binary("computer", "pipe", "message_2", &record));

    let mut initiator = initiator.into_transport_mode().unwrap();
    if matches!(scenario, Scenario::AppAttest) {
        let frame = PairingProof::AppAttest {
            key_id: [0x52; 32],
            attestation: vec![0xa1, 0x61, 0x78, 0x01],
        }
        .frame()
        .unwrap();
        let mut ciphertext = vec![0; frame.len() + 16];
        let n = initiator.write_message(&frame, &mut ciphertext).unwrap();
        record.clear();
        write_outer_record(&mut record, &ciphertext[..n])
            .await
            .unwrap();
        let mut received = Vec::new();
        computer_noise
            .recv_chunk(&mut record.as_slice(), &mut received)
            .await
            .unwrap();
        assert_eq!(received, frame);
        let mut step = binary("phone", "pipe", "pairing_attestation", &record);
        step["plaintext_frame_hex"] = json!(hex::encode(&frame));
        steps.push(step);
    }
    steps.push(json!({"from": "phone", "connection": "pipe", "kind": "words", "words": words}));
    let (kind, frame, outcome) = if matches!(scenario, Scenario::Declined) {
        ("bye", declined_frame(), "declined")
    } else {
        ("pairing_result", granted_frame(), "granted")
    };
    record.clear();
    computer_noise.send_all(&mut record, &frame).await.unwrap();
    let mut received = vec![0; frame.len()];
    let n = initiator.read_message(&record[4..], &mut received).unwrap();
    assert_eq!(&received[..n], frame);
    let mut step = binary("computer", "pipe", kind, &record);
    step["plaintext_frame_hex"] = json!(hex::encode(&frame));
    steps.push(step);

    json!({
        "id": scenario.id(),
        "qr": qr,
        "phone_pipe_ephemeral_private_hex": hex::encode(ei),
        "computer_pipe_ephemeral_private_hex": hex::encode(er),
        "phone_direct_ephemeral_private_hex": direct.then(|| hex::encode(ei_direct)),
        "steps": steps,
        "outcome": outcome,
    })
}

#[tokio::test]
async fn vectors_match_production_bytes() {
    let mut phone = TestDevice::new([0x11; 32], [0x12; 32]);
    let mut computer = TestDevice::new([0x22; 32], [0x23; 32]);
    if phone.key.public() > computer.key.public() {
        std::mem::swap(&mut phone, &mut computer);
    }
    assert!(phone.key.public() < computer.key.public());
    let mut cases = Vec::new();
    for scenario in [
        Scenario::RelayOnly,
        Scenario::DirectFallback,
        Scenario::AppAttest,
        Scenario::Declined,
        Scenario::TargetOffline,
    ] {
        cases.push(transcript(&phone, &computer, scenario).await);
    }
    let vectors = json!({
        "test_values_only": true,
        "account_id": ACCOUNT,
        "now_unix": NOW_UNIX,
        "relay_mac_key_hex": hex::encode(RELAY_KEY),
        "service_ephemeral_private_hex": hex::encode(E_SERVICE),
        "phone": phone.inputs(),
        "computer": computer.inputs(),
        "cases": cases,
    });
    let mut generated = serde_json::to_vec_pretty(&vectors).unwrap();
    generated.push(b'\n');
    let filename = "transcripts.json";
    if let Some(output) = std::env::var_os("FED_PAIRING_RELAY_VECTOR_OUTPUT") {
        let output = PathBuf::from(output);
        fs::create_dir_all(&output).unwrap();
        fs::write(output.join(filename), &generated).unwrap();
    } else {
        let published = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/fed-pairing-relay-v1")
            .join(filename);
        assert_eq!(fs::read(published).unwrap(), generated);
    }
}

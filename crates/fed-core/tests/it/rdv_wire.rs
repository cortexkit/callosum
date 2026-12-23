use curve25519_dalek::montgomery::MontgomeryPoint;
use std::{fs, path::PathBuf};

use fed_core::{
    identity::{DeviceKeypair, PublicKey},
    rdv::{
        canonical_json, check_device_epoch, choose_session_winner, classify_candidate,
        lower_pubkey_initiates, parse_challenge_body, parse_client_message,
        parse_enroll_challenge_request, parse_enroll_request, parse_enrollment_response,
        parse_epoch_push_jws, parse_json, parse_server_message, prove_enroll_context,
        prove_hello_context, prove_relay_context, verify_device_record,
        verify_device_record_for_account, verify_payload_signature, AccountSigningKeyPair,
        AccountSigningKeyPin, Candidate, CandidateDisposition, CandidateKind, CandidateProvenance,
        CandidateRejectReason, CandidateUpdate, ChallengeBody, ClientMessage, ConnectAccept,
        ConnectAccepted, ConnectOffer, ConnectRequest, DecimalString, DeviceEpochCheck,
        DeviceJoined, DeviceJoinedReceipt, DialPlan, EnrollChallengeRequest, EnrollPopContext,
        EnrollRequest, EnrollmentResponse, EnvelopeVerificationError, Hello, HelloChallenge,
        HelloPopContext, LocalTombstoneRecord, PipeSide, PipeToken, PrivateSubnet, PublicCandidate,
        RawSignedEnvelope, Refusal, RegistryChange, RegistryDelta, RegistryRow, RegistrySnapshot,
        RelayChallenge, RelayGrant, RelayHello, RelayOpen, RelayPopContext, RelayReady,
        ResyncRequired, ServerMessage, SessionCandidate, SessionWinner, SignedEnvelope,
        SignedPayload, Tombstone, TombstoneAck, A4_TTL_MS, MAX_LAN_CANDIDATES,
        MAX_PUBLIC_CANDIDATES, MAX_RELAY_CANDIDATES,
    },
};
use serde::Deserialize;
use serde_json::{json, Value};

const TEST_KEY_ID: &str = "0011223344556677";
const TEST_KEY_SEED: [u8; 32] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f,
];

const POP_X25519_PRIVATE: [u8; 32] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
];
const POP_ED25519_PRIVATE: [u8; 32] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
];

#[derive(Debug, Deserialize)]
struct CanonicalVector {
    name: String,
    value: Value,
    canonical: String,
}

#[derive(Debug, Deserialize)]
struct RejectVector {
    name: String,
    raw: String,
    reason: String,
}

#[derive(Debug, Deserialize)]
struct DecimalStringVector {
    name: String,
    value: String,
    valid: bool,
}

#[derive(Debug, Deserialize)]
struct SignedFixtureLine {
    name: String,
    key_id: String,
    payload: Value,
    sig_hex: String,
}

#[derive(Debug, Deserialize)]
struct CandidateRecordVector {
    name: String,
    value: RegistryRow,
    canonical: String,
    expected_public_dial_order: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CandidateCapVector {
    lan_candidates: usize,
    public_candidates: usize,
    relay_candidates: usize,
}

#[derive(Debug, Deserialize)]
struct SigningKeyFixture {
    key_id: String,
    ed25519_private_hex: String,
    ed25519_pubkey_hex: String,
}

#[derive(Debug, Deserialize)]
struct PipeTokenVector {
    name: String,
    relay_secret: String,
    token: String,
    /// SHA-256 over the token's DECODED bytes, hex-encoded: the value a relay
    /// PoP transcript carries as `pipe_token_hash`. Pinned because the token
    /// travels as base64url text, so "hash the token" has two plausible
    /// readings and only one of them interoperates.
    #[serde(default)]
    pipe_token_hash: Option<String>,
    #[serde(default)]
    claims: Option<PipeTokenClaimsFixture>,
    #[serde(default)]
    verify: Option<PipeTokenVerifyFixture>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PipeTokenClaimsFixture {
    pipe_id: String,
    side: String,
    device_x25519_pubkey_hex: String,
    token_version: String,
    expires_at_ms: String,
    nonce_hex: String,
}

#[derive(Debug, Deserialize)]
struct PipeTokenVerifyFixture {
    device_x25519_pubkey_hex: String,
    side: String,
    now_ms: u64,
    pipe_id: String,
}

#[derive(Debug, Deserialize)]
struct DeviceRecordVector {
    vector_id: String,
    envelope: Value,
    now_ms: String,
    expected: String,
    #[serde(default)]
    expected_account_ulid: Option<String>,
    #[serde(default)]
    recorded_epoch: Option<String>,
    #[serde(default)]
    recorded_device_x25519: Option<String>,
    #[serde(default)]
    ttl_ms: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EpochPushVector {
    vector_id: String,
    case: String,
    jws_payload: Value,
    expected: String,
    #[serde(default)]
    expected_new_epoch: Option<String>,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn vectors_dir() -> PathBuf {
    repo_root().join("test-vectors/rdv-wire")
}

fn account_key() -> AccountSigningKeyPair {
    AccountSigningKeyPair::from_seed(TEST_KEY_ID, TEST_KEY_SEED)
}

fn canonical_vectors() -> Vec<CanonicalVector> {
    fs::read_to_string(vectors_dir().join("canonical-valid.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn reject_vectors() -> Vec<RejectVector> {
    fs::read_to_string(vectors_dir().join("parse-reject.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn decimal_string_vectors() -> Vec<DecimalStringVector> {
    fs::read_to_string(vectors_dir().join("decimal-string.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn pipe_token_vectors() -> Vec<PipeTokenVector> {
    fs::read_to_string(vectors_dir().join("pipe-token.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// The A4 verification key as vendored for every implementation, not as this
/// one would reconstruct it.
fn vendored_fed_cloud_pin() -> fed_core::rdv::FedCloudKeyPin {
    let raw = fs::read_to_string(vectors_dir().join("device-record-key.json"))
        .expect("the vendored fed-cloud verification key is present");
    let key: Value = serde_json::from_str(&raw).expect("vendored key is valid JSON");
    fed_core::rdv::FedCloudKeyPin::new(
        key["key_id"].as_str().expect("vendored key has a key_id"),
        key["ed25519_pubkey_hex"]
            .as_str()
            .expect("vendored key has a pubkey"),
    )
}

/// The vendored key must be the one the fixture signer actually used. Without
/// this, a stale vendored file would make every device-record vector fail with
/// a signature error and read as a codec regression rather than a fixture one.
#[test]
fn vendored_fed_cloud_key_matches_the_fixture_signer() {
    let derived =
        fed_core::rdv::FedCloudSigningKeyPair::from_seed("fed-cloud-test", [0x42; 32]).pin();
    let vendored = vendored_fed_cloud_pin();
    assert_eq!(vendored.key_id, derived.key_id);
    assert_eq!(vendored.ed25519_pubkey_hex, derived.ed25519_pubkey_hex);
}

fn device_record_vectors() -> Vec<DeviceRecordVector> {
    fs::read_to_string(vectors_dir().join("device-record.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn epoch_push_vectors_from(file: &str) -> Vec<EpochPushVector> {
    fs::read_to_string(vectors_dir().join(file))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// Wrap a decoded claims object in a well-formed compact JWS for the parser.
/// `parse_epoch_push_jws` deliberately does not verify the signature (the worker
/// does, with the live account JWKS), so a dummy signature segment is enough here.
///
/// This RECONSTRUCTS the payload rather than slicing the vector's bytes, and that
/// is load-bearing on a property of serde_json rather than on anything this file
/// controls: `Value::Number` retains the float discriminant, so `7.0` survives
/// `str -> Value -> str` as `7.0` and reaches the parser still float-typed.
///
/// Foundation and JavaScript both COLLAPSE it -- their writers render an integral
/// double as `7` -- so the same reconstruction in Swift or TypeScript makes
/// `ep-reject-float-integral` unreachable, and the test then passes forever over
/// an input the decoder can never receive. Slicing the raw claim bytes out of the
/// vector line preserves the float form; reconstructing through a JSON value type
/// only preserves it where that type keeps the discriminant, as serde_json does.
///
/// Kept as a reconstruction here because it is currently equivalent, and the
/// assumption is ENFORCED by `serde_json_preserves_the_float_discriminant`
/// rather than merely written down: a comment does not fail when the thing it
/// describes changes, and this one would die quietly on a routine `cargo update`
/// with every test still green.
fn epoch_push_jws(payload: &Value) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let header = URL_SAFE_NO_PAD.encode(b"{}");
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    let signature = URL_SAFE_NO_PAD.encode(b"dummy-signature");
    format!("{header}.{body}.{signature}")
}

/// Enforce the serde_json property that `epoch_push_jws` depends on.
///
/// The vector consumer rebuilds each claims payload through `Value`, so
/// `ep-reject-float-integral` only reaches the parser as a float while
/// `Value::Number` retains the float discriminant. Swift and JavaScript both
/// collapse it -- their writers render an integral double as `7` -- and a
/// consumer there tests an input its decoder can never receive.
///
/// This is a standing guard rather than a note. If a future serde_json
/// normalized integral floats, the vector test would keep passing over an
/// unreachable input and nothing would say so; this fails that day, naming why.
#[test]
fn serde_json_preserves_the_float_discriminant() {
    let parsed: Value = serde_json::from_str("7.0").expect("7.0 parses");
    assert!(
        parsed.is_f64(),
        "serde_json collapsed an integral float to an integer. \
         epoch_push_jws rebuilds vector payloads through Value, so \
         ep-reject-float-integral would now reach the parser as an INTEGER and \
         could never fail -- slice the claim bytes out of the vector line \
         verbatim instead of rebuilding them through Value"
    );
    assert_eq!(
        serde_json::to_string(&parsed).expect("re-encode"),
        "7.0",
        "serde_json no longer round-trips the float FORM, so the reconstructed \
         JWS body would carry `7` and the float refusal would go untested"
    );
}

fn parse_pipe_side(raw: &str) -> PipeSide {
    match raw {
        "a" => PipeSide::A,
        "b" => PipeSide::B,
        other => panic!("unexpected pipe side fixture value: {other}"),
    }
}

fn expected_signing_key_fixture() -> String {
    let pin = account_key().pin();
    serde_json::to_string_pretty(&json!({
        "key_id": TEST_KEY_ID,
        "ed25519_private_hex": hex::encode(TEST_KEY_SEED),
        "ed25519_pubkey_hex": pin.ed25519_pubkey_hex,
    }))
    .unwrap()
}

fn candidate_record_vectors() -> Vec<CandidateRecordVector> {
    fs::read_to_string(vectors_dir().join("candidate-record.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn candidate_cap_vector() -> CandidateCapVector {
    serde_json::from_str(
        &fs::read_to_string(vectors_dir().join("candidate-cap.json"))
            .expect("candidate cap vector is present"),
    )
    .expect("candidate cap vector is valid JSON")
}

fn generated_signed_fixture_lines() -> Vec<String> {
    let key = account_key();
    canonical_vectors()
        .into_iter()
        .map(|vector| {
            let sig_hex = key.sign_value(&vector.value).unwrap();
            serde_json::to_string(&json!({
                "name": vector.name,
                "key_id": TEST_KEY_ID,
                "payload": vector.value,
                "sig_hex": sig_hex,
            }))
            .unwrap()
        })
        .collect()
}

fn registry_row() -> RegistryRow {
    RegistryRow {
        x25519_pubkey_hex: "11".repeat(32),
        ed25519_pubkey_hex: "22".repeat(32),
        name: "laptop".into(),
        platform: "macos".into(),
        capabilities: Vec::new(),
        candidates: vec![
            public_candidate("203.0.120.10:7841"),
            lan_candidate("192.168.1.44:7841"),
            relay_candidate(),
        ],
        last_seen_ms: DecimalString::from(1_783_419_580_000),
        online: true,
        reenrolled_after_tombstone: false,
        enrollment_id: String::new(),
        supersession_generation: None,
    }
}

fn lan_candidate(addr: &str) -> Candidate {
    Candidate {
        kind: CandidateKind::Lan,
        provenance: CandidateProvenance::Observed,
        addr: Some(addr.into()),
        generation: DecimalString::from(7),
        observed_at_ms: DecimalString::from(1_783_419_580_000),
        expires_at_ms: DecimalString::from(1_783_505_980_000),
    }
}

fn public_candidate(addr: &str) -> Candidate {
    Candidate {
        kind: CandidateKind::Public,
        provenance: CandidateProvenance::Observed,
        addr: Some(addr.into()),
        generation: DecimalString::from(7),
        observed_at_ms: DecimalString::from(1_783_419_580_000),
        expires_at_ms: DecimalString::from(1_783_505_980_000),
    }
}

fn relay_candidate() -> Candidate {
    Candidate {
        kind: CandidateKind::Relay,
        provenance: CandidateProvenance::Observed,
        addr: None,
        generation: DecimalString::from(7),
        observed_at_ms: DecimalString::from(1_783_419_580_000),
        expires_at_ms: DecimalString::from(1_783_505_980_000),
    }
}

fn fixed_pop_device() -> DeviceKeypair {
    // Each call gets its own folder: tests run in parallel in one process, and a
    // shared folder lets one test delete the key file another is about to load.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let call = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("rdv-pop-kat-{}-{call}", std::process::id()));
    let path = dir.join("device.key");
    let public = MontgomeryPoint::mul_base_clamped(POP_X25519_PRIVATE).to_bytes();
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        &path,
        serde_json::to_string_pretty(&json!({
            "private_key_hex": hex::encode(POP_X25519_PRIVATE),
            "public_key_hex": hex::encode(public),
            "ed25519_private_hex": hex::encode(POP_ED25519_PRIVATE),
        }))
        .unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let device = DeviceKeypair::load(&path).unwrap();
    fs::remove_dir_all(&dir).ok();
    device
}

fn sample_challenge() -> ChallengeBody {
    ChallengeBody {
        challenge_id: "01J4K9M3T2D0RZ1P1A9P7D6V5Q".into(),
        nonce: "55".repeat(32),
        server_eph_x25519_pubkey: "33".repeat(32),
        expires_at_ms: DecimalString::from(1_783_419_640_000),
    }
}

fn sample_enroll_challenge_request(push_seal_pubkey_hex: Option<String>) -> EnrollChallengeRequest {
    EnrollChallengeRequest {
        x25519_pubkey_hex: "11".repeat(32),
        ed25519_pubkey_hex: "22".repeat(32),
        push_seal_pubkey_hex,
        signin_context: None,
        device_name: "test device".into(),
        platform: "macos".into(),
        capabilities: Vec::new(),
    }
}

fn sample_signed_payloads() -> Vec<SignedPayload> {
    vec![
        SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(9),
            devices: vec![registry_row()],
        }),
        SignedPayload::RegistryDelta(RegistryDelta {
            server_seq: DecimalString::from(10),
            device: registry_row(),
            change: RegistryChange::Updated,
        }),
        SignedPayload::ConnectOffer(ConnectOffer {
            server_seq: DecimalString::from(11),
            from: "44".repeat(32),
            candidates: vec![public_candidate("203.0.120.11:7841"), relay_candidate()],
            offer_nonce: "aa".repeat(16),
            snapshot_hash: "bb".repeat(32),
            issued_at_ms: DecimalString::from(1_783_419_580_100),
            expires_at_ms: DecimalString::from(1_783_419_610_100),
        }),
        SignedPayload::ConnectAccepted(ConnectAccepted {
            server_seq: DecimalString::from(12),
            from: "55".repeat(32),
            candidates: vec![lan_candidate("192.168.1.55:7841"), relay_candidate()],
            offer_nonce: "cc".repeat(16),
            issued_at_ms: DecimalString::from(1_783_419_580_200),
        }),
        SignedPayload::DeviceJoined(DeviceJoined {
            server_seq: DecimalString::from(13),
            device: registry_row(),
            issued_at_ms: DecimalString::from(1_783_419_580_300),
            join_event_id: "01J4K9P5M7Q8R2S3T4V6W1X0YZ".into(),
        }),
        SignedPayload::DeviceJoinedReceipt(DeviceJoinedReceipt {
            server_seq: DecimalString::from(14),
            join_event_id: "01J4K9P5M7Q8R2S3T4V6W1X0YZ".into(),
        }),
        SignedPayload::Tombstone(Tombstone {
            server_seq: DecimalString::from(15),
            x25519_pubkey_hex: "66".repeat(32),
            enrollment_id: "01J4K9N2Z7YQ2W4M5K8R1V7P9C".into(),
            generation: DecimalString::from(19),
            supersession_generation: Some(DecimalString::from(20)),
            issued_at_ms: DecimalString::from(1_783_419_580_400),
        }),
        SignedPayload::ResyncRequired(ResyncRequired {
            server_seq: DecimalString::from(16),
        }),
    ]
}

#[test]
fn decimal_string_vectors_match_rust_deserialization() {
    for vector in decimal_string_vectors() {
        let encoded = serde_json::to_string(&vector.value).unwrap();
        let parsed = serde_json::from_str::<DecimalString>(&encoded);
        assert_eq!(
            parsed.is_ok(),
            vector.valid,
            "decimal-string vector {} drifted",
            vector.name
        );
    }
}

#[test]
fn canonical_vectors_match_committed_bytes() {
    for vector in canonical_vectors() {
        let canonical = fed_core::rdv::canonical_string(&vector.value).unwrap();
        assert_eq!(
            canonical, vector.canonical,
            "vector {} drifted",
            vector.name
        );
        let reparsed = parse_json(canonical.as_bytes()).unwrap();
        assert_eq!(
            fed_core::rdv::canonical_string(&reparsed).unwrap(),
            vector.canonical,
            "vector {} drifted after strict parsing",
            vector.name
        );
    }
}

#[test]
fn candidate_record_vectors_pin_provenance_and_public_dial_order() {
    let vectors = candidate_record_vectors();
    assert!(
        !vectors.is_empty(),
        "candidate-record.jsonl must carry at least one shared fixture"
    );
    for vector in vectors {
        assert_eq!(canonical_json(&vector.value).unwrap(), vector.canonical);

        let reparsed: RegistryRow =
            serde_json::from_value(parse_json(vector.canonical.as_bytes()).unwrap()).unwrap();
        assert_eq!(reparsed, vector.value, "fixture {} drifted", vector.name);

        let public_provenance = reparsed
            .candidates
            .iter()
            .filter(|candidate| candidate.kind == CandidateKind::Public)
            .map(|candidate| (candidate.addr.clone().unwrap(), candidate.provenance))
            .collect::<Vec<_>>();
        // Stored-row order is the worker's emission order (observed public
        // first); the dial-order assertion below is the policy check, this one
        // only pins that both provenances survive the round trip.
        assert_eq!(
            public_provenance,
            vec![
                (
                    "[2606:4700:4700::1111]:7841".to_string(),
                    CandidateProvenance::Observed,
                ),
                (
                    "8.8.8.8:7841".to_string(),
                    CandidateProvenance::SelfReported
                ),
            ],
            "fixture {} must preserve the mixed public provenances",
            vector.name
        );
        assert!(
            reparsed.candidates.iter().any(|candidate| {
                candidate.kind == CandidateKind::Relay
                    && candidate.provenance == CandidateProvenance::Observed
                    && candidate.addr.is_none()
            }),
            "fixture {} must carry an observed relay candidate",
            vector.name
        );

        let plan = DialPlan::new(&reparsed.candidates, true, &[], 2_000);
        let public_attempts = plan
            .attempts()
            .iter()
            .filter(|attempt| attempt.kind == CandidateKind::Public)
            .map(|attempt| attempt.addr.unwrap().to_string())
            .collect::<Vec<_>>();
        assert_eq!(
            public_attempts, vector.expected_public_dial_order,
            "fixture {} public dial order drifted",
            vector.name
        );
        assert!(
            matches!(
                plan.attempts()
                    .iter()
                    .find(|attempt| attempt.kind == CandidateKind::Relay)
                    .map(|attempt| attempt.provenance),
                Some(CandidateProvenance::Observed)
            ),
            "fixture {} relay candidate must stay observed in the dial plan",
            vector.name
        );
    }
}

#[test]
fn reject_vectors_fail_strict_parser() {
    let mut saw_non_nfc = false;
    for vector in reject_vectors() {
        let err = parse_json(vector.raw.as_bytes())
            .expect_err(&format!("reject vector {} was accepted", vector.name));
        assert!(
            err.to_string().contains(&vector.reason),
            "reject vector {} expected reason containing {:?}, got {}",
            vector.name,
            vector.reason,
            err
        );
        if vector.name == "non-nfc-string" {
            saw_non_nfc = true;
        }
    }
    assert!(
        saw_non_nfc,
        "parse-reject.jsonl must contain the non-NFC vector"
    );
}

#[test]
fn committed_signing_key_fixture_matches_the_test_seed() {
    let fixture: SigningKeyFixture =
        serde_json::from_str(&fs::read_to_string(vectors_dir().join("signing-key.json")).unwrap())
            .unwrap();
    let pin = account_key().pin();
    assert_eq!(fixture.key_id, TEST_KEY_ID);
    assert_eq!(fixture.ed25519_private_hex, hex::encode(TEST_KEY_SEED));
    assert_eq!(fixture.ed25519_pubkey_hex, pin.ed25519_pubkey_hex);
    assert_eq!(
        fs::read_to_string(vectors_dir().join("signing-key.json"))
            .unwrap()
            .trim(),
        expected_signing_key_fixture().trim()
    );
}

#[test]
fn rust_signed_fixture_file_matches_generated_output() {
    let expected = generated_signed_fixture_lines().join("\n") + "\n";
    let actual = fs::read_to_string(vectors_dir().join("rust-signed.jsonl")).unwrap();
    assert_eq!(actual, expected);
}

#[test]
fn rust_and_ts_signed_fixtures_verify() {
    let pin = account_key().pin();
    for file_name in ["rust-signed.jsonl", "ts-signed.jsonl"] {
        let path = vectors_dir().join(file_name);
        let fixtures = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("{} must be present: {error}", path.display()));
        assert!(
            fixtures.lines().next().is_some(),
            "{file_name} has no fixtures"
        );
        for line in fixtures.lines() {
            let fixture: SignedFixtureLine = serde_json::from_str(line).unwrap();
            assert_eq!(
                fixture.key_id, TEST_KEY_ID,
                "fixture {} key_id drifted",
                fixture.name
            );
            verify_payload_signature(&pin, &fixture.key_id, &fixture.payload, &fixture.sig_hex)
                .unwrap_or_else(|e| panic!("fixture {} failed verification: {e}", fixture.name));
        }
    }
}

#[test]
fn hub_descriptor_fixture_vectors_match_ordered_refusals() {
    #[derive(Deserialize)]
    struct HubDescriptorVector {
        name: String,
        account_signing_key: AccountSigningKeyPin,
        reader_account_ulid: String,
        now_ms: String,
        envelope: Value,
        expect: Value,
    }

    let fixtures = fs::read_to_string(vectors_dir().join("hub-descriptor.jsonl")).unwrap();
    assert_eq!(
        fixtures.lines().count(),
        6,
        "all hub descriptor cases must be present"
    );
    for line in fixtures.lines() {
        let vector: HubDescriptorVector = serde_json::from_str(line).unwrap();
        assert_eq!(vector.envelope["type"], "signed", "{}", vector.name);
        let envelope: RawSignedEnvelope = serde_json::from_value(vector.envelope).unwrap();

        // Use the same key-id and signature checks as RawSignedEnvelope::verify,
        // but keep ck-bus-only payload checks here rather than in callosum's parser.
        let actual = match verify_payload_signature(
            &vector.account_signing_key,
            &envelope.key_id,
            &envelope.payload,
            &envelope.sig_hex,
        ) {
            Err(EnvelopeVerificationError::AccountKeyMismatch { .. }) => {
                json!({"refuse": "wrong_key"})
            }
            Err(EnvelopeVerificationError::BadSignature) => json!({"refuse": "bad_signature"}),
            Err(error) => panic!("{}: unexpected envelope error: {error}", vector.name),
            Ok(()) => {
                if envelope.payload["type"] != "hub_descriptor" {
                    json!({"refuse": "wrong_type"})
                } else if envelope.payload["account_ulid"] != vector.reader_account_ulid {
                    json!({"refuse": "wrong_account"})
                } else {
                    let now_ms: u64 = vector.now_ms.parse().unwrap();
                    let exp_ms: u64 = envelope.payload["exp_ms"]
                        .as_str()
                        .unwrap()
                        .parse()
                        .unwrap();
                    if now_ms < exp_ms {
                        json!("accept")
                    } else {
                        json!({"refuse": "expired"})
                    }
                }
            }
        };
        assert_eq!(actual, vector.expect, "{}", vector.name);
    }
}

#[test]
fn signed_envelope_verification_accepts_valid_and_rejects_mismatch_cases() {
    let key = account_key();
    let pin = key.pin();
    let payload = SignedPayload::RegistrySnapshot(RegistrySnapshot {
        server_seq: DecimalString::from(5),
        devices: vec![registry_row()],
    });
    let envelope = SignedEnvelope::sign(payload.clone(), &key).unwrap();
    let raw = envelope.to_raw().unwrap();
    assert_eq!(raw.clone().verify(&pin).unwrap().payload, payload);

    // Flip one bit of the signature. Overwriting a byte with a fixed value
    // would leave a signature that already held that value unchanged.
    let mut bad_sig = raw.clone();
    let mut sig = hex::decode(&bad_sig.sig_hex).unwrap();
    sig[0] ^= 0x01;
    bad_sig.sig_hex = hex::encode(sig);
    assert_ne!(bad_sig.sig_hex, raw.sig_hex);
    assert!(matches!(
        bad_sig.verify(&pin),
        Err(EnvelopeVerificationError::BadSignature)
    ));

    let mut wrong_key_id = raw;
    wrong_key_id.key_id = "ffffffffffffffff".into();
    assert!(matches!(
        wrong_key_id.verify(&pin),
        Err(EnvelopeVerificationError::AccountKeyMismatch { .. })
    ));

    let non_canonical =
        br#"{"type":"signed","key_id":"0011223344556677","payload":{"seq":42},"sig_hex":"00"}"#;
    assert!(parse_server_message(non_canonical).is_err());
}

#[test]
fn every_message_shape_round_trips_to_a_stable_canonical_form() {
    let key = account_key();
    let challenge = sample_challenge();
    let signed_payload = sample_signed_payloads()[0].clone();
    let signed_envelope = SignedEnvelope::sign(signed_payload, &key).unwrap();

    let enroll_challenge_request = EnrollChallengeRequest {
        signin_context: None,
        x25519_pubkey_hex: "11".repeat(32),
        ed25519_pubkey_hex: "22".repeat(32),
        push_seal_pubkey_hex: None,
        device_name: "macbook".into(),
        platform: "macos".into(),
        capabilities: Vec::new(),
    };
    let enroll_request = EnrollRequest {
        challenge_id: challenge.challenge_id.clone(),
        ed25519_sig_hex: "aa".repeat(64),
        x25519_proof_hex: "bb".repeat(32),
        rotation_sig_hex: Some("cc".repeat(64)),
    };
    let enrollment_response = EnrollmentResponse {
        device_token: "opaque-token".into(),
        token_expires_at_ms: DecimalString::from(1_783_509_580_000),
        account_signing_key: key.pin(),
        registry_snapshot: signed_envelope.to_raw().unwrap(),
    };

    let challenge_json = canonical_json(&challenge).unwrap();
    assert_eq!(
        canonical_json(&parse_challenge_body(challenge_json.as_bytes()).unwrap()).unwrap(),
        challenge_json
    );
    let challenge_request_json = canonical_json(&enroll_challenge_request).unwrap();
    assert_eq!(
        canonical_json(&parse_enroll_challenge_request(challenge_request_json.as_bytes()).unwrap())
            .unwrap(),
        challenge_request_json
    );
    let enroll_request_json = canonical_json(&enroll_request).unwrap();
    assert_eq!(
        canonical_json(&parse_enroll_request(enroll_request_json.as_bytes()).unwrap()).unwrap(),
        enroll_request_json
    );
    let enrollment_response_json = canonical_json(&enrollment_response).unwrap();
    assert_eq!(
        canonical_json(&parse_enrollment_response(enrollment_response_json.as_bytes()).unwrap())
            .unwrap(),
        enrollment_response_json
    );

    let client_messages = vec![
        ClientMessage::Hello(Hello {
            seq: DecimalString::from(1),
            challenge_id: challenge.challenge_id.clone(),
            ed25519_sig_hex: "11".repeat(64),
            x25519_proof_hex: "22".repeat(32),
        }),
        ClientMessage::RelayHello(RelayHello {
            challenge_id: challenge.challenge_id.clone(),
            ed25519_sig_hex: "33".repeat(64),
            x25519_proof_hex: "44".repeat(32),
        }),
        ClientMessage::CandidateUpdate(CandidateUpdate {
            seq: DecimalString::from(2),
            listen_port: DecimalString::from(7841),
            lan_candidates: vec![fed_core::rdv::LanCandidate {
                addr: "192.168.1.34:7841".into(),
            }],
            public_candidates: vec![PublicCandidate {
                addr: "8.8.8.8:7841".into(),
            }],
        }),
        ClientMessage::ConnectRequest(ConnectRequest {
            seq: DecimalString::from(3),
            to: "33".repeat(32),
            offer_nonce: "44".repeat(16),
        }),
        ClientMessage::ConnectAccept(ConnectAccept {
            seq: DecimalString::from(4),
            offer_nonce: "55".repeat(16),
            candidates: vec![lan_candidate("192.168.1.34:7841"), relay_candidate()],
        }),
        ClientMessage::RelayOpen(RelayOpen {
            seq: DecimalString::from(5),
            to: "66".repeat(32),
            nonce: "77".repeat(16),
        }),
        ClientMessage::TombstoneAck(TombstoneAck {
            seq: DecimalString::from(6),
            x25519_pubkey_hex: "88".repeat(32),
            generation: DecimalString::from(9),
        }),
    ];
    for message in client_messages {
        let canonical = canonical_json(&message).unwrap();
        let parsed = parse_client_message(canonical.as_bytes()).unwrap();
        assert_eq!(canonical_json(&parsed).unwrap(), canonical);
    }

    let server_messages = vec![
        ServerMessage::HelloChallenge(HelloChallenge {
            challenge_id: challenge.challenge_id.clone(),
            nonce: challenge.nonce.clone(),
            server_eph_x25519_pubkey: challenge.server_eph_x25519_pubkey.clone(),
            expires_at_ms: challenge.expires_at_ms.clone(),
        }),
        ServerMessage::RelayChallenge(RelayChallenge {
            challenge_id: challenge.challenge_id.clone(),
            nonce: challenge.nonce.clone(),
            server_eph_x25519_pubkey: challenge.server_eph_x25519_pubkey.clone(),
            expires_at_ms: challenge.expires_at_ms.clone(),
        }),
        ServerMessage::RelayGrant(RelayGrant {
            of_seq: None,
            server_seq: DecimalString::from(7),
            pipe_id: "01J4K9Q1T4M6N8P0R2S4V6X8YZ".into(),
            relay_url: "wss://relay.example.test/v1/pipe/01J4K9Q1T4M6N8P0R2S4V6X8YZ".into(),
            pipe_token: "opaque".into(),
            side: PipeSide::A,
            peer: "99".repeat(32),
            issued_at_ms: DecimalString::from(1_783_419_580_700),
            expires_at_ms: DecimalString::from(1_783_419_640_700),
        }),
        ServerMessage::RelayReady(RelayReady {
            server_seq: Some(DecimalString::from(8)),
        }),
        ServerMessage::Refusal(Refusal {
            server_seq: DecimalString::from(9),
            of_type: "connect_request".into(),
            of_seq: DecimalString::from(3),
            code: "not_initiator".into(),
            message: "lower pubkey must initiate".into(),
            retry_after_ms: Some(DecimalString::from(5000)),
        }),
        ServerMessage::Signed(signed_envelope.to_raw().unwrap()),
    ];
    for message in server_messages {
        let canonical = canonical_json(&message).unwrap();
        let parsed = parse_server_message(canonical.as_bytes()).unwrap();
        assert_eq!(canonical_json(&parsed).unwrap(), canonical);
    }
}

#[test]
fn enroll_challenge_request_omits_absent_push_seal_key() {
    let request = sample_enroll_challenge_request(None);
    let serialized = serde_json::to_value(&request).unwrap();

    assert!(!serialized
        .as_object()
        .unwrap()
        .contains_key("push_seal_pubkey_hex"));
}

#[test]
fn enroll_challenge_request_serializes_push_seal_key_under_worker_field_name() {
    let push_seal_pubkey_hex = "ab".repeat(32);
    let request = sample_enroll_challenge_request(Some(push_seal_pubkey_hex.clone()));
    let serialized = serde_json::to_value(&request).unwrap();

    assert_eq!(
        serialized["push_seal_pubkey_hex"],
        Value::String(push_seal_pubkey_hex)
    );
}

#[test]
fn enroll_challenge_request_round_trips_push_seal_key_presence() {
    for request in [
        sample_enroll_challenge_request(None),
        sample_enroll_challenge_request(Some("ab".repeat(32))),
    ] {
        let serialized = serde_json::to_vec(&request).unwrap();
        let parsed = parse_enroll_challenge_request(&serialized).unwrap();
        assert_eq!(parsed, request);
    }
}

#[test]
fn enroll_context_binds_sent_capabilities_after_account_id() {
    // rdv-wire §2.3: the member is present exactly when the device sent it,
    // sorts directly after account_id, and an explicit [] is still bound.
    let device = fixed_pop_device();
    let challenge = sample_challenge();
    let base = || {
        EnrollPopContext::new(
            &device,
            &device,
            "acct-demo",
            &challenge,
            "laptop",
            "macos",
            None,
        )
        .unwrap()
    };
    let with = canonical_json(&base().with_capabilities(vec!["fed-serve".into()])).unwrap();
    assert!(
        with.starts_with(
            r#"{"account_id":"acct-demo","capabilities":["fed-serve"],"challenge_id":"#
        ),
        "{with}"
    );
    let empty = canonical_json(&base().with_capabilities(Vec::new())).unwrap();
    assert!(empty.contains(r#","capabilities":[],"#), "{empty}");
    let absent = canonical_json(&base()).unwrap();
    assert!(!absent.contains("capabilities"), "{absent}");
    assert_ne!(
        prove_enroll_context(&device, &device, &base())
            .unwrap()
            .context_hash_hex,
        prove_enroll_context(
            &device,
            &device,
            &base().with_capabilities(vec!["fed-serve".into()])
        )
        .unwrap()
        .context_hash_hex
    );
}

#[test]
fn dual_pop_known_answer_vectors_match_expected_bytes() {
    let device = fixed_pop_device();
    let challenge = sample_challenge();

    let enroll = EnrollPopContext::new(
        &device,
        &device,
        "acct-demo",
        &challenge,
        "laptop",
        "macos",
        None,
    )
    .unwrap();
    let enroll_proof = prove_enroll_context(&device, &device, &enroll).unwrap();
    assert_eq!(
        canonical_json(&enroll).unwrap(),
        r#"{"account_id":"acct-demo","challenge_id":"01J4K9M3T2D0RZ1P1A9P7D6V5Q","device_name":"laptop","domain":"rdv-v1/enroll","ed25519_pubkey_hex":"4fd099ccd47d7893dfe9ec24414ecb0d9b5420232aad30d91c465be33cbe65c4","nonce":"5555555555555555555555555555555555555555555555555555555555555555","platform":"macos","server_eph_x25519_pubkey":"3333333333333333333333333333333333333333333333333333333333333333","x25519_pubkey_hex":"07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c"}"#
    );
    assert_eq!(
        enroll_proof.context_hash_hex,
        "743621931ba7054c76060412028cedb2f99397bbb03c7e1e1a47b88dfeb87321"
    );
    assert_eq!(enroll_proof.ed25519_sig_hex, "cf04afa2fb90a10249f230bae2318a2fa0eeddb5f617b9dc354a93150f3d9285952f8a9bd291207ee6c69e4b90c3ed4a85d3144b7014ac06ac315caf2088b906");
    assert_eq!(
        enroll_proof.x25519_proof_hex,
        "0c0288c76bff07223a8bf17cb41c4a6653dd3415bf08d1191870d579ac3f9270"
    );

    let hello = HelloPopContext::new(&device, "acct-demo", "token-demo", "7", &challenge);
    let hello_proof = prove_hello_context(&device, &device, &hello).unwrap();
    assert_eq!(
        canonical_json(&hello).unwrap(),
        r#"{"account_id":"acct-demo","challenge_id":"01J4K9M3T2D0RZ1P1A9P7D6V5Q","domain":"rdv-v1/hello","nonce":"5555555555555555555555555555555555555555555555555555555555555555","server_eph_x25519_pubkey":"3333333333333333333333333333333333333333333333333333333333333333","token_id":"token-demo","token_version":"7","x25519_pubkey_hex":"07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c"}"#
    );
    assert_eq!(
        hello_proof.context_hash_hex,
        "14b2da440612f3d900aca5fa749cf8704aae693ccc2d40d335edea10b4510e3d"
    );
    assert_eq!(hello_proof.ed25519_sig_hex, "e5406ae35c1b01d1e5d7a522e7a5886392027c665fb46ee60f858490569e29a62533a7bde9403ceb27b816891df8135ecebfd89fe1cf46290b8cbbb2902e4b08");
    assert_eq!(
        hello_proof.x25519_proof_hex,
        "19e23bf0448d231ed23e1e57c8f05eada91c76869907c54d25ec1bffc204048a"
    );

    let relay = RelayPopContext::new(
        &device,
        "acct-demo",
        "01J4KAR6D2V8Z1M4N7P0Q3R6ST",
        PipeSide::B,
        b"pipe-token",
        &challenge,
    );
    let relay_proof = prove_relay_context(&device, &device, &relay).unwrap();
    assert_eq!(
        canonical_json(&relay).unwrap(),
        r#"{"account_id":"acct-demo","challenge_id":"01J4K9M3T2D0RZ1P1A9P7D6V5Q","domain":"rdv-v1/relay","nonce":"5555555555555555555555555555555555555555555555555555555555555555","pipe_id":"01J4KAR6D2V8Z1M4N7P0Q3R6ST","pipe_token_hash":"3de8b13a8d52467dc6061e84d7423b9a21070a64e12bae4e4a05fea96c369650","server_eph_x25519_pubkey":"3333333333333333333333333333333333333333333333333333333333333333","side":"b","x25519_pubkey_hex":"07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c"}"#
    );
    assert_eq!(
        relay_proof.context_hash_hex,
        "5ebf954b180a0d05d7b24c6eb9d3163250cf8aac6dbedb6464116b281c8b5386"
    );
    assert_eq!(relay_proof.ed25519_sig_hex, "378c581af2dfe6bdf2fdd14bbfc2021fa3e2b1839428223b5a3ce25324b0f6a7ec2fb29a9c25592eb1a4b1cb6efee77dac93fdb55d656d932240ec21b2be8704");
    assert_eq!(
        relay_proof.x25519_proof_hex,
        "a9d44cf21f3a8ea7ea2aad77ad3e17a271eae4ada310074e363e987553f1196a"
    );
}

#[test]
fn pipe_token_vectors_cover_accept_and_reject_paths() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let mut valid_token = None;
    let mut valid_verify = None;
    let mut valid_secret = None;

    for vector in pipe_token_vectors() {
        let relay_key = vector.relay_secret.as_bytes();
        match vector.name.as_str() {
            "valid" => {
                let claims = vector
                    .claims
                    .as_ref()
                    .expect("valid vector must include claims");
                let verify = vector
                    .verify
                    .as_ref()
                    .expect("valid vector must include verify input");
                let decoded = PipeToken::decode(&vector.token, relay_key).unwrap();
                assert_eq!(decoded.pipe_id, claims.pipe_id);
                assert_eq!(decoded.side, parse_pipe_side(&claims.side));
                assert_eq!(
                    decoded.device_x25519_pubkey.to_hex(),
                    claims.device_x25519_pubkey_hex
                );
                assert_eq!(
                    decoded.token_version,
                    claims.token_version.parse::<u64>().unwrap()
                );
                assert_eq!(decoded.exp_ms, claims.expires_at_ms.parse::<u64>().unwrap());
                assert_eq!(decoded.nonce_hex(), claims.nonce_hex);

                let verified = PipeToken::verify_for(
                    &vector.token,
                    relay_key,
                    PublicKey::from_hex(&verify.device_x25519_pubkey_hex).unwrap(),
                    parse_pipe_side(&verify.side),
                    verify.now_ms,
                )
                .unwrap();
                assert_eq!(verified, decoded);
                assert_eq!(verified.pipe_id, verify.pipe_id);

                // A relay PoP transcript hashes the token's DECODED bytes, not
                // the base64url text it arrives as. Both readings produce a
                // well-formed hex digest, so choosing the wrong one stays
                // invisible until the relay refuses every proof with a generic
                // authentication failure. Assert through the production
                // constructor so this pins what the transcript actually
                // carries, and assert the text reading does NOT match, so an
                // implementation hashing the wire form fails here rather than
                // on someone's cellular connection.
                let expected_hash = vector
                    .pipe_token_hash
                    .as_ref()
                    .expect("valid vector must pin pipe_token_hash");
                let device = DeviceKeypair::generate().unwrap();
                let challenge = ChallengeBody {
                    challenge_id: "challenge".into(),
                    nonce: "nonce".into(),
                    server_eph_x25519_pubkey: "server-eph".into(),
                    expires_at_ms: DecimalString::from(1_700_000_000_000u64),
                };
                let decoded_bytes = URL_SAFE_NO_PAD.decode(&vector.token).unwrap();
                let over_decoded = RelayPopContext::new(
                    &device,
                    "account",
                    &verify.pipe_id,
                    parse_pipe_side(&verify.side),
                    &decoded_bytes,
                    &challenge,
                );
                assert_eq!(&over_decoded.pipe_token_hash, expected_hash);
                let over_wire_text = RelayPopContext::new(
                    &device,
                    "account",
                    &verify.pipe_id,
                    parse_pipe_side(&verify.side),
                    vector.token.as_bytes(),
                    &challenge,
                );
                assert_ne!(
                    &over_wire_text.pipe_token_hash, expected_hash,
                    "hashing the base64url text must not satisfy the pinned hash"
                );

                valid_token = Some(vector.token.clone());
                valid_verify = Some(PipeTokenVerifyFixture {
                    device_x25519_pubkey_hex: verify.device_x25519_pubkey_hex.clone(),
                    side: verify.side.clone(),
                    now_ms: verify.now_ms,
                    pipe_id: verify.pipe_id.clone(),
                });
                valid_secret = Some(vector.relay_secret.clone());
            }
            "wrong-device" => {
                assert_eq!(vector.error.as_deref(), Some("wrong_device"));
                assert!(matches!(
                    PipeToken::verify_for(
                        &vector.token,
                        relay_key,
                        PublicKey::from_hex(
                            &vector.verify.as_ref().unwrap().device_x25519_pubkey_hex
                        )
                        .unwrap(),
                        parse_pipe_side(&vector.verify.as_ref().unwrap().side),
                        vector.verify.as_ref().unwrap().now_ms,
                    ),
                    Err(fed_core::rdv::PipeTokenError::WrongDevice)
                ));
            }
            "wrong-side" => {
                assert_eq!(vector.error.as_deref(), Some("wrong_side"));
                assert!(matches!(
                    PipeToken::verify_for(
                        &vector.token,
                        relay_key,
                        PublicKey::from_hex(
                            &vector.verify.as_ref().unwrap().device_x25519_pubkey_hex
                        )
                        .unwrap(),
                        parse_pipe_side(&vector.verify.as_ref().unwrap().side),
                        vector.verify.as_ref().unwrap().now_ms,
                    ),
                    Err(fed_core::rdv::PipeTokenError::WrongSide)
                ));
            }
            "expired" => {
                assert_eq!(vector.error.as_deref(), Some("expired"));
                assert!(matches!(
                    PipeToken::verify_for(
                        &vector.token,
                        relay_key,
                        PublicKey::from_hex(
                            &vector.verify.as_ref().unwrap().device_x25519_pubkey_hex
                        )
                        .unwrap(),
                        parse_pipe_side(&vector.verify.as_ref().unwrap().side),
                        vector.verify.as_ref().unwrap().now_ms,
                    ),
                    Err(fed_core::rdv::PipeTokenError::Expired)
                ));
            }
            "bad-mac" => {
                assert_eq!(vector.error.as_deref(), Some("bad_mac"));
                assert!(matches!(
                    PipeToken::decode(&vector.token, relay_key),
                    Err(fed_core::rdv::PipeTokenError::BadMac)
                ));
            }
            "truncated" => {
                assert_eq!(vector.error.as_deref(), Some("truncated"));
                assert!(matches!(
                    PipeToken::decode(&vector.token, relay_key),
                    Err(fed_core::rdv::PipeTokenError::Truncated)
                ));
            }
            "unknown-version-byte" => {
                assert_eq!(vector.error.as_deref(), Some("unknown_version"));
                assert!(matches!(
                    PipeToken::decode(&vector.token, relay_key),
                    Err(fed_core::rdv::PipeTokenError::UnknownVersion(0x02))
                ));
            }
            other => panic!("unexpected pipe-token vector name: {other}"),
        }
    }

    let token = valid_token.expect("valid vector missing");
    let verify = valid_verify.expect("valid verify missing");
    let relay_key = valid_secret.expect("valid relay secret missing");

    // Structural layout agreement across the TS issuer / Rust verifier seam.
    //
    // A raw byte-flip inside the token cannot prove which FIELD a range holds:
    // the MAC covers the whole body and is checked before any field is parsed
    // (message.rs decode), so a flip at ANY body offset returns BadMac and the
    // error carries no information about the field at that offset. The genuine
    // cross-language offset anchor is the `valid` arm above, which asserts every
    // decoded field equals the TS-authored claim (a 1-byte offset disagreement
    // would make one of those equalities fail).
    //
    // This block adds the complementary within-verifier proof: that verify_for
    // reads each field from its own range by mutating exactly one field on the
    // decoded token, re-MACing via encode (so the MAC passes and the FIELD check
    // is what fires), and asserting a field-SPECIFIC error — distinct per range.
    let decoded = PipeToken::decode(&token, relay_key.as_bytes()).unwrap();
    let expected_device = PublicKey::from_hex(&verify.device_x25519_pubkey_hex).unwrap();
    let expected_side = parse_pipe_side(&verify.side);

    // Device pubkey range (body 28..60): a different-but-validly-MAC'd device
    // verifies as WrongDevice against the expected device, and Ok against the
    // substituted one — proving verify_for reads the device from this range.
    let other_device =
        PublicKey::from_hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .unwrap();
    assert_ne!(other_device, expected_device);
    let device_swapped = PipeToken {
        device_x25519_pubkey: other_device,
        ..decoded.clone()
    }
    .encode(relay_key.as_bytes())
    .unwrap();
    assert!(matches!(
        PipeToken::verify_for(
            &device_swapped,
            relay_key.as_bytes(),
            expected_device,
            expected_side,
            verify.now_ms,
        ),
        Err(fed_core::rdv::PipeTokenError::WrongDevice)
    ));
    assert!(PipeToken::verify_for(
        &device_swapped,
        relay_key.as_bytes(),
        other_device,
        expected_side,
        verify.now_ms,
    )
    .is_ok());

    // Side range (body 27): flipping the side to its opposite yields the
    // distinct WrongSide error — a different range, a different signature.
    let other_side = match expected_side {
        fed_core::rdv::PipeSide::A => fed_core::rdv::PipeSide::B,
        fed_core::rdv::PipeSide::B => fed_core::rdv::PipeSide::A,
    };
    let side_swapped = PipeToken {
        side: other_side,
        ..decoded.clone()
    }
    .encode(relay_key.as_bytes())
    .unwrap();
    assert!(matches!(
        PipeToken::verify_for(
            &side_swapped,
            relay_key.as_bytes(),
            expected_device,
            expected_side,
            verify.now_ms,
        ),
        Err(fed_core::rdv::PipeTokenError::WrongSide)
    ));

    // Nonce range (body 76..92): verify_for does not validate the nonce, so its
    // range is proven by a decode round-trip — the mutated nonce reads back
    // exactly at 76..92 while the ADJACENT fields (device at 28..60, exp_ms at
    // 68..76) are untouched, proving the range is isolated and not overlapping.
    let nonce_swapped_bytes = [0xABu8; 16];
    assert_ne!(nonce_swapped_bytes, decoded.nonce);
    let nonce_swapped = PipeToken {
        nonce: nonce_swapped_bytes,
        ..decoded.clone()
    }
    .encode(relay_key.as_bytes())
    .unwrap();
    let redecoded = PipeToken::decode(&nonce_swapped, relay_key.as_bytes()).unwrap();
    assert_eq!(redecoded.nonce, nonce_swapped_bytes);
    assert_eq!(redecoded.device_x25519_pubkey, decoded.device_x25519_pubkey);
    assert_eq!(redecoded.exp_ms, decoded.exp_ms);
}

#[test]
fn candidate_hygiene_table_and_dial_order_follow_the_spec() {
    let subnet = PrivateSubnet::new("192.168.1.0".parse().unwrap(), 24).unwrap();
    let lan_ok = lan_candidate("192.168.1.77:7841");
    let lan_wrong_subnet = lan_candidate("192.168.2.77:7841");
    let lan_public = lan_candidate("203.0.113.77:7841");
    let public_ok = public_candidate("8.8.8.8:7841");
    let public_metadata = public_candidate("100.100.100.200:80");
    let public_link_local = public_candidate("169.254.169.254:80");
    let relay = relay_candidate();

    assert!(matches!(
        classify_candidate(&lan_ok, true, std::slice::from_ref(&subnet)),
        CandidateDisposition::Accepted(_)
    ));
    assert!(matches!(
        classify_candidate(&lan_ok, false, std::slice::from_ref(&subnet)),
        CandidateDisposition::Rejected(CandidateRejectReason::UnverifiedPeerLanBlocked)
    ));
    assert!(matches!(
        classify_candidate(&lan_wrong_subnet, true, std::slice::from_ref(&subnet)),
        CandidateDisposition::Rejected(CandidateRejectReason::NotOwnPrivateSubnet)
    ));
    assert!(matches!(
        classify_candidate(&lan_public, true, std::slice::from_ref(&subnet)),
        CandidateDisposition::Rejected(CandidateRejectReason::NotPrivateLan)
    ));
    // Tailscale gives an interface single addresses, so no network of this
    // device contains another device's address.
    let tailnet = PrivateSubnet::new("fd7a:115c:a1e0::5".parse().unwrap(), 128).unwrap();
    for addr in ["100.101.102.103:7841", "[fd7a:115c:a1e0::20]:7841"] {
        let candidate = lan_candidate(addr);
        assert!(matches!(
            classify_candidate(&candidate, true, &[subnet.clone(), tailnet.clone()]),
            CandidateDisposition::Accepted(_)
        ));
        assert!(matches!(
            classify_candidate(&candidate, false, std::slice::from_ref(&tailnet)),
            CandidateDisposition::Rejected(CandidateRejectReason::UnverifiedPeerLanBlocked)
        ));
        // A phone company's NAT uses the same IPv4 range as Tailscale.
        let carrier = PrivateSubnet::new("100.70.1.2".parse().unwrap(), 10).unwrap();
        assert!(matches!(
            classify_candidate(&candidate, true, &[subnet.clone(), carrier]),
            CandidateDisposition::Rejected(CandidateRejectReason::NotOwnPrivateSubnet)
        ));
    }
    assert!(matches!(
        classify_candidate(&public_ok, true, std::slice::from_ref(&subnet)),
        CandidateDisposition::Accepted(_)
    ));
    assert!(matches!(
        classify_candidate(&public_metadata, true, std::slice::from_ref(&subnet)),
        CandidateDisposition::Rejected(CandidateRejectReason::NotGlobalUnicast)
    ));
    assert!(matches!(
        classify_candidate(&public_link_local, true, std::slice::from_ref(&subnet)),
        CandidateDisposition::Rejected(CandidateRejectReason::NotGlobalUnicast)
    ));
    assert!(matches!(
        classify_candidate(&relay, false, &[]),
        CandidateDisposition::Accepted(_)
    ));

    let verified_plan = DialPlan::new(
        &[
            relay.clone(),
            public_ok.clone(),
            lan_ok.clone(),
            lan_wrong_subnet.clone(),
        ],
        true,
        std::slice::from_ref(&subnet),
        2_000,
    );
    assert_eq!(
        verified_plan
            .attempts()
            .iter()
            .map(|attempt| attempt.kind)
            .collect::<Vec<_>>(),
        vec![
            CandidateKind::Lan,
            CandidateKind::Public,
            CandidateKind::Relay
        ]
    );
    assert_eq!(verified_plan.attempts()[0].budget_ms, 2_000);

    let unverified_plan = DialPlan::new(
        &[lan_ok, public_ok, relay],
        false,
        std::slice::from_ref(&subnet),
        2_000,
    );
    assert_eq!(
        unverified_plan
            .attempts()
            .iter()
            .map(|attempt| attempt.kind)
            .collect::<Vec<_>>(),
        vec![CandidateKind::Public, CandidateKind::Relay]
    );
}

#[test]
fn initiator_rule_and_session_arbitration_use_attempt_then_pubkey() {
    let low = PublicKey::try_from_bytes([0x01; 32]).unwrap();
    let high = PublicKey::try_from_bytes([0x02; 32]).unwrap();
    assert!(lower_pubkey_initiates(low, high));
    assert!(!lower_pubkey_initiates(high, low));

    let first = SessionCandidate {
        connection_attempt_id_hex: Some("ff".repeat(16)),
        initiator_pubkey: high,
    };
    let second = SessionCandidate {
        connection_attempt_id_hex: Some("00".repeat(16)),
        initiator_pubkey: low,
    };
    assert_eq!(
        choose_session_winner(&first, &second).unwrap(),
        SessionWinner::Second
    );

    let first = SessionCandidate {
        connection_attempt_id_hex: Some("00".repeat(16)),
        initiator_pubkey: high,
    };
    let second = SessionCandidate {
        connection_attempt_id_hex: Some("01".repeat(16)),
        initiator_pubkey: low,
    };
    assert_eq!(
        choose_session_winner(&first, &second).unwrap(),
        SessionWinner::First
    );

    let first = SessionCandidate {
        connection_attempt_id_hex: None,
        initiator_pubkey: low,
    };
    let second = SessionCandidate {
        connection_attempt_id_hex: Some("00".repeat(16)),
        initiator_pubkey: high,
    };
    assert_eq!(
        choose_session_winner(&first, &second).unwrap(),
        SessionWinner::First
    );
}

fn parse_signed_payload_wire(payload: Value) -> Result<ServerMessage, fed_core::rdv::MessageError> {
    let wire = json!({
        "type": "signed",
        "key_id": "test-key",
        "payload": payload,
        "sig_hex": "00"
    });
    let message = parse_server_message(canonical_json(&wire).unwrap().as_bytes())?;
    if let ServerMessage::Signed(envelope) = &message {
        fed_core::rdv::parse_signed_payload_value(envelope.payload.clone())?;
    }
    Ok(message)
}

#[test]
fn supersession_wire_fields_are_decimal_strings_and_capability_gated() {
    let row = json!({
        "x25519_pubkey_hex": "11".repeat(32),
        "ed25519_pubkey_hex": "22".repeat(32),
        "name": "device",
        "platform": "test",
        "candidates": [],
        "last_seen_ms": "1",
        "online": true,
        "reenrolled_after_tombstone": true,
        "enrollment_id": "enrollment-new",
        "supersession_generation": "18446744073709551615"
    });
    let parsed = parse_signed_payload_wire(json!({
        "type": "registry_snapshot",
        "server_seq": "7",
        "devices": [row.clone()]
    }))
    .unwrap();
    let ServerMessage::Signed(envelope) = parsed else {
        panic!("expected signed registry snapshot");
    };
    let payload: SignedPayload = serde_json::from_value(envelope.payload).unwrap();
    let SignedPayload::RegistrySnapshot(snapshot) = payload else {
        panic!("expected registry snapshot");
    };
    assert_eq!(snapshot.devices[0].enrollment_id, "enrollment-new");
    assert_eq!(
        snapshot.devices[0]
            .supersession_generation
            .as_ref()
            .unwrap()
            .parse_u64()
            .unwrap(),
        u64::MAX
    );

    let old_row = registry_row();
    let old_json = serde_json::to_value(old_row).unwrap();
    let parsed_old = parse_signed_payload_wire(json!({
        "type": "registry_snapshot",
        "server_seq": "8",
        "devices": [old_json]
    }))
    .unwrap();
    let ServerMessage::Signed(envelope) = parsed_old else {
        panic!("expected signed legacy snapshot");
    };
    let SignedPayload::RegistrySnapshot(snapshot) =
        serde_json::from_value(envelope.payload).unwrap()
    else {
        panic!("expected legacy registry snapshot");
    };
    assert!(snapshot.devices[0].enrollment_id.is_empty());
    assert!(snapshot.devices[0].supersession_generation.is_none());

    let tombstone = parse_signed_payload_wire(json!({
        "type": "tombstone",
        "server_seq": "9",
        "x25519_pubkey_hex": "33".repeat(32),
        "enrollment_id": "enrollment-new",
        "generation": "4",
        "supersession_generation": "5",
        "issued_at_ms": "10"
    }))
    .unwrap();
    let ServerMessage::Signed(envelope) = tombstone else {
        panic!("expected signed tombstone");
    };
    let SignedPayload::Tombstone(tombstone) = serde_json::from_value(envelope.payload).unwrap()
    else {
        panic!("expected tombstone");
    };
    assert_eq!(tombstone.generation.as_str(), "4");
    assert_eq!(
        tombstone.supersession_generation.unwrap().as_str(),
        "5",
        "revoke and supersession counters must remain distinct"
    );

    for invalid in ["not-decimal", "18446744073709551616"] {
        assert!(
            parse_signed_payload_wire(json!({
                "type": "tombstone",
                "server_seq": "9",
                "x25519_pubkey_hex": "33".repeat(32),
                "enrollment_id": "enrollment-new",
                "generation": "4",
                "supersession_generation": invalid,
                "issued_at_ms": "10"
            }))
            .is_err(),
            "supersession generation {invalid:?} must fail closed"
        );
    }
    assert!(parse_signed_payload_wire(json!({
        "type": "tombstone",
        "server_seq": "9",
        "x25519_pubkey_hex": "33".repeat(32),
        "enrollment_id": "enrollment-new",
        "generation": "4",
        "supersession_generation": "5",
        "issued_at_ms": "10",
        "unexpected": true
    }))
    .is_err());
}

#[test]
fn local_tombstone_record_preserves_the_peer_static() {
    let tombstone = Tombstone {
        server_seq: DecimalString::from(99),
        x25519_pubkey_hex: "ab".repeat(32),
        enrollment_id: "01J4KA2J1S7H8M9P0Q1R2T3V4W".into(),
        generation: DecimalString::from(17),
        supersession_generation: None,
        issued_at_ms: DecimalString::from(1_783_419_580_900),
    };
    let local = LocalTombstoneRecord::from(&tombstone);
    assert_eq!(local.x25519_pubkey_hex, tombstone.x25519_pubkey_hex);
}

#[test]
fn shared_candidate_cap_vector_matches_fed_core_limits() {
    let caps = candidate_cap_vector();
    assert_eq!(MAX_LAN_CANDIDATES, caps.lan_candidates);
    assert_eq!(MAX_PUBLIC_CANDIDATES, caps.public_candidates);
    assert_eq!(MAX_RELAY_CANDIDATES, caps.relay_candidates);
}

#[test]
fn device_record_fixture_vectors_are_all_consumed_with_field_specific_errors() {
    // Read the pin from the VENDORED key rather than re-deriving it from the
    // seed. Re-deriving reproduces whatever this side believes the key is, so
    // the vectors would still verify if the two implementations had drifted
    // apart -- which is the check the vendored file exists to provide, and
    // which nothing was performing while both sides rebuilt the key locally.
    let pin = vendored_fed_cloud_pin();
    let vectors = device_record_vectors();
    assert_eq!(
        vectors.len(),
        8,
        "the complete r1-a4 fixture set must be present"
    );

    for vector in vectors {
        let now_ms: u64 = vector.now_ms.parse().unwrap();
        match vector.expected.as_str() {
            "ok" => {
                let record =
                    verify_device_record(&vector.envelope, &pin, now_ms).unwrap_or_else(|error| {
                        panic!("{} unexpectedly failed: {error:?}", vector.vector_id)
                    });
                if let Some(expected_account) = vector.expected_account_ulid.as_deref() {
                    assert_eq!(
                        record.account_ulid, expected_account,
                        "{}",
                        vector.vector_id
                    );
                }
                if let Some(ttl_ms) = vector.ttl_ms {
                    assert_eq!(
                        ttl_ms.parse::<u64>().unwrap(),
                        A4_TTL_MS,
                        "{}",
                        vector.vector_id
                    );
                    assert_eq!(
                        record.exp_ms - record.iat_ms,
                        A4_TTL_MS,
                        "{}",
                        vector.vector_id
                    );
                }
            }
            "expired" => assert!(
                matches!(
                    verify_device_record(&vector.envelope, &pin, now_ms),
                    Err(fed_core::rdv::DeviceRecordError::Expired { .. })
                ),
                "{} must fail the temporal expiration check",
                vector.vector_id
            ),
            "wrong_account" => assert!(
                matches!(
                    verify_device_record_for_account(
                        &vector.envelope,
                        &pin,
                        vector.expected_account_ulid.as_deref().unwrap(),
                        now_ms,
                    ),
                    Err(fed_core::rdv::DeviceRecordError::WrongAccount { .. })
                ),
                "{} must fail account identity binding",
                vector.vector_id
            ),
            "stale" => {
                let record = verify_device_record(&vector.envelope, &pin, now_ms).unwrap();
                assert_eq!(
                    check_device_epoch(
                        &record,
                        Some(vector.recorded_epoch.as_deref().unwrap().parse().unwrap()),
                        vector.recorded_device_x25519.as_deref(),
                    ),
                    Ok(DeviceEpochCheck::Stale),
                    "{} must refuse an older epoch",
                    vector.vector_id
                );
            }
            "conflict" => {
                let record = verify_device_record(&vector.envelope, &pin, now_ms).unwrap();
                assert_eq!(
                    check_device_epoch(
                        &record,
                        Some(vector.recorded_epoch.as_deref().unwrap().parse().unwrap()),
                        vector.recorded_device_x25519.as_deref(),
                    ),
                    Ok(DeviceEpochCheck::ConflictSameEpoch),
                    "{} must fail closed on equal-epoch payload conflict",
                    vector.vector_id
                );
            }
            "bad_signature" => assert!(
                matches!(
                    verify_device_record(&vector.envelope, &pin, now_ms),
                    Err(fed_core::rdv::DeviceRecordError::BadSignature)
                ),
                "{} must fail signature verification before temporal checks",
                vector.vector_id
            ),
            other => panic!("{} has unknown expected result {other}", vector.vector_id),
        }
    }
}

/// The compact-JWS shape is structural, and refusing a malformed one is the
/// only thing standing between a revocation message and a parser that reads
/// claims out of an unsigned or mis-segmented artifact.
///
/// Found by EFFECT-DELETION mutation, which is what constant-function mutation
/// cannot reach: the parser as a whole is well covered, but deleting only THIS
/// refusal -- keeping its condition, removing the `return Err` -- left all 23
/// tests green while a four-segment JWS, an empty protected header, and an
/// EMPTY SIGNATURE all parsed to a complete `Revoked` claim. Verified by hand
/// rather than trusting the mutation script, since a mutation reported as
/// surviving can equally mean the edit was a no-op.
///
/// The empty-signature case is the one that matters. Fed does not verify this
/// signature -- the worker does, before fan-out -- so this parser's structural
/// refusal is what keeps a segment count from silently standing in for a
/// signature's presence.
#[test]
fn epoch_push_refuses_a_malformed_compact_jws_shape() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "typ": "epoch_push",
            "org": "acme",
            "account": "acct",
            "new_epoch": 7,
            "reason": "revoked",
        })
        .to_string(),
    );
    let header = URL_SAFE_NO_PAD.encode("header");
    let signature = URL_SAFE_NO_PAD.encode("sig");

    for (case, jws) in [
        (
            "four segments",
            format!("{header}.{payload}.{signature}.extra"),
        ),
        ("empty protected header", format!(".{payload}.{signature}")),
        ("empty payload", format!("{header}..{signature}")),
        ("empty signature", format!("{header}.{payload}.")),
        ("two segments", format!("{header}.{payload}")),
    ] {
        let error = parse_epoch_push_jws(&jws)
            .expect_err(&format!("{case} must be refused as a malformed JWS"));
        assert!(
            error.to_string().contains("compact JWS"),
            "{case} must be refused for its SHAPE, not incidentally by a later \
             decode step: got {error}"
        );
    }

    // The positive control. Without it every assertion above is satisfied by a
    // parser that refuses everything, and this test would pass against a change
    // that broke epoch push entirely.
    let claims = parse_epoch_push_jws(&format!("{header}.{payload}.{signature}"))
        .expect("a well-formed three-segment JWS must still parse");
    assert_eq!(claims.new_epoch, 7);
}

/// rdv-wire §6.4.1 requires a non-empty `org`/`account`, and the bytes on the
/// wire are the canon: a padded claim is invalid rather than repairable, the
/// same rule that makes non-NFC strings a refusal instead of a normalization.
///
/// This pins a CROSS-IMPLEMENTATION agreement, which is why it is worth a test
/// rather than reading as obvious. The worker's verifier validates `org.trim()`
/// and then forwards the JWS VERBATIM for this parser to re-read, so its
/// emptiness check constrains a trimmed COPY that never travels. Without this
/// refusal the two ends accept different sets: the worker admits `"  acme  "`
/// on the strength of `"acme"`, and this parser stores the padded original,
/// which then fails an org comparison much later and far from the cause.
#[test]
fn epoch_push_org_and_account_reject_padding_rather_than_trimming_it() {
    for (field, org, account) in [
        ("org", "  acme  ", "acct-1"),
        ("org", "acme\t", "acct-1"),
        ("account", "acme", " acct-1"),
        ("account", "acme", "acct-1\n"),
    ] {
        let jws = epoch_push_jws(&json!({
            "typ": "epoch_push",
            "org": org,
            "account": account,
            "new_epoch": 8,
            "reason": "revoked",
        }));
        let error = parse_epoch_push_jws(&jws)
            .expect_err("a padded claim must be refused, not silently trimmed");
        assert!(
            format!("{error}").contains(field),
            "the refusal must name the offending field, got: {error}"
        );
    }

    // The unpadded form still parses, so the check refuses PADDING rather than
    // refusing the field.
    let jws = epoch_push_jws(&json!({
        "typ": "epoch_push",
        "org": "acme",
        "account": "acct-1",
        "new_epoch": 8,
        "reason": "revoked",
    }));
    let claims = parse_epoch_push_jws(&jws).expect("an unpadded claim must still parse");
    assert_eq!(claims.org, "acme");
    assert_eq!(claims.account, "acct-1");
}

#[test]
fn epoch_push_parser_preserves_claims_and_refuses_unknown_reason() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "typ": "epoch_push",
            "org": "org-1",
            "account": "acct-1",
            "new_epoch": "7",
            "reason": "revoked",
            "future_claim": "ignored",
        }))
        .unwrap(),
    );
    let claims = parse_epoch_push_jws(&format!("e30.{payload}.sig")).unwrap();
    assert_eq!(claims.org, "org-1");
    assert_eq!(claims.account, "acct-1");
    assert_eq!(claims.new_epoch, 7);

    let unknown = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "typ": "epoch_push",
            "org": "org-1",
            "account": "acct-1",
            "new_epoch": "8",
            "reason": "future_reason",
        }))
        .unwrap(),
    );
    assert!(parse_epoch_push_jws(&format!("e30.{unknown}.sig")).is_err());
}

#[test]
fn epoch_push_claim_vectors_pin_number_and_string_shapes() {
    // The published v1.0 set stays byte-for-byte unchanged; v1.1 repeats it and
    // adds the decimal-string bound. Both must hold against the same parser.
    for (file, count) in [
        ("epoch-push-claims.jsonl", 15),
        ("epoch-push-claims-v1.1.jsonl", 18),
    ] {
        let vectors = epoch_push_vectors_from(file);
        assert_eq!(
            vectors.len(),
            count,
            "the complete {file} fixture set must be present; a truncated file must fail loudly"
        );
        check_epoch_push_vectors(vectors);
    }
}

fn check_epoch_push_vectors(vectors: Vec<EpochPushVector>) {
    for vector in vectors {
        let jws = epoch_push_jws(&vector.jws_payload);
        match vector.expected.as_str() {
            "ok" => {
                let claims = parse_epoch_push_jws(&jws).unwrap_or_else(|error| {
                    panic!(
                        "{} ({}) unexpectedly rejected: {error}",
                        vector.vector_id, vector.case
                    )
                });
                let expected_epoch = vector
                    .expected_new_epoch
                    .as_deref()
                    .unwrap_or_else(|| {
                        panic!(
                            "{} ok vector must carry expected_new_epoch",
                            vector.vector_id
                        )
                    })
                    .parse::<u64>()
                    .unwrap();
                assert_eq!(
                    claims.new_epoch, expected_epoch,
                    "{} ({}) new_epoch drifted",
                    vector.vector_id, vector.case
                );
            }
            "reject" => {
                assert!(
                    parse_epoch_push_jws(&jws).is_err(),
                    "{} ({}) must be rejected",
                    vector.vector_id,
                    vector.case
                );
            }
            other => panic!("{} has unknown expected result {other}", vector.vector_id),
        }
    }
}

#[test]
fn epoch_push_number_and_string_forms_produce_identical_claims() {
    // MUTATION CHECK: reverting deserialize_epoch_push_new_epoch to the old
    // String-only DecimalString field makes the numeric JWS below fail to parse,
    // turning this test red. That regression is exactly what this test pins.
    let from_number = parse_epoch_push_jws(&epoch_push_jws(&json!({
        "typ": "epoch_push",
        "org": "org-1",
        "account": "acct-1",
        "new_epoch": 7,
        "reason": "revoked",
    })))
    .unwrap();
    let from_string = parse_epoch_push_jws(&epoch_push_jws(&json!({
        "typ": "epoch_push",
        "org": "org-1",
        "account": "acct-1",
        "new_epoch": "7",
        "reason": "revoked",
    })))
    .unwrap();
    assert_eq!(from_number, from_string);
    assert_eq!(from_number.new_epoch, 7);
}

/// Every fed-wire header a peer must parse, asserted byte-exact against vectors
/// generated from the production builders.
///
/// This exists because a third-party client read the terminal kind under `kind`
/// where the wire writes `k`. Both spellings parse, both are plausible, and the
/// wrong one fails silently: the reader misses every terminal, takes its
/// fallback, and no mutation ever settles. Nothing in the repo would have caught
/// it — every vector was rdv-wire (the cloud plane), and the peer protocol an
/// external implementation actually has to speak had none at all.
#[test]
fn fed_wire_header_vectors_pin_every_field_name() {
    use fed_core::frame::{CallFrameKind, CallSurface, EffectRef, EffectStatusKind};
    use fed_core::session::{
        bye_header, call_cancel_header, call_frame_header, call_header, catalog_header,
        effect_status_header, effect_status_result_header, keepalive_header,
        RECIPIENT_TOMBSTONED_BYE, SENDER_MEMBERSHIP_FENCED_BYE,
    };

    #[derive(serde::Deserialize)]
    struct HeaderVector {
        name: String,
        #[allow(dead_code)]
        note: String,
        header: serde_json::Value,
    }

    let raw = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/fed-wire/headers.jsonl"),
    )
    .expect("fed-wire header vectors must be present");
    let vectors: Vec<HeaderVector> = raw
        .lines()
        .filter(|line| !line.trim_start().starts_with("//") && !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("vector must parse"))
        .collect();
    assert_eq!(
        vectors.len(),
        18,
        "vector count is pinned so a truncated file fails loudly"
    );

    let inc = "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42";
    let watermark = EffectRef {
        incarnation: inc.to_string(),
        seq: 3,
    };
    let built: std::collections::HashMap<&str, Vec<u8>> = [
        ("keepalive_bare", keepalive_header(None)),
        ("keepalive_watermark", keepalive_header(Some(&watermark))),
        ("catalog", catalog_header(7)),
        (
            "bye_recipient_tombstoned",
            bye_header(RECIPIENT_TOMBSTONED_BYE, ""),
        ),
        (
            "bye_sender_membership_fenced",
            bye_header(SENDER_MEMBERSHIP_FENCED_BYE, ""),
        ),
        (
            "call_tool_mutating",
            call_header(
                inc,
                42,
                "aft",
                Some(&CallSurface::Tool),
                Some(true),
                Some(&watermark),
                300_000,
            ),
        ),
        (
            "call_management_pure",
            call_header(
                inc,
                43,
                "alfonso-core",
                Some(&CallSurface::Management),
                Some(false),
                None,
                30_000,
            ),
        ),
        (
            "call_frame_response",
            call_frame_header(inc, 42, "response", false, true, false),
        ),
        (
            "call_frame_binary_reply",
            call_frame_header(inc, 45, "response", true, true, false),
        ),
        (
            "call_frame_error",
            call_frame_header(inc, 43, "error", false, true, false),
        ),
        (
            "call_frame_omitted",
            call_frame_header(inc, 44, "response", false, true, true),
        ),
        ("call_cancel", call_cancel_header(inc, 42)),
        ("effect_status", effect_status_header(inc, 42)),
        (
            "esr_recorded",
            effect_status_result_header(
                inc,
                42,
                "ep-1",
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                false,
                true,
            ),
        ),
        (
            "esr_recorded_omitted",
            effect_status_result_header(
                inc,
                43,
                "ep-1",
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Error),
                true,
                true,
            ),
        ),
        (
            "esr_not_found_incomplete",
            effect_status_result_header(
                inc,
                44,
                "ep-1",
                EffectStatusKind::NotFound,
                None,
                false,
                false,
            ),
        ),
        (
            "esr_expired",
            effect_status_result_header(
                inc,
                45,
                "ep-1",
                EffectStatusKind::Expired,
                None,
                false,
                true,
            ),
        ),
        (
            "esr_busy",
            effect_status_result_header(inc, 46, "ep-1", EffectStatusKind::Busy, None, false, true),
        ),
    ]
    .into_iter()
    .collect();

    let mut terminal_kind_vectors = 0;
    for vector in &vectors {
        let bytes = built
            .get(vector.name.as_str())
            .unwrap_or_else(|| panic!("vector '{}' has no production builder", vector.name));
        let produced: serde_json::Value =
            serde_json::from_slice(bytes).expect("built header must be JSON");
        assert_eq!(
            produced, vector.header,
            "header '{}' drifted from its vector",
            vector.name
        );

        // The whole reason this file exists: the terminal kind lives under `k`,
        // and an implementation reading `kind` sees a well-formed header with
        // its field missing rather than an error.
        if let Some(object) = vector.header.as_object() {
            if object.contains_key("k") {
                terminal_kind_vectors += 1;
                assert!(
                    !object.contains_key("kind"),
                    "header '{}' must not carry a 'kind' key",
                    vector.name
                );
            }
        }
    }
    assert_eq!(
        terminal_kind_vectors, 6,
        "the k-bearing headers are pinned: 4 call_frame + 2 recorded effect_status_result"
    );
    // Scan the vector lines only. The file's own header comment names the wrong
    // key in order to warn about it, so scanning the raw text would match that
    // warning rather than a header.
    for line in raw
        .lines()
        .filter(|line| !line.trim_start().starts_with("//") && !line.trim().is_empty())
    {
        assert!(
            !line.contains("\"kind\""),
            "no fed-wire header carries a 'kind' key; the terminal kind is always 'k'"
        );
    }
}

/// The composition gate, Rust half: the SAME producer-minted JWS the worker
/// verifier consumes, driven through the real parser.
///
/// Every other epoch-push test in this file builds its own payload, which
/// proves the parser agrees with my belief about the producer -- and that
/// belief was wrong in the direction that mattered: the producer emits
/// new_epoch as a JSON number while fed's worker accepted only a decimal
/// string, so real revocations died at the edge before this parser ran.
/// Certifying both ends against one set of bytes is what makes the agreement
/// real rather than reciprocal description.
#[test]
fn producer_signed_epoch_push_parses_with_a_numeric_new_epoch() {
    let raw = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/rdv-wire/epoch-push-producer-signed.json"),
    )
    .expect("producer-signed epoch push fixture is vendored");
    let fixture: serde_json::Value = serde_json::from_str(&raw).expect("fixture is valid JSON");

    let jws = fixture["jws"].as_str().expect("fixture carries a jws");
    let expected = &fixture["expected"];

    // The fixture's own claim about the producer, asserted rather than trusted:
    // if the raw bytes ever stop carrying a JSON number, the contract changed.
    let payload: serde_json::Value = serde_json::from_str(
        fixture["raw_payload_json"]
            .as_str()
            .expect("fixture carries the raw payload"),
    )
    .expect("raw payload is valid JSON");
    assert!(
        payload["new_epoch"].is_number(),
        "the producer is expected to emit new_epoch as a JSON number"
    );

    let claims = parse_epoch_push_jws(jws).expect("a producer-minted push must parse");

    // The quantity under test is pinned HERE, in the test source, not read from
    // the artifact. The minter derives the fixture's `expected` block from the
    // same event it signs, so a regenerated fixture is self-consistent by
    // construction: asserting against its own claim would pass for any value
    // and the test would certify nothing but internal agreement.
    assert_eq!(claims.new_epoch, 8, "the pinned producer epoch");
    assert_eq!(claims.org, "01ARZ3NDEKTSV4RRFFQ69G5FAV");
    assert_eq!(claims.account, "01ARZ3NDEKTSV4RRFFQ69G5FAW");

    // The artifact's own claim must then agree with the pin, so a regenerated
    // fixture that changed the value fails here rather than silently retargeting
    // the test.
    assert_eq!(
        expected["new_epoch_u64"].as_u64().unwrap(),
        8,
        "regenerating the fixture must not retarget the assertion"
    );
    assert_eq!(
        format!("{:?}", claims.reason).to_lowercase(),
        expected["reason"].as_str().unwrap()
    );
}

/// The A2 claim path refuses an over-limit exposure set WHOLE.
///
/// THIS WAS A REAL HOLE, not a hypothetical. `parse_a2_member_exposure_claims`
/// parses and never digests, and the cardinality bound originally lived ONLY in
/// `digest_exposure_set` -- so a signed 257-entry claim was accepted whole with
/// every entry applied. Verified by probe before the bound moved into the
/// parser, then re-verified refused afterwards.
///
/// It was unreachable at the time because the A2 delivery path has no
/// production caller, which is exactly why it was worth closing then: the fix
/// costs nothing while nothing can reach it, and wiring the carrier later would
/// have opened it silently.
///
/// The assertion is on refusal WHOLE. A truncating parser also stops short of
/// applying 257 entries, so "did not apply everything" cannot separate the two
/// -- and truncation is the worse outcome, because the caller holds a silently
/// narrowed authority set it believes is complete.
#[test]
fn the_a2_claim_path_refuses_an_over_limit_exposure_set_whole() {
    let entry = |i: usize| serde_json::json!({ "module": "fixture-module", "tool": format!("tool_{i:03}") });

    // POSITIVE CONTROL FIRST: the boundary set is accepted with every entry
    // intact. Without this the refusal below is satisfied by a parser that
    // refuses every claim, which is a total inability to accept org exposure
    // rather than a working bound.
    let at_bound: Vec<_> = (0..256).map(entry).collect();
    let accepted = fed_core::profile::parse_a2_member_exposure_claims(
        &serde_json::json!({ "federation_exposure": at_bound }),
        true,
    )
    .expect("the 256-entry boundary must be accepted");
    assert_eq!(
        accepted.federation_exposure.as_ref().map(Vec::len),
        Some(256),
        "every boundary entry must survive, not a truncated prefix"
    );

    // One past the bound, delivered through the A2 entry point specifically.
    let over_bound: Vec<_> = (0..257).map(entry).collect();
    let error = fed_core::profile::parse_a2_member_exposure_claims(
        &serde_json::json!({ "federation_exposure": over_bound }),
        true,
    )
    .expect_err("257 entries must be refused on the A2 path, not only in the digest");
    assert!(
        matches!(
            error,
            fed_core::profile::FederationExposureError::TooManyEntries { actual: 257 }
        ),
        "must refuse on cardinality and name the observed count: {error:?}"
    );
}

const EFFECTS_V2_INC: &str = "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42";
const EFFECTS_V2_QUERY_ID: u64 = 42;

fn effects_v2_entries() -> Vec<(fed_core::frame::EffectStatusListItem, Vec<u8>)> {
    use fed_core::frame::{CallFrameKind, EffectRef, EffectStatusKind, EffectStatusListItem};
    let item = |seq, status, ledger_complete, k| EffectStatusListItem {
        effect: EffectRef {
            incarnation: EFFECTS_V2_INC.into(),
            seq,
        },
        status,
        ledger_complete,
        running: false,
        k,
        body_omitted: false,
        body_deferred: false,
        body_len: 0,
    };
    let mut deferred = item(
        43,
        EffectStatusKind::Recorded,
        true,
        Some(CallFrameKind::Error),
    );
    deferred.body_deferred = true;
    let mut omitted = item(
        44,
        EffectStatusKind::Recorded,
        true,
        Some(CallFrameKind::Response),
    );
    omitted.body_omitted = true;
    vec![
        (
            item(
                42,
                EffectStatusKind::Recorded,
                true,
                Some(CallFrameKind::Response),
            ),
            b"one".to_vec(),
        ),
        (deferred, vec![]),
        (omitted, vec![]),
        (item(45, EffectStatusKind::Confirmed, true, None), vec![]),
        (item(46, EffectStatusKind::NotFound, false, None), vec![]),
        (item(47, EffectStatusKind::Expired, true, None), vec![]),
        (
            item(
                48,
                EffectStatusKind::Recorded,
                true,
                Some(CallFrameKind::Error),
            ),
            b"two".to_vec(),
        ),
    ]
}

fn effects_v2_vectors() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    use fed_core::frame::{ConfirmedRange, EffectStatusKind};
    use fed_core::session::{
        call_header_with_confirmations, effect_status_list_header, effect_status_list_result_frame,
        effect_status_result_header, keepalive_header_with_confirmations,
    };
    let entries = effects_v2_entries();
    let effects: Vec<_> = entries
        .iter()
        .map(|(item, _)| item.effect.clone())
        .collect();
    let confirmation = [ConfirmedRange {
        incarnation: EFFECTS_V2_INC.into(),
        from: 42,
        to: 45,
    }];
    vec![
        ("list_query", "list query with numeric correlation id", effect_status_list_header(EFFECTS_V2_QUERY_ID, &effects)),
        ("list_reply", "recorded included, deferred and omitted bodies; confirmed, orphan and expired dispositions", effect_status_list_result_frame(EFFECTS_V2_QUERY_ID, "ep-1", Some(&entries), 1024).header_json),
        ("list_busy", "whole-reply busy echoes the query id without items", effect_status_list_result_frame(EFFECTS_V2_QUERY_ID, "ep-1", None, 1024).header_json),
        ("single_confirmed", "single-id confirmed disposition", effect_status_result_header(EFFECTS_V2_INC, 45, "ep-1", EffectStatusKind::Confirmed, None, false, true)),
        ("call_confirmations", "call carrying inclusive confirmed effect range", call_header_with_confirmations(EFFECTS_V2_INC, 49, "aft", None, Some(true), None, &confirmation, 30_000)),
        ("keepalive_confirmations", "keepalive carrying inclusive confirmed effect range", keepalive_header_with_confirmations(None, &confirmation)),
    ]
}

fn assert_no_kind_key(value: &Value) {
    match value {
        Value::Object(object) => {
            assert!(
                !object.contains_key("kind"),
                "wire objects must never carry a kind key: {value}"
            );
            for child in object.values() {
                assert_no_kind_key(child);
            }
        }
        Value::Array(array) => {
            for child in array {
                assert_no_kind_key(child);
            }
        }
        _ => {}
    }
}

#[test]
fn fed_wire_effects_v2_vectors_pin_item_fields_and_query_ids() {
    #[derive(Deserialize)]
    struct HeaderVector {
        name: String,
        note: String,
        header: Value,
    }
    let raw = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/fed-wire/effects-v2.jsonl"),
    )
    .expect("effects-v2 wire vectors must be present");
    let vectors: Vec<HeaderVector> = raw
        .lines()
        .filter(|line| !line.trim_start().starts_with("//") && !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("vector must parse"))
        .collect();
    assert_eq!(vectors.len(), 6, "effects-v2 vector count is pinned");
    let built = effects_v2_vectors();
    let mut seen = std::collections::HashSet::new();
    for vector in &vectors {
        assert!(
            seen.insert(vector.name.as_str()),
            "duplicate vector name: {}",
            vector.name
        );
        let (_, note, header) = built
            .iter()
            .find(|(name, _, _)| *name == vector.name)
            .unwrap_or_else(|| panic!("vector '{}' has no production builder", vector.name));
        assert_eq!(&vector.note, note, "vector '{}' note drifted", vector.name);
        let produced: Value = serde_json::from_slice(header).expect("built header must be JSON");
        assert_eq!(
            vector.header, produced,
            "header '{}' drifted from its production builder",
            vector.name
        );
        assert_eq!(
            serde_json::to_vec(&vector.header).unwrap(),
            *header,
            "header '{}' must serialize byte-identically to its builder",
            vector.name
        );
        assert_no_kind_key(&vector.header);
        let object = vector.header.as_object().expect("header must be an object");
        if matches!(
            object.get("type").and_then(Value::as_str),
            Some("effect_status_list" | "effect_status_list_result")
        ) {
            assert!(
                object.get("query_id").and_then(Value::as_u64).is_some(),
                "{} needs an unsigned numeric query_id",
                vector.name
            );
        }
        if let Some(items) = object.get("items") {
            for item in items.as_array().expect("items must be an array") {
                let item = item.as_object().expect("item must be an object");
                assert_eq!(
                    item.contains_key("k"),
                    item.get("status").and_then(Value::as_str) == Some("recorded"),
                    "{}: k is present iff recorded",
                    vector.name
                );
                assert!(
                    item.get("ledger_complete")
                        .and_then(Value::as_bool)
                        .is_some(),
                    "{}: ledger_complete must be a boolean on every item",
                    vector.name
                );
            }
        }
    }
    assert_eq!(
        seen.len(),
        built.len(),
        "every production header needs a vector"
    );
}

#[test]
fn effects_v2_packed_reply_and_bodyless_headers_are_framed_by_assembler() {
    use fed_core::frame::{encode_frame, FedHeader, FrameAssembler, FrameError};
    use fed_core::session::{effect_status_list_header, effect_status_list_result_frame};

    let entries = effects_v2_entries();
    let reply = effect_status_list_result_frame(EFFECTS_V2_QUERY_ID, "ep-1", Some(&entries), 1024);
    assert_eq!(reply.body, b"onetwo");
    let header: Value = serde_json::from_slice(&reply.header_json).unwrap();
    let included_len: u64 = header["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["body_len"].as_u64().unwrap())
        .sum();
    assert_eq!(included_len, reply.body.len() as u64);
    let frames = FrameAssembler::new(1024)
        .feed(&encode_frame(&reply.header_json, &reply.body).unwrap())
        .unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].body, b"onetwo");
    assert!(
        matches!(&frames[0].header, FedHeader::EffectStatusListResult { query_id: EFFECTS_V2_QUERY_ID, busy: false, items, .. } if items.len() == entries.len())
    );

    let busy = effect_status_list_result_frame(EFFECTS_V2_QUERY_ID, "ep-1", None, 1024);
    let query = effect_status_list_header(EFFECTS_V2_QUERY_ID, &[entries[0].0.effect.clone()]);
    for header in [&busy.header_json, &query] {
        let result = FrameAssembler::new(1024).feed(&encode_frame(header, b"x").unwrap());
        assert!(
            matches!(result, Err(FrameError::UnexpectedBody { .. })),
            "bodyless list header must not yield a list result: {result:?}"
        );
    }
}

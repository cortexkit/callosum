use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fed_client::{
    cortexkit_trust::{verify, TrustRoot, VerifiedKeyList, VerifyingKey},
    enrollment::{
        enrollment_account, EnrollmentClient, EnrollmentError, EnrollmentOutcome, EnrollmentStore,
        PairJoinResult, PairJoinState, PendingEnrollment, PushSealProvider, SigningKeyList,
        StartEnrollment, TerminalReason, UnprovenReason,
    },
    renewal::{
        CheckOutcome, HttpReply, RenewRequest, Renewal, RenewalClock, RenewalHttp, TransportFailure,
    },
    CredentialStore, StoreError,
};
use fed_core::{
    identity::{DeviceKeypair, ProviderError, PublicKey},
    rdv::{
        approval_wire::{
            fingerprint_code, ActiveEnrollment, EnrollmentStatus, EnrollmentSuccess,
            EnrollmentView, PairMachine, PossessionChallenge, PredecessorView,
        },
        AccountSigningKeyPair, AccountSigningKeyPin, Candidate, CandidateKind, CandidateProvenance,
        ChallengeBody, DecimalString, RawSignedEnvelope, RegistryRow, RegistrySnapshot,
        SignedEnvelope, SignedPayload, MAX_LAN_CANDIDATES, MAX_PUBLIC_CANDIDATES,
        MAX_REGISTRY_DEVICES, MAX_RELAY_CANDIDATES,
    },
};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const ENROLLMENT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
const CHALLENGE: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAX";
const NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const NOW: u64 = 1_800_000_000_000;
const EXPIRY: u64 = 2_000_000_000_000;

#[derive(Default)]
struct State {
    active: Option<(String, AccountSigningKeyPin)>,
    pending: Option<Vec<u8>>,
    transition: Option<Vec<u8>>,
    uncertain: BTreeMap<String, Option<String>>,
    staged_key: Option<PublicKey>,
    active_key: Option<PublicKey>,
    failed_replacement: Option<String>,
    expect_terminal_discard: bool,
    fail_one_renewal_write: bool,
    renew_writes: Vec<String>,
    events: Vec<&'static str>,
    copied_at: Option<u64>,
    copy_contacts: usize,
    pause_delete: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
}

#[derive(Default)]
struct Memory(Mutex<State>);

fn store_failure() -> StoreError {
    StoreError::Backend("scripted store failure".into())
}

impl CredentialStore for Memory {
    fn account_contact_succeeded(&self) {
        self.0.lock().unwrap().copy_contacts += 1;
    }

    fn renewal_token(&self) -> Result<String, StoreError> {
        self.0
            .lock()
            .unwrap()
            .active
            .as_ref()
            .map(|(token, _)| token.clone())
            .ok_or_else(store_failure)
    }
    fn account_pin(&self) -> Result<Option<(String, AccountSigningKeyPin)>, StoreError> {
        let mut state = self.0.lock().unwrap();
        state.events.push("read pin");
        Ok(state
            .active
            .as_ref()
            .map(|(token, pin)| (enrollment_account(token).unwrap(), pin.clone())))
    }
    fn publish_sign_in(&self, token: String, pin: AccountSigningKeyPin) -> Result<(), StoreError> {
        let mut state = self.0.lock().unwrap();
        state.events.push("publish sign-in");
        state.active = Some((token, pin));
        state.failed_replacement = None;
        Ok(())
    }
    fn renew(&self, expected: &str, replacement: String) -> Result<bool, StoreError> {
        let mut state = self.0.lock().unwrap();
        if state.active.as_ref().map(|(token, _)| token.as_str()) != Some(expected) {
            return Ok(false);
        }
        state.renew_writes.push(replacement.clone());
        if std::mem::take(&mut state.fail_one_renewal_write) {
            state.failed_replacement = Some(replacement);
            return Err(store_failure());
        }
        state.active.as_mut().unwrap().0 = replacement;
        Ok(true)
    }
    fn persist_renewal(&self) -> Result<(), StoreError> {
        let mut state = self.0.lock().unwrap();
        if let Some(replacement) = state.failed_replacement.take() {
            state.renew_writes.push(replacement.clone());
            state.active.as_mut().unwrap().0 = replacement;
        }
        Ok(())
    }
}

impl EnrollmentStore for Memory {
    fn record_same_key_replacement(
        &self,
        by: cortexkit_fed_client::device_copy::SameKeyReplacement,
    ) -> Result<(), StoreError> {
        self.0.lock().unwrap().copied_at = Some(by.at_ms);
        Ok(())
    }

    fn read_pending(&self) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.0.lock().unwrap().pending.clone())
    }
    fn write_pending(&self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0.lock().unwrap().pending = Some(bytes.to_vec());
        Ok(())
    }
    fn delete_pending(&self) -> Result<(), StoreError> {
        let mut state = self.0.lock().unwrap();
        // A successful collection deletes the record only after installing
        // its credential. A separately asserted terminal refusal discards it.
        let terminal = std::mem::take(&mut state.expect_terminal_discard);
        assert!(state.active.is_some() || terminal);
        state.pending = None;
        state.events.push("delete pending");
        Ok(())
    }
    fn read_transition(&self) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.0.lock().unwrap().transition.clone())
    }
    fn write_transition(&self, bytes: &[u8]) -> Result<(), StoreError> {
        let mut state = self.0.lock().unwrap();
        if state.staged_key.is_none() {
            let journal: Value = serde_json::from_slice(bytes).unwrap();
            assert!(journal.get("push_seal_pubkey_hex").is_none());
        }
        state.transition = Some(bytes.to_vec());
        Ok(())
    }
    fn delete_transition(&self) -> Result<(), StoreError> {
        let pause = self.0.lock().unwrap().pause_delete.take();
        if let Some((entered, resume)) = pause {
            entered.send(()).unwrap();
            resume.blocking_recv().unwrap();
        }
        let mut state = self.0.lock().unwrap();
        state.events.push("delete journal");
        state.transition = None;
        Ok(())
    }

    fn mark_enrollment_submission(&self, public_hex: &str) -> Result<(), StoreError> {
        self.0
            .lock()
            .unwrap()
            .uncertain
            .entry(public_hex.to_owned())
            .or_insert(None);
        Ok(())
    }

    fn mark_challenged_enrollment_submission(
        &self,
        public_hex: &str,
        challenge_id: &str,
    ) -> Result<bool, StoreError> {
        let mut state = self.0.lock().unwrap();
        let earlier = state
            .uncertain
            .values()
            .any(|id| id.as_deref().is_none_or(|id| id == challenge_id));
        state
            .uncertain
            .entry(public_hex.to_owned())
            .or_insert_with(|| Some(challenge_id.to_owned()));
        Ok(earlier)
    }

    fn clear_enrollment_submission(&self, public_hex: &str) -> Result<(), StoreError> {
        self.0.lock().unwrap().uncertain.remove(public_hex);
        Ok(())
    }

    fn uncertain_enrollment_keys(&self) -> Result<Vec<String>, StoreError> {
        Ok(self.0.lock().unwrap().uncertain.keys().cloned().collect())
    }
}

impl PushSealProvider for Memory {
    fn stage(&self) -> Result<PublicKey, StoreError> {
        panic!("journal recovery must not stage a new private key");
    }
    fn find_staged(&self, public_hex: &str) -> Result<Option<PublicKey>, StoreError> {
        let mut state = self.0.lock().unwrap();
        state.events.push("find staged key");
        Ok(state.staged_key.filter(|key| key.to_hex() == public_hex))
    }
    fn active(&self) -> Result<Option<PublicKey>, StoreError> {
        Ok(self.0.lock().unwrap().active_key)
    }
    fn demote_active(&self) -> Result<(), StoreError> {
        self.0.lock().unwrap().events.push("demote key");
        Ok(())
    }
    fn activate(&self, public_hex: &str) -> Result<(), StoreError> {
        let mut state = self.0.lock().unwrap();
        state.events.push("activate key");
        assert_eq!(state.staged_key.unwrap().to_hex(), public_hex);
        state.active_key = state.staged_key;
        Ok(())
    }
    fn discard_staged(&self, _: &str) -> Result<(), StoreError> {
        unreachable!()
    }
    fn prune_abandoned(&self, _: &[String]) -> Result<(), StoreError> {
        unreachable!()
    }
    fn prune(&self, new: &str, previous: Option<&str>, _: &[String]) -> Result<(), StoreError> {
        let mut state = self.0.lock().unwrap();
        state.events.push("prune to new and previous");
        assert_eq!(state.active_key.unwrap().to_hex(), new);
        assert_eq!(previous, Some("11".repeat(32).as_str()));
        assert!(
            state.transition.is_some(),
            "the journal must outlive pruning"
        );
        Ok(())
    }
}

fn token(device: &DeviceKeypair, expires_at_ms: u64, seal: &str) -> String {
    token_for(ACCOUNT, device, expires_at_ms, seal)
}

fn token_for(account: &str, device: &DeviceKeypair, expires_at_ms: u64, seal: &str) -> String {
    format!("{}.{seal}", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({
        "account_id":account, "x25519_pubkey_hex":device.public().to_hex(), "token_id":ENROLLMENT,
        "expires_at_ms":expires_at_ms.to_string(), "token_version":"1"
    })).unwrap()))
}

fn pin() -> AccountSigningKeyPin {
    AccountSigningKeyPair::from_seed("account-key", [7; 32]).pin()
}

fn client(store: Arc<Memory>, device: Arc<DeviceKeypair>, use_push: bool) -> EnrollmentClient {
    let push = use_push.then(|| store.clone() as Arc<dyn PushSealProvider>);
    EnrollmentClient::new(store.clone(), store, device.clone(), device, push)
}

async fn exchange(
    listener: &TcpListener,
    line: &str,
    bearer: &str,
    reply: impl serde::Serialize,
) -> (String, Value) {
    exchange_status(listener, line, bearer, "200 OK", reply).await
}

async fn exchange_status(
    listener: &TcpListener,
    line: &str,
    bearer: &str,
    status: &str,
    reply: impl serde::Serialize,
) -> (String, Value) {
    let reply = serde_json::to_vec(&reply).unwrap();
    let (headers, body) = exchange_bytes(listener, line, bearer, status, &reply).await;
    let body = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    (headers, body)
}

async fn exchange_bytes(
    listener: &TcpListener,
    line: &str,
    bearer: &str,
    status: &str,
    reply: &[u8],
) -> (String, Vec<u8>) {
    let (mut socket, headers, body) = read_request(listener, line, bearer).await;
    socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", reply.len()).as_bytes()).await.unwrap();
    socket.write_all(reply).await.unwrap();
    (headers, body)
}

/// Take a request. Dropping the socket without an answer loses the answer.
async fn read_request(
    listener: &TcpListener,
    line: &str,
    bearer: &str,
) -> (BufReader<TcpStream>, String, Vec<u8>) {
    let (socket, _) = listener.accept().await.unwrap();
    let mut socket = BufReader::new(socket);
    let mut request = String::new();
    socket.read_line(&mut request).await.unwrap();
    assert_eq!(request.trim_end(), line);
    let mut headers = String::new();
    let mut length = 0;
    loop {
        let mut header = String::new();
        assert_ne!(socket.read_line(&mut header).await.unwrap(), 0);
        if header == "\r\n" {
            break;
        }
        if let Some(raw) = header.strip_prefix("content-length:") {
            length = raw.trim().parse::<usize>().unwrap();
        }
        headers.push_str(&header);
    }
    assert!(
        headers.contains(&format!("authorization: Bearer {bearer}\r\n")),
        "incorrect bearer for {line}"
    );
    let mut body = vec![0; length];
    socket.read_exact(&mut body).await.unwrap();
    (socket, headers, body)
}

fn view(device: &DeviceKeypair, active: bool) -> EnrollmentView {
    let public = device.public().to_hex();
    let ed = device.require_cloud_signing_key().unwrap().public_key_hex();
    EnrollmentView {
        enrollment_id: ENROLLMENT.into(),
        account: ACCOUNT.into(),
        roster: "rendezvous".into(),
        device_id: public.clone(),
        fingerprint: fingerprint_code("rendezvous", &public, &ed, Some(&public))
            .unwrap()
            .0,
        ed25519_pubkey_hex: ed,
        x25519_pubkey_hex: Some(public),
        device_name: "Caf\u{e9} app".into(),
        platform: "example-os".into(),
        signin_method: "email".into(),
        created_at_ms: "1000".into(),
        activate_after_ms: "172801000".into(),
        state: if active { "active" } else { "pending" }.into(),
        state_version: if active { "2" } else { "1" }.into(),
        installation_acknowledged: active,
        access_ready: active,
        automatic_hold: None,
        predecessor: None,
        projection_failure: None,
        machine: None,
    }
}

fn possession_challenge(enrollment: &EnrollmentView, purpose: &str) -> PossessionChallenge {
    PossessionChallenge {
        purpose: purpose.into(), challenge_id: CHALLENGE.into(), nonce: NONCE.into(), expires_at_ms: EXPIRY.to_string(),
        account: ACCOUNT.into(), lifecycle_generation: "0".into(), enrollment_id: ENROLLMENT.into(),
        enrollment_version: enrollment.state_version.clone(), target_approval_generation: "1".into(),
        owner_generation: "1".into(), target_roster: enrollment.roster.clone(), target_device_id: enrollment.device_id.clone(),
        target_approval_fingerprint: enrollment.fingerprint.clone(), ed25519_pubkey_hex: enrollment.ed25519_pubkey_hex.clone(),
        x25519_pubkey_hex: enrollment.x25519_pubkey_hex.clone(),
        machine: enrollment.machine.clone(),
        transcript: format!("ck-device-{purpose}-v1|account.cortexkit.io|{ACCOUNT}|0|{ENROLLMENT}|{}|1|1|{}|{CHALLENGE}|{NONCE}|{EXPIRY}", enrollment.state_version, enrollment.fingerprint),
    }
}

fn active_reply(device_token: String) -> EnrollmentSuccess {
    let signer = AccountSigningKeyPair::from_seed("account-key", [7; 32]);
    let payload = json!({"type":"registry_snapshot", "devices":[]});
    EnrollmentSuccess::Active(ActiveEnrollment {
        enrollment_id: ENROLLMENT.into(),
        device_token,
        token_expires_at_ms: DecimalString::from(EXPIRY),
        account_signing_key: signer.pin(),
        registry_snapshot: RawSignedEnvelope {
            key_id: signer.key_id().into(),
            sig_hex: signer.sign_value(&payload).unwrap(),
            payload,
        },
    })
}

async fn app_rendezvous(
    listener: TcpListener,
    device: Arc<DeviceKeypair>,
    immediate: bool,
    device_token: String,
) {
    let challenge = ChallengeBody {
        challenge_id: CHALLENGE.into(),
        nonce: NONCE.into(),
        server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
        expires_at_ms: DecimalString::from(EXPIRY),
    };
    let (headers, request) = exchange(
        &listener,
        "POST /v1/device/enroll/challenge HTTP/1.1",
        "human",
        &challenge,
    )
    .await;
    assert!(headers.contains("x-dev-enroll-secret: operator\r\n"));
    assert_eq!(request["platform"], "example-os");
    assert_eq!(request["device_name"], "Caf\u{e9} app");
    assert_eq!(request["signin_context"], "current-signin-context");
    assert_eq!(request["capabilities"], json!(["fed-dial"]));
    assert!(!request["capabilities"]
        .as_array()
        .unwrap()
        .contains(&json!("fed-serve")));
    assert!(request.get("push_seal_pubkey_hex").is_none());
    let (headers, proof) = exchange(
        &listener,
        "POST /v1/device/enroll HTTP/1.1",
        "human",
        if immediate {
            active_reply(device_token.clone())
        } else {
            EnrollmentSuccess::Pending {
                enrollment: Box::new(view(&device, false)),
                enrollment_token: "staged".into(),
                retry_after_s: 60,
            }
        },
    )
    .await;
    assert!(headers.contains("x-dev-enroll-secret: operator\r\n"));
    assert_eq!(proof["challenge_id"], CHALLENGE);
    assert_eq!(proof["ed25519_sig_hex"].as_str().unwrap().len(), 128);
    assert_eq!(proof["x25519_proof_hex"].as_str().unwrap().len(), 64);
    assert!(proof.get("rotation_sig_hex").is_none());
    if immediate {
        return;
    }

    let ready = view(&device, true);
    let path = format!("/v1/device/enrollments/{ENROLLMENT}");
    exchange(
        &listener,
        &format!("GET {path} HTTP/1.1"),
        "staged",
        EnrollmentStatus {
            enrollment: ready.clone(),
            retry_after_s: 1,
        },
    )
    .await;
    let (_, request) = exchange(
        &listener,
        &format!("POST {path}/proof/challenge HTTP/1.1"),
        "staged",
        possession_challenge(&ready, "collect"),
    )
    .await;
    assert_eq!(request, json!({"purpose":"collect"}));
    let (_, proof) = exchange(
        &listener,
        &format!("POST {path}/collect HTTP/1.1"),
        "staged",
        active_reply(device_token),
    )
    .await;
    assert_eq!(proof["challenge_id"], CHALLENGE);
    assert_eq!(proof["ed25519_sig_hex"].as_str().unwrap().len(), 128);
}

fn start_params(control_url: String, account_id: &str) -> StartEnrollment {
    StartEnrollment {
        control_url,
        account_id: account_id.into(),
        account_token: "human".into(),
        // Typed with the accent as a character of its own.
        device_name: "Cafe\u{301} app".into(),
        platform: "example-os".into(),
        capabilities: vec!["fed-dial".into()],
        signin_context: Some("current-signin-context".into()),
        dev_operator_secret: Some("operator".into()),
    }
}

#[tokio::test]
async fn device_copy_enrollment_requests_and_outcomes() {
    use cortexkit_fed_client::device_copy::DeviceCopy;

    let vectors: Vec<Value> = serde_json::from_str(include_str!(
        "../../../test-vectors/device-copy-v1/device-copy.json"
    ))
    .unwrap();
    let at = 1_800_000_060_000;
    let additional = [
        json!({"name":"older-client", "request":{"path":"/v1/device/enroll"}, "reply":{"status":200}}),
        json!({"name":"old refused at submit", "request":{"path":"/v1/device/enroll", "ck-device-copy":"v1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 0"},
            "reply":{"status":409, "body": json!({"error":"device_replaced", "replaced_by":{"at_ms":at.to_string(), "same_key":true}}).to_string()}}),
    ];
    let mut exercised = 0;
    for row in vectors.iter().chain(&additional) {
        let path = row["request"]["path"].as_str().unwrap();
        if !path.starts_with("/v1/device/enroll") {
            continue;
        }
        exercised += 1;
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let store = Arc::new(Memory::default());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let header = row["request"]["ck-device-copy"].as_str();
        let client = client(store.clone(), device.clone(), false)
            .with_insecure_http(true)
            .with_device_copy(header.map(|value| DeviceCopy::from_header(value).unwrap()));
        let params = start_params(
            format!("http://{}", listener.local_addr().unwrap()),
            ACCOUNT,
        );
        let status = row["reply"]["status"].as_u64().unwrap();
        let refused = row["reply"]["body"].as_str();
        let check_header = |headers: &str| {
            let actual: Vec<_> = headers
                .lines()
                .filter_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("ck-device-copy")
                        .then_some(value.trim())
                })
                .collect();
            assert_eq!(
                actual,
                header.into_iter().collect::<Vec<_>>(),
                "{}",
                row["name"]
            );
        };
        let active_token = token(&device, EXPIRY, "seal");
        let mock = async {
            let challenge = ChallengeBody {
                challenge_id: CHALLENGE.into(),
                nonce: NONCE.into(),
                server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                expires_at_ms: DecimalString::from(EXPIRY),
            };
            let enroll_step = path == "/v1/device/enroll";
            let body = serde_json::to_vec(&challenge).unwrap();
            let (headers, _) = exchange_bytes(
                &listener,
                "POST /v1/device/enroll/challenge HTTP/1.1",
                "human",
                if enroll_step {
                    "200 OK"
                } else {
                    "409 Conflict"
                },
                if enroll_step {
                    &body
                } else {
                    refused.unwrap().as_bytes()
                },
            )
            .await;
            check_header(&headers);
            if enroll_step {
                let active = serde_json::to_vec(&active_reply(active_token.clone())).unwrap();
                let (headers, proof) = exchange_bytes(
                    &listener,
                    "POST /v1/device/enroll HTTP/1.1",
                    "human",
                    if status == 200 {
                        "200 OK"
                    } else {
                        "409 Conflict"
                    },
                    refused.map_or(active.as_slice(), str::as_bytes),
                )
                .await;
                check_header(&headers);
                assert_eq!(
                    serde_json::from_slice::<Value>(&proof).unwrap()["challenge_id"],
                    CHALLENGE
                );
            }
        };
        let (_, result) = timeout(std::time::Duration::from_secs(30), async {
            tokio::join!(mock, client.start(params))
        })
        .await
        .unwrap();
        let state = store.0.lock().unwrap();
        if status == 409 {
            assert!(
                matches!(result, Err(EnrollmentError::StartRefusal { status: 409, code: Some(code), .. }) if code == "device_replaced")
            );
            assert_eq!(state.copied_at, Some(at));
            assert!(state.active.is_none());
            assert_eq!(state.copy_contacts, 0);
        } else {
            assert!(
                matches!(result, Ok(EnrollmentOutcome::Active { .. })),
                "{}: expected an active enrollment",
                row["name"]
            );
            assert_eq!(state.active.as_ref().unwrap().0, active_token);
            assert_eq!(state.copy_contacts, usize::from(header.is_some()));
            assert_eq!(state.copied_at, None);
        }
    }
    assert_eq!(
        exercised, 5,
        "three recorded enrollment steps and two compatibility controls"
    );
}

async fn replay_enrollment_exchange(listener: &TcpListener, case: &Value) -> Vec<u8> {
    let request = &case["request"];
    let line = format!(
        "{} {} HTTP/1.1",
        request["method"].as_str().unwrap(),
        request["path"].as_str().unwrap(),
    );
    let bearer = request["authorization"]
        .as_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap();
    let reply = &case["reply"];
    assert_eq!(reply["status"], 200);
    let (_, body) = exchange_bytes(
        listener,
        &line,
        bearer,
        "200 OK",
        reply["body"].as_str().unwrap().as_bytes(),
    )
    .await;
    body
}

#[tokio::test]
async fn cloud_enrollment_vectors_match_client_requests() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/device-approval-server/enroll-flow.json"
    ))
    .unwrap();
    let case = |name| {
        fixture["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == name)
            .unwrap_or_else(|| panic!("missing cloud enrollment vector: {name}"))
    };

    for (flow, device, account_id, pending) in [
        ("joining", "joining", "01K00000000000000000000E04", true),
        (
            "enforced bootstrap",
            "approver",
            "01K00000000000000000000E04",
            false,
        ),
        ("off", "off", "01K00000000000000000000E01", false),
    ] {
        let challenge = case(format!("{flow}: enroll challenge"));
        let enroll = case(format!("{flow}: enroll"));
        let expected_challenge: Value =
            serde_json::from_str(challenge["request"]["body"].as_str().unwrap()).unwrap();
        let fixture_device = &fixture["devices"][device];
        // The device identity importer takes a version byte, then X25519 and Ed25519 secrets.
        let mut secret = vec![1];
        for field in ["x25519_private_hex", "ed25519_seed_hex"] {
            secret.extend(hex::decode(fixture_device[field].as_str().unwrap()).unwrap());
        }
        let device = Arc::new(DeviceKeypair::from_secret_bytes(&secret).unwrap());
        let store = Arc::new(Memory::default());
        let client = EnrollmentClient::new(store.clone(), store, device.clone(), device, None)
            .with_insecure_http(true);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (outcome, ()) = timeout(Duration::from_secs(30), async {
            tokio::join!(
                client.start(StartEnrollment {
                    control_url: format!("http://{}", listener.local_addr().unwrap()),
                    account_id: account_id.into(),
                    account_token: format!("fake:{account_id}"),
                    device_name: fixture_device["name"].as_str().unwrap().into(),
                    platform: fixture_device["platform"].as_str().unwrap().into(),
                    capabilities: vec![],
                    signin_context: expected_challenge["signin_context"]
                        .as_str()
                        .map(str::to_owned),
                    dev_operator_secret: None,
                }),
                async {
                    let request = replay_enrollment_exchange(&listener, challenge).await;
                    assert_eq!(
                        serde_json::from_slice::<Value>(&request).unwrap(),
                        expected_challenge,
                        "{flow}: challenge request members"
                    );
                    let request = replay_enrollment_exchange(&listener, enroll).await;
                    assert_eq!(
                        std::str::from_utf8(&request).unwrap(),
                        enroll["request"]["body"].as_str().unwrap(),
                        "{flow}: enrollment proof bytes"
                    );
                },
            )
        })
        .await
        .unwrap_or_else(|_| panic!("{flow}: enrollment replay timed out"));
        assert!(
            matches!(
                (outcome.unwrap_or_else(|e| panic!("{flow}: {e}")), pending),
                (EnrollmentOutcome::Pending { .. }, true)
                    | (EnrollmentOutcome::Active { .. }, false)
            ),
            "{flow}: enrollment state did not match the recorded reply"
        );
    }
}

/// The key list from the account service's samples.
struct SampleKeys;

#[async_trait]
impl SigningKeyList for SampleKeys {
    async fn stored(&self) -> Option<VerifiedKeyList> {
        let samples: Value = serde_json::from_str(include_str!(
            "../../../test-vectors/account-key-v1/cases.json"
        ))
        .unwrap();
        let public = hex::decode(samples["trust"]["public_key"].as_str().unwrap()).unwrap();
        let root = TrustRoot {
            key_id: samples["trust"]["key_id"].as_str().unwrap().into(),
            public_key: VerifyingKey::from_bytes(&public.try_into().unwrap()).unwrap(),
        };
        Some(verify(samples["list"].as_str().unwrap().as_bytes(), &root).unwrap())
    }
    async fn refreshed(&self) -> Option<VerifiedKeyList> {
        panic!("the stored list has the active key");
    }
}

/// The reply with a certificate from the test key of this name, made as
/// `test-vectors/account-key-v1/README.md` says. Only `account-key-test-1` is active on the list.
fn certified(reply: EnrollmentSuccess, certifier: &str) -> Value {
    use ed25519_dalek::Signer;
    use sha2::{Digest, Sha256};
    let mut reply = serde_json::to_value(reply).unwrap();
    let key = &reply["account_signing_key"];
    let document = format!(
        r#"{{"account_id":"{ACCOUNT}","format":"ck-account-key/v1","key_id":{},"public_key":{}}}"#,
        key["key_id"], key["ed25519_pubkey_hex"],
    );
    let seed = Sha256::digest(format!("CortexKit example only: account-key/{certifier}"));
    let mut signed = b"ck-account-key/v1\0".to_vec();
    signed.extend_from_slice(&Sha256::digest(&document));
    let signature = ed25519_dalek::SigningKey::from_bytes(&seed.into()).sign(&signed);
    reply["account_key_certificate"] = json!({
        "document": document, "key_id": "account-key-test-1",
        "signature": hex::encode(signature.to_bytes()),
    });
    reply
}

const ASKS_FOR_CERTIFICATE: &str = "ck-account-key: 1\r\n";

/// Answer as the service does when it can't make a certificate now.
async fn certificate_unavailable(listener: &TcpListener, line: &str, bearer: &str, wait: u64) {
    let (mut socket, headers, _) = read_request(listener, line, bearer).await;
    assert!(headers.contains(ASKS_FOR_CERTIFICATE), "{headers}");
    let body = r#"{"error":"account_key_unavailable"}"#;
    let reply = format!("HTTP/1.1 503 Service Unavailable\r\nRetry-After: {wait}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    socket.write_all(reply.as_bytes()).await.unwrap();
}

/// One poll of an approved enrollment, up to the collect request, which only
/// `collect` answers.
async fn answer_until_collect(listener: &TcpListener, enrollment: &EnrollmentView) -> String {
    let path = format!("/v1/device/enrollments/{ENROLLMENT}");
    let status = EnrollmentStatus {
        enrollment: enrollment.clone(),
        retry_after_s: 1,
    };
    let line = format!("GET {path} HTTP/1.1");
    let (status, _) = exchange(listener, &line, "staged", status).await;
    let line = format!("POST {path}/proof/challenge HTTP/1.1");
    let challenge = possession_challenge(enrollment, "collect");
    let (challenge, _) = exchange(listener, &line, "staged", challenge).await;
    for headers in [status, challenge] {
        assert!(!headers.contains("ck-account-key"), "{headers}");
    }
    format!("POST {path}/collect HTTP/1.1")
}

#[tokio::test]
async fn a_collected_reply_is_installed_only_with_a_proven_account_key() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let store = Arc::new(Memory::default());
        let client = client(store.clone(), device.clone(), false)
            .with_insecure_http(true)
            .with_signing_keys(Arc::new(SampleKeys));
        let saved = serde_json::to_vec(&PendingEnrollment {
            enrollment: view(&device, false),
            enrollment_token: "staged".into(),
            enrollment_token_issued_at_ms: None,
            control_url: format!("http://{}", listener.local_addr().unwrap()),
            push_seal_pubkey_hex: None,
            join: false,
            add_computer_pin: None,
        })
        .unwrap();
        store.write_pending(&saved).unwrap();
        let ready = view(&device, true);
        let installed = token(&device, EXPIRY, "new");
        let reply = active_reply(installed.clone());

        for (reply, reason) in [
            (
                serde_json::to_value(&reply).unwrap(),
                UnprovenReason::Missing,
            ),
            (
                certified(reply.clone(), "another"),
                UnprovenReason::BadSignature,
            ),
        ] {
            let (polled, headers) = tokio::join!(client.poll(None, 0), async {
                let line = answer_until_collect(&listener, &ready).await;
                exchange(&listener, &line, "staged", reply).await.0
            });
            assert!(headers.contains(ASKS_FOR_CERTIFICATE), "{headers}");
            let Err(error) = polled else {
                panic!("installed an account key that isn't proven");
            };
            assert!(
                matches!(error, EnrollmentError::AccountKeyUnproven(found) if found == reason),
                "{error:?}"
            );
            assert!(error.to_string().contains("account_key_unproven"));
            assert!(!format!("{error} {error:?}").contains(&installed));
            let state = store.0.lock().unwrap();
            assert_eq!(state.pending.as_ref(), Some(&saved));
            assert!(state.active.is_none() && state.transition.is_none());
        }

        let (polled, ()) = tokio::join!(client.poll(None, 0), async {
            let line = answer_until_collect(&listener, &ready).await;
            certificate_unavailable(&listener, &line, "staged", 7).await;
        });
        assert!(matches!(
            polled,
            Ok(Some(EnrollmentOutcome::Pending {
                retry_after_s: 7,
                poll_errors: 0,
                ..
            }))
        ));

        // A valid certificate proves what the service says, but it does not
        // replace the signing key authenticated by the approving device.
        let mut pending = PendingEnrollment::decode(&saved, false).unwrap();
        pending.add_computer_pin = Some(AccountSigningKeyPin {
            key_id: pin().key_id,
            ed25519_pubkey_hex: "ab".repeat(32),
        });
        store
            .write_pending(&serde_json::to_vec(&pending).unwrap())
            .unwrap();
        store.0.lock().unwrap().expect_terminal_discard = true;
        let (polled, _) = tokio::join!(client.poll(None, 0), async {
            let line = answer_until_collect(&listener, &ready).await;
            exchange(
                &listener,
                &line,
                "staged",
                certified(reply.clone(), "account-key-test-1"),
            )
            .await
        });
        assert!(matches!(
            polled,
            Err(EnrollmentError::AccountKeyMismatch { .. })
        ));
        {
            let state = store.0.lock().unwrap();
            assert!(
                state.pending.is_none() && state.active.is_none() && state.transition.is_none()
            );
        }
        pending.add_computer_pin = Some(pin());
        store
            .write_pending(&serde_json::to_vec(&pending).unwrap())
            .unwrap();

        let (polled, _) = tokio::join!(client.poll(None, 0), async {
            let line = answer_until_collect(&listener, &ready).await;
            exchange(
                &listener,
                &line,
                "staged",
                certified(reply, "account-key-test-1"),
            )
            .await
        });
        assert!(matches!(polled, Ok(Some(EnrollmentOutcome::Active { .. }))));
        let state = store.0.lock().unwrap();
        assert_eq!(state.active, Some((installed, pin())));
        assert!(state.pending.is_none());
    })
    .await
    .unwrap();
}

/// The service gives the same answer to a new try only if it brings the same
/// sealing key, as after a lost reply.
#[tokio::test]
async fn an_unproven_start_keeps_the_sealing_key_for_the_next_try() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let store = Arc::new(Memory::default());
        let push = Arc::new(LimitedPush::new(1));
        let client = staged_enrollment_client(store.clone(), device.clone(), push.clone())
            .with_signing_keys(Arc::new(SampleKeys));
        let mut keys = Vec::new();
        for _ in 0..2 {
            let reply = active_reply(token(&device, EXPIRY, "new"));
            let (started, key) = tokio::join!(
                client.start(start_params(base.clone(), ACCOUNT)),
                reply_to_start(&listener, reply),
            );
            assert!(matches!(
                started,
                Err(EnrollmentError::AccountKeyUnproven(UnprovenReason::Missing))
            ));
            assert_eq!(store.uncertain_enrollment_keys().unwrap(), [key.to_hex()]);
            keys.push(key);
        }
        assert_eq!(keys[0], keys[1]);
        assert_eq!(*push.keys.lock().unwrap(), keys[..1]);
        let state = store.0.lock().unwrap();
        assert!(state.active.is_none() && state.transition.is_none() && state.pending.is_none());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_start_asks_for_the_certificate_and_waits_until_the_service_has_it() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let store = Arc::new(Memory::default());
        let client = client(store.clone(), device.clone(), false)
            .with_insecure_http(true)
            .with_signing_keys(Arc::new(SampleKeys));
        let installed = token(&device, EXPIRY, "new");
        let mut reply = certified(active_reply(installed.clone()), "account-key-test-1");
        // A service can leave out these two members of an active reply.
        reply.as_object_mut().unwrap().remove("status");
        reply.as_object_mut().unwrap().remove("enrollment_id");
        let (started, ()) = tokio::join!(client.start(start_params(base, ACCOUNT)), async {
            let challenge = json!({
                "challenge_id": CHALLENGE, "nonce": NONCE, "expires_at_ms": EXPIRY.to_string(),
                "server_eph_x25519_pubkey": DeviceKeypair::generate().unwrap().public().to_hex(),
            });
            let line = "POST /v1/device/enroll/challenge HTTP/1.1";
            let (headers, _) = exchange(&listener, line, "human", challenge).await;
            assert!(!headers.contains("ck-account-key"), "{headers}");
            let line = "POST /v1/device/enroll HTTP/1.1";
            certificate_unavailable(&listener, line, "human", 1).await;
            let (headers, _) = exchange(&listener, line, "human", reply).await;
            assert!(headers.contains(ASKS_FOR_CERTIFICATE), "{headers}");
        });
        assert!(matches!(started, Ok(EnrollmentOutcome::Active { .. })));
        assert_eq!(store.0.lock().unwrap().active, Some((installed, pin())));
    })
    .await
    .unwrap();
}

/// A proven key that isn't the one this device keeps is refused as before.
#[tokio::test]
async fn a_proven_key_does_not_replace_the_kept_one() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let store = Arc::new(Memory::default());
        let kept = AccountSigningKeyPair::from_seed("kept", [8; 32]).pin();
        let old = token(&device, NOW, "old");
        store.0.lock().unwrap().active = Some((old.clone(), kept.clone()));
        let client =
            staged_enrollment_client(store.clone(), device.clone(), Arc::new(LimitedPush::new(1)))
                .with_signing_keys(Arc::new(SampleKeys));
        let reply = certified(
            active_reply(token(&device, EXPIRY, "new")),
            "account-key-test-1",
        );
        let (started, _) = tokio::join!(
            client.start(start_params(base, ACCOUNT)),
            reply_to_start(&listener, reply),
        );
        assert!(matches!(
            started,
            Err(EnrollmentError::AccountKeyMismatch { current, .. }) if current == "kept"
        ));
        assert_eq!(store.0.lock().unwrap().active, Some((old, kept)));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn without_a_key_list_nothing_is_asked_and_a_certificate_is_an_unknown_member() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let store = Arc::new(Memory::default());
        let client =
            staged_enrollment_client(store.clone(), device.clone(), Arc::new(LimitedPush::new(1)));
        let reply = certified(
            active_reply(token(&device, EXPIRY, "new")),
            "account-key-test-1",
        );
        let (started, headers) = tokio::join!(client.start(start_params(base, ACCOUNT)), async {
            reply_to_start_challenge(&listener).await;
            let line = "POST /v1/device/enroll HTTP/1.1";
            exchange(&listener, line, "human", reply).await.0
        });
        assert!(!headers.contains("ck-account-key"), "{headers}");
        assert!(matches!(started, Err(EnrollmentError::Invalid(_))));
        assert!(store.0.lock().unwrap().active.is_none());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_client_with_a_key_list_refuses_a_response_that_cannot_carry_the_proof() {
    let device = Arc::new(DeviceKeypair::generate().unwrap());
    let store = Arc::new(Memory::default());
    let client =
        client(store.clone(), device.clone(), false).with_signing_keys(Arc::new(SampleKeys));
    let EnrollmentSuccess::Active(reply) = active_reply(token(&device, EXPIRY, "new")) else {
        unreachable!()
    };
    assert!(matches!(
        client.install(reply.into_credential_response(), None).await,
        Err(EnrollmentError::AccountKeyUnproven(UnprovenReason::Missing))
    ));
    let state = store.0.lock().unwrap();
    assert!(state.active.is_none() && state.transition.is_none());
}

struct LimitedPush {
    keys: Mutex<Vec<PublicKey>>,
    limit: usize,
    unreachable: Mutex<bool>,
}

impl LimitedPush {
    fn new(limit: usize) -> Self {
        Self {
            keys: Mutex::default(),
            limit,
            unreachable: Mutex::default(),
        }
    }
}

impl PushSealProvider for LimitedPush {
    fn stage(&self) -> Result<PublicKey, StoreError> {
        let mut keys = self.keys.lock().unwrap();
        if keys.len() == self.limit {
            return Err(store_failure());
        }
        let key = DeviceKeypair::generate().unwrap().public();
        keys.push(key);
        Ok(key)
    }

    fn find_staged(&self, hex: &str) -> Result<Option<PublicKey>, StoreError> {
        if *self.unreachable.lock().unwrap() {
            return Err(store_failure());
        }
        Ok(self
            .keys
            .lock()
            .unwrap()
            .iter()
            .copied()
            .find(|key| key.to_hex() == hex))
    }

    fn active(&self) -> Result<Option<PublicKey>, StoreError> {
        Ok(None)
    }
    fn demote_active(&self) -> Result<(), StoreError> {
        unreachable!()
    }
    fn activate(&self, _: &str) -> Result<(), StoreError> {
        unreachable!()
    }
    fn discard_staged(&self, public: &str) -> Result<(), StoreError> {
        self.keys
            .lock()
            .unwrap()
            .retain(|key| key.to_hex() != public);
        Ok(())
    }
    fn prune_abandoned(&self, uncertain: &[String]) -> Result<(), StoreError> {
        self.keys
            .lock()
            .unwrap()
            .retain(|key| uncertain.contains(&key.to_hex()));
        Ok(())
    }
    fn prune(&self, _: &str, _: Option<&str>, _: &[String]) -> Result<(), StoreError> {
        unreachable!()
    }
}

fn staged_enrollment_client(
    store: Arc<Memory>,
    device: Arc<DeviceKeypair>,
    push: Arc<LimitedPush>,
) -> EnrollmentClient {
    EnrollmentClient::new(store.clone(), store, device.clone(), device, Some(push))
        .with_insecure_http(true)
}

async fn reply_to_start_challenge(listener: &TcpListener) -> PublicKey {
    let (_, request) = exchange(
        listener,
        "POST /v1/device/enroll/challenge HTTP/1.1",
        "human",
        ChallengeBody {
            challenge_id: CHALLENGE.into(),
            nonce: NONCE.into(),
            server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
            expires_at_ms: DecimalString::from(EXPIRY),
        },
    )
    .await;
    PublicKey::from_hex(request["push_seal_pubkey_hex"].as_str().unwrap()).unwrap()
}

async fn reply_to_start(listener: &TcpListener, reply: impl serde::Serialize) -> PublicKey {
    let key = reply_to_start_challenge(listener).await;
    exchange(listener, "POST /v1/device/enroll HTTP/1.1", "human", reply).await;
    key
}

#[tokio::test]
async fn challenge_refusals_do_not_exhaust_staged_key_quota() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let enrollment = view(&device, false);
        let push = Arc::new(LimitedPush::new(1));
        let client = staged_enrollment_client(Arc::new(Memory::default()), device, push.clone());
        let peer = tokio::spawn(async move {
            for _ in 0..3 {
                exchange_status(
                    &listener,
                    "POST /v1/device/enroll/challenge HTTP/1.1",
                    "human",
                    "401 Unauthorized",
                    json!({"error":"auth_failed"}),
                )
                .await;
            }
            reply_to_start(
                &listener,
                EnrollmentSuccess::Pending {
                    enrollment: Box::new(enrollment),
                    enrollment_token: "pending".into(),
                    retry_after_s: 60,
                },
            )
            .await
        });
        for _ in 0..3 {
            assert!(matches!(
                client.start(start_params(base.clone(), ACCOUNT)).await,
                Err(EnrollmentError::StartRefusal {
                    stage: "challenge",
                    status: 401,
                    ..
                })
            ));
        }
        assert!(matches!(
            client.start(start_params(base, ACCOUNT)).await,
            Ok(EnrollmentOutcome::Pending { .. })
        ));
        let pending_key = peer.await.unwrap();
        assert_eq!(*push.keys.lock().unwrap(), vec![pending_key]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn enroll_post_refusals_release_staged_key_and_intent() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let enrollment = view(&device, false);
        let store = Arc::new(Memory::default());
        let push = Arc::new(LimitedPush::new(1));
        let client = staged_enrollment_client(store.clone(), device, push.clone());
        let refusals = [
            (401, "401 Unauthorized", "auth_failed"),
            (400, "400 Bad Request", "bad_request"),
        ];
        let peer = tokio::spawn(async move {
            for (_, status, code) in refusals {
                reply_to_start_challenge(&listener).await;
                exchange_status(
                    &listener,
                    "POST /v1/device/enroll HTTP/1.1",
                    "human",
                    status,
                    json!({"error":code,"message":"enrollment refused"}),
                )
                .await;
            }
            reply_to_start(
                &listener,
                EnrollmentSuccess::Pending {
                    enrollment: Box::new(enrollment),
                    enrollment_token: "pending".into(),
                    retry_after_s: 60,
                },
            )
            .await
        });
        for (expected, _, _) in refusals {
            assert!(matches!(
                client.start(start_params(base.clone(), ACCOUNT)).await,
                Err(EnrollmentError::StartRefusal { stage: "enrollment", status, .. }) if status == expected
            ));
            assert!(store.uncertain_enrollment_keys().unwrap().is_empty(), "definitive {expected} refusal left an intent");
            assert!(push.keys.lock().unwrap().is_empty(), "definitive {expected} refusal left a staged key");
        }
        assert!(matches!(
            client.start(start_params(base, ACCOUNT)).await,
            Ok(EnrollmentOutcome::Pending { .. })
        ));
        let pending_key = peer.await.unwrap();
        assert_eq!(*push.keys.lock().unwrap(), vec![pending_key]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_enroll_post_that_may_count_keeps_its_key_for_the_next_attempt() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let store = Arc::new(Memory::default());
        let push = Arc::new(LimitedPush::new(1));
        let client = staged_enrollment_client(store.clone(), device, push.clone());
        let replies = [
            ("429 Too Many Requests", json!({"error":"backlog_capacity"})),
            // This is the same challenge as the request above, whose intent
            // cannot be cleared just because the next POST gets a 401.
            ("401 Unauthorized", json!({"error":"auth_failed"})),
            ("401 Unauthorized", json!("auth_failed")),
            ("401 Unauthorized", json!({"error":"other"})),
            ("429 Too Many Requests", json!({"error":"backlog_capacity","message":25})),
            ("503 Service Unavailable", json!({"error":"backlog_capacity"})),
        ];
        let peer = tokio::spawn(async move {
            let mut keys = Vec::new();
            for (status, reply) in replies {
                keys.push(reply_to_start_challenge(&listener).await);
                exchange_status(&listener, "POST /v1/device/enroll HTTP/1.1", "human", status, reply)
                    .await;
            }
            keys
        });
        for expected in [429, 401, 401, 401, 429, 503] {
            assert!(matches!(
                client.start(start_params(base.clone(), ACCOUNT)).await,
                Err(EnrollmentError::StartRefusal { stage: "enrollment", status, .. }) if status == expected
            ));
        }
        let keys = peer.await.unwrap();
        assert!(keys.iter().all(|key| key == &keys[0]), "{keys:?}");
        assert_eq!(*push.keys.lock().unwrap(), keys[..1]);
        assert_eq!(
            store.uncertain_enrollment_keys().unwrap(),
            [keys[0].to_hex()]
        );
    })
    .await
    .unwrap();
}

/// The service may have saved the enrollment, and it gives the same answer to
/// the same request.
#[tokio::test]
async fn an_enrollment_whose_answer_was_lost_is_sent_again_unchanged() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let enrollment = view(&device, false);
        let push = Arc::new(LimitedPush::new(1));
        let client = staged_enrollment_client(Arc::new(Memory::default()), device, push);
        let peer = tokio::spawn(async move {
            reply_to_start_challenge(&listener).await;
            let line = "POST /v1/device/enroll HTTP/1.1";
            let (mut socket, _, lost) = read_request(&listener, line, "human").await;
            // First the connection breaks off in the middle of the answer, then
            // the service is busy.
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{").await.unwrap();
            drop(socket);
            let (mut socket, ..) = read_request(&listener, line, "human").await;
            socket.write_all(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
            drop(socket);
            let reply = EnrollmentSuccess::Pending {
                enrollment: Box::new(enrollment),
                enrollment_token: "pending".into(),
                retry_after_s: 60,
            };
            let (_, again) = exchange(&listener, line, "human", reply).await;
            assert_eq!(serde_json::from_slice::<Value>(&lost).unwrap(), again);
        });
        assert!(matches!(
            client.start(start_params(base, ACCOUNT)).await,
            Ok(EnrollmentOutcome::Pending { .. })
        ));
        peer.await.unwrap();
    })
    .await
    .unwrap();
}

/// The repeat of a lost request can be refused although the first one counted, for example because
/// the sign-in expired in between. If the first one let the device in at once, the service gives
/// its answer again only to a request that names the same push sealing key.
#[tokio::test]
async fn a_refused_repeat_keeps_the_key_of_the_lost_request() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let store = Arc::new(Memory::default());
        let push = Arc::new(LimitedPush::new(1));
        let client = staged_enrollment_client(store.clone(), device, push.clone());
        let peer = tokio::spawn(async move {
            let key = reply_to_start_challenge(&listener).await;
            let line = "POST /v1/device/enroll HTTP/1.1";
            let (socket, ..) = read_request(&listener, line, "human").await;
            drop(socket);
            let refusal = json!({"error":"auth_failed","message":"expired"});
            exchange_status(&listener, line, "human", "401 Unauthorized", refusal).await;
            key
        });
        assert!(client.start(start_params(base, ACCOUNT)).await.is_err());
        let key = peer.await.unwrap();
        assert_eq!(
            *push.keys.lock().unwrap(),
            [key],
            "the first request may have counted, so its key must stay"
        );
        assert_eq!(store.uncertain_enrollment_keys().unwrap(), [key.to_hex()]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_start_without_a_connection_says_so() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let device = Arc::new(DeviceKeypair::generate().unwrap());
    let push = Arc::new(LimitedPush::new(1));
    let client = staged_enrollment_client(Arc::new(Memory::default()), device, push);
    assert!(matches!(
        client.start(start_params(base, ACCOUNT)).await,
        Err(EnrollmentError::Transport(
            cortexkit_fed_client::control::Fault::Other
        ))
    ));
}

/// A refused challenge says nothing about the attempt before it.
#[tokio::test]
async fn a_refused_challenge_keeps_the_key_of_an_uncertain_attempt() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let store = Arc::new(Memory::default());
        let push = Arc::new(LimitedPush::new(1));
        let client = staged_enrollment_client(store.clone(), device, push.clone());
        let peer = tokio::spawn(async move {
            let key = reply_to_start(&listener, json!({"unreadable":"successful response"})).await;
            exchange_status(
                &listener,
                "POST /v1/device/enroll/challenge HTTP/1.1",
                "human",
                "401 Unauthorized",
                json!({"error":"auth_failed"}),
            )
            .await;
            key
        });
        for _ in 0..2 {
            assert!(client
                .start(start_params(base.clone(), ACCOUNT))
                .await
                .is_err());
        }
        let key = peer.await.unwrap();
        assert_eq!(*push.keys.lock().unwrap(), [key]);
        assert_eq!(store.uncertain_enrollment_keys().unwrap(), [key.to_hex()]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn new_start_prunes_orphans_and_uses_an_uncertain_key_again() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let enrollment = view(&device, false);
        let store = Arc::new(Memory::default());
        let push = Arc::new(LimitedPush::new(2));
        let orphan = push.stage().unwrap();
        let peer = tokio::spawn(async move {
            let uncertain =
                reply_to_start(&listener, json!({"unreadable":"successful response"})).await;
            let pending = reply_to_start(
                &listener,
                EnrollmentSuccess::Pending {
                    enrollment: Box::new(enrollment),
                    enrollment_token: "pending".into(),
                    retry_after_s: 60,
                },
            )
            .await;
            (uncertain, pending)
        });
        let first = staged_enrollment_client(store.clone(), device.clone(), push.clone());
        assert!(first
            .start(start_params(base.clone(), ACCOUNT))
            .await
            .is_err());
        first.shutdown().await;
        assert!(!push.keys.lock().unwrap().contains(&orphan));
        let reopened = staged_enrollment_client(store.clone(), device, push.clone());
        assert!(matches!(
            reopened.start(start_params(base.clone(), ACCOUNT)).await,
            Ok(EnrollmentOutcome::Pending { .. })
        ));
        assert!(reopened.start(start_params(base, ACCOUNT)).await.is_err());
        let (uncertain, pending) = peer.await.unwrap();
        assert_eq!(uncertain, pending);
        assert_eq!(*push.keys.lock().unwrap(), vec![pending]);
        assert!(store.uncertain_enrollment_keys().unwrap().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn app_enrollment_reopens_pending_without_a_staged_push_key() {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let peer = tokio::spawn(app_rendezvous(
            listener,
            device.clone(),
            false,
            token(&device, EXPIRY, "installed"),
        ));
        let store = Arc::new(Memory::default());
        let first = client(store.clone(), device.clone(), false).with_insecure_http(true);
        let outcome = first.start(start_params(url, ACCOUNT)).await.unwrap();
        assert!(matches!(outcome, EnrollmentOutcome::Pending { .. }));
        {
            let state = store.0.lock().unwrap();
            assert!(state.active.is_none());
            let pending: Value = serde_json::from_slice(state.pending.as_ref().unwrap()).unwrap();
            assert_eq!(pending["enrollment_token"], "staged");
            assert!(pending.get("push_seal_pubkey_hex").is_none());
        }
        first.shutdown().await;
        drop(first);
        let second = client(store.clone(), device.clone(), false).with_insecure_http(true);
        assert!(matches!(
            second.poll(None, 0).await.unwrap(),
            Some(EnrollmentOutcome::Active { .. })
        ));
        peer.await.unwrap();
        let state = store.0.lock().unwrap();
        assert_eq!(
            state.active,
            Some((token(&device, EXPIRY, "installed"), pin()))
        );
        assert!(state.pending.is_none());
        assert!(state.transition.is_none());
        assert_eq!(
            state.events,
            [
                "read pin",
                "read pin",
                "publish sign-in",
                // The journal names the pending record to clear, so it is
                // deleted last: a crash in between still clears the record.
                "delete pending",
                "delete journal"
            ]
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn poll_ends_on_enrollment_not_found() {
    assert_terminal_poll_refusal(
        "404 Not Found",
        "enrollment_not_found",
        TerminalReason::NotFound,
        "device approval refused: enrollment_not_found (HTTP 404)",
    )
    .await;
}

#[tokio::test]
async fn poll_ends_on_inactive_account() {
    assert_terminal_poll_refusal(
        "403 Forbidden",
        "account_not_active",
        TerminalReason::AccountNotActive,
        "device approval refused: account_not_active (HTTP 403)",
    )
    .await;
}

async fn assert_terminal_poll_refusal(
    status: &'static str,
    code: &'static str,
    reason: TerminalReason,
    message: &str,
) {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, store, _) = pending_poll_fixture(&listener);
        let active = store.0.lock().unwrap().active.clone();
        let peer = tokio::spawn(async move {
            exchange_status(
                &listener,
                &format!("GET /v1/device/enrollments/{ENROLLMENT} HTTP/1.1"),
                "staged",
                status,
                json!({"error":code}),
            )
            .await;
        });
        let result = client.poll(None, 0).await;
        peer.await.unwrap();
        assert_terminal(result, reason, message);
        assert!(store.read_pending().unwrap().is_none());
        assert_eq!(store.0.lock().unwrap().active, active);
        assert!(client.poll(None, 0).await.unwrap().is_none());
    })
    .await
    .unwrap();
}

#[test]
fn a_person_reads_what_to_do_when_the_account_cannot_take_the_device() {
    for (code, says) in [
        (
            "enroll_limit",
            "your account has no room for another device",
        ),
        (
            "enrolled_elsewhere",
            "this device belongs to another account",
        ),
        (
            "device_replaced",
            "this computer's data was copied to another computer",
        ),
    ] {
        let refused = EnrollmentError::StartRefusal {
            stage: "enrollment",
            status: 409,
            code: Some(code.into()),
            retry: None,
        };
        let text = refused.to_string();
        assert!(text.starts_with(says) && text.contains(code), "{text}");
    }
}

#[tokio::test]
async fn poll_ends_on_cancelled_status() {
    assert_terminal_poll_status(
        |view| view.state = "cancelled".into(),
        TerminalReason::Cancelled,
        "enrollment cancelled; this computer was not enrolled",
    )
    .await;
}

#[tokio::test]
async fn poll_ends_on_projection_failure() {
    assert_terminal_poll_status(
        |view| view.projection_failure = Some("enroll_limit".into()),
        TerminalReason::Refused,
        "enrollment refused: enroll_limit",
    )
    .await;
}

async fn assert_terminal_poll_status(
    update_view: impl FnOnce(&mut EnrollmentView),
    reason: TerminalReason,
    message: &str,
) {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, store, mut enrollment) = pending_poll_fixture(&listener);
        update_view(&mut enrollment);
        let peer =
            tokio::spawn(async move { reply_enrollment_status(&listener, enrollment).await });
        let result = client.poll(None, 0).await;
        peer.await.unwrap();
        assert_terminal(result, reason, message);
        assert!(store.read_pending().unwrap().is_none());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn poll_ends_on_collect_cancelled_refusal() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, store, mut ready) = pending_poll_fixture(&listener);
        ready.state = "active".into();
        ready.state_version = "2".into();
        ready.installation_acknowledged = true;
        ready.access_ready = true;
        let peer = tokio::spawn(async move {
            let path = format!("/v1/device/enrollments/{ENROLLMENT}");
            let challenge = possession_challenge(&ready, "collect");
            reply_enrollment_status(&listener, ready).await;
            exchange(
                &listener,
                &format!("POST {path}/proof/challenge HTTP/1.1"),
                "staged",
                challenge,
            )
            .await;
            exchange_status(
                &listener,
                &format!("POST {path}/collect HTTP/1.1"),
                "staged",
                "409 Conflict",
                json!({"error":"enrollment_cancelled"}),
            )
            .await;
        });
        let result = client.poll(None, 0).await;
        peer.await.unwrap();
        assert_terminal(
            result,
            TerminalReason::Cancelled,
            "device approval refused: enrollment_cancelled (HTTP 409)",
        );
        assert!(store.read_pending().unwrap().is_none());
    })
    .await
    .unwrap();
}

/// An enrollment that ends discards its staged sealing key with its record: nothing can
/// install that key any more, and keeping it would strand one private key per failed join.
#[tokio::test]
async fn terminal_poll_discards_the_staged_sealing_key() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let push = Arc::new(LimitedPush::new(1));
        let key = push.stage().unwrap().to_hex();
        let store = Arc::new(Memory::default());
        store.0.lock().unwrap().active = Some((token(&device, EXPIRY, "current"), pin()));
        store.mark_enrollment_submission(&key).unwrap();
        let mut enrollment = view(&device, false);
        let pending = PendingEnrollment {
            enrollment: enrollment.clone(),
            enrollment_token: "staged".into(),
            enrollment_token_issued_at_ms: None,
            control_url: format!("http://{}", listener.local_addr().unwrap()),
            push_seal_pubkey_hex: Some(key.clone()),
            join: false,
            add_computer_pin: None,
        };
        store
            .write_pending(&serde_json::to_vec(&pending).unwrap())
            .unwrap();
        let client = staged_enrollment_client(store.clone(), device, push.clone());
        enrollment.state = "cancelled".into();
        let peer =
            tokio::spawn(async move { reply_enrollment_status(&listener, enrollment).await });
        let result = client.poll(None, 0).await;
        peer.await.unwrap();
        assert_terminal(
            result,
            TerminalReason::Cancelled,
            "enrollment cancelled; this computer was not enrolled",
        );
        assert!(push.find_staged(&key).unwrap().is_none());
        assert!(store.uncertain_enrollment_keys().unwrap().is_empty());
        assert!(store.read_pending().unwrap().is_none());
    })
    .await
    .unwrap();
}

/// A repeated handover is acknowledged only when it describes the saved enrollment.
#[tokio::test]
async fn adopt_acknowledges_only_the_same_enrollment_under_its_id() {
    let device = Arc::new(DeviceKeypair::generate().unwrap());
    let store = Arc::new(Memory::default());
    let client = client(store.clone(), device.clone(), false);
    let pending = PendingEnrollment {
        enrollment: view(&device, false),
        enrollment_token: "staged".into(),
        enrollment_token_issued_at_ms: None,
        control_url: "http://127.0.0.1:9".into(),
        push_seal_pubkey_hex: None,
        join: false,
        add_computer_pin: None,
    };
    assert!(!client.adopt(pending.clone()).await.unwrap());
    assert!(client.adopt(pending.clone()).await.unwrap());
    let mut other = pending;
    other.enrollment.account = "01ARZ3NDEKTSV4RRFFQ69G5FB1".into();
    assert!(matches!(
        client.adopt(other).await,
        Err(EnrollmentError::Invalid(_))
    ));
}

#[tokio::test]
async fn withdraw_ends_on_already_cancelled_status() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, store, mut enrollment) = pending_poll_fixture(&listener);
        enrollment.state = "cancelled".into();
        let peer =
            tokio::spawn(async move { reply_enrollment_status(&listener, enrollment).await });
        let result = client.withdraw().await;
        peer.await.unwrap();
        assert_terminal(
            result,
            TerminalReason::AlreadyCancelled,
            "enrollment is already cancelled; this computer was not enrolled",
        );
        assert!(store.read_pending().unwrap().is_none());
    })
    .await
    .unwrap();
}

/// A device can be approved and removed again before it collected its sign-in, for example because
/// its lid was closed. A service that calls this `removed` has ended the request like any other.
#[tokio::test]
async fn a_request_ends_when_the_device_was_removed_before_it_collected() {
    timeout(Duration::from_secs(30), async {
        for withdraws in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (client, store, mut enrollment) = pending_poll_fixture(&listener);
            enrollment.state = "removed".into();
            enrollment.state_version = "3".into();
            let peer =
                tokio::spawn(async move { reply_enrollment_status(&listener, enrollment).await });
            if withdraws {
                assert_terminal(
                    client.withdraw().await,
                    TerminalReason::AlreadyCancelled,
                    "enrollment is already cancelled; this computer was not enrolled",
                );
            } else {
                assert_terminal(
                    client.poll(None, 0).await,
                    TerminalReason::Cancelled,
                    "enrollment cancelled; this computer was not enrolled",
                );
            }
            peer.await.unwrap();
            assert!(
                store.read_pending().unwrap().is_none(),
                "the ended request would block the next one"
            );
        }
    })
    .await
    .unwrap();
}

/// A request blocks every other one, so the person can end it even if this version can't read
/// how it stands. They then hear that the service may still have it.
#[tokio::test]
async fn withdraw_ends_a_request_whose_state_cannot_be_read() {
    timeout(Duration::from_secs(30), async {
        for (name, status, reply) in [
            ("an unknown state", "200 OK", None),
            ("another shape", "200 OK", Some(json!({"request": "new"}))),
            (
                "a lasting refusal",
                "403 Forbidden",
                Some(json!({"error": "app_not_allowed"})),
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (client, store, mut enrollment) = pending_poll_fixture(&listener);
            enrollment.state = "archived".into();
            let reply =
                reply.unwrap_or_else(|| json!({"enrollment": enrollment, "retry_after_s": 1}));
            let peer = tokio::spawn(async move {
                let get = format!("GET /v1/device/enrollments/{ENROLLMENT} HTTP/1.1");
                exchange_status(&listener, &get, "staged", status, reply).await;
            });
            let Err(EnrollmentError::Terminal { reason, message }) = client.withdraw().await else {
                panic!("{name}: the request didn't end");
            };
            peer.await.unwrap();
            assert_eq!(reason, TerminalReason::Unconfirmed, "{name}");
            assert!(message.contains("may still be waiting there"), "{message}");
            assert!(store.read_pending().unwrap().is_none(), "{name}");
        }
    })
    .await
    .unwrap();
}

/// The ID and the token of such a request are gone, so the service can't be asked.
#[tokio::test]
async fn withdraw_ends_a_saved_request_that_cannot_be_read() {
    let device = Arc::new(DeviceKeypair::generate().unwrap());
    let push = Arc::new(LimitedPush::new(1));
    let store = Arc::new(Memory::default());
    store.0.lock().unwrap().active = Some((token(&device, EXPIRY, "current"), pin()));
    let client = staged_enrollment_client(store.clone(), device, push.clone());
    for named in [true, false] {
        let key = push.stage().unwrap().to_hex();
        store.mark_enrollment_submission(&key).unwrap();
        let saved = if named {
            json!({"format": 2, "push_seal_pubkey_hex": key}).to_string()
        } else {
            "{\"enrollment\":".to_owned()
        };
        store.write_pending(saved.as_bytes()).unwrap();
        assert!(matches!(
            client.saved_pending().await,
            Err(EnrollmentError::Invalid(_))
        ));
        let Err(EnrollmentError::Terminal { reason, message }) = client.withdraw().await else {
            panic!("the request didn't end");
        };
        assert_eq!(reason, TerminalReason::Unconfirmed);
        assert!(message.contains("may still be waiting"), "{message}");
        assert!(client.saved_pending().await.unwrap().is_none());
        assert_eq!(push.find_staged(&key).unwrap().is_none(), named);
        assert_eq!(store.uncertain_enrollment_keys().unwrap().is_empty(), named);
        push.discard_staged(&key).unwrap();
        store.clear_enrollment_submission(&key).unwrap();
    }
}

/// Going back to an older version must not make what the newer one saved unreadable. An answer of
/// the service is read as strictly as before.
#[test]
fn members_added_by_a_newer_version_are_ignored_in_a_saved_request() {
    let device = DeviceKeypair::generate().unwrap();
    let mut enrollment = view(&device, false);
    enrollment.predecessor = Some(PredecessorView {
        device_id: "22".repeat(32),
        approval_generation: "1".into(),
        approval_fingerprint: "33".repeat(32),
    });
    enrollment.machine = Some(PairMachine {
        key_id: "machine".into(),
        ed25519_pubkey_hex: "44".repeat(32),
    });
    let mut saved = serde_json::to_value(PendingEnrollment {
        enrollment: enrollment.clone(),
        enrollment_token: "staged".into(),
        enrollment_token_issued_at_ms: Some(NOW),
        control_url: "http://127.0.0.1:9".into(),
        push_seal_pubkey_hex: None,
        join: false,
        add_computer_pin: None,
    })
    .unwrap();
    for place in [
        "",
        "/enrollment",
        "/enrollment/predecessor",
        "/enrollment/machine",
    ] {
        saved.pointer_mut(place).unwrap()["added_later"] = json!({"any": "thing"});
    }
    let read: PendingEnrollment = serde_json::from_value(saved.clone()).unwrap();
    assert_eq!(read.enrollment, enrollment);
    assert_eq!(read.enrollment_token, "staged");
    assert_eq!(read.enrollment_token_issued_at_ms, Some(NOW));
    assert!(serde_json::from_value::<EnrollmentView>(saved["enrollment"].clone()).is_err());

    let result: PairJoinResult = serde_json::from_value(
        json!({"enrollment_id": ENROLLMENT, "account": ACCOUNT, "state": "active", "added_later": 1}),
    )
    .unwrap();
    assert_eq!(result.state, PairJoinState::Active);
}

/// Once a person has approved the request, the service refuses every withdrawal, and the same
/// answer comes at every try. An app has to be able to tell the person what helps instead.
#[tokio::test]
async fn withdraw_says_that_the_request_was_approved_already() {
    timeout(Duration::from_secs(30), async {
        for (is_pair, refused_at_challenge) in [(true, false), (false, false), (false, true)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (client, store, mut approved) = pending_poll_fixture(&listener);
            approved.state = "active".into();
            approved.state_version = "2".into();
            let peer = tokio::spawn(async move {
                let path = format!("/v1/device/enrollments/{ENROLLMENT}");
                let challenge = format!("POST {path}/proof/challenge HTTP/1.1");
                let cancel = format!("POST {path}/cancel HTTP/1.1");
                let reply = possession_challenge(&approved, "withdraw");
                reply_enrollment_status(&listener, approved).await;
                let refused = if refused_at_challenge {
                    challenge
                } else {
                    exchange(&listener, &challenge, "staged", reply).await;
                    cancel
                };
                let refusal = json!({"error":"enrollment_already_active"});
                exchange_status(&listener, &refused, "staged", "409 Conflict", refusal).await;
            });
            let result = if is_pair {
                client.withdraw_pair().await
            } else {
                client.withdraw().await
            };
            peer.await.unwrap();
            assert!(
                matches!(result, Err(EnrollmentError::AlreadyActive)),
                "{result:?}"
            );
            assert!(
                store.read_pending().unwrap().is_some(),
                "the approved request must stay, so that it can be finished"
            );
        }
    })
    .await
    .unwrap();
}

/// The saved record of a half-finished sign-in is in the way of every other one until it is
/// completed. If its key is gone, nothing ever completes it, so the person can end it. A key store
/// that doesn't answer says nothing about the key, and a key that is there ends nothing either.
#[tokio::test]
async fn withdraw_ends_a_sign_in_only_if_its_key_is_certainly_gone() {
    for (key_store, gives_up) in [("gone", true), ("unreachable", false), ("present", false)] {
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let push = Arc::new(LimitedPush::new(1));
        let store = Arc::new(Memory::default());
        store.0.lock().unwrap().active = Some((token(&device, EXPIRY, "current"), pin()));
        let key = push.stage().unwrap().to_hex();
        store.mark_enrollment_submission(&key).unwrap();
        let pending = PendingEnrollment {
            enrollment: view(&device, false),
            enrollment_token: "staged".into(),
            enrollment_token_issued_at_ms: None,
            // Nothing listens there, so whatever asks the service fails.
            control_url: "http://127.0.0.1:9".into(),
            push_seal_pubkey_hex: Some(key.clone()),
            join: false,
            add_computer_pin: None,
        };
        store
            .write_pending(&serde_json::to_vec(&pending).unwrap())
            .unwrap();
        store.0.lock().unwrap().transition = Some(
            serde_json::to_vec(&json!({
                "credential": {"device_token": token(&device, EXPIRY, "next"),
                    "account_signing_key": pin()},
                "pending_enrollment_id": ENROLLMENT,
                "push_seal_pubkey_hex": key,
                "previous_push_seal_pubkey_hex": null,
            }))
            .unwrap(),
        );
        match key_store {
            "gone" => push.discard_staged(&key).unwrap(),
            "unreachable" => *push.unreachable.lock().unwrap() = true,
            _ => {}
        }
        let client = staged_enrollment_client(store.clone(), device, push.clone());
        if gives_up {
            assert!(matches!(
                client.saved_pending().await,
                Err(EnrollmentError::SealingKeyLost)
            ));
        }
        let error = client.withdraw().await.unwrap_err();
        let given_up = matches!(
            error,
            EnrollmentError::Terminal {
                reason: TerminalReason::Unconfirmed,
                ..
            }
        );
        assert_eq!(given_up, gives_up, "{key_store}: {error:?}");
        assert_eq!(
            store.read_transition().unwrap().is_none(),
            gives_up,
            "{key_store}"
        );
        assert_eq!(
            store.read_pending().unwrap().is_none(),
            gives_up,
            "{key_store}"
        );
        assert_eq!(
            store.uncertain_enrollment_keys().unwrap().is_empty(),
            gives_up
        );
        if gives_up {
            assert!(error.to_string().contains("remove this one there"));
            assert!(client.saved_pending().await.unwrap().is_none());
        }
    }
}

/// What only this answer had is no reason to give a request up without the service.
#[tokio::test]
async fn withdraw_keeps_a_request_that_the_service_cannot_answer_now() {
    timeout(Duration::from_secs(30), async {
        for status in [
            "429 Too Many Requests",
            "500 Internal Server Error",
            "503 Service Unavailable",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (client, store, _) = pending_poll_fixture(&listener);
            let peer = tokio::spawn(async move {
                let get = format!("GET /v1/device/enrollments/{ENROLLMENT} HTTP/1.1");
                let reply = json!({"error": "internal"});
                exchange_status(&listener, &get, "staged", status, reply).await;
            });
            let error = client.withdraw().await.unwrap_err();
            peer.await.unwrap();
            assert!(
                !matches!(error, EnrollmentError::Terminal { .. }),
                "{status}: {error:?}"
            );
            assert!(store.read_pending().unwrap().is_some(), "{status}");
        }
    })
    .await
    .unwrap();
}

async fn reply_enrollment_status(listener: &TcpListener, enrollment: EnrollmentView) {
    exchange(
        listener,
        &format!("GET /v1/device/enrollments/{ENROLLMENT} HTTP/1.1"),
        "staged",
        EnrollmentStatus {
            enrollment,
            retry_after_s: 1,
        },
    )
    .await;
}

fn assert_terminal<T>(
    result: Result<T, EnrollmentError>,
    expected_reason: TerminalReason,
    expected_message: &str,
) {
    let Err(error) = result else {
        panic!("expected terminal reason {expected_reason:?}, got success");
    };
    let display = error.to_string();
    let EnrollmentError::Terminal { reason, message } = error else {
        panic!("expected terminal error, got {error:?}");
    };
    assert_eq!(reason, expected_reason);
    assert_eq!(message, expected_message);
    assert_eq!(display, expected_message);
}

#[tokio::test]
async fn poll_refreshes_on_auth_failed() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, store, enrollment) = pending_poll_fixture(&listener);
        let peer = tokio::spawn(async move {
            let path = format!("/v1/device/enrollments/{ENROLLMENT}");
            let get = format!("GET {path} HTTP/1.1");
            exchange_status(
                &listener,
                &get,
                "staged",
                "401 Unauthorized",
                json!({"error":"auth_failed"}),
            )
            .await;
            let (_, request) = exchange(
                &listener,
                &format!("POST {path}/proof/challenge HTTP/1.1"),
                "staged",
                possession_challenge(&enrollment, "refresh"),
            )
            .await;
            assert_eq!(request, json!({"purpose":"refresh"}));
            let (_, proof) = exchange(
                &listener,
                &format!("POST {path}/refresh HTTP/1.1"),
                "staged",
                json!({"enrollment_token":"refreshed", "expires_at_ms":EXPIRY.to_string()}),
            )
            .await;
            assert_eq!(proof["challenge_id"], CHALLENGE);
            exchange(
                &listener,
                &get,
                "refreshed",
                EnrollmentStatus {
                    enrollment,
                    retry_after_s: 1,
                },
            )
            .await;
        });
        let result = client.poll(None, 0).await;
        assert!(matches!(
            result.unwrap(),
            Some(EnrollmentOutcome::Pending { poll_errors: 0, .. })
        ));
        peer.await.unwrap();
        let saved = store.read_pending().unwrap().unwrap();
        assert_eq!(
            PendingEnrollment::decode(&saved, false)
                .unwrap()
                .enrollment_token,
            "refreshed"
        );
    })
    .await
    .unwrap();
}

#[cfg(feature = "test-probes")]
#[tokio::test]
async fn pending_bearer_refreshes_at_six_days_without_an_expiry_refusal() {
    use cortexkit_fed_client::enrollment::test_probes::with_clock;
    use std::sync::atomic::{AtomicU64, Ordering};

    timeout(Duration::from_secs(30), async {
        const SIX_DAYS: u64 = 6 * 86_400_000;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, store, enrollment) = pending_poll_fixture(&listener);
        let mut pending =
            PendingEnrollment::decode(&store.read_pending().unwrap().unwrap(), false).unwrap();
        pending.enrollment_token_issued_at_ms = Some(NOW);
        store
            .write_pending(&serde_json::to_vec(&pending).unwrap())
            .unwrap();
        let clock = Arc::new(AtomicU64::new(NOW + SIX_DAYS - 1));
        let clock_for_client = clock.clone();
        let client = with_clock(client, move || clock_for_client.load(Ordering::SeqCst));
        let peer = tokio::spawn(async move {
            let path = format!("/v1/device/enrollments/{ENROLLMENT}");
            let get = format!("GET {path} HTTP/1.1");
            let status = EnrollmentStatus {
                enrollment: enrollment.clone(),
                retry_after_s: 1,
            };
            exchange(&listener, &get, "staged", &status).await;
            exchange(
                &listener,
                &format!("POST {path}/proof/challenge HTTP/1.1"),
                "staged",
                possession_challenge(&enrollment, "refresh"),
            )
            .await;
            exchange(
                &listener,
                &format!("POST {path}/refresh HTTP/1.1"),
                "staged",
                json!({"enrollment_token":"refreshed", "expires_at_ms":EXPIRY.to_string()}),
            )
            .await;
            exchange(&listener, &get, "refreshed", &status).await;
        });
        assert!(matches!(
            client.poll(None, 0).await.unwrap(),
            Some(EnrollmentOutcome::Pending { poll_errors: 0, .. })
        ));
        clock.store(NOW + SIX_DAYS, Ordering::SeqCst);
        let result = client.poll(None, 0).await;
        peer.await.unwrap();
        assert!(matches!(
            result.unwrap(),
            Some(EnrollmentOutcome::Pending { poll_errors: 0, .. })
        ));
        let saved =
            PendingEnrollment::decode(&store.read_pending().unwrap().unwrap(), false).unwrap();
        assert_eq!(saved.enrollment_token, "refreshed");
        assert_eq!(saved.enrollment_token_issued_at_ms, Some(NOW + SIX_DAYS));
    })
    .await
    .unwrap();
}

fn pending_poll_fixture(listener: &TcpListener) -> (EnrollmentClient, Arc<Memory>, EnrollmentView) {
    let device = Arc::new(DeviceKeypair::generate().unwrap());
    let enrollment = view(&device, false);
    let pending = PendingEnrollment {
        enrollment: enrollment.clone(),
        enrollment_token: "staged".into(),
        enrollment_token_issued_at_ms: None,
        control_url: format!("http://{}", listener.local_addr().unwrap()),
        push_seal_pubkey_hex: None,
        join: false,
        add_computer_pin: None,
    };
    let store = Arc::new(Memory::default());
    store.0.lock().unwrap().active = Some((token(&device, EXPIRY, "current"), pin()));
    store
        .write_pending(&serde_json::to_vec(&pending).unwrap())
        .unwrap();
    let client = client(store.clone(), device, false).with_insecure_http(true);
    (client, store, enrollment)
}

#[tokio::test]
async fn poll_preserves_pending_on_json_server_error() {
    assert_pending_preserved_on_transient_refusal(false).await;
}

/// The service adds a text to an unexpected fault (rdv-wire §3.6), and a proxy in front of it
/// answers with a page. Neither says anything about the request, so the device goes on waiting.
#[tokio::test]
async fn poll_keeps_waiting_whatever_a_passing_fault_says() {
    timeout(Duration::from_secs(30), async {
        let page = format!("<html>{}</html>", "bad gateway ".repeat(10_000));
        for (status, body, errors) in [
            (
                "500 Internal Server Error",
                r#"{"error":"internal","message":"internal"}"#,
                1,
            ),
            ("502 Bad Gateway", "<html>bad gateway</html>", 1),
            ("502 Bad Gateway", page.as_str(), 1),
            ("504 Gateway Timeout", "", 1),
            // The service is there and names the pause itself.
            ("429 Too Many Requests", "error code: 1015", 0),
            ("503 Service Unavailable", r#"{"error":7}"#, 0),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (client, store, _) = pending_poll_fixture(&listener);
            let saved = store.read_pending().unwrap();
            let reply = body.as_bytes().to_vec();
            let peer = tokio::spawn(async move {
                let get = format!("GET /v1/device/enrollments/{ENROLLMENT} HTTP/1.1");
                exchange_bytes(&listener, &get, "staged", status, &reply).await;
            });
            let result = client.poll(None, 0).await;
            peer.await.unwrap();
            assert!(
                matches!(&result, Ok(Some(EnrollmentOutcome::Pending { poll_errors, .. })) if *poll_errors == errors),
                "{status}: {:?}",
                result.err()
            );
            assert_eq!(store.read_pending().unwrap(), saved, "{status}");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn poll_preserves_pending_after_two_stale_collect_challenges() {
    assert_pending_preserved_on_transient_refusal(true).await;
}

async fn assert_pending_preserved_on_transient_refusal(stale_challenges: bool) {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let saved = serde_json::to_vec(&PendingEnrollment {
            enrollment: view(&device, false),
            enrollment_token: "staged".into(),
            enrollment_token_issued_at_ms: None,
            control_url: url,
            push_seal_pubkey_hex: None,
            join: false,
            add_computer_pin: None,
        })
        .unwrap();
        let ready = view(&device, true);
        let peer = tokio::spawn(async move {
            let path = format!("/v1/device/enrollments/{ENROLLMENT}");
            let get = format!("GET {path} HTTP/1.1");
            if !stale_challenges {
                exchange_status(
                    &listener,
                    &get,
                    "staged",
                    "500 Internal Server Error",
                    json!({"error":"internal"}),
                )
                .await;
                return;
            }
            exchange(
                &listener,
                &get,
                "staged",
                EnrollmentStatus {
                    enrollment: ready.clone(),
                    retry_after_s: 1,
                },
            )
            .await;
            for _ in 0..2 {
                exchange(
                    &listener,
                    &format!("POST {path}/proof/challenge HTTP/1.1"),
                    "staged",
                    possession_challenge(&ready, "collect"),
                )
                .await;
                exchange_status(
                    &listener,
                    &format!("POST {path}/collect HTTP/1.1"),
                    "staged",
                    "409 Conflict",
                    json!({"error":"challenge_expired"}),
                )
                .await;
            }
        });
        let store = Arc::new(Memory::default());
        {
            let mut state = store.0.lock().unwrap();
            state.pending = Some(saved.clone());
            state.active = Some((token(&device, EXPIRY, "current"), pin()));
        }
        let client = client(Arc::clone(&store), device, false).with_insecure_http(true);
        let result = client.poll(None, 0).await;
        peer.await.unwrap();
        assert_eq!(store.0.lock().unwrap().pending, Some(saved));
        assert!(matches!(
            result.unwrap(),
            Some(EnrollmentOutcome::Pending { poll_errors: 1, .. })
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn active_enrollment_installs_signed_snapshot_at_registry_occupancy_limit() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let bearer = token(&device, EXPIRY, "large-registry");
        let EnrollmentSuccess::Active(mut reply) = active_reply(bearer.clone()) else {
            unreachable!()
        };
        let candidates = [
            (CandidateKind::Lan, MAX_LAN_CANDIDATES),
            (CandidateKind::Public, MAX_PUBLIC_CANDIDATES),
            (CandidateKind::Relay, MAX_RELAY_CANDIDATES),
        ]
        .into_iter()
        .flat_map(|(kind, cap)| {
            (1..=cap).map(move |i| Candidate {
                kind,
                provenance: if kind == CandidateKind::Public {
                    CandidateProvenance::Observed
                } else {
                    CandidateProvenance::SelfReported
                },
                addr: match kind {
                    CandidateKind::Lan => {
                        Some(format!("[fd12:3456:789a:bcde:1234:5678:abcd:{i:x}]:65535"))
                    }
                    CandidateKind::Public => {
                        Some(format!("[2600:3456:789a:bcde:1234:5678:abcd:{i:x}]:65535"))
                    }
                    CandidateKind::Relay => None,
                },
                generation: DecimalString::from(i as u64),
                observed_at_ms: DecimalString::from(NOW),
                expires_at_ms: DecimalString::from(EXPIRY),
            })
        })
        .collect::<Vec<_>>();
        let devices = (0..MAX_REGISTRY_DEVICES)
            .map(|i| {
                let device = DeviceKeypair::generate().unwrap();
                RegistryRow {
                    x25519_pubkey_hex: device.public().to_hex(),
                    ed25519_pubkey_hex: device
                        .require_cloud_signing_key()
                        .unwrap()
                        .public_key_hex(),
                    name: format!("Computer {i}"),
                    platform: "linux".into(),
                    capabilities: vec!["fed-serve".into()],
                    candidates: candidates.clone(),
                    last_seen_ms: DecimalString::from(NOW),
                    online: true,
                    reenrolled_after_tombstone: false,
                    enrollment_id: String::new(),
                    supersession_generation: None,
                }
            })
            .collect();
        let key = AccountSigningKeyPair::from_seed("account-key", [7; 32]);
        reply.registry_snapshot = SignedEnvelope::sign(
            SignedPayload::RegistrySnapshot(RegistrySnapshot {
                devices,
                server_seq: DecimalString::from(1),
            }),
            &key,
        )
        .unwrap()
        .to_raw()
        .unwrap();
        // The HTTP snapshot carries no server sequence or cursor.
        reply
            .registry_snapshot
            .payload
            .as_object_mut()
            .unwrap()
            .remove("server_seq");
        reply.registry_snapshot.sig_hex = key.sign_value(&reply.registry_snapshot.payload).unwrap();
        let reply = EnrollmentSuccess::Active(reply);
        assert!(serde_json::to_vec(&reply).unwrap().len() > 64 * 1024);
        let peer = tokio::spawn(async move {
            exchange(
                &listener,
                "POST /v1/device/enroll/challenge HTTP/1.1",
                "human",
                ChallengeBody {
                    challenge_id: CHALLENGE.into(),
                    nonce: NONCE.into(),
                    server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                    expires_at_ms: DecimalString::from(EXPIRY),
                },
            )
            .await;
            exchange(&listener, "POST /v1/device/enroll HTTP/1.1", "human", reply).await;
        });
        let store = Arc::new(Memory::default());
        let client = client(Arc::clone(&store), device, false).with_insecure_http(true);
        assert!(matches!(
            client.start(start_params(url, ACCOUNT)).await.unwrap(),
            EnrollmentOutcome::Active { .. }
        ));
        peer.await.unwrap();
        assert_eq!(store.renewal_token().unwrap(), bearer);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn active_reply_must_match_the_enrollment_account_and_device_before_writing() {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let unrelated_device = DeviceKeypair::generate().unwrap();
        for immediate in [true, false] {
            for reply in [
                token_for(CHALLENGE, &device, EXPIRY, "different-account"),
                token(&unrelated_device, EXPIRY, "different-device"),
            ] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("http://{}", listener.local_addr().unwrap());
                let peer = tokio::spawn(app_rendezvous(listener, device.clone(), immediate, reply));
                let store = Arc::new(Memory::default());
                let client = client(store.clone(), device.clone(), false).with_insecure_http(true);
                let start = client.start(start_params(url, ACCOUNT)).await;
                let before = store.0.lock().unwrap().pending.clone();
                let result = if immediate {
                    start.map(Some)
                } else {
                    assert!(matches!(start.unwrap(), EnrollmentOutcome::Pending { .. }));
                    client.poll(None, 0).await
                };
                peer.await.unwrap();
                assert!(matches!(
                    result,
                    Err(EnrollmentError::ActiveCredentialMismatch)
                ));
                let state = store.0.lock().unwrap();
                assert!(state.active.is_none());
                assert!(state.transition.is_none());
                assert!(state.events.is_empty());
                assert_eq!(state.pending, before);
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn immediate_active_reply_can_complete_an_explicit_account_switch() {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let switched = token_for(CHALLENGE, &device, EXPIRY, "switched-account");
        let peer = tokio::spawn(app_rendezvous(
            listener,
            device.clone(),
            true,
            switched.clone(),
        ));
        let store = Arc::new(Memory::default());
        store.0.lock().unwrap().active = Some((
            token(&device, EXPIRY, "old-account"),
            AccountSigningKeyPair::from_seed("old-pin", [2; 32]).pin(),
        ));
        let client = client(store.clone(), device, false).with_insecure_http(true);
        assert!(matches!(
            client.start(start_params(url, CHALLENGE)).await.unwrap(),
            EnrollmentOutcome::Active { .. }
        ));
        peer.await.unwrap();
        assert_eq!(store.0.lock().unwrap().active, Some((switched, pin())));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn enrollment_start_and_poll_recover_a_saved_install_first() {
    for starting in [true, false] {
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let installed = token(&device, EXPIRY, "recovered-token");
        let store = Arc::new(Memory::default());
        let journal = json!({"credential":{"device_token":installed,"account_signing_key":pin()}});
        store.0.lock().unwrap().transition = Some(serde_json::to_vec(&journal).unwrap());
        let client = client(store.clone(), device, false);
        if starting {
            assert!(client
                .start(start_params("not a URL".into(), ACCOUNT))
                .await
                .is_err());
        } else {
            assert!(client.poll(None, 0).await.unwrap().is_none());
        }
        let state = store.0.lock().unwrap();
        assert_eq!(state.active, Some((installed, pin())));
        assert!(state.transition.is_none());
    }
}

/// The sign-in was collected before the crash. A saved request that can't be read must not keep it
/// from being installed, and stays for the person to cancel, because it may be another one.
#[tokio::test]
async fn an_unreadable_request_does_not_stop_a_saved_install() {
    let device = Arc::new(DeviceKeypair::generate().unwrap());
    let installed = token(&device, EXPIRY, "recovered-token");
    let store = Arc::new(Memory::default());
    let journal = json!({
        "credential": {"device_token": installed, "account_signing_key": pin()},
        "pending_enrollment_id": ENROLLMENT,
    });
    store.0.lock().unwrap().transition = Some(serde_json::to_vec(&journal).unwrap());
    store.write_pending(b"{}").unwrap();
    let client = client(store.clone(), device, false);
    client.recover().await.unwrap();
    assert_eq!(store.renewal_token().unwrap(), installed);
    assert!(store.0.lock().unwrap().transition.is_none());
    assert_eq!(store.read_pending().unwrap().as_deref(), Some(&b"{}"[..]));
}

#[tokio::test]
async fn cancelled_install_keeps_writer_reserved_until_journal_deletion() {
    let store = Arc::new(Memory::default());
    let device = Arc::new(DeviceKeypair::generate().unwrap());
    let client = Arc::new(client(Arc::clone(&store), Arc::clone(&device), false));
    let first = token(&device, EXPIRY, "first");
    let second = token(&device, EXPIRY, "second");
    let (entered, deleting) = oneshot::channel();
    let (resume, release) = oneshot::channel();
    store.0.lock().unwrap().pause_delete = Some((entered, release));
    let install = |bearer| {
        let client = Arc::clone(&client);
        tokio::spawn(async move {
            let EnrollmentSuccess::Active(reply) = active_reply(bearer) else {
                unreachable!()
            };
            client.install(reply.into_credential_response(), None).await
        })
    };
    let pending = install(first.clone());
    timeout(Duration::from_secs(30), deleting)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(store.renewal_token().unwrap(), first);
    pending.abort();
    assert!(pending.await.unwrap_err().is_cancelled());

    let mut pending = install(second.clone());
    let premature = timeout(Duration::from_millis(100), &mut pending).await;
    resume.send(()).unwrap();
    assert!(
        premature.is_err(),
        "second journal worker ran before the first released its writer reservation: {premature:?}"
    );
    timeout(Duration::from_secs(30), pending)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(store.renewal_token().unwrap(), second);
    assert!(store.0.lock().unwrap().transition.is_none());
}

#[tokio::test]
async fn journal_recovery_refuses_keyless_computer_and_replays_callosum_order() {
    let store = Arc::new(Memory::default());
    let device = Arc::new(DeviceKeypair::generate().unwrap());
    let client = client(store.clone(), device.clone(), true);
    let old_token = token(&device, NOW, "previous");
    let new_token = token(&device, EXPIRY, "confirmed");
    let previous = PublicKey::from_hex(&"11".repeat(32)).unwrap();
    let staged = PublicKey::from_hex(&"22".repeat(32)).unwrap();
    let mut journal = json!({
        "previous_push_seal_pubkey_hex":previous.to_hex(),
        "credential":{"device_token":new_token, "account_signing_key":pin(), "device_joined":[], "acked_device_fingerprints":[], "tombstones":[]},
    });
    {
        let mut state = store.0.lock().unwrap();
        state.active = Some((old_token.clone(), pin()));
        state.active_key = Some(previous);
        state.staged_key = Some(staged);
    }
    for invalid_key in [None, Some(json!(23))] {
        let mut bad = journal.clone();
        if let Some(key) = invalid_key {
            bad["push_seal_pubkey_hex"] = key;
        }
        let raw = serde_json::to_vec(&bad).unwrap();
        store.0.lock().unwrap().transition = Some(raw.clone());
        assert!(matches!(
            client.recover().await,
            Err(EnrollmentError::Invalid(_))
        ));
        let state = store.0.lock().unwrap();
        assert_eq!(state.active, Some((old_token.clone(), pin())));
        assert_eq!(state.active_key, Some(previous));
        assert_eq!(state.transition.as_deref(), Some(raw.as_slice()));
        assert!(
            state.events.is_empty(),
            "no key lookup or pin read before key validation"
        );
    }
    journal["push_seal_pubkey_hex"] = json!(staged.to_hex());
    store.0.lock().unwrap().transition = Some(serde_json::to_vec(&journal).unwrap());
    client.recover().await.unwrap();
    let state = store.0.lock().unwrap();
    assert_eq!(state.active, Some((new_token, pin())));
    assert_eq!(state.active_key, Some(staged));
    assert!(state.transition.is_none());
    assert_eq!(
        state.events,
        [
            "find staged key",
            "read pin",
            "demote key",
            "publish sign-in",
            "activate key",
            "prune to new and previous",
            "delete journal"
        ]
    );
}

struct Clock;
impl RenewalClock for Clock {
    fn now_ms(&self) -> u64 {
        NOW
    }
}

type DuringRenew = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);
struct ScriptedRenewal {
    old: String,
    replacement: String,
    requests: Mutex<Vec<String>>,
    during_proof: Mutex<Option<DuringRenew>>,
}

#[async_trait]
impl RenewalHttp for ScriptedRenewal {
    async fn post(
        &self,
        url: &str,
        bearer: &str,
        body: Option<RenewRequest>,
    ) -> Result<HttpReply, TransportFailure> {
        assert_eq!(bearer, self.old);
        self.requests.lock().unwrap().push(url.to_owned());
        let body = if let Some(proof) = body {
            assert_eq!(proof.challenge_id, CHALLENGE);
            let hook = self.during_proof.lock().unwrap().take();
            if let Some((arrived, resume)) = hook {
                arrived.send(()).unwrap();
                resume.await.unwrap();
            }
            json!({"device_token": self.replacement, "token_expires_at_ms":EXPIRY.to_string()})
        } else {
            json!({"challenge_id":CHALLENGE,"nonce":NONCE,"expires_at_ms":(NOW+300_000).to_string()})
        };
        Ok(HttpReply {
            status: 200,
            retry_after_s: None,
            body: serde_json::to_vec(&body).unwrap(),
        })
    }
}

fn renewal(store: &Arc<Memory>, device: &Arc<DeviceKeypair>) -> (Renewal, Arc<ScriptedRenewal>) {
    let old = token(device, NOW, "old");
    store.0.lock().unwrap().active = Some((old.clone(), pin()));
    let script = Arc::new(ScriptedRenewal {
        old,
        replacement: token(device, EXPIRY, "new"),
        requests: Mutex::default(),
        during_proof: Mutex::default(),
    });
    (
        Renewal::new(
            store.clone(),
            device.clone(),
            device.clone(),
            "wss://rdv.example/v1/ws",
            script.clone(),
            Arc::new(Clock),
        ),
        script,
    )
}

#[tokio::test]
async fn renewal_race_login_during_http_refuses_stale_replacement() {
    let store = Arc::new(Memory::default());
    let device = Arc::new(DeviceKeypair::generate().unwrap());
    let (renewal, cloud) = renewal(&store, &device);
    let (arrived, wait) = tokio::sync::oneshot::channel();
    let (resume, ready) = tokio::sync::oneshot::channel();
    *cloud.during_proof.lock().unwrap() = Some((arrived, ready));
    let checking = tokio::spawn(async move { renewal.check(true).await });
    tokio::time::timeout(std::time::Duration::from_secs(30), wait)
        .await
        .unwrap()
        .unwrap();
    let login = token(&device, EXPIRY + 1000, "login");
    let login_pin = AccountSigningKeyPair::from_seed("new-pin", [8; 32]).pin();
    store
        .publish_sign_in(login.clone(), login_pin.clone())
        .unwrap();
    resume.send(()).unwrap();
    assert!(matches!(checking.await.unwrap(), CheckOutcome::RetryAt(_)));
    let state = store.0.lock().unwrap();
    assert_eq!(state.active, Some((login, login_pin)));
    assert!(state.renew_writes.is_empty());
    assert_eq!(cloud.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn renewal_race_retries_exact_failed_persist_without_second_exchange() {
    let store = Arc::new(Memory::default());
    let device = Arc::new(DeviceKeypair::generate().unwrap());
    let (renewal, cloud) = renewal(&store, &device);
    store.0.lock().unwrap().fail_one_renewal_write = true;
    assert!(matches!(
        renewal.check(true).await,
        CheckOutcome::RetryAt(_)
    ));
    {
        let state = store.0.lock().unwrap();
        assert_eq!(state.active.as_ref().unwrap().0, cloud.old);
        assert_eq!(
            state.failed_replacement.as_deref(),
            Some(cloud.replacement.as_str())
        );
    }
    assert_eq!(renewal.check(true).await, CheckOutcome::Usable);
    let state = store.0.lock().unwrap();
    assert_eq!(state.active, Some((cloud.replacement.clone(), pin())));
    assert_eq!(
        state.renew_writes,
        [cloud.replacement.clone(), cloud.replacement.clone()]
    );
    assert_eq!(
        *cloud.requests.lock().unwrap(),
        [
            "https://rdv.example/v1/device/token/renew/challenge",
            "https://rdv.example/v1/device/token/renew"
        ]
    );
}

struct MissingSigner;
impl fed_core::identity::CloudSigner for MissingSigner {
    fn public_key(&self) -> Result<fed_core::identity::Ed25519Public, ProviderError> {
        Err(ProviderError::MissingSigner)
    }
    fn sign(&self, _message: &[u8]) -> Result<fed_core::identity::Signature, ProviderError> {
        panic!("enrollment must refuse before building the proof")
    }
}

#[tokio::test]
async fn enrollment_refuses_missing_signer_before_staging_or_network() {
    let store = Arc::new(Memory::default());
    let device = Arc::new(DeviceKeypair::generate().unwrap());
    let client = EnrollmentClient::new(
        store.clone(),
        store.clone(),
        device,
        Arc::new(MissingSigner),
        Some(store),
    )
    .with_insecure_http(true);
    let result = client
        .start(StartEnrollment {
            control_url: "http://127.0.0.1:1".into(),
            account_id: ACCOUNT.into(),
            account_token: "human".into(),
            device_name: "Device".into(),
            platform: "example-os".into(),
            capabilities: vec![],
            signin_context: None,
            dev_operator_secret: None,
        })
        .await;
    assert!(matches!(
        result,
        Err(EnrollmentError::Provider(ProviderError::MissingSigner))
    ));
}

#[test]
fn credential_pin_digest_uses_documented_length_prefixes() {
    let pin = AccountSigningKeyPin {
        key_id: "pin".into(),
        ed25519_pubkey_hex: "11".repeat(32),
    };
    assert_eq!(
        cortexkit_fed_client::credential_pin_digest("account", &pin),
        "543c0852602d3d53ba36eaa0805ab1f49ca9e604aab658377783c695941a5b3d"
    );
}

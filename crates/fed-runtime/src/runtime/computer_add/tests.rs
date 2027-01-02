use std::sync::Mutex as StdMutex;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fed_core::{
    identity::DeviceKeypair,
    profile::{Profile, RendezvousConfig},
    rdv::device_approval::{
        AddComputerTranscript, Challenge, PairApprovalFingerprint, PairMetadata,
    },
};
use fed_store::store::ApprovalState;
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

use super::*;

const ACCOUNT: &str = "01J00000000000000000000001";
const REQUEST: &str = "01J00000000000000000000002";
const CHALLENGE: &str = "01J00000000000000000000003";
const GUARD: Duration = Duration::from_secs(30);

fn about() -> exchange::AboutNewComputer {
    let node = DeviceKeypair::generate().unwrap();
    let machine = DeviceKeypair::generate().unwrap();
    exchange::AboutNewComputer {
        device_key: node.public().to_hex(),
        ed25519: node.cloud_signing_public_hex().unwrap(),
        machine_key: machine.cloud_signing_public_hex().unwrap(),
        machine_id: "77".repeat(16),
        name: "North Studio".into(),
        platform: exchange::Platform::Macos,
        member: None,
    }
}

pub(crate) fn question_samples(name: &str) -> Vec<Question> {
    let mut about = about();
    about.name = name.into();
    let mut review = Review {
        about,
        network: cloud::Network::Same.into(),
        computers: Vec::new(),
        replaces: None,
    };
    let same = words::question(&review);
    review.network.kind = NetworkKind::Other;
    review.replaces = Some(Computer {
        paired: exchange::PairedComputer {
            device_key: "99".repeat(32),
            machine_id: "77".repeat(16),
            name: name.into(),
        },
        generation: 1,
        introduction: None,
    });
    let other = words::question(&review);
    assert!(other.english().chars().count() <= 200);
    let computer = |byte: &str| Computer {
        paired: exchange::PairedComputer {
            device_key: byte.repeat(32),
            machine_id: byte.repeat(16),
            name: "Another computer".into(),
        },
        generation: 1,
        introduction: None,
    };
    review.computers.push(computer("22"));
    let one = words::question(&review);
    review.computers.push(computer("33"));
    let several = words::question(&review);
    review.computers.resize(50, computer("44"));
    let maximum = words::question(&review);
    vec![same, other, one, several, maximum]
}

struct Script {
    new: Option<exchange::NewComputer>,
    pending: Option<exchange::AwaitDecision>,
    m0: Vec<u8>,
    messages: HashMap<u8, Vec<u8>>,
    answers: HashMap<u8, Vec<u8>>,
    about: exchange::AboutNewComputer,
    approver: String,
    expires: u64,
    fail_once: Vec<&'static str>,
    approved: Option<Value>,
    approve_bytes: Vec<Vec<u8>>,
    decline_count: usize,
    network_other: bool,
    withhold: Option<u8>,
    ended: bool,
    challenge_error: Option<(u16, &'static str)>,
    offered: Option<bool>,
    cancel_gate: Option<Arc<tokio::sync::Notify>>,
    cancel_calls: usize,
    list_calls: usize,
}

impl Script {
    fn new(
        approver: String,
        about: exchange::AboutNewComputer,
        network_other: bool,
    ) -> (Self, String) {
        let (new, m0) = exchange::NewComputer::start(REQUEST).unwrap();
        let code = new.code("4711").unwrap().typed.as_str().to_owned();
        (
            Self {
                new: Some(new),
                pending: None,
                m0,
                messages: HashMap::new(),
                answers: HashMap::new(),
                about,
                approver,
                expires: now_ms() + 600_000,
                fail_once: Vec::new(),
                approved: None,
                approve_bytes: Vec::new(),
                decline_count: 0,
                network_other,
                withhold: None,
                ended: false,
                challenge_error: None,
                offered: Some(true),
                cancel_gate: None,
                cancel_calls: 0,
                list_calls: 0,
            },
            code,
        )
    }

    fn challenge(&self, cancel: bool) -> Value {
        let about = &self.about;
        let action = if cancel { "cancel" } else { "approve" };
        let network = if self.network_other { "other" } else { "same" };
        let m0_sha256 = hex::encode(Sha256::digest(&self.m0));
        let fingerprint = PairApprovalFingerprint::new(
            about.machine_key.parse().unwrap(),
            about.device_key.parse().unwrap(),
            about.ed25519.parse().unwrap(),
        )
        .unwrap()
        .approval_fingerprint_hex();
        let metadata = PairMetadata::new(&about.name, "macos", None, Vec::new()).unwrap();
        let nonce = URL_SAFE_NO_PAD.encode([7; 32]);
        let expires = self.expires.to_string();
        let decision = AddComputerTranscript {
            action: serde_json::from_value(json!(action)).unwrap(),
            account: ACCOUNT.parse().unwrap(),
            lifecycle_generation: "3".parse().unwrap(),
            request_id: REQUEST.parse().unwrap(),
            m0_sha256: m0_sha256.parse().unwrap(),
            target_approval_fingerprint: fingerprint.parse().unwrap(),
            metadata_sha256: metadata.sha256_hex().parse().unwrap(),
            network: serde_json::from_value(json!(network)).unwrap(),
            approver_device_id: self.approver.parse().unwrap(),
            approver_generation: "2".parse().unwrap(),
            challenge: Challenge {
                id: CHALLENGE.parse().unwrap(),
                nonce: nonce.parse().unwrap(),
                expires_at_ms: expires.parse().unwrap(),
            },
        }
        .build();
        json!({
            "action": action, "account": ACCOUNT, "lifecycle_generation": "3", "request_id": REQUEST,
            "m0_sha256": m0_sha256, "target_approval_fingerprint": fingerprint,
            "name": about.name, "platform": "macos", "network": network,
            "wait_ms": if self.network_other { "600000" } else { "0" }, "actor_key_id": "-",
            "approver_device_id": self.approver, "approver_generation": "2", "challenge_id": CHALLENGE,
            "nonce": nonce, "expires_at_ms": expires, "transcript": decision.as_str(),
        })
    }

    fn reply(&mut self, route: &str, body: &[u8]) -> Option<(u16, &'static str, Value)> {
        let input: Value = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(body).unwrap()
        };
        let route = route.replace(REQUEST, "request");
        let route = route
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        let (label, response) = match route.as_str() {
            "GET /v1/device/record" => {
                return Some(match self.offered {
                    Some(true) => (200, "CK-Account-Features: add-computer\r\n", json!({})),
                    Some(false) => (200, "", json!({})),
                    None => (503, "", json!({"error":"approval_unavailable"})),
                });
            }
            "GET /v1/device/adds" => {
                self.list_calls += 1;
                (
                    "list",
                    json!({"adds": self.approved.iter().collect::<Vec<_>>()}),
                )
            }
            "POST /v1/device/adds/take" if input["find"] == "4711" => (
                "take",
                json!({
                    "request_id": REQUEST, "expires_at_ms": self.expires.to_string(), "m0": URL_SAFE_NO_PAD.encode(&self.m0),
                }),
            ),
            "POST /v1/device/adds/take" => {
                return Some((404, "", json!({"error":"add_not_found"})))
            }
            "POST /v1/device/adds/request/messages" => {
                let n = input["n"].as_u64().unwrap() as u8;
                if let Some(sent) = self.messages.get(&n) {
                    assert_eq!(sent, body);
                } else {
                    self.messages.insert(n, body.to_owned());
                    let message = URL_SAFE_NO_PAD
                        .decode(input["body"].as_str().unwrap())
                        .unwrap();
                    match n {
                        1 => match self.new.take().unwrap().answer(&message, &self.about) {
                            Ok((pending, answer)) => {
                                self.pending = Some(pending);
                                self.answers.insert(2, answer);
                            }
                            Err(_) => self.ended = true,
                        },
                        3 => {
                            if let exchange::Decided::Add(approval, pending) =
                                self.pending.take().unwrap().read(&message).unwrap()
                            {
                                assert_eq!(
                                    approval.effective_after_ms,
                                    if self.network_other { 600_000 } else { 0 }
                                );
                                assert_eq!(approval.account.id, ACCOUNT);
                                self.answers.insert(4, pending.stored());
                            }
                        }
                        _ => panic!("unexpected message number"),
                    }
                }
                (if n == 1 { "m1" } else { "m3" }, json!({"n": n}))
            }
            "GET /v1/device/adds/request?after=0&wait_s=20"
            | "GET /v1/device/adds/request?after=2&wait_s=20" => {
                let n = if route.contains("after=0") { 2 } else { 4 };
                let messages = self
                    .answers
                    .get(&n)
                    .filter(|_| self.withhold != Some(n))
                    .map(|body| json!({"n": n, "body": URL_SAFE_NO_PAD.encode(body)}));
                (
                    "read",
                    json!({
                        "request_id": REQUEST, "state": if self.ended { "ended" } else { "taken" }, "expires_at_ms": self.expires.to_string(),
                        "messages": messages.iter().collect::<Vec<_>>(),
                        "network": if self.network_other {json!({"kind":"other","city":"Pine Lake","country":"CA"})} else {json!({"kind":"same"})},
                    }),
                )
            }
            "POST /v1/device/adds/request/challenge" if self.challenge_error.is_some() => {
                let (status, error) = self.challenge_error.unwrap();
                return Some((status, "", json!({"error": error})));
            }
            "POST /v1/device/adds/request/challenge" => {
                ("challenge", self.challenge(input["action"] == "cancel"))
            }
            "POST /v1/device/adds/request/approve" => {
                assert!(self.answers.contains_key(&4));
                assert_eq!(input["challenge_id"], CHALLENGE);
                self.approve_bytes.push(body.to_owned());
                let approved = self.approved.get_or_insert_with(|| {
                    let now = now_ms();
                    json!({
                        "request_id": REQUEST, "account": ACCOUNT, "device_id": self.about.device_key,
                        "name": self.about.name, "platform": "macos", "network": if self.network_other { "other" } else { "same" },
                        "state": if self.network_other { "waiting" } else { "ready" },
                        "approved_at_ms": now.to_string(), "works_at_ms": (now + if self.network_other { 600_000 } else { 0 }).to_string(),
                        "approved_by": { "device_id": self.approver, "name": "Approver" },
                    })
                });
                ("approve", json!({"add": approved}))
            }
            "POST /v1/device/adds/request/decline" => {
                self.decline_count += 1;
                return Some((204, "", Value::Null));
            }
            "POST /v1/device/adds/request/cancel" => {
                let add = self.approved.as_mut().unwrap();
                add["state"] = json!("cancelled");
                ("cancel", json!({"add": add}))
            }
            _ => panic!("unexpected fixture route {route}"),
        };
        if let Some(index) = self.fail_once.iter().position(|name| *name == label) {
            self.fail_once.remove(index);
            return None;
        }
        Some((200, "", response))
    }
}

async fn reply(stream: TcpStream, script: Arc<StdMutex<Script>>) {
    let mut io = BufReader::new(stream);
    let mut route = String::new();
    if io.read_line(&mut route).await.unwrap() == 0 {
        return;
    }
    let mut size = 0;
    loop {
        let mut line = String::new();
        io.read_line(&mut line).await.unwrap();
        if line == "\r\n" {
            break;
        }
        if let Some(count) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            size = count.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; size];
    io.read_exact(&mut body).await.unwrap();
    if route.starts_with(&format!("POST /v1/device/adds/{REQUEST}/cancel ")) {
        let gate = {
            let mut script = script.lock().unwrap();
            script.cancel_calls += 1;
            script.cancel_gate.clone()
        };
        if let Some(gate) = gate {
            gate.notified().await;
        }
    }
    let answer = script.lock().unwrap().reply(&route, &body);
    let Some((status, headers, json)) = answer else {
        return;
    };
    let payload = if status == 204 {
        String::new()
    } else {
        json.to_string()
    };
    let answer = format!("HTTP/1.1 {status} Answer\r\n{headers}Content-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{payload}", payload.len());
    io.get_mut().write_all(answer.as_bytes()).await.unwrap();
}

fn test_result<T>(result: Result<T>) -> T {
    result.unwrap_or_else(|error| panic!("test was refused: {:?}", error.outcome()))
}

async fn wait_for(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(GUARD, async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected progress");
}

struct Rig {
    fixture: crate::fixture::Fixture,
    runtime: Arc<RendezvousRuntime>,
    secrets: Arc<SecretSource>,
    script: Arc<StdMutex<Script>>,
    server: tokio::task::JoinHandle<()>,
    code: String,
}

impl Rig {
    async fn start(other: bool) -> Self {
        let fixture = crate::fixture::Fixture::new();
        let keypair = Arc::new(DeviceKeypair::generate().unwrap());
        let secrets = Arc::new(SecretSource::from_keypair(
            Arc::clone(&keypair),
            fixture.store.clone(),
        ));
        secrets
            .initialize_credential(&fixture.dir.join("approver.json"))
            .unwrap();
        let token = URL_SAFE_NO_PAD.encode(json!({
            "account_id": ACCOUNT, "x25519_pubkey_hex": keypair.public().to_hex(), "token_id": "test",
            "token_version": "1", "expires_at_ms": "4102444800000",
        }).to_string());
        secrets
            .publish_sign_in(
                format!("{token}.fixture"),
                fed_core::rdv::AccountSigningKeyPin {
                    key_id: "account-key".into(),
                    ed25519_pubkey_hex: "11".repeat(32),
                },
            )
            .unwrap();
        fixture
            .store
            .record_machine_id(&subc_protocol::MachineId::parse(&"55".repeat(16)).unwrap())
            .unwrap();
        let (script, code) = Script::new(keypair.public().to_hex(), about(), other);
        let script = Arc::new(StdMutex::new(script));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = RendezvousConfig::for_service(
            &format!("http://{}", listener.local_addr().unwrap()),
            true,
        )
        .unwrap();
        let mut profile = Profile::parse("{}", keypair.public()).unwrap();
        profile.rendezvous = Some(config);
        let mut shared = fixture.removal_other_shared(profile);
        let contents = Arc::get_mut(&mut shared).unwrap();
        contents.keypair = keypair;
        contents.secrets = std::sync::OnceLock::from(secrets.clone());
        let (_, _, runtime) = super::super::build_runtimes_with_control(shared);
        let handler = script.clone();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(reply(stream, handler.clone()));
            }
        });
        Self {
            fixture,
            runtime,
            secrets,
            script,
            server,
            code,
        }
    }

    fn hub(&self) -> Arc<Hub> {
        self.fixture
            .store
            .management_signals
            .account_adds
            .connected(ACCOUNT, true);
        Hub::start(
            self.runtime.clone(),
            self.secrets.clone(),
            CancellationToken::new(),
        )
    }

    async fn open(&self, hub: &Hub) -> Row {
        test_result(
            hub.open(OpenParams {
                code: self.code.clone(),
            })
            .await,
        )
    }

    fn saved(&self, hub: &Hub) -> Option<(ComputerAddJournal, Saved)> {
        hub.find(&test_result(hub.enrolled()), REQUEST).ok()
    }

    fn offer_from_another_device(&self) {
        let another = DeviceKeypair::generate().unwrap().public().to_hex();
        let mut script = self.script.lock().unwrap();
        let now = now_ms().to_string();
        script.approved = Some(json!({
            "request_id": REQUEST, "account": ACCOUNT, "device_id": script.about.device_key,
            "name": script.about.name, "platform": "macos", "network": "same", "state": "ready",
            "approved_at_ms": now, "works_at_ms": now,
            "approved_by": { "device_id": another, "name": "Other computer" },
        }));
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn input(network: NetworkKind) -> ConfirmParams {
    ConfirmParams {
        request: REQUEST.into(),
        network,
        computers: Vec::new(),
        replaces: None,
    }
}

#[tokio::test]
async fn granting_the_approval_introduces_the_second_computer_without_more_account_news() {
    use fed_core::introduce::State;
    use fed_core::rdv::{RegistryRow, FED_SERVE_CAPABILITY};
    use fed_store::store::{
        introduce_test_support::{code_outcome_in, code_window_in, machine, Rig as StoreRig},
        CpairGrantOutcome, PairingAllows, ReceivedId,
    };

    let rig = Rig::start(false).await;
    let store = rig.fixture.store.as_ref();
    let own = rig.runtime.shared.keypair.public();
    let second = StoreRig::new(&[own]);
    let other = second.own();
    let registry_row =
        |key: PublicKey, ed25519: String, name: String, enrollment: &str| RegistryRow {
            x25519_pubkey_hex: key.to_hex(),
            ed25519_pubkey_hex: ed25519,
            name,
            platform: "macos".into(),
            capabilities: vec![FED_SERVE_CAPABILITY.into()],
            candidates: Vec::new(),
            last_seen_ms: now_ms().into(),
            online: false,
            reenrolled_after_tombstone: false,
            enrollment_id: enrollment.into(),
            supersession_generation: None,
        };
    let list_device = |store: &FedStore, key, seq, row: &RegistryRow| {
        let binding = store.qr_account_binding().unwrap().unwrap();
        store
            .rdv_apply_authoritative_registry_row_bound(
                (key, &row.candidates, None, None, false),
                seq,
                Some(&row.platform),
                Some(&row.name),
                Some(&binding),
                Some(&row.ed25519_pubkey_hex),
                Some(row),
            )
            .unwrap();
    };
    let allows = PairingAllows {
        introductions: true,
        ..PairingAllows::default()
    };
    let generation = second.pair_by_code(own, &machine(0x55), allows);
    rig.fixture.seed(&[]);
    list_device(
        store,
        other,
        2,
        &registry_row(
            other,
            DeviceKeypair::generate()
                .unwrap()
                .cloud_signing_public_hex()
                .unwrap(),
            "Second computer".into(),
            "01J00000000000000000000004",
        ),
    );
    let window = code_window_in(store, own, other);
    assert_eq!(
        code_outcome_in(store, own, &window, &machine(0x66), allows),
        CpairGrantOutcome::Granted
    );

    let about = rig.script.lock().unwrap().about.clone();
    let new = PublicKey::from_hex(&about.device_key).unwrap();
    let hub = rig.hub();
    assert!(rig.open(&hub).await.step == Step::Asking);
    test_result(
        hub.confirm(
            ConfirmParams {
                computers: vec![other.fingerprint()],
                ..input(NetworkKind::Same)
            },
            std::future::pending(),
            |_| async { Ok(()) },
        )
        .await,
    );
    wait_for(|| {
        rig.saved(&hub)
            .is_some_and(|(_, saved)| matches!(saved.work, Work::Introduce(_)))
    })
    .await;

    // Both computers see the joined device with no LAN candidates yet.
    let row = registry_row(new, about.ed25519, about.name, REQUEST);
    for store in [store, second.store()] {
        list_device(store, new, 3, &row);
    }
    rig.script.lock().unwrap().approved.as_mut().unwrap()["state"] = json!("joined");
    store.management_signals.account_adds.changed();
    // Let recovery finish handling the join before the independent evaluator grants the approval.
    wait_for(|| rig.saved(&hub).unwrap().0.ended_ms.is_some()).await;
    let work = hub.work.lock().await;
    assert!(matches!(
        rig.saved(&hub).unwrap().1.work,
        Work::Introduce(_)
    ));
    assert!(store.introductions_made(now_ms()).unwrap().is_empty());

    let mut introductions = store.management_signals.subscribe_introductions();
    tokio::time::pause();
    let before = tokio::time::Instant::now();
    rig.runtime.evaluate_computer_approvals(now_ms).unwrap();
    drop(work);
    let made = tokio::time::timeout(GUARD, async {
        loop {
            if let Some(made) = store.introductions_made(now_ms()).unwrap().pop() {
                return made;
            }
            introductions.changed().await.unwrap();
        }
    })
    .await
    .expect("a grant should start the introduction");
    assert_eq!(
        tokio::time::Instant::now(),
        before,
        "a grant should start the introduction without a recovery tick"
    );

    let at = ReceivedId {
        introducer: own,
        generation,
        id: made.id,
    };
    let new_machine = &store.introduction_machine_ids().unwrap()[new.as_bytes()].1;
    assert_eq!(
        second
            .store()
            .introduction_open(other, at, new, new_machine, false, now_ms())
            .unwrap(),
        State::Accepted
    );
    assert_eq!(
        second
            .store()
            .introduction_commit(other, at, now_ms())
            .unwrap()
            .granted,
        Some(new)
    );
    hub.stop.cancel();
}

#[tokio::test]
async fn retries_really_use_the_same_messages_and_restart_replays_the_same_signed_approval() {
    let rig = Rig::start(true).await;
    let log_mark = crate::rdv_control::install_test_logger();
    rig.script
        .lock()
        .unwrap()
        .fail_once
        .extend(["take", "m1", "challenge", "m3", "approve"]);
    let first = rig.hub();
    let asking = rig.open(&first).await;
    assert!(asking.step == Step::Asking);
    assert_eq!(value(rig.open(&first).await), value(&asking));
    let error = first
        .confirm(
            input(NetworkKind::Same),
            std::future::pending(),
            |_| async { panic!("a changed row mustn't ask") },
        )
        .await;
    assert_eq!(error.err().unwrap().reason(), "changed");
    let script = rig.script.clone();
    let (observed, question) = tokio::sync::oneshot::channel();
    let deciding = test_result(
        first
            .confirm(
                input(NetworkKind::Other),
                std::future::pending(),
                |question| async move {
                    assert!(question.english().contains("ten minutes"));
                    assert!(question.words().is_some());
                    assert!(!script.lock().unwrap().messages.contains_key(&3));
                    observed
                        .send(json!({"message": question.english(), "words": question.words()}))
                        .unwrap();
                    Ok(())
                },
            )
            .await,
    );
    assert!(deciding.step == Step::Deciding);
    wait_for(|| !rig.script.lock().unwrap().approve_bytes.is_empty()).await;
    first.stop.cancel();
    let (entry, receipt) = rig.saved(&first).unwrap();
    let approving = receipt.row.unwrap();
    assert!(approving.step == Step::Approving);
    let sent = entry.approval_body.unwrap();
    let row = std::str::from_utf8(&entry.row).unwrap();
    assert!(!row.contains(&rig.code));
    assert!(!row.contains(&URL_SAFE_NO_PAD.encode(&rig.script.lock().unwrap().m0)));
    assert_ne!(rig.script.lock().unwrap().messages.get(&1).unwrap(), &sent);

    let second = rig.hub();
    wait_for(|| {
        rig.saved(&second)
            .is_some_and(|(_, saved)| matches!(saved.work, Work::Introduce(_)))
    })
    .await;
    let replayed = rig.script.lock().unwrap().approve_bytes.clone();
    assert_eq!(replayed, [sent.clone(), sent]);
    let Work::Introduce(approved) = rig.saved(&second).unwrap().1.work else {
        unreachable!()
    };
    let approval = rig
        .fixture
        .store
        .computer_approval_state(approved.id)
        .unwrap();
    assert_eq!(approval[0].effective_ms - approval[0].received_ms, 600_000);
    assert!(matches!(approval[0].state, ApprovalState::Waiting(_)));
    assert!(rig
        .fixture
        .store
        .introductions_made(now_ms())
        .unwrap()
        .is_empty());
    let mut added = test_result(second.read().await);
    // The feature poll and the read can interleave on startup. The example is
    // for an account whose feature was already discovered.
    added["offered"] = json!(true);
    rig.script.lock().unwrap().fail_once.push("cancel");
    let taking_back = test_result(second.take_back(REQUEST).await);
    assert!(taking_back.step == Step::TakingBack);
    assert!(matches!(
        rig.fixture
            .store
            .computer_approval_state(approved.id)
            .unwrap()[0]
            .state,
        ApprovalState::Refused(_)
    ));
    wait_for(|| {
        rig.saved(&second)
            .is_some_and(|(_, saved)| saved.row.is_some_and(|row| row.step == Step::TakenBack))
    })
    .await;
    let taken_back = test_result(second.take_back(REQUEST).await);
    let mut failed = asking.clone();
    failed.fail("interrupted");
    let events = format!("{:?}", crate::rdv_control::test_records_since(log_mark));
    for private in [rig.code.as_str(), "North Studio", ACCOUNT] {
        assert!(
            !events.contains(private),
            "an addition logged private input"
        );
    }
    check_vectors(
        [
            &asking,
            &deciding,
            &approving,
            &taking_back,
            &taken_back,
            &failed,
        ],
        added,
        question.await.unwrap(),
    );
    second.stop.cancel();
}

fn check_vectors(
    [asking, deciding, approving, taking_back, taken_back, failed]: [&Row; 6],
    added: Value,
    question: Value,
) {
    fn normalize(mut value: Value) -> Value {
        match &mut value {
            Value::Object(object) => {
                for (key, member) in object.iter_mut() {
                    *member = match key.as_str() {
                        "ends_at_ms" => json!(1_798_740_799_000u64),
                        "works_at_ms" => json!(1_798_741_399_000u64),
                        "approved_at_ms" => json!(1_798_740_799_000u64),
                        // The made-up computer has other keys each time.
                        "fingerprint" => json!("21".repeat(16)),
                        _ => normalize(std::mem::take(member)),
                    };
                }
            }
            Value::Array(values) => {
                for value in values {
                    *value = normalize(std::mem::take(value));
                }
            }
            _ => {}
        }
        value
    }
    let operation = |method: &str, params: Value, response: Value, cli: Option<&str>| {
        let response = normalize(response);
        json!({"method": method, "params": params, "response": response,
            "cli": cli.map(|step| json!({"step": step, "exit": 0, "stdout": format!("{response}\n")}))})
    };
    let added = normalize(added);
    let operations = vec![
        operation(
            OPEN,
            json!({"code":"4711 8302 5519"}),
            value(asking),
            Some("open"),
        ),
        operation(
            CONFIRM,
            json!({"request":REQUEST,"computers":[],"network":"other"}),
            value(deciding),
            Some("confirm"),
        ),
        operation(
            DECLINE,
            json!({"request":REQUEST}),
            json!({}),
            Some("decline"),
        ),
        operation(READ, json!({}), added.clone(), Some("read")),
        operation(WATCH, json!({}), added.clone(), None),
        operation(
            TAKE_BACK,
            json!({"request":REQUEST}),
            value(taking_back),
            Some("take-back"),
        ),
    ];
    let refusals = [
        "code_unreadable", "wrong_code", "too_many_codes", "no_answer", "update_here", "update_there",
        "in_other_account", "this_computer", "not_enrolled", "not_offered", "not_connected", "busy", "changed",
        "over", "already_joined", "add_not_found", "enroll_limit", "key_limit", "account_deletion_pending",
        "approval_unavailable", "add_limit", "enrolled_elsewhere", "enroll_conflict", "key_retired", "rate_limited",
        "challenge_limit", "challenge_expired",
    ].into_iter().map(|reason| {
        let refusal = match reason {
            "too_many_codes" | "add_limit" | "rate_limited" | "challenge_limit" => refused(reason).retry(3600),
            "changed" => Refused::changed(asking),
            _ => refused(reason),
        };
        let HandlerOutcome::ErrorWithDetail { code, message, detail } = refusal.outcome() else { unreachable!() };
        let error = normalize(json!({"error": {"code":code,"message":message,"detail":detail}}));
        json!({"reason":reason,"exit":if reason == "not_connected" {4}else{3},"stdout":format!("{error}\n"),"response":error})
    }).collect::<Vec<_>>();
    let samples = json!({"operations": operations, "refusals": refusals, "question": question,
        "steps": [normalize(value(asking)), normalize(value(deciding)), normalize(value(approving)),
            added["adds"][0], normalize(value(taking_back)), normalize(value(taken_back)), normalize(value(failed))]});
    let output = format!("{}\n", serde_json::to_string_pretty(&samples).unwrap());
    let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if let Some(path) = std::env::var_os("COMPUTER_ADD_VECTOR_OUTPUT") {
        std::fs::write(workspace.join(path), output).unwrap();
    } else {
        let path = workspace.join("test-vectors/computer-add-ops-v1/cases.json");
        let mut published: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        update_published_question(&mut published["question"]);
        assert_eq!(
            output,
            format!("{}\n", serde_json::to_string_pretty(&published).unwrap())
        );
    }
}

fn update_published_question(question: &mut Value) {
    // Keep the published samples byte-for-byte, but compare their questions
    // against the wording that the current program sends.
    assert_eq!(question["words"]["code"], "add_computer_to_account");
    question["words"]["code"] = json!("add_computer_that_may_add");
    let (main, rest) = question["message"]
        .as_str()
        .unwrap()
        .split_once('.')
        .unwrap();
    let rest = rest.replace(
        "It isn't on your network, so it has to wait ten minutes.",
        "It's on another network and waits ten minutes.",
    );
    question["message"] = json!(format!("{main}. It may add others later.{rest}"));
}

/// Rows with several computers, which the exchange above doesn't have. The type of
/// the rows and the questions are the program's; what differs between them is set here.
#[tokio::test]
async fn rows_with_other_computers_match_their_samples() {
    const FILE: &str = "test-vectors/computer-add-ops-v1/rows.json";
    let computer = |byte: &str, name: &str, introduction| Computer {
        paired: exchange::PairedComputer {
            device_key: byte.repeat(32),
            machine_id: byte.repeat(16),
            name: name.into(),
        },
        generation: 1,
        introduction,
    };
    let mut about = about();
    about.device_key = "21".repeat(32);
    let several = Review {
        about,
        network: cloud::Network::Other {
            city: Some("Pine Lake".into()),
            country: Some("CA".into()),
        }
        .into(),
        computers: vec![
            computer("31", "Desk", Some(Introduction::Accepted)),
            computer("32", "Kitchen", Some(Introduction::AsksThere)),
            computer("33", "Workshop", None),
        ],
        replaces: Some(computer("34", "Old North Studio", None)),
    };
    let alone = Review {
        network: cloud::Network::Same.into(),
        computers: Vec::new(),
        replaces: None,
        ..several.clone()
    };
    let rig = Rig::start(true).await;
    let hub = rig.hub();
    let row = |review: &Review| {
        let mut row = test_result(hub.asking_row(REQUEST, review, 1_798_740_799_000));
        row.approved_by.name = "Willow Studio".into();
        for computer in row.computers.iter_mut().flatten() {
            computer.connected = computer.introduction.is_some();
        }
        row
    };

    let mut nowhere = alone.clone();
    nowhere.network.kind = NetworkKind::Other;
    let mut member = row(&alone);
    member.in_account = true;
    let mut added = row(&Review {
        computers: ["Desk", "Kitchen", "Workshop", "Attic", "Garage"]
            .iter()
            .zip(["31", "32", "33", "35", "36"])
            .map(|(name, byte)| computer(byte, name, Some(Introduction::Accepted)))
            .collect(),
        ..alone.clone()
    });
    added.set_step(Step::Added);
    added.works_at_ms = Some(1_798_740_799_000);
    added.approved_at_ms = Some(1_798_740_799_000);
    added.waiting_there = true;
    let links = [
        ("waiting", false, None),
        ("connected", true, None),
        ("asks_there", true, None),
        ("refused", true, Some("machine_already_paired")),
        ("needs_update", true, None),
    ];
    for (row, (link, connected, reason)) in added.computers.iter_mut().flatten().zip(links) {
        row.introduction = None;
        row.connected = connected;
        row.link = Some(link.into());
        row.reason = reason.map(str::to_owned);
    }
    let from_a_phone: cloud::AddView = serde_json::from_value(json!({
        "request_id": REQUEST, "account": ACCOUNT, "device_id": "21".repeat(32),
        "name": "North Studio", "platform": "linux", "network": "other", "state": "waiting",
        "approved_at_ms": "1798740799000", "works_at_ms": "1798741399000",
        "approved_by": { "device_id": "37".repeat(32), "name": "Pocket phone" },
    }))
    .unwrap();

    let two = Review {
        network: cloud::Network::Same.into(),
        computers: several.computers[..1].to_vec(),
        ..several.clone()
    };
    let ask = |review: &Review| {
        let question = words::question(review);
        json!({"message": question.english(), "words": question.words()})
    };
    let samples = json!({
        "rows": {
            "asking_with_three_computers_and_a_replacement": row(&several),
            "asking_in_the_same_network": row(&alone),
            "asking_from_an_unknown_place": row(&nowhere),
            "asking_for_a_computer_in_the_account": member,
            "added_with_every_link": added,
            "added_by_another_device": Row::from_add(&from_a_phone, &"38".repeat(32)),
        },
        "questions": {
            "this_computer_only": ask(&alone),
            "one_other_and_a_replacement": ask(&two),
            "several_others_from_another_network": ask(&Review { replaces: None, ..several }),
        },
    });
    let output = format!("{}\n", serde_json::to_string_pretty(&samples).unwrap());
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(FILE);
    if std::env::var_os("COMPUTER_ADD_ROWS_RECORD").is_some() {
        std::fs::write(path, output).unwrap();
    } else {
        let mut published: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        for question in published["questions"].as_object_mut().unwrap().values_mut() {
            update_published_question(question);
        }
        assert_eq!(
            output,
            format!("{}\n", serde_json::to_string_pretty(&published).unwrap())
        );
    }
}

#[test]
fn unfinished_addition_refusals_and_failed_rows_use_published_choices() {
    use cloud::RefusalKind as C;
    use fed_core::causes::{CAUSES, COMPUTER_ADD_UNFINISHED_REASONS};

    let mut row: Row = serde_json::from_value(json!({
        "request": REQUEST, "step": "asking", "name": "North Studio", "platform": "macos",
        "in_account": false, "network": {"kind": "same"},
        "approved_by": {"name": "This computer", "this_computer": true},
        "can_take_back": false, "waiting_there": false,
    }))
    .unwrap();
    let listed = CAUSES.to_list();
    let mut check = |refusal: Refused, expected: &str| {
        let reason = refusal.reason().to_owned();
        let causes = words::causes(&reason);
        let [cause] = causes.as_slice() else {
            panic!("expected one cause for {reason}")
        };
        listed.allows(cause).unwrap();
        let expected = json!(expected);
        let HandlerOutcome::ErrorWithDetail { detail, .. } = refusal.outcome() else {
            panic!("expected structured refusal for {reason}");
        };
        assert_eq!(
            detail["causes"][0]["values"]["reason"], expected,
            "{reason}"
        );
        row.fail(&reason);
        let failed = row.causes.as_ref().unwrap();
        assert_eq!(failed[0]["values"]["reason"], expected, "{reason}");
        assert_eq!(row.reason.as_deref(), Some(reason.as_str()));
    };

    for &reason in COMPUTER_ADD_UNFINISHED_REASONS {
        check(refused(reason), reason);
    }
    for (kind, expected) in [
        (C::NotOffered, "not_offered"),
        (C::AddNotFound, "add_not_found"),
        (C::EnrollLimit, "enroll_limit"),
        (C::KeyLimit, "key_limit"),
        (C::AccountDeletionPending, "account_deletion_pending"),
        (C::EnrolledElsewhere, "enrolled_elsewhere"),
        (C::EnrollConflict, "enroll_conflict"),
        (C::KeyRetired, "key_retired"),
        (C::RateLimited, "rate_limited"),
        (C::AddLimit, "add_limit"),
        (C::ChallengeLimit, "challenge_limit"),
        (C::ApprovalUnavailable, "approval_unavailable"),
    ] {
        check(
            words::cloud_error(cloud::Failure::Refused(cloud::Refusal {
                kind,
                retry_after: None,
            })),
            expected,
        );
    }
    for kind in [
        C::BadRequest,
        C::InvalidRequest,
        C::AuthFailed,
        C::DeviceTokenExpired,
        C::Revoked,
        C::ApproverRemoved,
        C::AccountDeleted,
        C::AccountNotActive,
        C::DeviceApprovalRequired,
        C::CompanionNotAllowed,
        C::AddConflict,
        C::NetworkDiffers,
        C::AddBusy,
        C::PayloadTooLarge,
        C::SignatureInvalid,
        C::ChallengeExpired,
        C::ChallengeSpent,
        C::ApproverChanged,
        C::SequenceExhausted,
        C::ActivationPending,
        C::EnrollmentNotFound,
        C::EnrollmentCancelled,
        C::EnrollmentAlreadyActive,
        C::EnrollmentConflict,
        C::Unknown("a_future_reason".into()),
    ] {
        check(
            words::cloud_error(cloud::Failure::Refused(cloud::Refusal {
                kind,
                retry_after: None,
            })),
            "service_refused",
        );
    }
    check(
        words::cloud_error(cloud::Failure::ChallengeExpired),
        "service_refused",
    );
}

#[tokio::test]
async fn a_restart_ends_an_asking_row_and_declines_at_the_service() {
    let rig = Rig::start(false).await;
    let first = rig.hub();
    assert!(rig.open(&first).await.step == Step::Asking);
    first.stop.cancel();
    let second = rig.hub();
    wait_for(|| rig.script.lock().unwrap().decline_count != 0).await;
    let (entry, saved) = rig.saved(&second).unwrap();
    assert!(entry.approval_body.is_none());
    assert_eq!(saved.row.unwrap().reason.as_deref(), Some("interrupted"));
    assert!(rig.script.lock().unwrap().approve_bytes.is_empty());
    second.stop.cancel();
}

#[tokio::test]
async fn a_second_code_ends_the_question_even_when_the_new_code_finds_nothing() {
    let rig = Rig::start(false).await;
    let hub = rig.hub();
    assert!(rig.open(&hub).await.step == Step::Asking);
    let answer = hub
        .open(OpenParams {
            code: "8910 1112 1314".into(),
        })
        .await;
    assert_eq!(answer.err().unwrap().reason(), "add_not_found");
    assert_eq!(
        rig.saved(&hub).unwrap().1.row.unwrap().reason.as_deref(),
        Some("declined")
    );
    wait_for(|| rig.script.lock().unwrap().decline_count != 0).await;
    assert!(rig.script.lock().unwrap().approve_bytes.is_empty());
    hub.stop.cancel();
}

#[tokio::test]
async fn neither_missing_exchange_answer_can_create_an_approval() {
    for (withheld, message) in [(2, 1), (4, 3)] {
        let rig = Rig::start(false).await;
        rig.script.lock().unwrap().withhold = Some(withheld);
        let hub = rig.hub();
        let opening = if withheld == 2 {
            let hub = hub.clone();
            let code = rig.code.clone();
            Some(tokio::spawn(
                async move { hub.open(OpenParams { code }).await },
            ))
        } else {
            rig.open(&hub).await;
            let deciding = test_result(
                hub.confirm(
                    input(NetworkKind::Same),
                    std::future::pending(),
                    |_| async { Ok(()) },
                )
                .await,
            );
            assert!(deciding.step == Step::Deciding);
            None
        };
        wait_for(|| rig.script.lock().unwrap().messages.contains_key(&message)).await;
        tokio::time::pause();
        tokio::time::advance(if withheld == 2 {
            OPEN_TIMEOUT
        } else {
            RECEIPT_TIMEOUT
        })
        .await;
        tokio::time::resume();
        if let Some(task) = opening {
            assert_eq!(task.await.unwrap().err().unwrap().reason(), "no_answer");
        } else {
            wait_for(|| {
                rig.saved(&hub).is_some_and(|(_, saved)| {
                    saved
                        .row
                        .is_some_and(|row| row.reason.as_deref() == Some("not_stored"))
                })
            })
            .await;
        }
        assert!(rig.script.lock().unwrap().approve_bytes.is_empty());
        assert!(rig.saved(&hub).unwrap().0.approval_body.is_none());
        hub.stop.cancel();
    }
}

#[tokio::test]
async fn wrong_typed_digits_end_after_m1_without_an_approval() {
    let rig = Rig::start(false).await;
    let hub = rig.hub();
    let mut wrong = rig.code.clone();
    let last = wrong.pop().unwrap();
    wrong.push(if last == '9' { '8' } else { '9' });
    let error = hub.open(OpenParams { code: wrong }).await.err().unwrap();
    assert_eq!(error.reason(), "wrong_code");
    assert!(rig.script.lock().unwrap().messages.contains_key(&1));
    assert!(rig.script.lock().unwrap().answers.is_empty());
    assert!(rig.saved(&hub).unwrap().0.approval_body.is_none());
    hub.stop.cancel();
}

#[tokio::test]
async fn cloud_challenge_refusals_do_not_ask_the_person() {
    let rig = Rig::start(false).await;
    let hub = rig.hub();
    assert!(rig.open(&hub).await.step == Step::Asking);
    for (status, reason) in [
        (404, "add_not_found"),
        (409, "enroll_limit"),
        (409, "key_limit"),
        (409, "account_deletion_pending"),
        (503, "approval_unavailable"),
        (429, "add_limit"),
        (409, "enrolled_elsewhere"),
        (409, "enroll_conflict"),
        (409, "key_retired"),
        (429, "rate_limited"),
    ] {
        rig.script.lock().unwrap().challenge_error = Some((status, reason));
        let result = hub
            .confirm(
                input(NetworkKind::Same),
                std::future::pending(),
                |_| async { panic!("a refused challenge mustn't ask") },
            )
            .await;
        assert_eq!(result.err().unwrap().reason(), reason);
        assert!(rig.saved(&hub).unwrap().1.row.unwrap().step == Step::Asking);
    }
    rig.script.lock().unwrap().challenge_error = None;
    let operator = hub
        .confirm(
            input(NetworkKind::Same),
            std::future::pending(),
            |_| async { Err(OperatorConfirmError::Declined) },
        )
        .await
        .err()
        .unwrap();
    assert!(
        matches!(operator.outcome(), HandlerOutcome::ErrorWithDetail { code, .. } if code == "fed_operator_confirmation_refused")
    );
    assert!(rig.saved(&hub).unwrap().1.row.unwrap().step == Step::Asking);
    let accepted = hub
        .confirm(
            input(NetworkKind::Same),
            std::future::pending(),
            |_| async { Ok(()) },
        )
        .await;
    assert!(test_result(accepted).step == Step::Deciding);
    hub.stop.cancel();
}

#[tokio::test]
async fn unavailable_accounts_and_local_limits_do_not_start_the_exchange() {
    let rig = Rig::start(false).await;
    let hub = rig.hub();
    let input = |code: &str| OpenParams { code: code.into() };
    assert_eq!(
        hub.open(input("not a code")).await.err().unwrap().reason(),
        "code_unreadable"
    );
    let missing_token = Hub::start(
        rig.runtime.clone(),
        Arc::new(SecretSource::from_keypair(
            rig.runtime.shared.keypair.clone(),
            rig.fixture.store.clone(),
        )),
        CancellationToken::new(),
    );
    assert_eq!(
        missing_token
            .open(input(&rig.code))
            .await
            .err()
            .unwrap()
            .reason(),
        "not_connected"
    );
    missing_token.stop.cancel();
    for (offered, reason) in [(Some(false), "not_offered"), (None, "not_connected")] {
        rig.script.lock().unwrap().offered = offered;
        assert_eq!(
            hub.open(input(&rig.code)).await.err().unwrap().reason(),
            reason
        );
    }
    rig.script.lock().unwrap().offered = Some(true);
    for byte in 0..10 {
        rig.fixture
            .store
            .computer_add_reserve_attempt([byte; 32], now_ms())
            .unwrap();
    }
    assert_eq!(
        hub.open(input(&rig.code)).await.err().unwrap().reason(),
        "too_many_codes"
    );
    assert!(rig.saved(&hub).is_none());
    assert!(rig.script.lock().unwrap().messages.is_empty());
    rig.fixture
        .store
        .computer_add_attempt_answered([0; 32])
        .unwrap();
    assert!(rig.open(&hub).await.step == Step::Asking);
    hub.stop.cancel();

    // A recorded sign-out is different from an enrolled computer losing its token.
    let credential = rig.secrets.authentication_credential().unwrap();
    assert!(rig
        .secrets
        .sign_out_removed_computer(&credential.device_token, None));
    let signed_out = rig.hub();
    assert_eq!(
        signed_out
            .open(input(&rig.code))
            .await
            .err()
            .unwrap()
            .reason(),
        "not_enrolled"
    );
    signed_out.stop.cancel();

    let reopened = Arc::new(SecretSource::from_keypair(
        rig.runtime.shared.keypair.clone(),
        rig.fixture.store.clone(),
    ));
    reopened
        .initialize_credential(&rig.fixture.dir.join("approver.json"))
        .unwrap();
    let signed_out = Hub::start(rig.runtime.clone(), reopened, CancellationToken::new());
    assert_eq!(
        signed_out
            .open(input(&rig.code))
            .await
            .err()
            .unwrap()
            .reason(),
        "not_enrolled"
    );
    signed_out.stop.cancel();
}

#[tokio::test]
async fn an_incompatible_or_ineligible_new_computer_never_gets_a_question() {
    for reason in [
        "update_here",
        "update_there",
        "this_computer",
        "in_other_account",
    ] {
        let rig = Rig::start(false).await;
        {
            let mut script = rig.script.lock().unwrap();
            match reason {
                "update_here" | "update_there" => {
                    let mut m0: Value = serde_json::from_slice(&script.m0).unwrap();
                    m0["v"] = json!(if reason == "update_here" { 2 } else { 0 });
                    script.m0 = serde_json::to_vec(&m0).unwrap();
                }
                "this_computer" => script.about.device_key = script.approver.clone(),
                "in_other_account" => {
                    script.about.member = Some(exchange::Membership {
                        account: CHALLENGE.into(),
                        enrollment_id: REQUEST.into(),
                    })
                }
                _ => unreachable!(),
            }
        }
        let hub = rig.hub();
        let opened = hub
            .open(OpenParams {
                code: rig.code.clone(),
            })
            .await;
        assert_eq!(opened.err().unwrap().reason(), reason);
        assert!(rig
            .saved(&hub)
            .is_some_and(|(entry, saved)| entry.approval_body.is_none() && saved.row.is_none()));
        hub.stop.cancel();
    }
    let rig = Rig::start(false).await;
    let hub = rig.hub();
    assert!(rig.open(&hub).await.step == Step::Asking);
    hub.stop.cancel();
}

#[tokio::test]
async fn restart_while_deciding_declines_instead_of_granting() {
    let rig = Rig::start(false).await;
    rig.script.lock().unwrap().withhold = Some(4);
    let first = rig.hub();
    rig.open(&first).await;
    let deciding = first
        .confirm(
            input(NetworkKind::Same),
            std::future::pending(),
            |_| async { Ok(()) },
        )
        .await;
    assert!(test_result(deciding).step == Step::Deciding);
    wait_for(|| rig.script.lock().unwrap().messages.contains_key(&3)).await;
    let busy = first
        .open(OpenParams {
            code: "8910 1112 1314".into(),
        })
        .await;
    assert_eq!(busy.err().unwrap().reason(), "busy");
    first.stop.cancel();
    let second = rig.hub();
    wait_for(|| rig.script.lock().unwrap().decline_count != 0).await;
    assert_eq!(
        rig.saved(&second).unwrap().1.row.unwrap().reason.as_deref(),
        Some("interrupted")
    );
    assert!(rig.script.lock().unwrap().approve_bytes.is_empty());
    let over = second
        .confirm(
            input(NetworkKind::Same),
            std::future::pending(),
            |_| async { panic!("interrupted additions cannot ask") },
        )
        .await;
    assert_eq!(over.err().unwrap().reason(), "over");
    second.stop.cancel();
}

#[tokio::test]
async fn take_back_another_devices_addition_only_before_joining() {
    let rig = Rig::start(false).await;
    rig.offer_from_another_device();
    let set_state =
        |state: &str| rig.script.lock().unwrap().approved.as_mut().unwrap()["state"] = json!(state);
    let first = rig.hub();
    let open = test_result(first.read().await);
    assert_eq!(open["adds"][0]["approved_by"]["this_computer"], false);
    assert_eq!(open["adds"][0]["can_take_back"], true);
    assert!(open["adds"][0].get("computers").is_none());

    set_state("joined");
    assert_eq!(
        first.take_back(REQUEST).await.err().unwrap().reason(),
        "already_joined"
    );
    assert!(rig.saved(&first).is_none());
    set_state("ready");
    assert!(test_result(first.take_back(REQUEST).await).step == Step::TakenBack);
    assert_eq!(
        test_result(first.read().await)["adds"][0]["step"],
        "taken_back"
    );
    first.stop.cancel();

    let second = rig.hub();
    assert_eq!(test_result(second.read().await)["adds"], json!([]));
    second.stop.cancel();
}

/// Somebody who was away still hears of a computer that joined meanwhile, also after
/// a restart, for as long as the account service lists it.
#[tokio::test]
async fn an_addition_by_another_device_stays_listed_after_joining() {
    let rig = Rig::start(false).await;
    rig.offer_from_another_device();
    rig.script.lock().unwrap().approved.as_mut().unwrap()["state"] = json!("joined");
    for _ in 0..2 {
        let hub = rig.hub();
        let row = test_result(hub.read().await)["adds"][0].clone();
        assert_eq!(row["step"], "added");
        assert_eq!(row["approved_by"]["this_computer"], false);
        assert_eq!(row["can_take_back"], false);
        assert_eq!(row["waiting_there"], false);

        let mut live = hub.serial.lock().await;
        let seen = live.remote.get_mut(REQUEST).unwrap();
        seen.ended = Some(now_ms() - 6 * 24 * 3_600_000);
        live.observe(Vec::new());
        assert!(live.remote.contains_key(REQUEST));
        live.observe_list(Vec::new());
        assert!(!live.remote.contains_key(REQUEST));
        drop(live);
        hub.stop.cancel();
    }

    // One that this computer approved is shown by its own record only.
    let own = rig.runtime.shared.keypair.public().to_hex();
    rig.script.lock().unwrap().approved.as_mut().unwrap()["approved_by"]["device_id"] = json!(own);
    let hub = rig.hub();
    assert_eq!(test_result(hub.read().await)["adds"], json!([]));
    hub.stop.cancel();
}

/// A computer that was off for longer than the service lists an addition must not ask
/// about it forever, nor say that it was taken back.
#[tokio::test]
async fn a_take_back_ends_when_the_service_no_longer_lists_the_addition() {
    let rig = Rig::start(false).await;
    rig.offer_from_another_device();
    let first = rig.hub();
    assert_eq!(test_result(first.read().await)["adds"][0]["step"], "added");
    rig.script.lock().unwrap().fail_once.push("cancel");
    assert!(test_result(first.take_back(REQUEST).await).step == Step::TakingBack);
    first.stop.cancel();
    rig.script.lock().unwrap().approved = None;

    let second = rig.hub();
    wait_for(|| {
        rig.saved(&second).is_some_and(|(entry, saved)| {
            entry.ended_ms.is_some() && matches!(saved.work, Work::Done)
        })
    })
    .await;
    let row = rig.saved(&second).unwrap().1.row.unwrap();
    assert!(row.step == Step::Failed && row.reason.as_deref() == Some("over"));
    second.stop.cancel();
}

#[tokio::test]
async fn read_returns_while_the_account_is_not_answering_take_back() {
    let rig = Rig::start(false).await;
    rig.offer_from_another_device();
    let hub = rig.hub();
    assert_eq!(test_result(hub.read().await)["adds"][0]["step"], "added");
    hub.serial.lock().await.remote_checked = None;
    let unblock = Arc::new(tokio::sync::Notify::new());
    rig.script.lock().unwrap().cancel_gate = Some(unblock.clone());
    let worker = hub.clone();
    let mut take_back = tokio::spawn(async move { worker.take_back(REQUEST).await });
    wait_for(|| rig.script.lock().unwrap().cancel_calls != 0).await;
    let page = tokio::time::timeout(GUARD, async {
        tokio::select! {
            biased;
            _ = &mut take_back => panic!("the read did not return before the stalled take-back"),
            page = hub.read() => test_result(page),
        }
    })
    .await
    .expect("read must not hang behind take-back");
    assert_eq!(page["adds"][0]["step"], "taking_back");
    unblock.notify_one();
    assert!(test_result(take_back.await.unwrap()).step == Step::TakenBack);
    hub.stop.cancel();
}

/// Alfonso holds the watch all day, so what it shows must not cost the account service
/// a question every few seconds.
#[tokio::test]
async fn the_list_is_asked_for_news_and_regularly_only_while_an_addition_is_open() {
    async fn advance(by: Duration) {
        tokio::time::pause();
        tokio::time::advance(by).await;
        tokio::time::resume();
    }

    let rig = Rig::start(false).await;
    let hub = rig.hub();
    let calls = || rig.script.lock().unwrap().list_calls;
    let page = async || test_result(hub.read().await);
    assert_eq!(page().await, json!({"offered": true, "adds": []}));
    assert_eq!(calls(), 1);
    advance(24 * RARE_POLL).await;
    assert_eq!(page().await["adds"], json!([]));
    assert_eq!(calls(), 1);

    let news = &rig.fixture.store.management_signals.account_adds;
    rig.offer_from_another_device();
    news.changed();
    assert_eq!(page().await["adds"][0]["step"], "added");
    assert_eq!(calls(), 2);
    advance(POLL).await;
    page().await;
    assert_eq!(calls(), 2);
    advance(SLOW_POLL).await;
    page().await;
    assert_eq!(calls(), 3);

    // An addition stays open for days if its computer is never switched on again. Then the
    // list is asked for only rarely.
    let old = (now_ms() - 2 * YOUNG.as_millis() as u64).to_string();
    {
        let mut script = rig.script.lock().unwrap();
        let approved = script.approved.as_mut().unwrap();
        approved["approved_at_ms"] = json!(old);
        approved["works_at_ms"] = json!(old);
    }
    advance(SLOW_POLL).await;
    page().await;
    assert_eq!(calls(), 4);
    advance(SLOW_POLL).await;
    page().await;
    assert_eq!(calls(), 4);
    advance(RARE_POLL).await;
    page().await;
    assert_eq!(calls(), 5);

    news.connected(ACCOUNT, false);
    assert_eq!(page().await["offered"], false);
    news.connected("01JZXH6E7V5F4T0Q9N8M7K6J5H", true);
    assert_eq!(page().await["offered"], false);
    assert_eq!(calls(), 5);
    // Before this account's first connection, the service's last word stands.
    for (saved, offered) in [
        (json!(ACCOUNT), true),
        (Value::Null, false),
        (json!("01JZXH6E7V5F4T0Q9N8M7K6J5H"), false),
    ] {
        rig.fixture
            .store
            .set_enrollment_field(fed_base::account_adds::SAVED_OFFER, &saved)
            .unwrap();
        assert_eq!(page().await["offered"], offered);
    }
    hub.stop.cancel();
}

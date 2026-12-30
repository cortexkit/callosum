use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fed_client::approvals::removal_other::RemovalClient;
use fed_core::{
    identity::PublicKey,
    profile::{Profile, RendezvousConfig},
    time::SleepClock,
};
use fed_runtime::{
    runtime::Shared,
    secret_source::vault::{Item, Vault, VaultError},
};
use fed_store::store::removal_other::*;
use sha2::Digest;
use std::{collections::BTreeMap, sync::Mutex, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const TARGET: &str = "3131313131313131313131313131313131313131313131313131313131313131";
const REFUSAL_ID: &str = "00000000000000000000000000000002";
const EXPIRES: u64 = 4_070_908_860_000;
const SERVICE_NOW: u64 = 4_070_908_800_000;
const RECORD: &str = "/v1/device/record";
const START: &str = "/v1/device/removals/other/start";

struct FixedClock;

impl SleepClock for FixedClock {
    fn now(&self) -> Duration {
        Duration::ZERO
    }
}

#[derive(Default)]
struct MemoryVault(Mutex<BTreeMap<String, Item>>);

impl Vault for MemoryVault {
    fn list(&self) -> Result<Vec<String>, VaultError> {
        Ok(self.0.lock().unwrap().keys().cloned().collect())
    }

    fn get(&self, name: &str) -> Result<Item, VaultError> {
        let items = self.0.lock().unwrap();
        let item = items.get(name).ok_or(VaultError::Absent)?;
        Ok(Item {
            bytes: item.bytes.clone(),
            version: item.version,
            protected: item.protected,
        })
    }

    fn put(
        &self,
        name: &str,
        bytes: &[u8],
        expected: Option<u64>,
        protected: bool,
    ) -> Result<u64, VaultError> {
        let mut items = self.0.lock().unwrap();
        if expected != items.get(name).map(|item| item.version) {
            return Err(VaultError::Conflict);
        }
        let version = expected.unwrap_or(0) + 1;
        items.insert(
            name.into(),
            Item {
                bytes: bytes.to_vec(),
                version,
                protected,
            },
        );
        Ok(version)
    }

    fn delete(&self, name: &str, expected: u64) -> Result<(), VaultError> {
        let mut items = self.0.lock().unwrap();
        if items.get(name).ok_or(VaultError::Absent)?.version != expected {
            return Err(VaultError::Conflict);
        }
        items.remove(name);
        Ok(())
    }
}

struct Rig {
    fixture: Fixture,
    shared: Arc<Shared>,
    removal: Arc<removal_other::RemovalOther>,
    config: RendezvousConfig,
    service: TcpListener,
    sql: rusqlite::Connection,
}

impl Rig {
    async fn new() -> Self {
        // The general QR fixture loads an old X25519-only key. A removal actor
        // needs a stable companion key so the generated reviews don't vary.
        let mut base = fed_store::fixture::Fixture::new();
        let mut key = [0x41; 65];
        key[0] = 1;
        key[33..].fill(0x42);
        base.local = Arc::new(DeviceKeypair::from_secret_bytes(&key).unwrap());
        base.store
            .record_public_key(base.local.public(), base.local.cloud_signing_public_hex())
            .unwrap();
        let fixture = Fixture::from(base);
        fixture.change_account(ACCOUNT, "11");
        fixture
            .store
            .qr_select_credential(Some(&fixture.credential), 1)
            .unwrap();
        let profile = Profile::parse(
            &json!({"device_key_path": fixture.dir.join("key.json"), "peers": []}).to_string(),
            fixture.local.public(),
        )
        .unwrap();
        let shared = fixture.removal_other_shared(profile);
        let service = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/v1/connect", service.local_addr().unwrap());
        let config = RendezvousConfig {
            control_url: url.clone(),
            relay_base_url: url,
            allow_insecure_relay: true,
            allow_insecure_enrollment: true,
        };
        let removal = coordinator(&fixture, &shared, &config, true);
        let sql = rusqlite::Connection::open(&fixture.path).unwrap();
        let rig = Self {
            fixture,
            shared,
            removal,
            config,
            service,
            sql,
        };
        reconcile(&rig.removal).await;
        rig
    }

    fn update(&self, operation: &RemovalOtherOperation) {
        let finished_at_ms = operation
            .finished_at_ms
            .map(|ms| i64::try_from(ms).unwrap());
        assert_eq!(self.sql.execute(
            "UPDATE device_removal_other_operations SET operation_json = ?1, finished_at_ms = ?2 WHERE id = ?3",
            rusqlite::params![serde_json::to_string(operation).unwrap(), finished_at_ms, ID],
        ).unwrap(), 1);
    }

    fn complete_target(&self) {
        let binding = self.fixture.store.qr_account_binding().unwrap().unwrap();
        self.sql
            .execute(
                "INSERT OR REPLACE INTO rdv_registry_approval_keys VALUES (?1, ?2, ?3)",
                rusqlite::params![TARGET, "22".repeat(32), binding],
            )
            .unwrap();
        self.sql.execute("INSERT OR REPLACE INTO rdv_registry_platform (peer_pubkey_hex, platform, updated_ms, enrollment_id) VALUES (?1, 'linux', 0, ?2)", [TARGET, ACCOUNT]).unwrap();
    }

    async fn request(&self, path: &str) -> TcpStream {
        tokio::time::timeout(WAIT, async {
            let (socket, _) = self.service.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            socket.read_line(&mut line).await.unwrap();
            assert_eq!(line.split_whitespace().nth(1), Some(path));
            let mut length = 0;
            loop {
                line.clear();
                assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            // Read the complete request before answering, so closing the mock service is not a reset.
            socket.read_exact(&mut vec![0; length]).await.unwrap();
            socket.into_inner()
        })
        .await
        .unwrap()
    }

    async fn start_request(&self) -> TcpStream {
        respond(
            self.request(RECORD).await,
            "200 OK",
            "CK-Account-Features: removals-other\r\n",
            "{}",
        )
        .await;
        self.request(START).await
    }
}

async fn accept_start(socket: TcpStream) {
    let url = format!(
        "https://account.cortexkit.io/v1/machine/enroll?flow_id={ACCOUNT}&open_token={}",
        URL_SAFE_NO_PAD.encode([9; 32])
    );
    let body = json!({"flow_id": ACCOUNT, "approval_url": url, "comparison_phrase": "blue tree", "expires_at_ms": EXPIRES});
    respond(
        socket,
        "200 OK",
        &format!("CK-Removal-Scope: entry\r\nCK-Removal-Entries: rendezvous:{TARGET}\r\n"),
        &body.to_string(),
    )
    .await;
}

fn coordinator(
    fixture: &Fixture,
    shared: &Arc<Shared>,
    config: &RendezvousConfig,
    enabled: bool,
) -> Arc<removal_other::RemovalOther> {
    removal_other::RemovalOther::new(
        enabled,
        shared.clone(),
        fixture.secrets.clone(),
        RemovalClient::new(config).unwrap(),
        Arc::new(fed_runtime::rdv_renew::production(
            fixture.secrets.clone(),
            &config.control_url,
        )),
        Arc::new(MemoryVault::default()),
        Arc::new(FixedClock),
    )
}

async fn reconcile(removal: &Arc<removal_other::RemovalOther>) {
    let worker = tokio::spawn({
        let removal = removal.clone();
        async move { removal.run_browser_maintenance().await }
    });
    tokio::time::timeout(WAIT, async {
        while removal.state(removal_other_surface::DESKTOP_APP, ID).await
            == Err(removal_other::StateError::Unavailable)
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    // Sample one durable step at a time without advancing its browser worker.
    worker.abort();
    let _ = worker.await;
}

async fn respond(mut socket: TcpStream, status: &str, headers: &str, body: &str) {
    socket.write_all(format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: application/json\r\n{headers}Content-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
}

async fn invoke(
    removal: Option<&Arc<removal_other::RemovalOther>>,
    stamped: bool,
    op: &str,
    input: Value,
) -> HandlerOutcome {
    let route = stamped.then(CancellationToken::new);
    removal_other_surface::handle_value(
        removal,
        Some(&Principal::Direct),
        route.as_ref(),
        op,
        &json!({"method": op, "params": input}),
    )
    .await
}

fn add(cases: &mut Vec<Value>, name: &str, outcome: HandlerOutcome, service: &[&str]) {
    let mut case = match outcome {
        HandlerOutcome::Response(bytes) => {
            json!({"name": name, "reply": serde_json::from_slice::<Value>(&bytes).unwrap()})
        }
        HandlerOutcome::Error { code, message } => {
            json!({"name": name, "error": {"code": code, "message": message}})
        }
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } => json!({"name": name, "error": {"code": code, "message": message, "detail": detail}}),
        _ => panic!("expected a closed reply for {name}"),
    };
    if !service.is_empty() {
        case["service"] = json!(service
            .iter()
            .map(|name| json!({ "case": name, "source": "constructed" }))
            .collect::<Vec<_>>());
    }
    cases.push(case);
}

fn start_input(id: &str, key: PublicKey, kind: &str, method: &str) -> Value {
    json!({"id": id, "target_fingerprint": key.fingerprint(), "kind": kind, "method": method})
}

fn start_task(rig: &Rig, input: Value) -> tokio::task::JoinHandle<HandlerOutcome> {
    let removal = rig.removal.clone();
    tokio::spawn(async move { invoke(Some(&removal), true, removal_other::START, input).await })
}

async fn start_result(task: tokio::task::JoinHandle<HandlerOutcome>) -> HandlerOutcome {
    tokio::time::timeout(WAIT, task).await.unwrap().unwrap()
}

async fn sample_start(rig: &Rig, cases: &mut Vec<Value>) -> RemovalOtherOperation {
    use fed_store::store::{
        rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
    };
    let f = &rig.fixture;
    let key = PublicKey::from_hex(TARGET).unwrap();
    let input = |id| start_input(id, key, "computer", "passkey");
    for (name, stamped, params) in [
        ("not_authorized", false, Value::Null),
        (
            "missing_method",
            true,
            json!({"id": ID, "kind": "computer", "target_fingerprint": key.fingerprint()}),
        ),
        (
            "method_not_string",
            true,
            json!({"id": ID, "kind": "computer", "target_fingerprint": key.fingerprint(), "method": 123}),
        ),
    ] {
        add(
            cases,
            name,
            invoke(Some(&rig.removal), stamped, removal_other::START, params).await,
            &[],
        );
    }
    let mut unsupported = input(ID);
    unsupported["method"] = json!("unsupported");
    add(
        cases,
        "unsupported_method",
        invoke(Some(&rig.removal), true, removal_other::START, unsupported).await,
        &[],
    );

    f.seed(&[f.phone]);
    rdv_cli_begin_pairing_ceremony_for_machine(&f.path, f.phone, EXPIRES, None).unwrap();
    rdv_cli_confirm_pairing_ceremony_for_device(&f.path, f.phone, None, "phone").unwrap();
    f.seed(&[key]);
    f.store
        .set_enrollment_field("device_list_is_whole", &json!(true))
        .unwrap();
    let phone = start_input(ID, f.phone, "phone", "passkey");
    add(
        cases,
        "stale_list",
        invoke(
            Some(&rig.removal),
            true,
            removal_other::START,
            phone.clone(),
        )
        .await,
        &[],
    );
    f.removal_other_list_live(&rig.shared, true);
    add(
        cases,
        "paired_phone_outside_complete_current_list",
        invoke(Some(&rig.removal), true, removal_other::START, phone).await,
        &[],
    );
    add(
        cases,
        "self_target",
        invoke(
            Some(&rig.removal),
            true,
            removal_other::START,
            start_input(ID, f.local.public(), "computer", "passkey"),
        )
        .await,
        &[],
    );
    add(
        cases,
        "incomplete_target",
        invoke(Some(&rig.removal), true, removal_other::START, input(ID)).await,
        &[],
    );

    rig.complete_target();
    let disabled = coordinator(f, &rig.shared, &rig.config, false);
    reconcile(&disabled).await;
    add(
        cases,
        "build_off",
        invoke(Some(&disabled), true, removal_other::START, input(ID)).await,
        &[],
    );

    let task = start_task(rig, input(ID));
    respond(rig.request(RECORD).await, "200 OK", "", "{}").await;
    add(
        cases,
        "feature_missing",
        start_result(task).await,
        &["record_without_feature"],
    );
    for (name, status, body) in [
        (
            "service_method_unsupported",
            "403 Forbidden",
            r#"{"error":"enrollment_method_unsupported"}"#,
        ),
        (
            "service_target_gone",
            "404 Not Found",
            r#"{"error":"target_not_found"}"#,
        ),
        (
            "service_self_target",
            "409 Conflict",
            r#"{"error":"removal_self"}"#,
        ),
        (
            "start_wait",
            "429 Too Many Requests",
            r#"{"error":"rate_limited","retry_after_s":3600}"#,
        ),
        (
            "service_unavailable",
            "503 Service Unavailable",
            r#"{"error":"unknown"}"#,
        ),
        ("invalid_start_success", "200 OK", "{}"),
    ] {
        let task = start_task(rig, input(ID));
        respond(rig.start_request().await, status, "", body).await;
        add(
            cases,
            name,
            start_result(task).await,
            &["record_with_feature", name],
        );
    }

    let task = start_task(rig, input(ID));
    let socket = rig.start_request().await;
    add(
        cases,
        "starting",
        invoke(
            Some(&rig.removal),
            true,
            removal_other::STATE,
            json!({"id": ID}),
        )
        .await,
        &[],
    );
    add(
        cases,
        "id_conflict",
        invoke(
            Some(&rig.removal),
            true,
            removal_other::START,
            start_input(ID, key, "phone", "passkey"),
        )
        .await,
        &[],
    );
    add(
        cases,
        "removal_in_progress",
        invoke(
            Some(&rig.removal),
            true,
            removal_other::START,
            input(REFUSAL_ID),
        )
        .await,
        &[],
    );
    accept_start(socket).await;
    add(
        cases,
        "browser_waiting_with_url",
        start_result(task).await,
        &["record_with_feature", "valid_start"],
    );
    f.store.removal_other_get(ID).unwrap().unwrap()
}

fn review(set: RemovalOtherSet, op: &RemovalOtherOperation) -> Box<RemovalOtherReview> {
    let challenge = serde_json::from_value(json!({
        "challenge_id": ACCOUNT, "nonce": URL_SAFE_NO_PAD.encode([8; 32]), "expires_at_ms": EXPIRES.to_string(),
        "account": ACCOUNT, "lifecycle_generation": "1", "removal_id": ACCOUNT, "removal_version": "1",
        "action": "authorize", "kind": "revoke", "target_roster": "rendezvous", "target_device_id": TARGET,
        "target_approval_generation": "1", "target_approval_fingerprint": "22".repeat(32),
        "ed25519_pubkey_hex": "22".repeat(32), "x25519_pubkey_hex": TARGET, "actor_roster": "rendezvous",
        "actor_device_id": op.claim.actor.x25519_pubkey_hex, "actor_approval_generation": "1", "actor_key_id": "-",
        "transcript": "unused in a read of a stored review",
    })).unwrap();
    let target = &op.claim.target;
    let mut displayed = json!({
        "operation_id": ID, "account": ACCOUNT, "challenge_id": ACCOUNT, "actor": op.claim.actor,
        "target": {"x25519_pubkey_hex": target.keys.x25519_pubkey_hex, "ed25519_pubkey_hex": target.keys.ed25519_pubkey_hex, "enrollment_id": target.enrollment_id, "kind": target.kind},
        "expires_at_ms": EXPIRES, "scope": set.scope, "entries": set.entries,
    });
    if op.last_approver_warning {
        displayed["last_approver_warning"] = json!(true);
    }
    // The sample uses only ASCII strings and safe integers; sorting every
    // object key gives the canonical encoding without changing array order.
    displayed.sort_all_objects();
    let canonical = serde_json::to_vec(&displayed).unwrap();
    Box::new(RemovalOtherReview {
        challenge,
        set,
        value: hex::encode(sha2::Sha256::digest(&canonical)),
        expires_at_ms: EXPIRES,
    })
}

async fn sample_durable(rig: &Rig, cases: &mut Vec<Value>, mut op: RemovalOtherOperation) {
    use RemovalOtherBrowser as Browser;
    use RemovalOtherFinished as Finished;
    use RemovalOtherStep as Step;
    let Step::Browser { set, .. } = op.step.clone() else {
        panic!("start did not reach browser")
    };
    // Sample a wait before the new run has rebound the port. Reconcile on an
    // empty test run before placing the durable steps to be sampled.
    rig.sql
        .execute(
            "DELETE FROM device_removal_other_operations WHERE id = ?1",
            [ID],
        )
        .unwrap();
    let reader = coordinator(&rig.fixture, &rig.shared, &rig.config, true);
    reconcile(&reader).await;
    op.time.service_time_ms = SERVICE_NOW;
    rig.sql
        .execute(
            "INSERT INTO device_removal_other_operations VALUES (?1, ?2, ?3, ?4, ?5, 0, NULL, ?6)",
            rusqlite::params![
                ID,
                op.claim.attempt_id,
                ACCOUNT,
                op.claim.app,
                TARGET,
                serde_json::to_string(&op).unwrap()
            ],
        )
        .unwrap();

    let state = |removal| invoke(Some(removal), true, removal_other::STATE, json!({"id": ID}));
    add(
        cases,
        "browser_waiting_without_url",
        state(&reader).await,
        &[],
    );
    for (name, phase, expires_at_ms) in [
        ("browser_code_saved", Browser::CodeSaved, EXPIRES - 10_000),
        (
            "browser_completion_may_have_been_sent",
            Browser::CompletionMayHaveBeenSent,
            EXPIRES - 20_000,
        ),
        ("browser_proof_saved", Browser::ProofSaved, EXPIRES),
    ] {
        op.step = Step::Browser {
            phase,
            expires_at_ms,
            set: set.clone(),
        };
        rig.update(&op);
        add(cases, name, state(&reader).await, &[]);
    }
    op.step = Step::Review {
        proof_expires_at_ms: EXPIRES,
        current: None,
    };
    rig.update(&op);
    add(cases, "review_without_challenge", state(&reader).await, &[]);
    add(
        cases,
        "no_current_review",
        invoke(
            Some(&reader),
            true,
            removal_other::CONFIRM,
            params(removal_other::CONFIRM),
        )
        .await,
        &[],
    );

    let entry = |roster, id, kind, name: Option<&str>| RemovalOtherEntry {
        roster,
        device_id: id,
        kind,
        name: name.map(str::to_owned),
    };
    let mut links = set.clone();
    links.entries.extend(["40", "50", "60"].map(|key| {
        entry(
            RemovalOtherRoster::Rendezvous,
            key.repeat(32),
            RemovalOtherEntryKind::Connection,
            None,
        )
    }));
    let mut full = links.clone();
    full.scope = RemovalOtherScope::Account;
    full.entries.insert(
        1,
        entry(
            RemovalOtherRoster::Machine,
            ACCOUNT.into(),
            RemovalOtherEntryKind::Computer,
            None,
        ),
    );
    full.entries[2].kind = RemovalOtherEntryKind::Phone;
    full.entries[2].name = Some("Pocket".into());
    for (name, set, warning) in [
        ("review_single_entry", set, false),
        ("review_unnamed_links", links, false),
        ("review_paired_with_links", full.clone(), true),
    ] {
        op.last_approver_warning = warning;
        op.step = Step::Review {
            proof_expires_at_ms: EXPIRES,
            current: Some(review(set, &op)),
        };
        rig.update(&op);
        add(cases, name, state(&reader).await, &[]);
    }
    add(
        cases,
        "review_changed",
        invoke(
            Some(&reader),
            true,
            removal_other::CONFIRM,
            params(removal_other::CONFIRM),
        )
        .await,
        &[],
    );
    let current_review = review(full.clone(), &op).value;
    add(
        cases,
        "proof_unavailable",
        invoke(
            Some(&reader),
            true,
            removal_other::CONFIRM,
            json!({"id": ID, "review": current_review}),
        )
        .await,
        &[],
    );
    let disabled = coordinator(&rig.fixture, &rig.shared, &rig.config, false);
    reconcile(&disabled).await;
    add(
        cases,
        "confirm_build_off",
        invoke(
            Some(&disabled),
            true,
            removal_other::CONFIRM,
            json!({"id": ID, "review": current_review}),
        )
        .await,
        &[],
    );

    op.step = Step::Confirming {
        proof_expires_at_ms: EXPIRES,
        review: review(full.clone(), &op),
    };
    rig.update(&op);
    add(cases, "confirming", state(&reader).await, &[]);
    op.step = Step::Removing {
        proof_expires_at_ms: EXPIRES,
        review: review(full.clone(), &op),
        send: RemovalOtherSend {
            body_sha256: [0; 32],
            time: RemovalOtherSendTime {
                first_local_ms: SERVICE_NOW,
                last_local_ms: SERVICE_NOW,
                first_service_ms: Some(SERVICE_NOW),
                elapsed_ms: 0,
            },
            attempt: 1,
            open: true,
            outcome: RemovalOtherOutcome::Unknown,
        },
    };
    rig.update(&op);
    add(cases, "removing", state(&reader).await, &[]);
    add(
        cases,
        "cancel_too_late",
        invoke(
            Some(&reader),
            true,
            removal_other::CANCEL,
            json!({"id": ID}),
        )
        .await,
        &[],
    );
    reader.observe_status(removal_other::RemovalRoute::FinalPost, Some(426));
    add(
        cases,
        "removing_update_required",
        state(&reader).await,
        &["final_post_426"],
    );

    let decision = |decision| Finished::Decided {
        decision,
        removal_id: ACCOUNT.into(),
        approval_generation: "1".into(),
        set: full.clone(),
    };
    let refusal = |reason, retry_at_ms| Finished::Refused {
        reason,
        retry_at_ms,
    };
    use RemovalOtherRefusal as Refusal;
    op.finished_at_ms = Some(SERVICE_NOW);
    for (name, finished) in [
        ("cancelled", Finished::Cancelled),
        ("expired", Finished::Expired),
        ("retiring", decision(RemovalOtherDecision::Retiring)),
        ("removed", decision(RemovalOtherDecision::Removed)),
        (
            "refused_restart_required",
            refusal(Refusal::RestartRequired, None),
        ),
        (
            "refused_target_changed",
            refusal(Refusal::TargetChanged, None),
        ),
        (
            "refused_account_changed",
            refusal(Refusal::AccountChanged, None),
        ),
        (
            "refused_rate_limited",
            refusal(Refusal::RateLimited, Some(SERVICE_NOW + 3_600_000)),
        ),
        (
            "refused_rate_limited_wait_over",
            refusal(Refusal::RateLimited, Some(SERVICE_NOW)),
        ),
        (
            "refused_service_refused",
            refusal(Refusal::ServiceRefused, None),
        ),
        ("unconfirmed", Finished::Unconfirmed { set: full.clone() }),
    ] {
        op.step = Step::Finished(finished);
        rig.update(&op);
        add(cases, name, state(&reader).await, &[]);
    }
    rig.sql
        .execute(
            "DELETE FROM qr_account_devices WHERE peer_pubkey_hex = ?1",
            [TARGET],
        )
        .unwrap();
    add(
        cases,
        "unconfirmed_target_absent",
        state(&reader).await,
        &[],
    );
    op.step = Step::Finished(decision(RemovalOtherDecision::Retiring));
    rig.update(&op);
    add(cases, "retiring_target_absent", state(&reader).await, &[]);
}

async fn sample_visibility(rig: &Rig, cases: &mut Vec<Value>) {
    let f = &rig.fixture;
    let key = PublicKey::from_hex(TARGET).unwrap();
    let input = |op, id| {
        let mut value = params(op);
        value["id"] = json!(id);
        value
    };
    let ops = [
        removal_other::STATE,
        removal_other::CONFIRM,
        removal_other::CANCEL,
    ];
    for (op, short) in ops.into_iter().zip(["state", "confirm", "cancel"]) {
        add(
            cases,
            &format!("unknown_{short}"),
            invoke(Some(&rig.removal), true, op, input(op, REFUSAL_ID)).await,
            &[],
        );
    }
    f.change_account("another-account", "33");
    for (op, short) in ops.into_iter().zip(["state", "confirm", "cancel"]) {
        add(
            cases,
            &format!("another_account_{short}"),
            invoke(Some(&rig.removal), true, op, input(op, ID)).await,
            &[],
        );
    }
    add(
        cases,
        "another_accounts_start_id",
        invoke(
            Some(&rig.removal),
            true,
            removal_other::START,
            start_input(ID, key, "computer", "passkey"),
        )
        .await,
        &[],
    );
    f.change_account(ACCOUNT, "11");
    f.store
        .removal_other_purge(SERVICE_NOW + FINISHED_RETENTION_MS)
        .unwrap();
    for (op, short) in ops.into_iter().zip(["state", "confirm", "cancel"]) {
        add(
            cases,
            &format!("purged_{short}"),
            invoke(Some(&rig.removal), true, op, input(op, ID)).await,
            &[],
        );
    }

    f.seed(&[key]);
    rig.complete_target();
    f.removal_other_list_live(&rig.shared, true);
    let task = start_task(rig, start_input(ID, key, "computer", "passkey"));
    respond(
        rig.request(RECORD).await,
        "426 Upgrade Required",
        "",
        "not-json",
    )
    .await;
    add(
        cases,
        "start_update_required",
        start_result(task).await,
        &["record_426"],
    );
    add(
        cases,
        "later_start_route_closed",
        invoke(
            Some(&rig.removal),
            true,
            removal_other::START,
            start_input(ID, key, "computer", "passkey"),
        )
        .await,
        &[],
    );

    let removal = coordinator(f, &rig.shared, &rig.config, true);
    reconcile(&removal).await;
    let task = tokio::spawn({
        let removal = removal.clone();
        async move {
            invoke(
                Some(&removal),
                true,
                removal_other::START,
                start_input(ID, key, "computer", "passkey"),
            )
            .await
        }
    });
    respond(
        rig.request(RECORD).await,
        "403 Forbidden",
        "",
        r#"{"error":"account_deleted"}"#,
    )
    .await;
    add(
        cases,
        "account_deleted",
        start_result(task).await,
        &["record_account_deleted"],
    );
    for (op, short) in ops.into_iter().zip(["state", "confirm", "cancel"]) {
        add(
            cases,
            &format!("signed_out_{short}"),
            invoke(Some(&removal), true, op, input(op, ID)).await,
            &[],
        );
    }
}

#[tokio::test]
async fn desktop_removal_relaunched_desktop_reads_and_cancels_through_dispatch() {
    let rig = Rig::new().await;
    let key = PublicKey::from_hex(TARGET).unwrap();
    rig.fixture.seed(&[key]);
    rig.fixture
        .store
        .set_enrollment_field("device_list_is_whole", &json!(true))
        .unwrap();
    rig.complete_target();
    rig.fixture.removal_other_list_live(&rig.shared, true);
    let handler = tests::test_handler();
    let state = handler.state.clone();
    *state.store.lock().unwrap() = Some(rig.fixture.store.clone());
    assert!(state.removal_other.set(rig.removal.clone()).is_ok());
    let mut module = ModuleHarness::start(move |_| handler, vec![]).await;
    let app = removal_other_surface::DESKTOP_APP;
    let first = module
        .bind_route(bind(7, Some(Principal::Direct), Some(app)))
        .await;
    let (start, ()) = tokio::join!(
        call(
            &mut module,
            first,
            removal_other::START,
            start_input(ID, key, "computer", "passkey")
        ),
        async { accept_start(rig.start_request().await).await },
    );
    assert_eq!(start.0, FrameType::Response);
    assert_eq!(start.1["state"], "browser");
    assert!(start.1["approval_url"].is_string());
    FedModuleHandler {
        state: state.clone(),
    }
    .on_route_gone(&first)
    .await;
    let mut relaunch = bind(8, Some(Principal::Direct), Some(app));
    relaunch.peer.operator_app = Some(subc_protocol::peer::OperatorApp::new(app, 91));
    let relaunched = module.bind_route(relaunch).await;
    assert_eq!(
        call(
            &mut module,
            relaunched,
            removal_other::STATE,
            json!({"id": ID})
        )
        .await,
        start
    );
    let (kind, reply) = call(
        &mut module,
        relaunched,
        removal_other::CANCEL,
        json!({"id": ID}),
    )
    .await;
    assert_eq!(kind, FrameType::Response);
    assert_eq!(reply["state"], "cancelled");
    assert!(reply.get("approval_url").is_none());
    state.registration_teardown.finished.cancel();
    module.shutdown().await;
}

#[tokio::test]
async fn desktop_removal_vectors_match_production() {
    let rig = Rig::new().await;
    let mut cases = Vec::new();
    for (op, short) in OPS.into_iter().zip(["start", "state", "confirm", "cancel"]) {
        add(
            &mut cases,
            &format!("unavailable_{short}"),
            invoke(None, true, op, params(op)).await,
            &[],
        );
    }
    let operation = sample_start(&rig, &mut cases).await;
    sample_durable(&rig, &mut cases, operation).await;
    sample_visibility(&rig, &mut cases).await;
    let samples = json!({
        "version": "device-removal-other/v1",
        "test_only": "All names, identifiers and secrets are invented test data.",
        "cases": cases,
    });
    let bytes = format!("{}\n", serde_json::to_string_pretty(&samples).unwrap());
    let sums = format!(
        "{:x}  desktop-device-removal-v1.json\n",
        sha2::Sha256::digest(bytes.as_bytes())
    );
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some(output) = std::env::var_os("DESKTOP_DEVICE_REMOVAL_V1_VECTOR_OUTPUT") {
        let directory = root.join("../..").join(output);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("desktop-device-removal-v1.json"), &bytes).unwrap();
        std::fs::write(directory.join("desktop-device-removal-v1.sha256"), &sums).unwrap();
        return;
    }
    let published = root.join("tests/vectors");
    assert_eq!(
        std::fs::read(published.join("desktop-device-removal-v1.json")).unwrap(),
        bytes.as_bytes()
    );
    assert_eq!(
        std::fs::read_to_string(published.join("desktop-device-removal-v1.sha256")).unwrap(),
        sums
    );
}

#[test]
fn desktop_removal_vectors_match_the_documented_field_table() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/desktop-device-removal-v1.json");
    let samples: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let cases: BTreeMap<_, _> = samples["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| (case["name"].as_str().unwrap(), case))
        .collect();
    assert_eq!(cases.len(), samples["cases"].as_array().unwrap().len());

    let set = ["scope", "entries"];
    let deadline = ["expires_at_ms"];
    let callback = ["callback_received", "expires_at_ms"];
    let waiting = ["comparison_phrase", "expires_at_ms"];
    let decision = ["scope", "entries", "removal_id"];
    let table: &[(&str, &str, &[&str], &[&str])] = &[
        ("starting", "starting", &[], &[]),
        ("cancelled", "cancelled", &[], &[]),
        ("expired", "expired", &[], &[]),
        (
            "browser_waiting_with_url",
            "browser",
            &set,
            &["comparison_phrase", "expires_at_ms", "approval_url"],
        ),
        ("browser_waiting_without_url", "browser", &set, &waiting),
        ("browser_code_saved", "browser", &set, &callback),
        (
            "browser_completion_may_have_been_sent",
            "browser",
            &set,
            &callback,
        ),
        ("browser_proof_saved", "browser", &set, &callback),
        ("review_without_challenge", "review", &deadline, &[]),
        (
            "review_single_entry",
            "review",
            &set,
            &["review", "expires_at_ms"],
        ),
        (
            "review_unnamed_links",
            "review",
            &set,
            &["review", "expires_at_ms"],
        ),
        (
            "review_paired_with_links",
            "review",
            &set,
            &["review", "expires_at_ms", "last_approver_warning"],
        ),
        (
            "confirming",
            "confirming",
            &set,
            &["expires_at_ms", "last_approver_warning"],
        ),
        ("removing", "removing", &set, &["last_approver_warning"]),
        (
            "cancel_too_late",
            "removing",
            &set,
            &["last_approver_warning"],
        ),
        (
            "removing_update_required",
            "removing",
            &set,
            &["last_approver_warning", "update_required"],
        ),
        ("retiring", "retiring", &decision, &[]),
        (
            "retiring_target_absent",
            "retiring",
            &decision,
            &["target_absent"],
        ),
        ("removed", "removed", &decision, &[]),
        (
            "unconfirmed",
            "unconfirmed",
            &set,
            &["last_approver_warning"],
        ),
        (
            "unconfirmed_target_absent",
            "unconfirmed",
            &set,
            &["last_approver_warning", "target_absent"],
        ),
        ("refused_restart_required", "refused", &["reason"], &[]),
        ("refused_target_changed", "refused", &["reason"], &[]),
        ("refused_account_changed", "refused", &["reason"], &[]),
        ("refused_service_refused", "refused", &["reason"], &[]),
        (
            "refused_rate_limited",
            "refused",
            &["reason", "retry_after_ms"],
            &[],
        ),
        (
            "refused_rate_limited_wait_over",
            "refused",
            &["reason", "retry_after_ms"],
            &[],
        ),
    ];
    use std::collections::BTreeSet;
    for (name, state, first, second) in table {
        let reply = &cases[name]["reply"];
        let fields = reply.as_object().unwrap();
        let expected = ["id", "kind", "target_fingerprint", "state"]
            .into_iter()
            .chain(first.iter().copied())
            .chain(second.iter().copied())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            fields.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            expected,
            "{name}"
        );
        assert_eq!(reply["state"], *state, "{name}");
        assert_eq!(reply["id"], ID);
        assert_eq!(reply["kind"], "computer");
        assert_eq!(reply["target_fingerprint"].as_str().unwrap().len(), 32);
        for flag in [
            "callback_received",
            "last_approver_warning",
            "target_absent",
            "update_required",
        ] {
            if expected.contains(flag) {
                assert_eq!(reply[flag], true, "{name}");
            }
        }
        if expected.contains("expires_at_ms") {
            let deadline = match *name {
                "browser_code_saved" => EXPIRES - 10_000,
                "browser_completion_may_have_been_sent" => EXPIRES - 20_000,
                _ => EXPIRES,
            };
            assert_eq!(reply["expires_at_ms"].as_u64(), Some(deadline), "{name}");
        }
        if expected.contains("reason") {
            assert_eq!(
                reply["reason"],
                name.strip_prefix("refused_")
                    .unwrap()
                    .trim_end_matches("_wait_over")
            );
        }
        if expected.contains("entries") {
            let entries = reply["entries"].as_array().unwrap();
            assert_eq!(entries[0]["device_id"], TARGET, "{name}");
            let mut ids = BTreeSet::new();
            let mut link = "";
            for (at, entry) in entries.iter().enumerate() {
                let id = entry["device_id"].as_str().unwrap();
                assert!(ids.insert(id));
                let fields = entry.as_object().unwrap();
                assert_eq!(
                    fields.len(),
                    if fields.contains_key("name") {
                        assert!(entry["name"].is_string());
                        4
                    } else {
                        3
                    }
                );
                if entry["roster"] == "machine" {
                    assert_eq!(at, 1);
                    assert_eq!(entry["kind"], "computer");
                    assert!(!fields.contains_key("name"));
                    assert_eq!(id.len(), 26);
                    assert_eq!(reply["scope"], "account");
                } else {
                    assert_eq!(entry["roster"], "rendezvous");
                    assert!(matches!(
                        entry["kind"].as_str(),
                        Some("connection" | "phone" | "computer")
                    ));
                    assert_eq!(id.len(), 64);
                    if at != 0 {
                        assert!(id > link);
                        link = id;
                    }
                }
            }
            assert!((1..=51).contains(&entries.len()));
            assert!(
                entries
                    .iter()
                    .filter(|entry| entry["roster"] == "rendezvous")
                    .count()
                    <= 50
            );
        }
    }
    assert_eq!(
        cases
            .values()
            .filter(|case| case.get("reply").is_some())
            .count(),
        table.len()
    );
    assert_eq!(
        cases["review_single_entry"]["reply"]["entries"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        cases["review_unnamed_links"]["reply"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .skip(1)
            .filter(|entry| entry["kind"] == "connection" && entry.get("name").is_none())
            .count(),
        3
    );

    type ErrorCase<'a> = (&'a str, &'a str, &'a [(&'a str, Value)]);
    let errors: &[ErrorCase<'_>] = &[
        ("not_authorized", "fed_not_authorized", &[]),
        ("missing_method", "fed_bad_request", &[]),
        ("method_not_string", "fed_bad_request", &[]),
        ("stale_list", "account_list_unavailable", &[]),
        (
            "paired_phone_outside_complete_current_list",
            "not_in_account",
            &[],
        ),
        ("incomplete_target", "target_uncertain", &[]),
        ("self_target", "target_is_self", &[]),
        ("id_conflict", "id_conflict", &[]),
        ("another_accounts_start_id", "id_conflict", &[]),
        (
            "removal_in_progress",
            "removal_in_progress",
            &[("id", json!(ID))],
        ),
        ("unsupported_method", "unsupported_method", &[]),
        ("service_method_unsupported", "unsupported_method", &[]),
        ("service_target_gone", "not_in_account", &[]),
        ("service_self_target", "target_is_self", &[]),
        ("build_off", "unavailable", &[]),
        ("feature_missing", "unavailable", &[]),
        ("service_unavailable", "unavailable", &[]),
        ("invalid_start_success", "unavailable", &[]),
        (
            "start_wait",
            "unavailable",
            &[("retry_after_ms", json!(3_600_000))],
        ),
        (
            "start_update_required",
            "unavailable",
            &[("update_required", json!(true))],
        ),
        (
            "later_start_route_closed",
            "unavailable",
            &[("update_required", json!(true))],
        ),
        ("review_changed", "review_changed", &[]),
        ("no_current_review", "review_changed", &[]),
        ("proof_unavailable", "unavailable", &[]),
        ("confirm_build_off", "unavailable", &[]),
        ("account_deleted", "not_enrolled", &[]),
    ];
    for (name, case) in cases.iter().filter(|(_, case)| case.get("error").is_some()) {
        let (reason, extra) =
            if let Some((_, reason, extra)) = errors.iter().find(|row| row.0 == *name) {
                (*reason, *extra)
            } else if name.starts_with("unknown_")
                || name.starts_with("purged_")
                || name.starts_with("another_account_")
                || name.starts_with("signed_out_")
            {
                assert_eq!(case["error"], cases["unknown_state"]["error"], "{name}");
                ("not_found", &[][..])
            } else if name.starts_with("unavailable_") {
                ("unavailable", &[][..])
            } else {
                panic!("missing error contract for {name}")
            };
        let error = &case["error"];
        assert!(error["message"].is_string(), "{name}");
        if reason.starts_with("fed_") {
            assert_eq!(error["code"], reason, "{name}");
            assert_eq!(error.as_object().unwrap().len(), 2, "{name}");
        } else {
            assert_eq!(error["code"], "fed_operation_failed", "{name}");
            let mut detail = json!({"reason": reason});
            for (field, value) in extra {
                detail[*field] = value.clone();
            }
            assert_eq!(error["detail"], detail, "{name}");
        }
    }
    for (name, _, _) in errors {
        assert!(cases[name].get("error").is_some(), "{name}");
    }
    assert_eq!(
        cases["refused_rate_limited"]["reply"]["retry_after_ms"],
        3_600_000
    );
    assert_eq!(
        cases["refused_rate_limited_wait_over"]["reply"]["retry_after_ms"],
        0
    );
    for (name, count) in [
        ("feature_missing", 1),
        ("browser_waiting_with_url", 2),
        ("start_wait", 2),
        ("start_update_required", 1),
        ("removing_update_required", 1),
        ("account_deleted", 1),
    ] {
        let service = cases[name]["service"].as_array().unwrap();
        assert_eq!(service.len(), count, "{name}");
        assert!(service
            .iter()
            .all(|reply| reply["source"] == "constructed" && reply["case"].is_string()));
    }
}

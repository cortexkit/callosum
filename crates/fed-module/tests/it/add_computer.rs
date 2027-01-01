//! Adding by code across real CortexKit services and Callosum processes.

mod phone;

use super::{
    first_day::{
        account_service::{AccountService, ACCOUNT},
        all_is_well, ck_callosum, connect, environment, health_until, install, is_signed_in,
        join_step, listen_address, notice_until, sign_in, subscribe, until, FixedAddress,
        MACHINE_KEY, WAIT,
    },
    introduce::{seed_pairings, Computer},
    qr_pairing::OperatorEventsOnFailure,
    remote_pairing::{call, DESKTOP_APPROVAL_HARNESS},
};
use crate::common::{
    catalog_modules, ckdev_binary, ckdev_callosum, connect_consumer,
    forwarded_provider::{
        wait_pinned, Driver, ProviderLink, ProviderReply, FLEET, FLEET_ORIGIN_ENV, FLEET_PROBE,
    },
    rig_profile, seed_computer_roster, start_installed_daemon, stop_daemon_retaining,
    unique_temp_dir, wait_for_callosum_listener, DaemonRig,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fed_core::identity::DeviceKeypair;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use subc_client_rs::{CallError, CallOptions, SubcConsumer};
use subc_protocol::{BindIdentity, RouteTarget};
use tokio::{
    sync::{Semaphore, SemaphorePermit},
    time::{sleep, timeout, Instant},
};

const S1: &str = "Studio";
const S2: &str = "Server";
const N: &str = "New computer";
const ADD_OPEN: &str = "callosum.computer_add_open";
const ADD_CONFIRM: &str = "callosum.computer_add_confirm";
const ADD_READ: &str = "callosum.computer_add_read";
const ADD_WATCH: &str = "callosum.computer_add_watch";
const DEVICES: &str = "callosum.devices_read";
const HOLD_MS: u64 = 600_000;
static RIGS: Semaphore = Semaphore::const_new(2);

struct Host {
    daemon: DaemonRig,
    home: FixedAddress,
    config: Value,
    _events_on_failure: OperatorEventsOnFailure,
}

fn host_environment(rig: &Path) -> Vec<(&'static str, std::ffi::OsString)> {
    let mut vars = Vec::from(environment(rig));
    vars.extend([
        ("SUBC_TEST_OPERATOR_TIMEOUT_MS", "30000".into()),
        (
            "SUBC_TEST_OPERATOR_APP_HARNESS",
            DESKTOP_APPROVAL_HARNESS.into(),
        ),
    ]);
    vars
}

impl Host {
    async fn start(
        subc: &Path,
        program: &Path,
        rig: PathBuf,
        home: FixedAddress,
        initial: Option<Value>,
        modules: Value,
    ) -> Self {
        std::fs::write(
            rig.join("operator-script"),
            "approve-interactively\n".repeat(16),
        )
        .unwrap();
        let events = OperatorEventsOnFailure(rig.join("operator-events"));
        let mut config = json!({"version":1,"storage":{"backend":"sqlite"},"modules":modules});
        config["modules"]["callosum"] = json!({
            "program": program, "reserved": true, "reserved_prefixes": ["fed:"],
            "env": {"CALLOSUM_ALLOW_INSECURE_ENROLLMENT": "1",
                "CK_CALLOSUM_TEST_LOOPBACK_CANDIDATES": "1",
                "CK_CALLOSUM_TEST_COMPUTER_APPROVAL_CLOCK": rig.join("approval-clock")},
        });
        let mut starting = config.clone();
        let already_paired = initial.is_some();
        if let Some(initial) = initial {
            starting["modules"]["callosum"]["test_fixture"] = initial;
        }
        let env = host_environment(&rig);
        let daemon = start_installed_daemon(subc, rig, starting, WAIT, &env).await;
        let health = health_until(
            &daemon,
            "Callosum serves its installed identity",
            all_is_well,
        )
        .await;
        let address = if already_paired {
            wait_for_callosum_listener(&daemon, WAIT).await
        } else {
            // A fresh computer reports its bound address but accepts no peer
            // until it has paired. Its home still needs to know where to dial.
            assert_eq!(
                health["metrics"]["rendezvous"], "not_enrolled",
                "N starts without an account: {health}"
            );
            listen_address(&health)
        };
        home.lead_to(&address);
        Self {
            daemon,
            home,
            config,
            _events_on_failure: events,
        }
    }

    async fn restart(self, subc: &Path) -> Self {
        let Host {
            daemon,
            home,
            config,
            _events_on_failure,
        } = self;
        let rig = stop_daemon_retaining(daemon, WAIT).await;
        let env = host_environment(&rig);
        let daemon = start_installed_daemon(subc, rig, config.clone(), WAIT, &env).await;
        let health = health_until(
            &daemon,
            "Callosum rejoined its account after restart",
            is_signed_in,
        )
        .await;
        home.lead_to(&listen_address(&health));
        Self {
            daemon,
            home,
            config,
            _events_on_failure,
        }
    }

    fn advance(&self) {
        let file = self.daemon.rig.join("approval-clock");
        let temporary = file.with_extension("next");
        std::fs::write(&temporary, HOLD_MS.to_string()).unwrap();
        std::fs::rename(temporary, file).unwrap();
    }

    fn questions(&self) -> Vec<Value> {
        std::fs::read_to_string(self.daemon.rig.join("operator-events"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|event| event["event"] == "prompt_shown")
            .collect()
    }

    async fn rpc(&self, method: &str, params: Value) -> Value {
        rpc(&connect(&self.daemon).await, method, params).await
    }
}

async fn rpc(client: &SubcConsumer, method: &str, params: Value) -> Value {
    call(client, method, params)
        .await
        .unwrap_or_else(|error| panic!("{method} failed: {error:?}"))
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("reply has no text field {key}: {value}"))
}

fn entries<'a>(value: &'a Value, member: &str) -> impl Iterator<Item = &'a Value> {
    value[member].as_array().into_iter().flatten()
}

fn row<'a>(reply: &'a Value, id: &str) -> Option<&'a Value> {
    entries(reply, "adds").find(|add| add["request"] == id)
}

fn peer<'a>(reply: &'a Value, fingerprint: &str) -> Option<&'a Value> {
    entries(reply, "devices").find(|device| device["fingerprint"] == fingerprint)
}

fn paired(device: &Value) -> bool {
    device["trust"] == "verified"
}

fn linked(device: &Value) -> bool {
    paired(device) && device["tunnel"] == "established"
}

async fn poll<T: std::fmt::Debug>(
    what: &str,
    mut read: impl AsyncFnMut() -> T,
    ok: impl Fn(&T) -> bool,
) -> T {
    let deadline = Instant::now() + WAIT;
    loop {
        let last = tokio::time::timeout_at(deadline, read())
            .await
            .unwrap_or_else(|_| panic!("reading the state timed out while waiting for {what}"));
        if ok(&last) {
            return last;
        }
        assert!(
            Instant::now() + Duration::from_millis(50) < deadline,
            "never saw {what}; last reply: {last:?}"
        );
        sleep(Duration::from_millis(50)).await;
    }
}

struct Rig {
    service: AccountService,
    program: PathBuf,
    subc: PathBuf,
    studio: Computer,
    server: Computer,
    s1: Host,
    s2: Host,
    n: Host,
    baseline: [usize; 3],
    _providers: [ProviderLink; 2],
    _slot: SemaphorePermit<'static>,
}

impl Rig {
    async fn start(other_network: bool, introductions: bool, phone: Option<&phone::Phone>) -> Self {
        let _slot = timeout(WAIT * 12, RIGS.acquire())
            .await
            .expect("no three-daemon rig slot became free")
            .unwrap();
        let service = AccountService::start().await;
        service.offer_adds(other_network);
        let subc = ckdev_binary(PathBuf::from(
            std::env::var_os("CALLOSUM_OPERATOR_TEST_DAEMON").expect(
                "set CALLOSUM_OPERATOR_TEST_DAEMON to ck-subc-under-test built with test-support",
            ),
        ));
        let program = ckdev_callosum();
        let (studio, server) = (Computer::new(S1), Computer::new(S2));
        let (s1_home, s2_home, n_home) = tokio::join!(
            FixedAddress::new(),
            FixedAddress::new(),
            FixedAddress::new()
        );
        let target = ProviderLink::start(
            FLEET,
            Driver::FleetRecorder(Box::new(|frame| {
                if frame.header.channel == 0 {
                    ProviderReply::Ack
                } else {
                    let request: Value = serde_json::from_slice(&frame.body).unwrap();
                    match text(&request, "method") {
                        "fleet.waits_on" => {
                            assert_eq!(request["params"]["agent_id"], "agent_new");
                            ProviderReply::FleetResponse(br#"{"computer":"Server"}"#.to_vec())
                        }
                        "notice.post" => {
                            check_notice(&request["params"]);
                            ProviderReply::FleetResponse(b"{}".to_vec())
                        }
                        method => {
                            panic!("the S2 provider received an unexpected operation {method}")
                        }
                    }
                }
            })),
        )
        .await;
        let origin = ProviderLink::start(
            FLEET,
            Driver::FleetRecorder(Box::new(|_| ProviderReply::Ack)),
        )
        .await;
        let mut origin_config = origin.module_config();
        origin_config["env"][FLEET_ORIGIN_ENV] = json!("1");
        let programs = (subc.as_path(), program.as_path());
        let s1 = old_host(
            &service,
            programs,
            s1_home,
            &studio,
            (&server, &s2_home.address),
            phone,
            json!({}),
        )
        .await;
        let s2 = old_host(
            &service,
            programs,
            s2_home,
            &server,
            (&studio, &s1.home.address),
            phone,
            json!({(FLEET): target.module_config()}),
        )
        .await;
        let n_dir = install(&service);
        let n = Host::start(
            &subc,
            &program,
            n_dir,
            n_home,
            None,
            json!({(FLEET): origin_config}),
        )
        .await;
        let ((), ()) = tokio::join!(
            sign_in(&s1.daemon, &program, &service, S1),
            sign_in(&s2.daemon, &program, &service, S2)
        );
        for signed in [&s1, &s2] {
            health_until(
                &signed.daemon,
                "the already paired computer is signed in",
                is_signed_in,
            )
            .await;
            let client = connect(&signed.daemon).await;
            let mut list = subscribe(
                &client,
                fed_module::PAIRING_CANDIDATES_WATCH_OPERATION,
                json!({}),
            )
            .await;
            notice_until(
                &mut list,
                "the already paired computer received its signed device list",
                |notice| notice["registry"] == "synced",
            )
            .await;
        }
        poll(
            "S1 connected to S2 before the add",
            async || s1.rpc(DEVICES, json!({})).await,
            |reply| peer(reply, &server.fingerprint()).is_some_and(linked),
        )
        .await;
        poll(
            "S2 connected to S1 before the add",
            async || s2.rpc(DEVICES, json!({})).await,
            |reply| peer(reply, &studio.fingerprint()).is_some_and(linked),
        )
        .await;
        if introductions {
            s2.rpc("callosum.remote_pairing_permission_set", json!({"fingerprint":studio.fingerprint(),"phone":false,"app":false,"computer":true})).await;
        }
        let permitted = server.fingerprint();
        poll(
            "S1 received S2's current permission to introduce computers",
            async || s1.rpc(DEVICES, json!({})).await,
            |view| {
                peer(view, &permitted).is_some_and(|row| {
                    row["lets_us_add"].is_array()
                        && entries(row, "lets_us_add").any(|entry| entry == "computer")
                            == introductions
                })
            },
        )
        .await;
        let baseline = [
            s1.questions().len(),
            s2.questions().len(),
            n.questions().len(),
        ];
        assert_eq!(baseline[2], 0, "N is fresh before the code");
        assert_eq!(
            n.rpc("callosum.identity_read", json!({})).await["account_name"],
            Value::Null
        );
        Self {
            service,
            program,
            subc,
            studio,
            server,
            s1,
            s2,
            n,
            baseline,
            _providers: [target, origin],
            _slot,
        }
    }

    fn questions(&self, s1: usize, s2: usize, n_max: usize) {
        let seen = [self.s1.questions(), self.s2.questions(), self.n.questions()];
        assert_eq!(
            seen[0].len(),
            self.baseline[0] + s1,
            "S1 questions: {:?}",
            seen[0]
        );
        assert_eq!(
            seen[1].len(),
            self.baseline[1] + s2,
            "S2 questions: {:?}",
            seen[1]
        );
        assert!(
            seen[2].len() <= self.baseline[2] + n_max,
            "N questions: {:?}",
            seen[2]
        );
    }

    async fn status(&self) -> Value {
        let printed = ck_callosum(
            &self.n.daemon,
            &self.program,
            &["join", "status", "--with-new"],
            None,
        )
        .await;
        serde_json::from_str(&printed)
            .unwrap_or_else(|error| panic!("join status didn't print JSON: {error}: {printed}"))
    }

    async fn join(&self, step: &str, args: Value) -> Value {
        join_step(&self.n.daemon, &self.program, step, Some(&args)).await
    }
}

fn check_notice(params: &Value) {
    assert_eq!(params["severity"], "attention", "{params}");
    if text(params, "client_id").starts_with("approvers-") {
        // The daemon may take ownership of the phone's pre-staged key as it
        // starts, before the new computer is even in the account.
        assert!(
            text(params, "title").ends_with("can approve settings on this computer."),
            "{params}"
        );
        assert!(
            text(params, "body").contains("could do this before, too"),
            "{params}"
        );
    } else if let Some(pair) = text(params, "key").strip_prefix("computer-approval:") {
        assert!(
            pair.split_once(':')
                .is_some_and(|(approval_id, fingerprint)| [approval_id, fingerprint]
                    .into_iter()
                    .all(|hex| hex.len() == 32 && hex.bytes().all(|c| c.is_ascii_hexdigit()))),
            "{params}"
        );
        assert_eq!(
            params["client_id"],
            format!("computer-approval:{pair}:granted")
        );
        assert_eq!(
            params["title"],
            format!(
                "{N} works with this computer now, allowed on {}.",
                phone::PHONE
            )
        );
    } else {
        assert!(text(params, "key").starts_with("introduced:"), "{params}");
        assert!(
            text(params, "title")
                .starts_with(&format!("{N} is now paired with this computer, through ")),
            "{params}"
        );
    }
}

async fn old_host(
    service: &AccountService,
    (subc, program): (&Path, &Path),
    home: FixedAddress,
    own: &Computer,
    (other, address): (&Computer, &str),
    phone: Option<&phone::Phone>,
    modules: Value,
) -> Host {
    // start_installed_daemon installs this fixture's settings and vault
    // identity before starting the already-paired computer.
    let rig = unique_temp_dir(own.name);
    let store = seed_computer_roster(&rig, other.public());
    let key_file = rig.join("fixture-key");
    own.key.save(&key_file).unwrap();
    seed_pairings(&store, own, &[other]);
    let mut peers = vec![
        json!({"name":other.name,"public_key_hex":other.public().to_hex(),"address":address,"bind_identity":{"session":other.name}}),
    ];
    if let Some(phone) = phone {
        peers.push(phone.prepare(&store, own.name));
    }
    let fixture = rig_profile(
        json!({"device_key_path":key_file,"listen_addr":"127.0.0.1:0","peers":peers,
        "rendezvous":{"account":true,"control_url":service.control_url(),"relay_base_url":"wss://127.0.0.1:9"}}),
    );
    service.observe_listener(&own.public().to_hex(), &home.address);
    Host::start(subc, program, rig, home, Some(fixture), modules).await
}

struct Exchange {
    id: String,
    secret: String,
    material: Value,
    machine: DeviceKeypair,
    digits: String,
    qr: String,
}

impl Exchange {
    async fn start(rig: &Rig, machine: DeviceKeypair) -> Self {
        let prompts_before = rig.n.questions().len();
        let id = fresh_request_id();
        let secret = random_secret();
        let machine_key = machine.cloud_signing_public_hex().unwrap();
        std::fs::write(
            rig.n.daemon.rig.join("claustrum-signing-keys.json"),
            json!({(MACHINE_KEY): machine_key}).to_string(),
        )
        .unwrap();
        let start = rig
            .join(
                "new-start",
                json!({"request":id,"machine_key_id":MACHINE_KEY,"machine_public_key":machine_key,
            "name":N,"system": std::env::consts::OS,"connect_only":false}),
            )
            .await;
        let decoded = URL_SAFE_NO_PAD.decode(&secret).unwrap();
        let (status, made) = http(&rig.service, "POST", "/v1/adds", None,
            Some(json!({"request_id":id,"secret_sha256":hex::encode(Sha256::digest(decoded)),"m0":start["m0"]}))).await;
        assert_eq!(status, 201, "N opens an account request: {made}");
        let code = rig
            .join("new-code", json!({"request":id,"find":made["find"]}))
            .await;
        assert!(
            rig.n.questions().len() <= prompts_before + 1,
            "N asked more than once before displaying this code"
        );
        Self {
            id,
            secret,
            material: start["material"].clone(),
            machine,
            digits: text(&code, "digits").into(),
            qr: text(&code, "qr").into(),
        }
    }

    fn fingerprint(&self) -> String {
        fed_core::identity::PublicKey::from_hex(text(&self.material, "x25519_pubkey_hex"))
            .unwrap()
            .fingerprint()
    }

    async fn read(&self, rig: &Rig, after: usize) -> Value {
        let (status, reply) = self
            .http(rig, "GET", &format!("?after={after}"), None)
            .await;
        assert_eq!(status, 200, "N reads its account request: {reply}");
        reply
    }

    async fn http(
        &self,
        rig: &Rig,
        method: &str,
        suffix: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        http(
            &rig.service,
            method,
            &format!("/v1/adds/{}{suffix}", self.id),
            Some(&self.secret),
            body,
        )
        .await
    }

    async fn message(&self, rig: &Rig, n: u64, cli: &str, from: &str, to: &str) -> Value {
        let message = poll(
            &format!("message {n} on N"),
            async || self.read(rig, (n - 1) as usize).await,
            |reply| entries(reply, "messages").any(|message| message["n"] == n),
        )
        .await;
        let body = &entries(&message, "messages")
            .find(|message| message["n"] == n)
            .unwrap()["body"];
        let reply = rig.join(cli, json!({"request":self.id, (from):body})).await;
        if !reply[to].is_null() {
            let (status, posted) = self
                .http(
                    rig,
                    "POST",
                    "/messages",
                    Some(json!({"n":n+1,"body":reply[to]})),
                )
                .await;
            assert_eq!(status, 200, "service rejected message {}: {posted}", n + 1);
            assert_eq!(posted["n"], n + 1);
        }
        reply
    }

    async fn adopt(&self, rig: &Rig) {
        let reply = self.read(rig, 4).await;
        assert_eq!(
            reply["state"], "approved",
            "N needs an approval before enrolling"
        );
        let token = text(&reply["add"], "enrollment_authorization");
        let machine = self.machine.cloud_signing_public_hex().unwrap();
        rig.service.observe_listener(
            text(&self.material, "x25519_pubkey_hex"),
            &rig.n.home.address,
        );
        let (status, challenge) = http(&rig.service, "POST", "/v1/device/pair/challenge", None, Some(json!({
            "enrollment_authorization":token,"attestation":text(&reply["add"], "attestation"),
            "machine_ed25519_pubkey_hex":machine,"x25519_pubkey_hex":self.material["x25519_pubkey_hex"],
            "ed25519_pubkey_hex":self.material["ed25519_pubkey_hex"],"platform":self.material["platform"],
            "capabilities":self.material["capabilities"],"push_seal_pubkey_hex":self.material["push_seal_pubkey_hex"],
        }))).await;
        assert_eq!(
            status, 200,
            "the service refused N's pair challenge: {challenge}"
        );
        assert_eq!(challenge["flow_id"], self.id);
        let (machine_sig, proofs) = super::first_day::pair_proofs(
            &rig.n.daemon,
            &rig.program,
            &self.machine,
            &challenge,
            N,
            Some(&self.id),
        )
        .await;
        let challenge_id = text(&challenge, "challenge_id");
        let (status, registration) = http(&rig.service, "POST", "/v1/device/pair", None, Some(json!({
            "enrollment_authorization": token,"challenge_id":challenge_id,"machine_sig_hex":machine_sig,
            "device_ed25519_sig_hex":proofs["device_ed25519_sig_hex"],"device_x25519_proof_hex":proofs["device_x25519_proof_hex"],
        }))).await;
        assert_eq!(
            status, 200,
            "the service refused N's pair proofs: {registration}"
        );
        super::first_day::adopt_pair(&rig.n.daemon, &rig.program, challenge_id, &registration)
            .await;
        assert_eq!(
            rig.service.add_view(&self.id)["state"],
            "joined",
            "the service kept the add's enrollment id"
        );
    }

    async fn accept(&self, rig: &Rig) {
        assert_eq!(
            rig.join("new-accept", json!({"request":self.id})).await["accepted"],
            true
        );
    }
}

fn random_secret() -> String {
    let mut bytes = [0; 32];
    bytes[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    URL_SAFE_NO_PAD.encode(bytes)
}

fn fresh_request_id() -> String {
    const DIGITS: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    // The enrollment keeps this id. Its timestamp must be later than the
    // paired computers' enrollments, just as on a newly installed computer.
    let entropy = uuid::Uuid::new_v4().as_u128() & ((1 << 80) - 1);
    let mut number = (u128::from(fed_core::time::now_ms()) << 80) | entropy;
    let mut id = [b'0'; 26];
    for digit in id.iter_mut().rev() {
        *digit = DIGITS[(number & 31) as usize];
        number >>= 5;
    }
    String::from_utf8(id.to_vec()).unwrap()
}

async fn http(
    service: &AccountService,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let client = cortexkit_fed_client::internet::http_client_builder()
        .no_proxy()
        .timeout(WAIT)
        .build()
        .unwrap();
    let mut request = client.request(
        method.parse().unwrap(),
        format!("{}{path}", service.base_url()),
    );
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    if let Some(body) = body {
        request = request.json(&body);
    }
    let reply = request
        .send()
        .await
        .unwrap_or_else(|error| panic!("{method} {path}: {error}"));
    let status = reply.status().as_u16();
    let body = if status == 204 {
        Value::Null
    } else {
        reply.json().await.unwrap_or_else(|error| {
            panic!("{method} {path} returned {status} without JSON: {error}")
        })
    };
    (status, body)
}

impl Rig {
    async fn review(&self, x: &Exchange) -> Value {
        let client = connect(&self.s1.daemon).await;
        let (opened, answer) = tokio::join!(
            call(&client, ADD_OPEN, json!({"code": x.digits})),
            x.message(self, 1, "new-message", "m1", "m2"),
        );
        assert!(
            answer["m2"].is_string(),
            "N didn't answer the correct code: {answer}"
        );
        let ask = opened.expect("the correct code should show an asking row");
        assert_eq!(
            ask["step"], "asking",
            "S1 must wait for one decision: {ask}"
        );
        assert_eq!(ask["request"], x.id);
        assert_eq!(ask["name"], N);
        assert_eq!(
            entries(&ask, "computers").count(),
            1,
            "only S2 is in the reviewed set: {ask}"
        );
        assert_eq!(
            ask["computers"][0]["fingerprint"],
            self.server.fingerprint()
        );
        self.questions(0, 0, 1);
        ask
    }

    async fn decide(&self, x: &Exchange, ask: &Value) -> Value {
        let client = connect(&self.s1.daemon).await;
        let mut updates = subscribe(&client, ADD_WATCH, json!({})).await;
        notice_until(&mut updates, "watch sees the asking row", |view| {
            row(view, &x.id) == Some(ask)
        })
        .await;
        let confirmed = rpc(
            &client,
            ADD_CONFIRM,
            json!({"request":x.id,"network":ask["network"]["kind"],
            "computers":[self.server.fingerprint()]}),
        )
        .await;
        assert_eq!(
            confirmed["step"], "deciding",
            "there is no receipt yet: {confirmed}"
        );
        notice_until(
            &mut updates,
            "watch sees deciding before N returns the receipt",
            |view| row(view, &x.id).is_some_and(|row| row["step"] == "deciding"),
        )
        .await;
        let approval = x.message(self, 3, "new-approval", "m3", "m4").await;
        assert!(
            approval["m4"].is_string(),
            "N never returned a receipt: {approval}"
        );
        notice_until(
            &mut updates,
            "watch sees approving after N returned its receipt",
            |view| row(view, &x.id).is_some_and(|row| row["step"] == "approving"),
        )
        .await;
        approval
    }

    async fn added(&self, id: &str) -> Value {
        let value = poll(
            "S1's added row",
            async || self.s1.rpc(ADD_READ, json!({})).await,
            |view| row(view, id).is_some_and(|row| row["step"] == "added"),
        )
        .await;
        row(&value, id).unwrap().clone()
    }

    async fn waiting_for_continue(&self, id: &str) {
        poll(
            "S1 shows that its joined computer has not connected yet",
            async || self.s1.rpc(ADD_READ, json!({})).await,
            |view| {
                row(view, id)
                    .is_some_and(|row| row["step"] == "added" && row["waiting_there"] == true)
            },
        )
        .await;
    }

    async fn not_trusted(&self, x: &Exchange) {
        for (name, host, fp) in [
            (S1, &self.s1, x.fingerprint()),
            (S2, &self.s2, x.fingerprint()),
            (N, &self.n, self.studio.fingerprint()),
            (N, &self.n, self.server.fingerprint()),
        ] {
            let devices = host.rpc(DEVICES, json!({})).await;
            assert!(
                !peer(&devices, &fp)
                    .is_some_and(|row| paired(row) || row["tunnel"] == "established"),
                "{name} already trusts or connects to {fp}: {devices}"
            );
        }
    }

    async fn before_continue(&self, x: &Exchange) {
        assert_eq!(self.status().await["accepted"], false);
        let inventory = self.n.rpc(DEVICES, json!({})).await;
        for computer in [&self.studio, &self.server] {
            assert!(
                !peer(&inventory, &computer.fingerprint())
                    .is_some_and(|row| paired(row) || row["tunnel"] == "established"),
                "N already trusts or connects to {} before Continue: {inventory}",
                computer.name
            );
        }
        for (name, host) in [(S1, &self.s1), (S2, &self.s2)] {
            let inventory = host.rpc(DEVICES, json!({})).await;
            assert!(
                !peer(&inventory, &x.fingerprint())
                    .is_some_and(|row| row["tunnel"] == "established"),
                "{name} already connects to N before Continue: {inventory}"
            );
        }
        self.call_server_unavailable().await;
    }

    async fn n_connected(&self, x: &Exchange) {
        let fp = x.fingerprint();
        for (name, host) in [(S1, &self.s1), (S2, &self.s2)] {
            poll(
                &format!("{name} paired and connected to N"),
                async || host.rpc(DEVICES, json!({})).await,
                |view| peer(view, &fp).is_some_and(linked),
            )
            .await;
        }
        let status = poll(
            "N's join status names S1 and S2 as connected",
            async || self.status().await,
            |status| {
                [S1, S2].iter().all(|name| {
                    entries(status, "works_with")
                        .any(|row| row["name"] == *name && row["connected"] == true)
                })
            },
        )
        .await;
        assert_eq!(status["accepted"], true);
        assert_eq!(status["account"], ACCOUNT);
        assert_eq!(status["enrollment_id"], x.id);
    }

    async fn finish(&self, x: &Exchange) {
        self.n_connected(x).await;
        let view = poll(
            "S1 clears waiting_there and marks the link to S2 connected",
            async || self.s1.rpc(ADD_READ, json!({})).await,
            |view| {
                row(view, &x.id).is_some_and(|row| {
                    row["step"] == "added"
                        && row["waiting_there"] == false
                        && row["computers"][0]["link"] == "connected"
                })
            },
        )
        .await;
        let saved = row(&view, &x.id).unwrap();
        assert_eq!(saved["fingerprint"], x.fingerprint());
        assert!(
            saved["approved_at_ms"]
                .as_u64()
                .is_some_and(|time| time > 0),
            "{saved}"
        );
        self.call_server().await;
    }

    async fn call_server(&self) {
        let target = format!("fed:{}:{FLEET}", self.server.fingerprint());
        // A re-export is routable but has no supervised process instance to pin.
        timeout(WAIT, async {
            let mut catalog = connect_consumer(&self.n.daemon.connection_file).await;
            for corr in 1.. {
                if catalog_modules(&mut catalog, corr, WAIT)
                    .await
                    .iter()
                    .any(|row| row["module_id"] == target)
                {
                    return;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("N's live catalog did not list the S2 re-export {target}"));
        let response = self.probe_server(target).await;
        assert_eq!(
            response["response_bytes"],
            json!(br#"{"computer":"Server"}"#),
            "S2 didn't answer N: {response}"
        );
    }

    async fn call_server_unavailable(&self) {
        let target = format!("fed:{}:{FLEET}", self.server.fingerprint());
        let response = self.probe_server(target).await;
        assert_eq!(
            response["route_open_error"]["code"], "unknown_module",
            "N should not have a re-export of S2 yet: {response}"
        );
    }

    async fn probe_server(&self, target: String) -> Value {
        wait_pinned(&self.n.daemon.connection_file, FLEET, None, WAIT).await;
        let client = connect(&self.n.daemon).await;
        let args = json!({"name":FLEET_PROBE,"arguments":{"target":target,"body":json!({"method":"fleet.waits_on","params":{"agent_id":"agent_new"}}).to_string()}});
        let result = client
            .call(
                RouteTarget::ToolProvider {
                    module_id: FLEET.into(),
                },
                BindIdentity::new("add-computer", "terminal"),
                serde_json::to_vec(&args).unwrap(),
                CallOptions {
                    timeout: WAIT,
                    ..Default::default()
                },
            )
            .await
            .expect("N calls S2 through its real Callosum re-export");
        serde_json::from_slice(&result).unwrap()
    }
}

async fn approve(rig: &Rig, x: &Exchange, other: bool) -> Value {
    let ask = rig.review(x).await;
    assert_eq!(ask["network"]["kind"], if other { "other" } else { "same" });
    assert_eq!(ask["computers"][0]["introduction"], "accepted");
    rig.service.hold_approval_reply(true);
    let reply = rig.decide(x, &ask).await;
    rig.service.hold_approval_reply(false);
    let added = rig.added(&x.id).await;
    assert_eq!(
        added["computers"][0]["link"], "waiting",
        "N hasn't connected to S2: {added}"
    );
    reply
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn typed_digits_on_the_same_network() {
    let rig = Rig::start(false, true, None).await;
    let x = Exchange::start(&rig, DeviceKeypair::generate().unwrap()).await;
    let fresh_questions = rig.n.questions().len();
    approve(&rig, &x, false).await;
    x.adopt(&rig).await;
    rig.waiting_for_continue(&x.id).await;
    rig.before_continue(&x).await;
    x.accept(&rig).await;
    rig.finish(&x).await;
    rig.questions(1, 0, fresh_questions);
}

async fn first_add(rig: &Rig) -> Exchange {
    let first = Exchange::start(rig, DeviceKeypair::generate().unwrap()).await;
    approve(rig, &first, false).await;
    first.adopt(rig).await;
    first.accept(rig).await;
    rig.finish(&first).await;
    first
}

async fn leave_and_readd(rig: &mut Rig, first: &Exchange, s2_online: bool) -> Exchange {
    let key = text(&first.material, "x25519_pubkey_hex");
    let original = rig.service.registry_row(key).expect("N's first enrollment");
    assert_eq!(rig.join("leave", json!({})).await, json!({"left":ACCOUNT}));
    rig.baseline = [&rig.s1, &rig.s2, &rig.n].map(|host| host.questions().len());

    // The device identity stays on N. The account machine key was retired with
    // the first enrollment, so the new sign-in supplies a fresh one.
    let second = Exchange::start(rig, DeviceKeypair::generate().unwrap()).await;
    assert_eq!(second.material["x25519_pubkey_hex"], key);
    assert_eq!(
        second.material["ed25519_pubkey_hex"],
        first.material["ed25519_pubkey_hex"]
    );
    assert_ne!(second.id, first.id);
    let fp = first.fingerprint();
    for (name, host) in [(S1, &rig.s1), (S2, &rig.s2)] {
        if name == S2 && !s2_online {
            continue;
        }
        poll(
            &format!("{name} sees N as removed and closes its tunnel before the second approval"),
            async || host.rpc(DEVICES, json!({})).await,
            |view| {
                peer(view, &fp).is_some_and(|row| {
                    row["trust"] == "tombstoned" && row["tunnel"] != "established"
                })
            },
        )
        .await;
    }

    // S1 saves the approval while N still counts as removed: only adoption
    // puts the new enrollment in the account's signed device list.
    approve(rig, &second, false).await;
    assert!(
        rig.service.registry_row(key).is_none(),
        "N was listed before the second adoption"
    );
    second.adopt(rig).await;
    let returned = rig
        .service
        .registry_row(key)
        .expect("N's second enrollment");
    assert_eq!(returned.enrollment_id, second.id);
    assert!(returned.reenrolled_after_tombstone);
    assert!(
        returned
            .supersession_generation
            .unwrap()
            .parse_u64()
            .unwrap()
            > original
                .supersession_generation
                .unwrap()
                .parse_u64()
                .unwrap()
    );
    second.accept(rig).await;
    second
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn a_computer_that_left_is_added_again_and_connects() {
    let mut rig = Rig::start(false, true, None).await;
    let first = first_add(&rig).await;
    let second = leave_and_readd(&mut rig, &first, true).await;
    rig.finish(&second).await;
    rig.questions(1, 0, 1);
}

/// What `key` last answered to the newest introduction that the store's computer made.
fn introduction_answer(store: &Path, key: &str) -> Option<String> {
    rusqlite::Connection::open_with_flags(store, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .ok()?
        .query_row(
            "SELECT CASE WHEN left_key = ?1 THEN left_state || ' ' || left_reason
                         ELSE right_state || ' ' || right_reason END
             FROM introductions_made WHERE ?1 IN (left_key, right_key)
             ORDER BY created_ms DESC LIMIT 1",
            [key],
            |row| row.get(0),
        )
        .ok()?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn a_computer_that_was_off_connects_with_one_that_came_back() {
    let mut rig = Rig::start(false, true, None).await;
    let first = first_add(&rig).await;
    let server_key = rig.server.public().to_hex();
    rig.s2.daemon.shutdown(WAIT).await.unwrap();
    until("S2 is off before N leaves", || {
        !rig.service.is_connected(&server_key)
    })
    .await;
    let second = leave_and_readd(&mut rig, &first, false).await;
    let n = second.fingerprint();
    poll(
        "N reconnects to S1 before S2 starts again",
        async || rig.s1.rpc(DEVICES, json!({})).await,
        |view| peer(view, &n).is_some_and(linked),
    )
    .await;

    // See S2's answer to the new introduction before it can read the new list.
    let release = rig.service.hold_next_registry(&server_key);
    rig.s2 = rig.s2.restart(&rig.subc).await;
    let introduced = rig.s1.daemon.rig.join("data/cortexkit/callosum/store.db");
    // N and S2 connect at once through S2's old pairing, so no link is missing and only
    // S1's store shows the answer.
    until(
        "S2 tells S1 it is waiting for its account list before deciding",
        || introduction_answer(&introduced, &server_key).as_deref() == Some("waiting account"),
    )
    .await;
    let devices = rig.s2.rpc(DEVICES, json!({})).await;
    assert!(
        peer(&devices, &n).is_some_and(paired),
        "S2 should still see N's old pairing: {devices}"
    );
    release
        .send(true)
        .expect("the service still holds S2's first list");

    rig.finish(&second).await;
    rig.questions(1, 0, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn other_network_waits_for_the_service_and_each_computer() {
    let rig = Rig::start(true, true, None).await;
    let x = Exchange::start(&rig, DeviceKeypair::generate().unwrap()).await;
    let fresh_questions = rig.n.questions().len();
    let before_approval = fed_core::time::now_ms();
    let approval = approve(&rig, &x, true).await;
    let after_approval = fed_core::time::now_ms();
    let waiting = x.read(&rig, 4).await;
    assert_eq!(waiting["state"], "approved");
    assert!(
        waiting["add"]["enrollment_authorization"].is_null()
            && waiting["add"]["attestation"].is_null()
    );
    assert_eq!(rig.service.add_view(&x.id)["state"], "waiting");
    assert!(
        (before_approval + HOLD_MS..=after_approval + HOLD_MS)
            .contains(&approval["waits_until_ms"].as_u64().unwrap()),
        "N must wait ten minutes from the approval: {approval}"
    );
    x.accept(&rig).await;
    rig.not_trusted(&x).await;
    rig.call_server_unavailable().await;
    rig.service.advance_add_service();
    x.adopt(&rig).await;
    rig.waiting_for_continue(&x.id).await;
    rig.not_trusted(&x).await;
    rig.n.advance();
    // Let N act on its independently advanced evaluator, without allowing
    // either old computer to gain trust from N's clock.
    poll(
        "N evaluated its approval",
        async || rig.n.rpc(DEVICES, json!({})).await,
        |view| peer(view, &rig.studio.fingerprint()).is_some_and(paired),
    )
    .await;
    for (name, host) in [(S1, &rig.s1), (S2, &rig.s2)] {
        let devices = host.rpc(DEVICES, json!({})).await;
        assert!(
            !peer(&devices, &x.fingerprint()).is_some_and(paired),
            "only N's clock moved but {name} trusts it: {devices}"
        );
    }
    assert!(entries(&rig.status().await, "works_with").all(|row| row["connected"] == false));
    rig.s1.advance();
    poll(
        "S1 evaluates its own elapsed hold",
        async || rig.s1.rpc(DEVICES, json!({})).await,
        |view| peer(view, &x.fingerprint()).is_some_and(paired),
    )
    .await;
    let s2 = rig.s2.rpc(DEVICES, json!({})).await;
    assert!(
        !peer(&s2, &x.fingerprint()).is_some_and(paired),
        "S2's clock still holds the addition: {s2}"
    );
    rig.s2.advance();
    rig.finish(&x).await;
    rig.questions(1, 0, fresh_questions);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn taken_back_before_the_hold_ends() {
    let rig = Rig::start(true, true, None).await;
    let x = Exchange::start(&rig, DeviceKeypair::generate().unwrap()).await;
    approve(&rig, &x, true).await;
    rig.not_trusted(&x).await;
    poll(
        "S2 shows the still-open addition before S1 takes it back",
        async || rig.s2.rpc(ADD_READ, json!({})).await,
        |view| {
            row(view, &x.id)
                .is_some_and(|row| row["step"] == "added" && row["can_take_back"] == true)
        },
    )
    .await;
    let undone = rig
        .s1
        .rpc("callosum.computer_add_take_back", json!({"request":x.id}))
        .await;
    assert!(
        matches!(undone["step"].as_str(), Some("taking_back" | "taken_back")),
        "{undone}"
    );
    poll(
        "S1 marks the row taken_back",
        async || rig.s1.rpc(ADD_READ, json!({})).await,
        |view| row(view, &x.id).is_some_and(|row| row["step"] == "taken_back"),
    )
    .await;
    let ended = x.read(&rig, 4).await;
    assert_eq!(ended["state"], "ended");
    rig.join("new-stop", json!({"request":x.id, "ended":true}))
        .await;
    rig.service.advance_add_service();
    for host in [&rig.s1, &rig.s2, &rig.n] {
        host.advance();
    }
    let ended = x.read(&rig, 4).await;
    assert_eq!(ended["state"], "ended");
    assert!(
        ended["add"].is_null(),
        "the service issued a credential after cancellation: {ended}"
    );
    poll(
        "S2 observed the taken-back addition",
        async || rig.s2.rpc(ADD_READ, json!({})).await,
        |view| row(view, &x.id).is_some_and(|row| row["step"] == "taken_back"),
    )
    .await;
    assert_ne!(rig.status().await["state"], "active");
    rig.not_trusted(&x).await;
    rig.call_server_unavailable().await;
    rig.questions(1, 0, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn wrong_digits_use_up_the_code_then_the_new_code_works() {
    let rig = Rig::start(false, true, None).await;
    let wrong = Exchange::start(&rig, DeviceKeypair::generate().unwrap()).await;
    let digits = wrong.digits.replace(' ', "");
    let (prefix, last) = digits.split_at(digits.len() - 1);
    let bad = format!("{prefix}{}", if last == "0" { "1" } else { "0" });
    let client = connect(&rig.s1.daemon).await;
    let (error, ()) = tokio::join!(call(&client, ADD_OPEN, json!({"code":bad})), async {
        let reply = wrong.message(&rig, 1, "new-message", "m1", "m2").await;
        assert_eq!(reply, json!({"used_up":true}));
        assert_eq!(wrong.http(&rig, "DELETE", "", None).await.0, 204);
    });
    let Err(CallError::Module(error)) = error else {
        panic!("a wrong code must be refused: {error:?}");
    };
    assert_eq!(error.code, "fed_computer_add_refused");
    assert_eq!(error.detail.unwrap()["reason"], "wrong_code");
    rig.questions(0, 0, 1);
    let x = Exchange::start(&rig, wrong.machine).await;
    assert_ne!(x.digits, wrong.digits);
    rig.questions(0, 0, 1);
    approve(&rig, &x, false).await;
    x.adopt(&rig).await;
    rig.waiting_for_continue(&x.id).await;
    x.accept(&rig).await;
    rig.finish(&x).await;
    rig.questions(1, 0, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn resumes_after_receipt_on_s1_and_after_adopting_on_n() {
    let mut rig = Rig::start(false, true, None).await;
    let x = Exchange::start(&rig, DeviceKeypair::generate().unwrap()).await;
    let fresh_questions = rig.n.questions().len();
    let ask = rig.review(&x).await;
    rig.service.hold_approval_reply(true);
    rig.decide(&x, &ask).await;
    until(
        "the service got the signed approval but has not answered S1",
        || rig.service.approval_attempts() == 1,
    )
    .await;
    rig.s1 = rig.s1.restart(&rig.subc).await;
    rig.service.hold_approval_reply(false);
    until("S1 retries its signed approval after restart", || {
        rig.service.approval_attempts() >= 2
    })
    .await;
    rig.added(&x.id).await;
    x.adopt(&rig).await;
    rig.n = rig.n.restart(&rig.subc).await;
    rig.waiting_for_continue(&x.id).await;
    rig.before_continue(&x).await;
    x.accept(&rig).await;
    rig.finish(&x).await;
    rig.questions(1, 0, fresh_questions);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn introduction_from_a_computer_without_permission_still_asks() {
    let rig = Rig::start(false, false, None).await;
    let x = Exchange::start(&rig, DeviceKeypair::generate().unwrap()).await;
    let fresh_questions = rig.n.questions().len();
    let ask = rig.review(&x).await;
    assert_eq!(ask["computers"][0]["introduction"], "asks_there");
    rig.service.hold_approval_reply(true);
    rig.decide(&x, &ask).await;
    rig.service.hold_approval_reply(false);
    rig.added(&x.id).await;
    x.adopt(&rig).await;
    x.accept(&rig).await;
    until(
        "S2 asks its own person about an introduction that S1 cannot allow",
        || rig.s2.questions().len() > rig.baseline[1],
    )
    .await;
    rig.finish(&x).await;
    rig.questions(1, 1, fresh_questions);
}

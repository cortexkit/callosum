//! A customer's first day with Connected Devices, in the order in which it
//! happens: install, sign in, pair a phone, use it, restart.
//!
//! Every other daemon rig puts an identity, a sign-in, a paired device and the
//! store in place before the first start. This one puts nothing there but the
//! settings that a test computer needs. Everything after that comes the way it
//! comes to a customer, and nobody writes into Callosum's store.
//!
//! The stand-ins: the account service ([`account_service`]), the vault and two
//! other modules (`tests/support/`), the account command and the browser
//! sign-in (this test), the person's "Verify it's you" (the daemon's scripted
//! prompt), and an address that stays the same when the computer restarts
//! ([`FixedAddress`]).

pub(super) mod account_service;

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use cortexkit_fed_client::{
    control::{account_binding_for_pin, RegistryStore},
    CredentialStore,
};
use fed_app_stdio::{Device, MemoryStore};
use fed_core::identity::{CloudSigner, DeviceKeypair, PublicKey};
use fed_module::{
    DEVICES_WATCH_OPERATION, IDENTITY_READ_OPERATION, PAIRING_CANDIDATES_WATCH_OPERATION,
    PAIRING_QR_CONFIRM_OPERATION, PAIRING_QR_OPEN_OPERATION, PAIRING_QR_WATCH_OPERATION,
    PUSH_TARGETS_READ_OPERATION,
};
use serde_json::{json, Value};
use subc_client_rs::{CallOptions, ConsumerOptions, SubcConsumer, SubscribeOptions, Subscription};
use subc_protocol::{BindIdentity, FrameType, RouteTarget};
use tokio::{
    io::{copy_bidirectional, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::Command,
    sync::watch,
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout, Instant},
};

use super::{
    qr_pairing::OperatorEventsOnFailure,
    reference_leaf::app_stdio::support::{by_id, App},
    remote_pairing::call as call_computer,
};
use crate::common::{
    ckdev_binary, ckdev_callosum, connect_consumer, control_rpc,
    forwarded_provider::{
        wait_pinned, Driver, LeafProbe, ProviderLink, FLEET, FLEET_ORIGIN_ENV, FLEET_PROBE,
        LEAF as MODULE,
    },
    start_installed_daemon, stop_daemon_retaining, unique_temp_dir, DaemonRig, TempDir,
};
use account_service::{AccountService, ACCOUNT, ACCOUNT_TOKEN};

/// The longest wait for anything that should happen.
pub(super) const WAIT: Duration = Duration::from_secs(30);
/// The app gives up after 30 seconds by itself and then says why, so this limit
/// is a little longer.
const APP_ANSWERS: Duration = Duration::from_secs(40);
const COMPUTER_NAME: &str = "First-day computer";
const PHONE_NAME: &str = "First-day phone";
const GROUP: &str = "first-day";
/// Where the vault keeps this computer's account machine key.
pub(super) const MACHINE_KEY: &str = "signing:ck-account-machine:1";

/// A home address: it stays the same while the computer behind it restarts and
/// gets another port from the system. A customer's computer has a fixed port,
/// which tests that run side by side can't have.
pub(super) struct FixedAddress {
    pub(super) address: String,
    computer: watch::Sender<Option<String>>,
    task: JoinHandle<()>,
}

impl FixedAddress {
    pub(super) async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let (computer, leads_to) = watch::channel(None::<String>);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    Some(_) = connections.join_next() => {}
                    accepted = listener.accept() => {
                        let Ok((mut phone, _)) = accepted else { continue };
                        let Some(computer) = leads_to.borrow().clone() else { continue };
                        connections.spawn(async move {
                            if let Ok(mut computer) = TcpStream::connect(computer).await {
                                let _ = copy_bidirectional(&mut phone, &mut computer).await;
                            }
                        });
                    }
                }
            }
        });
        Self {
            address,
            computer,
            task,
        }
    }

    pub(super) fn lead_to(&self, computer: &str) {
        self.computer.send_replace(Some(computer.to_owned()));
    }
}

impl Drop for FixedAddress {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn management() -> RouteTarget {
    RouteTarget::ManagementSurface {
        module_id: "callosum".into(),
    }
}

fn person() -> BindIdentity {
    BindIdentity::new("first-day", "terminal")
}

/// The local connection of a program that the person runs.
pub(super) async fn connect(daemon: &DaemonRig) -> SubcConsumer {
    SubcConsumer::connect(&daemon.connection_file, ConsumerOptions::default())
        .await
        .expect("connect to the CortexKit service as a local program")
}

/// Ask Callosum for its health until it says what `ready` looks for.
pub(super) async fn health_until(
    daemon: &DaemonRig,
    expected: &str,
    ready: impl Fn(&Value) -> bool,
) -> Value {
    let mut last = Value::Null;
    let found = timeout(WAIT, async {
        let mut control = connect_consumer(&daemon.connection_file).await;
        let mut corr = 0;
        loop {
            corr += 1;
            let reply = control_rpc(
                &mut control,
                corr,
                json!({"op": "supervisor.health_probe", "module_id": "callosum"}),
                WAIT,
            )
            .await;
            last = serde_json::from_slice(&reply.body).unwrap_or_default();
            if reply.header.ty == FrameType::Response && ready(&last) {
                break last.clone();
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    found.unwrap_or_else(|_| {
        panic!("health didn't say within {WAIT:?} that {expected}; it last said: {last}")
    })
}

/// Health as a person reads it: nothing to do, nothing wrong, start finished.
pub(super) fn all_is_well(health: &Value) -> bool {
    let metrics = &health["metrics"];
    health["status"] == "ok"
        && health["summary"].is_null()
        && [
            "startup_stage",
            "identity_error",
            "listen_error",
            "settings_error",
            "rendezvous_credential_error",
        ]
        .iter()
        .all(|fault| metrics[fault].is_null())
}

pub(super) fn is_signed_in(health: &Value) -> bool {
    let metrics = &health["metrics"];
    all_is_well(health) && metrics["rendezvous"] == "connected" && metrics["account"].is_null()
}

pub(super) fn listen_address(health: &Value) -> String {
    let address = health["metrics"]["listen_addr"].as_str();
    address
        .unwrap_or_else(|| panic!("health names no listen address: {health}"))
        .to_owned()
}

/// The process ID of the running Callosum, or `None` while there is none.
async fn callosum_pid(daemon: &DaemonRig) -> Option<u64> {
    let mut control = connect_consumer(&daemon.connection_file).await;
    let reply = control_rpc(
        &mut control,
        1,
        json!({"op": "supervisor.spawn_snapshot"}),
        WAIT,
    )
    .await;
    let snapshot: Value = serde_json::from_slice(&reply.body).unwrap();
    snapshot["live"]
        .as_array()?
        .iter()
        .find(|spawn| spawn["module_id"] == "callosum")?["pid"]
        .as_u64()
}

/// Run `ck callosum <args>` as a person or `ck account` does, against the
/// running program. Returns what it printed.
pub(super) async fn ck_callosum(
    daemon: &DaemonRig,
    program: &Path,
    args: &[&str],
    input: Option<&Value>,
) -> String {
    let mut child = Command::new(program)
        .args(args)
        .env("SUBC_CONNECTION_FILE", &daemon.connection_file)
        .env("XDG_CONFIG_HOME", daemon.rig.join("config"))
        .env("XDG_DATA_HOME", daemon.rig.join("data"))
        .env("XDG_RUNTIME_DIR", daemon.rig.join("runtime"))
        .env_remove("FED_STORE_PATH")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("start ck-callosum");
    let mut stdin = child.stdin.take().unwrap();
    if let Some(input) = input {
        // A command that refuses its arguments closes its input unread. Its exit
        // status and its words below say more than this write's error.
        let _ = stdin.write_all(input.to_string().as_bytes()).await;
    }
    drop(stdin);
    let command = args.join(" ");
    let output = timeout(WAIT, child.wait_with_output())
        .await
        .unwrap_or_else(|_| panic!("`ck callosum {command}` didn't end within {WAIT:?}"))
        .unwrap();
    let printed = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "`ck callosum {command}` failed with {}; it printed: {printed}; and as errors: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    printed
}

/// One step of `ck callosum join`: JSON in, one JSON object out.
pub(super) async fn join_step(
    daemon: &DaemonRig,
    program: &Path,
    step: &str,
    input: Option<&Value>,
) -> Value {
    let printed = ck_callosum(daemon, program, &["join", step], input).await;
    serde_json::from_str(printed.trim())
        .unwrap_or_else(|error| panic!("`join {step}` printed no JSON ({error}): {printed}"))
}

/// What `ck account login --pair` does once the person has signed in in the
/// browser: get the account machine key from the vault, register both halves of
/// this computer with one request, and hand over the half that is Callosum's.
pub(super) async fn sign_in(
    daemon: &DaemonRig,
    program: &Path,
    service: &AccountService,
    name: &str,
) {
    let machine = DeviceKeypair::generate().unwrap();
    let machine_key = machine.cloud_signing_public_hex().unwrap();
    std::fs::write(
        daemon.rig.join("claustrum-signing-keys.json"),
        json!({ (MACHINE_KEY): machine_key }).to_string(),
    )
    .unwrap();

    let input = json!({ "machine_key_id": MACHINE_KEY });
    let material = join_step(daemon, program, "material", Some(&input)).await;
    assert_eq!(
        material["rendezvous_url"],
        service.base_url(),
        "the computer would register with another service than the one in its settings"
    );
    let challenge = service.pair_challenge(&machine_key, &material, name);
    let (signature, proofs) = pair_proofs(daemon, program, &machine, &challenge, name, None).await;
    let challenge_id = challenge["challenge_id"].as_str().unwrap();
    let registration = service
        .pair(challenge_id, &signature, &proofs)
        .unwrap_or_else(|error| panic!("the account service refused the computer: {error}"));
    adopt_pair(daemon, program, challenge_id, &registration).await;
}

pub(super) async fn pair_proofs(
    daemon: &DaemonRig,
    program: &Path,
    machine: &DeviceKeypair,
    challenge: &Value,
    name: &str,
    request: Option<&str>,
) -> (String, Value) {
    let line = format!(
        "ck-pair-machine-v1|{}",
        challenge["transcript_body"].as_str().unwrap()
    );
    let machine_sig = hex::encode(CloudSigner::sign(machine, line.as_bytes()).unwrap());

    let mut input = json!({
        "machine_key_id": MACHINE_KEY,
        "machine_ed25519_pubkey_hex": machine.cloud_signing_public_hex().unwrap(),
        "name": name,
    });
    for member in [
        "account",
        "flow_id",
        "challenge_id",
        "nonce",
        "expires_at_ms",
        "server_eph_x25519_pubkey",
        "pair_approval_fingerprint",
        "metadata_sha256",
    ] {
        input[member] = challenge[member].clone();
    }
    if let Some(request) = request {
        input["request"] = json!(request);
    }
    let proofs = join_step(daemon, program, "proofs", Some(&input)).await;
    (machine_sig, proofs)
}

pub(super) async fn adopt_pair(
    daemon: &DaemonRig,
    program: &Path,
    challenge_id: &str,
    registration: &Value,
) {
    let enrollment_id = registration["enrollment"]["enrollment_id"].clone();
    let input = json!({
        "status": registration["status"],
        "enrollment": registration["enrollment"],
        "device_enrollment_token": registration["device_enrollment_token"],
        "challenge_id": challenge_id,
    });
    assert_eq!(
        join_step(daemon, program, "adopt", Some(&input)).await,
        json!({"enrollment_id": enrollment_id, "already_saved": false})
    );
    let deadline = Instant::now() + WAIT;
    loop {
        let status = join_step(daemon, program, "status", None).await;
        if status["state"] == "active" {
            assert_eq!(status["enrollment_id"], enrollment_id, "{status}");
            assert_eq!(status["account"], ACCOUNT, "{status}");
            return;
        }
        assert!(
            status["state"] == "pending" && Instant::now() < deadline,
            "the approved join never became active: {status}"
        );
        sleep(Duration::from_millis(500)).await;
    }
}

pub(super) async fn subscribe(
    consumer: &SubcConsumer,
    operation: &str,
    params: Value,
) -> Subscription {
    let body = json!({ "method": operation, "params": params }).to_string();
    consumer
        .subscribe(
            management(),
            person(),
            body.into_bytes(),
            SubscribeOptions::default(),
        )
        .await
        .unwrap_or_else(|error| panic!("couldn't subscribe to {operation}: {error:?}"))
}

/// Read notices until one says what `ready` looks for.
pub(super) async fn notice_until(
    notices: &mut Subscription,
    expected: &str,
    ready: impl Fn(&Value) -> bool,
) -> Value {
    let mut last = Value::Null;
    let found = timeout(WAIT, async {
        while let Some(notice) = notices.events().recv().await {
            last = serde_json::from_slice(&notice).unwrap_or_default();
            if ready(&last) {
                return Some(last.clone());
            }
        }
        None
    })
    .await;
    match found {
        Ok(Some(notice)) => notice,
        Ok(None) => panic!("the notices ended before {expected}; the last one: {last}"),
        Err(_) => panic!("no notice within {WAIT:?} that {expected}; the last one: {last}"),
    }
}

fn device<'a>(notice: &'a Value, fingerprint: &str) -> Option<&'a Value> {
    notice["devices"]
        .as_array()?
        .iter()
        .find(|device| device["fingerprint"] == fingerprint)
}

pub(super) async fn until(expected: &str, mut ready: impl FnMut() -> bool) {
    timeout(WAIT, async {
        while !ready() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("it never came to this within {WAIT:?}: {expected}"));
}

pub(super) async fn ask(phone: &mut App, what: &str, line: Value) -> Value {
    timeout(APP_ANSWERS, phone.ask(line))
        .await
        .unwrap_or_else(|_| panic!("the phone said nothing for {APP_ANSWERS:?}: {what}"))
}

async fn next(phone: &mut App, what: &str) -> Value {
    timeout(APP_ANSWERS, phone.next())
        .await
        .unwrap_or_else(|_| panic!("the phone said nothing for {APP_ANSWERS:?}: {what}"))
}

/// Pair the phone by the code that the computer shows, as `ck callosum pair --qr
/// --class phone` does it.
async fn pair_by_code(
    daemon: &DaemonRig,
    phone: &mut App,
    phone_key: PublicKey,
    computer: PublicKey,
    address: &str,
    interactive: bool,
) {
    // The command itself wants a terminal, so its operations are called here.
    let terminal = connect(daemon).await;
    let opened = call_computer(
        &terminal,
        PAIRING_QR_OPEN_OPERATION,
        json!({"class": "phone", "expose_profile": GROUP}),
    )
    .await
    .unwrap_or_else(|error| panic!("the computer shows no code: {error:?}"));
    let window = &opened["window_id"];
    let mut notices = subscribe(
        &terminal,
        PAIRING_QR_WATCH_OPERATION,
        json!({ "window_id": window }),
    )
    .await;
    notice_until(&mut notices, "the code is open", |notice| {
        notice["state"] == "open"
    })
    .await;

    // The code names no address, because this computer listens on loopback only.
    // `addresses` stands for the local network that both would be in.
    let scan = json!({"id": "pair", "op": "pair", "code": opened["qr_payload"],
        "addresses": [address]});
    let deadline = Instant::now() + WAIT;
    let shown = loop {
        let shown = ask(phone, "it should show four words", scan.clone()).await;
        // The phone's own device list is on its way; this uses up no code.
        if shown["error"]["code"] == "not_ready" && Instant::now() < deadline {
            sleep(Duration::from_millis(100)).await;
            continue;
        }
        break shown;
    };
    let words: Vec<_> = shown["event"]["words"]
        .as_array()
        .unwrap_or_else(|| panic!("the phone shows no words after the scan: {shown}"))
        .iter()
        .map(|word| word.as_str().unwrap())
        .collect();
    let claimed = notice_until(&mut notices, "the phone has claimed the code", |notice| {
        notice["state"] == "claimed"
    })
    .await;
    assert_eq!(claimed["fingerprint"], phone_key.fingerprint(), "{claimed}");
    assert_eq!(claimed["device_name"], PHONE_NAME, "{claimed}");
    assert!(
        claimed["already_paired"].is_null(),
        "a phone's first pairing: {claimed}"
    );

    let confirmed = call_computer(
        &terminal,
        PAIRING_QR_CONFIRM_OPERATION,
        json!({ "window_id": window, "words": words.join(" ") }),
    )
    .await;
    if !interactive {
        let Err(subc_client_rs::CallError::Module(error)) = confirmed else {
            panic!("expected a refusal without a prompt: {confirmed:?}");
        };
        assert_eq!(error.code, "fed_operator_confirmation_refused");
        assert_eq!(error.detail.unwrap()["reason"], "unavailable");
        return;
    }
    let confirmed =
        confirmed.unwrap_or_else(|error| panic!("the computer didn't take the words: {error:?}"));
    assert_eq!(confirmed, json!({"result": "granted"}));
    notice_until(&mut notices, "the pairing is granted", |notice| {
        notice["state"] == "granted"
    })
    .await;
    assert_eq!(
        next(phone, "the computer has granted").await,
        json!({"id": "pair", "event": {"granted": true}})
    );
    phone
        .send(json!({"id": "confirm", "op": "pair_confirm", "pair": "pair", "accepted": true}))
        .await;
    let ends = [
        next(phone, "the pairing should end").await,
        next(phone, "the pairing should end").await,
    ];
    assert_eq!(
        by_id(ends),
        [
            json!({"id": "confirm", "ok": {}}),
            json!({"id": "pair", "ok": {"computer": computer.fingerprint()}})
        ]
    );
}

fn read_call(timeout_ms: u64) -> Value {
    json!({"id": "read", "op": "call", "module": MODULE, "method": "read", "params": {},
        "timeout_ms": timeout_ms})
}

fn read_answer() -> Value {
    json!({"id": "read", "ok": {"reply": {"daemon": "target"}}})
}

/// Open a live list on the phone, get its first entry and close it again.
async fn use_live_list(phone: &mut App, when: &str) {
    let open =
        json!({"id": "list", "op": "watch", "module": MODULE, "method": "watch", "params": {}});
    assert_eq!(
        ask(phone, when, open).await,
        json!({"id": "list", "event": {"notice": {"event": "daemon-watch"}}}),
        "the live list has no first entry {when}"
    );
    phone
        .send(json!({"id": "close", "op": "unwatch", "watch": "list"}))
        .await;
    let ends = [next(phone, when).await, next(phone, when).await];
    assert_eq!(
        by_id(ends),
        [
            json!({"id": "close", "ok": {}}),
            json!({"id": "list", "ok": {"ended": "unsubscribed"}})
        ],
        "the live list didn't close {when}"
    );
}

/// The alert targets, asked for by the module that sends alerts. Callosum tells
/// them nobody else.
async fn alert_targets(daemon: &DaemonRig) -> Value {
    let request = json!({ "method": PUSH_TARGETS_READ_OPERATION, "params": {} }).to_string();
    let call = json!({"name": FLEET_PROBE, "arguments": {"target": "callosum", "body": request}});
    let observed = connect(daemon)
        .await
        .call(
            RouteTarget::ToolProvider {
                module_id: FLEET.into(),
            },
            person(),
            call.to_string().into_bytes(),
            CallOptions {
                timeout: WAIT,
                ..CallOptions::default()
            },
        )
        .await
        .unwrap_or_else(|error| panic!("the module that sends alerts didn't answer: {error:?}"));
    let observed: Value = serde_json::from_slice(&observed).unwrap();
    let reply: Vec<u8> = serde_json::from_value(observed["response_bytes"].clone())
        .unwrap_or_else(|_| panic!("Callosum refused to name the alert targets: {observed}"));
    serde_json::from_slice(&reply).unwrap()
}

/// What has to work again after a restart in which nobody changed anything.
async fn everything_is_back(
    daemon: &DaemonRig,
    program: &Path,
    home: &FixedAddress,
    phone: &mut App,
    phone_key: PublicKey,
    identity: &Value,
    when: &str,
) {
    let health = health_until(
        daemon,
        &format!("the computer is signed in and all is well {when}"),
        is_signed_in,
    )
    .await;
    wait_pinned(&daemon.connection_file, MODULE, None, WAIT).await;
    home.lead_to(&listen_address(&health));

    let status = join_step(daemon, program, "status", None).await;
    assert_eq!(status["state"], "active", "signed out {when}: {status}");
    assert_eq!(status["account"], ACCOUNT, "{when}: {status}");
    let terminal = connect(daemon).await;
    let now = call_computer(&terminal, IDENTITY_READ_OPERATION, json!({}))
        .await
        .unwrap_or_else(|error| panic!("no identity {when}: {error:?}"));
    for key in ["x25519_pubkey_hex", "ed25519_pubkey_hex"] {
        assert_eq!(
            now[key], identity[key],
            "the computer is another one {when}"
        );
    }

    // Nobody touches the phone: it dials by itself, and only then can a call
    // get through. Until then each one says why it couldn't.
    let deadline = Instant::now() + WAIT;
    loop {
        let answer = ask(phone, when, read_call(5_000)).await;
        if answer == read_answer() {
            break;
        }
        assert!(
            answer["error"].is_object() && Instant::now() < deadline,
            "the phone's calls don't work {when}: {answer}"
        );
        sleep(Duration::from_millis(100)).await;
    }
    use_live_list(phone, when).await;

    let mut inventory = subscribe(&terminal, DEVICES_WATCH_OPERATION, json!({})).await;
    let fingerprint = phone_key.fingerprint();
    notice_until(
        &mut inventory,
        &format!("the phone is paired and connected {when}"),
        |notice| {
            device(notice, &fingerprint).is_some_and(|phone| {
                phone["trust"] == "verified" && phone["tunnel"] == "established"
            })
        },
    )
    .await;
    health_until(
        daemon,
        &format!("all is well with the phone connected {when}"),
        is_signed_in,
    )
    .await;
}

/// An installation as it is before its first start: two empty folders, except
/// for the few settings that a test computer has to change.
pub(super) fn install(service: &AccountService) -> PathBuf {
    let rig = unique_temp_dir("first-day");
    let _ = std::fs::remove_dir_all(&rig);
    let settings = rig.join("config/cortexkit/callosum.jsonc");
    std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
    let content = json!({
        "network": {
            "listen_address": "127.0.0.1:0",
            "announce_on_local_network": false,
            "router_port_mapping": false,
        },
        "cloud": {
            "service_url": service.control_url(),
            // Nothing listens there. Without it the relay of the real service
            // would be the default.
            "relay_url": "wss://127.0.0.1:9",
        },
    });
    std::fs::write(settings, serde_json::to_vec_pretty(&content).unwrap()).unwrap();
    rig
}

pub(super) fn environment(files: &Path) -> [(&'static str, OsString); 2] {
    [
        (
            "SUBC_TEST_OPERATOR_SCRIPT",
            files.join("operator-script").into_os_string(),
        ),
        (
            "SUBC_TEST_OPERATOR_EVENTS",
            files.join("operator-events").into_os_string(),
        ),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn a_customers_first_day_in_the_real_order() {
    first_day(ckdev_callosum()).await;
}

/// The whole day with the program `first`. The last start is this version's, over
/// everything that `first` has written.
pub(crate) async fn first_day(first: PathBuf) {
    run_day(first, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn pairing_needs_a_person_not_a_password_free_system_rule() {
    run_day(ckdev_callosum(), false).await;
}

async fn run_day(first: PathBuf, interactive: bool) {
    let this_version = ckdev_callosum();
    // This process stands for programs that the person runs. Started inside a
    // module, it would show that module's identity to the daemon.
    for name in ["SUBC_MODULE_ID", "SUBC_LAUNCH_NONCE"] {
        assert!(std::env::var_os(name).is_none(), "{name} must not be set");
    }
    let subc = ckdev_binary(PathBuf::from(
        std::env::var_os("CALLOSUM_OPERATOR_TEST_DAEMON").expect(
            "set CALLOSUM_OPERATOR_TEST_DAEMON to ck-subc-under-test built with --features test-support",
        ),
    ));
    let files = TempDir::new("first-day-files");
    // Plain approve models a system rule that says yes without asking anyone.
    let answer = if interactive {
        "approve-interactively\n"
    } else {
        "approve\n"
    };
    std::fs::write(files.join("operator-script"), answer).unwrap();
    let _events_on_failure = OperatorEventsOnFailure(files.join("operator-events"));
    let environment = environment(files.as_ref());

    let service = AccountService::start().await;
    let home = FixedAddress::new().await;
    let probe = Arc::new(LeafProbe::default());
    let module = ProviderLink::start(MODULE, Driver::Leaf(probe)).await;
    let (unused, _requests) = tokio::sync::mpsc::unbounded_channel();
    let alerts = ProviderLink::start(FLEET, Driver::RouteRecorder(unused)).await;
    let mut alerts_module = alerts.module_config();
    alerts_module["env"][FLEET_ORIGIN_ENV] = json!("1");
    let mut config = json!({
        "version": 1,
        "storage": { "backend": "sqlite" },
        "modules": {
            "callosum": {
                "program": first,
                // The account service's stand-in has no certificate for TLS.
                "env": { "CALLOSUM_ALLOW_INSECURE_ENROLLMENT": "1" },
                "reserved": true,
                "reserved_prefixes": ["fed:"],
            },
            (MODULE): module.module_config(),
            (FLEET): alerts_module,
        }
    });

    println!("step 1: an empty data folder, and settings only for what a test computer can't have");
    let rig = install(&service);
    for made_later in ["data", "runtime", "claustrum-secrets.json"] {
        assert!(
            !rig.join(made_later).exists(),
            "{made_later} was there before the first start"
        );
    }

    println!("step 2: the first start, with no account and nobody paired");
    let daemon = start_installed_daemon(&subc, rig, config.clone(), WAIT, &environment).await;
    let health = health_until(
        &daemon,
        "all is well without an account and without devices",
        |health| {
            let metrics = &health["metrics"];
            all_is_well(health)
                && metrics["rendezvous"] == "not_enrolled"
                && metrics["account"] == "not_enrolled"
        },
    )
    .await;
    assert_eq!(health["metrics"]["peers"], json!({}), "{health}");
    let listen = listen_address(&health);
    assert!(
        TcpStream::connect(&listen).await.is_err(),
        "nobody is paired and no code is open, but the computer accepts connections"
    );
    let first_process = callosum_pid(&daemon)
        .await
        .expect("the daemon runs a Callosum");
    let terminal = connect(&daemon).await;
    let identity = call_computer(&terminal, IDENTITY_READ_OPERATION, json!({}))
        .await
        .unwrap_or_else(|error| panic!("the first start made no identity: {error:?}"));
    assert!(identity["account_name"].is_null(), "{identity}");
    let computer_hex = identity["x25519_pubkey_hex"].as_str().unwrap().to_owned();
    let computer = PublicKey::from_hex(&computer_hex).unwrap();

    println!("step 3: the computer signs in as the account's first computer");
    sign_in(&daemon, &first, &service, COMPUTER_NAME).await;

    println!("step 4: the account connection comes up without a restart");
    health_until(
        &daemon,
        "the computer is signed in and all is well",
        is_signed_in,
    )
    .await;
    assert!(
        service.is_connected(&computer_hex),
        "health says connected, but the account service has no connection"
    );
    let mut account_list =
        subscribe(&terminal, PAIRING_CANDIDATES_WATCH_OPERATION, json!({})).await;
    notice_until(
        &mut account_list,
        "the account's device list has arrived",
        |notice| notice["registry"] == "synced",
    )
    .await;
    assert_eq!(
        callosum_pid(&daemon).await,
        Some(first_process),
        "signing in took a restart of Callosum"
    );

    println!("step 5: a phone signs in to the account and pairs by its code");
    // The key as the app makes it. With another one the phone couldn't be sure to
    // be the one of the two that may open a relay.
    let key = DeviceKeypair::generate_for_app().unwrap();
    let phone_key = key.public();
    let device_app = Device::new(key).with_plain_http(true);
    let phone_store: Arc<MemoryStore> = device_app.store().clone();
    let mut phone = App::start(Arc::new(device_app));
    let join = json!({"id": "join", "op": "join", "control_url": service.base_url(),
        "account_id": ACCOUNT, "account_token": ACCOUNT_TOKEN, "device_name": PHONE_NAME});
    assert_eq!(
        ask(&mut phone, "it should join the account", join).await,
        json!({"id": "join", "ok": {
            "fingerprint": phone_key.fingerprint(), "public_key": phone_key.to_hex()}})
    );
    // The person sees here that a device joined. After that the computer has the
    // phone in its device list, too, because the service sends the list first.
    let phone_fingerprint = phone_key.fingerprint();
    let deadline = Instant::now() + WAIT;
    loop {
        let news = ck_callosum(&daemon, &first, &["devices"], None).await;
        if news.contains(PHONE_NAME) && news.contains(&phone_fingerprint) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "`ck callosum devices` never told about the new phone; it last said: {news:?}"
        );
        sleep(Duration::from_millis(200)).await;
    }
    wait_pinned(&daemon.connection_file, MODULE, None, WAIT).await;
    // The phone can't prove here that it's a released app, and without that proof
    // a phone gets nothing but what the person lists for it.
    for operation in ["read", "watch"] {
        let expose = [
            "expose",
            "add",
            "--profile",
            GROUP,
            "--module",
            MODULE,
            "--operation",
            operation,
        ];
        ck_callosum(&daemon, &first, &expose, None).await;
    }
    home.lead_to(&listen);
    pair_by_code(
        &daemon,
        &mut phone,
        phone_key,
        computer,
        &home.address,
        interactive,
    )
    .await;
    if !interactive {
        let events = std::fs::read_to_string(files.join("operator-events")).unwrap();
        assert!(
            events.lines().any(|line| {
                let event: Value = serde_json::from_str(line).unwrap();
                event["event"] == "provider_returned" && event["result"] == "approved"
            }),
            "{events}"
        );
        return;
    }

    println!("step 6: seconds later, over the same phone");
    // Sent at once, before the phone has a connection or a catalog. It has to
    // work the first time.
    assert_eq!(
        ask(&mut phone, "the first call", read_call(25_000)).await,
        read_answer(),
        "the first call after pairing failed"
    );
    use_live_list(&mut phone, "on the first day").await;
    let line = json!({"id": "catalog", "op": "catalog"});
    let catalog = ask(&mut phone, "the first catalog", line).await;
    let offered = catalog["ok"]["modules"]
        .as_array()
        .and_then(|modules| modules.iter().find(|module| module["module"] == MODULE))
        .unwrap_or_else(|| panic!("the phone doesn't see the module: {catalog}"));
    assert_eq!(
        offered["operations"],
        json!([
            {"name": "read", "kind": "read", "watch": false},
            {"name": "watch", "kind": "read", "watch": true},
        ]),
        "the phone sees something else than what the person listed"
    );
    let (account, pin) = phone_store
        .account_pin()
        .unwrap()
        .expect("the phone keeps its account");
    let row = phone_store
        .registry_row(&account_binding_for_pin(&account, &pin), computer)
        .unwrap()
        .expect("the phone has the computer in its account's device list");
    assert_eq!((row.name.as_str(), row.online), (COMPUTER_NAME, true));

    let mut inventory = subscribe(&terminal, DEVICES_WATCH_OPERATION, json!({})).await;
    let seen = notice_until(
        &mut inventory,
        "the computer lists the phone as paired and connected",
        |notice| {
            device(notice, &phone_fingerprint).is_some_and(|phone| {
                phone["trust"] == "verified" && phone["tunnel"] == "established"
            })
        },
    )
    .await;
    let shown = device(&seen, &phone_fingerprint).unwrap();
    assert_eq!(shown["device_class"], "phone", "{shown}");
    assert_eq!(shown["name"], PHONE_NAME, "{shown}");

    wait_pinned(&daemon.connection_file, FLEET, None, WAIT).await;
    let targets = alert_targets(&daemon).await;
    assert_eq!(targets["complete"], true, "{targets}");
    let [target] = targets["targets"].as_array().unwrap().as_slice() else {
        panic!("the first alert needs exactly the one phone: {targets}");
    };
    assert_eq!(target["fingerprint"], phone_fingerprint, "{targets}");
    if first == this_version {
        // Version 0.1.0 still named the fingerprint here.
        assert_eq!(target["name"], PHONE_NAME, "{targets}");
    }
    // The app under test has no key for alerts, and the service says so.
    assert_eq!(
        target["push"],
        json!({"state": "needs_reenrollment"}),
        "{targets}"
    );
    // Whoever pairs a phone knows it, so nobody has to be told about it any more.
    let phone_hex = phone_key.to_hex();
    until(
        "pairing the phone acknowledges the news that it joined the account",
        || service.has_acknowledged(&computer_hex, &phone_hex),
    )
    .await;
    let events = std::fs::read_to_string(files.join("operator-events")).unwrap_or_default();
    let questions = events
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["event"] == "prompt_shown")
        .count();
    assert_eq!(
        questions, 1,
        "the whole first day asks for the person once, for the phone: {events}"
    );

    println!("step 7: Callosum stops and starts again");
    let mut control = connect_consumer(&daemon.connection_file).await;
    let restart = control_rpc(
        &mut control,
        1,
        json!({"op": "supervisor.restart", "module_id": "callosum"}),
        WAIT,
    )
    .await;
    assert_eq!(
        restart.header.ty,
        FrameType::Response,
        "the daemon didn't restart Callosum: {}",
        String::from_utf8_lossy(&restart.body)
    );
    drop(control);
    let deadline = Instant::now() + WAIT;
    while !callosum_pid(&daemon)
        .await
        .is_some_and(|process| process != first_process)
    {
        assert!(
            Instant::now() < deadline,
            "no new Callosum process within {WAIT:?}"
        );
        sleep(Duration::from_millis(50)).await;
    }
    everything_is_back(
        &daemon,
        &first,
        &home,
        &mut phone,
        phone_key,
        &identity,
        "after Callosum's restart",
    )
    .await;

    println!("step 7: the whole CortexKit service stops and starts again");
    let rig = stop_daemon_retaining(daemon, WAIT).await;
    config["modules"]["callosum"]["program"] = json!(this_version);
    let mut daemon = start_installed_daemon(&subc, rig, config, WAIT, &environment).await;
    everything_is_back(
        &daemon,
        &this_version,
        &home,
        &mut phone,
        phone_key,
        &identity,
        "after the restart of the CortexKit service",
    )
    .await;
    wait_pinned(&daemon.connection_file, FLEET, None, WAIT).await;
    let targets = alert_targets(&daemon).await;
    let target = &targets["targets"][0];
    assert_eq!(target["fingerprint"], phone_fingerprint, "{targets}");
    assert_eq!(target["name"], PHONE_NAME, "{targets}");

    assert_eq!(phone.end().await, [] as [Value; 0]);
    daemon.shutdown(WAIT).await.unwrap();
}

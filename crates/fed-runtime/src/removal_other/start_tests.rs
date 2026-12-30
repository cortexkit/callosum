use std::{
    net::Ipv4Addr,
    path::PathBuf,
    sync::atomic::{AtomicBool, AtomicU64},
};

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::{
    identity::DeviceKeypair,
    profile::{Profile, RendezvousConfig},
    rdv::AccountSigningKeyPair,
};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::{sleep, timeout},
};

use super::*;
use crate::{secret_source::vault::Item, store::FedStore};

const APP: &str = "alfonso-desktop";
const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const TARGET: &str = "3131313131313131313131313131313131313131313131313131313131313131";
const RECORD: &str = "/v1/device/record";
const START: &str = "/v1/device/removals/other/start";
const WAIT: Duration = Duration::from_secs(30);

#[path = "browser_tests.rs"]
mod browser_tests;

#[derive(Default)]
struct Clock(AtomicU64, Mutex<Option<ClockHook>>);

type ClockHook = Box<dyn Fn() -> bool + Send>;

impl SleepClock for Clock {
    fn now(&self) -> Duration {
        let mut hook = self.1.lock().unwrap();
        if hook.as_ref().is_some_and(|hook| hook()) {
            *hook = None;
        }
        Duration::from_millis(self.0.load(Ordering::Relaxed))
    }
}

#[derive(Default)]
struct TestVault {
    items: Mutex<HashMap<String, Item>>,
    sequence: AtomicU64,
    unavailable_for_delete: AtomicBool,
    unavailable_for_list: AtomicBool,
    unavailable_for_get: AtomicBool,
    failed_listings: AtomicU64,
    list_calls: AtomicU64,
    get_calls: Mutex<HashMap<String, u64>>,
    held_write: Mutex<Option<HeldWrite>>,
    held_read: Mutex<Option<HeldWrite>>,
    failed_write: Mutex<Option<(&'static str, bool)>>,
}

impl TestVault {
    fn reads_of(&self, suffix: &str) -> u64 {
        self.get_calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(name, _)| name.ends_with(suffix))
            .map(|(_, count)| count)
            .sum()
    }
}

struct HeldWrite {
    suffix: &'static str,
    entered: tokio::sync::oneshot::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

fn wait_on_vault(name: &str, gate: &Mutex<Option<HeldWrite>>) {
    let held = {
        let mut gate = gate.lock().unwrap();
        if gate
            .as_ref()
            .is_some_and(|gate| name.ends_with(gate.suffix))
        {
            gate.take()
        } else {
            None
        }
    };
    if let Some(held) = held {
        held.entered.send(()).unwrap();
        held.release.recv_timeout(WAIT).unwrap();
    }
}

impl Vault for TestVault {
    fn list(&self) -> Result<Vec<String>, VaultError> {
        self.list_calls.fetch_add(1, Ordering::Relaxed);
        if self.unavailable_for_list.load(Ordering::Relaxed) {
            self.failed_listings.fetch_add(1, Ordering::Relaxed);
            return Err(VaultError::Unavailable);
        }
        Ok(self.items.lock().unwrap().keys().cloned().collect())
    }

    fn get(&self, name: &str) -> Result<Item, VaultError> {
        *self
            .get_calls
            .lock()
            .unwrap()
            .entry(name.to_owned())
            .or_default() += 1;
        wait_on_vault(name, &self.held_read);
        if self.unavailable_for_get.load(Ordering::Relaxed) {
            return Err(VaultError::Unavailable);
        }
        let items = self.items.lock().unwrap();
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
        assert!(!protected);
        wait_on_vault(name, &self.held_write);
        let failed = {
            let mut failure = self.failed_write.lock().unwrap();
            if failure.is_some_and(|(suffix, _)| name.ends_with(suffix)) {
                failure.take()
            } else {
                None
            }
        };
        if failed.is_some_and(|(_, happened)| !happened) {
            return Err(VaultError::Unavailable);
        }
        let mut items = self.items.lock().unwrap();
        if expected != items.get(name).map(|item| item.version) {
            return Err(VaultError::Conflict);
        }
        let version = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        items.insert(
            name.to_owned(),
            Item {
                bytes: bytes.to_vec(),
                version,
                protected,
            },
        );
        if failed.is_some() {
            Err(VaultError::Unavailable)
        } else {
            Ok(version)
        }
    }

    fn delete(&self, name: &str, expected: u64) -> Result<(), VaultError> {
        if self.unavailable_for_delete.load(Ordering::Relaxed) {
            return Err(VaultError::Unavailable);
        }
        let mut items = self.items.lock().unwrap();
        let version = items.get(name).ok_or(VaultError::Absent)?.version;
        if expected != version {
            return Err(VaultError::Conflict);
        }
        items.remove(name);
        Ok(())
    }
}

struct Fixture {
    root: PathBuf,
    removal: Arc<RemovalOther>,
    service: TcpListener,
    vault: Arc<TestVault>,
    clock: Arc<Clock>,
}

impl Fixture {
    async fn new(enabled: bool) -> Self {
        Self::with_origin(enabled, false).await
    }

    async fn with_origin(enabled: bool, local_account: bool) -> Self {
        let root = std::env::temp_dir().join(format!("fed-removal-other-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let keypair = Arc::new(DeviceKeypair::generate().unwrap());
        let profile = Profile::parse(
            &json!({"device_key_path":root.join("identity"), "peers":[]}).to_string(),
            keypair.public(),
        )
        .unwrap();
        let store = Arc::new(
            FedStore::open(&StorageDescriptor {
                module_id: "callosum".into(),
                storage_namespace: "default".into(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: root.join("store.db").to_string_lossy().into_owned(),
                },
            })
            .unwrap(),
        );
        store
            .record_public_key(keypair.public(), keypair.cloud_signing_public_hex())
            .unwrap();
        let shared = Arc::new(Shared::for_test(
            Arc::clone(&keypair),
            profile,
            Arc::clone(&store),
            &root,
        ));
        let secrets = Arc::new(SecretSource::from_keypair(keypair, store));
        secrets
            .initialize_credential(&root.join("device-token.json"))
            .unwrap();
        let service = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let url = format!("ws://{}/v1/connect", service.local_addr().unwrap());
        let config = RendezvousConfig {
            control_url: url.clone(),
            relay_base_url: url.clone(),
            allow_insecure_relay: true,
            allow_insecure_enrollment: true,
        };
        let vault = Arc::new(TestVault::default());
        let clock = Arc::new(Clock::default());
        let renewal = Arc::new(crate::rdv_renew::production(Arc::clone(&secrets), &url));
        let removal = RemovalOther::new(
            enabled,
            shared,
            secrets,
            if local_account {
                RemovalClient::with_test_account_origin(
                    &config,
                    format!("http://{}", service.local_addr().unwrap())
                        .parse()
                        .unwrap(),
                )
                .unwrap()
            } else {
                RemovalClient::new(&config).unwrap()
            },
            renewal,
            vault.clone(),
            clock.clone(),
        );
        let fixture = Self {
            root,
            removal,
            service,
            vault,
            clock,
        };
        fixture.sign_in("original");
        fixture.install_list();
        fixture.removal.browser_reconcile_startup().unwrap();
        fixture
    }

    fn sign_in(&self, token_id: &str) {
        let bearer = self.bearer(token_id, now_ms() + 60_000);
        self.removal
            .secrets
            .publish_sign_in(
                bearer,
                AccountSigningKeyPair::from_seed("account", [7; 32]).pin(),
            )
            .unwrap();
    }

    fn bearer(&self, token_id: &str, expires_at_ms: u64) -> String {
        format!(
            "{}.seal",
            URL_SAFE_NO_PAD.encode(
                json!({
                    "account_id": ACCOUNT, "token_id": token_id, "token_version": "1",
                    "x25519_pubkey_hex": self.removal.secrets.keypair().public().to_hex(),
                    "expires_at_ms": expires_at_ms.to_string(),
                })
                .to_string()
            )
        )
    }

    fn install_list(&self) {
        let store = &self.removal.shared.store;
        store
            .qr_select_credential(Some(&self.root.join("device-token.json")), now_ms())
            .unwrap();
        let binding = store.qr_account_binding().unwrap().unwrap();
        let sql = rusqlite::Connection::open(self.root.join("store.db")).unwrap();
        sql.execute("INSERT INTO qr_account_snapshot VALUES (1, ?1)", [&binding])
            .unwrap();
        sql.execute(
            "INSERT INTO qr_account_devices VALUES (?1, 'Target')",
            [TARGET],
        )
        .unwrap();
        sql.execute(
            "INSERT INTO rdv_registry_approval_keys VALUES (?1, ?2, ?3)",
            rusqlite::params![TARGET, "22".repeat(32), binding],
        )
        .unwrap();
        sql.execute("INSERT INTO rdv_registry_platform (peer_pubkey_hex, platform, updated_ms, enrollment_id) VALUES (?1, 'linux', 0, ?2)", [TARGET, ACCOUNT]).unwrap();
        self.mark_list_live();
    }

    fn mark_list_live(&self) {
        let store = &self.removal.shared.store;
        store
            .set_enrollment_field("device_list_is_whole", &json!(true))
            .unwrap();
        let binding = store.qr_account_binding().unwrap().unwrap();
        let roster = &self.removal.shared.roster;
        let generation = roster.begin_reconnect();
        roster.removal_other_connection_status(true);
        roster.note_removal_other_snapshot(generation, &binding);
    }

    fn input(id: u128) -> StartInput {
        StartInput {
            id: format!("{id:032x}"),
            target_fingerprint: fingerprint(TARGET).unwrap(),
            kind: RemovalOtherKind::Computer,
            method: "passkey".into(),
        }
    }

    fn spawn(&self, input: StartInput) -> tokio::task::JoinHandle<StartResult> {
        let removal = Arc::clone(&self.removal);
        tokio::spawn(async move { removal.start(APP, input).await })
    }

    async fn request(&self, path: &str) -> (TcpStream, Value) {
        let (socket, body, _) = self.request_with_bearer(path).await;
        (socket, body)
    }

    async fn request_with_bearer(&self, path: &str) -> (TcpStream, Value, Option<String>) {
        let (socket, body, bearer) = self.raw_request(path).await;
        let body = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        };
        (socket, body, bearer)
    }

    async fn raw_request(&self, path: &str) -> (TcpStream, Vec<u8>, Option<String>) {
        timeout(WAIT, async {
            let (socket, _) = self.service.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            socket.read_line(&mut line).await.unwrap();
            assert_eq!(line.split_whitespace().nth(1), Some(path));
            let mut len = 0;
            let mut bearer = None;
            loop {
                line.clear();
                assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = value.trim().parse().unwrap();
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("authorization") {
                        bearer = Some(value.trim().to_owned());
                    }
                }
            }
            let mut body = vec![0; len];
            socket.read_exact(&mut body).await.unwrap();
            (socket.into_inner(), body, bearer)
        })
        .await
        .unwrap_or_else(|_| panic!("expected a request to {path}"))
    }

    async fn reach_post(&self) -> (TcpStream, Value) {
        let (record, _) = self.request(RECORD).await;
        assert!(self.vault.list().unwrap().is_empty());
        respond(
            record,
            "200 OK",
            "CK-Account-Features: extra, removals-other\r\n",
            "{}",
        )
        .await;
        self.request(START).await
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).ok();
    }
}

async fn respond(mut socket: TcpStream, status: &str, extra: &str, body: &str) {
    let response = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\n\r\n{body}", body.len());
    socket.write_all(response.as_bytes()).await.unwrap();
}

async fn valid_start(socket: TcpStream) {
    let token = URL_SAFE_NO_PAD.encode([9; 32]);
    let reply = json!({
        "flow_id": ACCOUNT, "approval_url": format!("https://account.cortexkit.io/v1/machine/enroll?flow_id={ACCOUNT}&open_token={token}"),
        "comparison_phrase": "blue tree", "expires_at_ms": now_ms() + 60_000,
    });
    respond(
        socket,
        "200 OK",
        &format!("CK-Removal-Scope: entry\r\nCK-Removal-Entries: rendezvous:{TARGET}\r\n"),
        &reply.to_string(),
    )
    .await;
}

async fn result(task: tokio::task::JoinHandle<StartResult>) -> StartResult {
    timeout(WAIT, task).await.unwrap().unwrap()
}

#[tokio::test]
async fn removal_other_aborted_start_releases_listener_and_wakes_reservation_waiters() {
    let f = Fixture::new(true).await;
    let input = Fixture::input(270);
    let Begin::Reserved(guard, first) = f.removal.begin(APP.into(), input.clone()).unwrap() else {
        panic!("reservation missing")
    };
    let Begin::Wait(_, repeat) = f.removal.begin(APP.into(), input.clone()).unwrap() else {
        panic!("repeat did not wait")
    };
    let task = f.removal.spawn_start(guard);
    let (_post, params) = f.reach_post().await;
    let port = params["loopback_port"].as_u64().unwrap() as u16;
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .is_err());
    assert_eq!(f.removal.live_claims().unwrap().len(), 1);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    for mut waiter in [first, repeat] {
        let reply = timeout(WAIT, waiter.wait_for(Option::is_some))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            reply.as_ref().unwrap().result,
            Err(StartReason::Unavailable.into())
        );
    }
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await.is_ok());
    assert!(f.removal.live_claims().unwrap().is_empty());
    assert_eq!(
        f.removal.state(APP, &input.id).await,
        Err(StateError::NotFound)
    );
    let retry = f.spawn(input);
    let (post, _) = f.reach_post_allowing_orphans().await;
    valid_start(post).await;
    assert_eq!(result(retry).await.unwrap().state, State::Browser);
}

impl Fixture {
    async fn reach_post_allowing_orphans(&self) -> (TcpStream, Value) {
        let (record, _) = self.request(RECORD).await;
        respond(
            record,
            "200 OK",
            "CK-Account-Features: removals-other\r\n",
            "{}",
        )
        .await;
        self.request(START).await
    }
}

#[tokio::test]
async fn removal_other_start_renews_a_refused_token_once_on_each_route() {
    use crate::rdv_renew::{
        tests::{reply, FakeHttp},
        with_transport, RenewalClock,
    };

    struct WallClock;
    impl RenewalClock for WallClock {
        fn now_ms(&self) -> u64 {
            now_ms()
        }
    }

    // Constructed responses exercise the real renewal exchange and start's own retry limit.
    for (route_index, route) in [RECORD, START].into_iter().enumerate() {
        for (code_index, code) in ["device_token_expired", "auth_failed", "revoked", "revoked"]
            .into_iter()
            .enumerate()
        {
            let mut f = Fixture::new(true).await;
            let original_expiry = now_ms() + 120_000;
            let old = f.bearer(ACCOUNT, original_expiry);
            let replacement = f.bearer(ACCOUNT, original_expiry + 180_000);
            f.removal
                .secrets
                .publish_sign_in(
                    old.clone(),
                    AccountSigningKeyPair::from_seed("account", [7; 32]).pin(),
                )
                .unwrap();
            // Publishing another sign-in invalidates the previous account list.
            // The test service's first snapshot for this connection lists the same rows.
            f.mark_list_live();
            let http = Arc::new(FakeHttp::new());
            let removed = code_index == 2;
            if removed {
                http.push(Ok(reply(401, json!({"error":"device_removed"}))));
            } else {
                http.push(Ok(reply(200, json!({"challenge_id": ACCOUNT, "nonce": URL_SAFE_NO_PAD.encode([0; 32]), "expires_at_ms": original_expiry.to_string()}))));
                http.push(Ok(reply(200, json!({"device_token": replacement, "token_expires_at_ms": (original_expiry + 180_000).to_string()}))));
            }
            let runtime = Arc::get_mut(&mut f.removal).unwrap();
            runtime.renewal = Arc::new(with_transport(
                Arc::clone(&runtime.secrets),
                "http://127.0.0.1:1",
                http.clone(),
                Arc::new(WallClock),
            ));
            let input = Fixture::input(300 + (route_index * 4 + code_index) as u128);
            let mut start = f.spawn(input.clone());
            if route == START {
                let (record, _) = f.request(RECORD).await;
                respond(
                    record,
                    "200 OK",
                    "CK-Account-Features: removals-other\r\n",
                    "{}",
                )
                .await;
            }
            let (request, first_body, bearer) = f.request_with_bearer(route).await;
            assert_eq!(bearer, Some(format!("Bearer {old}")));
            respond(
                request,
                "401 Unauthorized",
                "",
                &json!({"error":code}).to_string(),
            )
            .await;
            if removed {
                assert_eq!(result(start).await, Err(StartReason::NotEnrolled.into()));
                assert_eq!(http.count(), 1);
                assert_eq!(
                    f.removal.state(APP, &input.id).await,
                    Err(StateError::NotFound)
                );
                assert!(f.removal.live_claims().unwrap().is_empty());
                continue;
            }
            let (repeated, body, bearer) = tokio::select! {
                repeated = f.request_with_bearer(route) => repeated,
                result = &mut start => panic!("start ended before repeating {route} after {} renewal requests: {result:?}", http.count()),
            };
            assert_eq!(body, first_body);
            assert_eq!(bearer, Some(format!("Bearer {replacement}")));
            assert_eq!(http.count(), 2);
            if code_index == 1 {
                respond(
                    repeated,
                    "401 Unauthorized",
                    "",
                    &json!({"error": code}).to_string(),
                )
                .await;
                assert_eq!(result(start).await, Err(StartReason::Unavailable.into()));
                assert_eq!(
                    f.removal.state(APP, &input.id).await,
                    Err(StateError::NotFound)
                );
            } else {
                let post = if route == START {
                    repeated
                } else {
                    respond(
                        repeated,
                        "200 OK",
                        "CK-Account-Features: removals-other\r\n",
                        "{}",
                    )
                    .await;
                    f.request(START).await.0
                };
                valid_start(post).await;
                assert_eq!(result(start).await.unwrap().state, State::Browser);
            }
            assert!(timeout(Duration::from_millis(40), f.service.accept())
                .await
                .is_err());
        }
    }
}

#[tokio::test]
async fn removal_other_reservation_is_private_and_a_sign_in_return_does_not_claim() {
    let f = Fixture::new(true).await;
    let input = Fixture::input(1);
    let Begin::Reserved(ticket, first) = f.removal.begin(APP.into(), input.clone()).unwrap() else {
        panic!("id not reserved")
    };
    let Begin::Wait(_, repeat) = f.removal.begin(APP.into(), input.clone()).unwrap() else {
        panic!("repeat did not wait")
    };
    for call in [
        f.removal.state(APP, &input.id).await,
        f.removal.cancel(APP, &input.id).await,
    ] {
        assert_eq!(call, Err(StateError::NotFound));
    }
    let mut different = input.clone();
    different.method = "apple".into();
    assert!(matches!(
        f.removal.begin(APP.into(), different),
        Err(StartError {
            reason: StartReason::IdConflict,
            ..
        })
    ));
    assert!(f.removal.live_claims().unwrap().is_empty());

    f.sign_in("different");
    f.sign_in("original");
    Arc::clone(&f.removal).drive_start(ticket).await;
    for mut waiter in [first, repeat] {
        let answer = timeout(WAIT, waiter.wait_for(Option::is_some))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            answer.as_ref().unwrap().result,
            Err(StartReason::Unavailable.into())
        );
    }
    assert!(f
        .removal
        .shared
        .store
        .removal_other_get(&input.id)
        .unwrap()
        .is_none());
    assert!(f.vault.list().unwrap().is_empty());
    assert!(timeout(Duration::from_millis(100), f.service.accept())
        .await
        .is_err());
    assert!(matches!(
        f.removal.begin(APP.into(), input),
        Ok(Begin::Reserved(..))
    ));
}

#[tokio::test]
async fn removal_other_cancel_releases_claim_before_late_reply_and_detached_start_finishes() {
    let f = Fixture::new(true).await;
    let first = Fixture::input(1);
    let second = Fixture::input(2);
    let first_task = f.spawn(first.clone());
    let (late, body) = f.reach_post().await;
    let port = body["loopback_port"].as_u64().unwrap() as u16;
    assert_eq!(body["handoff_mode"], "loopback");
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .is_err());
    assert_eq!(
        f.removal.state(APP, &first.id).await.unwrap().state,
        State::Starting
    );
    assert_eq!(
        f.removal.start(APP, first.clone()).await.unwrap().state,
        State::Starting
    );
    assert_eq!(
        f.removal.start(APP, second.clone()).await,
        Err(StartError::in_progress(first.id.clone()))
    );
    assert_eq!(
        f.removal.cancel(APP, &first.id).await.unwrap().state,
        State::Cancelled
    );
    assert_eq!(result(first_task).await.unwrap().state, State::Cancelled);
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await.is_ok());

    let second_task = f.spawn(second.clone());
    let (record, _) = f.request(RECORD).await;
    respond(
        record,
        "200 OK",
        "CK-Account-Features: removals-other\r\n",
        "{}",
    )
    .await;
    let (finish, params) = f.request(START).await;
    second_task.abort();
    assert!(second_task.await.unwrap_err().is_cancelled());
    valid_start(late).await;
    valid_start(finish).await;
    let accepted = timeout(WAIT, async {
        loop {
            let reply = f.removal.state(APP, &second.id).await.unwrap();
            if reply.state == State::Browser && f.vault.list().unwrap().len() == 2 {
                break reply;
            }
            assert!(matches!(reply.state, State::Starting | State::Browser));
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(accepted.entries.unwrap()[0].name.as_deref(), Some("Target"));
    assert_eq!(
        f.removal.state(APP, &first.id).await.unwrap().state,
        State::Cancelled
    );
    let stored = f
        .removal
        .shared
        .store
        .removal_other_get(&second.id)
        .unwrap()
        .unwrap();
    let port = params["loopback_port"].as_u64().unwrap() as u16;
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .is_err());
    assert!(accepted.approval_url.is_some());
    assert!(!f.removal.run().unwrap().accepted.contains_key(&first.id));
    for item in f.vault.list().unwrap() {
        let (id, attempt, _) = super::super::items::parse_item_name(&item).unwrap();
        assert_eq!(id, second.id);
        assert_eq!(attempt, stored.claim.attempt_id);
    }
}

#[tokio::test]
async fn removal_other_replies_keep_service_wait_and_close_only_relevant_start_routes() {
    let f = Fixture::new(true).await;
    let input = Fixture::input(1);
    f.removal.observe_status(RemovalRoute::TimeCheck, Some(426));
    let task = f.spawn(input.clone());
    let (start, _) = f.reach_post().await;
    respond(
        start,
        "429 Too Many Requests",
        "",
        r#"{"error":"rate_limited","retry_after_s":3600}"#,
    )
    .await;
    let failure = result(task).await.unwrap_err();
    assert_eq!(failure.reason, StartReason::Unavailable);
    assert_eq!(failure.retry_after_ms, Some(3_600_000));
    timeout(WAIT, async {
        while !f.vault.list().unwrap().is_empty() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    let task = f.spawn(input.clone());
    let (record, _) = f.request(RECORD).await;
    respond(record, "426 Upgrade Required", "", "unusable").await;
    assert_eq!(result(task).await, Err(StartError::update_required()));
    assert_eq!(
        f.removal.start(APP, input.clone()).await,
        Err(StartError::update_required())
    );
    assert!(f
        .removal
        .shared
        .store
        .removal_other_get(&input.id)
        .unwrap()
        .is_none());
    assert!(f.vault.list().unwrap().is_empty());
    assert!(timeout(Duration::from_millis(100), f.service.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn removal_other_account_deleted_signs_out_and_constant_off_precedes_method() {
    let off = Fixture::new(false).await;
    let mut input = Fixture::input(1);
    input.method = "no-such-method".into();
    assert_eq!(
        off.removal.start(APP, input.clone()).await,
        Err(StartReason::Unavailable.into())
    );
    assert!(off.removal.live_claims().unwrap().is_empty());
    assert!(off.vault.list().unwrap().is_empty());

    let f = Fixture::new(true).await;
    assert_eq!(
        f.removal.start(APP, input.clone()).await,
        Err(StartReason::UnsupportedMethod.into())
    );
    input.method = "passkey".into();
    let task = f.spawn(input.clone());
    let (record, _) = f.request(RECORD).await;
    respond(
        record,
        "403 Forbidden",
        "",
        r#"{"error":"account_deleted"}"#,
    )
    .await;
    assert_eq!(result(task).await, Err(StartReason::NotEnrolled.into()));
    assert_eq!(
        f.removal.secrets.deleted_account_id().unwrap().as_deref(),
        Some(ACCOUNT)
    );
    assert_eq!(
        f.removal.start(APP, input.clone()).await,
        Err(StartReason::NotEnrolled.into())
    );
    assert_eq!(
        f.removal.state(APP, &input.id).await,
        Err(StateError::NotFound)
    );
    assert!(f
        .removal
        .shared
        .store
        .removal_other_get(&input.id)
        .unwrap()
        .is_none());
    assert!(f.vault.list().unwrap().is_empty());
}

#[tokio::test]
async fn removal_other_refused_or_lost_start_leaves_no_operation_and_uses_a_new_attempt() {
    let f = Fixture::new(true).await;
    let input = Fixture::input(1);

    let task = f.spawn(input.clone());
    let (record, _) = f.request(RECORD).await;
    respond(
        record,
        "200 OK",
        "CK-Account-Features: removals-other-beta\r\n",
        "{}",
    )
    .await;
    assert_eq!(result(task).await, Err(StartReason::Unavailable.into()));
    assert!(f.vault.list().unwrap().is_empty());

    for (status, body, reason) in [
        (
            "404 Not Found",
            r#"{"error":"removal_not_found"}"#,
            StartReason::Unavailable,
        ),
        (
            "404 Not Found",
            r#"{"error":"target_not_found"}"#,
            StartReason::NotInAccount,
        ),
        (
            "409 Conflict",
            r#"{"error":"removal_self"}"#,
            StartReason::TargetIsSelf,
        ),
    ] {
        let task = f.spawn(input.clone());
        let (start, _) = f.reach_post().await;
        respond(start, status, "", body).await;
        assert_eq!(result(task).await, Err(reason.into()));
        assert!(f
            .removal
            .shared
            .store
            .removal_other_get(&input.id)
            .unwrap()
            .is_none());
        timeout(WAIT, async {
            while !f.vault.list().unwrap().is_empty() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }

    let task = f.spawn(input.clone());
    let (start, _) = f.reach_post().await;
    let old_name = f.vault.list().unwrap().pop().unwrap();
    f.vault
        .unavailable_for_delete
        .store(true, Ordering::Relaxed);
    drop(start);
    assert_eq!(result(task).await, Err(StartReason::Unavailable.into()));
    let (id, _, _) = super::super::items::parse_item_name(&old_name).unwrap();
    // The failed cleanup leaves an item identifiable by the startup sweep,
    // with neither a live claim nor a durable operation protecting it.
    assert_eq!(id, input.id);
    assert!(f.removal.live_claims().unwrap().is_empty());
    assert!(f
        .removal
        .shared
        .store
        .removal_other_get(id)
        .unwrap()
        .is_none());

    let task = f.spawn(input.clone());
    let (record, _) = f.request(RECORD).await;
    respond(
        record,
        "200 OK",
        "CK-Account-Features: removals-other\r\n",
        "{}",
    )
    .await;
    let (start, _) = f.request(START).await;
    let names = f.vault.list().unwrap();
    assert_eq!(names.len(), 2);
    assert!(names.contains(&old_name));
    let changed = rusqlite::Connection::open(f.root.join("store.db")).unwrap().execute(
        "UPDATE rdv_registry_platform SET enrollment_id = 'new-enrollment' WHERE peer_pubkey_hex = ?1", [TARGET],
    ).unwrap();
    assert_eq!(changed, 1);
    valid_start(start).await;
    assert_eq!(result(task).await, Err(StartReason::TargetUncertain.into()));
    assert!(f
        .removal
        .shared
        .store
        .removal_other_get(&input.id)
        .unwrap()
        .is_none());
}

#[test]
fn removal_other_date_uses_send_tick_and_restart_uses_correction_and_floor() {
    let tick = Duration::from_secs;
    let mut clock = ServiceTime::new(7000, tick(1));
    assert_eq!(clock.now(tick(3)), 9000);
    clock.observe_date(Some(10_000), tick(3), tick(4));
    assert_eq!(clock.now(tick(6)), 14_000);
    clock.observe_date(None, tick(6), tick(7));
    let time = clock.sample(30_000, tick(8));
    assert_eq!(time.service_time_ms, 16_000);
    assert_eq!(time.correction_ms, -14_000);
    assert_eq!(
        ServiceTime::from_stored(time, 29_000, tick(0)).now(tick(1)),
        17_000
    );
    assert_eq!(
        ServiceTime::from_stored(time, 42_000, tick(0)).now(tick(1)),
        29_000
    );

    let failure = StartCompletion {
        result: Err(StartReason::Unavailable.into()),
        retry_until: Some(tick(3603)),
    };
    assert_eq!(
        failure.clone().at(tick(603)).unwrap_err().retry_after_ms,
        Some(3_000_000)
    );
    assert_eq!(failure.at(tick(3604)).unwrap_err().retry_after_ms, Some(0));
}

use std::collections::BTreeSet;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{self as records, fingerprint, Context, DeviceKey, Record};

use super::{
    keybook::FleetKeyBook,
    protocol::{decode_held, prefilter, Decision, PERMISSIONS},
    *,
};
use super::{
    management::ReportRequest,
    protocol::Meta,
    status::{Lookup, Results},
};
use crate::store::TestDir;
use cortexkit_fleet_records::result::{ResultRecord, State};
use cortexkit_store_types::{StorageBackend, StorageDescriptor};
use ed25519_dalek::{Signer as _, SigningKey};
use tokio::sync::{broadcast, mpsc};

#[path = "catch_up_lines_tests.rs"]
mod catch_up_lines_tests;
#[path = "catch_up_tests.rs"]
mod catch_up_tests;
#[path = "deny_samples_tests.rs"]
mod deny_samples_tests;
#[path = "deny_tests.rs"]
mod deny_tests;
#[path = "departed_tests.rs"]
mod departed_tests;
#[path = "guard_replies_tests.rs"]
mod guard_replies_tests;
#[path = "hold_book_tests.rs"]
mod hold_book_tests;
#[path = "kept_removals_tests.rs"]
mod kept_removals_tests;
#[path = "kept_settings_tests.rs"]
mod kept_settings_tests;
#[path = "lanes_tests.rs"]
mod lanes_tests;
#[path = "membership_tests.rs"]
mod membership_tests;
#[path = "own_app_key_tests.rs"]
mod own_app_key_tests;
#[path = "publish_tests.rs"]
mod publish_tests;
#[path = "reading_tests.rs"]
mod reading_tests;
#[path = "recovery_ack_tests.rs"]
mod recovery_ack_tests;
#[path = "recovery_status_tests.rs"]
mod recovery_status_tests;
#[path = "removed_tests.rs"]
mod removed_tests;
#[path = "service_reads_tests.rs"]
mod service_reads_tests;
#[path = "settings_samples_tests.rs"]
mod settings_samples_tests;
#[path = "settings_tests.rs"]
mod settings_tests;
#[path = "shown_tests.rs"]
mod shown_tests;
#[path = "status_vectors_tests.rs"]
mod status_vectors_tests;
#[path = "tap_devices_tests.rs"]
mod tap_devices_tests;

fn vectors() -> Value {
    serde_json::from_str(records::vectors::VECTORS_JSON).unwrap()
}

fn vector_book(vectors: &Value, context: &Value) -> FleetKeyBook {
    let devices = if context["hide_device_keys"].as_bool() == Some(true) {
        BTreeMap::new()
    } else {
        vectors["keys"]["devices"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(id, key)| {
                let key = DeviceKey {
                    public_key: URL_SAFE_NO_PAD.decode(key.as_str().unwrap()).unwrap(),
                    registered_at_ms: context["registered_at_ms"]
                        .as_u64()
                        .unwrap_or(vectors["registered_at_ms"].as_u64().unwrap()),
                    removed_after: context["removed_after"].as_u64(),
                };
                (id.clone(), key)
            })
            .collect()
    };
    let computers = vectors["keys"]["computers"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(id, keys)| {
            (
                id.clone(),
                keys.as_array()
                    .unwrap()
                    .iter()
                    .map(|key| {
                        URL_SAFE_NO_PAD
                            .decode(key.as_str().unwrap())
                            .unwrap()
                            .try_into()
                            .unwrap()
                    })
                    .collect::<BTreeSet<_>>(),
            )
        })
        .collect();
    FleetKeyBook {
        devices,
        computers,
        ..FleetKeyBook::default()
    }
}

fn vector(vectors: &Value, name: &str) -> Value {
    vectors["wire"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap()
        .clone()
}

#[test]
fn fleet_carrier_guard_registry_uses_live_nonce_verified_spawns() {
    let make = |module, verified, state, spawn| {
        let declaration = json!({"kinds":[REVOKE]});
        let mut entry = CatalogEntry::new(module, vec![], vec![])
            .with_nonce_verified(verified)
            .with_role_declarations(BTreeMap::from([(
                ROLE.into(),
                declaration.as_object().unwrap().clone(),
            )]));
        entry.state = Some(state);
        entry.incarnation = Some("daemon".into());
        entry.spawn = Some(spawn);
        entry
    };
    let guards = guard_registry(&[
        make("running", true, CatalogState::Running, 2),
        make("unverified", false, CatalogState::Running, 1),
        make("restarting", true, CatalogState::Restarting, 1),
        CatalogEntry::new("no-role", vec![], vec![]).with_nonce_verified(true),
    ]);
    assert_eq!(
        guards.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["running"]
    );
    assert_eq!(guards["running"].pin.spawn, 2);
    assert_eq!(guards["running"].kinds, vec![Kind::Revoke]);
}

#[test]
fn a_guard_gets_second_keys_and_display_copies_only_if_its_live_registration_asks() {
    let entry = |module: &str, provides: &[&str]| {
        let declaration = json!({"kinds":[GRANT]});
        let mut entry = CatalogEntry::new(module, vec![], vec![])
            .with_nonce_verified(true)
            .with_role_declarations(BTreeMap::from([(
                ROLE.into(),
                declaration.as_object().unwrap().clone(),
            )]));
        entry.state = Some(CatalogState::Running);
        entry.incarnation = Some("daemon".into());
        entry.spawn = Some(1);
        entry.capabilities =
            Some(serde_json::from_value(json!({"provides": provides, "requires": []})).unwrap());
        entry
    };
    let guards = guard_registry(&[
        entry("with", &["other/v1", "fleet-guard-tap/v1"]),
        entry("without", &["fleet-guard-tap/v2"]),
        entry("lists", &["fleet-guard-others/v1"]),
        entry("shows", &["fleet-guard-shown/v1"]),
    ]);
    let takes = |name: &str| (guards[name].takes_taps, guards[name].takes_others);
    assert_eq!(takes("with"), (true, false));
    assert_eq!(takes("without"), (false, false));
    assert_eq!(takes("lists"), (false, true));
    assert_eq!(takes("shows"), (false, false));
    for (name, guard) in &guards {
        assert_eq!(guard.takes_shown, name == "shows");
    }

    let mut approvals = entry("cingulate", &["fleet-guard-tap/v1"]);
    approvals.role_declarations.clear();
    assert!(guard_registry(std::slice::from_ref(&approvals)).is_empty());
    assert!(approvals_takes_taps(std::slice::from_ref(&approvals)));
    assert!(!approvals_takes_taps(&[entry(
        "with",
        &["fleet-guard-tap/v1"]
    )]));
    approvals.nonce_verified = false;
    assert!(!approvals_takes_taps(std::slice::from_ref(&approvals)));
    approvals.nonce_verified = true;
    approvals.state = Some(CatalogState::Restarting);
    assert!(!approvals_takes_taps(&[approvals]));
}

/// Compares the pre-filter's decision for every published container with what the
/// library's verifier says about it, and returns how many there were.
fn check_wire_vectors(vectors: &Value) -> usize {
    let mut count = 0;
    for case in vectors["wire"].as_array().unwrap() {
        if case["kind"] == "fleet-record-result/v1" && case["common_verifier"] != true {
            continue;
        }
        let context = &case["context"];
        let keys = vector_book(vectors, context);
        let override_kind = context["expected_kind"].as_str().map(|kind| match kind {
            GRANT => records::Kind::Grant,
            SETTING => records::Kind::Setting,
            REVOKE => records::Kind::Revoke,
            DENY => records::Kind::Deny,
            LIFT => records::Kind::DenyLift,
            _ => records::Kind::Result,
        });
        let ctx = Context {
            fleet_id: context["fleet_id"]
                .as_str()
                .unwrap_or(vectors["fleet_id"].as_str().unwrap()),
            machine_id: context["machine_id"]
                .as_str()
                .unwrap_or(vectors["machine_id"].as_str().unwrap()),
            expected_kinds: override_kind
                .as_ref()
                .map_or(PERMISSIONS, std::slice::from_ref),
            now_ms: context["now_ms"]
                .as_u64()
                .unwrap_or(vectors["now_ms"].as_u64().unwrap()),
            keys: &keys.records(),
            first_apply: true,
        };
        let mut container = case["container"].as_str().unwrap().as_bytes().to_vec();
        if let Some(bytes) = case["pad_to_bytes"].as_u64() {
            container.resize(bytes as usize, b' ');
        }
        let (decision, _) = prefilter(&container, ctx);
        let (action, reason) = match decision {
            Decision::Deliver(_) => ("deliver", "verified"),
            Decision::Ignore(e) => ("ignore", e.code()),
            Decision::Hold(e) => ("hold", e.code()),
            Decision::Drop(e) => ("drop", e.code()),
        };
        let expected = case["expected"].as_str().unwrap();
        // The published expiry-order case also omits its payload. Without
        // first-apply expiry, the missing payload is the next refusal.
        let expected = if case["name"] == "expired_precedes_payload" {
            "payload_missing"
        } else {
            expected
        };
        let expected_action = match expected {
            "verified" => "deliver",
            "fleet_mismatch" | "not_addressed" => "ignore",
            "signer_unknown" | "issued_in_future" => "hold",
            _ => "drop",
        };
        assert_eq!(
            (action, reason),
            (expected_action, expected),
            "{}",
            case["name"]
        );
        count += 1;
    }
    count
}

#[test]
fn fleet_carrier_prefilter_matches_published_vectors_without_first_apply() {
    let vectors = vectors();
    let count = check_wire_vectors(&vectors);
    assert!(count >= 40);
    let grant = vector(&vectors, "grant_p256");
    let keys = vector_book(&vectors, &json!({}));
    let context = Context {
        fleet_id: vectors["fleet_id"].as_str().unwrap(),
        machine_id: vectors["machine_id"].as_str().unwrap(),
        expected_kinds: PERMISSIONS,
        now_ms: 9_000_000,
        keys: &keys.records(),
        first_apply: true,
    };
    assert!(matches!(
        prefilter(grant["container"].as_str().unwrap().as_bytes(), context).0,
        Decision::Deliver(_)
    ));
}

#[test]
fn fleet_carrier_takes_a_grant_signed_together_with_others() {
    let vectors: Value = serde_json::from_str(records::vectors::LIST_VECTORS_JSON).unwrap();
    assert!(check_wire_vectors(&vectors) >= 40);

    // The largest container also comes back whole from a guard's list.
    let largest = vector(&vectors, "container_at_size_limit_p256");
    let mut container = largest["container"].as_str().unwrap().as_bytes().to_vec();
    container.resize(records::MAX_CONTAINER_BYTES, b' ');
    let (held, record) = decode_held(&json!(URL_SAFE_NO_PAD.encode(&container))).unwrap();
    assert_eq!(held, container);
    assert_eq!(
        record.canonical_bytes().unwrap(),
        largest["canonical_record"].as_str().unwrap().as_bytes()
    );
    container.push(b' ');
    assert!(decode_held(&json!(URL_SAFE_NO_PAD.encode(&container))).is_none());
}

#[test]
fn fleet_carrier_revoke_sign_requires_local_fleet_issuer_and_scope_but_accepts_old_time() {
    use super::protocol::check_revoke;
    let vectors = vectors();
    let case = vector(&vectors, "revoke_ed25519");
    let raw = case["canonical_record"].as_str().unwrap();
    let raw: Box<serde_json::value::RawValue> = serde_json::from_str(raw).unwrap();
    let machine = vectors["machine_id"].as_str().unwrap();
    let fleet = vectors["fleet_id"].as_str().unwrap();
    assert!(check_revoke(&raw, "test-guard", machine, fleet, 30_000_000_000).is_ok());
    assert_eq!(
        check_revoke(&raw, "wrong-guard", machine, fleet, 30_000_000_000).unwrap_err(),
        "issuer_mismatch"
    );
    assert_eq!(
        check_revoke(&raw, "test-guard", machine, "wrong-fleet", 30_000_000_000).unwrap_err(),
        "fleet_mismatch"
    );
    assert_eq!(
        check_revoke(&raw, "test-guard", machine, fleet, 0).unwrap_err(),
        "issued_in_future"
    );
    let mut wrong: Value = serde_json::from_str(raw.get()).unwrap();
    wrong["computers"] = json!(["0000000000000000000000000000000b"]);
    let raw = serde_json::value::to_raw_value(&wrong).unwrap();
    assert_eq!(
        check_revoke(&raw, "test-guard", machine, fleet, 30_000_000_000).unwrap_err(),
        "not_addressed"
    );
    wrong["signer"] = json!({"key":"computer","box_id":machine});
    let raw = serde_json::value::to_raw_value(&wrong).unwrap();
    assert_eq!(
        check_revoke(&raw, "test-guard", machine, fleet, 30_000_000_000).unwrap_err(),
        "record_invalid"
    );
    let grant = vector(&vectors, "grant_p256");
    let raw: &serde_json::value::RawValue =
        serde_json::from_str(grant["canonical_record"].as_str().unwrap()).unwrap();
    assert_eq!(
        check_revoke(raw, "test-guard", machine, fleet, 30_000_000_000).unwrap_err(),
        "kind_unexpected"
    );
}

const SELF: &str = "0000000000000000000000000000000a";
const OTHER: &str = "0000000000000000000000000000000b";
const THIRD: &str = "0000000000000000000000000000000c";
const FLEET: &str = "fixture-fleet";
const ISSUER: &str = "test-guard";

#[tokio::test]
async fn fleet_carrier_management_replies_and_watch_notices_are_bare_objects() {
    use subc_client_rs::{
        test_support::ModuleHarness, HandlerOutcome, ModuleHandler, RequestCtx, RouteBindRequest,
        RouteHandle,
    };
    use subc_protocol::{BindIdentity, FrameType, Principal, RouteTarget};

    struct ManagementHandler(Arc<FleetCarrier>);

    #[async_trait::async_trait]
    impl ModuleHandler for ManagementHandler {
        async fn handle(&self, ctx: RequestCtx, request: Vec<u8>) -> HandlerOutcome {
            let request_value: Value = serde_json::from_slice(&request).unwrap();
            let method = request_value["method"].as_str().unwrap();
            let caller = if matches!(method, STATUS | STATUS_WATCH) {
                Principal::Direct
            } else {
                Principal::Reserved {
                    module_id: ISSUER.into(),
                }
            };
            super::handle(Some(&self.0), Some(&caller), method, &request, &ctx).await
        }
    }

    let fixture = Fixture::new();
    let mut module =
        ModuleHarness::start(|_| ManagementHandler(fixture.carrier.clone()), Vec::new()).await;
    let route = module
        .bind_route(RouteBindRequest::new(
            RouteHandle::detached(7, 3),
            RouteTarget::ManagementSurface {
                module_id: "callosum".into(),
            },
            BindIdentity::new("test", "fleet-carrier"),
        ))
        .await;
    let (_, revoke, canonical) = record_vector("revoke_ed25519");
    let id = Meta::from_record(&revoke).unwrap().id;
    const MEMBERSHIP: &str = "0123456789abcdef0123456789abcdef";
    let store = &fixture.carrier.store;
    store.set_shared_membership_for_test(MEMBERSHIP).unwrap();
    let book = json!({"devices":[],"computers":[],"fleet_id":FLEET,"box_id":SELF,
        "membership":MEMBERSHIP});
    let status = json!({"records":[]});
    for (method, params, expected) in [
        (KEYBOOK_READ, json!({}), book.clone()),
        (
            REVOKE_SIGN,
            json!({"record":revoke}),
            json!({"queued":true,"record_id":id}),
        ),
        (
            REPORT,
            json!({"record_id":id,"record_digest":fingerprint(&canonical),"seq":1,"state":"removed"}),
            json!({"queued":true}),
        ),
        (STATUS, json!({"records":[]}), status.clone()),
        (RESYNC, json!({}), json!({})),
    ] {
        let corr = module
            .send_request(
                route,
                json!({"method":method,"params":params})
                    .to_string()
                    .into_bytes(),
            )
            .await;
        let frame = tokio::time::timeout(Duration::from_secs(30), module.read_reply(route, corr))
            .await
            .unwrap();
        assert_eq!(frame.header.ty, FrameType::Response, "{method}");
        assert_eq!(
            serde_json::from_slice::<Value>(&frame.body).unwrap(),
            expected,
            "{method}"
        );
    }
    for (method, params, expected) in [
        (KEYBOOK_WATCH, json!({}), book),
        (STATUS_WATCH, json!({"records":[]}), status),
    ] {
        let corr = module
            .send_request(
                route,
                json!({"method":method,"params":params})
                    .to_string()
                    .into_bytes(),
            )
            .await;
        let frame = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let frame = module.next_frame().await.unwrap();
                if frame.header.channel == route.channel && frame.header.corr == corr {
                    break frame;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(frame.header.ty, FrameType::StreamData, "{method}");
        assert_eq!(
            serde_json::from_slice::<Value>(&frame.body).unwrap(),
            expected,
            "{method}"
        );
        module.cancel_request(route, corr).await;
    }
    module.shutdown().await;
}

fn store_in(dir: &TestDir) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "callosum".into(),
        storage_namespace: "default".into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    }
}

/// Before a restart, a read on a blocking thread can hold the old store for a moment
/// after its other owners are gone.
fn open_when_closed(descriptor: &StorageDescriptor) -> FedStore {
    let started = std::time::Instant::now();
    loop {
        match FedStore::open(descriptor) {
            Err(cortexkit_store::StoreError::Lease(_))
                if started.elapsed() < Duration::from_secs(30) =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            opened => return opened.unwrap(),
        }
    }
}

struct Fixture {
    carrier: Arc<FleetCarrier>,
    bucket: Arc<MemoryBucket>,
    guards: watch::Sender<Guards>,
    approvals_takes_taps: watch::Sender<bool>,
    approvals_takes_own_apps: watch::Sender<bool>,
    service_reads: watch::Sender<Option<Reads>>,
    calls: mpsc::UnboundedReceiver<(String, Value)>,
    _dir: TestDir,
}

impl Fixture {
    fn new() -> Self {
        Self::with_ids(FLEET, SELF, ISSUER)
    }

    fn with_ids(fleet: &str, machine: &str, issuer: &str) -> Self {
        Self::in_dir(TestDir::new("fleet-carrier"), fleet, machine, issuer)
    }

    /// Open the store in `dir`, as a restart does if one is already there.
    fn in_dir(dir: TestDir, fleet: &str, machine: &str, issuer: &str) -> Self {
        Self::in_dir_with_recovery_build(dir, fleet, machine, issuer, RecoveryMode::Reader)
    }

    fn in_dir_with_recovery_build(
        dir: TestDir,
        fleet: &str,
        machine: &str,
        issuer: &str,
        build: RecoveryMode,
    ) -> Self {
        let store = Arc::new(open_when_closed(&store_in(&dir)));
        let recovery_mode =
            RecoveryMode::from_origin(build, store.permission_recovery_reader_mode().ok());
        let (sender, calls) = mpsc::unbounded_channel();
        let guard = Guard {
            module: issuer.into(),
            pin: RouteTargetPin {
                incarnation: "1".into(),
                spawn: 1,
            },
            kinds: PERMISSIONS.to_vec(),
            ready: true,
            takes_taps: false,
            takes_others: false,
            takes_shown: false,
            acknowledges_holds: false,
            recovery_registration: None,
        };
        let (approvals_takes_taps, approvals_receiver) = watch::channel(false);
        let (approvals_takes_own_apps, own_apps_receiver) = watch::channel(false);
        let (guards, receiver) = watch::channel(BTreeMap::from([(issuer.to_owned(), guard)]));
        let (service_reads, service_receiver) = watch::channel(None);
        let bucket = Arc::new(MemoryBucket::new());
        let carrier = Arc::new(FleetCarrier {
            store,
            machine: machine.into(),
            report_time: fed_core::time::now_ms,
            runtime: None,
            connections: Arc::new(NobodyConnected),
            guards: receiver,
            part_catalog: crate::forwarder::test_catalog_watch(),
            approvals_takes_taps: approvals_receiver,
            approvals_takes_own_apps: own_apps_receiver,
            service_reads: service_receiver,
            caller: Arc::new(FakeGuard(sender)),
            settings_daemon: None,
            identity: Arc::new(FakeIdentity(fleet.into())),
            bucket: Some(bucket.clone()),
            signer: None,
            hub: None,
            identity_read: tokio::sync::Mutex::new(()),
            identity_wanted: tokio::sync::Notify::new(),
            current: watch::Sender::new(None),
            membership: membership::Membership::new(Arc::new(NoHubMembers), watch::channel(None).1),
            fence: Mutex::default(),
            keybook: Mutex::default(),
            results: Mutex::default(),
            delivering: Mutex::default(),
            hub_keys: Mutex::default(),
            lines: Mutex::default(),
            returned_card: Default::default(),
            broken_reads: Mutex::default(),
            resyncs: Mutex::default(),
            resync_changed: tokio::sync::Notify::new(),
            recovery_mode,
            recovery_books: Mutex::default(),
            recovery_run: uuid::Uuid::new_v4(),
            recovery_status: Mutex::default(),
            lines_wanted: tokio::sync::Notify::new(),
            republish: tokio::sync::Notify::new(),
            settings_republish: tokio::sync::Notify::new(),
            records_wanted: watch::Sender::new(0),
            queued: watch::Sender::new(0),
            queued_records: watch::Sender::new(0),
            sweeps: 0.into(),
            checks: 0.into(),
            removals_held_back: watch::Sender::new(false),
            changed: watch::Sender::new(0),
            cut_requested: watch::Sender::new(0),
            dropped: std::sync::atomic::AtomicU64::new(0),
            health: Arc::default(),
            reading: Mutex::default(),
            unknown_kinds: Mutex::default(),
            unknown_signers: Default::default(),
            outbox_unread: reading::HourlyWarning::default(),
        });
        carrier.set_fleet(Ok(Some(fleet.into())));
        Self {
            carrier,
            bucket,
            guards,
            approvals_takes_taps,
            approvals_takes_own_apps,
            service_reads,
            calls,
            _dir: dir,
        }
    }

    fn register_vector_device(&self) {
        let vectors = vectors();
        let devices = vector_book(&vectors, &json!({})).devices;
        let bytes =
            &devices["d12fb2a6953f71ca1db2bb3853709e1afa1835b83c0dd113b64eeadeddeb4913"].public_key;
        let key = crate::approval_public_key::ApprovalKey::parse(bytes).unwrap();
        self.carrier
            .store
            .local_approval_key_register(None, key, || 500_000, || true)
            .unwrap()
            .unwrap();
    }

    async fn next_call(&mut self, method: &str) -> Value {
        let (called, params) = tokio::time::timeout(Duration::from_secs(30), self.calls.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(called, method);
        params
    }
}

/// A carrier nothing drives, with the directory that keeps its store.
pub(super) fn idle_carrier() -> (Arc<FleetCarrier>, TestDir) {
    let fixture = Fixture::new();
    (fixture.carrier, fixture._dir)
}

struct FakeGuard(mpsc::UnboundedSender<(String, Value)>);
#[async_trait::async_trait]
impl GuardCaller for FakeGuard {
    async fn call(&self, _: &Guard, method: &str, params: Value) -> Result<Value, GuardError> {
        self.0
            .send((method.into(), params))
            .map_err(|error| GuardError::Unanswered(error.to_string()))?;
        Ok(json!({}))
    }
}

struct FakeIdentity(String);

#[test]
fn fleet_list_takes_the_confirmation_only_from_the_current_group() {
    let response = |current, account| {
        json!({"result":{"current":current,"fleets":[
            {"fleet":"held","confirmed_account_id":"not-current"},
            {"fleet":"current","confirmed_account_id":account},
        ]}})
        .to_string()
    };
    let current =
        parse_current_fleet(response(json!("current"), json!("confirmed")).as_bytes()).unwrap();
    assert_eq!(current.id.as_deref(), Some("current"));
    assert_eq!(current.confirmed_account_id.as_deref(), Some("confirmed"));
    for (selected, account) in [
        (Value::Null, json!("confirmed")),
        (json!("current"), Value::Null),
    ] {
        assert!(parse_current_fleet(response(selected, account).as_bytes())
            .unwrap()
            .confirmed_account_id
            .is_none());
    }
    let bad =
        parse_current_fleet(response(json!("current"), json!({"account":"private"})).as_bytes());
    assert!(
        matches!(bad, Err(error) if error == "fleet.list returned an invalid account confirmation")
    );
}

#[async_trait::async_trait]
impl FleetIdentity for FakeIdentity {
    async fn current(&self) -> Result<CurrentFleet, String> {
        Ok(CurrentFleet {
            id: Some(self.0.clone()),
            confirmed_account_id: None,
        })
    }
}

struct NobodyConnected;
impl Connections for NobodyConnected {
    fn is_connected(&self, _: fed_core::identity::PublicKey) -> bool {
        false
    }
}

struct NoHubMembers;
#[async_trait::async_trait]
impl membership::HubMembersSource for NoHubMembers {
    async fn read_hub_members(&self) -> Result<membership::HubMembers, String> {
        Err("hub.members is unavailable".into())
    }
}

struct MemorySigner(SigningKey);

fn install_self_key(carrier: &FleetCarrier, key: &SigningKey) {
    carrier.keybook.lock().unwrap().build(
        &carrier.machine,
        vec![],
        Some(key.verifying_key().to_bytes()),
        None,
    );
}
#[async_trait::async_trait]
impl FleetSigner for MemorySigner {
    async fn sign(&self, record: &[u8]) -> Result<FleetSignature, SignError> {
        let signer = Signer::Computer {
            box_id: SELF.into(),
        };
        let input =
            match Record::decode(record).map_err(|error| SignError::Refused(error.to_string()))? {
                parsed @ (Record::Revoke(_) | Record::Deny(_)) => {
                    records::signing_input(&parsed, &signer)
                }
                Record::Result(_) => record.to_vec(),
                _ => return Err(SignError::Refused("not a computer-signed record".into())),
            };
        Ok(FleetSignature {
            signer,
            signature: self.0.sign(&input).to_bytes().to_vec(),
        })
    }
}

type BucketKey = (String, Bucket, String);
struct MemoryBucket {
    entries: Mutex<BTreeMap<BucketKey, BucketEntry>>,
    updates: broadcast::Sender<(BucketKey, BucketEntry)>,
    down: std::sync::atomic::AtomicBool,
    disconnected: std::sync::atomic::AtomicBool,
    race: Mutex<Option<Vec<u8>>>,
    link: Mutex<HubLink>,
    gets: Mutex<Vec<String>>,
    pause_next_get: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
}

/// Each bucket of a real hub counts its own writes.
fn last_revision(entries: &BTreeMap<BucketKey, BucketEntry>, bucket: Bucket) -> u64 {
    entries
        .iter()
        .filter(|((_, kind, _), _)| *kind == bucket)
        .map(|(_, entry)| entry.revision)
        .max()
        .unwrap_or(0)
}

impl MemoryBucket {
    fn new() -> Self {
        Self {
            entries: Mutex::default(),
            updates: broadcast::channel(1024).0,
            down: std::sync::atomic::AtomicBool::new(false),
            disconnected: std::sync::atomic::AtomicBool::new(false),
            race: Mutex::default(),
            link: Mutex::new(HubLink {
                number: 1,
                hub: None,
            }),
            gets: Mutex::default(),
            pause_next_get: Mutex::default(),
        }
    }

    fn write(
        &self,
        fleet: &str,
        bucket: Bucket,
        key: &str,
        bytes: Vec<u8>,
        expected: Option<u64>,
    ) -> Result<(), BucketWriteError> {
        let key = (fleet.into(), bucket, key.into());
        let mut entries = self.entries.lock().unwrap();
        match (expected, entries.get(&key)) {
            (None, Some(old)) if old.bytes.as_ref() == Some(&bytes) => return Ok(()),
            (None, Some(old)) if old.bytes.is_none() => {}
            (None, Some(_)) => return Err(BucketWriteError::DifferentBytes),
            (None, None) => {}
            (Some(expected), old) if expected == old.map_or(0, |row| row.revision) => {}
            _ => return Err(BucketWriteError::Race),
        }
        let revision = last_revision(&entries, bucket) + 1;
        let entry = BucketEntry {
            key: key.2.clone(),
            revision,
            bytes: Some(bytes),
        };
        entries.insert(key.clone(), entry.clone());
        let _ = self.updates.send((key, entry));
        Ok(())
    }
}

#[async_trait::async_trait]
impl FleetBucket for MemoryBucket {
    async fn put_own_result_key(
        &self,
        fleet: &str,
        link: &HubLink,
        key: &str,
        expected: Option<u64>,
        value: Option<Vec<u8>>,
    ) -> Result<(), BucketWriteError> {
        if self.link(fleet).as_ref() != Some(link) {
            return Err(BucketWriteError::Unavailable("another link".into()));
        }
        let key = (fleet.to_owned(), Bucket::Results, key.to_owned());
        let mut entries = self.entries.lock().unwrap();
        let present = entries.get(&key).filter(|entry| entry.bytes.is_some());
        if present.map(|entry| entry.revision) != expected {
            return Err(BucketWriteError::Race);
        }
        let revision = last_revision(&entries, Bucket::Results) + 1;
        let entry = BucketEntry {
            key: key.2.clone(),
            revision,
            bytes: value,
        };
        entries.insert(key.clone(), entry.clone());
        let _ = self.updates.send((key, entry));
        Ok(())
    }

    fn link(&self, _: &str) -> Option<HubLink> {
        (!self.disconnected.load(std::sync::atomic::Ordering::SeqCst))
            .then(|| self.link.lock().unwrap().clone())
    }

    async fn get(
        &self,
        fleet: &str,
        bucket: Bucket,
        key: &str,
    ) -> Result<Option<BucketEntry>, String> {
        if self.down.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("hub unavailable".into());
        }
        self.gets.lock().unwrap().push(key.into());
        let value = self
            .entries
            .lock()
            .unwrap()
            .get(&(fleet.into(), bucket, key.into()))
            .cloned();
        let pause = self.pause_next_get.lock().unwrap().take();
        if let Some(pause) = pause {
            pause.await.map_err(|_| "paused hub read abandoned")?;
        }
        Ok(value)
    }
    async fn create_or_same(
        &self,
        fleet: &str,
        bucket: Bucket,
        key: &str,
        bytes: Vec<u8>,
    ) -> Result<(), BucketWriteError> {
        self.write(fleet, bucket, key, bytes, None)
    }
    async fn create(
        &self,
        fleet: &str,
        bucket: Bucket,
        key: &str,
        bytes: Vec<u8>,
    ) -> Result<(), BucketWriteError> {
        self.write(fleet, bucket, key, bytes, Some(0))
    }
    async fn update(
        &self,
        fleet: &str,
        bucket: Bucket,
        key: &str,
        bytes: Vec<u8>,
        expected: u64,
    ) -> Result<(), BucketWriteError> {
        if let Some(winner) = self.race.lock().unwrap().take() {
            self.write(fleet, bucket, key, winner, Some(expected))?;
        }
        self.write(fleet, bucket, key, bytes, Some(expected))
    }
    async fn watch(&self, fleet: &str, bucket: Bucket, prefix: &str) -> Result<BucketCut, String> {
        if self.down.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("hub unavailable".into());
        }
        let all = self.entries.lock().unwrap();
        let entries = all
            .iter()
            .filter(|((id, kind, key), _)| {
                id == fleet && *kind == bucket && key.starts_with(prefix)
            })
            .map(|(_, entry)| entry.clone())
            .collect();
        let through = last_revision(&all, bucket);
        let changes = futures_util::stream::unfold(
            (
                self.updates.subscribe(),
                fleet.to_owned(),
                prefix.to_owned(),
            ),
            move |(mut rx, fleet, prefix)| async move {
                loop {
                    match rx.recv().await {
                        Ok(((id, kind, key), entry))
                            if id == fleet && kind == bucket && key.starts_with(&prefix) =>
                        {
                            return Some((Ok(entry), (rx, fleet, prefix)))
                        }
                        Ok(_) => {}
                        Err(error) => return Some((Err(error.to_string()), (rx, fleet, prefix))),
                    }
                }
            },
        );
        Ok(BucketCut {
            through,
            entries,
            changes: Box::pin(changes),
        })
    }
}

fn record_vector(name: &str) -> (BucketEntry, Record, Vec<u8>) {
    let vector = vector(&vectors(), name);
    let canonical = vector["canonical_record"]
        .as_str()
        .unwrap()
        .as_bytes()
        .to_vec();
    let record = Record::decode(&canonical).unwrap();
    let entry = BucketEntry {
        key: records::bucket_key(&record).unwrap(),
        revision: 1,
        bytes: Some(vector["container"].as_str().unwrap().as_bytes().to_vec()),
    };
    (entry, record, canonical)
}

fn report(record: &Record, seq: u64, state: State) -> ReportRequest {
    ReportRequest {
        record_id: Meta::from_record(record).unwrap().id.into(),
        record_digest: fingerprint(&record.canonical_bytes().unwrap()),
        seq,
        state,
        reason: None,
        superseded_by: None,
    }
}

#[test]
fn fleet_carrier_broken_copy_never_shadows_genuine_container() {
    let fixture = Fixture::new();
    fixture.register_vector_device();
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    let (valid, record, canonical) = record_vector("grant_p256");
    let mut broken = valid.clone();
    let mut container: Value = serde_json::from_slice(broken.bytes.as_ref().unwrap()).unwrap();
    container["signature"] = json!("AAAA");
    broken.bytes = Some(container.to_string().into_bytes());
    // Keep the embedded record canonical so the failure is the signature.
    let raw = String::from_utf8(canonical).unwrap();
    assert!(std::str::from_utf8(broken.bytes.as_ref().unwrap())
        .unwrap()
        .contains(&raw));
    let guards = fixture.guards.borrow().clone();
    let sweep = carrier
        .scan(&lease, &guards, &[broken, valid.clone()], &[])
        .unwrap();
    assert_eq!(carrier.dropped_containers(), 1);
    assert_eq!(sweep.deliveries.len(), 1);
    assert_eq!(sweep.deliveries[0].hash, fingerprint(&valid.bytes.unwrap()));
    let id = Meta::from_record(&record).unwrap().id;
    let digest = fingerprint(&record.canonical_bytes().unwrap());
    assert!(carrier
        .store
        .fleet_answer(FLEET, id, &digest)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn fleet_carrier_reports_deduplicate_within_a_spawn_and_reset_on_resync() {
    let fixture = Fixture::new();
    let carrier = &fixture.carrier;
    let (_, record, canonical) = record_vector("revoke_ed25519");
    let guard = fixture.guards.borrow()[ISSUER].clone();
    let lease = carrier.active().unwrap();
    let meta = Meta::from_record(&record).unwrap();
    let digest = fingerprint(&canonical);
    assert!(
        carrier
            .report(&lease, &guard, report(&record, 1, State::Removed))
            .await
            .is_err(),
        "record was neither delivered nor held"
    );
    carrier
        .store
        .fleet_queue_revoke(FLEET, meta.id, &digest, ISSUER, &canonical)
        .unwrap();
    let signer = MemorySigner(SigningKey::from_bytes(&[40; 32]));
    let signed = signer.sign(&canonical).await.unwrap();
    let mut book = FleetKeyBook::default();
    book.computers.insert(
        SELF.into(),
        BTreeSet::from([signer.0.verifying_key().to_bytes()]),
    );
    let container =
        records::encode_container(&record, &signed.signer, &signed.signature, None).unwrap();
    assert!(matches!(
        prefilter(
            &container,
            Context {
                expected_kinds: PERMISSIONS,
                fleet_id: FLEET,
                machine_id: SELF,
                now_ms: fed_core::time::now_ms(),
                keys: &book.records(),
                first_apply: false
            }
        )
        .0,
        Decision::Deliver(_)
    ));
    for (seq, state) in [
        (u64::MAX - 1, State::Removed),
        (u64::MAX - 1, State::Expired),
        (4, State::Expired),
    ] {
        carrier
            .report(&lease, &guard, report(&record, seq, state))
            .await
            .unwrap();
    }
    let answer = carrier
        .store
        .fleet_answer(FLEET, meta.id, &digest)
        .unwrap()
        .unwrap();
    assert!(answer.queued);
    assert!(
        matches!(Record::decode(&answer.answer).unwrap(), Record::Result(r) if r.state == State::Removed)
    );
    carrier.store.fleet_resync_guard(FLEET, ISSUER).unwrap();
    carrier
        .report(&lease, &guard, report(&record, 4, State::Expired))
        .await
        .unwrap();
    let answer = carrier
        .store
        .fleet_answer(FLEET, meta.id, &digest)
        .unwrap()
        .unwrap();
    assert!(
        matches!(Record::decode(&answer.answer).unwrap(), Record::Result(r) if r.state == State::Expired)
    );
    let mut invalid = report(&record, 5, State::Applied);
    invalid.reason = Some("not permitted on applied".into());
    assert!(carrier.report(&lease, &guard, invalid).await.is_err());
}

#[tokio::test]
async fn fleet_carrier_reports_restart_sequence_on_new_spawn_and_fence_old_spawn() {
    let fixture = Fixture::new();
    let carrier = &fixture.carrier;
    let (_, record, canonical) = record_vector("revoke_ed25519");
    let lease = carrier.active().unwrap();
    let id = Meta::from_record(&record).unwrap().id;
    let digest = fingerprint(&canonical);
    carrier
        .store
        .fleet_queue_revoke(FLEET, id, &digest, ISSUER, &canonical)
        .unwrap();
    let stored_answer = || {
        carrier
            .store
            .fleet_answer(FLEET, id, &digest)
            .unwrap()
            .unwrap()
    };
    let answered_by = || {
        let marks = carrier.store.fleet_marks(FLEET).unwrap();
        marks.answered_by(id, &digest).unwrap().to_owned()
    };
    let old = fixture.guards.borrow()[ISSUER].clone();
    carrier
        .report(&lease, &old, report(&record, 100, State::Removed))
        .await
        .unwrap();

    fixture
        .guards
        .send_modify(|guards| guards.get_mut(ISSUER).unwrap().pin.spawn += 1);
    let current = fixture.guards.borrow()[ISSUER].clone();
    carrier
        .report(&lease, &current, report(&record, 2, State::Refused))
        .await
        .unwrap();
    let accepted = stored_answer();
    assert_eq!(
        answered_by(),
        current.token(),
        "the new spawn starts its own counter"
    );
    assert!(
        matches!(Record::decode(&accepted.answer).unwrap(), Record::Result(r) if r.state == State::Refused)
    );
    assert!(accepted.queued);

    carrier
        .report(&lease, &current, report(&record, 1, State::Expired))
        .await
        .unwrap();
    assert_eq!(
        stored_answer().answer,
        accepted.answer,
        "lower reports within the same spawn are duplicates"
    );

    assert!(
        carrier
            .report(&lease, &old, report(&record, 101, State::Removed))
            .await
            .is_err(),
        "reports from the old spawn are refused even with a higher counter"
    );
    let final_answer = stored_answer();
    assert_eq!(answered_by(), current.token());
    assert_eq!(final_answer.answer, accepted.answer);
}

#[tokio::test]
async fn fleet_carrier_barrier_waits_for_held_revoke_and_current_guard_report() {
    let mut fixture = Fixture::new();
    let (entry, revoke, _) = record_vector("revoke_device");
    let carrier = fixture.carrier.clone();
    let lease = carrier.active().unwrap();
    let guards = fixture.guards.borrow().clone();
    let held = carrier
        .scan(&lease, &guards, std::slice::from_ref(&entry), &[])
        .unwrap();
    assert!(held.blocked.contains(ISSUER));
    assert!(held.deliveries.is_empty());
    fixture
        .bucket
        .create_or_same(FLEET, Bucket::Records, &entry.key, entry.bytes.unwrap())
        .await
        .unwrap();
    let stop = CancellationToken::new();
    let task = tokio::spawn(carrier.clone().run(stop.clone()));
    assert!(
        tokio::time::timeout(Duration::from_millis(30), fixture.calls.recv())
            .await
            .is_err(),
        "barrier passed a held revoke"
    );
    fixture.register_vector_device();
    fixture.next_call("fleet.record_deliver").await;
    assert!(
        tokio::time::timeout(Duration::from_millis(30), fixture.calls.recv())
            .await
            .is_err(),
        "barrier passed a missing report"
    );
    carrier
        .report(&lease, &guards[ISSUER], report(&revoke, 1, State::Removed))
        .await
        .unwrap();
    assert_eq!(
        fixture.next_call("fleet.records_caught_up").await,
        json!({"through":1, "fleet_id":lease.id})
    );

    fixture
        .guards
        .send_modify(|guards| guards.get_mut(ISSUER).unwrap().pin.spawn += 1);
    fixture.next_call("fleet.record_deliver").await;
    assert!(
        tokio::time::timeout(Duration::from_millis(30), fixture.calls.recv())
            .await
            .is_err(),
        "old guard spawn's report cleared the new spawn"
    );
    let new_guard = fixture.guards.borrow()[ISSUER].clone();
    carrier
        .report(&lease, &new_guard, report(&revoke, 1, State::Removed))
        .await
        .unwrap();
    assert_eq!(
        fixture.next_call("fleet.records_caught_up").await,
        json!({"through":1, "fleet_id":lease.id})
    );
    stop.cancel();
    task.await.unwrap();
}

/// A guard that has just asked must not take a "caught up" for the answer that was
/// on its way before.
#[tokio::test]
async fn caught_up_names_the_question_that_it_answers() {
    let mut fixture = Fixture::new();
    let mut client = status_vectors_tests::Client::new(&fixture, "reserved:test-guard").await;
    let stop = CancellationToken::new();
    let task = tokio::spawn(fixture.carrier.clone().run(stop.clone()));
    let unnamed = fixture.next_call("fleet.records_caught_up").await;
    assert!(unnamed.get("request").is_none(), "nobody has asked");
    for (params, expected) in [
        (json!({"request": "first_1-a.B"}), Some("first_1-a.B")),
        (json!({"request": "second"}), Some("second")),
        (json!({}), None),
    ] {
        let taken = client
            .reply(
                &json!({"method": RESYNC, "params": params}),
                subc_protocol::FrameType::Response,
            )
            .await;
        assert_eq!(taken, json!({}));
        let told = fixture.next_call("fleet.records_caught_up").await;
        assert_eq!(told.get("request").and_then(Value::as_str), expected);
        assert_eq!(told["fleet_id"], FLEET);
    }
    for bad in ["", "a b", &"x".repeat(65)] {
        let error = client
            .reply(
                &json!({"method": RESYNC, "params": {"request": bad}}),
                subc_protocol::FrameType::Error,
            )
            .await;
        assert_eq!(error["code"], "fed_bad_request", "{bad:?}");
    }
    // The next process of the guard hasn't asked anything.
    client
        .reply(
            &json!({"method": RESYNC, "params": {"request": "old-process"}}),
            subc_protocol::FrameType::Response,
        )
        .await;
    fixture.next_call("fleet.records_caught_up").await;
    fixture
        .guards
        .send_modify(|guards| guards.get_mut(ISSUER).unwrap().pin.spawn += 1);
    let told = fixture.next_call("fleet.records_caught_up").await;
    assert!(told.get("request").is_none());
    stop.cancel();
    task.await.unwrap();
}

#[test]
fn fleet_carrier_switch_fences_old_work_but_read_failure_changes_nothing() {
    let fixture = Fixture::new();
    let carrier = &fixture.carrier;
    let (entry, revoke, bytes) = record_vector("revoke_device");
    let old = carrier.active().unwrap();
    let id = Meta::from_record(&revoke).unwrap().id;
    let digest = fingerprint(&bytes);
    carrier
        .store
        .fleet_queue_revoke(FLEET, id, &digest, ISSUER, &bytes)
        .unwrap();
    // A vault that can't answer hasn't said this computer left its fleet.
    assert!(!carrier.set_fleet(Err("vault refused the read".into())));
    assert_eq!(carrier.active().unwrap().generation, old.generation);
    assert!(!old.cancelled.is_cancelled());
    assert!(carrier
        .store
        .fleet_local_record(FLEET, id, &digest)
        .unwrap()
        .is_some());
    assert!(carrier.set_fleet(Ok(Some("new-fleet".into()))));
    assert!(old.cancelled.is_cancelled());
    assert_ne!(carrier.active().unwrap().generation, old.generation);
    assert!(carrier
        .scan(&old, &fixture.guards.borrow(), &[entry], &[])
        .is_err());
    assert!(carrier
        .store
        .fleet_local_record(FLEET, id, &digest)
        .unwrap()
        .is_none());
}

/// Fails its reads while `down`, and counts them.
struct FlakyIdentity {
    down: std::sync::atomic::AtomicBool,
    reads: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl FleetIdentity for FlakyIdentity {
    async fn current(&self) -> Result<CurrentFleet, String> {
        use std::sync::atomic::Ordering::SeqCst;
        self.reads.fetch_add(1, SeqCst);
        if self.down.load(SeqCst) {
            return Err("the vault is restarting".into());
        }
        Ok(CurrentFleet {
            id: Some(FLEET.into()),
            confirmed_account_id: None,
        })
    }
}

#[tokio::test(start_paused = true)]
async fn fleet_carrier_failed_fleet_reads_keep_the_fleet_and_are_retried_soon() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut fixture = Fixture::new();
    let identity = Arc::new(FlakyIdentity {
        down: true.into(),
        reads: 0.into(),
    });
    let carrier = Arc::get_mut(&mut fixture.carrier).unwrap();
    carrier.identity = identity.clone();
    carrier.current.send_replace(None);
    let carrier = fixture.carrier.clone();
    let stop = CancellationToken::new();
    let task = tokio::spawn(carrier.clone().run(stop.clone()));
    let wait = |what: &'static str, limit: Duration, ready: Box<dyn Fn() -> bool>| async move {
        tokio::time::timeout(limit, async {
            while !ready() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}"));
    };

    // No fleet is known yet, so the first reads fail with nothing to keep.
    let reads = identity.clone();
    wait(
        "a failed first read is retried",
        Duration::from_secs(60),
        Box::new(move || reads.reads.load(SeqCst) >= 3),
    )
    .await;
    assert!(carrier.active().is_none());
    identity.down.store(false, SeqCst);
    let active = carrier.clone();
    wait(
        "the fleet is known soon after the vault answers",
        Duration::from_secs(61),
        Box::new(move || active.active().is_some()),
    )
    .await;

    // A later read that fails leaves the fleet in place and is repeated within
    // a minute.
    let lease = carrier.active().unwrap();
    identity.down.store(true, SeqCst);
    let before = identity.reads.load(SeqCst);
    let reads = identity.clone();
    wait(
        "a later read runs",
        Duration::from_secs(310),
        Box::new(move || reads.reads.load(SeqCst) > before),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(
        identity.reads.load(SeqCst) >= before + 5,
        "failed reads are retried with a short backoff"
    );
    assert_eq!(carrier.active().unwrap().generation, lease.generation);
    assert!(!lease.cancelled.is_cancelled());
    stop.cancel();
    task.await.unwrap();
}

/// The vault doesn't announce that this computer left its fleet, and the guards
/// keep the shared permissions until the key book says so.
#[tokio::test(start_paused = true)]
async fn fleet_carrier_hears_soon_that_this_computer_left_its_fleet_and_rests_otherwise() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    struct Leaving {
        fleet: Mutex<Option<String>>,
        reads: AtomicUsize,
    }
    #[async_trait::async_trait]
    impl FleetIdentity for Leaving {
        async fn current(&self) -> Result<CurrentFleet, String> {
            self.reads.fetch_add(1, SeqCst);
            Ok(CurrentFleet {
                id: self.fleet.lock().unwrap().clone(),
                confirmed_account_id: None,
            })
        }
    }
    let mut fixture = Fixture::new();
    let identity = Arc::new(Leaving {
        fleet: Mutex::new(Some(FLEET.into())),
        reads: 0.into(),
    });
    let carrier = Arc::get_mut(&mut fixture.carrier).unwrap();
    carrier.identity = identity.clone();
    let carrier = fixture.carrier.clone();
    let stop = CancellationToken::new();
    let task = tokio::spawn(carrier.clone().run(stop.clone()));

    tokio::time::sleep(Duration::from_secs(1800)).await;
    let before = identity.reads.load(SeqCst);
    tokio::time::sleep(Duration::from_secs(3600)).await;
    let in_an_hour = identity.reads.load(SeqCst) - before;
    assert!((11..=13).contains(&in_an_hour), "{in_an_hour}");
    assert!(carrier.active().is_some());

    // The vault drops the fleet some time after the pairing is gone.
    carrier.store.management_signals.pairing_changed();
    tokio::time::sleep(Duration::from_secs(20)).await;
    *identity.fleet.lock().unwrap() = None;
    tokio::time::timeout(Duration::from_secs(40), async {
        while carrier.active().is_some() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the change is read soon");
    stop.cancel();
    task.await.unwrap();
}

/// Requests and async tasks read the current fleet, so a store write that a
/// fleet change waits for must not hold them up.
#[tokio::test]
async fn fleet_carrier_reads_the_fleet_while_a_change_waits_for_the_store() {
    let fixture = Fixture::new();
    let carrier = fixture.carrier.clone();
    let (held, holding) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let store = carrier.store.clone();
    let writer = std::thread::spawn(move || {
        store
            .hold_writer_for_test(|| {
                held.send(()).unwrap();
                released.recv().unwrap();
            })
            .unwrap();
    });
    holding.recv().unwrap();
    let changing = carrier.clone();
    let change = tokio::task::spawn_blocking(move || changing.set_fleet(Ok(Some("next".into()))));
    // Read on a thread of its own: a reader that blocks must fail this test,
    // not hang it.
    let waiting = carrier.clone();
    let (read, reading) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // The old fleet ends before the store is touched.
        while waiting.active().is_some() {
            std::thread::yield_now();
        }
        let _ = read.send(());
    });
    let readable = reading.recv_timeout(Duration::from_secs(30));
    let still_writing = !change.is_finished();
    release.send(()).unwrap();
    writer.join().unwrap();
    readable.expect("the current fleet is readable during the write");
    assert!(still_writing);
    assert!(change.await.unwrap());
    assert_eq!(carrier.active().unwrap().id, "next");
}

#[test]
fn fleet_carrier_status_binds_machine_slot_and_guard_and_distinguishes_unverifiable() {
    let fixture = Fixture::new();
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    let (_, _, bytes) = record_vector("revoke_ed25519");
    let mut fields: Value = serde_json::from_slice(&bytes).unwrap();
    fields["computers"] = json!([SELF, OTHER, THIRD]);
    let bytes = serde_jcs::to_vec(&fields).unwrap();
    let lookup = Lookup {
        id: fields["id"].as_str().unwrap().into(),
        digest: fingerprint(&bytes),
    };
    carrier
        .store
        .fleet_queue_revoke(FLEET, &lookup.id, &lookup.digest, ISSUER, &bytes)
        .unwrap();
    let signer = SigningKey::from_bytes(&[33; 32]);
    let mut keys = FleetKeyBook::default();
    keys.computers.insert(
        OTHER.into(),
        BTreeSet::from([signer.verifying_key().to_bytes()]),
    );
    let mut results = Results::default();
    results.fleet = FLEET.into();
    let mut answer = ResultRecord {
        fleet_id: FLEET.into(),
        record_id: lookup.id.clone(),
        record_digest: lookup.digest.clone(),
        machine_id: OTHER.into(),
        guard: ISSUER.into(),
        state: State::Removed,
        reason: None,
        superseded_by: None,
        revision: 1,
        at_ms: 10,
    };
    let entry = |machine, answer: &ResultRecord| BucketEntry {
        key: records::result_key(&lookup.id, machine).unwrap(),
        revision: answer.revision,
        bytes: Some(
            answer
                .sign_with(|input| Ok::<_, std::convert::Infallible>(signer.sign(input).to_bytes()))
                .unwrap(),
        ),
    };
    let guards = fixture.guards.borrow().clone();
    results.observe(&lease, &keys, entry(THIRD, &answer));
    answer.guard = "different-guard".into();
    results.observe(&lease, &keys, entry(OTHER, &answer));
    let row = carrier
        .status_row(&lease, &lookup, &keys, &results, &guards)
        .unwrap();
    assert_eq!(
        row["targets"],
        json!([
            {"machine_id":SELF,"state":"queued"},
            {"machine_id":OTHER,"state":"unconfirmed"},
            {"machine_id":THIRD,"state":"unverifiable","reason":"not_paired"},
        ])
    );
    answer.guard = ISSUER.into();
    answer.revision = 8;
    results.observe(&lease, &keys, entry(OTHER, &answer));
    answer.revision = 7;
    results.observe(&lease, &keys, entry(OTHER, &answer));
    let row = carrier
        .status_row(&lease, &lookup, &keys, &results, &guards)
        .unwrap();
    assert_eq!(
        row["targets"][1],
        json!({"machine_id":OTHER,"state":"removed","result_at_ms":10,"revision":8})
    );
}

fn status_of_remote_without_result(paired: bool, key: Option<[u8; 32]>) -> Value {
    let fixture = Fixture::new();
    let carrier = &fixture.carrier;
    let (_, mut record, _) = record_vector("revoke_ed25519");
    let Record::Revoke(revoke) = &mut record else {
        panic!("expected a revoke vector");
    };
    revoke.computers = records::Computers::Listed(vec![SELF.into(), OTHER.into()]);
    let bytes = record.canonical_bytes().unwrap();
    let lookup = Lookup {
        id: Meta::from_record(&record).unwrap().id.into(),
        digest: fingerprint(&bytes),
    };
    carrier
        .store
        .fleet_queue_revoke(FLEET, &lookup.id, &lookup.digest, ISSUER, &bytes)
        .unwrap();
    let mut keys = FleetKeyBook::default();
    if paired {
        keys.paired_computers.insert(OTHER.into());
    }
    if let Some(key) = key {
        keys.computers.insert(OTHER.into(), BTreeSet::from([key]));
    }
    let row = carrier
        .status_row(
            &carrier.active().unwrap(),
            &lookup,
            &keys,
            &Results::default(),
            &fixture.guards.borrow(),
        )
        .unwrap();
    row["targets"][1].clone()
}

#[test]
fn fleet_carrier_status_without_result_with_known_key_is_unconfirmed() {
    let key = SigningKey::from_bytes(&[33; 32]).verifying_key().to_bytes();
    assert_eq!(
        status_of_remote_without_result(true, Some(key)),
        json!({"machine_id":OTHER,"state":"unconfirmed"})
    );
}

#[test]
fn fleet_carrier_status_without_result_for_keyless_paired_computer_is_key_unknown() {
    assert_eq!(
        status_of_remote_without_result(true, None),
        json!({"machine_id":OTHER,"state":"unverifiable","reason":"key_unknown"})
    );
}

#[test]
fn fleet_carrier_status_without_result_for_unpaired_computer_is_not_paired() {
    assert_eq!(
        status_of_remote_without_result(false, None),
        json!({"machine_id":OTHER,"state":"unverifiable","reason":"not_paired"})
    );
}

#![forbid(unsafe_code)]
//! Deferred-call integration through real daemon connections. The inbox fixture
//! checks callosum's posts; owning-head routing for ended workers belongs to core.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use crate::common::{
    self,
    conformance_peer::{ListeningPeer, ServeAction, WireEvent, WireRecord},
    seed_computer_roster, DaemonRig, ScriptedOriginKeys, TempDir,
};
use fed_core::{
    frame::{EffectRef, FedHeader},
    session::{call_frame_header, HelloParams},
};
use fed_module::store::{DeferredAdmission, DeferredAdmitOutcome, DeferredStatus, FedStore};
use rusqlite::OptionalExtension;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{
    BindDecision, CallError, ConsumerOptions, HandlerOutcome, ModuleHandler, RequestCtx,
    RouteBindRequest, SubcConsumer,
};
use subc_protocol::{
    manifest::{CapabilityDeclarations, ModuleManifest},
    scope::{
        FederatedAttributes, FederatedPeerClass, RemoteClaim, RouteAuthorizeExpected,
        RouteAuthorizeScope, ScopeAttributes, ScopeCarrier, ScopeKind, ScopeRecord,
        ScopeRecordOutcome, ScopeRecordResult, ScopeSelector, SCOPE_FEDERATED_CAPABILITY,
    },
    BindIdentity, Principal, RouteTarget,
};
use tokio::time::Instant;

const WAIT: Duration = Duration::from_secs(30);
const CORE: &str = "prefrontal";
const CALLER: &str = "deferred-caller";
const REMOTE: &str = "deferred-target";

fn origin_profile(keys: &ScriptedOriginKeys, address: &str) -> PathBuf {
    // The carrier-removal scenario must reach away before its 30 s hang guard;
    // production's 90 s reconnect grace intentionally lasts longer than that.
    keys.write_origin_profile(
        address,
        json!({"keepalive_interval_ms":1000,"reconnect_grace_ms":1000}),
    )
}

#[test]
fn deferred_rig_roster_is_computer_before_daemon_start() {
    let rig = TempDir::new("deferred-seeded-roster");
    let peer = fed_core::identity::PublicKey::from_hex(&"ab".repeat(32)).unwrap();
    let path = seed_computer_roster(&rig, peer);
    assert_eq!(
        super::federated_scopes::locate_store(&rig.join("data")),
        Some(path.clone())
    );
    let store = rusqlite::Connection::open(path).unwrap();
    let (trust, class): (String, String) = store
        .query_row(
            "SELECT provenance, device_class FROM roster WHERE peer_pubkey_hex=?1",
            [peer.to_hex()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(trust, "local_verified");
    assert_eq!(class, "computer");
}

#[test]
fn deferred_rig_reconnect_grace_fits_away_guard() {
    let keys = ScriptedOriginKeys::new("deferred-profile");
    let path = origin_profile(&keys, "127.0.0.1:7841");
    let mut config: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    // Serve migrates the legacy pairing flag into the roster before parsing.
    config["peers"][0]
        .as_object_mut()
        .unwrap()
        .remove("verified");
    let profile = fed_core::profile::Profile::parse(
        &config.to_string(),
        fed_core::identity::PublicKey::from_hex(&keys.origin_pub).unwrap(),
    )
    .unwrap();
    let grace = Duration::from_millis(profile.peers[0].reconnect_grace_ms);
    assert!(
        grace < WAIT,
        "reconnect grace {grace:?} outlasts away guard {WAIT:?}"
    );
}

fn reserved(id: &str) -> Principal {
    Principal::Reserved {
        module_id: id.into(),
    }
}

fn fixture_module(launcher: &Path, journal: &Path, id: &str, role: &str) -> Value {
    json!({"program":launcher, "reserved":true, "env":{
        "FED_SCOPE_MODULE_ID":id, "FED_SCOPE_JOURNAL":journal,
        "FED_SCOPE_DEFERRED_ROLE":role,
    }})
}

async fn tool_result(
    consumer: &SubcConsumer,
    module: &str,
    name: &str,
    args: Value,
) -> Result<Value, CallError> {
    let body = tokio::time::timeout(
        WAIT,
        consumer.call(
            RouteTarget::ToolProvider {
                module_id: module.into(),
            },
            BindIdentity::new("deferred-e2e", "deferred-e2e"),
            serde_json::to_vec(&json!({"name":name, "arguments":args})).unwrap(),
            Default::default(),
        ),
    )
    .await
    .expect("local tool call hung")?;
    Ok(serde_json::from_slice(&body).expect("JSON tool response"))
}

async fn control(consumer: &SubcConsumer, owner: &str, args: Value) -> Value {
    tool_result(consumer, owner, "stamp", args)
        .await
        .expect("fixture control call")
}

async fn sync(consumer: &SubcConsumer, owner: &str, generation: u64, records: Vec<ScopeRecord>) {
    let count = records.len();
    let results: Vec<ScopeRecordResult> = serde_json::from_value(
        control(
            consumer,
            owner,
            json!({"action":"sync", "generation":generation, "records":records}),
        )
        .await,
    )
    .unwrap();
    assert_eq!(results.len(), count);
    for result in results {
        assert_ne!(
            result.outcome,
            ScopeRecordOutcome::Refused,
            "scope refused: {result:?}"
        );
    }
}

async fn wait_module(daemon: &DaemonRig, module: &str, declares: Option<bool>) {
    let mut stream = common::connect_consumer(&daemon.connection_file).await;
    let deadline = Instant::now() + WAIT;
    let mut corr = 100;
    loop {
        let entries = common::catalog_modules(&mut stream, corr, WAIT).await;
        if entries.iter().any(|entry| {
            entry["module_id"] == module
                && declares.is_none_or(|wanted| {
                    entry["capabilities"]["provides"]
                        .as_array()
                        .is_some_and(|caps| {
                            caps.iter().any(|cap| cap == SCOPE_FEDERATED_CAPABILITY)
                        })
                        == wanted
                })
        }) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "module never became ready: {module}: {entries:?}"
        );
        corr += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn stored_deferred_target_ready(store: &rusqlite::Connection, peer: &str) -> bool {
    let catalog: Option<Vec<u8>> = store
        .query_row(
            "SELECT catalog FROM peer_catalogs WHERE peer_pubkey_hex=?1",
            [peer],
            |row| row.get(0),
        )
        .optional()
        .expect("read stored peer catalog");
    let Some(catalog) = catalog else {
        return false;
    };
    let catalog: Value = serde_json::from_slice(&catalog).expect("stored catalog JSON");
    catalog["modules"].as_array().is_some_and(|modules| {
        modules.iter().any(|module| {
            module["module_id"] == REMOTE
                && module["tools"].as_array().is_some_and(|tools| {
                    tools
                        .iter()
                        .any(|tool| tool["name"] == "write" && tool["deferrable"] == true)
                })
        })
    })
}

async fn wait_deferred_catalog(rig: &Rig) {
    let store = store_connection(rig);
    let deadline = Instant::now() + WAIT;
    let mut poll = tokio::time::interval(Duration::from_millis(20));
    loop {
        poll.tick().await;
        if stored_deferred_target_ready(&store, &rig.keys.peer_pub) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "deferred target not stored for peer {}: {}.write",
            rig.keys.peer_pub,
            REMOTE
        );
    }
}

#[test]
fn deferred_rig_catalog_readiness_requires_stored_peer_and_operation() {
    let store = rusqlite::Connection::open_in_memory().unwrap();
    store
        .execute_batch(
            "CREATE TABLE peer_catalogs (peer_pubkey_hex TEXT PRIMARY KEY, catalog BLOB NOT NULL)",
        )
        .unwrap();
    let publish = |peer: &str, module: Value| {
        let body = serde_json::to_vec(&json!({"modules":[module]})).unwrap();
        store
            .execute(
                "INSERT OR REPLACE INTO peer_catalogs (peer_pubkey_hex, catalog) VALUES (?1, ?2)",
                rusqlite::params![peer, body],
            )
            .unwrap();
    };
    let mut target = ListeningPeer::catalog_entry(REMOTE, true, false);
    target["tools"][0]["deferrable"] = json!(true);
    // The catalog may not have been persisted when module registration becomes
    // visible. The reconnect scenarios need the durable copy before going away.
    assert!(!stored_deferred_target_ready(&store, "peer"));
    publish("other-peer", target.clone());
    assert!(!stored_deferred_target_ready(&store, "peer"));
    let mut wrong_module = target.clone();
    wrong_module["module_id"] = json!("other-module");
    publish("peer", wrong_module);
    assert!(!stored_deferred_target_ready(&store, "peer"));
    let mut wrong_operation = target.clone();
    wrong_operation["tools"][0]["name"] = json!("other-operation");
    publish("peer", wrong_operation);
    assert!(!stored_deferred_target_ready(&store, "peer"));
    publish("peer", ListeningPeer::catalog_entry(REMOTE, true, false));
    assert!(!stored_deferred_target_ready(&store, "peer"));
    publish("peer", target);
    assert!(stored_deferred_target_ready(&store, "peer"));
}

fn selector(owner: &str, record: &ScopeRecord) -> ScopeSelector {
    ScopeSelector::new(reserved(owner), &record.scope_ref, Some(record.scope_epoch))
}

fn source(reference: &str, kind: ScopeKind, target: &str) -> ScopeRecord {
    let mut record = ScopeRecord::new(reference, 7, kind).with_attributes(
        ScopeAttributes::new()
            .with_agent_id(Some("sage".into()))
            .with_delegates(true),
    );
    record.carriers.push(
        ScopeCarrier::new(reserved(CALLER))
            .with_targets(Some(vec!["callosum".into(), target.into()])),
    );
    record
}

struct Rig {
    daemon: DaemonRig,
    store: FedStore,
    peer: ListeningPeer,
    consumer: Arc<SubcConsumer>,
    target: String,
    journal: TempDir,
    keys: ScriptedOriginKeys,
}

fn hello_session(log: &[WireRecord], after: u64) -> Option<u64> {
    log.iter()
        .find(|row| row.session_id > after && matches!(row.event, WireEvent::Hello))
        .map(|row| row.session_id)
}

fn calls(log: &[WireRecord]) -> Vec<(u64, EffectRef, Value)> {
    log.iter()
        .filter_map(|row| match &row.event {
            WireEvent::Received(frame) => match &frame.header {
                FedHeader::Call {
                    effect,
                    module,
                    deferred,
                    on_behalf_of,
                    ..
                } if module == REMOTE => {
                    assert_eq!(deferred, &Some(json!(true)));
                    assert!(on_behalf_of.is_some(), "deferred call lost its claim");
                    Some((
                        row.session_id,
                        effect.clone(),
                        serde_json::from_slice(&frame.body).unwrap(),
                    ))
                }
                _ => None,
            },
            _ => None,
        })
        .collect()
}

impl Rig {
    async fn start() -> Self {
        let keys = ScriptedOriginKeys::new("deferred-e2e-keys");
        let journal = TempDir::new("deferred-e2e-inbox");
        let peer = ListeningPeer::bind(
            &keys.peer_key,
            &keys.origin_pub,
            HelloParams {
                max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
                max_body_bytes: 2 * 1024 * 1024,
                max_in_flight: 64,
                keepalive_interval_ms: 1000,
                incarnation: uuid::Uuid::new_v4().to_string(),
                ledger_epoch: uuid::Uuid::new_v4().to_string(),
                device_name: "scripted".into(),
                features: ["mgmt-v1", "effects-v1", "on-behalf-v1", "deferred-v1"]
                    .map(str::to_string)
                    .to_vec(),
                connection_attempt_id: None,
            },
        )
        .await;
        let mut entry = ListeningPeer::catalog_entry(REMOTE, true, false);
        entry["tools"][0]["deferrable"] = json!(true);
        peer.catalog_on_hello(json!({"modules":[entry]}));
        let profile = origin_profile(&keys, &peer.address().to_string());
        let launcher = super::federated_scopes::fixture();
        let mut config = common::callosum_daemon_config(&profile);
        config["scope_authority_owners"] = json!([CORE]);
        config["modules"][CORE] = fixture_module(&launcher, &journal, CORE, "inbox");
        config["modules"][CALLER] = fixture_module(&launcher, &journal, CALLER, "caller");
        // Class is pairing authority, so seed it before the first dial rather
        // than changing it while the initial catalog is being accepted.
        let root = common::unique_temp_dir("deferred-e2e");
        let key = fed_core::identity::PublicKey::from_hex(&keys.peer_pub).unwrap();
        let store_path = seed_computer_roster(&root, key);
        let daemon = common::start_daemon_in(&common::ckdev_subc(), root, None, config, WAIT).await;
        let reference = super::federated_scopes::scope_ref_for(key, &store_path);
        let (observer, observer_task) =
            super::federated_scopes::observer_at(&daemon.connection_file).await;
        super::federated_scopes::wait_scope(&observer, &reference, |scope| {
            scope.attributes.federated.as_ref().unwrap().peer_class == FederatedPeerClass::Computer
        })
        .await;
        observer_task.abort();
        peer.wait_for("deferred peer hello", |log| hello_session(log, 0).is_some())
            .await;
        let target = format!("fed:{}:{REMOTE}", keys.peer_fp);
        let rig = Self {
            store: FedStore::open(&cortexkit_store::StorageDescriptor {
                module_id: "callosum".into(),
                storage_namespace: "default".into(),
                isolation: cortexkit_store::Isolation::Module,
                backend: cortexkit_store::StorageBackend::Sqlite {
                    path: store_path.to_string_lossy().into_owned(),
                },
            })
            .unwrap(),
            consumer: Arc::new(
                SubcConsumer::connect(&daemon.connection_file, ConsumerOptions::default())
                    .await
                    .unwrap(),
            ),
            daemon,
            peer,
            target,
            journal,
            keys,
        };
        wait_module(&rig.daemon, &rig.target, None).await;
        // Re-export registration can precede persistence of the away catalog.
        wait_deferred_catalog(&rig).await;
        wait_module(&rig.daemon, CORE, None).await;
        wait_module(&rig.daemon, CALLER, None).await;
        rig.peer.only_open_session();
        rig
    }

    // Seed the same durable queue the daemon uses. Reconnecting the peer wakes
    // activation, which still has to authorize the stored source over subc.
    fn seed(&self, record: &ScopeRecord, kind: ScopeKind, claim: RemoteClaim) -> (String, String) {
        let client_request_id = client_id();
        let request_id = uuid::Uuid::new_v4().to_string();
        let peer = fed_core::identity::PublicKey::from_hex(&self.keys.peer_pub).unwrap();
        let pairing_id = format!(
            "{}:{}",
            self.store.incarnation(),
            self.store.roster_ceremony_counter(peer).unwrap().unwrap(),
        );
        let admission = DeferredAdmission {
            request_id: request_id.clone(),
            client_request_id,
            namespace: "deferred-e2e".into(),
            admission_context: json!({
                "principal":reserved(CALLER),
                "scope":RouteAuthorizeScope::new(reserved(CORE), &record.scope_ref, record.scope_epoch),
                "expected":RouteAuthorizeExpected::new(kind, &record.attributes),
                "claim":claim,
                "target":self.target,
            }),
            target_fingerprint: self.keys.peer_fp.clone(),
            machine_name: "scripted".into(),
            pairing_id,
            surface: "tool".into(),
            module: REMOTE.into(),
            name: "write".into(),
            mutating: true,
            request_body: br#"{"name":"write","arguments":{"message":"once"}}"#.to_vec(),
            deadline_ms: (client_request_id.as_u128() >> 80) as u64 + 3_600_000,
            digest: [1; 32],
        };
        assert!(matches!(
            self.store.deferred_admit(&admission).unwrap(),
            DeferredAdmitOutcome::Admitted(ref receipt) if receipt.state == "queued"
        ));
        (request_id, client_request_id.to_string())
    }

    fn disconnect(&self) -> (Arc<tokio::sync::Semaphore>, u64) {
        let reconnect = self.peer.hold_successor_hello();
        let previous = self.peer.only_open_session();
        self.peer.drop_stream(previous);
        (reconnect, previous)
    }

    async fn wait_away(&self) {
        let deadline = Instant::now() + WAIT;
        loop {
            let away: bool = store_connection(self)
                .query_row(
                    "SELECT away_since_ms IS NOT NULL FROM peer_catalogs WHERE peer_pubkey_hex=?1",
                    [&self.keys.peer_pub],
                    |row| row.get(0),
                )
                .unwrap();
            if away {
                return;
            }
            assert!(Instant::now() < deadline, "peer did not become away");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn status(&self, request: &str) -> DeferredStatus {
        self.store.deferred_status(request, None).unwrap().unwrap()
    }

    async fn terminal(&self, request: &str, state: &str) -> DeferredStatus {
        let deadline = Instant::now() + WAIT;
        loop {
            let status = self.status(request);
            if status.state == state {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "request never reached {state}: {status:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

fn client_id() -> uuid::Uuid {
    let mut bytes = *uuid::Uuid::new_v4().as_bytes();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    bytes[..6].copy_from_slice(&now.to_be_bytes()[2..]);
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    uuid::Uuid::from_bytes(bytes)
}

struct BindProbe(Arc<std::sync::atomic::AtomicUsize>);
#[async_trait::async_trait]
impl ModuleHandler for BindProbe {
    async fn on_bind(&self, req: &RouteBindRequest) -> BindDecision {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        assert!(req.scope.as_ref().unwrap().attributes.federated.is_some());
        BindDecision::accept()
    }
    async fn handle(&self, _: RequestCtx, _: Vec<u8>) -> HandlerOutcome {
        HandlerOutcome::Response(b"{}".to_vec())
    }
}

fn provider_manifest(declares: bool) -> ModuleManifest {
    use subc_protocol::manifest::{Concurrency, ExecutionMode, ProviderRole, Tool};
    ModuleManifest::builder("deferred-stamp-provider", "1.0.0")
        .protocol_ver(subc_protocol::PROTOCOL_VERSION)
        .capabilities(Some(CapabilityDeclarations {
            provides: if declares {
                vec![SCOPE_FEDERATED_CAPABILITY.into()]
            } else {
                vec![]
            },
            requires: vec![],
            must_never_reach: vec![],
        }))
        .provides(vec![ProviderRole::ToolProvider {
            tools: vec![Tool {
                name: "stamp".into(),
                description: None,
                execution_mode: ExecutionMode::Pure,
                schema: json!({"type":"object"}),
            }],
            identity_scope: vec![],
            concurrency: Concurrency::ModuleManaged,
            emits_push: false,
            sub_supervises: false,
        }])
        .build()
}

#[tokio::test]
#[ignore = "builds a real daemon and binds loopback ports"]
async fn deferred_e2e_stamp_required() {
    const OWNER: &str = "scope-owner-fixture";
    const PROVIDER: &str = "deferred-stamp-provider";
    let journal = TempDir::new("deferred-stamp-owner");
    let launcher = super::federated_scopes::fixture();
    let daemon = common::start_daemon(
        &common::ckdev_subc(),
        "deferred-stamp",
        json!({
            "version":1, "federated_scope_owner":OWNER, "scope_authority_owners":[OWNER],
            "modules":{OWNER:fixture_module(&launcher, &journal, OWNER, "inbox")},
        }),
        WAIT,
    )
    .await;
    wait_module(&daemon, OWNER, None).await;
    let consumer = SubcConsumer::connect(&daemon.connection_file, ConsumerOptions::default())
        .await
        .unwrap();
    let binds = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (handle, serve) = subc_client_rs::serve_with_handle(
        &daemon.connection_file,
        provider_manifest(true),
        BindProbe(binds.clone()),
    )
    .await
    .unwrap();
    let task = tokio::spawn(serve);
    wait_module(&daemon, PROVIDER, Some(true)).await;
    let mut attributes = FederatedAttributes::new(
        FederatedPeerClass::Computer,
        "ab".repeat(16),
        "test-pairing".into(),
        "Test computer".into(),
    );
    attributes.stamp_required = true;
    let record = ScopeRecord::new("deferred-bind", 1, ScopeKind::Federated)
        .with_attributes(ScopeAttributes::new().with_federated(Some(attributes)));
    sync(&consumer, OWNER, 1, vec![record.clone()]).await;
    let args = json!({"action":"bind", "module":PROVIDER, "scope":selector(OWNER, &record)});
    assert_eq!(
        control(&consumer, OWNER, args.clone()).await,
        json!({"opened":true})
    );
    assert_eq!(binds.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Preserve the owner's scope record while replacing only the provider's
    // capability declaration. A fresh bind must not silently lose its stamp.
    drop(handle);
    task.abort();
    let _ = task.await;
    let mut stream = common::connect_consumer(&daemon.connection_file).await;
    let deadline = Instant::now() + WAIT;
    let mut corr = 1000;
    loop {
        let catalog = common::catalog_modules(&mut stream, corr, WAIT).await;
        if !catalog.iter().any(|entry| entry["module_id"] == PROVIDER) {
            break;
        }
        assert!(Instant::now() < deadline, "old provider did not unregister");
        corr += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let legacy_binds = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (_legacy, serve) = subc_client_rs::serve_with_handle(
        &daemon.connection_file,
        provider_manifest(false),
        BindProbe(legacy_binds.clone()),
    )
    .await
    .unwrap();
    let legacy_task = tokio::spawn(serve);
    wait_module(&daemon, PROVIDER, Some(false)).await;
    assert_eq!(
        control(&consumer, OWNER, args).await,
        json!({"opened":false, "code":"federated_stamp_required"})
    );
    assert_eq!(
        legacy_binds.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the daemon must refuse before presenting an unstamped bind to the provider"
    );
    legacy_task.abort();
}

#[tokio::test]
#[ignore = "builds a real daemon and binds loopback ports"]
async fn deferred_e2e_carrier_removed() {
    let rig = Rig::start().await;
    let record = source("carrier-source", ScopeKind::Head, &rig.target);
    sync(&rig.consumer, CORE, 1, vec![record.clone()]).await;
    let (reconnect, previous) = rig.disconnect();
    rig.wait_away().await;
    let (request, _) = rig.seed(&record, ScopeKind::Head, RemoteClaim::agent("sage"));
    assert_eq!(rig.status(&request).state, "queued");
    let mut revoked = record;
    revoked.carriers.clear();
    sync(&rig.consumer, CORE, 2, vec![revoked]).await;
    reconnect.add_permits(1);
    // Multiple pending hellos can finish before duplicate arbitration closes
    // the losers. The first hello need not belong to the surviving session.
    let deadline = Instant::now() + WAIT;
    let reconnected = loop {
        let sessions = rig.peer.open_session_ids();
        if let [session] = sessions.as_slice() {
            if *session > previous {
                break *session;
            }
        }
        assert!(
            Instant::now() < deadline,
            "peer did not converge to one reconnect: {sessions:?}; log: {:?}",
            rig.peer.log()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(rig.peer.only_open_session(), reconnected);
    let status = rig.terminal(&request, "source_gone").await;
    // The state and code explain why it ended; the kind says no attempt ran.
    assert_eq!(status.outcome_kind.as_deref(), Some("never_ran"));
    assert_eq!(status.outcome_code.as_deref(), Some("source_gone"));
    assert!(
        calls(&rig.peer.log()).is_empty(),
        "revoked source reached the peer"
    );
    let store = store_connection(&rig);
    let attempts: i64 = store
        .query_row(
            "SELECT count(*) FROM send_log WHERE deferred_request_id=?1",
            [&request],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(attempts, 0, "revoked source allocated an attempt");
    if std::env::var_os("CALLOSUM_DEFERRED_LOG_TAIL_ON_SUCCESS").is_some() {
        println!(
            "==== deferred carrier-removal success: callosum log tail ====\n{}",
            common::rig_report::callosum_log_tail(&rig.daemon.rig)
        );
    }
}

fn store_connection(rig: &Rig) -> rusqlite::Connection {
    let path = super::federated_scopes::locate_store(&rig.daemon.rig.join("data")).unwrap();
    rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
}

fn posts(rig: &Rig) -> Vec<Value> {
    match std::fs::read_to_string(rig.journal.join("inbox-posts.jsonl")) {
        Ok(text) => text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => vec![],
        Err(error) => panic!("cannot read inbox journal: {error}"),
    }
}

async fn delivery_drained(rig: &Rig, request: &str) {
    let deadline = Instant::now() + WAIT;
    loop {
        let store = store_connection(rig);
        let (pending, entries): (i64, i64) = store.query_row(
            "SELECT outbox_pending, (SELECT count(*) FROM deferred_outbox WHERE request_id=?1) FROM deferred_calls WHERE request_id=?1",
            [request], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
        if (pending, entries) == (0, 0) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "delivery did not drain for {request}: {pending}/{entries}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wire_call(rig: &Rig, count: usize) -> (u64, EffectRef) {
    let log = rig
        .peer
        .wait_for("deferred call on wire", |log| calls(log).len() >= count)
        .await;
    let (session, effect, body) = calls(&log).into_iter().nth(count - 1).unwrap();
    assert_eq!(
        body,
        json!({"name":"write", "arguments":{"message":"once"}})
    );
    (session, effect)
}

fn finish(rig: &Rig, session: u64, effect: &EffectRef) -> Value {
    let result = json!({"answer":"finished once"});
    rig.peer.send(
        session,
        call_frame_header(
            &effect.incarnation,
            effect.seq,
            "response",
            false,
            true,
            false,
        ),
        serde_json::to_vec(&result).unwrap(),
    );
    result
}

fn assert_post(
    rig: &Rig,
    post: &Value,
    record: &ScopeRecord,
    request: &str,
    client: &str,
    status: &DeferredStatus,
    result: &Value,
) {
    assert_eq!(post["method"], "inbox.post");
    assert_eq!(
        post["params"]["scope"],
        json!({"scope_ref":record.scope_ref, "epoch":7})
    );
    let notice = &post["params"]["notice"];
    assert_eq!(notice["idempotency_key"], request);
    assert_eq!(notice["attention"], "ride");
    assert!(notice.get("replace_key").is_none());
    // Core's notice content is a closed `{"text"}` object, so the call rides
    // in the text as compact JSON after the summary line.
    let (summary, call) = notice["content"]["text"]
        .as_str()
        .unwrap()
        .rsplit_once('\n')
        .unwrap();
    assert!(summary.contains("finished with recorded"));
    assert_eq!(
        notice["content"].as_object().unwrap().len(),
        1,
        "text is the only content member"
    );
    assert_eq!(
        serde_json::from_str::<Value>(call).unwrap(),
        json!({
            "request_id":request, "client_request_id":client,
            "machine_fingerprint":rig.keys.peer_fp, "machine_name":"scripted",
            "module":REMOTE, "name":"write", "outcome_kind":"recorded",
            "outcome_code":status.outcome_code, "result":result,
        })
    );
    assert!(serde_json::to_vec(notice).unwrap().len() <= 16_384);
}

#[tokio::test]
#[ignore = "needs core's ended-worker delivery"]
async fn deferred_e2e_delivery_ended_worker_posts_to_recorded_scope() {
    let rig = Rig::start().await;
    let head = source("owning-head", ScopeKind::Head, &rig.target);
    let mut worker = source("finished-worker", ScopeKind::Worker, &rig.target);
    worker.attributes = ScopeAttributes::new();
    worker.attributes.on_behalf_of_agent = Some("sage".into());
    worker.parent = Some(subc_protocol::scope::ScopeParent::new(
        reserved(CORE),
        &head.scope_ref,
        head.scope_epoch,
    ));
    sync(&rig.consumer, CORE, 1, vec![head.clone(), worker.clone()]).await;
    let (reconnect, _) = rig.disconnect();
    rig.wait_away().await;
    rig.peer.script_call(ServeAction::Silence);
    let worker_digest = hex::encode(Sha256::digest(format!("{CORE}\0{}", worker.scope_ref)));
    let (request, client) = rig.seed(
        &worker,
        ScopeKind::Worker,
        RemoteClaim::worker(CORE, worker_digest, Some("sage".into())),
    );
    reconnect.add_permits(1);
    let (session, effect) = wire_call(&rig, 1).await;

    // End the source only after dispatch. The in-flight attempt may have run,
    // and its result must still be posted to the original worker scope/epoch.
    sync(&rig.consumer, CORE, 2, vec![head]).await;
    let result = finish(&rig, session, &effect);
    let status = rig.terminal(&request, "settled").await;
    assert_result(&status, &result);
    delivery_drained(&rig, &request).await;
    let delivered = posts(&rig);
    assert_eq!(
        delivered.len(),
        1,
        "one terminal request must yield exactly one accepted post"
    );
    assert_post(
        &rig,
        &delivered[0],
        &worker,
        &request,
        &client,
        &status,
        &result,
    );
    assert_eq!(calls(&rig.peer.log()).len(), 1);
}

#[tokio::test]
#[ignore = "needs core's ended-worker delivery"]
async fn deferred_e2e_delivery_scope_ended_keeps_result_readable() {
    let rig = Rig::start().await;
    let head = source("ended-reply", ScopeKind::Head, &rig.target);
    sync(&rig.consumer, CORE, 1, vec![head.clone()]).await;
    let (reconnect, _) = rig.disconnect();
    rig.wait_away().await;
    std::fs::write(rig.journal.join("scope-ended"), b"scope_ended").unwrap();
    rig.peer.script_call(ServeAction::Silence);
    let (request, client) = rig.seed(&head, ScopeKind::Head, RemoteClaim::agent("sage"));
    reconnect.add_permits(1);
    let (session, effect) = wire_call(&rig, 1).await;
    let result = finish(&rig, session, &effect);
    let status = rig.terminal(&request, "settled").await;
    assert_result(&status, &result);
    delivery_drained(&rig, &request).await;
    let delivered = posts(&rig);
    assert_eq!(
        delivered.len(),
        1,
        "scope_ended must retire the outbox without retries"
    );
    assert_post(
        &rig,
        &delivered[0],
        &head,
        &request,
        &client,
        &status,
        &result,
    );
    let after_drop = rig.status(&request);
    assert_eq!(after_drop.state, status.state);
    assert_eq!(after_drop.outcome_kind, status.outcome_kind);
    assert_eq!(after_drop.outcome_code, status.outcome_code);
    assert_result(&after_drop, &result);
}

#[tokio::test]
#[ignore = "needs core's ended-worker delivery"]
async fn deferred_e2e_delivery_flow_keeps_result_without_posting() {
    let rig = Rig::start().await;
    let mut flow = source("flow-source", ScopeKind::Head, &rig.target);
    flow.attributes.flow_id = Some("flow".into());
    flow.attributes.flow_version = Some(1);
    flow.attributes.flow_install_id = Some(uuid::Uuid::new_v4().to_string());
    flow.attributes.flow_code_hash = Some("ab".repeat(32));
    sync(&rig.consumer, CORE, 1, vec![flow.clone()]).await;
    let (reconnect, _) = rig.disconnect();
    rig.wait_away().await;
    rig.peer.script_call(ServeAction::Silence);
    let claim = RemoteClaim::flow(
        "flow",
        1,
        flow.attributes.flow_install_id.as_deref().unwrap(),
        flow.attributes.flow_code_hash.as_deref().unwrap(),
    )
    .with_flow_agent("sage");
    let (request, _) = rig.seed(&flow, ScopeKind::Head, claim);
    reconnect.add_permits(1);
    let (session, effect) = wire_call(&rig, 1).await;
    let result = finish(&rig, session, &effect);
    let status = rig.terminal(&request, "settled").await;
    assert_result(&status, &result);
    delivery_drained(&rig, &request).await;
    assert!(posts(&rig).is_empty(), "flow sources must never be posted");
    assert_eq!(calls(&rig.peer.log()).len(), 1);
}

fn assert_result(status: &DeferredStatus, result: &Value) {
    assert!(!status.result_binary);
    let stored: Value = serde_json::from_slice(status.result_body.as_deref().unwrap()).unwrap();
    assert_eq!(&stored, result);
}

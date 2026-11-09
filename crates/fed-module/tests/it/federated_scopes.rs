//! Real-daemon coverage for roster base scopes and Cingulate-only onward routes.
#![cfg(unix)]

use crate::common::{
    self,
    conformance_peer::{ConformancePeer, ReadOutcome},
    serving_peer::{self, ServingPeerRig},
};
use fed_core::{
    frame::{CallFrameKind, FedHeader},
    identity::DeviceKeypair,
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Mutex,
    time::Duration,
};
use subc_client_rs::{
    BindDecision, ConsumerOptions, HandlerOutcome, ModuleHandler, RequestCtx, RouteBindRequest,
    RouteHandle, SubcConsumer,
};
use subc_protocol::{
    manifest::{
        CapabilityDeclarations, Concurrency, ExecutionMode, ModuleManifest, ProviderRole, Tool,
    },
    scope::{ScopeSelector, ScopeStamp, ScopeStatus, SCOPE_FEDERATED_CAPABILITY},
    BindIdentity, Principal, RouteTarget,
};

const WAIT: Duration = Duration::from_secs(30);

struct Probe {
    binds: Mutex<HashMap<RouteHandle, RouteBindRequest>>,
    consumer: SubcConsumer,
    journal: PathBuf,
}

#[async_trait::async_trait]
impl ModuleHandler for Probe {
    async fn on_bind(&self, req: &RouteBindRequest) -> BindDecision {
        self.binds.lock().unwrap().insert(req.handle, req.clone());
        BindDecision::accept()
    }

    async fn handle(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
        let bind = self.binds.lock().unwrap()[&ctx.route_handle()].clone();
        let request: Value = serde_json::from_slice(&body).unwrap();
        if request["arguments"]["hold"] == true {
            std::fs::write(self.journal.join("entered"), b"entered").unwrap();
            let deadline = tokio::time::Instant::now() + WAIT;
            while !self.journal.join("release").exists() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "held mutation was not released"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        let mut observed =
            json!({"identity": bind.identity, "principal": bind.principal, "scope": bind.scope});
        if let Some(module) = request["arguments"]["onward"].as_str() {
            let selector: ScopeSelector =
                serde_json::from_value(request["arguments"]["selector"].clone()).unwrap();
            let onward = self
                .consumer
                .open_route_scoped(
                    RouteTarget::ToolProvider {
                        module_id: module.into(),
                    },
                    BindIdentity::new("scope-probe-onward", "scope-probe-onward"),
                    selector,
                    Default::default(),
                )
                .await;
            observed["onward"] = match onward {
                Ok(handle) => {
                    self.consumer
                        .close_handle(&handle, Default::default())
                        .await
                        .unwrap();
                    json!({"opened": true})
                }
                Err(error) => {
                    json!({"opened": false, "error": error.route_open_refusal().map(|body| body.code.clone())})
                }
            };
        }
        HandlerOutcome::Response(serde_json::to_vec(&observed).unwrap())
    }
}

fn manifest(id: &str, declares: bool) -> ModuleManifest {
    ModuleManifest::builder(id, "1.0.0")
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
            tools: vec![
                Tool {
                    name: "stamp".into(),
                    description: None,
                    execution_mode: ExecutionMode::Pure,
                    schema: json!({"type":"object"}),
                },
                Tool {
                    name: "mutate".into(),
                    description: None,
                    execution_mode: ExecutionMode::Mutating,
                    schema: json!({"type":"object"}),
                },
            ],
            identity_scope: vec![],
            concurrency: Concurrency::ModuleManaged,
            emits_push: false,
            sub_supervises: false,
        }])
        .build()
}

/// The daemon starts this same test binary as a supervised fixture, so its
/// provider proves the launch nonce rather than impersonating a reserved id.
#[tokio::test]
async fn supervised_provider() {
    let Ok(connection) = std::env::var("FED_SCOPE_CONNECTION") else {
        return;
    };
    let _ = subc_client_rs::launch_nonce();
    let id = std::env::var("SUBC_MODULE_ID").unwrap();
    let consumer = SubcConsumer::connect(Path::new(&connection), ConsumerOptions::default())
        .await
        .unwrap();
    let (_, serve) = subc_client_rs::serve_with_handle(
        Path::new(&connection),
        manifest(&id, id != "legacy-probe"),
        Probe {
            binds: Mutex::default(),
            consumer,
            journal: std::env::var_os("FED_SCOPE_JOURNAL").unwrap().into(),
        },
    )
    .await
    .unwrap();
    serve.await.unwrap();
}

fn shell_quote(value: &Path) -> String {
    format!("'{}'", value.to_str().unwrap().replace('\'', "'\\''"))
}

async fn rig() -> (ServingPeerRig, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let journal = common::unique_temp_dir("federated-scope-probe");
    std::fs::create_dir_all(&journal).unwrap();
    let launcher = journal.join("provider.sh");
    std::fs::write(&launcher, format!("#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do\n  case \"$1\" in\n    --subc) export FED_SCOPE_CONNECTION=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nexec {} --exact federated_scopes::supervised_provider --nocapture\n", shell_quote(&std::env::current_exe().unwrap()))).unwrap();
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut modules = json!({});
    for id in [
        "scope-probe",
        "legacy-probe",
        "cingulate",
        "forbidden-probe",
    ] {
        modules[id] =
            json!({"program": launcher, "reserved": true, "env": {"FED_SCOPE_JOURNAL": journal}});
    }
    let rig = serving_peer::start_serving_peer_rig_with_modules(
        vec![
            json!({"module":"scope-probe", "tool":"stamp"}),
            json!({"module":"scope-probe", "tool":"mutate"}),
            json!({"module":"legacy-probe", "tool":"stamp"}),
        ],
        modules,
        WAIT,
        WAIT,
    )
    .await;
    (rig, journal)
}

fn locate_store(root: &Path) -> Option<PathBuf> {
    if root.is_dir() {
        return std::fs::read_dir(root)
            .ok()?
            .flatten()
            .find_map(|entry| locate_store(&entry.path()));
    }
    let conn =
        rusqlite::Connection::open_with_flags(root, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .ok()?;
    conn.query_row("SELECT COUNT(*) FROM roster", [], |row| {
        row.get::<_, i64>(0)
    })
    .ok()
    .map(|_| root.to_path_buf())
}

fn scope_ref(rig: &ServingPeerRig, store: &Path) -> String {
    let conn = rusqlite::Connection::open(store).unwrap();
    let incarnation: String = conn
        .query_row(
            "SELECT incarnation FROM fed_identity WHERE id=0",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let key = DeviceKeypair::load(&rig.peer_key).unwrap().public();
    let counter: i64 = conn
        .query_row(
            "SELECT ceremony_counter FROM roster WHERE peer_pubkey_hex=?1",
            [key.to_hex()],
            |row| row.get(0),
        )
        .unwrap();
    format!("fed-base:{}:{incarnation}:{counter}", key.fingerprint())
}

struct Observer;
#[async_trait::async_trait]
impl ModuleHandler for Observer {
    async fn handle(&self, _: RequestCtx, _: Vec<u8>) -> HandlerOutcome {
        HandlerOutcome::Response(vec![])
    }
}

async fn observer(
    rig: &ServingPeerRig,
) -> (
    subc_client_rs::ModuleHandle,
    tokio::task::JoinHandle<Result<(), subc_client_rs::SubcModuleError>>,
) {
    let (handle, serve) = subc_client_rs::serve_with_handle(
        &rig.daemon.as_ref().unwrap().connection_file,
        manifest("scope-observer", true),
        Observer,
    )
    .await
    .unwrap();
    (handle, tokio::spawn(serve))
}

async fn wait_scope(
    handle: &subc_client_rs::ModuleHandle,
    reference: &str,
    predicate: impl Fn(&ScopeStamp) -> bool,
) -> ScopeStamp {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let reply = handle
            .scope_describe(
                Principal::Reserved {
                    module_id: "callosum".into(),
                },
                reference.into(),
            )
            .await
            .unwrap();
        if let Some(scope) = reply.scope.as_ref().filter(|scope| predicate(scope)) {
            return scope.clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "scope never reached expected state: {reply:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn dial(rig: &ServingPeerRig) -> ConformancePeer {
    let mut params = common::conformance::serving::hello_params(
        &uuid::Uuid::new_v4().to_string(),
        &["effects-v1"],
        "scope-test",
    );
    params.device_name = "Untrusted hello name".into();
    let mut peer = common::conformance::serving::dial(rig, params).await;
    peer.hello().await;
    peer.keepalives_during_hold(true);
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let (_, snapshot) = common::conformance::serving::next_snapshot(&mut peer).await;
        if snapshot.to_string().contains("\"scope-probe\"") {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "provider absent from callosum catalog"
        );
    }
    peer
}

async fn response(peer: &mut ConformancePeer, seq: u64) -> Value {
    loop {
        match peer.read(WAIT).await {
            ReadOutcome::Frame(frame) => {
                if let FedHeader::CallFrame { effect, kind, .. } = &frame.header {
                    if effect.seq == seq {
                        assert_eq!(
                            *kind,
                            CallFrameKind::Response,
                            "forwarding failed: {}",
                            String::from_utf8_lossy(&frame.body)
                        );
                        return serde_json::from_slice(&frame.body).unwrap();
                    }
                }
            }
            other => panic!("expected provider response: {other:?}"),
        }
    }
}

fn change_roster(store: &Path, rig: &ServingPeerRig, sql: &str) {
    let key = DeviceKeypair::load(&rig.peer_key).unwrap().public();
    let conn = rusqlite::Connection::open(store).unwrap();
    assert_eq!(conn.execute(sql, [key.to_hex()]).unwrap(), 1);
}

#[tokio::test]
#[ignore = "builds real daemon and binds loopback listener"]
async fn base_scope_sync_class_verification_rename_and_unpair() {
    let (rig, journal) = rig().await;
    let store = locate_store(&rig.daemon.as_ref().unwrap().rig.join("data")).unwrap();
    let reference = scope_ref(&rig, &store);
    let (handle, observer) = observer(&rig).await;
    let initial = wait_scope(&handle, &reference, |_| true).await;
    let key = DeviceKeypair::load(&rig.peer_key).unwrap().public();
    assert_eq!(
        initial.owner,
        Principal::Reserved {
            module_id: "callosum".into()
        }
    );
    assert!(!initial.owner_authorized);
    let facts = initial.attributes.federated.as_ref().unwrap();
    assert_eq!(facts.peer_fingerprint, key.fingerprint());
    assert_eq!(facts.peer_name, "scripted-peer");
    assert_eq!(
        reference,
        format!("fed-base:{}:{}", key.fingerprint(), facts.pairing_id)
    );
    assert!(facts.remote_claim.is_none());

    change_roster(&store, &rig, "UPDATE roster SET device_class='phone', roster_version=roster_version+1 WHERE peer_pubkey_hex=?1");
    let phone = wait_scope(&handle, &reference, |scope| {
        scope.scope_epoch > initial.scope_epoch
    })
    .await;
    assert_eq!(
        phone.attributes.federated.as_ref().unwrap().peer_class,
        subc_protocol::scope::FederatedPeerClass::Phone
    );
    change_roster(&store, &rig, "UPDATE roster SET provenance='local_pending', roster_version=roster_version+1 WHERE peer_pubkey_hex=?1");
    let lost = wait_scope(&handle, &reference, |scope| {
        scope.scope_epoch > phone.scope_epoch
    })
    .await;
    change_roster(&store, &rig, "UPDATE roster SET provenance='local_verified', roster_version=roster_version+1 WHERE peer_pubkey_hex=?1");
    let returned = wait_scope(&handle, &reference, |scope| {
        scope.scope_epoch > lost.scope_epoch
    })
    .await;

    let mut peer = dial(&rig).await;
    peer.call(
        1,
        "legacy-probe",
        None,
        Some(false),
        None,
        20_000,
        &json!({"name":"stamp", "arguments":{}}),
    )
    .await;
    let legacy = response(&mut peer, 1).await;
    assert_eq!(
        legacy,
        json!({"identity":{"harness":format!("fed-phone:{}", key.fingerprint()), "session":"fed-peer-scripted"},
        "principal":{"kind":"reserved", "module_id":"callosum"}, "scope":null})
    );

    peer.call(
        2,
        "scope-probe",
        None,
        Some(true),
        None,
        20_000,
        &json!({"name":"mutate", "arguments":{"hold":true}}),
    )
    .await;
    let deadline = tokio::time::Instant::now() + WAIT;
    while !journal.join("entered").exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "mutation did not enter"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut profile: Value = serde_json::from_slice(&std::fs::read(&rig.profile).unwrap()).unwrap();
    profile["peers"][0]["name"] = json!("Renamed locally");
    std::fs::write(&rig.profile, serde_json::to_vec_pretty(&profile).unwrap()).unwrap();
    // Absence is intentionally a short observation; the positive wait below
    // proves the rename was applied after the mutation finished.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let during = handle
        .scope_describe(initial.owner.clone(), reference.clone())
        .await
        .unwrap()
        .scope
        .unwrap();
    assert_eq!(
        during.scope_epoch, returned.scope_epoch,
        "rename cut a running mutation"
    );
    std::fs::write(journal.join("release"), b"release").unwrap();
    let mutation = response(&mut peer, 2).await;
    assert!(mutation["identity"]["harness"]
        .as_str()
        .unwrap()
        .starts_with("fed-phone:"));
    let renamed = wait_scope(&handle, &reference, |scope| {
        scope.attributes.federated.as_ref().unwrap().peer_name == "Renamed locally"
    })
    .await;
    assert!(renamed.scope_epoch > returned.scope_epoch);

    change_roster(&store, &rig, "DELETE FROM roster WHERE peer_pubkey_hex=?1");
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let ended = handle
            .scope_describe(initial.owner.clone(), reference.clone())
            .await
            .unwrap();
        if ended.status == ScopeStatus::NotLive {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "unpair did not end base scope: {ended:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    observer.abort();
    drop(rig);
    std::fs::remove_dir_all(journal).unwrap();
}

#[tokio::test]
#[ignore = "builds real daemon and binds loopback listener"]
async fn first_dispatch_installs_only_cingulate_carrier_target() {
    let (rig, journal) = rig().await;
    let store = locate_store(&rig.daemon.as_ref().unwrap().rig.join("data")).unwrap();
    let reference = scope_ref(&rig, &store);
    let (handle, observer) = observer(&rig).await;
    let base = wait_scope(&handle, &reference, |_| true).await;
    let selector = ScopeSelector::new(
        base.owner.clone(),
        reference.clone(),
        Some(base.scope_epoch),
    );
    let mut peer = dial(&rig).await;
    for (seq, target, opens) in [(1, "cingulate", true), (2, "forbidden-probe", false)] {
        peer.call(
            seq,
            "scope-probe",
            None,
            Some(false),
            None,
            20_000,
            &json!({"name":"stamp", "arguments":{"onward":target,"selector":selector}}),
        )
        .await;
        let observed = response(&mut peer, seq).await;
        assert_eq!(
            observed["onward"]["opened"], opens,
            "onward authority must be limited to Cingulate: {observed}"
        );
        if !opens {
            assert_eq!(observed["onward"]["error"], "scope_not_carrier");
        }
    }
    observer.abort();
    drop(rig);
    std::fs::remove_dir_all(journal).unwrap();
}

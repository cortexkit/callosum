//! Real-daemon coverage for roster base scopes and Cingulate-only onward routes.

use crate::common::{
    self, ckdev_binary,
    conformance_peer::{ConformancePeer, ReadOutcome},
    serving_peer::{self, ServingPeerRig},
};
use fed_core::{
    frame::{CallFrameKind, FedHeader},
    identity::DeviceKeypair,
};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use subc_client_rs::{HandlerOutcome, ModuleHandler, RequestCtx};
use subc_protocol::{
    manifest::{
        CapabilityDeclarations, Concurrency, ExecutionMode, ModuleManifest, ProviderRole, Tool,
    },
    scope::{ScopeSelector, ScopeStamp, ScopeStatus, SCOPE_FEDERATED_CAPABILITY},
    Principal,
};

const WAIT: Duration = Duration::from_secs(30);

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

pub(super) fn fixture() -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let target = root.join("target/federated-scope-fixture");
    // Several daemon suites run in parallel processes and each builds this
    // example into the same target dir. Cargo replaces the example binary by
    // unlinking and relinking it, so one suite could copy it in the instant
    // another suite's rebuild had removed it. Holding one lock across the
    // build and the copy closes that window.
    std::fs::create_dir_all(&target).unwrap();
    let lock = std::fs::File::create(target.join("build.lock")).unwrap();
    lock.lock().unwrap();
    let status = Command::new(env!("CARGO"))
        .current_dir(&root)
        .args([
            "build",
            "--locked",
            "-p",
            "fed-module",
            "--example",
            "federated_scope_fixture",
            "--target-dir",
        ])
        .arg(&target)
        .env("RUSTC_WRAPPER", "")
        .env("CARGO_BUILD_RUSTC_WRAPPER", "")
        .status()
        .unwrap();
    assert!(status.success(), "federated scope fixture must build");
    let published = ckdev_binary(target.join("debug/examples").join(format!(
        "federated_scope_fixture{}",
        std::env::consts::EXE_SUFFIX
    )));
    drop(lock);
    published
}

async fn rig() -> (ServingPeerRig, PathBuf) {
    let launcher = fixture();
    let journal = common::unique_temp_dir("federated-scope-probe");
    std::fs::create_dir_all(&journal).unwrap();
    let mut modules = json!({});
    for id in [
        "scope-probe",
        "legacy-probe",
        "cingulate",
        "forbidden-probe",
    ] {
        modules[id] = json!({"program": launcher, "reserved": true,
            "env": {"FED_SCOPE_JOURNAL": journal, "FED_SCOPE_MODULE_ID": id}});
    }
    let rig = serving_peer::start_serving_peer_rig_with_modules(
        vec![
            json!({"module":"scope-probe", "tool":"stamp"}),
            json!({"module":"scope-probe", "tool":"mutate"}),
            json!({"module":"legacy-probe", "tool":"stamp"}),
            json!({"module":"scope-probe", "operation":"upload"}),
            json!({"module":"scope-probe", "operation":"watch"}),
        ],
        modules,
        WAIT,
        WAIT,
    )
    .await;
    (rig, journal)
}

pub(super) fn locate_store(root: &Path) -> Option<PathBuf> {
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
    scope_ref_for(DeviceKeypair::load(&rig.peer_key).unwrap().public(), store)
}

pub(super) fn scope_ref_for(key: fed_core::identity::PublicKey, store: &Path) -> String {
    let conn = rusqlite::Connection::open(store).unwrap();
    let incarnation: String = conn
        .query_row(
            "SELECT incarnation FROM fed_identity WHERE id=0",
            [],
            |row| row.get(0),
        )
        .unwrap();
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
    observer_at(&rig.daemon.as_ref().unwrap().connection_file).await
}

pub(super) async fn observer_at(
    connection: &Path,
) -> (
    subc_client_rs::ModuleHandle,
    tokio::task::JoinHandle<Result<(), subc_client_rs::SubcModuleError>>,
) {
    let (handle, serve) =
        subc_client_rs::serve_with_handle(connection, manifest("scope-observer", true), Observer)
            .await
            .unwrap();
    (handle, tokio::spawn(serve))
}

pub(super) async fn wait_scope(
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
        &[
            "effects-v1",
            "mgmt-v1",
            "framed-calls-v1",
            "subscribe-v1",
            "on-behalf-v1",
        ],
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

async fn call_frame(
    peer: &mut ConformancePeer,
    seq: u64,
) -> (CallFrameKind, fed_core::frame::FedFrame) {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        assert!(
            tokio::time::Instant::now() < deadline,
            "provider did not answer call {seq}"
        );
        match peer.read(WAIT).await {
            ReadOutcome::Frame(frame) => {
                if let FedHeader::CallFrame { effect, kind, .. } = &frame.header {
                    if effect.seq == seq {
                        return (*kind, *frame);
                    }
                }
            }
            other => panic!("expected provider response: {other:?}"),
        }
    }
}

async fn response_frame(peer: &mut ConformancePeer, seq: u64) -> fed_core::frame::FedFrame {
    let (kind, frame) = call_frame(peer, seq).await;
    assert_eq!(
        kind,
        CallFrameKind::Response,
        "forwarding failed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    frame
}

async fn response(peer: &mut ConformancePeer, seq: u64) -> Value {
    serde_json::from_slice(&response_frame(peer, seq).await.body).unwrap()
}

async fn wait_file(path: &Path) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !path.exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "provider did not record {}",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn assert_base_bind(observed: &Value, expected: &ScopeStamp) {
    let scope: ScopeStamp = serde_json::from_value(observed["scope"].clone()).unwrap();
    assert_eq!(scope.owner, expected.owner);
    assert_eq!(scope.scope_ref, expected.scope_ref);
    assert_eq!(scope.scope_epoch, expected.scope_epoch);
    assert_eq!(scope.kind, subc_protocol::scope::ScopeKind::Federated);
    assert_eq!(scope.attributes.federated, expected.attributes.federated);
    assert_eq!(
        observed["principal"],
        json!({"kind":"reserved", "module_id":"callosum"})
    );
}

fn change_roster(store: &Path, rig: &ServingPeerRig, sql: &str) {
    let key = DeviceKeypair::load(&rig.peer_key).unwrap().public();
    let conn = rusqlite::Connection::open(store).unwrap();
    assert_eq!(conn.execute(sql, [key.to_hex()]).unwrap(), 1);
}

fn scope_is_gone(status: &ScopeStatus, owner_synced: bool) -> bool {
    *status == ScopeStatus::Ended || (*status == ScopeStatus::NotLive && owner_synced)
}

#[test]
fn ended_or_synced_not_live_scope_is_gone() {
    for owner_synced in [false, true] {
        assert!(scope_is_gone(&ScopeStatus::Ended, owner_synced));
        assert!(!scope_is_gone(&ScopeStatus::Live, owner_synced));
    }
    assert!(scope_is_gone(&ScopeStatus::NotLive, true));
    assert!(!scope_is_gone(&ScopeStatus::NotLive, false));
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
    let legacy = response_frame(&mut peer, 1).await;
    assert_eq!(
        legacy.body,
        format!(r#"{{"identity":{{"harness":"fed-phone:{}","session":"fed-peer-scripted"}},"principal":{{"kind":"reserved","module_id":"callosum"}},"scope":null}}"#, key.fingerprint()).into_bytes()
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
    let connection = rusqlite::Connection::open(rig.store_path()).unwrap();
    connection
        .execute_batch(
            "BEGIN IMMEDIATE;
        UPDATE paired_devices SET name = 'Renamed locally';
        UPDATE device_configuration_state SET revision = revision + 1 WHERE id = 0;
        COMMIT;",
        )
        .unwrap();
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
    assert_base_bind(&mutation, &returned);
    assert!(mutation["identity"]["harness"]
        .as_str()
        .unwrap()
        .starts_with("fed-phone:"));
    let renamed = wait_scope(&handle, &reference, |scope| {
        scope.attributes.federated.as_ref().unwrap().peer_name == "Renamed locally"
    })
    .await;
    assert!(renamed.scope_epoch > returned.scope_epoch);
    wait_file(&journal.join(format!("scope-probe-tool-{}-gone", returned.scope_epoch))).await;
    // The daemon can publish the new scope and close the old route before
    // Callosum receives the acknowledgement and starts admitting calls again.
    let observed = tokio::time::timeout(WAIT, async {
        let mut seq = 3;
        loop {
            peer.call(
                seq,
                "scope-probe",
                None,
                Some(false),
                None,
                20_000,
                &json!({"name":"stamp","arguments":{}}),
            )
            .await;
            let (kind, frame) = call_frame(&mut peer, seq).await;
            match kind {
                CallFrameKind::Response => {
                    break serde_json::from_slice::<Value>(&frame.body).unwrap()
                }
                CallFrameKind::Error => {
                    let error: Value = serde_json::from_slice(&frame.body).unwrap();
                    assert_eq!(error["code"], "fed_busy", "unexpected error: {error}");
                    assert_eq!(
                        error["message"], "scope rename is pending",
                        "unexpected error: {error}"
                    );
                }
                _ => panic!(
                    "unexpected call frame {kind:?}: {}",
                    String::from_utf8_lossy(&frame.body)
                ),
            }
            seq += 1;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Callosum did not release the rename fence");
    assert_base_bind(&observed, &renamed);

    change_roster(&store, &rig, "DELETE FROM roster WHERE peer_pubkey_hex=?1");
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let ended = handle
            .scope_describe(initial.owner.clone(), reference.clone())
            .await
            .unwrap();
        if scope_is_gone(&ended.status, ended.owner_synced) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "unpair did not end base scope: {ended:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    wait_file(&journal.join(format!("scope-probe-tool-{}-gone", renamed.scope_epoch))).await;
    observer.abort();
    drop(rig);
    std::fs::remove_dir_all(journal).unwrap();
}

#[tokio::test]
#[ignore = "builds real daemon and binds loopback listener"]
async fn scoped_framed_upload_binary_reply_and_watch_preserve_bytes_and_stamp() {
    let (rig, journal) = rig().await;
    let store = locate_store(&rig.daemon.as_ref().unwrap().rig.join("data")).unwrap();
    let reference = scope_ref(&rig, &store);
    let (handle, observer) = observer(&rig).await;
    let base = wait_scope(&handle, &reference, |_| true).await;
    let mut peer = dial(&rig).await;
    let payload = b"\x00\xff\x80not JSON\r\n\0\x01";
    let body = subc_protocol::framed_body::encode(
        &json!({"method":"upload", "params":{"label":"scope"}}),
        payload,
    )
    .unwrap();
    let mut header: Value = serde_json::from_slice(&fed_core::session::call_header(
        &peer.ours.incarnation,
        1,
        "scope-probe",
        Some(&fed_core::frame::CallSurface::Management),
        Some(false),
        None,
        20_000,
    ))
    .unwrap();
    header["framed"] = json!(true);
    peer.send_frame(&serde_json::to_vec(&header).unwrap(), &body)
        .await;
    let reply = response_frame(&mut peer, 1).await;
    assert!(matches!(
        reply.header,
        FedHeader::CallFrame { binary: true, .. }
    ));
    assert_eq!(reply.body, payload);
    assert_eq!(std::fs::read(journal.join("upload")).unwrap(), payload);
    let observed: Value =
        serde_json::from_slice(&std::fs::read(journal.join("upload-bind")).unwrap()).unwrap();
    assert_base_bind(&observed, &base);

    peer.send_frame(
        br#"{"type":"subscribe","id":1,"module":"scope-probe","op":"watch"}"#,
        b"{}",
    )
    .await;
    let mut opened = false;
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        assert!(
            tokio::time::Instant::now() < deadline,
            "watch never emitted its bind stamp"
        );
        match peer.read(WAIT).await {
            ReadOutcome::Frame(frame) => match frame.header {
                FedHeader::Open { id: 1 } => opened = true,
                FedHeader::Notice { id: 1 } => {
                    assert!(opened);
                    assert_base_bind(&serde_json::from_slice(&frame.body).unwrap(), &base);
                    break;
                }
                FedHeader::SubscriptionRefused { .. } | FedHeader::End { .. } => {
                    panic!("watch refused: {:?}", frame.header)
                }
                _ => {}
            },
            other => panic!("watch did not open: {other:?}"),
        }
    }
    peer.send_frame(br#"{"type":"unsubscribe","id":1}"#, &[])
        .await;
    wait_file(&journal.join(format!("scope-probe-management-{}-gone", base.scope_epoch))).await;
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

async fn send_claim(
    peer: &mut ConformancePeer,
    seq: u64,
    module: &str,
    mutating: bool,
    claim: Value,
    body: Value,
) {
    let header = fed_core::session::call_header(
        &peer.ours.incarnation,
        seq,
        module,
        None,
        Some(mutating),
        None,
        30_000,
    );
    let header = fed_core::session::call_header_with_claim(&header, Some(&claim));
    peer.send_frame(&header, &serde_json::to_vec(&body).unwrap())
        .await;
}

async fn claim_error(peer: &mut ConformancePeer, seq: u64, code: &str) {
    loop {
        match peer.read(WAIT).await {
            ReadOutcome::Frame(frame) => {
                if let FedHeader::CallFrame { effect, kind, .. } = &frame.header {
                    if effect.seq == seq {
                        assert_eq!(*kind, CallFrameKind::Error);
                        assert_eq!(
                            serde_json::from_slice::<Value>(&frame.body).unwrap()["code"],
                            code
                        );
                        return;
                    }
                }
            }
            other => panic!("expected claim refusal: {other:?}"),
        }
    }
}

#[tokio::test]
#[ignore = "builds real daemon and binds loopback listener"]
async fn computer_claim_reaches_declaring_provider_and_replays_cannot_change_it() {
    let (rig, journal) = rig().await;
    let store = locate_store(&rig.daemon.as_ref().unwrap().rig.join("data")).unwrap();
    change_roster(&store, &rig, "UPDATE roster SET device_class='computer', roster_version=roster_version+1 WHERE peer_pubkey_hex=?1");
    let (handle, observer) = observer(&rig).await;
    let base = wait_scope(&handle, &scope_ref(&rig, &store), |scope| {
        scope.attributes.federated.as_ref().unwrap().peer_class
            == subc_protocol::scope::FederatedPeerClass::Computer
    })
    .await;
    let mut peer = dial(&rig).await;
    let claim = json!({"kind":"agent","agent_id":"sage","agent_name":"Sage"});
    send_claim(
        &mut peer,
        1,
        "scope-probe",
        true,
        claim.clone(),
        json!({"name":"mutate","arguments":{}}),
    )
    .await;
    let original = response(&mut peer, 1).await;
    let scope: ScopeStamp = serde_json::from_value(original["scope"].clone()).unwrap();
    assert!(!scope.owner_authorized);
    assert_eq!(scope.parent.as_ref().unwrap().scope_ref, base.scope_ref);
    assert_eq!(scope.parent.as_ref().unwrap().scope_epoch, base.scope_epoch);
    assert_ne!(scope.scope_ref, base.scope_ref);
    assert_eq!(
        serde_json::to_value(
            scope
                .attributes
                .federated
                .as_ref()
                .unwrap()
                .remote_claim
                .as_ref()
                .unwrap()
        )
        .unwrap(),
        // The display name reaches the provider's stamp; identity still ignores it.
        json!({"kind":"agent","agent_id":"sage","agent_name":"Sage"})
    );
    // A peer that resends an executed seq cannot change its claim, even when
    // its replacement request body is invalid. Callosum origins never resend.
    send_claim(
        &mut peer,
        1,
        "scope-probe",
        true,
        json!({"kind":"agent","agent_id":"other"}),
        json!({}),
    )
    .await;
    claim_error(&mut peer, 1, "fed_claim_mismatch").await;
    send_claim(
        &mut peer,
        1,
        "scope-probe",
        true,
        json!({"kind":"agent","agent_id":"sage","agent_name":"Renamed"}),
        json!({}),
    )
    .await;
    assert_eq!(response(&mut peer, 1).await, original);
    let flow = json!({"kind":"flow","flow_id":"digest","flow_version":1,"flow_install_id":"install","flow_code_hash":"a".repeat(64)});
    send_claim(
        &mut peer,
        2,
        "legacy-probe",
        true,
        flow,
        json!({"name":"stamp","arguments":{}}),
    )
    .await;
    claim_error(&mut peer, 2, "fed_claim_unsupported").await;
    let connection = rusqlite::Connection::open(&store).unwrap();
    let rows: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM dedup_ledger WHERE incarnation=?1 AND seq=2",
            [&peer.ours.incarnation],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(rows, 0, "unsupported flow never reaches admission");
    send_claim(
        &mut peer,
        3,
        "legacy-probe",
        false,
        claim.clone(),
        json!({"name":"stamp","arguments":{}}),
    )
    .await;
    assert!(response(&mut peer, 3).await["scope"].is_null());
    let selector = ScopeSelector::new(
        scope.owner.clone(),
        &scope.scope_ref,
        Some(scope.scope_epoch),
    );
    send_claim(
        &mut peer,
        4,
        "scope-probe",
        false,
        claim,
        json!({"name":"stamp","arguments":{"onward":"cingulate","selector":selector}}),
    )
    .await;
    assert_eq!(response(&mut peer, 4).await["onward"]["opened"], true);
    change_roster(&store, &rig, "DELETE FROM roster WHERE peer_pubkey_hex=?1");
    wait_file(&journal.join(format!("scope-probe-tool-{}-gone", scope.scope_epoch))).await;
    observer.abort();
    drop(peer);
    drop(rig);
    let _ = std::fs::remove_dir_all(journal);
}

#[tokio::test]
#[ignore = "builds real daemon and binds loopback listener"]
async fn phone_claim_is_bad_call_before_admission_and_session_survives() {
    let (rig, journal) = rig().await;
    let store = locate_store(&rig.daemon.as_ref().unwrap().rig.join("data")).unwrap();
    change_roster(&store, &rig, "UPDATE roster SET device_class='phone', roster_version=roster_version+1 WHERE peer_pubkey_hex=?1");
    let (handle, observer) = observer(&rig).await;
    wait_scope(&handle, &scope_ref(&rig, &store), |scope| {
        scope.attributes.federated.as_ref().unwrap().peer_class
            == subc_protocol::scope::FederatedPeerClass::Phone
    })
    .await;
    let mut peer = dial(&rig).await;
    for (seq, claim) in [
        (1, json!({"kind":"agent","agent_id":"sage"})),
        (2, json!({"kind":"mystery","unexpected":{"anything":true}})),
    ] {
        send_claim(
            &mut peer,
            seq,
            "scope-probe",
            true,
            claim,
            json!({"name":"mutate","arguments":{}}),
        )
        .await;
        claim_error(&mut peer, seq, "fed_bad_call").await;
    }
    let connection = rusqlite::Connection::open(&store).unwrap();
    let rows: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM dedup_ledger WHERE incarnation=?1",
            [&peer.ours.incarnation],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(rows, 0);
    peer.call(
        3,
        "scope-probe",
        None,
        Some(false),
        None,
        30_000,
        &json!({"name":"stamp","arguments":{}}),
    )
    .await;
    assert!(
        response(&mut peer, 3).await["scope"]["attributes"]["federated"]["remote_claim"].is_null()
    );
    observer.abort();
    drop(peer);
    drop(rig);
    let _ = std::fs::remove_dir_all(journal);
}

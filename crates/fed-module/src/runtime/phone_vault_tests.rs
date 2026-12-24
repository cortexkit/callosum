use super::*;
use crate::forwarder::{DispatchOutcome, Forwarder, InboundCall, RingAdmission};

struct VaultPeer {
    harness: Harness,
    session: PeerSession,
    dispatch: Arc<ConsumerDispatchShared>,
    forwarder: Forwarder<PeerDispatch>,
    output: mpsc::Receiver<crate::forwarder::OutboundCallFrame>,
    release_build: Arc<ReleaseProof>,
}

impl VaultPeer {
    async fn new(class: Option<DeviceClass>, exposed: bool) -> Self {
        Self::new_with_release_build(class, exposed, Arc::new(ReleaseProof::new(false))).await
    }

    async fn new_with_release_build(
        class: Option<DeviceClass>,
        exposed: bool,
        release_build: Arc<ReleaseProof>,
    ) -> Self {
        Self::with_events(class, exposed, release_build).await.0
    }

    async fn with_events(
        class: Option<DeviceClass>,
        exposed: bool,
        release_build: Arc<ReleaseProof>,
    ) -> (Self, mpsc::Receiver<SessionEvent>) {
        let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
        let exposure = if exposed {
            fed_core::profile::PHONE_VAULT_OPERATIONS
                .iter()
                .map(|op| ExposeEntry::Operation {
                    module: "claustrum".into(),
                    operation: (*op).into(),
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (session, events, dispatch, _link) =
            harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog);
        dispatch.enable_scripted_target_pins();
        let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
        entry.device_class = class;
        harness.admission.lock_state().roster_entry = Some(entry);
        let mut local = sender_local_catalog(
            1,
            vec![sender_local_module(
                "claustrum".into(),
                vec![],
                fed_core::profile::PHONE_VAULT_OPERATIONS
                    .iter()
                    .copied()
                    .chain(["secret.read"])
                    .map(str::to_owned)
                    .collect(),
            )],
        );
        use crate::subc::{
            ModulePhoneDeclaration, PhoneAudience, PhoneOperation, PhoneOperationSurface,
        };
        // The vault's own live declaration grants nothing: Connected Devices
        // uses the vault itself, so it never offers operations the vault
        // declares. The built-in vault list below is the only source.
        local.phone_declarations = Arc::new(BTreeMap::from([(
            "claustrum".into(),
            ModulePhoneDeclaration {
                module_name: "Vault".into(),
                incarnation: Some("daemon".into()),
                spawn: Some(7),
                effective_digest: Some("b".repeat(64)),
                unread: false,
                management_descriptions: Default::default(),
                operations: ["secret.home", "secret.read"]
                    .into_iter()
                    .map(|name| {
                        (
                            (PhoneOperationSurface::Management, name.into()),
                            PhoneOperation {
                                audiences: BTreeSet::from([
                                    PhoneAudience::Phone,
                                    PhoneAudience::App,
                                ]),
                                ..PhoneOperation::default()
                            },
                        )
                    })
                    .collect(),
            },
        )]));
        harness.register_access_catalog(&session, &local);
        dispatch.set_scripted_outcome(DispatchOutcome::Response {
            body: b"vault reply".to_vec(),
            binary: false,
        });
        let peer_dispatch = Arc::new(PeerDispatch::with_identity_provider(
            Arc::clone(&dispatch),
            peer_bind_identity(
                &session.peer,
                Arc::clone(&harness.admission),
                Arc::clone(&release_build),
            ),
        ));
        let (out, output) = mpsc::channel(8);
        let forwarder = Forwarder::new(
            peer_dispatch,
            Arc::new(RingAdmission::new()),
            Arc::clone(&harness.store),
            harness.peer_fp.clone(),
            8,
            Duration::from_secs(30),
            false,
            u64::MAX,
            out,
        )
        .with_quantum_safe_link(true);
        (
            Self {
                harness,
                session,
                dispatch,
                forwarder,
                output,
                release_build,
            },
            events,
        )
    }

    async fn call(&mut self, seq: u64, method: &str) -> crate::forwarder::OutboundCallFrame {
        self.call_request(seq, serde_json::json!({"method": method, "params": {}}))
            .await
    }

    async fn call_request(
        &mut self,
        seq: u64,
        request: serde_json::Value,
    ) -> crate::forwarder::OutboundCallFrame {
        self.call_bytes(seq, serde_json::to_vec(&request).unwrap())
            .await
    }

    async fn call_bytes(&mut self, seq: u64, body: Vec<u8>) -> crate::forwarder::OutboundCallFrame {
        self.call_bytes_with(seq, body, false).await
    }

    async fn call_mutating(
        &mut self,
        seq: u64,
        method: &str,
        mutating: bool,
    ) -> crate::forwarder::OutboundCallFrame {
        self.call_bytes_with(
            seq,
            serde_json::to_vec(&serde_json::json!({"method": method, "params": {}})).unwrap(),
            mutating,
        )
        .await
    }

    async fn call_bytes_with(
        &mut self,
        seq: u64,
        body: Vec<u8>,
        mutating: bool,
    ) -> crate::forwarder::OutboundCallFrame {
        self.forwarder
            .on_call(
                &self.session.peer,
                InboundCall {
                    on_behalf_of: None,
                    origin: None,
                    peer_call_origin_v1: false,
                    effect: EffectRef {
                        incarnation: INC_B.into(),
                        seq,
                    },
                    module: "claustrum".into(),
                    surface: fed_core::frame::CallSurface::Management,
                    mutating: Some(mutating),
                    confirmed_watermark: None,
                    peer_mgmt_v1: true,
                    authority_snapshot: self.harness.admission.authority_snapshot(),
                    deadline_ms: 30_000,
                    framed: false,
                    body,
                },
            )
            .await;
        tokio::time::timeout(Duration::from_secs(30), self.output.recv())
            .await
            .expect("phone vault call reaches a terminal")
            .unwrap()
    }

    fn cleanup(self) {
        drop(self.forwarder);
        drop(self.session);
        self.harness.cleanup();
    }
}

fn assert_refused(frame: &crate::forwarder::OutboundCallFrame) {
    assert_eq!(
        frame.kind,
        "error",
        "{:?}",
        String::from_utf8_lossy(&frame.body)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap()["code"],
        "fed_not_exposed"
    );
}

#[tokio::test]
async fn pairing_without_permission_groups_release_phone_gets_fixed_vault_actions() {
    assert_fixed_vault_actions(DeviceClass::Phone).await;
}

#[tokio::test]
async fn app_gets_fixed_vault_actions_and_device_access_switches_without_build_proof() {
    assert_fixed_vault_actions(DeviceClass::App).await;
}

async fn assert_fixed_vault_actions(class: DeviceClass) {
    let mut peer = VaultPeer::new(Some(class), false).await;
    let proof = peer
        .harness
        .admission
        .session_release_build(peer.session.admission_generation);
    proof.store(class == DeviceClass::Phone, Ordering::Release);
    peer.release_build
        .store(class == DeviceClass::Phone, Ordering::Release);
    let authority = peer.harness.admission.authority_snapshot();
    assert!(authority
        .declaration_fence("claustrum", CallSurfaceKind::Management, "secret.home")
        .is_none());
    // Phones get every fixed vault action; apps get all but the phone-only ones.
    let allowed: Vec<&str> = fed_core::profile::PHONE_VAULT_OPERATIONS
        .iter()
        .copied()
        .filter(|operation| class.may_call_vault_operation(operation))
        .collect();
    let phone_only = fed_core::profile::PHONE_ONLY_VAULT_OPERATIONS.len();
    let all = fed_core::profile::PHONE_VAULT_OPERATIONS.len();
    let expected = if class == DeviceClass::Phone {
        all
    } else {
        all - phone_only
    };
    assert_eq!(allowed.len(), expected);
    for (seq, operation) in fed_core::profile::PHONE_VAULT_OPERATIONS.iter().enumerate() {
        let reply = peer.call(seq as u64 + 2, operation).await;
        if allowed.contains(operation) {
            assert_eq!(reply.body, b"vault reply", "{operation}");
        } else {
            assert_refused(&reply);
        }
    }
    // Later calls take sequence numbers after the vault operations above.
    let vault_operations = allowed.len() as u64;
    let next = fed_core::profile::PHONE_VAULT_OPERATIONS.len() as u64 + 2;
    assert_refused(&peer.call(next, "secret.read").await);

    let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&peer.session.shared));
    let key = peer.harness.peer_public;
    rusqlite::Connection::open(peer.harness.root.join("store.db"))
        .unwrap()
        .execute(
            "UPDATE roster SET device_class = ?2 WHERE peer_pubkey_hex = ?1",
            rusqlite::params![key.to_hex(), class.as_str()],
        )
        .unwrap();
    let entry = peer.harness.store.roster_entry(key).unwrap().unwrap();
    runtime.publish_roster_entry_startup(key, entry);
    // Building the test runtime registers a second admission. Send switch
    // updates to the one used by the session under test.
    peer.session
        .shared
        .sharing
        .register(&peer.harness.store, key, &peer.harness.admission)
        .unwrap();
    peer.session.shared.health.track_release_build(key, &proof);
    let fingerprint = key.fingerprint();
    let runtime = &runtime;
    let handle = |method, params| async move {
        let reply = device_access::handle_value(
            Some(runtime),
            Some(&subc_protocol::Principal::Direct),
            &serde_json::json!({"method":method,"params":params}),
            true,
        )
        .await;
        let subc_client_rs::HandlerOutcome::Response(body) = reply else {
            panic!("expected a device-access response: {reply:?}");
        };
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()
    };
    let read = handle(
        device_access::READ,
        serde_json::json!({"fingerprint":fingerprint}),
    )
    .await;
    let modules = read["modules"].as_array().unwrap();
    assert_eq!(modules.len(), 1);
    assert_eq!(modules[0]["module"], "claustrum");
    let operations = modules[0]["operations"].as_array().unwrap();
    assert_eq!(operations.len() as u64, vault_operations);
    for name in &allowed {
        let row = operations.iter().find(|row| row["name"] == *name).unwrap();
        assert_eq!(row["surface"], "management");
        assert_eq!(row["source"], "declared");
        assert_eq!(row["state"], "on");
    }
    let saved = handle(
        device_access::SAVE,
        serde_json::json!({"fingerprint":fingerprint,
            "revision":read["revision"], "request_id":"vault-off", "changes":[
            {"module":"claustrum","surface":"management","name":"secret.home","enabled":false}]
        }),
    )
    .await;
    assert_eq!(saved["refused"], serde_json::json!([]));
    assert_refused(&peer.call(next + 1, "secret.home").await);
    assert_eq!(
        peer.call(next + 2, "secret.deposit").await.body,
        b"vault reply"
    );
    let before = peer.harness.admission.authority_snapshot();
    let may_start_deposit = || {
        peer.harness
            .admission
            .final_start(
                &peer.session.peer,
                CallSurfaceKind::Management,
                "claustrum",
                "secret.deposit",
                &before,
            )
            .is_some()
    };
    assert!(may_start_deposit());
    proof.store(false, Ordering::Release);
    peer.release_build.store(false, Ordering::Release);
    assert_eq!(
        may_start_deposit(),
        class == DeviceClass::App,
        "phone proof is checked again; app routes do not need build proof"
    );
    if class == DeviceClass::Phone {
        assert_eq!(peer.call(next + 3, "secret.deposit").await.kind, "error");
    }
    assert_eq!(
        peer.dispatch.dispatched_calls() as u64,
        vault_operations + 1
    );
    peer.cleanup();
}

#[tokio::test]
async fn phone_vault_exposed_operations_dispatch_with_phone_harness() {
    let mut peer = VaultPeer::new(Some(DeviceClass::Phone), true).await;
    for (seq, operation) in fed_core::profile::PHONE_VAULT_OPERATIONS.iter().enumerate() {
        assert_eq!(
            peer.call(seq as u64 + 1, operation).await.body,
            b"vault reply"
        );
    }
    assert_eq!(
        peer.dispatch.dispatched_calls(),
        fed_core::profile::PHONE_VAULT_OPERATIONS.len()
    );
    for identity in peer.dispatch.dispatched_identities() {
        assert_eq!(
            identity.harness,
            format!("fed-phone:{}", peer.harness.peer_public.fingerprint())
        );
        assert_ne!(identity.harness, "callosum-self");
    }
    peer.cleanup();
}

/// A phone's secrets for alerts must stay closed to somebody who records the
/// session and breaks X25519 later, so they only cross a session with the
/// second key exchange. Nothing else on the vault's list depends on it.
#[tokio::test]
async fn alert_secrets_cross_only_a_quantum_safe_session() {
    let mut peer = VaultPeer::new(Some(DeviceClass::Phone), true).await;
    let secrets = fed_core::profile::QUANTUM_SAFE_VAULT_OPERATION;
    peer.forwarder = peer.forwarder.with_quantum_safe_link(false);
    let refused = peer.call(1, secrets).await;
    let body: serde_json::Value = serde_json::from_slice(&refused.body).unwrap();
    assert_eq!(refused.kind, "error");
    assert_eq!(body["code"], "fed_link_not_quantum_safe");
    assert!(body.get("detail").is_none(), "{body}");
    assert_eq!(peer.dispatch.dispatched_calls(), 0);
    assert_eq!(peer.call(2, "secret.home").await.body, b"vault reply");

    peer.forwarder = peer.forwarder.with_quantum_safe_link(true);
    assert_eq!(peer.call(3, secrets).await.body, b"vault reply");
    peer.cleanup();

    // A desktop app never gets them, whatever its session did.
    let mut app = VaultPeer::new(Some(DeviceClass::App), true).await;
    assert_refused(&app.call(1, secrets).await);
    app.cleanup();
}

async fn vault_peer_with_hold(
    class: DeviceClass,
    exposed: bool,
    release: bool,
) -> (VaultPeer, mpsc::Receiver<SessionEvent>) {
    let (mut peer, events) =
        VaultPeer::with_events(Some(class), exposed, Arc::new(ReleaseProof::new(false))).await;
    if release {
        let proof = peer
            .harness
            .admission
            .session_release_build(peer.session.admission_generation);
        proof.store(true, Ordering::Release);
        peer.session.release_build = Arc::clone(&proof);
        peer.release_build = proof;
    }
    let key = peer.harness.peer_public;
    let store = Arc::clone(&peer.harness.store);
    let path = peer.harness.root.join("store.db");
    let db = rusqlite::Connection::open(path).unwrap();
    db.execute(
        "UPDATE roster SET device_class = ?2 WHERE peer_pubkey_hex = ?1",
        rusqlite::params![key.to_hex(), class.as_str()],
    )
    .unwrap();
    db.execute("INSERT INTO remote_pair_grants SELECT peer_pubkey_hex, ceremony_counter, ?2, 1 FROM roster WHERE peer_pubkey_hex = ?1",
        rusqlite::params![key.to_hex(), DeviceKeypair::generate().unwrap().public().to_hex()]).unwrap();
    let dispatch = Arc::new(PeerDispatch::with_identity_provider(
        Arc::clone(&peer.dispatch),
        peer_bind_identity(
            &peer.session.peer,
            Arc::clone(&peer.harness.admission),
            Arc::clone(&peer.release_build),
        ),
    ));
    let (tx, rx) = mpsc::channel(8);
    peer.forwarder = Forwarder::with_execution_budget_and_authority(
        dispatch,
        Arc::new(RingAdmission::new()),
        store,
        key.fingerprint(),
        ExecutionBudget::new(8),
        Duration::from_secs(30),
        false,
        u64::MAX,
        Some(Arc::clone(&peer.harness.admission)),
        crate::forwarder::test_catalog_watch(),
        tx,
    )
    .with_quantum_safe_link(true);
    peer.output = rx;
    (peer, events)
}

pub(crate) async fn held_vault_dispatch_case() -> serde_json::Value {
    let (mut peer, _events) = vault_peer_with_hold(DeviceClass::Phone, true, false).await;
    let request = serde_json::json!({"method": "secret.home", "params": {}});
    let frame = peer.call_request(1, request.clone()).await;
    assert_vault_hold_refusal(&frame);
    let body: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(peer.dispatch.dispatched_calls(), 0);

    let key = peer.harness.peer_public;
    let store = &peer.harness.store;
    let generation = store.remote_pair_vault_hold(key).unwrap().unwrap();
    assert!(store.remote_pair_vault_hold_clear(key, generation).unwrap());
    assert_eq!(
        peer.call_request(2, request.clone()).await.body,
        b"vault reply"
    );
    assert_eq!(peer.dispatch.dispatched_calls(), 1);
    peer.cleanup();

    serde_json::json!({
        "id": "vault-hold-dispatch-refused",
        "caller": "phone",
        "request": request,
        "outcome": {"error": body},
    })
}

#[tokio::test]
async fn remote_pair_vault_hold_withholds_catalog_and_fences_final_dispatch_until_cleared() {
    assert_remote_pair_vault_hold(true, false).await;
}

#[tokio::test]
async fn remote_pair_vault_hold_applies_to_built_in_operations_for_a_release_phone() {
    assert_remote_pair_vault_hold(false, true).await;
}

async fn assert_remote_pair_vault_hold(exposed: bool, release: bool) {
    let (mut peer, events) = vault_peer_with_hold(DeviceClass::Phone, exposed, release).await;
    let key = peer.harness.peer_public;
    let store = Arc::clone(&peer.harness.store);
    let local = sender_local_catalog(
        1,
        vec![sender_local_module(
            "claustrum".into(),
            vec![],
            vec!["secret.home".into()],
        )],
    );
    assert_refused(&peer.call(1, "secret.home").await);
    assert_eq!(peer.dispatch.dispatched_calls(), 0);

    peer.session
        .shared
        .catalog_tx
        .send_replace(Some(Ok(Arc::new(local))));
    let shutdown = peer.session.shared.shutdown.clone();
    Arc::make_mut(&mut peer.session.peer).keepalive_interval_ms = 300_000;
    let mut passes = peer.session.snapshot_passes_completed.subscribe();
    let mut harness = peer.harness;
    let task = harness.spawn_production_session(peer.session, events);
    let (_, held_catalog) = catalog_frame(harness.next_peer_catalog_frame().await);
    let held_modules = held_catalog["modules"].as_array().unwrap();
    if release {
        assert!(held_modules
            .iter()
            .all(|module| module["module_id"] != "claustrum"));
    } else {
        assert_eq!(held_modules.len(), 1);
        assert_eq!(held_modules[0]["module_id"], "callosum");
        assert_eq!(
            held_modules[0]["management"]["operations"],
            serde_json::json!([
                {"name": "callosum.own_declared_operations_read", "kind": "query"},
                {"name": "callosum.own_proof_read", "kind": "query"}
            ])
        );
    }
    tokio::time::timeout(
        Duration::from_secs(30),
        passes.wait_for(|passes| *passes >= 2),
    )
    .await
    .unwrap()
    .unwrap();

    let generation = store.remote_pair_vault_hold(key).unwrap().unwrap();
    assert!(store.remote_pair_vault_hold_clear(key, generation).unwrap());
    let (_, cleared_catalog) = catalog_frame(harness.next_peer_catalog_frame().await);
    let modules = cleared_catalog["modules"].as_array().unwrap();
    let vault = modules
        .iter()
        .find(|module| module["module_id"] == "claustrum")
        .expect("the vault is advertised once the hold is cleared");
    if !release {
        assert_eq!(&modules[0], vault);
    }
    assert_eq!(vault["management"]["operations"][0]["name"], "secret.home");
    shutdown.cancel();
    task.await.unwrap();
    drop((store, peer.forwarder, peer.output, peer.dispatch));
    harness.cleanup();
}

#[tokio::test]
async fn secret_home_dispatches_only_for_vault_approver_classes() {
    for (class, explicit) in [(DeviceClass::Phone, true), (DeviceClass::App, false)] {
        let mut peer = VaultPeer::new(Some(class), explicit).await;
        assert_eq!(peer.call(1, "secret.home").await.body, b"vault reply");
        peer.cleanup();
    }
    for class in [Some(DeviceClass::Sim), Some(DeviceClass::Computer), None] {
        let mut peer = VaultPeer::new(class, true).await;
        assert_refused(&peer.call(1, "secret.home").await);
        assert_eq!(peer.dispatch.dispatched_calls(), 0);
        peer.cleanup();
    }
}

#[tokio::test]
async fn phone_vault_sim_and_unknown_refused_before_dispatch() {
    for class in [Some(DeviceClass::Sim), None] {
        let mut peer = VaultPeer::new(class, true).await;
        assert_refused(&peer.call(1, "secret.deposit").await);
        assert_eq!(peer.dispatch.dispatched_calls(), 0);
        peer.cleanup();
    }
}

#[tokio::test]
async fn phone_vault_computer_refused_before_dispatch() {
    let mut peer = VaultPeer::new(Some(DeviceClass::Computer), true).await;
    assert_refused(&peer.call(1, "secret.approve").await);
    assert_eq!(peer.dispatch.dispatched_calls(), 0);
    peer.cleanup();
}

#[tokio::test]
async fn computer_exposed_to_secret_deposit_is_refused() {
    let mut peer = VaultPeer::new(Some(DeviceClass::Computer), true).await;
    assert_refused(&peer.call(1, "secret.deposit").await);
    assert_eq!(peer.dispatch.dispatched_calls(), 0);
    peer.cleanup();
}

#[tokio::test]
async fn phone_exposed_to_transfer_operation_is_refused() {
    let mut peer = VaultPeer::new(Some(DeviceClass::Phone), true).await;
    peer.harness.admission.lock_state().static_expose = vec![ExposeEntry::Operation {
        module: "claustrum".into(),
        operation: "credential.public_key".into(),
    }]
    .into();
    assert_refused(&peer.call(1, "credential.public_key").await);
    assert_eq!(peer.dispatch.dispatched_calls(), 0);
    peer.cleanup();
}

#[tokio::test]
async fn app_vault_gate_refuses_nonapprover_operations_even_with_stale_exposure() {
    // Inject stale exposure instead of accepting an invalid app profile.
    let mut peer = VaultPeer::new(Some(DeviceClass::App), true).await;
    {
        let mut state = peer.harness.admission.lock_state();
        let mut expose = state.static_expose.to_vec();
        expose.push(ExposeEntry::Operation {
            module: "claustrum".into(),
            operation: "credential.public_key".into(),
        });
        state.static_expose = expose.into();
    }
    assert_eq!(peer.call(1, "secret.deposit").await.body, b"vault reply");
    assert_refused(&peer.call(2, "credential.public_key").await);
    assert_eq!(peer.dispatch.dispatched_calls(), 1);
    peer.cleanup();
}

#[tokio::test]
async fn remote_pair_vault_hold_refuses_an_app_until_local_clear() {
    let (mut peer, _events) = vault_peer_with_hold(DeviceClass::App, false, false).await;
    assert_refused(&peer.call(1, "secret.home").await);
    assert_eq!(peer.dispatch.dispatched_calls(), 0);
    let key = peer.harness.peer_public;
    let store = &peer.harness.store;
    let generation = store.remote_pair_vault_hold(key).unwrap().unwrap();
    assert!(store.remote_pair_vault_hold_clear(key, generation).unwrap());
    assert_eq!(peer.call(2, "secret.home").await.body, b"vault reply");
    assert_eq!(peer.dispatch.dispatched_calls(), 1);
    peer.cleanup();
}

/// A held, explicitly exposed app whose forwarder uses the serving ledger and
/// whose catalog marks `secret.deposit` as a change: `secret.list` reaches the
/// final-start fence on the pure path and `secret.deposit` on the ledgered path.
async fn held_app_with_ledger() -> VaultPeer {
    let (mut peer, _events) = vault_peer_with_hold(DeviceClass::App, true, false).await;
    let key = peer.harness.peer_public;
    let mut local = sender_local_catalog(
        1,
        vec![sender_local_module(
            "claustrum".into(),
            vec![],
            vec!["secret.list".into(), "secret.deposit".into()],
        )],
    )
    .with_test_registrations();
    for op in local.modules[0]
        .management
        .as_mut()
        .unwrap()
        .operations
        .iter_mut()
    {
        if op.name == "secret.deposit" {
            op.kind = fed_core::catalog::WireOpKind::Mutate;
        }
    }
    let catalog = tokio::sync::watch::channel(Some(Ok(Arc::new(local)))).1;
    let dispatch = Arc::new(PeerDispatch::with_identity_provider(
        Arc::clone(&peer.dispatch),
        peer_bind_identity(
            &peer.session.peer,
            Arc::clone(&peer.harness.admission),
            Arc::clone(&peer.release_build),
        ),
    ));
    let admission = Arc::new(crate::ledger::LedgerAdmission::new(
        Arc::clone(&peer.harness.store),
        64,
        1 << 20,
        crate::forwarder::EffectRegistry::new(),
    ));
    let (tx, rx) = mpsc::channel(8);
    peer.forwarder = Forwarder::with_execution_budget_and_authority(
        dispatch,
        admission,
        Arc::clone(&peer.harness.store),
        key.fingerprint(),
        ExecutionBudget::new(8),
        Duration::from_secs(30),
        true,
        4096,
        Some(Arc::clone(&peer.harness.admission)),
        catalog,
        tx,
    );
    peer.output = rx;
    peer
}

fn assert_vault_hold_refusal(frame: &crate::forwarder::OutboundCallFrame) {
    assert_eq!(
        frame.kind,
        "error",
        "{:?}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], "fed_not_exposed");
    assert_eq!(body["detail"], serde_json::json!({"reason": "vault_hold"}));
    assert_eq!(
        body["message"],
        "this device was added through another computer and may not use the vault here until a person at this computer allows it"
    );
}

#[tokio::test]
async fn remote_pair_vault_hold_detail_names_a_held_app_read_and_change_until_cleared() {
    let mut peer = held_app_with_ledger().await;
    let key = peer.harness.peer_public;
    let store = Arc::clone(&peer.harness.store);

    assert_vault_hold_refusal(&peer.call_mutating(1, "secret.list", false).await);
    assert_vault_hold_refusal(&peer.call_mutating(2, "secret.deposit", true).await);
    assert_eq!(peer.dispatch.dispatched_calls(), 0, "held calls never run");

    let db = rusqlite::Connection::open(peer.harness.root.join("store.db")).unwrap();
    let ledger_rows: i64 = db
        .query_row("SELECT COUNT(*) FROM dedup_ledger", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        ledger_rows, 0,
        "a held refusal writes no admitted ledger row"
    );
    {
        let mut audit = db
            .prepare(
                "SELECT decision, outcome, detail FROM fed_audit
                 WHERE peer_fingerprint = ?1 AND seq IN (1, 2) ORDER BY seq",
            )
            .unwrap();
        let rows = audit
            .query_map([key.fingerprint()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(rows.len(), 2, "each refusal writes its audit row: {rows:?}");
        for (decision, outcome, detail) in rows {
            assert_eq!(decision, "fed_not_exposed");
            assert_eq!(outcome.as_deref(), Some("fed_not_exposed"));
            let detail: serde_json::Value = serde_json::from_str(&detail).unwrap();
            assert_eq!(detail["code"], "fed_not_exposed");
            assert_eq!(detail["reason"], "vault_hold");
        }
    }
    drop(db);

    let generation = store.remote_pair_vault_hold(key).unwrap().unwrap();
    assert!(store.remote_pair_vault_hold_clear(key, generation).unwrap());
    for (seq, method, mutating) in [(3, "secret.list", false), (4, "secret.deposit", true)] {
        let frame = peer.call_mutating(seq, method, mutating).await;
        assert_eq!(frame.kind, "response", "{method}");
        assert_eq!(frame.body, b"vault reply", "{method}");
    }
    assert_eq!(peer.dispatch.dispatched_calls(), 2);
    peer.cleanup();
}

#[tokio::test]
async fn remote_pair_vault_hold_store_failure_fails_closed_without_detail() {
    let mut peer = held_app_with_ledger().await;
    let key = peer.harness.peer_public;
    let store = Arc::clone(&peer.harness.store);
    assert!(store.remote_pair_vault_hold(key).unwrap().is_some());

    // The grant row is still held, but reading the hold fails.
    rusqlite::Connection::open(peer.harness.root.join("store.db"))
        .unwrap()
        .execute(
            "ALTER TABLE remote_pair_grants RENAME TO remote_pair_grants_unreadable",
            [],
        )
        .unwrap();

    for (seq, method, mutating) in [(1, "secret.list", false), (2, "secret.deposit", true)] {
        let frame = peer.call_mutating(seq, method, mutating).await;
        assert_eq!(frame.kind, "error");
        let body: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body["code"], "fed_not_exposed");
        assert!(
            body.get("detail").is_none(),
            "an unreadable hold names no reason: {body}"
        );
        assert_ne!(
            body["message"],
            "this device was added through another computer and may not use the vault here until a person at this computer allows it"
        );
    }
    assert_eq!(
        peer.dispatch.dispatched_calls(),
        0,
        "store failure fails closed"
    );

    let db = rusqlite::Connection::open(peer.harness.root.join("store.db")).unwrap();
    {
        let mut audit = db
            .prepare(
                "SELECT detail FROM fed_audit WHERE peer_fingerprint = ?1 AND seq IN (1, 2) ORDER BY seq",
            )
            .unwrap();
        let details = audit
            .query_map([key.fingerprint()], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(details.len(), 2);
        for detail in details {
            let detail: serde_json::Value = serde_json::from_str(&detail).unwrap();
            assert_eq!(detail["code"], "fed_not_exposed");
            assert!(detail.get("reason").is_none());
        }
    }
    drop(db);
    peer.cleanup();
}

pub(crate) async fn desktop_held_vault_exchanges() -> serde_json::Value {
    let (mut peer, _events) = vault_peer_with_hold(DeviceClass::App, false, false).await;
    let request = serde_json::json!({"method": "secret.list", "params": {}}).to_string();
    let held = peer.call_bytes(1, request.as_bytes().to_vec()).await;
    assert_refused(&held);
    assert_eq!(peer.dispatch.dispatched_calls(), 0);

    let key = peer.harness.peer_public;
    let store = &peer.harness.store;
    let generation = store.remote_pair_vault_hold(key).unwrap().unwrap();
    assert!(store.remote_pair_vault_hold_clear(key, generation).unwrap());
    let cleared = peer.call_bytes(2, request.as_bytes().to_vec()).await;
    assert_eq!(cleared.kind, "response");
    assert_eq!(cleared.body, b"vault reply");
    assert_eq!(peer.dispatch.dispatched_calls(), 1);
    peer.cleanup();
    serde_json::json!({
        "module": "claustrum",
        "held": {"request": request, "reply": String::from_utf8(held.body).unwrap()},
        "cleared": {"request": request, "reply": String::from_utf8(cleared.body).unwrap()},
    })
}

#[tokio::test]
async fn phone_vault_unlisted_operation_refused_before_dispatch() {
    let mut peer = VaultPeer::new(Some(DeviceClass::Phone), true).await;
    assert_refused(&peer.call(1, "secret.read").await);
    assert_eq!(peer.dispatch.dispatched_calls(), 0);
    peer.cleanup();
}

#[tokio::test]
async fn phone_vault_requires_profile_exposure() {
    let mut peer = VaultPeer::new(Some(DeviceClass::Phone), false).await;
    // Another vault entry makes this a known module, but does not expose deposit.
    peer.harness.admission.lock_state().static_expose = vec![ExposeEntry::Operation {
        module: "claustrum".into(),
        operation: "secret.list".into(),
    }]
    .into();
    assert_refused(&peer.call(1, "secret.deposit").await);
    assert_eq!(peer.dispatch.dispatched_calls(), 0);
    peer.cleanup();
}

#[tokio::test]
async fn phone_vault_reclassification_refuses_next_call_on_same_session() {
    let mut peer = VaultPeer::new(Some(DeviceClass::Phone), true).await;
    assert_eq!(peer.call(1, "secret.deposit").await.body, b"vault reply");
    peer.harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::Sim);
    assert_refused(&peer.call(2, "secret.deposit").await);
    assert_eq!(peer.dispatch.dispatched_calls(), 1);
    peer.cleanup();
}

fn build_classes(peer: &VaultPeer) -> Vec<Option<String>> {
    peer.dispatch
        .dispatched_identities()
        .iter()
        .map(|identity| identity.build_class.clone())
        .collect()
}

/// A verified release-build phone stamps `build_class: production` on the
/// bind its calls open with (fed-wire §3.6.1); the same phone unverified
/// stamps nothing. The class check below is load-bearing: without it a
/// verified sim or computer would stamp a production claim too.
///
/// MUTATION: drop the `fed-phone:` harness gate in `peer_bind_identity` and
/// the verified sim and computer cases below fail.
#[tokio::test]
async fn release_build_stamp_needs_a_verified_phone() {
    for (class, verified, expected) in [
        (
            Some(DeviceClass::Phone),
            true,
            Some("production".to_string()),
        ),
        (Some(DeviceClass::Phone), false, None),
        (Some(DeviceClass::Sim), true, None),
        (Some(DeviceClass::App), true, None),
        (Some(DeviceClass::Sim), false, None),
        (Some(DeviceClass::Computer), true, None),
        (Some(DeviceClass::Computer), false, None),
        (None, true, None),
        (None, false, None),
    ] {
        let flag = Arc::new(ReleaseProof::new(verified));
        let mut peer = VaultPeer::new_with_release_build(class, true, Arc::clone(&flag)).await;
        // A phone whose assertion failed never sets the flag: it binds here
        // exactly like a phone that never sent one.
        let operation = if class.is_some_and(DeviceClass::is_vault_approver) {
            "secret.deposit"
        } else {
            // Other classes are refused before dispatch; drive the bind
            // through the identity directly instead.
            let identity = peer_bind_identity(
                &peer.session.peer,
                Arc::clone(&peer.harness.admission),
                Arc::clone(&flag),
            )();
            assert_eq!(
                identity.build_class, expected,
                "{class:?} verified={verified}"
            );
            peer.cleanup();
            continue;
        };
        assert_eq!(peer.call(1, operation).await.body, b"vault reply");
        assert_eq!(
            build_classes(&peer),
            [expected],
            "{class:?} verified={verified}"
        );
        peer.cleanup();
    }
}

/// Flipping the session's mark mid-session changes the bind the next call
/// opens with, in both directions; the harness stamp itself never changes.
#[tokio::test]
async fn flipping_release_build_changes_the_next_bind() {
    let mut peer = VaultPeer::new_with_release_build(
        Some(DeviceClass::Phone),
        true,
        Arc::new(ReleaseProof::new(false)),
    )
    .await;
    assert_eq!(peer.call(1, "secret.deposit").await.body, b"vault reply");
    peer.release_build.store(true, Ordering::SeqCst);
    assert_eq!(peer.call(2, "secret.deposit").await.body, b"vault reply");
    peer.release_build.store(false, Ordering::SeqCst);
    assert_eq!(peer.call(3, "secret.deposit").await.body, b"vault reply");
    assert_eq!(
        build_classes(&peer),
        [None, Some("production".to_string()), None],
        "each call binds the session's current mark"
    );
    for identity in peer.dispatch.dispatched_identities() {
        assert_eq!(
            identity.harness,
            format!("fed-phone:{}", peer.harness.peer_public.fingerprint())
        );
    }
    peer.cleanup();
}

/// Watch binds stamp the same claim as call binds: verified phone watches
/// carry it, everything else carries nothing.
#[tokio::test]
async fn release_build_stamp_applies_to_watch_binds() {
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = Some(DeviceClass::Phone);
    harness.admission.lock_state().roster_entry = Some(entry);
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    for verified in [false, true] {
        let flag = Arc::new(ReleaseProof::new(verified));
        let watch = watch_bind_identity(&session.peer, Arc::clone(&harness.admission), flag)();
        assert_eq!(
            watch.build_class,
            verified.then(|| "production".to_string()),
            "verified={verified}"
        );
        assert!(watch.harness.starts_with("fed-phone:"));
        assert!(watch
            .session
            .ends_with(crate::subscription::WATCH_ROUTE_SESSION_SUFFIX));
    }
    drop(session);
    harness.cleanup();
}

/// The idle-route close releases every bind a watch route opened with: the
/// SDK keys its managed routes without `build_class`, so a route verified
/// after opening keeps the old bind until callosum closes it, and both binds
/// must be released.
#[tokio::test]
async fn watch_route_close_releases_both_build_class_binds() {
    use crate::subscription::{PeerWatchRoutes, WatchRoutes};
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = Some(DeviceClass::Phone);
    harness.admission.lock_state().roster_entry = Some(entry);
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    let flag = Arc::new(ReleaseProof::new(false));
    let routes = PeerWatchRoutes::new(
        ConsumerDispatchShared::disconnected(),
        watch_bind_identity(
            &session.peer,
            Arc::clone(&harness.admission),
            Arc::clone(&flag),
        ),
    );
    const MODULE: &str = "quota";
    // A failed open still records the route to release. Repeated subscribes
    // with one bind count as one route, not one per attempt.
    assert!(routes
        .subscribe(MODULE, "watch", vec![], None)
        .await
        .is_err());
    assert!(routes
        .subscribe(MODULE, "watch", vec![], None)
        .await
        .is_err());
    flag.store(true, Ordering::SeqCst);
    assert!(routes
        .subscribe(MODULE, "watch", vec![], None)
        .await
        .is_err());
    let identities = routes.opened_identities(MODULE);
    assert_eq!(
        identities
            .iter()
            .map(|identity| identity.build_class.clone())
            .collect::<Vec<_>>(),
        [None, Some("production".to_string())],
        "both binds are retained for release"
    );
    routes.close_route(MODULE).await;
    assert!(routes.opened_identities(MODULE).is_empty());
    drop(session);
    harness.cleanup();
}

/// Through a real SDK consumer against the scripted daemon: the first call
/// opens a route with no class, and flipping the session's mark closes that
/// route and reopens with `build_class: production` — the second call
/// travels on the new route, not the old one. The SDK keys its managed
/// routes without the class, so without the close the second route.open
/// would never happen.
#[tokio::test]
async fn verified_phone_call_rebinds_its_route_on_the_wire() {
    use crate::forwarder::{CallSurfaceKind, DispatchOutcome, LocalDispatch};
    use crate::subc::scripted_daemon::{self, ScriptedDaemon, FIRST_ROUTE_CHANNEL, ROUTE_EPOCH};

    async fn next_route_open(
        daemon: &mut scripted_daemon::ScriptedDaemon,
    ) -> (subc_protocol::BindIdentity, u64) {
        let open = daemon.next_of(subc_protocol::FrameType::Request).await;
        assert_eq!(
            open.header.channel, 0,
            "a route opens on the control channel"
        );
        let control: subc_control::ClientControlRequest =
            serde_json::from_slice(&open.body).expect("route.open decodes");
        let subc_control::ClientControlRequest::RouteOpen { identity, .. } = control else {
            panic!("expected route.open, got {control:?}");
        };
        (identity, open.header.corr)
    }

    fn accept_route(daemon: &ScriptedDaemon, corr: u64, channel: u16) {
        daemon.send(scripted_daemon::reply(
            subc_protocol::FrameType::Response,
            0,
            0,
            corr,
            serde_json::to_vec(&subc_control::ClientControlResponse::RouteOpen {
                route_channel: channel,
                route_epoch: ROUTE_EPOCH,
                request_window: None,
                watch_window: None,
            })
            .expect("route.open acceptance serializes"),
        ));
    }

    let (consumer, mut daemon) =
        scripted_daemon::start_with_manual_route_opens("build-class-rebind").await;
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = Some(DeviceClass::Phone);
    harness.admission.lock_state().roster_entry = Some(entry);
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    let release_build = Arc::new(ReleaseProof::new(false));
    let dispatch = Arc::new(PeerDispatch::with_identity_provider(
        Arc::clone(&consumer),
        peer_bind_identity(
            &session.peer,
            Arc::clone(&harness.admission),
            Arc::clone(&release_build),
        ),
    ));
    let effect = |seq| fed_core::frame::EffectRef {
        incarnation: "build-class".to_string(),
        seq,
    };
    let body = || br#"{"method":"q","params":{}}"#.to_vec();

    // The unverified call binds no class.
    let pending = {
        let dispatch = Arc::clone(&dispatch);
        tokio::spawn(async move {
            LocalDispatch::call(
                &*dispatch,
                &effect(1),
                "quota",
                CallSurfaceKind::Management,
                body(),
                false,
            )
            .await
        })
    };
    let (identity, corr) = next_route_open(&mut daemon).await;
    assert!(identity.harness.starts_with("fed-phone:"));
    assert_eq!(identity.build_class, None);
    accept_route(&daemon, corr, FIRST_ROUTE_CHANNEL);
    let request = daemon.next_of(subc_protocol::FrameType::Request).await;
    assert_eq!(request.header.channel, FIRST_ROUTE_CHANNEL);
    daemon.send(scripted_daemon::reply(
        subc_protocol::FrameType::Response,
        request.header.channel,
        request.header.epoch,
        request.header.corr,
        b"{}".to_vec(),
    ));
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(30), pending)
            .await
            .expect("the first call completes")
            .expect("the call task runs"),
        DispatchOutcome::Response { .. }
    ));

    // Verifying closes that route and reopens with the production claim.
    release_build.store(true, Ordering::SeqCst);
    let pending = {
        let dispatch = Arc::clone(&dispatch);
        tokio::spawn(async move {
            LocalDispatch::call(
                &*dispatch,
                &effect(2),
                "quota",
                CallSurfaceKind::Management,
                body(),
                false,
            )
            .await
        })
    };
    let goodbye = daemon.next_of(subc_protocol::FrameType::Goodbye).await;
    assert_eq!(
        goodbye.header.channel, FIRST_ROUTE_CHANNEL,
        "the stale route is closed before the rebind"
    );
    let (identity, corr) = next_route_open(&mut daemon).await;
    assert_eq!(identity.build_class, Some("production".to_string()));
    let rebound = FIRST_ROUTE_CHANNEL + 1;
    accept_route(&daemon, corr, rebound);
    let request = daemon.next_of(subc_protocol::FrameType::Request).await;
    assert_eq!(
        request.header.channel, rebound,
        "the verified call travels on the rebound route"
    );
    daemon.send(scripted_daemon::reply(
        subc_protocol::FrameType::Response,
        request.header.channel,
        request.header.epoch,
        request.header.corr,
        b"{}".to_vec(),
    ));
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(30), pending)
            .await
            .expect("the rebound call completes")
            .expect("the call task runs"),
        DispatchOutcome::Response { .. }
    ));
    drop(session);
    harness.cleanup();
}

/// A share call alongside a verified app session opens its own route: the
/// share bind carries the share suffix and no class, the app's route is
/// never closed under its in-flight call, and the app's next call reuses
/// its route with no reopen. Without the suffix the two share one managed-
/// route key, so the share's bind (no class) closes the app's verified
/// route and the app's next call closes the share's back.
#[tokio::test]
async fn share_call_leaves_the_verified_app_route_alone() {
    use crate::forwarder::{CallSurfaceKind, DispatchOutcome, LocalDispatch};
    use crate::subc::scripted_daemon::{self, ScriptedDaemon, FIRST_ROUTE_CHANNEL, ROUTE_EPOCH};

    async fn next_app_or_share_open(
        daemon: &mut scripted_daemon::ScriptedDaemon,
    ) -> (subc_protocol::BindIdentity, u64) {
        // The share must open its own route: the next frame is its
        // route.open, not a GOODBYE closing the app's route.
        let frame = daemon
            .next_of_any(&[
                subc_protocol::FrameType::Goodbye,
                subc_protocol::FrameType::Request,
            ])
            .await;
        assert_eq!(
            frame.header.ty,
            subc_protocol::FrameType::Request,
            "the share call opens its own route instead of closing the app's"
        );
        assert_eq!(frame.header.channel, 0);
        let control: subc_control::ClientControlRequest =
            serde_json::from_slice(&frame.body).expect("route.open decodes");
        let subc_control::ClientControlRequest::RouteOpen { identity, .. } = control else {
            panic!("expected route.open, got {control:?}");
        };
        (identity, frame.header.corr)
    }

    fn accept_route(daemon: &ScriptedDaemon, corr: u64, channel: u16) {
        daemon.send(scripted_daemon::reply(
            subc_protocol::FrameType::Response,
            0,
            0,
            corr,
            serde_json::to_vec(&subc_control::ClientControlResponse::RouteOpen {
                route_channel: channel,
                route_epoch: ROUTE_EPOCH,
                request_window: None,
                watch_window: None,
            })
            .expect("route.open acceptance serializes"),
        ));
    }

    let (consumer, mut daemon) =
        scripted_daemon::start_with_manual_route_opens("share-app-coexist").await;
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = Some(DeviceClass::Phone);
    harness.admission.lock_state().roster_entry = Some(entry);
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    let app = Arc::new(PeerDispatch::with_identity_provider(
        Arc::clone(&consumer),
        peer_bind_identity(
            &session.peer,
            Arc::clone(&harness.admission),
            Arc::new(ReleaseProof::new(true)),
        ),
    ));
    let share = Arc::new(PeerDispatch::with_identity_provider(
        Arc::clone(&consumer),
        share_bind_identity(&session.peer, Arc::clone(&harness.admission)),
    ));
    let app_session = peer_bind_identity(
        &session.peer,
        Arc::clone(&harness.admission),
        Arc::new(ReleaseProof::new(true)),
    )()
    .session;
    let effect = |tag: &str, seq| fed_core::frame::EffectRef {
        incarnation: tag.to_string(),
        seq,
    };
    let body = || br#"{"method":"q","params":{}}"#.to_vec();
    // The verified app call opens its route first; its reply is held so the
    // call is still in flight when the share call arrives.
    let app_call = {
        let app = Arc::clone(&app);
        tokio::spawn(async move {
            LocalDispatch::call(
                &*app,
                &effect("app", 1),
                "quota",
                CallSurfaceKind::Management,
                body(),
                false,
            )
            .await
        })
    };
    let open = daemon.next_of(subc_protocol::FrameType::Request).await;
    assert_eq!(open.header.channel, 0);
    let control: subc_control::ClientControlRequest =
        serde_json::from_slice(&open.body).expect("route.open decodes");
    let subc_control::ClientControlRequest::RouteOpen { identity, .. } = control else {
        panic!("expected route.open, got {control:?}");
    };
    assert_eq!(identity.session, app_session);
    assert_eq!(identity.build_class, Some("production".to_string()));
    accept_route(&daemon, open.header.corr, FIRST_ROUTE_CHANNEL);
    let app_request = daemon.next_of(subc_protocol::FrameType::Request).await;
    assert_eq!(app_request.header.channel, FIRST_ROUTE_CHANNEL);

    // The share call rides its own route, class-free.
    let share_call = {
        let share = Arc::clone(&share);
        tokio::spawn(async move {
            LocalDispatch::call(
                &*share,
                &effect("share", 1),
                "quota",
                CallSurfaceKind::Management,
                body(),
                false,
            )
            .await
        })
    };
    let (identity, corr) = next_app_or_share_open(&mut daemon).await;
    assert_eq!(identity.build_class, None);
    assert_eq!(
        identity.session,
        format!(
            "{app_session}{}",
            crate::subscription::SHARE_ROUTE_SESSION_SUFFIX
        )
    );
    let share_channel = FIRST_ROUTE_CHANNEL + 1;
    accept_route(&daemon, corr, share_channel);
    let share_request = daemon.next_of(subc_protocol::FrameType::Request).await;
    assert_eq!(share_request.header.channel, share_channel);
    daemon.send(scripted_daemon::reply(
        subc_protocol::FrameType::Response,
        share_request.header.channel,
        share_request.header.epoch,
        share_request.header.corr,
        b"{}".to_vec(),
    ));
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(30), share_call)
            .await
            .expect("the share call completes")
            .expect("the call task runs"),
        DispatchOutcome::Response { .. }
    ));
    // The app call held through the share still completes on its own route.
    daemon.send(scripted_daemon::reply(
        subc_protocol::FrameType::Response,
        app_request.header.channel,
        app_request.header.epoch,
        app_request.header.corr,
        b"{}".to_vec(),
    ));
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(30), app_call)
            .await
            .expect("the in-flight app call completes")
            .expect("the call task runs"),
        DispatchOutcome::Response { .. }
    ));

    // And the app's route survived: the next app call reuses it with no
    // reopen — a route.open would arrive on channel 0 instead.
    let app_call = {
        let app = Arc::clone(&app);
        tokio::spawn(async move {
            LocalDispatch::call(
                &*app,
                &effect("app", 2),
                "quota",
                CallSurfaceKind::Management,
                body(),
                false,
            )
            .await
        })
    };
    let reuse = daemon.next_of(subc_protocol::FrameType::Request).await;
    assert_eq!(
        reuse.header.channel, FIRST_ROUTE_CHANNEL,
        "the app's next call reuses its route with no reopen"
    );
    daemon.send(scripted_daemon::reply(
        subc_protocol::FrameType::Response,
        reuse.header.channel,
        reuse.header.epoch,
        reuse.header.corr,
        b"{}".to_vec(),
    ));
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(30), app_call)
            .await
            .expect("the next app call completes")
            .expect("the call task runs"),
        DispatchOutcome::Response { .. }
    ));
    drop(session);
    harness.cleanup();
}

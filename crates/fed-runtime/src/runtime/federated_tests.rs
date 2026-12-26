use super::*;
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};

#[test]
fn federated_scope_stamps_app_as_a_distinct_peer_class() {
    let attributes = FederatedAttributes::new(
        federated_class(Some(DeviceClass::App)),
        "ab".repeat(16),
        "incarnation:1".into(),
        "Desktop".into(),
    );
    let body = serde_json::to_value(attributes).unwrap();
    assert_eq!(body["peer_class"], "app");
    assert!(body.get("origin_principal").is_none());
}

#[test]
fn federated_scope_initialization_logs_unavailable_daemon_and_errors() {
    use crate::rdv_control::{install_test_logger, test_records_since};
    let mark = install_test_logger();
    finish_federated_scope_initialization(Ok(false), Some("0.20.157")).unwrap();
    finish_federated_scope_initialization(Ok(false), None).unwrap();
    let error = "scope diagnostic test: server.describe timed out";
    assert_eq!(
        finish_federated_scope_initialization(Err(error.into()), None),
        Err(error.into())
    );
    let records = test_records_since(mark);
    for version in ["0.20.157", "unknown"] {
        let expected = format!("federated scopes are unavailable: the daemon does not advertise scope-federated/v1; on-behalf-v1 won't be offered daemon_version={version}");
        let matching: Vec<_> = records.iter().filter(|r| r.message == expected).collect();
        assert_eq!(matching.len(), 1, "{records:?}");
        assert_eq!(matching[0].level, tracing::Level::INFO);
        assert_eq!(matching[0].target, "runtime");
    }
    let matching: Vec<_> = records
        .iter()
        .filter(|r| r.message == format!("federated scope initialization failed error={error:?}"))
        .collect();
    assert_eq!(matching.len(), 1, "{records:?}");
    assert_eq!(matching[0].level, tracing::Level::WARN);
    assert_eq!(matching[0].target, "runtime");

    let mark = install_test_logger();
    finish_federated_scope_initialization(Ok(true), Some("supported-test-daemon")).unwrap();
    assert!(!test_records_since(mark)
        .iter()
        .any(|r| r.message.contains("supported-test-daemon")));
}

#[tokio::test]
async fn ordinary_claim_scopes_share_budget_and_keep_legacy_fallback() {
    let (mut scopes, mut harness, directory) = scope_test_manager("ordinary-claim-budget").await;
    let control = Arc::new(ScriptedScopeControl::default());
    Arc::get_mut(&mut scopes).unwrap().handle = control.clone();
    let peer = seed_scope_test_peer(&scopes, &directory);
    scopes.providers.write().unwrap().insert(
        "stub".into(),
        opted_in(Principal::Reserved {
            module_id: "stub".into(),
        }),
    );
    seed_scope_test_base(&scopes, &control, peer, None).await;
    let claim = serde_json::json!({"kind":"agent", "agent_id":"sage"});
    let identity = subc_protocol::BindIdentity::new("fed-computer:peer", "fed");
    let ordinary = scopes
        .prepare_claim(
            peer,
            "stub",
            CallSurfaceKind::Tool,
            identity.clone(),
            Some(&claim),
            None,
            64,
            32,
            None,
        )
        .await
        .unwrap();
    let second_claim = serde_json::json!({"kind":"agent", "agent_id":"reed"});
    let full = scopes
        .prepare_claim(
            peer,
            "stub",
            CallSurfaceKind::Tool,
            identity.clone(),
            Some(&second_claim),
            None,
            1,
            32,
            None,
        )
        .await;
    assert!(
        matches!(full, Err("fed_busy")),
        "ordinary scopes share the per-peer budget"
    );
    let second = scopes
        .prepare_claim(
            peer,
            "stub",
            CallSurfaceKind::Tool,
            identity.clone(),
            Some(&second_claim),
            None,
            64,
            32,
            None,
        )
        .await
        .unwrap();
    assert_ne!(ordinary.selector, second.selector);
    {
        let state = scopes.state.lock().unwrap();
        assert_eq!(state.claims.len(), 2);
        assert_eq!(state.claim_creations.len(), 2);
        assert_eq!(state.routes.len(), 2);
        for prepared in [&ordinary, &second] {
            let selected = prepared.selector.as_ref().unwrap();
            let record = state
                .claims
                .values()
                .find(|scope| scope.record.scope_ref == selected.scope_ref)
                .unwrap();
            let attributes = record.record.attributes.federated.as_ref().unwrap();
            assert!(attributes.stamp_required);
            assert!(attributes.remote_claim.is_some());
            assert_eq!(record.record.carriers.len(), 1);
        }
    }
    scopes.providers.write().unwrap().clear();
    assert!(scopes
        .prepare_claim(
            peer,
            "stub",
            CallSurfaceKind::Tool,
            identity.clone(),
            Some(&claim),
            None,
            64,
            32,
            None,
        )
        .await
        .unwrap()
        .selector
        .is_none());
    drop(ordinary);
    drop(second);
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

fn opted_in(principal: Principal) -> crate::subc::FederatedProviderRegistration {
    crate::subc::FederatedProviderRegistration {
        declares_federated: true,
        principal: Some(principal),
        incarnation: None,
        spawn: None,
    }
}

fn attributes() -> FederatedAttributes {
    FederatedAttributes::new(
        FederatedPeerClass::Phone,
        "ab".repeat(16),
        "store:7".into(),
        "Roster name".into(),
    )
}

#[test]
fn base_record_has_only_roster_facts_and_no_claim_or_local_authority() {
    let record = base_record(attributes(), 3);
    let value = serde_json::to_value(record).unwrap();
    assert_eq!(
        value,
        serde_json::json!({
            "ref": format!("fed-base:{}:store:7", "ab".repeat(16)),
            "scope_epoch": 3,
            "kind": "federated",
            "attributes": {"federated": {
                "peer_class": "phone", "peer_fingerprint": "ab".repeat(16),
                "pairing_id": "store:7", "peer_name": "Roster name"
            }}
        })
    );
}

#[test]
fn epochs_persist_and_each_roster_fact_or_verification_transition_advances() {
    let directory = std::env::temp_dir().join(format!("federated-epochs-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let descriptor = StorageDescriptor {
        module_id: "federated-epochs-test".into(),
        storage_namespace: "default".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: directory.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let peer = DeviceKeypair::generate().unwrap().public();
    let other = DeviceKeypair::generate().unwrap().public();
    let store = FedStore::open(&descriptor).unwrap();
    let mut facts = attributes();
    let epoch = |store: &FedStore, peer, facts: &FederatedAttributes, verified| {
        store
            .federated_scope_epoch(peer, &scope_facts(facts, verified).unwrap())
            .unwrap()
    };
    let started = unix_now_ms();
    let first = epoch(&store, peer, &facts, true);
    assert!(first >= started, "a copy from earlier can't name it");
    assert_eq!(epoch(&store, peer, &facts, true), first);
    facts.peer_class = FederatedPeerClass::Sim;
    let mut last = epoch(&store, peer, &facts, true);
    assert!(last > first);
    for verified in [false, true] {
        let next = epoch(&store, peer, &facts, verified);
        assert!(next > last);
        last = next;
    }
    facts.peer_name = "Renamed locally".into();
    let renamed = epoch(&store, peer, &facts, true);
    assert!(renamed > last);
    let others = epoch(&store, other, &facts, true);
    assert_eq!(epoch(&store, other, &facts, true), others);
    drop(store);
    let store = FedStore::open(&descriptor).unwrap();
    assert_eq!(epoch(&store, peer, &facts, true), renamed);
    // The service refused it, though the facts are the same.
    let raised = store
        .federated_scope_epoch_after_refusal(peer, &scope_facts(&facts, true).unwrap())
        .unwrap();
    assert!(raised > renamed);
    assert_eq!(epoch(&store, peer, &facts, true), raised);
    facts.pairing_id = "store:8".into();
    assert!(epoch(&store, peer, &facts, true) > raised);
    drop(store);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn rename_waits_for_outstanding_mutation_and_blocks_new_dispatch() {
    let admission = PeerAdmission::new();
    let outstanding = admission.begin_scope_dispatch().unwrap();
    let pause = RenamePause::start(Arc::clone(&admission));
    assert!(
        admission.begin_scope_dispatch().is_none(),
        "rename must fence new dispatches"
    );
    assert!(
        !pause.quiescent(),
        "outstanding mutation must retain its old name"
    );
    drop(outstanding);
    assert!(
        pause.quiescent(),
        "mutation completion must unblock its rename"
    );
    assert!(
        admission.begin_scope_dispatch().is_none(),
        "fence must span scope.apply"
    );
    drop(pause);
    assert!(admission.begin_scope_dispatch().is_some());
}

#[test]
fn abandoned_rename_releases_admission_fence() {
    let admission = PeerAdmission::new();
    let outstanding = admission.begin_scope_dispatch().unwrap();
    drop(RenamePause::start(Arc::clone(&admission)));
    assert!(!admission.lock_state().scope_rename_pending);
    drop(outstanding);
    assert!(admission.begin_scope_dispatch().is_some());
}

/// A call refused because of the pending rename never used the old scope,
/// but its frame-level dispatch guard rides with the refusal to the wire,
/// through the audit queue. That guard must not hold the rename, or a peer
/// that keeps calling could defer its own rename indefinitely. The membership
/// drain still counts it.
#[test]
fn a_frame_guard_that_never_used_the_scope_does_not_hold_a_rename() {
    let admission = PeerAdmission::new();
    admission.lock_state().rotating = true;
    let frame = admission
        .hold_rotating_inbound_dispatch()
        .expect("a rotating admission holds a frame-level guard");
    admission.lock_state().rotating = false;
    let pause = RenamePause::start(Arc::clone(&admission));
    assert!(admission.begin_scope_dispatch().is_none());
    assert!(
        pause.quiescent(),
        "a guard that never used the scope held the rename"
    );
    assert_eq!(
        admission.inbound_dispatches(),
        1,
        "the membership drain still counts the frame-level guard"
    );
    drop(pause);
    drop(frame);
    assert_eq!(admission.inbound_dispatches(), 0);
}

#[test]
fn unsafe_registry_name_and_refused_record_are_isolated_to_their_peers() {
    let first = DeviceKeypair::generate().unwrap().public();
    let second = DeviceKeypair::generate().unwrap().public();
    let refused = DeviceKeypair::generate().unwrap().public();
    let invalid = DeviceKeypair::generate().unwrap().public();
    let raw_registry_name = format!("\n{}\u{200b}\t", "界".repeat(90));
    let mut state = ScopeState::default();
    let mut bases = HashMap::new();
    for (peer, name) in [
        (first, raw_registry_name),
        (second, "Healthy peer".into()),
        (refused, "Refused peer".into()),
    ] {
        let mut facts = attributes();
        facts.peer_fingerprint = peer.fingerprint();
        facts.peer_name = safe_peer_name(Some(&name), peer);
        assert!(peer_attributes_valid(&mut state, peer, &facts));
        bases.insert(
            peer,
            BaseScope {
                record: base_record(facts, 2),
                trusted: true,
            },
        );
    }
    assert_eq!(
        bases[&first]
            .record
            .attributes
            .federated
            .as_ref()
            .unwrap()
            .peer_name,
        "界".repeat(80)
    );
    assert_eq!(
        safe_peer_name(Some(&"\n\u{200b}\t".into()), first),
        first.fingerprint()
    );
    let mut bad = attributes();
    bad.peer_fingerprint = "not a fingerprint".into();
    assert!(!peer_attributes_valid(&mut state, invalid, &bad));
    assert!(state.failures.contains_key(&invalid));
    let mut previous = bases[&refused].clone();
    previous.record.scope_epoch = 1;
    state.bases.insert(refused, previous);
    let upsert: Vec<_> = bases.values().map(|base| base.record.clone()).collect();
    let results: Vec<ScopeRecordResult> = upsert.iter().map(|record| {
        let reject = record.scope_ref == bases[&refused].record.scope_ref;
            serde_json::from_value(serde_json::json!({"ref":record.scope_ref,"scope_epoch":2,
            "outcome":if reject {"refused"} else {"created"},"code":if reject {Some("invalid_attributes")} else {None}})).unwrap()
    }).collect();
    let end = isolate_refused_records(&mut state, &mut bases, &upsert, &results)
        .expect("one refused peer must not stop reconciliation");
    assert_eq!(bases.len(), 2);
    assert!(bases.contains_key(&first));
    assert!(bases.contains_key(&second));
    assert!(!bases.contains_key(&refused));
    assert_eq!(end.len(), 2);
    assert_eq!(end[0].scope_epoch, 2);
    assert_eq!(
        end[1].scope_epoch, 1,
        "refused replacement must end the old epoch"
    );
    assert_eq!(
        end[0].scope_ref,
        upsert
            .iter()
            .find(|record| record
                .attributes
                .federated
                .as_ref()
                .unwrap()
                .peer_fingerprint
                == refused.fingerprint())
            .unwrap()
            .scope_ref
    );
    assert!(state.failures.contains_key(&refused));
    assert!(
        isolate_refused_records(&mut state, &mut bases, &upsert, &results[..2]).is_err(),
        "a malformed reply is still fatal"
    );
}

fn budget_claim(reference: &str, now: tokio::time::Instant, pinned: bool) -> ClaimScope {
    let activity = ClaimActivity::new(now);
    if pinned {
        activity.pins.store(1, Ordering::SeqCst);
    }
    ClaimScope {
        record: ScopeRecord::new(reference, 1, ScopeKind::Federated),
        activity,
        label_unknown: false,
    }
}

#[test]
fn claims_budget_pinned_peer_has_no_fallback_and_idle_scope_is_lru() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let mut state = ScopeState::default();
    let now = tokio::time::Instant::now();
    for index in 0..64 {
        state.claims.insert(
            (peer, index.to_string()),
            budget_claim(&index.to_string(), now, true),
        );
    }
    assert_eq!(state.claim_victim(peer, 64), Err(()));
    assert_eq!(state.claims.len(), 64);
    state
        .claims
        .get(&(peer, "0".into()))
        .unwrap()
        .activity
        .pins
        .store(0, Ordering::SeqCst);
    assert_eq!(state.claim_victim(peer, 64), Ok(Some((peer, "0".into()))));
    assert_eq!(state.claim_victim(peer, 1), Ok(Some((peer, "0".into()))));
}

#[test]
fn claims_stack_cap_evicts_another_peers_idle_scope_for_a_quiet_peer() {
    let mut state = ScopeState::default();
    let now = tokio::time::Instant::now();
    let mut oldest = None;
    for peer_index in 0..32 {
        let peer = DeviceKeypair::generate().unwrap().public();
        state.bases.insert(
            peer,
            BaseScope {
                record: base_record(attributes(), 1),
                trusted: true,
            },
        );
        for claim_index in 0..63 {
            let key = (peer, claim_index.to_string());
            let scope = budget_claim(
                &format!("{peer_index}:{claim_index}"),
                now + Duration::from_secs(peer_index * 63 + claim_index),
                false,
            );
            if oldest.is_none() {
                oldest = Some(key.clone());
            }
            state.claims.insert(key, scope);
        }
    }
    assert_eq!(state.bases.len() + state.claims.len(), 2048);
    let quiet = DeviceKeypair::generate().unwrap().public();
    assert_eq!(state.claim_victim(quiet, 64), Ok(oldest));
}

#[tokio::test(start_paused = true)]
async fn claims_route_credit_counts_binding_and_draining_until_provider_close_bound() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let mut state = ScopeState::default();
    let now = tokio::time::Instant::now();
    for index in 0..256 {
        let activity = ClaimActivity::new(now);
        activity.pins.store(1, Ordering::SeqCst);
        state.routes.push(ClaimRoute {
            peer,
            module: format!("module-{index}"),
            surface: CallSurfaceKind::Tool,
            watch: false,
            target_pin: None,
            selector: Some(ScopeSelector::new(
                Principal::Reserved {
                    module_id: "callosum".into(),
                },
                "base",
                Some(1),
            )),
            identity: subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
            activity,
            closed_at: None,
            close_task: None,
        });
    }
    assert_eq!(
        state.route_victim(peer),
        Err(()),
        "the 257th bind has no credit"
    );
    state.routes[0].activity.pins.store(0, Ordering::SeqCst);
    assert_eq!(state.route_victim(peer), Ok(Some(0)));
    state.routes[0].closed_at = Some(now);
    assert_eq!(
        state.route_victim(peer),
        Err(()),
        "draining routes keep their credit"
    );
    tokio::time::advance(Duration::from_secs(29)).await;
    assert!(!release_after_close(tokio::time::Instant::now(), now));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(release_after_close(tokio::time::Instant::now(), now));
}

#[tokio::test(start_paused = true)]
async fn claims_idle_activity_starts_when_the_last_inflight_call_finishes() {
    let activity = ClaimActivity::new(tokio::time::Instant::now());
    activity.pins.store(2, Ordering::SeqCst);
    let changed = Arc::new(tokio::sync::Notify::new());
    let first = ClaimLease(vec![Arc::clone(&activity)], Arc::clone(&changed));
    let last = ClaimLease(vec![Arc::clone(&activity)], changed);
    let created = activity.last_used();
    tokio::time::advance(Duration::from_secs(120)).await;
    drop(first);
    assert_eq!(activity.last_used(), created);
    drop(last);
    assert_eq!(activity.last_used(), tokio::time::Instant::now());
    assert_eq!(activity.pins.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn claims_creation_rate_limits_only_new_scopes_not_repeated_polling() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let other = DeviceKeypair::generate().unwrap().public();
    let mut state = ScopeState::default();
    let now = tokio::time::Instant::now();
    let key = (peer, "sage".into());
    state
        .claims
        .insert(key.clone(), budget_claim("stable-claim-ref", now, false));
    for _ in 0..60 {
        state.claim_creations.push_back((now, peer));
    }
    assert_eq!(
        state.needs_claim_creation(&(peer, "new".into()), now),
        Err(())
    );
    assert_eq!(
        state.needs_claim_creation(&(other, "new".into()), now),
        Ok(true)
    );
    for _ in 0..540 {
        state.claim_creations.push_back((now, other));
    }
    assert_eq!(
        state.needs_claim_creation(&(other, "new".into()), now),
        Err(())
    );
    for _ in 0..10 {
        tokio::time::advance(Duration::from_secs(300)).await;
        assert_eq!(
            state.needs_claim_creation(&key, tokio::time::Instant::now()),
            Ok(false)
        );
        assert_eq!(state.claims[&key].record.scope_ref, "stable-claim-ref");
        assert_eq!(state.claim_creations.len(), 600);
    }
    tokio::time::advance(Duration::from_secs(600)).await;
    assert_eq!(
        state.needs_claim_creation(&(peer, "new".into()), tokio::time::Instant::now()),
        Ok(true)
    );
}

#[test]
fn claims_module_windows_sum_scopes_but_keep_surfaces_and_watch_caps_separate() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let owner = Principal::Reserved {
        module_id: "callosum".into(),
    };
    let mut state = ScopeState::default();
    for (reference, surface, watch, pins) in [
        ("base", CallSurfaceKind::Tool, false, 1),
        ("claim", CallSurfaceKind::Tool, false, 2),
        ("base", CallSurfaceKind::Management, false, 3),
        ("claim", CallSurfaceKind::Management, false, 4),
        ("base", CallSurfaceKind::Management, true, 24),
    ] {
        let activity = ClaimActivity::new(tokio::time::Instant::now());
        activity.pins.store(pins, Ordering::SeqCst);
        state.routes.push(ClaimRoute {
            peer,
            module: "stub".into(),
            surface,
            watch,
            target_pin: None,
            selector: Some(ScopeSelector::new(owner.clone(), reference, Some(1))),
            identity: subc_protocol::BindIdentity::new(
                if watch { "watch" } else { "calls" },
                "fed",
            ),
            activity,
            closed_at: None,
            close_task: None,
        });
    }
    assert_eq!(state.active_calls(peer, "stub", CallSurfaceKind::Tool), 3);
    assert_eq!(
        state.active_calls(peer, "stub", CallSurfaceKind::Management),
        7
    );
    assert_eq!(
        state.routes.len(),
        5,
        "watch and call routes share the route-credit budget"
    );
}

struct ScopeTestHandler;

#[async_trait::async_trait]
impl subc_client_rs::ModuleHandler for ScopeTestHandler {
    async fn handle(
        &self,
        _ctx: subc_client_rs::RequestCtx,
        body: Vec<u8>,
    ) -> subc_client_rs::HandlerOutcome {
        subc_client_rs::HandlerOutcome::Response(body)
    }
}

async fn scope_test_manager(
    tag: &str,
) -> (
    Arc<FederatedScopes>,
    subc_client_rs::test_support::ModuleHarness,
    PathBuf,
) {
    let captured = Arc::new(StdMutex::new(None));
    let handle_slot = Arc::clone(&captured);
    let harness = subc_client_rs::test_support::ModuleHarness::start(
        move |handle| {
            *handle_slot.lock().unwrap() = Some(handle);
            ScopeTestHandler
        },
        [],
    )
    .await;
    let directory = std::env::temp_dir().join(format!("fed-{tag}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let store = Arc::new(
        FedStore::open(&StorageDescriptor {
            module_id: "federated-scope-test".into(),
            storage_namespace: "default".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: directory.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap(),
    );
    let (_, catalog) = tokio::sync::watch::channel(None);
    let scopes = Arc::new(FederatedScopes {
        handle: Arc::new(captured.lock().unwrap().take().unwrap()),
        store,
        roster: RosterAuthority::new(),
        owner: Principal::Reserved {
            module_id: "callosum".into(),
        },
        providers: Arc::default(),
        dispatch: Weak::new(),
        windows: Arc::default(),
        route_changed: Arc::default(),
        shutdown: CancellationToken::new(),
        catalog,
        roster_reads: AtomicU64::new(0),
        fail_next_generation: Default::default(),
        state: StdMutex::new(ScopeState::default()),
        control: Mutex::new(()),
    });
    (scopes, harness, directory)
}

async fn shutdown_eviction_test(
    scopes: Arc<FederatedScopes>,
    harness: &mut subc_client_rs::test_support::ModuleHarness,
    directory: PathBuf,
) {
    // A detached eviction keeps the store open until it sees shutdown.
    // Windows cannot remove the database while any task still owns it.
    let store = Arc::downgrade(&scopes.store);
    scopes.shutdown.cancel();
    drop(scopes);
    harness.shutdown().await;
    let started = std::time::Instant::now();
    while store.strong_count() != 0 {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "a task kept the federated scope test store open"
        );
        tokio::task::yield_now().await;
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn nondeclaring_provider_does_not_consult_pairing_base_or_class() {
    let (scopes, mut harness, directory) = scope_test_manager("legacy-selector").await;
    let unpaired = DeviceKeypair::generate().unwrap().public();
    assert!(scopes.state.lock().unwrap().bases.is_empty());
    assert!(scopes.roster.entry(unpaired).is_none());
    assert!(scopes
        .selector_for_provider(unpaired, "legacy-probe")
        .await
        .unwrap()
        .is_none());
    scopes.providers.write().unwrap().insert(
        "declaring-probe".into(),
        opted_in(Principal::Reserved {
            module_id: "declaring-probe".into(),
        }),
    );
    assert!(
        scopes
            .selector_for_provider(unpaired, "declaring-probe")
            .await
            .is_err(),
        "declaring providers still require a current pairing and base"
    );
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn candidate_only_updates_do_not_read_scope_roster_but_renames_and_revocations_do() {
    let (mut scopes, mut harness, directory) = scope_test_manager("scope-registry-refresh").await;
    let control = Arc::new(ScriptedScopeControl::default());
    Arc::get_mut(&mut scopes).unwrap().handle = control;
    let key = seed_scope_test_peer(&scopes, &directory);
    let keypair = Arc::new(DeviceKeypair::generate().unwrap());
    let mut profile = Profile::parse(
        &serde_json::json!({"peers": [{"name":"peer","public_key_hex":key.to_hex(),"bind_identity":{"session":"fed"}}]}).to_string(),
        keypair.public(),
    ).unwrap();
    let peer = profile.peers.pop().unwrap();
    let shared = Arc::new(Shared::for_test(
        keypair,
        profile,
        Arc::clone(&scopes.store),
        &directory,
    ));
    shared
        .dispatch
        .federated_scopes
        .set(Arc::clone(&scopes))
        .ok()
        .unwrap();
    let runtime = RendezvousRuntime::new(
        Arc::clone(&shared),
        AcceptRouter::new(Arc::clone(&scopes.store)),
    );
    let peer_runtime = runtime.add_peer_runtime(peer, PeerOrigin::RendezvousDiscovered);
    let mut row = RegistryRow {
        x25519_pubkey_hex: key.to_hex(),
        ed25519_pubkey_hex: "22".repeat(32),
        name: "peer".into(),
        platform: "test".into(),
        capabilities: vec![],
        candidates: vec![Candidate {
            kind: CandidateKind::Public,
            provenance: CandidateProvenance::SelfReported,
            addr: Some("8.8.8.9:7841".into()),
            generation: 1.into(),
            observed_at_ms: 10.into(),
            expires_at_ms: 100_000.into(),
        }],
        last_seen_ms: 1.into(),
        online: true,
        reenrolled_after_tombstone: false,
        enrollment_id: String::new(),
        supersession_generation: None,
    };
    let reads = || scopes.roster_reads.load(Ordering::SeqCst);
    runtime.notify_registry_row(&row).await;
    let before = reads();
    assert!(before > 0);
    row.candidates[0].expires_at_ms = 200_000.into();
    runtime.notify_registry_row(&row).await;
    row.candidates[0].addr = Some("8.8.8.10:7841".into());
    runtime.notify_registry_row(&row).await;
    assert_eq!(
        reads(),
        before,
        "candidate-only notifications must not rescan the scope roster"
    );
    row.name = "renamed peer".into();
    assert!(runtime.apply_registry_snapshot(&[row.clone()], 2).await);
    runtime.notify_registry_row(&row).await;
    assert_eq!(
        reads(),
        before + 1,
        "a snapshot must not hide a rename from reconciliation"
    );
    let base_name = scopes.state.lock().unwrap().bases[&key]
        .record
        .attributes
        .federated
        .as_ref()
        .unwrap()
        .peer_name
        .clone();
    assert_eq!(base_name, "renamed peer");
    runtime
        .apply_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: key.to_hex(),
            enrollment_id: "old".into(),
            generation: 3.into(),
            supersession_generation: None,
            issued_at_ms: 3.into(),
        })
        .await;
    assert_eq!(reads(), before + 2, "revocation must still rescan");
    assert!(!scopes.state.lock().unwrap().bases.contains_key(&key));
    drop((peer_runtime, runtime, shared, scopes));
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

/// A registry row that changes a known peer's standing (a tombstone, a
/// cleared tombstone, a new enrollment lineage) rescans the scope roster
/// even when its name is unchanged. Only liveness and routing hints are
/// skipped.
#[tokio::test]
async fn registry_rows_that_change_a_peers_standing_rescan_scopes_with_an_unchanged_name() {
    let (mut scopes, mut harness, directory) = scope_test_manager("scope-registry-standing").await;
    let control = Arc::new(ScriptedScopeControl::default());
    Arc::get_mut(&mut scopes).unwrap().handle = control;
    let key = seed_scope_test_peer(&scopes, &directory);
    let keypair = Arc::new(DeviceKeypair::generate().unwrap());
    let mut profile = Profile::parse(
        &serde_json::json!({"peers": [{"name":"peer","public_key_hex":key.to_hex(),"bind_identity":{"session":"fed"}}]}).to_string(),
        keypair.public(),
    ).unwrap();
    let peer = profile.peers.pop().unwrap();
    let shared = Arc::new(Shared::for_test(
        keypair,
        profile,
        Arc::clone(&scopes.store),
        &directory,
    ));
    shared
        .dispatch
        .federated_scopes
        .set(Arc::clone(&scopes))
        .ok()
        .unwrap();
    let runtime = RendezvousRuntime::new(
        Arc::clone(&shared),
        AcceptRouter::new(Arc::clone(&scopes.store)),
    );
    let peer_runtime = runtime.add_peer_runtime(peer, PeerOrigin::RendezvousDiscovered);
    let mut row = RegistryRow {
        x25519_pubkey_hex: key.to_hex(),
        ed25519_pubkey_hex: "22".repeat(32),
        name: "peer".into(),
        platform: "test".into(),
        capabilities: vec![],
        candidates: vec![],
        last_seen_ms: 1.into(),
        online: true,
        reenrolled_after_tombstone: false,
        enrollment_id: "old".into(),
        supersession_generation: Some(5.into()),
    };
    let reads = || scopes.roster_reads.load(Ordering::SeqCst);
    runtime.apply_registry_row(&row, 1).await.unwrap();
    let mut expected = reads();
    assert!(expected > 0);
    row.last_seen_ms = 2.into();
    row.online = false;
    runtime.apply_registry_row(&row, 2).await.unwrap();
    assert_eq!(reads(), expected, "liveness hints alone do not rescan");
    runtime
        .apply_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: key.to_hex(),
            enrollment_id: "old".into(),
            generation: 3.into(),
            supersession_generation: Some(5.into()),
            issued_at_ms: 3.into(),
        })
        .await;
    expected = reads();
    // The rendezvous re-sends the same row; applying it tombstones the peer.
    runtime.apply_registry_row(&row, 3).await.unwrap();
    assert_eq!(
        reads(),
        expected + 1,
        "a row that tombstones the peer must rescan with an unchanged name"
    );
    drop((peer_runtime, runtime, shared, scopes));
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn provider_opt_in_change_after_placement_does_not_dispatch() {
    use crate::forwarder::{DispatchOutcome, LocalDispatch};

    let (mut scopes, mut harness, directory) =
        scope_test_manager("provider-placement-change").await;
    let control = Arc::new(ScriptedScopeControl::default());
    let shared = ConsumerDispatchShared::disconnected();
    let manager = Arc::get_mut(&mut scopes).unwrap();
    manager.handle = control.clone();
    manager.dispatch = Arc::downgrade(&shared);
    let provider = Principal::Reserved {
        module_id: "stub".into(),
    };
    let key = seed_scope_test_peer(&scopes, &directory);
    seed_scope_test_base(&scopes, &control, key, Some(provider.clone())).await;
    shared
        .federated_scopes
        .set(Arc::clone(&scopes))
        .ok()
        .unwrap();
    shared.set_scripted_outcome(DispatchOutcome::Response {
        body: b"ok".to_vec(),
        binary: false,
    });
    let dispatch = crate::subc::PeerDispatch::new(
        Arc::clone(&shared),
        subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
    )
    .with_federated_peer(key);
    let claim = serde_json::json!({"kind":"agent","agent_id":"sage"});
    let effect = fed_core::frame::EffectRef {
        incarnation: uuid::Uuid::nil().to_string(),
        seq: 1,
    };
    let mut stale_results = Vec::new();
    for (before, after) in [(true, false), (false, true), (true, true), (false, false)] {
        let set_registration = |enabled, spawn| {
            let mut providers = scopes.providers.write().unwrap();
            providers.insert(
                "stub".into(),
                crate::subc::FederatedProviderRegistration {
                    declares_federated: enabled,
                    principal: enabled.then(|| provider.clone()),
                    incarnation: Some("fixture-daemon".into()),
                    spawn: Some(spawn),
                },
            );
        };
        set_registration(before, 1);
        let placed = dispatch
            .prepare_claim(
                "stub",
                CallSurfaceKind::Tool,
                Some(&claim),
                None,
                2,
                1,
                None,
            )
            .await
            .unwrap();
        assert_eq!(placed.selector.is_some(), before);
        set_registration(after, 2);
        let outcome = dispatch
            .call_prepared(
                &effect,
                "stub",
                "read",
                CallSurfaceKind::Tool,
                br#"{"name":"read","arguments":{}}"#.to_vec(),
                false,
                placed,
            )
            .await;
        stale_results.push(matches!(outcome, DispatchOutcome::NotDispatched(_, None)));
    }
    assert_eq!(
        stale_results,
        [true, true, true, true],
        "both opt-in directions and same-state provider restarts need a local never-sent proof"
    );
    assert_eq!(shared.dispatched_calls(), 0);
    drop(dispatch);
    drop(shared);
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

/// A call with neither an agent claim nor call-origin details is placed at dispatch, under the peer's base
/// scope or none. If the provider is replaced while the call waits for its
/// module window, in either opt-in direction, the call must not go out under
/// the placement made for the old registration.
#[tokio::test]
async fn unattributed_call_waiting_for_its_window_rechecks_the_provider() {
    use crate::forwarder::{DispatchOutcome, LocalDispatch};

    let (mut scopes, mut harness, directory) =
        scope_test_manager("unattributed-provider-change").await;
    let control = Arc::new(ScriptedScopeControl::default());
    let shared = ConsumerDispatchShared::disconnected();
    let manager = Arc::get_mut(&mut scopes).unwrap();
    manager.handle = control.clone();
    manager.dispatch = Arc::downgrade(&shared);
    let provider = Principal::Reserved {
        module_id: "stub".into(),
    };
    let key = seed_scope_test_peer(&scopes, &directory);
    seed_scope_test_base(&scopes, &control, key, Some(provider.clone())).await;
    shared
        .federated_scopes
        .set(Arc::clone(&scopes))
        .ok()
        .unwrap();
    shared.set_scripted_outcome(DispatchOutcome::Response {
        body: b"ok".to_vec(),
        binary: false,
    });
    let dispatch = Arc::new(
        crate::subc::PeerDispatch::new(
            Arc::clone(&shared),
            subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
        )
        .with_federated_peer(key),
    );
    let set_registration = |enabled: bool, spawn| {
        scopes.providers.write().unwrap().insert(
            "stub".into(),
            crate::subc::FederatedProviderRegistration {
                declares_federated: enabled,
                principal: enabled.then(|| provider.clone()),
                incarnation: Some("fixture-daemon".into()),
                spawn: Some(spawn),
            },
        );
    };
    let mut refused = Vec::new();
    for (seq, (before, after)) in [(true, false), (false, true)].into_iter().enumerate() {
        set_registration(before, 1);
        let window = scopes
            .acquire_module_window(key, "stub", CallSurfaceKind::Tool)
            .await;
        let memos = shared.route_build_class_count();
        let call = tokio::spawn({
            let dispatch = Arc::clone(&dispatch);
            async move {
                dispatch
                    .call_prepared(
                        &fed_core::frame::EffectRef {
                            incarnation: uuid::Uuid::nil().to_string(),
                            seq: seq as u64 + 1,
                        },
                        "stub",
                        "read",
                        CallSurfaceKind::Tool,
                        br#"{"name":"read","arguments":{}}"#.to_vec(),
                        false,
                        crate::forwarder::PreparedDispatch::default(),
                    )
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(30), async {
            while shared.route_build_class_count() == memos {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the call chose its scope and waits for the module window");
        set_registration(after, 2);
        drop(window);
        let outcome = tokio::time::timeout(Duration::from_secs(30), call)
            .await
            .unwrap()
            .unwrap();
        refused.push(matches!(outcome, DispatchOutcome::NotDispatched(_, None)));
    }
    assert_eq!(refused, [true, true]);
    assert_eq!(shared.dispatched_calls(), 0);
    drop(dispatch);
    drop(shared);
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

/// A call refused after its module window, before it bound a route, leaves
/// no build-class record behind: no route credit for its bind key will ever
/// expire and prune it.
#[tokio::test]
async fn call_refused_before_binding_leaves_no_build_class_record() {
    use crate::forwarder::{DispatchOutcome, LocalDispatch};

    let (mut scopes, mut harness, directory) = scope_test_manager("refused-call-build-class").await;
    let control = Arc::new(ScriptedScopeControl::default());
    let shared = ConsumerDispatchShared::disconnected();
    let manager = Arc::get_mut(&mut scopes).unwrap();
    manager.handle = control.clone();
    manager.dispatch = Arc::downgrade(&shared);
    let key = seed_scope_test_peer(&scopes, &directory);
    seed_scope_test_base(&scopes, &control, key, None).await;
    shared
        .federated_scopes
        .set(Arc::clone(&scopes))
        .ok()
        .unwrap();
    shared.set_scripted_outcome(DispatchOutcome::Response {
        body: b"ok".to_vec(),
        binary: false,
    });
    let dispatch = Arc::new(
        crate::subc::PeerDispatch::new(
            Arc::clone(&shared),
            subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
        )
        .with_federated_peer(key),
    );
    let set_registration = |spawn| {
        scopes.providers.write().unwrap().insert(
            "stub".into(),
            crate::subc::FederatedProviderRegistration {
                declares_federated: false,
                principal: None,
                incarnation: Some("fixture-daemon".into()),
                spawn: Some(spawn),
            },
        );
    };
    set_registration(1);
    let start_call = |seq: u64| {
        let dispatch = Arc::clone(&dispatch);
        tokio::spawn(async move {
            dispatch
                .call_prepared(
                    &fed_core::frame::EffectRef {
                        incarnation: uuid::Uuid::nil().to_string(),
                        seq,
                    },
                    "stub",
                    "read",
                    CallSurfaceKind::Tool,
                    br#"{"name":"read","arguments":{}}"#.to_vec(),
                    false,
                    crate::forwarder::PreparedDispatch::default(),
                )
                .await
        })
    };
    let window = scopes
        .acquire_module_window(key, "stub", CallSurfaceKind::Tool)
        .await;
    let refused = start_call(1);
    tokio::time::timeout(Duration::from_secs(30), async {
        while shared.route_build_class_count() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the call recorded its bind key's class and waits for the window");
    set_registration(2);
    drop(window);
    let outcome = tokio::time::timeout(Duration::from_secs(30), refused)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(outcome, DispatchOutcome::NotDispatched(_, None)));
    assert_eq!(
        shared.route_build_class_count(),
        0,
        "a bind key that never got a route credit keeps no record"
    );
    assert_eq!(shared.dispatched_calls(), 0);
    // Another call still on its way to binding the same key keeps the
    // record when the first call using it ends.
    let target = subc_protocol::RouteTarget::ToolProvider {
        module_id: "stub".into(),
    };
    let identity = subc_protocol::BindIdentity::new("fed-computer:peer", "fed");
    let first = shared.use_route_build_class(&target, &identity, None, None);
    let second = shared.use_route_build_class(&target, &identity, None, None);
    shared
        .rebind_route_for_build_class(&target, &identity, None, None)
        .await;
    drop(first);
    assert_eq!(shared.route_build_class_count(), 1);
    drop(second);
    assert_eq!(shared.route_build_class_count(), 0);
    drop(dispatch);
    drop(shared);
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn round_18_last_call_does_not_rebuild_the_warm_route_keys() {
    let (mut scopes, mut harness, directory) = scope_test_manager("warm-build-class").await;
    let shared = ConsumerDispatchShared::disconnected();
    Arc::get_mut(&mut scopes).unwrap().dispatch = Arc::downgrade(&shared);
    shared
        .federated_scopes
        .set(Arc::clone(&scopes))
        .ok()
        .unwrap();
    let peer = DeviceKeypair::generate().unwrap().public();
    let identity = subc_protocol::BindIdentity::new("fed-computer:peer", "fed");
    let target = subc_protocol::RouteTarget::ToolProvider {
        module_id: "target".into(),
    };
    let call = shared.use_route_build_class(&target, &identity, None, None);
    shared
        .rebind_route_for_build_class(&target, &identity, None, None)
        .await;
    for module in ["unrelated", "target"] {
        let _lease = scopes
            .bind_route(
                peer,
                module,
                CallSurfaceKind::Tool,
                identity.clone(),
                None,
                None,
                false,
            )
            .await
            .unwrap();
    }
    BUILD_CLASS_KEY_CONSTRUCTIONS.with(|count| count.set(0));
    drop(call);
    assert_eq!(
        shared.route_build_class_count(),
        1,
        "the open route retains its class"
    );
    assert_eq!(BUILD_CLASS_KEY_CONSTRUCTIONS.with(std::cell::Cell::get), 0);
    drop(shared);
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn base_and_claim_routes_share_a_window_of_two_and_third_waits() {
    let (scopes, mut harness, directory) = scope_test_manager("shared-window").await;
    let peer = DeviceKeypair::generate().unwrap().public();
    let claim_selector = ScopeSelector::new(scopes.owner.clone(), "claim", Some(1));
    {
        let mut state = scopes.state.lock().unwrap();
        state.bases.insert(
            peer,
            BaseScope {
                record: base_record(attributes(), 1),
                trusted: true,
            },
        );
        state.claims.insert(
            (peer, "sage".into()),
            budget_claim("claim", tokio::time::Instant::now(), false),
        );
    }
    let identity = subc_protocol::BindIdentity::new("fed-computer:peer", "fed");
    let base_slot = scopes
        .windows
        .acquire(peer, "stub", CallSurfaceKind::Tool, 2)
        .await;
    let base_route = scopes
        .bind_route(
            peer,
            "stub",
            CallSurfaceKind::Tool,
            identity.clone(),
            None,
            None,
            false,
        )
        .await
        .unwrap();
    let claim_slot = scopes
        .windows
        .acquire(peer, "stub", CallSurfaceKind::Tool, 2)
        .await;
    let claim_route = scopes
        .bind_route(
            peer,
            "stub",
            CallSurfaceKind::Tool,
            identity.clone(),
            Some(claim_selector),
            None,
            false,
        )
        .await
        .unwrap();
    let third_scopes = Arc::clone(&scopes);
    let third = async move {
        let slot = third_scopes
            .windows
            .acquire(peer, "stub", CallSurfaceKind::Tool, 2)
            .await;
        let route = third_scopes
            .bind_route(
                peer,
                "stub",
                CallSurfaceKind::Tool,
                identity,
                None,
                None,
                false,
            )
            .await?;
        Ok::<_, String>((slot, route))
    };
    tokio::pin!(third);
    assert!(
        futures_util::poll!(&mut third).is_pending(),
        "a full module window holds the third call instead of refusing it"
    );
    assert_eq!(
        scopes
            .state
            .lock()
            .unwrap()
            .active_calls(peer, "stub", CallSurfaceKind::Tool),
        2
    );
    drop(base_route);
    drop(base_slot);
    let (third_slot, third_route) = tokio::time::timeout(Duration::from_secs(30), &mut third)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        scopes
            .state
            .lock()
            .unwrap()
            .active_calls(peer, "stub", CallSurfaceKind::Tool),
        2
    );
    assert_eq!(
        scopes.state.lock().unwrap().routes.len(),
        2,
        "the base route reuses its credit"
    );
    drop(third_route);
    drop(third_slot);
    drop(claim_route);
    drop(claim_slot);
    assert_eq!(
        scopes
            .state
            .lock()
            .unwrap()
            .active_calls(peer, "stub", CallSurfaceKind::Tool),
        0
    );
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test(start_paused = true)]
async fn slow_peer_dispatch_reports_held_window_and_keeps_fast_refusals_quiet() {
    use crate::forwarder::{LocalDispatch, PreparedDispatch};
    let mark = crate::rdv_control::install_test_logger();
    let (scopes, mut harness, directory) = scope_test_manager("slow-peer-window").await;
    let inner = ConsumerDispatchShared::disconnected();
    assert!(inner.federated_scopes.set(scopes.clone()).is_ok());
    let peer = DeviceKeypair::generate().unwrap().public();
    let dispatch = crate::subc::PeerDispatch::new(
        inner,
        subc_protocol::BindIdentity::new("fed-phone:peer", "test"),
    )
    .with_federated_peer(peer);
    let module = "slow-peer-window-test";
    let effect = fed_core::frame::EffectRef {
        incarnation: "test".into(),
        seq: 1,
    };
    let slot = scopes
        .acquire_module_window(peer, module, CallSurfaceKind::Management)
        .await;
    {
        let call = dispatch.call_prepared(
            &effect,
            module,
            "window_op",
            CallSurfaceKind::Management,
            b"private arguments must not be logged".to_vec(),
            false,
            PreparedDispatch::default(),
        );
        tokio::pin!(call);
        assert!(futures_util::poll!(&mut call).is_pending());
        tokio::time::advance(Duration::from_millis(1300)).await;
        drop(slot);
        assert!(matches!(
            call.await,
            crate::forwarder::DispatchOutcome::NotDispatched(..)
        ));
    }
    let lines = crate::rdv_control::test_records_since(mark)
        .into_iter()
        .filter(|record| record.target == "subc" && record.message.contains(module))
        .collect::<Vec<_>>();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].level, tracing::Level::INFO);
    assert_eq!(lines[0].message, format!(
        "slow request from a peer activity=dispatch module_name={module} operation=window_op surface=management peer_id={} total_ms=1300 pre_forwarder_ms=0 lookup_ms=0 claim_placement_ms=0 admission_ms=0 permit_ms=0 final_start_ms=0 module_restart_ms=0 relay_route_lock_ms=0 relay_audit_ms=0 relay_reply_ms=0 scope_ms=0 rebind_ms=0 window_ms=1300 bind_route_ms=0 rebind2_ms=0 call_ms=0",
        peer.fingerprint(),
    ));
    let mark = crate::rdv_control::install_test_logger();
    assert!(matches!(
        dispatch
            .call_prepared(
                &effect,
                module,
                "window_op",
                CallSurfaceKind::Management,
                vec![],
                false,
                PreparedDispatch::default()
            )
            .await,
        crate::forwarder::DispatchOutcome::NotDispatched(..)
    ));
    assert!(!crate::rdv_control::test_records_since(mark)
        .iter()
        .any(|record| record.target == "subc" && record.message.contains(module)));
    drop(dispatch);
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[derive(Clone)]
struct ScopeApplyCall {
    upsert: Vec<ScopeRecord>,
    end: Vec<ScopeEnd>,
}

/// The refusal code for a record, or `None` to accept it.
type ScopeVerdict = Box<dyn Fn(&ScopeRecord) -> Option<&'static str> + Send>;

#[derive(Default)]
struct ScriptedScopeControl {
    calls: StdMutex<Vec<ScopeApplyCall>>,
    live: StdMutex<HashMap<String, ScopeRecord>>,
    lose_reply: StdMutex<std::collections::VecDeque<bool>>,
    fail_before_apply: StdMutex<std::collections::VecDeque<bool>>,
    sync_generations: StdMutex<Vec<u64>>,
    apply_generations: StdMutex<Vec<u64>>,
    sync_refusal: StdMutex<Option<subc_client_rs::ScopeCallError>>,
    apply_refusal: StdMutex<Option<subc_client_rs::ScopeCallError>>,
    /// Asked once for each record that arrives. Without it, all are accepted.
    verdict: StdMutex<Option<ScopeVerdict>>,
    /// Holds the next `scope.apply` before it answers: the first sender is
    /// told it arrived, and it answers once the receiver is released.
    park_next_apply: StdMutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
}

fn scope_test_refusal(code: &str) -> subc_client_rs::ScopeCallError {
    subc_client_rs::ScopeCallError::Refused {
        code: code.into(),
        message: "scripted refusal".into(),
        detail: None,
    }
}

#[tokio::test]
async fn scope_sync_retries_busy_at_the_same_generation() {
    let (mut scopes, mut harness, directory) = scope_test_manager("scope-sync-busy").await;
    let control = Arc::new(ScriptedScopeControl::default());
    *control.sync_refusal.lock().unwrap() = Some(scope_test_refusal("busy"));
    Arc::get_mut(&mut scopes).unwrap().handle = control.clone();

    let reply = scopes
        .sync_scopes(Vec::new())
        .await
        .expect("retry scope.sync after busy");
    assert!(reply.results.is_empty());
    let attempts = control.sync_generations.lock().unwrap().clone();
    assert_eq!(attempts, [attempts[0]; 2]);
    harness.shutdown().await;
    drop(scopes);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn scope_apply_retries_busy_but_not_other_refusals() {
    let (mut scopes, mut harness, directory) = scope_test_manager("scope-apply-busy").await;
    let control = Arc::new(ScriptedScopeControl::default());
    *control.apply_refusal.lock().unwrap() = Some(scope_test_refusal("busy"));
    Arc::get_mut(&mut scopes).unwrap().handle = control.clone();

    let reply = scopes
        .apply_scopes(Vec::new(), Vec::new())
        .await
        .expect("retry scope.apply after busy");
    assert!(reply.results.is_empty() && reply.end_results.is_empty());
    let attempts = control.apply_generations.lock().unwrap().clone();
    assert_eq!(attempts, [attempts[0]; 2]);

    *control.apply_refusal.lock().unwrap() = Some(scope_test_refusal("scope_sync_stale"));
    let refusal = scopes
        .apply_scopes(Vec::new(), Vec::new())
        .await
        .err()
        .unwrap();
    assert!(refusal.contains("scope_sync_stale"), "{refusal}");
    assert_eq!(control.apply_generations.lock().unwrap().len(), 3);
    harness.shutdown().await;
    drop(scopes);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test(start_paused = true)]
async fn scope_busy_backoff_caps_delay_and_total_wait() {
    let start = tokio::time::Instant::now();
    let mut sends = Vec::new();
    let result = retry_busy_scope_call(|| {
        sends.push(start.elapsed().as_millis());
        std::future::ready(Err::<(), _>(scope_test_refusal("busy")))
    })
    .await;
    assert_eq!(result, Err(subc_client_rs::ScopeCallError::Timeout));
    assert_eq!(start.elapsed(), SCOPE_CALL_DEADLINE);
    assert_eq!(
        sends,
        [0, 100, 300, 700, 1500, 3100, 5100, 7100, 9100, 11100, 13100]
    );
}

impl ScriptedScopeControl {
    /// Judges the records and holds the accepted ones.
    fn take(&self, records: &[ScopeRecord]) -> Vec<ScopeRecordResult> {
        let verdict = self.verdict.lock().unwrap();
        let mut live = self.live.lock().unwrap();
        records
            .iter()
            .map(|record| {
                let code = verdict.as_ref().and_then(|verdict| verdict(record));
                if code.is_none() {
                    live.insert(record.scope_ref.clone(), record.clone());
                }
                ScopeRecordResult {
                    scope_ref: record.scope_ref.clone(),
                    scope_epoch: record.scope_epoch,
                    outcome: if code.is_some() {
                        ScopeRecordOutcome::Refused
                    } else {
                        ScopeRecordOutcome::Created
                    },
                    code: code.map(str::to_owned),
                    message: code.map(|_| format!("not epoch {}", record.scope_epoch)),
                    version: Some(1),
                    parent_state: None,
                }
            })
            .collect()
    }
}

#[async_trait::async_trait]
impl FederatedScopeControl for ScriptedScopeControl {
    async fn scope_sync(
        &self,
        generation: u64,
        records: Vec<ScopeRecord>,
    ) -> Result<ScopeSyncAck, subc_client_rs::ScopeCallError> {
        self.sync_generations.lock().unwrap().push(generation);
        if let Some(error) = self.sync_refusal.lock().unwrap().take() {
            return Err(error);
        }
        self.live.lock().unwrap().clear();
        Ok(ScopeSyncAck {
            results: self.take(&records),
        })
    }

    async fn scope_apply(
        &self,
        generation: u64,
        upsert: Vec<ScopeRecord>,
        end: Vec<ScopeEnd>,
    ) -> Result<ScopeApplyAck, subc_client_rs::ScopeCallError> {
        self.apply_generations.lock().unwrap().push(generation);
        let park = self.park_next_apply.lock().unwrap().take();
        if let Some((arrived, release)) = park {
            let _ = arrived.send(());
            let _ = release.await;
        }
        if let Some(error) = self.apply_refusal.lock().unwrap().take() {
            return Err(error);
        }
        self.calls.lock().unwrap().push(ScopeApplyCall {
            upsert: upsert.clone(),
            end: end.clone(),
        });
        if self
            .fail_before_apply
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(false)
        {
            return Err(subc_client_rs::ScopeCallError::ConnectionClosed);
        }
        let results = self.take(&upsert);
        let mut live = self.live.lock().unwrap();
        let end_results = end
            .iter()
            .map(|end| {
                let exists = live
                    .get(&end.scope_ref)
                    .is_some_and(|record| record.scope_epoch == end.scope_epoch);
                if exists {
                    live.remove(&end.scope_ref);
                }
                subc_protocol::scope::ScopeEndResult::new(
                    &end.scope_ref,
                    end.scope_epoch,
                    if exists {
                        subc_protocol::scope::ScopeEndOutcome::Ended
                    } else {
                        subc_protocol::scope::ScopeEndOutcome::NotLive
                    },
                )
            })
            .collect();
        drop(live);
        if self.lose_reply.lock().unwrap().pop_front().unwrap_or(false) {
            return Err(subc_client_rs::ScopeCallError::ConnectionClosed);
        }
        Ok(ScopeApplyAck {
            results,
            end_results,
        })
    }
}

/// A runtime over the store of `scopes`, which no session uses.
fn scope_test_runtime(scopes: &FederatedScopes, directory: &std::path::Path) -> RendezvousRuntime {
    let keypair = Arc::new(DeviceKeypair::generate().unwrap());
    let profile = Profile::parse(
        r#"{"device_key_path":"unused","peers":[]}"#,
        keypair.public(),
    )
    .unwrap();
    let shared = Shared::for_test(keypair, profile, Arc::clone(&scopes.store), directory);
    RendezvousRuntime::new(
        Arc::new(shared),
        AcceptRouter::new(Arc::clone(&scopes.store)),
    )
}

/// The database went back to an older copy, and the service ran on.
#[tokio::test]
async fn a_scope_epoch_behind_the_services_is_raised_and_the_devices_calls_run() {
    use subc_protocol::error_codes::{SCOPE_EPOCH_ENDED, SCOPE_EPOCH_REGRESSED};
    for (code, full) in [
        (SCOPE_EPOCH_REGRESSED, true),
        (SCOPE_EPOCH_REGRESSED, false),
        (SCOPE_EPOCH_ENDED, true),
    ] {
        let (mut scopes, mut harness, directory) = scope_test_manager("scope-epoch-behind").await;
        let control = Arc::new(ScriptedScopeControl::default());
        Arc::get_mut(&mut scopes).unwrap().handle = control.clone();
        let provider = Principal::Reserved {
            module_id: "stub".into(),
        };
        scopes
            .providers
            .write()
            .unwrap()
            .insert("stub".into(), opted_in(provider));
        let peer = seed_scope_test_peer(&scopes, &directory);
        let runtime = scope_test_runtime(&scopes, &directory);
        scopes.reconcile(&runtime, None, true).await.unwrap();
        let known = scopes.state.lock().unwrap().bases[&peer].record.scope_epoch;

        let db = rusqlite::Connection::open(directory.join("store.db")).unwrap();
        db.execute("UPDATE federated_scope_epochs SET epoch = 3", [])
            .unwrap();
        drop(db);
        *scopes.state.lock().unwrap() = ScopeState::default();
        *control.verdict.lock().unwrap() = Some(Box::new(move |record: &ScopeRecord| {
            (record.scope_epoch < known).then_some(code)
        }));
        scopes.reconcile(&runtime, None, full).await.unwrap();
        let selector = scopes
            .selector_for_provider(peer, "stub")
            .await
            .unwrap()
            .unwrap();
        let live = control.live.lock().unwrap()[&selector.scope_ref].scope_epoch;
        assert_eq!(selector.scope_epoch, Some(live));
        assert!(live >= known);
        assert!(scopes.state.lock().unwrap().failures.is_empty());
        assert!(
            control
                .calls
                .lock()
                .unwrap()
                .iter()
                .all(|call| call.end.is_empty()),
            "nothing ends the epoch that is in use"
        );
        drop((runtime, scopes));
        harness.shutdown().await;
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[tokio::test]
async fn a_refused_scope_is_sent_again_only_if_its_epoch_was_the_reason() {
    use subc_protocol::error_codes::{
        SCOPE_ATTRIBUTE_NOT_PERMITTED, SCOPE_EPOCH_ENDED, SCOPE_EPOCH_REGRESSED,
    };
    use tracing::instrument::WithSubscriber;

    for (code, sent) in [
        (SCOPE_EPOCH_REGRESSED, 2),
        (SCOPE_EPOCH_ENDED, 2),
        (SCOPE_ATTRIBUTE_NOT_PERMITTED, 1),
    ] {
        let (mut scopes, mut harness, directory) = scope_test_manager("scope-epoch-refused").await;
        let control = Arc::new(ScriptedScopeControl::default());
        Arc::get_mut(&mut scopes).unwrap().handle = control.clone();
        let peer = seed_scope_test_peer(&scopes, &directory);
        let runtime = scope_test_runtime(&scopes, &directory);
        *control.verdict.lock().unwrap() = Some(Box::new(move |_: &ScopeRecord| Some(code)));
        let log = crate::rdv_control::test_log::CapturedLog::up_to(tracing::Level::WARN);
        for pass in 1..=2 {
            scopes
                .reconcile(&runtime, None, false)
                .with_subscriber(log.dispatch())
                .await
                .unwrap();
            assert!(!scopes.state.lock().unwrap().bases.contains_key(&peer));
            let calls = control.calls.lock().unwrap();
            let epochs: Vec<_> = calls
                .iter()
                .flat_map(|call| &call.upsert)
                .map(|record| record.scope_epoch)
                .collect();
            assert_eq!(epochs.len(), sent * pass, "{code}");
            assert!(epochs
                .chunks(sent)
                .all(|tries| tries.is_sorted_by(|a, b| a < b)));
        }
        let warnings = log.text();
        let isolated = "federated base scope unavailable for peer";
        assert_eq!(warnings.matches(isolated).count(), 1, "{warnings}");
        assert!(warnings.contains(code), "{warnings}");
        drop((runtime, scopes));
        harness.shutdown().await;
        std::fs::remove_dir_all(directory).unwrap();
    }
}

/// An eviction whose route close hangs gives its claim up while a
/// reconciliation waits for the daemon. That must not end the process.
#[tokio::test]
async fn a_reconciliation_starts_over_once_if_a_claim_is_given_up_meanwhile() {
    for (changes, succeeds) in [(1, true), (2, false)] {
        let (mut scopes, mut harness, directory) = scope_test_manager("scope-start-over").await;
        let control = Arc::new(ScriptedScopeControl::default());
        Arc::get_mut(&mut scopes).unwrap().handle = control.clone();
        let peer = seed_scope_test_peer(&scopes, &directory);
        // The base has another name than the runtime knows, so it changes.
        seed_scope_test_base(&scopes, &control, peer, None).await;
        let stuck = seed_scope_test_claim(&scopes, &control, peer, "stuck", None).await;
        let runtime = scope_test_runtime(&scopes, &directory);

        let left = StdMutex::new(changes);
        let weak = Arc::downgrade(&scopes);
        *control.verdict.lock().unwrap() = Some(Box::new(move |_: &ScopeRecord| {
            let mut left = left.lock().unwrap();
            if *left > 0 {
                *left -= 1;
                // What `finish_eviction` does at its bound.
                let scopes = weak.upgrade().unwrap();
                let mut state = scopes.state.lock().unwrap();
                if let Some(scope) = state.claims.remove(&stuck) {
                    state.uncertain_claims.insert(stuck.clone(), scope.record);
                }
                state.revision += 1;
            }
            None
        }));
        let result = scopes.reconcile(&runtime, None, false).await;
        assert_eq!(result.is_ok(), succeeds, "{result:?}");
        {
            let state = scopes.state.lock().unwrap();
            assert!(state.applying_peers.is_empty());
            if succeeds {
                assert!(state.claims.is_empty() && state.uncertain_claims.is_empty());
                let base = &state.bases[&peer].record;
                assert!(base.scope_epoch > 1);
                let live = control.live.lock().unwrap();
                assert_eq!(live.get(&base.scope_ref), Some(base));
                assert_eq!(live.len(), 1, "the claim's scope has ended");
            }
        }
        drop((runtime, scopes));
        harness.shutdown().await;
        std::fs::remove_dir_all(directory).unwrap();
    }
}

fn seed_scope_test_peer(scopes: &FederatedScopes, directory: &std::path::Path) -> PublicKey {
    let peer = DeviceKeypair::generate().unwrap().public();
    let path = directory.join("store.db");
    let deadline = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        + 600_000)
        .try_into()
        .unwrap();
    crate::store::rdv_cli_begin_pairing_ceremony_for_machine(&path, peer, deadline, None).unwrap();
    assert_eq!(
        crate::store::rdv_cli_confirm_pairing_ceremony_for_machine(&path, peer, None).unwrap(),
        crate::store::RdvPairingConfirmationOutcome::Granted
    );
    assert_eq!(rusqlite::Connection::open(&path).unwrap().execute(
        "UPDATE roster SET device_class='computer',roster_version=roster_version+1 WHERE peer_pubkey_hex=?1",[peer.to_hex()]).unwrap(),1);
    let durable = scopes.store.paired_device_snapshot(peer).unwrap().unwrap();
    scopes.roster.publish(peer, durable.entry.clone());
    peer
}

async fn seed_scope_test_base(
    scopes: &FederatedScopes,
    control: &ScriptedScopeControl,
    peer: PublicKey,
    carrier: Option<Principal>,
) {
    let durable = scopes.store.paired_device_snapshot(peer).unwrap().unwrap();
    let facts = FederatedAttributes::new(
        federated_class(durable.entry.device_class),
        peer.fingerprint(),
        format!(
            "{}:{}",
            scopes.store.incarnation(),
            durable.ceremony_counter
        ),
        "Peer".into(),
    );
    let mut record = base_record(facts, 1);
    if let Some(principal) = carrier {
        record
            .carriers
            .push(ScopeCarrier::new(principal).with_targets(Some(vec!["cingulate".into()])));
    }
    control
        .live
        .lock()
        .unwrap()
        .insert(record.scope_ref.clone(), record.clone());
    scopes.state.lock().unwrap().bases.insert(
        peer,
        BaseScope {
            record,
            trusted: true,
        },
    );
}

async fn seed_scope_test_claim(
    scopes: &FederatedScopes,
    control: &ScriptedScopeControl,
    peer: PublicKey,
    agent: &str,
    carrier: Option<Principal>,
) -> (PublicKey, String) {
    let claim =
        crate::claims::Claim::parse(&serde_json::json!({"kind":"agent","agent_id":agent})).unwrap();
    let key = (
        peer,
        crate::claims::identity(&Some(claim.wire()))
            .unwrap()
            .to_string(),
    );
    let mut state = scopes.state.lock().unwrap();
    let base = &state.bases[&peer].record;
    let attributes = base
        .attributes
        .federated
        .clone()
        .unwrap()
        .with_remote_claim(Some(claim.remote_claim()));
    let mut record = ScopeRecord::new(format!("claim:{agent}"), 1, ScopeKind::Federated)
        .with_attributes(ScopeAttributes::new().with_federated(Some(attributes)))
        .with_parent(Some(ScopeParent::new(
            scopes.owner.clone(),
            &base.scope_ref,
            base.scope_epoch,
        )));
    if let Some(principal) = carrier {
        record
            .carriers
            .push(ScopeCarrier::new(principal).with_targets(Some(vec!["cingulate".into()])));
    }
    control
        .live
        .lock()
        .unwrap()
        .insert(record.scope_ref.clone(), record.clone());
    state.claims.insert(
        key.clone(),
        ClaimScope {
            record,
            activity: ClaimActivity::new(tokio::time::Instant::now()),
            label_unknown: false,
        },
    );
    key
}

#[tokio::test]
async fn claims_display_names_reuse_identity_scope_and_reach_provider_stamp() {
    let (mut scopes, mut harness, directory) = scope_test_manager("claim-display-names").await;
    let control = Arc::new(ScriptedScopeControl::default());
    Arc::get_mut(&mut scopes).unwrap().handle = control.clone();
    let peer = seed_scope_test_peer(&scopes, &directory);
    scopes.providers.write().unwrap().insert(
        "stub".into(),
        opted_in(Principal::Reserved {
            module_id: "stub".into(),
        }),
    );
    seed_scope_test_base(&scopes, &control, peer, None).await;
    for (named, unnamed) in [
        (
            serde_json::json!({"kind":"agent","agent_id":"sage","agent_name":"Sage"}),
            serde_json::json!({"kind":"agent","agent_id":"sage"}),
        ),
        (
            serde_json::json!({"kind":"flow","flow_id":"digest","flow_version":1,
                "flow_install_id":"install","flow_code_hash":"a".repeat(64),"flow_name":"Digest"}),
            serde_json::json!({"kind":"flow","flow_id":"digest","flow_version":1,
                "flow_install_id":"install","flow_code_hash":"a".repeat(64)}),
        ),
    ] {
        assert_eq!(
            crate::claims::identity(&Some(named.clone())),
            Some(unnamed.clone())
        );
        let mut selectors = Vec::new();
        for value in [&named, &unnamed] {
            let prepared = scopes
                .prepare_claim(
                    peer,
                    "stub",
                    CallSurfaceKind::Tool,
                    subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
                    Some(value),
                    None,
                    64,
                    32,
                    None,
                )
                .await
                .unwrap();
            selectors.push(prepared.selector.clone().unwrap());
        }
        assert_eq!(selectors[0], selectors[1]);
        let state = scopes.state.lock().unwrap();
        let record = &state.claims[&(peer, unnamed.to_string())].record;
        assert_eq!(record.scope_ref, selectors[0].scope_ref);
        assert_eq!(
            serde_json::to_value(&record.attributes.federated.as_ref().unwrap().remote_claim)
                .unwrap(),
            named
        );
    }
    assert_eq!(scopes.state.lock().unwrap().claims.len(), 2);
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn later_valid_display_names_update_the_same_claim() {
    let (mut scopes, mut harness, directory) = scope_test_manager("claim-display-refresh").await;
    let control = Arc::new(ScriptedScopeControl::default());
    Arc::get_mut(&mut scopes).unwrap().handle = control.clone();
    let peer = seed_scope_test_peer(&scopes, &directory);
    let provider = Principal::Reserved {
        module_id: "stub".into(),
    };
    scopes
        .providers
        .write()
        .unwrap()
        .insert("stub".into(), opted_in(provider.clone()));
    seed_scope_test_base(&scopes, &control, peer, None).await;
    let key = seed_scope_test_claim(&scopes, &control, peer, "sage", Some(provider)).await;
    let original = scopes.state.lock().unwrap().claims[&key].record.clone();
    let reference = &original.scope_ref;
    for (incoming, expected) in [
        (Some("Sage"), "Sage"),
        (Some("New name"), "New name"),
        (None, "New name"),
    ] {
        let mut claim = serde_json::json!({"kind":"agent","agent_id":"sage"});
        if let Some(name) = incoming {
            claim["agent_name"] = name.into();
        }
        let prepared = scopes
            .prepare_claim(
                peer,
                "stub",
                CallSurfaceKind::Tool,
                subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
                Some(&claim),
                None,
                2,
                1,
                None,
            )
            .await
            .unwrap();
        assert_eq!(&prepared.selector.as_ref().unwrap().scope_ref, reference);
        // The label is refreshed after the call is placed, not inside it.
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let applied = {
                    let live = control.live.lock().unwrap();
                    let stamp = live[reference].attributes.federated.as_ref().unwrap();
                    serde_json::to_value(&stamp.remote_claim).unwrap()["agent_name"] == expected
                };
                if applied && scopes.state.lock().unwrap().label_refreshes.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the label {expected} was never applied"));
    }
    assert_eq!(scopes.state.lock().unwrap().claims.len(), 1);
    {
        let sent = control.calls.lock().unwrap();
        assert_eq!(
            sent.len(),
            2,
            "only the two new labels require a scope.apply"
        );
        let old_attributes = original.attributes.federated.as_ref().unwrap();
        for call in &*sent {
            assert!(call.end.is_empty());
            let [record] = call.upsert.as_slice() else {
                panic!("expected one claim upsert")
            };
            let mut unchanged = record.clone();
            let facts = unchanged.attributes.federated.as_mut().unwrap();
            assert_eq!(
                facts.peer_name, old_attributes.peer_name,
                "a same-epoch label refresh must not rename the peer"
            );
            assert_eq!(
                serde_json::to_value(&facts.remote_claim).unwrap()["agent_id"],
                "sage"
            );
            facts.remote_claim = old_attributes.remote_claim.clone();
            assert_eq!(
                unchanged, original,
                "only the claim label can change at this epoch"
            );
        }
    }
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn call_origin_placement_keys_claim_and_project_and_stamps_provider_facts() {
    use serde_json::json;
    let (mut scopes, mut harness, directory) = scope_test_manager("call-origin-placement").await;
    let control = Arc::new(ScriptedScopeControl::default());
    Arc::get_mut(&mut scopes).unwrap().handle = control.clone();
    let peer = seed_scope_test_peer(&scopes, &directory);
    scopes.providers.write().unwrap().insert(
        "stub".into(),
        opted_in(Principal::Reserved {
            module_id: "stub".into(),
        }),
    );
    seed_scope_test_base(&scopes, &control, peer, None).await;
    let claim = json!({"kind":"run","agent_id":"sage","run_id":"run-1"});
    let origin = json!({"principal":"reserved:source","project":{"project_id":"project-1","root_key":{"kind":"remote","key":"team/repo"}}});
    let mut different_project = origin.clone();
    different_project["project"]["root_key"]["key"] = json!("team/other");
    let mut different_principal = origin.clone();
    different_principal["principal"] = json!("direct");
    let mut selectors = Vec::new();
    for (claim, origin) in [
        (Some(&claim), &origin),
        (Some(&claim), &origin),
        (Some(&claim), &different_project),
        (Some(&claim), &different_principal),
        (None, &origin),
        (None, &origin),
    ] {
        let lease = scopes
            .prepare_claim(
                peer,
                "stub",
                CallSurfaceKind::Tool,
                subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
                claim,
                Some(origin),
                64,
                32,
                None,
            )
            .await
            .unwrap();
        let selector = lease.selector.clone().unwrap();
        let live = control.live.lock().unwrap();
        let record = &live[&selector.scope_ref];
        let facts = record.attributes.federated.as_ref().unwrap();
        let expected_principal = if origin["principal"] == "direct" {
            Principal::Direct
        } else {
            Principal::Reserved {
                module_id: "source".into(),
            }
        };
        assert_eq!(facts.origin_principal, Some(expected_principal));
        assert_eq!(
            serde_json::to_value(&facts.project).unwrap(),
            origin["project"]
        );
        assert_eq!(
            serde_json::to_value(&facts.remote_claim).unwrap(),
            json!(claim)
        );
        assert!(record
            .parent
            .as_ref()
            .unwrap()
            .scope_ref
            .starts_with("fed-base:"));
        selectors.push(selector);
    }
    assert_eq!(selectors[0], selectors[1]);
    assert_eq!(selectors[4], selectors[5]);
    for i in [2, 3, 4] {
        assert_ne!(selectors[0], selectors[i]);
    }
    assert_eq!(scopes.state.lock().unwrap().claims.len(), 4);
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn call_origin_peer_box_id_requires_a_stamped_computer_and_v2_daemon() {
    let bound = "1234".repeat(8);
    for class in [
        FederatedPeerClass::Computer,
        FederatedPeerClass::Phone,
        FederatedPeerClass::Sim,
        FederatedPeerClass::App,
        FederatedPeerClass::Unknown,
    ] {
        for v2 in [false, true] {
            for machine_id in [None, Some(bound.clone())] {
                let facts = paired_scope_attributes(
                    class,
                    "a".repeat(32),
                    "pairing".into(),
                    "Peer".into(),
                    machine_id.clone(),
                    v2,
                );
                assert_eq!(
                    facts.peer_box_id,
                    if v2 && class == FederatedPeerClass::Computer {
                        machine_id
                    } else {
                        None
                    }
                );
            }
        }
    }
}

#[tokio::test]
async fn federated_claim_regression_carrier_is_only_on_the_selected_claim_scope() {
    let (mut scopes, mut harness, directory) = scope_test_manager("claim-carrier-only").await;
    let control = Arc::new(ScriptedScopeControl::default());
    Arc::get_mut(&mut scopes).unwrap().handle = control.clone();
    let peer = seed_scope_test_peer(&scopes, &directory);
    let provider = Principal::Reserved {
        module_id: "stub".into(),
    };
    scopes
        .providers
        .write()
        .unwrap()
        .insert("stub".into(), opted_in(provider.clone()));
    seed_scope_test_base(&scopes, &control, peer, None).await;
    let key = seed_scope_test_claim(&scopes, &control, peer, "sage", Some(provider)).await;
    let prepared = scopes
        .prepare_claim(
            peer,
            "stub",
            CallSurfaceKind::Tool,
            subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
            Some(&serde_json::json!({"kind":"agent","agent_id":"sage"})),
            None,
            64,
            32,
            None,
        )
        .await
        .unwrap();
    let (base_carriers, claim_carriers) = {
        let state = scopes.state.lock().unwrap();
        (
            state.bases[&peer].record.carriers.len(),
            state.claims[&key].record.carriers.len(),
        )
    };
    assert_eq!(
        (base_carriers, claim_carriers),
        (0, 1),
        "a claimed-only call must not grant an onward route under the claimless base"
    );
    drop(prepared);
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

/// A call to a module that asks for the caller's scope reads the pairing from
/// the store. That read doesn't wait for a write that has nothing to do with it,
/// and an unpairing refuses every call after its commit, although the pairing in
/// memory hasn't changed yet.
#[tokio::test]
async fn a_scoped_call_waits_for_no_write_and_is_refused_after_an_unpairing() {
    let (mut scopes, mut harness, directory) = scope_test_manager("selector-snapshot").await;
    let control = Arc::new(ScriptedScopeControl::default());
    Arc::get_mut(&mut scopes).unwrap().handle = control.clone();
    let peer = seed_scope_test_peer(&scopes, &directory);
    let provider = Principal::Reserved {
        module_id: "stub".into(),
    };
    scopes
        .providers
        .write()
        .unwrap()
        .insert("stub".into(), opted_in(provider.clone()));
    seed_scope_test_base(&scopes, &control, peer, Some(provider)).await;

    let busy = scopes.store.occupy_writer_for_test();
    let selector = tokio::time::timeout(
        Duration::from_secs(10),
        scopes.selector_for_provider(peer, "stub"),
    )
    .await
    .expect("the call waited for a write of somebody else")
    .unwrap();
    assert!(selector.is_some());
    drop(busy);

    scopes.store.roster_delete(peer).unwrap();
    assert!(scopes.roster.entry(peer).is_some());
    assert_eq!(
        scopes.selector_for_provider(peer, "stub").await.err(),
        Some("peer pairing was removed before federated dispatch".to_string())
    );
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn federated_claim_regression_lost_creation_reply_is_ended_and_not_untracked() {
    let (mut scopes, mut harness, directory) = scope_test_manager("claim-apply-loss").await;
    let control = Arc::new(ScriptedScopeControl::default());
    Arc::get_mut(&mut scopes).unwrap().handle = control.clone();
    let peer = seed_scope_test_peer(&scopes, &directory);
    let provider = Principal::Reserved {
        module_id: "stub".into(),
    };
    scopes
        .providers
        .write()
        .unwrap()
        .insert("stub".into(), opted_in(provider.clone()));
    seed_scope_test_base(&scopes, &control, peer, Some(provider)).await;
    control.lose_reply.lock().unwrap().push_back(true);
    let result = scopes
        .prepare_claim(
            peer,
            "stub",
            CallSurfaceKind::Tool,
            subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
            Some(&serde_json::json!({"kind":"agent","agent_id":"sage"})),
            None,
            64,
            32,
            None,
        )
        .await;
    assert!(matches!(result, Err("fed_busy")));
    let live_claims = control
        .live
        .lock()
        .unwrap()
        .values()
        .filter(|record| {
            record
                .attributes
                .federated
                .as_ref()
                .is_some_and(|facts| facts.remote_claim.is_some())
        })
        .map(|record| record.scope_ref.clone())
        .collect::<Vec<_>>();
    assert!(
        live_claims.is_empty(),
        "a committed creation whose reply was lost must be explicitly ended: {live_claims:?}"
    );
    let calls = control.calls.lock().unwrap().clone();
    let created = calls
        .iter()
        .flat_map(|call| &call.upsert)
        .find(|record| record.scope_ref.starts_with("fed-claim:"))
        .unwrap();
    assert!(calls
        .iter()
        .any(|call| call.end.iter().any(
            |end| end.scope_ref == created.scope_ref && end.scope_epoch == created.scope_epoch
        )));
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test(start_paused = true)]
async fn federated_claim_regression_idle_route_eviction_waits_for_credit_and_completes() {
    let (mut scopes, mut harness, directory) = scope_test_manager("claim-evict-drain").await;
    let control = Arc::new(ScriptedScopeControl::default());
    let dispatch = ConsumerDispatchShared::disconnected();
    let manager = Arc::get_mut(&mut scopes).unwrap();
    manager.handle = control.clone();
    manager.dispatch = Arc::downgrade(&dispatch);
    let peer = seed_scope_test_peer(&scopes, &directory);
    seed_scope_test_base(&scopes, &control, peer, None).await;
    let key = seed_scope_test_claim(&scopes, &control, peer, "sage", None).await;
    let reference = {
        let mut state = scopes.state.lock().unwrap();
        let reference = state.claims[&key].record.scope_ref.clone();
        state.routes.push(ClaimRoute {
            peer,
            module: "stub".into(),
            surface: CallSurfaceKind::Tool,
            watch: false,
            target_pin: None,
            selector: Some(ScopeSelector::new(
                scopes.owner.clone(),
                &reference,
                Some(1),
            )),
            identity: subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
            activity: ClaimActivity::new(tokio::time::Instant::now()),
            closed_at: None,
            close_task: None,
        });
        reference
    };
    {
        let started = scopes
            .begin_eviction(&mut scopes.state.lock().unwrap(), &key)
            .unwrap();
        // Enabled after the close starts, so it fires when the close returns.
        let wake = scopes.close_notifier();
        let completed = wake.notified();
        tokio::pin!(completed);
        completed.as_mut().enable();
        let eviction = scopes.finish_eviction(started);
        tokio::pin!(eviction);
        assert!(
            futures_util::poll!(&mut eviction).is_pending(),
            "eviction must wait for draining credit instead of refusing its triggering call"
        );
        completed.await;
        assert!(
            futures_util::poll!(&mut eviction).is_pending(),
            "provider grace starts after the owned close returns"
        );
        tokio::time::advance(Duration::from_secs(30)).await;
        tokio::time::timeout(Duration::from_secs(30), &mut eviction)
            .await
            .unwrap()
            .unwrap();
    }
    {
        let state = scopes.state.lock().unwrap();
        assert!(!state.claims.contains_key(&key));
        assert!(state.routes.is_empty());
        assert!(!control.live.lock().unwrap().contains_key(&reference));
    }
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn federated_claim_regression_lowered_peer_budget_evicts_down_to_the_cap() {
    let (mut scopes, mut harness, directory) = scope_test_manager("claim-lowered-budget").await;
    let control = Arc::new(ScriptedScopeControl::default());
    Arc::get_mut(&mut scopes).unwrap().handle = control.clone();
    let peer = seed_scope_test_peer(&scopes, &directory);
    let provider = Principal::Reserved {
        module_id: "stub".into(),
    };
    scopes
        .providers
        .write()
        .unwrap()
        .insert("stub".into(), opted_in(provider.clone()));
    seed_scope_test_base(&scopes, &control, peer, Some(provider.clone())).await;
    for index in 0..4 {
        seed_scope_test_claim(
            &scopes,
            &control,
            peer,
            &format!("old-{index}"),
            Some(provider.clone()),
        )
        .await;
    }
    let prepared = scopes
        .prepare_claim(
            peer,
            "stub",
            CallSurfaceKind::Tool,
            subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
            Some(&serde_json::json!({"kind":"agent","agent_id":"new"})),
            None,
            2,
            32,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        scopes.state.lock().unwrap().claims.len(),
        2,
        "a reduced max_in_flight needs repeated idle eviction before adding a claim"
    );
    drop(prepared);
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test(start_paused = true)]
async fn federated_claim_regression_route_cap_eviction_holds_then_reuses_credit() {
    let (mut scopes, mut harness, directory) = scope_test_manager("route-credit-evict").await;
    let dispatch = ConsumerDispatchShared::disconnected();
    Arc::get_mut(&mut scopes).unwrap().dispatch = Arc::downgrade(&dispatch);
    let peer = DeviceKeypair::generate().unwrap().public();
    let mut state = ScopeState::default();
    for index in 0..256 {
        let activity = ClaimActivity::new(tokio::time::Instant::now());
        if index != 0 {
            activity.pins.store(1, Ordering::SeqCst);
        }
        state.routes.push(ClaimRoute {
            peer,
            module: format!("module-{index}"),
            surface: CallSurfaceKind::Tool,
            watch: false,
            target_pin: None,
            selector: None,
            identity: subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
            activity,
            closed_at: None,
            close_task: None,
        });
    }
    {
        let identity = subc_protocol::BindIdentity::new("fed-computer:peer", "fed");
        let reserve = |state: &mut ScopeState| {
            scopes
                .try_reserve_route(
                    state,
                    peer,
                    "new-module",
                    CallSurfaceKind::Tool,
                    &identity,
                    None,
                    None,
                    false,
                )
                .unwrap()
        };
        let RouteReservation::Wait(close) = reserve(&mut state) else {
            panic!("the triggering bind must wait for its idle victim's credit");
        };
        assert!(
            !close.closes.is_empty(),
            "the bind waits for its victim's close to return"
        );
        for task in &close.closes {
            assert!(task.wait().await.closed);
        }
        let RouteReservation::Wait(grace) = reserve(&mut state) else {
            panic!("the freed credit still observes the provider grace");
        };
        assert!(grace.closes.is_empty());
        assert_eq!(
            grace.until,
            Some(tokio::time::Instant::now() + Duration::from_secs(30))
        );
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(matches!(reserve(&mut state), RouteReservation::Ready(_)));
    }
    assert_eq!(state.routes.len(), 256);
    assert!(state
        .routes
        .iter()
        .any(|route| route.module == "new-module"));
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn federated_claim_regression_failed_cleanup_keeps_the_ref_budgeted_until_ack() {
    let (mut scopes, mut harness, directory) = scope_test_manager("claim-cleanup-retry").await;
    let control = Arc::new(ScriptedScopeControl::default());
    Arc::get_mut(&mut scopes).unwrap().handle = control.clone();
    let peer = seed_scope_test_peer(&scopes, &directory);
    let provider = Principal::Reserved {
        module_id: "stub".into(),
    };
    scopes
        .providers
        .write()
        .unwrap()
        .insert("stub".into(), opted_in(provider.clone()));
    seed_scope_test_base(&scopes, &control, peer, Some(provider)).await;
    *control.fail_before_apply.lock().unwrap() = [false, true, true].into();
    control.lose_reply.lock().unwrap().push_back(true);
    let identity = subc_protocol::BindIdentity::new("fed-computer:peer", "fed");
    let first = serde_json::json!({"kind":"agent","agent_id":"sage"});
    assert!(matches!(
        scopes
            .prepare_claim(
                peer,
                "stub",
                CallSurfaceKind::Tool,
                identity.clone(),
                Some(&first),
                None,
                1,
                32,
                None,
            )
            .await,
        Err("fed_busy")
    ));
    let original_ref = control.calls.lock().unwrap()[0].upsert[0].scope_ref.clone();
    let other = serde_json::json!({"kind":"agent","agent_id":"other"});
    assert!(matches!(
        scopes
            .prepare_claim(
                peer,
                "stub",
                CallSurfaceKind::Tool,
                identity.clone(),
                Some(&other),
                None,
                1,
                32,
                None,
            )
            .await,
        Err("fed_busy")
    ));
    {
        let state = scopes.state.lock().unwrap();
        assert_eq!(state.uncertain_claims.len(), 1);
        assert_eq!(state.peer_claim_count(peer), 1);
        assert_eq!(state.claim_creations.len(), 1);
    }
    assert!(control.live.lock().unwrap().contains_key(&original_ref));
    let prepared = scopes
        .prepare_claim(
            peer,
            "stub",
            CallSurfaceKind::Tool,
            identity,
            Some(&first),
            None,
            1,
            32,
            None,
        )
        .await
        .unwrap();
    {
        let state = scopes.state.lock().unwrap();
        assert!(state.uncertain_claims.is_empty());
        assert_eq!(state.claims.len(), 1);
        assert_ne!(
            state.claims.values().next().unwrap().record.scope_ref,
            original_ref,
            "a confirmed end requires a fresh ref, never a daemon tombstone collision"
        );
    }
    assert!(!control.live.lock().unwrap().contains_key(&original_ref));
    drop(prepared);
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test(start_paused = true)]
async fn started_close_keeps_credit_until_owned_close_and_grace_finish() {
    let (mut scopes, mut harness, directory) = scope_test_manager("owned-close-cancel").await;
    let dispatch = ConsumerDispatchShared::disconnected();
    Arc::get_mut(&mut scopes).unwrap().dispatch = Arc::downgrade(&dispatch);
    let peer = DeviceKeypair::generate().unwrap().public();
    {
        let mut state = scopes.state.lock().unwrap();
        for index in 0..256 {
            let activity = ClaimActivity::new(tokio::time::Instant::now());
            if index != 0 {
                activity.pins.store(1, Ordering::SeqCst);
            }
            state.routes.push(ClaimRoute {
                peer,
                module: format!("module-{index}"),
                surface: CallSurfaceKind::Tool,
                watch: false,
                target_pin: None,
                selector: None,
                identity: subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
                activity,
                closed_at: None,
                close_task: None,
            });
        }
    }
    let (entered, release) = dispatch.pause_next_close();
    // Starting a close never waits for it, so the starter returning (or its
    // caller's deadline passing) cannot end the close or free its credit.
    scopes
        .close_matching_routes(&mut scopes.state.lock().unwrap(), |route| {
            route.module == "module-0"
        })
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), entered)
        .await
        .unwrap()
        .unwrap();
    let task = {
        let state = scopes.state.lock().unwrap();
        assert_eq!(state.routes.len(), 256);
        assert_eq!(
            state.route_victim(peer),
            Err(()),
            "a close in progress is not an idle route to reuse"
        );
        Arc::clone(state.routes[0].close_task.as_ref().unwrap())
    };
    tokio::time::advance(Duration::from_secs(300)).await;
    assert!(
        task.finished_at().is_none(),
        "the close has not returned despite the caller's deadline"
    );
    scopes
        .close_matching_routes(&mut scopes.state.lock().unwrap(), |_| false)
        .unwrap();
    assert_eq!(scopes.state.lock().unwrap().routes.len(), 256);
    assert!(
        release.send(()).is_ok(),
        "the close outlives the call that started it"
    );
    assert!(task.wait().await.closed);
    tokio::time::advance(Duration::from_secs(29)).await;
    scopes
        .close_matching_routes(&mut scopes.state.lock().unwrap(), |_| false)
        .unwrap();
    assert_eq!(scopes.state.lock().unwrap().routes.len(), 256);
    tokio::time::advance(Duration::from_secs(1)).await;
    scopes
        .close_matching_routes(&mut scopes.state.lock().unwrap(), |_| false)
        .unwrap();
    assert_eq!(scopes.state.lock().unwrap().routes.len(), 255);
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

/// The dispatcher records each route's build class (release build or not),
/// keyed by its scope. Each claim gets a fresh scope reference, so a record keyed by
/// an ended claim scope can never be looked up again. Ending the claim must
/// drop it, or the record map grows by one entry per claim for the life of
/// the process. The live base scope's record stays.
#[tokio::test(start_paused = true)]
async fn ended_claim_scope_forgets_its_route_build_class_records() {
    let (mut scopes, mut harness, directory) = scope_test_manager("claim-build-classes").await;
    let control = Arc::new(ScriptedScopeControl::default());
    let dispatch = ConsumerDispatchShared::disconnected();
    let manager = Arc::get_mut(&mut scopes).unwrap();
    manager.handle = control.clone();
    manager.dispatch = Arc::downgrade(&dispatch);
    let peer = seed_scope_test_peer(&scopes, &directory);
    seed_scope_test_base(&scopes, &control, peer, None).await;
    let target = subc_protocol::RouteTarget::ToolProvider {
        module_id: "stub".into(),
    };
    let identity = subc_protocol::BindIdentity::new("fed-computer:peer", "fed");
    let base = {
        let state = scopes.state.lock().unwrap();
        let base = &state.bases[&peer].record;
        ScopeSelector::new(
            scopes.owner.clone(),
            &base.scope_ref,
            Some(base.scope_epoch),
        )
    };
    dispatch
        .rebind_route_for_build_class(&target, &identity, Some(&base), None)
        .await;
    for agent in ["first", "second", "third"] {
        let key = seed_scope_test_claim(&scopes, &control, peer, agent, None).await;
        let claim = {
            let state = scopes.state.lock().unwrap();
            let record = &state.claims[&key].record;
            ScopeSelector::new(
                scopes.owner.clone(),
                &record.scope_ref,
                Some(record.scope_epoch),
            )
        };
        dispatch
            .rebind_route_for_build_class(&target, &identity, Some(&claim), None)
            .await;
        assert_eq!(dispatch.route_build_class_count(), 2);
        let eviction = {
            let mut state = scopes.state.lock().unwrap();
            scopes.begin_eviction(&mut state, &key).unwrap()
        };
        tokio::time::timeout(Duration::from_secs(60), scopes.finish_eviction(eviction))
            .await
            .unwrap()
            .unwrap();
        assert!(!scopes.state.lock().unwrap().claims.contains_key(&key));
        assert_eq!(
            dispatch.route_build_class_count(),
            1,
            "only the live base scope's build class may remain after {agent} ended"
        );
    }
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test(start_paused = true)]
async fn expired_routes_forget_build_classes_without_ending_the_scope() {
    let (mut scopes, mut harness, directory) = scope_test_manager("route-build-class-expiry").await;
    let control = Arc::new(ScriptedScopeControl::default());
    let dispatch = ConsumerDispatchShared::disconnected();
    let manager = Arc::get_mut(&mut scopes).unwrap();
    manager.handle = control.clone();
    manager.dispatch = Arc::downgrade(&dispatch);
    let peer = seed_scope_test_peer(&scopes, &directory);
    seed_scope_test_base(&scopes, &control, peer, None).await;
    let base = {
        let state = scopes.state.lock().unwrap();
        let record = &state.bases[&peer].record;
        ScopeSelector::new(
            scopes.owner.clone(),
            &record.scope_ref,
            Some(record.scope_epoch),
        )
    };
    let identity = subc_protocol::BindIdentity::new("fed-computer:peer", "fed");
    for (module, selector) in [("scoped", Some(base)), ("legacy", None)] {
        let target = subc_protocol::RouteTarget::ToolProvider {
            module_id: module.into(),
        };
        dispatch
            .rebind_route_for_build_class(&target, &identity, selector.as_ref(), None)
            .await;
        scopes
            .bind_route(
                peer,
                module,
                CallSurfaceKind::Tool,
                identity.clone(),
                selector.clone(),
                None,
                false,
            )
            .await
            .unwrap();
        let close = {
            let mut state = scopes.state.lock().unwrap();
            scopes
                .close_matching_routes(&mut state, |route| route.module == module)
                .unwrap();
            state.routes[0].close_task.clone().unwrap()
        };
        assert!(close.wait().await.closed);
        assert_eq!(
            dispatch.route_build_class_count(),
            1,
            "memo is kept until the credit expires"
        );
        if selector.is_some() {
            let reopened = scopes
                .bind_route(
                    peer,
                    module,
                    CallSurfaceKind::Tool,
                    identity.clone(),
                    selector,
                    None,
                    false,
                )
                .await
                .unwrap();
            tokio::time::advance(PROVIDER_ROUTE_CLOSE_GRACE).await;
            let close = {
                let mut state = scopes.state.lock().unwrap();
                scopes.close_matching_routes(&mut state, |_| false).unwrap();
                assert_eq!(state.routes.len(), 1, "only the new route keeps its credit");
                assert_eq!(
                    dispatch.route_build_class_count(),
                    1,
                    "the reopened route still uses the memo"
                );
                drop(reopened);
                scopes.close_matching_routes(&mut state, |_| true).unwrap();
                state.routes[0].close_task.clone().unwrap()
            };
            assert!(close.wait().await.closed);
        }
        tokio::time::advance(PROVIDER_ROUTE_CLOSE_GRACE).await;
        let mut state = scopes.state.lock().unwrap();
        scopes.close_matching_routes(&mut state, |_| false).unwrap();
        assert!(state.routes.is_empty());
        assert!(state.bases.contains_key(&peer));
        assert_eq!(
            dispatch.route_build_class_count(),
            0,
            "expired {module} route left a build-class memo"
        );
    }
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

/// Evicting one peer's idle claim waits out its route's close grace. That wait
/// must not hold the scope state every peer's dispatch shares.
#[tokio::test(start_paused = true)]
async fn claim_eviction_grace_does_not_stall_another_peers_installed_claim() {
    let (mut scopes, mut harness, directory) = scope_test_manager("evict-other-peer").await;
    let control = Arc::new(ScriptedScopeControl::default());
    let dispatch = ConsumerDispatchShared::disconnected();
    let manager = Arc::get_mut(&mut scopes).unwrap();
    manager.handle = control.clone();
    manager.dispatch = Arc::downgrade(&dispatch);
    let provider = Principal::Reserved {
        module_id: "stub".into(),
    };
    scopes
        .providers
        .write()
        .unwrap()
        .insert("stub".into(), opted_in(provider.clone()));
    let evicting = seed_scope_test_peer(&scopes, &directory);
    let other = seed_scope_test_peer(&scopes, &directory);
    for peer in [evicting, other] {
        seed_scope_test_base(&scopes, &control, peer, Some(provider.clone())).await;
    }
    let old =
        seed_scope_test_claim(&scopes, &control, evicting, "old", Some(provider.clone())).await;
    seed_scope_test_claim(&scopes, &control, other, "sage", Some(provider.clone())).await;
    {
        let mut state = scopes.state.lock().unwrap();
        let reference = state.claims[&old].record.scope_ref.clone();
        state.routes.push(ClaimRoute {
            peer: evicting,
            module: "stub".into(),
            surface: CallSurfaceKind::Tool,
            watch: false,
            target_pin: None,
            selector: Some(ScopeSelector::new(
                scopes.owner.clone(),
                &reference,
                Some(1),
            )),
            identity: subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
            activity: ClaimActivity::new(tokio::time::Instant::now()),
            closed_at: None,
            close_task: None,
        });
    }
    let wake = scopes.close_notifier();
    let closed = wake.notified();
    tokio::pin!(closed);
    closed.as_mut().enable();
    let eviction = tokio::spawn({
        let scopes = Arc::clone(&scopes);
        async move {
            scopes
                .prepare_claim(
                    evicting,
                    "stub",
                    CallSurfaceKind::Tool,
                    subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
                    Some(&serde_json::json!({"kind":"agent","agent_id":"new"})),
                    None,
                    1,
                    32,
                    None,
                )
                .await
                .map(drop)
        }
    });
    tokio::time::timeout(Duration::from_secs(30), &mut closed)
        .await
        .expect("the evicted claim's route close finishes");
    let started = tokio::time::Instant::now();
    let unrelated = tokio::time::timeout(
        Duration::from_secs(1),
        scopes.prepare_claim(
            other,
            "stub",
            CallSurfaceKind::Tool,
            subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
            Some(&serde_json::json!({"kind":"agent","agent_id":"sage"})),
            None,
            1,
            32,
            None,
        ),
    )
    .await;
    assert!(
        matches!(unrelated, Ok(Ok(_))),
        "another peer's installed claim must not wait for the eviction's close grace"
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(
        !eviction.is_finished(),
        "the eviction still observes the grace"
    );
    {
        let state = scopes.state.lock().unwrap();
        assert_eq!(
            state.peer_claim_count(evicting),
            1,
            "the ending claim keeps its slot until its end is acknowledged"
        );
        assert!(state.claims.contains_key(&old));
    }
    drop(unrelated);
    tokio::time::timeout(Duration::from_secs(60), eviction)
        .await
        .expect("the eviction completes after the grace")
        .unwrap()
        .unwrap();
    {
        let state = scopes.state.lock().unwrap();
        assert!(!state.claims.contains_key(&old));
        assert_eq!(state.peer_claim_count(evicting), 1);
    }
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test(start_paused = true)]
async fn forwarder_placement_timeout_does_not_cancel_or_multiply_evictions() {
    use crate::forwarder::{Forwarder, InboundCall, RingAdmission};

    let (mut scopes, mut harness, directory) =
        scope_test_manager("eviction-placement-timeout").await;
    let control = Arc::new(ScriptedScopeControl::default());
    let shared = ConsumerDispatchShared::disconnected();
    shared.enable_scripted_target_pins();
    let manager = Arc::get_mut(&mut scopes).unwrap();
    manager.handle = control.clone();
    manager.dispatch = Arc::downgrade(&shared);
    let provider = Principal::Reserved {
        module_id: "stub".into(),
    };
    manager
        .providers
        .write()
        .unwrap()
        .insert("stub".into(), opted_in(provider.clone()));
    let key = seed_scope_test_peer(&scopes, &directory);
    seed_scope_test_base(&scopes, &control, key, Some(provider.clone())).await;
    let identity = subc_protocol::BindIdentity::new("fed-computer:peer", "fed");
    for agent in ["first", "second"] {
        let claim_key =
            seed_scope_test_claim(&scopes, &control, key, agent, Some(provider.clone())).await;
        let selector = ScopeSelector::new(
            scopes.owner.clone(),
            &scopes.state.lock().unwrap().claims[&claim_key]
                .record
                .scope_ref,
            Some(1),
        );
        scopes
            .bind_route(
                key,
                "stub",
                CallSurfaceKind::Tool,
                identity.clone(),
                Some(selector),
                None,
                false,
            )
            .await
            .unwrap();
    }
    shared
        .federated_scopes
        .set(Arc::clone(&scopes))
        .ok()
        .unwrap();
    shared.set_scripted_outcome(crate::forwarder::DispatchOutcome::Response {
        body: b"ok".to_vec(),
        binary: false,
    });
    let dispatch = Arc::new(
        crate::subc::PeerDispatch::new(Arc::clone(&shared), identity).with_federated_peer(key),
    );
    let profile = Profile::parse(
        &serde_json::json!({"expose_profiles": {"test": {"expose": [{"module":"stub","tool":"read"}]}},
            "peers": [{"name":"peer","public_key_hex":key.to_hex(),"max_in_flight":2,
                "expose_profile":"test","bind_identity":{"session":"fed"}}]}).to_string(),
        DeviceKeypair::generate().unwrap().public(),
    ).unwrap();
    let peer = &profile.peers[0];
    let (out, mut replies) = mpsc::channel(8);
    let forwarder = Forwarder::new(
        dispatch,
        Arc::new(RingAdmission::new()),
        Arc::clone(&scopes.store),
        key.fingerprint(),
        2,
        Duration::from_secs(30),
        false,
        u64::MAX,
        out,
    );
    let call = |seq| InboundCall {
        effect: fed_core::frame::EffectRef {
            incarnation: uuid::Uuid::nil().to_string(),
            seq,
        },
        on_behalf_of: Some(serde_json::json!({"kind":"agent","agent_id":"new"})),
        origin: None,
        peer_call_origin_v1: false,
        module: "stub".into(),
        surface: fed_core::frame::CallSurface::Tool,
        mutating: None,
        confirmed_watermark: None,
        peer_mgmt_v1: false,
        authority_snapshot: DispatchAuthoritySnapshot {
            device_class: Some(DeviceClass::Computer),
            effective_verified: true,
            static_expose: peer.expose.clone().into(),
            org_grant_exposure: None,
            exposure_indeterminate: false,
            session_generation: 1,
            authority_generation: 0,
            capability_generation: 0,
            local_membership_generation: 0,
            exposure_provenance: crate::store::ExposureProvenance::Local,
            exposure_generation: 0,
            unavailable_modules: Default::default(),
            restart_offers: None,
            declared_grants: None,
            device_access_pending: false,
            device_enabled: None,
            grant_lease: None,
        },
        deadline_ms: 60_000,
        framed: false,
        body: br#"{"name":"read","arguments":{}}"#.to_vec(),
    };
    for seq in 1..=3 {
        let answer = forwarder
            .on_session_call_at(peer, call(seq), tokio::time::Instant::now())
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&answer.body).unwrap()["code"],
            "fed_busy"
        );
    }
    assert_eq!(
        scopes
            .state
            .lock()
            .unwrap()
            .routes
            .iter()
            .filter(|route| route.close_task.is_some())
            .count(),
        1,
        "retries must not close more claims during the first victim's grace"
    );
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let changed = scopes.route_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if scopes.state.lock().unwrap().peer_claim_count(key) == 1 {
                break;
            }
            changed.await;
        }
    })
    .await
    .expect("eviction completes without another live waiter");
    assert!(forwarder
        .on_session_call_at(peer, call(4), tokio::time::Instant::now())
        .await
        .is_none());
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(30), replies.recv())
            .await
            .unwrap()
            .unwrap()
            .kind,
        "response"
    );
    assert_eq!(shared.dispatched_calls(), 1);
    drop(forwarder);
    drop(shared);
    shutdown_eviction_test(scopes, &mut harness, directory).await;
}

/// A daemon `scope.apply` that has not answered must not hold another
/// device's call. Creating one computer's claim scope waits on the daemon;
/// a phone's call on its own installed base scope needs no scope change and
/// binds its route meanwhile.
#[tokio::test]
async fn parked_scope_apply_does_not_hold_another_devices_unrelated_call() {
    let (mut scopes, mut harness, directory) = scope_test_manager("parked-scope-apply").await;
    let control = Arc::new(ScriptedScopeControl::default());
    Arc::get_mut(&mut scopes).unwrap().handle = control.clone();
    let computer = seed_scope_test_peer(&scopes, &directory);
    let phone = seed_scope_test_peer(&scopes, &directory);
    let provider = Principal::Reserved {
        module_id: "stub".into(),
    };
    scopes
        .providers
        .write()
        .unwrap()
        .insert("stub".into(), opted_in(provider.clone()));
    seed_scope_test_base(&scopes, &control, computer, Some(provider.clone())).await;
    seed_scope_test_base(&scopes, &control, phone, Some(provider)).await;
    let phone_base = control
        .live
        .lock()
        .unwrap()
        .values()
        .find(|record| {
            record
                .attributes
                .federated
                .as_ref()
                .is_some_and(|facts| facts.peer_fingerprint == phone.fingerprint())
        })
        .cloned()
        .expect("the phone's base scope is live");

    let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    *control.park_next_apply.lock().unwrap() = Some((arrived_tx, release_rx));
    let creating = tokio::spawn({
        let scopes = Arc::clone(&scopes);
        async move {
            scopes
                .prepare_claim(
                    computer,
                    "stub",
                    CallSurfaceKind::Tool,
                    subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
                    Some(&serde_json::json!({"kind":"agent","agent_id":"sage"})),
                    None,
                    64,
                    32,
                    None,
                )
                .await
                .map(drop)
        }
    });
    tokio::time::timeout(Duration::from_secs(30), arrived_rx)
        .await
        .expect("the claim creation reaches the daemon")
        .unwrap();

    let selector = ScopeSelector::new(
        scopes.owner.clone(),
        &phone_base.scope_ref,
        Some(phone_base.scope_epoch),
    );
    let lease = tokio::time::timeout(
        Duration::from_secs(30),
        scopes.bind_route(
            phone,
            "stub",
            CallSurfaceKind::Tool,
            subc_protocol::BindIdentity::new("fed-phone:peer", "fed"),
            Some(selector),
            None,
            false,
        ),
    )
    .await
    .expect("another device's scope.apply must not hold this bind")
    .expect("the phone's base scope is current");
    assert!(scopes.route_lease_is_open(&lease).await);
    assert!(
        !creating.is_finished(),
        "the claim creation is still waiting for the daemon"
    );

    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), creating)
        .await
        .expect("the claim creation finishes once the daemon answers")
        .unwrap()
        .expect("the claim scope is created");
    drop(lease);
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

/// Seeds a retained peer with an idle claim the budget fit will pick, plus
/// enough pinned claims to put the peer over the 2,048-scope budget. Returns
/// the idle claim's key and the bases a reconcile would fit.
async fn over_budget_peer_with_idle_claim(
    scopes: &FederatedScopes,
    control: &ScriptedScopeControl,
    directory: &std::path::Path,
) -> ((PublicKey, String), HashMap<PublicKey, BaseScope>) {
    let provider = Principal::Reserved {
        module_id: "stub".into(),
    };
    scopes
        .providers
        .write()
        .unwrap()
        .insert("stub".into(), opted_in(provider.clone()));
    let peer = seed_scope_test_peer(scopes, directory);
    seed_scope_test_base(scopes, control, peer, Some(provider.clone())).await;
    let idle = seed_scope_test_claim(scopes, control, peer, "idle", Some(provider)).await;
    let mut state = scopes.state.lock().unwrap();
    // Pinned claims are never victims, so the idle claim is the only one the
    // fit can end.
    let now = tokio::time::Instant::now();
    for index in 0..2047 {
        state.claims.insert(
            (peer, format!("busy-{index}")),
            budget_claim(&format!("busy-{index}"), now, true),
        );
    }
    let bases = state.bases.clone();
    (idle, bases)
}

/// While the budget fit's `scope.apply` ending an idle claim is in flight,
/// a call for that claim on an already-carried module must not be placed on
/// it: the scope is on its way out, and the end would then remove a claim a
/// call is using.
#[tokio::test]
async fn a_claim_the_budget_fit_is_ending_takes_no_call_until_the_end_is_acknowledged() {
    let (mut scopes, mut harness, directory) = scope_test_manager("budget-end-race").await;
    let control = Arc::new(ScriptedScopeControl::default());
    Arc::get_mut(&mut scopes).unwrap().handle = control.clone();
    let (idle, mut bases) = over_budget_peer_with_idle_claim(&scopes, &control, &directory).await;
    let peer = idle.0;

    let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    *control.park_next_apply.lock().unwrap() = Some((arrived_tx, release_rx));
    let fitting = tokio::spawn({
        let scopes = Arc::clone(&scopes);
        async move {
            let order = scopes.control.lock().await;
            scopes.fit_base_budget(&order, &mut bases).await
        }
    });
    tokio::time::timeout(Duration::from_secs(30), arrived_rx)
        .await
        .expect("the budget fit's end reaches the daemon")
        .unwrap();

    let call = tokio::spawn({
        let scopes = Arc::clone(&scopes);
        async move {
            scopes
                .prepare_claim(
                    peer,
                    "stub",
                    CallSurfaceKind::Tool,
                    subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
                    Some(&serde_json::json!({"kind":"agent","agent_id":"idle"})),
                    None,
                    32,
                    32,
                    None,
                )
                .await
                .map(drop)
        }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !call.is_finished(),
        "a call was placed on a claim whose end is in flight"
    );
    assert_eq!(
        scopes.state.lock().unwrap().claims[&idle]
            .activity
            .pins
            .load(Ordering::SeqCst),
        0,
        "no call pins the ending claim"
    );

    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), fitting)
        .await
        .expect("the budget fit finishes once the daemon answers")
        .unwrap()
        .expect("the budget fits");
    assert!(!scopes.state.lock().unwrap().claims.contains_key(&idle));
    // The claim is gone and every other claim of the peer is pinned, so the
    // waiting call is refused rather than placed on the ended scope.
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(30), call)
            .await
            .expect("the waiting call is answered once the end commits")
            .unwrap(),
        Err("fed_busy")
    ));
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

/// A budget-fit end whose reply is lost may have ended the scope. The claim
/// stays budgeted and unusable until the uncertain-claim cleanup ends it.
#[tokio::test]
async fn a_budget_fit_end_with_an_unknown_outcome_keeps_the_claim_unusable_until_cleanup() {
    let (mut scopes, mut harness, directory) = scope_test_manager("budget-end-lost").await;
    let control = Arc::new(ScriptedScopeControl::default());
    Arc::get_mut(&mut scopes).unwrap().handle = control.clone();
    let (idle, mut bases) = over_budget_peer_with_idle_claim(&scopes, &control, &directory).await;
    let peer = idle.0;
    control.lose_reply.lock().unwrap().push_back(true);
    {
        // Every other claim is pinned, so the fit cannot get under budget and
        // says so; what matters here is what became of the idle claim.
        let order = scopes.control.lock().await;
        let _ = scopes.fit_base_budget(&order, &mut bases).await;
    }
    {
        let state = scopes.state.lock().unwrap();
        assert!(
            state
                .claims
                .get(&idle)
                .is_none_or(|claim| claim.activity.is_ending()),
            "a claim whose end may have happened must not be usable"
        );
        assert!(state.uncertain_claims.contains_key(&idle));
    }
    let refused = scopes
        .prepare_claim(
            peer,
            "stub",
            CallSurfaceKind::Tool,
            subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
            Some(&serde_json::json!({"kind":"agent","agent_id":"idle"})),
            None,
            32,
            32,
            None,
        )
        .await
        .map(drop);
    assert_eq!(refused, Err("fed_busy"));

    {
        let order = scopes.control.lock().await;
        scopes.cleanup_uncertain_claims(&order).await;
    }
    {
        let state = scopes.state.lock().unwrap();
        assert!(!state.uncertain_claims.contains_key(&idle));
        assert!(!state.claims.contains_key(&idle));
    }
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

/// The same rule for an eviction a call starts to make room for its own
/// claim: once the end has been sent, an end whose reply is lost may have
/// ended the scope, so the evicted claim stays budgeted and unusable until
/// the uncertain-claim cleanup ends it, instead of becoming usable again. A
/// later call for it then gets a fresh claim scope.
#[tokio::test]
async fn an_eviction_end_with_an_unknown_outcome_keeps_the_claim_unusable_until_cleanup() {
    let (mut scopes, mut harness, directory) = scope_test_manager("eviction-end-lost").await;
    let control = Arc::new(ScriptedScopeControl::default());
    Arc::get_mut(&mut scopes).unwrap().handle = control.clone();
    let provider = Principal::Reserved {
        module_id: "stub".into(),
    };
    scopes
        .providers
        .write()
        .unwrap()
        .insert("stub".into(), opted_in(provider.clone()));
    let peer = seed_scope_test_peer(&scopes, &directory);
    seed_scope_test_base(&scopes, &control, peer, Some(provider.clone())).await;
    let old = seed_scope_test_claim(&scopes, &control, peer, "old", Some(provider)).await;
    let place = |agent: &'static str| {
        let scopes = Arc::clone(&scopes);
        async move {
            scopes
                .prepare_claim(
                    peer,
                    "stub",
                    CallSurfaceKind::Tool,
                    subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
                    Some(&serde_json::json!({"kind":"agent","agent_id":agent})),
                    None,
                    1,
                    32,
                    None,
                )
                .await
                .map(drop)
        }
    };

    // With room for one claim, a call for a new claim evicts the idle one.
    // The daemon ends its scope, but the reply is lost.
    let evicted_ref = scopes.state.lock().unwrap().claims[&old]
        .record
        .scope_ref
        .clone();
    control.lose_reply.lock().unwrap().push_back(true);
    assert_eq!(place("new").await, Err("fed_busy"));
    {
        let state = scopes.state.lock().unwrap();
        assert!(
            state
                .claims
                .get(&old)
                .is_none_or(|claim| claim.activity.is_ending()),
            "an evicted claim whose end may have happened must not be usable"
        );
        assert!(state.uncertain_claims.contains_key(&old));
    }

    // The next call for that claim first ends the uncertain scope (the
    // uncertain-claim cleanup), then gets a fresh claim scope: never the one
    // whose end may have happened.
    assert_eq!(place("old").await, Ok(()));
    {
        let state = scopes.state.lock().unwrap();
        assert!(!state.uncertain_claims.contains_key(&old));
        assert_ne!(
            state.claims[&old].record.scope_ref, evicted_ref,
            "the call was placed on the claim scope whose end had an unknown outcome"
        );
    }
    assert!(
        control
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| call.end.iter().any(|end| end.scope_ref == evicted_ref))
            .count()
            >= 2,
        "the uncertain end is sent again before the claim is replaced"
    );
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

/// A scope manager with a scripted daemon, a disconnected local dispatch and
/// one opted-in provider, `stub`, for the claim-eviction tests below.
async fn eviction_test_manager(
    tag: &str,
) -> (
    Arc<FederatedScopes>,
    Arc<ScriptedScopeControl>,
    Arc<ConsumerDispatchShared>,
    subc_client_rs::test_support::ModuleHarness,
    PathBuf,
    Principal,
) {
    let (mut scopes, harness, directory) = scope_test_manager(tag).await;
    let control = Arc::new(ScriptedScopeControl::default());
    let dispatch = ConsumerDispatchShared::disconnected();
    let manager = Arc::get_mut(&mut scopes).unwrap();
    manager.handle = control.clone();
    manager.dispatch = Arc::downgrade(&dispatch);
    let provider = Principal::Reserved {
        module_id: "stub".into(),
    };
    manager
        .providers
        .write()
        .unwrap()
        .insert("stub".into(), opted_in(provider.clone()));
    (scopes, control, dispatch, harness, directory, provider)
}

/// Place an attributed tool call for `agent` from `peer` on `stub`.
async fn place_agent_call(
    scopes: &Arc<FederatedScopes>,
    peer: PublicKey,
    agent: &str,
    max_claims: usize,
) -> Result<crate::forwarder::PreparedDispatch, &'static str> {
    scopes
        .prepare_claim(
            peer,
            "stub",
            CallSurfaceKind::Tool,
            subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
            Some(&serde_json::json!({"kind":"agent","agent_id":agent})),
            None,
            max_claims,
            32,
            None,
        )
        .await
}

/// A peer at its own claim cap evicts its own idle claim, which frees room
/// under both caps. Waiting for another peer's eviction cannot lower its own
/// count, and that eviction may wait out the 30 s provider route-close grace.
#[tokio::test(start_paused = true)]
async fn peer_at_its_cap_evicts_its_own_claim_instead_of_waiting_for_another_peers() {
    let (scopes, control, _dispatch, mut harness, directory, provider) =
        eviction_test_manager("evict-own-at-stack-cap").await;
    let full = seed_scope_test_peer(&scopes, &directory);
    let other = seed_scope_test_peer(&scopes, &directory);
    for peer in [full, other] {
        seed_scope_test_base(&scopes, &control, peer, Some(provider.clone())).await;
    }
    let old = seed_scope_test_claim(&scopes, &control, full, "old", Some(provider.clone())).await;
    let draining =
        seed_scope_test_claim(&scopes, &control, other, "draining", Some(provider.clone())).await;
    {
        let mut state = scopes.state.lock().unwrap();
        // Fill the stack cap with pinned claims of a third device, and give
        // the other peer an eviction still draining after its caller left.
        let filler = DeviceKeypair::generate().unwrap().public();
        let now = tokio::time::Instant::now();
        while state.bases.len() + state.live_claim_count() < 2048 {
            let index = state.claims.len();
            state.claims.insert(
                (filler, index.to_string()),
                budget_claim(&format!("filler:{index}"), now, true),
            );
        }
        state.claims[&draining]
            .activity
            .ending
            .store(true, Ordering::SeqCst);
        state.evictions.push(EvictionSlot {
            victim: draining.clone(),
            requester: other,
            waiter: Weak::new(),
            completed: None,
        });
    }
    let placed = tokio::time::timeout(
        Duration::from_secs(5),
        place_agent_call(&scopes, full, "new", 1),
    )
    .await;
    assert!(
        matches!(placed, Ok(Ok(_))),
        "the full peer must evict its own idle claim, not wait for another peer's"
    );
    drop(placed);
    {
        let state = scopes.state.lock().unwrap();
        assert!(!state.claims.contains_key(&old));
        assert_eq!(state.peer_claim_count(full), 1);
        assert!(state.claims.contains_key(&draining));
    }
    shutdown_eviction_test(scopes, &mut harness, directory).await;
}

/// An open, idle route on `claim`'s scope, so evicting the claim waits for
/// the route to close and then for `PROVIDER_ROUTE_CLOSE_GRACE` (30 s, while
/// the daemon may still count the closed route) before the scope can end.
fn open_claim_route(scopes: &FederatedScopes, peer: PublicKey, claim: &(PublicKey, String)) {
    let mut state = scopes.state.lock().unwrap();
    let reference = state.claims[claim].record.scope_ref.clone();
    state.routes.push(ClaimRoute {
        peer,
        module: "stub".into(),
        surface: CallSurfaceKind::Tool,
        watch: false,
        target_pin: None,
        selector: Some(ScopeSelector::new(
            scopes.owner.clone(),
            &reference,
            Some(1),
        )),
        identity: subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
        activity: ClaimActivity::new(tokio::time::Instant::now()),
        closed_at: None,
        close_task: None,
    });
}

/// A placement waiting for its own eviction looks again on every wake. Here
/// it could not clean up an uncertain claim at first because another change
/// held control; once control is free, the cleanup frees a slot and the call
/// is placed without waiting out the 30 s `PROVIDER_ROUTE_CLOSE_GRACE` that
/// the eviction must wait before it can end its claim.
#[tokio::test(start_paused = true)]
async fn booked_placement_cleans_up_and_replans_on_every_wake() {
    let (scopes, control, _dispatch, mut harness, directory, provider) =
        eviction_test_manager("booked-placement-replans").await;
    let peer = seed_scope_test_peer(&scopes, &directory);
    seed_scope_test_base(&scopes, &control, peer, Some(provider.clone())).await;
    let idle = seed_scope_test_claim(&scopes, &control, peer, "idle", Some(provider.clone())).await;
    open_claim_route(&scopes, peer, &idle);
    let lost = (peer, "lost".to_string());
    scopes.state.lock().unwrap().uncertain_claims.insert(
        lost.clone(),
        ScopeRecord::new("claim:lost", 1, ScopeKind::Federated),
    );
    let held = scopes.control.lock().await;
    let call = tokio::spawn({
        let scopes = Arc::clone(&scopes);
        async move { place_agent_call(&scopes, peer, "new", 2).await.map(drop) }
    });
    tokio::time::timeout(Duration::from_secs(1), async {
        while scopes.state.lock().unwrap().evictions.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the call books an eviction of the idle claim");
    drop(held);
    scopes.route_changed.notify_waiters();
    let placed = tokio::time::timeout(Duration::from_secs(5), call).await;
    assert!(
        matches!(placed, Ok(Ok(Ok(())))),
        "the cleaned-up slot must place the call before the eviction finishes"
    );
    {
        let state = scopes.state.lock().unwrap();
        assert!(!state.uncertain_claims.contains_key(&lost));
        assert!(
            state.claims.contains_key(&idle),
            "the eviction is still draining"
        );
        assert_eq!(state.peer_claim_count(peer), 2);
    }
    shutdown_eviction_test(scopes, &mut harness, directory).await;
}

/// A route close that unwinds still reports that it finished, so nothing
/// waiting for it hangs.
#[tokio::test]
async fn route_close_task_reports_finished_when_its_close_unwinds() {
    let task = crate::subc::RouteCloseTask::new(None);
    task.start(async { panic!("route close unwound") });
    let result = tokio::time::timeout(Duration::from_secs(30), task.wait())
        .await
        .expect("an unwound close must still finish");
    assert!(!result.closed);
    assert!(task.is_finished());
}

/// An eviction whose route close never returns gives up at its bound. The
/// claim is quarantined, budgeted and unusable until cleanup ends it, and
/// the peer is free to evict again.
#[tokio::test(start_paused = true)]
async fn hung_route_close_bounds_the_eviction_and_quarantines_the_claim() {
    let (scopes, control, dispatch, mut harness, directory, provider) =
        eviction_test_manager("hung-eviction-close").await;
    let peer = seed_scope_test_peer(&scopes, &directory);
    seed_scope_test_base(&scopes, &control, peer, Some(provider.clone())).await;
    let old = seed_scope_test_claim(&scopes, &control, peer, "old", Some(provider.clone())).await;
    open_claim_route(&scopes, peer, &old);
    let (entered, _hold_close_forever) = dispatch.pause_next_close();
    let call = tokio::spawn({
        let scopes = Arc::clone(&scopes);
        async move { place_agent_call(&scopes, peer, "new", 1).await.map(drop) }
    });
    tokio::time::timeout(Duration::from_secs(1), entered)
        .await
        .expect("the eviction starts closing the route")
        .unwrap();
    let refused = tokio::time::timeout(Duration::from_secs(120), call)
        .await
        .expect("the eviction must give up at its bound")
        .unwrap();
    assert_eq!(refused, Err("fed_busy"));
    {
        let state = scopes.state.lock().unwrap();
        assert!(!state.claims.contains_key(&old));
        assert!(
            state.uncertain_claims.contains_key(&old),
            "the claim stays budgeted until its end is acknowledged"
        );
        assert!(!state.eviction_running(peer));
    }
    let placed = tokio::time::timeout(
        Duration::from_secs(5),
        place_agent_call(&scopes, peer, "new", 1),
    )
    .await;
    assert!(
        matches!(placed, Ok(Ok(_))),
        "cleanup ends the quarantined claim"
    );
    drop(placed);
    assert!(scopes.state.lock().unwrap().uncertain_claims.is_empty());
    shutdown_eviction_test(scopes, &mut harness, directory).await;
}

/// An eviction that gives up before its end goes out leaves the claim
/// usable: nothing may have ended its scope.
#[tokio::test(start_paused = true)]
async fn eviction_that_fails_before_sending_its_end_leaves_the_claim_usable() {
    let (scopes, control, _dispatch, mut harness, directory, provider) =
        eviction_test_manager("eviction-unsent-end").await;
    let peer = seed_scope_test_peer(&scopes, &directory);
    seed_scope_test_base(&scopes, &control, peer, Some(provider.clone())).await;
    let old = seed_scope_test_claim(&scopes, &control, peer, "old", Some(provider.clone())).await;
    scopes.fail_next_generation.store(true, Ordering::SeqCst);
    let refused = tokio::time::timeout(
        Duration::from_secs(5),
        place_agent_call(&scopes, peer, "new", 1),
    )
    .await
    .expect("the failed eviction is reported");
    assert_eq!(refused.map(drop), Err("fed_busy"));
    {
        let state = scopes.state.lock().unwrap();
        assert!(state.uncertain_claims.is_empty(), "no end went out");
        assert!(!state.claims[&old].activity.is_ending());
    }
    assert!(control
        .calls
        .lock()
        .unwrap()
        .iter()
        .all(|call| call.end.is_empty()));
    let reused = tokio::time::timeout(
        Duration::from_secs(5),
        place_agent_call(&scopes, peer, "old", 1),
    )
    .await;
    assert!(matches!(reused, Ok(Ok(_))), "the claim takes calls again");
    drop(reused);
    shutdown_eviction_test(scopes, &mut harness, directory).await;
}

/// Every claim scope requires a stamp, whatever the attribution: if the
/// target is replaced by a registration that does not declare
/// scope-federated/v1, the daemon refuses the route instead of running the
/// call unstamped.
#[tokio::test]
async fn every_claim_scope_kind_is_stamp_required() {
    use serde_json::json;
    let (scopes, control, _dispatch, mut harness, directory, provider) =
        eviction_test_manager("claim-stamp-required").await;
    let peer = seed_scope_test_peer(&scopes, &directory);
    seed_scope_test_base(&scopes, &control, peer, Some(provider)).await;
    let origin = json!({"principal":"reserved:source","project":{"project_id":"project-1","root_key":{"kind":"remote","key":"team/repo"}}});
    let attributions = [
        (Some(json!({"kind":"agent","agent_id":"sage"})), None),
        (
            Some(
                json!({"kind":"worker","owner_module_id":"prefrontal","worker_ref":"a".repeat(64)}),
            ),
            None,
        ),
        (
            Some(json!({"kind":"run","agent_id":"sage","run_id":"run-1"})),
            None,
        ),
        (
            Some(
                json!({"kind":"flow","flow_id":"flow-1","flow_version":1,"flow_install_id":"install-1","flow_code_hash":"a".repeat(64),"agent_id":"sage"}),
            ),
            None,
        ),
        (None, Some(origin)),
    ];
    for (claim, origin) in &attributions {
        let prepared = scopes
            .prepare_claim(
                peer,
                "stub",
                CallSurfaceKind::Tool,
                subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
                claim.as_ref(),
                origin.as_ref(),
                64,
                32,
                None,
            )
            .await
            .unwrap();
        let selector = prepared.selector.clone().unwrap();
        let live = control.live.lock().unwrap();
        let facts = live[&selector.scope_ref]
            .attributes
            .federated
            .as_ref()
            .unwrap();
        assert!(
            facts.stamp_required,
            "the claim scope for {claim:?} / {origin:?} must require a stamp"
        );
    }
    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

/// A display label is never a reason to refuse or hold a call. A claim that
/// already carries the provider places the call at once, and its label is
/// refreshed afterwards. When a refresh's outcome is unknown, the next valid
/// label is applied again even if it matches the label stored here.
#[tokio::test(start_paused = true)]
async fn label_refresh_never_holds_the_call_and_reapplies_after_an_unknown_outcome() {
    let (scopes, control, _dispatch, mut harness, directory, provider) =
        eviction_test_manager("label-refresh-background").await;
    let peer = seed_scope_test_peer(&scopes, &directory);
    seed_scope_test_base(&scopes, &control, peer, Some(provider.clone())).await;
    let key = seed_scope_test_claim(&scopes, &control, peer, "sage", Some(provider)).await;
    let reference = scopes.state.lock().unwrap().claims[&key]
        .record
        .scope_ref
        .clone();
    let live_label = || {
        let live = control.live.lock().unwrap();
        serde_json::to_value(
            &live[&reference]
                .attributes
                .federated
                .as_ref()
                .unwrap()
                .remote_claim,
        )
        .unwrap()["agent_name"]
            .clone()
    };
    let place = |name: &'static str| {
        let scopes = Arc::clone(&scopes);
        async move {
            scopes
                .prepare_claim(
                    peer,
                    "stub",
                    CallSurfaceKind::Tool,
                    subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
                    Some(&serde_json::json!({"kind":"agent","agent_id":"sage","agent_name":name})),
                    None,
                    2,
                    1,
                    None,
                )
                .await
                .map(drop)
        }
    };
    let label_becomes = |expected: &'static str| async move {
        tokio::time::timeout(Duration::from_secs(30), async {
            while live_label() != expected {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the daemon's label never became {expected}"));
    };

    // Another scope change holds control; the call must not wait for it.
    let held = scopes.control.lock().await;
    let placed = tokio::time::timeout(Duration::from_secs(1), place("Sage")).await;
    assert_eq!(placed, Ok(Ok(())), "a new label must not hold the call");
    drop(held);
    label_becomes("Sage").await;

    // The daemon applies this refresh but its reply is lost.
    control.lose_reply.lock().unwrap().push_back(true);
    assert_eq!(place("Renamed").await, Ok(()));
    label_becomes("Renamed").await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    // "Sage" is still the label stored here, but the daemon may hold another.
    assert_eq!(place("Sage").await, Ok(()));
    label_becomes("Sage").await;

    drop(scopes);
    harness.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

use super::*;
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};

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
    let encoded =
        |facts: &FederatedAttributes, verified| serde_json::to_string(&(facts, verified)).unwrap();
    assert_eq!(
        store
            .federated_scope_epoch(peer, &encoded(&facts, true))
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .federated_scope_epoch(peer, &encoded(&facts, true))
            .unwrap(),
        1
    );
    facts.peer_class = FederatedPeerClass::Sim;
    assert_eq!(
        store
            .federated_scope_epoch(peer, &encoded(&facts, true))
            .unwrap(),
        2
    );
    assert_eq!(
        store
            .federated_scope_epoch(peer, &encoded(&facts, false))
            .unwrap(),
        3
    );
    assert_eq!(
        store
            .federated_scope_epoch(peer, &encoded(&facts, true))
            .unwrap(),
        4
    );
    facts.peer_name = "Renamed locally".into();
    assert_eq!(
        store
            .federated_scope_epoch(peer, &encoded(&facts, true))
            .unwrap(),
        5
    );
    assert_eq!(
        store
            .federated_scope_epoch(other, &encoded(&facts, true))
            .unwrap(),
        1
    );
    drop(store);
    let store = FedStore::open(&descriptor).unwrap();
    assert_eq!(
        store
            .federated_scope_epoch(peer, &encoded(&facts, true))
            .unwrap(),
        5
    );
    facts.pairing_id = "store:8".into();
    assert_eq!(
        store
            .federated_scope_epoch(peer, &encoded(&facts, true))
            .unwrap(),
        6
    );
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
            selector: ScopeSelector::new(
                Principal::Reserved {
                    module_id: "callosum".into(),
                },
                "base",
                Some(1),
            ),
            identity: subc_protocol::BindIdentity::new("fed-computer:peer", "fed"),
            activity,
            closed_at: None,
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
    assert!(!release_after_close(now));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(release_after_close(now));
}

#[tokio::test(start_paused = true)]
async fn claims_idle_activity_starts_when_the_last_inflight_call_finishes() {
    let activity = ClaimActivity::new(tokio::time::Instant::now());
    activity.pins.store(2, Ordering::SeqCst);
    let first = ClaimLease(vec![Arc::clone(&activity)]);
    let last = ClaimLease(vec![Arc::clone(&activity)]);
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
            selector: ScopeSelector::new(owner.clone(), reference, Some(1)),
            identity: subc_protocol::BindIdentity::new(
                if watch { "watch" } else { "calls" },
                "fed",
            ),
            activity,
            closed_at: None,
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

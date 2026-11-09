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
                verified: true,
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

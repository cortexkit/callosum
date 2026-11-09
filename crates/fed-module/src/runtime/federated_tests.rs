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

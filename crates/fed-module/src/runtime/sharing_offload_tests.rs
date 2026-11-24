use super::*;
use crate::sharing::{
    self,
    tests::{declaration, entry},
    Declarations, VAULT_OPERATIONS,
};

fn declarations(declared: bool) -> Declarations {
    Declarations::from_catalog(&[entry(
        "claustrum",
        &[VAULT_OPERATIONS[0]],
        declared.then(|| declaration(&[VAULT_OPERATIONS[0]])),
        true,
    )])
}

/// A single async worker makes any inline synchronous wait stop the heartbeat.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn sharing_catalog_install_keeps_the_async_worker_free_and_precedes_publication() {
    let mut local = local_catalog(1);
    local.sharing = declarations(false);
    let (root, shared) = catalog_test_shared(
        "sharing-catalog-offload",
        vec![ScriptedCatalogResult::Catalog(local)],
    );
    let peer = DeviceKeypair::generate().unwrap().public();
    let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
    roster.device_class = Some(DeviceClass::Computer);
    shared.store.roster_upsert(peer, roster.clone()).unwrap();
    shared
        .store
        .sharing_set(
            peer,
            "claustrum",
            "vault",
            Some(&BTreeSet::from([VAULT_OPERATIONS[0].into()])),
        )
        .unwrap();
    let admission = PeerAdmission::new();
    admission.publish_roster_entry(roster);
    shared
        .sharing
        .register(&shared.store, peer, &admission)
        .unwrap();

    // Exercise the startup marker read and a later declaration's retirement
    // write. Both publication paths must wait for the same blocking unit.
    for generation in [1, 2] {
        let (park, progress) = async_progress_probe::probe();
        let catalog_tx = shared.catalog_tx.clone();
        shared.sharing.set_work_hook("catalog", move || {
            let previous = || {
                catalog_tx
                    .borrow()
                    .as_ref()
                    .and_then(|result| result.as_ref().ok())
                    .map(|catalog| catalog.generation)
            };
            assert_eq!(previous(), (generation > 1).then_some(generation - 1));
            park();
            assert_eq!(
                previous(),
                (generation > 1).then_some(generation - 1),
                "the catalog escaped before its declarations were installed"
            );
        });
        let publish_shared = Arc::clone(&shared);
        let mut observed = shared.catalog_tx.subscribe();
        let observer_admission = Arc::clone(&admission);
        let observer = tokio::spawn(async move {
            observed.changed().await.unwrap();
            assert_eq!(
                observed
                    .borrow()
                    .as_ref()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .generation,
                generation
            );
            assert!(observer_admission.authority_snapshot().static_expose.iter().any(|exposure| matches!(exposure, ExposeEntry::Operation { module, operation } if module == "claustrum" && operation == VAULT_OPERATIONS[0])));
        });
        let publish = tokio::spawn(async move {
            if generation == 1 {
                seed_catalog_hub(&publish_shared).await.unwrap();
            } else {
                let mut local = local_catalog(generation);
                local.sharing = declarations(true);
                super::super::catalog::publish_catalog_if_changed(&publish_shared, local)
                    .await
                    .unwrap();
            }
        });
        assert!(
            progress.await.unwrap(),
            "sharing catalog work blocked the only async worker"
        );
        publish.await.unwrap();
        observer.await.unwrap();
    }
    assert!(shared.store.sharing_builtin_retired().unwrap());
    shared.shutdown.cancel();
    drop(shared);
    std::fs::remove_dir_all(root).unwrap();
}

/// A declaration install that failed for a daemon catalog generation is
/// retried by the next catalog poll even though that generation has not
/// changed: the fail-closed projection it left must not stand until some
/// unrelated catalog change.
#[tokio::test]
async fn failed_sharing_install_is_retried_without_a_new_catalog_generation() {
    let mut local = local_catalog(1);
    local.sharing = declarations(false);
    let (root, shared) = catalog_test_shared("sharing-install-retry", vec![]);
    let peer = DeviceKeypair::generate().unwrap().public();
    let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
    roster.device_class = Some(DeviceClass::Computer);
    shared.store.roster_upsert(peer, roster.clone()).unwrap();
    shared
        .store
        .sharing_set(
            peer,
            "claustrum",
            "vault",
            Some(&BTreeSet::from([VAULT_OPERATIONS[0].into()])),
        )
        .unwrap();
    let admission = PeerAdmission::new();
    admission.publish_roster_entry(roster);
    shared
        .sharing
        .register(&shared.store, peer, &admission)
        .unwrap();
    let shares_vault = || {
        admission.authority_snapshot().static_expose.iter().any(|exposure| matches!(exposure, ExposeEntry::Operation { module, operation } if module == "claustrum" && operation == VAULT_OPERATIONS[0]))
    };
    // Generation 1's install fails on the marker read, and the catalog is
    // published anyway, as publication does after a failed install.
    assert!(shared
        .sharing
        .catalog_blocking_unit(
            &local.sharing,
            || Err(StoreError::Backend("marker read failed".into())),
            || panic!("no declaration yet"),
        )
        .is_err());
    shared
        .catalog_tx
        .send_replace(Some(Ok(Arc::new(local.clone()))));
    assert!(!shares_vault(), "a failed install closes the share");
    super::super::catalog::publish_catalog_if_changed(&shared, local)
        .await
        .unwrap();
    assert!(
        shares_vault(),
        "the next poll of the same generation reinstalls the declarations"
    );
    shared.shutdown.cancel();
    drop(shared);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn sharing_registration_stays_on_the_peer_creation_blocking_worker() {
    let (root, shared) = catalog_test_shared("sharing-register-offload", vec![]);
    let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    let profile = Profile::parse(&serde_json::json!({
        "device_key_path":"/fixture/key",
        "peers":[{"name":"paired computer","public_key_hex":DeviceKeypair::generate().unwrap().public().to_hex(),"bind_identity":{"project_root":".","session":"sharing-offload"}}]
    }).to_string(), shared.keypair.public()).unwrap();
    let (park, progress) = async_progress_probe::probe();
    shared.sharing.set_work_hook("register", park);
    let worker_runtime = Arc::clone(&runtime);
    let create = tokio::spawn(async move {
        worker_runtime
            .reconcile_profile_peers(&profile)
            .await
            .unwrap();
        assert_eq!(worker_runtime.peer_count(), 1);
    });
    assert!(
        progress.await.unwrap(),
        "sharing approval reads blocked peer creation's async caller"
    );
    create.await.unwrap();
    shared.shutdown.cancel();
    runtime.await_peer_shutdown(Duration::from_secs(30)).await;
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn sharing_target_lookup_keeps_registry_waits_off_the_async_worker() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let fixture = sharing::tests::setup(peer);
    let (park, progress) = async_progress_probe::probe();
    fixture.shared.sharing.set_work_hook("target", park);
    let runtime = Arc::clone(&fixture.runtime);
    let lookup = tokio::spawn(async move {
        let outcome = sharing::set_with(
            Some(runtime),
            Some(&subc_protocol::Principal::Direct),
            &sharing::tests::request(peer, true),
            |_| async { Err(subc_client_rs::OperatorConfirmError::OperationInvalid) },
        )
        .await;
        assert!(
            matches!(outcome, subc_client_rs::HandlerOutcome::Error { code, .. } if code == "fed_operator_confirmation_refused")
        );
    });
    assert!(
        progress.await.unwrap(),
        "sharing target lookup occupied the only async worker"
    );
    lookup.await.unwrap();
    assert!(fixture
        .shared
        .store
        .sharing_approvals(peer)
        .unwrap()
        .is_empty());
}

#[test]
fn sharing_marker_is_cached_and_store_errors_clear_grants_without_reviving_the_builtin() {
    let (root, shared) = catalog_test_shared("sharing-marker-cache", vec![]);
    let registry = &shared.sharing;
    let live_builtin = declarations(false);
    let declared = declarations(true);
    registry
        .catalog_blocking_unit(&live_builtin, || Ok(false), || panic!("no declaration yet"))
        .unwrap();
    registry
        .catalog_blocking_unit(
            &live_builtin,
            || panic!("the successful startup read must be cached"),
            || panic!("no declaration yet"),
        )
        .unwrap();
    assert!(registry
        .catalog_blocking_unit(
            &declared,
            || panic!("cached read"),
            || Err(StoreError::Backend("marker write failed".into()))
        )
        .is_err());
    assert!(registry
        .available(
            &shared.store,
            shared.keypair.public(),
            Some(DeviceClass::Computer)
        )
        .unwrap()
        .is_empty());
    // The write failed, so retry the unknown durable state. Remember that the
    // declaration was seen even if the module subsequently omits it.
    registry
        .catalog_blocking_unit(&live_builtin, || Ok(false), || Ok(()))
        .unwrap();
    assert!(registry
        .available(
            &shared.store,
            shared.keypair.public(),
            Some(DeviceClass::Computer)
        )
        .unwrap()
        .is_empty());
    registry
        .catalog_blocking_unit(
            &declared,
            || panic!("retirement read must stay cached"),
            || panic!("retirement write must not repeat"),
        )
        .unwrap();
    let unreadable = SharingRegistry::default();
    assert!(unreadable
        .catalog_blocking_unit(
            &live_builtin,
            || Err(StoreError::Backend("marker read failed".into())),
            || panic!("no declaration yet")
        )
        .is_err());
    assert!(unreadable
        .available(
            &shared.store,
            shared.keypair.public(),
            Some(DeviceClass::Computer)
        )
        .unwrap()
        .is_empty());
    drop(shared);
    std::fs::remove_dir_all(root).unwrap();
}

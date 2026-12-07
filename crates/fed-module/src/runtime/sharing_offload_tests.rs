use super::*;
use crate::sharing::{
    self,
    tests::{declaration, entry, VAULT_OPERATIONS},
    Declarations,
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

    // Both startup and a later declaration must be installed before publication.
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
            let shares_vault = observer_admission.authority_snapshot().static_expose.iter().any(|exposure| matches!(exposure, ExposeEntry::Operation { module, operation } if module == "claustrum" && operation == VAULT_OPERATIONS[0]));
            assert_eq!(shares_vault, generation == 2);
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
    shared.shutdown.cancel();
    drop(shared);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn unchanged_catalog_does_not_block_an_async_worker_on_an_access_transaction() {
    let (root, shared) = catalog_test_shared("access-edit-catalog-offload", vec![]);
    super::super::catalog::publish_catalog_if_changed(&shared, local_catalog(1))
        .await
        .unwrap();
    let peer = DeviceKeypair::generate().unwrap().public();
    let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
    roster.device_class = Some(DeviceClass::App);
    shared.store.roster_upsert(peer, roster).unwrap();
    let choices = shared.store.device_access_choices(peer).unwrap().unwrap();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let write_shared = Arc::clone(&shared);
    let writer = tokio::task::spawn_blocking(move || {
        write_shared.sharing.edit_device_access(
            &write_shared.store,
            peer,
            &choices,
            "hold-edit",
            |_, _| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Some((crate::store::DeviceAccessEdit::Unchanged, b"{}".to_vec()))
            },
        )
    });
    timeout(Duration::from_secs(30), entered_rx)
        .await
        .unwrap()
        .unwrap();

    let (polled_tx, polled_rx) = std::sync::mpsc::channel();
    let watchdog = std::thread::spawn(move || {
        let worker_progressed = polled_rx.recv_timeout(Duration::from_secs(30)).is_ok();
        release_tx.send(()).unwrap();
        worker_progressed
    });
    let progressed = {
        let publication =
            super::super::catalog::publish_catalog_if_changed(&shared, local_catalog(1));
        tokio::pin!(publication);
        let polled = futures_util::poll!(publication.as_mut());
        let _ = polled_tx.send(());
        let progressed = watchdog.join().unwrap();
        match polled {
            std::task::Poll::Ready(result) => result.unwrap(),
            std::task::Poll::Pending => publication.await.unwrap(),
        }
        progressed
    };
    writer.await.unwrap().unwrap();
    drop(shared);
    std::fs::remove_dir_all(root).unwrap();
    assert!(
        progressed,
        "catalog publication blocked the async worker during a store transaction"
    );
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
            true,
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

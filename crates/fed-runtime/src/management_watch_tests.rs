use super::*;
use crate::device_approvals::{Backend, Pending, PendingList, RequestFailure};
use crate::runtime::qr_pairing_tests::Fixture;
use fed_core::{identity::PublicKey, rdv::approval_wire::EnrollmentView};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::sync::mpsc;

include!("approval_registry_tests.rs");

#[derive(Default)]
struct CloudFixture {
    reads: AtomicUsize,
    renewals: AtomicUsize,
    fail: AtomicBool,
    empty: AtomicBool,
    expired: AtomicBool,
}
fn pending() -> Pending {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/device-approval/responses.json"
    ))
    .unwrap();
    let row: EnrollmentView =
        serde_json::from_value(fixture["pending"]["enrollment"].clone()).unwrap();
    Pending::Join(row)
}
impl Backend for CloudFixture {
    async fn renew(&self, rejected: &str) -> Result<(), HandlerOutcome> {
        assert_eq!(rejected, "test-bearer");
        self.renewals.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn pending(&self) -> Result<PendingList, RequestFailure> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.expired.swap(false, Ordering::SeqCst) {
            return Err(RequestFailure::for_bearer(
                HandlerOutcome::ErrorWithDetail {
                    code: "fed_device_approval_refused".into(),
                    message: "expired".into(),
                    detail: json!({"http_status":401,"cloud_code":"device_token_expired"}),
                },
                "test-bearer",
            ));
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(error("fed_target_unavailable", "offline").into());
        }
        Ok(PendingList {
            account: None,
            rows: if self.empty.load(Ordering::SeqCst) {
                vec![]
            } else {
                vec![pending()]
            },
            unreadable: vec![],
        })
    }
    async fn submit(&self, _: Pending, _: bool) -> Result<Pending, HandlerOutcome> {
        unreachable!()
    }
}
fn subscribe(
    hub: &Arc<ApprovalsHub>,
    cloud: &Arc<CloudFixture>,
    signals: &Signals,
    shutdown: &CancellationToken,
) -> Subscription {
    let cloud = Arc::clone(cloud);
    hub.subscribe(
        move || {
            let cloud = Arc::clone(&cloud);
            async move { device_approvals::tagged_snapshot(cloud.as_ref()).await }
        },
        signals.approvals.subscribe(),
        watch::channel(None).1,
        shutdown.clone(),
    )
}
fn watch_snapshots(
    subscription: &Subscription,
) -> (
    mpsc::UnboundedReceiver<Value>,
    CancellationToken,
    tokio::task::JoinHandle<HandlerOutcome>,
) {
    let (tx, rx) = mpsc::unbounded_channel();
    let end = CancellationToken::new();
    let ended = end.clone();
    let updates = subscription.snapshots.clone();
    let accounts = subscription.accounts.clone();
    let task = tokio::spawn(async move {
        snapshots(
            updates,
            |snapshot| visible_approval_snapshot(snapshot, &accounts),
            move |body| {
                let delivered = tx.send(serde_json::from_slice(&body).unwrap()).is_ok();
                async move { delivered }
            },
            ended.cancelled_owned(),
        )
        .await
    });
    (rx, end, task)
}
async fn next(rx: &mut mpsc::UnboundedReceiver<Value>) -> Value {
    tokio::time::timeout(Duration::from_secs(30), rx.recv())
        .await
        .unwrap()
        .unwrap()
}
async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn approvals_share_refreshes_keep_cache_and_stop_when_idle() {
    let hub = Arc::new(ApprovalsHub::default());
    let cloud = Arc::new(CloudFixture::default());
    let signals = Signals::default();
    let shutdown = CancellationToken::new();
    let mut subscriptions = Vec::new();
    for _ in 0..5 {
        subscriptions.push(subscribe(&hub, &cloud, &signals, &shutdown));
    }
    settle().await;
    assert_eq!(
        cloud.reads.load(Ordering::SeqCst),
        1,
        "five subscribers share the first read"
    );
    let first = subscriptions[0].snapshots.borrow().clone().unwrap();
    assert!(first.body.value()["approvals"][0].get("code").is_none());
    assert_eq!(cloud.renewals.load(Ordering::SeqCst), 0);
    signals.approvals_changed();
    settle().await;
    assert_eq!(cloud.reads.load(Ordering::SeqCst), 2);
    tokio::time::advance(BACKSTOP - Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(
        cloud.reads.load(Ordering::SeqCst),
        2,
        "backstop is not faster than five minutes"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(cloud.reads.load(Ordering::SeqCst), 3);
    subscriptions.clear();
    settle().await;
    signals.approvals_changed();
    tokio::time::advance(Duration::from_secs(10)).await;
    settle().await;
    assert_eq!(
        cloud.reads.load(Ordering::SeqCst),
        3,
        "no cloud reads without a watcher"
    );
    let reconnected = subscribe(&hub, &cloud, &signals, &shutdown);
    assert_eq!(
        reconnected.snapshots.borrow().as_ref(),
        Some(&first),
        "short reconnect gets cache immediately"
    );
    settle().await;
    assert_eq!(
        cloud.reads.load(Ordering::SeqCst),
        4,
        "the notice received while idle is refreshed once on reconnect"
    );
    drop(reconnected);
    settle().await;
    tokio::time::advance(CACHE_GRACE).await;
    settle().await;
    let fresh = subscribe(&hub, &cloud, &signals, &shutdown);
    assert!(
        fresh.snapshots.borrow().is_none(),
        "expired cache is not presented as current"
    );
    settle().await;
    assert_eq!(cloud.reads.load(Ordering::SeqCst), 5);
    drop(fresh);
    shutdown.cancel();
    settle().await;
}

#[tokio::test]
async fn approvals_without_enrollment_are_empty_on_read_and_watch() {
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};

    struct Clock;
    impl crate::rdv_renew::RenewalClock for Clock {
        fn now_ms(&self) -> u64 {
            0
        }
    }

    let f = Fixture::new();
    let store = Arc::new(
        crate::store::FedStore::open(&StorageDescriptor {
            module_id: "unenrolled-approvals".into(),
            storage_namespace: "default".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: f.dir.join("unenrolled.db").to_str().unwrap().into(),
            },
        })
        .unwrap(),
    );
    let secrets = Arc::new(crate::secret_source::SecretSource::from_keypair(
        f.local.clone(),
        store.clone(),
    ));
    let control = "no cloud URL required";
    let http = Arc::new(crate::rdv_renew::tests::FakeHttp::new());
    let renewal = Arc::new(crate::rdv_renew::with_transport(
        secrets.clone(),
        control,
        http.clone(),
        Arc::new(Clock),
    ));
    let cloud = device_approvals::Cloud::new(secrets, control.into(), renewal);
    let request = json!({"method":device_approvals::READ,"params":{}});
    let read = device_approvals::read(Some(&cloud), Some(&Principal::Direct), &request).await;
    assert_eq!(
        read,
        HandlerOutcome::Response(br#"{"approvals":[]}"#.to_vec())
    );

    let shutdown = CancellationToken::new();
    let reader = cloud.clone();
    let subscription = cloud.watch.subscribe(
        move || {
            let reader = reader.clone();
            async move { device_approvals::tagged_snapshot(&reader).await }
        },
        store.management_signals.approvals.subscribe(),
        cloud.accounts.clone(),
        shutdown.clone(),
    );
    let (mut notices, ended, task) = watch_snapshots(&subscription);
    assert_eq!(next(&mut notices).await, json!({"approvals": []}));
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
    shutdown.cancel();

    store
        .set_enrollment_fields(&[("account_id", json!("previous-account"))])
        .unwrap();
    let read = device_approvals::read(Some(&cloud), Some(&Principal::Direct), &request).await;
    assert!(matches!(read, HandlerOutcome::Error { code, .. } if code == "fed_target_unavailable"));
    assert_eq!(http.count(), 0);
}

#[tokio::test]
async fn approvals_watch_does_not_publish_a_fetch_for_the_previous_account() {
    let hub = Arc::new(ApprovalsHub::default());
    let signals = Signals::default();
    let shutdown = CancellationToken::new();
    let (accounts, account_changes) = watch::channel(Some("account-a".to_owned()));
    let (read_started, mut reads) = mpsc::unbounded_channel();
    let finish_old_request = Arc::new(tokio::sync::Semaphore::new(0));
    let subscription = hub.subscribe(
        {
            let finish_old_request = finish_old_request.clone();
            move || {
                let account = account_changes.borrow().clone();
                let started = read_started.clone();
                let finish_old_request = finish_old_request.clone();
                async move {
                    started.send(account.clone()).unwrap();
                    if account.as_deref() == Some("account-a") {
                        finish_old_request.acquire().await.unwrap().forget();
                    }
                    Ok(ApprovalSnapshot {
                        body: Reply::new(&json!({"approvals":[{"device_name":account}]})),
                        account,
                    })
                }
            }
        },
        signals.approvals.subscribe(),
        accounts.subscribe(),
        shutdown.clone(),
    );
    let (mut notices, stop, watch) = watch_snapshots(&subscription);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(30), reads.recv())
            .await
            .unwrap()
            .unwrap()
            .as_deref(),
        Some("account-a")
    );
    accounts.send_replace(Some("account-b".into()));
    finish_old_request.add_permits(1);
    assert_eq!(
        next(&mut notices).await,
        json!({"approvals":[{"device_name":"account-b"}]})
    );
    stop.cancel();
    assert_eq!(watch.await.unwrap(), HandlerOutcome::Streamed);
    drop(subscription);
    accounts.send_replace(Some("account-c".into()));
    let reconnected = hub.subscribe(
        || async { Err(error("fed_target_unavailable", "offline")) },
        signals.approvals.subscribe(),
        accounts.subscribe(),
        shutdown.clone(),
    );
    assert!(
        reconnected.snapshots.borrow().is_none(),
        "a cache from another account cannot be shown on reconnect"
    );
    shutdown.cancel();
}

#[tokio::test(start_paused = true)]
async fn approvals_failure_retains_snapshot_and_retries_soon_only_after_a_signal() {
    let hub = Arc::new(ApprovalsHub::default());
    let cloud = Arc::new(CloudFixture::default());
    let signals = Signals::default();
    let shutdown = CancellationToken::new();
    let subscription = subscribe(&hub, &cloud, &signals, &shutdown);
    let (mut rx, ended, task) = watch_snapshots(&subscription);
    let first = next(&mut rx).await;
    assert_eq!(
        first,
        device_approvals::snapshot(cloud.as_ref()).await.unwrap(),
        "first notice uses the read's production card builder"
    );
    let reads = cloud.reads.load(Ordering::SeqCst);
    cloud.fail.store(true, Ordering::SeqCst);
    tokio::time::advance(BACKSTOP).await;
    settle().await;
    assert_eq!(cloud.reads.load(Ordering::SeqCst), reads + 1);
    assert_eq!(
        subscription
            .snapshots
            .borrow()
            .as_ref()
            .map(|snapshot| snapshot.body.value()),
        Some(first)
    );
    let reads = cloud.reads.load(Ordering::SeqCst);
    let joined = subscribe(&hub, &cloud, &signals, &shutdown);
    tokio::time::advance(Duration::from_secs(299)).await;
    settle().await;
    assert_eq!(
        cloud.reads.load(Ordering::SeqCst),
        reads,
        "neither a new subscriber nor the failure of a regular read retries early"
    );
    assert!(
        rx.try_recv().is_err(),
        "failure and unchanged snapshots send no notice"
    );
    // After a signal the shown list is known to be old.
    signals.approvals_changed();
    settle().await;
    assert_eq!(cloud.reads.load(Ordering::SeqCst), reads + 1);
    tokio::time::advance(BLANK_RETRY_INITIAL).await;
    settle().await;
    assert_eq!(cloud.reads.load(Ordering::SeqCst), reads + 2);
    cloud.fail.store(false, Ordering::SeqCst);
    cloud.empty.store(true, Ordering::SeqCst);
    cloud.expired.store(true, Ordering::SeqCst);
    assert_eq!(next(&mut rx).await, json!({"approvals":[]}));
    assert_eq!(
        cloud.renewals.load(Ordering::SeqCst),
        1,
        "only a 401 expired-token refusal renews"
    );
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
    drop(joined);
    drop(subscription);
    shutdown.cancel();
    settle().await;
}

#[tokio::test(start_paused = true)]
async fn approvals_blank_hub_reads_for_a_joining_viewer_and_retries_a_failed_first_read() {
    let signals = Signals::default();
    let shutdown = CancellationToken::new();
    for joining_viewer in [true, false] {
        let hub = Arc::new(ApprovalsHub::default());
        let cloud = Arc::new(CloudFixture::default());
        cloud.fail.store(true, Ordering::SeqCst);
        let first = subscribe(&hub, &cloud, &signals, &shutdown);
        let (mut notices, ended, task) = watch_snapshots(&first);
        settle().await;
        assert_eq!(cloud.reads.load(Ordering::SeqCst), 1);
        assert!(first.snapshots.borrow().is_none());
        tokio::time::advance(Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(
            cloud.reads.load(Ordering::SeqCst),
            1,
            "blank retries must not spin"
        );
        cloud.fail.store(false, Ordering::SeqCst);

        if joining_viewer {
            let second = subscribe(&hub, &cloud, &signals, &shutdown);
            settle().await;
            assert_eq!(
                cloud.reads.load(Ordering::SeqCst),
                2,
                "joining a blank hub should refresh without waiting for its retry timer"
            );
            assert!(second.snapshots.borrow().is_some());
        } else {
            assert!(
                tokio::time::timeout(Duration::from_secs(20), notices.recv())
                    .await
                    .unwrap()
                    .is_some(),
                "a blank hub must retry before the backstop even without a new viewer"
            );
            assert_eq!(cloud.reads.load(Ordering::SeqCst), 2);
        }
        ended.cancel();
        assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
    }
    shutdown.cancel();
}

#[tokio::test(start_paused = true)]
async fn snapshots_are_throttled_coalesced_and_never_repeated() {
    let (tx, rx) = watch::channel(Some(json!({"approvals":[]})));
    let (out, mut notices) = mpsc::unbounded_channel();
    let ended = CancellationToken::new();
    let stop = ended.clone();
    let task = tokio::spawn(async move {
        snapshots(
            rx,
            |snapshot| snapshot.map(|value| Snapshot::exact(Reply::new(&value))),
            move |body| {
                out.send((
                    Instant::now(),
                    serde_json::from_slice::<Value>(&body).unwrap(),
                ))
                .unwrap();
                async { true }
            },
            stop.cancelled_owned(),
        )
        .await
    });
    let first = notices.recv().await.unwrap();
    tx.send_replace(Some(json!({"approvals":[1]})));
    settle().await;
    tokio::time::advance(Duration::from_millis(400)).await;
    tx.send_replace(Some(json!({"approvals":[2]})));
    settle().await;
    assert!(notices.try_recv().is_err());
    tokio::time::advance(Duration::from_millis(600)).await;
    let changed = notices.recv().await.unwrap();
    assert!(changed.0 - first.0 >= crate::devices_watch::NOTICE_INTERVAL);
    assert_eq!(changed.1, json!({"approvals":[2]}));
    tx.send_replace(Some(changed.1));
    tokio::time::advance(Duration::from_secs(10)).await;
    settle().await;
    assert!(notices.try_recv().is_err());
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
}

fn registry(f: &Fixture, peer: PublicKey, name: &str) {
    let own = f.local.public();
    let binding = f.store.qr_account_binding().unwrap().unwrap();
    f.store
        .rdv_apply_authoritative_registry_snapshot_bound(
            &[
                (own, &[], None, None, false),
                (peer, &[], None, None, false),
            ],
            2,
            &[(own, "macos"), (peer, "linux")],
            &[(own, "This computer"), (peer, name)],
            Some(&binding),
            &[],
        )
        .unwrap();
}
fn start_candidates(
    f: &Fixture,
    pairing: Arc<computer_pairing::LocalPairing>,
) -> (
    mpsc::UnboundedReceiver<Value>,
    CancellationToken,
    tokio::task::JoinHandle<HandlerOutcome>,
) {
    let changes = f.store.management_signals.subscribe_pairing();
    let online = f.store.management_signals.account_online.subscribe();
    let probe = f.store.external_revision(LOCAL_BACKSTOP);
    let (tx, rx) = mpsc::unbounded_channel();
    let ended = CancellationToken::new();
    let stop = ended.clone();
    let task = tokio::spawn(async move {
        candidates(
            &pairing,
            changes,
            online,
            probe,
            move |body| {
                let delivered = tx.send(serde_json::from_slice(&body).unwrap()).is_ok();
                async move { delivered }
            },
            stop.cancelled_owned(),
        )
        .await
    });
    (rx, ended, task)
}

#[tokio::test]
async fn candidate_watch_reads_on_shared_revision_but_not_while_it_is_unchanged() {
    use std::{cell::Cell, future::ready};

    tokio::time::pause();
    let (signal, changes) = watch::channel(0);
    let (_online, online) = watch::channel(Default::default());
    let (version, external) = watch::channel(0);
    let (snapshots, _notices) = watch::channel(None);
    let snapshots_read = Cell::new(0);
    let updates = candidate_updates(changes, online, external, &snapshots, || {
        snapshots_read.set(snapshots_read.get() + 1);
        ready(HandlerOutcome::Response(b"{}".to_vec()))
    });
    tokio::pin!(updates);
    assert!(futures_util::poll!(&mut updates).is_pending());
    assert_eq!(snapshots_read.get(), 1);

    signal.send_replace(1);
    assert!(futures_util::poll!(&mut updates).is_pending());
    // Reads are at least one notice interval apart, so the signalled change
    // is read when the interval after the first read has passed.
    tokio::time::advance(crate::devices_watch::NOTICE_INTERVAL + Duration::from_millis(1)).await;
    assert!(futures_util::poll!(&mut updates).is_pending());
    assert_eq!(snapshots_read.get(), 2);

    tokio::time::advance(LOCAL_BACKSTOP + Duration::from_millis(1)).await;
    assert!(futures_util::poll!(&mut updates).is_pending());
    assert_eq!(
        snapshots_read.get(),
        2,
        "no candidate snapshot is needed when the store revision is unchanged"
    );

    version.send_replace(1);
    assert!(futures_util::poll!(&mut updates).is_pending());
    assert_eq!(
        snapshots_read.get(),
        3,
        "a change detected by the shared probe must wake the watch"
    );
}

/// A burst of pairing signals costs at most two candidate reads: the first
/// change is read at once and the rest of the burst is folded into one more.
#[tokio::test]
async fn candidate_watch_folds_a_burst_of_pairing_signals_into_two_reads() {
    use std::future::ready;
    let (signal, changes) = watch::channel(0u64);
    let (_online, online) = watch::channel(Default::default());
    let (_version, external) = watch::channel(0u64);
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&reads);
    let updates = tokio::spawn(async move {
        let (snapshots, _notices) = watch::channel(None);
        candidate_updates(changes, online, external, &snapshots, move || {
            counted.fetch_add(1, Ordering::SeqCst);
            ready(HandlerOutcome::Response(b"{}".to_vec()))
        })
        .await
    });
    tokio::time::timeout(Duration::from_secs(30), async {
        while reads.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the first snapshot was never read");
    for revision in 1..=50 {
        signal.send_replace(revision);
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    // Long enough for the folded read at the end of the notice interval.
    tokio::time::sleep(crate::devices_watch::NOTICE_INTERVAL + Duration::from_millis(500)).await;
    let burst_reads = reads.load(Ordering::SeqCst) - 1;
    assert!(
        (1..=2).contains(&burst_reads),
        "{burst_reads} reads for one burst of 50 signals"
    );
    updates.abort();
}

/// Registry writes that change only timestamps are presence traffic: they
/// must not wake the pairing watches, while a change those watches show
/// (here a device's registry name) still does.
#[test]
fn registry_timestamp_churn_does_not_wake_pairing_watches() {
    let f = Fixture::new();
    let peer = PublicKey::from_hex(&"11".repeat(32)).unwrap();
    registry(&f, peer, "Build box");
    let mut changes = f.store.management_signals.subscribe_pairing();
    changes.borrow_and_update();
    registry(&f, peer, "Build box");
    assert!(
        !changes.has_changed().unwrap(),
        "an unchanged registry snapshot woke the pairing watches"
    );
    registry(&f, peer, "Renamed box");
    assert!(
        changes.has_changed().unwrap(),
        "a renamed device must wake them"
    );
}

#[tokio::test]
async fn automatic_candidates_watch_follows_catalog_declarations() {
    use crate::{runtime::SharingRegistry, sharing};

    let f = Fixture::new();
    let pairing = computer_pairing::LocalPairing::from_store(
        f.path.clone(),
        Arc::clone(&f.store),
        f.local.public(),
    );
    let (mut rx, ended, task) = start_candidates(&f, pairing);
    let first = next(&mut rx).await;
    assert_eq!(first["registry"], "synced");

    let sharing = SharingRegistry::default();
    let declared = sharing::Declarations::from_catalog(&[sharing::tests::entry(
        "entorhinal",
        &["hub.move_status"],
        Some(
            json!({"shares":[{"id":"hub-move","label":"Check hub movement","operations":["hub.move_status"],"peer_classes":["computer"]}]}),
        ),
        true,
    )]);
    sharing.catalog(&f.store, &declared);
    assert_eq!(
        next(&mut rx).await,
        json!({"registry":"synced","devices":[],"automatic_shares":[
            {"module":"entorhinal","share":"hub-move","label":"Check hub movement"}
        ]})
    );

    let unchanged = f.store.management_signals.subscribe_pairing();
    sharing.catalog(&f.store, &declared);
    assert!(!unchanged.has_changed().unwrap());

    sharing.catalog(&f.store, &sharing::Declarations::default());
    assert_eq!(next(&mut rx).await, first);
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
}

#[tokio::test]
async fn candidates_follow_registry_roster_and_external_connection_changes() {
    let f = Fixture::new();
    let peer = PublicKey::from_hex(&"11".repeat(32)).unwrap();
    let pairing = computer_pairing::LocalPairing::new(
        f.dir.join("profile.json"),
        f.path.clone(),
        f.local.public(),
    );
    let (mut rx, ended, task) = start_candidates(&f, Arc::clone(&pairing));
    let first = next(&mut rx).await;
    assert_eq!(
        first,
        json!({"registry":"synced","devices":[],"automatic_shares":[]})
    );
    let HandlerOutcome::Response(read) =
        computer_pairing::candidates(Some(&pairing), &json!({"params":{}})).await
    else {
        panic!("read refused")
    };
    assert_eq!(serde_json::to_vec(&first).unwrap(), read);
    registry(&f, peer, "Build box");
    let available = next(&mut rx).await;
    assert_eq!(available["devices"][0]["state"], "available");
    f.store
        .roster_upsert(
            peer,
            crate::roster::RosterEntry::local(crate::roster::LocalTrust::Verified, 1),
        )
        .unwrap();
    assert_eq!(next(&mut rx).await["devices"][0]["state"], "paired");
    let conn = rusqlite::Connection::open(&f.path).unwrap();
    conn.execute(
        "UPDATE roster SET provenance = 'local_revoked' WHERE peer_pubkey_hex = ?1",
        [peer.to_hex()],
    )
    .unwrap();
    assert_eq!(
        next(&mut rx).await["devices"][0]["state"],
        "unavailable",
        "a separate connection is found by the local revision backstop"
    );
    assert!(tokio::time::timeout(Duration::from_millis(1200), rx.recv())
        .await
        .is_err());
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
}

#[tokio::test]
async fn watches_refuse_non_direct_callers_and_bad_params_before_notices() {
    for method in [
        crate::PAIRING_CANDIDATES_WATCH_OPERATION,
        device_approvals::WATCH,
    ] {
        for caller in [
            None,
            Some(Principal::Unverified),
            Some(Principal::Reserved {
                module_id: "prefrontal".into(),
            }),
            Some(Principal::Reserved {
                module_id: "ck".into(),
            }),
        ] {
            let result = serve(
                None,
                None,
                None,
                caller.as_ref(),
                &json!({"method":method,"params":{}}),
                |_| async { panic!("notice before authorization") },
                std::future::pending(),
            )
            .await;
            assert!(
                matches!(result, HandlerOutcome::Error { code, .. } if code == "fed_not_authorized")
            );
        }
        for params in [Value::Null, json!([]), json!({"extra":true})] {
            let result = serve(
                None,
                None,
                None,
                Some(&Principal::Direct),
                &json!({"method":method,"params":params}),
                |_| async { panic!("notice with bad params") },
                std::future::pending(),
            )
            .await;
            assert!(
                matches!(result, HandlerOutcome::Error { code, .. } if code == "fed_bad_request")
            );
        }
    }
}

#[test]
fn committed_registry_and_all_notice_families_invalidate_approvals() {
    use fed_core::rdv::{NoticeContext, NoticeFamily};
    let f = Fixture::new();
    let mut changes = f.store.management_signals.approvals.subscribe();
    let peer = PublicKey::from_hex(&"11".repeat(32)).unwrap();
    registry(&f, peer, "Build box");
    assert!(changes.has_changed().unwrap());
    changes.borrow_and_update();
    for (index, family) in [
        NoticeFamily::Approval,
        NoticeFamily::Removal,
        NoticeFamily::Merge,
    ]
    .into_iter()
    .enumerate()
    {
        for resolved in [false, true] {
            let notice_id = format!("notice-{index}");
            let notice = NoticeContext {
                family,
                notice_id: &notice_id,
                operation_id: "operation",
                state_version: if resolved { "2" } else { "1" },
                resolved,
            };
            assert!(f
                .store
                .rdv_record_device_notice("account", notice, 100)
                .unwrap());
            assert!(
                changes.has_changed().unwrap(),
                "each accepted pending/resolved notice wakes the shared refresher"
            );
            changes.borrow_and_update();
            assert!(!f
                .store
                .rdv_record_device_notice("account", notice, 100)
                .unwrap());
            assert!(
                !changes.has_changed().unwrap(),
                "replayed notices do not multiply cloud traffic"
            );
        }
    }
    f.store
        .roster_upsert(
            peer,
            crate::roster::RosterEntry::local(crate::roster::LocalTrust::Verified, 1),
        )
        .unwrap();
    assert!(
        !changes.has_changed().unwrap(),
        "a local roster edit does not cause a cloud fetch"
    );
}

#[tokio::test]
async fn published_management_watch_vectors_match_production() {
    use sha2::{Digest, Sha256};
    let f = Fixture::new();
    let peer = PublicKey::from_hex(&"11".repeat(32)).unwrap();
    let pairing = computer_pairing::LocalPairing::new(
        f.dir.join("profile.json"),
        f.path.clone(),
        f.local.public(),
    );
    let (mut candidates_rx, ended, task) = start_candidates(&f, pairing);
    let candidates_first = next(&mut candidates_rx).await;
    registry(&f, peer, "Build box");
    let candidates_changed = next(&mut candidates_rx).await;
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);

    let hub = Arc::new(ApprovalsHub::default());
    let cloud = Arc::new(CloudFixture::default());
    let signals = Signals::default();
    let shutdown = CancellationToken::new();
    let subscription = subscribe(&hub, &cloud, &signals, &shutdown);
    let (mut approvals_rx, ended, task) = watch_snapshots(&subscription);
    let approvals_first = next(&mut approvals_rx).await;
    cloud.empty.store(true, Ordering::SeqCst);
    signals.approvals_changed();
    let approvals_changed = next(&mut approvals_rx).await;
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
    drop(subscription);
    shutdown.cancel();
    settle().await;

    let cases = json!({"version":3,"cases":[
        {"id":"pairing_candidates_watch_registry_change","caller":"direct","request":{"method":crate::PAIRING_CANDIDATES_WATCH_OPERATION,"params":{}},"notices":[candidates_first,candidates_changed]},
        {"id":"device_approvals_watch_resolved","caller":"direct","request":{"method":device_approvals::WATCH,"params":{}},"notices":[approvals_first,approvals_changed]}
    ]});
    let mut bytes = serde_json::to_vec_pretty(&cases).unwrap();
    bytes.push(b'\n');
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/local-management-watches-v3");
    let sums = format!(
        "{:x}  README.md\n{:x}  cases.json\n",
        Sha256::digest(std::fs::read(dir.join("README.md")).unwrap()),
        Sha256::digest(&bytes),
    );
    let dir = if std::env::var_os("UPDATE_MANAGEMENT_WATCH_VECTORS").is_some() {
        let dir = std::env::var_os("MANAGEMENT_WATCH_VECTOR_OUTPUT_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cases.json"), &bytes).unwrap();
        std::fs::write(dir.join("SHA256SUMS"), &sums).unwrap();
        dir
    } else {
        dir
    };
    assert_eq!(std::fs::read(dir.join("cases.json")).unwrap(), bytes);
    assert_eq!(
        std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
        sums
    );
}

#[tokio::test(start_paused = true)]
async fn approvals_subscribers_join_one_in_flight_read_even_after_reconnect() {
    let hub = Arc::new(ApprovalsHub::default());
    let signals = Signals::default();
    let shutdown = CancellationToken::new();
    let reads = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let open = || {
        let reads = Arc::clone(&reads);
        let gate = Arc::clone(&gate);
        hub.subscribe(
            move || {
                let reads = Arc::clone(&reads);
                let gate = Arc::clone(&gate);
                async move {
                    reads.fetch_add(1, Ordering::SeqCst);
                    gate.acquire().await.unwrap().forget();
                    Ok(ApprovalSnapshot {
                        account: None,
                        body: Reply::new(&json!({"approvals":[]})),
                    })
                }
            },
            signals.approvals.subscribe(),
            watch::channel(None).1,
            shutdown.clone(),
        )
    };
    let first = open();
    settle().await;
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    let others: Vec<_> = (0..5).map(|_| open()).collect();
    settle().await;
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    drop(first);
    drop(others);
    settle().await;
    let reconnected = open();
    settle().await;
    assert!(reconnected.snapshots.borrow().is_none());
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    gate.add_permits(1);
    settle().await;
    assert_eq!(
        reconnected
            .snapshots
            .borrow()
            .as_ref()
            .map(|snapshot| snapshot.body.value()),
        Some(json!({"approvals":[]}))
    );
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    drop(reconnected);
    shutdown.cancel();
    settle().await;
}

#[tokio::test]
async fn approvals_ignore_address_churn_and_replays_but_follow_registry_card_facts() {
    use fed_core::rdv::{Candidate, CandidateKind, CandidateProvenance, DecimalString};
    let f = Fixture::new();
    let peer = PublicKey::from_hex(&"11".repeat(32)).unwrap();
    let own = f.local.public();
    let binding = f.store.qr_account_binding().unwrap().unwrap();
    let hub = Arc::new(ApprovalsHub::default());
    let cloud = Arc::new(CloudFixture::default());
    let shutdown = CancellationToken::new();
    let subscription = subscribe(&hub, &cloud, &f.store.management_signals, &shutdown);
    settle().await;
    assert_eq!(cloud.reads.load(Ordering::SeqCst), 1);
    registry(&f, peer, "Build box");
    settle().await;
    assert_eq!(
        cloud.reads.load(Ordering::SeqCst),
        2,
        "added membership refreshes once"
    );
    registry(&f, peer, "Build box");
    settle().await;
    assert_eq!(
        cloud.reads.load(Ordering::SeqCst),
        2,
        "replayed snapshot sends no cloud request"
    );
    let mut candidates = f.store.management_signals.subscribe_pairing();
    let addresses = [Candidate {
        kind: CandidateKind::Public,
        provenance: CandidateProvenance::Observed,
        addr: Some("198.51.100.11:7841".into()),
        generation: DecimalString::from(1),
        observed_at_ms: DecimalString::from(1),
        expires_at_ms: DecimalString::from(9999999999999u64),
    }];
    f.store
        .rdv_apply_authoritative_registry_row_bound(
            (peer, &addresses, None, None, false),
            3,
            Some("linux"),
            Some("Build box"),
            Some(&binding),
            None,
            None,
        )
        .unwrap();
    settle().await;
    assert!(
        !candidates.has_changed().unwrap(),
        "address commits do not wake the pairing watches, which show no addresses"
    );
    candidates.borrow_and_update();
    assert_eq!(
        cloud.reads.load(Ordering::SeqCst),
        2,
        "addresses and updated_ms do not change cards"
    );
    f.store
        .rdv_apply_authoritative_registry_row_bound(
            (peer, &addresses, None, None, false),
            4,
            Some("linux"),
            Some("Renamed box"),
            Some(&binding),
            None,
            None,
        )
        .unwrap();
    settle().await;
    assert_eq!(
        cloud.reads.load(Ordering::SeqCst),
        3,
        "display name changes refresh cards"
    );
    let Pending::Join(row) = pending() else {
        unreachable!()
    };
    f.store
        .rdv_apply_authoritative_registry_row_bound(
            (peer, &addresses, None, None, false),
            5,
            Some("linux"),
            Some("Renamed box"),
            Some(&binding),
            Some(&row.ed25519_pubkey_hex),
            None,
        )
        .unwrap();
    settle().await;
    assert_eq!(
        cloud.reads.load(Ordering::SeqCst),
        4,
        "key binding changes refresh cards"
    );
    for (seq, generation, expected) in [(6, 1, 5), (7, 1, 5), (8, 2, 6)] {
        f.store
            .rdv_apply_authoritative_registry_row_bound(
                (
                    peer,
                    &addresses,
                    Some(generation),
                    Some("enrollment-a"),
                    false,
                ),
                seq,
                Some("linux"),
                Some("Renamed box"),
                Some(&binding),
                Some(&row.ed25519_pubkey_hex),
                None,
            )
            .unwrap();
        settle().await;
        assert_eq!(
            cloud.reads.load(Ordering::SeqCst),
            expected,
            "lineage changes refresh, but a transport-sequence advance alone does not"
        );
    }
    f.store
        .rdv_apply_authoritative_registry_snapshot_bound(
            &[(own, &[], None, None, false)],
            9,
            &[(own, "macos")],
            &[(own, "This computer")],
            Some(&binding),
            &[],
        )
        .unwrap();
    settle().await;
    assert_eq!(
        cloud.reads.load(Ordering::SeqCst),
        7,
        "removed membership refreshes once"
    );
    drop(subscription);
    shutdown.cancel();
    settle().await;
}

/// A subscriber that arrives while the hub idles in its cache grace, with no
/// snapshot to show (the last read failed), asks for a read. The idle wait
/// must honour that request: otherwise the subscriber sees nothing until an
/// approvals signal or the five-minute backstop.
#[tokio::test(start_paused = true)]
async fn approvals_resubscribe_inside_the_grace_without_a_snapshot_reads_at_once() {
    let hub = Arc::new(ApprovalsHub::default());
    let cloud = Arc::new(CloudFixture::default());
    let signals = Signals::default();
    let shutdown = CancellationToken::new();
    cloud.fail.store(true, Ordering::SeqCst);
    let first = subscribe(&hub, &cloud, &signals, &shutdown);
    settle().await;
    assert_eq!(cloud.reads.load(Ordering::SeqCst), 1);
    assert!(first.snapshots.borrow().is_none());
    cloud.fail.store(false, Ordering::SeqCst);
    drop(first);
    settle().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    settle().await;
    let second = subscribe(&hub, &cloud, &signals, &shutdown);
    settle().await;
    assert_eq!(
        cloud.reads.load(Ordering::SeqCst),
        2,
        "a subscriber with no snapshot gets a read without waiting for the backstop"
    );
    assert!(second.snapshots.borrow().is_some());
    drop(second);
    shutdown.cancel();
    settle().await;
}

/// Otherwise every open list would stay open and silent, and a new one would wait
/// for a first list that never comes.
#[tokio::test(start_paused = true)]
async fn a_read_that_panics_ends_the_open_list_and_the_next_one_reads_again() {
    let hub = Arc::<ApprovalsHub>::default();
    let cloud = Arc::new(CloudFixture::default());
    let signals = Signals::default();
    let shutdown = CancellationToken::new();
    let panics = Arc::new(AtomicBool::new(true));
    let open = || {
        let (cloud, panics) = (Arc::clone(&cloud), Arc::clone(&panics));
        hub.subscribe(
            move || {
                let (cloud, panics) = (Arc::clone(&cloud), Arc::clone(&panics));
                async move {
                    if panics.swap(false, Ordering::SeqCst) {
                        panic!("injected panic in a read of the approvals");
                    }
                    device_approvals::tagged_snapshot(cloud.as_ref()).await
                }
            },
            signals.approvals.subscribe(),
            watch::channel(None).1,
            shutdown.clone(),
        )
    };
    let limit = Duration::from_secs(30);
    let first = open();
    let mut snapshots = first.snapshots.clone();
    let ended = tokio::time::timeout(limit, snapshots.changed()).await;
    assert!(ended.expect("the open list stayed open").is_err());

    // Opened before the first one is gone, as by an app that starts over.
    let second = open();
    let mut snapshots = second.snapshots.clone();
    let shown = tokio::time::timeout(limit, snapshots.wait_for(Option::is_some)).await;
    assert!(shown.expect("the next list never came").is_ok());
    drop((first, second));
    shutdown.cancel();
}

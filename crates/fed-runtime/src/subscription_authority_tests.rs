use super::*;
use tokio::sync::Semaphore;

struct HeldOpenWire {
    inner: RecordingWire,
    entered: Arc<Semaphore>,
    release: Arc<Semaphore>,
}

#[async_trait::async_trait]
impl SubscriptionWire for HeldOpenWire {
    async fn send(&self, header: FedHeader, body: Vec<u8>) {
        if matches!(header, FedHeader::Open { .. }) {
            self.entered.add_permits(1);
            self.release.acquire().await.unwrap().forget();
        }
        self.inner.send(header, body).await;
    }

    fn notice_lane(&self, id: u64) -> Arc<dyn NoticeLane> {
        self.inner.notice_lane(id)
    }
}

async fn opening_change(change: impl FnOnce(&Fixture), reason: &'static str) {
    let expose = vec![operation(MODULE, WATCH)];
    let peer = peer(&expose, 4);
    let limits = SubscriptionLimits::new();
    let (store, dir) = temp_store();
    let (sent_tx, sent) = mpsc::unbounded_channel();
    let entered = Arc::new(Semaphore::new(0));
    let release = Arc::new(Semaphore::new(0));
    let wire = Arc::new(HeldOpenWire {
        inner: RecordingWire {
            sent: sent_tx,
            dir: dir.clone(),
            limits: Arc::clone(&limits),
            peer_fp: peer.public_key.fingerprint(),
        },
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    let mut fixture = Fixture::with_wire(
        peer,
        limits,
        ScriptedAuthority::verified(expose),
        quota_catalog(WireConcurrency::ModuleManaged),
        (store, dir),
        (wire, sent),
        PEER_MAX_BODY_BYTES,
    );
    let admitted = fixture.relay.admit(MODULE, WATCH, BODY).unwrap();
    let dispatch = fixture
        .relay
        .start_dispatch(
            1,
            MODULE,
            WATCH,
            admitted,
            crate::subc::PeerDispatchTimings::new(),
        )
        .unwrap();
    entered.acquire().await.unwrap().forget();
    assert!(matches!(
        fixture.relay.entries().get(&1),
        Some(Entry::Opening { .. })
    ));
    change(&fixture);
    // Change authority silently and explicitly recheck while Open is blocked,
    // modeling a change notification handled during Opening. Only dispatch's
    // post-Open check can observe the revocation once the entry becomes Open.
    fixture.relay.reevaluate().await;
    release.add_permits(1);
    tokio::time::timeout(Duration::from_secs(30), dispatch)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !fixture.relay.entries().contains_key(&1),
        "Opening must recheck authority before leaving a live watch"
    );
    fixture.expect_open(1).await;
    assert_eq!(
        fixture.next().await.header,
        FedHeader::End {
            id: 1,
            reason: reason.to_string()
        }
    );
    assert!(fixture.routes.watch(0).unsubscribed());
    assert_eq!(fixture.limits.live(&fixture.fp()), 0);
    fixture.cleanup();
}

#[tokio::test]
async fn opening_exposure_withdrawal_ends_without_another_change() {
    opening_change(
        |fixture| {
            fixture.authority.current.lock().unwrap().static_expose = Arc::from([]);
        },
        END_NOT_EXPOSED,
    )
    .await;
}

#[tokio::test]
async fn opening_device_class_change_ends_without_another_change() {
    opening_change(
        |fixture| {
            *fixture.authority.device_class.lock().unwrap() = Some("computer");
        },
        END_REVOKED,
    )
    .await;
}

#[tokio::test]
async fn opening_catalog_withdrawal_ends_without_another_change() {
    opening_change(
        |fixture| {
            fixture.catalog.send_if_modified(|held| {
                *held = catalog(vec![module(
                    MODULE,
                    &[(WATCH, None)],
                    WireConcurrency::ModuleManaged,
                )]);
                false
            });
        },
        END_NOT_EXPOSED,
    )
    .await;
}

#[tokio::test]
async fn accepting_watch_keeps_its_bound_device_class() {
    let mut fixture = Fixture::new(4);
    let gate = fixture.routes.hold();
    let admitted = fixture.relay.admit(MODULE, WATCH, BODY).unwrap();
    let dispatch = fixture
        .relay
        .start_dispatch(
            1,
            MODULE,
            WATCH,
            admitted,
            crate::subc::PeerDispatchTimings::new(),
        )
        .unwrap();
    fixture.routes.wait_requests(1).await;
    *fixture.authority.device_class.lock().unwrap() = Some("computer");
    gate.add_permits(1);
    tokio::time::timeout(Duration::from_secs(30), dispatch)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !fixture.relay.entries().contains_key(&1),
        "a watch bound as phone must not adopt computer authority after acceptance"
    );
    fixture.expect_open(1).await;
    assert_eq!(
        fixture.next().await.header,
        FedHeader::End {
            id: 1,
            reason: END_REVOKED.to_string()
        }
    );
    assert!(fixture.routes.watch(0).unsubscribed());
    fixture.cleanup();
}

#[tokio::test]
async fn idle_watch_route_closes_every_bound_identity_once() {
    let dispatch = ConsumerDispatchShared::disconnected();
    let identity = Arc::new(StdMutex::new(BindIdentity::new(
        "fed-phone:peer".to_string(),
        "s:watch".to_string(),
    )));
    let routes = PeerWatchRoutes::new(Arc::clone(&dispatch), {
        let identity = Arc::clone(&identity);
        Arc::new(move || identity.lock().unwrap().clone())
    });
    // Even a failed route open can leave SDK route state to release. Repeated
    // subscribes with one identity must not count as distinct routes.
    assert!(routes
        .subscribe(MODULE, WATCH, BODY.to_vec(), None)
        .await
        .is_err());
    assert!(routes
        .subscribe(MODULE, WATCH, BODY.to_vec(), None)
        .await
        .is_err());
    identity.lock().unwrap().harness = "fed-computer:peer".to_string();
    assert!(routes
        .subscribe(MODULE, WATCH, BODY.to_vec(), None)
        .await
        .is_err());
    let identities = routes.opened_identities(MODULE);
    assert_eq!(
        identities.len(),
        2,
        "retain both device-class route identities"
    );
    assert_eq!(identities[0].harness, "fed-phone:peer");
    assert_eq!(identities[1].harness, "fed-computer:peer");
    routes.close_route(MODULE).await;
    assert_eq!(dispatch.route_endings(), 2);
    routes.close_route(MODULE).await;
    assert_eq!(
        dispatch.route_endings(),
        2,
        "closed routes must not be closed again"
    );
}

#[tokio::test]
async fn idle_watch_route_closes_the_bound_route_from_an_earlier_session() {
    let (dispatch, _daemon) =
        crate::subc::scripted_daemon::start("watch-idle-across-sessions").await;
    let limits = SubscriptionLimits::new();
    let peer = peer(&[], 2).public_key;
    let fp = peer.fingerprint();
    let routes = |class| -> Arc<dyn WatchRoutes> {
        let identity = BindIdentity::new(format!("fed-{class}:{fp}"), "s:watch");
        Arc::new(
            PeerWatchRoutes::new(Arc::clone(&dispatch), Arc::new(move || identity.clone()))
                .with_federated_peer(peer)
                .with_shared_memo(&limits),
        )
    };
    let bound = routes("phone");
    let unbound = routes("computer");
    let first = limits.reserve(&fp, MODULE, 2, 2, &bound).unwrap();
    let (mut watch, _) = bound
        .subscribe(MODULE, WATCH, BODY.to_vec(), None)
        .await
        .unwrap();
    let last = limits.reserve(&fp, MODULE, 2, 2, &unbound).unwrap();
    watch.unsubscribe();
    drop(watch);
    drop(first);
    assert_eq!(dispatch.route_endings(), 0, "another slot still counts");
    drop(last);
    eventually(|| !limits.route_open(&fp, MODULE)).await;
    assert_eq!(
        dispatch.route_endings(),
        1,
        "the bound route must close when the last slot drops"
    );
}

#[tokio::test]
async fn idle_watch_route_retains_each_scope_epoch_for_the_same_identity() {
    use subc_protocol::scope::ScopeSelector;
    let dispatch = ConsumerDispatchShared::disconnected();
    let identity = BindIdentity::new("fed-phone:peer", "s:watch");
    let routes = PeerWatchRoutes::new(Arc::clone(&dispatch), {
        let identity = identity.clone();
        Arc::new(move || identity.clone())
    });
    let owner = subc_protocol::Principal::Reserved {
        module_id: "callosum".into(),
    };
    let first = OpenedWatchRoute {
        identity: identity.clone(),
        target_pin: None,
        scope: Some(ScopeSelector::new(
            owner.clone(),
            "fed-base:peer:pair",
            Some(1),
        )),
    };
    let second = OpenedWatchRoute {
        identity,
        target_pin: None,
        scope: Some(ScopeSelector::new(owner, "fed-base:peer:pair", Some(2))),
    };
    assert!(first != second, "a new epoch must have its own close key");
    routes.remember_route(MODULE, first.clone());
    routes.remember_route(MODULE, first);
    routes.remember_route(MODULE, second);
    routes.close_route(MODULE).await;
    assert_eq!(dispatch.route_endings(), 2);
    routes.close_route(MODULE).await;
    assert_eq!(dispatch.route_endings(), 2, "each scoped key closes once");
}

#[tokio::test]
async fn production_watch_reports_the_class_in_its_bind_identity() {
    let (dispatch, _daemon) = crate::subc::scripted_daemon::start("watch-bound-class").await;
    let routes = PeerWatchRoutes::new(
        dispatch,
        Arc::new(|| BindIdentity::new("fed-sim:peer".to_string(), "s:watch".to_string())),
    );
    let (mut watch, class) = routes
        .subscribe(MODULE, WATCH, BODY.to_vec(), None)
        .await
        .unwrap();
    assert_eq!(class, Some("sim"));
    watch.unsubscribe();
    routes.close_route(MODULE).await;
}

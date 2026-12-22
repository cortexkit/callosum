use super::route_drain::{accept_route, assert_open_pin, next_route_open};
use super::*;
use crate::subc::scripted_daemon::{self, reply, FIRST_ROUTE_CHANNEL, ROUTE_EPOCH};
use subc_protocol::FrameType;

fn answers() -> Arc<FakeDispatch> {
    Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
        body: b"ok".to_vec(),
        binary: false,
    }))
}

fn restarting(mut catalog: LocalCatalog, module: &str) -> LocalCatalog {
    let entry = Arc::make_mut(&mut catalog.phone_declarations)
        .get_mut(module)
        .unwrap();
    entry.incarnation = None;
    entry.spawn = None;
    catalog.drain_offers = Some(crate::subc::CatalogDrainOffers {
        sharing: Default::default(),
        phone_declarations: Default::default(),
        modules: Arc::new([module.to_owned()].into()),
    });
    catalog
}

/// A module that registered by itself: running, but without a process the
/// daemon knows.
fn unsupervised(mut catalog: LocalCatalog, module: &str) -> LocalCatalog {
    Arc::make_mut(&mut catalog.phone_declarations)
        .get_mut(module)
        .unwrap()
        .spawn = None;
    catalog
}

/// "stub" has the read tool `stub_echo`; "quota" the change `usage.set`.
fn two_modules(generation: u64) -> LocalCatalog {
    let mut catalog = tool_catalog(generation, WireExecutionMode::Pure);
    let quota = management_catalog(generation, WireOpKind::Mutate);
    catalog.modules.extend(quota.modules);
    catalog.with_test_registrations()
}

fn quota_change(seq: u64) -> InboundCall {
    let mut call = management_call(seq, "quota", "usage.set");
    call.mutating = Some(true);
    call.authority_snapshot.static_expose = Arc::from([ExposeEntry::Operation {
        module: "quota".into(),
        operation: "usage.set".into(),
    }]);
    call
}

fn stub_read(seq: u64) -> InboundCall {
    effects_call(seq, "stub", "stub_echo", false)
}

struct Restarting {
    forwarder: Forwarder<FakeDispatch>,
    dispatch: Arc<FakeDispatch>,
    replies: mpsc::Receiver<OutboundCallFrame>,
    catalog: watch::Sender<CatalogWatchValue>,
    budget: Arc<ExecutionBudget>,
    store: Arc<FedStore>,
    peer: Profile,
    dir: std::path::PathBuf,
}

impl Restarting {
    fn new(label: &str, max_in_flight: usize) -> Self {
        let dispatch = answers();
        let (store, dir) = temp_store(label);
        let (forwarder, replies, budget, catalog) = catalog_forwarder(
            Arc::clone(&dispatch),
            Arc::new(LedgerAdmission::new(
                Arc::clone(&store),
                64,
                u64::MAX,
                EffectRegistry::new(),
            )),
            Arc::clone(&store),
            max_in_flight,
            true,
            restarting(two_modules(1), "stub"),
        );
        let peer = profile_with_expose(
            r#"{"module":"stub","tool":"stub_echo"},{"module":"quota","operation":"usage.set"}"#,
        );
        Self {
            forwarder,
            dispatch,
            replies,
            catalog,
            budget,
            store,
            peer,
            dir,
        }
    }

    async fn call(&self, call: InboundCall) {
        self.forwarder.on_call(&self.peer.peers[0], call).await;
    }

    fn publish(&self, catalog: LocalCatalog) {
        self.catalog.send_replace(Some(Ok(Arc::new(catalog))));
    }

    async fn reply(&mut self, what: &str) -> OutboundCallFrame {
        recv_frame(&mut self.replies, what).await
    }

    fn finish(self) {
        std::fs::remove_dir_all(self.dir).ok();
    }
}

/// The peer numbers reads and changes from one counter, and a change saves its
/// own record before it is sent, so a read numbered later can arrive first.
#[tokio::test]
async fn a_read_of_a_restarting_module_does_not_fence_an_older_change() {
    let mut test = Restarting::new("restart-read-fence", 4);
    test.call(stub_read(11)).await;
    test.call(quota_change(10)).await;
    let change = test.reply("the older change's answer").await;
    assert_eq!(
        (change.effect.seq, change.kind),
        (10, "response"),
        "{:?}",
        String::from_utf8_lossy(&change.body)
    );
    assert_eq!(test.dispatch.calls.load(Ordering::SeqCst), 1);
    assert!(
        matches!(
            test.store.ledger_lookup("fp", &effect(11)).unwrap(),
            LedgerAnswer::NotFound { .. }
        ),
        "a waiting read has no ledger row"
    );

    test.publish(two_modules(2));
    let read = test
        .reply("the read's answer once its module is back")
        .await;
    assert_eq!((read.effect.seq, read.kind), (11, "response"));
    assert!(matches!(
        test.store.ledger_lookup("fp", &effect(11)).unwrap(),
        LedgerAnswer::NotFound { .. }
    ));
    test.finish();
}

#[tokio::test]
async fn a_declared_read_of_a_known_change_is_refused_while_its_module_restarts() {
    let mut test = Restarting::new("restart-stale-read", 4);
    test.publish(restarting(
        tool_catalog(2, WireExecutionMode::Mutating),
        "stub",
    ));
    test.call(stub_read(1)).await;
    let refusal = test.reply("the stale declaration's refusal").await;
    assert_eq!(error_code(&refusal), FED_MUTABILITY_STALE);
    assert_eq!(test.dispatch.calls.load(Ordering::SeqCst), 0);
    test.finish();
}

/// The daemon doesn't supervise the module, so it never gets a process to pin
/// to. Waiting for one would hold every read until its deadline.
#[tokio::test]
async fn a_read_of_an_unsupervised_module_goes_out_through_the_ledger() {
    let mut test = Restarting::new("unsupervised-read", 4);
    test.publish(unsupervised(two_modules(2), "stub"));
    test.call(stub_read(1)).await;
    let answer = test.reply("the read's answer").await;
    assert_eq!(answer.kind, "response");
    assert!(matches!(
        test.store.ledger_lookup("fp", &effect(1)).unwrap(),
        LedgerAnswer::Recorded { .. }
    ));

    test.publish(unsupervised(
        tool_catalog(3, WireExecutionMode::Mutating),
        "stub",
    ));
    test.call(stub_read(2)).await;
    let refusal = test.reply("the stale declaration's refusal").await;
    assert_eq!(error_code(&refusal), FED_MUTABILITY_STALE);
    assert_eq!(test.dispatch.calls.load(Ordering::SeqCst), 1);
    test.finish();
}

/// A waiting read has no ledger row, so it can't take the unpinned way.
#[tokio::test]
async fn a_waiting_read_is_refused_when_its_module_comes_back_unsupervised() {
    let mut test = Restarting::new("restart-unsupervised", 1);
    test.call(stub_read(1)).await;
    test.publish(unsupervised(two_modules(2), "stub"));
    let refusal = test.reply("the waiting read's refusal").await;
    assert_eq!(error_code(&refusal), FED_TARGET_UNAVAILABLE);
    assert_eq!(test.dispatch.calls.load(Ordering::SeqCst), 0);
    assert_eq!(test.budget.available_permits(), 1);
    test.finish();
}

#[tokio::test]
async fn a_change_to_a_restarting_module_still_goes_out_through_the_ledger() {
    let mut test = Restarting::new("restart-change", 4);
    test.publish(restarting(two_modules(2), "quota"));
    test.call(quota_change(1)).await;
    let answer = test.reply("the change's answer").await;
    assert_eq!(answer.kind, "response");
    assert!(matches!(
        test.store.ledger_lookup("fp", &effect(1)).unwrap(),
        LedgerAnswer::Recorded { .. }
    ));
    test.finish();
}

/// A read keeps its slot only until its own deadline, so reads of a module
/// that stays away cannot use up a device's calls to other modules.
#[tokio::test]
async fn a_waiting_read_frees_its_slot_at_its_deadline() {
    let mut test = Restarting::new("restart-deadline", 1);
    let mut read = stub_read(1);
    read.deadline_ms = 200;
    test.call(read).await;
    test.call(quota_change(2)).await;
    let busy = test
        .reply("the refusal while the read holds the slot")
        .await;
    assert_eq!((busy.effect.seq, error_code(&busy)), (2, "fed_busy".into()));

    let ended = test.reply("the waiting read's deadline").await;
    assert_eq!(
        (ended.effect.seq, error_code(&ended)),
        (1, "fed_deadline".into())
    );
    assert_eq!(test.budget.available_permits(), 1);
    test.call(quota_change(3)).await;
    let change = test.reply("a change after the read's deadline").await;
    assert_eq!((change.effect.seq, change.kind), (3, "response"));
    assert_eq!(test.dispatch.calls.load(Ordering::SeqCst), 1);
    test.finish();
}

#[tokio::test]
async fn a_waiting_read_is_checked_against_the_module_that_came_back() {
    for (label, returned, expected) in [
        (
            "restart-became-change",
            Some(WireExecutionMode::Mutating),
            FED_MUTABILITY_STALE,
        ),
        ("restart-gone", None, FED_TARGET_UNAVAILABLE),
    ] {
        let mut test = Restarting::new(label, 1);
        test.call(stub_read(1)).await;
        // A republished catalog without the process keeps the read waiting.
        test.publish(restarting(two_modules(2), "stub"));
        test.publish(match returned {
            Some(mode) => tool_catalog(3, mode),
            None => management_catalog(3, WireOpKind::Mutate),
        });
        let refusal = test.reply(label).await;
        assert_eq!(error_code(&refusal), expected);
        assert_eq!(test.budget.available_permits(), 1);
        assert_eq!(test.dispatch.calls.load(Ordering::SeqCst), 0);
        // The refused effect is free again, as after a refusal at admission.
        test.publish(two_modules(4));
        test.call(stub_read(1)).await;
        assert_eq!(test.reply(label).await.kind, "response");
        test.finish();
    }
}

#[tokio::test]
async fn a_waiting_read_is_sent_pinned_to_the_process_that_came_back() {
    let (consumer, mut daemon) = scripted_daemon::start_pin_capable("restart-pinned", false).await;
    let dispatch = Arc::new(crate::subc::PeerDispatch::new(
        consumer,
        subc_protocol::BindIdentity::new("fed", "restart-pinned"),
    ));
    let (store, dir) = temp_store("restart-pinned");
    let (fwd, mut rx, _, catalog_tx) = catalog_forwarder(
        dispatch,
        Arc::new(LedgerAdmission::new(
            store.clone(),
            64,
            u64::MAX,
            EffectRegistry::new(),
        )),
        store.clone(),
        4,
        true,
        restarting(tool_catalog(1, WireExecutionMode::Pure), "stub"),
    );
    let mut inbound = stub_read(1);
    inbound.deadline_ms = 300_000;
    fwd.on_call(&test_peer().peers[0], inbound).await;

    let back = tool_catalog(2, WireExecutionMode::Pure);
    let pin = back.target_pin("stub").unwrap();
    catalog_tx.send_replace(Some(Ok(Arc::new(back))));
    let open = next_route_open(&mut daemon).await;
    assert_open_pin(&open, Some(&pin));
    accept_route(&daemon, &open, FIRST_ROUTE_CHANNEL, ROUTE_EPOCH);
    let request = daemon.next_of(FrameType::Request).await;
    daemon.send(reply(
        FrameType::Response,
        request.header.channel,
        request.header.epoch,
        request.header.corr,
        b"{}".to_vec(),
    ));
    let answer = recv_frame(&mut rx, "the pinned read's answer").await;
    assert_eq!(answer.kind, "response");
    assert_eq!(store.ledger_usage("fp").unwrap().reserved_bytes, 0);
    std::fs::remove_dir_all(dir).ok();
}

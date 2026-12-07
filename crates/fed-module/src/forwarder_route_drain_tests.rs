use super::*;
use crate::subc::scripted_daemon::{self, reply, ScriptedDaemon, FIRST_ROUTE_CHANNEL, ROUTE_EPOCH};
use subc_control::{ClientControlRequest, ClientControlResponse};
use subc_protocol::{Frame, FrameType};

const QUERY_METHODS: [&str; 2] = ["push.sender_keys", "ask.list_pending_for_user"];

pub(super) async fn next_route_open(daemon: &mut ScriptedDaemon) -> Frame {
    let open = daemon.next_of(FrameType::Request).await;
    assert_eq!(open.header.channel, 0, "the query is not sent before open");
    let control: ClientControlRequest = serde_json::from_slice(&open.body).unwrap();
    assert!(matches!(control, ClientControlRequest::RouteOpen { .. }));
    open
}

pub(super) fn assert_open_pin(open: &Frame, expected: Option<&RouteTargetPin>) {
    let open: Value = serde_json::from_slice(&open.body).unwrap();
    let expected = expected.map(|pin| serde_json::to_value(pin).unwrap());
    assert_eq!(open.get("expect_target"), expected.as_ref());
}

pub(super) fn accept_route(daemon: &ScriptedDaemon, open: &Frame, channel: u16, epoch: u32) {
    daemon.send(reply(
        FrameType::Response,
        0,
        0,
        open.header.corr,
        serde_json::to_vec(&ClientControlResponse::RouteOpen {
            route_channel: channel,
            route_epoch: epoch,
            request_window: None,
            watch_window: None,
        })
        .unwrap(),
    ));
}

fn answer_query(daemon: &ScriptedDaemon, request: &Frame) -> Vec<u8> {
    let document: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(document["params"], json!({}));
    let method = document["method"].as_str().unwrap();
    assert!(QUERY_METHODS.contains(&method));
    let body = serde_json::to_vec(&json!({"method": method, "answer": "same-spawn"})).unwrap();
    daemon.send(reply(
        FrameType::Response,
        request.header.channel,
        request.header.epoch,
        request.header.corr,
        body.clone(),
    ));
    body
}

async fn management_queries_complete_after_restart(resend: bool) {
    let (consumer, mut daemon) =
        scripted_daemon::start_pin_capable("management-restart", false).await;
    consumer.spawn_control_push_logger();
    let identity =
        subc_protocol::BindIdentity::new("fed".to_string(), "management-restart-test".to_string());
    let dispatch = Arc::new(crate::subc::PeerDispatch::new(
        Arc::clone(&consumer),
        identity,
    ));
    let profile = profile_with_expose(
        r#"{"module":"quota","operation":"push.sender_keys"},
           {"module":"quota","operation":"ask.list_pending_for_user"}"#,
    );
    let (store, dir) = temp_store("management-restart");
    let mut catalog = management_catalog(1, WireOpKind::Query);
    catalog.modules[0].management.as_mut().unwrap().operations = QUERY_METHODS
        .iter()
        .map(|method| ManagementOp {
            payload_max_bytes: None,
            name: (*method).to_string(),
            kind: WireOpKind::Query,
        })
        .collect();
    let expected_pin = catalog.target_pin("quota").unwrap();
    let (fwd, mut rx, _, _catalog) = catalog_forwarder(
        dispatch,
        Arc::new(RingAdmission::new()),
        Arc::clone(&store),
        4,
        true,
        catalog,
    );
    let query = |seq: u64, method: &str| {
        let mut inbound = management_call(seq, "quota", method);
        // Keep the peer deadline outside the hang guard: a missing SDK completion
        // must fail the test, rather than return a deadline terminal as success.
        inbound.deadline_ms = 300_000;
        inbound.authority_snapshot.static_expose =
            Arc::from(QUERY_METHODS.map(|operation| ExposeEntry::Operation {
                module: "quota".to_string(),
                operation: operation.to_string(),
            }));
        inbound
    };
    if resend {
        fwd.on_call(&profile.peers[0], query(10, QUERY_METHODS[0]))
            .await;
        let open = next_route_open(&mut daemon).await;
        assert_open_pin(&open, Some(&expected_pin));
        accept_route(&daemon, &open, FIRST_ROUTE_CHANNEL, ROUTE_EPOCH);
        let seed = daemon.next_of(FrameType::Request).await;
        assert_eq!(seed.header.channel, FIRST_ROUTE_CHANNEL);
        let answer = answer_query(&daemon, &seed);
        let terminal = tokio::time::timeout(TERMINAL_HANG_GUARD, rx.recv())
            .await
            .expect("the seed query completes")
            .unwrap();
        assert_eq!(terminal.body, answer);
    }
    daemon.send(reply(
        FrameType::Push,
        0,
        0,
        0,
        serde_json::to_vec(&json!({
            "op": "route.closing",
            "module_id": "quota",
            "channels": [FIRST_ROUTE_CHANNEL],
            "terminal": false
        }))
        .unwrap(),
    ));
    for (index, method) in QUERY_METHODS.iter().enumerate() {
        fwd.on_call(&profile.peers[0], query(index as u64 + 1, method))
            .await;
    }
    let mut first_reopen = None;
    if resend {
        let first = daemon.next_of(FrameType::Request).await;
        let second = daemon.next_of(FrameType::Request).await;
        for request in [&first, &second] {
            assert_eq!(request.header.channel, FIRST_ROUTE_CHANNEL);
            assert_eq!(request.header.epoch, ROUTE_EPOCH);
        }
        let dropped_before = consumer.dropped_frame_counts();
        for (index, request) in [&first, &second].into_iter().enumerate() {
            daemon.send(reply(
                FrameType::Error,
                request.header.channel,
                request.header.epoch,
                request.header.corr,
                serde_json::to_vec(&json!({
                    "code": "module_reloading", "message": "draining before delivery"
                }))
                .unwrap(),
            ));
            if index == 0 {
                // The reopen proves the first refusal has invalidated the old
                // handle before the daemon sends the other pending call's refusal.
                first_reopen = Some(next_route_open(&mut daemon).await);
                eprintln!(
                    "first old-route refusal triggered route.open; second refusal follows: {}",
                    std::str::from_utf8(&second.body).unwrap()
                );
            }
        }
        daemon.send(reply(
            FrameType::Goodbye,
            FIRST_ROUTE_CHANNEL,
            ROUTE_EPOCH,
            0,
            Vec::new(),
        ));
        // A PONG is an event-driven reader barrier: all preceding frames on
        // this socket have passed through the SDK's demultiplexer.
        daemon.send(reply(FrameType::Ping, 0, 0, 991, Vec::new()));
        let pong = daemon.next_of(FrameType::Pong).await;
        assert_eq!(pong.header.corr, 991);
        eprintln!(
            "SDK reader processed second refusal and GOODBYE; dropped route frames={}",
            consumer
                .dropped_frame_counts()
                .since(dropped_before)
                .route_frames
        );
    }
    for code in ["module_reloading", "module_reloading", "module_warming"] {
        let open = match first_reopen.take() {
            Some(open) => open,
            None => next_route_open(&mut daemon).await,
        };
        assert_open_pin(&open, Some(&expected_pin));
        eprintln!("route.open corr={} refused {code}", open.header.corr);
        daemon.send(reply(
            FrameType::Error,
            0,
            0,
            open.header.corr,
            serde_json::to_vec(&json!({"code": code, "message": "restarting"})).unwrap(),
        ));
    }
    let open = next_route_open(&mut daemon).await;
    assert_open_pin(&open, Some(&expected_pin));
    let channel = FIRST_ROUTE_CHANNEL + 1;
    let epoch = ROUTE_EPOCH + 1;
    accept_route(&daemon, &open, channel, epoch);
    eprintln!(
        "route.open corr={} accepted channel={channel} epoch={epoch}",
        open.header.corr
    );

    let mut methods = Vec::new();
    let mut effects = Vec::new();
    for _ in QUERY_METHODS {
        let request = daemon.next_of(FrameType::Request).await;
        assert_eq!(request.header.channel, channel);
        assert_eq!(request.header.epoch, epoch);
        eprintln!(
            "REQUEST written channel={} epoch={} corr={} body={}",
            request.header.channel,
            request.header.epoch,
            request.header.corr,
            std::str::from_utf8(&request.body).unwrap()
        );
        methods.push(
            serde_json::from_slice::<serde_json::Value>(&request.body).unwrap()["method"]
                .as_str()
                .unwrap()
                .to_string(),
        );
        answer_query(&daemon, &request);
        let terminal = tokio::time::timeout(TERMINAL_HANG_GUARD, rx.recv())
            .await
            .expect("the reply after restart reaches the peer without its deadline")
            .unwrap();
        let method = QUERY_METHODS[terminal.effect.seq as usize - 1];
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&terminal.body).unwrap(),
            json!({"method": method, "answer": "same-spawn"})
        );
        eprintln!(
            "query effect={} completed after restart",
            terminal.effect.seq
        );
        effects.push(terminal.effect.seq);
    }
    methods.sort();
    assert_eq!(methods, [QUERY_METHODS[1], QUERY_METHODS[0]]);
    effects.sort();
    assert_eq!(effects, [1, 2]);
    assert!(rx.try_recv().is_err(), "one terminal per query");
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn management_query_completes_after_route_open_restart_refusals() {
    management_queries_complete_after_restart(false).await;
}

/// Two calls pending on one route both get `module_reloading` while the module
/// is draining. Both must reopen with the original spawn pin; the fake daemon
/// only answers them once it can open a fresh route with that pin.
/// subc-client-rs 0.30.13 lost the second one: retiring the route on the first
/// refusal made the reader discard the second, so that call waited out its
/// deadline. 0.30.14 keeps a retired route readable until its calls settle.
#[tokio::test]
async fn management_queries_resend_after_old_route_drain_refusal() {
    management_queries_complete_after_restart(true).await;
}

#[tokio::test]
async fn target_changed_after_admission_records_never_dispatched_and_refreshes() {
    let (consumer, mut daemon) = scripted_daemon::start_pin_capable("target-changed", false).await;
    let dispatch = Arc::new(crate::subc::PeerDispatch::new(
        Arc::clone(&consumer),
        subc_protocol::BindIdentity::new("fed", "target-changed"),
    ));
    let (store, dir) = temp_store("target-changed");
    let (admission, handles) =
        SteppedLedgerAdmission::new(store.clone(), AdmissionPark::AfterCommit);
    let catalog = tool_catalog(11, WireExecutionMode::Pure);
    let admitted_pin = catalog.target_pin("stub").unwrap();
    let (fwd, mut rx, _, catalog_tx) = catalog_forwarder(
        dispatch,
        Arc::new(admission),
        store.clone(),
        4,
        true,
        catalog,
    );
    let mut inbound = effects_call(1, "stub", "stub_echo", true);
    inbound.deadline_ms = 300_000;
    let owner = tokio::spawn(async move {
        fwd.on_call(&test_peer().peers[0], inbound).await;
    });
    wait_for_test_signal(
        handles.parked,
        "ledger admission committed before re-registration",
    )
    .await;
    let replacement = tool_catalog(12, WireExecutionMode::Mutating);
    assert_ne!(replacement.target_pin("stub").unwrap(), admitted_pin);
    catalog_tx.send_replace(Some(Ok(Arc::new(replacement))));
    handles.release.send(()).unwrap();

    let open = next_route_open(&mut daemon).await;
    assert_open_pin(&open, Some(&admitted_pin));
    daemon.send(reply(
        FrameType::Error,
        0,
        0,
        open.header.corr,
        br#"{"code":"target_changed","message":"spawn changed"}"#.to_vec(),
    ));
    let terminal = recv_frame(&mut rx, "the pinned target refusal").await;
    assert_eq!(error_code(&terminal), "fed_target_unavailable");
    assert_eq!(
        store.ledger_lookup("fp", &effect(1)).unwrap(),
        LedgerAnswer::NotDispatched
    );
    tokio::time::timeout(
        TEST_EVENT_DEADLINE,
        consumer.catalog_refresh_requested.notified(),
    )
    .await
    .expect("a changed target requests a fresh catalog");
    owner.await.unwrap();
    std::fs::remove_dir_all(dir).ok();
}

async fn declared_read_is_durably_ledgered_unpinned(target_pins: bool, spawn_present: bool) {
    let (consumer, mut daemon) =
        scripted_daemon::start_with_pin_capability("unpinned-ledger", false, target_pins).await;
    let dispatch = Arc::new(crate::subc::PeerDispatch::new(
        consumer,
        subc_protocol::BindIdentity::new("fed", "unpinned-ledger"),
    ));
    let (store, dir) = temp_store("unpinned-ledger");
    let mut catalog = tool_catalog(1, WireExecutionMode::Pure);
    if !spawn_present {
        Arc::make_mut(&mut catalog.phone_declarations)
            .get_mut("stub")
            .unwrap()
            .spawn = None;
    }
    let admission = LedgerAdmission::new(store.clone(), 64, u64::MAX, EffectRegistry::new());
    let (fwd, mut rx, _, _) = catalog_forwarder(
        dispatch,
        Arc::new(admission),
        store.clone(),
        4,
        true,
        catalog,
    );
    let peer = test_peer();
    let mut inbound = effects_call(1, "stub", "stub_echo", false);
    inbound.deadline_ms = 300_000;
    fwd.on_call(&peer.peers[0], inbound.clone()).await;

    let open = next_route_open(&mut daemon).await;
    assert_open_pin(&open, None);
    assert_eq!(store.ledger_usage("fp").unwrap().reserved_bytes, 4096);
    accept_route(&daemon, &open, FIRST_ROUTE_CHANNEL, ROUTE_EPOCH);
    let request = daemon.next_of(FrameType::Request).await;
    assert_eq!(request.header.channel, FIRST_ROUTE_CHANNEL);
    let response = br#"{"safe":"one local execution"}"#.to_vec();
    daemon.send(reply(
        FrameType::Response,
        request.header.channel,
        request.header.epoch,
        request.header.corr,
        response.clone(),
    ));
    let terminal = recv_frame(&mut rx, "the unpinned call's answer").await;
    assert_eq!(terminal.kind, "response");
    assert_eq!(terminal.body, response);
    assert!(matches!(
        store.ledger_lookup("fp", &effect(1)).unwrap(),
        LedgerAnswer::Recorded { kind, body, .. } if kind == "response" && body == response
    ));

    fwd.on_call(&peer.peers[0], inbound).await;
    let replay = recv_frame(&mut rx, "the recorded answer on same-effect replay").await;
    assert_eq!(replay.kind, "response");
    assert_eq!(replay.body, response);
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn spawn_less_target_is_ledgered_even_when_declared_read() {
    declared_read_is_durably_ledgered_unpinned(true, false).await;
}

#[tokio::test]
async fn daemon_without_target_pin_capability_still_dispatches_a_ledgered_read() {
    declared_read_is_durably_ledgered_unpinned(false, true).await;
}

#[tokio::test]
async fn legacy_peer_cannot_dispatch_an_unpinned_call_without_a_ledger() {
    let (consumer, _daemon) =
        scripted_daemon::start_with_manual_route_opens("unpinned-without-effects").await;
    let dispatch = Arc::new(crate::subc::PeerDispatch::new(
        consumer,
        subc_protocol::BindIdentity::new("fed", "unpinned-without-effects"),
    ));
    let (store, dir) = temp_store("unpinned-without-effects");
    let (fwd, _, _, _) = catalog_forwarder(
        dispatch,
        Arc::new(RingAdmission::new()),
        store,
        4,
        false,
        tool_catalog(1, WireExecutionMode::Pure),
    );
    let frame = fwd
        .on_session_call(&test_peer().peers[0], call(1, "stub", "stub_echo"))
        .await
        .expect("there is no durable path for an unpinned legacy call");
    assert_eq!(error_code(&frame), "fed_target_unavailable");
    std::fs::remove_dir_all(dir).ok();
}

async fn proof_forwarder(
    unsupported_version: Option<&str>,
) -> (
    Forwarder<crate::subc::PeerDispatch>,
    mpsc::Receiver<OutboundCallFrame>,
    ScriptedDaemon,
    Arc<FedStore>,
    std::path::PathBuf,
) {
    let (consumer, daemon) = match unsupported_version {
        Some(version) => scripted_daemon::start_with_version("non-dispatch", false, version).await,
        None => scripted_daemon::start_pin_capable("non-dispatch", false).await,
    };
    let identity = subc_protocol::BindIdentity::new("fed", "proof-test");
    let dispatch = Arc::new(crate::subc::PeerDispatch::new(consumer, identity));
    let (store, dir) = temp_store("non-dispatch");
    let (fwd, rx) = ledger_forwarder(
        dispatch,
        Arc::clone(&store),
        4,
        64,
        u64::MAX,
        Duration::from_secs(300),
    );
    (fwd, rx, daemon, store, dir)
}

fn proof_call(seq: u64, mutating: bool) -> InboundCall {
    let mut inbound = effects_call(seq, "quota", "stub_echo", mutating);
    inbound.deadline_ms = 300_000;
    inbound.authority_snapshot.static_expose = Arc::from([ExposeEntry::Tool {
        module: "quota".into(),
        tool: "stub_echo".into(),
    }]);
    inbound
}

async fn proof_terminal(rx: &mut mpsc::Receiver<OutboundCallFrame>) -> OutboundCallFrame {
    tokio::time::timeout(TERMINAL_HANG_GUARD, rx.recv())
        .await
        .unwrap()
        .unwrap()
}

fn proof_profile() -> Profile {
    profile_with_expose(r#"{"module":"quota","tool":"stub_echo"}"#)
}

#[tokio::test]
async fn route_open_refusal_extracts_the_sdk_whole_call_proof() {
    let (fwd, mut rx, mut daemon, store, dir) = proof_forwarder(None).await;
    let profile = proof_profile();
    fwd.on_call(&profile.peers[0], proof_call(1, true)).await;
    let open = next_route_open(&mut daemon).await;
    daemon.send(reply(
        FrameType::Error,
        0,
        0,
        open.header.corr,
        serde_json::to_vec(&json!({"code":"module_removed", "message":"private host detail"}))
            .unwrap(),
    ));
    let terminal = proof_terminal(&mut rx).await;
    assert_eq!(error_code(&terminal), "fed_target_unavailable");
    assert!(!String::from_utf8_lossy(&terminal.body).contains("private host detail"));
    assert_eq!(
        store.ledger_lookup("fp", &effect(1)).unwrap(),
        LedgerAnswer::NotDispatched
    );
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn route_busy_exhaustion_records_mutation_as_not_dispatched() {
    let (fwd, mut rx, mut daemon, store, dir) = proof_forwarder(None).await;
    fwd.dispatch.set_call_timeout(Duration::from_secs(5));
    let profile = proof_profile();
    fwd.on_call(&profile.peers[0], proof_call(1, true)).await;
    let open = next_route_open(&mut daemon).await;
    let control: ClientControlRequest = serde_json::from_slice(&open.body).unwrap();
    assert!(matches!(
        control,
        ClientControlRequest::RouteOpen {
            busy_refusals: Some(true),
            ..
        }
    ));
    daemon.send(reply(
        FrameType::Response,
        0,
        0,
        open.header.corr,
        serde_json::to_vec(&ClientControlResponse::RouteOpen {
            route_channel: FIRST_ROUTE_CHANNEL,
            route_epoch: ROUTE_EPOCH,
            request_window: Some(32),
            watch_window: Some(24),
        })
        .unwrap(),
    ));

    let mut attempts = 0;
    let terminal = tokio::time::timeout(TERMINAL_HANG_GUARD, async {
        loop {
            tokio::select! {
                request = daemon.next_of(FrameType::Request) => {
                    assert_eq!(request.header.channel, FIRST_ROUTE_CHANNEL);
                    attempts += 1;
                    let mut refusal = reply(
                        FrameType::Error,
                        request.header.channel,
                        request.header.epoch,
                        request.header.corr,
                        serde_json::to_vec(&json!({
                            "code": "route_busy",
                            "message": "private route credit detail",
                        })).unwrap(),
                    );
                    refusal.header.flags = refusal.header.flags.with_daemon_origin();
                    daemon.send(refusal);
                }
                terminal = rx.recv() => break terminal.expect("the call produces a terminal"),
            }
        }
    })
    .await
    .expect("route_busy retries exhaust within the hang guard");

    assert!(attempts > 1, "the SDK retried the daemon's busy refusal");
    assert_eq!(
        store.ledger_lookup("fp", &effect(1)).unwrap(),
        LedgerAnswer::NotDispatched,
        "a busy route never forwarded the mutation, so its refusal is not a module answer",
    );
    assert_eq!(store.ledger_quota_usage("fp").unwrap(), (1, 0));
    assert!(store.ledger_orphans("fp", INC).unwrap().is_empty());
    assert_eq!(error_code(&terminal), "fed_target_unavailable");
    assert!(!String::from_utf8_lossy(&terminal.body).contains("private route credit detail"));
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn route_open_abandon_records_non_dispatch_and_fences_both_call_classes() {
    let (fwd, mut rx, mut daemon, store, dir) = proof_forwarder(None).await;
    let profile = proof_profile();
    fwd.on_call(&profile.peers[0], proof_call(1, true)).await;
    let open = next_route_open(&mut daemon).await;
    // No data Request exists when route.open ends without a usable route.
    daemon.send(reply(
        FrameType::StreamEnd,
        0,
        0,
        open.header.corr,
        Vec::new(),
    ));
    assert_eq!(
        error_code(&proof_terminal(&mut rx).await),
        "fed_target_unavailable"
    );
    assert_eq!(
        store.ledger_lookup("fp", &effect(1)).unwrap(),
        LedgerAnswer::NotDispatched
    );
    assert_eq!(store.ledger_quota_usage("fp").unwrap(), (1, 0));
    for mutating in [true, false] {
        fwd.on_call(&profile.peers[0], proof_call(1, mutating))
            .await;
        assert_eq!(error_code(&proof_terminal(&mut rx).await), "fed_seq_fenced");
    }
    assert!(store.ledger_orphans("fp", INC).unwrap().is_empty());
    assert_eq!(store.ledger_quota_usage("fp").unwrap(), (1, 0));
    // A ping is a socket-reader barrier, not an absence sleep.
    daemon.send(reply(FrameType::Ping, 0, 0, 998, Vec::new()));
    assert_eq!(
        daemon
            .next_of_any(&[FrameType::Request, FrameType::Pong])
            .await
            .header
            .ty,
        FrameType::Pong
    );
    drop(fwd);
    drop(store);
    let reopened = reopen_after_blocking_work(&dir, Duration::from_secs(30)).await;
    assert_eq!(
        reopened.ledger_lookup("fp", &effect(1)).unwrap(),
        LedgerAnswer::NotDispatched
    );
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn route_open_cancelled_shared_opener_records_the_lost_answer_proof() {
    let (consumer, mut daemon) =
        scripted_daemon::start_with_manual_route_opens("opening-guard-drop").await;
    let dispatch = crate::subc::PeerDispatch::new(
        consumer,
        subc_protocol::BindIdentity::new("fed", "opening-guard-drop-test"),
    );
    let first_effect = effect(99);
    let second_effect = effect(1);
    let body = br#"{"name":"stub_echo","arguments":{}}"#.to_vec();
    let mut leader = Box::pin(dispatch.call(
        &first_effect,
        "quota",
        CallSurfaceKind::Tool,
        body.clone(),
        false,
    ));
    assert!(futures_util::poll!(&mut leader).is_pending());
    // Keep driving the opener through the SDK's server.describe round trip
    // until route.open is on the wire, then leave that open unanswered.
    let _open = tokio::select! {
        outcome = &mut leader => panic!("the unanswered route.open completed: {outcome:?}"),
        open = next_route_open(&mut daemon) => open,
    };
    let mut waiter =
        Box::pin(dispatch.call(&second_effect, "quota", CallSurfaceKind::Tool, body, false));
    // Polling into the SDK's shared opening makes the drop deterministic: the
    // waiter exists before the leader's OpeningGuard is cancelled.
    assert!(futures_util::poll!(&mut waiter).is_pending());
    drop(leader);
    let outcome = tokio::time::timeout(TERMINAL_HANG_GUARD, waiter)
        .await
        .unwrap();
    assert!(
        matches!(&outcome, DispatchOutcome::NotDispatched(detail, _) if detail.contains("route.open future was cancelled")),
        "{outcome:?}"
    );
    let (store, dir) = temp_store("cancelled-opener-proof");
    let (fwd, mut rx) = ledger_forwarder(
        Arc::new(FakeDispatch::quick(outcome)),
        Arc::clone(&store),
        4,
        64,
        u64::MAX,
        Duration::from_secs(30),
    );
    fwd.on_call(&proof_profile().peers[0], proof_call(1, true))
        .await;
    assert_eq!(
        error_code(&proof_terminal(&mut rx).await),
        "fed_target_unavailable"
    );
    assert_eq!(
        store.ledger_lookup("fp", &effect(1)).unwrap(),
        LedgerAnswer::NotDispatched
    );
    std::fs::remove_dir_all(dir).ok();
}

async fn data_plane_proof(
    code: &str,
    first_marked: bool,
    final_marked: bool,
    reopen_abandoned: bool,
    expected: &str,
) {
    let (fwd, mut rx, mut daemon, store, dir) = proof_forwarder(None).await;
    let profile = proof_profile();
    fwd.on_call(&profile.peers[0], proof_call(1, true)).await;
    for (index, marked) in [first_marked, final_marked].into_iter().enumerate() {
        let open = next_route_open(&mut daemon).await;
        if index == 1 && reopen_abandoned {
            daemon.send(reply(
                FrameType::StreamEnd,
                0,
                0,
                open.header.corr,
                Vec::new(),
            ));
            break;
        }
        accept_route(
            &daemon,
            &open,
            FIRST_ROUTE_CHANNEL + index as u16,
            ROUTE_EPOCH,
        );
        let request = daemon.next_of(FrameType::Request).await;
        assert_ne!(request.header.channel, 0);
        let mut refusal = reply(
            FrameType::Error,
            request.header.channel,
            request.header.epoch,
            request.header.corr,
            serde_json::to_vec(&json!({"code":code,"message":"refused"})).unwrap(),
        );
        if marked {
            refusal.header.flags = refusal.header.flags.with_daemon_origin();
        }
        daemon.send(refusal);
    }
    assert_eq!(
        error_code(&proof_terminal(&mut rx).await),
        expected,
        "{code} on a pinned route"
    );
    if expected == "fed_target_unavailable" {
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotDispatched
        );
    } else {
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false
            }
        );
        assert_eq!(
            store.ledger_orphans("fp", INC).unwrap(),
            [1].into_iter().collect()
        );
    }
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn data_plane_refusals_after_resend_are_ambiguous_not_module_outcomes() {
    for code in ["module_reloading", "unknown_channel", "stale_route_epoch"] {
        data_plane_proof(code, false, false, false, FED_DISPATCH_AMBIGUOUS).await;
    }
}

#[tokio::test]
async fn marked_refusals_require_every_attempt_unforwarded() {
    for code in ["module_reloading", "unknown_channel", "stale_route_epoch"] {
        data_plane_proof(code, true, true, false, "fed_target_unavailable").await;
        data_plane_proof(code, false, true, false, FED_DISPATCH_AMBIGUOUS).await;
        data_plane_proof(code, false, false, true, FED_DISPATCH_AMBIGUOUS).await;
    }
}

#[tokio::test]
async fn unsupported_daemon_versions_are_refused_before_route_open() {
    for version in ["0.37.14", "0.38.0", "test", "0.39.0-rc.1", "0.39.0+build"] {
        let (fwd, mut rx, mut daemon, store, dir) = proof_forwarder(Some(version)).await;
        fwd.on_call(&proof_profile().peers[0], proof_call(1, true))
            .await;
        // The unpinned fallback opens the route before sending anything.
        // Refusing that standalone open proves the call was never sent.
        assert_eq!(
            error_code(&proof_terminal(&mut rx).await),
            "fed_target_unavailable"
        );
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotDispatched
        );
        daemon.send(reply(FrameType::Ping, 0, 0, 998, Vec::new()));
        assert_eq!(
            daemon
                .next_of_any(&[FrameType::Request, FrameType::Pong])
                .await
                .header
                .ty,
            FrameType::Pong,
            "unsupported daemon {version} must receive no route.open or data request"
        );
        std::fs::remove_dir_all(dir).ok();
    }
}

/// A declaration-only mutation goes through the serving ledger like any other
/// mutation. If its pinned route dies after the request was written (here the
/// provider was replaced after the route check), the module may have run it:
/// the ledger must record an unknown outcome, never "not sent", and the call
/// must not be resent on a new route.
#[tokio::test]
async fn declared_mutation_lost_after_send_is_ambiguous_and_never_resent() {
    use crate::subc::{
        ModulePhoneDeclaration, PhoneAudience, PhoneOperation, PhoneOperationSurface,
    };
    let (consumer, mut daemon) =
        scripted_daemon::start_pin_capable("declared-mutation", false).await;
    let mut identity = subc_protocol::BindIdentity::new("fed-phone:test", "declared-mutation-test");
    identity.build_class = Some(subc_protocol::BUILD_CLASS_PRODUCTION.into());
    let dispatch = Arc::new(crate::subc::PeerDispatch::new(consumer, identity));
    let (store, dir) = temp_store("declared-mutation");
    let mut catalog = management_catalog(1, WireOpKind::Mutate);
    Arc::make_mut(&mut catalog.phone_declarations).insert(
        "quota".into(),
        ModulePhoneDeclaration {
            management_descriptions: Default::default(),
            unread: false,
            operations: std::collections::BTreeMap::from([(
                (PhoneOperationSurface::Management, "usage.set".into()),
                PhoneOperation {
                    audiences: std::collections::BTreeSet::from([PhoneAudience::Phone]),
                    ..Default::default()
                },
            )]),
            module_name: "Quota".into(),
            incarnation: Some("daemon".into()),
            spawn: Some(7),
            effective_digest: Some("b".repeat(64)),
        },
    );
    let grants = crate::runtime::declared_operations::grants_without_overrides(&catalog);
    let expected_pin = catalog.target_pin("quota").unwrap();
    let (fwd, mut rx, _, _catalog) = catalog_forwarder(
        dispatch,
        Arc::new(crate::ledger::LedgerAdmission::new(
            Arc::clone(&store),
            64,
            u64::MAX,
            EffectRegistry::new(),
        )),
        Arc::clone(&store),
        4,
        true,
        catalog,
    );
    let mut inbound = management_call(1, "quota", "usage.set");
    inbound.mutating = Some(true);
    inbound.deadline_ms = 300_000;
    inbound.authority_snapshot.declared_grants = Some(Arc::new(grants));
    // The profile grants only a tool, so the declaration alone admits the call.
    fwd.on_call(&proof_profile().peers[0], inbound).await;

    let open = next_route_open(&mut daemon).await;
    assert_open_pin(&open, Some(&expected_pin));
    daemon.send(reply(
        FrameType::Response,
        0,
        0,
        open.header.corr,
        serde_json::to_vec(
            &json!({"op":"route.open","route_channel":FIRST_ROUTE_CHANNEL,
            "route_epoch":ROUTE_EPOCH,"target":{"kind":"spawn","spawn":7,"incarnation":"daemon",
            "first_party":false,"authority_epoch":1,"approved_declarations_digest":"0".repeat(64),
            "effective_declarations_digest":"b".repeat(64)}}),
        )
        .unwrap(),
    ));
    let request = daemon.next_of(FrameType::Request).await;
    assert_eq!(
        (request.header.channel, request.header.epoch),
        (FIRST_ROUTE_CHANNEL, ROUTE_EPOCH)
    );
    let mut refusal = reply(
        FrameType::Error,
        request.header.channel,
        request.header.epoch,
        request.header.corr,
        serde_json::to_vec(&json!({"code":"unknown_channel","message":"provider replaced"}))
            .unwrap(),
    );
    refusal.header.flags = refusal.header.flags.with_daemon_origin();
    daemon.send(refusal);

    assert_eq!(
        error_code(&proof_terminal(&mut rx).await),
        FED_DISPATCH_AMBIGUOUS
    );
    assert_eq!(
        store.ledger_lookup("fp", &effect(1)).unwrap(),
        LedgerAnswer::NotFound {
            ledger_complete: false
        }
    );
    assert_eq!(
        store.ledger_orphans("fp", INC).unwrap(),
        [1].into_iter().collect()
    );
    // A ping is a socket-reader barrier, not an absence sleep: the Pong comes
    // before any reopened route or resent request the consumer had queued.
    daemon.send(reply(FrameType::Ping, 0, 0, 998, Vec::new()));
    assert_eq!(
        daemon
            .next_of_any(&[FrameType::Request, FrameType::Pong])
            .await
            .header
            .ty,
        FrameType::Pong
    );
    std::fs::remove_dir_all(dir).ok();
}

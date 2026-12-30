use super::{
    hold_book_tests::{add_hold, seed_catch_up_debt},
    lanes_tests::{id, until},
    status_vectors_tests::{revoke, stage_record, Client},
    *,
};
use crate::subc::VAULT_MODULE_ID;
use subc_protocol::FrameType;
use tokio::sync::oneshot;

#[path = "recovery_reader_tests.rs"]
mod recovery_reader_tests;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const C: &str = "cccccccccccccccccccccccccccccccc";
const EXAMPLE_OLD: &str = "11111111111111111111111111111111";
const EXAMPLE_HOLD: &str = "22222222222222222222222222222222";
const VAULT: &str = "reserved:claustrum";

fn register(fixture: &Fixture, spawn: u64) -> Guard {
    register_module(fixture, VAULT_MODULE_ID, spawn)
}

fn register_module(fixture: &Fixture, module: &str, spawn: u64) -> Guard {
    fixture.guards.send_modify(|current| {
        let mut next = current.clone();
        let guard = next.get_mut(module).unwrap();
        guard.acknowledges_holds = true;
        guard.pin.spawn = spawn;
        keep_continuous_recovery_registrations(current, &mut next);
        *current = next;
    });
    fixture.guards.borrow()[module].clone()
}

fn route(guard: &Guard) -> GuardRoute {
    GuardRoute::from_own_caller(guard.module.clone(), guard.pin.clone())
}

fn watch_book() -> Value {
    json!({"method": KEYBOOK_WATCH, "params": {}})
}

fn ack(token: &str) -> Value {
    json!({"method": RESYNC, "params": {"request": "current-hold", "hold": token}})
}

fn held(fixture: &Fixture) -> String {
    fixture
        .carrier
        .store
        .fleet_book_permissions(Some(A))
        .unwrap()
        .hold
        .unwrap()
}

async fn refused(client: &mut Client, request: &Value, code: &str) -> Value {
    let reply = client.reply(request, FrameType::Error).await;
    assert_eq!(reply["code"], code);
    reply
}

fn acknowledged(fixture: &Fixture, token: &str, guard: &Guard) -> bool {
    fixture
        .carrier
        .permission_recovery_guard_acknowledged(A, token, guard)
}

#[tokio::test]
async fn recovery_ack_requires_the_attested_watch_and_current_registration() {
    let fixture = Fixture::with_ids(A, SELF, VAULT_MODULE_ID);
    super::tap_devices_tests::forget_the_vaults_answer(&fixture);
    let initial_guard = register(&fixture, 1);
    let mut watch = Client::with_guard_route(&fixture, VAULT, Some(route(&initial_guard))).await;
    let mut guard_rpc =
        Client::with_guard_route(&fixture, VAULT, Some(route(&initial_guard))).await;
    let mut unattested = Client::new(&fixture, VAULT).await;
    add_hold(&fixture, A, A);
    add_hold(&fixture, B, B);
    let corr = watch.send(&watch_book()).await;
    let first = watch.notice(corr).await;
    assert!(first.get("fleet_id").is_none() && first.get("hold").is_none());
    let token = held(&fixture);
    let early = refused(&mut guard_rpc, &ack(&token), "fed_not_ready").await;
    assert!(!acknowledged(&fixture, &token, &initial_guard));

    assert!(fixture.carrier.refresh_fleet().await);
    // `held` renewed the membership, which the watch may tell before the fleet.
    let mut current_book = watch.notice(corr).await;
    while current_book.get("fleet_id").is_none() {
        current_book = watch.notice(corr).await;
    }
    let token = current_book["hold"].as_str().unwrap();
    assert_eq!(current_book["fleet_id"], A);
    let request = ack(token);
    let missing_pin = refused(&mut unattested, &request, "fed_not_authorized").await;
    let ordinary = json!({"method": RESYNC, "params": {"request": "not-an-ack"}});
    assert_eq!(
        guard_rpc.reply(&ordinary, FrameType::Response).await,
        json!({})
    );
    assert!(!acknowledged(&fixture, token, &initial_guard));
    let before = *fixture.carrier.cut_requested.borrow();
    let success = guard_rpc.reply(&request, FrameType::Response).await;
    assert_eq!(success, json!({}));
    assert!(acknowledged(&fixture, token, &initial_guard));
    let cut = *fixture.carrier.cut_requested.borrow();
    assert!(cut > before);

    let mut reopened = Client::with_guard_route(&fixture, VAULT, Some(route(&initial_guard))).await;
    let corr = reopened.send(&watch_book()).await;
    assert_eq!(reopened.notice(corr).await, current_book);
    assert!(acknowledged(&fixture, token, &initial_guard));
    let duplicate = guard_rpc.reply(&request, FrameType::Response).await;
    assert_eq!(duplicate, success);
    assert_eq!(*fixture.carrier.cut_requested.borrow(), cut);

    let successor = register(&fixture, 2);
    let mut next = Client::with_guard_route(&fixture, VAULT, Some(route(&successor))).await;
    assert_eq!(
        next.reply(
            &json!({"method":KEYBOOK_READ,"params":{}}),
            FrameType::Response
        )
        .await,
        current_book
    );
    let corr = unattested.send(&watch_book()).await;
    assert_eq!(unattested.notice(corr).await, current_book);
    let before_book = refused(&mut next, &request, "fed_not_ready").await;
    let corr = next.send(&watch_book()).await;
    assert_eq!(next.notice(corr).await, current_book);
    let predecessor = refused(&mut guard_rpc, &request, "fed_not_authorized").await;
    assert!(!acknowledged(&fixture, token, &successor));
    assert_eq!(next.reply(&request, FrameType::Response).await, success);
    assert!(acknowledged(&fixture, token, &successor));

    // Neither a catalog observation nor a coalesced watch can restore an ack
    // after the registration disappeared, even when the daemon's pin is unchanged.
    let previous = fixture.guards.send_replace(Guards::new());
    fixture.guards.send_modify(|current| {
        let mut next = previous;
        keep_continuous_recovery_registrations(current, &mut next);
        *current = next;
    });
    let reappeared = fixture.guards.borrow()[VAULT_MODULE_ID].clone();
    assert_eq!(reappeared.pin, successor.pin);
    assert!(!acknowledged(&fixture, token, &reappeared));
    refused(&mut next, &request, "fed_not_ready").await;
    let corr = next.send(&watch_book()).await;
    assert_eq!(next.notice(corr).await, current_book);
    assert_eq!(next.reply(&request, FrameType::Response).await, success);

    add_hold(&fixture, A, C);
    let rotated = next.notice(corr).await;
    let latest = rotated["hold"].as_str().unwrap();
    assert_ne!(latest, token);
    let stale = refused(&mut next, &request, "fed_not_ready").await;
    assert!(!acknowledged(&fixture, latest, &reappeared));
    fixture.carrier.current.send_replace(None);
    let cut = *fixture.carrier.cut_requested.borrow();
    let without_lease = next.reply(&ack(latest), FrameType::Response).await;
    assert_eq!(without_lease, success);
    assert!(acknowledged(&fixture, latest, &reappeared));
    assert_eq!(*fixture.carrier.cut_requested.borrow(), cut);

    for mut client in [next, watch, reopened, guard_rpc, unattested] {
        client.module.shutdown().await;
    }
    let dir = fixture._dir;
    drop((
        fixture.carrier,
        fixture.bucket,
        fixture.guards,
        fixture.calls,
    ));
    let restarted = Fixture::in_dir(dir, A, SELF, VAULT_MODULE_ID);
    let live = register(&restarted, 2);
    assert_eq!(live.pin, reappeared.pin);
    assert_eq!(held(&restarted), latest);
    let mut after_restart = Client::with_guard_route(&restarted, VAULT, Some(route(&live))).await;
    refused(&mut after_restart, &ack(latest), "fed_not_ready").await;
    let corr = after_restart.send(&watch_book()).await;
    assert_eq!(after_restart.notice(corr).await["hold"], latest);
    assert!(!acknowledged(&restarted, latest, &live));
    assert_eq!(
        after_restart.reply(&ack(latest), FrameType::Response).await,
        success
    );
    assert!(acknowledged(&restarted, latest, &live));
    after_restart.module.shutdown().await;

    samples(vec![
        sample("before_fleet_list", EXAMPLE_OLD, "error", early),
        sample(
            "before_authoritative_watch",
            EXAMPLE_HOLD,
            "error",
            before_book,
        ),
        sample("unattested_route", EXAMPLE_HOLD, "error", missing_pin),
        sample("current_hold", EXAMPLE_HOLD, "reply", success),
        sample("repeat", EXAMPLE_HOLD, "reply", duplicate),
        sample("old_registration", EXAMPLE_HOLD, "error", predecessor),
        sample("stale_hold", EXAMPLE_OLD, "error", stale),
        sample("no_lease", EXAMPLE_HOLD, "reply", without_lease),
    ]);
}

fn sample(name: &str, token: &str, outcome: &str, reply: Value) -> Value {
    json!({"name": name, "caller": VAULT, "request": ack(token), outcome: reply})
}

fn samples(cases: Vec<Value>) {
    let bytes =
        serde_json::to_string_pretty(&json!({"version": 1, "cases": cases})).unwrap() + "\n";
    let sums = format!("{}  cases.json\n", fingerprint(bytes.as_bytes()));
    if let Some(output) = std::env::var_os("CK_CALLOSUM_WRITE_HOLD_ACK_VECTORS") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), bytes).unwrap();
        std::fs::write(output.join("SHA256SUMS"), sums).unwrap();
    } else {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fed-module/tests/fixtures/permission-recovery-hold-ack-v1");
        assert_eq!(
            std::fs::read_to_string(dir.join("cases.json")).unwrap(),
            bytes
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
            sums
        );
    }
}

#[tokio::test]
async fn recovery_ack_waits_for_the_checked_emit_and_refuses_an_overtaken_one() {
    let mut fixture = Fixture::with_ids(A, SELF, VAULT_MODULE_ID);
    let live = register(&fixture, 1);
    let mut rpc = Client::with_guard_route(&fixture, VAULT, Some(route(&live))).await;
    refused(&mut rpc, &ack(EXAMPLE_OLD), "fed_not_ready").await;
    assert!(fixture.carrier.try_caught_up_for_test(Some(0)).await);
    assert_eq!(
        fixture.next_call("fleet.records_caught_up").await["fleet_id"],
        A
    );
    add_hold(&fixture, A, A);

    // Let an emit succeed, time out its waiting caller, or overtake it with a
    // renewed hold. In all three rows the transport has not returned yet when
    // the acknowledgment reaches the handler.
    for (index, incident) in [B, C, "dddddddddddddddddddddddddddddddd"]
        .into_iter()
        .enumerate()
    {
        add_hold(&fixture, A, incident);
        let token = held(&fixture);
        let request = ack(&token);
        let (offered, offering) = oneshot::channel();
        let (finish, emit_wait) = oneshot::channel();
        let emitter = tokio::spawn({
            let carrier = fixture.carrier.clone();
            let live = live.clone();
            async move {
                carrier
                    .hand_off_guard_book_for_test(
                        live.clone(),
                        &route(&live),
                        async {},
                        async move {
                            offered.send(()).unwrap();
                            emit_wait.await.unwrap();
                            true
                        },
                    )
                    .await
                    .unwrap()
            }
        });
        tokio::time::timeout(Duration::from_secs(30), offering)
            .await
            .unwrap()
            .unwrap();
        // The guard previously heard caught-up, but has not read this hold.
        // Pending acknowledgment must not be mistaken for an observed pause.
        assert!(!acknowledged(&fixture, &token, &live));
        assert!(!fixture.carrier.try_caught_up_for_test(Some(0)).await);
        assert!(fixture.calls.try_recv().is_err());
        let ack_corr = rpc.send(&request).await;
        until("ack waits for its own in-flight emit", || {
            fixture.carrier.guard_ack_waiting(VAULT_MODULE_ID)
        })
        .await;
        assert!(!acknowledged(&fixture, &token, &live));

        if index == 1 {
            let error = rpc.read_reply(ack_corr, &request, FrameType::Error).await;
            assert_eq!(error["code"], "fed_not_ready");
        } else if index == 2 {
            add_hold(&fixture, A, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
        }
        finish.send(()).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(30), emitter)
                .await
                .unwrap()
                .unwrap(),
            index != 2
        );
        match index {
            0 => {
                assert_eq!(
                    rpc.read_reply(ack_corr, &request, FrameType::Response)
                        .await,
                    json!({})
                );
                assert!(acknowledged(&fixture, &token, &live));
                assert!(!fixture.carrier.try_caught_up_for_test(Some(0)).await);
                assert!(fixture.calls.try_recv().is_err());
            }
            1 => {
                assert!(!acknowledged(&fixture, &token, &live));
                assert_eq!(rpc.reply(&request, FrameType::Response).await, json!({}));
            }
            _ => {
                let error = rpc.read_reply(ack_corr, &request, FrameType::Error).await;
                assert_eq!(error["code"], "fed_not_ready");
                assert!(!acknowledged(&fixture, &token, &live));
                let corr = rpc.send(&watch_book()).await;
                let current = rpc.notice(corr).await;
                assert_ne!(current["hold"], token);
                assert_eq!(
                    rpc.reply(&ack(current["hold"].as_str().unwrap()), FrameType::Response)
                        .await,
                    json!({})
                );
            }
        }
    }
}

#[tokio::test]
async fn recovery_ack_discards_a_book_stalled_before_handoff() {
    let fixture = Fixture::with_ids(A, SELF, VAULT_MODULE_ID);
    let live = register(&fixture, 1);
    for change in 0..4 {
        let sent = fixture
            .carrier
            .hand_off_guard_book_for_test(
                live.clone(),
                &route(&live),
                async {
                    match change {
                        0 => {
                            add_hold(&fixture, A, A);
                        }
                        1 => {
                            add_hold(&fixture, A, B);
                        }
                        2 => {
                            assert!(fixture.carrier.set_fleet(Ok(Some(B.into()))));
                        }
                        _ => fixture
                            .carrier
                            .store
                            .set_shared_membership_for_test(EXAMPLE_OLD)
                            .unwrap(),
                    }
                },
                async { panic!("a stale key book reached emit") },
            )
            .await
            .unwrap();
        assert!(!sent);
    }
    assert!(fixture
        .carrier
        .hand_off_guard_book_for_test(live.clone(), &route(&live), async {}, async { true })
        .await
        .unwrap());
}

fn debt_database(fixture: &Fixture) -> rusqlite::Connection {
    rusqlite::Connection::open(fixture._dir.join("store.db")).unwrap()
}

fn demand(name: &str) -> Value {
    json!({"method":RESYNC,"params":{"request":name}})
}

async fn emit_book(fixture: &Fixture, guard: &Guard) {
    assert!(fixture
        .carrier
        .hand_off_guard_book_for_test(guard.clone(), &route(guard), async {}, async { true },)
        .await
        .unwrap());
}

#[tokio::test]
async fn recovery_debt_only_admits_questions_after_a_checked_release_book() {
    let fixture = Fixture::with_ids(A, SELF, VAULT_MODULE_ID);
    let guard = register(&fixture, 1);
    let mut rpc = Client::with_guard_route(&fixture, VAULT, Some(route(&guard))).await;
    add_hold(&fixture, A, A);
    let token = held(&fixture);
    emit_book(&fixture, &guard).await;
    assert_eq!(
        rpc.reply(&ack(&token), FrameType::Response).await,
        json!({})
    );

    // Install the state of a completed release without testing receipt verification.
    let db = debt_database(&fixture);
    db.execute_batch(
        "BEGIN; UPDATE permission_recovery_incidents SET phase = 'complete';
        DELETE FROM permission_recovery_holds; COMMIT;",
    )
    .unwrap();
    fixture
        .carrier
        .store
        .set_shared_membership_for_test(EXAMPLE_OLD)
        .unwrap();
    seed_catch_up_debt(&fixture, A, VAULT_MODULE_ID, "open");
    let before_book = demand("before-book");
    refused(&mut rpc, &before_book, "fed_not_ready").await;

    db.execute_batch(
        "CREATE TRIGGER broken_marker BEFORE UPDATE OF book_incarnation
        ON permission_recovery_debts BEGIN SELECT RAISE(ABORT, 'marker cannot be saved'); END;",
    )
    .unwrap();
    assert!(fixture
        .carrier
        .hand_off_guard_book_for_test(guard.clone(), &route(&guard), async {}, async { true },)
        .await
        .is_err());
    refused(&mut rpc, &demand("failed-book"), "fed_not_ready").await;
    db.execute_batch("DROP TRIGGER broken_marker;").unwrap();

    let (wire, on_wire) = oneshot::channel();
    let (persist, ready_to_persist) = std::sync::mpsc::channel();
    let emitter = tokio::spawn({
        let carrier = fixture.carrier.clone();
        let guard = guard.clone();
        async move {
            carrier
                .hand_off_guard_book_for_test(guard.clone(), &route(&guard), async {}, async move {
                    wire.send(()).unwrap();
                    // Simulate a guard reacting to bytes on the transport before the
                    // emit returns and Callosum has committed the marker.
                    ready_to_persist
                        .recv_timeout(Duration::from_secs(30))
                        .unwrap();
                    true
                })
                .await
                .unwrap()
        }
    });
    tokio::time::timeout(Duration::from_secs(30), on_wire)
        .await
        .unwrap()
        .unwrap();
    let after_book = demand("after-book");
    let corr = rpc.send(&after_book).await;
    persist.send(()).unwrap();
    assert_eq!(
        rpc.read_reply(corr, &after_book, FrameType::Response).await,
        json!({})
    );
    assert!(emitter.await.unwrap());
    for premature in [before_book, demand("failed-book"), demand("current-hold")] {
        refused(&mut rpc, &premature, "fed_not_ready").await;
    }
    refused(&mut rpc, &ack(&token), "fed_not_ready").await;
    assert!(!fixture.carrier.try_caught_up_for_test(Some(0)).await);

    let (offered, offering) = oneshot::channel();
    let (finish, pending) = oneshot::channel();
    let emitter = tokio::spawn({
        let carrier = fixture.carrier.clone();
        let guard = guard.clone();
        async move {
            carrier
                .hand_off_guard_book_for_test(guard.clone(), &route(&guard), async {}, async move {
                    offered.send(()).unwrap();
                    pending.await.unwrap();
                    true
                })
                .await
                .unwrap()
        }
    });
    tokio::time::timeout(Duration::from_secs(30), offering)
        .await
        .unwrap()
        .unwrap();
    add_hold(&fixture, A, B);
    finish.send(()).unwrap();
    assert!(!emitter.await.unwrap());
    assert!(fixture
        .carrier
        .store
        .permission_recovery_debt_questions(A, true)
        .unwrap()
        .is_none());
}

struct ReplayGuard {
    deliver: tokio::sync::Semaphore,
    events: Mutex<Vec<(u64, String, String)>>,
    present_question: Mutex<String>,
    resumed: std::sync::atomic::AtomicBool,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self {
            deliver: tokio::sync::Semaphore::new(0),
            events: Mutex::default(),
            present_question: Mutex::default(),
            resumed: false.into(),
        }
    }
}

#[async_trait::async_trait]
impl GuardCaller for ReplayGuard {
    async fn call(&self, guard: &Guard, method: &str, params: Value) -> Result<Value, GuardError> {
        match method {
            "fleet.record_deliver" => {
                let bytes = URL_SAFE_NO_PAD
                    .decode(params["container_b64url"].as_str().unwrap())
                    .unwrap();
                let record = protocol::decode_record(&bytes).unwrap();
                self.events
                    .lock()
                    .unwrap()
                    .push((guard.pin.spawn, method.into(), id(&record)));
                self.deliver.acquire().await.unwrap().forget();
            }
            "fleet.records_caught_up" => {
                let name = params["request"].as_str().unwrap();
                self.events
                    .lock()
                    .unwrap()
                    .push((guard.pin.spawn, method.into(), name.into()));
                if *self.present_question.lock().unwrap() == name {
                    self.resumed
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
            _ => panic!("unexpected call {method}"),
        }
        // A genuine guard also answers success when the question is stale.
        Ok(json!({}))
    }
}

fn debt_state(fixture: &Fixture) -> String {
    debt_database(fixture)
        .query_row(
            "SELECT state FROM permission_recovery_debts WHERE fleet_id = ?1 AND module_id = ?2",
            [FLEET, ISSUER],
            |row| row.get(0),
        )
        .unwrap()
}

async fn wait_for_replay(what: &str, ready: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(30), until(what, ready))
        .await
        .unwrap_or_else(|_| panic!("{what}"));
}

async fn report_revoke(fixture: &Fixture, guard: &Guard, record: &Record, seq: u64) {
    fixture
        .carrier
        .report(
            &fixture.carrier.active().unwrap(),
            guard,
            report(record, seq, State::Applied),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn recovery_debt_resumes_the_stored_question_and_replays_even_after_a_late_report() {
    for (repeat, settled_build) in [
        (false, RecoveryMode::Active),
        (true, RecoveryMode::Active),
        (true, RecoveryMode::Reader),
    ] {
        let mut fixture = Fixture::in_dir_with_recovery_build(
            TestDir::new("active-recovery-debt"),
            FLEET,
            SELF,
            ISSUER,
            RecoveryMode::Active,
        );
        let key = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
        let point = key.verifying_key().to_encoded_point(false);
        fixture
            .carrier
            .store
            .local_approval_key_register(
                None,
                crate::approval_public_key::ApprovalKey::parse(point.as_bytes()).unwrap(),
                || 37,
                || true,
            )
            .unwrap()
            .unwrap();
        let record = revoke(52, records::Computers::Fleet, SELF);
        stage_record(&fixture, &record, &key);
        let guard = register_module(&fixture, ISSUER, 1);
        let drive = tokio::spawn({
            let carrier = fixture.carrier.clone();
            async move { carrier.drive_records().await }
        });
        fixture.next_call("fleet.record_deliver").await;
        report_revoke(&fixture, &guard, &record, 1).await;
        fixture.next_call("fleet.records_caught_up").await;
        drive.abort();
        assert!(drive.await.unwrap_err().is_cancelled());

        seed_catch_up_debt(&fixture, FLEET, ISSUER, "open");
        let mut rpc =
            Client::with_guard_route(&fixture, "reserved:test-guard", Some(route(&guard))).await;
        refused(&mut rpc, &demand("too-early"), "fed_not_ready").await;
        emit_book(&fixture, &guard).await;
        assert_eq!(
            rpc.reply(&demand("r"), FrameType::Response).await,
            json!({})
        );
        // A delayed report for the old delivery must never supply the fresh RPC.
        report_revoke(&fixture, &guard, &record, 2).await;
        let (_resume, pending) = oneshot::channel();
        *fixture.bucket.pause_next_get.lock().unwrap() = Some(pending);
        let drive = tokio::spawn({
            let carrier = fixture.carrier.clone();
            async move { carrier.drive_records().await }
        });
        fixture.next_call("fleet.record_deliver").await;
        wait_for_replay("the reply is still waiting for its live hub read", || {
            fixture.bucket.pause_next_get.lock().unwrap().is_none()
        })
        .await;
        fixture
            .bucket
            .disconnected
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(debt_state(&fixture), "open");
        drive.abort();
        assert!(drive.await.unwrap_err().is_cancelled());
        rpc.module.shutdown().await;

        let dir = fixture._dir;
        let old_carrier = Arc::downgrade(&fixture.carrier);
        drop((fixture.carrier, fixture.guards, fixture.calls));
        wait_for_replay("the old carrier releases its store lease", || {
            old_carrier.strong_count() == 0
        })
        .await;
        let mut restarted =
            Fixture::in_dir_with_recovery_build(dir, FLEET, SELF, ISSUER, RecoveryMode::Active);
        let scripted = Arc::new(ReplayGuard::default());
        let carrier = Arc::get_mut(&mut restarted.carrier).unwrap();
        carrier.caller = scripted.clone();
        carrier.bucket = Some(fixture.bucket.clone());
        restarted.bucket = fixture.bucket;
        let guard = register_module(&restarted, ISSUER, 1);
        let mut rpc =
            Client::with_guard_route(&restarted, "reserved:test-guard", Some(route(&guard))).await;
        refused(&mut rpc, &demand("too-early"), "fed_not_ready").await;
        if repeat {
            assert_eq!(
                rpc.reply(&demand("r"), FrameType::Response).await,
                json!({})
            );
        }
        *scripted.present_question.lock().unwrap() = "new-present-question".into();
        let drive = tokio::spawn({
            let carrier = restarted.carrier.clone();
            async move { carrier.drive_records().await }
        });
        restarted
            .bucket
            .disconnected
            .store(false, std::sync::atomic::Ordering::SeqCst);
        restarted.carrier.recut();
        wait_for_replay("stored question starts a replay on the same spawn", || {
            scripted.events.lock().unwrap().len() == 1
        })
        .await;
        assert_eq!(
            *scripted.events.lock().unwrap(),
            [(1, "fleet.record_deliver".into(), id(&record))]
        );
        assert_eq!(debt_state(&restarted), "open");
        scripted.deliver.add_permits(1);
        wait_for_replay(
            "the stale question can settle the debt after a complete replay",
            || debt_state(&restarted) == "settled",
        )
        .await;
        assert!(!scripted.resumed.load(std::sync::atomic::Ordering::SeqCst));
        drive.abort();
        assert!(drive.await.unwrap_err().is_cancelled());
        rpc.module.shutdown().await;

        let Fixture {
            _dir: dir,
            carrier,
            bucket,
            ..
        } = restarted;
        let old_carrier = Arc::downgrade(&carrier);
        drop(carrier);
        wait_for_replay("the activating carrier releases its store lease", || {
            old_carrier.strong_count() == 0
        })
        .await;
        let mut restarted =
            Fixture::in_dir_with_recovery_build(dir, FLEET, SELF, ISSUER, settled_build);
        assert_eq!(restarted.carrier.recovery_mode, settled_build);
        assert_eq!(debt_state(&restarted), "settled");
        let carrier = Arc::get_mut(&mut restarted.carrier).unwrap();
        carrier.caller = scripted.clone();
        carrier.bucket = Some(bucket.clone());
        restarted.bucket = bucket;

        let successor = register_module(&restarted, ISSUER, 2);
        let mut rpc =
            Client::with_guard_route(&restarted, "reserved:test-guard", Some(route(&successor)))
                .await;
        refused(&mut rpc, &demand("before-new-book"), "fed_not_ready").await;
        emit_book(&restarted, &successor).await;
        assert_eq!(
            rpc.reply(&demand("new-present-question"), FrameType::Response)
                .await,
            json!({})
        );
        let drive = tokio::spawn({
            let carrier = restarted.carrier.clone();
            async move { carrier.drive_records().await }
        });
        wait_for_replay("settled debt still replays on the new spawn", || {
            scripted.events.lock().unwrap().len() == 3
        })
        .await;
        assert!(!scripted.resumed.load(std::sync::atomic::Ordering::SeqCst));
        report_revoke(&restarted, &successor, &record, 3).await;
        scripted.deliver.add_permits(1);
        wait_for_replay(
            "the present question finally enables shared permissions",
            || scripted.resumed.load(std::sync::atomic::Ordering::SeqCst),
        )
        .await;
        assert_eq!(
            *scripted.events.lock().unwrap(),
            [
                (1, "fleet.record_deliver".into(), id(&record)),
                (1, "fleet.records_caught_up".into(), "r".into()),
                (2, "fleet.record_deliver".into(), id(&record)),
                (
                    2,
                    "fleet.records_caught_up".into(),
                    "new-present-question".into()
                ),
            ]
        );
        drive.abort();
        assert!(drive.await.unwrap_err().is_cancelled());
        recovery_reader_tests::take_offline_return(&restarted);
        assert!(!restarted.carrier.try_caught_up_for_test(None).await);
        assert_eq!(scripted.events.lock().unwrap().len(), 4);
        rpc.module.shutdown().await;
    }
}

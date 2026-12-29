use super::{hold_book_tests::add_hold, lanes_tests::until, status_vectors_tests::Client, *};
use crate::subc::VAULT_MODULE_ID;
use subc_protocol::FrameType;
use tokio::sync::oneshot;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const C: &str = "cccccccccccccccccccccccccccccccc";
const EXAMPLE_OLD: &str = "11111111111111111111111111111111";
const EXAMPLE_HOLD: &str = "22222222222222222222222222222222";
const VAULT: &str = "reserved:claustrum";

fn register(fixture: &Fixture, spawn: u64) -> Guard {
    fixture.guards.send_modify(|current| {
        let mut next = current.clone();
        let guard = next.get_mut(VAULT_MODULE_ID).unwrap();
        guard.acknowledges_holds = true;
        guard.pin.spawn = spawn;
        keep_continuous_recovery_registrations(current, &mut next);
        *current = next;
    });
    fixture.guards.borrow()[VAULT_MODULE_ID].clone()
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
    let current_book = watch.notice(corr).await;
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

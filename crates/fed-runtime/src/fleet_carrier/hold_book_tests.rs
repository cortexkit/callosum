use super::{
    lanes_tests::until,
    status_vectors_tests::Client,
    tap_devices_tests::{forget_the_vaults_answer, set_fleet},
    *,
};
use crate::{
    store::{RecoveryHoldWrite, RecoveryIncidentScope, ReturnDecision},
    subc::VAULT_MODULE_ID,
};
use subc_protocol::FrameType;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const HOME: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const HUB: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const VAULT: &str = "reserved:claustrum";

pub(super) fn add_hold(fixture: &Fixture, fleet: &str, incident_id: &str) -> RecoveryHoldWrite {
    let fence = fixture.carrier.fence.lock().unwrap();
    fixture
        .carrier
        .store
        .permission_recovery_record_hold(
            RecoveryIncidentScope {
                incident_id,
                fleet_id: fleet,
                hub_id: HUB,
                origin: OTHER,
            },
            fence.answer.as_ref().and_then(|answer| answer.as_deref()),
        )
        .unwrap()
}

fn read() -> Value {
    json!({"method": KEYBOOK_READ, "params": {}})
}

fn watch() -> Value {
    json!({"method": KEYBOOK_WATCH, "params": {}})
}

fn sample(name: &str, caller: &str, request: Value, mut reply: Value) -> Value {
    // Opaque runtime values are random. Record fixed stand-ins only after the
    // test has checked the actual equality and renewal of those values.
    for (field, first, held) in [("membership", "11", "22"), ("hold", "33", "33")] {
        if reply.get(field).is_some() {
            assert!(protocol::id_hex(reply[field].as_str().unwrap(), 32));
            let example = if reply.get("hold").is_some() {
                held
            } else {
                first
            };
            reply[field] = json!(example.repeat(16));
        }
    }
    json!({"name": name, "caller": caller, "request": request, "reply": reply})
}

#[tokio::test]
async fn recovery_hold_books_use_the_resolved_fleet_for_every_reader() {
    let fixture = Fixture::with_ids(B, SELF, VAULT_MODULE_ID);
    forget_the_vaults_answer(&fixture);
    fixture.register_vector_device();
    for fleet in [A, B] {
        assert_eq!(
            add_hold(&fixture, fleet, fleet),
            RecoveryHoldWrite::Added { current: false }
        );
    }

    let dir = fixture._dir;
    drop((
        fixture.carrier,
        fixture.bucket,
        fixture.guards,
        fixture.calls,
    ));
    let fixture = Fixture::in_dir(dir, B, SELF, VAULT_MODULE_ID);
    forget_the_vaults_answer(&fixture);
    fixture.guards.send_modify(|guards| {
        let mut legacy = guards[VAULT_MODULE_ID].clone();
        legacy.module = ISSUER.into();
        guards.insert(ISSUER.into(), legacy);
    });
    let mut vault = Client::new(&fixture, VAULT).await;
    let corr = vault.send(&watch()).await;
    let unknown = vault.notice(corr).await;
    assert!(unknown.get("fleet_id").is_none());
    assert!(unknown.get("hold").is_none());
    let mut examples = vec![sample("before_fleet_list", VAULT, watch(), unknown.clone())];

    // FleetIdentity answers without waiting for a book or a guard request.
    assert!(fixture.carrier.refresh_fleet().await);
    let held = vault.notice(corr).await;
    assert_eq!(held["fleet_id"], B);
    assert_ne!(held["membership"], unknown["membership"]);
    assert!(held["hold"].is_string());
    assert_eq!(held["devices"], unknown["devices"]);
    examples.push(sample("after_fleet_list", VAULT, watch(), held.clone()));

    for caller in [
        "reserved:test-guard",
        "reserved:cingulate",
        "reserved:entorhinal",
    ] {
        let mut reader = Client::new(&fixture, caller).await;
        let reply = reader.reply(&read(), FrameType::Response).await;
        assert_eq!(reply, held, "{caller}");
        if caller == "reserved:cingulate" {
            verify_signed_answer_with_approval_keys(&reply);
        }
        examples.push(sample("held_fleet", caller, read(), reply));
    }

    assert!(!set_fleet(&fixture, Err("fleet list unavailable".into())).await);
    assert_eq!(vault.reply(&read(), FrameType::Response).await, held);
    assert_eq!(add_hold(&fixture, B, B), RecoveryHoldWrite::AlreadyActive);
    assert_eq!(
        add_hold(&fixture, A, "dddddddddddddddddddddddddddddddd"),
        RecoveryHoldWrite::Added { current: false }
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), vault.notice(corr))
            .await
            .is_err()
    );
    assert_eq!(vault.reply(&read(), FrameType::Response).await, held);

    assert_eq!(
        add_hold(&fixture, B, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
        RecoveryHoldWrite::Added { current: true }
    );
    let overlapping = vault.notice(corr).await;
    assert_eq!(overlapping["fleet_id"], B);
    assert!(overlapping["hold"].is_string());
    assert_ne!(overlapping["hold"], held["hold"]);
    assert_ne!(overlapping["membership"], held["membership"]);

    assert!(set_fleet(&fixture, Ok(Some(A.into()))).await);
    let switched = vault.notice(corr).await;
    assert_eq!(switched["fleet_id"], A);
    assert!(switched["hold"].is_string());
    assert_ne!(switched["hold"], overlapping["hold"]);
    assert_ne!(switched["membership"], overlapping["membership"]);

    fixture
        .carrier
        .store
        .record_removed_computer(HOME, 1)
        .unwrap();
    let outside = vault.notice(corr).await;
    assert_eq!(outside["fleet_id"], Value::Null);
    assert!(outside.get("hold").is_none());
    assert!(outside.get("membership").is_none());
    examples.push(sample("outside_account", VAULT, watch(), outside));

    fixture
        .carrier
        .store
        .set_sign_in_fields(&[("account_id", json!(HOME))])
        .unwrap();
    let back = vault.notice(corr).await;
    assert_eq!(back["fleet_id"], A);
    assert_eq!(back["hold"], switched["hold"]);
    assert_ne!(back["membership"], switched["membership"]);

    check_samples(examples);
}

fn verify_signed_answer_with_approval_keys(reply: &Value) {
    let devices = reply["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["fingerprint"].as_str().unwrap().into(),
                DeviceKey {
                    public_key: URL_SAFE_NO_PAD
                        .decode(row["public_key_b64url"].as_str().unwrap())
                        .unwrap(),
                    registered_at_ms: row["registered_at_ms"].as_u64().unwrap(),
                    removed_after: row["removed_after"].as_u64(),
                },
            )
        })
        .collect();
    let keys = FleetKeyBook {
        devices,
        ..FleetKeyBook::default()
    };
    let vectors = vectors();
    let grant = vector(&vectors, "grant_p256");
    let context = Context {
        fleet_id: vectors["fleet_id"].as_str().unwrap(),
        machine_id: vectors["machine_id"].as_str().unwrap(),
        expected_kinds: PERMISSIONS,
        now_ms: 9_000_000,
        keys: &keys.records(),
        first_apply: true,
    };
    assert!(matches!(
        prefilter(grant["container"].as_str().unwrap().as_bytes(), context).0,
        Decision::Deliver(_)
    ));
}

fn check_samples(cases: Vec<Value>) {
    let bytes =
        serde_json::to_string_pretty(&json!({"version": 1, "cases": cases})).unwrap() + "\n";
    let sums = format!("{}  cases.json\n", fingerprint(bytes.as_bytes()));
    if let Some(output) = std::env::var_os("CK_CALLOSUM_WRITE_HOLD_BOOK_VECTORS") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), bytes).unwrap();
        std::fs::write(output.join("SHA256SUMS"), sums).unwrap();
    } else {
        let published = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fed-module/tests/fixtures/permission-recovery-hold-book-v1");
        assert_eq!(
            std::fs::read_to_string(published.join("cases.json")).unwrap(),
            bytes
        );
        assert_eq!(
            std::fs::read_to_string(published.join("SHA256SUMS")).unwrap(),
            sums
        );
    }
}

#[tokio::test]
async fn recovery_hold_blocks_queued_and_offline_caught_up_for_its_fleet_only() {
    let mut fixture = Fixture::with_ids(A, SELF, ISSUER);
    let (resume, paused) = tokio::sync::oneshot::channel();
    *fixture.bucket.pause_next_get.lock().unwrap() = Some(paused);
    let carrier = fixture.carrier.clone();
    let call = tokio::spawn(async move { carrier.try_caught_up_for_test(Some(0)).await });
    until("caught-up reads its live bucket before sending", || {
        fixture.bucket.pause_next_get.lock().unwrap().is_none()
    })
    .await;
    assert_eq!(
        add_hold(&fixture, A, A),
        RecoveryHoldWrite::Added { current: true }
    );
    resume.send(()).unwrap();
    assert!(!tokio::time::timeout(Duration::from_secs(30), call)
        .await
        .unwrap()
        .unwrap());
    assert!(fixture.calls.try_recv().is_err());

    let dir = fixture._dir;
    drop((
        fixture.carrier,
        fixture.bucket,
        fixture.guards,
        fixture.calls,
    ));
    fixture = Fixture::in_dir(dir, A, SELF, ISSUER);
    assert!(!fixture.carrier.try_caught_up_for_test(Some(0)).await);
    assert!(fixture.calls.try_recv().is_err());
    assert!(set_fleet(&fixture, Ok(Some(B.into()))).await);
    assert!(fixture.carrier.try_caught_up_for_test(Some(0)).await);
    assert_eq!(
        fixture.next_call("fleet.records_caught_up").await["fleet_id"],
        B
    );

    set_fleet(&fixture, Ok(Some(A.into()))).await;
    let store = &fixture.carrier.store;
    store.record_removed_computer(HOME, 1).unwrap();
    store
        .set_sign_in_fields(&[("account_id", json!(HOME))])
        .unwrap();
    let nonce = store
        .shared_standing(None)
        .unwrap()
        .catching_up
        .unwrap()
        .nonce;
    assert!(store
        .decide_return(&nonce, ReturnDecision::UseFromCommand)
        .unwrap());
    fixture
        .bucket
        .disconnected
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(!fixture.carrier.try_caught_up_for_test(None).await);
    assert!(fixture.calls.try_recv().is_err());
    assert!(set_fleet(&fixture, Ok(Some(B.into()))).await);
    assert!(fixture.carrier.try_caught_up_for_test(None).await);
    assert_eq!(
        fixture.next_call("fleet.records_caught_up").await["fleet_id"],
        B
    );
}

pub(super) fn seed_catch_up_debt(fixture: &Fixture, fleet: &str, module: &str, state: &str) {
    // Seed the durable state left by a release without making the test pass
    // through receipt verification or asking a guard to create its own debt.
    rusqlite::Connection::open(fixture._dir.join("store.db"))
        .unwrap()
        .execute(
            "INSERT INTO permission_recovery_debts (fleet_id, module_id, state) VALUES (?1, ?2, ?3)
             ON CONFLICT(fleet_id, module_id) DO UPDATE SET state = excluded.state",
            rusqlite::params![fleet, module, state],
        )
        .unwrap();
}

struct PausedCaughtUp {
    sent: mpsc::UnboundedSender<Value>,
    release_reply: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl GuardCaller for PausedCaughtUp {
    async fn call(&self, _: &Guard, method: &str, params: Value) -> Result<Value, GuardError> {
        assert_eq!(method, "fleet.records_caught_up");
        let pause = params["fleet_id"] == B;
        self.sent.send(params).unwrap();
        if pause {
            self.release_reply.notified().await;
        }
        Ok(json!({}))
    }
}

#[tokio::test]
async fn recovery_debt_blocks_queued_caught_up_but_can_never_be_settled_by_an_old_reply() {
    let mut fixture = Fixture::with_ids(A, SELF, ISSUER);
    let (sent, mut calls) = mpsc::unbounded_channel();
    let caller = Arc::new(PausedCaughtUp {
        sent,
        release_reply: tokio::sync::Notify::new(),
    });
    Arc::get_mut(&mut fixture.carrier).unwrap().caller = caller.clone();

    let (resume, paused) = tokio::sync::oneshot::channel();
    *fixture.bucket.pause_next_get.lock().unwrap() = Some(paused);
    let carrier = fixture.carrier.clone();
    let queued = tokio::spawn(async move { carrier.try_caught_up_for_test(Some(0)).await });
    until("the queued caught-up reached the hub read", || {
        fixture.bucket.pause_next_get.lock().unwrap().is_none()
    })
    .await;
    seed_catch_up_debt(&fixture, A, ISSUER, "open");
    // No watch signal accompanies this fixture write: the call itself must
    // reread the durable state to see a debt incurred while it was queued.
    resume.send(()).unwrap();
    assert!(!tokio::time::timeout(Duration::from_secs(30), queued)
        .await
        .unwrap()
        .unwrap());
    assert!(calls.try_recv().is_err());

    seed_catch_up_debt(&fixture, A, ISSUER, "settled");
    assert!(!fixture.carrier.try_caught_up_for_test(Some(0)).await);
    assert!(calls.try_recv().is_err());

    assert!(set_fleet(&fixture, Ok(Some(B.into()))).await);
    // The ordinary call must go through in B even though the same guard has
    // a debt in A. Stall its reply until a debt has been opened in B too.
    let carrier = fixture.carrier.clone();
    let in_flight = tokio::spawn(async move { carrier.try_caught_up_for_test(Some(0)).await });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(30), calls.recv())
            .await
            .unwrap()
            .unwrap()["fleet_id"],
        B
    );
    seed_catch_up_debt(&fixture, B, ISSUER, "open");
    caller.release_reply.notify_one();
    assert!(tokio::time::timeout(Duration::from_secs(30), in_flight)
        .await
        .unwrap()
        .unwrap());
    let db = rusqlite::Connection::open(fixture._dir.join("store.db")).unwrap();
    let state: String = db
        .query_row(
            "SELECT state FROM permission_recovery_debts WHERE fleet_id = ?1 AND module_id = ?2",
            [B, ISSUER],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(state, "open");

    db.execute_batch("ALTER TABLE permission_recovery_debts RENAME TO unreadable_debts")
        .unwrap();
    caller.release_reply.notify_one();
    assert!(!fixture.carrier.try_caught_up_for_test(Some(0)).await);
    assert!(calls.try_recv().is_err());
}

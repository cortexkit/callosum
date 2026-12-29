use std::sync::atomic::Ordering;

use super::*;
use crate::store::ReturnDecision;

const RECOVERY: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const HUB: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const ENTO: &str = "reserved:entorhinal";
const HOME: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const FIXTURES: &str = "../fed-module/tests/fixtures/permission-recovery-reader-v1";

fn seed_start(db: &rusqlite::Connection, incident: &str) {
    db.execute(
        "INSERT INTO permission_recovery_starts VALUES (?1, ?2, ?3)",
        rusqlite::params![incident, RECOVERY, serde_json::to_vec(&[SELF]).unwrap()],
    )
    .unwrap();
}

fn start_active_fixture() -> Fixture {
    let fixture = Fixture::in_dir_with_recovery_build(
        TestDir::new("permission-recovery-undo"),
        A,
        SELF,
        ISSUER,
        RecoveryMode::Active,
    );
    assert_eq!(fixture.carrier.recovery_mode, RecoveryMode::Active);
    fixture
}

async fn reopen_in_reader_mode(fixture: Fixture, build: RecoveryMode) -> Fixture {
    if build == RecoveryMode::Active {
        // The newer version is gone; undo returns to the version that
        // originally migrated this existing store.
        debt_database(&fixture)
            .execute(
                "UPDATE permission_recovery_schema SET existing_store = 1",
                [],
            )
            .unwrap();
    }
    let Fixture {
        _dir: dir, carrier, ..
    } = fixture;
    let old_carrier = Arc::downgrade(&carrier);
    drop(carrier);
    wait_for_replay("the previous carrier releases its store lease", || {
        old_carrier.strong_count() == 0
    })
    .await;
    let reopened = Fixture::in_dir_with_recovery_build(dir, A, SELF, ISSUER, build);
    assert_eq!(reopened.carrier.recovery_mode, RecoveryMode::Reader);
    reopened
}

fn request(method: &str, params: Value) -> Value {
    json!({"method": method, "params": params})
}

fn evidence_body(incident: &str) -> Value {
    json!({"v":1,"incident_id":incident,"recovery_id":RECOVERY,"fleet_id":A,"hub_id":HUB,
        "witnesses_sha256":fingerprint(&serde_json::to_vec(&[SELF]).unwrap()),"signer":SELF})
}

async fn reader_refusals(fixture: &Fixture) -> Vec<Value> {
    let proof = GuardRoute::from_own_caller(
        ENTORHINAL_MODULE.into(),
        RouteTargetPin {
            incarnation: "daemon".into(),
            spawn: 1,
        },
    );
    let mut clients = [
        Client::with_guard_route(fixture, ENTO, Some(proof)).await,
        Client::new(fixture, ENTO).await,
        Client::new(fixture, "reserved:test-guard").await,
        Client::new(fixture, "direct").await,
    ];
    let scope = |incident| json!({"incident_id":incident,"fleet_id":A,"hub_id":HUB,"origin":OTHER});
    let mut start = scope(C);
    start["recovery_id"] = json!(RECOVERY);
    start["witnesses"] = json!([SELF, OTHER]);
    let hold = request(RECOVERY_HOLD, scope(C));
    let start = request(RECOVERY_START, start);
    let preview = request(RECOVERY_PREVIEW, json!({"incident_id":A}));
    let override_ = request(
        RECOVERY_OVERRIDE,
        json!({"incident_id":A,"preview_digest":RECOVERY}),
    );
    let mut samples = Vec::new();
    for (name, client, call) in [
        ("hold", 0, hold.clone()),
        ("start", 0, start.clone()),
        ("retried_hold", 0, request(RECOVERY_HOLD, scope(A))),
        ("preview", 3, preview.clone()),
        ("override", 3, override_.clone()),
    ] {
        samples.push(
            clients[client]
                .refusal(name, call, "recovery_not_ready")
                .await,
        );
    }
    for (name, client, call) in [
        ("direct_hold", 3, hold.clone()),
        ("other_reserved_start", 2, start.clone()),
        ("unattested_entorhinal", 1, hold.clone()),
        ("reserved_preview", 0, preview),
        ("reserved_override", 2, override_),
    ] {
        samples.push(
            clients[client]
                .refusal(name, call, "fed_not_authorized")
                .await,
        );
    }
    let mut malformed = hold;
    malformed["params"]["origin"] = json!("A".repeat(32));
    samples.push(
        clients[0]
            .refusal("invalid_origin", malformed.clone(), "fed_bad_request")
            .await,
    );
    samples.push(
        clients[3]
            .refusal("caller_before_shape", malformed, "fed_not_authorized")
            .await,
    );
    let mut malformed = start;
    malformed["params"]["witnesses"] = json!([OTHER, SELF]);
    samples.push(
        clients[0]
            .refusal("unsorted_witnesses", malformed, "fed_bad_request")
            .await,
    );
    for mut client in clients {
        client.module.shutdown().await;
    }
    samples
}

fn check_samples(cases: Vec<Value>) {
    let bytes = serde_json::to_string_pretty(&json!({"version":1,"cases":cases})).unwrap() + "\n";
    let sums = format!("{}  cases.json\n", fingerprint(bytes.as_bytes()));
    if let Some(output) = std::env::var_os("CK_CALLOSUM_WRITE_RECOVERY_READER_VECTORS") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), bytes).unwrap();
        std::fs::write(output.join("SHA256SUMS"), sums).unwrap();
    } else {
        let published = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURES);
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
async fn recovery_reader_reopens_the_hold_and_keeps_frozen_pages_and_denials_across_fleets() {
    use super::super::{
        deny_tests::deny, kept_removals_tests::signed, tap_devices_tests::set_fleet,
    };

    for build in [RecoveryMode::Reader, RecoveryMode::Active] {
        let mut fixture = start_active_fixture();
        add_hold(&fixture, A, A);
        let original_hold = held(&fixture);
        let signing_key = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
        let point = signing_key.verifying_key().to_encoded_point(false);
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
        let mut deny = deny(52, records::Computers::Fleet, ISSUER);
        let Record::Deny(record) = &mut deny else {
            unreachable!()
        };
        record.fleet_id = A.into();
        let container = signed(&deny, &signing_key, &signing_key);
        let key = records::bucket_key(&deny).unwrap();
        let digest = fingerprint(&deny.canonical_bytes().unwrap());
        let hash = fingerprint(&container);
        fixture
            .bucket
            .write(A, Bucket::Records, &key, container.clone(), None)
            .unwrap();
        let carrier = fixture.carrier.clone();
        let drive = tokio::spawn(async move { carrier.drive_records().await });
        let delivered = fixture.next_call("fleet.record_deliver").await;
        assert_eq!(
            delivered["container_b64url"],
            URL_SAFE_NO_PAD.encode(&container)
        );
        drive.abort();
        assert!(drive.await.unwrap_err().is_cancelled());

        let mut page = evidence_body(A);
        page["index"] = json!(0);
        page["pairs"] = json!([[key, digest]]);
        let page = serde_json::to_vec(&page).unwrap();
        {
            let db = debt_database(&fixture);
            seed_start(&db, A);
            db.execute(
                "INSERT INTO permission_recovery_pages VALUES (?1, ?2, 0, ?3, 0)",
                rusqlite::params![A, SELF, page],
            )
            .unwrap();
            db.execute(
                "INSERT INTO permission_recovery_containers VALUES (?1, ?2, ?3, ?4, 1)",
                rusqlite::params![A, key, digest, container],
            )
            .unwrap();
        }
        let mut fixture = reopen_in_reader_mode(fixture, build).await;
        let guard = register_module(&fixture, ISSUER, 2);
        let mut rpc =
            Client::with_guard_route(&fixture, "reserved:test-guard", Some(route(&guard))).await;
        let watch = rpc.send(&watch_book()).await;
        let current = rpc.notice(watch).await;
        assert_eq!(current["fleet_id"], A);
        assert_eq!(current["hold"], original_hold);
        assert_eq!(
            rpc.reply(&ack(&original_hold), FrameType::Response).await,
            json!({})
        );
        assert!(acknowledged(&fixture, &original_hold, &guard));

        let cases = reader_refusals(&fixture).await;
        if build == RecoveryMode::Reader {
            check_samples(cases);
        }
        assert_eq!(held(&fixture), original_hold);
        assert!(acknowledged(&fixture, &original_hold, &guard));
        let mut direct = Client::new(&fixture, "direct").await;
        let status = request(RECOVERY_STATUS, json!({"incident_id": A}));
        assert_eq!(
            direct.reply(&status, FrameType::Response).await["phase"],
            "waiting"
        );
        refused(
            &mut direct,
            &request(RECOVERY_STATUS, json!({"incident_id": C})),
            "recovery_unknown",
        )
        .await;
        assert!(!fixture.carrier.try_caught_up_for_test(Some(0)).await);
        assert!(fixture.calls.try_recv().is_err());

        let assert_preserved = || {
            assert_eq!(
                fixture
                    .carrier
                    .store
                    .fleet_removal_container(A, &key, &hash)
                    .unwrap(),
                Some(container.clone())
            );
            let (frozen, kept, phase): (Vec<u8>, Vec<u8>, String) = debt_database(&fixture).query_row(
                "SELECT p.body, c.container, i.phase
                   FROM permission_recovery_pages p JOIN permission_recovery_containers c USING (incident_id)
                   JOIN permission_recovery_incidents i USING (incident_id)
                  WHERE p.incident_id = ?1 AND p.signer = ?2 AND p.page_index = 0 AND verified = 1",
                [A, SELF], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            ).unwrap();
            assert_eq!(
                (frozen, kept, phase),
                (page.clone(), container.clone(), "active".into())
            );
        };
        assert!(set_fleet(&fixture, Ok(Some(B.into()))).await);
        let other_book = rpc.notice(watch).await;
        assert_eq!(other_book["fleet_id"], B);
        assert!(other_book.get("hold").is_none());
        assert_preserved();
        assert!(set_fleet(&fixture, Ok(Some(A.into()))).await);
        let returned_book = rpc.notice(watch).await;
        assert_eq!(returned_book["fleet_id"], A);
        assert!(returned_book["hold"].is_string());
        assert!(!fixture.carrier.try_caught_up_for_test(Some(0)).await);
        assert_preserved();
        rpc.module.shutdown().await;
        direct.module.shutdown().await;
    }
}

pub(super) fn take_offline_return(fixture: &Fixture) {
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
    fixture.bucket.disconnected.store(true, Ordering::SeqCst);
}

#[tokio::test]
async fn recovery_reader_leaves_open_debt_and_pending_done_intact_even_with_a_fresh_question() {
    for (build, phase) in [
        (RecoveryMode::Reader, "complete"),
        (RecoveryMode::Reader, "overridden"),
        (RecoveryMode::Active, "complete"),
    ] {
        let fixture = start_active_fixture();
        add_hold(&fixture, A, A);
        let done_incident = if phase == "overridden" {
            add_hold(&fixture, A, C);
            C
        } else {
            A
        };
        let done = serde_json::to_vec(&evidence_body(done_incident)).unwrap();
        {
            let db = debt_database(&fixture);
            seed_start(&db, A);
            db.execute(
                "UPDATE permission_recovery_incidents SET phase = ?1 WHERE incident_id = ?2",
                [phase, A],
            )
            .unwrap();
            if done_incident != A {
                seed_start(&db, done_incident);
                db.execute("UPDATE permission_recovery_incidents SET phase = 'complete' WHERE incident_id = ?1", [done_incident]).unwrap();
                db.execute(
                    "INSERT INTO permission_recovery_overrides VALUES (?1, ?2, X'7b7d')",
                    [A, RECOVERY],
                )
                .unwrap();
            }
            db.execute(
                "DELETE FROM permission_recovery_holds WHERE fleet_id = ?1",
                [A],
            )
            .unwrap();
            db.execute(
                "INSERT INTO permission_recovery_done (incident_id, body) VALUES (?1, ?2)",
                rusqlite::params![done_incident, done],
            )
            .unwrap();
        }
        seed_catch_up_debt(&fixture, A, ISSUER, "open");
        let mut fixture = reopen_in_reader_mode(fixture, build).await;
        let guard = register_module(&fixture, ISSUER, 2);
        emit_book(&fixture, &guard).await;
        let mut rpc =
            Client::with_guard_route(&fixture, "reserved:test-guard", Some(route(&guard))).await;
        assert_eq!(
            rpc.reply(&demand("after-release"), FrameType::Response)
                .await,
            json!({})
        );
        let stored_question = fixture
            .carrier
            .store
            .permission_recovery_debt_questions(A, true)
            .unwrap()
            .unwrap()
            .remove(ISSUER)
            .unwrap()
            .unwrap();
        assert_eq!(stored_question.name, "after-release");

        let carrier = fixture.carrier.clone();
        let drive = tokio::spawn(async move { carrier.drive_records().await });
        wait_for_replay("the online cut starts after the new question", || {
            fixture.carrier.sweeps.load(Ordering::SeqCst) != 0
        })
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(100), fixture.calls.recv())
                .await
                .is_err(),
            "the reader sent caught-up for an open debt"
        );
        drive.abort();
        assert!(drive.await.unwrap_err().is_cancelled());
        take_offline_return(&fixture);
        assert!(!fixture.carrier.try_caught_up_for_test(None).await);
        assert!(fixture.calls.try_recv().is_err());

        let db = debt_database(&fixture);
        let state: String = db.query_row("SELECT state FROM permission_recovery_debts WHERE fleet_id = ?1 AND module_id = ?2",
            [A, ISSUER], |row| row.get(0)).unwrap();
        assert_eq!(state, "open");
        let pending: Vec<u8> = db.query_row(
            "SELECT body FROM permission_recovery_done WHERE incident_id = ?1 AND acknowledged = 0",
            [done_incident], |row| row.get(0),
        ).unwrap();
        assert_eq!(pending, done);
        drop(db);
        let mut direct = Client::new(&fixture, "direct").await;
        assert_eq!(
            direct
                .reply(
                    &request(RECOVERY_STATUS, json!({"incident_id":done_incident})),
                    FrameType::Response
                )
                .await["done"],
            "pending"
        );
        rpc.module.shutdown().await;
        direct.module.shutdown().await;
    }
}

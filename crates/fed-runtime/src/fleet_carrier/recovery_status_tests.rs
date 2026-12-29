use std::sync::atomic::Ordering;

use subc_protocol::FrameType;

use super::{hold_book_tests::add_hold, status_vectors_tests::Client, *};

const INCIDENT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const RECOVERY: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const HUB: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const OTHER_HUB: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const FINGERPRINT: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const FIXTURES: &str = "../fed-module/tests/fixtures/permission-recovery-status-v1";
const SECRET: &str = "do-not-display-container-bytes";

fn request(id: &str) -> Value {
    json!({"method": RECOVERY_STATUS, "params": {"incident_id": id}})
}

fn db(fixture: &Fixture) -> rusqlite::Connection {
    rusqlite::Connection::open(fixture._dir.join("store.db")).unwrap()
}

fn start(fixture: &Fixture, witnesses: &[&str]) {
    db(fixture)
        .execute(
            "INSERT INTO permission_recovery_starts VALUES (?1, ?2, ?3)",
            rusqlite::params![INCIDENT, RECOVERY, serde_json::to_vec(witnesses).unwrap()],
        )
        .unwrap();
}

fn connect(fixture: &Fixture, hub: Option<&str>) {
    let mut link = fixture.bucket.link.lock().unwrap();
    link.number += 1;
    link.hub = hub.map(str::to_owned);
    fixture.bucket.disconnected.store(false, Ordering::SeqCst);
}

fn publish(fixture: &Fixture, facts: RecoveryStatusFacts) {
    let cut = fixture
        .carrier
        .recovery_status_cut(INCIDENT)
        .unwrap()
        .unwrap();
    assert!(fixture.carrier.set_recovery_status(cut, facts).unwrap());
}

async fn sample(
    cases: &mut Vec<Value>,
    client: &mut Client,
    name: &str,
    request: Value,
    ty: FrameType,
) -> Value {
    let result = client.reply(&request, ty).await;
    let field = if ty == FrameType::Error {
        "error"
    } else {
        "reply"
    };
    cases.push(json!({"name": name, "caller": client.caller, "request": request, (field): result}));
    result
}

#[tokio::test]
async fn recovery_status_vectors_match_production() {
    let mut fixture = Fixture::with_ids(INCIDENT, SELF, ISSUER);
    add_hold(&fixture, INCIDENT, INCIDENT);
    fixture.bucket.disconnected.store(true, Ordering::SeqCst);
    let mut cases = Vec::new();
    let mut guard = Client::new(&fixture, "reserved:test-guard").await;
    let mut direct = Client::new(&fixture, "direct").await;
    let status = request(INCIDENT);
    assert_eq!(
        sample(
            &mut cases,
            &mut guard,
            "guard_refused",
            status.clone(),
            FrameType::Error
        )
        .await["code"],
        "fed_not_authorized"
    );
    assert_eq!(
        sample(
            &mut cases,
            &mut direct,
            "unknown_incident",
            request(THIRD),
            FrameType::Error
        )
        .await["code"],
        "recovery_unknown"
    );
    assert_eq!(
        sample(
            &mut cases,
            &mut direct,
            "malformed_incident",
            request("ABC"),
            FrameType::Error
        )
        .await["code"],
        "fed_bad_request"
    );

    let offline = sample(
        &mut cases,
        &mut direct,
        "hold_without_start_offline",
        status.clone(),
        FrameType::Response,
    )
    .await;
    assert_eq!(
        offline,
        json!({"phase":"holding", "done":"none", "more_blockers":false,
        "blockers":[{"reason":"recovery_start_missing", "incident_id":INCIDENT, "origin":OTHER}]})
    );

    direct.module.shutdown().await;
    guard.module.shutdown().await;
    let dir = fixture._dir;
    drop((
        fixture.carrier,
        fixture.bucket,
        fixture.guards,
        fixture.calls,
    ));
    fixture = Fixture::in_dir(dir, INCIDENT, SELF, ISSUER);
    let mut direct = Client::new(&fixture, "direct").await;
    let mut entorhinal = Client::new(&fixture, "reserved:entorhinal").await;
    connect(&fixture, Some(OTHER_HUB));
    let changed = sample(
        &mut cases,
        &mut entorhinal,
        "hold_without_start_changed_hub_after_restart",
        status.clone(),
        FrameType::Response,
    )
    .await;
    assert_eq!(changed["phase"], "holding");
    assert_eq!(
        changed["blockers"],
        json!([
            {"reason":"recovery_hub_changed", "incident_id":INCIDENT},
            offline["blockers"][0],
        ])
    );

    start(&fixture, &[OTHER, THIRD]);
    connect(&fixture, None);
    let waiting = sample(
        &mut cases,
        &mut direct,
        "started_unresolved_hub",
        status.clone(),
        FrameType::Response,
    )
    .await;
    assert_eq!(
        waiting,
        json!({"phase":"waiting", "done":"none", "more_blockers":false, "blockers":[]})
    );

    connect(&fixture, Some(HUB));
    let mut facts = RecoveryStatusFacts::default();
    facts.set_guard_check(true, BTreeSet::from([ISSUER.to_owned()]));
    facts.set_activity(RecoveryActivity::Refilling);
    facts.set_witness(
        OTHER,
        RecoveryWitnessStatus {
            receipt: RecoveryReceiptStatus::NoVerifiedReceipt,
            removed_after_start: true,
        },
    );
    facts.set_witness(
        THIRD,
        RecoveryWitnessStatus {
            receipt: RecoveryReceiptStatus::Verified {
                first_missing_page: Some(12),
            },
            removed_after_start: false,
        },
    );
    facts.note_unknown_signer(Some(OTHER), None);
    facts.note_unknown_signer(Some(OTHER), Some(FINGERPRINT));
    facts.note_unknown_signer(None, Some(FINGERPRINT));
    facts.note_unknown_signer(None, Some(FINGERPRINT));
    facts.note_unknown_signer(None, Some(SECRET));
    facts.note_unresolved_removal("another-guard", OTHER);
    facts.note_unresolved_removal(ISSUER, SECRET);
    facts.note_missing_slot(&format!("deny.{OTHER}"));
    facts.note_missing_slot(&format!("setting.{OTHER}"));
    facts.note_missing_slot(&format!("revoke.{SECRET}"));
    facts.note_capacity();
    publish(&fixture, facts);

    let conn = db(&fixture);
    for key in [format!("deny.{OTHER}"), format!("deny.{SECRET}")] {
        conn.execute(
            "INSERT INTO permission_recovery_skips VALUES (?1, ?2, ?3, NULL)",
            rusqlite::params![INCIDENT, key, SECRET],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO permission_recovery_conflicts VALUES (?1, ?2, 'one', ?3, 'two', ?3)",
        rusqlite::params![INCIDENT, format!("revoke.{THIRD}"), SECRET.as_bytes()],
    )
    .unwrap();
    let reply = sample(
        &mut cases,
        &mut direct,
        "non_witness_with_blockers",
        status.clone(),
        FrameType::Response,
    )
    .await;
    let blockers = [
        json!({"reason":"recovery_capacity"}),
        json!({"reason":"recovery_evidence_conflict", "bucket_key":format!("revoke.{THIRD}")}),
        json!({"reason":"recovery_evidence_missing", "bucket_key":format!("deny.{OTHER}")}),
        json!({"reason":"recovery_evidence_missing", "bucket_key":format!("recovery.page.{RECOVERY}.{THIRD}.12")}),
        json!({"reason":"recovery_evidence_missing", "bucket_key":format!("recovery.receipt.{RECOVERY}.{OTHER}")}),
        json!({"reason":"recovery_removal_unresolved", "module_id":"another-guard", "record_id":OTHER}),
        json!({"reason":"recovery_signer_unknown", "key_fingerprint":FINGERPRINT}),
        json!({"reason":"recovery_signer_unknown", "machine_id":OTHER}),
        json!({"reason":"recovery_signer_unknown", "machine_id":OTHER, "key_fingerprint":FINGERPRINT}),
        json!({"reason":"removed_without_receipt", "machine_id":OTHER}),
    ].map(|mut blocker| { blocker["incident_id"] = json!(INCIDENT); blocker });
    assert_eq!(
        reply,
        json!({"held":true, "phase":"refilling", "done":"none", "more_blockers":false,
        "blocked_modules":[ISSUER], "missing_witnesses":[OTHER, THIRD], "blockers":blockers})
    );
    conn.execute(
        "UPDATE permission_recovery_incidents SET phase = 'complete' WHERE incident_id = ?1",
        [INCIDENT],
    )
    .unwrap();
    let non_witness = sample(
        &mut cases,
        &mut direct,
        "completed_non_witness",
        status,
        FrameType::Response,
    )
    .await;
    assert_eq!(non_witness, terminal("complete", "none", false));
    assert!(fixture.calls.try_recv().is_err(), "status called a guard");
    direct.module.shutdown().await;
    entorhinal.module.shutdown().await;

    done_cases(&mut cases).await;
    let mut bytes = serde_json::to_vec_pretty(
        &json!({"version":"permission-recovery-status-v1", "cases":cases}),
    )
    .unwrap();
    bytes.push(b'\n');
    let sums = format!("{}  cases.json\n", fingerprint(&bytes));
    if let Some(dir) = std::env::var_os("CK_CALLOSUM_WRITE_RECOVERY_STATUS_VECTORS") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cases.json"), &bytes).unwrap();
        std::fs::write(dir.join("SHA256SUMS"), &sums).unwrap();
    } else {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURES);
        assert_eq!(bytes, std::fs::read(dir.join("cases.json")).unwrap());
        assert_eq!(
            sums,
            std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap()
        );
    }
}

fn terminal(phase: &str, done: &str, capacity: bool) -> Value {
    let blockers = if capacity {
        json!([{"reason":"recovery_capacity", "incident_id": INCIDENT}])
    } else {
        json!([])
    };
    json!({"held":false, "phase":phase, "done":done, "more_blockers":false, "blockers":blockers})
}

async fn done_cases(cases: &mut Vec<Value>) {
    let fixture = Fixture::with_ids(INCIDENT, SELF, ISSUER);
    add_hold(&fixture, INCIDENT, INCIDENT);
    add_hold(&fixture, INCIDENT, THIRD);
    start(&fixture, &[SELF, OTHER]);
    let conn = db(&fixture);
    conn.execute(
        "UPDATE permission_recovery_incidents SET phase = 'complete' WHERE incident_id = ?1",
        [INCIDENT],
    )
    .unwrap();
    conn.execute(
        "UPDATE permission_recovery_incidents SET phase = 'overridden' WHERE incident_id = ?1",
        [THIRD],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO permission_recovery_done (incident_id, body) VALUES (?1, ?2)",
        rusqlite::params![INCIDENT, SECRET.as_bytes()],
    )
    .unwrap();
    drop(conn);
    let dir = fixture._dir;
    drop((
        fixture.carrier,
        fixture.bucket,
        fixture.guards,
        fixture.calls,
    ));
    let fixture = Fixture::in_dir(dir, INCIDENT, SELF, ISSUER);
    let conn = db(&fixture);
    let mut direct = Client::new(&fixture, "direct").await;
    let status = request(INCIDENT);
    for (name, cap, ack, done) in [
        ("done_pending_after_restart", false, false, "pending"),
        ("done_pending_capacity", true, false, "pending"),
        ("done_acknowledged", false, true, "acknowledged"),
    ] {
        conn.execute(
            "UPDATE permission_recovery_done SET capacity_blocked = ?1, acknowledged = ?2",
            [cap, ack],
        )
        .unwrap();
        assert_eq!(
            sample(
                cases,
                &mut direct,
                name,
                status.clone(),
                FrameType::Response
            )
            .await,
            terminal("complete", done, cap)
        );
    }
    assert_eq!(
        sample(
            cases,
            &mut direct,
            "overridden",
            request(THIRD),
            FrameType::Response
        )
        .await,
        terminal("overridden", "none", false)
    );
    direct.module.shutdown().await;
}

#[tokio::test]
async fn recovery_status_caps_the_sorted_unique_blockers_without_changing_guard_state() {
    let fixture = Fixture::with_ids(INCIDENT, SELF, ISSUER);
    add_hold(&fixture, INCIDENT, INCIDENT);
    start(&fixture, &[SELF]);
    connect(&fixture, Some(HUB));
    let mut direct = Client::new(&fixture, "direct").await;
    for (count, more) in [(64, false), (65, true)] {
        let mut facts = RecoveryStatusFacts::default();
        facts.set_guard_check(false, BTreeSet::from([ISSUER.to_owned()]));
        for id in (0..count).rev() {
            let key = format!("revoke.{id:032x}");
            facts.note_missing_slot(&key);
            facts.note_missing_slot(&key);
        }
        publish(&fixture, facts);
        let reply = direct.reply(&request(INCIDENT), FrameType::Response).await;
        assert_eq!(reply["more_blockers"], more);
        assert_eq!(reply["held"], false);
        assert_eq!(reply["blocked_modules"], json!([ISSUER]));
        assert_eq!(reply["phase"], "waiting");
        assert_eq!(reply["blockers"].as_array().unwrap().len(), 64);
        for (i, blocker) in reply["blockers"].as_array().unwrap().iter().enumerate() {
            assert_eq!(
                blocker,
                &json!({"reason":"recovery_evidence_missing", "incident_id":INCIDENT, "bucket_key":format!("revoke.{i:032x}")})
            );
        }
    }
    direct.module.shutdown().await;
}

#[tokio::test]
async fn recovery_status_discards_checks_after_a_hold_or_guard_changes() {
    let fixture = Fixture::with_ids(INCIDENT, SELF, ISSUER);
    add_hold(&fixture, INCIDENT, INCIDENT);
    let before_start = fixture
        .carrier
        .recovery_status_cut(INCIDENT)
        .unwrap()
        .unwrap();
    start(&fixture, &[SELF]);
    assert!(!fixture
        .carrier
        .set_recovery_status(before_start, RecoveryStatusFacts::default())
        .unwrap());
    connect(&fixture, Some(HUB));
    let mut direct = Client::new(&fixture, "direct").await;
    let request = request(INCIDENT);
    let check = || {
        let mut facts = RecoveryStatusFacts::default();
        facts.set_guard_check(true, BTreeSet::new());
        facts.set_witness(
            SELF,
            RecoveryWitnessStatus {
                receipt: RecoveryReceiptStatus::Counted,
                removed_after_start: false,
            },
        );
        facts.set_activity(RecoveryActivity::Checking);
        facts
    };
    for change in ["guard", "hold", "hub"] {
        publish(&fixture, check());
        let checked = direct.reply(&request, FrameType::Response).await;
        assert_eq!(checked["held"], true);
        assert_eq!(checked["phase"], "checking");
        assert_eq!(checked["missing_witnesses"], json!([]));
        let stale = fixture
            .carrier
            .recovery_status_cut(INCIDENT)
            .unwrap()
            .unwrap();
        match change {
            "guard" => {
                let old = fixture.guards.send_replace(Guards::new());
                fixture.guards.send_replace(old);
            }
            "hold" => {
                add_hold(&fixture, INCIDENT, THIRD);
            }
            "hub" => connect(&fixture, Some(HUB)),
            _ => unreachable!(),
        }
        assert!(!fixture.carrier.set_recovery_status(stale, check()).unwrap());
        let unknown = direct.reply(&request, FrameType::Response).await;
        assert_eq!(
            unknown,
            json!({"phase":"waiting", "more_blockers":false, "blockers":[], "done":"none"})
        );
    }
    direct.module.shutdown().await;
}

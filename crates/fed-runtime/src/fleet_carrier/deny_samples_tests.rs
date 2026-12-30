//! The published samples `test-vectors/fleet-deny-v1`, made by the production
//! handler, store and carrier.

use std::path::PathBuf;

use cortexkit_fleet_records::Computers;
use subc_protocol::FrameType;

use super::{
    deny_tests::{deny, lift, ScriptedVault},
    hold_book_tests::add_hold,
    lanes_tests::{id, until},
    status_vectors_tests::{assert_target, grant, list, stage_record, Client, PAYLOAD},
    *,
};
use crate::approval_public_key::ApprovalKey;

const GUARD: &str = "plexus";
const TIME: u64 = 1_700_000_000_000;
const HANG_GUARD: Duration = Duration::from_secs(30);

/// A carrier for one guard and one known device, with fixed times and keys.
fn fixture(vault: Arc<dyn FleetSigner>) -> (Fixture, p256::ecdsa::SigningKey) {
    fixture_for_fleet(FLEET, vault)
}

fn fixture_for_fleet(
    fleet: &str,
    vault: Arc<dyn FleetSigner>,
) -> (Fixture, p256::ecdsa::SigningKey) {
    let mut fixture = Fixture::with_ids(fleet, SELF, GUARD);
    let device = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
    let point = device.verifying_key().to_encoded_point(false);
    let key = ApprovalKey::parse(point.as_bytes()).unwrap();
    let carrier = Arc::get_mut(&mut fixture.carrier).unwrap();
    carrier.report_time = || TIME + 12;
    carrier.signer = Some(vault);
    carrier
        .store
        .local_approval_key_register(None, key, || TIME - 1, || true)
        .unwrap()
        .unwrap();
    install_self_key(carrier, &SigningKey::from_bytes(&[40; 32]));
    (fixture, device)
}

fn sign_request(record: &Record, payload: &[u8]) -> Value {
    json!({"method": DENY_SIGN, "params": {
        "record": record, "payload_b64url": URL_SAFE_NO_PAD.encode(payload),
    }})
}

async fn accepted(client: &mut Client, name: &str, request: Value) -> Value {
    let reply = client.reply(&request, FrameType::Response).await;
    assert_eq!(reply["queued"], true, "{name}");
    json!({"name": name, "caller": client.caller, "request": request, "reply": reply})
}

async fn refused(
    client: &mut Client,
    name: &str,
    request: Value,
    code: &str,
    message: &str,
) -> Value {
    let case = client.refusal(name, request, code).await;
    assert_eq!(case["error"]["message"], message, "{name}");
    case
}

async fn sign_samples() -> Vec<Value> {
    let (fixture, _) = fixture(ScriptedVault::new(Some("deny_not_requested")));
    let mut guard = Client::new(&fixture, "reserved:plexus").await;
    let mut status = Client::new(&fixture, "reserved:cingulate").await;
    let mut outsider = Client::new(&fixture, "reserved:unknown-module").await;
    let at = |record: &Record, time: u64| {
        let mut record = record.clone();
        if let Record::Deny(deny) = &mut record {
            deny.issued_at_ms = time;
        }
        record
    };

    let fleet = deny(1, Computers::Fleet, GUARD);
    let valid = sign_request(&fleet, PAYLOAD);
    let mut cases = vec![
        accepted(&mut guard, "fleet_accepted", valid.clone()).await,
        accepted(
            &mut guard,
            "self_accepted",
            sign_request(&deny(2, list(&[SELF]), GUARD), PAYLOAD),
        )
        .await,
        accepted(&mut guard, "replay_same", valid.clone()).await,
    ];
    for (name, request, message) in [
        (
            "other_record_same_id",
            sign_request(&at(&fleet, TIME + 1), PAYLOAD),
            "record_id_in_use",
        ),
        (
            "wrong_issuer",
            sign_request(&deny(3, Computers::Fleet, "other-guard"), PAYLOAD),
            "issuer_mismatch",
        ),
        (
            "wrong_scope",
            sign_request(&deny(4, list(&[OTHER]), GUARD), PAYLOAD),
            "not_addressed",
        ),
        (
            "future_time",
            sign_request(
                &at(&deny(5, Computers::Fleet, GUARD), 4_000_000_000_000),
                PAYLOAD,
            ),
            "issued_in_future",
        ),
        (
            "lift_refused",
            sign_request(&lift(6, &[&fleet]), PAYLOAD),
            "kind_unexpected",
        ),
        (
            "payload_other_digest",
            sign_request(&deny(7, Computers::Fleet, GUARD), br#"{"fixture":false}"#),
            "payload_digest_mismatch",
        ),
        (
            "payload_not_canonical",
            sign_request(&deny(7, Computers::Fleet, GUARD), br#"{ "fixture": true }"#),
            "payload_not_canonical",
        ),
    ] {
        cases.push(refused(&mut guard, name, request, "fed_bad_request", message).await);
    }
    cases.push(
        refused(
            &mut outsider,
            "unknown_caller",
            sign_request(&deny(8, Computers::Fleet, GUARD), PAYLOAD),
            "fed_not_authorized",
            "the caller is not authorized for this fleet operation",
        )
        .await,
    );
    let queued = status.status_case("status_queued", &fleet).await;
    assert_target(&queued, 0, SELF, "queued", None);
    cases.push(queued);

    let carrier = fixture.carrier.clone();
    let publishing = tokio::spawn(async move { carrier.drive_outbox().await });
    let ended = status_once(&mut status, "status_never_signed", &fleet, "refused").await;
    assert_target(&ended, 0, SELF, "refused", Some("deny_not_requested"));
    let never = refused(
        &mut guard,
        "replay_never_signed",
        valid,
        "fed_bad_request",
        "the vault doesn't sign this record",
    )
    .await;
    assert_eq!(
        never["error"]["detail"],
        json!({"reason":"deny_not_requested"})
    );
    cases.extend([ended, never]);
    publishing.abort();
    for mut client in [guard, status, outsider] {
        client.module.shutdown().await;
    }
    cases
}

/// The status of a record as soon as this computer's row has `state`.
async fn status_once(client: &mut Client, name: &str, record: &Record, state: &str) -> Value {
    tokio::time::timeout(HANG_GUARD, async {
        loop {
            let case = client.status_case(name, record).await;
            if case["reply"]["records"][0]["targets"][0]["state"] == state {
                break case;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{name}"))
}

/// The next record or caught-up notice for the guard.
async fn sent(fixture: &mut Fixture, name: &str) -> Value {
    loop {
        let (method, params) = tokio::time::timeout(HANG_GUARD, fixture.calls.recv())
            .await
            .unwrap_or_else(|_| panic!("{name}"))
            .unwrap();
        // The carrier asks for the held records at any time.
        if method != "fleet.records_held" {
            return json!({"name": name, "caller": "reserved:callosum",
                "request": {"method": method, "params": params}, "reply": {}});
        }
    }
}

fn assert_sent(case: &Value, record: &Record) {
    let container = case["request"]["params"]["container_b64url"]
        .as_str()
        .unwrap();
    let container = URL_SAFE_NO_PAD.decode(container).unwrap();
    assert_eq!(protocol::decode_record(&container).as_ref(), Some(record));
}

async fn answered(
    client: &mut Client,
    name: &str,
    record: &Record,
    seq: u64,
    state: &str,
    reason: Option<&str>,
) -> Value {
    let mut params = json!({"record_id": id(record), "seq": seq, "state": state,
        "record_digest": record.canonical_digest().unwrap()});
    if let Some(reason) = reason {
        params["reason"] = json!(reason);
    }
    accepted(client, name, json!({"method": REPORT, "params": params})).await
}

/// The hub holds a grant, a deny and the deny's lift when the carrier starts.
async fn catch_up_samples() -> Vec<Value> {
    let (mut fixture, device) = fixture(ScriptedVault::new(None));
    let grant = grant(20, &[SELF], GUARD);
    let deny = deny(21, Computers::Fleet, GUARD);
    let lift = lift(22, &[&deny]);
    for record in [&grant, &deny, &lift] {
        stage_record(&fixture, record, &device);
    }
    let mut guard = Client::new(&fixture, "reserved:plexus").await;
    let mut status = Client::new(&fixture, "reserved:cingulate").await;
    let stop = CancellationToken::new();
    let run = tokio::spawn(fixture.carrier.clone().run(stop.clone()));
    let mut cases = Vec::new();
    for (name, record) in [
        ("deliver_deny", &deny),
        ("deliver_lift", &lift),
        ("deliver_grant", &grant),
    ] {
        let case = sent(&mut fixture, name).await;
        assert_sent(&case, record);
        cases.push(case);
    }
    cases.push(answered(&mut guard, "report_deny_removed", &deny, 1, "removed", None).await);
    cases.push(answered(&mut guard, "report_lift_applied", &lift, 1, "applied", None).await);
    let caught_up = sent(&mut fixture, "caught_up").await;
    assert_eq!(caught_up["request"]["method"], "fleet.records_caught_up");
    cases.push(caught_up);
    cases.push(status_once(&mut status, "status_deny_removed", &deny, "removed").await);
    cases.push(status_once(&mut status, "status_lift_applied", &lift, "applied").await);
    stop.cancel();
    run.await.unwrap();
    guard.module.shutdown().await;
    status.module.shutdown().await;
    cases
}

#[tokio::test]
async fn recovery_hold_keeps_deny_signing_publication_and_delivery_running() {
    let fleet = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let (mut fixture, _) = fixture_for_fleet(fleet, ScriptedVault::new(None));
    add_hold(&fixture, fleet, fleet);
    let mut guard = Client::new(&fixture, "reserved:plexus").await;
    let mut status = Client::new(&fixture, "reserved:cingulate").await;
    let mut record = deny(1, Computers::Fleet, GUARD);
    if let Record::Deny(deny) = &mut record {
        deny.fleet_id = fleet.into();
    }
    accepted(
        &mut guard,
        "deny under hold",
        sign_request(&record, PAYLOAD),
    )
    .await;

    let stop = CancellationToken::new();
    let run = tokio::spawn(fixture.carrier.clone().run(stop.clone()));
    let delivery = sent(&mut fixture, "deny delivered under hold").await;
    assert_eq!(delivery["request"]["method"], "fleet.record_deliver");
    assert_sent(&delivery, &record);
    assert!(fixture
        .bucket
        .get(
            fleet,
            Bucket::Records,
            &records::bucket_key(&record).unwrap()
        )
        .await
        .unwrap()
        .is_some());
    answered(
        &mut guard,
        "deny enforced under hold",
        &record,
        1,
        "removed",
        None,
    )
    .await;
    status_once(&mut status, "denial is still visible", &record, "removed").await;
    assert!(!fixture.carrier.try_caught_up_for_test(Some(0)).await);
    stop.cancel();
    run.await.unwrap();
    guard.module.shutdown().await;
    status.module.shutdown().await;
}

/// A lift is on the hub before its deny, which this computer then signs.
async fn lift_first_samples() -> Vec<Value> {
    let (mut fixture, device) = fixture(ScriptedVault::new(None));
    let deny = deny(31, Computers::Fleet, GUARD);
    let lift = lift(32, &[&deny]);
    stage_record(&fixture, &lift, &device);
    let mut guard = Client::new(&fixture, "reserved:plexus").await;
    let mut status = Client::new(&fixture, "reserved:cingulate").await;
    let stop = CancellationToken::new();
    let run = tokio::spawn(fixture.carrier.clone().run(stop.clone()));
    let delivered = sent(&mut fixture, "deliver_lift_without_deny").await;
    assert_sent(&delivered, &lift);
    let mut cases = vec![delivered];
    cases.push(
        answered(
            &mut guard,
            "report_lift_waiting",
            &lift,
            1,
            "waiting",
            Some("deny_unknown"),
        )
        .await,
    );
    let caught_up = sent(&mut fixture, "caught_up_without_deny").await;
    assert_eq!(caught_up["request"]["method"], "fleet.records_caught_up");
    cases.push(caught_up);
    let waiting = status_once(&mut status, "status_lift_waiting", &lift, "waiting").await;
    assert_target(&waiting, 0, SELF, "waiting", Some("deny_unknown"));
    cases.push(waiting);
    cases.push(accepted(&mut guard, "sign_deny", sign_request(&deny, PAYLOAD)).await);
    for (name, record) in [
        ("deliver_own_deny", &deny),
        ("deliver_lift_after_deny", &lift),
    ] {
        let case = sent(&mut fixture, name).await;
        assert_sent(&case, record);
        cases.push(case);
    }
    stop.cancel();
    run.await.unwrap();
    guard.module.shutdown().await;
    status.module.shutdown().await;
    cases
}

/// Answers every request for held records with the same list.
struct Holding(Value);

#[async_trait::async_trait]
impl GuardCaller for Holding {
    async fn call(&self, _: &Guard, method: &str, _: Value) -> Result<Value, GuardError> {
        Ok(if method == "fleet.records_held" {
            self.0.clone()
        } else {
            json!({})
        })
    }
}

/// A hub that lost its data gets both kinds back.
async fn records_held_sample() -> Value {
    let (mut fixture, device) = fixture(ScriptedVault::new(None));
    let deny = deny(41, Computers::Fleet, GUARD);
    stage_record(&fixture, &deny, &device);
    stage_record(&fixture, &lift(42, &[&deny]), &device);
    let lost = std::mem::take(&mut *fixture.bucket.entries.lock().unwrap());
    let held: Vec<_> = lost
        .values()
        .map(|entry| URL_SAFE_NO_PAD.encode(entry.bytes.as_ref().unwrap()))
        .collect();
    let reply = json!({"containers_b64url": held});
    Arc::get_mut(&mut fixture.carrier).unwrap().caller = Arc::new(Holding(reply.clone()));
    let stop = CancellationToken::new();
    let run = tokio::spawn(fixture.carrier.clone().run(stop.clone()));
    until("both records are on the hub again", || {
        let entries = fixture.bucket.entries.lock().unwrap();
        lost.keys().all(|slot| entries.contains_key(slot))
    })
    .await;
    stop.cancel();
    run.await.unwrap();
    let entries = fixture.bucket.entries.lock().unwrap();
    let keys: Vec<_> = entries
        .keys()
        .filter(|(_, bucket, _)| *bucket == Bucket::Records)
        .map(|(_, _, key)| key.clone())
        .collect();
    for (slot, entry) in &lost {
        assert_eq!(entries[slot].bytes, entry.bytes);
    }
    json!({"name": "records_held", "caller": "reserved:callosum",
        "request": {"method": "fleet.records_held", "params": {}},
        "reply": reply, "bucket_keys": keys})
}

#[tokio::test]
async fn fleet_deny_vectors_match_production() {
    let samples = json!({
        "version": "fleet-deny-v1",
        "sign": sign_samples().await,
        "catch_up": catch_up_samples().await,
        "lift_first": lift_first_samples().await,
        "hub_without_data": [records_held_sample().await],
    });
    let bytes = format!("{}\n", serde_json::to_string_pretty(&samples).unwrap());
    if let Some(output) = std::env::var_os("FLEET_DENY_VECTOR_OUTPUT") {
        let directory = PathBuf::from(output);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("cases.json"), &bytes).unwrap();
        return;
    }
    let published =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/fleet-deny-v1");
    assert_eq!(
        std::fs::read(published.join("cases.json")).unwrap(),
        bytes.as_bytes()
    );
    let sums = std::fs::read_to_string(published.join("SHA256SUMS")).unwrap();
    let actual: String = ["README.md", "cases.json"]
        .iter()
        .map(|name| {
            let bytes = std::fs::read(published.join(name)).unwrap();
            format!("{}  {name}\n", fingerprint(&bytes))
        })
        .collect();
    assert_eq!(sums, actual);
}

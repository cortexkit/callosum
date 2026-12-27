use std::{
    convert::Infallible,
    path::PathBuf,
    sync::atomic::{AtomicU8, Ordering::SeqCst},
};

use cortexkit_fleet_records::{Computers, Context, Refusal};
use subc_protocol::FrameType;
use tokio::{sync::Notify, time::timeout};

use super::{
    inventory::Inventory,
    keybook::FleetKeyBook,
    lanes_tests::{id, until},
    management::{REPORT, RESYNC, REVOKE_SIGN},
    shown::{self, METHOD},
    status_vectors_tests::{
        assert_target, configure_carrier, grant, revoke, stage_record, stage_result, Client,
        PAYLOAD,
    },
    *,
};

const CAUGHT_UP: &str = "fleet.records_caught_up";
const DELIVER: &str = "fleet.record_deliver";
const HANG_GUARD: Duration = Duration::from_secs(30);

fn signed(record: &Record, key: &p256::ecdsa::SigningKey, payload: Option<&[u8]>) -> Vec<u8> {
    let signer = Signer::Device {
        fingerprint: fingerprint(key.verifying_key().to_encoded_point(false).as_bytes()),
    };
    let signature: p256::ecdsa::Signature = key.sign(&records::signing_input(record, &signer));
    records::encode_container(record, &signer, signature.to_der().as_bytes(), payload).unwrap()
}

fn register(fixture: &Fixture, device: &p256::ecdsa::SigningKey) {
    let key = crate::approval_public_key::ApprovalKey::parse(
        device.verifying_key().to_encoded_point(false).as_bytes(),
    )
    .unwrap();
    fixture
        .carrier
        .store
        .local_approval_key_register(None, key, || 1, || true)
        .unwrap()
        .unwrap();
}

/// Capture the original calls. If asked what it holds, the guard incorrectly
/// lists the shown copy, so the report test does not rely on the guard omitting it.
struct Tape {
    send: mpsc::UnboundedSender<(String, Value)>,
    shown_bytes: Vec<u8>,
    fault: AtomicU8,
    failed: Arc<Notify>,
}

struct OnTimeout<'a>(&'a Notify);

impl Drop for OnTimeout<'_> {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

#[async_trait::async_trait]
impl GuardCaller for Tape {
    async fn call(&self, _: &Guard, method: &str, params: Value) -> Result<Value, GuardError> {
        if method == "fleet.records_held" {
            return Ok(json!({"containers_b64url": [URL_SAFE_NO_PAD.encode(&self.shown_bytes)]}));
        }
        self.send.send((method.into(), params)).unwrap();
        if method == METHOD {
            match self.fault.swap(0, SeqCst) {
                1 => {
                    self.failed.notify_one();
                    return Err(GuardError::Refused("not_found".into()));
                }
                2 => {
                    let _notice = OnTimeout(&self.failed);
                    return std::future::pending().await;
                }
                _ => {}
            }
        }
        Ok(json!({}))
    }
}

fn start(carrier: &Arc<FleetCarrier>) -> (CancellationToken, tokio::task::JoinHandle<()>) {
    let stop = CancellationToken::new();
    let task = tokio::spawn(carrier.clone().run(stop.clone()));
    (stop, task)
}

async fn no_call(fixture: &mut Fixture) {
    assert!(timeout(Duration::from_millis(250), fixture.calls.recv())
        .await
        .is_err());
}

fn result_entry(
    record: &Record,
    key: &SigningKey,
    machine: &str,
    state: State,
    revision: u64,
) -> BucketEntry {
    let meta = Meta::from_record(record).unwrap();
    let record_id = meta.id.to_owned();
    let answer = ResultRecord {
        fleet_id: meta.fleet.into(),
        record_digest: record.canonical_digest().unwrap(),
        record_id,
        machine_id: machine.into(),
        guard: meta.issuer.into(),
        state,
        reason: None,
        superseded_by: None,
        revision,
        at_ms: 1_700_000_000_012,
    };
    signed_result_entry(&answer, key)
}

fn signed_result_entry(answer: &ResultRecord, key: &SigningKey) -> BucketEntry {
    BucketEntry {
        key: records::result_key(&answer.record_id, &answer.machine_id).unwrap(),
        revision: answer.revision,
        bytes: Some(
            answer
                .sign_with(|input| Ok::<_, Infallible>(key.sign(input).to_bytes()))
                .unwrap(),
        ),
    }
}

fn write_result(
    fixture: &Fixture,
    key: &SigningKey,
    record: &Record,
    machine: &str,
    state: State,
    revision: u64,
) {
    let entry = result_entry(record, key, machine, state, revision);
    let bucket = &fixture.bucket;
    let expected = bucket
        .entries
        .lock()
        .unwrap()
        .get(&(FLEET.into(), Bucket::Results, entry.key.clone()))
        .map(|old| old.revision);
    bucket
        .write(
            FLEET,
            Bucket::Results,
            &entry.key,
            entry.bytes.unwrap(),
            expected,
        )
        .unwrap();
}

#[tokio::test]
async fn fleet_record_shown_vectors_match_production() {
    let mut fixture = Fixture::new();
    let witness = SigningKey::from_bytes(&[65; 32]);
    configure_carrier(
        &mut fixture,
        OTHER,
        witness.verifying_key().to_bytes(),
        Arc::default(),
    );
    let computer = SigningKey::from_bytes(&[66; 32]);
    install_self_key(&fixture.carrier, &computer);
    let device = p256::ecdsa::SigningKey::from_slice(&[67; 32]).unwrap();
    let record = grant(1, &[SELF, OTHER], ISSUER);
    let bytes = signed(&record, &device, Some(PAYLOAD));
    stage_record(&fixture, &record, &device);
    let (send, calls) = mpsc::unbounded_channel();
    fixture.calls = calls;
    let carrier = Arc::get_mut(&mut fixture.carrier).unwrap();
    carrier.caller = Arc::new(Tape {
        send,
        shown_bytes: bytes.clone(),
        fault: AtomicU8::new(0),
        failed: Arc::default(),
    });
    carrier.signer = Some(Arc::new(MemorySigner(computer)));
    let mut guard = Client::new(&fixture, "reserved:test-guard").await;
    let (stop, task) = start(&fixture.carrier);

    // Nothing goes to a guard that did not opt in, even with a valid witness.
    fixture.next_call(CAUGHT_UP).await;
    stage_result(&fixture, &witness, &record, State::Applied, None);
    until("the witness was observed", || {
        fixture
            .carrier
            .results
            .lock()
            .unwrap()
            .has_for(&id(&record))
    })
    .await;
    no_call(&mut fixture).await;

    // A resync's initial cut sends caught-up before display-only work.
    fixture
        .guards
        .send_modify(|guards| guards.get_mut(ISSUER).unwrap().takes_shown = true);
    fixture.next_call(CAUGHT_UP).await;
    let shown = fixture.next_call(METHOD).await;
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(shown["container_b64url"].as_str().unwrap())
            .unwrap(),
        bytes
    );
    let status = guard.status_case("status_of_shown_grant", &record).await;
    assert_target(&status, 0, SELF, "waiting", Some("signer_unknown"));
    assert_target(&status, 1, OTHER, "applied", None);
    let digest = record.canonical_digest().unwrap();
    let report = json!({"method": REPORT, "params": {
        "record_id": id(&record), "record_digest": digest, "seq": 1, "state": "applied"
    }});
    guard
        .refusal(
            "shown_is_not_a_receipt",
            report.clone(),
            "fed_not_authorized",
        )
        .await;
    assert!(fixture
        .carrier
        .store
        .fleet_answer(FLEET, &id(&record), &digest)
        .unwrap()
        .is_none());

    // A new result, including one for this grant, does not repeat a success.
    let waiting = grant(2, &[OTHER], ISSUER);
    stage_record(&fixture, &waiting, &device);
    no_call(&mut fixture).await;
    write_result(
        &fixture,
        &witness,
        &record,
        OTHER,
        State::AppliedOverridden,
        8,
    );
    write_result(&fixture, &witness, &waiting, OTHER, State::Applied, 7);
    assert_eq!(
        fixture.next_call(METHOD).await,
        shown::params(&signed(&waiting, &device, Some(PAYLOAD)))
    );
    no_call(&mut fixture).await;

    let unrelated = p256::ecdsa::SigningKey::from_slice(&[68; 32]).unwrap();
    register(&fixture, &unrelated);
    no_call(&mut fixture).await;
    fixture
        .carrier
        .store
        .local_approval_key_remove(None, || true)
        .unwrap();
    no_call(&mut fixture).await;

    fixture
        .guards
        .send_modify(|guards| guards.get_mut(ISSUER).unwrap().pin.spawn += 1);
    fixture.next_call(CAUGHT_UP).await;
    fixture.next_call(METHOD).await;
    fixture.next_call(METHOD).await;
    assert_eq!(
        guard
            .reply(
                &json!({"method": RESYNC, "params": {}}),
                FrameType::Response
            )
            .await,
        json!({})
    );
    fixture.next_call(CAUGHT_UP).await;
    fixture.next_call(METHOD).await;
    fixture.next_call(METHOD).await;

    register(&fixture, &device);
    let delivered = fixture.next_call(DELIVER).await;
    assert_eq!(delivered, shown);
    until("a real delivery receipt is stored", || {
        let token = fixture.guards.borrow()[ISSUER].token();
        fixture
            .carrier
            .store
            .fleet_record_for_report(FLEET, &id(&record), &digest, ISSUER, &token)
            .unwrap()
            .is_some()
    })
    .await;
    fixture
        .carrier
        .store
        .local_approval_key_remove(None, || true)
        .unwrap();
    until("the carrier rechecked the removed key", || {
        fixture
            .carrier
            .store
            .fleet_record_from_bucket(FLEET, &id(&record), &digest)
            .unwrap()
            .is_none_or(|(_, outcome)| outcome != "deliver")
    })
    .await;
    assert_eq!(
        guard.reply(&report, FrameType::Response).await,
        json!({"queued": true})
    );

    let take_back = revoke(3, Computers::Fleet, &id(&record));
    let request = json!({"method": REVOKE_SIGN, "params": {"record": take_back}});
    let reply = guard.reply(&request, FrameType::Response).await;
    assert_eq!(reply, json!({"queued": true, "record_id": id(&take_back)}));
    let revoke_key = records::bucket_key(&take_back).unwrap();
    until("the signed revoke reaches the hub", || {
        fixture.bucket.entries.lock().unwrap().contains_key(&(
            FLEET.into(),
            Bucket::Records,
            revoke_key.clone(),
        ))
    })
    .await;
    let signed_revoke = fixture
        .bucket
        .get(FLEET, Bucket::Records, &revoke_key)
        .await
        .unwrap()
        .unwrap()
        .bytes
        .unwrap();
    stop.cancel();
    timeout(HANG_GUARD, task).await.unwrap().unwrap();

    let cases = json!({"cases": [
        {"name": "shown_to_guard", "request": {"method": METHOD, "params": shown}, "reply": {}},
        status,
        {"name": "real_delivery_after_pairing", "request": {"method": DELIVER, "params": delivered}, "reply": {}},
        {"name": "take_back_from_this_computer", "request": request, "reply": reply,
            "published": {"key": revoke_key, "container_b64url": URL_SAFE_NO_PAD.encode(signed_revoke)}},
    ]});
    let mut text = serde_json::to_string_pretty(&cases).unwrap();
    text.push('\n');
    let (path, output) = match std::env::var_os("FLEET_RECORD_SHOWN_VECTOR_OUTPUT") {
        Some(dir) => (PathBuf::from(dir), true),
        None => (
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../test-vectors/fleet-record-shown-v1-pretag"),
            false,
        ),
    };
    if output {
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("cases.json"), text).unwrap();
    } else {
        assert_eq!(
            text,
            std::fs::read_to_string(path.join("cases.json")).unwrap()
        );
    }
}

fn known_device(
    book: &mut FleetKeyBook,
    key: &p256::ecdsa::SigningKey,
    removed_after: Option<u64>,
) {
    let public_key = key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    book.devices.insert(
        fingerprint(&public_key),
        records::DeviceKey {
            public_key,
            registered_at_ms: 1,
            removed_after,
        },
    );
}

#[test]
fn fleet_record_shown_shape_matches_known_verifier() {
    let device = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
    let original = grant(1, &[OTHER], ISSUER);
    let Record::Grant(ref base) = original else {
        unreachable!()
    };
    let now = base.issued_at_ms + 70_000;
    let mut known = FleetKeyBook::default();
    known_device(&mut known, &device, None);
    let mut distant = base.clone();
    distant.issued_at_ms = now + 300_001;
    distant.deliver_until_ms = distant.issued_at_ms + 1000;
    let mut wide = base.clone();
    wide.deliver_until_ms = wide.issued_at_ms + 7 * 24 * 60 * 60 * 1000 + 1;
    let key_book = known.records();
    let context = Context {
        expected_kinds: &[Kind::Grant],
        fleet_id: FLEET,
        machine_id: OTHER,
        keys: &key_book,
        now_ms: now,
        first_apply: false,
    };
    let mut cases = vec![
        (
            base.clone(),
            signed(&original, &device, Some(PAYLOAD)),
            Ok(()),
        ),
        (
            distant.clone(),
            signed(&Record::Grant(distant), &device, Some(PAYLOAD)),
            Err(Refusal::IssuedInFuture),
        ),
        (
            wide.clone(),
            signed(&Record::Grant(wide), &device, Some(PAYLOAD)),
            Err(Refusal::WindowTooLong),
        ),
        (
            base.clone(),
            signed(&original, &device, None),
            Err(Refusal::PayloadMissing),
        ),
        (
            base.clone(),
            signed(&original, &device, Some(br#"{ "fixture":true}"#)),
            Err(Refusal::PayloadNotCanonical),
        ),
        (
            base.clone(),
            signed(&original, &device, Some(br#"{"fixture":false}"#)),
            Err(Refusal::PayloadDigestMismatch),
        ),
    ];
    let mut wrong_list: Value = serde_json::from_slice(&cases[0].1).unwrap();
    wrong_list["digests"] = json!(["0".repeat(64), "1".repeat(64)]);
    cases.push((
        base.clone(),
        serde_jcs::to_vec(&wrong_list).unwrap(),
        Err(Refusal::SignatureInvalid),
    ));
    for (grant, bytes, expected) in cases {
        assert_eq!(records::verify(&bytes, &context).map(drop), expected);
        let digest = Record::Grant(grant.clone()).canonical_digest().unwrap();
        assert_eq!(
            shown::check_unknown(&grant, &bytes, &digest, &FleetKeyBook::default(), now),
            expected
        );
    }
}

fn grant_entry(record: &Record, key: &p256::ecdsa::SigningKey) -> BucketEntry {
    BucketEntry {
        key: records::bucket_key(record).unwrap(),
        revision: 1,
        bytes: Some(signed(
            record,
            key,
            matches!(record, Record::Grant(_)).then_some(PAYLOAD),
        )),
    }
}

fn witness_book(witness: &SigningKey) -> FleetKeyBook {
    let public_key = witness.verifying_key().to_bytes();
    FleetKeyBook {
        paired_computers: BTreeSet::from([OTHER.into(), THIRD.into()]),
        computers: BTreeMap::from([
            (SELF.into(), BTreeSet::from([public_key])),
            (OTHER.into(), BTreeSet::from([public_key])),
            (THIRD.into(), BTreeSet::from([public_key])),
        ]),
        ..FleetKeyBook::default()
    }
}

const THIRD: &str = "0000000000000000000000000000000c";

fn set_results(
    fixture: &Fixture,
    keys: &FleetKeyBook,
    entries: impl IntoIterator<Item = BucketEntry>,
) {
    let mut results = status::Results::default();
    results.fleet = FLEET.into();
    let lease = fixture.carrier.active().unwrap();
    for entry in entries {
        results.observe(&lease, keys, entry);
    }
    *fixture.carrier.results.lock().unwrap() = results;
}

#[test]
fn fleet_record_shown_requires_exact_current_peer_and_no_checked_suppressor() {
    let fixture = Fixture::new();
    fixture
        .guards
        .send_modify(|guards| guards.get_mut(ISSUER).unwrap().takes_shown = true);
    let device = p256::ecdsa::SigningKey::from_slice(&[43; 32]).unwrap();
    let witness = SigningKey::from_bytes(&[44; 32]);
    let book = witness_book(&witness);
    let good = grant(1, &[SELF, OTHER], ISSUER);
    let (own, peer) = (SELF, OTHER);
    let entry = grant_entry(&good, &device);
    let sweep = |keys: &FleetKeyBook, entries: &[BucketEntry]| {
        fixture
            .carrier
            .scan_with_book(
                &fixture.carrier.active().unwrap(),
                &fixture.guards.borrow(),
                entries,
                &[],
                keys,
            )
            .unwrap()
    };
    let has_offer =
        |keys: &FleetKeyBook, entries: &[BucketEntry]| !sweep(keys, entries).shown.is_empty();
    let good_result = result_entry(&good, &witness, peer, State::Applied, 1);
    let Record::Grant(base) = &good else {
        unreachable!()
    };
    let mut variant = base.clone();
    variant.issued_at_ms += 1;
    let variant = Record::Grant(variant);
    let mut wrong_slot = good_result.clone();
    wrong_slot.key = records::result_key(&id(&good), THIRD).unwrap();
    let Some(Record::Result(mut wrong_issuer)) =
        protocol::decode_any(good_result.bytes.as_deref().unwrap())
    else {
        unreachable!()
    };
    let mut wrong_id = wrong_issuer.clone();
    wrong_issuer.guard = "other-guard".into();
    wrong_id.record_id = "2".repeat(32);
    for (name, results) in [
        ("missing", vec![]),
        (
            "own machine",
            vec![result_entry(&good, &witness, own, State::Applied, 1)],
        ),
        (
            "unlisted machine",
            vec![result_entry(&good, &witness, THIRD, State::Applied, 1)],
        ),
        (
            "wrong digest",
            vec![result_entry(&variant, &witness, peer, State::Applied, 1)],
        ),
        (
            "wrong issuer",
            vec![signed_result_entry(&wrong_issuer, &witness)],
        ),
        ("wrong id", vec![signed_result_entry(&wrong_id, &witness)]),
        ("wrong result slot", vec![wrong_slot]),
        (
            "expired",
            vec![
                good_result.clone(),
                result_entry(&good, &witness, peer, State::Expired, 2),
            ],
        ),
        (
            "removed",
            vec![
                good_result.clone(),
                result_entry(&good, &witness, peer, State::Removed, 2),
            ],
        ),
    ] {
        set_results(&fixture, &book, results);
        assert!(!has_offer(&book, std::slice::from_ref(&entry)), "{name}");
    }
    set_results(&fixture, &book, [good_result.clone()]);
    assert!(has_offer(&book, std::slice::from_ref(&entry)));
    set_results(
        &fixture,
        &book,
        [result_entry(
            &good,
            &witness,
            peer,
            State::AppliedOverridden,
            1,
        )],
    );
    assert!(has_offer(&book, std::slice::from_ref(&entry)));
    set_results(&fixture, &book, [good_result]);
    let mut rotated = book.clone();
    rotated.computers.insert(
        peer.into(),
        BTreeSet::from([SigningKey::from_bytes(&[45; 32]).verifying_key().to_bytes()]),
    );
    rotated.departed.insert(
        peer.into(),
        BTreeSet::from([witness.verifying_key().to_bytes()]),
    );
    assert!(!has_offer(&rotated, std::slice::from_ref(&entry)));
    let mut unpaired = book.clone();
    unpaired.paired_computers.remove(peer);
    assert!(!has_offer(&unpaired, std::slice::from_ref(&entry)));

    let mut wrong_key = entry.clone();
    wrong_key.key = "grant.00000000000000000000000000000000".into();
    assert!(!has_offer(&book, &[wrong_key]));
    let text = std::str::from_utf8(entry.bytes.as_ref().unwrap()).unwrap();
    let mut noncanonical = entry.clone();
    noncanonical.bytes = Some(
        text.replacen("\"record\":{", "\"record\":{ ", 1)
            .into_bytes(),
    );
    assert_ne!(noncanonical.bytes, entry.bytes);
    assert!(!has_offer(&book, &[noncanonical]));
    let checked = p256::ecdsa::SigningKey::from_slice(&[46; 32]).unwrap();
    let mut with_checked = book.clone();
    known_device(&mut with_checked, &checked, None);
    let mut only_other = base.clone();
    only_other.computers = Computers::Listed(vec![OTHER.into()]);
    for record in [variant, Record::Grant(only_other)] {
        assert!(!has_offer(
            &with_checked,
            &[entry.clone(), grant_entry(&record, &checked)]
        ));
    }
    assert!(!has_offer(
        &with_checked,
        &[
            entry.clone(),
            grant_entry(&revoke(3, Computers::Fleet, &id(&good)), &checked)
        ]
    ));
    assert!(has_offer(
        &with_checked,
        &[
            entry.clone(),
            grant_entry(&revoke(3, Computers::Fleet, &id(&good)), &device)
        ]
    ));

    let mut bad: Value = serde_json::from_slice(entry.bytes.as_ref().unwrap()).unwrap();
    bad["signature"] = json!(URL_SAFE_NO_PAD.encode(b"not a signature"));
    let bad_bytes = serde_jcs::to_vec(&bad).unwrap();
    let mut removed_device = book.clone();
    known_device(&mut removed_device, &device, Some(base.issued_at_ms - 1));
    assert!(
        !has_offer(&removed_device, std::slice::from_ref(&entry)),
        "removed key still looks unknown to the verifier"
    );
    known_device(&mut removed_device, &device, None);
    assert!(!has_offer(
        &removed_device,
        &[BucketEntry {
            bytes: Some(bad_bytes),
            ..entry.clone()
        }]
    ));

    let mut scoped = base.clone();
    scoped.computers = Computers::Fleet;
    let fleet_grant = Record::Grant(scoped);
    set_results(
        &fixture,
        &book,
        [result_entry(
            &fleet_grant,
            &witness,
            OTHER,
            State::Applied,
            1,
        )],
    );
    assert!(!has_offer(&book, &[grant_entry(&fleet_grant, &device)]));
    let mut foreign = base.clone();
    foreign.fleet_id = "other-fleet".into();
    assert!(!has_offer(
        &book,
        &[grant_entry(&Record::Grant(foreign), &device)]
    ));
    let unchecked_revoke = revoke(4, Computers::Fleet, &id(&good));
    set_results(
        &fixture,
        &book,
        [result_entry(
            &unchecked_revoke,
            &witness,
            OTHER,
            State::Applied,
            1,
        )],
    );
    assert!(!has_offer(
        &book,
        &[grant_entry(&unchecked_revoke, &device)]
    ));
}

#[test]
fn fleet_record_shown_caps_the_newest_and_keeps_history_only_for_live_entries() {
    let fixture = Fixture::new();
    fixture
        .guards
        .send_modify(|guards| guards.get_mut(ISSUER).unwrap().takes_shown = true);
    let device = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
    let witness = SigningKey::from_bytes(&[44; 32]);
    let book = witness_book(&witness);
    let lease = fixture.carrier.active().unwrap();
    let mut inventory = Inventory::default();
    let mut grants = Vec::new();
    for n in 0..=256 {
        let Record::Grant(mut g) = grant(1, &[OTHER], ISSUER) else {
            unreachable!()
        };
        // Id order opposes issue-time order.
        g.id = format!("{:032x}", 256 - n);
        g.issued_at_ms += n;
        grants.push(Record::Grant(g));
    }
    let binding = |record: &Record| {
        (
            records::bucket_key(record).unwrap(),
            record.canonical_digest().unwrap(),
        )
    };
    set_results(
        &fixture,
        &book,
        grants
            .iter()
            .map(|record| result_entry(record, &witness, OTHER, State::Applied, 1)),
    );
    inventory.load(
        &lease,
        grants
            .iter()
            .map(|record| grant_entry(record, &device))
            .collect(),
    );
    let sweep = |inventory: &mut Inventory| {
        fixture
            .carrier
            .sweep(&lease, &fixture.guards.borrow(), inventory, book.clone())
            .unwrap()
    };
    let first = sweep(&mut inventory).shown.remove(ISSUER).unwrap();
    assert_eq!(first.offers.len(), 256);
    let newest = &first.offers[0].binding;
    assert_eq!(*newest, binding(&grants[256]));
    first
        .lane
        .lock()
        .unwrap()
        .sent
        .extend(grants[1..].iter().map(binding));
    assert!(
        sweep(&mut inventory).shown.is_empty(),
        "the oldest grant is outside the cap"
    );
    inventory.apply(BucketEntry {
        key: newest.0.clone(),
        revision: 2,
        bytes: None,
    });
    let now_due = sweep(&mut inventory).shown.remove(ISSUER).unwrap();
    assert_eq!(now_due.offers[0].binding, binding(&grants[0]));
    assert!(!first.lane.lock().unwrap().sent.contains(newest));
}

#[tokio::test]
async fn fleet_record_shown_failure_pauses_only_showing_for_ten_minutes() {
    for fault in [1, 2] {
        let mut fixture = Fixture::new();
        let witness = SigningKey::from_bytes(&[65; 32]);
        configure_carrier(
            &mut fixture,
            OTHER,
            witness.verifying_key().to_bytes(),
            Arc::default(),
        );
        fixture
            .guards
            .send_modify(|guards| guards.get_mut(ISSUER).unwrap().takes_shown = true);
        let (send, calls) = mpsc::unbounded_channel();
        fixture.calls = calls;
        let failed = Arc::new(Notify::new());
        Arc::get_mut(&mut fixture.carrier).unwrap().caller = Arc::new(Tape {
            send,
            shown_bytes: Vec::new(),
            fault: AtomicU8::new(fault),
            failed: failed.clone(),
        });
        let unknown_key = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
        let real_key = p256::ecdsa::SigningKey::from_slice(&[43; 32]).unwrap();
        register(&fixture, &real_key);
        let unchecked = grant(1, &[OTHER], ISSUER);
        stage_record(&fixture, &unchecked, &unknown_key);
        stage_result(&fixture, &witness, &unchecked, State::Applied, None);
        let (stop, task) = start(&fixture.carrier);
        fixture.next_call(CAUGHT_UP).await;
        fixture.next_call(METHOD).await;

        let began = tokio::time::Instant::now();
        let real = grant(2, &[SELF], ISSUER);
        stage_record(&fixture, &real, &real_key);
        assert_eq!(
            fixture.next_call(DELIVER).await,
            shown::params(&signed(&real, &real_key, Some(PAYLOAD)))
        );
        assert!(
            began.elapsed() < CALL_TIMEOUT,
            "real delivery waited for the shown timeout"
        );
        let guard = fixture.guards.borrow()[ISSUER].clone();
        fixture
            .carrier
            .report(
                &fixture.carrier.active().unwrap(),
                &guard,
                report(&real, 1, State::Applied),
            )
            .await
            .unwrap();
        // Let the store and guard calls finish on a real clock. Only the retry
        // interval is simulated, starting once the error has reached the lane.
        tokio::time::pause();
        tokio::time::advance(CALL_TIMEOUT).await;
        timeout(HANG_GUARD, failed.notified()).await.unwrap();

        let second = grant(3, &[OTHER], ISSUER);
        stage_record(&fixture, &second, &unknown_key);
        stage_result(&fixture, &witness, &second, State::Applied, None);
        tokio::time::advance(Duration::from_secs(580)).await;
        no_call(&mut fixture).await;
        tokio::time::advance(Duration::from_secs(20)).await;
        tokio::time::resume();
        fixture.next_call(METHOD).await;
        fixture.next_call(METHOD).await;
        stop.cancel();
        timeout(HANG_GUARD, task).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn fleet_record_shown_stops_outside_the_account() {
    let mut fixture = Fixture::new();
    let witness = SigningKey::from_bytes(&[65; 32]);
    configure_carrier(
        &mut fixture,
        OTHER,
        witness.verifying_key().to_bytes(),
        Arc::default(),
    );
    fixture
        .guards
        .send_modify(|guards| guards.get_mut(ISSUER).unwrap().takes_shown = true);
    let (send, calls) = mpsc::unbounded_channel();
    fixture.calls = calls;
    Arc::get_mut(&mut fixture.carrier).unwrap().caller = Arc::new(Tape {
        send,
        shown_bytes: Vec::new(),
        fault: AtomicU8::new(0),
        failed: Arc::default(),
    });
    let device = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
    let before = grant(1, &[OTHER], ISSUER);
    let while_outside = grant(2, &[OTHER], ISSUER);
    stage_record(&fixture, &before, &device);
    stage_result(&fixture, &witness, &before, State::Applied, None);
    let (stop, task) = start(&fixture.carrier);
    fixture.next_call(CAUGHT_UP).await;
    fixture.next_call(METHOD).await;
    fixture
        .carrier
        .store
        .record_removed_computer("01ARZ3NDEKTSV4RRFFQ69G5FAV", 1)
        .unwrap();
    stage_record(&fixture, &while_outside, &device);
    stage_result(&fixture, &witness, &while_outside, State::Applied, None);
    until("the result arrived while this computer was outside", || {
        fixture
            .carrier
            .results
            .lock()
            .unwrap()
            .has_for(&id(&while_outside))
    })
    .await;
    no_call(&mut fixture).await;
    stop.cancel();
    timeout(HANG_GUARD, task).await.unwrap().unwrap();
}

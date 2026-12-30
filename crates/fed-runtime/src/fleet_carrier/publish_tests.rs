use std::{convert::Infallible, sync::atomic::Ordering};

use cortexkit_fleet_records::Computers;

use super::*;
use crate::store::{FleetPublication, FleetReportWrite};

/// Queue an answer. Successive counters alternate between two verdicts, since a
/// repeated one is not published again.
fn queue_answer(fixture: &Fixture, record: &Record, seq: u64) -> FleetPublication {
    let meta = Meta::from_record(record).unwrap();
    let canonical = record.canonical_bytes().unwrap();
    let answer = ResultRecord {
        fleet_id: FLEET.into(),
        record_id: meta.id.into(),
        record_digest: fingerprint(&canonical),
        machine_id: SELF.into(),
        guard: ISSUER.into(),
        state: if seq % 2 == 1 {
            State::Applied
        } else {
            State::Expired
        },
        reason: None,
        superseded_by: None,
        revision: 0,
        at_ms: 1234,
    };
    fixture
        .carrier
        .store
        .fleet_write_report(FleetReportWrite {
            answer: &answer,
            answer_bytes: &Record::Result(answer.clone()).canonical_bytes().unwrap(),
            record: &canonical,
            seq: Some(seq),
            incarnation: "1:1",
        })
        .unwrap();
    publication(fixture, &answer.record_id, "answer")
}

fn publication(fixture: &Fixture, id: &str, kind: &str) -> FleetPublication {
    fixture
        .carrier
        .store
        .fleet_publications(FLEET)
        .unwrap()
        .into_iter()
        .find(|pending| pending.kind == kind && pending.id == id)
        .unwrap()
}

fn signed_result(pending: &FleetPublication, revision: u64, key: &SigningKey) -> Vec<u8> {
    let Record::Result(mut answer) = Record::decode(&pending.value).unwrap() else {
        panic!("expected result")
    };
    answer.revision = revision;
    answer
        .sign_with(|input| Ok::<_, Infallible>(key.sign(input).to_bytes()))
        .unwrap()
}

async fn publish(
    fixture: &Fixture,
    pending: &FleetPublication,
    signer: &dyn FleetSigner,
) -> Result<(), publish::PublishError> {
    fixture
        .carrier
        .publish_one(
            &fixture.carrier.active().unwrap(),
            fixture.bucket.as_ref(),
            signer,
            pending,
        )
        .await
}

async fn assert_revision(fixture: &Fixture, pending: &FleetPublication, revision: u64) {
    let answer = fixture
        .carrier
        .store
        .fleet_answer(FLEET, &pending.id, &pending.digest)
        .unwrap()
        .unwrap();
    assert!(!answer.queued);
    assert!(
        matches!(Record::decode(&answer.answer).unwrap(), Record::Result(answer) if answer.revision == revision)
    );
    let slot = records::result_key(&pending.id, SELF).unwrap();
    let value = fixture
        .bucket
        .get(FLEET, Bucket::Results, &slot)
        .await
        .unwrap()
        .unwrap()
        .bytes
        .unwrap();
    assert!(
        matches!(protocol::decode_any(&value), Some(Record::Result(answer)) if answer.revision == revision)
    );
}

#[tokio::test]
async fn fleet_carrier_result_uses_local_floor_and_only_a_slot_verified_as_ours() {
    let fixture = Fixture::new();
    let signer = MemorySigner(SigningKey::from_bytes(&[40; 32]));
    install_self_key(&fixture.carrier, &signer.0);
    let (_, record, _) = record_vector("grant_p256");
    let pending = queue_answer(&fixture, &record, 1);
    publish(&fixture, &pending, &signer).await.unwrap();
    assert_revision(&fixture, &pending, 1).await;

    // The local store could have been restored after a later publication.
    let pending = queue_answer(&fixture, &record, 2);
    assert_eq!(pending.floor, 1);
    let slot = records::result_key(&pending.id, SELF).unwrap();
    let rev = fixture
        .bucket
        .get(FLEET, Bucket::Results, &slot)
        .await
        .unwrap()
        .unwrap()
        .revision;
    fixture
        .bucket
        .update(
            FLEET,
            Bucket::Results,
            &slot,
            signed_result(&pending, 8, &signer.0),
            rev,
        )
        .await
        .unwrap();
    publish(&fixture, &pending, &signer).await.unwrap();
    assert_revision(&fixture, &pending, 9).await;

    let pending = queue_answer(&fixture, &record, 3);
    let rev = fixture
        .bucket
        .get(FLEET, Bucket::Results, &slot)
        .await
        .unwrap()
        .unwrap()
        .revision;
    let impostor = SigningKey::from_bytes(&[66; 32]);
    fixture
        .bucket
        .update(
            FLEET,
            Bucket::Results,
            &slot,
            signed_result(&pending, 999, &impostor),
            rev,
        )
        .await
        .unwrap();
    publish(&fixture, &pending, &signer).await.unwrap();
    assert_revision(&fixture, &pending, 10).await;
}

#[tokio::test]
async fn fleet_carrier_result_rereads_a_racing_slot_before_assigning_its_revision() {
    let fixture = Fixture::new();
    let signer = MemorySigner(SigningKey::from_bytes(&[40; 32]));
    install_self_key(&fixture.carrier, &signer.0);
    let (_, record, _) = record_vector("grant_p256");
    let pending = queue_answer(&fixture, &record, 1);
    let slot = records::result_key(&pending.id, SELF).unwrap();
    fixture
        .bucket
        .create(
            FLEET,
            Bucket::Results,
            &slot,
            signed_result(&pending, 3, &signer.0),
        )
        .await
        .unwrap();
    *fixture.bucket.race.lock().unwrap() = Some(signed_result(&pending, 7, &signer.0));
    publish(&fixture, &pending, &signer).await.unwrap();
    assert_revision(&fixture, &pending, 8).await;
}

fn queue_revoke(fixture: &Fixture, record: &Record) -> FleetPublication {
    let meta = Meta::from_record(record).unwrap();
    let canonical = record.canonical_bytes().unwrap();
    fixture
        .carrier
        .store
        .fleet_queue_revoke(FLEET, meta.id, &fingerprint(&canonical), ISSUER, &canonical)
        .unwrap();
    publication(fixture, meta.id, "revoke")
}

#[tokio::test]
async fn fleet_carrier_revoke_creates_accepts_identical_bytes_and_never_replaces_a_conflict() {
    let fixture = Fixture::new();
    let signer = MemorySigner(SigningKey::from_bytes(&[40; 32]));
    install_self_key(&fixture.carrier, &signer.0);
    let (_, record, _) = record_vector("revoke_ed25519");
    let key = records::bucket_key(&record).unwrap();
    let pending = queue_revoke(&fixture, &record);
    publish(&fixture, &pending, &signer).await.unwrap();
    let created = fixture
        .bucket
        .get(FLEET, Bucket::Records, &key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        protocol::decode_record(created.bytes.as_ref().unwrap()),
        Some(record.clone())
    );
    assert!(fixture
        .carrier
        .store
        .fleet_publications(FLEET)
        .unwrap()
        .is_empty());

    let pending = queue_revoke(&fixture, &record);
    publish(&fixture, &pending, &signer).await.unwrap();
    assert_eq!(
        fixture
            .bucket
            .get(FLEET, Bucket::Records, &key)
            .await
            .unwrap()
            .unwrap()
            .revision,
        created.revision
    );
    assert!(fixture
        .carrier
        .store
        .fleet_publications(FLEET)
        .unwrap()
        .is_empty());

    let mut conflicting = record.clone();
    let Record::Revoke(revoke) = &mut conflicting else {
        panic!("expected a revoke");
    };
    revoke.issued_at_ms += 1;
    let pending = queue_revoke(&fixture, &conflicting);
    assert!(matches!(
        publish(&fixture, &pending, &signer).await,
        Err(publish::PublishError::DifferentBytes)
    ));
    assert_eq!(
        fixture
            .bucket
            .get(FLEET, Bucket::Records, &key)
            .await
            .unwrap()
            .unwrap()
            .bytes,
        created.bytes
    );
    assert_eq!(
        fixture
            .carrier
            .store
            .fleet_publications(FLEET)
            .unwrap()
            .len(),
        1
    );
}

fn hub_slot(record: &Record) -> (String, Bucket, String) {
    let key = records::bucket_key(record).unwrap();
    (FLEET.to_owned(), Bucket::Records, key)
}

#[tokio::test(start_paused = true)]
async fn fleet_carrier_restores_acknowledged_removals_no_watch_saw() {
    use super::{
        deny_tests::{deny, queue, restarted},
        lanes_tests::until,
        status_vectors_tests::{pair_computer, revoke, PAIRED_PEER},
    };

    let fixture = Fixture::new();
    let signer = MemorySigner(SigningKey::from_bytes(&[40; 32]));
    install_self_key(&fixture.carrier, &signer.0);
    let revoke = revoke(1, Computers::Listed(vec![OTHER.into()]), &"9".repeat(32));
    let deny = deny(2, Computers::Listed(vec![OTHER.into()]), ISSUER);
    let revoke_pending = queue_revoke(&fixture, &revoke);
    queue(&fixture.carrier, &deny, false);
    let deny_pending = publication(&fixture, &lanes_tests::id(&deny), "deny");
    let mut acknowledged = Vec::new();
    // Nothing is watching the hub while it acknowledges the writes and loses them.
    for (record, pending) in [(&revoke, revoke_pending), (&deny, deny_pending)] {
        publish(&fixture, &pending, &signer).await.unwrap();
        let slot = hub_slot(record);
        let bytes = fixture
            .bucket
            .entries
            .lock()
            .unwrap()
            .remove(&slot)
            .unwrap()
            .bytes
            .unwrap();
        acknowledged.push((slot, bytes));
    }
    assert!(fixture
        .carrier
        .store
        .fleet_publications(FLEET)
        .unwrap()
        .is_empty());

    let mut fixture = restarted(fixture);
    let public = signer.0.verifying_key().to_bytes();
    Arc::get_mut(&mut fixture.carrier).unwrap().signer = Some(Arc::new(MustNotSign));
    // No guard is available to supply the bytes on the publishing computer.
    fixture.guards.send_modify(|guards| guards.clear());
    let stop = CancellationToken::new();
    let run = tokio::spawn(fixture.carrier.clone().run(stop.clone()));
    until(
        "the restarted publisher restores the exact signed removals",
        || {
            let entries = fixture.bucket.entries.lock().unwrap();
            acknowledged.iter().all(|(slot, bytes)| {
                entries.get(slot).and_then(|entry| entry.bytes.as_ref()) == Some(bytes)
            })
        },
    )
    .await;

    let mut recipient = Fixture::with_ids(FLEET, OTHER, ISSUER);
    pair_computer(
        &recipient.carrier.store,
        &recipient._dir.join("store.db"),
        SELF,
        PAIRED_PEER,
        Some(public),
    );
    recipient.bucket = fixture.bucket.clone();
    Arc::get_mut(&mut recipient.carrier).unwrap().bucket = Some(recipient.bucket.clone());
    let receive = tokio::spawn(recipient.carrier.clone().run(stop.clone()));
    for (_, bytes) in acknowledged {
        assert_eq!(
            recipient.next_call("fleet.record_deliver").await["container_b64url"],
            URL_SAFE_NO_PAD.encode(bytes)
        );
    }
    stop.cancel();
    run.await.unwrap();
    receive.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fleet_carrier_acknowledgement_wakes_a_cut_that_already_missed_the_removal() {
    use super::{lanes_tests::until, status_vectors_tests::revoke};

    let mut fixture = Fixture::new();
    let signer = MemorySigner(SigningKey::from_bytes(&[40; 32]));
    install_self_key(&fixture.carrier, &signer.0);
    Arc::get_mut(&mut fixture.carrier).unwrap().signer = Some(Arc::new(MustNotSign));
    let record = revoke(1, Computers::Fleet, &"9".repeat(32));
    let slot = hub_slot(&record);
    let pending = queue_revoke(&fixture, &record);
    let signed = signer.sign(&pending.value).await.unwrap();
    let bytes =
        records::encode_container(&record, &signed.signer, &signed.signature, None).unwrap();
    fixture
        .bucket
        .create_or_same(FLEET, Bucket::Records, &slot.2, bytes.clone())
        .await
        .unwrap();

    // Delay the slot read's reply until the watch takes an empty snapshot and
    // the republisher sees that there's nothing saved yet.
    let (release_read, paused_read) = tokio::sync::oneshot::channel();
    *fixture.bucket.pause_next_get.lock().unwrap() = Some(paused_read);
    let carrier = fixture.carrier.clone();
    let ack = tokio::spawn(async move {
        carrier
            .publish_one(
                &carrier.active().unwrap(),
                carrier.bucket.as_deref().unwrap(),
                &MustNotSign,
                &pending,
            )
            .await
            .unwrap();
    });
    until("the publisher reads the existing slot", || {
        fixture.bucket.gets.lock().unwrap().contains(&slot.2)
    })
    .await;
    fixture
        .bucket
        .entries
        .lock()
        .unwrap()
        .remove(&slot)
        .unwrap();
    let carrier = fixture.carrier.clone();
    let watch = tokio::spawn(async move { carrier.drive_records().await });
    // The first pass below serves the notification from the watch's initial snapshot.
    tokio::time::timeout(
        Duration::from_secs(30),
        fixture.carrier.republish.notified(),
    )
    .await
    .unwrap();
    assert_eq!(fixture.carrier.hub_lacks(&slot.2), Some(true));
    let carrier = fixture.carrier.clone();
    let records = tokio::spawn(async move { carrier.drive_republish().await });
    tokio::time::timeout(Duration::from_secs(30), async {
        while fixture.calls.recv().await.unwrap().0 != "fleet.records_held" {}
    })
    .await
    .unwrap();
    release_read.send(()).unwrap();
    ack.await.unwrap();
    until(
        "the republisher restores the removal without waiting an hour",
        || {
            fixture
                .bucket
                .entries
                .lock()
                .unwrap()
                .get(&slot)
                .and_then(|entry| entry.bytes.as_ref())
                == Some(&bytes)
        },
    )
    .await;
    records.abort();
    watch.abort();
    assert!(records.await.unwrap_err().is_cancelled());
    assert!(watch.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn fleet_carrier_fresh_removal_needs_a_verified_signature_to_be_acknowledged() {
    let fixture = Fixture::new();
    let (_, record, _) = record_vector("revoke_ed25519");
    let pending = queue_revoke(&fixture, &record);
    let signer = MemorySigner(SigningKey::from_bytes(&[40; 32]));
    install_self_key(&fixture.carrier, &SigningKey::from_bytes(&[77; 32]));
    assert!(matches!(
        publish(&fixture, &pending, &signer).await,
        Err(publish::PublishError::Retry(message)) if message == "could not verify the published fleet removal"
    ));
    let store = &fixture.carrier.store;
    assert_eq!(store.fleet_publications(FLEET).unwrap().len(), 1);
    assert!(store.fleet_removals(FLEET).unwrap().is_empty());

    install_self_key(&fixture.carrier, &signer.0);
    publish(&fixture, &pending, &MustNotSign).await.unwrap();
    assert!(store.fleet_publications(FLEET).unwrap().is_empty());
    assert!(matches!(
        store.fleet_removals(FLEET).unwrap().as_slice(),
        [(_, _, true)]
    ));
}

fn refusal_of(fixture: &Fixture, record: &Record) -> Option<String> {
    let digest = record.canonical_digest().unwrap();
    let id = Meta::from_record(record).unwrap().id;
    let store = &fixture.carrier.store;
    let row = store.fleet_local_record(FLEET, id, &digest).unwrap();
    row.unwrap().refused
}

/// The connection broke after the hub took a revoke and before that was noted. Then the
/// vault got the revoke back from the hub, so for it the matter is done.
#[tokio::test]
async fn a_revoke_that_is_on_the_hub_already_is_done_without_a_new_signature() {
    use super::{deny_tests::ScriptedVault, status_vectors_tests::revoke};

    let own = MemorySigner(SigningKey::from_bytes(&[40; 32]));
    let vault = ScriptedVault::new(Some("revoke_not_requested"));
    let record = revoke(1, Computers::Fleet, &"9".repeat(32));
    let later = {
        let mut later = record.clone();
        let Record::Revoke(revoke) = &mut later else {
            panic!("expected a revoke");
        };
        revoke.issued_at_ms += 1;
        later
    };
    for (what, on_hub, signer, is_done) in [
        ("the very same", &record, &own, true),
        (
            "a forged signature",
            &record,
            &MemorySigner(SigningKey::from_bytes(&[77; 32])),
            false,
        ),
        ("another record with this id", &later, &own, false),
    ] {
        let fixture = Fixture::new();
        install_self_key(&fixture.carrier, &own.0);
        let signed = signer
            .sign(&on_hub.canonical_bytes().unwrap())
            .await
            .unwrap();
        let container =
            records::encode_container(on_hub, &signed.signer, &signed.signature, None).unwrap();
        let slot = hub_slot(on_hub);
        fixture
            .bucket
            .create(FLEET, Bucket::Records, &slot.2, container.clone())
            .await
            .unwrap();
        let pending = queue_revoke(&fixture, &record);
        let published = publish(&fixture, &pending, vault.as_ref()).await;
        let waits = fixture.carrier.store.fleet_publications(FLEET).unwrap();
        if is_done {
            published.expect(what);
            assert!(waits.is_empty(), "{what}");
            let hash = fingerprint(&container);
            assert_eq!(
                fixture.carrier.store.fleet_removals(FLEET).unwrap(),
                [(slot.2.clone(), hash.clone(), true)],
                "{what}"
            );
            assert_eq!(
                fixture
                    .carrier
                    .store
                    .fleet_removal_container(FLEET, &slot.2, &hash)
                    .unwrap(),
                Some(container.clone()),
                "{what}"
            );
        } else {
            let error = published.expect_err(what);
            assert!(
                matches!(&error, publish::PublishError::Sign(SignError::Refused(_))),
                "{what}: {error:?}"
            );
            let lease = fixture.carrier.active().unwrap();
            let ended = fixture.carrier.end_never_signed(&lease, &pending, &error);
            assert!(!ended.await, "{what}");
            assert_eq!(waits.len(), 1, "{what}");
            assert!(
                fixture
                    .carrier
                    .store
                    .fleet_removals(FLEET)
                    .unwrap()
                    .is_empty(),
                "{what}"
            );
        }
        let entries = fixture.bucket.entries.lock().unwrap();
        assert_eq!(entries[&slot].bytes.as_ref(), Some(&container), "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_revoke_that_the_vault_never_signs_says_so_until_it_is_asked_for_again() {
    use super::{
        deny_tests::{restarted, ScriptedVault},
        lanes_tests::until,
        status_vectors_tests::revoke,
    };

    let mut fixture = Fixture::new();
    let vault = ScriptedVault::new(Some("revoke_not_requested"));
    Arc::get_mut(&mut fixture.carrier).unwrap().signer = Some(vault);
    let record = revoke(1, Computers::Fleet, &"9".repeat(32));
    queue_revoke(&fixture, &record);
    let stop = CancellationToken::new();
    let run = tokio::spawn(fixture.carrier.clone().run(stop.clone()));
    until("the refusal is noted", || {
        refusal_of(&fixture, &record).is_some()
    })
    .await;
    stop.cancel();
    run.await.unwrap();
    let carrier = &fixture.carrier;
    assert!(carrier.store.fleet_publications(FLEET).unwrap().is_empty());
    let row = carrier
        .status_row(
            &carrier.active().unwrap(),
            &Lookup {
                id: Meta::from_record(&record).unwrap().id.into(),
                digest: record.canonical_digest().unwrap(),
            },
            &carrier.book().unwrap(),
            &Results::default(),
            &carrier.guards.borrow(),
        )
        .unwrap();
    assert_eq!(
        row["targets"][0],
        json!({"machine_id":SELF,"state":"refused","reason":"revoke_not_requested"})
    );

    // A stopped carrier publishes nothing any more.
    let fixture = restarted(fixture);
    let pending = queue_revoke(&fixture, &record);
    let signer = MemorySigner(SigningKey::from_bytes(&[40; 32]));
    install_self_key(&fixture.carrier, &signer.0);
    publish(&fixture, &pending, &signer).await.unwrap();
    assert!(fixture
        .bucket
        .entries
        .lock()
        .unwrap()
        .contains_key(&hub_slot(&record)));
}

struct MustNotSign;

#[async_trait::async_trait]
impl FleetSigner for MustNotSign {
    async fn sign(&self, _: &[u8]) -> Result<FleetSignature, SignError> {
        panic!("signed while the hub was unavailable");
    }
}

#[tokio::test]
async fn fleet_carrier_hub_down_leaves_answers_and_revokes_queued_without_signing() {
    let fixture = Fixture::new();
    let (_, grant, _) = record_vector("grant_p256");
    let (_, revoke, _) = record_vector("revoke_ed25519");
    let answer = queue_answer(&fixture, &grant, 1);
    let revoke = queue_revoke(&fixture, &revoke);
    fixture.bucket.down.store(true, Ordering::Relaxed);
    assert!(publish(&fixture, &answer, &MustNotSign).await.is_err());
    assert!(publish(&fixture, &revoke, &MustNotSign).await.is_err());
    assert_eq!(
        fixture
            .carrier
            .store
            .fleet_publications(FLEET)
            .unwrap()
            .len(),
        2
    );
}

#[derive(Default)]
struct PausedSigner(tokio::sync::Notify);

#[async_trait::async_trait]
impl FleetSigner for PausedSigner {
    async fn sign(&self, _: &[u8]) -> Result<FleetSignature, SignError> {
        self.0.notify_one();
        std::future::pending().await
    }
}

#[tokio::test]
async fn fleet_carrier_fleet_change_cancels_an_inflight_signature_before_writing() {
    let fixture = Fixture::new();
    let (_, grant, _) = record_vector("grant_p256");
    let answer = queue_answer(&fixture, &grant, 1);
    let signer = PausedSigner::default();
    let attempt = publish(&fixture, &answer, &signer);
    tokio::pin!(attempt);
    tokio::select! {
        result = &mut attempt => panic!("publication finished before the fleet change: {result:?}"),
        result = tokio::time::timeout(Duration::from_secs(30), signer.0.notified()) => result.unwrap(),
    }
    fixture.carrier.set_fleet(Ok(Some("another-fleet".into())));
    assert!(tokio::time::timeout(Duration::from_secs(30), attempt)
        .await
        .unwrap()
        .is_err());
    assert!(fixture
        .carrier
        .store
        .fleet_publications(FLEET)
        .unwrap()
        .is_empty());
    assert!(fixture.bucket.entries.lock().unwrap().is_empty());
}

struct HeldGuard {
    grant: Vec<u8>,
    caught_up: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl GuardCaller for HeldGuard {
    async fn call(&self, _: &Guard, method: &str, params: Value) -> Result<Value, GuardError> {
        match method {
            "fleet.records_caught_up" => {
                self.caught_up.notify_one();
                Ok(json!({}))
            }
            "fleet.records_held" if params["cursor"] == "page-two" => {
                Ok(json!({"containers_b64url":[URL_SAFE_NO_PAD.encode(&self.grant)]}))
            }
            "fleet.records_held" => Ok(json!({"containers_b64url":[],"next_cursor":"page-two"})),
            _ => Ok(json!({})),
        }
    }
}

#[tokio::test]
async fn fleet_carrier_delete_marker_republishes_bytes_from_a_guard_page() {
    let mut fixture = Fixture::new();
    let (entry, _, _) = record_vector("grant_p256");
    let key = entry.key;
    let bytes = entry.bytes.unwrap();
    let guard = Arc::new(HeldGuard {
        grant: bytes.clone(),
        caught_up: tokio::sync::Notify::new(),
    });
    let carrier = Arc::get_mut(&mut fixture.carrier).unwrap();
    carrier.caller = guard.clone();
    carrier.signer = Some(Arc::new(MemorySigner(SigningKey::from_bytes(&[40; 32]))));
    fixture
        .bucket
        .create_or_same(FLEET, Bucket::Records, &key, bytes.clone())
        .await
        .unwrap();
    let stop = CancellationToken::new();
    let carrier = tokio::spawn(fixture.carrier.clone().run(stop.clone()));
    tokio::time::timeout(Duration::from_secs(30), guard.caught_up.notified())
        .await
        .unwrap();

    let mut changes = fixture.bucket.updates.subscribe();
    let slot = (FLEET.into(), Bucket::Records, key.clone());
    let marker = BucketEntry {
        key: key.clone(),
        revision: 2,
        bytes: None,
    };
    fixture
        .bucket
        .entries
        .lock()
        .unwrap()
        .insert(slot.clone(), marker.clone());
    fixture.bucket.updates.send((slot.clone(), marker)).unwrap();
    let published = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let (changed, row) = changes.recv().await.unwrap();
            if changed == slot && row.bytes.is_some() {
                break row;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(published.bytes, Some(bytes));
    assert_eq!(published.revision, 3);
    stop.cancel();
    carrier.await.unwrap();
}

/// A guard that restarts reports on every record it holds again. Only a
/// verdict that changed is worth signing and sending to every computer.
#[tokio::test]
async fn fleet_carrier_repeated_verdicts_are_published_once_across_guard_restarts() {
    let fixture = Fixture::new();
    let carrier = &fixture.carrier;
    let signer = MemorySigner(SigningKey::from_bytes(&[40; 32]));
    install_self_key(carrier, &signer.0);
    let (_, record, canonical) = record_vector("revoke_ed25519");
    let id = Meta::from_record(&record).unwrap().id.to_owned();
    let digest = fingerprint(&canonical);
    queue_revoke(&fixture, &record);
    let lease = carrier.active().unwrap();
    let report_from = |spawn: u64, seq, state| {
        fixture.guards.send_modify(|guards| {
            guards.get_mut(ISSUER).unwrap().pin.spawn = spawn;
        });
        let guard = fixture.guards.borrow()[ISSUER].clone();
        let request = report(&record, seq, state);
        let lease = lease.clone();
        async move {
            carrier.report(&lease, &guard, request).await.unwrap();
            guard.token()
        }
    };
    let answers = || {
        let rows = carrier.store.fleet_publications(FLEET).unwrap();
        rows.into_iter()
            .filter(|row| row.kind == "answer")
            .collect::<Vec<_>>()
    };

    // An answer that was never published stays queued, unchanged.
    report_from(1, 7, State::Removed).await;
    let first = answers();
    assert_eq!(first.len(), 1);
    report_from(2, 1, State::Removed).await;
    assert_eq!(answers()[0].value, first[0].value);
    publish(&fixture, &first[0], &signer).await.unwrap();
    assert!(answers().is_empty());

    for spawn in 3..6 {
        let token = report_from(spawn, 1, State::Removed).await;
        assert!(answers().is_empty(), "spawn {spawn} repeated its verdict");
        let marks = carrier.store.fleet_marks(FLEET).unwrap();
        assert_eq!(marks.answered_by(&id, &digest), Some(token.as_str()));
    }
    // The repeat still counts for ordering within that spawn.
    report_from(5, 1, State::Expired).await;
    assert!(answers().is_empty());
    report_from(5, 2, State::Expired).await;
    let changed = answers();
    assert_eq!(changed.len(), 1);
    publish(&fixture, &changed[0], &signer).await.unwrap();
    assert_revision(&fixture, &changed[0], 2).await;
}

/// Queues a revoke while it signs the first answer, and logs what it signs.
struct QueueingSigner {
    inner: MemorySigner,
    carrier: Mutex<Option<Arc<FleetCarrier>>>,
    revoke: Record,
    signed: Mutex<Vec<&'static str>>,
}

#[async_trait::async_trait]
impl FleetSigner for QueueingSigner {
    async fn sign(&self, record: &[u8]) -> Result<FleetSignature, SignError> {
        let kind = match Record::decode(record).unwrap() {
            Record::Revoke(_) => "revoke",
            _ => "answer",
        };
        self.signed.lock().unwrap().push(kind);
        if let Some(carrier) = self.carrier.lock().unwrap().take() {
            let canonical = self.revoke.canonical_bytes().unwrap();
            let id = Meta::from_record(&self.revoke).unwrap().id;
            carrier
                .store
                .fleet_queue_revoke(FLEET, id, &fingerprint(&canonical), ISSUER, &canonical)
                .unwrap();
            carrier.queued_record();
        }
        self.inner.sign(record).await
    }
}

#[tokio::test]
async fn fleet_carrier_revoke_queued_during_a_long_pass_goes_before_waiting_answers() {
    use super::status_vectors_tests::grant;

    let mut fixture = Fixture::new();
    let key = SigningKey::from_bytes(&[40; 32]);
    install_self_key(&fixture.carrier, &key);
    for n in 0..5 {
        queue_answer(&fixture, &grant(1 + n, &[SELF], ISSUER), 1);
    }
    let signer = Arc::new(QueueingSigner {
        inner: MemorySigner(key),
        carrier: Mutex::default(),
        revoke: record_vector("revoke_ed25519").1,
        signed: Mutex::default(),
    });
    Arc::get_mut(&mut fixture.carrier).unwrap().signer = Some(signer.clone());
    *signer.carrier.lock().unwrap() = Some(fixture.carrier.clone());
    let carrier = fixture.carrier.clone();
    let publishing = tokio::spawn(async move { carrier.drive_outbox().await });
    tokio::time::timeout(Duration::from_secs(30), async {
        while !fixture
            .carrier
            .store
            .fleet_publications(FLEET)
            .unwrap()
            .is_empty()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    publishing.abort();
    assert_eq!(
        *signer.signed.lock().unwrap(),
        ["answer", "revoke", "answer", "answer", "answer", "answer"]
    );
}

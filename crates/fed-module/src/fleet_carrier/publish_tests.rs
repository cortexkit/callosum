use std::{convert::Infallible, sync::atomic::Ordering};

use super::*;
use crate::store::{FleetPublication, FleetReportWrite};

fn queue_answer(fixture: &Fixture, record: &Record, seq: u64) -> FleetPublication {
    let meta = Meta::from_record(record).unwrap();
    let canonical = record.canonical_bytes().unwrap();
    let answer = ResultRecord {
        fleet_id: FLEET.into(),
        record_id: meta.id.into(),
        record_digest: fingerprint(&canonical),
        machine_id: SELF.into(),
        guard: ISSUER.into(),
        state: State::Applied,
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

    let pending = queue_revoke(&fixture, &record);
    let other = MemorySigner(SigningKey::from_bytes(&[77; 32]));
    assert!(matches!(
        publish(&fixture, &pending, &other).await,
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

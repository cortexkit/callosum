use std::sync::atomic::Ordering;

use cortexkit_fleet_records::{Setting, SettingSubject};
use subc_client_rs::config::ConfigFleetDeliverError;
use subc_protocol::fleet_settings::{
    FleetDeliverRequest, FleetDeliverResponse, FleetDeliverResult, FleetDeviceKeyForm,
    FleetRecordState, FLEET_DELIVER_OP,
};

use super::super::settings::DeliveryError;
use super::{super::settings::SettingsDaemon, *};

const PAYLOAD: &[u8] = br#"{"set":9}"#;
const ISSUER_SUBC: &str = "subc";

type Verdict = (FleetRecordState, Option<String>);

pub(super) struct Daemon {
    ops: Vec<String>,
    calls: Mutex<Vec<FleetDeliverRequest>>,
    called: tokio::sync::Notify,
    verdict: Mutex<Verdict>,
    reply: Mutex<Option<FleetDeliverResponse>>,
    error: Mutex<Option<ConfigFleetDeliverError>>,
    omit: BTreeSet<String>,
    before_reply: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    slow: Mutex<Option<Duration>>,
    /// Requests received while slow.
    late: std::sync::atomic::AtomicUsize,
    held: Mutex<Option<(String, bool)>>,
}

impl Daemon {
    pub(super) fn new(ops: &[&str]) -> Self {
        Self {
            ops: ops.iter().map(|op| (*op).into()).collect(),
            calls: Mutex::default(),
            called: tokio::sync::Notify::new(),
            verdict: Mutex::new((FleetRecordState::Applied, None)),
            reply: Mutex::default(),
            error: Mutex::default(),
            omit: BTreeSet::new(),
            before_reply: Mutex::default(),
            slow: Mutex::default(),
            late: 0.into(),
            held: Mutex::default(),
        }
    }

    pub(super) fn verdict(&self, state: FleetRecordState, reason: Option<&str>) {
        *self.verdict.lock().unwrap() = (state, reason.map(str::to_owned));
    }

    pub(super) fn reply_once(&self, reply: FleetDeliverResponse) {
        *self.reply.lock().unwrap() = Some(reply);
    }

    pub(super) fn take_requests(&self) -> Vec<FleetDeliverRequest> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }

    async fn wait_calls(&self, n: usize) {
        tokio::time::timeout(Duration::from_secs(30), async {
            while self.calls.lock().unwrap().len() < n {
                self.called.notified().await;
            }
        })
        .await
        .unwrap();
    }
}

#[async_trait::async_trait]
impl SettingsDaemon for Daemon {
    fn daemon_ops(&self) -> &[String] {
        &self.ops
    }

    async fn deliver(
        &self,
        request: FleetDeliverRequest,
    ) -> Result<FleetDeliverResponse, ConfigFleetDeliverError> {
        let slow = *self.slow.lock().unwrap();
        if let Some(delay) = slow {
            self.late.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(delay).await;
        }
        let (state, reason) = self.verdict.lock().unwrap().clone();
        let results = request
            .records
            .iter()
            .filter_map(|record| {
                let payload = URL_SAFE_NO_PAD.decode(&record.payload_b64url).unwrap();
                let bytes = URL_SAFE_NO_PAD.decode(&record.container_b64url).unwrap();
                let Record::Setting(setting) = protocol::decode_record(&bytes).unwrap() else {
                    panic!("expected a setting")
                };
                assert_eq!(setting.issuer, ISSUER_SUBC);
                assert_eq!(setting.value_digest, fingerprint(&payload));
                (!self.omit.contains(&setting.id))
                    .then(|| FleetDeliverResult::new(setting.id, state, reason.clone()))
            })
            .collect();
        let mut held = self.held.lock().unwrap();
        if !request.records.is_empty()
            || held
                .as_ref()
                .is_none_or(|(fleet, _)| fleet != &request.fleet_id)
        {
            *held = Some((request.fleet_id.clone(), !request.records.is_empty()));
        }
        drop(held);
        self.calls.lock().unwrap().push(request);
        self.called.notify_one();
        if let Some(before_reply) = self.before_reply.lock().unwrap().take() {
            before_reply();
        }
        if let Some(error) = self.error.lock().unwrap().take() {
            return Err(error);
        }
        Ok(self
            .reply
            .lock()
            .unwrap()
            .take()
            .unwrap_or_else(|| FleetDeliverResponse::new(results)))
    }
}

pub(super) fn fixture(daemon: Arc<Daemon>) -> (Fixture, p256::ecdsa::SigningKey) {
    let mut fixture = Fixture::new();
    Arc::get_mut(&mut fixture.carrier).unwrap().settings_daemon = Some(daemon);
    let device = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
    let point = device.verifying_key().to_encoded_point(false);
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
    (fixture, device)
}

pub(super) fn setting(
    device: &p256::ecdsa::SigningKey,
    id: u32,
    subject: u32,
) -> (BucketEntry, Lookup) {
    setting_payload(device, id, subject, PAYLOAD)
}

fn setting_payload(
    device: &p256::ecdsa::SigningKey,
    id: u32,
    subject: u32,
    payload: &[u8],
) -> (BucketEntry, Lookup) {
    let id = format!("{id:032x}");
    let record = Record::Setting(Setting {
        id: id.clone(),
        fleet_id: FLEET.into(),
        issuer: ISSUER_SUBC.into(),
        subject: SettingSubject {
            guard: "fixture-module".into(),
            key: format!("/setting-{subject}"),
        },
        value_digest: fingerprint(payload),
        supersedes: None,
        generation: 1,
        issued_at_ms: 100,
    });
    let signer = Signer::Device {
        fingerprint: fingerprint(device.verifying_key().to_encoded_point(false).as_bytes()),
    };
    let signature: p256::ecdsa::Signature = device.sign(&records::signing_input(&record, &signer));
    let bytes = records::encode_container(
        &record,
        &signer,
        signature.to_der().as_bytes(),
        Some(payload),
    )
    .unwrap();
    let lookup = Lookup {
        id,
        digest: fingerprint(&record.canonical_bytes().unwrap()),
    };
    let entry = BucketEntry {
        key: records::bucket_key(&record).unwrap(),
        revision: 1,
        bytes: Some(bytes),
    };
    (entry, lookup)
}

fn target(carrier: &FleetCarrier, lease: &FleetLease, lookup: &Lookup) -> Value {
    carrier
        .status_row(
            lease,
            lookup,
            &carrier.book().unwrap(),
            &Results::default(),
            &Guards::default(),
        )
        .unwrap()["targets"][0]
        .clone()
}

pub(super) async fn sweep(fixture: &Fixture, entries: &[BucketEntry]) {
    let lease = fixture.carrier.active().unwrap();
    let sweep = fixture
        .carrier
        .scan(&lease, &Guards::default(), entries, &[])
        .unwrap();
    assert!(
        sweep.deliveries.is_empty(),
        "daemon settings must not call a module"
    );
    assert!(
        sweep.blocked.is_empty(),
        "daemon settings must not block module caught-up"
    );
    fixture
        .carrier
        .deliver_settings(&lease, sweep.settings)
        .await
        .unwrap();
}

#[tokio::test]
async fn fleet_carrier_settings_needs_hello_ack_op() {
    let daemon = Arc::new(Daemon::new(&["config.get"]));
    let (fixture, device) = fixture(daemon.clone());
    let (entry, lookup) = setting(&device, 1, 1);
    let lease = fixture.carrier.active().unwrap();
    let cut = fixture
        .carrier
        .scan(&lease, &Guards::default(), &[entry], &[])
        .unwrap();
    assert_eq!(
        fixture.carrier.deliver_settings(&lease, cut.settings).await,
        Err(DeliveryError::NotAdvertised)
    );
    assert!(daemon.calls.lock().unwrap().is_empty());
    assert_eq!(
        target(&fixture.carrier, &lease, &lookup),
        json!({
            "machine_id":SELF, "state":"waiting", "reason":"guard_unavailable"
        })
    );
    assert!(fixture
        .carrier
        .store
        .fleet_publications(FLEET)
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn fleet_carrier_settings_batch_in_id_order_without_shifting_omitted_answers() {
    let mut daemon = Daemon::new(&[FLEET_DELIVER_OP]);
    daemon.omit.insert(format!("{:032x}", 3));
    let daemon = Arc::new(daemon);
    let (fixture, device) = fixture(daemon.clone());
    let (entries, lookups): (Vec<_>, Vec<_>) =
        (1..=130).rev().map(|id| setting(&device, id, id)).unzip();
    sweep(&fixture, &entries).await;
    let calls = daemon.calls.lock().unwrap();
    assert_eq!(
        calls
            .iter()
            .map(|call| call.records.len())
            .collect::<Vec<_>>(),
        [64, 64, 2]
    );
    let key = device.verifying_key().to_encoded_point(false);
    for call in &*calls {
        assert_eq!(call.fleet_id, FLEET);
        assert_eq!(call.devices.len(), 1);
        assert_eq!(call.devices[0].fingerprint, fingerprint(key.as_bytes()));
        assert_eq!(
            call.devices[0].key_b64url,
            URL_SAFE_NO_PAD.encode(key.as_bytes())
        );
        assert_eq!(call.devices[0].form, FleetDeviceKeyForm::P256);
        assert_eq!(call.devices[0].registered_at_ms, 37);
        assert_eq!(call.devices[0].removed_after_ms, None);
    }
    let ids = calls
        .iter()
        .flat_map(|call| &call.records)
        .map(|r| {
            let bytes = URL_SAFE_NO_PAD.decode(&r.container_b64url).unwrap();
            Meta::from_record(&protocol::decode_record(&bytes).unwrap())
                .unwrap()
                .id
                .to_owned()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        ids,
        lookups
            .iter()
            .rev()
            .map(|lookup| lookup.id.clone())
            .collect::<Vec<_>>()
    );
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    for lookup in &lookups {
        let answer = carrier
            .store
            .fleet_answer(FLEET, &lookup.id, &lookup.digest)
            .unwrap();
        if daemon.omit.contains(&lookup.id) {
            assert!(answer.is_none());
            assert_eq!(target(carrier, &lease, lookup)["state"], "pending");
        } else {
            let Record::Result(answer) = Record::decode(&answer.unwrap().answer).unwrap() else {
                panic!("expected an answer")
            };
            assert_eq!(answer.guard, ISSUER_SUBC);
            assert_eq!(answer.record_id, lookup.id);
            assert_eq!(answer.record_digest, lookup.digest);
        }
    }
}

#[tokio::test]
async fn fleet_carrier_settings_detaches_large_verified_payload_only() {
    let daemon = Arc::new(Daemon::new(&[FLEET_DELIVER_OP]));
    let (fixture, device) = fixture(daemon.clone());
    let payload = json!({"set":"x".repeat(10 * 1024)}).to_string();
    let (entry, _) = setting_payload(&device, 1, 1, payload.as_bytes());
    let inline = entry.bytes.as_deref().unwrap();
    assert!(URL_SAFE_NO_PAD.encode(inline).len() > 8 * 1024);
    assert!(payload.len() < 64 * 1024);
    sweep(&fixture, std::slice::from_ref(&entry)).await;
    let call = daemon.calls.lock().unwrap()[0].records[0].clone();
    assert!(call.container_b64url.len() < 8 * 1024);
    assert_eq!(
        URL_SAFE_NO_PAD.decode(&call.payload_b64url).unwrap(),
        payload.as_bytes()
    );
    let detached: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&call.container_b64url).unwrap()).unwrap();
    let mut tampered: Value = serde_json::from_slice(inline).unwrap();
    assert_eq!(detached["record"], tampered["record"]);
    assert_eq!(detached["signature"], tampered["signature"]);
    assert!(detached.get("payload").is_none());
    tampered["payload"] = json!(URL_SAFE_NO_PAD.encode(b"different bytes"));
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    let bad = BucketEntry {
        bytes: Some(serde_json::to_vec(&tampered).unwrap()),
        ..entry
    };
    let cut = carrier
        .scan(&lease, &Guards::default(), &[bad], &[])
        .unwrap();
    assert!(cut.settings.heads.is_empty());
}

#[tokio::test(start_paused = true)]
async fn fleet_carrier_settings_retry_after_any_outcome_but_a_lost_connection() {
    use super::super::settings::SettingsAttempt;
    use subc_protocol::ErrorBody;

    let daemon = Arc::new(Daemon::new(&[FLEET_DELIVER_OP]));
    let (fixture, device) = fixture(daemon.clone());
    let (entry, lookup) = setting(&device, 1, 1);
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    let scan = || {
        carrier
            .scan(
                &lease,
                &Guards::default(),
                std::slice::from_ref(&entry),
                &[],
            )
            .unwrap()
            .settings
    };
    let unchanged = scan();
    let mut new_keys = scan();
    new_keys.devices[0].registered_at_ms += 1;
    let mut new_heads = scan();
    new_heads.heads.clear();
    // Each outcome, whether it is retried on a timer, and whether a changed
    // setting or device key delivers again.
    let errors = [
        (
            ConfigFleetDeliverError::Refused(ErrorBody::new("config_busy", "busy")),
            (true, true),
        ),
        (
            ConfigFleetDeliverError::Refused(ErrorBody::new("config_gated", "gated")),
            (false, true),
        ),
        (ConfigFleetDeliverError::NotAdvertised, (false, false)),
        (ConfigFleetDeliverError::ConnectionLost, (false, false)),
        (
            ConfigFleetDeliverError::Protocol("unknown variant `future_state`".into()),
            (true, true),
        ),
    ];
    for (error, (timer_retry, change_retry)) in errors {
        *daemon.error.lock().unwrap() = Some(error);
        let settings = scan();
        let mut attempt = SettingsAttempt::new(&settings);
        let result = carrier.deliver_settings(&lease, settings).await;
        assert!(result.is_err());
        attempt.finished(&result, Duration::from_secs(600));
        assert!(!attempt.due(&unchanged));
        assert_eq!(attempt.due(&new_heads), change_retry);
        assert_eq!(attempt.due(&new_keys), change_retry);
        assert_eq!(attempt.deadline().is_some(), timer_retry);
        tokio::time::advance(Duration::from_secs(600)).await;
        assert_eq!(attempt.due(&unchanged), timer_retry);
        assert!(carrier.store.fleet_publications(FLEET).unwrap().is_empty());
        assert!(carrier
            .store
            .fleet_answer(FLEET, &lookup.id, &lookup.digest)
            .unwrap()
            .is_none());
    }
}

#[tokio::test]
async fn fleet_carrier_settings_reject_entire_batch_for_unexpected_or_duplicate_id() {
    let daemon = Arc::new(Daemon::new(&[FLEET_DELIVER_OP]));
    let (fixture, device) = fixture(daemon.clone());
    let (first, first_lookup) = setting(&device, 1, 1);
    let (second, second_lookup) = setting(&device, 2, 2);
    let entries = [first, second];
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    for bad_id in [&first_lookup.id, "ffffffffffffffffffffffffffffffff"] {
        *daemon.reply.lock().unwrap() = Some(FleetDeliverResponse::new(vec![
            FleetDeliverResult::new(&first_lookup.id, FleetRecordState::Applied, None),
            FleetDeliverResult::new(bad_id, FleetRecordState::Applied, None),
        ]));
        let cut = carrier
            .scan(&lease, &Guards::default(), &entries, &[])
            .unwrap();
        assert_eq!(
            carrier.deliver_settings(&lease, cut.settings).await,
            Err(DeliveryError::UnknownOutcome(
                "unexpected fleet settings reply id".into()
            ))
        );
        assert!(carrier.store.fleet_publications(FLEET).unwrap().is_empty());
        for lookup in [&first_lookup, &second_lookup] {
            assert!(carrier
                .store
                .fleet_answer(FLEET, &lookup.id, &lookup.digest)
                .unwrap()
                .is_none());
        }
    }
    assert_eq!(daemon.calls.lock().unwrap().len(), 2);
}

/// One answer that can't be used costs neither the others of its reply nor the next batch.
/// The attempt still counts as unknown, so it's repeated.
#[tokio::test]
async fn fleet_carrier_settings_one_unusable_answer_costs_only_itself() {
    let daemon = Arc::new(Daemon::new(&[FLEET_DELIVER_OP]));
    let (fixture, device) = fixture(daemon.clone());
    let (entries, lookups): (Vec<_>, Vec<_>) = (1..=65).map(|id| setting(&device, id, id)).unzip();
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    let deliver = |entries: &[BucketEntry]| {
        let cut = carrier.scan(&lease, &Guards::default(), entries, &[]);
        carrier.deliver_settings(&lease, cut.unwrap().settings)
    };
    let is_answered = |lookup: &Lookup| {
        let store = &carrier.store;
        let answer = store.fleet_answer(FLEET, &lookup.id, &lookup.digest);
        answer.unwrap().is_some()
    };

    let applied =
        |lookup: &Lookup| FleetDeliverResult::new(&lookup.id, FleetRecordState::Applied, None);
    let unusable = FleetDeliverResult::new(
        &lookups[1].id,
        FleetRecordState::Superseded,
        Some("value_invalid".into()),
    );
    daemon.reply_once(FleetDeliverResponse::new(vec![
        applied(&lookups[0]),
        unusable,
        applied(&lookups[2]),
    ]));
    let unknown = |detail: &str| Err(DeliveryError::UnknownOutcome(detail.into()));
    let invalid = records::Refusal::RecordInvalid.to_string();
    assert_eq!(deliver(&entries[..3]).await, unknown(&invalid));
    assert_eq!(
        lookups[..3].iter().map(is_answered).collect::<Vec<_>>(),
        [true, false, true]
    );

    // The protocol crate can't read the reply to the first batch at all.
    *daemon.error.lock().unwrap() = Some(ConfigFleetDeliverError::Protocol(
        "unknown variant `future_state`".into(),
    ));
    daemon.take_requests();
    assert_eq!(
        deliver(&entries).await,
        unknown("invalid fleet settings reply")
    );
    assert_eq!(daemon.take_requests().len(), 2);
    assert!(!is_answered(&lookups[3]), "its reply was unreadable");
    assert!(is_answered(&lookups[64]), "it was in the next batch");
}

#[tokio::test]
async fn fleet_carrier_settings_superseded_rejects_reasons_other_than_generation_conflict() {
    let daemon = Arc::new(Daemon::new(&[FLEET_DELIVER_OP]));
    let (fixture, device) = fixture(daemon.clone());
    let (entry, lookup) = setting(&device, 1, 1);
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    daemon.verdict(FleetRecordState::Superseded, Some("value_invalid"));
    let cut = carrier
        .scan(&lease, &Guards::default(), &[entry], &[])
        .unwrap();
    assert_eq!(
        carrier.deliver_settings(&lease, cut.settings).await,
        Err(DeliveryError::UnknownOutcome(
            records::Refusal::RecordInvalid.to_string()
        ))
    );
    assert!(carrier.store.fleet_publications(FLEET).unwrap().is_empty());
    assert!(carrier
        .store
        .fleet_answer(FLEET, &lookup.id, &lookup.digest)
        .unwrap()
        .is_none());
    assert_eq!(daemon.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn fleet_carrier_settings_only_publish_changed_verdicts_at_higher_revisions() {
    let daemon = Arc::new(Daemon::new(&[FLEET_DELIVER_OP]));
    let (fixture, device) = fixture(daemon.clone());
    let (entry, lookup) = setting(&device, 1, 1);
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    let key = SigningKey::from_bytes(&[22; 32]);
    install_self_key(carrier, &key);
    let signer = MemorySigner(key);
    let result_keys = carrier.book().unwrap();
    let result_context = records::result::ResultContext {
        fleet_id: FLEET,
        machine_id: SELF,
        expected_guard: ISSUER_SUBC,
        now_ms: fed_core::time::now_ms().saturating_add(1000),
        keys: &result_keys.results(),
        record_id: &lookup.id,
        record_digest: &lookup.digest,
    };
    let slot = records::result_key(&lookup.id, SELF).unwrap();
    let cases = [
        (
            FleetRecordState::AppliedOverridden,
            "applied_overridden",
            None,
        ),
        (
            FleetRecordState::Waiting,
            "waiting",
            Some("guard_unavailable"),
        ),
        (
            FleetRecordState::Refused,
            "refused",
            Some("new_schema_reason"),
        ),
        (
            FleetRecordState::Refused,
            "refused",
            Some("different_schema_reason"),
        ),
        (FleetRecordState::Superseded, "superseded", None),
        (
            FleetRecordState::Superseded,
            "superseded",
            Some("generation_conflict"),
        ),
    ];
    let mut slot_revision = 0;
    for (n, (verdict, state, reason)) in cases.into_iter().enumerate() {
        daemon.verdict(verdict, reason);
        sweep(&fixture, std::slice::from_ref(&entry)).await;
        let outbox = carrier.store.fleet_publications(FLEET).unwrap();
        assert_eq!(outbox.len(), 1);
        let seq = carrier.store.fleet_answer_seq(FLEET, &lookup.id).unwrap();
        assert!(seq.is_none());
        carrier
            .publish_one(&lease, fixture.bucket.as_ref(), &signer, &outbox[0])
            .await
            .unwrap();
        let published = fixture
            .bucket
            .get(FLEET, Bucket::Results, &slot)
            .await
            .unwrap()
            .unwrap();
        assert!(published.revision > slot_revision);
        slot_revision = published.revision;
        let signed = published.bytes.unwrap();
        let result = records::result::verify(&signed, &result_context).unwrap();
        assert_eq!(result.revision, n as u64 + 1);
        assert_eq!(result.guard, ISSUER_SUBC);
        assert_eq!(result.superseded_by, None);
        let status = target(carrier, &lease, &lookup);
        assert_eq!(status["state"], state);
        assert_eq!(status.get("reason").and_then(Value::as_str), reason);
        assert!(!status.as_object().unwrap().contains_key("superseded_by"));
        assert_eq!(status["revision"], result.revision);
        // The published row now has metadata that was not in the daemon's
        // reply. Repeating the verdict must not enqueue it again.
        sweep(&fixture, std::slice::from_ref(&entry)).await;
        assert!(carrier.store.fleet_publications(FLEET).unwrap().is_empty());
        let still_published = fixture
            .bucket
            .get(FLEET, Bucket::Results, &slot)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(still_published.revision, slot_revision);
        assert_eq!(still_published.bytes.as_deref(), Some(signed.as_slice()));
    }
}

#[tokio::test]
async fn fleet_carrier_settings_fleet_change_fences_late_reply_and_remaining_batches() {
    let daemon = Arc::new(Daemon::new(&[FLEET_DELIVER_OP]));
    let (fixture, device) = fixture(daemon.clone());
    let lease = fixture.carrier.active().unwrap();
    let (entries, lookups): (Vec<_>, Vec<_>) = (1..=65).map(|id| setting(&device, id, id)).unzip();
    let carrier = fixture.carrier.clone();
    *daemon.before_reply.lock().unwrap() = Some(Box::new(move || {
        carrier.set_fleet(Ok(Some("new-fleet".into())));
    }));
    let carrier = &fixture.carrier;
    let cut = carrier
        .scan(&lease, &Guards::default(), &entries, &[])
        .unwrap();
    assert!(carrier
        .deliver_settings(&lease, cut.settings)
        .await
        .is_err());
    assert_eq!(carrier.active().unwrap().id, "new-fleet");
    assert_eq!(daemon.calls.lock().unwrap().len(), 1);
    assert!(carrier
        .store
        .fleet_publications("new-fleet")
        .unwrap()
        .is_empty());
    assert!(carrier.store.fleet_publications(FLEET).unwrap().is_empty());
    assert!(carrier
        .store
        .fleet_answer(FLEET, &lookups[0].id, &lookups[0].digest)
        .unwrap()
        .is_none());
}

fn write_setting(fixture: &Fixture, entry: BucketEntry, expected: Option<u64>) {
    fixture
        .bucket
        .write(
            FLEET,
            Bucket::Records,
            &entry.key,
            entry.bytes.unwrap(),
            expected,
        )
        .unwrap();
}

#[tokio::test]
async fn fleet_carrier_settings_refresh_heads_on_change_and_new_cut_and_clear_on_empty_fleet() {
    let daemon = Arc::new(Daemon::new(&[FLEET_DELIVER_OP]));
    let (fixture, device) = fixture(daemon.clone());
    fixture.guards.send_replace(Guards::default());
    let (initial, _) = setting(&device, 1, 1);
    write_setting(&fixture, initial, None);
    let carrier = fixture.carrier.clone();
    let writer = tokio::spawn(async move { carrier.drive_records().await });
    daemon.wait_calls(1).await;
    let (next, _) = setting(&device, 2, 1);
    let mut next_record: Value = serde_json::from_slice(next.bytes.as_ref().unwrap()).unwrap();
    next_record
        .as_object_mut()
        .unwrap()
        .remove("payload")
        .unwrap();
    write_setting(&fixture, next, Some(1));
    daemon.wait_calls(2).await;
    fixture.carrier.daemon_reconnected();
    daemon.wait_calls(3).await;
    fixture.carrier.set_fleet(Ok(Some("empty-fleet".into())));
    daemon.wait_calls(4).await;
    writer.abort();
    assert!(writer.await.unwrap_err().is_cancelled());
    let calls = daemon.calls.lock().unwrap();
    assert_eq!(calls.len(), 4);
    for call in &calls[1..3] {
        assert_eq!(call.fleet_id, FLEET);
        assert_eq!(call.records.len(), 1);
        let detached: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(&call.records[0].container_b64url)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(detached, next_record);
    }
    assert_eq!(calls[3].fleet_id, "empty-fleet");
    assert!(calls[3].records.is_empty());
    assert_eq!(
        *daemon.held.lock().unwrap(),
        Some(("empty-fleet".into(), false))
    );
}

#[tokio::test]
async fn fleet_carrier_settings_failed_hub_read_is_not_an_empty_fleet() {
    let daemon = Arc::new(Daemon::new(&[FLEET_DELIVER_OP]));
    let (fixture, _) = fixture(daemon.clone());
    *daemon.held.lock().unwrap() = Some(("old-fleet".into(), true));
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    let empty_cut = carrier.scan(&lease, &Guards::default(), &[], &[]).unwrap();
    fixture.bucket.down.store(true, Ordering::Relaxed);
    assert_eq!(
        carrier.deliver_settings(&lease, empty_cut.settings).await,
        Err(DeliveryError::Local("hub unavailable".into()))
    );
    assert!(daemon.calls.lock().unwrap().is_empty());
    assert_eq!(
        *daemon.held.lock().unwrap(),
        Some(("old-fleet".into(), true))
    );
}

/// One slow answer from the daemon must not stop settings delivery until the
/// hub connection is next opened again, which can be days away.
#[tokio::test(start_paused = true)]
async fn fleet_carrier_settings_resume_after_a_reply_that_came_too_late() {
    let daemon = Arc::new(Daemon::new(&[FLEET_DELIVER_OP]));
    let (fixture, device) = fixture(daemon.clone());
    let (first, first_lookup) = setting(&device, 1, 1);
    write_setting(&fixture, first, None);
    *daemon.slow.lock().unwrap() = Some(CALL_TIMEOUT + Duration::from_secs(1));
    let carrier = fixture.carrier.clone();
    let task = tokio::spawn(async move { carrier.drive_records().await });
    let answered = |lookup: &Lookup| {
        fixture
            .carrier
            .store
            .fleet_answer(FLEET, &lookup.id, &lookup.digest)
            .unwrap()
            .is_some()
    };
    tokio::time::sleep(Duration::from_secs(120)).await;
    let attempts = daemon.late.load(Ordering::SeqCst);
    assert!(
        (3..=6).contains(&attempts),
        "a late reply is retried with a growing wait, not {attempts} times"
    );
    assert!(!answered(&first_lookup));

    // A setting changed while the daemon was slow goes out at once.
    *daemon.slow.lock().unwrap() = None;
    let (second, second_lookup) = setting(&device, 2, 2);
    write_setting(&fixture, second, None);
    tokio::time::timeout(Duration::from_secs(30), async {
        while !(answered(&first_lookup) && answered(&second_lookup)) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("both settings are delivered");
    task.abort();
}

/// The answer arrives after the setting has left the hub. Without its
/// container's row, nothing would ever delete that answer.
#[tokio::test(start_paused = true)]
async fn fleet_carrier_setting_replaced_during_its_delivery_keeps_its_row() {
    let daemon = Arc::new(Daemon::new(&[FLEET_DELIVER_OP]));
    let (fixture, device) = fixture(daemon.clone());
    write_setting(&fixture, setting(&device, 1, 1).0, None);
    *daemon.slow.lock().unwrap() = Some(Duration::from_secs(2));
    let carrier = fixture.carrier.clone();
    let task = tokio::spawn(async move { carrier.drive_records().await });
    tokio::time::timeout(Duration::from_secs(30), async {
        while daemon.late.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the first setting is on its way");
    write_setting(&fixture, setting(&device, 2, 1).0, Some(1));
    daemon.wait_calls(2).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(fixture.carrier.store.fleet_row_counts().unwrap(), (2, 2));
    task.abort();
}

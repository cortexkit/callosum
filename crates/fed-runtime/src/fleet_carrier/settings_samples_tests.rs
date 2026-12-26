use std::path::Path;

use subc_control::config::ConfigFleetPlan;
use subc_protocol::{
    fleet_settings::{
        FleetDeliverRecord, FleetDeliverRequest, FleetDeliverResponse, FLEET_DELIVER_OP,
    },
    session::ModuleControlRequestFromModule,
};

use super::{settings_tests::Daemon, *};

fn sample(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fed-module/tests/fixtures/subc-config-settings-v1-v1.30")
        .join(name);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn deliver_wire(request: FleetDeliverRequest) -> Vec<u8> {
    serde_json::to_vec(&ModuleControlRequestFromModule::FleetDeliver(request)).unwrap()
}

fn inline(detached: &[u8], encoded_payload: &str) -> Vec<u8> {
    // The bucket carries the same signed container with the value embedded.
    let mut entry = detached.strip_suffix(b"}").unwrap().to_vec();
    entry.extend_from_slice(b",\"payload\":");
    entry.extend(serde_json::to_vec(encoded_payload).unwrap());
    entry.push(b'}');
    entry
}

async fn replay_deliver(name: &str, drop_removed: bool) {
    let sample = sample(name);
    let ModuleControlRequestFromModule::FleetDeliver(mut request) =
        serde_json::from_value(sample["request"].clone()).unwrap()
    else {
        panic!("expected a fleet delivery request")
    };
    let reply: FleetDeliverResponse = serde_json::from_value(sample["reply"].clone()).unwrap();
    assert_eq!(serde_json::to_value(&reply).unwrap(), sample["reply"]);
    let daemon = Arc::new(Daemon::new(&[FLEET_DELIVER_OP]));
    let mut fixture = Fixture::with_ids(&request.fleet_id, SELF, ISSUER);
    Arc::get_mut(&mut fixture.carrier).unwrap().settings_daemon = Some(daemon.clone());
    let keys = FleetKeyBook {
        devices: request
            .devices
            .iter()
            .map(|device| {
                (
                    device.fingerprint.clone(),
                    DeviceKey {
                        public_key: URL_SAFE_NO_PAD.decode(&device.key_b64url).unwrap(),
                        registered_at_ms: device.registered_at_ms,
                        removed_after: device.removed_after_ms,
                    },
                )
            })
            .collect(),
        ..FleetKeyBook::default()
    };
    let mut lookups = BTreeMap::new();
    let entries: Vec<_> = request
        .records
        .iter()
        .map(|record| {
            let detached = URL_SAFE_NO_PAD.decode(&record.container_b64url).unwrap();
            let parsed = protocol::decode_record(&detached).unwrap();
            let meta = Meta::from_record(&parsed).unwrap();
            assert_eq!(meta.issuer, "subc");
            let digest = fingerprint(&parsed.canonical_bytes().unwrap());
            if name == "fleet-deliver-applied.json" {
                assert_eq!(meta.id, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
                // The earlier release hashed a machine id as issuer instead of `subc`.
                assert_eq!(
                    digest,
                    "82f2a584417fccf66b0ec6512b92a3915e9e8ae18c25d3e13aab2f6c2d902aa7"
                );
            }
            lookups.insert(meta.id.to_owned(), digest);
            BucketEntry {
                key: records::bucket_key(&parsed).unwrap(),
                revision: 1,
                bytes: Some(inline(&detached, &record.payload_b64url)),
            }
        })
        .collect();
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    let sweep = carrier
        .scan_with_book(&lease, &Guards::default(), &entries, &[], &keys)
        .unwrap();
    assert!(sweep.deliveries.is_empty());
    assert!(sweep.blocked.is_empty());
    if drop_removed {
        // The daemon vector feeds a removed signer straight to the daemon.
        // The carrier rejects the same signature before making a delivery.
        assert!(sweep.settings.heads.is_empty());
        assert_eq!(reply.results.len(), 1);
        assert_eq!(
            super::super::settings::result_state(reply.results[0].state).unwrap(),
            State::Refused
        );
        assert_eq!(reply.results[0].reason.as_deref(), Some("signer_removed"));
        let context = Context {
            expected_kinds: PERMISSIONS,
            fleet_id: &lease.id,
            machine_id: SELF,
            now_ms: fed_core::time::now_ms(),
            keys: &keys.records(),
            first_apply: false,
        };
        assert_eq!(
            prefilter(entries[0].bytes.as_deref().unwrap(), context).0,
            Decision::Drop(records::Refusal::SignerRemoved)
        );
        assert!(carrier
            .store
            .fleet_publications(&lease.id)
            .unwrap()
            .is_empty());
        assert!(daemon.take_requests().is_empty());
        return;
    }
    assert_eq!(sweep.settings.heads.len(), request.records.len());
    daemon.reply_once(reply.clone());
    carrier
        .deliver_settings(&lease, sweep.settings)
        .await
        .unwrap();
    let [actual]: [_; 1] = daemon.take_requests().try_into().unwrap();
    // The key list is a set. Compare the full request bytes after ordering the
    // sample's devices the way the local key book does.
    request
        .devices
        .sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    assert_eq!(deliver_wire(actual), deliver_wire(request));
    assert_eq!(
        carrier.store.fleet_publications(&lease.id).unwrap().len(),
        reply.results.len()
    );
    for expected in reply.results {
        let digest = &lookups[&expected.record_id];
        let row = carrier
            .store
            .fleet_answer(&lease.id, &expected.record_id, digest)
            .unwrap()
            .unwrap();
        let Record::Result(answer) = Record::decode(&row.answer).unwrap() else {
            panic!("expected a result")
        };
        assert_eq!(answer.guard, "subc");
        assert_eq!(answer.record_digest, *digest);
        assert_eq!(
            serde_json::to_value(answer.state).unwrap(),
            serde_json::to_value(expected.state).unwrap()
        );
        assert_eq!(answer.reason, expected.reason);
    }
}

async fn replay_plan(name: &str) {
    let sample = sample(name);
    assert_eq!(sample["request"]["op"], "config.plan");
    assert_eq!(sample["request"]["edits"][0]["layer"], "fleet");
    let plan = ConfigFleetPlan::from_reply(&serde_json::to_vec(&sample["reply"]).unwrap()).unwrap();
    let canonical = URL_SAFE_NO_PAD.decode(&plan.record_b64url).unwrap();
    let payload = URL_SAFE_NO_PAD.decode(&plan.payload_b64url).unwrap();
    let record = Record::decode(&canonical).unwrap();
    let Record::Setting(setting) = &record else {
        panic!("expected a planned setting")
    };
    assert_eq!(setting.issuer, "subc");
    assert_eq!(record.canonical_bytes().unwrap(), canonical);
    assert_eq!(
        serde_json::from_slice::<Value>(&canonical).unwrap(),
        plan.record
    );
    assert_eq!(setting.value_digest, fingerprint(&payload));
    let daemon = Arc::new(Daemon::new(&[FLEET_DELIVER_OP]));
    let mut fixture = Fixture::with_ids(&setting.fleet_id, SELF, ISSUER);
    Arc::get_mut(&mut fixture.carrier).unwrap().settings_daemon = Some(daemon.clone());
    // Plans are unsigned. The approving device signs the planned bytes before
    // the carrier can see the record; use a fixed test device for that step.
    let device = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
    let point = device.verifying_key().to_encoded_point(false);
    let signer = Signer::Device {
        fingerprint: fingerprint(point.as_bytes()),
    };
    let signature: p256::ecdsa::Signature = device.sign(&records::signing_input(&record, &signer));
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
    let signed = records::encode_container(
        &record,
        &signer,
        signature.to_der().as_bytes(),
        Some(&payload),
    )
    .unwrap();
    let detached =
        records::encode_container(&record, &signer, signature.to_der().as_bytes(), None).unwrap();
    let key = records::bucket_key(&record).unwrap();
    assert_eq!(key, format!("setting.{}", plan.subject_key));
    settings_tests::sweep(
        &fixture,
        &[BucketEntry {
            key,
            revision: 1,
            bytes: Some(signed),
        }],
    )
    .await;
    let [actual]: [_; 1] = daemon.take_requests().try_into().unwrap();
    assert_eq!(actual.fleet_id, setting.fleet_id);
    assert_eq!(
        actual.records,
        [FleetDeliverRecord {
            container_b64url: URL_SAFE_NO_PAD.encode(detached),
            payload_b64url: plan.payload_b64url,
        }]
    );
    let answer = fixture
        .carrier
        .store
        .fleet_answer(&setting.fleet_id, &setting.id, &fingerprint(&canonical))
        .unwrap()
        .unwrap();
    let Record::Result(answer) = Record::decode(&answer.answer).unwrap() else {
        panic!("expected a result")
    };
    assert_eq!(answer.guard, "subc");
    assert_eq!(answer.state, State::Applied);
}

macro_rules! replay_cases {
    ($($test:ident: $run:ident($($arg:expr),+);)+) => {$(
        #[tokio::test]
        async fn $test() {
            $run($($arg),+).await;
        }
    )+};
}

replay_cases! {
    tagged_deliver_applied: replay_deliver("fleet-deliver-applied.json", false);
    tagged_deliver_clear: replay_deliver("fleet-deliver-clear.json", false);
    tagged_deliver_module_missing: replay_deliver("fleet-deliver-module-missing.json", false);
    tagged_deliver_overridden: replay_deliver("fleet-deliver-overridden.json", false);
    tagged_deliver_removed_signer: replay_deliver("fleet-deliver-removed-signer.json", true);
    tagged_deliver_stale_generation: replay_deliver("fleet-deliver-stale-generation.json", false);
    tagged_deliver_unmarked_subject: replay_deliver("fleet-deliver-unmarked-subject.json", false);
    tagged_plan: replay_plan("fleet-plan.json");
    tagged_plan_bound_lower: replay_plan("fleet-bound-h-fleet-lower-plan.json");
    tagged_plan_bound_raise: replay_plan("fleet-bound-i-fleet-raise-plan.json");
}

use std::{convert::Infallible, path::PathBuf};

use fed_core::{
    frame::{HelloAnnouncement, HubPin, KeyRecord, VersionedKey},
    identity::{DeviceKeypair, PublicKey},
    profile::Profile,
};
use serde_json::value::RawValue;
use subc_client_rs::{
    test_support::ModuleHarness, HandlerOutcome, ModuleHandler, RequestCtx, RouteBindRequest,
    RouteHandle,
};
use subc_protocol::{BindIdentity, FrameType, MachineId, Principal, RouteTarget};
use tokio::time::timeout;

use super::super::{guard_registry, CatalogEntry, CatalogState, GRANT, REVOKE, ROLE};
use super::*;
use crate::{
    approval_public_key::ApprovalKey,
    runtime::{build_runtimes_with_control, Shared, FLEET_RECORD_KIND},
    store::{
        rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
        RdvPairingConfirmationOutcome,
    },
    subc::{LocalManagementCall, VAULT_MODULE_ID},
};
use records::{Cancel, Computers, Grant, Revoke, Setting, SettingSubject};

const KEYLESS: &str = "0000000000000000000000000000000d";
/// The key byte of the paired computer that announces a fleet-record key.
pub(super) const PAIRED_PEER: u8 = 2;
const TIME: u64 = 1_700_000_000_000;
const RESULT_TIME: u64 = TIME + 12;
const HANG_GUARD: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct Members(Mutex<Option<membership::HubMembers>>);

impl Members {
    pub(super) fn set(&self, members: membership::HubMembers) {
        *self.0.lock().unwrap() = Some(members);
    }
}

#[async_trait::async_trait]
impl membership::HubMembersSource for Members {
    async fn read_hub_members(&self) -> Result<membership::HubMembers, String> {
        self.0
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| "unavailable".into())
    }
}

/// Pair a computer the way a person does, and record the key it announces.
pub(super) fn pair_computer(
    store: &FedStore,
    path: &std::path::Path,
    id: &str,
    byte: u8,
    fleet_key: Option<[u8; 32]>,
) -> PublicKey {
    let peer = PublicKey::try_from_bytes([byte; 32]).unwrap();
    let machine = MachineId::parse(id).unwrap();
    rdv_cli_begin_pairing_ceremony_for_machine(path, peer, i64::MAX as u64, Some(&machine))
        .unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(path, peer, Some(&machine), "computer")
            .unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    if let Some(key) = fleet_key {
        let key_record = KeyRecord::new([(
            FLEET_RECORD_KIND.into(),
            VersionedKey::new(hex::encode(key), 1),
        )])
        .unwrap();
        store
            .record_session_facts(
                peer,
                store.roster_ceremony_counter(peer).unwrap().unwrap(),
                fed_store::store::HubHelloAttempt {
                    role_revision: 0,
                    pairing: Some(store.roster_ceremony_counter(peer).unwrap().unwrap()),
                },
                &HelloAnnouncement {
                    key_record: Some(key_record),
                    ..Default::default()
                },
                TIME,
            )
            .unwrap();
    }
    peer
}

pub(super) fn configure_carrier(
    fixture: &mut Fixture,
    paired: &str,
    peer_key: [u8; 32],
    members: Arc<Members>,
) -> String {
    let path = fixture._dir.join("store.db");
    let store = &fixture.carrier.store;
    let mut secret = [0x21; 65];
    secret[0] = 1;
    let local = Arc::new(DeviceKeypair::from_secret_bytes(&secret).unwrap());
    store.record_public_key(local.public(), None).unwrap();
    let peers =
        [(paired, PAIRED_PEER, Some(peer_key)), (KEYLESS, 3, None)].map(|(id, byte, key)| {
            let peer = pair_computer(store, &path, id, byte, key);
            json!({"name": id, "public_key_hex": peer.to_hex(),
            "bind_identity": {"project_root": ".", "session": "fleet-record-status"}})
        });
    let profile = Profile::parse(
        &json!({"device_key_path": "unused", "peers": peers}).to_string(),
        local.public(),
    )
    .unwrap();
    let fingerprint = local.public().fingerprint();
    let spki = "ab".repeat(32);
    assert!(store
        .hub_set(Some(&fingerprint), &fingerprint, None)
        .unwrap());
    assert!(store
        .hub_update_local_pin(
            &fingerprint,
            Some(HubPin {
                spki_sha256: spki.clone(),
                leaf_port: 9000
            }),
        )
        .unwrap());
    let shared = Shared::for_test(local, profile, store.clone(), &fixture._dir);
    let (_, _, runtime) = build_runtimes_with_control(Arc::new(shared));
    let carrier = Arc::get_mut(&mut fixture.carrier).unwrap();
    carrier.runtime = Some(runtime);
    carrier.membership = membership::Membership::new(members, watch::channel(None).1);
    spki
}

pub(super) fn list(ids: &[&str]) -> Computers {
    Computers::Listed(ids.iter().map(|id| (*id).into()).collect())
}

fn lookup(record: &Record) -> Value {
    json!({"id": Meta::from_record(record).unwrap().id,
        "digest": fingerprint(&record.canonical_bytes().unwrap())})
}

fn request(method: &str, records: Vec<Value>) -> Value {
    json!({"method": method, "params": {"records": records}})
}

pub(super) const PAYLOAD: &[u8] = br#"{"fixture":true}"#;

pub(super) fn grant(id: u8, ids: &[&str], issuer: &str) -> Record {
    Record::Grant(Grant {
        id: format!("{id:032x}"),
        fleet_id: FLEET.into(),
        issuer: issuer.into(),
        computers: list(ids),
        payload_digest: fingerprint(PAYLOAD),
        issued_at_ms: TIME,
        deliver_until_ms: TIME + 60_000,
    })
}

pub(super) fn revoke(id: u8, scope: Computers, grant_id: &str) -> Record {
    Record::Revoke(Revoke {
        id: format!("{id:032x}"),
        fleet_id: FLEET.into(),
        issuer: ISSUER.into(),
        computers: scope,
        cancels: vec![Cancel::Grant {
            grant_id: grant_id.into(),
            row_key: None,
            action_id: None,
        }],
        issued_at_ms: TIME,
    })
}

pub(super) fn stage_record(fixture: &Fixture, record: &Record, key: &p256::ecdsa::SigningKey) {
    let point = key.verifying_key().to_encoded_point(false);
    let signer = Signer::Device {
        fingerprint: fingerprint(point.as_bytes()),
    };
    let digest_input = records::signing_input(record, &signer);
    let signature: p256::ecdsa::Signature = key.sign(&digest_input);
    let payload = matches!(
        record,
        Record::Grant(_) | Record::Setting(_) | Record::Deny(_)
    )
    .then_some(PAYLOAD);
    let bytes =
        records::encode_container(record, &signer, signature.to_der().as_bytes(), payload).unwrap();
    fixture
        .bucket
        .write(
            FLEET,
            Bucket::Records,
            &records::bucket_key(record).unwrap(),
            bytes,
            None,
        )
        .unwrap();
}

pub(super) fn stage_result(
    fixture: &Fixture,
    key: &SigningKey,
    record: &Record,
    state: State,
    extra: Option<&str>,
) {
    let meta = Meta::from_record(record).unwrap();
    let answer = ResultRecord {
        fleet_id: FLEET.into(),
        record_id: meta.id.into(),
        record_digest: fingerprint(&record.canonical_bytes().unwrap()),
        machine_id: OTHER.into(),
        guard: meta.issuer.into(),
        state,
        reason: extra.filter(|_| state == State::Refused).map(str::to_owned),
        superseded_by: extra
            .filter(|_| state == State::Superseded)
            .map(str::to_owned),
        revision: 7,
        at_ms: RESULT_TIME,
    };
    let bytes = answer
        .sign_with(|input| Ok::<_, Infallible>(key.sign(input).to_bytes()))
        .unwrap();
    fixture
        .bucket
        .write(
            FLEET,
            Bucket::Results,
            &records::result_key(meta.id, OTHER).unwrap(),
            bytes,
            None,
        )
        .unwrap();
}

struct ManagementHandler(Arc<FleetCarrier>, Principal, Option<GuardRoute>);

#[async_trait::async_trait]
impl ModuleHandler for ManagementHandler {
    async fn handle(&self, ctx: RequestCtx, bytes: Vec<u8>) -> HandlerOutcome {
        let request: Value = serde_json::from_slice(&bytes).unwrap();
        let method = request["method"].as_str().unwrap();
        super::handle_registered(
            Some(&self.0),
            Some(&self.1),
            self.2.as_ref(),
            method,
            &bytes,
            &ctx,
        )
        .await
    }
}

pub(super) struct Client {
    pub(super) module: ModuleHarness,
    route: RouteHandle,
    pub(super) caller: &'static str,
}

impl Client {
    pub(super) async fn new(fixture: &Fixture, caller: &'static str) -> Self {
        Self::with_guard_route(fixture, caller, None).await
    }

    pub(super) async fn with_guard_route(
        fixture: &Fixture,
        caller: &'static str,
        proof: Option<GuardRoute>,
    ) -> Self {
        let principal = match caller.strip_prefix("reserved:") {
            Some(id) => Principal::Reserved {
                module_id: id.into(),
            },
            None => {
                assert_eq!(caller, "direct");
                Principal::Direct
            }
        };
        let mut module = ModuleHarness::start(
            |_| ManagementHandler(fixture.carrier.clone(), principal, proof),
            Vec::new(),
        )
        .await;
        let route = module
            .bind_route(RouteBindRequest::new(
                RouteHandle::detached(7, 3),
                RouteTarget::ManagementSurface {
                    module_id: "callosum".into(),
                },
                BindIdentity::new("test", "fleet-record-status"),
            ))
            .await;
        Self {
            module,
            route,
            caller,
        }
    }

    pub(super) async fn send(&mut self, request: &Value) -> u64 {
        self.module
            .send_request(self.route, serde_json::to_vec(request).unwrap())
            .await
    }

    pub(super) async fn reply(&mut self, request: &Value, ty: FrameType) -> Value {
        let corr = self.send(request).await;
        self.read_reply(corr, request, ty).await
    }

    pub(super) async fn read_reply(&mut self, corr: u64, request: &Value, ty: FrameType) -> Value {
        let frame = timeout(HANG_GUARD, self.module.read_reply(self.route, corr))
            .await
            .unwrap();
        assert_eq!(
            frame.header.ty,
            ty,
            "request {request}, reply: {}",
            String::from_utf8_lossy(&frame.body)
        );
        serde_json::from_slice(&frame.body).unwrap()
    }

    pub(super) async fn notice(&mut self, corr: u64) -> Value {
        let frame = timeout(HANG_GUARD, async {
            loop {
                let frame = self.module.next_frame().await.unwrap();
                if frame.header.channel == self.route.channel && frame.header.corr == corr {
                    break frame;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(frame.header.ty, FrameType::StreamData);
        serde_json::from_slice(&frame.body).unwrap()
    }

    pub(super) async fn status_case(&mut self, name: &str, record: &Record) -> Value {
        let request = request(STATUS, vec![lookup(record)]);
        let reply = self.reply(&request, FrameType::Response).await;
        json!({"name":name,"caller":self.caller,"request":request,"reply":reply})
    }

    pub(super) async fn refusal(&mut self, name: &str, request: Value, code: &str) -> Value {
        let error = self.reply(&request, FrameType::Error).await;
        assert_eq!(error["code"], code);
        json!({"name":name,"caller":self.caller,"request":request,"error":error})
    }
}

pub(super) fn assert_target(
    case: &Value,
    index: usize,
    machine: &str,
    state: &str,
    reason: Option<&str>,
) {
    let target = &case["reply"]["records"][0]["targets"][index];
    assert_eq!(target["machine_id"], machine, "{}", case["name"]);
    assert_eq!(target["state"], state, "{}", case["name"]);
    assert_eq!(
        target.get("reason").map(|r| r.as_str().unwrap()),
        reason,
        "{}",
        case["name"]
    );
}

async fn fleet_record_status_samples(with_publications: bool) -> Value {
    let mut fixture = Fixture::new();
    let members = Arc::new(Members::default());
    let peer = SigningKey::from_bytes(&[33; 32]);
    let peer_key = peer.verifying_key().to_bytes();
    let spki = configure_carrier(&mut fixture, OTHER, peer_key, members.clone());
    Arc::get_mut(&mut fixture.carrier).unwrap().report_time = || RESULT_TIME;
    let device = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
    let unknown_signer = p256::ecdsa::SigningKey::from_slice(&[43; 32]).unwrap();
    let point = device.verifying_key().to_encoded_point(false);
    fixture
        .carrier
        .store
        .local_approval_key_register(
            None,
            ApprovalKey::parse(point.as_bytes()).unwrap(),
            || TIME - 1,
            || true,
        )
        .unwrap()
        .unwrap();

    let delivered = grant(1, &[SELF], ISSUER);
    let applied = grant(2, &[SELF, OTHER], ISSUER);
    let unconfirmed = grant(3, &[SELF, OTHER], ISSUER);
    let unpaired = grant(4, &[SELF, THIRD], ISSUER);
    let key_unknown = grant(5, &[SELF, KEYLESS], ISSUER);
    let signer_unknown = grant(6, &[SELF], ISSUER);
    let guard_unavailable = grant(7, &[SELF], "unavailable-guard");
    let refused = grant(8, &[SELF, OTHER], ISSUER);
    let superseded = Record::Setting(Setting {
        id: format!("{:032x}", 9),
        fleet_id: FLEET.into(),
        issuer: ISSUER.into(),
        subject: SettingSubject {
            guard: ISSUER.into(),
            key: "fixture-setting".into(),
        },
        value_digest: fingerprint(PAYLOAD),
        supersedes: None,
        generation: 1,
        issued_at_ms: TIME,
    });
    let grant_id = Meta::from_record(&delivered).unwrap().id;
    let removed = revoke(10, list(&[SELF, OTHER]), grant_id);
    let fleet = revoke(11, Computers::Fleet, grant_id);
    let queued_revoke = revoke(12, list(&[SELF]), grant_id);
    for record in [
        &delivered,
        &applied,
        &unconfirmed,
        &unpaired,
        &key_unknown,
        &guard_unavailable,
        &refused,
        &superseded,
        &removed,
    ] {
        stage_record(&fixture, record, &device);
    }
    stage_record(&fixture, &signer_unknown, &unknown_signer);
    let winning_setting = format!("{:032x}", 13);
    stage_result(&fixture, &peer, &applied, State::Applied, None);
    stage_result(
        &fixture,
        &peer,
        &refused,
        State::Refused,
        Some("policy_denied"),
    );
    stage_result(
        &fixture,
        &peer,
        &superseded,
        State::Superseded,
        Some(&winning_setting),
    );
    stage_result(&fixture, &peer, &removed, State::Removed, None);

    let carrier = &fixture.carrier;
    let stop = CancellationToken::new();
    let task = tokio::spawn(carrier.clone().run(stop.clone()));
    let mut cingulate = Client::new(&fixture, "reserved:cingulate").await;
    let mut direct = Client::new(&fixture, "direct").await;
    let mut guard = Client::new(&fixture, "reserved:test-guard").await;
    let mut outsider = Client::new(&fixture, "reserved:unknown-module").await;
    let mut changes = carrier.changed.subscribe();
    let guard_token = fixture.guards.borrow()[ISSUER].token();
    let delivered_lookup = lookup(&delivered);
    let delivered_digest = delivered_lookup["digest"].as_str().unwrap();
    let applied_request = request(STATUS, vec![lookup(&applied)]);
    // Wait until the guard has received the grant and the carrier has verified
    // the peer's answer, so neither bucket read can race the first sample.
    timeout(HANG_GUARD, async {
        loop {
            changes.borrow_and_update();
            let stamped = carrier
                .store
                .fleet_record_for_report(FLEET, grant_id, delivered_digest, ISSUER, &guard_token)
                .unwrap()
                .is_some();
            if stamped
                && cingulate.reply(&applied_request, FrameType::Response).await["records"][0]
                    ["targets"][1]["state"]
                    == "applied"
            {
                break;
            }
            changes.changed().await.unwrap();
        }
    })
    .await
    .expect("initial fleet records and results were not processed");

    let unknown_lookup = json!({"id":"ef".repeat(16),"digest":"ef".repeat(32)});
    let unknown = request(STATUS, vec![unknown_lookup.clone()]);
    let reply = cingulate.reply(&unknown, FrameType::Response).await;
    assert_eq!(reply["records"][0]["known"], false);
    let mut cases =
        vec![json!({"name":"unknown","caller":cingulate.caller,"request":unknown,"reply":reply})];

    let pending = cingulate.status_case("pending", &delivered).await;
    assert_target(&pending, 0, SELF, "pending", None);
    let watch_request = request(STATUS_WATCH, vec![delivered_lookup.clone()]);
    let corr = direct.send(&watch_request).await;
    let initial = direct.notice(corr).await;
    assert_eq!(initial, pending["reply"]);
    cases.push(pending);

    let report_request = json!({"method": REPORT, "params": {
        "record_id": grant_id, "record_digest": delivered_digest, "seq": 1, "state": "applied",
    }});
    assert_eq!(
        guard.reply(&report_request, FrameType::Response).await["queued"],
        true
    );
    let changed = direct.notice(corr).await;
    let queued = cingulate.status_case("queued_answer", &delivered).await;
    assert_target(&queued, 0, SELF, "queued", None);
    assert_eq!(changed, queued["reply"]);
    direct.module.cancel_request(direct.route, corr).await;
    cases.push(queued);

    for (name, record, index, machine, state, reason) in [
        ("verified_applied", &applied, 1, OTHER, "applied", None),
        ("unconfirmed", &unconfirmed, 1, OTHER, "unconfirmed", None),
        (
            "unverifiable_not_paired",
            &unpaired,
            1,
            THIRD,
            "unverifiable",
            Some("not_paired"),
        ),
        (
            "unverifiable_key_unknown",
            &key_unknown,
            1,
            KEYLESS,
            "unverifiable",
            Some("key_unknown"),
        ),
        (
            "waiting_signer_unknown",
            &signer_unknown,
            0,
            SELF,
            "waiting",
            Some("signer_unknown"),
        ),
        (
            "waiting_guard_unavailable",
            &guard_unavailable,
            0,
            SELF,
            "waiting",
            Some("guard_unavailable"),
        ),
        (
            "verified_refused",
            &refused,
            1,
            OTHER,
            "refused",
            Some("policy_denied"),
        ),
        (
            "verified_superseded",
            &superseded,
            1,
            OTHER,
            "superseded",
            None,
        ),
        ("verified_removed", &removed, 1, OTHER, "removed", None),
    ] {
        let case = cingulate.status_case(name, record).await;
        assert_target(&case, index, machine, state, reason);
        let target = &case["reply"]["records"][0]["targets"][index];
        if name.starts_with("verified_") {
            assert_eq!(target["revision"], 7);
            assert_eq!(target["result_at_ms"], RESULT_TIME);
        }
        if name == "verified_superseded" {
            assert_eq!(target["superseded_by"], winning_setting);
        }
        cases.push(case);
    }

    for record in [&fleet, &queued_revoke] {
        let request = json!({"method": REVOKE_SIGN, "params": {"record": record}});
        assert_eq!(
            guard.reply(&request, FrameType::Response).await["queued"],
            true
        );
    }
    let incomplete = cingulate.status_case("fleet_no_member_view", &fleet).await;
    assert_eq!(incomplete["reply"]["records"][0]["targets_complete"], false);
    assert_eq!(
        incomplete["reply"]["records"][0]["targets"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    cases.push(incomplete);
    let members_reply = json!({"result": {
        "installed_hub_id":spki,"stale":false,"members":[
            {"machine_id":SELF,"removed":false,"key":{"history":[]}},
            {"machine_id":OTHER,"removed":false,"key":{"pub":hex::encode(peer_key),"history":[]}},
            {"machine_id":THIRD,"removed":false,"key":{"history":[]}},
            {"machine_id":KEYLESS,"removed":false,"key":{"history":[]}},
        ],
    }});
    *members.0.lock().unwrap() =
        Some(membership::HubMembers::decode(&serde_json::to_vec(&members_reply).unwrap()).unwrap());
    carrier.membership.refresh().await;
    let complete = cingulate
        .status_case("fleet_fresh_member_view", &fleet)
        .await;
    assert_eq!(complete["reply"]["records"][0]["targets_complete"], true);
    assert_target(&complete, 1, OTHER, "unconfirmed", None);
    assert_target(&complete, 2, THIRD, "unverifiable", Some("not_paired"));
    assert_target(&complete, 3, KEYLESS, "unverifiable", Some("key_unknown"));
    cases.push(complete);
    let revoke = cingulate.status_case("queued_revoke", &queued_revoke).await;
    assert_target(&revoke, 0, SELF, "queued", None);
    cases.push(revoke);

    if with_publications {
        let signer = MemorySigner(SigningKey::from_bytes(&[40; 32]));
        install_self_key(carrier, &signer.0);
        publish_queued(&fixture, &signer, &delivered, "answer").await;
        let published = cingulate
            .status_case("local_applied_revision_1", &delivered)
            .await;
        assert_published(&published, "applied", 1, None);
        cases.push(published);

        let update = json!({"method": REPORT, "params": {
            "record_id": grant_id, "record_digest": delivered_digest, "seq": 2,
            "state": "refused", "reason": "policy_denied",
        }});
        assert_eq!(
            guard.reply(&update, FrameType::Response).await["queued"],
            true
        );
        publish_queued(&fixture, &signer, &delivered, "answer").await;
        let published = cingulate
            .status_case("local_refused_replaces_applied", &delivered)
            .await;
        assert_published(&published, "refused", 2, Some("policy_denied"));
        cases.push(published);

        publish_queued(&fixture, &signer, &queued_revoke, "revoke").await;
        let pending = cingulate
            .status_case("local_revoke_pending_after_publication", &queued_revoke)
            .await;
        assert_target(&pending, 0, SELF, "pending", None);
        cases.push(pending);
        let lookup = lookup(&queued_revoke);
        let id = lookup["id"].as_str().unwrap();
        let digest = lookup["digest"].as_str().unwrap();
        timeout(HANG_GUARD, async {
            loop {
                changes.borrow_and_update();
                if carrier
                    .store
                    .fleet_record_for_report(FLEET, id, digest, ISSUER, &guard_token)
                    .unwrap()
                    .is_some()
                {
                    break;
                }
                changes.changed().await.unwrap();
            }
        })
        .await
        .expect("published revoke was not delivered");
        let report = json!({"method": REPORT, "params": {
            "record_id": id, "record_digest": digest, "seq": 1, "state": "removed",
        }});
        assert_eq!(
            guard.reply(&report, FrameType::Response).await["queued"],
            true
        );
        let queued = cingulate
            .status_case("local_revoke_answer_queued", &queued_revoke)
            .await;
        assert_target(&queued, 0, SELF, "queued", None);
        cases.push(queued);
        publish_queued(&fixture, &signer, &queued_revoke, "answer").await;
        let published = cingulate
            .status_case("local_revoke_removed_revision_1", &queued_revoke)
            .await;
        assert_published(&published, "removed", 1, None);
        cases.push(published);
    }

    // Keep the full oversized request, using distinct otherwise valid IDs.
    let oversized = (1..=65)
        .map(|id| json!({"id":format!("{id:032x}"),"digest":unknown_lookup["digest"]}))
        .collect();
    cases.push(
        cingulate
            .refusal(
                "too_many_records",
                request(STATUS, oversized),
                "fed_bad_request",
            )
            .await,
    );
    cases.push(
        cingulate
            .refusal(
                "bad_id",
                request(
                    STATUS,
                    vec![json!({"id":"not-hex","digest":unknown_lookup["digest"]})],
                ),
                "fed_bad_request",
            )
            .await,
    );
    cases.push(
        cingulate
            .refusal(
                "bad_digest",
                request(
                    STATUS,
                    vec![json!({"id":unknown_lookup["id"],"digest":"EF".repeat(32)})],
                ),
                "fed_bad_request",
            )
            .await,
    );
    cases.push(
        outsider
            .refusal(
                "unauthorized_caller",
                request(STATUS, vec![unknown_lookup]),
                "fed_not_authorized",
            )
            .await,
    );

    cingulate.module.shutdown().await;
    direct.module.shutdown().await;
    guard.module.shutdown().await;
    outsider.module.shutdown().await;
    stop.cancel();
    timeout(HANG_GUARD, task).await.unwrap().unwrap();
    let version = if with_publications {
        "fleet-record-status-v1.1"
    } else {
        "fleet-record-status-v1"
    };
    json!({"version":version,"cases":cases,"watch":{
        "caller":direct.caller,"request":watch_request,"notices":[initial,changed],
    }})
}

#[tokio::test]
async fn fleet_record_status_vectors_match_production() {
    check_samples(false, "FLEET_RECORD_STATUS_VECTOR_OUTPUT").await;
}

#[tokio::test]
async fn fleet_carrier_status_vectors_v1_1_match_production() {
    check_samples(true, "FLEET_RECORD_STATUS_V1_1_VECTOR_OUTPUT").await;
}

#[tokio::test]
async fn fleet_carrier_status_vectors_v1_2_match_production() {
    check_status_vector_bytes(
        status_samples_with_daemon_settings("fleet-record-status-v1.2").await,
        "FLEET_RECORD_STATUS_V1_2_VECTOR_OUTPUT",
    );
}

async fn status_samples_with_daemon_settings(version: &str) -> Value {
    let mut samples = fleet_record_status_samples(true).await;
    before_guards_read_status(&mut samples);
    samples["version"] = json!(version);
    samples["cases"]
        .as_array_mut()
        .unwrap()
        .extend(daemon_setting_status_samples().await);
    samples
}

#[tokio::test]
async fn fleet_carrier_status_vectors_v1_3_match_production() {
    let mut samples = status_samples_with_daemon_settings("fleet-record-status-v1.3").await;
    samples["cases"]
        .as_array_mut()
        .unwrap()
        .extend(remote_signer_status_samples().await);
    check_status_vector_bytes(samples, "FLEET_RECORD_STATUS_V1_3_VECTOR_OUTPUT");
}

async fn remote_signer_status_samples() -> Vec<Value> {
    use super::lanes_tests::until;

    let mut fixture = Fixture::new();
    let peer = SigningKey::from_bytes(&[33; 32]);
    configure_carrier(
        &mut fixture,
        OTHER,
        peer.verifying_key().to_bytes(),
        Arc::new(Members::default()),
    );
    let device = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
    let point = device.verifying_key().to_encoded_point(false);
    let signer = fingerprint(point.as_bytes());
    fixture
        .carrier
        .store
        .local_approval_key_register(
            None,
            ApprovalKey::parse(point.as_bytes()).unwrap(),
            || TIME - 1,
            || true,
        )
        .unwrap()
        .unwrap();
    let record = grant(32, &[SELF, OTHER], ISSUER);
    stage_record(&fixture, &record, &device);

    let carrier = &fixture.carrier;
    let stop = CancellationToken::new();
    let task = tokio::spawn(carrier.clone().run(stop.clone()));
    let lookup = lookup(&record);
    let id = lookup["id"].as_str().unwrap();
    let digest = lookup["digest"].as_str().unwrap();
    until("the signed record was seen", || {
        carrier
            .store
            .fleet_record_from_bucket(FLEET, id, digest)
            .unwrap()
            .is_some()
    })
    .await;

    let mut app = Client::new(&fixture, "direct").await;
    let mut watch = Client::new(&fixture, "direct").await;
    let request = request(STATUS_WATCH, vec![lookup.clone()]);
    let watch_id = watch.send(&request).await;
    let initial = watch.notice(watch_id).await;
    let missing = app.status_case("remote_signers_not_written", &record).await;
    assert_target(&missing, 1, OTHER, "unconfirmed", None);
    assert_eq!(initial, missing["reply"]);
    let mut cases = vec![missing];
    let signers_key = format!("signers.{OTHER}");
    let known = json!({"signers":[signer]}).to_string();
    let mut revision = None;
    let empty = r#"{"signers":[]}"#;
    for (name, value, state, reason, notice) in [
        (
            "remote_signer_unknown",
            empty,
            "waiting",
            Some("signer_unknown"),
            true,
        ),
        (
            "remote_signer_now_known",
            known.as_str(),
            "unconfirmed",
            None,
            true,
        ),
        (
            "remote_signers_overflow",
            r#"{"signers":null}"#,
            "unconfirmed",
            None,
            false,
        ),
        (
            "remote_signer_unknown_again",
            empty,
            "waiting",
            Some("signer_unknown"),
            true,
        ),
        (
            "remote_signers_malformed",
            r#"{"signers":[1]}"#,
            "unconfirmed",
            None,
            true,
        ),
        (
            "remote_signers_before_confirmation",
            empty,
            "waiting",
            Some("signer_unknown"),
            true,
        ),
    ] {
        fixture
            .bucket
            .write(FLEET, Bucket::Results, &signers_key, value.into(), revision)
            .unwrap();
        revision = fixture
            .bucket
            .get(FLEET, Bucket::Results, &signers_key)
            .await
            .unwrap()
            .map(|entry| entry.revision);
        until("the signers line was seen", || {
            let link = fixture.bucket.link(FLEET);
            carrier
                .signer_lines_over(link.as_ref())
                .and_then(|lines| lines.revision(OTHER))
                == revision
        })
        .await;
        let mut case = app.status_case(name, &record).await;
        assert_target(&case, 1, OTHER, state, reason);
        case["signers_line"] = json!({"key": signers_key, "value": value});
        if notice {
            let update = watch.notice(watch_id).await;
            assert_eq!(update, case["reply"], "{name}");
            case["watch"] = json!({"request": request, "notice": update});
        }
        cases.push(case);
    }

    stage_result(&fixture, &peer, &record, State::Applied, None);
    let update = watch.notice(watch_id).await;
    let mut confirmed = app
        .status_case("remote_result_wins_over_signers", &record)
        .await;
    assert_target(&confirmed, 1, OTHER, "applied", None);
    assert_eq!(update, confirmed["reply"]);
    confirmed["watch"] = json!({"request": request, "notice": update});
    cases.push(confirmed);
    watch.module.shutdown().await;
    app.module.shutdown().await;
    stop.cancel();
    task.await.unwrap();
    cases
}

async fn daemon_setting_status_samples() -> Vec<Value> {
    use super::settings_tests::{self, Daemon};
    use subc_protocol::fleet_settings::{FleetRecordState, FLEET_DELIVER_OP};

    let daemon = Arc::new(Daemon::new(&[FLEET_DELIVER_OP]));
    let (mut fixture, device) = settings_tests::fixture(daemon.clone());
    Arc::get_mut(&mut fixture.carrier).unwrap().report_time = || RESULT_TIME;
    let mut client = Client::new(&fixture, "reserved:cingulate").await;
    let signer = MemorySigner(SigningKey::from_bytes(&[40; 32]));
    install_self_key(&fixture.carrier, &signer.0);
    let mut cases = Vec::new();
    for (i, (name, state, rendered, reason)) in [
        (
            "setting_applied",
            FleetRecordState::Applied,
            "applied",
            None,
        ),
        (
            "setting_applied_overridden",
            FleetRecordState::AppliedOverridden,
            "applied_overridden",
            None,
        ),
        (
            "setting_waiting",
            FleetRecordState::Waiting,
            "waiting",
            Some("guard_unavailable"),
        ),
        (
            "setting_refused",
            FleetRecordState::Refused,
            "refused",
            Some("value_invalid"),
        ),
        (
            "setting_superseded",
            FleetRecordState::Superseded,
            "superseded",
            None,
        ),
        (
            "setting_generation_conflict",
            FleetRecordState::Superseded,
            "superseded",
            Some("generation_conflict"),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let id = 21 + i as u32;
        let (entry, _) = settings_tests::setting(&device, id, id);
        let record = protocol::decode_record(entry.bytes.as_deref().unwrap()).unwrap();
        daemon.verdict(state, reason);
        settings_tests::sweep(&fixture, &[entry]).await;
        publish_queued(&fixture, &signer, &record, "answer").await;
        let case = client.status_case(name, &record).await;
        assert_published(&case, rendered, 1, reason);
        assert!(case["reply"]["records"][0]["targets"][0]
            .get("superseded_by")
            .is_none());
        cases.push(case);
    }
    client.module.shutdown().await;
    cases
}

async fn check_samples(with_publications: bool, output_env: &str) {
    let mut samples = fleet_record_status_samples(with_publications).await;
    before_guards_read_status(&mut samples);
    check_status_vector_bytes(samples, output_env);
}

/// Before guards could read record status, the published refusal for a caller
/// that is not Approvals or direct used the fixture's guard label. The refusal
/// now runs from a non-guard module; only the label is restored to compare
/// with the published files, which never change.
fn before_guards_read_status(samples: &mut Value) {
    for case in samples["cases"].as_array_mut().unwrap() {
        if case["name"] == "unauthorized_caller" {
            assert_eq!(case["caller"], "reserved:unknown-module");
            assert_eq!(case["error"]["code"], "fed_not_authorized");
            case["caller"] = json!("reserved:test-guard");
        }
    }
}

fn check_status_vector_bytes(samples: Value, output_env: &str) {
    let bytes = format!("{}\n", serde_json::to_string_pretty(&samples).unwrap());
    if let Some(output) = std::env::var_os(output_env) {
        let directory = PathBuf::from(output);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("cases.json"), &bytes).unwrap();
    } else {
        let published = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors")
            .join(samples["version"].as_str().unwrap())
            .join("cases.json");
        assert_eq!(std::fs::read(published).unwrap(), bytes.as_bytes());
    }
}

fn assert_published(case: &Value, state: &str, revision: u64, reason: Option<&str>) {
    assert_target(case, 0, SELF, state, reason);
    let target = &case["reply"]["records"][0]["targets"][0];
    assert_eq!(target["revision"], revision);
    assert_eq!(target["result_at_ms"], RESULT_TIME);
}

async fn publish_queued(fixture: &Fixture, signer: &MemorySigner, record: &Record, kind: &str) {
    let carrier = &fixture.carrier;
    let id = Meta::from_record(record).unwrap().id;
    let pending = carrier
        .store
        .fleet_publications(FLEET)
        .unwrap()
        .into_iter()
        .find(|pending| pending.kind == kind && pending.id == id)
        .unwrap();
    carrier
        .publish_one(
            &carrier.active().unwrap(),
            fixture.bucket.as_ref(),
            signer,
            &pending,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn fleet_carrier_guard_report_publishes_to_the_result_slot_seen_by_a_second_carrier() {
    let mut writer = Fixture::new();
    let signer = Arc::new(MemorySigner(SigningKey::from_bytes(&[40; 32])));
    install_self_key(&writer.carrier, &signer.0);
    {
        let carrier = Arc::get_mut(&mut writer.carrier).unwrap();
        carrier.signer = Some(signer.clone());
        carrier.report_time = || RESULT_TIME;
    }
    let mut reader = Fixture::new();
    configure_carrier(
        &mut reader,
        SELF,
        signer.0.verifying_key().to_bytes(),
        Arc::new(Members::default()),
    );
    {
        let carrier = Arc::get_mut(&mut reader.carrier).unwrap();
        carrier.machine = OTHER.into();
        carrier.bucket = Some(writer.bucket.clone());
    }
    let device = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
    let point = device.verifying_key().to_encoded_point(false);
    writer
        .carrier
        .store
        .local_approval_key_register(
            None,
            ApprovalKey::parse(point.as_bytes()).unwrap(),
            || TIME - 1,
            || true,
        )
        .unwrap()
        .unwrap();
    let record = grant(21, &[SELF, OTHER], ISSUER);
    stage_record(&writer, &record, &device);
    let stop = CancellationToken::new();
    let write_task = tokio::spawn(writer.carrier.clone().run(stop.clone()));
    let read_task = tokio::spawn(reader.carrier.clone().run(stop.clone()));
    let mut guard = Client::new(&writer, "reserved:test-guard").await;
    let mut status = Client::new(&reader, "reserved:cingulate").await;
    let lookup = lookup(&record);
    let id = lookup["id"].as_str().unwrap();
    let digest = lookup["digest"].as_str().unwrap();
    let guard_token = writer.guards.borrow()[ISSUER].token();
    let mut changed = writer.carrier.changed.subscribe();
    timeout(HANG_GUARD, async {
        loop {
            changed.borrow_and_update();
            if writer
                .carrier
                .store
                .fleet_record_for_report(FLEET, id, digest, ISSUER, &guard_token)
                .unwrap()
                .is_some()
            {
                break;
            }
            changed.changed().await.unwrap();
        }
    })
    .await
    .expect("writer did not deliver the grant");
    let report = json!({"method": REPORT, "params": {
        "record_id": id, "record_digest": digest, "seq": 1, "state": "applied",
    }});
    assert_eq!(
        guard.reply(&report, FrameType::Response).await["queued"],
        true
    );
    let mut changed = reader.carrier.changed.subscribe();
    let case = timeout(HANG_GUARD, async {
        loop {
            changed.borrow_and_update();
            let case = status.status_case("paired_answer", &record).await;
            if case["reply"]["records"][0]["targets"][0]["state"] == "applied" {
                break case;
            }
            changed.changed().await.unwrap();
        }
    })
    .await
    .expect("reader did not verify the writer's signed slot");
    assert_published(&case, "applied", 1, None);
    let slot = records::result_key(id, SELF).unwrap();
    let entry = writer
        .bucket
        .get(FLEET, Bucket::Results, &slot)
        .await
        .unwrap()
        .unwrap();
    let bytes = entry.bytes.unwrap();
    let keys = reader.carrier.book().unwrap();
    let verified = records::result::verify(
        &bytes,
        &records::result::ResultContext {
            fleet_id: FLEET,
            machine_id: SELF,
            expected_guard: ISSUER,
            record_id: id,
            record_digest: digest,
            now_ms: RESULT_TIME,
            keys: &keys.results(),
        },
    )
    .unwrap();
    assert_eq!(verified.state, State::Applied);
    guard.module.shutdown().await;
    status.module.shutdown().await;
    stop.cancel();
    write_task.await.unwrap();
    read_task.await.unwrap();
}

const REVOKE_SIGN_GUARD: &str = "plexus";
const REVOKE_SIGN_FUTURE_MS: u64 = 4_000_000_000_000;
const REVOKE_SIGN_OLD_MS: u64 = 1_000_000_000_000;
const REVOKE_SIGN_GRANT_ID: &str = "00000000000000000000000000000010";

fn revoke_sign_record(id: u8, issuer: &str, scope: Computers, issued_at_ms: u64) -> Record {
    Record::Revoke(Revoke {
        id: format!("{id:032x}"),
        fleet_id: FLEET.into(),
        issuer: issuer.into(),
        computers: scope,
        cancels: vec![Cancel::Grant {
            grant_id: REVOKE_SIGN_GRANT_ID.into(),
            row_key: None,
            action_id: None,
        }],
        issued_at_ms,
    })
}

fn revoke_sign_grant(id: u8) -> Record {
    Record::Grant(Grant {
        id: format!("{id:032x}"),
        fleet_id: FLEET.into(),
        issuer: REVOKE_SIGN_GUARD.into(),
        computers: list(&[SELF]),
        payload_digest: fingerprint(PAYLOAD),
        issued_at_ms: TIME,
        deliver_until_ms: TIME + 60_000,
    })
}

async fn revoke_sign_success(client: &mut Client, name: &str, record: &Record) -> Value {
    let request = json!({"method": REVOKE_SIGN, "params": {"record": record}});
    let reply = client.reply(&request, FrameType::Response).await;
    assert_eq!(reply["queued"], true, "{name}");
    let id = Meta::from_record(record).unwrap().id;
    assert_eq!(reply["record_id"], id, "{name}");
    json!({"name": name, "caller": client.caller, "request": request, "reply": reply})
}

async fn revoke_sign_refusal(
    client: &mut Client,
    name: &str,
    request: Value,
    code: &str,
    message: &str,
) -> Value {
    let error = client.reply(&request, FrameType::Error).await;
    assert_eq!(error["code"], code, "{name}");
    assert_eq!(error["message"], message, "{name}");
    json!({"name": name, "caller": client.caller, "request": request, "error": error})
}

async fn fleet_revoke_sign_samples() -> Value {
    let fixture = Fixture::new();
    fixture.guards.send_modify(|guards| {
        guards.insert(
            REVOKE_SIGN_GUARD.into(),
            Guard {
                module: REVOKE_SIGN_GUARD.into(),
                pin: subc_control::RouteTargetPin {
                    incarnation: "1".into(),
                    spawn: 1,
                },
                kinds: PERMISSIONS.to_vec(),
                ready: true,
                takes_taps: false,
                takes_others: false,
                takes_shown: false,
                acknowledges_holds: false,
                recovery_registration: None,
            },
        );
    });
    let mut guard = Client::new(&fixture, "reserved:plexus").await;
    let mut status = Client::new(&fixture, "reserved:cingulate").await;
    let mut outsider = Client::new(&fixture, "reserved:unknown-module").await;

    let fleet = revoke_sign_record(1, REVOKE_SIGN_GUARD, Computers::Fleet, TIME);
    let scoped = revoke_sign_record(2, REVOKE_SIGN_GUARD, list(&[SELF]), TIME);
    let wrong_issuer = revoke_sign_record(3, "other-guard", Computers::Fleet, TIME);
    let wrong_scope = revoke_sign_record(4, REVOKE_SIGN_GUARD, list(&[OTHER]), TIME);
    let future = revoke_sign_record(
        5,
        REVOKE_SIGN_GUARD,
        Computers::Fleet,
        REVOKE_SIGN_FUTURE_MS,
    );
    let old = revoke_sign_record(6, REVOKE_SIGN_GUARD, Computers::Fleet, REVOKE_SIGN_OLD_MS);
    let wrong_kind = revoke_sign_grant(7);
    let valid_for_outsider = revoke_sign_record(8, REVOKE_SIGN_GUARD, Computers::Fleet, TIME);

    let mut cases = Vec::new();
    cases.push(revoke_sign_success(&mut guard, "fleet_accepted", &fleet).await);
    cases.push(revoke_sign_success(&mut guard, "self_accepted", &scoped).await);
    cases.push(revoke_sign_success(&mut guard, "replay_same", &fleet).await);
    cases.push(
        revoke_sign_refusal(
            &mut guard,
            "wrong_issuer",
            json!({"method": REVOKE_SIGN, "params": {"record": wrong_issuer}}),
            "fed_bad_request",
            "issuer_mismatch",
        )
        .await,
    );
    cases.push(
        revoke_sign_refusal(
            &mut guard,
            "wrong_scope",
            json!({"method": REVOKE_SIGN, "params": {"record": wrong_scope}}),
            "fed_bad_request",
            "not_addressed",
        )
        .await,
    );
    cases.push(
        revoke_sign_refusal(
            &mut guard,
            "future_time",
            json!({"method": REVOKE_SIGN, "params": {"record": future}}),
            "fed_bad_request",
            "issued_in_future",
        )
        .await,
    );
    cases.push(revoke_sign_success(&mut guard, "old_time_accepted", &old).await);
    cases.push(
        revoke_sign_refusal(
            &mut guard,
            "wrong_kind",
            json!({"method": REVOKE_SIGN, "params": {"record": wrong_kind}}),
            "fed_bad_request",
            "kind_unexpected",
        )
        .await,
    );
    cases.push(
        revoke_sign_refusal(
            &mut outsider,
            "unknown_caller",
            json!({"method": REVOKE_SIGN, "params": {"record": valid_for_outsider}}),
            "fed_not_authorized",
            "the caller is not authorized for this fleet operation",
        )
        .await,
    );

    let queued = status.status_case("status_queued", &fleet).await;
    assert_target(&queued, 0, SELF, "queued", None);
    cases.push(queued);

    guard.module.shutdown().await;
    status.module.shutdown().await;
    outsider.module.shutdown().await;
    json!({"version": "fleet-revoke-sign-v1", "cases": cases})
}

#[tokio::test]
async fn fleet_revoke_sign_vectors_match_production() {
    let samples = fleet_revoke_sign_samples().await;
    let bytes = format!("{}\n", serde_json::to_string_pretty(&samples).unwrap());
    if let Some(output) = std::env::var_os("FLEET_REVOKE_SIGN_VECTOR_OUTPUT") {
        let directory = PathBuf::from(output);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("cases.json"), &bytes).unwrap();
    } else {
        let published = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors")
            .join(samples["version"].as_str().unwrap())
            .join("cases.json");
        assert_eq!(std::fs::read(published).unwrap(), bytes.as_bytes());
    }
}

#[derive(serde::Deserialize)]
struct ClaustrumCase {
    request: Value,
    reply_frame: Option<String>,
    reply: Option<Box<RawValue>>,
}

type ClaustrumCases = BTreeMap<String, ClaustrumCase>;

/// Read a sample set of the vault, whose published checksum file has `digest`.
fn claustrum_cases(manifest: &str, cases: &[u8], digest: &str) -> ClaustrumCases {
    assert_eq!(
        fingerprint(manifest.as_bytes()),
        digest,
        "Credential Vault fixture manifest differs from the published SHA256SUMS"
    );
    assert!(
        manifest.contains(&format!("{}  cases.json\n", fingerprint(cases))),
        "cases.json differs from the published checksum"
    );
    serde_json::from_slice(cases).unwrap()
}

/// Permission listing, revoke intents, signing refusals, and rejection of
/// malformed caught-up notices are tested by the vault, which owns them.
fn claustrum_revoke_cases() -> ClaustrumCases {
    claustrum_cases(
        include_str!("../../../fed-module/tests/fixtures/claustrum-fleet-revoke-v1/SHA256SUMS"),
        include_bytes!("../../../fed-module/tests/fixtures/claustrum-fleet-revoke-v1/cases.json"),
        "5e04cd962de7381f99fd6ca534a1d4b7cade5ebeb0a12db7d9ac743c55cd50be",
    )
}

struct ReplayVault<'a>(&'a ClaustrumCase);

#[async_trait::async_trait]
impl LocalManagementCall for ReplayVault<'_> {
    async fn call_management(
        &self,
        module: &str,
        body: Vec<u8>,
        _: Duration,
    ) -> Result<Vec<u8>, String> {
        assert_eq!(module, VAULT_MODULE_ID);
        let actual: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(actual, self.0.request, "signing request");
        assert_eq!(self.0.reply_frame.as_deref(), Some("response"));
        Ok(self.0.reply.as_ref().unwrap().get().as_bytes().to_vec())
    }
}

#[async_trait::async_trait]
impl FleetSigner for ReplayVault<'_> {
    async fn sign(&self, canonical: &[u8]) -> Result<FleetSignature, SignError> {
        publish::sign_via_vault(self, canonical).await
    }
}

#[tokio::test]
async fn fleet_carrier_claustrum_fleet_revoke_v1_signing() {
    let cases = claustrum_revoke_cases();
    let request = &cases["outbound_revoke_sign"].request;
    let record = &request["params"]["record"];
    let sign = &cases["sign_revoke"];
    // The sample file indents the whole exchange for readability. The wire
    // record must be compact, with sorted keys, as in the vault's signing input.
    assert_eq!(
        serde_json::to_vec(record).unwrap(),
        URL_SAFE_NO_PAD
            .decode(sign.request["params"]["record_b64url"].as_str().unwrap())
            .unwrap(),
        "outbound_revoke_sign record bytes differ from sign_revoke signing input"
    );
    let fleet = record["fleet_id"].as_str().unwrap();
    let machine = record["computers"][0].as_str().unwrap();
    let fixture = Fixture::with_ids(fleet, machine, VAULT_MODULE_ID);
    let mut client = Client::new(&fixture, "reserved:claustrum").await;
    let reply = client.reply(request, FrameType::Response).await;
    assert_eq!(
        reply,
        json!({"queued": true, "record_id": record["id"]}),
        "outbound_revoke_sign reply"
    );
    client.module.shutdown().await;

    // Sign the queued bytes, not a reconstruction of the sample's record.
    let carrier = &fixture.carrier;
    let pending = carrier.store.fleet_publications(fleet).unwrap();
    assert_eq!(pending.len(), 1, "outbound_revoke_sign outbox");
    let pending = &pending[0];
    // The vault's synthetic public key for the fleet-revoke-v1 recording.
    // The publisher verifies the signed container before clearing the queue.
    let mut public = [0; 32];
    hex::decode_to_slice(
        "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
        &mut public,
    )
    .unwrap();
    carrier
        .keybook
        .lock()
        .unwrap()
        .build(machine, vec![], Some(public), None);
    carrier
        .publish_one(
            &carrier.active().unwrap(),
            fixture.bucket.as_ref(),
            &ReplayVault(sign),
            pending,
        )
        .await
        .expect("sign_revoke reply should be accepted for this computer");

    assert!(carrier.store.fleet_publications(fleet).unwrap().is_empty());
    let queued = Record::decode(&pending.value).unwrap();
    let slot = records::bucket_key(&queued).unwrap();
    let entry = fixture
        .bucket
        .get(fleet, Bucket::Records, &slot)
        .await
        .unwrap()
        .unwrap();
    let bytes = entry.bytes.unwrap();
    assert_eq!(
        carrier
            .store
            .fleet_removal_container(fleet, &slot, &fingerprint(&bytes))
            .unwrap()
            .as_ref(),
        Some(&bytes)
    );
    let container: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        container["signer"],
        json!({"key":"computer","box_id":machine})
    );
}

/// The vault's signatures of a deny fit what the library signs, and only the two
/// refusals that are about the deny itself end it.
#[tokio::test]
async fn fleet_carrier_claustrum_fleet_deny_sign_v1() {
    let cases = claustrum_cases(
        include_str!("../../../fed-module/tests/fixtures/claustrum-fleet-deny-sign-v1/SHA256SUMS"),
        include_bytes!(
            "../../../fed-module/tests/fixtures/claustrum-fleet-deny-sign-v1/cases.json"
        ),
        "57adebfc2aeae75fc5e3b2cdd237185aa98144ee1ebce01b5862e0938de31e56",
    );
    let vault_key = SigningKey::from_bytes(&[7; 32]).verifying_key();
    let mut outcomes = BTreeMap::<_, Vec<_>>::new();
    for (name, case) in &cases {
        let record = case.request["params"]["record_b64url"].as_str().unwrap();
        let record = URL_SAFE_NO_PAD.decode(record).unwrap();
        let outcome = match publish::sign_via_vault(&ReplayVault(case), &record).await {
            Ok(signed) => {
                let deny = Record::decode(&record).unwrap();
                let input = records::signing_input(&deny, &signed.signer);
                let signature = ed25519_dalek::Signature::from_slice(&signed.signature).unwrap();
                vault_key.verify_strict(&input, &signature).expect(name);
                "signed"
            }
            Err(SignError::Transient(_)) => "again soon",
            Err(SignError::Refused(code)) if publish::ends_deny(&code) => "never",
            Err(SignError::Refused(_)) => "again later",
        };
        outcomes.entry(outcome).or_default().push(name.as_str());
    }
    assert_eq!(
        outcomes,
        BTreeMap::from([
            (
                "signed",
                vec![
                    "sign_deny_fleet",
                    "sign_deny_fleet_repeated",
                    "sign_deny_this_computer"
                ]
            ),
            ("again soon", vec!["machine_id_unavailable"]),
            (
                "again later",
                vec![
                    "deny_with_an_end",
                    "fleet_mismatch",
                    "issued_in_future",
                    "lift",
                    "no_current_fleet",
                    "other_caller"
                ]
            ),
            (
                "never",
                vec![
                    "issuer_claustrum",
                    "other_computer",
                    "this_and_another_computer"
                ]
            ),
        ])
    );
}

#[tokio::test]
async fn fleet_carrier_claustrum_fleet_revoke_v1_caught_up() {
    let cases = claustrum_revoke_cases();
    let mut fixture = Fixture::with_ids("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SELF, VAULT_MODULE_ID);
    let stop = CancellationToken::new();
    let task = tokio::spawn(fixture.carrier.clone().run(stop.clone()));
    let method = "fleet.records_caught_up";
    let actual = fixture.next_call(method).await;
    stop.cancel();
    timeout(HANG_GUARD, task).await.unwrap().unwrap();

    let check_shape = |params: &Value, name: &str| {
        assert_eq!(params.as_object().unwrap().len(), 2, "{name}: {params}");
        assert!(params["through"].is_u64(), "{name}: {params}");
        assert!(params["fleet_id"].is_string(), "{name}: {params}");
    };
    check_shape(&actual, "carrier");
    for name in ["caught_up_current", "caught_up_other_fleet"] {
        let request = &cases[name].request;
        assert_eq!(request["method"], method, "{name}");
        check_shape(&request["params"], name);
        if name == "caught_up_current" {
            // An empty fixture bucket reports a `through` revision of zero.
            let mut expected = request["params"].clone();
            expected["through"] = json!(0);
            assert_eq!(actual, expected, "{name} request");
        }
    }
}

const SAMPLE_GUARD: &str = "sample-guard";
const SECOND_GUARD: &str = "other-sample-guard";

fn expected_grant_row(lookup: &Value, other_target: Value) -> Value {
    json!({
        "id": lookup["id"],
        "digest": lookup["digest"],
        "known": true,
        "kind": "fleet-grant/v1",
        "targets_complete": true,
        "targets": [{"machine_id": SELF, "state": "pending"}, other_target],
    })
}

fn other_result_row(state: &str, reason: Option<&str>) -> Value {
    let mut row = json!({
        "machine_id": OTHER,
        "state": state,
        "result_at_ms": RESULT_TIME,
        "revision": 7,
    });
    if let Some(reason) = reason {
        row["reason"] = json!(reason);
    }
    row
}

/// Every row is `{id, digest, known: false}` and serializes to the exact bytes of
/// an unseen record carrying that row's id and digest.
fn assert_unknown_bytes(rows: &Value, lookups: &[&Value]) {
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), lookups.len());
    for (row, lookup) in rows.iter().zip(lookups) {
        let expected = json!({"id": lookup["id"], "digest": lookup["digest"], "known": false});
        assert_eq!(row, &expected);
        assert_eq!(
            serde_json::to_vec(row).unwrap(),
            serde_json::to_vec(&expected).unwrap()
        );
    }
}

async fn checked_status_case(
    client: &mut Client,
    name: &str,
    lookups: Vec<Value>,
    expected_reply: Value,
) -> Value {
    let request = request(STATUS, lookups);
    let reply = client.reply(&request, FrameType::Response).await;
    assert_eq!(reply, expected_reply, "{name}");
    json!({"name": name, "caller": client.caller, "request": request, "reply": reply})
}

/// Runs each sample case through the production management handler over a route,
/// asserting its full reply or refusal before recording it.
async fn fleet_status_for_guards_samples() -> Value {
    let mut fixture = Fixture::with_ids(FLEET, SELF, SAMPLE_GUARD);
    let peer = SigningKey::from_bytes(&[33; 32]);
    configure_carrier(
        &mut fixture,
        OTHER,
        peer.verifying_key().to_bytes(),
        Arc::new(Members::default()),
    );
    Arc::get_mut(&mut fixture.carrier).unwrap().report_time = || RESULT_TIME;
    let device = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
    fixture
        .carrier
        .store
        .local_approval_key_register(
            None,
            ApprovalKey::parse(device.verifying_key().to_encoded_point(false).as_bytes()).unwrap(),
            || TIME - 1,
            || true,
        )
        .unwrap()
        .unwrap();
    fixture.guards.send_modify(|guards| {
        guards.insert(
            SECOND_GUARD.into(),
            Guard {
                module: SECOND_GUARD.into(),
                pin: subc_control::RouteTargetPin {
                    incarnation: "second".into(),
                    spawn: 2,
                },
                kinds: PERMISSIONS.to_vec(),
                ready: true,
                takes_taps: false,
                takes_others: false,
                takes_shown: false,
                acknowledges_holds: false,
                recovery_registration: None,
            },
        );
    });

    let own_applied = grant(1, &[SELF, OTHER], SAMPLE_GUARD);
    let own_removed = grant(2, &[SELF, OTHER], SAMPLE_GUARD);
    let own_refused_good = grant(3, &[SELF, OTHER], SAMPLE_GUARD);
    let own_refused_moment = grant(4, &[SELF, OTHER], SAMPLE_GUARD);
    let own_refused_guard = grant(5, &[SELF, OTHER], SAMPLE_GUARD);
    let other_known = grant(6, &[SELF, OTHER], SECOND_GUARD);
    // Only results, no containers on the hub or in the store.
    let result_only_own = grant(7, &[OTHER], SAMPLE_GUARD);
    let result_only_other = grant(8, &[OTHER], SECOND_GUARD);
    let watch_own = grant(9, &[SELF, OTHER], SAMPLE_GUARD);
    let watch_other = grant(10, &[SELF, OTHER], SECOND_GUARD);

    for record in [
        &own_applied,
        &own_removed,
        &own_refused_good,
        &own_refused_moment,
        &own_refused_guard,
        &other_known,
        &watch_own,
        &watch_other,
    ] {
        stage_record(&fixture, record, &device);
    }
    for record in [
        &own_applied,
        &own_removed,
        &own_refused_good,
        &own_refused_moment,
        &own_refused_guard,
        &other_known,
        &result_only_own,
        &result_only_other,
    ] {
        let (state, reason) = if record == &own_removed {
            (State::Removed, None)
        } else if record == &own_refused_good {
            (State::Refused, Some("signature_invalid"))
        } else if record == &own_refused_moment {
            (State::Refused, Some("signer_unknown"))
        } else if record == &own_refused_guard {
            (State::Refused, Some("issuer_mismatch"))
        } else {
            (State::Applied, None)
        };
        stage_result(&fixture, &peer, record, state, reason);
    }

    let carrier = &fixture.carrier;
    let stop = CancellationToken::new();
    let task = tokio::spawn(carrier.clone().run(stop.clone()));
    let mut guard = Client::new(&fixture, "reserved:sample-guard").await;
    let mut second_guard = Client::new(&fixture, "reserved:other-sample-guard").await;
    let mut approvals = Client::new(&fixture, "reserved:cingulate").await;
    let mut direct = Client::new(&fixture, "direct").await;

    let container_lookups = [
        &own_applied,
        &own_removed,
        &own_refused_good,
        &own_refused_moment,
        &own_refused_guard,
        &other_known,
        &watch_own,
        &watch_other,
    ]
    .iter()
    .map(|record| lookup(record))
    .collect::<Vec<_>>();
    let expected_other: Vec<Value> = [
        other_result_row("applied", None),
        other_result_row("removed", None),
        other_result_row("refused", Some("signature_invalid")),
        other_result_row("refused", Some("signer_unknown")),
        other_result_row("refused", Some("issuer_mismatch")),
        other_result_row("applied", None),
        json!({"machine_id": OTHER, "state": "unconfirmed"}),
        json!({"machine_id": OTHER, "state": "unconfirmed"}),
    ]
    .to_vec();
    let expected_container_rows: Vec<Value> = container_lookups
        .iter()
        .zip(expected_other)
        .map(|(l, target)| expected_grant_row(l, target))
        .collect();
    let result_only_ids = [
        Meta::from_record(&result_only_own).unwrap().id.to_owned(),
        Meta::from_record(&result_only_other).unwrap().id.to_owned(),
    ];
    timeout(HANG_GUARD, async {
        loop {
            let results_ready = {
                let results = carrier.results.lock().unwrap_or_else(|p| p.into_inner());
                results.fleet == FLEET && result_only_ids.iter().all(|id| results.has_for(id))
            };
            if results_ready {
                let reply = approvals
                    .reply(
                        &request(STATUS, container_lookups.clone()),
                        FrameType::Response,
                    )
                    .await;
                if reply["records"].as_array() == Some(&expected_container_rows) {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("containers and results were not all read and verified");

    let unknown_l = json!({"id":"ef".repeat(16),"digest":"ef".repeat(32)});
    let mut cases = Vec::new();

    cases.push(
        checked_status_case(
            &mut guard,
            "own_applied_on_other",
            vec![lookup(&own_applied)],
            json!({"records": [expected_grant_row(&lookup(&own_applied), other_result_row("applied", None))]}),
        )
        .await,
    );
    cases.push(
        checked_status_case(
            &mut guard,
            "own_removed_on_other",
            vec![lookup(&own_removed)],
            json!({"records": [expected_grant_row(&lookup(&own_removed), other_result_row("removed", None))]}),
        )
        .await,
    );
    cases.push(
        checked_status_case(
            &mut guard,
            "own_refused_for_good",
            vec![lookup(&own_refused_good)],
            json!({"records": [expected_grant_row(&lookup(&own_refused_good), other_result_row("refused", Some("signature_invalid")))]}),
        )
        .await,
    );
    cases.push(
        checked_status_case(
            &mut guard,
            "own_refused_not_for_good",
            vec![lookup(&own_refused_moment)],
            json!({"records": [expected_grant_row(&lookup(&own_refused_moment), other_result_row("refused", Some("signer_unknown")))]}),
        )
        .await,
    );
    cases.push(
        checked_status_case(
            &mut guard,
            "own_refused_guard_reason",
            vec![lookup(&own_refused_guard)],
            json!({"records": [expected_grant_row(&lookup(&own_refused_guard), other_result_row("refused", Some("issuer_mismatch")))]}),
        )
        .await,
    );

    let other_l = lookup(&other_known);
    let pair_case = checked_status_case(
        &mut guard,
        "other_issuer_next_to_unknown",
        vec![other_l.clone(), unknown_l.clone()],
        json!({"records": [
            {"id": other_l["id"], "digest": other_l["digest"], "known": false},
            {"id": unknown_l["id"], "digest": unknown_l["digest"], "known": false},
        ]}),
    )
    .await;
    assert_unknown_bytes(&pair_case["reply"]["records"], &[&other_l, &unknown_l]);
    cases.push(pair_case);

    let only_own_l = lookup(&result_only_own);
    let only_other_l = lookup(&result_only_other);
    {
        let results = carrier.results.lock().unwrap_or_else(|p| p.into_inner());
        assert!(results.has_for(only_own_l["id"].as_str().unwrap()));
        assert!(results.has_for(only_other_l["id"].as_str().unwrap()));
    }
    let result_only_case = checked_status_case(
        &mut guard,
        "results_without_containers",
        vec![only_own_l.clone(), only_other_l.clone()],
        json!({"records": [
            {"id": only_own_l["id"], "digest": only_own_l["digest"], "known": false},
            {"id": only_other_l["id"], "digest": only_other_l["digest"], "known": false},
        ]}),
    )
    .await;
    assert_unknown_bytes(
        &result_only_case["reply"]["records"],
        &[&only_own_l, &only_other_l],
    );
    let result_only_reply = result_only_case["reply"].clone();
    cases.push(result_only_case);

    cases.push(
        checked_status_case(
            &mut approvals,
            "approvals_sees_other_issuer",
            vec![other_l.clone(), lookup(&own_applied)],
            json!({"records": [
                expected_grant_row(&other_l, other_result_row("applied", None)),
                expected_grant_row(&lookup(&own_applied), other_result_row("applied", None)),
            ]}),
        )
        .await,
    );
    cases.push(
        checked_status_case(
            &mut approvals,
            "approvals_results_without_containers",
            vec![only_own_l.clone(), only_other_l.clone()],
            result_only_reply,
        )
        .await,
    );
    cases.push(
        checked_status_case(
            &mut direct,
            "direct_sees_other_issuer",
            vec![other_l.clone()],
            json!({"records": [expected_grant_row(&other_l, other_result_row("applied", None))]}),
        )
        .await,
    );
    cases.push(
        checked_status_case(
            &mut second_guard,
            "other_guard_sees_only_its_own",
            vec![other_l.clone(), lookup(&own_applied)],
            json!({"records": [
                expected_grant_row(&other_l, other_result_row("applied", None)),
                {"id": lookup(&own_applied)["id"], "digest": lookup(&own_applied)["digest"], "known": false},
            ]}),
        )
        .await,
    );

    // 64 records are accepted for a guard; 65 are refused as for everyone.
    let sixty_four: Vec<Value> = (1..=64u32)
        .map(|n| json!({"id": format!("{n:032x}"), "digest": "ab".repeat(32)}))
        .collect();
    let accepted = guard
        .reply(&request(STATUS, sixty_four), FrameType::Response)
        .await;
    assert_eq!(accepted["records"].as_array().unwrap().len(), 64);
    let sixty_five: Vec<Value> = (1..=65u32)
        .map(|n| json!({"id": format!("{n:032x}"), "digest": "ab".repeat(32)}))
        .collect();
    cases.push(
        guard
            .refusal(
                "over_64_records",
                request(STATUS, sixty_five),
                "fed_bad_request",
            )
            .await,
    );

    // Watch the same three lookups from both the guard and Approvals, on
    // separate clients so each client reads only its own watch frames.
    let watched_lookups = vec![lookup(&watch_own), lookup(&watch_other), unknown_l.clone()];
    let watch_request = request(STATUS_WATCH, watched_lookups.clone());
    let mut guard_watch = Client::new(&fixture, "reserved:sample-guard").await;
    let mut approvals_watch = Client::new(&fixture, "reserved:cingulate").await;
    let guard_corr = guard_watch.send(&watch_request).await;
    let approvals_corr = approvals_watch.send(&watch_request).await;
    let guard_initial = guard_watch.notice(guard_corr).await;
    let approvals_initial = approvals_watch.notice(approvals_corr).await;

    let watch_own_initial = expected_grant_row(
        &watched_lookups[0],
        json!({"machine_id": OTHER, "state": "unconfirmed"}),
    );
    let watch_other_initial = expected_grant_row(
        &watched_lookups[1],
        json!({"machine_id": OTHER, "state": "unconfirmed"}),
    );
    let unknown_row_other = json!({
        "id": watched_lookups[1]["id"],
        "digest": watched_lookups[1]["digest"],
        "known": false,
    });
    let unknown_row_never = json!({
        "id": watched_lookups[2]["id"],
        "digest": watched_lookups[2]["digest"],
        "known": false,
    });
    assert_eq!(
        guard_initial,
        json!({"records": [watch_own_initial.clone(), unknown_row_other.clone(), unknown_row_never.clone()]}),
    );
    assert_eq!(
        approvals_initial,
        json!({"records": [watch_own_initial.clone(), watch_other_initial, unknown_row_never.clone()]}),
    );

    // Another issuer's record changes on the paired computer. Approvals' watch
    // on the same lookups sends a notice; the guard's watch sends none.
    stage_result(&fixture, &peer, &watch_other, State::Applied, None);
    let other_applied_row =
        expected_grant_row(&watched_lookups[1], other_result_row("applied", None));
    assert_eq!(
        approvals_watch.notice(approvals_corr).await,
        json!({"records": [watch_own_initial.clone(), other_applied_row.clone(), unknown_row_never.clone()]}),
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(250), guard_watch.notice(guard_corr))
            .await
            .is_err(),
        "a change to another issuer's record sent a notice to the guard",
    );
    assert_eq!(
        serde_json::to_vec(
            &guard
                .reply(
                    &request(STATUS, watched_lookups.clone()),
                    FrameType::Response
                )
                .await
        )
        .unwrap(),
        serde_json::to_vec(&guard_initial).unwrap(),
        "the guard's unary view changed after another issuer's record changed",
    );
    let approvals_between = approvals
        .reply(
            &request(STATUS, watched_lookups.clone()),
            FrameType::Response,
        )
        .await;
    assert_eq!(
        approvals_between,
        json!({"records": [watch_own_initial, other_applied_row, unknown_row_never.clone()]}),
    );
    approvals_watch
        .module
        .cancel_request(approvals_watch.route, approvals_corr)
        .await;

    // One change of the guard's own record: `removed` on the other computer.
    stage_result(&fixture, &peer, &watch_own, State::Removed, None);
    let guard_changed = guard_watch.notice(guard_corr).await;
    assert_eq!(
        guard_changed,
        json!({"records": [
            expected_grant_row(&watched_lookups[0], other_result_row("removed", None)),
            unknown_row_other,
            unknown_row_never,
        ]}),
    );
    guard_watch
        .module
        .cancel_request(guard_watch.route, guard_corr)
        .await;

    guard.module.shutdown().await;
    second_guard.module.shutdown().await;
    approvals.module.shutdown().await;
    direct.module.shutdown().await;
    guard_watch.module.shutdown().await;
    approvals_watch.module.shutdown().await;
    stop.cancel();
    timeout(HANG_GUARD, task).await.unwrap().unwrap();

    json!({
        "version": "fleet-status-for-guards-v1",
        "cases": cases,
        "watch": {
            "caller": "reserved:sample-guard",
            "request": watch_request,
            "approvals_read_between": {
                "caller": "reserved:cingulate",
                "request": request(STATUS, watched_lookups),
                "reply": approvals_between,
            },
            "notices": [guard_initial, guard_changed],
        },
    })
}

#[tokio::test]
async fn fleet_status_for_guards_vectors_match_production() {
    let samples = fleet_status_for_guards_samples().await;
    check_status_vector_bytes(samples, "FLEET_STATUS_FOR_GUARDS_VECTOR_OUTPUT");
}

#[tokio::test]
async fn fleet_status_for_guards_callers_follow_live_guard_registry() {
    let fixture = Fixture::with_ids(FLEET, SELF, SAMPLE_GUARD);
    let mut own_revoke = revoke(41, list(&[SELF]), "00000000000000000000000000000001");
    if let Record::Revoke(row) = &mut own_revoke {
        row.issuer = SAMPLE_GUARD.into();
    }
    let canonical = own_revoke.canonical_bytes().unwrap();
    let digest = fingerprint(&canonical);
    let id = Meta::from_record(&own_revoke).unwrap().id.to_owned();
    fixture
        .carrier
        .store
        .fleet_queue_revoke(FLEET, &id, &digest, SAMPLE_GUARD, &canonical)
        .unwrap();
    let lookup_value = json!({"id": id, "digest": digest});
    let expected_known = json!({"records": [{
        "id": lookup_value["id"],
        "digest": lookup_value["digest"],
        "known": true,
        "kind": "fleet-revoke/v1",
        "targets_complete": true,
        "targets": [{"machine_id": SELF, "state": "queued"}],
    }]});
    let read_req = request(STATUS, vec![lookup_value.clone()]);
    let watch_req = request(STATUS_WATCH, vec![lookup_value]);

    let catalog_entry = |module: &str, verified: bool, role: bool, spawn: u64| {
        let mut entry = CatalogEntry::new(module, vec![], vec![]).with_nonce_verified(verified);
        entry.state = Some(CatalogState::Running);
        entry.incarnation = Some(format!("inc-{spawn}"));
        entry.spawn = Some(spawn);
        if role {
            entry = entry.with_role_declarations(BTreeMap::from([(
                ROLE.into(),
                json!({"kinds": [GRANT, REVOKE]})
                    .as_object()
                    .unwrap()
                    .clone(),
            )]));
        }
        entry
    };
    let verified_guard = catalog_entry(SAMPLE_GUARD, true, true, 1);
    // Each refusal differs from `verified_guard` in exactly one catalog field.
    let unverified_guard = catalog_entry(SAMPLE_GUARD, false, true, 1);
    let no_role_guard = catalog_entry(SAMPLE_GUARD, true, false, 1);
    let unrelated = catalog_entry("unrelated-module", true, false, 1);

    fixture
        .guards
        .send_replace(guard_registry(std::slice::from_ref(&verified_guard)));
    let mut guard = Client::new(&fixture, "reserved:sample-guard").await;
    let mut approvals = Client::new(&fixture, "reserved:cingulate").await;
    let mut direct = Client::new(&fixture, "direct").await;

    // Admitted for its own record, and Approvals and direct get the same reply.
    assert_eq!(
        guard.reply(&read_req, FrameType::Response).await,
        expected_known
    );
    assert_eq!(
        approvals.reply(&read_req, FrameType::Response).await,
        expected_known
    );
    assert_eq!(
        direct.reply(&read_req, FrameType::Response).await,
        expected_known
    );
    let open_watch = guard.send(&watch_req).await;
    assert_eq!(guard.notice(open_watch).await, expected_known);

    // Identity isn't nonce-verified: same module id and role, refused as today.
    fixture
        .guards
        .send_replace(guard_registry(std::slice::from_ref(&unverified_guard)));
    assert!(fixture.guards.borrow().is_empty());
    let ended = timeout(HANG_GUARD, guard.module.read_reply(guard.route, open_watch))
        .await
        .unwrap();
    assert_eq!(ended.header.ty, FrameType::Error);
    assert_eq!(
        serde_json::from_slice::<Value>(&ended.body).unwrap()["code"],
        "fed_not_authorized"
    );
    for name in ["unverified_read", "unverified_watch"] {
        let req = if name == "unverified_read" {
            read_req.clone()
        } else {
            watch_req.clone()
        };
        let refusal = guard.refusal(name, req, "fed_not_authorized").await;
        assert_eq!(
            refusal["error"]["message"],
            "the caller is not authorized for this fleet operation"
        );
    }
    assert_eq!(
        approvals.reply(&read_req, FrameType::Response).await,
        expected_known
    );
    assert_eq!(
        direct.reply(&read_req, FrameType::Response).await,
        expected_known
    );

    // Nonce-verified, but doesn't list `fleet-guard/v1`: refused as today.
    fixture
        .guards
        .send_replace(guard_registry(std::slice::from_ref(&no_role_guard)));
    assert!(fixture.guards.borrow().is_empty());
    for (name, req) in [
        ("no_role_read", read_req.clone()),
        ("no_role_watch", watch_req.clone()),
    ] {
        guard.refusal(name, req, "fed_not_authorized").await;
    }

    // The guard itself still goes through alongside a non-guard module.
    fixture
        .guards
        .send_replace(guard_registry(&[verified_guard, unrelated]));
    assert_eq!(
        guard.reply(&read_req, FrameType::Response).await,
        expected_known
    );
    let mut outsider = Client::new(&fixture, "reserved:unrelated-module").await;
    for (name, req) in [
        ("unrelated_read", read_req.clone()),
        ("unrelated_watch", watch_req.clone()),
    ] {
        outsider.refusal(name, req, "fed_not_authorized").await;
    }

    // Replaced spawn: the old spawn's open watch ends with `fed_not_authorized`.
    let first_watch = guard.send(&watch_req).await;
    assert_eq!(guard.notice(first_watch).await, expected_known);
    fixture.guards.send_replace(guard_registry(&[catalog_entry(
        SAMPLE_GUARD,
        true,
        true,
        2,
    )]));
    let replaced = timeout(
        HANG_GUARD,
        guard.module.read_reply(guard.route, first_watch),
    )
    .await
    .unwrap();
    assert_eq!(replaced.header.ty, FrameType::Error);
    assert_eq!(
        serde_json::from_slice::<Value>(&replaced.body).unwrap()["code"],
        "fed_not_authorized"
    );
    assert_eq!(
        guard.reply(&read_req, FrameType::Response).await,
        expected_known
    );

    guard.module.shutdown().await;
    outsider.module.shutdown().await;
    approvals.module.shutdown().await;
    direct.module.shutdown().await;
}

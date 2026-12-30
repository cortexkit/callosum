use super::*;
use crate::consent_key::tests::RecordingOffers;
use crate::consent_key::{ConsentKeys, REGISTER_OPERATION, REMOVE_OPERATION, STATUS_OPERATION};
use crate::forwarder::{CallSurfaceKind, Forwarder, InboundCall, OutboundCallFrame};
use crate::presence::{self, PresenceRegistry};
use subc_protocol::approver::{ApproverAlg, ApproverKey, ApproverKind};
use subc_protocol::session::{PresenceOutcome, PresenceRequest};

#[path = "phone_management_tests.rs"]
mod phone_management_tests;

/// A peer session's serving side for the phone consent-key operations: the
/// production `PeerDispatch` over a disconnected consumer (so anything
/// forwarded to the daemon is counted), with the in-process service
/// installed on the harness store.
struct ConsentPeer {
    harness: Harness,
    session: PeerSession,
    dispatch: Arc<ConsumerDispatchShared>,
    forwarder: Arc<Forwarder<PeerDispatch>>,
    output: mpsc::Receiver<OutboundCallFrame>,
    events: mpsc::Receiver<SessionEvent>,
    offers: Arc<RecordingOffers>,
    offer_session: CancellationToken,
}

impl ConsentPeer {
    async fn new(class: Option<DeviceClass>, release_build: bool) -> Self {
        let harness = Harness::new(&[
            FEATURE_MGMT_V1,
            FEATURE_EFFECTS_V1,
            fed_core::session::FEATURE_SUBSCRIBE_V1,
        ])
        .await;
        Self::with_harness(harness, class, release_build)
    }

    fn with_harness(harness: Harness, class: Option<DeviceClass>, release_build: bool) -> Self {
        // No exposure at all: the operations must be reachable without it.
        Self::with_exposure(harness, class, release_build, &[])
    }

    fn with_exposure(
        harness: Harness,
        class: Option<DeviceClass>,
        release_build: bool,
        exposure: &[ExposeEntry],
    ) -> Self {
        Self::with_exposure_and_dispatch(
            harness,
            class,
            release_build,
            exposure,
            ConsumerDispatchShared::disconnected(),
        )
    }

    fn with_exposure_and_dispatch(
        mut harness: Harness,
        class: Option<DeviceClass>,
        release_build: bool,
        exposure: &[ExposeEntry],
        dispatch: Arc<ConsumerDispatchShared>,
    ) -> Self {
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (mut session, events, dispatch, _link) =
            harness.peer_session_with_dispatch(None, None, exposure, catalog, dispatch);
        let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
        entry.device_class = class;
        harness.admission.lock_state().roster_entry = Some(entry.clone());
        harness
            .store
            .roster_commit(harness.peer_public, entry)
            .unwrap();
        if let Some(class) = class {
            let version = harness
                .store
                .roster_entry(harness.peer_public)
                .unwrap()
                .unwrap()
                .roster_version;
            crate::store::roster_cli_set_class(
                &harness.root.join("store.db"),
                harness.peer_public,
                version,
                None,
                class.as_str(),
            )
            .unwrap();
        }
        let pairing_counter = harness
            .store
            .roster_ceremony_counter(harness.peer_public)
            .unwrap()
            .and_then(|counter| counter.try_into().ok());
        let offers = Arc::<RecordingOffers>::default();
        let offer_session = CancellationToken::new();
        dispatch.install_consent_keys(Arc::new(
            ConsentKeys::new(
                Arc::clone(&harness.store),
                PublicKey::from_hex(&"01".repeat(32)).unwrap(),
            )
            .with_approvers(offers.clone()),
        ));
        dispatch.install_presence(PresenceRegistry::new(
            Arc::clone(&harness.store),
            PublicKey::from_hex(&"01".repeat(32)).unwrap(),
            None,
            Arc::clone(session.shared.health.serving_drain()),
            move |_| release_build,
        ));
        session.release_build = harness
            .admission
            .session_release_build(session.admission_generation);
        session
            .release_build
            .store(release_build, Ordering::Release);
        session.subscriptions = session_subscription_relay(
            &session.shared,
            &session.peer,
            &session.negotiated,
            &session.handle,
            &harness.admission,
            session.admission_generation,
            &session.release_build,
            pairing_counter,
            &[],
        );
        session.pairing_counter = pairing_counter;
        dispatch.set_scripted_outcome(DispatchOutcome::Response {
            body: b"forwarded to the daemon".to_vec(),
            binary: false,
        });
        let peer_dispatch = Arc::new(
            PeerDispatch::with_identity_provider(
                Arc::clone(&dispatch),
                peer_bind_identity(
                    &session.peer,
                    Arc::clone(&harness.admission),
                    Arc::clone(&session.release_build),
                ),
            )
            .with_federated_peer(harness.peer_public)
            .with_pairing_counter(pairing_counter)
            .with_approver_offer_session(offer_session.clone())
            .with_peer_name("Test iPhone"),
        );
        let (out, output) = mpsc::channel(8);
        // An effects-v1 session with the serving ledger, so registration
        // (a mutate) is admitted durably and a retry replays its reply.
        let forwarder = Forwarder::new(
            peer_dispatch,
            Arc::new(crate::ledger::LedgerAdmission::new(
                Arc::clone(&harness.store),
                1024,
                1 << 20,
                crate::forwarder::EffectRegistry::new(),
            )),
            Arc::clone(&harness.store),
            harness.peer_fp.clone(),
            8,
            Duration::from_secs(30),
            true,
            // The ledger reserves a reply of this size per admitted call.
            4096,
            out,
        );
        Self {
            harness,
            session,
            dispatch,
            forwarder: Arc::new(forwarder),
            output,
            events,
            offers,
            offer_session,
        }
    }

    /// Serve subscriptions using the features in our side's hello.
    fn announce_presence_features(&mut self, features: &[&str]) {
        self.session.subscriptions = session_subscription_relay(
            &self.session.shared,
            &self.session.peer,
            &self.session.negotiated,
            &self.session.handle,
            &self.harness.admission,
            self.session.admission_generation,
            &self.session.release_build,
            self.session.pairing_counter,
            &features
                .iter()
                .map(|feature| (*feature).to_owned())
                .collect::<Vec<_>>(),
        );
    }

    async fn call(&mut self, seq: u64, body: serde_json::Value) -> OutboundCallFrame {
        let mutating =
            crate::consent_key::approval_operation_is_mutating(body["method"].as_str().unwrap());
        self.forwarder
            .on_call(
                &self.session.peer,
                InboundCall {
                    on_behalf_of: None,
                    origin: None,
                    peer_call_origin_v1: false,
                    effect: EffectRef {
                        incarnation: INC_B.into(),
                        seq,
                    },
                    module: "callosum".into(),
                    surface: fed_core::frame::CallSurface::Management,
                    mutating: Some(mutating),
                    confirmed_watermark: None,
                    peer_mgmt_v1: true,
                    authority_snapshot: self.harness.admission.authority_snapshot(),
                    deadline_ms: 30_000,
                    framed: false,
                    body: serde_json::to_vec(&body).unwrap(),
                },
            )
            .await;
        tokio::time::timeout(Duration::from_secs(30), self.output.recv())
            .await
            .unwrap()
            .unwrap()
    }

    async fn exchange(&mut self, seq: u64, request: serde_json::Value) -> serde_json::Value {
        let request_bytes = request.to_string();
        let response = self.call(seq, request).await;
        assert_eq!(response.kind, "response", "{:?}", body(&response));
        serde_json::json!({"request": request_bytes, "reply": String::from_utf8(response.body).unwrap()})
    }

    fn cleanup(self) {
        drop(self.forwarder);
        drop(self.session);
        self.harness.cleanup();
    }
}

async fn receive(h: &mut Harness, wanted: impl Fn(&FedHeader) -> bool) -> FedFrame {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let frame = h.next_peer_frame(Duration::from_secs(30)).await;
            if wanted(&frame.header) {
                return frame;
            }
            assert!(
                !matches!(
                    frame.header,
                    FedHeader::SubscriptionRefused { .. } | FedHeader::Bye { .. }
                ),
                "{frame:?}"
            );
        }
    })
    .await
    .unwrap()
}

fn key() -> String {
    use base64::Engine;
    let key =
        p256::ecdsa::VerifyingKey::from(&p256::ecdsa::SigningKey::from_slice(&[0x5a; 32]).unwrap());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.to_encoded_point(false).as_bytes())
}

fn register() -> serde_json::Value {
    serde_json::json!({"method": REGISTER_OPERATION, "params": {"public_key": key()}})
}

fn status() -> serde_json::Value {
    serde_json::json!({"method": STATUS_OPERATION, "params": {}})
}

fn standing() -> serde_json::Value {
    serde_json::json!({"method": crate::consent_key::STANDING_OPERATION, "params": {}})
}

fn remove() -> serde_json::Value {
    serde_json::json!({"method": REMOVE_OPERATION, "params": {}})
}

fn body(frame: &OutboundCallFrame) -> serde_json::Value {
    serde_json::from_slice(&frame.body).unwrap()
}

struct ApprovalPeerRecorder {
    harness: Harness,
    seq: u64,
    notices: VecDeque<String>,
}

impl ApprovalPeerRecorder {
    async fn send(&mut self, frame: &[u8]) {
        tokio::time::timeout(
            Duration::from_secs(30),
            self.harness
                .peer_noise
                .send_all(&mut self.harness.peer_stream, frame),
        )
        .await
        .unwrap()
        .unwrap();
    }

    async fn call(
        &mut self,
        request: serde_json::Value,
        expected: CallFrameKind,
    ) -> serde_json::Value {
        self.seq += 1;
        self.call_at(self.seq, false, request, expected).await
    }

    async fn call_at(
        &mut self,
        seq: u64,
        mutating: bool,
        request: serde_json::Value,
        expected: CallFrameKind,
    ) -> serde_json::Value {
        let header = call_header(
            INC_B,
            seq,
            "callosum",
            Some(&CallSurface::Management),
            Some(mutating),
            None,
            30_000,
        );
        let request = request.to_string();
        self.send(&encode_frame(&header, request.as_bytes()).unwrap())
            .await;
        loop {
            let frame = receive(&mut self.harness, |header| {
                matches!(
                    header,
                    FedHeader::Notice { id: 1, .. } | FedHeader::CallFrame { last: true, .. }
                )
            })
            .await;
            match frame.header {
                FedHeader::Notice { .. } => self
                    .notices
                    .push_back(String::from_utf8(frame.body).unwrap()),
                FedHeader::CallFrame {
                    effect,
                    kind,
                    body_omitted: false,
                    binary: false,
                    ..
                } => {
                    assert_eq!(effect.seq, seq);
                    assert_eq!(kind, expected);
                    return serde_json::json!({"request": request, "reply": String::from_utf8(frame.body).unwrap()});
                }
                other => panic!("expected a presence notice or JSON terminal, got {other:?}"),
            }
        }
    }

    async fn notice(&mut self) -> String {
        if let Some(notice) = self.notices.pop_front() {
            return notice;
        }
        let frame = receive(&mut self.harness, |header| {
            matches!(header, FedHeader::Notice { id: 1, .. })
        })
        .await;
        String::from_utf8(frame.body).unwrap()
    }
}

fn exchange_reply(exchange: &serde_json::Value) -> serde_json::Value {
    serde_json::from_str(exchange["reply"].as_str().unwrap()).unwrap()
}

fn presence_answer(params: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"method": presence::ANSWER, "params": params})
}

pub(crate) async fn desktop_peer_exchanges() -> serde_json::Value {
    record_desktop_peer_exchanges(false).await
}

async fn record_desktop_peer_exchanges(include_retries: bool) -> serde_json::Value {
    use crate::{approval_public_key::fixture as rsa, presence_statement::Answer};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use p256::ecdsa::SigningKey;
    use serde_json::{json, Value};

    let serving = &[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1];
    let features = &[
        FEATURE_MGMT_V1,
        FEATURE_EFFECTS_V1,
        fed_core::session::FEATURE_SUBSCRIBE_V1,
    ];
    let mut secret = [0x44; 65];
    secret[0] = 1;
    let harness = Harness::new_with_phone_identity(
        serving,
        false,
        PhoneHello::Params(params("Test Desktop", INC_B, features, 60_000)),
        Some((
            DeviceKeypair::from_secret_bytes(&secret).unwrap(),
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
        )),
    )
    .await;
    let ConsentPeer {
        harness,
        session,
        dispatch,
        events,
        ..
    } = ConsentPeer::with_harness(harness, Some(DeviceClass::App), false);
    let app = harness.peer_public;
    let confirmer = PublicKey::from_hex(&"03".repeat(32)).unwrap();
    let fingerprint = app.fingerprint();
    let store = Arc::clone(&harness.store);
    let db = rusqlite::Connection::open(harness.root.join("store.db")).unwrap();
    db.execute("INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class, ceremony_counter) VALUES (?1, 'local_verified', 1, '0', 'computer', 1)", [confirmer.to_hex()]).unwrap();
    db.execute("INSERT INTO remote_pair_permissions (peer_pubkey_hex, pairing_generation, phone, app) VALUES (?1, 1, 0, 1)", [confirmer.to_hex()]).unwrap();
    drop(db);
    let vouch = |id, key: &[u8]| {
        assert!(matches!(
            store
                .approval_key_vouch(
                    confirmer,
                    1,
                    [id; 16],
                    *app.as_bytes(),
                    crate::approval_public_key::ApprovalKey::parse(key).as_ref(),
                    || true,
                )
                .unwrap(),
            Some(fed_core::approval_key::Outcome::Stored { .. })
        ));
    };
    let shutdown = session.shared.shutdown.clone();
    let task = harness.spawn_production_session(session, events);
    let mut peer = ApprovalPeerRecorder {
        harness,
        seq: 0,
        notices: VecDeque::new(),
    };
    let none = peer.call(status(), CallFrameKind::Response).await;
    let body = exchange_reply(&none);
    assert_eq!(body["state"], "none");
    assert!(body.get("fingerprint").is_none());

    let signing = SigningKey::from_slice(&[0x5a; 32]).unwrap();
    vouch(
        1,
        signing.verifying_key().to_encoded_point(false).as_bytes(),
    );
    let mut registered = peer.call(status(), CallFrameKind::Response).await;
    let mut body = exchange_reply(&registered);
    assert_eq!(body["state"], "registered");
    assert!(body["fingerprint"].is_string());
    assert_eq!(body["fleet_records"], true);
    assert!(body["fleet_since_ms"].is_u64());
    crate::consent_key::strip_fleet_for_legacy_vector(&mut body);
    registered["reply"] = json!(serde_json::to_string(&body).unwrap());

    let header = fed_core::frame::subscription_header(&FedHeader::Subscribe {
        id: 1,
        module: "callosum".into(),
        op: presence::WATCH.into(),
    })
    .unwrap();
    let opener = encode_frame(&header, b"{}").unwrap();
    peer.send(&opener).await;
    receive(&mut peer.harness, |header| {
        matches!(header, FedHeader::Open { id: 1 })
    })
    .await;

    let registry = Arc::clone(dispatch.presence().unwrap());
    let open = |id: u64, expires, cancel| {
        let req = PresenceRequest::new(
            format!("{id:032x}"),
            fingerprint.clone(),
            "Confirm this action ✓".into(),
            "example-module".into(),
            expires,
        );
        let registry = Arc::clone(&registry);
        tokio::spawn(
            async move { presence::handle_daemon_request(Some(&registry), req, cancel).await },
        )
    };
    const EXPIRES: u64 = 4_102_444_800_000;
    let active = open(12, EXPIRES, CancellationToken::new());
    let opened = peer.notice().await;
    let notice: Value = serde_json::from_str(&opened).unwrap();
    let wrong = SigningKey::from_slice(&[0x5b; 32]).unwrap();
    let refused = peer
        .call(
            presence_answer(presence::signed(&notice, Answer::Approve, &wrong)),
            CallFrameKind::Error,
        )
        .await;
    let error = exchange_reply(&refused);
    assert_eq!(error["code"], "fed_presence_bad_statement");
    assert_eq!(error["detail"]["reason"], "signature");
    let approval = presence_answer(presence::signed(&notice, Answer::Approve, &signing));
    let p256 = peer.call(approval.clone(), CallFrameKind::Response).await;
    assert_eq!(p256["reply"], "{}");
    assert_presence_reply(active, PresenceOutcome::Verified, None).await;
    let answered = desktop_ended_notice(&mut peer, 12, "answered").await;
    let mut retries = None;
    if include_retries {
        let repeated = peer.call(approval, CallFrameKind::Response).await;
        assert_eq!(repeated, p256);
        let different = peer
            .call(
                presence_answer(presence::unsigned(&notice)),
                CallFrameKind::Error,
            )
            .await;
        assert_eq!(
            exchange_reply(&different)["code"],
            "fed_presence_already_answered"
        );
        retries = Some((repeated, different));
    }

    vouch(2, rsa::SPKI);
    let active = open(13, EXPIRES, CancellationToken::new());
    let rsa_opened = peer.notice().await;
    let notice: Value = serde_json::from_str(&rsa_opened).unwrap();
    let statement = presence::statement_from_notice(&notice, Answer::Approve);
    let signature = STANDARD.encode(rsa::sign(statement.as_bytes(), false));
    let rsa = peer.call(presence_answer(json!({"request_id": notice["request_id"], "statement": statement, "signature": signature})), CallFrameKind::Response).await;
    assert_eq!(rsa["reply"], "{}");
    assert_presence_reply(active, PresenceOutcome::Verified, None).await;
    desktop_ended_notice(&mut peer, 13, "answered").await;

    let active = open(14, EXPIRES, CancellationToken::new());
    let notice = serde_json::from_str(&peer.notice().await).unwrap();
    let decline = peer
        .call(
            presence_answer(presence::unsigned(&notice)),
            CallFrameKind::Response,
        )
        .await;
    assert_eq!(decline["reply"], "{}");
    assert_presence_reply(active, PresenceOutcome::Declined, None).await;
    desktop_ended_notice(&mut peer, 14, "answered").await;

    let cancel = CancellationToken::new();
    let active = open(15, EXPIRES, cancel.clone());
    peer.notice().await;
    cancel.cancel();
    let withdrawn = desktop_ended_notice(&mut peer, 15, "withdrawn").await;
    assert_presence_reply(active, PresenceOutcome::Unavailable, Some("withdrawn")).await;

    // The expiry notice carries no clock value. Only use the live deadline to
    // drive expiry; the open notice for this request is not a published sample.
    let active = open(16, fed_core::time::now_ms() + 500, CancellationToken::new());
    peer.notice().await;
    let expired = desktop_ended_notice(&mut peer, 16, "expired").await;
    assert_presence_reply(active, PresenceOutcome::Unavailable, Some("timed_out")).await;

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    peer.harness.cleanup();
    let mut samples = json!({
        "consent_key_status": {"none": none, "registered": registered},
        "presence_watch": {"subscribe_frame_hex": hex::encode(opener), "opened": opened,
            "rsa_opened": rsa_opened, "ended": {"answered": answered, "expired": expired, "withdrawn": withdrawn}},
        "presence_answer": {"p256": p256, "rsa": rsa, "unsigned_decline": decline, "bad_statement": refused},
    });
    if let Some((repeated, different)) = retries {
        samples["presence_answer"]["repeated_approval"] = repeated;
        samples["presence_answer"]["different_decision"] = different;
    }
    samples
}

#[tokio::test]
async fn desktop_approver_presence_query_vectors_match_production() {
    use serde_json::json;

    let mut cases = record_desktop_peer_exchanges(true).await;
    cases["tag"] = json!("desktop-approver-v2.7");
    let catalog = snapshot_for(Some(DeviceClass::App), false, true).await;
    let mut operations = callosum_operations(&catalog).unwrap();
    let operations_list = operations.as_array_mut().unwrap();
    assert!(operations_list.contains(&json!({"name": presence::ANSWER, "kind": "query"})));
    // The released catalog predates the standing query; the current catalog is checked separately.
    let len = operations_list.len();
    operations_list.retain(|operation| {
        operation != &json!({"name": crate::consent_key::STANDING_OPERATION, "kind": "query"})
    });
    assert_eq!(operations_list.len() + 1, len);
    cases["catalog"] = json!({"module_id": "callosum", "management": {"operations": operations}});

    let mut generated = serde_json::to_vec_pretty(&cases).unwrap();
    generated.push(b'\n');
    if let Some(output) = std::env::var_os("WRITE_DESKTOP_APPROVER_PRESENCE_QUERY_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/desktop-approver-v2.7/cases.json");
        assert_eq!(std::fs::read(path).unwrap(), generated);
    }
}

async fn desktop_ended_notice(peer: &mut ApprovalPeerRecorder, id: u64, reason: &str) -> String {
    let notice = peer.notice().await;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&notice).unwrap(),
        serde_json::json!({"request_id": format!("{id:032x}"), "ended": reason})
    );
    notice
}

async fn assert_presence_reply(
    task: tokio::task::JoinHandle<subc_protocol::session::PresenceReply>,
    outcome: PresenceOutcome,
    reason: Option<&str>,
) {
    let reply = tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.outcome, outcome);
    assert_eq!(reply.reason.as_deref(), reason);
}

async fn removal_sample_peer(class: DeviceClass, secret_byte: u8) -> ConsentPeer {
    let serving = &[FEATURE_MGMT_V1];
    let features = &[FEATURE_MGMT_V1, FEATURE_EFFECTS_V1];
    let mut secret = [secret_byte; 65];
    secret[0] = 1;
    let harness = Harness::new_with_phone_identity(
        serving,
        false,
        PhoneHello::Params(params("Test device", INC_B, features, 60_000)),
        Some((
            DeviceKeypair::from_secret_bytes(&secret).unwrap(),
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
        )),
    )
    .await;
    ConsentPeer::with_harness(harness, Some(class), class == DeviceClass::Phone)
}

fn paired_devices_runtime(peer: &ConsentPeer) -> Arc<RendezvousRuntime> {
    use crate::sharing::{tests::entry, Declarations};
    peer.session.shared.sharing.catalog(
        &peer.harness.store,
        &Declarations::from_catalog(&[entry(
            "claustrum",
            &[],
            Some(serde_json::json!({"shares": []})),
            true,
        )]),
    );
    build_runtimes_with_control(Arc::clone(&peer.session.shared)).2
}

fn inventory_caller() -> subc_protocol::Principal {
    subc_protocol::Principal::Reserved {
        module_id: "claustrum".into(),
    }
}

fn inventory_row(bytes: &[u8], peer: PublicKey) -> serde_json::Value {
    let reply: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    reply["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["fingerprint"] == peer.fingerprint())
        .unwrap()
        .clone()
}

async fn read_inventory_row(
    runtime: &Arc<RendezvousRuntime>,
    peer: &ConsentPeer,
) -> serde_json::Value {
    let outcome = crate::paired_devices_read::handle_value(
        Some(runtime),
        Some(&peer.session.shared.keypair),
        Some(&inventory_caller()),
        &serde_json::json!({"method": crate::PAIRED_DEVICES_READ_OPERATION, "params": {}}),
    )
    .await;
    let subc_client_rs::HandlerOutcome::Response(bytes) = outcome else {
        panic!("expected a paired-devices response: {outcome:?}");
    };
    inventory_row(&bytes, peer.harness.peer_public)
}

pub(crate) async fn phone_removal_samples() -> serde_json::Value {
    use serde_json::json;

    let mut peer = removal_sample_peer(DeviceClass::Phone, 0x45).await;
    let runtime = paired_devices_runtime(&peer);
    let without_key = read_inventory_row(&runtime, &peer).await;
    assert!(without_key.get("approval_key_fingerprint").is_none());
    let registered = body(&peer.call(1, register()).await);
    assert_eq!(registered["state"], "registered");
    let with_key = read_inventory_row(&runtime, &peer).await;
    assert_eq!(
        with_key["approval_key_fingerprint"],
        registered["fingerprint"]
    );
    assert_eq!(with_key["approval_key_source"], "self");
    let removed = peer.exchange(2, remove()).await;
    assert_eq!(exchange_reply(&removed), json!({"state": "removed"}));
    let status = peer.exchange(3, status()).await;
    assert_eq!(exchange_reply(&status)["state"], "none");
    assert!(exchange_reply(&status).get("fingerprint").is_none());
    assert_eq!(read_inventory_row(&runtime, &peer).await, without_key);
    drop(runtime);
    peer.cleanup();
    json!({"remove": removed, "status": status})
}

pub(crate) async fn app_removal_samples() -> serde_json::Value {
    use crate::approval_public_key::{fixture as rsa, ApprovalKey};
    use serde_json::{json, Value};

    let mut peer = removal_sample_peer(DeviceClass::App, 0x44).await;
    let app = peer.harness.peer_public;
    let confirmer = PublicKey::from_hex(&"03".repeat(32)).unwrap();
    let other = PublicKey::from_hex(&"04".repeat(32)).unwrap();
    let db = rusqlite::Connection::open(peer.harness.root.join("store.db")).unwrap();
    for (device, class) in [(confirmer, "computer"), (other, "phone")] {
        db.execute(
            "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class, ceremony_counter) VALUES (?1, 'local_verified', 1, '0', ?2, 1)",
            rusqlite::params![device.to_hex(), class],
        )
        .unwrap();
    }
    db.execute("INSERT INTO remote_pair_permissions (peer_pubkey_hex, pairing_generation, phone, app) VALUES (?1, 1, 0, 1)", [confirmer.to_hex()]).unwrap();
    drop(db);

    let signing = p256::ecdsa::SigningKey::from_slice(&[0x5a; 32]).unwrap();
    let point = signing.verifying_key().to_encoded_point(false);
    peer.harness
        .store
        .consent_key_register(other, 1, point.as_bytes().try_into().unwrap(), || 1)
        .unwrap()
        .unwrap();
    let runtime = paired_devices_runtime(&peer);
    let cancel = CancellationToken::new();
    let (notices, mut received) = mpsc::channel(8);
    let watch = tokio::spawn({
        let runtime = Arc::clone(&runtime);
        let keypair = Arc::clone(&peer.session.shared.keypair);
        let cancel = cancel.clone();
        async move {
            crate::paired_devices_read::serve_watch(
                Some(&runtime),
                Some(&keypair),
                Some(&inventory_caller()),
                &json!({"method": crate::PAIRED_DEVICES_WATCH_OPERATION, "params": {}}),
                |bytes| {
                    let notices = notices.clone();
                    async move { notices.send(bytes).await.is_ok() }
                },
                cancel.cancelled(),
                Duration::ZERO,
                Duration::from_secs(3600),
            )
            .await
        }
    });
    async fn next_row(received: &mut mpsc::Receiver<Vec<u8>>, app: PublicKey) -> Value {
        let bytes = tokio::time::timeout(Duration::from_secs(30), received.recv())
            .await
            .expect("paired-devices watch did not emit on the pairing signal")
            .unwrap();
        inventory_row(&bytes, app)
    }

    let initial = next_row(&mut received, app).await;
    assert!(initial.get("approval_key_fingerprint").is_none());
    let mut cases = serde_json::Map::new();
    for (id, name, bytes, fingerprint) in [
        (
            1,
            "p256",
            point.as_bytes(),
            crate::consent_statement::key_fingerprint(point.as_bytes()),
        ),
        (2, "rsa", rsa::SPKI, rsa::FINGERPRINT.to_owned()),
    ] {
        assert!(matches!(
            peer.harness
                .store
                .approval_key_vouch(
                    confirmer,
                    1,
                    [id; 16],
                    *app.as_bytes(),
                    ApprovalKey::parse(bytes).as_ref(),
                    || true,
                )
                .unwrap(),
            Some(fed_core::approval_key::Outcome::Stored { .. })
        ));
        let mut before = next_row(&mut received, app).await;
        assert_eq!(before["approval_key_fingerprint"], fingerprint);
        assert_eq!(before, read_inventory_row(&runtime, &peer).await);

        let removed = peer.exchange(u64::from(id), remove()).await;
        assert_eq!(exchange_reply(&removed), json!({"state":"removed"}));
        let after = next_row(&mut received, app).await;
        assert_eq!(after, initial);
        assert_eq!(after, read_inventory_row(&runtime, &peer).await);
        assert_eq!(before["fleet_records"], true);
        crate::paired_devices_read::strip_desktop_approval_fields_for_legacy_vector(&mut before);
        cases.insert(
            name.to_owned(),
            json!({"remove": removed, "paired_devices": {"before": before, "after": after}}),
        );
    }

    let none = peer.exchange(3, remove()).await;
    assert_eq!(exchange_reply(&none), json!({"state":"none"}));
    assert_eq!(
        peer.harness
            .store
            .consent_key_status(other, 1)
            .unwrap()
            .unwrap()
            .unwrap()
            .as_bytes(),
        point.as_bytes(),
    );
    assert_eq!(peer.dispatch.dispatched_calls(), 0);
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(30), watch)
        .await
        .unwrap()
        .unwrap();
    drop(runtime);
    peer.cleanup();
    cases.insert("none".into(), none);
    Value::Object(cases)
}

#[tokio::test]
async fn desktop_approver_remove_vectors_match_production() {
    let samples = serde_json::json!({
        "tag": "desktop-approver-v2.2",
        "app": app_removal_samples().await,
        "phone": phone_removal_samples().await,
    });
    let mut generated = serde_json::to_vec_pretty(&samples).unwrap();
    generated.push(b'\n');
    if let Some(output) = std::env::var_os("WRITE_DESKTOP_APPROVER_REMOVE_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/desktop-approver-v2.2/cases.json");
        assert_eq!(std::fs::read(path).unwrap(), generated);
    }
}

/// A Desktop's change is in flight and waits for that Desktop's own
/// confirmation, whose notice has just arrived on its presence watch, id 1.
struct WaitingChange {
    harness: Harness,
    dispatch: Arc<ConsumerDispatchShared>,
    /// A permit lets the change finish.
    gate: Arc<tokio::sync::Semaphore>,
    drain: Arc<crate::forwarder::ServingDrain>,
    shutdown: CancellationToken,
    session: tokio::task::JoinHandle<CloseReason>,
    change: EffectRef,
    key: p256::ecdsa::SigningKey,
    notice: serde_json::Value,
    reply: tokio::task::JoinHandle<subc_protocol::session::PresenceReply>,
}

async fn change_waiting_for_its_own_confirmation() -> WaitingChange {
    use p256::ecdsa::SigningKey;
    use serde_json::Value;

    let harness = Harness::new(&[
        FEATURE_MGMT_V1,
        FEATURE_EFFECTS_V1,
        fed_core::session::FEATURE_SUBSCRIBE_V1,
    ])
    .await;
    let ConsentPeer {
        mut harness,
        session,
        dispatch,
        events,
        ..
    } = ConsentPeer::with_exposure(
        harness,
        Some(DeviceClass::App),
        false,
        &[ExposeEntry::Tool {
            module: "remote".into(),
            tool: "mutate".into(),
        }],
    );
    let device = harness.peer_public;
    let fingerprint = device.fingerprint();
    let confirmer = PublicKey::from_hex(&"03".repeat(32)).unwrap();
    let db = rusqlite::Connection::open(harness.root.join("store.db")).unwrap();
    db.execute("INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class, ceremony_counter) VALUES (?1, 'local_verified', 1, '0', 'computer', 1)", [confirmer.to_hex()]).unwrap();
    db.execute("INSERT INTO remote_pair_permissions (peer_pubkey_hex, pairing_generation, phone, app) VALUES (?1, 1, 0, 1)", [confirmer.to_hex()]).unwrap();
    drop(db);
    let key = SigningKey::from_slice(&[0x5a; 32]).unwrap();
    let point = key.verifying_key().to_encoded_point(false);
    assert!(matches!(
        harness
            .store
            .approval_key_vouch(
                confirmer,
                1,
                [1; 16],
                *device.as_bytes(),
                crate::approval_public_key::ApprovalKey::parse(point.as_bytes()).as_ref(),
                || true
            )
            .unwrap(),
        Some(fed_core::approval_key::Outcome::Stored { .. })
    ));
    let mut module = sender_local_module("remote".into(), vec!["mutate".into()], vec![]);
    module.tools[0].execution_mode = WireExecutionMode::Mutating;
    let local = sender_local_catalog(1, vec![module]);
    harness.register_access_catalog(&session, &local);
    session
        .shared
        .catalog_tx
        .send_replace(Some(Ok(Arc::new(local))));
    let gate = dispatch.gate_dispatches();
    let shutdown = session.shared.shutdown.clone();
    let drain = Arc::clone(session.shared.health.serving_drain());
    let task = harness.spawn_production_session(session, events);

    let header = fed_core::frame::subscription_header(&FedHeader::Subscribe {
        id: 1,
        module: "callosum".into(),
        op: presence::WATCH.into(),
    })
    .unwrap();
    harness
        .peer_noise
        .send_all(
            &mut harness.peer_stream,
            &encode_frame(&header, b"{}").unwrap(),
        )
        .await
        .unwrap();
    receive(&mut harness, |header| {
        matches!(header, FedHeader::Open { id: 1 })
    })
    .await;

    // Keep a real ledgered change in dispatch while the daemon asks for presence.
    let change = EffectRef {
        incarnation: INC_B.into(),
        seq: 1,
    };
    harness.send_mutating_call(&change).await;
    wait_for_dispatched_calls(&dispatch, 1, "change never entered dispatch").await;

    let registry = Arc::clone(dispatch.presence().unwrap());
    let req = PresenceRequest::new(
        "12".repeat(16),
        fingerprint.clone(),
        "Confirm this action".into(),
        "example-module".into(),
        fed_core::time::now_ms() + 30_000,
    );
    let reply = tokio::spawn(async move {
        presence::handle_daemon_request(Some(&registry), req, CancellationToken::new()).await
    });
    let notice = receive(&mut harness, |header| {
        matches!(header, FedHeader::Notice { id: 1, .. })
    })
    .await;
    let notice: Value = serde_json::from_slice(&notice.body).unwrap();
    assert_eq!(notice["device_fingerprint"], fingerprint);
    WaitingChange {
        harness,
        dispatch,
        gate,
        drain,
        shutdown,
        session: task,
        change,
        key,
        notice,
        reply,
    }
}

#[tokio::test]
async fn desktop_approval_presence_query_completes_while_a_change_is_in_flight() {
    use crate::presence_statement::Answer;
    use p256::ecdsa::SigningKey;
    use serde_json::{json, Value};

    let WaitingChange {
        mut harness,
        gate,
        shutdown,
        session: task,
        change,
        key,
        notice,
        reply,
        ..
    } = change_waiting_for_its_own_confirmation().await;
    let wrong = SigningKey::from_slice(&[0x5b; 32]).unwrap();
    let approve = presence::signed(&notice, Answer::Approve, &key);
    for (seq, params, expected) in [
        (
            2,
            presence::signed(&notice, Answer::Approve, &wrong),
            "fed_presence_bad_statement",
        ),
        (3, approve.clone(), "response"),
        (4, approve, "response"),
        (
            5,
            presence::unsigned(&notice),
            "fed_presence_already_answered",
        ),
    ] {
        let header = call_header(
            INC_B,
            seq,
            "callosum",
            Some(&CallSurface::Management),
            Some(false),
            None,
            30_000,
        );
        let body = serde_json::to_vec(&presence_answer(params)).unwrap();
        harness
            .peer_noise
            .send_all(
                &mut harness.peer_stream,
                &encode_frame(&header, &body).unwrap(),
            )
            .await
            .unwrap();
        let terminal = receive(&mut harness, |header| {
            matches!(header, FedHeader::CallFrame { last: true, .. })
        })
        .await;
        let FedHeader::CallFrame { effect, .. } = terminal.header else {
            unreachable!()
        };
        assert_eq!(effect.seq, seq, "the held change must not complete yet");
        let body: Value = serde_json::from_slice(&terminal.body).unwrap();
        if expected == "response" {
            assert_eq!(body, json!({}));
        } else {
            assert_eq!(body["code"], expected, "presence answer {seq}: {body}");
            if seq == 2 {
                assert_eq!(body["detail"]["reason"], "signature");
            }
        }
    }
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(30), reply)
            .await
            .unwrap()
            .unwrap()
            .outcome,
        PresenceOutcome::Verified
    );
    gate.add_permits(1);
    let terminal = receive(&mut harness, |header| matches!(header, FedHeader::CallFrame { effect, last: true, .. } if *effect == change)).await;
    assert_eq!(terminal.body, b"forwarded to the daemon");
    harness.store.flush_read_summaries().await;

    let path = harness.root.join("store.db");
    let db = rusqlite::Connection::open(&path).unwrap();
    let count = |sql| db.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap();
    assert_eq!(count("SELECT count(*) FROM dedup_ledger WHERE seq = 1"), 1);
    assert_eq!(count("SELECT count(*) FROM dedup_ledger WHERE seq <> 1"), 0);
    assert_eq!(count("SELECT count(*) FROM send_log"), 0);
    let rows = crate::store::audit_cli_rows(&path).unwrap();
    let answers: Vec<_> = rows
        .iter()
        .filter(|row| row.module == "callosum" && row.tool == presence::ANSWER)
        .collect();
    assert_eq!(
        answers
            .iter()
            .map(|row| (row.seq, row.outcome.as_deref()))
            .collect::<Vec<_>>(),
        vec![
            (2, Some("fed_presence_bad_statement")),
            (3, Some("response")),
            (4, Some("response")),
            (5, Some("fed_presence_already_answered")),
        ]
    );
    assert!(answers[2].ts_unix_ms.abs_diff(answers[1].ts_unix_ms) < 60_000);
    for row in answers {
        assert_eq!(row.detail, None);
    }
    shutdown.cancel();
    task.await.unwrap();
    harness.cleanup();
}

#[tokio::test]
async fn presence_answer_from_a_legacy_phone_is_ledgered_and_replays() {
    use crate::presence_statement::Answer;
    use p256::ecdsa::SigningKey;
    use serde_json::json;

    let ConsentPeer {
        harness,
        session,
        dispatch,
        events,
        offers,
        ..
    } = ConsentPeer::new(Some(DeviceClass::Phone), true).await;
    let shutdown = session.shared.shutdown.clone();
    let task = harness.spawn_production_session(session, events);
    let mut peer = ApprovalPeerRecorder {
        harness,
        seq: 0,
        notices: VecDeque::new(),
    };
    let registered = peer
        .call_at(1, true, register(), CallFrameKind::Response)
        .await;
    assert_eq!(exchange_reply(&registered)["state"], "registered");
    assert_eq!(offers.take(), [phone_offer(&peer.harness)]);

    let header = fed_core::frame::subscription_header(&FedHeader::Subscribe {
        id: 1,
        module: "callosum".into(),
        op: presence::WATCH.into(),
    })
    .unwrap();
    peer.send(&encode_frame(&header, b"{}").unwrap()).await;
    receive(&mut peer.harness, |header| {
        matches!(header, FedHeader::Open { id: 1 })
    })
    .await;

    let registry = Arc::clone(dispatch.presence().unwrap());
    let req = PresenceRequest::new(
        "12".repeat(16),
        peer.harness.peer_public.fingerprint(),
        "Confirm this action".into(),
        "example-module".into(),
        fed_core::time::now_ms() + 30_000,
    );
    let reply = tokio::spawn(async move {
        presence::handle_daemon_request(Some(&registry), req, CancellationToken::new()).await
    });
    let notice = serde_json::from_str(&peer.notice().await).unwrap();
    let key = SigningKey::from_slice(&[0x5a; 32]).unwrap();
    let answer = presence_answer(presence::signed(&notice, Answer::Approve, &key));
    let accepted = peer
        .call_at(2, true, answer.clone(), CallFrameKind::Response)
        .await;
    assert_eq!(exchange_reply(&accepted), json!({}));
    assert_presence_reply(reply, PresenceOutcome::Verified, None).await;
    assert_eq!(
        peer.call_at(2, true, answer, CallFrameKind::Response).await,
        accepted
    );

    let path = peer.harness.root.join("store.db");
    let db = rusqlite::Connection::open(&path).unwrap();
    let recorded: (String, String, Vec<u8>) = db.query_row(
        "SELECT state, outcome_kind, outcome_body FROM dedup_ledger WHERE incarnation = ?1 AND seq = 2",
        [INC_B],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).unwrap();
    assert_eq!(
        recorded,
        ("recorded".into(), "response".into(), b"{}".to_vec())
    );
    let rows = crate::store::audit_cli_rows(&path).unwrap();
    let answers: Vec<_> = rows
        .iter()
        .filter(|row| row.incarnation == INC_B && row.seq == 2)
        .collect();
    assert_eq!(
        answers
            .iter()
            .map(|row| (
                row.tool.as_str(),
                row.decision.as_str(),
                row.outcome.as_deref()
            ))
            .collect::<Vec<_>>(),
        vec![
            (presence::ANSWER, "allowed", None),
            (presence::ANSWER, "settled", Some("response")),
            ("", "replayed", Some("response")),
        ]
    );
    for row in answers {
        assert_eq!(row.detail, None);
    }
    assert!(offers.take().is_empty());

    shutdown.cancel();
    task.await.unwrap();
    peer.harness.cleanup();
}

fn phone_offer(harness: &Harness) -> ApproverKey {
    ApproverKey::paired(
        ApproverKind::Phone,
        ApproverAlg::P256,
        key(),
        harness.peer_public.to_hex(),
        format!("{}:0", harness.store.incarnation()),
        None,
    )
}

#[tokio::test]
async fn an_attested_phone_registers_and_reads_its_key_without_any_exposure() {
    let mut peer = ConsentPeer::new(Some(DeviceClass::Phone), true).await;
    let initial = body(&peer.call(1, status()).await);
    assert_eq!(
        initial,
        serde_json::json!({
            "state": "none",
            "computer": "01".repeat(32),
            "device_fingerprint": peer.harness.peer_public.fingerprint(),
            "pairing_id": format!("{}:0", peer.harness.store.incarnation()),
        })
    );
    let registered = peer.call(2, register()).await;
    assert_eq!(registered.kind, "response", "{:?}", body(&registered));
    assert_eq!(body(&registered)["state"], "registered");
    for field in ["computer", "device_fingerprint", "pairing_id"] {
        assert_eq!(body(&registered)[field], initial[field]);
    }
    // A retry of the same effect replays the recorded reply instead of
    // registering again (which would answer `already_registered`).
    assert_eq!(body(&peer.call(2, register()).await)["state"], "registered");
    assert_eq!(body(&peer.call(3, status()).await)["state"], "registered");
    let expected_offer = phone_offer(&peer.harness);
    assert_eq!(
        peer.offers.take().as_slice(),
        std::slice::from_ref(&expected_offer)
    );

    // A new call with the same bytes is a live registration, not a ledger replay.
    let repeated = peer.call(4, register()).await;
    assert_eq!(body(&repeated)["state"], "already_registered");
    assert_eq!(peer.offers.take(), [expected_offer]);

    // The session has stopped offering even if the serving ledger still completes a call.
    peer.offer_session.cancel();
    let after_disconnect = peer.call(5, register()).await;
    assert_eq!(after_disconnect.kind, repeated.kind);
    assert_eq!(body(&after_disconnect), body(&repeated));
    assert!(peer.offers.take().is_empty());
    assert_eq!(
        peer.dispatch.dispatched_calls(),
        0,
        "served by callosum itself, never forwarded to the daemon"
    );
    peer.cleanup();
}

#[tokio::test]
async fn consent_key_remove_ends_open_presence_and_refuses_a_late_answer() {
    use serde_json::{json, Value};

    let mut peer = ConsentPeer::new(Some(DeviceClass::Phone), true).await;
    assert_eq!(body(&peer.call(1, register()).await)["state"], "registered");
    let registry = Arc::clone(peer.dispatch.presence().unwrap());
    let mut watch = registry
        .watch_opts(
            peer.harness.peer_public,
            peer.session.pairing_counter,
            crate::presence::WatchOptions::default(),
        )
        .await
        .unwrap();
    let request = |id: u64| {
        PresenceRequest::new(
            format!("{id:032x}"),
            peer.harness.peer_public.fingerprint(),
            "Confirm this action".into(),
            "example-module".into(),
            fed_core::time::now_ms() + 60_000,
        )
    };
    let active = request(1);
    let later = request(2);
    let after_register = request(3);
    let waiting = {
        let registry = Arc::clone(&registry);
        tokio::spawn(async move { registry.request(active, CancellationToken::new()).await })
    };
    let opened: Value = serde_json::from_slice(
        &tokio::time::timeout(Duration::from_secs(30), watch.next())
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(opened["request_id"], format!("{:032x}", 1));

    assert_eq!(
        body(&peer.call(2, remove()).await),
        json!({"state": "removed"})
    );
    assert_presence_reply(waiting, PresenceOutcome::Unavailable, Some("no_key")).await;
    let ended: Value = serde_json::from_slice(
        &tokio::time::timeout(Duration::from_secs(30), watch.next())
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        ended,
        json!({"request_id": opened["request_id"], "ended": "withdrawn"})
    );

    let signing = p256::ecdsa::SigningKey::from_slice(&[0x5a; 32]).unwrap();
    let answer = presence_answer(presence::signed(
        &opened,
        crate::presence_statement::Answer::Approve,
        &signing,
    ));
    assert_eq!(
        body(&peer.call(3, answer.clone()).await)["code"],
        "fed_presence_unknown"
    );
    assert_eq!(
        registry
            .request(later, CancellationToken::new())
            .await
            .reason
            .as_deref(),
        Some("no_key")
    );
    // Re-registering the same key cannot make the otherwise valid late answer
    // usable for the request that was open at removal.
    assert_eq!(body(&peer.call(4, register()).await)["state"], "registered");
    assert_eq!(
        body(&peer.call(5, answer).await)["code"],
        "fed_presence_unknown"
    );

    let cancel = CancellationToken::new();
    let waiting = {
        let cancel = cancel.clone();
        tokio::spawn(async move { registry.request(after_register, cancel).await })
    };
    let opened: Value = serde_json::from_slice(
        &tokio::time::timeout(Duration::from_secs(30), watch.next())
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(opened["request_id"], format!("{:032x}", 3));
    cancel.cancel();
    assert_presence_reply(waiting, PresenceOutcome::Unavailable, Some("withdrawn")).await;
    peer.cleanup();
}

#[tokio::test]
async fn consent_key_remove_refuses_params_does_not_prompt_and_is_repeatable() {
    use serde_json::json;

    let mut peer = ConsentPeer::new(Some(DeviceClass::Phone), true).await;
    let registered = body(&peer.call(1, register()).await);
    assert_eq!(registered["state"], "registered");
    assert_eq!(peer.offers.take().len(), 1);
    for (seq, params, code) in [
        (2, json!({"device": "other"}), "consent_key_invalid"),
        (3, json!(null), "fed_bad_call"),
    ] {
        let bad = json!({"method": REMOVE_OPERATION, "params": params});
        assert_eq!(body(&peer.call(seq, bad).await)["code"], code);
    }
    assert_eq!(
        body(&peer.call(4, status()).await)["fingerprint"],
        registered["fingerprint"]
    );
    assert_eq!(
        body(&peer.call(5, remove()).await),
        json!({"state": "removed"})
    );
    assert_eq!(
        body(&peer.call(5, remove()).await),
        json!({"state": "removed"}),
        "same effect replays"
    );
    assert_eq!(
        body(&peer.call(6, remove()).await),
        json!({"state": "none"})
    );
    let status = body(&peer.call(7, status()).await);
    assert_eq!(status["state"], "none");
    assert!(status.get("fingerprint").is_none());
    assert!(peer.offers.take().is_empty());
    assert_eq!(peer.dispatch.dispatched_calls(), 0);
    let audit = crate::store::audit_cli_rows(&peer.harness.root.join("store.db")).unwrap();
    for seq in [5, 6] {
        assert!(audit.iter().any(|row| {
            row.peer_fingerprint == peer.harness.peer_fp
                && row.seq == seq
                && row.tool == REMOVE_OPERATION
                && row.decision == "settled"
                && row.outcome.as_deref() == Some("response")
        }));
    }
    peer.cleanup();
}

#[tokio::test]
async fn an_attested_phone_accepts_p256_but_not_an_rsa_approval_key() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

    let mut peer = ConsentPeer::new(Some(DeviceClass::Phone), true).await;
    let registered = body(&peer.call(1, register()).await);
    assert_eq!(registered["state"], "registered");
    let mut rsa = register();
    rsa["params"]["public_key"] = URL_SAFE_NO_PAD
        .encode(crate::approval_public_key::fixture::SPKI)
        .into();
    assert_eq!(
        body(&peer.call(2, rsa).await)["code"],
        "consent_key_invalid"
    );
    let mut status = body(&peer.call(3, status()).await);
    assert_eq!(status["fleet_records"], true);
    assert!(status["fleet_since_ms"].is_u64());
    crate::consent_key::strip_fleet_for_legacy_vector(&mut status);
    assert_eq!(status, registered);
    peer.cleanup();
}

#[tokio::test]
async fn consent_key_calls_cannot_cross_the_sessions_pairing_boundary() {
    let mut peer = ConsentPeer::new(Some(DeviceClass::Phone), true).await;
    let before = body(&peer.call(1, status()).await);
    assert_eq!(before["state"], "none");
    assert_eq!(
        body(&peer.call(2, standing()).await),
        serde_json::json!({"approving": "no_key"})
    );
    // A new pairing changes the stored `ceremony_counter` before the old
    // session is fenced in memory.
    {
        let conn = rusqlite::Connection::open(peer.harness.root.join("store.db")).unwrap();
        assert_eq!(conn.execute(
            "UPDATE roster SET ceremony_counter = ceremony_counter + 1 WHERE peer_pubkey_hex = ?1",
            [peer.harness.peer_public.to_hex()],
        ).unwrap(), 1);
    }
    assert_eq!(
        body(&peer.call(3, register()).await)["code"],
        "consent_key_unavailable"
    );
    assert_eq!(
        body(&peer.call(4, status()).await)["code"],
        "consent_key_unavailable"
    );
    assert_eq!(
        body(&peer.call(5, standing()).await)["code"],
        "tap_key_unavailable"
    );
    assert!(peer.harness.store.consent_key_owners().unwrap().is_empty());
    let key = p256::ecdsa::SigningKey::from_slice(&[0x5a; 32]).unwrap();
    let bytes = key.verifying_key().to_encoded_point(false);
    let device = peer.harness.peer_public;
    let new_counter = peer.session.pairing_counter.unwrap() + 1;
    assert!(peer
        .harness
        .store
        .consent_key_register(
            device,
            new_counter,
            bytes.as_bytes().try_into().unwrap(),
            || 1
        )
        .unwrap()
        .is_some());
    assert_eq!(
        body(&peer.call(6, remove()).await)["code"],
        "consent_key_unavailable"
    );
    assert_eq!(
        peer.harness.store.consent_key_owners().unwrap(),
        vec![(
            device,
            crate::store::pairing_id(peer.harness.store.incarnation(), new_counter)
        )]
    );
    assert!(peer.offers.take().is_empty());
    peer.cleanup();
}

#[tokio::test]
async fn sims_computers_unknown_classes_and_unattested_phones_are_refused() {
    let mut admitted = ConsentPeer::new(Some(DeviceClass::Phone), true).await;
    assert_eq!(
        body(&admitted.call(1, standing()).await),
        serde_json::json!({"approving": "no_key"})
    );
    admitted.cleanup();
    for (class, release_build) in [
        // A phone session whose App Attest assertion did not verify, like a
        // test simulator paired with class phone.
        (Some(DeviceClass::Phone), false),
        (Some(DeviceClass::Sim), true),
        (Some(DeviceClass::Computer), true),
        (None, true),
    ] {
        let mut peer = ConsentPeer::new(class, release_build).await;
        for (seq, call) in [register(), status(), remove(), standing()]
            .into_iter()
            .enumerate()
        {
            let frame = peer.call(seq as u64 + 1, call).await;
            assert_eq!(
                body(&frame)["code"],
                "fed_not_exposed",
                "{class:?} release_build={release_build}"
            );
        }
        assert!(peer.harness.store.consent_key_owners().unwrap().is_empty());
        assert_eq!(peer.dispatch.dispatched_calls(), 0);
        peer.cleanup();
    }
}

#[tokio::test]
async fn desktop_approval_app_can_read_key_status_but_cannot_register() {
    for release_build in [false, true] {
        let mut peer = ConsentPeer::new(Some(DeviceClass::App), release_build).await;
        assert_eq!(
            body(&peer.call(1, register()).await)["code"],
            "fed_not_exposed"
        );
        assert_eq!(body(&peer.call(2, status()).await)["state"], "none");
        assert_eq!(
            body(&peer.call(3, standing()).await),
            serde_json::json!({"approving": "no_key"})
        );
        assert!(peer.harness.store.consent_key_owners().unwrap().is_empty());
        assert_eq!(peer.dispatch.dispatched_calls(), 0);
        peer.cleanup();
    }
}

#[tokio::test]
async fn the_final_start_fence_admits_only_a_current_phone() {
    for (class, admitted) in [
        (Some(DeviceClass::Phone), true),
        (Some(DeviceClass::Sim), false),
        (Some(DeviceClass::App), false),
        (Some(DeviceClass::Computer), false),
        (None, false),
    ] {
        let peer = ConsentPeer::new(class, true).await;
        let snapshot = peer.harness.admission.authority_snapshot();
        let started = peer.harness.admission.final_start_checked(
            &peer.session.peer,
            CallSurfaceKind::Management,
            "callosum",
            REGISTER_OPERATION,
            &snapshot,
        );
        assert_eq!(started.is_ok(), admitted, "{class:?}");
        if let Err(code) = started {
            assert_eq!(code, "fed_not_exposed");
        }
        peer.cleanup();
    }
}

/// The operations a catalog snapshot lists under module `callosum`, or
/// `None` when it has no `callosum` entry.
fn callosum_operations(frame: &FedFrame) -> Option<serde_json::Value> {
    let body: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
    body["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|module| module["module_id"] == "callosum")
        .map(|module| module["management"]["operations"].clone())
}

/// The snapshot a session sends for one local module, given the peer's
/// class and whether the session's App Attest assertion verified.
async fn snapshot_for(class: Option<DeviceClass>, release_build: bool, watches: bool) -> FedFrame {
    let mut features = vec![FEATURE_MGMT_V1];
    if watches {
        features.push(fed_core::session::FEATURE_SUBSCRIBE_V1);
    }
    let mut harness = Harness::new(&features).await;
    let exposure = [ExposeEntry::Operation {
        module: "quota".into(),
        operation: "usage.get".into(),
    }];
    let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, _events, dispatch, _link) =
        harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog);
    dispatch.install_presence(PresenceRegistry::new(
        Arc::clone(&harness.store),
        session.shared.keypair.public(),
        None,
        Arc::clone(session.shared.health.serving_drain()),
        move |_| release_build,
    ));
    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = class;
    assert!(harness.admission.publish_roster_entry(entry));
    session
        .release_build
        .store(release_build, Ordering::Release);
    let local = sender_local_catalog(
        1,
        vec![sender_local_module(
            "quota".into(),
            vec![],
            vec!["usage.get".into()],
        )],
    );
    harness.register_access_catalog(&session, &local);
    session.send_snapshot(&local, &mut None).await;
    let frame = harness.next_peer_catalog_frame().await;
    drop(session);
    harness.cleanup();
    frame
}

#[tokio::test]
async fn consent_key_catalog_keeps_phone_proof_and_omits_registration_for_apps() {
    let frame = snapshot_for(Some(DeviceClass::Phone), true, false).await;
    assert_eq!(
        callosum_operations(&frame),
        Some(serde_json::json!([
            {"name": REGISTER_OPERATION, "kind": "mutate"},
            {"name": STATUS_OPERATION, "kind": "query"},
            {"name": REMOVE_OPERATION, "kind": "mutate"},
            {"name": crate::consent_key::STANDING_OPERATION, "kind": "query"},
            {"name": crate::tap_key::REGISTER, "kind": "mutate"},
            {"name": crate::tap_key::STATUS, "kind": "query"},
            {"name": presence::ANSWER, "kind": "query"},
            {"name": "callosum.presence_request_status", "kind": "query"},
            {"name": "callosum.own_declared_operations_read", "kind": "query"},
            {"name": "callosum.own_proof_read", "kind": "query"},
        ]))
    );
    let app = snapshot_for(Some(DeviceClass::App), false, true).await;
    assert_eq!(
        callosum_operations(&app),
        Some(serde_json::json!([
            {"name": STATUS_OPERATION, "kind": "query"},
            {"name": REMOVE_OPERATION, "kind": "mutate"},
            {"name": crate::consent_key::STANDING_OPERATION, "kind": "query"},
            {"name": crate::tap_key::REGISTER, "kind": "mutate"},
            {"name": crate::tap_key::STATUS, "kind": "query"},
            {"name": presence::ANSWER, "kind": "query"},
            {"name": "callosum.presence_request_status", "kind": "query"},
            {"name": presence::WATCH, "kind": "query", "delivery": "watch"},
        ]))
    );
    for (class, release_build) in [
        (Some(DeviceClass::Phone), false),
        (Some(DeviceClass::Sim), true),
        (Some(DeviceClass::Computer), true),
        (None, true),
    ] {
        let own_declared = matches!(class, Some(DeviceClass::Phone | DeviceClass::Sim));
        let frame = snapshot_for(class, release_build, own_declared).await;
        let expected = own_declared.then(|| {
            let mut operations = vec![
                serde_json::json!({"name": "callosum.own_declared_operations_read", "kind": "query"}),
                serde_json::json!({"name": "callosum.own_declared_operations_watch", "kind": "query", "delivery": "watch"}),
            ];
            if class == Some(DeviceClass::Phone) {
                operations.push(serde_json::json!({"name": "callosum.own_proof_read", "kind": "query"}));
            }
            serde_json::Value::Array(operations)
        });
        assert_eq!(
            callosum_operations(&frame),
            expected,
            "{class:?} release_build={release_build}"
        );
        let body: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(
            body["modules"][0]["module_id"], "quota",
            "the rest of the catalog is unchanged"
        );
    }
}

#[tokio::test]
async fn presence_any_watch_tolerates_non_opt_in_params_and_keeps_caller_admission() {
    let mut proven = ConsentPeer::new(Some(DeviceClass::Phone), true).await;
    for (id, params) in [
        (1, br#"{"any_device":false}"#.as_slice()),
        (2, br#"{"any_device":"true"}"#),
        (3, br#"{"any_device":true,"extra":true}"#),
        (4, br#"{"extra":true}"#),
        (5, b"null"),
        (6, b"[]"),
        (7, b"{}"),
        (8, b""),
        (9, br#"{"any_device":true}"#),
    ] {
        proven
            .session
            .subscriptions
            .on_subscribe(
                id,
                "callosum".into(),
                presence::WATCH.into(),
                params.to_vec(),
            )
            .await;
        let frame = proven
            .harness
            .next_peer_frame(Duration::from_secs(30))
            .await;
        assert!(
            matches!(frame.header, FedHeader::Open { id: opened } if opened == id),
            "{params:?}: {:?}",
            frame.header
        );
        proven.session.subscriptions.on_unsubscribe(id).await;
        let ended = proven
            .harness
            .next_peer_frame(Duration::from_secs(30))
            .await;
        assert!(matches!(ended.header, FedHeader::End { id: ended, .. } if ended == id));
    }
    proven.cleanup();

    for (class, release) in [(DeviceClass::Sim, true), (DeviceClass::Phone, false)] {
        let mut caller = ConsentPeer::new(Some(class), release).await;
        caller
            .session
            .subscriptions
            .on_subscribe(
                1,
                "callosum".into(),
                presence::WATCH.into(),
                br#"{"any_device":true}"#.to_vec(),
            )
            .await;
        let frame = caller
            .harness
            .next_peer_frame(Duration::from_secs(30))
            .await;
        assert!(
            matches!(frame.header, FedHeader::SubscriptionRefused { id: 1, ref code }
            if code == "fed_not_exposed"),
            "{class:?}: {:?}",
            frame.header
        );
        caller.cleanup();
    }
}

#[tokio::test]
async fn presence_watch_members_depend_on_this_sessions_hello() {
    use fed_core::session::{
        FEATURE_PRESENCE_MARKS_V1, FEATURE_PRESENCE_RESULT_V1, FEATURE_PRESENCE_WORDS_V1,
    };

    for (features, params, marks) in [
        (&[][..], br#"{"marks":true}"#.as_slice(), false),
        (
            &[FEATURE_PRESENCE_MARKS_V1][..],
            br#"{"marks":true}"#.as_slice(),
            true,
        ),
        (
            &[FEATURE_PRESENCE_MARKS_V1][..],
            br#"{"marks":true,"words":true}"#.as_slice(),
            false,
        ),
        (
            &[FEATURE_PRESENCE_MARKS_V1, FEATURE_PRESENCE_WORDS_V1][..],
            br#"{"marks":true,"words":true}"#.as_slice(),
            true,
        ),
        (
            &[FEATURE_PRESENCE_MARKS_V1][..],
            br#"{"marks":true,"results":true}"#.as_slice(),
            false,
        ),
        (
            &[FEATURE_PRESENCE_MARKS_V1, FEATURE_PRESENCE_RESULT_V1][..],
            br#"{"marks":true,"results":true}"#.as_slice(),
            true,
        ),
        (
            &[FEATURE_PRESENCE_WORDS_V1][..],
            br#"{"words":true}"#.as_slice(),
            false,
        ),
    ] {
        let mut phone = ConsentPeer::new(Some(DeviceClass::Phone), true).await;
        phone.announce_presence_features(features);
        assert_eq!(phone.call(1, register()).await.kind, "response");
        phone
            .session
            .subscriptions
            .on_subscribe(
                1,
                "callosum".into(),
                presence::WATCH.into(),
                params.to_vec(),
            )
            .await;
        let open = phone.harness.next_peer_frame(Duration::from_secs(30)).await;
        assert_eq!(open.header, FedHeader::Open { id: 1 });
        if marks {
            let mark = phone.harness.next_peer_frame(Duration::from_secs(30)).await;
            assert!(matches!(mark.header, FedHeader::Notice { id: 1, .. }));
            assert_eq!(mark.body, br#"{"replayed":true}"#);
        }

        let registry = Arc::clone(phone.dispatch.presence().unwrap());
        let id = "00000000000000000000000000000035";
        let req = PresenceRequest::new(
            id.into(),
            phone.harness.peer_public.fingerprint(),
            "Confirm this action".into(),
            "example-module".into(),
            fed_core::time::now_ms() + 30_000,
        );
        let cancel = CancellationToken::new();
        let request_cancel = cancel.clone();
        let task = tokio::spawn(async move { registry.request(req, request_cancel).await });
        let notice = phone.harness.next_peer_frame(Duration::from_secs(30)).await;
        let shown: serde_json::Value = serde_json::from_slice(&notice.body).unwrap();
        assert_eq!(shown["request_id"], id);
        assert_eq!(shown.get("remaining_ms").is_some(), marks, "{shown}");
        assert!(
            shown.get("words").is_none(),
            "the current SDK supplied no words"
        );
        cancel.cancel();
        assert_eq!(task.await.unwrap().reason.as_deref(), Some("withdrawn"));
        phone.cleanup();
    }
}

#[tokio::test]
async fn presence_request_status_is_a_direct_approval_device_query() {
    use base64::Engine;
    use fed_core::app_attest::{AttestedKey, Environment};
    use subc_protocol::session::AnyDevicePresenceRequest;

    let mut phone = ConsentPeer::new(Some(DeviceClass::Phone), true).await;
    let public_key = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(key())
        .unwrap()
        .try_into()
        .unwrap();
    assert!(phone
        .harness
        .store
        .roster_set_attestation(
            phone.harness.peer_public,
            Some(&AttestedKey {
                public_key,
                counter: 1,
                environment: Environment::Production,
            })
        )
        .unwrap());
    assert_eq!(phone.call(1, register()).await.kind, "response");
    phone
        .session
        .subscriptions
        .on_subscribe(
            1,
            "callosum".into(),
            presence::WATCH.into(),
            br#"{"any_device":true}"#.to_vec(),
        )
        .await;
    let open = phone.harness.next_peer_frame(Duration::from_secs(30)).await;
    assert_eq!(open.header, FedHeader::Open { id: 1 });

    let registry = Arc::clone(phone.dispatch.presence().unwrap());
    let id = "00000000000000000000000000000034";
    let req = AnyDevicePresenceRequest::new(
        id.into(),
        "Test Computer".into(),
        "Confirm this action".into(),
        "example-module".into(),
        fed_core::time::now_ms() + 30_000,
    );
    let cancel = CancellationToken::new();
    let request_cancel = cancel.clone();
    let task = tokio::spawn(async move {
        presence::handle_daemon_request_any(Some(&registry), req, request_cancel).await
    });
    let notice = phone.harness.next_peer_frame(Duration::from_secs(30)).await;
    assert!(matches!(notice.header, FedHeader::Notice { id: 1, .. }));
    let shown: serde_json::Value = serde_json::from_slice(&notice.body).unwrap();
    assert_eq!(shown["request_id"], id);
    let status = serde_json::json!({"method": presence::REQUEST_STATUS, "params": {"request_ref": shown["request_ref"]}});
    assert_eq!(
        body(&phone.call(2, status.clone()).await),
        serde_json::json!({"state":"open"})
    );
    cancel.cancel();
    let ended = phone.harness.next_peer_frame(Duration::from_secs(30)).await;
    assert!(matches!(ended.header, FedHeader::Notice { id: 1, .. }));
    assert_eq!(task.await.unwrap().reason.as_deref(), Some("withdrawn"));
    assert_eq!(
        body(&phone.call(3, status.clone()).await),
        serde_json::json!({"state":"ended"})
    );
    phone.cleanup();

    for (class, release) in [(DeviceClass::Computer, true), (DeviceClass::Phone, false)] {
        let mut caller = ConsentPeer::new(Some(class), release).await;
        assert_eq!(
            body(&caller.call(1, status.clone()).await)["code"],
            "fed_not_exposed"
        );
        caller.cleanup();
    }
}

#[tokio::test]
async fn presence_phone_operations_use_the_release_proof_gate() {
    let with_watch = snapshot_for(Some(DeviceClass::Phone), true, true).await;
    let operations = callosum_operations(&with_watch).unwrap();
    assert!(operations.as_array().unwrap().contains(
        &serde_json::json!({"name": presence::WATCH, "kind": "query", "delivery": "watch"})
    ));

    const ID: &str = "00000000000000000000000000000001";
    let answer = serde_json::json!({"method": presence::ANSWER, "params": {"request_id": ID, "answer": "decline"}});
    let mut unproven = ConsentPeer::new(Some(DeviceClass::Phone), false).await;
    assert_eq!(
        body(&unproven.call(1, answer.clone()).await)["code"],
        "fed_not_exposed"
    );
    unproven
        .session
        .subscriptions
        .on_subscribe(1, "callosum".into(), presence::WATCH.into(), b"{}".to_vec())
        .await;
    let refused = unproven
        .harness
        .next_peer_frame(Duration::from_secs(30))
        .await;
    assert!(matches!(
        refused.header,
        FedHeader::SubscriptionRefused { .. }
    ));
    unproven.cleanup();

    let mut proven = ConsentPeer::new(Some(DeviceClass::Phone), true).await;
    assert_eq!(proven.call(1, register()).await.kind, "response");
    proven
        .session
        .subscriptions
        .on_subscribe(1, "callosum".into(), presence::WATCH.into(), b"{}".to_vec())
        .await;
    let open = proven
        .harness
        .next_peer_frame(Duration::from_secs(30))
        .await;
    assert!(
        matches!(open.header, FedHeader::Open { id: 1 }),
        "{:?}",
        open.header
    );

    let registry = Arc::clone(proven.dispatch.presence().unwrap());
    let req = PresenceRequest::new(
        ID.into(),
        proven.harness.peer_public.fingerprint(),
        "Confirm this action".into(),
        "example-module".into(),
        fed_core::time::now_ms() + 30_000,
    );
    let reply = tokio::spawn(async move { registry.request(req, CancellationToken::new()).await });
    let notice = proven
        .harness
        .next_peer_frame(Duration::from_secs(30))
        .await;
    assert!(
        matches!(notice.header, FedHeader::Notice { id: 1, .. }),
        "{:?}",
        notice.header
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&notice.body).unwrap()["request_id"],
        ID
    );
    let mut invalid = answer.clone();
    invalid["params"]["answer"] = "approve".into();
    let error = body(&proven.call(2, invalid).await);
    assert_eq!(error["code"], "fed_presence_bad_statement");
    assert_eq!(error["detail"]["reason"], "value");
    assert_eq!(body(&proven.call(3, answer).await), serde_json::json!({}));
    assert_eq!(reply.await.unwrap().outcome, PresenceOutcome::Declined);
    let ended = proven
        .harness
        .next_peer_frame(Duration::from_secs(30))
        .await;
    assert!(
        matches!(ended.header, FedHeader::Notice { id: 1, .. }),
        "{:?}",
        ended.header
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&ended.body).unwrap(),
        serde_json::json!({"request_id": ID, "ended": "answered"})
    );
    proven.session.release_build.store(false, Ordering::Release);
    proven.session.subscriptions.reevaluate().await;
    let revoked = proven
        .harness
        .next_peer_frame(Duration::from_secs(30))
        .await;
    assert!(
        matches!(revoked.header, FedHeader::End { id: 1, ref reason } if reason == "revoked"),
        "{:?}",
        revoked.header
    );
    assert_eq!(proven.dispatch.dispatched_calls(), 0);
    proven.cleanup();
}

async fn call_callosum(h: &mut Harness, seq: u64, mutating: bool, body: serde_json::Value) {
    let header = call_header(
        INC_B,
        seq,
        "callosum",
        Some(&CallSurface::Management),
        Some(mutating),
        None,
        30_000,
    );
    let frame = encode_frame(&header, &serde_json::to_vec(&body).unwrap()).unwrap();
    h.peer_noise
        .send_all(&mut h.peer_stream, &frame)
        .await
        .unwrap();
}

/// The reply to call `seq`. The presence watch must outlive the call.
async fn terminal_of(h: &mut Harness, seq: u64) -> serde_json::Value {
    let frame = receive(h, |header| {
        assert!(
            !matches!(header, FedHeader::End { .. }),
            "the watch ended while its request was unanswered"
        );
        matches!(header, FedHeader::CallFrame { effect, last: true, .. } if effect.seq == seq)
    })
    .await;
    serde_json::from_slice(&frame.body).unwrap()
}

/// The daemon waits for the change, and the change waits for the person.
/// `mutating` sends the answer as a mutation, which older clients do, instead
/// of as a query.
async fn drain_takes_the_awaited_answer(mutating: bool) {
    use crate::presence_statement::Answer;
    use serde_json::json;

    let WaitingChange {
        mut harness,
        dispatch,
        gate,
        drain,
        shutdown,
        session,
        change,
        key,
        notice,
        reply,
    } = change_waiting_for_its_own_confirmation().await;
    assert!(drain.begin_draining());
    assert_eq!(drain.ledgered_in_flight(), 1);

    // A drain still refuses every other call and every new request.
    call_callosum(&mut harness, 2, false, status()).await;
    assert_eq!(terminal_of(&mut harness, 2).await["code"], "fed_busy");
    let registry = Arc::clone(dispatch.presence().unwrap());
    let late = PresenceRequest::new(
        "13".repeat(16),
        harness.peer_public.fingerprint(),
        "Confirm another action".into(),
        "example-module".into(),
        fed_core::time::now_ms() + 30_000,
    );
    let late =
        presence::handle_daemon_request(Some(&registry), late, CancellationToken::new()).await;
    assert_eq!(late.outcome, PresenceOutcome::Unavailable);
    assert_eq!(late.reason.as_deref(), Some("not_ready"));

    let reference = json!({"request_ref": "0".repeat(32)});
    let status = json!({"method": presence::REQUEST_STATUS, "params": reference});
    call_callosum(&mut harness, 3, false, status).await;
    assert_eq!(
        terminal_of(&mut harness, 3).await,
        json!({"state": "unknown"})
    );

    // Only this answer may come before the end of the watch, so read both.
    let approval = presence_answer(presence::signed(&notice, Answer::Approve, &key));
    call_callosum(&mut harness, 4, mutating, approval).await;
    let (mut answered, mut ended) = (None, None);
    while answered.is_none() || ended.is_none() {
        let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
        match frame.header {
            FedHeader::CallFrame { effect, .. } if effect.seq == 4 => {
                answered = Some(serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap());
            }
            FedHeader::End { id: 1, reason } => {
                assert!(ended.replace(reason).is_none());
            }
            FedHeader::Notice { id: 1, .. } => {
                assert!(ended.is_none(), "a notice followed the end of its watch");
            }
            _ => {}
        }
    }
    assert_eq!(answered.unwrap(), json!({}));
    assert_eq!(ended.unwrap(), "draining");
    assert_presence_reply(reply, PresenceOutcome::Verified, None).await;

    // The confirmed change finishes, which is what the drain waited for.
    gate.add_permits(1);
    receive(
        &mut harness,
        |header| matches!(header, FedHeader::CallFrame { effect, last: true, .. } if *effect == change),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(30), async {
        while drain.ledgered_in_flight() != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the drain still waits");
    shutdown.cancel();
    session.await.unwrap();
    harness.cleanup();
}

#[tokio::test]
async fn a_drain_still_takes_the_answer_an_admitted_change_waits_for() {
    drain_takes_the_awaited_answer(false).await;
}

#[tokio::test]
async fn a_drain_still_takes_an_older_clients_answer() {
    drain_takes_the_awaited_answer(true).await;
}

#[tokio::test]
async fn a_drain_ends_a_presence_watch_that_nothing_waits_for() {
    let ConsentPeer {
        harness,
        session,
        events,
        ..
    } = ConsentPeer::new(Some(DeviceClass::Phone), true).await;
    let shutdown = session.shared.shutdown.clone();
    let drain = Arc::clone(session.shared.health.serving_drain());
    let task = harness.spawn_production_session(session, events);
    let mut peer = ApprovalPeerRecorder {
        harness,
        seq: 0,
        notices: VecDeque::new(),
    };
    let header = fed_core::frame::subscription_header(&FedHeader::Subscribe {
        id: 1,
        module: "callosum".into(),
        op: presence::WATCH.into(),
    })
    .unwrap();
    peer.send(&encode_frame(&header, b"{}").unwrap()).await;
    receive(&mut peer.harness, |header| {
        matches!(header, FedHeader::Open { id: 1 })
    })
    .await;
    assert!(drain.begin_draining());
    let end = receive(&mut peer.harness, |header| {
        matches!(header, FedHeader::End { id: 1, .. })
    })
    .await;
    assert!(matches!(end.header, FedHeader::End { reason, .. } if reason == "draining"));
    shutdown.cancel();
    task.await.unwrap();
    peer.harness.cleanup();
}

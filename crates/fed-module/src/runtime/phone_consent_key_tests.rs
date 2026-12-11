use super::*;
use crate::consent_key::{ConsentKeys, REGISTER_OPERATION, STATUS_OPERATION};
use crate::forwarder::{CallSurfaceKind, Forwarder, InboundCall, OutboundCallFrame};
use crate::presence::{self, PresenceRegistry};
use subc_protocol::session::{PresenceOutcome, PresenceRequest};

/// A peer session's serving side for the phone consent-key operations: the
/// production `PeerDispatch` over a disconnected consumer (so anything
/// forwarded to the daemon is counted), with the in-process service
/// installed on the harness store.
struct ConsentPeer {
    harness: Harness,
    session: PeerSession,
    dispatch: Arc<ConsumerDispatchShared>,
    forwarder: Forwarder<PeerDispatch>,
    output: mpsc::Receiver<OutboundCallFrame>,
    events: mpsc::Receiver<SessionEvent>,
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

    fn with_harness(mut harness: Harness, class: Option<DeviceClass>, release_build: bool) -> Self {
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        // No exposure at all: the operations must be reachable without it.
        let (mut session, events, dispatch, _link) =
            harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog);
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
        dispatch.install_consent_keys(Arc::new(ConsentKeys::new(
            Arc::clone(&harness.store),
            PublicKey::from_hex(&"01".repeat(32)).unwrap(),
        )));
        dispatch.install_presence(PresenceRegistry::new(
            Arc::clone(&harness.store),
            PublicKey::from_hex(&"01".repeat(32)).unwrap(),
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
            forwarder,
            output,
            events,
        }
    }

    async fn call(&mut self, seq: u64, body: serde_json::Value) -> OutboundCallFrame {
        let mutating = body["method"] == REGISTER_OPERATION || body["method"] == presence::ANSWER;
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

fn body(frame: &OutboundCallFrame) -> serde_json::Value {
    serde_json::from_slice(&frame.body).unwrap()
}

struct DesktopPeerRecorder {
    harness: Harness,
    seq: u64,
    notices: VecDeque<String>,
}

impl DesktopPeerRecorder {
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
        let seq = self.seq;
        let header = call_header(
            INC_B,
            seq,
            "callosum",
            Some(&CallSurface::Management),
            Some(request["method"] == presence::ANSWER),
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
    let mut peer = DesktopPeerRecorder {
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
    let registered = peer.call(status(), CallFrameKind::Response).await;
    let body = exchange_reply(&registered);
    assert_eq!(body["state"], "registered");
    assert!(body["fingerprint"].is_string());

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
    let p256 = peer
        .call(
            presence_answer(presence::signed(&notice, Answer::Approve, &signing)),
            CallFrameKind::Response,
        )
        .await;
    assert_eq!(p256["reply"], "{}");
    assert_presence_reply(active, PresenceOutcome::Verified, None).await;
    let answered = desktop_ended_notice(&mut peer, 12, "answered").await;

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
    json!({
        "consent_key_status": {"none": none, "registered": registered},
        "presence_watch": {"subscribe_frame_hex": hex::encode(opener), "opened": opened,
            "rsa_opened": rsa_opened, "ended": {"answered": answered, "expired": expired, "withdrawn": withdrawn}},
        "presence_answer": {"p256": p256, "rsa": rsa, "unsigned_decline": decline, "bad_statement": refused},
    })
}

async fn desktop_ended_notice(peer: &mut DesktopPeerRecorder, id: u64, reason: &str) -> String {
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

#[tokio::test]
async fn desktop_approval_daemon_request_crosses_the_app_session_and_verifies_its_signature() {
    use crate::presence_statement::{Answer, Binding};
    use base64::Engine;
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use serde_json::{json, Value};

    let ConsentPeer {
        mut harness,
        session,
        dispatch,
        events,
        ..
    } = ConsentPeer::new(Some(DeviceClass::App), false).await;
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
    let shutdown = session.shared.shutdown.clone();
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
    let binding = Binding {
        computer: notice["computer"].as_str().unwrap(),
        device_fingerprint: notice["device_fingerprint"].as_str().unwrap(),
        expires_at_ms: notice["expires_at_ms"].as_u64().unwrap(),
        pairing_id: notice["pairing_id"].as_str().unwrap(),
        request_id: notice["request_id"].as_str().unwrap(),
        summary_sha256: notice["summary_sha256"].as_str().unwrap(),
    };
    let statement = binding.canonical_statement(Answer::Approve);
    let wrong = SigningKey::from_slice(&[0x5b; 32]).unwrap();
    for (seq, signing) in [(1, &wrong), (2, &key)] {
        let signature: Signature = signing.sign(statement.as_bytes());
        let params = json!({"request_id": binding.request_id, "statement": statement,
            "signature": base64::engine::general_purpose::STANDARD.encode(signature.to_der())});
        let header = call_header(
            INC_B,
            seq,
            "callosum",
            Some(&CallSurface::Management),
            Some(true),
            None,
            30_000,
        );
        let body =
            serde_json::to_vec(&json!({"method": presence::ANSWER, "params": params})).unwrap();
        harness
            .peer_noise
            .send_all(
                &mut harness.peer_stream,
                &encode_frame(&header, &body).unwrap(),
            )
            .await
            .unwrap();
        let terminal = receive(&mut harness, |header| matches!(header, FedHeader::CallFrame { effect, last: true, .. } if effect.seq == seq)).await;
        let body: Value = serde_json::from_slice(&terminal.body).unwrap();
        if seq == 1 {
            assert_eq!(body["code"], "fed_presence_bad_statement");
            assert_eq!(body["detail"]["reason"], "signature");
        } else {
            assert_eq!(body, json!({}));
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
    shutdown.cancel();
    task.await.unwrap();
    harness.cleanup();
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
    assert_eq!(
        peer.dispatch.dispatched_calls(),
        0,
        "served by callosum itself, never forwarded to the daemon"
    );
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
    assert_eq!(body(&peer.call(3, status()).await), registered);
    peer.cleanup();
}

#[tokio::test]
async fn consent_key_calls_cannot_cross_the_sessions_pairing_boundary() {
    let mut peer = ConsentPeer::new(Some(DeviceClass::Phone), true).await;
    let before = body(&peer.call(1, status()).await);
    assert_eq!(before["state"], "none");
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
        body(&peer.call(2, register()).await)["code"],
        "consent_key_unavailable"
    );
    assert_eq!(
        body(&peer.call(3, status()).await)["code"],
        "consent_key_unavailable"
    );
    assert!(peer.harness.store.consent_key_owners().unwrap().is_empty());
    peer.cleanup();
}

#[tokio::test]
async fn sims_computers_unknown_classes_and_unattested_phones_are_refused() {
    for (class, release_build) in [
        // A phone session whose App Attest assertion did not verify, like a
        // test simulator paired with class phone.
        (Some(DeviceClass::Phone), false),
        (Some(DeviceClass::Sim), true),
        (Some(DeviceClass::Computer), true),
        (None, true),
    ] {
        let mut peer = ConsentPeer::new(class, release_build).await;
        for (seq, call) in [register(), status()].into_iter().enumerate() {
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
            assert_eq!(code, "fed_admission_fenced");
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
            {"name": presence::ANSWER, "kind": "mutate"},
            {"name": "callosum.own_declared_operations_read", "kind": "query"},
        ]))
    );
    let app = snapshot_for(Some(DeviceClass::App), false, true).await;
    assert_eq!(
        callosum_operations(&app),
        Some(serde_json::json!([
            {"name": STATUS_OPERATION, "kind": "query"},
            {"name": presence::ANSWER, "kind": "mutate"},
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
        let expected = own_declared.then(|| serde_json::json!([
            {"name": "callosum.own_declared_operations_read", "kind": "query"},
            {"name": "callosum.own_declared_operations_watch", "kind": "query", "delivery": "watch"},
        ]));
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

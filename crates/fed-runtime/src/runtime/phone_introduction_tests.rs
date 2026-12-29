use super::*;
use crate::{
    remote_pair_runtime::{introduction_question::tests::Service, RemotePairHub},
    settings::AccessChangesFrom::{AppOnly, Computer},
    subc::scripted_daemon,
};
use subc_protocol::FrameType;

const WAIT: Duration = Duration::from_secs(30);

pub(super) struct IntroductionFixture {
    pub(super) page: PageFixture,
    service: Service,
    hub: Arc<RemotePairHub>,
    computers: [(PublicKey, u64); 2],
    machines: [subc_protocol::MachineId; 2],
}

impl IntroductionFixture {
    async fn new() -> Self {
        Self::with_manual_route(false).await
    }

    async fn with_manual_route(manual_route: bool) -> Self {
        let keys = std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
        Self::with_computers(manual_route, keys, phone_harness().await).await
    }

    pub(super) async fn with_computers(
        manual_route: bool,
        keys: [PublicKey; 2],
        harness: Harness,
    ) -> Self {
        let (dispatch, daemon) = if manual_route {
            scripted_daemon::start_with_manual_route_opens("phone-introduction").await
        } else {
            scripted_daemon::start("phone-introduction").await
        };
        let page =
            PageFixture::with_harness(harness, "ws://127.0.0.1:1/v1/ws".into(), dispatch.clone());
        let router = page_router(&page.peer);
        let hub = install_link_hub(&page.peer, &router);
        let machines = [41, 42].map(|byte| subc_protocol::MachineId::from_bytes([byte; 16]));
        let computers = std::array::from_fn(|index| {
            let key = keys[index];
            (
                key,
                pair_link_computer(&page.peer, key, Some(&machines[index])),
            )
        });
        let mut service =
            Service::serving(&page.peer.harness.root, hub.clone(), dispatch, daemon).await;
        if !manual_route {
            service.bind_reserved().await;
        }
        // Keep page reads from reusing a mutation's effect ID.
        let page = PageFixture { seq: 1000, ..page };
        Self {
            page,
            service,
            hub,
            computers,
            machines,
        }
    }

    fn keys(&self) -> [PublicKey; 2] {
        self.computers.map(|(key, _)| key)
    }

    pub(super) fn request(&self) -> Value {
        let [left, right] = self.keys().map(|key| key.fingerprint());
        json!({"method": INTRODUCE, "params": {"left": left, "right": right}})
    }

    pub(super) fn history_len(&self) -> usize {
        self.page
            .peer
            .harness
            .store
            .introductions_made(fed_core::time::now_ms())
            .unwrap()
            .len()
    }

    pub(super) async fn report(&self, index: usize) {
        report_missing_link(&self.page.peer, &self.hub, self.computers[index]).await;
    }

    fn re_pair(&mut self, index: usize) {
        let (key, before) = self.computers[index];
        let after = pair_link_computer(&self.page.peer, key, Some(&self.machines[index]));
        assert_ne!(before, after);
        self.computers[index].1 = after;
    }

    async fn refuse(&mut self, seq: u64, request: Value, code: &str) {
        let reply = body(&self.page.peer.call(seq, request).await);
        assert_eq!(reply["code"], code, "{reply}");
    }

    pub(super) async fn start(&mut self, seq: u64) -> u64 {
        self.start_with_deadline(seq, 30_000).await
    }

    async fn start_with_deadline(&mut self, seq: u64, deadline_ms: u64) -> u64 {
        submit(&self.page.peer, seq, self.request(), deadline_ms).await;
        let keys = self.keys();
        self.service.relay_question(keys).await;
        self.service.question().await.0
    }

    async fn finish(&mut self, corr: u64, ty: FrameType, response: Value) -> OutboundCallFrame {
        self.service.answer(corr, ty, response).await;
        tokio::time::timeout(WAIT, self.page.peer.output.recv())
            .await
            .unwrap()
            .unwrap()
    }

    pub(super) async fn yes(&mut self, corr: u64) -> OutboundCallFrame {
        self.finish(corr, FrameType::Response, confirmed()).await
    }

    pub(super) async fn stop(self) {
        self.service.stop().await;
        self.page.peer.cleanup();
    }
}

async fn submit(peer: &ConsentPeer, seq: u64, body: Value, deadline_ms: u64) {
    peer.forwarder
        .on_call(
            &peer.session.peer,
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
                mutating: Some(true),
                confirmed_watermark: None,
                peer_mgmt_v1: true,
                authority_snapshot: peer.harness.admission.authority_snapshot(),
                deadline_ms,
                framed: false,
                body: body.to_string().into_bytes(),
            },
        )
        .await;
}

fn confirmed() -> Value {
    json!({"op":"operator.confirm", "outcome":"confirmed"})
}

#[tokio::test]
async fn phone_management_introduction_and_page_agree_before_asking() {
    let mut f = IntroductionFixture::new().await;
    let caller = f.page.peer.harness.peer_public;
    let path = f.page.peer.harness.root.join("store.db");
    let name = "Phone\u{001b}";
    crate::store::device_configuration_cli_write(&path, |config| {
        config.devices.retain(|device| device.public_key != caller);
        config.devices.push(crate::store::PairedDevice {
            public_key: caller,
            name: name.into(),
            address: None,
            bind_session: "private-session".into(),
            permission_group: None,
        });
        Ok(())
    })
    .unwrap();
    let valid = f.request();
    let left = valid["params"]["left"].clone();
    let right = valid["params"]["right"].clone();
    for (offset, params) in [
        json!([]),
        json!({"left": left}),
        json!({"left": 42, "right": right}),
        json!({"left": left, "right": right, "extra": null}),
        json!({"left": left, "right": left}),
        json!({"left": left, "right": "A".repeat(32)}),
    ]
    .into_iter()
    .enumerate()
    {
        f.refuse(
            offset as u64 + 1,
            json!({"method": INTRODUCE, "params": params}),
            "fed_bad_request",
        )
        .await;
    }
    assert_eq!(f.page.read().await["missing_links"], json!([]));
    f.refuse(10, valid.clone(), "not_available").await;
    f.report(0).await;
    f.re_pair(0);
    assert_eq!(f.page.read().await["missing_links"], json!([]));
    f.refuse(11, valid.clone(), "not_available").await;
    f.report(0).await;

    f.page.set_access(AppOnly);
    assert_eq!(
        f.page.read().await["missing_links"][0]["can"]["introduce"],
        "unavailable"
    );
    f.refuse(12, valid.clone(), "not_available").await;
    f.page.settings.send_replace(None);
    assert_eq!(
        f.page.read().await["missing_links"][0]["can"]["introduce"],
        "unavailable"
    );
    f.refuse(13, valid.clone(), "not_available").await;
    f.page.set_access(Computer);

    let [a, b] = f.keys();
    pair_link_computer(&f.page.peer, b, None);
    assert_eq!(
        f.page.read().await["missing_links"][0]["can"]["introduce"],
        "unavailable"
    );
    f.refuse(14, valid.clone(), "not_available").await;
    f.re_pair(1);
    let conn = db(&f.page.peer);
    hold_restored(&conn, b);
    assert_eq!(f.page.read().await["missing_links"], json!([]));
    f.refuse(15, valid.clone(), "pairing_changed").await;
    conn.execute(
        "DELETE FROM trust_restore_unconfirmed WHERE peer_pubkey_hex = ?1",
        [b.to_hex()],
    )
    .unwrap();

    assert_eq!(f.history_len(), 0);
    hold_vault(&conn, b, a);
    let (ordinary, _) = add_device(&f.page.peer, DeviceClass::Sim);
    let page = f.page.read().await;
    assert_eq!(page["can"]["rename"], "not_signed_in");
    assert_eq!(page["missing_links"][0]["can"]["introduce"], "yes");
    let corr = f.start(16).await;
    f.refuse(16, valid.clone(), "fed_seq_fenced").await;
    assert_eq!(f.history_len(), 0);
    let accepted = f.yes(corr).await;
    assert_eq!((accepted.kind, body(&accepted)), ("response", json!({})));
    assert_eq!(
        f.page.peer.call(16, valid.clone()).await.body,
        accepted.body
    );
    assert_eq!(f.history_len(), 1);
    assert_eq!(
        f.page.read().await["missing_links"][0]["can"]["introduce"],
        "waiting"
    );
    f.refuse(17, valid.clone(), "not_available").await;

    let rename = f
        .page
        .peer
        .call(18, json!({"method": RENAME, "params": {"name": "Studio"}}))
        .await;
    assert_eq!(rename.kind, "error");
    assert_eq!(body(&rename)["code"], "not_available");
    assert_eq!(body(&rename)["message"], "this computer is not signed in");
    assert_eq!(row(&page, ordinary).unwrap()["can"]["unpair"], "yes");
    let unsigned = phone_unpair_tests::request(&page, ordinary);
    let removed = f.page.peer.call(19, unsigned).await;
    assert_eq!((removed.kind, body(&removed)), ("response", json!({})));
    let page = f.page.read().await;
    assert!(row(&page, ordinary).is_none());
    let self_row = row(&page, caller).unwrap();
    assert_eq!(self_row["can"]["unpair"], "self");
    f.refuse(
        20,
        phone_unpair_tests::request(&page, caller),
        "not_available",
    )
    .await;
    assert_eq!(page["can"]["leave"], "yes");
    let leave = json!({"method": LEAVE, "params": {"pairing_id": self_row["pairing_id"]}});
    let departed = f.page.peer.call(21, leave).await;
    assert_eq!((departed.kind, body(&departed)), ("response", json!({})));
    assert!(f
        .page
        .peer
        .harness
        .store
        .roster_entry(caller)
        .unwrap()
        .is_none());

    let rows = crate::store::audit_cli_rows(&path).unwrap();
    for (seq, outcome) in [
        (12, "not_available"),
        (16, "response"),
        (17, "not_available"),
    ] {
        let row = rows
            .iter()
            .find(|row| row.seq == seq && row.decision == "settled")
            .unwrap();
        assert_eq!(row.tool, INTRODUCE);
        assert_eq!(row.peer_fingerprint, f.page.peer.harness.peer_fp);
        assert_eq!(row.outcome.as_deref(), Some(outcome));
        let allowed = rows
            .iter()
            .find(|row| row.seq == seq && row.decision == "allowed")
            .unwrap();
        let detail = serde_json::from_str::<Value>(allowed.detail.as_deref().unwrap()).unwrap();
        assert_eq!(
            detail,
            json!({
                "caller_name": fed_core::pairing::display_safe(name),
                "targets": [left, right],
            })
        );
    }
    f.stop().await;
}

#[tokio::test]
async fn phone_management_introduction_rechecks_current_pairings_links_and_policy_after_yes() {
    use crate::android_proof::{
        fixture::{list_json, passed, SERIAL},
        ProofState,
    };
    use crate::store::{
        rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
        RdvPairingConfirmationOutcome,
    };
    use fed_core::time::now_ms;

    let mut f = IntroductionFixture::new().await;
    f.report(0).await;
    let corr = f.start(1).await;
    f.page.set_access(AppOnly);
    assert_eq!(body(&f.yes(corr).await)["code"], "not_available");
    assert_eq!(f.history_len(), 0);
    f.page.set_access(Computer);

    // Both endpoints must still have the exact pairing used for the question.
    for (i, seq) in [(0, 2), (1, 3)] {
        let corr = f.start(seq).await;
        f.re_pair(i);
        assert_eq!(body(&f.yes(corr).await)["code"], "pairing_changed");
        assert_eq!(f.history_len(), 0);
        assert_eq!(f.page.read().await["missing_links"], json!([]));
        f.report(1).await;
    }

    let corr = f.start(4).await;
    let [a, b] = f.keys();
    let peer = &f.page.peer;
    report_links(
        peer,
        &f.hub,
        f.computers[1],
        vec![hex::decode(a.fingerprint()).unwrap().try_into().unwrap()],
    )
    .await;
    assert_eq!(body(&f.yes(corr).await)["code"], "not_available");
    assert_eq!(f.history_len(), 0);
    f.report(1).await;

    let caller = f.page.peer.harness.peer_public;
    let conn = db(&f.page.peer);
    let corr = f.start(5).await;
    hold_restored(&conn, caller);
    assert_eq!(body(&f.yes(corr).await)["code"], "not_available");
    assert_eq!(f.history_len(), 0);
    conn.execute(
        "DELETE FROM trust_restore_unconfirmed WHERE peer_pubkey_hex = ?1",
        [caller.to_hex()],
    )
    .unwrap();

    let store = f.page.peer.harness.store.clone();
    store.android_put_list_for_test(now_ms(), &["b2"]);
    assert_eq!(
        store.android_record_for_test(caller, &passed(now_ms())),
        ProofState::Accepted
    );
    let corr = f.start(6).await;
    let changes = store
        .android_install_list_for_test(&list_json(&[SERIAL]), now_ms())
        .unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(
        store.android_proof(caller).unwrap().unwrap().state,
        ProofState::Withdrawn
    );
    assert_eq!(body(&f.yes(corr).await)["code"], "not_available");
    assert_eq!(f.history_len(), 0);
    store.android_put_list_for_test(now_ms(), &["b2"]);
    assert_eq!(
        store.android_record_for_test(caller, &passed(now_ms())),
        ProofState::Accepted
    );

    let corr = f.start(7).await;
    let other = store.introduction_make(a, b, now_ms()).unwrap().unwrap();
    assert_eq!(body(&f.yes(corr).await)["code"], "not_available");
    assert_eq!(f.history_len(), 1);
    store
        .introduction_report(
            a,
            f.computers[0].1,
            other.id,
            fed_core::introduce::State::Refused(fed_core::introduce::Refused::Declined),
            now_ms(),
        )
        .unwrap();
    let page = f.page.read().await;
    assert_eq!(page["missing_links"][0]["state"], "refused");
    assert_eq!(page["missing_links"][0]["can"]["introduce"], "yes");

    let corr = f.start(8).await;
    let path = f.page.peer.harness.root.join("store.db");
    rdv_cli_begin_pairing_ceremony_for_machine(&path, caller, now_ms() + 60_000, None).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&path, caller, None, "phone").unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    assert_eq!(body(&f.yes(corr).await)["code"], "pairing_changed");
    assert_eq!(f.history_len(), 1);
    f.stop().await;
}

#[tokio::test]
async fn phone_management_introduction_requires_an_explicit_service_yes() {
    let mut f = IntroductionFixture::new().await;
    f.report(0).await;
    for (seq, code, reason) in [
        (1, "operator_declined", "person"),
        (2, "operator_presence_unavailable", "timeout"),
        (3, "operator_presence_unavailable", "busy"),
        (4, "operator_declined", "backoff"),
        (5, "operator_presence_unavailable", "unsupported_platform"),
        (6, "operator_presence_unavailable", "app_only"),
    ] {
        let corr = f.start(seq).await;
        let reply = f
            .finish(
                corr,
                FrameType::Error,
                json!({
                    "code": code, "message": "private service text",
                    "detail": {"reason": reason, "retry_after_ms": 1000},
                }),
            )
            .await;
        let error = body(&reply);
        assert_eq!(error["code"], "not_available", "{reason}");
        if reason == "app_only" {
            assert_eq!(
                error["message"],
                "this computer's safety level allows this change only from the Alfonso app"
            );
        }
        assert!(!String::from_utf8(reply.body)
            .unwrap()
            .contains("private service text"));
        assert_eq!(f.history_len(), 0);
    }
    let corr = f.start(7).await;
    assert_eq!(body(&f.yes(corr).await), json!({}));
    assert_eq!(f.history_len(), 1);
    f.stop().await;
}

#[tokio::test]
async fn phone_management_introduction_originating_session_can_answer_at_in_flight_limit() {
    use crate::{presence, presence_statement::Answer};
    use p256::ecdsa::SigningKey;
    use subc_protocol::session::{PresenceOutcome, PresenceRequest};

    let f = IntroductionFixture::with_manual_route(true).await;
    f.report(0).await;
    let keys = f.keys();
    let request = f.request();
    let signing = SigningKey::from_slice(&[0x5a; 32]).unwrap();
    f.page
        .register_key(signing.verifying_key().to_encoded_point(false).as_bytes());
    let IntroductionFixture {
        page, mut service, ..
    } = f;
    let ConsentPeer {
        harness,
        session,
        events,
        dispatch,
        ..
    } = page.peer;
    let phone = harness.peer_fp.clone();
    let shutdown = session.shared.shutdown.clone();
    session.link.execution_budget.resize(1);
    let task = harness.spawn_production_session(session, events);
    let mut origin = ApprovalPeerRecorder {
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
    origin.send(&encode_frame(&header, b"{}").unwrap()).await;
    receive(&mut origin.harness, |header| {
        matches!(header, FedHeader::Open { id: 1 })
    })
    .await;

    let header = call_header(
        INC_B,
        1,
        "callosum",
        Some(&CallSurface::Management),
        Some(true),
        None,
        30_000,
    );
    origin
        .send(&encode_frame(&header, request.to_string().as_bytes()).unwrap())
        .await;
    service.accept_owned_route().await;
    service.relay_question(keys).await;
    let (corr, question) = service.question().await;
    let duplicate = origin
        .call_at(1, true, request.clone(), CallFrameKind::Error)
        .await;
    assert_eq!(exchange_reply(&duplicate)["code"], "fed_seq_fenced");
    let read = origin
        .call_at(2, false, read_request(json!({})), CallFrameKind::Error)
        .await;
    assert_eq!(exchange_reply(&read)["code"], "fed_busy");

    // The test service offers its pending enrollment to the same phone via
    // Callosum's presence registry. Only its validated answer releases the yes.
    let registry = Arc::clone(dispatch.presence().unwrap());
    let prompt = PresenceRequest::new(
        "24".repeat(16),
        phone,
        question.summary,
        "callosum".into(),
        fed_core::time::now_ms() + 60_000,
    );
    let active = tokio::spawn(async move {
        presence::handle_daemon_request(Some(&registry), prompt, CancellationToken::new()).await
    });
    let notice = serde_json::from_str(&origin.notice().await).unwrap();
    let answer = presence_answer(presence::signed(&notice, Answer::Approve, &signing));
    let answered = origin
        .call_at(3, false, answer, CallFrameKind::Response)
        .await;
    assert_eq!(exchange_reply(&answered), json!({}));
    assert_presence_reply(active, PresenceOutcome::Verified, None).await;
    service.answer(corr, FrameType::Response, confirmed()).await;
    let terminal = receive(&mut origin.harness, |header| matches!(header, FedHeader::CallFrame { effect, last: true, .. } if effect.seq == 1)).await;
    assert!(matches!(
        terminal.header,
        FedHeader::CallFrame {
            kind: CallFrameKind::Response,
            ..
        }
    ));
    assert_eq!(terminal.body, b"{}");
    let duplicate = origin
        .call_at(1, true, request, CallFrameKind::Response)
        .await;
    assert_eq!(duplicate["reply"], "{}");
    assert_eq!(
        origin
            .harness
            .store
            .introductions_made(fed_core::time::now_ms())
            .unwrap()
            .len(),
        1
    );
    shutdown.cancel();
    tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
    service.stop().await;
}

async fn tick(duration: Duration) {
    tokio::time::pause();
    tokio::time::advance(duration).await;
    tokio::time::resume();
}

async fn terminal(f: &mut IntroductionFixture) -> OutboundCallFrame {
    tokio::time::timeout(WAIT, f.page.peer.output.recv())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn phone_management_introduction_deadline_only_ends_the_admitted_call_on_the_wire() {
    use crate::store::LedgerAnswer;

    let mut f = IntroductionFixture::new().await;
    install_forwarder_with_bound(&mut f.page.peer, 4096, Duration::from_secs(120));
    f.report(0).await;
    let request = f.request();
    let peer = &f.page.peer;
    let store = peer.harness.store.clone();
    let fp = peer.harness.peer_fp.clone();

    submit(peer, 1, request.clone(), 0).await;
    assert_eq!(body(&terminal(&mut f).await)["code"], "fed_deadline");
    assert_eq!(f.history_len(), 0);
    let corr = f.start(2).await;
    f.refuse(2, request.clone(), "fed_seq_fenced").await;
    tick(Duration::from_secs(31)).await;
    let deadline = terminal(&mut f).await;
    assert_eq!(deadline.effect.seq, 2);
    assert_eq!(body(&deadline)["code"], "fed_deadline");
    assert_eq!(f.history_len(), 0);
    f.service
        .answer(corr, FrameType::Response, confirmed())
        .await;
    tokio::time::timeout(WAIT, async {
        let effect = EffectRef {
            incarnation: INC_B.into(),
            seq: 2,
        };
        loop {
            if let LedgerAnswer::Recorded { kind, body, binary } =
                store.ledger_lookup(&fp, &effect).unwrap()
            {
                assert_eq!(
                    (kind.as_str(), body.as_slice(), binary),
                    ("response", b"{}".as_slice(), false)
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(f.history_len(), 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), f.page.peer.output.recv())
            .await
            .is_err(),
        "late yes must not send a second terminal"
    );
    let replay = f.page.peer.call(2, request).await;
    assert_eq!((replay.kind, body(&replay)), ("response", json!({})));
    f.stop().await;
}

#[tokio::test]
async fn phone_management_introduction_dispatch_bound_withdraws_the_question() {
    let mut f = IntroductionFixture::new().await;
    install_forwarder_with_bound(&mut f.page.peer, 4096, Duration::from_secs(60));
    f.report(0).await;
    let corr = f.start_with_deadline(1, 120_000).await;
    tick(Duration::from_secs(61)).await;
    assert_eq!(
        body(&terminal(&mut f).await)["code"],
        "fed_dispatch_ambiguous"
    );
    f.service.withdrawal(corr).await;
    f.service
        .send(FrameType::Response, 0, 0, corr, confirmed())
        .await;
    f.refuse(1, f.request(), "fed_seq_fenced").await;
    assert_eq!(f.history_len(), 0);
    f.stop().await;
}

#[tokio::test]
async fn phone_management_introduction_survives_session_replacement_and_vault_hold() {
    use crate::store::LedgerAnswer;
    let mut f = IntroductionFixture::new().await;
    f.report(0).await;
    let corr = f.start(1).await;
    let peer = &f.page.peer;
    hold_vault(&db(peer), peer.harness.peer_public, f.keys()[0]);
    peer.session.release_build.store(false, Ordering::Release);
    let (generation, _, _) = peer
        .harness
        .admission
        .bind_session(peer.session.handle.clone(), &peer.session.negotiated, false)
        .unwrap();
    assert_ne!(generation, peer.session.admission_generation);
    peer.forwarder.shutdown();
    assert_eq!(body(&terminal(&mut f).await)["code"], "fed_session_closed");
    f.service
        .answer(corr, FrameType::Response, confirmed())
        .await;
    tokio::time::timeout(WAIT, async {
        let effect = EffectRef {
            incarnation: INC_B.into(),
            seq: 1,
        };
        loop {
            let peer = &f.page.peer;
            if let LedgerAnswer::Recorded { kind, body, binary } = peer
                .harness
                .store
                .ledger_lookup(&peer.harness.peer_fp, &effect)
                .unwrap()
            {
                assert_eq!(
                    (kind.as_str(), body.as_slice(), binary),
                    ("response", b"{}".as_slice(), false)
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(f.history_len(), 1);
    f.stop().await;
}

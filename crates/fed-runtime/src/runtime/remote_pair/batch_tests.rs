use super::*;
use crate::{
    forwarder::DispatchOutcome,
    kept_yes::AppRoute,
    remote_pairing_batch::{PeerOffers, OFFER_ACCEPT, OFFER_REPORT, OFFER_WATCH},
};
use fed_core::remote_pair_batch as b;
use serde_json::json;

#[test]
fn remote_pair_audit_platform_is_a_prompt_label_not_free_text() {
    for known in ["ios", "android", "macos", "windows", "linux"] {
        assert_eq!(prompt_platform(known), known);
    }
    assert_eq!(prompt_platform("ios), open another grant ("), "unknown");
}

/// The prompt limit is 200 characters, and a confirmation has to name every
/// computer, so the text must leave room for an ordinary list of them.
#[tokio::test]
async fn remote_pair_batch_prompt_names_five_computers_within_the_limit() {
    let rig = Rig::new();
    let d = d_peer(&rig, &rig.device, true).await;
    let names = [
        "Test VM",
        "Mac Studio",
        "office-linux",
        "Work Laptop",
        "Windows PC",
    ];
    let mut targets = Vec::new();
    for name in names {
        targets.push(t_peer(&rig, &DeviceKeypair::generate().unwrap(), name).await);
    }
    let shown = std::sync::Mutex::new(String::new());
    let response = crate::remote_pairing_batch::open(
        &rig.hub,
        None,
        params(&d),
        false,
        |summary| {
            *shown.lock().unwrap() = summary.english().to_owned();
            std::future::ready(Err(OperatorConfirmError::Declined))
        },
        None,
        std::future::pending(),
    )
    .await;
    assert!(matches!(response, HandlerOutcome::Response(_)));
    let shown = shown.into_inner().unwrap();
    assert!(shown.chars().count() <= 200, "{shown}");
    for name in names {
        assert!(shown.contains(&format!("\"{name}\"")), "{shown}");
    }
}

/// Two computers with the same name are told apart by their keys.
#[tokio::test]
async fn remote_pair_batch_prompt_adds_keys_only_to_names_used_twice() {
    let rig = Rig::new();
    let d = d_peer(&rig, &rig.device, true).await;
    let mut targets = Vec::new();
    for name in ["Laptop", "laptop", "old-name.example"] {
        targets.push(t_peer(&rig, &DeviceKeypair::generate().unwrap(), name).await);
    }
    rename(&rig, &targets[2], "Studio");
    let summary = rig
        .hub
        .select_batch(&params(&d), None, None)
        .await
        .unwrap()
        .summary();
    let summary = summary.english();
    for t in &targets[..2] {
        let entry = format!(
            "\"{}\" ({})",
            t.control.name,
            &t.control.key.fingerprint()[..8]
        );
        assert!(summary.contains(&entry), "{summary}");
    }
    assert!(summary.contains("\"Studio\""), "{summary}");
    assert!(!summary.contains("\"Studio\" ("), "{summary}");
}

#[tokio::test]
async fn remote_pair_audit_quoted_names_cannot_add_entries_to_either_prompt() {
    let rig = Rig::new();
    let d_key = rig.device.public();
    let t_key = rig.confirmer.public();
    let deceptive = "Mac\" (1a2b3c4d), \"Spare";
    rig.db()
        .execute(
            "UPDATE qr_account_devices SET name = ?1 WHERE peer_pubkey_hex = ?2",
            rusqlite::params![deceptive, d_key.to_hex()],
        )
        .unwrap();
    let d = rig
        .control_for(
            &rig.device,
            class(&rig, d_key, "phone"),
            deceptive,
            Some((Class::Phone, true)),
        )
        .await;
    assert!(rig.hub.register(d.control.clone()));
    let mut t = t_peer(&rig, &rig.confirmer, deceptive).await;
    let batch = rig
        .hub
        .select_batch(&params(&d), None, None)
        .await
        .unwrap()
        .summary();
    let id = rig
        .hub
        .open_confirmer(&t_key.fingerprint(), &d_key.fingerprint(), Class::Phone)
        .await
        .unwrap();
    let proof = attempt(9);
    opened(&rig, &d, &mut t, proof).await;
    code(&rig, &t, proof).await;
    let single = rig.hub.confirmer.take_answer(&id).unwrap().summary;
    let d_fp = d_key.fingerprint();
    let t_fp = t_key.fingerprint();
    let (d_fp, t_fp) = (&d_fp[..8], &t_fp[..8]);
    assert_eq!([batch.english(), single.english()], [
        format!("Give phone \"{d_fp}\" (key {d_fp}) standard access to: \"{t_fp}\"? Each still has to confirm sign-ins and keys."),
        format!("Pair \"{d_fp}\" (iOS, key {d_fp}) with \"{t_fp}\"? Only if \"{d_fp}\" shows {}. It gets standard phone access. Sign-ins and keys need a confirmation there.", wire::code(&proof.transcript_hash).render()),
    ]);
}

#[tokio::test]
async fn remote_pair_audit_request_id_is_retained_only_with_its_batch() {
    let rig = Rig::new();
    rig.db()
        .execute(
            "UPDATE rdv_registry_platform SET platform = 'macos' WHERE peer_pubkey_hex = ?1",
            [rig.device.public().to_hex()],
        )
        .unwrap();
    let params = b::BatchOpenParams::LocalApp(b::LocalAppOpenParams {
        device_key: b::LowerHex(*rig.device.public().as_bytes()),
        request_id: b::LowerHex([8; 16]),
        window_id: None,
        added: None,
        computer: None,
    });
    let route = CancellationToken::new();
    let select = || rig.hub.select_batch(&params, Some(route.clone()), None);
    let first = rig.hub.begin_batch(select().await.unwrap(), true).unwrap();
    let b::BatchOpenReply::LocalApp(reply) = first.reply() else {
        panic!("expected a stamped app batch");
    };
    rig.hub.answer_batch(&first, false).await;
    assert_eq!(
        rig.hub.begin_batch(select().await.unwrap(), true).err(),
        Some("fed_bad_request")
    );
    let retry = select().await.unwrap();
    tokio::time::pause();
    tokio::time::sleep(Duration::from_secs(601)).await;
    assert!(
        rig.hub.batches.get(reply.batch_id).is_none(),
        "ended batch must be gone before its request ID is reusable"
    );
    assert!(
        rig.hub.begin_batch(retry, true).is_ok(),
        "request ID should have been removed with the batch"
    );
}

#[tokio::test]
async fn remote_pair_audit_total_capacity_includes_live_and_retained_batches() {
    let rig = Rig::new();
    let d = d_peer(&rig, &rig.device, true).await;
    let other = d_peer(&rig, &DeviceKeypair::generate().unwrap(), true).await;
    let mut retained = Vec::new();
    for _ in 0..31 {
        let selection = rig.hub.select_batch(&params(&d), None, None).await.unwrap();
        let batch = rig.hub.begin_batch(selection, false).unwrap();
        rig.hub.answer_batch(&batch, false).await;
        retained.push(open_reply(&batch).batch_id);
    }
    let live = start(&rig, &d, true).await;
    let live_id = open_reply(&live).batch_id;
    assert_eq!(live.subscribe().borrow().state, b::BatchState::Offered);
    let result = crate::remote_pairing_batch::open(
        &rig.hub,
        None,
        params(&other),
        false,
        |_| -> std::future::Ready<Result<(), OperatorConfirmError>> {
            panic!("over capacity reached the prompt")
        },
        None,
        std::future::pending(),
    )
    .await;
    assert!(matches!(result, HandlerOutcome::Error { code, .. } if code == "fed_pairing_busy"));
    assert_eq!(
        rig.hub
            .batches
            .get(live_id)
            .unwrap()
            .subscribe()
            .borrow()
            .state,
        b::BatchState::Offered
    );
    assert!(retained
        .into_iter()
        .all(|id| rig.hub.batches.get(id).is_some()));
}

struct NoticeRecorder(mpsc::UnboundedSender<serde_json::Value>);

#[async_trait::async_trait]
impl crate::config_consent::ModuleService for NoticeRecorder {
    async fn call(
        &self,
        method: &str,
        params: serde_json::Value,
        _: Duration,
    ) -> Result<serde_json::Value, crate::config_consent::ServiceError> {
        assert_eq!(method, "notice.post");
        self.0.send(params).unwrap();
        Ok(json!({}))
    }
}

#[tokio::test]
async fn remote_pair_batch_production_builders_match_v1_samples() {
    let rig = Rig::new();
    let link = rig.control().await;
    batch::check_batch_vectors(&rig.hub, link.control.clone()).await;
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

fn request(op: &str, params: impl serde::Serialize) -> Vec<u8> {
    serde_json::to_vec(&json!({"method": op, "params": params})).unwrap()
}

fn class(rig: &Rig, key: PublicKey, class: &str) -> u64 {
    rig.db().execute(
        "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class, ceremony_counter)
         VALUES (?1, 'local_verified', 1, 0, ?2, 1)
         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET device_class = excluded.device_class",
        rusqlite::params![key.to_hex(), class],
    ).unwrap();
    rig.fixture
        .store
        .remote_pair_verified_generation(key, class)
        .unwrap()
        .unwrap()
}

async fn d_peer(rig: &Rig, key: &DeviceKeypair, subscriptions: bool) -> Link {
    let generation = class(rig, key.public(), "phone");
    let link = rig
        .control_for(
            key,
            generation,
            "Example phone",
            Some((Class::Phone, subscriptions)),
        )
        .await;
    assert!(rig.hub.register(link.control.clone()));
    link
}

async fn t_peer(rig: &Rig, key: &DeviceKeypair, name: &str) -> Link {
    let generation = class(rig, key.public(), "computer");
    let link = rig.control_for(key, generation, name, None).await;
    assert!(rig.hub.register(link.control.clone()));
    link
}

fn rename(rig: &Rig, t: &Link, name: &str) {
    rig.fixture
        .store
        .edit_device_configuration(|config| {
            config.devices.push(crate::store::PairedDevice {
                public_key: t.control.key,
                name: name.into(),
                address: None,
                bind_session: "renamed-session".into(),
                permission_group: None,
            });
            Ok(())
        })
        .unwrap();
}

fn params(d: &Link) -> b::BatchOpenParams {
    serde_json::from_value(json!({"device": d.control.key.fingerprint()})).unwrap()
}

fn peer(rig: &Rig, d: &Link) -> PeerOffers {
    PeerOffers::new(rig.hub.clone(), d.control.key, d.control.session)
}

fn open_reply(batch: &batch::Batch) -> b::PairedDeviceOpenReply {
    let bytes = serde_json::to_vec(&batch.reply()).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn offer_watch(watch: &mut dyn crate::subscription::ModuleWatch) -> b::OfferWatchReply {
    serde_json::from_slice(&timeout(WAIT, watch.next()).await.unwrap().unwrap()).unwrap()
}

fn key(t: &Link) -> b::Key {
    b::LowerHex(*t.control.key.as_bytes())
}

fn report(
    id: b::BatchId,
    t: &Link,
    attempt: wire::Attempt,
    digest: [u8; 32],
) -> b::OfferReportParams {
    b::OfferReportParams {
        batch_id: id,
        target_key: key(t),
        window_id: b::LowerHex(attempt.window.id),
        generation: b::Generation(attempt.window.generation),
        transcript_hash: b::LowerHex(digest),
        capability: None,
    }
}

fn ok(outcome: DispatchOutcome) {
    let DispatchOutcome::Response {
        body,
        binary: false,
    } = outcome
    else {
        panic!("expected a JSON response: {outcome:?}")
    };
    assert_eq!(
        serde_json::from_slice::<b::EmptyReply>(&body).unwrap(),
        b::EmptyReply {}
    );
}

async fn start(rig: &Rig, d: &Link, approved: bool) -> Arc<batch::Batch> {
    let picked = rig.hub.select_batch(&params(d), None, None).await.unwrap();
    let batch = rig.hub.begin_batch(picked, true).unwrap();
    rig.hub.answer_batch(&batch, approved).await;
    batch
}

fn attempt(n: u8) -> wire::Attempt {
    wire::Attempt {
        window: wire::Window {
            id: [n; 16],
            generation: std::num::NonZeroU64::new(n.into()).unwrap(),
        },
        transcript_hash: [n; 32],
    }
}

async fn opened(rig: &Rig, d: &Link, t: &mut Link, proof: wire::Attempt) {
    assert!(
        matches!(t.next().await, FedHeader::RemotePairOpen { device_key, class: Class::Phone } if device_key == *d.control.key.as_bytes())
    );
    rig.hub
        .control_frame(&t.control, Frame::Opened(proof.window))
        .await;
}

async fn code(rig: &Rig, t: &Link, proof: wire::Attempt) {
    rig.hub
        .control_frame(
            &t.control,
            Frame::Code {
                attempt: proof,
                code: wire::code(&proof.transcript_hash),
            },
        )
        .await;
}

pub(super) async fn no_frame(t: &mut Link) {
    assert!(timeout(Duration::from_millis(40), t.next()).await.is_err());
}

async fn target_relay_exchange(
    c: &Rig,
    t: &DeviceKeypair,
    pending: &[b::Key],
    window: wire::Window,
) -> wire::Hash {
    let d_key = c.device.public();
    let t_key = t.public();
    assert!(t_key.as_bytes() < d_key.as_bytes());
    let (mut t_io, mut d_io) = tokio::io::duplex(4096);
    let (initiator, responder) = tokio::join!(
        initiate_remote_pairing(
            &mut t_io,
            Arc::new(t.clone()),
            d_key,
            wire::Purpose::Pair,
            wire::Mode::TargetRelay
        ),
        async {
            let msg1 = read_handshake_record::<96>(&mut d_io).await.unwrap();
            let hello = fed_core::pairing::remote_pairing_trial(
                &msg1,
                Arc::new(c.device.clone()),
                wire::Purpose::Pair,
                wire::Mode::TargetRelay,
            )
            .unwrap()
            .unwrap();
            assert!(
                pending.contains(&b::LowerHex(*hello.initiator_static.as_bytes())),
                "D rejects an unprepared target relay"
            );
            hello
                .finish()
                .unwrap()
                .send_message2(&mut d_io)
                .await
                .unwrap()
        }
    );
    let mut t = DeviceLeg {
        client: t_io,
        noise: initiator.unwrap(),
    };
    let mut d = DeviceLeg {
        client: d_io,
        noise: responder,
    };
    let binding = wire::Binding {
        window,
        class: Class::Phone,
        confirmer_key: *c.fixture.local.public().as_bytes(),
        confirmer_name: wire::ConfirmerName::new("Confirmer".into()).unwrap(),
    };
    t.send(Frame::Window(binding.clone())).await;
    assert_eq!(d.next().await, Frame::Window(binding.clone()));
    let t_hash = t.noise.handshake_hash();
    let d_hash = d.noise.handshake_hash();
    let d_exchange = wire::Exchange {
        binding: &binding,
        device_key: d_key.as_bytes(),
        target_key: t_key.as_bytes(),
        mode: wire::Mode::TargetRelay,
        handshake_hash: &d_hash,
    };
    let t_exchange = wire::Exchange {
        handshake_hash: &t_hash,
        ..d_exchange
    };
    let (d_nonce, t_nonce) = ([1; 32], [2; 32]);
    let commit = d_exchange.commitment(&d_nonce);
    d.send(Frame::Commit(commit)).await;
    assert_eq!(
        t.next().await,
        Frame::Commit(t_exchange.commitment(&d_nonce))
    );
    t.send(Frame::Nonce(t_nonce)).await;
    assert_eq!(d.next().await, Frame::Nonce(t_nonce));
    d.send(Frame::Reveal(d_nonce)).await;
    assert_eq!(t.next().await, Frame::Reveal(d_nonce));
    let digest = d_exchange.transcript_hash(&commit, &t_nonce, &d_nonce);
    assert_eq!(
        digest,
        t_exchange.transcript_hash(&commit, &t_nonce, &d_nonce)
    );
    digest
}

#[tokio::test]
async fn remote_pair_batch_declined_prompt_does_not_offer_or_open() {
    let rig = Rig::new();
    let d = d_peer(&rig, &rig.device, true).await;
    let mut t = t_peer(&rig, &rig.confirmer, "Test computer").await;
    let mut watch = peer(&rig, &d)
        .watch(&request(OFFER_WATCH, json!({})))
        .await
        .unwrap();
    let batch = start(&rig, &d, false).await;
    assert!(timeout(Duration::from_millis(40), watch.next())
        .await
        .is_err());
    no_frame(&mut t).await;
    let state: b::BatchWatchReply =
        serde_json::from_slice(&serde_json::to_vec(&*batch.subscribe().borrow()).unwrap()).unwrap();
    assert_eq!(state.outcome, Some(b::BatchOutcome::Declined));
    assert_eq!(state.targets[0].state, b::TargetState::Skipped);
    assert_eq!(state.targets[0].code, Some(b::TargetCode::Declined));
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

#[tokio::test]
async fn remote_pair_batch_accept_partition_and_non_owner() {
    let rig = Rig::new();
    let d = d_peer(&rig, &rig.device, true).await;
    let foreign = d_peer(&rig, &DeviceKeypair::generate().unwrap(), true).await;
    let mut t = t_peer(&rig, &rig.confirmer, "Test computer").await;
    let b = start(&rig, &d, true).await;
    let id = open_reply(&b).batch_id;
    let requester = peer(&rig, &d);
    let intruder = peer(&rig, &foreign);
    let mut only_own = intruder
        .watch(&request(OFFER_WATCH, json!({})))
        .await
        .unwrap();
    assert!(timeout(Duration::from_millis(40), only_own.next())
        .await
        .is_err());
    let decline = b::OfferAcceptParams {
        batch_id: id,
        targets: vec![],
        excluded: vec![b::ExcludedTarget {
            target_key: key(&t),
            reason: b::ExclusionReason::Declined,
        }],
        capability: None,
    };
    assert!(matches!(
        intruder
            .serve(OFFER_ACCEPT, &request(OFFER_ACCEPT, &decline))
            .await,
        DispatchOutcome::BuiltinError {
            code: "fed_pairing_not_found",
            ..
        }
    ));
    assert!(matches!(
        intruder
            .serve(
                OFFER_REPORT,
                &request(OFFER_REPORT, report(id, &t, attempt(9), [0; 32]))
            )
            .await,
        DispatchOutcome::BuiltinError {
            code: "fed_pairing_not_found",
            ..
        }
    ));
    assert!(matches!(
        requester
            .serve(
                OFFER_ACCEPT,
                &request(
                    OFFER_ACCEPT,
                    json!({"batch_id":id,"targets":[],"excluded":[]})
                )
            )
            .await,
        DispatchOutcome::BuiltinError {
            code: "fed_bad_request",
            ..
        }
    ));
    no_frame(&mut t).await;
    let mut watch = requester
        .watch(&request(OFFER_WATCH, json!({})))
        .await
        .unwrap();
    assert_eq!(offer_watch(&mut *watch).await.state, b::BatchState::Offered);
    ok(requester
        .serve(OFFER_ACCEPT, &request(OFFER_ACCEPT, &decline))
        .await);
    let end = offer_watch(&mut *watch).await;
    assert_eq!(end.outcome, Some(b::BatchOutcome::Declined));
    assert_eq!(end.targets[0].state, b::TargetState::Declined);
    ok(requester
        .serve(
            OFFER_ACCEPT,
            &request(
                OFFER_ACCEPT,
                b::OfferAcceptParams {
                    targets: vec![key(&t)],
                    excluded: vec![],
                    ..decline
                },
            ),
        )
        .await);
    no_frame(&mut t).await;
    assert_eq!(
        start(&rig, &d, true).await.subscribe().borrow().state,
        b::BatchState::Offered
    );
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

#[tokio::test]
async fn remote_pair_batch_waits_for_d_and_isolates_a_mismatch_and_stale_frames() {
    let mut keys = [
        DeviceKeypair::generate().unwrap(),
        DeviceKeypair::generate().unwrap(),
    ];
    keys.sort_by_key(|key| *key.public().as_bytes());
    let [lower, device] = keys;
    let c = Rig::with_keys(DeviceKeypair::generate().unwrap(), device);
    let (notices, mut alert) = mpsc::unbounded_channel();
    assert!(c.hub.notices.set(Arc::new(NoticeRecorder(notices))).is_ok());
    let d = d_peer(&c, &c.device, true).await;
    let mut relay = t_peer(&c, &lower, "Relay-only VM").await;
    let mut mismatch = t_peer(&c, &c.confirmer, "Mismatching computer").await;
    let mut other = t_peer(&c, &DeviceKeypair::generate().unwrap(), "Other computer").await;
    let batch = start(&c, &d, true).await;
    let requester = peer(&c, &d);
    let mut watch = requester
        .watch(&request(OFFER_WATCH, json!({})))
        .await
        .unwrap();
    let offered = offer_watch(&mut *watch).await;
    no_frame(&mut relay).await;
    // The device prepares to accept a relay initiated by the target before
    // acknowledging the confirming computer's offer.
    let pending = [key(&relay), key(&mismatch), key(&other)];
    ok(requester
        .serve(
            OFFER_ACCEPT,
            &request(
                OFFER_ACCEPT,
                b::OfferAcceptParams {
                    batch_id: offered.batch_id,
                    targets: pending.into(),
                    excluded: vec![],
                    capability: None,
                },
            ),
        )
        .await);
    let (mut a, bad, z) = (attempt(16), attempt(32), attempt(48));
    opened(&c, &d, &mut relay, a).await;
    opened(&c, &d, &mut mismatch, bad).await;
    opened(&c, &d, &mut other, z).await;
    a.transcript_hash = target_relay_exchange(&c, &lower, &pending, a.window).await;

    // A code from another target and a stale device report cannot supply
    // either digest for this relay attempt.
    code(
        &c,
        &other,
        wire::Attempt {
            transcript_hash: [99; 32],
            ..a
        },
    )
    .await;
    let stale = wire::Attempt {
        window: wire::Window {
            generation: std::num::NonZeroU64::MIN,
            ..a.window
        },
        ..a
    };
    code(&c, &relay, stale).await;
    ok(requester
        .serve(
            OFFER_REPORT,
            &request(
                OFFER_REPORT,
                report(offered.batch_id, &relay, stale, [99; 32]),
            ),
        )
        .await);
    ok(requester
        .serve(
            OFFER_REPORT,
            &request(
                OFFER_REPORT,
                report(offered.batch_id, &relay, a, a.transcript_hash),
            ),
        )
        .await);
    no_frame(&mut relay).await;
    code(&c, &relay, a).await;
    assert!(
        matches!(relay.next().await, FedHeader::RemotePairConfirm { attempt, decision: Decision::Confirm } if attempt == a)
    );
    code(&c, &mismatch, bad).await;
    ok(requester
        .serve(
            OFFER_REPORT,
            &request(
                OFFER_REPORT,
                report(offered.batch_id, &mismatch, bad, [99; 32]),
            ),
        )
        .await);
    assert!(
        matches!(mismatch.next().await, FedHeader::RemotePairCancel(window) if window == bad.window)
    );
    code(&c, &other, z).await;
    ok(requester
        .serve(
            OFFER_REPORT,
            &request(
                OFFER_REPORT,
                report(offered.batch_id, &other, z, z.transcript_hash),
            ),
        )
        .await);
    assert!(
        matches!(other.next().await, FedHeader::RemotePairConfirm { attempt, decision: Decision::Confirm } if attempt == z)
    );
    for (t, proof) in [(&relay, a), (&other, z)] {
        c.hub
            .control_frame(
                &t.control,
                Frame::Done {
                    window: proof.window,
                    outcome: wire::DoneOutcome::Granted,
                },
            )
            .await;
    }
    let end = offer_watch(&mut *watch).await;
    assert_eq!(end.outcome, Some(b::BatchOutcome::Completed));
    for (t, proof) in [(&relay, a), (&other, z)] {
        let target = end
            .targets
            .iter()
            .find(|row| row.target_key == key(t))
            .unwrap();
        assert_eq!(target.state, b::TargetState::Granted);
        assert_eq!(
            target.verdict.as_ref().unwrap().transcript_hash,
            b::LowerHex(proof.transcript_hash)
        );
    }
    let target = end
        .targets
        .iter()
        .find(|row| row.target_key == key(&mismatch))
        .unwrap();
    assert_eq!(target.state, b::TargetState::Mismatch);
    assert!(target.verdict.is_none());
    let posted = timeout(WAIT, alert.recv()).await.unwrap().unwrap();
    assert!(posted["title"]
        .as_str()
        .unwrap()
        .contains("Mismatching computer"));
    assert!(!posted
        .to_string()
        .contains(&hex::encode(bad.transcript_hash)));
    assert!(!posted.to_string().contains(&hex::encode([99; 32])));
    assert!(alert.try_recv().is_err());
    let local = serde_json::to_value(&*batch.subscribe().borrow()).unwrap();
    assert!(local["targets"]
        .as_array()
        .unwrap()
        .iter()
        .all(|target| target.get("verdict").is_none() && target.get("window_id").is_none()));
    c.shutdown.cancel();
    assert!(c.hub.drain(WAIT).await);
}

#[tokio::test]
async fn remote_pair_batch_alerts_for_key_disagreement_even_when_nothing_opens() {
    let rig = Rig::new();
    let d = d_peer(&rig, &rig.device, true).await;
    let mut t = t_peer(&rig, &rig.confirmer, "Different key").await;
    let (send, mut notices) = mpsc::unbounded_channel();
    assert!(rig.hub.notices.set(Arc::new(NoticeRecorder(send))).is_ok());
    let batch = start(&rig, &d, true).await;
    let requestor = peer(&rig, &d);
    let accept = request(
        OFFER_ACCEPT,
        b::OfferAcceptParams {
            batch_id: open_reply(&batch).batch_id,
            targets: vec![],
            excluded: vec![b::ExcludedTarget {
                target_key: key(&t),
                reason: b::ExclusionReason::KeyDisagrees,
            }],
            capability: None,
        },
    );
    ok(requestor.serve(OFFER_ACCEPT, &accept).await);
    ok(requestor.serve(OFFER_ACCEPT, &accept).await);
    no_frame(&mut t).await;
    let notice = timeout(WAIT, notices.recv()).await.unwrap().unwrap();
    assert!(notice["title"].as_str().unwrap().contains("Different key"));
    assert!(notices.try_recv().is_err());
    let state = batch.subscribe().borrow().clone();
    assert_eq!(state.outcome, Some(b::BatchOutcome::Declined));
    assert_eq!(state.targets[0].state, b::TargetState::KeyDisagrees);
}

#[tokio::test]
async fn remote_pair_batch_d_loss_cancels_only_unconfirmed() {
    let rig = Rig::new();
    let d = d_peer(&rig, &rig.device, true).await;
    let mut t = t_peer(&rig, &rig.confirmer, "Unconfirmed").await;
    let mut matched = t_peer(&rig, &DeviceKeypair::generate().unwrap(), "Matched").await;
    let batch = start(&rig, &d, true).await;
    let id = open_reply(&batch).batch_id;
    let requester = peer(&rig, &d);
    ok(requester
        .serve(
            OFFER_ACCEPT,
            &request(
                OFFER_ACCEPT,
                b::OfferAcceptParams {
                    batch_id: id,
                    targets: vec![key(&t), key(&matched)],
                    excluded: vec![],
                    capability: None,
                },
            ),
        )
        .await);
    let (a, m) = (attempt(10), attempt(20));
    opened(&rig, &d, &mut t, a).await;
    opened(&rig, &d, &mut matched, m).await;
    code(&rig, &matched, m).await;
    ok(requester
        .serve(
            OFFER_REPORT,
            &request(OFFER_REPORT, report(id, &matched, m, m.transcript_hash)),
        )
        .await);
    assert!(matches!(
        matched.next().await,
        FedHeader::RemotePairConfirm { .. }
    ));
    drop(d);
    assert!(matches!(t.next().await, FedHeader::RemotePairCancel(window) if window == a.window));
    no_frame(&mut matched).await;
    drop(matched);
    let mut view = batch.subscribe();
    timeout(
        WAIT,
        view.wait_for(|reply| reply.state == b::BatchState::Ended),
    )
    .await
    .unwrap()
    .unwrap();
    let result = view.borrow();
    assert_eq!(result.outcome, Some(b::BatchOutcome::Cancelled));
    assert!(result
        .targets
        .iter()
        .any(|target| target.state == b::TargetState::ResultUnknown));
    assert!(result
        .targets
        .iter()
        .any(|target| target.state == b::TargetState::Expired));
}

#[tokio::test]
async fn remote_pair_batch_missing_report_expires_and_cancels() {
    let rig = Rig::new();
    let d = d_peer(&rig, &rig.device, true).await;
    let mut target = t_peer(&rig, &rig.confirmer, "Test computer").await;
    let batch = start(&rig, &d, true).await;
    let id = open_reply(&batch).batch_id;
    ok(peer(&rig, &d)
        .serve(
            OFFER_ACCEPT,
            &request(
                OFFER_ACCEPT,
                b::OfferAcceptParams {
                    batch_id: id,
                    targets: vec![key(&target)],
                    excluded: vec![],
                    capability: None,
                },
            ),
        )
        .await);
    let proof = attempt(9);
    opened(&rig, &d, &mut target, proof).await;
    code(&rig, &target, proof).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(wire::WINDOW_LIFETIME_S)).await;
    assert!(
        matches!(target.next().await, FedHeader::RemotePairCancel(window) if window == proof.window)
    );
    let mut view = batch.subscribe();
    timeout(
        WAIT,
        view.wait_for(|reply| reply.state == b::BatchState::Ended),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(view.borrow().targets[0].state, b::TargetState::Expired);
    assert_eq!(view.borrow().targets[0].code, Some(b::TargetCode::Expired));
}

/// The timers that would end the waiting stand still during sleep. What the
/// person or the device says after it counts only within the limit.
#[tokio::test]
async fn remote_pair_batch_yes_after_a_sleep_opens_nothing() {
    for (asleep, expected) in [(289, b::BatchState::Offered), (290, b::BatchState::Ended)] {
        let clock = crate::runtime::wake::TurnedClock::new();
        let rig = Rig::new();
        let d = d_peer(&rig, &rig.device, true).await;
        let _t = t_peer(&rig, &rig.confirmer, "Test computer").await;
        let picked = rig.hub.select_batch(&params(&d), None, None).await.unwrap();
        let batch = rig.hub.begin_batch(picked, true).unwrap();
        clock.sleep(asleep);
        rig.hub.answer_batch(&batch, true).await;
        let view = batch.subscribe();
        assert_eq!(view.borrow().state, expected, "{asleep} s");
        assert_eq!(
            view.borrow().outcome,
            (expected == b::BatchState::Ended).then_some(b::BatchOutcome::Declined)
        );
        rig.shutdown.cancel();
        assert!(rig.hub.drain(WAIT).await);
    }
}

fn accept_all(id: b::BatchId, target: &Link) -> b::OfferAcceptParams {
    b::OfferAcceptParams {
        batch_id: id,
        targets: vec![key(target)],
        excluded: vec![],
        capability: None,
    }
}

#[tokio::test]
async fn remote_pair_batch_offer_accepted_after_a_sleep_opens_nothing() {
    for (asleep, opens) in [(119, true), (120, false)] {
        let clock = crate::runtime::wake::TurnedClock::new();
        let rig = Rig::new();
        let d = d_peer(&rig, &rig.device, true).await;
        let mut t = t_peer(&rig, &rig.confirmer, "Test computer").await;
        let batch = start(&rig, &d, true).await;
        let accept = accept_all(open_reply(&batch).batch_id, &t);
        clock.sleep(asleep);
        ok(peer(&rig, &d)
            .serve(OFFER_ACCEPT, &request(OFFER_ACCEPT, accept))
            .await);
        if opens {
            opened(&rig, &d, &mut t, attempt(9)).await;
        } else {
            no_frame(&mut t).await;
            let view = batch.subscribe();
            assert_eq!(view.borrow().outcome, Some(b::BatchOutcome::Cancelled));
        }
        rig.shutdown.cancel();
        assert!(rig.hub.drain(WAIT).await);
    }
}

#[tokio::test]
async fn remote_pair_batch_window_from_before_a_sleep_gets_no_confirmation() {
    for (asleep, confirms) in [(119, true), (120, false)] {
        let clock = crate::runtime::wake::TurnedClock::new();
        let rig = Rig::new();
        let d = d_peer(&rig, &rig.device, true).await;
        let mut t = t_peer(&rig, &rig.confirmer, "Test computer").await;
        let batch = start(&rig, &d, true).await;
        let id = open_reply(&batch).batch_id;
        let device = peer(&rig, &d);
        ok(device
            .serve(OFFER_ACCEPT, &request(OFFER_ACCEPT, accept_all(id, &t)))
            .await);
        let proof = attempt(9);
        opened(&rig, &d, &mut t, proof).await;
        // The code is there already. Only the device's report comes after the
        // sleep, and the confirmation follows from the two.
        code(&rig, &t, proof).await;
        clock.sleep(asleep);
        ok(device
            .serve(
                OFFER_REPORT,
                &request(OFFER_REPORT, report(id, &t, proof, proof.transcript_hash)),
            )
            .await);
        if confirms {
            assert!(
                matches!(t.next().await, FedHeader::RemotePairConfirm { attempt, decision: Decision::Confirm } if attempt == proof)
            );
        } else {
            no_frame(&mut t).await;
        }
        rig.shutdown.cancel();
        assert!(rig.hub.drain(WAIT).await);
    }
}

#[tokio::test]
async fn remote_pair_batch_caps_and_subscribe_negotiation() {
    let rig = Rig::new();
    let d = d_peer(&rig, &rig.device, false).await;
    assert_eq!(
        rig.hub.select_batch(&params(&d), None, None).await.err(),
        Some("fed_limits_unsupported")
    );
    drop(d);
    let d = d_peer(&rig, &rig.device, true).await;
    let mut targets = Vec::new();
    for _ in 0..17 {
        targets.push(t_peer(&rig, &DeviceKeypair::generate().unwrap(), "Test computer").await);
    }

    // The list of devices names exactly the connected computers that the batch
    // leaves out.
    use batch::LeftOut;
    let mut keys: Vec<_> = targets.iter().map(|t| t.control.key).collect();
    keys.sort_unstable_by_key(|key| *key.as_bytes());
    let offered: Vec<_> = rig
        .hub
        .select_batch(&params(&d), None, None)
        .await
        .unwrap()
        .target_keys();
    assert_eq!(offered, keys[..16]);
    let [older, unpaired] = [(); 2].map(|()| DeviceKeypair::generate().unwrap().public());
    class(&rig, older, "computer");
    let ended = CancellationToken::new();
    for computer in [older, unpaired] {
        rig.hub.computer_connected(computer, Some(ended.clone()));
    }
    let too_many = (keys[16], LeftOut::TooMany);
    assert_eq!(
        rig.hub.batch_left_out().unwrap(),
        HashMap::from([too_many, (older, LeftOut::OlderVersion)])
    );
    ended.cancel();
    assert_eq!(rig.hub.batch_left_out().unwrap(), HashMap::from([too_many]));

    for _ in 0..3 {
        let batch = start(&rig, &d, true).await;
        assert_eq!(open_reply(&batch).targets.len(), 16);
        let selection = rig.hub.select_batch(&params(&d), None, None).await.unwrap();
        assert_eq!(
            rig.hub.begin_batch(selection, true).err(),
            Some("fed_pairing_busy")
        );
        rig.hub.cancel_batch(&batch).await;
    }
    let selection = rig.hub.select_batch(&params(&d), None, None).await.unwrap();
    assert_eq!(
        rig.hub.begin_batch(selection, true).err(),
        Some("fed_pairing_busy")
    );
}

#[tokio::test]
async fn remote_pair_batch_typed_approval_and_app_gate_pin_the_prompt() {
    let rig = Rig::new();
    let d = d_peer(&rig, &rig.device, true).await;
    let _t = t_peer(&rig, &rig.confirmer, "Test computer").await;
    let select = rig.hub.select_batch(&params(&d), None, None).await.unwrap();
    let phone_summary = format!("Give phone \"Example phone\" (key {}) standard access to: \"Test computer\"? Each still has to confirm sign-ins and keys.", &d.control.key.fingerprint()[..8]);
    assert_eq!(select.summary().english(), phone_summary);
    let (typed_code, detail) = match crate::remote_pairing_batch::open(
        &rig.hub,
        None,
        params(&d),
        false,
        |summary| {
            assert_eq!(summary.english(), phone_summary);
            std::future::ready(Err(OperatorConfirmError::PresenceUnsupportedPlatform))
        },
        None,
        std::future::pending(),
    )
    .await
    {
        HandlerOutcome::ErrorWithDetail { code, detail, .. } => (code, detail),
        other => panic!("expected a typed challenge: {other:?}"),
    };
    assert_eq!(typed_code, "fed_operator_typed_confirmation_required");
    let detail: b::TypedConfirmationDetail = serde_json::from_value(detail).unwrap();
    assert_eq!(detail.summary, phone_summary);
    let confirmed = serde_json::from_value(
        json!({"device": d.control.key.fingerprint(), "confirm": detail.confirm}),
    )
    .unwrap();
    assert!(matches!(
        crate::remote_pairing_batch::open(
            &rig.hub,
            None,
            confirmed,
            false,
            |_| std::future::ready(Ok(())),
            None,
            std::future::pending()
        )
        .await,
        HandlerOutcome::Response(_)
    ));
    let active = rig
        .hub
        .batches
        .next_offer(
            &rig.hub
                .paired_offer_caller(d.control.key, d.control.session)
                .await
                .unwrap(),
        )
        .unwrap();
    rig.hub.cancel_batch(&active).await;
    rig.db()
        .execute(
            "UPDATE rdv_registry_platform SET platform='macos' WHERE peer_pubkey_hex=?1",
            [rig.device.public().to_hex()],
        )
        .unwrap();
    let params = b::BatchOpenParams::LocalApp(b::LocalAppOpenParams {
        device_key: b::LowerHex(*d.control.key.as_bytes()),
        request_id: b::LowerHex([9; 16]),
        window_id: None,
        added: None,
        computer: None,
    });
    let route = AppRoute::new((7, 3), CancellationToken::new());
    for (enabled, stamp) in [(false, Some(route.clone())), (true, None)] {
        assert!(
            matches!(crate::remote_pairing_batch::open(&rig.hub, stamp, params.clone(), enabled,
            |_| -> std::future::Ready<Result<(), OperatorConfirmError>> { panic!("gate runs before the prompt") }, None, std::future::pending()).await,
            HandlerOutcome::Error { code, .. } if code == "fed_not_authorized")
        );
    }
    let summary = format!("Give desktop app \"Test phone\" (key {}) standard access to: \"Test computer\"? Each may still have to confirm sign-ins and keys.", &d.control.key.fingerprint()[..8]);
    let HandlerOutcome::Response(reply) = crate::remote_pairing_batch::open(
        &rig.hub,
        Some(route),
        params,
        true,
        |text| {
            assert_eq!(text.english(), summary);
            std::future::ready(Ok(()))
        },
        None,
        std::future::pending(),
    )
    .await
    else {
        panic!("stamped app open")
    };
    let open: b::LocalAppOpenReply = serde_json::from_slice(&reply).unwrap();
    assert_eq!(open.request_id, b::LowerHex([9; 16]));
    assert_eq!(
        open.confirmer_key,
        b::LowerHex(*rig.fixture.local.public().as_bytes())
    );
}

#[tokio::test]
async fn remote_pair_batch_prompt_boundary_with_no_review_viewer() {
    let rig = Rig::new();
    let d = d_peer(&rig, &rig.device, true).await;
    // One name can't reach the limit, because a prompt shows at most 80
    // characters of it. A second computer uses up part of the room.
    let _other = t_peer(&rig, &DeviceKeypair::generate().unwrap(), &"o".repeat(40)).await;
    let first = t_peer(&rig, &rig.confirmer, "T").await;
    let sample = rig
        .hub
        .select_batch(&params(&d), None, None)
        .await
        .unwrap()
        .summary();
    let room_for_name = 201 - sample.english().chars().count();
    assert!((2..wire::CONFIRMER_NAME_MAX_CHARS).contains(&room_for_name));
    let mut at_limit = t_peer(&rig, &rig.confirmer, &"é".repeat(room_for_name)).await;
    drop(first);
    let response = crate::remote_pairing_batch::open(
        &rig.hub,
        None,
        params(&d),
        false,
        |summary| {
            let summary = summary.english();
            assert_eq!(summary.chars().count(), 200);
            assert!(summary.len() > 200);
            std::future::ready(Err(OperatorConfirmError::Declined))
        },
        None,
        std::future::pending(),
    )
    .await;
    assert!(matches!(response, HandlerOutcome::Response(_)));
    no_frame(&mut at_limit).await;
    let mut too_long = t_peer(&rig, &rig.confirmer, &"é".repeat(room_for_name + 1)).await;
    assert_eq!(
        rig.hub
            .select_batch(&params(&d), None, None)
            .await
            .unwrap()
            .summary()
            .english()
            .chars()
            .count(),
        201
    );
    let response = crate::remote_pairing_batch::open(
        &rig.hub,
        None,
        params(&d),
        false,
        |_| -> std::future::Ready<Result<(), OperatorConfirmError>> {
            panic!("oversized summary reached the prompt")
        },
        None,
        std::future::pending(),
    )
    .await;
    assert!(
        matches!(response, HandlerOutcome::Error { code, .. } if code == "fed_prompt_too_long")
    );
    no_frame(&mut too_long).await;
}

#[tokio::test]
async fn remote_pair_batch_largest_review_passes_protocol_validation() {
    use subc_protocol::operator_review::OperatorReviewHeader;

    let rig = Rig::new();
    let name = "🖥".repeat(wire::CONFIRMER_NAME_MAX_CHARS);
    let device_key = rig.device.public();
    rig.db()
        .execute(
            "UPDATE rdv_registry_platform SET platform='macos' WHERE peer_pubkey_hex=?1",
            [device_key.to_hex()],
        )
        .unwrap();
    rig.db()
        .execute(
            "UPDATE qr_account_devices SET name=?1 WHERE peer_pubkey_hex=?2",
            rusqlite::params![name, device_key.to_hex()],
        )
        .unwrap();
    let mut targets = Vec::new();
    for _ in 0..16 {
        targets.push(t_peer(&rig, &DeviceKeypair::generate().unwrap(), &name).await);
    }
    let params = b::BatchOpenParams::LocalApp(b::LocalAppOpenParams {
        device_key: b::LowerHex(*device_key.as_bytes()),
        request_id: b::LowerHex([9; 16]),
        window_id: None,
        added: None,
        computer: None,
    });
    let selection = rig
        .hub
        .select_batch(&params, Some(CancellationToken::new()), None)
        .await
        .unwrap();
    assert!(selection.summary().english().chars().count() > 200);
    let (title, sections) = selection.review();
    let review = subc_protocol::operator_review::OperatorReview::new(title.english(), sections);
    assert_eq!(review.title, format!("Give desktop app \"{name}\" (key {}) standard access to 16 computers? Each may still have to confirm sign-ins and keys.", &device_key.fingerprint()[..8]));
    assert_eq!(
        review.sections[0].entries[1].detail.as_deref(),
        Some("macOS")
    );
    assert_eq!(review.sections[1].entries.len(), 16);
    assert!(review.sections[1]
        .entries
        .iter()
        .all(|entry| entry.label == name));
    review.validate_format().unwrap();
    review.validate_content(&review.title).unwrap();
    OperatorReviewHeader::new(
        name,
        "Callosum".into(),
        "Alfonso".into(),
        "a".repeat(32),
        1_796_688_000_000,
        review.title.clone(),
        review,
    )
    .freeze()
    .unwrap();
}

mod review_requests {
    use super::*;
    use crate::{
        remote_pairing_batch::{self, BATCH_OPEN},
        subc::scripted_daemon,
    };
    use subc_client_rs::{ModuleHandle, ModuleHandler, RequestCtx, SubcModuleError};
    use subc_protocol::{
        session::OperatorConfirmRequest, Frame as SubcFrame, FrameType, Principal,
    };
    use subc_transport::{read_frame, write_frame};

    const READY: &str = "operator.review_ready";
    const REVIEW: &str = "operator.confirm.review/v1";
    const ROUTE: u16 = scripted_daemon::FIRST_ROUTE_CHANNEL;
    const EPOCH: u32 = scripted_daemon::ROUTE_EPOCH;
    const OPEN_CORR: u64 = 20;

    /// The batch reply, or the refusal's `detail.reason`.
    type Completed = Result<b::PairedDeviceOpenReply, serde_json::Value>;

    struct Handler {
        hub: Arc<RemotePairHub>,
        handle: Arc<std::sync::OnceLock<ModuleHandle>>,
        completed: mpsc::UnboundedSender<Completed>,
    }

    #[async_trait::async_trait]
    impl ModuleHandler for Handler {
        async fn handle(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
            let result = remote_pairing_batch::handle(
                Some(&self.hub),
                Some(&Principal::Direct),
                (None, false),
                BATCH_OPEN,
                &body,
                self.handle.get(),
                &ctx,
            )
            .await;
            match &result {
                HandlerOutcome::Response(body) => self
                    .completed
                    .send(Ok(serde_json::from_slice(body).unwrap()))
                    .unwrap(),
                HandlerOutcome::ErrorWithDetail { detail, .. } => {
                    self.completed.send(Err(detail["reason"].clone())).unwrap()
                }
                _ => {}
            }
            result
        }
    }

    struct Daemon {
        stream: tokio::net::TcpStream,
        module: JoinHandle<Result<(), SubcModuleError>>,
        completed: mpsc::UnboundedReceiver<Completed>,
    }

    impl Daemon {
        async fn open(rig: &Rig, d: &Link, ops: &[&str]) -> Self {
            let handle = Arc::new(std::sync::OnceLock::new());
            let (completed, replies) = mpsc::unbounded_channel();
            let handler = Handler {
                hub: rig.hub.clone(),
                handle: handle.clone(),
                completed,
            };
            let (sdk, serve, stream) = scripted_daemon::register_module(
                rig.fixture.path.parent().unwrap(),
                handler,
                ops,
                &[],
            )
            .await;
            assert!(handle.set(sdk).is_ok());
            let mut daemon = Self {
                stream,
                module: tokio::spawn(serve),
                completed: replies,
            };
            daemon
                .send(
                    FrameType::Request,
                    0,
                    0,
                    19,
                    json!({
                        "op":"route.bind", "route_channel":ROUTE, "epoch":EPOCH,
                        "target":{"kind":"management_surface", "module_id":"callosum"},
                        "identity":{"harness":"test", "session":"test"},
                        "principal":{"kind":"direct"},
                    }),
                )
                .await;
            let bound = daemon.next().await;
            assert_eq!(bound.header.ty, FrameType::Response, "{bound:?}");
            assert_eq!(bound.header.corr, 19);
            daemon
                .send(
                    FrameType::Request,
                    ROUTE,
                    EPOCH,
                    OPEN_CORR,
                    serde_json::from_slice(&request(BATCH_OPEN, params(d))).unwrap(),
                )
                .await;
            daemon
        }

        async fn send(
            &mut self,
            ty: FrameType,
            channel: u16,
            epoch: u32,
            corr: u64,
            body: serde_json::Value,
        ) {
            let body = if body.is_null() {
                Vec::new()
            } else {
                serde_json::to_vec(&body).unwrap()
            };
            let frame = scripted_daemon::reply(ty, channel, epoch, corr, body);
            write_frame(&mut self.stream, &frame).await.unwrap();
        }

        async fn next(&mut self) -> SubcFrame {
            timeout(WAIT, read_frame(&mut self.stream))
                .await
                .unwrap()
                .unwrap()
                .unwrap()
        }

        async fn ready(&mut self, desktop: bool, paired_devices: bool) {
            let request = self.next().await;
            assert_eq!(
                (request.header.ty, request.header.channel),
                (FrameType::Request, 0)
            );
            let value: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(value, json!({"op": READY}));
            self.send(
                FrameType::Response,
                0,
                0,
                request.header.corr,
                json!({"op": READY, "desktop": desktop, "paired_devices": paired_devices}),
            )
            .await;
        }

        async fn confirm(&mut self) -> (u64, OperatorConfirmRequest) {
            let request = self.next().await;
            assert_eq!(
                (request.header.ty, request.header.channel),
                (FrameType::Request, 0)
            );
            let confirm: OperatorConfirmRequest = serde_json::from_slice(&request.body).unwrap();
            assert_eq!((confirm.route_channel, confirm.route_epoch), (ROUTE, EPOCH));
            (request.header.corr, confirm)
        }

        async fn batch_reply(&mut self) -> b::PairedDeviceOpenReply {
            let reply = self.next().await;
            assert_eq!(
                (reply.header.ty, reply.header.channel, reply.header.corr),
                (FrameType::Response, ROUTE, OPEN_CORR)
            );
            serde_json::from_slice(&reply.body).unwrap()
        }

        async fn disconnect(self) {
            drop(self.stream);
            timeout(WAIT, self.module).await.unwrap().unwrap().unwrap();
        }
    }

    async fn long_targets(rig: &Rig) -> [Link; 2] {
        [
            t_peer(
                rig,
                &rig.confirmer,
                &"é".repeat(wire::CONFIRMER_NAME_MAX_CHARS),
            )
            .await,
            t_peer(rig, &DeviceKeypair::generate().unwrap(), &"o".repeat(40)).await,
        ]
    }

    fn assert_declined(rig: &Rig, reply: &b::PairedDeviceOpenReply) {
        let batch = rig.hub.batches.get(reply.batch_id).unwrap();
        let state = batch.subscribe().borrow().clone();
        assert_eq!(state.state, b::BatchState::Ended);
        assert_eq!(state.outcome, Some(b::BatchOutcome::Declined));
        assert!(
            state
                .targets
                .iter()
                .all(|t| t.state == b::TargetState::Skipped
                    && t.code == Some(b::TargetCode::Declined))
        );
    }

    #[tokio::test]
    async fn remote_pair_batch_fitting_prompt_never_checks_or_requests_review() {
        use subc_protocol::session::OperatorConfirmKind;

        let rig = Rig::new();
        let d = d_peer(&rig, &rig.device, true).await;
        let _t = t_peer(&rig, &rig.confirmer, "Study").await;
        let mut daemon = Daemon::open(&rig, &d, &["operator.confirm", REVIEW, READY]).await;
        let (corr, confirm) = daemon.confirm().await;
        assert_eq!(confirm.kind, Some(OperatorConfirmKind::Enrollment));
        assert!(confirm.review.is_none());
        assert_eq!(confirm.summary, format!("Give phone \"Example phone\" (key {}) standard access to: \"Study\"? Each still has to confirm sign-ins and keys.", &d.control.key.fingerprint()[..8]));
        daemon
            .send(
                FrameType::Response,
                0,
                0,
                corr,
                json!({"op":"operator.confirm", "outcome":"confirmed"}),
            )
            .await;
        let reply = daemon.batch_reply().await;
        assert_eq!(
            rig.hub
                .batches
                .get(reply.batch_id)
                .unwrap()
                .subscribe()
                .borrow()
                .state,
            b::BatchState::Offered
        );
        daemon.disconnect().await;
    }

    #[tokio::test]
    async fn remote_pair_batch_full_review_names_frozen_targets_and_approval_offers() {
        let rig = Rig::new();
        let d = d_peer(&rig, &rig.device, true).await;
        let mut targets = Vec::from(long_targets(&rig).await);
        for name in [
            "Laptop",
            "laptop",
            "Quoted \"office\"",
            "Unsafe\u{202e}name",
            " Study ",
        ] {
            targets.push(t_peer(&rig, &DeviceKeypair::generate().unwrap(), name).await);
        }
        targets.sort_by_key(|t| *t.control.key.as_bytes());
        let mut watch = peer(&rig, &d)
            .watch(&request(OFFER_WATCH, json!({})))
            .await
            .unwrap();
        let mut daemon = Daemon::open(&rig, &d, &["operator.confirm", REVIEW, READY]).await;
        daemon.ready(false, true).await;
        let (corr, confirm) = daemon.confirm().await;
        let d_key = d.control.key.fingerprint();
        let d_short = &d_key[..8];
        let title = format!("Give phone \"Example phone\" (key {d_short}) standard access to 7 computers? Each still has to confirm sign-ins and keys.");
        assert_eq!(confirm.summary, title);
        assert_eq!(confirm.kind, None);
        assert_eq!(confirm.operation, None);
        let entries: Vec<_> = targets
            .iter()
            .map(|t| {
                let fp = t.control.key.fingerprint();
                let short = &fp[..8];
                let label = match t.control.name.as_str() {
                    "Quoted \"office\"" | "Unsafe\u{202e}name" => short,
                    other => other.trim(),
                };
                json!({"label":label,"detail":format!("Key {short}")})
            })
            .collect();
        assert_eq!(
            confirm.review.unwrap(),
            json!({
                "format":"operator-review/v1", "title":title, "sections":[
                    {"heading":"Device","entries":[
                        {"label":"Name","detail":"Example phone"},
                        {"label":"System","detail":"iOS"},
                        {"label":"Key","detail":d_short}
                    ]},
                    {"heading":"Computers","entries":entries}
                ]
            })
        );
        assert!(timeout(Duration::from_millis(40), watch.next())
            .await
            .is_err());
        let mut late = t_peer(&rig, &DeviceKeypair::generate().unwrap(), "Late arrival").await;
        daemon
            .send(
                FrameType::Response,
                0,
                0,
                corr,
                json!({
                    "op":"operator.confirm", "outcome":"confirmed", "answered_on":"paired_device",
                    "request_id":"a".repeat(32), "review_digest":"b".repeat(64),
                    "device": d_key,
                }),
            )
            .await;
        let reply = daemon.batch_reply().await;
        let offer = offer_watch(&mut *watch).await;
        assert_eq!(offer.state, b::BatchState::Offered);
        assert_eq!(offer.batch_id, reply.batch_id);
        assert_eq!(
            reply
                .targets
                .iter()
                .map(|t| t.target_key)
                .collect::<Vec<_>>(),
            targets.iter().map(key).collect::<Vec<_>>()
        );
        no_frame(&mut late).await;
        daemon.disconnect().await;
        rig.shutdown.cancel();
        assert!(rig.hub.drain(WAIT).await);
    }

    #[tokio::test]
    async fn remote_pair_batch_review_unavailable_before_request_refuses_open() {
        for supported in [false, true] {
            let rig = Rig::new();
            let d = d_peer(&rig, &rig.device, true).await;
            let mut targets = long_targets(&rig).await;
            let mut daemon = Daemon::open(
                &rig,
                &d,
                if supported {
                    &["operator.confirm", REVIEW, READY]
                } else {
                    &["operator.confirm", READY]
                },
            )
            .await;
            if supported {
                daemon.ready(false, false).await;
            }
            let refusal = daemon.next().await;
            assert_eq!(
                (
                    refusal.header.ty,
                    refusal.header.channel,
                    refusal.header.corr
                ),
                (FrameType::Error, ROUTE, OPEN_CORR)
            );
            let body: subc_protocol::ErrorBody = serde_json::from_slice(&refusal.body).unwrap();
            assert_eq!(body.code, "fed_prompt_too_long");
            assert_eq!(body.message, remote_pairing_batch::PROMPT_TOO_LONG_MESSAGE);
            for target in &mut targets {
                no_frame(target).await;
            }
            daemon.disconnect().await;
        }
    }

    #[tokio::test]
    async fn remote_pair_batch_review_refusal_or_unbound_response_starts_nothing() {
        // Without a refusal the person declined and gets the batch reply.
        const REFUSED: &str = "fed_operator_confirmation_refused";
        const BACKOFF: &str = "fed_operator_confirmation_backoff";
        for (ty, response, refused) in [
            (
                FrameType::Error,
                json!({"code":"operator_declined", "message":"declined", "detail":{"reason":"person"}}),
                None,
            ),
            (
                FrameType::Error,
                json!({"code":"operator_declined", "message":"declined", "detail":{"reason":"backoff", "retry_after_ms":1000}}),
                Some((BACKOFF, "declined")),
            ),
            (
                FrameType::Error,
                json!({"code":"operator_presence_unavailable", "message":"unavailable", "detail":{"reason":"timeout"}}),
                Some((REFUSED, "timed_out")),
            ),
            (
                FrameType::Error,
                json!({"code":"operator_presence_unavailable", "message":"unavailable", "detail":{"reason":"review_unsupported"}}),
                Some((REFUSED, "unavailable")),
            ),
            (
                FrameType::Response,
                json!({"op":"operator.confirm", "outcome":"confirmed", "request_id":"a".repeat(32)}),
                Some((REFUSED, "connection_lost")),
            ),
        ] {
            let rig = Rig::new();
            let d = d_peer(&rig, &rig.device, true).await;
            let mut targets = long_targets(&rig).await;
            let mut watch = peer(&rig, &d)
                .watch(&request(OFFER_WATCH, json!({})))
                .await
                .unwrap();
            let mut daemon = Daemon::open(&rig, &d, &["operator.confirm", REVIEW, READY]).await;
            daemon.ready(true, false).await;
            let (corr, confirm) = daemon.confirm().await;
            assert!(confirm.review.is_some());
            daemon.send(ty, 0, 0, corr, response).await;
            if let Some((code, reason)) = refused {
                let refusal = daemon.next().await;
                assert_eq!(
                    (refusal.header.ty, refusal.header.corr),
                    (FrameType::Error, OPEN_CORR)
                );
                let body: subc_protocol::ErrorBody = serde_json::from_slice(&refusal.body).unwrap();
                assert_eq!(body.code, code);
                assert_eq!(body.detail.unwrap()["reason"], reason);
            } else {
                let reply = daemon.batch_reply().await;
                assert_declined(&rig, &reply);
            }
            assert!(timeout(Duration::from_millis(40), watch.next())
                .await
                .is_err());
            for target in &mut targets {
                no_frame(target).await;
            }
            daemon.disconnect().await;
            rig.shutdown.cancel();
            assert!(rig.hub.drain(WAIT).await);
        }
    }

    #[tokio::test]
    async fn remote_pair_batch_review_refused_by_the_locked_level_names_the_app() {
        let rig = Rig::new();
        let d = d_peer(&rig, &rig.device, true).await;
        let mut targets = long_targets(&rig).await;
        let mut daemon = Daemon::open(&rig, &d, &["operator.confirm", REVIEW, READY]).await;
        daemon.ready(true, false).await;
        let (corr, _) = daemon.confirm().await;
        daemon
            .send(
                FrameType::Error,
                0,
                0,
                corr,
                json!({"code":"dangerous_from_terminal", "message":"refused"}),
            )
            .await;
        let refusal = daemon.next().await;
        assert_eq!(
            (refusal.header.ty, refusal.header.corr),
            (FrameType::Error, OPEN_CORR)
        );
        let body: subc_protocol::ErrorBody = serde_json::from_slice(&refusal.body).unwrap();
        assert_eq!(body.code, "fed_operator_app_only");
        for target in &mut targets {
            no_frame(target).await;
        }
        daemon.disconnect().await;
        rig.shutdown.cancel();
        assert!(rig.hub.drain(WAIT).await);
    }

    #[tokio::test]
    async fn remote_pair_batch_review_lost_daemon_starts_nothing() {
        let rig = Rig::new();
        let d = d_peer(&rig, &rig.device, true).await;
        let mut targets = long_targets(&rig).await;
        let mut daemon = Daemon::open(&rig, &d, &["operator.confirm", REVIEW, READY]).await;
        daemon.ready(true, false).await;
        assert!(daemon.confirm().await.1.review.is_some());
        let Daemon {
            stream,
            module,
            mut completed,
        } = daemon;
        drop(stream);
        // The lost connection ends the review and the calling route; either
        // can be noticed first.
        match timeout(WAIT, completed.recv()).await.unwrap().unwrap() {
            Ok(reply) => assert_declined(&rig, &reply),
            Err(reason) => assert_eq!(reason, "connection_lost"),
        }
        for target in &mut targets {
            no_frame(target).await;
        }
        timeout(WAIT, module).await.unwrap().unwrap().unwrap();
        rig.shutdown.cancel();
        assert!(rig.hub.drain(WAIT).await);
    }

    #[tokio::test]
    async fn remote_pair_batch_review_withdrawn_when_calling_route_ends() {
        let rig = Rig::new();
        let d = d_peer(&rig, &rig.device, true).await;
        let mut targets = long_targets(&rig).await;
        let mut daemon = Daemon::open(&rig, &d, &["operator.confirm", REVIEW, READY]).await;
        daemon.ready(true, false).await;
        let (corr, confirm) = daemon.confirm().await;
        assert!(confirm.review.is_some());
        daemon
            .send(FrameType::Goodbye, ROUTE, EPOCH, 0, serde_json::Value::Null)
            .await;
        let cancel = daemon.next().await;
        assert_eq!(
            (
                cancel.header.ty,
                cancel.header.channel,
                cancel.header.epoch,
                cancel.header.corr
            ),
            (FrameType::Cancel, 0, 0, corr)
        );
        let reply = timeout(WAIT, daemon.completed.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_declined(&rig, &reply);
        for target in &mut targets {
            no_frame(target).await;
        }
        daemon.disconnect().await;
        rig.shutdown.cancel();
        assert!(rig.hub.drain(WAIT).await);
    }
}

/// The daemon refuses an operator prompt over 200 Unicode scalars.
/// Even the longest names must leave room for the code, the device's key and
/// the access described, so a yes reaches the attempt.
#[tokio::test]
async fn remote_pair_single_prompt_fits_the_daemon_limit() {
    use subc_protocol::Principal;
    let longest = "n".repeat(wire::CONFIRMER_NAME_MAX_CHARS);
    for (device_name, target_name) in [
        ("My Phone", "Office MacBook Pro (Work)"),
        (longest.as_str(), longest.as_str()),
    ] {
        let rig = Rig::new();
        let d_key = rig.device.public();
        rig.db()
            .execute(
                "UPDATE qr_account_devices SET name = ?1 WHERE peer_pubkey_hex = ?2",
                rusqlite::params![device_name, d_key.to_hex()],
            )
            .unwrap();
        // The computer was renamed while it was connected.
        let mut t = t_peer(&rig, &rig.confirmer, "old-name.us-central1-a.example").await;
        rename(&rig, &t, target_name);
        let id = rig
            .hub
            .open_confirmer(
                &rig.confirmer.public().fingerprint(),
                &d_key.fingerprint(),
                Class::Phone,
            )
            .await
            .unwrap();
        assert!(matches!(t.next().await, FedHeader::RemotePairOpen { .. }));
        let proof = attempt(9);
        rig.hub
            .control_frame(&t.control, Frame::Opened(proof.window))
            .await;
        code(&rig, &t, proof).await;
        let shown = std::sync::Mutex::new(None);
        let outcome = crate::remote_pairing::serve(
            Some(&rig.hub),
            Some(&Principal::Direct),
            &json!({"method": crate::REMOTE_PAIRING_CONFIRM_OPERATION,
                "params": {"attempt_id": id, "decision": "confirm"}}),
            false,
            |summary| {
                let summary = summary.english().to_owned();
                let fits = summary.chars().count() <= 200;
                *shown.lock().unwrap() = Some(summary);
                std::future::ready(if fits {
                    Ok(())
                } else {
                    Err(subc_client_rs::OperatorConfirmError::OperationInvalid)
                })
            },
            |_| async { true },
            std::future::pending(),
        )
        .await;
        let summary = shown.into_inner().unwrap().unwrap();
        assert!(summary.chars().count() <= 200, "{summary}");
        assert!(
            matches!(outcome, HandlerOutcome::Response(_)),
            "{outcome:?}: {summary}"
        );
        assert!(
            matches!(t.next().await, FedHeader::RemotePairConfirm { attempt, decision: Decision::Confirm } if attempt == proof)
        );
        assert!(
            summary.contains(&wire::code(&proof.transcript_hash).render()),
            "{summary}"
        );
        assert!(summary.contains(&d_key.fingerprint()[..8]), "{summary}");
        assert!(summary.contains("standard phone access"), "{summary}");
        assert!(
            summary.contains(&device_name[..device_name.len().min(8)]),
            "{summary}"
        );
        assert!(summary.contains(&target_name[..8]), "{summary}");
    }
}

/// One target whose control queue stays full must not hold up the batch:
/// another accepted target's open goes out without waiting for the first
/// target's three-second enqueue deadline.
#[tokio::test]
async fn remote_pair_batch_parked_target_queue_does_not_hold_the_other_target() {
    let rig = Rig::new();
    let d = d_peer(&rig, &rig.device, true).await;
    let parked = t_peer(&rig, &rig.confirmer, "Parked computer").await;
    let mut healthy = t_peer(
        &rig,
        &DeviceKeypair::generate().unwrap(),
        "Healthy computer",
    )
    .await;
    let _batch = start(&rig, &d, true).await;
    let requester = peer(&rig, &d);
    let mut watch = requester
        .watch(&request(OFFER_WATCH, json!({})))
        .await
        .unwrap();
    let offered = offer_watch(&mut *watch).await;
    let handle = parked.control.handle.clone();
    let held = hold_queue(&handle);
    assert!(!held.is_empty());
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    // The parked target is opened first.
    ok(requester
        .serve(
            OFFER_ACCEPT,
            &request(
                OFFER_ACCEPT,
                b::OfferAcceptParams {
                    batch_id: offered.batch_id,
                    targets: vec![key(&parked), key(&healthy)],
                    excluded: vec![],
                    capability: None,
                },
            ),
        )
        .await);
    assert!(matches!(
        healthy.next().await,
        FedHeader::RemotePairOpen { .. }
    ));
    let waited = started.elapsed();
    tokio::time::resume();
    assert!(
        waited < Duration::from_secs(3),
        "the healthy target waited {waited:?} behind the parked queue"
    );
    drop(held);
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

/// Accept only `parked` for the batch and wait until its child holds the
/// target lease, so the child's open is on its way to `parked`'s control
/// queue.
async fn accept_and_wait_for_lease(rig: &Rig, d: &Link, batch: &batch::Batch, parked: &Link) {
    ok(peer(rig, d)
        .serve(
            OFFER_ACCEPT,
            &request(
                OFFER_ACCEPT,
                b::OfferAcceptParams {
                    batch_id: open_reply(batch).batch_id,
                    targets: vec![key(parked)],
                    excluded: vec![],
                    capability: None,
                },
            ),
        )
        .await);
    timeout(WAIT, async {
        while rig.hub.arbiter.batch(&parked.control).is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

/// A batch cancelled while a child's open is held up by the target's full
/// control queue still ends: the child is skipped as cancelled before open,
/// and the device is free for a new pairing.
#[tokio::test]
async fn remote_pair_batch_cancel_during_parked_open_ends_the_batch() {
    let rig = Rig::new();
    let d = d_peer(&rig, &rig.device, true).await;
    let parked = t_peer(&rig, &rig.confirmer, "Parked computer").await;
    let batch = start(&rig, &d, true).await;
    let held = hold_queue(&parked.control.handle);
    assert!(!held.is_empty());
    accept_and_wait_for_lease(&rig, &d, &batch, &parked).await;
    rig.hub.cancel_batch(&batch).await;
    let mut view = batch.subscribe();
    let ended = timeout(
        WAIT,
        view.wait_for(|reply| reply.state == b::BatchState::Ended),
    )
    .await
    .is_ok();
    drop(held);
    let state = batch.subscribe().borrow().clone();
    assert!(ended, "{}", serde_json::to_string(&state).unwrap());
    assert_eq!(state.outcome, Some(b::BatchOutcome::Cancelled));
    assert_eq!(state.targets[0].state, b::TargetState::Skipped);
    assert_eq!(state.targets[0].code, Some(b::TargetCode::Expired));
    let selection = rig.hub.select_batch(&params(&d), None, None).await.unwrap();
    assert!(
        rig.hub.begin_batch(selection, false).is_ok(),
        "the ended batch must release the device"
    );
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

/// A cancel while an open waits for the target's queue stops that open, even
/// if the queue drains right after: the target opens no window and spends
/// none of the confirmer's hourly opens.
#[tokio::test]
async fn remote_pair_batch_cancel_during_queue_wait_sends_no_open() {
    let rig = Rig::new();
    let d = d_peer(&rig, &rig.device, true).await;
    let mut parked = t_peer(&rig, &rig.confirmer, "Parked computer").await;
    let batch = start(&rig, &d, true).await;
    let held = hold_queue(&parked.control.handle);
    assert!(!held.is_empty());
    accept_and_wait_for_lease(&rig, &d, &batch, &parked).await;
    rig.hub.cancel_batch(&batch).await;
    drop(held);
    assert!(
        timeout(Duration::from_millis(500), parked.next())
            .await
            .is_err(),
        "an open went out after the cancel"
    );
    let mut view = batch.subscribe();
    timeout(
        WAIT,
        view.wait_for(|reply| reply.state == b::BatchState::Ended),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        batch.subscribe().borrow().targets[0].code,
        Some(b::TargetCode::Expired)
    );
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

/// The owner check before a matching confirm can fail without the owner
/// leaving (here the device's pairing generation reads differently for a
/// moment). The comparison runs again instead of leaving a matched child to
/// expire.
#[tokio::test]
async fn remote_pair_batch_failed_owner_check_retries_the_comparison() {
    let rig = Rig::new();
    let d = d_peer(&rig, &rig.device, true).await;
    let mut t = t_peer(&rig, &rig.confirmer, "Test computer").await;
    let batch = start(&rig, &d, true).await;
    let id = open_reply(&batch).batch_id;
    let requester = peer(&rig, &d);
    ok(requester
        .serve(
            OFFER_ACCEPT,
            &request(
                OFFER_ACCEPT,
                b::OfferAcceptParams {
                    batch_id: id,
                    targets: vec![key(&t)],
                    excluded: vec![],
                    capability: None,
                },
            ),
        )
        .await);
    let proof = attempt(9);
    opened(&rig, &d, &mut t, proof).await;
    ok(requester
        .serve(
            OFFER_REPORT,
            &request(OFFER_REPORT, report(id, &t, proof, proof.transcript_hash)),
        )
        .await);
    let shift = |delta: i64| {
        rig.db()
            .execute(
                "UPDATE roster SET ceremony_counter = ceremony_counter + ?2 WHERE peer_pubkey_hex = ?1",
                rusqlite::params![rig.device.public().to_hex(), delta],
            )
            .unwrap();
    };
    shift(1);
    code(&rig, &t, proof).await;
    no_frame(&mut t).await;
    shift(-1);
    assert!(
        matches!(t.next().await, FedHeader::RemotePairConfirm { attempt, decision: Decision::Confirm } if attempt == proof)
    );
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

/// At the Locked safety level the daemon refuses without prompting; batch
/// open ends the batch declined and reports where to approve instead of a
/// generic pairing decline. A declined prompt still answers with the batch
/// reply, not an error.
#[tokio::test]
async fn remote_pair_batch_open_reports_app_only() {
    let rig = Rig::new();
    let d = d_peer(&rig, &rig.device, true).await;
    let result = crate::remote_pairing_batch::open(
        &rig.hub,
        None,
        params(&d),
        true,
        |_| async { Err(OperatorConfirmError::PresenceAppOnly) },
        None,
        std::future::pending(),
    )
    .await;
    match result {
        HandlerOutcome::Error { code, message } => {
            assert_eq!(code, "fed_operator_app_only");
            assert_eq!(
                message,
                "This computer's safety level allows this change only from the Alfonso app."
            );
        }
        other => panic!("unexpected batch open outcome: {other:?}"),
    }
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);

    let rig = Rig::new();
    let d = d_peer(&rig, &rig.device, true).await;
    let result = crate::remote_pairing_batch::open(
        &rig.hub,
        None,
        params(&d),
        true,
        |_| async { Err(OperatorConfirmError::Declined) },
        None,
        std::future::pending(),
    )
    .await;
    assert!(
        matches!(result, HandlerOutcome::Response(_)),
        "a declined prompt keeps the batch reply: {result:?}"
    );
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

/// A person who wasn't asked mustn't hear that the pairing was declined, so
/// every failure but their own decline is a refusal with its reason.
#[tokio::test]
async fn remote_pair_batch_open_names_why_the_person_was_not_asked() {
    let after = "No pairing was started.";
    for (refusal, code, reason) in [
        (
            OperatorConfirmError::PresenceSetupRequired,
            "fed_operator_confirmation_refused",
            "setup_required",
        ),
        (
            OperatorConfirmError::PresenceTimedOut,
            "fed_operator_confirmation_refused",
            "timed_out",
        ),
        (
            OperatorConfirmError::Backoff {
                retry_after_ms: Some(29_000),
            },
            "fed_operator_confirmation_backoff",
            "declined",
        ),
    ] {
        let rig = Rig::new();
        let d = d_peer(&rig, &rig.device, true).await;
        let mut target = t_peer(&rig, &rig.confirmer, "Study").await;
        let result = crate::remote_pairing_batch::open(
            &rig.hub,
            None,
            params(&d),
            true,
            |_| async move { Err(refusal) },
            None,
            std::future::pending(),
        )
        .await;
        if reason == "setup_required" {
            crate::trust_confirmation::test_support::assert_setup_required(&result, after);
        }
        let HandlerOutcome::ErrorWithDetail {
            code: actual,
            message,
            detail,
        } = result
        else {
            panic!("{refusal:?}: {result:?}")
        };
        assert_eq!(actual, code);
        assert_eq!(detail["reason"], reason);
        assert!(message.ends_with(after), "{message}");
        // The batch ended: no computer gets a pairing window.
        no_frame(&mut target).await;
        rig.shutdown.cancel();
        assert!(rig.hub.drain(WAIT).await);
    }
}

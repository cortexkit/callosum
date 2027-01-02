use super::*;
use crate::approval_public_key::fixture as rsa;
use crate::consent_key::tests::RecordingOffers;
use crate::remote_pair_runtime::approval_key::confirm;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use fed_core::approval_key::{Frame as KeyFrame, Outcome, Refusal, State, FEATURE, RSA_FEATURE};
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use std::future::{pending, ready};
use subc_client_rs::test_support::ModuleHarness;
use subc_client_rs::{ModuleHandler, RequestCtx, RouteBindRequest, RouteHandle};
use subc_protocol::approver::{ApproverAlg, ApproverKey, ApproverKind};
use subc_protocol::{BindIdentity, FrameType, RouteTarget};

const EXAMPLE_REQUEST: [u8; 16] = [7; 16];

fn device_key(seed: u8) -> DeviceKeypair {
    let mut secret = [seed; 65];
    secret[0] = 1;
    DeviceKeypair::from_secret_bytes(&secret).unwrap()
}

pub(crate) fn approval_key(seed: u8) -> String {
    let key = SigningKey::from_slice(&[seed; 32]).unwrap();
    STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes())
}

pub(crate) fn sample_rig() -> Rig {
    let rig = Rig::with_keys(device_key(3), device_key(4));
    rig.db()
        .execute(
            "UPDATE rdv_registry_platform SET platform = 'linux' WHERE peer_pubkey_hex = ?1",
            [rig.device.public().to_hex()],
        )
        .unwrap();
    rig
}

pub(crate) fn pair_app(rig: &Rig) {
    rig.db().execute("INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class, ceremony_counter) VALUES (?1, 'local_verified', 1, '0', 'app', 1)", [rig.device.public().to_hex()]).unwrap();
}

pub(crate) fn allow_app(rig: &Rig) {
    let (generation, expected) = rig
        .hub
        .store
        .remote_pair_permission(rig.confirmer.public())
        .unwrap()
        .unwrap();
    assert!(rig
        .hub
        .store
        .remote_pair_permission_set(
            rig.confirmer.public(),
            generation,
            expected,
            crate::store::RemotePairPermission {
                phone: expected.phone,
                app: true,
                computer: false,
                one_app: false,
            }
        )
        .unwrap());
}

pub(crate) fn request(rig: &Rig) -> Value {
    json!({"computer": rig.confirmer.public().fingerprint(), "device_key": rig.device.public().to_hex(), "approval_key": approval_key(5)})
}

fn export_reply(reply: HandlerOutcome) -> Value {
    match reply {
        HandlerOutcome::Response(body) => serde_json::from_slice(&body).unwrap(),
        HandlerOutcome::Error { code, message } => json!({"code": code, "message": message}),
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } => json!({"code": code, "message": message, "detail": detail}),
        other => panic!("expected a terminal approval-key reply, got {other:?}"),
    }
}

async fn local_refusal(
    rig: &Rig,
    params: &Value,
    route: Option<CancellationToken>,
    code: &str,
) -> Value {
    let outcome = confirm(
        Some(&rig.hub),
        route,
        params,
        (7, 3),
        |_| -> std::future::Ready<_> { panic!("{code} must be returned before prompting") },
        pending(),
    )
    .await;
    let reply = export_reply(outcome);
    assert_eq!(reply["code"], code);
    reply
}

fn vouch(device: [u8; 32], key: String) -> KeyFrame {
    KeyFrame::Vouch {
        request_id: EXAMPLE_REQUEST,
        device_key: device,
        approval_key: key,
    }
}

async fn expect_result(rig: &Rig, link: &mut Link, vouch: KeyFrame) -> KeyFrame {
    assert!(rig.hub.approval_key_frame(&link.control, vouch).await);
    let FedHeader::ApprovalKey(result @ KeyFrame::Result { .. }) = link.next().await else {
        panic!("expected an approval-key result")
    };
    result
}

async fn send_and_reply(
    rig: &Rig,
    link: &mut Link,
    params: Value,
    route: CancellationToken,
    typed: bool,
) -> Value {
    send_and_capture(rig, link, params, route, typed).await.0
}

async fn send_and_capture(
    rig: &Rig,
    link: &mut Link,
    params: Value,
    route: CancellationToken,
    typed: bool,
) -> (Value, Value, Value) {
    let relay = async {
        let FedHeader::ApprovalKey(vouch @ KeyFrame::Vouch { .. }) = link.next().await else {
            panic!("confirmation did not send a vouch")
        };
        let mut vouch_header = vouch.header();
        let result = expect_result(rig, link, vouch).await;
        let mut result_header = result.header();
        assert!(rig.hub.approval_key_frame(&link.control, result).await);
        for header in [&mut vouch_header, &mut result_header] {
            header["request_id"] = json!(hex::encode(EXAMPLE_REQUEST));
        }
        (vouch_header, result_header)
    };
    let (reply, (vouch, mut result)) = tokio::join!(
        confirm(
            Some(&rig.hub),
            Some(route),
            &params,
            (7, 3),
            |summary| {
                assert!(!typed, "a valid typed retry does not prompt again");
                assert_eq!(
                    summary.english(),
                    "Let Alfonso on this computer answer approvals from \"Test VM\"?"
                );
                ready(Ok(()))
            },
            pending()
        ),
        relay,
    );
    let mut reply = export_reply(reply);
    if let Some(pairing) = reply["pairing_id"].as_str() {
        assert_eq!(pairing, format!("{}:1", rig.hub.store.incarnation()));
        assert_eq!(result["pairing_id"], pairing);
        reply["pairing_id"] = json!("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0:1");
        result["pairing_id"] = reply["pairing_id"].clone();
    }
    (reply, vouch, result)
}

async fn rsa_cases() -> Value {
    let rig = sample_rig();
    let offers = Arc::<RecordingOffers>::default();
    rig.hub.install_approvers(offers.clone());
    pair_app(&rig);
    allow_app(&rig);
    let route = CancellationToken::new();
    let p256 = request(&rig);
    let mut params = p256.clone();
    params["approval_key"] = json!(STANDARD.encode(rsa::SPKI));
    let device = *rig.device.public().as_bytes();

    let mut legacy = rig
        .control_with_approval_key(&rig.confirmer, rig.generation, "Test VM", None, &[FEATURE])
        .await;
    assert!(rig.hub.register(legacy.control.clone()));
    let unsupported = local_refusal(
        &rig,
        &params,
        Some(route.clone()),
        "fed_approval_key_refused",
    )
    .await;
    assert_eq!(
        unsupported["detail"],
        json!({"reason": "key_type_unsupported"})
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(20), legacy.next())
            .await
            .is_err(),
        "A must not send a vouch on the legacy session"
    );
    assert!(
        !rig.hub
            .approval_key_frame(&legacy.control, vouch(device, STANDARD.encode(rsa::SPKI)))
            .await
    );
    assert_eq!(
        rig.hub
            .store
            .consent_key_status(rig.device.public(), 1)
            .unwrap(),
        Some(None)
    );
    drop(legacy);

    let mut link = rig
        .control_with_approval_key(
            &rig.confirmer,
            rig.generation,
            "Test VM",
            None,
            &[FEATURE, RSA_FEATURE],
        )
        .await;
    assert!(rig.hub.register(link.control.clone()));
    let mut bad = rsa::SPKI.to_vec();
    bad[16] = 0x0a;
    let mut malformed = params.clone();
    malformed["approval_key"] = json!(STANDARD.encode(bad));
    let bad_local = local_refusal(&rig, &malformed, Some(route.clone()), "fed_bad_request").await;
    let bad_vouch = expect_result(
        &rig,
        &mut link,
        vouch(device, malformed["approval_key"].as_str().unwrap().into()),
    )
    .await;
    assert!(matches!(
        bad_vouch,
        KeyFrame::Result {
            outcome: Outcome::Refused(Refusal::BadKey),
            ..
        }
    ));

    let (registered, sent_vouch, result) =
        send_and_capture(&rig, &mut link, params.clone(), route.clone(), false).await;
    assert_eq!(registered["state"], "registered");
    assert_eq!(sent_vouch["approval_key"], params["approval_key"]);
    assert_eq!(result["outcome"], "registered");
    assert_eq!(result["fingerprint"], rsa::FINGERPRINT);
    let repeated = send_and_reply(&rig, &mut link, params.clone(), route.clone(), false).await;
    assert_eq!(repeated["state"], "already_registered");
    assert_eq!(
        send_and_reply(&rig, &mut link, p256.clone(), route.clone(), false).await["state"],
        "replaced"
    );
    let replaced = send_and_reply(&rig, &mut link, params, route, false).await;
    assert_eq!(replaced["state"], "replaced");
    for reply in [&registered, &repeated, &replaced] {
        assert_eq!(reply["fingerprint"], rsa::FINGERPRINT);
    }
    let expected = |alg, key: &[u8]| {
        ApproverKey::paired(
            ApproverKind::PairedDesktop,
            alg,
            URL_SAFE_NO_PAD.encode(key),
            rig.device.public().to_hex(),
            format!("{}:1", rig.hub.store.incarnation()),
            None,
        )
    };
    let rsa_offer = expected(ApproverAlg::Rsa2048, rsa::SPKI);
    let p256 = STANDARD
        .decode(p256["approval_key"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        offers.take_with_adder(),
        [
            rsa_offer.clone(),
            rsa_offer.clone(),
            expected(ApproverAlg::P256, &p256),
            rsa_offer.clone()
        ]
        .map(|offer| (offer, Some(rig.confirmer.public())))
    );

    let repeat = vouch(device, STANDARD.encode(rsa::SPKI));
    let reply = expect_result(&rig, &mut link, repeat.clone()).await;
    assert!(matches!(
        reply,
        KeyFrame::Result {
            outcome: Outcome::Stored {
                state: State::AlreadyRegistered,
                ..
            },
            ..
        }
    ));
    assert_eq!(
        offers.take_with_adder(),
        [(rsa_offer, Some(rig.confirmer.public()))]
    );
    let invalid = vouch(device, malformed["approval_key"].as_str().unwrap().into());
    assert!(matches!(
        expect_result(&rig, &mut link, invalid).await,
        KeyFrame::Result {
            outcome: Outcome::Refused(Refusal::BadKey),
            ..
        }
    ));
    link.control.ended.cancel();
    assert!(!rig.hub.approval_key_frame(&link.control, repeat).await);
    assert!(offers.take().is_empty());

    json!({"local_replies": [registered, repeated, replaced, unsupported, bad_local], "target": {"vouch": sent_vouch, "result": result, "malformed_result": bad_vouch.header()}})
}

#[tokio::test]
async fn desktop_approval_rsa_vouch_cannot_register_for_a_phone() {
    let rig = sample_rig();
    pair_app(&rig);
    rig.db()
        .execute(
            "UPDATE roster SET device_class = 'phone' WHERE peer_pubkey_hex = ?1",
            [rig.device.public().to_hex()],
        )
        .unwrap();
    allow_app(&rig);
    let mut link = rig
        .control_with_approval_key(
            &rig.confirmer,
            rig.generation,
            "Test VM",
            None,
            &[FEATURE, RSA_FEATURE],
        )
        .await;
    assert!(rig.hub.register(link.control.clone()));
    let frame = vouch(*rig.device.public().as_bytes(), STANDARD.encode(rsa::SPKI));
    let result = expect_result(&rig, &mut link, frame).await;
    assert!(matches!(
        result,
        KeyFrame::Result {
            outcome: Outcome::Refused(Refusal::NotPaired),
            ..
        }
    ));
    assert_eq!(
        rig.hub
            .store
            .consent_key_status(rig.device.public(), 1)
            .unwrap(),
        Some(None)
    );
}

async fn local_cases() -> Value {
    let rig = sample_rig();
    let route = CancellationToken::new();
    let params = request(&rig);
    let mut cases = vec![local_refusal(&rig, &params, None, "fed_operator_app_only").await];
    let mut changed = params.clone();
    changed["device_key"] = json!(device_key(8).public().to_hex());
    cases.push(local_refusal(&rig, &changed, Some(route.clone()), "fed_not_enrolled").await);
    changed = params.clone();
    changed["computer"] = json!(device_key(9).public().fingerprint());
    cases.push(local_refusal(&rig, &changed, Some(route.clone()), "fed_not_paired").await);
    cases.push(local_refusal(&rig, &params, Some(route.clone()), "fed_peer_unreachable").await);
    changed = params.clone();
    changed["approval_key"] = json!(STANDARD.encode([4; 65]));
    cases.push(local_refusal(&rig, &changed, Some(route.clone()), "fed_bad_request").await);

    let mut link = rig
        .control_with_approval_key(&rig.confirmer, rig.generation, "Test VM", None, &[FEATURE])
        .await;
    assert!(rig.hub.register(link.control.clone()));
    let busy = rig.hub.approval_keys.device(rig.device.public()).unwrap();
    cases.push(local_refusal(&rig, &params, Some(route.clone()), "fed_busy").await);
    drop(busy);

    let declined = confirm(
        Some(&rig.hub),
        Some(route.clone()),
        &params,
        (7, 3),
        |_| ready(Err(OperatorConfirmError::Declined)),
        pending(),
    )
    .await;
    let declined = export_reply(declined);
    assert_eq!(declined["code"], "fed_operator_confirmation_refused");
    cases.push(declined);
    // Not a published sample: the sentence for a missing setup will change.
    let not_set_up = confirm(
        Some(&rig.hub),
        Some(route.clone()),
        &params,
        (7, 3),
        |_| ready(Err(OperatorConfirmError::PresenceSetupRequired)),
        pending(),
    )
    .await;
    crate::trust_confirmation::test_support::assert_setup_required(
        &not_set_up,
        "No change was made.",
    );

    let refused = send_and_reply(&rig, &mut link, params.clone(), route.clone(), false).await;
    assert_eq!(refused["code"], "fed_approval_key_refused");
    assert_eq!(refused["detail"]["reason"], "not_allowed");
    cases.push(refused);
    allow_app(&rig);
    let refused = send_and_reply(&rig, &mut link, params.clone(), route.clone(), false).await;
    assert_eq!(refused["detail"]["reason"], "not_paired");
    cases.push(refused);
    pair_app(&rig);

    let typed = export_reply(
        confirm(
            Some(&rig.hub),
            Some(route.clone()),
            &params,
            (7, 3),
            |_| ready(Err(OperatorConfirmError::PresenceUnsupportedPlatform)),
            pending(),
        )
        .await,
    );
    assert_eq!(typed["code"], "fed_operator_typed_confirmation_required");
    let mut retry = params.clone();
    retry["confirm"] = typed["detail"]["confirm"].clone();
    let accepted = send_and_reply(&rig, &mut link, retry.clone(), route.clone(), true).await;
    assert_eq!(accepted["state"], "registered");
    let stale = local_refusal(
        &rig,
        &retry,
        Some(route.clone()),
        "fed_operator_confirmation_stale",
    )
    .await;
    let mut typed = typed;
    typed["detail"]["confirm"] = json!("00".repeat(16));
    cases.extend([typed, accepted, stale]);

    for (retry_route, replace_key) in [((7, 4), false), ((7, 3), true)] {
        let challenge = export_reply(
            confirm(
                Some(&rig.hub),
                Some(route.clone()),
                &params,
                (7, 3),
                |_| ready(Err(OperatorConfirmError::PresenceUnsupportedPlatform)),
                pending(),
            )
            .await,
        );
        let mut changed = params.clone();
        changed["confirm"] = challenge["detail"]["confirm"].clone();
        if replace_key {
            changed["approval_key"] = json!(approval_key(6));
        }
        let refused = export_reply(
            confirm(
                Some(&rig.hub),
                Some(route.clone()),
                &changed,
                retry_route,
                |_| -> std::future::Ready<_> { panic!("a mismatched ticket must not prompt") },
                pending(),
            )
            .await,
        );
        assert_eq!(refused["code"], "fed_operator_confirmation_stale");
    }

    let same = send_and_reply(&rig, &mut link, params.clone(), route.clone(), false).await;
    assert_eq!(same["state"], "already_registered");
    let mut changed = params.clone();
    changed["approval_key"] = json!(approval_key(6));
    let replaced = send_and_reply(&rig, &mut link, changed, route.clone(), false).await;
    assert_eq!(replaced["state"], "replaced");
    cases.extend([same, replaced]);
    let (timeout, ()) = tokio::join!(
        confirm(
            Some(&rig.hub),
            Some(route),
            &params,
            (7, 3),
            |_| ready(Ok(())),
            pending()
        ),
        async {
            assert!(matches!(
                link.next().await,
                FedHeader::ApprovalKey(KeyFrame::Vouch { .. })
            ));
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(30)).await;
        }
    );
    tokio::time::resume();
    let timeout = export_reply(timeout);
    assert_eq!(timeout["code"], "fed_outcome_unknown");
    cases.push(timeout);
    let confirmed: i64 = rig
        .db()
        .query_row(
            "SELECT count(*) FROM fed_audit WHERE tool = 'callosum.approval_key_confirm'
         AND json_extract(detail, '$.reply_state') = 'registered'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(confirmed, 1);
    json!(cases)
}

struct NoticeRecorder(mpsc::UnboundedSender<Value>);

#[async_trait::async_trait]
impl crate::config_consent::ModuleService for NoticeRecorder {
    async fn call(
        &self,
        method: &str,
        params: Value,
        _: Duration,
    ) -> Result<Value, crate::config_consent::ServiceError> {
        assert_eq!(method, "notice.post");
        self.0.send(params).unwrap();
        Ok(json!({}))
    }
}

async fn remote_cases() -> Value {
    let rig = sample_rig();
    let app = rig.device.public();
    let key = vouch(*app.as_bytes(), approval_key(5));
    let (posted, mut notices) = mpsc::unbounded_channel();
    let posted = Arc::new(NoticeRecorder(posted));
    assert!(rig.hub.notices.set(posted.clone()).is_ok());
    let mut link = rig
        .control_with_approval_key(&rig.confirmer, rig.generation, "Test VM", None, &[FEATURE])
        .await;
    let mut no_feature = link.control.clone();
    no_feature.approval_key = false;
    assert!(!rig.hub.approval_key_frame(&no_feature, key.clone()).await);
    let mut frames = vec![key.header()];
    for (reason, frame) in [
        (Refusal::NotAllowed, key.clone()),
        (Refusal::NotPaired, key.clone()),
        (
            Refusal::BadKey,
            vouch(*app.as_bytes(), STANDARD.encode([4; 65])),
        ),
    ] {
        if reason == Refusal::NotPaired {
            allow_app(&rig);
        }
        if reason == Refusal::BadKey {
            pair_app(&rig);
            let mut noncomputer = link.control.clone();
            noncomputer.key = app;
            noncomputer.generation = 1;
            assert!(!rig.hub.approval_key_frame(&noncomputer, key.clone()).await);
        }
        let result = expect_result(&rig, &mut link, frame).await;
        assert_eq!(
            result,
            KeyFrame::Result {
                request_id: EXAMPLE_REQUEST,
                outcome: Outcome::Refused(reason)
            }
        );
        assert!(rig.hub.store.consent_key_owners().unwrap().is_empty());
        frames.push(result.header());
    }

    rig.db()
        .execute_batch(
            "CREATE TRIGGER refuse_approval_audit BEFORE INSERT ON fed_audit
         WHEN NEW.tool = 'approval_key_vouch' BEGIN SELECT RAISE(FAIL, 'audit unavailable'); END;",
        )
        .unwrap();
    assert!(rig.hub.approval_key_frame(&link.control, key.clone()).await);
    assert!(
        rig.hub.store.consent_key_owners().unwrap().is_empty(),
        "a vouch whose audit append fails must not leave a registered key"
    );
    rig.db()
        .execute_batch("DROP TRIGGER refuse_approval_audit;")
        .unwrap();

    for (state, frame) in [
        (State::Registered, key.clone()),
        (State::AlreadyRegistered, key),
        (State::Replaced, vouch(*app.as_bytes(), approval_key(6))),
    ] {
        let result = expect_result(&rig, &mut link, frame).await;
        let KeyFrame::Result {
            outcome:
                Outcome::Stored {
                    state: actual,
                    ref pairing_id,
                    ..
                },
            ..
        } = result
        else {
            panic!("expected stored approval key");
        };
        assert_eq!(actual, state);
        assert_eq!(pairing_id, &format!("{}:1", rig.hub.store.incarnation()));
        let mut header = result.header();
        header["pairing_id"] = json!("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0:1");
        frames.push(header);
        if state == State::Registered {
            rig.db()
                .execute("UPDATE consent_keys SET registered_ms = 1", [])
                .unwrap();
        }
        if matches!(state, State::AlreadyRegistered | State::Replaced) {
            let registered_ms: i64 = rig
                .db()
                .query_row("SELECT registered_ms FROM consent_keys", [], |row| {
                    row.get(0)
                })
                .unwrap();
            if state == State::AlreadyRegistered {
                assert_eq!(registered_ms, 1, "repeat did not rewrite registration");
                assert!(notices.try_recv().is_err());
            } else {
                assert!(registered_ms > 1, "replacement began a new registration");
            }
        }
    }
    let notice = tokio::time::timeout(Duration::from_secs(30), notices.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(notice["key"], format!("consent-key:{}", app.fingerprint()));
    let audited: i64 = rig.db().query_row("SELECT COUNT(*) FROM fed_audit WHERE tool = 'approval_key_vouch' AND peer_fingerprint = ?1 AND json_extract(detail, '$.device_key') = ?2", rusqlite::params![rig.confirmer.public().fingerprint(), app.to_hex()], |row| row.get(0)).unwrap();
    assert_eq!(
        audited, 6,
        "each authorized session vouch has one audit row"
    );

    let keys =
        crate::consent_key::ConsentKeys::new(Arc::clone(&rig.hub.store), rig.confirmer.public());
    let outcome = keys
        .serve(
            app,
            Some(1),
            "Alfonso Desktop",
            br#"{"method":"callosum.consent_key_status","params":{}}"#,
            posted.clone(),
            None,
        )
        .await;
    let crate::forwarder::DispatchOutcome::Response {
        body,
        binary: false,
    } = outcome
    else {
        panic!("unexpected key status: {outcome:?}");
    };
    let mut status: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status["state"], "registered");
    assert_eq!(status["fingerprint"], frames.last().unwrap()["fingerprint"]);
    assert_eq!(status["fleet_records"], true);
    assert!(status["fleet_since_ms"].is_u64());
    crate::consent_key::strip_fleet_for_legacy_vector(&mut status);
    status["pairing_id"] = json!("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0:1");
    json!({"frames": frames, "status": status})
}

#[tokio::test]
async fn desktop_approval_rsa_vectors_match_production() {
    let mut cases = rsa_cases().await;
    cases["tag"] = json!("desktop-approver-v2.0");
    cases["presence"] = crate::presence::desktop_rsa_presence_cases().await;
    cases["paired_device"] = crate::paired_devices_read::desktop_rsa_paired_devices_case().await;
    let mut generated = serde_json::to_string_pretty(&cases).unwrap();
    generated.push('\n');
    if let Some(output) = std::env::var_os("WRITE_DESKTOP_APPROVER_RSA_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/desktop-approver-v2/cases.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
    }
}

#[tokio::test]
async fn desktop_approval_vectors_match_production() {
    let data = json!({"tag": "desktop-approver-v1.1", "local_replies": local_cases().await,
        "target": remote_cases().await,
        "presence": crate::presence::desktop_app_presence_cases().await,
        "paired_devices": crate::paired_devices_read::desktop_app_paired_devices_cases().await,
    });
    let mut generated = serde_json::to_string_pretty(&data).unwrap();
    generated.push('\n');
    if let Some(output) = std::env::var_os("WRITE_DESKTOP_APPROVER_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        assert_eq!(
            crate::local_approval_key::tests::published_with_todays_questions(
                "desktop-approver-v1.1"
            ),
            generated
        );
    }
}

const SAMPLE_INCARNATION: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

// Stand in for the local route admission and operator, then let the SDK send
// the real confirmation handler's terminal, including structured errors.
struct RecordedConfirmation {
    hub: Arc<RemotePairHub>,
    app: bool,
    typed: bool,
}

#[async_trait::async_trait]
impl ModuleHandler for RecordedConfirmation {
    async fn handle(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
        let request = fed_core::strict_json::parse(&body).unwrap();
        assert_eq!(request["method"], crate::APPROVAL_KEY_CONFIRM_OPERATION);
        let route = ctx.route_handle();
        confirm(
            Some(&self.hub),
            self.app.then(CancellationToken::new),
            &request["params"],
            (route.channel, route.epoch),
            |summary| {
                assert!(self.app && request["params"].get("confirm").is_none());
                assert_eq!(
                    summary.english(),
                    "Let Alfonso on this computer answer approvals from \"Test VM\"?"
                );
                ready(if self.typed {
                    Err(OperatorConfirmError::PresenceUnsupportedPlatform)
                } else {
                    Ok(())
                })
            },
            ctx.cancelled(),
        )
        .await
    }
}

async fn recording_module(rig: &Rig, app: bool, typed: bool) -> (ModuleHarness, RouteHandle) {
    let mut module = ModuleHarness::start(
        |_| RecordedConfirmation {
            hub: Arc::clone(&rig.hub),
            app,
            typed,
        },
        [],
    )
    .await;
    let route = module
        .bind_route(RouteBindRequest::new(
            RouteHandle::detached(7, 3),
            RouteTarget::ManagementSurface {
                module_id: "callosum".into(),
            },
            BindIdentity::new("test", "desktop"),
        ))
        .await;
    (module, route)
}

fn confirmation_request(params: &Value) -> String {
    json!({"method": crate::APPROVAL_KEY_CONFIRM_OPERATION, "params": params}).to_string()
}

async fn record_confirmation(
    module: &mut ModuleHarness,
    route: RouteHandle,
    request: &str,
    terminal: FrameType,
) -> String {
    let corr = module
        .send_request(route, request.as_bytes().to_vec())
        .await;
    let reply = tokio::time::timeout(Duration::from_secs(30), module.read_reply(route, corr))
        .await
        .unwrap();
    assert_eq!(reply.header.ty, terminal, "{reply:?}");
    String::from_utf8(reply.body).unwrap()
}

fn reply_json(reply: &str) -> Value {
    serde_json::from_str(reply).unwrap()
}

fn fixed_pairing_reply(rig: &Rig, reply: &str) -> String {
    let body = reply_json(reply);
    let actual = format!("{}:1", rig.hub.store.incarnation());
    assert_eq!(body["state"], "registered");
    assert_eq!(body["pairing_id"], actual);
    reply.replace(&actual, &format!("{SAMPLE_INCARNATION}:1"))
}

async fn confirm_exchanges() -> Value {
    let mut cases = serde_json::Map::new();
    for (name, rsa_key, typed) in [
        ("p256", false, false),
        ("rsa", true, false),
        ("typed", false, true),
    ] {
        let rig = sample_rig();
        pair_app(&rig);
        allow_app(&rig);
        let mut params = request(&rig);
        if rsa_key {
            params["approval_key"] = json!(STANDARD.encode(rsa::SPKI));
        }
        let mut link = rig
            .control_with_approval_key(
                &rig.confirmer,
                rig.generation,
                "Test VM",
                None,
                &[FEATURE, RSA_FEATURE],
            )
            .await;
        assert!(rig.hub.register(link.control.clone()));
        let (mut module, route) = recording_module(&rig, true, typed).await;
        let first = confirmation_request(&params);
        let challenge = if typed {
            let reply = record_confirmation(&mut module, route, &first, FrameType::Error).await;
            let body = reply_json(&reply);
            assert_eq!(body["code"], "fed_operator_typed_confirmation_required");
            let token = body["detail"]["confirm"].as_str().unwrap().to_owned();
            params["confirm"] = json!(token);
            Some((reply, token))
        } else {
            None
        };
        let request = confirmation_request(&params);
        let relay = async {
            let FedHeader::ApprovalKey(vouch @ KeyFrame::Vouch { .. }) = link.next().await else {
                panic!("expected a vouch from confirmation");
            };
            let result = expect_result(&rig, &mut link, vouch).await;
            assert!(rig.hub.approval_key_frame(&link.control, result).await);
        };
        let (reply, ()) = tokio::join!(
            record_confirmation(&mut module, route, &request, FrameType::Response),
            relay,
        );
        let reply = fixed_pairing_reply(&rig, &reply);
        if let Some((challenge, token)) = challenge {
            // Exercise the real ticket before replacing it on both sides for publication.
            let fixed = "00".repeat(16);
            cases.insert(
                name.into(),
                json!({
                    "initial": {"request": first, "reply": challenge.replace(&token, &fixed)},
                    "retry": {"request": request.replace(&token, &fixed), "reply": reply},
                }),
            );
        } else {
            cases.insert(name.into(), json!({"request": request, "reply": reply}));
        }
        module.shutdown().await;
    }
    cases.extend(confirm_refusal_exchanges().await);
    Value::Object(cases)
}

async fn confirm_refusal_exchanges() -> serde_json::Map<String, Value> {
    let rig = sample_rig();
    pair_app(&rig);
    allow_app(&rig);
    let request = confirmation_request(&request(&rig));
    let mut cases = serde_json::Map::new();
    for (app, code) in [
        (false, "fed_operator_app_only"),
        (true, "fed_peer_unreachable"),
    ] {
        let (mut module, route) = recording_module(&rig, app, false).await;
        let reply = record_confirmation(&mut module, route, &request, FrameType::Error).await;
        let body = reply_json(&reply);
        assert_eq!(body["code"], code);
        if app {
            assert_eq!(body["detail"]["retryable"], true);
        }
        cases.insert(code.into(), json!({"request": request, "reply": reply}));
        module.shutdown().await;
    }

    let mut link = rig
        .control_with_approval_key(&rig.confirmer, rig.generation, "Test VM", None, &[FEATURE])
        .await;
    assert!(rig.hub.register(link.control.clone()));
    let (mut first, first_route) = recording_module(&rig, true, false).await;
    let corr = first
        .send_request(first_route, request.as_bytes().to_vec())
        .await;
    assert!(matches!(
        link.next().await,
        FedHeader::ApprovalKey(KeyFrame::Vouch { .. })
    ));
    // The target has received the first vouch but has not replied. A second
    // app route reaches the handler while the first confirmation is still open.
    let (mut second, second_route) = recording_module(&rig, true, false).await;
    let busy = record_confirmation(&mut second, second_route, &request, FrameType::Error).await;
    assert_eq!(reply_json(&busy)["code"], "fed_busy");
    second.shutdown().await;
    cases.insert(
        "fed_busy".into(),
        json!({"request": request, "reply": busy}),
    );

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();
    let unknown =
        tokio::time::timeout(Duration::from_secs(30), first.read_reply(first_route, corr))
            .await
            .unwrap();
    assert_eq!(unknown.header.ty, FrameType::Error);
    let unknown = String::from_utf8(unknown.body).unwrap();
    assert_eq!(reply_json(&unknown)["code"], "fed_outcome_unknown");
    cases.insert(
        "fed_outcome_unknown".into(),
        json!({"request": request, "reply": unknown}),
    );
    first.shutdown().await;
    cases
}

#[tokio::test]
async fn desktop_approver_exchange_vectors_match_production() {
    let mut samples = crate::runtime::desktop_peer_exchanges().await;
    samples["tag"] = json!("desktop-approver-v2.6");
    samples["approval_key_confirm"] = confirm_exchanges().await;
    samples["vault_hold"] = crate::runtime::desktop_held_vault_exchanges().await;
    let mut generated = serde_json::to_string_pretty(&samples).unwrap();
    generated.push('\n');
    if let Some(output) = std::env::var_os("WRITE_DESKTOP_APPROVER_EXCHANGE_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/desktop-approver-v2.6/cases.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
    }
}

#[tokio::test]
async fn desktop_approval_vouch_that_replaces_a_key_ends_the_apps_presence_watch() {
    use crate::presence::{PresenceRegistry, WatchOptions};

    let rig = sample_rig();
    let app = rig.device.public();
    allow_app(&rig);
    pair_app(&rig);
    let presence = PresenceRegistry::new(
        Arc::clone(&rig.hub.store),
        rig.confirmer.public(),
        None,
        crate::forwarder::ServingDrain::new(),
        |_| true,
    );
    rig.hub.install_presence(Arc::clone(&presence));
    let mut link = rig
        .control_with_approval_key(&rig.confirmer, rig.generation, "Test VM", None, &[FEATURE])
        .await;
    let opted_in = WatchOptions {
        any_device: true,
        ..WatchOptions::default()
    };
    let state = |result: KeyFrame| match result {
        KeyFrame::Result {
            outcome: Outcome::Stored { state, .. },
            ..
        } => state,
        other => panic!("expected a stored approval key, got {other:?}"),
    };

    let first = vouch(*app.as_bytes(), approval_key(5));
    let stored = expect_result(&rig, &mut link, first.clone()).await;
    assert_eq!(state(stored), State::Registered);
    let mut watch = presence.watch_opts(app, Some(1), opted_in).await.unwrap();
    let repeated = expect_result(&rig, &mut link, first).await;
    assert_eq!(state(repeated), State::AlreadyRegistered);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), watch.next())
            .await
            .is_err(),
        "the same key must leave the watch open"
    );
    let second = vouch(*app.as_bytes(), approval_key(6));
    let replaced = expect_result(&rig, &mut link, second).await;
    assert_eq!(state(replaced), State::Replaced);
    let ended = tokio::time::timeout(Duration::from_secs(30), watch.next()).await;
    assert_eq!(ended.expect("the watch is still open"), None);
}

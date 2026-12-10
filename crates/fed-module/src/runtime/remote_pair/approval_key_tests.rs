use super::*;
use crate::remote_pair_runtime::approval_key::confirm;
use base64::{engine::general_purpose::STANDARD, Engine};
use fed_core::approval_key::{Frame as KeyFrame, Outcome, Refusal, State};
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use std::future::{pending, ready};

const EXAMPLE_REQUEST: [u8; 16] = [7; 16];

fn device_key(seed: u8) -> DeviceKeypair {
    let mut secret = [seed; 65];
    secret[0] = 1;
    DeviceKeypair::from_secret_bytes(&secret).unwrap()
}

fn approval_key(seed: u8) -> String {
    let key = SigningKey::from_slice(&[seed; 32]).unwrap();
    STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes())
}

fn sample_rig() -> Rig {
    let rig = Rig::with_keys(device_key(3), device_key(4));
    rig.db()
        .execute(
            "UPDATE rdv_registry_platform SET platform = 'linux' WHERE peer_pubkey_hex = ?1",
            [rig.device.public().to_hex()],
        )
        .unwrap();
    rig
}

fn pair_app(rig: &Rig) {
    rig.db().execute("INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class, ceremony_counter) VALUES (?1, 'local_verified', 1, '0', 'app', 1)", [rig.device.public().to_hex()]).unwrap();
}

fn allow_app(rig: &Rig) {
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
                app: true
            }
        )
        .unwrap());
}

fn request(rig: &Rig) -> Value {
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
    let relay = async {
        let FedHeader::ApprovalKey(vouch @ KeyFrame::Vouch { .. }) = link.next().await else {
            panic!("confirmation did not send a vouch")
        };
        let result = expect_result(rig, link, vouch).await;
        assert!(rig.hub.approval_key_frame(&link.control, result).await);
    };
    let (reply, ()) = tokio::join!(
        confirm(
            Some(&rig.hub),
            Some(route),
            &params,
            (7, 3),
            |summary| {
                assert!(!typed, "a valid typed retry does not prompt again");
                assert_eq!(
                    summary,
                    "Let Alfonso Desktop on this computer answer approvals from \"Test VM\"?"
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
        reply["pairing_id"] = json!("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0:1");
    }
    reply
}

#[tokio::test]
async fn desktop_approval_local_refusals_and_successful_retry() {
    let _ = local_cases().await;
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
        .control_with_approval_key(&rig.confirmer, rig.generation, "Test VM", None, true)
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

#[tokio::test]
async fn desktop_approval_vouch_rechecks_computer_feature_permission_and_pairing() {
    let _ = remote_cases().await;
}

async fn remote_cases() -> Value {
    let rig = sample_rig();
    let app = rig.device.public();
    let key = vouch(*app.as_bytes(), approval_key(5));
    let (posted, mut notices) = mpsc::unbounded_channel();
    let posted = Arc::new(NoticeRecorder(posted));
    assert!(rig.hub.notices.set(posted.clone()).is_ok());
    let mut link = rig
        .control_with_approval_key(&rig.confirmer, rig.generation, "Test VM", None, true)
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
        if state == State::AlreadyRegistered {
            let registered_ms: i64 = rig
                .db()
                .query_row("SELECT registered_ms FROM consent_keys", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(registered_ms, 1, "repeat did not rewrite registration");
            assert!(notices.try_recv().is_err());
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
            posted.as_ref(),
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
    status["pairing_id"] = json!("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0:1");
    json!({"frames": frames, "status": status})
}

#[tokio::test]
async fn desktop_approval_vectors_match_production() {
    let data = json!({"tag": "desktop-approver-v1.0", "local_replies": local_cases().await,
        "target": remote_cases().await,
        "presence": crate::presence::desktop_app_presence_cases().await,
        "paired_devices": crate::paired_devices_read::desktop_app_paired_devices_cases().await,
    });
    let mut generated = serde_json::to_string_pretty(&data).unwrap();
    generated.push('\n');
    if let Some(output) = std::env::var_os("WRITE_DESKTOP_APPROVER_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/desktop-approver-v1/cases.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
    }
}

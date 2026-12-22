use super::approval_key_tests::{allow_app, pair_app, request, sample_rig};
use crate::runtime::tests::phone_consent_key_tests::{app_removal_samples, phone_removal_samples};
use fed_core::approval_key::{Frame as KeyFrame, FEATURE};
use serde_json::{json, Value};
use std::future::pending;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

struct NoopNotices;

#[async_trait::async_trait]
impl crate::config_consent::ModuleService for NoopNotices {
    async fn call(
        &self,
        _method: &str,
        _params: Value,
        _timeout: std::time::Duration,
    ) -> Result<Value, crate::config_consent::ServiceError> {
        Ok(json!({}))
    }
}

fn fixed_pairing(value: &mut Value) {
    if let Some(pairing) = value["pairing_id"].as_str() {
        let suffix = pairing.split(':').next_back().unwrap_or("1");
        value["pairing_id"] = json!(format!("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0:{suffix}"));
    }
}

#[tokio::test]
async fn desktop_approver_revouch_vectors_match_production() {
    let fresh_app = app_removal_samples().await;
    let fresh_phone = phone_removal_samples().await;
    let v22_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/desktop-approver-v2.2/cases.json");
    let v22_bytes = std::fs::read(&v22_path).unwrap();
    let v22: Value = serde_json::from_slice(&v22_bytes).unwrap();
    assert_eq!(v22["tag"], json!("desktop-approver-v2.2"));
    assert_eq!(v22["app"], fresh_app);
    assert_eq!(v22["phone"], fresh_phone);
    let rig = sample_rig();
    pair_app(&rig);
    allow_app(&rig);
    let params = request(&rig);
    let route_token = tokio_util::sync::CancellationToken::new();
    let mut link = rig
        .control_with_approval_key(&rig.confirmer, rig.generation, "Test VM", None, &[FEATURE])
        .await;
    assert!(rig.hub.register(link.control.clone()));
    let prompted_first = Arc::new(AtomicBool::new(false));
    let first_flag = Arc::clone(&prompted_first);
    let relay_first = async {
        let fed_core::frame::FedHeader::ApprovalKey(vouch @ KeyFrame::Vouch { .. }) =
            link.next().await
        else {
            panic!("first confirmation did not send a vouch");
        };
        let mut vouch_header = vouch.header();
        assert!(rig.hub.approval_key_frame(&link.control, vouch).await);
        let fed_core::frame::FedHeader::ApprovalKey(result @ KeyFrame::Result { .. }) =
            link.next().await
        else {
            panic!("expected a vouch result");
        };
        let mut result_header = result.header();
        assert!(rig.hub.approval_key_frame(&link.control, result).await);
        for header in [&mut vouch_header, &mut result_header] {
            header["request_id"] = json!(hex::encode([7; 16]));
        }
        (vouch_header, result_header)
    };
    let (first_reply, (_first_vouch, mut first_result)) = tokio::join!(
        crate::remote_pair_runtime::approval_key::confirm(
            Some(&rig.hub),
            Some(route_token.clone()),
            &params,
            (7, 3),
            |summary| {
                assert_eq!(
                    summary,
                    "Let Alfonso Desktop on this computer answer approvals from \"Test VM\"?"
                );
                first_flag.store(true, Ordering::SeqCst);
                std::future::ready(Ok(()))
            },
            pending(),
        ),
        relay_first,
    );
    let mut first_reply = match first_reply {
        subc_client_rs::HandlerOutcome::Response(body) => {
            serde_json::from_slice::<Value>(&body).unwrap()
        }
        other => panic!("first confirm unexpected: {other:?}"),
    };
    assert_eq!(first_reply["state"], json!("registered"));
    assert!(prompted_first.load(Ordering::SeqCst));
    assert_eq!(first_result["outcome"], json!("registered"));
    fixed_pairing(&mut first_reply);
    fixed_pairing(&mut first_result);
    let status_call = |store: &std::sync::Arc<crate::store::FedStore>| {
        let store = Arc::clone(store);
        let app = rig.device.public();
        let confirmer = rig.confirmer.public();
        async move {
            let keys = crate::consent_key::ConsentKeys::new(store, confirmer);
            let outcome = keys
                .serve(
                    app,
                    Some(1),
                    "Alfonso Desktop",
                    br#"{"method":"callosum.consent_key_status","params":{}}"#,
                    std::sync::Arc::new(NoopNotices),
                    None,
                )
                .await;
            match outcome {
                crate::forwarder::DispatchOutcome::Response { body, .. } => {
                    serde_json::from_slice::<Value>(&body).unwrap()
                }
                other => panic!("status unexpected: {other:?}"),
            }
        }
    };
    let mut status_before = status_call(&rig.hub.store).await;
    assert_eq!(status_before["state"], json!("registered"));
    assert_eq!(status_before["fleet_records"], json!(true));
    assert!(status_before["fleet_since_ms"].is_u64());
    let fleet_before = status_before["fleet_since_ms"].as_u64().unwrap();
    status_before["fleet_since_ms"] = json!(100);
    fixed_pairing(&mut status_before);
    let prompted_second = Arc::new(AtomicBool::new(false));
    let second_flag = Arc::clone(&prompted_second);
    let relay_second = async {
        let fed_core::frame::FedHeader::ApprovalKey(vouch @ KeyFrame::Vouch { .. }) =
            link.next().await
        else {
            panic!("revouch did not send a vouch");
        };
        let mut vouch_header = vouch.header();
        assert!(rig.hub.approval_key_frame(&link.control, vouch).await);
        let fed_core::frame::FedHeader::ApprovalKey(result @ KeyFrame::Result { .. }) =
            link.next().await
        else {
            panic!("expected a revouch result");
        };
        let mut result_header = result.header();
        assert!(rig.hub.approval_key_frame(&link.control, result).await);
        for header in [&mut vouch_header, &mut result_header] {
            header["request_id"] = json!(hex::encode([7; 16]));
        }
        (vouch_header, result_header)
    };
    let (second_reply, (_second_vouch, mut second_result)) = tokio::join!(
        crate::remote_pair_runtime::approval_key::confirm(
            Some(&rig.hub),
            Some(route_token.clone()),
            &params,
            (7, 3),
            |summary| {
                assert_eq!(
                    summary,
                    "Let Alfonso Desktop on this computer answer approvals from \"Test VM\"?"
                );
                second_flag.store(true, Ordering::SeqCst);
                std::future::ready(Ok(()))
            },
            pending(),
        ),
        relay_second,
    );
    let mut second_reply = match second_reply {
        subc_client_rs::HandlerOutcome::Response(body) => {
            serde_json::from_slice::<Value>(&body).unwrap()
        }
        other => panic!("revouch confirm unexpected: {other:?}"),
    };
    assert_eq!(second_reply["state"], json!("already_registered"));
    assert!(prompted_second.load(Ordering::SeqCst));
    assert_eq!(second_result["outcome"], json!("already_registered"));
    fixed_pairing(&mut second_reply);
    fixed_pairing(&mut second_result);
    let mut status_after = status_call(&rig.hub.store).await;
    assert_eq!(status_after["state"], json!("registered"));
    assert_eq!(status_after["fleet_records"], json!(true));
    assert_eq!(
        status_after["fleet_since_ms"].as_u64().unwrap(),
        fleet_before
    );
    status_after["fleet_since_ms"] = json!(100);
    fixed_pairing(&mut status_after);
    let typed_prompted = Arc::new(AtomicBool::new(false));
    let typed_flag = Arc::clone(&typed_prompted);
    let typed_challenge = crate::remote_pair_runtime::approval_key::confirm(
        Some(&rig.hub),
        Some(tokio_util::sync::CancellationToken::new()),
        &params,
        (7, 4),
        |summary| {
            typed_flag.store(true, Ordering::SeqCst);
            assert_eq!(
                summary,
                "Let Alfonso Desktop on this computer answer approvals from \"Test VM\"?"
            );
            std::future::ready(Err(
                subc_client_rs::OperatorConfirmError::PresenceUnsupportedPlatform,
            ))
        },
        pending(),
    )
    .await;
    let token = match typed_challenge {
        subc_client_rs::HandlerOutcome::ErrorWithDetail { code, detail, .. }
            if code == crate::trust_confirmation::TYPED_REQUIRED =>
        {
            assert!(typed_prompted.load(Ordering::SeqCst));
            let token = detail["confirm"].as_str().unwrap().to_owned();
            assert_eq!(token.len(), 32);
            token
        }
        other => panic!("typed challenge unexpected: {other:?}"),
    };
    let mut typed_params = params.clone();
    typed_params["confirm"] = json!(token.clone());
    let typed_relay = async {
        let fed_core::frame::FedHeader::ApprovalKey(vouch @ KeyFrame::Vouch { .. }) =
            link.next().await
        else {
            panic!("typed retry did not send a vouch");
        };
        let mut vouch_header = vouch.header();
        assert!(rig.hub.approval_key_frame(&link.control, vouch).await);
        let fed_core::frame::FedHeader::ApprovalKey(result @ KeyFrame::Result { .. }) =
            link.next().await
        else {
            panic!("expected a typed retry result");
        };
        let mut result_header = result.header();
        assert!(rig.hub.approval_key_frame(&link.control, result).await);
        for header in [&mut vouch_header, &mut result_header] {
            header["request_id"] = json!(hex::encode([7; 16]));
        }
        (vouch_header, result_header)
    };
    let (typed_retry_outcome, (_typed_vouch, mut typed_result)) = tokio::join!(
        crate::remote_pair_runtime::approval_key::confirm(
            Some(&rig.hub),
            Some(tokio_util::sync::CancellationToken::new()),
            &typed_params,
            (7, 4),
            |_| -> std::future::Ready<Result<(), subc_client_rs::OperatorConfirmError>> {
                panic!("typed retry never prompts")
            },
            pending(),
        ),
        typed_relay,
    );
    let mut typed_retry_reply = match typed_retry_outcome {
        subc_client_rs::HandlerOutcome::Response(body) => {
            serde_json::from_slice::<Value>(&body).unwrap()
        }
        other => panic!("typed retry unexpected: {other:?}"),
    };
    assert_eq!(typed_retry_reply["state"], json!("already_registered"));
    fixed_pairing(&mut typed_retry_reply);
    fixed_pairing(&mut typed_result);
    let fixed_token = "00".repeat(16);
    let typed_challenge_request =
        json!({"method": crate::APPROVAL_KEY_CONFIRM_OPERATION, "params": params});
    let typed_challenge_reply = json!({"code": crate::trust_confirmation::TYPED_REQUIRED, "message": "this platform requires typed operator confirmation", "detail": {"summary": "Let Alfonso Desktop on this computer answer approvals from \"Test VM\"?", "confirm": fixed_token.clone()}});
    let mut typed_retry_request =
        json!({"method": crate::APPROVAL_KEY_CONFIRM_OPERATION, "params": typed_params.clone()});
    typed_retry_request["params"]["confirm"] = json!(fixed_token.clone());
    let samples = json!({
        "tag": "desktop-approver-v2.3",
        "app": v22["app"],
        "phone": v22["phone"],
        "revouch": {
            "confirm_same_key": {
                "request": serde_json::to_string(&json!({"method": crate::APPROVAL_KEY_CONFIRM_OPERATION, "params": params})).unwrap(),
                "reply": serde_json::to_string(&second_reply).unwrap(),
                "prompted": true,
            },
            "vouch_result": second_result,
            "status_before": status_before,
            "status_after": status_after,
            "typed": {
                "challenge": {
                    "request": serde_json::to_string(&typed_challenge_request).unwrap(),
                    "reply": serde_json::to_string(&typed_challenge_reply).unwrap(),
                },
                "retry": {
                    "request": serde_json::to_string(&typed_retry_request).unwrap(),
                    "reply": serde_json::to_string(&typed_retry_reply).unwrap(),
                    "prompted": false,
                },
            },
        },
    });
    let mut generated = serde_json::to_vec_pretty(&samples).unwrap();
    generated.push(b'\n');
    if let Some(output) = std::env::var_os("WRITE_DESKTOP_APPROVER_REVOUCH_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/desktop-approver-v2.3/cases.json");
        assert_eq!(std::fs::read(path).unwrap(), generated);
    }
}

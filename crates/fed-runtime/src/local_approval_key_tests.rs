use super::*;

use std::{future::ready, path::Path};

use crate::{
    approval_public_key::key_fingerprint, consent_key::tests::RecordingOffers,
    runtime::qr_pairing_tests::Fixture,
};
use subc_protocol::approver::ApproverAlg;

fn request(method: &str, params: Value) -> Value {
    json!({"method": method, "params": params})
}

fn p256() -> Vec<u8> {
    p256::ecdsa::SigningKey::from_slice(&[42; 32])
        .unwrap()
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

fn registration(bytes: &[u8]) -> Value {
    request(
        REGISTER,
        json!({"public_key_b64url": URL_SAFE_NO_PAD.encode(bytes)}),
    )
}

async fn call(
    store: &Arc<FedStore>,
    app: Option<CancellationToken>,
    value: &Value,
    time: u64,
    expected_prompt: Option<&str>,
) -> HandlerOutcome {
    call_with_approvers(store, app, value, time, expected_prompt, None).await
}

async fn call_with_approvers(
    store: &Arc<FedStore>,
    app: Option<CancellationToken>,
    value: &Value,
    time: u64,
    expected_prompt: Option<&str>,
    approvers: Option<&dyn LiveApproverOffers>,
) -> HandlerOutcome {
    let mut prompted = false;
    let result = serve(
        Arc::clone(store),
        None,
        app,
        (7, 3),
        CancellationToken::new(),
        value,
        |summary| {
            assert_eq!(Some(summary.english()), expected_prompt);
            let bytes = URL_SAFE_NO_PAD
                .decode(value["params"]["public_key_b64url"].as_str().unwrap())
                .unwrap();
            trust_confirmation::test_support::assert_enrollment_matches(&summary, |question| {
                question.approver_key(key_fingerprint(&bytes))
            });
            prompted = true;
            ready(Ok(()))
        },
        move || time,
        approvers,
    )
    .await;
    assert_eq!(prompted, expected_prompt.is_some());
    result
}

fn assert_error(result: HandlerOutcome, expected: &str) {
    assert_eq!(
        crate::trust_confirmation::test_support::refusal_code(&result),
        expected,
        "{result:?}"
    );
}

#[tokio::test]
async fn local_approval_key_vectors_match_production() {
    let fixture = Fixture::new();
    let p256_key = p256();
    let rsa_key = crate::approval_public_key::fixture::SPKI;
    let register_new = registration(&p256_key);
    let replace = registration(rsa_key);
    let offers = RecordingOffers::default();
    let read = request(STATUS, json!({}));
    let remove = request(REMOVE, json!({}));
    let p256 =
        json!({"registered":true,"registered_at_ms":100,"fingerprint":key_fingerprint(&p256())});
    let rsa = json!({"registered":true,"registered_at_ms":300,"fingerprint":crate::approval_public_key::fixture::FINGERPRINT});
    let mut cases = Vec::new();
    for (name, value, time, prompt, expected) in [
        (
            "register",
            &register_new,
            100,
            Some("Let Alfonso use a new approval key to approve requests from this computer?"),
            p256.clone(),
        ),
        ("register_same", &register_new, 200, None, p256),
        (
            "replace",
            &replace,
            300,
            Some("Replace the approval key Alfonso uses to approve requests from this computer?"),
            rsa.clone(),
        ),
        ("status", &read, 400, None, rsa),
        ("remove", &remove, 500, None, json!({"removed":true})),
        (
            "remove_absent",
            &remove,
            600,
            None,
            json!({"removed":false}),
        ),
        (
            "status_absent",
            &read,
            700,
            None,
            json!({"registered":false}),
        ),
    ] {
        let reply = call_with_approvers(
            &fixture.store,
            Some(CancellationToken::new()),
            value,
            time,
            prompt,
            Some(&offers),
        )
        .await;
        let HandlerOutcome::Response(bytes) = reply else {
            panic!("{name}: {reply:?}")
        };
        assert_eq!(bytes, serde_json::to_vec(&expected).unwrap());
        let offered = match name {
            "register" | "register_same" => Some((ApproverAlg::P256, p256_key.as_slice())),
            "replace" => Some((ApproverAlg::Rsa2048, rsa_key)),
            _ => None,
        }
        .map(|(alg, bytes)| {
            ApproverKey::own(ApproverKind::Local, alg, URL_SAFE_NO_PAD.encode(bytes))
        });
        assert_eq!(
            offers.take(),
            offered.into_iter().collect::<Vec<_>>(),
            "{name}"
        );
        cases.push(json!({"name":name,"caller":"trusted desktop route","request":value,"prompt":prompt,"reply":serde_json::from_slice::<Value>(&bytes).unwrap()}));
        assert!(
            fixture.store.consent_key_owners().unwrap().is_empty(),
            "the local desktop has no peer route"
        );
    }
    let outcome = call(&fixture.store, None, &register_new, 800, None).await;
    let HandlerOutcome::Error { code, message } = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(code, "fed_operator_app_only");
    assert!(fixture.store.local_approval_key().unwrap().is_none());
    assert_eq!(
        fixture
            .store
            .approval_key_removed_after(&key_fingerprint(&self::p256()))
            .unwrap(),
        Some(300),
        "replacement records the old fingerprint and its removal time"
    );
    assert!(fixture
        .store
        .approval_key_removed_after(crate::approval_public_key::fixture::FINGERPRINT)
        .unwrap()
        .is_some());
    cases.push(json!({"name":"unstamped_direct","caller":"direct without desktop stamp","request":register_new,"reply":{"code":code,"message":message}}));

    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version":1,"cases":cases})).unwrap()
    );
    if let Some(output) = std::env::var_os("WRITE_LOCAL_APPROVAL_KEY_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        assert_eq!(
            published_with_todays_questions("local-approval-key-v1"),
            generated
        );
    }
}

/// The published samples in `test-vectors/<set>/cases.json` with today's wording
/// of the questions. A published set never changes, so it keeps the older one.
pub(crate) fn published_with_todays_questions(set: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(set)
        .join("cases.json");
    std::fs::read_to_string(path)
        .unwrap()
        .replace("Let Alfonso Desktop ", "Let Alfonso ")
        .replace("approval key Alfonso Desktop ", "approval key Alfonso ")
        .replace(
            "use this key to approve",
            "use a new approval key to approve",
        )
}

#[tokio::test]
async fn local_approval_key_standing_vectors_match_production() {
    let recorded = crate::consent_key::tests::standing_samples();
    let fixture = Fixture::new();
    let offers = RecordingOffers::default();
    for (name, standing, with_approvers) in [
        ("no_key", Some("counts"), true),
        ("counts", Some("counts"), true),
        ("waits", Some("waits"), true),
        ("not_listed", Some("not_listed"), true),
        ("not_known", None, true),
        ("not_known", None, false),
    ] {
        if name == "counts" {
            fixture
                .store
                .local_approval_key_register(
                    None,
                    ApprovalKey::parse(&p256()).unwrap(),
                    || 100,
                    || true,
                )
                .unwrap();
        }
        *offers.1.lock().unwrap() = standing;
        let reply = serve(
            Arc::clone(&fixture.store),
            Some(PublicKey::from_hex(&"a1".repeat(32)).unwrap()),
            Some(CancellationToken::new()),
            (7, 3),
            CancellationToken::new(),
            &request(STANDING, json!({})),
            |_| -> std::future::Ready<_> { panic!("reading standing never prompts") },
            || 200,
            with_approvers.then_some(&offers as &dyn LiveApproverOffers),
        )
        .await;
        let HandlerOutcome::Response(bytes) = reply else {
            panic!("{name}: {reply:?}")
        };
        let reply: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(reply, recorded["local"][name], "{name}");
        let asked = offers.2.lock().unwrap().take();
        assert_eq!(
            asked,
            (name != "no_key" && with_approvers).then(|| (key_fingerprint(&p256()), None))
        );
    }
}

/// The status also names this computer, with and without a registered key.
#[tokio::test]
async fn local_approval_key_status_vectors_match_production() {
    let fixture = Fixture::new();
    let offers = RecordingOffers::default();
    *offers.1.lock().unwrap() = Some("counts");
    let computer = fixture.local.public();
    let read = request(STATUS, json!({}));
    let mut cases = Vec::new();
    for (name, registered, expected) in [
        (
            "status_absent",
            false,
            json!({"registered":false,"computer":computer.to_hex()}),
        ),
        (
            "status_registered",
            true,
            json!({
                "registered":true,"registered_at_ms":100,"fingerprint":key_fingerprint(&p256()),
                "computer":computer.to_hex(),
            }),
        ),
    ] {
        if registered {
            let prompt =
                "Let Alfonso use a new approval key to approve requests from this computer?";
            let app = Some(CancellationToken::new());
            let key = registration(&p256());
            let reply = call(&fixture.store, app, &key, 100, Some(prompt)).await;
            assert!(matches!(reply, HandlerOutcome::Response(_)), "{reply:?}");
        }
        let reply = serve(
            Arc::clone(&fixture.store),
            Some(computer),
            Some(CancellationToken::new()),
            (7, 3),
            CancellationToken::new(),
            &read,
            |_| -> std::future::Ready<_> { panic!("reading the status never prompts") },
            || 200,
            Some(&offers),
        )
        .await;
        let HandlerOutcome::Response(bytes) = reply else {
            panic!("{name}: {reply:?}")
        };
        assert_eq!(bytes, serde_json::to_vec(&expected).unwrap(), "{name}");
        let reply = serde_json::from_slice::<Value>(&bytes).unwrap();
        assert_eq!(reply, expected, "{name}");
        cases.push(
            json!({"name":name,"caller":"trusted desktop route","request":read,"reply":reply}),
        );
    }
    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version":"1.2","cases":cases})).unwrap()
    );
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/local-approval-key-v1.2/cases.json");
    if let Some(output) = std::env::var_os("WRITE_LOCAL_APPROVAL_KEY_V12_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        assert_eq!(std::fs::read(path).unwrap(), generated.as_bytes());
    }
}

#[tokio::test]
async fn local_approval_key_gates_every_operation_and_rejects_bad_keys() {
    let fixture = Fixture::new();
    let ended = CancellationToken::new();
    ended.cancel();
    for request in [
        registration(&p256()),
        request(STATUS, json!({})),
        request(STANDING, json!({})),
        request(REMOVE, json!({})),
    ] {
        for app in [None, Some(ended.clone())] {
            assert_error(
                call(&fixture.store, app, &request, 1, None).await,
                "fed_operator_app_only",
            );
        }
    }
    for request in [
        registration(&[0; 65]),
        registration(&[0; RSA_SPKI_LEN]),
        request(REGISTER, json!({"public_key_b64url":"a="})),
        request(STATUS, json!({"extra":true})),
        request(STANDING, json!({"extra":true})),
        request(REMOVE, Value::Null),
    ] {
        assert_error(
            call(
                &fixture.store,
                Some(CancellationToken::new()),
                &request,
                1,
                None,
            )
            .await,
            "fed_bad_request",
        );
    }
    assert!(fixture.store.local_approval_key().unwrap().is_none());
}

#[tokio::test]
async fn local_approval_key_typed_confirmation_is_bound_to_desktop_route_and_key() {
    let fixture = Fixture::new();
    let key = registration(&p256());
    let ask = || {
        serve(
            Arc::clone(&fixture.store),
            None,
            Some(CancellationToken::new()),
            (7, 3),
            CancellationToken::new(),
            &key,
            |_| ready(Err(OperatorConfirmError::PresenceUnsupportedPlatform)),
            || 10,
            None,
        )
    };
    let retry = |mut request: Value, id, ticket: Value| {
        request["params"]["confirm"] = ticket;
        let store = Arc::clone(&fixture.store);
        async move {
            serve(
                store,
                None,
                Some(CancellationToken::new()),
                id,
                CancellationToken::new(),
                &request,
                |_| -> std::future::Ready<_> { panic!("a typed retry never prompts") },
                || 20,
                None,
            )
            .await
        }
    };
    let ticket = |reply| match reply {
        HandlerOutcome::ErrorWithDetail { code, detail, .. }
            if code == trust_confirmation::TYPED_REQUIRED =>
        {
            detail["confirm"].clone()
        }
        reply => panic!("expected a typed challenge, got {reply:?}"),
    };
    let wrong_route = ticket(ask().await);
    assert!(fixture.store.local_approval_key().unwrap().is_none());
    assert_error(
        retry(key.clone(), (7, 4), wrong_route.clone()).await,
        trust_confirmation::STALE,
    );
    assert_error(
        retry(key.clone(), (7, 3), wrong_route).await,
        trust_confirmation::STALE,
    );
    assert_error(
        retry(
            registration(crate::approval_public_key::fixture::SPKI),
            (7, 3),
            ticket(ask().await),
        )
        .await,
        trust_confirmation::STALE,
    );
    assert!(fixture.store.local_approval_key().unwrap().is_none());
    let accepted_ticket = ticket(ask().await);
    let superseded_ticket = ticket(ask().await);
    let accepted = retry(key.clone(), (7, 3), accepted_ticket).await;
    assert!(
        matches!(accepted, HandlerOutcome::Response(_)),
        "{accepted:?}"
    );
    assert_eq!(
        fixture
            .store
            .local_approval_key()
            .unwrap()
            .unwrap()
            .registered_ms,
        20
    );
    assert_error(
        retry(key.clone(), (7, 3), superseded_ticket.clone()).await,
        trust_confirmation::STALE,
    );
    assert_eq!(
        fixture
            .store
            .local_approval_key_remove(None, || true)
            .unwrap(),
        Some(true)
    );
    assert_error(
        retry(key, (7, 3), superseded_ticket).await,
        trust_confirmation::STALE,
    );
}

#[tokio::test]
async fn local_approval_key_decline_or_route_end_does_not_replace_a_key() {
    let fixture = Fixture::new();
    let offers = RecordingOffers::default();
    let initial = ApprovalKey::parse(&p256()).unwrap();
    fixture
        .store
        .local_approval_key_register(None, initial.clone(), || 10, || true)
        .unwrap()
        .unwrap();
    let replacement = registration(crate::approval_public_key::fixture::SPKI);
    for route_ends in [false, true] {
        let app = CancellationToken::new();
        let reply = serve(
            Arc::clone(&fixture.store),
            None,
            Some(app.clone()),
            (7, 3),
            CancellationToken::new(),
            &replacement,
            |_| async {
                if route_ends {
                    app.cancel();
                    Ok(())
                } else {
                    Err(OperatorConfirmError::OperationInvalid)
                }
            },
            || 20,
            Some(&offers),
        )
        .await;
        assert_error(reply, "fed_operator_confirmation_refused");
        assert!(offers.take().is_empty());
        let row = fixture.store.local_approval_key().unwrap().unwrap();
        assert_eq!(row.key, initial);
        assert_eq!(row.registered_ms, 10);
    }
}
#[tokio::test]
async fn local_approval_key_confirmation_vectors_match_production() {
    let fixture = Fixture::new();
    let register_new = registration(&p256());
    let replace = registration(crate::approval_public_key::fixture::SPKI);
    let read = request(STATUS, json!({}));
    let remove = request(REMOVE, json!({}));
    let p256_expected =
        json!({"registered":true,"registered_at_ms":100,"fingerprint":key_fingerprint(&p256())});
    let rsa_expected = json!({"registered":true,"registered_at_ms":300,"fingerprint":crate::approval_public_key::fixture::FINGERPRINT});
    let mut cases = Vec::new();
    for (name, value, time, prompt, expected) in [
        (
            "register",
            &register_new,
            100,
            Some("Let Alfonso use a new approval key to approve requests from this computer?"),
            p256_expected.clone(),
        ),
        ("register_same", &register_new, 200, None, p256_expected),
        (
            "replace",
            &replace,
            300,
            Some("Replace the approval key Alfonso uses to approve requests from this computer?"),
            rsa_expected.clone(),
        ),
        ("status", &read, 400, None, rsa_expected),
        ("remove", &remove, 500, None, json!({"removed":true})),
        (
            "remove_absent",
            &remove,
            600,
            None,
            json!({"removed":false}),
        ),
        (
            "status_absent",
            &read,
            700,
            None,
            json!({"registered":false}),
        ),
    ] {
        let reply = call(
            &fixture.store,
            Some(tokio_util::sync::CancellationToken::new()),
            value,
            time,
            prompt,
        )
        .await;
        let subc_client_rs::HandlerOutcome::Response(bytes) = reply else {
            panic!("{name}: {reply:?}")
        };
        assert_eq!(bytes, serde_json::to_vec(&expected).unwrap());
        cases.push(json!({"name":name,"caller":"trusted desktop route","request":value,"prompt":prompt,"reply":serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()}));
    }
    let outcome = call(&fixture.store, None, &register_new, 800, None).await;
    let subc_client_rs::HandlerOutcome::Error { code, message } = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(code, "fed_operator_app_only");
    cases.push(json!({"name":"unstamped_direct","caller":"direct without desktop stamp","request":register_new,"reply":{"code":code,"message":message}}));
    let fixed_confirm = "00".repeat(16);
    let summary = "Let Alfonso use a new approval key to approve requests from this computer?";
    let challenge_request = registration(&p256());
    let challenge = serve(
        std::sync::Arc::clone(&fixture.store),
        None,
        Some(tokio_util::sync::CancellationToken::new()),
        (11, 5),
        tokio_util::sync::CancellationToken::new(),
        &challenge_request,
        |_| {
            std::future::ready(Err(
                subc_client_rs::OperatorConfirmError::PresenceUnsupportedPlatform,
            ))
        },
        || 900,
        None,
    )
    .await;
    let token = match challenge {
        subc_client_rs::HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } if code == crate::trust_confirmation::TYPED_REQUIRED => {
            assert_eq!(
                message,
                "this platform requires typed operator confirmation"
            );
            assert_eq!(detail["summary"], json!(summary));
            let token = detail["confirm"].as_str().unwrap().to_owned();
            assert_eq!(token.len(), 32, "typed token is 32 hex chars");
            assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
            assert_ne!(token, fixed_confirm);
            token
        }
        other => panic!("expected a typed challenge, got {other:?}"),
    };
    assert!(fixture.store.local_approval_key().unwrap().is_none());
    let published_challenge = json!({"code": crate::trust_confirmation::TYPED_REQUIRED, "message": "this platform requires typed operator confirmation", "detail": {"summary": summary, "confirm": fixed_confirm.clone()}});
    cases.push(json!({"name":"typed_challenge","caller":"trusted desktop route","request":challenge_request,"prompt":summary,"reply":published_challenge}));
    let mut retry_request = registration(&p256());
    retry_request["params"]["confirm"] = json!(token.clone());
    let retry = serve(
        std::sync::Arc::clone(&fixture.store),
        None,
        Some(tokio_util::sync::CancellationToken::new()),
        (11, 5),
        tokio_util::sync::CancellationToken::new(),
        &retry_request,
        |_| -> std::future::Ready<Result<(), subc_client_rs::OperatorConfirmError>> {
            panic!("a typed retry never prompts")
        },
        || 1000,
        None,
    )
    .await;
    let subc_client_rs::HandlerOutcome::Response(bytes) = retry else {
        panic!("typed retry unexpected")
    };
    let expected_retry =
        json!({"registered":true,"registered_at_ms":1000,"fingerprint":key_fingerprint(&p256())});
    assert_eq!(bytes, serde_json::to_vec(&expected_retry).unwrap());
    let mut published_retry_request = retry_request.clone();
    published_retry_request["params"]["confirm"] = json!(fixed_confirm.clone());
    cases.push(json!({"name":"typed_retry_accepted","caller":"trusted desktop route","request":published_retry_request,"prompt":serde_json::Value::Null,"reply":expected_retry}));
    let reused = serve(
        std::sync::Arc::clone(&fixture.store),
        None,
        Some(tokio_util::sync::CancellationToken::new()),
        (11, 5),
        tokio_util::sync::CancellationToken::new(),
        &retry_request,
        |_| -> std::future::Ready<Result<(), subc_client_rs::OperatorConfirmError>> {
            panic!("a reused ticket never prompts")
        },
        || 1100,
        None,
    )
    .await;
    let subc_client_rs::HandlerOutcome::Error { code, message } = reused else {
        panic!("reused unexpected")
    };
    assert_eq!(code, crate::trust_confirmation::STALE);
    assert_eq!(
        message,
        "confirmation expired or the requested change no longer matches; start over"
    );
    cases.push(json!({"name":"typed_reused_is_stale","caller":"trusted desktop route","request":published_retry_request,"prompt":serde_json::Value::Null,"reply":{"code":code,"message":message}}));
    let declined = serve(
        std::sync::Arc::clone(&fixture.store),
        None,
        Some(tokio_util::sync::CancellationToken::new()),
        (11, 5),
        tokio_util::sync::CancellationToken::new(),
        &replace,
        |_| std::future::ready(Err(subc_client_rs::OperatorConfirmError::Declined)),
        || 1200,
        None,
    )
    .await;
    let subc_client_rs::HandlerOutcome::ErrorWithDetail {
        code,
        message,
        detail,
    } = declined
    else {
        panic!("declined unexpected")
    };
    assert_eq!(code, "fed_operator_confirmation_refused");
    assert_eq!(message, "You declined. No change was made.");
    assert_eq!(detail, json!({"reason": "declined"}));
    cases.push(json!({"name":"declined","caller":"trusted desktop route","request":replace,"prompt":"Replace the approval key Alfonso uses to approve requests from this computer?","reply":{"code":code,"message":message,"detail":detail}}));
    // Not a published sample: the sentence for a missing setup will change.
    let not_set_up = serve(
        std::sync::Arc::clone(&fixture.store),
        None,
        Some(tokio_util::sync::CancellationToken::new()),
        (11, 5),
        tokio_util::sync::CancellationToken::new(),
        &replace,
        |_| {
            std::future::ready(Err(
                subc_client_rs::OperatorConfirmError::PresenceSetupRequired,
            ))
        },
        || 1200,
        None,
    )
    .await;
    crate::trust_confirmation::test_support::assert_setup_required(
        &not_set_up,
        "No change was made.",
    );
    let row = fixture.store.local_approval_key().unwrap().unwrap();
    assert_eq!(row.registered_ms, 1000);
    let app = tokio_util::sync::CancellationToken::new();
    let closed = serve(
        std::sync::Arc::clone(&fixture.store),
        None,
        Some(app.clone()),
        (11, 5),
        tokio_util::sync::CancellationToken::new(),
        &replace,
        |_| async {
            app.cancel();
            Ok(())
        },
        || 1300,
        None,
    )
    .await;
    let subc_client_rs::HandlerOutcome::Error { code, message } = closed else {
        panic!("closed unexpected")
    };
    assert_eq!(code, "fed_operator_confirmation_refused");
    assert_eq!(message, "the trusted desktop route or request closed");
    cases.push(json!({"name":"route_closed","caller":"trusted desktop route","request":replace,"prompt":"Replace the approval key Alfonso uses to approve requests from this computer?","reply":{"code":code,"message":message}}));
    assert_eq!(
        fixture
            .store
            .local_approval_key()
            .unwrap()
            .unwrap()
            .registered_ms,
        1000
    );
    let backed_off = serve(
        std::sync::Arc::clone(&fixture.store),
        None,
        Some(tokio_util::sync::CancellationToken::new()),
        (11, 5),
        tokio_util::sync::CancellationToken::new(),
        &replace,
        |_| {
            std::future::ready(Err(subc_client_rs::OperatorConfirmError::Backoff {
                retry_after_ms: Some(30000),
            }))
        },
        || 1400,
        None,
    )
    .await;
    let (code, message, detail) = match backed_off {
        subc_client_rs::HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } => (code, message, detail),
        other => panic!("backoff unexpected: {other:?}"),
    };
    assert_eq!(code, "fed_operator_confirmation_backoff");
    assert_eq!(
        message,
        "You declined a moment ago, so this computer didn't ask again. Try again in 30 seconds. No change was made."
    );
    assert_eq!(
        detail,
        json!({"reason": "declined", "retry_after_ms": 30000})
    );
    cases.push(json!({"name":"backoff","caller":"trusted desktop route","request":replace,"prompt":"Replace the approval key Alfonso uses to approve requests from this computer?","reply":{"code":code,"message":message,"detail":detail}}));
    assert_eq!(
        fixture
            .store
            .local_approval_key()
            .unwrap()
            .unwrap()
            .registered_ms,
        1000
    );
    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version": 1.3, "cases": cases})).unwrap()
    );
    if let Some(output) = std::env::var_os("WRITE_LOCAL_APPROVAL_KEY_V13_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        assert_eq!(
            published_with_todays_questions("local-approval-key-v1.3"),
            generated
        );
    }
}

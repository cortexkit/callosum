use super::*;

use std::{future::ready, path::Path};

use crate::runtime::qr_pairing_tests::Fixture;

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
    let mut prompted = false;
    let result = serve(
        Arc::clone(store),
        app,
        (7, 3),
        CancellationToken::new(),
        value,
        |summary| {
            assert_eq!(Some(summary.as_str()), expected_prompt);
            prompted = true;
            ready(Ok(()))
        },
        move || time,
    )
    .await;
    assert_eq!(prompted, expected_prompt.is_some());
    result
}

fn assert_error(result: HandlerOutcome, expected: &str) {
    assert!(
        matches!(result, HandlerOutcome::Error{ref code,..} if code == expected),
        "{result:?}"
    );
}

#[tokio::test]
async fn local_approval_key_vectors_match_production() {
    let fixture = Fixture::new();
    let register_new = registration(&p256());
    let replace = registration(crate::approval_public_key::fixture::SPKI);
    let read = request(STATUS, json!({}));
    let remove = request(REMOVE, json!({}));
    let p256 =
        json!({"registered":true,"registered_at_ms":100,"fingerprint":key_fingerprint(&p256())});
    let rsa = json!({"registered":true,"registered_at_ms":300,"fingerprint":crate::approval_public_key::fixture::FINGERPRINT});
    let mut cases = Vec::new();
    for (name, value, time, prompt, expected) in [
        ("register", &register_new, 100, Some("Let Alfonso Desktop use this key to approve requests from this computer?"), p256.clone()),
        ("register_same", &register_new, 200, None, p256),
        ("replace", &replace, 300, Some("Replace the approval key Alfonso Desktop uses to approve requests from this computer?"), rsa.clone()),
        ("status", &read, 400, None, rsa),
        ("remove", &remove, 500, None, json!({"removed":true})),
        ("remove_absent", &remove, 600, None, json!({"removed":false})),
        ("status_absent", &read, 700, None, json!({"registered":false})),
    ] {
        let reply = call(&fixture.store, Some(CancellationToken::new()), value, time, prompt).await;
        let HandlerOutcome::Response(bytes) = reply else { panic!("{name}: {reply:?}") };
        assert_eq!(bytes, serde_json::to_vec(&expected).unwrap());
        cases.push(json!({"name":name,"caller":"trusted desktop route","request":value,"prompt":prompt,"reply":serde_json::from_slice::<Value>(&bytes).unwrap()}));
        assert!(fixture.store.consent_key_owners().unwrap().is_empty(), "the local desktop has no peer route");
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
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/local-approval-key-v1/cases.json");
    if let Some(output) = std::env::var_os("WRITE_LOCAL_APPROVAL_KEY_VECTORS") {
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
            Some(CancellationToken::new()),
            (7, 3),
            CancellationToken::new(),
            &key,
            |_| ready(Err(OperatorConfirmError::PresenceUnsupportedPlatform)),
            || 10,
        )
    };
    let retry = |mut request: Value, id, ticket: Value| {
        request["params"]["confirm"] = ticket;
        let store = Arc::clone(&fixture.store);
        async move {
            serve(
                store,
                Some(CancellationToken::new()),
                id,
                CancellationToken::new(),
                &request,
                |_| -> std::future::Ready<_> { panic!("a typed retry never prompts") },
                || 20,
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
        fixture.store.local_approval_key_remove(|| true).unwrap(),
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
        )
        .await;
        assert_error(reply, "fed_operator_confirmation_refused");
        let row = fixture.store.local_approval_key().unwrap().unwrap();
        assert_eq!(row.key, initial);
        assert_eq!(row.registered_ms, 10);
    }
}

use super::*;

use std::path::Path;

use crate::{
    approval_public_key::key_fingerprint, consent_key::tests::RecordingOffers,
    runtime::qr_pairing_tests::Fixture,
};

fn point(seed: u8) -> Vec<u8> {
    p256::ecdsa::SigningKey::from_slice(&[seed; 32])
        .unwrap()
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

fn registration(bytes: &[u8]) -> Value {
    json!({"method":REGISTER,"params":{"public_key_b64url":URL_SAFE_NO_PAD.encode(bytes)}})
}

fn removal(bytes: &[u8]) -> Value {
    json!({"method":REMOVE,"params":{"fingerprint":key_fingerprint(bytes)}})
}

fn reserved(module_id: &str) -> Principal {
    Principal::Reserved {
        module_id: module_id.into(),
    }
}

/// The vault's call, with its reply or refusal in the form of the samples.
async fn call(fixture: &Fixture, request: &Value) -> Value {
    call_with_approvers(fixture, request, None).await
}

async fn call_with_approvers(
    fixture: &Fixture,
    request: &Value,
    approvers: Option<&dyn LiveApproverOffers>,
) -> Value {
    let store = Arc::clone(&fixture.store);
    match handle(
        store,
        Some(&reserved("claustrum")),
        request,
        approvers.map(|sink| (sink, CancellationToken::new())),
    )
    .await
    {
        HandlerOutcome::Response(body) => {
            let mut reply = serde_json::from_slice::<Value>(&body).unwrap();
            if let Some(at) = reply.get_mut("registered_at_ms") {
                assert!(at.is_u64());
                *at = json!(100);
            }
            json!({"reply": reply})
        }
        HandlerOutcome::Error { code, message } => {
            json!({"error":{"code":code,"message":message}})
        }
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } => json!({"error":{"code":code,"message":message,"detail":detail}}),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn vault_approval_key_vectors_match_production() {
    let fixture = Fixture::new();
    let offers = RecordingOffers::default();
    let (ours, other) = (point(42), point(43));
    let mut cases = Vec::new();
    for (name, request, expected) in [
        (
            "registered",
            registration(&ours),
            json!({"registered":true,"fingerprint":key_fingerprint(&ours),"registered_at_ms":100}),
        ),
        (
            "the_same_key_again",
            registration(&ours),
            json!({"registered":true,"fingerprint":key_fingerprint(&ours),"registered_at_ms":100}),
        ),
        (
            "another_key_is_registered",
            registration(&other),
            json!({"code":"fed_approval_key_exists","detail":{"fingerprint":key_fingerprint(&ours)}}),
        ),
        (
            "another_key_is_not_removed",
            removal(&other),
            json!({"removed":false}),
        ),
        ("removed", removal(&ours), json!({"removed":true})),
        ("removed_before", removal(&ours), json!({"removed":false})),
        (
            "registered_after_a_removal",
            registration(&other),
            json!({"registered":true,"fingerprint":key_fingerprint(&other),"registered_at_ms":100}),
        ),
    ] {
        let answer = call_with_approvers(&fixture, &request, Some(&offers)).await;
        if let Some(reply) = answer.get("reply") {
            assert_eq!(reply, &expected, "{name}");
        } else {
            assert_eq!(answer["error"]["code"], expected["code"], "{name}");
            assert_eq!(answer["error"]["detail"], expected["detail"], "{name}");
        }
        let offered = match name {
            "registered" | "the_same_key_again" => Some(&ours),
            "registered_after_a_removal" => Some(&other),
            _ => None,
        }
        .map(|bytes| {
            ApproverKey::own(
                ApproverKind::Vault,
                ApproverAlg::P256,
                URL_SAFE_NO_PAD.encode(bytes),
            )
        });
        assert_eq!(
            offers.take(),
            offered.into_iter().collect::<Vec<_>>(),
            "{name}"
        );
        let mut case = json!({"name":name,"caller":"reserved:claustrum","request":request});
        case.as_object_mut()
            .unwrap()
            .extend(answer.as_object().unwrap().clone());
        cases.push(case);
    }
    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version":"1","cases":cases})).unwrap()
    );
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/vault-approval-key-v1/cases.json");
    if let Some(output) = std::env::var_os("WRITE_VAULT_APPROVAL_KEY_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        assert_eq!(std::fs::read(path).unwrap(), generated.as_bytes());
    }
}

#[tokio::test]
async fn vault_approval_key_is_taken_only_from_the_vault() {
    let fixture = Fixture::new();
    let offers = RecordingOffers::default();
    let callers = [
        None,
        Some(Principal::Direct),
        Some(reserved("callosum")),
        Some(reserved("prefrontal")),
    ];
    for caller in callers {
        for request in [registration(&point(42)), removal(&point(42)), json!({})] {
            let store = Arc::clone(&fixture.store);
            let reply = handle(
                store,
                caller.as_ref(),
                &request,
                Some((&offers, CancellationToken::new())),
            )
            .await;
            assert!(
                matches!(&reply, HandlerOutcome::Error { code, .. } if code == "fed_not_authorized"),
                "{caller:?}: {reply:?}"
            );
        }
    }
    assert!(fixture.store.local_approval_key().unwrap().is_none());
    assert!(offers.take().is_empty());
    let request = registration(&point(42));
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let _ = handle(
        fixture.store.clone(),
        Some(&reserved("claustrum")),
        &request,
        Some((&offers, cancelled)),
    )
    .await;
    assert!(offers.take().is_empty());
    let accepted = call_with_approvers(&fixture, &request, Some(&offers)).await;
    assert_eq!(accepted["reply"]["registered"], true);
    assert_eq!(
        offers.take(),
        [ApproverKey::own(
            ApproverKind::Vault,
            ApproverAlg::P256,
            URL_SAFE_NO_PAD.encode(point(42))
        )]
    );
}

#[tokio::test]
async fn vault_approval_key_refuses_other_forms_and_members() {
    let fixture = Fixture::new();
    let key = URL_SAFE_NO_PAD.encode(point(42));
    let compressed = p256::ecdsa::SigningKey::from_slice(&[42; 32])
        .unwrap()
        .verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .to_vec();
    for request in [
        registration(&[4; 65]),
        registration(&compressed),
        registration(&[0; crate::approval_public_key::RSA_SPKI_LEN]),
        json!({"method":REGISTER,"params":{"public_key_b64url":format!("{key}=")}}),
        json!({"method":REGISTER,"params":{"public_key_b64url":key,"confirm":"x"}}),
        json!({"method":REGISTER,"params":{}}),
        json!({"method":REMOVE,"params":{}}),
        json!({"method":REMOVE,"params":{"fingerprint":"AB".repeat(32)}}),
        json!({"method":REMOVE,"params":{"fingerprint":"ab"}}),
        json!({"method":REMOVE}),
    ] {
        let answer = call(&fixture, &request).await;
        assert_eq!(answer["error"]["code"], "fed_bad_request", "{request}");
    }
    assert!(fixture.store.local_approval_key().unwrap().is_none());
}

/// A key in the computer's own chip stays, and a new snapshot tells the vault
/// and the message bus of each change.
#[tokio::test]
async fn vault_approval_key_never_replaces_the_apps_own_key() {
    let fixture = Fixture::new();
    let own = ApprovalKey::parse(&point(7)).unwrap();
    fixture
        .store
        .local_approval_key_register(None, own.clone(), || 5, || true)
        .unwrap()
        .unwrap();
    let mut changes = fixture.store.management_signals.subscribe_pairing();
    changes.mark_unchanged();
    for request in [registration(&point(42)), removal(&point(42))] {
        call(&fixture, &request).await;
    }
    assert!(!changes.has_changed().unwrap());
    assert_eq!(
        fixture.store.local_approval_key().unwrap().unwrap().key,
        own
    );

    fixture
        .store
        .local_approval_key_remove(None, || true)
        .unwrap();
    changes.mark_unchanged();
    for request in [registration(&point(42)), removal(&point(42))] {
        call(&fixture, &request).await;
        assert!(changes.has_changed().unwrap(), "{request}");
        changes.mark_unchanged();
    }
}

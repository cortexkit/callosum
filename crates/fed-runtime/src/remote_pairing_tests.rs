use super::*;
use std::future::{pending, ready};

fn outcome(result: HandlerOutcome) -> Value {
    match result {
        HandlerOutcome::Response(body) => {
            json!({"reply": serde_json::from_slice::<Value>(&body).unwrap()})
        }
        HandlerOutcome::Error { code, message } => {
            json!({"error": {"code": code, "message": message}})
        }
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } => {
            json!({"error": {"code": code, "message": message, "detail": detail}})
        }
        other => panic!("unexpected outcome {other:?}"),
    }
}

#[tokio::test]
async fn remote_pairing_ops_vectors_are_built_by_the_handlers() {
    let fixture = crate::runtime::qr_pairing_tests::Fixture::new();
    let hub = RemotePairHub::new(Arc::clone(&fixture.store));
    hub.configure(crate::cpair_runtime::CpairConfig {
        keypair: Arc::clone(&fixture.local),
        relay_control: None,
        shutdown: tokio_util::sync::CancellationToken::new(),
    });
    let id = "ab".repeat(16);
    let peer = "cd".repeat(16);
    let requests = [
        (
            REMOTE_PAIRING_OPEN_OPERATION,
            json!({"target":peer,"device":fixture.phone.fingerprint(),"class":"phone"}),
            "fed_target_unavailable",
        ),
        (
            REMOTE_PAIRING_CONFIRM_OPERATION,
            json!({"attempt_id":id,"decision":"confirm"}),
            "fed_pairing_expired",
        ),
        (
            REMOTE_PAIRING_CANCEL_OPERATION,
            json!({"attempt_id":id}),
            "fed_pairing_expired",
        ),
        (
            REMOTE_PAIRING_PERMISSION_SET_OPERATION,
            json!({"fingerprint":peer,"phone":true,"app":false}),
            "fed_not_paired",
        ),
        (
            VAULT_HOLD_CLEAR_OPERATION,
            json!({"fingerprint":peer,"clear":true}),
            "fed_not_allowed",
        ),
        (
            VAULT_HOLD_CLEAR_OPERATION,
            json!({"fingerprint":peer}),
            "fed_bad_request",
        ),
        (REMOTE_PAIRING_CANDIDATES_READ_OPERATION, json!({}), ""),
        (REMOTE_PAIRING_WATCH_OPERATION, json!({}), ""),
    ];
    let mut cases = Vec::new();
    for (method, params, expected) in requests {
        let request = json!({"method": method, "params": params});
        let card = serve(
            Some(&hub),
            None,
            &request,
            true,
            |_| async { panic!("unauthorized prompt") },
            |_| ready(false),
            pending(),
        )
        .await;
        assert!(
            matches!(&card, HandlerOutcome::ErrorWithDetail {code, detail, ..}
            if code == "fed_not_authorized" && detail["causes"][0]["code"] == "not_from_this_program")
        );
        cases.push(json!({"caller":"unstamped", "request":request,"outcome":outcome(card)}));
        let mut notices = Vec::new();
        let result = serve(
            Some(&hub),
            Some(&Principal::Direct),
            &request,
            true,
            |_| ready(Err(OperatorConfirmError::OperationInvalid)),
            |body| {
                notices.push(serde_json::from_slice::<Value>(&body).unwrap());
                ready(false)
            },
            pending(),
        )
        .await;
        if method == REMOTE_PAIRING_WATCH_OPERATION {
            assert!(matches!(result, HandlerOutcome::Streamed));
            assert_eq!(notices, vec![json!({"state":"idle"})]);
            cases.push(json!({"caller":"direct","request":request,"notices":notices}));
        } else {
            if !expected.is_empty() {
                assert!(matches!(&result, HandlerOutcome::Error {code, ..}
                    | HandlerOutcome::ErrorWithDetail {code, ..} if code == expected));
            }
            cases.push(json!({"caller":"direct", "request":request,"outcome":outcome(result)}));
        }
        if method == REMOTE_PAIRING_OPEN_OPERATION {
            cases.push(
                json!({"caller":"direct", "request":request,"outcome":outcome(opened(id.clone()))}),
            );
        }
    }
    crate::remote_pair_runtime::append_remote_pairing_ops_cases(&mut cases).await;
    cases.push(crate::runtime::held_vault_dispatch_case().await);
    let mut bytes = serde_json::to_vec_pretty(&json!({"description":"Callosum direct management operations for remote pairing", "cases":cases})).unwrap();
    bytes.push(b'\n');
    if let Some(path) = std::env::var_os("REMOTE_PAIRING_OPS_VECTOR_OUTPUT") {
        std::fs::write(path, bytes).unwrap();
        return;
    }
    let committed = std::fs::read("../../test-vectors/remote-pairing-ops-v3/ops.json").unwrap();
    assert_eq!(committed, bytes);
}

#[tokio::test]
async fn remote_pair_ops_permission_and_hold_typed_confirmations_require_explicit_affirmation() {
    use fed_core::identity::DeviceKeypair;
    let fixture = crate::runtime::qr_pairing_tests::Fixture::new();
    let hub = RemotePairHub::new(Arc::clone(&fixture.store));
    let computer = DeviceKeypair::generate().unwrap().public();
    let phone = fixture.phone;
    fixture
        .store
        .migrate_profile_verified(&[(computer, true), (phone, true)])
        .unwrap();
    for (key, class) in [(computer, "computer"), (phone, "phone")] {
        let version = fixture
            .store
            .roster_entry(key)
            .unwrap()
            .unwrap()
            .roster_version;
        crate::store::roster_cli_set_class(&fixture.path, key, version, None, class).unwrap();
    }
    let db = rusqlite::Connection::open(&fixture.path).unwrap();
    db.execute("INSERT INTO remote_pair_grants SELECT peer_pubkey_hex, ceremony_counter, ?2, 1 FROM roster WHERE peer_pubkey_hex = ?1",
        rusqlite::params![phone.to_hex(), computer.to_hex()]).unwrap();
    let phone_fp = phone.fingerprint();
    let requests = [
        json!({"method":REMOTE_PAIRING_PERMISSION_SET_OPERATION,"params":{"fingerprint":computer.fingerprint(),"phone":true,"app":false}}),
        json!({"method":VAULT_HOLD_CLEAR_OPERATION,"params":{"fingerprint":phone_fp,"clear":true}}),
    ];
    for invalid in [
        json!({"fingerprint":phone_fp}),
        json!({"fingerprint":phone_fp,"clear":false}),
        json!({"fingerprint":phone_fp,"clear":true,"other":true}),
    ] {
        let outcome = serve(
            Some(&hub),
            Some(&Principal::Direct),
            &json!({"method":VAULT_HOLD_CLEAR_OPERATION,"params":invalid}),
            true,
            |_| async { panic!("missing explicit answer must not prompt") },
            |_| ready(true),
            pending(),
        )
        .await;
        assert!(matches!(outcome, HandlerOutcome::Error { code, .. } if code == "fed_bad_request"));
    }
    let mut notifications = fixture.store.management_signals.subscribe_remote_pairing();
    for request in requests {
        let outcome = serve(
            Some(&hub),
            Some(&Principal::Direct),
            &request,
            false,
            |_| async { panic!("a route refusal must not prompt") },
            |_| ready(true),
            pending(),
        )
        .await;
        assert!(matches!(outcome, HandlerOutcome::Error{code, ..} if code == "fed_app_only"));
        assert!(!notifications.has_changed().unwrap());
        for error in [
            OperatorConfirmError::Declined,
            OperatorConfirmError::PresenceUnavailable,
            OperatorConfirmError::OperationInvalid,
            OperatorConfirmError::Backoff {
                retry_after_ms: Some(31),
            },
            OperatorConfirmError::PresenceSetupRequired,
        ] {
            let outcome = serve(
                Some(&hub),
                Some(&Principal::Direct),
                &request,
                true,
                |_| ready(Err(error)),
                |_| ready(true),
                pending(),
            )
            .await;
            assert!(
                matches!(&outcome, HandlerOutcome::ErrorWithDetail { code, .. } if code == "fed_operator_confirmation_refused")
                    || matches!(&outcome, HandlerOutcome::ErrorWithDetail { code, detail, .. } if code == "fed_operator_confirmation_backoff" && detail["retry_after_ms"] == 31)
            );
            if error == OperatorConfirmError::PresenceSetupRequired {
                trust_confirmation::test_support::assert_setup_required(
                    &outcome,
                    "No change was made.",
                );
            }
            assert!(!notifications.has_changed().unwrap());
        }
        let outcome = serve(
            Some(&hub),
            Some(&Principal::Direct),
            &request,
            true,
            |_| ready(Err(OperatorConfirmError::PresenceUnsupportedPlatform)),
            |_| ready(true),
            pending(),
        )
        .await;
        assert!(matches!(outcome, HandlerOutcome::Response(_)));
        assert!(notifications.has_changed().unwrap());
        notifications.borrow_and_update();
    }
    assert!(
        fixture
            .store
            .remote_pair_permission(computer)
            .unwrap()
            .unwrap()
            .1
            .phone
    );
    assert!(fixture
        .store
        .remote_pair_vault_hold(phone)
        .unwrap()
        .is_none());
    let disabled = serve(
        Some(&hub), Some(&Principal::Direct),
        &json!({"method":REMOTE_PAIRING_PERMISSION_SET_OPERATION,"params":{"fingerprint":computer.fingerprint(),"phone":false,"app":false}}),
        false, |_| async { panic!("withdrawing delegation must not prompt") }, |_| ready(true), pending(),
    ).await;
    assert!(matches!(disabled, HandlerOutcome::Response(_)));
    assert!(
        !fixture
            .store
            .remote_pair_permission(computer)
            .unwrap()
            .unwrap()
            .1
            .phone
    );
}

/// At the Locked safety level the daemon refuses without prompting; the
/// remote pairing attempt reports where to approve instead of a generic
/// refusal. Backoff and other failures keep their codes.
#[test]
fn remote_pairing_refusal_maps_app_only_to_the_app_sentence() {
    match operator_refusal(OperatorConfirmError::PresenceAppOnly) {
        HandlerOutcome::Error { code, message } => {
            assert_eq!(code, "fed_operator_app_only");
            assert_eq!(
                message,
                "This computer's safety level allows this change only from the Alfonso app."
            );
        }
        other => panic!("unexpected refusal: {other:?}"),
    }
    assert!(
        matches!(
            operator_refusal(OperatorConfirmError::Backoff {
                retry_after_ms: None
            }),
            HandlerOutcome::ErrorWithDetail { code, .. } if code == "fed_operator_confirmation_backoff"
        ),
        "backoff keeps its code"
    );
    assert!(
        matches!(
            operator_refusal(OperatorConfirmError::Declined),
            HandlerOutcome::ErrorWithDetail { code, .. } if code == "fed_operator_confirmation_refused"
        ),
        "declines keep their code"
    );
}

#[test]
fn questions_name_the_device_and_only_what_is_new() {
    let key = "80b46baa117fd1cda07a7a0f1e07e5a5";
    let may = |phone, app, computer| RemotePairPermission {
        phone,
        app,
        computer,
        one_app: false,
    };
    let none = may(false, false, false);
    for (before, after, expected) in [
        (may(true, false, false), may(true, true, true), "add new desktop apps and computers to this computer? Desktop apps can then confirm things here, and computers share like ones you pair by hand."),
        (none, may(true, true, false), "add new phones and desktop apps to this computer? They can then confirm things here."),
        (none, may(true, false, true), "add new phones and computers to this computer? Phones can then confirm things here, and computers share like ones you pair by hand."),
        (none, may(true, false, false), "add new phones to this computer? They can then confirm things here."),
        // What it may do already isn't asked again.
        (may(true, true, false), may(true, true, true), "add new computers to this computer? Computers then share like ones you pair by hand."),
        (may(true, false, true), may(true, true, true), "add new desktop apps to this computer? They can then confirm things here."),
    ] {
        assert_eq!(
            permission_question(Some("server"), key, before, after).english(),
            format!("May \"server\" (key 80b4 6baa) {expected}")
        );
    }
    assert_eq!(
        permission_question(Some("server"), key, none, may(true, true, true)).english(),
        "May \"server\" (key 80b4 6baa) add new phones, desktop apps and computers to this computer? Phones and desktop apps can then confirm things here, and computers share like ones you pair by hand."
    );
    assert_eq!(
        vault_hold_question(Some("Studio"), key).english(),
        "Allow \"Studio\" (key 80b4 6baa) to use sign-ins and keys here?"
    );

    // A long name is shortened, and nothing else.
    let long = "s".repeat(300);
    for (question, suffix) in [
        (
            permission_question(Some(&long), key, none, may(true, true, true)),
            "s…\" (key 80b4 6baa) ",
        ),
        (
            permission_question(Some(&long), key, none, may(false, true, true)),
            "s…\" (key 80b4 6baa) ",
        ),
        (
            vault_hold_question(Some(&long), key),
            "s…\" (key 80b4 6baa) ",
        ),
    ] {
        let question = question.english();
        assert_eq!(
            question.chars().count(),
            crate::trust_confirmation::MAX_PROMPT_CHARS
        );
        assert!(question.contains(suffix), "{question}");
    }

    assert_eq!(
        permission_question(None, key, none, may(true, true, true)).english(),
        "May the computer with key 80b46baa confirm new phones and desktop apps here? They can then confirm here. May it also add other computers? They share like one you pair by hand. One yes allows both."
    );
    assert_eq!(
        vault_hold_question(None, key).english(),
        "Allow the device with key 80b46baa to use sign-ins and keys here?"
    );
}

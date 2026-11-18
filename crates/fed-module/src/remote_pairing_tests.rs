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
        profile: None,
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
            json!({"fingerprint":peer}),
            "fed_not_allowed",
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
            |_| async { panic!("unauthorized prompt") },
            |_| ready(false),
            pending(),
        )
        .await;
        assert!(matches!(&card, HandlerOutcome::Error {code, ..} if code == "fed_not_authorized"));
        cases.push(json!({"caller":"unstamped", "request":request,"outcome":outcome(card)}));
        let mut notices = Vec::new();
        let result = serve(
            Some(&hub),
            Some(&Principal::Direct),
            &request,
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
                assert!(matches!(&result, HandlerOutcome::Error {code, ..} if code == expected));
            }
            cases.push(json!({"caller":"direct", "request":request,"outcome":outcome(result)}));
        }
        if method == REMOTE_PAIRING_OPEN_OPERATION {
            cases.push(
                json!({"caller":"direct", "request":request,"outcome":outcome(opened(id.clone()))}),
            );
        }
    }
    let mut bytes = serde_json::to_vec_pretty(&json!({"description":"Callosum direct management operations for remote pairing", "cases":cases})).unwrap();
    bytes.push(b'\n');
    if let Some(path) = std::env::var_os("REMOTE_PAIRING_OPS_VECTOR_OUTPUT") {
        std::fs::write(path, bytes).unwrap();
        return;
    }
    let committed = std::fs::read("../../test-vectors/remote-pairing-ops-v1/ops.json").unwrap();
    assert_eq!(committed, bytes);
}

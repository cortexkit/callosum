use super::*;
use crate::{
    control::{
        engine::handle_signed_payload,
        state::{CursorAction, SessionState},
        wire::{
            authenticate_signed_payload, control_connect_error, message_bytes,
            parse_control_signed_payload,
        },
        ControlError, ControlHooks, RegistryUpdate, RelayControlError,
    },
    enrollment::{self, EnrollmentError},
    renewal::{renewal_reply_terminal, HttpReply},
};
use fed_core::{
    identity::PublicKey,
    rdv::{
        parse_client_message, parse_server_message, AccountSigningKeyPair, AccountSigningKeyPin,
        ClientMessage, ServerMessage, SignedPayload,
    },
    transport::TransportError,
};
use tokio_tungstenite::tungstenite::{self, protocol::CloseFrame, Message};

const ACCOUNT: &str = include_str!("../../../test-vectors/account-deletion/account.json");
const RDV: &str = include_str!("../../../test-vectors/account-deletion/rendezvous.json");

#[test]
fn account_deletion_view_validates_required_nullable_fields_and_decimal_strings() {
    let vectors: Value = serde_json::from_str(ACCOUNT).unwrap();
    let body = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "request-pending")
        .unwrap()["reply"]["body"]
        .as_str()
        .unwrap();
    let value: Value = serde_json::from_str(body).unwrap();
    for (field, wrong) in [
        ("state_version", Value::from("0")),
        ("state_version", Value::from(1)),
        ("created_at_ms", Value::from("01")),
        ("execute_after_ms", Value::from("9007199254740992")),
        ("deletion_id", Value::from("01vpe31m48rw7g2hz2g29rdqgw")),
    ] {
        let mut bad = value.clone();
        bad["deletion"][field] = wrong;
        assert_eq!(
            parse_request(&serde_json::to_vec(&bad).unwrap()),
            Err(DeletionError::InvalidReply),
            "{field}"
        );
    }
    for field in ["cancel_reason", "automatic_hold"] {
        let mut bad = value.clone();
        bad["deletion"].as_object_mut().unwrap().remove(field);
        assert_eq!(
            parse_request(&serde_json::to_vec(&bad).unwrap()),
            Err(DeletionError::InvalidReply),
            "{field}"
        );
    }
    let mut future_method = value;
    future_method["deletion"]["requested_method"] = "future_method".into();
    assert_eq!(
        parse_request(&serde_json::to_vec(&future_method).unwrap())
            .unwrap()
            .deletion
            .requested_method,
        "future_method"
    );
}

#[test]
fn an_apple_sign_in_is_added_only_to_the_deletion_that_offered_it() {
    let vectors: Value = serde_json::from_str(ACCOUNT).unwrap();
    let body = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "request-pending")
        .unwrap()["reply"]["body"]
        .as_str()
        .unwrap();
    let pending = parse_request(body.as_bytes()).unwrap().deletion;
    assert_eq!(
        request_body(Some(&pending)),
        json!({ "attach_to": pending.deletion_id })
    );
    assert_eq!(request_body(None), json!({}));
    assert_eq!(
        check_status(
            Route::Request,
            409,
            None,
            br#"{"error":"deletion_not_pending"}"#
        ),
        Err(DeletionError::DeletionNotPending)
    );
}

#[test]
fn a_sign_in_with_another_way_names_the_ways_of_the_account() {
    let refused = parse_deletion_sign_in(
        br#"{"error":"address_has_account","methods":["github","passkey"]}"#,
    );
    assert_eq!(
        refused.err(),
        Some(DeletionError::AddressHasAccount {
            methods: vec!["github".into(), "passkey".into()]
        })
    );
    for other in [
        r#"{"error":"bad_request","methods":[]}"#,
        r#"{"error":"address_has_account"}"#,
    ] {
        let refused = parse_deletion_sign_in(other.as_bytes());
        assert_eq!(refused.err(), Some(DeletionError::InvalidReply), "{other}");
    }
}

#[test]
fn account_deletion_account_vectors() {
    let vectors: Value = serde_json::from_str(ACCOUNT).unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let path = case["request"]["path"].as_str().unwrap();
        let status = case["reply"]["status"].as_u64().unwrap() as u16;
        let body = case["reply"]["body"].as_str().unwrap().as_bytes();
        let route = match (case["request"]["method"].as_str().unwrap(), path) {
            ("POST", "/v1/login/poll" | "/v1/login/verify") => {
                assert_eq!(status, 200);
                let expected: Value = serde_json::from_slice(body).unwrap();
                let sign_in = parse_deletion_sign_in(body).unwrap();
                assert_eq!(sign_in.account_jwt, expected["account_jwt"]);
                assert_eq!(sign_in.attestation, expected["attestation"]);
                continue;
            }
            ("POST", "/v1/account/deletion") => Route::Request,
            ("GET", "/v1/account/deletion") => Route::Read,
            ("POST", "/v1/account/deletion/cancel") => Route::Cancel,
            // These are computer/account-tool operations, not desktop calls.
            (_, _)
                if matches!(
                    name,
                    "computer-read-null"
                        | "computer-cancel-null"
                        | "computer-read-pending"
                        | "computer-cancel-pending"
                        | "computer-read-cancelled"
                        | "computer-cancel-cancelled"
                        | "computer-inbox-opt-in"
                        | "computer-inbox-without-opt-in"
                        | "link-deletion-pending-secondary"
                        | "link-deletion-pending-primary"
                        | "machine-keys-deletion-pending"
                        | "org-create-deletion-pending"
                        | "usage-limits-account-deleted"
                        | "machine-account-account-deleted"
                        | "machine-token-challenge-account-deleted"
                        | "machine-token-account-deleted"
                        | "relay-permit-challenge-account-deleted"
                        | "relay-permit-authorize-account-deleted"
                ) =>
            {
                continue
            }
            _ => panic!("unhandled account sample {name}: {path}"),
        };
        let retry = case["reply"]["headers"]["retry-after"]
            .as_str()
            .map(|value| value.parse().unwrap());
        let expected = match name {
            "person-cancel-cancelled" | "person-cancel-null" => {
                Err(DeletionError::DeletionNotFound)
            }
            "request-org-admin-required" => Err(DeletionError::OrgAdminRequired {
                orgs: vec!["01KDY02188DE1E710000000010".into()],
            }),
            "request-approval-unavailable" => {
                Err(DeletionError::ApprovalUnavailable { retry_after_s: 60 })
            }
            "request-step-up-required" => Err(DeletionError::StepUpRequired),
            "request-rate-limited" => Err(DeletionError::RateLimited {
                retry_after_s: 75355,
            }),
            "request-account-deleted" | "person-read-account-deleted" => {
                Err(DeletionError::Terminal(TerminalReason::AccountDeleted))
            }
            _ => Ok(()),
        };
        let parsed = check_status(route, status, retry, body);
        assert_eq!(parsed, expected, "{name}");
        if parsed.is_err() {
            continue;
        }
        match route {
            Route::Request => {
                let reply = parse_request(body).unwrap();
                let expected = match name {
                    "request-pending" | "request-repeat-same-attestation" => {
                        (DeletionRequestStatus::Pending, AppleRevocation::Offered)
                    }
                    "request-apple-second-call" => {
                        (DeletionRequestStatus::Pending, AppleRevocation::Ready)
                    }
                    "request-erasing" => (DeletionRequestStatus::Erasing, AppleRevocation::None),
                    "computer-deletion-request" => {
                        (DeletionRequestStatus::Pending, AppleRevocation::None)
                    }
                    _ => panic!("unhandled successful request {name}"),
                };
                assert_eq!((reply.status, reply.apple_revocation), expected, "{name}");
            }
            Route::Read => {
                let reply = parse_account_read(body).unwrap();
                let expected = match name {
                    "person-read-pending" => (Some(DeletionState::Pending), AppleRevocation::Ready),
                    "person-read-cancelled" => {
                        (Some(DeletionState::Cancelled), AppleRevocation::None)
                    }
                    "person-read-null" => (None, AppleRevocation::None),
                    _ => panic!("unhandled successful read {name}"),
                };
                assert_eq!(
                    (
                        reply.deletion.map(|view| view.state),
                        reply.apple_revocation
                    ),
                    expected,
                    "{name}"
                );
            }
            Route::Cancel => assert_eq!(
                parse_cancel(body).unwrap().state,
                DeletionState::Cancelled,
                "{name}"
            ),
            _ => unreachable!(),
        }
    }
}

#[derive(Default)]
struct NoticeHost {
    capable: bool,
    handled: std::sync::Mutex<Vec<SignedPayload>>,
}

#[async_trait::async_trait]
impl ControlHooks for NoticeHost {
    type Candidates = ();

    fn account_deletion_notices(&self) -> bool {
        self.capable
    }

    async fn apply_registry(
        &self,
        _: Option<&str>,
        _: PublicKey,
        _: RegistryUpdate,
    ) -> Result<(), ControlError> {
        unreachable!()
    }

    async fn notice(&self, _: Option<&str>, notice: SignedPayload) -> Result<bool, ControlError> {
        let acknowledge = matches!(notice, SignedPayload::AccountDeletionResolved(_));
        self.handled.lock().unwrap().push(notice);
        Ok(acknowledge)
    }

    async fn before_relay_open(&self, _: PublicKey) -> Result<(), RelayControlError> {
        unreachable!()
    }
}

#[tokio::test]
async fn account_deletion_rendezvous_vectors() {
    let vectors: Value = serde_json::from_str(RDV).unwrap();
    let mut state = SessionState::new();
    assert!(matches!(
        state.observe_server_frame(Some(1), true, b"snapshot"),
        CursorAction::Process
    ));
    state.next_seq().unwrap(); // Hello used the first outgoing sequence.
    let host = NoticeHost {
        capable: true,
        ..NoticeHost::default()
    };
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let mut socket = Box::pin(futures_util::sink::unfold(tx, |tx, message| async move {
        tx.send(message).await?;
        Ok::<_, tokio::sync::mpsc::error::SendError<Message>>(tx)
    }));
    let local_key = PublicKey::from_hex(&"02".repeat(32)).unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        if case["transport"] == "websocket" {
            let body = case["body"].as_str().unwrap();
            if name == "account_deletion_ack" {
                assert!(matches!(
                    parse_client_message(body.as_bytes()).unwrap(),
                    ClientMessage::AccountDeletionAck(_)
                ));
                let Message::Text(produced) = rx.try_recv().expect("resolved notice receipt")
                else {
                    panic!("expected text receipt")
                };
                assert_eq!(produced.as_bytes(), body.as_bytes());
                continue;
            }
            let ServerMessage::Signed(raw) = parse_server_message(body.as_bytes()).unwrap() else {
                panic!("expected signed notice {name}")
            };
            let pin = AccountSigningKeyPin {
                key_id: raw.key_id.clone(),
                ed25519_pubkey_hex: case["signing_public_key"].as_str().unwrap().into(),
            };
            let wrong_pin = AccountSigningKeyPair::from_seed(&raw.key_id, [107; 32]).pin();
            assert_ne!(wrong_pin.ed25519_pubkey_hex, pin.ed25519_pubkey_hex);
            assert!(matches!(
                authenticate_signed_payload(
                    &wrong_pin,
                    &mut state,
                    raw.clone(),
                    body.as_bytes(),
                    false,
                    parse_control_signed_payload
                ),
                Err(ControlError::BadSignature(_))
            ));
            let authenticated = authenticate_signed_payload(
                &pin,
                &mut state,
                raw,
                body.as_bytes(),
                false,
                parse_control_signed_payload,
            )
            .unwrap()
            .unwrap();
            match (&authenticated.payload, name) {
                (SignedPayload::AccountDeletionPending(n), "account_deletion_pending") => {
                    assert_eq!(n.deletion.state, DeletionState::Pending);
                    assert_eq!(
                        n.deletion.automatic_hold,
                        Some(DeletionHold::CoverageIncomplete)
                    );
                }
                (SignedPayload::AccountDeletionResolved(n), "account_deletion_resolved") => {
                    assert_eq!(n.state, "cancelled");
                    assert_eq!(n.state_version, "2");
                }
                _ => panic!("wrong notice type for {name}"),
            }
            let disabled = NoticeHost::default();
            assert!(handle_signed_payload(
                &mut socket,
                &disabled,
                local_key,
                false,
                &mut state,
                authenticated.payload.clone(),
                None,
            )
            .await
            .is_err());
            assert!(disabled.handled.lock().unwrap().is_empty());
            handle_signed_payload(
                &mut socket,
                &host,
                local_key,
                false,
                &mut state,
                authenticated.payload,
                None,
            )
            .await
            .unwrap();
            continue;
        }
        let status = case["reply"]["status"].as_u64().unwrap() as u16;
        let body = case["reply"]["body"].as_str().unwrap().as_bytes();
        match name {
            "device-read-null" | "device-read-pending" | "device-read-cancelled" => {
                check_status(Route::DeviceRead, status, None, body).unwrap();
                let expected = match name {
                    "device-read-null" => None,
                    "device-read-pending" => Some(DeletionState::Pending),
                    _ => Some(DeletionState::Cancelled),
                };
                assert_eq!(
                    parse_device_read(body).unwrap().map(|view| view.state),
                    expected
                );
            }
            "device-cancel-pending" => {
                check_status(Route::DeviceCancel, status, None, body).unwrap();
                assert_eq!(parse_cancel(body).unwrap().state, DeletionState::Cancelled);
            }
            "device-cancel-null" | "device-cancel-cancelled" => assert_eq!(
                check_status(Route::DeviceCancel, status, None, body),
                Err(DeletionError::DeletionNotFound)
            ),
            "control-connect-account-deleted" => {
                let response = tungstenite::http::Response::builder()
                    .status(status)
                    .body(Some(body.to_vec()))
                    .unwrap();
                assert!(matches!(
                    control_connect_error(tungstenite::Error::Http(response)),
                    ControlError::Terminal(TerminalReason::AccountDeleted)
                ));
            }
            "renewal-challenge-account-deleted" | "renewal-account-deleted" => {
                let reply = HttpReply {
                    status,
                    retry_after_s: None,
                    body: body.to_vec(),
                };
                assert_eq!(
                    renewal_reply_terminal(reply, name.starts_with("renewal-challenge")),
                    Some(TerminalReason::AccountDeleted)
                );
            }
            _ if name.starts_with("enroll") || name.starts_with("pair-") => {
                let registering = name.starts_with("enroll-") || name.starts_with("pair-");
                let expected = match status {
                    403 => enrollment::TerminalReason::AccountDeleted,
                    409 => enrollment::TerminalReason::AccountDeletionPending,
                    _ => panic!("unexpected enrollment fixture {name}"),
                };
                let raw = fed_core::strict_json::parse(body).unwrap();
                assert!(
                    matches!(enrollment::classify_deletion_refusal(status, &raw, registering), Some(EnrollmentError::Terminal { reason, .. }) if reason == expected),
                    "{name}"
                );
            }
            _ => panic!("unhandled rendezvous sample {name}"),
        }
    }
    assert_eq!(host.handled.lock().unwrap().len(), 2);
    assert!(
        rx.try_recv().is_err(),
        "pending notice must not be acked without approval to send its receipt"
    );
    for route in [Route::DeviceRead, Route::DeviceCancel] {
        assert_eq!(
            check_status(route, 403, None, br#"{"error":"account_deleted"}"#),
            Err(DeletionError::Terminal(TerminalReason::AccountDeleted))
        );
        assert_eq!(
            check_status(route, 426, None, b"not JSON"),
            Err(DeletionError::AppTooOld)
        );
    }
    for challenge in [true, false] {
        let reply = HttpReply {
            status: 426,
            retry_after_s: None,
            body: b"not JSON".to_vec(),
        };
        assert_eq!(
            renewal_reply_terminal(reply, challenge),
            Some(TerminalReason::AppTooOld)
        );
    }
    assert!(matches!(
        message_bytes(Message::Close(Some(CloseFrame {
            code: 4011_u16.into(),
            reason: "account_deleted".into()
        }))),
        Err(ControlError::Terminal(TerminalReason::AccountDeleted))
    ));
    assert_eq!(
        crate::map_relay_noise_error(TransportError::WsClosed { code: Some(4011) }),
        crate::RelayDialError::Terminal(TerminalReason::AccountDeleted)
    );
}

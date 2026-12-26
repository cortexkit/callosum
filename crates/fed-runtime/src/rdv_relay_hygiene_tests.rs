// Server-supplied text in relay setup failures: close reasons and unexpected
// messages are reduced to fixed names before they reach logs or the store.
use super::*;
use fed_core::rdv::{canonical_json, DecimalString, Refusal};
use tokio::net::TcpListener;
use tokio_tungstenite::{
    accept_async,
    tungstenite::protocol::{frame::coding::CloseCode, CloseFrame},
};

const PIPE_ID: &str = "01JTESTREAYZPJPE0000000000";
const SECRET: &str = "Bearer leaked-relay-secret";

fn ticket(address: std::net::SocketAddr) -> RelayGrantTicket {
    let peer = DeviceKeypair::generate().unwrap();
    crate::rdv_relay::relay_ticket_for_test(
        "test-account".to_string(),
        format!("ws://{address}"),
        true,
        RelayGrant {
            of_seq: None,
            server_seq: DecimalString::new("1").unwrap(),
            pipe_id: PIPE_ID.to_string(),
            relay_url: format!("ws://{address}/v1/pipe/{PIPE_ID}"),
            pipe_token: "dGVzdC10b2tlbg".to_string(),
            side: PipeSide::A,
            peer: peer.public().to_hex(),
            issued_at_ms: DecimalString::new("1700000000000").unwrap(),
            expires_at_ms: DecimalString::new("4102444800000").unwrap(),
        },
    )
}

/// Dials a stand-in relay that answers the upgrade with `first` and returns
/// the dial's error.
async fn dial_against(first: Message) -> RelayDialError {
    let client = DeviceKeypair::generate().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let ticket = ticket(listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = accept_async(stream).await.unwrap();
        let _ = ws.send(first).await;
        let _ = ws.next().await;
    });
    let error = match connect_relay_carrier(&client, &ticket, None).await {
        Ok(_) => panic!("relay dial unexpectedly succeeded"),
        Err(error) => error,
    };
    server.abort();
    error
}

#[tokio::test]
async fn unknown_relay_close_reason_is_not_passed_through() {
    let error = dial_against(Message::Close(Some(CloseFrame {
        code: CloseCode::Library(4003),
        reason: SECRET.into(),
    })))
    .await;
    assert_eq!(
        error,
        RelayDialError::RelayClosed {
            code: Some(4003),
            reason: Some("unrecognized".to_string()),
            stage: "challenge",
        },
        "an unknown relay close reason reached the dial error verbatim"
    );
    assert!(!error.to_string().contains("leaked-relay-secret"));
}

#[test]
fn known_relay_close_reasons_pass_through() {
    for reason in [
        "idle",
        "revoked",
        "auth_failed",
        "consumed",
        "retired",
        "peer_closed",
        "violation",
        "cap",
        "pressure",
    ] {
        assert_eq!(known_close_reason(reason), Some(reason));
    }
    assert_eq!(known_close_reason(""), None);
    assert_eq!(known_close_reason("Auth_Failed"), Some("unrecognized"));
}

#[tokio::test]
async fn unexpected_relay_message_is_reported_by_type_only() {
    let refusal = ServerMessage::Refusal(Refusal {
        server_seq: DecimalString::new("1").unwrap(),
        of_type: "relay_hello".to_string(),
        of_seq: DecimalString::new("1").unwrap(),
        code: "bad_request".to_string(),
        message: SECRET.to_string(),
        retry_after_ms: None,
    });
    let error = dial_against(Message::Text(canonical_json(&refusal).unwrap().into())).await;
    assert_eq!(
        error,
        RelayDialError::Protocol("expected relay_challenge, got refusal".to_string()),
        "an unexpected relay message must be named by its type alone"
    );
}

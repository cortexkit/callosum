use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::Value;
use tokio::{net::TcpListener, time::timeout};

use super::*;
use crate::capabilities::{
    parse_reply,
    tests::{answer_once, header},
};

/// Every exchange that the service recorded: this library sends the same bytes,
/// refuses the same names before it sends anything, and understands each answer.
#[tokio::test]
async fn device_name_put_matches_the_recorded_exchanges() {
    let exchanges: Vec<Value> = serde_json::from_str(include_str!(
        "../../../../test-vectors/device-name-put-v1/name-put-replies.json"
    ))
    .unwrap();
    assert_eq!(exchanges.len(), 13);
    for exchange in &exchanges {
        let case = exchange["name"].as_str().unwrap();
        let (request, response) = (&exchange["request"], &exchange["response"]);
        let status = u16::try_from(response["status"].as_u64().unwrap()).unwrap();
        let answer = response["body"].as_str().unwrap();
        let expected = match case {
            "success" | "same_name" => Ok(()),
            "human_account_token" => Err(DeviceNameError::AuthFailed),
            "expired_device_token" => Err(DeviceNameError::TokenExpired),
            "removed_device" => Err(DeviceNameError::Revoked),
            _ => Err(DeviceNameError::BadRequest),
        };
        assert_eq!(
            parse_reply(status, answer.as_bytes()).map_err(DeviceNameError::from),
            expected,
            "{case}"
        );

        let sent = STANDARD
            .decode(request["body_base64"].as_str().unwrap())
            .unwrap();
        let refused_here = match case {
            "empty" => Some(BadDeviceName::Empty),
            "too_long" => Some(BadDeviceName::TooLong),
            "control" | "pipe" => Some(BadDeviceName::BadCharacter),
            // This library can't make these requests.
            "surrogate" | "malformed_json" | "duplicate_member" | "target_device_member" => {
                continue
            }
            _ => None,
        };
        let body: Value = serde_json::from_slice(&sent).unwrap();
        let name = body["name"].as_str().unwrap();
        if let Some(why) = refused_here {
            assert_eq!(checked_device_name(name), Err(why), "{case}");
            continue;
        }
        let authorization = request["headers"]["authorization"].as_str().unwrap();
        let token = authorization.strip_prefix("Bearer ").unwrap();
        let (result, headers, body) = answer_once(status, "", answer, |config| async move {
            update_device_name(&config, token, name).await
        })
        .await;
        assert_eq!(result, expected, "{case}");
        assert_eq!(
            headers.lines().next(),
            Some("PUT /v1/device/name HTTP/1.1"),
            "{case}"
        );
        assert!(
            header(&headers, "authorization") == Some(authorization),
            "{case}: another bearer was sent"
        );
        assert_eq!(
            header(&headers, "content-type"),
            request["headers"]["content-type"].as_str(),
            "{case}"
        );
        assert_eq!(body, sent, "{case}");
    }
    assert!(matches!(
        DeviceNameError::Revoked.credential_error(),
        Some(ControlError::Terminal(TerminalReason::Revoked))
    ));
    assert!(matches!(
        DeviceNameError::TokenExpired.credential_error(),
        Some(ControlError::CredentialExpired)
    ));
    assert!(DeviceNameError::AuthFailed.credential_error().is_none());
}

/// The limit counts bytes of the composed form, and a name beyond it isn't sent.
#[tokio::test]
async fn device_name_is_composed_and_measured_before_it_is_sent() {
    let decomposed = "e\u{301}".repeat(32);
    let (result, _, body) = answer_once(200, "", r#"{"ok":true}"#, |config| {
        let name = decomposed.clone();
        async move { update_device_name(&config, "mock.token", &name).await }
    })
    .await;
    assert_eq!(result, Ok(()));
    assert_eq!(
        body,
        format!(r#"{{"name":"{}"}}"#, "é".repeat(32)).as_bytes()
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = RendezvousConfig {
        control_url: format!("ws://{}/v1/ws", listener.local_addr().unwrap()),
        relay_base_url: String::new(),
        allow_insecure_relay: false,
        allow_insecure_enrollment: false,
    };
    assert_eq!(
        update_device_name(&config, "mock.token", &format!("{decomposed}a")).await,
        Err(DeviceNameError::BadRequest)
    );
    assert!(timeout(Duration::from_millis(100), listener.accept())
        .await
        .is_err());
}

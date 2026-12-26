use super::*;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const GUARD: Duration = Duration::from_secs(30);
const ABSENCE: Duration = Duration::from_millis(100);

pub(crate) async fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut reader = BufReader::new(stream);
    let mut headers = String::new();
    loop {
        assert_ne!(reader.read_line(&mut headers).await.unwrap(), 0);
        if headers.ends_with("\r\n\r\n") {
            break;
        }
    }
    let len = headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .unwrap()
        .1
        .trim()
        .parse()
        .unwrap();
    let mut body = vec![0; len];
    reader.read_exact(&mut body).await.unwrap();
    (headers, body)
}

pub(crate) fn header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
}

fn config(listener: &TcpListener) -> RendezvousConfig {
    let address = listener.local_addr().unwrap();
    RendezvousConfig {
        control_url: format!("ws://{address}/v1/ws?discard=yes#fragment"),
        relay_base_url: format!("ws://{address}"),
        allow_insecure_relay: false,
        allow_insecure_enrollment: false,
    }
}

/// Answer the one request of `call`, and return its result with the headers and
/// the body that arrived.
pub(crate) async fn answer_once<T, F: std::future::Future<Output = T>>(
    status: u16,
    headers: &str,
    body: &str,
    call: impl FnOnce(RendezvousConfig) -> F,
) -> (T, String, Vec<u8>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = config(&listener);
    let server = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_request(&mut stream).await;
        let response = format!(
            "HTTP/1.1 {status} Stub\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",
            body.len(),
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        request
    };
    let (result, (headers, body)) = timeout(GUARD, async { tokio::join!(call(config), server) })
        .await
        .unwrap();
    (result, headers, body)
}

async fn reply(
    status: u16,
    headers: &str,
    body: &str,
    capabilities: &[String],
) -> (Result<(), CapabilitiesError>, String, Vec<u8>) {
    answer_once(status, headers, body, |config| async move {
        update_device_capabilities(&config, "mock.Device-Token", capabilities).await
    })
    .await
}

#[tokio::test]
async fn capabilities_put_sends_the_exact_replacement() {
    for (capabilities, expected) in [
        (
            vec!["account-deletion-v1".into(), "future-route-v2".into()],
            r#"{"capabilities":["account-deletion-v1","future-route-v2"]}"#,
        ),
        (vec![], r#"{"capabilities":[]}"#),
    ] {
        let (result, headers, body) = reply(200, "", r#"{"ok":true}"#, &capabilities).await;
        assert_eq!(result, Ok(()));
        assert_eq!(
            headers.lines().next(),
            Some("PUT /v1/device/capabilities HTTP/1.1")
        );
        let header = |name| header(&headers, name);
        assert_eq!(header("authorization"), Some("Bearer mock.Device-Token"));
        assert_eq!(header("content-type"), Some("application/json"));
        assert_eq!(body, expected.as_bytes());
    }
}

#[tokio::test]
async fn capabilities_put_maps_wire_replies() {
    use CapabilitiesError::*;

    for (status, payload, expected) in [
        (200, r#"{"ok":true}"#, Ok(())),
        (
            400,
            r#"{"error":"bad_request","message":"revoked"}"#,
            Err(BadRequest),
        ),
        (
            401,
            r#"{"error":"auth_failed","message":"revoked"}"#,
            Err(AuthFailed),
        ),
        (
            401,
            r#"{"error":"revoked","message":"anything"}"#,
            Err(Revoked),
        ),
        (
            401,
            r#"{"error":"device_token_expired"}"#,
            Err(TokenExpired),
        ),
        (404, r#"{"error":"not_found"}"#, Err(NotSupported)),
        (
            500,
            r#"{"error":"internal","message":"internal"}"#,
            Err(Internal),
        ),
        (
            401,
            r#"{"error":"unknown","message":"revoked"}"#,
            Err(Transport),
        ),
        (
            403,
            r#"{"error":"revoked","message":"revoked"}"#,
            Err(Transport),
        ),
        (401, r#"{"error":"revoked"}"#, Err(Transport)),
        (404, "not found", Err(Transport)),
        (200, r#"{"ok":false}"#, Err(Transport)),
    ] {
        let (result, _, _) = reply(status, "", payload, &[]).await;
        assert_eq!(result, expected, "HTTP {status}, body {payload}");
    }
    assert!(matches!(
        Revoked.credential_error(),
        Some(ControlError::Terminal(TerminalReason::Revoked))
    ));
    assert!(matches!(
        TokenExpired.credential_error(),
        Some(ControlError::CredentialExpired)
    ));
    assert!(AuthFailed.credential_error().is_none());
}

#[tokio::test]
async fn capabilities_put_refuses_invalid_lists_before_sending() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = config(&listener);
    for capabilities in [
        vec!["z", "a"],
        vec!["a", "a"],
        vec!["a", "b", "c", "d", "e", "f", "g", "h", "i"],
        vec!["fed_serve"],
    ] {
        let capabilities = capabilities
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert_eq!(
            timeout(
                GUARD,
                update_device_capabilities(&config, "mock.device-token", &capabilities)
            )
            .await
            .unwrap(),
            Err(CapabilitiesError::BadRequest)
        );
    }
    assert!(timeout(ABSENCE, listener.accept()).await.is_err());
}

#[tokio::test]
async fn capabilities_put_does_not_follow_redirects() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let location = format!(
        "Location: http://{}/redirected\r\n",
        target.local_addr().unwrap()
    );
    let (result, _, _) = reply(307, &location, "", &[]).await;
    assert_eq!(result, Err(CapabilitiesError::Transport));
    assert!(timeout(ABSENCE, target.accept()).await.is_err());
}

#[test]
fn capabilities_url_maps_wss_and_limits_plain_ws_to_loopback() {
    for (control, expected) in [
        (
            "wss://rdv.example:8443/v1/ws",
            "https://rdv.example:8443/v1/device/capabilities",
        ),
        (
            "ws://localhost/v1/ws",
            "http://localhost/v1/device/capabilities",
        ),
        (
            "ws://[::1]:8080/v1/ws",
            "http://[::1]:8080/v1/device/capabilities",
        ),
    ] {
        assert_eq!(capabilities_url(control).unwrap().as_str(), expected);
    }
    assert_eq!(
        capabilities_url("ws://rdv.example/v1/ws"),
        Err(CapabilitiesError::Transport)
    );
}

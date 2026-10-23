// Included into `rdv_renew::tests` as the `hygiene` submodule.
//
// Server delays on any retryable reply, which refusals stop renewal, how
// warnings are deduplicated, which transport failures are told apart, the
// token decoder shared with rendezvous control, and a daemon whose HTTP client
// cannot be built.
use super::*;

/// Runs one forced check against `reply` at the challenge step and returns
/// the delay renewal chose before its next attempt.
async fn delay_after(reply: HttpReply) -> Duration {
    let h = Harness::new(-1);
    h.http.push(Ok(reply));
    let start = Instant::now();
    let CheckOutcome::RetryAt(deadline) = h.renewal.check(true).await else {
        panic!("a retryable reply must schedule a retry")
    };
    assert_eq!(h.http.count(), 1);
    deadline - start
}

fn raw(status: u16, retry_after_s: Option<u64>, body: &[u8]) -> HttpReply {
    HttpReply {
        status,
        retry_after_s,
        body: body.to_vec(),
    }
}

#[tokio::test(start_paused = true)]
async fn retry_after_header_is_honoured_whatever_the_refusal_body() {
    let ten_minutes = Duration::from_secs(600);
    for (label, reply) in [
        (
            "429 with an HTML body",
            raw(429, Some(600), b"<html>Too Many Requests</html>"),
        ),
        ("503 with an empty body", raw(503, Some(600), b"")),
        (
            "503 with an unknown refusal code",
            raw(503, Some(600), br#"{"error":"maintenance"}"#),
        ),
        (
            "500 with a refusal object",
            raw(500, Some(600), br#"{"error":"internal","retry_after_s":5}"#),
        ),
    ] {
        assert_eq!(
            delay_after(reply).await,
            ten_minutes,
            "Retry-After header ignored for {label}"
        );
    }
    assert_eq!(
        delay_after(raw(
            500,
            None,
            br#"{"error":"internal","retry_after_s":90}"#
        ))
        .await,
        Duration::from_secs(90),
        "an unknown refusal's retry_after_s must be honoured when no header is sent"
    );
    assert_eq!(
        delay_after(raw(502, None, b"<html>bad gateway</html>")).await,
        INITIAL_BACKOFF,
        "without any server delay the backoff applies"
    );
}

#[tokio::test(start_paused = true)]
async fn signature_invalid_from_the_challenge_endpoint_is_retried() {
    let h = Harness::new(-1);
    h.http.push(Ok(reply(
        401,
        serde_json::json!({"error": "signature_invalid"}),
    )));
    let start = Instant::now();
    assert_eq!(
        h.renewal.check(true).await,
        CheckOutcome::RetryAt(start + INITIAL_BACKOFF),
        "signature_invalid at the challenge step stopped renewal for good"
    );
    assert_eq!(h.http.count(), 1);
    tokio::time::advance(INITIAL_BACKOFF).await;
    let replacement = h.success();
    assert_eq!(h.renewal.check(true).await, CheckOutcome::Usable);
    assert_eq!(load_credential(&h.path).unwrap().device_token, replacement);
}

#[tokio::test(start_paused = true)]
async fn a_warning_returns_after_a_successful_renewal() {
    let mark = crate::rdv_control::install_test_logger();
    let mut h = Harness::new(-1);
    h.http.push(Err(TransportFailure::Connect));
    let CheckOutcome::RetryAt(deadline) = h.renewal.check(true).await else {
        panic!("retry expected")
    };
    tokio::time::advance(deadline - Instant::now()).await;
    h.success();
    assert_eq!(h.renewal.check(true).await, CheckOutcome::Usable);
    // Later the credential again needs renewal and the same failure recurs.
    h.original.device_token = token(&h.keypair, NOW - 1);
    write_credential(&h.path, &h.original).unwrap();
    h.http.push(Err(TransportFailure::Connect));
    assert!(matches!(
        h.renewal.check(true).await,
        CheckOutcome::RetryAt(_)
    ));
    let warns = retry_logs(&h, mark)
        .into_iter()
        .filter(|(level, line)| {
            *level == tracing::Level::WARN && line.contains("reason=challenge.transport ")
        })
        .count();
    assert_eq!(
        warns, 2,
        "a reason seen before a successful renewal was not warned again"
    );
}

#[tokio::test(start_paused = true)]
async fn transport_failures_are_reported_by_kind() {
    let mark = crate::rdv_control::install_test_logger();
    let h = Harness::new(-1);
    for failure in [TransportFailure::Timeout, TransportFailure::Connect] {
        h.http.push(Err(failure));
        let CheckOutcome::RetryAt(deadline) = h.renewal.check(true).await else {
            panic!("retry expected")
        };
        tokio::time::advance(deadline - Instant::now()).await;
    }
    let warns: Vec<_> = retry_logs(&h, mark)
        .into_iter()
        .filter(|(level, _)| *level == tracing::Level::WARN)
        .map(|(_, line)| line)
        .collect();
    assert_eq!(
        warns.len(),
        2,
        "different transport failures must warn separately: {warns:?}"
    );
    assert!(
        warns[0].contains("transport=Some(Timeout)"),
        "transport kind missing from the retry warning: {}",
        warns[0]
    );
    assert!(warns[1].contains("transport=Some(Connect)"), "{}", warns[1]);
}

fn native(timeout: Duration) -> NativeHttp {
    NativeHttp(
        reqwest::Client::builder()
            .no_proxy()
            .timeout(timeout)
            .build()
            .unwrap(),
    )
}

#[tokio::test]
async fn native_http_classifies_transport_failures() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_address = closed.local_addr().unwrap();
    drop(closed);
    let refused = native(Duration::from_secs(10))
        .post(&format!("http://{closed_address}/renew"), "bearer", None)
        .await;
    assert!(
        matches!(refused, Err(TransportFailure::Connect)),
        "a refused connection must read as Connect, got {:?}",
        refused.err()
    );

    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_address = silent.local_addr().unwrap();
    let hold = tokio::spawn(async move {
        let (socket, _) = silent.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
        drop(socket);
    });
    let timed_out = native(Duration::from_millis(200))
        .post(&format!("http://{silent_address}/renew"), "bearer", None)
        .await;
    hold.abort();
    assert!(
        matches!(timed_out, Err(TransportFailure::Timeout)),
        "an unanswered request must read as Timeout, got {:?}",
        timed_out.err()
    );

    let large = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let large_address = large.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = large.accept().await.unwrap();
        let mut request = [0u8; 4096];
        let _ = socket.read(&mut request).await.unwrap();
        let body = vec![b'x'; MAX_REPLY_BODY + 1];
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        socket.write_all(head.as_bytes()).await.unwrap();
        let _ = socket.write_all(&body).await;
    });
    let oversized = native(Duration::from_secs(10))
        .post(&format!("http://{large_address}/renew"), "bearer", None)
        .await;
    server.await.unwrap();
    assert!(
        matches!(oversized, Err(TransportFailure::BodyTooLarge)),
        "a reply over the body limit must read as BodyTooLarge, got {:?}",
        oversized.err()
    );
}

/// A token with the harness's claims and the given `token_version`, with
/// `extra` spliced verbatim into the claims object and `seal` appended to the
/// encoded body.
fn custom_token(h: &Harness, version: &str, extra: &str, seal: &str) -> String {
    let body = format!(
        r#"{{"account_id":"{ACCOUNT}","x25519_pubkey_hex":"{}","token_id":"{TOKEN_ID}","token_version":"{version}","expires_at_ms":"{}"{extra}}}"#,
        h.keypair.public().to_hex(),
        NOW - 1,
    );
    format!("{}{seal}", URL_SAFE_NO_PAD.encode(body))
}

#[tokio::test(start_paused = true)]
async fn token_version_with_a_pipe_renews() {
    let mut h = Harness::new(-1);
    h.original.device_token = custom_token(&h, "7|8", "", ".seal");
    write_credential(&h.path, &h.original).unwrap();
    let replacement = changed_token(
        &token(&h.keypair, NOW + 90 * DAY_MS),
        "token_version",
        "7|8".into(),
    );
    h.http.push(Ok(challenge()));
    h.http.push(Ok(reply(
        200,
        serde_json::json!({"device_token": replacement, "token_expires_at_ms": (NOW + 90 * DAY_MS).to_string()}),
    )));
    assert_eq!(
        h.renewal.check(true).await,
        CheckOutcome::Usable,
        "a token_version containing a pipe was refused"
    );
    assert_eq!(load_credential(&h.path).unwrap().device_token, replacement);
}

#[tokio::test]
async fn renewal_and_control_read_device_tokens_alike() {
    let h = Harness::new(-1);
    for (label, token, readable) in [
        ("well-formed", custom_token(&h, "1", "", ".seal"), true),
        (
            "pipe in token_version",
            custom_token(&h, "1|2", "", ".seal"),
            true,
        ),
        ("empty seal", custom_token(&h, "1", "", "."), false),
        ("two seals", custom_token(&h, "1", "", ".seal.more"), false),
        (
            "duplicate member",
            custom_token(&h, "1", r#","extra":1,"extra":2"#, ".seal"),
            false,
        ),
    ] {
        assert_eq!(
            crate::rdv_control::decode_device_token_account_id(&token).is_ok(),
            readable,
            "control and renewal disagree on a {label} token"
        );
        assert_eq!(
            claims(&token).is_ok(),
            readable,
            "renewal misread a {label} token"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn renewal_without_an_http_client_stops_instead_of_panicking() {
    let mark = crate::rdv_control::install_test_logger();
    let mut h = Harness::new(-1);
    h.renewal = isolated_renewal(Renewal::with_client(
        h.path.clone(),
        "wss://rdv.example/v1/ws",
        Arc::clone(&h.keypair),
        Err::<reqwest::Client, _>("no TLS backend"),
    ));
    assert_eq!(
        h.renewal.check(true).await,
        CheckOutcome::Terminal,
        "renewal without an HTTP client must stop as a local terminal state"
    );
    tokio::time::advance(MAX_BACKOFF * 2).await;
    assert_eq!(h.renewal.check(true).await, CheckOutcome::Terminal);
    let errors = retry_logs(&h, mark)
        .into_iter()
        .filter(|(level, line)| {
            *level == tracing::Level::ERROR && line.contains("reason=http_client.build;")
        })
        .count();
    assert_eq!(errors, 1, "one ERROR must name the missing HTTP client");

    let built = Renewal::with_client(
        h.path.clone(),
        "wss://rdv.example/v1/ws",
        Arc::clone(&h.keypair),
        Ok::<_, ()>(reqwest::Client::new()),
    );
    assert_eq!(
        built.base.as_ref().ok().map(String::as_str),
        Some("https://rdv.example/v1/device/token/renew")
    );
}

// Included into `rdv_control::tests` as the `credential_clock` submodule.
//
// rdv-wire.md: devices never make TTL or trust decisions on local wall-clock
// time. The control client dials with whatever token it holds and lets the
// service's 401 or 4003 device_token_expired start renewal. Refusals that
// retrying cannot fix are counted towards the `refused` health state instead
// of reading as network loss.
use super::*;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;

fn real_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn write_token(config: &fed_core::profile::RendezvousConfig, token: String) {
    let mut credential = load_credential(&config.device_token_path).unwrap();
    credential.device_token = token;
    write_credential(&config.device_token_path, &credential).unwrap();
}

/// Feeds `error` to a fresh tracker until the deterministic threshold and
/// checks health reads `unreachable` before it and `refused` at it.
fn assert_counts_towards_refused(error: &ControlError, label: &str) {
    let health = crate::runtime::HealthState::default();
    let mut tracker = ConsecutiveDeterministicRefusal::default();
    for attempt in 1..DETERMINISTIC_REFUSAL_THRESHOLD {
        assert!(
            !record_control_failure_health(&mut tracker, &health, error),
            "{label}: attempt {attempt} is not yet persistent"
        );
        assert_eq!(health.snapshot()["rendezvous"], "unreachable", "{label}");
    }
    assert!(
        record_control_failure_health(&mut tracker, &health, error),
        "{label}: repeated identical refusals must be deterministic"
    );
    assert_eq!(
        health.snapshot()["rendezvous"],
        "refused",
        "{label}: a refusal retrying cannot fix is not network loss"
    );
}

#[tokio::test]
async fn locally_expired_credential_still_dials() {
    // Expiry 1 ms after the epoch: expired by any device clock. Only the
    // service may say so; the client must still dial.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (root, shared, runtime) =
        test_runtime_with_control("local-expiry-dials", listener.local_addr().unwrap());
    let key = AccountSigningKeyPair::from_seed("account-test", [8; 32]);
    let config = control_test_config(&root, &shared, &key, listener.local_addr().unwrap());
    let body = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({
            "account_id": "account-test", "x25519_pubkey_hex": shared.keypair.public().to_hex(),
            "token_id": "expired", "token_version": "1", "expires_at_ms": "1",
        }))
        .unwrap(),
    );
    write_token(&config, format!("{body}.sig"));
    let (_relay, mut relay_requests) = crate::rdv_relay::relay_control_channel();
    let (_sender, mut updates) = watch::channel(CandidateSet::empty());
    tokio::select! {
        result = run_control_session(Arc::clone(&shared), Arc::clone(&runtime), &config, &mut relay_requests, &mut updates) => {
            panic!("a locally expired credential must still dial; got {result:?}")
        }
        accepted = listener.accept() => { accepted.unwrap(); }
    }
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

struct RealClock;
impl crate::rdv_renew::RenewalClock for RealClock {
    fn now_ms(&self) -> u64 {
        real_now_ms()
    }
}

#[tokio::test]
async fn credential_expired_recovery_waits_reconnect_backoff_before_redialing() {
    use crate::rdv_renew::tests::{reply, token, FakeHttp};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (root, shared, runtime) =
        test_runtime_with_control("expiry-backoff", listener.local_addr().unwrap());
    let key = AccountSigningKeyPair::from_seed("account-test", [13; 32]);
    let config = control_test_config(&root, &shared, &key, listener.local_addr().unwrap());
    // Sixty days left: the renewal timer leaves it alone, so only recovery
    // contacts the fake renewal service.
    let current_expiry = real_now_ms() + 60 * 86_400_000;
    write_token(&config, token(&shared.keypair, current_expiry));
    let renewed_expiry = current_expiry + 30 * 86_400_000;
    let http = Arc::new(FakeHttp::new());
    http.push(Ok(reply(
        200,
        serde_json::json!({"challenge_id": "01ARZ3NDEKTSV4RRFFQ69G5FAX",
            "nonce": "A".repeat(43), "expires_at_ms": real_now_ms().to_string()}),
    )));
    http.push(Ok(reply(
        200,
        serde_json::json!({"device_token": token(&shared.keypair, renewed_expiry),
            "token_expires_at_ms": renewed_expiry.to_string()}),
    )));
    let renewal = Arc::new(Renewal::new(
        config.device_token_path.clone(),
        &config.control_url,
        Arc::clone(&shared.keypair),
        http.clone(),
        Arc::new(RealClock),
    ));
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = accept_hdr_async(stream, negotiate_rdv_subprotocol)
            .await
            .unwrap();
        ws.send(Message::Close(Some(CloseFrame {
            code: CloseCode::from(4003),
            reason: "device_token_expired".into(),
        })))
        .await
        .unwrap();
        let refused_at = std::time::Instant::now();
        let (_second, _) = listener.accept().await.unwrap();
        refused_at.elapsed()
    });
    let (_relay, relay_requests) = crate::rdv_relay::relay_control_channel();
    let (_sender, updates) = watch::channel(CandidateSet::empty());
    let task = spawn_control_client_with_renewal(
        Arc::clone(&shared),
        runtime,
        relay_requests,
        updates,
        renewal,
    )
    .unwrap();
    let gap = timeout(Duration::from_secs(20), server)
        .await
        .expect("recovery must redial after renewing")
        .unwrap();
    assert_eq!(http.count(), 2, "the service's 4003 must drive a renewal");
    // The first reconnect waits CONTROL_BACKOFF_INITIAL with +/-20% jitter.
    assert!(
        gap >= CONTROL_BACKOFF_INITIAL.mul_f64(0.7),
        "a renewed credential must redial after the reconnect backoff, not at once; redialed after {gap:?}"
    );
    shared.shutdown.cancel();
    timeout(Duration::from_secs(10), task)
        .await
        .expect("control client must observe shutdown")
        .unwrap();
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn service_refusals_count_towards_refused_health() {
    for (code, reason) in [(4001, "revoked"), (4003, "auth_failed")] {
        let error = message_bytes(Message::Close(Some(CloseFrame {
            code: CloseCode::from(code),
            reason: reason.into(),
        })))
        .unwrap_err();
        assert!(
            matches!(error, ControlError::ServerRefused(_)),
            "close {code} {reason}: {error:?}"
        );
        assert_counts_towards_refused(&error, &format!("close {code}"));
    }
    for (status, body) in [
        (401, serde_json::json!({"error":"revoked"})),
        (403, serde_json::json!({"error":"forbidden"})),
        (426, serde_json::json!({"supported":["rdv-v2"]})),
    ] {
        let response = tokio_tungstenite::tungstenite::http::Response::builder()
            .status(status)
            .body(Some(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let error = control_connect_error(tokio_tungstenite::tungstenite::Error::Http(response));
        assert!(
            matches!(error, ControlError::ServerRefused(_)),
            "HTTP {status}: {error:?}"
        );
        assert_counts_towards_refused(&error, &format!("HTTP {status}"));
    }
    // Positive control: closes that are not refusals stay transient.
    for code in [4002, 1000] {
        let error = message_bytes(Message::Close(Some(CloseFrame {
            code: CloseCode::from(code),
            reason: "".into(),
        })))
        .unwrap_err();
        assert!(
            matches!(error, ControlError::Protocol(_)),
            "close {code}: {error:?}"
        );
    }
}

#[tokio::test]
async fn unusable_local_credential_counts_towards_refused_health() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (root, shared, runtime) =
        test_runtime_with_control("local-credential-refused", listener.local_addr().unwrap());
    let key = AccountSigningKeyPair::from_seed("account-test", [14; 32]);
    let config = control_test_config(&root, &shared, &key, listener.local_addr().unwrap());
    let (_relay, mut relay_requests) = crate::rdv_relay::relay_control_channel();
    let (_sender, mut updates) = watch::channel(CandidateSet::empty());
    for case in ["malformed token", "missing file"] {
        if case == "missing file" {
            std::fs::remove_file(&config.device_token_path).unwrap();
        } else {
            write_token(&config, "not-a-token".into());
        }
        let error = run_control_session(
            Arc::clone(&shared),
            Arc::clone(&runtime),
            &config,
            &mut relay_requests,
            &mut updates,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, ControlError::LocalCredential(_)),
            "{case}: {error:?}"
        );
        assert_counts_towards_refused(&error, case);
    }
    assert!(
        listener.accept().now_or_never().is_none(),
        "an unusable credential is refused before dialing"
    );
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn bad_frame_signature_counts_towards_refused_health() {
    let key = AccountSigningKeyPair::from_seed("account-test", [15; 32]);
    let pin = key.pin();
    let payload = serde_json::json!({"type": "registry_snapshot", "server_seq": "1"});
    let first = verify_signed_payload(&pin, &pin.key_id, &payload, &"00".repeat(64)).unwrap_err();
    let second = verify_signed_payload(&pin, &pin.key_id, &payload, &"11".repeat(64)).unwrap_err();
    for error in [&first, &second] {
        assert!(matches!(error, ControlError::BadSignature(_)), "{error:?}");
    }
    // Different verification detail is still the same refusal.
    let health = crate::runtime::HealthState::default();
    let mut tracker = ConsecutiveDeterministicRefusal::default();
    assert!(!record_control_failure_health(
        &mut tracker,
        &health,
        &first
    ));
    assert!(!record_control_failure_health(
        &mut tracker,
        &health,
        &second
    ));
    assert!(record_control_failure_health(&mut tracker, &health, &first));
    assert_eq!(health.snapshot()["rendezvous"], "refused");
    assert_counts_towards_refused(&first, "bad signature");
}

fn temporary_files(root: &std::path::Path) -> Vec<String> {
    fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains("tmp-fed-rdv"))
        .collect()
}

#[test]
fn failed_credential_write_leaves_no_temporary_file() {
    let root = std::env::temp_dir().join(format!("rdv-temp-{}", rand::rng().random::<u64>()));
    fs::create_dir_all(&root).unwrap();
    let credential = RendezvousCredential {
        device_token: "bearer-secret".into(),
        account_signing_key: AccountSigningKeyPin {
            key_id: "key".into(),
            ed25519_pubkey_hex: "ab".repeat(32),
        },
        device_joined: Vec::new(),
        acked_device_fingerprints: Vec::new(),
        tombstones: Vec::new(),
    };
    // Failure before any secret byte is written.
    let path = root.join("credential.json");
    let refused = write_credential_locked_with(&path, &credential, |_| {
        Err("injected protection failure".into())
    });
    assert_eq!(refused.unwrap_err(), "injected protection failure");
    assert_eq!(temporary_files(&root), Vec::<String>::new());
    // Failure after the bearer token is written: the rename target is a
    // non-empty directory, which a file cannot replace.
    let blocked = root.join("blocked.json");
    fs::create_dir_all(blocked.join("occupied")).unwrap();
    let error = write_credential_locked_with(&blocked, &credential, |_| Ok(())).unwrap_err();
    assert!(error.starts_with("could not replace"), "{error}");
    assert_eq!(
        temporary_files(&root),
        Vec::<String>::new(),
        "a temporary file holding the bearer token must not survive a failed write"
    );
    fs::remove_dir_all(root).unwrap();
}

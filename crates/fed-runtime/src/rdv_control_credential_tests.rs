// Included into `rdv_control::tests` as the `credential_clock` submodule.
//
// rdv-wire.md: devices never make TTL or trust decisions on local wall-clock
// time. The control client dials with whatever token it holds and lets the
// service's 401 or 4003 device_token_expired start renewal. Refusals that
// retrying cannot fix are counted towards the `refused` health state instead
// of reading as network loss.
use super::*;
use cortexkit_fed_client::OlderSide;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;

fn real_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn write_token(shared: &Shared, token: String) {
    let mut credential = shared.secrets().unwrap().credential().unwrap();
    credential.device_token = token;
    shared
        .secrets()
        .unwrap()
        .replace_for_test(credential)
        .unwrap();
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
    write_token(&shared, format!("{body}.sig"));
    shared.health.set_rendezvous_credential_error(true);
    let (_relay, mut relay_requests) = crate::rdv_relay::relay_control_channel();
    let (_sender, mut updates) = watch::channel(CandidateSet::empty());
    tokio::select! {
        result = run_control_session(Arc::clone(&shared), Arc::clone(&runtime), &config, &mut relay_requests, &mut updates) => {
            panic!("a locally expired credential must still dial; got {result:?}")
        }
        accepted = listener.accept() => { accepted.unwrap(); }
    }
    assert!(
        shared.health.snapshot()["rendezvous_credential_error"].is_null(),
        "a usable local credential clears the repair diagnostic before dialing"
    );
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

struct RealClock;
impl crate::rdv_renew::RenewalClock for RealClock {
    fn now_ms(&self) -> u64 {
        real_now_ms()
    }
}

fn approval_pending(device: &DeviceKeypair) -> crate::rdv_pending::PendingEnrollment {
    use fed_core::rdv::approval_wire::{fingerprint_code, EnrollmentSuccess};
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../test-vectors/device-approval/responses.json"
    ))
    .unwrap();
    let EnrollmentSuccess::Pending { mut enrollment, .. } =
        serde_json::from_value(vectors["pending"].clone()).unwrap()
    else {
        panic!()
    };
    let x = device.public().to_hex();
    let ed = device.require_cloud_signing_key().unwrap().public_key_hex();
    enrollment.device_id = x.clone();
    enrollment.ed25519_pubkey_hex = ed.clone();
    enrollment.x25519_pubkey_hex = Some(x.clone());
    enrollment.fingerprint = fingerprint_code("rendezvous", &x, &ed, Some(&x)).unwrap().0;
    crate::rdv_pending::PendingEnrollment {
        enrollment: *enrollment,
        enrollment_token: "pending-secret".into(),
        enrollment_token_issued_at_ms: None,
        control_url: "https://rdv.example/".into(),
        push_seal_pubkey_hex: Some(x),
        join: false,
        add_computer_pin: None,
    }
}

#[tokio::test]
async fn control_waits_for_an_unreadable_pending_journal_before_dialing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (root, shared, runtime) = test_runtime_with_control("pending-read-error", addr);
    let key = AccountSigningKeyPair::from_seed("account-test", [18; 32]);
    let config = control_test_config(&root, &shared, &key, addr);
    write_token(
        &shared,
        crate::rdv_renew::tests::token(&shared.keypair, real_now_ms() + 60 * 86_400_000),
    );
    let pending_path = crate::rdv_pending::pending_path(&root.join("device-token.json"));
    std::fs::create_dir(&pending_path).unwrap();
    assert!(
        crate::rdv_pending::waiting_for_approval(&shared.secrets().unwrap(), &shared.keypair)
            .is_err()
    );
    let renewal = Arc::new(crate::rdv_renew::with_transport(
        shared.secrets().unwrap(),
        &config.control_url,
        Arc::new(crate::rdv_renew::tests::FakeHttp::new()),
        Arc::new(RealClock),
    ));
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
    assert!(
        timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err(),
        "control must not dial when it cannot read the pending journal"
    );
    std::fs::remove_dir(&pending_path).unwrap();
    drop(
        timeout(Duration::from_secs(30), listener.accept())
            .await
            .unwrap()
            .unwrap(),
    );
    shared.shutdown.cancel();
    task.await.unwrap();
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

/// A saved request that can't be read may own this computer's keys, so the account connection
/// waits. Health says why and what to do, and the connection comes up when the person did it.
#[tokio::test]
async fn control_waits_until_an_unreadable_request_is_cancelled() {
    use cortexkit_fed_client::enrollment::EnrollmentStore;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (root, shared, runtime) = test_runtime_with_control("pending-unreadable", addr);
    let key = AccountSigningKeyPair::from_seed("account-test", [18; 32]);
    let config = control_test_config(&root, &shared, &key, addr);
    write_token(
        &shared,
        crate::rdv_renew::tests::token(&shared.keypair, real_now_ms() + 60 * 86_400_000),
    );
    let secrets = shared.secrets().unwrap();
    secrets.write_pending(br#"{"format":2}"#).unwrap();
    let renewal = Arc::new(crate::rdv_renew::with_transport(
        secrets.clone(),
        &config.control_url,
        Arc::new(crate::rdv_renew::tests::FakeHttp::new()),
        Arc::new(RealClock),
    ));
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
    assert!(
        timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err(),
        "control must not dial while the saved request can't be read"
    );
    let (_, summary, metrics, _) = shared.health.report_async().await;
    assert_eq!(
        summary.as_deref(),
        Some("This computer's saved request to join an account can't be read; run ck callosum join cancel")
    );
    assert_ne!(metrics["rendezvous"], "waiting_for_approval");

    secrets.delete_pending().unwrap();
    drop(
        timeout(Duration::from_secs(30), listener.accept())
            .await
            .unwrap()
            .unwrap(),
    );
    let (_, summary, _, _) = shared.health.report_async().await;
    assert!(!summary.unwrap_or_default().contains("can't be read"));
    shared.shutdown.cancel();
    task.await.unwrap();
    drop((secrets, shared));
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn pending_enrollment_waits_without_control_or_renewal_and_resumes_after_install() {
    use crate::rdv_pending;
    use crate::rdv_renew::tests::{token, FakeHttp};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (root, shared, runtime) =
        test_runtime_with_control("pending-approval", listener.local_addr().unwrap());
    let key = AccountSigningKeyPair::from_seed("account-test", [18; 32]);
    let config = control_test_config(&root, &shared, &key, listener.local_addr().unwrap());
    write_token(
        &shared,
        token(&shared.keypair, real_now_ms() + 60 * 86_400_000),
    );
    let credential = shared.secrets().unwrap().credential().unwrap();
    std::fs::remove_file(root.join("device-token.json")).unwrap();
    rdv_pending::save(
        &root.join("device-token.json"),
        &approval_pending(&shared.keypair),
    )
    .unwrap();
    assert!(
        rdv_pending::waiting_for_fixture(&root.join("device-token.json"), &shared.keypair).unwrap()
    );
    let other = DeviceKeypair::generate().unwrap();
    let mut old_credential = credential.clone();
    old_credential.device_token = token(&other, real_now_ms() + 60 * 86_400_000);
    shared
        .secrets()
        .unwrap()
        .replace_for_test(old_credential.clone())
        .unwrap();
    let http = Arc::new(FakeHttp::new());
    let renewal = Arc::new(crate::rdv_renew::with_transport(
        shared.secrets().unwrap(),
        &config.control_url,
        http.clone(),
        Arc::new(RealClock),
    ));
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
    timeout(Duration::from_secs(30), async {
        while shared.health.snapshot()["rendezvous"] != "waiting_for_approval" {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("pending enrollment must have waiting health, not a credential error");
    assert!(
        listener.accept().now_or_never().is_none(),
        "pending computer must never dial control"
    );
    assert_eq!(
        http.count(),
        0,
        "pending enrollment must not attempt device-token renewal"
    );
    assert_eq!(shared.health.status(), (false, false));
    assert_eq!(
        shared.secrets().unwrap().credential().unwrap().device_token,
        old_credential.device_token,
        "waiting must leave an old credential untouched"
    );
    shared
        .secrets()
        .unwrap()
        .replace_for_test(credential)
        .unwrap();
    cortexkit_fed_client::enrollment::EnrollmentStore::delete_pending(
        shared.secrets().unwrap().as_ref(),
    )
    .unwrap();
    let (stream, _) = timeout(Duration::from_secs(10), listener.accept())
        .await
        .expect("credential installation must resume ordinary control dialing")
        .unwrap();
    drop(stream);
    // A hard abort cannot join an already started spawn_blocking closure,
    // which can still hold the store open when the folder is removed.
    shared.shutdown.cancel();
    timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn stale_pending_companion_key_is_ignored_for_active_credential() {
    use crate::rdv_pending;
    use crate::rdv_renew::tests::{token, FakeHttp};
    use fed_core::rdv::approval_wire::fingerprint_code;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (root, shared, runtime) =
        test_runtime_with_control("stale-pending-approval", listener.local_addr().unwrap());
    let key = AccountSigningKeyPair::from_seed("account-test", [19; 32]);
    let config = control_test_config(&root, &shared, &key, listener.local_addr().unwrap());
    write_token(
        &shared,
        token(&shared.keypair, real_now_ms() + 60 * 86_400_000),
    );
    let active = shared.secrets().unwrap().credential().unwrap();
    let mut pending = approval_pending(&shared.keypair);
    let other = DeviceKeypair::generate().unwrap();
    pending.enrollment.ed25519_pubkey_hex =
        other.require_cloud_signing_key().unwrap().public_key_hex();
    pending.enrollment.fingerprint = fingerprint_code(
        "rendezvous",
        &pending.enrollment.device_id,
        &pending.enrollment.ed25519_pubkey_hex,
        pending.enrollment.x25519_pubkey_hex.as_deref(),
    )
    .unwrap()
    .0;
    rdv_pending::save(&root.join("device-token.json"), &pending).unwrap();
    let mark = install_test_logger();
    for _ in 0..2 {
        assert!(
            !rdv_pending::waiting_for_fixture(&root.join("device-token.json"), &shared.keypair)
                .unwrap(),
            "a stale companion-key sidecar must not disable this active computer"
        );
    }
    let http = Arc::new(FakeHttp::new());
    let renewal = Arc::new(crate::rdv_renew::with_transport(
        shared.secrets().unwrap(),
        &config.control_url,
        http.clone(),
        Arc::new(RealClock),
    ));
    let (_relay, requests) = crate::rdv_relay::relay_control_channel();
    let (_sender, updates) = watch::channel(CandidateSet::empty());
    let task =
        spawn_control_client_with_renewal(Arc::clone(&shared), runtime, requests, updates, renewal)
            .unwrap();
    let (stream, _) = timeout(Duration::from_secs(30), listener.accept())
        .await
        .expect("a stale sidecar must leave ordinary active-credential control usable")
        .unwrap();
    drop(stream);
    // A hard abort cannot join an already started spawn_blocking closure.
    shared.shutdown.cancel();
    timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    let warnings = test_records_since(mark)
        .into_iter()
        .filter(|r| {
            r.target == "rdv-enrollment"
                && r.level == tracing::Level::WARN
                && r.message.contains(&shared.keypair.public().fingerprint())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        warnings.len(),
        1,
        "the same mismatched sidecar must warn once"
    );
    assert!(warnings[0].message.contains("keys do not match"));
    assert_eq!(
        shared.secrets().unwrap().credential().unwrap().device_token,
        active.device_token
    );
    drop(shared);
    std::fs::remove_dir_all(root).ok();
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
    write_token(&shared, token(&shared.keypair, current_expiry));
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
    let renewal = Arc::new(crate::rdv_renew::with_transport(
        shared.secrets().unwrap(),
        &config.control_url,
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
    // Without a common version the status alone says that this side is too old,
    // unless the service names nothing but older versions.
    for (body, older) in [
        (
            r#"{"error":"upgrade_required","supported_versions":["rdv-v2","rdv-v3"]}"#,
            OlderSide::Us,
        ),
        (
            r#"{"error":"upgrade_required","supported_versions":["rdv-v0"]}"#,
            OlderSide::Them,
        ),
        (r#"{"error":"client_too_old"}"#, OlderSide::Us),
        ("", OlderSide::Us),
    ] {
        let response = tokio_tungstenite::tungstenite::http::Response::builder()
            .status(426)
            .body(Some(body.as_bytes().to_vec()))
            .unwrap();
        let error = control_connect_error(tokio_tungstenite::tungstenite::Error::Http(response));
        assert!(
            matches!(error, ControlError::NoCommonVersion(side) if side == older),
            "{body}: {error:?}"
        );
        assert_counts_towards_refused(&error, body);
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
            std::fs::remove_file(root.join("device-token.json")).unwrap();
        } else {
            write_token(&shared, "not-a-token".into());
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

#[tokio::test]
async fn relay_grant_credential_failures_remain_control_errors() {
    let (root, shared, runtime) = test_runtime("relay-grant-credential-errors");
    let key = AccountSigningKeyPair::from_seed("account-test", [14; 32]);
    seed_control_test_credential(&root, &shared, &key, "account");
    let mut ticket = make_relay_ticket(DeviceKeypair::generate().unwrap().public());

    write_token(&shared, "not-a-token".into());
    let error = bind_relay_account(&shared, &mut ticket).await.unwrap_err();
    assert!(
        matches!(error, ControlError::LocalCredential(message) if message.contains("invalid device token"))
    );

    shared
        .secrets()
        .unwrap()
        .fail_read_for_test("unreadable credential");
    let error = bind_relay_account(&shared, &mut ticket).await.unwrap_err();
    assert!(
        matches!(error, ControlError::LocalCredential(message) if message == "unreadable credential")
    );

    shared.shutdown.cancel();
    drop((runtime, shared));
    std::fs::remove_dir_all(root).ok();
}

async fn start_unenrolled_control(
    tag: &str,
) -> (
    TcpListener,
    PathBuf,
    Arc<Shared>,
    Arc<Renewal>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (root, shared, runtime) = test_runtime_with_control(tag, listener.local_addr().unwrap());
    let renewal = Arc::new(crate::rdv_renew::with_transport(
        shared.secrets().unwrap(),
        &shared.profile.rendezvous.as_ref().unwrap().control_url,
        Arc::new(crate::rdv_renew::tests::FakeHttp::new()),
        Arc::new(RealClock),
    ));
    let (_relay, requests) = crate::rdv_relay::relay_control_channel();
    let (_sender, updates) = watch::channel(CandidateSet::empty());
    let task = spawn_control_client_with_renewal(
        Arc::clone(&shared),
        runtime,
        requests,
        updates,
        Arc::clone(&renewal),
    )
    .unwrap();
    timeout(Duration::from_secs(30), async {
        while shared.health.snapshot()["rendezvous"] == "disabled" {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("control did not report its initial state");
    (listener, root, shared, renewal, task)
}

#[tokio::test(start_paused = true)]
async fn unenrolled_control_parks_without_refusals() {
    let (listener, root, shared, renewal, task) = start_unenrolled_control("unenrolled-park").await;
    for _ in 0..5 {
        tokio::time::advance(Duration::from_secs(75)).await;
    }
    assert_eq!(
        crate::secret_source::files::credential_load_threads(&root.join("device-token.json")).len(),
        1,
        "a parked client must only read credentials once"
    );
    assert!(listener.accept().now_or_never().is_none());
    assert_eq!(shared.health.snapshot()["rendezvous"], "not_enrolled");
    assert!(shared.health.snapshot()["rendezvous_credential_error"].is_null());
    shared.shutdown.cancel();
    timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    drop((listener, shared, renewal));
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn unenrolled_control_reports_healthy_with_account_state() {
    let (listener, root, shared, renewal, task) =
        start_unenrolled_control("unenrolled-health").await;
    let (status, summary, metrics, _) = shared.health.report_async().await;
    assert_eq!(status, subc_protocol::session::HealthStatus::Ok);
    assert_eq!(summary, None);
    assert_eq!(metrics["account"], "not_enrolled");
    shared.shutdown.cancel();
    timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    drop((listener, shared, renewal));
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn unenrolled_control_logs_once_at_info_and_renewal_stays_quiet() {
    let log = super::super::test_log::CapturedLog::up_to(tracing::Level::DEBUG);
    let _guard = log.start();
    let (listener, root, shared, renewal, task) = start_unenrolled_control("unenrolled-logs").await;
    // A pending-enrollment update may wake control without changing the account state.
    cortexkit_fed_client::enrollment::EnrollmentStore::delete_pending(
        shared.secrets().unwrap().as_ref(),
    )
    .unwrap();
    timeout(Duration::from_secs(30), async {
        let token_path = root.join("device-token.json");
        while crate::secret_source::files::credential_load_threads(&token_path).len() < 2 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("control did not recheck after the journal update");
    for _ in 0..5 {
        tokio::time::advance(Duration::from_secs(75)).await;
    }
    shared.shutdown.cancel();
    timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    let records = log.records();
    let account_records: Vec<_> = records
        .iter()
        .filter(|record| record.target == "rdv-control")
        .collect();
    assert_eq!(account_records.len(), 1, "{account_records:?}");
    assert_eq!(account_records[0].level, tracing::Level::INFO);
    assert!(account_records[0]
        .message
        .contains("not joined to an account yet"));
    let device = shared.keypair.public().fingerprint();
    assert!(!records
        .iter()
        .any(|record| { record.target == "rdv-renew" && record.message.contains(&device) }));
    drop((listener, shared, renewal));
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn unenrolled_control_wakes_on_managed_sign_in_without_waiting_for_retry() {
    let (listener, root, shared, renewal, task) = start_unenrolled_control("unenrolled-wake").await;
    let context = Arc::new(
        crate::secret_ops::Context::new(
            shared.secrets().unwrap(),
            root.join("device.key"),
            &shared.profile.rendezvous.as_ref().unwrap().control_url,
            false,
            root.join("store.db"),
            renewal,
        )
        .unwrap(),
    );
    let key = AccountSigningKeyPair::from_seed("account-test", [22; 32]);
    let token = crate::rdv_renew::tests::token(&shared.keypair, real_now_ms() + 60 * 86_400_000);
    context
        .handle(
            crate::secret_ops::LOGIN,
            Some(&subc_protocol::Principal::Direct),
            serde_json::json!({"device_token": token, "account_signing_key": key.pin()}),
        )
        .await;
    assert_eq!(shared.secrets().unwrap().token().unwrap(), token);
    // Keep virtual time still while the OS completes a real loopback connect.
    // Otherwise Tokio can jump to a timeout before the socket is readable.
    // A client waiting for any retry timer cannot pass this check.
    let wall = std::time::Instant::now();
    let started = tokio::time::Instant::now();
    let accept = listener.accept();
    tokio::pin!(accept);
    let (stream, _) = loop {
        tokio::select! {
            result = &mut accept => break result.unwrap(),
            () = tokio::task::yield_now() => assert!(
                wall.elapsed() < Duration::from_secs(30),
                "sign-in must wake the parked control client without a retry timer"
            ),
        }
    };
    assert_eq!(started.elapsed(), Duration::ZERO);
    drop(stream);
    shared.shutdown.cancel();
    timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    drop((context, shared));
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn unenrolled_control_does_not_hide_a_previously_enrolled_devices_lost_token() {
    let address = "127.0.0.1:9".parse().unwrap();
    let (root, shared, runtime) = test_runtime_with_control("enrolled-lost-token", address);
    let secrets = shared.secrets().unwrap();
    let key = AccountSigningKeyPair::from_seed("account-test", [23; 32]);
    let token = crate::rdv_renew::tests::token(&shared.keypair, real_now_ms() + 60 * 86_400_000);
    secrets.publish_sign_in(token, key.pin()).unwrap();
    let path = root.join("device-token.json");
    std::fs::remove_file(&path).unwrap();
    // Reload from the same store as on restart, after the bearer disappears.
    secrets.initialize_credential(&path).unwrap();
    let error = super::super::CallosumCredentials(shared.clone())
        .credential()
        .err()
        .expect("the missing bearer cannot authenticate");
    shared
        .health
        .set_rendezvous(crate::runtime::RendezvousHealth::Refused);
    let (_, summary, _, _) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(shared.health.report_async());
    assert!(
        summary
            .as_deref()
            .is_some_and(|summary| summary.contains("run ck account login --pair")),
        "only a sign-in helps: {summary:?}"
    );
    drop(shared);
    assert!(
        matches!(&error, ControlError::LocalCredential(message) if message.contains("device token is missing")),
        "{error}"
    );
    assert_counts_towards_refused(&error, "previously enrolled device with no token");
    drop((runtime, secrets));
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn account_deletion_signs_out_parks_and_wakes_on_new_join() {
    use crate::{
        roster::{LocalTrust, RosterEntry},
        store::{PairedDevice, PermissionGroup},
    };
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let (listener, root, shared, renewal, task) =
        start_unenrolled_control("account-deletion-control").await;
    let secrets = shared.secrets().unwrap();
    let pin = AccountSigningKeyPair::from_seed("deletion-test", [22; 32]).pin();
    let token = crate::rdv_renew::tests::token(&shared.keypair, real_now_ms() + 60 * 86_400_000);
    let account = decode_device_token_account_id(&token).unwrap();
    let peer = DeviceKeypair::generate().unwrap().public();
    let roster = RosterEntry::local(LocalTrust::Verified, 1);
    shared.store.roster_upsert(peer, roster.clone()).unwrap();
    shared
        .store
        .edit_device_configuration(|state| {
            state.groups.insert(
                "basic".into(),
                PermissionGroup {
                    expose: vec![serde_json::json!({"module":"notes","operation":"list"})],
                    share_operations: Vec::new(),
                },
            );
            state.devices.push(PairedDevice {
                public_key: peer,
                name: "My device".into(),
                address: None,
                bind_session: "fed-peer-test".into(),
                permission_group: Some("basic".into()),
            });
            Ok(())
        })
        .unwrap();
    let pairings = shared.store.device_configuration().unwrap();
    secrets.publish_sign_in(token.clone(), pin.clone()).unwrap();
    let lifetime = secrets.relay_account_lifetime(&account).unwrap().unwrap();

    let (socket, _) = timeout(Duration::from_secs(30), listener.accept())
        .await
        .unwrap()
        .unwrap();
    #[allow(clippy::result_large_err)] // The WebSocket accept callback fixes the response type.
    let refused = tokio_tungstenite::accept_hdr_async(socket, |_: &_, _: _| {
        Err(tokio_tungstenite::tungstenite::http::Response::builder()
            .status(403)
            .body(Some(r#"{"error":"account_deleted"}"#.to_owned()))
            .unwrap())
    })
    .await;
    assert!(refused.is_err());
    timeout(Duration::from_secs(30), async {
        while shared.health.snapshot()["account"] != "account_deleted" {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(lifetime.is_cancelled());
    assert!(secrets
        .optional_authentication_credential()
        .unwrap()
        .is_none());
    assert!(!root.join("device-token.json").exists());
    let record = shared
        .store
        .enrollment_field("deleted_account")
        .unwrap()
        .unwrap();
    assert_eq!(record["account_id"], account);
    assert!(record["deleted_at_ms"].as_u64().unwrap() > 0);
    assert_eq!(shared.store.device_configuration().unwrap(), pairings);
    assert_eq!(shared.store.roster_entry(peer).unwrap(), Some(roster));
    let (status, summary, _, _) = shared.health.report_async().await;
    assert_eq!(status, subc_protocol::session::HealthStatus::Ok);
    assert_eq!(
        summary.as_deref(),
        Some("Signed out: this computer's CortexKit account was deleted.")
    );
    assert!(
        timeout(Duration::from_millis(1300), listener.accept())
            .await
            .is_err(),
        "a deleted credential must not dial again after the first backoff"
    );

    let next_account = "01KDY02188DE1E710000000099";
    let (claims, seal) = token.split_once('.').unwrap();
    let mut claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).unwrap()).unwrap();
    claims["account_id"] = next_account.into();
    let next = format!(
        "{}.{seal}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
    );
    secrets.publish_sign_in(next, pin).unwrap();
    assert_eq!(secrets.deleted_account_id().unwrap(), None);
    let (next_socket, _) = timeout(Duration::from_secs(30), listener.accept())
        .await
        .unwrap()
        .unwrap();
    // A terminal report queued by an old relay keeps that relay's account.
    assert_eq!(
        cortexkit_fed_client::renewal::TerminalReason::from_close_code(4011),
        Some(cortexkit_fed_client::renewal::TerminalReason::AccountDeleted)
    );
    super::super::async_account_sign_out(Arc::clone(&shared), account).await;
    assert_eq!(secrets.account_id().unwrap().as_deref(), Some(next_account));
    assert!(!secrets
        .relay_account_lifetime(next_account)
        .unwrap()
        .unwrap()
        .is_cancelled());
    shared.shutdown.cancel();
    drop(next_socket);
    timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    drop((listener, shared, renewal, secrets));
    std::fs::remove_dir_all(root).ok();
}

fn device_token(device: &DeviceKeypair, account: &str, token_id: &str) -> String {
    let claims = serde_json::json!({
        "account_id": account, "x25519_pubkey_hex": device.public().to_hex(),
        "token_id": token_id, "token_version": "1",
        "expires_at_ms": (real_now_ms() + 60 * 86_400_000).to_string(),
    });
    format!(
        "{}.seal",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
    )
}

const REMOVED_ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const FIRST_SIGN_IN: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
const SECOND_SIGN_IN: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAX";

#[tokio::test]
async fn device_copy_control_requests_and_outcomes() {
    use cortexkit_fed_client::device_copy::DeviceCopy;

    let vectors: Vec<Value> = serde_json::from_str(include_str!(
        "../../../test-vectors/device-copy-v1/device-copy.json"
    ))
    .unwrap();
    let no_copy = serde_json::json!({"name":"previous-client", "request":{"by":"old", "path":"/v1/ws"}, "reply":{"status":101}});
    let mut exercised = 0;
    for (index, case) in vectors.iter().chain(std::iter::once(&no_copy)).enumerate() {
        if case["request"]["path"] != "/v1/ws" {
            continue;
        }
        exercised += 1;
        let by = &case["request"]["by"];
        let closed_by = vectors
            .get(index + 1..)
            .unwrap_or_default()
            .iter()
            .find(|later| {
                later["ends_connection_of"]["by"] == *by
                    || (later["request"]["path"] == "/v1/ws" && later["request"]["by"] == *by)
            });
        let close = closed_by
            .map(|later| &later["ends_connection_of"])
            .filter(|close| close["by"] == *by);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (root, shared, runtime) =
            test_runtime_with_control("copy-upgrade-vector", listener.local_addr().unwrap());
        let key = AccountSigningKeyPair::from_seed("copy-test", [61; 32]);
        let secrets = shared.secrets().unwrap();
        let token = device_token(&shared.keypair, REMOVED_ACCOUNT, FIRST_SIGN_IN);
        secrets.publish_sign_in(token.clone(), key.pin()).unwrap();
        let config = shared.profile.rendezvous.as_ref().unwrap();
        let host = CallosumControl {
            shared: &shared,
            runtime: &runtime,
        };
        let clock = &shared.shutdown;
        let header = case["request"]["ck-device-copy"].as_str();
        let client = ControlClient::new(
            config,
            shared.keypair.as_ref(),
            shared.keypair.as_ref(),
            Arc::new(CallosumCredentials(shared.clone())),
            &host,
            clock,
        )
        .with_device_copy(header.map(|value| DeviceCopy::from_header(value).unwrap()));
        let (_relay, mut requests) = crate::rdv_relay::relay_control_channel();
        let (_sender, mut updates) = watch::channel(CandidateSet::empty());
        let status = case["reply"]["status"].as_u64().unwrap();
        let (marker, snapshot) = registry_barrier_with_marker(&key, shared.keypair.public());
        let server = async {
            let (socket, _) = listener.accept().await.unwrap();
            // The WebSocket library fixes the response type of this callback.
            #[allow(clippy::result_large_err)]
            let check_request = |request: &Request, response: Response| {
                assert_eq!(request.uri().path(), "/v1/ws");
                assert_eq!(
                    request
                        .headers()
                        .get("ck-device-copy")
                        .map(|value| value.to_str().unwrap()),
                    header
                );
                assert_eq!(
                    request.headers()["authorization"],
                    format!("Bearer {token}")
                );
                if status == 401 {
                    let mut refused = ErrorResponse::new(Some(
                        case["reply"]["body"].as_str().unwrap().to_owned(),
                    ));
                    *refused.status_mut() =
                        tokio_tungstenite::tungstenite::http::StatusCode::UNAUTHORIZED;
                    return Err(refused);
                }
                negotiate_rdv_subprotocol(request, response)
            };
            let ws = accept_hdr_async(socket, check_request).await;
            if status == 401 {
                assert!(ws.is_err());
                return;
            }
            let mut ws = ws.unwrap();
            ws.send(hello_challenge_frame()).await.unwrap();
            assert!(ws
                .next()
                .await
                .unwrap()
                .unwrap()
                .into_text()
                .unwrap()
                .contains("\"hello\""));
            ws.send(snapshot).await.unwrap();
            wait_for_registry_marker(&shared, marker).await;
            let frame = close.map(|close| CloseFrame {
                code: CloseCode::from(u16::try_from(close["code"].as_u64().unwrap()).unwrap()),
                reason: close["reason"].as_str().unwrap().into(),
            });
            ws.send(Message::Close(frame)).await.unwrap();
        };
        let (_, outcome) = timeout(Duration::from_secs(30), async {
            tokio::join!(server, client.run_once(&mut requests, Some(&mut updates)))
        })
        .await
        .unwrap();
        if status == 401 {
            assert!(matches!(outcome, Err(ControlError::ServerRefused(_))));
            let row = shared.store.replacement().unwrap().unwrap();
            assert!(row.same_key);
            assert_eq!(row.at_ms, 1_800_000_060_000);
            assert!(secrets.token().is_err());
        } else {
            assert!(shared
                .store
                .rdv_registry_platform(marker)
                .unwrap()
                .is_some());
            assert!(shared.store.replacement().unwrap().is_none());
            assert!(secrets.token().is_ok());
            if close.is_some_and(|close| close["code"] == 4001) {
                assert!(matches!(outcome, Err(ControlError::ServerRefused(_))));
            }
        }
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    assert_eq!(
        exercised, 8,
        "seven recorded upgrades and an unchanged client without a header"
    );

    let control = start_signed_in_control_with_facts(
        "copy-close-without-body",
        Some(crate::replacement::DeviceCopyFacts {
            system_id_hash: Some("f1".repeat(32)),
            counts_since_ms: Some(5),
        }),
    )
    .await;
    let secrets = control.shared.secrets().unwrap();
    let response: Value = serde_json::from_str(
        vectors
            .iter()
            .find(|row| row["name"] == "old_asks_for_a_challenge")
            .unwrap()["reply"]["body"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    control
        .http
        .push(Ok(crate::rdv_renew::tests::reply(401, response)));
    SignedInControl::close_revoked(control.accept().await).await;
    timeout(Duration::from_secs(30), async {
        while control.shared.health.snapshot()["rendezvous"] != "device_removed" {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("a refusal on the standing check must sign out the replaced copy");
    assert_eq!(control.http.count(), 1);
    let row = control.shared.store.replacement().unwrap().unwrap();
    assert!(row.same_key);
    assert!(secrets
        .optional_authentication_credential()
        .unwrap()
        .is_none());
    control.stop().await;
}

struct SignedInControl {
    listener: TcpListener,
    root: PathBuf,
    shared: Arc<Shared>,
    http: Arc<crate::rdv_renew::tests::FakeHttp>,
    task: tokio::task::JoinHandle<()>,
    token: String,
    pin: AccountSigningKeyPin,
}

/// Control running with a sign-in; the test plays the service.
async fn start_signed_in_control(tag: &str) -> SignedInControl {
    start_signed_in_control_with_facts(tag, None).await
}

async fn start_signed_in_control_with_facts(
    tag: &str,
    facts: Option<crate::replacement::DeviceCopyFacts>,
) -> SignedInControl {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (root, shared, runtime) = test_runtime_with_control(tag, listener.local_addr().unwrap());
    let pin = AccountSigningKeyPair::from_seed("removal-test", [24; 32]).pin();
    let token = device_token(&shared.keypair, REMOVED_ACCOUNT, FIRST_SIGN_IN);
    let secrets = shared.secrets().unwrap();
    if let Some(facts) = facts {
        secrets.install_device_copy_facts(facts).unwrap();
    }
    secrets.publish_sign_in(token.clone(), pin.clone()).unwrap();
    let http = Arc::new(crate::rdv_renew::tests::FakeHttp::new());
    let renewal = Arc::new(crate::rdv_renew::with_transport(
        secrets,
        &shared.profile.rendezvous.as_ref().unwrap().control_url,
        http.clone(),
        Arc::new(RealClock),
    ));
    let (_relay, requests) = crate::rdv_relay::relay_control_channel();
    let (_sender, updates) = watch::channel(CandidateSet::empty());
    let task =
        spawn_control_client_with_renewal(Arc::clone(&shared), runtime, requests, updates, renewal)
            .unwrap();
    SignedInControl {
        listener,
        root,
        shared,
        http,
        task,
        token,
        pin,
    }
}

impl SignedInControl {
    async fn accept(&self) -> tokio::net::TcpStream {
        timeout(Duration::from_secs(30), self.listener.accept())
            .await
            .expect("control must dial")
            .unwrap()
            .0
    }

    async fn close_revoked(socket: tokio::net::TcpStream) {
        let mut ws = accept_hdr_async(socket, negotiate_rdv_subprotocol)
            .await
            .unwrap();
        ws.send(Message::Close(Some(CloseFrame {
            code: CloseCode::from(4001),
            reason: "revoked".into(),
        })))
        .await
        .unwrap();
        // Keep the socket until the client has read the close frame.
        while let Ok(Some(Ok(_))) = timeout(Duration::from_secs(5), ws.next()).await {}
    }

    async fn asked(&self, times: usize) {
        timeout(Duration::from_secs(30), async {
            while self.http.count() < times {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a refused connection must start a credential check");
    }

    fn answer(&self, status: u16, code: &str) {
        self.http.push(Ok(crate::rdv_renew::tests::reply(
            status,
            serde_json::json!({ "error": code }),
        )));
    }

    async fn stop(self) {
        self.shared.shutdown.cancel();
        timeout(Duration::from_secs(30), self.task)
            .await
            .unwrap()
            .unwrap();
        drop((self.listener, self.shared));
        std::fs::remove_dir_all(self.root).ok();
    }
}

#[tokio::test]
async fn a_computer_removed_while_connected_signs_out_and_waits_for_the_next_sign_in() {
    let mark = install_test_logger();
    let control = start_signed_in_control("removed-while-connected").await;
    let secrets = control.shared.secrets().unwrap();
    control.answer(401, "device_removed");
    SignedInControl::close_revoked(control.accept().await).await;
    timeout(Duration::from_secs(30), async {
        while control.shared.health.snapshot()["rendezvous"] != "device_removed" {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the removal must reach health");
    assert_eq!(control.http.count(), 1, "one check for one refusal");
    assert_eq!(
        secrets
            .optional_authentication_credential()
            .unwrap()
            .map(|_| ()),
        None
    );
    assert!(!control.root.join("device-token.json").exists());
    let record = control
        .shared
        .store
        .enrollment_field("removed_from_account")
        .unwrap()
        .unwrap();
    assert_eq!(record["account_id"], REMOVED_ACCOUNT);
    let outside = || control.shared.store.outside_shared_permissions().unwrap();
    assert!(outside(), "another device removed this computer");
    let (status, summary, metrics, _) = control.shared.health.report_async().await;
    assert_eq!(status, subc_protocol::session::HealthStatus::Ok);
    assert_eq!(metrics["account"], "device_removed");
    assert_eq!(
        summary.as_deref(),
        Some("This computer was removed from your account. To add it again, run ck account login --pair.")
    );
    assert!(test_records_since(mark).iter().any(|record| {
        record.level == tracing::Level::INFO
            && record
                .message
                .starts_with("This computer was removed from your account")
    }));
    assert!(
        timeout(Duration::from_millis(1300), control.listener.accept())
            .await
            .is_err(),
        "a removed computer must not dial again after the first backoff"
    );

    // The same account may come back, and nothing about the old sign-in may end the new one.
    let next = device_token(&control.shared.keypair, REMOVED_ACCOUNT, SECOND_SIGN_IN);
    secrets
        .publish_sign_in(next.clone(), control.pin.clone())
        .unwrap();
    assert_eq!(secrets.signed_out().unwrap(), None);
    assert!(!outside(), "it's back in the same account");
    let socket = control.accept().await;
    assert!(!secrets.sign_out_removed_computer(&control.token, None));
    assert_eq!(secrets.token().unwrap(), next);
    drop((socket, secrets));
    control.stop().await;
}

#[tokio::test]
async fn a_replaced_computer_signs_out_stores_the_row_and_reports_healthy() {
    let control = start_signed_in_control("replaced-while-connected").await;
    let secrets = control.shared.secrets().unwrap();
    control
        .shared
        .health
        .attach_audit_store(&control.shared.store);
    control.http.push(Ok(crate::rdv_renew::tests::reply(
        401,
        serde_json::json!({
            "error": "device_removed",
            "replaced_by": {"name": "Studio", "at_ms": "1798286400000"}
        }),
    )));
    SignedInControl::close_revoked(control.accept().await).await;
    timeout(Duration::from_secs(30), async {
        while control.shared.health.snapshot()["rendezvous"] != "device_removed" {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the replacement removal must reach health");

    assert_eq!(
        control.http.count(),
        1,
        "one standing check for one refusal"
    );
    assert!(secrets
        .optional_authentication_credential()
        .unwrap()
        .is_none());
    assert!(!control.root.join("device-token.json").exists());
    assert!(control
        .shared
        .store
        .enrollment_field("removed_from_account")
        .unwrap()
        .is_some());
    let row = control.shared.store.replacement().unwrap().unwrap();
    assert_eq!(row.by.as_deref(), Some("Studio"));
    assert_eq!(row.at_ms, 1_798_286_400_000);
    assert_eq!(row.state, crate::store::ReplacementState::Replaced);
    let (status, summary, metrics, _) = control.shared.health.report_async().await;
    assert_eq!(status, subc_protocol::session::HealthStatus::Ok);
    assert_eq!(
        summary.as_deref(),
        Some("This computer was replaced by another of your computers on 26 December. Keep using the other computer. Keeping this one as new can delete Fonsos and chats here.")
    );
    assert_eq!(metrics["account"], "device_removed");

    // A new sign-in connects again, and the replacement row stays `replaced`.
    let next = device_token(&control.shared.keypair, REMOVED_ACCOUNT, SECOND_SIGN_IN);
    secrets
        .publish_sign_in(next.clone(), control.pin.clone())
        .unwrap();
    let socket = control.accept().await;
    assert_eq!(
        control.shared.store.replacement().unwrap().unwrap().id,
        row.id
    );
    assert_eq!(
        control.shared.store.replacement().unwrap().unwrap().state,
        crate::store::ReplacementState::Replaced
    );
    drop((socket, secrets));
    control.stop().await;
}

#[tokio::test]
async fn a_late_4001_of_an_old_sign_in_leaves_the_new_one_alone() {
    for account in [REMOVED_ACCOUNT, "01KDY02188DE1E710000000099"] {
        let control = start_signed_in_control("late-4001").await;
        let secrets = control.shared.secrets().unwrap();
        let old = control.accept().await;
        let next = device_token(&control.shared.keypair, account, SECOND_SIGN_IN);
        secrets
            .publish_sign_in(next.clone(), control.pin.clone())
            .unwrap();
        SignedInControl::close_revoked(old).await;
        // The new sign-in dials by itself. `FakeHttp` has no reply, so a check would panic.
        let socket = control.accept().await;
        assert_eq!(control.http.count(), 0);
        assert_eq!(secrets.token().unwrap(), next);
        assert_eq!(secrets.signed_out().unwrap(), None);
        drop((socket, secrets));
        control.stop().await;
    }
}

#[tokio::test]
async fn a_replaced_token_is_checked_once_per_refusal_and_kept() {
    let control = start_signed_in_control("replaced-token").await;
    let secrets = control.shared.secrets().unwrap();
    for refusals in 1..=2 {
        control.answer(401, "revoked");
        SignedInControl::close_revoked(control.accept().await).await;
        control.asked(refusals).await;
    }
    // No answer starts the renewal backoff, so the refusal after it doesn't ask again.
    control.http.push(Err(
        cortexkit_fed_client::renewal::TransportFailure::Timeout,
    ));
    for _ in 0..2 {
        SignedInControl::close_revoked(control.accept().await).await;
    }
    let socket = control.accept().await;
    assert_eq!(control.http.count(), 3);
    assert_eq!(secrets.token().unwrap(), control.token);
    assert_eq!(secrets.signed_out().unwrap(), None);
    // A refused token and no answer say nothing about a removal.
    assert!(!control.shared.store.outside_shared_permissions().unwrap());
    assert!(control.root.join("device-token.json").exists());
    drop((socket, secrets));
    control.stop().await;
}

#[test]
fn an_interrupted_sign_out_is_finished_at_the_next_start() {
    use crate::secret_source::{SecretSource, SignedOut};
    let h = crate::rdv_renew::tests::Harness::new(60 * 86_400_000);
    let token = h.original.device_token.clone();
    let pin = h.original.account_signing_key.clone();
    h.secrets
        .publish_sign_in(token.clone(), pin.clone())
        .unwrap();
    // A copy keeps the owner-only permissions that opening the file requires.
    let bearer = h.path.with_extension("bearer");
    std::fs::copy(&h.path, &bearer).unwrap();
    let account = h.secrets.account_id().unwrap().unwrap();
    assert!(h.secrets.sign_out_removed_computer(&token, None));
    // The record was written and the bearer not yet removed when the process died.
    std::fs::copy(&bearer, &h.path).unwrap();
    let store = h.secrets.store_for_test();
    let reopened = SecretSource::from_keypair(h.keypair.clone(), store.clone());
    reopened.initialize_credential(&h.path).unwrap();
    assert!(!h.path.exists());
    assert!(!reopened.sign_in_recorded().unwrap());
    assert_eq!(
        reopened.signed_out().unwrap(),
        Some(SignedOut::DeviceRemoved)
    );
    assert_eq!(
        reopened.signed_out_key().unwrap(),
        Some((account, pin.clone()))
    );
    // The next sign-in clears the record, and a restart keeps that sign-in.
    reopened.publish_sign_in(token.clone(), pin).unwrap();
    let again = SecretSource::from_keypair(h.keypair.clone(), store);
    again.initialize_credential(&h.path).unwrap();
    assert_eq!(again.signed_out().unwrap(), None);
    assert_eq!(again.token().unwrap(), token);
}

/// If the note that the account is gone can't be written, the credential stays. Without both, the
/// computer would look as if it had only lost its sign-in.
#[test]
fn a_deleted_account_that_can_not_be_recorded_keeps_its_credential() {
    use crate::secret_source::{SecretSource, SignedOut};
    let h = crate::rdv_renew::tests::Harness::new(60 * 86_400_000);
    let token = h.original.device_token.clone();
    let pin = h.original.account_signing_key.clone();
    h.secrets.publish_sign_in(token.clone(), pin).unwrap();
    let account = h.secrets.account_id().unwrap().unwrap();
    let store = h.secrets.store_for_test();
    let state = std::fs::read_dir(h.path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.to_string_lossy().ends_with(".public-state"))
        .unwrap();
    let conn = rusqlite::Connection::open(state.join("store.db")).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER refuse_deleted BEFORE INSERT ON fed_enrollment_state
         WHEN NEW.name = 'deleted_account'
         BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
    )
    .unwrap();
    assert!(h.secrets.sign_out_deleted_account(&account));
    assert!(!h.secrets.sign_in_recorded().unwrap(), "it isn't used");
    conn.execute_batch("DROP TRIGGER refuse_deleted;").unwrap();

    // The next start has the sign-in again, and the service says once more that it's over.
    let reopened = SecretSource::from_keypair(h.keypair.clone(), store);
    reopened.initialize_credential(&h.path).unwrap();
    assert_eq!(reopened.token().unwrap(), token);
    assert!(reopened.sign_out_deleted_account(&account));
    assert_eq!(
        reopened.signed_out().unwrap(),
        Some(SignedOut::AccountDeleted)
    );
    assert!(!h.path.exists());
}

/// `ck upgrade --undo` puts the store back, but not the credential. If the store then says that
/// an earlier sign-in ended, that says nothing about the one that came later.
#[test]
fn a_sign_out_in_an_older_store_does_not_end_a_newer_sign_in() {
    use crate::secret_source::SecretSource;
    const OTHER_ACCOUNT: &str = "01KDY02188DE1E710000000099";
    for (deleted, account) in [
        (false, REMOVED_ACCOUNT),
        (false, OTHER_ACCOUNT),
        (true, OTHER_ACCOUNT),
    ] {
        let case = format!("deleted: {deleted}, now in {account}");
        let h = crate::rdv_renew::tests::Harness::new(60 * 86_400_000);
        let pin = h.original.account_signing_key.clone();
        let first = device_token(&h.keypair, REMOVED_ACCOUNT, FIRST_SIGN_IN);
        h.secrets
            .publish_sign_in(first.clone(), pin.clone())
            .unwrap();
        if deleted {
            assert!(h.secrets.sign_out_deleted_account(REMOVED_ACCOUNT));
        } else {
            assert!(h.secrets.sign_out_removed_computer(&first, None));
        }
        // The later sign-in, which this store knows nothing about. Another account has another key.
        let next = device_token(&h.keypair, account, SECOND_SIGN_IN);
        let next_pin = if account == REMOVED_ACCOUNT {
            pin.clone()
        } else {
            fed_core::rdv::AccountSigningKeyPair::from_seed("other-account", [8; 32]).pin()
        };
        SecretSource::for_test(&h.path, h.keypair.clone())
            .unwrap()
            .publish_sign_in(next.clone(), next_pin)
            .unwrap();
        let saved = std::fs::read(&h.path).unwrap();

        let store = h.secrets.store_for_test();
        let reopened = SecretSource::from_keypair(h.keypair.clone(), store);
        reopened.initialize_credential(&h.path).unwrap();
        assert_eq!(std::fs::read(&h.path).unwrap(), saved, "{case}");
        assert_eq!(reopened.signed_out().unwrap(), None, "{case}");
        if account == REMOVED_ACCOUNT {
            // The record of the sign-out still had this account's key.
            let credential = reopened.authentication_credential().unwrap();
            assert_eq!(credential.device_token, next);
            assert_eq!(credential.account_signing_key, pin);
        } else {
            assert!(reopened.authentication_credential().is_err(), "{case}");
            assert_eq!(
                reopened.sign_in_fault(),
                Ok(Some(crate::secret_source::SignInFault::Lost)),
                "{case}"
            );
        }
    }
}

/// The previous version didn't save which sign-in it had ended, only the account and the time.
/// The usual way back is into the same account, so the time decides then.
#[test]
fn a_sign_out_without_its_sign_in_is_compared_by_time() {
    use crate::secret_source::SecretSource;
    // The first ten characters are the time: years before this sign-out, and years after it.
    const LATER_SIGN_IN: &str = "01ZZZZZZZZTSV4RRFFQ69G5FAX";
    for (token_id, stays) in [(SECOND_SIGN_IN, false), (LATER_SIGN_IN, true)] {
        let h = crate::rdv_renew::tests::Harness::new(60 * 86_400_000);
        let pin = h.original.account_signing_key.clone();
        let first = device_token(&h.keypair, REMOVED_ACCOUNT, FIRST_SIGN_IN);
        h.secrets
            .publish_sign_in(first.clone(), pin.clone())
            .unwrap();
        assert!(h.secrets.sign_out_removed_computer(&first, None));
        let store = h.secrets.store_for_test();
        let mut record = store
            .enrollment_field("removed_from_account")
            .unwrap()
            .unwrap();
        assert!(record.as_object_mut().unwrap().remove("sign_in").is_some());
        store
            .set_enrollment_field("removed_from_account", &record)
            .unwrap();
        let next = device_token(&h.keypair, REMOVED_ACCOUNT, token_id);
        SecretSource::for_test(&h.path, h.keypair.clone())
            .unwrap()
            .publish_sign_in(next.clone(), pin)
            .unwrap();

        let reopened = SecretSource::from_keypair(h.keypair.clone(), store);
        reopened.initialize_credential(&h.path).unwrap();
        assert_eq!(h.path.exists(), stays, "{token_id}");
        assert_eq!(reopened.signed_out().unwrap().is_none(), stays);
        if stays {
            let credential = reopened.authentication_credential().unwrap();
            assert_eq!(credential.device_token, next);
        }
    }
}

/// Without the record, a missing bearer would look lost and block every join.
#[test]
fn a_sign_out_that_cannot_be_recorded_keeps_the_bearer() {
    let h = crate::rdv_renew::tests::Harness::new(60 * 86_400_000);
    let token = h.original.device_token.clone();
    let store = h.secrets.store_for_test();
    store
        .observe_sql_for_test(|context| match context.action {
            rusqlite::hooks::AuthAction::Insert {
                table_name: "fed_enrollment_state",
            } => rusqlite::hooks::Authorization::Deny,
            _ => rusqlite::hooks::Authorization::Allow,
        })
        .unwrap();
    assert!(h.secrets.sign_out_removed_computer(&token, None));
    store
        .observe_sql_for_test(|_| rusqlite::hooks::Authorization::Allow)
        .unwrap();
    assert!(!h.secrets.sign_in_recorded().unwrap());
    assert!(h.path.exists());
    let reopened = crate::secret_source::SecretSource::from_keypair(h.keypair.clone(), store);
    reopened.initialize_credential(&h.path).unwrap();
    assert_eq!(reopened.token().unwrap(), token);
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
    fs::remove_dir_all(root).ok();
}

#[test]
fn local_credential_failures_publish_no_secret_or_path_in_health() {
    let health = crate::runtime::HealthState::default();
    let mut tracker = ConsecutiveDeterministicRefusal::default();
    let error =
        ControlError::LocalCredential("sensitive-device-token /private/token-file.json".into());
    record_control_failure_health(&mut tracker, &health, &error);
    let snapshot = health.snapshot();
    assert_eq!(
        snapshot["rendezvous_credential_error"],
        "local_device_credential_invalid"
    );
    let serialized = snapshot.to_string();
    assert!(!serialized.contains("sensitive-device-token"));
    assert!(!serialized.contains("/private/token-file.json"));
}

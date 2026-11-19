// Included into `rdv_renew::tests` as the `clock_and_recovery` submodule.
//
// rdv-wire.md: devices never make TTL or trust decisions on local wall-clock
// time; for renewal, "local time is only a scheduling hint; the service
// accepts or refuses the proof". These tests run renewal with a device clock
// that is wrong by more than a challenge lifetime or a token lifetime and
// expect the exchange to complete whenever the service would accept it.
use super::*;

/// A device clock offset from the service's clock. The fake service's time is
/// NOW plus paused Tokio time, as for `PausedClock`.
struct SkewedClock {
    origin: Instant,
    skew_ms: i64,
}

impl RenewalClock for SkewedClock {
    fn now_ms(&self) -> u64 {
        (NOW + self.origin.elapsed().as_millis() as u64).saturating_add_signed(self.skew_ms)
    }
}

fn skewed(h: &Harness, skew_ms: i64) -> Arc<Renewal> {
    isolated_renewal(with_transport(h.secrets.clone(),
"wss://rdv.example/v1/ws",
h.http.clone(),
Arc::new(SkewedClock {
            origin: Instant::now(),
            skew_ms,
        })))
}

/// Queues what the service sends when it accepts a renewal at time NOW: a
/// challenge valid for 300 s of service time, and a token extended to 90 days
/// from NOW. Returns the replacement token.
fn service_accepts(h: &Harness) -> String {
    let replacement = token(&h.keypair, NOW + 90 * DAY_MS);
    h.http.push(Ok(challenge()));
    h.http.push(Ok(reply(
        200,
        serde_json::json!({"device_token": replacement, "token_expires_at_ms": (NOW + 90 * DAY_MS).to_string()}),
    )));
    replacement
}

fn sent_renew_post(h: &Harness) -> bool {
    h.http
        .requests
        .lock()
        .unwrap()
        .iter()
        .any(|(url, _, body)| !url.ends_with("/challenge") && body.is_some())
}

#[tokio::test(start_paused = true)]
async fn device_clock_ahead_of_challenge_life_still_renews() {
    // Ten days of service time left: inside the 30-day window. The device
    // clock is six minutes fast, so every challenge's 300-second expiry is
    // already in the device's past when it arrives.
    let h = Harness::new(10 * DAY_MS as i64);
    let renewal = skewed(&h, 6 * 60 * 1000);
    let replacement = service_accepts(&h);
    assert_eq!(
        renewal.check(false).await,
        CheckOutcome::Usable,
        "a challenge the service still accepts must be signed, whatever the device clock says"
    );
    assert_eq!(h.http.count(), 2, "one challenge and one renew POST");
    assert!(sent_renew_post(&h), "the proof must reach the service");
    assert_eq!(h.secrets.credential().unwrap().device_token, replacement);
}

#[tokio::test(start_paused = true)]
async fn device_clock_past_the_new_expiry_still_accepts_the_service_reply() {
    // The device clock is 100 days fast: past even the 90-day expiry the
    // service grants. The service still accepts the proof, and its reply
    // extends the old token, so the client must keep it.
    let h = Harness::new(10 * DAY_MS as i64);
    let renewal = skewed(&h, 100 * DAY_MS as i64);
    let replacement = service_accepts(&h);
    assert_eq!(
        renewal.check(false).await,
        CheckOutcome::Usable,
        "the service's reply decides, not the device clock"
    );
    assert_eq!(h.secrets.credential().unwrap().device_token, replacement);
}

#[tokio::test(start_paused = true)]
async fn forced_check_adopts_a_renewed_token_without_judging_it_on_the_device_clock() {
    // The timer renews while a refused control session is still open; the
    // session's credential-expired recovery then asks again. The token this
    // instance just received is used as-is: the next dial lets the service
    // judge it, even when the device clock says it has already expired.
    let h = Harness::new(10 * DAY_MS as i64);
    let renewal = skewed(&h, 100 * DAY_MS as i64);
    service_accepts(&h);
    assert_eq!(renewal.check(false).await, CheckOutcome::Usable);
    assert_eq!(h.http.count(), 2);
    assert_eq!(
        renewal.check(true).await,
        CheckOutcome::Usable,
        "recovery must adopt the token this instance renewed"
    );
    assert_eq!(
        h.http.count(),
        2,
        "the renewed token must not be renewed again because of the device clock"
    );
}

#[tokio::test(start_paused = true)]
async fn oversized_retry_after_is_capped_at_one_hour_for_forced_recovery() {
    // A broken proxy or CDN asks for a one-year wait. Credential-expired
    // recovery waits on the same deadline, so honouring it as-is would keep
    // the device off rendezvous for a year.
    let h = Harness::new(-1);
    let mut throttled = reply(429, serde_json::json!({"error": "rate_limited"}));
    throttled.retry_after_s = Some(365 * 24 * 60 * 60);
    h.http.push(Ok(throttled));
    let start = Instant::now();
    assert_eq!(
        h.renewal.check(true).await,
        CheckOutcome::RetryAt(start + MAX_RETRY_AFTER),
        "a server delay above the ceiling must be capped"
    );
    assert_eq!(MAX_RETRY_AFTER, Duration::from_secs(3600));
    tokio::time::advance(MAX_RETRY_AFTER).await;
    let replacement = h.success();
    assert_eq!(
        h.renewal.check(true).await,
        CheckOutcome::Usable,
        "recovery must ask the service again once the capped delay ends"
    );
    assert_eq!(h.secrets.credential().unwrap().device_token, replacement);
}

/// Runs a forced check that must stop on a local cause, then checks that it
/// stays stopped without contacting the service and logged one ERROR naming
/// the cause.
async fn assert_local_terminal(h: &Harness, mark: usize, reason: &str) {
    let expected = if reason == "exchange.missing_signing_key" {
        CheckOutcome::Provider(fed_core::identity::ProviderError::MissingSigner)
    } else {
        CheckOutcome::Terminal
    };
    assert_eq!(
        h.renewal.check(true).await,
        expected,
        "{reason}"
    );
    tokio::time::advance(MAX_BACKOFF * 2).await;
    assert_eq!(
        h.renewal.check(true).await,
        expected,
        "{reason}: retrying cannot help, so renewal stays stopped"
    );
    assert_eq!(h.http.count(), 0, "{reason}: no request can succeed");
    let logs = retry_logs(h, mark);
    let errors: Vec<_> = logs
        .iter()
        .filter(|(level, line)| {
            *level == tracing::Level::ERROR && line.contains(&format!("reason={reason};"))
        })
        .collect();
    assert_eq!(
        errors.len(),
        1,
        "{reason}: one ERROR naming the cause: {logs:?}"
    );
    assert!(
        !logs.iter().any(|(level, _)| *level == tracing::Level::WARN),
        "{reason}: a local terminal state is not a retry: {logs:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn token_bound_to_another_key_stops_renewal_until_the_credential_changes() {
    let mark = crate::rdv_control::install_test_logger();
    let mut h = Harness::new(-1);
    h.original.device_token = token(&DeviceKeypair::generate().unwrap(), NOW - 1);
    h.secrets.replace_for_test(h.original.clone()).unwrap();
    assert_local_terminal(&h, mark, "exchange.keypair_mismatch").await;
    // Re-enrollment replaces the token; renewal is evaluated again.
    h.original.device_token = token(&h.keypair, NOW - 1);
    h.secrets.replace_for_test(h.original.clone()).unwrap();
    let replacement = h.success();
    assert_eq!(h.renewal.check(true).await, CheckOutcome::Usable);
    assert_eq!(h.secrets.credential().unwrap().device_token, replacement);
}

#[tokio::test(start_paused = true)]
async fn device_key_without_signing_half_stops_renewal() {
    let mark = crate::rdv_control::install_test_logger();
    let mut h = Harness::new(-1);
    let path = h.root.join("legacy-key.json");
    h.keypair.save(&path).unwrap();
    let mut key: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    key.as_object_mut().unwrap().remove("ed25519_private_hex");
    std::fs::write(&path, serde_json::to_vec(&key).unwrap()).unwrap();
    let legacy = Arc::new(DeviceKeypair::load(&path).unwrap());
    h.renewal = isolated_renewal(Renewal::new(
        h.secrets.clone(), legacy.clone(), legacy, "wss://rdv.example/v1/ws",
        h.http.clone(), Arc::new(PausedClock { origin: Instant::now() }),
    ));
    assert_local_terminal(&h, mark, "exchange.missing_signing_key").await;
}

#[tokio::test(start_paused = true)]
async fn control_url_without_renewal_endpoint_stops_renewal() {
    for (url, reason) in [
        ("not a URL", "renewal_base.url"),
        ("file:///unused", "renewal_base.scheme"),
    ] {
        let mark = crate::rdv_control::install_test_logger();
        let mut h = Harness::new(-1);
        probes::override_base(Arc::get_mut(&mut h.renewal).unwrap(), url);
        assert_local_terminal(&h, mark, reason).await;
    }
}

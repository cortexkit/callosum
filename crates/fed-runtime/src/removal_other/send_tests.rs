use super::*;
use crate::store::removal_other::{RemovalOtherOutcome as Outcome, RemovalOtherSend};
use fed_core::rdv::approval_wire::RemovalView;

const FINAL: &str = "/v1/device/removals/other";
const TIME: &str = "/v1/device/approvals";
const DATE: &str = "Date: Tue, 19 Jan 2038 03:14:07 GMT\r\n";

impl Fixture {
    fn restart(&mut self, enabled: bool) {
        let prior = &self.removal;
        let origin = self.service.local_addr().unwrap();
        let url = format!("ws://{origin}/v1/connect");
        let client = RemovalClient::with_test_account_origin(
            &RendezvousConfig {
                control_url: url.clone(),
                relay_base_url: url,
                allow_insecure_relay: true,
                allow_insecure_enrollment: true,
            },
            format!("http://{origin}").parse().unwrap(),
        )
        .unwrap();
        self.clock.0.store(0, Ordering::Relaxed);
        self.removal = RemovalOther::new(
            enabled,
            prior.shared.clone(),
            prior.secrets.clone(),
            client,
            prior.renewal.clone(),
            self.vault.clone(),
            self.clock.clone(),
        );
    }

    fn send_row(&self, input: &StartInput) -> RemovalOtherSend {
        let RemovalOtherStep::Removing { send, .. } = self.operation(input).step else {
            panic!("expected a marked operation");
        };
        send
    }

    async fn confirm_for_send(&self, input: &StartInput, value: &str) -> (TcpStream, Vec<u8>) {
        assert_eq!(
            self.removal
                .confirm(APP, &input.id, value)
                .await
                .unwrap()
                .state,
            State::Confirming
        );
        let (http, bytes, _) = self.raw_request(FINAL).await;
        let mark = self.send_row(input);
        let hash: [u8; 32] = Sha256::digest(&bytes).into();
        assert_eq!(mark.body_sha256, hash);
        assert!(mark.open);
        assert_eq!(mark.attempt, 1);
        assert_eq!(mark.outcome, Outcome::NotDecided);
        (http, bytes)
    }

    fn advance(&self, ms: u64) {
        self.clock.0.fetch_add(ms, Ordering::Relaxed);
        self.removal.maintenance_wake.notify_one();
    }
}

#[tokio::test]
async fn removal_other_startup_hides_a_review_until_actor_and_credential_are_reconciled() {
    let logs = crate::rdv_control::test_log::CapturedLog::up_to(tracing::Level::WARN);
    let _capture = logs.start();
    let mut f = Fixture::with_origin(true, true).await;
    let (input, maintenance, value, _) = f.review(429).await;
    abort(maintenance).await;
    let mut op = f.operation(&input);
    op.claim.actor.x25519_pubkey_hex = "55".repeat(32);
    let sql = rusqlite::Connection::open(f.root.join("store.db")).unwrap();
    sql.execute(
        "UPDATE device_removal_other_operations SET operation_json = ?1 WHERE id = ?2",
        rusqlite::params![serde_json::to_string(&op).unwrap(), input.id],
    )
    .unwrap();

    f.restart(true);
    assert_eq!(
        f.removal.state(APP, &input.id).await,
        Err(StateError::Unavailable)
    );
    f.removal
        .secrets
        .fail_read_for_test("test credential outage");
    let app = APP;
    assert_eq!(
        f.removal.state(app, &input.id).await,
        Err(StateError::Unavailable)
    );
    assert_eq!(
        f.removal.confirm(app, &input.id, &value).await,
        Err(StateError::Unavailable)
    );
    assert_eq!(
        f.removal.cancel(app, &input.id).await,
        Err(StateError::Unavailable)
    );
    assert_eq!(
        f.removal
            .start(app, input.clone())
            .await
            .unwrap_err()
            .reason,
        StartReason::Unavailable
    );
    let maintenance = f.maintain();
    until(|| {
        f.removal
            .maintenance_counts
            .reconciles
            .load(Ordering::Relaxed)
            != 0
    })
    .await;
    assert_eq!(
        f.removal.state(app, &input.id).await,
        Err(StateError::Unavailable)
    );
    assert!(matches!(
        f.operation(&input).step,
        RemovalOtherStep::Review { .. }
    ));

    // The test clock never advances to the scheduled retry; polling state wakes maintenance.
    f.sign_in("original");
    let reply = f.expect_state(&input, State::Refused).await;
    assert_eq!(
        reply.reason,
        Some(crate::store::removal_other::RemovalOtherRefusal::AccountChanged)
    );
    assert!(reply.review.is_none());
    assert!(logs.text().contains("reason=credential"));
    f.no_request().await;
    abort(maintenance).await;
}

fn decision(op: &RemovalOtherOperation, state: &str) -> RemovalView {
    let RemovalOtherStep::Removing { review, .. } = &op.step else {
        panic!("missing review");
    };
    let c = &review.challenge;
    RemovalView {
        removal_id: c.removal_id.clone(),
        account: c.account.clone(),
        target_roster: c.target_roster.clone(),
        target_device_id: c.target_device_id.clone(),
        target_approval_generation: c.target_approval_generation.clone(),
        target_approval_fingerprint: c.target_approval_fingerprint.clone(),
        ed25519_pubkey_hex: c.ed25519_pubkey_hex.clone(),
        x25519_pubkey_hex: c.x25519_pubkey_hex.clone(),
        kind: "revoke".into(),
        device_name: "Target".into(),
        platform: "linux".into(),
        signin_method: "passkey".into(),
        created_at_ms: "1".into(),
        execute_after_ms: "2".into(),
        state: state.into(),
        state_version: "1".into(),
        automatic_hold: None,
        owner_fenced: true,
        external_cleanup_pending: state == "retiring",
    }
}

fn final_reply(view: &RemovalView) -> String {
    json!({"removal":view,"scope":"entry","entries":[{"roster":"rendezvous","device_id":TARGET}]})
        .to_string()
}

fn assert_no_removal_secrets(
    f: &Fixture,
    log_mark: usize,
    reply: &StateReply,
    secrets: &[(&str, Vec<u8>)],
) {
    let assert_clean = |place: &str, bytes: &[u8]| {
        for (name, secret) in secrets {
            assert!(!secret.is_empty());
            assert!(
                !bytes.windows(secret.len()).any(|window| window == secret),
                "{name} appeared in {place}"
            );
        }
    };
    for file in std::fs::read_dir(&f.root).unwrap() {
        let file = file.unwrap();
        // The preexisting host credential file is not written by the removal feature.
        if file.file_name() == "device-token.json" || !file.file_type().unwrap().is_file() {
            continue;
        }
        let bytes = match std::fs::read(file.path()) {
            Ok(bytes) => bytes,
            // Windows refuses to read a file that is locked by the open store
            // (ERROR_LOCK_VIOLATION). Those hold no rows; the database and its log can be read.
            Err(error) if cfg!(windows) && error.raw_os_error() == Some(33) => {
                let name = file.file_name().to_string_lossy().into_owned();
                assert!(!name.ends_with(".db") && !name.ends_with("-wal"), "{name}");
                continue;
            }
            Err(error) => panic!("{}: {error}", file.path().display()),
        };
        assert_clean(
            "a fixture file (including SQLite and its audit rows)",
            &bytes,
        );
    }
    assert_clean(
        "the captured log",
        crate::rdv_control::test_log::test_log_since(log_mark)
            .join("\n")
            .as_bytes(),
    );
    assert_clean(
        "the reply's debug representation",
        format!("{reply:?}").as_bytes(),
    );
    let mut json = serde_json::to_value(reply).unwrap();
    if let Some(url) = json.as_object_mut().unwrap().remove("approval_url") {
        assert_eq!(json["state"], "browser");
        assert!(json.get("callback_received").is_none());
        assert!(url.as_str().unwrap().contains("open_token="));
    }
    assert_clean(
        "the reply outside its allowed approval URL",
        &serde_json::to_vec(&json).unwrap(),
    );
}

#[tokio::test]
async fn removal_other_keeps_browser_and_send_material_out_of_public_storage_and_replies() {
    let log_mark = crate::rdv_control::test_log::install_test_logger();
    let f = Fixture::with_origin(true, true).await;
    let (input, port, params) = f.start_browser(430).await;
    let op = f.operation(&input);
    let hand_name = item_name(&input.id, &op.claim.attempt_id, ItemKind::Hand);
    let hand: HandItem = serde_json::from_slice(&f.vault.get(&hand_name).unwrap().bytes).unwrap();
    let code = URL_SAFE_NO_PAD.encode([3; 32]);
    let mut secrets = vec![
        (
            "device token",
            f.removal.secrets.token().unwrap().into_bytes(),
        ),
        ("open token", URL_SAFE_NO_PAD.encode([9; 32]).into_bytes()),
        ("handoff secret", hand.handoff_secret.into_bytes()),
        ("hand-back seed", hand.ed25519_seed.to_vec()),
        (
            "hand-back seed as JSON",
            serde_json::to_vec(&hand.ed25519_seed).unwrap(),
        ),
        ("completion code", code.clone().into_bytes()),
    ];
    let sample = |state: StateReply, secrets: &[(&str, Vec<u8>)]| {
        assert_no_removal_secrets(&f, log_mark, &state, secrets);
    };
    sample(f.expect_state(&input, State::Browser).await, &secrets);

    let maintenance = f.maintain();
    callback_accepted(port, &code_query(&params, &code)).await;
    let (challenge, _) = f.request(COMPLETE_CHALLENGE).await;
    let reply = f.expect_state(&input, State::Browser).await;
    assert_eq!(reply.callback_received, Some(true));
    assert!(reply.approval_url.is_none());
    sample(reply, &secrets);
    let (_, _, body) = completion_challenge(&params, &code, now_ms() + 20_000);
    respond(challenge, "200 OK", "", &body).await;
    let (complete, _) = f.request(COMPLETE).await;
    let (attestation, _) = proof(TARGET);
    secrets.push(("step-up proof", attestation.as_bytes().to_vec()));
    respond(
        complete,
        "200 OK",
        "",
        &json!({"attestation": attestation}).to_string(),
    )
    .await;
    let (challenge, _) = f.request(REMOVAL_CHALLENGE).await;
    sample(f.expect_state(&input, State::Browser).await, &secrets);
    let actor = f.removal.secrets.removal_other_actor().unwrap();
    let wire = removal_challenge(&actor.x25519_pubkey_hex, CHALLENGE, now_ms() + 30_000);
    respond(
        challenge,
        "200 OK",
        &format!("CK-Removal-Scope: entry\r\nCK-Removal-Entries: rendezvous:{TARGET}\r\n"),
        &wire,
    )
    .await;
    let review = f.expect_state(&input, State::Review).await;
    let value = review.review.clone().unwrap();
    sample(review, &secrets);

    let confirming = f.removal.confirm(APP, &input.id, &value).await.unwrap();
    assert_eq!(confirming.state, State::Confirming);
    sample(confirming, &secrets);
    let (http, bytes, _) = f.raw_request(FINAL).await;
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    secrets.push((
        "removal signature",
        body["signature"].as_str().unwrap().as_bytes().to_vec(),
    ));
    secrets.push(("signed request body", bytes));
    sample(f.expect_state(&input, State::Removing).await, &secrets);
    respond(
        http,
        "200 OK",
        "",
        &final_reply(&decision(&f.operation(&input), "retiring")),
    )
    .await;
    sample(f.expect_state(&input, State::Retiring).await, &secrets);
    abort(maintenance).await;
}

#[tokio::test]
async fn removal_other_late_decision_stays_removing_until_the_answer_and_only_exact_view_promotes()
{
    let f = Fixture::with_origin(true, true).await;
    let (input, maintenance, value, _) = f.review(420).await;
    let (http, _) = f.confirm_for_send(&input, &value).await;
    let op = f.operation(&input);
    let retiring = decision(&op, "retiring");
    let removed = decision(&op, "removed");
    let sql = rusqlite::Connection::open(f.root.join("store.db")).unwrap();
    sql.execute(
        "DELETE FROM qr_account_devices WHERE peer_pubkey_hex = ?1",
        [TARGET],
    )
    .unwrap();
    f.advance(24 * 60 * 60 * 1000 + 1);
    f.removal.observe_removal_view(&removed);
    assert_eq!(
        timeout(WAIT, f.removal.state(APP, &input.id))
            .await
            .unwrap()
            .unwrap()
            .state,
        State::Removing
    );
    assert_eq!(
        timeout(WAIT, f.removal.cancel(APP, &input.id))
            .await
            .unwrap()
            .unwrap()
            .state,
        State::Removing
    );
    respond(http, "200 OK", "", &final_reply(&retiring)).await;
    assert_eq!(
        f.expect_state(&input, State::Retiring).await.target_absent,
        Some(true)
    );
    let finished = f.operation(&input).finished_at_ms;
    let wrong = RemovalView {
        removal_id: CHALLENGE.into(),
        ..removed.clone()
    };
    f.removal.observe_removal_view(&wrong);
    assert_eq!(
        f.removal.state(APP, &input.id).await.unwrap().state,
        State::Retiring
    );
    f.removal.observe_removal_view(&removed);
    assert_eq!(
        f.expect_state(&input, State::Removed).await.target_absent,
        None
    );
    assert_eq!(f.operation(&input).finished_at_ms, finished);
    until(|| matches!(f.vault.get(&f.body_name(&input)), Err(VaultError::Absent))).await;
    abort(maintenance).await;
}

#[tokio::test]
async fn removal_other_restarted_unknown_requires_valid_dated_time_check_even_with_switch_off() {
    let mut f = Fixture::with_origin(true, true).await;
    let (input, maintenance, value, _) = f.review(421).await;
    let (http, bytes) = f.confirm_for_send(&input, &value).await;
    respond(
        http,
        "503 Service Unavailable",
        DATE,
        r#"{"error":"approval_unavailable","retry_after_s":0}"#,
    )
    .await;
    until(|| !f.send_row(&input).open).await;
    assert_eq!(f.send_row(&input).outcome, Outcome::Unknown);
    assert!(f.send_row(&input).time.first_service_ms.is_some());
    abort(maintenance).await;

    f.restart(false);
    let maintenance = f.maintain();
    until(|| f.removal.run().unwrap().accepted.contains_key(&input.id)).await;
    f.no_request().await;
    f.advance(6_000);
    let (http, body) = f.request(TIME).await;
    assert_eq!(body, Value::Null);
    let scheduled = f.operation(&input).revision;
    // A readable Date with an unusable 200 corrects the clock but authorizes no POST.
    respond(http, "200 OK", DATE, "{}").await;
    until(|| f.operation(&input).revision > scheduled).await;
    f.no_request().await;
    f.advance(15_000);
    let (http, _) = f.request(TIME).await;
    respond(http, "200 OK", DATE, r#"{"enrollments":[],"cursor":null}"#).await;
    let (http, resent, _) = f.raw_request(FINAL).await;
    assert_eq!(resent, bytes);
    assert_eq!(f.send_row(&input).attempt, 2);
    assert!(f.send_row(&input).open);
    respond(
        http,
        "409 Conflict",
        DATE,
        r#"{"error":"challenge_expired"}"#,
    )
    .await;
    f.expect_state(&input, State::Expired).await;
    f.no_request().await;
    abort(maintenance).await;
}

#[tokio::test]
async fn removal_other_removal_changed_needs_fresh_review_unless_the_account_left() {
    for (id, left) in [(422, false), (423, true)] {
        let f = Fixture::with_origin(true, true).await;
        let (input, maintenance, value, _) = f.review(id).await;
        let (http, _) = f.confirm_for_send(&input, &value).await;
        if left {
            f.sign_in("different-token");
        }
        respond(http, "409 Conflict", "", r#"{"error":"removal_changed"}"#).await;
        if left {
            assert_eq!(
                f.expect_state(&input, State::Refused).await.reason,
                Some(Refusal::AccountChanged)
            );
        } else {
            let state = timeout(WAIT, async {
                loop {
                    let state = f.removal.state(APP, &input.id).await.unwrap();
                    if state.state == State::Review && state.review.is_none() {
                        break state;
                    }
                    sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(state.entries, None);
            assert_eq!(
                f.removal.confirm(APP, &input.id, &value).await,
                Err(StateError::ReviewChanged)
            );
        }
        until(|| matches!(f.vault.get(&f.body_name(&input)), Err(VaultError::Absent))).await;
        f.no_request().await;
        abort(maintenance).await;
    }
}

#[tokio::test]
async fn removal_other_open_attempt_is_unknown_after_restart_and_an_undated_mark_never_resends() {
    let mut f = Fixture::with_origin(true, true).await;
    let (input, maintenance, value, _) = f.review(424).await;
    let (http, _) = f.confirm_for_send(&input, &value).await;
    assert!(f.send_row(&input).time.first_service_ms.is_none());
    abort(maintenance).await;
    drop(http);
    f.restart(true);
    let maintenance = f.maintain();
    f.expect_state(&input, State::Unconfirmed).await;
    f.no_request().await;
    abort(maintenance).await;
}

#[tokio::test]
async fn removal_other_final_426_leaves_unknown_until_cutoff_even_with_vault_unavailable() {
    let f = Fixture::with_origin(true, true).await;
    let (input, maintenance, value, _) = f.review(425).await;
    let (http, _) = f.confirm_for_send(&input, &value).await;
    f.vault.unavailable_for_get.store(true, Ordering::Relaxed);
    respond(http, "426 Upgrade Required", DATE, "not-json").await;
    until(|| !f.send_row(&input).open).await;
    assert_eq!(f.send_row(&input).outcome, Outcome::Unknown);
    assert_eq!(
        f.removal
            .state(APP, &input.id)
            .await
            .unwrap()
            .update_required,
        Some(true)
    );
    f.advance(31_000);
    f.no_request().await;
    assert_eq!(
        f.removal.state(APP, &input.id).await.unwrap().state,
        State::Removing
    );
    f.advance(24 * 60 * 60 * 1000);
    f.expect_state(&input, State::Unconfirmed).await;
    f.vault.unavailable_for_get.store(false, Ordering::Relaxed);
    f.advance(15 * 60 * 1000);
    until(|| matches!(f.vault.get(&f.body_name(&input)), Err(VaultError::Absent))).await;
    abort(maintenance).await;
}

#[tokio::test]
async fn removal_other_missing_or_replaced_marked_body_is_never_sent() {
    for (id, lost) in [(426, false), (427, true)] {
        let f = Fixture::with_origin(true, true).await;
        let (input, maintenance, value, _) = f.review(id).await;
        let (http, _) = f.confirm_for_send(&input, &value).await;
        let name = f.body_name(&input);
        let saved = f.vault.get(&name).unwrap();
        if lost {
            f.vault.delete(&name, saved.version).unwrap();
            respond(
                http,
                "503 Service Unavailable",
                "",
                r#"{"error":"approval_unavailable","retry_after_s":0}"#,
            )
            .await;
            f.expect_state(&input, State::Unconfirmed).await;
        } else {
            let mut changed = saved.bytes;
            changed.push(b' ');
            f.vault
                .put(&name, &changed, Some(saved.version), false)
                .unwrap();
            respond(
                http,
                "429 Too Many Requests",
                "",
                r#"{"error":"rate_limited","retry_after_s":0}"#,
            )
            .await;
            assert_eq!(
                f.expect_state(&input, State::Refused).await.reason,
                Some(Refusal::RestartRequired)
            );
        }
        f.no_request().await;
        abort(maintenance).await;
    }
}

#[tokio::test]
async fn removal_other_marked_body_waits_through_vault_outage_and_uses_the_returned_sign_in() {
    let f = Fixture::with_origin(true, true).await;
    let (input, maintenance, value, _) = f.review(428).await;
    let (http, bytes) = f.confirm_for_send(&input, &value).await;
    f.vault.unavailable_for_get.store(true, Ordering::Relaxed);
    respond(
        http,
        "503 Service Unavailable",
        "",
        r#"{"error":"approval_unavailable","retry_after_s":0}"#,
    )
    .await;
    until(|| !f.send_row(&input).open).await;
    f.sign_in("returned-token");
    f.removal
        .shared
        .roster
        .removal_other_connection_status(false);
    f.advance(6_000);
    f.no_request().await;
    assert!(f.operation(&input).account_left);
    assert_eq!(f.send_row(&input).attempt, 1);
    f.vault.unavailable_for_get.store(false, Ordering::Relaxed);
    let (http, resent, bearer) = f.raw_request(FINAL).await;
    assert_eq!(resent, bytes);
    let claims = crate::rdv_renew::decode_token_claims::<
        crate::store::removal_other::RemovalOtherSignIn,
    >(bearer.as_deref().unwrap().strip_prefix("Bearer ").unwrap())
    .unwrap();
    assert_eq!(claims.token_id, "returned-token");
    let op = f.operation(&input);
    assert!(op.account_left);
    assert_eq!(op.sign_in, claims);
    respond(http, "200 OK", "", &final_reply(&decision(&op, "removed"))).await;
    f.expect_state(&input, State::Removed).await;
    abort(maintenance).await;
}

#[tokio::test]
async fn removal_other_interrupted_reservation_never_signs_again() {
    for (id, enabled, keep_body) in [
        (429, true, true),
        (430, true, false),
        (431, false, true),
        (432, false, false),
    ] {
        let mut f = Fixture::with_origin(true, true).await;
        let (input, maintenance, value, _) = f.review(id).await;
        abort(maintenance).await;
        let signer = f.confirm_signer(None);
        assert_eq!(
            f.removal
                .confirm(APP, &input.id, &value)
                .await
                .unwrap()
                .state,
            State::Confirming
        );
        let name = f.body_name(&input);
        until(|| {
            f.vault.get(&name).is_ok()
                && !f.removal.run().unwrap().accepted[&input.id].live_confirmation
        })
        .await;
        let body = f.vault.get(&name).unwrap();
        if !keep_body {
            f.vault.delete(&name, body.version).unwrap();
        }
        assert_eq!(signer.calls.load(Ordering::Relaxed), 1);
        f.restart(enabled);
        let restarted_signer = f.confirm_signer(None);
        let maintenance = f.maintain();
        if enabled && keep_body {
            let (http, sent, _) = f.raw_request(FINAL).await;
            assert_eq!(sent, body.bytes);
            assert!(f.send_row(&input).open);
            respond(
                http,
                "409 Conflict",
                "",
                r#"{"error":"attestation_expired"}"#,
            )
            .await;
            f.expect_state(&input, State::Expired).await;
        } else {
            assert_eq!(
                f.expect_state(&input, State::Refused).await.reason,
                Some(Refusal::RestartRequired)
            );
        }
        assert_eq!(restarted_signer.calls.load(Ordering::Relaxed), 0);
        f.no_request().await;
        abort(maintenance).await;
    }
}

#[tokio::test]
async fn removal_other_undated_not_decided_expires_without_a_send_after_restart() {
    let mut f = Fixture::with_origin(true, true).await;
    let (input, maintenance, value, _) = f.review(433).await;
    let (http, _) = f.confirm_for_send(&input, &value).await;
    respond(
        http,
        "429 Too Many Requests",
        "",
        r#"{"error":"rate_limited","retry_after_s":0}"#,
    )
    .await;
    until(|| !f.send_row(&input).open).await;
    assert_eq!(f.send_row(&input).outcome, Outcome::NotDecided);
    assert!(f.send_row(&input).time.first_service_ms.is_none());
    abort(maintenance).await;
    f.restart(true);
    let maintenance = f.maintain();
    until(|| f.removal.run().unwrap().accepted.contains_key(&input.id)).await;
    f.advance(6_000);
    f.no_request().await;
    assert_eq!(f.send_row(&input).attempt, 1);
    f.advance(25_000);
    f.expect_state(&input, State::Expired).await;
    f.no_request().await;
    abort(maintenance).await;
}

#[tokio::test]
async fn removal_other_recovery_uses_the_durable_browser_step_and_its_own_material() {
    use crate::removal_other::items::{CodeItem, ProofItem};
    for (id, step, material) in [
        (434, "waiting", false),
        (435, "code", true),
        (436, "code", false),
        (437, "completion open", true),
        (438, "completion open", false),
        (439, "proof", true),
        (440, "proof", false),
    ] {
        let mut f = Fixture::with_origin(true, true).await;
        let (input, _port, _) = f.start_browser(id).await;
        let write = |change: RemovalOtherChange| {
            let current = f.operation(&input);
            let result = f
                .removal
                .shared
                .store
                .removal_other_write(&current, now_ms(), |_| change.into())
                .unwrap();
            assert!(matches!(result, RemovalOtherWriteResult::Applied(_)));
        };
        let name = |kind| item_name(&input.id, &f.operation(&input).claim.attempt_id, kind);
        if step == "waiting" {
            let url = name(ItemKind::Url);
            let entry = f.vault.get(&url).unwrap();
            f.vault.delete(&url, entry.version).unwrap();
        } else {
            write(RemovalOtherChange::SaveCallback {
                expires_at_ms: now_ms() + 30_000,
            });
            if step != "code" || material {
                let code = CodeItem {
                    v: 1,
                    flow_id: ACCOUNT.into(),
                    code: URL_SAFE_NO_PAD.encode([3; 32]),
                };
                f.vault
                    .put(
                        &name(ItemKind::Code),
                        &serde_json::to_vec(&code).unwrap(),
                        None,
                        false,
                    )
                    .unwrap();
            }
            if step != "code" {
                write(RemovalOtherChange::MarkCompletion);
                let (attestation, expires_at_ms) = proof(TARGET);
                if material {
                    let proof = ProofItem { v: 1, attestation };
                    f.vault
                        .put(
                            &name(ItemKind::Proof),
                            &serde_json::to_vec(&proof).unwrap(),
                            None,
                            false,
                        )
                        .unwrap();
                }
                if step == "proof" {
                    write(RemovalOtherChange::SaveProof { expires_at_ms });
                }
            }
        }
        f.restart(true);
        let maintenance = f.maintain();
        if material {
            let path = if step == "code" {
                COMPLETE_CHALLENGE
            } else {
                REMOVAL_CHALLENGE
            };
            let (http, _) = f.request(path).await;
            let (status, error) = if step == "code" {
                ("409 Conflict", r#"{"error":"completion_expired"}"#)
            } else {
                ("409 Conflict", r#"{"error":"attestation_expired"}"#)
            };
            respond(http, status, "", error).await;
            f.expect_state(&input, State::Expired).await;
        } else {
            assert_eq!(
                f.expect_state(&input, State::Refused).await.reason,
                Some(Refusal::RestartRequired)
            );
        }
        f.no_request().await;
        abort(maintenance).await;
    }
}

#[tokio::test]
async fn removal_other_time_check_upgrade_or_account_deleted_stops_resends_for_the_run() {
    for (id, deleted) in [(441, false), (442, true)] {
        let mut f = Fixture::with_origin(true, true).await;
        let (input, maintenance, value, _) = f.review(id).await;
        let (http, _) = f.confirm_for_send(&input, &value).await;
        respond(
            http,
            "503 Service Unavailable",
            DATE,
            r#"{"error":"approval_unavailable","retry_after_s":0}"#,
        )
        .await;
        until(|| !f.send_row(&input).open).await;
        abort(maintenance).await;
        f.restart(true);
        let maintenance = f.maintain();
        until(|| f.removal.run().unwrap().accepted.contains_key(&input.id)).await;
        f.advance(6_000);
        let (http, _) = f.request(TIME).await;
        if deleted {
            respond(
                http,
                "403 Forbidden",
                DATE,
                r#"{"error":"account_deleted"}"#,
            )
            .await;
            until(|| {
                matches!(
                    f.removal.secrets.removal_other_credential_snapshot(),
                    Err(CredentialError::SignedOut)
                )
            })
            .await;
            assert_eq!(
                f.removal.state(APP, &input.id).await,
                Err(StateError::NotFound)
            );
            assert!(f.operation(&input).account_left);
        } else {
            respond(http, "426 Upgrade Required", DATE, "not-json").await;
            until(|| f.removal.route_closed(RemovalRoute::TimeCheck)).await;
            assert_eq!(
                f.removal
                    .state(APP, &input.id)
                    .await
                    .unwrap()
                    .update_required,
                Some(true)
            );
        }
        f.advance(15_000);
        f.no_request().await;
        assert_eq!(f.send_row(&input).attempt, 1);
        assert_eq!(f.send_row(&input).outcome, Outcome::Unknown);
        f.advance(24 * 60 * 60 * 1000);
        if deleted {
            until(|| {
                matches!(
                    f.operation(&input).step,
                    RemovalOtherStep::Finished(
                        crate::store::removal_other::RemovalOtherFinished::Unconfirmed { .. }
                    )
                )
            })
            .await;
            assert_eq!(
                f.removal.state(APP, &input.id).await,
                Err(StateError::NotFound)
            );
        } else {
            f.expect_state(&input, State::Unconfirmed).await;
        }
        abort(maintenance).await;
    }
}

#[tokio::test]
async fn removal_other_route_closed_between_open_and_post_records_not_sent() {
    let f = Fixture::with_origin(true, true).await;
    let (input, maintenance, value, _) = f.review(443).await;
    let (path, id, removal) = (
        f.root.join("store.db"),
        input.id.clone(),
        Arc::downgrade(&f.removal),
    );
    // Let another operation close the route only after the open attempt commits.
    *f.clock.1.lock().unwrap() = Some(Box::new(move || {
        let sql = rusqlite::Connection::open(&path).unwrap();
        let open: bool = sql
            .query_row(
                "SELECT coalesce(json_extract(operation_json, '$.step.Removing.send.open'), 0)
             FROM device_removal_other_operations WHERE id = ?1",
                [&id],
                |row| row.get(0),
            )
            .unwrap();
        if open {
            removal
                .upgrade()
                .unwrap()
                .observe_status(RemovalRoute::FinalPost, Some(426));
        }
        open
    }));
    assert_eq!(
        f.removal
            .confirm(APP, &input.id, &value)
            .await
            .unwrap()
            .state,
        State::Confirming
    );
    until(|| matches!(f.operation(&input).step, RemovalOtherStep::Removing { send, .. } if !send.open)).await;
    assert_eq!(f.send_row(&input).outcome, Outcome::NotDecided);
    assert_eq!(
        f.removal
            .state(APP, &input.id)
            .await
            .unwrap()
            .update_required,
        Some(true)
    );
    f.no_request().await;
    f.advance(31_000);
    f.expect_state(&input, State::Expired).await;
    f.no_request().await;
    abort(maintenance).await;
}

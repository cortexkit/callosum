use super::*;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

#[path = "confirm_tests.rs"]
mod confirm_tests;

const COMPLETE_CHALLENGE: &str = "/v1/machine/complete/challenge";
const COMPLETE: &str = "/v1/machine/complete";
const REMOVAL_CHALLENGE: &str = "/v1/device/removals/other/challenge";

impl Fixture {
    async fn start_browser(&self, id: u128) -> (StartInput, u16, Value) {
        let input = Self::input(id);
        let start = self.spawn(input.clone());
        let (post, params) = self.reach_post_allowing_orphans().await;
        let token = URL_SAFE_NO_PAD.encode([9; 32]);
        let url = format!(
            "http://{}/v1/machine/enroll?flow_id={ACCOUNT}&open_token={token}",
            self.service.local_addr().unwrap()
        );
        let reply = json!({"flow_id": ACCOUNT, "approval_url": url, "comparison_phrase": "blue tree", "expires_at_ms": now_ms() + 60_000});
        respond(
            post,
            "200 OK",
            &format!("CK-Removal-Scope: entry\r\nCK-Removal-Entries: rendezvous:{TARGET}\r\n"),
            &reply.to_string(),
        )
        .await;
        let accepted = result(start).await.unwrap();
        assert_eq!(accepted.state, State::Browser);
        assert_eq!(accepted.approval_url.unwrap().0, url);
        let port = params["loopback_port"].as_u64().unwrap() as u16;
        assert_ne!(
            params["ed25519_pubkey_hex"],
            self.removal
                .secrets
                .removal_other_actor()
                .unwrap()
                .ed25519_pubkey_hex
        );
        let op = self.operation(&input);
        let hand_name =
            super::super::items::item_name(&input.id, &op.claim.attempt_id, ItemKind::Hand);
        let hand: HandItem =
            serde_json::from_slice(&self.vault.get(&hand_name).unwrap().bytes).unwrap();
        assert_eq!(
            params["ed25519_pubkey_hex"],
            hex::encode(
                SigningKey::from_bytes(&hand.ed25519_seed)
                    .verifying_key()
                    .to_bytes()
            )
        );
        (input, port, params)
    }

    fn operation(&self, input: &StartInput) -> RemovalOtherOperation {
        self.removal
            .shared
            .store
            .removal_other_get(&input.id)
            .unwrap()
            .unwrap()
    }

    fn maintain(&self) -> tokio::task::JoinHandle<()> {
        let removal = Arc::clone(&self.removal);
        tokio::spawn(async move { removal.run_browser_maintenance().await })
    }

    async fn expect_state(&self, input: &StartInput, expected: State) -> StateReply {
        timeout(WAIT, async {
            loop {
                match self.removal.state(APP, &input.id).await {
                    Ok(reply) if reply.state == expected => return reply,
                    Ok(_) | Err(StateError::Unavailable) => {}
                    Err(error) => panic!("expected {expected:?}, got {error:?}"),
                }
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap()
    }
}

fn code_query(params: &Value, code: &str) -> String {
    format!(
        "/machine-enroll/complete?flow={ACCOUNT}&secret={}&code={code}",
        params["handoff_secret"].as_str().unwrap()
    )
}

async fn browser_get(port: u16, host_port: u16, path: &str) -> String {
    timeout(WAIT, async {
        let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        socket
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{host_port}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let mut reply = String::new();
        socket.read_to_string(&mut reply).await.unwrap();
        reply
    })
    .await
    .unwrap()
}

async fn callback_accepted(port: u16, path: &str) {
    let reply = browser_get(port, port, path).await;
    assert!(reply.starts_with("HTTP/1.1 303"));
    assert!(reply.contains("Location: /machine-enroll/result\r\n"));
    for header in [
        "Cache-Control: no-store",
        "Referrer-Policy: no-referrer",
        "Content-Security-Policy: default-src 'none'",
    ] {
        assert!(reply.contains(header));
    }
    // This also proves a duplicate won't be treated as a second accepted callback.
    assert!(browser_get(port, port, path)
        .await
        .starts_with("HTTP/1.1 400"));
    let clean = browser_get(port, port, "/machine-enroll/result").await;
    assert!(clean.starts_with("HTTP/1.1 200"));
    assert!(!clean.contains(path));
}

async fn abort(task: tokio::task::JoinHandle<()>) {
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}

async fn until(mut condition: impl FnMut() -> bool) {
    timeout(WAIT, async {
        while !condition() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn removal_other_idle_maintenance_waits_for_an_accepted_start() {
    let f = Fixture::with_origin(true, true).await;
    let task = f.maintain();
    let counts = &f.removal.maintenance_counts;
    until(|| counts.sweeps_completed.load(Ordering::Relaxed) == 1).await;
    sleep(Duration::from_secs(6)).await;
    assert_eq!(counts.reconciles.load(Ordering::Relaxed), 1);
    assert_eq!(counts.scans.load(Ordering::Relaxed), 1);
    assert_eq!(f.vault.list_calls.load(Ordering::Relaxed), 1);
    assert_eq!(f.vault.reads_of(""), 0);

    let (input, port, params) = f.start_browser(391).await;
    let decline = format!(
        "/machine-enroll/complete?flow={ACCOUNT}&secret={}&error=declined",
        params["handoff_secret"].as_str().unwrap()
    );
    callback_accepted(port, &decline).await;
    f.expect_state(&input, State::Cancelled).await;
    assert_eq!(counts.reconciles.load(Ordering::Relaxed), 1);
    abort(task).await;
}

#[tokio::test]
async fn removal_other_waiting_material_is_cached_and_recovery_wakes_a_deferred_sweep() {
    let f = Fixture::with_origin(true, true).await;
    let (input, _, _) = f.start_browser(392).await;
    let op = f.operation(&input);
    let worker = f.removal.spawn_browser_for_test(&op);
    abort(worker).await;
    let attempt = op.claim.attempt_id;
    let orphan = super::super::items::item_name(&input.id, &attempt, ItemKind::Code);
    f.vault
        .put(&orphan, b"uncommitted code", None, false)
        .unwrap();
    let before = (f.vault.reads_of(".hand"), f.vault.reads_of(".url"));

    let task = f.maintain();
    // Let both the startup sweep and the pending notification from the aborted
    // worker run while recovery is still waiting for its retry time.
    until(|| {
        f.removal
            .maintenance_counts
            .sweeps_completed
            .load(Ordering::Relaxed)
            >= 2
    })
    .await;
    assert!(f.vault.items.lock().unwrap().contains_key(&orphan));
    f.clock.0.store(5_001, Ordering::Relaxed);
    f.removal.maintenance_wake.notify_one();
    until(|| !f.vault.items.lock().unwrap().contains_key(&orphan)).await;

    for _ in 0..3 {
        assert!(f
            .removal
            .state(APP, &input.id)
            .await
            .unwrap()
            .approval_url
            .is_some());
        sleep(Duration::from_millis(800)).await;
    }
    assert_eq!(f.vault.reads_of(".hand") - before.0, 1);
    assert_eq!(f.vault.reads_of(".url") - before.1, 1);
    abort(task).await;
}

#[tokio::test]
async fn removal_other_aborted_start_wakes_sweep_after_a_late_vault_write() {
    let f = Fixture::with_origin(true, true).await;
    let maintenance = f.maintain();
    let counts = &f.removal.maintenance_counts;
    until(|| counts.sweeps_completed.load(Ordering::Relaxed) == 1).await;
    let input = Fixture::input(393);
    let Begin::Reserved(guard, _) = f.removal.begin(APP.into(), input).unwrap() else {
        panic!("start did not reserve the id")
    };
    let (in_write, release_write) = gate(".hand", &f.vault.held_write);
    let start = f.removal.spawn_start(guard);
    let (record, _) = f.request(RECORD).await;
    respond(
        record,
        "200 OK",
        "CK-Account-Features: removals-other\r\n",
        "{}",
    )
    .await;
    timeout(WAIT, in_write).await.unwrap().unwrap();
    abort(start).await;
    until(|| counts.sweeps_completed.load(Ordering::Relaxed) == 2).await;
    assert!(f.vault.items.lock().unwrap().is_empty());
    release_write.send(()).unwrap();
    until(|| counts.sweeps_completed.load(Ordering::Relaxed) == 3).await;
    assert_eq!(f.vault.sequence.load(Ordering::Relaxed), 1);
    assert!(f.vault.items.lock().unwrap().is_empty());
    abort(maintenance).await;
}

#[tokio::test]
async fn removal_other_callback_is_exact_and_retryable_until_the_code_step_commits() {
    let f = Fixture::with_origin(true, true).await;
    let (input, port, params) = f.start_browser(350).await;
    let task = f.maintain();
    let code = URL_SAFE_NO_PAD.encode([3; 32]);
    let valid = code_query(&params, &code);
    for (host, path) in [
        (0, valid.clone()),
        (port, valid.replace("/complete?", "/complete/other?")),
        (port, valid.replace(ACCOUNT, "other-flow")),
        (
            port,
            format!(
                "/machine-enroll/complete?flow={ACCOUNT}&secret={}&error=declined",
                URL_SAFE_NO_PAD.encode([8; 32])
            ),
        ),
        (port, format!("{valid}&code={code}")),
    ] {
        assert!(browser_get(port, host, &path)
            .await
            .starts_with("HTTP/1.1 400"));
    }
    // Fail precisely the code step, not the vault write. The browser can repeat
    // the same callback only because the first one was never acknowledged.
    let sql = rusqlite::Connection::open(f.root.join("store.db")).unwrap();
    sql.execute_batch("CREATE TRIGGER reject_code BEFORE UPDATE ON device_removal_other_operations WHEN instr(NEW.operation_json, 'CodeSaved') > 0 BEGIN SELECT RAISE(FAIL, 'test rejects code step'); END;").unwrap();
    assert!(browser_get(port, port, &valid)
        .await
        .starts_with("HTTP/1.1 400"));
    assert!(f
        .removal
        .state(APP, &input.id)
        .await
        .unwrap()
        .approval_url
        .is_some());
    sql.execute_batch("DROP TRIGGER reject_code").unwrap();
    callback_accepted(port, &valid).await;
    let (challenge, body, bearer) = f.request_with_bearer(COMPLETE_CHALLENGE).await;
    assert_eq!(body, json!({"flow_id": ACCOUNT, "completion_code": code}));
    assert_eq!(bearer, None);
    let waiting = f.removal.state(APP, &input.id).await.unwrap();
    assert_eq!(waiting.callback_received, Some(true));
    assert!(waiting.approval_url.is_none());
    respond(
        challenge,
        "409 Conflict",
        "",
        r#"{"error":"completion_expired"}"#,
    )
    .await;
    f.expect_state(&input, State::Expired).await;
    abort(task).await;
}

#[tokio::test]
async fn removal_other_browser_abort_releases_socket_and_recovers_the_same_url() {
    let f = Fixture::with_origin(true, true).await;
    let (input, port, params) = f.start_browser(351).await;
    let op = f.operation(&input);
    let task = f.removal.spawn_browser_for_test(&op);
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .is_err());
    abort(task).await;
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await.is_ok());
    assert!(f
        .removal
        .state(APP, &input.id)
        .await
        .unwrap()
        .approval_url
        .is_none());
    f.clock.0.store(5_001, Ordering::Relaxed);
    let task = f.maintain();
    timeout(WAIT, async {
        loop {
            if f.removal
                .state(APP, &input.id)
                .await
                .unwrap()
                .approval_url
                .is_some()
            {
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let declined = format!(
        "/machine-enroll/complete?flow={ACCOUNT}&secret={}&error=declined",
        params["handoff_secret"].as_str().unwrap()
    );
    callback_accepted(port, &declined).await;
    f.expect_state(&input, State::Cancelled).await;
    assert!(timeout(Duration::from_millis(40), f.service.accept())
        .await
        .is_err());
    abort(task).await;
}

fn gate(
    suffix: &'static str,
    access: &Mutex<Option<HeldWrite>>,
) -> (
    tokio::sync::oneshot::Receiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    *access.lock().unwrap() = Some(HeldWrite {
        suffix,
        entered,
        release: blocked,
    });
    (waiting, release)
}

#[tokio::test]
async fn removal_other_cancel_does_not_wait_for_code_write_or_url_read() {
    let f = Fixture::with_origin(true, true).await;
    let (input, port, params) = f.start_browser(352).await;
    // Take the fallback vault read before the browser worker has cached the URL.
    let (in_read, release_read) = gate(".url", &f.vault.held_read);
    let (removal, id) = (Arc::clone(&f.removal), input.id.clone());
    let state = tokio::spawn(async move { removal.state(APP, &id).await });
    timeout(WAIT, in_read).await.unwrap().unwrap();
    let task = f.maintain();
    let (in_write, release_write) = gate(".code", &f.vault.held_write);
    let query = code_query(&params, &URL_SAFE_NO_PAD.encode([3; 32]));
    let callback = tokio::spawn(async move { browser_get(port, port, &query).await });
    timeout(WAIT, in_write).await.unwrap().unwrap();
    assert_eq!(
        timeout(WAIT, f.removal.cancel(APP, &input.id))
            .await
            .unwrap()
            .unwrap()
            .state,
        State::Cancelled
    );
    release_read.send(()).unwrap();
    let current = timeout(WAIT, state).await.unwrap().unwrap().unwrap();
    assert_eq!(current.state, State::Cancelled);
    assert_eq!(current.approval_url, None);
    release_write.send(()).unwrap();
    assert!(timeout(WAIT, callback)
        .await
        .unwrap()
        .unwrap()
        .starts_with("HTTP/1.1 400"));
    timeout(WAIT, async {
        while !f.vault.list().unwrap().is_empty() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(timeout(Duration::from_millis(40), f.service.accept())
        .await
        .is_err());
    abort(task).await;
}

fn completion_challenge(params: &Value, code: &str, deadline: u64) -> (String, String, String) {
    let public = params["ed25519_pubkey_hex"].as_str().unwrap();
    let key_id = hex::encode(Sha256::digest(hex::decode(public).unwrap()));
    let code_id = hex::encode(Sha256::digest(URL_SAFE_NO_PAD.decode(code).unwrap()));
    let payload = json!({
        "account": ACCOUNT, "completion_code_hash": code_id, "expires_at_ms": deadline,
        "flow_id": ACCOUNT, "issued_at_ms": deadline - 10_000, "key_fingerprint": key_id,
        "kid": "test-key", "nonce": URL_SAFE_NO_PAD.encode([10; 32]), "purpose": "machine_complete",
        "signed_in_as": {"email": null, "github_login": null, "method": "passkey"}, "v": 1,
    });
    let sealed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(&payload).unwrap()),
        URL_SAFE_NO_PAD.encode([11; 32])
    );
    let transcript = format!("cortexkit-machine-complete|v1|account.cortexkit.io|{ACCOUNT}|{ACCOUNT}|{key_id}|{code_id}|{sealed}");
    (
        sealed.clone(),
        transcript,
        json!({"challenge": sealed, "expires_at_ms": deadline + 5_000}).to_string(),
    )
}

fn proof(target: &str) -> (String, u64) {
    let now = now_ms() / 1000;
    let payload = json!({
        "iss":"https://account.cortexkit.io", "aud":"cortexkit-account:step-up:device_remove", "account":ACCOUNT,
        "purpose":"step_up", "operation":"device_remove", "target":{"account":ACCOUNT,"device_id":target},
        "request_hash":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
        "auth_time":now, "iat":now, "exp":now + 300, "jti":ACCOUNT,
    });
    let token = format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"typ":"ck-step-up+jwt"}"#),
        URL_SAFE_NO_PAD.encode(payload.to_string()),
        URL_SAFE_NO_PAD.encode([12; 64])
    );
    (token, (now + 300) * 1000)
}

#[tokio::test]
async fn removal_other_completion_is_one_shot_and_proof_storage_precedes_challenge() {
    // Constructed service replies; verify completion against the fresh browser key sent at start.
    for (index, completion_status) in ["lost", "spent", "upgrade", "wrong target", "proof retry"]
        .into_iter()
        .enumerate()
    {
        let f = Fixture::with_origin(true, true).await;
        let (input, port, params) = f.start_browser(360 + index as u128).await;
        let task = f.maintain();
        let code = URL_SAFE_NO_PAD.encode([3; 32]);
        callback_accepted(port, &code_query(&params, &code)).await;
        let (challenge, _) = f.request(COMPLETE_CHALLENGE).await;
        let deadline = now_ms() + 20_000;
        let (sealed, transcript, body) = completion_challenge(&params, &code, deadline);
        respond(challenge, "200 OK", "", &body).await;
        let (completion, body, bearer) = f.request_with_bearer(COMPLETE).await;
        assert_eq!(bearer, None);
        assert_eq!(body["flow_id"], ACCOUNT);
        assert_eq!(body["completion_code"], code);
        assert_eq!(body["challenge"], sealed);
        let pubkey = hex::decode(params["ed25519_pubkey_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let signature =
            Signature::from_slice(&hex::decode(body["sig_hex"].as_str().unwrap()).unwrap())
                .unwrap();
        VerifyingKey::from_bytes(&pubkey)
            .unwrap()
            .verify_strict(transcript.as_bytes(), &signature)
            .unwrap();
        assert!(matches!(
            f.operation(&input).step,
            RemovalOtherStep::Browser {
                phase: crate::store::removal_other::RemovalOtherBrowser::CompletionMayHaveBeenSent,
                ..
            }
        ));
        assert_eq!(
            f.removal.state(APP, &input.id).await.unwrap().expires_at_ms,
            Some(deadline)
        );
        match completion_status {
            "lost" => drop(completion),
            "spent" => {
                respond(
                    completion,
                    "409 Conflict",
                    "",
                    r#"{"error":"completion_spent"}"#,
                )
                .await
            }
            "upgrade" => respond(completion, "426 Upgrade Required", "", "not json").await,
            "wrong target" => {
                respond(
                    completion,
                    "200 OK",
                    "",
                    &json!({"attestation":proof(&"33".repeat(32)).0}).to_string(),
                )
                .await
            }
            "proof retry" => {
                *f.vault.failed_write.lock().unwrap() = Some((".proof", true));
                let (attestation, decision_deadline) = proof(TARGET);
                respond(
                    completion,
                    "200 OK",
                    "",
                    &json!({"attestation":attestation}).to_string(),
                )
                .await;
                // A failed put can have stored the item. That alone does not let the next request out.
                timeout(WAIT, async {
                    while f.vault.failed_write.lock().unwrap().is_some() {
                        sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
                assert_eq!(
                    f.removal.state(APP, &input.id).await.unwrap().expires_at_ms,
                    Some(deadline)
                );
                let (challenge, body, _) = f.request_with_bearer(REMOVAL_CHALLENGE).await;
                assert_eq!(body, json!({"target_device_id":TARGET}));
                assert_eq!(
                    f.removal.state(APP, &input.id).await.unwrap().expires_at_ms,
                    Some(decision_deadline)
                );
                respond(
                    challenge,
                    "429 Too Many Requests",
                    "",
                    r#"{"error":"rate_limited","retry_after_s":3600}"#,
                )
                .await;
            }
            _ => unreachable!(),
        }
        let refused = f.expect_state(&input, State::Refused).await;
        use crate::store::removal_other::RemovalOtherRefusal as Refusal;
        if completion_status == "proof retry" {
            assert_eq!(refused.reason, Some(Refusal::RateLimited));
            assert_eq!(refused.retry_after_ms, Some(3_600_000));
            f.clock.0.store(600_000, Ordering::Relaxed);
            assert_eq!(
                f.removal
                    .state(APP, &input.id)
                    .await
                    .unwrap()
                    .retry_after_ms,
                Some(3_000_000)
            );
        } else {
            assert_eq!(refused.reason, Some(Refusal::RestartRequired));
            if completion_status == "upgrade" {
                assert_eq!(
                    f.removal.start(APP, Fixture::input(369)).await,
                    Err(StartError::update_required())
                );
            }
        }
        assert!(timeout(Duration::from_millis(40), f.service.accept())
            .await
            .is_err());
        abort(task).await;
    }
}

#[tokio::test]
async fn removal_other_sweep_retries_failed_listing_without_touching_a_live_claim() {
    let f = Fixture::with_origin(true, true).await;
    let start = f.spawn(Fixture::input(370));
    let (post, _) = f.reach_post().await;
    let hand = f.vault.list().unwrap().into_iter().next().unwrap();
    let orphan = format!("rm-other.{:032x}.{:016x}.code", 371, 1);
    f.vault.put(&orphan, b"orphan", None, false).unwrap();
    f.vault.unavailable_for_list.store(true, Ordering::Relaxed);
    let task = f.maintain();
    // Wait for the maintenance task to observe the outage before making the vault readable.
    timeout(WAIT, async {
        while f.vault.failed_listings.load(Ordering::Relaxed) == 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    f.vault.unavailable_for_list.store(false, Ordering::Relaxed);
    f.clock.0.store(5_001, Ordering::Relaxed);
    timeout(WAIT, async {
        while f.vault.get(&orphan).is_ok() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(f.vault.get(&hand).is_ok());
    drop(post);
    assert_eq!(result(start).await, Err(StartReason::Unavailable.into()));
    abort(task).await;
}

fn removal_challenge(actor: &str, id: &str, expires: u64) -> String {
    removal_challenge_generation(actor, id, expires, "7")
}

fn removal_challenge_generation(actor: &str, id: &str, expires: u64, generation: &str) -> String {
    use fed_core::rdv::{approval_wire::fingerprint_code, device_approval as wire};
    let nonce = URL_SAFE_NO_PAD.encode([13; 32]);
    let ed = "22".repeat(32);
    let (fingerprint, _) = fingerprint_code("rendezvous", TARGET, &ed, Some(TARGET)).unwrap();
    let transcript = wire::Removal {
        account: ACCOUNT.parse().unwrap(),
        lifecycle_generation: "1".parse().unwrap(),
        removal_id: ACCOUNT.parse().unwrap(),
        removal_version: "1".parse().unwrap(),
        kind: wire::RemovalKind::Revoke,
        target: wire::DeviceId::parse(wire::Roster::Rendezvous, TARGET).unwrap(),
        target_approval_generation: generation.parse().unwrap(),
        target_approval_fingerprint: fingerprint.parse().unwrap(),
        actor: actor.parse().unwrap(),
        actor_approval_generation: "1".parse().unwrap(),
        actor_key_id: "-".parse().unwrap(),
        challenge: wire::Challenge {
            id: id.parse().unwrap(),
            nonce: nonce.parse().unwrap(),
            expires_at_ms: expires.to_string().parse().unwrap(),
        },
    }
    .build(wire::RemovalAction::Authorize)
    .unwrap();
    json!({
        "challenge_id": id, "nonce": nonce, "expires_at_ms": expires.to_string(), "account": ACCOUNT,
        "lifecycle_generation": "1", "removal_id": ACCOUNT, "removal_version": "1", "action": "authorize", "kind": "revoke",
        "target_roster": "rendezvous", "target_device_id": TARGET, "target_approval_generation": generation, "target_approval_fingerprint": fingerprint,
        "ed25519_pubkey_hex": ed, "x25519_pubkey_hex": TARGET, "actor_roster": "rendezvous", "actor_device_id": actor,
        "actor_approval_generation": "1", "actor_key_id": "-", "transcript": transcript.as_str(),
    }).to_string()
}

impl Fixture {
    async fn reach_challenge(
        &self,
        id: u128,
    ) -> (StartInput, tokio::task::JoinHandle<()>, TcpStream, u64) {
        let (input, port, params) = self.start_browser(id).await;
        let task = self.maintain();
        let code = URL_SAFE_NO_PAD.encode([3; 32]);
        callback_accepted(port, &code_query(&params, &code)).await;
        let (challenge, _) = self.request(COMPLETE_CHALLENGE).await;
        let (_, _, body) = completion_challenge(&params, &code, now_ms() + 20_000);
        respond(challenge, "200 OK", "", &body).await;
        let (complete, _) = self.request(COMPLETE).await;
        let (attestation, proof_expiry) = proof(TARGET);
        respond(
            complete,
            "200 OK",
            "",
            &json!({"attestation":attestation}).to_string(),
        )
        .await;
        let (challenge, _) = self.request(REMOVAL_CHALLENGE).await;
        (input, task, challenge, proof_expiry)
    }
}

#[tokio::test]
async fn removal_other_challenge_with_no_live_list_keeps_only_generation_and_warning() {
    let f = Fixture::with_origin(true, true).await;
    let (input, task, challenge, proof_expiry) = f.reach_challenge(380).await;
    let roster = &f.removal.shared.roster;
    roster.removal_other_connection_status(false);
    let actor = f.removal.secrets.removal_other_actor().unwrap();
    let [phone, unlabelled, unknown, superseded] =
        ["61", "62", "63", "64"].map(|key| key.repeat(32));
    let sql = rusqlite::Connection::open(f.root.join("store.db")).unwrap();
    for (key, name) in [
        (&phone, "Pocket"),
        (&unlabelled, "Desk link"),
        (&superseded, "Old name"),
    ] {
        sql.execute(
            "INSERT INTO qr_account_devices VALUES (?1, ?2)",
            [key.as_str(), name],
        )
        .unwrap();
    }
    sql.execute("INSERT INTO rdv_registry_platform (peer_pubkey_hex, platform, updated_ms) VALUES (?1, 'ios', 0)", [&phone]).unwrap();
    sql.execute(
        "INSERT INTO rdv_supersession VALUES (?1, '10', 'enrollment', '1')",
        [&superseded],
    )
    .unwrap();
    let headers = format!("CK-Removal-Scope: account\r\nCK-Removal-Entries: rendezvous:{TARGET}, machine:{ACCOUNT}, rendezvous:{phone}, rendezvous:{unlabelled}, rendezvous:{unknown}, rendezvous:{superseded}\r\n");
    let first = removal_challenge(&actor.x25519_pubkey_hex, ACCOUNT, now_ms() + 30_000);
    respond(
        challenge,
        "200 OK",
        &format!("{headers}CK-Last-Approver: true\r\n"),
        &first,
    )
    .await;
    timeout(WAIT, async {
        while f.operation(&input).approval_generation.as_deref() != Some("7") {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let without_review = f.removal.state(APP, &input.id).await.unwrap();
    assert_eq!(without_review.state, State::Browser);
    assert_eq!(without_review.expires_at_ms, Some(proof_expiry));
    assert_eq!(without_review.last_approver_warning, Some(true));
    assert_eq!(without_review.review, None);

    let generation = roster.begin_reconnect();
    roster.removal_other_connection_status(true);
    let binding = f
        .removal
        .shared
        .store
        .qr_account_binding()
        .unwrap()
        .unwrap();
    roster.note_removal_other_snapshot(generation, &binding);
    assert!(timeout(Duration::from_millis(40), f.service.accept())
        .await
        .is_err());
    f.clock.0.store(6_000, Ordering::Relaxed);
    let (challenge, _) = f.request(REMOVAL_CHALLENGE).await;
    let replace_id = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
    let deadline = now_ms() + 35_000;
    let replacement = removal_challenge(&actor.x25519_pubkey_hex, replace_id, deadline);
    respond(challenge, "200 OK", &headers, &replacement).await;
    let review = f.expect_state(&input, State::Review).await;
    assert_eq!(review.expires_at_ms, Some(deadline));
    let expected = json!({
        "operation_id": input.id, "account": ACCOUNT, "challenge_id": replace_id, "actor": actor,
        "target": {"x25519_pubkey_hex":TARGET,"ed25519_pubkey_hex":"22".repeat(32),"enrollment_id":ACCOUNT,"kind":"computer"},
        "expires_at_ms": deadline, "scope":"account", "last_approver_warning":true,
        "entries":[
            {"roster":"rendezvous","device_id":TARGET,"kind":"computer","name":"Target"},
            {"roster":"machine","device_id":ACCOUNT,"kind":"computer"},
            {"roster":"rendezvous","device_id":phone,"kind":"phone","name":"Pocket"},
            {"roster":"rendezvous","device_id":unlabelled,"kind":"connection","name":"Desk link"},
            {"roster":"rendezvous","device_id":unknown,"kind":"connection"},
            {"roster":"rendezvous","device_id":superseded,"kind":"connection"},
        ],
    });
    let actual = serde_json::to_value(&review).unwrap();
    assert_eq!(actual["entries"], expected["entries"]);
    assert_eq!(actual["scope"], expected["scope"]);
    let digest = hex::encode(Sha256::digest(serde_jcs::to_vec(&expected).unwrap()));
    assert_eq!(review.review.as_deref(), Some(digest.as_str()));
    abort(task).await;
    sql.execute("UPDATE qr_account_devices SET name = 'Renamed'", [])
        .unwrap();

    // Recover the durable review and check the proof once, not on each deadline check.
    until(|| !f.removal.run().unwrap().accepted[&input.id].running).await;
    let before = f.vault.reads_of(".proof");
    f.clock.0.store(12_000, Ordering::Relaxed);
    let task = f.maintain();
    until(|| f.vault.reads_of(".proof") > before).await;
    sleep(Duration::from_millis(2_400)).await;
    let recovered = f.expect_state(&input, State::Review).await;
    assert_eq!(recovered.review, review.review);
    assert_eq!(recovered.entries, review.entries);
    assert_eq!(f.vault.reads_of(".proof") - before, 1);
    assert_eq!(
        f.removal
            .maintenance_counts
            .reconciles
            .load(Ordering::Relaxed),
        1
    );
    abort(task).await;
}

#[tokio::test]
async fn removal_other_completion_route_closed_after_mark_restores_the_code_step() {
    let f = Fixture::with_origin(true, true).await;
    let (input, port, params) = f.start_browser(390).await;
    let task = f.maintain();
    let code = URL_SAFE_NO_PAD.encode([3; 32]);
    callback_accepted(port, &code_query(&params, &code)).await;
    let (challenge, _) = f.request(COMPLETE_CHALLENGE).await;
    let deadline = now_ms() + 20_000;
    let (_, _, body) = completion_challenge(&params, &code, deadline);
    let (path, id, removal) = (
        f.root.join("store.db"),
        input.id.clone(),
        Arc::downgrade(&f.removal),
    );
    // Close the route as soon as the mark is observable from another connection,
    // just as another operation can receive a 426 while this one is preparing to send.
    *f.clock.1.lock().unwrap() = Some(Box::new(move || {
        let sql = rusqlite::Connection::open(&path).unwrap();
        let marked: bool = sql.query_row(
            "SELECT instr(operation_json, 'CompletionMayHaveBeenSent') > 0 FROM device_removal_other_operations WHERE id = ?1",
            [&id], |row| row.get(0),
        ).unwrap();
        if marked {
            removal
                .upgrade()
                .unwrap()
                .observe_status(RemovalRoute::Complete, Some(426));
        }
        marked
    }));
    respond(challenge, "200 OK", "", &body).await;
    let restored = timeout(WAIT, async {
        loop {
            let reply = f.removal.state(APP, &input.id).await.unwrap();
            if reply.update_required == Some(true)
                && matches!(
                    f.operation(&input).step,
                    RemovalOtherStep::Browser {
                        phase: crate::store::removal_other::RemovalOtherBrowser::CodeSaved,
                        ..
                    }
                )
            {
                break reply;
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(restored.expires_at_ms, Some(deadline));
    assert_eq!(restored.callback_received, Some(true));
    let names = f.vault.list().unwrap();
    assert!(names.iter().any(|name| name.ends_with(".hand")));
    assert!(names.iter().any(|name| name.ends_with(".code")));
    assert!(timeout(Duration::from_millis(40), f.service.accept())
        .await
        .is_err());
    f.clock.0.store(45_000, Ordering::Relaxed);
    f.expect_state(&input, State::Expired).await;
    abort(task).await;
}

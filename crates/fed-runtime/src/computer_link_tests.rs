use super::*;
use ed25519_dalek::{Signature, VerifyingKey};
use fed_core::identity::DeviceKeypair;
use serde_json::Value;
use std::{cell::Cell, net::Ipv4Addr};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

const ACCOUNT: &str = "01K00000000000000000000080";
const OTHER_ACCOUNT: &str = "01K00000000000000000000081";
const VAULT_TOKEN: &str = "synthetic-vault-bearer";
const WAIT: Duration = Duration::from_secs(30);

struct Vault<'a>(&'a str, Option<&'static str>);

#[async_trait::async_trait]
impl LocalManagementCall for Vault<'_> {
    async fn call_management(
        &self,
        module: &str,
        body: Vec<u8>,
        _: Duration,
    ) -> Result<Vec<u8>, String> {
        assert_eq!(module, "claustrum");
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({
                "method": "credential.account_token", "params": {"audience": "cortexkit-computer-link"}
            })
        );
        let result = match self.1 {
            Some(code) => json!({"error":{"code":code,"class":"permanent","message":VAULT_TOKEN}}),
            None => {
                json!({"jwt":VAULT_TOKEN,"account":self.0,"audience":AUDIENCE,"expires_at_ms":1800000900000u64})
            }
        };
        Ok(json!({"result":result}).to_string().into_bytes())
    }
}

async fn listener() -> (TcpListener, RemovalClient) {
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = server.local_addr().unwrap();
    let client = RemovalClient::with_test_account_origin(
        &fed_core::profile::RendezvousConfig {
            control_url: format!("ws://{addr}/v1/connect"),
            relay_base_url: format!("ws://{addr}/v1/relay"),
            allow_insecure_relay: true,
            allow_insecure_enrollment: true,
        },
        format!("http://{addr}").parse().unwrap(),
    )
    .unwrap();
    (server, client)
}

async fn request(server: &TcpListener, path: &str) -> (TcpStream, Value) {
    timeout(WAIT, async {
        let mut socket = BufReader::new(server.accept().await.unwrap().0);
        let mut line = String::new();
        socket.read_line(&mut line).await.unwrap();
        assert_eq!(line.trim_end(), format!("POST {path} HTTP/1.1"));
        let mut len = None;
        let mut auth = None;
        let mut cache = None;
        loop {
            line.clear();
            assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            match name.to_ascii_lowercase().as_str() {
                "content-length" => len = Some(value.trim().parse::<usize>().unwrap()),
                "authorization" => auth = Some(value.trim().to_owned()),
                "cache-control" => cache = Some(value.trim().to_owned()),
                _ => {}
            }
        }
        assert_eq!(auth, Some(format!("Bearer {VAULT_TOKEN}")));
        assert_eq!(cache.as_deref(), Some("no-store"));
        let mut body = vec![0; len.unwrap()];
        socket.read_exact(&mut body).await.unwrap();
        (socket.into_inner(), serde_json::from_slice(&body).unwrap())
    })
    .await
    .unwrap_or_else(|_| panic!("missing {path}"))
}

async fn respond(mut socket: TcpStream, status: u16, body: Value) {
    let body = body.to_string();
    socket.write_all(format!(
        "HTTP/1.1 {status} reply\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    ).as_bytes()).await.unwrap();
}

fn vector() -> Value {
    serde_json::from_str(include_str!(
        "../../../test-vectors/computer-link-v1/cases.json"
    ))
    .unwrap()
}

#[tokio::test]
async fn pass_checks_binding_and_fences_then_signs_only_the_published_line() {
    let vector = vector();
    let mut secret = [8; 65];
    secret[0] = 1;
    secret[33..].fill(7);
    let device = DeviceKeypair::from_secret_bytes(&secret).unwrap();
    let device_id = device.public().to_hex();
    let signer = device.require_cloud_signing_key().unwrap();

    for (case, expected, signed) in [
        ("ordinary", Ok(Outcome::Linked), 1),
        ("already linked", Ok(Outcome::AlreadyLinked), 0),
        ("another account", Err(Outcome::Mismatch), 0),
        ("another device", Err(Outcome::Mismatch), 0),
        ("account changed", Err(Outcome::Fenced), 0),
        ("identity changed", Err(Outcome::Fenced), 0),
        ("fence closed during signing", Err(Outcome::Fenced), 1),
        ("old vault", Err(Outcome::VaultNotFound), 0),
    ] {
        let (server, client) = listener().await;
        let signed_count = Cell::new(0);
        let active_account = CancellationToken::new();
        let current_device = Cell::new(device_id.as_str());
        let pass = Pass {
            account: ACCOUNT,
            device_id: &device_id,
            current: || !active_account.is_cancelled() && current_device.get() == device_id,
            sign: |line: &str| {
                assert_eq!(line, vector["line"].as_str().unwrap());
                signed_count.set(signed_count.get() + 1);
                if case == "fence closed during signing" {
                    active_account.cancel();
                }
                hex::encode(signer.sign(line.as_bytes()))
            },
        };
        let vault = Vault(ACCOUNT, (case == "old vault").then_some("not_found"));
        let service = async {
            if case == "old vault" {
                return;
            }
            let (socket, body) = request(&server, "/v1/machine/link/challenge").await;
            assert_eq!(body, vector["challenge_request"]);
            let mut reply = vector["challenge_reply"].clone();
            match case {
                "already linked" => reply["linked"] = json!(true),
                "another account" => reply["account_id"] = json!(OTHER_ACCOUNT),
                "another device" => reply["device_id"] = json!("0".repeat(64)),
                "account changed" => active_account.cancel(),
                "identity changed" => current_device.set("replaced"),
                _ => {}
            }
            respond(socket, 200, reply).await;
            if case == "ordinary" {
                let (socket, body) = request(&server, "/v1/machine/link").await;
                assert_eq!(body, vector["link_request"]);
                respond(
                    socket,
                    200,
                    json!({
                        "linked":{"roster":"rendezvous","device_id":device_id},
                        "separated":[{"roster":"machine","device_id":OTHER_ACCOUNT}]
                    }),
                )
                .await;
            }
        };
        let (outcome, ()) = tokio::join!(pass.attempt(&vault, &client), service);
        assert_eq!(outcome, expected, "{case}");
        assert_eq!(signed_count.get(), signed, "{case}");
        assert!(
            timeout(Duration::from_millis(20), server.accept())
                .await
                .is_err(),
            "extra request: {case}"
        );
    }
}

#[test]
fn challenge_requires_visible_ascii_through_1024_bytes_and_a_machine_key_ulid() {
    let vector = vector();
    let device = vector["challenge_request"]["device_id"].as_str().unwrap();
    let mut reply: Challenge = serde_json::from_value(vector["challenge_reply"].clone()).unwrap();
    for (challenge, valid) in [
        ("!".into(), true),
        ("~".repeat(620), true),
        ("|".repeat(1_024), true),
        ("!".repeat(1_025), false),
        (String::new(), false),
        ("has space".into(), false),
        ("newline\n".into(), false),
        ("unicode☀".into(), false),
    ] {
        reply.challenge = challenge;
        assert_eq!(checked_line(ACCOUNT, device, &reply).is_ok(), valid);
    }
    reply.challenge = "valid".into();
    for (key, valid) in [
        ("01K00000000000000000000C11", true),
        ("01k00000000000000000000c11", false),
        ("81K00000000000000000000C11", false),
        ("a", false),
        ("01K00000000000000000000|11", false),
    ] {
        reply.key_id = key.into();
        assert_eq!(
            checked_line(ACCOUNT, device, &reply).is_ok(),
            valid,
            "{key}"
        );
    }
}

#[tokio::test]
async fn refusals_are_classified_from_the_status_and_code_without_using_the_message() {
    let (server, client) = listener().await;
    let vector = vector();
    let device = vector["challenge_request"]["device_id"].as_str().unwrap();
    for (status, code, retry_after, expected) in [
        (409, "former_half_in_use", None, Outcome::FormerHalfInUse),
        (409, "removal_pending", None, Outcome::RemovalPending),
        (403, "device_pending", None, Outcome::DevicePending),
        (409, "challenge_expired", None, Outcome::ChallengeExpired),
        (
            503,
            "account_check_unavailable",
            Some(u64::MAX),
            Outcome::Unavailable(HOUR),
        ),
        (
            503,
            "account_check_unavailable",
            Some(0),
            Outcome::Unavailable(MIN_RETRY),
        ),
        (404, "link_target_not_found", None, Outcome::Terminal),
        (401, "auth_failed", None, Outcome::Terminal),
        (401, "machine_revoked", None, Outcome::Terminal),
        (403, "account_not_active", None, Outcome::Terminal),
        (403, "account_deleted", None, Outcome::Terminal),
        (401, "signature_invalid", None, Outcome::Terminal),
        (400, "invalid_request", None, Outcome::Terminal),
        (409, "invalid_request", None, Outcome::InvalidReply),
        (
            503,
            "account_check_unavailable",
            None,
            Outcome::InvalidReply,
        ),
        (409, VAULT_TOKEN, None, Outcome::InvalidReply),
    ] {
        let service = async {
            let (socket, _) = request(&server, "/v1/machine/link/challenge").await;
            let mut reply = json!({"error":code,"message":VAULT_TOKEN});
            if let Some(seconds) = retry_after {
                reply["retry_after_s"] = json!(seconds);
            }
            respond(socket, status, reply).await;
        };
        let (reply, ()) =
            tokio::join!(client.computer_link_challenge(VAULT_TOKEN, device), service);
        let Err(reply) = reply else {
            panic!("expected refusal {code}");
        };
        assert_eq!(service_refusal(reply), expected, "{code}");
    }
}

fn recorded_signature<'a>(line: &str, proof: &'a Value) -> &'a str {
    assert_eq!(line, proof["signed_line"].as_str().unwrap());
    let recorded = proof["request"]["signature"].as_str().unwrap();
    let signature = Signature::from_slice(&hex::decode(recorded).unwrap()).unwrap();
    let public = hex::decode(proof["public_key_hex"].as_str().unwrap()).unwrap();
    VerifyingKey::from_bytes(&public.try_into().unwrap())
        .unwrap()
        .verify_strict(line.as_bytes(), &signature)
        .unwrap();
    recorded
}

fn verify_recorded_line(challenge: &Value, proof: &Value) {
    let mut challenge: Challenge = serde_json::from_value(challenge.clone()).unwrap();
    assert_eq!(
        challenge.challenge,
        proof["request"]["challenge"].as_str().unwrap()
    );
    // The cloud also records an idempotent second POST. Check its proof without
    // asking the live pass to sign a challenge marked as already linked.
    challenge.linked = false;
    let line = checked_line(&challenge.account_id, &challenge.device_id, &challenge)
        .unwrap()
        .unwrap();
    recorded_signature(&line, proof);
}

async fn respond_recording(socket: TcpStream, reply: &Value) {
    respond(
        socket,
        reply["status"].as_u64().unwrap().try_into().unwrap(),
        reply["body"].clone(),
    )
    .await;
}

async fn replay_cloud_pass(
    server: &TcpListener,
    client: &RemovalClient,
    challenge: &Value,
    proof: &Value,
    link_reply: &Value,
    challenge_refusal: Option<&Value>,
) -> Result<Outcome, Outcome> {
    let account = challenge["account_id"].as_str().unwrap();
    let device_id = challenge["device_id"].as_str().unwrap();
    let should_sign = challenge_refusal.is_none() && !challenge["linked"].as_bool().unwrap();
    let count = Cell::new(0);
    let pass = Pass {
        account,
        device_id,
        current: || true,
        sign: |line: &str| {
            count.set(count.get() + 1);
            recorded_signature(line, proof).to_owned()
        },
    };
    let service = async {
        let (socket, body) = request(server, "/v1/machine/link/challenge").await;
        assert_eq!(body, json!({"device_id":device_id}));
        if let Some(refusal) = challenge_refusal {
            respond_recording(socket, refusal).await;
            return;
        }
        respond(socket, 200, challenge.clone()).await;
        if should_sign {
            let (socket, body) = request(server, "/v1/machine/link").await;
            assert_eq!(body, proof["request"]);
            respond_recording(socket, link_reply).await;
        }
    };
    let vault = Vault(account, None);
    let (outcome, ()) = tokio::join!(pass.attempt(&vault, client), service);
    assert_eq!(count.get(), usize::from(should_sign));
    assert!(timeout(Duration::from_millis(20), server.accept())
        .await
        .is_err());
    outcome
}

#[tokio::test]
async fn replays_all_nine_cloud_computer_link_recordings() {
    let samples: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/computer-link-v1/samples.json"
    ))
    .unwrap();
    let cases = samples["cases"].as_array().unwrap();
    let expected = [
        Ok(Outcome::Linked),
        Ok(Outcome::Linked),
        Ok(Outcome::Linked),
        Ok(Outcome::AlreadyLinked),
        Ok(Outcome::Linked),
        Err(Outcome::FormerHalfInUse),
        Err(Outcome::RemovalPending),
        Err(Outcome::ChallengeExpired),
        Err(Outcome::Terminal),
    ];
    assert_eq!(samples["format"], "computer-link-v1");
    assert_eq!(cases.len(), expected.len());
    let (server, client) = listener().await;
    for (case, expected) in cases.iter().zip(expected) {
        let challenge = &case["challenge"];
        let proof = &case["proof"];
        verify_recorded_line(challenge, proof);
        assert_eq!(
            replay_cloud_pass(&server, &client, challenge, proof, &case["reply"], None).await,
            expected,
            "{}",
            case["name"]
        );
        if let Some(wrong_key) = case.get("wrong_key") {
            assert_ne!(
                proof["public_key_hex"],
                wrong_key["proof"]["public_key_hex"]
            );
            assert_eq!(
                replay_cloud_pass(
                    &server,
                    &client,
                    challenge,
                    &wrong_key["proof"],
                    &wrong_key["reply"],
                    None,
                )
                .await,
                Err(Outcome::Terminal)
            );
        }
        if let Some(wrong_account) = case.get("wrong_account") {
            let wrong_proof = &wrong_account["proof"];
            let wrong_line = wrong_proof["signed_line"].as_str().unwrap();
            let mut wrong_challenge = challenge.clone();
            wrong_challenge["account_id"] = json!(wrong_line.split('|').nth(1).unwrap());
            verify_recorded_line(&wrong_challenge, wrong_proof);
            let wrong_challenge: Challenge = serde_json::from_value(wrong_challenge).unwrap();
            assert_eq!(
                checked_line(
                    challenge["account_id"].as_str().unwrap(),
                    &wrong_challenge.device_id,
                    &wrong_challenge
                ),
                Err(Outcome::Mismatch)
            );

            // Replay the service refusals without making the live signer produce
            // a proof for any account other than the one in its current session.
            for (proof, reply) in [
                (wrong_proof, &wrong_account["reply"]),
                (proof, &case["cross_account_reply"]),
            ] {
                let service = async {
                    let (socket, body) = request(&server, "/v1/machine/link").await;
                    assert_eq!(body, proof["request"]);
                    respond_recording(socket, reply).await;
                };
                let request = &proof["request"];
                let (result, ()) = tokio::join!(
                    client.computer_link(
                        VAULT_TOKEN,
                        request["challenge"].as_str().unwrap(),
                        request["signature"].as_str().unwrap(),
                    ),
                    service
                );
                let Err(refusal) = result else {
                    panic!("expected a cross-account refusal");
                };
                assert_eq!(service_refusal(refusal), Outcome::Terminal);
            }
        }
        if let Some(refusal) = case.get("challenge_reply") {
            assert_eq!(
                replay_cloud_pass(
                    &server,
                    &client,
                    challenge,
                    proof,
                    &case["reply"],
                    Some(refusal)
                )
                .await,
                Err(Outcome::Terminal)
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn clock_bounds_waits_and_resumes_daily_or_after_approval() {
    let (approval, mut watch) = watch::channel(Some(true));
    let mut retry = Retry::default();
    let spread = || Duration::from_secs(17);
    for (outcome, duration) in [
        (Outcome::AlreadyLinked, DAY + spread()),
        (Outcome::Linked, DAY + spread()),
        (Outcome::FormerHalfInUse, DAY + spread()),
        (Outcome::Terminal, DAY + spread()),
        (Outcome::Mismatch, DAY + spread()),
        (Outcome::RemovalPending, HOUR),
        (Outcome::DevicePending, HOUR),
        (Outcome::Unavailable(MIN_RETRY), MIN_RETRY),
        (
            Outcome::Unavailable(Duration::from_secs(23)),
            Duration::from_secs(23),
        ),
        (Outcome::Unavailable(HOUR), HOUR),
        (Outcome::ChallengeExpired, Duration::ZERO),
        (Outcome::ChallengeExpired, MIN_RETRY),
    ] {
        let now = Instant::now();
        wait(retry.schedule(outcome, spread), &mut watch).await;
        assert_eq!(now.elapsed(), duration);
    }

    for (step, seconds) in [10, 20, 40, 80, 160, 320, 640, 1_280, 2_560, 3_600, 3_600]
        .into_iter()
        .enumerate()
    {
        let now = Instant::now();
        let outcome = if step % 2 == 0 {
            Outcome::VaultNotFound
        } else {
            Outcome::Offline
        };
        wait(retry.schedule(outcome, spread), &mut watch).await;
        assert_eq!(
            now.elapsed(),
            Duration::from_secs(seconds),
            "backoff step {step}"
        );
    }

    approval.send_replace(Some(false));
    watch.borrow_and_update();
    let now = Instant::now();
    let approve = async {
        tokio::time::sleep(Duration::from_secs(9)).await;
        approval.send_replace(Some(true));
    };
    tokio::join!(
        wait(retry.schedule(Outcome::DevicePending, spread), &mut watch),
        approve
    );
    assert_eq!(now.elapsed(), Duration::from_secs(9));
}

#[tokio::test(start_paused = true)]
async fn session_asks_again_the_next_day_and_soon_after_the_vault_knew_no_right() {
    let (_approval, mut watcher) = watch::channel(Some(true));
    let now = Instant::now();
    let calls = Cell::new(0);
    run_session(
        || {
            let call = calls.get();
            calls.set(call + 1);
            std::future::ready(match call {
                0 => {
                    assert_eq!(now.elapsed(), Duration::ZERO);
                    Ok(Outcome::Linked)
                }
                1 => {
                    assert_eq!(now.elapsed(), DAY + HOUR);
                    Err(Outcome::ChallengeExpired)
                }
                2 => {
                    assert_eq!(now.elapsed(), DAY + HOUR);
                    Err(Outcome::ChallengeExpired)
                }
                3 => {
                    assert_eq!(now.elapsed(), DAY + HOUR + MIN_RETRY);
                    Err(Outcome::VaultNotFound)
                }
                4 => {
                    // The second step of the growing wait: the expired challenge took the first.
                    assert_eq!(now.elapsed(), DAY + HOUR + 3 * MIN_RETRY);
                    Err(Outcome::Fenced)
                }
                _ => panic!("asked for an account that has changed"),
            })
        },
        || HOUR,
        &mut watcher,
    )
    .await;
    assert_eq!(calls.get(), 5);
}

#[tokio::test(start_paused = true)]
async fn a_sign_in_that_was_read_too_early_is_read_again() {
    let (enrollment, mut enrollments) = watch::channel(());
    let (_pairing, mut pairing) = watch::channel(());
    let start = Instant::now();
    let looks = Cell::new(0);
    // The join announces the sign-in at 100 s and deletes its request a moment later.
    let look = || {
        looks.set(looks.get() + 1);
        std::future::ready(if start.elapsed() > Duration::from_secs(101) {
            Ok("account")
        } else {
            Err("not_signed_in")
        })
    };
    let join = async {
        tokio::time::sleep(Duration::from_secs(100)).await;
        enrollment.send_replace(());
    };
    let (account, ()) = tokio::join!(signed_in(look, &mut enrollments, &mut pairing), join);
    assert_eq!(account, "account");
    assert_eq!(start.elapsed(), Duration::from_secs(100) + MIN_RETRY);
    // At 0, 5, 15, 35 and 75 s, at the announcement, and 5 s after it.
    assert_eq!(looks.get(), 7);
}

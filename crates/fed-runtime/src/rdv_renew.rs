//! Daemon wiring for the shared renewal engine.

use crate::secret_source::SecretSource;
use std::sync::Arc;

pub(crate) use cortexkit_fed_client::renewal::decode_token_claims;
#[cfg(test)]
pub(crate) use cortexkit_fed_client::renewal::CheckOutcome;
pub use cortexkit_fed_client::renewal::Renewal;

/// Build renewal over the daemon's existing vault and loaded device keys.
pub fn production(secrets: Arc<SecretSource>, control_url: &str) -> Renewal {
    let copy = secrets.device_copy();
    Renewal::production(secrets.clone(), secrets.clone(), secrets, control_url)
        .with_device_copy(copy)
}

#[cfg(test)]
pub(crate) use cortexkit_fed_client::renewal::{RenewalClock, RenewalHttp};

#[cfg(test)]
pub(crate) fn with_transport(
    secrets: Arc<SecretSource>,
    control_url: &str,
    http: Arc<dyn RenewalHttp>,
    clock: Arc<dyn RenewalClock>,
) -> Renewal {
    Renewal::new(
        secrets.clone(),
        secrets.clone(),
        secrets,
        control_url,
        http,
        clock,
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::rdv_control::{write_credential, DeviceJoinedNotice, RendezvousCredential};
    use async_trait::async_trait;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use cortexkit_fed_client::renewal::{
        test_probes as probes, HttpReply, RenewRequest, TransportFailure,
    };
    use ed25519_dalek::{Signature, VerifyingKey};
    use fed_core::rdv::{AccountSigningKeyPair, LocalTombstoneRecord};
    use fed_core::{identity::DeviceKeypair, rdv::DecimalString};
    use probes::{
        CHECK_INTERVAL, DAY_MS, INITIAL_BACKOFF, MAX_BACKOFF, MAX_CHALLENGES, MAX_REPLY_BODY,
        MAX_RETRY_AFTER,
    };
    use std::time::Duration;
    use std::{collections::VecDeque, sync::Mutex as StdMutex};
    use tokio::time::Instant;
    use tokio_util::sync::CancellationToken;

    const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const TOKEN_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
    const CHALLENGE_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAX";
    const NOW: u64 = 1_800_000_000_000;
    const NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    // Renewal must not depend on the device's wall clock, and local failures
    // and server delays must not freeze it. Kept in its own file.
    mod clock_and_recovery {
        include!("rdv_renew_clock_tests.rs");
    }

    // Server delays, refusal classes, warning deduplication, transport
    // failure kinds, the token decoder shared with rendezvous control, and a
    // missing HTTP client. Kept in its own file.
    mod hygiene {
        include!("rdv_renew_hygiene_tests.rs");
    }

    use probes::isolated as isolated_renewal;

    #[tokio::test]
    async fn device_copy_pretag_renewal_requests_and_outcomes() {
        use cortexkit_fed_client::{
            device_copy::DeviceCopy,
            renewal::{CredentialStanding, TerminalReason},
        };
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        async fn exchange(
            listener: &tokio::net::TcpListener,
            path: &str,
            header: Option<&str>,
            bearer: &str,
            status: u64,
            body: &[u8],
        ) {
            let (socket, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(socket);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line.trim_end(), format!("POST {path} HTTP/1.1"));
            let mut headers = Vec::new();
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                let (name, value) = line.split_once(':').unwrap();
                headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
            }
            let get = |name| {
                headers
                    .iter()
                    .find(|(key, _)| key == name)
                    .map(|(_, value)| value.as_str())
            };
            assert_eq!(get("ck-device-copy"), header);
            assert_eq!(
                get("authorization"),
                Some(format!("Bearer {bearer}").as_str())
            );
            let mut request = vec![0; get("content-length").map_or(0, |n| n.parse().unwrap())];
            reader.read_exact(&mut request).await.unwrap();
            if path.ends_with("/challenge") {
                assert!(request.is_empty());
            } else {
                let proof: serde_json::Value = serde_json::from_slice(&request).unwrap();
                assert_eq!(proof["challenge_id"], CHALLENGE_ID);
                assert_eq!(proof["ed25519_sig_hex"].as_str().unwrap().len(), 128);
            }
            reader.write_all(format!("HTTP/1.1 {status} Vector\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await.unwrap();
            reader.write_all(body).await.unwrap();
        }

        let vectors: Vec<serde_json::Value> = serde_json::from_str(include_str!(
            "../../../test-vectors/device-copy-pretag/device-copy.json"
        ))
        .unwrap();
        let older_client = serde_json::json!({"name":"older-client", "request":{"path":"/v1/device/token/renew"}, "reply":{"status":200}});
        let mut exercised = Vec::new();
        // The test-vector sequence continues after a refusal, but a replaced Callosum would
        // already be silent, so each request starts with fresh local state.
        for case in vectors.into_iter().chain(std::iter::once(older_client)) {
            let path = case["request"]["path"].as_str().unwrap();
            if !path.starts_with("/v1/device/token/renew") {
                continue;
            }
            let name = case["name"].as_str().unwrap();
            exercised.push(name.to_owned());
            let h = Harness::new(-1);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = format!("ws://{}/v1/ws", listener.local_addr().unwrap());
            let header = case["request"]["ck-device-copy"].as_str();
            let renewal = crate::rdv_renew::production(h.secrets.clone(), &address)
                .with_device_copy(header.map(|value| DeviceCopy::from_header(value).unwrap()));
            let status = case["reply"]["status"].as_u64().unwrap();
            let renew = path == "/v1/device/token/renew";
            let bearer = if case["request"]["token"] == "older" {
                let mut credential = h.original.clone();
                credential.device_token = credential.device_token.replace(".seal", ".stale");
                h.secrets.replace_for_test(credential.clone()).unwrap();
                credential.device_token
            } else {
                h.original.device_token.clone()
            };
            let extended = token(&h.keypair, NOW + 90 * DAY_MS);
            let ok_renew = serde_json::to_vec(&serde_json::json!({"device_token": extended, "token_expires_at_ms": (NOW + 90 * DAY_MS).to_string()})).unwrap();
            let ok_challenge = challenge().body;
            let body = case["reply"]["body"]
                .as_str()
                .map(str::as_bytes)
                .unwrap_or(if renew { &ok_renew } else { &ok_challenge });
            let server = async {
                if renew {
                    exchange(
                        &listener,
                        "/v1/device/token/renew/challenge",
                        header,
                        &bearer,
                        200,
                        &ok_challenge,
                    )
                    .await;
                }
                exchange(&listener, path, header, &bearer, status, body).await;
            };
            let run = async {
                if renew {
                    match name {
                        "fourth_takes_over_with_its_renewal" | "older-client" => {
                            assert_eq!(renewal.check(true).await, CheckOutcome::Usable);
                            assert_eq!(h.secrets.token().unwrap(), extended);
                        }
                        "old_renews" => {
                            assert_eq!(renewal.check(true).await, CheckOutcome::Terminal);
                            assert_eq!(
                                renewal.terminal_reason(),
                                Some(TerminalReason::DeviceRemoved)
                            );
                        }
                        _ => panic!("unexpected renew vector {name}"),
                    }
                } else {
                    let standing = renewal.standing().await;
                    match name {
                        "another_copy_with_the_same_number"
                        | "no_header"
                        | "a_later_form_of_the_header" => {
                            assert_eq!(standing, CredentialStanding::Accepted)
                        }
                        "no_header_with_an_older_token" => {
                            assert_eq!(standing, CredentialStanding::Refused)
                        }
                        "old_after_the_removal" => assert!(
                            matches!(standing, CredentialStanding::Removed(old) if old.replaced_by.is_none())
                        ),
                        _ => {
                            let expected = match name {
                                "old_asks_for_a_challenge" | "old_with_an_older_token" => {
                                    1_800_000_060_000
                                }
                                "new_was_replaced_as_well" => 1_800_001_200_000,
                                "third_was_replaced" => 1_800_001_800_000,
                                _ => panic!("unexpected challenge vector {name}"),
                            };
                            assert!(
                                matches!(standing, CredentialStanding::SameKeyReplaced(old, by) if old.device_token == bearer && by.at_ms == expected),
                                "{name}"
                            );
                        }
                    }
                }
            };
            tokio::time::timeout(Duration::from_secs(30), async {
                tokio::join!(server, run);
            })
            .await
            .unwrap();
        }
        assert_eq!(
            exercised.len(),
            12,
            "all renewal rows and an older client without a header"
        );
    }

    fn with_client<E>(
        secrets: Arc<SecretSource>,
        url: &str,
        client: Result<reqwest::Client, E>,
    ) -> Renewal {
        probes::with_client(secrets.clone(), secrets.clone(), secrets, url, client)
    }

    type RecordedRequest = (String, String, Option<RenewRequest>);
    use std::path::PathBuf;

    pub(crate) struct FakeHttp {
        replies: StdMutex<VecDeque<Result<HttpReply, TransportFailure>>>,
        requests: StdMutex<Vec<RecordedRequest>>,
        on_renew: StdMutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl FakeHttp {
        pub(crate) fn new() -> Self {
            Self {
                replies: StdMutex::new(VecDeque::new()),
                requests: StdMutex::new(Vec::new()),
                on_renew: StdMutex::new(None),
            }
        }
        pub(crate) fn push(&self, reply: Result<HttpReply, TransportFailure>) {
            self.replies.lock().unwrap().push_back(reply);
        }
        pub(crate) fn count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }
    }

    #[async_trait]
    impl RenewalHttp for FakeHttp {
        async fn post(
            &self,
            url: &str,
            bearer: &str,
            body: Option<RenewRequest>,
        ) -> Result<HttpReply, TransportFailure> {
            if body.is_some() {
                if let Some(hook) = self.on_renew.lock().unwrap().take() {
                    hook();
                }
            }
            self.requests
                .lock()
                .unwrap()
                .push((url.into(), bearer.into(), body));
            self.replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected renewal HTTP request")
        }
    }

    struct PausedClock {
        origin: Instant,
    }
    impl RenewalClock for PausedClock {
        fn now_ms(&self) -> u64 {
            NOW + self.origin.elapsed().as_millis() as u64
        }
    }

    pub(crate) struct Harness {
        pub(crate) secrets: Arc<SecretSource>,
        root: PathBuf,
        pub(crate) path: PathBuf,
        pub(crate) keypair: Arc<DeviceKeypair>,
        pub(crate) http: Arc<FakeHttp>,
        pub(crate) renewal: Arc<Renewal>,
        pub(crate) original: RendezvousCredential,
    }

    impl Harness {
        pub(crate) fn new(remaining_ms: i64) -> Self {
            let root = std::env::temp_dir().join(format!("rdv-renew-{}", uuid::Uuid::new_v4()));
            let path = root.join("fed-device-token.json");
            let keypair = Arc::new(DeviceKeypair::generate().unwrap());
            let mut original = RendezvousCredential {
                device_token: token(&keypair, NOW.checked_add_signed(remaining_ms).unwrap()),
                account_signing_key: AccountSigningKeyPair::from_seed("pin", [9; 32]).pin(),
                device_joined: vec![DeviceJoinedNotice {
                    fingerprint: "joined".into(),
                    x25519_pubkey_hex: "11".repeat(32),
                    name: "peer".into(),
                    platform: "macos".into(),
                    issued_at_ms: DecimalString::new("1").unwrap(),
                }],
                acked_device_fingerprints: vec!["acked".into()],
                tombstones: vec![LocalTombstoneRecord {
                    x25519_pubkey_hex: "22".repeat(32),
                    enrollment_id: "old".into(),
                    generation: DecimalString::new("1").unwrap(),
                    supersession_generation: None,
                    issued_at_ms: DecimalString::new("2").unwrap(),
                }],
            };
            write_credential(&path, &original).unwrap();
            let http = Arc::new(FakeHttp::new());
            let secrets = SecretSource::for_test(&path, Arc::clone(&keypair)).unwrap();
            original.device_joined.clear();
            original.acked_device_fingerprints.clear();
            let renewal = isolated_renewal(with_transport(
                Arc::clone(&secrets),
                "wss://rdv.example/v1/ws?discard=1",
                http.clone(),
                Arc::new(PausedClock {
                    origin: Instant::now(),
                }),
            ));
            Self {
                secrets,
                root,
                path,
                keypair,
                http,
                renewal,
                original,
            }
        }
        pub(crate) fn success(&self) -> String {
            let now = probes::now_ms(&self.renewal);
            let replacement = token(&self.keypair, now + 90 * DAY_MS);
            self.http.push(Ok(reply(200, serde_json::json!({"challenge_id": CHALLENGE_ID, "nonce": NONCE, "expires_at_ms": (now + 300_000).to_string()}))));
            self.http.push(Ok(reply(200, serde_json::json!({"device_token": replacement, "token_expires_at_ms": (now + 90 * DAY_MS).to_string()}))));
            replacement
        }
        fn bytes(&self) -> Vec<u8> {
            std::fs::read(&self.path).unwrap()
        }
    }
    impl Drop for Harness {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).ok();
        }
    }

    pub(crate) fn reply(status: u16, body: serde_json::Value) -> HttpReply {
        HttpReply {
            status,
            retry_after_s: None,
            body: serde_json::to_vec(&body).unwrap(),
        }
    }
    fn challenge() -> HttpReply {
        reply(
            200,
            serde_json::json!({"challenge_id": CHALLENGE_ID, "nonce": NONCE, "expires_at_ms": (NOW + 300_000).to_string()}),
        )
    }
    pub(crate) fn token(keypair: &DeviceKeypair, expiry: u64) -> String {
        format!("{}.seal", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&serde_json::json!({
            "account_id": ACCOUNT, "x25519_pubkey_hex": keypair.public().to_hex(), "token_id": TOKEN_ID, "token_version": "1", "expires_at_ms": expiry.to_string()
        })).unwrap()))
    }

    #[tokio::test(start_paused = true)]
    async fn happy_path_signs_exact_transcript_and_preserves_credential() {
        let harness = Harness::new(30 * DAY_MS as i64);
        let replacement = harness.success();
        assert_eq!(harness.renewal.check(false).await, CheckOutcome::Usable);
        let requests = harness.http.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].0,
            "https://rdv.example/v1/device/token/renew/challenge"
        );
        assert!(requests[0].2.is_none(), "challenge body must be empty");
        assert_eq!(requests[1].0, "https://rdv.example/v1/device/token/renew");
        assert_eq!(requests[0].1, harness.original.device_token);
        assert_eq!(requests[1].1, harness.original.device_token);
        let sent = requests[1].2.as_ref().unwrap();
        assert_eq!(sent.challenge_id, CHALLENGE_ID);
        let expected = format!("cortexkit-device-renew|v1|rdv.cortexkit.io|01ARZ3NDEKTSV4RRFFQ69G5FAV|{}|01ARZ3NDEKTSV4RRFFQ69G5FAW|01ARZ3NDEKTSV4RRFFQ69G5FAX|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", harness.keypair.public().to_hex());
        assert_eq!(
            probes::challenge_transcript(&harness.original.device_token, challenge()),
            expected.as_bytes(),
            "renewal transcript order must match the server contract"
        );
        let signature =
            Signature::from_slice(&hex::decode(&sent.ed25519_sig_hex).unwrap()).unwrap();
        VerifyingKey::from_bytes(
            &harness
                .keypair
                .require_cloud_signing_key()
                .unwrap()
                .public_key_bytes(),
        )
        .unwrap()
        .verify_strict(expected.as_bytes(), &signature)
        .expect("server transcript must verify against enrolled companion key");
        let mut expected_file = serde_json::to_value(&harness.original).unwrap();
        expected_file["device_token"] = replacement.into();
        assert_eq!(
            serde_json::to_value(harness.secrets.credential().unwrap()).unwrap(),
            expected_file
        );
        assert_eq!(
            probes::expiry_date(NOW + 90 * DAY_MS),
            "2027-04-15T08:00:00Z"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn terminal_refusals_stop_and_keep_the_file() {
        for (status, code, renew_step) in [
            (401, "device_removed", false),
            (403, "account_not_active", false),
            (401, "signature_invalid", true),
            (401, "auth_failed", false),
            (401, "revoked", false),
        ] {
            let harness = Harness::new(-1);
            let before = harness.bytes();
            if renew_step {
                harness.http.push(Ok(challenge()));
            }
            harness
                .http
                .push(Ok(reply(status, serde_json::json!({"error":code}))));
            assert_eq!(
                harness.renewal.check(true).await,
                CheckOutcome::Terminal,
                "{code}"
            );
            let requests = harness.http.count();
            tokio::time::advance(CHECK_INTERVAL * 2).await;
            assert_eq!(
                harness.renewal.check(true).await,
                CheckOutcome::Terminal,
                "{code} must stop"
            );
            assert_eq!(harness.http.count(), requests);
            assert_eq!(harness.bytes(), before);
        }
    }

    mod terminal_reason {
        use super::*;
        use cortexkit_fed_client::renewal::TerminalReason;

        async fn assert_refusal(
            status: u16,
            code: &str,
            renew_step: bool,
            expected: TerminalReason,
        ) {
            let h = Harness::new(-1);
            if renew_step {
                h.http.push(Ok(challenge()));
            }
            h.http
                .push(Ok(reply(status, serde_json::json!({"error": code}))));
            assert_eq!(h.renewal.check(true).await, CheckOutcome::Terminal);
            assert_eq!(h.renewal.terminal_reason(), Some(expected), "{code}");
        }

        #[tokio::test(start_paused = true)]
        async fn device_removed() {
            assert_refusal(401, "device_removed", false, TerminalReason::DeviceRemoved).await;
        }

        #[tokio::test(start_paused = true)]
        async fn revoked() {
            assert_refusal(401, "revoked", false, TerminalReason::Revoked).await;
        }

        #[tokio::test(start_paused = true)]
        async fn account_not_active() {
            assert_refusal(
                403,
                "account_not_active",
                false,
                TerminalReason::AccountNotActive,
            )
            .await;
        }

        #[tokio::test(start_paused = true)]
        async fn signature_invalid() {
            assert_refusal(
                401,
                "signature_invalid",
                true,
                TerminalReason::SignatureInvalid,
            )
            .await;
        }

        #[tokio::test(start_paused = true)]
        async fn other_refusal_keeps_the_code() {
            assert_refusal(
                401,
                "auth_failed",
                false,
                TerminalReason::OtherRefusal("auth_failed".into()),
            )
            .await;
        }

        #[tokio::test(start_paused = true)]
        async fn local_keypair_mismatch() {
            let mut h = Harness::new(-1);
            h.original.device_token = token(&DeviceKeypair::generate().unwrap(), NOW - 1);
            h.secrets.replace_for_test(h.original.clone()).unwrap();
            assert_eq!(h.renewal.check(true).await, CheckOutcome::Terminal);
            assert_eq!(
                h.renewal.terminal_reason(),
                Some(TerminalReason::Local("exchange.keypair_mismatch"))
            );
            assert_eq!(h.http.count(), 0);
        }

        #[tokio::test(start_paused = true)]
        async fn watch_reports_stop_and_credential_change() {
            let mut h = Harness::new(-1);
            let mut changes = h.renewal.terminal_changes();
            assert_eq!(*changes.borrow_and_update(), None);
            assert!(!changes.has_changed().unwrap());

            h.http.push(Ok(reply(
                401,
                serde_json::json!({"error": "device_removed"}),
            )));
            assert_eq!(h.renewal.check(true).await, CheckOutcome::Terminal);
            assert!(changes.has_changed().unwrap(), "watch must report the stop");
            assert_eq!(
                *changes.borrow_and_update(),
                Some(TerminalReason::DeviceRemoved)
            );
            assert_eq!(
                *h.renewal.terminal_changes().borrow(),
                Some(TerminalReason::DeviceRemoved)
            );
            assert_eq!(h.renewal.check(true).await, CheckOutcome::Terminal);
            assert!(
                !changes.has_changed().unwrap(),
                "same credential stays stopped"
            );

            h.original.device_token = token(&h.keypair, NOW + 90 * DAY_MS);
            h.secrets.replace_for_test(h.original.clone()).unwrap();
            assert_eq!(h.renewal.check(false).await, CheckOutcome::Usable);
            assert!(
                changes.has_changed().unwrap(),
                "watch must report the reset"
            );
            assert_eq!(*changes.borrow_and_update(), None);
            assert_eq!(h.renewal.terminal_reason(), None);
            assert_eq!(
                h.http.count(),
                1,
                "the new credential does not need renewal yet"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn replaced_by_member_is_lenient_and_never_hides_a_removal() {
        use cortexkit_fed_client::renewal::{ReplacedBy, TerminalReason};
        use probes::Failure;

        let cases = [
            (serde_json::json!({"error": "device_removed"}), None),
            (
                serde_json::json!({"error": "device_removed", "replaced_by": {"name": "Studio", "at_ms": "1798286400000"}}),
                Some(ReplacedBy {
                    name: Some("Studio".into()),
                    at_ms: 1_798_286_400_000,
                }),
            ),
            (
                serde_json::json!({"error": "device_removed", "replaced_by": {"at_ms": "1798286400000"}}),
                Some(ReplacedBy {
                    name: None,
                    at_ms: 1_798_286_400_000,
                }),
            ),
            (
                serde_json::json!({"error": "device_removed", "replaced_by": {"name": null, "at_ms": "1798286400000"}}),
                Some(ReplacedBy {
                    name: None,
                    at_ms: 1_798_286_400_000,
                }),
            ),
            (
                serde_json::json!({"error": "device_removed", "replaced_by": {"name": "Stu\u{200b}dio\u{202e}\n", "at_ms": "1798286400000"}}),
                Some(ReplacedBy {
                    name: Some("Studio".into()),
                    at_ms: 1_798_286_400_000,
                }),
            ),
            (
                serde_json::json!({"error": "device_removed", "replaced_by": {"name": " \u{200b} ", "at_ms": "1798286400000"}}),
                Some(ReplacedBy {
                    name: None,
                    at_ms: 1_798_286_400_000,
                }),
            ),
        ];
        for (body, expected) in cases {
            for challenge in [true, false] {
                let parsed = probes::parse_wire_reply(reply(401, body.clone()), challenge);
                assert_eq!(parsed, Some(Failure::Removed(expected.clone())), "{body}");
            }
            // Even with the member present or broken, renewal stops as a removal.
            let h = Harness::new(-1);
            h.http.push(Ok(reply(401, body)));
            assert_eq!(h.renewal.check(true).await, CheckOutcome::Terminal);
            assert_eq!(
                h.renewal.terminal_reason(),
                Some(TerminalReason::DeviceRemoved)
            );
        }

        // A member that can't be read is a plain removal, never an unreadable answer.
        let broken_members = [
            serde_json::Value::Null,
            serde_json::json!("Studio"),
            serde_json::json!(42),
            serde_json::json!([]),
            serde_json::json!(true),
            serde_json::json!({"name": "Studio"}),
            serde_json::json!({"name": "Studio", "at_ms": 1_798_286_400_000u64}),
            serde_json::json!({"name": "Studio", "at_ms": "abc"}),
            serde_json::json!({"name": "Studio", "at_ms": ""}),
            serde_json::json!({"name": "Studio", "at_ms": "-5"}),
            serde_json::json!({"name": "Studio", "at_ms": "01798286400000"}),
            serde_json::json!({"name": "Studio", "at_ms": "99999999999999999999999999"}),
            serde_json::json!({"name": 123, "at_ms": "1798286400000"}),
            serde_json::json!({"name": {"a": 1}, "at_ms": "1798286400000"}),
        ];
        for member in broken_members {
            let body = serde_json::json!({"error": "device_removed", "replaced_by": member});
            for challenge in [true, false] {
                assert_eq!(
                    probes::parse_wire_reply(reply(401, body.clone()), challenge),
                    Some(Failure::Removed(None)),
                    "{body}"
                );
            }
            let h = Harness::new(-1);
            h.http.push(Ok(reply(401, body)));
            assert_eq!(h.renewal.check(true).await, CheckOutcome::Terminal);
            assert_eq!(
                h.renewal.terminal_reason(),
                Some(TerminalReason::DeviceRemoved)
            );
        }

        // `replaced_by` only belongs to 401 device_removed.
        let member = serde_json::json!({"name": "Studio", "at_ms": "1798286400000"});
        assert_eq!(
            probes::parse_wire_reply(
                reply(
                    401,
                    serde_json::json!({"error": "revoked", "replaced_by": member})
                ),
                true,
            ),
            Some(Failure::Terminal("revoked".into()))
        );
        assert!(matches!(
            probes::parse_wire_reply(
                reply(
                    500,
                    serde_json::json!({"error": "device_removed", "replaced_by": member})
                ),
                true,
            ),
            Some(Failure::Retry { .. })
        ));

        // Standing check (asked once on a refused connection or before a join) carries it too.
        let h = Harness::new(10 * DAY_MS as i64);
        h.http.push(Ok(reply(
            401,
            serde_json::json!({"error": "device_removed", "replaced_by": {"name": "Studio", "at_ms": "1798286400000"}}),
        )));
        match h.renewal.standing().await {
            cortexkit_fed_client::renewal::CredentialStanding::Removed(checked) => {
                assert_eq!(
                    checked.replaced_by,
                    Some(ReplacedBy {
                        name: Some("Studio".into()),
                        at_ms: 1_798_286_400_000
                    })
                );
                assert_eq!(checked.device_token, h.original.device_token);
            }
            other => panic!("expected Removed standing, got {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn device_replaces_pretag_removal_replies_replay_through_production() {
        use cortexkit_fed_client::renewal::{ReplacedBy, TerminalReason};
        use probes::Failure;
        use sha2::Digest;

        let json_bytes =
            include_bytes!("../../../test-vectors/device-replaces-pretag/device-replaces.json");
        let sums = include_str!("../../../test-vectors/device-replaces-pretag/SHA256SUMS");
        assert_eq!(
            sums.trim(),
            format!(
                "{:x}  device-replaces.json",
                sha2::Sha256::digest(json_bytes)
            )
        );
        let entries: Vec<serde_json::Value> = serde_json::from_slice(json_bytes).unwrap();
        assert_eq!(entries.len(), 14, "14 recorded requests");

        let renewal_removed: Vec<&serde_json::Value> = entries
            .iter()
            .filter(|entry| {
                entry["request"]["method"] == "POST"
                    && matches!(
                        entry["request"]["path"].as_str(),
                        Some("/v1/device/token/renew/challenge" | "/v1/device/token/renew")
                    )
                    && entry["reply"]["status"] == 401
            })
            .collect();
        assert_eq!(
            renewal_removed.len(),
            5,
            "all device_removed replies counted"
        );

        let expected = [
            (
                "old_asks_for_a_challenge",
                true,
                Some(("Studio", 1_800_000_000_000u64)),
            ),
            ("old_renews", false, Some(("Studio", 1_800_000_000_000u64))),
            ("old_with_an_older_token", true, None),
            ("removed_and_not_replaced", true, None),
            (
                "old_asks_again",
                true,
                Some(("Spare", 1_800_003_600_000u64)),
            ),
        ];
        let mut with_member = 0;
        for (name, challenge_step, expected_member) in expected {
            let entry = renewal_removed
                .iter()
                .find(|entry| entry["name"] == name)
                .unwrap_or_else(|| panic!("sample {name} missing"));
            let step_is_challenge = entry["request"]["path"] == "/v1/device/token/renew/challenge";
            assert_eq!(step_is_challenge, challenge_step, "{name} route");
            let raw_body = entry["reply"]["body"].as_str().unwrap();
            let member: Option<ReplacedBy> = expected_member.map(|(name, at_ms)| {
                with_member += 1;
                ReplacedBy {
                    name: Some(name.to_owned()),
                    at_ms,
                }
            });
            let wire = || HttpReply {
                status: 401,
                retry_after_s: None,
                body: raw_body.as_bytes().to_vec(),
            };
            assert_eq!(
                probes::parse_wire_reply(wire(), challenge_step),
                Some(Failure::Removed(member.clone())),
                "parser: {name}"
            );

            // And through a real renewal engine's exchange on the route it arrived on.
            let h = Harness::new(-1);
            if !challenge_step {
                h.http.push(Ok(challenge()));
            }
            h.http.push(Ok(wire()));
            assert_eq!(
                h.renewal.check(true).await,
                CheckOutcome::Terminal,
                "{name}"
            );
            assert_eq!(
                h.renewal.terminal_reason(),
                Some(TerminalReason::DeviceRemoved),
                "{name}"
            );
            if let Some(member) = member {
                assert_eq!(member.name.as_deref(), expected_member.map(|(n, _)| n));
            }
        }
        assert_eq!(with_member, 3, "three with replaced_by, two without");
    }

    #[tokio::test(start_paused = true)]
    async fn conflict_refetches_challenge_and_is_bounded() {
        for code in ["challenge_expired", "challenge_spent"] {
            let harness = Harness::new(-1);
            harness.http.push(Ok(challenge()));
            harness
                .http
                .push(Ok(reply(409, serde_json::json!({"error":code}))));
            let replacement = harness.success();
            assert_eq!(
                harness.renewal.check(true).await,
                CheckOutcome::Usable,
                "409 must refetch immediately"
            );
            assert_eq!(harness.http.count(), 4);
            assert!(harness.http.requests.lock().unwrap()[2].2.is_none());
            assert_eq!(
                harness.secrets.credential().unwrap().device_token,
                replacement
            );
        }
        let harness = Harness::new(-1);
        for _ in 0..MAX_CHALLENGES {
            harness.http.push(Ok(challenge()));
            harness.http.push(Ok(reply(
                409,
                serde_json::json!({"error":"challenge_spent"}),
            )));
        }
        assert!(matches!(
            harness.renewal.check(true).await,
            CheckOutcome::RetryAt(_)
        ));
        assert_eq!(harness.http.count(), 6, "conflict retries must be bounded");
    }

    #[tokio::test(start_paused = true)]
    async fn throttling_and_unavailable_honor_retry_after() {
        for (status, code) in [
            (429, "rate_limited"),
            (429, "challenge_limit"),
            (503, "account_check_unavailable"),
        ] {
            for header in [true, false] {
                let harness = Harness::new(-1);
                let before = harness.bytes();
                let mut response = reply(
                    status,
                    serde_json::json!({"error":code,"retry_after_s":if header { 20 } else { 120 }}),
                );
                response.retry_after_s = header.then_some(120);
                harness.http.push(Ok(response));
                let deadline = Instant::now() + Duration::from_secs(120);
                assert_eq!(
                    harness.renewal.check(true).await,
                    CheckOutcome::RetryAt(deadline),
                    "{code}"
                );
                assert_eq!(harness.bytes(), before);
                harness.success();
                tokio::time::advance(Duration::from_secs(119)).await;
                assert_eq!(
                    harness.renewal.check(true).await,
                    CheckOutcome::RetryAt(deadline)
                );
                assert_eq!(harness.http.count(), 1, "must not retry before Retry-After");
                tokio::time::advance(Duration::from_secs(1)).await;
                assert_eq!(harness.renewal.check(true).await, CheckOutcome::Usable);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn network_malformed_and_other_failures_preserve_file_and_retry() {
        for failed in [
            Err(TransportFailure::Connect),
            Ok(HttpReply {
                status: 200,
                retry_after_s: None,
                body: b"not json".to_vec(),
            }),
            Ok(reply(500, serde_json::json!({"error":"unknown"}))),
            Ok(reply(401, serde_json::json!({"error":"unknown"}))),
        ] {
            let harness = Harness::new(-1);
            let before = harness.bytes();
            harness.http.push(Ok(challenge()));
            harness.http.push(failed);
            let deadline = Instant::now() + INITIAL_BACKOFF;
            assert_eq!(
                harness.renewal.check(true).await,
                CheckOutcome::RetryAt(deadline)
            );
            assert_eq!(harness.bytes(), before);
            let replacement = harness.success();
            assert_eq!(
                harness.renewal.check(true).await,
                CheckOutcome::RetryAt(deadline)
            );
            assert_eq!(harness.http.count(), 2);
            tokio::time::advance(INITIAL_BACKOFF).await;
            assert_eq!(harness.renewal.check(true).await, CheckOutcome::Usable);
            assert_eq!(
                harness.secrets.credential().unwrap().device_token,
                replacement
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn reply_expiry_mismatch_numeric_expiry_and_changed_identity_are_refused() {
        for variation in [
            "mismatch", "number", "token-id", "account", "device", "expired",
        ] {
            let harness = Harness::new(-1);
            let before = harness.bytes();
            let expiry = NOW + 90 * DAY_MS;
            let valid_token = token(&harness.keypair, expiry);
            let (body, seal) = valid_token.split_once('.').unwrap();
            let mut body: serde_json::Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).unwrap()).unwrap();
            match variation {
                "token-id" => body["token_id"] = CHALLENGE_ID.into(),
                "account" => body["account_id"] = CHALLENGE_ID.into(),
                "device" => body["x25519_pubkey_hex"] = "11".repeat(32).into(),
                "expired" => body["expires_at_ms"] = "1".into(),
                _ => {}
            }
            let new_token = format!(
                "{}.{seal}",
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&body).unwrap())
            );
            let reply_expiry = match variation {
                "number" => serde_json::json!(expiry),
                "mismatch" => (expiry + 1).to_string().into(),
                "expired" => "1".into(),
                _ => expiry.to_string().into(),
            };
            harness.http.push(Ok(challenge()));
            harness.http.push(Ok(reply(
                200,
                serde_json::json!({"device_token":new_token,"token_expires_at_ms":reply_expiry}),
            )));
            assert!(
                matches!(harness.renewal.check(true).await, CheckOutcome::RetryAt(_)),
                "{variation} must be a retryable protocol error"
            );
            assert_eq!(harness.bytes(), before, "{variation}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn schedule_threshold_and_single_flight() {
        for remaining in [30 * DAY_MS as i64 + 1, 30 * DAY_MS as i64, 1, 0, -1] {
            let harness = Harness::new(remaining);
            if remaining <= 30 * DAY_MS as i64 {
                harness.success();
            }
            let (timer, expired_recovery) = if remaining <= 0 {
                tokio::join!(harness.renewal.check(false), harness.renewal.check(true))
            } else {
                tokio::join!(harness.renewal.check(false), harness.renewal.check(false))
            };
            assert_eq!(timer, CheckOutcome::Usable);
            assert_eq!(expired_recovery, CheckOutcome::Usable);
            assert_eq!(
                harness.http.count(),
                if remaining <= 30 * DAY_MS as i64 {
                    2
                } else {
                    0
                }
            );
            assert_eq!(harness.renewal.check(false).await, CheckOutcome::Usable);
            if remaining > 30 * DAY_MS as i64 {
                continue;
            }
            assert_eq!(harness.renewal.check(true).await, CheckOutcome::Usable);
            assert_eq!(harness.http.count(), 2);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn daemon_timer_checks_startup_and_every_six_hours_without_repeating_success() {
        let harness = Harness::new((30 * DAY_MS) as i64 + CHECK_INTERVAL.as_millis() as i64);
        let shutdown = CancellationToken::new();
        let renewal = Arc::clone(&harness.renewal);
        let cancel = shutdown.clone();
        let task = tokio::spawn(async move { renewal.run(&cancel).await });
        // The spawned startup check reads and writes the credential file on the
        // blocking pool. Yielding doesn't wait for that thread, so on a loaded
        // host any fixed number of yields can run out first. Wait on the
        // outcome instead, with a real-time bound so a check that never runs
        // fails here rather than hanging.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while probes::observed_token(&harness.renewal).await.is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "startup check must read the credential"
            );
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(harness.http.count(), 0);
        tokio::time::advance(CHECK_INTERVAL - Duration::from_secs(1)).await;
        assert_eq!(harness.http.count(), 0);
        let replacement = harness.success();
        tokio::time::advance(Duration::from_secs(1)).await;
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while harness.secrets.credential().unwrap().device_token != replacement {
            assert!(
                std::time::Instant::now() < deadline,
                "six-hour check must renew at the threshold"
            );
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(1));
        }
        tokio::time::advance(CHECK_INTERVAL).await;
        let _ = probes::observed_token(&harness.renewal).await;
        assert_eq!(
            harness.http.count(),
            2,
            "successful renewal must not be repeated"
        );
        shutdown.cancel();
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_interleaves_public_store_writes_without_stale_token() {
        let harness = Harness::new(-1);
        let pin = &harness.original.account_signing_key;
        harness
            .secrets
            .publish_sign_in(harness.original.device_token.clone(), pin.clone())
            .unwrap();
        let store = harness.secrets.store_for_test();
        let mut during = harness.original.tombstones[0].clone();
        during.x25519_pubkey_hex = "33".repeat(32);
        let mut after = during.clone();
        after.x25519_pubkey_hex = "44".repeat(32);
        let store_during_http = store.clone();
        *harness.http.on_renew.lock().unwrap() = Some(Box::new(move || {
            store_during_http.rdv_append_tombstone(&during).unwrap();
        }));
        let replacement = harness.success();
        assert_eq!(harness.renewal.check(true).await, CheckOutcome::Usable);
        store.rdv_append_tombstone(&after).unwrap();
        let current = harness.secrets.credential().unwrap();
        assert_eq!(
            current.device_token, replacement,
            "public metadata cannot republish a stale bearer"
        );
        assert_eq!(&current.account_signing_key, pin);
        assert_eq!(current.tombstones.len(), 3);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&harness.bytes()).unwrap(),
            serde_json::json!({
                "device_token": replacement,
                "pin_digest": cortexkit_fed_client::credential_pin_digest(ACCOUNT, pin),
            })
        );
        let reopened = SecretSource::from_keypair(harness.keypair.clone(), store);
        reopened.initialize_credential(&harness.path).unwrap();
        let reopened = reopened.credential().unwrap();
        assert_eq!(reopened.device_token, replacement);
        assert_eq!(&reopened.account_signing_key, pin);
    }

    #[tokio::test(start_paused = true)]
    async fn operator_replacement_during_http_is_not_overwritten() {
        let harness = Harness::new(-1);
        let secrets = harness.secrets.clone();
        let mut replacement = harness.original.clone();
        replacement.device_token = token(&harness.keypair, NOW + 80 * DAY_MS);
        let expected = replacement.device_token.clone();
        *harness.http.on_renew.lock().unwrap() = Some(Box::new(move || {
            secrets.replace_for_test(replacement).unwrap()
        }));
        harness.success();
        assert!(matches!(
            harness.renewal.check(true).await,
            CheckOutcome::RetryAt(_)
        ));
        assert_eq!(harness.secrets.credential().unwrap().device_token, expected);
    }

    #[tokio::test(start_paused = true)]
    async fn malformed_fields_are_not_signed() {
        for field in ["account_id", "token_id", "x25519_pubkey_hex"] {
            let harness = Harness::new(-1);
            let (body, _) = harness.original.device_token.split_once('.').unwrap();
            let mut body: serde_json::Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).unwrap()).unwrap();
            body[field] = "invalid|field".into();
            harness
                .secrets
                .update_for_test(|current| {
                    current.device_token = format!(
                        "{}.seal",
                        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&body).unwrap())
                    );
                    Ok(())
                })
                .unwrap();
            assert!(matches!(
                harness.renewal.check(true).await,
                CheckOutcome::RetryAt(_)
            ));
            assert_eq!(harness.http.count(), 0);
        }
        for (field, invalid) in [
            ("challenge_id", "01ARZ3NDEKTSV4RRFFQ69G5FA|"),
            ("nonce", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|"),
            ("nonce", "short"),
        ] {
            let harness = Harness::new(-1);
            let mut body = serde_json::json!({"challenge_id":CHALLENGE_ID,"nonce":NONCE,"expires_at_ms":(NOW + 300_000).to_string()});
            body[field] = invalid.into();
            harness.http.push(Ok(reply(200, body)));
            assert!(matches!(
                harness.renewal.check(true).await,
                CheckOutcome::RetryAt(_)
            ));
            assert_eq!(
                harness.http.count(),
                1,
                "invalid challenge must not be signed"
            );
        }
    }

    fn retry_logs(h: &Harness, mark: usize) -> Vec<(tracing::Level, String)> {
        crate::rdv_control::test_records_since(mark)
            .into_iter()
            .filter(|record| {
                record.target == "rdv-renew"
                    && record
                        .message
                        .contains(&format!("peer_id={}", h.keypair.public().fingerprint()))
            })
            .map(|record| (record.level, record.message))
            .collect()
    }

    async fn assert_retry_log(h: &Harness, mark: usize, reason: &str, detail: &str) {
        assert!(matches!(
            h.renewal.check(true).await,
            CheckOutcome::RetryAt(_)
        ));
        let logs = retry_logs(h, mark);
        let record = logs
            .iter()
            .find(|(_, line)| line.contains(&format!("reason={reason} ")))
            .unwrap_or_else(|| {
                panic!("renewal retry WARN must name reason {reason}; got {logs:?}")
            });
        assert_eq!(record.0, tracing::Level::WARN);
        assert!(
            record.1.contains("retry_after_ms="),
            "retry diagnostic must name the delay"
        );
        assert!(
            record.1.contains(detail),
            "missing diagnostic detail {detail}: {}",
            record.1
        );
    }

    fn changed_token(token: &str, field: &str, value: serde_json::Value) -> String {
        let mut body: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(token.split_once('.').unwrap().0)
                .unwrap(),
        )
        .unwrap();
        body[field] = value;
        format!(
            "{}.sig",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&body).unwrap())
        )
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_transport_diagnostic_names_reason() {
        for renew_step in [false, true] {
            let mark = crate::rdv_control::install_test_logger();
            let h = Harness::new(-1);
            if renew_step {
                h.http.push(Ok(challenge()));
            }
            h.http.push(Err(TransportFailure::Connect));
            assert_retry_log(
                &h,
                mark,
                if renew_step {
                    "renew.transport"
                } else {
                    "challenge.transport"
                },
                "retry_after_ms=30000",
            )
            .await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_reply_diagnostic_names_json_and_schema() {
        for (status, body, reason) in [
            (200, b"not json".to_vec(), "challenge.reply_json"),
            (
                502,
                b"<html>upstream unavailable</html>".to_vec(),
                "challenge.reply_json",
            ),
            (200, b"{}".to_vec(), "challenge.reply_schema"),
        ] {
            let mark = crate::rdv_control::install_test_logger();
            let h = Harness::new(-1);
            h.http.push(Ok(HttpReply {
                status,
                retry_after_s: None,
                body,
            }));
            assert_retry_log(&h, mark, reason, &format!("http_status=Some({status})")).await;
        }
        for (body, reason) in [
            (b"not json".to_vec(), "renew.reply_json"),
            (b"{}".to_vec(), "renew.reply_schema"),
        ] {
            let mark = crate::rdv_control::install_test_logger();
            let h = Harness::new(-1);
            h.http.push(Ok(challenge()));
            h.http.push(Ok(HttpReply {
                status: 200,
                retry_after_s: None,
                body,
            }));
            assert_retry_log(&h, mark, reason, "http_status=Some(200)").await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_refusal_diagnostic_names_status_code_and_delay() {
        for (status, code, seconds) in [
            (429, "rate_limited", 120),
            (429, "challenge_limit", 300),
            (503, "account_check_unavailable", 5),
            (500, "unknown_server_code", 30),
        ] {
            let mark = crate::rdv_control::install_test_logger();
            let h = Harness::new(-1);
            h.http.push(Ok(reply(
                status,
                serde_json::json!({"error": code, "retry_after_s": seconds}),
            )));
            assert_retry_log(
                &h,
                mark,
                "challenge.refusal",
                &format!("http_status=Some({status})"),
            )
            .await;
            let line = &retry_logs(&h, mark)[0].1;
            assert!(line.contains(&format!("retry_after_ms={}", seconds * 1000)));
            let safe_code = if code == "unknown_server_code" {
                "unrecognized"
            } else {
                code
            };
            assert!(line.contains(&format!("refusal_code={safe_code} ")));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_current_claims_diagnostic_names_reason() {
        for (token, reason) in [
            ("not-a-token".into(), "current_token.shape"),
            ("%.sig".into(), "current_token.base64"),
            (
                format!("{}.sig", URL_SAFE_NO_PAD.encode(b"not json")),
                "current_token.json",
            ),
            (
                format!("{}.sig", URL_SAFE_NO_PAD.encode(b"{}")),
                "current_token.schema",
            ),
        ] {
            let mark = crate::rdv_control::install_test_logger();
            let mut h = Harness::new(-1);
            h.original.device_token = token;
            h.secrets.replace_for_test(h.original.clone()).unwrap();
            assert_retry_log(&h, mark, reason, "http_status=None").await;
        }
        for (field, value, reason) in [
            ("account_id", "invalid", "current_token.fields"),
            (
                "expires_at_ms",
                "18446744073709551616",
                "current_token.expiry",
            ),
        ] {
            let mark = crate::rdv_control::install_test_logger();
            let mut h = Harness::new(-1);
            h.original.device_token = changed_token(&h.original.device_token, field, value.into());
            h.secrets.replace_for_test(h.original.clone()).unwrap();
            assert_retry_log(&h, mark, reason, "http_status=None").await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_storage_diagnostic_names_read_and_write() {
        let mark = crate::rdv_control::install_test_logger();
        let h = Harness::new(-1);
        h.secrets
            .fail_read_for_test("unavailable credential source");
        assert_retry_log(&h, mark, "credential.read", "http_status=None").await;
        let mark = crate::rdv_control::install_test_logger();
        let h = Harness::new(-1);
        h.success();
        let secrets = h.secrets.clone();
        *h.http.on_renew.lock().unwrap() = Some(Box::new(move || {
            secrets
                .update_for_test(|current| {
                    current.device_token = "operator replacement".into();
                    Ok(())
                })
                .unwrap();
        }));
        assert_retry_log(&h, mark, "credential.write", "http_status=None").await;
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_challenge_diagnostic_names_validation_and_exhaustion() {
        for (body, reason) in [
            (
                serde_json::json!({"challenge_id": CHALLENGE_ID, "nonce": "invalid", "expires_at_ms": (NOW + 300_000).to_string()}),
                "transcript.challenge_fields",
            ),
            (
                serde_json::json!({"challenge_id": CHALLENGE_ID, "nonce": NONCE, "expires_at_ms": "18446744073709551616"}),
                "challenge.expiry",
            ),
        ] {
            let mark = crate::rdv_control::install_test_logger();
            let h = Harness::new(-1);
            h.http.push(Ok(reply(200, body)));
            assert_retry_log(&h, mark, reason, "http_status=Some(200)").await;
        }
        let mark = crate::rdv_control::install_test_logger();
        let h = Harness::new(-1);
        for _ in 0..MAX_CHALLENGES {
            h.http.push(Ok(challenge()));
            h.http.push(Ok(reply(
                409,
                serde_json::json!({"error": "challenge_spent"}),
            )));
        }
        assert_retry_log(
            &h,
            mark,
            "exchange.challenge_attempts_exhausted",
            "http_status=Some(409)",
        )
        .await;
        assert!(retry_logs(&h, mark)[0]
            .1
            .contains("refusal_code=challenge_spent "));
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_new_token_diagnostic_names_validation_reason() {
        for case in [
            "shape",
            "base64",
            "json",
            "schema",
            "fields",
            "binding",
            "mismatch",
            "not_extended",
            "expiry",
        ] {
            let mark = crate::rdv_control::install_test_logger();
            let h = Harness::new(-1);
            let future = NOW + 90 * DAY_MS;
            let mut replacement = token(&h.keypair, future);
            let mut expiry = future.to_string();
            let reason = match case {
                "shape" => {
                    replacement = "not-a-token".into();
                    "renewed_token.shape"
                }
                "base64" => {
                    replacement = "%.sig".into();
                    "renewed_token.base64"
                }
                "json" => {
                    replacement = format!("{}.sig", URL_SAFE_NO_PAD.encode(b"not json"));
                    "renewed_token.json"
                }
                "schema" => {
                    replacement = format!("{}.sig", URL_SAFE_NO_PAD.encode(b"{}"));
                    "renewed_token.schema"
                }
                "fields" => {
                    replacement = changed_token(&replacement, "token_id", "invalid".into());
                    "renewed_token.fields"
                }
                "binding" => {
                    replacement = changed_token(&replacement, "token_id", CHALLENGE_ID.into());
                    "renew_reply.identity_binding"
                }
                "mismatch" => {
                    expiry = (future + 1).to_string();
                    "renew_reply.expiry_mismatch"
                }
                "not_extended" => {
                    let mut original = h.original.clone();
                    original.device_token = token(&h.keypair, NOW + 1);
                    h.secrets.replace_for_test(original).unwrap();
                    expiry = (NOW + 1).to_string();
                    replacement = token(&h.keypair, NOW + 1);
                    "renew_reply.expiry_not_extended"
                }
                "expiry" => {
                    expiry = "18446744073709551616".into();
                    "renew_reply.expiry"
                }
                _ => unreachable!(),
            };
            h.http.push(Ok(challenge()));
            h.http.push(Ok(reply(
                200,
                serde_json::json!({"device_token": replacement, "token_expires_at_ms": expiry}),
            )));
            assert_retry_log(&h, mark, reason, "http_status=Some(200)").await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_repeated_reason_warns_once_and_recovers_with_failure_count() {
        let mark = crate::rdv_control::install_test_logger();
        let h = Harness::new(-1);
        assert_eq!(h.renewal.failed_renewal_expiry_ms(), None);
        for _ in 0..3 {
            h.http.push(Err(TransportFailure::Connect));
            let CheckOutcome::RetryAt(deadline) = h.renewal.check(true).await else {
                panic!("retry expected")
            };
            assert!(h.renewal.failed_renewal_expiry_ms().is_some());
            tokio::time::advance(deadline - Instant::now()).await;
        }
        let warns = retry_logs(&h, mark)
            .into_iter()
            .filter(|(level, _)| *level == tracing::Level::WARN)
            .collect::<Vec<_>>();
        assert_eq!(warns.len(), 1, "identical retry reason must WARN once");
        assert!(warns[0].1.contains("reason=challenge.transport"));
        h.success();
        assert_eq!(h.renewal.check(true).await, CheckOutcome::Usable);
        assert_eq!(h.renewal.failed_renewal_expiry_ms(), None);
        let recovery = retry_logs(&h, mark)
            .into_iter()
            .filter(|(level, line)| {
                *level == tracing::Level::INFO && line.contains("recovered failure_count=3 ")
            })
            .collect::<Vec<_>>();
        assert_eq!(
            recovery.len(),
            1,
            "success must report the failed-attempt count"
        );
        assert_eq!(h.renewal.check(true).await, CheckOutcome::Usable);
        assert_eq!(
            retry_logs(&h, mark)
                .iter()
                .filter(|(_, line)| line.contains("recovered"))
                .count(),
            1
        );
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_changed_reason_warns_once_each_even_when_it_returns() {
        let mark = crate::rdv_control::install_test_logger();
        let h = Harness::new(-1);
        for result in [
            Err(TransportFailure::Connect),
            Ok(reply(200, serde_json::json!({}))),
            Err(TransportFailure::Connect),
        ] {
            h.http.push(result);
            let CheckOutcome::RetryAt(deadline) = h.renewal.check(true).await else {
                panic!("retry expected")
            };
            tokio::time::advance(deadline - Instant::now()).await;
        }
        let logs = retry_logs(&h, mark);
        assert_eq!(
            logs.len(),
            2,
            "returning to a seen reason must not WARN again"
        );
        assert!(logs[0].1.contains("reason=challenge.transport"));
        assert!(logs[1].1.contains("reason=challenge.reply_schema"));
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_warning_history_is_shared_across_production_instances() {
        let mark = crate::rdv_control::install_test_logger();
        let h = Harness::new(-1);
        let first = with_transport(
            h.secrets.clone(),
            "wss://rdv.example/v1/ws",
            h.http.clone(),
            Arc::new(VectorClock),
        );
        let second = with_transport(
            h.secrets.clone(),
            "wss://rdv.example/v1/ws",
            h.http.clone(),
            Arc::new(VectorClock),
        );
        assert!(probes::shares_warning_history(&first, &second));
        probes::retry_once(&first, "test.process_shared_reason");
        probes::retry_once(&second, "test.process_shared_reason");
        assert_eq!(
            retry_logs(&h, mark).len(),
            1,
            "process-wide reason history must outlive renewal instances"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_read_failure_is_counted_after_source_becomes_available() {
        let mark = crate::rdv_control::install_test_logger();
        let h = Harness::new(-1);
        h.secrets
            .fail_read_for_test("unavailable credential source");
        assert_retry_log(&h, mark, "credential.read", "retry_after_ms=30000").await;
        h.secrets.replace_for_test(h.original.clone()).unwrap();
        h.success();
        assert_eq!(h.renewal.check(true).await, CheckOutcome::Usable);
        assert!(retry_logs(&h, mark)
            .iter()
            .any(|(level, line)| *level == tracing::Level::INFO
                && line.contains("recovered failure_count=1 ")));
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_diagnostics_never_log_secret_material() {
        let mark = crate::rdv_control::install_test_logger();
        let h = Harness::new(-1);
        let private = h
            .keypair
            .require_cloud_signing_key()
            .unwrap()
            .private_key_hex();
        h.http.push(Ok(reply(
            500,
            serde_json::json!({"error": h.original.device_token}),
        )));
        let CheckOutcome::RetryAt(deadline) = h.renewal.check(true).await else {
            panic!("retry expected")
        };
        tokio::time::advance(deadline - Instant::now()).await;
        h.http.push(Ok(reply(
            200,
            serde_json::json!({"challenge_id": CHALLENGE_ID, "nonce": private,
            "expires_at_ms": (NOW + 300_000).to_string()}),
        )));
        let CheckOutcome::RetryAt(deadline) = h.renewal.check(true).await else {
            panic!("retry expected")
        };
        tokio::time::advance(deadline - Instant::now()).await;
        h.http.push(Ok(challenge()));
        h.http.push(Err(TransportFailure::Connect));
        let CheckOutcome::RetryAt(deadline) = h.renewal.check(true).await else {
            panic!("retry expected")
        };
        tokio::time::advance(deadline - Instant::now()).await;
        let signature = h
            .http
            .requests
            .lock()
            .unwrap()
            .iter()
            .find_map(|(_, _, body)| body.as_ref().map(|body| body.ed25519_sig_hex.clone()))
            .unwrap();
        let renewed = h.success();
        assert_eq!(h.renewal.check(true).await, CheckOutcome::Usable);
        let logs = retry_logs(&h, mark);
        assert_eq!(
            logs.len(),
            4,
            "three distinct WARNs and a recovery INFO must be observable"
        );
        for record in crate::rdv_control::test_records_since(mark)
            .into_iter()
            .filter(|r| r.target == "rdv-renew")
        {
            for secret in [
                &h.original.device_token,
                &renewed,
                &private,
                &signature,
                NONCE,
            ] {
                assert!(
                    !record.message.contains(secret),
                    "renewal diagnostic contains secret material"
                );
            }
        }
        assert!(logs[0].1.contains("refusal_code=unrecognized "));
    }

    pub(crate) fn cloud_vectors() -> serde_json::Value {
        use sha2::{Digest, Sha256};
        let bytes = include_bytes!("../../../test-vectors/rendezvous-renewal/renewal.json");
        let readme = include_bytes!("../../../test-vectors/rendezvous-renewal/README.md");
        assert_eq!(
            hex::encode(Sha256::digest(bytes)),
            "db64c094b196eff84e75b1b411cf6b86b8e3c8c356baf0d1e877fe6773356edf",
            "CLOUD renewal vectors must retain their published bytes"
        );
        assert_eq!(
            hex::encode(Sha256::digest(readme)),
            "79914c123c618bfceca2345b4c4406bf847951834b202e9a663aeb06126e0d84",
            "CLOUD renewal README must retain its published bytes"
        );
        let fixture: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        let vectors = fixture["vectors"].as_array().unwrap();
        assert_eq!(vectors.len(), 18, "all CLOUD renewal vectors must load");
        for (step, count) in [("challenge", 8), ("renew", 10)] {
            let names: std::collections::BTreeSet<_> = vectors
                .iter()
                .filter(|v| v["step"] == step)
                .map(|v| v["name"].as_str().unwrap())
                .collect();
            assert_eq!(
                names.len(),
                count,
                "{step}: no missing or duplicate vectors"
            );
            for excluded in fixture["not_applicable"][step].as_array().unwrap() {
                assert!(
                    !names.contains(excluded.as_str().unwrap()),
                    "{step}: excluded refusal"
                );
            }
        }
        fixture
    }

    pub(crate) fn vector_reply(vector: &serde_json::Value) -> HttpReply {
        let reply = &vector["reply"];
        HttpReply {
            status: reply["http_status"].as_u64().unwrap().try_into().unwrap(),
            retry_after_s: reply["retry_after"].as_str().map(|s| s.parse().unwrap()),
            body: reply["body"].as_str().unwrap().as_bytes().to_vec(),
        }
    }

    struct VectorClock;
    impl RenewalClock for VectorClock {
        fn now_ms(&self) -> u64 {
            NOW
        }
    }

    pub(crate) fn vector_harness(fixture: &serde_json::Value) -> Harness {
        let mut h = Harness::new(-1);
        let seed: [u8; 32] = hex::decode(fixture["ed25519_private_seed_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let bearer = fixture["vectors"][0]["request"]["authorization"]
            .as_str()
            .unwrap()
            .strip_prefix("Bearer ")
            .unwrap();
        let key_path = h.root.join("device-key.json");
        h.keypair.save(&key_path).unwrap();
        // The fixture uses independent deterministic keys: X25519 seed [2; 32]
        // and the published Ed25519 seed. Load both through the ordinary
        // owner-protected key file; its loader verifies the X25519 pair.
        std::fs::write(
            &key_path,
            serde_json::to_vec(&serde_json::json!({
                "private_key_hex": "02".repeat(32),
                "public_key_hex": probes::claim_key(bearer).unwrap(),
                "ed25519_private_hex": hex::encode(seed),
            }))
            .unwrap(),
        )
        .unwrap();
        h.keypair = Arc::new(DeviceKeypair::load(&key_path).unwrap());
        h.original.device_token = bearer.into();
        write_credential(&h.path, &h.original).unwrap();
        h.secrets = Arc::new(SecretSource::from_keypair(
            h.keypair.clone(),
            h.secrets.store_for_test(),
        ));
        h.secrets.initialize_credential(&h.path).unwrap();
        h.renewal = isolated_renewal(with_transport(
            h.secrets.clone(),
            "wss://rdv.example/v1/ws?discard=1",
            h.http.clone(),
            Arc::new(VectorClock),
        ));
        h
    }

    async fn vector_wire_reply(
        vector: &serde_json::Value,
        bearer: &str,
        body: Option<RenewRequest>,
    ) -> HttpReply {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let expected = vector["request"].clone();
        let reply = vector_reply(vector);
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let (header_end, length) = loop {
                let mut chunk = [0; 1024];
                let n = socket.read(&mut chunk).await.unwrap();
                assert!(
                    n > 0 && request.len() + n <= 64 * 1024,
                    "bounded HTTP request"
                );
                request.extend_from_slice(&chunk[..n]);
                if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    let header = std::str::from_utf8(&request[..end]).unwrap();
                    let length: usize = header
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                        .map_or(0, |(_, value)| value.trim().parse().unwrap());
                    if request.len() >= end + 4 + length {
                        break (end, length);
                    }
                }
            };
            let header = std::str::from_utf8(&request[..header_end]).unwrap();
            let mut start = header.lines().next().unwrap().split_whitespace();
            assert_eq!(
                start.next().unwrap(),
                expected["method"].as_str().unwrap(),
                "vector method"
            );
            assert_eq!(
                start.next().unwrap(),
                expected["path"].as_str().unwrap(),
                "vector path"
            );
            let authorization = header
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                .unwrap()
                .1
                .trim();
            assert_eq!(
                authorization,
                expected["authorization"].as_str().unwrap(),
                "vector bearer"
            );
            assert_eq!(
                &request[header_end + 4..header_end + 4 + length],
                expected["body"].as_str().unwrap().as_bytes(),
                "vector request body bytes"
            );
            let retry = reply
                .retry_after_s
                .map_or(String::new(), |s| format!("Retry-After: {s}\r\n"));
            socket.write_all(format!("HTTP/1.1 {} Vector\r\nContent-Length: {}\r\n{retry}Connection: close\r\n\r\n",
                reply.status, reply.body.len()).as_bytes()).await.unwrap();
            socket.write_all(&reply.body).await.unwrap();
        });
        let native = probes::native_http(
            cortexkit_fed_client::internet::http_client_builder()
                .no_proxy()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap(),
        );
        let request = &vector["request"];
        let reply = native
            .post(
                &format!("http://{address}{}", request["path"].as_str().unwrap()),
                bearer,
                body,
            )
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(
            reply.status,
            vector["reply"]["http_status"].as_u64().unwrap() as u16
        );
        assert_eq!(
            reply.body,
            vector["reply"]["body"].as_str().unwrap().as_bytes()
        );
        assert_eq!(reply.retry_after_s, vector_reply(vector).retry_after_s);
        reply
    }

    /// The service renews a device's token once an hour. A person who removes two devices in
    /// that hour must not be refused because of a renewal that nobody needed.
    #[tokio::test]
    async fn a_request_renews_only_an_expired_token() {
        for remaining_ms in [DAY_MS as i64, 60 * DAY_MS as i64] {
            // The fake service has no answer ready, so any request would panic.
            let h = Harness::new(remaining_ms);
            h.renewal.ensure_unexpired().await.unwrap();
            assert_eq!(h.http.count(), 0);
        }
        for remaining_ms in [-1, 60_000] {
            let h = Harness::new(remaining_ms);
            h.http.push(Ok(reply(
                200,
                serde_json::json!({"challenge_id":CHALLENGE_ID,"nonce":NONCE,"expires_at_ms":"2000000000000"}),
            )));
            let mut limited = reply(
                429,
                serde_json::json!({"error":"rate_limited","retry_after_s":418}),
            );
            limited.retry_after_s = Some(418);
            h.http.push(Ok(limited));
            for _ in 0..2 {
                let refusal = h.renewal.ensure_unexpired().await.unwrap_err();
                assert_eq!((refusal.code, refusal.status), ("rate_limited", Some(429)));
                assert!((400..=418).contains(&refusal.retry_after_s.unwrap()));
            }
            assert_eq!(h.http.count(), 2, "the second try waits as asked");
        }
    }

    #[tokio::test]
    async fn cloud_vendored_renewal_vectors() {
        use probes::{Failure, RetryReason};
        let fixture = cloud_vectors();
        let vectors = fixture["vectors"].as_array().unwrap();
        let accepted_challenge = &vectors[0];
        let accepted_renew = vectors
            .iter()
            .find(|v| v["step"] == "renew" && v["name"] == "accepted")
            .unwrap();
        let h = vector_harness(&fixture);
        assert_eq!(
            probes::challenge_transcript(
                &h.original.device_token,
                vector_reply(accepted_challenge)
            ),
            fixture["transcript"].as_str().unwrap().as_bytes(),
            "CLOUD possession transcript bytes"
        );
        h.http.push(Ok(vector_reply(accepted_challenge)));
        h.http.push(Ok(vector_reply(accepted_renew)));
        assert_eq!(
            h.renewal.check(true).await,
            CheckOutcome::Usable,
            "CLOUD accepted exchange"
        );
        let requests = h.http.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 2);
        let mut replies = Vec::new();
        for vector in vectors {
            let index = usize::from(vector["step"] == "renew");
            assert_eq!(
                reqwest::Url::parse(&requests[index].0).unwrap().path(),
                vector["request"]["path"].as_str().unwrap()
            );
            let mut body = requests[index].2.clone();
            // The server's negative proof vector deliberately sends zeros. A
            // normal client never creates that proof; corrupt the real signed
            // request only for this adversarial wire-input case.
            if vector["name"] == "signature_invalid" {
                body.as_mut().unwrap().ed25519_sig_hex = "00".repeat(64);
            }
            // Invalid bearer input is another deliberate server-side negative
            // case; every ordinary request uses the exchange's actual bearer.
            let bearer = if vector["name"] == "auth_failed" {
                "not.a.token"
            } else {
                &requests[index].1
            };
            replies.push(vector_wire_reply(vector, bearer, body).await);
        }
        // Freeze retry deadlines only after the real loopback HTTP exchanges;
        // paused Tokio time must not turn socket latency into an HTTP timeout.
        tokio::time::pause();
        for (vector, reply) in vectors.iter().zip(replies) {
            let name = vector["name"].as_str().unwrap();
            let challenge_step = vector["step"] == "challenge";
            let label = format!("{} / {name}", vector["step"]);
            let expected = match name {
                "accepted" => None,
                "device_removed" => Some(Failure::Removed(None)),
                "account_not_active" | "signature_invalid" => Some(Failure::Terminal(name.into())),
                "auth_failed" | "revoked" if challenge_step => Some(Failure::Terminal(name.into())),
                // Bearer failures are terminal during challenge issuance. On renew
                // they remain unknown refusals: preserve the token and back off.
                "auth_failed" | "revoked" => Some(Failure::Retry {
                    delay: None,
                    reason: RetryReason::http("renew.refusal", 401, Some(name)),
                }),
                "challenge_expired" | "challenge_spent" => Some(Failure::FreshChallenge(
                    RetryReason::http("renew.refusal", 409, Some(name)),
                )),
                "rate_limited" | "challenge_limit" | "account_check_unavailable" => {
                    Some(Failure::Retry {
                        delay: Some(Duration::from_secs(match name {
                            "rate_limited" => 120,
                            "challenge_limit" => 300,
                            _ => 5,
                        })),
                        reason: RetryReason::http(
                            if challenge_step {
                                "challenge.refusal"
                            } else {
                                "renew.refusal"
                            },
                            if name == "account_check_unavailable" {
                                503
                            } else {
                                429
                            },
                            Some(name),
                        ),
                    })
                }
                other => panic!("unclassified CLOUD vector: {other}"),
            };
            let actual = probes::parse_wire_reply(reply, challenge_step);
            assert_eq!(actual, expected, "CLOUD reply classification: {label}");
            let h = vector_harness(&fixture);
            let before = h.bytes();
            if !challenge_step {
                h.http.push(Ok(vector_reply(accepted_challenge)));
            }
            h.http.push(Ok(vector_reply(vector)));
            if matches!(expected, Some(Failure::FreshChallenge(_)))
                || (challenge_step && expected.is_none())
            {
                if expected.is_some() {
                    h.http.push(Ok(vector_reply(accepted_challenge)));
                }
                h.http.push(Ok(vector_reply(accepted_renew)));
            }
            let start = Instant::now();
            let outcome = h.renewal.check(true).await;
            let count = h.http.count();
            match expected {
                Some(Failure::Terminal(_) | Failure::Removed(_)) => {
                    assert_eq!(
                        outcome,
                        CheckOutcome::Terminal,
                        "CLOUD terminal action: {label}"
                    );
                    assert_eq!(
                        h.renewal.check(true).await,
                        CheckOutcome::Terminal,
                        "stop for good: {label}"
                    );
                    assert_eq!(
                        h.http.count(),
                        count,
                        "terminal must not send again: {label}"
                    );
                    assert_eq!(h.bytes(), before, "terminal keeps credential: {label}");
                }
                Some(Failure::Retry { delay, .. }) => {
                    let CheckOutcome::RetryAt(deadline) = outcome else {
                        panic!("CLOUD wait action: {label}: {outcome:?}")
                    };
                    assert_eq!(
                        deadline - start,
                        delay.unwrap_or(Duration::from_secs(30)),
                        "CLOUD retry delay: {label}"
                    );
                    assert_eq!(
                        h.renewal.check(true).await,
                        outcome,
                        "wait before retrying: {label}"
                    );
                    assert_eq!(h.http.count(), count, "wait must not send early: {label}");
                    assert_eq!(h.bytes(), before, "retry keeps credential: {label}");
                }
                fresh_or_success => {
                    assert_eq!(
                        outcome,
                        CheckOutcome::Usable,
                        "CLOUD success/fresh-challenge action: {label}"
                    );
                    assert_eq!(
                        Instant::now(),
                        start,
                        "fresh challenge must not wait: {label}"
                    );
                    assert_eq!(
                        count,
                        if fresh_or_success.is_some() { 4 } else { 2 },
                        "CLOUD exchange count: {label}"
                    );
                    let mut expected_credential = h.original.clone();
                    expected_credential.device_token = serde_json::from_str::<serde_json::Value>(
                        accepted_renew["reply"]["body"].as_str().unwrap(),
                    )
                    .unwrap()["device_token"]
                        .as_str()
                        .unwrap()
                        .into();
                    assert_eq!(
                        serde_json::to_value(h.secrets.credential().unwrap()).unwrap(),
                        serde_json::to_value(expected_credential).unwrap(),
                        "only token changes: {label}"
                    );
                }
            }
        }
        println!("CLOUD renewal-vectors-v1: challenge 8/8, renew 10/10; requests, replies and actions passed");
    }
}

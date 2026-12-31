use std::{collections::HashMap, future::Future, time::Duration};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fed_client::approvals::{
    add_computer::{
        AddClient, AddView, ApprovalContext, ApproveAfterReceipt, Approver, CancellationContext,
        Failure, Network, Refusal, RefusalKind, Reply, Target,
    },
    computer_statements,
    removal_other::{AccountFeature, RemovalClient},
    ApprovalError,
};
use ed25519_dalek::{Signer, SigningKey};
use fed_core::{
    identity::{CloudSigner, ProviderError},
    profile::RendezvousConfig,
};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    time::timeout,
};

const DATE: &str = "Tue, 14 Nov 2023 22:13:20 GMT";
const DATE_MS: u64 = 1_700_000_000_000;
const PATH: &str = "/v1/device/adds";
const TEST_ONLY_BEARER: &str = "synthetic-feature-probe-bearer";
const WHOLE: &str =
    include_str!("../../../test-vectors/add-computer-service-v1-pretag/whole-way.json");
const RDV: &str =
    include_str!("../../../test-vectors/add-computer-service-v1-pretag/rendezvous.json");

struct Stub {
    listener: TcpListener,
    client: AddClient,
    config: RendezvousConfig,
}

impl Stub {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let config = RendezvousConfig {
            control_url: format!("ws://{address}/v1/ws?discard=yes#fragment"),
            relay_base_url: format!("ws://{address}"),
            allow_insecure_relay: false,
            allow_insecure_enrollment: false,
        };
        Self {
            listener,
            client: AddClient::new(&config).unwrap(),
            config,
        }
    }

    async fn answer<T>(
        &self,
        status: u16,
        headers: &str,
        body: &str,
        call: impl Future<Output = T>,
    ) -> (T, String, Vec<u8>) {
        let server = async {
            let (mut stream, _) = self.listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut request = String::new();
            while !request.ends_with("\r\n\r\n") {
                assert_ne!(reader.read_line(&mut request).await.unwrap(), 0);
            }
            let len = header(&request, "content-length")
                .unwrap_or("0")
                .parse()
                .unwrap();
            let mut payload = vec![0; len];
            reader.read_exact(&mut payload).await.unwrap();
            stream.write_all(format!(
                "HTTP/1.1 {status} Stub\r\nDate: {DATE}\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n{body}",
                body.len(),
            ).as_bytes()).await.unwrap();
            (request, payload)
        };
        let (reply, (request, payload)) = timeout(Duration::from_secs(30), async {
            tokio::join!(call, server)
        })
        .await
        .unwrap();
        (reply, request, payload)
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
}

#[tokio::test]
async fn computer_statements_reads_opaque_bundles_and_the_longer_retry() {
    let stub = Stub::new().await;
    let carrier = json!({
        "request_id":"01MB6QCN9D4VMZDV001MA0JXH9", "from_device_id":"a2".repeat(32),
        "statement":URL_SAFE_NO_PAD.encode(b"opaque JSON bytes"),"created_at_ms":"1798743414085",
        "future": {"carrier_version": 2},
    });
    let mut bad = carrier.clone();
    bad["statement"] = json!("YQ==");
    let body = json!({"statements":[bad, carrier]}).to_string();
    let (result, request, payload) = stub
        .answer(
            200,
            "Content-Type: application/json\r\n",
            &body,
            computer_statements::fetch(&stub.config, TEST_ONLY_BEARER),
        )
        .await;
    assert_eq!(
        request.lines().next(),
        Some("GET /v1/device/statements HTTP/1.1")
    );
    assert_eq!(
        header(&request, "authorization"),
        Some("Bearer synthetic-feature-probe-bearer")
    );
    assert!(payload.is_empty());
    assert_eq!(result.unwrap(), vec![b"opaque JSON bytes".to_vec()]);

    let (result, _, _) = stub
        .answer(
            429,
            "Retry-After: 80\r\n",
            r#"{"error":"rate_limited","retry_after_s":60}"#,
            computer_statements::fetch(&stub.config, TEST_ONLY_BEARER),
        )
        .await;
    assert!(
        matches!(result, Err(ApprovalError::Refused(refused)) if refused.retry_after_s == Some(80))
    );
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap()
}

fn bytes(value: &Value, key: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text(value, key)).unwrap()
}

fn json_body(raw: &Value) -> Value {
    if let Some(raw) = raw.as_str() {
        if raw.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(raw).unwrap()
        }
    } else {
        raw.clone()
    }
}

struct Case<'a> {
    name: &'a str,
    path: &'a str,
    method: &'a str,
    bearer: &'a str,
    request: &'a Value,
    content_type: Option<&'a str>,
    status: u16,
    headers: String,
    response: String,
    refusal_only: bool,
}

impl<'a> Case<'a> {
    fn new(step: &'a Value, recorded: bool) -> Self {
        let request = &step["request"];
        let name = text(step, "name");
        let reply = &step["reply"];
        let headers = if recorded {
            reply["headers"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(key, value)| format!("{key}: {}\r\n", value.as_str().unwrap()))
                .collect()
        } else {
            assert!(reply["retry_after"].is_null());
            "Cache-Control: no-store\r\nContent-Type: application/json\r\n".to_owned()
        };
        let response = match &reply["body"] {
            Value::String(raw) => raw.clone(),
            Value::Null => String::new(),
            body => body.to_string(),
        };
        Self {
            name,
            path: text(request, "path"),
            method: text(request, "method"),
            bearer: if recorded {
                text(&request["headers"], "authorization")
                    .strip_prefix("Bearer ")
                    .unwrap()
            } else {
                text(request, "authorization")
            },
            content_type: if recorded {
                request["headers"]["content-type"].as_str()
            } else {
                (!request["body"].is_null()).then_some("application/json")
            },
            request: &request["body"],
            status: reply["status"].as_u64().unwrap().try_into().unwrap(),
            headers,
            response,
            refusal_only: matches!(name, "Duplicate JSON member" | "Noncanonical base64url"),
        }
    }

    async fn replay<T: std::fmt::Debug>(
        &self,
        stub: &Stub,
        call: impl Future<Output = Reply<T>>,
    ) -> (Result<T, Failure>, Vec<u8>) {
        let (reply, head, body) = stub
            .answer(self.status, &self.headers, &self.response, call)
            .await;
        assert_eq!(
            head.lines().next().unwrap(),
            format!("{} {} HTTP/1.1", self.method, self.path),
            "{}",
            self.name
        );
        assert_eq!(
            header(&head, "authorization"),
            Some(format!("Bearer {}", self.bearer).as_str()),
            "{}",
            self.name
        );
        assert_eq!(
            header(&head, "content-type"),
            self.content_type,
            "{}",
            self.name
        );
        assert_eq!(header(&head, "cf-connecting-ip"), None);
        if !self.refusal_only {
            let actual: Value = if body.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&body).unwrap()
            };
            assert_eq!(actual, json_body(self.request), "{}", self.name);
        }
        assert_eq!(reply.status, Some(self.status), "{}", self.name);
        assert_eq!(reply.date_ms(), Some(DATE_MS), "{}", self.name);
        assert_eq!(reply.headers["cache-control"], "no-store");
        (reply.result, body)
    }
}

struct TestSigner<'a> {
    key: SigningKey,
    expected: &'a str,
}

impl CloudSigner for TestSigner<'_> {
    fn public_key(&self) -> Result<[u8; 32], ProviderError> {
        Ok(self.key.verifying_key().to_bytes())
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], ProviderError> {
        assert_eq!(message, self.expected.as_bytes());
        Ok(self.key.sign(message).to_bytes())
    }
}

fn assert_add(add: &AddView, expected: &Value) {
    assert_eq!(add.request_id, text(expected, "request_id"));
    assert_eq!(add.account, text(expected, "account"));
    assert_eq!(add.device_id, text(expected, "device_id"));
    assert_eq!(add.name, text(expected, "name"));
    assert_eq!(add.platform.as_str(), text(expected, "platform"));
    assert_eq!(
        serde_json::to_value(add.network).unwrap(),
        expected["network"]
    );
    assert_eq!(
        format!("{:?}", add.state).to_lowercase(),
        text(expected, "state")
    );
    assert_eq!(
        add.approved_at_ms.to_string(),
        text(expected, "approved_at_ms")
    );
    assert_eq!(add.works_at_ms.to_string(), text(expected, "works_at_ms"));
    assert_eq!(
        add.approved_by.device_id,
        text(&expected["approved_by"], "device_id")
    );
    assert_eq!(add.approved_by.name, text(&expected["approved_by"], "name"));
}

fn refusal(body: &Value) -> Failure {
    use RefusalKind::*;
    let kind = match text(body, "error") {
        "not_found" => NotOffered,
        "add_not_found" => AddNotFound,
        "add_conflict" => AddConflict,
        "approval_unavailable" => ApprovalUnavailable,
        "challenge_expired" => ChallengeExpired,
        "network_differs" => NetworkDiffers,
        "enroll_limit" => EnrollLimit,
        "key_limit" => KeyLimit,
        "account_deletion_pending" => AccountDeletionPending,
        "device_approval_required" => DeviceApprovalRequired,
        "rate_limited" => RateLimited,
        "enrolled_elsewhere" => EnrolledElsewhere,
        "enroll_conflict" => EnrollConflict,
        "key_retired" => KeyRetired,
        "add_limit" => AddLimit,
        "challenge_limit" => ChallengeLimit,
        "signature_invalid" => SignatureInvalid,
        "auth_failed" => AuthFailed,
        "bad_request" => BadRequest,
        code => panic!("unaccounted-for recorded refusal: {code}"),
    };
    Failure::Refused(Refusal {
        kind,
        retry_after: body["retry_after_s"].as_u64().map(Duration::from_secs),
    })
}

// Every selected row is accounted for. The two intentionally unrepresentable requests only
// use the response: the substitute call sends an ordinary, well-formed message.
async fn replay(stub: &Stub, steps: &[Value], stand_in: bool) {
    let client = &stub.client;
    let mut m0s = HashMap::<String, Vec<u8>>::new();
    let mut approved = HashMap::<String, AddView>::new();
    let mut sent = HashMap::new();
    for step in steps {
        let case = Case::new(step, stand_in);
        let request = if case.refusal_only {
            json!({"n": 1, "body": "TTE"})
        } else {
            json_body(case.request)
        };
        let response = if case.response.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&case.response).unwrap()
        };
        let (route, query) = case.path.split_once('?').unwrap_or((case.path, ""));
        let (id, action) = route
            .trim_start_matches(PATH)
            .trim_start_matches('/')
            .split_once('/')
            .unwrap_or((route.trim_start_matches(PATH).trim_start_matches('/'), ""));
        let check_error = |error| {
            assert!(case.status >= 400, "{}: {error:?}", case.name);
            assert_eq!(error, refusal(&response), "{}", case.name);
        };
        let payload = match (case.method, id, action) {
            ("POST", "take", "") => {
                let (result, payload) = case
                    .replay(stub, client.take(case.bearer, text(&request, "find")))
                    .await;
                match result {
                    Ok(taken) => {
                        assert_eq!(taken.request_id, text(&response, "request_id"));
                        assert_eq!(taken.m0, bytes(&response, "m0"));
                        assert_eq!(
                            taken.expires_at_ms.to_string(),
                            text(&response, "expires_at_ms")
                        );
                        m0s.insert(taken.request_id, taken.m0);
                    }
                    Err(error) => check_error(error),
                }
                payload
            }
            ("POST", id, "messages") => {
                let n = request["n"].as_u64().unwrap().try_into().unwrap();
                let (result, payload) = case
                    .replay(
                        stub,
                        client.send_message(case.bearer, id, n, &bytes(&request, "body")),
                    )
                    .await;
                match result {
                    Ok(()) => assert_eq!(response["n"], n),
                    Err(error) => check_error(error),
                }
                payload
            }
            ("GET", "", "") => {
                let (result, payload) = case.replay(stub, client.list(case.bearer)).await;
                match result {
                    Ok(adds) => {
                        let rows = response["adds"].as_array().unwrap();
                        assert_eq!(adds.len(), rows.len());
                        for (add, row) in adds.iter().zip(rows) {
                            assert_add(add, row);
                        }
                    }
                    Err(error) => check_error(error),
                }
                payload
            }
            ("GET", id, "") => {
                let param = |name| {
                    query
                        .split('&')
                        .filter_map(|p| p.split_once('='))
                        .find(|(key, _)| *key == name)
                        .map(|(_, val)| val.parse::<u8>().unwrap())
                };
                let (result, payload) = case
                    .replay(
                        stub,
                        client.read(
                            case.bearer,
                            id,
                            param("after"),
                            param("wait_s").unwrap_or(0),
                        ),
                    )
                    .await;
                match result {
                    Ok(read) => {
                        assert_eq!(read.request_id, text(&response, "request_id"));
                        assert_eq!(
                            format!("{:?}", read.state).to_lowercase(),
                            text(&response, "state")
                        );
                        assert_eq!(
                            read.expires_at_ms.to_string(),
                            text(&response, "expires_at_ms")
                        );
                        let rows = response["messages"].as_array().unwrap();
                        assert_eq!(read.messages.len(), rows.len());
                        for (message, row) in read.messages.iter().zip(rows) {
                            assert_eq!(row["n"], message.n);
                            assert_eq!(message.body, bytes(row, "body"));
                        }
                        let net = &response["network"];
                        assert_eq!(
                            read.network,
                            if net["kind"] == "same" {
                                Network::Same
                            } else {
                                Network::Other {
                                    city: net["city"].as_str().map(str::to_owned),
                                    country: net["country"].as_str().map(str::to_owned),
                                }
                            }
                        );
                    }
                    Err(error) => check_error(error),
                }
                payload
            }
            ("POST", id, "decline") => {
                let (result, payload) = case.replay(stub, client.decline(case.bearer, id)).await;
                match result {
                    Ok(()) => assert_eq!(case.status, 204),
                    Err(error) => check_error(error),
                }
                payload
            }
            ("POST", id, "challenge") => {
                let claims: Value = serde_json::from_slice(
                    &URL_SAFE_NO_PAD
                        .decode(case.bearer.split_once('.').unwrap().0)
                        .unwrap(),
                )
                .unwrap();
                let approver = Approver {
                    account: text(&claims, "account_id"),
                    device_id: text(&claims, "x25519_pubkey_hex"),
                };
                let (result, payload) = if request["action"] == "approve" {
                    let context = ApprovalContext {
                        request_id: id,
                        m0: m0s.get(id).map(Vec::as_slice).unwrap_or(b"M0"),
                        target: Target {
                            network: serde_json::from_value(request["network"].clone()).unwrap(),
                            name: text(&request, "name"),
                            platform: serde_json::from_value(request["platform"].clone()).unwrap(),
                            x25519_pubkey_hex: text(&request, "x25519_pubkey_hex"),
                            ed25519_pubkey_hex: text(&request, "ed25519_pubkey_hex"),
                            machine_ed25519_pubkey_hex: text(
                                &request,
                                "machine_ed25519_pubkey_hex",
                            ),
                        },
                    };
                    case.replay(
                        stub,
                        client.approval_challenge(case.bearer, &approver, &context, DATE_MS),
                    )
                    .await
                } else {
                    let context = CancellationContext {
                        add: &approved[id],
                        m0_sha256: None,
                        target_approval_fingerprint: None,
                    };
                    case.replay(
                        stub,
                        client.cancellation_challenge(case.bearer, &approver, &context, DATE_MS),
                    )
                    .await
                };
                if case.status >= 400 {
                    check_error(result.unwrap_err());
                } else if stand_in {
                    assert_eq!(result.unwrap_err(), Failure::InvalidReply, "{}", case.name);
                } else {
                    let checked = result.unwrap();
                    assert_eq!(checked.id(), text(&response, "challenge_id"));
                    assert_eq!(
                        checked.expires_at_ms().to_string(),
                        text(&response, "expires_at_ms")
                    );
                    let signer = TestSigner {
                        key: SigningKey::from_bytes(&[17; 32]),
                        expected: text(&response, "transcript"),
                    };
                    assert_eq!(checked.sign(DATE_MS, &signer).unwrap().len(), 128);
                    assert_eq!(
                        checked.sign(checked.expires_at_ms(), &signer),
                        Err(Failure::ChallengeExpired)
                    );
                }
                payload
            }
            ("POST", id, "approve" | "cancel") => {
                let challenge_id = text(&request, "challenge_id");
                let signature_hex = text(&request, "signature");
                let (result, payload) = if action == "approve" {
                    case.replay(
                        stub,
                        client.approve(
                            case.bearer,
                            ApproveAfterReceipt {
                                request_id: id,
                                challenge_id,
                                signature_hex,
                            },
                        ),
                    )
                    .await
                } else {
                    case.replay(
                        stub,
                        client.cancel(case.bearer, id, challenge_id, signature_hex),
                    )
                    .await
                };
                match result {
                    Ok(add) => {
                        assert_add(&add, &response["add"]);
                        approved.insert(id.to_owned(), add);
                    }
                    Err(error) => check_error(error),
                }
                payload
            }
            _ => panic!(
                "unhandled recording {}: {} {}",
                case.name, case.method, case.path
            ),
        };
        if !request.is_null() && !case.refusal_only {
            let key = (case.path, case.bearer, request.to_string());
            if let Some(first) = sent.insert(key, payload.clone()) {
                assert_eq!(first, payload, "retry changed bytes: {}", case.name);
            }
        }
    }
}

#[tokio::test]
async fn companion_uses_the_hosts_device_token_and_closed_service_shape() {
    use cortexkit_fed_client::approvals::add_computer::Platform;
    let stub = Stub::new().await;
    let device = "bc8a298d0aa534f658f2f372a135e3eafa68521e2e6d202eba4f6716b91f1139";
    let ed25519 = "54005241fe9c9712019eb9f93e9d2d5a51f9104e280eb98bc95057ad21c8ab53";
    let request = serde_json::json!({"x25519_pubkey_hex": device, "ed25519_pubkey_hex": ed25519, "platform": "macos"});
    for (status, body) in [
        (
            200,
            r#"{"companion_authorization":"ck-companion-v1.test-authorization","expires_at_ms":"1924952700000"}"#,
        ),
        (403, r#"{"error":"companion_not_allowed"}"#),
        (
            200,
            r#"{"companion_authorization":"not-a-companion-authorization","expires_at_ms":"1924952700000"}"#,
        ),
    ] {
        let (reply, head, payload) = stub
            .answer(
                status,
                "",
                body,
                stub.client.companion(
                    TEST_ONLY_BEARER,
                    hex::decode(device).unwrap().try_into().unwrap(),
                    hex::decode(ed25519).unwrap().try_into().unwrap(),
                    Platform::Macos,
                ),
            )
            .await;
        assert!(head.starts_with("POST /v1/device/companion HTTP/1.1\r\n"));
        assert_eq!(
            header(&head, "authorization").unwrap(),
            format!("Bearer {TEST_ONLY_BEARER}")
        );
        assert_eq!(serde_json::from_slice::<Value>(&payload).unwrap(), request);
        match reply.result {
            Ok(value) => assert_eq!(
                serde_json::to_value(value).unwrap(),
                serde_json::from_str::<Value>(body).unwrap()
            ),
            Err(Failure::Refused(refused)) => {
                assert_eq!(status, 403);
                assert_eq!(refused.kind, RefusalKind::CompanionNotAllowed);
            }
            Err(Failure::InvalidReply) => assert!(body.contains("not-a-companion-authorization")),
            Err(error) => panic!("unexpected companion refusal: {error:?}"),
        }
    }
}

#[tokio::test]
async fn recorded_approving_computer_calls_and_refusals() {
    let stub = Stub::new().await;
    let runs: Value = serde_json::from_str(WHOLE).unwrap();
    assert_eq!(runs["runs"].as_object().unwrap().len(), 2);
    for run in runs["runs"].as_object().unwrap().values() {
        assert_eq!(run.as_array().unwrap().len(), 9);
        replay(&stub, run.as_array().unwrap(), false).await;
    }
    let stand_in: Vec<Value> = serde_json::from_str(RDV).unwrap();
    assert_eq!(stand_in.len(), 46);
    replay(&stub, &stand_in, true).await;
}

#[tokio::test]
async fn reads_check_wire_shape_and_default_the_network_conservatively() {
    let stub = Stub::new().await;
    let id = "01K00000000000000000000001";
    let good = format!(
        r#"{{"request_id":"{id}","state":"taken","expires_at_ms":"123","messages":[{{"n":4,"body":"TQQ"}}]}}"#
    );
    let with_network = |network| format!("{},\"network\":{network}}}", &good[..good.len() - 1]);
    let unknown = Network::Other {
        city: None,
        country: None,
    };
    let rows = [
        (good.clone(), Ok(unknown.clone())),
        (
            with_network(r#"{"kind":"new","city":{"future":"form"},"country":"ZZ"}"#),
            Ok(unknown.clone()),
        ),
        (with_network(r#"{"city":"Ignore me"}"#), Ok(unknown)),
        (
            with_network(r#"{"kind":"same","unknown":true}"#),
            Ok(Network::Same),
        ),
        (
            with_network(r#"{"kind":"other","city":null,"country":"CA"}"#),
            Ok(Network::Other {
                city: None,
                country: Some("CA".to_owned()),
            }),
        ),
        (
            with_network(r#"{"kind":"other","city":4}"#),
            Err(Failure::InvalidReply),
        ),
        (
            good.replace(id, &id.to_lowercase()),
            Err(Failure::InvalidReply),
        ),
        (good.replace(r#""123""#, "123"), Err(Failure::InvalidReply)),
        (
            good.replace(r#""123""#, r#""0123""#),
            Err(Failure::InvalidReply),
        ),
        (
            good.replace(r#""taken""#, r#""new""#),
            Err(Failure::InvalidReply),
        ),
        (good.replace("TQQ", "TQQ="), Err(Failure::InvalidReply)),
        (
            good.replace(r#""n":4"#, r#""n":3"#),
            Err(Failure::InvalidReply),
        ),
        (
            good.replace(r#""n":4"#, r#""n":2"#),
            Err(Failure::InvalidReply),
        ),
        (
            good.replace(r#""n":4"#, r#""n":4,"n":4"#),
            Err(Failure::InvalidReply),
        ),
        (
            good.replace("TQQ", &URL_SAFE_NO_PAD.encode([0; 4097])),
            Err(Failure::InvalidReply),
        ),
        (
            format!("{good}{}", " ".repeat(256 * 1024)),
            Err(Failure::InvalidReply),
        ),
    ];
    for (body, expected) in rows {
        let (reply, request, _) = stub
            .answer(
                200,
                "",
                &body,
                stub.client.read(TEST_ONLY_BEARER, id, Some(2), 25),
            )
            .await;
        assert_eq!(reply.result.map(|read| read.network), expected);
        assert_eq!(
            request.lines().next().unwrap(),
            format!("GET {PATH}/{id}?after=2&wait_s=25 HTTP/1.1")
        );
    }
    for (status, error, expected) in [
        (
            401,
            "signature_invalid".to_owned(),
            Failure::Refused(Refusal {
                kind: RefusalKind::SignatureInvalid,
                retry_after: None,
            }),
        ),
        (
            409,
            "future_refusal".to_owned(),
            Failure::Refused(Refusal {
                kind: RefusalKind::Unknown("future_refusal".to_owned()),
                retry_after: None,
            }),
        ),
        (409, "x".repeat(65), Failure::InvalidReply),
    ] {
        let body = json!({"error": error, "unknown": true}).to_string();
        let (reply, _, _) = stub
            .answer(
                status,
                "",
                &body,
                stub.client.take(TEST_ONLY_BEARER, "0000"),
            )
            .await;
        assert_eq!(reply.date_ms(), Some(DATE_MS));
        assert_eq!(reply.result.unwrap_err(), expected);
    }
}

#[tokio::test]
async fn approval_requires_the_exchanges_own_bindings() {
    let stub = Stub::new().await;
    let whole: Value = serde_json::from_str(WHOLE).unwrap();
    let rows = whole["runs"]["same network, approved on a computer"]
        .as_array()
        .unwrap();
    let take = &rows[0]["reply"]["body"];
    let row = rows
        .iter()
        .find(|row| row["request"]["body"]["action"] == "approve")
        .unwrap();
    let case = Case::new(row, false);
    let challenge = &row["reply"]["body"];
    let request = &row["request"]["body"];
    let approver = Approver {
        account: text(challenge, "account"),
        device_id: text(challenge, "approver_device_id"),
    };
    let m0 = bytes(take, "m0");
    let mut context = ApprovalContext {
        request_id: text(take, "request_id"),
        m0: &m0,
        target: Target {
            network: serde_json::from_value(request["network"].clone()).unwrap(),
            name: text(request, "name"),
            platform: serde_json::from_value(request["platform"].clone()).unwrap(),
            x25519_pubkey_hex: text(request, "x25519_pubkey_hex"),
            ed25519_pubkey_hex: text(request, "ed25519_pubkey_hex"),
            machine_ed25519_pubkey_hex: text(request, "machine_ed25519_pubkey_hex"),
        },
    };
    let good = stub
        .answer(
            200,
            "",
            &challenge.to_string(),
            stub.client
                .approval_challenge(case.bearer, &approver, &context, DATE_MS),
        )
        .await;
    assert!(good.0.result.is_ok());
    let mut later = challenge.clone();
    later["lifecycle_generation"] = json!("14");
    later["approver_generation"] = json!("29");
    let mut parts = text(challenge, "transcript").split('|').collect::<Vec<_>>();
    parts[3] = "14";
    parts[11] = "29";
    later["transcript"] = json!(parts.join("|"));
    let (reply, _, _) = stub
        .answer(
            200,
            "",
            &later.to_string(),
            stub.client
                .approval_challenge(case.bearer, &approver, &context, DATE_MS),
        )
        .await;
    assert!(reply.result.is_ok());
    for (field, invalid, index) in [
        ("lifecycle_generation", "014", 3),
        ("approver_generation", "0", 11),
    ] {
        let mut malformed = later.clone();
        let mut parts = parts.clone();
        parts[index] = invalid;
        malformed[field] = json!(invalid);
        malformed["transcript"] = json!(parts.join("|"));
        let (reply, _, _) = stub
            .answer(
                200,
                "",
                &malformed.to_string(),
                stub.client
                    .approval_challenge(case.bearer, &approver, &context, DATE_MS),
            )
            .await;
        assert_eq!(reply.result.unwrap_err(), Failure::InvalidReply, "{field}");
    }
    for (field, different) in [
        ("account", json!("01K00000000000000000000000")),
        ("request_id", json!("01K00000000000000000000000")),
        ("lifecycle_generation", json!("2")),
        ("approver_generation", json!("2")),
        (
            "approver_device_id",
            json!(context.target.x25519_pubkey_hex),
        ),
        ("m0_sha256", json!("a".repeat(64))),
        ("target_approval_fingerprint", json!("a".repeat(64))),
        ("network", json!("same_proved")),
        ("wait_ms", json!("600000")),
        ("name", json!("Not the reviewed name")),
        ("platform", json!("windows")),
        ("action", json!("cancel")),
        ("actor_key_id", json!("other")),
        ("challenge_id", json!("01K00000000000000000000000")),
        ("nonce", json!("A".repeat(43))),
        ("expires_at_ms", json!("1924952700001")),
        ("transcript", json!("wrong line")),
    ] {
        let mut tampered = challenge.clone();
        tampered[field] = different;
        let (reply, _, _) = stub
            .answer(
                200,
                "",
                &tampered.to_string(),
                stub.client
                    .approval_challenge(case.bearer, &approver, &context, DATE_MS),
            )
            .await;
        assert_eq!(
            reply.result.unwrap_err(),
            Failure::InvalidReply,
            "altered {field}"
        );
    }
    context.m0 = b"different bytes";
    let (reply, _, _) = stub
        .answer(
            200,
            "",
            &challenge.to_string(),
            stub.client
                .approval_challenge(case.bearer, &approver, &context, DATE_MS),
        )
        .await;
    assert_eq!(reply.result.unwrap_err(), Failure::InvalidReply);
}

#[tokio::test]
async fn probes_each_feature_by_its_exact_record_header_word() {
    let stub = Stub::new().await;
    let client = RemovalClient::new(&stub.config).unwrap();
    for (headers, add, remove) in [
        (
            "CK-Account-Features: removals-other, add-computer\r\n",
            true,
            true,
        ),
        (
            "CK-Account-Features: add-computer-preview, removals-other\r\n",
            false,
            true,
        ),
        (
            "CK-Account-Features: future\r\nCK-Account-Features: add-computer\r\n",
            true,
            false,
        ),
        ("", false, false),
    ] {
        let (result, head, body) = stub
            .answer(
                200,
                headers,
                "unused record",
                client.supports(TEST_ONLY_BEARER, AccountFeature::AddComputer),
            )
            .await;
        assert_eq!(result.date_ms(), Some(DATE_MS));
        assert_eq!(result.result.unwrap(), add);
        assert_eq!(
            head.lines().next().unwrap(),
            "GET /v1/device/record HTTP/1.1"
        );
        assert_eq!(
            header(&head, "authorization"),
            Some("Bearer synthetic-feature-probe-bearer")
        );
        assert!(body.is_empty());
        let (result, _, _) = stub
            .answer(
                200,
                headers,
                "unused record",
                client.service_support(TEST_ONLY_BEARER),
            )
            .await;
        assert_eq!(result.result.unwrap(), remove);
    }
}

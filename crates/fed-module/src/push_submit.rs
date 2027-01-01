use super::{
    validate_target_x25519_pubkey_hex, HandlerOutcome, PushDeviceReader, StatusCode, Value,
    PUSH_SUBMIT_OPERATION,
};
use base64::{
    alphabet,
    engine::{general_purpose::GeneralPurpose, DecodePaddingMode, GeneralPurposeConfig},
    Engine,
};
use fed_core::time::now_ms;
use subc_protocol::Principal;

const PUSH_SUBMIT_REPLY_LIMIT: usize = 64 * 1024;
/// Versions 2 and 3 allow 2048 plaintext bytes and have the same 57-byte overhead.
const SEALED_PAYLOAD_V2_V3_MAX_BYTES: usize = 2105;
const SEALED_PAYLOAD_KEY_ID_BYTES: usize = 8;
/// The version byte, sender key id and at least one byte after it. Callosum
/// does not check the encapsulated key or ciphertext.
const SEALED_PAYLOAD_V2_V3_MIN_BYTES: usize = 1 + SEALED_PAYLOAD_KEY_ID_BYTES + 1;
const COLLAPSE_ID_MAX_BYTES: usize = 64;
const CONFIRMATION_WAITING: &str = "confirmation_waiting";
const CONFIRMATION_EXPIRY_WINDOW_MS: u64 = 5 * 60 * 1000;
/// The set is closed because the hosted worker, not the producer, writes the
/// alert text. Producers must wait for the worker and phone to support a new
/// kind before sending it. `retraction` and `resolved` are silent.
const PUSH_KINDS: [&str; 8] = [
    "delivery",
    "thread_update",
    "room_mention",
    "retraction",
    "resolved",
    "notice",
    "notice_summary",
    CONFIRMATION_WAITING,
];

fn validate_sealed_payload_len(decoded_len: usize, limit: usize) -> Result<(), String> {
    if decoded_len > limit {
        Err(format!(
            "params.sealed_payload_base64 exceeds {limit} decoded bytes"
        ))
    } else {
        Ok(())
    }
}

const UNKNOWN_SEALED_VERSION: &str = "params.sealed_payload_base64 has unknown version";

fn bad(message: String) -> HandlerOutcome {
    let code = "fed_bad_request".into();
    // A newer Callosum may take the same request, so the sender must be able to
    // tell this refusal from the final ones without reading the sentence.
    if message == UNKNOWN_SEALED_VERSION {
        return HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail: serde_json::json!({"reason": "unknown_version"}),
        };
    }
    HandlerOutcome::Error { code, message }
}

#[cfg(test)]
fn request(body: &[u8]) -> Result<Value, String> {
    let value: Value =
        serde_json::from_slice(body).map_err(|_| "request body must be JSON".to_string())?;
    request_value(&value, now_ms)
}

fn validate_confirmation_expiry(
    expiry: Option<&Value>,
    clock: impl FnOnce() -> u64,
) -> Result<(), String> {
    let raw = expiry
        .and_then(Value::as_str)
        .ok_or("params.expires_at_ms must be a string")?;
    let expiry_ms = raw
        .parse::<u64>()
        .ok()
        .filter(|_| raw.bytes().all(|b| b.is_ascii_digit()))
        .ok_or("params.expires_at_ms must be a decimal Unix timestamp in milliseconds")?;
    let now = clock();
    if expiry_ms <= now {
        return Err("params.expires_at_ms must be in the future".into());
    }
    if expiry_ms - now > CONFIRMATION_EXPIRY_WINDOW_MS {
        return Err("params.expires_at_ms must be at most 5 minutes ahead".into());
    }
    Ok(())
}

/// Whether `name` can name the platform that issued a phone's push token (the
/// route's `environment`). Only the push service knows which issuers exist, and
/// it refuses others with `bad_environment`. A list here would hide the routes of
/// a new platform until every computer is updated.
pub(crate) fn is_token_issuer(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn request_value(value: &Value, clock: impl FnOnce() -> u64) -> Result<Value, String> {
    if value["method"] != PUSH_SUBMIT_OPERATION {
        return Err("method must be callosum.push_submit".into());
    }
    let params = value["params"]
        .as_object()
        .ok_or("params must be an object")?;
    let confirmation_waiting =
        params.get("kind").and_then(Value::as_str) == Some(CONFIRMATION_WAITING);
    let fields = [
        "target_x25519_pubkey_hex",
        "environment",
        "sealed_payload_base64",
        "kind",
        "collapse_id",
        "interruption_level",
    ];
    for key in params.keys() {
        if !(fields.contains(&key.as_str()) || (confirmation_waiting && key == "expires_at_ms")) {
            return Err(format!("params.{key} is unknown"));
        }
    }
    for field in fields {
        if !params.get(field).is_some_and(Value::is_string) {
            return Err(format!("params.{field} must be a string"));
        }
    }
    let string = |key| params[key].as_str().unwrap();
    validate_target_x25519_pubkey_hex(string("target_x25519_pubkey_hex"))?;
    if !is_token_issuer(string("environment")) {
        return Err("params.environment must be 1-32 lowercase letters, digits, '_' or '-'".into());
    }
    let encoded = string("sealed_payload_base64");
    // The worker accepts omitted padding and nonzero trailing bits, as atob does.
    let decoder = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let unpadded = encoded.trim_end_matches('=');
    let padding = encoded.len() - unpadded.len();
    if !matches!(
        (unpadded.len() % 4, padding),
        (0, 0) | (2, 0 | 2) | (3, 0 | 1)
    ) {
        return Err("params.sealed_payload_base64 must be non-empty standard base64".into());
    }
    let decoded = decoder.decode(encoded).map_err(|_| {
        "params.sealed_payload_base64 must be non-empty standard base64".to_string()
    })?;
    if decoded.is_empty() {
        return Err("params.sealed_payload_base64 must be non-empty standard base64".into());
    }
    let version = decoded[0];
    let limit = match version {
        2 | 3 if decoded.len() < SEALED_PAYLOAD_V2_V3_MIN_BYTES => {
            return Err(format!(
                "params.sealed_payload_base64 is too short for version {version}"
            ));
        }
        2 | 3 => SEALED_PAYLOAD_V2_V3_MAX_BYTES,
        _ => return Err(UNKNOWN_SEALED_VERSION.into()),
    };
    validate_sealed_payload_len(decoded.len(), limit)?;
    if !PUSH_KINDS.contains(&string("kind")) {
        return Err("params.kind is unknown".into());
    }
    let collapse = string("collapse_id");
    if collapse.is_empty()
        || collapse.len() > COLLAPSE_ID_MAX_BYTES
        || !collapse.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return Err(format!(
            "params.collapse_id must be 1..{COLLAPSE_ID_MAX_BYTES} printable ASCII bytes"
        ));
    }
    let level = string("interruption_level");
    if !matches!(level, "active" | "time-sensitive")
        || (level == "time-sensitive" && matches!(string("kind"), "retraction" | "resolved"))
    {
        return Err("params.interruption_level is invalid for kind".into());
    }
    if confirmation_waiting {
        validate_confirmation_expiry(params.get("expires_at_ms"), clock)?;
    }
    let mut result = params.clone();
    let target = result.remove("target_x25519_pubkey_hex").unwrap();
    result.insert("x25519_pubkey_hex".into(), target);
    Ok(Value::Object(result))
}

fn outcome(error: &str, retryable: bool) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"ok":false,"error":error,"retryable":retryable}))
        .unwrap()
}
fn non_200(status: u16) -> Vec<u8> {
    let (error, retryable) = match status {
        // The worker rejects bad requests and missing authentication before any platform call.
        400 | 401 => ("rendezvous_refused", false),
        // Server failures can follow a platform call, so they do not prove non-delivery.
        500..=599 => ("rendezvous_indeterminate", true),
        // Undefined statuses establish no delivery outcome, so treat them conservatively.
        _ => ("rendezvous_indeterminate", true),
    };
    serde_json::to_vec(&serde_json::json!({"ok":false,"error":error,"retryable":retryable,"observed_status":status})).unwrap()
}
async fn bounded_reply(mut response: reqwest::Response) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if chunk.len() > PUSH_SUBMIT_REPLY_LIMIT - bytes.len() {
                    // An oversized reply cannot establish whether the platform already sent the push.
                    return outcome("rendezvous_indeterminate", true);
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(None) => return bytes,
            Err(_) => return outcome("rendezvous_indeterminate", true),
        }
    }
}
fn transport(error: &reqwest::Error) -> Vec<u8> {
    // Connection establishment and request construction failures establish that the
    // request was not sent. Other transport errors may occur after sending, so
    // the caller must treat delivery as indeterminate.
    outcome(
        if error.is_connect() || error.is_builder() {
            "rendezvous_unavailable"
        } else {
            "rendezvous_indeterminate"
        },
        true,
    )
}
fn caller_name(caller: Option<&Principal>) -> String {
    match caller {
        Some(Principal::Reserved { module_id }) => format!("reserved:{module_id}"),
        Some(Principal::Direct) => "direct".into(),
        Some(Principal::Unverified) => "unverified".into(),
        None => "unknown".into(),
    }
}

pub(super) fn authorize_caller(
    caller: Option<&Principal>,
    operation: &str,
) -> Result<(), HandlerOutcome> {
    if !matches!(caller, Some(Principal::Reserved { module_id }) if module_id == "prefrontal") {
        Err(HandlerOutcome::Error {
            code: "fed_not_authorized".into(),
            message: format!("{operation} refuses caller {}", caller_name(caller)),
        })
    } else {
        Ok(())
    }
}
#[cfg(test)]
pub(super) async fn handle(
    reader: Option<&PushDeviceReader>,
    caller: Option<&Principal>,
    body: &[u8],
) -> HandlerOutcome {
    match serde_json::from_slice::<Value>(body) {
        Ok(value) => handle_value(reader, caller, &value).await,
        Err(_) => bad("request body must be JSON".into()),
    }
}

pub(super) async fn handle_value(
    reader: Option<&PushDeviceReader>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    // The caller is checked before the params are parsed, so a caller that may
    // not submit learns nothing about which of its params would be accepted.
    let result = match authorize_caller(caller, PUSH_SUBMIT_OPERATION) {
        Err(refusal) => refusal,
        Ok(()) => match request_value(value, now_ms) {
            Err(error) => bad(error),
            Ok(request) => submit(reader, &request).await,
        },
    };
    let code = match &result {
        HandlerOutcome::Response(bytes) => serde_json::from_slice::<Value>(bytes)
            .ok()
            .map(|v| {
                v["error"]
                    .as_str()
                    .unwrap_or(if v["ok"] == true {
                        "ok"
                    } else {
                        "invalid_outcome"
                    })
                    .to_string()
            })
            .unwrap_or("invalid_outcome".into()),
        HandlerOutcome::Error { code, .. } | HandlerOutcome::ErrorWithDetail { code, .. } => {
            code.clone()
        }
        _ => "internal".into(),
    };
    let kind = value["params"]["kind"]
        .as_str()
        .filter(|kind| PUSH_KINDS.contains(kind))
        .unwrap_or("unknown");
    tracing::info!(target: "callosum", kind, outcome = code, sealed_version = sealed_version(value), target_fingerprint = target_fingerprint(value), "push submit");
    result
}

/// The first byte of the sealed payload, for logs: 3 for one that a recording of
/// today's traffic can't open later. 0 if the request carries no payload.
fn sealed_version(value: &Value) -> u8 {
    value["params"]["sealed_payload_base64"]
        .as_str()
        .and_then(|encoded| {
            let start = encoded.get(..4)?;
            base64::engine::general_purpose::STANDARD.decode(start).ok()
        })
        .map_or(0, |start| start[0])
}

/// The first 8 hex digits of the SHA-256 of the target key, for logs, or
/// `unknown` when the request does not carry a valid key. Logs name the
/// target this way so they never carry the key itself.
fn target_fingerprint(value: &Value) -> String {
    use sha2::Digest;
    let target = value["params"]["target_x25519_pubkey_hex"]
        .as_str()
        .unwrap_or("");
    if validate_target_x25519_pubkey_hex(target).is_ok() {
        hex::encode(sha2::Sha256::digest(hex::decode(target).unwrap()))[..8].to_string()
    } else {
        "unknown".into()
    }
}

impl PushDeviceReader {
    pub(super) async fn send_with_renewal_check(
        &self,
        bearer: &str,
        renew_on_rejection: bool,
        request: impl Fn() -> reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, reqwest::Error> {
        let response = request().bearer_auth(bearer).send().await?;
        // A 401 is sent before the worker delivers the push. Unlike a timeout
        // or server error, it is safe to follow with one send using a new bearer.
        if response.status() == StatusCode::UNAUTHORIZED {
            let renewal = self.renewal.as_ref().filter(|_| renew_on_rejection);
            if let Some(renewal) = renewal {
                let _ = renewal.check_for_approval_after_rejection(bearer).await;
            }
            if let Ok(current) = self.credential().await {
                let same_account = cortexkit_fed_client::enrollment::enrollment_account(bearer)
                    .is_ok_and(|account| {
                        cortexkit_fed_client::enrollment::enrollment_account(&current.device_token)
                            .is_ok_and(|current| current == account)
                    });
                if current.device_token != bearer && (renewal.is_none() || same_account) {
                    drop(response);
                    return request().bearer_auth(current.device_token).send().await;
                }
            }
        }
        Ok(response)
    }
}

/// Send a validated request to the rendezvous worker.
async fn submit(reader: Option<&PushDeviceReader>, request: &Value) -> HandlerOutcome {
    let Some(reader) = reader else {
        return unavailable();
    };
    match reader.credential().await {
        Err(_) => unavailable(),
        Ok(credential) => {
            let url = reader.base_url.join("/v1/push/submit").unwrap();
            let bytes = match reader
                .send_with_renewal_check(&credential.device_token, true, || {
                    reader.client.post(url.clone()).json(request)
                })
                .await
            {
                Err(error) => transport(&error),
                Ok(response) if response.status() != StatusCode::OK => {
                    non_200(response.status().as_u16())
                }
                Ok(response) => bounded_reply(response).await,
            };
            HandlerOutcome::Response(bytes)
        }
    }
}
fn unavailable() -> HandlerOutcome {
    HandlerOutcome::Error {
        code: "fed_target_unavailable".into(),
        message: "could not read push device state".into(),
    }
}

#[cfg(test)]
#[path = "push_submit_caller_order_tests.rs"]
mod caller_order_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{
        push_device_stub, read_push_fixture_request, response_value, temp_dir,
        test_push_device_reader,
    };
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;
    use std::time::Duration;

    fn params() -> Value {
        json!({"target_x25519_pubkey_hex":"ab".repeat(32),"environment":"sandbox","sealed_payload_base64":STANDARD.encode([2; 10]),"kind":"delivery","collapse_id":"thread:1","interruption_level":"active"})
    }
    fn body(params: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({"method":PUSH_SUBMIT_OPERATION,"params":params})).unwrap()
    }
    fn caller() -> Principal {
        Principal::Reserved {
            module_id: "prefrontal".into(),
        }
    }

    #[tokio::test]
    async fn a_push_rejected_before_delivery_renews_and_sends_the_same_request_once() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        use std::sync::Arc;
        use tokio::io::AsyncWriteExt;

        let root = temp_dir("push-renew-401");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/v1/ws", listener.local_addr().unwrap());
        let mut reader = test_push_device_reader(&url, &root);
        let key = reader.secrets.keypair().public().to_hex();
        let token = |expiry: &str| {
            let claims = json!({
                "account_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "x25519_pubkey_hex": key,
                "token_id": "01ARZ3NDEKTSV4RRFFQ69G5FAW", "token_version": "1", "expires_at_ms": expiry,
            });
            format!(
                "{}.test-signature",
                URL_SAFE_NO_PAD.encode(claims.to_string())
            )
        };
        let before = token("1900000000000");
        let after = token("2000000000000");
        let mut credential = reader.credential().await.unwrap();
        credential.device_token.clone_from(&before);
        reader.secrets.replace_for_test(credential).unwrap();
        reader.renewal = Some(Arc::new(fed_module::rdv_renew::production(
            reader.secrets.clone(),
            &url,
        )));
        let cloud = tokio::spawn(async move {
            let mut first_body = None;
            for (endpoint, bearer, status, reply) in [
                ("/v1/push/submit", &before, "401 Unauthorized", Value::Null),
                (
                    "/v1/device/token/renew/challenge",
                    &before,
                    "200 OK",
                    json!({"challenge_id": "01ARZ3NDEKTSV4RRFFQ69G5FAX", "nonce": URL_SAFE_NO_PAD.encode([0; 32]), "expires_at_ms": "1900000300000"}),
                ),
                (
                    "/v1/device/token/renew",
                    &before,
                    "200 OK",
                    json!({"device_token": &after, "token_expires_at_ms": "2000000000000"}),
                ),
                ("/v1/push/submit", &after, "200 OK", json!({"ok": true})),
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (headers, body) = read_push_fixture_request(&mut stream).await;
                assert!(
                    headers.starts_with(&format!("POST {endpoint} ")),
                    "wrong request path"
                );
                assert!(
                    headers
                        .lines()
                        .any(|line| line.split_once(": ").is_some_and(|(name, value)| {
                            name.eq_ignore_ascii_case("authorization")
                                && value.strip_prefix("Bearer ") == Some(bearer.as_str())
                        })),
                    "wrong bearer"
                );
                if endpoint == "/v1/push/submit" {
                    if let Some(first) = &first_body {
                        assert_eq!(first, &body);
                    } else {
                        first_body = Some(body);
                    }
                }
                let reply = reply.to_string();
                stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).as_bytes()).await.unwrap();
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(50), listener.accept())
                    .await
                    .is_err()
            );
        });
        let request = json!({"method":PUSH_SUBMIT_OPERATION,"params":{
            "target_x25519_pubkey_hex":"ab".repeat(32),"environment":"sandbox",
            "sealed_payload_base64":"AgICAgICAgICAg==","kind":"delivery",
            "collapse_id":"renewal-test","interruption_level":"active"
        }});
        let caller = subc_protocol::Principal::Reserved {
            module_id: "prefrontal".into(),
        };
        let guard = Duration::from_secs(30);
        let reply =
            tokio::time::timeout(guard, handle_value(Some(&reader), Some(&caller), &request))
                .await
                .unwrap();
        assert_eq!(response_value(reply), json!({"ok": true}));
        tokio::time::timeout(guard, cloud).await.unwrap().unwrap();
        std::fs::remove_dir_all(root).ok();
    }

    const CONFIRMATION_NOW_MS: u64 = 1_800_000_000_456;
    const CONFIRMATION_EXPIRES_AT_MS: u64 = 1_800_000_290_456;
    // Keep the published v3.2 vectors unchanged when adding a kind.
    const V3_2_KINDS: [&str; 7] = [
        "delivery",
        "thread_update",
        "room_mention",
        "retraction",
        "resolved",
        "notice",
        "notice_summary",
    ];

    fn confirmation_params(expiry: Option<Value>) -> Value {
        let mut p = params();
        p["kind"] = json!("confirmation_waiting");
        p["collapse_id"] = json!("confirmation:7640d2f6389a");
        if let Some(expiry) = expiry {
            p["expires_at_ms"] = expiry;
        }
        p
    }

    fn confirmation_request(expiry: Option<Value>) -> Result<Value, String> {
        let value = json!({"method":PUSH_SUBMIT_OPERATION,"params":confirmation_params(expiry)});
        request_value(&value, || CONFIRMATION_NOW_MS)
    }

    #[test]
    fn push_submit_confirmation_expiry_accepts_future_through_five_minutes() {
        for offset in [1, 300_000] {
            let expiry = json!((CONFIRMATION_NOW_MS + offset).to_string());
            assert_eq!(
                confirmation_request(Some(expiry.clone())).unwrap()["expires_at_ms"],
                expiry,
                "offset {offset} ms"
            );
        }
    }

    #[test]
    fn push_submit_confirmation_expiry_refuses_now_or_past() {
        for expiry in [CONFIRMATION_NOW_MS, CONFIRMATION_NOW_MS - 1] {
            assert_eq!(
                confirmation_request(Some(json!(expiry.to_string()))).unwrap_err(),
                "params.expires_at_ms must be in the future",
                "expiry {expiry}"
            );
        }
    }

    #[test]
    fn push_submit_confirmation_expiry_refuses_over_five_minutes() {
        assert_eq!(
            confirmation_request(Some(json!((CONFIRMATION_NOW_MS + 300_001).to_string())))
                .unwrap_err(),
            "params.expires_at_ms must be at most 5 minutes ahead"
        );
    }

    #[test]
    fn push_submit_confirmation_expiry_requires_decimal_string() {
        for expiry in [
            None,
            Some(Value::Null),
            Some(json!(CONFIRMATION_EXPIRES_AT_MS)),
        ] {
            assert_eq!(
                confirmation_request(expiry).unwrap_err(),
                "params.expires_at_ms must be a string"
            );
        }
        for expiry in [
            "".into(),
            format!("+{CONFIRMATION_EXPIRES_AT_MS}"),
            format!("-{CONFIRMATION_EXPIRES_AT_MS}"),
            format!(" {CONFIRMATION_EXPIRES_AT_MS}"),
            format!("{CONFIRMATION_EXPIRES_AT_MS}.0"),
            "1e12".into(),
            "١٨٠٠٠٠٠٢٩٠٤٥٦".into(),
            "18446744073709551616".into(),
        ] {
            assert_eq!(
                confirmation_request(Some(json!(expiry))).unwrap_err(),
                "params.expires_at_ms must be a decimal Unix timestamp in milliseconds",
                "expiry {expiry:?}"
            );
        }
    }

    #[test]
    fn push_submit_confirmation_expiry_is_unknown_for_every_other_kind() {
        for kind in V3_2_KINDS {
            for expiry in [Value::Null, json!(CONFIRMATION_EXPIRES_AT_MS.to_string())] {
                let mut p = confirmation_params(Some(expiry));
                p["kind"] = json!(kind);
                assert_eq!(
                    request(&body(p)).unwrap_err(),
                    "params.expires_at_ms is unknown",
                    "kind {kind}"
                );
            }
        }
    }

    #[test]
    fn push_submit_confirmation_refuses_unsealed_content() {
        for field in ["title", "body", "computer_name", "request_ref"] {
            let mut p = confirmation_params(Some(json!(CONFIRMATION_EXPIRES_AT_MS.to_string())));
            p[field] = json!("producer content");
            let value = json!({"method":PUSH_SUBMIT_OPERATION,"params":p});
            assert_eq!(
                request_value(&value, || CONFIRMATION_NOW_MS).unwrap_err(),
                format!("params.{field} is unknown")
            );
        }
    }

    #[test]
    fn push_submit_confirmation_accepts_existing_silent_withdrawals_after_expiry() {
        for kind in ["resolved", "retraction"] {
            let mut p = confirmation_params(None);
            p["kind"] = json!(kind);
            let value = json!({"method":PUSH_SUBMIT_OPERATION,"params":p});
            let sent = request_value(&value, || CONFIRMATION_EXPIRES_AT_MS + 1).unwrap();
            assert_eq!(sent["collapse_id"], "confirmation:7640d2f6389a");
            assert_eq!(sent["kind"], kind);
            assert_eq!(sent["interruption_level"], "active");
            assert_eq!(sent.as_object().unwrap().len(), 6);
            assert!(sent.get("expires_at_ms").is_none());
        }
    }

    #[tokio::test]
    async fn push_submit_confirmation_forwards_exact_body_without_producer_text() {
        let expiry = (now_ms() + 120_000).to_string();
        let p = confirmation_params(Some(json!(expiry)));
        let root = temp_dir("submit-confirmation");
        let (url, task) = push_device_stub("200 OK", br#"{"ok":true}"#.to_vec()).await;
        let reader = test_push_device_reader(&url, &root);
        assert_eq!(
            response_value(handle(Some(&reader), Some(&caller()), &body(p)).await),
            json!({"ok":true})
        );
        let wire = String::from_utf8(
            tokio::time::timeout(Duration::from_secs(30), task)
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(wire.starts_with("POST /v1/push/submit HTTP/1.1\r\n"));
        let sent: Value = serde_json::from_str(wire.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(
            sent,
            json!({
                "x25519_pubkey_hex": "ab".repeat(32),
                "environment": "sandbox",
                "sealed_payload_base64": "AgICAgICAgICAg==",
                "kind": "confirmation_waiting",
                "collapse_id": "confirmation:7640d2f6389a",
                "interruption_level": "active",
                "expires_at_ms": expiry,
            })
        );
        drop(reader);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn push_submit_confirmation_bad_expiry_never_reaches_network() {
        let root = temp_dir("submit-confirmation-refusals");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reader = test_push_device_reader(
            &format!("ws://{}/v1/ws", listener.local_addr().unwrap()),
            &root,
        );
        for (expiry, message) in [
            (None, "params.expires_at_ms must be a string"),
            (
                Some(json!("1")),
                "params.expires_at_ms must be in the future",
            ),
            (
                Some(json!(u64::MAX.to_string())),
                "params.expires_at_ms must be at most 5 minutes ahead",
            ),
        ] {
            let op_body = body(confirmation_params(expiry));
            let principal = caller();
            let refusal = tokio::select! {
                result = handle(Some(&reader), Some(&principal), &op_body) => result,
                _ = listener.accept() => panic!("bad expiry must be refused before network"),
            };
            match refusal {
                HandlerOutcome::Error {
                    code,
                    message: actual,
                } => {
                    assert_eq!(code, "fed_bad_request");
                    assert_eq!(actual, message);
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        drop(reader);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn any_well_formed_token_issuer_reaches_the_push_service() {
        for issuer in ["sandbox", "production", "fcm", "web_push-2"] {
            let mut params = params();
            params["environment"] = json!(issuer);
            let request = json!({"method": PUSH_SUBMIT_OPERATION, "params": params});
            assert!(request_value(&request, || 0).is_ok(), "{issuer}");
        }
        for name in ["", "FCM", "web push", &"x".repeat(33)] {
            assert!(!is_token_issuer(name), "{name:?}");
        }
    }

    /// A sender uses the same operation for an Android phone, and the push
    /// service receives exactly what its own samples expect.
    #[test]
    fn android_samples_pass_through_unchanged() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/push-fcm-v1/messages.json");
        let cases: Vec<Value> =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let mut checked = 0;
        for case in &cases {
            // The service's own notices have no submit request.
            let Some(submit) = case.get("submit") else {
                continue;
            };
            let mut params = submit.as_object().unwrap().clone();
            let target = params.remove("x25519_pubkey_hex").unwrap();
            params.insert("target_x25519_pubkey_hex".into(), target);
            let now = case["now_ms"].as_str().unwrap().parse().unwrap();
            let request = json!({"method": PUSH_SUBMIT_OPERATION, "params": params});
            assert_eq!(
                request_value(&request, || now).as_ref(),
                Ok(submit),
                "{}",
                case["name"]
            );
            checked += 1;
        }
        assert_eq!(checked, 12);
    }

    fn invalid() -> Vec<Value> {
        let cases = vec![
            ("target_x25519_pubkey_hex", json!("AB".repeat(32))),
            ("target_x25519_pubkey_hex", json!("ab")),
            ("environment", json!("Production")),
            ("sealed_payload_base64", json!("")),
            ("sealed_payload_base64", json!("AgICAgICAgICAg=")),
            ("sealed_payload_base64", json!("AgICAgICAgIC-_")),
            ("sealed_payload_base64", json!("Ag==")),
            (
                "sealed_payload_base64",
                json!(STANDARD.encode(vec![2; 2106])),
            ),
            ("kind", json!("other")),
            ("collapse_id", json!("")),
            ("collapse_id", json!("x".repeat(65))),
            ("collapse_id", json!("\n")),
            ("collapse_id", json!("é")),
            ("interruption_level", json!("passive")),
        ];
        let mut all: Vec<_> = cases
            .into_iter()
            .map(|(key, value)| {
                let mut p = params();
                p[key] = value;
                p
            })
            .collect();
        for kind in ["retraction", "resolved"] {
            let mut p = params();
            p["kind"] = json!(kind);
            p["interruption_level"] = json!("time-sensitive");
            all.push(p);
        }
        for key in params().as_object().unwrap().keys() {
            let mut p = params();
            p.as_object_mut().unwrap().remove(key);
            all.push(p);
            let mut p = params();
            p[key] = Value::Null;
            all.push(p);
        }
        let mut p = params();
        p["title"] = json!("forbidden");
        all.push(p);
        all
    }
    #[test]
    fn push_submit_exact_validation_boundaries() {
        let mut p = params();
        p["collapse_id"] = json!("x".repeat(64));
        p["sealed_payload_base64"] = json!(STANDARD.encode(vec![2; 2105]));
        assert!(request(&body(p)).is_ok());
        for encoded in [
            "AgICAgICAgICAg",
            "AgICAgICAgICAg==",
            "AgICAgICAgICAh==",
            "AgICAgICAgICAgI",
            "AgICAgICAgICAgI=",
        ] {
            let mut p = params();
            p["sealed_payload_base64"] = json!(encoded);
            assert!(request(&body(p)).is_ok(), "{encoded}");
        }
        for p in invalid() {
            assert!(request(&body(p.clone())).is_err(), "accepted {p}");
        }
    }

    #[test]
    fn the_log_names_the_version_of_a_sealed_payload() {
        for version in [2, 3] {
            let params = sealed_params(&[version; 200]);
            assert_eq!(sealed_version(&json!({"params": params})), version);
        }
        for params in [
            json!({}),
            json!({"sealed_payload_base64": "Ag"}),
            json!({"sealed_payload_base64": "é!!!"}),
        ] {
            assert_eq!(sealed_version(&json!({"params": params})), 0);
        }
    }

    /// Params carrying `payload` as the sealed frame, all other fields valid.
    fn sealed_params(payload: &[u8]) -> Value {
        let mut p = params();
        p["sealed_payload_base64"] = json!(STANDARD.encode(payload));
        p
    }
    /// Retired v1 sizes and v2 boundaries from the published sealed-version vectors.
    fn sealed_v1_v2_cases() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("v1_refused_one_byte", vec![1; 1]),
            ("v1_refused_below_cap", vec![1; 2096]),
            ("v1_refused_at_cap", vec![1; 2097]),
            ("v1_refused_over_cap", vec![1; 2098]),
            ("v2_accepted_at_cap", vec![2; 2105]),
            ("v2_refused_over_cap", vec![2; 2106]),
            ("v2_accepted_at_minimum", vec![2; 10]),
            ("v2_refused_too_short", vec![2; 9]),
        ]
    }

    fn sealed_v3_cases() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("v3_accepted_at_cap", vec![3; 2105]),
            ("v3_refused_over_cap", vec![3; 2106]),
            ("v3_accepted_at_minimum", vec![3; 10]),
            ("v3_refused_too_short", vec![3; 9]),
            ("version_4_refused", vec![4; 10]),
        ]
    }
    #[tokio::test]
    async fn push_submit_sealed_v1_at_old_cap_is_refused_before_network() {
        let root = temp_dir("submit-v1-refused");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reader = test_push_device_reader(
            &format!("ws://{}/v1/ws", listener.local_addr().unwrap()),
            &root,
        );
        for len in [2097, 1, 2096, 2098] {
            let op_body = body(sealed_params(&vec![1; len]));
            let principal = caller();
            let refusal = tokio::select! {
                result = handle(Some(&reader), Some(&principal), &op_body) => result,
                _ = listener.accept() => panic!("v1 length {len} must be refused before network"),
            };
            assert_unknown_version(refusal);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        drop(reader);
        std::fs::remove_dir_all(root).ok();
    }
    // The caps below are the literal numbers from docs/push-wire.md, not the
    // constants, so changing a constant alone fails these tests.
    #[test]
    fn push_submit_sealed_v2_cap_boundaries() {
        for len in [2104, 2105] {
            assert!(
                request(&body(sealed_params(&vec![2; len]))).is_ok(),
                "v2 sealed payload cap is 2105 decoded bytes: {len} must be accepted"
            );
        }
        assert_eq!(
            request(&body(sealed_params(&[2; 2106]))).err().as_deref(),
            Some("params.sealed_payload_base64 exceeds 2105 decoded bytes"),
            "v2 sealed payload cap is 2105 decoded bytes: 2106 must be refused"
        );
    }
    #[test]
    fn push_submit_sealed_v2_minimum_length_boundaries() {
        // A v2 frame needs the version byte, the 8-byte sender key id and at
        // least one more byte.
        for len in [1, 8, 9] {
            assert_eq!(
                request(&body(sealed_params(&vec![2; len])))
                    .err()
                    .as_deref(),
                Some("params.sealed_payload_base64 is too short for version 2"),
                "v2 sealed payload minimum is 10 decoded bytes: {len} must be refused"
            );
        }
        for len in [10, 11] {
            assert!(
                request(&body(sealed_params(&vec![2; len]))).is_ok(),
                "v2 sealed payload minimum is 10 decoded bytes: {len} must be accepted"
            );
        }
    }

    #[test]
    fn push_submit_sealed_v3_size_boundaries() {
        for len in [10, 11, 2104, 2105] {
            assert!(
                request(&body(sealed_params(&vec![3; len]))).is_ok(),
                "v3 length {len}"
            );
        }
        for len in [1, 8, 9] {
            assert_eq!(
                request(&body(sealed_params(&vec![3; len]))).unwrap_err(),
                "params.sealed_payload_base64 is too short for version 3",
                "v3 length {len}"
            );
        }
        assert_eq!(
            request(&body(sealed_params(&[3; 2106]))).unwrap_err(),
            "params.sealed_payload_base64 exceeds 2105 decoded bytes"
        );
    }

    #[tokio::test]
    async fn push_submit_sealed_v3_goes_out_unchanged() {
        let root = temp_dir("submit-v3-unchanged");
        let (url, task) = push_device_stub("200 OK", br#"{"ok":true}"#.to_vec()).await;
        let reader = test_push_device_reader(&url, &root);
        let mut frame = vec![3; 2105];
        frame[1..9].copy_from_slice(b"sender-3");
        let padded = STANDARD.encode(frame);
        // The unpadded form is valid and must not be re-encoded on the way out.
        let encoded = padded.trim_end_matches('=');
        let mut p = params();
        p["sealed_payload_base64"] = json!(encoded);
        assert_eq!(
            response_value(handle(Some(&reader), Some(&caller()), &body(p)).await),
            json!({"ok":true})
        );
        let wire = String::from_utf8(
            tokio::time::timeout(Duration::from_secs(30), task)
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(wire.starts_with("POST /v1/push/submit HTTP/1.1\r\n"));
        let sent: Value = serde_json::from_str(wire.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(sent["sealed_payload_base64"], encoded);
        drop(reader);
        std::fs::remove_dir_all(root).ok();
    }

    /// The one refusal that a newer Callosum may not give, so it has a reason of
    /// its own.
    fn assert_unknown_version(outcome: HandlerOutcome) {
        let HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } = outcome
        else {
            panic!("an unknown version must be refused with a reason: {outcome:?}");
        };
        assert_eq!(code, "fed_bad_request");
        assert_eq!(message, "params.sealed_payload_base64 has unknown version");
        assert_eq!(detail, json!({"reason": "unknown_version"}));
    }

    #[test]
    fn push_submit_sealed_unknown_versions_are_refused() {
        for version in [0, 4, 255] {
            assert_eq!(
                request(&body(sealed_params(&[version; 10])))
                    .err()
                    .as_deref(),
                Some("params.sealed_payload_base64 has unknown version"),
                "only sealed payload versions 2 and 3 are accepted: version {version} must be refused"
            );
        }
    }

    #[test]
    fn sealed_payload_limit_diagnostic_tracks_the_enforced_limit() {
        let low_limit = 4;
        assert!(validate_sealed_payload_len(low_limit, low_limit).is_ok());
        assert_eq!(
            validate_sealed_payload_len(low_limit + 1, low_limit).unwrap_err(),
            format!("params.sealed_payload_base64 exceeds {low_limit} decoded bytes")
        );
    }
    #[tokio::test]
    async fn push_submit_all_refusals_make_zero_network_requests() {
        let root = temp_dir("submit-refusals");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reader = test_push_device_reader(
            &format!("ws://{}/v1/ws", listener.local_addr().unwrap()),
            &root,
        );
        let sealed_refusals = sealed_v1_v2_cases()
            .into_iter()
            .chain(sealed_v3_cases())
            .map(|(_, payload)| sealed_params(&payload))
            .filter(|p| request(&body(p.clone())).is_err());
        for p in invalid().into_iter().chain(sealed_refusals) {
            match handle(Some(&reader), Some(&caller()), &body(p)).await {
                HandlerOutcome::Error { code, message }
                | HandlerOutcome::ErrorWithDetail { code, message, .. } => {
                    assert_eq!(code, "fed_bad_request");
                    assert!(message.contains("params."));
                }
                other => panic!("{other:?}"),
            }
        }
        let unknown = body(sealed_params(&[4; 10]));
        assert_unknown_version(handle(Some(&reader), Some(&caller()), &unknown).await);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        drop(reader);
        std::fs::remove_dir_all(root).ok();
    }
    #[tokio::test]
    async fn push_submit_caller_restriction_before_network() {
        let root = temp_dir("submit-callers");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reader = test_push_device_reader(
            &format!("ws://{}/v1/ws", listener.local_addr().unwrap()),
            &root,
        );
        for principal in [
            None,
            Some(Principal::Direct),
            Some(Principal::Unverified),
            Some(Principal::Reserved {
                module_id: "other".into(),
            }),
        ] {
            match handle(Some(&reader), principal.as_ref(), &body(params())).await {
                HandlerOutcome::Error { code, message } => {
                    assert_eq!(code, "fed_not_authorized");
                    assert!(message.contains(&caller_name(principal.as_ref())));
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        drop(reader);
        std::fs::remove_dir_all(root).ok();
    }
    #[tokio::test]
    async fn push_submit_worker_outcomes_and_exact_six_key_body() {
        let replies: Vec<Value> = serde_json::from_str(include_str!(
            "../../../test-vectors/push-submit/worker-replies.json"
        ))
        .unwrap();
        assert_eq!(replies.len(), 15);
        assert_eq!(
            replies.iter().filter(|r| r["http_status"] == 200).count(),
            13
        );
        for reply in replies {
            let name = reply["name"].as_str().unwrap();
            let root = temp_dir(&format!("submit-reply-{name}"));
            let status = reply["http_status"].as_u64().unwrap();
            let expected = reply["body"].as_str().unwrap().as_bytes();
            let (url, task) = push_device_stub(&format!("{status} Stub"), expected.to_vec()).await;
            let reader = test_push_device_reader(&url, &root);
            match handle(Some(&reader), Some(&caller()), &body(params())).await {
                HandlerOutcome::Response(bytes) => match status {
                    200 => assert_eq!(bytes, expected, "{name}"),
                    400 | 401 => assert_eq!(
                        serde_json::from_slice::<Value>(&bytes).unwrap(),
                        json!({"ok":false,"error":"rendezvous_refused","retryable":false,"observed_status":status}),
                        "{name}"
                    ),
                    _ => panic!("unexpected worker status in {name}: {status}"),
                },
                other => panic!("{other:?}"),
            }
            let wire = String::from_utf8(task.await.unwrap()).unwrap();
            assert!(wire.starts_with("POST /v1/push/submit HTTP/1.1\r\n"));
            assert!(wire.contains("authorization: Bearer test-device-bearer"));
            let sent: Value = serde_json::from_str(wire.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(sent, request(&body(params())).unwrap());
            assert_eq!(sent.as_object().unwrap().len(), 6);
            assert!(sent.get("title").is_none() && sent.get("body").is_none());
            drop(reader);
            std::fs::remove_dir_all(root).ok();
        }
    }
    #[tokio::test]
    async fn push_submit_connect_and_non_200_mapping() {
        let root = temp_dir("submit-mapping");
        // The port is taken but nobody listens on it, so the connection is refused. A port that
        // was let go could be given to another test's server meanwhile.
        let silent = tokio::net::TcpSocket::new_v4().unwrap();
        silent.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let url = format!("ws://{}/v1/ws", silent.local_addr().unwrap());
        let reader = test_push_device_reader(&url, &root);
        assert_eq!(
            response_value(handle(Some(&reader), Some(&caller()), &body(params())).await),
            json!({"ok":false,"error":"rendezvous_unavailable","retryable":true})
        );
        drop(silent);
        drop(reader);
        let (url, task) = push_device_stub("400 Bad Request", b"{}".to_vec()).await;
        let reader = test_push_device_reader(&url, &root);
        assert_eq!(
            response_value(handle(Some(&reader), Some(&caller()), &body(params())).await),
            json!({"ok":false,"error":"rendezvous_refused","retryable":false,"observed_status":400})
        );
        task.await.unwrap();
        for reader in [
            None,
            Some(
                PushDeviceReader::from_control_url(
                    &url,
                    crate::tests::test_secret_source(&root.join("absent")),
                )
                .unwrap(),
            ),
        ] {
            assert!(
                matches!(handle(reader.as_ref(),Some(&caller()),&body(params())).await,HandlerOutcome::Error { code,.. } if code=="fed_target_unavailable")
            );
        }
        drop(reader);
        std::fs::remove_dir_all(root).ok();
    }
    #[tokio::test]
    async fn push_submit_any_other_status_is_indeterminate() {
        for status in [201, 302, 403, 429, 500, 599] {
            let root = temp_dir(&format!("submit-status-{status}"));
            let (url, task) = push_device_stub(&format!("{status} Stub"), b"{}".to_vec()).await;
            let reader = test_push_device_reader(&url, &root);
            assert_eq!(
                response_value(handle(Some(&reader), Some(&caller()), &body(params())).await),
                json!({"ok":false,"error":"rendezvous_indeterminate","retryable":true,"observed_status":status}),
                "HTTP {status} does not prove what happened to the message"
            );
            task.await.unwrap();
            drop(reader);
            std::fs::remove_dir_all(root).ok();
        }
    }
    /// A redirect is the original endpoint's answer, and that endpoint may
    /// already have dispatched the push. Following it would hide that: here the
    /// redirect target refuses the connection, which on its own reads as "never
    /// sent". The submission must report the original status as indeterminate.
    #[tokio::test]
    async fn push_submit_redirect_is_indeterminate_and_not_followed() {
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let elsewhere = format!("http://{}/v1/push/submit", closed.local_addr().unwrap());
        drop(closed);
        for status in [307, 308] {
            let root = temp_dir(&format!("submit-redirect-{status}"));
            let (url, task) = push_device_stub(
                &format!("{status} Redirect\r\nLocation: {elsewhere}"),
                b"{}".to_vec(),
            )
            .await;
            let reader = test_push_device_reader(&url, &root);
            assert_eq!(
                response_value(handle(Some(&reader), Some(&caller()), &body(params())).await),
                json!({"ok":false,"error":"rendezvous_indeterminate","retryable":true,"observed_status":status}),
                "HTTP {status} must not be followed"
            );
            task.await.unwrap();
            drop(reader);
            std::fs::remove_dir_all(root).ok();
        }
    }
    async fn chunked_reply_stub(reply: &[u8]) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut response =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for chunk in reply.chunks(4096) {
            response.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            response.extend_from_slice(chunk);
            response.extend_from_slice(b"\r\n");
        }
        response.extend_from_slice(b"0\r\n\r\n");
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            let request_len = loop {
                let read = stream.read(&mut buffer).await.unwrap();
                assert!(read > 0);
                request.extend_from_slice(&buffer[..read]);
                if let Some(header_end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    let header_end = header_end + 4;
                    let headers = String::from_utf8_lossy(&request[..header_end]);
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length: ")
                                .map(|v| v.parse::<usize>().unwrap())
                        })
                        .unwrap();
                    break header_end + length;
                }
            };
            while request.len() < request_len {
                let read = stream.read(&mut buffer).await.unwrap();
                assert!(read > 0);
                request.extend_from_slice(&buffer[..read]);
            }
            // The client may close early when the streamed reply exceeds its cap.
            if let Err(error) = stream.write_all(&response).await {
                assert!(matches!(
                    error.kind(),
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                ));
            }
        });
        (format!("ws://{address}/v1/ws"), task)
    }
    #[tokio::test]
    async fn push_submit_chunked_reply_over_cap_is_indeterminate() {
        let root = temp_dir("submit-oversized-reply");
        // Uses the literal 64 KiB from docs/push-wire.md, not the constant, so changing the constant alone fails this test.
        let mut reply = b"{\"ok\":true}".to_vec();
        reply.resize(64 * 1024 + 1, b' ');
        let (url, task) = chunked_reply_stub(&reply).await;
        let reader = test_push_device_reader(&url, &root);
        assert_eq!(
            response_value(handle(Some(&reader), Some(&caller()), &body(params())).await),
            json!({"ok":false,"error":"rendezvous_indeterminate","retryable":true}),
            "an oversized streamed reply does not prove non-delivery"
        );
        task.await.unwrap();
        drop(reader);
        std::fs::remove_dir_all(root).ok();
    }
    #[tokio::test]
    async fn push_submit_reply_spacing_and_cap_boundary_are_byte_identical() {
        for size in [0, 64 * 1024] {
            let root = temp_dir(&format!("submit-spaced-reply-{size}"));
            let mut reply = b"{ \"retryable\" : false,  \"ok\" : true }\n".to_vec();
            if size > 0 {
                reply.resize(size, b' ');
            }
            let (url, task) = chunked_reply_stub(&reply).await;
            let reader = test_push_device_reader(&url, &root);
            match handle(Some(&reader), Some(&caller()), &body(params())).await {
                HandlerOutcome::Response(bytes) => assert_eq!(bytes, reply),
                other => panic!("{other:?}"),
            }
            task.await.unwrap();
            drop(reader);
            std::fs::remove_dir_all(root).ok();
        }
    }
    /// The service here would take more requests on each connection, and the
    /// second push must not count on the first one's still being alive.
    #[tokio::test]
    async fn every_push_goes_out_on_a_connection_of_its_own() {
        use tokio::io::AsyncWriteExt;
        let root = temp_dir("submit-connections");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reader = test_push_device_reader(
            &format!("ws://{}/v1/ws", listener.local_addr().unwrap()),
            &root,
        );
        let service = tokio::spawn(async move {
            let mut open = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                read_push_fixture_request(&mut stream).await;
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
                    )
                    .await
                    .unwrap();
                open.push(stream);
            }
        });
        for _ in 0..2 {
            handle(Some(&reader), Some(&caller()), &body(params())).await;
        }
        tokio::time::timeout(Duration::from_secs(30), service)
            .await
            .expect("the second push went out on the first one's connection")
            .unwrap();
        drop(reader);
        std::fs::remove_dir_all(root).ok();
    }
    #[tokio::test]
    async fn push_submit_post_send_timeout_is_indeterminate() {
        use tokio::io::AsyncReadExt;
        let root = temp_dir("submit-timeout");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut reader = test_push_device_reader(
            &format!("ws://{}/v1/ws", listener.local_addr().unwrap()),
            &root,
        );
        reader.client = cortexkit_fed_client::internet::http_client_builder()
            .timeout(Duration::from_millis(100))
            .build()
            .unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 4096];
            let read = stream.read(&mut buffer).await.unwrap();
            assert!(read > 0);
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        assert_eq!(
            response_value(handle(Some(&reader), Some(&caller()), &body(params())).await),
            json!({"ok":false,"error":"rendezvous_indeterminate","retryable":true})
        );
        task.await.unwrap();
        drop(reader);
        std::fs::remove_dir_all(root).ok();
    }
    #[test]
    fn push_submit_confirmation_v3_3_vectors_match_production() {
        let expiry = json!(CONFIRMATION_EXPIRES_AT_MS.to_string());
        let mut delivery = params();
        delivery["expires_at_ms"] = expiry.clone();
        let mut withdrawal = confirmation_params(None);
        withdrawal["kind"] = json!("retraction");
        let cases: Vec<_> = [
            (
                "confirmation_waiting_accepted",
                CONFIRMATION_NOW_MS,
                confirmation_params(Some(expiry)),
            ),
            (
                "missing_expiry_refused",
                CONFIRMATION_NOW_MS,
                confirmation_params(None),
            ),
            (
                "past_expiry_refused",
                CONFIRMATION_NOW_MS,
                confirmation_params(Some(json!((CONFIRMATION_NOW_MS - 1).to_string()))),
            ),
            (
                "too_far_expiry_refused",
                CONFIRMATION_NOW_MS,
                confirmation_params(Some(json!((CONFIRMATION_NOW_MS + 300_001).to_string()))),
            ),
            ("expiry_on_delivery_refused", CONFIRMATION_NOW_MS, delivery),
            (
                "withdrawal_after_expiry_accepted",
                CONFIRMATION_EXPIRES_AT_MS + 1,
                withdrawal,
            ),
        ]
        .into_iter()
        .map(|(name, now, params)| {
            let op_request: Value = serde_json::from_slice(&body(params)).unwrap();
            let mut case = json!({"name":name,"now_ms":now.to_string(),"op_request":op_request});
            match request_value(&op_request, || now) {
                Ok(worker_body) => case["worker_body"] = worker_body,
                Err(message) => {
                    let HandlerOutcome::Error { code, message } = bad(message) else {
                        unreachable!("bad requests return an error");
                    };
                    case["refusal"] = json!({"code":code,"message":message});
                }
            }
            case
        })
        .collect();

        let generated = format!("{}\n", serde_json::to_string_pretty(&cases).unwrap());
        if let Some(output) = std::env::var_os("PUSH_SUBMIT_V3_3_VECTOR_OUTPUT") {
            let output = std::path::PathBuf::from(output);
            std::fs::create_dir_all(&output).unwrap();
            std::fs::write(output.join("cases.json"), generated).unwrap();
            return;
        }
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/push-submit-v3.3/cases.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
    }

    #[test]
    fn push_submit_sealed_v3_5_vectors_match_production() {
        let mut cases = sealed_version_vectors(sealed_v3_cases());
        // The published samples for versions 1 and 2 have no reason and don't change.
        for refusal in cases.iter_mut().filter_map(|case| case.get_mut("refusal")) {
            let message = refusal["message"].as_str().unwrap().to_owned();
            if let HandlerOutcome::ErrorWithDetail { detail, .. } = bad(message) {
                refusal["detail"] = detail;
            }
        }
        let generated = format!("{}\n", serde_json::to_string_pretty(&cases).unwrap());
        if let Some(output) = std::env::var_os("PUSH_SUBMIT_V3_5_VECTOR_OUTPUT") {
            let output = std::path::PathBuf::from(output);
            std::fs::create_dir_all(&output).unwrap();
            std::fs::write(output.join("cases.json"), generated).unwrap();
            return;
        }
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/push-submit-v3.5/cases.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
    }

    fn sealed_version_vectors(cases: Vec<(&str, Vec<u8>)>) -> Vec<Value> {
        cases
            .into_iter()
            .map(|(name, payload)| {
                let op_body = body(sealed_params(&payload));
                let mut case = json!({
                    "name": name,
                    "decoded_len": payload.len(),
                    "op_request": serde_json::from_slice::<Value>(&op_body).unwrap(),
                });
                match request(&op_body) {
                    Ok(worker_body) => case["worker_body"] = worker_body,
                    Err(message) => {
                        case["refusal"] = json!({"code":"fed_bad_request","message":message})
                    }
                }
                case
            })
            .collect()
    }

    #[test]
    fn push_submit_generated_vectors_match() {
        let mut requests = Vec::new();
        // What a producer sends to the local op, paired with the worker body
        // the op builds from it, so a producer can pin its own request bytes.
        let mut accepted = Vec::new();
        for kind in V3_2_KINDS {
            let mut p = params();
            p["kind"] = json!(kind);
            let op_body = body(p);
            let worker_body = request(&op_body).unwrap();
            accepted.push(json!({
                "op_request": serde_json::from_slice::<Value>(&op_body).unwrap(),
                "worker_body": worker_body.clone(),
            }));
            requests.push(worker_body);
        }
        let refusals: Vec<_> = invalid()
            .into_iter()
            .map(|p| {
                let error = request(&body(p.clone())).unwrap_err();
                json!({"params":p,"refusal":{"code":"fed_bad_request","message":error}})
            })
            .collect();
        let mut responses = vec![
            serde_json::from_slice::<Value>(&outcome("rendezvous_unavailable", true)).unwrap(),
            serde_json::from_slice(&outcome("rendezvous_indeterminate", true)).unwrap(),
        ];
        for status in [400, 401, 500, 502, 504, 429, 403] {
            responses.push(serde_json::from_slice(&non_200(status)).unwrap());
        }
        let root =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/push-submit");
        let mut published: Vec<Value> =
            serde_json::from_slice(&std::fs::read(root.join("sealed-versions.json")).unwrap())
                .unwrap();
        // The published v3 refusal is historical. Check every other case
        // against current behavior without rewriting the published file.
        published.retain(|case| case["name"] != "version_3_refused");
        assert_eq!(sealed_version_vectors(sealed_v1_v2_cases()), published);
        for (file, value) in [
            ("requests.json", json!(requests)),
            ("accepted.json", json!(accepted)),
            ("refusals.json", json!(refusals)),
            ("responses.json", json!(responses)),
        ] {
            let generated = format!("{}\n", serde_json::to_string_pretty(&value).unwrap());
            if std::env::var_os("UPDATE_PUSH_SUBMIT_VECTORS").is_some() {
                std::fs::create_dir_all(&root).unwrap();
                std::fs::write(root.join(file), &generated).unwrap();
            }
            assert_eq!(
                std::fs::read_to_string(root.join(file)).unwrap(),
                generated,
                "{file}"
            );
        }
    }
}

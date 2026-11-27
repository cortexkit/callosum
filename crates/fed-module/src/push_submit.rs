use super::{
    load_push_credential, validate_target_x25519_pubkey_hex, HandlerOutcome, PushDeviceReader,
    StatusCode, Value, PUSH_SUBMIT_OPERATION,
};
use base64::{
    alphabet,
    engine::{general_purpose::GeneralPurpose, DecodePaddingMode, GeneralPurposeConfig},
    Engine,
};
use subc_protocol::Principal;

const PUSH_SUBMIT_REPLY_LIMIT: usize = 64 * 1024;
/// Largest decoded version 2 frame: 2048 plaintext bytes plus the measured
/// 49 bytes of sealing overhead and the 8-byte sender key id.
const SEALED_PAYLOAD_V2_MAX_BYTES: usize = 2105;
const SEALED_PAYLOAD_V2_KEY_ID_BYTES: usize = 8;
/// Smallest decoded version 2 frame: the version byte, the sender key id and at
/// least one byte of encapsulated key and ciphertext. Callosum checks only this
/// layout and forwards the frame unchanged; it never opens it.
const SEALED_PAYLOAD_V2_MIN_BYTES: usize = 1 + SEALED_PAYLOAD_V2_KEY_ID_BYTES + 1;
const COLLAPSE_ID_MAX_BYTES: usize = 64;
/// Every push kind the hosted worker builds a payload for the phone's push
/// service. The set is
/// closed because the worker, not the producer, writes each kind's alert text;
/// a new kind ships here only after the worker knows it (docs/push-wire.md
/// §4.3a). `retraction` and `resolved` are silent; the rest alert. New kinds go
/// at the end so the generated vectors only gain entries.
const PUSH_KINDS: [&str; 7] = [
    "delivery",
    "thread_update",
    "room_mention",
    "retraction",
    "resolved",
    "notice",
    "notice_summary",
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

fn bad(message: String) -> HandlerOutcome {
    HandlerOutcome::Error {
        code: "fed_bad_request".into(),
        message,
    }
}

#[cfg(test)]
fn request(body: &[u8]) -> Result<Value, String> {
    let value: Value =
        serde_json::from_slice(body).map_err(|_| "request body must be JSON".to_string())?;
    request_value(&value)
}

fn request_value(value: &Value) -> Result<Value, String> {
    if value["method"] != PUSH_SUBMIT_OPERATION {
        return Err("method must be callosum.push_submit".into());
    }
    let params = value["params"]
        .as_object()
        .ok_or("params must be an object")?;
    let fields = [
        "target_x25519_pubkey_hex",
        "environment",
        "sealed_payload_base64",
        "kind",
        "collapse_id",
        "interruption_level",
    ];
    for key in params.keys() {
        if !fields.contains(&key.as_str()) {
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
    if !matches!(string("environment"), "sandbox" | "production") {
        return Err("params.environment must be sandbox or production".into());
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
    // Only version 2 carries the sender key id required by the push receiver.
    // Refuse retired versions before any credential lookup or network request.
    let limit = match decoded[0] {
        2 if decoded.len() < SEALED_PAYLOAD_V2_MIN_BYTES => {
            return Err("params.sealed_payload_base64 is too short for version 2".into());
        }
        2 => SEALED_PAYLOAD_V2_MAX_BYTES,
        _ => return Err("params.sealed_payload_base64 has unknown version".into()),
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
        Ok(()) => match request_value(value) {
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
        HandlerOutcome::Error { code, .. } => code.clone(),
        _ => "internal".into(),
    };
    let kind = value["params"]["kind"]
        .as_str()
        .filter(|kind| PUSH_KINDS.contains(kind))
        .unwrap_or("unknown");
    tracing::info!(target: "callosum", kind, outcome = code, target_fingerprint = target_fingerprint(value), "push submit");
    result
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

/// Send a validated request to the rendezvous worker.
async fn submit(reader: Option<&PushDeviceReader>, request: &Value) -> HandlerOutcome {
    let Some(reader) = reader else {
        return unavailable();
    };
    match load_push_credential(reader.secrets.clone()).await {
        Err(_) => unavailable(),
        Ok(credential) => {
            let url = reader.base_url.join("/v1/push/submit").unwrap();
            let bytes = match reader
                .client
                .post(url)
                .bearer_auth(credential.device_token)
                .json(request)
                .send()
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
    use crate::tests::{push_device_stub, response_value, temp_dir, test_push_device_reader};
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
    fn invalid() -> Vec<Value> {
        let cases = vec![
            ("target_x25519_pubkey_hex", json!("AB".repeat(32))),
            ("target_x25519_pubkey_hex", json!("ab")),
            ("environment", json!("other")),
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

    /// Params carrying `payload` as the sealed frame, all other fields valid.
    fn sealed_params(payload: &[u8]) -> Value {
        let mut p = params();
        p["sealed_payload_base64"] = json!(STANDARD.encode(payload));
        p
    }
    /// Named sealed frames at the retired v1 sizes and current v2 boundaries. The generated
    /// `sealed-versions.json` vectors are built from exactly these frames.
    fn sealed_version_cases() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("v1_refused_one_byte", vec![1; 1]),
            ("v1_refused_below_cap", vec![1; 2096]),
            ("v1_refused_at_cap", vec![1; 2097]),
            ("v1_refused_over_cap", vec![1; 2098]),
            ("v2_accepted_at_cap", vec![2; 2105]),
            ("v2_refused_over_cap", vec![2; 2106]),
            ("v2_accepted_at_minimum", vec![2; 10]),
            ("v2_refused_too_short", vec![2; 9]),
            ("version_3_refused", vec![3; 10]),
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
            match refusal {
                HandlerOutcome::Error { code, message } => {
                    assert_eq!(code, "fed_bad_request", "v1 length {len}");
                    assert_eq!(message, "params.sealed_payload_base64 has unknown version");
                }
                other => panic!("v1 length {len} must be refused before network: {other:?}"),
            }
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        drop(reader);
        std::fs::remove_dir_all(root).unwrap();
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
    fn push_submit_sealed_unknown_versions_are_refused() {
        for version in [0, 3, 255] {
            assert_eq!(
                request(&body(sealed_params(&[version; 10])))
                    .err()
                    .as_deref(),
                Some("params.sealed_payload_base64 has unknown version"),
                "only sealed payload version 2 is accepted: version {version} must be refused"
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
        let sealed_refusals = sealed_version_cases()
            .into_iter()
            .map(|(_, payload)| sealed_params(&payload))
            .filter(|p| request(&body(p.clone())).is_err());
        for p in invalid().into_iter().chain(sealed_refusals) {
            match handle(Some(&reader), Some(&caller()), &body(p)).await {
                HandlerOutcome::Error { code, message } => {
                    assert_eq!(code, "fed_bad_request");
                    assert!(message.contains("params."));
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
        std::fs::remove_dir_all(root).unwrap();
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
        std::fs::remove_dir_all(root).unwrap();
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
            std::fs::remove_dir_all(root).unwrap();
        }
    }
    #[tokio::test]
    async fn push_submit_connect_and_non_200_mapping() {
        let root = temp_dir("submit-mapping");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/v1/ws", listener.local_addr().unwrap());
        drop(listener);
        let reader = test_push_device_reader(&url, &root);
        assert_eq!(
            response_value(handle(Some(&reader), Some(&caller()), &body(params())).await),
            json!({"ok":false,"error":"rendezvous_unavailable","retryable":true})
        );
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
        std::fs::remove_dir_all(root).unwrap();
    }
    #[tokio::test]
    async fn push_submit_5xx_is_indeterminate() {
        for status in [500, 502, 504, 599] {
            let root = temp_dir(&format!("submit-status-{status}"));
            let (url, task) = push_device_stub(&format!("{status} Stub"), b"{}".to_vec()).await;
            let reader = test_push_device_reader(&url, &root);
            assert_eq!(
                response_value(handle(Some(&reader), Some(&caller()), &body(params())).await),
                json!({"ok":false,"error":"rendezvous_indeterminate","retryable":true,"observed_status":status}),
                "HTTP {status} does not prove non-delivery"
            );
            task.await.unwrap();
            drop(reader);
            std::fs::remove_dir_all(root).unwrap();
        }
    }
    #[tokio::test]
    async fn push_submit_undefined_status_is_indeterminate() {
        for status in [201, 302, 403, 404, 429] {
            let root = temp_dir(&format!("submit-status-{status}"));
            let (url, task) = push_device_stub(&format!("{status} Stub"), b"{}".to_vec()).await;
            let reader = test_push_device_reader(&url, &root);
            assert_eq!(
                response_value(handle(Some(&reader), Some(&caller()), &body(params())).await),
                json!({"ok":false,"error":"rendezvous_indeterminate","retryable":true,"observed_status":status}),
                "HTTP {status} has no defined delivery outcome"
            );
            task.await.unwrap();
            drop(reader);
            std::fs::remove_dir_all(root).unwrap();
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
            std::fs::remove_dir_all(root).unwrap();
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
        std::fs::remove_dir_all(root).unwrap();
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
            std::fs::remove_dir_all(root).unwrap();
        }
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
        reader.client = reqwest::Client::builder()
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
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn push_submit_generated_vectors_match() {
        let mut requests = Vec::new();
        // What a producer sends to the local op, paired with the worker body
        // the op builds from it, so a producer can pin its own request bytes.
        let mut accepted = Vec::new();
        for kind in PUSH_KINDS {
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
        // Each named frame with what the op does with it: the worker body it
        // forwards, or the refusal it returns before any HTTP request.
        let sealed_versions: Vec<_> = sealed_version_cases()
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
        for (file, value) in [
            ("requests.json", json!(requests)),
            ("accepted.json", json!(accepted)),
            ("refusals.json", json!(refusals)),
            ("responses.json", json!(responses)),
            ("sealed-versions.json", json!(sealed_versions)),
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

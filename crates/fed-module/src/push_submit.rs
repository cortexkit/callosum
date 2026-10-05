use super::{
    load_credential, validate_target_x25519_pubkey_hex, HandlerOutcome, PushDeviceReader,
    StatusCode, Value, PUSH_SUBMIT_OPERATION,
};
use base64::{
    alphabet,
    engine::{general_purpose::GeneralPurpose, DecodePaddingMode, GeneralPurposeConfig},
    Engine,
};
use subc_protocol::Principal;

const PUSH_SUBMIT_CALLER: &str = "prefrontal-core";

fn bad(message: String) -> HandlerOutcome {
    HandlerOutcome::Error {
        code: "fed_bad_request".into(),
        message,
    }
}

fn request(body: &[u8]) -> Result<Value, String> {
    let value: Value =
        serde_json::from_slice(body).map_err(|_| "request body must be JSON".to_string())?;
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
    if decoded[0] != 1 {
        return Err("params.sealed_payload_base64 has unknown version".into());
    }
    if decoded.len() > 2097 {
        return Err("params.sealed_payload_base64 exceeds 2097 decoded bytes".into());
    }
    if !matches!(
        string("kind"),
        "delivery" | "thread_update" | "retraction" | "resolved"
    ) {
        return Err("params.kind is unknown".into());
    }
    let collapse = string("collapse_id");
    if collapse.is_empty()
        || collapse.len() > 64
        || !collapse.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return Err("params.collapse_id must be 1..64 printable ASCII bytes".into());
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
fn refused(status: u16) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"ok":false,"error":"rendezvous_refused","retryable":false,"observed_status":status})).unwrap()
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
pub(super) async fn handle(
    reader: Option<&PushDeviceReader>,
    caller: Option<&Principal>,
    body: &[u8],
) -> HandlerOutcome {
    let request = match request(body) {
        Ok(request) => request,
        Err(error) => {
            let value = serde_json::from_slice::<Value>(body).unwrap_or(Value::Null);
            let target = value["params"]["target_x25519_pubkey_hex"]
                .as_str()
                .unwrap_or("");
            use sha2::Digest;
            let fingerprint = if validate_target_x25519_pubkey_hex(target).is_ok() {
                hex::encode(sha2::Sha256::digest(hex::decode(target).unwrap()))[..8].to_string()
            } else {
                "unknown".into()
            };
            tracing::info!(target: "callosum", kind = value["params"]["kind"].as_str().filter(|kind| matches!(*kind, "delivery" | "thread_update" | "retraction" | "resolved")).unwrap_or("unknown"), outcome = "fed_bad_request", target_fingerprint = fingerprint, "push submit");
            return bad(error);
        }
    };
    let target = request["x25519_pubkey_hex"].as_str().unwrap();
    use sha2::Digest;
    let fingerprint = hex::encode(sha2::Sha256::digest(hex::decode(target).unwrap()));
    let result = if !matches!(caller, Some(Principal::Reserved { module_id }) if module_id == PUSH_SUBMIT_CALLER)
    {
        HandlerOutcome::Error {
            code: "fed_not_authorized".into(),
            message: format!(
                "callosum.push_submit refuses caller {}",
                caller_name(caller)
            ),
        }
    } else if let Some(reader) = reader {
        match load_credential(&reader.credential_path) {
            Err(_) => unavailable(),
            Ok(credential) => {
                let url = reader.base_url.join("/v1/push/submit").unwrap();
                let bytes = match reader
                    .client
                    .post(url)
                    .bearer_auth(credential.device_token)
                    .json(&request)
                    .send()
                    .await
                {
                    Err(error) => transport(&error),
                    Ok(response) if response.status() != StatusCode::OK => {
                        refused(response.status().as_u16())
                    }
                    Ok(response) => match response.bytes().await {
                        Ok(bytes) => bytes.to_vec(),
                        Err(_) => outcome("rendezvous_indeterminate", true),
                    },
                };
                HandlerOutcome::Response(bytes)
            }
        }
    } else {
        unavailable()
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
    tracing::info!(target: "callosum", kind = request["kind"].as_str().unwrap(), outcome = code, target_fingerprint = &fingerprint[..8], "push submit");
    result
}
fn unavailable() -> HandlerOutcome {
    HandlerOutcome::Error {
        code: "fed_target_unavailable".into(),
        message: "could not read push device state".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{push_device_stub, response_value, temp_dir, test_push_device_reader};
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;
    use std::time::Duration;

    fn params() -> Value {
        json!({"target_x25519_pubkey_hex":"ab".repeat(32),"environment":"sandbox","sealed_payload_base64":"AQ==","kind":"delivery","collapse_id":"thread:1","interruption_level":"active"})
    }
    fn body(params: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({"method":PUSH_SUBMIT_OPERATION,"params":params})).unwrap()
    }
    fn caller() -> Principal {
        Principal::Reserved {
            module_id: PUSH_SUBMIT_CALLER.into(),
        }
    }
    fn invalid() -> Vec<Value> {
        let cases = vec![
            ("target_x25519_pubkey_hex", json!("AB".repeat(32))),
            ("target_x25519_pubkey_hex", json!("ab")),
            ("environment", json!("other")),
            ("sealed_payload_base64", json!("")),
            ("sealed_payload_base64", json!("AQ=")),
            ("sealed_payload_base64", json!("AQ-_")),
            ("sealed_payload_base64", json!("Ag==")),
            (
                "sealed_payload_base64",
                json!(STANDARD.encode(vec![1; 2098])),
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
    const CODES: &[&str] = &[
        "no_route",
        "not_permitted",
        "key_mismatch",
        "rate_limited",
        "token_rejected",
        "upstream_unavailable",
        "upstream_indeterminate",
        "upstream_rejected",
        "too_large",
        "unknown_version",
        "internal",
    ];
    fn worker_replies() -> Vec<Vec<u8>> {
        let mut replies = vec![b"{ \"ok\": true }".to_vec()];
        for code in CODES {
            let retryable = matches!(
                *code,
                "rate_limited" | "upstream_unavailable" | "upstream_indeterminate" | "internal"
            );
            replies.push(format!("{{ \"ok\": false, \"error\": \"{code}\", \"retryable\": {retryable}, \"observed_status\": 503 }}").into_bytes());
        }
        replies
    }
    #[test]
    fn push_submit_exact_validation_boundaries() {
        let mut p = params();
        p["collapse_id"] = json!("x".repeat(64));
        p["sealed_payload_base64"] = json!(STANDARD.encode(vec![1; 2097]));
        assert!(request(&body(p)).is_ok());
        for encoded in ["AQ", "AQ==", "AR==", "AQE", "AQE="] {
            let mut p = params();
            p["sealed_payload_base64"] = json!(encoded);
            assert!(request(&body(p)).is_ok(), "{encoded}");
        }
        for p in invalid() {
            assert!(request(&body(p.clone())).is_err(), "accepted {p}");
        }
    }
    #[tokio::test]
    async fn push_submit_all_refusals_make_zero_network_requests() {
        let root = temp_dir("submit-refusals");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reader = test_push_device_reader(
            &format!("ws://{}/v1/ws", listener.local_addr().unwrap()),
            &root,
        );
        for p in invalid() {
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
        std::fs::remove_dir_all(root).unwrap();
    }
    #[tokio::test]
    async fn push_submit_worker_outcomes_and_exact_six_key_body() {
        for (i, reply) in worker_replies().into_iter().enumerate() {
            let root = temp_dir(&format!("submit-reply-{i}"));
            let (url, task) = push_device_stub("200 OK", reply.clone()).await;
            let reader = test_push_device_reader(&url, &root);
            match handle(Some(&reader), Some(&caller()), &body(params())).await {
                HandlerOutcome::Response(bytes) => assert_eq!(bytes, reply),
                other => panic!("{other:?}"),
            }
            let wire = String::from_utf8(task.await.unwrap()).unwrap();
            assert!(wire.starts_with("POST /v1/push/submit HTTP/1.1\r\n"));
            assert!(wire.contains("authorization: Bearer test-device-bearer"));
            let sent: Value = serde_json::from_str(wire.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(sent, request(&body(params())).unwrap());
            assert_eq!(sent.as_object().unwrap().len(), 6);
            assert!(sent.get("title").is_none() && sent.get("body").is_none());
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
        let (url, task) = push_device_stub("403 Forbidden", b"{}".to_vec()).await;
        let reader = test_push_device_reader(&url, &root);
        assert_eq!(
            response_value(handle(Some(&reader), Some(&caller()), &body(params())).await),
            json!({"ok":false,"error":"rendezvous_refused","retryable":false,"observed_status":403})
        );
        task.await.unwrap();
        for reader in [
            None,
            Some(PushDeviceReader::from_control_url(&url, &root.join("absent")).unwrap()),
        ] {
            assert!(
                matches!(handle(reader.as_ref(),Some(&caller()),&body(params())).await,HandlerOutcome::Error { code,.. } if code=="fed_target_unavailable")
            );
        }
        std::fs::remove_dir_all(root).unwrap();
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
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn push_submit_generated_vectors_match() {
        let mut requests = Vec::new();
        // What a producer sends to the local op, paired with the worker body
        // the op builds from it, so a producer can pin its own request bytes.
        let mut accepted = Vec::new();
        for kind in ["delivery", "thread_update", "retraction", "resolved"] {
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
        let mut responses: Vec<Value> = worker_replies()
            .iter()
            .map(|bytes| serde_json::from_slice(bytes).unwrap())
            .collect();
        responses.push(serde_json::from_slice(&outcome("rendezvous_unavailable", true)).unwrap());
        responses.push(serde_json::from_slice(&outcome("rendezvous_indeterminate", true)).unwrap());
        responses.push(serde_json::from_slice(&refused(403)).unwrap());
        let root =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/push-submit");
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

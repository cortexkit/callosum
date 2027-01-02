//! This computer's device-token-authenticated registry rename.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fed_client::device_name::{checked_device_name, DeviceNameUpdate, DEVICE_NAME_PATH};
use reqwest::{RequestBuilder, Response, StatusCode};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;
use subc_protocol::ErrorBody;

use crate::rdv_control::{device_update_client, device_update_client_builder, device_update_url};
use crate::secret_ops::Context;

pub(crate) const REFUSED: &str = "fed_rename_refused";
pub(crate) const NOT_SIGNED_IN: &str = "fed_rename_not_signed_in";
const UNAVAILABLE: &str = "fed_target_unavailable";
const FAILED: &str = "fed_rename_failed";
const MAX_ERROR_BYTES: usize = 8 * 1024;
/// On a 200: the name that the account stored, if it isn't the one that was sent because
/// another of its devices has that one (docs/rdv-wire.md §3.5.1). Base64url without padding.
const STORED_NAME_HEADER: &str = "CK-Device-Name";

fn refused(reason: &str, message: impl Into<String>) -> ErrorBody {
    let mut error = ErrorBody::new(REFUSED, message);
    error.detail = Some(json!({"reason": reason}));
    error
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rename {
    name: String,
}

impl Rename {
    pub(crate) fn parse(params: Value) -> Result<Self, ErrorBody> {
        let rename: Self = serde_json::from_value(params)
            .map_err(|_| ErrorBody::new("fed_bad_request", "rename expects a name string"))?;
        let name = checked_name(&rename.name)?;
        Ok(Self { name })
    }
}

/// The name as the account service takes it, or why it can't take it.
pub fn checked_name(name: &str) -> Result<String, ErrorBody> {
    // Rust strings only contain Unicode scalar values. The JSON decoder and
    // the CLI's UTF-8 conversion reject unpaired surrogates before this check.
    checked_device_name(name).map_err(|_| {
        refused(
            "invalid_name",
            "device name must be 1 to 64 UTF-8 bytes with no control characters or |",
        )
    })
}

pub(crate) async fn handle(context: &Context, params: Value) -> HandlerOutcome {
    match rename(context, params).await {
        Ok(name) => HandlerOutcome::Response(json!({"name": name}).to_string().into_bytes()),
        Err(ErrorBody {
            code,
            message,
            detail: Some(detail),
            ..
        }) => HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        },
        Err(ErrorBody { code, message, .. }) => HandlerOutcome::Error { code, message },
    }
}

async fn rename(context: &Context, params: Value) -> Result<String, ErrorBody> {
    let rename = Rename::parse(params)?;
    let secrets = context.secrets.clone();
    let credential = crate::blocking::run_blocking("load device rename credential", move || {
        secrets.optional_authentication_credential()
    })
    .await
    .map_err(|error| ErrorBody::new(UNAVAILABLE, error.to_string()))?
    .map_err(|error| ErrorBody::new(UNAVAILABLE, error))?
    .ok_or_else(|| {
        ErrorBody::new(
            NOT_SIGNED_IN,
            "this computer is not signed in to an account",
        )
    })?;
    let stored = put_name(&context.control_url, &credential.device_token, &rename).await?;
    Ok(stored.unwrap_or(rename.name))
}

fn name_request(
    control_url: &str,
    device_token: &str,
    rename: &Rename,
) -> Result<RequestBuilder, ErrorBody> {
    build_name_request(control_url, device_token, rename, device_update_client)
}

pub(crate) fn phone_name_request(
    control_url: &str,
    device_token: &str,
    rename: &Rename,
) -> Result<RequestBuilder, ErrorBody> {
    build_name_request(control_url, device_token, rename, || {
        device_update_client_builder()
            .retry(reqwest::retry::never())
            .build()
    })
}

fn build_name_request(
    control_url: &str,
    device_token: &str,
    rename: &Rename,
    client: impl FnOnce() -> Result<reqwest::Client, reqwest::Error>,
) -> Result<RequestBuilder, ErrorBody> {
    let url = device_update_url(control_url, DEVICE_NAME_PATH)
        .map_err(|error| ErrorBody::new(FAILED, error))?;
    Ok(client()
        .map_err(|error| ErrorBody::new(UNAVAILABLE, error.to_string()))?
        .put(url)
        .bearer_auth(device_token)
        .json(&DeviceNameUpdate { name: &rename.name }))
}

/// Returns the stored name if the service says that it's another one.
async fn put_name(
    control_url: &str,
    device_token: &str,
    rename: &Rename,
) -> Result<Option<String>, ErrorBody> {
    let response = name_request(control_url, device_token, rename)?
        .send()
        .await
        .map_err(|error| {
            ErrorBody::new(
                UNAVAILABLE,
                format!("device rename request failed: {error}"),
            )
        })?;
    let stored = stored_name(response.headers());
    name_reply(response.status(), read_refusal_body(response)).await?;
    Ok(stored)
}

/// A header that this version can't read costs only the better answer: the signed device list
/// brings the name to every computer, this one included.
fn stored_name(headers: &reqwest::header::HeaderMap) -> Option<String> {
    let encoded = headers.get(STORED_NAME_HEADER)?.as_bytes();
    let name = String::from_utf8(URL_SAFE_NO_PAD.decode(encoded).ok()?).ok()?;
    checked_device_name(&name).ok()
}

/// A phone must distinguish a refusal from an attempt that may have renamed
/// the computer. Unlike a direct call, it cannot take other statuses as a
/// definitive answer or relay the account service's response text.
pub(crate) async fn phone_name_reply(request: RequestBuilder) -> PhoneNameReply {
    match request.send().await {
        Ok(response) => match response.status() {
            StatusCode::OK => PhoneNameReply::Renamed,
            StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::NOT_FOUND => {
                PhoneNameReply::Refused
            }
            _ => PhoneNameReply::Unknown,
        },
        Err(error) if error.is_builder() || error.is_connect() => PhoneNameReply::NotSent,
        Err(_) => PhoneNameReply::Unknown,
    }
}

pub(crate) enum PhoneNameReply {
    Renamed,
    Refused,
    NotSent,
    Unknown,
}

async fn name_reply(
    status: StatusCode,
    body: impl std::future::Future<Output = Option<Vec<u8>>>,
) -> Result<(), ErrorBody> {
    let (code, fallback) = match status {
        status if status.is_success() => return Ok(()),
        StatusCode::NOT_FOUND => {
            return Err(refused(
                "cloud_unsupported",
                "the cloud doesn't support renaming yet",
            ))
        }
        StatusCode::BAD_REQUEST | StatusCode::CONFLICT | StatusCode::UNPROCESSABLE_ENTITY => {
            (REFUSED, "the cloud refused the device name")
        }
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            (NOT_SIGNED_IN, "the cloud refused this computer's sign-in")
        }
        status if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() => {
            (UNAVAILABLE, "the cloud could not process the device rename")
        }
        _ => (FAILED, "unexpected response to the device rename"),
    };
    let refusal = body
        .await
        .and_then(|body| serde_json::from_slice::<CloudRefusal>(&body).ok());
    let (message, cloud_error) = refusal
        .map(|refusal| (refusal.message, Some(refusal.error)))
        .unwrap_or_default();
    let message = message.unwrap_or_else(|| format!("{fallback} (HTTP {status})"));
    let mut error = if code == REFUSED {
        refused("cloud_refused", message)
    } else {
        ErrorBody::new(code, message)
    };
    if let Some(cloud_error) = cloud_error {
        error.detail.get_or_insert_with(|| json!({}))["cloud_error"] = json!(cloud_error);
    }
    Err(error)
}

#[derive(Deserialize)]
struct CloudRefusal {
    error: String,
    /// Not every refusal has a text for people.
    message: Option<String>,
}

async fn read_refusal_body(mut response: Response) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if body.len() + chunk.len() > MAX_ERROR_BYTES {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    Some(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;

    #[derive(Deserialize)]
    struct RecordedExchange {
        name: String,
        request: RecordedRequest,
        response: RecordedResponse,
    }

    #[derive(Deserialize)]
    struct RecordedRequest {
        method: String,
        path: String,
        headers: RecordedRequestHeaders,
        body_base64: String,
    }

    #[derive(Deserialize)]
    struct RecordedRequestHeaders {
        #[serde(rename = "content-type")]
        content_type: String,
        authorization: String,
    }

    #[derive(Deserialize)]
    struct RecordedResponse {
        status: u16,
        body: String,
    }

    #[tokio::test]
    async fn rename_matches_pinned_cloud_name_put_requests_and_replies() {
        let exchanges: Vec<RecordedExchange> = serde_json::from_str(include_str!(
            "../../../test-vectors/device-name-put-v1/name-put-replies.json"
        ))
        .unwrap();

        for RecordedExchange {
            name,
            request,
            response,
        } in exchanges
        {
            let body = STANDARD.decode(&request.body_base64).unwrap();
            let params = serde_json::from_slice::<Value>(&body);
            let (status, error_code) = match name.as_str() {
                "success"
                | "same_name"
                | "human_account_token"
                | "expired_device_token"
                | "removed_device" => {
                    let rename = Rename::parse(params.unwrap())
                        .unwrap_or_else(|error| panic!("{name} rejected a valid name: {error:?}"));
                    let token = request
                        .headers
                        .authorization
                        .strip_prefix("Bearer ")
                        .unwrap();
                    let built = name_request("wss://registry.example/v1/ws", token, &rename)
                        .unwrap()
                        .build()
                        .unwrap();
                    assert_eq!(built.method().as_str(), request.method, "{name}");
                    assert_eq!(built.url().path(), request.path, "{name}");
                    assert_eq!(
                        built.headers()["content-type"].to_str().unwrap(),
                        request.headers.content_type,
                        "{name}"
                    );
                    assert!(
                        built.headers()["authorization"].to_str().unwrap()
                            == request.headers.authorization,
                        "{name}: bearer differs"
                    );
                    assert_eq!(
                        built.body().and_then(reqwest::Body::as_bytes),
                        Some(body.as_slice()),
                        "{name}"
                    );
                    if matches!(name.as_str(), "success" | "same_name") {
                        (200, None)
                    } else {
                        (401, Some("fed_rename_not_signed_in"))
                    }
                }
                "empty" | "too_long" | "control" | "pipe" => {
                    let Err(error) = Rename::parse(params.unwrap()) else {
                        panic!("{name} passed local validation before the request builder");
                    };
                    assert_eq!(error.code, "fed_rename_refused", "{name}");
                    assert_eq!(
                        error.detail,
                        Some(json!({"reason":"invalid_name"})),
                        "{name}"
                    );
                    (400, Some("fed_rename_refused"))
                }
                "surrogate" | "malformed_json" => {
                    assert!(params.is_err(), "{name} decoded as JSON");
                    (400, Some("fed_rename_refused"))
                }
                "duplicate_member" => {
                    // The client generates one `name` member. Decode directly
                    // into that shape so a Value cannot hide the duplicate.
                    assert!(serde_json::from_slice::<Rename>(&body).is_err());
                    (400, Some("fed_rename_refused"))
                }
                "target_device_member" => {
                    assert!(
                        matches!(Rename::parse(params.unwrap()), Err(error) if error.code == "fed_bad_request")
                    );
                    (400, Some("fed_rename_refused"))
                }
                _ => panic!("unclassified cloud exchange: {name}"),
            };

            assert_eq!(response.status, status, "{name}");
            let status = StatusCode::from_u16(response.status).unwrap();
            let reply = name_reply(
                status,
                std::future::ready(Some(response.body.as_bytes().to_vec())),
            )
            .await;
            match error_code {
                None => reply.unwrap_or_else(|error| panic!("{name}: {error:?}")),
                Some(code) => {
                    let error = reply.expect_err(&name);
                    assert_eq!(error.code, code, "{name}");
                    assert_eq!(crate::cli::join_step_exit_for(&error.code), 3, "{name}");
                    let recorded: Value = serde_json::from_str(&response.body).unwrap();
                    if let Some(message) = recorded["message"].as_str() {
                        assert_eq!(error.message, message, "{name}");
                        let detail = if status == StatusCode::BAD_REQUEST {
                            json!({"reason":"cloud_refused", "cloud_error": recorded["error"]})
                        } else {
                            json!({"cloud_error": recorded["error"]})
                        };
                        assert_eq!(error.detail, Some(detail), "{name}");
                    } else {
                        assert!(error.message.contains(&status.to_string()), "{name}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_rename_reports_the_name_that_the_account_stored() {
        let cases: Vec<Value> = serde_json::from_str(include_str!(
            "../../../test-vectors/device-names-v1/device-names.json"
        ))
        .unwrap();
        let renames: Vec<_> = cases
            .iter()
            .filter(|case| case["request"].is_object())
            .collect();
        assert!(renames
            .iter()
            .any(|case| case["reply"]["headers"].is_object()));
        for case in renames {
            let body = case["request"]["body"].as_str().unwrap();
            let rename = Rename::parse(serde_json::from_str(body).unwrap()).unwrap();
            let built = name_request("wss://registry.example/v1/ws", "token", &rename)
                .unwrap()
                .build()
                .unwrap();
            let sent = built.body().and_then(reqwest::Body::as_bytes);
            assert_eq!(sent, Some(body.as_bytes()), "{case}");
            let mut headers = reqwest::header::HeaderMap::new();
            if let Some(value) = case["reply"]["headers"][STORED_NAME_HEADER].as_str() {
                headers.insert(STORED_NAME_HEADER, value.parse().unwrap());
            }
            let reported = stored_name(&headers).unwrap_or(rename.name);
            assert_eq!(case["stored_name"], reported, "{case}");
        }
    }

    #[test]
    fn the_account_can_store_a_numbered_name() {
        let headers = |value: &str| {
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(STORED_NAME_HEADER, value.parse().unwrap());
            headers
        };
        // "Büro-2"
        assert_eq!(
            stored_name(&headers("QsO8cm8tMg")).as_deref(),
            Some("Büro-2")
        );
        assert_eq!(stored_name(&reqwest::header::HeaderMap::new()), None);
        // Padding, not base64url, not UTF-8, empty, and a line break.
        for unreadable in ["QsO8cm8tMg==", "B\"", "_w", "", "QQpC"] {
            assert_eq!(stored_name(&headers(unreadable)), None, "{unreadable:?}");
        }
    }

    #[tokio::test]
    async fn a_refusal_without_a_text_keeps_its_code() {
        let body = br#"{"error":"rate_limited","retry_after_s":60}"#.to_vec();
        let error = name_reply(
            StatusCode::TOO_MANY_REQUESTS,
            std::future::ready(Some(body)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, UNAVAILABLE);
        assert_eq!(error.detail, Some(json!({"cloud_error": "rate_limited"})));
        assert!(error.message.contains("429"), "{}", error.message);
    }

    #[test]
    fn rename_checks_join_name_grammar_in_utf8_bytes() {
        let at_limit = "é".repeat(32);
        assert_eq!(
            Rename::parse(json!({"name": at_limit})).unwrap().name,
            at_limit
        );
        // The same name, typed with the accents as characters of their own.
        assert_eq!(
            Rename::parse(json!({"name": "e\u{301}".repeat(32)}))
                .unwrap()
                .name,
            at_limit
        );
        for bad in [
            "".to_owned(),
            format!("{at_limit}a"),
            "Dev\u{85}ice".to_owned(),
            "Dev|ice".to_owned(),
        ] {
            let Err(error) = Rename::parse(json!({"name": bad})) else {
                panic!("accepted name {bad:?}");
            };
            assert_eq!(error.code, REFUSED);
            assert_eq!(error.detail, Some(json!({"reason":"invalid_name"})));
        }
    }

    #[test]
    fn rename_json_rejects_lone_surrogates_but_accepts_a_scalar_encoded_as_a_pair() {
        for invalid in [br#"{"name":"\uD800"}"#, br#"{"name":"\uDFFF"}"#] {
            assert!(serde_json::from_slice::<Value>(invalid).is_err());
        }
        let valid = serde_json::from_str(r#"{"name":"\uD83D\uDCBB"}"#).unwrap();
        assert_eq!(Rename::parse(valid).unwrap().name, "💻");
    }
}

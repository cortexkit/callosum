//! This computer's device-token-authenticated registry rename.

use reqwest::{Response, StatusCode};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;
use subc_protocol::ErrorBody;

use crate::rdv_control::{device_update_client, device_update_url};
use crate::secret_ops::Context;

pub(crate) const REFUSED: &str = "fed_rename_refused";
pub(crate) const NOT_SIGNED_IN: &str = "fed_rename_not_signed_in";
const UNAVAILABLE: &str = "fed_target_unavailable";
const FAILED: &str = "fed_rename_failed";
const MAX_ERROR_BYTES: usize = 8 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rename {
    name: String,
}

impl Rename {
    fn parse(params: Value) -> Result<Self, ErrorBody> {
        let rename: Self = serde_json::from_value(params)
            .map_err(|_| ErrorBody::new("fed_bad_request", "rename expects a name string"))?;
        validate_name(&rename.name)?;
        Ok(rename)
    }
}

pub(crate) fn validate_name(name: &str) -> Result<(), ErrorBody> {
    // Rust strings only contain Unicode scalar values. The JSON decoder and
    // the CLI's UTF-8 conversion reject unpaired surrogates before this check.
    if name.is_empty()
        || name.len() > 64
        || name.contains('|')
        || name.chars().any(char::is_control)
    {
        return Err(ErrorBody::new(
            REFUSED,
            "device name must be 1 to 64 UTF-8 bytes with no control characters or |",
        ));
    }
    Ok(())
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
    let Rename { name } = Rename::parse(params)?;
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
    put_name(&context.control_url, &credential.device_token, &name).await?;
    Ok(name)
}

async fn put_name(control_url: &str, device_token: &str, name: &str) -> Result<(), ErrorBody> {
    let url = device_update_url(control_url, "/v1/device/name")
        .map_err(|error| ErrorBody::new(FAILED, error))?;
    let response = device_update_client()
        .map_err(|error| ErrorBody::new(UNAVAILABLE, error.to_string()))?
        .put(url)
        .bearer_auth(device_token)
        .json(&json!({"name": name}))
        .send()
        .await
        .map_err(|error| {
            ErrorBody::new(
                UNAVAILABLE,
                format!("device rename request failed: {error}"),
            )
        })?;
    let status = response.status();
    let (code, fallback) = match status {
        status if status.is_success() => return Ok(()),
        StatusCode::NOT_FOUND => {
            return Err(ErrorBody::new(
                REFUSED,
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
    Err(cloud_refusal(response).await.map_or_else(
        || ErrorBody::new(code, format!("{fallback} (HTTP {status})")),
        |refusal| {
            let mut error = ErrorBody::new(code, refusal.message);
            error.detail = Some(json!({"cloud_error": refusal.error}));
            error
        },
    ))
}

#[derive(Deserialize)]
struct CloudRefusal {
    error: String,
    message: String,
}

async fn cloud_refusal(mut response: Response) -> Option<CloudRefusal> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if body.len() + chunk.len() > MAX_ERROR_BYTES {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rename_checks_join_name_grammar_in_utf8_bytes() {
        let at_limit = "é".repeat(32);
        assert_eq!(
            Rename::parse(json!({"name": at_limit})).unwrap().name,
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

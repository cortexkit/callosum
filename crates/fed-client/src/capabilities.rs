//! Replace the authenticated device's registry capabilities (rdv-wire §3.5).

use std::{fmt, time::Duration};

use fed_core::{profile::RendezvousConfig, rdv::validate_capabilities};
use reqwest::Url;
use serde::Serialize;

use crate::{control::ControlError, internet::http_client_builder, renewal::TerminalReason};

// The route tests run a raw local HTTP stub, so they live with the other
// stub-server tests in the test-only directory the network-write scan skips.
#[cfg(test)]
#[path = "exactly_once_tests/capabilities_route_tests.rs"]
pub(crate) mod tests;

/// Why a capabilities replacement did not succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CapabilitiesError {
    /// The capability list was invalid locally or the service refused the request.
    BadRequest,
    /// The service could not authenticate the device bearer.
    AuthFailed,
    /// The device bearer was revoked or is no longer current.
    Revoked,
    /// The device bearer has expired.
    TokenExpired,
    /// The service did not recognize the capabilities route.
    NotSupported,
    /// The service no longer takes requests from a program this old (HTTP 426).
    AppTooOld,
    /// The service failed to store the capabilities.
    Internal,
    /// The request could not be completed or the service sent an unexpected reply.
    Transport,
}

impl CapabilitiesError {
    /// Feed this signal, if present, to the same credential handling used for
    /// control-socket errors: revoked credentials are terminal and expired
    /// credentials can be renewed.
    pub fn credential_error(&self) -> Option<ControlError> {
        match self {
            Self::Revoked => Some(ControlError::Terminal(TerminalReason::Revoked)),
            Self::TokenExpired => Some(ControlError::CredentialExpired),
            _ => None,
        }
    }
}

impl fmt::Display for CapabilitiesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadRequest => "invalid capabilities update request",
            Self::AuthFailed => "rendezvous could not authenticate the device bearer",
            Self::Revoked => "rendezvous device bearer revoked",
            Self::TokenExpired => "rendezvous device bearer expired",
            Self::NotSupported => "rendezvous capabilities update is not supported",
            Self::AppTooOld => "this version is too old for the account service",
            Self::Internal => "rendezvous failed to store the device capabilities",
            Self::Transport => "rendezvous capabilities update failed to complete",
        })
    }
}

impl std::error::Error for CapabilitiesError {}

/// Replace the whole capability list in this device's rendezvous registry row.
/// An empty list clears it. Invalid, unsorted, or duplicate tokens are refused
/// before sending any request. This call does not follow redirects or retry.
pub async fn update_device_capabilities(
    config: &RendezvousConfig,
    device_token: &str,
    capabilities: &[String],
) -> Result<(), CapabilitiesError> {
    validate_capabilities(capabilities).map_err(|_| CapabilitiesError::BadRequest)?;
    #[derive(Serialize)]
    struct Update<'a> {
        capabilities: &'a [String],
    }
    put(
        capabilities_url(&config.control_url)?,
        device_token,
        &Update { capabilities },
    )
    .await
}

/// Send `update` to a route that replaces one field of this device's own
/// registry row. All these routes answer alike, so they share this function.
pub(crate) async fn put(
    url: Url,
    device_token: &str,
    update: &impl Serialize,
) -> Result<(), CapabilitiesError> {
    let client = http_client_builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
        .map_err(|_| CapabilitiesError::Transport)?;
    let mut reply = client
        .put(url)
        .bearer_auth(device_token)
        .json(update)
        .send()
        .await
        .map_err(|_| CapabilitiesError::Transport)?;

    let status = reply.status().as_u16();
    const MAX_REPLY_BYTES: usize = 64 * 1024;
    let mut body = Vec::new();
    while let Some(chunk) = reply
        .chunk()
        .await
        .map_err(|_| CapabilitiesError::Transport)?
    {
        if chunk.len() > MAX_REPLY_BYTES - body.len() {
            return Err(CapabilitiesError::Transport);
        }
        body.extend_from_slice(&chunk);
    }
    parse_reply(status, &body)
}

fn capabilities_url(control_url: &str) -> Result<Url, CapabilitiesError> {
    device_route_url(control_url, "/v1/device/capabilities").ok_or(CapabilitiesError::Transport)
}

/// The address of a device route on the service that also holds the control connection.
pub(crate) fn device_route_url(control_url: &str, path: &str) -> Option<Url> {
    let mut url = Url::parse(control_url).ok()?;
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let scheme = match url.scheme() {
        "wss" => "https",
        // Apply the control URL's loopback-only rule even when the caller constructed
        // the rendezvous config without going through profile validation.
        "ws" if fed_core::profile::normalize_control_url(&url.origin().ascii_serialization())
            .is_ok() =>
        {
            "http"
        }
        _ => return None,
    };
    url.set_scheme(scheme).ok()?;
    url.set_path(path);
    url.set_query(None);
    url.set_fragment(None);
    Some(url)
}

pub(crate) fn parse_reply(status: u16, body: &[u8]) -> Result<(), CapabilitiesError> {
    use CapabilitiesError::*;

    if status == 426 {
        return Err(AppTooOld);
    }
    let value = fed_core::strict_json::parse(body).map_err(|_| Transport)?;
    let object = value.as_object().ok_or(Transport)?;
    if status == 200 && object.len() == 1 && value["ok"].as_bool() == Some(true) {
        return Ok(());
    }
    let has_only_error = object.len() == 1;
    let has_message = object.len() == 2 && value["message"].is_string();
    Err(match (status, value["error"].as_str()) {
        (400, Some("bad_request")) if has_message => BadRequest,
        (401, Some("auth_failed")) if has_message => AuthFailed,
        (401, Some("revoked")) if has_message => Revoked,
        (401, Some("device_token_expired")) if has_only_error => TokenExpired,
        (404, Some("not_found")) if has_only_error => NotSupported,
        (500, Some("internal")) if has_message => Internal,
        _ => Transport,
    })
}

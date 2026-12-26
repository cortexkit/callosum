//! Give this device another name in its account (rdv-wire §3.5.1).
//!
//! The account keeps the name that the device had when it signed in. The person's
//! computers and other devices show that one until [`update_device_name`] changes
//! it, whatever the device calls itself elsewhere. So call it when the device's
//! name differs from the one that the account was told last.

use std::fmt;

use fed_core::{profile::RendezvousConfig, rdv::to_nfc};
use serde::Serialize;

use crate::{
    capabilities::{device_route_url, put, CapabilitiesError},
    control::ControlError,
    renewal::TerminalReason,
};

// The route tests write raw answers to a local socket. The test that forbids
// writes without a time limit in this crate's sources leaves out this directory.
#[cfg(test)]
#[path = "exactly_once_tests/device_name_route_tests.rs"]
mod tests;

/// Where a device changes its own name.
#[cfg_attr(not(feature = "daemon-host"), doc(hidden))]
pub const DEVICE_NAME_PATH: &str = "/v1/device/name";

/// The longest name that the account takes, in UTF-8 bytes of its composed form.
pub const MAX_DEVICE_NAME_BYTES: usize = 64;

/// Why the account can't take a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BadDeviceName {
    /// It has no characters.
    Empty,
    /// It has more than [`MAX_DEVICE_NAME_BYTES`]. A letter with an accent takes
    /// two bytes or more, and an emoji takes at least three.
    TooLong,
    /// It has a line break or another control character, or a `|`.
    BadCharacter,
}

impl fmt::Display for BadDeviceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "the device name is empty",
            Self::TooLong => "the device name is longer than 64 UTF-8 bytes",
            Self::BadCharacter => "the device name has a control character or a |",
        })
    }
}

impl std::error::Error for BadDeviceName {}

/// The name as the account keeps it, in Unicode's composed form (NFC), or why
/// the account can't take it. It sends nothing, so an app can check a name while
/// the person types it.
pub fn checked_device_name(name: &str) -> Result<String, BadDeviceName> {
    let name = to_nfc(name);
    if name.is_empty() {
        Err(BadDeviceName::Empty)
    } else if name.len() > MAX_DEVICE_NAME_BYTES {
        Err(BadDeviceName::TooLong)
    } else if name.contains('|') || name.chars().any(char::is_control) {
        Err(BadDeviceName::BadCharacter)
    } else {
        Ok(name)
    }
}

/// The body of the request, for a name from [`checked_device_name`].
#[derive(Serialize)]
#[cfg_attr(not(feature = "daemon-host"), doc(hidden))]
pub struct DeviceNameUpdate<'a> {
    /// The new name.
    pub name: &'a str,
}

/// Why the account didn't take the new name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviceNameError {
    /// The name was invalid locally or the service refused the request.
    BadRequest,
    /// The service could not authenticate the device bearer.
    AuthFailed,
    /// The device bearer was revoked or is no longer current.
    Revoked,
    /// The device bearer has expired.
    TokenExpired,
    /// The service did not recognize the route.
    NotSupported,
    /// The service no longer takes requests from a program this old (HTTP 426).
    AppTooOld,
    /// The service failed to store the name.
    Internal,
    /// The request could not be completed or the service sent an unexpected reply.
    Transport,
}

impl DeviceNameError {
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

impl fmt::Display for DeviceNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadRequest => "the account service can't take this device name",
            Self::AuthFailed => "the account service could not authenticate the device bearer",
            Self::Revoked => "the device bearer was revoked",
            Self::TokenExpired => "the device bearer has expired",
            Self::NotSupported => "the account service doesn't support renaming",
            Self::AppTooOld => "this version is too old for the account service",
            Self::Internal => "the account service failed to store the device name",
            Self::Transport => "the request to rename the device failed",
        })
    }
}

impl std::error::Error for DeviceNameError {}

impl From<CapabilitiesError> for DeviceNameError {
    fn from(error: CapabilitiesError) -> Self {
        match error {
            CapabilitiesError::BadRequest => Self::BadRequest,
            CapabilitiesError::AuthFailed => Self::AuthFailed,
            CapabilitiesError::Revoked => Self::Revoked,
            CapabilitiesError::TokenExpired => Self::TokenExpired,
            CapabilitiesError::NotSupported => Self::NotSupported,
            CapabilitiesError::AppTooOld => Self::AppTooOld,
            CapabilitiesError::Internal => Self::Internal,
            CapabilitiesError::Transport => Self::Transport,
        }
    }
}

/// Change this device's name in its account. The service takes the same name
/// again without an error. A name that [`checked_device_name`] refuses ends as
/// [`DeviceNameError::BadRequest`] before anything is sent. This call does not
/// follow redirects or retry.
pub async fn update_device_name(
    config: &RendezvousConfig,
    device_token: &str,
    name: &str,
) -> Result<(), DeviceNameError> {
    let name = checked_device_name(name).map_err(|_| DeviceNameError::BadRequest)?;
    let url = device_route_url(&config.control_url, DEVICE_NAME_PATH)
        .ok_or(DeviceNameError::Transport)?;
    put(url, device_token, &DeviceNameUpdate { name: &name })
        .await
        .map_err(DeviceNameError::from)
}

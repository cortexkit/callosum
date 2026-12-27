//! Optional copy information for calls to the account service.

use reqwest::header::{HeaderValue, InvalidHeaderValue};
use serde_json::Value;

pub(crate) const HEADER: &str = "ck-device-copy";

/// A caller-supplied value of `CK-Device-Copy`. Unset by default on all clients.
#[derive(Clone)]
pub struct DeviceCopy(HeaderValue);

impl DeviceCopy {
    /// Use the exact header text supplied by the caller.
    pub fn from_header(text: &str) -> Result<Self, InvalidHeaderValue> {
        HeaderValue::from_str(text).map(Self)
    }

    pub(crate) fn value(&self) -> HeaderValue {
        self.0.clone()
    }
}

/// The service says that another computer took over using this device's own key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SameKeyReplacement {
    pub at_ms: u64,
}

impl SameKeyReplacement {
    /// Read a lower-numbered copy's refusal to start or finish sign-in.
    pub fn from_sign_in_refusal(status: u16, body: &Value) -> Option<Self> {
        (status == 409 && body["error"] == "device_replaced")
            .then(|| Self::from_replaced_by(&body["replaced_by"]))
            .flatten()
    }

    pub(crate) fn from_replaced_by(body: &Value) -> Option<Self> {
        if body["same_key"].as_bool() != Some(true) {
            return None;
        }
        let at_ms = fed_core::rdv::DecimalString::new(body["at_ms"].as_str()?)
            .ok()?
            .parse_u64()
            .ok()?;
        i64::try_from(at_ms).ok()?;
        Some(Self { at_ms })
    }
}

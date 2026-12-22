//! Pairing with a computer from the text of its QR code.

use serde_json::Value;

use crate::{
    device::Device,
    protocol::{Fault, Replies},
};

/// Pair this device with the computer whose QR code says `code`.
///
/// The client library has no function for this side of QR pairing yet, so this
/// always answers `not_built_yet`.
pub(crate) async fn pair(
    _device: &Device,
    _code: &str,
    _replies: &Replies,
) -> Result<Value, Fault> {
    Err(Fault::new(
        "not_built_yet",
        "pairing by QR code isn't built yet",
    ))
}

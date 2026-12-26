//! The removal of a paired device, as the readers of the paired devices and the
//! subscribers to removals see it.

use fed_core::identity::PublicKey;
use serde::Serialize;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PairedTombstone {
    pub fingerprint: String,
    pub removal_id: String,
}

impl PairedTombstone {
    pub fn from_record(key: PublicKey, record: &fed_core::rdv::LocalTombstoneRecord) -> Self {
        Self {
            fingerprint: key.fingerprint(),
            removal_id: format!(
                "{}:{}:{}",
                record.issued_at_ms.as_str(),
                record
                    .supersession_generation
                    .as_ref()
                    .map_or("permanent", fed_core::rdv::DecimalString::as_str),
                record.generation.as_str()
            ),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DeviceRemovedEvent {
    pub fingerprint: String,
    pub removal_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub box_id: Option<String>,
}

impl DeviceRemovedEvent {
    pub fn new(tombstone: PairedTombstone, box_id: Option<String>) -> Self {
        Self {
            fingerprint: tombstone.fingerprint,
            removal_id: tombstone.removal_id,
            box_id,
        }
    }
}

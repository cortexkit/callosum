use super::{
    device_approval::{PairMetadata, Ulid, X25519PublicKey},
    DecimalString, MessageError,
};
use serde::{Deserialize, Serialize};

pub const COMPUTER_ADDED_CAPABILITY: &str = "computer-added-v1";
/// A computer that counts one added by code as confirmed by a person, so that Agents and
/// Projects there vouches for its key. Without that, a new computer can't read the shared
/// list past the entries of a computer that is switched off.
pub const ADDED_VOUCH_CAPABILITY: &str = "added-vouch-v1";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputerAdded {
    pub notice_id: String,
    pub server_seq: DecimalString,
    pub add: ComputerAddedView,
}

impl std::fmt::Debug for ComputerAdded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ComputerAdded")
            .field("server_seq", &self.server_seq)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputerAddedView {
    pub request_id: String,
    pub account: String,
    pub state: ComputerAddedState,
    device_id: String,
    name: String,
    platform: String,
    network: AddedNetwork,
    approved_at_ms: DecimalString,
    works_at_ms: DecimalString,
    approved_by: AddedBy,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputerAddedState {
    Waiting,
    Ready,
    Joined,
    Cancelled,
    Expired,
    #[serde(other)]
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AddedNetwork {
    Same,
    SameProved,
    #[serde(other)]
    Other,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AddedBy {
    device_id: String,
    name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputerAddedAck {
    pub seq: DecimalString,
    pub notice_id: String,
}

fn validate_receipt(id: &str, seq: &DecimalString) -> Result<(), MessageError> {
    if id.parse::<Ulid>().is_err() || seq.parse_u64()? == 0 {
        return Err(MessageError::Validation(
            "invalid computer addition notice id or sequence".into(),
        ));
    }
    Ok(())
}

impl ComputerAdded {
    pub(crate) fn validate(&self) -> Result<(), MessageError> {
        validate_receipt(&self.notice_id, &self.server_seq)?;
        let add = &self.add;
        if add.account.parse::<Ulid>().is_err()
            || add.request_id.parse::<Ulid>().is_err()
            || add.device_id.parse::<X25519PublicKey>().is_err()
            || add
                .approved_by
                .device_id
                .parse::<X25519PublicKey>()
                .is_err()
            || PairMetadata::new(&add.name, &add.platform, None, Vec::new()).is_err()
            || add.works_at_ms.parse_u64()? < add.approved_at_ms.parse_u64()?
        {
            return Err(MessageError::Validation(
                "invalid computer addition notice".into(),
            ));
        }
        Ok(())
    }
}

impl ComputerAddedAck {
    pub(crate) fn validate(&self) -> Result<(), MessageError> {
        validate_receipt(&self.notice_id, &self.seq)
    }
}

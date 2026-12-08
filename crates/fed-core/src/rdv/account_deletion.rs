//! Account deletion views shared by HTTP replies and signed control notices.

use serde::{Deserialize, Deserializer, Serialize};

use super::device_approval::{Decimal, PositiveDecimal, Ulid};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DeletionState {
    Pending,
    Cancelled,
    Erasing,
    Erased,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DeletionHold {
    CoverageIncomplete,
    SecurityEmailUnavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeletionView {
    pub deletion_id: String,
    pub account: String,
    pub state: DeletionState,
    pub state_version: String,
    pub created_at_ms: String,
    pub execute_after_ms: String,
    #[serde(deserialize_with = "required_nullable")]
    pub automatic_hold: Option<DeletionHold>,
    pub requested_method: String,
    #[serde(deserialize_with = "required_nullable")]
    pub cancel_reason: Option<String>,
}

fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}

impl DeletionView {
    pub fn validate(&self) -> Result<(), String> {
        self.deletion_id
            .parse::<Ulid>()
            .map_err(|e| e.to_string())?;
        self.account.parse::<Ulid>().map_err(|e| e.to_string())?;
        self.state_version
            .parse::<PositiveDecimal>()
            .map_err(|e| e.to_string())?;
        for timestamp in [&self.created_at_ms, &self.execute_after_ms] {
            timestamp.parse::<Decimal>().map_err(|e| e.to_string())?;
        }
        if self.cancel_reason.is_some() != (self.state == DeletionState::Cancelled) {
            return Err("only a cancelled deletion has a cancel reason".into());
        }
        Ok(())
    }
}

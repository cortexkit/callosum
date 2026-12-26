//! What a guard's stored answer says, and the kind of key that signs records.

use cortexkit_fleet_records::{
    result::{ResultRecord, State},
    Record,
};

pub const FLEET_RECORD_KIND: &str = "fleet_record_ed25519";

/// Whether the answer says that the deny a lift names isn't here yet.
pub fn lacks_deny(answer: &ResultRecord) -> bool {
    answer.state == State::Waiting && answer.reason.as_deref() == Some("deny_unknown")
}

/// What a stored answer says about its record.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    Settled,
    /// The guard looked at a lift and doesn't have its deny.
    LacksDeny,
    /// The guard is still waiting and has not decided anything yet.
    Open,
}

pub fn read_answer(answer: &[u8]) -> Answer {
    match Record::decode(answer) {
        Ok(Record::Result(result)) if result.state != State::Waiting => Answer::Settled,
        Ok(Record::Result(result)) if lacks_deny(&result) => Answer::LacksDeny,
        _ => Answer::Open,
    }
}

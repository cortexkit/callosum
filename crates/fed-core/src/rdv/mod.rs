//! rdv-wire pure logic: strict JSON, typed message vocabulary, signing, proof of
//! possession helpers, candidate hygiene, dial planning, and tombstone/session
//! decision rules.

pub mod account_deletion;
pub mod approval_key;
pub mod approval_notices;
pub mod approval_wire;
mod computer_added;
pub mod device_approval;
pub mod device_record;
pub mod json;
pub mod message;
pub mod policy;

pub use approval_notices::*;
pub use computer_added::*;
pub use device_record::*;
pub use json::{canonical_bytes, canonical_string, parse as parse_json, to_nfc, JsonError};
pub use message::*;
pub use policy::*;

/// Registry capability announced by devices that serve federation traffic.
pub const FED_SERVE_CAPABILITY: &str = "fed-serve";

/// The assertion freshness window used by fed for new org-grant sessions.
/// These values are shared with the org-grant contract and are deliberately
/// named in fed-core so every boundary uses the same clock formula.
pub const ASSERTION_TTL_MS: u64 = 300_000;
/// Established sessions may remain reachable for this additional grace window.
pub const ASSERTION_GRACE_MS: u64 = 1_800_000;
/// Extra time allowed for ledgered effects to settle after the dispatch bound.
pub const DRAIN_SETTLE_BUDGET_MS: u64 = 1_000;
/// Terminal returned when membership closes before a new effect is admitted.
pub const FED_SUSPENDED_TERMINAL: &str = "fed_suspended";

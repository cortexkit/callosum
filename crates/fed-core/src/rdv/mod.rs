//! rdv-wire pure logic: strict JSON, typed message vocabulary, signing, proof of
//! possession helpers, candidate hygiene, dial planning, and tombstone/session
//! decision rules.

pub mod device_record;
pub mod json;
pub mod message;
pub mod policy;

pub use device_record::*;
pub use json::{canonical_bytes, canonical_string, parse as parse_json, JsonError};
pub use message::*;
pub use policy::*;

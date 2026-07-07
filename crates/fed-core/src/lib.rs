//! InterSUBC federation core: pure protocol logic per `docs/fed-wire.md` (r3).
//!
//! This crate owns everything below the subc wiring: device identity and
//! fingerprints (§4), profile v1.5 parsing/validation (§13), the Noise IK session
//! layer over outer records (§2–§3), and — in later slices — the fed-frame
//! codec (§5) and catalog filter/translate (§7). `fed-module` composes these
//! with the subc loopback side.

#![forbid(unsafe_code)]

pub mod catalog;
pub mod frame;
pub mod identity;
pub mod profile;
pub mod session;
pub mod strict_json;
pub mod transport;

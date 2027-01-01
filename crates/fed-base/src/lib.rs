//! Values and small helpers of callosum's module that need neither its store
//! nor a connection. The crates `fed-store`, `fed-runtime` and `fed-module`
//! build on it.

#![forbid(unsafe_code)]

pub mod account_adds;
pub mod account_online;
// The profile for approval keys has no caller yet: a phone with an Android
// proof can't register one.
#[allow(dead_code, unused_imports)]
pub mod android_attest;
pub mod approval_public_key;
pub mod backoff;
pub mod blocking;
pub mod claims;
pub mod device_access;
pub mod devices_read;
pub mod fleet_carrier;
pub mod hub;
pub mod lock_poison;
pub mod pair_join;
pub mod paired_devices_read;
pub mod release_proof;
pub mod roster;
pub mod sharing;
pub mod tap_key;
pub mod wake;

#[cfg(any(test, feature = "fault-hooks"))]
pub mod test_log;

#[cfg(any(test, feature = "fault-hooks"))]
pub mod source_scan;

#[cfg(any(test, feature = "fault-hooks"))]
#[path = "source_scan/context.rs"]
pub mod source_scan_context;

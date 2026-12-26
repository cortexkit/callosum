//! The store of callosum's module, and what every commit to it has to go
//! through: the signals to the watches, the proofs of Android phones and the
//! confirmations that are kept for later steps. The module that runs on it is
//! in `fed-runtime`.

#![forbid(unsafe_code)]

pub mod android_proof;
pub mod kept_yes;
pub mod management_watch;
pub mod qr_pairing;
pub mod store;

#[cfg(any(test, feature = "fault-hooks"))]
pub mod fixture;

use fed_base::{
    android_attest, approval_public_key, blocking, claims, device_access, devices_read,
    fleet_carrier, hub, lock_poison, pair_join, paired_devices_read, release_proof, roster,
    sharing, tap_key,
};
#[cfg(test)]
use fed_base::{source_scan, source_scan_context, test_log};

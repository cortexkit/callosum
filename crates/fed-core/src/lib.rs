//! Core of callosum's peer protocol: pure protocol logic per `docs/fed-wire.md`
//! and `docs/rdv-wire.md`.
//!
//! This crate owns everything below the subc wiring: device identity and
//! fingerprints, profile parsing and validation, the Noise IK session layer over
//! outer records, fed-frame and catalog logic, and the cloud rendezvous
//! vocabulary (strict JSON, signed account-state verification, dual proof of
//! possession, candidate hygiene, and pure session/dial decisions).
//! `fed-module` composes these pieces with the subc loopback side.

#![forbid(unsafe_code)]

pub mod app_attest;
pub mod app_version;
pub mod approval_key;
pub mod atomic_file;
pub mod authority_digest;
pub mod bridge;
pub mod catalog;
pub mod causes;
pub mod cpair;
pub mod frame;
pub mod identity;
pub mod introduce;
pub mod pairing;
pub mod phrases;
pub mod profile;
pub mod rdv;
pub mod remote_pair;
pub mod remote_pair_batch;
pub mod session;
pub mod share;
pub mod strict_json;
pub mod time;
pub mod transport;

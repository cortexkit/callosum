//! fed-module library surface: everything the binary composes, exported so
//! integration tests (in-process daemons, e2e rigs) drive the same code paths
//! the production binary runs.

#![forbid(unsafe_code)]

pub mod cli;
pub mod forwarder;
pub mod ledger;
pub mod rdv_control;
pub mod rdv_relay;
pub mod recovery;
pub mod reexport;
pub mod roster;
pub mod runtime;
pub mod store;
pub mod subc;

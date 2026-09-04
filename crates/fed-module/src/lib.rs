//! fed-module library surface: everything the binary composes, exported so
//! integration tests (in-process daemons, e2e rigs) drive the same code paths
//! the production binary runs.

#![forbid(unsafe_code)]

/// Local management operation that reads this device's public federation identity.
pub const IDENTITY_READ_OPERATION: &str = "callosum.identity_read";

/// Local management operation that reads a same-account device's push address.
pub const PUSH_DEVICE_READ_OPERATION: &str = "callosum.push_device_read";

pub mod admission;
pub mod cli;
pub mod forwarder;
pub mod ledger;
mod profile_health;
pub mod rdv_control;
pub mod rdv_relay;
pub mod reachability;
pub mod recovery;
pub mod reexport;
pub mod roster;
pub mod runtime;
pub mod store;
pub mod subc;
mod wan_mapping;

pub use admission::{
    admission_facts_depth, admission_facts_size, assert_admission_facts_budget,
    maximal_member_admission_facts, member_admission_facts, service_admission_facts,
    verify_org_transport_binding, A4AdmissionInputs, AccountJwksVerifier, EnrolledServicePubkey,
    JwtVerificationError, OrgBindingRefusal, OrgTransportAdmission, OrgTransportBindingInputs,
    OrgTransportGate, OrgTransportInputs, ServiceJwtClaims, ServicePubkeyLookup,
    ServicePubkeyLookupError, ServiceTransportBinding,
};

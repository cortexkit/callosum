#[path = "../common/mod.rs"]
mod common;

// The script regressions live beside the shared helpers but run only in this
// target: `common` is also compiled into other test targets, which would run
// every script again.
#[path = "../common/audit_scripts.rs"]
mod audit_scripts;

mod aft_federation_e2e;
// Renaming the included child module would change test paths beyond the suite prefix.
#[allow(clippy::module_inception)]
mod build_script;
mod ckdev_binary_guard;
mod device_class;
mod effect_status_list_packing;
mod fed_cli;
mod fed_wire_conformance_budget;
mod fed_wire_conformance_dedup;
mod fed_wire_conformance_effects_v2;
mod fed_wire_conformance_origin_14;
mod fed_wire_conformance_origin_14b;
mod fed_wire_conformance_origin_14c;
mod fed_wire_conformance_origin_smoke;
mod fed_wire_conformance_refusals;
mod fed_wire_conformance_smoke;
mod fed_wire_conformance_surface;
mod launch_nonce_readers;
mod ledger_confirmations;
mod n1_ceremony_binding;
mod n1_session_facts;
mod n1_structural_guards;
mod qr_pairing;
mod quota_federation_e2e;
mod r2_structural_guards;
mod rig_ports;
mod rig_profile_guard;
mod room2_exposure_preflight;
mod serving_drain_e2e;
mod sqlite_memstatus;
mod two_daemon_e2e;
mod wan_acceptance;
mod wan_mutating;

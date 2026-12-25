#[path = "../common/mod.rs"]
mod common;

// The script regressions live beside the shared helpers but are declared
// only in this target, so they run once: other test targets include `common`
// without them.
#[path = "../common/audit_scripts.rs"]
mod audit_scripts;

mod aft_federation_e2e;
// Renaming the included child module would change test paths beyond the suite prefix.
#[allow(clippy::module_inception)]
mod build_script;
mod ckdev_binary_guard;
mod desktop_approval;
mod device_class;
mod doctor;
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
mod federated_scopes;
mod fleet_share_relay;
mod identity_read_e2e;
mod internet_tls_guards;
mod introduce;
mod launch_nonce_readers;
mod ledger_confirmations;
mod link_kem_guards;
mod n1_structural_guards;
mod provider_route_binds;
mod qr_pairing;
mod quota_federation_e2e;
mod r2_structural_guards;
mod reference_leaf;
mod registration_exit;
mod remote_pairing;
mod restart_catalog;
mod rig_ports;
mod rig_profile_guard;
mod room2_exposure_preflight;
mod serving_drain_e2e;
mod share_coexistence;
mod signing_root_guards;
mod source_scan;
mod sqlite_memstatus;
mod std_lock_interop;
mod test_includes;
mod test_support_guards;
mod two_daemon_e2e;
mod vault_transport_guards;
mod wan_acceptance;
mod wan_mutating;
#[cfg(windows)]
mod windows_program_info;

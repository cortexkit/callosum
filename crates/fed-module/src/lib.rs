//! What the program and its integration tests (in-process daemons, end-to-end
//! rigs) name of the module. The module itself is in `fed-runtime`, its store in
//! `fed-store`, and the values both share in `fed-base`.

#![forbid(unsafe_code)]

pub mod cli;

pub use fed_base::blocking;
pub use fed_runtime::{account_devices_read, ACCOUNT_DEVICES_READ_OPERATION};
pub use fed_runtime::{
    admission, computer_pairing, computers_read, config_consent, consent_key, consent_statement,
    cpair_runtime, device_approvals, device_names, devices_read, devices_watch, doctor,
    effect_status_list, fleet_carrier, forwarder, hub, leaf_bridge, ledger, local_approval_key,
    management_watch, new_computer_join, notice, pair_join, paired_devices_read, pairing_qr,
    peer_keys, presence, rdv_control, rdv_pending, rdv_relay, rdv_renew, reachability, reexport,
    remote_pair_runtime, remote_pairing, remote_pairing_batch, remote_providers, replacement,
    roster, runtime, secret_ops, secret_source, settings, sharing, signing_keys, subc, tap_key,
    trust_management, vault_approval_key, wake,
};
pub use fed_runtime::{
    admission_facts_depth, admission_facts_size, assert_admission_facts_budget,
    maximal_member_admission_facts, member_admission_facts, service_admission_facts,
    verify_org_transport_binding, A4AdmissionInputs, AccountJwksVerifier, EnrolledServicePubkey,
    JwtVerificationError, OrgBindingRefusal, OrgTransportAdmission, OrgTransportBindingInputs,
    OrgTransportGate, OrgTransportInputs, ServiceJwtClaims, ServicePubkeyLookup,
    ServicePubkeyLookupError, ServiceTransportBinding,
};
pub use fed_runtime::{
    ACCOUNT_PIN_READ_OPERATION, ACCOUNT_READ_OPERATION, APPROVAL_KEY_CONFIRM_OPERATION,
    DEVICES_READ_OPERATION, DEVICES_WATCH_OPERATION, DEVICE_NAMES_OPERATION, HUB_READ_OPERATION,
    HUB_SET_OPERATION, HUB_WATCH_OPERATION, IDENTITY_READ_OPERATION, INTRODUCE_OPERATION,
    LEAF_BRIDGE_OPEN_OPERATION, PAIRED_DEVICES_READ_OPERATION, PAIRED_DEVICES_WATCH_OPERATION,
    PAIRING_CANCEL_OPERATION, PAIRING_CANDIDATES_READ_OPERATION,
    PAIRING_CANDIDATES_WATCH_OPERATION, PAIRING_COMPUTER_CONFIRM_OPERATION,
    PAIRING_COMPUTER_OPEN_OPERATION, PAIRING_COMPUTER_WATCH_OPERATION, PAIRING_QR_CANCEL_OPERATION,
    PAIRING_QR_CONFIRM_OPERATION, PAIRING_QR_OPEN_OPERATION, PAIRING_QR_WATCH_OPERATION,
    PEER_KEYS_WATCH_OPERATION, PUSH_DEVICE_READ_OPERATION, PUSH_SUBMIT_OPERATION,
    PUSH_TARGETS_READ_OPERATION, REMOTE_PAIRING_CANCEL_OPERATION,
    REMOTE_PAIRING_CANDIDATES_READ_OPERATION, REMOTE_PAIRING_CONFIRM_OPERATION,
    REMOTE_PAIRING_OPEN_OPERATION, REMOTE_PAIRING_PERMISSION_SET_OPERATION,
    REMOTE_PAIRING_WATCH_OPERATION, REMOTE_PROVIDERS_READ_OPERATION,
    REMOTE_PROVIDERS_WATCH_OPERATION, RENAME_OPERATION, REPLACEMENT_KEEP_OPERATION,
    REPLACEMENT_READ_OPERATION, REPLACEMENT_WATCH_OPERATION, SHARED_PERMISSIONS_USE_OPERATION,
    SHARING_SET_OPERATION, START_ANEW_OPERATION, UNPAIR_OPERATION, VAULT_HOLD_CLEAR_OPERATION,
};
pub use fed_store::{android_proof, kept_yes, store};

// The commands use these too; nothing outside of this crate does.
use fed_runtime::{device_name, qr_pairing, trust_confirmation};

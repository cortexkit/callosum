//! The running module: its peers, calls and subscriptions, the shared
//! permissions, pairing, and the connection to the account service. The program
//! `ck-callosum` in `fed-module` composes it.

#![forbid(unsafe_code)]

/// Local management operation that reads this device's public federation identity.
pub const IDENTITY_READ_OPERATION: &str = "callosum.identity_read";

/// Local management operation that reads the enrolled CortexKit account id.
pub const ACCOUNT_READ_OPERATION: &str = "callosum.account_read";
/// Local management query reading the current account's signed device list.
pub const ACCOUNT_DEVICES_READ_OPERATION: &str = "callosum.account_devices_read";
pub mod account_devices_read;
/// Local management operation that changes this computer's registry name.
pub const RENAME_OPERATION: &str = "callosum.rename";
pub const ACCOUNT_PIN_READ_OPERATION: &str = "callosum.account_pin_read";
pub const HUB_READ_OPERATION: &str = "callosum.hub_read";
pub const HUB_WATCH_OPERATION: &str = "callosum.hub_watch";
pub const HUB_SET_OPERATION: &str = "callosum.hub_set";
pub mod hub;
/// Local management operation that opens a leaf bridge to the hub computer
/// and answers the loopback port ck-bus dials (fed-wire §3.9).
pub const LEAF_BRIDGE_OPEN_OPERATION: &str = "callosum.leaf_bridge_open";
pub mod leaf_bridge;

/// Local management inventory for the operator's Devices and Home screens.
pub const DEVICES_READ_OPERATION: &str = "callosum.devices_read";
/// Local management query mapping paired device fingerprints to their names and classes.
pub const DEVICE_NAMES_OPERATION: &str = "callosum.device_names";
/// The same inventory as a watch: a full snapshot at once, then a fresh one
/// whenever device status changes.
pub const DEVICES_WATCH_OPERATION: &str = "callosum.devices_watch";

pub const PAIRING_QR_OPEN_OPERATION: &str = "callosum.pairing_qr_open";
pub const PAIRING_QR_WATCH_OPERATION: &str = "callosum.pairing_qr_watch";
pub const PAIRING_QR_CONFIRM_OPERATION: &str = "callosum.pairing_qr_confirm";
pub const PAIRING_QR_CANCEL_OPERATION: &str = "callosum.pairing_qr_cancel";

/// Local management query listing the account's computers this one could pair with.
pub const PAIRING_CANDIDATES_READ_OPERATION: &str = "callosum.pairing_candidates_read";
/// Local management watch over the same account computer candidates.
pub const PAIRING_CANDIDATES_WATCH_OPERATION: &str = "callosum.pairing_candidates_watch";
/// Local management mutation that removes a peer from the profile and the roster.
pub const UNPAIR_OPERATION: &str = "callosum.unpair";
pub const START_ANEW_OPERATION: &str = "callosum.start_anew";
/// Local management mutation that opens a computer pairing window (fed-wire §3.8).
pub const PAIRING_COMPUTER_OPEN_OPERATION: &str = "callosum.pairing_computer_open";
/// Local management watch over one computer pairing window.
pub const PAIRING_COMPUTER_WATCH_OPERATION: &str = "callosum.pairing_computer_watch";
/// Local management mutation carrying the operator's answer to a computer pairing code.
pub const PAIRING_COMPUTER_CONFIRM_OPERATION: &str = "callosum.pairing_computer_confirm";
/// Local management mutation that cancels a QR or computer pairing window.
pub const PAIRING_CANCEL_OPERATION: &str = "callosum.pairing_cancel";
pub const REMOTE_PAIRING_OPEN_OPERATION: &str = "callosum.remote_pairing_open";
pub const APPROVAL_KEY_CONFIRM_OPERATION: &str = "callosum.approval_key_confirm";
pub const COMPANION_AUTHORIZE_OPERATION: &str = "callosum.companion_authorize";
pub const REMOTE_PAIRING_WATCH_OPERATION: &str = "callosum.remote_pairing_watch";
pub const REMOTE_PAIRING_CONFIRM_OPERATION: &str = "callosum.remote_pairing_confirm";
pub const REMOTE_PAIRING_CANCEL_OPERATION: &str = "callosum.remote_pairing_cancel";
pub const REMOTE_PAIRING_CANDIDATES_READ_OPERATION: &str =
    "callosum.remote_pairing_candidates_read";
/// Introduces two paired computers to each other (fed-wire §3.12).
pub const INTRODUCE_OPERATION: &str = "callosum.introduce";
pub const REMOTE_PAIRING_PERMISSION_SET_OPERATION: &str = "callosum.remote_pairing_permission_set";
pub const VAULT_HOLD_CLEAR_OPERATION: &str = "callosum.vault_hold_clear";
pub const SHARED_PERMISSIONS_USE_OPERATION: &str = "callosum.shared_permissions_use";
pub mod remote_pairing;
pub mod remote_pairing_batch;

/// Local management operation that reads a same-account device's push address.
pub const PUSH_DEVICE_READ_OPERATION: &str = "callosum.push_device_read";
pub const PUSH_TARGETS_READ_OPERATION: &str = "callosum.push_targets_read";
/// Local watch of the caller-filtered `callosum.peer_keys_read` snapshot.
pub const PEER_KEYS_WATCH_OPERATION: &str = "callosum.peer_keys_watch";
pub const PAIRED_DEVICES_READ_OPERATION: &str = "callosum.paired_devices_read";
pub const PAIRED_DEVICES_WATCH_OPERATION: &str = "callosum.paired_devices_watch";
/// Local-only operations for whether this computer was replaced (`replacement/v1`).
pub const REPLACEMENT_READ_OPERATION: &str = "callosum.replacement_read";
pub const REPLACEMENT_WATCH_OPERATION: &str = "callosum.replacement_watch";
pub const REPLACEMENT_KEEP_OPERATION: &str = "callosum.replacement_keep";
pub const REMOTE_PROVIDERS_READ_OPERATION: &str = "callosum.remote_providers_read";
pub const REMOTE_PROVIDERS_WATCH_OPERATION: &str = "callosum.remote_providers_watch";

/// Local management operation that submits a sealed push through rendezvous.
pub const PUSH_SUBMIT_OPERATION: &str = "callosum.push_submit";

use fed_base::account_online;
pub mod admission;
mod cause_reply;
use fed_base::android_attest;
use fed_base::approval_public_key;
pub mod approvers;
use fed_base::backoff;
pub use fed_base::blocking;
pub use fed_store::android_proof;
#[path = "claim_names.rs"]
pub mod claims;
pub mod cli;
pub mod computer_link;
pub mod computer_pairing;
pub mod computers_read;
pub mod computers_seen;
pub mod config_consent;
pub mod consent_key;
pub mod consent_statement;
pub mod cpair_runtime;
use fed_base::device_access;
pub mod device_approvals;
pub mod device_name;
pub mod device_names;
pub mod devices_read;
#[cfg(test)]
#[path = "../../fed-module/tests/support/hybrid_tls.rs"]
mod hybrid_tls;
#[path = "runtime/remote_pair.rs"]
pub mod remote_pair_runtime;
#[path = "sharing_operation.rs"]
pub mod sharing;
pub mod signing_keys;
pub mod trust_confirmation;
pub mod trust_management;
pub const SHARING_SET_OPERATION: &str = sharing::OPERATION;
pub mod devices_watch;
pub mod doctor;
pub(crate) mod effect_status_hold;
pub mod effect_status_list;
#[cfg(any(test, feature = "fault-hooks"))]
pub mod fixture;
pub mod fleet_carrier;
pub mod forwarder;
mod watch_snapshot;
pub use fed_store::kept_yes;
pub mod ledger;
mod listener_rate;
pub mod local_approval_key;
use fed_base::lock_poison;
pub mod management_watch;
pub mod notice;
pub mod pair_join;
pub use pair_join::new_computer_join;
pub mod computer_read;
pub mod computer_update;
pub mod paired_devices_read;
pub mod pairing_qr;
pub mod peer_keys;
pub mod presence;
mod presence_statement;
pub mod qr_pairing;
pub mod rdv_control;
pub mod rdv_relay;
pub mod rdv_renew;
pub mod reachability;
#[cfg(test)]
mod recovery;
pub mod reexport;
pub mod remote_providers;
pub mod removal_other;
pub mod replacement;
pub mod restore_status;
pub mod roster;
pub mod runtime;
pub mod secret_ops;
pub mod secret_source;
pub mod settings;
pub use fed_store::store;
#[cfg(test)]
mod store_runtime_tests;
pub mod subc;
mod subscription;
pub mod tap_key;
pub mod vault_approval_key;
pub use fed_base::wake;
mod wan_mapping;

pub use admission::{
    admission_facts_depth, admission_facts_size, assert_admission_facts_budget,
    maximal_member_admission_facts, member_admission_facts, service_admission_facts,
    verify_org_transport_binding, A4AdmissionInputs, AccountJwksVerifier, EnrolledServicePubkey,
    JwtVerificationError, OrgBindingRefusal, OrgTransportAdmission, OrgTransportBindingInputs,
    OrgTransportGate, OrgTransportInputs, ServiceJwtClaims, ServicePubkeyLookup,
    ServicePubkeyLookupError, ServiceTransportBinding,
};

#[cfg(test)]
use fed_base::source_scan;

#[cfg(test)]
use fed_base::source_scan_context;

#[cfg(test)]
mod split_module_source_tests;

#[cfg(test)]
mod logger_name_tests {
    /// Every source file that logs, paired with the one `tracing` target its
    /// lines are emitted under. The fleet logger turns a target into the
    /// logger name `callosum.<target>`; `main.rs` uses the module id itself,
    /// which the logger renders as the bare root `callosum`.
    const LOGGING_FILES: &[(&str, &str, &str)] = &[
        ("approvers.rs", include_str!("approvers.rs"), "approvers"),
        (
            "removal_other/browser.rs",
            include_str!("removal_other/browser.rs"),
            "device-removal",
        ),
        (
            "blocking.rs",
            include_str!("../../fed-base/src/blocking.rs"),
            "blocking",
        ),
        ("forwarder.rs", include_str!("forwarder.rs"), "forwarder"),
        (
            "forwarder/effect_registry.rs",
            include_str!("forwarder/effect_registry.rs"),
            "forwarder",
        ),
        ("ledger.rs", include_str!("ledger.rs"), "ledger"),
        (
            "pair_join.rs",
            include_str!("pair_join.rs"),
            "secret-source",
        ),
        (
            "main.rs",
            include_str!("../../fed-module/src/main.rs"),
            "callosum",
        ),
        ("presence.rs", include_str!("presence.rs"), "presence"),
        (
            "management_watch.rs",
            include_str!("management_watch.rs"),
            "management-watch",
        ),
        (
            "rdv_control.rs",
            include_str!("rdv_control.rs"),
            "rdv-control",
        ),
        (
            "rdv_control/candidates.rs",
            include_str!("rdv_control/candidates.rs"),
            "rdv-control",
        ),
        (
            "rdv_control/local_network.rs",
            include_str!("rdv_control/local_network.rs"),
            "rdv-control",
        ),
        (
            "rdv_control/local_network_refusal.rs",
            include_str!("rdv_control/local_network_refusal.rs"),
            "rdv-control",
        ),
        (
            "rdv_control/device_notices.rs",
            include_str!("rdv_control/device_notices.rs"),
            "rdv-control",
        ),
        (
            "fed-client/control/engine.rs",
            include_str!("../../fed-client/src/control/engine.rs"),
            "rdv-control",
        ),
        (
            "fed-client/control/relay.rs",
            include_str!("../../fed-client/src/control/relay.rs"),
            "rdv-control",
        ),
        (
            "fed-client/control/signaling.rs",
            include_str!("../../fed-client/src/control/signaling.rs"),
            "rdv-control",
        ),
        (
            "fed-client/control/state.rs",
            include_str!("../../fed-client/src/control/state.rs"),
            "rdv-control",
        ),
        (
            "fed-client/control/wire.rs",
            include_str!("../../fed-client/src/control/wire.rs"),
            "rdv-control",
        ),
        (
            "fed-client/renewal.rs",
            include_str!("../../fed-client/src/renewal.rs"),
            "rdv-renew",
        ),
        (
            "signing_keys.rs",
            include_str!("signing_keys.rs"),
            "signing-keys",
        ),
        (
            "secret_source.rs",
            include_str!("secret_source.rs"),
            "secret-source",
        ),
        (
            "secret_source/startup.rs",
            include_str!("secret_source/startup.rs"),
            "secret-source",
        ),
        (
            "secret_source/vault.rs",
            include_str!("secret_source/vault.rs"),
            "secret-source",
        ),
        (
            "reachability.rs",
            include_str!("reachability.rs"),
            "reachability",
        ),
        (
            "replacement.rs",
            include_str!("replacement.rs"),
            "replacement",
        ),
        (
            "fed-client/recovery.rs",
            include_str!("../../fed-client/src/recovery.rs"),
            "recovery",
        ),
        (
            "fed-client/terminal.rs",
            include_str!("../../fed-client/src/terminal.rs"),
            "recovery",
        ),
        ("reexport.rs", include_str!("reexport.rs"), "reexport"),
        (
            "audit_read_summary.rs",
            include_str!("../../fed-store/src/store/read_summary.rs"),
            "store",
        ),
        ("subc.rs", include_str!("subc.rs"), "subc"),
        (
            "subc/vault_diagnostics.rs",
            include_str!("subc/vault_diagnostics.rs"),
            "subc",
        ),
        (
            "subscription.rs",
            include_str!("subscription.rs"),
            "subscription",
        ),
        (
            "wake.rs",
            include_str!("../../fed-base/src/wake.rs"),
            "wake",
        ),
        (
            "wan_mapping.rs",
            include_str!("wan_mapping.rs"),
            "wan-mapping",
        ),
    ];

    fn logging_files() -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
        use crate::source_scan_context::{runtime_source, store_source};
        LOGGING_FILES.iter().copied().chain([
            ("runtime.rs", runtime_source(), "runtime"),
            ("store.rs", store_source(), "store"),
        ])
    }

    /// The fleet logger's segment rule: a lowercase ASCII letter, then only
    /// lowercase letters, digits and `-`. This mirrors `is_segment` in
    /// cortexkit-log, which is crate-private and so cannot be called here. A
    /// target that breaks the rule is not rejected by the logger: it silently
    /// collapses to the bare module root, so the component vanishes from every
    /// line and `CK_LOG` can no longer select it. Hence this fence.
    fn is_segment(segment: &str) -> bool {
        let mut chars = segment.chars();
        matches!(chars.next(), Some('a'..='z'))
            && chars.all(|character| matches!(character, 'a'..='z' | '0'..='9' | '-'))
    }

    /// Every string literal passed as `target: "..."` in `source`.
    fn targets_in(source: &str) -> Vec<&str> {
        const MARKER: &str = "target:";
        let code = crate::source_scan::code(source);
        let uncommented = crate::source_scan::without_comments(source);
        code.match_indices(MARKER)
            .filter_map(|(start, _)| {
                let rest = uncommented[start + MARKER.len()..]
                    .trim_start()
                    .strip_prefix('"')?;
                let literal_start = source.len() - rest.len();
                let len = rest.find('"').expect("target literal is closed");
                Some(&source[literal_start..literal_start + len])
            })
            .collect()
    }

    /// Every `tracing` event or `enabled!` check in `source` that does NOT
    /// open with `target:`, as a short excerpt for the failure message.
    fn untargeted_calls(source: &str) -> Vec<String> {
        let source = crate::source_scan::code(source);
        let source = source.as_str();
        const MACROS: &[&str] = &[
            "tracing::trace!(",
            "tracing::debug!(",
            "tracing::info!(",
            "tracing::warn!(",
            "tracing::error!(",
            "tracing::enabled!(",
        ];
        MACROS
            .iter()
            .flat_map(|name| {
                source.match_indices(name).filter_map(move |(start, _)| {
                    let args = source[start + name.len()..].trim_start();
                    (!args.starts_with("target:"))
                        .then(|| source[start..(start + 80).min(source.len())].to_owned())
                })
            })
            .collect()
    }

    /// The target literal check above can only inspect targets that EXIST. A
    /// call written without `target:` defaults to the crate path
    /// (`fed_module::runtime`), which the fleet logger collapses to the bare
    /// root with no error -- the same silent loss of the component, reached
    /// by omission instead of by a bad name. So every call must open with one.
    ///
    /// MUTATION: delete `target: "runtime", ` from any runtime.rs call.
    #[test]
    fn every_log_call_names_its_component_target() {
        // Planted control, checked before the real files: the matcher must
        // report a call planted without `target:`, even with whitespace before
        // its arguments, and pass one that has it. An empty result is what
        // this test asserts, so a blind matcher would otherwise pass.
        let planted = "tracing::warn!(\n    \"lost component\");\ntracing::info!(target: \"runtime\", \"kept\");";
        let found = untargeted_calls(planted);
        assert!(
            found.len() == 1 && found[0].starts_with("tracing::warn!("),
            "the untargeted-call matcher must report exactly the planted call: {found:?}"
        );
        // A `target:` inside a comment doesn't count, and a call inside a
        // comment or string isn't a call.
        assert_eq!(
            untargeted_calls("tracing::warn!(/* target: \"runtime\", */ \"lost\");").len(),
            1
        );
        assert!(untargeted_calls(
            "/* tracing::warn!(\"lost\"); */ let x = r#\"tracing::warn!(\"lost\");\"#;"
        )
        .is_empty());

        for (file, source, _) in logging_files() {
            let missing = untargeted_calls(source);
            assert!(
                missing.is_empty(),
                "{file}: tracing calls without `target:` collapse to the bare `callosum` \
                 logger: {missing:#?}"
            );
        }
    }

    #[test]
    fn every_log_target_is_a_valid_logger_segment_for_its_file() {
        // Self-test before scanning the real files, so a blind matcher fails
        // here instead of passing: the matcher must extract the target from
        // this sample, and the segment rule must refuse that mixed-case,
        // underscored name while accepting lowercase hyphenated ones.
        let planted = "tracing::warn!(target: \"Rdv_Control\", \"x\");";
        assert_eq!(targets_in(planted), vec!["Rdv_Control"]);
        assert!(
            !is_segment("Rdv_Control"),
            "an uppercase target must be refused"
        );
        assert!(is_segment("runtime") && is_segment("rdv-control"));
        assert!(
            targets_in("/* target: \"runtime\" */ let x = r#\"target: \"runtime\"\"#;").is_empty()
        );
        assert_eq!(
            targets_in("tracing::warn!(target: /* explanation */ \"Rdv_Control\", \"x\");"),
            vec!["Rdv_Control"]
        );

        for (file, source, component) in logging_files() {
            let targets = targets_in(source);
            assert!(
                !targets.is_empty(),
                "{file} has no `target:` literal to check"
            );
            for target in targets {
                assert!(
                    target.split('.').all(is_segment),
                    "{file}: log target {target:?} is not a valid logger segment and would \
                     collapse to the bare `callosum` logger"
                );
                assert_eq!(
                    target, component,
                    "{file}: log target {target:?} differs from the file's component"
                );
            }
        }
    }
}
pub mod rdv_pending;

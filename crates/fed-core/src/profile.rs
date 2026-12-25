//! Profile v1.6: immutable federation peer settings and exposure policy
//! (fed-wire §13). Live trust is owned by fed-module's durable roster.

use std::{
    collections::{BTreeMap, HashSet},
    error::Error,
    fmt,
};

use serde::Deserialize;

use crate::authority_digest::MAX_EXPOSURE_ENTRIES;
use crate::identity::PublicKey;

/// Bounds from fed-wire §6/§8: hello-advertised limits and the deadline knob.
pub const MIN_MAX_BODY_BYTES: u64 = 4096;
pub const MAX_MAX_BODY_BYTES: u64 = u32::MAX as u64;
pub const MIN_MAX_IN_FLIGHT: u64 = 1;
pub const MAX_MAX_IN_FLIGHT: u64 = 4096;
pub const MIN_MAX_SUBSCRIPTIONS: u64 = 1;
pub const MAX_MAX_SUBSCRIPTIONS: u64 = 64;
pub const MIN_KEEPALIVE_MS: u64 = 1000;
pub const MAX_KEEPALIVE_MS: u64 = 60_000;
pub const MIN_DEADLINE_MS: u64 = 1;
pub const MAX_DEADLINE_MS: u64 = 3_600_000;
pub const MIN_LEDGER_ROWS_PER_PEER: u64 = 1;
pub const MIN_LEDGER_BYTES_PER_PEER: u64 = 4096;
pub const MAX_LEDGER_DISPATCH_MAX_MS: u64 = 7_200_000;
pub const MIN_RECONNECT_GRACE_MS: u64 = 1_000;
pub const MAX_RECONNECT_GRACE_MS: u64 = 300_000;
/// Audit rows are retained for at least one hour unless the operator chooses a
/// longer forensic window.
pub const MIN_AUDIT_RETENTION_MS: u64 = 3_600_000;
/// The minimum audit-row limit is larger than a single bounded prune batch,
/// allowing the worker to delete a batch while still leaving rows below the
/// configured maximum.
pub const MIN_AUDIT_MAX_ROWS: u64 = 1_000;
/// SQLite row identifiers are signed 64-bit values, so a larger audit cap
/// cannot be represented by the backing store.
pub const MAX_AUDIT_MAX_ROWS: u64 = i64::MAX as u64;

pub const DEFAULT_MAX_BODY_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MAX_IN_FLIGHT: u64 = 64;
pub const DEFAULT_MAX_SUBSCRIPTIONS: u64 = 16;
pub const DEFAULT_KEEPALIVE_MS: u64 = 15_000;
pub const DEFAULT_DEADLINE_MS: u64 = 300_000;
pub const DEFAULT_LEDGER_RETENTION_GRACE_MS: u64 = 86_400_000;
pub const DEFAULT_MAX_LEDGER_ROWS_PER_PEER: u64 = 4096;
pub const DEFAULT_MAX_LEDGER_BYTES_PER_PEER: u64 = 268_435_456;
pub const DEFAULT_RECONNECT_GRACE_MS: u64 = 90_000;
pub const DEFAULT_AUDIT_RETENTION_MS: u64 = 2_592_000_000;
pub const DEFAULT_AUDIT_MAX_ROWS: u64 = 500_000;
pub const DEFAULT_MDNS_ADVERTISE: bool = true;
pub const DEFAULT_WAN_PORT_MAPPING: bool = true;

/// Modules callosum consumes: only static operations may be exposed, with live roster gates.
pub const CONSUMED_SERVICES: &[&str] = &["claustrum"];

/// Approving devices deposit sealed secrets and post signed approvals straight to the vault,
/// ask a vault which computer holds the account's secrets (`secret.home`), and
/// post a signed approval when a bot's GitHub App gains a repository
/// (`manifest.approve`) or when a module asks for access to a vault item
/// (`access.approve`), seal the vault's recovery passkey file after the
/// person approves its card (`recovery.passkey_seal_phone`), and, from a
/// package review, see which connections a computer already has
/// (`connect.describe`) and add a key typed on the phone (`key.deposit`, which
/// only adds and never reads, replaces or deletes). From the phone's Sign-ins
/// and keys page they list a computer's sign-ins and keys (`connectors.list`)
/// and change one there (the `manage.*` operations). The vault refuses each
/// `manage.*` change unless the phone's route carries `build_class:
/// production`, the release-build proof from App Attest (fed-wire §3.6.1).
/// `push.secrets_read` gives a phone its own secrets for opening alerts, and
/// only a session with the second key exchange may carry it
/// ([`QUANTUM_SAFE_VAULT_OPERATION`]).
pub const PHONE_VAULT_OPERATIONS: &[&str] = &[
    "secret.home",
    "secret.phone_keys_register",
    "secret.deposit_keys",
    "secret.deposit",
    "secret.approve",
    "secret.list",
    "secret.delete",
    "secret.revoke_grant",
    "manifest.approve",
    "access.approve",
    "recovery.passkey_seal_phone",
    "connect.describe",
    "key.deposit",
    "connectors.list",
    "manage.logout",
    "manage.remove",
    "manage.reactivate",
    "manage.set_plan",
    "manage.set_charge_basis",
    "manage.clear_condition",
    "manage.revoke_grant",
    "manage.sync_resolve",
    "manage.set_this_computer_only",
    "manage.secret_set_this_computer_only",
    "push.secrets_read",
];

/// The part of [`PHONE_VAULT_OPERATIONS`] that phones may call but desktop apps
/// may not: the package review and the Sign-ins and keys page are phone flows,
/// approved for phones. A desktop app manages its own computer's vault directly.
pub const PHONE_ONLY_VAULT_OPERATIONS: &[&str] = &[
    "connect.describe",
    "key.deposit",
    "connectors.list",
    "manage.logout",
    "manage.remove",
    "manage.reactivate",
    "manage.set_plan",
    "manage.set_charge_basis",
    "manage.clear_condition",
    "manage.revoke_grant",
    "manage.sync_resolve",
    "manage.set_this_computer_only",
    "manage.secret_set_this_computer_only",
    "push.secrets_read",
];

/// The vault operation whose reply must stay closed to somebody who records the
/// session and breaks X25519 later. It is refused with
/// `fed_link_not_quantum_safe` on a session without the second key exchange
/// (fed-wire §3.11).
pub const QUANTUM_SAFE_VAULT_OPERATION: &str = "push.secrets_read";

/// The operations that a phone's share sheet may call without an access list:
/// send a photo or a link into a chat. The rule has three more parts: the
/// running module declares the operation for phones, the phone's pairing proved
/// the genuine app, and the person hasn't turned the operation off.
///
/// The list is fixed because a share connection proves less than the app does.
/// The app proves itself on every connection. An iOS share extension can't,
/// and shows only that it holds the key of the pairing, which another build of
/// the app on the same phone could hold too. So whatever else a module
/// declares for phones stays with the app.
pub const PHONE_SHARE_OPERATIONS: &[(&str, &str)] = &[
    ("occipital", "upload.begin"),
    ("occipital", "upload.chunk"),
    ("occipital", "upload.finish"),
    ("occipital", "upload.abort"),
    ("occipital", "upload.place"),
    ("occipital", "session.enqueue_user_message"),
    ("prefrontal", "rooms.post"),
];

fn exposable_module(module: &str) -> bool {
    !CONSUMED_SERVICES.contains(&module)
}

fn exposable_operation_module(module: &str, org_grant: Option<&[ExposeEntry]>) -> bool {
    exposable_module(module) || org_grant.is_none()
}

fn default_mdns_advertise() -> bool {
    DEFAULT_MDNS_ADVERTISE
}
fn default_wan_port_mapping() -> bool {
    DEFAULT_WAN_PORT_MAPPING
}

/// Identifier rules from fed-wire §7.1, applied to module ids and tool names:
/// 1–128 bytes of printable ASCII, no `:`, `.`, or whitespace.
pub fn valid_identifier(s: &str) -> bool {
    valid_name(s, false)
}

/// Management operation names use the same rules as tool names, but dots are
/// allowed (`usage.get`, fed-wire §7.1 r4).
pub fn valid_operation_name(s: &str) -> bool {
    valid_name(s, true)
}

fn valid_name(s: &str, allow_dot: bool) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b':' && (allow_dot || b != b'.'))
}

/// The `ledger_dispatch_max_ms` a peer gets when it does not set one.
///
/// Lives in one place because it has two callers that must never disagree: the
/// parser, which applies it, and the boot override report, which decides
/// whether a peer's value is worth warning about. A second copy would be
/// correct today only by coincidence -- `MAX_DEADLINE_MS * 2` happens to equal
/// `MAX_LEDGER_DISPATCH_MAX_MS`, so the clamp never binds -- and would start
/// reporting a spurious override the moment either constant moved.
pub fn derived_ledger_dispatch_max_ms(default_deadline_ms: u64) -> u64 {
    default_deadline_ms
        .saturating_mul(2)
        .min(MAX_LEDGER_DISPATCH_MAX_MS)
}

/// One profile knob running at a non-default value, for the boot report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonDefaultSetting {
    /// `None` for a profile-level knob, the peer name for a per-peer one.
    pub peer: Option<String>,
    pub knob: &'static str,
    pub configured: u64,
    pub default: u64,
}

impl NonDefaultSetting {
    fn profile(knob: &'static str, configured: u64, default: u64) -> Self {
        Self {
            peer: None,
            knob,
            configured,
            default,
        }
    }

    fn peer(name: &str, knob: &'static str, configured: u64, default: u64) -> Self {
        Self {
            peer: Some(name.to_string()),
            knob,
            configured,
            default,
        }
    }
}

impl std::fmt::Display for NonDefaultSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.peer {
            Some(peer) => write!(
                f,
                "peer {peer}: {} = {} (default {})",
                self.knob, self.configured, self.default
            ),
            None => write!(
                f,
                "{} = {} (default {})",
                self.knob, self.configured, self.default
            ),
        }
    }
}

/// A validated profile: what `fed-module` runs from.
#[derive(Debug, Clone)]
pub struct Profile {
    /// The configured listen address; absent on a dial-only node. It may not
    /// be open: anything that announces this computer's address must use the
    /// address startup actually bound, not this value.
    pub listen_addr: Option<String>,
    /// Whether this listener is announced as `_cortexkit._tcp` on the local LAN.
    ///
    /// Defaults to on. Every other discovery path is account-scoped: addresses
    /// reach only devices enrolled in the same account through a service that
    /// authenticates the reader. This announcement is LAN-scoped and
    /// unauthenticated, so everyone on the segment can learn that this machine
    /// participates in a federation. It carries only the service details and a
    /// truncated transport-key fingerprint, never the raw key; set this to false
    /// on a shared LAN when that participation disclosure is not acceptable.
    pub mdns_advertise: bool,
    pub wan_port_mapping: bool,
    /// Cloud rendezvous configuration. If absent, only profile-pinned peers and
    /// static addresses are used; no cloud discovery or control WebSocket starts.
    pub rendezvous: Option<RendezvousConfig>,
    /// Maximum age of an audit row before the background retention worker may
    /// prune its contiguous prefix.
    pub audit_retention_ms: u64,
    /// Audit row count at which the background retention worker begins pruning.
    pub audit_max_rows: u64,
    pub peers: Vec<Peer>,
    pub expose_profiles: BTreeMap<String, Vec<ExposeEntry>>,
    /// Additional operation allowlists for short-lived share sessions, by expose profile.
    pub share_operations: BTreeMap<String, Vec<ExposeEntry>>,
    /// Initial exposure assignments for new remotely paired devices.
    pub remote_pairing: RemotePairingProfiles,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemotePairingProfiles {
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    pub phone: Option<String>,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    pub app: Option<String>,
}

impl RemotePairingProfiles {
    pub fn get(&self, class: crate::remote_pair::Class) -> Option<&str> {
        match class {
            crate::remote_pair::Class::Phone => self.phone.as_deref(),
            crate::remote_pair::Class::App => self.app.as_deref(),
        }
    }
}

#[cfg(test)]
#[test]
fn remote_pair_profiles_require_existing_class_compatible_assignments() {
    let parse = |section: serde_json::Value| {
        Profile::validate_configuration(
            &serde_json::json!({
                "device_key_path": "key.json",
                "expose_profiles": {
                    "mobile": {"expose": [{"module":"claustrum", "operation":"secret.home"}]},
                    "desktop": {"expose": []},
                },
                "remote_pairing": section,
            })
            .to_string(),
        )
    };
    assert!(parse(serde_json::json!({"profiles":{"phone":"mobile","app":"desktop"}})).is_ok());
    for invalid in [
        serde_json::json!({"profiles":{"phone":"missing"}}),
        serde_json::json!({"profiles":{"app":"mobile"}}),
        serde_json::json!({"profiles":{"computer":"desktop"}}),
        serde_json::json!({"profiles":{"app":null}}),
    ] {
        assert!(parse(invalid.clone()).is_err(), "accepted {invalid}");
    }
}

#[derive(Debug, Clone)]
pub struct RendezvousConfig {
    pub control_url: String,
    pub relay_base_url: String,
    pub allow_insecure_relay: bool,
    /// Development-only permission to send enrollment credentials over HTTP.
    pub allow_insecure_enrollment: bool,
}

impl RendezvousConfig {
    /// Everything that the account connection and its relay need, from the one
    /// address of the account service that a person or a settings file gives an
    /// app, for example `https://account.example`.
    ///
    /// The address must be `https`, with a host and optionally a port. One with
    /// a user name, a password, a path, a query or a fragment is refused.
    ///
    /// `insecure: true` is only for tests. It also allows `http`, and then TLS
    /// encrypts nothing: whoever can read the network traffic can read the
    /// device's token and take over its account connection. An `https` address
    /// stays encrypted either way.
    pub fn for_service(url: &str, insecure: bool) -> Result<Self, ServiceAddressError> {
        let mut url = url::Url::parse(url).map_err(|_| ServiceAddressError::NotAnAddress)?;
        let secure = match url.scheme() {
            "https" => true,
            "http" if insecure => false,
            "http" => return Err(ServiceAddressError::NotEncrypted),
            _ => return Err(ServiceAddressError::NotAnAddress),
        };
        if !url.username().is_empty() || url.password().is_some() {
            return Err(ServiceAddressError::Credentials);
        }
        if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
            return Err(ServiceAddressError::MoreThanHost);
        }
        url.set_scheme(if secure { "wss" } else { "ws" })
            .map_err(|()| ServiceAddressError::NotAnAddress)?;
        // The relay shares the service's host, and each relay grant is checked
        // against this origin.
        let relay_base_url = url.origin().ascii_serialization();
        url.set_path(CONTROL_WS_PATH);
        Ok(Self {
            control_url: url.into(),
            relay_base_url,
            allow_insecure_relay: !secure,
            allow_insecure_enrollment: !secure,
        })
    }
}

/// Why [`RendezvousConfig::for_service`] refused an address. It never repeats
/// the address, because someone could paste one that holds a password.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceAddressError {
    /// It isn't a web address with a host.
    NotAnAddress,
    /// It is an `http` address, and only `https` is allowed.
    NotEncrypted,
    /// It holds a user name or a password.
    Credentials,
    /// It has a path, a query or a fragment after the host.
    MoreThanHost,
}

impl std::fmt::Display for ServiceAddressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotAnAddress => "the account service's address isn't an https address",
            Self::NotEncrypted => "the account service's address must be https, not http",
            Self::Credentials => {
                "the account service's address must not hold a user name or a password"
            }
            Self::MoreThanHost => "the account service's address must end after the host",
        })
    }
}

impl std::error::Error for ServiceAddressError {}

#[derive(Debug, Clone)]
pub struct Peer {
    /// Display only; never an identity.
    pub name: String,
    pub public_key: PublicKey,
    /// Absent when this peer dials us.
    pub address: Option<String>,
    /// Named source of the resolved static exposure set.
    pub expose_profile: Option<String>,
    /// Resolved static exposure set; the live admission set is supplied to accessors.
    pub expose: Vec<ExposeEntry>,
    /// Share sessions require this allowlist as well as ordinary exposure.
    pub share_operations: Vec<ExposeEntry>,
    pub bind_identity: BindIdentityConfig,
    pub max_body_bytes: u64,
    pub max_in_flight: u64,
    pub max_subscriptions: u64,
    pub keepalive_interval_ms: u64,
    pub default_deadline_ms: u64,
    pub ledger_retention_grace_ms: u64,
    pub max_ledger_rows_per_peer: u64,
    pub max_ledger_bytes_per_peer: u64,
    pub ledger_dispatch_max_ms: u64,
    pub reconnect_grace_ms: u64,
}

impl Peer {
    /// True iff the (module, tool) pair is exposed to this peer. The capability
    /// axis is the effective exposure set: the reconciled org-grant
    /// `federation_exposure` when present, which takes precedence over the
    /// caller's live static set. `org_grant_exposure = None` uses that static set;
    /// `Some([])` denies all; `Some([...])` governs. The trust axis (`verified`)
    /// composes as a conjunction.
    pub fn exposes_tool(
        &self,
        module: &str,
        tool: &str,
        verified: bool,
        static_expose: &[ExposeEntry],
        org_grant_exposure: Option<&[ExposeEntry]>,
    ) -> bool {
        verified && exposable_module(module)
            && effective_expose(org_grant_exposure, static_expose).iter().any(|entry| {
                matches!(entry, ExposeEntry::Tool { module: m, tool: t } if m == module && t == tool)
            })
    }

    /// True iff the (module, operation) pair is exposed to this peer. See
    /// [`Peer::exposes_tool`] for the effective-exposure authority.
    pub fn exposes_operation(
        &self,
        module: &str,
        operation: &str,
        verified: bool,
        static_expose: &[ExposeEntry],
        org_grant_exposure: Option<&[ExposeEntry]>,
    ) -> bool {
        verified
            && exposable_operation_module(module, org_grant_exposure)
            && effective_expose(org_grant_exposure, static_expose)
                .iter()
                .any(|entry| {
                    matches!(
                        entry,
                        ExposeEntry::Operation {
                            module: m,
                            operation: o,
                        } if m == module && o == operation
                    )
                })
    }

    /// True when the effective exposure names this module on either axis, even
    /// if the live roster decision currently makes the peer non-routable. Routed
    /// through [`effective_expose`] so an OrgGrant-only module (absent from the
    /// static profile) is not refused as `fed_unknown_module` before the dynamic
    /// gate is reached (spec §3, gate finding F-06/B1).
    pub fn configured_module(
        &self,
        module: &str,
        static_expose: &[ExposeEntry],
        org_grant_exposure: Option<&[ExposeEntry]>,
    ) -> bool {
        exposable_operation_module(module, org_grant_exposure)
            && effective_expose(org_grant_exposure, static_expose)
                .iter()
                .any(|entry| {
                    entry.module() == module
                        && (exposable_module(module)
                            || matches!(entry, ExposeEntry::Operation { .. }))
                })
    }

    /// Modules with at least one active exposed entry on either axis, derived
    /// from the effective exposure so OrgGrant-only modules appear in the
    /// re-export catalog snapshot (spec §3).
    pub fn exposed_modules<'a>(
        &self,
        verified: bool,
        static_expose: &'a [ExposeEntry],
        org_grant_exposure: Option<&'a [ExposeEntry]>,
    ) -> HashSet<&'a str> {
        if !verified {
            return HashSet::new();
        }
        effective_expose(org_grant_exposure, static_expose)
            .iter()
            .filter(|entry| {
                exposable_module(entry.module())
                    || (org_grant_exposure.is_none()
                        && matches!(entry, ExposeEntry::Operation { .. }))
            })
            .map(ExposeEntry::module)
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExposeEntry {
    Tool { module: String, tool: String },
    Operation { module: String, operation: String },
}

impl serde::Serialize for ExposeEntry {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(2))?;
        match self {
            Self::Tool { module, tool } => {
                map.serialize_entry("module", module)?;
                map.serialize_entry("tool", tool)?;
            }
            Self::Operation { module, operation } => {
                map.serialize_entry("module", module)?;
                map.serialize_entry("operation", operation)?;
            }
        }
        map.end()
    }
}

impl ExposeEntry {
    fn module(&self) -> &str {
        match self {
            Self::Tool { module, .. } | Self::Operation { module, .. } => module,
        }
    }
}

/// The roster distinctions needed to validate assignments of consumed services.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PeerExposureClass {
    Computer,
    App,
    #[default]
    Other,
}

/// The federation_exposure claim shape (spec §2): a closed, deny-unknown-fields
/// list mirroring fed's `ExposeEntry` verbatim. FED owns this shape; the org-side
/// compiler (CKCRED's signer) produces sets conforming to it.
pub type FederationExposure = Vec<ExposeEntry>;

/// The effective exposure authority (spec §3). Provenance Local < OrgGrant:
/// the reconciled org-grant `federation_exposure` governs when present, else
/// the static profile `expose` is the pre-org fallback.
///
/// - `None` → static fallback (no org-grant yet; pre-org / non-org context).
/// - `Some([])` → deny-all (the org-grant explicitly exposes nothing for the
///   role; the static set is NOT consulted).
/// - `Some([...])` → the compiled set governs.
///
/// Every authorization consumer that today reads static `Peer.expose` must read
/// this accessor instead (spec §3 consumer table). The forwarder exposure gate
/// is a security boundary; this routing is fail-closed.
pub fn effective_expose<'a>(
    org_grant_exposure: Option<&'a [ExposeEntry]>,
    static_expose: &'a [ExposeEntry],
) -> &'a [ExposeEntry] {
    org_grant_exposure.unwrap_or(static_expose)
}

/// Claim-presence discriminant for the per-member `federation_exposure` A2
/// claim (spec §5.2). Carried explicitly on [`MemberExposureClaims`] so
/// identical field omission cannot be classified two ways: absence for an org
/// member is a schema violation (no-change), never withdrawal (empty `[]`) and
/// never static fallback (`None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExposureClaimPresence {
    /// Claim absent AND no org membership → `org_grant_exposure = None` →
    /// static profile fallback (pre-org / non-org context).
    AbsentNoMember,
    /// Claim absent BUT org membership present → SCHEMA VIOLATION. The producer
    /// always emits the claim for members, so absence here means a
    /// dropped/truncated/unsupported-version/failed claim. The caller treats
    /// this as no-change (the last durable `org_grant_exposure` governs); it is
    /// NEVER classified as withdrawal or static fallback.
    AbsentMember,
    /// Claim present + empty `[]` → `org_grant_exposure = Some([])` → deny-all
    /// on the federation axis. THIS is the withdrawal signal: a role whose
    /// `exposure_json` is empty authorizes no federated reach. Withdrawal is
    /// ALWAYS empty `[]`, NEVER absence.
    PresentEmpty,
    /// Claim present + non-empty → `org_grant_exposure = Some([...])` → the
    /// compiled set governs.
    PresentNonEmpty,
}

/// The A2-consumer type FED authorization code uses to read the per-member
/// `federation_exposure` claim (spec §8). This is the ONLY shape authorization
/// code receives; it carries the precompiled exposure set + the claim-presence
/// discriminant and omits the bundle-body role-ACL array. Re-derivation of
/// exposure from that bundle-body authority is unrepresentable, not merely
/// prohibited: the consumer type has no role-ACL field at all.
///
/// Mapping to §5.2 semantics:
/// - present + non-empty → `Some([...])` (the set governs);
/// - present + empty `[]` → `Some([])` (deny-all; the withdrawal signal);
/// - absent + org membership present → schema violation → caller treats as
///   no-change (`federation_exposure = None`, `presence = AbsentMember`);
/// - absent + no membership → `None` (static fallback).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberExposureClaims {
    /// The compiled `federation_exposure` set. `None` = claim absent (static
    /// fallback, or schema-violation no-change when `presence == AbsentMember`).
    /// `Some([])` = deny-all (withdrawal). `Some([...])` = the set governs.
    pub federation_exposure: Option<FederationExposure>,
    /// Explicit claim-presence discriminant (spec §5.2) distinguishing
    /// present-empty / present-nonempty / absent-no-member / absent-member.
    pub presence: ExposureClaimPresence,
}

impl MemberExposureClaims {
    /// Build the consumer view from the parsed claim and the org-membership
    /// fact. `claim` is `None` when the A2 carries no `federation_exposure`
    /// field, `Some(vec![])` when the field is present and empty, and
    /// `Some([...])` when it is present and non-empty. `has_org_membership`
    /// is whether the A2 carries org membership (subject/role/membership_epoch).
    ///
    /// The reconcile state machine (slice 3) consumes this view to decide
    /// no-change vs. the four §5.2 transitions; this constructor performs NO
    /// state mutation itself.
    pub fn from_claim(claim: Option<FederationExposure>, has_org_membership: bool) -> Self {
        match claim {
            Some(set) if !set.is_empty() => Self {
                federation_exposure: Some(set),
                presence: ExposureClaimPresence::PresentNonEmpty,
            },
            Some(set) => Self {
                federation_exposure: Some(set),
                presence: ExposureClaimPresence::PresentEmpty,
            },
            None if has_org_membership => Self {
                federation_exposure: None,
                presence: ExposureClaimPresence::AbsentMember,
            },
            None => Self {
                federation_exposure: None,
                presence: ExposureClaimPresence::AbsentNoMember,
            },
        }
    }
}

/// Parse a `federation_exposure` claim list (spec §2). The shape mirrors fed's
/// `ExposeEntry` verbatim with the same validation as the profile `expose`
/// parse, plus deny-unknown-fields: each entry is exactly-one-of
/// `{module, tool}` | `{module, operation}` (reject both, reject neither),
/// extra fields on an entry are rejected, and duplicate `(module, tool)` /
/// `(module, operation)` entries are rejected.
pub fn parse_federation_exposure(
    json: &[u8],
) -> Result<FederationExposure, FederationExposureError> {
    let mut deserializer = serde_json::Deserializer::from_slice(json);
    let mut too_many = false;
    let decoded = serde::de::DeserializeSeed::deserialize(
        BoundedEntries {
            too_many: &mut too_many,
        },
        &mut deserializer,
    )
    .and_then(|raw| deserializer.end().map(|()| raw));
    match decoded {
        Ok(raw) => parse_federation_exposure_entries(raw),
        Err(_) if too_many => Err(FederationExposureError::TooManyEntries {
            actual: MAX_EXPOSURE_ENTRIES + 1,
        }),
        Err(error) => Err(FederationExposureError::Parse(error.to_string())),
    }
}

/// Decodes a `federation_exposure` array one entry at a time and stops at the
/// first entry past [`MAX_EXPOSURE_ENTRIES`], so an oversized claim is refused
/// before the rest of it is decoded. That entry is skipped, not decoded, so
/// the refusal is the count whatever it holds.
struct BoundedEntries<'a> {
    /// Set when decoding stopped because the array is over the cap.
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedEntries<'_> {
    type Value = Vec<RawFederationEntry>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> serde::de::Visitor<'de> for BoundedEntries<'_> {
    type Value = Vec<RawFederationEntry>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a federation_exposure array")
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let mut entries = Vec::new();
        loop {
            if entries.len() == MAX_EXPOSURE_ENTRIES {
                if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    *self.too_many = true;
                    return Err(serde::de::Error::custom(
                        "federation_exposure is over its entry cap",
                    ));
                }
                return Ok(entries);
            }
            match seq.next_element()? {
                Some(entry) => entries.push(entry),
                None => return Ok(entries),
            }
        }
    }
}

/// Parse the optional `federation_exposure` member from an already decoded A2.
///
/// `None` means that the A2 omitted the field; an explicit JSON array, including
/// `[]`, is present authority. Any other JSON value is malformed authority and
/// is rejected rather than being treated as an omitted claim. The caller supplies
/// the independently verified org-membership fact because this parser consumes
/// only the precompiled exposure claim and must not infer policy from bundle
/// role data.
pub fn parse_federation_exposure_claim(
    claim: Option<&serde_json::Value>,
) -> Result<Option<FederationExposure>, FederationExposureError> {
    let Some(claim) = claim else {
        return Ok(None);
    };
    let Some(entries) = claim.as_array() else {
        return Err(FederationExposureError::Parse(
            "federation_exposure claim must be an array".to_string(),
        ));
    };
    // The claim is already decoded, so its length is known: refuse an
    // oversized one before converting any entry.
    if entries.len() > MAX_EXPOSURE_ENTRIES {
        return Err(FederationExposureError::TooManyEntries {
            actual: entries.len(),
        });
    }
    let raw = Vec::<RawFederationEntry>::deserialize(claim)
        .map_err(|error| FederationExposureError::Parse(error.to_string()))?;
    parse_federation_exposure_entries(raw).map(Some)
}

/// Decode the consumer-facing exposure view from an A2-shaped JSON object.
///
/// The A2 delivery path owns authentication and membership validation; it passes
/// that result as `has_org_membership`. This helper only extracts the compiled
/// claim and applies the explicit absent/member discriminant. A malformed claim
/// returns an error so a delivery caller can retain the last durable authority
/// instead of accidentally widening to the static profile.
pub fn parse_a2_member_exposure_claims(
    a2: &serde_json::Value,
    has_org_membership: bool,
) -> Result<MemberExposureClaims, FederationExposureError> {
    let object = a2.as_object().ok_or_else(|| {
        FederationExposureError::Parse("A2 assertion must be a JSON object".to_string())
    })?;
    let claim = parse_federation_exposure_claim(object.get("federation_exposure"))?;
    Ok(MemberExposureClaims::from_claim(claim, has_org_membership))
}

fn parse_federation_exposure_entries(
    raw: Vec<RawFederationEntry>,
) -> Result<FederationExposure, FederationExposureError> {
    // CARDINALITY IS CHECKED HERE, BEFORE THE PER-ENTRY LOOP, and it is checked
    // here IN ADDITION to `digest_exposure_set` rather than instead of it.
    //
    // The two are MUTUALLY SHADOWING for any claim that reaches both, but they
    // do NOT cover the same entry points, which is why both are required. The
    // A2 claim path (`parse_a2_member_exposure_claims`) parses and never
    // digests, so without this check a signed 257-entry claim was accepted
    // whole -- verified by probe before this was added, not assumed. The
    // migration preflight runs parser THEN digest, so it was covered either
    // way.
    //
    // REFUSE WHOLE, NEVER TRUNCATE. A truncating parser also stops short of
    // applying the extra entries, so no local observation distinguishes it from
    // a refusal -- the difference only appears later, in a caller holding a
    // silently narrowed authority set it believes is complete. That is strictly
    // worse than a refusal and is the failure the bound exists to prevent.
    //
    // Both entry points already stop at the first entry past the cap before
    // decoding the rest; this check keeps the rule in one place for any
    // caller and before the per-entry validation below.
    if raw.len() > MAX_EXPOSURE_ENTRIES {
        return Err(FederationExposureError::TooManyEntries { actual: raw.len() });
    }
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        push_expose_entry(&mut out, entry.module, entry.tool, entry.operation, false).map_err(
            |fault| match fault {
                ExposeEntryFault::ConsumedService { module } => {
                    FederationExposureError::ConsumedService { module }
                }
                ExposeEntryFault::BothFields {
                    module,
                    tool,
                    operation,
                } => FederationExposureError::EntryHasBothFields {
                    module,
                    tool,
                    operation,
                },
                ExposeEntryFault::MissingTarget { module } => {
                    FederationExposureError::EntryMissingTarget { module }
                }
                ExposeEntryFault::BadIdentifier { module, axis, name } => {
                    FederationExposureError::BadEntry { module, axis, name }
                }
                ExposeEntryFault::Duplicate { module, axis, name } => {
                    FederationExposureError::DuplicateEntry { module, axis, name }
                }
            },
        )?;
    }
    Ok(out)
}

/// Why one exposure entry is invalid.
///
/// The operator profile's `expose_profiles` and the org-signed
/// `federation_exposure` claim describe the same thing, so they share one
/// validator ([`push_expose_entry`]) and cannot drift apart; each caller maps
/// the fault into its own error type.
enum ExposeEntryFault {
    ConsumedService {
        module: String,
    },
    BothFields {
        module: String,
        tool: String,
        operation: String,
    },
    MissingTarget {
        module: String,
    },
    BadIdentifier {
        module: String,
        axis: &'static str,
        name: String,
    },
    Duplicate {
        module: String,
        axis: &'static str,
        name: String,
    },
}

/// Validate one decoded exposure entry and append it to `out`.
///
/// Checks, in order: the consumed-service policy permits the entry, exactly one of
/// `tool` / `operation` is set, the names follow the identifier rules for
/// their axis, and the entry is not already in `out`.
///
/// How strictly unknown keys are treated is decided earlier, by the type the
/// entry was decoded into: the operator profile uses [`RawExposeEntry`], which
/// ignores extra keys beside a valid entry like the rest of the profile does,
/// and the org claim uses [`RawFederationEntry`], whose shape is closed.
fn push_expose_entry(
    out: &mut Vec<ExposeEntry>,
    module: String,
    tool: Option<String>,
    operation: Option<String>,
    allow_consumed_operations: bool,
) -> Result<(), ExposeEntryFault> {
    if !exposable_module(&module)
        && !(allow_consumed_operations && tool.is_none() && operation.is_some())
    {
        return Err(ExposeEntryFault::ConsumedService { module });
    }
    let entry = match (tool, operation) {
        (Some(tool), Some(operation)) => {
            return Err(ExposeEntryFault::BothFields {
                module,
                tool,
                operation,
            });
        }
        (None, None) => return Err(ExposeEntryFault::MissingTarget { module }),
        (Some(tool), None) => {
            if !valid_identifier(&module) || !valid_identifier(&tool) {
                return Err(ExposeEntryFault::BadIdentifier {
                    module,
                    axis: "tool",
                    name: tool,
                });
            }
            ExposeEntry::Tool { module, tool }
        }
        (None, Some(operation)) => {
            if !valid_identifier(&module) || !valid_operation_name(&operation) {
                return Err(ExposeEntryFault::BadIdentifier {
                    module,
                    axis: "operation",
                    name: operation,
                });
            }
            ExposeEntry::Operation { module, operation }
        }
    };
    if out.contains(&entry) {
        let (module, axis, name) = match entry {
            ExposeEntry::Tool { module, tool } => (module, "tool", tool),
            ExposeEntry::Operation { module, operation } => (module, "operation", operation),
        };
        return Err(ExposeEntryFault::Duplicate { module, axis, name });
    }
    out.push(entry);
    Ok(())
}

/// Raw deserialization shape for one `federation_exposure` entry. The manual
/// `Deserialize` impl below enforces `deny_unknown_fields` (spec §2 closed
/// shape): an entry carrying any field other than `module` + exactly one of
/// `tool`/`operation` is rejected.
struct RawFederationEntry {
    module: String,
    tool: Option<String>,
    operation: Option<String>,
}

impl<'de> serde::Deserialize<'de> for RawFederationEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // Wrap the derived Deserialize in a deny_unknown_fields guard so extra
        // fields on an entry are rejected (spec §2 closed shape).
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Guarded {
            module: String,
            #[serde(default, deserialize_with = "deserialize_non_null_option")]
            tool: Option<String>,
            #[serde(default, deserialize_with = "deserialize_non_null_option")]
            operation: Option<String>,
        }
        let g = Guarded::deserialize(deserializer)?;
        Ok(RawFederationEntry {
            module: g.module,
            tool: g.tool,
            operation: g.operation,
        })
    }
}

/// Parse/validation error for a `federation_exposure` claim list (spec §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FederationExposureError {
    Parse(String),
    ConsumedService {
        module: String,
    },
    EntryHasBothFields {
        module: String,
        tool: String,
        operation: String,
    },
    EntryMissingTarget {
        module: String,
    },
    BadEntry {
        module: String,
        axis: &'static str,
        name: String,
    },
    DuplicateEntry {
        module: String,
        axis: &'static str,
        name: String,
    },
    /// The claim carries more entries than the authority bound permits.
    ///
    /// Carries the observed count so the refusal names what it saw rather than
    /// only that a bound exists. A claim read from bytes is not decoded past
    /// the first entry over the cap, so there the count is the cap plus one.
    TooManyEntries {
        actual: usize,
    },
}

impl fmt::Display for FederationExposureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "federation_exposure parse: {e}"),
            Self::ConsumedService { module } => write!(f, "consumed service '{module}' cannot be exposed"),
            Self::TooManyEntries { actual } => write!(
                f,
                "federation_exposure has at least {actual} entries, exceeding {MAX_EXPOSURE_ENTRIES}"
            ),
            Self::EntryHasBothFields {
                module,
                tool,
                operation,
            } => write!(
                f,
                "federation_exposure entry for module '{module}' sets both tool '{tool}' and operation '{operation}'"
            ),
            Self::EntryMissingTarget { module } => write!(
                f,
                "federation_exposure entry for module '{module}' sets neither tool nor operation"
            ),
            Self::BadEntry { module, axis, name } => write!(
                f,
                "federation_exposure {axis} entry ('{module}', '{name}') violates identifier rules"
            ),
            Self::DuplicateEntry { module, axis, name } => write!(
                f,
                "federation_exposure {axis} entry ('{module}', '{name}') is listed twice"
            ),
        }
    }
}

impl Error for FederationExposureError {}

/// The profile-authored session for a peer's local execution.
/// Callosum supplies the harness from the operator-declared roster class.
#[derive(Debug, Clone)]
pub struct BindIdentityConfig {
    pub session: String,
}

// Raw deserialization preserves peer-field presence so validation can name
// the offending peer; profile entries are validated with their profile name.

/// Keeps omitted optional fields distinct from explicit JSON `null`, which serde
/// otherwise maps to the same `None` value.
///
/// Every optional numeric knob uses it. A `null` there is most likely an
/// operator's attempt to unset or template a value, and quietly reading it as
/// "use the default" would run the daemon with a setting nobody chose, so it
/// is a load error instead; omitting the field is how to ask for the default.
fn deserialize_non_null_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    match Option::<T>::deserialize(deserializer)? {
        Some(value) => Ok(Some(value)),
        None => Err(serde::de::Error::custom(
            "explicit null is not allowed for this field",
        )),
    }
}

/// Deserialize present JSON values without collapsing explicit null into omission.
fn present_value<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct RawProfile {
    #[serde(default)]
    listen_addr: Option<String>,
    #[serde(default = "default_mdns_advertise")]
    mdns_advertise: bool,
    #[serde(default = "default_wan_port_mapping")]
    wan_port_mapping: bool,
    #[serde(default)]
    rendezvous: Option<RawRendezvousConfig>,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    audit_retention_ms: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    audit_max_rows: Option<u64>,
    #[serde(default)]
    peers: Vec<RawPeer>,
    #[serde(default)]
    expose_profiles: BTreeMap<String, serde_json::Value>,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    remote_pairing: Option<RawRemotePairing>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRemotePairing {
    profiles: RemotePairingProfiles,
}

#[derive(Deserialize)]
struct RawRendezvousConfig {
    control_url: String,
    relay_base_url: String,
    #[serde(default)]
    allow_insecure_relay: bool,
    #[serde(default)]
    allow_insecure_enrollment: bool,
}

#[derive(Deserialize)]
struct RawPeer {
    name: String,
    public_key_hex: String,
    #[serde(default)]
    address: Option<String>,
    #[serde(default, deserialize_with = "present_value")]
    expose_profile: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "present_value")]
    expose: Option<serde_json::Value>,
    #[serde(
        default,
        rename = "verified",
        deserialize_with = "deserialize_non_null_option"
    )]
    legacy_verified: Option<bool>,
    bind_identity: RawBindIdentity,
    #[cfg(any(test, feature = "profile-limit-fixtures"))]
    #[serde(flatten)]
    limits: fixture_limits::FixtureLimits,
}

#[cfg(any(test, feature = "profile-limit-fixtures"))]
mod fixture_limits;

#[derive(Deserialize)]
struct RawExposeEntry {
    module: String,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    tool: Option<String>,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    operation: Option<String>,
}

fn parse_share_operations(value: Option<&serde_json::Value>) -> Result<Vec<ExposeEntry>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let entries = value
        .as_array()
        .ok_or("share_operations must be an array")?;
    let mut result = Vec::with_capacity(entries.len());
    for entry in entries {
        let object = entry
            .as_object()
            .ok_or("share_operations entry must be an object")?;
        if object.len() != 2 || !object.contains_key("module") || !object.contains_key("operation")
        {
            return Err("share_operations entry requires exactly module and operation".into());
        }
        let module = object["module"]
            .as_str()
            .ok_or("share module must be a string")?;
        let operation = object["operation"]
            .as_str()
            .ok_or("share operation must be a string")?;
        if CONSUMED_SERVICES.contains(&module) {
            return Err("invalid or duplicate share operation".into());
        }
        push_expose_entry(
            &mut result,
            module.into(),
            None,
            Some(operation.into()),
            true,
        )
        .map_err(|_| "invalid or duplicate share operation".to_string())?;
    }
    Ok(result)
}

#[derive(Deserialize)]
struct RawBindIdentity {
    session: String,
    #[serde(flatten)]
    // Legacy project_root is accepted here but never interpreted.
    extra: BTreeMap<String, serde_json::Value>,
}

impl Profile {
    /// Parse and validate a profile document (fed-wire §13 load validation).
    /// `own_public_key` enables the self-peering rejection; pass the loaded
    /// device key's public half.
    ///
    pub fn parse(raw: &str, own_public_key: PublicKey) -> Result<Self, ProfileError> {
        Self::parse_with_computer_peers(raw, own_public_key, |_| false)
    }

    /// Validate first-setup configuration before this computer's identity is
    /// available. Only the self-peer check is deferred; daemon startup must use
    /// `parse` with its real public key before serving the configuration.
    pub fn validate_configuration(raw: &str) -> Result<(), ProfileError> {
        Self::parse_document(raw, None, |_| PeerExposureClass::Other).map(|_| ())
    }

    /// Roster classes are local authority, never profile or hello claims. Unknown
    /// peers fail closed when assigned consumed operations other than the phone
    /// allowlist. Phone operations retain their separate live phone-only gate.
    pub fn parse_with_computer_peers(
        raw: &str,
        own_public_key: PublicKey,
        is_computer: impl Fn(PublicKey) -> bool,
    ) -> Result<Self, ProfileError> {
        Self::parse_with_roster_classes(raw, own_public_key, |key| {
            if is_computer(key) {
                PeerExposureClass::Computer
            } else {
                PeerExposureClass::Other
            }
        })
    }

    pub fn parse_with_roster_classes(
        raw: &str,
        own_public_key: PublicKey,
        class: impl Fn(PublicKey) -> PeerExposureClass,
    ) -> Result<Self, ProfileError> {
        Self::parse_document(raw, Some(own_public_key), class)
    }

    /// Validate a group selected for an app before pairing records its class.
    pub fn validate_app_expose_profile(&self, profile: &str) -> Result<(), PeerErrorKind> {
        if let Some(entry) = self
            .expose_profiles
            .get(profile)
            .into_iter()
            .chain(self.share_operations.get(profile))
            .flatten()
            .find(|entry| CONSUMED_SERVICES.contains(&entry.module()))
        {
            return Err(PeerErrorKind::ConsumedServiceDeniedToApp {
                module: entry.module().into(),
                profile: profile.into(),
            });
        }
        Ok(())
    }

    fn parse_document(
        raw: &str,
        own_public_key: Option<PublicKey>,
        class: impl Fn(PublicKey) -> PeerExposureClass,
    ) -> Result<Self, ProfileError> {
        let doc = crate::strict_json::parse(raw.as_bytes())
            .map_err(|e| ProfileError::Parse(e.to_string()))?;
        let raw: RawProfile =
            serde_json::from_value(doc).map_err(|e| ProfileError::Parse(e.to_string()))?;

        let mut expose_profiles = BTreeMap::new();
        let mut share_operations = BTreeMap::new();
        for (profile, value) in raw.expose_profiles {
            let fail = |kind| ProfileError::ExposeProfile {
                profile: profile.clone(),
                kind,
            };
            if !valid_identifier(&profile) {
                return Err(fail(ExposeProfileErrorKind::InvalidName));
            }
            let Some(entries) = value.as_object().and_then(|object| object.get("expose")) else {
                return Err(fail(ExposeProfileErrorKind::MissingExpose));
            };
            let Some(entries) = entries.as_array() else {
                return Err(fail(ExposeProfileErrorKind::InvalidEntry {
                    index: 0,
                    detail: "expose must be an array".into(),
                }));
            };
            let mut expose = Vec::with_capacity(entries.len());
            for (index, entry) in entries.iter().enumerate() {
                let entry: RawExposeEntry =
                    serde_json::from_value(entry.clone()).map_err(|error| {
                        fail(ExposeProfileErrorKind::InvalidEntry {
                            index,
                            detail: format!("{entry}: {error}"),
                        })
                    })?;
                push_expose_entry(&mut expose, entry.module, entry.tool, entry.operation, true)
                    .map_err(|fault| {
                        fail(match fault {
                            ExposeEntryFault::ConsumedService { module } => {
                                ExposeProfileErrorKind::ConsumedService { module }
                            }
                            ExposeEntryFault::BothFields {
                                module,
                                tool,
                                operation,
                            } => ExposeProfileErrorKind::Entry(
                                PeerErrorKind::ExposeEntryHasBothFields {
                                    module,
                                    tool,
                                    operation,
                                },
                            ),
                            ExposeEntryFault::MissingTarget { module } => {
                                ExposeProfileErrorKind::Entry(
                                    PeerErrorKind::ExposeEntryMissingTarget { module },
                                )
                            }
                            ExposeEntryFault::BadIdentifier { module, axis, name } => {
                                ExposeProfileErrorKind::Entry(PeerErrorKind::BadExposeEntry {
                                    module,
                                    axis,
                                    name,
                                })
                            }
                            ExposeEntryFault::Duplicate { module, axis, name } => {
                                ExposeProfileErrorKind::Entry(PeerErrorKind::DuplicateExposeEntry {
                                    module,
                                    axis,
                                    name,
                                })
                            }
                        })
                    })?;
            }
            let share =
                parse_share_operations(value.get("share_operations")).map_err(|detail| {
                    fail(ExposeProfileErrorKind::InvalidEntry { index: 0, detail })
                })?;
            share_operations.insert(profile.clone(), share);
            expose_profiles.insert(profile, expose);
        }

        let mut peers = Vec::with_capacity(raw.peers.len());
        let mut seen_keys: HashSet<PublicKey> = HashSet::new();
        let mut seen_fingerprints: HashSet<String> = HashSet::new();

        for peer in raw.peers {
            let name = peer.name.clone();
            let fail = |kind: PeerErrorKind| ProfileError::Peer {
                peer: name.clone(),
                kind,
            };

            let public_key = PublicKey::from_hex(&peer.public_key_hex)
                .map_err(|e| fail(PeerErrorKind::Key(e.to_string())))?;
            if Some(public_key) == own_public_key {
                return Err(fail(PeerErrorKind::SelfPeering));
            }
            if !seen_keys.insert(public_key) {
                return Err(fail(PeerErrorKind::DuplicateKey));
            }
            if !seen_fingerprints.insert(public_key.fingerprint()) {
                // Distinct keys colliding on the 128-bit fingerprint would merge
                // two peers' namespaces; astronomically unlikely, rejected loudly.
                return Err(fail(PeerErrorKind::FingerprintCollision));
            }

            if peer.expose.is_some() {
                return Err(fail(PeerErrorKind::LegacyExpose));
            }
            let expose_profile = match peer.expose_profile {
                None => None,
                Some(serde_json::Value::String(name)) => {
                    if !expose_profiles.contains_key(&name) {
                        return Err(fail(PeerErrorKind::UnknownExposeProfile { name }));
                    }
                    Some(name)
                }
                Some(serde_json::Value::Null) => {
                    return Err(fail(PeerErrorKind::NullExposeProfile))
                }
                Some(_) => return Err(fail(PeerErrorKind::NonStringExposeProfile)),
            };
            let expose = expose_profile
                .as_ref()
                .map(|name| expose_profiles[name].clone())
                .unwrap_or_default();
            let peer_share_operations = expose_profile
                .as_ref()
                .map(|name| share_operations[name].clone())
                .unwrap_or_default();

            let mut consumed = expose
                .iter()
                .chain(&peer_share_operations)
                .filter(|entry| CONSUMED_SERVICES.contains(&entry.module()))
                .peekable();
            if let Some(first) = consumed.peek() {
                let profile = expose_profile.as_deref().unwrap_or_default();
                match class(public_key) {
                    PeerExposureClass::Computer => {}
                    PeerExposureClass::App => {
                        return Err(fail(PeerErrorKind::ConsumedServiceDeniedToApp {
                            module: first.module().into(),
                            profile: profile.into(),
                        }));
                    }
                    PeerExposureClass::Other => {
                        if let Some(entry) = consumed.find(|entry| {
                            !matches!(entry, ExposeEntry::Operation { operation, .. }
                                if PHONE_VAULT_OPERATIONS.contains(&operation.as_str()))
                        }) {
                            return Err(fail(PeerErrorKind::ConsumedServiceRequiresComputer {
                                module: entry.module().into(),
                                profile: profile.into(),
                            }));
                        }
                    }
                }
            }

            if peer.legacy_verified.is_some() {
                return Err(fail(PeerErrorKind::LegacyVerified));
            }

            if peer.bind_identity.extra.contains_key("harness") {
                return Err(fail(PeerErrorKind::StampedHarness));
            }
            if peer.bind_identity.session.is_empty() {
                return Err(fail(PeerErrorKind::IncompleteBindIdentity));
            }

            let range = |field: &'static str, v: u64, min: u64, max: u64| {
                if (min..=max).contains(&v) {
                    Ok(v)
                } else {
                    Err(fail(PeerErrorKind::OutOfRange {
                        field,
                        value: v,
                        min,
                        max,
                    }))
                }
            };
            // Fixtures can construct an in-memory Peer at exact wire bounds.
            // Serving processes take one set of caps from module settings.
            macro_rules! limit {
                ($field:ident, $default:expr) => {{
                    #[cfg(any(test, feature = "profile-limit-fixtures"))]
                    {
                        peer.limits.$field.unwrap_or($default)
                    }
                    #[cfg(not(any(test, feature = "profile-limit-fixtures")))]
                    {
                        $default
                    }
                }};
            }
            let max_body_bytes = range(
                "max_body_bytes",
                limit!(max_body_bytes, DEFAULT_MAX_BODY_BYTES),
                MIN_MAX_BODY_BYTES,
                MAX_MAX_BODY_BYTES,
            )?;
            let max_in_flight = range(
                "max_in_flight",
                limit!(max_in_flight, DEFAULT_MAX_IN_FLIGHT),
                MIN_MAX_IN_FLIGHT,
                MAX_MAX_IN_FLIGHT,
            )?;
            let keepalive_interval_ms = range(
                "keepalive_interval_ms",
                limit!(keepalive_interval_ms, DEFAULT_KEEPALIVE_MS),
                MIN_KEEPALIVE_MS,
                MAX_KEEPALIVE_MS,
            )?;
            let max_subscriptions = range(
                "max_subscriptions",
                limit!(max_subscriptions, DEFAULT_MAX_SUBSCRIPTIONS),
                MIN_MAX_SUBSCRIPTIONS,
                MAX_MAX_SUBSCRIPTIONS,
            )?;
            let default_deadline_ms = range(
                "default_deadline_ms",
                limit!(default_deadline_ms, DEFAULT_DEADLINE_MS),
                MIN_DEADLINE_MS,
                MAX_DEADLINE_MS,
            )?;
            let ledger_retention_grace_ms =
                limit!(ledger_retention_grace_ms, DEFAULT_LEDGER_RETENTION_GRACE_MS);
            let max_ledger_rows_per_peer = range(
                "max_ledger_rows_per_peer",
                limit!(max_ledger_rows_per_peer, DEFAULT_MAX_LEDGER_ROWS_PER_PEER),
                MIN_LEDGER_ROWS_PER_PEER,
                u64::MAX,
            )?;
            let max_ledger_bytes_per_peer = range(
                "max_ledger_bytes_per_peer",
                limit!(max_ledger_bytes_per_peer, DEFAULT_MAX_LEDGER_BYTES_PER_PEER),
                MIN_LEDGER_BYTES_PER_PEER,
                u64::MAX,
            )?;
            let default_ledger_dispatch_max_ms =
                derived_ledger_dispatch_max_ms(default_deadline_ms);
            let ledger_dispatch_max_ms = range(
                "ledger_dispatch_max_ms",
                limit!(ledger_dispatch_max_ms, default_ledger_dispatch_max_ms),
                default_deadline_ms,
                MAX_LEDGER_DISPATCH_MAX_MS,
            )?;
            let reconnect_grace_ms = range(
                "reconnect_grace_ms",
                limit!(reconnect_grace_ms, DEFAULT_RECONNECT_GRACE_MS),
                MIN_RECONNECT_GRACE_MS,
                MAX_RECONNECT_GRACE_MS,
            )?;

            peers.push(Peer {
                name: peer.name,
                public_key,
                address: peer.address,
                expose_profile,
                expose,
                share_operations: peer_share_operations,
                bind_identity: BindIdentityConfig {
                    session: peer.bind_identity.session,
                },
                max_body_bytes,
                max_in_flight,
                max_subscriptions,
                keepalive_interval_ms,
                default_deadline_ms,
                ledger_retention_grace_ms,
                max_ledger_rows_per_peer,
                max_ledger_bytes_per_peer,
                ledger_dispatch_max_ms,
                reconnect_grace_ms,
            });
        }

        let audit_retention_ms = raw.audit_retention_ms.unwrap_or(DEFAULT_AUDIT_RETENTION_MS);
        if audit_retention_ms < MIN_AUDIT_RETENTION_MS {
            return Err(ProfileError::AuditRetentionOutOfRange {
                value: audit_retention_ms,
                min: MIN_AUDIT_RETENTION_MS,
            });
        }
        let audit_max_rows = raw.audit_max_rows.unwrap_or(DEFAULT_AUDIT_MAX_ROWS);
        if !(MIN_AUDIT_MAX_ROWS..=MAX_AUDIT_MAX_ROWS).contains(&audit_max_rows) {
            return Err(ProfileError::AuditMaxRowsOutOfRange {
                value: audit_max_rows,
                min: MIN_AUDIT_MAX_ROWS,
                max: MAX_AUDIT_MAX_ROWS,
            });
        }

        let rendezvous = match raw.rendezvous {
            Some(config) => {
                if config.control_url.is_empty() {
                    return Err(ProfileError::Rendezvous(
                        "rendezvous.control_url must be non-empty",
                    ));
                }
                if config.relay_base_url.is_empty() {
                    return Err(ProfileError::Rendezvous(
                        "rendezvous.relay_base_url must be non-empty",
                    ));
                }
                let control_url = normalize_control_url(&config.control_url)?;
                validate_relay_base_url(&config.relay_base_url, config.allow_insecure_relay)?;
                Some(RendezvousConfig {
                    control_url,
                    relay_base_url: config.relay_base_url,
                    allow_insecure_relay: config.allow_insecure_relay,
                    allow_insecure_enrollment: config.allow_insecure_enrollment,
                })
            }
            None => None,
        };

        let remote_pairing = raw
            .remote_pairing
            .map(|raw| raw.profiles)
            .unwrap_or_default();
        for class in [
            crate::remote_pair::Class::Phone,
            crate::remote_pair::Class::App,
        ] {
            if let Some(name) = remote_pairing.get(class) {
                if !expose_profiles.contains_key(name) {
                    return Err(ProfileError::Parse(format!(
                        "remote_pairing.profiles.{} references an unknown exposure profile: {name}",
                        class.as_str()
                    )));
                }
            }
        }
        let profile = Self {
            listen_addr: raw.listen_addr,
            mdns_advertise: raw.mdns_advertise,
            wan_port_mapping: raw.wan_port_mapping,
            rendezvous,
            audit_retention_ms,
            audit_max_rows,
            peers,
            expose_profiles,
            share_operations,
            remote_pairing,
        };
        if let Some(app) = profile.remote_pairing.app.as_deref() {
            profile.validate_app_expose_profile(app).map_err(|error| {
                ProfileError::Parse(format!("remote_pairing.profiles.app: {error}"))
            })?;
        }
        Ok(profile)
    }

    /// Every profile knob whose value differs from its built-in default, as
    /// `(scope, knob, configured, default)`.
    ///
    /// Exists because a relaxed knob is invisible: the daemon boots, works, and
    /// says nothing, so a drill-time override survives the drill. The failure
    /// mode is not a typo but a *stale intention* — a config comment promising a
    /// revert reads exactly like the revert, and nothing on the running system
    /// contradicts it. So the check belongs at boot, against the values actually
    /// in force, rather than in review against what someone meant.
    ///
    /// The per-peer arm destructures `Peer` WITHOUT `..`, and so do the
    /// profile-level and rendezvous arms for `Profile` and `RendezvousConfig`,
    /// which makes this exhaustive by construction: adding a knob fails to
    /// compile until its author decides whether it is reportable. A comment
    /// asking the next person to remember would be the very thing this
    /// function exists to catch.
    pub fn non_default_settings(&self) -> Vec<NonDefaultSetting> {
        let Profile {
            listen_addr: _,
            mdns_advertise,
            wan_port_mapping,
            rendezvous,
            audit_retention_ms,
            audit_max_rows,
            peers,
            expose_profiles: _,
            share_operations: _,
            remote_pairing: _,
        } = self;
        let mut out = Vec::new();
        let flags = [
            ("mdns_advertise", *mdns_advertise, DEFAULT_MDNS_ADVERTISE),
            (
                "wan_port_mapping",
                *wan_port_mapping,
                DEFAULT_WAN_PORT_MAPPING,
            ),
        ];
        for (knob, configured, default) in flags {
            if configured != default {
                out.push(NonDefaultSetting::profile(
                    knob,
                    u64::from(configured),
                    u64::from(default),
                ));
            }
        }
        if let Some(RendezvousConfig {
            control_url: _,
            relay_base_url: _,
            allow_insecure_relay,
            allow_insecure_enrollment,
        }) = rendezvous
        {
            // Off unless the profile says otherwise. When on, relay traffic
            // may use plain ws://, which is exactly the kind of drill-time
            // relaxation this report exists to surface.
            if *allow_insecure_relay {
                out.push(NonDefaultSetting::profile("allow_insecure_relay", 1, 0));
            }
            if *allow_insecure_enrollment {
                out.push(NonDefaultSetting::profile(
                    "allow_insecure_enrollment",
                    1,
                    0,
                ));
            }
        }
        if *audit_retention_ms != DEFAULT_AUDIT_RETENTION_MS {
            out.push(NonDefaultSetting::profile(
                "audit_retention_ms",
                *audit_retention_ms,
                DEFAULT_AUDIT_RETENTION_MS,
            ));
        }
        if *audit_max_rows != DEFAULT_AUDIT_MAX_ROWS {
            out.push(NonDefaultSetting::profile(
                "audit_max_rows",
                *audit_max_rows,
                DEFAULT_AUDIT_MAX_ROWS,
            ));
        }
        for peer in peers {
            let Peer {
                name,
                public_key: _,
                address: _,
                expose: _,
                share_operations: _,
                expose_profile: _,
                bind_identity: _,
                max_body_bytes,
                max_in_flight,
                max_subscriptions,
                keepalive_interval_ms,
                default_deadline_ms,
                ledger_retention_grace_ms,
                max_ledger_rows_per_peer,
                max_ledger_bytes_per_peer,
                ledger_dispatch_max_ms,
                reconnect_grace_ms,
            } = peer;
            let knobs: [(&str, u64, u64); 9] = [
                ("max_body_bytes", *max_body_bytes, DEFAULT_MAX_BODY_BYTES),
                ("max_in_flight", *max_in_flight, DEFAULT_MAX_IN_FLIGHT),
                (
                    "max_subscriptions",
                    *max_subscriptions,
                    DEFAULT_MAX_SUBSCRIPTIONS,
                ),
                (
                    "keepalive_interval_ms",
                    *keepalive_interval_ms,
                    DEFAULT_KEEPALIVE_MS,
                ),
                (
                    "default_deadline_ms",
                    *default_deadline_ms,
                    DEFAULT_DEADLINE_MS,
                ),
                (
                    "ledger_retention_grace_ms",
                    *ledger_retention_grace_ms,
                    DEFAULT_LEDGER_RETENTION_GRACE_MS,
                ),
                (
                    "max_ledger_rows_per_peer",
                    *max_ledger_rows_per_peer,
                    DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                ),
                (
                    "max_ledger_bytes_per_peer",
                    *max_ledger_bytes_per_peer,
                    DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                ),
                (
                    "reconnect_grace_ms",
                    *reconnect_grace_ms,
                    DEFAULT_RECONNECT_GRACE_MS,
                ),
            ];
            for (knob, configured, default) in knobs {
                if configured != default {
                    out.push(NonDefaultSetting::peer(name, knob, configured, default));
                }
            }
            // ledger_dispatch_max_ms has no standalone default: it is derived
            // from default_deadline_ms when absent, so comparing it to a
            // constant would report every profile that tunes the deadline.
            // Shares the parser's derivation rather than restating it -- a
            // restatement dropped the clamp and was correct only because the
            // clamp is currently unreachable.
            let derived_dispatch_default = derived_ledger_dispatch_max_ms(*default_deadline_ms);
            if *ledger_dispatch_max_ms != derived_dispatch_default {
                out.push(NonDefaultSetting::peer(
                    name,
                    "ledger_dispatch_max_ms",
                    *ledger_dispatch_max_ms,
                    derived_dispatch_default,
                ));
            }
        }
        out
    }

    /// Look up a peer by its authenticated static key (the only lookup the
    /// data path is allowed to use — fed-wire I5).
    pub fn peer_by_key(&self, key: &PublicKey) -> Option<&Peer> {
        self.peers.iter().find(|p| p.public_key == *key)
    }
}

#[cfg(test)]
mod non_default_report_tests;

/// The only control-plane path the rendezvous worker serves for websocket
/// upgrades. A profile may omit it (see [`normalize_control_url`]).
const CONTROL_WS_PATH: &str = "/v1/ws";

/// Split a `ws`/`wss` URL into scheme, authority and remainder, without taking
/// on a URL-parsing dependency for two fields.
///
/// The authority ends at the first `/`, `?` or `#`, as in RFC 3986. Ending it
/// only at `/` would read `wss://host?x=1` as a host named `host?x=1`, so a
/// query or fragment would slip past the callers' checks on the remainder and
/// end up inside the dialed host name.
fn split_ws_url(value: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = value.split_once("://")?;
    if scheme.is_empty() || rest.is_empty() {
        return None;
    }
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return None;
    }
    Some((scheme, authority, path))
}

/// Accept either spelling of `control_url` and return the dialable form.
///
/// The CLI's `--control-url` takes a bare origin and appends paths itself, so
/// operators reasonably write a bare origin here too — that used to load fine
/// and then fail every connect with a bare 404 that named neither end. A bare
/// origin is now normalized; a path that is present but wrong is a load error,
/// because that is a typo rather than a convention.
pub fn normalize_control_url(value: &str) -> Result<String, ProfileError> {
    let reject = |expected: &'static str| ProfileError::RendezvousField {
        field: "rendezvous.control_url",
        value: value.to_string(),
        expected,
    };
    let (scheme, authority, path) =
        split_ws_url(value).ok_or_else(|| reject("wss://<host>[:<port>][/v1/ws]"))?;
    if !matches!(scheme, "ws" | "wss") {
        return Err(reject("a ws:// or wss:// URL"));
    }
    if authority.contains('@') {
        return Err(reject("a URL without userinfo"));
    }
    let host = if let Some(ipv6) = authority.strip_prefix('[') {
        ipv6.split_once(']')
            .map(|(host, _)| host)
            .unwrap_or(authority)
    } else {
        authority
            .split_once(':')
            .map(|(host, _)| host)
            .unwrap_or(authority)
    };
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if scheme == "ws" && !loopback {
        return Err(reject("wss:// for non-loopback hosts; ws:// is only allowed for localhost or literal loopback IPs"));
    }
    if path.contains('?') || path.contains('#') {
        return Err(reject("a URL without a query or fragment"));
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == CONTROL_WS_PATH {
        return Ok(format!("{scheme}://{authority}{CONTROL_WS_PATH}"));
    }
    Err(reject("path /v1/ws, or no path at all"))
}

/// Reject a `relay_base_url` the dialer would refuse per-dial.
///
/// Mirrors the relay dialer's own rule exactly (`wss`, or `ws` only when
/// `allow_insecure_relay` is set) so the two cannot drift; the dialer keeps its
/// check as defence in depth for grants that arrive at runtime.
pub fn validate_relay_base_url(value: &str, allow_insecure: bool) -> Result<(), ProfileError> {
    let reject = |expected: &'static str| ProfileError::RendezvousField {
        field: "rendezvous.relay_base_url",
        value: value.to_string(),
        expected,
    };
    let (scheme, authority, rest) =
        split_ws_url(value).ok_or_else(|| reject("wss://<host>[:<port>]"))?;
    if authority.contains('@') {
        return Err(reject("a URL without userinfo"));
    }
    // The dialer refuses a base carrying a query, so it fails here at load
    // rather than on every relay dial.
    if rest.contains('?') || rest.contains('#') {
        return Err(reject("a URL without a query or fragment"));
    }
    match scheme {
        "wss" => Ok(()),
        "ws" if allow_insecure => Ok(()),
        "ws" => Err(reject("wss:// unless allow_insecure_relay is set")),
        _ => Err(reject("a wss:// URL")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    Parse(String),
    Rendezvous(&'static str),
    /// A rendezvous field whose shape is wrong. Names the field, what it held,
    /// and the accepted form: these fields fail far from their definition (a
    /// bad `control_url` surfaces as a repeating 404 on connect, a bad
    /// `relay_base_url` as a per-dial grant refusal), so the load-time message
    /// is the only place the cause is obvious.
    RendezvousField {
        field: &'static str,
        value: String,
        expected: &'static str,
    },
    AuditRetentionOutOfRange {
        value: u64,
        min: u64,
    },
    AuditMaxRowsOutOfRange {
        value: u64,
        min: u64,
        max: u64,
    },
    Peer {
        peer: String,
        kind: PeerErrorKind,
    },
    ExposeProfile {
        profile: String,
        kind: ExposeProfileErrorKind,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerErrorKind {
    ConsumedServiceDeniedToApp {
        module: String,
        profile: String,
    },
    ConsumedServiceRequiresComputer {
        module: String,
        profile: String,
    },
    Key(String),
    LegacyExpose,
    UnknownExposeProfile {
        name: String,
    },
    NullExposeProfile,
    NonStringExposeProfile,
    SelfPeering,
    DuplicateKey,
    FingerprintCollision,
    BadExposeEntry {
        module: String,
        axis: &'static str,
        name: String,
    },
    ExposeEntryHasBothFields {
        module: String,
        tool: String,
        operation: String,
    },
    ExposeEntryMissingTarget {
        module: String,
    },
    LegacyVerified,
    DuplicateExposeEntry {
        module: String,
        axis: &'static str,
        name: String,
    },
    IncompleteBindIdentity,
    StampedHarness,
    OutOfRange {
        field: &'static str,
        value: u64,
        min: u64,
        max: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExposeProfileErrorKind {
    InvalidName,
    MissingExpose,
    InvalidEntry { index: usize, detail: String },
    Entry(PeerErrorKind),
    ConsumedService { module: String },
}

impl fmt::Display for ExposeProfileErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => write!(f, "name violates identifier rules"),
            Self::MissingExpose => write!(f, "expected an object with expose"),
            Self::InvalidEntry { index, detail } => write!(f, "expose entry {index}: {detail}"),
            Self::Entry(kind) => write!(f, "{kind}"),
            Self::ConsumedService { module } => {
                write!(f, "consumed service '{module}' cannot be exposed")
            }
        }
    }
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "profile parse: {e}"),
            Self::Rendezvous(e) => write!(f, "rendezvous: {e}"),
            Self::RendezvousField {
                field,
                value,
                expected,
            } => write!(f, "{field} is {value:?}, expected {expected}"),
            Self::AuditRetentionOutOfRange { value, min } => write!(
                f,
                "audit_retention_ms value {value} is below the minimum {min}"
            ),
            Self::AuditMaxRowsOutOfRange { value, min, .. } if value < min => {
                write!(f, "audit_max_rows value {value} is below the minimum {min}")
            }
            Self::AuditMaxRowsOutOfRange { value, max, .. } => write!(
                f,
                "audit_max_rows value {value} is above the maximum {max}; a cap above SQLite's signed row limit is not meaningful"
            ),
            Self::Peer { peer, kind } => write!(f, "peer '{peer}': {kind}"),
            Self::ExposeProfile { profile, kind } => write!(f, "expose profile '{profile}': {kind}"),
        }
    }
}

impl fmt::Display for PeerErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConsumedServiceDeniedToApp { module, profile } => write!(f, "consumed service '{module}' in expose_profile '{profile}' is not allowed for roster class app"),
            Self::ConsumedServiceRequiresComputer { module, profile } => write!(f, "consumed service '{module}' in expose_profile '{profile}' requires roster class computer"),
            Self::Key(e) => write!(f, "{e}"),
            Self::LegacyExpose => write!(f, "per-peer expose is no longer accepted; use expose_profile"),
            Self::UnknownExposeProfile { name } => write!(f, "unknown expose_profile '{name}'"),
            Self::NullExposeProfile => write!(f, "expose_profile cannot be null"),
            Self::NonStringExposeProfile => write!(f, "expose_profile must be a string"),
            Self::SelfPeering => write!(f, "public key equals this device's own key"),
            Self::DuplicateKey => write!(f, "public key duplicates another peer"),
            Self::FingerprintCollision => {
                write!(f, "fingerprint collides with another peer's fingerprint")
            }
            Self::BadExposeEntry { module, axis, name } => write!(
                f,
                "expose {axis} entry ('{module}', '{name}') violates identifier rules \
                 (1-128 printable ASCII bytes, no ':', no whitespace, and dots only on operations)"
            ),
            Self::ExposeEntryHasBothFields {
                module,
                tool,
                operation,
            } => write!(
                f,
                "expose entry for module '{module}' sets both tool '{tool}' and operation '{operation}'"
            ),
            Self::ExposeEntryMissingTarget { module } => {
                write!(f, "expose entry for module '{module}' sets neither tool nor operation")
            }
            Self::LegacyVerified => write!(
                f,
                "the profile `verified` field is no longer accepted; run the daemon once to migrate `verified: true` into the durable roster, then remove the legacy field"
            ),
            Self::DuplicateExposeEntry { module, axis, name } => {
                write!(f, "expose {axis} entry ('{module}', '{name}') is listed twice")
            }
            Self::IncompleteBindIdentity => write!(
                f,
                "bind_identity requires a non-empty session"
            ),
            Self::StampedHarness => write!(f, "bind_identity.harness is no longer accepted; callosum now sets it from the paired device class"),
            Self::OutOfRange {
                field,
                value,
                min,
                max,
            } => write!(f, "{field} = {value} outside [{min}, {max}]"),
        }
    }
}

impl Error for ProfileError {}

#[cfg(test)]
mod tests {
    #[test]
    fn phone_vault_operations_are_exactly_the_listed_management_names() {
        assert_eq!(
            PHONE_VAULT_OPERATIONS,
            &[
                "secret.home",
                "secret.phone_keys_register",
                "secret.deposit_keys",
                "secret.deposit",
                "secret.approve",
                "secret.list",
                "secret.delete",
                "secret.revoke_grant",
                "manifest.approve",
                "access.approve",
                "recovery.passkey_seal_phone",
                "connect.describe",
                "key.deposit",
                "connectors.list",
                "manage.logout",
                "manage.remove",
                "manage.reactivate",
                "manage.set_plan",
                "manage.set_charge_basis",
                "manage.clear_condition",
                "manage.revoke_grant",
                "manage.sync_resolve",
                "manage.set_this_computer_only",
                "manage.secret_set_this_computer_only",
                "push.secrets_read",
            ]
        );
    }

    #[test]
    fn phone_vault_profile_allows_every_phone_vault_operation_without_computer_authority() {
        let mut doc: serde_json::Value =
            serde_json::from_str(&minimal_profile_json(&peer_key_hex())).unwrap();
        for operation in PHONE_VAULT_OPERATIONS {
            doc["expose_profiles"]["phone"]["expose"] =
                serde_json::json!([{"module":"claustrum", "operation":operation}]);
            let profile = Profile::parse(&doc.to_string(), own_key()).unwrap();
            let peer = &profile.peers[0];
            assert!(peer.exposes_operation("claustrum", operation, true, &peer.expose, None));
            assert!(peer
                .exposed_modules(true, &peer.expose, None)
                .contains("claustrum"));
        }
        doc["expose_profiles"]["phone"]["expose"] =
            serde_json::json!([{"module":"claustrum", "operation":"secret.read"}]);
        assert!(matches!(
            Profile::parse(&doc.to_string(), own_key()),
            Err(ProfileError::Peer {
                kind: PeerErrorKind::ConsumedServiceRequiresComputer { .. },
                ..
            })
        ));
        assert!(Profile::parse_with_computer_peers(&doc.to_string(), own_key(), |_| true).is_ok());
        doc["expose_profiles"]["phone"]["expose"] =
            serde_json::json!([{"module":"claustrum", "tool":"secret.deposit"}]);
        assert!(matches!(
            Profile::parse_with_computer_peers(&doc.to_string(), own_key(), |_| true),
            Err(ProfileError::ExposeProfile {
                kind: ExposeProfileErrorKind::ConsumedService { .. },
                ..
            })
        ));
    }

    #[test]
    fn phone_vault_operations_cannot_be_shared() {
        let mut doc: serde_json::Value =
            serde_json::from_str(&minimal_profile_json(&peer_key_hex())).unwrap();
        for operation in PHONE_VAULT_OPERATIONS
            .iter()
            .copied()
            .chain(["credential.public_key"])
        {
            doc["expose_profiles"]["phone"]["share_operations"] =
                serde_json::json!([{"module":"claustrum", "operation":operation}]);
            let error = Profile::parse(&doc.to_string(), own_key()).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("invalid or duplicate share operation"),
                "{error}"
            );
        }
    }

    use super::*;
    use crate::identity::DeviceKeypair;

    #[test]
    fn share_operations_are_explicit_validated_and_operation_only() {
        let base = serde_json::json!({
            "device_key_path": "key", "expose_profiles": {"phone": {"expose": []}},
            "peers": [{"name": "phone", "public_key_hex": peer_key_hex(),
                "expose_profile": "phone", "bind_identity": {"session": "phone"}}]
        });
        assert!(
            Profile::parse(&base.to_string(), own_key()).unwrap().peers[0]
                .share_operations
                .is_empty()
        );
        let mut doc = base.clone();
        doc["expose_profiles"]["phone"]["share_operations"] = serde_json::json!([
            {"module": "messages", "operation": "messages.send"}
        ]);
        let profile = Profile::parse(&doc.to_string(), own_key()).unwrap();
        assert_eq!(profile.peers[0].share_operations.len(), 1);
        assert!(
            profile.peers[0].expose.is_empty(),
            "share allowlist cannot grant ordinary exposure"
        );
        for bad in [
            serde_json::Value::Null,
            serde_json::json!({}),
            serde_json::json!([{"module": "messages", "tool": "send"}]),
            serde_json::json!([{"module": "messages", "operation": "send", "extra": true}]),
            serde_json::json!([{"module": "bad.module", "operation": "send"}]),
            serde_json::json!([{"module": "messages", "operation": "send"}, {"module": "messages", "operation": "send"}]),
        ] {
            doc["expose_profiles"]["phone"]["share_operations"] = bad;
            assert!(
                Profile::parse(&doc.to_string(), own_key()).is_err(),
                "invalid share allowlist must fail load"
            );
        }
    }

    fn own_key() -> PublicKey {
        DeviceKeypair::generate().unwrap().public()
    }

    fn peer_key_hex() -> String {
        DeviceKeypair::generate().unwrap().public().to_hex()
    }

    #[test]
    fn subscription_profile_default_bounds_and_reporting() {
        let base: serde_json::Value =
            serde_json::from_str(&minimal_profile_json(&peer_key_hex())).unwrap();
        let default = Profile::parse(&base.to_string(), own_key()).unwrap();
        assert_eq!(default.peers[0].max_subscriptions, 16);
        assert!(!default
            .non_default_settings()
            .iter()
            .any(|setting| setting.knob == "max_subscriptions"));
        for cap in [1, 16, 64] {
            let mut doc = base.clone();
            doc["peers"][0]["max_subscriptions"] = cap.into();
            let profile = Profile::parse(&doc.to_string(), own_key()).unwrap();
            assert_eq!(profile.peers[0].max_subscriptions, cap);
            let settings: Vec<_> = profile
                .non_default_settings()
                .into_iter()
                .filter(|s| s.knob == "max_subscriptions")
                .collect();
            assert_eq!(settings.len(), usize::from(cap != 16));
            if cap != 16 {
                assert_eq!(settings[0].configured, cap);
                assert_eq!(settings[0].default, 16);
            }
        }
        for invalid in ["0", "65", "-1", "1.0", "true", "\"16\"", "null"] {
            let mut doc = base.clone();
            doc["peers"][0]["max_subscriptions"] = serde_json::from_str(invalid).unwrap();
            assert!(
                Profile::parse(&doc.to_string(), own_key()).is_err(),
                "{invalid}"
            );
        }
    }

    fn minimal_profile_json(peer_hex: &str) -> String {
        format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "expose_profiles": {{ "phone": {{ "expose": [ {{ "module": "stub", "tool": "stub_echo" }} ] }} }},
              "listen_addr": "0.0.0.0:7841",
              "peers": [
                {{
                  "name": "vps",
                  "public_key_hex": "{peer_hex}",
                  "address": "203.0.113.7:7841",
                   "expose_profile": "phone",
                  "bind_identity": {{
                    "project_root": "/srv/fed",
                    "session": "fed-peer"
                  }}
                }}
              ]
            }}"#
        )
    }

    #[test]
    fn named_profile_refusals_preserve_peer_and_profile_identity() {
        let base: serde_json::Value =
            serde_json::from_str(&minimal_profile_json(&peer_key_hex())).unwrap();
        for legacy in [
            serde_json::json!([]),
            serde_json::Value::Null,
            serde_json::json!([{"bad": true}]),
        ] {
            let mut doc = base.clone();
            doc["peers"][0]["expose"] = legacy;
            let error = Profile::parse(&doc.to_string(), own_key()).unwrap_err();
            assert!(
                matches!(error, ProfileError::Peer { peer, kind: PeerErrorKind::LegacyExpose } if peer == "vps")
            );
        }
        for reference in [
            serde_json::Value::Null,
            serde_json::json!(42),
            serde_json::json!({}),
        ] {
            let mut doc = base.clone();
            doc["peers"][0]["expose_profile"] = reference.clone();
            let error = Profile::parse(&doc.to_string(), own_key()).unwrap_err();
            assert!(
                matches!(&error, ProfileError::Peer { peer, kind: PeerErrorKind::NullExposeProfile } if peer == "vps")
                    || matches!(&error, ProfileError::Peer { peer, kind: PeerErrorKind::NonStringExposeProfile } if peer == "vps"),
                "{reference}: {error:?}"
            );
        }
        for name in ["", "unknown"] {
            let mut doc = base.clone();
            doc["peers"][0]["expose_profile"] = serde_json::json!(name);
            assert!(
                matches!(Profile::parse(&doc.to_string(), own_key()), Err(ProfileError::Peer { peer, kind: PeerErrorKind::UnknownExposeProfile { name: found } }) if peer == "vps" && found == name)
            );
        }
        for (name, value) in [
            ("bad:name", serde_json::json!({"expose": []})),
            ("phone", serde_json::json!([])),
            ("phone", serde_json::json!({})),
        ] {
            let mut doc = base.clone();
            doc["expose_profiles"]
                .as_object_mut()
                .unwrap()
                .insert(name.into(), value);
            assert!(
                matches!(Profile::parse(&doc.to_string(), own_key()), Err(ProfileError::ExposeProfile { profile, .. }) if profile == name)
            );
        }
        for value in [serde_json::Value::Null, serde_json::json!([])] {
            let mut doc = base.clone();
            doc["expose_profiles"] = value;
            assert!(matches!(
                Profile::parse(&doc.to_string(), own_key()),
                Err(ProfileError::Parse(_))
            ));
        }
        let mut doc = base;
        doc.as_object_mut().unwrap().remove("expose_profiles");
        doc["peers"][0]
            .as_object_mut()
            .unwrap()
            .remove("expose_profile");
        let parsed = Profile::parse(&doc.to_string(), own_key()).unwrap();
        assert!(parsed.expose_profiles.is_empty());
        assert!(parsed.peers[0].expose.is_empty());
    }

    #[test]
    fn consumed_service_guard_refuses_claustrum_but_accepts_phone_profile() {
        let mut doc: serde_json::Value =
            serde_json::from_str(&minimal_profile_json(&peer_key_hex())).unwrap();
        let entries = (0..32).map(|i| serde_json::json!({"module": "prefrontal-core", "tool": format!("phone_tool_{i}")})).collect::<Vec<_>>();
        doc["expose_profiles"]["phone"]["expose"] = serde_json::json!(entries);
        assert!(!CONSUMED_SERVICES.contains(&"prefrontal-core"));
        assert_eq!(
            Profile::parse(&doc.to_string(), own_key()).unwrap().peers[0]
                .expose
                .len(),
            32
        );
        doc["expose_profiles"]["phone"]["expose"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"module": "claustrum", "operation": "read"}));
        let error = Profile::parse(&doc.to_string(), own_key()).unwrap_err();
        assert!(
            matches!(&error, ProfileError::Peer { kind: PeerErrorKind::ConsumedServiceRequiresComputer { module, .. }, .. } if module == "claustrum")
        );
        assert!(error.to_string().contains("phone") && error.to_string().contains("claustrum"));
        doc["expose_profiles"]["phone"]["expose"]
            .as_array_mut()
            .unwrap()
            .pop();
        assert!(Profile::parse(&doc.to_string(), own_key()).is_ok());
    }

    #[test]
    fn app_roster_class_refuses_phone_and_computer_vault_exposure() {
        let mut doc: serde_json::Value =
            serde_json::from_str(&minimal_profile_json(&peer_key_hex())).unwrap();
        let parse = |doc: &serde_json::Value| {
            Profile::parse_with_roster_classes(&doc.to_string(), own_key(), |_| {
                PeerExposureClass::App
            })
        };
        for operation in ["secret.deposit", "credential.public_key"] {
            doc["expose_profiles"]["phone"]["expose"] =
                serde_json::json!([{"module":"claustrum","operation":operation}]);
            assert!(
                matches!(
                    parse(&doc),
                    Err(ProfileError::Peer {
                        kind: PeerErrorKind::ConsumedServiceDeniedToApp { .. },
                        ..
                    })
                ),
                "{operation}"
            );
        }
        doc["expose_profiles"]["phone"]["expose"] =
            serde_json::json!([{"module":"occipital","operation":"session.details"}]);
        assert!(
            parse(&doc).is_ok(),
            "group name does not determine app policy"
        );
    }

    #[test]
    fn consumed_operations_require_every_assigned_peer_to_be_a_roster_computer() {
        let mut doc: serde_json::Value =
            serde_json::from_str(&minimal_profile_json(&peer_key_hex())).unwrap();
        doc["expose_profiles"]["phone"]["expose"] =
            serde_json::json!([{"module":"claustrum","operation":"credential.public_key"}]);
        let parsed =
            Profile::parse_with_computer_peers(&doc.to_string(), own_key(), |_| true).unwrap();
        let peer = &parsed.peers[0];
        assert!(peer.exposes_operation(
            "claustrum",
            "credential.public_key",
            true,
            &peer.expose,
            None
        ));
        assert!(!peer.exposes_operation(
            "claustrum",
            "credential.public_key",
            true,
            &peer.expose,
            Some(&[])
        ));
        assert!(!peer.exposes_tool(
            "claustrum",
            "credential.public_key",
            true,
            &peer.expose,
            None
        ));
        assert!(Profile::parse(&doc.to_string(), own_key())
            .unwrap_err()
            .to_string()
            .contains("roster class computer"));
        let first_key = peer.public_key;
        let mut second = doc["peers"][0].clone();
        second["name"] = serde_json::json!("non-computer");
        second["public_key_hex"] = serde_json::json!("cc".repeat(32));
        doc["peers"].as_array_mut().unwrap().push(second);
        let error =
            Profile::parse_with_computer_peers(&doc.to_string(), own_key(), |key| key == first_key)
                .unwrap_err()
                .to_string();
        assert!(
            error.contains("non-computer")
                && error.contains("claustrum")
                && error.contains("computer"),
            "{error}"
        );
        doc["expose_profiles"]["phone"]["expose"] =
            serde_json::json!([{"module":"claustrum","tool":"read"}]);
        assert!(Profile::parse_with_computer_peers(&doc.to_string(), own_key(), |_| true).is_err());
    }

    #[test]
    fn parser_does_not_log_unused_profiles() {
        use std::sync::{Arc, Mutex};
        use tracing::{field, span, Event, Metadata, Subscriber};
        #[derive(Clone, Default)]
        struct Capture(Arc<Mutex<String>>);
        impl field::Visit for Capture {
            fn record_debug(&mut self, field: &field::Field, value: &dyn std::fmt::Debug) {
                *self.0.lock().unwrap() += &format!("{field}={value:?} ");
            }
        }
        impl Subscriber for Capture {
            fn enabled(&self, _: &Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
                span::Id::from_u64(1)
            }
            fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
            fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
            fn event(&self, event: &Event<'_>) {
                event.record(&mut self.clone());
            }
            fn enter(&self, _: &span::Id) {}
            fn exit(&self, _: &span::Id) {}
        }
        let log = Capture::default();
        // With a single subscriber in the process, tracing would let the thread
        // that reaches a log call first decide for all whether it is wanted.
        let _second = tracing::Dispatch::new(log.clone());
        let mut doc: serde_json::Value =
            serde_json::from_str(&minimal_profile_json(&peer_key_hex())).unwrap();
        doc["expose_profiles"]["unused_parser_log_marker"] = serde_json::json!({"expose": []});
        tracing::subscriber::with_default(log.clone(), || {
            tracing::warn!("the capture works");
            Profile::parse(&doc.to_string(), own_key()).unwrap();
        });
        let lines = log.0.lock().unwrap();
        assert!(lines.contains("the capture works"));
        assert!(!lines.contains("unused_parser_log_marker"));
    }

    #[test]
    fn parses_minimal_profile_with_defaults() {
        let hex = peer_key_hex();
        let profile = Profile::parse(&minimal_profile_json(&hex), own_key()).unwrap();
        assert_eq!(profile.peers.len(), 1);
        let peer = &profile.peers[0];
        assert_eq!(peer.max_body_bytes, DEFAULT_MAX_BODY_BYTES);
        assert_eq!(peer.max_in_flight, DEFAULT_MAX_IN_FLIGHT);
        assert_eq!(peer.keepalive_interval_ms, DEFAULT_KEEPALIVE_MS);
        assert_eq!(peer.default_deadline_ms, DEFAULT_DEADLINE_MS);
        assert_eq!(
            peer.ledger_retention_grace_ms,
            DEFAULT_LEDGER_RETENTION_GRACE_MS
        );
        assert_eq!(
            peer.max_ledger_rows_per_peer,
            DEFAULT_MAX_LEDGER_ROWS_PER_PEER
        );
        assert_eq!(
            peer.max_ledger_bytes_per_peer,
            DEFAULT_MAX_LEDGER_BYTES_PER_PEER
        );
        assert_eq!(
            peer.ledger_dispatch_max_ms,
            DEFAULT_DEADLINE_MS.saturating_mul(2)
        );
        assert_eq!(peer.reconnect_grace_ms, DEFAULT_RECONNECT_GRACE_MS);
        assert_eq!(profile.audit_retention_ms, DEFAULT_AUDIT_RETENTION_MS);
        assert_eq!(profile.audit_max_rows, DEFAULT_AUDIT_MAX_ROWS);
        assert!(profile.mdns_advertise);
        assert!(peer.exposes_tool("stub", "stub_echo", true, &peer.expose, None));
        assert!(!peer.exposes_tool("stub", "stub_hidden", true, &peer.expose, None));
        assert!(!peer.exposes_tool("aft", "stub_echo", true, &peer.expose, None));
        assert!(!peer.exposes_operation("stub", "stub_echo", true, &peer.expose, None));
        assert_eq!(profile.peer_by_key(&peer.public_key).unwrap().name, "vps");
        assert!(profile.rendezvous.is_none());
    }

    /// Build a profile whose rendezvous section carries the given field values.
    fn rendezvous_profile_json(control_url: &str, relay_base_url: &str, insecure: bool) -> String {
        let hex = peer_key_hex();
        minimal_profile_json(&hex).replace(
            r#""listen_addr": "0.0.0.0:7841","#,
            &format!(
                r#""listen_addr": "0.0.0.0:7841",
              "rendezvous": {{
                "account": true,
                "control_url": "{control_url}",
                "relay_base_url": "{relay_base_url}",
                "allow_insecure_relay": {insecure},
                "device_token_path": "/tmp/fed.token"
              }},"#
            ),
        )
    }

    #[test]
    fn remote_ws_control_requires_explicit_insecure_permission() {
        let error = Profile::parse(
            &rendezvous_profile_json("ws://remote.example/v1/ws", "wss://relay.example", false),
            own_key(),
        )
        .expect_err("remote ws control must be refused");
        assert!(error.to_string().contains("remote.example"));
        assert!(error.to_string().contains("wss://"));
        for url in [
            "ws://127.0.0.1",
            "ws://127.9.8.7:8787",
            "ws://[::1]",
            "ws://localhost",
            "wss://remote.example",
        ] {
            assert!(
                Profile::parse(
                    &rendezvous_profile_json(url, "wss://relay.example", false),
                    own_key()
                )
                .is_ok(),
                "{url}"
            );
        }
    }

    /// A bare origin is the spelling the CLI's --control-url flag takes, so
    /// operators write it here too. It now loads and dials rather than loading
    /// and 404ing.
    #[test]
    fn control_url_accepts_a_bare_origin_and_appends_the_control_path() {
        for (input, expected) in [
            ("wss://rdv.example", "wss://rdv.example/v1/ws"),
            ("wss://rdv.example/", "wss://rdv.example/v1/ws"),
            ("wss://rdv.example:8443", "wss://rdv.example:8443/v1/ws"),
            ("wss://rdv.example/v1/ws", "wss://rdv.example/v1/ws"),
            ("wss://rdv.example/v1/ws/", "wss://rdv.example/v1/ws"),
            ("ws://localhost:8787", "ws://localhost:8787/v1/ws"),
        ] {
            let json = rendezvous_profile_json(input, "wss://relay.example", true);
            let profile = Profile::parse(&json, own_key()).unwrap();
            assert_eq!(
                profile.rendezvous.as_ref().unwrap().control_url,
                expected,
                "input {input}"
            );
        }
    }

    /// A present-but-wrong path is a typo, not a convention, so it must not be
    /// silently rewritten into the right one.
    #[test]
    fn control_url_rejects_a_wrong_path_or_scheme_at_load() {
        for input in [
            "wss://rdv.example/v1/wrong",
            "wss://rdv.example/ws",
            "https://rdv.example/v1/ws",
            "rdv.example/v1/ws",
            "wss://user@rdv.example/v1/ws",
            "wss://rdv.example/v1/ws?token=1",
        ] {
            let json = rendezvous_profile_json(input, "wss://relay.example", true);
            let error = Profile::parse(&json, own_key()).unwrap_err();
            match error {
                ProfileError::RendezvousField {
                    field, ref value, ..
                } => {
                    assert_eq!(field, "rendezvous.control_url", "input {input}");
                    assert_eq!(value, input);
                }
                other => panic!("expected a control_url field error for {input}, got {other:?}"),
            }
        }
    }

    /// An `https://` relay base is the typo that reads as correct and is not:
    /// the dialer requires `wss`, so a daemon configured this way refused every
    /// pushed relay grant, once per dial, as a runtime warning far from the
    /// profile that caused it.
    #[test]
    fn relay_base_url_scheme_is_validated_at_load() {
        let json = rendezvous_profile_json("wss://rdv.example", "https://relay.example", false);
        match Profile::parse(&json, own_key()).unwrap_err() {
            ProfileError::RendezvousField { field, value, .. } => {
                assert_eq!(field, "rendezvous.relay_base_url");
                assert_eq!(value, "https://relay.example");
            }
            other => panic!("expected a relay_base_url field error, got {other:?}"),
        }
    }

    /// Mirrors the dialer's rule rather than inventing a stricter one: ws:// is
    /// legal exactly when allow_insecure_relay is set.
    #[test]
    fn insecure_relay_scheme_follows_the_allow_insecure_relay_flag() {
        let permitted = rendezvous_profile_json("wss://rdv.example", "ws://relay.example", true);
        assert_eq!(
            Profile::parse(&permitted, own_key())
                .unwrap()
                .rendezvous
                .as_ref()
                .unwrap()
                .relay_base_url,
            "ws://relay.example"
        );

        let refused = rendezvous_profile_json("wss://rdv.example", "ws://relay.example", false);
        assert!(matches!(
            Profile::parse(&refused, own_key()).unwrap_err(),
            ProfileError::RendezvousField {
                field: "rendezvous.relay_base_url",
                ..
            }
        ));
    }

    #[test]
    fn parses_rendezvous_section_without_changing_peers() {
        let hex = peer_key_hex();
        let json = minimal_profile_json(&hex).replace(
            r#""listen_addr": "0.0.0.0:7841","#,
            r#""listen_addr": "0.0.0.0:7841",
              "rendezvous": {
                "account": true,
                "control_url": "wss://rdv.example/v1/ws",
                "relay_base_url": "wss://relay.example",
                "device_token_path": "/tmp/fed.token"
              },"#,
        );
        let profile = Profile::parse(&json, own_key()).unwrap();
        let rdv = profile.rendezvous.as_ref().unwrap();
        assert_eq!(rdv.control_url, "wss://rdv.example/v1/ws");
        assert_eq!(rdv.relay_base_url, "wss://relay.example");
        assert!(!rdv.allow_insecure_relay);
        assert_eq!(profile.peers.len(), 1);
        assert_eq!(profile.peers[0].expose.len(), 1);
    }

    #[test]
    fn deny_all_default_when_expose_absent() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{
                  "name": "locked",
                  "public_key_hex": "{hex}",
                  "bind_identity": {{
                    "project_root": "/srv/fed", "session": "s"
                  }}
                }}
              ]
            }}"#
        );
        let profile = Profile::parse(&json, own_key()).unwrap();
        let peer = &profile.peers[0];
        assert!(peer.expose.is_empty());
        assert!(!peer.exposes_tool("anything", "at_all", false, &peer.expose, None));
        assert!(!peer.exposes_operation("anything", "at_all", false, &peer.expose, None));
        assert!(peer.exposed_modules(true, &peer.expose, None).is_empty());
        assert!(profile.listen_addr.is_none());
        assert!(peer.address.is_none());
    }

    #[test]
    fn exposure_policy_does_not_require_a_roster_field() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "expose_profiles": {{ "phone": {{ "expose": [ {{ "module": "stub", "tool": "stub_echo" }} ] }} }},
              "peers": [
                {{
                  "name": "compat",
                  "public_key_hex": "{hex}",
                  "expose_profile": "phone",
                  "bind_identity": {{
                    "project_root": "/srv/fed", "session": "s"
                  }}
                }}
              ]
            }}"#
        );

        let profile = Profile::parse(&json, own_key()).unwrap();
        assert!(profile.peers[0].configured_module("stub", &profile.peers[0].expose, None));
    }

    #[test]
    fn profile_without_roster_field_is_loadable_and_denied_by_false_authority() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{
                  "name": "quiet",
                  "public_key_hex": "{hex}",
                  "bind_identity": {{
                    "project_root": "/srv/fed", "session": "s"
                  }}
                }}
              ]
            }}"#
        );

        let profile = Profile::parse(&json, own_key()).unwrap();
        assert!(!profile.peers[0].exposes_tool(
            "anything",
            "at_all",
            false,
            &profile.peers[0].expose,
            None
        ));
    }

    #[test]
    fn rejects_explicit_null_verified_even_with_expose() {
        let hex = peer_key_hex();
        let json = minimal_profile_json(&hex).replace(
            r#""expose_profile": "phone","#,
            r#""verified": null,
                   "expose_profile": "phone","#,
        );
        let result = Profile::parse(&json, own_key());
        assert!(
            matches!(
                result,
                Err(ProfileError::Parse(ref message)) if message.contains("explicit null is not allowed")
            ),
            "expected explicit null rejection, got {result:?}"
        );
    }

    #[test]
    fn any_legacy_verified_peer_field_is_rejected() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "expose_profiles": {{ "phone": {{ "expose": [ {{ "module": "stub", "tool": "stub_echo" }} ] }} }},
              "peers": [
                {{
                  "name": "locked",
                  "public_key_hex": "{hex}",
                  "verified": false,
                  "expose_profile": "phone",
                  "bind_identity": {{
                    "project_root": "/srv/fed", "session": "s"
                  }}
                }}
              ]
            }}"#
        );

        let result = Profile::parse(&json, own_key());
        assert!(matches!(
            result,
            Err(ProfileError::Peer {
                kind: PeerErrorKind::LegacyVerified,
                ..
            })
        ));
    }

    #[test]
    fn configuration_validation_defers_only_unknown_self_identity() {
        let own = own_key();
        let raw = minimal_profile_json(&own.to_hex());
        Profile::validate_configuration(&raw).unwrap();
        assert!(matches!(
            Profile::parse(&raw, own),
            Err(ProfileError::Peer {
                kind: PeerErrorKind::SelfPeering,
                ..
            })
        ));
        let mut document: serde_json::Value = serde_json::from_str(&raw).unwrap();
        document["peers"][0]["public_key_hex"] = serde_json::json!("not-hex");
        assert!(matches!(
            Profile::validate_configuration(&document.to_string()),
            Err(ProfileError::Peer {
                kind: PeerErrorKind::Key(_),
                ..
            })
        ));
        let mut document: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let duplicate = document["peers"][0].clone();
        document["peers"].as_array_mut().unwrap().push(duplicate);
        assert!(matches!(
            Profile::validate_configuration(&document.to_string()),
            Err(ProfileError::Peer {
                kind: PeerErrorKind::DuplicateKey,
                ..
            })
        ));
    }

    #[test]
    fn rejects_self_peering() {
        let own = own_key();
        let json = minimal_profile_json(&own.to_hex());
        let err = Profile::parse(&json, own).unwrap_err();
        assert!(matches!(
            err,
            ProfileError::Peer {
                kind: PeerErrorKind::SelfPeering,
                ..
            }
        ));
    }

    #[test]
    fn rejects_duplicate_peer_keys() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{ "name": "a", "public_key_hex": "{hex}",
                   "bind_identity": {{ "project_root": "/a", "session": "s" }} }},
                {{ "name": "b", "public_key_hex": "{hex}",
                   "bind_identity": {{ "project_root": "/b", "session": "s" }} }}
              ]
            }}"#
        );
        let err = Profile::parse(&json, own_key()).unwrap_err();
        assert!(matches!(
            err,
            ProfileError::Peer {
                kind: PeerErrorKind::DuplicateKey,
                ..
            }
        ));
    }

    #[test]
    fn rejects_small_order_peer_key() {
        let zero_hex = "00".repeat(32);
        let json = minimal_profile_json(&zero_hex);
        let err = Profile::parse(&json, own_key()).unwrap_err();
        assert!(matches!(
            err,
            ProfileError::Peer {
                kind: PeerErrorKind::Key(_),
                ..
            }
        ));
    }

    #[test]
    fn rejects_bad_tool_expose_identifiers() {
        for (module, tool) in [
            ("has:colon", "t"),
            ("has space", "t"),
            ("", "t"),
            ("m", "bad.tool"),
            ("m", "café"),
            ("m", &"x".repeat(129)),
        ] {
            let hex = peer_key_hex();
            let json = format!(
                r#"{{
                  "device_key_path": "/tmp/fed.key",
              "expose_profiles": {{ "phone": {{ "expose": [ {{ "module": "{module}", "tool": "{tool}" }} ] }} }},
                  "peers": [
                    {{ "name": "p", "public_key_hex": "{hex}",
                       "expose_profile": "phone",
                       "bind_identity": {{ "project_root": "/a", "session": "s" }} }}
                  ]
                }}"#
            );
            let err = Profile::parse(&json, own_key()).unwrap_err();
            assert!(
                matches!(
                    err,
                    ProfileError::ExposeProfile {
                        kind: ExposeProfileErrorKind::Entry(PeerErrorKind::BadExposeEntry {
                            axis: "tool",
                            ..
                        }),
                        ..
                    }
                ),
                "expected BadExposeEntry for ({module:?}, {tool:?}), got {err:?}"
            );
        }
    }

    #[test]
    fn operation_expose_accepts_dotted_names_only_on_the_operation_axis() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "expose_profiles": {{ "phone": {{ "expose": [
                     {{ "module": "quota", "operation": "usage.get" }},
                     {{ "module": "quota", "tool": "usage_get" }}
                   ] }} }},
              "peers": [
                 {{ "name": "p", "public_key_hex": "{hex}",
                   "expose_profile": "phone",
                   "bind_identity": {{ "project_root": "/a", "session": "s" }} }}
              ]
            }}"#
        );
        let profile = Profile::parse(&json, own_key()).unwrap();
        let peer = &profile.peers[0];
        assert!(peer.exposes_operation("quota", "usage.get", true, &peer.expose, None));
        assert!(!peer.exposes_tool("quota", "usage.get", true, &peer.expose, None));
        assert!(peer.exposes_tool("quota", "usage_get", true, &peer.expose, None));
        assert!(peer
            .exposed_modules(true, &peer.expose, None)
            .contains("quota"));
    }

    #[test]
    fn rejects_bad_operation_expose_identifiers() {
        for operation in ["bad:name", "has space", "café", ""] {
            let hex = peer_key_hex();
            let json = format!(
                r#"{{
                  "device_key_path": "/tmp/fed.key",
              "expose_profiles": {{ "phone": {{ "expose": [ {{ "module": "m", "operation": "{operation}" }} ] }} }},
                  "peers": [
                    {{ "name": "p", "public_key_hex": "{hex}",
                       "expose_profile": "phone",
                       "bind_identity": {{ "project_root": "/a", "session": "s" }} }}
                  ]
                }}"#
            );
            let err = Profile::parse(&json, own_key()).unwrap_err();
            assert!(matches!(
                err,
                ProfileError::ExposeProfile {
                    kind: ExposeProfileErrorKind::Entry(PeerErrorKind::BadExposeEntry {
                        axis: "operation",
                        ..
                    }),
                    ..
                }
            ));
        }
    }

    #[test]
    fn rejects_expose_entries_with_both_axes_or_neither_axis() {
        let hex = peer_key_hex();
        let both = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "expose_profiles": {{ "phone": {{ "expose": [ {{ "module": "m", "tool": "x", "operation": "x.y" }} ] }} }},
              "peers": [
                {{ "name": "p", "public_key_hex": "{hex}",
                   "expose_profile": "phone",
                   "bind_identity": {{ "project_root": "/a", "session": "s" }} }}
              ]
            }}"#
        );
        assert!(matches!(
            Profile::parse(&both, own_key()).unwrap_err(),
            ProfileError::ExposeProfile {
                kind: ExposeProfileErrorKind::Entry(PeerErrorKind::ExposeEntryHasBothFields { .. }),
                ..
            }
        ));

        let neither = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "expose_profiles": {{ "phone": {{ "expose": [ {{ "module": "m" }} ] }} }},
              "peers": [
                {{ "name": "p", "public_key_hex": "{hex}",
                   "expose_profile": "phone",
                   "bind_identity": {{ "project_root": "/a", "session": "s" }} }}
              ]
            }}"#
        );
        assert!(matches!(
            Profile::parse(&neither, own_key()).unwrap_err(),
            ProfileError::ExposeProfile {
                kind: ExposeProfileErrorKind::Entry(PeerErrorKind::ExposeEntryMissingTarget { .. }),
                ..
            }
        ));
    }

    #[test]
    fn rejects_explicit_null_expose_axes() {
        for expose in [
            r#"{ "module": "m", "tool": null, "operation": "usage.get" }"#,
            r#"{ "module": "m", "tool": "read", "operation": null }"#,
        ] {
            let hex = peer_key_hex();
            let json = format!(
                r#"{{
                  "device_key_path": "/tmp/fed.key",
              "expose_profiles": {{ "phone": {{ "expose": [ {expose} ] }} }},
                  "peers": [
                    {{ "name": "p", "public_key_hex": "{hex}",
                       "expose_profile": "phone",
                       "bind_identity": {{ "project_root": "/a", "session": "s" }} }}
                  ]
                }}"#
            );
            let result = Profile::parse(&json, own_key());
            assert!(
                matches!(
                    result,
                    Err(ProfileError::ExposeProfile { ref profile, kind: ExposeProfileErrorKind::InvalidEntry { ref detail, .. } }) if profile == "phone" && detail.contains("explicit null is not allowed")
                ),
                "expected explicit null rejection for {expose}, got {result:?}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_expose_entries_per_axis_only() {
        let hex = peer_key_hex();
        let duplicate_tool = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "expose_profiles": {{ "phone": {{ "expose": [
                     {{ "module": "m", "tool": "x" }},
                     {{ "module": "m", "tool": "x" }}
                   ] }} }},
              "peers": [
                {{ "name": "p", "public_key_hex": "{hex}",
                   "expose_profile": "phone",
                   "bind_identity": {{ "project_root": "/a", "session": "s" }} }}
              ]
            }}"#
        );
        assert!(matches!(
            Profile::parse(&duplicate_tool, own_key()).unwrap_err(),
            ProfileError::ExposeProfile {
                kind: ExposeProfileErrorKind::Entry(PeerErrorKind::DuplicateExposeEntry {
                    axis: "tool",
                    ..
                }),
                ..
            }
        ));

        let cross_axis_same_name = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "expose_profiles": {{ "phone": {{ "expose": [
                     {{ "module": "m", "tool": "x" }},
                     {{ "module": "m", "operation": "x" }}
                   ] }} }},
              "peers": [
                 {{ "name": "p", "public_key_hex": "{hex}",
                   "expose_profile": "phone",
                   "bind_identity": {{ "project_root": "/a", "session": "s" }} }}
              ]
            }}"#
        );
        let profile = Profile::parse(&cross_axis_same_name, own_key()).unwrap();
        let peer = &profile.peers[0];
        assert!(peer.exposes_tool("m", "x", true, &peer.expose, None));
        assert!(peer.exposes_operation("m", "x", true, &peer.expose, None));
    }

    #[test]
    fn parses_explicit_audit_retention_knobs() {
        let hex = peer_key_hex();
        let json = minimal_profile_json(&hex).replace(
            r#""listen_addr": "0.0.0.0:7841","#,
            r#""listen_addr": "0.0.0.0:7841",
              "audit_retention_ms": 7200000,
              "audit_max_rows": 1200,"#,
        );
        let profile = Profile::parse(&json, own_key()).unwrap();
        assert_eq!(profile.audit_retention_ms, 7_200_000);
        assert_eq!(profile.audit_max_rows, 1_200);
    }

    #[test]
    fn parses_audit_max_rows_at_sqlite_limit() {
        let hex = peer_key_hex();
        let json = minimal_profile_json(&hex).replace(
            r#""listen_addr": "0.0.0.0:7841","#,
            &format!(
                r#""listen_addr": "0.0.0.0:7841",
                  "audit_max_rows": {},"#,
                MAX_AUDIT_MAX_ROWS
            ),
        );

        let profile = Profile::parse(&json, own_key()).unwrap();
        assert_eq!(profile.audit_max_rows, MAX_AUDIT_MAX_ROWS);
    }

    #[test]
    fn rejects_audit_max_rows_above_sqlite_limit() {
        let hex = peer_key_hex();
        let value = MAX_AUDIT_MAX_ROWS + 1;
        let json = minimal_profile_json(&hex).replace(
            r#""listen_addr": "0.0.0.0:7841","#,
            &format!(
                r#""listen_addr": "0.0.0.0:7841",
                  "audit_max_rows": {value},"#,
            ),
        );

        let error = Profile::parse(&json, own_key()).unwrap_err();
        let message = error.to_string();
        assert!(matches!(
            error,
            ProfileError::AuditMaxRowsOutOfRange {
                value: got_value,
                min: MIN_AUDIT_MAX_ROWS,
                max: MAX_AUDIT_MAX_ROWS,
            } if got_value == value
        ));
        assert!(
            message.contains(&format!("maximum {MAX_AUDIT_MAX_ROWS}")),
            "error must name the maximum: {message}"
        );
    }

    #[test]
    fn rejects_audit_max_rows_below_minimum() {
        let hex = peer_key_hex();
        let value = MIN_AUDIT_MAX_ROWS - 1;
        let json = minimal_profile_json(&hex).replace(
            r#""listen_addr": "0.0.0.0:7841","#,
            &format!(
                r#""listen_addr": "0.0.0.0:7841",
                  "audit_max_rows": {value},"#,
            ),
        );

        let error = Profile::parse(&json, own_key()).unwrap_err();
        assert!(matches!(
            error,
            ProfileError::AuditMaxRowsOutOfRange {
                value: got_value,
                min: MIN_AUDIT_MAX_ROWS,
                max: MAX_AUDIT_MAX_ROWS,
            } if got_value == value
        ));
    }

    #[test]
    fn rejects_invalid_or_null_audit_retention_knobs() {
        let hex = peer_key_hex();
        for (field, value) in [
            ("audit_retention_ms", "0"),
            ("audit_retention_ms", "3599999"),
            ("audit_retention_ms", "-1"),
        ] {
            let json = minimal_profile_json(&hex).replace(
                r#""listen_addr": "0.0.0.0:7841","#,
                &format!(
                    r#""listen_addr": "0.0.0.0:7841",
                      "{field}": {value},"#
                ),
            );
            let error = Profile::parse(&json, own_key()).unwrap_err();
            if value == "-1" {
                assert!(matches!(error, ProfileError::Parse(_)), "got {error:?}");
            } else {
                assert!(matches!(
                    error,
                    ProfileError::AuditRetentionOutOfRange { .. }
                ));
            }
        }

        for field in ["audit_retention_ms", "audit_max_rows"] {
            let json = minimal_profile_json(&hex).replace(
                r#""listen_addr": "0.0.0.0:7841","#,
                &format!(
                    r#""listen_addr": "0.0.0.0:7841",
                      "{field}": null,"#
                ),
            );
            let error = Profile::parse(&json, own_key()).unwrap_err();
            assert!(
                matches!(error, ProfileError::Parse(ref message) if message.contains("explicit null is not allowed")),
                "expected explicit null rejection for {field}, got {error:?}"
            );
        }
    }

    #[test]
    fn rejects_out_of_range_knobs() {
        for (field, json_frag) in [
            ("max_body_bytes", r#""max_body_bytes": 100"#),
            ("max_in_flight", r#""max_in_flight": 0"#),
            ("keepalive_interval_ms", r#""keepalive_interval_ms": 999"#),
            ("keepalive_interval_ms", r#""keepalive_interval_ms": 60001"#),
            ("default_deadline_ms", r#""default_deadline_ms": 3600001"#),
            (
                "max_ledger_rows_per_peer",
                r#""max_ledger_rows_per_peer": 0"#,
            ),
            (
                "max_ledger_bytes_per_peer",
                r#""max_ledger_bytes_per_peer": 4095"#,
            ),
            (
                "ledger_dispatch_max_ms",
                r#""ledger_dispatch_max_ms": 7200001"#,
            ),
            (
                "ledger_dispatch_max_ms",
                r#""default_deadline_ms": 2000, "ledger_dispatch_max_ms": 1999"#,
            ),
            ("reconnect_grace_ms", r#""reconnect_grace_ms": 999"#),
            ("reconnect_grace_ms", r#""reconnect_grace_ms": 300001"#),
        ] {
            let hex = peer_key_hex();
            let json = format!(
                r#"{{
                  "device_key_path": "/tmp/fed.key",
                  "peers": [
                    {{ "name": "p", "public_key_hex": "{hex}", {json_frag},
                       "bind_identity": {{ "project_root": "/a", "session": "s" }} }}
                  ]
                }}"#
            );
            let err = Profile::parse(&json, own_key()).unwrap_err();
            match err {
                ProfileError::Peer {
                    kind: PeerErrorKind::OutOfRange { field: got, .. },
                    ..
                } => assert_eq!(got, field),
                other => panic!("expected OutOfRange for {field}, got {other:?}"),
            }
        }
    }

    #[test]
    fn rejects_incomplete_bind_identity() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{ "name": "p", "public_key_hex": "{hex}",
                   "bind_identity": {{ "project_root": "", "session": "" }} }}
              ]
            }}"#
        );
        let err = Profile::parse(&json, own_key()).unwrap_err();
        assert!(matches!(
            err,
            ProfileError::Peer {
                kind: PeerErrorKind::IncompleteBindIdentity,
                ..
            }
        ));
    }

    #[test]
    fn rejects_profile_authored_harness() {
        let mut doc: serde_json::Value =
            serde_json::from_str(&minimal_profile_json(&peer_key_hex())).unwrap();
        for harness in [
            serde_json::json!("fed-phone:spoof"),
            serde_json::Value::Null,
        ] {
            doc["peers"][0]["bind_identity"]["harness"] = harness;
            let error = Profile::parse(&doc.to_string(), own_key()).unwrap_err();
            assert!(matches!(
                error,
                ProfileError::Peer {
                    kind: PeerErrorKind::StampedHarness,
                    ..
                }
            ));
            assert!(error.to_string().contains("callosum now sets it"));
        }
    }

    // --- federation_exposure shape + MemberExposureClaims + effective_expose
    // (spec §2, §3, §5.2, §8). Slice 1 foundation tests.

    fn empty_static_peer() -> Peer {
        // A peer with an empty static `expose` (the OrgGrant-only case, spec §3).
        let own = DeviceKeypair::generate().unwrap().public();
        let peer_hex = DeviceKeypair::generate().unwrap().public().to_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{ "name": "p", "public_key_hex": "{peer_hex}",
                   "bind_identity": {{ "project_root": "/a", "session": "s" }} }}
              ]
            }}"#
        );
        let mut profile = Profile::parse(&json, own).unwrap();
        profile.peers.remove(0)
    }

    #[test]
    fn profile_rejects_duplicate_exposure_profile_names_and_members() {
        let base = minimal_profile_json(&peer_key_hex());
        for definition in [
            r#""phone":{"expose":[]},"phone":{"expose":[{"module":"stub","tool":"stub_echo"}]}"#,
            r#""phone":{"expose":[],"expose":[{"module":"stub","tool":"stub_echo"}]}"#,
            r#""phone":{"expose":[{"module":"claustrum","module":"stub","tool":"stub_echo"}]}"#,
        ] {
            let doc = base.replace(
                r#""phone": { "expose": [ { "module": "stub", "tool": "stub_echo" } ] }"#,
                definition,
            );
            assert!(
                Profile::parse(&doc, own_key()).is_err(),
                "duplicate exposure authority accepted: {definition}"
            );
        }
        let additive = base.replace(
            r#""device_key_path""#,
            r#""future_setting":true,"device_key_path""#,
        );
        assert!(Profile::parse(&additive, own_key()).is_ok());
    }

    #[test]
    fn organization_exposure_rejects_consumed_services_on_both_axes() {
        for axis in ["tool", "operation"] {
            let claim = serde_json::json!([{"module": "claustrum", axis: "read"}]);
            assert!(
                parse_federation_exposure(claim.to_string().as_bytes()).is_err(),
                "consumed service accepted on {axis} axis"
            );
            let ordinary = serde_json::json!([{"module": "stub", axis: "read"}]);
            assert!(parse_federation_exposure(ordinary.to_string().as_bytes()).is_ok());
        }
    }

    #[test]
    fn persisted_consumed_exposure_cannot_authorize_or_enter_catalog() {
        let profile = Profile::parse(&minimal_profile_json(&peer_key_hex()), own_key()).unwrap();
        let peer = &profile.peers[0];
        let exposure = vec![
            ExposeEntry::Tool {
                module: "claustrum".into(),
                tool: "read".into(),
            },
            ExposeEntry::Operation {
                module: "claustrum".into(),
                operation: "read".into(),
            },
        ];
        assert!(!peer.exposes_tool("claustrum", "read", true, &[], Some(&exposure)));
        assert!(!peer.exposes_operation("claustrum", "read", true, &[], Some(&exposure)));
        assert!(!peer.configured_module("claustrum", &[], Some(&exposure)));
        assert!(!peer
            .exposed_modules(true, &[], Some(&exposure))
            .contains("claustrum"));
    }

    #[test]
    fn federation_exposure_parses_valid_tool_and_operation_entries() {
        let json = br#"[
            { "module": "stub", "tool": "stub_echo" },
            { "module": "quota", "operation": "usage.get" }
        ]"#;
        let set = parse_federation_exposure(json).unwrap();
        assert_eq!(set.len(), 2);
        assert!(
            matches!(&set[0], ExposeEntry::Tool { module, tool } if module == "stub" && tool == "stub_echo")
        );
        assert!(
            matches!(&set[1], ExposeEntry::Operation { module, operation } if module == "quota" && operation == "usage.get")
        );
    }

    #[test]
    fn federation_exposure_rejects_entry_with_both_tool_and_operation() {
        let json = br#"[ { "module": "m", "tool": "x", "operation": "x.y" } ]"#;
        let err = parse_federation_exposure(json).unwrap_err();
        assert!(matches!(
            err,
            FederationExposureError::EntryHasBothFields { module, tool, operation }
                if module == "m" && tool == "x" && operation == "x.y"
        ));
    }

    #[test]
    fn federation_exposure_rejects_entry_with_neither_tool_nor_operation() {
        let json = br#"[ { "module": "m" } ]"#;
        let err = parse_federation_exposure(json).unwrap_err();
        assert!(matches!(
            err,
            FederationExposureError::EntryMissingTarget { module } if module == "m"
        ));
    }

    #[test]
    fn federation_exposure_rejects_unknown_fields_deny_unknown_fields() {
        let json = br#"[ { "module": "m", "tool": "x", "extra": true } ]"#;
        let err = parse_federation_exposure(json).unwrap_err();
        assert!(
            matches!(err, FederationExposureError::Parse(ref m) if m.contains("unknown field"))
                || matches!(err, FederationExposureError::Parse(ref m) if m.contains("extra")),
            "expected deny-unknown-fields rejection, got {err:?}"
        );
    }

    #[test]
    fn federation_exposure_rejects_duplicate_tool_entry() {
        let json = br#"[
            { "module": "m", "tool": "x" },
            { "module": "m", "tool": "x" }
        ]"#;
        let err = parse_federation_exposure(json).unwrap_err();
        assert!(matches!(
            err,
            FederationExposureError::DuplicateEntry { module, axis: "tool", name }
                if module == "m" && name == "x"
        ));
    }

    #[test]
    fn federation_exposure_rejects_duplicate_operation_entry() {
        let json = br#"[
            { "module": "m", "operation": "x.y" },
            { "module": "m", "operation": "x.y" }
        ]"#;
        let err = parse_federation_exposure(json).unwrap_err();
        assert!(matches!(
            err,
            FederationExposureError::DuplicateEntry { module, axis: "operation", name }
                if module == "m" && name == "x.y"
        ));
    }

    #[test]
    fn federation_exposure_rejects_bad_identifiers() {
        let bad_tool = br#"[ { "module": "m", "tool": "bad.name" } ]"#;
        let err = parse_federation_exposure(bad_tool).unwrap_err();
        assert!(matches!(
            err,
            FederationExposureError::BadEntry { axis: "tool", .. }
        ));

        let bad_module = br#"[ { "module": "has:colon", "tool": "x" } ]"#;
        let err = parse_federation_exposure(bad_module).unwrap_err();
        assert!(matches!(
            err,
            FederationExposureError::BadEntry { axis: "tool", .. }
        ));
    }

    #[test]
    fn federation_exposure_accepts_empty_list() {
        // present + empty [] is the withdrawal signal (deny-all), a valid shape.
        let set = parse_federation_exposure(b"[]").unwrap();
        assert!(set.is_empty());
    }

    /// The entry cap bounds decoding, not just validation: the parser stops at
    /// the first entry past it, so what follows is never decoded. The entry
    /// after that one is not even a valid entry, and the refusal is still the
    /// count.
    #[test]
    fn federation_exposure_stops_decoding_at_the_first_entry_past_the_cap() {
        let mut entries: Vec<serde_json::Value> = (0..=MAX_EXPOSURE_ENTRIES)
            .map(|i| serde_json::json!({"module": "m", "tool": format!("t{i}")}))
            .collect();
        entries.push(serde_json::json!({"not_an_entry": true}));
        let bytes = serde_json::to_vec(&entries).unwrap();
        assert_eq!(
            parse_federation_exposure(&bytes),
            Err(FederationExposureError::TooManyEntries {
                actual: MAX_EXPOSURE_ENTRIES + 1
            })
        );

        // Within the cap, the same malformed entry is decoded and refused.
        let mut within_cap: Vec<serde_json::Value> = entries[..MAX_EXPOSURE_ENTRIES - 1].to_vec();
        within_cap.push(serde_json::json!({"not_an_entry": true}));
        assert!(matches!(
            parse_federation_exposure(&serde_json::to_vec(&within_cap).unwrap()),
            Err(FederationExposureError::Parse(_))
        ));
    }

    #[test]
    fn a2_exposure_parser_preserves_absent_empty_and_populated_claims() {
        let populated = serde_json::json!({
            "federation_exposure": [{ "module": "m", "tool": "read" }]
        });
        let parsed = parse_a2_member_exposure_claims(&populated, true).unwrap();
        assert_eq!(parsed.presence, ExposureClaimPresence::PresentNonEmpty);
        assert_eq!(
            parsed.federation_exposure,
            Some(vec![ExposeEntry::Tool {
                module: "m".into(),
                tool: "read".into(),
            }])
        );

        let empty = serde_json::json!({ "federation_exposure": [] });
        let parsed = parse_a2_member_exposure_claims(&empty, true).unwrap();
        assert_eq!(parsed.presence, ExposureClaimPresence::PresentEmpty);
        assert_eq!(parsed.federation_exposure, Some(Vec::new()));

        let absent_member = serde_json::json!({});
        let parsed = parse_a2_member_exposure_claims(&absent_member, true).unwrap();
        assert_eq!(parsed.presence, ExposureClaimPresence::AbsentMember);
        assert!(parsed.federation_exposure.is_none());

        let absent_non_member = parse_a2_member_exposure_claims(&absent_member, false).unwrap();
        assert_eq!(
            absent_non_member.presence,
            ExposureClaimPresence::AbsentNoMember
        );
        assert!(absent_non_member.federation_exposure.is_none());
    }

    #[test]
    fn a2_exposure_parser_rejects_malformed_claim_instead_of_treating_it_as_absent() {
        // Each case asserts WHICH refusal it produces, not merely that it is
        // refused. These three inputs fail for two different reasons, and a
        // bare is_err() cannot tell them apart -- nor can it tell any of them
        // from a parser that refuses EVERY claim, which would be a total
        // inability to consume org exposure rather than a working guard.
        for (a2, expected) in [
            (
                serde_json::json!({ "federation_exposure": null }),
                "federation_exposure claim must be an array",
            ),
            (
                serde_json::json!({ "federation_exposure": { "module": "m" } }),
                "federation_exposure claim must be an array",
            ),
            (
                serde_json::json!([{"module": "m", "tool": "read"}]),
                "A2 assertion must be a JSON object",
            ),
        ] {
            let error = parse_a2_member_exposure_claims(&a2, true)
                .expect_err("a malformed claim must never parse as absent");
            match &error {
                FederationExposureError::Parse(message) => assert_eq!(
                    message, expected,
                    "refused for the wrong reason: {a2} gave {error:?}"
                ),
                other => panic!("expected a parse refusal for {a2}, got {other:?}"),
            }
        }

        // POSITIVE CONTROL: a well-formed claim in the same run still parses.
        // Without it every assertion above is satisfied by a parser that
        // refuses everything.
        let good = serde_json::json!({
            "federation_exposure": [{ "module": "m", "tool": "read" }]
        });
        let parsed = parse_a2_member_exposure_claims(&good, true)
            .expect("a well-formed claim must still be accepted");
        assert_eq!(parsed.presence, ExposureClaimPresence::PresentNonEmpty);
    }

    #[test]
    fn member_exposure_claim_presence_discriminant_maps_spec_5_2() {
        // present + non-empty → Some([...]) / PresentNonEmpty
        let set = parse_federation_exposure(br#"[ { "module": "m", "tool": "x" } ]"#).unwrap();
        let claims = MemberExposureClaims::from_claim(Some(set), true);
        assert_eq!(claims.presence, ExposureClaimPresence::PresentNonEmpty);
        assert!(claims.federation_exposure.is_some());

        // present + empty [] → Some([]) / PresentEmpty (withdrawal = deny-all)
        let empty_set = parse_federation_exposure(b"[]").unwrap();
        let claims = MemberExposureClaims::from_claim(Some(empty_set), true);
        assert_eq!(claims.presence, ExposureClaimPresence::PresentEmpty);
        assert!(claims
            .federation_exposure
            .map(|s| s.is_empty())
            .unwrap_or(false));

        // absent + org membership → AbsentMember (schema violation → no-change)
        let claims = MemberExposureClaims::from_claim(None, true);
        assert_eq!(claims.presence, ExposureClaimPresence::AbsentMember);
        assert!(claims.federation_exposure.is_none());

        // absent + no membership → AbsentNoMember (static fallback)
        let claims = MemberExposureClaims::from_claim(None, false);
        assert_eq!(claims.presence, ExposureClaimPresence::AbsentNoMember);
        assert!(claims.federation_exposure.is_none());
    }

    #[test]
    fn effective_expose_none_falls_back_to_static() {
        // org_grant_exposure = None → static fallback (pre-org behavior unchanged).
        let peer = empty_static_peer();
        assert!(peer.expose.is_empty());
        let static_expose = vec![ExposeEntry::Tool {
            module: "stub".into(),
            tool: "stub_echo".into(),
        }];
        let eff = effective_expose(None, &static_expose);
        assert_eq!(eff.len(), 1);
    }

    #[test]
    fn effective_expose_some_empty_denies_all() {
        // Some([]) → deny-all (the withdrawal signal); static is NOT consulted.
        let static_expose = vec![ExposeEntry::Tool {
            module: "stub".into(),
            tool: "stub_echo".into(),
        }];
        let empty_org: Vec<ExposeEntry> = vec![];
        let eff = effective_expose(Some(&empty_org), &static_expose);
        assert!(eff.is_empty());
    }

    #[test]
    fn effective_expose_some_set_governs() {
        // Some([...]) → the compiled set governs; static is NOT consulted.
        let static_expose = vec![ExposeEntry::Tool {
            module: "stub".into(),
            tool: "stub_echo".into(),
        }];
        let org_set = vec![ExposeEntry::Tool {
            module: "aft".into(),
            tool: "read".into(),
        }];
        let eff = effective_expose(Some(&org_set), &static_expose);
        assert_eq!(eff.len(), 1);
        assert!(
            matches!(&eff[0], ExposeEntry::Tool { module, tool } if module == "aft" && tool == "read")
        );
    }

    #[test]
    fn org_grant_only_module_is_configured_via_effective_expose() {
        // Spec §3 / gate finding F-06/B1: an OrgGrant-only module (absent from
        // static) must NOT be refused as fed_unknown_module. With empty static
        // expose + org_grant_exposure = Some([the module]), configured_module
        // returns true via effective_expose.
        let peer = empty_static_peer();
        assert!(peer.expose.is_empty());
        let org_set = vec![ExposeEntry::Tool {
            module: "orgonly".into(),
            tool: "do_thing".into(),
        }];
        // Static-only (None): the module is unknown → refused (baseline).
        assert!(!peer.configured_module("orgonly", &peer.expose, None));
        // OrgGrant supplies the module → configured via effective_expose.
        assert!(peer.configured_module("orgonly", &peer.expose, Some(&org_set)));
        // And the tool is exposed under the OrgGrant set.
        assert!(peer.exposes_tool("orgonly", "do_thing", true, &peer.expose, Some(&org_set)));
        // A static-only tool is NOT exposed when the OrgGrant governs (Some([...])).
        assert!(!peer.exposes_tool("stub", "stub_echo", true, &peer.expose, Some(&org_set)));
    }

    #[test]
    fn org_grant_only_module_appears_in_exposed_modules() {
        // Spec §3: exposed_modules derives from effective_expose so OrgGrant-only
        // modules appear in the re-export catalog snapshot.
        let peer = empty_static_peer();
        let org_set = vec![
            ExposeEntry::Tool {
                module: "orgonly".into(),
                tool: "do_thing".into(),
            },
            ExposeEntry::Operation {
                module: "quota".into(),
                operation: "usage.get".into(),
            },
        ];
        let modules = peer.exposed_modules(true, &peer.expose, Some(&org_set));
        assert!(modules.contains("orgonly"));
        assert!(modules.contains("quota"));
        // Static fallback (None) yields nothing for this empty-static peer.
        let static_modules = peer.exposed_modules(true, &peer.expose, None);
        assert!(static_modules.is_empty());
    }

    #[test]
    fn org_grant_empty_set_denies_all_on_exposed_modules() {
        // Some([]) → deny-all: no modules exposed even if static had some.
        let peer = empty_static_peer();
        let empty_org: Vec<ExposeEntry> = vec![];
        let modules = peer.exposed_modules(true, &peer.expose, Some(&empty_org));
        assert!(modules.is_empty());
    }

    #[test]
    fn unverified_peer_exposes_nothing_even_with_org_grant() {
        // The trust axis (verified) composes as a conjunction: an unverified
        // peer exposes nothing regardless of the capability axis.
        let peer = empty_static_peer();
        let org_set = vec![ExposeEntry::Tool {
            module: "orgonly".into(),
            tool: "do_thing".into(),
        }];
        assert!(!peer.exposes_tool("orgonly", "do_thing", false, &peer.expose, Some(&org_set)));
        assert!(peer
            .exposed_modules(false, &peer.expose, Some(&org_set))
            .is_empty());
    }

    /// A default profile must report nothing: a warning that fires for every
    /// boot is noise, and noise is how a real override gets ignored.
    #[test]
    fn a_default_profile_reports_no_overrides() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{ "name": "p", "public_key_hex": "{hex}", "bind_identity": {{ "project_root": "/srv/fed", "session": "s" }} }}
              ]
            }}"#
        );
        let profile = Profile::parse(&json, own_key()).unwrap();
        assert_eq!(profile.non_default_settings(), Vec::new());
    }

    /// The drill scenario that motivated this: a relaxed knob left behind after
    /// a WAN drill. Both the peer scope and the value must survive into the
    /// report, since "something is off-default somewhere" is not actionable.
    #[test]
    fn mdns_opt_out_is_reported_with_its_boolean_value() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "mdns_advertise": false,
              "peers": [
                {{ "name": "p", "public_key_hex": "{hex}", "bind_identity": {{ "project_root": "/srv/fed", "session": "s" }} }}
              ]
            }}"#
        );
        let profile = Profile::parse(&json, own_key()).unwrap();
        assert!(!profile.mdns_advertise);
        assert_eq!(
            profile.non_default_settings(),
            vec![NonDefaultSetting::profile("mdns_advertise", 0, 1)]
        );
    }

    #[test]
    fn a_relaxed_knob_is_reported_with_scope_and_value() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "audit_max_rows": 2000,
              "peers": [
                {{ "name": "box", "public_key_hex": "{hex}", "reconnect_grace_ms": 2000, "bind_identity": {{ "project_root": "/srv/fed", "session": "s" }} }}
              ]
            }}"#
        );
        let profile = Profile::parse(&json, own_key()).unwrap();
        let reported = profile.non_default_settings();
        assert_eq!(reported.len(), 2, "{reported:?}");

        let grace = reported
            .iter()
            .find(|s| s.knob == "reconnect_grace_ms")
            .expect("the relaxed peer knob is reported");
        assert_eq!(grace.peer.as_deref(), Some("box"));
        assert_eq!(grace.configured, 2_000);
        assert_eq!(grace.default, DEFAULT_RECONNECT_GRACE_MS);
        assert_eq!(
            grace.to_string(),
            "peer box: reconnect_grace_ms = 2000 (default 90000)"
        );

        let rows = reported
            .iter()
            .find(|s| s.knob == "audit_max_rows")
            .expect("the profile-level knob is reported");
        assert_eq!(rows.peer, None, "a profile knob has no peer scope");
        assert_eq!(rows.configured, 2_000);
    }

    /// Pins the dispatch default's clamp, including past the boundary.
    ///
    /// Honest limit on what this proves: at today's constants the clamp NEVER
    /// binds for a legal profile, because `MAX_DEADLINE_MS * 2` equals
    /// `MAX_LEDGER_DISPATCH_MAX_MS` exactly and the deadline cannot exceed its
    /// own maximum. So a copy of this derivation that dropped the clamp -- which
    /// the first version of the boot report did -- is indistinguishable from the
    /// real one for every input a profile can express, and no test can currently
    /// tell them apart. The single shared definition is what removes the
    /// divergence; this test only fixes the definition's behaviour at and past
    /// the boundary, so that whichever constant moves first, the two callers
    /// move together.
    #[test]
    fn the_dispatch_default_is_clamped_and_shared() {
        assert_eq!(derived_ledger_dispatch_max_ms(1_000), 2_000);
        assert_eq!(
            derived_ledger_dispatch_max_ms(MAX_DEADLINE_MS),
            MAX_LEDGER_DISPATCH_MAX_MS,
            "at today's constants the doubling lands exactly on the clamp"
        );
        assert_eq!(
            derived_ledger_dispatch_max_ms(MAX_LEDGER_DISPATCH_MAX_MS),
            MAX_LEDGER_DISPATCH_MAX_MS,
            "the clamp must bind rather than doubling past the maximum"
        );
        assert_eq!(
            derived_ledger_dispatch_max_ms(u64::MAX),
            MAX_LEDGER_DISPATCH_MAX_MS
        );
    }

    /// `ledger_dispatch_max_ms` is compared against its derived default rather
    /// than a constant, so tuning only the deadline must NOT report it. Without
    /// this, every deadline change would emit a spurious second warning and
    /// train the reader to skim the ones that matter.
    #[test]
    fn a_derived_knob_is_not_reported_when_it_follows_its_source() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{ "name": "p", "public_key_hex": "{hex}", "default_deadline_ms": 60000, "bind_identity": {{ "project_root": "/srv/fed", "session": "s" }} }}
              ]
            }}"#
        );
        let profile = Profile::parse(&json, own_key()).unwrap();
        let reported = profile.non_default_settings();
        assert_eq!(
            reported.len(),
            1,
            "only the deadline itself should report: {reported:?}"
        );
        assert_eq!(reported[0].knob, "default_deadline_ms");
    }
}

#[cfg(test)]
#[path = "profile/project_root_tests.rs"]
mod project_root_tests;

#[cfg(test)]
#[path = "profile/load_refusal_tests.rs"]
mod load_refusal_tests;

#[cfg(test)]
#[path = "profile/service_address_tests.rs"]
mod service_address_tests;

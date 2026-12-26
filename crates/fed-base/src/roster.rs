//! What a roster row says about a device, without the store that keeps the row
//! and without the authorities that decide by it.

use fed_core::rdv::{ASSERTION_GRACE_MS, ASSERTION_TTL_MS};

/// The source of a roster decision.  Local and organization trust are kept as
/// disjoint enums so a state from one provenance cannot be mistaken for the
/// other provenance's state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    Local(LocalTrust),
    OrgGrant(OrgMembership),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalTrust {
    Pending,
    Verified,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgMembership {
    Member,
    Suspended,
    Dissolved,
    Tombstoned,
}

/// The local, account and device-binding generations for one admitted authority domain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DomainGenerationSet {
    pub local_generation: u64,
    pub account_authority_generation: u64,
    pub device_binding_generation: u64,
}

impl OrgMembership {
    /// Remediation strength of an org-grant state, ordered so a later, weaker
    /// epoch push can never undo a stronger earlier one. This encodes
    /// REMEDIATION STRENGTH, not lifecycle order: `Member` is the un-downgraded
    /// state and sits below every downgrade, while `Dissolved` is terminal and
    /// the strongest. Epoch pushes advance freshness by epoch and take the
    /// maximum of the pushed and recorded remediation under this ordering, so a
    /// weaker revocation may move the epoch forward yet still keep the stronger
    /// remediation in force.
    pub fn severity_rank(self) -> u8 {
        match self {
            OrgMembership::Member => 0,
            OrgMembership::Suspended => 1,
            OrgMembership::Tombstoned => 2,
            OrgMembership::Dissolved => 3,
        }
    }
}

/// The operator's declaration, independent of names or facts a peer announces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceClass {
    Phone,
    Sim,
    /// A calling-only peer that serves no providers.
    App,
    /// A paired computer running callosum, on any operating system.
    Computer,
}

impl DeviceClass {
    const VAULT_APPROVERS: [Self; 2] = [Self::Phone, Self::App];

    pub fn is_vault_approver(self) -> bool {
        Self::VAULT_APPROVERS.contains(&self)
    }

    pub fn is_vault_approver_class(name: &str) -> bool {
        Self::VAULT_APPROVERS
            .iter()
            .any(|class| class.as_str() == name)
    }

    /// Whether a device of this class is a phone or an app, which name their
    /// own version in the hello (fed-wire §6, `app_version`).
    pub fn names_app_version(self) -> bool {
        match self {
            Self::Phone | Self::Sim | Self::App => true,
            Self::Computer => false,
        }
    }

    /// Whether this class may call `operation` from the fixed vault list.
    /// Desktop apps approve like phones, but the package-review and
    /// Sign-ins and keys operations were approved for phones only.
    pub fn may_call_vault_operation(self, operation: &str) -> bool {
        self == Self::Phone
            || (self == Self::App
                && !fed_core::profile::PHONE_ONLY_VAULT_OPERATIONS.contains(&operation))
    }

    pub fn may_call_vault_operation_class(name: &str, operation: &str) -> bool {
        Self::VAULT_APPROVERS
            .iter()
            .any(|class| class.as_str() == name && class.may_call_vault_operation(operation))
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Phone => "phone",
            Self::Sim => "sim",
            Self::App => "app",
            Self::Computer => "computer",
        }
    }

    pub fn exposure_class(self) -> fed_core::profile::PeerExposureClass {
        use fed_core::profile::PeerExposureClass;
        match self {
            Self::Computer => PeerExposureClass::Computer,
            Self::App => PeerExposureClass::App,
            Self::Phone | Self::Sim => PeerExposureClass::Other,
        }
    }
}

impl rusqlite::types::FromSql for DeviceClass {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        match value.as_str()? {
            "phone" => Ok(Self::Phone),
            "sim" => Ok(Self::Sim),
            "app" => Ok(Self::App),
            "computer" => Ok(Self::Computer),
            other => Err(rusqlite::types::FromSqlError::Other(Box::new(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("unknown device_class {other:?}"),
                ),
            ))),
        }
    }
}

/// One durable trust projection for a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterEntry {
    pub provenance: Provenance,
    pub roster_version: u64,
    pub device_epoch: u64,
    pub org: Option<String>,
    pub account: Option<String>,
    pub membership_epoch: Option<u64>,
    pub grant_ref: Option<String>,
    pub session_assertion_anchor_ms: Option<u64>,
    /// The enrollment lineage whose re-pairing ceremony may grant trust.
    /// None is normal for peers that have never re-enrolled after a tombstone.
    pub reenrollment_enrollment_id: Option<String>,
    /// A reconnect has invalidated the fast-path assertion until a fresh bundle
    /// or epoch push is observed. Established sessions may still drain during
    /// their grace window, but new org-grant sessions fail closed.
    pub resync_required: bool,
    /// Operator-declared at pairing, never learned from a peer's session.
    pub device_class: Option<DeviceClass>,
    /// The account that named this device last doesn't list it any more, so
    /// it isn't trusted, although its pairing is kept. Only the store sets this
    /// (`store::gone_device`), together with the list that says so.
    pub gone_from_account: bool,
}

impl RosterEntry {
    pub fn local(trust: LocalTrust, roster_version: u64) -> Self {
        Self {
            provenance: Provenance::Local(trust),
            roster_version,
            device_epoch: 0,
            org: None,
            account: None,
            membership_epoch: None,
            grant_ref: None,
            session_assertion_anchor_ms: None,
            reenrollment_enrollment_id: None,
            resync_required: false,
            device_class: None,
            gone_from_account: false,
        }
    }

    pub fn effective_verified(&self) -> bool {
        if self.gone_from_account {
            return false;
        }
        match self.provenance {
            Provenance::Local(LocalTrust::Pending) => false,
            Provenance::Local(LocalTrust::Verified) => true,
            Provenance::Local(LocalTrust::Revoked) => false,
            Provenance::OrgGrant(OrgMembership::Member) => true,
            Provenance::OrgGrant(OrgMembership::Suspended) => false,
            Provenance::OrgGrant(OrgMembership::Dissolved) => false,
            Provenance::OrgGrant(OrgMembership::Tombstoned) => false,
        }
    }
}

/// Whether a new org-grant session may use this assertion. Local peers do not
/// have an assertion clock and are intentionally unaffected by this helper.
pub fn org_session_admission_fresh(entry: &RosterEntry, now_ms: u64) -> bool {
    match entry.provenance {
        Provenance::Local(_) => true,
        Provenance::OrgGrant(OrgMembership::Member) => {
            !entry.resync_required
                && entry
                    .session_assertion_anchor_ms
                    .is_some_and(|anchor| now_ms <= anchor.saturating_add(ASSERTION_TTL_MS))
        }
        Provenance::OrgGrant(
            OrgMembership::Suspended | OrgMembership::Dissolved | OrgMembership::Tombstoned,
        ) => false,
    }
}

/// Established org-grant reach expires only after the assertion TTL and its
/// additional grace period. A missing anchor is fail-closed rather than an
/// invitation to invent a clock.
pub fn org_session_grace_expired(entry: &RosterEntry, now_ms: u64) -> bool {
    match entry.provenance {
        Provenance::OrgGrant(OrgMembership::Member) => {
            entry.session_assertion_anchor_ms.is_none_or(|anchor| {
                now_ms > anchor.saturating_add(ASSERTION_TTL_MS + ASSERTION_GRACE_MS)
            })
        }
        Provenance::Local(_) | Provenance::OrgGrant(_) => false,
    }
}

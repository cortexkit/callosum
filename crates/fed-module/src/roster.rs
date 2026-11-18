//! Durable roster provenance and the in-memory authority projection.
//!
//! The profile describes peer settings and exposure policy.  This module owns
//! the live trust decision so a pairing or revocation can take effect without
//! rewriting that profile or restarting the daemon.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};

use fed_core::{
    identity::PublicKey,
    rdv::{ASSERTION_GRACE_MS, ASSERTION_TTL_MS},
};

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

/// Canonical generation vocabulary for one admitted authority domain.
///
/// See `F12-GEN-SET` in `.cortexkit/internal-docs/designs/f12-authority-domains.md`.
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
        }
    }

    pub fn effective_verified(&self) -> bool {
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

/// A point-in-time copy of [`LocalMembershipAuthority`]'s state: the local
/// membership row, the generation that advances on every change, whether new
/// sessions and calls may start, and whether the device is hard-fenced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalMembershipSnapshot {
    pub entry: Option<RosterEntry>,
    pub generation: u64,
    pub allows_new: bool,
    pub hard_fenced: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LocalMembershipGate {
    pub(crate) generation: u64,
    pub(crate) allows_new: bool,
    pub(crate) hard_fenced: bool,
}

/// A versioned process-wide authority for the local account/org membership.
///
/// This is intentionally separate from [`RosterAuthority`]: roster entries for
/// remote transport keys remain remote authorities, while an epoch push for the
/// local device must be consumed by every remote session without copying the
/// self row into those sessions. The admission barrier lets callers hold one
/// short-lived lock across a predicate check and its admission state update.
#[derive(Debug)]
pub struct LocalMembershipAuthority {
    state: Mutex<LocalMembershipState>,
    admission_barrier: Mutex<()>,
    #[cfg(test)]
    full_snapshot_count: AtomicUsize,
}

#[derive(Debug, Clone)]
pub(crate) struct LocalMembershipState {
    entry: Option<RosterEntry>,
    generation: u64,
    allows_new: bool,
    hard_fenced: bool,
}

fn local_membership_equal(left: &RosterEntry, right: &RosterEntry) -> bool {
    left.provenance == right.provenance
        && left.device_epoch == right.device_epoch
        && left.org == right.org
        && left.account == right.account
        && left.membership_epoch == right.membership_epoch
        && left.grant_ref == right.grant_ref
        && left.session_assertion_anchor_ms == right.session_assertion_anchor_ms
        && left.reenrollment_enrollment_id == right.reenrollment_enrollment_id
        && left.resync_required == right.resync_required
}

fn membership_predecessor_is_newer(current: &RosterEntry, incoming: &RosterEntry) -> bool {
    incoming.roster_version < current.roster_version
        || (incoming.org.is_some()
            && incoming.org == current.org
            && incoming.account == current.account
            && matches!((incoming.membership_epoch, current.membership_epoch),
                (Some(incoming), Some(current)) if incoming < current))
}

impl LocalMembershipAuthority {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(LocalMembershipState {
                entry: None,
                generation: 0,
                allows_new: true,
                hard_fenced: false,
            }),
            admission_barrier: Mutex::new(()),
            #[cfg(test)]
            full_snapshot_count: AtomicUsize::new(0),
        })
    }

    /// Serialize membership changes with decisions that admit sessions or calls.
    /// Never await or perform I/O on an async worker while holding this guard.
    /// The sole I/O exception is the complete accepted-connection routing
    /// decision on the blocking pool: its durable tombstone and roster reads and
    /// accept-queue publication must stay under the same barrier. An async
    /// admission snapshot can still wait for those rare connection-setup reads.
    /// Moving the reads outside would require checking the membership generation
    /// again, so a concurrent revocation cannot overtake queue publication.
    pub(crate) fn admission_barrier(&self) -> std::sync::MutexGuard<'_, ()> {
        self.admission_barrier
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn snapshot(&self) -> LocalMembershipSnapshot {
        #[cfg(test)]
        self.full_snapshot_count.fetch_add(1, Ordering::Relaxed);
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        LocalMembershipSnapshot {
            entry: state.entry.clone(),
            generation: state.generation,
            allows_new: state.allows_new,
            hard_fenced: state.hard_fenced,
        }
    }

    /// The F7 fence is read at roughly twenty production sites, and they SHADOW
    /// EACH OTHER.
    ///
    /// Measured: neutering `allows_new` at any single standalone site leaves the
    /// whole suite green, while forcing it true here -- collapsing every consumer
    /// at once -- fails it. So the fence as a whole is covered and no individual
    /// site is.
    ///
    /// That is not redundancy to tidy up. Unlike a repeated recheck across await
    /// windows, these sites guard DISTINCT CAPABILITIES: the dial loop, accepted
    /// connections, inbound permits, outbound fact resolution. A node whose own
    /// org membership has been suspended must lose all of them, and deleting the
    /// dial-side read leaves it unable to accept while still able to dial out --
    /// a capability the fence exists to remove, restored silently, with every
    /// test still passing.
    ///
    /// So treat a green suite as evidence about the FAMILY, never about a site
    /// you are about to remove. The four admission conjunctions that also read
    /// this are individually fenced (`final_start`, `inbound_permit_*`,
    /// `current_exact_session`, `pure_facts`); the standalone reads are not.
    pub(crate) fn gate(&self) -> LocalMembershipGate {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        LocalMembershipGate {
            generation: state.generation,
            allows_new: state.allows_new,
            hard_fenced: state.hard_fenced,
        }
    }

    pub(crate) fn gate_with_barrier(&self) -> LocalMembershipGate {
        let _barrier = self.admission_barrier();
        self.gate()
    }

    #[cfg(test)]
    pub(crate) fn full_snapshot_count(&self) -> usize {
        self.full_snapshot_count.load(Ordering::Relaxed)
    }

    pub fn allows_new(&self) -> bool {
        self.gate_with_barrier().allows_new
    }

    pub fn generation(&self) -> u64 {
        self.gate().generation
    }

    pub fn valid_for(&self, generation: u64) -> bool {
        let gate = self.gate_with_barrier();
        gate.allows_new && gate.generation == generation
    }

    /// Latch a local downgrade before its durable roster write. Equal
    /// re-deliveries do not consume another generation, but still restore the
    /// refusal if a caller is reconciling a partially initialized authority.
    pub(crate) fn latch_downgrade(&self, entry: RosterEntry, hard_fenced: bool) -> Option<u64> {
        let _barrier = self.admission_barrier();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state
            .entry
            .as_ref()
            .is_some_and(|current| membership_predecessor_is_newer(current, &entry))
        {
            return None;
        }
        let changed = state
            .entry
            .as_ref()
            .is_none_or(|current| !local_membership_equal(current, &entry))
            || state.allows_new
            || (hard_fenced && !state.hard_fenced);
        if changed {
            state.generation = state.generation.checked_add(1)?;
        }
        state.entry = Some(entry);
        state.allows_new = false;
        state.hard_fenced |= hard_fenced;
        Some(state.generation)
    }

    /// Publish a durable or startup row after the storage boundary. A hard
    /// fence is permanent for this device key: no later member row clears it,
    /// and a restart replays the persisted tombstone, so it comes back. Only a
    /// new device key serves again.
    pub(crate) fn publish_entry(&self, entry: RosterEntry) -> Option<u64> {
        let _barrier = self.admission_barrier();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state
            .entry
            .as_ref()
            .is_some_and(|current| membership_predecessor_is_newer(current, &entry))
        {
            return None;
        }
        let allows_new = entry.effective_verified() && !state.hard_fenced;
        let hard_fenced = state.hard_fenced
            || matches!(
                entry.provenance,
                Provenance::OrgGrant(OrgMembership::Tombstoned)
            );
        let changed = state
            .entry
            .as_ref()
            .is_none_or(|current| !local_membership_equal(current, &entry))
            || state.allows_new != allows_new
            || state.hard_fenced != hard_fenced;
        if changed {
            state.generation = state.generation.checked_add(1)?;
        }
        state.entry = Some(entry);
        state.allows_new = allows_new;
        state.hard_fenced = hard_fenced;
        Some(state.generation)
    }
}

/// Process-local projection of the durable roster.  It deliberately stores the
/// complete entry, not only a bool, so future epoch and membership consumers
/// can use the same version-fenced authority.
#[derive(Debug, Default)]
pub struct RosterAuthority {
    entries: Mutex<HashMap<PublicKey, RosterEntry>>,
    reconnect: RwLock<ReconnectFreshness>,
}

#[derive(Debug, Default)]
struct ReconnectFreshness {
    generation: u64,
    fresh_peers: HashMap<PublicKey, u64>,
}

impl RosterAuthority {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn publish(&self, peer: PublicKey, entry: RosterEntry) {
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let replace = entries
            .get(&peer)
            .is_none_or(|current| entry.roster_version >= current.roster_version);
        if replace {
            entries.insert(peer, entry);
        }
    }

    pub fn entry(&self, peer: PublicKey) -> Option<RosterEntry> {
        self.entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&peer)
            .cloned()
    }

    /// Remove only the projection observed before a store refresh, so a
    /// concurrently published replacement cannot be mistaken for the vanished row.
    pub(crate) fn withdraw_if(&self, peer: PublicKey, expected: &RosterEntry) -> bool {
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        if entries.get(&peer) != Some(expected) {
            return false;
        }
        entries.remove(&peer);
        true
    }

    pub fn effective_verified(&self, peer: PublicKey) -> bool {
        self.entry(peer)
            .is_some_and(|entry| entry.effective_verified())
    }

    /// Close new org-grant session admission at the start of a control reconnect.
    /// Existing sessions use the separate grace predicate and are not fenced here.
    pub fn begin_reconnect(&self) -> u64 {
        let mut reconnect = self
            .reconnect
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        reconnect.generation = reconnect.generation.saturating_add(1);
        reconnect.fresh_peers.clear();
        reconnect.generation
    }

    pub fn reconnect_generation(&self) -> u64 {
        self.reconnect
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .generation
    }

    /// Mark one verified authority fresh only for the reconnect that verified it.
    pub fn mark_fresh(&self, peer: PublicKey, generation: u64) -> bool {
        let mut reconnect = self
            .reconnect
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if reconnect.generation != generation {
            return false;
        }
        reconnect.fresh_peers.insert(peer, generation);
        true
    }

    /// Apply the persistent roster predicate plus the account-wide reconnect backstop.
    pub fn org_session_admission_fresh(
        &self,
        peer: PublicKey,
        entry: &RosterEntry,
        now_ms: u64,
    ) -> bool {
        if !org_session_admission_fresh(entry, now_ms) {
            return false;
        }
        if matches!(entry.provenance, Provenance::Local(_)) {
            return true;
        }
        let reconnect = self
            .reconnect
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        reconnect.generation == 0 || reconnect.fresh_peers.get(&peer) == Some(&reconnect.generation)
    }

    pub fn entries(&self) -> Vec<(PublicKey, RosterEntry)> {
        self.entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(peer, entry)| (*peer, entry.clone()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn newer_local_row_replaces_org_projection_without_clearing_hard_fence() {
        let mut org = super::RosterEntry::local(super::LocalTrust::Verified, 1);
        org.provenance = super::Provenance::OrgGrant(super::OrgMembership::Member);
        org.org = Some("org".into());
        org.account = Some("account".into());
        org.membership_epoch = Some(7);
        let local = super::RosterEntry::local(super::LocalTrust::Verified, 2);
        for fenced in [false, true] {
            let authority = super::LocalMembershipAuthority::new();
            if fenced {
                let mut tombstoned = org.clone();
                tombstoned.provenance =
                    super::Provenance::OrgGrant(super::OrgMembership::Tombstoned);
                authority.latch_downgrade(tombstoned, true).unwrap();
            } else {
                authority.publish_entry(org.clone()).unwrap();
            }
            let before = authority.snapshot().generation;
            assert!(
                authority.publish_entry(local.clone()).unwrap() > before,
                "newer Local projection must not be dropped after Org"
            );
            assert_eq!(authority.snapshot().entry, Some(local.clone()));
            assert_eq!(authority.gate().hard_fenced, fenced);
            assert_eq!(authority.allows_new(), !fenced);
            assert!(authority.publish_entry(org.clone()).is_none());
        }
        let authority = super::LocalMembershipAuthority::new();
        authority.publish_entry(org).unwrap();
        assert!(authority
            .latch_downgrade(
                super::RosterEntry::local(super::LocalTrust::Revoked, 2),
                false
            )
            .is_some());
        assert!(!authority.allows_new());
    }
    use std::path::Path;

    use super::*;

    /// The complete truth table for the one authority every consumer routes
    /// through. OrgGrant states are unminted until ingestion lands, but the
    /// table must be pinned now: a wrong arm here silently re-trusts a
    /// suspended, dissolved, or tombstoned peer at every consumer at once.
    #[test]
    fn effective_verified_truth_table_is_exact() {
        let cases = [
            (Provenance::Local(LocalTrust::Pending), false),
            (Provenance::Local(LocalTrust::Verified), true),
            (Provenance::Local(LocalTrust::Revoked), false),
            (Provenance::OrgGrant(OrgMembership::Member), true),
            (Provenance::OrgGrant(OrgMembership::Suspended), false),
            (Provenance::OrgGrant(OrgMembership::Dissolved), false),
            (Provenance::OrgGrant(OrgMembership::Tombstoned), false),
        ];
        for (provenance, expected) in cases {
            let entry = RosterEntry {
                provenance,
                roster_version: 1,
                device_epoch: 0,
                org: None,
                account: None,
                membership_epoch: None,
                grant_ref: None,
                session_assertion_anchor_ms: None,
                reenrollment_enrollment_id: None,
                resync_required: false,
                device_class: None,
            };
            assert_eq!(
                entry.effective_verified(),
                expected,
                "effective_verified({provenance:?})"
            );
        }
    }

    #[test]
    fn org_grant_freshness_and_grace_use_contract_boundaries() {
        let mut entry = RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Member),
            roster_version: 1,
            device_epoch: 0,
            org: Some("org".into()),
            account: Some("account".into()),
            membership_epoch: Some(3),
            grant_ref: Some("grant".into()),
            session_assertion_anchor_ms: Some(1_000),
            reenrollment_enrollment_id: None,
            resync_required: false,
            device_class: None,
        };
        assert!(org_session_admission_fresh(
            &entry,
            1_000 + ASSERTION_TTL_MS
        ));
        assert!(!org_session_admission_fresh(
            &entry,
            1_001 + ASSERTION_TTL_MS
        ));
        assert!(!org_session_grace_expired(&entry, 1_001 + ASSERTION_TTL_MS));
        assert!(org_session_grace_expired(
            &entry,
            1_001 + ASSERTION_TTL_MS + ASSERTION_GRACE_MS
        ));
        entry.resync_required = true;
        assert!(!org_session_admission_fresh(&entry, 1_000));
    }

    #[test]
    fn local_peers_ignore_assertion_clock() {
        let entry = RosterEntry::local(LocalTrust::Verified, 1);
        assert!(org_session_admission_fresh(&entry, u64::MAX));
        assert!(!org_session_grace_expired(&entry, u64::MAX));
    }

    #[test]
    fn local_membership_generation_fences_equal_replay_and_allows_dissolution_replacement() {
        let authority = LocalMembershipAuthority::new();
        let dissolved = RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Dissolved),
            roster_version: 1,
            device_epoch: 1,
            org: Some("org".into()),
            account: Some("account".into()),
            membership_epoch: Some(3),
            grant_ref: Some("epoch-push:3".into()),
            session_assertion_anchor_ms: None,
            reenrollment_enrollment_id: None,
            resync_required: false,
            device_class: None,
        };
        let first = authority.latch_downgrade(dissolved.clone(), false).unwrap();
        assert!(!authority.valid_for(first));
        let replay = authority.publish_entry(dissolved.clone()).unwrap();
        assert_eq!(replay, first);
        assert!(!authority.allows_new());

        let member = RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Member),
            roster_version: 2,
            membership_epoch: Some(4),
            grant_ref: Some("grant-4".into()),
            session_assertion_anchor_ms: Some(10),
            ..dissolved
        };
        let replaced = authority.publish_entry(member).unwrap();
        assert!(replaced > first);
        assert!(authority.allows_new());
        assert!(authority.valid_for(replaced));
    }

    /// A hard fence, once latched, must survive every later roster
    /// publication.
    ///
    /// The fence is what a key-compromise remediation sets. Unlike a
    /// suspension it is deliberately not reversible in band: recovery is a
    /// fresh keypair, not a friendlier roster row arriving later. `publish`
    /// runs on ordinary refreshes, so if it recomputed the fence from the
    /// incoming entry alone, any subsequent healthy-looking row would clear a
    /// compromise fence -- and the refresh that clears it is routine traffic,
    /// not an attack that has to be mounted.
    ///
    /// The monotone OR in `publish` is the only thing preventing that, and it
    /// is invisible in a test that publishes a fenced row and stops there.
    #[test]
    fn a_hard_fence_survives_every_later_publication() {
        let authority = LocalMembershipAuthority::new();
        let compromised = RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Tombstoned),
            roster_version: 1,
            device_epoch: 1,
            org: Some("org".into()),
            account: Some("account".into()),
            membership_epoch: Some(3),
            grant_ref: Some("epoch-push:3".into()),
            session_assertion_anchor_ms: None,
            reenrollment_enrollment_id: None,
            resync_required: false,
            device_class: None,
        };
        authority
            .latch_downgrade(compromised.clone(), true)
            .unwrap();
        assert!(
            !authority.allows_new(),
            "a compromise latch must close admission"
        );

        // The dangerous input: strictly newer, healthy, and fully verified --
        // exactly what a legitimate re-grant looks like. Everything about it
        // says "admit"; only the fence says otherwise.
        let healthy = RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Member),
            roster_version: 2,
            membership_epoch: Some(4),
            grant_ref: Some("grant-4".into()),
            session_assertion_anchor_ms: Some(10),
            ..compromised.clone()
        };
        authority.publish_entry(healthy.clone()).unwrap();
        assert!(
            !authority.allows_new(),
            "a healthy newer row must not clear a hard fence"
        );
        assert!(
            authority.gate().hard_fenced,
            "the fence must still be reported as latched"
        );

        // Repeat: a fence cleared on the second refresh rather than the first
        // is the same defect with a longer fuse.
        authority.publish_entry(healthy).unwrap();
        assert!(
            !authority.allows_new(),
            "the fence must survive repeated healthy publications"
        );

        // Positive control: without the latch, the same healthy row admits.
        // Without this, the test passes against an authority that refuses
        // everything -- a total outage, not a working fence.
        let fresh = LocalMembershipAuthority::new();
        let admitted = RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Member),
            roster_version: 2,
            membership_epoch: Some(4),
            grant_ref: Some("grant-4".into()),
            session_assertion_anchor_ms: Some(10),
            ..compromised
        };
        fresh.publish_entry(admitted).unwrap();
        assert!(
            fresh.allows_new(),
            "an unfenced authority must admit the same healthy row"
        );
    }

    #[test]
    fn local_membership_gate_matches_full_snapshot_without_cloning_entry() {
        let authority = LocalMembershipAuthority::new();
        let member = RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Member),
            roster_version: 2,
            device_epoch: 1,
            org: Some("org".into()),
            account: Some("account".into()),
            membership_epoch: Some(4),
            grant_ref: Some("grant-4".into()),
            session_assertion_anchor_ms: Some(10),
            reenrollment_enrollment_id: Some("enrollment-4".into()),
            resync_required: false,
            device_class: None,
        };
        authority.publish_entry(member.clone()).unwrap();

        let count_before_gate = authority.full_snapshot_count();
        let gate = authority.gate();
        assert_eq!(authority.full_snapshot_count(), count_before_gate);

        let full = authority.snapshot();
        assert_eq!(full.entry, Some(member));
        assert_eq!(authority.full_snapshot_count(), count_before_gate + 1);
        assert_eq!(gate.generation, full.generation);
        assert_eq!(gate.allows_new, full.allows_new);
        assert_eq!(gate.hard_fenced, full.hard_fenced);

        let barrier_gate = authority.gate_with_barrier();
        assert_eq!(barrier_gate, gate);
        assert_eq!(authority.full_snapshot_count(), count_before_gate + 1);
    }

    #[test]
    fn reconnect_freshness_is_generation_scoped_and_local_exempt() {
        let authority = RosterAuthority::new();
        let peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let member = RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Member),
            roster_version: 1,
            device_epoch: 1,
            org: Some("org".into()),
            account: Some("account".into()),
            membership_epoch: Some(1),
            grant_ref: Some("grant".into()),
            session_assertion_anchor_ms: Some(1_000),
            reenrollment_enrollment_id: None,
            resync_required: false,
            device_class: None,
        };
        let first = authority.begin_reconnect();
        assert!(!authority.org_session_admission_fresh(peer, &member, 1_000));
        assert!(authority.mark_fresh(peer, first));
        assert!(authority.org_session_admission_fresh(peer, &member, 1_000));

        let second = authority.begin_reconnect();
        assert_ne!(first, second);
        assert!(!authority.mark_fresh(peer, first));
        assert!(!authority.org_session_admission_fresh(peer, &member, 1_000));
        assert!(authority.org_session_admission_fresh(
            peer,
            &RosterEntry::local(LocalTrust::Verified, 1),
            u64::MAX,
        ));
    }

    /// The field access, assembled at run time so this file never contains it
    /// literally and does not match its own scan.
    fn verified_field() -> String {
        ['.', 'v', 'e', 'r', 'i', 'f', 'i', 'e', 'd']
            .into_iter()
            .collect()
    }

    fn raw_verified_read(line: &str) -> bool {
        line.contains(&verified_field())
    }

    /// Returns how many Rust files were scanned.
    fn visit(path: &Path, violations: &mut Vec<String>) -> usize {
        let metadata = std::fs::metadata(path).expect("source tree metadata");
        if metadata.is_dir() {
            let mut scanned = 0;
            for child in std::fs::read_dir(path).expect("source tree readable") {
                scanned += visit(&child.expect("source tree entry").path(), violations);
            }
            return scanned;
        }
        if path.extension().and_then(|extension| extension.to_str()) != Some("rs") {
            return 0;
        }
        let source = std::fs::read_to_string(path).expect("Rust source readable");
        for (line_number, line) in source.lines().enumerate() {
            if raw_verified_read(line) {
                violations.push(format!("{}:{}: {}", path.display(), line_number + 1, line));
            }
        }
        1
    }

    #[test]
    fn source_tree_has_no_raw_peer_verified_reads() {
        // Positive controls: an empty result proves nothing unless the scan
        // read real files and its matcher still fires on a raw read.
        let planted = format!("let trusted = peer{};", verified_field());
        assert!(
            raw_verified_read(&planted),
            "the matcher no longer recognises a raw read"
        );

        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let workspace = manifest
            .parent()
            .expect("fed-module has a workspace parent");
        let mut violations = Vec::new();
        let core_files = visit(&workspace.join("fed-core/src"), &mut violations);
        let module_files = visit(&manifest.join("src"), &mut violations);
        assert!(
            core_files >= 5 && module_files >= 10,
            "the scan read too few files to mean anything: fed-core {core_files}, \
             fed-module {module_files}"
        );
        assert!(
            violations.is_empty(),
            "raw roster trust reads found:\n{}",
            violations.join("\n")
        );
    }
}

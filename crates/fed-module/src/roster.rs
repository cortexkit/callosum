//! Durable roster provenance and the in-memory authority projection.
//!
//! The profile describes peer settings and exposure policy.  This module owns
//! the live trust decision so a pairing or revocation can take effect without
//! rewriting that profile or restarting the daemon.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

#[cfg(test)]
use std::sync::atomic::AtomicUsize;

/// Log, once per lock, that a panic poisoned a lock that decides admission
/// and that the admissions it decides are now refused for this process.
fn note_poisoned_admission_lock(logged: &AtomicBool, lock: &str) {
    if !logged.swap(true, Ordering::Relaxed) {
        tracing::error!(target: "roster", lock,
            "a panic poisoned a lock that decides admissions; refusing the new admissions it decides for the rest of this process");
    }
}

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

    pub(crate) fn is_vault_approver(self) -> bool {
        Self::VAULT_APPROVERS.contains(&self)
    }

    pub(crate) fn is_vault_approver_class(name: &str) -> bool {
        Self::VAULT_APPROVERS
            .iter()
            .any(|class| class.as_str() == name)
    }

    /// Whether a device of this class is a phone or an app, which name their
    /// own version in the hello (fed-wire §6, `app_version`).
    pub(crate) fn names_app_version(self) -> bool {
        match self {
            Self::Phone | Self::Sim | Self::App => true,
            Self::Computer => false,
        }
    }

    /// Whether this class may call `operation` from the fixed vault list.
    /// Desktop apps approve like phones, but the package-review and
    /// Sign-ins and keys operations were approved for phones only.
    pub(crate) fn may_call_vault_operation(self, operation: &str) -> bool {
        self == Self::Phone
            || (self == Self::App
                && !fed_core::profile::PHONE_ONLY_VAULT_OPERATIONS.contains(&operation))
    }

    pub(crate) fn may_call_vault_operation_class(name: &str, operation: &str) -> bool {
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
    state_poison_logged: AtomicBool,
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
            state_poison_logged: AtomicBool::new(false),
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
    pub(crate) fn admission_barrier(&self) -> MutexGuard<'_, ()> {
        // The barrier guards no data, so a panic under it cannot leave anything
        // half-updated; recovering it is safe, and the state it orders is
        // checked for poison on its own.
        crate::lock_poison::lock(&self.admission_barrier)
    }

    /// Lock the membership state. A poisoned lock still hands back its data so
    /// writers keep advancing the generation, but the `true` it returns makes
    /// every reader refuse new admissions: the panicking thread may have left
    /// the state half-updated.
    fn lock_state(&self) -> (MutexGuard<'_, LocalMembershipState>, bool) {
        match crate::lock_poison::lock_or_refuse(&self.state) {
            Ok(state) => (state, false),
            Err(poisoned) => {
                note_poisoned_admission_lock(&self.state_poison_logged, "local membership");
                (poisoned.into_inner(), true)
            }
        }
    }

    pub fn snapshot(&self) -> LocalMembershipSnapshot {
        #[cfg(test)]
        self.full_snapshot_count.fetch_add(1, Ordering::Relaxed);
        let (state, poisoned) = self.lock_state();
        LocalMembershipSnapshot {
            entry: state.entry.clone(),
            generation: state.generation,
            allows_new: state.allows_new && !poisoned,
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
        let (state, poisoned) = self.lock_state();
        LocalMembershipGate {
            generation: state.generation,
            allows_new: state.allows_new && !poisoned,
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
        let (mut state, _) = self.lock_state();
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
        let (mut state, _) = self.lock_state();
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
    entries_poison_logged: AtomicBool,
    reconnect: RwLock<ReconnectFreshness>,
    reconnect_poison_logged: AtomicBool,
    /// Devices a trust import restored that no signed account registry
    /// snapshot has listed since and that have not been paired again. They
    /// are refused new sessions: a device the account removed after the
    /// backup must not come back trusted. Mirrors the store's
    /// `trust_restore_unconfirmed` table.
    restore_unconfirmed: Mutex<HashSet<PublicKey>>,
    restore_poison_logged: AtomicBool,
    trust_changes: tokio::sync::watch::Sender<u64>,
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

    /// Lock the entries. A poisoned lock still hands back its data so
    /// publication keeps working, but the `true` it returns makes every read
    /// that feeds effective verification refuse: the panicking thread may have
    /// left the map half-updated.
    fn lock_entries(&self) -> (MutexGuard<'_, HashMap<PublicKey, RosterEntry>>, bool) {
        match crate::lock_poison::lock_or_refuse(&self.entries) {
            Ok(entries) => (entries, false),
            Err(poisoned) => {
                note_poisoned_admission_lock(&self.entries_poison_logged, "roster entries");
                (poisoned.into_inner(), true)
            }
        }
    }

    /// Read the reconnect freshness, with the same poison rule as the entries.
    fn read_reconnect(&self) -> (RwLockReadGuard<'_, ReconnectFreshness>, bool) {
        match crate::lock_poison::lock_or_refuse_read(&self.reconnect) {
            Ok(reconnect) => (reconnect, false),
            Err(poisoned) => {
                note_poisoned_admission_lock(&self.reconnect_poison_logged, "reconnect freshness");
                (poisoned.into_inner(), true)
            }
        }
    }

    /// Write the reconnect freshness, with the same poison rule as the entries.
    fn write_reconnect(&self) -> (RwLockWriteGuard<'_, ReconnectFreshness>, bool) {
        match crate::lock_poison::lock_or_refuse_write(&self.reconnect) {
            Ok(reconnect) => (reconnect, false),
            Err(poisoned) => {
                note_poisoned_admission_lock(&self.reconnect_poison_logged, "reconnect freshness");
                (poisoned.into_inner(), true)
            }
        }
    }

    pub fn publish(&self, peer: PublicKey, entry: RosterEntry) {
        let (mut entries, _) = self.lock_entries();
        let current = entries.get(&peer);
        let trusted = current.is_some_and(RosterEntry::effective_verified);
        if current.is_some_and(|current| entry.roster_version < current.roster_version) {
            return;
        }
        let changed = trusted != entry.effective_verified();
        entries.insert(peer, entry);
        drop(entries);
        if changed {
            self.note_trust_changed();
        }
    }

    /// Raised after the entries here gained or lost a device that is
    /// effectively verified, so a reader it wakes always finds the change.
    /// The store's pairing signal can come before the entries are updated.
    pub(crate) fn trust_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.trust_changes.subscribe()
    }

    fn note_trust_changed(&self) {
        self.trust_changes
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    /// The devices other than `own` that are effectively verified.
    pub(crate) fn trusted_peers_except(&self, own: PublicKey) -> Vec<PublicKey> {
        let (entries, poisoned) = self.lock_entries();
        if poisoned {
            return Vec::new();
        }
        entries
            .iter()
            .filter(|(peer, entry)| **peer != own && entry.effective_verified())
            .map(|(peer, _)| *peer)
            .collect()
    }

    pub fn entry(&self, peer: PublicKey) -> Option<RosterEntry> {
        let (entries, poisoned) = self.lock_entries();
        if poisoned {
            return None;
        }
        entries.get(&peer).cloned()
    }

    /// Remove only the projection observed before a store refresh, so a
    /// concurrently published replacement cannot be mistaken for the vanished row.
    pub(crate) fn withdraw_if(&self, peer: PublicKey, expected: &RosterEntry) -> bool {
        let (mut entries, _) = self.lock_entries();
        if entries.get(&peer) != Some(expected) {
            return false;
        }
        entries.remove(&peer);
        drop(entries);
        if expected.effective_verified() {
            self.note_trust_changed();
        }
        true
    }

    pub fn effective_verified(&self, peer: PublicKey) -> bool {
        self.entry(peer)
            .is_some_and(|entry| entry.effective_verified())
    }

    /// Close new org-grant session admission at the start of a control reconnect.
    /// Existing sessions use the separate grace predicate and are not fenced here.
    pub fn begin_reconnect(&self) -> u64 {
        let (mut reconnect, _) = self.write_reconnect();
        reconnect.generation = reconnect.generation.saturating_add(1);
        reconnect.fresh_peers.clear();
        reconnect.generation
    }

    pub fn reconnect_generation(&self) -> u64 {
        self.read_reconnect().0.generation
    }

    /// Mark one verified authority fresh only for the reconnect that verified it.
    pub fn mark_fresh(&self, peer: PublicKey, generation: u64) -> bool {
        let (mut reconnect, poisoned) = self.write_reconnect();
        if poisoned || reconnect.generation != generation {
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
        if self.restore_unconfirmed(peer) {
            return false;
        }
        if !org_session_admission_fresh(entry, now_ms) {
            return false;
        }
        if matches!(entry.provenance, Provenance::Local(_)) {
            return true;
        }
        let (reconnect, poisoned) = self.read_reconnect();
        if poisoned {
            return false;
        }
        reconnect.generation == 0 || reconnect.fresh_peers.get(&peer) == Some(&reconnect.generation)
    }

    pub fn entries(&self) -> Vec<(PublicKey, RosterEntry)> {
        let (entries, poisoned) = self.lock_entries();
        if poisoned {
            return Vec::new();
        }
        entries
            .iter()
            .map(|(peer, entry)| (*peer, entry.clone()))
            .collect()
    }

    /// Lock the restored-device hold. A poisoned lock may hide a half-applied
    /// release, so its `true` makes every reader refuse.
    fn lock_restore(&self) -> (MutexGuard<'_, HashSet<PublicKey>>, bool) {
        match crate::lock_poison::lock_or_refuse(&self.restore_unconfirmed) {
            Ok(keys) => (keys, false),
            Err(poisoned) => {
                note_poisoned_admission_lock(&self.restore_poison_logged, "restored device hold");
                (poisoned.into_inner(), true)
            }
        }
    }

    /// Replace the restored-device hold with the store's current set and
    /// return the devices it no longer holds, so their dialers can be woken.
    pub fn set_restore_unconfirmed(&self, keys: HashSet<PublicKey>) -> Vec<PublicKey> {
        let (mut held, _) = self.lock_restore();
        let released = held.difference(&keys).copied().collect();
        *held = keys;
        released
    }

    /// Whether `peer` was restored by a trust import and is still waiting for
    /// the account registry to list it or for a new pairing.
    pub fn restore_unconfirmed(&self, peer: PublicKey) -> bool {
        let (held, poisoned) = self.lock_restore();
        poisoned || held.contains(&peer)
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

    /// Readers of `trust_changes` start and stop using the local network, so
    /// they wake for a device gaining or losing trust and for nothing else.
    #[test]
    fn trust_changes_follow_only_gained_and_lost_trust() {
        let authority = RosterAuthority::new();
        let mut changes = authority.trust_changes();
        let peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let own = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        for (trust, version, changed, trusted) in [
            (LocalTrust::Pending, 1, false, false),
            (LocalTrust::Verified, 2, true, true),
            (LocalTrust::Verified, 3, false, true),
            (LocalTrust::Revoked, 1, false, true),
            (LocalTrust::Revoked, 4, true, false),
            (LocalTrust::Verified, 5, true, true),
        ] {
            authority.publish(peer, RosterEntry::local(trust, version));
            assert_eq!(
                changes.has_changed().unwrap(),
                changed,
                "{trust:?} at version {version}"
            );
            changes.borrow_and_update();
            assert_eq!(!authority.trusted_peers_except(own).is_empty(), trusted);
        }
        assert!(authority.trusted_peers_except(peer).is_empty());
        let current = authority.entry(peer).unwrap();
        assert!(authority.withdraw_if(peer, &current));
        assert!(changes.has_changed().unwrap());
    }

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
                gone_from_account: false,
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
            gone_from_account: false,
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
            gone_from_account: false,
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
            gone_from_account: false,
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
            gone_from_account: false,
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
            gone_from_account: false,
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

    /// A panic while holding a lock that decides admission may leave a
    /// half-updated projection behind, so every later read of it must refuse
    /// new admissions rather than trust what the panicking thread left.
    #[test]
    fn poisoned_admission_locks_refuse_new_admissions() {
        // Runs `hold_and_panic` on its own thread; it takes one lock and
        // panics while the guard is alive, which poisons that lock.
        fn poison(hold_and_panic: impl FnOnce() + Send + 'static) {
            let joined = std::thread::spawn(hold_and_panic).join();
            assert!(joined.is_err(), "the poisoning thread must panic");
        }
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
            gone_from_account: false,
        };

        let local = LocalMembershipAuthority::new();
        let generation = local.publish_entry(member.clone()).unwrap();
        assert!(local.allows_new() && local.valid_for(generation));
        let held = Arc::clone(&local);
        poison(move || {
            let _state = held.state.lock().unwrap();
            panic!("poison the admission lock");
        });
        assert!(!local.allows_new());
        assert!(!local.valid_for(generation));
        assert!(!local.snapshot().allows_new);
        // A later healthy row cannot reopen a poisoned gate.
        local
            .publish_entry(RosterEntry {
                roster_version: 2,
                ..member.clone()
            })
            .unwrap();
        assert!(!local.gate().allows_new);

        let peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let roster = RosterAuthority::new();
        roster.publish(peer, member.clone());
        let fresh = roster.begin_reconnect();
        assert!(roster.mark_fresh(peer, fresh));
        assert!(roster.effective_verified(peer));
        assert!(roster.org_session_admission_fresh(peer, &member, 1_000));
        let held = Arc::clone(&roster);
        poison(move || {
            let _entries = held.entries.lock().unwrap();
            panic!("poison the admission lock");
        });
        assert!(!roster.effective_verified(peer));
        assert!(roster.entry(peer).is_none());
        assert!(roster.entries().is_empty());
        let held = Arc::clone(&roster);
        poison(move || {
            let _reconnect = held.reconnect.write().unwrap();
            panic!("poison the admission lock");
        });
        assert!(!roster.org_session_admission_fresh(peer, &member, 1_000));
        assert!(!roster.mark_fresh(peer, roster.reconnect_generation()));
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

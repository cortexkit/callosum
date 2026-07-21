//! Durable roster provenance and the in-memory authority projection.
//!
//! The profile describes peer settings and exposure policy.  This module owns
//! the live trust decision so a pairing or revocation can take effect without
//! rewriting that profile or restarting the daemon.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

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

    pub fn is_downgrade(&self) -> bool {
        !self.effective_verified()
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

    fn visit(path: &Path, violations: &mut Vec<String>) {
        let metadata = std::fs::metadata(path).expect("source tree metadata");
        if metadata.is_dir() {
            for child in std::fs::read_dir(path).expect("source tree readable") {
                visit(&child.expect("source tree entry").path(), violations);
            }
            return;
        }
        if path.extension().and_then(|extension| extension.to_str()) != Some("rs") {
            return;
        }
        let source = std::fs::read_to_string(path).expect("Rust source readable");
        let allowed_load_file =
            path.ends_with("fed-core/src/profile.rs") || path.ends_with("fed-module/src/cli.rs");
        if !allowed_load_file {
            let field = ['.', 'v', 'e', 'r', 'i', 'f', 'i', 'e', 'd']
                .into_iter()
                .collect::<String>();
            let peer_field = ["peer", field.as_str()].concat();
            for (line_number, line) in source.lines().enumerate() {
                if line.contains(&field) || line.contains(&peer_field) {
                    violations.push(format!("{}:{}: {}", path.display(), line_number + 1, line));
                }
            }
        }
    }

    #[test]
    fn source_tree_has_no_raw_peer_verified_reads() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let workspace = manifest
            .parent()
            .expect("fed-module has a workspace parent");
        let mut violations = Vec::new();
        visit(&workspace.join("fed-core/src"), &mut violations);
        visit(&manifest.join("src"), &mut violations);
        assert!(
            violations.is_empty(),
            "raw roster trust reads found:\n{}",
            violations.join("\n")
        );
    }
}

//! Whether the changes of shared permissions still arrive here.
//!
//! A permission that was taken away on another computer goes on counting here until this
//! computer reads the record bucket. A hub that is off for some hours is ordinary, but a
//! lasting fault would stay hidden: the retries go on for ever and nobody sees them.

use std::{
    sync::{atomic::Ordering, Arc, Mutex},
    time::Duration,
};

use tokio::time::Instant;

use super::FleetCarrier;
use crate::{blocking::run_blocking, store::HubOwner};

/// How often a failure that lasts is looked at.
const LOOK: Duration = Duration::from_secs(60);
/// The hub's computer is there, so this is a fault. It is longer than the longest pause
/// between two tries to connect.
const FAULT_AFTER: Duration = Duration::from_secs(60 * 60);
/// The hub's computer is away, which is no fault. But the person can't know that the changes
/// wait for it.
const AWAY_NOTE_AFTER_MS: u64 = 24 * 60 * 60 * 1000;
const WARNING_GAP: Duration = Duration::from_secs(60 * 60);

/// Where the hub is that this computer reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Hub {
    /// On this computer, or on one that is connected now.
    Reachable,
    Away,
    /// There is none, or no other computer whose changes could come from it.
    None,
}

/// Since when the record bucket can't be read, and why.
#[derive(Default)]
pub(super) struct Reading {
    /// Why the last connection to the hub failed. The bucket itself can only say that there
    /// is none.
    pub(super) refused: Option<String>,
    unread: Option<Unread>,
}

struct Unread {
    since_ms: u64,
    reason: String,
    /// Since when the hub was reachable meanwhile, without a break.
    reachable_since: Option<Instant>,
    is_reported: bool,
}

impl Reading {
    pub(super) fn failed(&mut self, now_ms: u64, reason: &str) {
        let reason = self.refused.as_deref().unwrap_or(reason).to_owned();
        match &mut self.unread {
            Some(unread) => unread.reason = reason,
            None => {
                self.unread = Some(Unread {
                    since_ms: now_ms,
                    reason,
                    reachable_since: None,
                    is_reported: false,
                });
            }
        }
    }

    /// Returns whether a failure ends that the log has told of.
    pub(super) fn worked(&mut self) -> bool {
        std::mem::take(self)
            .unread
            .is_some_and(|unread| unread.is_reported)
    }

    /// What people are told now: since when the bucket can't be read, and the reason if the
    /// log has to tell it.
    pub(super) fn look(
        &mut self,
        now: Instant,
        now_ms: u64,
        hub: Hub,
    ) -> (Option<u64>, Option<String>) {
        let Some(unread) = &mut self.unread else {
            return (None, None);
        };
        if hub != Hub::Reachable {
            unread.reachable_since = None;
        }
        if hub == Hub::None {
            return (None, None);
        }
        let mut reason = None;
        if hub == Hub::Reachable {
            let since = *unread.reachable_since.get_or_insert(now);
            if now.duration_since(since) >= FAULT_AFTER && !unread.is_reported {
                unread.is_reported = true;
                reason = Some(unread.reason.clone());
            }
        }
        let is_long = now_ms.saturating_sub(unread.since_ms) >= AWAY_NOTE_AFTER_MS;
        let since = (unread.is_reported || is_long).then_some(unread.since_ms);
        (since, reason)
    }
}

/// Lets one warning in an hour through, for a read that is tried again and again.
#[derive(Default)]
pub(super) struct HourlyWarning(Mutex<Option<Instant>>);

impl HourlyWarning {
    pub(super) fn is_due(&self) -> bool {
        let now = Instant::now();
        let mut last = crate::lock_poison::lock(&self.0);
        let due = last.is_none_or(|last| now.duration_since(last) >= WARNING_GAP);
        if due {
            *last = Some(now);
        }
        due
    }
}

impl FleetCarrier {
    /// The bus client couldn't connect to the hub.
    pub(super) fn hub_refused(&self, error: String) {
        crate::lock_poison::lock(&self.reading).refused = Some(error);
    }

    pub(super) fn records_unread(&self, error: &str) {
        crate::lock_poison::lock(&self.reading).failed(fed_core::time::now_ms(), error);
    }

    pub(super) fn records_read(&self) {
        let was_reported = crate::lock_poison::lock(&self.reading).worked();
        self.health.set_records_unread_since(None);
        if was_reported {
            tracing::warn!(target: "runtime", "permission changes from the person's other computers can be read again");
        }
    }

    pub(super) async fn watch_reading(self: &Arc<Self>) {
        let mut looks = tokio::time::interval(LOOK);
        looks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            looks.tick().await;
            self.look_at_reading().await;
        }
    }

    async fn look_at_reading(self: &Arc<Self>) {
        if self.active().is_none() {
            // Without a group there is no bucket to read.
            crate::lock_poison::lock(&self.reading).worked();
            self.health.set_records_unread_since(None);
            self.note_unread_removals(None);
            return;
        }
        if crate::lock_poison::lock(&self.reading).unread.is_none() {
            return;
        }
        let carrier = self.clone();
        let hub = run_blocking("hub of the shared permissions", move || carrier.hub_now()).await;
        // Nobody knows where the hub is, so the next look decides.
        let Ok(Some(hub)) = hub else { return };
        let (since, reason) = {
            let mut reading = crate::lock_poison::lock(&self.reading);
            let told = reading.look(Instant::now(), fed_core::time::now_ms(), hub);
            // Set with the reading held: it can work again right after this.
            self.health.set_records_unread_since(told.0);
            told
        };
        if let (Some(since), Some(error)) = (since, reason) {
            tracing::warn!(target: "runtime", since_at_ms = since, %error,
                "permission changes from the person's other computers can't be read, although the computer that has them can be reached; trying again");
        }
    }

    fn hub_now(&self) -> Option<Hub> {
        let owner = self.store.hub_for_shared_permissions().ok()?;
        Some(match owner {
            None => Hub::None,
            Some(HubOwner::ThisComputer) => Hub::Reachable,
            Some(HubOwner::Another(computer)) if self.connections.is_connected(computer) => {
                Hub::Reachable
            }
            Some(HubOwner::Another(_)) => Hub::Away,
        })
    }

    /// `first` is the key of a revoke or deny on the hub that this version can't read, if there
    /// is one.
    pub(super) fn note_unread_removals(&self, first: Option<&str>) {
        let was_unread = self.health.set_removal_unread(first.is_some());
        if let Some(key) = first.filter(|_| !was_unread) {
            let id = key.split_once('.').map_or(key, |(_, id)| id);
            tracing::warn!(target: "runtime", record_id = %id,
                "a shared permission was taken away in a form that this version can't read; no permission receiver hears that it has all changes until CortexKit is updated here");
        }
    }

    /// Say how many permissions of other computers can't be shown here, when that changes.
    pub(super) fn note_unknown_signers(&self, count: usize) {
        if self.unknown_signers.swap(count, Ordering::Relaxed) != count {
            tracing::info!(target: "runtime", count,
                "permissions that name only other computers wait until this computer knows the key that signed them");
        }
    }

    /// Warn once about a kind of record that only a newer version knows.
    pub(super) fn note_unknown_kind(&self, kind: &str) {
        const MAX_KINDS: usize = 32;
        let mut warned = crate::lock_poison::lock(&self.unknown_kinds);
        if warned.len() < MAX_KINDS && warned.insert(kind.to_owned()) {
            // The kind comes from another computer and can be any text.
            tracing::warn!(target: "runtime", detail = kind,
                "a record from another computer is of a kind that this version doesn't know; it's left out");
        }
    }
}

//! What a running daemon does when the account's service names a device whose stored numbers
//! belong to another account. `store::peer_account` has the durable half.

use super::*;
use cortexkit_fed_client::control::ControlError;

impl RendezvousRuntime {
    /// After a start, only the store knows that a device is banned. The commit that moves the
    /// device to this account ends that ban, so refuse the device in memory until the reset of
    /// its trust is published, too.
    pub(super) fn refuse_until_reset(&self, pubkey: PublicKey) {
        if let Some(entry) = crate::lock_poison::lock(&self.peers).get(&pubkey) {
            entry.admission.close_tombstone_admission();
        }
    }

    /// Publish the trust reset of a device whose removal in another account no longer counts.
    /// The transaction that ended the ban has committed the reset. Call this before
    /// `apply_supersession_reconciliation`, which opens the device's connection again.
    pub(super) fn publish_account_change_reset(&self, pubkey: PublicKey, entry: &RosterEntry) {
        tracing::info!(target: "runtime", peer_id = %pubkey.fingerprint(),
            "a device that was removed from another account is in the account this computer is signed in to now; it has to be paired again");
        self.shared.roster.publish(pubkey, entry.clone());
        self.router.publish_roster_refusal(pubkey);
        let target = crate::lock_poison::lock(&self.peers)
            .get(&pubkey)
            .map(|peer| (Arc::clone(&peer.admission), peer.control.clone()));
        if let Some((admission, control)) = target {
            admission.publish_roster_downgrade(entry.clone());
            control.try_send(PeerControl::RosterChanged(entry.clone()));
        }
        self.shared.store.management_signals.pairing_changed();
    }

    /// Publish the trust of paired devices that the account stopped listing or lists again
    /// (`store::gone_device`). The transaction that set the new standing has committed it.
    pub(crate) fn publish_standing(&self, changed: &[(PublicKey, RosterEntry)]) {
        if !changed.is_empty() {
            if let Err(error) = self.shared.store.refresh_unpaired_devices(unix_now_ms()) {
                tracing::warn!(target: "runtime", %error, "could not refresh the account removal list; maintenance will retry");
            }
        }
        for (pubkey, entry) in changed {
            if entry.gone_from_account {
                tracing::info!(target: "runtime", peer_id = %pubkey.fingerprint(),
                    "a paired device isn't in the account any more, so it has no access here; its pairing is kept in case the account lists it again");
                self.shared
                    .store
                    .management_signals
                    .device_removed_changed();
            } else if entry.effective_verified() {
                tracing::info!(target: "runtime", peer_id = %pubkey.fingerprint(),
                    "a paired device is in the account again");
            } else {
                tracing::info!(target: "runtime", peer_id = %pubkey.fingerprint(),
                    "a device joined the account again after it was removed; it has to be paired again");
            }
            self.reconcile_refreshed_roster_entry_blocking(*pubkey, entry.clone());
        }
    }

    /// Whether a removal of the device counts: in the store, or only in memory because it isn't
    /// stored yet or can't be compared. A failed read counts as well.
    pub(crate) async fn counts_as_removed(&self, peer: PublicKey) -> bool {
        let marked = crate::lock_poison::lock(&self.peers)
            .get(&peer)
            .is_some_and(|entry| entry.admission.is_tombstoned());
        if marked || self.router.transiently_tombstoned(peer) {
            return true;
        }
        let store = Arc::clone(&self.shared.store);
        !matches!(
            run_blocking("removal lookup", move || store.rdv_is_tombstoned(peer)).await,
            Ok(Ok(false))
        )
    }

    /// Take a device out of the account's list after a change that says so. The removal record
    /// comes as a message of its own, but the device loses its access without it, too.
    pub(crate) async fn withdraw_registry_peer(
        &self,
        peer: PublicKey,
        binding: Option<String>,
    ) -> Result<Result<(), StoreError>, ControlError> {
        let runtime = self.clone();
        let withdrawn = self
            .run_registry_publication(Some(peer), "registry withdrawal", move |store| {
                let changed = store.rdv_withdraw_registry_peer_bound(peer, binding.as_deref())?;
                runtime.publish_standing(changed.map(|entry| (peer, entry)).as_slice());
                Ok(())
            })
            .await;
        if matches!(withdrawn, Ok(Ok(()))) {
            let _lifecycle = self.peer_lifecycle.lock().await;
            self.forget_registry_row(peer);
        }
        withdrawn
    }

    /// Take the device out of the known rows, and end its task if that was made only because the
    /// account listed the device, as a list without the device does. The task of a paired device
    /// stays and keeps it refused. Call this with the lifecycle lock held.
    fn forget_registry_row(&self, peer: PublicKey) {
        crate::lock_poison::lock(&self.registry_rows).remove(&peer);
        let mut peers = crate::lock_poison::lock(&self.peers);
        let Some(entry) = peers.get_mut(&peer).filter(|entry| !entry.withdrawing) else {
            return;
        };
        entry.forget_row();
        if entry.withdrawing {
            entry.control.send_terminal(PeerControl::SnapshotWithdrawn);
        }
    }
}

impl RendezvousPeerEntry {
    /// The account no longer lists the device. A runtime that exists only because of the row
    /// counts as withdrawing from now on, so that a new row waits until it has ended.
    pub(super) fn forget_row(&mut self) {
        self.hub_live_candidates.clear();
        self.last_notified_candidates = None;
        self.last_notified_online = None;
        self.admission
            .offline_at_service
            .store(false, Ordering::SeqCst);
        self.last_scope_registry_facts = None;
        if self.origin == PeerOrigin::RendezvousDiscovered {
            self.withdrawing = true;
        }
    }
}

/// Whether a removal comes late, over the connection of an account this computer has left, for a
/// device that belongs to another account since. It must not even be refused in memory. If the
/// store can't tell, the removal counts.
pub(super) fn is_former_removal(
    store: &FedStore,
    pubkey: PublicKey,
    binding: Option<&str>,
) -> bool {
    let former = store
        .rdv_removal_is_former(pubkey, binding)
        .unwrap_or(false);
    if former {
        tracing::info!(target: "runtime", peer_id = %pubkey.fingerprint(),
            "ignored a removal from an account that this computer has left");
    }
    former
}

/// Whether the store already knows that the device joined again after this removal. Such a removal
/// refuses nobody, not even for the moment until it is stored. If the store can't tell, it counts.
pub(super) fn is_superseded_removal(
    store: &FedStore,
    pubkey: PublicKey,
    record: &LocalTombstoneRecord,
    binding: Option<&str>,
) -> bool {
    let superseded = store
        .rdv_removal_is_superseded(record, binding)
        .unwrap_or(false);
    if superseded {
        tracing::info!(target: "runtime", peer_id = %pubkey.fingerprint(),
            "a removal of a device that has joined the account again since changes nothing");
    }
    superseded
}

/// Tell the device's task that a removal of the device counts, so that it closes the connection
/// with that reason and stays away.
///
/// A row of the account's list can end the removal at the same time. It takes the mark off under
/// this gate and tells the task afterwards, so the task hears of the end last. If it was first,
/// there is nothing left to tell, unless the store says now that a removal counts.
pub(super) fn end_removed_peer(
    store: &FedStore,
    peers: &StdMutex<HashMap<PublicKey, RendezvousPeerEntry>>,
    router: &AcceptRouter,
    pubkey: PublicKey,
) {
    let target = crate::lock_poison::lock(peers)
        .get(&pubkey)
        .map(|peer| (Arc::clone(&peer.admission), peer.control.clone()));
    let Some((admission, control)) = target else {
        return;
    };
    let gate = router.tombstone_gate(pubkey);
    let _guard = crate::lock_poison::lock(&gate);
    if !admission.is_tombstoned() {
        if !store.rdv_is_tombstoned(pubkey).unwrap_or(false) {
            return;
        }
        admission.close_tombstone_admission();
    }
    control.send_terminal(PeerControl::Tombstone);
}

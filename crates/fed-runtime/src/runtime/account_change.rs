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
    /// (`store::gone_device`). The transaction that stored the list has committed it.
    pub(super) fn publish_standing(&self, changed: &[(PublicKey, RosterEntry)]) {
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

    /// Take a device out of the account's list after a change that says so. The removal record
    /// comes as a message of its own, but the device loses its access without it, too.
    pub(crate) async fn withdraw_registry_peer(
        &self,
        peer: PublicKey,
        binding: Option<String>,
    ) -> Result<Result<(), StoreError>, ControlError> {
        let runtime = self.clone();
        self.run_registry_publication(Some(peer), "registry withdrawal", move |store| {
            let changed = store.rdv_withdraw_registry_peer_bound(peer, binding.as_deref())?;
            runtime.publish_standing(changed.map(|entry| (peer, entry)).as_slice());
            Ok(())
        })
        .await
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

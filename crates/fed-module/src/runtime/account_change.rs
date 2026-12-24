//! What a running daemon does when the account's service names a device whose stored numbers
//! belong to another account. `store::peer_account` has the durable half.

use super::*;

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

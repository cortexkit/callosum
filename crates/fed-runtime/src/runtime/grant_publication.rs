use super::*;
use std::sync::OnceLock;

const PUBLICATION_LIMIT: Duration = Duration::from_secs(10);
const READY_POLL: Duration = Duration::from_millis(25);

/// Shared by the listener and both pairing hubs without keeping their runtime alive.
#[derive(Default)]
pub(crate) struct GrantPublisher(OnceLock<std::sync::Weak<RendezvousRuntime>>);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GrantPublication {
    Published,
    /// The pairing is saved, but it may not be usable yet.
    TimedOut,
    /// The device was unpaired in the meantime. Only a read of the store says so.
    Withdrawn,
}

impl GrantPublisher {
    pub(super) fn attach(&self, runtime: &Arc<RendezvousRuntime>) {
        let _ = self.0.set(Arc::downgrade(runtime));
    }

    pub(crate) fn runtime(&self) -> Option<Arc<RendezvousRuntime>> {
        self.0.get().and_then(std::sync::Weak::upgrade)
    }

    pub(crate) async fn publish_granted_peer(
        &self,
        store: &Arc<FedStore>,
        peer: PublicKey,
    ) -> GrantPublication {
        let runtime = self.runtime();
        let published = if let Some(runtime) = runtime.as_ref() {
            let runtime = Arc::clone(runtime);
            runtime.management_signals().notify_device_configuration();
            tokio::time::timeout(PUBLICATION_LIMIT, async move {
                let mut refreshing = false;
                loop {
                    let check = Arc::clone(&runtime);
                    let (exists, ready) =
                        crate::blocking::run_blocking("pairing admission readiness", move || {
                            check.granted_peer_readiness(peer)
                        })
                        .await
                        .unwrap_or_default();
                    if exists && !refreshing {
                        refreshing = true;
                        let runtime = Arc::clone(&runtime);
                        // The roster refresh can finish on its own if the result
                        // stops waiting for it.
                        tokio::spawn(
                            async move { runtime.refresh_roster_entry_from_store(peer).await },
                        );
                    }
                    if ready {
                        break;
                    }
                    tokio::time::sleep(READY_POLL).await;
                }
            })
            .await
            .is_ok()
        } else {
            false
        };

        // The wait can overlap unpairing. Do not let a stale live grant, or
        // a publication timeout, turn a withdrawn grant into a wire success.
        let store = Arc::clone(store);
        let current_runtime = runtime.clone();
        let verified = crate::blocking::run_blocking("check current pairing grant", move || {
            if current_runtime.is_some_and(|runtime| runtime.router.transiently_tombstoned(peer))
                || store.rdv_is_tombstoned(peer)?
            {
                return Ok(false);
            }
            Ok::<_, cortexkit_store::StoreError>(
                store
                    .roster_entry(peer)?
                    .is_some_and(|entry| entry.effective_verified()),
            )
        })
        .await
        .map_err(|error| error.to_string())
        .and_then(|read| read.map_err(|error| error.to_string()));
        match verified {
            Ok(true) => {}
            Ok(false) => return GrantPublication::Withdrawn,
            // The pairing was saved a moment ago. Without an answer nobody can say
            // that it is gone, and a person who hears "declined" pairs again.
            Err(error) => {
                tracing::warn!(target: "runtime", peer_id = %peer.fingerprint(), %error,
                    "a pairing is saved, but could not be read again; its device can use it once the store answers");
                return GrantPublication::TimedOut;
            }
        }
        if let Some(runtime) = runtime {
            runtime.accepted_again(peer);
        }
        if published {
            GrantPublication::Published
        } else {
            tracing::warn!(target: "runtime", peer_id = %peer.fingerprint(),
                "pairing grant committed but ordinary admission publication timed out");
            GrantPublication::TimedOut
        }
    }
}

impl RendezvousRuntime {
    /// Evaluate saved approvals using the same installed-session fence as a
    /// pairing by code. The store holds it through replacement and commit.
    pub(crate) fn evaluate_computer_approvals(
        &self,
        clock: impl Fn() -> u64,
    ) -> Result<(), cortexkit_store::StoreError> {
        let sessions = self.health().hub_sessions();
        self.shared.store.computer_approvals_evaluate(
            self.shared.keypair.public(),
            clock,
            || {
                self.shared
                    .live_settings()
                    .map(|settings| settings.access.access_changes_from.allows_widening(false))
            },
            |peer| sessions.lock_idle(peer),
            |peer| self.fence_replaced_computer(peer),
            |peer| self.accepted_again(peer),
        )
    }

    /// A new pairing ends what an earlier goodbye of this device said. Otherwise the next
    /// try to reach it would wait for the pause after that goodbye.
    fn accepted_again(&self, peer: PublicKey) {
        if !self.shared.health.clear_unpaired_there(peer) {
            return;
        }
        let control = crate::lock_poison::lock(&self.peers)
            .get(&peer)
            .map(|entry| entry.control.clone());
        if let Some(control) = control {
            control.send_terminal(PeerControl::PairingGranted);
        }
    }

    /// Close cached admission before releasing the installed-session fence.
    /// Normal roster reconciliation still owns removal and its notifications.
    pub(crate) fn fence_replaced_computer(&self, peer: PublicKey) {
        self.router.publish_roster_refusal(peer);
        let admission = crate::lock_poison::lock(&self.peers)
            .get(&peer)
            .map(|entry| Arc::clone(&entry.admission));
        if let Some(admission) = admission {
            if let Some(mut entry) = admission.roster_entry() {
                entry.provenance = Provenance::Local(LocalTrust::Revoked);
                admission.withdraw_roster_entry(entry);
            }
        }
    }

    /// Whether a runtime already exists, and whether this grant can use it.
    fn granted_peer_readiness(&self, peer: PublicKey) -> (bool, bool) {
        // A new pairing can replace one that this runtime still has, which is
        // verified, too. So wait for the roster row that is stored now.
        let stored = self.shared.store.roster_entry(peer).ok().flatten();
        // A discovered runtime can already be verified, but adding a paired
        // device replaces its sender. Wait for the configured runtime.
        let (admission, registered) = {
            let peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
            let Some(entry) = peers.get(&peer) else {
                return (false, false);
            };
            if entry.origin != PeerOrigin::StaticProfile || entry.withdrawing {
                return (true, false);
            }
            let registered = self
                .router
                .inner
                .senders
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&peer)
                .is_some_and(|sender| !sender.is_closed());
            (Arc::clone(&entry.admission), registered)
        };
        let refused = self
            .router
            .inner
            .transient_roster_refusals
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(&peer);
        (
            true,
            registered
                && !refused
                && admission.effective_verified()
                && stored.is_some_and(|stored| admission.roster_version() >= stored.roster_version)
                && admission.new_session_allowed(),
        )
    }
}

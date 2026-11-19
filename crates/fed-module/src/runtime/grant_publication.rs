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
    TimedOut,
    Withdrawn,
}

impl GrantPublisher {
    pub(super) fn attach(&self, runtime: &Arc<RendezvousRuntime>) {
        let _ = self.0.set(Arc::downgrade(runtime));
    }

    pub(crate) async fn publish_granted_peer(
        &self,
        store: &Arc<FedStore>,
        peer: PublicKey,
    ) -> GrantPublication {
        let runtime = self.0.get().and_then(std::sync::Weak::upgrade);
        let published = if let Some(runtime) = runtime.as_ref() {
            let runtime = Arc::clone(runtime);
            tokio::time::timeout(PUBLICATION_LIMIT, async move {
                let mut wake_profile = true;
                let mut refreshing = false;
                loop {
                    let check = Arc::clone(&runtime);
                    let (exists, ready) =
                        crate::blocking::run_blocking("pairing admission readiness", move || {
                            if wake_profile {
                                check.shared.health.request_profile_reconcile();
                            }
                            check.granted_peer_readiness(peer)
                        })
                        .await
                        .unwrap_or_default();
                    wake_profile = false;
                    if exists && !refreshing {
                        refreshing = true;
                        let runtime = Arc::clone(&runtime);
                        // Roster publication (including exposure reconciliation) can
                        // finish independently if the result stops waiting for it.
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
        let verified = crate::blocking::run_blocking("check current pairing grant", move || {
            matches!(store.rdv_is_tombstoned(peer), Ok(false))
                && store
                    .roster_entry(peer)
                    .is_ok_and(|entry| entry.is_some_and(|entry| entry.effective_verified()))
                && !runtime.is_some_and(|runtime| runtime.router.transiently_tombstoned(peer))
        })
        .await
        .unwrap_or(false);
        if !verified {
            return GrantPublication::Withdrawn;
        }
        if published {
            GrantPublication::Published
        } else {
            tracing::warn!(target: "runtime", device = %peer.fingerprint(),
                "pairing grant committed but ordinary admission publication timed out");
            GrantPublication::TimedOut
        }
    }
}

impl RendezvousRuntime {
    /// Whether a runtime already exists, and whether this grant can use it.
    fn granted_peer_readiness(&self, peer: PublicKey) -> (bool, bool) {
        // A discovered runtime could be verified but about to lose its sender
        // to profile promotion. Only the configured runtime is the handoff.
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
                && admission.new_session_allowed(),
        )
    }
}

//! What follows when the task of a device panics.
//!
//! Nothing else would start it again: the settings pass runs only when the stored settings have
//! changed, and the account's next row would start a paired device like one that isn't paired,
//! without its permissions. So it's started again with its own settings. A device whose task panics
//! again and again must not keep the processor busy or fill the log, so the pauses before that grow.

use super::*;

const FIRST_PAUSE: Duration = Duration::from_secs(1);

/// The longest pause. A task that ran for as long before it panicked starts over with the first.
const LONGEST_PAUSE: Duration = Duration::from_secs(300);

/// The devices whose task has panicked since the start.
#[derive(Default)]
pub(super) struct PanickedPeers(StdMutex<HashMap<PublicKey, Restart>>);

struct Restart {
    pause: Duration,
    /// The pause isn't over yet.
    waits: bool,
}

impl PanickedPeers {
    /// The task of `peer` has panicked after it ran for `ran`. Returns how long to wait before it
    /// is started again. Until [`Self::waited`] nothing else may start it.
    pub(super) fn panicked(&self, peer: PublicKey, ran: Duration) -> Duration {
        let mut peers = crate::lock_poison::lock(&self.0);
        let pause = match peers.get(&peer) {
            Some(last) if ran < LONGEST_PAUSE => (last.pause * 2).min(LONGEST_PAUSE),
            _ => FIRST_PAUSE,
        };
        peers.insert(peer, Restart { pause, waits: true });
        pause
    }

    fn waited(&self, peer: PublicKey) {
        if let Some(restart) = crate::lock_poison::lock(&self.0).get_mut(&peer) {
            restart.waits = false;
        }
    }

    pub(super) fn waits(&self, peer: PublicKey) -> bool {
        crate::lock_poison::lock(&self.0)
            .get(&peer)
            .is_some_and(|restart| restart.waits)
    }
}

impl RendezvousRuntime {
    /// Start the task of a device again after `pause`. Its settings are the stored ones of that
    /// moment: a device that was unpaired meanwhile isn't started.
    pub(super) async fn restart_peer_after(
        &self,
        pubkey: PublicKey,
        origin: PeerOrigin,
        pause: Duration,
    ) {
        tokio::select! {
            () = sleep(pause) => {}
            () = self.shared.shutdown.cancelled() => return,
        }
        self.panicked_peers.waited(pubkey);
        if origin == PeerOrigin::StaticProfile {
            self.missing_peer.notify_one();
            return;
        }
        let row = crate::lock_poison::lock(&self.registry_rows)
            .get(&pubkey)
            .cloned();
        if let Some(row) = row {
            self.notify_registry_row(&row).await;
        }
    }
}

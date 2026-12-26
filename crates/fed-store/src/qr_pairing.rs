//! Which pairing windows wait for the check of a proof.

use crate::store::FedStore;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::time::Instant;

/// Release-build proofs still being verified, by window id. A QR session
/// that has sent message 2 but whose words aren't confirmed yet may send one
/// proof; it is checked in the background. A confirmation waits for a window's check
/// before it reads the window, so a valid proof that is still being verified
/// is not taken for no proof. A window with no received proof has no entry,
/// and its confirmation never waits.
#[derive(Default)]
pub struct ProofChecks {
    checks: Mutex<HashMap<i64, (tokio::sync::watch::Receiver<()>, Instant)>>,
    /// How many confirmations have started waiting on a check, so a test can
    /// release verification only once a confirmation is waiting for it.
    #[cfg(any(test, feature = "fault-hooks"))]
    waiting: tokio::sync::watch::Sender<u64>,
}

/// A proof check in progress. Dropping it ends the check, wherever the
/// verification finished: on the blocking pool, after its store write.
pub struct ProofCheck {
    store: Arc<FedStore>,
    id: i64,
    done: tokio::sync::watch::Sender<()>,
}

impl ProofChecks {
    /// Register a received proof for window `id`, checked by `deadline` at
    /// the latest (the window's own deadline). A newer proof replaces the
    /// entry of an older one.
    pub fn begin(store: &Arc<FedStore>, id: i64, deadline: Instant) -> ProofCheck {
        let (done, receiver) = tokio::sync::watch::channel(());
        store
            .management_signals
            .qr_proof_checks()
            .checks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(id, (receiver, deadline));
        ProofCheck {
            store: Arc::clone(store),
            id,
            done,
        }
    }

    /// Wait until no proof for window `id` is being verified, or until that
    /// check's deadline.
    pub async fn settled(&self, id: i64) {
        let check = self
            .checks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&id)
            .cloned();
        let Some((mut done, deadline)) = check else {
            return;
        };
        #[cfg(any(test, feature = "fault-hooks"))]
        self.waiting.send_modify(|count| *count += 1);
        // No value is ever sent: `changed` returns when the check's sender
        // is dropped.
        let _ = tokio::time::timeout_at(deadline, done.changed()).await;
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn waiting(&self) -> tokio::sync::watch::Receiver<u64> {
        self.waiting.subscribe()
    }
}

impl Drop for ProofCheck {
    fn drop(&mut self) {
        let mut checks = self
            .store
            .management_signals
            .qr_proof_checks()
            .checks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Leave a newer check for the same window in place.
        if checks
            .get(&self.id)
            .is_some_and(|(receiver, _)| receiver.same_channel(&self.done.subscribe()))
        {
            checks.remove(&self.id);
        }
    }
}

#[cfg(test)]
use super::{FedStore, RECIPIENT_TOMBSTONED_BYE};
use super::{PublicKey, SessionHandle};
use crate::lock_poison::lock;
#[cfg(test)]
use fed_core::session::BYE_WRITE_TIMEOUT;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, Weak},
};
#[cfg(test)]
use tokio::time::timeout_at;
use tokio::time::Instant;

/// Shared by the peer runtimes so an admitted leave can outlive its own session.
#[derive(Debug, Default)]
pub(crate) struct LeaveTeardown {
    peers: Mutex<HashMap<PublicKey, Peer>>,
}

#[derive(Debug, Default)]
struct Peer {
    hold: Option<Hold>,
    sessions: Vec<(u64, Weak<SessionHandle>)>,
}

#[derive(Debug)]
struct Hold {
    #[cfg(test)]
    id: Arc<()>,
    pairing: u64,
    deadline: Instant,
    /// Proof of commit and permission for the transport to drain are separate:
    /// an unresolved retirement stops draining without reopening admission.
    committed: bool,
    draining: bool,
    published: bool,
}

/// Keep this guard from the precommit callback through the terminal write. A
/// dropped, unresolved guard is not evidence that the transaction rolled back.
#[cfg(test)]
#[must_use]
pub(crate) struct LeaveHold {
    teardown: Arc<LeaveTeardown>,
    store: Arc<FedStore>,
    key: PublicKey,
    id: Arc<()>,
    rolled_back: bool,
    prior_unknown: bool,
}

pub(super) struct LeaveSession {
    teardown: Arc<LeaveTeardown>,
    key: PublicKey,
    handle: Arc<SessionHandle>,
}

impl LeaveTeardown {
    #[cfg(test)]
    pub(super) fn begin(
        self: &Arc<Self>,
        store: Arc<FedStore>,
        key: PublicKey,
        pairing: u64,
    ) -> LeaveHold {
        let id = Arc::new(());
        let deadline = Instant::now() + BYE_WRITE_TIMEOUT;
        let old = lock(&self.peers)
            .entry(key)
            .or_default()
            .hold
            .replace(Hold {
                id: Arc::clone(&id),
                pairing,
                deadline,
                committed: false,
                draining: true,
                published: false,
            });
        let prior_unknown =
            old.is_some_and(|h| h.pairing == pairing && !h.draining && !h.committed);
        let hold = LeaveHold {
            teardown: Arc::clone(self),
            store,
            key,
            id,
            rolled_back: false,
            prior_unknown,
        };
        let teardown = Arc::clone(self);
        let store = Arc::clone(&hold.store);
        let id = Arc::clone(&hold.id);
        tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            teardown.release(&store, key, &id, true);
        });
        hold
    }

    pub(super) fn register(
        self: &Arc<Self>,
        key: PublicKey,
        pairing: u64,
        handle: SessionHandle,
    ) -> LeaveSession {
        let handle = Arc::new(handle);
        let mut peers = lock(&self.peers);
        let peer = peers.entry(key).or_default();
        if peer
            .hold
            .as_ref()
            .is_some_and(|hold| hold.pairing == pairing && !hold.draining)
        {
            // Binding can have started just before the retirement fenced admission.
            handle.fence();
        }
        peer.sessions.push((pairing, Arc::downgrade(&handle)));
        LeaveSession {
            teardown: Arc::clone(self),
            key,
            handle,
        }
    }

    pub(super) fn fenced(&self, key: PublicKey) -> bool {
        lock(&self.peers)
            .get(&key)
            .is_some_and(|peer| peer.hold.is_some())
    }

    /// Only the missing-row path uses this predicate. Suspension, account
    /// removal, replacement and shutdown keep their ordinary close paths.
    pub(super) fn defers_missing_row(&self, key: PublicKey) -> bool {
        lock(&self.peers)
            .get(&key)
            .and_then(|peer| peer.hold.as_ref())
            .is_some_and(|hold| hold.draining && Instant::now() < hold.deadline)
    }

    pub(super) fn retirement_published(&self, key: PublicKey) {
        let mut peers = lock(&self.peers);
        if let Some(peer) = peers.get_mut(&key) {
            if let Some(hold) = &mut peer.hold {
                hold.published = true;
            }
        }
        prune(&mut peers, key);
    }

    /// A new pairing, not a new session or an authority edit of the same
    /// row, is what can replace an unresolved retirement's admission fence.
    pub(super) fn newer_pairing(&self, key: PublicKey, pairing: u64) {
        let mut peers = lock(&self.peers);
        if let Some(peer) = peers.get_mut(&key) {
            if let Some(old) = peer.hold.take_if(|hold| hold.pairing < pairing) {
                for handle in sessions(peer, old.pairing) {
                    handle.fence();
                }
            }
        }
        prune(&mut peers, key);
    }

    #[cfg(test)]
    fn release(&self, store: &FedStore, key: PublicKey, id: &Arc<()>, expired: bool) {
        let (committed, deadline, sessions) = {
            let mut peers = lock(&self.peers);
            let Some(peer) = peers.get_mut(&key) else {
                return;
            };
            let Some(hold) = peer.hold.as_mut().filter(|hold| Arc::ptr_eq(&hold.id, id)) else {
                return;
            };
            // Expiry is not proof of commit or rollback. The eventual store
            // result still determines whether a goodbye can be sent.
            if !hold.draining || (expired && !hold.committed) {
                return;
            }
            hold.draining = false;
            let (committed, deadline, pairing) = (hold.committed, hold.deadline, hold.pairing);
            let handles = sessions(peer, pairing);
            prune(&mut peers, key);
            (committed, deadline, handles)
        };
        for handle in sessions {
            if !committed || Instant::now() >= deadline {
                handle.fence();
            } else {
                tokio::spawn(async move {
                    // The terminal write already finished. Even a stuck BYE
                    // must not keep this exact transport alive past the bound.
                    let _ = timeout_at(deadline, handle.bye(RECIPIENT_TOMBSTONED_BYE)).await;
                    tokio::time::sleep_until(deadline).await;
                    handle.fence();
                });
            }
        }
        store.management_signals.notify_device_configuration();
        store.management_signals.pairing_changed();
    }
}

// The dispatcher owns the store result and the terminal write; a timer alone
// cannot tell either from an unresolved retirement.
#[cfg(test)]
impl LeaveHold {
    pub(crate) fn committed(&self) {
        {
            let mut peers = lock(&self.teardown.peers);
            if let Some(hold) = peers
                .get_mut(&self.key)
                .and_then(|peer| peer.hold.as_mut())
                .filter(|hold| hold.draining && !hold.committed && Arc::ptr_eq(&hold.id, &self.id))
            {
                hold.committed = true;
            }
        }
        if !self.teardown.defers_missing_row(self.key) {
            self.teardown.release(&self.store, self.key, &self.id, true);
        }
    }

    pub(crate) fn rollback(mut self) {
        let mut peers = lock(&self.teardown.peers);
        if let Some(peer) = peers.get_mut(&self.key) {
            if let Some(hold) = peer
                .hold
                .as_mut()
                .filter(|hold| hold.draining && !hold.committed && Arc::ptr_eq(&hold.id, &self.id))
            {
                self.rolled_back = true;
                if self.prior_unknown {
                    hold.draining = false;
                } else {
                    peer.hold = None;
                }
            }
        }
        prune(&mut peers, self.key);
    }
}

#[cfg(test)]
impl Drop for LeaveHold {
    fn drop(&mut self) {
        if !self.rolled_back {
            self.teardown
                .release(&self.store, self.key, &self.id, false);
        }
    }
}

impl Drop for LeaveSession {
    fn drop(&mut self) {
        let mut peers = lock(&self.teardown.peers);
        if let Some(peer) = peers.get_mut(&self.key) {
            let handle = Arc::downgrade(&self.handle);
            peer.sessions
                .retain(|(_, session)| !session.ptr_eq(&handle));
        }
        prune(&mut peers, self.key);
    }
}

fn prune(peers: &mut HashMap<PublicKey, Peer>, key: PublicKey) {
    let Some(peer) = peers.get_mut(&key) else {
        return;
    };
    if peer.hold.as_ref().is_some_and(|hold| {
        hold.committed
            && !hold.draining
            && hold.published
            && !peer
                .sessions
                .iter()
                .any(|(pairing, _)| *pairing == hold.pairing)
    }) {
        peer.hold = None;
    }
    if peer.hold.is_none() && peer.sessions.is_empty() {
        peers.remove(&key);
    }
}

fn sessions(peer: &Peer, pairing: u64) -> Vec<Arc<SessionHandle>> {
    peer.sessions
        .iter()
        .filter(|(counter, _)| *counter == pairing)
        .filter_map(|(_, handle)| handle.upgrade())
        .collect()
}

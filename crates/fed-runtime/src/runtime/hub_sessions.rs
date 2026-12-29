use super::*;
use fed_core::frame::HubAnnouncement;

pub(super) async fn capture_hub_attempt(
    store: &Arc<FedStore>,
    peer: PublicKey,
) -> Option<HubHelloAttempt> {
    let store = Arc::clone(store);
    match run_blocking("hub role before Noise", move || {
        store.hub_hello_attempt(peer)
    })
    .await
    {
        Ok(Ok(attempt)) => Some(attempt),
        Ok(Err(error)) => {
            tracing::warn!(target: "runtime", peer_id = %peer.fingerprint(), %error,
                "could not capture the hub role before connecting to a peer");
            None
        }
        Err(_) => None,
    }
}

/// Immutable evidence from one installed ordinary session. Arc identity
/// distinguishes a replacement session even when its hello is byte-identical.
pub struct PeerHubAnnouncement {
    pub hub: Option<HubAnnouncement>,
    pub detached: bool,
    pub pairing: i64,
}

struct Installed {
    handle: SessionHandle,
    announcement: Arc<PeerHubAnnouncement>,
}

#[derive(Default)]
pub struct HubSessions(StdMutex<HashMap<PublicKey, Installed>>);

#[must_use = "keep the session guard alive through the store commit"]
pub struct HubSessionGuard<'a> {
    _sessions: std::sync::MutexGuard<'a, HashMap<PublicKey, Installed>>,
}

impl HubSessions {
    pub(super) fn install(
        &self,
        peer: PublicKey,
        active: &mut Option<ActivePeerSession>,
        session: ActivePeerSession,
    ) {
        let mut sessions = self.0.lock();
        if let (Ok(sessions), Some(pairing)) = (&mut sessions, session.hub_pairing) {
            let hello = &session.negotiated.peer_announcement;
            sessions.insert(
                peer,
                Installed {
                    handle: session.handle.clone(),
                    announcement: Arc::new(PeerHubAnnouncement {
                        hub: hello.hub.clone(),
                        detached: hello.hub_detached,
                        pairing,
                    }),
                },
            );
        }
        *active = Some(session);
    }

    pub(super) fn take(
        &self,
        peer: PublicKey,
        active: &mut Option<ActivePeerSession>,
    ) -> Option<ActivePeerSession> {
        let mut sessions = self.0.lock();
        if let Ok(sessions) = &mut sessions {
            sessions.remove(&peer);
        }
        active.take()
    }

    /// Read installed evidence without holding a SQLite write transaction.
    pub fn read(
        &self,
        peer: PublicKey,
        current_pairing: Option<i64>,
    ) -> Option<Arc<PeerHubAnnouncement>> {
        let sessions = self.0.lock().ok()?;
        Some(Self::usable(&sessions, peer, current_pairing)?.clone())
    }

    /// Begin the immediate SQLite transaction and read the current pairing
    /// before taking this guard. Keep it through the write and commit (which
    /// may also take the hello revision lock). Never await or open another
    /// store transaction with this guard held.
    pub fn lock_current(
        &self,
        peer: PublicKey,
        current_pairing: Option<i64>,
        expected: &Arc<PeerHubAnnouncement>,
    ) -> Option<HubSessionGuard<'_>> {
        let sessions = self.0.lock().ok()?;
        let installed = Self::usable(&sessions, peer, current_pairing)?;
        Arc::ptr_eq(installed, expected).then_some(HubSessionGuard {
            _sessions: sessions,
        })
    }

    fn usable(
        sessions: &HashMap<PublicKey, Installed>,
        peer: PublicKey,
        current_pairing: Option<i64>,
    ) -> Option<&Arc<PeerHubAnnouncement>> {
        let installed = sessions.get(&peer)?;
        (Some(installed.announcement.pairing) == current_pairing && !installed.handle.is_closed())
            .then_some(&installed.announcement)
    }
}

impl HealthState {
    /// Evidence from the winning ordinary sessions, not from pending hellos.
    pub fn hub_sessions(&self) -> &HubSessions {
        &self.hub_sessions
    }
}

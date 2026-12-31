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

impl PeerHubAnnouncement {
    pub(super) fn own_hub(&self, peer: PublicKey) -> Option<&HubAnnouncement> {
        let hub = self.hub.as_ref()?;
        (!self.detached
            && hub.choice.kind == "computer"
            && hub.choice.fingerprint.as_deref() == Some(&peer.fingerprint()))
        .then_some(hub)
    }

    pub(super) fn own_pin(&self, peer: PublicKey) -> Option<&str> {
        Some(self.own_hub(peer)?.pin.as_ref()?.spki_sha256.as_str())
    }
}

struct Installed {
    handle: SessionHandle,
    announcement: Option<Arc<PeerHubAnnouncement>>,
}

#[derive(Default)]
pub struct HubSessions {
    sessions: StdMutex<HashMap<PublicKey, Installed>>,
    changes: watch::Sender<()>,
    pub(super) installed_pin: tokio::sync::Notify,
}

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
        admitted: impl FnOnce() -> bool,
    ) -> Option<ActivePeerSession> {
        let Ok(mut sessions) = self.sessions.lock() else {
            return Some(session);
        };
        if !admitted() {
            return Some(session);
        }
        let announcement = session.hub_pairing.map(|pairing| {
            let hello = &session.negotiated.peer_announcement;
            Arc::new(PeerHubAnnouncement {
                hub: hello.hub.clone(),
                detached: hello.hub_detached,
                pairing,
            })
        });
        let pin_installed = announcement
            .as_ref()
            .is_some_and(|item| item.own_pin(peer).is_some());
        sessions.insert(
            peer,
            Installed {
                handle: session.handle.clone(),
                announcement,
            },
        );
        *active = Some(session);
        drop(sessions);
        self.changes.send_replace(());
        if pin_installed {
            self.installed_pin.notify_one();
        }
        None
    }

    pub(super) fn take(
        &self,
        peer: PublicKey,
        active: &mut Option<ActivePeerSession>,
    ) -> Option<ActivePeerSession> {
        let mut sessions = self.sessions.lock();
        if let Ok(sessions) = &mut sessions {
            if sessions.remove(&peer).is_some() {
                self.changes.send_replace(());
            }
        }
        active.take()
    }

    /// Read installed evidence without holding a SQLite write transaction.
    pub fn read(
        &self,
        peer: PublicKey,
        current_pairing: Option<i64>,
    ) -> Option<Arc<PeerHubAnnouncement>> {
        let sessions = self.sessions.lock().ok()?;
        Some(Self::usable(&sessions, peer, current_pairing)?.clone())
    }

    /// Find a candidate to revalidate in the write transaction, not a value
    /// that can be saved on its own.
    pub(super) fn refinement_candidate(
        &self,
        fingerprint: &str,
    ) -> Option<(PublicKey, Arc<PeerHubAnnouncement>)> {
        self.sessions
            .lock()
            .ok()?
            .iter()
            .find_map(|(&peer, session)| {
                let announcement = session.announcement.as_ref()?;
                (!session.handle.is_closed() && peer.fingerprint() == fingerprint)
                    .then(|| (peer, Arc::clone(announcement)))
            })
    }

    /// Only a live session that names its own TLS hub can identify a recovered hub.
    pub(super) fn own_hub_announcements(&self) -> Vec<(PublicKey, Arc<PeerHubAnnouncement>)> {
        let Ok(sessions) = self.sessions.lock() else {
            return Vec::new();
        };
        sessions
            .iter()
            .filter(|(_, session)| !session.handle.is_closed())
            .filter_map(|(&peer, session)| {
                let announcement = session.announcement.as_ref()?;
                announcement.own_pin(peer)?;
                Some((peer, Arc::clone(announcement)))
            })
            .collect()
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
        let sessions = self.sessions.lock().ok()?;
        let installed = Self::usable(&sessions, peer, current_pairing)?;
        Arc::ptr_eq(installed, expected).then_some(HubSessionGuard {
            _sessions: sessions,
        })
    }

    /// Like `lock_current`, but guards the absence of an installed live session.
    /// Dormancy without a session and incompletely prepared connections do not count.
    pub(crate) fn lock_idle(&self, peer: PublicKey) -> Option<HubSessionGuard<'_>> {
        let sessions = self.sessions.lock().ok()?;
        if sessions
            .get(&peer)
            .is_some_and(|session| !session.handle.is_closed())
        {
            return None;
        }
        Some(HubSessionGuard {
            _sessions: sessions,
        })
    }

    pub(crate) fn changes(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    fn usable(
        sessions: &HashMap<PublicKey, Installed>,
        peer: PublicKey,
        current_pairing: Option<i64>,
    ) -> Option<&Arc<PeerHubAnnouncement>> {
        let installed = sessions.get(&peer)?;
        let announcement = installed.announcement.as_ref()?;
        (Some(announcement.pairing) == current_pairing && !installed.handle.is_closed())
            .then_some(announcement)
    }
}

impl HealthState {
    /// Evidence from the winning ordinary sessions, not from pending hellos.
    pub fn hub_sessions(&self) -> &HubSessions {
        &self.hub_sessions
    }
}

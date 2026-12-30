use super::*;

impl RendezvousRuntime {
    pub(super) fn install_presence(&self) {
        let active_peers = Arc::downgrade(&self.peers);
        // The shared consumer calls as Connected Devices itself, not as a paired peer.
        let client: Arc<dyn crate::subc::LocalManagementCall> = self.shared.dispatch.clone();
        let presence = crate::presence::PresenceRegistry::new(
            Arc::clone(&self.shared.store),
            self.shared.keypair.public(),
            Some(Arc::downgrade(&client)),
            Arc::clone(self.shared.health.serving_drain()),
            move |peer| {
                let admission = active_peers.upgrade().and_then(|peers| {
                    peers
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .get(&peer)
                        .filter(|entry| !entry.withdrawing)
                        .map(|entry| Arc::clone(&entry.admission))
                });
                admission.is_some_and(|admission| {
                    let state = admission.lock_state();
                    PeerAdmission::effective_verified_locked(&state)
                        && PeerAdmission::proof_level_locked(&state).carries_mark()
                })
            },
        );
        if let Some(remote_pairing) = self.shared.remote_pairing.get() {
            remote_pairing.install_presence(Arc::clone(&presence));
        }
        self.shared.dispatch.install_presence(presence);
    }
}

impl crate::subscription::SubscriptionAuthority for SessionSubscriptionAuthority {
    fn snapshot(&self) -> DispatchAuthoritySnapshot {
        DispatchAuthoritySnapshot {
            session_generation: self.session_generation,
            ..self.admission.authority_snapshot()
        }
    }

    fn serving_gate_open(&self) -> bool {
        !self.admission.membership_refused()
            && !self.admission.is_rotating()
            && !self.admission.phone_leave_fenced()
    }

    fn still_exposed(
        &self,
        peer: &Peer,
        module: &str,
        op: &str,
        snapshot: &DispatchAuthoritySnapshot,
    ) -> Result<(), &'static str> {
        self.admission
            .subscription_recheck(peer, module, op, snapshot)
            .map_err(|code| {
                if code == crate::forwarder::FED_NOT_READY {
                    crate::subscription::FED_TARGET_UNAVAILABLE
                } else if module == crate::consent_key::MODULE
                    && op == phone_management::WATCH
                    && matches!(code, "fed_session_closed" | "fed_admission_fenced")
                {
                    code
                } else {
                    crate::subscription::FED_NOT_EXPOSED
                }
            })
    }

    fn membership_refused(&self) -> bool {
        self.admission.membership_refused()
    }

    fn device_class(&self) -> Option<&'static str> {
        self.admission
            .roster_entry()
            .and_then(|entry| entry.device_class)
            .map(DeviceClass::as_str)
    }

    fn session_gone(&self) -> bool {
        let _local_barrier = self.admission.local_membership.admission_barrier();
        let local = self.admission.local_membership.gate();
        let state = self.admission.lock_state();
        let current = state.session.as_ref().is_some_and(|session| {
            session.generation == self.session_generation && !session.fence.is_cancelled()
        });
        state.tombstoned || local.hard_fenced || !current
    }

    fn changed(&self) -> futures_util::future::BoxFuture<'_, ()> {
        // Exposure and roster changes announce themselves on
        // `catalog_authority_changed`. A local membership downgrade is only
        // announced on the gate's `changed`, which also wakes for every
        // dispatch guard, so a gate wake counts only when membership flipped.
        let mut authority = Box::pin(self.admission.catalog_authority_changed.notified());
        authority.as_mut().enable();
        let refused = self.admission.membership_refused();
        Box::pin(async move {
            loop {
                let gate = self.admission.changed.notified();
                tokio::pin!(gate);
                gate.as_mut().enable();
                if self.admission.membership_refused() != refused {
                    return;
                }
                tokio::select! {
                    () = &mut authority => return,
                    () = gate => {}
                }
            }
        })
    }
}

/// Build one session's subscription relay, with production watch routes.
/// `offered_features` are the features that our own hello listed.
#[allow(clippy::too_many_arguments)]
pub(super) fn session_subscription_relay(
    shared: &Arc<Shared>,
    peer: &Arc<Peer>,
    negotiated: &NegotiatedSession,
    handle: &SessionHandle,
    admission: &Arc<PeerAdmission>,
    session_generation: u64,
    release_build: &Arc<ReleaseProof>,
    pairing_counter: Option<u64>,
    offered_features: &[String],
) -> Arc<crate::subscription::SubscriptionRelay> {
    let routes = Arc::new(
        crate::subscription::PeerWatchRoutes::new(
            Arc::clone(&shared.dispatch),
            watch_bind_identity(peer, Arc::clone(admission), Arc::clone(release_build)),
        )
        .with_federated_peer(peer.public_key)
        .with_release_proof(release_build)
        .with_pairing_counter(pairing_counter)
        .with_peer_max_body_bytes(negotiated.peer_max_body_bytes)
        .with_presence_marks(
            offered_features
                .iter()
                .any(|feature| feature == fed_core::session::FEATURE_PRESENCE_MARKS_V1),
        )
        .with_presence_words(
            offered_features
                .iter()
                .any(|feature| feature == fed_core::session::FEATURE_PRESENCE_WORDS_V1),
        )
        .with_presence_results(
            offered_features
                .iter()
                .any(|feature| feature == fed_core::session::FEATURE_PRESENCE_RESULT_V1),
        )
        .with_shared_memo(shared.health.serving_subscriptions()),
    );
    crate::subscription::SubscriptionRelay::new(
        subscription_relay_parts(
            shared,
            peer,
            negotiated,
            handle,
            admission,
            session_generation,
            routes,
        ),
        Some(declared_operations::OwnDeclaredOperations::new(
            shared,
            peer.public_key,
            admission,
            session_generation,
            release_build,
        )),
    )
}

#[cfg(test)]
pub(super) fn session_subscription_relay_with_routes(
    shared: &Arc<Shared>,
    peer: &Arc<Peer>,
    negotiated: &NegotiatedSession,
    handle: &SessionHandle,
    admission: &Arc<PeerAdmission>,
    session_generation: u64,
    routes: Arc<dyn crate::subscription::WatchRoutes>,
) -> Arc<crate::subscription::SubscriptionRelay> {
    crate::subscription::SubscriptionRelay::new(
        subscription_relay_parts(
            shared,
            peer,
            negotiated,
            handle,
            admission,
            session_generation,
            routes,
        ),
        None,
    )
}

fn subscription_relay_parts(
    shared: &Arc<Shared>,
    peer: &Arc<Peer>,
    negotiated: &NegotiatedSession,
    handle: &SessionHandle,
    admission: &Arc<PeerAdmission>,
    session_generation: u64,
    routes: Arc<dyn crate::subscription::WatchRoutes>,
) -> crate::subscription::RelayParts {
    crate::subscription::RelayParts {
        peer: Arc::clone(peer),
        incarnation: negotiated.peer_incarnation.clone(),
        peer_max_body_bytes: negotiated.peer_max_body_bytes,
        wire: Arc::new(handle.clone()),
        store: Arc::clone(&shared.store),
        authority: Arc::new(SessionSubscriptionAuthority {
            admission: Arc::clone(admission),
            session_generation,
        }),
        drain: Arc::clone(shared.health.serving_drain()),
        catalog: shared.catalog_tx.subscribe(),
        limits: Arc::clone(shared.health.serving_subscriptions()),
        health: Arc::clone(&shared.health),
        routes,
    }
}

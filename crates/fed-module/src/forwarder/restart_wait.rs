//! Reads of a module that is restarting.
//!
//! A call is pinned to one process of its module, and the daemon lists a
//! restarting module without a process to pin to. A declared change goes out
//! at once all the same, because its ledger row stops it from running twice.
//! A read has no such row. With one, a read could overtake a change that is
//! still on its way, and the ledger refuses a change older than its newest
//! row. So a read waits, in its own dispatch task, until the module has a
//! process again. Authority, exposure and the module's operations can all
//! change meanwhile, so the read is then checked and placed as if it had just
//! arrived.

use super::*;

/// A read parked until its module is back, with what it takes to check it
/// again. Dropping it, as the call's deadline, a cancel or the end of the
/// session does, ends the wait.
pub(super) struct RestartWait<D> {
    forwarder: Forwarder<D>,
    peer: Peer,
    call: InboundCall,
    received_at: tokio::time::Instant,
}

/// A read whose module is back, ready to send.
pub(super) struct ResumedRead {
    pub(super) canonical: CanonicalCall,
    pub(super) prepared: PreparedDispatch,
    /// Held until the module has answered, like the guard of a call that
    /// never waited.
    pub(super) _guard: Option<InboundDispatchGuard>,
}

impl<D: LocalDispatch> RestartWait<D> {
    pub(super) fn new(
        forwarder: &Forwarder<D>,
        peer: &Peer,
        call: InboundCall,
        received_at: tokio::time::Instant,
    ) -> Self {
        Self {
            forwarder: forwarder.for_task(),
            peer: peer.clone(),
            call,
            received_at,
        }
    }

    /// Wait for the module, then check and place the read again. An error is
    /// the refusal to send: nothing reached the module.
    pub(super) async fn resume(
        self,
        mut timings: PeerDispatchTimings,
    ) -> Result<ResumedRead, Box<OutboundCallFrame>> {
        let Self {
            forwarder,
            peer,
            mut call,
            received_at,
        } = self;
        let CheckedCall {
            surface,
            canonical,
            relay_target,
        } = match timings
            .measure(
                PeerDispatchStage::ModuleRestart,
                forwarder.checked_after_restart(&peer, &mut call),
            )
            .await
        {
            Ok(checked) => checked,
            Err(refusal) => {
                return Err(Box::new(
                    forwarder
                        .refuse_with_payload_len(
                            &peer,
                            &call,
                            &refusal.name,
                            refusal.code,
                            &refusal.message,
                            refusal.payload_len,
                            None,
                        )
                        .await,
                ));
            }
        };
        let placed = forwarder
            .place_call(
                &peer,
                &call,
                surface,
                &canonical.name,
                relay_target,
                received_at,
                &mut timings,
            )
            .await;
        let started = match placed {
            Ok(prepared) => forwarder
                .final_start(
                    &peer,
                    surface,
                    &call.module,
                    &canonical.name,
                    &call.authority_snapshot,
                )
                .await
                .map(|guard| (prepared, guard))
                .map_err(|refusal| {
                    forwarder.final_start_refusal(
                        refusal,
                        &call.module,
                        surface,
                        &canonical.name,
                        "authority changed before dispatch",
                    )
                }),
            Err((code, message)) => Err((FinalStartRefusal::plain(code), message)),
        };
        match started {
            Ok((mut prepared, guard)) => {
                prepared.timings = Some(timings);
                Ok(ResumedRead {
                    canonical,
                    prepared,
                    _guard: guard,
                })
            }
            Err((refusal, message)) => Err(Box::new(
                forwarder
                    .refuse_with_payload_len(
                        &peer,
                        &call,
                        &canonical.name,
                        refusal.code,
                        message,
                        None,
                        refusal.reason,
                    )
                    .await,
            )),
        }
    }
}

impl<D: LocalDispatch> Forwarder<D> {
    /// This session's forwarder for a task that outlives the frame it serves.
    fn for_task(&self) -> Self {
        Self {
            dispatch: Arc::clone(&self.dispatch),
            admission: Arc::clone(&self.admission),
            effect_registry: Arc::clone(&self.effect_registry),
            session_owner: self.session_owner,
            store: Arc::clone(&self.store),
            peer_fingerprint: self.peer_fingerprint.clone(),
            execution_budget: Arc::clone(&self.execution_budget),
            ledger_dispatch_max: self.ledger_dispatch_max,
            effects_v1: self.effects_v1,
            quantum_safe: self.quantum_safe,
            peer_max_body_bytes: self.peer_max_body_bytes,
            local_catalog_rx: self.local_catalog_rx.clone(),
            out: self.out.clone(),
            audit_queue: self.audit_queue.clone(),
            shutdown: self.shutdown.clone(),
            authority: self.authority.clone(),
            drain: Arc::clone(&self.drain),
            #[cfg(test)]
            inline_output_wait: Arc::clone(&self.inline_output_wait),
            #[cfg(test)]
            final_start_wait: Arc::clone(&self.final_start_wait),
            #[cfg(test)]
            output_attempt_order: Arc::clone(&self.output_attempt_order),
        }
    }

    /// Check `call` once the catalog no longer lists its module as restarting,
    /// or no longer lists it at all. Never returns before that.
    async fn checked_after_restart(
        &self,
        peer: &Peer,
        call: &mut InboundCall,
    ) -> Result<CheckedCall, PreAdmissionRefusal> {
        let mut catalog = self.local_catalog_rx.clone();
        loop {
            // Marked as seen before the check, so a catalog published during
            // the check wakes the wait below.
            let settled = match catalog.borrow_and_update().as_ref() {
                Some(Ok(catalog)) => !catalog.is_restarting(&call.module),
                _ => false,
            };
            if settled {
                self.refresh_authority(call);
                match self.check_call(peer, call) {
                    Ok(CheckedCall {
                        relay_target: Some(RelayTarget::Restarting),
                        ..
                    }) => {}
                    // An unpinned call needs a ledger row, and this read was
                    // admitted without one.
                    Ok(CheckedCall {
                        relay_target: Some(RelayTarget::Unpinned),
                        canonical,
                        ..
                    }) => {
                        return Err(PreAdmissionRefusal::new(
                            &canonical.name,
                            FED_TARGET_UNAVAILABLE,
                            TARGET_UNAVAILABLE_MESSAGE,
                        ))
                    }
                    checked => return checked,
                }
            }
            if catalog.changed().await.is_err() {
                // The catalog's sender is gone only when the process is
                // stopping; the session's end answers the call.
                std::future::pending::<()>().await;
            }
        }
    }

    /// Give `call` the peer's current authority, keeping its session.
    pub(super) fn refresh_authority(&self, call: &mut InboundCall) {
        if let Some(authority) = &self.authority {
            call.authority_snapshot = DispatchAuthoritySnapshot {
                session_generation: call.authority_snapshot.session_generation,
                ..authority.authority_snapshot()
            };
        }
    }

    /// Choose the scope a checked call runs under and hold what keeps it valid
    /// until the call ends. An error is a refusal of a call that never ran.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn place_call(
        &self,
        peer: &Peer,
        call: &InboundCall,
        surface: CallSurfaceKind,
        name: &str,
        relay_target: Option<RelayTarget>,
        received_at: tokio::time::Instant,
        timings: &mut PeerDispatchTimings,
    ) -> Result<PreparedDispatch, (&'static str, &'static str)> {
        let scope_guard = match &self.authority {
            Some(authority) => Some(Arc::new(
                authority
                    .begin_scope_dispatch()
                    .ok_or(("fed_busy", "scope rename is pending"))?,
            )),
            None => None,
        };
        // Calls with no attribution retain peer-level admission and the SDK's route
        // window. Claim placement must not change the ledger's quota decision.
        let mut prepared = if call.on_behalf_of.is_none() && call.origin.is_none() {
            PreparedDispatch::default()
        } else {
            timings
                .measure(
                    PeerDispatchStage::ClaimPlacement,
                    tokio::time::timeout_at(
                        (received_at + Duration::from_millis(call.deadline_ms))
                            .min(tokio::time::Instant::now() + CLAIM_PLACEMENT_BUDGET),
                        self.dispatch.prepare_claim(
                            &call.module,
                            surface,
                            call.on_behalf_of.as_ref(),
                            call.origin.as_ref(),
                            peer.max_in_flight.min(64) as usize,
                            self.module_window(&call.module, surface),
                            relay_target.as_ref().and_then(RelayTarget::pin),
                        ),
                    ),
                )
                .await
                .unwrap_or(Err("fed_busy"))
                .map_err(|code| (code, "claim placement unavailable"))?
        };
        prepared._scope_guard = scope_guard;
        prepared.relay_target = relay_target;
        prepared.declaration_fence = call
            .authority_snapshot
            .declaration_only_fence(peer, &call.module, surface, name)
            .cloned();
        Ok(prepared)
    }

    /// How many calls the module's manifest says it takes at once.
    fn module_window(&self, module: &str, surface: CallSurfaceKind) -> usize {
        self.local_catalog_rx
            .borrow()
            .as_ref()
            .and_then(|catalog| catalog.as_ref().ok())
            .and_then(|catalog| {
                catalog
                    .modules
                    .iter()
                    .find(|entry| entry.module_id == module)
            })
            .map(|module| {
                if surface == CallSurfaceKind::Management {
                    module.management_concurrency
                } else {
                    module
                        .concurrency
                        .unwrap_or(fed_core::catalog::WireConcurrency::Serial)
                }
            })
            .map_or(1, |concurrency| match concurrency {
                fed_core::catalog::WireConcurrency::Serial => 1,
                fed_core::catalog::WireConcurrency::ModuleManaged => 32,
                fed_core::catalog::WireConcurrency::StatelessParallel => 1024,
            })
    }
}

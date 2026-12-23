//! Share connections never install an ordinary session or enter its recovery path.

use super::*;
use crate::forwarder::{LocalDispatch, SurfaceDispatch, FED_NOT_READY};
use crate::store::{AuditEvent, ShareAdmit, ShareReply, ShareRequest};
use fed_core::share::*;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

pub(super) struct ShareSlot {
    session: StdMutex<Option<watch::Sender<&'static str>>>,
    credits: Arc<Semaphore>,
}

impl Default for ShareSlot {
    fn default() -> Self {
        Self {
            session: StdMutex::new(None),
            credits: Arc::new(Semaphore::new(SHARE_PEER_BYTES_MAX)),
        }
    }
}

impl ShareSlot {
    #[cfg(test)]
    pub(super) fn credit_pool(&self) -> Arc<Semaphore> {
        Arc::clone(&self.credits)
    }

    fn replace(&self) -> watch::Receiver<&'static str> {
        let (tx, rx) = watch::channel("");
        if let Some(previous) = self
            .session
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .replace(tx)
        {
            let _ = previous.send(BYE_SHARE_REPLACED);
        }
        rx
    }

    pub(super) fn close(&self, reason: &'static str) {
        if let Some(previous) = self
            .session
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = previous.send(reason);
        }
    }
}

pub fn spawn_share_maintenance(shared: Arc<Shared>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(maintenance(shared))
}

pub(super) async fn maintenance(shared: Arc<Shared>) {
    let mut interval = tokio::time::interval(SHARE_SWEEP_RETRY);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            () = shared.shutdown.cancelled() => return,
            _ = interval.tick() => {}
            () = shared.store.share_prune_requested() => {}
        }
        loop {
            let store = Arc::clone(&shared.store);
            // Dropping the wait cannot stop a blocking SQLite transaction.
            // Keep it attached to the task that serve mode joins on shutdown.
            let batch = run_blocking("share maintenance", move || {
                if !store.share_ready() {
                    store.share_boot_sweep()?;
                }
                store.share_prune_batch(unix_now_ms())
            })
            .await;
            if !matches!(batch, Ok(Ok(batch)) if batch.needs_another_batch()) {
                break;
            }
            // Release the write connection between batches so retention does
            // not monopolize it while a backlog is being drained.
            tokio::select! {
                biased;
                () = shared.shutdown.cancelled() => return,
                () = tokio::time::sleep(Duration::from_millis(1)) => {}
            }
        }
    }
}

impl PeerAdmission {
    fn share_transport_supported_locked(state: &PeerAdmissionState) -> bool {
        !state.org_transport_gate.required()
            && !matches!(
                state.roster_entry.as_ref().map(|entry| &entry.provenance),
                Some(Provenance::OrgGrant(_))
            )
    }

    fn share_transport_supported(&self) -> bool {
        Self::share_transport_supported_locked(&self.lock_state())
    }

    /// Unlike ordinary dispatch, this fence has no dependency on the app's session generation.
    pub(super) fn share_authorize(
        &self,
        peer: &Peer,
        module: &str,
        method: &str,
        expected: Option<&(DispatchAuthoritySnapshot, u64)>,
    ) -> Result<(DispatchAuthoritySnapshot, u64), &'static str> {
        let _barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let mut state = self.lock_state();
        // If the device's choices become unavailable, an otherwise authorized
        // call should retry even though the capability generation changed.
        let pending = Self::device_access_pending_locked(&state);
        let operation =
            crate::device_access::Operation::for_call(CallSurfaceKind::Management, module, method);
        if !Self::share_transport_supported_locked(&state)
            || !local.allows_new
            || !self.new_session_allowed_locked(&state, unix_now_ms())
            || !Self::effective_verified_locked(&state)
            || expected.is_some_and(|(snapshot, share_generation)| {
                state.authority_generation != snapshot.authority_generation
                    || (!pending && !Self::grant_unchanged_locked(&state, snapshot, &operation))
                    || local.generation != snapshot.local_membership_generation
                    || state.share_generation != *share_generation
            })
        {
            return Err("fed_not_exposed");
        }
        if fed_core::profile::CONSUMED_SERVICES.contains(&module)
            && (fed_core::profile::PHONE_VAULT_OPERATIONS.contains(&method)
                || state
                    .roster_entry
                    .as_ref()
                    .and_then(|entry| entry.device_class)
                    != Some(DeviceClass::Computer))
        {
            return Err("fed_not_exposed");
        }
        if !peer.configured_module(
            module,
            &state.static_expose,
            state.org_grant_exposure.as_deref(),
        ) {
            return Err("fed_unknown_module");
        }
        if crate::forwarder::NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&method)
            || crate::remote_pairing_batch::offer_operation(
                module,
                CallSurfaceKind::Management,
                method,
            )
            || !state.share_operations.iter().any(|entry| {
                matches!(entry,
                ExposeEntry::Operation { module: m, operation: op } if m == module && op == method)
            })
            || !peer.exposes_operation(
                module,
                method,
                true,
                &state.static_expose,
                state.org_grant_exposure.as_deref(),
            )
        {
            return Err("fed_not_exposed");
        }
        if pending {
            return Err(FED_NOT_READY);
        }
        // Share connections do not verify that a phone runs a release build.
        // Apply choices to the profile allowlist without granting declarations.
        let device_enabled = Self::device_enabled_locked(&mut state, ProofLevel::None);
        if device_enabled
            .as_ref()
            .is_some_and(|enabled| !enabled.contains(&operation))
        {
            return Err("fed_not_exposed");
        }
        let share_generation = state.share_generation;
        let capability_generation = state.capability_generation;
        let grant_lease = state
            .grant_history
            .lease(capability_generation, ProofLevel::None);
        // Build the captured generations under this same lock, not a later snapshot.
        let snapshot = DispatchAuthoritySnapshot {
            device_class: state
                .roster_entry
                .as_ref()
                .and_then(|entry| entry.device_class),
            effective_verified: true,
            org_grant_exposure: state.org_grant_exposure.clone(),
            static_expose: Arc::clone(&state.static_expose),
            exposure_indeterminate: false,
            session_generation: 0,
            authority_generation: state.authority_generation,
            capability_generation,
            local_membership_generation: local.generation,
            exposure_provenance: state.exposure_provenance,
            exposure_generation: state.exposure_generation,
            // Share connections do not use named sharing switches.
            unavailable_modules: Default::default(),
            restart_offers: None,
            declared_grants: None,
            device_access_pending: false,
            device_enabled,
            grant_lease: Some(grant_lease),
        };
        Ok((snapshot, share_generation))
    }
}

pub(super) async fn prepare(
    context: &SessionPreparation,
    mut raw: RawConnection,
    negotiated: NegotiatedSession,
    ours: HelloParams,
) {
    let refusal = if raw.carrier == CarrierKind::RelayWs {
        Some(BYE_SHARE_UNSUPPORTED_TRANSPORT)
    } else if !context.shared.store.share_ready()
        || !ours
            .features
            .iter()
            .any(|feature| feature == fed_core::session::FEATURE_SHARE_V1)
        || !context.admission.new_session_allowed()
        || !context.admission.share_transport_supported()
        || context.shared.health.serving_drain().is_draining()
    {
        Some(BYE_SHARE_UNAVAILABLE)
    } else {
        None
    };
    if let Some(code) = refusal {
        let _ = send_bye_bounded(&mut raw.stream, &mut raw.noise, code, code).await;
        return;
    }
    let replaced = context.share_slot.replace();
    let remote = raw.remote_endpoint;
    let v2 = fed_core::session::share_v2_negotiated(&ours.features, &negotiated.peer_features);
    let (driver, handle, events) =
        SessionDriver::new(raw.stream, raw.noise, negotiated, ours.clone());
    let driver = driver
        .serving_shares()
        .with_share_credits(Arc::clone(&context.share_slot.credits));
    let shared = Arc::clone(&context.shared);
    let peer = Arc::clone(&context.peer);
    let admission = Arc::clone(&context.admission);
    let budget = Arc::clone(&context.execution_budget);
    tokio::spawn(async move {
        let wire = tokio::spawn(driver.run());
        if handle
            .send(OutboundFrame {
                header_json: share_ready_header(),
                body: Vec::new(),
            })
            .await
            .is_ok()
        {
            serve(
                shared,
                peer,
                admission,
                budget,
                v2,
                ours.ledger_epoch,
                handle.clone(),
                events,
                replaced,
                remote,
            )
            .await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), handle.bye(SHUTDOWN_BYE)).await;
        let mut wire = wire;
        if tokio::time::timeout(Duration::from_secs(5), &mut wire)
            .await
            .is_err()
        {
            handle.fence();
            let _ = wire.await;
        }
    });
}

#[allow(clippy::too_many_arguments)] // Keep session-owned resources explicit at the task handoff.
async fn serve(
    shared: Arc<Shared>,
    peer: Arc<Peer>,
    admission: Arc<PeerAdmission>,
    budget: Arc<ExecutionBudget>,
    v2: bool,
    epoch: String,
    handle: SessionHandle,
    events: mpsc::Receiver<SessionEvent>,
    replaced: watch::Receiver<&'static str>,
    remote: RemoteEndpoint,
) {
    // The open line mirrors the ordinary session's hello line: the same peer
    // facts the ordinary path prints that exist here, plus the negotiated
    // share version and the per-session call budget that version carries.
    // Call bodies and payloads never reach a log line, only these handshake
    // facts. The close line below is the matching end record, so a slow
    // share can be traced to one session with a known lifetime and call
    // count. Every `serve_until_close` exit reports exactly one end reason.
    let budget_calls = if v2 {
        SHARE_V2_CALLS_MAX
    } else {
        SHARE_CALLS_MAX
    };
    tracing::info!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
        name = %fed_core::pairing::display_safe(&peer.name),
        share_version = if v2 { 2_u64 } else { 1 }, address = %remote, call_budget = budget_calls,
        "opened a share session with a peer");
    let started = Instant::now();
    let mut served: u64 = 0;
    let reason = serve_until_close(
        shared,
        Arc::clone(&peer),
        admission,
        budget,
        epoch,
        handle,
        events,
        replaced,
        &mut served,
    )
    .await;
    tracing::info!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
        name = %fed_core::pairing::display_safe(&peer.name),
        elapsed_ms = started.elapsed().as_millis(), served_count = served, detail = %reason,
        "share session with a peer closed");
}

/// Run a share session until it ends. Every exit returns the reason built
/// from what the code knows there: the bye the peer sent, the transport
/// error, the budget or lifetime that ran out, a replacement, the shutdown
/// signal, or the revocation that fenced the peer. Nothing is invented: an
/// exit that only knows a code or an error reports that code or error.
#[allow(clippy::too_many_arguments)] // Keep session-owned resources explicit at the task handoff.
async fn serve_until_close(
    shared: Arc<Shared>,
    peer: Arc<Peer>,
    admission: Arc<PeerAdmission>,
    budget: Arc<ExecutionBudget>,
    epoch: String,
    handle: SessionHandle,
    mut events: mpsc::Receiver<SessionEvent>,
    mut replaced: watch::Receiver<&'static str>,
    served: &mut u64,
) -> String {
    let mut pending: Option<tokio::task::JoinHandle<Result<ShareReply, ()>>> = None;
    let mut pending_id = String::new();
    let membership = admission.membership_token();
    let tombstone = admission.tombstone_token();
    let mut epoch_tick = tokio::time::interval(Duration::from_secs(1));
    let mut epoch_check: Option<tokio_util::task::AbortOnDropHandle<Result<(), String>>> = None;
    loop {
        tokio::select! {
            biased;
            () = shared.shutdown.cancelled() => { let _ = handle.bye(SHUTDOWN_BYE).await; return "shutdown".to_string(); }
            _ = replaced.changed() => {
                let code = *replaced.borrow();
                let code = if code.is_empty() { SHUTDOWN_BYE } else { code };
                let _ = handle.bye(code).await;
                return if code == BYE_SHARE_REPLACED {
                    format!("replaced by a newer share session ({code})")
                } else if code == SHUTDOWN_BYE {
                    "shutdown".to_string()
                } else {
                    format!("revoked ({code})")
                };
            }
            () = tombstone.cancelled() => { let _ = handle.bye(RECIPIENT_TOMBSTONED_BYE).await; return format!("revoked ({RECIPIENT_TOMBSTONED_BYE})"); }
            () = membership.cancelled() => {
                let code = if admission.hard_fenced() { RECIPIENT_TOMBSTONED_BYE }
                    else if admission.local_membership.gate().hard_fenced { SENDER_MEMBERSHIP_FENCED_BYE }
                    else { FED_SUSPENDED_BYE };
                let _ = handle.bye(code).await;
                return format!("revoked ({code})");
            }
            result = async { pending.as_mut().unwrap().await }, if pending.is_some() => {
                pending = None;
                let reply = match result {
                    Ok(Ok(reply)) => reply,
                    Err(join) => return format!("share call task failed: {join}"),
                    Ok(Err(())) => return format!("share admission failed for {pending_id}"),
                };
                let Ok(header_json) = share_result_header(&pending_id, reply.kind, reply.never_ran) else { return "share result encoding failed".to_string(); };
                if let Err(error) = handle.send(OutboundFrame { header_json, body: reply.body }).await {
                    return format!("share reply send failed: {error}");
                }
                *served += 1;
            }
            event = events.recv() => match event {
                Some(SessionEvent::ShareFrame { frame, ownership }) => {
                    let FedHeader::ShareCall { share_id, module, framed } = frame.header else { return "unexpected frame on share session".to_string(); };
                    if pending.is_some() { let _ = handle.bye("fed_protocol_violation").await; return "protocol violation (overlapping share call)".to_string(); }
                    pending_id = share_id.clone();
                    let shared = Arc::clone(&shared);
                    let peer = Arc::clone(&peer);
                    let admission = Arc::clone(&admission);
                    let budget = Arc::clone(&budget);
                    let epoch = epoch.clone();
                    pending = Some(tokio::spawn(async move {
                        let _ownership = ownership;
                        call(
                        Arc::clone(&shared), Arc::clone(&peer), Arc::clone(&admission), Arc::clone(&budget),
                        epoch.clone(), share_id, module, frame.body, framed,
                    ).await }));
                }
                Some(SessionEvent::Closed(reason)) => {
                    return match reason {
                        CloseReason::PeerBye { code } => format!("peer closed ({code})"),
                        CloseReason::LocalBye { code } if code == BYE_SHARE_EXPIRED => format!("lifetime exhausted ({code})"),
                        CloseReason::Transport { what } => format!("transport error: {what}"),
                        CloseReason::TransportClosed { code } => format!("transport closed ({code:?})"),
                        // The session driver (fed_core::session) closes with this exact
                        // violation when a share declaration exceeds the
                        // per-session call or byte budget (or overlaps the
                        // in-flight call). Any other driver verdict keeps its
                        // debug rendering, like the ordinary close line.
                        CloseReason::Violation { what } if what == "share declaration exceeds session budget or overlaps a call" => {
                            format!("budget exhausted ({what})")
                        }
                        other => format!("closed: {other:?}"),
                    };
                }
                None => return "event channel closed".to_string(),
                _ => {}
            },
            result = async { epoch_check.as_mut().unwrap().await }, if epoch_check.is_some() => {
                epoch_check = None;
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(reason)) => return reason,
                    Err(join) => return format!("epoch check task failed: {join}"),
                }
            }
            _ = epoch_tick.tick(), if epoch_check.is_none() => {
                let store = Arc::clone(&shared.store);
                let expected = epoch.clone();
                // The store connection can be held by a writer. Keep polling
                // the session while waiting for the read or its timeout.
                epoch_check = Some(tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                    let valid = tokio::time::timeout(
                        SHARE_STORE_BOUND,
                        run_blocking("share epoch check", move || store.share_epoch_matches(&expected)),
                    ).await;
                    match valid {
                        Ok(Ok(Ok(true))) => Ok(()),
                        Ok(Ok(Ok(false))) => Err("revoked (ledger epoch changed)".to_string()),
                        other => Err(format!("epoch check failed: {other:?}")),
                    }
                })));
            }
        }
    }
}

fn request_digest(module: &str, body: &[u8]) -> Vec<u8> {
    let mut hash = Sha256::new();
    hash.update((module.len() as u64).to_be_bytes());
    hash.update(module.as_bytes());
    hash.update((body.len() as u64).to_be_bytes());
    hash.update(body);
    hash.finalize().to_vec()
}

#[allow(clippy::too_many_arguments)] // The owner task captures both peer authority and the immutable request.
async fn call(
    shared: Arc<Shared>,
    peer: Arc<Peer>,
    admission: Arc<PeerAdmission>,
    budget: Arc<ExecutionBudget>,
    epoch: String,
    id: String,
    module: String,
    body: Vec<u8>,
    framed: bool,
) -> Result<ShareReply, ()> {
    let canonical = match if framed {
        crate::forwarder::canonicalize_framed_management_body(&body)
    } else {
        crate::forwarder::ManagementSurface.canonicalize(&body)
    } {
        Ok(canonical) => canonical,
        Err(_) => {
            let reply = ShareReply::error(ERR_BAD_CALL, false);
            let event = audit(
                &peer.public_key.fingerprint(),
                &id,
                0,
                &module,
                "",
                "refused",
                Some(&reply),
                0,
            );
            append_refusal_audit(Arc::clone(&shared.store), &peer, event, ERR_BAD_CALL).await;
            return Ok(reply);
        }
    };
    drop(body);
    let payload_len = canonical.payload_len;
    let method = canonical.name;
    // A share call runs on its own route, apart from the app session's: the
    // suffix keeps their SDK managed-route keys distinct, and the share bind
    // never stamps a release claim (see `share_bind_identity`).
    // The vault's device-class rule is checked by `share_authorize`, after the
    // record lookup. A check here, before the lookup, would answer a replay of
    // an id that already ran with `never_ran: true` (fed-wire §8.10 sets it
    // only for no row or a `not_run` row).
    let identity = share_bind_identity(&peer, Arc::clone(&admission));
    let digest = request_digest(&module, &canonical.bytes);
    let peer_fp = peer.public_key.fingerprint();
    let store = Arc::clone(&shared.store);
    let admitted = {
        let store = Arc::clone(&store);
        let peer_fp = peer_fp.clone();
        let id = id.clone();
        let module = module.clone();
        let method = method.clone();
        let epoch = epoch.clone();
        let peer = Arc::clone(&peer);
        let admission = Arc::clone(&admission);
        let drain = Arc::clone(shared.health.serving_drain());
        let shutdown = shared.shutdown.clone();
        let federated_scopes = shared.dispatch.federated_scopes.get().is_some();
        let payload_catalog = match &*shared.catalog_tx.borrow() {
            Some(Ok(catalog)) => Some(Arc::clone(catalog)),
            _ => None,
        };
        let deadline = std::time::Instant::now() + SHARE_STORE_BOUND;
        tokio::time::timeout(
            SHARE_STORE_BOUND,
            run_blocking("share admission", move || {
                let pre_authorized = admission.share_authorize(&peer, &module, &method, None);
                store.share_admit(
                    ShareRequest {
                        peer: &peer_fp,
                        id: &id,
                        digest: &digest,
                        epoch: &epoch,
                        now_ms: unix_now_ms(),
                        deadline,
                        module: &module,
                        method: &method,
                    },
                    || {
                        let authority = pre_authorized?;
                        if let Some(len) = payload_len {
                            let catalog =
                                payload_catalog.as_ref().ok_or("fed_payload_not_accepted")?;
                            let max = catalog
                                .modules
                                .iter()
                                .find(|m| m.module_id == module)
                                .and_then(|m| m.payload_max_bytes(&method))
                                .ok_or("fed_payload_not_accepted")?;
                            if len as u64 > max {
                                return Err("fed_payload_too_large");
                            }
                        }
                        let gauge = drain.hold_ledgered();
                        if drain.is_draining() || shutdown.is_cancelled() {
                            return Err("fed_busy");
                        }
                        let permit = budget.try_acquire_share().ok_or("fed_busy")?;
                        let scope_dispatch = if federated_scopes {
                            Some(admission.begin_scope_dispatch().ok_or("fed_busy")?)
                        } else {
                            None
                        };
                        Ok((permit, gauge, authority, scope_dispatch))
                    },
                )
            }),
        )
        .await
    };
    let admitted = match admitted {
        Ok(Ok(Ok(value))) => value,
        _ => return Err(()),
    };
    let (owner, attempt, _permit, _gauge, authority, _scope_dispatch, committed_at) = match admitted
    {
        ShareAdmit::Reply(reply) => {
            if reply.kind == ShareResultKind::Error {
                let body = serde_json::from_slice::<serde_json::Value>(&reply.body).ok();
                if let Some(code) = body
                    .as_ref()
                    .and_then(|body| body["code"].as_str())
                    .filter(|code| code.starts_with("fed_") && *code != ERR_SHARE_OUTCOME_WITHHELD)
                {
                    let event = audit(
                        &peer_fp,
                        &id,
                        0,
                        &module,
                        &method,
                        "refused",
                        Some(&reply),
                        0,
                    );
                    append_refusal_audit(store, &peer, event, code).await;
                }
            }
            return Ok(reply);
        }
        ShareAdmit::Run {
            owner,
            attempt,
            resources: (permit, gauge, authority, scope_dispatch),
            committed_at,
        } => (
            owner,
            attempt,
            permit,
            gauge,
            authority,
            scope_dispatch,
            committed_at,
        ),
    };
    let dispatch = Arc::new(
        PeerDispatch::with_identity_provider(Arc::clone(&shared.dispatch), identity)
            .with_federated_peer(peer.public_key),
    );
    let effect = fed_core::frame::EffectRef {
        incarnation: id.clone(),
        seq: attempt,
    };
    // Admission records a blocking-store timestamp. Start the async timer
    // with only the dispatch budget that remains since that commit.
    let remaining = SHARE_DISPATCH_BOUND.saturating_sub(committed_at.elapsed());
    let deadline = Instant::now() + remaining;
    #[cfg(test)]
    admission.wait_before_final_start().await;
    let (state, reply) = if shared.shutdown.is_cancelled()
        || shared.health.serving_drain().is_draining()
    {
        ("not_run", ShareReply::error("fed_busy", true))
    } else if let Err(code) = admission.share_authorize(&peer, &module, &method, Some(&authority)) {
        let code = if code == FED_NOT_READY {
            code
        } else {
            "fed_not_exposed"
        };
        ("not_run", ShareReply::error(code, true))
    } else {
        let future = dispatch.call(
            &effect,
            &module,
            CallSurfaceKind::Management,
            canonical.bytes,
            framed,
        );
        tokio::pin!(future);
        let outcome = tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => {
                dispatch.cancel(&effect).await;
                None
            }
            result = &mut future => Some(result),
        };
        match outcome {
            Some(crate::forwarder::DispatchOutcome::NotExposed) => {
                // This is the final authority fence, before any byte is sent, so it proves definitive non-dispatch.
                ("not_run", ShareReply::error("fed_not_exposed", true))
            }
            // Share result frames have no binary marker (fed-wire
            // §8.10), so a module's binary flag does not travel on a share
            // reply. The shareable operations reply with JSON.
            Some(crate::forwarder::DispatchOutcome::Response { body, .. }) => {
                ("recorded", cap_outcome(ShareResultKind::Response, body))
            }
            Some(crate::forwarder::DispatchOutcome::ModuleError(body)) => (
                "recorded",
                cap_outcome(
                    ShareResultKind::Error,
                    crate::forwarder::relayed_module_error_body(body),
                ),
            ),
            // Only `NotDispatched` carries the SDK's whole-call proof that
            // no attempt reached the module (fed-wire §8.8, r6.11).
            // `Unavailable` and `Internal` carry no such proof, so they
            // fall through to ambiguous below.
            Some(crate::forwarder::DispatchOutcome::NotDispatched(..)) => {
                ("not_run", ShareReply::error("fed_target_unavailable", true))
            }
            _ => (
                "ambiguous",
                ShareReply::error(ERR_DISPATCH_AMBIGUOUS, false),
            ),
        }
    };
    let duration = committed_at.elapsed().as_millis() as u64;
    let event = audit(
        &peer_fp,
        &id,
        attempt,
        &module,
        &method,
        "settled",
        Some(&reply),
        duration,
    );
    if finish(
        Arc::clone(&store),
        &peer_fp,
        &id,
        &owner.id,
        &epoch,
        state,
        Some(reply.clone()),
        Some(event),
    )
    .await
    .is_err()
    {
        let _ = finish(
            store,
            &peer_fp,
            &id,
            &owner.id,
            &epoch,
            "ambiguous",
            None,
            None,
        )
        .await;
        return Ok(ShareReply::error(ERR_DISPATCH_AMBIGUOUS, false));
    }
    Ok(reply)
}

fn cap_outcome(kind: ShareResultKind, body: Vec<u8>) -> ShareReply {
    if body.len() > SHARE_RESULT_BODY_MAX {
        ShareReply::error(ERR_SHARE_OUTCOME_WITHHELD, false)
    } else {
        ShareReply {
            kind,
            body,
            never_ran: false,
        }
    }
}

pub(super) async fn append_refusal_audit(
    store: Arc<FedStore>,
    peer: &Peer,
    mut event: AuditEvent,
    code: &str,
) {
    tracing::info!(target: "runtime", peer_id = %event.peer_fingerprint,
        name = %fed_core::pairing::display_safe(&peer.name), module_name = %event.module,
        operation = %event.tool, code,
        "refused a share call from a peer");
    event.detail = Some(AuditEvent::refusal_detail(code, None));
    // A refusal is answered whether or not its row was written, but a row the
    // store refused or did not write in time is a gap in the audit log, so
    // say so. A panic or cancellation is already logged by `run_blocking`.
    match tokio::time::timeout(
        SHARE_STORE_BOUND,
        run_blocking("share refusal audit", move || store.append_audit(&event)),
    )
    .await
    {
        Ok(Ok(Ok(()))) | Ok(Err(_)) => {}
        Ok(Ok(Err(error))) => {
            tracing::error!(target: "runtime", %error, "share refusal audit append failed")
        }
        Err(_) => tracing::error!(target: "runtime", timeout_ms = SHARE_STORE_BOUND.as_millis(),
            "share refusal audit append did not finish in time; the refusal was answered before its audit row was written"),
    }
}

#[allow(clippy::too_many_arguments)] // Mirror the audit identity, operation and outcome fields.
fn audit(
    peer: &str,
    id: &str,
    attempt: u64,
    module: &str,
    method: &str,
    decision: &str,
    reply: Option<&ShareReply>,
    duration_ms: u64,
) -> AuditEvent {
    AuditEvent {
        ts_unix_ms: unix_now_ms(),
        peer_fingerprint: peer.into(),
        incarnation: id.into(),
        seq: attempt,
        module: module.into(),
        tool: method.into(),
        decision: decision.into(),
        outcome: reply.map(|reply| reply.kind.as_str().into()),
        duration_ms: Some(duration_ms),
        detail: None,
    }
}

#[allow(clippy::too_many_arguments)] // Keep the conditional write key separate from its new outcome.
async fn finish(
    store: Arc<FedStore>,
    peer: &str,
    id: &str,
    owner: &str,
    epoch: &str,
    state: &'static str,
    reply: Option<ShareReply>,
    audit: Option<AuditEvent>,
) -> Result<(), ()> {
    let (peer, id, owner, epoch) = (
        peer.to_string(),
        id.to_string(),
        owner.to_string(),
        epoch.to_string(),
    );
    let deadline = std::time::Instant::now() + SHARE_STORE_BOUND;
    match tokio::time::timeout(
        SHARE_STORE_BOUND,
        run_blocking("share outcome commit", move || {
            store.share_finish(
                &peer,
                &id,
                &owner,
                &epoch,
                state,
                reply.as_ref(),
                unix_now_ms(),
                deadline,
                audit.as_ref(),
            )
        }),
    )
    .await
    {
        Ok(Ok(Ok(()))) => Ok(()),
        _ => Err(()),
    }
}

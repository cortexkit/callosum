use super::*;
use fed_core::causes::{self, CallSource};

pub(super) struct SharedProviderHandler(pub Arc<ReexportHandler>);

#[async_trait::async_trait]
impl subc_client_rs::ModuleHandler for SharedProviderHandler {
    async fn handle(
        &self,
        ctx: subc_client_rs::RequestCtx,
        body: Vec<u8>,
    ) -> subc_client_rs::HandlerOutcome {
        subc_client_rs::ModuleHandler::handle(self.0.as_ref(), ctx, body).await
    }
    async fn on_bind(
        &self,
        request: &subc_client_rs::RouteBindRequest,
    ) -> subc_client_rs::BindDecision {
        subc_client_rs::ModuleHandler::on_bind(self.0.as_ref(), request).await
    }
    async fn on_bound(&self, handle: &subc_client_rs::RouteHandle) {
        subc_client_rs::ModuleHandler::on_bound(self.0.as_ref(), handle).await;
    }
    async fn on_route_gone(&self, handle: &subc_client_rs::RouteHandle) {
        subc_client_rs::ModuleHandler::on_route_gone(self.0.as_ref(), handle).await;
    }
}

impl<'de> DeserializeSeed<'de> for OriginCallMetadataSeed<'_> {
    type Value = OriginCallMetadata;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(OriginCallMetadataVisitor {
            name_field: self.name_field,
        })
    }
}

impl<'de> Visitor<'de> for OriginCallMetadataVisitor<'_> {
    type Value = OriginCallMetadata;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JSON object containing outbound call metadata")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut metadata = OriginCallMetadata::default();
        while let Some(is_name_field) = map.next_key_seed(OriginCallFieldSeed {
            name_field: self.name_field,
        })? {
            if is_name_field {
                metadata.call_name = map.next_value_seed(OriginCallNameSeed)?;
                #[cfg(test)]
                {
                    metadata.owned_name_bytes = metadata.call_name.as_ref().map_or(0, String::len);
                }
            } else {
                map.next_value::<IgnoredAny>()?;
                #[cfg(test)]
                {
                    metadata.ignored_top_level_values += 1;
                }
            }
        }
        Ok(metadata)
    }
}

impl<'de> DeserializeSeed<'de> for OriginCallFieldSeed<'_> {
    type Value = bool;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_identifier(OriginCallFieldVisitor {
            name_field: self.name_field,
        })
    }
}

impl Visitor<'_> for OriginCallFieldVisitor<'_> {
    type Value = bool;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JSON object member name")
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(value == self.name_field)
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(value == self.name_field)
    }
}

impl<'de> DeserializeSeed<'de> for OriginCallNameSeed {
    type Value = Option<String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(OriginCallNameVisitor)
    }
}

impl<'de> Visitor<'de> for OriginCallNameVisitor {
    type Value = Option<String>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Some(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(Some(value))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while sequence.next_element::<IgnoredAny>()?.is_some() {}
        Ok(None)
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(None)
    }
}

pub(super) fn parse_origin_call_metadata(body: &[u8], name_field: &str) -> OriginCallMetadata {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let parsed = OriginCallMetadataSeed { name_field }
        .deserialize(&mut deserializer)
        .and_then(|metadata| {
            deserializer.end()?;
            Ok(metadata)
        });
    parsed.unwrap_or_default()
}

impl ProviderCallEffects {
    fn lost_effect(&self) -> Option<&EffectRef> {
        self.ledgered.get().or_else(|| {
            self.pure
                .get()
                .and_then(|(effect, written_on)| written_on.get().map(|_| effect))
        })
    }
}

struct ClaimBindGuard<'a> {
    handler: &'a ReexportHandler,
    handle: subc_client_rs::RouteHandle,
    generation: u64,
}

impl Drop for ClaimBindGuard<'_> {
    fn drop(&mut self) {
        match crate::lock_poison::lock_or_refuse(&self.handler.route_claims) {
            Ok(mut claims) => claims.reject(self.handle, self.generation),
            Err(_) => {
                tracing::error!(target: "runtime", "route claim attribution lock poisoned; skipping bind release");
            }
        }
    }
}

impl ReexportHandler {
    fn connection_deadline_ms(&self) -> u64 {
        self.session
            .limits()
            .map_or(self.deadline_ms, |limits| limits.default_deadline_ms)
    }

    fn reject_claim_bind(
        &self,
        handle: subc_client_rs::RouteHandle,
        generation: u64,
        code: &str,
        message: impl Into<String>,
    ) -> subc_client_rs::BindDecision {
        match crate::lock_poison::lock_or_refuse(&self.route_claims) {
            Ok(mut claims) => claims.reject(handle, generation),
            Err(_) => {
                tracing::error!(target: "runtime", "route claim attribution lock poisoned; refusing bind");
                return subc_client_rs::BindDecision::reject(
                    "fed_claim_unsupported",
                    "route scope attribution is unavailable",
                );
            }
        }
        subc_client_rs::BindDecision::reject(code, message)
    }
    #[cfg(test)]
    pub(super) fn route_claim_count(&self) -> usize {
        crate::lock_poison::lock_or_refuse(&self.route_claims)
            .map(|claims| claims.entries.len())
            .expect("test route claim attribution lock poisoned")
    }
    pub(super) fn bind_attested_surface(
        &self,
        handle: subc_client_rs::RouteHandle,
        target: &subc_protocol::RouteTarget,
        principal: Option<&subc_protocol::Principal>,
    ) -> Result<(), (&'static str, &'static str)> {
        let mut callers = match crate::lock_poison::lock_or_refuse(&self.vault_callers) {
            Ok(callers) => callers,
            Err(_) => {
                tracing::error!(target: "runtime", "vault caller authorization lock poisoned; refusing bind");
                return Err((
                    "fed_not_authorized",
                    "vault re-exports require reserved:claustrum",
                ));
            }
        };
        callers.remove(&handle);
        if self.remote_module == crate::subc::VAULT_MODULE_ID
            && !matches!(principal, Some(subc_protocol::Principal::Reserved { module_id }) if module_id == "claustrum")
        {
            return Err((
                "fed_not_authorized",
                "vault re-exports require reserved:claustrum",
            ));
        }
        self.bind_surface(handle.channel, target)
            .map_err(|message| ("fed_bad_route", message))?;
        callers.insert(handle);
        Ok(())
    }

    #[cfg(test)]
    pub(super) async fn handle_attested_request(
        &self,
        handle: subc_client_rs::RouteHandle,
        cancellation: CancellationToken,
        body: Vec<u8>,
    ) -> subc_client_rs::HandlerOutcome {
        self.handle_attested_request_emitting(
            handle,
            cancellation,
            body,
            |_| async { false },
            &AtomicBool::new(false),
            &mut CallSource::Unspecified,
        )
        .await
    }

    /// Answer one request of a local caller. `binary_reply` is set if the answer
    /// is raw bytes, because a [`subc_client_rs::HandlerOutcome`] can't say so.
    pub(super) async fn handle_attested_request_emitting<E, EF>(
        &self,
        handle: subc_client_rs::RouteHandle,
        cancellation: CancellationToken,
        body: Vec<u8>,
        emit: E,
        binary_reply: &AtomicBool,
        source: &mut CallSource,
    ) -> subc_client_rs::HandlerOutcome
    where
        E: FnMut(Vec<u8>) -> EF,
        EF: std::future::Future<Output = bool>,
    {
        if self.remote_module == crate::subc::VAULT_MODULE_ID {
            let allowed = match crate::lock_poison::lock_or_refuse(&self.vault_callers) {
                Ok(callers) => callers.contains(&handle),
                Err(_) => {
                    tracing::error!(target: "runtime", "vault caller authorization lock poisoned; refusing request");
                    false
                }
            };
            if !allowed {
                return subc_client_rs::HandlerOutcome::Error {
                    code: "fed_not_authorized".into(),
                    message: "vault re-exports require reserved:claustrum".into(),
                };
            }
        }
        let attribution = match crate::lock_poison::lock_or_refuse(&self.route_claims) {
            Ok(claims) => claims.entries.get(&handle).cloned(),
            Err(_) => {
                tracing::error!(target: "runtime", "route claim attribution lock poisoned; refusing request");
                return subc_client_rs::HandlerOutcome::Error {
                    code: "fed_claim_unsupported".into(),
                    message: "route scope attribution is unavailable".into(),
                };
            }
        };
        let Some(attribution) = attribution else {
            return subc_client_rs::HandlerOutcome::Error {
                code: "fed_claim_unsupported".into(),
                message: "route has no accepted scope attribution".into(),
            };
        };
        let Some(surface) = self.surface_for_channel(handle.channel) else {
            return subc_client_rs::HandlerOutcome::Error {
                code: "fed_bad_route".into(),
                message: "route has no bound surface".into(),
            };
        };
        self.admission
            .touch_machine_route(self.provider_generation, handle);
        let offer = self.offer.get();
        if surface == CallSurfaceKind::Management
            && serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|value| {
                    value
                        .get("method")
                        .and_then(serde_json::Value::as_str)
                        .map(|op| offer.watch_ops.contains(op))
                })
                == Some(true)
        {
            *source = CallSource::Watch;
            return self
                .handle_origin_watch(cancellation, body, attribution.claim, emit, &offer)
                .await;
        }
        *source = CallSource::UnaryTerminal;
        self.handle_provider_request_claim(
            cancellation,
            surface,
            body,
            attribution,
            binary_reply,
            &offer,
            source,
        )
        .await
    }

    #[cfg(test)]
    pub(super) fn explain_refusal(
        &self,
        outcome: subc_client_rs::HandlerOutcome,
        source: CallSource,
    ) -> subc_client_rs::HandlerOutcome {
        crate::cause_reply::attach(outcome, |code, detail| {
            self.refusal_cause(code, detail, source)
        })
    }

    fn refusal_cause(
        &self,
        code: &str,
        detail: Option<&serde_json::Value>,
        source: CallSource,
    ) -> Option<causes::Cause> {
        // Only Callosum errors can use the reserved fed_ codes. Replies
        // from other modules (including executor_error) are left alone.
        let away_name = (code == "fed_peer_away")
            .then(|| detail?.get("machine")?.as_str())
            .flatten();
        causes::for_wire_code(
            code,
            detail,
            source,
            Some(causes::target(
                &self.peer_fp,
                away_name.or(Some(&self.peer_name)),
            )),
            Some(&self.remote_module),
            None,
        )
        .map(|cause| causes::asked_by(cause, self.this_computer.clone()))
    }

    async fn explain_paired_refusal(
        &self,
        outcome: subc_client_rs::HandlerOutcome,
        source: CallSource,
    ) -> subc_client_rs::HandlerOutcome {
        use subc_client_rs::HandlerOutcome;
        let mut cause = match &outcome {
            HandlerOutcome::Error { code, .. } => self.refusal_cause(code, None, source),
            HandlerOutcome::ErrorWithDetail { code, detail, .. }
                if detail.is_object() && detail.get("causes").is_none() =>
            {
                self.refusal_cause(code, Some(detail), source)
            }
            _ => return outcome,
        };
        let code = match &outcome {
            HandlerOutcome::Error { code, .. } | HandlerOutcome::ErrorWithDetail { code, .. } => {
                code.as_str()
            }
            _ => "",
        };
        if matches!(code, "fed_peer_away" | "fed_partition") {
            if let Some((peer, _)) = self.admission.reconnect_authority.as_ref() {
                let (store, peer) = (Arc::clone(&self.store), *peer);
                if matches!(
                    run_blocking("read waiting computer approval", move || store
                        .computer_approval_waiting_there(peer))
                    .await,
                    Ok(Ok(true))
                ) {
                    cause = Some(causes::asked_by(
                        causes::computer_waiting_for_continue(causes::target(
                            &self.peer_fp,
                            Some(&self.peer_name),
                        )),
                        self.this_computer.clone(),
                    ));
                }
            }
        }
        if let (Some((peer, _)), Some(causes::Value::Thing { id, .. })) = (
            self.admission.reconnect_authority.as_ref(),
            cause
                .as_mut()
                .and_then(|cause| cause.values.get_mut("target")),
        ) {
            let (store, peer) = (Arc::clone(&self.store), *peer);
            if let Ok(Some(machine)) = run_blocking("call refusal target", move || {
                store
                    .paired_device_snapshot(peer)
                    .ok()
                    .flatten()
                    .filter(|row| row.entry.effective_verified() && !row.tombstoned)
                    .and_then(|row| row.machine_id)
            })
            .await
            {
                *id = machine;
            }
        }
        crate::cause_reply::attach(outcome, |_, _| cause)
    }

    pub(super) fn bind_surface(
        &self,
        channel: u16,
        target: &subc_protocol::RouteTarget,
    ) -> Result<(), &'static str> {
        let surface = match target {
            subc_protocol::RouteTarget::ToolProvider { .. } => CallSurfaceKind::Tool,
            subc_protocol::RouteTarget::ManagementSurface { .. } => CallSurfaceKind::Management,
            subc_protocol::RouteTarget::InternalService { .. } => {
                return Err("re-export providers do not serve internal-service routes")
            }
        };
        self.route_surfaces
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(channel, surface);
        Ok(())
    }

    fn surface_for_channel(&self, channel: u16) -> Option<CallSurfaceKind> {
        self.route_surfaces
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&channel)
            .copied()
    }

    #[cfg(test)]
    pub(super) async fn handle_request(
        &self,
        cancellation: CancellationToken,
        body: Vec<u8>,
    ) -> subc_client_rs::HandlerOutcome {
        let offer = self.offer.get();
        let surface_kind = if offer.tool_modes.is_empty() && !offer.ops_modes.is_empty() {
            CallSurfaceKind::Management
        } else {
            CallSurfaceKind::Tool
        };
        self.handle_request_with_provider(
            cancellation,
            surface_kind,
            body,
            None,
            None,
            None,
            crate::claims::Attribution::default(),
            &AtomicBool::new(false),
            &offer,
            &mut CallSource::UnaryTerminal,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_request_with_provider(
        &self,
        cancellation: CancellationToken,
        surface_kind: CallSurfaceKind,
        body: Vec<u8>,
        provider_generation: Option<u64>,
        provider_facts: Option<SessionFacts>,
        provider_effects: Option<Arc<ProviderCallEffects>>,
        attribution: crate::claims::Attribution,
        binary_reply: &AtomicBool,
        offer: &ModuleOffer,
        source: &mut CallSource,
    ) -> subc_client_rs::HandlerOutcome {
        // A call has two limits of the same length, one after the other. This is
        // the first: how long it may wait here for its turn or for a connection.
        // `answer_by` below is the second: how long it may then run.
        let wait_until =
            tokio::time::Instant::now() + Duration::from_millis(self.connection_deadline_ms());
        let (call_name, mutating) = self.origin_call_mutability(offer, surface_kind, &body);
        if mutating {
            *source = CallSource::ChangeTerminal;
        }
        let mut mutation = if mutating {
            self.session.notify_demand();
            let turn = self.admission.begin_mutation(
                Arc::clone(&self.mutating_lane),
                provider_generation,
                wait_until
                    .saturating_duration_since(tokio::time::Instant::now())
                    .as_millis()
                    .min(u128::from(u64::MAX)) as u64,
            );
            // The wait for earlier changes, or for a lost link to come back, can
            // take minutes. A change that its caller stops meanwhile must never
            // be sent: nobody would expect it to run any more.
            let turn = tokio::select! {
                biased;
                () = cancellation.cancelled() => return Self::stopped_before_send(),
                turn = turn => turn,
            };
            match turn {
                Ok(admission) => Some(admission),
                Err(MutationAdmissionError::Busy) => {
                    return subc_client_rs::HandlerOutcome::Error {
                        code: "fed_busy".to_string(),
                        message: "peer mutation admission queue is full".to_string(),
                    };
                }
                Err(MutationAdmissionError::Closed) => {
                    return subc_client_rs::HandlerOutcome::Error {
                        code: "fed_partition".to_string(),
                        message: "peer has no mutation-capable session".to_string(),
                    };
                }
                Err(MutationAdmissionError::Suspended) => {
                    return subc_client_rs::HandlerOutcome::Error {
                        code: fed_core::rdv::FED_SUSPENDED_TERMINAL.to_string(),
                        message: "peer membership is suspended".to_string(),
                    };
                }
                Err(MutationAdmissionError::Tombstoned) => {
                    return subc_client_rs::HandlerOutcome::Error {
                        code: "fed_tombstoned".to_string(),
                        message: "peer admission was revoked".to_string(),
                    };
                }
            }
        } else {
            None
        };
        // The peer is told this limit in the call's header and counts it from
        // when the call arrives. This side waits for the answer just as long,
        // however much of `wait_until` the call has used. For a change the time
        // starts here, with its turn; for a read it starts again when a session
        // takes the frame, because a read can wait for one until then.
        let answer_limit_ms = self.connection_deadline_ms();
        let answer_limit = Duration::from_millis(answer_limit_ms);
        let mut answer_by = tokio::time::Instant::now() + answer_limit;
        let hand_over_by = if mutating { answer_by } else { wait_until };
        let facts = mutation
            .as_ref()
            .map(|admission| admission.facts.clone())
            .or(provider_facts)
            .or_else(|| self.admission.pure_facts());
        let Some(facts) = facts else {
            if let Some(admission) = mutation.as_mut() {
                admission.guard.commit_failed();
            }
            return subc_client_rs::HandlerOutcome::Error {
                code: "fed_partition".to_string(),
                message: "session to peer is down".to_string(),
            };
        };
        if attribution
            .claim
            .as_ref()
            .is_some_and(|claim| claim.requires_support())
            && !facts.peer_on_behalf_v1
        {
            if let Some(admission) = mutation.as_mut() {
                admission.guard.commit_failed();
            }
            return subc_client_rs::HandlerOutcome::Error {
                code: "fed_claim_unsupported".into(),
                message: "peer cannot receive flow or run claims".into(),
            };
        }
        if body.len() as u64 > facts.peer_max_body {
            if let Some(admission) = mutation.as_mut() {
                admission.guard.commit_failed();
            }
            return Self::body_too_large(body.len(), facts.peer_max_body);
        }
        if mutating && !facts.peer_effects_v1 {
            if let Some(admission) = mutation.as_mut() {
                admission.guard.commit_failed();
            }
            return subc_client_rs::HandlerOutcome::Error {
                code: "fed_effects_unsupported".to_string(),
                message: "peer did not negotiate effects-v1 for a mutating federated call"
                    .to_string(),
            };
        }

        let store = Arc::clone(&self.store);
        // No send-log row exists yet, so a failed mint is not-sent either way.
        let seq = match run_blocking("effect sequence", move || store.next_seq()).await {
            Ok(Ok(sequence)) => sequence,
            failed => {
                if let Some(admission) = mutation.as_mut() {
                    admission.guard.commit_failed();
                }
                // A failed task was already logged by `run_blocking`.
                if let Ok(Err(error)) = failed {
                    tracing::error!(target: "runtime", %error,
                        "could not mint the sequence number of a call");
                }
                return subc_client_rs::HandlerOutcome::Error {
                    code: "fed_internal".to_string(),
                    message: "effect id mint failed".to_string(),
                };
            }
        };
        let effect = EffectRef {
            incarnation: self.store.effect_incarnation().to_string(),
            seq,
        };
        if let Some(mut admission) = mutation.take() {
            if cancellation.is_cancelled() {
                admission.guard.commit_failed();
                return Self::stopped_before_send();
            }
            let store = Arc::clone(&self.store);
            let peer_fp = self.peer_fp.clone();
            let intent_facts = facts.clone();
            let intent_effect = effect.clone();
            let module = self.remote_module.clone();
            let name = call_name.clone().unwrap_or_default();
            let provider_effects = provider_effects.clone();
            let published = run_blocking("origin intent publication", move || {
                admission.guard.set_effect(intent_effect.clone());
                if let Err(error) = store.send_log_intent(
                    &peer_fp,
                    &intent_facts.peer_incarnation,
                    &intent_facts.peer_ledger_epoch,
                    &intent_effect,
                    &module,
                    &name,
                ) {
                    admission.guard.commit_failed();
                    tracing::error!(target: "runtime", %error, "send-log intent failed");
                    return (admission, Err(()));
                }
                #[cfg(any(test, feature = "fault-hooks"))]
                store
                    .fault_hooks()
                    .check(FaultPoint::AfterIntentFsyncBeforeSend);
                let committed = admission.guard.commit_succeeded();
                if committed {
                    if let Some(slots) = provider_effects.as_ref() {
                        let _ = slots.ledgered.set(intent_effect);
                    }
                }
                (admission, Ok(committed))
            })
            .await;
            // The intent may already be durable when the unit panics. Its
            // admission guard was dropped with the unit, which hands the effect
            // to recovery, so the caller gets the ambiguous answer.
            let Ok((admission, committed)) = published else {
                return self.ambiguous_error(
                    true,
                    &effect,
                    "fed_internal",
                    "send-log intent publication failed",
                );
            };
            mutation = Some(admission);
            let committed = match committed {
                Ok(committed) => committed,
                Err(()) => {
                    return subc_client_rs::HandlerOutcome::Error {
                        code: "fed_internal".to_string(),
                        message: "send-log intent failed".to_string(),
                    }
                }
            };
            if !committed {
                return self.ambiguous_error(
                    true,
                    &effect,
                    "fed_partition",
                    "session changed while the durable intent was committing",
                );
            }
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        let written_on = Arc::new(std::sync::OnceLock::new());
        if !mutating {
            if let Some(slots) = provider_effects.as_ref() {
                let _ = slots.pure.set((effect.clone(), Arc::clone(&written_on)));
            }
        }
        self.outbound.lock().await.insert(
            effect.clone(),
            OutboundEffect {
                peer_fp: self.peer_fp.clone(),
                reply: reply_tx,
                mutating,
                written_on: Arc::clone(&written_on),
                caller: mutation
                    .as_ref()
                    .map(|admission| running_change::WaitingCaller {
                        cancelled: cancellation.clone(),
                        lane: Arc::downgrade(&admission.lane),
                    }),
            },
        );
        let _registration = OutboundRegistration {
            outbound: Arc::clone(&self.outbound),
            effect: effect.clone(),
        };
        let watermark = if mutating {
            let store = Arc::clone(&self.store);
            let peer_fp = self.peer_fp.clone();
            match run_blocking("origin watermark read", move || {
                store.send_log_settled_watermark(&peer_fp)
            })
            .await
            {
                Ok(Ok(watermark)) => watermark,
                Ok(Err(error)) => {
                    tracing::error!(target: "runtime", %error, "send-log watermark read failed");
                    None
                }
                // Logged by `run_blocking`; the call goes out without a
                // watermark, as for a store error.
                Err(_) => None,
            }
        } else {
            None
        };
        let surface = match surface_kind {
            CallSurfaceKind::Tool => CallSurface::Tool,
            CallSurfaceKind::Management => CallSurface::Management,
        };
        let header = call_header(
            &effect.incarnation,
            effect.seq,
            &self.remote_module,
            Some(&surface),
            facts.peer_effects_v1.then_some(mutating),
            watermark.as_ref(),
            answer_limit_ms,
        );
        let follows_link = mutation.is_none() && attribution.claim.is_none();
        let origin_header = if follows_link {
            attribution
                .origin
                .as_ref()
                .map(|origin| fed_core::session::call_header_with_origin(&header, &origin.wire()))
        } else {
            None
        };
        let header = if follows_link {
            header
        } else {
            attribution.call_header(&header, facts.peer_on_behalf_v1, facts.peer_call_origin_v1)
        };
        let transmit_token = if let Some(admission) = mutation.as_mut() {
            #[cfg(any(test, feature = "fault-hooks"))]
            self.store
                .fault_hooks()
                .check(FaultPoint::BeforeTransmitTokenMint);
            match admission.guard.transmit_token() {
                Ok(token) => Some(token),
                Err(error) => {
                    let message = error.message();
                    admission.guard.handoff(message);
                    self.outbound.lock().await.remove(&effect);
                    return self.ambiguous_error(true, &effect, "fed_partition", message);
                }
            }
        } else if attribution.claim.is_some() {
            // The header was shaped for this session's attribution features.
            // A replacement may require different bytes for the same facts.
            let Some(session) = self
                .admission
                .current_pure_session(facts.session_generation)
            else {
                self.outbound.lock().await.remove(&effect);
                return self.ambiguous_error(
                    false,
                    &effect,
                    "fed_partition",
                    "call attribution session was replaced before send",
                );
            };
            Some(TransmitToken {
                handle: session.handle,
                generation: session.generation,
            })
        } else {
            None
        };
        let frame = OutboundFrame {
            header_json: header,
            body,
        };
        let (send_result, exact_session) = match transmit_token {
            Some(token) => {
                let _ = written_on.set(token.generation);
                let attempted_session = ExactSession {
                    handle: token.handle.clone(),
                    generation: token.generation,
                };
                match token
                    .send(
                        frame,
                        hand_over_by.saturating_duration_since(tokio::time::Instant::now()),
                    )
                    .await
                {
                    Ok(session) => (Ok(()), Some(session)),
                    Err(error) => (Err(error), Some(attempted_session)),
                }
            }
            None => (
                self.session
                    .send_stamped(
                        frame,
                        origin_header,
                        hand_over_by.saturating_duration_since(tokio::time::Instant::now()),
                        Some(&written_on),
                    )
                    .await,
                None,
            ),
        };
        if let Err(error) = send_result {
            let size_refusal = match error {
                PeerLinkSendError::BodyTooLarge { actual, limit } => {
                    Some(Self::body_too_large(actual, limit))
                }
                PeerLinkSendError::HeaderTooLarge { actual, limit } => {
                    Some(subc_client_rs::HandlerOutcome::Error {
                        code: "fed_body_too_large".to_string(),
                        message: format!(
                            "call header ({actual} bytes) exceeds the fixed header cap ({limit})"
                        ),
                    })
                }
                PeerLinkSendError::Closed | PeerLinkSendError::Busy => None,
            };
            if let Some(outcome) = size_refusal {
                // Only size errors prove pre-enqueue refusal. Closed sessions
                // and timed-out writes still require recovery of durable intent.
                self.outbound.lock().await.remove(&effect);
                if let Some(mut mutation) = mutation.take() {
                    let store = Arc::clone(&self.store);
                    let admission = Arc::clone(&self.admission);
                    let refused_effect = effect.clone();
                    let settled = run_blocking("origin size refusal publication", move || {
                        let settled = match store.send_log_settle_state(&refused_effect, "not_sent")
                        {
                            Ok(
                                SettlementTransition::Applied
                                | SettlementTransition::AppliedWithoutBody,
                            ) => true,
                            Ok(SettlementTransition::AlreadyTerminal(row)) => {
                                row.state == "not_sent"
                            }
                            Ok(SettlementTransition::Conflict) | Err(_) => false,
                        };
                        if settled {
                            admission.release_origin_reservation(&refused_effect);
                            mutation.guard.disarm();
                        } else {
                            mutation
                                .guard
                                .handoff("local size-refusal settlement failed or conflicted");
                        }
                        settled
                    })
                    .await
                    // A panicked unit dropped the guard, which hands the effect
                    // to recovery: answer as an unsettled refusal.
                    .unwrap_or(false);
                    if !settled {
                        return self.ambiguous_error(
                            true,
                            &effect,
                            "fed_internal",
                            "could not persist local size refusal",
                        );
                    }
                }
                return outcome;
            }
            if let Some(admission) = mutation.as_mut() {
                admission
                    .guard
                    .handoff("exact session write did not complete");
            }
            self.outbound.lock().await.remove(&effect);
            let (code, message) = match error {
                PeerLinkSendError::BodyTooLarge { .. }
                | PeerLinkSendError::HeaderTooLarge { .. } => {
                    unreachable!("size refusal returned before ambiguous send handling")
                }
                PeerLinkSendError::Closed => ("fed_partition", "session to peer is down"),
                PeerLinkSendError::Busy => {
                    ("fed_busy", "peer reconnect queue is full or timed out")
                }
            };
            return self.ambiguous_error(mutating, &effect, code, message);
        }
        if !mutating {
            answer_by = tokio::time::Instant::now() + answer_limit;
        }
        self.await_outcome(
            effect,
            reply_rx,
            cancellation,
            mutation,
            exact_session,
            answer_by,
            binary_reply,
        )
        .await
    }

    #[cfg(test)]
    pub(super) async fn handle_bound_request(
        &self,
        channel: u16,
        cancellation: CancellationToken,
        body: Vec<u8>,
    ) -> subc_client_rs::HandlerOutcome {
        let Some(surface_kind) = self.surface_for_channel(channel) else {
            return subc_client_rs::HandlerOutcome::Error {
                code: "fed_bad_route".to_string(),
                message: "re-export route channel has no bound call surface".to_string(),
            };
        };
        self.handle_provider_request(cancellation, surface_kind, body)
            .await
    }

    #[cfg(test)]
    pub(super) async fn handle_provider_request(
        &self,
        cancellation: CancellationToken,
        surface_kind: CallSurfaceKind,
        body: Vec<u8>,
    ) -> subc_client_rs::HandlerOutcome {
        self.handle_provider_request_claim(
            cancellation,
            surface_kind,
            body,
            crate::claims::Attribution::default(),
            &AtomicBool::new(false),
            &self.offer.get(),
            &mut CallSource::UnaryTerminal,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_provider_request_claim(
        &self,
        cancellation: CancellationToken,
        surface_kind: CallSurfaceKind,
        body: Vec<u8>,
        attribution: crate::claims::Attribution,
        binary_reply: &AtomicBool,
        offer: &ModuleOffer,
        source: &mut CallSource,
    ) -> subc_client_rs::HandlerOutcome {
        if surface_kind == CallSurfaceKind::Tool
            && !crate::settings::AccessSettings::from_live(self.settings.as_ref())
                .remote_tools_enabled
        {
            return subc_client_rs::HandlerOutcome::Error {
                code: "fed_remote_tools_off".into(),
                message: "Tools on other computers are off on this computer.".into(),
            };
        }
        if let Some(outcome) = self
            .admission
            .away_error(self.provider_generation, &self.peer_name)
        {
            return outcome;
        }
        let Some(permit) = self.admission.handler_permit(self.provider_generation) else {
            return subc_client_rs::HandlerOutcome::Error {
                code: "fed_partition".to_string(),
                message: "re-export provider generation is not active".to_string(),
            };
        };
        let force_cancel = permit.force_cancel.clone();
        let facts = permit.facts.clone();
        if attribution
            .claim
            .as_ref()
            .is_some_and(|claim| claim.requires_support())
            && !facts.peer_on_behalf_v1
        {
            return subc_client_rs::HandlerOutcome::Error {
                code: "fed_claim_unsupported".into(),
                message: "peer cannot receive flow or run claims".into(),
            };
        }
        // Durable intents must be named even before transmission; dropping the
        // request hands them to recovery. Pure calls have no durable outcome,
        // so name them only after the session queue accepted the call, using
        // the same written_on stamp as session-close and rotation teardown.
        let provider_effects = Arc::new(ProviderCallEffects::default());
        tokio::select! {
            biased;
            () = force_cancel.cancelled() => {
                const MESSAGE: &str = "re-export provider generation was force-cancelled during drain";
                match provider_effects.lost_effect() {
                    Some(effect) => self.ambiguous_error(true, effect, "fed_partition", MESSAGE),
                    None => subc_client_rs::HandlerOutcome::Error {
                        code: "fed_partition".to_string(),
                        message: MESSAGE.to_string(),
                    },
                }
            }
            outcome = async {
                if body.len() as u64 > facts.peer_max_body {
                    return Self::body_too_large(body.len(), facts.peer_max_body);
                }
                self.handle_request_with_provider(
                    cancellation,
                    surface_kind,
                    body,
                    Some(permit.provider_generation),
                    Some(facts),
                    Some(Arc::clone(&provider_effects)),
                    attribution,
                    binary_reply,
                    offer,
                    source,
                ).await
            } => outcome,
        }
    }

    /// The answer for a change that its caller stopped before anything of it
    /// was written or sent.
    fn stopped_before_send() -> subc_client_rs::HandlerOutcome {
        subc_client_rs::HandlerOutcome::Error {
            code: "fed_cancelled".to_string(),
            message: "cancelled by local consumer before it was sent".to_string(),
        }
    }

    pub(super) fn body_too_large(
        body_len: usize,
        peer_max_body: u64,
    ) -> subc_client_rs::HandlerOutcome {
        subc_client_rs::HandlerOutcome::Error {
            code: "fed_body_too_large".to_string(),
            message: format!(
                "call body ({body_len} bytes) exceeds the peer's advertised cap ({peer_max_body})"
            ),
        }
    }

    pub(super) fn origin_call_mutability(
        &self,
        offer: &ModuleOffer,
        surface_kind: CallSurfaceKind,
        body: &[u8],
    ) -> (Option<String>, bool) {
        #[cfg(test)]
        self.metadata_parse_count.fetch_add(1, Ordering::Relaxed);
        let name_field = match surface_kind {
            CallSurfaceKind::Tool => "name",
            CallSurfaceKind::Management => "method",
        };
        let call_name = parse_origin_call_metadata(body, name_field).call_name;
        let surface = match surface_kind {
            CallSurfaceKind::Tool => CallSurface::Tool,
            CallSurfaceKind::Management => CallSurface::Management,
        };
        // Only a name the peer's catalog lists as pure goes out as a pure
        // call. A name it doesn't list may be a change the catalog has not
        // caught up with, and a pure call has no send-log row and no serving
        // ledger row, so a lost reply would leave the caller free to run it
        // again. Sending it as a change request costs one durable row.
        let mutating = cortexkit_fed_client::classify_call(
            &surface,
            call_name.as_deref(),
            &offer.tool_modes,
            &offer.ops_modes,
        ) != cortexkit_fed_client::CallMutability::Pure;
        (call_name, mutating)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn await_outcome(
        &self,
        effect: EffectRef,
        mut reply_rx: oneshot::Receiver<OutboundReply>,
        cancellation: CancellationToken,
        mut mutation: Option<MutationAdmission>,
        exact_session: Option<ExactSession>,
        answer_by: tokio::time::Instant,
        binary_reply: &AtomicBool,
    ) -> subc_client_rs::HandlerOutcome {
        let mutating = mutation.is_some();
        let backstop = tokio::time::sleep_until(answer_by + ANSWER_GRACE);
        tokio::pin!(backstop);
        let mut cancel_sent = false;
        loop {
            tokio::select! {
                result = &mut reply_rx => {
                    let reply = match result {
                        Ok(reply) => reply,
                        Err(_) => {
                            if let Some(admission) = mutation.as_mut() {
                                admission.guard.handoff("session lost before terminal");
                            }
                            return self.ambiguous_error(mutating, &effect, "fed_partition", "session lost before terminal");
                        }
                    };
                    return match reply {
                        reply @ (OutboundReply::Terminal(_) | OutboundReply::ReuseRefusal(..)) => {
                            let (terminal, reuse) = match reply {
                                OutboundReply::Terminal(terminal) => (terminal, None),
                                OutboundReply::ReuseRefusal(terminal, evidence) => (terminal, Some(evidence)),
                                _ => unreachable!(),
                            };
                            #[cfg(any(test, feature = "fault-hooks"))]
                            self.store
                                .fault_hooks()
                                .check(FaultPoint::AfterTerminalReceivedBeforeOriginSettle);
                            let result = match mutation.take() {
                                Some(admission) => self.settle_terminal(&effect, terminal, admission).await,
                                None => Ok(terminal),
                            };
                            // Settle the refused call before asking the service
                            // to drain the module.
                            if let Some(evidence) = reuse {
                                evidence.notify_one();
                            }
                            let terminal = match result {
                                Ok(terminal) => terminal,
                                Err(error) => return error,
                            };
                            binary_reply.store(terminal.binary, Ordering::Relaxed);
                            terminal_to_handler_outcome(terminal)
                        }
                        OutboundReply::Recovery(settlement) => {
                            let admission = mutation
                                .as_mut()
                                .expect("only mutating waiters receive recovery settlements");
                            admission.guard.accept_recovery_settlement();
                            match settlement {
                                RecoverySettlement::Recorded { kind, body, binary } => {
                                    binary_reply.store(binary, Ordering::Relaxed);
                                    terminal_to_handler_outcome(OutboundTerminal {
                                        kind,
                                        body,
                                        body_omitted: false,
                                        binary,
                                    })
                                }
                                RecoverySettlement::NotSent => self.ambiguous_error(
                                    true,
                                    &effect,
                                    "fed_not_sent",
                                    "recovery proved the call was not sent",
                                ),
                                RecoverySettlement::Ambiguous => self.ambiguous_error(
                                    true,
                                    &effect,
                                    "fed_dispatch_ambiguous",
                                    "recovery could not prove the dispatch outcome",
                                ),
                                RecoverySettlement::LeftOut { .. } => self.ambiguous_error(
                                    true,
                                    &effect,
                                    "fed_body_too_large",
                                    "the call ran, but its answer is longer than this computer allows",
                                ),
                                RecoverySettlement::AnswerGone { .. } => self.ambiguous_error(
                                    true,
                                    &effect,
                                    "fed_dispatch_ambiguous",
                                    "the call ran, but this computer doesn't keep its answer any more",
                                ),
                            }
                        }
                        OutboundReply::SentCallLost(error_body) => {
                            // The peer keeps no record of pure-call outcomes, so
                            // a sent call lost to session close or rotation must
                            // name its effect to identify what the peer may have run.
                            self.ambiguous_error(true, &effect, &error_body.code, &error_body.message)
                        }
                        OutboundReply::LocalError(error_body) => {
                            if let Some(admission) = mutation.as_mut() {
                                admission.guard.handoff("local session error before terminal");
                            }
                            self.ambiguous_error(mutating, &effect, &error_body.code, &error_body.message)
                        }
                    };
                }
                () = cancellation.cancelled(), if !cancel_sent => {
                    cancel_sent = true;
                    let cancel = OutboundFrame {
                        header_json: call_cancel_header(&effect.incarnation, effect.seq),
                        body: Vec::new(),
                    };
                    if let Some(session) = exact_session.as_ref() {
                        let _ = session.send(cancel).await;
                    } else {
                        let _ = self.session.send(cancel).await;
                    }
                    if !mutating {
                        self.outbound.lock().await.remove(&effect);
                        return subc_client_rs::HandlerOutcome::Error {
                            code: "fed_cancelled".to_string(),
                            message: "cancelled by local consumer".to_string(),
                        };
                    }
                }
                () = &mut backstop => {
                    if let Some(admission) = mutation.as_mut() {
                        admission.guard.handoff("no terminal arrived before ambiguity backstop");
                    }
                    self.outbound.lock().await.remove(&effect);
                    return self.ambiguous_error(mutating, &effect, "fed_deadline", "no terminal from serving peer within deadline");
                }
            }
        }
    }

    #[cfg(test)] // Test seam for the daemon's existing settlement assertions.
    pub(super) fn nonsettling_terminal(terminal: &OutboundTerminal) -> Option<(String, String)> {
        cortexkit_fed_client::nonsettling_terminal(
            terminal.kind,
            &terminal.body,
            terminal.body_omitted,
        )
    }

    #[cfg(test)] // Test seam for the daemon's existing settlement assertions.
    pub(super) fn ledgered_terminal_disposition(
        effect: &EffectRef,
        terminal: &OutboundTerminal,
    ) -> LedgeredTerminalDisposition {
        cortexkit_fed_client::ledgered_terminal_disposition(effect, terminal.kind, &terminal.body)
    }

    /// Record how a change ended, and give its terminal back once that is
    /// durable. The terminal moves through the write instead of being copied: an
    /// answer can be many megabytes long.
    async fn settle_terminal(
        &self,
        effect: &EffectRef,
        terminal: OutboundTerminal,
        mut mutation: MutationAdmission,
    ) -> Result<OutboundTerminal, subc_client_rs::HandlerOutcome> {
        if let Some((code, message)) = cortexkit_fed_client::nonsettling_terminal(
            terminal.kind,
            &terminal.body,
            terminal.body_omitted,
        ) {
            if cortexkit_fed_client::settles_on_live_session(
                terminal.kind,
                &terminal.body,
                terminal.body_omitted,
            ) {
                self.settle_on_live_session(effect.clone(), mutation);
            } else {
                fence_for_recovery(
                    &self.health,
                    &self.admission,
                    &self.peer_name,
                    &mut mutation,
                );
            }
            return Err(self.ambiguous_error(true, effect, &code, &message));
        }
        let store = Arc::clone(&self.store);
        let admission = Arc::clone(&self.admission);
        let peer_fp = self.peer_fp.clone();
        let durable_effect = effect.clone();
        let disposition = cortexkit_fed_client::ledgered_terminal_disposition(
            effect,
            terminal.kind,
            &terminal.body,
        );
        // Move the guard with the durable write. Dropping the async waiter must
        // neither disarm it early nor separate settlement from reservation release.
        let published = run_blocking("origin terminal publication", move || {
            let result = (|| {
                #[cfg(any(test, feature = "fault-hooks"))]
                store
                    .fault_hooks()
                    .check(FaultPoint::AfterTerminalBeforeSettle);
                let transition = match disposition {
                    LedgeredTerminalDisposition::Recorded => store.send_log_settle_with_binary(
                        &durable_effect,
                        terminal.kind.as_str(),
                        &terminal.body,
                        terminal.binary,
                    ),
                    LedgeredTerminalDisposition::NotSent => {
                        let received_code =
                            serde_json::from_slice::<subc_protocol::ErrorBody>(&terminal.body)
                                .ok()
                                .map(|error| error.code);
                        store.send_log_settle_not_sent(&durable_effect, received_code.as_deref())
                    }
                    LedgeredTerminalDisposition::Ambiguous => {
                        store.send_log_settle_state(&durable_effect, "ambiguous")
                    }
                };
                match transition {
                    Ok(SettlementTransition::Applied) => match disposition {
                        LedgeredTerminalDisposition::Recorded => admission
                            .record_origin_terminal(&durable_effect, terminal.body.len() as u64),
                        LedgeredTerminalDisposition::NotSent
                        | LedgeredTerminalDisposition::Ambiguous => {
                            admission.release_origin_reservation(&durable_effect)
                        }
                    },
                    Ok(
                        SettlementTransition::AppliedWithoutBody
                        | SettlementTransition::AlreadyTerminal(_),
                    ) => admission.release_origin_reservation(&durable_effect),
                    Ok(SettlementTransition::Conflict) => {
                        mutation
                            .guard
                            .handoff("durable terminal conflicted with an existing settlement");
                        return Err(
                            "send-log settlement conflicted before the terminal could be returned",
                        );
                    }
                    Err(error) => {
                        mutation.guard.handoff("durable terminal settlement failed");
                        tracing::error!(target: "runtime", %error, "send-log settle failed");
                        return Err("send-log settle failed before the terminal could be returned");
                    }
                }
                let generation = mutation.guard.generation();
                mutation.guard.disarm();
                Ok((generation, store.send_log_settled_watermark(&peer_fp)))
            })();
            (mutation, terminal, result)
        })
        .await;
        // A panicked unit dropped the guard, which hands the effect to
        // recovery; the terminal is not known to be durable, so it is ambiguous.
        // The guard stays bound until this function returns, as before.
        let (_mutation, result) = match published {
            Ok((mutation, terminal, result)) => (
                Some(mutation),
                result.map(|(generation, watermark)| (terminal, generation, watermark)),
            ),
            Err(_) => (
                None,
                Err("send-log settlement failed before the terminal could be returned"),
            ),
        };
        let (terminal, generation, watermark) = result
            .map_err(|message| self.ambiguous_error(true, effect, "fed_internal", message))?;
        match watermark {
            Ok(Some(watermark)) => {
                if let Some(session) = self.admission.current_exact_session(generation) {
                    let _ = session.set_watermark(watermark).await;
                }
            }
            Ok(None) => {}
            Err(error) => {
                tracing::error!(target: "runtime", %error, "send-log watermark advance failed")
            }
        }
        Ok(terminal)
    }

    /// Settle a mutation whose terminal left its outcome uncertain on the
    /// session that carried it, without ending that session: its pure calls
    /// and watches keep running. The task owns `mutation`, and with it the
    /// peer's mutating lane, so no later mutation is sent until this row is
    /// settled; mutations that queued meanwhile then go out in their original
    /// order. If the live pass cannot settle the row (no answer within the
    /// recovery bound, the session ended, the peer refused the query or the
    /// answer could not be applied), the session is fenced as before and
    /// reconnect recovery settles the row. A row already settled by then is
    /// left alone.
    fn settle_on_live_session(&self, effect: EffectRef, mut mutation: MutationAdmission) {
        let store = Arc::clone(&self.store);
        let admission = Arc::clone(&self.admission);
        let health = Arc::clone(&self.health);
        let peer_name = self.peer_name.clone();
        let peer_fp = self.peer_fp.clone();
        let live = self.live_recovery.clone();
        tokio::spawn(async move {
            let generation = mutation.guard.generation();
            let permit = RecoveryPermit::acquire_with_poison(
                Arc::clone(&live.recovery_lock),
                Arc::clone(&live.recovery_poison),
            )
            .await;
            let outcome = match admission.current_exact_session(generation) {
                Some(session) => {
                    reconcile_live_effect(
                        store,
                        peer_fp,
                        mutation.facts.peer_ledger_epoch.clone(),
                        session.handle(),
                        &live.pending_status,
                        Arc::clone(&admission),
                        effect.clone(),
                        &permit,
                    )
                    .await
                }
                None => LiveReconcile::Fallback(ReconcileResult::SessionClosed),
            };
            match outcome {
                // An answer that is too long for this session stays for a later
                // one. The call is over either way.
                LiveReconcile::Settled(_) | LiveReconcile::LeftOut { .. } => {
                    mutation.guard.disarm()
                }
                LiveReconcile::Fallback(result) => {
                    tracing::warn!(target: "runtime", effect_id = %effect, detail = ?result,
                        "could not settle a call on the live session; ending the session for reconnect recovery");
                    fence_for_recovery(&health, &admission, &peer_name, &mut mutation);
                }
            }
            drop(permit);
            drop(mutation);
        });
    }

    fn ambiguous_error(
        &self,
        include_effect: bool,
        effect: &EffectRef,
        code: &str,
        message: &str,
    ) -> subc_client_rs::HandlerOutcome {
        let message = if include_effect {
            with_effect_suffix(message, effect)
        } else {
            message.to_string()
        };
        subc_client_rs::HandlerOutcome::Error {
            code: code.to_string(),
            message,
        }
    }
}

#[async_trait::async_trait]
impl subc_client_rs::ModuleHandler for ReexportHandler {
    async fn handle(
        &self,
        ctx: subc_client_rs::RequestCtx,
        body: Vec<u8>,
    ) -> subc_client_rs::HandlerOutcome {
        let binary_reply = AtomicBool::new(false);
        let mut source = CallSource::Unspecified;
        let outcome = self
            .handle_attested_request_emitting(
                ctx.route_handle(),
                ctx.cancellation_token(),
                body,
                |notice| async { ctx.emit(notice).await.is_ok() },
                &binary_reply,
                &mut source,
            )
            .await;
        // The caller must not take raw bytes for JSON. The library sets the mark
        // on a response only, so an error needs no check here.
        if binary_reply.load(Ordering::Relaxed) {
            ctx.mark_binary_reply();
        }
        self.explain_paired_refusal(outcome, source).await
    }

    async fn on_bind(
        &self,
        request: &subc_client_rs::RouteBindRequest,
    ) -> subc_client_rs::BindDecision {
        let generation = match crate::lock_poison::lock_or_refuse(&self.route_claims) {
            Ok(mut claims) => claims.begin(request.handle),
            Err(_) => {
                tracing::error!(target: "runtime", "route claim attribution lock poisoned; refusing bind");
                return subc_client_rs::BindDecision::reject(
                    "fed_claim_unsupported",
                    "route scope attribution is unavailable",
                );
            }
        };
        let Some(generation) = generation else {
            return subc_client_rs::BindDecision::reject(
                "fed_claim_unsupported",
                "route binding generation exhausted",
            );
        };
        let _bind = ClaimBindGuard {
            handler: self,
            handle: request.handle,
            generation,
        };
        let claim = match crate::claims::derive(request.scope.as_ref()) {
            Ok(claim) => claim,
            Err(message) => {
                return self.reject_claim_bind(
                    request.handle,
                    generation,
                    "fed_claim_unsupported",
                    message,
                )
            }
        };
        if !self.admission.local_membership.allows_new() {
            return self.reject_claim_bind(
                request.handle,
                generation,
                FED_SUSPENDED_BYE,
                "local membership is suspended",
            );
        }
        let claim = match (claim, self.claim_names.as_ref()) {
            (Some(claim), Some(names)) => {
                Some(crate::claims::with_local_name(claim, names.as_ref()).await)
            }
            (claim, _) => claim,
        };
        let mut claims = match crate::lock_poison::lock_or_refuse(&self.route_claims) {
            Ok(claims) => claims,
            Err(_) => {
                tracing::error!(target: "runtime", "route claim attribution lock poisoned; refusing bind");
                return subc_client_rs::BindDecision::reject(
                    "fed_claim_unsupported",
                    "route scope attribution is unavailable",
                );
            }
        };
        if claims.pending_generations.get(&request.handle) != Some(&generation) {
            return subc_client_rs::BindDecision::reject(
                "fed_claim_unsupported",
                "route binding ended before attribution completed",
            );
        }
        if !self.admission.local_membership.allows_new() {
            claims.reject(request.handle, generation);
            return subc_client_rs::BindDecision::reject(
                FED_SUSPENDED_BYE,
                "local membership is suspended",
            );
        }
        match self.bind_attested_surface(
            request.handle,
            &request.target,
            request.principal.as_ref(),
        ) {
            Ok(()) => {
                claims.pending_generations.remove(&request.handle);
                claims.entries.insert(
                    request.handle,
                    crate::claims::Attribution {
                        claim,
                        origin: crate::claims::Origin::derive(
                            request.principal.as_ref(),
                            request.scope.as_ref(),
                        ),
                    },
                );
                self.admission.track_machine_route(
                    self.provider_generation,
                    request.handle,
                    request.scope.as_ref(),
                );
                subc_client_rs::BindDecision::accept()
            }
            Err((code, message)) => {
                claims.reject(request.handle, generation);
                subc_client_rs::BindDecision::reject(code, message)
            }
        }
    }

    async fn on_bound(&self, handle: &subc_client_rs::RouteHandle) {
        if self.surface_for_channel(handle.channel).is_none() {
            tracing::error!(target: "runtime", channel = handle.channel,
                "a re-export route channel completed binding without a call surface");
        }
    }

    async fn on_route_gone(&self, handle: &subc_client_rs::RouteHandle) {
        self.admission
            .forget_machine_route(self.provider_generation, *handle);
        match crate::lock_poison::lock_or_refuse(&self.route_claims) {
            Ok(mut claims) => {
                claims.entries.remove(handle);
                claims.pending_generations.remove(handle);
            }
            Err(_) => {
                tracing::error!(target: "runtime", "route claim attribution lock poisoned; skipping route release");
            }
        }
        match crate::lock_poison::lock_or_refuse(&self.vault_callers) {
            Ok(mut callers) => {
                callers.remove(handle);
            }
            Err(_) => {
                tracing::error!(target: "runtime", "vault caller authorization lock poisoned; skipping route release");
                return;
            }
        }
        self.route_surfaces
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&handle.channel);
    }
}

pub(super) fn terminal_to_handler_outcome(
    terminal: OutboundTerminal,
) -> subc_client_rs::HandlerOutcome {
    // fed-wire allows `body_omitted:true` only on a recorded replay whose body
    // exceeds the cap, and such a replay never settles anything. A mutating
    // terminal with the bit set is stopped earlier, in `settle_terminal`, and a
    // recovery settlement never sets it, so only a pure call can arrive here with
    // it. Pure calls are never recorded, so an honest peer never sends it: treat
    // it as a peer fault rather than turning the omitted body into an empty
    // successful response.
    if terminal.body_omitted {
        return subc_client_rs::HandlerOutcome::Error {
            code: "fed_internal".to_string(),
            message: "peer omitted a pure-call body".to_string(),
        };
    }
    match terminal.kind {
        CallFrameKind::Response => subc_client_rs::HandlerOutcome::Response(terminal.body),
        CallFrameKind::Error => {
            let error_body = serde_json::from_slice::<subc_protocol::ErrorBody>(&terminal.body)
                .unwrap_or_else(|_| {
                    subc_protocol::ErrorBody::new(
                        "fed_internal".to_string(),
                        "peer sent an undecodable error body".to_string(),
                    )
                });
            match error_body.detail {
                Some(detail) => subc_client_rs::HandlerOutcome::ErrorWithDetail {
                    code: error_body.code,
                    message: error_body.message,
                    detail,
                },
                None => subc_client_rs::HandlerOutcome::Error {
                    code: error_body.code,
                    message: error_body.message,
                },
            }
        }
        _ => unreachable!("only terminal call_frame kinds reach the re-export handler"),
    }
}

pub(super) fn with_effect_suffix(message: &str, effect: &EffectRef) -> String {
    format!("{} [effect:{}:{}]", message, effect.incarnation, effect.seq)
}

/// Hand an uncertain mutation to reconnect recovery by fencing the session
/// that carried it. Used for terminals that end the session anyway, and when
/// the live session could not settle the row.
fn fence_for_recovery(
    health: &HealthState,
    admission: &PeerAdmission,
    peer_name: &str,
    mutation: &mut MutationAdmission,
) {
    health.set_gate_closed_for_peer(
        admission
            .health
            .as_ref()
            .expect("peer admission carries its health identity")
            .1,
        peer_name,
        "peer returned a non-settling terminal",
    );
    admission.fence_generation(
        mutation.guard.generation(),
        "peer returned a non-settling terminal",
    );
    mutation
        .guard
        .handoff("non-settling terminal requires recovery");
}

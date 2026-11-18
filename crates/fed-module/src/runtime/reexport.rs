use super::*;

pub(super) struct DeferredProviderHandler(pub Arc<ReexportHandler>);

#[async_trait::async_trait]
impl subc_client_rs::ModuleHandler for DeferredProviderHandler {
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

pub(super) fn with_deferred_away_hint(
    mut outcome: subc_client_rs::HandlerOutcome,
    modules: &[RemoteModule],
    module_id: &str,
    surface: CallSurfaceKind,
    name: Option<&str>,
) -> subc_client_rs::HandlerOutcome {
    let deferrable = name.is_some_and(|name| {
        modules
            .iter()
            .find(|module| module.module_id == module_id)
            .is_some_and(|module| match surface {
                CallSurfaceKind::Tool => module
                    .tools
                    .iter()
                    .any(|tool| tool.name == name && tool.deferrable),
                CallSurfaceKind::Management => {
                    module.management.as_ref().is_some_and(|management| {
                        management
                            .operations
                            .iter()
                            .any(|operation| operation.name == name && operation.deferrable)
                    })
                }
            })
    });
    if deferrable {
        if let subc_client_rs::HandlerOutcome::ErrorWithDetail { code, detail, .. } = &mut outcome {
            if code == "fed_peer_away" {
                detail["hint"] = serde_json::json!("federation_call_when_online");
            }
        }
    }
    outcome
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
        self.handle_attested_request_emitting(handle, cancellation, body, |_| async { false })
            .await
    }

    pub(super) async fn handle_attested_request_emitting<E, EF>(
        &self,
        handle: subc_client_rs::RouteHandle,
        cancellation: CancellationToken,
        body: Vec<u8>,
        emit: E,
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
        if surface == CallSurfaceKind::Management
            && serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|value| {
                    value
                        .get("method")
                        .and_then(serde_json::Value::as_str)
                        .map(|op| self.watch_ops.contains(op))
                })
                == Some(true)
        {
            return self
                .handle_origin_watch(cancellation, body, attribution.claim, emit)
                .await;
        }
        self.handle_provider_request_claim(cancellation, surface, body, attribution)
            .await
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
        let surface_kind = if self.tool_modes.is_empty() && !self.ops_modes.is_empty() {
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
            None,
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
        deferred: Option<deferred_activation::Dispatch>,
    ) -> subc_client_rs::HandlerOutcome {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(self.deadline_ms);
        let deferred_schedule = deferred
            .as_ref()
            .map(|dispatch| Arc::clone(&dispatch.schedule));
        let (call_name, mutating) = self.origin_call_mutability(surface_kind, &body);
        let mutating = deferred
            .as_ref()
            .map_or(mutating, |dispatch| dispatch.row.mutating);
        let mut mutation = if mutating {
            self.session.notify_demand();
            match self
                .admission
                .begin_mutation(
                    Arc::clone(&self.mutating_lane),
                    provider_generation,
                    deadline
                        .saturating_duration_since(tokio::time::Instant::now())
                        .as_millis()
                        .min(if deferred.is_some() {
                            1_000
                        } else {
                            u128::from(u64::MAX)
                        }) as u64,
                )
                .await
            {
                Ok(admission) => Some(admission),
                Err(MutationAdmissionError::Busy) => {
                    if let Some(dispatch) = deferred.as_ref() {
                        deferred_activation::hold(
                            Arc::clone(&self.store),
                            dispatch.row.request_id.clone(),
                            "lane_busy",
                        )
                        .await;
                    }
                    return subc_client_rs::HandlerOutcome::Error {
                        code: "fed_busy".to_string(),
                        message: "peer mutation admission queue is full".to_string(),
                    };
                }
                Err(MutationAdmissionError::Closed) => {
                    if let Some(dispatch) = deferred.as_ref() {
                        deferred_activation::hold(
                            Arc::clone(&self.store),
                            dispatch.row.request_id.clone(),
                            "lane_closed",
                        )
                        .await;
                    }
                    return subc_client_rs::HandlerOutcome::Error {
                        code: "fed_partition".to_string(),
                        message: "peer has no mutation-capable session".to_string(),
                    };
                }
                Err(MutationAdmissionError::Suspended) => {
                    if let Some(dispatch) = deferred.as_ref() {
                        deferred_activation::hold(
                            Arc::clone(&self.store),
                            dispatch.row.request_id.clone(),
                            "lane_suspended",
                        )
                        .await;
                    }
                    return subc_client_rs::HandlerOutcome::Error {
                        code: fed_core::rdv::FED_SUSPENDED_TERMINAL.to_string(),
                        message: "peer membership is suspended".to_string(),
                    };
                }
                Err(MutationAdmissionError::Tombstoned) => {
                    if let Some(dispatch) = deferred.as_ref() {
                        let store = Arc::clone(&self.store);
                        let id = dispatch.row.request_id.clone();
                        let _ = run_blocking("deferred target gone", move || {
                            store.deferred_end_queued(
                                &id,
                                "target_gone",
                                "target_gone",
                                unix_now_ms(),
                            )
                        })
                        .await;
                    }
                    return subc_client_rs::HandlerOutcome::Error {
                        code: "fed_tombstoned".to_string(),
                        message: "peer admission was revoked".to_string(),
                    };
                }
            }
        } else {
            None
        };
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
        let deferred_authority = deferred.as_ref().map(|_| {
            let state = self.admission.lock_state();
            (
                state.authority_generation,
                state.capability_generation,
                state.gate_generation,
            )
        });
        if let Some(dispatch) = deferred.as_ref() {
            if !facts.peer_deferred_v1
                || !dispatch.recheck().await
                || tokio::time::Instant::now() >= dispatch.pass_deadline
            {
                if let Some(admission) = mutation.as_mut() {
                    admission.guard.commit_failed();
                }
                deferred_activation::hold(
                    Arc::clone(&self.store),
                    dispatch.row.request_id.clone(),
                    "source_changed",
                )
                .await;
                return subc_client_rs::HandlerOutcome::Error {
                    code: "fed_busy".into(),
                    message: "deferred source must be checked again on a later pass".into(),
                };
            }
        }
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
        if deferred.is_none() && body.len() as u64 > facts.peer_max_body {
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
                    tracing::error!(target: "runtime", "seq mint failed: {error}");
                }
                return subc_client_rs::HandlerOutcome::Error {
                    code: "fed_internal".to_string(),
                    message: "effect id mint failed".to_string(),
                };
            }
        };
        let effect = EffectRef {
            incarnation: self.store.incarnation().to_string(),
            seq,
        };
        let deferred_attempt = if let Some(dispatch) = deferred.as_ref() {
            let store = Arc::clone(&self.store);
            let row = dispatch.row.clone();
            let intent_effect = effect.clone();
            let intent_facts = facts.clone();
            let version = dispatch.version.clone();
            let operation = dispatch.operation;
            let catalog = self
                .claim_names
                .as_ref()
                .map(|dispatch| Arc::clone(&dispatch.deferred_activation));
            let admission = Arc::clone(&self.admission);
            let generation = self.provider_generation;
            let pass_deadline = dispatch.pass_deadline;
            let published = run_blocking("deferred activation publication", move || {
                let operation = catalog
                    .as_ref()
                    .and_then(|catalog| catalog.operation(&row))
                    .unwrap_or(operation);
                let live = admission.handler_permit(generation).is_some()
                    && admission.pure_facts().is_some_and(|current| {
                        current.session_generation == intent_facts.session_generation
                            && current.peer_deferred_v1
                    });
                let live = live && tokio::time::Instant::now() < pass_deadline && {
                    let state = admission.lock_state();
                    deferred_authority
                        == Some((
                            state.authority_generation,
                            state.capability_generation,
                            state.gate_generation,
                        ))
                };
                store.deferred_activate(
                    &row,
                    &crate::store::DeferredActivationFacts {
                        operation,
                        live,
                        max_body: intent_facts.peer_max_body,
                        peer_incarnation: intent_facts.peer_incarnation,
                        peer_ledger_epoch: intent_facts.peer_ledger_epoch,
                        content_version: version,
                    },
                    intent_effect,
                    unix_now_ms(),
                )
            })
            .await;
            match published {
                Ok(Ok(Some(attempt))) => Some(attempt),
                _ => {
                    if let Some(admission) = mutation.as_mut() {
                        admission.guard.commit_failed();
                    }
                    return subc_client_rs::HandlerOutcome::Error {
                        code: "fed_busy".into(),
                        message: "deferred activation held or ended".into(),
                    };
                }
            }
        } else {
            None
        };
        if let Some(mut admission) = mutation.take() {
            let store = Arc::clone(&self.store);
            let peer_fp = self.peer_fp.clone();
            let intent_facts = facts.clone();
            let intent_effect = effect.clone();
            let module = self.remote_module.clone();
            let name = call_name.clone().unwrap_or_default();
            let provider_effects = provider_effects.clone();
            let deferred_linked = deferred_attempt.is_some();
            let published = run_blocking("origin intent publication", move || {
                admission.guard.set_effect(intent_effect.clone());
                if let Err(error) = if deferred_linked {
                    Ok(())
                } else {
                    store.send_log_intent(
                        &peer_fp,
                        &intent_facts.peer_incarnation,
                        &intent_facts.peer_ledger_epoch,
                        &intent_effect,
                        &module,
                        &name,
                    )
                } {
                    admission.guard.commit_failed();
                    tracing::error!(target: "runtime", "send-log intent failed: {error}");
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
                    tracing::error!(target: "runtime", "send-log watermark read failed: {error}");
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
            self.deadline_ms,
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
        let header = if deferred_attempt.is_some() {
            fed_core::session::call_header_with_deferred(&header, &serde_json::Value::Bool(true))
        } else {
            header
        };
        let transmit_token = if let Some(admission) = mutation.as_mut() {
            #[cfg(any(test, feature = "fault-hooks"))]
            self.store
                .fault_hooks()
                .check(FaultPoint::BeforeTransmitTokenMint);
            match admission.guard.transmit_token() {
                Ok(token) => Some(token),
                Err(error) => {
                    self.observe_deferred(
                        deferred_attempt.as_ref(),
                        crate::store::DeferredObservation::TransportLost,
                    )
                    .await;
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
                self.observe_deferred(
                    deferred_attempt.as_ref(),
                    crate::store::DeferredObservation::PurePostDispatchError,
                )
                .await;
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
                        deadline.saturating_duration_since(tokio::time::Instant::now()),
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
                        deadline.saturating_duration_since(tokio::time::Instant::now()),
                        Some(&written_on),
                    )
                    .await,
                None,
            ),
        };
        if let Err(error) = send_result {
            if !matches!(
                error,
                PeerLinkSendError::BodyTooLarge { .. } | PeerLinkSendError::HeaderTooLarge { .. }
            ) {
                if let (Some(attempt), Some(dispatch), Some(session)) = (
                    deferred_attempt.as_ref(),
                    self.claim_names.as_ref(),
                    exact_session.as_ref(),
                ) {
                    dispatch
                        .deferred_activation
                        .remember(attempt.clone(), session.clone());
                }
            }
            self.observe_deferred(
                deferred_attempt.as_ref(),
                if mutating {
                    crate::store::DeferredObservation::TransportLost
                } else {
                    crate::store::DeferredObservation::PurePostDispatchError
                },
            )
            .await;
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
                            Ok(SettlementTransition::Applied) => true,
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
        if let Some(attempt) = deferred_attempt.as_ref() {
            if let (Some(dispatch), Some(session)) =
                (self.claim_names.as_ref(), exact_session.as_ref())
            {
                dispatch
                    .deferred_activation
                    .remember(attempt.clone(), session.clone());
            }
            let store = Arc::clone(&self.store);
            let attempt = attempt.clone();
            let _ = run_blocking("deferred sent publication", move || {
                store.deferred_mark_sent(&attempt)
            })
            .await;
        }
        let outcome = self
            .await_deferred_outcome(
                effect,
                reply_rx,
                cancellation,
                mutation,
                exact_session,
                deadline,
                deferred_attempt,
                deferred_schedule,
            )
            .await;
        outcome
    }

    pub(super) async fn handle_deferred(&self, dispatch: deferred_activation::Dispatch) {
        if !self.admission.local_membership.allows_new() {
            deferred_activation::hold(
                Arc::clone(&self.store),
                dispatch.row.request_id,
                "local_membership_suspended",
            )
            .await;
            return;
        }
        if self.admission.lock_state().tombstoned {
            let store = Arc::clone(&self.store);
            let id = dispatch.row.request_id;
            let _ = run_blocking("deferred target gone", move || {
                store.deferred_end_queued(&id, "target_gone", "target_gone", unix_now_ms())
            })
            .await;
            return;
        }
        let Some(permit) = self.admission.handler_permit(self.provider_generation) else {
            deferred_activation::hold(
                Arc::clone(&self.store),
                dispatch.row.request_id,
                "provider_unavailable",
            )
            .await;
            return;
        };
        let claim = match crate::claims::Claim::parse(&dispatch.source.claim) {
            Ok(claim) => claim,
            Err(_) => return,
        };
        let origin = match dispatch
            .source
            .origin
            .as_ref()
            .map(crate::claims::Origin::parse)
            .transpose()
        {
            Ok(origin) => origin,
            Err(_) => return,
        };
        let surface = if dispatch.row.surface == "tool" {
            CallSurfaceKind::Tool
        } else {
            CallSurfaceKind::Management
        };
        let body = dispatch.row.body.clone();
        let _outcome = self
            .handle_request_with_provider(
                CancellationToken::new(),
                surface,
                body,
                Some(permit.provider_generation),
                Some(permit.facts.clone()),
                None,
                crate::claims::Attribution {
                    claim: Some(claim),
                    origin,
                },
                Some(dispatch),
            )
            .await;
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
        )
        .await
    }

    async fn handle_provider_request_claim(
        &self,
        cancellation: CancellationToken,
        surface_kind: CallSurfaceKind,
        body: Vec<u8>,
        attribution: crate::claims::Attribution,
    ) -> subc_client_rs::HandlerOutcome {
        if let Some(outcome) = self
            .admission
            .away_error(self.provider_generation, &self.peer_name)
        {
            let name_field = match surface_kind {
                CallSurfaceKind::Tool => "name",
                CallSurfaceKind::Management => "method",
            };
            let name = parse_origin_call_metadata(&body, name_field).call_name;
            let modules = if name.is_some() {
                if let Some((peer, store)) = self.admission.exposure_context.as_ref() {
                    let peer = *peer;
                    let store = Arc::clone(store);
                    // Restoration honors the locally saved deferred-v1 negotiation
                    // flag; a peer's deferrable mark alone must not enable the hint.
                    run_blocking("away hint catalog", move || {
                        store
                            .peer_catalog(peer)
                            .ok()
                            .flatten()
                            .and_then(|(body, _)| translate_and_validate_stored_catalog(&body).ok())
                            .unwrap_or_default()
                    })
                    .await
                    .unwrap_or_default()
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };
            return with_deferred_away_hint(
                outcome,
                &modules,
                &self.remote_module,
                surface_kind,
                name.as_deref(),
            );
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
                    None,
                ).await
            } => outcome,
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
        let mutating = match surface_kind {
            CallSurfaceKind::Tool => call_name
                .as_ref()
                .and_then(|name| self.tool_modes.get(name))
                .is_some_and(|mode| {
                    matches!(
                        mode,
                        WireExecutionMode::Mutating | WireExecutionMode::Unfenceable
                    )
                }),
            CallSurfaceKind::Management => call_name
                .as_ref()
                .and_then(|name| self.ops_modes.get(name))
                .is_some_and(|kind| matches!(kind, WireOpKind::Mutate)),
        };
        // Unknown or unparsable call names are not a security decision here: the
        // serving side is authoritative for exposure and body validation. The
        // origin lookup only decides whether to trigger its send-log ledger.
        (call_name, mutating)
    }

    #[cfg(test)]
    pub(super) async fn await_outcome(
        &self,
        effect: EffectRef,
        reply_rx: oneshot::Receiver<OutboundReply>,
        cancellation: CancellationToken,
        mutation: Option<MutationAdmission>,
        exact_session: Option<ExactSession>,
        deadline: tokio::time::Instant,
    ) -> subc_client_rs::HandlerOutcome {
        self.await_deferred_outcome(
            effect,
            reply_rx,
            cancellation,
            mutation,
            exact_session,
            deadline,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn await_deferred_outcome(
        &self,
        effect: EffectRef,
        mut reply_rx: oneshot::Receiver<OutboundReply>,
        cancellation: CancellationToken,
        mut mutation: Option<MutationAdmission>,
        exact_session: Option<ExactSession>,
        deadline: tokio::time::Instant,
        deferred_attempt: Option<crate::store::DeferredAttempt>,
        deferred_schedule: Option<Arc<StdMutex<deferred_activation::PeerSchedule>>>,
    ) -> subc_client_rs::HandlerOutcome {
        let mutating = mutation.is_some();
        let backstop = tokio::time::sleep_until(deadline + Duration::from_secs(5));
        tokio::pin!(backstop);
        let mut cancel_sent = false;
        loop {
            tokio::select! {
                result = &mut reply_rx => {
                    let reply = match result {
                        Ok(reply) => reply,
                        Err(_) => {
                            self.observe_deferred(deferred_attempt.as_ref(), crate::store::DeferredObservation::TransportLost).await;
                            if let Some(admission) = mutation.as_mut() {
                                admission.guard.handoff("session lost before terminal");
                            }
                            return self.ambiguous_error(mutating, &effect, "fed_partition", "session lost before terminal");
                        }
                    };
                    return match reply {
                        OutboundReply::Terminal(terminal) => {
                            let observation = crate::store::DeferredObservation::Received {
                                kind: terminal.kind, body: terminal.body.clone(), omitted: terminal.body_omitted, binary: terminal.binary,
                            };
                            if let Some(schedule) = deferred_schedule.as_ref() {
                                let mut schedule = schedule.lock().unwrap_or_else(|p| p.into_inner());
                                match deferred_activation::classify_observation(&effect, &observation) {
                                    deferred_activation::ObservationClass::CapacityRefused(code) if mutating => schedule.capacity(&code),
                                    deferred_activation::ObservationClass::Recorded if mutating => schedule.succeeded(),
                                    _ => {}
                                }
                            }
                            self.observe_deferred(deferred_attempt.as_ref(), observation).await;
                            #[cfg(any(test, feature = "fault-hooks"))]
                            self.store
                                .fault_hooks()
                                .check(FaultPoint::AfterTerminalReceivedBeforeOriginSettle);
                            if let Some(admission) = mutation.take() {
                                if let Err(error) = self.settle_terminal(&effect, &terminal, admission).await {
                                    return error;
                                }
                            }
                            if let Some(dispatch) = self.claim_names.as_ref() {
                                dispatch.deferred_activation.wake.notify_one();
                            }
                            terminal_to_handler_outcome(terminal)
                        }
                        OutboundReply::Recovery(settlement) => {
                            let admission = mutation
                                .as_mut()
                                .expect("only mutating waiters receive recovery settlements");
                            admission.guard.accept_recovery_settlement();
                            match settlement {
                                RecoverySettlement::Recorded { kind, body, binary } => {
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
                            }
                        }
                        OutboundReply::SentCallLost(error_body) => {
                            self.observe_deferred(deferred_attempt.as_ref(), crate::store::DeferredObservation::TransportLost).await;
                            // The peer keeps no record of pure-call outcomes, so
                            // a sent call lost to session close or rotation must
                            // name its effect to identify what the peer may have run.
                            self.ambiguous_error(true, &effect, &error_body.code, &error_body.message)
                        }
                        OutboundReply::LocalError(error_body) => {
                            self.observe_deferred(deferred_attempt.as_ref(), if mutating {
                                crate::store::DeferredObservation::TransportLost
                            } else { crate::store::DeferredObservation::PurePostDispatchError }).await;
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
                    if !mutating && deferred_attempt.is_none() {
                        self.outbound.lock().await.remove(&effect);
                        return subc_client_rs::HandlerOutcome::Error {
                            code: "fed_cancelled".to_string(),
                            message: "cancelled by local consumer".to_string(),
                        };
                    }
                }
                () = &mut backstop => {
                    self.observe_deferred(deferred_attempt.as_ref(), crate::store::DeferredObservation::TransportLost).await;
                    if let Some(admission) = mutation.as_mut() {
                        admission.guard.handoff("no terminal arrived before ambiguity backstop");
                    }
                    self.outbound.lock().await.remove(&effect);
                    return self.ambiguous_error(mutating, &effect, "fed_deadline", "no terminal from serving peer within deadline");
                }
            }
        }
    }

    async fn observe_deferred(
        &self,
        attempt: Option<&crate::store::DeferredAttempt>,
        observation: crate::store::DeferredObservation,
    ) {
        if let Some(attempt) = attempt {
            if matches!(
                deferred_activation::classify_observation(&attempt.effect, &observation),
                deferred_activation::ObservationClass::Recorded
                    | deferred_activation::ObservationClass::NotSent
                    | deferred_activation::ObservationClass::Ambiguous
                    | deferred_activation::ObservationClass::CapacityRefused(_)
            ) {
                if let Some(dispatch) = self.claim_names.as_ref() {
                    dispatch.deferred_activation.forget(&attempt.effect);
                }
            }
            let store = Arc::clone(&self.store);
            let attempt = attempt.clone();
            if !matches!(
                run_blocking("deferred observation", move || store
                    .deferred_observe(&attempt, &observation))
                .await,
                Ok(Ok(()))
            ) {
                tracing::error!(target: "runtime", "deferred observation could not be persisted; keeping the request fenced");
            }
            if let Some(dispatch) = self.claim_names.as_ref() {
                dispatch.deferred_activation.wake.notify_one();
            }
        }
    }

    pub(super) fn nonsettling_terminal(terminal: &OutboundTerminal) -> Option<(String, String)> {
        if terminal.body_omitted {
            return Some((
                "fed_dispatch_ambiguous".to_string(),
                "peer replay omitted the terminal body".to_string(),
            ));
        }
        if terminal.kind != CallFrameKind::Error {
            return None;
        }
        let error = serde_json::from_slice::<subc_protocol::ErrorBody>(&terminal.body).ok()?;
        matches!(
            error.code.as_str(),
            "fed_deadline"
                | "fed_cancelled"
                // Two spellings, and they are NOT a migration pair — both are
                // permanent. `fed_session_closed` is a peer SESSION ending with
                // calls in flight (the serving forwarder's per-session
                // teardown). `fed_shutdown` is the peer RUNTIME going away, and
                // is still emitted as a bye code by this daemon's own teardown
                // (`SHUTDOWN_BYE`), where the name is accurate.
                //
                // A peer on an older build also emits `fed_shutdown` for the
                // session case, so this arm cannot distinguish them — but it
                // does not need to: neither is an outcome, so an interrupted
                // call is equally un-settled either way. They differ only in
                // what they tell a human reading a log.
                //
                // Do not delete `fed_shutdown` here as legacy. It has a live
                // meaning of its own.
                //
                // The unknown-code arm of `ledgered_terminal_disposition`
                // already settles any unrecognised `fed_` code as Ambiguous, so
                // neither spelling could fabricate a Recorded outcome even if
                // it were absent here. Listed explicitly anyway: that arm is a
                // general default someone may reasonably narrow later, and on
                // that day every seam relying on it fails at once and silently.
                // An explicit entry fails loudly instead.
                | "fed_session_closed"
                | "fed_shutdown"
                | "fed_dispatch_ambiguous"
                | fed_core::rdv::FED_SUSPENDED_TERMINAL
        )
        .then(|| (error.code, error.message))
    }

    pub(super) fn ledgered_terminal_disposition(
        effect: &EffectRef,
        terminal: &OutboundTerminal,
    ) -> LedgeredTerminalDisposition {
        if terminal.kind != CallFrameKind::Error {
            return LedgeredTerminalDisposition::Recorded;
        }
        let error = match serde_json::from_slice::<subc_protocol::ErrorBody>(&terminal.body) {
            Ok(error) => error,
            Err(error) => {
                tracing::warn!(target: "runtime",
                    "peer returned an undecodable error terminal for ledgered effect {}:{}; settling ambiguous: {error}",
                    effect.incarnation,
                    effect.seq
                );
                return LedgeredTerminalDisposition::Ambiguous;
            }
        };
        match error.code.as_str() {
            "fed_body_too_large" => LedgeredTerminalDisposition::Recorded,
            // Unreachable through `settle_terminal`, which is the only
            // production caller: `nonsettling_terminal` lists this same code and
            // returns before the disposition is consulted, so the advisory path
            // fences the generation and hands off to recovery instead. Kept
            // because the two lists are maintained separately and this classifier
            // is public enough to be called directly -- and because Ambiguous is
            // the only safe answer if that ordering ever changes. Collapsing it
            // to NotSent would tell the origin a possibly-executed mutation was
            // never sent, which is the double-execution direction.
            fed_core::rdv::FED_SUSPENDED_TERMINAL => LedgeredTerminalDisposition::Ambiguous,
            "fed_not_exposed"
            | "fed_unknown_module"
            | "fed_bad_call"
            | "fed_claim_unsupported"
            | "fed_not_deferrable"
            | "fed_deferred_quota_full"
            | "fed_peer_away"
            | "fed_busy"
            | "fed_duplicate_effect"
            | "fed_ledger_full"
            // The serving side sends it only before ledger admission and
            // before the dispatch fence lets the call run (fed-wire §8.8).
            | "fed_not_ready"
            | "fed_target_unavailable"
            | "fed_internal" => LedgeredTerminalDisposition::NotSent,
            "fed_seq_fenced" | "fed_outcome_expired" | "fed_claim_mismatch" => {
                LedgeredTerminalDisposition::Ambiguous
            }
            code if !code.starts_with("fed_") => LedgeredTerminalDisposition::Recorded,
            code => {
                tracing::warn!(target: "runtime",
                    "peer returned unrecognized federation error terminal {code} for ledgered effect {}:{}; settling ambiguous",
                    effect.incarnation,
                    effect.seq
                );
                LedgeredTerminalDisposition::Ambiguous
            }
        }
    }

    async fn settle_terminal(
        &self,
        effect: &EffectRef,
        terminal: &OutboundTerminal,
        mut mutation: MutationAdmission,
    ) -> Result<(), subc_client_rs::HandlerOutcome> {
        if let Some((code, message)) = Self::nonsettling_terminal(terminal) {
            self.health.set_gate_closed_for_peer(
                self.admission
                    .health
                    .as_ref()
                    .expect("peer admission carries its health identity")
                    .1,
                &self.peer_name,
                "peer returned a non-settling terminal",
            );
            self.admission.fence_generation(
                mutation.guard.generation(),
                "peer returned a non-settling terminal",
            );
            mutation
                .guard
                .handoff("non-settling terminal requires recovery");
            return Err(self.ambiguous_error(true, effect, &code, &message));
        }
        let store = Arc::clone(&self.store);
        let admission = Arc::clone(&self.admission);
        let peer_fp = self.peer_fp.clone();
        let durable_effect = effect.clone();
        let disposition = Self::ledgered_terminal_disposition(effect, terminal);
        let kind = terminal.kind;
        let binary = terminal.binary;
        let body = terminal.body.clone();
        let received_code = serde_json::from_slice::<subc_protocol::ErrorBody>(&body)
            .ok()
            .map(|error| error.code);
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
                        kind.as_str(),
                        &body,
                        binary,
                    ),
                    LedgeredTerminalDisposition::NotSent => {
                        store.deferred_settle_not_sent(&durable_effect, received_code.as_deref())
                    }
                    LedgeredTerminalDisposition::Ambiguous => {
                        store.send_log_settle_state(&durable_effect, "ambiguous")
                    }
                };
                match transition {
                    Ok(SettlementTransition::Applied) => match disposition {
                        LedgeredTerminalDisposition::Recorded => {
                            admission.record_origin_terminal(&durable_effect, body.len() as u64)
                        }
                        LedgeredTerminalDisposition::NotSent
                        | LedgeredTerminalDisposition::Ambiguous => {
                            admission.release_origin_reservation(&durable_effect)
                        }
                    },
                    Ok(SettlementTransition::AlreadyTerminal(_)) => {
                        admission.release_origin_reservation(&durable_effect)
                    }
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
                        tracing::error!(target: "runtime", "send-log settle failed: {error}");
                        return Err("send-log settle failed before the terminal could be returned");
                    }
                }
                let generation = mutation.guard.generation();
                mutation.guard.disarm();
                Ok((generation, store.send_log_settled_watermark(&peer_fp)))
            })();
            (mutation, result)
        })
        .await;
        // A panicked unit dropped the guard, which hands the effect to
        // recovery; the terminal is not known to be durable, so it is ambiguous.
        // The guard stays bound until this function returns, as before.
        let (_mutation, result) = match published {
            Ok((mutation, result)) => (Some(mutation), result),
            Err(_) => (
                None,
                Err("send-log settlement failed before the terminal could be returned"),
            ),
        };
        let (generation, watermark) = result
            .map_err(|message| self.ambiguous_error(true, effect, "fed_internal", message))?;
        match watermark {
            Ok(Some(watermark)) => {
                if let Some(session) = self.admission.current_exact_session(generation) {
                    let _ = session.set_watermark(watermark).await;
                }
            }
            Ok(None) => {}
            Err(error) => {
                tracing::error!(target: "runtime", "send-log watermark advance failed: {error}")
            }
        }
        Ok(())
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
        self.handle_attested_request_emitting(
            ctx.route_handle(),
            ctx.cancellation_token(),
            body,
            |notice| async { ctx.emit(notice).await.is_ok() },
        )
        .await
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
            tracing::error!(target: "runtime",
                "re-export route channel {} completed binding without a call surface",
                handle.channel
            );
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
            subc_client_rs::HandlerOutcome::Error {
                code: error_body.code,
                message: error_body.message,
            }
        }
        _ => unreachable!("only terminal call_frame kinds reach the re-export handler"),
    }
}

pub(super) fn with_effect_suffix(message: &str, effect: &EffectRef) -> String {
    format!("{} [effect:{}:{}]", message, effect.incarnation, effect.seq)
}

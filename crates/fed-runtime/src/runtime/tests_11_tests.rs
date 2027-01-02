

    #[cfg(test)]
    #[tokio::test]
    async fn failed_version_replacement_does_not_cache_upgraded_snapshot() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let old = provider_reconcile_test_module();
        link.reconcile_providers(1, vec![old.clone()]).await;

        let mut upgraded = old;
        upgraded.module_version = "2.0.0".to_string();
        let upgraded_hash = module_hash(&upgraded);
        link.disable_fake_provider_spawn();
        link.reconcile_providers(2, vec![upgraded.clone()]).await;

        assert_eq!(link.provider_registration_attempts(), 2);
        link.with_provider_set(|providers| {
            assert_eq!(
                providers.last_applied_generation,
                Some(1),
                "a failed replacement must leave the upgraded snapshot unapplied"
            );
            assert!(
                providers.providers.is_empty(),
                "a failed replacement must not publish a cached upgraded entry"
            );
        });

        link.enable_fake_provider_spawn();
        link.reconcile_providers(2, vec![upgraded]).await;
        assert_eq!(
            link.provider_registration_attempts(),
            3,
            "the identical upgraded snapshot must retry registration after failure"
        );
        link.with_provider_set(|providers| {
            let entry = &providers.providers["registration-race"];
            assert_eq!(entry.module_version, "2.0.0");
            assert_eq!(entry.modules_hash, upgraded_hash);
            assert_eq!(providers.last_applied_generation, Some(2));
        });
        link.teardown_providers().await;
        harness.cleanup();
    }
    #[cfg(test)]
    #[test]
    fn mixed_module_hash_covers_both_surfaces() {
        use std::hash::{Hash as _, Hasher as _};

        fn mixed_module(kind: WireOpKind) -> RemoteModule {
            RemoteModule {
                provides: Vec::new(),
                operation_delivery: Default::default(),
                module_id: "mixed".to_string(),
                module_version: "1".to_string(),
                concurrency: Some(fed_core::catalog::WireConcurrency::Serial),
                tools: vec![fed_core::catalog::RemoteTool {
                    name: "read".to_string(),
                    description: None,
                    execution_mode: WireExecutionMode::Pure,
                    schema: serde_json::json!({"type": "object"}).into(),
                }],
                management: Some(fed_core::catalog::ManagementSurface {
                    operations: vec![fed_core::catalog::ManagementOp {
                        payload_max_bytes: None,
                        name: "admin.write".to_string(),
                        kind,
                    }],
                    config_schema: serde_json::json!({"type": "object"}).into(),
                }),
            }
        }

        let old = mixed_module(WireOpKind::Query);
        let mut legacy = std::collections::hash_map::DefaultHasher::new();
        "mixed".hash(&mut legacy);
        "1".hash(&mut legacy);
        BTreeMap::<String, String>::new().hash(&mut legacy);
        "Some(Serial)".hash(&mut legacy);
        "read".hash(&mut legacy);
        None::<String>.hash(&mut legacy);
        "Pure".hash(&mut legacy);
        let schema = serde_json::json!({"type": "object"}).to_string();
        schema.hash(&mut legacy);
        "admin.write".hash(&mut legacy);
        "Query".hash(&mut legacy);
        schema.hash(&mut legacy);
        assert_eq!(module_hash(&old), legacy.finish());

        let mut changed_operation = mixed_module(WireOpKind::Mutate);
        assert_ne!(
            module_hash(&old),
            module_hash(&changed_operation),
            "a mixed module hash must include management operation kinds"
        );
        assert_ne!(
            ModuleOffer::of(&old),
            ModuleOffer::of(&changed_operation),
            "the handler's offer must show a management Query-to-Mutate flip"
        );

        let changed_operation_hash = module_hash(&changed_operation);
        changed_operation.management.as_mut().unwrap().config_schema =
            serde_json::json!({"type": "object", "required": ["token"]}).into();
        assert_ne!(
            changed_operation_hash,
            module_hash(&changed_operation),
            "a mixed module hash must include the management config schema"
        );
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provider_task_termination_and_deferred_replay_are_bounded() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let generation = harness.admission.register_provider();
        assert!(harness.admission.activate_provider(generation));
        struct BlockingDropFuture {
            polled: Option<std::sync::mpsc::Sender<()>>,
            release: std::sync::mpsc::Receiver<()>,
        }
        impl std::future::Future for BlockingDropFuture {
            type Output = ();

            fn poll(
                mut self: std::pin::Pin<&mut Self>,
                _context: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Self::Output> {
                if let Some(polled) = self.polled.take() {
                    polled.send(()).unwrap();
                }
                std::task::Poll::Pending
            }
        }
        impl Drop for BlockingDropFuture {
            fn drop(&mut self) {
                self.release.recv().unwrap();
            }
        }

        let (polled_tx, polled_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let termination = ProviderTaskTermination {
            admission: Arc::clone(&harness.admission),
            generation,
            repair: None,
        };
        let blocked_task = tokio::spawn(ProviderServeTask::new(
            BlockingDropFuture {
                polled: Some(polled_tx),
                release: release_rx,
            },
            termination,
        ));
        tokio::task::spawn_blocking(move || polled_rx.recv().unwrap())
            .await
            .unwrap();
        harness.admission.freeze_provider(generation);
        let started = Instant::now();
        // The task's drop blocks until `release_tx` fires, which happens only
        // after this drain returns. So the drain returning at all proves it
        // gave up at its deadline instead of waiting for the task. The timeout
        // only turns a broken drain into a named failure; it is not a
        // measurement, because a loaded machine can stretch any real-clock
        // bound.
        let drained = tokio::time::timeout(
            Duration::from_secs(30),
            drain_provider_generation(
                &harness.admission,
                generation,
                blocked_task,
                started + Duration::from_millis(25),
                Duration::from_millis(25),
            ),
        )
        .await
        .expect("serve-task termination waited for the task instead of the freeze-time deadline");
        assert_eq!(
            drained, None,
            "an unacknowledged serve-task abort must exhaust the bounded drain"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(25),
            "the drain gave up before its graceful deadline"
        );

        defer_provider_replacement(Arc::clone(&harness.admission), generation);
        assert!(
            harness.admission.pure_facts().is_some(),
            "deferred replacement must not fence before the old generation is quiescent"
        );
        let premature_generation = harness.admission.register_provider();
        assert!(
            !harness.admission.activate_provider(premature_generation),
            "a premature catalog replay must remain blocked by the draining generation"
        );
        harness.admission.abandon_provider(premature_generation);

        release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(30), async {
            while harness.admission.pure_facts().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("retirement completion did not re-fence for catalog replay");
        assert!(harness
            .admission
            .bind_session(harness.handle.clone(), &harness.negotiated, false)
            .is_some());
        let replay_generation = harness.admission.register_provider();
        assert!(
            harness.admission.activate_provider(replay_generation),
            "post-quiescence catalog replay must activate the replacement"
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn reexport_handler_does_not_advertise_consent_control_ops() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let handler = reexport::SharedProviderHandler(harness.provider_handler(300_000));
        assert!(subc_client_rs::ModuleHandler::control_ops(&handler).is_empty());
        harness.cleanup();
    }

    #[cfg(test)]
    #[tokio::test]
    async fn provider_drain_force_cancels_accepted_future_before_fresh_activation() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let handler = harness.provider_handler(300_000);
        let old_generation = handler.provider_generation;
        let request = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_provider_request(
                        CancellationToken::new(),
                        CallSurfaceKind::Tool,
                        call_body("pure"),
                    )
                    .await
            }
        });
        let frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let (effect, mutating, _) = take_call(frame);
        assert_eq!(mutating, Some(false));
        assert!(harness.store.send_log_get(&effect).unwrap().is_none());

        harness.admission.freeze_provider(old_generation);
        harness.admission.provider_task_terminated(old_generation);
        let fresh_generation = harness.admission.register_provider();
        assert!(
            !harness.admission.activate_provider(fresh_generation),
            "a fresh provider must remain frozen while an old accepted future is live"
        );

        let forced = drain_provider_requests(
            &harness.admission,
            old_generation,
            Instant::now() + Duration::from_millis(25),
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(forced, Some(true), "drain expiry must request force-cancel");
        assert_eq!(
            request.await.unwrap(),
            subc_client_rs::HandlerOutcome::Error {
                code: "fed_partition".to_string(),
                message: format!(
                    "re-export provider generation was force-cancelled during drain [effect:{}:{}]",
                    effect.incarnation, effect.seq
                ),
            },
            "force-cancel must name the written pure call"
        );
        assert!(
            harness.admission.activate_provider(fresh_generation),
            "fresh activation is allowed only after old-generation quiescence"
        );
        assert!(harness.admission.retire_provider(old_generation));
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn mutating_provider_force_cancel_hands_intent_to_recovery() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let handler = harness.provider_handler(300_000);
        let generation = handler.provider_generation;
        let request = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_provider_request(
                        CancellationToken::new(),
                        CallSurfaceKind::Tool,
                        call_body("mutate"),
                    )
                    .await
            }
        });
        let frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let (effect, mutating, _) = take_call(frame);
        assert_eq!(mutating, Some(true));
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );

        harness.admission.freeze_provider(generation);
        harness.admission.provider_task_terminated(generation);
        let forced = drain_provider_requests(
            &harness.admission,
            generation,
            Instant::now() + Duration::from_millis(25),
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(
            forced, None,
            "the recovery-owned mutation remains non-quiescent after force cancellation"
        );
        assert_eq!(
            request.await.unwrap(),
            subc_client_rs::HandlerOutcome::Error {
                code: "fed_partition".to_string(),
                message: format!(
                    "re-export provider generation was force-cancelled during drain [effect:{}:{}]",
                    effect.incarnation, effect.seq
                ),
            }
        );
        let row = harness.store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(
            row.state, "intent",
            "dropping a mutating outcome wait must preserve the durable intent for recovery"
        );
        assert!(
            harness.admission.owns_recovery(&effect),
            "the dropped mutation guard must hand the unsettled effect to recovery"
        );
        harness.admission.resolve_recovery(&effect);
        assert!(harness.admission.retire_provider(generation));
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn ledgered_call_force_cancelled_by_provider_drain_reports_effect_id() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let handler = harness.provider_handler(300_000);
        let generation = handler.provider_generation;
        let request = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_provider_request(
                        CancellationToken::new(),
                        CallSurfaceKind::Tool,
                        call_body("mutate"),
                    )
                    .await
            }
        });
        // Barrier: the call frame reaching the peer proves the seq was minted,
        // the intent row committed, and the request is parked in its outcome wait.
        let frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let (effect, mutating, _) = take_call(frame);
        assert_eq!(mutating, Some(true));

        harness.admission.force_cancel_provider(generation);
        assert_eq!(
            request.await.unwrap(),
            subc_client_rs::HandlerOutcome::Error {
                code: "fed_partition".to_string(),
                message: format!(
                    "re-export provider generation was force-cancelled during drain [effect:{}:{}]",
                    effect.incarnation, effect.seq
                ),
            },
            "a force-cancelled ledgered call must name its effect for later reconciliation"
        );
        let row = harness.store.send_log_get(&effect).unwrap().unwrap();
        assert!(
            matches!(row.state.as_str(), "intent" | "sent"),
            "force cancellation must leave the durable row unsettled, got {}",
            row.state
        );
        assert!(
            harness.admission.owns_recovery(&effect),
            "the unsettled effect must be handed to recovery, not settled or leaked"
        );
        harness.admission.resolve_recovery(&effect);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn force_cancelled_pure_provider_request_releases_outbound_entry() {
        for mutating in [false, true] {
            let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
            let handler = harness.provider_handler(300_000);
            let generation = handler.provider_generation;
            let request = tokio::spawn(async move {
                handler
                    .handle_provider_request(
                        CancellationToken::new(),
                        CallSurfaceKind::Tool,
                        call_body(if mutating { "mutate" } else { "pure" }),
                    )
                    .await
            });
            let (effect, _, _) =
                take_call(harness.next_peer_call_frame(Duration::from_secs(30)).await);
            assert_eq!(harness.outbound.lock().await.len(), 1);
            harness.admission.force_cancel_provider(generation);
            request.await.unwrap();
            assert!(
                harness.outbound.lock().await.is_empty(),
                "force-cancel must release the abandoned outbound waiter"
            );
            assert!(!harness.handle.is_closed() || mutating);
            if mutating {
                assert!(harness.admission.owns_recovery(&effect));
                assert_eq!(
                    harness.store.send_log_get(&effect).unwrap().unwrap().state,
                    "intent"
                );
            }
            harness.cleanup();
        }
    }
    #[cfg(test)]
    #[tokio::test]
    async fn origin_call_metadata_preserves_legacy_name_and_mutability_classification() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let tool_handler = harness.handler(true, 300_000);
        let management_handler = harness.management_handler(true, 300_000);
        // A body whose name can't be read has no listed pure name, so it is
        // sent as a change request; only a name listed as pure goes out pure.
        let cases = [
            (
                CallSurfaceKind::Tool,
                br#"{"name":"mutate","arguments":{"nested":[1,2,3]}}"#.as_slice(),
                Some("mutate"),
                true,
            ),
            (
                CallSurfaceKind::Tool,
                br#"{"name":"pure","arguments":null}"#.as_slice(),
                Some("pure"),
                false,
            ),
            (
                CallSurfaceKind::Tool,
                br#"{"arguments":{"name":"mutate"}}"#.as_slice(),
                None,
                true,
            ),
            (
                CallSurfaceKind::Tool,
                br#"{"name":42,"arguments":[]}"#.as_slice(),
                None,
                true,
            ),
            (
                CallSurfaceKind::Tool,
                br#"{"name":"pure","name":"mutate"}"#.as_slice(),
                Some("mutate"),
                true,
            ),
            (
                CallSurfaceKind::Tool,
                br#"{"name":"mutate","name":{"nested":"not a string"}}"#.as_slice(),
                None,
                true,
            ),
            (
                CallSurfaceKind::Tool,
                br#"{"na\u006de":"mu\u0074ate"}"#.as_slice(),
                Some("mutate"),
                true,
            ),
            (
                CallSurfaceKind::Tool,
                br#"{"name":"mutate","arguments":[}"#.as_slice(),
                None,
                true,
            ),
            (
                CallSurfaceKind::Tool,
                br#"{"name":"mutate"} trailing"#.as_slice(),
                None,
                true,
            ),
            (
                CallSurfaceKind::Tool,
                br#"["mutate"]"#.as_slice(),
                None,
                true,
            ),
            (
                CallSurfaceKind::Management,
                br#"{"method":"usage.reset","arguments":{}}"#.as_slice(),
                Some("usage.reset"),
                true,
            ),
            (
                CallSurfaceKind::Management,
                br#"{"method":"usage.get"}"#.as_slice(),
                Some("usage.get"),
                false,
            ),
            (
                CallSurfaceKind::Management,
                br#"{"name":"usage.reset"}"#.as_slice(),
                None,
                true,
            ),
        ];

        for (surface, body, expected_name, expected_mutating) in cases {
            let name_field = match surface {
                CallSurfaceKind::Tool => "name",
                CallSurfaceKind::Management => "method",
            };
            let legacy_name = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|value| {
                    value
                        .get(name_field)
                        .and_then(|name| name.as_str())
                        .map(str::to_string)
                });
            let handler = match surface {
                CallSurfaceKind::Tool => &tool_handler,
                CallSurfaceKind::Management => &management_handler,
            };
            let actual = handler.origin_call_mutability(&handler.offer.get(), surface, body);
            assert_eq!(legacy_name.as_deref(), expected_name, "legacy case changed");
            assert_eq!(actual.0, legacy_name, "name parity failed for {body:?}");
            assert_eq!(
                actual.1, expected_mutating,
                "mutability parity failed for {body:?}"
            );
        }
        harness.cleanup();
    }
    #[cfg(test)]
    #[test]
    fn origin_call_metadata_skips_multi_megabyte_arguments_without_owning_tree() {
        use serde::de::{
            value::{BorrowedStrDeserializer, Error as ValueError},
            Error as _, IntoDeserializer,
        };

        let mut body = br#"{"name":"mutate","arguments":{"blob":""#.to_vec();
        body.extend(std::iter::repeat_n(b'x', 4 * 1024 * 1024));
        body.extend_from_slice(br#""}}"#);
        let metadata = parse_origin_call_metadata(&body, "name");
        assert_eq!(metadata.call_name.as_deref(), Some("mutate"));
        assert_eq!(metadata.owned_name_bytes, "mutate".len());
        assert_eq!(metadata.ignored_top_level_values, 1);

        struct IgnoredOnly;

        impl<'de> Deserializer<'de> for IgnoredOnly {
            type Error = ValueError;

            fn deserialize_any<V>(self, _visitor: V) -> Result<V::Value, Self::Error>
            where
                V: Visitor<'de>,
            {
                Err(ValueError::custom(
                    "unknown argument was deserialized instead of ignored",
                ))
            }

            fn deserialize_ignored_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
            where
                V: Visitor<'de>,
            {
                visitor.visit_unit()
            }

            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string
                bytes byte_buf option unit unit_struct newtype_struct seq tuple
                tuple_struct map struct enum identifier
            }
        }

        struct MetadataProbeMap {
            next: usize,
        }

        impl<'de> MapAccess<'de> for MetadataProbeMap {
            type Error = ValueError;

            fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error>
            where
                K: DeserializeSeed<'de>,
            {
                let key = match self.next {
                    0 => "name",
                    1 => "arguments",
                    _ => return Ok(None),
                };
                seed.deserialize(BorrowedStrDeserializer::new(key))
                    .map(Some)
            }

            fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
            where
                V: DeserializeSeed<'de>,
            {
                match self.next {
                    0 => {
                        self.next += 1;
                        seed.deserialize("mutate".into_deserializer())
                    }
                    1 => {
                        self.next += 1;
                        seed.deserialize(IgnoredOnly)
                    }
                    _ => unreachable!("value requested without a key"),
                }
            }
        }

        let probed = OriginCallMetadataVisitor { name_field: "name" }
            .visit_map(MetadataProbeMap { next: 0 })
            .expect("unknown argument must use IgnoredAny");
        assert_eq!(probed.call_name.as_deref(), Some("mutate"));
        assert_eq!(probed.ignored_top_level_values, 1);
    }
    #[cfg(test)]
    #[tokio::test]
    async fn over_cap_origin_body_is_rejected_before_metadata_decode() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let handler = harness.provider_handler(300_000);
        let before = handler.metadata_parse_count.load(Ordering::Relaxed);
        let body = vec![b'x'; DEFAULT_MAX_BODY_BYTES as usize + 1];

        let outcome = handler
            .handle_provider_request(CancellationToken::new(), CallSurfaceKind::Tool, body)
            .await;

        assert!(matches!(
            outcome,
            subc_client_rs::HandlerOutcome::Error { ref code, .. }
                if code == "fed_body_too_large"
        ));
        assert_eq!(
            handler.metadata_parse_count.load(Ordering::Relaxed),
            before,
            "over-cap request reached metadata decoding"
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn pure_effects_call_skips_send_log_and_marks_wire_non_mutating() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("pure"))
                    .await
            }
        });

        let frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let (effect, mutating, watermark) = take_call(frame);
        assert_eq!(mutating, Some(false));
        assert_eq!(watermark, None);
        assert!(harness.store.send_log_get(&effect).unwrap().is_none());

        harness
            .send_terminal(&effect, "response", b"pure-ok".to_vec())
            .await;
        assert_eq!(
            task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"pure-ok".to_vec())
        );
        assert!(harness.store.send_log_get(&effect).unwrap().is_none());
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn mixed_provider_demuxes_each_bound_channel_to_its_surface() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.provider_handler(300_000);
        handler.offer.change(|offer| {
            offer
                .ops_modes
                .insert("usage.get".to_string(), WireOpKind::Query);
        });
        handler
            .bind_surface(
                11,
                &subc_protocol::RouteTarget::ToolProvider {
                    module_id: "fed:peer:remote".to_string(),
                },
            )
            .unwrap();
        handler
            .bind_surface(
                12,
                &subc_protocol::RouteTarget::ManagementSurface {
                    module_id: "fed:peer:remote".to_string(),
                },
            )
            .unwrap();

        let tool_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_bound_request(11, CancellationToken::new(), call_body("pure"))
                    .await
            }
        });
        let management_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_bound_request(
                        12,
                        CancellationToken::new(),
                        management_call_body("usage.get"),
                    )
                    .await
            }
        });

        let mut saw_tool = false;
        let mut saw_management = false;
        for _ in 0..2 {
            let frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
            let body: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
            let (effect, surface, mutating, watermark) = take_call_surface(frame);
            assert_eq!(mutating, Some(false));
            assert_eq!(watermark, None);
            match surface {
                CallSurface::Tool => {
                    saw_tool = true;
                    assert_eq!(body["name"], "pure");
                }
                CallSurface::Management => {
                    saw_management = true;
                    assert_eq!(body["method"], "usage.get");
                }
                CallSurface::Unknown(raw) => panic!("unexpected surface {raw}"),
            }
            harness
                .send_terminal(&effect, "response", b"ok".to_vec())
                .await;
        }
        assert!(saw_tool && saw_management);
        assert_eq!(
            tool_task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"ok".to_vec())
        );
        assert_eq!(
            management_task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"ok".to_vec())
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn remote_tools_off_refuses_bound_tool_call_but_allows_management() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (settings_tx, settings_rx) = watch::channel(None);
        harness.settings = Some(settings_rx);
        let _pump = harness.spawn_origin_pump();
        let handler = harness.provider_handler(300_000);
        handler.offer.change(|offer| {
            offer.ops_modes.insert("usage.get".into(), WireOpKind::Query);
        });
        handler
            .bind_surface(
                11,
                &subc_protocol::RouteTarget::ToolProvider {
                    module_id: "fed:peer:remote".into(),
                },
            )
            .unwrap();
        handler
            .bind_surface(
                12,
                &subc_protocol::RouteTarget::ManagementSurface {
                    module_id: "fed:peer:remote".into(),
                },
            )
            .unwrap();

        let mut settings = crate::settings::Settings::default();
        settings.live.access.remote_tools_enabled = false;
        settings_tx.send_replace(Some(settings));
        let tool_call =
            handler.handle_bound_request(11, CancellationToken::new(), call_body("mutate"));
        tokio::pin!(tool_call);
        let refusal = tokio::select! {
            outcome = &mut tool_call => outcome,
            frame = harness.next_peer_call_frame(Duration::from_secs(30)) => {
                panic!("refused tool call reached the peer: {frame:?}");
            }
        };
        assert_eq!(
            refusal,
            subc_client_rs::HandlerOutcome::Error {
                code: "fed_remote_tools_off".into(),
                message: "Tools on other computers are off on this computer.".into(),
            }
        );
        assert_eq!(
            handler.explain_refusal(refusal, fed_core::causes::CallSource::UnaryTerminal),
            subc_client_rs::HandlerOutcome::ErrorWithDetail {
                code: "fed_remote_tools_off".into(),
                message: "Tools on other computers are off on this computer.".into(),
                detail: serde_json::json!({"causes": [
                    {"code": "remote_tools_off", "group": "settings", "started": "no"}
                ]}),
            }
        );
        assert!(harness.no_peer_frame_for(Duration::from_millis(100)).await);
        assert!(harness
            .store
            .send_log_unsettled_for_peer(&harness.peer_fp)
            .unwrap()
            .is_empty());

        let management = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_bound_request(
                        12,
                        CancellationToken::new(),
                        management_call_body("usage.get"),
                    )
                    .await
            }
        });
        let frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let (effect, surface, mutating, _) = take_call_surface(frame);
        assert_eq!(surface, CallSurface::Management);
        assert_eq!(mutating, Some(false));
        harness
            .send_terminal(&effect, "response", b"ok".to_vec())
            .await;
        assert_eq!(
            management.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"ok".to_vec())
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn vault_reexport_requires_attested_vault_on_bind_and_every_call() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let mut handler = harness.provider_handler(5_000);
        Arc::get_mut(&mut handler).unwrap().remote_module = "claustrum".into();
        let handle = subc_client_rs::RouteHandle::detached(11, 1);
        let target = subc_protocol::RouteTarget::ManagementSurface {
            module_id: "fed:peer:claustrum".into(),
        };
        for principal in [
            None,
            Some(subc_protocol::Principal::Direct),
            Some(subc_protocol::Principal::Unverified),
            Some(subc_protocol::Principal::Reserved {
                module_id: "occipital".into(),
            }),
            Some(subc_protocol::Principal::Reserved {
                module_id: "callosum".into(),
            }),
        ] {
            assert!(handler
                .bind_attested_surface(handle, &target, principal.as_ref())
                .is_err());
            assert!(
                matches!(handler.handle_attested_request(handle, CancellationToken::new(), management_call_body("credential.public_key")).await, subc_client_rs::HandlerOutcome::Error { code, .. } if code == "fed_not_authorized")
            );
        }
        let principal = subc_protocol::Principal::Reserved {
            module_id: "claustrum".into(),
        };
        handler
            .bind_attested_surface(handle, &target, Some(&principal))
            .unwrap();
        let other_epoch = subc_client_rs::RouteHandle::detached(11, 2);
        assert!(
            matches!(handler.handle_attested_request(other_epoch, CancellationToken::new(), vec![]).await, subc_client_rs::HandlerOutcome::Error { code, .. } if code == "fed_not_authorized")
        );
        assert!(handler
            .bind_attested_surface(handle, &target, None)
            .is_err());
        assert!(
            matches!(handler.handle_attested_request(handle, CancellationToken::new(), vec![]).await, subc_client_rs::HandlerOutcome::Error { code, .. } if code == "fed_not_authorized")
        );
        assert!(harness.no_peer_frame_for(Duration::from_millis(50)).await);
        // Initialize all route-bind state before the successful call, rather than
        // only its vault-caller authorization: an unbound route must not dispatch.
        let decision = subc_client_rs::ModuleHandler::on_bind(
            handler.as_ref(),
            &subc_client_rs::RouteBindRequest::new(
                handle,
                target,
                subc_protocol::BindIdentity::new("vault-test", "vault-test"),
            )
            .with_principal(principal),
        )
        .await;
        assert_eq!(
            format!("{decision:?}"),
            format!("{:?}", subc_client_rs::BindDecision::accept())
        );
        let _pump = harness.spawn_origin_pump();
        let task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_attested_request(
                        handle,
                        CancellationToken::new(),
                        management_call_body("credential.public_key"),
                    )
                    .await
            }
        });
        let frame = harness.next_peer_call_frame(Duration::from_secs(10)).await;
        let (effect, surface, _, _) = take_call_surface(frame);
        assert_eq!(surface, CallSurface::Management);
        harness
            .send_terminal(&effect, "response", b"ok".to_vec())
            .await;
        assert_eq!(
            task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"ok".to_vec())
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn poisoned_vault_caller_authorization_refuses_binds_and_requests() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let mut handler = harness.provider_handler(5_000);
        Arc::get_mut(&mut handler).unwrap().remote_module = "claustrum".into();
        let handle = subc_client_rs::RouteHandle::detached(11, 1);
        let target = subc_protocol::RouteTarget::ManagementSurface {
            module_id: "fed:peer:claustrum".into(),
        };
        let principal = subc_protocol::Principal::Reserved {
            module_id: "claustrum".into(),
        };
        let refusal = subc_client_rs::HandlerOutcome::Error {
            code: "fed_not_authorized".into(),
            message: "vault re-exports require reserved:claustrum".into(),
        };
        handler
            .bind_attested_surface(handle, &target, Some(&principal))
            .unwrap();
        subc_client_rs::ModuleHandler::on_route_gone(handler.as_ref(), &handle).await;
        assert_eq!(
            handler
                .handle_attested_request(handle, CancellationToken::new(), vec![])
                .await,
            refusal
        );
        handler
            .bind_attested_surface(handle, &target, Some(&principal))
            .unwrap();
        assert!(std::thread::spawn({
            let handler = Arc::clone(&handler);
            move || {
                let _guard = handler.vault_callers.lock().unwrap();
                panic!("poison vault caller authorization");
            }
        })
        .join()
        .is_err());
        assert!(handler.vault_callers.is_poisoned());

        // Even a previously authorized route must refuse before parsing its body.
        assert_eq!(
            handler
                .handle_attested_request(handle, CancellationToken::new(), b"not-json".to_vec())
                .await,
            refusal
        );
        assert_eq!(
            handler.bind_attested_surface(
                subc_client_rs::RouteHandle::detached(12, 1),
                &target,
                Some(&principal)
            ),
            Err((
                "fed_not_authorized",
                "vault re-exports require reserved:claustrum"
            ))
        );
        subc_client_rs::ModuleHandler::on_route_gone(handler.as_ref(), &handle).await;
        assert_eq!(
            handler
                .handle_attested_request(handle, CancellationToken::new(), vec![])
                .await,
            refusal
        );
        assert!(harness.no_peer_frame_for(Duration::from_millis(50)).await);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn mixed_provider_ledgers_mutations_on_both_bound_surfaces() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.provider_handler(300_000);
        handler.offer.change(|offer| {
            offer
                .ops_modes
                .insert("usage.reset".to_string(), WireOpKind::Mutate);
        });
        handler
            .bind_surface(
                21,
                &subc_protocol::RouteTarget::ToolProvider {
                    module_id: "fed:peer:remote".to_string(),
                },
            )
            .unwrap();
        handler
            .bind_surface(
                22,
                &subc_protocol::RouteTarget::ManagementSurface {
                    module_id: "fed:peer:remote".to_string(),
                },
            )
            .unwrap();

        let tool_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_bound_request(21, CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        let tool_frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let (tool_effect, tool_surface, tool_mutating, _) = take_call_surface(tool_frame);
        assert_eq!(tool_surface, CallSurface::Tool);
        assert_eq!(tool_mutating, Some(true));
        harness
            .send_terminal(&tool_effect, "response", b"tool-ok".to_vec())
            .await;
        assert_eq!(
            tool_task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"tool-ok".to_vec())
        );
        assert_eq!(
            harness
                .store
                .send_log_get(&tool_effect)
                .unwrap()
                .unwrap()
                .state,
            "recorded"
        );

        let management_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_bound_request(
                        22,
                        CancellationToken::new(),
                        management_call_body("usage.reset"),
                    )
                    .await
            }
        });
        let management_frame = loop {
            let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
            if matches!(frame.header, FedHeader::Call { .. }) {
                break frame;
            }
        };
        let (management_effect, management_surface, management_mutating, watermark) =
            take_call_surface(management_frame);
        assert_eq!(management_surface, CallSurface::Management);
        assert_eq!(management_mutating, Some(true));
        assert_eq!(watermark, Some(tool_effect));
        harness
            .send_terminal(&management_effect, "response", b"management-ok".to_vec())
            .await;
        assert_eq!(
            management_task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"management-ok".to_vec())
        );
        assert_eq!(
            harness
                .store
                .send_log_get(&management_effect)
                .unwrap()
                .unwrap()
                .state,
            "recorded"
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn management_query_call_skips_send_log_and_uses_management_surface() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.management_handler(true, 300_000);
        let task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), management_call_body("usage.get"))
                    .await
            }
        });

        let frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let (effect, surface, mutating, watermark) = take_call_surface(frame);
        assert_eq!(surface, CallSurface::Management);
        assert_eq!(mutating, Some(false));
        assert_eq!(watermark, None);
        assert!(harness.store.send_log_get(&effect).unwrap().is_none());

        harness
            .send_terminal(&effect, "response", b"usage-ok".to_vec())
            .await;
        assert_eq!(
            task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"usage-ok".to_vec())
        );
        assert!(harness.store.send_log_get(&effect).unwrap().is_none());
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn management_mutation_without_effects_is_local_error_with_zero_wire_and_zero_rows() {
        let mut harness = Harness::new(&[]).await;
        let handler = harness.management_handler(false, 300_000);
        let outcome = handler
            .handle_request(
                CancellationToken::new(),
                management_call_body("usage.reset"),
            )
            .await;
        assert!(matches!(
            outcome,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_effects_unsupported"
        ));
        assert!(harness.no_peer_frame_for(Duration::from_millis(50)).await);
        assert!(harness.store.send_log_unsettled().unwrap().is_empty());
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn mutating_without_effects_is_local_error_with_zero_wire_and_zero_rows() {
        let mut harness = Harness::new(&[]).await;
        let handler = harness.handler(false, 300_000);
        let outcome = handler
            .handle_request(CancellationToken::new(), call_body("mutate"))
            .await;
        assert!(matches!(
            outcome,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_effects_unsupported"
        ));
        assert!(harness.no_peer_frame_for(Duration::from_millis(50)).await);
        assert!(harness.store.send_log_unsettled().unwrap().is_empty());
        harness.cleanup();
    }
    /// A panic in the intent unit after the intent is durable: the call must
    /// not reach the wire, the row stays `intent` for recovery, and the local
    /// caller gets the ambiguous answer naming the effect (the handler used to
    /// panic here instead of answering).
    #[cfg(test)]
    #[tokio::test]
    async fn mutating_intent_hook_panic_answers_ambiguous_before_wire_bytes() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        harness
            .store
            .fault_hooks()
            .arm(FaultPoint::AfterIntentFsyncBeforeSend);
        let outcome = handler
            .handle_request(CancellationToken::new(), call_body("mutate"))
            .await;

        assert!(harness.no_peer_frame_for(Duration::from_millis(50)).await);
        let rows = harness.store.send_log_unsettled().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, "intent");
        let effect = EffectRef {
            incarnation: rows[0].incarnation.clone(),
            seq: rows[0].seq,
        };
        assert_eq!(
            outcome,
            subc_client_rs::HandlerOutcome::Error {
                code: "fed_internal".to_string(),
                message: with_effect_suffix("send-log intent publication failed", &effect),
            }
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn ledger_full_terminal_settles_not_sent_and_advances_watermark() {
        let mut origin = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = origin.spawn_origin_pump();
        let handler = origin.handler(true, 300_000);
        let request = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await
        });
        let mut inbound = origin.next_peer_call_frame(Duration::from_secs(30)).await;
        let effect = match &inbound.header {
            FedHeader::Call { effect, .. } => effect.clone(),
            other => panic!("expected call, got {other:?}"),
        };
        let fallback_watermark = EffectRef {
            incarnation: effect.incarnation.clone(),
            seq: effect.seq,
        };
        match &mut inbound.header {
            FedHeader::Call {
                confirmed_watermark,
                ..
            } => *confirmed_watermark = Some(fallback_watermark.clone()),
            _ => unreachable!(),
        }

        let mut serving = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        // The origin's incarnation already has serving-ledger state here: a
        // watermark is recorded only for an incarnation the server holds
        // state for, and this test checks the refusal path still records it.
        serving
            .store
            .ledger_meta_set(
                &serving.peer_fp,
                &fallback_watermark.incarnation,
                &crate::store::LedgerMeta::default(),
            )
            .unwrap();
        let (session, forwarder, retention, mut terminals) = serving_path(&mut serving);
        let quota = session.peer().max_ledger_bytes_per_peer;
        let filler = EffectRef {
            incarnation: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee".to_string(),
            seq: 1,
        };
        serving
            .store
            .ledger_admit_typed(
                &serving.peer_fp,
                &filler,
                quota,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        assert_eq!(
            serving
                .store
                .ledger_usage(&serving.peer_fp)
                .unwrap()
                .settled_bytes,
            0,
            "quota must be full from prospective reservations rather than stored bodies"
        );

        session
            .on_frame(inbound, &forwarder, &retention, &mut terminals)
            .await;
        let refusal = timeout(Duration::from_secs(30), terminals.recv())
            .await
            .expect("serving refusal timed out")
            .expect("serving terminal channel closed");
        assert_eq!(refusal.kind, "error");
        let refusal_body: subc_protocol::ErrorBody = serde_json::from_slice(&refusal.body).unwrap();
        assert_eq!(refusal_body.code, "fed_ledger_full");
        assert_eq!(forwarder.in_flight(), 0);
        let serving_health = serving.health.snapshot();
        let capacity = &serving_health["peers"]["peer"]["ledger_capacity"];
        assert_eq!(capacity["reservation_full_observed"], true);
        assert_eq!(
            capacity["refuses_changes"], false,
            "the change under way gives its reservation back when it finishes"
        );
        assert!(capacity["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| warning == "observed_reservation_pressure_below_execution_target"));
        assert_eq!(
            serving
                .store
                .ledger_lookup(&serving.peer_fp, &effect)
                .unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true
            },
            "prospective quota refusal must not insert a serving row"
        );
        assert_eq!(
            serving
                .store
                .ledger_meta_get(&serving.peer_fp, &fallback_watermark.incarnation)
                .unwrap()
                .unwrap()
                .confirmed_watermark_seq,
            Some(fallback_watermark.seq),
            "the read-first refusal fallback must preserve the origin watermark"
        );

        origin
            .send_terminal(&effect, refusal.kind, refusal.body)
            .await;
        let outcome = timeout(Duration::from_secs(30), request)
            .await
            .expect("ledger-full terminal should complete the origin call")
            .unwrap();
        assert!(matches!(
            outcome,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_ledger_full"
        ));
        let row = origin.store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(row.state, "not_sent");
        assert_eq!(row.outcome_kind, None);
        assert_eq!(row.outcome_body, None);
        assert_eq!(
            origin
                .store
                .send_log_settled_watermark(&origin.peer_fp)
                .unwrap(),
            Some(effect.clone())
        );
        assert!(origin.admission.obligations_clear());

        origin
            .wait_for_peer_watermark(&effect, Duration::from_secs(30))
            .await;
        forwarder.shutdown();
        drop(retention);
        drop(forwarder);
        serving.cleanup();
        origin.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn proof_of_nonexecution_terminals_settle_not_sent() {
        for code in [
            "fed_not_exposed",
            "fed_busy",
            "fed_duplicate_effect",
            // Sent only before ledger admission and before dispatch.
            "fed_not_ready",
        ] {
            let (harness, effect, outcome, _) = run_ledgered_error_terminal(code).await;
            assert!(matches!(
                outcome,
                subc_client_rs::HandlerOutcome::Error { code: ref outcome_code, .. }
                    if outcome_code == code
            ));
            let row = harness.store.send_log_get(&effect).unwrap().unwrap();
            assert_eq!(row.state, "not_sent", "wrong disposition for {code}");
            assert_eq!(row.outcome_kind, None);
            assert_eq!(row.outcome_body, None);
            assert!(harness.admission.obligations_clear());
            harness.cleanup();
        }
    }
    #[cfg(test)]
    #[test]
    fn reserved_module_error_vector_stays_recorded_at_origin() {
        let raw = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../test-vectors/fed-wire/module-error-relay.jsonl"),
        )
        .expect("fed-wire module-error relay vector must be present");
        let vectors: Vec<serde_json::Value> = raw
            .lines()
            .filter(|line| !line.trim_start().starts_with("//") && !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("module-error relay vector must parse"))
            .collect();
        assert_eq!(
            vectors.len(),
            1,
            "vector count is pinned so a truncated file fails loudly"
        );
        let vector = &vectors[0];
        assert_eq!(vector["module_error"]["code"], "fed_busy");
        assert_eq!(vector["terminal"]["kind"], "error");
        let terminal = OutboundTerminal {
            binary: false,
            kind: CallFrameKind::Error,
            body: serde_json::to_vec(&vector["terminal"]["body"])
                .expect("vector terminal body must serialize"),
            body_omitted: false,
        };
        let effect = EffectRef {
            incarnation: "6f2c1d90-4b7a-4c1e-9f83-2a5d7e0c1b64".to_string(),
            seq: 7,
        };

        assert_eq!(
            ReexportHandler::ledgered_terminal_disposition(&effect, &terminal),
            LedgeredTerminalDisposition::Recorded,
            "the serving-authored executor_error must not become an origin not_sent proof"
        );
        // The caller learns that the module's own code was a reserved one, but only as
        // the detail of a failure.
        assert!(matches!(
            terminal_to_handler_outcome(terminal),
            subc_client_rs::HandlerOutcome::ErrorWithDetail { code, detail, .. }
                if code == "executor_error" && detail["code"] == "fed_busy"
        ));
    }
    /// The suspended terminal is ambiguous BY BOTH ROUTES.
    ///
    /// Effect-collapse found this arm surviving: rewriting it to `NotSent` left
    /// the whole suite green. It is not a hole -- `nonsettling_terminal` lists
    /// the same code and returns from `settle_terminal` before the disposition
    /// is consulted -- but the two lists are maintained separately, and if the
    /// code were ever dropped from the advisory list this arm becomes the only
    /// thing standing between a possibly-executed mutation and a `not_sent`
    /// settlement, which is the double-execution direction.
    ///
    /// So this pins BOTH: the advisory list still claims it, and the classifier
    /// still answers Ambiguous if it ever stops claiming it.
    #[cfg(test)]
    #[test]
    fn suspended_terminal_is_ambiguous_by_both_routes() {
        let effect = EffectRef {
            incarnation: "6f2c1d90-4b7a-4c1e-9f83-2a5d7e0c1b64".to_string(),
            seq: 7,
        };
        let terminal = OutboundTerminal {
            binary: false,
            kind: CallFrameKind::Error,
            body: serde_json::to_vec(&subc_protocol::ErrorBody::new(
                fed_core::rdv::FED_SUSPENDED_TERMINAL.to_string(),
                "peer suspended".to_string(),
            ))
            .unwrap(),
            body_omitted: false,
        };

        // Route 1: the advisory list, which is what production reaches first.
        assert!(
            ReexportHandler::nonsettling_terminal(&terminal).is_some(),
            "a suspended terminal must be treated as a non-settling advisory, so \
             settle_terminal fences the generation and hands off to recovery"
        );

        // Route 2: the classifier itself, which must independently refuse to
        // call it not-sent.
        assert_eq!(
            ReexportHandler::ledgered_terminal_disposition(&effect, &terminal),
            LedgeredTerminalDisposition::Ambiguous,
            "a suspended terminal must never settle as not_sent: the peer may have \
             executed the mutation before suspending"
        );

        // Control: a code on neither list settles normally, so neither assertion
        // above is satisfied by a classifier that answers Ambiguous to everything.
        let tool_error = OutboundTerminal {
            binary: false,
            kind: CallFrameKind::Error,
            body: serde_json::to_vec(&subc_protocol::ErrorBody::new(
                "tool_specific_failure".to_string(),
                "the tool refused".to_string(),
            ))
            .unwrap(),
            body_omitted: false,
        };
        assert!(ReexportHandler::nonsettling_terminal(&tool_error).is_none());
        assert_eq!(
            ReexportHandler::ledgered_terminal_disposition(&effect, &tool_error),
            LedgeredTerminalDisposition::Recorded
        );
    }
    #[cfg(test)]
    #[test]
    fn duplicate_effect_terminal_is_proven_not_sent() {
        let effect = EffectRef {
            incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
            seq: 1,
        };
        let terminal = OutboundTerminal {
            binary: false,
            kind: CallFrameKind::Error,
            body: serde_json::to_vec(&subc_protocol::ErrorBody::new(
                "fed_duplicate_effect".to_string(),
                "effect id already used".to_string(),
            ))
            .unwrap(),
            body_omitted: false,
        };

        assert_eq!(
            ReexportHandler::ledgered_terminal_disposition(&effect, &terminal),
            LedgeredTerminalDisposition::NotSent
        );
    }
    #[cfg(test)]
    #[tokio::test]
    async fn unproven_execution_terminals_settle_ambiguous() {
        for code in ["fed_seq_fenced", "fed_outcome_expired", "fed_internal"] {
            let (harness, effect, outcome, _) = run_ledgered_error_terminal(code).await;
            assert!(matches!(
                outcome,
                subc_client_rs::HandlerOutcome::Error { code: ref outcome_code, .. }
                    if outcome_code == code
            ));
            let row = harness.store.send_log_get(&effect).unwrap().unwrap();
            assert_eq!(row.state, "ambiguous", "wrong disposition for {code}");
            assert_eq!(row.outcome_kind, None);
            assert_eq!(row.outcome_body, None);
            assert!(harness.admission.obligations_clear());
            harness.cleanup();
        }
    }
    #[cfg(test)]
    #[tokio::test]
    async fn unknown_federation_error_terminal_fails_toward_ambiguous() {
        let (harness, effect, outcome, _) = run_ledgered_error_terminal("fed_future_code").await;
        assert!(matches!(
            outcome,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_future_code"
        ));
        let row = harness.store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(row.state, "ambiguous");
        assert_eq!(row.outcome_kind, None);
        assert_eq!(row.outcome_body, None);
        assert!(harness.admission.obligations_clear());
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn body_cap_substitution_and_module_errors_stay_recorded() {
        for code in ["fed_body_too_large", "tool_failed"] {
            let (harness, effect, outcome, body) = run_ledgered_error_terminal(code).await;
            assert!(matches!(
                outcome,
                subc_client_rs::HandlerOutcome::Error { code: ref outcome_code, .. }
                    if outcome_code == code
            ));
            let row = harness.store.send_log_get(&effect).unwrap().unwrap();
            assert_eq!(row.state, "recorded", "wrong disposition for {code}");
            assert_eq!(row.outcome_kind.as_deref(), Some("error"));
            assert_eq!(row.outcome_body.as_deref(), Some(body.as_slice()));
            assert!(harness.admission.obligations_clear());
            harness.cleanup();
        }
    }
    #[cfg(test)]
    #[tokio::test]
    async fn control_advisories_remain_unsettled_for_reconciliation() {
        // Both spellings are exercised. They are distinct conditions rather
        // than one renamed: `fed_session_closed` is a session ending mid-call,
        // `fed_shutdown` is a peer runtime going away (and is still what an
        // older peer emits for the session case). Settling either as a real
        // outcome would record a call that may never have run.
        //
        // None of them settles the row from the terminal itself. The two that
        // end the session hand the row to reconnect recovery by fencing it;
        // the three that leave the session up keep it and ask the peer for
        // the effect's outcome on it.
        for (code, ends_session) in [
            ("fed_deadline", false),
            ("fed_cancelled", false),
            ("fed_session_closed", true),
            ("fed_shutdown", true),
            ("fed_dispatch_ambiguous", false),
        ] {
            let (mut harness, effect, outcome, _) = run_ledgered_error_terminal(code).await;
            assert!(matches!(
                outcome,
                subc_client_rs::HandlerOutcome::Error { code: ref outcome_code, .. }
                    if outcome_code == code
            ));
            assert_eq!(
                harness.store.send_log_get(&effect).unwrap().unwrap().state,
                "intent",
                "advisory {code} must remain unsettled"
            );
            let gate_closed = matches!(
                harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned")
                    .gate,
                MutationGateState::Closed(_)
            );
            if ends_session {
                assert!(gate_closed, "{code} must fence the session for recovery");
                assert!(harness.handle.is_closed(), "{code} must fence the session");
            } else {
                assert!(!gate_closed, "{code} must not close the mutation gate");
                assert!(!harness.handle.is_closed(), "{code} must keep the session");
                let query = harness.next_peer_non_keepalive().await;
                assert!(
                    matches!(
                        query.header,
                        FedHeader::EffectStatus { effect: ref queried } if queried == &effect
                    ),
                    "{code} must ask for the effect's outcome on the live session, got {:?}",
                    query.header
                );
            }
            harness.cleanup();
        }
    }
    /// A change that waits behind another one and is stopped by its caller is
    /// answered at once, and the peer never gets it.
    #[cfg(test)]
    #[tokio::test]
    async fn a_mutation_stopped_while_it_waits_for_its_turn_is_never_sent() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let start = |cancellation: CancellationToken| {
            let handler = Arc::clone(&handler);
            tokio::spawn(async move { handler.handle_request(cancellation, call_body("mutate")).await })
        };
        let first = start(CancellationToken::new());
        let (first_effect, _, _) =
            take_call(harness.next_peer_call_frame(Duration::from_secs(30)).await);

        let demand = Arc::clone(&harness.admission.state.lock().unwrap().demand_capacity);
        let free = demand.available_permits();
        let stop = CancellationToken::new();
        let waiting = start(stop.clone());
        while demand.available_permits() == free {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        stop.cancel();
        let stopped = timeout(Duration::from_secs(30), waiting)
            .await
            .expect("a stopped change must not wait for the one before it")
            .unwrap();
        assert!(matches!(
            stopped,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_cancelled"
        ));

        harness
            .send_terminal(&first_effect, "response", b"first-ok".to_vec())
            .await;
        timeout(Duration::from_secs(30), first)
            .await
            .expect("the first change must complete")
            .unwrap();
        // The next call that the peer sees is a later change, not the stopped one.
        let next = start(CancellationToken::new());
        let (next_effect, _, _) =
            take_call(harness.next_peer_call_frame(Duration::from_secs(30)).await);
        assert_eq!(
            next_effect.seq,
            first_effect.seq + 1,
            "the stopped change must not have taken a number or a row"
        );
        harness
            .send_terminal(&next_effect, "response", b"next-ok".to_vec())
            .await;
        timeout(Duration::from_secs(30), next)
            .await
            .expect("the later change must complete")
            .unwrap();
        harness.cleanup();
    }

    /// A change that waits behind another one has its whole time from the moment
    /// it is sent. The peer is told the full limit, so giving up earlier here
    /// would leave a change that still runs, and end the session with it.
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn a_mutation_that_waited_for_its_turn_has_its_full_time_to_run() {
        let _clock = hold_paused_clock();
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 60_000);
        let start = || {
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            })
        };
        let first = start();
        let (first_effect, _, _) = take_call(harness.next_peer_non_keepalive().await);
        let demand = Arc::clone(&harness.admission.state.lock().unwrap().demand_capacity);
        let free = demand.available_permits();
        let second = start();
        while demand.available_permits() == free {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_secs(50)).await;
        harness
            .send_terminal(&first_effect, "response", b"first-ok".to_vec())
            .await;
        assert_eq!(
            first.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"first-ok".to_vec())
        );

        let call = harness.next_peer_non_keepalive().await;
        assert!(matches!(
            call.header,
            FedHeader::Call {
                deadline_ms: 60_000,
                ..
            }
        ));
        let (second_effect, _, _) = take_call(call);
        tokio::time::advance(Duration::from_secs(20)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        harness
            .send_terminal(&second_effect, "response", b"second-ok".to_vec())
            .await;
        assert_eq!(
            second.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"second-ok".to_vec())
        );
        assert!(!harness.handle.is_closed(), "the session must stay open");
        harness.cleanup();
    }

    /// A mutation whose terminal leaves its outcome uncertain is settled on
    /// the session that carried it. The session stays up, so a read already
    /// in flight still gets its response, and the peer's mutating lane stays
    /// closed until the live status answer settles the row: the next
    /// mutation's call goes out only after the status query, and only once
    /// the cancelled row is settled.
    #[cfg(test)]
    #[tokio::test]
    async fn a_cancelled_mutation_settles_on_the_live_session_and_a_concurrent_read_completes() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let read = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("pure"))
                    .await
            }
        });
        let (read_effect, read_mutating, _) =
            take_call(harness.next_peer_call_frame(Duration::from_secs(30)).await);
        assert_eq!(read_mutating, Some(false));
        let cancellation = CancellationToken::new();
        let write = tokio::spawn({
            let handler = Arc::clone(&handler);
            let cancellation = cancellation.clone();
            async move { handler.handle_request(cancellation, call_body("mutate")).await }
        });
        let (write_effect, write_mutating, _) =
            take_call(harness.next_peer_call_frame(Duration::from_secs(30)).await);
        assert_eq!(write_mutating, Some(true));
        cancellation.cancel();
        let cancel = harness.next_peer_non_keepalive().await;
        assert!(matches!(
            cancel.header,
            FedHeader::CallCancel { effect: ref received } if received == &write_effect
        ));
        harness
            .send_terminal(
                &write_effect,
                "error",
                serde_json::to_vec(&subc_protocol::ErrorBody::new(
                    "fed_cancelled".to_string(),
                    "serving side acknowledged cancellation".to_string(),
                ))
                .unwrap(),
            )
            .await;
        let written = timeout(Duration::from_secs(30), write)
            .await
            .expect("the cancelled mutation must answer its caller at once")
            .unwrap();
        assert!(matches!(
            written,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_cancelled"
        ));

        // The next mutation waits behind the uncertain one on the peer's lane.
        let next = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        let query = harness.next_peer_non_keepalive().await;
        assert!(
            matches!(
                query.header,
                FedHeader::EffectStatus { effect: ref queried } if queried == &write_effect
            ),
            "the status query must come before the next mutation's call, got {:?}",
            query.header
        );
        assert!(
            !harness.handle.is_closed(),
            "an uncertain mutation must not end the session"
        );
        harness
            .send_terminal(&read_effect, "response", b"read-ok".to_vec())
            .await;
        let read_outcome = timeout(Duration::from_secs(30), read)
            .await
            .expect("the concurrent read must complete")
            .unwrap();
        assert_eq!(
            read_outcome,
            subc_client_rs::HandlerOutcome::Response(b"read-ok".to_vec())
        );

        let epoch = harness.negotiated.peer_ledger_epoch.clone();
        send_not_found_status_at_epoch(&mut harness, &write_effect, &epoch, true).await;
        let (next_effect, next_mutating, _) =
            take_call(harness.next_peer_call_frame(Duration::from_secs(30)).await);
        assert_eq!(next_mutating, Some(true));
        assert_ne!(next_effect, write_effect);
        assert_eq!(
            harness
                .store
                .send_log_get(&write_effect)
                .unwrap()
                .unwrap()
                .state,
            "not_sent",
            "the live status answer settles the cancelled row before the next mutation goes out"
        );
        assert!(!harness.handle.is_closed());
        harness
            .send_terminal(&next_effect, "response", b"next-ok".to_vec())
            .await;
        let next_outcome = timeout(Duration::from_secs(30), next)
            .await
            .expect("the queued mutation must complete")
            .unwrap();
        assert_eq!(
            next_outcome,
            subc_client_rs::HandlerOutcome::Response(b"next-ok".to_vec())
        );
        assert!(harness.admission.obligations_clear());
        harness.cleanup();
    }
    /// The change ran, but its answer is longer than this session allows. That
    /// is no reason to end the session, and the next change goes out.
    #[cfg(test)]
    #[tokio::test]
    async fn an_answer_too_long_for_the_live_session_frees_the_lane() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let change = || {
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            })
        };
        let guard = Duration::from_secs(30);
        let first = change();
        let (effect, _, _) = take_call(harness.next_peer_call_frame(guard).await);
        let unsure = subc_protocol::ErrorBody::new("fed_deadline", "too late");
        harness
            .send_terminal(&effect, "error", serde_json::to_vec(&unsure).unwrap())
            .await;
        timeout(guard, first).await.unwrap().unwrap();
        let next = change();
        assert!(matches!(
            harness.next_peer_non_keepalive().await.header,
            FedHeader::EffectStatus { effect: asked } if asked == effect
        ));
        let header = effect_status_result_header(
            &effect.incarnation,
            effect.seq,
            &harness.negotiated.peer_ledger_epoch,
            EffectStatusKind::Recorded,
            Some(CallFrameKind::Response),
            true,
            true,
        );
        let frame = encode_frame(&header, &[]).unwrap();
        harness
            .peer_noise
            .send_all(&mut harness.peer_stream, &frame)
            .await
            .unwrap();

        let (next_effect, _, _) = take_call(harness.next_peer_call_frame(guard).await);
        harness
            .send_terminal(&next_effect, "response", b"next".to_vec())
            .await;
        assert_eq!(
            timeout(guard, next).await.unwrap().unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"next".to_vec())
        );
        assert!(!harness.handle.is_closed());
        assert!(harness.admission.obligations_clear());
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        harness.cleanup();
    }
    /// When the live status query gets no answer within the recovery bound,
    /// the origin falls back to fencing the session and leaves the row,
    /// unsettled, to reconnect recovery, which then settles it.
    #[cfg(test)]
    #[tokio::test]
    async fn an_unanswered_live_status_query_falls_back_to_reconnect_recovery() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let write = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        let (effect, mutating, _) =
            take_call(harness.next_peer_call_frame(Duration::from_secs(30)).await);
        assert_eq!(mutating, Some(true));
        harness
            .send_terminal(
                &effect,
                "error",
                serde_json::to_vec(&subc_protocol::ErrorBody::new(
                    "fed_deadline".to_string(),
                    "deadline exceeded".to_string(),
                ))
                .unwrap(),
            )
            .await;
        let written = timeout(Duration::from_secs(30), write)
            .await
            .expect("the uncertain mutation must answer its caller at once")
            .unwrap();
        assert!(matches!(
            written,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_deadline"
        ));
        let query = harness.next_peer_non_keepalive().await;
        assert!(matches!(
            query.header,
            FedHeader::EffectStatus { effect: ref queried } if queried == &effect
        ));

        // No answer: past the recovery bound the session is fenced and the
        // row is left, unsettled, to reconnect recovery. The clock is paused
        // only for this wait, so the bound passes without real waiting.
        tokio::time::pause();
        timeout(Duration::from_secs(30), async {
            while !harness.handle.is_closed() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the unanswered live query must fall back to fencing the session");
        tokio::time::resume();
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        assert!(harness.admission.owns_recovery(&effect));

        let (handle, pending) = harness.reopen_session().await;
        let epoch = harness.negotiated.peer_ledger_epoch.clone();
        let recovery = tokio::spawn({
            let store = Arc::clone(&harness.store);
            let peer_fp = harness.peer_fp.clone();
            let epoch = epoch.clone();
            let lock = Arc::clone(&harness.live_recovery.recovery_lock);
            let owner = RecoveryOwner {
                peer_fp: harness.peer_fp.clone(),
                admission: Arc::clone(&harness.admission),
                outbound: Arc::clone(&harness.outbound),
                kept_open: Arc::default(),
            };
            let admission = Arc::clone(&harness.admission);
            async move {
                let permit = RecoveryPermit::acquire(lock).await;
                reconcile_peer(
                    store,
                    peer_fp,
                    epoch,
                    handle,
                    pending,
                    RecoveryContext {
                        owner: Some(owner),
                        admission,
                    },
                    &permit,
                )
                .await
            }
        });
        let query = harness.next_peer_non_keepalive().await;
        assert!(matches!(
            query.header,
            FedHeader::EffectStatus { effect: ref queried } if queried == &effect
        ));
        send_not_found_status_at_epoch(&mut harness, &effect, &epoch, true).await;
        assert_eq!(
            timeout(Duration::from_secs(30), recovery)
                .await
                .expect("reconnect recovery must finish")
                .unwrap(),
            ReconcileResult::Complete
        );
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "not_sent"
        );
        assert!(!harness.admission.owns_recovery(&effect));
        assert!(harness.admission.obligations_clear());
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn mutating_size_admission_refusal_settles_not_sent_and_keeps_session_up() {
        let mut harness = Harness::new_with_peer_body_cap(&[FEATURE_EFFECTS_V1], false, 4096).await;
        // The request's size check uses negotiated session facts before sending.
        // SessionHandle::send independently refuses oversized frames at admission.
        // Give the handle a stricter cap than the facts so this test passes the
        // first check and reaches SessionHandle::send's pre-enqueue size refusal.
        harness
            .admission
            .state
            .lock()
            .unwrap()
            .session
            .as_mut()
            .unwrap()
            .facts
            .peer_max_body = 8192;
        let handler = harness.handler(true, 5_000);
        let mut body = call_body("mutate");
        body.resize(4097, b' ');
        let outcome = tokio::time::timeout(
            Duration::from_secs(30),
            handler.handle_request(CancellationToken::new(), body),
        )
        .await
        .expect("mutating size admission refusal did not complete");
        assert!(
            matches!(outcome, subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_body_too_large"),
            "admission refusal must be local, not ambiguous: {outcome:?}"
        );
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq: 0,
        };
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "not_sent"
        );
        assert!(harness.store.send_log_unsettled().unwrap().is_empty());
        assert!(
            harness.no_peer_frame_for(Duration::from_millis(25)).await,
            "refused call must write zero frames"
        );
        assert!(!harness.handle.is_closed());
        assert!(matches!(
            harness.admission.state.lock().unwrap().gate,
            MutationGateState::Open
        ));
        harness
            .handle
            .send(OutboundFrame {
                header_json: fed_core::session::keepalive_header(None),
                body: vec![],
            })
            .await
            .unwrap();
        assert!(matches!(
            harness
                .next_peer_frame(Duration::from_secs(30))
                .await
                .header,
            FedHeader::Keepalive { .. }
        ));
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn pure_size_admission_refusal_is_immediate_and_keeps_session_up() {
        let mut harness = Harness::new_with_peer_body_cap(&[FEATURE_EFFECTS_V1], false, 4096).await;
        harness
            .admission
            .state
            .lock()
            .unwrap()
            .session
            .as_mut()
            .unwrap()
            .facts
            .peer_max_body = 8192;
        let handler = harness.handler(false, 5_000);
        let mut body = call_body("mutate");
        body.resize(4097, b' ');
        // "Immediate" means answered locally, without waiting on the peer: the
        // assertions below check that no frame reached the peer. The timeout
        // is only a hang guard; a loaded build server can take seconds.
        let outcome = tokio::time::timeout(
            Duration::from_secs(30),
            handler.handle_request(CancellationToken::new(), body),
        )
        .await
        .unwrap();
        assert!(
            matches!(outcome, subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_body_too_large"),
            "pure size refusal must not become session loss: {outcome:?}"
        );
        assert!(harness.store.send_log_unsettled().unwrap().is_empty());
        assert!(harness.no_peer_frame_for(Duration::from_millis(25)).await);
        assert!(!harness.handle.is_closed());
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn closed_send_after_intent_still_hands_off_to_recovery() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let handler = harness.handler(true, 5_000);
        let handle = harness.handle.clone();
        harness
            .store
            .fault_hooks()
            .arm_callback(FaultPoint::BeforeTransmitTokenMint, move || handle.fence());
        let outcome = handler
            .handle_request(CancellationToken::new(), call_body("mutate"))
            .await;
        assert!(
            matches!(outcome, subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_partition")
        );
        let rows = harness.store.send_log_unsettled().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, "intent");
        assert!(harness
            .admission
            .state
            .lock()
            .unwrap()
            .generations
            .values()
            .any(|generation| generation.recovery_owned == 1));
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn no_swap_mutation_transmits_once_and_settles() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });

        let frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let (effect, mutating, watermark) = take_call(frame);
        assert_eq!(mutating, Some(true));
        assert_eq!(watermark, None);
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        assert!(
            harness.no_peer_frame_for(Duration::from_millis(100)).await,
            "a no-swap mutation must transmit exactly one CALL frame"
        );

        harness
            .send_terminal(&effect, "response", b"mutated".to_vec())
            .await;
        assert_eq!(
            task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"mutated".to_vec())
        );
        let row = harness.store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(row.state, "recorded");
        assert_eq!(row.outcome_kind.as_deref(), Some("response"));
        assert_eq!(row.outcome_body.as_deref(), Some(&b"mutated"[..]));

        harness
            .wait_for_peer_watermark(&effect, Duration::from_secs(30))
            .await;
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn mutating_origin_call_uses_two_send_log_commits() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let commits_before = harness.store.durable_transaction_commit_count();
        let task = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await
        });

        let (effect, _, _) = take_call(harness.next_peer_call_frame(Duration::from_secs(30)).await);
        harness
            .send_terminal(&effect, "response", b"mutated".to_vec())
            .await;
        assert!(matches!(
            task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(body) if body == b"mutated"
        ));
        assert_eq!(
            harness.store.durable_transaction_commit_count() - commits_before,
            2,
            "a mutation must commit only intent and settlement"
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn external_close_then_late_terminal_disarms_real_settlement_path() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let admission = Arc::clone(&harness.admission);
        harness.store.fault_hooks().arm_callback(
            FaultPoint::AfterTerminalReceivedBeforeOriginSettle,
            move || admission.close("test external close before late settlement"),
        );
        let handler = harness.handler(true, 30_000);
        let task = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await
        });
        let call = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let (effect, _, _) = take_call(call);
        harness
            .send_terminal(&effect, "response", b"late-response".to_vec())
            .await;

        // A late real terminal after external close must settle once without resurrecting ownership.
        assert!(matches!(
            task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(body) if body == b"late-response"
        ));
        assert!(harness.admission.obligations_clear());
        assert!(harness.admission.recovery_effects().is_empty());
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "recorded"
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn control_terminal_fences_generation_without_settling_the_intent() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let handler = harness.handler(true, 500);
        let pump = harness.spawn_origin_pump();
        let task = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await
        });
        let (effect, _, _) = take_call(harness.next_peer_call_frame(Duration::from_secs(30)).await);
        // A control terminal that ends the session. The ones that leave it up
        // (`fed_deadline`, `fed_cancelled`, `fed_dispatch_ambiguous`) are
        // settled on the live session instead; see
        // `control_advisories_remain_unsettled_for_reconciliation`.
        let body = serde_json::to_vec(&subc_protocol::ErrorBody::new(
            "fed_session_closed".to_string(),
            "serving session ended before the outcome was known".to_string(),
        ))
        .unwrap();
        harness.send_terminal(&effect, "error", body).await;

        let outcome = timeout(Duration::from_secs(30), task)
            .await
            .expect("control terminal did not complete the origin call")
            .unwrap();
        assert!(matches!(
            outcome,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_session_closed"
        ));
        // Control terminals are ambiguity signals: they fence and preserve recovery state.
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        assert!(matches!(
            harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned")
                .gate,
            MutationGateState::Closed(_)
        ));
        pump.abort();
        harness.cleanup();
    }
    /// A panic in the terminal settlement unit: the peer's response is not
    /// relayed as a success, the row stays `intent` for recovery, and the local
    /// caller gets the ambiguous answer naming the effect (the handler used to
    /// panic here instead of answering).
    #[cfg(test)]
    #[tokio::test]
    async fn terminal_before_settle_hook_panic_answers_ambiguous() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        let frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let (effect, _, _) = take_call(frame);

        harness
            .store
            .fault_hooks()
            .arm(FaultPoint::AfterTerminalBeforeSettle);
        harness
            .send_terminal(&effect, "response", b"mutated".to_vec())
            .await;
        assert_eq!(
            task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Error {
                code: "fed_internal".to_string(),
                message: with_effect_suffix(
                    "send-log settlement failed before the terminal could be returned",
                    &effect
                ),
            }
        );
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn mutating_lane_holds_second_send_until_first_terminal() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let first = tokio::spawn({
            let handler = Arc::clone(&handler);
            let barrier = Arc::clone(&barrier);
            async move {
                barrier.wait().await;
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        let second = tokio::spawn({
            let handler = Arc::clone(&handler);
            let barrier = Arc::clone(&barrier);
            async move {
                barrier.wait().await;
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        barrier.wait().await;

        let first_frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let (first_effect, _, _) = take_call(first_frame);
        let mut arrived_seqs = vec![first_effect.seq];
        assert!(harness.no_peer_frame_for(Duration::from_millis(100)).await);

        harness
            .send_terminal(&first_effect, "response", b"one".to_vec())
            .await;
        let second_frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let (second_effect, _, _) = take_call(second_frame);
        arrived_seqs.push(second_effect.seq);
        let mut sorted = arrived_seqs.clone();
        sorted.sort_unstable();
        assert_eq!(
            arrived_seqs, sorted,
            "mutating calls arrived out of seq order"
        );
        harness
            .send_terminal(&second_effect, "response", b"two".to_vec())
            .await;

        let mut outcomes = vec![first.await.unwrap(), second.await.unwrap()];
        outcomes.sort_by_key(|outcome| match outcome {
            subc_client_rs::HandlerOutcome::Response(bytes) => bytes.clone(),
            other => panic!("unexpected outcome: {other:?}"),
        });
        assert_eq!(
            outcomes,
            vec![
                subc_client_rs::HandlerOutcome::Response(b"one".to_vec()),
                subc_client_rs::HandlerOutcome::Response(b"two".to_vec()),
            ]
        );
        harness.cleanup();
    }

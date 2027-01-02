struct OriginWatchModule(Arc<ReexportHandler>);

#[async_trait::async_trait]
impl subc_client_rs::ModuleHandler for OriginWatchModule {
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
}

fn origin_watch_handler(harness: &Harness) -> Arc<ReexportHandler> {
    let mut handler = harness.provider_handler(30_000);
    let handler_mut = Arc::get_mut(&mut handler).unwrap();
    handler_mut.remote_module = "fixture-module".into();
    handler_mut.offer.change(|offer| {
        offer.watch_ops.insert("fixture.watch".into());
        offer
            .ops_modes
            .insert("fixture.watch".into(), WireOpKind::Query);
    });
    handler
}

fn origin_watch_bind(route: subc_client_rs::RouteHandle) -> subc_client_rs::RouteBindRequest {
    subc_client_rs::RouteBindRequest::new(
        route,
        subc_protocol::RouteTarget::ManagementSurface {
            module_id: "fed:peer:fixture-module".into(),
        },
        subc_protocol::BindIdentity::new("local", "local"),
    )
}

fn origin_watch_body() -> Vec<u8> {
    br#"{"method":"fixture.watch","params":{"cursor":"one"}}"#.to_vec()
}

async fn origin_watch_send(harness: &mut Harness, header: serde_json::Value, body: &[u8]) {
    let bytes = encode_frame(&serde_json::to_vec(&header).unwrap(), body).unwrap();
    harness
        .peer_noise
        .send_all(&mut harness.peer_stream, &bytes)
        .await
        .unwrap();
}

async fn origin_watch_open(harness: &mut Harness) -> u64 {
    let frame = harness.next_peer_non_keepalive().await;
    let FedHeader::Subscribe { id, module, op } = frame.header else {
        panic!("expected subscribe, got {:?}", frame.header);
    };
    assert_eq!(module, "fixture-module");
    assert_eq!(op, "fixture.watch");
    assert_eq!(frame.body, br#"{"cursor":"one"}"#);
    origin_watch_send(harness, serde_json::json!({"type":"open","id":id}), &[]).await;
    id
}

#[tokio::test]
async fn origin_watch_relays_notices_and_waits_for_single_end_on_cancel() {
    use subc_protocol::FrameType;
    let mut harness = Harness::new(&["mgmt-v1", "subscribe-v1"]).await;
    let handler = origin_watch_handler(&harness);
    let pump = harness.spawn_origin_pump();
    let mut local =
        subc_client_rs::test_support::ModuleHarness::start(|_| OriginWatchModule(handler), [])
            .await;
    let route = local
        .bind_route(origin_watch_bind(subc_client_rs::RouteHandle::detached(
            12, 1,
        )))
        .await;
    let corr = local.send_request(route, origin_watch_body()).await;
    let id = origin_watch_open(&mut harness).await;
    for notice in [b"  {\"snapshot\":1} \n".to_vec(), vec![0, 255, 7]] {
        origin_watch_send(
            &mut harness,
            serde_json::json!({"type":"notice","id":id}),
            &notice,
        )
        .await;
        let frame = timeout(Duration::from_secs(30), local.next_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame.header.ty, FrameType::StreamData);
        assert_eq!(frame.body, notice);
    }
    local.cancel_request(route, corr).await;
    assert_eq!(
        harness.next_peer_non_keepalive().await.header,
        FedHeader::Unsubscribe { id }
    );
    assert!(
        timeout(Duration::from_millis(50), local.next_frame())
            .await
            .is_err(),
        "no local terminal before remote end"
    );
    origin_watch_send(
        &mut harness,
        serde_json::json!({"type":"end","id":id,"reason":"unsubscribed"}),
        &[],
    )
    .await;
    assert_eq!(
        timeout(Duration::from_secs(30), local.read_reply(route, corr))
            .await
            .unwrap()
            .header
            .ty,
        FrameType::StreamEnd
    );
    assert!(
        timeout(Duration::from_millis(50), local.next_frame())
            .await
            .is_err(),
        "exactly one local terminal"
    );
    assert!(
        harness.no_peer_frame_for(Duration::from_millis(50)).await,
        "no resubscribe or duplicate unsubscribe"
    );
    local.shutdown().await;
    pump.abort();
    harness.cleanup();
}

#[tokio::test]
async fn origin_watch_session_drop_ends_locally_without_resubscribe() {
    let mut harness = Harness::new(&["mgmt-v1", "subscribe-v1"]).await;
    let handler = origin_watch_handler(&harness);
    let _pump = harness.spawn_origin_pump();
    let route = subc_client_rs::RouteHandle::detached(12, 1);
    subc_client_rs::ModuleHandler::on_bind(handler.as_ref(), &origin_watch_bind(route)).await;
    let task = tokio::spawn(async move {
        handler
            .handle_attested_request(route, CancellationToken::new(), origin_watch_body())
            .await
    });
    origin_watch_open(&mut harness).await;
    harness.send_peer_bye("fed_rekey").await;
    assert_eq!(
        timeout(Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap(),
        peer_session::end_outcome("session_closed", &[])
    );
    harness.cleanup();
}

#[tokio::test]
async fn origin_watch_duplicate_incumbent_delivers_error_before_provider_disconnect() {
    timeout(
        Duration::from_secs(30),
        origin_watch_provider_session_loss(true),
    )
    .await
    .expect("duplicate-session replacement did not finish");
}

#[tokio::test]
async fn origin_watch_computer_transport_drop_delivers_error_and_keeps_provider() {
    timeout(
        Duration::from_secs(30),
        origin_watch_provider_session_loss(false),
    )
    .await
    .expect("computer transport drop did not finish");
}

/// When a device's task panics, nobody takes its registrations back in order. They
/// must end all the same: the daemon refuses an id that is still registered, and the
/// device's next task registers the same ones.
#[tokio::test]
async fn registrations_end_with_the_task_that_made_them() {
    let mut harness = Harness::new(&["mgmt-v1"]).await;
    let (_session, _events, _, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    link.reconcile_providers(1, vec![provider_reconcile_test_module()])
        .await;
    let registrations = link.providers.lock().unwrap().take().unwrap();
    let task = registrations.providers["registration-race"]
        .task
        .abort_handle();
    assert!(!task.is_finished());

    drop(registrations);
    tokio::time::timeout(Duration::from_secs(30), async {
        while !task.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the registration goes on without the task that made it");
    harness.cleanup();
}

#[tokio::test]
async fn origin_watch_provider_session_loss_aborts_stuck_stops_at_shared_deadline() {
    let mut harness = Harness::new(&["mgmt-v1", "subscribe-v1"]).await;
    let (_session, _events, _, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let first = provider_reconcile_test_module();
    let mut second = first.clone();
    second.module_id = "also-stuck".into();
    link.reconcile_providers(1, vec![first, second]).await;
    let tasks = {
        let mut providers = link.providers.lock().unwrap();
        let entries = &mut providers.as_mut().unwrap().providers;
        assert_eq!(entries.len(), 2);
        entries
            .values_mut()
            .map(|entry| {
                // The fake task never observes the SDK stop request.
                entry.stop = Some(ModuleStopHandle::new());
                (entry.authority_generation, entry.task.abort_handle())
            })
            .collect::<Vec<_>>()
    };

    tokio::time::pause();
    let started = tokio::time::Instant::now();
    let teardown = link.teardown_reachable_close_inner(false, ProviderStopMode::FlushReplies);
    tokio::pin!(teardown);
    assert!(futures_util::poll!(&mut teardown).is_pending());
    tokio::time::advance(Duration::from_millis(1_999)).await;
    assert!(futures_util::poll!(&mut teardown).is_pending());
    assert!(tasks.iter().all(|(_, task)| !task.is_finished()));
    // The Tokio timer wheel rounds deadlines up to a millisecond tick.
    tokio::time::timeout_at(started + Duration::from_millis(2_005), &mut teardown)
        .await
        .expect("both provider stops must share the two-second deadline");
    tokio::time::resume();

    for (generation, task) in tasks {
        timeout(Duration::from_secs(30), async {
            while !task.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("provider {generation} was not aborted"));
    }
    harness.cleanup();
}

async fn origin_watch_provider_session_loss(duplicate: bool) {
    use crate::subc::scripted_daemon::reply;
    use subc_protocol::session::ModuleControlRequest;
    use subc_protocol::FrameType;
    use subc_transport::{connection_file, read_frame, write_frame};
    use tokio::io::AsyncWriteExt;

    let mut harness = Harness::new(&["mgmt-v1", "subscribe-v1"]).await;
    let (mut session, events, _, _) = harness.peer_session(None, None);
    let (_, accepted_rx) = mpsc::channel(1);
    let (_, control_rx) = mpsc::channel(1);
    let mut manager = ConnectionManager::new(PeerRuntime {
        shared: Arc::clone(&session.shared),
        peer: Arc::clone(&session.peer),
        origin: PeerOrigin::StaticProfile,
        admission: Arc::clone(&harness.admission),
        mutating_lane: Arc::clone(&harness.lane),
        accepted_rx,
        control_rx,
    });
    session.link = Arc::clone(&manager.link);
    manager.link.session.install(harness.handle.clone());

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let key = [7; connection_file::MIN_KEY_LEN];
    let daemon_id = [0; connection_file::DAEMON_ID_LEN];
    connection_file::write_atomic(
        &session.shared.connection_file,
        &connection_file::ConnectionInfo {
            schema: connection_file::SCHEMA_VERSION,
            wire_version: Some(subc_protocol::PROTOCOL_VERSION),
            endpoints: vec![connection_file::Endpoint {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
            }],
            key: key.to_vec(),
            daemon_id,
            pid: std::process::id(),
            daemon_ver: "0.39.0".into(),
        },
    )
    .unwrap();
    let modules = fed_core::catalog::translate_snapshot(
        &provider_catalog_body(vec![serde_json::json!({
            "module_id": "fixture-module", "module_version": "1",
            "management": {"operations": [
                {"name": "fixture.watch", "kind": "query", "delivery": "watch"}
            ]}
        })]),
        fed_core::catalog::CatalogNegotiation {
            subscriptions: true,
        },
    )
    .unwrap();
    let (_, mut local) = tokio::join!(manager.link.reconcile_providers(1, modules), async {
        let (mut stream, _) = listener.accept().await.unwrap();
        subc_transport::authenticate_server(
            &mut stream,
            &key,
            &daemon_id,
            "test",
            Duration::from_secs(30),
        )
        .await
        .unwrap();
        let hello = read_frame(&mut stream).await.unwrap().unwrap();
        assert_eq!(hello.header.ty, FrameType::Hello);
        let ack = subc_protocol::ModuleHelloAckBody {
            negotiated_ver: subc_protocol::PROTOCOL_VERSION,
            subc_ops: Vec::new(),
            subc_capabilities: Vec::new(),
            storage: None,
            machine_id: None,
            resume_token: None,
        };
        write_frame(
            &mut stream,
            &reply(
                FrameType::HelloAck,
                0,
                0,
                hello.header.corr,
                serde_json::to_vec(&ack).unwrap(),
            ),
        )
        .await
        .unwrap();
        stream
    });
    assert_eq!(
        harness
            .admission
            .provider_lifecycle_count(ProviderLifecycle::Active),
        1
    );

    let route = origin_watch_bind(subc_client_rs::RouteHandle::detached(12, 1));
    let bind = ModuleControlRequest::RouteBind {
        route_channel: route.handle.channel,
        epoch: route.handle.epoch,
        target: route.target,
        identity: route.identity,
        principal: None,
        consumer_capabilities: None,
        role_versions: None,
        admission_facts: None,
        scope: None,
        call_mode: Some(route.call_mode),
    };
    write_frame(
        &mut local,
        &reply(
            FrameType::Request,
            0,
            0,
            1,
            serde_json::to_vec(&bind).unwrap(),
        ),
    )
    .await
    .unwrap();
    let bound = read_frame(&mut local).await.unwrap().unwrap();
    assert_eq!(
        bound.header.ty,
        FrameType::Response,
        "route bind: {bound:?}"
    );
    write_frame(
        &mut local,
        &reply(FrameType::Request, 12, 1, 2, origin_watch_body()),
    )
    .await
    .unwrap();
    let task = tokio::spawn(session.run(events));
    let id = origin_watch_open(&mut harness).await;
    origin_watch_send(
        &mut harness,
        serde_json::json!({"type":"notice","id":id}),
        b"ready",
    )
    .await;
    let notice = read_frame(&mut local).await.unwrap().unwrap();
    assert_eq!(notice.header.ty, FrameType::StreamData);
    assert_eq!(notice.body, b"ready");

    let mut active = None;
    let mut dormant = None;
    if duplicate {
        let (stream, noise, negotiated, ours, initiator_pubkey, replacement_peer) =
            established_session(
                ArbitrationCarrier::Tcp,
                1_000,
                "0000000000000000000000000000000a",
            )
            .await;
        manager.install_active_session(
            &mut active,
            ActivePeerSession {
                hub_pairing: None,
                candidate: SessionCandidate {
                    connection_attempt_id_hex: Some("0000000000000000000000000000000b".into()),
                    initiator_pubkey,
                },
                handle: harness.handle.clone(),
                last_heard: just_heard(),
                task,
                notices: mpsc::channel(1).1,
                carrier: CarrierKind::Tcp,
                negotiated: harness.negotiated.clone(),
            },
        );
        let challenger = PreparedSession {
            hub_pairing: None,
            limits: None,
            stream,
            noise,
            negotiated,
            ours,
            candidate: SessionCandidate {
                connection_attempt_id_hex: Some("0000000000000000000000000000000a".into()),
                initiator_pubkey,
            },
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            own_record_hello: OwnRecordHello::default(),
            remote_pairing_generation: None,
            settled_hello_log: None,
        };
        let ((), ()) = tokio::join!(
            manager.admit_prepared(&mut active, &mut dormant, challenger),
            async {
                assert_origin_watch_session_closed(&mut local).await;
                let close = read_frame(&mut local).await.unwrap();
                assert_eq!(
                    close.map(|frame| (frame.header.ty, frame.header.channel)),
                    Some((FrameType::Goodbye, 0)),
                    "the provider must flush its terminal before orderly deregistration, not disconnect bare"
                );
                local.shutdown().await.unwrap();
            }
        );
        let winner = manager.take_active_session(&mut active).unwrap();
        assert_eq!(
            winner.candidate.connection_attempt_id_hex.as_deref(),
            Some("0000000000000000000000000000000a")
        );
        winner.handle.bye(SHUTDOWN_BYE).await.unwrap();
        let _ = winner.task.await.unwrap();
        replacement_peer.abort();
    } else {
        harness.peer_stream.shutdown().await.unwrap();
        let reason = task.await.unwrap();
        assert!(
            matches!(reason, CloseReason::Transport { .. }),
            "{reason:?}"
        );
        assert_eq!(
            manager.after_session_close(&reason, CarrierKind::Tcp).await,
            SessionCloseClass::Dormant
        );
        let dormant = manager.enter_dormant(harness.negotiated.clone());
        assert_origin_watch_session_closed(&mut local).await;
        assert_eq!(
            harness
                .admission
                .provider_lifecycle_count(ProviderLifecycle::Active),
            1
        );
        drop(dormant);
        local.shutdown().await.unwrap();
    }
    harness.cleanup();
}

async fn assert_origin_watch_session_closed(local: &mut TcpStream) {
    let frame = subc_transport::read_frame(local)
        .await
        .expect("provider connection reset before the watch terminal")
        .expect("provider connection closed before the watch terminal");
    assert_eq!(frame.header.ty, subc_protocol::FrameType::Error);
    assert_eq!(
        (frame.header.channel, frame.header.epoch, frame.header.corr),
        (12, 1, 2)
    );
    let error: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(error.code, "fed_subscription_ended");
    let detail = error.detail.unwrap();
    assert_eq!(detail["reason"], "session_closed");
    assert_eq!(detail["causes"][0]["code"], "connection_lost");
}

// The daemon half of a real SDK provider registration. Keep the listener so
// tests can observe a replacement HELLO after the old stream ends.
struct ProviderTestDaemon {
    listener: TcpListener,
    key: [u8; subc_transport::connection_file::MIN_KEY_LEN],
}

impl ProviderTestDaemon {
    async fn new(connection_path: &Path) -> Self {
        use subc_transport::connection_file as file;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let key = [7; file::MIN_KEY_LEN];
        file::write_atomic(
            connection_path,
            &file::ConnectionInfo {
                schema: file::SCHEMA_VERSION,
                wire_version: Some(subc_protocol::PROTOCOL_VERSION),
                endpoints: vec![file::Endpoint {
                    host: "127.0.0.1".into(),
                    port: listener.local_addr().unwrap().port(),
                }],
                key: key.to_vec(),
                daemon_id: [0; file::DAEMON_ID_LEN],
                pid: std::process::id(),
                daemon_ver: "0.39.0".into(),
            },
        )
        .unwrap();
        Self { listener, key }
    }

    async fn registered(&self) -> TcpStream {
        self.registered_with_ops(Vec::new()).await.0
    }

    async fn registered_with_ops(
        &self,
        subc_ops: Vec<String>,
    ) -> (TcpStream, subc_protocol::manifest::ModuleManifest) {
        use crate::subc::scripted_daemon::reply;
        use subc_protocol::FrameType;
        use subc_transport::{connection_file, read_frame, write_frame};

        timeout(Duration::from_secs(30), async {
            let (mut stream, _) = self.listener.accept().await.unwrap();
            subc_transport::authenticate_server(
                &mut stream,
                &self.key,
                &[0; connection_file::DAEMON_ID_LEN],
                "test",
                Duration::from_secs(30),
            )
            .await
            .unwrap();
            let hello = read_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!(hello.header.ty, FrameType::Hello);
            let hello_body: subc_protocol::ModuleHelloBody =
                serde_json::from_slice(&hello.body).unwrap();
            let ack = subc_protocol::ModuleHelloAckBody {
                negotiated_ver: subc_protocol::PROTOCOL_VERSION,
                subc_ops,
                subc_capabilities: Vec::new(),
                storage: None,
                machine_id: None,
                resume_token: None,
            };
            write_frame(
                &mut stream,
                &reply(
                    FrameType::HelloAck,
                    0,
                    0,
                    hello.header.corr,
                    serde_json::to_vec(&ack).unwrap(),
                ),
            )
            .await
            .unwrap();
            (stream, hello_body.manifest)
        })
        .await
        .expect("the provider never registered with the daemon")
    }
}

async fn ack_remote_tools_catalog_update(
    stream: &mut TcpStream,
) -> Vec<subc_protocol::manifest::ProviderRole> {
    use crate::subc::scripted_daemon::reply;
    use subc_protocol::session::{ModuleControlRequestFromModule, ModuleControlResponseToModule};
    use subc_protocol::FrameType;
    use subc_transport::{read_frame, write_frame};

    let update = timeout(Duration::from_secs(30), read_frame(stream))
        .await
        .expect("the provider never published the tool catalog")
        .unwrap()
        .unwrap();
    assert_eq!(
        (update.header.ty, update.header.channel),
        (FrameType::Request, 0)
    );
    let ModuleControlRequestFromModule::CatalogUpdate { provides, .. } =
        serde_json::from_slice(&update.body).unwrap()
    else {
        panic!("expected a provider catalog.update");
    };
    write_frame(
        stream,
        &reply(
            FrameType::Response,
            0,
            0,
            update.header.corr,
            serde_json::to_vec(&ModuleControlResponseToModule::CatalogUpdate {}).unwrap(),
        ),
    )
    .await
    .unwrap();
    provides
}

#[tokio::test]
async fn remote_tools_catalog_follows_setting_and_peer_metadata() {
    use subc_protocol::manifest::ProviderRole;
    use subc_protocol::session::MODULE_TO_SUBC_OP_CATALOG_UPDATE;

    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let mut settings = crate::settings::Settings::default();
    settings.live.access.remote_tools_enabled = false;
    let (settings_tx, settings_rx) = watch::channel(Some(settings.clone()));
    harness.settings = Some(settings_rx);
    let (session, _events, _, link) = harness.peer_session(None, None);
    let daemon = ProviderTestDaemon::new(&session.shared.connection_file).await;
    let mut module = provider_reconcile_test_module();
    module.management = Some(fed_core::catalog::ManagementSurface {
        operations: vec![fed_core::catalog::ManagementOp {
            payload_max_bytes: None,
            name: "usage.get".into(),
            kind: WireOpKind::Query,
        }],
        config_schema: serde_json::json!({"type":"object"}).into(),
    });
    let ((), (mut local, manifest)) = tokio::join!(
        link.reconcile_providers(1, vec![module.clone()]),
        daemon.registered_with_ops(vec![MODULE_TO_SUBC_OP_CATALOG_UPDATE.into()])
    );
    let [ProviderRole::ToolProvider { tools, .. }, management @ ProviderRole::ManagementSurface { .. }] =
        manifest.provides.as_slice()
    else {
        panic!("both tool and management roles must stay registered");
    };
    assert!(
        tools.is_empty(),
        "the catalog must be empty at registration while off"
    );
    let generation = link.provider_snapshot();
    assert_eq!(generation.len(), 1);

    settings.live.access.remote_tools_enabled = true;
    settings_tx.send_replace(Some(settings.clone()));
    let enabled = ack_remote_tools_catalog_update(&mut local).await;
    let [ProviderRole::ToolProvider { tools, .. }, published_management] = enabled.as_slice()
    else {
        panic!("expected both roles in catalog update");
    };
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "read");
    assert_eq!(published_management, management);

    settings.live.access.remote_tools_enabled = false;
    settings_tx.send_replace(Some(settings.clone()));
    let disabled = ack_remote_tools_catalog_update(&mut local).await;
    assert_eq!(disabled, manifest.provides);

    let refreshed_description = "Read after the peer catalog changes";
    module.tools[0].description = Some(refreshed_description.into());
    let ((), refreshed) = tokio::join!(
        link.reconcile_providers(2, vec![module]),
        ack_remote_tools_catalog_update(&mut local)
    );
    assert_eq!(
        refreshed, disabled,
        "a peer refresh must not restore hidden tools"
    );

    settings.live.access.remote_tools_enabled = true;
    settings_tx.send_replace(Some(settings));
    let reenabled = ack_remote_tools_catalog_update(&mut local).await;
    let [ProviderRole::ToolProvider { tools, .. }, published_management] = reenabled.as_slice()
    else {
        panic!("expected both roles in catalog update");
    };
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "read");
    assert_eq!(tools[0].description.as_deref(), Some(refreshed_description));
    assert_eq!(published_management, management);
    assert_eq!(
        link.provider_snapshot(),
        generation,
        "updates must not replace the provider"
    );
    drop(local);
    link.teardown_providers().await;
    harness.cleanup();
}

async fn start_provider_drain_call(local: &mut TcpStream, harness: &mut Harness) -> EffectRef {
    use crate::subc::scripted_daemon::reply;
    use subc_protocol::session::ModuleControlRequest;
    use subc_protocol::{FrameType, RouteTarget};
    use subc_transport::{read_frame, write_frame};

    let bind = ModuleControlRequest::RouteBind {
        route_channel: 12,
        epoch: 1,
        target: RouteTarget::ToolProvider {
            module_id: format!(
                "fed:{}:registration-race",
                harness.peer_public.fingerprint()
            ),
        },
        identity: subc_protocol::BindIdentity::new("direct-test", "local"),
        principal: None,
        consumer_capabilities: None,
        role_versions: None,
        admission_facts: None,
        scope: None,
        call_mode: None,
    };
    write_frame(
        local,
        &reply(
            FrameType::Request,
            0,
            0,
            1,
            serde_json::to_vec(&bind).unwrap(),
        ),
    )
    .await
    .unwrap();
    let bound = timeout(Duration::from_secs(30), read_frame(local))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(bound.header.ty, FrameType::Response, "{bound:?}");
    write_frame(
        local,
        &reply(FrameType::Request, 12, 1, 2, call_body("read")),
    )
    .await
    .unwrap();
    let (effect, mutating, _) =
        take_call(harness.next_peer_call_frame(Duration::from_secs(30)).await);
    assert_eq!(mutating, Some(false));
    effect
}

async fn provider_stop_crosses_an_accepted_call(demotion: bool) {
    use subc_protocol::FrameType;
    use subc_transport::read_frame;
    use tokio::io::AsyncWriteExt;

    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, _events, _, link) = harness.peer_session(None, None);
    let daemon = ProviderTestDaemon::new(&session.shared.connection_file).await;
    let module = provider_reconcile_test_module();
    let ((), mut local) = tokio::join!(
        link.reconcile_providers(1, vec![module.clone()]),
        daemon.registered()
    );
    let generation = link.provider_snapshot()[0].1;
    let effect = start_provider_drain_call(&mut local, &mut harness).await;
    let started = harness.admission.lock_state().providers[&generation]
        .drain_started
        .clone();
    let transition = tokio::spawn({
        let link = Arc::clone(&link);
        async move {
            if demotion {
                let mut app =
                    RosterEntry::local(LocalTrust::Verified, link.admission.roster_version() + 1);
                app.device_class = Some(DeviceClass::App);
                assert!(link.admission.publish_roster_entry(app.clone()));
                link.invalidate_roster(app).await;
            } else {
                link.reconcile_providers(2, Vec::new()).await;
            }
        }
    });
    timeout(Duration::from_secs(30), started.cancelled())
        .await
        .unwrap();
    let pending = link
        .outbound
        .lock()
        .await
        .remove(&effect)
        .expect("accepted provider call");
    assert!(pending
        .reply
        .send(OutboundReply::Terminal(OutboundTerminal {
            kind: CallFrameKind::Response,
            binary: false,
            body_omitted: false,
            body: b"reply during drain".to_vec(),
        }))
        .is_ok());
    let terminal = timeout(Duration::from_secs(30), read_frame(&mut local))
        .await
        .unwrap()
        .unwrap()
        .expect("closed before the accepted reply");
    assert_eq!(
        (
            terminal.header.ty,
            terminal.header.channel,
            terminal.header.corr
        ),
        (FrameType::Response, 12, 2)
    );
    assert_eq!(terminal.body, b"reply during drain");
    let goodbye = timeout(Duration::from_secs(30), read_frame(&mut local))
        .await
        .expect("daemon never received provider deregistration")
        .unwrap();
    assert_eq!(
        goodbye.map(|frame| (frame.header.ty, frame.header.channel)),
        Some((FrameType::Goodbye, 0))
    );
    local.shutdown().await.unwrap();
    timeout(Duration::from_secs(30), transition)
        .await
        .unwrap()
        .unwrap();
    assert!(link.provider_snapshot().is_empty());
    harness.cleanup();
}

#[tokio::test]
async fn round_18_demotion_flushes_reply_and_deregisters_provider() {
    provider_stop_crosses_an_accepted_call(true).await;
}

#[tokio::test]
async fn round_18_catalog_removal_flushes_reply_and_deregisters_provider() {
    provider_stop_crosses_an_accepted_call(false).await;
}

#[tokio::test]
async fn round_18_child_disconnect_reinstalls_the_retained_catalog() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, _events, _, link) = harness.peer_session(None, None);
    let daemon = ProviderTestDaemon::new(&session.shared.connection_file).await;
    let epoch = harness.admission.session_generation().unwrap();
    let body = provider_catalog_body(vec![provider_catalog_module(
        "remote".into(),
        serde_json::json!({"type":"object"}),
    )]);
    link.process_catalog(epoch, 1, &body).await.unwrap();
    let child = daemon.registered().await;
    link.wait_for_provider_reconcile_quiescence().await;
    let old = link.provider_snapshot()[0].1;
    let inventory = harness.health.subscribe_remote_providers();
    drop(child);

    let replacement = daemon.registered().await;
    assert!(inventory.has_changed().unwrap());
    link.wait_for_provider_reconcile_quiescence().await;
    let providers = link.provider_snapshot();
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0].0, "remote");
    assert_ne!(providers[0].1, old);
    assert_eq!(harness.admission.session_generation(), Some(epoch));
    link.teardown_providers().await;
    drop(replacement);
    harness.cleanup();
}

#[tokio::test]
async fn origin_watch_cap_counts_pending_across_providers_and_sends_nothing_at_cap() {
    let mut harness = Harness::new(&["mgmt-v1", "subscribe-v1"]).await;
    harness.negotiated.peer_max_subscriptions = Some(1);
    let first = origin_watch_handler(&harness);
    let second = origin_watch_handler(&harness);
    let pump = harness.spawn_origin_pump();
    let route = subc_client_rs::RouteHandle::detached(12, 1);
    for handler in [&first, &second] {
        subc_client_rs::ModuleHandler::on_bind(handler.as_ref(), &origin_watch_bind(route)).await;
    }
    let first_task = tokio::spawn(async move {
        first
            .handle_attested_request(route, CancellationToken::new(), origin_watch_body())
            .await
    });
    let frame = harness.next_peer_non_keepalive().await;
    let FedHeader::Subscribe { id, .. } = frame.header else {
        panic!("subscribe");
    };
    let refusal = second
        .handle_attested_request(route, CancellationToken::new(), origin_watch_body())
        .await;
    assert!(
        matches!(refusal, subc_client_rs::HandlerOutcome::Error { code, .. } if code == "fed_subscription_limit")
    );
    assert!(harness.no_peer_frame_for(Duration::from_millis(50)).await);
    origin_watch_send(
        &mut harness,
        serde_json::json!({"type":"subscription_refused","id":id,"code":"fed_not_exposed"}),
        &[],
    )
    .await;
    assert!(
        matches!(timeout(Duration::from_secs(30), first_task).await.unwrap().unwrap(), subc_client_rs::HandlerOutcome::Error { code, .. } if code == "fed_not_exposed")
    );
    pump.abort();
    harness.cleanup();
}

#[tokio::test]
async fn origin_watch_claimed_scope_and_derive_error_refuse_before_send() {
    let mut harness = Harness::new(&["mgmt-v1", "subscribe-v1"]).await;
    let handler = origin_watch_handler(&harness);
    let route = subc_client_rs::RouteHandle::detached(12, 1);
    let mut bind = fed_claim_test_bind_request(route, subc_protocol::scope::ScopeKind::Head);
    bind.target = origin_watch_bind(route).target;
    subc_client_rs::ModuleHandler::on_bind(handler.as_ref(), &bind).await;
    assert!(
        matches!(handler.handle_attested_request(route, CancellationToken::new(), origin_watch_body()).await,
        subc_client_rs::HandlerOutcome::Error { code, message } if code == "fed_claim_unsupported" && message == "watches don't carry claims yet")
    );
    bind.scope.as_mut().unwrap().attributes = subc_protocol::scope::ScopeAttributes::new();
    let decision = subc_client_rs::ModuleHandler::on_bind(handler.as_ref(), &bind).await;
    assert_ne!(
        format!("{decision:?}"),
        format!("{:?}", subc_client_rs::BindDecision::accept())
    );
    assert!(
        matches!(handler.handle_attested_request(route, CancellationToken::new(), origin_watch_body()).await,
        subc_client_rs::HandlerOutcome::Error { code, .. } if code == "fed_claim_unsupported")
    );
    assert!(harness.no_peer_frame_for(Duration::from_millis(50)).await);
    harness.cleanup();
}

#[tokio::test]
async fn origin_watch_vault_bind_and_request_require_reserved_claustrum() {
    let mut harness = Harness::new(&["mgmt-v1", "subscribe-v1"]).await;
    let mut handler = origin_watch_handler(&harness);
    Arc::get_mut(&mut handler).unwrap().remote_module = "claustrum".into();
    let route = subc_client_rs::RouteHandle::detached(12, 1);
    let mut bind = origin_watch_bind(route);
    bind.principal = Some(subc_protocol::Principal::Direct);
    let decision = subc_client_rs::ModuleHandler::on_bind(handler.as_ref(), &bind).await;
    assert!(format!("{decision:?}").contains("fed_not_authorized"));
    assert!(
        matches!(handler.handle_attested_request(route, CancellationToken::new(), origin_watch_body()).await,
        subc_client_rs::HandlerOutcome::Error { code, .. } if code == "fed_not_authorized")
    );
    bind.principal = Some(subc_protocol::Principal::Reserved {
        module_id: "claustrum".into(),
    });
    subc_client_rs::ModuleHandler::on_bind(handler.as_ref(), &bind).await;
    let other_epoch = subc_client_rs::RouteHandle::detached(12, 2);
    assert!(
        matches!(handler.handle_attested_request(other_epoch, CancellationToken::new(), origin_watch_body()).await,
        subc_client_rs::HandlerOutcome::Error { code, .. } if code == "fed_not_authorized")
    );
    assert!(harness.no_peer_frame_for(Duration::from_millis(50)).await);
    harness.cleanup();
}

macro_rules! origin_watch_end_test {
    ($name:ident, $reason:literal, $clean:expr) => {
        #[test]
        fn $name() {
            let outcome = peer_session::end_outcome($reason, &[]);
            if $clean { assert_eq!(outcome, subc_client_rs::HandlerOutcome::Streamed); }
            else { assert!(matches!(outcome, subc_client_rs::HandlerOutcome::ErrorWithDetail { code, detail, .. } if code == "fed_subscription_ended" && detail == serde_json::json!({"reason":$reason}))); }
        }
    }
}
origin_watch_end_test!(origin_watch_end_completed, "completed", true);
origin_watch_end_test!(origin_watch_end_unsubscribed, "unsubscribed", true);
origin_watch_end_test!(origin_watch_end_lagged, "lagged", false);
origin_watch_end_test!(origin_watch_end_module_restarted, "module_restarted", false);
origin_watch_end_test!(origin_watch_end_not_exposed, "not_exposed", false);
origin_watch_end_test!(origin_watch_end_revoked, "revoked", false);
origin_watch_end_test!(origin_watch_end_rotating, "rotating", false);
origin_watch_end_test!(origin_watch_end_draining, "draining", false);
origin_watch_end_test!(origin_watch_end_session_closed, "session_closed", false);
origin_watch_end_test!(origin_watch_end_future, "future_reason", false);

#[test]
fn origin_watch_end_module_error_preserves_code_message_detail() {
    assert_eq!(
        peer_session::end_outcome(
            "module_error",
            br#"{"code":"denied","message":"private","detail":{"scope":"a"}}"#
        ),
        subc_client_rs::HandlerOutcome::ErrorWithDetail {
            code: "denied".into(),
            message: "private".into(),
            detail: serde_json::json!({"scope":"a"}),
        }
    );
    assert_eq!(
        peer_session::end_outcome("module_error", br#"{"code":"denied"}"#),
        subc_client_rs::HandlerOutcome::ErrorWithDetail {
            code: "denied".into(),
            message: String::new(),
            detail: serde_json::Value::Null,
        }
    );
}

#[tokio::test]
async fn origin_watch_peer_without_serving_cap_refuses_without_subscribe() {
    let mut harness = Harness::new(&["mgmt-v1", "subscribe-v1"]).await;
    harness.negotiated.peer_max_subscriptions = None;
    let handler = origin_watch_handler(&harness);
    let pump = harness.spawn_origin_pump();
    let route = subc_client_rs::RouteHandle::detached(12, 1);
    subc_client_rs::ModuleHandler::on_bind(handler.as_ref(), &origin_watch_bind(route)).await;
    assert!(
        matches!(handler.handle_attested_request(route, CancellationToken::new(), origin_watch_body()).await,
        subc_client_rs::HandlerOutcome::Error { code, .. } if code == "fed_limits_unsupported")
    );
    assert!(
        harness.no_peer_frame_for(Duration::from_millis(50)).await,
        "a local watch refusal must send neither subscribe nor bye"
    );
    pump.abort();
    harness.cleanup();
}

#[tokio::test]
async fn origin_watch_manifest_requires_nonzero_serving_cap() {
    let body = serde_json::to_vec(&serde_json::json!({"modules": [{
        "module_id": "fixture-module", "module_version": "1",
        "management": {"operations": [
            {"name": "fixture.get", "kind": "query"},
            {"name": "fixture.watch", "kind": "query", "delivery": "watch"}
        ]}
    }]}))
    .unwrap();
    for cap in [None, Some(1)] {
        let mut harness = Harness::new(&["mgmt-v1", "subscribe-v1"]).await;
        harness.negotiated.peer_max_subscriptions = cap;
        let generation = harness.admission.pure_facts().unwrap().session_generation;
        let registration = peer_session::WatchRegistration::new(
            &harness.link_handle,
            generation,
            harness.handle.clone(),
            &harness.negotiated,
        );
        let session = harness.link_handle.origin_session(generation).unwrap();
        let modules = translate_and_validate_catalog(
            &body,
            CatalogNegotiation {
                subscriptions: session.supported(),
            },
        )
        .unwrap();
        let manifest = crate::reexport::reexport_manifest("peer", &modules[0]);
        let subc_protocol::manifest::ProviderRole::ManagementSurface { operations, .. } =
            &manifest.provides[0]
        else {
            panic!("management");
        };
        let expected = if cap.is_some() {
            vec!["fixture.get", "fixture.watch"]
        } else {
            vec!["fixture.get"]
        };
        assert_eq!(
            operations
                .iter()
                .map(|op| op.name.as_str())
                .collect::<Vec<_>>(),
            expected,
            "peer serving cap {cap:?}"
        );
        assert_eq!(
            manifest.operation_delivery.contains_key("fixture.watch"),
            cap.is_some(),
            "peer serving cap {cap:?}"
        );
        drop(registration);
        harness.cleanup();
    }
}

#[test]
fn origin_watch_never_federate_operations_are_not_reexported() {
    let forbidden = crate::forwarder::NEVER_FEDERATE_MANAGEMENT_OPERATIONS;
    let mut operations = forbidden
        .iter()
        .map(|op| serde_json::json!({"name":op,"kind":"query","delivery":"watch"}))
        .collect::<Vec<_>>();
    operations.push(serde_json::json!({"name":"fixture.watch","kind":"query","delivery":"watch"}));
    let body = serde_json::to_vec(&serde_json::json!({"modules":[{"module_id":"fixture-module","module_version":"1","management":{"operations":operations}}]})).unwrap();
    let modules = translate_and_validate_catalog(
        &body,
        CatalogNegotiation {
            subscriptions: true,
        },
    )
    .unwrap();
    let manifest = crate::reexport::reexport_manifest("peer", &modules[0]);
    assert_eq!(
        manifest.operation_delivery.keys().collect::<Vec<_>>(),
        vec!["fixture.watch"]
    );
    let subc_protocol::manifest::ProviderRole::ManagementSurface { operations, .. } =
        &manifest.provides[0]
    else {
        panic!("management");
    };
    assert_eq!(
        operations
            .iter()
            .map(|op| op.name.as_str())
            .collect::<Vec<_>>(),
        vec!["fixture.watch"]
    );
}

async fn origin_watch_assert_inbound_gate(
    module: &str,
    op: &str,
    exposed: bool,
    class: Option<DeviceClass>,
    expected: bool,
) {
    let mut harness =
        Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
    let exposure: Vec<ExposeEntry> = if exposed {
        vec![ExposeEntry::Operation {
            module: module.into(),
            operation: op.into(),
        }]
    } else {
        vec![]
    };
    let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, _events, _, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog);
    // Model a previously approved exposure whose peer class can change at runtime.
    // Profile loading rejects consumed-service exposure to a non-computer earlier.
    harness.admission.lock_state().static_expose = exposure.into();
    harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = class;
    let snapshot = harness.admission.authority_snapshot();
    assert_eq!(
        harness
            .admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Management,
                module,
                op,
                &snapshot
            )
            .is_some(),
        expected,
        "unary gate"
    );
    assert_eq!(
        harness
            .admission
            .subscription_still_exposed(session.peer(), module, op, &snapshot),
        expected,
        "watch gate"
    );
    harness.cleanup();
}

#[tokio::test]
async fn origin_watch_consumed_service_requires_computer_just_like_unary() {
    for class in [
        Some(DeviceClass::Phone),
        Some(DeviceClass::App),
        None,
        Some(DeviceClass::Computer),
    ] {
        origin_watch_assert_inbound_gate(
            "claustrum",
            "federation.remote_watch",
            true,
            class,
            class == Some(DeviceClass::Computer),
        )
        .await;
    }
}

#[tokio::test]
async fn origin_watch_live_exposure_refuses_hidden_operation_just_like_unary() {
    origin_watch_assert_inbound_gate(
        "fixture-module",
        "fixture.watch",
        false,
        Some(DeviceClass::Computer),
        false,
    )
    .await;
    origin_watch_assert_inbound_gate(
        "fixture-module",
        "fixture.watch",
        true,
        Some(DeviceClass::Computer),
        true,
    )
    .await;
}

#[tokio::test]
async fn origin_watch_never_federate_gate_refuses_even_when_exposed_just_like_unary() {
    origin_watch_assert_inbound_gate(
        "callosum",
        crate::forwarder::PEER_KEYS_READ_OPERATION,
        true,
        Some(DeviceClass::Computer),
        false,
    )
    .await;
}

#[tokio::test]
async fn origin_watch_local_vectors_match_production_relay_and_sdk() {
    use sha2::{Digest, Sha256};
    let mut harness = Harness::new(&["mgmt-v1", "subscribe-v1"]).await;
    harness.negotiated.peer_max_subscriptions = Some(1);
    let handler = origin_watch_handler(&harness);
    // The peer has a new key in each run. The recording names it by a fixed one.
    let peer_fp = handler.peer_fp.clone();
    let pump = harness.spawn_origin_pump();
    let mut local =
        subc_client_rs::test_support::ModuleHarness::start(|_| OriginWatchModule(handler), [])
            .await;
    let route = local
        .bind_route(origin_watch_bind(subc_client_rs::RouteHandle::detached(
            12, 1,
        )))
        .await;
    let mut rows = Vec::new();
    let row = |case: &str, frame: &subc_protocol::frame::Frame| {
        let body = std::str::from_utf8(&frame.body)
            .unwrap()
            .replace(&peer_fp, &"1".repeat(32));
        serde_json::json!({"case":case,"module_id":"fixture-module","frame_type":format!("{:?}",frame.header.ty),
            "body_hex":hex::encode(&body),"body_json":serde_json::from_str::<serde_json::Value>(&body).ok()})
    };
    for (index, reason) in [
        "completed",
        "unsubscribed",
        "module_error",
        "lagged",
        "module_restarted",
        "not_exposed",
        "revoked",
        "rotating",
        "draining",
        "future_reason",
        "session_closed",
    ]
    .into_iter()
    .enumerate()
    {
        let corr = local.send_request(route, origin_watch_body()).await;
        let id = if index == 0 {
            let frame = harness.next_peer_non_keepalive().await;
            let FedHeader::Subscribe { id, .. } = frame.header else {
                panic!("subscribe");
            };
            let capped = local.send_request(route, origin_watch_body()).await;
            let frame = timeout(Duration::from_secs(30), local.read_reply(route, capped))
                .await
                .unwrap();
            assert_eq!(frame.header.ty, subc_protocol::FrameType::Error);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap()["code"],
                "fed_subscription_limit"
            );
            rows.push(row("cap_refusal", &frame));
            origin_watch_send(
                &mut harness,
                serde_json::json!({"type":"open","id":id}),
                &[],
            )
            .await;
            assert!(timeout(Duration::from_millis(50), local.next_frame())
                .await
                .is_err());
            rows.push(serde_json::json!({"case":"open","module_id":"fixture-module","local_frames":[],"request":serde_json::from_slice::<serde_json::Value>(&origin_watch_body()).unwrap()}));
            let notice = b" {\"snapshot\":1}\n";
            origin_watch_send(
                &mut harness,
                serde_json::json!({"type":"notice","id":id}),
                notice,
            )
            .await;
            let frame = timeout(Duration::from_secs(30), local.next_frame())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(frame.body, notice);
            rows.push(row("notice", &frame));
            id
        } else {
            origin_watch_open(&mut harness).await
        };
        if reason == "session_closed" {
            harness.send_peer_bye("fed_rekey").await;
        } else {
            let body = if reason == "module_error" {
                br#"{"code":"denied","message":"private","detail":{"scope":"a"}}"#.as_slice()
            } else if reason == "future_reason" {
                b"opaque future body".as_slice()
            } else {
                &[]
            };
            origin_watch_send(
                &mut harness,
                serde_json::json!({"type":"end","id":id,"reason":reason}),
                body,
            )
            .await;
        }
        let frame = timeout(Duration::from_secs(30), local.read_reply(route, corr))
            .await
            .unwrap();
        rows.push(row(reason, &frame));
    }
    local.shutdown().await;
    pump.abort();
    harness.cleanup();
    let bytes = serde_json::to_vec_pretty(&rows).unwrap();
    let checksum = format!("{:x}  local.json\n", Sha256::digest(&bytes));
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/fed-reexport-watch-v2");
    if std::env::var_os("CK_GENERATE_REEXPORT_WATCH_VECTORS").is_some() {
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("local.json"), &bytes).unwrap();
        std::fs::write(root.join("SHA256SUMS"), checksum).unwrap();
    } else {
        assert_eq!(std::fs::read(root.join("local.json")).unwrap(), bytes);
        assert_eq!(
            std::fs::read_to_string(root.join("SHA256SUMS")).unwrap(),
            checksum
        );
    }
}

/// Open one origin watch on `harness`'s provider generation and return the
/// handler's task, the generation and the peer-side subscription id.
async fn origin_watch_start_on_provider(
    harness: &mut Harness,
) -> (
    tokio::task::JoinHandle<subc_client_rs::HandlerOutcome>,
    u64,
    u64,
) {
    let handler = origin_watch_handler(harness);
    let generation = handler.provider_generation;
    let route = subc_client_rs::RouteHandle::detached(12, 1);
    subc_client_rs::ModuleHandler::on_bind(handler.as_ref(), &origin_watch_bind(route)).await;
    let task = tokio::spawn(async move {
        handler
            .handle_attested_request(route, CancellationToken::new(), origin_watch_body())
            .await
    });
    let id = origin_watch_open(harness).await;
    (task, generation, id)
}

/// A drain of the remote module's provider generation (a remote upgrade,
/// re-registration or removal) stops its open watches as soon as it begins,
/// so the drain never waits out its deadline for a watch that cannot finish
/// on its own. The local viewer is told to reopen (`module_restarted`), not
/// that the stream completed.
#[tokio::test]
async fn origin_watch_provider_drain_stops_the_watch_at_once_with_module_restarted() {
    let mut harness = Harness::new(&["mgmt-v1", "subscribe-v1"]).await;
    let _pump = harness.spawn_origin_pump();
    let (task, generation, id) = origin_watch_start_on_provider(&mut harness).await;
    harness.admission.freeze_provider(generation);
    harness.admission.provider_task_terminated(generation);
    assert_eq!(
        harness.next_peer_non_keepalive().await.header,
        FedHeader::Unsubscribe { id },
        "the drain must ask the peer to stop the watch at once"
    );
    // No `end` from the peer yet: the drain must not wait on a round trip.
    timeout(
        Duration::from_secs(30),
        harness.admission.wait_provider_fully_quiescent(generation),
    )
    .await
    .expect("the drained generation quiesces without waiting for the peer's end");
    assert_eq!(
        timeout(Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap(),
        peer_session::end_outcome(crate::subscription::END_MODULE_RESTARTED, &[])
    );
    // The peer's late `end` for the stopped watch is still a valid frame.
    origin_watch_send(
        &mut harness,
        serde_json::json!({"type":"end","id":id,"reason":"unsubscribed"}),
        &[],
    )
    .await;
    assert!(harness.no_peer_frame_for(Duration::from_millis(50)).await);
    harness.cleanup();
}

/// A force-cancel of the provider generation (a drain's deadline, or a
/// registration abandoned mid-replacement) ends the watch with the same
/// reopen terminal. It never returns `HandlerOutcome::Streamed`, which the
/// local viewer would see as the watch completing normally, even when the
/// peer answers the unsubscribe with `end {unsubscribed}`.
#[tokio::test]
async fn origin_watch_provider_force_cancel_ends_module_restarted_not_streamed() {
    let mut harness = Harness::new(&["mgmt-v1", "subscribe-v1"]).await;
    let _pump = harness.spawn_origin_pump();
    let (task, generation, id) = origin_watch_start_on_provider(&mut harness).await;
    harness.admission.force_cancel_provider(generation);
    assert_eq!(
        harness.next_peer_non_keepalive().await.header,
        FedHeader::Unsubscribe { id }
    );
    origin_watch_send(
        &mut harness,
        serde_json::json!({"type":"end","id":id,"reason":"unsubscribed"}),
        &[],
    )
    .await;
    assert_eq!(
        timeout(Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap(),
        peer_session::end_outcome(crate::subscription::END_MODULE_RESTARTED, &[])
    );
    harness.cleanup();
}

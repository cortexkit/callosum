fn fed_claim_test_bind_request(
    route: subc_client_rs::RouteHandle,
    kind: subc_protocol::scope::ScopeKind,
) -> subc_client_rs::RouteBindRequest {
    use subc_protocol::scope::{ScopeAttributes, ScopeStamp};
    let attributes = if kind == subc_protocol::scope::ScopeKind::Head {
        ScopeAttributes::new()
            .with_agent_id(Some("sage".into()))
            .with_delegates(true)
    } else {
        ScopeAttributes::new()
    };
    let stamp = ScopeStamp::new(
        subc_protocol::Principal::Reserved {
            module_id: "prefrontal".into(),
        },
        "claim-scope",
        1,
        kind,
    )
    .with_owner_authorized(true)
    .with_attributes(attributes);
    subc_client_rs::RouteBindRequest::new(
        route,
        subc_protocol::RouteTarget::ToolProvider {
            module_id: "fed:peer:remote".into(),
        },
        subc_protocol::BindIdentity::new("local-stub", "local-stub"),
    )
    .with_scope(stamp)
}

async fn fed_claim_test_bind(
    handler: &ReexportHandler,
    route: subc_client_rs::RouteHandle,
    kind: subc_protocol::scope::ScopeKind,
) {
    let request = fed_claim_test_bind_request(route, kind);
    subc_client_rs::ModuleHandler::on_bind(handler, &request).await;
}

async fn fed_claim_test_drive_origin(
    harness: &mut Harness,
    handler: Arc<ReexportHandler>,
    route: subc_client_rs::RouteHandle,
) -> (subc_client_rs::HandlerOutcome, Option<serde_json::Value>) {
    let outbound = Arc::clone(&handler.outbound);
    let mut caller = tokio::spawn(async move {
        handler
            .handle_attested_request(route, CancellationToken::new(), call_body("pure"))
            .await
    });
    tokio::select! {
        outcome=&mut caller=>(outcome.unwrap(),None),
        frame=harness.next_peer_call_frame(Duration::from_secs(30))=>{
            let FedHeader::Call {effect,on_behalf_of,..}=frame.header else {panic!("expected call")};
            let entry=outbound.lock().await.remove(&effect).unwrap();
            assert!(entry.reply.send(OutboundReply::Terminal(OutboundTerminal { binary: false,
                kind:CallFrameKind::Response,body:b"ok".to_vec(),body_omitted:false,
            })).is_ok());
            (caller.await.unwrap(),on_behalf_of)
        }
    }
}

#[tokio::test]
async fn rotation_claimless_origin_uses_successor_negotiation() {
    use fed_core::session::{FEATURE_CALL_ORIGIN_V1, FEATURE_ON_BEHALF_V1};
    use subc_client_rs::{BindDecision, ModuleHandler, RouteBindRequest, RouteHandle};
    use subc_protocol::{BindIdentity, Principal, RouteTarget};

    async fn peer(origin: bool) -> Harness {
        let features = if origin {
            &[
                FEATURE_MGMT_V1,
                FEATURE_ON_BEHALF_V1,
                FEATURE_CALL_ORIGIN_V1,
            ][..]
        } else {
            &[][..]
        };
        Harness::new_with_phone_hello(
            features,
            false,
            PhoneHello::Params(params("peer", INC_B, features, 60_000)),
        )
        .await
    }

    for successor_has_origin in [false, true] {
        let mut retiring = peer(!successor_has_origin).await;
        let mut successor = peer(successor_has_origin).await;
        let handler = retiring.provider_handler(30_000);
        let outbound = Arc::clone(&handler.outbound);
        let link = handler.session.clone();
        let route = RouteHandle::detached(23, 1);
        let bind = RouteBindRequest::new(
            route,
            RouteTarget::ToolProvider {
                module_id: "fed:peer:remote".into(),
            },
            BindIdentity::new("local-stub", "local-stub"),
        )
        .with_principal(Principal::Direct);
        assert_eq!(
            format!("{:?}", handler.on_bind(&bind).await),
            format!("{:?}", BindDecision::accept())
        );

        link.enter_draining(1);
        let gate = match &*link.state.lock().unwrap() {
            PeerLinkState::Draining { gate, .. } => Arc::clone(gate),
            _ => panic!("expected draining link"),
        };
        let mut caller = tokio::spawn(async move {
            handler
                .handle_attested_request(route, CancellationToken::new(), call_body("pure"))
                .await
        });
        tokio::select! {
            () = wait_for_parked(&gate, 1) => {},
            outcome = &mut caller => panic!("claimless origin call failed instead of parking: {outcome:?}"),
            frame = retiring.next_peer_call_frame(Duration::from_secs(30)) => panic!("call reached retiring session: {:?}", frame.header),
        }
        let stamp = outbound
            .lock()
            .await
            .values()
            .next()
            .unwrap()
            .written_on
            .clone();
        assert!(stamp.get().is_none());
        link.install_with_generation(successor.handle.clone(), 8);
        let frame = successor
            .next_peer_call_frame(Duration::from_secs(30))
            .await;
        let FedHeader::Call {
            effect,
            origin,
            on_behalf_of,
            ..
        } = frame.header
        else {
            panic!("expected call")
        };
        assert!(on_behalf_of.is_none());
        assert_eq!(
            origin,
            successor_has_origin.then(|| serde_json::json!({"principal":"direct"}))
        );
        assert_eq!(stamp.get(), Some(&8));
        let entry = outbound.lock().await.remove(&effect).unwrap();
        entry
            .reply
            .send(OutboundReply::Terminal(OutboundTerminal {
                binary: false,
                kind: CallFrameKind::Response,
                body: b"successor".to_vec(),
                body_omitted: false,
            }))
            .ok()
            .expect("parked call still awaiting its terminal");
        assert_eq!(
            caller.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"successor".to_vec())
        );
        retiring.cleanup();
        successor.cleanup();
    }
}

#[tokio::test]
async fn federated_claim_regression_missing_route_claim_entry_is_not_claimless() {
    let mut harness = Harness::new(&["effects-v1", "mgmt-v1"]).await;
    let handler = harness.provider_handler(30_000);
    let route = subc_client_rs::RouteHandle::detached(23, 1);
    handler
        .route_surfaces
        .lock()
        .unwrap()
        .insert(route.channel, CallSurfaceKind::Tool);
    let (outcome, _) = fed_claim_test_drive_origin(&mut harness, handler, route).await;
    assert!(
        matches!(outcome,subc_client_rs::HandlerOutcome::Error {ref code,..} if code=="fed_claim_unsupported"),
        "a missing claim entry must refuse rather than borrow claimless authority: {outcome:?}"
    );
    harness.cleanup();
}

fn fed_claim_test_poison_attribution(handler: &ReexportHandler) {
    let poisoned = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let _claims = handler.route_claims.lock().unwrap();
                panic!("poison route attribution fixture");
            })
            .join()
    });
    assert!(poisoned.is_err());
}

#[tokio::test]
async fn federated_claim_regression_poisoned_attribution_refuses_binds_and_requests() {
    use subc_client_rs::{BindDecision, ModuleHandler, RouteHandle};
    use subc_protocol::scope::ScopeKind;

    let mut harness = Harness::new(&["effects-v1", "mgmt-v1"]).await;
    let handler = harness.provider_handler(30_000);
    let route = RouteHandle::detached(28, 1);
    fed_claim_test_bind(&handler, route, ScopeKind::Head).await;
    fed_claim_test_poison_attribution(&handler);

    let request = fed_claim_test_bind_request(RouteHandle::detached(28, 2), ScopeKind::Head);
    let decision = handler.on_bind(&request).await;
    assert_eq!(
        format!("{decision:?}"),
        format!(
            "{:?}",
            BindDecision::reject(
                "fed_claim_unsupported",
                "route scope attribution is unavailable"
            )
        )
    );
    let (outcome, _) = fed_claim_test_drive_origin(&mut harness, Arc::clone(&handler), route).await;
    assert!(
        matches!(outcome, subc_client_rs::HandlerOutcome::Error { ref code, ref message }
            if code == "fed_claim_unsupported" && !message.contains("[effect:")),
        "poisoned attribution must refuse before admission: {outcome:?}"
    );
    handler.on_route_gone(&route).await;
    assert!(!handler
        .route_surfaces
        .lock()
        .unwrap()
        .contains_key(&route.channel));
    harness.cleanup();
}

#[tokio::test]
async fn federated_claim_regression_poison_during_name_lookup_refuses_and_releases_guard() {
    use subc_client_rs::{BindDecision, ModuleHandler, RouteHandle};
    use subc_protocol::scope::ScopeKind;

    let harness = Harness::new(&["effects-v1", "mgmt-v1"]).await;
    let (names, mut daemon) = crate::subc::scripted_daemon::start("claim-name-poison").await;
    let mut handler = harness.provider_handler(30_000);
    Arc::get_mut(&mut handler).unwrap().claim_names = Some(names);
    let route = RouteHandle::detached(29, 1);
    let request = fed_claim_test_bind_request(route, ScopeKind::Head);
    let binding = tokio::spawn({
        let handler = Arc::clone(&handler);
        async move { handler.on_bind(&request).await }
    });
    let query = loop {
        let frame = daemon.next_of(subc_protocol::FrameType::Request).await;
        if frame.header.channel != 0 {
            break frame;
        }
    };
    assert!(!binding.is_finished());
    fed_claim_test_poison_attribution(&handler);
    daemon.send(crate::subc::scripted_daemon::reply(
        subc_protocol::FrameType::Response,
        query.header.channel,
        query.header.epoch,
        query.header.corr,
        serde_json::json!({"result":{"agents":[]}})
            .to_string()
            .into_bytes(),
    ));
    let decision = binding.await.expect("bind guard must not panic on poison");
    assert_eq!(
        format!("{decision:?}"),
        format!(
            "{:?}",
            BindDecision::reject(
                "fed_claim_unsupported",
                "route scope attribution is unavailable"
            )
        )
    );
    assert!(handler.route_surfaces.lock().unwrap().is_empty());
    harness.cleanup();
}

#[tokio::test]
async fn federated_claim_regression_pure_reads_do_not_require_mutation_gate() {
    for state in ["recovery", "poisoned", "rotation"] {
        let mut harness = Harness::new_with_phone_hello(
            &["mgmt-v1", "on-behalf-v1"],
            false,
            PhoneHello::Params(params(
                "peer",
                INC_B,
                &["effects-v1", "mgmt-v1", "on-behalf-v1"],
                60_000,
            )),
        )
        .await;
        let handler = harness.provider_handler(30_000);
        let route = subc_client_rs::RouteHandle::detached(24, 1);
        fed_claim_test_bind(
            handler.as_ref(),
            route,
            subc_protocol::scope::ScopeKind::Head,
        )
        .await;
        {
            let mut admission = harness.admission.state.lock().unwrap();
            admission.gate = MutationGateState::Closed(if state == "poisoned" {
                GateCloseReason::poisoned_epoch()
            } else {
                state.into()
            });
            if state == "rotation" {
                admission.rotating = true;
                admission.session.as_ref().unwrap().fence.cancel();
            }
        }
        let (outcome, _) = fed_claim_test_drive_origin(&mut harness, handler, route).await;
        assert_eq!(
            outcome,
            subc_client_rs::HandlerOutcome::Response(b"ok".to_vec()),
            "pure read failed in {state}"
        );
        harness.cleanup();
    }
}

#[tokio::test]
async fn federated_claim_regression_derived_claim_cannot_strip_on_successor() {
    for kind in [
        subc_protocol::scope::ScopeKind::Head,
        subc_protocol::scope::ScopeKind::Worker,
    ] {
        let mut first = Harness::new(&["effects-v1", "mgmt-v1"]).await;
        let mut successor = Harness::new_with_phone_hello(
            &["mgmt-v1", "on-behalf-v1"],
            false,
            PhoneHello::Params(params(
                "peer",
                INC_B,
                &["effects-v1", "mgmt-v1", "on-behalf-v1"],
                60_000,
            )),
        )
        .await;
        let handler = first.provider_handler(30_000);
        let route = subc_client_rs::RouteHandle::detached(25, 1);
        fed_claim_test_bind(handler.as_ref(), route, kind).await;
        handler.session.enter_draining(1);
        let outbound = Arc::clone(&handler.outbound);
        let mut caller = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_attested_request(route, CancellationToken::new(), call_body("pure"))
                    .await
            }
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while outbound.lock().await.is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "pure call did not reach send selection"
            );
            tokio::task::yield_now().await;
        }
        handler
            .session
            .install_with_generation(successor.handle.clone(), 99);
        let (frame, successor_used) = tokio::select! {
            frame=first.next_peer_call_frame(Duration::from_secs(30))=>(frame,false),
            frame=successor.next_peer_call_frame(Duration::from_secs(30))=>(frame,true),
            outcome=&mut caller=>panic!("claimed pure call unexpectedly refused: {:?}",outcome.unwrap()),
        };
        let FedHeader::Call {
            effect,
            on_behalf_of,
            ..
        } = frame.header
        else {
            panic!("expected call")
        };
        let stripped = successor_used && on_behalf_of.is_none();
        let entry = outbound.lock().await.remove(&effect).unwrap();
        assert!(entry
            .reply
            .send(OutboundReply::Terminal(OutboundTerminal {
                binary: false,
                kind: CallFrameKind::Response,
                body: b"ok".to_vec(),
                body_omitted: false,
            }))
            .is_ok());
        assert_eq!(
            caller.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"ok".to_vec())
        );
        assert!(
            !stripped,
            "a claim-capable successor received an authorized call claimless"
        );
        first.cleanup();
        successor.cleanup();
    }
}

#[tokio::test]
async fn federated_claim_regression_rejected_bind_has_no_claim_record() {
    use subc_protocol::scope::{ScopeAttributes, ScopeKind};
    let harness = Harness::new(&["effects-v1", "mgmt-v1"]).await;
    let mut handler = harness.provider_handler(30_000);
    let route = subc_client_rs::RouteHandle::detached(26, 1);
    let mut request = fed_claim_test_bind_request(route, ScopeKind::Head);
    request.scope.as_mut().unwrap().attributes =
        ScopeAttributes::new().with_flow_id(Some("incomplete-flow".into()));
    subc_client_rs::ModuleHandler::on_bind(handler.as_ref(), &request).await;
    let after_derive_rejection = handler.route_claim_count();
    Arc::get_mut(&mut handler).unwrap().remote_module = crate::subc::VAULT_MODULE_ID.into();
    let request = subc_client_rs::RouteBindRequest::new(
        route,
        subc_protocol::RouteTarget::ToolProvider {
            module_id: "fed:peer:claustrum".into(),
        },
        subc_protocol::BindIdentity::new("local-stub", "local-stub"),
    );
    subc_client_rs::ModuleHandler::on_bind(handler.as_ref(), &request).await;
    let after_principal_rejection = handler.route_claim_count();
    assert_eq!(
        (after_derive_rejection, after_principal_rejection),
        (0, 0),
        "rejected binds must not leave even an explicit claimless record"
    );
    harness.cleanup();
}

async fn fed_claim_test_name_bind(gone_then_rebind: bool) {
    use subc_protocol::scope::ScopeKind;
    let mut harness = Harness::new_with_phone_hello(
        &["mgmt-v1", "on-behalf-v1"],
        false,
        PhoneHello::Params(params(
            "peer",
            INC_B,
            &["effects-v1", "mgmt-v1", "on-behalf-v1"],
            60_000,
        )),
    )
    .await;
    let (names, mut daemon) = crate::subc::scripted_daemon::start("claim-name-bind").await;
    let mut handler = harness.provider_handler(30_000);
    Arc::get_mut(&mut handler).unwrap().claim_names = Some(names);
    let route = subc_client_rs::RouteHandle::detached(27, 1);
    let request = fed_claim_test_bind_request(route, ScopeKind::Head);
    let binding = tokio::spawn({
        let handler = Arc::clone(&handler);
        async move { subc_client_rs::ModuleHandler::on_bind(handler.as_ref(), &request).await }
    });
    let query = loop {
        let frame = daemon.next_of(subc_protocol::FrameType::Request).await;
        if frame.header.channel != 0 {
            break frame;
        }
    };
    assert!(
        !binding.is_finished(),
        "name fixture must still be awaiting its reply"
    );
    let while_pending = handler.route_claim_count();
    subc_client_rs::ModuleHandler::on_route_gone(handler.as_ref(), &route).await;
    if gone_then_rebind {
        let request = subc_client_rs::RouteBindRequest::new(
            route,
            subc_protocol::RouteTarget::ToolProvider {
                module_id: "fed:peer:remote".into(),
            },
            subc_protocol::BindIdentity::new("local-stub", "new-bind"),
        );
        subc_client_rs::ModuleHandler::on_bind(handler.as_ref(), &request).await;
    }
    daemon.send(crate::subc::scripted_daemon::reply(
        subc_protocol::FrameType::Response,
        query.header.channel,
        query.header.epoch,
        query.header.corr,
        serde_json::json!({"result":{"agents":[{"agentId":"sage","displayName":"Sage"}]}})
            .to_string()
            .into_bytes(),
    ));
    binding.await.unwrap();
    let after_lookup = handler.route_claim_count();
    if gone_then_rebind {
        let (outcome, claim) =
            fed_claim_test_drive_origin(&mut harness, Arc::clone(&handler), route).await;
        assert_eq!(
            outcome,
            subc_client_rs::HandlerOutcome::Response(b"ok".to_vec())
        );
        assert_eq!(
            (while_pending, after_lookup, claim),
            (0, 1, None),
            "an older lookup must not publish over the newer explicit claimless bind"
        );
    } else {
        assert_eq!(
            (while_pending, after_lookup),
            (0, 0),
            "route loss must not be undone by the name lookup result"
        );
    }
    harness.cleanup();
}

#[tokio::test]
async fn federated_claim_regression_name_lookup_cannot_resurrect_a_gone_route() {
    fed_claim_test_name_bind(false).await;
}

#[tokio::test]
async fn federated_claim_regression_older_bind_cannot_overwrite_newer_handle_generation() {
    fed_claim_test_name_bind(true).await;
}

#[tokio::test]
async fn federated_claim_regression_rotation_classifies_replays_before_busy() {
    let mut harness = Harness::new_with_phone_hello(
        &["mgmt-v1", "on-behalf-v1"],
        false,
        PhoneHello::Params(params(
            "peer",
            INC_B,
            &["effects-v1", "mgmt-v1", "on-behalf-v1"],
            60_000,
        )),
    )
    .await;
    let (session, forwarder, retention, mut outputs) = serving_path(&mut harness);
    let effect = EffectRef {
        incarnation: INC_B.into(),
        seq: 1,
    };
    let original = serde_json::json!({"kind":"agent","agent_id":"sage"});
    assert!(
        harness
            .store
            .ledger_admit_claim(
                harness.store.ledger_test_peer_key(&harness.peer_fp).unwrap(), &harness.peer_fp,
                &effect,
                1024,
                100,
                100_000,
                0,
                None,
                &mut || true,
                Some(&original)
            )
            .unwrap()
            .committed
    );
    harness
        .store
        .ledger_record(&harness.peer_fp, &effect, "response", b"executed", false, 0)
        .unwrap();
    let mut observed = Vec::new();
    let mut expected = Vec::new();
    for late_rotation in [false, true] {
        for case in ["changed", "absent", "same", "lookup-failed", "fresh"] {
            session.link.admission.clear_rotating();
            harness.store.fault_hooks().clear();
            if late_rotation {
                let admission = Arc::clone(&session.link.admission);
                let link = session.link.session.clone();
                harness
                    .store
                    .fault_hooks()
                    .arm_callback(FaultPoint::AfterInboundDispatchPermit, move || {
                        admission.set_rotating(&link, 1)
                    });
            } else {
                session
                    .link
                    .admission
                    .set_rotating(&session.link.session, 1);
            }
            if case == "lookup-failed" {
                harness
                    .store
                    .fault_hooks()
                    .arm(FaultPoint::BeforeLedgerClaimLookup);
            }
            let claim = match case {
                "changed" => Some(serde_json::json!({"kind":"agent","agent_id":"other"})),
                "absent" | "fresh" => None,
                _ => Some(original.clone()),
            };
            let frame = FedFrame {
                header: FedHeader::Call {
                    deferred: None,
                    origin: None,
                    effect: if case == "fresh" {
                        EffectRef {
                            seq: 2,
                            ..effect.clone()
                        }
                    } else {
                        effect.clone()
                    },
                    on_behalf_of: claim,
                    module: "not-exposed".into(),
                    surface: CallSurface::Tool,
                    mutating: Some(true),
                    confirmed_watermark: None,
                    confirmed_effects: None,
                    deadline_ms: 30_000,
                    framed: false,
                },
                body: b"not JSON".to_vec(),
            };
            session
                .on_frame(frame, &forwarder, &retention, &mut outputs)
                .await;
            // Refusals and replays reach the wire through the audit queue,
            // which writes their rows first; this test drives frames rather
            // than the session loop, so it sends what the queue hands back.
            session
                .flush_audited_forwarder_outputs(&forwarder, &mut outputs)
                .await;
            let response = harness.next_peer_non_keepalive().await;
            let outcome = match response.header {
                FedHeader::CallFrame {
                    kind: CallFrameKind::Response,
                    ..
                } => format!("response:{}", String::from_utf8(response.body).unwrap()),
                FedHeader::CallFrame {
                    kind: CallFrameKind::Error,
                    ..
                } => serde_json::from_slice::<serde_json::Value>(&response.body).unwrap()["code"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
                other => panic!("unexpected rotation terminal: {other:?}"),
            };
            observed.push((late_rotation, case, outcome));
            expected.push((
                late_rotation,
                case,
                match case {
                    "same" => "response:executed",
                    "lookup-failed" => "fed_dispatch_ambiguous",
                    "fresh" => "fed_busy",
                    _ => "fed_claim_mismatch",
                }
                .to_owned(),
            ));
        }
    }
    harness.store.fault_hooks().clear();
    assert_eq!(forwarder.in_flight(), 0);
    assert!(
        matches!(harness.store.ledger_lookup(&harness.peer_fp,&effect).unwrap(),crate::store::LedgerAnswer::Recorded {body,..} if body==b"executed")
    );
    assert_eq!(observed,expected,"both rotation exits must preserve replay outcomes and ambiguous failures before refusing a new call");
    harness.cleanup();
}

#[tokio::test]
async fn federated_claim_regression_rotation_withholds_matching_outcome_without_authority() {
    let mut harness = Harness::new_with_phone_hello(
        &["mgmt-v1", "on-behalf-v1"],
        false,
        PhoneHello::Params(params(
            "peer",
            INC_B,
            &["effects-v1", "mgmt-v1", "on-behalf-v1"],
            60_000,
        )),
    )
    .await;
    let (session, forwarder, retention, mut outputs) = serving_path(&mut harness);
    let effect = EffectRef {
        incarnation: INC_B.into(),
        seq: 1,
    };
    let original = serde_json::json!({"kind":"agent","agent_id":"sage"});
    assert!(
        harness
            .store
            .ledger_admit_claim(
                harness.store.ledger_test_peer_key(&harness.peer_fp).unwrap(), &harness.peer_fp,
                &effect,
                1024,
                100,
                100_000,
                0,
                None,
                &mut || true,
                Some(&original)
            )
            .unwrap()
            .committed
    );
    harness
        .store
        .ledger_record(
            &harness.peer_fp,
            &effect,
            "response",
            b"private-outcome",
            false,
            0,
        )
        .unwrap();
    session
        .link
        .admission
        .set_rotating(&session.link.session, 1);
    session.link.admission.state.lock().unwrap().tombstoned = true;
    for (claim, expected) in [
        (Some(original), "fed_dispatch_ambiguous"),
        (
            Some(serde_json::json!({"kind":"agent","agent_id":"other"})),
            "fed_claim_mismatch",
        ),
        (None, "fed_claim_mismatch"),
    ] {
        session
            .on_frame(
                FedFrame {
                    header: FedHeader::Call {
                        deferred: None,
                        origin: None,
                        effect: effect.clone(),
                        on_behalf_of: claim,
                        module: "remote".into(),
                        surface: CallSurface::Tool,
                        mutating: Some(true),
                        confirmed_watermark: None,
                        confirmed_effects: None,
                        deadline_ms: 30_000,
                        framed: false,
                    },
                    body: call_body("mutate"),
                },
                &forwarder,
                &retention,
                &mut outputs,
            )
            .await;
        // Refusals and replays reach the wire through the audit queue, which
        // writes their rows first; this test drives frames rather than the
        // session loop, so it sends what the queue hands back itself.
        session
            .flush_audited_forwarder_outputs(&forwarder, &mut outputs)
            .await;
        let reply = harness.next_peer_non_keepalive().await;
        assert!(matches!(
            reply.header,
            FedHeader::CallFrame {
                kind: CallFrameKind::Error,
                ..
            }
        ));
        let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body["code"], expected);
        assert!(!String::from_utf8(reply.body)
            .unwrap()
            .contains("private-outcome"));
    }
    assert_eq!(forwarder.in_flight(), 0);
    harness.cleanup();
}

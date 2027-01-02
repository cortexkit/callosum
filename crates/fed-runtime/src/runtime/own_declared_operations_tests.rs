use super::*;
use crate::subc::{ModulePhoneDeclaration, PhoneAudience, PhoneOperation, PhoneOperationSurface};
use serde_json::{json, Value};
use std::sync::atomic::AtomicU64;
use subc_client_rs::HandlerOutcome;

const READ: &str = "callosum.own_declared_operations_read";
const WATCH: &str = "callosum.own_declared_operations_watch";
const SAVE: &str = "callosum.device_access_save";

struct SwitchPeer {
    harness: Harness,
    dispatch: Arc<ConsumerDispatchShared>,
    runtime: Arc<RendezvousRuntime>,
    session_task: tokio::task::JoinHandle<CloseReason>,
    seq: u64,
    next_request_id: AtomicU64,
    cases: Vec<Value>,
}

impl SwitchPeer {
    async fn harness() -> Harness {
        let features = &[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1];
        Harness::new_with_phone_hello(
            features,
            false,
            PhoneHello::Params(params(
                "peer",
                INC_B,
                &[
                    FEATURE_MGMT_V1,
                    fed_core::session::FEATURE_SUBSCRIBE_V1,
                    FEATURE_EFFECTS_V1,
                ],
                60_000,
            )),
        )
        .await
    }

    async fn new(class: DeviceClass, release: bool) -> Self {
        let harness = Self::harness().await;
        let entry = harness
            .store
            .roster_commit(
                harness.peer_public,
                RosterEntry::local(LocalTrust::Verified, 1),
            )
            .unwrap();
        crate::store::roster_cli_set_class(
            &harness.root.join("store.db"),
            harness.peer_public,
            entry.roster_version,
            None,
            class.as_str(),
        )
        .unwrap();
        let entry = harness
            .store
            .roster_entry(harness.peer_public)
            .unwrap()
            .unwrap();
        assert_eq!(entry.device_class, Some(class));
        let expose = [ExposeEntry::Tool {
            module: "remote".into(),
            tool: "write".into(),
        }];
        Self::start(harness, entry, release, &expose).await
    }

    async fn start(
        mut harness: Harness,
        entry: RosterEntry,
        release: bool,
        expose: &[ExposeEntry],
    ) -> Self {
        harness.admission.publish_roster_entry(entry.clone());
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (session, events, dispatch, _) =
            harness.peer_session_with_catalog_and_exposure(None, None, expose, catalog);
        let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&session.shared));
        runtime.publish_roster_entry_startup(harness.peer_public, entry);
        let release_proof = harness
            .admission
            .session_release_build(session.admission_generation);
        release_proof.store(release, Ordering::Release);
        session.release_build.store(release, Ordering::Release);
        session
            .shared
            .health
            .track_release_build(harness.peer_public, &session.release_build);
        let mut catalog = sender_local_catalog(
            1,
            vec![sender_local_module(
                "remote".into(),
                vec![
                    "search".into(),
                    "write".into(),
                    "outside".into(),
                    "app_status".into(),
                ],
                vec![],
            )],
        );
        catalog.phone_declarations = Arc::new(BTreeMap::from([(
            "remote".into(),
            ModulePhoneDeclaration {
                management_descriptions: Default::default(),
                unread: false,
                module_name: "Notes".into(),
                incarnation: Some("daemon".into()),
                spawn: Some(7),
                effective_digest: Some("b".repeat(64)),
                operations: BTreeMap::from([
                    (
                        (PhoneOperationSurface::Tool, "search".into()),
                        PhoneOperation {
                            audiences: crate::subc::PhoneAudiences::from([PhoneAudience::Phone]),
                            title: Some("Search notes".into()),
                            description: Some("Search the notes on this computer.".into()),
                        },
                    ),
                    (
                        (PhoneOperationSurface::Tool, "write".into()),
                        PhoneOperation {
                            audiences: crate::subc::PhoneAudiences::from([PhoneAudience::Phone]),
                            ..PhoneOperation::default()
                        },
                    ),
                    (
                        (PhoneOperationSurface::Tool, "app_status".into()),
                        PhoneOperation {
                            audiences: crate::subc::PhoneAudiences::from([PhoneAudience::App]),
                            ..PhoneOperation::default()
                        },
                    ),
                ]),
            }
            .into(),
        )]));
        super::super::catalog::publish_catalog_if_changed(&session.shared, catalog)
            .await
            .unwrap();
        let local = session
            .shared
            .catalog_tx
            .borrow()
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap()
            .clone();
        let mut facts = device_access::catalog_facts(&local);
        let notes = facts.get_mut("remote").unwrap();
        notes
            .operations
            .get_mut(&(crate::device_access::Surface::Tool, "search".into()))
            .unwrap()
            .title = Some("Search notes".into());
        notes.groups.insert(
            "writing".into(),
            crate::device_access::GroupFacts {
                title: "Write notes".into(),
                description: Some("Make changes to notes on this computer.".into()),
            },
        );
        let writing = notes
            .operations
            .get_mut(&(crate::device_access::Surface::Tool, "write".into()))
            .unwrap();
        writing.group = Some("writing".into());
        writing.kind = Some(crate::device_access::Kind::Change);
        if release {
            writing.requires.push(crate::device_access::Requirement {
                module: "remote".into(),
                surface: Some(crate::device_access::Surface::Tool),
                name: "search".into(),
            });
        }
        session
            .shared
            .sharing
            .install_access_catalog_with_facts(&local, facts);
        session
            .shared
            .sharing
            .register(&harness.store, harness.peer_public, &harness.admission)
            .unwrap();
        // Keep the session's admission proof live for the lifetime of the test.
        let mut session = session;
        session.release_build = release_proof;
        let session_task = harness.spawn_production_session(session, events);
        Self {
            harness,
            dispatch,
            runtime,
            session_task,
            seq: 0,
            next_request_id: AtomicU64::new(0),
            cases: vec![],
        }
    }

    async fn send(&mut self, header: Value, body: &Value) {
        let frame = encode_frame(
            &serde_json::to_vec(&header).unwrap(),
            &serde_json::to_vec(body).unwrap(),
        )
        .unwrap();
        self.harness
            .peer_noise
            .send_all(&mut self.harness.peer_stream, &frame)
            .await
            .unwrap();
    }

    async fn next(&mut self) -> FedFrame {
        loop {
            let frame = self.harness.next_peer_catalog_frame().await;
            if !matches!(frame.header, FedHeader::Catalog { .. }) {
                return frame;
            }
        }
    }

    async fn call(&mut self, method: &str, params: Value) -> (String, Value) {
        self.seq += 1;
        let request = json!({"method":method, "params":params});
        self.send(json!({"type":"call", "effect":{"incarnation": INC_B, "seq": self.seq},
             "module":"callosum", "surface":"management", "mutating":method == SAVE, "deadline_ms":30_000}), &request).await;
        loop {
            let frame = self.next().await;
            let FedHeader::CallFrame { effect, kind, .. } = frame.header else {
                panic!("expected a call frame, got {:?}", frame.header)
            };
            assert_eq!(effect.seq, self.seq);
            if kind.is_terminal() {
                let kind = match kind {
                    fed_core::frame::CallFrameKind::Response => "response",
                    fed_core::frame::CallFrameKind::Error => "error",
                    other => panic!("expected a response or an error, got {other:?}"),
                }
                .to_owned();
                let body = serde_json::from_slice::<Value>(&frame.body).unwrap();
                self.cases
                    .push(json!({"request":request, "kind": kind, "body":body}));
                return (kind, body);
            }
        }
    }

    async fn subscribe(&mut self, id: u64, params: Value) -> FedHeader {
        self.send(
            json!({"type":"subscribe", "id":id, "module":"callosum", "op":WATCH}),
            &params,
        )
        .await;
        let frame = self.next().await;
        let reply = match &frame.header {
            FedHeader::Open { id: opened } if *opened == id => json!({"type":"open"}),
            FedHeader::SubscriptionRefused { id: refused, code } if *refused == id => {
                json!({"type":"subscription_refused", "code":code})
            }
            other => panic!("expected open or refusal, got {other:?}"),
        };
        self.cases
            .push(json!({"request":{"op":WATCH, "params":params}, "reply":reply}));
        frame.header
    }

    async fn notice(&mut self) -> Value {
        let frame = self.next().await;
        assert!(
            matches!(frame.header, FedHeader::Notice { id: 1, .. }),
            "{:?}",
            frame.header
        );
        let body = serde_json::from_slice::<Value>(&frame.body).unwrap();
        self.cases.push(json!({"notice":WATCH, "body":body}));
        body
    }

    async fn inventory(&self) -> Value {
        let result = device_access::handle_with_test_approval(
            Some(&self.runtime),
            Some(&subc_protocol::Principal::Direct),
            &json!({"method":device_access::READ, "params":{"fingerprint":self.harness.peer_public.fingerprint()}}),
            true,
        )
        .await;
        let HandlerOutcome::Response(bytes) = result else {
            panic!("inventory failed: {result:?}")
        };
        serde_json::from_slice::<Value>(&bytes).unwrap()["modules"].clone()
    }

    fn choices(&self) -> crate::store::DeviceAccessChoices {
        self.harness
            .store
            .device_access_choices(self.harness.peer_public)
            .unwrap()
            .unwrap()
    }

    async fn local_set(&self, enabled: bool) {
        self.set_tool("search", enabled).await;
    }

    async fn set_tool(&self, name: &str, enabled: bool) {
        let revision = self.choices().revision;
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let result = device_access::handle_with_test_approval(
            Some(&self.runtime),
            Some(&subc_protocol::Principal::Direct),
            &json!({"method":SAVE, "params":{"fingerprint":self.harness.peer_public.fingerprint(),
                "revision":revision,"request_id":format!("request-{request_id}"),"changes":[{"module":"remote", "surface":"tool", "name":name, "enabled":enabled}]}}),
            true,
        )
        .await;
        assert!(matches!(result, HandlerOutcome::Response(_)), "{result:?}");
    }

    async fn close(self) -> Vec<Value> {
        self.close_with_dispatches(0).await
    }

    async fn close_with_dispatches(self, count: usize) -> Vec<Value> {
        assert_eq!(self.dispatch.dispatched_calls(), count);
        self.harness.handle.fence();
        timeout(Duration::from_secs(30), self.session_task)
            .await
            .unwrap()
            .unwrap();
        self.harness.cleanup();
        self.cases
    }

    async fn finish(self, file: &str) {
        let cases = self.close().await;
        let path = format!("../../test-vectors/device-access-v1/own-{file}.json");
        let bytes = serde_json::to_string_pretty(&json!({"cases":cases})).unwrap() + "\n";
        if std::env::var_os("WRITE_DEVICE_ACCESS_VECTORS").is_some() {
            std::fs::write(path, bytes).unwrap();
        } else {
            assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
        }
    }
}

pub(crate) async fn assert_group_free_pairing_access<F>(
    class: DeviceClass,
    pair: impl FnOnce(PublicKey) -> F,
) where
    F: std::future::Future<Output = crate::runtime::qr_pairing_tests::Fixture>,
{
    let mut harness = SwitchPeer::harness().await;
    let key = harness.peer_public;
    // Serve from the actual store the ceremony committed, not a seeded roster.
    let paired = pair(key).await;
    harness.store = Arc::clone(&paired.store);
    let config = harness.store.device_configuration().unwrap();
    assert!(config.groups.is_empty());
    let device = config
        .devices
        .iter()
        .find(|peer| peer.public_key == key)
        .unwrap();
    assert_eq!(device.permission_group, None);
    let entry = harness.store.roster_entry(key).unwrap().unwrap();
    assert!(entry.effective_verified());
    assert_eq!(entry.device_class, Some(class));

    let mut peer = SwitchPeer::start(harness, entry, class == DeviceClass::Phone, &[]).await;
    peer.dispatch
        .set_scripted_outcome(crate::forwarder::DispatchOutcome::Response {
            body: br#"{"reached":true}"#.to_vec(),
            binary: false,
        });
    let (own, other) = if class == DeviceClass::Phone {
        ("search", "app_status")
    } else {
        ("app_status", "search")
    };
    for (seq, name, allowed) in [
        (1, own, true),
        (2, other, false),
        (3, "outside", false),
        (4, own, false),
    ] {
        if seq == 4 {
            peer.set_tool(own, false).await;
        }
        peer.send(json!({"type":"call", "effect":{"incarnation":INC_B,"seq":seq}, "module":"remote", "surface":"tool", "mutating":false,"deadline_ms":30_000}),
            &serde_json::from_slice(&call_body(name)).unwrap()).await;
        let (kind, body) = loop {
            let frame = peer.next().await;
            let FedHeader::CallFrame { effect, kind, .. } = frame.header else {
                panic!("expected a call frame, got {:?}", frame.header);
            };
            assert_eq!(effect.seq, seq);
            if kind.is_terminal() {
                break (kind, serde_json::from_slice::<Value>(&frame.body).unwrap());
            }
        };
        if allowed {
            assert_eq!(kind, fed_core::frame::CallFrameKind::Response, "{body}");
            assert_eq!(body, json!({"reached":true}));
        } else {
            assert_eq!(kind, fed_core::frame::CallFrameKind::Error, "{body}");
            assert!(
                matches!(
                    body["code"].as_str(),
                    Some("fed_not_exposed" | "fed_unknown_module")
                ),
                "{body}"
            );
        }
    }
    peer.close_with_dispatches(1).await;
}

#[tokio::test]
async fn own_declared_operations_release_phone_cannot_reenable_local_switch() {
    let mut p = SwitchPeer::new(DeviceClass::Phone, true).await;
    p.local_set(false).await;
    let off = p.choices();
    assert_eq!(off.choices.len(), 1);

    let (kind, body) = p.call(SAVE, json!({"fingerprint":p.harness.peer_public.fingerprint(),"revision":off.revision,
        "request_id":"peer-save","changes":[{"module":"remote", "surface":"tool", "name":"search", "enabled":true}]})).await;
    assert_eq!(kind, "error", "{body}");
    assert_eq!(
        (kind, body),
        p.call("callosum.unknown_operation", json!({})).await
    );
    assert_eq!(p.choices().choices, off.choices);
    p.close().await;
}

#[tokio::test]
async fn device_access_switch_withdraws_phone_profile_grant_before_dispatch() {
    let mut p = SwitchPeer::new(DeviceClass::Phone, false).await;
    let peer = p
        .runtime
        .shared
        .profile
        .peer_by_key(&p.harness.peer_public)
        .unwrap();
    let before = p.harness.admission.authority_snapshot();
    assert!(p
        .harness
        .admission
        .final_start(peer, CallSurfaceKind::Tool, "remote", "write", &before)
        .is_some());
    p.set_tool("write", false).await;
    let after = p.harness.admission.authority_snapshot();
    assert!(
        peer.exposes_tool("remote", "write", true, &after.static_expose, None),
        "the profile didn't remove its grant"
    );
    assert!(p
        .harness
        .admission
        .final_start(peer, CallSurfaceKind::Tool, "remote", "write", &after)
        .is_none());
    p.send(json!({"type":"call", "effect":{"incarnation":INC_B,"seq":1}, "module":"remote", "surface":"tool", "mutating":false,"deadline_ms":30_000}),
        &serde_json::from_slice(&call_body("write")).unwrap()).await;
    let frame = p.next().await;
    assert!(
        matches!(
            frame.header,
            FedHeader::CallFrame {
                kind: fed_core::frame::CallFrameKind::Error,
                ..
            }
        ),
        "{:?}",
        frame.header
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], "fed_not_exposed", "{body}");
    p.close().await;
}

#[tokio::test]
async fn device_access_final_start_refuses_pending_choices_as_retryable() {
    let p = SwitchPeer::new(DeviceClass::Phone, false).await;
    let peer = p
        .runtime
        .shared
        .profile
        .peer_by_key(&p.harness.peer_public)
        .unwrap();
    let before = p.harness.admission.authority_snapshot();
    assert!(p
        .harness
        .admission
        .final_start_checked(peer, CallSurfaceKind::Tool, "remote", "write", &before)
        .is_ok());
    {
        let mut state = p.harness.admission.lock_state();
        state.device_access = None;
        state.capability_generation += 1;
    }
    assert!(matches!(
        p.harness.admission.final_start_checked(
            peer,
            CallSurfaceKind::Tool,
            "remote",
            "write",
            &before
        ),
        Err("fed_not_ready")
    ));
    p.close().await;
}

#[tokio::test]
async fn device_access_switch_cannot_grant_a_live_operation_outside_the_universe() {
    let p = SwitchPeer::new(DeviceClass::Phone, true).await;
    let revision = p.choices().revision;
    p.set_tool("outside", true).await;
    assert_eq!(p.choices().revision, revision);
    let scope = p.harness.admission.authority_snapshot();
    let peer = p
        .runtime
        .shared
        .profile
        .peer_by_key(&p.harness.peer_public)
        .unwrap();
    assert!(p
        .harness
        .admission
        .final_start(peer, CallSurfaceKind::Tool, "remote", "outside", &scope)
        .is_none());
    assert!(p
        .harness
        .admission
        .final_start(peer, CallSurfaceKind::Tool, "remote", "write", &scope)
        .is_some());
    p.close().await;
}

#[tokio::test]
async fn device_access_app_choices_also_withdraw_profile_and_declared_access() {
    let p = SwitchPeer::new(DeviceClass::App, false).await;
    let peer = p
        .runtime
        .shared
        .profile
        .peer_by_key(&p.harness.peer_public)
        .unwrap();
    for name in ["write", "app_status"] {
        let before = p.harness.admission.authority_snapshot();
        assert!(p
            .harness
            .admission
            .final_start(peer, CallSurfaceKind::Tool, "remote", name, &before)
            .is_some());
        p.set_tool(name, false).await;
        let after = p.harness.admission.authority_snapshot();
        assert!(p
            .harness
            .admission
            .final_start(peer, CallSurfaceKind::Tool, "remote", name, &after)
            .is_none());
    }
    p.close().await;
}

#[tokio::test]
async fn what_went_off_with_its_group_stays_off_when_the_module_moves_it() {
    let p = SwitchPeer::new(DeviceClass::Phone, true).await;
    let sharing = &p.runtime.shared.sharing;
    let (admission, store) = (&p.harness.admission, &p.harness.store);
    let key = p.harness.peer_public;
    let published = Arc::clone(
        p.runtime
            .shared
            .catalog_tx
            .borrow()
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap(),
    );
    // Without a group, the module isn't there.
    let install = |group: Option<&str>| {
        let mut local = LocalCatalog::clone(&published);
        if let Some(group) = group {
            let group = (
                group.to_owned(),
                subc_protocol::manifest::OperationGroup::new(
                    "Write notes",
                    None,
                    vec!["write".into()],
                ),
            );
            local.operation_metadata.insert(
                "remote".into(),
                crate::subc::CatalogOperationMetadata {
                    titles: BTreeMap::new(),
                    groups: BTreeMap::from([group]),
                    requires: BTreeMap::new(),
                },
            );
        } else {
            local.modules.clear();
            local.phone_declarations = Arc::default();
        }
        sharing.install_catalog(store, &local, false);
    };
    let is_on = || {
        admission
            .authority_snapshot()
            .device_selects(CallSurfaceKind::Tool, "remote", "write")
    };
    let members = || serde_json::to_value(&p.choices().choices).unwrap()[0]["members"].clone();
    let save = |id: &str, revision: u64, group: &str, enabled: bool| {
        let request = json!({"method":SAVE, "params":{"fingerprint":key.fingerprint(),
            "revision":revision, "request_id":id,
            "changes":[{"module":"remote", "group":group, "enabled":enabled}]}});
        let runtime = &p.runtime;
        async move {
            let direct = subc_protocol::Principal::Direct;
            let reply = device_access::handle_with_test_approval(
                Some(runtime),
                Some(&direct),
                &request,
                true,
            )
            .await;
            let HandlerOutcome::Response(body) = reply else {
                panic!("{reply:?}");
            };
            body
        }
    };
    let write = json!([{"module":"remote", "surface":"tool", "name":"write"}]);

    install(Some("writing"));
    assert!(is_on());
    let revision = p.choices().revision;
    let first = save("off", revision, "writing", false).await;
    assert!(!is_on());
    assert_eq!(members(), write);
    assert_eq!(save("off", revision, "writing", false).await, first);

    // An earlier version saved the same choice without the list, and the first catalog
    // after the update doesn't have the module yet.
    let db = rusqlite::Connection::open(p.harness.root.join("store.db")).unwrap();
    let choice = r#"{"change":{"module":"remote","group":"writing","enabled":false}}"#;
    db.execute("UPDATE device_access_choices SET choice = ?1", [choice])
        .unwrap();
    let revision = p.choices().revision;
    install(None);
    sharing.register(store, key, admission).unwrap();
    assert_eq!(members(), Value::Null);
    install(Some("writing"));
    assert_eq!(members(), write);
    assert_eq!(p.choices().revision, revision);
    // The session has the longer list, too. Otherwise its next catalog would look like a
    // change of the person's choices and end calls that go on.
    let held = admission
        .lock_state()
        .device_access
        .as_ref()
        .map(|input| input.choices.clone());
    assert_eq!(held, Some(p.choices().choices));

    install(Some("editing"));
    assert!(!is_on());
    save("on", revision, "editing", true).await;
    assert!(is_on());
    install(Some("writing"));
    assert!(is_on(), "it went on by name");
    p.close().await;
}

#[tokio::test]
async fn unrelated_catalog_change_does_not_fence_an_admitted_call_or_watch() {
    let p = SwitchPeer::new(DeviceClass::Phone, true).await;
    let shared = &p.runtime.shared;
    let peer = shared.profile.peer_by_key(&p.harness.peer_public).unwrap();
    let admission = &p.harness.admission;
    let captured = admission.authority_snapshot();
    let local = Arc::clone(
        shared
            .catalog_tx
            .borrow()
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap(),
    );
    let mut facts = (*shared.sharing.access_catalog().facts).clone();
    facts.insert(
        "unrelated".into(),
        crate::device_access::ModuleFacts {
            display_name: "Unrelated module".into(),
            operations: BTreeMap::from([(
                (crate::device_access::Surface::Tool, "new_tool".into()),
                crate::device_access::Facts::default(),
            )]),
            ..Default::default()
        },
    );
    shared
        .sharing
        .install_access_catalog_with_facts(&local, facts.clone());
    assert_eq!(
        admission.authority_snapshot().capability_generation,
        captured.capability_generation,
        "an unrelated catalog change cannot change this device's capabilities"
    );
    assert!(admission
        .final_start_checked(peer, CallSurfaceKind::Tool, "remote", "search", &captured)
        .is_ok());
    assert!(admission
        .subscription_recheck(peer, "callosum", WATCH, &captured)
        .is_ok());

    facts
        .get_mut("remote")
        .unwrap()
        .operations
        .remove(&(crate::device_access::Surface::Tool, "search".into()));
    shared
        .sharing
        .install_access_catalog_with_facts(&local, facts);
    assert!(admission
        .final_start_checked(peer, CallSurfaceKind::Tool, "remote", "search", &captured)
        .is_err());
    p.close().await;
}

#[tokio::test]
async fn unchanged_authority_snapshots_do_not_rebuild_the_device_graph() {
    let p = SwitchPeer::new(DeviceClass::Phone, false).await;
    let admission = &p.harness.admission;
    let snapshot = admission.authority_snapshot();
    assert!(snapshot
        .declaration_fence("remote", CallSurfaceKind::Tool, "search")
        .is_none());
    let warmed = crate::device_access::graph_builds();
    for _ in 0..4 {
        assert!(admission.authority_snapshot().device_enabled.is_some());
    }
    assert_eq!(crate::device_access::graph_builds(), warmed);

    let proof = admission.session_release_build(snapshot.session_generation);
    proof.store(true, Ordering::Release);
    let verified = admission.authority_snapshot();
    assert!(verified
        .declaration_fence("remote", CallSurfaceKind::Tool, "search")
        .is_some());
    assert_eq!(crate::device_access::graph_builds(), warmed + 1);
    assert!(admission
        .authority_snapshot()
        .declaration_fence("remote", CallSurfaceKind::Tool, "search")
        .is_some());
    assert_eq!(crate::device_access::graph_builds(), warmed + 1);

    p.local_set(false).await;
    assert!(admission
        .authority_snapshot()
        .declaration_fence("remote", CallSurfaceKind::Tool, "search")
        .is_none());
    p.close().await;
}

#[tokio::test]
async fn device_access_switch_also_withdraws_profile_share_connection_access() {
    let p = SwitchPeer::new(DeviceClass::App, false).await;
    let entry = ExposeEntry::Operation {
        module: "remote".into(),
        operation: "usage.get".into(),
    };
    {
        let mut state = p.harness.admission.lock_state();
        state.static_expose = vec![entry.clone()].into();
        state.share_operations = vec![entry.clone()].into();
    }
    {
        let peers = p.runtime.peers.lock().unwrap();
        peers[&p.harness.peer_public]
            .admission
            .lock_state()
            .static_expose = vec![entry].into();
    }
    let local = sender_local_catalog(
        2,
        vec![sender_local_module(
            "remote".into(),
            vec![],
            vec!["usage.get".into()],
        )],
    );
    p.runtime.shared.sharing.install_access_catalog(&local);
    let peer = p
        .runtime
        .shared
        .profile
        .peer_by_key(&p.harness.peer_public)
        .unwrap();
    assert!(p
        .harness
        .admission
        .share_authorize(peer, "remote", "usage.get", &Default::default(), None)
        .is_ok());

    let revision = p.choices().revision;
    let result = device_access::handle_with_test_approval(Some(&p.runtime), Some(&subc_protocol::Principal::Direct), &json!({"method":SAVE,
        "params":{"fingerprint":p.harness.peer_public.fingerprint(),"revision":revision,"request_id":"share-off",
            "changes":[{"module":"remote","surface":"management","name":"usage.get","enabled":false}]}
    }), true).await;
    assert!(matches!(result, HandlerOutcome::Response(_)), "{result:?}");
    assert_eq!(
        p.harness
            .admission
            .share_authorize(peer, "remote", "usage.get", &Default::default(), None)
            .unwrap_err(),
        "fed_not_exposed"
    );
    p.close().await;
}

#[tokio::test]
async fn own_declared_operations_release_phone_reads_without_exposure() {
    let mut p = SwitchPeer::new(DeviceClass::Phone, true).await;
    let (kind, before) = p.call(READ, json!({})).await;
    assert_eq!(kind, "response", "{before}");
    assert_eq!(before["modules"], p.inventory().await);
    assert_eq!(
        before["modules"][0]["operations"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        before["modules"][0]["groups"][0]["operations"][0]["name"],
        "write"
    );
    assert_eq!(before["modules"][0]["operations"][0]["name"], "search");
    assert_eq!(before["modules"][0]["operations"][0]["state"], "on");
    p.local_set(false).await;
    assert_eq!(p.choices().choices.len(), 1);
    let (kind, after) = p.call(READ, json!({})).await;
    assert_eq!(kind, "response", "{after}");
    assert_eq!(after["modules"], p.inventory().await);
    assert_eq!(after["modules"][0]["operations"][0]["state"], "off");
    p.local_set(true).await;
    assert_eq!(p.choices().choices.len(), 2);
    let read = p.call(READ, json!({})).await.1;
    assert_eq!(read["modules"][0]["operations"][0]["state"], "on");
    assert_eq!(
        read["modules"][0]["groups"][0]["operations"][0]["state"],
        "off"
    );
    p.set_tool("write", true).await;
    assert_eq!(p.call(READ, json!({})).await.1, before);
    p.finish("release-phone").await;
}

#[tokio::test]
async fn own_declared_operations_watch_matches_read_after_local_changes_and_deduplicates() {
    let mut p = SwitchPeer::new(DeviceClass::Phone, true).await;
    assert_eq!(p.subscribe(1, json!({})).await, FedHeader::Open { id: 1 });
    let initial = p.notice().await;
    assert_eq!(p.call(READ, json!({})).await.1, initial);
    p.local_set(false).await;
    let off = p.notice().await;
    assert_eq!(off["modules"][0]["operations"][0]["state"], "off");
    assert_eq!(p.call(READ, json!({})).await.1, off);
    p.local_set(false).await;
    assert!(
        timeout(Duration::from_millis(150), p.next()).await.is_err(),
        "unchanged rows emitted a notice"
    );
    p.local_set(true).await;
    let only_read = p.notice().await;
    assert_eq!(only_read["modules"][0]["view_only"], true);
    p.set_tool("write", true).await;
    assert_eq!(p.notice().await, initial);
    p.finish("watch").await;
}

#[tokio::test]
async fn own_declared_operations_rejects_fingerprint_params() {
    let mut p = SwitchPeer::new(DeviceClass::Phone, true).await;
    let fingerprint = "13".repeat(32);
    let (kind, body) = p.call(READ, json!({"fingerprint":fingerprint})).await;
    assert_eq!(kind, "error", "{body}");
    assert_eq!(body["code"], "fed_bad_request");
    assert_eq!(
        p.subscribe(1, json!({"fingerprint":fingerprint})).await,
        FedHeader::SubscriptionRefused {
            id: 1,
            code: "fed_bad_request".into()
        }
    );
    p.finish("fingerprint-refusals").await;
}

async fn empty_operations(class: DeviceClass, release: bool, file: &str) {
    let mut p = SwitchPeer::new(class, release).await;
    let empty = json!({"modules":[]});
    assert_eq!(
        p.call(READ, json!({})).await,
        ("response".into(), empty.clone())
    );
    assert_eq!(p.subscribe(1, json!({})).await, FedHeader::Open { id: 1 });
    assert_eq!(p.notice().await, empty);
    p.finish(file).await;
}

async fn assert_unproven_catalog_offers_own_declared_operations(class: DeviceClass) {
    let mut peer = SwitchPeer::new(class, false).await;
    let frame = peer.harness.next_peer_catalog_frame().await;
    assert!(matches!(frame.header, FedHeader::Catalog { .. }));
    let snapshot: Value = serde_json::from_slice(&frame.body).unwrap();
    let offered = snapshot["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|module| module["module_id"] == "callosum")
        .map(|module| &module["management"]["operations"]);
    let mut expected = vec![
        json!({"name": READ, "kind": "query"}),
        json!({"name": WATCH, "kind": "query", "delivery": "watch"}),
    ];
    if class == DeviceClass::Phone {
        expected.push(json!({"name": "callosum.own_proof_read", "kind": "query"}));
    }
    assert_eq!(
        offered,
        Some(&Value::Array(expected)),
        "{class:?} should discover only what it may read about itself on callosum"
    );
    peer.close().await;
}

#[tokio::test]
async fn own_declared_operations_catalog_offers_simulator_read_and_watch() {
    assert_unproven_catalog_offers_own_declared_operations(DeviceClass::Sim).await;
}

#[tokio::test]
async fn own_declared_operations_catalog_offers_unproven_phone_read_and_watch() {
    assert_unproven_catalog_offers_own_declared_operations(DeviceClass::Phone).await;
}

#[tokio::test]
async fn own_declared_operations_unproven_phone_gets_no_rows() {
    empty_operations(DeviceClass::Phone, false, "unproven-phone").await;
}

#[tokio::test]
async fn own_declared_operations_simulator_gets_no_rows() {
    empty_operations(DeviceClass::Sim, true, "simulator").await;
}

async fn refused_class(class: DeviceClass, file: &str) {
    let mut p = SwitchPeer::new(class, true).await;
    let (_, body) = p.call(READ, json!({})).await;
    assert_eq!(body["code"], "fed_not_exposed");
    assert_eq!(
        p.subscribe(1, json!({})).await,
        FedHeader::SubscriptionRefused {
            id: 1,
            code: "fed_not_exposed".into()
        }
    );
    p.finish(file).await;
}

#[tokio::test]
async fn own_declared_operations_refuses_computer() {
    refused_class(DeviceClass::Computer, "computer-refusals").await;
}

#[tokio::test]
async fn own_declared_operations_refuses_app() {
    refused_class(DeviceClass::App, "app-refusals").await;
}

/// Live-session proof for the v1.2 folder-browse switch: the catalog this
/// computer sends a desktop app session with `prefrontal/folder.browse`
/// present and absent, plus a call refused while the switch is off.
/// The declaration is scripted into the live catalog; production code is
/// unchanged.
#[tokio::test]
async fn device_access_folder_browse_session_vectors() {
    let mut harness = SwitchPeer::harness().await;
    let entry = harness
        .store
        .roster_commit(
            harness.peer_public,
            RosterEntry::local(LocalTrust::Verified, 1),
        )
        .unwrap();
    crate::store::roster_cli_set_class(
        &harness.root.join("store.db"),
        harness.peer_public,
        entry.roster_version,
        None,
        "app",
    )
    .unwrap();
    let entry = harness
        .store
        .roster_entry(harness.peer_public)
        .unwrap()
        .unwrap();
    assert_eq!(entry.device_class, Some(DeviceClass::App));
    harness.admission.publish_roster_entry(entry.clone());
    let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, events, dispatch, _) = harness.peer_session_with_catalog_and_exposure(
        None,
        None,
        &[ExposeEntry::Tool {
            module: "prefrontal".into(),
            tool: "list".into(),
        }],
        catalog,
    );
    let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&session.shared));
    runtime.publish_roster_entry_startup(harness.peer_public, entry);
    let release_proof = harness
        .admission
        .session_release_build(session.admission_generation);
    release_proof.store(false, Ordering::Release);
    session.release_build.store(false, Ordering::Release);
    session
        .shared
        .health
        .track_release_build(harness.peer_public, &session.release_build);
    let mut local = sender_local_catalog(
        1,
        vec![sender_local_module(
            "prefrontal".into(),
            vec!["list".into()],
            vec!["folder.browse".into()],
        )],
    );
    local.phone_declarations = Arc::new(BTreeMap::from([(
        "prefrontal".into(),
        ModulePhoneDeclaration {
            management_descriptions: BTreeMap::from([(
                "folder.browse".into(),
                "Browse folders".into(),
            )]),
            unread: false,
            module_name: "Prefrontal".into(),
            incarnation: Some("daemon".into()),
            spawn: Some(7),
            effective_digest: Some("b".repeat(64)),
            operations: BTreeMap::from([(
                (PhoneOperationSurface::Management, "folder.browse".into()),
                PhoneOperation {
                    audiences: crate::subc::PhoneAudiences::from([PhoneAudience::App]),
                    ..PhoneOperation::default()
                },
            )]),
        }
        .into(),
    )]));
    super::super::catalog::publish_catalog_if_changed(&session.shared, local.clone())
        .await
        .unwrap();
    let published = session
        .shared
        .catalog_tx
        .borrow()
        .as_ref()
        .unwrap()
        .as_ref()
        .unwrap()
        .clone();
    let mut facts = device_access::catalog_facts(&published);
    let prefrontal = facts.get_mut("prefrontal").unwrap();
    let row = prefrontal
        .operations
        .get_mut(&(
            crate::device_access::Surface::Management,
            "folder.browse".into(),
        ))
        .unwrap();
    row.title = Some("Browse folders".into());
    row.group = Some("folder_browse".into());
    row.kind = Some(crate::device_access::Kind::Read);
    prefrontal.groups.insert(
        "folder_browse".into(),
        crate::device_access::GroupFacts {
            title: "Browse folders on this computer".into(),
            description: None,
        },
    );
    session
        .shared
        .sharing
        .install_access_catalog_with_facts(&published, facts);
    session
        .shared
        .sharing
        .register(&harness.store, harness.peer_public, &harness.admission)
        .unwrap();
    let mut session = session;
    session.release_build = release_proof;
    let session_task = harness.spawn_production_session(session, events);
    let mut cases = Vec::new();
    let frame_on = harness.next_peer_catalog_frame().await;
    let FedHeader::Catalog {
        generation: generation_on,
    } = frame_on.header
    else {
        panic!("expected a catalog frame, got {:?}", frame_on.header);
    };
    let body_on: Value = serde_json::from_slice(&frame_on.body).unwrap();
    let prefrontal_on = body_on["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|module| module["module_id"] == "prefrontal")
        .expect("the on catalog must offer prefrontal");
    // The test profile also grants prefrontal's `list` tool, which keeps the
    // module exposed after the switch goes off, so the refused call below
    // takes the switched-off operation path instead of the unknown-module
    // path.
    assert_eq!(
        prefrontal_on["management"]["operations"],
        json!([{"name": "folder.browse", "kind": "query"}]),
    );
    assert!(
        prefrontal_on["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "list"),
        "the profile's `list` tool must keep prefrontal exposed: {body_on}"
    );
    cases.push(json!({"case":"catalog_on","generation":generation_on,"body":body_on}));
    let revision = runtime
        .shared
        .store
        .device_access_choices(harness.peer_public)
        .unwrap()
        .unwrap()
        .revision;
    let result = device_access::handle_with_test_approval(
        Some(&runtime),
        Some(&subc_protocol::Principal::Direct),
        &json!({"method":SAVE,"params":{"fingerprint":harness.peer_public.fingerprint(),
            "revision":revision,"request_id":"folder-off",
            "changes":[{"module":"prefrontal","surface":"management","name":"folder.browse","enabled":false}]}}),
        true,
    )
    .await;
    assert!(matches!(result, HandlerOutcome::Response(_)), "{result:?}");
    let frame_off = loop {
        let frame = harness.next_peer_catalog_frame().await;
        let FedHeader::Catalog { .. } = frame.header else {
            continue;
        };
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        let offers = body["modules"].as_array().unwrap().iter().any(|module| {
            module["module_id"] == "prefrontal"
                && module["management"]["operations"]
                    .as_array()
                    .is_some_and(|operations| {
                        operations
                            .iter()
                            .any(|operation| operation["name"] == "folder.browse")
                    })
        });
        if !offers {
            break frame;
        }
    };
    let FedHeader::Catalog {
        generation: generation_off,
    } = frame_off.header
    else {
        panic!("expected a catalog frame, got {:?}", frame_off.header);
    };
    let body_off: Value = serde_json::from_slice(&frame_off.body).unwrap();
    let prefrontal_off = body_off["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|module| module["module_id"] == "prefrontal")
        .expect("prefrontal must stay exposed through the profile's `list` tool");
    assert!(
        prefrontal_off["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "list"),
        "the profile's `list` tool must survive the switch: {body_off}"
    );
    cases.push(json!({"case":"catalog_off","generation":generation_off,"body":body_off}));
    let seq = 1;
    let request = json!({"method":"folder.browse","params":{}});
    let header = json!({"type":"call","effect":{"incarnation":INC_B,"seq":seq},
        "module":"prefrontal","surface":"management","mutating":false,"deadline_ms":30_000});
    let frame = encode_frame(
        &serde_json::to_vec(&header).unwrap(),
        &serde_json::to_vec(&request).unwrap(),
    )
    .unwrap();
    harness
        .peer_noise
        .send_all(&mut harness.peer_stream, &frame)
        .await
        .unwrap();
    let (kind, body) = loop {
        let frame = harness.next_peer_catalog_frame().await;
        if matches!(frame.header, FedHeader::Catalog { .. }) {
            continue;
        }
        let FedHeader::CallFrame { effect, kind, .. } = frame.header else {
            panic!("expected a call frame, got {:?}", frame.header);
        };
        assert_eq!(effect.seq, seq);
        if kind.is_terminal() {
            let kind = match kind {
                fed_core::frame::CallFrameKind::Response => "response",
                fed_core::frame::CallFrameKind::Error => "error",
                other => panic!("expected a response or an error, got {other:?}"),
            }
            .to_owned();
            break (kind, serde_json::from_slice::<Value>(&frame.body).unwrap());
        }
    };
    assert_eq!(kind, "error", "{body}");
    assert_eq!(body["code"], "fed_not_exposed", "{body}");
    // A declared-only operation leaves neither a profile nor a declared grant
    // once its switch goes off, so production refuses the call as not
    // exposed (the module itself stays exposed through the profile's `list` tool).
    assert_eq!(
        body["message"],
        "operation 'folder.browse' on module 'prefrontal' is not exposed to this peer",
        "{body}"
    );
    cases.push(json!({"case":"call_refused_while_off","request":request,"kind":kind,"body":body}));
    assert_eq!(dispatch.dispatched_calls(), 0);
    // Keep the published catalog's module version and operation inventory when
    // comparing bytes. Check the standing query before projecting to that inventory.
    for case in &mut cases {
        let modules = case
            .pointer_mut("/body/modules")
            .and_then(Value::as_array_mut);
        for module in modules.into_iter().flatten() {
            if module["module_id"] == "callosum" {
                assert_eq!(module["module_version"], env!("CARGO_PKG_VERSION"));
                module["module_version"] = json!("0.1.0");
                let operations = module["management"]["operations"].as_array_mut().unwrap();
                let len = operations.len();
                let standing =
                    json!({"name": crate::consent_key::STANDING_OPERATION, "kind": "query"});
                operations.retain(|operation| operation != &standing);
                assert_eq!(operations.len() + 1, len);
            }
        }
    }
    let path = "../../test-vectors/device-access-v1.5/session.json";
    let bytes = serde_json::to_string_pretty(&json!({"cases":cases})).unwrap() + "\n";
    if std::env::var_os("WRITE_DEVICE_ACCESS_VECTORS").is_some() {
        std::fs::write(path, bytes).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
    }
    harness.handle.fence();
    timeout(Duration::from_secs(30), session_task)
        .await
        .unwrap()
        .unwrap();
    harness.cleanup();
}

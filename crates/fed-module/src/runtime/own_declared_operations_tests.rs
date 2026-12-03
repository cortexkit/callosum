use super::*;
use crate::subc::{ModulePhoneDeclaration, PhoneAudience, PhoneOperation, PhoneOperationSurface};
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;

const READ: &str = "callosum.own_declared_operations_read";
const WATCH: &str = "callosum.own_declared_operations_watch";
const SET: &str = "callosum.own_declared_operation_set";

struct SwitchPeer {
    harness: Harness,
    dispatch: Arc<ConsumerDispatchShared>,
    runtime: Arc<RendezvousRuntime>,
    session_task: tokio::task::JoinHandle<CloseReason>,
    seq: u64,
    cases: Vec<Value>,
}

impl SwitchPeer {
    async fn new(class: DeviceClass, release: bool) -> Self {
        let features = &[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1];
        let mut harness = Harness::new_with_phone_hello(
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
        .await;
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
        harness.admission.publish_roster_entry(entry.clone());
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let expose = [ExposeEntry::Tool {
            module: "remote".into(),
            tool: "write".into(),
        }];
        let (session, events, dispatch, _) =
            harness.peer_session_with_catalog_and_exposure(None, None, &expose, catalog);
        let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&session.shared));
        runtime.publish_roster_entry_startup(harness.peer_public, entry);
        session.release_build.store(release, Ordering::Release);
        session
            .shared
            .health
            .track_release_build(harness.peer_public, &session.release_build);
        let mut catalog = sender_local_catalog(
            1,
            vec![sender_local_module(
                "remote".into(),
                vec!["search".into(), "write".into()],
                vec![],
            )],
        );
        catalog.phone_declarations = Arc::new(BTreeMap::from([(
            "remote".into(),
            ModulePhoneDeclaration {
                module_name: "Notes".into(),
                incarnation: Some("daemon".into()),
                spawn: Some(7),
                effective_digest: Some("b".repeat(64)),
                operations: BTreeMap::from([
                    (
                        (PhoneOperationSurface::Tool, "search".into()),
                        PhoneOperation {
                            audiences: BTreeSet::from([PhoneAudience::Phone]),
                            title: Some("Search notes".into()),
                            description: Some("Search the notes on this computer.".into()),
                            required: false,
                        },
                    ),
                    (
                        (PhoneOperationSurface::Tool, "write".into()),
                        PhoneOperation {
                            audiences: BTreeSet::from([PhoneAudience::Phone]),
                            required: true,
                            ..PhoneOperation::default()
                        },
                    ),
                ]),
            },
        )]));
        super::super::catalog::publish_catalog_if_changed(&session.shared, catalog)
            .await
            .unwrap();
        let session_task = harness.spawn_production_session(session, events);
        Self {
            harness,
            dispatch,
            runtime,
            session_task,
            seq: 0,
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
            "module":"callosum", "surface":"management", "mutating":method == SET, "deadline_ms":30_000}), &request).await;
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
        let result = crate::devices_read::handle_value(
            Some(&self.runtime),
            Some(&subc_protocol::Principal::Direct),
            &json!({"method":"callosum.devices_read", "params":{}}),
            None,
            Some(vec![]),
        )
        .await;
        let HandlerOutcome::Response(bytes) = result else {
            panic!("inventory failed: {result:?}")
        };
        serde_json::from_slice::<Value>(&bytes).unwrap()["devices"][0]["declared_operations"]
            .clone()
    }

    fn off(&self) -> BTreeSet<(String, String, String)> {
        self.harness
            .store
            .declared_operations_off(self.harness.peer_public)
            .unwrap()
    }

    async fn finish(self, file: &str) {
        assert_eq!(
            self.dispatch.dispatched_calls(),
            0,
            "callosum serves these operations itself"
        );
        self.harness.handle.fence();
        timeout(Duration::from_secs(30), self.session_task)
            .await
            .unwrap()
            .unwrap();
        self.harness.cleanup();
        let path = format!("../../test-vectors/declared-operations-v2/{file}.json");
        let bytes = serde_json::to_string_pretty(&json!({"cases":self.cases})).unwrap() + "\n";
        if std::env::var_os("WRITE_OWN_DECLARED_OPERATIONS_VECTORS").is_some() {
            std::fs::write(path, bytes).unwrap();
        } else {
            assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
        }
    }
}

fn switch(name: &str, enabled: bool) -> Value {
    json!({"module":"remote", "surface":"tool", "name":name, "enabled":enabled})
}

#[tokio::test]
async fn own_declared_operations_release_phone_reads_and_writes_without_exposure() {
    let mut p = SwitchPeer::new(DeviceClass::Phone, true).await;
    let (kind, before) = p.call(READ, json!({})).await;
    assert_eq!(kind, "response", "{before}");
    assert_eq!(before["operations"], p.inventory().await);
    assert_eq!(before["operations"].as_array().unwrap().len(), 2);
    assert_eq!(before["operations"][0]["name"], "search");
    assert_eq!(before["operations"][0]["enabled"], true);
    assert_eq!(
        p.call(SET, switch("search", false)).await,
        ("response".into(), json!({}))
    );
    assert_eq!(
        p.off(),
        BTreeSet::from([("remote".into(), "tool".into(), "search".into())])
    );
    let (kind, after) = p.call(READ, json!({})).await;
    assert_eq!(kind, "response", "{after}");
    assert_eq!(after["operations"], p.inventory().await);
    assert_eq!(after["operations"][0]["enabled"], false);
    assert_eq!(
        p.call(SET, switch("search", true)).await,
        ("response".into(), json!({}))
    );
    assert!(p.off().is_empty());
    assert_eq!(p.call(READ, json!({})).await.1, before);
    p.finish("release-phone").await;
}

#[tokio::test]
async fn own_declared_operations_watch_matches_read_after_local_changes_and_deduplicates() {
    let mut p = SwitchPeer::new(DeviceClass::Phone, true).await;
    assert_eq!(p.subscribe(1, json!({})).await, FedHeader::Open { id: 1 });
    let initial = p.notice().await;
    assert_eq!(p.call(READ, json!({})).await.1, initial);
    let local = |runtime: Arc<RendezvousRuntime>, peer, enabled| async move {
        let mut params = switch("search", enabled);
        params["fingerprint"] = json!(PublicKey::fingerprint(&peer));
        let result = handle_declared_operation_set(
            Some(runtime),
            Some(&subc_protocol::Principal::Direct),
            &json!({"params":params}),
        )
        .await;
        assert!(matches!(result, HandlerOutcome::Response(body) if body == b"{}"));
    };
    let peer = p.harness.peer_public;
    local(Arc::clone(&p.runtime), peer, false).await;
    let off = p.notice().await;
    assert_eq!(off["operations"][0]["enabled"], false);
    assert_eq!(p.call(READ, json!({})).await.1, off);
    local(Arc::clone(&p.runtime), peer, false).await;
    assert!(
        timeout(Duration::from_millis(150), p.next()).await.is_err(),
        "unchanged rows emitted a notice"
    );
    local(Arc::clone(&p.runtime), peer, true).await;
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
    let mut params = switch("search", false);
    params["fingerprint"] = json!(fingerprint);
    let (_, body) = p.call(SET, params).await;
    assert_eq!(body["code"], "fed_bad_request");
    assert!(p.off().is_empty());
    p.finish("fingerprint-refusals").await;
}

#[tokio::test]
async fn own_declared_operations_refuses_undeclared_row() {
    let mut p = SwitchPeer::new(DeviceClass::Phone, true).await;
    let (_, body) = p.call(SET, switch("undeclared", false)).await;
    assert_eq!(body["code"], "fed_bad_request");
    assert!(p.off().is_empty());
    p.finish("undeclared-refusal").await;
}

#[tokio::test]
async fn own_declared_operations_refuses_required_off() {
    let mut p = SwitchPeer::new(DeviceClass::Phone, true).await;
    let (_, body) = p.call(SET, switch("write", false)).await;
    assert_eq!(body["code"], "fed_bad_request");
    assert!(p.off().is_empty());
    assert_eq!(
        p.call(SET, switch("write", true)).await,
        ("response".into(), json!({}))
    );
    p.finish("required-refusal").await;
}

async fn empty_operations(class: DeviceClass, release: bool, file: &str) {
    let mut p = SwitchPeer::new(class, release).await;
    let empty = json!({"operations":[]});
    assert_eq!(
        p.call(READ, json!({})).await,
        ("response".into(), empty.clone())
    );
    assert_eq!(p.subscribe(1, json!({})).await, FedHeader::Open { id: 1 });
    assert_eq!(p.notice().await, empty);
    let (_, body) = p.call(SET, switch("search", false)).await;
    assert_eq!(body["code"], "fed_not_exposed");
    assert!(p.off().is_empty());
    p.finish(file).await;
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
    let (_, body) = p.call(SET, switch("search", false)).await;
    assert_eq!(body["code"], "fed_not_exposed");
    assert!(p.off().is_empty());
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

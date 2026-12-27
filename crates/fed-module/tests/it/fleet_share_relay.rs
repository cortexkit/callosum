//! Record the call results and daemon bind facts observed across a real paired relay.

use crate::common::{
    catalog_modules, ckdev_callosum, ckdev_subc,
    conformance::serving::{close_session, hello_params, next_snapshot},
    conformance_peer::ConformancePeer,
    connect_consumer,
    forwarded_provider::{
        wait_pinned, Driver, ProviderLink, ProviderReply, FLEET, FLEET_ORIGIN_ENV, FLEET_PROBE,
        LEAF,
    },
    read_frame_timeout, rig_profile, route_open, seed_computer_roster, seed_roster_class,
    start_daemon_in, unique_temp_dir, wait_for_callosum_listener, DaemonRig, TempDir,
};
use fed_core::identity::{DeviceKeypair, PublicKey};
use fed_module::{
    sharing::{automatic_share, operation_digest, Approval},
    REMOTE_PROVIDERS_READ_OPERATION,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};
use subc_client_rs::{ConsumerOptions, SubcConsumer};
use subc_protocol::{BindIdentity, Flags, Frame, FrameType, Priority, RouteTarget};
use tokio::{
    net::TcpStream,
    sync::mpsc,
    time::{timeout, Instant},
};

const WAIT: Duration = Duration::from_secs(30);
const SHARE: &str = "alfonso-coordination";
const A_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SAMPLE_AWAY_MS: u64 = 1_700_000_000_000;
const UPDATE: &str = "UPDATE_FLEET_SHARE_RELAY_VECTORS";

// Copy the request and reply values verbatim from Prefrontal's published
// fleet-share-v1 so the test doesn't depend on a second checkout at runtime.
const PAYLOADS: [(&str, &str, &str); 3] = [
    (
        "fleet.board_item",
        r#"{"method":"fleet.board_item","params":{"owner_agent_id":"agent_workspace_peer","item_id":"release-item"}}"#,
        r#"{"result":{"item":{"kind":"present","state":"pending","changed_at_ms":50,"retired_at_ms":null}}}"#,
    ),
    (
        "fleet.waits_on",
        r#"{"method":"fleet.waits_on","params":{"agent_id":"agent_workspace_peer"}}"#,
        r#"{"result":{"waits":[]}}"#,
    ),
    (
        "fleet.workspace_read",
        r#"{"method":"fleet.workspace_read","params":{"agent_id":"agent_workspace_peer","view":"asks"}}"#,
        r#"{"result":{"asks":[{"ask_id":"ask_open","question":"Ready?","created_at":8,"state":"open"}]}}"#,
    ),
];

fn key(root: &Path, name: &str, secret: u8) -> (PathBuf, PublicKey) {
    let path = root.join(name);
    let mut vault_key = [secret; 65];
    vault_key[0] = 1;
    let key = DeviceKeypair::from_secret_bytes(&vault_key).unwrap();
    key.save(&path).unwrap();
    (path, key.public())
}

fn bind_machine(rig: &Path, store: &Path, local: &str, peer: PublicKey, remote: &str) {
    std::fs::write(rig.join("data/cortexkit/machine-id"), format!("{local}\n")).unwrap();
    seed_roster_class(store, peer, Some("computer"), Some(remote));
}

fn seed_approval(store: &Path, caller: PublicKey) {
    // Stage the durable result of computer pairing; the sample measures the
    // relay, not enrollment. Get the operation set from the shipping policy.
    let Approval::Snapshot(ops) = automatic_share(FLEET, SHARE).unwrap().approval() else {
        panic!("the coordination approval must be fixed");
    };
    rusqlite::Connection::open(store).unwrap().execute(
        "INSERT INTO peer_sharing (peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind)
         VALUES (?1, ?2, ?3, ?4, ?5, 'snapshot')",
        rusqlite::params![caller.to_hex(), FLEET, SHARE, serde_json::to_string(&ops).unwrap(), operation_digest(&ops)],
    ).unwrap();
}

fn config(profile: Value, name: &str, module: Value) -> Value {
    json!({
        "version":1, "storage":{"backend":"sqlite"}, "modules":{
            "callosum":{
                "program":ckdev_callosum(), "test_fixture":profile,
                "reserved":true,"reserved_prefixes":["fed:"]
            },
            (name):module
        }
    })
}

struct Rig {
    serving: DaemonRig,
    origin: DaemonRig,
    records: mpsc::UnboundedReceiver<Frame>,
    serving_module: &'static str,
    a_key: PublicKey,
    b_key: PublicKey,
    listen: String,
    phone_path: PathBuf,
    app_path: PathBuf,
    _providers: [ProviderLink; 2],
    _keys: TempDir,
}

impl Rig {
    async fn start(prefrontal_running: bool) -> Self {
        let keys = TempDir::new("fleet-relay-keys");
        let root = keys.as_ref();
        let (a_path, a_key) = key(root, "sample-a.key", 17);
        let (b_path, b_key) = key(root, "sample-b.key", 23);
        let (phone_path, phone) = key(root, "sample-phone.key", 31);
        let (app_path, app) = key(root, "sample-app.key", 37);
        let (record, records) = mpsc::unbounded_channel();
        let (serving_module, serving_operation, driver) = if prefrontal_running {
            let record_fleet = Driver::FleetRecorder(Box::new(move |frame| {
                let reply = if frame.header.channel == 0 {
                    ProviderReply::Ack
                } else {
                    let body: Value = serde_json::from_slice(&frame.body).unwrap();
                    let (_, _, reply_body) = PAYLOADS
                        .iter()
                        .find(|(op, _, _)| body["method"] == *op)
                        .unwrap_or_else(|| panic!("unexpected dispatch: {body}"));
                    ProviderReply::FleetResponse(reply_body.as_bytes().to_vec())
                };
                record.send(frame).unwrap();
                reply
            }));
            (FLEET, FLEET_PROBE, record_fleet)
        } else {
            // A different re-export proves A applied B's live catalog. Without
            // it, finding no Prefrontal could just mean A had not connected.
            (LEAF, "read", Driver::Leaf(Default::default()))
        };
        let serving_provider = ProviderLink::start(serving_module, driver).await;
        let (unused, _rx) = mpsc::unbounded_channel();
        let origin_provider = ProviderLink::start(FLEET, Driver::RouteRecorder(unused)).await;
        let mut origin_module = origin_provider.module_config();
        origin_module["env"][FLEET_ORIGIN_ENV] = json!("1");

        let serving_path = unique_temp_dir("fleet-relay-b");
        let serving_store = seed_computer_roster(&serving_path, a_key);
        bind_machine(&serving_path, &serving_store, B_ID, a_key, A_ID);
        seed_approval(&serving_store, a_key);
        seed_roster_class(&serving_store, phone, Some("phone"), None);
        seed_roster_class(&serving_store, app, Some("app"), None);
        // The independent probe keeps the management surface reachable even
        // after A applies the catalog without the share's operations.
        let peer = |name, key: PublicKey| {
            json!({
                "name":name, "public_key_hex":key.to_hex(), "expose_profile":"probe",
                "bind_identity":{"project_root":root,"session":"fleet-sample"}
            })
        };
        let subc = ckdev_subc();
        let serving = start_daemon_in(&subc, serving_path, None, config(rig_profile(json!({
            "device_key_path": b_path, "listen_addr":"127.0.0.1:0",
            "expose_profiles":{"probe":{"expose":[{"module":serving_module,"operation":serving_operation}]}},
            "peers":[peer("sample-a", a_key), peer("sample-phone", phone), peer("sample-app", app)]
        })), serving_module, serving_provider.module_config()), WAIT).await;
        let listen = wait_for_callosum_listener(&serving, WAIT).await;
        wait_pinned(&serving.connection_file, serving_module, None, WAIT).await;

        let origin_path = unique_temp_dir("fleet-relay-a");
        let origin_store = seed_computer_roster(&origin_path, b_key);
        bind_machine(&origin_path, &origin_store, A_ID, b_key, B_ID);
        let origin = start_daemon_in(
            &subc,
            origin_path,
            None,
            config(
                rig_profile(json!({
                    "device_key_path":a_path, "listen_addr":"127.0.0.1:0",
                    "peers":[{"name":"sample-b","public_key_hex":b_key.to_hex(),"address":listen,
                      "keepalive_interval_ms":1000,"reconnect_grace_ms":1000,
                      "bind_identity":{"project_root":root,"session":"fleet-sample"}}]
                })),
                FLEET,
                origin_module,
            ),
            WAIT,
        )
        .await;
        wait_pinned(&origin.connection_file, FLEET, None, WAIT).await;
        Self {
            serving,
            origin,
            records,
            serving_module,
            a_key,
            b_key,
            listen,
            phone_path,
            app_path,
            _providers: [serving_provider, origin_provider],
            _keys: keys,
        }
    }

    fn reexport(&self, module: &str) -> String {
        format!("fed:{}:{module}", self.b_key.fingerprint())
    }

    async fn caller(&self) -> Caller {
        let target = self.reexport(FLEET);
        let ready = self.reexport(self.serving_module);
        let mut stream = connect_consumer(&self.origin.connection_file).await;
        let deadline = Instant::now() + WAIT;
        for corr in 2.. {
            let modules = catalog_modules(&mut stream, corr, WAIT).await;
            if self.serving_module != FLEET
                && modules.iter().any(|entry| entry["module_id"] == ready)
            {
                assert!(
                    modules.iter().all(|entry| entry["module_id"] != target),
                    "B's catalog re-exported Prefrontal without a running provider"
                );
                break;
            }
            if modules.iter().any(|entry| {
                entry["module_id"] == target
                    && entry["roles"].as_array().is_some_and(|roles| {
                        roles.iter().any(|role| {
                            role["operations"].as_array().is_some_and(|ops| {
                                PAYLOADS
                                    .iter()
                                    .all(|(name, _, _)| ops.iter().any(|op| op["name"] == *name))
                            })
                        })
                    })
            }) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "no ready re-export for {ready}: {modules:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let route = route_open(&mut stream, FLEET, 1, WAIT).await;
        Caller {
            stream,
            route,
            target,
            corr: 100_000,
        }
    }

    async fn switch_off(&self) {
        let consumer =
            SubcConsumer::connect(&self.serving.connection_file, ConsumerOptions::default())
                .await
                .unwrap();
        consumer.call(RouteTarget::ManagementSurface { module_id:"callosum".into() },
            BindIdentity::new("fleet-sample-operator", "fleet-sample-operator"),
            serde_json::to_vec(&json!({"method":"callosum.sharing_set","params":{
                "fingerprint":self.a_key.fingerprint(),"module":FLEET,"share":SHARE,"enabled":false
            }})).unwrap(), Default::default()).await.expect("turn the coordination share Off");
    }

    async fn wait_for_share_off(&self, caller: &mut Caller) {
        let fingerprint = self.b_key.fingerprint();
        let request = json!({"method": REMOTE_PROVIDERS_READ_OPERATION, "params": {}}).to_string();
        timeout(WAIT, async {
            let mut control = connect_consumer(&self.origin.connection_file).await;
            for corr in 1.. {
                let modules = catalog_modules(&mut control, corr, WAIT).await;
                let probe_only = modules.iter().any(|entry| {
                    entry["module_id"] == caller.target
                        && entry["roles"].as_array().is_some_and(|roles| {
                            roles
                                .iter()
                                .filter_map(|role| role["operations"].as_array())
                                .flatten()
                                .map(|op| op["name"].as_str())
                                .eq([Some(FLEET_PROBE)])
                        })
                });
                if !probe_only {
                    continue;
                }

                // SUBC lists the replacement before Callosum activates it.
                // The old generation has drained, so the inventory must list
                // Prefrontal again before it is safe to send the sampled call.
                let observed = caller.invoke_on(Some("callosum"), &request).await;
                let bytes: Vec<u8> = serde_json::from_value(observed["response_bytes"].clone())
                    .unwrap_or_else(|_| {
                        panic!("A's remote-provider inventory read failed: {observed}")
                    });
                let inventory: Value = serde_json::from_slice(&bytes).unwrap();
                if inventory["computers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|peer| {
                        peer["fingerprint"] == fingerprint
                            && peer["reachable"] == true
                            && peer["away_since_ms"].is_null()
                            && peer["modules"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .any(|id| id == FLEET)
                    })
                {
                    return;
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "A did not activate a probe-only re-export of {}",
                caller.target
            )
        });
    }

    async fn away(&mut self, request: &str, caller: &mut Caller) -> Value {
        self.serving.child.start_kill().unwrap();
        let store = rusqlite::Connection::open_with_flags(
            self.origin.rig.join("data/cortexkit/callosum/store.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let away_since = timeout(WAIT, async {
            loop {
                if let Some(since) = store
                    .query_row("SELECT away_since_ms FROM peer_catalogs", [], |row| {
                        row.get::<_, Option<i64>>(0)
                    })
                    .unwrap()
                {
                    break u64::try_from(since).unwrap();
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("B did not become away after reconnect grace");
        let mut error = caller.error(request, "fed_peer_away").await;
        assert_eq!(error["detail"]["away_since_ms"], away_since);
        assert_eq!(error["detail"]["machine"], "sample-b");
        error["detail"]["away_since_ms"] = json!(SAMPLE_AWAY_MS);
        let cause = &mut error["detail"]["causes"][0]["values"]["since"];
        assert_eq!(*cause, away_since);
        *cause = json!(SAMPLE_AWAY_MS);
        error
    }

    async fn device_catalog(&self, class: &str, path: &Path) -> Vec<String> {
        let mut peer = ConformancePeer::dial(
            &self.listen,
            path,
            &self.b_key.to_hex(),
            hello_params(
                "11111111-1111-4111-8111-111111111111",
                &["mgmt-v1"],
                "fleet-sample",
            ),
        )
        .await;
        assert!(peer.hello().await.peer_supports_mgmt());
        let operations = timeout(WAIT, async {
            loop {
                let (_, snapshot) = next_snapshot(&mut peer).await;
                if let Some(ops) = snapshot["modules"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|entry| entry["module_id"] == FLEET)
                    .and_then(|entry| entry["management"]["operations"].as_array())
                {
                    break ops
                        .iter()
                        .map(|op| op["name"].as_str().unwrap().to_owned())
                        .collect::<Vec<_>>();
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the {class} catalog did not publish the independent probe"));
        assert_eq!(
            operations,
            [FLEET_PROBE],
            "unexpected {class} management catalog"
        );
        close_session(peer).await;
        operations
    }
}

struct Caller {
    stream: TcpStream,
    route: (u16, u32),
    target: String,
    corr: u64,
}

impl Caller {
    async fn invoke(&mut self, body: &str) -> Value {
        self.invoke_on(None, body).await
    }

    async fn invoke_on(&mut self, target: Option<&str>, body: &str) -> Value {
        self.corr += 1;
        let request = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            self.route.0,
            self.route.1,
            self.corr,
            serde_json::to_vec(
                &json!({"name":FLEET_PROBE,"arguments":{"target":target.unwrap_or(&self.target),"body":body}}),
            )
            .unwrap(),
        )
        .unwrap();
        subc_transport::write_frame(&mut self.stream, &request)
            .await
            .unwrap();
        timeout(WAIT, async {
            loop {
                let frame = read_frame_timeout(&mut self.stream, WAIT).await;
                if frame.header.corr == self.corr {
                    assert_eq!(
                        frame.header.ty,
                        FrameType::Response,
                        "origin fixture: {frame:?}"
                    );
                    return serde_json::from_slice(&frame.body).unwrap();
                }
            }
        })
        .await
        .expect("origin fixture did not report a terminal")
    }

    async fn error(&mut self, request: &str, expected: &str) -> Value {
        let observed = self.invoke(request).await;
        let error = &observed["error"];
        assert_eq!(
            error["code"], expected,
            "refusal from Connected Devices: {observed}"
        );
        let mut error = error.clone();
        if let Some(device) = error.pointer_mut("/detail/causes/0/values/device") {
            // The name of the computer that runs the test.
            device["name"] = json!("sample-a");
        }
        error
    }
}

fn capture_delivery(
    records: &mut mpsc::UnboundedReceiver<Frame>,
    binds: &mut BTreeMap<(u64, u64), Value>,
    sender: PublicKey,
) -> (Value, Vec<u8>) {
    while let Ok(frame) = records.try_recv() {
        if frame.header.channel == 0 {
            let bind: Value = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(bind["op"], "route.bind");
            binds.insert(
                (
                    bind["route_channel"].as_u64().unwrap(),
                    bind["epoch"].as_u64().unwrap(),
                ),
                bind,
            );
        } else {
            let bind = &binds[&(
                u64::from(frame.header.channel),
                u64::from(frame.header.epoch),
            )];
            assert_eq!(
                bind["target"],
                json!(RouteTarget::ManagementSurface {
                    module_id: FLEET.into()
                })
            );
            let harness = &bind["identity"]["harness"];
            let facts = &bind["scope"]["attributes"]["federated"];
            assert_eq!(
                bind["principal"],
                json!({"kind":"reserved","module_id":"callosum"})
            );
            assert_eq!(*harness, format!("fed-computer:{}", sender.fingerprint()));
            assert_eq!(facts["peer_class"], "computer");
            assert_eq!(facts["peer_box_id"], A_ID);
            assert_eq!(
                facts["origin_principal"],
                json!({"kind":"reserved","module_id":FLEET})
            );
            assert_eq!(facts["peer_fingerprint"], sender.fingerprint());
            return (
                json!({"principal":bind["principal"],"harness":harness,
                    "scope":{"attributes":{"federated":{
                        "peer_class":facts["peer_class"], "peer_box_id":facts["peer_box_id"],
                        "origin_principal":facts["origin_principal"], "peer_fingerprint":facts["peer_fingerprint"]
                    }}}
                }),
                frame.body,
            );
        }
    }
    panic!("B did not record a delivered request");
}

#[tokio::test]
#[ignore = "builds sibling binaries and starts two real daemons on loopback"]
async fn fleet_share_relay_vectors() {
    let mut rig = Rig::start(true).await;
    let mut caller = rig.caller().await;
    let mut cases = Vec::new();
    let mut binds = BTreeMap::new();
    for (op, request, reply) in PAYLOADS {
        let observed = caller.invoke(request).await;
        let returned: Vec<u8> = serde_json::from_value(observed["response_bytes"].clone())
            .unwrap_or_else(|_| panic!("{op} did not return a response: {observed}"));
        let (bind, delivered) = capture_delivery(&mut rig.records, &mut binds, rig.a_key);
        assert_eq!(
            serde_json::from_slice::<Value>(&delivered).unwrap(),
            serde_json::from_str::<Value>(request).unwrap()
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&returned).unwrap(),
            serde_json::from_str::<Value>(reply).unwrap()
        );
        // Embed the observed bodies without serializing them again in the test.
        cases.push(format!(
            r#"{{"case":{op:?},"target":{},"bind":{bind},"request":{},"reply":{}}}"#,
            json!(caller.target),
            std::str::from_utf8(&delivered).unwrap(),
            std::str::from_utf8(&returned).unwrap(),
        ));
    }

    let extra = r#"{"method":"fleet.extra_query","params":{}}"#;
    let held = caller.error(extra, "fed_not_exposed").await;
    assert!(
        rig.records.try_recv().is_err(),
        "held operation reached B's provider"
    );
    cases.push(json!({"case":"held_for_review","request":serde_json::from_str::<Value>(extra).unwrap(),"error":held}).to_string());

    for (class, path) in [("phone", &rig.phone_path), ("app", &rig.app_path)] {
        let operations = rig.device_catalog(class, path).await;
        cases.push(json!({"case":"excluded_from_catalog","peer_class":class,"module":FLEET,"operations":operations}).to_string());
    }

    let request = PAYLOADS[0].1;
    rig.switch_off().await;
    rig.wait_for_share_off(&mut caller).await;
    let off = caller.error(request, "fed_not_exposed").await;
    assert!(
        rig.records.try_recv().is_err(),
        "operation reached B's provider with the switch Off"
    );
    cases.push(json!({"case":"share_off","request":serde_json::from_str::<Value>(request).unwrap(),"error":off}).to_string());

    drop(rig);

    // Start from a fresh approval so the grace case measures only loss of the peer.
    let mut rig = Rig::start(true).await;
    let mut caller = rig.caller().await;
    let away = rig.away(request, &mut caller).await;
    cases.push(json!({"case":"peer_away_after_grace","request":serde_json::from_str::<Value>(request).unwrap(),"error":away}).to_string());
    drop(rig);

    let rig = Rig::start(false).await;
    let mut caller = rig.caller().await;
    let observed = caller.invoke(request).await;
    let refusal = &observed["route_open_error"];
    assert_eq!(
        refusal["code"], "unknown_module",
        "A should refuse the absent re-export at route.open: {observed}"
    );
    cases.push(
        json!({"case":"prefrontal_not_running","target":caller.target,
        "request":serde_json::from_str::<Value>(request).unwrap(),
        // The service's own refusal. Newer services also say the cause in its detail.
        "route_open_error":{"code":refusal["code"],"message":refusal["message"]}})
        .to_string(),
    );

    let generated = format!("{{\"cases\":[\n  {}\n]}}\n", cases.join(",\n  "));
    let published = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/fleet-share-relay-v2/cases.json");
    if let Some(output) = std::env::var_os(UPDATE) {
        std::fs::write(
            if output == "1" {
                published
            } else {
                PathBuf::from(output)
            },
            generated,
        )
        .unwrap();
    } else {
        assert_eq!(generated.as_bytes(), std::fs::read(published).unwrap());
    }
}

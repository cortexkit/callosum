//! What a connected device receives while a module it uses restarts.
//!
//! The module has six operations. The device's permission group grants four of
//! them, and the module's own declaration grants the other two. Every catalog
//! frame is recorded, because a device replaces its whole catalog with each
//! one: an operation missing from a single frame stays missing for the device
//! until the next frame.

use crate::common::{
    self,
    conformance::serving::hello_params,
    conformance_peer::{ConformancePeer, ReadOutcome},
    forwarded_provider::wait_pinned,
    serving_peer::{self, ServingPeerRig},
};
use fed_core::{
    frame::{CallFrameKind, FedHeader},
    identity::DeviceKeypair,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    time::Duration,
};
use subc_protocol::{scope::FederatedPeerClass, FrameType};
use tokio::time::Instant;

const WAIT: Duration = Duration::from_secs(30);
const MODULE: &str = "declaring-probe";
/// How long to keep recording once the replacement process has registered.
const AFTER_RESTART: Duration = Duration::from_secs(10);
/// Receivers accept at most this many modules in one catalog.
const MAX_MODULES: usize = 64;
/// The operations with their kind and delivery, as the device needs them.
const OPERATIONS: [(&str, &str, Option<&str>); 6] = [
    ("realtime.call_ended", "mutate", None),
    ("realtime.call_report", "mutate", None),
    ("realtime.call_started", "mutate", None),
    ("realtime.token", "query", None),
    ("realtime.tool_call", "mutate", None),
    ("realtime.watch", "query", Some("watch")),
];
const DECLARED: [&str; 2] = ["realtime.call_report", "realtime.tool_call"];

struct CatalogFrame {
    at: Instant,
    generation: u64,
    body: Value,
}

impl CatalogFrame {
    /// The module's management operations: name to (kind, delivery).
    fn operations(&self) -> BTreeMap<String, (String, Option<String>)> {
        self.body["modules"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|module| module["module_id"] == MODULE)
            .flat_map(|module| module["management"]["operations"].as_array().unwrap())
            .map(|operation| {
                (
                    operation["name"].as_str().unwrap().to_owned(),
                    (
                        operation["kind"].as_str().unwrap().to_owned(),
                        operation["delivery"].as_str().map(str::to_owned),
                    ),
                )
            })
            .collect()
    }

    fn is_complete(&self) -> bool {
        self.operations() == expected_operations()
    }

    /// Everything a strict receiver drops a module, or the whole catalog, for.
    fn assert_well_formed(&self) {
        let modules = self.body["modules"].as_array().unwrap();
        assert!(
            modules.len() <= MAX_MODULES,
            "{} modules in {}",
            modules.len(),
            self.body
        );
        let mut ids = BTreeSet::new();
        for module in modules {
            let id = module["module_id"].as_str().unwrap();
            assert!(ids.insert(id), "module {id} twice in {}", self.body);
            for list in [&module["tools"], &module["management"]["operations"]] {
                let mut names = BTreeSet::new();
                for entry in list.as_array().into_iter().flatten() {
                    let name = entry["name"].as_str().unwrap();
                    assert!(names.insert(name), "{id} lists {name} twice: {module}");
                    assert!(
                        entry.get("confirm").is_none(),
                        "{id} marks {name} as needing confirmation: {module}"
                    );
                }
            }
        }
    }
}

fn expected_operations() -> BTreeMap<String, (String, Option<String>)> {
    OPERATIONS
        .iter()
        .map(|(name, kind, delivery)| {
            (
                (*name).to_owned(),
                ((*kind).to_owned(), delivery.map(str::to_owned)),
            )
        })
        .collect()
}

struct Device {
    peer: ConformancePeer,
    frames: Vec<CatalogFrame>,
    /// Keep calls running all the time, so catalog work competes with them.
    busy: bool,
    next_seq: u64,
    outstanding: usize,
    answered: usize,
}

impl Device {
    /// Record catalogs until `done` holds, or panic after `budget`.
    async fn record_until(&mut self, budget: Duration, mut done: impl FnMut(&Self) -> bool) {
        let deadline = Instant::now() + budget;
        while !done(self) {
            assert!(
                Instant::now() < deadline,
                "the device never got the expected catalog; last: {:?}",
                self.frames.last().map(|frame| &frame.body)
            );
            self.step().await;
        }
    }

    async fn record_for(&mut self, duration: Duration) {
        let end = Instant::now() + duration;
        while Instant::now() < end {
            self.step().await;
        }
    }

    async fn step(&mut self) {
        while self.busy && self.outstanding < 8 {
            self.peer
                .call(
                    self.next_seq,
                    "stub",
                    None,
                    Some(false),
                    None,
                    20_000,
                    &json!({"name":"stub_echo", "arguments":{}}),
                )
                .await;
            self.next_seq += 1;
            self.outstanding += 1;
        }
        match self.peer.read(Duration::from_millis(20)).await {
            ReadOutcome::Frame(frame) => match &frame.header {
                FedHeader::Catalog { generation } => {
                    let recorded = CatalogFrame {
                        at: Instant::now(),
                        generation: *generation,
                        body: serde_json::from_slice(&frame.body).unwrap(),
                    };
                    recorded.assert_well_formed();
                    if let Some(previous) = self.frames.last() {
                        assert!(
                            recorded.generation > previous.generation,
                            "generation {} after {}",
                            recorded.generation,
                            previous.generation
                        );
                    }
                    self.frames.push(recorded);
                }
                FedHeader::CallFrame { kind, .. } if kind.is_terminal() => {
                    // The restart changes what the device may call, and a call
                    // caught between its check and its start is refused unsent.
                    if *kind != CallFrameKind::Response {
                        let error: Value = serde_json::from_slice(&frame.body).unwrap();
                        assert_eq!(error["code"], "fed_admission_fenced", "{error}");
                    }
                    self.outstanding -= 1;
                    self.answered += 1;
                }
                _ => {}
            },
            ReadOutcome::Silence => {}
            other => panic!("the session ended: {other:?}"),
        }
    }
}

struct Rig {
    serving: ServingPeerRig,
    journal: PathBuf,
    device: Device,
}

impl Rig {
    async fn start(busy: bool) -> Self {
        let journal = common::unique_temp_dir("restart-catalog");
        std::fs::create_dir_all(&journal).unwrap();
        let mut expose = vec![json!({"module":"stub", "tool":"stub_echo"})];
        expose.extend(
            OPERATIONS
                .iter()
                .filter(|(name, ..)| !DECLARED.contains(name))
                .map(|(name, ..)| json!({"module":MODULE, "operation":name})),
        );
        let (serving, _) = serving_peer::start_rig(
            expose,
            json!({"FAKE_AFT_TOOLS": "stub_echo", "FAKE_AFT_TOOLCALL_RESULT": "answered"}),
            json!({}),
            &[],
            serving_peer::RigExtensions {
                callosum_settings: json!({}),
                modules: json!({(MODULE): {
                    "program": crate::federated_scopes::fixture(), "reserved": true,
                    "env": {"FED_SCOPE_JOURNAL": journal, "FED_SCOPE_MODULE_ID": MODULE}
                }}),
            },
            WAIT,
            WAIT,
        )
        .await;
        let connection = serving.daemon.as_ref().unwrap().connection_file.clone();
        wait_pinned(&connection, MODULE, None, WAIT).await;

        // A phone gets declared operations only after its session has proved
        // that it runs a released build, which this scripted peer cannot do. An
        // app needs no such proof.
        let key = DeviceKeypair::load(&serving.peer_key).unwrap().public();
        let store = serving.store_path();
        assert_eq!(
            rusqlite::Connection::open(&store)
                .unwrap()
                .execute(
                    "UPDATE roster SET device_class='app', ceremony_counter=1,
                         roster_version=roster_version+1 WHERE peer_pubkey_hex=?1",
                    [key.to_hex()],
                )
                .unwrap(),
            1
        );
        let (handle, observer) = crate::federated_scopes::observer_at(&connection).await;
        let scope = crate::federated_scopes::scope_ref_for(key, &store);
        crate::federated_scopes::wait_scope(&handle, &scope, |scope| {
            scope.attributes.federated.as_ref().unwrap().peer_class == FederatedPeerClass::App
        })
        .await;
        observer.abort();

        let mut peer = common::conformance::serving::dial(
            &serving,
            hello_params(
                &uuid::Uuid::new_v4().to_string(),
                &["effects-v1", "mgmt-v1", "subscribe-v1"],
                "restart-catalog",
            ),
        )
        .await;
        peer.hello().await;
        peer.keepalives_during_hold(true);
        let mut device = Device {
            peer,
            frames: Vec::new(),
            busy: false,
            next_seq: 1,
            outstanding: 0,
            answered: 0,
        };
        device
            .record_until(WAIT, |device| {
                device.frames.last().is_some_and(CatalogFrame::is_complete)
            })
            .await;
        // The observer's departure is a catalog change of its own. Let it
        // settle, so the first frame after this belongs to the restart.
        device.record_for(Duration::from_secs(1)).await;
        device.busy = busy;
        Self {
            serving,
            journal,
            device,
        }
    }

    /// Restart the module once per delay, through the daemon as an operator
    /// would, and check every catalog the device gets until ten seconds after
    /// the last replacement registered.
    async fn check_restarts(mut self, name: &str, delays: &[Duration]) {
        assert!(self.device.frames.last().unwrap().is_complete());
        let before = self.device.frames.len() - 1;
        let connection = self
            .serving
            .daemon
            .as_ref()
            .unwrap()
            .connection_file
            .clone();
        let delay_file = self.journal.join(format!("{MODULE}-registration-delay-ms"));
        let delays = delays.to_vec();
        let started = Instant::now();
        let restarts = tokio::spawn(async move {
            let mut registered = Vec::new();
            for delay in delays {
                let old = wait_pinned(&connection, MODULE, None, WAIT).await;
                std::fs::write(&delay_file, delay.as_millis().to_string()).unwrap();
                let mut control = common::connect_consumer(&connection).await;
                let reply = common::control_rpc(
                    &mut control,
                    1,
                    json!({"op":"supervisor.restart", "module_id":MODULE}),
                    WAIT,
                )
                .await;
                assert_eq!(
                    reply.header.ty,
                    FrameType::Response,
                    "{}",
                    String::from_utf8_lossy(&reply.body)
                );
                wait_pinned(&connection, MODULE, Some(&old), WAIT).await;
                registered.push(started.elapsed());
            }
            registered
        });
        while !restarts.is_finished() {
            self.device.step().await;
        }
        let registered = restarts.await.unwrap();
        self.device.record_for(AFTER_RESTART).await;

        println!("{name}: registered again after {registered:?}");
        for frame in &self.device.frames[before..] {
            println!(
                "{name}: {:?} since the restart: generation {}, {} modules, operations {:?}",
                frame.at.saturating_duration_since(started),
                frame.generation,
                frame.body["modules"].as_array().unwrap().len(),
                frame.operations().keys().collect::<Vec<_>>()
            );
        }
        for frame in &self.device.frames[before..] {
            assert_eq!(
                frame.operations(),
                expected_operations(),
                "{name}: generation {} doesn't offer the module as before the restart",
                frame.generation
            );
        }
        if self.device.busy {
            assert!(self.device.answered > 0, "no call was answered");
        }
        drop(self.serving);
        std::fs::remove_dir_all(self.journal).unwrap();
    }
}

#[tokio::test]
#[ignore = "builds real daemon and binds loopback listener"]
async fn fast_restart_keeps_the_offered_operations() {
    Rig::start(false)
        .await
        .check_restarts("fast", &[Duration::from_millis(300)])
        .await;
}

#[tokio::test]
#[ignore = "builds real daemon and binds loopback listener"]
async fn slow_restart_keeps_the_offered_operations() {
    Rig::start(false)
        .await
        .check_restarts("slow", &[Duration::from_secs(2)])
        .await;
}

#[tokio::test]
#[ignore = "builds real daemon and binds loopback listener"]
async fn two_restarts_in_a_row_keep_the_offered_operations() {
    Rig::start(false)
        .await
        .check_restarts("double", &[Duration::ZERO, Duration::from_millis(300)])
        .await;
}

#[tokio::test]
#[ignore = "builds real daemon and binds loopback listener"]
async fn restart_during_calls_keeps_the_offered_operations() {
    Rig::start(true)
        .await
        .check_restarts("busy", &[Duration::from_millis(300)])
        .await;
}

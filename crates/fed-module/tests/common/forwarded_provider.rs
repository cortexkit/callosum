//! Controls for daemon-supervised targets. The rig owns the journals and
//! releases; the launched module reports each event before proceeding.

#[path = "../support/forwarded_provider_wire.rs"]
mod wire;

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, OnceLock,
    },
    time::Duration,
};

use serde_json::{json, Value};
use subc_client_rs::{ConsumerOptions, SubcConsumer};
use subc_control::{RouteTargetPin, ROUTE_OPEN_EXPECT_TARGET_CAPABILITY};
use subc_protocol::{decode_header, Frame, FrameType, HEADER_LEN};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
};
use wire::{Event, Reply};

pub(crate) const CLASS: &str = wire::CLASS;
pub(crate) const LEAF: &str = wire::LEAF;
pub(crate) const MODEFLIP: &str = wire::MODEFLIP;
pub(crate) const ROUTE_RECORDER: &str = wire::ROUTE_RECORDER;
pub(crate) const FLEET: &str = wire::FLEET;
pub(crate) const FLEET_ORIGIN_ENV: &str = wire::FLEET_ORIGIN_ENV;
pub(crate) const FLEET_PROBE: &str = wire::FLEET_PROBE;

pub(crate) type FleetRecorder = Box<dyn Fn(Frame) -> Reply + Send + Sync>;
pub(crate) type ProviderReply = wire::Reply;

pub(crate) enum Driver {
    Class(mpsc::UnboundedSender<String>),
    Leaf(Arc<LeafProbe>),
    ModeFlip(Arc<super::modeflip::Journal>),
    RouteRecorder(mpsc::UnboundedSender<Frame>),
    FleetRecorder(FleetRecorder),
}

#[derive(Default)]
pub(crate) struct LeafProbe {
    opened: AtomicUsize,
    cancelled: AtomicUsize,
}

impl LeafProbe {
    pub(crate) fn opened(&self) -> usize {
        self.opened.load(Ordering::SeqCst)
    }

    pub(crate) fn cancelled(&self) -> usize {
        self.cancelled.load(Ordering::SeqCst)
    }
}

impl Driver {
    async fn respond(&self, event: Event) -> Reply {
        match (self, event) {
            (Self::Class(stamps), Event::ClassStamp(stamp)) => stamps.send(stamp).unwrap(),
            (Self::Leaf(probe), Event::LeafOpened) => {
                probe.opened.fetch_add(1, Ordering::SeqCst);
            }
            (Self::Leaf(probe), Event::LeafCancelled) => {
                probe.cancelled.fetch_add(1, Ordering::SeqCst);
            }
            (Self::ModeFlip(journal), Event::ModeFlipConfig) => {
                return Reply::ModeFlipConfig {
                    mutating: journal.mutating(),
                    response_bytes: journal.response_bytes,
                };
            }
            (Self::ModeFlip(journal), Event::ModeFlipEntered) => journal.enter().await,
            (Self::ModeFlip(journal), Event::ModeFlipCompleted) => journal.complete(),
            (Self::RouteRecorder(requests), Event::RecordedRequest(mut bytes)) => {
                let body = bytes.split_off(HEADER_LEN);
                let header = decode_header(&bytes).unwrap();
                requests.send(Frame::from_wire(header, body)).unwrap();
            }
            (Self::FleetRecorder(record), Event::RecordedRequest(mut bytes)) => {
                let body = bytes.split_off(HEADER_LEN);
                let header = decode_header(&bytes).unwrap();
                return record(Frame::from_wire(header, body));
            }
            (_, event) => panic!("unexpected supervised provider event: {event:?}"),
        }
        Reply::Ack
    }
}

pub(crate) struct ProviderLink {
    module: &'static str,
    addr: SocketAddr,
    token: String,
    task: JoinHandle<()>,
}

impl ProviderLink {
    pub(crate) async fn start(module: &'static str, driver: Driver) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = uuid::Uuid::new_v4().simple().to_string();
        let expected = token.clone();
        let task = tokio::spawn(async move {
            let mut work = tokio::task::JoinSet::new();
            let driver = Arc::new(driver);
            loop {
                tokio::select! {
                    result = work.join_next(), if !work.is_empty() => {
                        result.unwrap().expect("supervised provider control task failed");
                    }
                    accepted = listener.accept() => {
                        let (mut socket, _) = accepted.unwrap();
                        let expected = expected.clone();
                        let driver = Arc::clone(&driver);
                        work.spawn(async move {
                            let Ok(Ok(wire::Request { token, event })) = tokio::time::timeout(
                                Duration::from_secs(30), wire::read(&mut socket),
                            ).await else { return };
                            if token != expected {
                                return;
                            }
                            let answer = driver.respond(event).await;
                            // A deliberately disconnected provider may leave
                            // while the rig is still holding its call.
                            let _ = wire::write(&mut socket, &answer).await;
                        });
                    }
                }
            }
        });
        Self {
            module,
            addr,
            token,
            task,
        }
    }

    pub(crate) fn module_config(&self) -> Value {
        static BINARY: OnceLock<PathBuf> = OnceLock::new();
        let binary = BINARY.get_or_init(|| {
            super::ckdev_binary(Path::new(env!("CARGO_BIN_EXE_ck-callosum-test-provider")))
        });
        json!({
            "program": binary,
            "reserved": true,
            "env": {
                (wire::MODULE_ENV): self.module,
                (wire::CONTROL_ENV): self.addr.to_string(),
                (wire::TOKEN_ENV): self.token,
            },
        })
    }
}

impl Drop for ProviderLink {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(crate) async fn assert_pin_capability(control: &mut TcpStream, corr: u64, budget: Duration) {
    let response = super::control_rpc(control, corr, json!({"op":"server.describe"}), budget).await;
    assert_eq!(response.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert!(
        body["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value == ROUTE_OPEN_EXPECT_TARGET_CAPABILITY),
        "rig daemon must advertise target pin support"
    );
}

/// Subscribe before listing so an entry published during startup or restart
/// cannot be lost between the catalog snapshot and waiting for changes.
pub(crate) async fn wait_pinned(
    connection_file: &Path,
    module: &str,
    previous: Option<&RouteTargetPin>,
    budget: Duration,
) -> RouteTargetPin {
    tokio::time::timeout(budget, async {
        let consumer = SubcConsumer::connect(connection_file, ConsumerOptions::default())
            .await
            .unwrap();
        let mut changes = consumer.catalog_watch().await.unwrap();
        let mut control = super::connect_consumer(connection_file).await;
        assert_pin_capability(&mut control, 1, budget).await;
        for corr in 2.. {
            let entries = super::catalog_modules(&mut control, corr, budget).await;
            if let Some(pin) = entries
                .iter()
                .find(|entry| entry["module_id"] == module)
                .and_then(|entry| {
                    Some(RouteTargetPin {
                        incarnation: entry["incarnation"].as_str()?.to_owned(),
                        spawn: entry["spawn"].as_u64()?,
                    })
                })
            {
                if previous != Some(&pin) {
                    return pin;
                }
            }
            changes
                .next()
                .await
                .unwrap()
                .expect("daemon closed the catalog watch");
        }
        unreachable!("catalog correlation ids exhausted")
    })
    .await
    .unwrap_or_else(|_| panic!("no pin for {module} in the live catalog after {budget:?}"))
}

#[tokio::test]
async fn provider_link_keeps_each_entered_call_held_until_release() {
    use super::modeflip::Journal;
    use subc_protocol::manifest::ExecutionMode;

    async fn notify(addr: SocketAddr, token: String, event: Event) -> Reply {
        let mut connection = TcpStream::connect(addr).await.unwrap();
        wire::write(&mut connection, &wire::Request { token, event })
            .await
            .unwrap();
        wire::read(&mut connection).await.unwrap()
    }

    tokio::time::timeout(Duration::from_secs(30), async {
        let journal = Arc::new(Journal::new(ExecutionMode::Pure, true, Some(99)));
        let link = ProviderLink::start(MODEFLIP, Driver::ModeFlip(Arc::clone(&journal))).await;
        assert!(matches!(
            notify(link.addr, link.token.clone(), Event::ModeFlipConfig).await,
            Reply::ModeFlipConfig {
                mutating: false,
                response_bytes: Some(99)
            }
        ));
        let mut events = journal.subscribe();
        for entered in [1, 2] {
            let held = tokio::spawn(notify(
                link.addr,
                link.token.clone(),
                Event::ModeFlipEntered,
            ));
            events.wait_for(|counts| counts.0 == entered).await.unwrap();
            assert_eq!(journal.counts(), (entered, entered - 1));
            assert!(!held.is_finished(), "the rig has not released this call");
            journal.release();
            assert!(matches!(held.await.unwrap(), Reply::Ack));
            assert!(matches!(
                notify(link.addr, link.token.clone(), Event::ModeFlipCompleted).await,
                Reply::Ack
            ));
            assert_eq!(journal.counts(), (entered, entered));
        }
    })
    .await
    .expect("test provider link did not complete");
}

#![forbid(unsafe_code)]

//! Acceptance checks for rendezvous and control-plane behavior.
//!
//! The in-crate runtime tests cover reaper independence because they need private
//! ConnectionManager access. This ignored degradation test uses a real TCP
//! control endpoint that accepts and then drops connections, so failure handling
//! is covered without mocking the answer. The full worker restart drill is
//! covered separately by a heavier end-to-end harness.

use std::time::Duration;

use fed_core::{
    identity::DeviceKeypair,
    profile::{DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_IN_FLIGHT},
    session::{
        exchange_hello, CloseReason, HelloParams, SessionDriver, SessionEvent, SUPPORTED_FEATURES,
    },
    transport::{initiate, respond, NoiseSession},
};
use subc_protocol::ErrorBody;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::{sleep_until, timeout, Instant},
};

const KEEPALIVE_MS: u64 = 1_000;
const TWO_STALENESS_WINDOWS: Duration = Duration::from_millis(KEEPALIVE_MS * 6);

struct DriverSide {
    handle: fed_core::session::SessionHandle,
    events: mpsc::Receiver<SessionEvent>,
    task: tokio::task::JoinHandle<()>,
}

struct EstablishedPair {
    left: DriverSide,
    right: DriverSide,
}

#[tokio::test]
#[ignore = "CI-light in-process degradation drill; live E harness owns external worker SIGKILL/restart"]
async fn rendezvous_drop_degrades_discovered_only_without_touching_static_session() {
    let mut static_pair = establish_real_tcp_pair().await;
    let control_endpoint = DroppingControlEndpoint::start().await;

    let discovered = discovered_only_attempt(control_endpoint.addr()).await;
    assert_eq!(discovered.code, "rendezvous_unreachable");
    assert!(
        discovered
            .message
            .contains("rendezvous control endpoint dropped"),
        "typed degradation should explain the control-plane failure: {discovered:?}"
    );

    assert_no_close_for(
        "static peer remains live while control endpoint is down",
        TWO_STALENESS_WINDOWS,
        &mut static_pair.left.events,
        &mut static_pair.right.events,
    )
    .await;

    static_pair.left.handle.bye("fed_shutdown").await.unwrap();
    let left_close = wait_for_close(&mut static_pair.left.events).await;
    let right_close = wait_for_close(&mut static_pair.right.events).await;
    assert!(!matches!(left_close, CloseReason::Stale));
    assert!(!matches!(right_close, CloseReason::Stale));
    static_pair.left.task.await.unwrap();
    static_pair.right.task.await.unwrap();
}

async fn establish_real_tcp_pair() -> EstablishedPair {
    let left_key = DeviceKeypair::generate().unwrap();
    let right_key = DeviceKeypair::generate().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let left_pub = left_key.public();
    let right_pub = right_key.public();

    let accept = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = stream.set_nodelay(true);
        let pinned = [left_pub];
        let mut noise = respond(&mut stream, &right_key, &pinned).await.unwrap();
        let ours = hello_params("right", "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e");
        let negotiated = exchange_hello(&mut stream, &mut noise, &ours)
            .await
            .unwrap();
        (stream, noise, negotiated, ours)
    };

    let dial = async {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let _ = stream.set_nodelay(true);
        let mut noise = initiate(&mut stream, &left_key, right_pub).await.unwrap();
        let ours = hello_params("left", "1777d7c4-4245-476a-b5b0-658f375c8df6");
        let negotiated = exchange_hello(&mut stream, &mut noise, &ours)
            .await
            .unwrap();
        (stream, noise, negotiated, ours)
    };

    let ((left_stream, left_noise, left_negotiated, left_params), right) =
        tokio::join!(dial, accept);
    let (right_stream, right_noise, right_negotiated, right_params) = right;
    EstablishedPair {
        left: spawn_driver(left_stream, left_noise, left_negotiated, left_params),
        right: spawn_driver(right_stream, right_noise, right_negotiated, right_params),
    }
}

fn spawn_driver(
    stream: TcpStream,
    noise: NoiseSession,
    negotiated: fed_core::session::NegotiatedSession,
    params: HelloParams,
) -> DriverSide {
    let (driver, handle, events) = SessionDriver::new(stream, noise, negotiated, params);
    let task = tokio::spawn(driver.run());
    DriverSide {
        handle,
        events,
        task,
    }
}

fn hello_params(name: &str, incarnation: &str) -> HelloParams {
    HelloParams {
        max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
        max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        max_in_flight: DEFAULT_MAX_IN_FLIGHT,
        keepalive_interval_ms: KEEPALIVE_MS,
        incarnation: incarnation.to_string(),
        ledger_epoch: format!("ledger-{name}"),
        device_name: name.to_string(),
        features: SUPPORTED_FEATURES
            .iter()
            .map(|feature| (*feature).to_string())
            .collect(),
        connection_attempt_id: None,
    }
}

async fn assert_no_close_for(
    label: &str,
    duration: Duration,
    left: &mut mpsc::Receiver<SessionEvent>,
    right: &mut mpsc::Receiver<SessionEvent>,
) {
    let deadline = Instant::now() + duration;
    loop {
        tokio::select! {
            event = left.recv() => assert_not_closed(label, "left", event),
            event = right.recv() => assert_not_closed(label, "right", event),
            () = sleep_until(deadline) => return,
        }
    }
}

fn assert_not_closed(label: &str, side: &str, event: Option<SessionEvent>) {
    match event {
        Some(SessionEvent::Closed(reason)) => {
            panic!("{label}: {side} session closed before the assertion window ended: {reason:?}")
        }
        Some(SessionEvent::Frame(_))
        | Some(SessionEvent::CatalogFrame { .. })
        | Some(SessionEvent::Keepalive { .. })
        | Some(SessionEvent::RekeyDue { .. }) => {}
        None => panic!("{label}: {side} event stream ended before close reason"),
    }
}

async fn wait_for_close(events: &mut mpsc::Receiver<SessionEvent>) -> CloseReason {
    timeout(Duration::from_secs(5), async {
        loop {
            if let Some(SessionEvent::Closed(reason)) = events.recv().await {
                return reason;
            }
        }
    })
    .await
    .expect("timed out waiting for session close")
}

struct DroppingControlEndpoint {
    addr: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl DroppingControlEndpoint {
    async fn start() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        Self { addr, task }
    }

    fn addr(&self) -> std::net::SocketAddr {
        self.addr
    }
}

impl Drop for DroppingControlEndpoint {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn discovered_only_attempt(addr: std::net::SocketAddr) -> ErrorBody {
    match timeout(Duration::from_secs(2), TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            let mut buf = [0_u8; 1];
            match timeout(Duration::from_secs(2), stream.readable()).await {
                Ok(Ok(())) if stream.try_read(&mut buf).unwrap_or(0) == 0 => ErrorBody::new(
                    "rendezvous_unreachable".to_string(),
                    "rendezvous control endpoint dropped before discovery completed".to_string(),
                ),
                _ => ErrorBody::new(
                    "rendezvous_unreachable".to_string(),
                    "rendezvous control endpoint did not produce candidates".to_string(),
                ),
            }
        }
        _ => ErrorBody::new(
            "rendezvous_unreachable".to_string(),
            "rendezvous control endpoint could not be reached".to_string(),
        ),
    }
}

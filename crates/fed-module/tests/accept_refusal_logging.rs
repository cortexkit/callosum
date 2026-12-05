#![forbid(unsafe_code)]

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex, Once},
    task::{Context, Poll},
    time::Duration,
};

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::{identity::DeviceKeypair, transport::initiate};
use fed_module::{
    reachability::{ProbeWatch, PROBE_MAGIC, PROBE_NONCE_BYTES, PROBE_PREFACE_BYTES},
    runtime::{run_listener, AcceptRouter},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
};
use tokio_util::sync::CancellationToken;
use tracing::Level;
use tracing_subscriber::{
    layer::{self, SubscriberExt},
    Layer, Registry,
};

/// One captured `tracing` event.
struct TestLog {
    level: Level,
    target: String,
    message: String,
}

/// Every DEBUG-or-louder event in this test binary. The accept path under
/// test logs from tasks the listener spawns onto the runtime, so the capture
/// must be the GLOBAL subscriber: a thread-scoped one would see nothing.
static RECORDS: Mutex<Vec<TestLog>> = Mutex::new(Vec::new());
static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct CaptureLayer;

impl<S: tracing::Subscriber> Layer<S> for CaptureLayer {
    fn enabled(&self, metadata: &tracing::Metadata<'_>, _: layer::Context<'_, S>) -> bool {
        metadata.is_span() || *metadata.level() <= Level::DEBUG
    }

    fn on_event(&self, event: &tracing::Event<'_>, _: layer::Context<'_, S>) {
        let mut message = MessageVisitor(String::new());
        event.record(&mut message);
        RECORDS.lock().unwrap().push(TestLog {
            level: *event.metadata().level(),
            target: event.metadata().target().to_owned(),
            message: message.0,
        });
    }
}

/// Collects the `message` field, which is where `tracing`'s macros put the
/// formatted text.
struct MessageVisitor(String);

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

fn install_logger() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        tracing::subscriber::set_global_default(Registry::default().with(CaptureLayer))
            .expect("no other global subscriber in this test binary");
    });
    RECORDS.lock().unwrap().clear();
}

fn records() -> Vec<(Level, String)> {
    RECORDS
        .lock()
        .unwrap()
        .iter()
        .map(|record| (record.level, record.message.clone()))
        .collect()
}

fn targets_of(message_part: &str) -> Vec<String> {
    RECORDS
        .lock()
        .unwrap()
        .iter()
        .filter(|record| record.message.contains(message_part))
        .map(|record| record.target.clone())
        .collect()
}

fn descriptor(path: &std::path::Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "accept-refusal-logging-test".to_string(),
        storage_namespace: "default".to_string(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.join("store.db").to_string_lossy().into_owned(),
        },
    }
}

fn test_store(name: &str) -> (Arc<fed_module::store::FedStore>, std::path::PathBuf) {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "fed-accept-refusal-{name}-{}-{sequence}",
        std::process::id()
    ));
    std::fs::create_dir_all(&path).unwrap();
    let store = Arc::new(fed_module::store::FedStore::open(&descriptor(&path)).unwrap());
    (store, path)
}

#[test]
fn test_store_same_name_opens_independent_stores() {
    let _guard = TEST_LOCK.blocking_lock();
    let (first, first_dir) = test_store("same-name");
    let (second, second_dir) = test_store("same-name");
    assert_ne!(first_dir, second_dir);
    drop(first);
    drop(second);
    std::fs::remove_dir_all(first_dir).unwrap();
    std::fs::remove_dir_all(second_dir).unwrap();
}

struct CountingStream {
    inner: TcpStream,
    read_bytes: usize,
}

impl AsyncRead for CountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            self.read_bytes += buf.filled().len() - before;
        }
        result
    }
}

impl AsyncWrite for CountingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A listener under test, with the store directory its router uses.
struct RunningListener {
    addr: SocketAddr,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
    /// The test's own reference to the router, so `stop` can tell when every
    /// connection task has let go of it.
    router: Arc<AcceptRouter>,
    store_dir: std::path::PathBuf,
}

impl RunningListener {
    /// Stop the listener, wait for its accept loop and every connection task
    /// it started to let go of the router, and delete its store. No new
    /// connection is accepted after this.
    async fn stop(self) {
        self.shutdown.cancel();
        self.task.await.unwrap();
        // Each accepted connection runs in a task of its own that holds a
        // router reference, and so the store, until it ends. That task can
        // still be finishing after it logged its refusal. Windows refuses to
        // delete a database file that is still open, so wait for it.
        let released = tokio::time::timeout(Duration::from_secs(30), async {
            while Arc::strong_count(&self.router) > 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            released.is_ok(),
            "a connection task kept the router for 30 s"
        );
        drop(self.router);
        std::fs::remove_dir_all(&self.store_dir).unwrap();
    }
}

async fn start_listener_with(
    name: &str,
    listener: TcpListener,
    local_key: Arc<DeviceKeypair>,
    pinned: Vec<fed_core::identity::PublicKey>,
    probe_watch: ProbeWatch,
) -> RunningListener {
    let (store, store_dir) = test_store(name);
    let router = Arc::new(AcceptRouter::new(store));
    let shutdown = CancellationToken::new();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(run_listener(
        listener,
        local_key,
        pinned,
        router.clone(),
        probe_watch,
        shutdown.clone(),
        Arc::new(fed_module::runtime::HealthState::default()),
    ));
    RunningListener {
        addr,
        shutdown,
        task,
        router,
        store_dir,
    }
}

async fn start_listener(
    name: &str,
    listener: TcpListener,
    local_key: Arc<DeviceKeypair>,
) -> RunningListener {
    start_listener_with(name, listener, local_key, Vec::new(), ProbeWatch::default()).await
}

fn probe_preface(nonce: [u8; PROBE_NONCE_BYTES]) -> [u8; PROBE_PREFACE_BYTES] {
    let mut preface = [0; PROBE_PREFACE_BYTES];
    preface[..PROBE_MAGIC.len()].copy_from_slice(PROBE_MAGIC);
    preface[PROBE_MAGIC.len()..].copy_from_slice(&nonce);
    preface
}

async fn exchange_preface(addr: SocketAddr, preface: [u8; PROBE_PREFACE_BYTES]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(&preface).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut response))
        .await
        .expect("listener did not close the probe connection")
        .unwrap();
    response
}

/// Wait until a captured line at `level` contains `message_part`. The
/// listener handles each connection in a task of its own, and a refused
/// handshake logs one outcome line there and nothing after it. Once a test's
/// only connection has logged that line, a check that some other line is
/// absent reads a complete capture; waiting for the first line of any kind
/// would not show that.
async fn wait_for_record(level: Level, message_part: &str) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if records()
                .iter()
                .any(|(seen, message)| *seen == level && message.contains(message_part))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "listener did not log {level} {message_part:?}; captured: {:?}",
            records()
        )
    })
}

#[tokio::test]
async fn unrostered_inbound_connection_warns_with_fingerprint_and_sends_zero_bytes() {
    let _guard = TEST_LOCK.lock().await;
    install_logger();
    let local_key = Arc::new(DeviceKeypair::generate().unwrap());
    let local_public = local_key.public();
    let knocking_key = DeviceKeypair::generate().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let running = start_listener("unknown", listener, local_key).await;

    let stream = TcpStream::connect(running.addr).await.unwrap();
    let mut stream = CountingStream {
        inner: stream,
        read_bytes: 0,
    };
    let result = initiate(
        &mut stream,
        std::sync::Arc::new(knocking_key.clone()),
        local_public,
    )
    .await;
    assert!(result.is_err(), "an unrostered initiator must be refused");
    let fingerprint = knocking_key.public().fingerprint();
    wait_for_record(Level::WARN, &fingerprint).await;
    running.stop().await;
    let captured = records();
    let warnings: Vec<_> = captured
        .iter()
        .filter(|(level, _)| *level == Level::WARN)
        .collect();
    assert_eq!(warnings.len(), 1, "expected exactly one refusal warning");
    assert!(warnings[0].1.contains(&knocking_key.public().fingerprint()));
    assert!(warnings[0].1.contains("ck callosum pair"));
    // The accept path is runtime code: its lines must carry the `runtime`
    // component target, which the fleet logger renders as `callosum.runtime`
    // and `CK_LOG=callosum.runtime=...` selects.
    let targets = targets_of(&knocking_key.public().fingerprint());
    assert!(
        !targets.is_empty() && targets.iter().all(|target| target == "runtime"),
        "the refusal lines must be emitted under the runtime target, got {targets:?}"
    );
    assert_eq!(stream.read_bytes, 0, "I2 requires zero response bytes");
}

#[tokio::test]
async fn garbage_handshake_failure_is_debug_only() {
    let _guard = TEST_LOCK.lock().await;
    install_logger();
    let local_key = Arc::new(DeviceKeypair::generate().unwrap());
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let running = start_listener("garbage", listener, local_key).await;

    let mut stream = TcpStream::connect(running.addr).await.unwrap();
    stream.write_all(&[0, 0, 0, 0]).await.unwrap();
    stream.shutdown().await.unwrap();
    // The DEBUG line is the positive control: it shows the capture works.
    wait_for_record(Level::DEBUG, "inbound handshake failed").await;
    running.stop().await;
    let captured = records();
    let warnings: Vec<_> = captured
        .iter()
        .filter(|(level, _)| *level == Level::WARN)
        .collect();
    assert!(
        warnings.is_empty(),
        "garbage handshake must not emit a warning; got {warnings:?}"
    );
}

#[tokio::test]
async fn armed_matching_probe_preface_fires_and_writes_zero_bytes() {
    let _guard = TEST_LOCK.lock().await;
    let local_key = Arc::new(DeviceKeypair::generate().unwrap());
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let watch = ProbeWatch::default();
    let nonce = [7; PROBE_NONCE_BYTES];
    let fired = watch.arm(nonce, tokio::time::Instant::now()).unwrap();
    let running = start_listener_with("probe-match", listener, local_key, Vec::new(), watch).await;

    let stream = TcpStream::connect(running.addr).await.unwrap();
    let mut stream = CountingStream {
        inner: stream,
        read_bytes: 0,
    };
    stream.write_all(&probe_preface(nonce)).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut response))
        .await
        .expect("listener did not close the attributed probe")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), fired)
        .await
        .expect("matching probe was not attributed")
        .expect("matching probe sender was dropped");
    assert!(response.is_empty(), "probe attribution must write no bytes");
    assert_eq!(stream.read_bytes, 0, "probe path wrote response bytes");

    running.stop().await;
}

#[tokio::test]
async fn wrong_probe_nonce_falls_through_to_noise_without_firing_watch() {
    let _guard = TEST_LOCK.lock().await;
    let local_key = Arc::new(DeviceKeypair::generate().unwrap());
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let watch = ProbeWatch::default();
    let matching_nonce = [11; PROBE_NONCE_BYTES];
    let mut fired = watch
        .arm(matching_nonce, tokio::time::Instant::now())
        .unwrap();
    let running =
        start_listener_with("probe-wrong-nonce", listener, local_key, Vec::new(), watch).await;

    let response = exchange_preface(running.addr, probe_preface([12; PROBE_NONCE_BYTES])).await;
    assert!(response.is_empty(), "Noise refusal must write no bytes");
    assert!(matches!(
        fired.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));

    let response = exchange_preface(running.addr, probe_preface(matching_nonce)).await;
    fired.await.expect("matching positive control did not fire");
    assert!(response.is_empty(), "positive control must write no bytes");

    running.stop().await;
}

#[tokio::test]
async fn probe_magic_without_armed_watch_falls_through_to_noise() {
    let _guard = TEST_LOCK.lock().await;
    install_logger();
    let local_key = Arc::new(DeviceKeypair::generate().unwrap());
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let running = start_listener("probe-unarmed", listener, local_key).await;

    let response = exchange_preface(running.addr, probe_preface([19; PROBE_NONCE_BYTES])).await;
    assert!(
        response.is_empty(),
        "unarmed magic must receive no response"
    );
    wait_for_record(Level::DEBUG, "inbound handshake failed").await;
    running.stop().await;
    assert!(!records()
        .iter()
        .any(|(_, message)| message.contains("accepted attributed WAN reachability probe")));
}

#[tokio::test]
async fn pinned_noise_handshake_succeeds_through_prefixed_stream() {
    let _guard = TEST_LOCK.lock().await;
    install_logger();
    let local_key = Arc::new(DeviceKeypair::generate().unwrap());
    let local_public = local_key.public();
    let peer_key = DeviceKeypair::generate().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let running = start_listener_with(
        "prefixed-noise",
        listener,
        local_key,
        vec![peer_key.public()],
        ProbeWatch::default(),
    )
    .await;

    let mut stream = TcpStream::connect(running.addr).await.unwrap();
    let session = initiate(
        &mut stream,
        std::sync::Arc::new(peer_key.clone()),
        local_public,
    )
    .await
    .expect("pinned Noise msg1 must survive preface inspection byte-for-byte");
    assert_eq!(session.peer_static(), local_public);

    // The pinned key passes the handshake but has no roster row, so the accept
    // router refuses it and logs a WARN from a task of its own. Wait for that
    // line before releasing the test lock: otherwise it can land after the next
    // test has cleared the capture, and fail that test's no-warning check.
    wait_for_record(Level::WARN, &peer_key.public().fingerprint()).await;
    running.stop().await;
}

/// The listener's preface helper in `source`: the code that runs before the
/// Noise handshake has decided whether the dialer is pinned.
fn preface_helper(source: &str) -> &str {
    let (_, helper_and_after) = source
        .split_once("async fn inspect_listener_stream")
        .expect("listener preface helper");
    let (helper, _) = helper_and_after
        .split_once("/// The WAN listener")
        .expect("listener preface helper boundary");
    helper
}

/// The forbidden write calls that appear in `helper`.
fn preface_write_calls(helper: &str) -> Vec<&'static str> {
    [".write", "try_write", "poll_write", "AsyncWriteExt::write"]
        .into_iter()
        .filter(|write_call| helper.contains(write_call))
        .collect()
}

#[test]
fn probe_preface_accept_path_contains_zero_write_calls() {
    let _guard = TEST_LOCK.blocking_lock();
    // Planted control, checked before the real file: an empty result is what
    // this test asserts, so the matcher must first report a write planted in
    // the helper it extracts.
    let planted = "async fn inspect_listener_stream() {\n    stream.write_all(b\"probe\").await;\n    respond(stream);\n    return Ok(None);\n}\n/// The WAN listener";
    assert_eq!(preface_write_calls(preface_helper(planted)), vec![".write"]);

    let helper = preface_helper(include_str!("../src/runtime/listener.rs"));

    assert_eq!(helper.matches("respond(").count(), 1);
    assert!(helper.contains("return Ok(None);"));
    assert_eq!(
        preface_write_calls(helper),
        Vec::<&str>::new(),
        "probe preface path contains forbidden write calls"
    );
}

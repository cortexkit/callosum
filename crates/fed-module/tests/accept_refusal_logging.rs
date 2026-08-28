#![forbid(unsafe_code)]

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::{identity::DeviceKeypair, transport::initiate};
use fed_module::runtime::{run_listener, AcceptRouter};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
};
use tokio_util::sync::CancellationToken;

struct TestLog {
    level: log::Level,
    message: String,
}

struct TestLogger {
    records: Mutex<Vec<TestLog>>,
}

impl log::Log for TestLogger {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        self.records.lock().unwrap().push(TestLog {
            level: record.level(),
            message: record.args().to_string(),
        });
    }

    fn flush(&self) {}
}

static LOGGER: TestLogger = TestLogger {
    records: Mutex::new(Vec::new()),
};
static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn install_logger() {
    let _ = log::set_logger(&LOGGER);
    log::set_max_level(log::LevelFilter::Debug);
    LOGGER.records.lock().unwrap().clear();
}

fn records() -> Vec<(log::Level, String)> {
    LOGGER
        .records
        .lock()
        .unwrap()
        .iter()
        .map(|record| (record.level, record.message.clone()))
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
    let path =
        std::env::temp_dir().join(format!("fed-accept-refusal-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&path).unwrap();
    let store = Arc::new(fed_module::store::FedStore::open(&descriptor(&path)).unwrap());
    (store, path)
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

async fn start_listener(
    name: &str,
    listener: TcpListener,
    local_key: Arc<DeviceKeypair>,
) -> (SocketAddr, CancellationToken, tokio::task::JoinHandle<()>) {
    let (store, path) = test_store(name);
    let router = Arc::new(AcceptRouter::new(store));
    let shutdown = CancellationToken::new();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(run_listener(
        listener,
        local_key,
        Vec::new(),
        router,
        shutdown.clone(),
    ));
    // The store is held by the router until the listener task exits.
    let _ = path;
    (addr, shutdown, task)
}

async fn wait_for_records() -> Vec<(log::Level, String)> {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let current = records();
            if !current.is_empty() {
                return current;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("listener did not log the handshake outcome")
}

#[tokio::test]
async fn unrostered_inbound_connection_warns_with_fingerprint_and_sends_zero_bytes() {
    let _guard = TEST_LOCK.lock().await;
    install_logger();
    let local_key = Arc::new(DeviceKeypair::generate().unwrap());
    let local_public = local_key.public();
    let knocking_key = DeviceKeypair::generate().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let (addr, shutdown, task) = start_listener("unknown", listener, local_key).await;

    let stream = TcpStream::connect(addr).await.unwrap();
    let mut stream = CountingStream {
        inner: stream,
        read_bytes: 0,
    };
    let result = initiate(&mut stream, &knocking_key, local_public).await;
    assert!(result.is_err(), "an unrostered initiator must be refused");
    let captured = wait_for_records().await;
    let warnings: Vec<_> = captured
        .iter()
        .filter(|(level, _)| *level == log::Level::Warn)
        .collect();
    assert_eq!(warnings.len(), 1, "expected exactly one refusal warning");
    assert!(warnings[0].1.contains(&knocking_key.public().fingerprint()));
    assert!(warnings[0].1.contains("ck callosum pair"));
    assert_eq!(stream.read_bytes, 0, "I2 requires zero response bytes");

    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn garbage_handshake_failure_is_debug_only() {
    let _guard = TEST_LOCK.lock().await;
    install_logger();
    let local_key = Arc::new(DeviceKeypair::generate().unwrap());
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let (addr, shutdown, task) = start_listener("garbage", listener, local_key).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(&[0, 0, 0, 0]).await.unwrap();
    stream.shutdown().await.unwrap();
    let captured = wait_for_records().await;
    assert!(
        captured.iter().any(|(level, message)| {
            *level == log::Level::Debug && message.contains("inbound handshake failed")
        }),
        "debug capture positive control was not observed"
    );
    assert!(
        !captured.iter().any(|(level, _)| *level == log::Level::Warn),
        "garbage handshake must not emit a warning"
    );

    shutdown.cancel();
    task.await.unwrap();
}

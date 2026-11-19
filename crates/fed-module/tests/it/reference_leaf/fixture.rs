use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use serde_json::{json, Value};
use subc_client_rs::{serve_with_handle, HandlerOutcome, ModuleHandler, RequestCtx};
use subc_protocol::manifest::{
    Concurrency, ManagementOperation, ManagementOperationKind, ModuleManifest, OperationDelivery,
    OperationPayload, ProviderRole,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

pub(super) const MODULE: &str = "leaf-probe";

#[derive(Default)]
pub(super) struct Probe {
    opened: AtomicUsize,
    cancelled: AtomicUsize,
}

impl Probe {
    pub(super) fn opened(&self) -> usize {
        self.opened.load(Ordering::SeqCst)
    }

    pub(super) fn cancelled(&self) -> usize {
        self.cancelled.load(Ordering::SeqCst)
    }
}

struct Handler(Arc<Probe>);

#[async_trait::async_trait]
impl ModuleHandler for Handler {
    async fn handle(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
        if let Some((head, payload)) = ctx.request_payload().unwrap() {
            assert_eq!(
                head,
                json!({"method":"echo_bytes", "params":{"kind":"binary"}})
            );
            ctx.mark_binary_reply();
            return HandlerOutcome::Response(payload.to_vec());
        }
        let request: Value = serde_json::from_slice(&body).unwrap();
        match request["method"].as_str() {
            Some("read") => HandlerOutcome::Response(br#"{"daemon":"target"}"#.to_vec()),
            Some("watch") => {
                self.0.opened.fetch_add(1, Ordering::SeqCst);
                ctx.emit(br#"{"event":"daemon-watch"}"#.to_vec())
                    .await
                    .unwrap();
                ctx.cancelled().await;
                self.0.cancelled.fetch_add(1, Ordering::SeqCst);
                HandlerOutcome::Streamed
            }
            method => panic!("unexpected provider request: {method:?}"),
        }
    }
}

pub(super) async fn register(path: &Path) -> (Arc<Probe>, AbortOnDrop) {
    let mut manifest = ModuleManifest::builder(MODULE, "1.0.0")
        .protocol_ver(subc_protocol::PROTOCOL_VERSION)
        .provides(vec![ProviderRole::ManagementSurface {
            operations: ["read", "echo_bytes", "watch"]
                .into_iter()
                .map(|name| ManagementOperation {
                    name: name.into(),
                    description: None,
                    kind: ManagementOperationKind::Query,
                })
                .collect(),
            config_schema: json!({"type":"object"}),
            observability: vec![],
            identity_scope: vec![],
            concurrency: Concurrency::ModuleManaged,
        }])
        .build();
    manifest
        .operation_payload
        .insert("echo_bytes".into(), OperationPayload::new(128));
    manifest
        .operation_delivery
        .insert("watch".into(), OperationDelivery::Watch);
    let probe = Arc::new(Probe::default());
    let (_provider, serve) = serve_with_handle(path, manifest, Handler(probe.clone()))
        .await
        .unwrap();
    (
        probe,
        AbortOnDrop(tokio::spawn(async { serve.await.unwrap() })),
    )
}

pub(super) struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A transparent TCP forwarder: preserve the real end-to-end Noise exchange
/// while holding target-to-leaf bytes at exact test barriers.
pub(super) struct Carrier {
    downstream: watch::Sender<bool>,
    cut: CancellationToken,
    task: AbortOnDrop,
}

impl Carrier {
    pub(super) async fn accept(listener: &TcpListener, target: SocketAddr) -> Self {
        let (leaf, _) = listener.accept().await.unwrap();
        let target = TcpStream::connect(target).await.unwrap();
        let (mut from_leaf, mut to_leaf) = leaf.into_split();
        let (mut from_target, mut to_target) = target.into_split();
        let (downstream, mut pass) = watch::channel(true);
        let cut = CancellationToken::new();
        let stop = cut.clone();
        let pump = async move {
            let mut buf = [0; 8192];
            loop {
                let n = from_target.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if pass.wait_for(|enabled| *enabled).await.is_err() {
                    break;
                }
                to_leaf.write_all(&buf[..n]).await?;
            }
            Ok::<(), std::io::Error>(())
        };
        let task = AbortOnDrop(tokio::spawn(async move {
            tokio::select! {
                _ = stop.cancelled() => {},
                _ = tokio::io::copy(&mut from_leaf, &mut to_target) => {},
                _ = pump => {},
            }
        }));
        Self {
            downstream,
            cut,
            task,
        }
    }

    pub(super) fn pass_downstream(&self, enabled: bool) {
        self.downstream.send_replace(enabled);
    }

    pub(super) async fn closed(&mut self) {
        (&mut self.task.0).await.unwrap();
    }

    pub(super) async fn disconnect(mut self) {
        self.cut.cancel();
        self.closed().await;
    }
}

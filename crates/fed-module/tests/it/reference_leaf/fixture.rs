use std::net::SocketAddr;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

struct AbortOnDrop(JoinHandle<()>);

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

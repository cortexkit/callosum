use super::*;
use crate::capabilities::tests::read_request;
use tokio::{io::AsyncReadExt, sync::mpsc};

struct Hooks {
    opt_in: bool,
    snapshots: mpsc::UnboundedSender<u64>,
}

#[async_trait::async_trait]
impl ControlHooks for Hooks {
    type Candidates = ();

    fn account_deletion_notices(&self) -> bool {
        self.opt_in
    }

    async fn apply_registry(
        &self,
        _: Option<&str>,
        _: PublicKey,
        update: RegistryUpdate,
    ) -> Result<(), ControlError> {
        if let RegistryUpdateView::Snapshot { server_seq, .. } = update.into_view() {
            self.snapshots.send(server_seq).unwrap();
        }
        Ok(())
    }

    async fn before_relay_open(&self, _: PublicKey) -> Result<(), RelayControlError> {
        Ok(())
    }
}

fn self_snapshot(cloud: &CloudScript, seq: u64, capabilities: &[&str]) -> ServerMessage {
    let mut row = cloud.row();
    row.x25519_pubkey_hex = cloud.identity.public().to_hex();
    row.capabilities = capabilities
        .iter()
        .map(|token| (*token).to_owned())
        .collect();
    cloud.signed(SignedPayload::RegistrySnapshot(RegistrySnapshot {
        server_seq: DecimalString::from(seq),
        devices: vec![row],
    }))
}

#[tokio::test]
async fn control_account_deletion_advertises_once_without_blocking_and_cancels_on_shutdown() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cloud = CloudScript::new().await;
    let stop = CancellationToken::new();
    let (_relay, mut requests) = relay_control_channel();
    let (snapshots, mut applied) = mpsc::unbounded_channel();
    let hooks = Hooks {
        opt_in: true,
        snapshots,
    };
    let client = cloud.client(&hooks, &stop);
    let server = async {
        let mut ws = cloud.accept_hello().await;
        let current = ["a-route", "future-route-v2"];
        send_server(&mut ws, self_snapshot(&cloud, 1, &current)).await;
        assert_eq!(applied.recv().await, Some(1));
        let (mut http, _) = cloud.listener.accept().await.unwrap();
        let (headers, body) = read_request(&mut http).await;
        assert_eq!(
            headers.lines().next(),
            Some("PUT /v1/device/capabilities HTTP/1.1")
        );
        assert_eq!(
            body,
            br#"{"capabilities":["a-route","account-deletion-v1","future-route-v2"]}"#
        );

        // Leave the PUT unanswered. A new signed snapshot must still be applied,
        // but must not trigger a second request on the same connection.
        send_server(&mut ws, self_snapshot(&cloud, 2, &current)).await;
        assert_eq!(applied.recv().await, Some(2));
        assert!(timeout(ABSENCE, cloud.listener.accept()).await.is_err());

        stop.cancel();
        // The outer hang guard was armed before the HTTP deadline, so only
        // cancellation can close this connection in time.
        let mut byte = [0];
        assert_eq!(http.read(&mut byte).await.unwrap(), 0);
        ws
    };
    // Keep the server socket open until the client observes shutdown.
    let (result, _ws) = timeout(GUARD, async {
        tokio::join!(client.run_once(&mut requests, None), server)
    })
    .await
    .unwrap();
    result.unwrap();
}

#[tokio::test]
async fn control_account_deletion_skips_the_put_when_disabled_present_or_full() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    for (opt_in, capabilities) in [
        (false, vec![]),
        (true, vec!["account-deletion-v1", "future-route-v2"]),
        (true, vec!["a", "b", "c", "d", "e", "f", "g", "h"]),
    ] {
        let cloud = CloudScript::new().await;
        let stop = CancellationToken::new();
        let (_relay, mut requests) = relay_control_channel();
        let (snapshots, mut applied) = mpsc::unbounded_channel();
        let hooks = Hooks { opt_in, snapshots };
        let client = cloud.client(&hooks, &stop);
        let server = async {
            let mut ws = cloud.accept_hello().await;
            send_server(&mut ws, self_snapshot(&cloud, 1, &capabilities)).await;
            assert_eq!(applied.recv().await, Some(1));
            assert!(
                timeout(ABSENCE, cloud.listener.accept()).await.is_err(),
                "unexpected PUT with opt-in {opt_in} and capabilities {capabilities:?}"
            );
            stop.cancel();
            ws
        };
        let (result, _ws) = timeout(GUARD, async {
            tokio::join!(client.run_once(&mut requests, None), server)
        })
        .await
        .unwrap();
        result.unwrap();
    }
}

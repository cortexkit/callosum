use super::*;
use crate::capabilities::tests::read_request;
use fed_core::rdv::{DeviceApprovalPending, DeviceApprovalResolved};
use tokio::sync::{mpsc, Mutex as AsyncMutex};

/// Hooks that store a notice only when the test says so.
struct Hooks {
    approvals: bool,
    deletions: bool,
    snapshots: mpsc::UnboundedSender<()>,
    notices: mpsc::UnboundedSender<SignedPayload>,
    stored: AsyncMutex<mpsc::UnboundedReceiver<bool>>,
}

struct App {
    snapshots: mpsc::UnboundedReceiver<()>,
    notices: mpsc::UnboundedReceiver<SignedPayload>,
    store: mpsc::UnboundedSender<bool>,
}

fn hooks(approvals: bool, deletions: bool) -> (Hooks, App) {
    let (snapshots, applied) = mpsc::unbounded_channel();
    let (notices, arrived) = mpsc::unbounded_channel();
    let (store, stored) = mpsc::unbounded_channel();
    (
        Hooks {
            approvals,
            deletions,
            snapshots,
            notices,
            stored: AsyncMutex::new(stored),
        },
        App {
            snapshots: applied,
            notices: arrived,
            store,
        },
    )
}

#[async_trait::async_trait]
impl ControlHooks for Hooks {
    type Candidates = ();

    fn account_deletion_notices(&self) -> bool {
        self.deletions
    }

    fn device_approval_notices(&self) -> bool {
        self.approvals
    }

    async fn notice(&self, _: Option<&str>, notice: SignedPayload) -> Result<bool, ControlError> {
        self.notices.send(notice).unwrap();
        Ok(self.stored.lock().await.recv().await.unwrap())
    }

    async fn apply_registry(
        &self,
        _: Option<&str>,
        _: PublicKey,
        _: RegistryUpdate,
    ) -> Result<(), ControlError> {
        self.snapshots.send(()).unwrap();
        Ok(())
    }

    async fn before_relay_open(&self, _: PublicKey) -> Result<(), RelayControlError> {
        Ok(())
    }
}

fn self_snapshot(cloud: &CloudScript, capabilities: &[&str]) -> ServerMessage {
    let mut row = cloud.row();
    row.x25519_pubkey_hex = cloud.identity.public().to_hex();
    row.capabilities = capabilities.iter().map(|token| (*token).into()).collect();
    cloud.signed(SignedPayload::RegistrySnapshot(RegistrySnapshot {
        server_seq: DecimalString::from(1_u64),
        devices: vec![row],
    }))
}

#[tokio::test]
async fn control_announces_approval_notices_only_with_the_hook_and_in_one_request() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    for (approvals, deletions, current, expected) in [
        (false, false, vec!["a-route"], None),
        (true, false, vec!["device-approval-v1"], None),
        (
            true,
            false,
            vec!["a-route"],
            Some(r#"{"capabilities":["a-route","device-approval-v1"]}"#),
        ),
        // Each request replaces the whole list, so two tokens must not go in two requests.
        (
            true,
            true,
            vec!["a-route"],
            Some(r#"{"capabilities":["a-route","account-deletion-v1","device-approval-v1"]}"#),
        ),
        (
            true,
            true,
            vec!["a", "b", "c", "d", "e", "f", "g"],
            Some(r#"{"capabilities":["a","account-deletion-v1","b","c","d","e","f","g"]}"#),
        ),
    ] {
        let cloud = CloudScript::new().await;
        let stop = CancellationToken::new();
        let (_relay, mut requests) = relay_control_channel();
        let (hooks, mut app) = hooks(approvals, deletions);
        let client = cloud.client(&hooks, &stop);
        let server = async {
            let mut ws = cloud.accept_hello().await;
            send_server(&mut ws, self_snapshot(&cloud, &current)).await;
            app.snapshots.recv().await.unwrap();
            let mut request = None;
            if let Some(expected) = expected {
                let (mut http, _) = cloud.listener.accept().await.unwrap();
                let (_, body) = read_request(&mut http).await;
                assert_eq!(std::str::from_utf8(&body).unwrap(), expected);
                request = Some(http);
            }
            assert!(timeout(ABSENCE, cloud.listener.accept()).await.is_err());
            stop.cancel();
            (ws, request)
        };
        let (result, _sockets) = timeout(GUARD, async {
            tokio::join!(client.run_once(&mut requests, None), server)
        })
        .await
        .unwrap();
        result.unwrap();
    }
}

#[tokio::test]
async fn control_acknowledges_an_approval_notice_only_after_the_app_stored_it() {
    const NOTICE: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAX";
    const ENROLLMENT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
    let set: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../test-vectors/device-approval-phone/routes.json"
    ))
    .unwrap();
    let view = serde_json::from_value(set["routes"][1]["view"].clone()).unwrap();
    let pending = DeviceApprovalPending::new(NOTICE.into(), 2_u64.into(), view).unwrap();
    let resolved = |seq: u64| {
        SignedPayload::DeviceApprovalResolved(
            DeviceApprovalResolved::new(
                NOTICE.into(),
                seq.into(),
                ENROLLMENT.into(),
                "cancelled".into(),
                "3".into(),
            )
            .unwrap(),
        )
    };
    let cloud = CloudScript::new().await;
    let stop = CancellationToken::new();
    let (_relay, mut requests) = relay_control_channel();
    let (hooks, mut app) = hooks(true, false);
    let client = cloud.client(&hooks, &stop);
    let server = async {
        let mut ws = cloud.accept_hello().await;
        send_server(&mut ws, self_snapshot(&cloud, &["device-approval-v1"])).await;
        app.snapshots.recv().await.unwrap();
        for (notice, version) in [
            (SignedPayload::DeviceApprovalPending(pending), "2"),
            (resolved(3), "3"),
        ] {
            send_server(&mut ws, cloud.signed(notice.clone())).await;
            assert_eq!(app.notices.recv().await.unwrap(), notice);
            // The app has the notice but hasn't stored it.
            assert!(timeout(ABSENCE, ws.next()).await.is_err());
            app.store.send(true).unwrap();
            let ack = ws.next().await.unwrap().unwrap();
            let ClientMessage::DeviceApprovalAck(ack) =
                serde_json::from_str(ack.to_text().unwrap()).unwrap()
            else {
                panic!("expected a receipt");
            };
            assert_eq!(
                (&*ack.notice_id, &*ack.enrollment_id, &*ack.state_version),
                (NOTICE, ENROLLMENT, version)
            );
        }
        // A notice the app couldn't store gets no receipt, so the service sends it again.
        send_server(&mut ws, cloud.signed(resolved(4))).await;
        app.notices.recv().await.unwrap();
        app.store.send(false).unwrap();
        assert!(timeout(ABSENCE, ws.next()).await.is_err());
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

use super::*;
use crate::forwarder::{DispatchOutcome, Forwarder, InboundCall, RingAdmission};

struct VaultPeer {
    harness: Harness,
    session: PeerSession,
    dispatch: Arc<ConsumerDispatchShared>,
    forwarder: Forwarder<PeerDispatch>,
    output: mpsc::Receiver<crate::forwarder::OutboundCallFrame>,
}

impl VaultPeer {
    async fn new(class: Option<DeviceClass>, exposed: bool) -> Self {
        let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
        let exposure = if exposed {
            fed_core::profile::PHONE_VAULT_OPERATIONS
                .iter()
                .map(|op| ExposeEntry::Operation {
                    module: "claustrum".into(),
                    operation: (*op).into(),
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (session, _events, dispatch, _link) =
            harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog);
        let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
        entry.device_class = class;
        harness.admission.lock_state().roster_entry = Some(entry);
        dispatch.set_scripted_outcome(DispatchOutcome::Response {
            body: b"vault reply".to_vec(),
            binary: false,
        });
        let peer_dispatch = Arc::new(PeerDispatch::with_identity_provider(
            Arc::clone(&dispatch),
            peer_bind_identity(
                &session.peer,
                Arc::clone(&harness.admission),
                harness.store.data_dir(),
            ),
        ));
        let (out, output) = mpsc::channel(8);
        let forwarder = Forwarder::new(
            peer_dispatch,
            Arc::new(RingAdmission::new()),
            Arc::clone(&harness.store),
            harness.peer_fp.clone(),
            8,
            Duration::from_secs(30),
            false,
            u64::MAX,
            out,
        );
        Self {
            harness,
            session,
            dispatch,
            forwarder,
            output,
        }
    }

    async fn call(&mut self, seq: u64, method: &str) -> crate::forwarder::OutboundCallFrame {
        self.forwarder
            .on_call(
                &self.session.peer,
                InboundCall {
                    effect: EffectRef {
                        incarnation: INC_B.into(),
                        seq,
                    },
                    module: "claustrum".into(),
                    surface: fed_core::frame::CallSurface::Management,
                    mutating: Some(false),
                    confirmed_watermark: None,
                    peer_mgmt_v1: true,
                    authority_snapshot: self.harness.admission.authority_snapshot(),
                    deadline_ms: 30_000,
                    framed: false,
                    body: serde_json::to_vec(&serde_json::json!({"method":method,"params":{}}))
                        .unwrap(),
                },
            )
            .await;
        self.output.recv().await.unwrap()
    }

    fn cleanup(self) {
        drop(self.forwarder);
        drop(self.session);
        self.harness.cleanup();
    }
}

fn assert_refused(frame: &crate::forwarder::OutboundCallFrame) {
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap()["code"],
        "fed_not_exposed"
    );
}

#[tokio::test]
async fn phone_vault_exposed_operations_dispatch_with_phone_harness() {
    let mut peer = VaultPeer::new(Some(DeviceClass::Phone), true).await;
    for (seq, operation) in fed_core::profile::PHONE_VAULT_OPERATIONS.iter().enumerate() {
        assert_eq!(
            peer.call(seq as u64 + 1, operation).await.body,
            b"vault reply"
        );
    }
    assert_eq!(
        peer.dispatch.dispatched_calls(),
        fed_core::profile::PHONE_VAULT_OPERATIONS.len()
    );
    for identity in peer.dispatch.dispatched_identities() {
        assert_eq!(
            identity.harness,
            format!("fed-phone:{}", peer.harness.peer_public.fingerprint())
        );
        assert_ne!(identity.harness, "callosum-self");
    }
    peer.cleanup();
}

#[tokio::test]
async fn phone_vault_secret_home_dispatches_for_phone_only() {
    let mut phone = VaultPeer::new(Some(DeviceClass::Phone), true).await;
    assert_eq!(phone.call(1, "secret.home").await.body, b"vault reply");
    phone.cleanup();
    for class in [Some(DeviceClass::Sim), Some(DeviceClass::Computer), None] {
        let mut peer = VaultPeer::new(class, true).await;
        assert_refused(&peer.call(1, "secret.home").await);
        assert_eq!(peer.dispatch.dispatched_calls(), 0);
        peer.cleanup();
    }
}

#[tokio::test]
async fn phone_vault_sim_and_unknown_refused_before_dispatch() {
    for class in [Some(DeviceClass::Sim), None] {
        let mut peer = VaultPeer::new(class, true).await;
        assert_refused(&peer.call(1, "secret.deposit").await);
        assert_eq!(peer.dispatch.dispatched_calls(), 0);
        peer.cleanup();
    }
}

#[tokio::test]
async fn phone_vault_computer_refused_before_dispatch() {
    let mut peer = VaultPeer::new(Some(DeviceClass::Computer), true).await;
    assert_refused(&peer.call(1, "secret.approve").await);
    assert_eq!(peer.dispatch.dispatched_calls(), 0);
    peer.cleanup();
}

#[tokio::test]
async fn computer_exposed_to_secret_deposit_is_refused() {
    let mut peer = VaultPeer::new(Some(DeviceClass::Computer), true).await;
    assert_refused(&peer.call(1, "secret.deposit").await);
    assert_eq!(peer.dispatch.dispatched_calls(), 0);
    peer.cleanup();
}

#[tokio::test]
async fn phone_exposed_to_transfer_operation_is_refused() {
    let mut peer = VaultPeer::new(Some(DeviceClass::Phone), true).await;
    peer.harness.admission.lock_state().static_expose = vec![ExposeEntry::Operation {
        module: "claustrum".into(),
        operation: "credential.public_key".into(),
    }].into();
    assert_refused(&peer.call(1, "credential.public_key").await);
    assert_eq!(peer.dispatch.dispatched_calls(), 0);
    peer.cleanup();
}

#[tokio::test]
async fn phone_vault_unlisted_operation_refused_before_dispatch() {
    let mut peer = VaultPeer::new(Some(DeviceClass::Phone), true).await;
    assert_refused(&peer.call(1, "secret.read").await);
    assert_eq!(peer.dispatch.dispatched_calls(), 0);
    peer.cleanup();
}

#[tokio::test]
async fn phone_vault_requires_profile_exposure() {
    let mut peer = VaultPeer::new(Some(DeviceClass::Phone), false).await;
    // Another vault entry makes this a known module, but does not expose deposit.
    peer.harness.admission.lock_state().static_expose = vec![ExposeEntry::Operation {
        module: "claustrum".into(),
        operation: "secret.list".into(),
    }]
    .into();
    assert_refused(&peer.call(1, "secret.deposit").await);
    assert_eq!(peer.dispatch.dispatched_calls(), 0);
    peer.cleanup();
}

#[tokio::test]
async fn phone_vault_reclassification_refuses_next_call_on_same_session() {
    let mut peer = VaultPeer::new(Some(DeviceClass::Phone), true).await;
    assert_eq!(peer.call(1, "secret.deposit").await.body, b"vault reply");
    peer.harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::Sim);
    assert_refused(&peer.call(2, "secret.deposit").await);
    assert_eq!(peer.dispatch.dispatched_calls(), 1);
    peer.cleanup();
}

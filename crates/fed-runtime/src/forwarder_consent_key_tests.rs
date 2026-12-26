use super::*;
use crate::consent_key::{REGISTER_OPERATION, STATUS_OPERATION};
use crate::roster::DeviceClass;

/// A dispatch that admits every call and answers it, standing in for a
/// session identity that would pass the consent-key caller rule. With it, a
/// refusal can only come from the forwarder's own checks.
struct AdmittingDispatch {
    inner: FakeDispatch,
}

#[async_trait::async_trait]
impl LocalDispatch for AdmittingDispatch {
    fn permits_call(&self, _module: &str, _surface: CallSurfaceKind, _name: &str) -> bool {
        true
    }

    async fn call(
        &self,
        effect: &EffectRef,
        module: &str,
        surface: CallSurfaceKind,
        body: Vec<u8>,
        framed: bool,
    ) -> DispatchOutcome {
        self.inner.call(effect, module, surface, body, framed).await
    }

    async fn cancel(&self, effect: &EffectRef) {
        self.inner.cancel(effect).await;
    }
}

fn admitting() -> Arc<AdmittingDispatch> {
    Arc::new(AdmittingDispatch {
        inner: FakeDispatch::quick(DispatchOutcome::Response {
            body: br#"{"state":"none"}"#.to_vec(),
            binary: false,
        }),
    })
}

/// A consent-key status call from a peer with this class and trust, and no
/// expose entry at all.
fn status_call(class: Option<DeviceClass>, verified: bool) -> InboundCall {
    let mut call = management_call(1, "callosum", STATUS_OPERATION);
    call.authority_snapshot.device_class = class;
    call.authority_snapshot.effective_verified = verified;
    call.authority_snapshot.static_expose = Arc::from([]);
    call
}

#[tokio::test]
async fn the_forwarder_admits_verified_app_status_but_keeps_registration_phone_only() {
    let profile = profile_with_expose("");
    let peer = &profile.peers[0];
    for (class, verified) in [
        (Some(DeviceClass::Computer), true),
        (Some(DeviceClass::Sim), true),
        (Some(DeviceClass::App), true),
        (Some(DeviceClass::App), false),
        (Some(DeviceClass::Phone), false),
        (None, true),
    ] {
        let dispatch = admitting();
        let (store, dir) = temp_store("consent-key-forwarder-gate");
        let (fwd, mut rx) = pure_forwarder_with_admission(
            Arc::clone(&dispatch),
            Arc::new(RingAdmission::new()),
            store,
            true,
        );
        let admits_status = class == Some(DeviceClass::App) && verified;
        fwd.on_call(peer, status_call(class, verified)).await;
        let status = recv_frame(&mut rx, "consent-key status").await;
        if admits_status {
            assert_eq!(status.kind, "response");
            assert_eq!(status.body, br#"{"state":"none"}"#);
        } else {
            assert_eq!(
                error_code(&status),
                "fed_not_exposed",
                "{class:?} verified={verified}"
            );
        }

        let mut register = management_call(2, "callosum", REGISTER_OPERATION);
        register.mutating = Some(true);
        register.authority_snapshot = status_call(class, verified).authority_snapshot;
        fwd.on_call(peer, register).await;
        assert_eq!(
            error_code(&recv_frame(&mut rx, "consent-key registration refusal").await),
            "fed_not_exposed",
            "{class:?} verified={verified}"
        );
        assert_eq!(
            dispatch.inner.calls.load(Ordering::SeqCst),
            usize::from(admits_status)
        );
        std::fs::remove_dir_all(dir).ok();
    }
}

#[tokio::test]
async fn a_verified_phone_passes_the_forwarder_without_an_expose_entry() {
    let profile = profile_with_expose("");
    let peer = &profile.peers[0];
    assert!(peer.expose.is_empty());
    let dispatch = admitting();
    let (store, dir) = temp_store("consent-key-forwarder-phone");
    let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), store, 4);
    fwd.on_call(peer, status_call(Some(DeviceClass::Phone), true))
        .await;
    let frame = recv_frame(&mut rx, "consent-key status reply").await;
    assert_eq!(frame.kind, "response");
    assert_eq!(frame.body, br#"{"state":"none"}"#);
    assert_eq!(dispatch.inner.calls.load(Ordering::SeqCst), 1);
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn a_dispatch_that_does_not_admit_the_caller_is_never_reached() {
    // The default dispatch rule refuses the consent-key operations, so a
    // dispatch that cannot see the session's identity fails closed.
    let profile = profile_with_expose("");
    let peer = &profile.peers[0];
    for name in [REGISTER_OPERATION, STATUS_OPERATION] {
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("consent-key-default-dispatch");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), store, 4);
        let mut call = status_call(Some(DeviceClass::Phone), true);
        call.body = format!(r#"{{"method":"{name}","params":{{}}}}"#).into_bytes();
        fwd.on_call(peer, call).await;
        assert_eq!(
            error_code(&recv_frame(&mut rx, "default dispatch refusal").await),
            "fed_not_exposed"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(dir).ok();
    }
}

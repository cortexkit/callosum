use std::{sync::Arc, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use fed_core::{
    approval_key::{OwnAppFrame, OwnAppRefusal},
    identity::PublicKey,
};

use super::{Control, RemotePairHub};
use crate::{approval_public_key::KeyKind, blocking::run_blocking, store::FedStore};

pub(super) async fn announce(store: Arc<FedStore>, control: Control) {
    let mut snapshot = loop {
        let reader = Arc::clone(&store);
        let read = tokio::select! { biased;
            () = control.ended.cancelled() => return,
            read = run_blocking("read own app key", move || reader.own_app_key_announcements()) => read,
        };
        if let Ok(Ok(snapshot)) = read {
            break snapshot;
        }
        tokio::select! {
            () = control.ended.cancelled() => return,
            () = tokio::time::sleep(Duration::from_secs(3)) => {},
        }
    };
    loop {
        // A peer that cannot use the replacement must forget the prior key.
        let present = snapshot
            .current
            .take()
            .filter(|key| control.rsa_approval_key || key.kind() != KeyKind::Rsa2048)
            .map(|key| STANDARD.encode(key.as_bytes()));
        if !control
            .send_header(OwnAppFrame::Key(present).header().to_string().into_bytes())
            .await
        {
            break;
        }
        tokio::select! {
            () = control.ended.cancelled() => return,
            result = snapshot.changes.recv() => match result {
                Ok(key) => snapshot.current = key,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    // A missed withdrawal could leave the old key counting.
                    // Forget it before a new session announces the current key.
                    control.send_header(OwnAppFrame::Key(None).header().to_string().into_bytes()).await;
                    break;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            },
        }
    }
    if let Some(rotate) = &control.rotate {
        rotate.request();
    }
}

impl RemotePairHub {
    pub(crate) async fn own_app_key_frame(&self, control: &Control, frame: OwnAppFrame) -> bool {
        if !control.own_app_key
            || control.batch_device.is_some()
            || !self.current_computer(control).await
        {
            return false;
        }
        let OwnAppFrame::Key(key) = frame else {
            return true;
        };
        let mut heard = control.own_app_heard.lock().await;
        heard.clone_from(&key);
        self.keep_own_app_key(control, key).await
    }

    /// The person has just let `computer` add apps. It named its key before that and
    /// doesn't name it again on this session, so take the one that was refused then.
    pub(crate) async fn own_app_key_allowed(&self, computer: PublicKey) {
        let control = self
            .controls
            .lock()
            .ok()
            .and_then(|controls| controls.get(&computer).cloned())
            .filter(|control| control.own_app_key);
        let Some(control) = control else { return };
        let heard = control.own_app_heard.lock().await;
        if heard.is_some() {
            self.keep_own_app_key(&control, heard.clone()).await;
        }
    }

    async fn keep_own_app_key(&self, control: &Control, key: Option<String>) -> bool {
        let key = key
            .as_deref()
            .map(|encoded| super::approval_key::decode_key(encoded).ok_or(OwnAppRefusal::BadKey))
            .transpose();
        if key.as_ref().is_ok_and(|key| {
            key.as_ref()
                .is_some_and(|key| key.kind() == KeyKind::Rsa2048)
        }) && !control.rsa_approval_key
        {
            return false;
        }
        let store = Arc::clone(&self.store);
        let (computer, generation) = (control.key, control.generation);
        let ended = control.ended.clone();
        let handle = control.handle.clone();
        let stored = run_blocking("save own app key", move || {
            store.own_app_key_receive(
                computer,
                generation,
                key.as_ref().map(Option::as_ref).map_err(|why| *why),
                || !ended.is_cancelled() && !handle.is_closed(),
            )
        })
        .await;
        match stored {
            Ok(Ok(Some(outcome))) => {
                let result = OwnAppFrame::Result(outcome);
                control
                    .send_header(result.header().to_string().into_bytes())
                    .await
            }
            Ok(Ok(None)) => false,
            _ => {
                tracing::warn!(target: "runtime", "could not save the computer's own app key");
                false
            }
        }
    }
}

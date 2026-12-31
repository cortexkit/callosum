use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use fed_core::{
    approval_key::{OwnAppFrame, OwnAppOutcome, OwnAppRefusal},
    identity::PublicKey,
};

use super::{Control, RemotePairHub};
use crate::{
    approval_public_key::{ApprovalKey, KeyKind},
    blocking::run_blocking,
    store::FedStore,
};

#[derive(Clone, serde::Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum OwnAppStatus {
    Kept { approval_key_fingerprint: String },
    Refused { approval_key_fingerprint: String },
    None,
}

/// A report for Connected Devices, shared across sessions of one pairing.
#[derive(Default)]
pub(crate) struct OwnAppReport {
    offers: tokio::sync::Mutex<Offers>,
    status: Mutex<Option<OwnAppStatus>>,
}

#[derive(Default)]
struct Offers {
    session: Option<[u8; 32]>,
    fingerprint: Option<String>,
    pending: usize,
}

impl OwnAppReport {
    pub(crate) fn snapshot(&self) -> Option<OwnAppStatus> {
        crate::lock_poison::lock(&self.status).clone()
    }

    #[cfg(test)]
    pub(crate) async fn offer_for_tests(&self, session: [u8; 32], fingerprint: Option<String>) {
        let mut offers = self.offers.lock().await;
        self.offered(&mut offers, session, fingerprint);
    }

    #[cfg(test)]
    pub(crate) async fn answer_for_tests(&self, session: [u8; 32], answer: OwnAppOutcome) {
        let mut offers = self.offers.lock().await;
        self.answered(&mut offers, session, answer);
    }

    fn offered(&self, offers: &mut Offers, session: [u8; 32], fingerprint: Option<String>) {
        if offers.session != Some(session) {
            offers.session = Some(session);
            offers.pending = 0;
        }
        offers.pending += 1;
        offers.fingerprint = fingerprint;
        *crate::lock_poison::lock(&self.status) = None;
    }

    fn answered(&self, offers: &mut Offers, session: [u8; 32], answer: OwnAppOutcome) {
        if offers.session != Some(session) {
            return;
        }
        // Answers are ordered, but a permission grant can also produce an
        // extra answer for the key the other computer last heard.
        offers.pending = offers.pending.saturating_sub(1);
        if offers.pending != 0 {
            return;
        }
        let status = match (answer, offers.fingerprint.clone()) {
            (OwnAppOutcome::Kept, Some(approval_key_fingerprint)) => Some(OwnAppStatus::Kept {
                approval_key_fingerprint,
            }),
            (OwnAppOutcome::Refused(_), Some(approval_key_fingerprint)) => {
                Some(OwnAppStatus::Refused {
                    approval_key_fingerprint,
                })
            }
            (OwnAppOutcome::None, None) => Some(OwnAppStatus::None),
            _ => None,
        };
        *crate::lock_poison::lock(&self.status) = status;
    }
}

async fn send_offer(control: &Control, key: Option<ApprovalKey>) -> bool {
    let report = control.our_app.as_ref();
    // Keep an immediate reply from overtaking the update for its offer.
    let mut offers = match report {
        Some(report) => Some(report.offers.lock().await),
        None => None,
    };
    let frame = OwnAppFrame::Key(key.as_ref().map(|key| STANDARD.encode(key.as_bytes())));
    if !control
        .send_header(frame.header().to_string().into_bytes())
        .await
    {
        return false;
    }
    if let (Some(report), Some(offers)) = (report, offers.as_deref_mut()) {
        report.offered(
            offers,
            control.session,
            key.as_ref().map(ApprovalKey::fingerprint),
        );
    }
    true
}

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
            .filter(|key| control.rsa_approval_key || key.kind() != KeyKind::Rsa2048);
        if !send_offer(&control, present).await {
            break;
        }
        tokio::select! {
            () = control.ended.cancelled() => return,
            result = snapshot.changes.recv() => match result {
                Ok(key) => snapshot.current = key,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    // A missed withdrawal could leave the old key counting.
                    // Forget it before a new session announces the current key.
                    send_offer(&control, None).await;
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
        let key = match frame {
            OwnAppFrame::Key(key) => key,
            OwnAppFrame::Result(answer) => {
                if let Some(report) = &control.our_app {
                    let mut offers = report.offers.lock().await;
                    if !control.ended.is_cancelled() {
                        report.answered(&mut offers, control.session, answer);
                    }
                }
                return true;
            }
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

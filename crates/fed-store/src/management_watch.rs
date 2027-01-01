//! The signals that a commit of the store sends to the watches of this process,
//! and what lives beside them because every path to it goes through the store.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::{broadcast, watch};

pub(crate) struct LocalApprovalChanges(
    pub(crate) Mutex<broadcast::Sender<Option<crate::approval_public_key::ApprovalKey>>>,
);

impl Default for LocalApprovalChanges {
    fn default() -> Self {
        Self(Mutex::new(broadcast::channel(64).0))
    }
}

/// Revisions carry no account data. They only wake readers after a commit.
#[derive(Default)]
pub struct Signals {
    candidates: watch::Sender<u64>,
    pub account_adds: fed_base::account_adds::AccountAdds,
    pub account_online: fed_base::account_online::AccountOnline,
    automatic_shares: watch::Sender<Vec<crate::sharing::AutomaticShareDisplay>>,
    pub approvals: watch::Sender<u64>,
    pub(crate) local_approval_changes: LocalApprovalChanges,
    join_ack_outbox: watch::Sender<u64>,
    hub: watch::Sender<u64>,
    /// This computer began or stopped standing outside the shared permissions.
    shared_permissions: watch::Sender<u64>,
    device_removed: watch::Sender<u64>,
    replacement: watch::Sender<u64>,
    remote_pairing: watch::Sender<u64>,
    /// An introduction between two computers changed in this process.
    introductions: watch::Sender<u64>,
    /// A notice to the person couldn't be posted and waits in the store.
    notices_waiting: watch::Sender<u64>,
    exposure_recovery: tokio::sync::Notify,
    assertion_grace: tokio::sync::Notify,
    durable_roster: watch::Sender<u64>,
    external_revision: Mutex<std::sync::Weak<ExternalRevision>>,
    diagnostics_maintenance: tokio::sync::Notify,
    device_configuration: watch::Sender<u64>,
    /// A QR pairing window changed in this process. Writes from another
    /// process send nothing, so readers keep a slow backstop.
    qr: watch::Sender<u64>,
    qr_proof_checks: crate::qr_pairing::ProofChecks,
    android_proofs: crate::android_proof::AndroidProofs,
}

/// A single, connection-relative SQLite version for all local watch feeds.
pub struct ExternalRevision {
    changed: watch::Receiver<u64>,
    stop: tokio_util::sync::CancellationToken,
    /// The probe's read-only connection to the store file. Dropping the last
    /// owner closes it at once, not when the probe task next wakes, so the
    /// file isn't held open after the store itself has closed (Windows
    /// refuses to delete or replace a file another handle still has open).
    connection: Arc<Mutex<Option<rusqlite::Connection>>>,
}

impl ExternalRevision {
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.changed.clone()
    }
}

impl Drop for ExternalRevision {
    fn drop(&mut self) {
        // Cancel before taking the connection: a probe that takes the lock
        // afterwards sees the cancellation and doesn't reopen it.
        self.stop.cancel();
        crate::lock_poison::lock(&self.connection).take();
    }
}

impl Signals {
    pub(crate) fn external_revision(
        &self,
        path: std::path::PathBuf,
        cadence: Duration,
    ) -> Arc<ExternalRevision> {
        let mut current = crate::lock_poison::lock(&self.external_revision);
        if let Some(probe) = current.upgrade() {
            return probe;
        }
        let (notify, changed) = watch::channel(0u64);
        let stop = tokio_util::sync::CancellationToken::new();
        let connection = Arc::new(Mutex::new(None));
        let keep = Arc::new(ExternalRevision {
            changed,
            stop: stop.clone(),
            connection: Arc::clone(&connection),
        });
        *current = Arc::downgrade(&keep);
        tokio::spawn(async move {
            let mut last = None;
            loop {
                let path = path.clone();
                let connection = Arc::clone(&connection);
                let closed = stop.clone();
                let sample = crate::blocking::run_blocking("external store revision", move || {
                    let mut connection = crate::lock_poison::lock(&connection);
                    if closed.is_cancelled() {
                        return Err(rusqlite::Error::InvalidQuery);
                    }
                    if connection.is_none() {
                        *connection = Some(rusqlite::Connection::open_with_flags(
                            path,
                            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                        )?);
                    }
                    connection
                        .as_ref()
                        .expect("revision connection opened")
                        .query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0))
                })
                .await
                .ok()
                .and_then(Result::ok);
                // A failed observation is not evidence that the store stayed unchanged.
                if sample.is_none() || sample != last {
                    notify.send_modify(|rev| *rev = rev.wrapping_add(1));
                }
                last = sample;
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(cadence) => {},
                }
            }
        });
        keep
    }
}

impl Signals {
    pub(crate) fn hub_changed(&self) {
        self.hub
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub fn subscribe_hub(&self) -> watch::Receiver<u64> {
        self.hub.subscribe()
    }

    pub(crate) fn shared_permissions_changed(&self) {
        self.shared_permissions
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub fn subscribe_shared_permissions(&self) -> watch::Receiver<u64> {
        self.shared_permissions.subscribe()
    }

    pub fn pairing_changed(&self) {
        self.candidates
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub fn set_automatic_shares(&self, shares: Vec<crate::sharing::AutomaticShareDisplay>) {
        if self.automatic_shares.send_if_modified(|current| {
            if *current == shares {
                return false;
            }
            *current = shares;
            true
        }) {
            self.pairing_changed();
        }
    }

    pub fn automatic_shares(&self) -> Vec<crate::sharing::AutomaticShareDisplay> {
        self.automatic_shares.borrow().clone()
    }

    pub fn subscribe_pairing(&self) -> watch::Receiver<u64> {
        self.candidates.subscribe()
    }
    pub(crate) fn remote_pairing_changed(&self) {
        self.pairing_changed();
        self.diagnostics_changed();
        self.remote_pairing
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub fn subscribe_remote_pairing(&self) -> watch::Receiver<u64> {
        self.remote_pairing.subscribe()
    }

    pub fn introductions_changed(&self) {
        self.diagnostics_changed();
        self.introductions
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub fn subscribe_introductions(&self) -> watch::Receiver<u64> {
        self.introductions.subscribe()
    }

    pub fn notice_waits(&self) {
        self.notices_waiting
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub fn subscribe_waiting_notices(&self) -> watch::Receiver<u64> {
        self.notices_waiting.subscribe()
    }

    pub fn request_exposure_recovery(&self) {
        self.exposure_recovery.notify_one();
    }

    pub async fn exposure_recovery_requested(&self) {
        self.exposure_recovery.notified().await;
    }

    pub fn reschedule_assertion_grace(&self) {
        self.assertion_grace.notify_one();
    }

    pub async fn assertion_grace_changed(&self) {
        self.assertion_grace.notified().await;
    }

    pub fn durable_roster_changed(&self) {
        self.durable_roster
            .send_modify(|rev| *rev = rev.wrapping_add(1));
    }

    pub fn subscribe_durable_roster(&self) -> watch::Receiver<u64> {
        self.durable_roster.subscribe()
    }

    pub fn vault_hold_revision(&self) -> (u64, u64) {
        (*self.remote_pairing.borrow(), *self.durable_roster.borrow())
    }
    /// A registry write committed. `pairing_changed` is false when it changed
    /// only timestamps or addresses, which no watch shows.
    pub(crate) fn registry_changed(&self, cards_changed: bool, pairing_changed: bool) {
        if pairing_changed {
            self.pairing_changed();
        }
        if cards_changed {
            self.approvals_changed();
        }
    }
    pub(crate) fn has_pairing_listener(&self) -> bool {
        self.candidates.receiver_count() != 0
    }
    pub fn approvals_changed(&self) {
        self.approvals
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }
    pub(crate) fn has_approvals_listener(&self) -> bool {
        self.approvals.receiver_count() != 0
    }
    pub fn join_ack_outbox_changed(&self) {
        self.join_ack_outbox
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }
    pub fn join_ack_outbox_changes(&self) -> watch::Receiver<u64> {
        self.join_ack_outbox.subscribe()
    }
    pub fn device_removed_changed(&self) {
        self.device_removed
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }
    pub fn device_removed_changes(&self) -> watch::Receiver<u64> {
        self.device_removed.subscribe()
    }

    pub(crate) fn replacement_changed(&self) {
        self.replacement
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub fn subscribe_replacement(&self) -> watch::Receiver<u64> {
        self.replacement.subscribe()
    }

    pub fn notify_device_configuration(&self) {
        self.device_configuration
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub fn device_configuration_changes(&self) -> watch::Receiver<u64> {
        self.device_configuration.subscribe()
    }

    pub fn qr_proof_checks(&self) -> &crate::qr_pairing::ProofChecks {
        &self.qr_proof_checks
    }

    pub fn android_proofs(&self) -> &crate::android_proof::AndroidProofs {
        &self.android_proofs
    }

    pub fn qr_changed(&self) {
        self.diagnostics_changed();
        self.qr
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub(crate) fn diagnostics_changed(&self) {
        self.diagnostics_maintenance.notify_one();
    }

    pub async fn diagnostics_maintenance_requested(&self) {
        self.diagnostics_maintenance.notified().await;
    }

    pub fn subscribe_qr(&self) -> watch::Receiver<u64> {
        self.qr.subscribe()
    }
}

//! QR pairing (fed-wire §3.6) over a relay pipe that the phone opened. It
//! shares the limits for relay pipes in their handshake with remote pairing,
//! because one unpaired device needs only one pipe, whatever it is for.
use super::*;
use fed_core::{identity::DeviceKeypair, transport::NoiseSession};
use tokio::io::{AsyncRead, AsyncWrite};

/// How long a relay pipe may wait for message 1 while its device may use a QR
/// code. The phone does one handshake at a time over all its ways, so a pipe that
/// is ready can wait for a direct address that never answers, which takes the
/// phone the whole handshake timeout.
const FIRST_MESSAGE_LIMIT: Duration = Duration::from_secs(25);

/// One relay pipe in its handshake: the only one of its device, and one of a
/// small number in total.
pub(crate) struct RelaySlot<'a> {
    hub: &'a RemotePairHub,
    device: PublicKey,
    _permit: tokio::sync::SemaphorePermit<'a>,
}

impl Drop for RelaySlot<'_> {
    fn drop(&mut self) {
        if let Ok(mut openers) = self.hub.relay_openers.lock() {
            openers.remove(&self.device);
        }
    }
}

impl RemotePairHub {
    pub(crate) fn relay_slot(&self, device: PublicKey) -> Option<RelaySlot<'_>> {
        let permit = self.relay_half_open.try_acquire().ok()?;
        self.relay_openers
            .lock()
            .is_ok_and(|mut openers| openers.insert(device))
            .then(|| RelaySlot {
                hub: self,
                device,
                _permit: permit,
            })
    }

    /// Whether a QR window is open now that `device` may claim over a relay
    /// pipe; see [`crate::qr_pairing::admits_relay_device`] for `paired`.
    pub(crate) async fn qr_window_admits(&self, device: PublicKey, paired: bool) -> bool {
        let store = Arc::clone(&self.store);
        matches!(
            run_blocking("QR pairing relay admission", move || {
                store.qr_trial_window(crate::qr_pairing::now_ms())
            })
            .await,
            Ok(Ok(Some(window)))
                if crate::qr_pairing::admits_relay_device(&window, device, paired)
        )
    }

    /// By when message 1 of a pipe that is ready must be there: `ordinary`, or
    /// later while `device` may use the QR code that this computer shows.
    pub(crate) async fn first_message_deadline(
        &self,
        device: PublicKey,
        paired: bool,
        ordinary: Instant,
    ) -> Instant {
        if self.qr_window_admits(device, paired).await {
            ordinary.max(Instant::now() + FIRST_MESSAGE_LIMIT)
        } else {
            ordinary
        }
    }

    /// Try message 1 of the pipe that `device` opened as a QR pairing. `None`
    /// means refused, with nothing sent.
    pub(crate) async fn try_qr_accept<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        message1: &[u8; 96],
        local: &Arc<DeviceKeypair>,
        device: PublicKey,
        paired: bool,
    ) -> Option<(NoiseSession, crate::qr_pairing::Pending)> {
        use crate::qr_pairing::{accept_over_relay, record_failed_trial, AcceptError};
        if !self.qr_window_admits(device, paired).await {
            return None;
        }
        let accepted = accept_over_relay(
            stream,
            message1,
            local,
            Arc::clone(&self.store),
            device,
            paired,
            &self.qr_trials,
        )
        .await;
        match accepted {
            Ok(accepted) => Some(accepted),
            Err(AcceptError::Refused { counter }) => {
                record_failed_trial(Arc::clone(&self.store), counter);
                None
            }
            Err(AcceptError::Unknown(_)) => None,
            Err(AcceptError::Other(error)) => {
                tracing::debug!(target: "runtime", peer_id = %device.fingerprint(), %error,
                    "a QR pairing over the relay failed before its words");
                None
            }
        }
    }

    /// Keep a claimed pairing until the person has answered. Not tracked by
    /// the hub, as for a direct connection: the answer can take two minutes, and
    /// a shutdown must not wait for it.
    pub(crate) fn spawn_qr_quarantine<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        stream: S,
        noise: NoiseSession,
        pending: crate::qr_pairing::Pending,
    ) {
        tokio::spawn(crate::qr_pairing::quarantine(
            stream,
            noise,
            pending,
            Arc::clone(&self.store),
            Arc::clone(&self.grant_publisher),
        ));
    }
}

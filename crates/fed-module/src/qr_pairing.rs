//! Listener-only QR admission and quarantine. No pairing socket is handed to a
//! hello exchange or session driver until a later, ordinary pinned dial.
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use fed_core::{
    identity::{DeviceKeypair, PublicKey},
    pairing::{
        confirmation_words, pairing_trial, plain_ik_trial, typed_words_audit_hash, PlainIkTrial,
    },
    transport::{read_handshake_record, NoiseSession},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    time::Instant,
};

use crate::store::{FedStore, QrWindow, QR_FAILED_TRIAL_CAP, QR_PENDING_MS};

#[derive(Default)]
pub(crate) struct TrialLimits {
    failures: Mutex<FailedTrials>,
    #[cfg(test)]
    pub before_claim: Option<Arc<tokio::sync::Barrier>>,
}

#[derive(Default)]
struct FailedTrials {
    sources: HashMap<IpAddr, (Instant, u32)>,
    global: Option<(Instant, u32)>,
    window: Option<(i64, i64)>,
}

impl TrialLimits {
    fn reserve_window_trial(&self, row: &QrWindow) -> Option<i64> {
        let mut limits = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        if limits.window.as_ref().is_none_or(|(id, _)| *id < row.id) {
            limits.window = Some((row.id, row.failed_trials));
        }
        let (id, used) = limits.window.as_mut().expect("window budget initialized");
        if *id != row.id {
            return None;
        }
        *used = (*used).max(row.failed_trials);
        if *used >= QR_FAILED_TRIAL_CAP {
            return None;
        }
        // Reserve before doing cryptographic work, including concurrent trials.
        // The successful trial consumes the window, so no slot needs returning.
        let previous = *used;
        *used += 1;
        Some(previous)
    }
    #[cfg(test)]
    pub(crate) fn with_barrier(barrier: Arc<tokio::sync::Barrier>) -> Self {
        Self {
            before_claim: Some(barrier),
            ..Self::default()
        }
    }
    fn allowed(&self, source: IpAddr, failed: bool) -> bool {
        let now = Instant::now();
        let mut limits = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        limits
            .sources
            .retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(60));
        let global = limits.global.get_or_insert((now, 0));
        if now.duration_since(global.0) >= Duration::from_secs(60) {
            *global = (now, 0);
        }
        let global_ok = global.1 < 256;
        if failed {
            global.1 = global.1.saturating_add(1);
        }
        if !limits.sources.contains_key(&source) && limits.sources.len() >= 4096 {
            return false;
        }
        let entry = limits.sources.entry(source).or_insert((now, 0));
        let allowed = global_ok && entry.1 < 6;
        if failed {
            entry.1 = entry.1.saturating_add(1);
        }
        allowed
    }
}

pub(crate) struct Accepted {
    pub noise: NoiseSession,
    pub pending: Option<Pending>,
}

pub(crate) struct Pending {
    pub id: i64,
    pub deadline: Instant,
}

#[derive(Debug)]
pub(crate) enum AcceptError {
    Unknown(PublicKey),
    Other(String),
    Refused { counter: Option<(i64, i64)> },
}
impl From<String> for AcceptError {
    fn from(value: String) -> Self {
        Self::Other(value)
    }
}
impl From<&str> for AcceptError {
    fn from(value: &str) -> Self {
        Self::Other(value.into())
    }
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, cortexkit_store::StoreError> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

pub(crate) async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    local: &DeviceKeypair,
    pins: &[PublicKey],
    store: Arc<FedStore>,
    source: std::net::SocketAddr,
    limits: &TrialLimits,
) -> Result<Accepted, AcceptError> {
    let message1 = read_handshake_record::<96>(stream)
        .await
        .map_err(|e| e.to_string())?;
    match plain_ik_trial(&message1, local, pins).map_err(|e| e.to_string())? {
        PlainIkTrial::Pinned(handshake) => {
            let noise = handshake
                .finish()
                .map_err(|e| e.to_string())?
                .send_message2(stream)
                .await
                .map_err(|e| e.to_string())?;
            return Ok(Accepted {
                noise,
                pending: None,
            });
        }
        PlainIkTrial::Unknown(key) => return Err(AcceptError::Unknown(key)),
        PlainIkTrial::Failed => {}
    }
    let lookup = store.clone();
    let window = blocking(move || lookup.qr_trial_window(now_ms())).await?;
    let allowed = limits.allowed(source.ip(), false);
    let previous_trials = window
        .as_ref()
        .filter(|_| allowed)
        .and_then(|row| limits.reserve_window_trial(row));
    let usable = previous_trials.is_some();
    let psk = window.as_ref().filter(|_| usable).map(|row| &row.psk);
    match pairing_trial(&message1, local, psk).map_err(|e| e.to_string())? {
        Some(handshake) => {
            #[cfg(test)]
            if let Some(barrier) = &limits.before_claim {
                barrier.wait().await;
            }
            let id = window.as_ref().ok_or("missing pairing window")?.id;
            // The monotonic deadline starts no later than the durable claim;
            // neither disk latency nor inbound traffic can extend it.
            let deadline = Instant::now() + Duration::from_millis(QR_PENDING_MS);
            let peer = handshake.initiator_static;
            let failed_trials = previous_trials.ok_or("missing trial reservation")?;
            let claim = store.clone();
            let outcome = blocking(move || {
                claim.qr_claim_with_failed_trials(
                    id,
                    peer,
                    &source.to_string(),
                    now_ms(),
                    failed_trials,
                )
            })
            .await?;
            if !outcome.claimed {
                if outcome.foreign_attempt_recorded {
                    tracing::warn!(target: "runtime",
                        "QR pairing window {id}: refused a device that isn't on this account (fp {}) from {}; the window stays open",
                        &peer.fingerprint()[..8],
                        source.ip(),
                    );
                }
                limits.allowed(source.ip(), true);
                return Err("pairing claim refused".into());
            }
            // The name comes from the account's device list; filter it like any
            // displayed name so a control character or newline in it can't
            // forge a log line.
            let device_name = fed_core::pairing::display_safe(
                outcome.device_name.as_deref().unwrap_or("Unnamed device"),
            );
            tracing::info!(target: "runtime",
                "QR pairing window {id} claimed by {device_name} (fp {}) from {source}; waiting up to 120 s for the operator to type the words",
                &peer.fingerprint()[..8],
            );
            let completed = handshake.finish().map_err(|e| e.to_string())?;
            let digest =
                typed_words_audit_hash(&confirmation_words(&completed.handshake_hash).join(" "));
            let pending_store = store.clone();
            if !blocking(move || pending_store.qr_pending(id, &digest)).await? {
                return Err("pairing window replaced".into());
            }
            let noise = completed
                .send_message2(stream)
                .await
                .map_err(|e| e.to_string())?;
            Ok(Accepted {
                noise,
                pending: Some(Pending { id, deadline }),
            })
        }
        None => {
            limits.allowed(source.ip(), true);
            // Persist only reserved trials: once the window budget is exhausted,
            // further dummy trials must not queue unbounded background writes.
            Err(AcceptError::Refused {
                counter: window
                    .and_then(|row| previous_trials.map(|previous| (row.id, previous + 1))),
            })
        }
    }
}

pub(crate) async fn quarantine<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    mut noise: NoiseSession,
    pending: Pending,
    store: Arc<FedStore>,
) {
    use fed_core::session::{send_pairing_result_bounded, PairingResult};
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut discard = [0; 4096];
    let mut eof = false;
    let result = loop {
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(pending.deadline) => {
                let expiry = store.clone();
                break match tokio::time::timeout(Duration::from_secs(1), blocking(move || expiry.qr_expire_session(pending.id, now_ms()))).await {
                    Ok(Ok(Some(row))) if row.state == "granted" => PairingResult::Granted,
                    Ok(Ok(Some(row))) if row.state == "declined" => PairingResult::Declined,
                    _ => PairingResult::Expired,
                };
            }
            _ = tick.tick() => {
                let lookup = store.clone();
                // A store lock must not suspend the deadline arm. The blocking
                // work may finish later, but cannot keep the socket pending.
                match tokio::time::timeout_at(pending.deadline, blocking(move || lookup.qr_session_window(pending.id, now_ms()))).await {
                    Ok(Ok(Some(row))) if row.state == "granted" => break PairingResult::Granted,
                    Ok(Ok(Some(row))) if row.state == "declined" => break PairingResult::Declined,
                    Ok(Ok(Some(row))) if row.state == "expired" => break PairingResult::Expired,
                    Ok(Ok(None)) => break PairingResult::Expired,
                    Ok(Ok(Some(_))) | Ok(Err(_)) | Err(_) => {},
                }
            }
            read = stream.read(&mut discard), if !eof => {
                // A fixed-size raw drain deliberately has no parser or dispatch
                // handle. Even a valid phone frame cannot reach an operation.
                match read { Ok(0) | Err(_) => eof = true, Ok(_) => {} }
            }
        }
    };
    let outcome = match &result {
        PairingResult::Granted => "granted",
        PairingResult::Declined => "declined",
        PairingResult::Expired => "expired",
    };
    match send_pairing_result_bounded(&mut stream, &mut noise, result).await {
        Ok(()) => tracing::info!(target: "runtime",
            "QR pairing window {} ended: {outcome}; result sent to the phone",
            pending.id,
        ),
        Err(error) => tracing::warn!(target: "runtime",
            "QR pairing window {} ended: {outcome}; result frame not delivered: {error}",
            pending.id,
        ),
    }
}

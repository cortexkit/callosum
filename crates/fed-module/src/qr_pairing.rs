//! Listener-only QR admission and quarantine. No pairing socket is handed to a
//! hello exchange or session driver until a later, ordinary pinned dial.
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use fed_core::{
    app_attest::{
        pairing_client_data_hash, verify_attestation, AttestError, AttestedKey, Environment, RootCa,
    },
    identity::{DeviceKeypair, PublicKey},
    pairing::{
        confirmation_words, pairing_trial, plain_ik_trial, typed_words_audit_hash,
        PairingAttestation, PendingFrames, PlainIkTrial, ProofChallenge, ReceivedProof,
    },
    transport::{read_handshake_record, NoiseSession, RecordReader},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};

use crate::store::{FedStore, QrWindow, QR_FAILED_TRIAL_CAP, QR_PENDING_MS};
pub(crate) use fed_core::time::now_ms;

/// How often a QR window's readers look again without a signal: writes from
/// another process (a CLI command) send none.
pub(crate) const QR_BACKSTOP: Duration = Duration::from_secs(2);

/// Wait for the next sign that a QR window may have changed: a write in this
/// process (`changes`), the Unix time `deadline_ms` at which the clock alone
/// ends it, or [`QR_BACKSTOP`].
pub(crate) async fn qr_window_wake(
    changes: &mut tokio::sync::watch::Receiver<u64>,
    deadline_ms: Option<u64>,
) {
    // A little past the deadline, so the read that follows finds it due.
    let until_deadline = deadline_ms.map(|deadline| {
        Duration::from_millis(deadline.saturating_sub(now_ms()).saturating_add(10))
    });
    tokio::select! {
        changed = changes.changed() => {
            if changed.is_err() {
                tokio::time::sleep(QR_BACKSTOP).await;
            }
        }
        () = tokio::time::sleep(QR_BACKSTOP) => {}
        () = async {
            match until_deadline {
                Some(wait) => tokio::time::sleep(wait).await,
                None => std::future::pending().await,
            }
        } => {}
    }
}

/// Release-build proofs still being verified, by window id. A QR session
/// that has sent message 2 but whose words aren't confirmed yet may send one
/// proof; it is checked in the background. A confirmation waits for a window's check
/// before it reads the window, so a valid proof that is still being verified
/// is not taken for no proof. A window with no received proof has no entry,
/// and its confirmation never waits.
#[derive(Default)]
pub(crate) struct ProofChecks {
    checks: Mutex<HashMap<i64, (tokio::sync::watch::Receiver<()>, Instant)>>,
    /// How many confirmations have started waiting on a check, so a test can
    /// release verification only once a confirmation is waiting for it.
    #[cfg(test)]
    waiting: tokio::sync::watch::Sender<u64>,
}

/// A proof check in progress. Dropping it ends the check, wherever the
/// verification finished: on the blocking pool, after its store write.
pub(crate) struct ProofCheck {
    store: Arc<FedStore>,
    id: i64,
    done: tokio::sync::watch::Sender<()>,
}

impl ProofChecks {
    /// Register a received proof for window `id`, checked by `deadline` at
    /// the latest (the window's own deadline). A newer proof replaces the
    /// entry of an older one.
    pub(crate) fn begin(store: &Arc<FedStore>, id: i64, deadline: Instant) -> ProofCheck {
        let (done, receiver) = tokio::sync::watch::channel(());
        store
            .management_signals
            .qr_proof_checks()
            .checks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(id, (receiver, deadline));
        ProofCheck {
            store: Arc::clone(store),
            id,
            done,
        }
    }

    /// Wait until no proof for window `id` is being verified, or until that
    /// check's deadline.
    pub(crate) async fn settled(&self, id: i64) {
        let check = self
            .checks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&id)
            .cloned();
        let Some((mut done, deadline)) = check else {
            return;
        };
        #[cfg(test)]
        self.waiting.send_modify(|count| *count += 1);
        // No value is ever sent: `changed` returns when the check's sender
        // is dropped.
        let _ = tokio::time::timeout_at(deadline, done.changed()).await;
    }

    #[cfg(test)]
    pub(crate) fn waiting(&self) -> tokio::sync::watch::Receiver<u64> {
        self.waiting.subscribe()
    }
}

impl Drop for ProofCheck {
    fn drop(&mut self) {
        let mut checks = self
            .store
            .management_signals
            .qr_proof_checks()
            .checks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Leave a newer check for the same window in place.
        if checks
            .get(&self.id)
            .is_some_and(|(receiver, _)| receiver.same_channel(&self.done.subscribe()))
        {
            checks.remove(&self.id);
        }
    }
}

#[derive(Default)]
pub(crate) struct TrialLimits {
    failures: Mutex<FailedTrials>,
    #[cfg(test)]
    pub before_claim: Option<Arc<tokio::sync::Barrier>>,
    #[cfg(test)]
    trial_work: Mutex<Option<Vec<TrialWork>>>,
}

/// Expensive admission work, excluding allocation-free limiter bookkeeping.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrialWork {
    PlainIkTrial,
    WindowRead,
    PairingTrial { dummy_psk: bool },
}

/// How long a failed-trial count lives. A source's count starts at its first
/// failure; the process-wide count starts at the first check after the
/// previous period ended.
const FAILED_TRIAL_PERIOD: Duration = Duration::from_secs(60);
/// Failed trials one source may make in a period before its trials are tried
/// only with the dummy PSK.
const SOURCE_FAILED_TRIALS: u32 = 6;
/// Failed trials from all sources together in a period.
const GLOBAL_FAILED_TRIALS: u32 = 256;
/// Sources with a failed trial in the current period that are tracked at once.
const TRACKED_TRIAL_SOURCES: usize = 4096;

struct FailedTrials {
    sources: HashMap<IpAddr, (Instant, u32)>,
    global: Option<(Instant, u32)>,
    window: Option<(i64, i64)>,
}

impl Default for FailedTrials {
    fn default() -> Self {
        Self {
            // Allocate up front so a first failure never grows the table.
            // Inserting a bucket instead of incrementing one is intentional:
            // that allocation-free bookkeeping is negligible beside the
            // dummy-PSK Noise trial, not a network-observable work difference.
            sources: HashMap::with_capacity(TRACKED_TRIAL_SOURCES),
            global: None,
            window: None,
        }
    }
}

impl TrialLimits {
    #[cfg(test)]
    pub(crate) fn with_work_trace() -> Self {
        Self {
            trial_work: Mutex::new(Some(Vec::new())),
            ..Self::default()
        }
    }

    #[cfg(test)]
    fn record_work(&self, work: TrialWork) {
        if let Some(trace) = self.trial_work.lock().unwrap().as_mut() {
            trace.push(work);
        }
    }

    #[cfg(test)]
    pub(crate) fn take_work_trace(&self) -> Vec<TrialWork> {
        std::mem::take(self.trial_work.lock().unwrap().as_mut().unwrap())
    }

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

    /// Hand back a trial [`Self::reserve_window_trial`] reserved for window
    /// `id`, for a message that turned out not to be a QR attempt. A newer
    /// window has its own budget, and the stored count still floors the
    /// next reservation.
    fn release_window_trial(&self, id: i64) {
        let mut limits = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((window, used)) = limits.window.as_mut() {
            if *window == id {
                *used = used.saturating_sub(1);
            }
        }
    }

    /// The trials reserved against window `id` in this process, for tests.
    #[cfg(test)]
    pub(crate) fn window_trials_for_test(&self, id: i64) -> Option<i64> {
        let limits = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        limits
            .window
            .filter(|(window, _)| *window == id)
            .map(|(_, used)| used)
    }
    /// The limiter check a message 1 from `source` makes, recording a
    /// failed trial when `failed`.
    #[cfg(test)]
    pub(crate) fn allowed_for_test(&self, source: IpAddr, failed: bool) -> bool {
        self.allowed(source, failed)
    }

    #[cfg(test)]
    pub(crate) fn with_barrier(barrier: Arc<tokio::sync::Barrier>) -> Self {
        Self {
            before_claim: Some(barrier),
            ..Self::default()
        }
    }
    /// Whether a trial from `source` may use the open window's PSK, and, when
    /// `failed`, record that a trial from it failed. Sources are keyed as the
    /// listener keys them, so an IPv6 host can't get a fresh count by
    /// rotating addresses inside its /64. Only a failure creates a source's
    /// entry: the check made before every trial records nothing.
    fn allowed(&self, source: IpAddr, failed: bool) -> bool {
        let source = crate::listener_rate::source_key(source);
        let now = Instant::now();
        let mut limits = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        limits
            .sources
            .retain(|_, (start, _)| now.duration_since(*start) < FAILED_TRIAL_PERIOD);
        let global = limits.global.get_or_insert((now, 0));
        if now.duration_since(global.0) >= FAILED_TRIAL_PERIOD {
            *global = (now, 0);
        }
        let global_ok = global.1 < GLOBAL_FAILED_TRIALS;
        if failed {
            global.1 = global.1.saturating_add(1);
        }
        if !limits.sources.contains_key(&source) && limits.sources.len() >= TRACKED_TRIAL_SOURCES {
            return false;
        }
        if !failed {
            let failures = limits.sources.get(&source).map_or(0, |(_, count)| *count);
            return global_ok && failures < SOURCE_FAILED_TRIALS;
        }
        let entry = limits.sources.entry(source).or_insert((now, 0));
        let allowed = global_ok && entry.1 < SOURCE_FAILED_TRIALS;
        entry.1 = entry.1.saturating_add(1);
        allowed
    }
}

pub(crate) struct Accepted {
    pub noise: NoiseSession,
    pub pending: Option<Pending>,
    /// A computer pairing session (fed-wire §3.8) holding its window.
    pub cpair: Option<crate::cpair_runtime::CpairAccepted>,
    pub remote_pairing: Option<crate::remote_pair_runtime::Accepted>,
}

pub(crate) struct Pending {
    pub id: i64,
    pub deadline: Instant,
    pub handshake_hash: [u8; 32],
    /// This computer's own key, to compare with the phone's.
    pub own: PublicKey,
}

/// Warn when a phone or app that was just paired as part of `way` has a key
/// that sorts above this computer's. Only the lower key opens a relay, and a
/// device that only dials can't accept one, so it is out of reach away from
/// home. Its key generator missed the rule for apps (rdv-wire §6.5.2).
pub(crate) fn warn_of_higher_key(way: &str, peer: PublicKey, own: PublicKey) {
    if !fed_core::rdv::lower_pubkey_initiates(peer, own) {
        tracing::warn!(target: "runtime", pairing = way, peer_id = %peer.fingerprint(),
            "the key of a paired device is higher than this computer's, so it can never use the relay; its app must generate a low key");
    }
}

/// The App ID whose `rpIdHash` every App Attest attestation and assertion
/// from the Alfonso phone app must carry (fed-wire §3.6, §3.6.1).
pub(crate) const ALFONSO_APP_ID: &str = "5R5846NBPW.io.cortexkit.alfonso";

pub(crate) fn verify_pairing_attestation_with(
    h: &[u8; 32],
    frame: &PairingAttestation,
    class: &str,
    verify: impl FnOnce(&[u8], &[u8; 32], &[u8; 32], &str) -> Result<AttestedKey, AttestError>,
) -> Result<Option<AttestedKey>, AttestError> {
    let key = verify(
        &frame.attestation,
        &frame.key_id,
        &pairing_client_data_hash(h),
        ALFONSO_APP_ID,
    )?;
    if key.environment != Environment::Production {
        return Err(AttestError::Aaguid);
    }
    Ok((class == "phone").then_some(key))
}

fn verify_pairing_attestation(
    h: &[u8; 32],
    frame: &PairingAttestation,
    class: &str,
) -> Result<Option<AttestedKey>, AttestError> {
    verify_pairing_attestation_with(h, frame, class, |attestation, key_id, hash, app_id| {
        verify_attestation(attestation, key_id, hash, app_id, &RootCa::apple()?)
    })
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

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, cortexkit_store::StoreError> + Send + 'static,
) -> Result<T, String> {
    crate::blocking::run_blocking("QR session store", work)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

fn retire_disconnected(
    store: Arc<FedStore>,
    id: i64,
) -> crate::blocking::BlockingTask<Option<QrWindow>> {
    crate::blocking::start_blocking("retire disconnected QR attempt", move || {
        match store.qr_expire_session(id, now_ms()) {
            Ok(row) => row,
            Err(error) => {
                tracing::warn!(target: "runtime", window_id = id, %error,
                    "could not retire a disconnected QR pairing window");
                None
            }
        }
    })
}

/// A claim belongs to the handshake until message 2 has been written. The
/// listener's timeout can drop that future even while the store is claiming.
struct HandshakeClaim {
    store: Arc<FedStore>,
    id: i64,
    armed: bool,
}

impl Drop for HandshakeClaim {
    fn drop(&mut self) {
        if self.armed {
            drop(retire_disconnected(self.store.clone(), self.id));
        }
    }
}

#[cfg(test)]
pub(crate) async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    local: &DeviceKeypair,
    pins: &[PublicKey],
    store: Arc<FedStore>,
    source: std::net::SocketAddr,
    limits: &TrialLimits,
) -> Result<Accepted, AcceptError> {
    accept_with_computer_pairing(
        stream,
        &Arc::new(local.clone()),
        pins,
        store,
        source,
        limits,
        None,
        None,
    )
    .await
}

/// [`accept`], with the computer pairing trial (fed-wire §3.8) after both
/// §3.6 trials refuse: a message 1 neither of them takes is tried once more
/// under the computer pairing prologue, whether or not a window is open.
/// `cpair` carries the hub and the instant the connection was accepted,
/// which starts the hold's 10 s deadline.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn accept_with_computer_pairing<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    local: &Arc<DeviceKeypair>,
    pins: &[PublicKey],
    store: Arc<FedStore>,
    source: std::net::SocketAddr,
    limits: &TrialLimits,
    cpair: Option<(&crate::cpair_runtime::CpairHub, Instant)>,
    remote_pairing: Option<(&Arc<crate::remote_pair_runtime::RemotePairHub>, Instant)>,
) -> Result<Accepted, AcceptError> {
    let message1 = read_handshake_record::<96>(stream)
        .await
        .map_err(|e| e.to_string())?;
    #[cfg(test)]
    limits.record_work(TrialWork::PlainIkTrial);
    match plain_ik_trial(&message1, local.clone(), pins).map_err(|e| e.to_string())? {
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
                cpair: None,
                remote_pairing: None,
            });
        }
        PlainIkTrial::Unknown(key) => return Err(AcceptError::Unknown(key)),
        PlainIkTrial::Failed => {}
    }
    let lookup = store.clone();
    #[cfg(test)]
    limits.record_work(TrialWork::WindowRead);
    let window = blocking(move || lookup.qr_trial_window(now_ms())).await?;
    let allowed = limits.allowed(source.ip(), false);
    let previous_trials = window
        .as_ref()
        .filter(|_| allowed)
        .and_then(|row| limits.reserve_window_trial(row));
    let usable = previous_trials.is_some();
    let psk = window.as_ref().filter(|_| usable).map(|row| &row.psk);
    #[cfg(test)]
    limits.record_work(TrialWork::PairingTrial {
        dummy_psk: psk.is_none(),
    });
    match pairing_trial(&message1, local.clone(), psk).map_err(|e| e.to_string())? {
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
            let (outcome, guard) = blocking(move || {
                let outcome = claim.qr_claim_with_failed_trials(
                    id,
                    peer,
                    &source.to_string(),
                    now_ms(),
                    failed_trials,
                )?;
                let guard = outcome.claimed.then(|| HandshakeClaim {
                    store: claim,
                    id,
                    armed: true,
                });
                Ok((outcome, guard))
            })
            .await?;
            let Some(mut guard) = guard else {
                if outcome.foreign_attempt_recorded {
                    tracing::warn!(target: "runtime", window_id = id, peer_id = %peer.fingerprint(),
                        address = %source.ip(),
                        "refused a QR pairing with a device that isn't on this account; the window stays open");
                }
                limits.allowed(source.ip(), true);
                return Err("pairing claim refused".into());
            };
            // The name comes from the account's device list; filter it like any
            // displayed name so a control character or newline in it can't
            // forge a log line.
            let device_name = fed_core::pairing::display_safe(
                outcome
                    .device_name
                    .as_deref()
                    .unwrap_or("(no name from the registry)"),
            );
            tracing::info!(target: "runtime", window_id = id, peer_id = %peer.fingerprint(),
                name = %device_name, address = %source,
                "a device claimed a QR pairing window; waiting up to 120 s for the operator to type the words");
            let completed = handshake.finish().map_err(|e| e.to_string())?;
            let handshake_hash = completed.handshake_hash;
            let digest =
                typed_words_audit_hash(&confirmation_words(&completed.handshake_hash).join(" "));
            let pending_store = store.clone();
            if !blocking(move || pending_store.qr_pending(id, &digest)).await? {
                return Err("pairing window replaced".into());
            }
            let noise = match completed.send_message2(stream).await {
                Ok(noise) => noise,
                Err(error) => {
                    let retirement = retire_disconnected(store, id);
                    guard.armed = false;
                    let _ = retirement.await;
                    return Err(error.to_string().into());
                }
            };
            guard.armed = false;
            Ok(Accepted {
                noise,
                pending: Some(Pending {
                    id,
                    deadline,
                    handshake_hash,
                    own: local.public(),
                }),
                cpair: None,
                remote_pairing: None,
            })
        }
        None => {
            // A message that computer or remote pairing takes, or that an
            // account computer sent before its window was open, was never a
            // guess at the QR secret: hand its QR trial back.
            let release_trial = || {
                if let (Some(row), Some(_)) = (window.as_ref(), previous_trials) {
                    limits.release_window_trial(row.id);
                }
            };
            let mut account_device = false;
            if let Some((hub, accepted_at)) = cpair {
                // The limiters gate computer pairing too: a limited source
                // runs the same trial and gets the same zero bytes.
                match crate::cpair_runtime::try_accept_trial(
                    stream,
                    &message1,
                    local,
                    hub,
                    accepted_at,
                    allowed,
                )
                .await
                {
                    crate::cpair_runtime::CpairTrial::Accepted(accepted) => {
                        let (noise, accepted) = *accepted;
                        release_trial();
                        return Ok(Accepted {
                            noise,
                            pending: None,
                            cpair: Some(accepted),
                            remote_pairing: None,
                        });
                    }
                    crate::cpair_runtime::CpairTrial::RefusedAccountDevice => {
                        account_device = true;
                    }
                    crate::cpair_runtime::CpairTrial::Refused => {}
                }
            }
            if let Some((hub, accepted_at)) =
                remote_pairing.filter(|(hub, _)| hub.ready() && allowed)
            {
                if let Some((noise, accepted)) = hub
                    .try_remote_accept(
                        stream,
                        &message1,
                        local,
                        fed_core::remote_pair::Mode::Direct,
                        accepted_at,
                        None,
                    )
                    .await
                {
                    release_trial();
                    return Ok(Accepted {
                        noise,
                        pending: None,
                        cpair: None,
                        remote_pairing: Some(accepted),
                    });
                }
            }
            if account_device {
                // An account computer that holds its key dialed before its
                // window opened (or while another handshake held it). It
                // proved who it is, so it is neither a failed trial for its
                // source nor one against the QR window; the limiter keeps
                // counting every trial that didn't authenticate.
                release_trial();
                return Err(AcceptError::Refused { counter: None });
            }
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

/// How long past the 120 s deadline the session waits for the store to say
/// how its window ended. The phone waits at least 130 s after message 2
/// (fed-wire §3.6), the deadline counts from the claim, which comes before
/// message 2, and the result write is bounded at 2 s, so 5 s keeps the frame
/// inside the phone's wait with time to spare.
const RESULT_SETTLE: Duration = Duration::from_secs(5);

/// Check the Android proof of a window's session and stage it for the grant.
/// `check` holds the confirmation back until the result is stored. Only a
/// phone's proof counts.
async fn stage_android_proof(
    store: Arc<FedStore>,
    id: i64,
    handshake_hash: [u8; 32],
    chain: Vec<Vec<u8>>,
    check: ProofCheck,
) -> Option<crate::android_proof::ProofState> {
    let _check = check;
    let lookup = store.clone();
    let row = blocking(move || lookup.qr_session_window(id, now_ms())).await;
    if !matches!(row, Ok(Some(row)) if row.class == "phone") {
        return None;
    }
    let proof = crate::android_proof::check(
        &store,
        ProofChallenge::qr_pairing(&handshake_hash),
        chain,
        &format!("QR pairing window {id}"),
    )
    .await;
    let state = proof.state;
    let staged = blocking(move || store.qr_record_android_proof(id, &proof, now_ms())).await;
    if let Err(error) = &staged {
        tracing::warn!(target: "runtime", window_id = id, %error,
            "could not keep the Android proof of a QR pairing");
    }
    Some(state)
}

pub(crate) async fn quarantine<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    mut noise: NoiseSession,
    pending: Pending,
    store: Arc<FedStore>,
    grant_publisher: Arc<crate::runtime::GrantPublisher>,
) {
    use fed_core::session::{send_pairing_result_bounded, PairingResult};
    // The window is read when this process changes it, and otherwise every
    // QR_BACKSTOP; the deadline has its own arm. The first read is at once.
    let mut changes = store.management_signals.subscribe_qr();
    changes.mark_changed();
    let mut reader = RecordReader::new();
    let mut frames = PendingFrames::default();
    let mut plaintext = Vec::new();
    let mut verification: Option<crate::blocking::BlockingTask<Result<bool, AttestError>>> = None;
    let mut verification_error = None;
    let mut android: Option<tokio::task::JoinHandle<Option<crate::android_proof::ProofState>>> =
        None;
    let mut android_checked = false;
    let mut verified = false;
    let (mut result, attest_only) = loop {
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(pending.deadline) => {
                let expiry = store.clone();
                // The operator may confirm in the same instant the deadline
                // fires; the expiry then finds the window granted and returns
                // that. Answer from what the store did, not from how long it
                // took: a store held up past a short bound would otherwise
                // send expired for a window the computer has just granted.
                // The bound keeps the frame inside the phone's wait (see
                // `RESULT_SETTLE`).
                let settled = pending.deadline + RESULT_SETTLE;
                break match tokio::time::timeout_at(settled, blocking(move || expiry.qr_expire_session(pending.id, now_ms()))).await {
                    Ok(Ok(Some(row))) => {
                        verified |= row.attest_public_key.is_some() && row.class == "phone";
                        match row.state.as_str() {
                            "granted" => (PairingResult::Granted, row.attest_target.is_some()),
                            "declined" => (PairingResult::Declined, false),
                            _ => (PairingResult::Expired, false),
                        }
                    },
                    _ => (PairingResult::Expired, false),
                };
            }
            () = qr_window_wake(&mut changes, None) => {
                changes.borrow_and_update();
                let lookup = store.clone();
                // A store lock must not suspend the deadline arm. The blocking
                // work may finish later, but cannot keep the socket pending.
                match tokio::time::timeout_at(pending.deadline, blocking(move || lookup.qr_session_window(pending.id, now_ms()))).await {
                    Ok(Ok(Some(row))) => {
                        verified |= row.attest_public_key.is_some() && row.class == "phone";
                        match row.state.as_str() {
                            "granted" => break (PairingResult::Granted, row.attest_target.is_some()),
                            "declined" => break (PairingResult::Declined, false),
                            "expired" => break (PairingResult::Expired, false),
                            _ => {},
                        }
                    },
                    Ok(Ok(None)) => break (PairingResult::Expired, false),
                    Ok(Err(_)) | Err(_) => {},
                }
            }
            checked = async { verification.as_mut().unwrap().await }, if verification.is_some() => {
                match checked {
                    Ok(Ok(recorded)) => verified |= recorded,
                    Ok(Err(error)) => verification_error = Some(error),
                    Err(_) => {},
                }
                verification = None;
            }
            checked = async { android.as_mut().unwrap().await }, if android.is_some() => {
                android_checked = matches!(checked, Ok(Some(_)));
                android = None;
            }
            read = reader.recv_chunk(&mut noise, &mut stream, &mut plaintext) => {
                match read {
                    Err(_) => {
                        // The store settles the race with a concurrent grant.
                        // A read-half close cannot revoke a grant already made.
                        let retired = retire_disconnected(store.clone(), pending.id);
                        match tokio::time::timeout_at(pending.deadline + RESULT_SETTLE, retired).await {
                            Ok(Ok(Some(row))) if row.state == "granted" => {
                                verified |= row.attest_public_key.is_some() && row.class == "phone";
                                break (PairingResult::Granted, row.attest_target.is_some());
                            }
                            _ => return,
                        }
                    }
                    Ok(_) => {
                        let (android_chain, app_attest) = match frames.feed_proof(&plaintext) {
                            Some(ReceivedProof::AppAttest(frame)) => (None, Some(frame)),
                            Some(ReceivedProof::AndroidKey { chain }) => (Some(chain), None),
                            None => (None, None),
                        };
                        if let Some(chain) = android_chain {
                            let check = ProofChecks::begin(&store, pending.id, pending.deadline);
                            android = Some(tokio::spawn(stage_android_proof(
                                store.clone(),
                                pending.id,
                                pending.handshake_hash,
                                chain,
                                check,
                            )));
                        }
                        if let Some(frame) = app_attest {
                            let lookup = store.clone();
                            // A confirmation waits for this check until the
                            // verification below has recorded its result.
                            let check = ProofChecks::begin(&store, pending.id, pending.deadline);
                            // Certificate verification and SQLite must not occupy
                            // an async worker or suspend the pending deadline.
                            verification = Some(crate::blocking::start_blocking("QR attestation staging", move || {
                                let _check = check;
                                let class = lookup.qr_session_window(pending.id, now_ms())
                                    .ok().flatten().map(|row| row.class).unwrap_or_default();
                                let proof = verify_pairing_attestation(&pending.handshake_hash, &frame, &class)?;
                                let recorded = lookup.qr_record_attestation(pending.id, proof.as_ref(), now_ms()).unwrap_or(false);
                                Ok::<_, AttestError>(proof.is_some() && recorded)
                            }));
                        }
                        plaintext.clear();
                    }
                }
            }
        }
    };
    if matches!(result, PairingResult::Granted)
        && !attest_only
        && grant_publisher
            .publish_granted_peer(&store, noise.peer_static())
            .await
            == crate::runtime::GrantPublication::Withdrawn
    {
        // The device was unpaired or retired while its admission was being
        // published. The phone is told declined; the window records the same.
        tracing::warn!(target: "runtime", window_id = pending.id,
            "the trust of a QR pairing was withdrawn before it took effect; the phone is told declined");
        let withdrawn = store.clone();
        let _ = blocking(move || withdrawn.qr_mark_grant_withdrawn(pending.id, now_ms())).await;
        result = PairingResult::Declined;
    }
    if matches!(result, PairingResult::Granted) && !attest_only {
        warn_of_higher_key(
            &format!("QR pairing window {}", pending.id),
            noise.peer_static(),
            pending.own,
        );
    }
    if verified {
        tracing::info!(target: "runtime", window_id = pending.id,
            "verified the release build of a device that paired by QR code");
    } else if !android_checked {
        // The check of an Android proof has logged its own result.
        let reason = verification_error
            .map(|error| error.to_string())
            .unwrap_or_else(|| "absent".into());
        tracing::info!(target: "runtime", window_id = pending.id, detail = %reason,
            "a device that paired by QR code gave no valid proof of its release build");
    }
    let outcome = match &result {
        PairingResult::Granted => "granted",
        PairingResult::Declined => "declined",
        PairingResult::Expired => "expired",
    };
    match send_pairing_result_bounded(&mut stream, &mut noise, result).await {
        Ok(()) => tracing::info!(target: "runtime", window_id = pending.id, outcome,
            "a QR pairing window ended; the result was sent to the phone"),
        Err(error) => tracing::warn!(target: "runtime", window_id = pending.id, outcome, %error,
            "a QR pairing window ended, but its result did not reach the phone"),
    }
}

#[cfg(test)]
#[path = "qr_trial_limits_tests.rs"]
mod trial_limits_tests;

#[cfg(test)]
#[path = "qr_attestation_tests.rs"]
pub(crate) mod attestation_tests;

#[cfg(test)]
#[path = "qr_attest_only_tests.rs"]
mod attest_only_tests;

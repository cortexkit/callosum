//! Computer pairing sessions (fed-wire §3.8): the runtime.
//!
//! [`CpairHub`] owns this computer's live computer pairing window: what its
//! watchers see, the operator's answer on its way to the session, and the
//! token that ends the window's sessions when it is replaced or cancelled.
//! The durable window and every compare-and-set the one-exchange rules need
//! live in the store (`crate::store::CpairWindow`).
//!
//! Both roles run [`run_session`] once their handshake is done. The acceptor
//! gets there from the ordinary listener (or a relay grant) through
//! [`try_accept`], which follows the §3.8 responder order; the dialer gets
//! there from [`dial_loop`], which tries the target's candidates and the relay
//! until one attempt owns the window.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex as StdMutex, OnceLock},
    time::Duration,
};

use fed_core::{
    cpair::{
        code, commit_matches, commitment, ByeCode, CpairFrame, MachineId as MidBytes, Nonce, Role,
        CONFIRM_DEADLINE_MS, CPAIR_HEADER_MAX, MESSAGE_1_LEN,
    },
    identity::{DeviceKeypair, PublicKey},
    pairing::display_safe,
    transport::{NoiseSession, RecordReader, TransportError},
};
use serde::Serialize;
use subc_protocol::MachineId;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{oneshot, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use crate::{
    qr_pairing::now_ms,
    rdv_relay::{RelayControlHandle, RelayGrantTicket, RelayNoiseRole},
    store::{CpairGrantOutcome, CpairOpenRefusal, CpairState, CpairWindow, FedStore},
};

/// §3.4's handshake deadline, which on the acceptor runs from accept to the
/// claim: `pair_commit` must arrive within it.
pub(crate) const HOLD_DEADLINE: Duration = fed_core::transport::HANDSHAKE_TIMEOUT;
/// Pause between dial passes while no attempt owns the window.
const DIAL_RETRY: Duration = Duration::from_secs(2);
/// The relay is asked for a pipe at most this often while dialing.
const RELAY_RETRY: Duration = Duration::from_secs(10);
/// A direct dial's connect and handshake each get this long.
const DIRECT_DIAL_BUDGET: Duration = Duration::from_secs(5);
/// A frame write gets this long before the session is treated as lost.
const WRITE_BUDGET: Duration = Duration::from_secs(5);

/// What a watcher of a window sees (`callosum.pairing_computer_watch`). The
/// last four are terminal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum WatchState {
    /// No attempt is in progress: the dialer has nothing to reach yet, or
    /// the acceptor waits for the other computer to dial.
    WaitingForDevice,
    /// An attempt is under way but no code is shown yet.
    Connecting,
    /// The code to compare, rendered `NNN NNN`, and when the 120 s
    /// confirmation deadline from the claim ends.
    Code { code: String, confirm_by_ms: u64 },
    /// The other computer's operator said the codes match; this one hasn't
    /// answered yet. The code stays on screen.
    PeerConfirmed { code: String, confirm_by_ms: u64 },
    /// The local grant committed. `confirmed_with` is `prompt` when the
    /// daemon's operator prompt approved it, `typed` when the platform has no
    /// prompt and the direct caller's own answer stood.
    Paired {
        name: String,
        confirmed_with: String,
    },
    /// `by` is `here` or `peer`.
    Declined { by: String },
    /// `by` is `here` (deadline, cancel or replacement here) or `peer`.
    Expired { by: String },
    /// One of `commit_mismatch`, `protocol`, `device_changed`,
    /// `confirm_failed`, `peer_failed`, `interrupted`.
    Failed { reason: String },
}

impl WatchState {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Paired { .. }
                | Self::Declined { .. }
                | Self::Expired { .. }
                | Self::Failed { .. }
        )
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("watch state serializes")
    }

    /// How a window stored as `row` looks to a watcher with no live session
    /// to ask (an ended window, or one from before a restart).
    pub fn from_window(row: &CpairWindow) -> Self {
        let detail = || row.end_detail.clone().unwrap_or_else(|| "here".into());
        match row.state {
            CpairState::Open => Self::WaitingForDevice,
            CpairState::Held | CpairState::Owned | CpairState::Consumed => Self::Connecting,
            CpairState::Granted => Self::Paired {
                name: display_name(row),
                confirmed_with: row.end_detail.clone().unwrap_or_else(|| "prompt".into()),
            },
            CpairState::Declined => Self::Declined { by: detail() },
            CpairState::Expired => Self::Expired { by: detail() },
            CpairState::Failed => Self::Failed {
                reason: row
                    .end_detail
                    .clone()
                    .unwrap_or_else(|| "interrupted".into()),
            },
        }
    }
}

/// The target's registry name made safe to show, or its short fingerprint.
pub fn display_name(row: &CpairWindow) -> String {
    match row.target_name.as_deref() {
        Some(name) => display_safe(name),
        None => format!("computer {}", &row.target.fingerprint()[..8]),
    }
}

/// The local operator's answer, as the confirm operation hands it over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorAnswer {
    /// "They match", confirmed by the daemon's prompt (`prompt`) or, where
    /// the platform has no prompt, by the direct caller alone (`typed`).
    Match { confirmed_with: &'static str },
    /// "They don't match".
    NoMatch,
    /// The answer couldn't be collected: the prompt was refused, broke or
    /// timed out.
    Failed,
}

/// The profile this computer's daemon serves, for the grant's profile entry.
pub struct CpairProfile {
    pub path: PathBuf,
    pub store_path: PathBuf,
    /// The in-process profile writer lock QR pairing and unpair share.
    pub lock: Arc<tokio::sync::Mutex<()>>,
}

/// What the hub needs from the running daemon. Set once at startup.
pub struct CpairConfig {
    pub keypair: Arc<DeviceKeypair>,
    pub relay_control: Option<RelayControlHandle>,
    /// `None` only in tests that check the store alone.
    pub profile: Option<CpairProfile>,
    pub shutdown: CancellationToken,
}

struct LiveWindow {
    window: CpairWindow,
    status: watch::Sender<WatchState>,
    cancel: CancellationToken,
    answer: StdMutex<Option<oneshot::Sender<OperatorAnswer>>>,
}

/// Why `callosum.pairing_computer_open` refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpairOpenError {
    NotReady,
    NoMachineId,
    Refused(CpairOpenRefusal),
    Store(String),
}

/// Why `callosum.pairing_computer_confirm` refused before any answer was
/// handed to the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerSlotError {
    /// No window with that id is live here.
    NotFound,
    /// The window isn't showing a code, or an answer was already given.
    NotPending,
}

/// A taken answer slot: the code shown and the channel to the session.
pub struct AnswerSlot {
    pub window: CpairWindow,
    pub code: String,
    sender: oneshot::Sender<OperatorAnswer>,
}

impl AnswerSlot {
    /// Hand the answer to the session. False when the session ended first.
    pub fn answer(self, answer: OperatorAnswer) -> bool {
        self.sender.send(answer).is_ok()
    }
}

/// This computer's computer pairing state.
pub struct CpairHub {
    store: Arc<FedStore>,
    live: StdMutex<HashMap<i64, Arc<LiveWindow>>>,
    config: OnceLock<CpairConfig>,
    #[cfg(test)]
    pub(crate) test_hooks: TestHooks,
}

/// Test-only nonce overrides, so the state-machine cases can replay a
/// reflected nonce. Production draws every nonce from the OS CSPRNG.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct TestHooks {
    pub(crate) next_nonce: StdMutex<Option<Nonce>>,
    /// Stop just after the consumed mark, before the nonce frame is sent,
    /// as a crash there would.
    pub(crate) stop_after_consume: std::sync::atomic::AtomicBool,
    /// Skip the consumed mark, to show its test fails without it.
    pub(crate) skip_consume: std::sync::atomic::AtomicBool,
    /// A shorter hold deadline than the 10 s from accept.
    pub(crate) hold_deadline: StdMutex<Option<Duration>>,
    /// Addresses the dialer tries instead of the store's candidates.
    pub(crate) direct_candidates: StdMutex<Option<Vec<String>>>,
    /// The clock `open` reads, so generated samples are stable.
    pub(crate) now_ms: StdMutex<Option<u64>>,
    /// Dial passes the dialer made.
    pub(crate) dial_passes: std::sync::atomic::AtomicUsize,
    /// Don't start the dial loop, so a test drives the dialer's attempts.
    pub(crate) no_dial: std::sync::atomic::AtomicBool,
}

impl CpairHub {
    fn hold_deadline(&self) -> Duration {
        #[cfg(test)]
        if let Some(deadline) = *self
            .test_hooks
            .hold_deadline
            .lock()
            .unwrap_or_else(|p| p.into_inner())
        {
            return deadline;
        }
        HOLD_DEADLINE
    }

    fn clock_ms(&self) -> u64 {
        #[cfg(test)]
        if let Some(now) = *self
            .test_hooks
            .now_ms
            .lock()
            .unwrap_or_else(|p| p.into_inner())
        {
            return now;
        }
        now_ms()
    }
}

fn fresh_nonce(hub: &CpairHub) -> Nonce {
    #[cfg(test)]
    if let Some(nonce) = hub
        .test_hooks
        .next_nonce
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take()
    {
        return nonce;
    }
    #[cfg(not(test))]
    let _ = hub;
    // Rule 1: from the OS CSPRNG, fresh for every attempt, never stored.
    let mut nonce = [0; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut nonce)
        .expect("the OS random source is available");
    nonce
}

use rand::TryRngCore as _;

impl CpairHub {
    pub fn new(store: Arc<FedStore>) -> Arc<Self> {
        Arc::new(Self {
            store,
            live: StdMutex::new(HashMap::new()),
            config: OnceLock::new(),
            #[cfg(test)]
            test_hooks: TestHooks::default(),
        })
    }

    pub fn store(&self) -> &Arc<FedStore> {
        &self.store
    }

    fn live(&self) -> std::sync::MutexGuard<'_, HashMap<i64, Arc<LiveWindow>>> {
        self.live.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn live_window(&self, id: i64) -> Option<Arc<LiveWindow>> {
        self.live().get(&id).cloned()
    }

    /// Install the daemon's keys and profile, then pick up a window left
    /// open by the previous process: an open dialer window resumes dialing.
    /// Owned and consumed windows were failed by the store's restart
    /// recovery before this runs (rule 4).
    pub fn configure(self: &Arc<Self>, config: CpairConfig) {
        if self.config.set(config).is_err() {
            return;
        }
        if let Ok(Some(row)) = self.store.cpair_active(now_ms()) {
            if row.state == CpairState::Open {
                self.register(row);
            }
        }
    }

    fn own_key(&self) -> Option<PublicKey> {
        self.config.get().map(|config| config.keypair.public())
    }

    /// Open a window naming `target`, ending the older one and its sessions.
    pub fn open(self: &Arc<Self>, target: PublicKey) -> Result<CpairWindow, CpairOpenError> {
        let Some(own) = self.own_key() else {
            return Err(CpairOpenError::NotReady);
        };
        match self.store.machine_id() {
            Ok(Some(_)) => {}
            Ok(None) => return Err(CpairOpenError::NoMachineId),
            Err(error) => return Err(CpairOpenError::Store(error.to_string())),
        }
        let row = match self.store.cpair_open(own, target, self.clock_ms()) {
            Ok(Ok(row)) => row,
            Ok(Err(refusal)) => return Err(CpairOpenError::Refused(refusal)),
            Err(error) => return Err(CpairOpenError::Store(error.to_string())),
        };
        // The store ended the older window; end its sessions and watchers.
        let older: Vec<i64> = self.live().keys().copied().collect();
        for id in older {
            self.retire(id);
        }
        self.register(row.clone());
        Ok(row)
    }

    fn register(self: &Arc<Self>, row: CpairWindow) {
        let (status, _) = watch::channel(WatchState::WaitingForDevice);
        let live = Arc::new(LiveWindow {
            window: row.clone(),
            status,
            cancel: CancellationToken::new(),
            answer: StdMutex::new(None),
        });
        self.live().insert(row.id, Arc::clone(&live));
        tracing::info!(target: "runtime",
            "computer pairing window {} opened for {} (fp {}) as the {}",
            row.id, display_name(&row), &row.target.fingerprint()[..8], row.role.as_str()
        );
        // Watchers see an open window expire at its five minutes even when
        // nothing dials it; an owned window ends by its session's deadline.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let hub = Arc::downgrade(self);
            let id = row.id;
            let lifetime = Duration::from_millis(row.expires_at_ms.saturating_sub(now_ms()));
            let cancel = live.cancel.clone();
            runtime.spawn(async move {
                tokio::select! {
                    () = cancel.cancelled() => {}
                    () = tokio::time::sleep(lifetime) => {
                        let Some(hub) = hub.upgrade() else { return };
                        let store = Arc::clone(&hub.store);
                        let ended = tokio::task::spawn_blocking(move || {
                            store
                                .cpair_window(id, now_ms())
                                .ok()
                                .flatten()
                                .is_some_and(|row| !row.state.is_active())
                        })
                        .await
                        .unwrap_or(false);
                        if ended {
                            hub.publish_end(id);
                        }
                    }
                }
            });
        }
        #[cfg(test)]
        if self
            .test_hooks
            .no_dial
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        if row.role == Role::Dialer {
            if let Some(config) = self.config.get() {
                let hub = Arc::clone(self);
                let shutdown = config.shutdown.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        () = shutdown.cancelled() => {}
                        () = dial_loop(Arc::clone(&hub), live) => {}
                    }
                });
            }
        }
    }

    /// End a window's sessions and watchers after the store ended it.
    fn retire(&self, id: i64) {
        let Some(live) = self.live().remove(&id) else {
            return;
        };
        live.cancel.cancel();
        let state = match self.store.cpair_window(id, now_ms()) {
            Ok(Some(row)) if !row.state.is_active() => WatchState::from_window(&row),
            _ => WatchState::Expired { by: "here".into() },
        };
        live.status.send_replace(state);
    }

    /// `callosum.pairing_cancel` for a computer window: `None` when no
    /// computer window has that id.
    pub fn cancel(&self, id: i64) -> Result<Option<bool>, String> {
        let ended = self
            .store
            .cpair_cancel(id, now_ms())
            .map_err(|error| error.to_string())?;
        if ended.is_some() {
            self.retire(id);
        }
        Ok(ended)
    }

    /// A watcher's view: the live status channel, or one that holds the
    /// stored state of a window with no live session. `None` when no
    /// computer window has that id.
    pub fn watch(&self, id: i64) -> Result<Option<watch::Receiver<WatchState>>, String> {
        if let Some(live) = self.live_window(id) {
            return Ok(Some(live.status.subscribe()));
        }
        let row = self
            .store
            .cpair_window(id, now_ms())
            .map_err(|error| error.to_string())?;
        Ok(row.map(|row| {
            let (sender, receiver) = watch::channel(WatchState::from_window(&row));
            drop(sender);
            receiver
        }))
    }

    fn publish(&self, id: i64, state: WatchState) {
        if let Some(live) = self.live_window(id) {
            live.status.send_replace(state);
        }
    }

    /// Publish how the store says the window ended, and forget it.
    fn publish_end(&self, id: i64) {
        let state = match self.store.cpair_window(id, now_ms()) {
            Ok(Some(row)) if !row.state.is_active() => WatchState::from_window(&row),
            Ok(Some(row)) => {
                // An attempt ended without ending the window (a hold that
                // lapsed): back to waiting.
                let _ = row;
                self.publish(id, WatchState::WaitingForDevice);
                return;
            }
            _ => WatchState::Expired { by: "here".into() },
        };
        if let Some(live) = self.live().remove(&id) {
            live.cancel.cancel();
            live.status.send_replace(state);
        }
    }

    /// Publish a live state, as a session would.
    #[cfg(test)]
    pub(crate) fn test_publish(&self, id: i64, state: WatchState) {
        self.publish(id, state);
    }

    /// Publish how the store says the window ended, as a session would.
    #[cfg(test)]
    pub(crate) fn test_publish_end(&self, id: i64) {
        self.publish_end(id);
    }

    /// Open the answer slot a session opens when it shows the code.
    #[cfg(test)]
    pub(crate) fn test_offer_answer(&self, id: i64) -> oneshot::Receiver<OperatorAnswer> {
        let (sender, receiver) = oneshot::channel();
        if let Some(live) = self.live_window(id) {
            *live.answer.lock().unwrap_or_else(|p| p.into_inner()) = Some(sender);
        }
        receiver
    }

    /// Take the window's answer slot for `callosum.pairing_computer_confirm`.
    /// Only one caller gets it, and only while the code is shown.
    pub fn take_answer_slot(&self, id: i64) -> Result<AnswerSlot, AnswerSlotError> {
        let live = self.live_window(id).ok_or(AnswerSlotError::NotFound)?;
        let code = match &*live.status.borrow() {
            WatchState::Code { code, .. } | WatchState::PeerConfirmed { code, .. } => code.clone(),
            _ => return Err(AnswerSlotError::NotPending),
        };
        let sender = live
            .answer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
            .ok_or(AnswerSlotError::NotPending)?;
        Ok(AnswerSlot {
            window: live.window.clone(),
            code,
            sender,
        })
    }

    /// Whether a relay grant for `peer` belongs to this computer's open
    /// acceptor window. Such a grant is admitted while the window is open,
    /// as for a rostered peer (fed-wire §3.8).
    pub fn admits_relay_grant(&self, peer: PublicKey) -> bool {
        self.live().values().any(|live| {
            live.window.role == Role::Acceptor
                && live.window.target == peer
                && !live.cancel.is_cancelled()
        })
    }

    /// Serve a relay grant for an open acceptor window: open the pipe, then
    /// follow the responder order over it exactly as the listener does.
    pub fn accept_relay_grant(self: &Arc<Self>, ticket: RelayGrantTicket, peer: PublicKey) {
        let Some(config) = self.config.get() else {
            return;
        };
        if RelayNoiseRole::for_side(ticket.grant.side) != RelayNoiseRole::Responder {
            // An acceptor never dials, so it never initiates a pipe's Noise.
            tracing::warn!(target: "runtime",
                "computer pairing: refusing a relay grant that would make the acceptor initiate");
            return;
        }
        let hub = Arc::clone(self);
        let keypair = Arc::clone(&config.keypair);
        let shutdown = config.shutdown.clone();
        tokio::spawn(async move {
            let accepted_at = Instant::now();
            let store = Arc::clone(&hub.store);
            let serve = async {
                let mut carrier = match crate::rdv_relay::connect_relay_carrier_for_pairing(
                    &keypair,
                    peer,
                    &ticket,
                    Some(&store),
                )
                .await
                {
                    Ok(carrier) => carrier,
                    Err(error) => {
                        tracing::debug!(target: "runtime", "computer pairing relay pipe failed: {error}");
                        return;
                    }
                };
                let accepted = tokio::time::timeout(HOLD_DEADLINE, async {
                    let message1 =
                        fed_core::transport::read_handshake_record::<MESSAGE_1_LEN>(&mut carrier)
                            .await
                            .ok()?;
                    try_accept(&mut carrier, &message1, &keypair, &hub, accepted_at).await
                })
                .await;
                if let Ok(Some((noise, accepted))) = accepted {
                    run_accepted(hub, carrier, noise, accepted).await;
                }
            };
            tokio::select! {
                () = shutdown.cancelled() => {}
                () = serve => {}
            }
        });
    }
}

/// An acceptor's handshake that got message 2, holding the window.
pub(crate) struct CpairAccepted {
    window: CpairWindow,
    hold_token: String,
    hold_deadline: Instant,
}

/// The §3.8 responder order for a message 1 that both §3.6 trials refused.
/// `None` means zero bytes: nothing was written to `stream`.
///
/// 1. The whole of message 1 is processed under the computer pairing
///    prologue, from a fresh Noise state.
/// 2. and 3. In one store transaction: the open window, in the acceptor
///    role, must name exactly that initiator key, which must not be this
///    computer's own and must still be a live device of the signed account
///    list; then a provisional hold is taken, at most one per window.
/// 4. Only then is message 2 sent.
pub(crate) async fn try_accept<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    message1: &[u8; MESSAGE_1_LEN],
    local: &DeviceKeypair,
    hub: &CpairHub,
    accepted_at: Instant,
) -> Option<(NoiseSession, CpairAccepted)> {
    let handshake = fed_core::pairing::computer_pairing_trial(message1, local).ok()??;
    let initiator = handshake.initiator_static;
    let token = uuid::Uuid::new_v4().to_string();
    let store = Arc::clone(&hub.store);
    let own = local.public();
    let hold_token = token.clone();
    let window = tokio::task::spawn_blocking(move || {
        store.cpair_hold(own, initiator, &hold_token, now_ms())
    })
    .await
    .ok()?
    .ok()??;
    let release = |hub: &CpairHub| {
        let _ = hub.store.cpair_release_hold(window.id, &token);
    };
    let Ok(completed) = handshake.finish() else {
        release(hub);
        return None;
    };
    match completed.send_message2(stream).await {
        Ok(noise) => {
            hub.publish(window.id, WatchState::Connecting);
            Some((
                noise,
                CpairAccepted {
                    window,
                    hold_token: token,
                    hold_deadline: accepted_at + hub.hold_deadline(),
                },
            ))
        }
        Err(_) => {
            release(hub);
            None
        }
    }
}

/// Run an accepted acceptor session to its end.
pub(crate) async fn run_accepted<S: AsyncRead + AsyncWrite + Unpin + Send>(
    hub: Arc<CpairHub>,
    stream: S,
    noise: NoiseSession,
    accepted: CpairAccepted,
) {
    let spec = SessionSpec {
        window: accepted.window,
        attempt: uuid::Uuid::new_v4().to_string(),
        hold: Some((accepted.hold_token, accepted.hold_deadline)),
    };
    run_session(hub, stream, noise, spec).await;
}

/// How one attempt starts.
pub(crate) struct SessionSpec {
    pub window: CpairWindow,
    /// This attempt's id, recorded as the window's owner.
    pub attempt: String,
    /// The acceptor's hold token and its 10 s deadline from accept; `None`
    /// for the dialer.
    pub hold: Option<(String, Instant)>,
}

/// Whether an attempt took the window. Once one has, the dialer stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionResult {
    NotOwned,
    Owned,
}

/// Why reading the next frame stopped.
enum ReadEnd {
    /// The frame broke a Strictness rule (fed-wire §3.8).
    Protocol,
    /// The transport closed or failed.
    Lost,
}

/// Reads whole computer pairing frames off a Noise session. Cancel-safe:
/// a partly read record stays in the [`RecordReader`], and decoded bytes
/// stay in `buffer` until a whole frame is there.
struct FrameReader {
    reader: RecordReader,
    buffer: Vec<u8>,
}

impl FrameReader {
    fn new() -> Self {
        Self {
            reader: RecordReader::new(),
            buffer: Vec::new(),
        }
    }

    /// One frame from the buffer, if a whole one is there. A `header_len`
    /// over the cap is refused as soon as its four bytes are read, before
    /// any header byte is looked at.
    fn take(&mut self) -> Result<Option<CpairFrame>, ReadEnd> {
        let Some(len) = self.buffer.get(..4) else {
            return Ok(None);
        };
        let header_len = u32::from_le_bytes(len.try_into().expect("four bytes")) as usize;
        if header_len > CPAIR_HEADER_MAX {
            return Err(ReadEnd::Protocol);
        }
        let total = 4 + header_len + 4;
        if self.buffer.len() < total {
            return Ok(None);
        }
        let frame = CpairFrame::decode(&self.buffer[..total]).map_err(|_| ReadEnd::Protocol)?;
        self.buffer.drain(..total);
        Ok(Some(frame))
    }

    async fn next<S: AsyncRead + Unpin>(
        &mut self,
        noise: &mut NoiseSession,
        stream: &mut S,
    ) -> Result<CpairFrame, ReadEnd> {
        loop {
            if let Some(frame) = self.take()? {
                return Ok(frame);
            }
            self.reader
                .recv_chunk(noise, stream, &mut self.buffer)
                .await
                .map_err(|_: TransportError| ReadEnd::Lost)?;
        }
    }
}

async fn send<S: AsyncWrite + Unpin>(
    noise: &mut NoiseSession,
    stream: &mut S,
    frame: CpairFrame,
) -> bool {
    matches!(
        tokio::time::timeout(WRITE_BUDGET, noise.send_all(stream, &frame.encode())).await,
        Ok(Ok(()))
    )
}

/// A machine id's 16 bytes.
fn mid_bytes(id: &MachineId) -> Option<MidBytes> {
    let mut out = [0; 16];
    hex::decode_to_slice(id.as_str(), &mut out).ok()?;
    Some(out)
}

/// One attempt from its completed handshake to its end. Every rule of the
/// exchange is enforced here: the ownership compare-and-set (rule 2), the
/// durable consume before the nonce or reveal is sent (rule 3), fresh nonces
/// (rule 1), the commitment and equal-nonce checks, Strictness, and the
/// 120 s confirmation deadline from the claim.
pub(crate) async fn run_session<S: AsyncRead + AsyncWrite + Unpin + Send>(
    hub: Arc<CpairHub>,
    stream: S,
    noise: NoiseSession,
    spec: SessionSpec,
) -> SessionResult {
    let mut session = Session {
        hub,
        stream,
        noise,
        frames: FrameReader::new(),
        id: spec.window.id,
        window: spec.window,
        attempt: spec.attempt,
        owned: false,
    };
    session.run(spec.hold).await;
    if session.owned {
        SessionResult::Owned
    } else {
        SessionResult::NotOwned
    }
}

struct Session<S> {
    hub: Arc<CpairHub>,
    stream: S,
    noise: NoiseSession,
    frames: FrameReader,
    id: i64,
    window: CpairWindow,
    attempt: String,
    owned: bool,
}

/// The exchange's values once the code is shown.
struct Exchange {
    code: String,
    confirm_by_ms: u64,
    deadline: Instant,
    peer_mid: MidBytes,
    own_mid: MachineId,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Session<S> {
    fn cancel_token(&self) -> CancellationToken {
        self.hub
            .live_window(self.id)
            .filter(|live| live.window.generation == self.window.generation)
            .map(|live| live.cancel.clone())
            .unwrap_or_else(|| {
                // The window is no longer live here: treat it as ended.
                let token = CancellationToken::new();
                token.cancel();
                token
            })
    }

    async fn send(&mut self, frame: CpairFrame) -> bool {
        send(&mut self.noise, &mut self.stream, frame).await
    }

    async fn blocking<T: Send + 'static>(
        &mut self,
        work: impl FnOnce(&FedStore) -> Result<T, cortexkit_store::StoreError> + Send + 'static,
    ) -> Option<T> {
        let store = Arc::clone(&self.hub.store);
        match tokio::task::spawn_blocking(move || work(&store)).await {
            Ok(Ok(value)) => Some(value),
            Ok(Err(error)) => {
                tracing::warn!(target: "runtime", "computer pairing window store write failed: {error}");
                None
            }
            Err(_) => None,
        }
    }

    /// End the owned window: send `bye` (if any), record how it ended, and
    /// tell its watchers.
    async fn end(&mut self, bye: Option<ByeCode>, state: CpairState, detail: &'static str) {
        if let Some(code) = bye {
            self.send(CpairFrame::Bye(code)).await;
        }
        let (id, attempt) = (self.id, self.attempt.clone());
        self.blocking(move |store| store.cpair_end(id, Some(&attempt), state, detail, now_ms()))
            .await;
        tracing::info!(target: "runtime",
            "computer pairing window {}: attempt ended {} ({detail})", self.id, state.as_str());
        self.hub.publish_end(self.id);
    }

    /// The window ended under this attempt (cancelled, replaced or past its
    /// deadline in the store): tell the peer it expired.
    async fn end_window_gone(&mut self) {
        self.send(CpairFrame::Bye(ByeCode::Expired)).await;
        self.hub.publish_end(self.id);
    }

    async fn run(&mut self, hold: Option<(String, Instant)>) {
        let own_mid = match self.hub.store.machine_id() {
            Ok(Some(mid)) => mid,
            _ => {
                tracing::warn!(target: "runtime", "computer pairing: this computer has no machine id");
                if let Some((token, _)) = hold {
                    let id = self.id;
                    self.blocking(move |store| store.cpair_release_hold(id, &token))
                        .await;
                }
                self.send(CpairFrame::Bye(ByeCode::Failed)).await;
                return;
            }
        };
        let Some(own_mid_bytes) = mid_bytes(&own_mid) else {
            return;
        };
        match hold {
            None => self.run_dialer(own_mid, own_mid_bytes).await,
            Some((token, deadline)) => {
                self.run_acceptor(own_mid, own_mid_bytes, token, deadline)
                    .await
            }
        }
    }

    async fn run_dialer(&mut self, own_mid: MachineId, mid_i: MidBytes) {
        // Rule 2: take ownership before the first pair_commit is sent.
        let (id, generation, attempt) = (self.id, self.window.generation, self.attempt.clone());
        let owned = self
            .blocking(move |store| {
                store.cpair_take_ownership(id, generation, &attempt, None, now_ms())
            })
            .await
            == Some(true);
        if !owned {
            // Another attempt owns the window, or it ended: this completed
            // handshake is closed with fed_pairing_failed.
            self.send(CpairFrame::Bye(ByeCode::Failed)).await;
            return;
        }
        self.owned = true;
        let claimed = Instant::now();
        let deadline = claimed + Duration::from_millis(CONFIRM_DEADLINE_MS);
        let confirm_by_ms = now_ms() + CONFIRM_DEADLINE_MS;
        let cancel = self.cancel_token();
        let h = self.noise.handshake_hash();
        let n_i = fresh_nonce(&self.hub);
        let c = commitment(&h, &n_i, &mid_i);
        if !self.send(CpairFrame::Commit { commit: c }).await {
            return self.end(None, CpairState::Failed, "peer_failed").await;
        }
        // Step 2: the acceptor's nonce.
        let frame = tokio::select! {
            biased;
            () = cancel.cancelled() => return self.end_window_gone().await,
            () = tokio::time::sleep_until(deadline) => {
                return self.end(Some(ByeCode::Expired), CpairState::Expired, "here").await;
            }
            frame = self.frames.next(&mut self.noise, &mut self.stream) => frame,
        };
        let (n_r, mid_r) = match frame {
            Ok(CpairFrame::Nonce { nonce, machine_id }) => (nonce, machine_id),
            Ok(CpairFrame::Bye(code)) => return self.peer_bye(code).await,
            Ok(_) | Err(ReadEnd::Protocol) => {
                return self
                    .end(Some(ByeCode::Failed), CpairState::Failed, "protocol")
                    .await
            }
            Err(ReadEnd::Lost) => return self.end(None, CpairState::Failed, "peer_failed").await,
        };
        if n_r == n_i {
            // A reflected nonce or a broken random source.
            return self
                .end(Some(ByeCode::Failed), CpairState::Failed, "protocol")
                .await;
        }
        // Rule 3: durably consumed before pair_reveal is sent.
        if !self.consume().await {
            return self.end_window_gone().await;
        }
        if !self
            .send(CpairFrame::Reveal {
                nonce: n_i,
                machine_id: mid_i,
            })
            .await
        {
            return self.end(None, CpairState::Failed, "peer_failed").await;
        }
        let code = code(&h, &n_i, &n_r, &mid_i, &mid_r).render();
        self.confirm(
            Exchange {
                code,
                confirm_by_ms,
                deadline,
                peer_mid: mid_r,
                own_mid,
            },
            cancel,
        )
        .await;
    }

    async fn consume(&mut self) -> bool {
        #[cfg(test)]
        if self
            .hub
            .test_hooks
            .skip_consume
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return true;
        }
        let (id, generation, attempt) = (self.id, self.window.generation, self.attempt.clone());
        self.blocking(move |store| store.cpair_consume(id, generation, &attempt))
            .await
            == Some(true)
    }

    async fn run_acceptor(
        &mut self,
        own_mid: MachineId,
        mid_r: MidBytes,
        hold_token: String,
        hold_deadline: Instant,
    ) {
        let cancel = self.cancel_token();
        // The claim waits for a transport-authenticated pair_commit inside
        // the 10 s deadline from accept. Anything else releases the hold.
        let frame = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(None),
            () = tokio::time::sleep_until(hold_deadline) => Err(None),
            frame = self.frames.next(&mut self.noise, &mut self.stream) => match frame {
                Ok(CpairFrame::Commit { commit }) => Ok(commit),
                Ok(CpairFrame::Bye(_)) | Err(ReadEnd::Lost) => Err(None),
                Ok(_) | Err(ReadEnd::Protocol) => Err(Some(ByeCode::Failed)),
            },
        };
        let commit = match frame {
            Ok(commit) => commit,
            Err(bye) => {
                if let Some(code) = bye {
                    self.send(CpairFrame::Bye(code)).await;
                }
                if cancel.is_cancelled() {
                    self.send(CpairFrame::Bye(ByeCode::Expired)).await;
                }
                let id = self.id;
                self.blocking(move |store| store.cpair_release_hold(id, &hold_token))
                    .await;
                tracing::debug!(target: "runtime",
                    "computer pairing window {}: a hold lapsed without pair_commit; the window stays open", self.id);
                self.hub.publish_end(self.id);
                return;
            }
        };
        // Rule 2: the first valid pair_commit received takes ownership.
        let (id, generation, attempt) = (self.id, self.window.generation, self.attempt.clone());
        let owned = self
            .blocking(move |store| {
                store.cpair_take_ownership(id, generation, &attempt, Some(&hold_token), now_ms())
            })
            .await
            == Some(true);
        if !owned {
            return self.end_window_gone().await;
        }
        self.owned = true;
        let claimed = Instant::now();
        let deadline = claimed + Duration::from_millis(CONFIRM_DEADLINE_MS);
        let confirm_by_ms = now_ms() + CONFIRM_DEADLINE_MS;
        // Rule 3: durably consumed before pair_nonce is sent.
        if !self.consume().await {
            return self.end_window_gone().await;
        }
        #[cfg(test)]
        if self
            .hub
            .test_hooks
            .stop_after_consume
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        let n_r = fresh_nonce(&self.hub);
        if !self
            .send(CpairFrame::Nonce {
                nonce: n_r,
                machine_id: mid_r,
            })
            .await
        {
            return self.end(None, CpairState::Failed, "peer_failed").await;
        }
        // Step 3: the dialer's reveal.
        let frame = tokio::select! {
            biased;
            () = cancel.cancelled() => return self.end_window_gone().await,
            () = tokio::time::sleep_until(deadline) => {
                return self.end(Some(ByeCode::Expired), CpairState::Expired, "here").await;
            }
            frame = self.frames.next(&mut self.noise, &mut self.stream) => frame,
        };
        let (n_i, mid_i) = match frame {
            Ok(CpairFrame::Reveal { nonce, machine_id }) => (nonce, machine_id),
            Ok(CpairFrame::Bye(code)) => return self.peer_bye(code).await,
            Ok(_) | Err(ReadEnd::Protocol) => {
                return self
                    .end(Some(ByeCode::Failed), CpairState::Failed, "protocol")
                    .await
            }
            Err(ReadEnd::Lost) => return self.end(None, CpairState::Failed, "peer_failed").await,
        };
        if n_i == n_r {
            return self
                .end(Some(ByeCode::Failed), CpairState::Failed, "protocol")
                .await;
        }
        let h = self.noise.handshake_hash();
        // Step 4: the reveal must open the commitment.
        if !commit_matches(&commit, &h, &n_i, &mid_i) {
            return self
                .end(Some(ByeCode::Failed), CpairState::Failed, "commit_mismatch")
                .await;
        }
        let code = code(&h, &n_i, &n_r, &mid_i, &mid_r).render();
        self.confirm(
            Exchange {
                code,
                confirm_by_ms,
                deadline,
                peer_mid: mid_i,
                own_mid,
            },
            cancel,
        )
        .await;
    }

    /// The peer ended the attempt with a `bye`.
    async fn peer_bye(&mut self, code: ByeCode) {
        match code {
            ByeCode::Declined => self.end(None, CpairState::Declined, "peer").await,
            ByeCode::Expired => self.end(None, CpairState::Expired, "peer").await,
            ByeCode::Failed => self.end(None, CpairState::Failed, "peer_failed").await,
        }
    }

    /// Show the code, collect both answers, and grant only on both "match".
    async fn confirm(&mut self, exchange: Exchange, cancel: CancellationToken) {
        let (sender, mut answers) = oneshot::channel();
        if let Some(live) = self.hub.live_window(self.id) {
            *live.answer.lock().unwrap_or_else(|p| p.into_inner()) = Some(sender);
        }
        self.hub.publish(
            self.id,
            WatchState::Code {
                code: exchange.code.clone(),
                confirm_by_ms: exchange.confirm_by_ms,
            },
        );
        tracing::info!(target: "runtime",
            "computer pairing window {}: code shown; waiting up to 120 s for both operators", self.id);
        let mut local: Option<&'static str> = None;
        let mut peer_confirmed = false;
        let mut answered = false;
        loop {
            if let (Some(confirmed_with), true) = (local, peer_confirmed) {
                return self.grant(&exchange, confirmed_with, cancel).await;
            }
            enum Event {
                Answer(Option<OperatorAnswer>),
                Frame(Result<CpairFrame, ReadEnd>),
            }
            let event = tokio::select! {
                biased;
                () = cancel.cancelled() => return self.end_window_gone().await,
                () = tokio::time::sleep_until(exchange.deadline) => {
                    return self.end(Some(ByeCode::Expired), CpairState::Expired, "here").await;
                }
                answer = &mut answers, if !answered => Event::Answer(answer.ok()),
                frame = self.frames.next(&mut self.noise, &mut self.stream) => Event::Frame(frame),
            };
            match event {
                Event::Answer(answer) => {
                    answered = true;
                    match answer {
                        Some(OperatorAnswer::Match { confirmed_with }) => {
                            if !self.send(CpairFrame::Confirm { matched: true }).await {
                                return self.end(None, CpairState::Failed, "peer_failed").await;
                            }
                            local = Some(confirmed_with);
                        }
                        Some(OperatorAnswer::NoMatch) => {
                            self.send(CpairFrame::Confirm { matched: false }).await;
                            return self
                                .end(Some(ByeCode::Declined), CpairState::Declined, "here")
                                .await;
                        }
                        // The answer couldn't be collected, or its slot was
                        // dropped unanswered.
                        Some(OperatorAnswer::Failed) | None => {
                            return self
                                .end(Some(ByeCode::Failed), CpairState::Failed, "confirm_failed")
                                .await;
                        }
                    }
                }
                Event::Frame(Ok(CpairFrame::Confirm { matched })) if !peer_confirmed => {
                    if !matched {
                        // The peer's operator said no: grant nothing.
                        return self.end(None, CpairState::Declined, "peer").await;
                    }
                    peer_confirmed = true;
                    if local.is_none() {
                        self.hub.publish(
                            self.id,
                            WatchState::PeerConfirmed {
                                code: exchange.code.clone(),
                                confirm_by_ms: exchange.confirm_by_ms,
                            },
                        );
                    }
                }
                Event::Frame(Ok(CpairFrame::Bye(code))) => return self.peer_bye(code).await,
                Event::Frame(Err(ReadEnd::Lost)) => {
                    return self.end(None, CpairState::Failed, "peer_failed").await
                }
                // Anything else is refused: a repeated confirm, a result
                // before our grant could even start, or a frame from an
                // earlier step.
                Event::Frame(_) => {
                    return self
                        .end(Some(ByeCode::Failed), CpairState::Failed, "protocol")
                        .await
                }
            }
        }
    }

    /// Both operators said match: run the pinned grant, then send
    /// `pairing_result` and close per §3.8.
    async fn grant(
        &mut self,
        exchange: &Exchange,
        confirmed_with: &'static str,
        cancel: CancellationToken,
    ) {
        if cancel.is_cancelled() {
            return self.end_window_gone().await;
        }
        let Ok(peer_mid) = MachineId::parse(&hex::encode(exchange.peer_mid)) else {
            return self
                .end(Some(ByeCode::Failed), CpairState::Failed, "protocol")
                .await;
        };
        let outcome = self
            .commit_grant(peer_mid, exchange.own_mid.clone(), confirmed_with)
            .await;
        match outcome {
            Some(CpairGrantOutcome::Granted) => {}
            Some(CpairGrantOutcome::GrantedJournalRepairFailed(reason)) => {
                tracing::warn!(target: "runtime",
                    "computer pairing window {}: trust granted; journal repair failed: {reason}; a future trust import will retire this peer, so re-pair after fixing the journal", self.id);
            }
            Some(CpairGrantOutcome::Refused(reason)) => {
                tracing::warn!(target: "runtime",
                    "computer pairing window {}: grant refused: {reason}", self.id);
                let bye = match self.hub.store.cpair_window(self.id, now_ms()) {
                    Ok(Some(row)) if row.state == CpairState::Expired => ByeCode::Expired,
                    _ => ByeCode::Failed,
                };
                self.send(CpairFrame::Bye(bye)).await;
                return self.hub.publish_end(self.id);
            }
            None => {
                self.send(CpairFrame::Bye(ByeCode::Failed)).await;
                return self.hub.publish_end(self.id);
            }
        }
        tracing::info!(target: "runtime",
            "computer pairing window {}: {} paired as a computer", self.id, display_name(&self.window));
        self.hub.publish_end(self.id);
        // Sent only after the grant committed. No bye follows it.
        if !self.send(CpairFrame::Granted).await {
            return;
        }
        // Close once the peer's pairing_result or bye arrives, or at the
        // deadline. Nothing it sends now can change this side's grant.
        let _ = tokio::time::timeout_at(
            exchange.deadline,
            self.frames.next(&mut self.noise, &mut self.stream),
        )
        .await;
    }

    /// The grant transaction, with the profile entry around it: a pending
    /// entry with no permission group is published first, the store grant
    /// commits, then only that entry's marker is removed (or the entry, when
    /// the grant was refused), under the profile writer lock.
    async fn commit_grant(
        &mut self,
        peer_mid: MachineId,
        own_mid: MachineId,
        confirmed_with: &'static str,
    ) -> Option<CpairGrantOutcome> {
        let store = Arc::clone(&self.hub.store);
        let (id, generation, attempt) = (self.id, self.window.generation, self.attempt.clone());
        let peer = self.window.target;
        let name = display_name(&self.window);
        let owner = attempt.clone();
        let grant = move |store: &FedStore| {
            store.cpair_grant(
                id,
                generation,
                &attempt,
                peer,
                &own_mid,
                &peer_mid,
                confirmed_with,
                now_ms(),
            )
        };
        let profile = self
            .hub
            .config
            .get()
            .and_then(|config| config.profile.as_ref());
        let Some(profile) = profile else {
            return tokio::task::spawn_blocking(move || grant(&store).ok())
                .await
                .ok()
                .flatten();
        };
        let guard = Arc::clone(&profile.lock).lock_owned().await;
        let (path, store_path) = (profile.path.clone(), profile.store_path.clone());
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            if let Err(error) =
                crate::cli::computer_pair::add_pending_peer(&path, &store_path, peer, &name)
            {
                tracing::warn!(target: "runtime",
                    "computer pairing window {id}: could not add the profile entry: {error}");
                let _ = store.cpair_end(
                    id,
                    Some(&owner),
                    CpairState::Failed,
                    "device_changed",
                    now_ms(),
                );
                return Some(CpairGrantOutcome::Refused(
                    "the profile entry could not be added",
                ));
            }
            let outcome = grant(&store);
            let granted = matches!(
                outcome,
                Ok(CpairGrantOutcome::Granted | CpairGrantOutcome::GrantedJournalRepairFailed(_))
            );
            if let Err(error) =
                crate::cli::computer_pair::settle_pending_peer(&path, &store_path, peer, granted)
            {
                tracing::warn!(target: "runtime",
                    "computer pairing window {id}: could not settle the profile entry: {error}");
            }
            outcome.ok()
        })
        .await
        .ok()
        .flatten()
    }
}

/// The dialer: try the target's direct candidates, then the relay, until
/// one attempt owns the window or the window ends. The acceptor never runs
/// this.
async fn dial_loop(hub: Arc<CpairHub>, live: Arc<LiveWindow>) {
    let Some(config) = hub.config.get() else {
        return;
    };
    let window = live.window.clone();
    let mut last_relay: Option<Instant> = None;
    loop {
        if live.cancel.is_cancelled() {
            return;
        }
        let store = Arc::clone(&hub.store);
        let id = window.id;
        let target = window.target;
        let still_open = tokio::task::spawn_blocking(move || {
            store
                .cpair_window(id, now_ms())
                .ok()
                .flatten()
                .is_some_and(|row| row.state == CpairState::Open)
        })
        .await
        .unwrap_or(false);
        if !still_open {
            hub.publish_end(id);
            return;
        }
        let store = Arc::clone(&hub.store);
        let candidates: Vec<String> = tokio::task::spawn_blocking(move || {
            crate::runtime::cpair_direct_candidates(&store, target, now_ms())
                .into_iter()
                .map(|candidate| candidate.addr)
                .collect()
        })
        .await
        .unwrap_or_default();
        #[cfg(test)]
        let candidates = {
            hub.test_hooks
                .dial_passes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            hub.test_hooks
                .direct_candidates
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
                .unwrap_or(candidates)
        };
        let relay_due = config.relay_control.is_some()
            && last_relay.is_none_or(|at| at.elapsed() >= RELAY_RETRY);
        if !candidates.is_empty() || relay_due {
            hub.publish(id, WatchState::Connecting);
        }
        for candidate in candidates {
            if live.cancel.is_cancelled() {
                return;
            }
            let Some((stream, noise)) = dial_direct(&config.keypair, target, &candidate).await
            else {
                continue;
            };
            if attempt(&hub, &window, stream, noise).await == SessionResult::Owned {
                return;
            }
        }
        if relay_due {
            last_relay = Some(Instant::now());
            if let Some((stream, noise)) = dial_relay(&hub, config, target).await {
                if attempt(&hub, &window, stream, noise).await == SessionResult::Owned {
                    return;
                }
            }
        }
        hub.publish(id, WatchState::WaitingForDevice);
        tokio::select! {
            () = live.cancel.cancelled() => return,
            () = tokio::time::sleep(DIAL_RETRY) => {}
        }
    }
}

trait CpairStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> CpairStream for T {}

async fn attempt(
    hub: &Arc<CpairHub>,
    window: &CpairWindow,
    stream: Box<dyn CpairStream>,
    noise: NoiseSession,
) -> SessionResult {
    let spec = SessionSpec {
        window: window.clone(),
        attempt: uuid::Uuid::new_v4().to_string(),
        hold: None,
    };
    run_session(Arc::clone(hub), stream, noise, spec).await
}

async fn dial_direct(
    keypair: &DeviceKeypair,
    target: PublicKey,
    addr: &str,
) -> Option<(Box<dyn CpairStream>, NoiseSession)> {
    let mut stream = tokio::time::timeout(DIRECT_DIAL_BUDGET, tokio::net::TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let _ = stream.set_nodelay(true);
    let noise = tokio::time::timeout(
        DIRECT_DIAL_BUDGET,
        fed_core::transport::initiate_computer_pairing(&mut stream, keypair, target),
    )
    .await
    .ok()?
    .ok()?;
    Some((Box::new(stream), noise))
}

async fn dial_relay(
    hub: &CpairHub,
    config: &CpairConfig,
    target: PublicKey,
) -> Option<(Box<dyn CpairStream>, NoiseSession)> {
    let control = config.relay_control.as_ref()?;
    let ticket =
        match tokio::time::timeout(Duration::from_secs(10), control.request_grant(target)).await {
            Ok(Ok(ticket)) => ticket,
            Ok(Err(error)) => {
                tracing::debug!(target: "runtime", "computer pairing relay grant failed: {error}");
                return None;
            }
            Err(_) => return None,
        };
    if RelayNoiseRole::for_side(ticket.grant.side) != RelayNoiseRole::Initiator {
        return None;
    }
    let mut carrier = crate::rdv_relay::connect_relay_carrier_for_pairing(
        &config.keypair,
        target,
        &ticket,
        Some(&hub.store),
    )
    .await
    .ok()?;
    let noise =
        fed_core::transport::initiate_computer_pairing(&mut carrier, &config.keypair, target)
            .await
            .ok()?;
    Some((Box::new(carrier), noise))
}

/// Whether an operator-confirmation refusal is the daemon saying this
/// platform has no operator prompt. Then the direct caller's own typed answer
/// counts as the operator act, and the watch reports the pairing as
/// `confirmed_with: "typed"` so the product can say so.
///
/// Only `PresenceUnsupportedPlatform` counts: the SDK returns it only when
/// the daemon answers `operator_presence_unavailable` with
/// `reason: "unsupported_platform"`. Everything else fails closed, above all
/// `PresenceUnavailable`, which also covers a dropped daemon connection, a
/// timeout and a malformed reply; none of those may ever count as consent.
/// The enum is non-exhaustive, so a variant added later fails closed too.
pub fn presence_unavailable_is_platform_absence(
    error: &subc_client_rs::OperatorConfirmError,
) -> bool {
    use subc_client_rs::OperatorConfirmError as E;
    match error {
        E::PresenceUnsupportedPlatform => true,
        E::Declined
        | E::Backoff { .. }
        | E::PresenceUnavailable
        | E::SummaryInvalid
        | E::OperationInvalid
        | E::NotPermitted
        | E::Unsupported => false,
        _ => false,
    }
}

#[cfg(test)]
#[path = "cpair_runtime_tests.rs"]
mod tests;

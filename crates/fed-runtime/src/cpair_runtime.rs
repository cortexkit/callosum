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
//! [`try_accept_trial`], which follows the §3.8 responder order; the dialer gets
//! there from [`dial_loop`], which tries the target's direct addresses and the
//! relay beside each other until one attempt owns the window.

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex as StdMutex, OnceLock,
    },
    time::Duration,
};

use fed_core::{
    cpair::{
        code, commit_matches, commitment, ByeCode, CpairFrame, MachineId as MidBytes, Nonce, Role,
        CONFIRM_DEADLINE_MS, CPAIR_HEADER_MAX, MESSAGE_1_LEN,
    },
    identity::{DeviceKeypair, PublicKey},
    pairing::{authenticate_plain_message1, display_safe},
    transport::{NoiseSession, RecordReader, TransportError},
};
use serde::Serialize;
use subc_protocol::MachineId;
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite},
    sync::{oneshot, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use crate::{
    qr_pairing::now_ms,
    rdv_relay::{
        RelayCarrier, RelayControlError, RelayControlHandle, RelayDialError, RelayGrantTicket,
        RelayNoiseRole,
    },
    store::{
        CpairGrantOutcome, CpairMachineHolder, CpairOpenRefusal, CpairState, CpairWindow, FedStore,
        OldDevice, PairingAllows,
    },
};

/// §3.4's handshake deadline, which on the acceptor runs from accept to the
/// claim: `pair_commit` must arrive within it.
pub(crate) const HOLD_DEADLINE: Duration = fed_core::transport::HANDSHAKE_TIMEOUT;
/// Pause between dial passes while no attempt owns the window.
const DIAL_RETRY: Duration = Duration::from_secs(2);
/// Pause between tries to end a window whose time is over while the store can't
/// be written. That can last, for example while the disk is full.
const WINDOW_END_RETRY: Duration = Duration::from_secs(30);
/// How long the direct addresses are tried before the relay is asked, too. Two
/// computers in one network need no relay, and one of them answers well within
/// this time. Computers in different networks only know useless private
/// addresses of each other, and each of those can take its whole budget.
const RELAY_HEAD_START: Duration = Duration::from_secs(2);
/// The relay is asked for a pipe at most this often while dialing.
const RELAY_RETRY: Duration = Duration::from_secs(10);
/// How long the dialer waits in a pipe for the other computer. That one can
/// only come while its own window is open, and a pipe opened before that stays
/// empty until its grant ends after a minute. So the dialer soon asks for a new
/// one: two people never start at the same moment.
const RELAY_PEER_WAIT: Duration = Duration::from_secs(10);
/// How often the acceptor tries again to hold its window for a handshake from
/// a relay pipe, while another connection holds it.
const HOLD_RETRY: Duration = Duration::from_millis(200);
/// How long the account service has to grant a relay pipe.
const RELAY_GRANT_WAIT: Duration = Duration::from_secs(10);
/// A direct dial's connect and handshake each get this long.
const DIRECT_DIAL_BUDGET: Duration = Duration::from_secs(5);
/// A frame write gets this long before the session is treated as lost.
const WRITE_BUDGET: Duration = Duration::from_secs(5);
/// After the frame that ends an attempt, the peer gets this long to close first.
const PEER_READ_BUDGET: Duration = Duration::from_secs(2);

/// What a watcher of a window sees (`callosum.pairing_computer_watch`). The
/// last four are terminal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum WatchState {
    /// No attempt is in progress: the dialer has nothing to reach yet, or
    /// the acceptor waits for the other computer to dial.
    WaitingForDevice {
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        peer_still_paired: bool,
    },
    /// A dial is under way but the target has not answered the pairing handshake.
    #[serde(rename = "connecting")]
    Dialing {
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        peer_still_paired: bool,
    },
    /// The pairing handshake succeeded but no code is shown yet.
    Connecting,
    /// The code to compare, rendered `NNN NNN`, and when the confirmation
    /// deadline ends: 120 s after the claim, and after the first yes 120 s after
    /// that. If this computer's operator is the first, the same code comes again
    /// with the later time.
    ///
    /// `also_pairs` names this computer's other computers: it introduces the
    /// new one to them (fed-wire §3.12). It's missing if there are none.
    Code {
        code: String,
        confirm_by_ms: u64,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        also_pairs: Vec<OtherComputer>,
    },
    /// The other computer's operator said the codes match; this one hasn't
    /// answered yet. The code stays on screen.
    PeerConfirmed {
        code: String,
        confirm_by_ms: u64,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        also_pairs: Vec<OtherComputer>,
    },
    /// The local grant committed. `confirmed_with` is `prompt` when the
    /// daemon's operator prompt approved it, `typed` when the platform has no
    /// prompt and the direct caller's own answer stood.
    Paired {
        name: String,
        confirmed_with: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        took_place_of: Option<OldDevice>,
    },
    /// `by` is `here` or `peer`.
    Declined { by: String },
    /// `by` is `here` (deadline, cancel or replacement here) or `peer`.
    Expired { by: String },
    /// One of `commit_mismatch`, `protocol`, `device_changed`,
    /// `confirm_failed`, `peer_failed`, `interrupted`, `grant_withdrawn`,
    /// `machine_already_paired`. Only the last has an `old_device`: the one that
    /// must be unpaired first, unless it's gone by now. Or it has `this_computer`:
    /// the id is this computer's own.
    Failed {
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        old_device: Option<OldDevice>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        this_computer: bool,
    },
}

/// A computer that is paired with this one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OtherComputer {
    pub fingerprint: String,
    /// Safe to show.
    pub name: String,
}

impl WatchState {
    const WAITING: Self = Self::WaitingForDevice {
        peer_still_paired: false,
    };

    pub(crate) fn for_watch(&self) -> Self {
        match self {
            // Without a hint, both stages of connecting are the same notice.
            Self::Dialing {
                peer_still_paired: false,
            } => Self::Connecting,
            state => state.clone(),
        }
    }

    fn failed(reason: &str) -> Self {
        Self::Failed {
            reason: reason.into(),
            old_device: None,
            this_computer: false,
        }
    }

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
        self.bytes_with_target(None)
    }

    pub(crate) fn needs_cause_target(&self) -> bool {
        matches!(self, Self::Failed { reason, .. }
            if matches!(reason.as_str(), "machine_already_paired" | "peer_failed"))
    }

    pub(crate) fn bytes_with_target(&self, target: Option<fed_core::causes::Value>) -> Vec<u8> {
        use fed_core::causes;
        let cause = match self {
            Self::Declined { by } => Some(causes::pairing_declined(match by.as_str() {
                "here" => "here",
                "peer" => "there",
                _ => "unknown",
            })),
            Self::Expired { .. } => Some(causes::pairing_over()),
            Self::Failed { reason, .. } => match reason.as_str() {
                "confirm_failed" => None,
                "device_changed" | "grant_withdrawn" => Some(causes::device_changed()),
                "interrupted" => Some(causes::pairing_interrupted()),
                "peer_failed" => {
                    Some(target.map_or_else(causes::pairing_failed, causes::pairing_failed_there))
                }
                "machine_already_paired" => target.map(causes::same_computer_id),
                _ => Some(causes::pairing_failed()),
            },
            _ => None,
        };
        crate::cause_reply::state_bytes(self, cause)
    }

    /// The terminal state an attempt ending as `state` with `detail` shows,
    /// as the store would record it.
    fn terminal(state: CpairState, detail: &str) -> Self {
        match state {
            CpairState::Declined => Self::Declined { by: detail.into() },
            CpairState::Expired => Self::Expired { by: detail.into() },
            _ => Self::failed(detail),
        }
    }

    /// How a window stored as `row` looks to a watcher with no live session
    /// to ask (an ended window, or one from before a restart).
    pub fn from_window(row: &CpairWindow) -> Self {
        let detail = || row.end_detail.clone().unwrap_or_else(|| "here".into());
        match row.state {
            CpairState::Open => Self::WAITING,
            CpairState::Held | CpairState::Owned | CpairState::Consumed => Self::Connecting,
            CpairState::Granted
                if row.end_detail.as_deref() == Some(crate::store::GRANT_WITHDRAWN) =>
            {
                Self::failed(crate::store::GRANT_WITHDRAWN)
            }
            CpairState::Granted => Self::Paired {
                name: display_name(row),
                confirmed_with: row.end_detail.clone().unwrap_or_else(|| "prompt".into()),
                took_place_of: row.old_device.clone(),
            },
            CpairState::Declined => Self::Declined { by: detail() },
            CpairState::Expired => Self::Expired { by: detail() },
            CpairState::Failed => Self::Failed {
                reason: row
                    .end_detail
                    .clone()
                    .unwrap_or_else(|| "interrupted".into()),
                old_device: row.old_device.clone(),
                this_computer: row.is_with_a_copy(),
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
    Match {
        confirmed_with: &'static str,
        allows: PairingAllows,
    },
    /// The same answer with consent bound to the old device's full public key.
    Replace {
        confirmed_with: &'static str,
        allows: PairingAllows,
        old: PublicKey,
    },
    /// "They don't match".
    NoMatch,
    /// The answer couldn't be collected: the prompt was refused, broke or
    /// timed out.
    Failed,
}

/// What the hub needs from the running daemon. Set once at startup.
pub struct CpairConfig {
    pub keypair: Arc<DeviceKeypair>,
    pub relay_control: Option<RelayControlHandle>,
    pub shutdown: CancellationToken,
}

struct LiveWindow {
    window: CpairWindow,
    status: watch::Sender<WatchState>,
    cancel: CancellationToken,
    answer: StdMutex<Option<oneshot::Sender<OperatorAnswer>>>,
    /// Set only after the pairing frames have passed verification. The holder
    /// of the claimed ID is always looked up again, not kept in the window.
    transcript_ids: OnceLock<(MachineId, MachineId)>,
    /// How many acceptor attempts have sent message 2 for this window. An
    /// attempt that ends without owning the window may put the watchers
    /// back to waiting only while it is still the latest one; a later
    /// attempt's state must not be overwritten. The lock is held across
    /// each update and the status publish that goes with it.
    attempts: StdMutex<u64>,
    /// Cancelled once an acceptor attempt owns the window.
    taken: CancellationToken,
    /// Ends the wait for the hold in the setup of the newest relay grant.
    relay_wait: StdMutex<CancellationToken>,
    /// Why ways to the other computer didn't work, as far as the log says so
    /// already. The dialer tries again every few seconds, so each reason gets
    /// one line per window.
    logged: StdMutex<HashSet<String>>,
}

impl LiveWindow {
    fn note_paired_session(&self, now: u64) {
        self.status.send_if_modified(|state| {
            if self.cancel.is_cancelled() || now >= self.window.expires_at_ms {
                return false;
            }
            match state {
                WatchState::WaitingForDevice { peer_still_paired }
                | WatchState::Dialing { peer_still_paired } => {
                    !std::mem::replace(peer_still_paired, true)
                }
                _ => false,
            }
        });
    }

    // Keep an observed session dial across retries that have not yet reached
    // the other computer. A completed pairing handshake publishes Connecting.
    fn publish_dial_status(&self, dialing: bool) {
        self.status.send_if_modified(|state| {
            let peer_still_paired = match state {
                WatchState::WaitingForDevice { peer_still_paired }
                | WatchState::Dialing { peer_still_paired } => *peer_still_paired,
                WatchState::Connecting => false,
                _ => return false,
            };
            let next = if dialing {
                WatchState::Dialing { peer_still_paired }
            } else {
                WatchState::WaitingForDevice { peer_still_paired }
            };
            if *state == next {
                return false;
            }
            *state = next;
            true
        });
    }

    /// The token that ends the wait of a relay grant that just came. The grant
    /// before it stops waiting: the dialer asks for a new pipe only after it
    /// gave up the old one.
    fn newest_relay_wait(&self) -> CancellationToken {
        let newest = CancellationToken::new();
        let mut current = self.relay_wait.lock().unwrap_or_else(|p| p.into_inner());
        std::mem::replace(&mut *current, newest.clone()).cancel();
        newest
    }

    /// Whether the log of this window doesn't have `reason` yet.
    fn is_new_reason(&self, reason: String) -> bool {
        self.logged
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(reason)
    }

    fn log_relay_failure(&self, failure: &RelayFailure) {
        if !self.is_new_reason(failure.log_key()) {
            return;
        }
        let window_id = self.window.id;
        let RelayFailure {
            reason,
            code,
            detail,
        } = failure;
        let (code, detail) = (code.as_deref(), detail.as_deref());
        match self.window.role {
            Role::Dialer => tracing::info!(target: "runtime", window_id, reason, code, detail,
                "the relay did not connect a computer pairing; trying again"),
            Role::Acceptor => tracing::info!(target: "runtime", window_id, reason, code, detail,
                "the relay connection of a computer pairing failed; waiting for the next one"),
        }
    }
}

/// How a connection reaches the other computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Via {
    Direct,
    Relay,
}

impl Via {
    fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Relay => "relay",
        }
    }
}

/// Why the relay didn't connect the two computers, in a form that the log may
/// show. The texts of the errors behind it can have the relay's URL.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RelayFailure {
    reason: &'static str,
    /// The refusal code of the account service, or the relay's close code.
    code: Option<String>,
    detail: Option<String>,
}

impl RelayFailure {
    fn because(reason: &'static str) -> Self {
        Self {
            reason,
            code: None,
            detail: None,
        }
    }

    fn from_control(error: &RelayControlError) -> Self {
        Self::because(match error {
            RelayControlError::Refused { code, message, .. } => {
                return Self {
                    reason: "refused_by_service",
                    code: Some(loggable_code(code)),
                    detail: Some(loggable_text(message)),
                }
            }
            RelayControlError::Unavailable | RelayControlError::Disconnected => {
                "no_account_connection"
            }
            RelayControlError::DuplicatePending => "request_already_open",
            RelayControlError::Protocol(_) => "service_protocol",
            RelayControlError::GrantWaitExpired => "no_grant_in_time",
            RelayControlError::AdmissionRefused => "not_admitted",
        })
    }

    fn from_dial(error: &RelayDialError) -> Self {
        Self::because(match error {
            RelayDialError::RelayClosed {
                code,
                reason,
                stage,
            } => {
                return Self {
                    reason: "relay_closed",
                    code: code.map(|code| code.to_string()),
                    detail: Some(match reason {
                        Some(reason) => format!("{} during {stage}", loggable_text(reason)),
                        None => format!("during {stage}"),
                    }),
                }
            }
            RelayDialError::BadGrant(_) => "unusable_grant",
            RelayDialError::WebSocket(_) => "relay_connection_failed",
            RelayDialError::Protocol(_) => "relay_protocol",
            RelayDialError::Terminal(_) => "account_ended",
            RelayDialError::ReadyTimeout => "other_computer_absent",
            RelayDialError::Pop(_) | RelayDialError::PopProvider(_) => "key_proof_failed",
            RelayDialError::Noise(_) | RelayDialError::NoiseProvider(_) => "handshake_failed",
        })
    }

    /// Why a handshake in an open pipe failed.
    fn from_handshake(error: &TransportError) -> Self {
        let detail = match error {
            TransportError::HandshakeTimeout => "no answer in time",
            TransportError::WsClosed { .. } => "the pipe closed",
            // How the other computer's zero-byte refusal reads.
            TransportError::Io(_) => "the connection ended",
            TransportError::Provider(_) => "this computer's key could not be used",
            _ => "a message was not valid",
        };
        Self {
            reason: "handshake_failed",
            code: None,
            detail: Some(detail.into()),
        }
    }

    /// What makes this reason a different one from those in the log. A number
    /// in the service's text, such as the seconds to wait, doesn't.
    fn log_key(&self) -> String {
        let detail: String = self
            .detail
            .iter()
            .flat_map(|detail| detail.chars())
            .filter(|c| !c.is_ascii_digit())
            .collect();
        let code = self.code.as_deref().unwrap_or_default();
        format!("relay {} {code} {detail}", self.reason)
    }
}

/// A code that the account service sent, if it is one lowercase word.
fn loggable_code(code: &str) -> String {
    let word = (1..=64).contains(&code.len())
        && code
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'));
    if word { code } else { "unrecognized" }.into()
}

/// A sentence from the account service for the log: one short line, without
/// the words that could be a URL, a network address, a key or a token.
fn loggable_text(text: &str) -> String {
    const LONGEST: usize = 200;
    // A key or a token is longer than the words of a sentence.
    const LONGEST_WORD: usize = 24;
    let hidden = |word: &str| {
        // Host names and network addresses go on after a dot or a colon, while
        // a sentence has a space there.
        let goes_on = word
            .as_bytes()
            .windows(2)
            .any(|pair| matches!(pair, [b'.' | b':', next] if next.is_ascii_alphanumeric()));
        goes_on
            || word.contains("://")
            || word.contains("::")
            || word.chars().count() > LONGEST_WORD
    };
    let words: Vec<String> = text
        .split_whitespace()
        .map(|word| match hidden(word) {
            true => "(hidden)".into(),
            false => display_safe(word),
        })
        .collect();
    words.join(" ").chars().take(LONGEST).collect()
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
    window_ended: CancellationToken,
}

impl AnswerSlot {
    /// Hand the answer to the session. False when the session ended first.
    pub fn answer(self, answer: OperatorAnswer) -> bool {
        self.sender.send(answer).is_ok()
    }

    /// Resolves once no answer can reach the attempt: its window was
    /// cancelled, replaced or retired, or its session stopped listening
    /// (the code's deadline passed, or the peer declined or disconnected).
    pub async fn ended(&mut self) {
        tokio::select! {
            () = self.window_ended.cancelled() => {}
            () = self.sender.closed() => {}
        }
    }
}

/// A window read from the store to publish how it ended.
type WindowRead = Result<Option<CpairWindow>, cortexkit_store::StoreError>;

/// This computer's computer pairing state.
pub struct CpairHub {
    store: Arc<FedStore>,
    grant_publisher: Arc<crate::runtime::GrantPublisher>,
    live: StdMutex<HashMap<i64, Arc<LiveWindow>>>,
    config: OnceLock<CpairConfig>,
    /// Held across every open and cancel, from the store write to the live
    /// registration, so an older open can never retire a newer window.
    windows: StdMutex<()>,
    /// Tells every open window to look whether its time is over.
    pub(crate) clock_looks: watch::Sender<()>,
    /// Every pairing task: dial loops, sessions, relay grants and window
    /// timers. Each watches its window's cancellation, which shutdown also
    /// cancels, and main waits for them, up to its shutdown budget, during
    /// teardown.
    tasks: tokio_util::task::TaskTracker,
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
    /// Make the next read of a window's state fail as a store error would.
    pub(crate) fail_window_read: std::sync::atomic::AtomicBool,
    /// Make so many ends of a window by its timer fail as a store error would.
    pub(crate) fail_window_expiry: std::sync::atomic::AtomicUsize,
    /// Don't start the dial loop, so a test drives the dialer's attempts.
    pub(crate) no_dial: std::sync::atomic::AtomicBool,
    /// Sleep this long in the hold's blocking write, before it runs.
    pub(crate) hold_write_delay: StdMutex<Option<Duration>>,
    /// Make the consumed mark fail as a store error would.
    pub(crate) fail_consume: std::sync::atomic::AtomicBool,
    /// Pause one `open` after its store write: signal the first sender,
    /// then wait for the second.
    pub(crate) open_pause:
        StdMutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    /// Dial loops running now.
    pub(crate) dial_loops: std::sync::atomic::AtomicIsize,
    /// Runs once, in place of nothing, just before the store read that
    /// publishes how a window ended, so a test can hold that read.
    pub(crate) window_end_read_park: StdMutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Acceptor attempts that released their hold without `pair_commit`
    /// and have finished publishing.
    pub(crate) hold_lapses_settled: std::sync::atomic::AtomicUsize,
    /// How long the direct addresses are tried before the relay, in place of
    /// [`RELAY_HEAD_START`].
    pub(crate) relay_head_start: StdMutex<Option<Duration>>,
    /// Relay setups that found the window held and wait for it now.
    pub(crate) hold_waits: std::sync::atomic::AtomicIsize,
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

    fn relay_head_start(&self) -> Duration {
        #[cfg(test)]
        if let Some(head_start) = *self
            .test_hooks
            .relay_head_start
            .lock()
            .unwrap_or_else(|p| p.into_inner())
        {
            return head_start;
        }
        RELAY_HEAD_START
    }

    /// Whether the store has the window open, so that no attempt holds or
    /// owns it. `None` if the store couldn't be read, which says nothing about
    /// the window.
    async fn window_is_open(&self, id: i64) -> Option<bool> {
        #[cfg(test)]
        if self
            .test_hooks
            .fail_window_read
            .swap(false, Ordering::SeqCst)
        {
            return None;
        }
        let store = Arc::clone(&self.store);
        let read = crate::blocking::run_blocking("pairing window state", move || {
            store.cpair_window(id, now_ms())
        })
        .await;
        let error = match read {
            Ok(Ok(row)) => return Some(row.is_some_and(|row| row.state == CpairState::Open)),
            Ok(Err(error)) => error.to_string(),
            Err(error) => error.to_string(),
        };
        tracing::warn!(target: "runtime", window_id = id, %error,
            "could not read a computer pairing window");
        None
    }

    fn shutting_down(&self) -> bool {
        self.config
            .get()
            .is_some_and(|config| config.shutdown.is_cancelled())
    }

    /// Run a pairing task under the hub, so shutdown can drain it.
    pub(crate) fn spawn_tracked<F>(&self, task: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.tasks.spawn(task);
    }

    /// Wait up to `budget` for every pairing task to end after shutdown was
    /// cancelled: each releases its hold or fails its owned window first.
    /// Returns whether all of them ended.
    pub async fn drain(&self, budget: Duration) -> bool {
        self.tasks.close();
        tokio::time::timeout(budget, self.tasks.wait())
            .await
            .is_ok()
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
        Self::with_grant_publisher(store, Arc::default())
    }

    pub(crate) fn with_grant_publisher(
        store: Arc<FedStore>,
        grant_publisher: Arc<crate::runtime::GrantPublisher>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            grant_publisher,
            live: StdMutex::new(HashMap::new()),
            config: OnceLock::new(),
            windows: StdMutex::new(()),
            clock_looks: watch::Sender::default(),
            tasks: tokio_util::task::TaskTracker::new(),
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
        let _windows = self.windows.lock().unwrap_or_else(|p| p.into_inner());
        if let Ok(Some(row)) = self.store.cpair_active(now_ms()) {
            if row.state == CpairState::Open {
                self.register(row);
            }
        }
    }

    pub(crate) fn own_key(&self) -> Option<PublicKey> {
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
        // One open at a time, from the store write to the registration.
        let _windows = self.windows.lock().unwrap_or_else(|p| p.into_inner());
        let row = match self.store.cpair_open(own, target, self.clock_ms()) {
            Ok(Ok(row)) => row,
            Ok(Err(refusal)) => return Err(CpairOpenError::Refused(refusal)),
            Err(error) => return Err(CpairOpenError::Store(error.to_string())),
        };
        #[cfg(test)]
        if let Some((reached, resume)) = self
            .test_hooks
            .open_pause
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = reached.send(());
            let _ = resume.recv_timeout(Duration::from_secs(30));
        }
        // The store ended the older window; end its sessions and watchers.
        // Only older generations are retired, so this open can't end a
        // window opened after it.
        let older: Vec<i64> = self
            .live()
            .iter()
            .filter(|(_, live)| live.window.generation < row.generation)
            .map(|(id, _)| *id)
            .collect();
        for id in older {
            self.retire(id);
        }
        self.register(row.clone());
        Ok(row)
    }

    fn register(self: &Arc<Self>, row: CpairWindow) {
        if self
            .live()
            .values()
            .any(|live| live.window.generation > row.generation)
        {
            // A newer window is live; this one already ended in the store.
            return;
        }
        let (status, _) = watch::channel(WatchState::WAITING);
        // Shutdown cancels every window's token, so each pairing task sees
        // shutdown the way it sees the window being replaced or cancelled.
        let cancel = match self.config.get() {
            Some(config) => config.shutdown.child_token(),
            None => CancellationToken::new(),
        };
        let live = Arc::new(LiveWindow {
            window: row.clone(),
            status,
            cancel,
            answer: StdMutex::new(None),
            transcript_ids: OnceLock::new(),
            attempts: StdMutex::new(0),
            taken: CancellationToken::new(),
            relay_wait: StdMutex::new(CancellationToken::new()),
            logged: StdMutex::new(HashSet::new()),
        });
        self.live().insert(row.id, Arc::clone(&live));
        tracing::info!(target: "runtime", window_id = row.id, peer_id = %row.target.fingerprint(),
            name = %display_name(&row), role = row.role.as_str(),
            "opened a computer pairing window");
        // The window ends after its five minutes even when nothing dials it; an
        // owned window ends by its session's deadline. The time here runs on
        // when the clock is set back, so the store must not ask the clock
        // again: it would keep the window open, and its watchers would never
        // hear of an end.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let hub = Arc::downgrade(self);
            let id = row.id;
            let lifetime = Duration::from_millis(row.expires_at_ms.saturating_sub(now_ms()));
            let expires_at_ms = row.expires_at_ms;
            let mut looks = self.clock_looks.subscribe();
            let cancel = live.cancel.clone();
            let _ = runtime;
            let over = {
                let hub = hub.clone();
                async move {
                    let timer = tokio::time::sleep(lifetime);
                    tokio::pin!(timer);
                    loop {
                        tokio::select! {
                            () = &mut timer => return,
                            Ok(()) = looks.changed() => {
                                let now = hub.upgrade().map_or_else(now_ms, |hub| hub.clock_ms());
                                if now >= expires_at_ms {
                                    return;
                                }
                            }
                        }
                    }
                }
            };
            self.tasks.spawn(async move {
                tokio::select! {
                    () = cancel.cancelled() => {}
                    () = over => {
                        let Some(hub) = hub.upgrade() else { return };
                        if hub.end_when_over(id, &cancel).await {
                            hub.publish_end(id).await;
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
        if row.role == Role::Dialer && self.config.get().is_some() {
            let hub = Arc::clone(self);
            self.tasks.spawn(dial_loop(hub, live));
        }
    }

    /// End the windows whose time is over by the wall clock. For the moment when
    /// the computer wakes up: their own timers can have stood still.
    pub(crate) fn look_at_clock(&self) {
        self.clock_looks.send_replace(());
    }

    /// End the window whose five minutes are over, unless an attempt owns it. Returns whether
    /// it has ended. The computer that waits to be called has nothing else that ends its
    /// screen, so a store that couldn't be written is tried again until something else ends
    /// the window. Only the first failure is logged: more lines would push out the ones that
    /// explain what is wrong with the store.
    async fn end_when_over(&self, id: i64, cancel: &CancellationToken) -> bool {
        let mut logged = false;
        loop {
            let store = Arc::clone(&self.store);
            #[cfg(test)]
            let fail = self
                .test_hooks
                .fail_window_expiry
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_ok();
            let ended = crate::blocking::run_blocking("pairing window expiry", move || {
                #[cfg(test)]
                if fail {
                    return Err(cortexkit_store::StoreError::Backend("injected".into()));
                }
                store.cpair_lifetime_over(id, now_ms())
            })
            .await;
            let error = match ended {
                Ok(Ok(over)) => return over,
                Ok(Err(error)) => error.to_string(),
                Err(error) => error.to_string(),
            };
            if !std::mem::replace(&mut logged, true) {
                tracing::warn!(target: "runtime", window_id = id, %error,
                    "could not end a computer pairing window whose time is over; trying again until it works");
            }
            tokio::select! {
                () = cancel.cancelled() => return false,
                () = tokio::time::sleep(WINDOW_END_RETRY) => {}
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
        let _windows = self.windows.lock().unwrap_or_else(|p| p.into_inner());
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

    pub(crate) async fn watch_notice(self: &Arc<Self>, id: i64, state: &WatchState) -> Vec<u8> {
        if matches!(
            state,
            WatchState::Code { .. } | WatchState::PeerConfirmed { .. }
        ) {
            if let Ok(Some((_, takes_place_of))) = self.replacement(id, None).await {
                #[derive(Serialize)]
                struct Notice {
                    #[serde(flatten)]
                    state: WatchState,
                    takes_place_of: OldDevice,
                }
                let mut state = state.clone();
                match &mut state {
                    WatchState::Code { also_pairs, .. }
                    | WatchState::PeerConfirmed { also_pairs, .. } => {
                        also_pairs.retain(|other| other.fingerprint != takes_place_of.fingerprint)
                    }
                    _ => unreachable!("only a state with a code names a replacement"),
                }
                return serde_json::to_vec(&Notice {
                    state,
                    takes_place_of,
                })
                .expect("a pairing notice can be serialized");
            }
        }
        if !state.needs_cause_target() {
            return state.to_bytes();
        }
        let store = Arc::clone(&self.store);
        let target = crate::blocking::run_blocking("pairing watch target", move || {
            let row = store.cpair_window(id, now_ms()).ok().flatten()?;
            Some(fed_core::causes::target(
                &row.target.fingerprint(),
                row.target_name.as_deref(),
            ))
        })
        .await
        .ok()
        .flatten();
        state.bytes_with_target(target)
    }

    pub(crate) fn session_changes(&self) -> Option<watch::Receiver<()>> {
        self.grant_publisher
            .runtime()
            .map(|runtime| runtime.health().hub_sessions().changes())
    }

    /// `Ok(None)` means no other device holds the ID. An ineligible holder,
    /// stale fingerprint or failed check must not silently authorize retirement.
    pub(crate) async fn replacement(
        &self,
        id: i64,
        expected: Option<&str>,
    ) -> Result<Option<(PublicKey, OldDevice)>, ()> {
        let live = self.live_window(id).ok_or(())?;
        let (own, machine) = live.transcript_ids.get().ok_or(())?;
        if own == machine {
            return Err(());
        }
        let store = Arc::clone(&self.store);
        let machine = machine.clone();
        let peer = live.window.target;
        let runtime = self.grant_publisher.runtime();
        let holder =
            crate::blocking::run_blocking("pairing replacement holder", move || {
                match store.cpair_replacement_holder(peer, &machine)? {
                    None => Ok(Ok(None)),
                    Some(CpairMachineHolder::Eligible(old, shown))
                        if runtime.as_ref().is_none_or(|runtime| {
                            runtime.health().hub_sessions().lock_idle(old).is_some()
                        }) =>
                    {
                        Ok(Ok(Some((old, shown))))
                    }
                    _ => Ok(Err(())),
                }
            })
            .await
            .map_err(|_| ())?
            .map_err(|_: cortexkit_store::StoreError| ())??;
        if holder.as_ref().is_some_and(|(_, shown)| {
            expected.is_some_and(|expected| shown.fingerprint != expected)
        }) {
            return Err(());
        }
        Ok(holder)
    }

    fn publish(&self, id: i64, state: WatchState) {
        if let Some(live) = self.live_window(id) {
            live.status.send_replace(state);
        }
    }

    /// An ordinary handshake proved the key but was refused without a reply.
    pub(crate) fn note_refused_session(&self, key: PublicKey) {
        let live = self
            .live()
            .values()
            .find(|live| live.window.target == key)
            .cloned();
        if let Some(live) = live {
            live.note_paired_session(self.clock_ms());
        }
    }

    /// Publish how the store says the window ended, and forget it.
    async fn publish_end(self: &Arc<Self>, id: i64) {
        let ended = self.read_window_end(id).await;
        self.settle_end(id, ended);
    }

    /// An acceptor attempt sent message 2: count it and show it as
    /// connecting. Returns the attempt's number, which it hands back to
    /// [`Self::settle_hold_lapse`] if it ends without owning the window.
    fn begin_attempt(&self, id: i64) -> u64 {
        let Some(live) = self.live_window(id) else {
            return 0;
        };
        let mut attempts = live.attempts.lock().unwrap_or_else(|p| p.into_inner());
        *attempts += 1;
        live.status.send_replace(WatchState::Connecting);
        *attempts
    }

    /// An acceptor attempt numbered `attempt` released its hold without a
    /// `pair_commit`. If the window ended, publish how; otherwise go back to
    /// waiting, but only while no attempt owns the window and no later
    /// attempt has sent message 2. A later attempt may already be showing
    /// its code, and the operator's answer depends on that code staying on
    /// screen.
    fn settle_hold_lapse(&self, id: i64, attempt: u64, ended: Option<WindowRead>) {
        let unowned = match &ended {
            Some(Ok(Some(row))) if row.state.is_active() => {
                matches!(row.state, CpairState::Open | CpairState::Held)
            }
            _ => return self.settle_end(id, ended),
        };
        if !unowned {
            return;
        }
        if let Some(live) = self.live_window(id) {
            let attempts = live.attempts.lock().unwrap_or_else(|p| p.into_inner());
            if *attempts == attempt {
                live.status.send_replace(WatchState::WAITING);
            }
        }
    }

    /// [`Self::publish_end`] from a window already read by
    /// [`Self::read_window_end`], so a session can read before it sends its
    /// bye and publish right after it.
    fn settle_end(&self, id: i64, ended: Option<WindowRead>) {
        let state = match ended {
            Some(Ok(Some(row))) if !row.state.is_active() => WatchState::from_window(&row),
            Some(Ok(Some(_))) => {
                // An attempt ended without ending the window (a hold that
                // lapsed): back to waiting.
                self.publish(id, WatchState::WAITING);
                return;
            }
            _ => WatchState::Expired { by: "here".into() },
        };
        if let Some(live) = self.live().remove(&id) {
            live.cancel.cancel();
            live.status.send_replace(state);
        }
    }

    /// Publish how an owned attempt ended and forget the window: the stored
    /// end when `ended` (read by [`Self::read_window_end`]) has one, or
    /// `fallback` when the store couldn't record it. Unlike
    /// [`Self::settle_end`], never goes back to waiting.
    fn settle_terminal(&self, id: i64, ended: Option<WindowRead>, fallback: WatchState) {
        let state = match ended {
            Some(Ok(Some(row))) if !row.state.is_active() => WatchState::from_window(&row),
            _ => fallback,
        };
        if let Some(live) = self.live().remove(&id) {
            live.cancel.cancel();
            live.status.send_replace(state);
        }
    }

    /// The stored window, read to publish how it ended; `None` when the read
    /// could not run. The read takes SQLite's write lock (it sweeps expired
    /// windows), so it runs on the blocking pool: waiting for a busy store on
    /// an async worker would stall every task that shares it.
    async fn read_window_end(self: &Arc<Self>, id: i64) -> Option<WindowRead> {
        let hub = Arc::clone(self);
        crate::blocking::run_blocking("pairing window end lookup", move || {
            #[cfg(test)]
            if let Some(park) = hub
                .test_hooks
                .window_end_read_park
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take()
            {
                park();
            }
            hub.store.cpair_window(id, now_ms())
        })
        .await
        .ok()
    }

    /// Publish a live state, as a session would.
    #[cfg(test)]
    pub(crate) fn test_publish(&self, id: i64, state: WatchState) {
        self.publish(id, state);
    }

    #[cfg(test)]
    pub(crate) fn test_transcript_ids(&self, id: i64, own: MachineId, peer: MachineId) {
        assert!(self
            .live_window(id)
            .unwrap()
            .transcript_ids
            .set((own, peer))
            .is_ok());
    }

    /// Publish how the store says the window ended, as a session would.
    #[cfg(test)]
    pub(crate) async fn test_publish_end(self: &Arc<Self>, id: i64) {
        self.publish_end(id).await;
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

    fn shown_code(live: &LiveWindow) -> Result<String, AnswerSlotError> {
        match &*live.status.borrow() {
            WatchState::Code { code, .. } | WatchState::PeerConfirmed { code, .. } => {
                Ok(code.clone())
            }
            _ => Err(AnswerSlotError::NotPending),
        }
    }

    /// Whether the window waits for an answer. It still waits afterwards.
    pub(crate) fn waiting_for_answer(&self, id: i64) -> Result<(), AnswerSlotError> {
        let live = self.live_window(id).ok_or(AnswerSlotError::NotFound)?;
        Self::shown_code(&live)?;
        if live
            .answer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_none()
        {
            return Err(AnswerSlotError::NotPending);
        }
        Ok(())
    }

    /// Take the window's answer slot for `callosum.pairing_computer_confirm`.
    /// Only one caller gets it, and only while the code is shown.
    pub fn take_answer_slot(&self, id: i64) -> Result<AnswerSlot, AnswerSlotError> {
        let live = self.live_window(id).ok_or(AnswerSlotError::NotFound)?;
        let code = Self::shown_code(&live)?;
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
            window_ended: live.cancel.clone(),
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
        if RelayNoiseRole::for_side(ticket.grant().side) != RelayNoiseRole::Responder {
            // An acceptor never dials, so it never initiates a pipe's Noise.
            tracing::warn!(target: "runtime",
                "computer pairing: refusing a relay grant that would make the acceptor initiate");
            return;
        }
        // The grant's window: replacing or cancelling it, or shutdown, ends
        // the pipe's setup too.
        let Some(live) = self
            .live()
            .values()
            .find(|live| live.window.role == Role::Acceptor && live.window.target == peer)
            .cloned()
        else {
            return;
        };
        let wait_end = live.newest_relay_wait();
        let hub = Arc::clone(self);
        let keypair = Arc::clone(&config.keypair);
        self.tasks.spawn(async move {
            // Setup stops at once when the window ends. An accepted session
            // watches the same token itself and releases its hold.
            let accepted = tokio::select! {
                () = live.cancel.cancelled() => return,
                accepted = hub.accept_over_relay(&keypair, &ticket, &live, &wait_end) => accepted,
            };
            match accepted {
                Ok((carrier, noise, accepted)) => run_accepted(hub, carrier, noise, accepted).await,
                Err(RelaySetupEnd::Failed(failure)) => {
                    // While another connection holds or owns the window, the
                    // dialer dropped this one on purpose.
                    if hub.window_is_open(live.window.id).await == Some(true) {
                        live.log_relay_failure(&failure);
                    }
                }
                Err(RelaySetupEnd::StillHeld) => {
                    live.log_relay_failure(&RelayFailure::because("window_held"));
                }
                Err(RelaySetupEnd::NotNeeded) => {}
            }
        });
    }

    /// Open the pipe of `ticket` and answer the handshake in it.
    ///
    /// Another connection of the same dialer can hold the window: a direct one
    /// whose message 2 got lost on its way, for example. The dialer gives that
    /// one up soon, so this handshake waits for the hold, for as long as it
    /// could still use it. That is safe only here, not in the listener: the
    /// account service granted this pipe for the window's own key, so nobody
    /// else can occupy the wait.
    async fn accept_over_relay(
        &self,
        keypair: &Arc<DeviceKeypair>,
        ticket: &RelayGrantTicket,
        live: &LiveWindow,
        wait_end: &CancellationToken,
    ) -> Result<(RelayCarrier, NoiseSession, CpairAccepted), RelaySetupEnd> {
        let failed = |reason| RelaySetupEnd::Failed(RelayFailure::because(reason));
        let accepted_at = Instant::now();
        let mut carrier = crate::rdv_relay::connect_relay_carrier_for_pairing(
            keypair,
            live.window.target,
            ticket,
            Some(&self.store),
        )
        .await
        .map_err(|error| RelaySetupEnd::Failed(RelayFailure::from_dial(&error)))?;
        let deadline = Instant::now() + HOLD_DEADLINE;
        let message1 = tokio::time::timeout_at(
            deadline,
            fed_core::transport::read_handshake_record::<MESSAGE_1_LEN>(&mut carrier),
        )
        .await
        .map_err(|_| failed("other_computer_silent"))?
        .map_err(|_| failed("other_computer_left"))?;
        #[cfg(test)]
        let mut waiting = None;
        loop {
            // A relay pipe isn't charged to the listener's limits: the
            // rendezvous service granted it for this window's key.
            let trial = try_accept_trial(&mut carrier, &message1, keypair, self, accepted_at, true);
            match tokio::time::timeout_at(deadline, trial).await {
                Ok(CpairTrial::Accepted(accepted)) => {
                    let (noise, mut accepted) = *accepted;
                    accepted.via = Via::Relay;
                    return Ok((carrier, noise, accepted));
                }
                Ok(CpairTrial::RefusedAccountDevice) => {}
                Ok(CpairTrial::Refused) => {
                    // The grant selects the window, but only a complete ordinary
                    // handshake message proves that its target sent a session dial.
                    if authenticate_plain_message1(&message1, keypair.clone()).is_ok_and(
                        |handshake| {
                            handshake.is_some_and(|hs| hs.initiator_static == live.window.target)
                        },
                    ) {
                        live.note_paired_session(self.clock_ms());
                    }
                    return Err(failed("handshake_refused"));
                }
                Err(_) => return Err(failed("handshake_timed_out")),
            }
            #[cfg(test)]
            waiting.get_or_insert_with(|| HoldWaitCount::new(&self.test_hooks.hold_waits));
            let mut unexpected = [0; 1];
            tokio::select! {
                biased;
                () = live.taken.cancelled() => return Err(RelaySetupEnd::NotNeeded),
                () = wait_end.cancelled() => return Err(RelaySetupEnd::NotNeeded),
                () = tokio::time::sleep_until(accepted_at + self.hold_deadline()) => {
                    return Err(RelaySetupEnd::StillHeld);
                }
                // The dialer sends nothing before it has message 2, so this
                // ends only when the pipe does.
                _ = carrier.read(&mut unexpected) => return Err(failed("other_computer_left")),
                () = tokio::time::sleep(HOLD_RETRY) => {}
            }
        }
    }
}

/// Why the setup of a relay grant gave no handshake.
enum RelaySetupEnd {
    Failed(RelayFailure),
    /// Another connection held the window until this handshake's deadline.
    StillHeld,
    /// Another connection owns the window, or a newer grant came.
    NotNeeded,
}

/// Counts a relay setup that waits for the hold, for tests, until it is
/// dropped.
#[cfg(test)]
struct HoldWaitCount<'a>(&'a std::sync::atomic::AtomicIsize);

#[cfg(test)]
impl<'a> HoldWaitCount<'a> {
    fn new(count: &'a std::sync::atomic::AtomicIsize) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(count)
    }
}

#[cfg(test)]
impl Drop for HoldWaitCount<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// An acceptor's handshake that got message 2, holding the window.
pub(crate) struct CpairAccepted {
    window: CpairWindow,
    hold_token: String,
    hold_deadline: Instant,
    /// This attempt's number from [`CpairHub::begin_attempt`].
    attempt: u64,
    via: Via,
}

/// How [`try_accept_trial`] ended.
pub(crate) enum CpairTrial {
    /// Message 2 was sent and the window is held for this session.
    Accepted(Box<(NoiseSession, CpairAccepted)>),
    /// Message 1 is a computer pairing message 1 from a live device of the
    /// signed account list that holds its key; only the hold was refused (no
    /// window names it yet, or another handshake holds it). Zero bytes were
    /// written. Such a computer is only early, not guessing, so the listener
    /// doesn't count it as a failed trial.
    RefusedAccountDevice,
    /// Anything else: not a computer pairing message 1, a key that isn't a
    /// live account device, a limited source, or a failure. Zero bytes were
    /// written unless message 2 itself failed.
    Refused,
}

/// The §3.8 responder order for a message 1 that both §3.6 trials refused.
///
/// 1. The whole of message 1 is processed under the computer pairing
///    prologue, from a fresh Noise state.
/// 2. and 3. In one store transaction: the open window, in the acceptor
///    role, must name exactly that initiator key, which must not be this
///    computer's own and must still be a live device of the signed account
///    list; then a provisional hold is taken, at most one per window.
/// 4. Only then is message 2 sent.
///
/// `admitted` is the listener's failed-trial limiter verdict for this
/// source: the trial runs either way, so a refusal costs the same work, but
/// a limited source never gets a hold or message 2.
///
/// A hold that is taken but not handed back to the caller (a failure, or
/// this future being dropped mid-way) is released at once on a best-effort
/// basis, and in any case lapses in the store at its own deadline.
pub(crate) async fn try_accept_trial<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    message1: &[u8; MESSAGE_1_LEN],
    local: &Arc<DeviceKeypair>,
    hub: &CpairHub,
    accepted_at: Instant,
    admitted: bool,
) -> CpairTrial {
    let Ok(Some(handshake)) = fed_core::pairing::computer_pairing_trial(message1, local.clone())
    else {
        return CpairTrial::Refused;
    };
    if !admitted {
        return CpairTrial::Refused;
    }
    let initiator = handshake.initiator_static;
    let hold_ms = hub.hold_deadline().as_millis() as u64;
    let token = uuid::Uuid::new_v4().to_string();
    let store = Arc::clone(&hub.store);
    let own = local.public();
    let hold_token = token.clone();
    #[cfg(test)]
    let delay = *hub
        .test_hooks
        .hold_write_delay
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let hold = crate::blocking::run_blocking("pairing hold", move || {
        #[cfg(test)]
        if let Some(delay) = delay {
            std::thread::sleep(delay);
        }
        store.cpair_hold_checked(own, initiator, &hold_token, now_ms(), hold_ms)
    })
    .await;
    let window = match hold {
        Ok(Ok(crate::store::CpairHold::Held(window))) => window,
        Ok(Ok(crate::store::CpairHold::RefusedAccountDevice)) => {
            return CpairTrial::RefusedAccountDevice
        }
        _ => return CpairTrial::Refused,
    };
    let mut release = HoldRelease {
        store: Arc::clone(&hub.store),
        id: window.id,
        token: Some(token.clone()),
    };
    let Ok(completed) = handshake.finish() else {
        return CpairTrial::Refused;
    };
    match completed.send_message2(stream).await {
        Ok(noise) => {
            release.token = None;
            let attempt = hub.begin_attempt(window.id);
            CpairTrial::Accepted(Box::new((
                noise,
                CpairAccepted {
                    window: *window,
                    hold_token: token,
                    hold_deadline: accepted_at + hub.hold_deadline(),
                    attempt,
                    via: Via::Direct,
                },
            )))
        }
        Err(_) => CpairTrial::Refused,
    }
}

/// Releases a hold when dropped unless it was handed on: on every failure
/// after the hold is taken, including the accept future being cancelled.
struct HoldRelease {
    store: Arc<FedStore>,
    id: i64,
    token: Option<String>,
}

impl Drop for HoldRelease {
    fn drop(&mut self) {
        let Some(token) = self.token.take() else {
            return;
        };
        let (store, id) = (Arc::clone(&self.store), self.id);
        let release = move || {
            let _ = store.cpair_release_hold(id, &token);
        };
        match tokio::runtime::Handle::try_current() {
            Ok(_) => {
                drop(crate::blocking::start_blocking(
                    "pairing hold release",
                    release,
                ));
            }
            Err(_) => release(),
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
        acceptor_attempt: accepted.attempt,
        via: accepted.via,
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
    /// The acceptor attempt's number from [`CpairHub::begin_attempt`]; 0
    /// for the dialer.
    pub acceptor_attempt: u64,
    pub via: Via,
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
/// a partly read record stays in the [`RecordReader`], and a decrypted
/// record is split into frames before the next await.
///
/// A frame is assembled in `partial`, which never holds more than one
/// length prefix, a header within [`CPAIR_HEADER_MAX`] and a body length: a
/// `header_len` over the cap is refused as soon as its four bytes are read,
/// before any header byte is copied.
struct FrameReader {
    reader: RecordReader,
    /// One decrypted record, held only while it is split into frames.
    record: Vec<u8>,
    /// The frame being assembled.
    partial: Vec<u8>,
    /// Frames decoded and not yet read, or the refusal that stopped
    /// decoding; nothing after a refusal is decoded.
    ready: std::collections::VecDeque<Result<CpairFrame, ReadEnd>>,
    /// The most bytes `partial` has held, for tests.
    #[cfg(test)]
    peak: usize,
}

impl FrameReader {
    fn new() -> Self {
        Self {
            reader: RecordReader::new(),
            record: Vec::new(),
            partial: Vec::new(),
            ready: std::collections::VecDeque::new(),
            #[cfg(test)]
            peak: 0,
        }
    }

    /// Whether a frame, or a refusal, is already decoded and waiting.
    fn pending(&self) -> bool {
        !self.ready.is_empty()
    }

    /// Split the decrypted record into frames.
    fn split_record(&mut self) {
        let bytes = std::mem::take(&mut self.record);
        let mut at = 0;
        while at < bytes.len() && !matches!(self.ready.back(), Some(Err(_))) {
            if self.partial.len() < 4 {
                let take = (4 - self.partial.len()).min(bytes.len() - at);
                self.partial.extend_from_slice(&bytes[at..at + take]);
                at += take;
                if self.partial.len() == 4 && self.header_len() > CPAIR_HEADER_MAX {
                    self.ready.push_back(Err(ReadEnd::Protocol));
                    self.partial.clear();
                }
                continue;
            }
            let total = 4 + self.header_len() + 4;
            let take = (total - self.partial.len()).min(bytes.len() - at);
            self.partial.extend_from_slice(&bytes[at..at + take]);
            at += take;
            #[cfg(test)]
            {
                self.peak = self.peak.max(self.partial.len());
            }
            if self.partial.len() == total {
                let frame = CpairFrame::decode(&self.partial).map_err(|_| ReadEnd::Protocol);
                self.ready.push_back(frame);
                self.partial.clear();
            }
        }
        // Keep the allocation for the next record.
        self.record = bytes;
        self.record.clear();
    }

    fn header_len(&self) -> usize {
        u32::from_le_bytes(self.partial[..4].try_into().expect("four bytes")) as usize
    }

    async fn next<S: AsyncRead + Unpin>(
        &mut self,
        noise: &mut NoiseSession,
        stream: &mut S,
    ) -> Result<CpairFrame, ReadEnd> {
        loop {
            if let Some(item) = self.ready.pop_front() {
                return item;
            }
            self.reader
                .recv_chunk(noise, stream, &mut self.record)
                .await
                .map_err(|_: TransportError| ReadEnd::Lost)?;
            self.split_record();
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
/// confirmation deadline: 120 s from the claim, and once more 120 s from the
/// first yes.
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
        acceptor_attempt: spec.acceptor_attempt,
        via: spec.via,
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
    acceptor_attempt: u64,
    via: Via,
    owned: bool,
}

/// The exchange's values once the code is shown.
struct Exchange {
    code: String,
    confirm_by_ms: u64,
    deadline: Instant,
    /// When the first of the two operators said that the codes match.
    first_yes_ms: Option<u64>,
    peer_mid: MidBytes,
    own_mid: MachineId,
}

impl Exchange {
    /// One operator said that the codes match. If the other hasn't yet, it gets
    /// the whole time again: a yes can need a password first. A longer wait gives
    /// a man in the middle nothing, because its one guess was over when the code
    /// was shown.
    fn said_yes(&mut self) {
        if self.first_yes_ms.is_none() {
            let now = now_ms();
            self.first_yes_ms = Some(now);
            self.confirm_by_ms = now + CONFIRM_DEADLINE_MS;
            self.deadline = Instant::now() + Duration::from_millis(CONFIRM_DEADLINE_MS);
        }
    }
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
        match crate::blocking::run_blocking("pairing session store", move || work(&store)).await {
            Ok(Ok(value)) => Some(value),
            Ok(Err(error)) => {
                tracing::warn!(target: "runtime", %error,
                    "could not write a computer pairing window to the store");
                None
            }
            Err(_) => None,
        }
    }

    /// This attempt owns the window now.
    fn took_window(&mut self) {
        self.owned = true;
        if let Some(live) = self.hub.live_window(self.id) {
            live.taken.cancel();
        }
        tracing::info!(target: "runtime", window_id = self.id, via = self.via.as_str(),
            "connected to the other computer for a computer pairing");
    }

    /// End the owned window: send `bye` (if any), record how it ended, and
    /// tell its watchers.
    async fn end(&mut self, bye: Option<ByeCode>, state: CpairState, reason: &'static str) {
        let (id, attempt) = (self.id, self.attempt.clone());
        // The durable end comes first; a bye write can take its whole budget.
        self.blocking(move |store| store.cpair_end(id, Some(&attempt), state, reason, now_ms()))
            .await;
        // Read how the window ended before the bye, so watchers learn it as
        // soon as the peer does.
        let ended = self.hub.read_window_end(self.id).await;
        if let Some(code) = bye {
            self.send(CpairFrame::Bye(code)).await;
        }
        tracing::info!(target: "runtime", window_id = self.id, state = state.as_str(),
            reason, "a computer pairing attempt ended");
        // Watchers see this end even if the store write failed: an owned
        // window never goes back to waiting.
        self.hub
            .settle_terminal(self.id, ended, WatchState::terminal(state, reason));
        if bye.is_some() {
            self.let_peer_read().await;
        }
    }

    /// Keep the connection until the peer has closed it. Closing it with a frame of
    /// the peer still unread resets it, and the peer can then lose the frames that
    /// say why the pairing ended.
    async fn let_peer_read(&mut self) {
        let shutdown = self
            .hub
            .config
            .get()
            .map(|config| config.shutdown.clone())
            .unwrap_or_default();
        let mut unread = [0; 256];
        let drained = async {
            while matches!(self.stream.read(&mut unread).await, Ok(count) if count > 0) {}
        };
        tokio::select! {
            () = shutdown.cancelled() => {}
            _ = tokio::time::timeout(PEER_READ_BUDGET, drained) => {}
        }
    }

    /// The window ended under this attempt (cancelled, replaced or past its
    /// deadline in the store): tell the peer it expired. On shutdown an owned
    /// attempt instead fails its window for good, as a restart would.
    async fn end_window_gone(&mut self) {
        if self.owned && self.hub.shutting_down() {
            return self
                .end(Some(ByeCode::Failed), CpairState::Failed, "interrupted")
                .await;
        }
        let ended = self.hub.read_window_end(self.id).await;
        self.send(CpairFrame::Bye(ByeCode::Expired)).await;
        self.hub.settle_end(self.id, ended);
        self.let_peer_read().await;
    }

    /// The consumed mark wasn't written. If the window ended under this
    /// attempt, it expired; otherwise the write failed, and an owned window
    /// that can't go on fails for good.
    async fn consume_failed(&mut self) {
        let id = self.id;
        let active = self
            .blocking(move |store| store.cpair_window(id, now_ms()))
            .await
            .flatten()
            .is_some_and(|row| row.state.is_active());
        if active {
            self.end(Some(ByeCode::Failed), CpairState::Failed, "interrupted")
                .await
        } else {
            self.end_window_gone().await
        }
    }

    async fn run(&mut self, hold: Option<(String, Instant)>) {
        let own_mid = match self.blocking(|store| store.machine_id()).await.flatten() {
            Some(mid) => mid,
            None => {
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
        // The confirmation deadline is anchored here, before the claim is
        // written, so time spent in the write counts against it.
        let claimed = Instant::now();
        let confirm_by_ms = now_ms() + CONFIRM_DEADLINE_MS;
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
        self.took_window();
        let deadline = claimed + Duration::from_millis(CONFIRM_DEADLINE_MS);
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
            return self.consume_failed().await;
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
                first_yes_ms: None,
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
        #[cfg(test)]
        let fail = self
            .hub
            .test_hooks
            .fail_consume
            .load(std::sync::atomic::Ordering::SeqCst);
        self.blocking(move |store| {
            #[cfg(test)]
            if fail {
                return Err(cortexkit_store::StoreError::Backend(
                    "injected consume failure".into(),
                ));
            }
            store.cpair_consume(id, generation, &attempt)
        })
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
                // Release first: a bye write can take its whole budget.
                let id = self.id;
                self.blocking(move |store| store.cpair_release_hold(id, &hold_token))
                    .await;
                let ended = self.hub.read_window_end(self.id).await;
                if let Some(code) = bye {
                    self.send(CpairFrame::Bye(code)).await;
                } else if cancel.is_cancelled() && !self.hub.shutting_down() {
                    self.send(CpairFrame::Bye(ByeCode::Expired)).await;
                }
                tracing::debug!(target: "runtime", window_id = self.id,
                    "the hold on a computer pairing window lapsed without a commit; the window stays open");
                let still_open =
                    matches!(&ended, Some(Ok(Some(row))) if row.state == CpairState::Open);
                if self.via == Via::Relay && still_open {
                    if let Some(live) = self.hub.live_window(self.id) {
                        live.log_relay_failure(&RelayFailure::because("no_pairing_started"));
                    }
                }
                self.hub
                    .settle_hold_lapse(self.id, self.acceptor_attempt, ended);
                #[cfg(test)]
                self.hub
                    .test_hooks
                    .hold_lapses_settled
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return;
            }
        };
        // The confirmation deadline is anchored before the claim is written.
        let claimed = Instant::now();
        let confirm_by_ms = now_ms() + CONFIRM_DEADLINE_MS;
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
        self.took_window();
        let deadline = claimed + Duration::from_millis(CONFIRM_DEADLINE_MS);
        // Rule 3: durably consumed before pair_nonce is sent.
        if !self.consume().await {
            return self.consume_failed().await;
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
                first_yes_ms: None,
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
    async fn confirm(&mut self, mut exchange: Exchange, cancel: CancellationToken) {
        let Ok(peer_mid) = MachineId::parse(&hex::encode(exchange.peer_mid)) else {
            return self
                .end(Some(ByeCode::Failed), CpairState::Failed, "protocol")
                .await;
        };
        let (sender, mut answers) = oneshot::channel();
        if let Some(live) = self.hub.live_window(self.id) {
            let _ = live
                .transcript_ids
                .set((exchange.own_mid.clone(), peer_mid));
            *live.answer.lock().unwrap_or_else(|p| p.into_inner()) = Some(sender);
        }
        let peer = self.window.target;
        let also_pairs = self
            .blocking(move |store| store.introduction_others(peer))
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(key, name)| OtherComputer {
                fingerprint: key.fingerprint(),
                name,
            })
            .collect::<Vec<_>>();
        let show_code = |exchange: &Exchange| WatchState::Code {
            code: exchange.code.clone(),
            confirm_by_ms: exchange.confirm_by_ms,
            also_pairs: also_pairs.clone(),
        };
        self.hub.publish(self.id, show_code(&exchange));
        tracing::info!(target: "runtime", window_id = self.id,
            "showing the code of a computer pairing; waiting up to 120 s for both operators");
        let mut local = None;
        let mut peer_confirmed = false;
        let mut answered = false;
        loop {
            if let (Some((confirmed_with, allows, old)), true) = (local, peer_confirmed) {
                // A frame already decoded behind the peer's confirmation (a
                // second confirm in the same record, say) is out of order:
                // refuse it before anything is granted.
                if self.frames.pending() {
                    return self
                        .end(Some(ByeCode::Failed), CpairState::Failed, "protocol")
                        .await;
                }
                return self
                    .grant(&exchange, confirmed_with, allows, old, cancel)
                    .await;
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
                    let old = match answer {
                        Some(OperatorAnswer::Replace { old, .. }) => Some(old),
                        _ => None,
                    };
                    match answer {
                        Some(
                            OperatorAnswer::Match {
                                confirmed_with,
                                allows,
                            }
                            | OperatorAnswer::Replace {
                                confirmed_with,
                                allows,
                                ..
                            },
                        ) => {
                            if !self.send(CpairFrame::Confirm { matched: true }).await {
                                return self.end(None, CpairState::Failed, "peer_failed").await;
                            }
                            local = Some((confirmed_with, allows, old));
                            exchange.said_yes();
                            if !peer_confirmed {
                                self.hub.publish(self.id, show_code(&exchange));
                            }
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
                    exchange.said_yes();
                    if local.is_none() {
                        self.hub.publish(
                            self.id,
                            WatchState::PeerConfirmed {
                                code: exchange.code.clone(),
                                confirm_by_ms: exchange.confirm_by_ms,
                                also_pairs: also_pairs.clone(),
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
        allows: PairingAllows,
        old: Option<PublicKey>,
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
            .commit_grant(peer_mid, confirmed_with, allows, old, exchange, &cancel)
            .await;
        let outcome = match outcome {
            GrantWait::Done(outcome) => outcome,
            GrantWait::Deadline => {
                return self
                    .end(Some(ByeCode::Expired), CpairState::Expired, "here")
                    .await
            }
            GrantWait::Cancelled => return self.end_window_gone().await,
        };
        match outcome {
            Some(CpairGrantOutcome::Granted) => {}
            Some(CpairGrantOutcome::GrantedJournalRepairFailed(reason)) => {
                tracing::warn!(target: "runtime", window_id = self.id, error = %reason,
                    "paired a computer, but could not repair the retirement journal; a later trust import will retire this computer, so pair it again after fixing the journal");
            }
            Some(CpairGrantOutcome::Refused(reason)) => {
                tracing::warn!(target: "runtime", window_id = self.id, detail = %reason,
                    "a computer pairing ended without trust");
                let ended = self.hub.read_window_end(self.id).await;
                let bye = match &ended {
                    Some(Ok(Some(row))) if row.state == CpairState::Expired => ByeCode::Expired,
                    _ => ByeCode::Failed,
                };
                self.send(CpairFrame::Bye(bye)).await;
                // This attempt owns the window, so even when the store could
                // not record the refusal its watchers see the attempt end
                // rather than go back to waiting.
                return self.hub.settle_terminal(
                    self.id,
                    ended,
                    WatchState::terminal(CpairState::Failed, "interrupted"),
                );
            }
            None => {
                // The grant couldn't be run or its result read: an owned
                // window that ends without a grant fails for good.
                return self
                    .end(Some(ByeCode::Failed), CpairState::Failed, "interrupted")
                    .await;
            }
        }
        if let (Some(old), Some(runtime)) = (old, self.hub.grant_publisher.runtime()) {
            runtime.refresh_roster_entry_from_store(old).await;
        }
        if self
            .hub
            .grant_publisher
            .publish_granted_peer(&self.hub.store, self.window.target)
            .await
            == crate::runtime::GrantPublication::Withdrawn
        {
            return self.grant_withdrawn().await;
        }
        tracing::info!(target: "runtime", window_id = self.id,
            peer_id = %self.window.target.fingerprint(), name = %display_name(&self.window),
            "paired a computer");
        self.hub.publish_end(self.id).await;
        // Sent only after the grant committed. No bye follows it.
        if !self.send(CpairFrame::Granted).await {
            return;
        }
        // Close once the peer's pairing_result or bye arrives, at the
        // deadline, or on shutdown. Nothing it sends now can change this
        // side's grant, and no bye follows this side's pairing_result.
        let shutdown = self
            .hub
            .config
            .get()
            .map(|config| config.shutdown.clone())
            .unwrap_or_default();
        tokio::select! {
            () = shutdown.cancelled() => {}
            () = tokio::time::sleep_until(exchange.deadline) => {}
            frame = self.frames.next(&mut self.noise, &mut self.stream) => {
                if matches!(frame, Ok(CpairFrame::Granted)) {
                    let (peer, id, generation, attempt) = (
                        self.window.target, self.id, self.window.generation, self.attempt.clone(),
                    );
                    let _ = self.blocking(move |store| {
                        store.cpair_record_peer_granted(peer, id, generation, &attempt)
                    }).await;
                }
            }
        }
    }

    /// The grant committed, but the peer was unpaired, removed from the account or retired
    /// before its admission was published. The window is already granted, so
    /// [`Self::end`] could not record this end: mark the granted window
    /// instead, show the failure to watchers even if that write fails, and
    /// tell the peer the attempt failed.
    async fn grant_withdrawn(&mut self) {
        let (id, generation, attempt) = (self.id, self.window.generation, self.attempt.clone());
        self.blocking(move |store| {
            store.cpair_mark_grant_withdrawn(id, generation, &attempt, now_ms())
        })
        .await;
        tracing::warn!(target: "runtime", window_id = self.id,
            "the trust of a computer pairing was withdrawn before it took effect; the attempt failed");
        self.hub.settle_terminal(
            self.id,
            None,
            WatchState::failed(crate::store::GRANT_WITHDRAWN),
        );
        self.send(CpairFrame::Bye(ByeCode::Failed)).await;
    }

    /// Once the blocking grant runs, wait for its result. The transaction
    /// rechecks the deadline by the clock when it actually runs.
    async fn commit_grant(
        &mut self,
        peer_mid: MachineId,
        confirmed_with: &'static str,
        allows: PairingAllows,
        old: Option<PublicKey>,
        exchange: &Exchange,
        cancel: &CancellationToken,
    ) -> GrantWait {
        let store = Arc::clone(&self.hub.store);
        let (id, generation, attempt) = (self.id, self.window.generation, self.attempt.clone());
        let peer = self.window.target;
        let name = display_name(&self.window);
        if cancel.is_cancelled() {
            return GrantWait::Cancelled;
        }
        if Instant::now() >= exchange.deadline {
            return GrantWait::Deadline;
        }
        let first_yes_ms = exchange.first_yes_ms;
        let own_mid = exchange.own_mid.clone();
        let own = self.hub.config.get().map(|config| config.keypair.public());
        let runtime = self.hub.grant_publisher.runtime();
        let granted = crate::blocking::run_blocking("pairing grant", move || {
            store.cpair_grant_replacing(
                id,
                generation,
                &attempt,
                peer,
                &own_mid,
                &peer_mid,
                confirmed_with,
                allows,
                now_ms(),
                own.map(|own| (own, name.as_str())),
                first_yes_ms,
                old,
                |old| match &runtime {
                    Some(runtime) => runtime.health().hub_sessions().lock_idle(old).map(Some),
                    None => Some(None),
                },
                |old| {
                    if let Some(runtime) = &runtime {
                        runtime.fence_replaced_computer(old);
                    }
                },
            )
        })
        .await;
        // The person only learns that the pairing was interrupted, so the log
        // must say why.
        GrantWait::Done(match granted {
            Ok(Ok(outcome)) => Some(outcome),
            Ok(Err(error)) => {
                tracing::error!(target: "runtime", window_id = id, %error,
                    "could not save a computer pairing");
                None
            }
            Err(error) => {
                tracing::error!(target: "runtime", window_id = id, %error,
                    "the work that saves a computer pairing did not finish");
                None
            }
        })
    }
}

/// How waiting for a grant ended.
enum GrantWait {
    /// The grant ran; `None` when it couldn't run or its result was lost.
    Done(Option<CpairGrantOutcome>),
    /// The confirmation deadline passed before the grant could start.
    Deadline,
    /// The window ended, or shutdown began, before the grant could start.
    Cancelled,
}

/// The dialer: try the target's direct addresses and the relay, until one
/// attempt owns the window or the window ends. The acceptor never runs this.
async fn dial_loop(hub: Arc<CpairHub>, live: Arc<LiveWindow>) {
    let Some(config) = hub.config.get() else {
        return;
    };
    #[cfg(test)]
    let _running = DialLoopCount::new(&hub);
    let (id, target) = (live.window.id, live.window.target);
    let mut last_relay: Option<Instant> = None;
    loop {
        if live.cancel.is_cancelled() {
            return;
        }
        match hub.window_is_open(id).await {
            Some(true) => {}
            Some(false) => {
                hub.publish_end(id).await;
                return;
            }
            // Both persons still see an open window, and only this loop dials.
            // The window's own timer ends it if the store stays unreadable.
            None => {
                tokio::select! {
                    () = live.cancel.cancelled() => return,
                    () = tokio::time::sleep(DIAL_RETRY) => continue,
                }
            }
        }
        let store = Arc::clone(&hub.store);
        let candidates: Vec<String> =
            crate::blocking::run_blocking("pairing dial candidates", move || {
                crate::runtime::cpair_direct_candidates(&store, target, now_ms())
                    .into_iter()
                    .map(|candidate| candidate.addr)
                    .collect()
            })
            .await
            .unwrap_or_default();
        #[cfg(test)]
        let candidates = {
            hub.test_hooks.dial_passes.fetch_add(1, Ordering::SeqCst);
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
            live.publish_dial_status(true);
        }
        // Setup gives way at once to the window ending (or shutdown).
        let dialed = tokio::select! {
            () = live.cancel.cancelled() => return,
            dialed = dial_pass(&hub, config, &live, candidates, &mut last_relay) => dialed,
        };
        // The other way was dropped with the pass, so no second session can
        // reach an attempt while this one runs.
        if let Some((via, (stream, noise))) = dialed {
            hub.publish(id, WatchState::Connecting);
            if attempt(&hub, &live.window, via, stream, noise).await == SessionResult::Owned {
                return;
            }
        }
        live.publish_dial_status(false);
        tokio::select! {
            () = live.cancel.cancelled() => return,
            () = tokio::time::sleep(DIAL_RETRY) => {}
        }
    }
}

/// A connection to the other computer after its Noise handshake.
type Dialed = (Box<dyn CpairStream>, NoiseSession);

/// Try the direct addresses once, one after the other, and the relay beside
/// them. The first way with a finished handshake wins, and the other one is
/// dropped. `last_relay` is when the relay was last asked for a pipe.
async fn dial_pass(
    hub: &CpairHub,
    config: &CpairConfig,
    live: &LiveWindow,
    candidates: Vec<String>,
    last_relay: &mut Option<Instant>,
) -> Option<(Via, Dialed)> {
    type Way<'a, T> = Option<Pin<Box<dyn Future<Output = T> + Send + 'a>>>;
    /// The end of a way that runs. Without one, this waits forever.
    async fn end_of<T>(way: &mut Way<'_, T>) -> T {
        match way {
            Some(way) => way.await,
            None => std::future::pending().await,
        }
    }

    let started = Instant::now();
    let mut direct: Way<'_, Option<Dialed>> = None;
    if !candidates.is_empty() {
        direct = Some(Box::pin(dial_candidates(&config.keypair, live, candidates)));
    }
    let mut relay: Way<'_, Result<Dialed, RelayFailure>> = None;
    loop {
        let relay_from = match (&config.relay_control, &relay) {
            (Some(control), None) => {
                let due = last_relay.map_or(started, |at| at + RELAY_RETRY);
                let from = match direct {
                    Some(_) => due.max(started + hub.relay_head_start()),
                    None => due,
                };
                Some((control, from))
            }
            _ => None,
        };
        if direct.is_none() && relay.is_none() {
            // Nothing runs. The next pass asks for the relay if it's too early
            // for that now.
            relay_from.filter(|(_, from)| *from <= Instant::now())?;
        }
        tokio::select! {
            biased;
            dialed = end_of(&mut direct) => {
                direct = None;
                if let Some(dialed) = dialed {
                    return Some((Via::Direct, dialed));
                }
            }
            dialed = end_of(&mut relay) => {
                relay = None;
                match dialed {
                    Ok(dialed) => return Some((Via::Relay, dialed)),
                    Err(failure) => live.log_relay_failure(&failure),
                }
            }
            control = async {
                match relay_from {
                    Some((control, from)) => {
                        tokio::time::sleep_until(from).await;
                        control
                    }
                    None => std::future::pending().await,
                }
            } => {
                *last_relay = Some(Instant::now());
                relay = Some(Box::pin(dial_relay(hub, config, control, live.window.target)));
            }
        }
    }
}

/// Counts a running dial loop for tests, until it is dropped.
#[cfg(test)]
struct DialLoopCount(Arc<CpairHub>);

#[cfg(test)]
impl DialLoopCount {
    fn new(hub: &Arc<CpairHub>) -> Self {
        hub.test_hooks
            .dial_loops
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self(Arc::clone(hub))
    }
}

#[cfg(test)]
impl Drop for DialLoopCount {
    fn drop(&mut self) {
        self.0
            .test_hooks
            .dial_loops
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

trait CpairStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> CpairStream for T {}

async fn attempt(
    hub: &Arc<CpairHub>,
    window: &CpairWindow,
    via: Via,
    stream: Box<dyn CpairStream>,
    noise: NoiseSession,
) -> SessionResult {
    let spec = SessionSpec {
        window: window.clone(),
        attempt: uuid::Uuid::new_v4().to_string(),
        hold: None,
        acceptor_attempt: 0,
        via,
    };
    run_session(Arc::clone(hub), stream, noise, spec).await
}

/// Try the direct addresses one after the other.
async fn dial_candidates(
    keypair: &Arc<DeviceKeypair>,
    live: &LiveWindow,
    candidates: Vec<String>,
) -> Option<Dialed> {
    for candidate in &candidates {
        if let Some(dialed) = dial_direct(keypair, live.window.target, candidate).await {
            return Some(dialed);
        }
    }
    if live.is_new_reason("direct".into()) {
        tracing::info!(target: "runtime", window_id = live.window.id, count = candidates.len(),
            "none of the direct addresses worked for a computer pairing; trying again");
    }
    None
}

async fn dial_direct(
    keypair: &Arc<DeviceKeypair>,
    target: PublicKey,
    addr: &str,
) -> Option<Dialed> {
    let mut stream = tokio::time::timeout(DIRECT_DIAL_BUDGET, tokio::net::TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let _ = stream.set_nodelay(true);
    let noise = tokio::time::timeout(
        DIRECT_DIAL_BUDGET,
        fed_core::transport::initiate_computer_pairing(&mut stream, keypair.clone(), target),
    )
    .await
    .ok()?
    .ok()?;
    Some((Box::new(stream), noise))
}

/// The pipe of `ticket` with both computers in it, or why there is none if the
/// other one hasn't come within `wait`.
async fn shared_pipe(
    keypair: &DeviceKeypair,
    target: PublicKey,
    ticket: &RelayGrantTicket,
    store: &Arc<FedStore>,
    wait: Duration,
) -> Result<RelayCarrier, RelayFailure> {
    let opened = AtomicBool::new(false);
    let pipe = crate::rdv_relay::connect_relay_carrier_noting_open(
        keypair,
        target,
        ticket,
        Some(store),
        &opened,
    );
    match tokio::time::timeout(wait, pipe).await {
        Ok(pipe) => pipe.map_err(|error| RelayFailure::from_dial(&error)),
        Err(_) if opened.load(Ordering::SeqCst) => {
            Err(RelayFailure::because("other_computer_absent"))
        }
        Err(_) => Err(RelayFailure::because("relay_connection_failed")),
    }
}

async fn dial_relay(
    hub: &CpairHub,
    config: &CpairConfig,
    control: &RelayControlHandle,
    target: PublicKey,
) -> Result<Dialed, RelayFailure> {
    let ticket = tokio::time::timeout(RELAY_GRANT_WAIT, control.request_grant(target))
        .await
        .map_err(|_| RelayFailure::because("no_grant_in_time"))?
        .map_err(|error| RelayFailure::from_control(&error))?;
    if RelayNoiseRole::for_side(ticket.grant().side) != RelayNoiseRole::Initiator {
        return Err(RelayFailure::because("unusable_grant"));
    }
    let mut carrier = shared_pipe(
        &config.keypair,
        target,
        &ticket,
        &hub.store,
        RELAY_PEER_WAIT,
    )
    .await?;
    let noise = fed_core::transport::initiate_computer_pairing(
        &mut carrier,
        config.keypair.clone(),
        target,
    )
    .await
    .map_err(|error| RelayFailure::from_handshake(&error))?;
    Ok((Box::new(carrier), noise))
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

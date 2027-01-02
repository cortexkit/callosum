//! Computer roles for the standalone remote pairing ceremony.

use crate::{
    approval_public_key::ApprovalKey,
    blocking::run_blocking,
    consent_key::LiveApproverOffers,
    cpair_runtime::CpairConfig,
    store::{FedStore, RemotePairOpen, RemotePairWindow},
};
use fed_core::{
    identity::PublicKey,
    remote_pair::{self as wire, Class, Decision, Frame, RefusalCode},
    session::{OutboundFrame, SessionHandle},
};
use rand::TryRngCore as _;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use subc_client_rs::HandlerOutcome;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

#[path = "remote_pair/ceremony.rs"]
mod ceremony;
pub(crate) use ceremony::{Accepted, RelayPurpose};
#[path = "remote_pair/approval_key.rs"]
pub(crate) mod approval_key;
#[path = "remote_pair/arbiter.rs"]
mod arbiter;
#[path = "remote_pair/own_app_key.rs"]
mod own_app_key;
pub(crate) use own_app_key::OwnAppReport;
#[path = "remote_pair/qr_relay.rs"]
mod qr_relay;
pub use approval_key::handle_approval_key_confirm;
#[path = "remote_pair/batch.rs"]
pub mod batch;
#[path = "remote_pair/confirmer.rs"]
pub(crate) mod confirmer;
#[path = "remote_pair/introduce.rs"]
pub mod introduce;
#[path = "remote_pair/introduction_question.rs"]
pub mod introduction_question;
#[cfg(test)]
#[path = "remote_pair/tests.rs"]
mod tests;
#[cfg(test)]
pub(crate) use tests::append_remote_pairing_ops_cases;
#[cfg(test)]
pub(crate) use tests::own_app_key_tests::sample as own_app_key_sample;

/// Check Alfonso as `callosum.remote_pairing_batch_open` checks its app, and as
/// `callosum.approval_key_confirm` checks its app and key. Both also need a
/// connection to the other computer; this is what they check without one.
pub(crate) async fn check_app(
    store: &Arc<FedStore>,
    own: PublicKey,
    app: fed_core::remote_pair_batch::Key,
    approval_key: Option<&str>,
) -> Result<(PublicKey, Option<ApprovalKey>), HandlerOutcome> {
    let approval_key = approval_key.map(approval_key::parse_key).transpose()?;
    let has_key = approval_key.is_some();
    let store = Arc::clone(store);
    let checked = run_blocking("Alfonso's account device", move || {
        let registry = store.remote_pair_devices(own)?;
        let app = match batch::local_app(&registry, app) {
            Ok(row) => row.key,
            Err(code) => {
                return Ok(Err(crate::sharing::error(
                    code,
                    "this app can't be added to the other computer",
                )))
            }
        };
        if has_key {
            if let Err(refusal) = approval_key::enrolled(&store, app)? {
                return Ok(Err(refusal));
            }
        }
        Ok::<_, cortexkit_store::StoreError>(Ok(app))
    })
    .await;
    match checked {
        Ok(Ok(app)) => Ok((app?, approval_key)),
        _ => Err(crate::sharing::error(
            "fed_target_unavailable",
            "could not read this account's devices",
        )),
    }
}

/// The pause between attempts to queue a window's terminal frames when the
/// control queue stayed full through a send's own deadline.
const TERMINAL_RETRY: Duration = Duration::from_millis(250);

#[derive(Clone)]
pub(crate) struct Control {
    pub key: PublicKey,
    pub name: String,
    pub generation: u64,
    pub session: [u8; 32],
    pub handle: SessionHandle,
    pub ended: CancellationToken,
    pub unanswered_open: Arc<std::sync::atomic::AtomicBool>,
    pub ambiguous_open: Arc<std::sync::atomic::AtomicBool>,
    pub last_opened: Arc<std::sync::atomic::AtomicU64>,
    pub batch_device: Option<(Class, bool)>,
    pub remote_pair: bool,
    pub approval_key: bool,
    pub rsa_approval_key: bool,
    pub own_app_key: bool,
    pub our_app: Option<Arc<OwnAppReport>>,
    /// The key that this computer named last for its own Alfonso, also when it was refused.
    /// Held while the key is saved, so that an older one can't end up behind a newer one.
    pub own_app_heard: Arc<tokio::sync::Mutex<Option<String>>>,
    /// Introductions between computers travel on this session.
    pub introduce: bool,
    pub introduce_added: bool,
    /// Asks the ordinary session to rotate, when its driver supplied one.
    pub rotate: Option<fed_core::session::RekeyTrigger>,
}

impl Control {
    pub(crate) fn observe_driver<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self,
        driver: &mut fed_core::session::SessionDriver<S>,
    ) {
        let ended = self.ended.clone();
        driver.observe_retirement(move || ended.cancel());
    }

    /// Stop opening on this session after an open whose answer may still
    /// arrive: a refusal carries no window id, so it could be taken for the
    /// answer to the next open. The session is asked to rotate, so the
    /// quarantine lasts only until the next session rather than for as long
    /// as this one stays up.
    pub(crate) fn quarantine(&self) {
        use std::sync::atomic::Ordering;
        if !self.ambiguous_open.swap(true, Ordering::AcqRel) {
            if let Some(rotate) = &self.rotate {
                rotate.request();
            }
        }
    }
    async fn send(&self, frame: Frame) -> bool {
        self.send_header(frame.header().into_bytes()).await
    }

    async fn send_header(&self, header_json: Vec<u8>) -> bool {
        if self.ended.is_cancelled() {
            return false;
        }
        matches!(
            tokio::time::timeout(
                Duration::from_secs(3),
                self.handle.send(OutboundFrame {
                    header_json,
                    body: Vec::new(),
                })
            )
            .await,
            Ok(Ok(()))
        )
    }
}

#[derive(Default)]
struct TargetState {
    leg: Option<Leg>,
    claimed: bool,
    direct_seen: bool,
    transcript: Option<wire::Attempt>,
    code_queued: bool,
    decision: Option<Decision>,
}

struct Leg {
    id: String,
    mode: wire::Mode,
    cancelled: CancellationToken,
}

struct TargetWindow {
    row: RemotePairWindow,
    control: Control,
    binding: wire::Binding,
    deadline: Instant,
    opened: CancellationToken,
    cancel: CancellationToken,
    state: Mutex<TargetState>,
    decision: tokio::sync::Notify,
    ending: std::sync::atomic::AtomicBool,
    /// Set once this window's terminal frames are queued on the control
    /// session, never before.
    terminal_sent: std::sync::atomic::AtomicBool,
    /// One terminal sender at a time; a later caller finds `terminal_sent`.
    terminal: tokio::sync::Mutex<()>,
}

#[derive(Clone, Copy)]
struct EndFailure {
    code: Option<RefusalCode>,
    cause: &'static str,
    save_receipt: bool,
}

impl From<RefusalCode> for EndFailure {
    fn from(code: RefusalCode) -> Self {
        Self {
            code: Some(code),
            cause: code.as_str(),
            save_receipt: true,
        }
    }
}

impl EndFailure {
    const SESSION_LOST: Self = Self {
        code: None,
        cause: "control_session_lost",
        save_receipt: false,
    };

    const fn untyped(cause: &'static str) -> Self {
        Self {
            code: None,
            cause,
            save_receipt: true,
        }
    }
}

impl TargetWindow {
    /// Queue the window's final `done` (after its typed refusal, if any) for
    /// the confirming computer. That frame is the confirmer's only final
    /// answer once it saw `opened`, so a full queue is retried until the
    /// frames are queued or the control session ends; the queue can drain
    /// without the session ending.
    async fn send_terminal(&self, outcome: wire::DoneOutcome, refusal: Option<RefusalCode>) {
        use std::sync::atomic::Ordering;
        if !self.opened.is_cancelled() {
            return;
        }
        let _sending = self.terminal.lock().await;
        if self.terminal_sent.load(Ordering::Acquire) {
            return;
        }
        let refused = refusal.map(|code| Frame::WindowRefused {
            window: self.row.wire,
            code,
        });
        let done = Frame::Done {
            window: self.row.wire,
            outcome,
        };
        for frame in refused.into_iter().chain([done]) {
            loop {
                if self.control.ended.is_cancelled() || self.control.handle.is_closed() {
                    return;
                }
                if self.control.send(frame.clone()).await {
                    break;
                }
                tokio::select! {
                    () = self.control.ended.cancelled() => return,
                    () = tokio::time::sleep(TERMINAL_RETRY) => {}
                }
            }
        }
        self.terminal_sent.store(true, Ordering::Release);
    }
    /// Queue `remote_pair_opened`, the open's only answer, for the confirming
    /// computer. A confirmer that never gets an answer stops opening on that
    /// session, so a full queue is retried, as for the terminal frames, while
    /// the session and the window last.
    async fn deliver_opened(&self, shutdown: &CancellationToken) -> Result<(), EndFailure> {
        loop {
            if self.control.ended.is_cancelled()
                || self.control.handle.is_closed()
                || shutdown.is_cancelled()
                || self.cancel.is_cancelled()
            {
                return Err(EndFailure::SESSION_LOST);
            }
            if Instant::now() >= self.deadline {
                return Err(RefusalCode::Expired.into());
            }
            if self.control.send(Frame::Opened(self.row.wire)).await {
                self.opened.cancel();
                return Ok(());
            }
            tokio::select! {
                () = self.control.ended.cancelled() => {}
                () = shutdown.cancelled() => {}
                () = self.cancel.cancelled() => {}
                () = tokio::time::sleep(TERMINAL_RETRY) => {}
            }
        }
    }

    fn admit_leg(self: &Arc<Self>, mode: wire::Mode) -> (Option<ceremony::LegGuard>, bool) {
        if self.cancel.is_cancelled()
            || self.control.ended.is_cancelled()
            || Instant::now() >= self.deadline
        {
            return (None, false);
        }
        let Ok(mut state) = self.state.lock() else {
            return (None, false);
        };
        if mode == wire::Mode::Direct {
            state.direct_seen = true;
        }
        let crossed = state.leg.as_ref().is_some_and(|leg| leg.mode != mode);
        if state.claimed {
            return (None, crossed);
        }
        if let Some(leg) = &state.leg {
            if mode != wire::Mode::Direct || leg.mode == wire::Mode::Direct {
                return (None, crossed);
            }
            leg.cancelled.cancel();
        }
        let id = uuid::Uuid::new_v4().simple().to_string();
        let cancelled = self.cancel.child_token();
        state.leg = Some(Leg {
            id: id.clone(),
            mode,
            cancelled: cancelled.clone(),
        });
        (
            Some(ceremony::LegGuard {
                window: Arc::clone(self),
                id,
                cancelled,
            }),
            crossed,
        )
    }

    fn confirm(&self, attempt: wire::Attempt, decision: Decision) {
        if let Ok(mut state) = self.state.lock() {
            if !self.cancel.is_cancelled()
                && Instant::now() < self.deadline
                && state.transcript == Some(attempt)
                && state.code_queued
                && state.decision.is_none()
            {
                state.decision = Some(decision);
                self.decision.notify_one();
            }
        }
    }

    async fn publish_code(&self, attempt: wire::Attempt) -> bool {
        let frame = Frame::Code {
            attempt,
            code: wire::code(&attempt.transcript_hash),
        };
        let permit =
            tokio::time::timeout(Duration::from_secs(3), self.control.handle.reserve_send()).await;
        let (Ok(Ok(permit)), Ok(mut state)) = (permit, self.state.lock()) else {
            return false;
        };
        if self.cancel.is_cancelled()
            || self.control.ended.is_cancelled()
            || Instant::now() >= self.deadline
        {
            return false;
        }
        state.code_queued = permit
            .send(OutboundFrame {
                header_json: frame.header().into_bytes(),
                body: Vec::new(),
            })
            .is_ok();
        state.code_queued
    }
}

pub struct RemotePairHub {
    pub(crate) store: Arc<FedStore>,
    announcement_sessions: OnceLock<Arc<crate::runtime::OwnRecordSessions>>,
    grant_publisher: Arc<crate::runtime::GrantPublisher>,
    config: OnceLock<CpairConfig>,
    notices: OnceLock<Arc<dyn crate::config_consent::ModuleService>>,
    approvers: OnceLock<Arc<dyn LiveApproverOffers>>,
    /// Told when a vouch stores a key, so the app's requests and watches under
    /// its old key end.
    presence: OnceLock<Arc<crate::presence::PresenceRegistry>>,
    controls: Mutex<HashMap<PublicKey, Control>>,
    /// Connected computers whose version can't take a device from another
    /// computer, each with the end of its session.
    older_computers: Mutex<HashMap<PublicKey, CancellationToken>>,
    targets: Mutex<HashMap<PublicKey, Arc<TargetWindow>>>,
    status: Mutex<HashMap<PublicKey, Instant>>,
    status_active: Mutex<std::collections::HashSet<PublicKey>>,
    /// Relay pipes of unpaired devices in their handshake, whether for this
    /// ceremony or for a QR pairing.
    relay_half_open: tokio::sync::Semaphore,
    /// The pipe that each device has in its handshake now. The token ends the
    /// pipe's wait for its first message.
    relay_openers: Mutex<HashMap<PublicKey, Arc<CancellationToken>>>,
    /// Failed QR trials, counted for the listener and for relay pipes together.
    pub(crate) qr_trials: Arc<crate::qr_pairing::TrialLimits>,
    pub(crate) confirmer: confirmer::Confirmer,
    arbiter: arbiter::Arbiter,
    pub(crate) batches: batch::Coordinator,
    approval_keys: approval_key::Pending,
    introductions: introduce::Introductions,
    tasks: TaskTracker,
    task_admission: Mutex<()>,
    #[cfg(test)]
    before_grant_result: Mutex<Option<BlockingStage>>,
    #[cfg(test)]
    before_invalidate: Mutex<Option<AsyncStage>>,
}

#[cfg(test)]
type BlockingStage = (
    tokio::sync::oneshot::Sender<()>,
    std::sync::mpsc::Receiver<()>,
);
#[cfg(test)]
type AsyncStage = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

impl RemotePairHub {
    pub(crate) fn approval_runtime(&self) -> Option<Arc<crate::runtime::RendezvousRuntime>> {
        self.grant_publisher.runtime()
    }

    async fn admit_leg(
        &self,
        window: &Arc<TargetWindow>,
        mode: wire::Mode,
    ) -> Option<ceremony::LegGuard> {
        let (leg, crossed) = window.admit_leg(mode);
        if crossed {
            let store = Arc::clone(&self.store);
            let window = window.row.wire;
            let result = run_blocking("remote pairing crossed legs", move || {
                store.remote_pair_mark_crossed(window)
            })
            .await;
            if !matches!(result, Ok(Ok(()))) {
                tracing::warn!(target: "runtime", "could not record overlapping remote pairing legs");
            }
        }
        leg
    }
    pub fn new(store: Arc<FedStore>) -> Arc<Self> {
        Self::with_grant_publisher(store, Arc::default())
    }

    pub(crate) fn with_grant_publisher(
        store: Arc<FedStore>,
        grant_publisher: Arc<crate::runtime::GrantPublisher>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            announcement_sessions: OnceLock::new(),
            grant_publisher,
            config: OnceLock::new(),
            notices: OnceLock::new(),
            approvers: OnceLock::new(),
            presence: OnceLock::new(),
            controls: Mutex::default(),
            older_computers: Mutex::default(),
            targets: Mutex::default(),
            status: Mutex::default(),
            status_active: Mutex::default(),
            relay_half_open: tokio::sync::Semaphore::new(crate::runtime::LISTENER_HALF_OPEN_CAP),
            relay_openers: Mutex::default(),
            qr_trials: Arc::default(),
            confirmer: confirmer::Confirmer::default(),
            arbiter: arbiter::Arbiter::default(),
            batches: batch::Coordinator::default(),
            approval_keys: approval_key::Pending::default(),
            introductions: introduce::Introductions::default(),
            tasks: TaskTracker::new(),
            task_admission: Mutex::new(()),
            #[cfg(test)]
            before_grant_result: Mutex::default(),
            #[cfg(test)]
            before_invalidate: Mutex::default(),
        })
    }

    pub fn configure(&self, config: CpairConfig) {
        let _ = self.config.set(config);
    }

    pub fn configure_notices(&self, client: Arc<dyn crate::subc::LocalManagementCall>) {
        let _ = self
            .notices
            .set(Arc::new(crate::config_consent::ManagementService::new(
                client,
                crate::notice::AGENT_COORDINATION,
            )));
    }

    pub(crate) fn install_presence(&self, presence: Arc<crate::presence::PresenceRegistry>) {
        let _ = self.presence.set(presence);
    }

    pub(crate) fn install_announcement_sessions(
        &self,
        sessions: Arc<crate::runtime::OwnRecordSessions>,
    ) {
        let _ = self.announcement_sessions.set(sessions);
    }

    pub(crate) fn pairing_permission_changed(
        &self,
        peer: PublicKey,
        generation: u64,
        permission: crate::store::RemotePairPermission,
    ) {
        if let Some(sessions) = self.announcement_sessions.get() {
            sessions.pairing_permission_changed(peer, generation, permission);
        }
    }

    pub fn install_approvers(&self, approvers: Arc<dyn LiveApproverOffers>) {
        let _ = self.approvers.set(approvers);
    }

    pub(crate) fn ready(&self) -> bool {
        self.config.get().is_some()
    }

    pub(crate) fn config(&self) -> Option<&CpairConfig> {
        self.config.get()
    }

    pub(crate) fn spawn_tracked(
        &self,
        work: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> bool {
        let Ok(_guard) = self.task_admission.lock() else {
            return false;
        };
        if self.tasks.is_closed() {
            return false;
        }
        self.tasks.spawn(work);
        true
    }

    pub async fn drain(&self, budget: Duration) -> bool {
        {
            let Ok(_guard) = self.task_admission.lock() else {
                return false;
            };
            self.tasks.close();
        }
        tokio::time::timeout(budget, self.tasks.wait())
            .await
            .is_ok()
    }

    pub(crate) fn register(self: &Arc<Self>, control: Control) -> bool {
        let Ok(mut controls) = self.controls.lock() else {
            return false;
        };
        if control.ended.is_cancelled() {
            return false;
        }
        if controls
            .get(&control.key)
            .is_some_and(|old| old.session == control.session)
        {
            return true;
        }
        if let Some(old) = controls.insert(control.key, control.clone()) {
            old.ended.cancel();
        }
        let hub = Arc::clone(self);
        let shutdown = self.config.get().map(|config| config.shutdown.clone());
        let retired = control.clone();
        let is_device = control.batch_device.is_some();
        if !self.spawn_tracked(async move {
            tokio::select! {
                () = retired.ended.cancelled() => {},
                () = async { if let Some(shutdown) = shutdown { shutdown.cancelled().await } else { std::future::pending().await } } => retired.ended.cancel(),
            }
            if let Ok(mut controls) = hub.controls.lock() {
                if controls
                    .get(&retired.key)
                    .is_some_and(|entry| entry.session == retired.session)
                {
                    controls.remove(&retired.key);
                }
            }
            hub.confirmer.lost(&retired, RefusalCode::TargetUnavailable);
            hub.batch_control_lost(&retired).await;
        }) {
            controls.remove(&control.key);
            return false;
        }
        drop(controls);
        if control.own_app_key && !is_device {
            let store = Arc::clone(&self.store);
            self.spawn_tracked(async move { own_app_key::announce(store, control).await });
        }
        if is_device {
            self.introductions.device_connected();
        } else {
            self.introductions.session_changed();
        }
        true
    }

    fn target(&self, device: PublicKey) -> Option<Arc<TargetWindow>> {
        self.targets.lock().ok()?.get(&device).cloned()
    }

    fn target_for_control(
        &self,
        control: &Control,
        window: wire::Window,
    ) -> Option<Arc<TargetWindow>> {
        self.targets
            .lock()
            .ok()?
            .values()
            .find(|row| {
                row.row.wire == window
                    && row.control.key == control.key
                    && row.control.session == control.session
            })
            .cloned()
    }

    pub(crate) async fn control_frame(self: &Arc<Self>, control: &Control, frame: Frame) {
        if control.ended.is_cancelled()
            || !self.controls.lock().is_ok_and(|controls| {
                controls
                    .get(&control.key)
                    .is_some_and(|registered| registered.session == control.session)
            })
        {
            return;
        }
        if control.batch_device.is_some() {
            return;
        }
        match frame {
            Frame::Open { device_key, class } => match PublicKey::try_from_bytes(device_key) {
                Ok(key) => self.open_target(control, key, class).await,
                Err(_) => {
                    control
                        .send(Frame::OpenRefused(wire::OpenRefusal::Plain(
                            RefusalCode::NotAccountDevice,
                        )))
                        .await;
                }
            },
            Frame::Confirm { attempt, decision } => {
                if let Some(window) = self.target_for_control(control, attempt.window) {
                    window.confirm(attempt, decision);
                }
            }
            Frame::Cancel(window) => {
                if let Some(window) = self.target_for_control(control, window) {
                    self.end_target(&window, RefusalCode::Expired.into()).await;
                }
            }
            frame => {
                if let Some(id) = self.arbiter.batch(control) {
                    self.batch_frame(id, control, frame).await;
                } else if matches!(frame, Frame::Code { .. })
                    && !self.current_computer(control).await
                {
                    // The target that sent this code is no longer this
                    // computer's current computer pairing, so no answer can
                    // follow. Cancel the opened window so the target and the
                    // device stop waiting for one.
                    if let Some(window) = self.confirmer.lost(control, RefusalCode::NotPaired) {
                        control.send(Frame::Cancel(window)).await;
                    }
                } else {
                    self.confirmer.control_frame(control, frame).await;
                }
            }
        }
    }

    pub(crate) async fn current_computer(&self, control: &Control) -> bool {
        let store = Arc::clone(&self.store);
        let key = control.key;
        let read = run_blocking("remote pairing computer generation", move || {
            store.remote_pair_computer_generation(key)
        })
        .await;
        !control.ended.is_cancelled()
            && matches!(read, Ok(Ok(Some(generation))) if generation == control.generation)
    }

    async fn open_target(self: &Arc<Self>, control: &Control, device: PublicKey, class: Class) {
        let Some(config) = self.config.get() else {
            return;
        };
        let store = Arc::clone(&self.store);
        let bound = control.clone();
        let own = config.keypair.public();
        let opened = run_blocking("remote pairing open", move || {
            // Read the current display name for a new window, not the name
            // cached at session setup. Existing windows keep what they showed.
            let name = store
                .paired_device_name(bound.key)
                .map_err(|error| error.to_string())?
                .unwrap_or(bound.name);
            let profile = store
                .remote_pair_profile(class)
                .map_err(|error| error.to_string())?;
            let mut id = [0; 16];
            rand::rngs::OsRng
                .try_fill_bytes(&mut id)
                .map_err(|error| error.to_string())?;
            store
                .remote_pair_open(RemotePairOpen {
                    own,
                    confirmer: bound.key,
                    confirmer_generation: bound.generation,
                    session_id: &hex::encode(bound.session),
                    device,
                    class,
                    profile,
                    id,
                })
                .map(|result| result.map(|row| (row, name)))
                .map_err(|error| error.to_string())
        })
        .await;
        let (row, name) = match opened {
            Ok(Ok(Ok(opened))) => opened,
            Ok(Ok(Err(refusal))) => {
                control.send(Frame::OpenRefused(refusal)).await;
                return;
            }
            _ => {
                control
                    .send(Frame::OpenRefused(wire::OpenRefusal::Plain(
                        RefusalCode::TargetUnavailable,
                    )))
                    .await;
                return;
            }
        };
        let name = safe_name(&name, control.key);
        let confirmer_name =
            wire::ConfirmerName::new(name).expect("display-safe name or fingerprint");
        let window = Arc::new(TargetWindow {
            deadline: Instant::now()
                + Duration::from_millis(row.deadline_ms.saturating_sub(fed_core::time::now_ms())),
            binding: wire::Binding {
                window: row.wire,
                class,
                confirmer_key: *control.key.as_bytes(),
                confirmer_name,
            },
            row,
            control: control.clone(),
            opened: CancellationToken::new(),
            cancel: CancellationToken::new(),
            state: Mutex::default(),
            decision: tokio::sync::Notify::new(),
            ending: std::sync::atomic::AtomicBool::new(false),
            terminal_sent: std::sync::atomic::AtomicBool::new(false),
            terminal: tokio::sync::Mutex::new(()),
        });
        let added = self.targets.lock().is_ok_and(|mut targets| {
            targets.insert(device, Arc::clone(&window));
            true
        });
        if !added {
            self.end_target(&window, EndFailure::SESSION_LOST).await;
            return;
        }
        let hub = Arc::clone(self);
        let watched = Arc::clone(&window);
        let shutdown = config.shutdown.clone();
        if !self.spawn_tracked(async move {
            if let Err(failure) = watched.deliver_opened(&shutdown).await {
                hub.end_target(&watched, failure).await;
                return;
            }
            let failure = tokio::select! {
                biased;
                () = watched.control.ended.cancelled() => EndFailure::SESSION_LOST,
                () = shutdown.cancelled() => EndFailure::SESSION_LOST,
                () = watched.cancel.cancelled() => return,
                () = tokio::time::sleep_until(watched.deadline) => RefusalCode::Expired.into(),
            };
            hub.end_target(&watched, failure).await;
        }) {
            self.end_target(&window, EndFailure::SESSION_LOST).await;
            return;
        }
        if wire::mode(wire::Leg::Relay, device.as_bytes(), own.as_bytes())
            == Ok(wire::Mode::TargetRelay)
        {
            let hub = Arc::clone(self);
            self.spawn_tracked(async move {
                hub.open_relay(window).await;
            });
        }
    }

    async fn end_target(&self, window: &TargetWindow, failure: EndFailure) {
        use std::sync::atomic::Ordering;
        if window.ending.swap(true, Ordering::AcqRel) {
            return;
        }
        #[cfg(test)]
        {
            let stage = self.before_invalidate.lock().unwrap().take();
            if let Some((entered, release)) = stage {
                let _ = entered.send(());
                let _ = release.await;
            }
        }
        window.cancel.cancel();
        let row = window.row.clone();
        let store = Arc::clone(&self.store);
        let outcome = run_blocking("remote pairing end", move || {
            // Fence the durable row before writing its terminal audit or
            // receipt. A slow or failed cleanup cannot restore authority.
            for retry in 0..3 {
                match store.remote_pair_mark_dead(row.wire, failure.save_receipt) {
                    Ok(true) => break,
                    Ok(false) => {
                        return store.remote_pair_was_granted(row.wire).map(|granted| {
                            if granted {
                                wire::DoneOutcome::Granted
                            } else {
                                wire::DoneOutcome::NotGranted
                            }
                        })
                    }
                    Err(error) if retry == 2 => {
                        tracing::warn!(target: "runtime", %error,
                            "remote pairing window invalidation failed");
                        // The confirmer still needs a final answer. The
                        // window's cancellation was set before this fence, and
                        // the grant transaction checks it, so a grant that
                        // is not recorded by now did not happen. If even
                        // this read fails, nothing is sent and the confirmer
                        // reports the result as unknown.
                        return store.remote_pair_was_granted(row.wire).map(|granted| {
                            if granted {
                                wire::DoneOutcome::Granted
                            } else {
                                wire::DoneOutcome::NotGranted
                            }
                        });
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(25)),
                }
            }
            for retry in 0..3 {
                match store.remote_pair_end(&row, failure.cause, failure.save_receipt) {
                    Ok(_) => return Ok(wire::DoneOutcome::NotGranted),
                    Err(error) if retry == 2 => tracing::warn!(target: "runtime", %error,
                        "remote pairing window cleanup failed"),
                    Err(_) => std::thread::sleep(Duration::from_millis(25)),
                }
            }
            Ok(wire::DoneOutcome::NotGranted)
        })
        .await;
        self.remove_target(window);
        if let Ok(Ok(mut outcome)) = outcome {
            // Cancellation can race a commit. A durable grant reported by
            // cleanup must also wait for the device to be admissible
            // (`publish_granted_peer`), as the ceremony's own result does.
            if outcome == wire::DoneOutcome::Granted
                && self
                    .grant_publisher
                    .publish_granted_peer(&self.store, window.row.device.key)
                    .await
                    == crate::runtime::GrantPublication::Withdrawn
            {
                outcome = wire::DoneOutcome::NotGranted;
            }
            let refusal = if outcome == wire::DoneOutcome::NotGranted {
                failure.code
            } else {
                None
            };
            window.send_terminal(outcome, refusal).await;
        }
    }

    fn remove_target(&self, window: &TargetWindow) {
        if let Ok(mut targets) = self.targets.lock() {
            if targets
                .get(&window.row.device.key)
                .is_some_and(|entry| entry.row.wire == window.row.wire)
            {
                targets.remove(&window.row.device.key);
            }
        }
    }
}

fn prompt_platform(platform: &str) -> &'static str {
    ["ios", "android", "macos", "windows", "linux"]
        .into_iter()
        .find(|&known| known == platform)
        .unwrap_or("unknown")
}

fn prompt_name(name: &str, key: PublicKey) -> String {
    // Quotes delimit names in the prompt, so a literal quote must not reach it.
    if name.contains('"') {
        key.fingerprint()[..8].to_owned()
    } else {
        safe_name(name, key)
    }
}

pub(crate) fn safe_name(name: &str, key: PublicKey) -> String {
    if name.trim().is_empty()
        || name.chars().count() > wire::CONFIRMER_NAME_MAX_CHARS
        || fed_core::pairing::display_safe(name) != name
    {
        key.fingerprint()[..8].to_owned()
    } else {
        name.to_owned()
    }
}

//! Computer roles for the standalone remote pairing ceremony.

use crate::{
    blocking::run_blocking,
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
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

#[path = "remote_pair/ceremony.rs"]
mod ceremony;
pub(crate) use ceremony::Accepted;
#[path = "remote_pair/confirmer.rs"]
pub(crate) mod confirmer;

#[derive(Clone)]
pub(crate) struct Control {
    pub key: PublicKey,
    pub name: String,
    pub generation: u64,
    pub session: [u8; 32],
    pub handle: SessionHandle,
    pub ended: CancellationToken,
    pub unanswered_open: Arc<std::sync::atomic::AtomicBool>,
    pub last_opened: Arc<std::sync::atomic::AtomicU64>,
}

impl Control {
    async fn send(&self, frame: Frame) -> bool {
        if self.ended.is_cancelled() {
            return false;
        }
        matches!(
            tokio::time::timeout(
                Duration::from_secs(3),
                self.handle.send(OutboundFrame {
                    header_json: frame.header().into_bytes(),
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
    crossed: bool,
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
}

impl TargetWindow {
    fn admit_leg(self: &Arc<Self>, mode: wire::Mode) -> Option<ceremony::LegGuard> {
        if self.cancel.is_cancelled()
            || self.control.ended.is_cancelled()
            || Instant::now() >= self.deadline
        {
            return None;
        }
        let mut state = self.state.lock().ok()?;
        if mode == wire::Mode::Direct {
            state.direct_seen = true;
        }
        if let Some(leg) = &state.leg {
            if leg.mode != mode {
                state.crossed = true;
            }
        }
        if state.claimed {
            return None;
        }
        if let Some(leg) = &state.leg {
            if mode != wire::Mode::Direct || leg.mode == wire::Mode::Direct {
                return None;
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
        Some(ceremony::LegGuard {
            window: Arc::clone(self),
            id,
            cancelled,
        })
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
    config: OnceLock<CpairConfig>,
    notices: OnceLock<Arc<dyn crate::config_consent::ModuleService>>,
    controls: Mutex<HashMap<PublicKey, Control>>,
    targets: Mutex<HashMap<PublicKey, Arc<TargetWindow>>>,
    status: Mutex<HashMap<PublicKey, Instant>>,
    status_active: Mutex<std::collections::HashSet<PublicKey>>,
    relay_half_open: tokio::sync::Semaphore,
    relay_openers: Mutex<std::collections::HashSet<PublicKey>>,
    pub(crate) confirmer: confirmer::Confirmer,
}

impl RemotePairHub {
    pub fn new(store: Arc<FedStore>) -> Arc<Self> {
        Arc::new(Self {
            store,
            config: OnceLock::new(),
            notices: OnceLock::new(),
            controls: Mutex::default(),
            targets: Mutex::default(),
            status: Mutex::default(),
            status_active: Mutex::default(),
            relay_half_open: tokio::sync::Semaphore::new(crate::runtime::LISTENER_HALF_OPEN_CAP),
            relay_openers: Mutex::default(),
            confirmer: confirmer::Confirmer::default(),
        })
    }

    pub fn configure(&self, config: CpairConfig) {
        let _ = self.config.set(config);
    }

    pub fn configure_notices(&self, client: Arc<dyn crate::subc::LocalManagementCall>) {
        let _ = self.notices.set(Arc::new(
            crate::config_consent::ManagementService::prefrontal(client),
        ));
    }

    pub(crate) fn ready(&self) -> bool {
        self.config.get().is_some()
    }

    pub(crate) fn config(&self) -> Option<&CpairConfig> {
        self.config.get()
    }

    pub(crate) fn register(self: &Arc<Self>, control: Control) {
        let Ok(mut controls) = self.controls.lock() else {
            return;
        };
        if let Some(old) = controls.insert(control.key, control.clone()) {
            old.ended.cancel();
        }
        let hub = Arc::clone(self);
        tokio::spawn(async move {
            control.ended.cancelled().await;
            if let Ok(mut controls) = hub.controls.lock() {
                if controls
                    .get(&control.key)
                    .is_some_and(|entry| entry.session == control.session)
                {
                    controls.remove(&control.key);
                }
            }
            hub.confirmer.lost(&control);
        });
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
        if control.ended.is_cancelled() {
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
                    window.cancel.cancel();
                    self.end_target(&window, RefusalCode::Expired).await;
                }
            }
            Frame::Code { .. } if !self.current_computer(control).await => {
                self.confirmer.lost(control)
            }
            _ => self.confirmer.control_frame(control, frame).await,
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
        let profile = config
            .profile
            .as_ref()
            .map(|paths| (paths.path.clone(), paths.store_path.clone()));
        let store = Arc::clone(&self.store);
        let bound = control.clone();
        let own = config.keypair.public();
        let opened = run_blocking("remote pairing open", move || {
            let profile = profile.and_then(|(path, db)| {
                crate::cli::remote_pair::remote_profile(&path, &db, class)
                    .ok()
                    .flatten()
            });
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
                .map_err(|error| error.to_string())
        })
        .await;
        let row = match opened {
            Ok(Ok(Ok(row))) => row,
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
        let name = safe_name(&control.name, control.key);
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
        });
        let added = self.targets.lock().is_ok_and(|mut targets| {
            targets.insert(device, Arc::clone(&window));
            true
        });
        if !added || !control.send(Frame::Opened(window.row.wire)).await {
            self.end_target(&window, RefusalCode::Expired).await;
            return;
        }
        window.opened.cancel();
        let hub = Arc::clone(self);
        let watched = Arc::clone(&window);
        let shutdown = config.shutdown.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = tokio::time::sleep_until(watched.deadline) => {},
                () = watched.control.ended.cancelled() => {},
                () = shutdown.cancelled() => {},
                () = watched.cancel.cancelled() => {},
            }
            hub.end_target(&watched, RefusalCode::Expired).await;
        });
        if wire::mode(wire::Leg::Relay, device.as_bytes(), own.as_bytes())
            == Ok(wire::Mode::TargetRelay)
        {
            let hub = Arc::clone(self);
            tokio::spawn(async move {
                hub.open_relay(window).await;
            });
        }
    }

    async fn end_target(&self, window: &TargetWindow, code: RefusalCode) {
        let (transcript, crossed) = window
            .state
            .lock()
            .map(|state| (state.transcript.map(|a| a.transcript_hash), state.crossed))
            .unwrap_or_default();
        let row = window.row.clone();
        let store = Arc::clone(&self.store);
        if !matches!(
            run_blocking("remote pairing end", move || store.remote_pair_end(
                &row,
                transcript.as_ref(),
                code,
                crossed
            ))
            .await,
            Ok(Ok(true))
        ) {
            return;
        }
        window.cancel.cancel();
        self.remove_target(window);
        if window.opened.is_cancelled() {
            window
                .control
                .send(Frame::WindowRefused {
                    window: window.row.wire,
                    code,
                })
                .await;
            window
                .control
                .send(Frame::Done {
                    window: window.row.wire,
                    outcome: wire::DoneOutcome::NotGranted,
                })
                .await;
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

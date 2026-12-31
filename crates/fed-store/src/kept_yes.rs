//! One confirmation for a new computer and for Alfonso.
//!
//! Alfonso takes three steps to work with another computer: the two computers
//! pair, that computer adds Alfonso, and it accepts Alfonso's approval key. The
//! question of the first step can name all three. The person's yes to it is kept
//! here, so that the other two steps don't ask again.
//!
//! A kept yes gives access without a question, so it counts only for exactly
//! what the question said, once for each step and for a short time. It lives in
//! memory only. Whenever anything about it is in doubt, it doesn't count, and
//! the person is asked as usual.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    time::Duration,
};

use fed_core::{identity::PublicKey, time::now_ms};
use subc_client_rs::{ConfigSafetyLevelsResponse, ConsumerOptions, ModuleHandle, SafetyLevel};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::{blocking::run_blocking, store::FedStore};

/// How long after the pairing was saved a kept yes counts.
const LIFETIME: Duration = Duration::from_secs(2 * 60);
/// How long one read of the safety level may take, connecting included. The
/// other computer waits for an answer meanwhile.
const LEVEL_TIMEOUT: Duration = Duration::from_secs(3);

/// Reads this computer's safety level.
#[async_trait::async_trait]
pub trait SafetyLevels: Send + Sync {
    /// The daemon's whole answer, or why there is none. The reason is logged,
    /// so it must not contain any settings.
    async fn read(&self) -> Result<ConfigSafetyLevelsResponse, String>;
}

/// Asks the daemon for the safety level.
///
/// The daemon answers questions about settings only on a connection whose user
/// the system vouches for. Callosum's shared connection isn't one, so each read
/// opens a local connection and closes it again.
pub struct DaemonSafetyLevels {
    pub handle: ModuleHandle,
    pub connection_file: PathBuf,
}

#[async_trait::async_trait]
impl SafetyLevels for DaemonSafetyLevels {
    async fn read(&self) -> Result<ConfigSafetyLevelsResponse, String> {
        let consumer = self
            .handle
            .consumer_local(&self.connection_file, ConsumerOptions::default())
            .await
            .map_err(|error| error.to_string())?;
        // The message of a refused or unreadable answer can quote a setting,
        // so only its code is passed on.
        consumer.config_safety_levels().await.map_err(|error| {
            error
                .code()
                .unwrap_or("the daemon gave no usable answer")
                .to_owned()
        })
    }
}

/// A route that the daemon says the installed Alfonso opened.
#[derive(Clone)]
pub struct AppRoute {
    /// The route's channel and epoch.
    id: (u16, u32),
    ended: CancellationToken,
}

impl AppRoute {
    /// `ended` is cancelled when the route ends, and before another route can
    /// get the same `id`.
    pub fn new(id: (u16, u32), ended: CancellationToken) -> Self {
        Self { id, ended }
    }

    pub fn live(&self) -> bool {
        !self.ended.is_cancelled()
    }

    pub fn ended(&self) -> &CancellationToken {
        &self.ended
    }
}

/// What the person's yes in the system's question covers.
pub struct Answered {
    pub computer: PublicKey,
    pub app: PublicKey,
    /// The decoded key, if the question named it.
    pub approval_key: Option<Vec<u8>>,
    pub route: AppRoute,
    /// The safety level just before the question.
    pub level: Arc<ConfigSafetyLevelsResponse>,
}

struct KeptYes {
    answered: Answered,
    /// `None` until the pairing is saved. Until then the yes doesn't count.
    saved: Option<Saved>,
    app_added: bool,
    key_sent: bool,
}

struct Saved {
    /// The pairing that the person confirmed. A new pairing with the same
    /// computer has another generation.
    generation: u64,
    until: Instant,
    /// The same moment on the system clock, which also runs while the computer
    /// sleeps.
    until_ms: u64,
}

impl Saved {
    fn counts(&self) -> bool {
        Instant::now() < self.until && now_ms() < self.until_ms
    }
}

/// One of the two steps that a kept yes can stand for.
pub enum Step {
    AddApp,
    SendKey {
        /// The fingerprint of the computer that gets the key.
        computer: String,
        key: Vec<u8>,
    },
}

/// A step that wants to run on the yes to the pairing in `window_id`.
pub struct Request {
    pub window_id: i64,
    pub app: [u8; 32],
    pub route: AppRoute,
    pub step: Step,
}

/// The pairing whose yes covers a request.
#[derive(Clone, Copy)]
pub struct Covered {
    pub computer: PublicKey,
    pub generation: u64,
}

impl KeptYes {
    fn covers(&self, request: &Request) -> Option<Covered> {
        let yes = &self.answered;
        let step = match &request.step {
            Step::AddApp => !self.app_added,
            Step::SendKey { computer, key } => {
                !self.key_sent
                    && yes.computer.fingerprint() == *computer
                    && yes.approval_key.as_ref() == Some(key)
            }
        };
        let saved = self.saved.as_ref().filter(|saved| saved.counts())?;
        (step
            && *yes.app.as_bytes() == request.app
            && yes.route.id == request.route.id
            && yes.route.live()
            && request.route.live())
        .then_some(Covered {
            computer: yes.computer,
            generation: saved.generation,
        })
    }

    fn used(&mut self, step: &Step) -> &mut bool {
        match step {
            Step::AddApp => &mut self.app_added,
            Step::SendKey { .. } => &mut self.key_sent,
        }
    }
}

/// The kept yeses, by the id of the pairing window that asked.
#[derive(Default)]
pub struct KeptYeses {
    yeses: Mutex<HashMap<i64, KeptYes>>,
    levels: OnceLock<Arc<dyn SafetyLevels>>,
    added_app: tokio::sync::Mutex<Option<PublicKey>>,
}

impl KeptYeses {
    /// After a panic the entries may be out of date, and an entry gives access.
    /// So they are dropped, and the person is asked.
    fn lock(&self) -> MutexGuard<'_, HashMap<i64, KeptYes>> {
        crate::lock_poison::lock_or_refuse(&self.yeses).unwrap_or_else(|poisoned| {
            let mut yeses = poisoned.into_inner();
            yeses.clear();
            yeses
        })
    }

    pub(crate) fn install_levels(&self, levels: Arc<dyn SafetyLevels>) {
        let _ = self.levels.set(levels);
    }

    /// This computer's safety level, or `None` if it can't be read. A failure
    /// is logged here, once for each call.
    pub async fn read_level(&self) -> Option<ConfigSafetyLevelsResponse> {
        let read = match self.levels.get() {
            Some(levels) => tokio::time::timeout(LEVEL_TIMEOUT, levels.read())
                .await
                .unwrap_or_else(|_| Err("no answer in time".into())),
            None => Err("not ready yet".into()),
        };
        read.inspect_err(|error| {
            tracing::warn!(target: "callosum", %error,
                "could not read this computer's safety level; a pairing's confirmation won't stand for the steps after it");
        })
        .ok()
    }

    /// Whether this computer is at the safety level Locked. Settings that match
    /// no level exactly count as the level they are nearest to. If nobody can
    /// say which one that is, this is `true`.
    pub async fn locked(&self) -> bool {
        self.read_level()
            .await
            .and_then(|level| level.matches.or(level.nearest))
            .is_none_or(|level| level == SafetyLevel::Locked)
    }

    /// The person said yes in the question of `window_id`. This must be called
    /// before the pairing can be saved.
    pub fn answered(&self, window_id: i64, answered: Answered) {
        let mut yeses = self.lock();
        // Only one window can be waiting for its pairing at a time, so an
        // older entry without one can't get it any more.
        yeses.retain(|_, yes| {
            yes.answered.route.live() && yes.saved.as_ref().is_some_and(Saved::counts)
        });
        yeses.insert(
            window_id,
            KeptYes {
                answered,
                saved: None,
                app_added: false,
                key_sent: false,
            },
        );
    }

    pub fn forget(&self, window_id: i64) {
        self.lock().remove(&window_id);
    }

    /// The pairing of `window_id` with `computer` was saved. `generation` is
    /// that pairing's if the person confirmed it in the system's question,
    /// otherwise `None`. Whatever was kept for an older pairing with this
    /// computer ends.
    pub(crate) fn paired(&self, window_id: i64, computer: PublicKey, generation: Option<u64>) {
        let mut yeses = self.lock();
        let yes = yeses.remove(&window_id);
        yeses.retain(|_, yes| yes.answered.computer != computer);
        if let (Some(mut yes), Some(generation)) = (yes, generation) {
            if yes.answered.computer == computer {
                yes.saved = Some(Saved {
                    generation,
                    until: Instant::now() + LIFETIME,
                    until_ms: now_ms() + LIFETIME.as_millis() as u64,
                });
                yeses.insert(window_id, yes);
            }
        }
    }

    fn find(&self, request: &Request) -> Option<(Covered, Arc<ConfigSafetyLevelsResponse>)> {
        let yeses = self.lock();
        let yes = yeses.get(&request.window_id)?;
        Some((yes.covers(request)?, Arc::clone(&yes.answered.level)))
    }

    /// Use the yes up for this step, if it still covers the request and belongs
    /// to the pairing with this `generation`. Of two calls at the same moment
    /// only one gets it.
    #[must_use]
    pub fn claim(&self, request: &Request, generation: u64) -> bool {
        let mut yeses = self.lock();
        let Some(yes) = yeses.get_mut(&request.window_id) else {
            return false;
        };
        if yes
            .covers(request)
            .is_none_or(|covered| covered.generation != generation)
        {
            return false;
        }
        *yes.used(&request.step) = true;
        true
    }

    /// The step that claimed the yes was refused before it did anything.
    pub fn give_back(&self, request: &Request) {
        if let Some(yes) = self.lock().get_mut(&request.window_id) {
            *yes.used(&request.step) = false;
        }
    }

    /// Move the end of a kept yes on the system clock, as if the computer had
    /// slept.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn end_on_system_clock(&self, window_id: i64) {
        let mut yeses = self.lock();
        let saved = yeses.get_mut(&window_id).unwrap().saved.as_mut().unwrap();
        saved.until_ms = now_ms();
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn poison(&self) {
        std::thread::scope(|scope| {
            let holder = scope.spawn(|| {
                let _held = self.lock();
                panic!("a thread fails while it holds the lock");
            });
            holder.join().unwrap_err();
        });
    }
}

/// The pairing whose kept yes covers `request` now, if there is one: it was
/// kept for exactly this, the two computers are still paired as they were then,
/// and this computer's safety level hasn't changed since the question. This
/// doesn't use the yes up; see [`KeptYeses::claim`].
pub async fn covered(store: &Arc<FedStore>, request: &Request) -> Option<Covered> {
    let (covered, level) = store.kept_yeses.find(request)?;
    let reader = Arc::clone(store);
    let generation = run_blocking("pairing of a kept confirmation", move || {
        reader.remote_pair_computer_generation(covered.computer)
    })
    .await;
    if !matches!(generation, Ok(Ok(Some(generation))) if generation == covered.generation) {
        return None;
    }
    if store.kept_yeses.read_level().await? != *level {
        // It stays ended, even if the person changes the level back.
        store.kept_yeses.forget(request.window_id);
        return None;
    }
    Some(covered)
}

/// A kept confirmation from the approval of a computer, rather than a code
/// window. The same app can use it again while it remains enrolled and the
/// computer's pairing keeps the one-app permission.
pub struct Added<'a> {
    pub pairing: Covered,
    app: PublicKey,
    route: CancellationToken,
    slot: tokio::sync::MutexGuard<'a, Option<PublicKey>>,
}

impl Added<'_> {
    /// Once the app starts a batch or its key is accepted, keep its identity
    /// for the next computer. A refusal before either doesn't name our app.
    pub fn remember(mut self) {
        *self.slot = Some(self.app);
    }

    /// The pairing and account list can change while the operation finds the
    /// target's control session. Check them again before using that session.
    pub async fn still_current(&self, store: &Arc<FedStore>) -> bool {
        if self.route.is_cancelled() {
            return false;
        }
        let reader = Arc::clone(store);
        let Covered {
            computer,
            generation,
        } = self.pairing;
        let app = self.app;
        let previous = *self.slot;
        let target = run_blocking("pairing of an added computer", move || {
            reader.added_app_target(&computer.fingerprint(), app, previous)
        })
        .await;
        matches!(target, Ok(Ok(Some((key, current)))) if key == computer && current == generation)
            && !self.route.is_cancelled()
    }
}

pub async fn added<'a>(
    store: &'a Arc<FedStore>,
    route: &AppRoute,
    allow_widening: bool,
    app: PublicKey,
    fingerprint: &str,
) -> Option<Added<'a>> {
    if !route.live() || !allow_widening {
        return None;
    }
    let previous_app = store.kept_yeses.added_app.lock().await;
    if !route.live() || store.kept_yeses.locked().await {
        return None;
    }
    let previous = *previous_app;
    let reader = Arc::clone(store);
    let fingerprint = fingerprint.to_owned();
    let (computer, generation) = run_blocking("pairing of an added computer", move || {
        reader.added_app_target(&fingerprint, app, previous)
    })
    .await
    .ok()?
    .ok()??;
    if !route.live() {
        return None;
    }
    Some(Added {
        pairing: Covered {
            computer,
            generation,
        },
        app,
        route: route.ended().clone(),
        slot: previous_app,
    })
}

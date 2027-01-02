//! Tells this computer's CortexKit service which devices may approve its settings.
//!
//! The service keeps the list and checks each signature itself. Here we hand over the keys
//! once, offer a key while its device registers it, and take away what isn't paired any
//! more. A key that the service doesn't list is never offered from the store, because other
//! programs of the same user can write that file.
//!
//! What the service answered counts only for the registration in which it answered. A new
//! registration starts with a new take-over, and an answer that comes later is dropped.
//! One lock covers take-over, comparison, placement and offers. No notice is posted under it.

use std::{collections::BTreeSet, fmt, future::Future, sync::Arc, time::Duration};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_store::StoreError;
use fed_core::{identity::PublicKey, pairing::display_safe};
use fed_store::management_watch::ExternalRevision;
use subc_client_rs::{ModuleHandle, ScopeCallError};
use subc_protocol::approver::{self, *};
use tokio::{
    sync::{watch, Mutex, Notify},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use crate::{
    approval_public_key::{key_fingerprint, ApprovalKey, KeyKind},
    blocking::run_blocking,
    config_consent::ModuleService,
    management_watch::LOCAL_BACKSTOP,
    notice::announce_approvers,
    roster::DeviceClass,
    store::{ApproverSnapshot, FedStore},
};

/// Health metric used by the local start-anew command to wait for the service's answer.
pub const TAKE_OVER_ANSWERED_METRIC: &str = "approver_take_over_answered";

/// The longest wait for one answer of the service. The client's own limit doesn't cover the
/// time in which a request waits to be sent.
const CALL_WAIT: Duration = Duration::from_secs(10);
/// The longest wait of a device that registers its key.
const OFFER_WAIT: Duration = Duration::from_secs(30);
/// The longest wait of an app that asks how its key stands. Without an answer it is told
/// nothing about that, so it shouldn't wait long.
const STANDING_WAIT: Duration = Duration::from_secs(3);
/// The pause after a failure that can pass by itself.
const RETRY: Duration = Duration::from_secs(5);
/// The pause before the notice to the person is posted again.
const POST_RETRY: Duration = Duration::from_secs(30);
/// The list is compared again after this time even if nothing signalled a change.
const BACKSTOP: Duration = Duration::from_secs(300);
/// How often one step starts again because the registration or the store changed meanwhile.
const ATTEMPTS: usize = 4;
const PLACE_ATTEMPTS: usize = 3;
const PLACE_WAIT: Duration = Duration::from_secs(60);
const ADDER_WAIT: Duration = Duration::from_secs(15);

/// The service's side of the list.
#[async_trait::async_trait]
trait Service: Send + Sync {
    /// Whether the service of the present registration keeps the list.
    fn supported(&self) -> bool;
    async fn take_over(&self, request: TakeOverRequest) -> Result<TakeOverReply, Failure>;
    async fn offer(
        &self,
        device: ApproverKey,
        added_by: Option<PublicKey>,
    ) -> Result<ListedState, Failure>;
    fn supports_place(&self) -> bool;
    async fn place(&self, request: PlaceRequest) -> Result<(), Failure>;
    async fn end(&self, what: EndWhat) -> Result<(), Failure>;
    async fn announced(&self, id: String) -> Result<(), Failure>;
    /// The keys and open places as the service has them now.
    async fn read(&self) -> Result<ReadReply, Failure>;
}

#[async_trait::async_trait]
impl Service for ModuleHandle {
    fn supported(&self) -> bool {
        self.supports_approver_keys()
    }

    async fn take_over(&self, request: TakeOverRequest) -> Result<TakeOverReply, Failure> {
        Ok(self.approver_take_over(request).await?)
    }

    async fn offer(
        &self,
        device: ApproverKey,
        added_by: Option<PublicKey>,
    ) -> Result<ListedState, Failure> {
        Ok(match added_by {
            Some(adder) => self.approver_offer_added_by(device, adder.to_hex()).await?,
            None => self.approver_offer(device).await?,
        })
    }

    fn supports_place(&self) -> bool {
        self.supports_approver_place()
    }

    async fn place(&self, request: PlaceRequest) -> Result<(), Failure> {
        Ok(self
            .approver_place(request.device_key, request.may_add)
            .await?)
    }

    async fn end(&self, what: EndWhat) -> Result<(), Failure> {
        self.approver_end(what).await?;
        Ok(())
    }

    async fn announced(&self, id: String) -> Result<(), Failure> {
        Ok(self.approver_announced(id).await?)
    }

    async fn read(&self) -> Result<ReadReply, Failure> {
        Ok(self.approver_read().await?)
    }
}

/// This computer's side of the list.
trait Local: Send + Sync {
    fn snapshot(&self) -> Result<ApproverSnapshot, StoreError>;
    /// Changes that this process made.
    fn changes(&self) -> watch::Receiver<u64>;
    fn introductions(&self) -> Option<watch::Receiver<u64>> {
        None
    }
    /// Changes of the file, which also come from commands in other processes.
    fn file(&self) -> Option<Arc<ExternalRevision>>;
}

impl Local for FedStore {
    fn snapshot(&self) -> Result<ApproverSnapshot, StoreError> {
        self.approver_snapshot()
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.management_signals.subscribe_pairing()
    }

    fn introductions(&self) -> Option<watch::Receiver<u64>> {
        Some(self.management_signals.subscribe_introductions())
    }

    fn file(&self) -> Option<Arc<ExternalRevision>> {
        Some(self.external_revision(LOCAL_BACKSTOP))
    }
}

/// Why a step ended early. The texts go into logs and answers, so they hold no text of the
/// store or the service except for the service's error code.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Failure {
    Unsupported,
    /// A new registration began, so nothing of the last one counts.
    Reconnected,
    Unreadable,
    /// The devices changed during every read.
    Moving,
    Refused(String),
    Unanswered,
    /// The offered key isn't the one that is registered for this pairing now.
    NotCurrent,
    /// The connection over which the device registered its key has ended.
    NotLive,
}

impl Failure {
    fn code(&self) -> Option<&str> {
        match self {
            Self::Refused(code) => Some(code),
            _ => None,
        }
    }

    /// Whether the step can start again at once.
    fn starts_again(&self) -> bool {
        *self == Self::Reconnected || self.code() == Some(approver::TAKE_OVER_FIRST)
    }

    /// Whether the service wants to hear nothing more until its next registration.
    fn ends_registration(&self) -> bool {
        matches!(
            self.code(),
            Some(
                approver::STORE_UNAVAILABLE
                    | approver::COMPUTER_CHANGED
                    | approver::SENDER_NOT_ALLOWED
            )
        )
    }

    /// Whether the same request would be refused again.
    fn is_final(&self) -> bool {
        matches!(
            self.code(),
            Some(approver::KEY_INVALID | approver::LIST_FULL)
        )
    }

    fn pause(&self) -> Duration {
        if *self == Self::Unsupported || self.ends_registration() || self.is_final() {
            BACKSTOP
        } else {
            RETRY
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "the service doesn't keep the approval keys",
            Self::Reconnected => "the service registered again meanwhile",
            Self::Unreadable => "the approval keys can't be read",
            Self::Moving => "the paired devices keep changing",
            Self::Refused(code) => return write!(f, "the service refused with {code}"),
            Self::Unanswered => "the service didn't answer",
            Self::NotCurrent => "the key isn't registered for the present pairing",
            Self::NotLive => "the connection that registered the key has ended",
        })
    }
}

impl From<ScopeCallError> for Failure {
    fn from(error: ScopeCallError) -> Self {
        match error {
            ScopeCallError::NotSupported { .. } => Self::Unsupported,
            ScopeCallError::Refused { code, .. } => Self::Refused(code),
            _ => Self::Unanswered,
        }
    }
}

/// What the service has, as far as it answered in one registration.
struct View {
    registration: u64,
    pairing_revision: u64,
    keys: Vec<ListedKey>,
    /// The static keys of all devices that may have an open place there: those that the
    /// service named, and those that were paired, or about to be, since then.
    devices: BTreeSet<String>,
}

impl View {
    fn know(&mut self, local: &ApproverSnapshot) {
        let devices = local.paired.keys().chain(&local.being_paired);
        self.devices.extend(devices.map(|device| device.to_hex()));
    }

    /// The next key or device that the service has and that doesn't exist here any more.
    fn next_end(&self, local: &ApproverSnapshot) -> Option<EndWhat> {
        let key_ends = self.keys.iter().find_map(|listed| {
            let end_key = || Some(EndWhat::Key(listed.key.clone()));
            let Some(device) = &listed.device_key else {
                // The store has one place for the app and the vault, and doesn't say whose
                // key is in it. So the kind alone is no reason to end a key.
                let own = matches!(listed.kind, ApproverKind::Local | ApproverKind::Vault);
                let kept = local.own_key.as_ref().map(digest).as_ref() == Some(&listed.key);
                return if own && !kept { end_key() } else { None };
            };
            let Some(pairing) = pairing_of(local, device) else {
                // Ending the device would also close the place that a new pairing opened.
                return if is_being_paired(local, device) {
                    end_key()
                } else {
                    Some(EndWhat::DeviceKey(device.clone()))
                };
            };
            if listed.pairing_id.as_ref() != Some(pairing) {
                return end_key();
            }
            // A paired device that is missing among the eligible ones may come back with the
            // same key.
            let eligible = local
                .devices
                .iter()
                .find(|row| row.peer.to_hex() == *device)?;
            let kept = eligible.key.as_ref().map(digest).as_ref() == Some(&listed.key);
            if kept {
                None
            } else {
                end_key()
            }
        });
        key_ends.or_else(|| {
            self.devices
                .iter()
                .find(|device| {
                    pairing_of(local, device).is_none() && !is_being_paired(local, device)
                })
                .map(|device| EndWhat::DeviceKey(device.clone()))
        })
    }

    fn ended(&mut self, what: &EndWhat) {
        match what {
            EndWhat::Key(key) => self.keys.retain(|listed| listed.key != *key),
            EndWhat::DeviceKey(device) => {
                self.keys
                    .retain(|listed| listed.device_key.as_ref() != Some(device));
                self.devices.remove(device);
            }
            _ => {}
        }
    }

    fn offered(&mut self, key: String, device: &ApproverKey, state: ListedState) {
        // The service keeps the entry of a key that it has already.
        if self.keys.iter().any(|listed| listed.key == key) {
            return;
        }
        let mut listed = ListedKey::new(key, device.kind, state);
        listed.device_key = device.device_key.clone();
        listed.pairing_id = device.pairing_id.clone();
        self.keys.push(listed);
    }
}

fn pairing_of<'a>(local: &'a ApproverSnapshot, device: &str) -> Option<&'a String> {
    local.paired.get(&PublicKey::from_hex(device).ok()?)
}

fn is_being_paired(local: &ApproverSnapshot, device: &str) -> bool {
    PublicKey::from_hex(device).is_ok_and(|device| local.being_paired.contains(&device))
}

fn digest(key: &ApprovalKey) -> String {
    key_fingerprint(key.as_bytes())
}

/// `None` for a kind of key that the service has no name for. It can't take such a key.
fn wire_key(key: &ApprovalKey) -> Option<(ApproverAlg, String)> {
    let alg = match key.kind() {
        KeyKind::P256 => ApproverAlg::P256,
        KeyKind::Rsa2048 => ApproverAlg::Rsa2048,
        _ => return None,
    };
    Some((alg, URL_SAFE_NO_PAD.encode(key.as_bytes())))
}

/// The service refuses a whole request for one name that is too long or has control
/// characters in it.
fn wire_name(name: &str) -> Option<String> {
    let safe: String = display_safe(name)
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let mut name = safe.trim();
    while name.len() > approver::NAME_MAX_BYTES {
        let (last, _) = name.char_indices().next_back()?;
        name = &name[..last];
    }
    let name = name.trim_end();
    (!name.is_empty()).then(|| name.to_owned())
}

/// All keys with their digests, as the service takes them over.
fn wire_keys(local: &ApproverSnapshot) -> Vec<(String, ApproverKey)> {
    let paired = local.devices.iter().filter_map(|device| {
        let kind = match device.class {
            DeviceClass::Phone => ApproverKind::Phone,
            DeviceClass::App => ApproverKind::PairedDesktop,
            DeviceClass::Sim | DeviceClass::Computer => return None,
        };
        let key = device.key.as_ref()?;
        let (alg, public_key) = wire_key(key)?;
        let wire = ApproverKey::paired(
            kind,
            alg,
            public_key,
            device.peer.to_hex(),
            device.pairing_id.clone(),
            device.name.as_deref().and_then(wire_name),
        );
        Some((digest(key), wire))
    });
    let own = local.own_key.iter().filter_map(|key| {
        let (alg, public_key) = wire_key(key)?;
        let wire = ApproverKey::own(ApproverKind::Local, alg, public_key);
        Some((digest(key), wire))
    });
    paired.chain(own).collect()
}

/// Use the same local display name as the initial list, never a caller's label.
fn current_key(
    local: &ApproverSnapshot,
    offered: &ApproverKey,
) -> Result<(String, ApproverKey), Failure> {
    wire_keys(local)
        .into_iter()
        .find(|(_, stored)| {
            // The store can't tell the app's key from the vault's, but the caller can.
            let same_kind = stored.kind == offered.kind
                || (stored.kind == ApproverKind::Local && offered.kind == ApproverKind::Vault);
            same_kind
                && stored.alg == offered.alg
                && stored.public_key == offered.public_key
                && stored.device_key == offered.device_key
                && stored.pairing_id == offered.pairing_id
        })
        .ok_or(Failure::NotCurrent)
}

type Binding = (String, Option<String>, Option<String>);

fn binding((digest, key): &(String, ApproverKey)) -> Binding {
    (
        digest.clone(),
        key.device_key.clone(),
        key.pairing_id.clone(),
    )
}

#[derive(Default)]
struct State {
    /// Until the first successful handover a retry may drop a removed key, but
    /// never add one registered after the first complete read.
    initial: Option<BTreeSet<Binding>>,
    /// `None` until the take-over of a registration was answered, and after every call whose
    /// effect isn't known. Each call takes it out first, so that this also holds if the
    /// caller goes away in the middle.
    view: Option<View>,
    /// The registration in which the service wants to hear nothing more, and why.
    ended: Option<(u64, Failure)>,
    /// The take-over that the service refused for its content, and in which registration.
    refused: Option<(u64, TakeOverRequest, Failure)>,
}

/// Keeps the service's list of approval keys in line with the devices that are paired here.
pub struct Approvers {
    service: Box<dyn Service>,
    local: Arc<dyn Local>,
    computer: String,
    registrations: watch::Receiver<u64>,
    take_over_answered: watch::Sender<Option<u64>>,
    state: Mutex<State>,
    /// What the person still has to be told, as the service's last answer has it.
    notice: watch::Sender<Option<TakenOverNotice>>,
    /// An offer ended, whatever came of it.
    offered: Notify,
    /// Live app offers wait for a place being opened by their vouching computer.
    placing: std::sync::Mutex<Vec<(PublicKey, watch::Receiver<()>)>>,
    stopped: CancellationToken,
}

pub(crate) struct AdderPlacement {
    adder: PublicKey,
    // Dropping the sender releases live offers even if acceptance fails or the task stops.
    _pending: watch::Sender<()>,
}

/// Lets [`Approvers::run`] compare the list after an offer, even one that was given up.
struct Offered<'a>(&'a Notify);

impl Drop for Offered<'_> {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

impl Approvers {
    /// Freeze the eligible set before a live registration can write a new key.
    /// When the service already has its list, no extra store read is needed.
    pub async fn before_registration(&self) -> bool {
        if !self.service.supported() {
            return true;
        }
        let prepare = async {
            let mut state = self.state.lock().await;
            let registration = *self.registrations.borrow();
            if state.initial.is_none()
                && !state
                    .view
                    .as_ref()
                    .is_some_and(|v| v.registration == registration)
            {
                let Ok((local, _)) = self.read().await else {
                    return false;
                };
                state.initial = Some(wire_keys(&local).iter().map(binding).collect());
            }
            true
        };
        timeout(CALL_WAIT, prepare).await.unwrap_or(false)
    }

    /// `computer` is this computer's static key. `registrations` counts the registrations
    /// with the service.
    pub fn new(
        handle: ModuleHandle,
        store: Arc<FedStore>,
        computer: PublicKey,
        registrations: watch::Receiver<u64>,
    ) -> Arc<Self> {
        Self::with(Box::new(handle), store, computer, registrations)
    }

    fn with(
        service: Box<dyn Service>,
        local: Arc<dyn Local>,
        computer: PublicKey,
        registrations: watch::Receiver<u64>,
    ) -> Arc<Self> {
        Arc::new(Self {
            service,
            local,
            computer: computer.to_hex(),
            registrations,
            take_over_answered: watch::Sender::new(None),
            state: Mutex::default(),
            notice: watch::Sender::new(None),
            offered: Notify::new(),
            placing: Default::default(),
            stopped: CancellationToken::new(),
        })
    }

    /// Whether this registration has a take-over reply, including a refusal, or
    /// uses a service that doesn't keep an approval list.
    pub fn take_over_answered(&self) -> bool {
        !self.service.supported()
            || *self.take_over_answered.borrow() == Some(*self.registrations.borrow())
    }

    /// Take over and compare at the start, after each registration, and whenever a device or
    /// a key changes. Tell the person once which devices were taken over.
    pub async fn run(
        self: Arc<Self>,
        notices: Arc<dyn ModuleService>,
        shutdown: CancellationToken,
    ) {
        let _stopped = self.stopped.clone().drop_guard();
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {}
            _ = async { tokio::join!(self.keep_in_line(), self.tell_the_person(&*notices)) } => {}
        }
    }

    /// Register the wait before acceptance wakes the pairing worker.
    pub(crate) fn prepare_place_adder(&self, adder: PublicKey) -> AdderPlacement {
        let (pending, receiver) = watch::channel(());
        let mut placing = crate::lock_poison::lock(&self.placing);
        placing.retain(|(_, receiver)| receiver.has_changed().is_ok());
        placing.push((adder, receiver));
        AdderPlacement {
            adder,
            _pending: pending,
        }
    }

    pub(crate) async fn place_adder(self: Arc<Self>, placement: AdderPlacement, computer: bool) {
        let adder = placement.adder.to_hex();
        let may_add = if computer { vec!["app".into()] } else { vec![] };
        let request = PlaceRequest::new(adder, may_add);
        let _changed = Offered(&self.offered);
        let answer = tokio::select! {
            biased;
            () = self.stopped.cancelled() => return,
            answer = timeout(PLACE_WAIT, self.place_in_turn(&request)) => answer,
        };
        if let Err(failure) = answer.unwrap_or(Err(Failure::Unanswered)) {
            tracing::debug!(target: "approvers", error = %failure,
                "the service did not open a place for the device that added this computer");
        }
        drop(placement);
    }

    async fn place_in_turn(&self, request: &PlaceRequest) -> Result<(), Failure> {
        let mut uncertain = false;
        let mut last = Failure::Unanswered;
        for attempt in 0..=PLACE_ATTEMPTS {
            if attempt != 0 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            if !self.service.supports_place() {
                return Err(Failure::Unsupported);
            }
            let mut state = self.state.lock().await;
            let registration = match self.compare(&mut state).await {
                Ok((registration, local)) => {
                    if pairing_of(&local, &request.device_key).is_none()
                        && !is_being_paired(&local, &request.device_key)
                    {
                        return Ok(());
                    }
                    registration
                }
                Err(failure @ (Failure::Reconnected | Failure::Unanswered)) => {
                    last = failure;
                    continue;
                }
                Err(failure) => return Err(failure),
            };
            if uncertain {
                // Place is not idempotent. A lost answer may have used up the person's yes.
                match self
                    .call(&mut state, registration, self.service.read())
                    .await
                {
                    Ok(reply)
                        if reply.open_devices.contains(&request.device_key)
                            || reply.keys.iter().any(|key| {
                                key.device_key.as_ref() == Some(&request.device_key)
                                    && key.state == ListedState::Taken
                            }) =>
                    {
                        return Ok(())
                    }
                    Ok(_) => {}
                    Err(failure @ (Failure::Reconnected | Failure::Unanswered)) => {
                        last = failure;
                        continue;
                    }
                    Err(failure) => return Err(failure),
                }
            }
            if attempt == PLACE_ATTEMPTS {
                break;
            }
            let view = state.view.take();
            let answer = self
                .call(
                    &mut state,
                    registration,
                    self.service.place(request.clone()),
                )
                .await;
            match answer {
                Err(failure @ (Failure::Reconnected | Failure::Unanswered)) => {
                    uncertain = true;
                    last = failure;
                }
                answer => {
                    state.view = view;
                    return answer;
                }
            }
        }
        Err(last)
    }

    async fn wait_for_adder(&self, adder: PublicKey) {
        let pending: Vec<_> = crate::lock_poison::lock(&self.placing)
            .iter()
            .filter(|(device, _)| *device == adder)
            .map(|(_, receiver)| receiver.clone())
            .collect();
        let _ = timeout(ADDER_WAIT, async {
            for mut receiver in pending {
                // The sender closes without sending when placement finishes.
                let _ = receiver.changed().await;
            }
        })
        .await;
    }

    /// Offer a key while its device registers it. Call this only with what came in over the
    /// device's own connection, from the computer that vouches for it now, or from an app or
    /// the vault on this computer, after it was stored. `live` says whether that connection
    /// still stands. Without a live one, nothing is offered.
    pub async fn offer(
        &self,
        device: ApproverKey,
        added_by: Option<PublicKey>,
        live: &(dyn Fn() -> bool + Send + Sync),
    ) -> Result<ListedState, String> {
        if !self.service.supported() {
            return Err(Failure::Unsupported.to_string());
        }
        let _offered = Offered(&self.offered);
        let answer = tokio::select! {
            biased;
            () = self.stopped.cancelled() => return Err("Connected Devices is stopping".into()),
            answer = timeout(OFFER_WAIT, async {
                if let Some(adder) = added_by {
                    self.wait_for_adder(adder).await;
                }
                self.offer_in_turn(device, added_by, live).await
            }) => answer,
        };
        answer
            .unwrap_or(Err(Failure::Unanswered))
            .map_err(|failure| failure.to_string())
    }

    /// Whether the service counts what this key signs: `counts`, `waits` or `not_listed`.
    /// `None` if the service can't say, because it is older or didn't answer in time.
    /// `device` is the paired device's static key, and `None` for this computer's own key.
    ///
    /// This asks the service each time instead of using what it answered before, because a
    /// person can say yes or no to a waiting key at any moment.
    pub async fn standing(&self, key: &str, device: Option<&str>) -> Option<&'static str> {
        let listed = timeout(STANDING_WAIT, self.service.read())
            .await
            .ok()?
            .ok()?
            .keys;
        let mine = listed
            .iter()
            .find(|listed| listed.key == key && listed.device_key.as_deref() == device);
        match mine.map(|listed| listed.state) {
            Some(ListedState::Taken) => Some("counts"),
            Some(ListedState::Waits) => Some("waits"),
            None => Some("not_listed"),
            // A state that this version doesn't know.
            Some(_) => None,
        }
    }

    async fn offer_in_turn(
        &self,
        device: ApproverKey,
        added_by: Option<PublicKey>,
        live: &(dyn Fn() -> bool + Send + Sync),
    ) -> Result<ListedState, Failure> {
        let mut state = self.state.lock().await;
        let mut last = Failure::Reconnected;
        for _ in 0..ATTEMPTS {
            if !live() {
                return Err(Failure::NotLive);
            }
            match self.try_offer(&mut state, &device, added_by, live).await {
                Err(failure) if failure.starts_again() => last = failure,
                answer => return answer,
            }
        }
        Err(last)
    }

    async fn try_offer(
        &self,
        state: &mut State,
        device: &ApproverKey,
        added_by: Option<PublicKey>,
        live: &(dyn Fn() -> bool + Send + Sync),
    ) -> Result<ListedState, Failure> {
        // An ended pairing of this device must be gone first. Otherwise its key would keep
        // the new one from being the device's first.
        let (registration, local) = self.compare(state).await?;
        let (key, mut stored) = current_key(&local, device)?;
        // The local slot is shared; only the live registration distinguishes
        // a vault-held key from one held by the local desktop app.
        stored.kind = device.kind;
        if !live() {
            return Err(Failure::NotLive);
        }
        let offer = self.service.offer(stored, added_by);
        let mut view = state.view.take().ok_or(Failure::Reconnected)?;
        let answer = match self.call(state, registration, offer).await {
            Err(failure) if failure.is_final() => {
                state.view = Some(view);
                return Err(failure);
            }
            answer => answer?,
        };
        view.offered(key, device, answer);
        state.view = Some(view);
        // The pairing or the key may have ended while the service took the key.
        let (_, local) = self.compare(state).await?;
        current_key(&local, device)?;
        Ok(answer)
    }

    /// Take over if this registration has no answer yet, and end what isn't here any more.
    async fn compare(&self, state: &mut State) -> Result<(u64, ApproverSnapshot), Failure> {
        let registration = *self.registrations.borrow();
        if !self.service.supported() {
            state.view = None;
            return Err(Failure::Unsupported);
        }
        match &state.ended {
            Some((ended, failure)) if *ended == registration => return Err(failure.clone()),
            _ => state.ended = None,
        }
        if (state.view.as_ref()).is_none_or(|view| view.registration != registration) {
            state.view = Some(self.take_over(state, registration).await?);
        }
        loop {
            // Read again after each end, so that none acts on a pairing of some time ago.
            let (local, _) = self.read().await?;
            let Some(mut view) = state.view.take() else {
                return Err(Failure::Reconnected);
            };
            let Some(what) = view.next_end(&local) else {
                view.know(&local);
                state.view = Some(view);
                return Ok((registration, local));
            };
            self.call(state, registration, self.service.end(what.clone()))
                .await?;
            view.ended(&what);
            state.view = Some(view);
        }
    }

    async fn take_over(&self, state: &mut State, registration: u64) -> Result<View, Failure> {
        state.view = None;
        let (local, pairing_revision) = self.read().await?;
        let keys = wire_keys(&local);
        let initial = state
            .initial
            .get_or_insert_with(|| keys.iter().map(binding).collect());
        let devices = keys
            .into_iter()
            .filter(|row| initial.contains(&binding(row)))
            .map(|(_, key)| key)
            .collect();
        let request = TakeOverRequest::new(self.computer.clone(), devices);
        match &state.refused {
            Some((when, refused, failure)) if *when == registration && *refused == request => {
                return Err(failure.clone());
            }
            _ => state.refused = None,
        }
        let answer = self.service.take_over(request.clone());
        let answer = self.call(state, registration, answer).await;
        if matches!(
            &answer,
            Ok(_) | Err(Failure::Refused(_) | Failure::Unsupported)
        ) {
            self.take_over_answered.send_replace(Some(registration));
        }
        let reply = match answer {
            Err(failure) if failure.is_final() => {
                state.refused = Some((registration, request, failure.clone()));
                return Err(failure);
            }
            reply => reply?,
        };
        state.initial = None;
        self.notice.send_replace(reply.notice);
        let mut view = View {
            registration,
            pairing_revision,
            keys: reply.keys,
            devices: reply.open_devices.into_iter().collect(),
        };
        view.know(&local);
        Ok(view)
    }

    /// Wait for the service's answer, but not longer than this registration lasts.
    async fn call<T>(
        &self,
        state: &mut State,
        registration: u64,
        answer: impl Future<Output = Result<T, Failure>>,
    ) -> Result<T, Failure> {
        let mut registrations = self.registrations.clone();
        let next = async {
            if registrations
                .wait_for(|now| *now != registration)
                .await
                .is_err()
            {
                // Nobody counts registrations any more, so this one is the last.
                std::future::pending::<()>().await;
            }
        };
        let answer = tokio::select! {
            biased;
            () = next => return Err(Failure::Reconnected),
            answer = timeout(CALL_WAIT, answer) => answer.unwrap_or(Err(Failure::Unanswered)),
        };
        if *self.registrations.borrow() != registration {
            return Err(Failure::Reconnected);
        }
        if let Err(failure) = &answer {
            if failure.ends_registration() {
                state.ended = Some((registration, failure.clone()));
            }
        }
        answer
    }

    /// Read the devices, again if they change meanwhile.
    async fn read(&self) -> Result<(ApproverSnapshot, u64), Failure> {
        for _ in 0..ATTEMPTS {
            let changes = self.local.changes();
            let introductions = self.local.introductions();
            let revision = *changes.borrow();
            let local = Arc::clone(&self.local);
            let read = run_blocking("read the approval keys for the service", move || {
                local.snapshot()
            });
            let Ok(Ok(snapshot)) = read.await else {
                return Err(Failure::Unreadable);
            };
            if !changes.has_changed().unwrap_or(false)
                && !introductions.is_some_and(|watch| watch.has_changed().unwrap_or(false))
            {
                return Ok((snapshot, revision));
            }
        }
        Err(Failure::Moving)
    }

    async fn compare_in_turn(&self) -> Result<(), Failure> {
        let mut state = self.state.lock().await;
        let mut last = Failure::Reconnected;
        for _ in 0..ATTEMPTS {
            match self.compare(&mut state).await {
                Err(failure) if failure.starts_again() => {
                    state.view = None;
                    last = failure;
                }
                answer => return answer.map(drop),
            }
        }
        Err(last)
    }

    async fn keep_in_line(&self) {
        let file = self.local.file();
        let mut file_changes = file.as_ref().map(|file| file.changes());
        let mut changes = self.local.changes();
        let mut introductions = self.local.introductions();
        let mut pairing_revision = *changes.borrow_and_update();
        let mut registrations = self.registrations.clone();
        let mut logged = None;
        loop {
            // A pairing and its removal can both finish between reads. Ask
            // the service which devices can still register an approval key
            // without a prompt, so we can withdraw that right after removal.
            // Registering a key may already have refreshed this revision.
            let current = *changes.borrow_and_update();
            if current != pairing_revision {
                let mut state = self.state.lock().await;
                if state
                    .view
                    .as_ref()
                    .is_some_and(|view| view.pairing_revision != current)
                {
                    state.view = None;
                }
                pairing_revision = current;
            }
            registrations.mark_unchanged();
            if let Some(changes) = &mut introductions {
                changes.mark_unchanged();
            }
            if let Some(changes) = &mut file_changes {
                changes.mark_unchanged();
            }
            let failure = self.compare_in_turn().await.err();
            if failure != logged {
                if let Some(failure) = &failure {
                    if *failure == Failure::Unsupported {
                        tracing::debug!(target: "approvers",
                            "the service doesn't keep the approval keys");
                    } else {
                        tracing::warn!(target: "approvers", error = %failure,
                            "the service's list of approval keys may be out of date");
                    }
                }
                logged.clone_from(&failure);
            }
            let wait = failure.map_or(BACKSTOP, |failure| failure.pause());
            tokio::select! {
                () = changed(Some(&mut changes)) => {}
                () = changed(introductions.as_mut()) => {}
                () = changed(Some(&mut registrations)) => {}
                () = changed(file_changes.as_mut()) => {}
                () = self.offered.notified() => {}
                () = tokio::time::sleep(wait) => {}
            }
        }
    }

    /// Post the service's notice until it is taken, and then tell the service, which repeats
    /// it in each registration until it hears that.
    async fn tell_the_person(&self, notices: &dyn ModuleService) {
        let mut waiting = self.notice.subscribe();
        let mut posted = None;
        loop {
            let receipt = waiting.borrow_and_update().clone();
            let Some(receipt) = receipt else {
                changed(Some(&mut waiting)).await;
                continue;
            };
            if posted.as_ref() != Some(&receipt.id) && announce_approvers(notices, &receipt).await {
                posted = Some(receipt.id.clone());
            }
            let wait = if posted.as_ref() == Some(&receipt.id) {
                match self.announced(&receipt.id).await {
                    Ok(()) => continue,
                    Err(failure) => failure.pause(),
                }
            } else {
                POST_RETRY
            };
            tokio::select! {
                () = changed(Some(&mut waiting)) => {}
                () = tokio::time::sleep(wait) => {}
            }
        }
    }

    async fn announced(&self, id: &str) -> Result<(), Failure> {
        // Under the lock, no answer with this notice is on its way.
        let mut state = self.state.lock().await;
        let registration = *self.registrations.borrow();
        // The take-over comes first in each registration.
        if (state.view.as_ref()).is_none_or(|view| view.registration != registration) {
            return Err(Failure::Reconnected);
        }
        let answer = self.service.announced(id.to_owned());
        self.call(&mut state, registration, answer).await?;
        self.notice.send_if_modified(|waiting| {
            let told = waiting.as_ref().is_some_and(|notice| notice.id == id);
            if told {
                *waiting = None;
            }
            told
        });
        Ok(())
    }
}

/// Wait for a change. Without a sender there is none any more.
async fn changed<T>(changes: Option<&mut watch::Receiver<T>>) {
    if let Some(changes) = changes {
        if changes.changed().await.is_ok() {
            return;
        }
    }
    std::future::pending().await
}

#[cfg(test)]
#[path = "approvers_tests.rs"]
mod tests;

//! In-memory state for the confirming computer. Each target still opens and
//! consumes its own single-computer pairing window and commits its own grant.
use super::*;
use crate::{
    roster::{DeviceClass, LocalTrust, Provenance},
    runtime::wake::Deadline,
    trust_confirmation::Question,
};
use b::TargetState;
use cortexkit_causes::Value as Word;
use fed_core::remote_pair_batch::{self as b, *};
use std::{collections::HashSet, sync::atomic::Ordering};
use subc_protocol::operator_review::{OperatorReviewEntry, OperatorReviewSection};
use tokio::sync::{watch, Mutex as AsyncMutex};

#[path = "batch_ceremony.rs"]
mod ceremony;
use ceremony::send_cancels;

pub(crate) use b::BatchId;
const OFFER_LIFETIME: Duration = Duration::from_secs(120);
const RESULT_RETENTION: Duration = Duration::from_secs(600);
const MAX_BATCHES: usize = 32;
const PROMPT_LIFETIME: Duration = Duration::from_secs(290);
const WINDOW_LIFETIME: Duration = Duration::from_secs(wire::WINDOW_LIFETIME_S);
/// How soon a comparison held up by a failed owner check runs again.
const COMPARE_RETRY: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub(crate) enum Owner {
    Paired(Control),
    App(Capability, CancellationToken),
}

impl Owner {
    fn ended(&self) -> &CancellationToken {
        match self {
            Self::Paired(control) => &control.ended,
            Self::App(_, ended) => ended,
        }
    }

    fn admits(&self, caller: &Caller) -> bool {
        !self.ended().is_cancelled()
            && match (self, caller) {
                (Self::Paired(owner), Caller::Paired(peer)) => owner.matches(peer),
                (Self::App(secret, _), Caller::App(proof)) => secret == proof,
                _ => false,
            }
    }
}

#[derive(Clone)]
pub(crate) enum Caller {
    Paired(Control),
    App(Capability),
}

impl Control {
    fn matches(&self, other: &Self) -> bool {
        self.key == other.key
            && self.session == other.session
            && self.generation == other.generation
    }
}

pub(crate) struct Selection {
    key: PublicKey,
    class: wire::Class,
    device: Device,
    targets: Vec<Control>,
    owner: Owner,
    app: Option<(RequestId, Key)>,
    system: &'static str,
}

impl Selection {
    fn confirmation_targets(&self) -> impl Iterator<Item = (String, String)> + '_ {
        self.targets.iter().map(|t| {
            let key = t.key.fingerprint();
            (prompt_name(&t.name, t.key), key[..8].to_owned())
        })
    }

    fn confirmation_device(&self) -> (String, String) {
        let name = prompt_name(&self.device.name, self.key);
        (name, self.key.fingerprint()[..8].to_owned())
    }

    /// The first selected computer's pairing with this one.
    pub(crate) fn first_target(&self) -> Option<(PublicKey, u64)> {
        self.targets.first().map(|t| (t.key, t.generation))
    }

    #[cfg(test)]
    pub(crate) fn target_keys(&self) -> Vec<PublicKey> {
        self.targets.iter().map(|t| t.key).collect()
    }

    /// The confirmation text. It names every computer, in few words, because
    /// a system prompt can't show a long list whole.
    pub(crate) fn summary(&self) -> Question {
        let targets: Vec<_> = self.confirmation_targets().collect();
        let listed: Vec<_> = targets
            .iter()
            .map(|(name, key)| {
                let folded = name.to_lowercase();
                if targets
                    .iter()
                    .filter(|(other, _)| other.to_lowercase() == folded)
                    .count()
                    > 1
                {
                    format!("\"{name}\" ({key})")
                } else {
                    format!("\"{name}\"")
                }
            })
            .collect();
        let (name, key) = self.confirmation_device();
        batch_question(self.class, &name, &key, &listed)
    }

    pub(crate) fn review(&self) -> (Question, Vec<OperatorReviewSection>) {
        let (name, key) = self.confirmation_device();
        let count = self.targets.len();
        let title = review_question(self.class, &name, &key, count);
        // Review fields, unlike quoted names in the prompt, cannot have padding.
        let entry = |label: &str, detail: String| OperatorReviewEntry {
            label: label.to_owned(),
            detail: Some(detail),
        };
        (
            title,
            vec![
                OperatorReviewSection {
                    heading: "Device".into(),
                    entries: vec![
                        entry("Name", name.trim().to_owned()),
                        entry("System", self.system.to_owned()),
                        entry("Key", key),
                    ],
                },
                OperatorReviewSection {
                    heading: "Computers".into(),
                    entries: self
                        .confirmation_targets()
                        .map(|(name, key)| entry(name.trim(), format!("Key {key}")))
                        .collect(),
                },
            ],
        )
    }

    pub(crate) fn typed_binding(&self) -> String {
        let Owner::Paired(peer) = &self.owner else {
            unreachable!("typed approval is paired-only")
        };
        let identity = |c: &Control| (c.key.to_hex(), c.generation, hex::encode(c.session));
        serde_json::json!([
            "remote_pairing_batch_open",
            identity(peer),
            self.class.as_str(),
            self.summary().english(),
            self.targets.iter().map(identity).collect::<Vec<_>>()
        ])
        .to_string()
    }
}

/// A computer may already have allowed sign-ins and keys for the app when it paired
/// with this one. It doesn't tell us, so the app's question must fit both cases.
fn device_kind_and_vault_note(class: wire::Class) -> (&'static str, &'static str) {
    match class {
        wire::Class::Phone => ("phone", "Each still has to confirm sign-ins and keys."),
        wire::Class::App => (
            "desktop app",
            "Each may still have to confirm sign-ins and keys.",
        ),
    }
}

fn batch_question(class: wire::Class, name: &str, key: &str, listed: &[String]) -> Question {
    let (kind, vault) = device_kind_and_vault_note(class);
    if listed.is_empty() {
        return crate::trust_confirmation::fit_prompt(&[name], |names| {
            let name = &names[0];
            Question::new(
                "pair_device_with_computers",
                format!("Give {kind} \"{name}\" (key {key}) standard access? None of your computers is available right now."),
                [
                    ("class", Word::choice(class.as_str())),
                    ("device", Word::name(name)),
                    ("key", Word::name(key)),
                    ("targets", Word::choice("none")),
                ],
            )
        });
    }
    // A long list goes to a review, so no name is left out here.
    let computers = fed_core::phrases::english_names(listed, listed.len());
    Question::new(
        "pair_device_with_listed_computers",
        format!("Give {kind} \"{name}\" (key {key}) standard access to: {computers}? {vault}"),
        [
            ("class", Word::choice(class.as_str())),
            ("device", Word::name(name)),
            ("key", Word::name(key)),
            ("computers", Word::names(listed, listed.len() as u64)),
        ],
    )
}

fn review_question(class: wire::Class, name: &str, key: &str, count: usize) -> Question {
    let (kind, vault) = device_kind_and_vault_note(class);
    Question::new(
        "review_pair_device_with_computers",
        format!("Give {kind} \"{name}\" (key {key}) standard access to {count} computers? {vault}"),
        [
            ("class", Word::choice(class.as_str())),
            ("device", Word::name(name)),
            ("key", Word::name(key)),
            ("count", Word::count(count as u64)),
        ],
    )
}

#[cfg(test)]
pub(crate) fn question_samples(long: &str) -> Vec<Question> {
    let duplicate = [
        "\"Studio\" (01234567)".into(),
        "\"Studio\" (76543210)".into(),
    ];
    vec![
        batch_question(wire::Class::Phone, long, "ab12cd34", &[]),
        batch_question(wire::Class::App, long, "ab12cd34", &[]),
        batch_question(
            wire::Class::Phone,
            "Handset",
            "ab12cd34",
            &["\"Studio\"".into()],
        ),
        batch_question(wire::Class::App, "Alfonso Test", "ab12cd34", &duplicate),
        review_question(wire::Class::Phone, "Handset", "ab12cd34", 1),
        review_question(wire::Class::App, "Alfonso Test", "ab12cd34", 16),
    ]
}

#[derive(Default)]
pub(crate) struct Coordinator {
    batches: Mutex<HashMap<BatchId, Arc<Batch>>>,
    requests: Mutex<HashSet<RequestId>>,
    offers: watch::Sender<u64>,
}

struct Child {
    control: Control,
    name: String,
    state: TargetState,
    code: Option<TargetCode>,
    lease: Option<arbiter::TargetLease>,
    deadline: Option<Deadline>,
    cancel_pending: bool,
    window: Option<wire::Window>,
    proof: Option<wire::Attempt>,
    report: Option<TranscriptHash>,
    verdict: Option<Verdict>,
    refusal: Option<RefusalCode>,
    /// A matching compare is sending `confirm` to the target outside the
    /// progress lock. The target may act on it before the match is
    /// recorded, so a loss or grant in that gap is treated as after a match.
    confirming: bool,
    /// When to compare the two hashes again after the owner check failed
    /// without the owner leaving.
    compare_retry: Option<Instant>,
}

impl Child {
    fn new(control: Control) -> Self {
        Self {
            name: safe_name(&control.name, control.key),
            control,
            state: TargetState::Waiting,
            code: None,
            lease: None,
            deadline: None,
            cancel_pending: false,
            window: None,
            proof: None,
            report: None,
            verdict: None,
            refusal: None,
            confirming: false,
            compare_retry: None,
        }
    }

    fn finish(&mut self, state: TargetState, code: Option<TargetCode>) {
        self.state = state;
        self.code = code;
        self.deadline = None;
        // An ended child has nothing left to cancel. A flag left set here would
        // keep the batch from ever ending (see `Batch::settle`).
        self.cancel_pending = false;
        self.compare_retry = None;
        if self.lease.is_some() && self.control.unanswered_open.load(Ordering::Acquire) {
            // A response without a window ID cannot safely answer the next open.
            self.control.quarantine();
        }
        self.lease.take();
    }

    fn live(&self) -> bool {
        self.lease.is_some()
            && !self.control.ended.is_cancelled()
            && !self.control.handle.is_closed()
            && self
                .deadline
                .as_ref()
                .is_some_and(|deadline| !deadline.passed())
    }

    fn record_match(&mut self, window: wire::Window, digest: TranscriptHash) {
        self.state = TargetState::Matched;
        self.verdict = Some(Verdict {
            result: VerdictResult::Matched,
            window_id: LowerHex(window.id),
            generation: Generation(window.generation),
            transcript_hash: digest,
        });
    }

    fn local(&self) -> LocalTarget {
        LocalTarget {
            fingerprint: fingerprint(self.control.key),
            name: self.name.clone(),
            target_key: LowerHex(*self.control.key.as_bytes()),
            state: self.state,
            code: self.code,
        }
    }

    fn device(&self) -> DeviceTarget {
        let local = self.local();
        DeviceTarget {
            fingerprint: local.fingerprint,
            name: local.name,
            target_key: local.target_key,
            state: local.state,
            code: local.code,
            window_id: self.window.map(|w| LowerHex(w.id)),
            generation: self.window.map(|w| Generation(w.generation)),
            verdict: self.verdict.clone(),
        }
    }

    fn offered(&self) -> OfferedTarget {
        let local = self.local();
        OfferedTarget {
            target_key: local.target_key,
            name: local.name,
            short_fp: LowerHex(
                local.fingerprint.0[..4]
                    .try_into()
                    .expect("short fingerprint"),
            ),
        }
    }
}

struct Progress {
    children: Vec<Child>,
    phase: BatchState,
    /// Until when the device can accept the offer, once it has been made.
    offered: Option<Deadline>,
    accepted: bool,
    exiting: BatchOutcome,
    lease: Option<arbiter::DeviceLease>,
}

pub(crate) struct Batch {
    id: BatchId,
    device: Device,
    device_key: PublicKey,
    class: wire::Class,
    owner: Owner,
    progress: AsyncMutex<Progress>,
    pub(crate) prompt_ended: CancellationToken,
    /// Cancelled once the batch stops opening targets: a cancel, the
    /// device's loss or the end of the offer. An open still waiting for its
    /// target's control queue is then not sent.
    stopping: CancellationToken,
    started: Instant,
    /// Until when the person can say yes to it.
    prompt: Deadline,
    local: watch::Sender<BatchWatchReply>,
    remote: watch::Sender<Option<OfferWatchReply>>,
    reply: BatchOpenReply,
}

fn fingerprint(key: PublicKey) -> Fingerprint {
    let mut bytes = [0; 16];
    hex::decode_to_slice(key.fingerprint(), &mut bytes).expect("public-key fingerprint");
    LowerHex(bytes)
}

impl Batch {
    pub(crate) fn device_fingerprint(&self) -> Fingerprint {
        self.device.fingerprint
    }

    pub(crate) fn reply(&self) -> BatchOpenReply {
        self.reply.clone()
    }

    fn publish(&self, state: &Progress) {
        let outcome = (state.phase == BatchState::Ended).then_some(state.exiting);
        self.local.send_replace(BatchWatchReply {
            batch_id: self.id,
            state: state.phase,
            outcome,
            device: self.device.clone(),
            targets: state.children.iter().map(Child::local).collect(),
        });
        if state.offered.is_some() {
            self.remote.send_replace(Some(OfferWatchReply {
                batch_id: self.id,
                state: state.phase,
                outcome,
                device: self.device.clone(),
                targets: state.children.iter().map(Child::device).collect(),
            }));
        }
    }

    fn settle(&self, state: &mut Progress) {
        if state.children.iter().all(|c| {
            !c.cancel_pending
                && !matches!(
                    c.state,
                    TargetState::Waiting | TargetState::Opened | TargetState::Matched
                )
        }) {
            state.phase = BatchState::Ended;
            state.lease.take();
            self.prompt_ended.cancel();
        }
        self.publish(state);
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<BatchWatchReply> {
        self.local.subscribe()
    }

    pub(crate) fn subscribe_offer(&self) -> watch::Receiver<Option<OfferWatchReply>> {
        self.remote.subscribe()
    }
}

impl Coordinator {
    pub(crate) fn get(&self, id: BatchId) -> Option<Arc<Batch>> {
        self.batches.lock().unwrap().get(&id).cloned()
    }

    fn remove(&self, id: BatchId) {
        // Admission also locks requests before batches; keep the two removals atomic.
        let mut requests = self.requests.lock().unwrap();
        let Some(batch) = self.batches.lock().unwrap().remove(&id) else {
            return;
        };
        if let BatchOpenReply::LocalApp(reply) = &batch.reply {
            requests.remove(&reply.request_id);
        }
    }

    pub(crate) fn offers(&self) -> watch::Receiver<u64> {
        self.offers.subscribe()
    }

    pub(crate) fn next_offer(&self, caller: &Caller) -> Option<Arc<Batch>> {
        self.batches
            .lock()
            .unwrap()
            .values()
            .filter(|batch| batch.owner.admits(caller))
            .filter(|batch| {
                batch.remote.borrow().as_ref().is_some_and(|view| {
                    view.state != BatchState::Ended || matches!(caller, Caller::App(_))
                })
            })
            .max_by_key(|batch| batch.started)
            .cloned()
    }
}

fn device_class(class: Option<DeviceClass>) -> Option<wire::Class> {
    match class {
        Some(DeviceClass::Phone) => Some(wire::Class::Phone),
        Some(DeviceClass::App) => Some(wire::Class::App),
        _ => None,
    }
}

/// The app that Alfonso names as itself, if this account has it.
pub(super) fn local_app(
    registry: &[crate::store::RemotePairDevice],
    key: Key,
) -> Result<&crate::store::RemotePairDevice, &'static str> {
    let row = registry
        .iter()
        .find(|row| *row.key.as_bytes() == key.0)
        .ok_or("fed_not_account_device")?;
    if row.class != Some(wire::Class::App) {
        return Err("fed_class_not_allowed");
    }
    Ok(row)
}

fn approved(row: &crate::store::PairedDeviceState) -> bool {
    !row.tombstoned
        && !row.entry.resync_required
        && row.entry.provenance == Provenance::Local(LocalTrust::Verified)
        && row.entry.effective_verified()
}

/// The name of an operating system for people, from a device's platform in the account.
pub fn system_name(platform: &str) -> &'static str {
    match platform {
        "ios" => "iOS",
        "android" => "Android",
        "macos" => "macOS",
        "windows" => "Windows",
        "linux" => "Linux",
        _ => "Unknown",
    }
}

/// Why a connected computer isn't offered when a device is paired with all of
/// them at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeftOut {
    /// Its version can't take a device from another computer.
    OlderVersion,
    /// One question names at most [`MAX_TARGETS`] computers.
    TooMany,
}

impl LeftOut {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::OlderVersion => "older_version",
            Self::TooMany => "too_many",
        }
    }
}

impl RemotePairHub {
    /// A session with a computer began. `older` is the end of that session if the
    /// computer's version can't take a device from another one. Such a session
    /// can have no [`Control`], so nothing else here knows of it.
    pub(crate) fn computer_connected(&self, computer: PublicKey, older: Option<CancellationToken>) {
        let mut computers = crate::lock_poison::lock(&self.older_computers);
        computers.retain(|key, ended| *key != computer && !ended.is_cancelled());
        if let Some(ended) = older {
            computers.insert(computer, ended);
        }
    }

    /// The connected computers that a device can be paired with at once, and the
    /// ones left out although they're connected. The batch and the list of
    /// devices both ask here, so that a person reads beforehand what the batch
    /// then does. Computers that aren't `wanted` are in neither.
    fn batch_computers(
        &self,
        rows: &[crate::store::PairedDeviceState],
        wanted: impl Fn(PublicKey) -> bool,
    ) -> (Vec<Control>, HashMap<PublicKey, LeftOut>) {
        let paired = |key: PublicKey| {
            rows.iter().find(|row| {
                row.key == key
                    && approved(row)
                    && row.entry.device_class == Some(DeviceClass::Computer)
            })
        };
        let mut targets: Vec<_> = crate::lock_poison::lock(&self.controls)
            .values()
            .filter(|c| {
                !c.ended.is_cancelled()
                    && !c.handle.is_closed()
                    && c.remote_pair
                    && c.batch_device.is_none()
                    && wanted(c.key)
                    && paired(c.key).is_some_and(|row| row.ceremony_counter == c.generation)
            })
            .cloned()
            .collect();
        targets.sort_unstable_by_key(|c| *c.key.as_bytes());
        let beyond = targets.split_off(targets.len().min(MAX_TARGETS));
        let mut left_out: HashMap<_, _> = crate::lock_poison::lock(&self.older_computers)
            .iter()
            .filter(|(key, ended)| {
                !ended.is_cancelled() && wanted(**key) && paired(**key).is_some()
            })
            .map(|(key, _)| (*key, LeftOut::OlderVersion))
            .collect();
        left_out.extend(beyond.iter().map(|c| (c.key, LeftOut::TooMany)));
        (targets, left_out)
    }

    /// The connected computers that a batch would leave out now, and why.
    pub(crate) fn batch_left_out(
        &self,
    ) -> Result<HashMap<PublicKey, LeftOut>, cortexkit_store::StoreError> {
        // An open list of devices asks every second, and almost always no
        // computer is left out. The store is read only if one could be.
        let older = crate::lock_poison::lock(&self.older_computers)
            .values()
            .any(|ended| !ended.is_cancelled());
        let connected = crate::lock_poison::lock(&self.controls)
            .values()
            .filter(|c| c.remote_pair)
            .count();
        if !older && connected <= MAX_TARGETS {
            return Ok(HashMap::new());
        }
        let rows = self.store.paired_devices_snapshot()?;
        Ok(self.batch_computers(&rows, |_| true).1)
    }

    /// The device and the connected computers that may add it. With `only`, no
    /// other computer than that one is selected.
    pub(crate) async fn select_batch(
        &self,
        params: &BatchOpenParams,
        app_route: Option<CancellationToken>,
        only: Option<PublicKey>,
    ) -> Result<Selection, &'static str> {
        let config = self.config().ok_or("fed_not_paired")?;
        let own = config.keypair.public();
        let store = self.store.clone();
        let (rows, names, registry) = run_blocking("remote pairing batch selection", move || {
            Ok::<_, cortexkit_store::StoreError>((
                store.paired_devices_snapshot()?,
                store.paired_device_name_rows()?,
                store.remote_pair_devices(own)?,
            ))
        })
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or("fed_not_paired")?;
        let (key, name, class, owner, app) = match params {
            BatchOpenParams::PairedDevice(params) => {
                let row = rows
                    .iter()
                    .find(|row| approved(row) && fingerprint(row.key) == params.device)
                    .ok_or("fed_not_paired")?;
                let class = device_class(row.entry.device_class).ok_or("fed_class_not_allowed")?;
                // A migrated trust bit has no ceremony and does not qualify as
                // the device's prior verified pairing to this computer.
                if row.ceremony_counter == 0 {
                    return Err("fed_not_paired");
                }
                let control = crate::lock_poison::lock(&self.controls)
                    .get(&row.key)
                    .filter(|c| {
                        !c.ended.is_cancelled()
                            && !c.handle.is_closed()
                            && c.generation == row.ceremony_counter
                            && c.batch_device.is_some_and(|(actual, _)| actual == class)
                    })
                    .cloned()
                    .ok_or("fed_device_unavailable")?;
                if control.batch_device != Some((class, true)) {
                    return Err("fed_limits_unsupported");
                }
                (
                    row.key,
                    safe_name(&control.name, row.key),
                    class,
                    Owner::Paired(control),
                    None,
                )
            }
            BatchOpenParams::LocalApp(params) => {
                let ended = app_route
                    .filter(|token| !token.is_cancelled())
                    .ok_or("fed_not_authorized")?;
                let row = local_app(&registry, params.device_key)?;
                let mut secret = [0; 32];
                rand::rngs::OsRng
                    .try_fill_bytes(&mut secret)
                    .map_err(|_| "fed_pairing_busy")?;
                (
                    row.key,
                    safe_name(row.name.as_deref().unwrap_or_default(), row.key),
                    wire::Class::App,
                    Owner::App(Capability(LowerHex(secret)), ended),
                    Some((params.request_id, LowerHex(*own.as_bytes()))),
                )
            }
        };
        let (mut targets, _) = self.batch_computers(&rows, |computer| {
            computer != key && only.is_none_or(|only| computer == only)
        });
        // A rename in the account doesn't renew the session, which keeps the old name.
        for target in &mut targets {
            let row = names.iter().find(|row| row.key == target.key);
            if let Some(name) = row.and_then(|row| row.name.clone()) {
                target.name = name;
            }
        }
        let class_label = match class {
            wire::Class::Phone => b::Class::Phone,
            wire::Class::App => b::Class::App,
        };
        let system = registry
            .iter()
            .find(|row| row.key == key)
            .map_or("Unknown", |row| system_name(&row.platform));
        Ok(Selection {
            key,
            class,
            owner,
            app,
            targets,
            system,
            device: Device {
                fingerprint: fingerprint(key),
                name,
                class: class_label,
            },
        })
    }

    pub(crate) fn begin_batch(
        self: &Arc<Self>,
        selection: Selection,
        count_prompt: bool,
    ) -> Result<Arc<Batch>, &'static str> {
        let mut id = [0; 16];
        rand::rngs::OsRng
            .try_fill_bytes(&mut id)
            .map_err(|_| "fed_pairing_busy")?;
        self.begin_batch_with_id(selection, count_prompt, LowerHex(id))
    }

    fn begin_batch_with_id(
        self: &Arc<Self>,
        selection: Selection,
        count_prompt: bool,
        id: BatchId,
    ) -> Result<Arc<Batch>, &'static str> {
        let mut requests = self.batches.requests.lock().unwrap();
        if selection
            .app
            .is_some_and(|(request, _)| requests.contains(&request))
        {
            return Err("fed_bad_request");
        }
        let mut batches = self.batches.batches.lock().unwrap();
        if batches.len() >= MAX_BATCHES {
            return Err("fed_pairing_busy");
        }
        let lease = self
            .arbiter
            .device(selection.key)
            .ok_or("fed_pairing_busy")?;
        if count_prompt && !self.arbiter.prompt(&lease) {
            return Err("fed_pairing_busy");
        }
        let Selection {
            key,
            class,
            device,
            targets,
            owner,
            app,
            ..
        } = selection;
        let children: Vec<_> = targets.into_iter().map(Child::new).collect();
        let targets = children.iter().map(Child::offered).collect();
        let reply = match (&owner, app) {
            (Owner::App(capability, _), Some((request_id, confirmer_key))) => {
                BatchOpenReply::LocalApp(LocalAppOpenReply {
                    batch_id: id,
                    device: device.clone(),
                    targets,
                    request_id,
                    capability: capability.clone(),
                    confirmer_key,
                })
            }
            _ => BatchOpenReply::PairedDevice(PairedDeviceOpenReply {
                batch_id: id,
                device: device.clone(),
                targets,
            }),
        };
        let batch = Arc::new(Batch {
            id,
            device: device.clone(),
            device_key: key,
            class,
            owner,
            reply,
            started: Instant::now(),
            prompt: Deadline::after(PROMPT_LIFETIME),
            prompt_ended: CancellationToken::new(),
            stopping: CancellationToken::new(),
            progress: AsyncMutex::new(Progress {
                children,
                phase: BatchState::Confirming,
                offered: None,
                accepted: false,
                exiting: BatchOutcome::Completed,
                lease: Some(lease),
            }),
            local: watch::channel(BatchWatchReply {
                batch_id: id,
                state: BatchState::Confirming,
                outcome: None,
                device,
                targets: Vec::new(),
            })
            .0,
            remote: watch::channel(None).0,
        });
        // The batch is not discoverable until its first immutable snapshot exists.
        batch.publish(&batch.progress.try_lock().expect("new batch"));
        batches.insert(id, batch.clone());
        let hub = self.clone();
        let monitored = batch.clone();
        if !self.spawn_tracked(async move {
            hub.monitor_batch(monitored).await;
        }) {
            batches.remove(&id);
            return Err("fed_pairing_busy");
        }
        if let Some((request, _)) = app {
            requests.insert(request);
        }
        Ok(batch)
    }

    pub(crate) async fn answer_batch(&self, batch: &Batch, approved: bool) {
        let mut state = batch.progress.lock().await;
        if state.phase != BatchState::Confirming {
            return;
        }
        if !approved || !self.owner_live(batch).await || batch.prompt.passed() {
            // A batch still confirming has opened no target, so nothing
            // needs a cancel.
            let cancels = batch.end_unconfirmed(&mut state, BatchOutcome::Declined);
            drop(state);
            send_cancels(cancels).await;
        } else {
            state.phase = BatchState::Offered;
            state.offered = Some(Deadline::after(OFFER_LIFETIME));
            batch.publish(&state);
            self.batches
                .offers
                .send_modify(|count| *count = count.wrapping_add(1));
        }
    }

    pub(crate) async fn cancel_batch(&self, batch: &Batch) {
        let mut state = batch.progress.lock().await;
        let cancels = batch.end_unconfirmed(&mut state, BatchOutcome::Cancelled);
        drop(state);
        send_cancels(cancels).await;
    }

    pub(crate) async fn paired_offer_caller(
        &self,
        key: PublicKey,
        session: [u8; 32],
    ) -> Option<Caller> {
        let control = self
            .controls
            .lock()
            .unwrap()
            .get(&key)
            .filter(|c| c.session == session)
            .cloned()?;
        self.device_live(&control)
            .await
            .then_some(Caller::Paired(control))
    }

    async fn device_live(&self, control: &Control) -> bool {
        let Some((class, true)) = control.batch_device else {
            return false;
        };
        if control.generation == 0 || control.ended.is_cancelled() || control.handle.is_closed() {
            return false;
        }
        let store = self.store.clone();
        let key = control.key;
        let result = run_blocking("remote pairing batch owner", move || {
            store.remote_pair_verified_generation(key, class.as_str())
        })
        .await;
        !control.ended.is_cancelled()
            && !control.handle.is_closed()
            && matches!(result, Ok(Ok(Some(gen))) if gen == control.generation)
    }

    async fn owner_live(&self, batch: &Batch) -> bool {
        match &batch.owner {
            Owner::Paired(control) => self.device_live(control).await,
            Owner::App(_, ended) => !ended.is_cancelled(),
        }
    }

    pub(crate) async fn offer_admits(&self, batch: &Batch, caller: &Caller) -> bool {
        batch.owner.admits(caller) && self.owner_live(batch).await
    }

    fn named_offer(&self, id: BatchId, caller: &Caller) -> Result<Arc<Batch>, &'static str> {
        let batch = self.batches.get(id).ok_or("fed_pairing_not_found")?;
        if batch.owner.admits(caller) && batch.remote.borrow().is_some() {
            Ok(batch)
        } else {
            Err("fed_pairing_not_found")
        }
    }
}

#[cfg(test)]
pub(super) async fn check_batch_vectors(hub: &Arc<RemotePairHub>, mut control: Control) {
    use crate::remote_pairing_batch::encode;
    use serde_json::Value;

    let vectors = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/remote-pairing-batch-v1");
    let read = |name| -> Value {
        serde_json::from_slice(&std::fs::read(vectors.join(name)).unwrap()).unwrap()
    };
    let id = LowerHex([0x42; 16]);
    let key = PublicKey::try_from_bytes([0x80; 32]).unwrap();
    control.key = PublicKey::try_from_bytes([0x10; 32]).unwrap();
    control.name = "Relay-only VM".into();
    let operations = read("operations.json");
    let selection = |class, name: &str, owner, app| Selection {
        key,
        class,
        owner,
        app,
        targets: vec![control.clone()],
        system: "Unknown",
        device: Device {
            fingerprint: fingerprint(key),
            name: name.into(),
            class: match class {
                wire::Class::Phone => b::Class::Phone,
                wire::Class::App => b::Class::App,
            },
        },
    };
    let mut device_control = control.clone();
    device_control.key = key;
    let paired = hub
        .begin_batch_with_id(
            selection(
                wire::Class::Phone,
                "Example phone",
                Owner::Paired(device_control),
                None,
            ),
            true,
            id,
        )
        .unwrap();
    assert_eq!(
        encode(&paired.reply()),
        encode(&operations["callosum.remote_pairing_batch_open"]["replies"][1]["payload"])
    );
    let compare = |batch: &Batch, name| {
        let vector = read(name);
        assert_eq!(encode(&*batch.local.borrow()), encode(&vector["c_watch"]));
        assert_eq!(
            batch.remote.borrow().as_ref().map(encode),
            vector.get("d_watch").map(encode)
        );
    };
    compare(&paired, "prompt-01-confirming.json");
    // Transport behaviors are tested with scripted sessions; the published
    // example keys do not have private keys usable by those sessions.
    {
        let mut state = paired.progress.lock().await;
        state.phase = BatchState::Offered;
        state.offered = Some(Deadline::after(OFFER_LIFETIME));
        paired.publish(&state);
        compare(&paired, "relay-01-offered.json");
        state.phase = BatchState::Pairing;
        let child = &mut state.children[0];
        let report: OfferReportParams =
            serde_json::from_value(read("relay-04-matched.json")["report"].clone()).unwrap();
        let window = wire::Window {
            id: report.window_id.0,
            generation: report.generation.0,
        };
        child.window = Some(window);
        child.record_match(window, report.transcript_hash);
        paired.publish(&state);
        compare(&paired, "relay-04-matched.json");
        state.children[0].finish(TargetState::Granted, None);
        paired.settle(&mut state);
        compare(&paired, "relay-05-granted.json");
    }
    let app = hub
        .begin_batch_with_id(
            selection(
                wire::Class::App,
                "Example desktop app",
                Owner::App(Capability(LowerHex([0xca; 32])), CancellationToken::new()),
                Some((LowerHex([0x23; 16]), LowerHex([0x61; 32]))),
            ),
            true,
            id,
        )
        .unwrap();
    assert_eq!(
        encode(&app.reply()),
        encode(&operations["callosum.remote_pairing_batch_open"]["replies"][0]["payload"])
    );
    assert_eq!(
        encode(&EmptyReply {}),
        encode(&operations["callosum.remote_pairing_batch_cancel"]["replies"][0]["payload"])
    );
}

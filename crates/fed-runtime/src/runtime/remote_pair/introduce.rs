//! Introductions between two paired computers (fed-wire §3.12), at work.
//!
//! What was decided is in the store, so a restart of any of the three
//! computers loses nothing. This part only knows what the present sessions
//! have been told. One task sends everything: it compares the store with that
//! and catches up, however often it is woken.

use super::*;
use crate::store::{Made, MadeEnd, MadeSide, MakeRefusal, QuestionAnswer, ReceivedId};
use fed_core::introduce::{
    self as frames, Fingerprint, Frame as IntroduceFrame, IntroductionId, Refused, State, Waiting,
    MAX_LINKS,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use subc_client_rs::{OperatorConfirmError, RequestCtx};
use subc_protocol::{MachineId, Principal};

/// Asks the person at this computer about one introduction. Local, and only
/// for this module itself.
pub const ASK_OPERATION: &str = "callosum.introduce_ask";

/// The store and the sessions are looked through at least this often.
const PASS_INTERVAL: Duration = Duration::from_secs(60);

#[cfg(feature = "fault-hooks")]
fn computer_approval_test_clock() -> Option<(u64, Duration)> {
    use std::sync::atomic::{AtomicU64, Ordering};

    static OFFSET: AtomicU64 = AtomicU64::new(0);
    let path = std::env::var_os("CK_CALLOSUM_TEST_COMPUTER_APPROVAL_CLOCK")?;
    let offset = std::fs::read_to_string(path)
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let prior = OFFSET.fetch_max(offset, Ordering::Relaxed);
    // Recheck the file while an approval is waiting; other timers still use
    // real time and keep their usual cadence.
    Some((offset.max(prior), Duration::from_millis(100)))
}

/// How far the clock for waiting approvals is ahead, and how often they are
/// looked at. Only a test build can change either.
fn approval_clock() -> (u64, Duration) {
    #[cfg(feature = "fault-hooks")]
    if let Some(changed) = computer_approval_test_clock() {
        return changed;
    }
    (0, PASS_INTERVAL)
}

/// The pause after a frame that couldn't be queued.
const SEND_RETRY: Duration = Duration::from_secs(2);
/// The pause before a question that nobody could be asked is tried again, if
/// no device connects before.
const ASK_AGAIN: Duration = Duration::from_secs(10 * 60);
/// The pause after a question that got lost, or that the service held back.
const ASK_LATER: Duration = Duration::from_secs(60);
/// How long to wait after a device connected before asking it. The service
/// sends questions only to devices that have subscribed to them
/// (`callosum.presence_watch`), and a device does that after it connects.
const DEVICE_SETTLES: Duration = Duration::from_millis(if cfg!(test) { 50 } else { 5_000 });
/// Longer than the service waits for a person's answer. A yes that comes later
/// than this, time asleep included, doesn't count.
const ASK_DEADLINE: Duration = Duration::from_secs(300);
/// A computer that is itself new, and was paired with the introducer this
/// recently, has its person in front of it, who has just read that the
/// introducer's other computers follow.
const FRESHLY_PAIRED_MS: u64 = 10 * 60 * 1000;

/// The most answers that can wait to be sent to one computer, so that one that
/// asks without reading can't fill the memory. A computer that behaves needs one
/// for each introduction that it makes to this one, and an account has at most
/// [`MAX_LINKS`] devices.
const MAX_OWED_PER_COMPUTER: usize = 64;
/// The most of them for all computers together: enough for a whole account, so
/// that no computer can take the place of another one.
const MAX_OWED: usize = MAX_OWED_PER_COMPUTER * MAX_LINKS;

/// What one session with a computer has been told and has said.
#[derive(Default)]
struct Told {
    session: [u8; 32],
    links: Option<Vec<Fingerprint>>,
    /// When each open was sent last.
    opened: HashMap<IntroductionId, Instant>,
    cancelled: HashSet<IntroductionId>,
    /// Introductions whose state this session has reported.
    heard: HashSet<IntroductionId>,
    committed: HashSet<IntroductionId>,
}

#[derive(Default)]
struct Live {
    told: HashMap<PublicKey, Told>,
    /// What each computer last said about its links, under its pairing here.
    links: HashMap<PublicKey, LinkReport>,
    /// The first such list under each pairing, by the pairing's generation: the
    /// computers that the other one had when this pairing was made.
    first_links: HashMap<(PublicKey, u64), Vec<Fingerprint>>,
    /// The state of each received introduction that its introducer has got.
    reported: HashMap<ReceivedId, State>,
    /// Frames that must be answered even if the state is an old one.
    owed: HashMap<ReceivedId, State>,
    question: Option<(QuestionAt, CancellationToken)>,
    ask_after: HashMap<QuestionAt, Instant>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum QuestionAt {
    Introduction(ReceivedId),
    Approval([u8; 16], PublicKey),
}

#[derive(Clone, PartialEq, Eq)]
struct LinkReport {
    generation: u64,
    computers: Vec<Fingerprint>,
}

/// How the person at this computer is asked.
#[async_trait::async_trait]
pub(crate) trait Ask: Send + Sync {
    async fn ask(&self, at: ReceivedId) -> Asked;
    async fn ask_approval(&self, _id: [u8; 16], _device: PublicKey) -> Asked {
        Asked::Later
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Asked {
    Yes,
    No,
    NoAnswer,
    /// Nobody can be asked now.
    Nobody,
    /// The question got lost, was cut off, or the service holds questions back
    /// for a moment. It counts as not asked.
    Later,
}

/// Asks through an operation of this module itself, because the service only
/// takes questions on behalf of a caller's route.
struct AskSelf(Arc<dyn crate::subc::LocalManagementCall>);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AskParams {
    introducer: String,
    generation: u64,
    introduction_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalAskParams {
    approval_id: String,
    device: String,
}

#[async_trait::async_trait]
impl Ask for AskSelf {
    async fn ask(&self, at: ReceivedId) -> Asked {
        self.ask_with(json!(AskParams {
            introducer: at.introducer.to_hex(),
            generation: at.generation,
            introduction_id: hex::encode(at.id),
        }))
        .await
    }

    async fn ask_approval(&self, id: [u8; 16], device: PublicKey) -> Asked {
        self.ask_with(json!(ApprovalAskParams {
            approval_id: hex::encode(id),
            device: device.to_hex()
        }))
        .await
    }
}

impl AskSelf {
    async fn ask_with(&self, params: serde_json::Value) -> Asked {
        let body = json!({"method": ASK_OPERATION, "params": params});
        let reply = self
            .0
            .call_management("callosum", body.to_string().into_bytes(), ASK_DEADLINE)
            .await;
        match reply {
            Ok(reply) => serde_json::from_slice::<serde_json::Value>(&reply)
                .ok()
                .and_then(|reply| serde_json::from_value(reply["answer"].clone()).ok())
                .unwrap_or(Asked::Later),
            Err(error) => {
                tracing::warn!(target: "runtime", %error,
                    "could not ask about an introduced computer; trying again later");
                Asked::Later
            }
        }
    }
}

fn asked(result: Result<(), OperatorConfirmError>) -> Asked {
    use OperatorConfirmError as E;
    match result {
        Ok(()) => Asked::Yes,
        Err(E::Declined) => Asked::No,
        Err(E::PresenceTimedOut) => Asked::NoAnswer,
        Err(
            E::Backoff { .. }
            | E::PresenceBusy
            | E::PresenceWithdrawn
            | E::ConnectionLost
            | E::SummaryInvalid
            | E::OperationInvalid
            | E::NotPermitted,
        ) => Asked::Later,
        Err(_) => Asked::Nobody,
    }
}

/// `callosum.introduce_ask`. Only this module calls it. The caller is checked
/// before the params are read, and the text comes from the store.
pub async fn handle_ask(
    hub: Option<&Arc<RemotePairHub>>,
    caller: Option<&Principal>,
    params: &serde_json::Value,
    handle: Option<&subc_client_rs::ModuleHandle>,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    let route = ctx.route_handle();
    serve_ask(
        hub,
        caller,
        params,
        |summary| async move {
            match handle {
                // The service asks at this computer and on the paired devices.
                Some(handle) => handle
                    .ask_operator(summary.operation(ASK_OPERATION), &route)
                    .await
                    .map(drop),
                None => Err(OperatorConfirmError::ConnectionLost),
            }
        },
        ctx.cancelled(),
    )
    .await
}

pub(crate) async fn serve_ask<F, Fut>(
    hub: Option<&Arc<RemotePairHub>>,
    caller: Option<&Principal>,
    params: &serde_json::Value,
    prompt: F,
    ended: impl std::future::Future<Output = ()>,
) -> HandlerOutcome
where
    F: FnOnce(crate::trust_confirmation::Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    if !matches!(caller, Some(Principal::Reserved { module_id }) if module_id == "callosum") {
        return crate::sharing::error(
            "fed_not_authorized",
            "callosum.introduce_ask requires reserved:callosum",
        );
    }
    let at = serde_json::from_value::<AskParams>(params.clone())
        .ok()
        .and_then(|params| {
            let mut id = [0; 16];
            hex::decode_to_slice(&params.introduction_id, &mut id).ok()?;
            Some(QuestionAt::Introduction(ReceivedId {
                introducer: PublicKey::from_hex(&params.introducer).ok()?,
                generation: params.generation,
                id,
            }))
        })
        .or_else(|| {
            let params: ApprovalAskParams = serde_json::from_value(params.clone()).ok()?;
            let id = hex::decode(params.approval_id).ok()?.try_into().ok()?;
            Some(QuestionAt::Approval(
                id,
                PublicKey::from_hex(&params.device).ok()?,
            ))
        });
    let Some(at) = at else {
        return crate::sharing::error("fed_bad_request", "invalid introduction");
    };
    let Some((hub, own)) = hub.and_then(|hub| Some((hub, hub.config()?.keypair.public()))) else {
        return crate::sharing::error("fed_not_ready", "introductions are not ready");
    };
    let store = Arc::clone(&hub.store);
    let question = run_blocking("introduction question", move || {
        let now = fed_core::time::now_ms();
        match at {
            QuestionAt::Introduction(at) => store.introduction_question(at, now),
            QuestionAt::Approval(id, device) => store.computer_approval_question(id, device, now),
        }
    })
    .await;
    // The caller waits for this very question. When it stops waiting, the
    // question goes away as well.
    let withdrawn = hub.introductions.open_question(at);
    let answer = match (question, withdrawn) {
        (Ok(Ok(Some(question))), Some(withdrawn)) => {
            let name =
                crate::devices_read::resolve_account_name(Some(Arc::clone(&hub.store)), own).await;
            let summary = match at {
                QuestionAt::Introduction(_) => question_text(name.as_deref(), &question),
                QuestionAt::Approval(..) => question_text_for(name.as_deref(), &question, true),
            };
            // Ends with this block, however the question ends.
            let _asked = hub.presence.get().map(|presence| {
                presence.introduction_asked(summary.english(), question.introducer)
            });
            tokio::select! {
                biased;
                () = ended => Asked::Later,
                () = withdrawn.cancelled() => Asked::Later,
                () = hub.introductions.stopping() => Asked::Later,
                result = prompt(summary) => asked(result),
            }
        }
        _ => Asked::Later,
    };
    HandlerOutcome::Response(
        serde_json::to_vec(&json!({"answer": answer})).expect("serialize answer"),
    )
}

/// The question names this computer, too, because it can appear on another
/// device. It must fit the service's limit, so only the names are shortened.
fn question_text(
    own: Option<&str>,
    question: &crate::store::IntroductionQuestion,
) -> crate::trust_confirmation::Question {
    question_text_for(own, question, false)
}

fn question_text_for(
    own: Option<&str>,
    question: &crate::store::IntroductionQuestion,
    approval: bool,
) -> crate::trust_confirmation::Question {
    use cortexkit_causes::Value as Word;
    let own = own.map_or_else(|| "this computer".to_owned(), |name| format!("\"{name}\""));
    let fingerprint = question.device.fingerprint();
    let names = [
        own.trim_matches('"'),
        &question.device_name,
        &question.introducer_name,
    ];
    let quoted = own.starts_with('"');
    crate::trust_confirmation::fit_prompt(&names, |names| {
        let own = if quoted {
            format!("\"{}\"", names[0])
        } else {
            names[0].clone()
        };
        let key = format!("{} {}", &fingerprint[..4], &fingerprint[4..8]);
        let verb = if approval {
            "allowed it"
        } else {
            "vouches for it"
        };
        let english = format!(
            "Pair {own} with \"{}\" (key {key})? \"{}\" {verb}. The new one shares like one you pair by hand, and may bring its own Alfonso.",
            names[1],
            names[2],
        );
        let mut values = vec![
            (
                "here",
                Word::choice(if quoted { "named" } else { "this_computer" }),
            ),
            ("target", Word::name(&names[1])),
            ("introducer", Word::name(&names[2])),
            ("key", Word::name(key)),
        ];
        if quoted {
            values.push(("local_computer", Word::name(&names[0])));
        }
        let code = if approval {
            "pair_approved_computer"
        } else {
            "pair_introduced_computer_with_alfonso"
        };
        crate::trust_confirmation::Question::new(code, english, values)
    })
}

fn approval_questions(
    store: &crate::store::FedStore,
    now: u64,
) -> Result<Vec<QuestionAt>, cortexkit_store::StoreError> {
    Ok(store
        .computer_approvals_waiting()?
        .into_iter()
        .filter_map(|row| {
            (row.state
                == crate::store::ApprovalState::Waiting(crate::store::ApprovalReason::Person)
                && now < row.expires_ms)
                .then_some(QuestionAt::Approval(row.id, row.device))
        })
        .collect())
}

/// Ends the open question when the service stops this module.
pub(crate) type Draining =
    Box<dyn Fn() -> futures_util::future::BoxFuture<'static, ()> + Send + Sync>;

#[derive(Default)]
pub(crate) struct Introductions {
    live: Mutex<Live>,
    wake: tokio::sync::Notify,
    ask: OnceLock<Arc<dyn Ask>>,
    draining: OnceLock<Draining>,
}

impl Introductions {
    fn lock(&self) -> std::sync::MutexGuard<'_, Live> {
        crate::lock_poison::lock(&self.live)
    }

    /// Resolves once the service stops this module. Never without a service.
    async fn stopping(&self) {
        match self.draining.get() {
            Some(draining) => draining().await,
            None => std::future::pending().await,
        }
    }

    fn open_question(&self, at: QuestionAt) -> Option<CancellationToken> {
        self.lock()
            .question
            .as_ref()
            .filter(|(open, _)| *open == at)
            .map(|(_, withdrawn)| withdrawn.clone())
    }

    pub(super) fn session_changed(&self) {
        self.wake.notify_one();
    }

    /// A phone or desktop app connected: it can answer what nobody could.
    pub(super) fn device_connected(&self) {
        let soon = Instant::now() + DEVICE_SETTLES;
        for at in self.lock().ask_after.values_mut() {
            *at = (*at).min(soon);
        }
        self.wake.notify_one();
    }
}

/// A pair of this computer's computers that aren't paired with each other, for
/// the person's page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct MissingLink {
    pub left: String,
    pub right: String,
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiting_for: Option<&'static str>,
    /// The fingerprint of the computer that is waited for, or that refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on: Option<String>,
}

fn fingerprint_bytes(key: PublicKey) -> Fingerprint {
    let mut bytes = [0; 16];
    hex::decode_to_slice(key.fingerprint(), &mut bytes).expect("a fingerprint is 16 bytes of hex");
    bytes
}

/// How a computer is connected now, as far as introductions care.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    Away,
    /// Connected, but its version doesn't know introductions.
    Older,
    Ready,
}

/// Why an introduction still waits, and for which of the two: first what a
/// person can do something about.
fn waiting_for(made: &Made, reach: impl Fn(PublicKey) -> Reach) -> (&'static str, PublicKey) {
    let mut found: Option<(u8, &'static str, PublicKey)> = None;
    for (side, _) in made.sides() {
        let reason = match (reach(side.key), side.state) {
            (_, Some(State::Paired | State::Refused(_))) => continue,
            (_, Some(State::Waiting(Waiting::Person | Waiting::Surface))) => (0, "person"),
            (Reach::Older, _) => (1, "update"),
            (Reach::Away, _) => (2, "connection"),
            (Reach::Ready, Some(State::Waiting(Waiting::Account))) => (3, "account"),
            // Its answer is on the way.
            (Reach::Ready, _) => (4, "connection"),
        };
        if found.is_none_or(|(rank, ..)| reason.0 < rank) {
            found = Some((reason.0, reason.1, side.key));
        }
    }
    found.map_or(("connection", made.left.key), |(_, word, key)| (word, key))
}

/// The refusal that ended an introduction. After one side refuses, the other
/// one is told to stop and then reports `ended`, which explains nothing.
fn refusal(made: &Made) -> Option<(&'static str, PublicKey)> {
    let refused = |side: &MadeSide| match side.state {
        Some(State::Refused(reason)) => Some((reason, side.key)),
        _ => None,
    };
    let mut both: Vec<_> = [&made.left, &made.right]
        .into_iter()
        .filter_map(refused)
        .collect();
    both.sort_by_key(|(reason, _)| match reason {
        Refused::Ended => 2,
        Refused::Unknown => 1,
        _ => 0,
    });
    both.first().map(|(reason, key)| (reason.as_str(), *key))
}

fn missing_links(
    computers: &[(PublicKey, u64)],
    made: &[Made],
    links: &HashMap<PublicKey, LinkReport>,
    current_pairings_only: bool,
    reach: impl Fn(PublicKey, u64) -> Reach,
) -> Vec<MissingLink> {
    let mut missing = Vec::new();
    for (n, &(left, left_generation)) in computers.iter().enumerate() {
        for &(right, right_generation) in &computers[n + 1..] {
            let says = |from, generation, other| {
                let report = links.get(&from)?;
                (report.generation == generation)
                    .then(|| report.computers.contains(&fingerprint_bytes(other)))
            };
            let said = [
                says(left, left_generation, right),
                says(right, right_generation, left),
            ];
            // One that lacks the other is enough: a pairing needs both.
            let apart = said.contains(&Some(false));
            let paired = !apart && said.contains(&Some(true));
            let newest = made.iter().find(|made| {
                let matches = |side: &MadeSide, key, generation| {
                    side.key == key && (!current_pairings_only || side.generation == generation)
                };
                (matches(&made.left, left, left_generation)
                    && matches(&made.right, right, right_generation))
                    || (matches(&made.left, right, right_generation)
                        && matches(&made.right, left, left_generation))
            });
            let link = |state, reason, waiting_for, on: Option<PublicKey>| MissingLink {
                left: left.fingerprint(),
                right: right.fingerprint(),
                state,
                reason,
                waiting_for,
                on: on.map(|key| key.fingerprint()),
            };
            match newest {
                _ if paired => {}
                Some(made) if made.ended.is_none() => {
                    let (word, on) = waiting_for(made, |key| {
                        reach(
                            key,
                            if key == left {
                                left_generation
                            } else {
                                right_generation
                            },
                        )
                    });
                    missing.push(link("waiting", None, Some(word), Some(on)));
                }
                Some(made) if made.ended == Some(MadeEnd::Refused) => {
                    let (reason, on) = refusal(made).unzip();
                    missing.push(link("refused", reason, None, on));
                }
                _ if apart => missing.push(link("not_paired", None, None, None)),
                _ => {}
            }
        }
    }
    missing
}

impl RemotePairHub {
    /// A current pairing's report that it already has a link to the other computer.
    pub(crate) fn reports_link(&self, pair: [(PublicKey, u64); 2]) -> bool {
        let live = self.introductions.lock();
        let says = |(from, generation), (to, _)| {
            live.links
                .get(&from)
                .filter(|report| report.generation == generation)
                .map(|report| report.computers.contains(&fingerprint_bytes(to)))
        };
        let reports = [says(pair[0], pair[1]), says(pair[1], pair[0])];
        !reports.contains(&Some(false)) && reports.contains(&Some(true))
    }

    /// Start the task that keeps introductions going. `draining` resolves when
    /// the service is about to stop this module.
    pub fn start_introductions(
        self: &Arc<Self>,
        client: Arc<dyn crate::subc::LocalManagementCall>,
        draining: impl Fn() -> futures_util::future::BoxFuture<'static, ()> + Send + Sync + 'static,
    ) {
        self.start_introductions_with(Arc::new(AskSelf(client)), Box::new(draining));
    }

    pub(crate) fn start_introductions_with(
        self: &Arc<Self>,
        ask: Arc<dyn Ask>,
        draining: Draining,
    ) {
        let Some(config) = self.config() else {
            return;
        };
        let shutdown = config.shutdown.clone();
        if self.introductions.ask.set(ask).is_err() {
            return;
        }
        let _ = self.introductions.draining.set(draining);
        let hub = Arc::clone(self);
        self.spawn_tracked(async move {
            let signals = &hub.store.management_signals;
            let mut introductions = signals.subscribe_introductions();
            let mut roster = signals.subscribe_durable_roster();
            // Also what the account says about its devices.
            let mut pairing = signals.subscribe_pairing();
            loop {
                let pause = hub.introduction_pass().await;
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => return,
                    () = hub.introductions.wake.notified() => {}
                    Ok(()) = introductions.changed() => {}
                    Ok(()) = roster.changed() => {}
                    Ok(()) = pairing.changed() => {}
                    () = tokio::time::sleep(pause) => {}
                }
            }
        });
    }

    /// The controls of the sessions on which introductions may travel.
    fn introduction_controls(&self) -> HashMap<PublicKey, Control> {
        crate::lock_poison::lock(&self.controls)
            .iter()
            .filter(|(_, control)| control.introduce && !control.ended.is_cancelled())
            .map(|(key, control)| (*key, control.clone()))
            .collect()
    }

    /// Bring every session up to date with the store once. Returns how long to
    /// wait for the next time if nothing happens before.
    async fn introduction_pass(self: &Arc<Self>) -> Duration {
        let store = Arc::clone(&self.store);
        let runtime = self.grant_publisher.runtime();
        let read = run_blocking("introductions", move || {
            let now = fed_core::time::now_ms();
            let mut next_approval = None;
            if let Some(runtime) = runtime {
                let (offset, poll) = approval_clock();
                let approval_now = || fed_core::time::now_ms().saturating_add(offset);
                // A failed row stays waiting and is retried on the next pass.
                if runtime
                    .evaluate_computer_approvals(approval_now)
                    .is_err()
                {
                    tracing::error!(target: "runtime", "could not evaluate saved computer approvals");
                }
                next_approval = store
                    .computer_approvals_next_effective_ms(approval_now())
                    .ok()
                    .flatten()
                    .map(|at| (at, offset, poll));
            }
            store.introductions_sweep(now)?;
            Ok::<_, cortexkit_store::StoreError>((
                store.introduction_links()?,
                store.introductions_made(now)?,
                store.introduction_machine_ids()?,
                store.introductions_evaluate(now)?,
                approval_questions(&store, now)?,
                next_approval,
            ))
        })
        .await;
        let (computers, made, machine_ids, received, approval_questions, next_approval) = match read
        {
            Ok(Ok(read)) => read,
            Ok(Err(error)) => {
                tracing::warn!(target: "runtime", %error, "could not read the introductions");
                return PASS_INTERVAL;
            }
            Err(_) => return PASS_INTERVAL,
        };
        let controls = self.introduction_controls();
        self.withdraw_question(&received, &approval_questions);

        // Commit where both agree on their present sessions. Without both
        // connected, one alone would end up paired.
        for made in made
            .iter()
            .filter(|made| made.both_agree() && !made.committed)
        {
            let agreed_now = {
                let live = self.introductions.lock();
                made.sides().iter().all(|(side, _)| {
                    controls.get(&side.key).is_some_and(|control| {
                        control.generation == side.generation
                            && live.told.get(&side.key).is_some_and(|told| {
                                told.session == control.session && told.heard.contains(&made.id)
                            })
                    })
                })
            };
            if agreed_now {
                let (store, id) = (Arc::clone(&self.store), made.id);
                let begun = run_blocking("introduction commit", move || {
                    store.introduction_commit_begin(id, fed_core::time::now_ms())
                })
                .await;
                if matches!(begun, Ok(Ok(true))) {
                    // The next pass sends both commits.
                    self.introductions.wake.notify_one();
                }
            }
        }

        // A pairing by code can replace the one that a session was opened under.
        // What the person allowed counts for the new one alone, so that session
        // makes room for the next.
        for (key, generation) in &computers {
            if let Some(rotate) = controls
                .get(key)
                .filter(|control| control.generation < *generation)
                .and_then(|control| control.rotate.as_ref())
            {
                rotate.request();
            }
        }

        let mut links: Vec<_> = computers
            .iter()
            .map(|(key, _)| fingerprint_bytes(*key))
            .collect();
        links.sort_unstable();
        links.truncate(MAX_LINKS);
        self.forget_gone(&computers, &received);
        let mut queues = Vec::new();
        for control in controls.into_values() {
            let frames = self.frames_for(&control, links.clone(), &made, &machine_ids, &received);
            if !frames.is_empty() {
                queues.push(self.send_introductions(control, frames));
            }
        }
        let sent = futures_util::future::join_all(queues).await;
        self.start_question(approval_questions).await;
        let live = self.introductions.lock();
        let next = live.ask_after.values().min().copied();
        let introductions = if sent.contains(&false) {
            SEND_RETRY
        } else {
            next.map_or(PASS_INTERVAL, |at| {
                at.saturating_duration_since(Instant::now())
                    .clamp(Duration::from_millis(100), PASS_INTERVAL)
            })
        };
        next_approval.map_or(introductions, |(at, offset, poll)| {
            introductions.min(poll).min(Duration::from_millis(
                at.saturating_sub(fed_core::time::now_ms().saturating_add(offset)),
            ))
        })
    }

    /// Forget what was noted about introductions that aren't stored any more, and
    /// the answers for a pairing that is over: no session will ever take them.
    fn forget_gone(&self, computers: &[(PublicKey, u64)], received: &[(ReceivedId, State)]) {
        let stored: HashSet<_> = received.iter().map(|(at, _)| *at).collect();
        let mut live = self.introductions.lock();
        live.reported.retain(|at, _| stored.contains(at));
        live.owed
            .retain(|at, _| computers.contains(&(at.introducer, at.generation)));
        live.first_links
            .retain(|pairing, _| computers.contains(pairing));
    }

    /// What this session has to be told now, in order.
    fn frames_for(
        &self,
        control: &Control,
        links: Vec<Fingerprint>,
        made: &[Made],
        machine_ids: &BTreeMap<[u8; 32], (u64, MachineId)>,
        received: &[(ReceivedId, State)],
    ) -> Vec<IntroduceFrame> {
        let mut live = self.introductions.lock();
        if live
            .told
            .get(&control.key)
            .is_none_or(|told| told.session != control.session)
        {
            live.told.insert(
                control.key,
                Told {
                    session: control.session,
                    ..Told::default()
                },
            );
            // This report can come after the introducer's own end, so nothing
            // else would make it arrive if the last session lost it.
            live.reported.retain(|at, state| {
                at.introducer != control.key || *state != State::Refused(Refused::Changed)
            });
        }
        let told = &live.told[&control.key];
        let mut frames = Vec::new();
        // First, so that a pair that has just been completed never looks as if
        // it weren't paired.
        if told.links.as_ref() != Some(&links) {
            frames.push(IntroduceFrame::Links(links));
        }
        for made in made {
            for (side, other) in made.sides() {
                if side.key != control.key || side.generation != control.generation {
                    continue;
                }
                let final_here = matches!(side.state, Some(State::Paired | State::Refused(_)));
                if made.ended.is_some() {
                    if !final_here && !told.cancelled.contains(&made.id) {
                        frames.push(IntroduceFrame::Cancel(made.id));
                    }
                    continue;
                }
                let due = match told.opened.get(&made.id) {
                    None => true,
                    Some(at) => {
                        matches!(side.state, None | Some(State::Waiting(_)))
                            && at.elapsed() >= Duration::from_millis(frames::REPEAT_MS)
                    }
                };
                if due {
                    if let Some((generation, machine_id)) = machine_ids.get(other.key.as_bytes()) {
                        let mut id = [0; 16];
                        if *generation == other.generation
                            && hex::decode_to_slice(machine_id.as_str(), &mut id).is_ok()
                        {
                            frames.push(IntroduceFrame::Open {
                                introduction_id: made.id,
                                device_key: *other.key.as_bytes(),
                                machine_id: id,
                                added: made.added && control.introduce_added,
                            });
                        }
                    }
                }
                if made.committed
                    && side.state == Some(State::Accepted)
                    && told.heard.contains(&made.id)
                    && !told.committed.contains(&made.id)
                {
                    frames.push(IntroduceFrame::Commit(made.id));
                }
            }
        }
        for (at, state) in received {
            if at.introducer == control.key
                && at.generation == control.generation
                && (live.owed.contains_key(at) || live.reported.get(at) != Some(state))
            {
                frames.push(IntroduceFrame::State {
                    introduction_id: at.id,
                    state: *state,
                });
            }
        }
        // Answers about introductions that aren't stored.
        for (at, state) in live.owed.iter() {
            if at.introducer == control.key
                && at.generation == control.generation
                && !received.iter().any(|(stored, _)| stored == at)
            {
                frames.push(IntroduceFrame::State {
                    introduction_id: at.id,
                    state: *state,
                });
            }
        }
        frames
    }

    /// Queue the frames in order. After one that can't be queued, the rest is
    /// left for the next pass.
    async fn send_introductions(&self, control: Control, frames: Vec<IntroduceFrame>) -> bool {
        for frame in frames {
            if !control.send_header(frame.header().into_bytes()).await {
                // An ended session needs nothing more.
                return control.ended.is_cancelled() || control.handle.is_closed();
            }
            let mut live = self.introductions.lock();
            let live = &mut *live;
            let Some(told) = live
                .told
                .get_mut(&control.key)
                .filter(|told| told.session == control.session)
            else {
                return true;
            };
            match frame {
                IntroduceFrame::Links(links) => told.links = Some(links),
                IntroduceFrame::Open {
                    introduction_id, ..
                } => {
                    told.opened.insert(introduction_id, Instant::now());
                }
                IntroduceFrame::Commit(id) => {
                    told.committed.insert(id);
                }
                IntroduceFrame::Cancel(id) => {
                    told.cancelled.insert(id);
                }
                IntroduceFrame::State {
                    introduction_id,
                    state,
                } => {
                    let at = ReceivedId {
                        introducer: control.key,
                        generation: control.generation,
                        id: introduction_id,
                    };
                    live.reported.insert(at, state);
                    // A newer question about it stays owed.
                    if live.owed.get(&at) == Some(&state) {
                        live.owed.remove(&at);
                    }
                }
            }
        }
        true
    }

    /// Take in one frame. `false` means that this peer may not send it.
    pub(crate) async fn introduction_frame(
        self: &Arc<Self>,
        control: &Control,
        frame: IntroduceFrame,
    ) -> bool {
        if !control.introduce {
            return false;
        }
        let Some(config) = self.config() else {
            return true;
        };
        let own = config.keypair.public();
        let store = Arc::clone(&self.store);
        let now = fed_core::time::now_ms();
        let received = |id| ReceivedId {
            introducer: control.key,
            generation: control.generation,
            id,
        };
        match frame {
            IntroduceFrame::Links(links) => {
                let changed = {
                    let mut live = self.introductions.lock();
                    live.first_links
                        .entry((control.key, control.generation))
                        .or_insert_with(|| links.clone());
                    let report = LinkReport {
                        generation: control.generation,
                        computers: links,
                    };
                    // A frame still being handled on the old pairing must not
                    // overwrite the new pairing's report.
                    if live.links.get(&control.key).is_some_and(|previous| {
                        previous.generation > report.generation || *previous == report
                    }) {
                        false
                    } else {
                        live.links.insert(control.key, report);
                        true
                    }
                };
                if changed {
                    self.store.management_signals.introductions_changed();
                }
            }
            IntroduceFrame::State {
                introduction_id,
                state,
            } => {
                let (from, generation) = (control.key, control.generation);
                let saved = run_blocking("introduction report", move || {
                    store.introduction_report(from, generation, introduction_id, state, now)
                })
                .await;
                if matches!(saved, Ok(Ok(()))) {
                    let mut live = self.introductions.lock();
                    if let Some(told) = live
                        .told
                        .get_mut(&control.key)
                        .filter(|told| told.session == control.session)
                    {
                        told.heard.insert(introduction_id);
                        // It agreed again after a commit that it couldn't use.
                        if state == State::Accepted {
                            told.committed.remove(&introduction_id);
                        }
                    }
                } else {
                    tracing::warn!(target: "runtime", peer_id = %control.key.fingerprint(),
                        "could not save what a computer reported about an introduction");
                }
            }
            IntroduceFrame::Open {
                introduction_id,
                device_key,
                machine_id,
                added,
            } => {
                if added && !control.introduce_added {
                    return false;
                }
                let at = received(introduction_id);
                let state = match PublicKey::try_from_bytes(device_key) {
                    Ok(device) => run_blocking("introduction open", move || {
                        store.introduction_open(
                            own,
                            at,
                            device,
                            &MachineId::from_bytes(machine_id),
                            added,
                            now,
                        )
                    })
                    .await
                    .ok()
                    .and_then(Result::ok),
                    // Not a key that any computer can have.
                    Err(_) => Some(State::Refused(Refused::Ended)),
                };
                self.owe(at, state);
            }
            IntroduceFrame::Cancel(id) => {
                let at = received(id);
                let state = run_blocking("introduction cancel", move || {
                    store.introduction_cancel(at, now)
                })
                .await
                .ok()
                .and_then(Result::ok);
                self.owe(at, state);
            }
            IntroduceFrame::Commit(id) => {
                let at = received(id);
                let commit = run_blocking("introduction grant", move || {
                    store.introduction_commit(own, at, now)
                })
                .await;
                match commit {
                    Ok(Ok(commit)) => {
                        self.owe(at, Some(commit.state));
                        if let Some(device) = commit.granted {
                            let (hub, introducer) = (Arc::clone(self), control.clone());
                            self.spawn_tracked(async move {
                                hub.introduced(device, introducer).await;
                            });
                        }
                    }
                    Ok(Err(error)) => {
                        tracing::error!(target: "runtime", %error,
                            "could not save a computer that was introduced; the introducer will try again");
                    }
                    Err(_) => {}
                }
            }
        }
        self.introductions.wake.notify_one();
        true
    }

    fn owe(&self, at: ReceivedId, state: Option<State>) {
        // Without a saved state there is nothing true to say; the introducer
        // repeats its frame.
        if let Some(state) = state {
            let mut live = self.introductions.lock();
            let of_this_computer = live
                .owed
                .keys()
                .filter(|owed| owed.introducer == at.introducer)
                .count();
            if live.owed.contains_key(&at)
                || (of_this_computer < MAX_OWED_PER_COMPUTER && live.owed.len() < MAX_OWED)
            {
                live.owed.insert(at, state);
            }
        }
    }

    /// The pairing is saved: use it, and tell the person.
    async fn introduced(self: Arc<Self>, device: PublicKey, introducer: Control) {
        if self
            .grant_publisher
            .publish_granted_peer(&self.store, device)
            .await
            == crate::runtime::GrantPublication::Withdrawn
        {
            tracing::info!(target: "runtime", peer_id = %device.fingerprint(),
                introduced_by = %introducer.key.fingerprint(),
                "a computer that another computer introduced was unpaired before the pairing took effect");
            return;
        }
        let Some(config) = self.config() else {
            return;
        };
        let store = Arc::clone(&self.store);
        let (own, from) = (config.keypair.public(), introducer.key);
        // Every computer says when one was added to it. Only the new one of the
        // two stays silent, for the ten minutes after its own pairing. The frames
        // don't say which one that is, but two facts do, and both have to agree:
        // the introducer had the other computer already when it paired with this
        // one, and this one joined the account later. After a restart the first
        // is unknown to a list that has grown meanwhile, so it isn't enough alone.
        // Whatever can't be told ends in a notice.
        let had_it = self
            .introductions
            .lock()
            .first_links
            .get(&(from, introducer.generation))
            .is_some_and(|links| links.contains(&fingerprint_bytes(device)));
        let read = run_blocking("introduced computer", move || {
            let name = store
                .paired_device_name_rows()?
                .into_iter()
                .find(|row| row.key == device)
                .and_then(|row| row.name);
            let since = fed_core::time::now_ms().saturating_sub(FRESHLY_PAIRED_MS);
            let expected = had_it && store.paired_by_code_since(from, since)? && {
                let facts = store.devices_metadata_many(&[device], own)?;
                let joined = facts.devices.first().and_then(|row| row.account_joined_ms);
                facts
                    .own_account_joined_ms
                    .zip(joined)
                    .is_some_and(|(own, other)| own > other)
            };
            Ok::<_, cortexkit_store::StoreError>((name, expected))
        })
        .await;
        let (name, expected) = match read {
            Ok(Ok(read)) => read,
            _ => (None, false),
        };
        let name = safe_name(name.as_deref().unwrap_or_default(), device);
        let through = safe_name(&introducer.name, introducer.key);
        tracing::info!(target: "runtime", peer_id = %device.fingerprint(), %name,
            introduced_by = %introducer.key.fingerprint(),
            "paired a computer that another computer introduced");
        if expected {
            return;
        }
        let Some(notices) = self.notices.get().cloned() else {
            return;
        };
        let notice = crate::notice::attention(
            &format!("{name} is now paired with this computer, through {through}."),
            format!("introduced:{}", device.fingerprint()),
        );
        crate::notice::post(&self.store, notices.as_ref(), notice).await;
    }

    /// Take back the open question if its introduction no longer needs one.
    fn withdraw_question(&self, received: &[(ReceivedId, State)], approvals: &[QuestionAt]) {
        let live = self.introductions.lock();
        if let Some((at, withdrawn)) = &live.question {
            let still_asks = match at {
                QuestionAt::Introduction(at) => received.iter().any(|(stored, state)| {
                    stored == at
                        && matches!(state, State::Waiting(Waiting::Person | Waiting::Surface))
                }),
                QuestionAt::Approval(..) => approvals.contains(at),
            };
            if !still_asks {
                withdrawn.cancel();
            }
        }
    }

    /// Ask the next question, one at a time.
    async fn start_question(self: &Arc<Self>, approvals: Vec<QuestionAt>) {
        let Some(ask) = self.introductions.ask.get().cloned() else {
            return;
        };
        if self.introductions.lock().question.is_some() {
            return;
        }
        let store = Arc::clone(&self.store);
        let to_ask = run_blocking("introductions to ask", move || {
            store.introductions_to_ask(fed_core::time::now_ms())
        })
        .await;
        let Ok(Ok(introductions)) = to_ask else {
            return;
        };
        let to_ask: Vec<_> = introductions
            .into_iter()
            .map(QuestionAt::Introduction)
            .chain(approvals)
            .collect();
        let withdrawn = CancellationToken::new();
        let at = {
            let mut live = self.introductions.lock();
            live.ask_after.retain(|at, _| to_ask.contains(at));
            let now = Instant::now();
            let Some(at) = to_ask
                .into_iter()
                .find(|at| live.ask_after.get(at).is_none_or(|after| *after <= now))
            else {
                return;
            };
            live.ask_after.remove(&at);
            live.question = Some((at, withdrawn.clone()));
            at
        };
        let hub = Arc::clone(self);
        let shutdown = self.config().map(|config| config.shutdown.clone());
        let deadline = crate::runtime::wake::Deadline::after(ASK_DEADLINE);
        let started = self.spawn_tracked(async move {
            let stopped = async {
                match shutdown {
                    Some(shutdown) => shutdown.cancelled().await,
                    None => std::future::pending().await,
                }
            };
            // A question that a stop cuts off is asked anew after it, so
            // nothing is saved.
            let answer = tokio::select! {
                biased;
                () = stopped => None,
                () = hub.introductions.stopping() => None,
                () = withdrawn.cancelled() => Some(Asked::NoAnswer),
                answer = async {
                    match at {
                        QuestionAt::Introduction(at) => ask.ask(at).await,
                        QuestionAt::Approval(id, device) => ask.ask_approval(id, device).await,
                    }
                } => Some(answer),
            };
            // A late no still counts: it opens nothing, and it is remembered so
            // that the person isn't asked about the same computer again.
            let answer = match answer {
                Some(Asked::Yes) if deadline.passed() => Some(Asked::NoAnswer),
                answer => answer,
            };
            // Ends the prompt if it's still open.
            withdrawn.cancel();
            hub.question_ended(at, answer).await;
        });
        if !started {
            self.introductions.lock().question = None;
        }
    }

    async fn question_ended(self: Arc<Self>, at: QuestionAt, answer: Option<Asked>) {
        let Some(answer) = answer else {
            // The module stops. The slot stays taken, so nothing asks again.
            return;
        };
        let saved = match answer {
            Asked::Yes => Some(QuestionAnswer::Yes),
            Asked::No => Some(QuestionAnswer::No),
            Asked::NoAnswer => Some(QuestionAnswer::NoAnswer),
            Asked::Nobody => Some(QuestionAnswer::Unasked),
            Asked::Later => None,
        };
        if let Some(saved) = saved {
            let store = Arc::clone(&self.store);
            let result = run_blocking("introduction answer", move || match at {
                QuestionAt::Introduction(at) => store
                    .introduction_answered(at, saved, fed_core::time::now_ms())
                    .map(drop),
                QuestionAt::Approval(id, device) => match saved {
                    QuestionAnswer::Yes | QuestionAnswer::No => store
                        .computer_approval_answer(
                            id,
                            device,
                            saved == QuestionAnswer::Yes,
                            fed_core::time::now_ms,
                        )
                        .map(drop),
                    _ => Ok(()),
                },
            })
            .await;
            if !matches!(result, Ok(Ok(_))) {
                tracing::warn!(target: "runtime",
                    "could not save the answer about an introduced computer; it will be asked again");
            }
        }
        {
            let mut live = self.introductions.lock();
            live.question = None;
            let pause = match answer {
                Asked::Nobody => Some(ASK_AGAIN),
                Asked::NoAnswer if matches!(at, QuestionAt::Approval(..)) => Some(ASK_AGAIN),
                Asked::Later => Some(ASK_LATER),
                _ => None,
            };
            if let Some(pause) = pause {
                live.ask_after.insert(at, Instant::now() + pause);
            }
        }
        self.introductions.wake.notify_one();
    }

    /// The pairs of this computer's computers that aren't paired with each
    /// other. Reads the store, so call it where blocking is allowed.
    /// `connected` says whether an ordinary session with a computer is up.
    pub(crate) fn missing_links(
        &self,
        connected: impl Fn(PublicKey) -> bool,
    ) -> Result<Vec<MissingLink>, cortexkit_store::StoreError> {
        self.missing_links_for(None, |key, _| connected(key))
    }

    /// For phone reads and introduction checks, pass the current devices from
    /// the phone management snapshot. This keeps both link ends in that snapshot
    /// and ignores history from other pairings. `None` is for the local inventory,
    /// which also shows past refusals between the same keys.
    pub(crate) fn missing_links_for(
        &self,
        snapshot_devices: Option<&[crate::store::PhoneManagementDevice]>,
        connected: impl Fn(PublicKey, u64) -> bool,
    ) -> Result<Vec<MissingLink>, cortexkit_store::StoreError> {
        let made = self.store.introductions_made(fed_core::time::now_ms())?;
        Ok(match snapshot_devices {
            Some(devices) => self.missing_links_in_snapshot(devices, &made, connected),
            None => self.project_missing_links(
                &self.store.introduction_links()?,
                &made,
                false,
                connected,
            ),
        })
    }

    /// Project the durable introduction rows read together with the device
    /// pairings. Only the reachability and link reports are taken live.
    pub(crate) fn missing_links_in_snapshot(
        &self,
        devices: &[crate::store::PhoneManagementDevice],
        made: &[Made],
        connected: impl Fn(PublicKey, u64) -> bool,
    ) -> Vec<MissingLink> {
        let mut computers: Vec<_> = devices
            .iter()
            .map(|device| &device.pairing)
            .filter(|pairing| pairing.class == Some(crate::roster::DeviceClass::Computer))
            .map(|pairing| (pairing.key, pairing.ceremony_counter))
            .collect();
        computers.sort_unstable_by_key(|(key, _)| *key.as_bytes());
        computers.dedup_by_key(|(key, _)| *key);
        self.project_missing_links(&computers, made, true, connected)
    }

    /// The mutation needs only this pair's state, not the waiting location or
    /// a projection of every pair on the computer page.
    pub(crate) fn missing_link_for_pair(
        &self,
        mut pair: [(PublicKey, u64); 2],
        made: &[Made],
    ) -> Option<MissingLink> {
        pair.sort_unstable_by_key(|(key, _)| *key.as_bytes());
        self.project_missing_links(&pair, made, true, |_, _| false)
            .pop()
    }

    fn project_missing_links(
        &self,
        computers: &[(PublicKey, u64)],
        made: &[Made],
        current_pairings_only: bool,
        connected: impl Fn(PublicKey, u64) -> bool,
    ) -> Vec<MissingLink> {
        let ready = self.introduction_controls();
        let links = self.introductions.lock().links.clone();
        missing_links(
            computers,
            made,
            &links,
            current_pairings_only,
            |key, generation| {
                if ready.get(&key).is_some_and(|control| {
                    !current_pairings_only || control.generation == generation
                }) {
                    Reach::Ready
                } else if connected(key, generation) {
                    Reach::Older
                } else {
                    Reach::Away
                }
            },
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IntroduceParams {
    left: String,
    right: String,
}

pub(super) fn introduce_question(left: &str, right: &str) -> crate::trust_confirmation::Question {
    use cortexkit_causes::Value as Word;
    crate::trust_confirmation::fit_prompt(&[left, right], |names| {
        let (left, right) = (&names[0], &names[1]);
        crate::trust_confirmation::Question::new("introduce_two_computers",
            format!("Pair \"{left}\" and \"{right}\" with each other? This computer then vouches for each of them. They share like computers you pair by hand."),
            [("left", Word::name(left)), ("right", Word::name(right))])
    })
}

#[cfg(test)]
pub(crate) fn question_samples(long: &str) -> Vec<crate::trust_confirmation::Question> {
    let mut introduction = crate::store::IntroductionQuestion {
        device: fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public(),
        device_name: "Studio".into(),
        introducer: fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public(),
        introducer_name: "Office".into(),
    };
    let unnamed = question_text(None, &introduction);
    let unnamed_approved = question_text_for(None, &introduction, true);
    introduction.device_name = long.into();
    introduction.introducer_name = long.into();
    vec![
        unnamed,
        unnamed_approved,
        question_text(Some(long), &introduction),
        question_text_for(Some(long), &introduction, true),
        introduce_question("Studio", "Office"),
        introduce_question("Studio", long),
    ]
}

/// `callosum.introduce {left, right}`, after the caller was checked.
pub(crate) async fn serve_introduce<F, Fut>(
    hub: &Arc<RemotePairHub>,
    params: serde_json::Value,
    allow_widening: bool,
    prompt: F,
    ended: impl std::future::Future<Output = ()>,
) -> HandlerOutcome
where
    F: FnOnce(crate::trust_confirmation::Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    use crate::sharing::error;
    let params = match serde_json::from_value::<IntroduceParams>(params) {
        Ok(params)
            if [&params.left, &params.right]
                .iter()
                .all(|text| fed_core::frame::valid_machine_id(text)) =>
        {
            params
        }
        _ => {
            return error(
                "fed_bad_request",
                "callosum.introduce requires params {\"left\": <32 lowercase hex>, \"right\": <32 lowercase hex>}",
            )
        }
    };
    if params.left == params.right {
        return error("fed_bad_request", "left and right are the same computer");
    }
    let store = Arc::clone(&hub.store);
    let wanted = [params.left, params.right];
    let found = run_blocking("introduction of two computers", move || {
        let computers = store.introduction_computers()?;
        let mut found = Vec::new();
        for fingerprint in wanted {
            match computers
                .iter()
                .find(|(key, _)| key.fingerprint() == fingerprint)
            {
                Some(computer) => found.push(computer.clone()),
                None => return Ok(Err(MakeFailure::NotPaired(fingerprint))),
            }
        }
        let running = store.introduction_running(found[0].0, found[1].0)?;
        Ok::<_, cortexkit_store::StoreError>(Ok((found, running)))
    })
    .await;
    let (computers, running) = match found {
        Ok(Ok(Ok(found))) => found,
        Ok(Ok(Err(MakeFailure::NotPaired(fingerprint)))) => return not_paired(&fingerprint),
        _ => {
            return error(
                "fed_target_unavailable",
                "could not read the paired computers",
            )
        }
    };
    // One that runs already needs nobody's yes a second time.
    if let Some(running) = running {
        return started(&running);
    }
    if !allow_widening {
        return crate::settings::app_only_refusal();
    }
    let summary = introduce_question(&computers[0].1, &computers[1].1);
    let answer = crate::sharing::direct_confirmation(tokio::select! {
        biased;
        () = ended => Err(OperatorConfirmError::OperationInvalid),
        result = prompt(summary) => result,
    });
    if let Err(refusal) = answer {
        return crate::trust_confirmation::refused(&refusal, crate::trust_confirmation::NO_CHANGE);
    }
    let store = Arc::clone(&hub.store);
    let (left, right) = (computers[0].0, computers[1].0);
    let made = run_blocking("introduction of two computers", move || {
        store.introduction_make(left, right, fed_core::time::now_ms())
    })
    .await;
    match made {
        Ok(Ok(Ok(made))) => started(&made),
        Ok(Ok(Err(MakeRefusal::NotPaired(key)))) => not_paired(&key.fingerprint()),
        Ok(Ok(Err(MakeRefusal::NoMachineId(key)))) => HandlerOutcome::ErrorWithDetail {
            code: "fed_pair_again".into(),
            message: "this computer's pairing with one of them is too old to vouch for it; unpair it and pair it again".into(),
            detail: json!({"fingerprint": key.fingerprint()}),
        },
        Ok(Ok(Err(MakeRefusal::SameComputer))) => {
            error("fed_bad_request", "left and right are the same computer")
        }
        _ => error("fed_target_unavailable", "could not save the introduction"),
    }
}

enum MakeFailure {
    NotPaired(String),
}

fn not_paired(fingerprint: &str) -> HandlerOutcome {
    HandlerOutcome::ErrorWithDetail {
        code: "fed_not_paired".into(),
        message: "one of the two isn't a computer that is paired here".into(),
        detail: json!({"fingerprint": fingerprint}),
    }
}

fn started(made: &Made) -> HandlerOutcome {
    HandlerOutcome::Response(
        serde_json::to_vec(&json!({
            "introduction_id": hex::encode(made.id),
            "state": "waiting",
        }))
        .expect("serialize introduction"),
    )
}

#[cfg(test)]
#[path = "introduce_tests.rs"]
mod tests;

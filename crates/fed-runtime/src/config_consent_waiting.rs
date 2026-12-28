//! Settings requests that wait for days: a `consent/v1` request with
//! `waits: true`.
//!
//! - It's answered `approved` or `declined` only when a person pressed that.
//!   Every other end of its card is `expired`, or an error.
//! - Its card has no deadline. A row in the store is written before the card is
//!   filed, so that a request with the same digest goes on with the same card
//!   after a restart of either side, and an answer given meanwhile counts.
//! - When a person has answered, the row stays: the answer may get lost with the
//!   connection. The next process reads it from the card once more, for ten minutes
//!   and only until a person answers another card. In this process, a new request
//!   for the same plan asks the person again.
//! - A CANCEL from the daemon withdraws the card. A lost connection doesn't.
//! - `replaces` names the plan of the earlier waiting request whose place this
//!   one takes. Both cards share their `dedup_key`, so Approvals withdraws the
//!   earlier card when it files the new one.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};

use subc_client_rs::{CatalogUpdateError, ModuleHandle};
use subc_protocol::consent::{ConfigAuthorRow, ConfigPlanAuthor, ConsentAnswer, Digest};
use tokio::sync::Notify;

use super::*;
use crate::runtime::HealthState;
use crate::store::WaitingCard;

/// Cards that can wait at the same time: one for the person's own settings files and one for
/// a project's. Each one's replacement has a place beside them.
pub const MAX_WAITING_CARDS: usize = 2;

/// How long after the start the daemon may take to ask again for a card that an
/// earlier process filed. It's also the pause before Approvals is asked again to
/// withdraw a card.
const UNCLAIMED_AFTER: Duration = Duration::from_secs(120);

/// How long a row is kept whose card Approvals never confirmed.
const UNCONFIRMED_KEPT_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// The display texts are left out beyond this many bytes each.
const MAX_TEXTS_LEN: usize = 32 * 1024;

/// How many authors of one change the card names.
const MAX_AUTHORS: usize = 4;

/// How long the words of an agent about its command can be on the card.
const MAX_DESCRIPTION_CHARS: usize = 200;

const MAX_EARLY_REQUESTS: usize = 16;

/// How long the card of a request that got an error, during the start or later, waits
/// for the daemon to ask again. The daemon does that within a few minutes.
const EARLY_KEPT: Duration = Duration::from_secs(600);

/// How long an answer counts again for a request with the same plan, after a restart.
/// It's time enough for the daemon to ask again when the first reply got lost.
const ANSWER_KEPT_MS: u64 = 600_000;

/// The members with the display texts, in a request and in a filing.
const TEXT_MEMBERS: [&str; 2] = ["field_texts", "field_directions"];

/// What a filing says about who changed the settings, and instead of the usual words
/// for the two answers.
const AUTHOR_MEMBERS: [&str; 2] = ["changed_by", "answer_words"];

/// The word in a filing for what a "no" does with the settings file.
const DECLINE_DOES: &str = "decline_does";

/// Everything that [`RequestExtras`] takes out of a request.
const EXTRA_MEMBERS: [&str; 10] = [
    "waits",
    "fresh_answer",
    "replaces",
    TEXT_MEMBERS[0],
    TEXT_MEMBERS[1],
    "authors",
    "field_authors",
    "answers",
    "note",
    "note_code",
];

/// The members of a `consent/v1` request that stand beside the plan. They are read
/// here and not by `ConsentRequest`, which can't read the request at all if one of them
/// has an unknown form. A display text or an author in a form from a newer daemon would
/// then mean that nobody is asked.
#[derive(Default)]
pub(super) struct RequestExtras {
    pub waits: bool,
    fresh_answer: bool,
    replaces: Option<Digest>,
    /// `field_texts` and `field_directions`: each changed setting in words, for
    /// Approvals. They aren't part of the plan or its digest.
    texts: Vec<(&'static str, Value)>,
    authors: Vec<ConfigPlanAuthor>,
    field_authors: Vec<ConfigAuthorRow>,
    answers: Vec<ConsentAnswer>,
    note: Option<String>,
    note_code: Option<String>,
}

impl RequestExtras {
    /// `None` when `waits`, `fresh_answer` or `replaces` can't be read. `replaces` counts only
    /// with `waits`. A display text that isn't a list or is too long is left out:
    /// no card is refused because of it.
    pub(super) fn take(body: &mut Value) -> Option<Self> {
        let extras = Self::read(body);
        if let Some(members) = body.as_object_mut() {
            members.retain(|member, _| !EXTRA_MEMBERS.contains(&member.as_str()));
        }
        extras
    }

    fn read(body: &Value) -> Option<Self> {
        let waits = body.get("waits").map_or(Some(false), Value::as_bool)?;
        let fresh_answer = body
            .get("fresh_answer")
            .map_or(Some(false), Value::as_bool)?;
        let replaces = match body.get("replaces") {
            Some(digest) if waits && !digest.is_null() => {
                Some(serde_json::from_value(digest.clone()).ok()?)
            }
            _ => None,
        };
        let texts = TEXT_MEMBERS
            .into_iter()
            .filter_map(|member| Some((member, body.get(member)?)))
            .filter(|(_, texts)| texts.is_array() && json_fits(texts, MAX_TEXTS_LEN).is_ok())
            .map(|(member, texts)| (member, texts.clone()))
            .collect();
        fn known<T: serde::de::DeserializeOwned + Default>(body: &Value, member: &str) -> T {
            body.get(member)
                .and_then(|value| T::deserialize(value).ok())
                .unwrap_or_default()
        }
        Some(Self {
            waits,
            fresh_answer,
            replaces,
            texts,
            authors: known(body, "authors"),
            field_authors: known(body, "field_authors"),
            answers: known(body, "answers"),
            note: known(body, "note"),
            note_code: known::<Option<String>>(body, "note_code").filter(|word| is_word(word)),
        })
    }

    /// Whether something here goes on the card only if Approvals takes it.
    pub(super) fn need_support(&self) -> bool {
        !self.texts.is_empty()
            || !self.field_authors.is_empty()
            || !self.answers.is_empty()
            || self.note_code.is_some()
    }

    /// Put what helps to read the card beside the plan, as far as this Approvals
    /// takes it. None of it is part of what a person approves.
    pub(super) fn add_display(
        &self,
        filing: &mut Value,
        request: &ConsentRequest,
        support: ConfigPlanSupport,
    ) {
        let Some(changes) = filing["config_plan"]["changes"].as_array().cloned() else {
            return;
        };
        if support.texts {
            self.add_texts(filing, &changes);
        }
        if let Some(word) = self.note_code.as_ref().filter(|_| support.decline_does) {
            filing[DECLINE_DOES] = json!(word);
        }
        if support.authors {
            let rows = self.changed_by(&changes);
            if !rows.is_empty() {
                filing[AUTHOR_MEMBERS[0]] = json!(rows);
            }
            let mut request = request.clone();
            request.answers.clone_from(&self.answers);
            request.note.clone_from(&self.note);
            if let Some(words) = request.answer_words() {
                filing[AUTHOR_MEMBERS[1]] = json!({
                    "approve": words.approve,
                    "decline": words.decline,
                    "note": words.note,
                });
            }
        }
    }

    /// Who changed the file of each change, by setting instead of by position. A
    /// change about which nothing is known has no row.
    fn changed_by(&self, changes: &[Value]) -> Vec<Value> {
        if self.field_authors.len() != changes.len() {
            return Vec::new();
        }
        self.field_authors
            .iter()
            .zip(changes)
            .filter_map(|(row, change)| {
                let mut positions = std::collections::BTreeSet::new();
                let mut authors: Vec<Value> = row
                    .authors
                    .iter()
                    .filter(|&&position| positions.insert(position))
                    .filter_map(|&position| author_row(self.authors.get(position)?))
                    .collect();
                // Somebody whom the card has no room for is somebody else.
                let others =
                    row.others || authors.len() < positions.len() || authors.len() > MAX_AUTHORS;
                authors.truncate(MAX_AUTHORS);
                if authors.is_empty() && !others {
                    return None;
                }
                let mut by = Map::new();
                for member in ["module_id", "path", "project_id"] {
                    if let Some(value) = change.get(member) {
                        by.insert(member.into(), value.clone());
                    }
                }
                if !authors.is_empty() {
                    by.insert("authors".into(), json!(authors));
                }
                if others {
                    by.insert("others".into(), json!(true));
                }
                Some(Value::Object(by))
            })
            .collect()
    }

    /// Row by row the display texts belong to the plan's changed settings. Approvals
    /// refuses a filing with a row for another setting, because the person would read
    /// one change and sign another. So such a list is left out, and the card still comes.
    fn add_texts(&self, filing: &mut Value, changes: &[Value]) {
        let same_setting = |(row, change): (&Value, &Value)| {
            ["module_id", "path", "project_id"]
                .iter()
                .all(|member| row[*member] == change[*member])
        };
        for (member, texts) in &self.texts {
            let Some(texts) = shown_texts(texts) else {
                continue;
            };
            if texts.as_array().is_some_and(|rows| {
                rows.len() == changes.len() && rows.iter().zip(changes).all(same_setting)
            }) {
                filing[*member] = texts.clone();
            }
        }
    }
}

/// The display texts without hidden characters. A module may break the lines of a
/// description, and a space says the same.
fn shown_texts(texts: &Value) -> Option<Value> {
    fn one_line(value: &Value) -> Value {
        match value {
            Value::String(text) => json!(text.replace("\r\n", " ").replace(['\n', '\t'], " ")),
            Value::Array(items) => items.iter().map(one_line).collect(),
            Value::Object(members) => members
                .iter()
                .map(|(name, value)| (name.clone(), one_line(value)))
                .collect(),
            other => other.clone(),
        }
    }
    escaped(&one_line(texts)).ok()
}

/// A word of the service that Approvals takes: other text would cost the card.
/// Words that Connected Devices doesn't know pass as well.
fn is_word(text: &str) -> bool {
    (1..=32).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// One author as the card has it: `None` for a way of changing that it has no word for.
fn author_row(author: &ConfigPlanAuthor) -> Option<Value> {
    let by = author.by.as_str();
    if !(1..=32).contains(&by.len()) || !by.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
        return None;
    }
    let mut row = json!({"by": by});
    if let Some(agent_id) = &author.agent_id {
        row["agent_id"] = json!(agent_id);
    }
    if author.worker {
        row["worker"] = json!(true);
    }
    let words: Vec<&str> = author
        .description
        .as_deref()
        .unwrap_or_default()
        .split_whitespace()
        .collect();
    let mut description = fed_core::pairing::display_safe(&words.join(" "));
    if description.chars().count() > MAX_DESCRIPTION_CHARS {
        description = description
            .chars()
            .take(MAX_DESCRIPTION_CHARS - 1)
            .collect();
        description.push('…');
    }
    if !description.is_empty() {
        row["description"] = json!(description);
    }
    Some(row)
}

/// Take out of a filing what only helps to read it. `false` if it had none.
pub(super) fn remove_display(filing: &mut Value) -> bool {
    let Some(members) = filing.as_object_mut() else {
        return false;
    };
    let before = members.len();
    members.retain(|member, _| {
        !TEXT_MEMBERS.contains(&member.as_str())
            && !AUTHOR_MEMBERS.contains(&member.as_str())
            && member != DECLINE_DOES
    });
    members.len() != before
}

/// The plans of waiting requests that came while Callosum was still starting. Each
/// got an error, and the daemon asks again only minutes later, so their cards must
/// not count as forgotten until then, or until [`EARLY_KEPT`] after the first one.
#[derive(Default)]
pub struct EarlyRequests(Mutex<HashMap<String, Instant>>);

impl EarlyRequests {
    /// Remember the plan of this `consent/v1` request if it waits.
    pub fn note(&self, body: &Value) {
        let digest = body["plan_digest"].as_str().map(Digest::new);
        let waits = RequestExtras::read(body).is_some_and(|extras| extras.waits);
        let (true, Some(Ok(digest))) = (waits, digest) else {
            return;
        };
        let mut digests = self.digests();
        if digests.len() < MAX_EARLY_REQUESTS {
            digests.entry(digest.into()).or_insert_with(Instant::now);
        }
    }

    fn digests(&self) -> MutexGuard<'_, HashMap<String, Instant>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// What a waiting request needs to know about the daemon's connection.
#[async_trait::async_trait]
pub trait ServiceLink: Send + Sync {
    /// Asked after a request's cancellation fired, which happens both for the
    /// daemon's CANCEL and for a lost connection. `true` means that the daemon
    /// sent a CANCEL and no longer wants the card.
    async fn sent_cancel(&self) -> bool;
}

/// Callosum's registration connection.
pub struct RegistrationLink {
    handle: ModuleHandle,
    health: Arc<HealthState>,
}

impl RegistrationLink {
    pub fn new(handle: ModuleHandle, health: Arc<HealthState>) -> Self {
        Self { handle, health }
    }
}

#[async_trait::async_trait]
impl ServiceLink for RegistrationLink {
    /// The SDK cancels every request of a lost connection only after it has
    /// stopped reading from it. So if the daemon answers a call that was sent
    /// after the cancellation, the connection wasn't lost. The call itself only
    /// reads something and its result doesn't matter.
    ///
    /// The daemon also cancels when it stops this module, for example for an
    /// update. The card stays then: the daemon asks for it again after the start,
    /// or the next process withdraws it.
    async fn sent_cancel(&self) -> bool {
        loop {
            match self.handle.live_roots().await {
                Err(CatalogUpdateError::Timeout) => {}
                Err(CatalogUpdateError::ConnectionClosed | CatalogUpdateError::NotSupported) => {
                    return false;
                }
                // The SDK's own refusal once the daemon has announced its upgrade.
                Err(CatalogUpdateError::Rejected(error))
                    if error.code == error_codes::MODULE_RELOADING =>
                {
                    return false;
                }
                _ => return !self.health.serving_drain().is_draining(),
            }
        }
    }
}

/// A waiting request that hasn't been answered yet.
struct OpenRequest {
    number: u64,
    /// Fires when another request has taken its card over or replaced it.
    replaced: CancellationToken,
}

#[derive(Default)]
struct WaitingState {
    last_number: u64,
    /// The latest request for each plan since the start. The daemon still wants
    /// the cards of these plans.
    asked: HashMap<String, u64>,
    /// The plans whose latest request got an error, with its time. Their cards can be
    /// there all the same. The daemon forgets such a request, so it never sends a
    /// CANCEL for it, and asks again for the plan only if the change still stands.
    failed: HashMap<String, Instant>,
    /// The plans asked for since the last sweep, whatever became of the requests.
    asked_since_sweep: HashSet<String>,
    open: HashMap<String, OpenRequest>,
    /// The plans that a person has answered in this process.
    settled: HashSet<String>,
}

/// The places that waiting requests hold, by the number of their turn.
#[derive(Default)]
struct Places(Mutex<HashMap<u64, HeldPlace>>);

struct HeldPlace {
    plan_digest: String,
    /// The turn that is taking over this one's card.
    successor: Option<u64>,
}

/// One held place. Dropping it gives the place back.
struct Place {
    places: Arc<Places>,
    number: u64,
}

impl Places {
    fn held(&self) -> MutexGuard<'_, HashMap<u64, HeldPlace>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A request takes over from the one with the plan that it replaces, or from an earlier one
    /// for its own plan. Such a pair counts once, so that a card can be replaced although all
    /// places are taken. `None` if there's no place.
    fn take(
        self: &Arc<Self>,
        number: u64,
        plan_digest: &str,
        replaces: Option<&str>,
    ) -> Option<Place> {
        let mut held = self.held();
        let predecessor = held.values_mut().find(|place| {
            place.successor.is_none()
                && (place.plan_digest == plan_digest || Some(&*place.plan_digest) == replaces)
        });
        if let Some(predecessor) = predecessor {
            predecessor.successor = Some(number);
        } else {
            let cards = held.values().filter(|place| place.successor.is_none());
            if cards.count() >= MAX_WAITING_CARDS {
                return None;
            }
        }
        held.insert(
            number,
            HeldPlace {
                plan_digest: plan_digest.to_owned(),
                successor: None,
            },
        );
        Some(Place {
            places: Arc::clone(self),
            number,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut held = self.places.held();
        let gone = held.remove(&self.number);
        // The earlier request goes on if this one couldn't take over its card. If this one
        // has a successor itself, that one takes over from the earlier request.
        for place in held.values_mut() {
            if place.successor == Some(self.number) {
                place.successor = gone.as_ref().and_then(|gone| gone.successor);
            }
        }
    }
}

/// The cards of waiting requests, in the store and in Approvals.
pub(super) struct WaitingCards {
    approvals: Arc<dyn ModuleService>,
    store: Arc<FedStore>,
    link: Arc<dyn ServiceLink>,
    places: Arc<Places>,
    state: Mutex<WaitingState>,
    /// Held while a row and its card change together, so that no request goes
    /// on with a card that is just being withdrawn or replaced.
    changing: tokio::sync::Mutex<()>,
    /// Approvals couldn't be asked to withdraw a card, or a request got an error and can
    /// have left one.
    withdrawal_left: Notify,
}

/// One waiting request's place in [`WaitingState`].
struct Turn {
    cards: Arc<WaitingCards>,
    plan_digest: String,
    number: u64,
    replaced: CancellationToken,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut state = self.cards.state();
        if state
            .open
            .get(&self.plan_digest)
            .is_some_and(|open| open.number == self.number)
        {
            state.open.remove(&self.plan_digest);
        }
    }
}

/// What `consent.get` said about a row whose card was never confirmed.
struct FoundCard {
    elicitation_id: String,
    pending: bool,
}

impl WaitingCards {
    fn state(&self) -> MutexGuard<'_, WaitingState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Record that the daemon asks for this plan now.
    fn ask(self: &Arc<Self>, plan_digest: &Digest) -> Turn {
        let plan_digest = plan_digest.as_str().to_owned();
        let mut state = self.state();
        state.last_number += 1;
        let number = state.last_number;
        state.asked.insert(plan_digest.clone(), number);
        state.asked_since_sweep.insert(plan_digest.clone());
        state.failed.remove(&plan_digest);
        drop(state);
        Turn {
            cards: Arc::clone(self),
            plan_digest,
            number,
            replaced: CancellationToken::new(),
        }
    }

    /// The daemon gets an error for this turn's request, so it doesn't count on a card
    /// any more. Without a new request, the sweep withdraws it after [`EARLY_KEPT`].
    fn failed(&self, turn: &Turn) {
        let plan_digest = &turn.plan_digest;
        let mut state = self.state();
        if state.asked.get(plan_digest) != Some(&turn.number) {
            // A newer request for the plan decides about the card.
            return;
        }
        let earlier = state.open.get(plan_digest).map(|open| open.number);
        if let Some(earlier) = earlier.filter(|number| *number != turn.number) {
            // An earlier request still waits on this card, and its CANCEL has to
            // find itself here.
            state.asked.insert(plan_digest.clone(), earlier);
            return;
        }
        state.asked.remove(plan_digest);
        state.failed.insert(plan_digest.clone(), Instant::now());
        drop(state);
        self.withdrawal_left.notify_one();
    }

    /// Run one store operation off the async workers. A failure is logged here.
    async fn with_store<T: Send + 'static>(
        &self,
        work: impl FnOnce(&FedStore) -> Result<T, StoreError> + Send + 'static,
    ) -> Option<T> {
        let store = Arc::clone(&self.store);
        crate::blocking::run_blocking("waiting settings card", move || work(&store))
            .await
            .ok()?
            .inspect_err(|error| {
                tracing::warn!(target: "consent", %error,
                    "could not read or write the record of a waiting settings card");
            })
            .ok()
    }

    async fn save(&self, card: &WaitingCard) -> bool {
        let card = card.clone();
        self.with_store(move |store| store.waiting_card_save(&card))
            .await
            .is_some()
    }

    async fn delete(&self, card: &WaitingCard) -> bool {
        let card = card.clone();
        self.with_store(move |store| store.waiting_card_delete(&card))
            .await
            .is_some()
    }

    /// Look for a card whose filing was never confirmed. Another plan's card can
    /// be under the same key, so the private value of the filing decides.
    async fn find(&self, card: &WaitingCard) -> Result<Option<FoundCard>, ServiceError> {
        let found = self
            .approvals
            .call(
                "consent.get",
                json!({"dedup_key": card.dedup_key}),
                CALL_TIMEOUT,
            )
            .await;
        let record = match found {
            Ok(record) => record,
            Err(error) if is_unknown_card(&error) => return Ok(None),
            Err(error) => {
                tracing::warn!(target: "consent",
                    code = error.code.as_deref().unwrap_or("none"),
                    "could not look for a settings card that Approvals never confirmed");
                return Err(error);
            }
        };
        if record["binding"]["correlation"].as_str() != Some(&card.correlation) {
            return Ok(None);
        }
        Ok(record["elicitation_id"].as_str().map(|id| FoundCard {
            elicitation_id: id.to_owned(),
            pending: record["state"] == "pending",
        }))
    }

    /// Withdraw a card that nobody waits for and delete its row. `false` means
    /// that this has to be tried again. A row whose card can't be found with this
    /// Approvals stays: a later request for the plan still finds it.
    async fn let_go(&self, card: &WaitingCard) -> bool {
        let mut open_card = card
            .elicitation_id
            .clone()
            .filter(|_| card.settled_ms.is_none());
        if card.elicitation_id.is_none() {
            let Some(support) = self.approvals.config_plan_support().await else {
                return false;
            };
            if !support.get_by_key {
                return true;
            }
            match self.find(card).await {
                Ok(found) => {
                    open_card = found
                        .filter(|found| found.pending)
                        .map(|found| found.elicitation_id);
                }
                Err(_) => return false,
            }
        }
        if let Some(elicitation_id) = open_card {
            let withdrawn = self
                .approvals
                .call(
                    "consent.withdraw",
                    json!({"elicitation_id": elicitation_id}),
                    CALL_TIMEOUT,
                )
                .await;
            if let Err(error) = withdrawn {
                if !is_unknown_card(&error) {
                    tracing::warn!(target: "consent",
                        code = error.code.as_deref().unwrap_or("none"),
                        "could not withdraw a waiting approval card; trying again later");
                    return false;
                }
            }
        }
        self.delete(card).await
    }

    /// The card for this turn's plan is open: it takes the place of an earlier
    /// request for the same plan, and of the request that it replaces.
    async fn stands(&self, turn: &Turn, card: &WaitingCard, replaces: Option<Replaced>) {
        {
            let mut state = self.state();
            let open = OpenRequest {
                number: turn.number,
                replaced: turn.replaced.clone(),
            };
            let mut ended = vec![state.open.insert(turn.plan_digest.clone(), open)];
            // A later request for the plan can have failed while this one was filing.
            state
                .asked
                .entry(turn.plan_digest.clone())
                .or_insert(turn.number);
            state.failed.remove(&turn.plan_digest);
            if let Some(replaces) = &replaces {
                state.asked.remove(&replaces.plan_digest);
                ended.push(state.open.remove(&replaces.plan_digest));
            }
            for open in ended.into_iter().flatten() {
                // This turn files a second card when Approvals has lost the first.
                if open.number != turn.number {
                    open.replaced.cancel();
                }
            }
        }
        let Some(old) = replaces.and_then(|replaces| replaces.card) else {
            return;
        };
        let gone = if old.dedup_key == card.dedup_key {
            // Approvals withdrew the old card when it filed the new one.
            self.delete(&old).await
        } else {
            self.let_go(&old).await
        };
        if !gone {
            self.withdrawal_left.notify_one();
        }
    }

    /// Accept a person's answer, unless the request ended meanwhile. The row stays:
    /// the answer can still get lost on its way to the daemon.
    async fn settle(
        &self,
        turn: &Turn,
        card: &WaitingCard,
        cancel: &CancellationToken,
        now_ms: u64,
    ) -> bool {
        let _changing = self.changing.lock().await;
        if cancel.is_cancelled() || turn.replaced.is_cancelled() {
            return false;
        }
        self.state().settled.insert(turn.plan_digest.clone());
        let mut settled = card.clone();
        settled.settled_ms = Some(now_ms);
        // Without this mark, the next process waits on the card and gets the
        // same answer.
        self.save(&settled).await;
        self.forget_answers_but(Some(&card.plan_digest)).await;
        true
    }

    /// A person has just answered another card, so an earlier answer whose change was
    /// never made doesn't count any more.
    pub(super) async fn forget_earlier_answers(&self) {
        let _changing = self.changing.lock().await;
        self.forget_answers_but(None).await;
    }

    async fn forget_answers_but(&self, latest: Option<&str>) {
        let latest = latest.map(str::to_owned);
        self.with_store(move |store| {
            for card in store.waiting_cards()? {
                if card.settled_ms.is_some() && Some(&card.plan_digest) != latest.as_ref() {
                    store.waiting_card_delete(&card)?;
                }
            }
            Ok(())
        })
        .await;
    }

    /// The cancellation of this turn's request fired. Find out why, off the
    /// request's own task: the SDK aborts that one soon after a disconnect.
    fn spawn_after_cancel(&self, turn: &Turn) {
        let cards = Arc::clone(&turn.cards);
        let (plan_digest, number) = (turn.plan_digest.clone(), turn.number);
        tokio::spawn(async move {
            if !cards.link.sent_cancel().await {
                tracing::info!(target: "consent",
                    "the core service went away; a settings card stays open for its next request");
                return;
            }
            let _changing = cards.changing.lock().await;
            {
                let mut state = cards.state();
                if state.asked.get(&plan_digest) != Some(&number) {
                    // A newer request for the plan went on with the card.
                    return;
                }
                state.asked.remove(&plan_digest);
            }
            let row = cards
                .with_store(move |store| store.waiting_card(&plan_digest))
                .await;
            let gone = match row {
                Some(Some(card)) => cards.let_go(&card).await,
                Some(None) => true,
                None => false,
            };
            if !gone {
                cards.withdrawal_left.notify_one();
            }
        });
    }

    /// Let go of every row that no request has asked for. `false` means that some
    /// of it has to be looked at again.
    async fn sweep(&self, early: &EarlyRequests) -> bool {
        // A plan that was asked for again is in `asked` as long as the daemon wants
        // its card, so what came during the start says nothing about it any more.
        let asked_again = std::mem::take(&mut self.state().asked_since_sweep);
        early
            .digests()
            .retain(|digest, noted| !asked_again.contains(digest) && noted.elapsed() < EARLY_KEPT);
        self.state()
            .failed
            .retain(|_, noted| noted.elapsed() < EARLY_KEPT);
        let Some(rows) = self.with_store(FedStore::waiting_cards).await else {
            return false;
        };
        let mut done = true;
        for row in rows {
            let _changing = self.changing.lock().await;
            let failed_lately = {
                let state = self.state();
                if state.asked.contains_key(&row.plan_digest)
                    || state.open.contains_key(&row.plan_digest)
                {
                    continue;
                }
                state.failed.contains_key(&row.plan_digest)
            };
            let can_come_again = failed_lately || early.digests().contains_key(&row.plan_digest);
            done &= !can_come_again && self.let_go(&row).await;
        }
        done
    }
}

/// The plan that a request replaces, with its row if there is one.
struct Replaced {
    plan_digest: String,
    card: Option<WaitingCard>,
}

/// The open card of a waiting request.
struct OpenedCard {
    card: WaitingCard,
    /// It was filed earlier.
    found: bool,
    decline_only: bool,
}

/// Approvals has no such card, or keeps it no longer.
fn is_unknown_card(error: &ServiceError) -> bool {
    error.ends_card() || error.code.as_deref() == Some(NOT_OWNER_CODE)
}

fn new_id() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

impl ConsentHandler {
    /// Serve requests that wait as well. `link` tells the daemon's CANCEL from a
    /// lost connection.
    pub fn with_waiting(mut self, store: Arc<FedStore>, link: Arc<dyn ServiceLink>) -> Self {
        self.waiting = Some(Arc::new(WaitingCards {
            approvals: Arc::clone(&self.cingulate),
            store,
            link,
            places: Arc::default(),
            state: Mutex::default(),
            changing: tokio::sync::Mutex::default(),
            withdrawal_left: Notify::new(),
        }));
        self
    }

    /// Withdraw the cards of an earlier process that the daemon doesn't ask for
    /// within two minutes, and later those whose withdrawal failed or whose request got
    /// an error and never came again. It runs until it's dropped.
    pub async fn withdraw_unclaimed_cards(&self, early: &EarlyRequests) {
        let Some(cards) = &self.waiting else {
            return;
        };
        let oldest = (self.clock)().saturating_sub(UNCONFIRMED_KEPT_MS);
        cards
            .with_store(move |store| store.waiting_cards_delete_unconfirmed(oldest))
            .await;
        loop {
            tokio::time::sleep(UNCLAIMED_AFTER).await;
            if cards.sweep(early).await {
                cards.withdrawal_left.notified().await;
            }
        }
    }

    /// Serve one request that waits. After a cancellation the reply isn't read.
    pub(super) async fn handle_waiting(
        &self,
        request: ConsentRequest,
        extras: RequestExtras,
        cancel: CancellationToken,
    ) -> (ConsentReply, Option<VerifiedProof>) {
        if !request.is_consistent() || extras.replaces.as_ref() == Some(&request.plan_digest) {
            tracing::warn!(target: "consent",
                "refused a waiting settings approval request that contradicts itself");
            return (
                ConsentReply::Error {
                    code: INVALID_REQUEST,
                    message: "the request contradicts itself".to_string(),
                },
                None,
            );
        }
        let Some(cards) = &self.waiting else {
            return (
                ConsentReply::unavailable("waiting settings approvals are not set up"),
                None,
            );
        };
        let turn = cards.ask(&request.plan_digest);
        let replaces = extras.replaces.as_ref().map(Digest::as_str);
        let Some(_place) = cards.places.take(turn.number, &turn.plan_digest, replaces) else {
            tracing::warn!(target: "consent",
                "too many waiting settings approval requests; this one cannot be raised");
            // An earlier process can have filed a card for this plan.
            cards.failed(&turn);
            return (
                ConsentReply::unavailable("too many waiting settings approval requests"),
                None,
            );
        };
        let reply = self
            .wait_for_person(cards, &turn, &request, &extras, &cancel)
            .await;
        if cancel.is_cancelled() {
            cards.spawn_after_cancel(&turn);
        } else if matches!(reply.0, ConsentReply::Error { .. }) {
            cards.failed(&turn);
        }
        reply
    }

    async fn wait_for_person(
        &self,
        cards: &WaitingCards,
        turn: &Turn,
        request: &ConsentRequest,
        extras: &RequestExtras,
        cancel: &CancellationToken,
    ) -> (ConsentReply, Option<VerifiedProof>) {
        let mut card_unknown = false;
        loop {
            let OpenedCard {
                card,
                found,
                decline_only,
            } = match self
                .open_card(cards, turn, request, extras, card_unknown)
                .await
            {
                Ok(opened) => opened,
                Err(reply) => return (*reply, None),
            };
            let binding = CardBinding {
                decline_only,
                elicitation_id: card.elicitation_id.clone().unwrap_or_default(),
                round: 0,
                plan_digest: card.plan_digest.clone(),
                base_revision: request.base_revision.to_string(),
                filed_at_ms: card.filed_ms,
                // Set anew whenever an answer is checked.
                expires_at_ms: card.filed_ms,
            };
            let settled = tokio::select! {
                biased;
                () = cancel.cancelled() => Some(Settled::Cancelled),
                () = turn.replaced.cancelled() => None,
                settled = self.follow_card(&binding.elicitation_id, &binding, None) => Some(settled),
            };
            let Some(settled) = settled else {
                tracing::info!(target: "consent",
                    "a newer request took the place of a waiting settings approval");
                return (ConsentReply::expired(request), None);
            };
            let (decision, proof) = match settled {
                Settled::Approved(proof) => (ConsentDecision::Approved, Some(proof)),
                Settled::Declined => (ConsentDecision::Declined, None),
                Settled::Unknown if found => {
                    tracing::info!(target: "consent",
                        "Approvals no longer has a waiting settings card; filing a new one");
                    card_unknown = true;
                    continue;
                }
                Settled::Unknown | Settled::Over | Settled::Expired => {
                    let _changing = cards.changing.lock().await;
                    cards.delete(&card).await;
                    tracing::info!(target: "consent",
                        "a waiting settings card ended without an answer");
                    return (ConsentReply::expired(request), None);
                }
                Settled::Cancelled => return (ConsentReply::expired(request), None),
            };
            if !cards.settle(turn, &card, cancel, (self.clock)()).await {
                return (ConsentReply::expired(request), None);
            }
            tracing::info!(target: "consent", decision = decision.as_str(),
                "a person answered a waiting settings change");
            return (
                ConsentReply::Response(ConsentResponse::new(request, decision)),
                proof,
            );
        }
    }

    /// Make sure that the plan has an open card. `card_unknown` means that Approvals has just said that it
    /// doesn't know the card of the plan's row.
    async fn open_card(
        &self,
        cards: &WaitingCards,
        turn: &Turn,
        request: &ConsentRequest,
        extras: &RequestExtras,
        card_unknown: bool,
    ) -> Result<OpenedCard, Box<ConsentReply>> {
        let _changing = cards.changing.lock().await;
        let plan_digest = turn.plan_digest.clone();
        let replaces: Option<String> = extras.replaces.clone().map(String::from);
        let rows = cards
            .with_store(move |store| {
                let replaced = match replaces {
                    Some(plan_digest) => Some(Replaced {
                        card: store.waiting_card(&plan_digest)?,
                        plan_digest,
                    }),
                    None => None,
                };
                Ok((store.waiting_card(&plan_digest)?, replaced))
            })
            .await;
        let Some((row, replaced)) = rows else {
            return Err(Box::new(ConsentReply::unavailable(
                "the record of waiting settings approvals could not be read",
            )));
        };
        let dedup_key = replaced
            .as_ref()
            .and_then(|replaced| replaced.card.as_ref())
            .or(row.as_ref())
            .map(|card| card.dedup_key.clone());
        let now_ms = (self.clock)();
        // A clock that was set back makes the age unknown.
        let too_old = |settled_ms: u64| {
            now_ms
                .checked_sub(settled_ms)
                .is_none_or(|age| age > ANSWER_KEPT_MS)
        };
        // The service rejected the previous proof. A restart must not turn its
        // deliberate retry into recovery of the very answer it rejected.
        let ask_anew = extras.fresh_answer
            || card_unknown
            || cards.state().settled.contains(&turn.plan_digest)
            || row
                .as_ref()
                .and_then(|card| card.settled_ms)
                .is_some_and(too_old);
        // What was filed earlier isn't kept. This is the least that such a card can't
        // explain; the record of an answer has the rest.
        let earlier = |card| OpenedCard {
            card,
            found: true,
            decline_only: build_filing(request, "", None, true)
                .map_or(true, |filing| is_decline_only(&filing)),
        };
        let mut known = row.filter(|_| !ask_anew);
        if let Some(card) = known.take_if(|card| card.elicitation_id.is_some()) {
            cards.stands(turn, &card, replaced).await;
            return Ok(earlier(card));
        }
        let Some(support) = self.cingulate.config_plan_support().await else {
            return Err(Box::new(ConsentReply::unavailable(
                "couldn't check what Approvals supports",
            )));
        };
        if let Some(card) = known.as_mut().filter(|_| support.get_by_key) {
            let Ok(found) = cards.find(card).await else {
                return Err(Box::new(ConsentReply::unavailable(
                    "Approvals could not say whether the card is already there",
                )));
            };
            if let Some(found) = found {
                card.elicitation_id = Some(found.elicitation_id);
                cards.save(card).await;
                let card = card.clone();
                cards.stands(turn, &card, replaced).await;
                return Ok(earlier(card));
            }
        }
        let directory = Arc::clone(&self.directory);
        let keys = crate::blocking::run_blocking("consent key check", move || {
            directory.any_current_key(support.local_answers)
        })
        .await;
        let Ok(Ok(any_key)) = keys else {
            return Err(Box::new(super::approval_keys_unreadable()));
        };
        if !any_key {
            tracing::info!(target: "consent",
                "no available approval surface has an eligible key; the waiting request cannot be raised");
            return Err(Box::new(ConsentReply::unavailable(
                "no available approval surface has an eligible key",
            )));
        }
        if !support.no_expiry {
            tracing::info!(target: "consent",
                "Approvals can't be reached or takes no settings card without a deadline");
            return Err(Box::new(ConsentReply::unavailable(
                "Approvals takes no settings card without a deadline",
            )));
        }
        let repeated = known.is_some();
        let mut card = known.unwrap_or_else(|| WaitingCard {
            plan_digest: turn.plan_digest.clone(),
            correlation: new_id(),
            dedup_key: dedup_key
                .filter(|_| !extras.fresh_answer)
                .unwrap_or_else(new_id),
            filed_ms: (self.clock)(),
            elicitation_id: None,
            settled_ms: None,
        });
        let mut params =
            build_filing(request, &card.correlation, None, support.files).map_err(|()| {
                tracing::warn!(target: "consent",
                    "the plan of a waiting settings approval doesn't fit on the card");
                ConsentReply::Error {
                    code: error_codes::APPROVAL_PLAN_TOO_LARGE,
                    message: "the plan exceeds or does not fit the approval card".to_string(),
                }
            })?;
        params["dedup_key"] = json!(card.dedup_key);
        extras.add_display(&mut params, request, support);
        if !repeated {
            if !cards.save(&card).await {
                return Err(Box::new(ConsentReply::unavailable(
                    "the waiting settings approval could not be recorded",
                )));
            }
            // A new card asks the person again.
            cards.state().settled.remove(&turn.plan_digest);
        }
        let mut filed = self.file_card(&params).await;
        if matches!(filed, Err(FilingFailure::Unconfirmed)) {
            filed = self.file_card(&params).await;
        }
        // The row stays after a failure: the card may be there all the same. The next
        // request for the plan repeats the same filing, and without one the sweep
        // finds the card through its row and withdraws it.
        let filed =
            filed.map_err(|_| ConsentReply::unavailable("the approval card could not be filed"))?;
        card.elicitation_id = Some(filed.elicitation_id);
        cards.save(&card).await;
        cards.stands(turn, &card, replaced).await;
        Ok(OpenedCard {
            card,
            found: false,
            decline_only: is_decline_only(&params),
        })
    }
}

#[cfg(test)]
#[path = "config_consent_waiting_tests.rs"]
mod tests;

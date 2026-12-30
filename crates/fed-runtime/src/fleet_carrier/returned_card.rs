//! The question for a person whose returned computer has not heard from the others.

use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};

use cortexkit_causes::{Text, Value as Word};
use cortexkit_fleet_records::{result::State, Cancel, Computers, Record};
use serde_json::{json, Value};
use subc_client_rs::{HandlerOutcome, ModuleHandle, OperatorConfirmError, RequestCtx};
use subc_protocol::Principal;
use tokio::time::Instant;

use super::{
    catch_up::{Footing, TELL_PEOPLE_AFTER_MS},
    protocol::decode_record,
    FleetCarrier, FleetLease,
};
use crate::{
    blocking::run_blocking,
    config_consent::{ModuleService, ServiceError},
    store::{AccountMoveResult, ReturnDecision},
    trust_confirmation::Question,
};

pub(super) const WAITS_WITH_CARD: &str = "This computer hasn't heard from your other computers. There's a question in Alfonso about using the permissions for all your computers again. You can also run ck callosum use-shared-permissions.";
pub const COMMAND_WARNING: &str = "What you took away on another computer meanwhile is allowed on this computer again until that computer is on.";
/// What "Verify it's you" asks before the command. The service shows at most 200 characters.
const COMMAND_QUESTION: &str = "Use the permissions for all your computers here again? What you took away on another computer meanwhile would be allowed here again until that computer is on.";

pub(crate) fn command_question() -> Question {
    Question::new("use_shared_permissions_before_sync", COMMAND_QUESTION, [])
}

pub(crate) fn account_move_question() -> Question {
    Question::new(
        "keep_work_in_new_account",
        "This computer was in another CortexKit account. Keep its chats, projects, saved keys and permissions, and go on here?",
        [],
    )
}
const STARTUP_WAIT: Duration = Duration::from_secs(120);
/// How often to look while this computer waits for the others or a card may be open.
const POLL: Duration = Duration::from_secs(5);
/// The same on every other computer. A return comes with a signal, except when a command
/// wrote it into the store.
const POLL_IDLE: Duration = Duration::from_secs(60);
const CALL_TIMEOUT: Duration = Duration::from_secs(5);

type CutGrants = (u64, Vec<Vec<u8>>);

#[derive(Default)]
pub(super) struct ReturnedCard {
    service: Option<Arc<dyn ModuleService>>,
    open: Mutex<Option<String>>,
    pub(super) cut_grants: Mutex<Option<CutGrants>>,
    pub(super) changed: tokio::sync::Notify,
}

impl ReturnedCard {
    pub(super) fn new(service: Arc<dyn ModuleService>) -> Self {
        Self {
            service: Some(service),
            ..Self::default()
        }
    }

    pub(super) fn is_open(&self, nonce: &str) -> bool {
        self.open
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_deref()
            == Some(nonce)
    }

    fn show_open(&self, nonce: Option<&str>) {
        *self.open.lock().unwrap_or_else(|p| p.into_inner()) = nonce.map(str::to_owned);
    }
}

#[derive(Default)]
struct ContinuousWait(Option<(String, Instant)>);

impl ContinuousWait {
    fn update(&mut self, nonce: Option<&str>, now: Instant) -> Duration {
        let Some(nonce) = nonce else {
            self.0 = None;
            return STARTUP_WAIT;
        };
        if self.0.as_ref().is_none_or(|(last, _)| last != nonce) {
            self.0 = Some((nonce.into(), now));
        }
        now - self.0.as_ref().expect("the current wait was started").1
    }
}

fn may_file(waited: Duration, since_ms: u64, now: u64) -> bool {
    waited >= STARTUP_WAIT && now.saturating_sub(since_ms) >= TELL_PEOPLE_AFTER_MS
}

pub(super) fn waiting(footing: &Footing) -> Option<&str> {
    (!footing.standing.outside
        && !footing.use_anyway()
        && footing.answers.is_none()
        && !footing
            .standing
            .other_computers
            .as_ref()
            .is_some_and(Vec::is_empty))
    .then(|| footing.nonce())
    .flatten()
}

fn not_found(error: &ServiceError) -> bool {
    error.code.as_deref() == Some("elicitation_not_found")
}

fn refused_as_invalid(error: &ServiceError) -> bool {
    error.code.as_deref() == Some("elicitation_invalid_request")
}

fn decision<'a>(card: &'a Value, computer: &str, nonce: &str) -> Option<ReturnDecision<'a>> {
    if card["state"] != "answered" || !bound_to(card, computer, nonce) {
        return None;
    }
    match card["answered_choice_id"].as_str()? {
        "use" if card["presence"] == "verified" => Some(ReturnDecision::Use {
            device: card["answered_device"].as_str().filter(|id| {
                id.len() == 32
                    && id
                        .bytes()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            }),
        }),
        "wait" => Some(ReturnDecision::Decline),
        _ => None,
    }
}

fn bound_to(card: &Value, computer: &str, nonce: &str) -> bool {
    card["binding"]
        .as_object()
        .is_some_and(|binding| binding.len() == 2)
        && card["binding"]["computer"] == computer
        && card["binding"]["request"] == nonce
}

fn said<const N: usize>(
    code: &str,
    english: impl Into<String>,
    values: [(&'static str, Word); N],
) -> Question {
    Question::new(code, english, values)
}

struct Return<'a> {
    computer: &'a str,
    since_ms: u64,
    /// The day and month of `since_ms` on this computer's clock.
    since: (u8, u8),
    others: &'a [String],
    nonce: &'a str,
}

/// `translated`: Approvals takes the phrases beside the English.
fn filing(returned: &Return<'_>, machine: &str, translated: bool) -> Option<Value> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    /// The names on the card. A count stands for the others.
    const NAMES: usize = 3;
    let (day, month) = returned.since;
    let month = MONTHS.get(usize::from(month.checked_sub(1)?))?;
    let clean = |name| {
        fed_core::pairing::display_safe(name)
            .trim()
            .chars()
            .take(64)
            .collect::<String>()
    };
    let computer = clean(returned.computer);
    let others: Vec<_> = returned
        .others
        .iter()
        .map(|name| clean(name))
        .filter(|name| !name.is_empty())
        .collect();
    let target = || ("target", Word::thing_named(machine, &computer));

    let title = said(
        "use_permissions_again",
        "Use the permissions for all your computers again?",
        [],
    );
    let prompt = said(
        "use_permissions_here",
        format!("Let Fonsos on {computer} use what you allowed for all your computers?"),
        [target()],
    );
    let mut facts = vec![(
        said("this_computer", "This computer", []),
        said(
            "back_in_account",
            format!("{computer}, back in your account since {day} {month}"),
            [target(), ("since", Word::time(returned.since_ms))],
        ),
    )];
    if !others.is_empty() {
        let shown = &others[..others.len().min(NAMES)];
        let names = fed_core::phrases::english_names(shown, others.len());
        facts.push((
            said("could_not_reach", "Couldn't reach", []),
            said(
                "unreached_computers",
                names,
                [("computers", Word::names(shown, others.len() as u64))],
            ),
        ));
    }
    facts.push((
        said("what_can_happen", "What can happen", []),
        said(
            "removed_allowed_again",
            format!("What you took away on another computer meanwhile would be allowed on {computer} again until that computer is on"),
            [target()],
        ),
    ));
    let yes = said("use_them_now", "Use them now", []);
    let yes_detail = said(
        "stop_asking",
        format!("Fonsos on {computer} no longer ask about what you allowed for all your computers"),
        [target()],
    );
    let no = said("wait_for_others", "Wait for the others", []);
    let no_detail = said(
        "ask_until_then",
        format!("Fonsos on {computer} ask you each time until then"),
        [target()],
    );
    let no_answer = said(
        "go_on_asking",
        format!("Fonsos on {computer} go on asking you each time until another of your computers is on."),
        [target()],
    );

    let mut card = json!({
        "kind": "consent",
        "title": title.english(),
        "prompt": prompt.english(),
        "facts": facts.iter().map(|(label, value)| json!({"label":label.english(), "value":value.english()})).collect::<Vec<_>>(),
        "options": [
            {"id":"use", "label":yes.english(), "effect":"grant", "detail":yes_detail.english()},
            {"id":"wait", "label":no.english(), "effect":"decline", "detail":no_detail.english()}
        ],
        "default": "wait", "on_expiry": "deny", "late_execution": "execute",
        "no_answer": no_answer.english(),
        "require_presence": true, "material_damage": true, "urgency": "normal",
        "scope": {"operation":"shared_permissions.use"},
        "target": {"kind":"computer", "label":computer},
        "dedup_key": returned.nonce,
        "binding": {"computer":machine, "request":returned.nonce}
    });
    let texts = [
        &title,
        &prompt,
        &yes,
        &yes_detail,
        &no,
        &no_detail,
        &no_answer,
    ];
    // A card has all its phrases or none.
    if translated
        && texts
            .into_iter()
            .chain(facts.iter().flat_map(|(label, value)| [label, value]))
            .all(|text| text.words().is_some())
    {
        card["words"] = json!({
            "title": title.words(),
            "prompt": prompt.words(),
            "facts": facts.iter().map(|(label, value)| json!({"label":label.words(), "value":value.words()})).collect::<Vec<_>>(),
            "options": {
                "use": {"label":yes.words(), "detail":yes_detail.words()},
                "wait": {"label":no.words(), "detail":no_detail.words()}
            },
            "no_answer": no_answer.words(),
            "target": {"label":Text::AsWritten}
        });
    }
    Some(card)
}

impl FleetCarrier {
    pub(super) async fn drive_returned_card(self: &Arc<Self>) {
        let Some(service) = &self.returned_card.service else {
            return;
        };
        let mut wait = ContinuousWait::default();
        let mut standing = self.store.management_signals.subscribe_shared_permissions();
        loop {
            standing.borrow_and_update();
            let again = match self.check_returned_card(service.as_ref(), &mut wait).await {
                Ok(again) => again,
                Err(_) => {
                    self.returned_card.show_open(None);
                    POLL
                }
            };
            tokio::select! {
                _ = standing.changed() => {},
                () = self.returned_card.changed.notified() => {},
                () = tokio::time::sleep(again) => {},
            }
        }
    }

    async fn check_returned_card(
        self: &Arc<Self>,
        service: &dyn ModuleService,
        wait: &mut ContinuousWait,
    ) -> Result<Duration, String> {
        let footing = self.current_footing().await;
        let open_for = footing.as_ref().ok().and_then(waiting);
        let waited = wait.update(open_for, Instant::now());
        let footing = footing?;
        let store = self.store.clone();
        let kept = run_blocking("read returned computer cards", move || {
            store.returned_computer_cards()
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?;
        if footing.nonce().is_none() && kept.is_empty() {
            self.returned_card.show_open(None);
            return Ok(POLL_IDLE);
        }
        let nonce = waiting(&footing).filter(|_| {
            footing
                .standing
                .catching_up
                .as_ref()
                .is_some_and(|state| state.asked.is_none())
        });
        let keep_for = footing
            .standing
            .catching_up
            .as_ref()
            .filter(|state| {
                !footing.standing.outside
                    && !state.use_anyway
                    && state.asked.is_none()
                    && !footing
                        .standing
                        .other_computers
                        .as_ref()
                        .is_some_and(Vec::is_empty)
            })
            .map(|state| state.nonce.as_str());
        for stale in kept.iter().filter(|key| keep_for != Some(key.as_str())) {
            self.withdraw_returned_card(service, stale).await;
        }
        let Some(nonce) = nonce else {
            self.returned_card.show_open(None);
            return Ok(POLL);
        };
        let Some(state) = footing.standing.catching_up.as_ref() else {
            return Ok(POLL);
        };
        let time_to_file = may_file(waited, state.since_ms, fed_core::time::now_ms());
        if !kept.contains(nonce) && (!time_to_file || !self.may_have_return_grant(&footing).await) {
            return Ok(POLL);
        }
        if !service.returned_computer_cards().await {
            return Ok(POLL);
        }
        match service
            .call("consent.get", json!({"dedup_key":nonce}), CALL_TIMEOUT)
            .await
        {
            Ok(card) => {
                let current = self.current_footing().await?;
                if waiting(&current) != Some(nonce) {
                    return Ok(POLL);
                }
                let pending = card["state"] == "pending" && bound_to(&card, &self.machine, nonce);
                self.returned_card.show_open(pending.then_some(nonce));
                let store = self.store.clone();
                let machine = self.machine.clone();
                let nonce = nonce.to_owned();
                run_blocking("record returned computer answer", move || {
                    match decision(&card, &machine, &nonce) {
                        Some(answer) => store.decide_return(&nonce, answer),
                        None => Ok(false),
                    }
                })
                .await
                .map_err(|error| error.to_string())?
                .map_err(|error| error.to_string())?;
            }
            Err(error) if not_found(&error) => {
                self.returned_card.show_open(None);
                if time_to_file
                    && (!kept.contains(nonce) || self.may_have_return_grant(&footing).await)
                {
                    self.file_returned_card(service, &footing, nonce, state.since_ms)
                        .await?;
                }
            }
            Err(_) => (),
        }
        Ok(POLL)
    }

    async fn file_returned_card(
        self: &Arc<Self>,
        service: &dyn ModuleService,
        footing: &Footing,
        nonce: &str,
        since_ms: u64,
    ) -> Result<(), String> {
        let others = if footing.standing.witnesses.is_empty() {
            footing.standing.other_computers.clone().unwrap_or_default()
        } else {
            footing.standing.witnesses.iter().copied().collect()
        };
        let store = self.store.clone();
        let key = nonce.to_owned();
        let details = run_blocking("prepare the returned computer card", move || {
            store.returned_computer_card_details(since_ms, &others)
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?;
        let name = details
            .own_name
            .filter(|name| !name.is_empty())
            .unwrap_or_else(crate::pairing_qr::computer_name);
        let Some(mut params) = filing(
            &Return {
                computer: &name,
                since_ms,
                since: details.returned_on,
                others: &details.others,
                nonce,
            },
            &self.machine,
            service.card_words().await,
        ) else {
            return Ok(());
        };
        if waiting(&self.current_footing().await?) != Some(nonce) {
            return Ok(());
        }
        let store = self.store.clone();
        let kept = run_blocking("remember the returned computer card", move || {
            store.remember_returned_computer_card(&key)
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?;
        if !kept {
            return Ok(());
        }
        let mut filed = service
            .call("consent.request", params.clone(), CALL_TIMEOUT)
            .await;
        // Phrases that Approvals refuses must not cost the person the question.
        if filed.as_ref().is_err_and(refused_as_invalid)
            && params
                .as_object_mut()
                .is_some_and(|card| card.remove("words").is_some())
        {
            filed = service.call("consent.request", params, CALL_TIMEOUT).await;
        }
        if filed.is_ok_and(|value| {
            value["elicitation_id"]
                .as_str()
                .is_some_and(|id| !id.is_empty())
        }) {
            self.returned_card.show_open(Some(nonce));
        }
        Ok(())
    }

    async fn withdraw_returned_card(&self, service: &dyn ModuleService, nonce: &str) {
        let get = service
            .call("consent.get", json!({"dedup_key":nonce}), CALL_TIMEOUT)
            .await;
        let gone = match get {
            Ok(card) if card["state"] == "pending" && bound_to(&card, &self.machine, nonce) => {
                let Some(id) = card["elicitation_id"].as_str() else {
                    return;
                };
                match service
                    .call(
                        "consent.withdraw",
                        json!({"elicitation_id":id}),
                        CALL_TIMEOUT,
                    )
                    .await
                {
                    Ok(card) => settled(&card),
                    Err(error) => not_found(&error),
                }
            }
            Ok(card) => settled(&card),
            Err(error) => not_found(&error),
        };
        if gone {
            let store = self.store.clone();
            let key = nonce.to_owned();
            let _ = run_blocking("forget the returned computer card", move || {
                store.forget_returned_computer_card(&key)
            })
            .await;
        }
    }

    async fn use_shared_permissions(self: &Arc<Self>, nonce: String) -> Result<bool, String> {
        if waiting(&self.current_footing().await?) != Some(nonce.as_str()) {
            return Ok(false);
        }
        let store = self.store.clone();
        run_blocking(
            "use shared permissions without the other computers",
            move || store.decide_return(&nonce, ReturnDecision::UseFromCommand),
        )
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())
    }

    async fn may_have_return_grant(self: &Arc<Self>, footing: &Footing) -> bool {
        let Some(lease) = self.active() else {
            return false;
        };
        let live = if footing.link.is_some() {
            let Some(cut) = self.followed_cut() else {
                return false;
            };
            let seen = self
                .returned_card
                .cut_grants
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let Some((_, grants)) = seen.as_ref().filter(|(number, _)| *number == cut) else {
                return false;
            };
            Some(grants.clone())
        } else {
            None
        };
        let carrier = self.clone();
        run_blocking("look for paused shared permissions", move || {
            let possible = carrier.has_return_grant(&lease, live).unwrap_or(true);
            possible && carrier.is_current(&lease)
        })
        .await
        .unwrap_or(true)
    }

    fn has_return_grant(&self, lease: &FleetLease, live: Option<Vec<Vec<u8>>>) -> Option<bool> {
        let (seen, verdicts) = self.store.fleet_return_grants(&lease.id).ok()?;
        let mut grants = live.unwrap_or(seen);
        for (record, verdict) in verdicts {
            let Record::Result(verdict) = Record::decode(&verdict).ok()? else {
                return None;
            };
            if verdict.machine_id == self.machine
                && verdict.state == State::Applied
                && matches!(Record::decode(&record).ok()?, Record::Grant(_))
            {
                grants.push(record);
            }
        }
        if grants.is_empty() {
            return Some(false);
        }
        let mut removals = Vec::new();
        for (key, digest, verified) in self.store.fleet_removals(&lease.id).ok()? {
            if verified && key.starts_with("revoke.") {
                let bytes = self
                    .store
                    .fleet_removal_container(&lease.id, &key, &digest)
                    .ok()??;
                removals.push(decode_record(&bytes)?);
            }
        }
        may_have_grant(&lease.id, &self.machine, &grants, &removals)
    }
}

pub async fn handle_shared_permissions_use(
    carrier: Option<&Arc<FleetCarrier>>,
    caller: Option<&Principal>,
    value: &Value,
    allow_widening: bool,
    handle: Option<&ModuleHandle>,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    let route = ctx.route_handle();
    serve_use(
        carrier,
        caller,
        value,
        allow_widening,
        |question: Question| async move {
            let handle = handle.ok_or(OperatorConfirmError::OperationInvalid)?;
            handle
                .ask_operator(
                    question.operation(crate::SHARED_PERMISSIONS_USE_OPERATION),
                    &route,
                )
                .await
                .map(drop)
        },
        ctx.cancelled(),
    )
    .await
}

pub(super) async fn serve_use<F: Future<Output = Result<(), OperatorConfirmError>>>(
    carrier: Option<&Arc<FleetCarrier>>,
    caller: Option<&Principal>,
    value: &Value,
    allow_widening: bool,
    confirm: impl FnOnce(Question) -> F,
    cancelled: impl Future<Output = ()>,
) -> HandlerOutcome {
    let error = |code: &str, message: &str| HandlerOutcome::Error {
        code: code.into(),
        message: message.into(),
    };
    let reply =
        |changed| HandlerOutcome::Response(json!({"changed":changed}).to_string().into_bytes());
    if !matches!(caller, Some(Principal::Direct)) {
        return error(
            "fed_not_authorized",
            "using shared permissions without the other computers requires a direct caller",
        );
    }
    // `check` only says whether `use` would ask now.
    let is_true = |key: &str| value["params"].get(key) == Some(&Value::Bool(true));
    let check = is_true("check");
    let Some(params) = value["params"].as_object().filter(|params| {
        check != is_true("use")
            && params
                .keys()
                .all(|key| key == "account" || key == if check { "check" } else { "use" })
    }) else {
        return error(
            "fed_bad_request",
            "expected use: true or check: true, and optionally an account id",
        );
    };
    let will_ask =
        |asks| HandlerOutcome::Response(json!({"will_ask":asks}).to_string().into_bytes());
    let account = if let Some(value) = params.get("account") {
        let Some(account) = value.as_str().filter(|text| !text.trim().is_empty()) else {
            return error("fed_bad_request", "expected an account id");
        };
        Some(account.to_owned())
    } else {
        None
    };
    let unavailable = || {
        error(
            "fed_not_ready",
            "could not read whether this computer is waiting for the others",
        )
    };
    let Some(carrier) = carrier else {
        return unavailable();
    };
    let store = carrier.store.clone();
    let requested = account.clone();
    let Ok(Ok(move_asked)) = run_blocking("read shared permissions account", move || {
        store.account_move(requested.as_deref())
    })
    .await
    else {
        return unavailable();
    };
    let (question, return_nonce) = if move_asked.is_some() {
        (account_move_question(), None)
    } else {
        if account.is_some() {
            return if check { will_ask(false) } else { reply(false) };
        }
        let Ok(footing) = carrier.current_footing().await else {
            return unavailable();
        };
        let Some(nonce) = waiting(&footing).map(str::to_owned) else {
            return if check { will_ask(false) } else { reply(false) };
        };
        (command_question(), Some(nonce))
    };
    if check {
        return will_ask(true);
    }
    if !allow_widening {
        return crate::settings::app_only_refusal();
    }
    let answer = tokio::select! {
        biased;
        () = cancelled => Err(OperatorConfirmError::OperationInvalid),
        result = confirm(question) => result,
    };
    if let Err(refusal) = answer {
        return crate::trust_confirmation::refused(&refusal, crate::trust_confirmation::NO_CHANGE);
    }
    if let Some(asked) = move_asked {
        let store = carrier.store.clone();
        let runtime = carrier.runtime.clone();
        let result = run_blocking("confirm a move to another account", move || {
            match store.accept_account_move(&asked)? {
                AccountMoveResult::Stale => Ok::<_, cortexkit_store::StoreError>(None),
                AccountMoveResult::AllowedBeforeJoin => Ok(Some(Vec::new())),
                AccountMoveResult::Moved(former) => {
                    if let Some(runtime) = runtime {
                        runtime.publish_standing(&former.standing);
                    }
                    Ok(Some(former.names))
                }
            }
        })
        .await;
        return match result {
            Ok(Ok(Some(names))) => HandlerOutcome::Response(
                json!({"changed":true,"pair_again":names})
                    .to_string()
                    .into_bytes(),
            ),
            Ok(Ok(None)) => error(
                crate::trust_confirmation::STALE,
                "The sign-in changed. Try again.",
            ),
            _ => unavailable(),
        };
    }
    let Some(nonce) = return_nonce else {
        return reply(false);
    };
    match carrier.use_shared_permissions(nonce).await {
        Ok(changed) => reply(changed),
        Err(_) => unavailable(),
    }
}

fn settled(card: &Value) -> bool {
    matches!(
        card["state"].as_str(),
        Some("answered" | "withdrawn" | "expired")
    )
}

/// Only guards interpret their payloads: a deny, partial revoke or payload expiry may leave
/// nothing to bring back, but it does not prove that here. A whole-grant revoke does.
fn may_have_grant(
    fleet: &str,
    machine: &str,
    grants: &[Vec<u8>],
    removals: &[Record],
) -> Option<bool> {
    let names_this = |audience: &Computers| match audience {
        Computers::Fleet => true,
        Computers::Listed(ids) => ids.iter().any(|id| id == machine),
    };
    for candidate in grants {
        let Record::Grant(grant) = Record::decode(candidate).ok()? else {
            return None;
        };
        if grant.fleet_id != fleet || !names_this(&grant.computers) {
            continue;
        }
        let ended = removals.iter().any(|record| matches!(record, Record::Revoke(revoke)
            if revoke.fleet_id == fleet && revoke.issuer == grant.issuer && names_this(&revoke.computers)
                && revoke.cancels.iter().any(|cancel| matches!(cancel, Cancel::Grant { grant_id, row_key: None, action_id: None } if *grant_id == grant.id))));
        if !ended {
            return Some(true);
        }
    }
    Some(false)
}

#[cfg(test)]
#[path = "returned_card_tests.rs"]
mod tests;

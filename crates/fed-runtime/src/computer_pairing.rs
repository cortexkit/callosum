//! Computer pairing on callosum's local management surface, for the daemon's
//! direct caller only: `callosum.pairing_candidates_read` lists the account's
//! computers and where each stands on this computer's roster, and
//! `callosum.unpair` removes a peer from the profile and the roster. Both are
//! on the never-federate list, so a peer can't reach them even when a profile
//! names them.

use crate::{
    account_online::Report,
    cli::unpair::{unpair_in, UnpairError},
    cpair_runtime::{
        presence_unavailable_is_platform_absence, AnswerSlotError, CpairHub, CpairOpenError,
        OperatorAnswer, WatchState,
    },
    kept_yes::{Answered, AppRoute},
    store::{
        rdv_cli_pairing_candidates, CpairOpenRefusal, PairingCandidateState, PairingCandidates,
    },
    PAIRING_CANCEL_OPERATION, PAIRING_CANDIDATES_READ_OPERATION,
    PAIRING_COMPUTER_CONFIRM_OPERATION, PAIRING_COMPUTER_OPEN_OPERATION,
    PAIRING_COMPUTER_WATCH_OPERATION, UNPAIR_OPERATION,
};
use cortexkit_store::StoreError;
use fed_core::{causes, identity::PublicKey, pairing::display_safe};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::HashMap, future::Future, path::PathBuf, sync::Arc};
use subc_client_rs::{HandlerOutcome, OperatorConfirmError};
use subc_protocol::Principal;
use tokio::sync::Mutex;

/// The daemon's live profile and store, and this computer's own key.
pub struct LocalPairing {
    profile: PathBuf,
    store: PathBuf,
    own: PublicKey,
    /// Held for every profile edit made inside this process. The profile is
    /// a file outside the store, so two edits that overlap would lose one.
    profile_writes: Arc<Mutex<()>>,
    managed_store: Option<Arc<crate::store::FedStore>>,
}

impl LocalPairing {
    pub fn new(profile: PathBuf, store: PathBuf, own: PublicKey) -> Arc<Self> {
        Arc::new(Self {
            profile,
            store,
            own,
            profile_writes: Arc::new(Mutex::new(())),
            managed_store: None,
        })
    }

    pub fn from_store(
        store: PathBuf,
        managed_store: Arc<crate::store::FedStore>,
        own: PublicKey,
    ) -> Arc<Self> {
        Arc::new(Self {
            profile: PathBuf::new(),
            store,
            own,
            profile_writes: Arc::default(),
            managed_store: Some(managed_store),
        })
    }

    /// The lock every other in-process profile writer must share with
    /// unpair.
    pub fn profile_writes(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.profile_writes)
    }

    pub(crate) async fn run_profile_write<T, F>(
        self: &Arc<Self>,
        label: &'static str,
        work: F,
    ) -> Result<T, crate::blocking::BlockingTaskFailed>
    where
        T: Send + 'static,
        F: FnOnce(&Self) -> T + Send + 'static,
    {
        let pairing = Arc::clone(self);
        let guard = self.profile_writes().lock_owned().await;
        // The lock travels with the work, including any device-list refresh.
        // Dropping the waiting request does not stop the blocking worker.
        crate::blocking::run_blocking(label, move || {
            let _guard = guard;
            work(&pairing)
        })
        .await
    }

    pub(crate) fn refresh_after_unpair(&self) {
        if let Some(store) = &self.managed_store {
            if let Err(error) = store.refresh_unpaired_devices(fed_core::time::now_ms()) {
                tracing::warn!(target: "callosum", %error, "could not refresh the unpaired device list; maintenance will retry");
            }
            store.management_signals.notify_device_configuration();
        }
    }

    pub fn profile_path(&self) -> &std::path::Path {
        &self.profile
    }

    pub fn store_path(&self) -> &std::path::Path {
        &self.store
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnpairParams {
    fingerprint: String,
}

fn error(code: &str, message: &str) -> HandlerOutcome {
    if code == "fed_not_authorized" {
        return crate::cause_reply::refused(code, message, causes::not_from_this_program());
    }
    HandlerOutcome::Error {
        code: code.into(),
        message: message.into(),
    }
}

fn response(value: Value) -> HandlerOutcome {
    HandlerOutcome::Response(serde_json::to_vec(&value).expect("JSON response"))
}

/// A key fingerprint as fed-wire §4 writes it: 32 lowercase hex characters.
fn is_fingerprint(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Serve either operation. `pairing` is `None` until the daemon knows its
/// profile and store paths.
pub async fn handle_value(
    pairing: Option<&Arc<LocalPairing>>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    let method = value["method"].as_str().unwrap_or_default();
    // Only the daemon-stamped route identity is authority; request JSON
    // cannot turn a module into the operator's direct client.
    if !matches!(caller, Some(Principal::Direct)) {
        return error(
            "fed_not_authorized",
            &format!("{method} requires a direct caller"),
        );
    }
    match method {
        PAIRING_CANDIDATES_READ_OPERATION => candidates(pairing, value).await,
        UNPAIR_OPERATION => unpair_peer(pairing, value).await,
        _ => error(
            "fed_bad_request",
            &format!("unknown computer pairing method '{method}'"),
        ),
    }
}

pub(crate) async fn candidates(
    pairing: Option<&Arc<LocalPairing>>,
    value: &Value,
) -> HandlerOutcome {
    if !value["params"]
        .as_object()
        .is_some_and(|params| params.is_empty())
    {
        return error(
            "fed_bad_request",
            "callosum.pairing_candidates_read requires empty object params",
        );
    }
    let Some(pairing) = pairing.cloned() else {
        return error("fed_not_ready", "computer pairing is not ready yet");
    };
    let path = pairing.store.clone();
    let own = pairing.own;
    let managed_store = pairing.managed_store.clone();
    match crate::blocking::run_blocking("pairing candidates", move || {
        let candidates = rdv_cli_pairing_candidates(&path, own)?;
        let online = match managed_store {
            Some(store) => store
                .management_signals
                .account_online
                .of_account(store.qr_account_binding()?.as_deref()),
            None => HashMap::new(),
        };
        Ok::<_, StoreError>((candidates, online))
    })
    .await
    {
        Ok(Ok((candidates, online))) => {
            let automatic_shares = pairing
                .managed_store
                .as_ref()
                .map(|store| store.management_signals.automatic_shares())
                .unwrap_or_default();
            response(candidates_reply(&candidates, &online, &automatic_shares))
        }
        Ok(Err(failure)) => {
            tracing::warn!(target: "callosum", error = %failure,
                "could not read the pairing candidates from the store");
            error(
                "fed_target_unavailable",
                "could not read pairing candidates",
            )
        }
        Err(failure) => {
            tracing::warn!(target: "callosum", error = %failure,
                "the task that reads the pairing candidates failed");
            error(
                "fed_target_unavailable",
                "could not read pairing candidates",
            )
        }
    }
}

fn candidates_reply(
    candidates: &PairingCandidates,
    online: &HashMap<PublicKey, Report>,
    automatic_shares: &[crate::sharing::AutomaticShareDisplay],
) -> Value {
    json!({
        "registry": if candidates.registry_synced { "synced" } else { "waiting" },
        "devices": candidates.devices.iter().map(|device| {
            let mut row = json!({
                "fingerprint": device.public_key.fingerprint(),
                "name": display_safe(&device.name),
                "platform": device.platform,
                "state": device.state.as_str(),
            });
            if let Some(report) = online.get(&device.public_key) {
                row["online"] = json!(report.online);
                if let Some(last_seen_ms) = report.last_seen_ms.filter(|_| !report.online) {
                    row["last_seen_ms"] = json!(last_seen_ms);
                }
            }
            row
        }).collect::<Vec<_>>(),
        "automatic_shares": automatic_shares,
    })
}

async fn unpair_peer(pairing: Option<&Arc<LocalPairing>>, value: &Value) -> HandlerOutcome {
    let Ok(params) = serde_json::from_value::<UnpairParams>(value["params"].clone()) else {
        return error(
            "fed_bad_request",
            "callosum.unpair requires params {\"fingerprint\": <32 lowercase hex>}",
        );
    };
    if !is_fingerprint(&params.fingerprint) {
        return error(
            "fed_bad_request",
            "fingerprint must be 32 lowercase hex characters",
        );
    }
    let Some(pairing) = pairing.cloned() else {
        return error("fed_not_ready", "computer pairing is not ready yet");
    };
    let target = causes::target(&params.fingerprint, None);
    let outcome = pairing
        .run_profile_write("computer unpair", move |pairing| {
            let result = unpair_in(
                &pairing.store,
                pairing.managed_store.as_deref(),
                &params.fingerprint,
            );
            if result.is_ok() {
                pairing.refresh_after_unpair();
            }
            result
        })
        .await;
    match outcome {
        Ok(Ok(())) => response(json!({})),
        // A well-formed fingerprint that names nothing gets its own code, so
        // an app's forget screen can treat "already gone" as done instead of
        // as a malformed request. callosum.unpair is never federated, so this
        // `fed_` code only ever reaches a local caller.
        Ok(Err(UnpairError::UnknownPeer)) => crate::cause_reply::refused(
            "fed_not_paired",
            "no device with that fingerprint is paired or on the roster",
            causes::not_paired(target),
        ),
        Ok(Err(UnpairError::Storage(message))) => {
            tracing::warn!(target: "callosum", error = %message, "could not unpair a device");
            crate::cause_reply::refused(
                "fed_target_unavailable",
                &message,
                causes::internal_fault(),
            )
        }
        Err(failure) => {
            tracing::warn!(target: "callosum", error = %failure,
                "the task that unpairs a device failed");
            crate::cause_reply::refused(
                "fed_target_unavailable",
                "unpair stopped before it finished; read the devices and unpair again",
                causes::internal_fault(),
            )
        }
    }
}

/// The direct-caller check every computer pairing operation makes first.
/// Only the daemon-stamped route identity is authority.
pub fn authorize(caller: Option<&Principal>, method: &str) -> Result<(), HandlerOutcome> {
    if matches!(caller, Some(Principal::Direct)) {
        Ok(())
    } else {
        Err(error(
            "fed_not_authorized",
            &format!("{method} requires a direct caller"),
        ))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WindowParams {
    window_id: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmParams {
    window_id: i64,
    #[serde(rename = "match")]
    matched: bool,
    #[serde(default)]
    allow_remote_pairing: bool,
    #[serde(default)]
    allow_introductions: bool,
    #[serde(default, deserialize_with = "present")]
    take_place_of: Option<String>,
    #[serde(default, deserialize_with = "present")]
    app: Option<AppParams>,
}

/// How Alfonso names itself, so that the same question can cover it too.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppParams {
    device_key: fed_core::remote_pair_batch::Key,
    #[serde(default, deserialize_with = "present")]
    approval_key: Option<String>,
}

/// A member that may be missing but not `null`.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

fn params<T: serde::de::DeserializeOwned>(value: &Value, usage: &str) -> Result<T, HandlerOutcome> {
    serde_json::from_value(value["params"].clone()).map_err(|_| error("fed_bad_request", usage))
}

/// `callosum.pairing_computer_open {fingerprint}` → `{window_id,
/// expires_at_ms, app_may_allow_introductions}`. The fingerprint must name an `available` computer of
/// the account (`callosum.pairing_candidates_read`) that the profile doesn't
/// already name, unless a new pairing may replace that one: it ended when a
/// computer rejoined the account, or the computer is held back since this
/// store was restored. Opening ends any older computer pairing window.
pub async fn open(
    pairing: Option<&Arc<LocalPairing>>,
    hub: Option<&Arc<CpairHub>>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    if let Err(refusal) = authorize(caller, PAIRING_COMPUTER_OPEN_OPERATION) {
        return refusal;
    }
    let Ok(params) = serde_json::from_value::<UnpairParams>(value["params"].clone()) else {
        return error(
            "fed_bad_request",
            "callosum.pairing_computer_open requires params {\"fingerprint\": <32 lowercase hex>}",
        );
    };
    if !is_fingerprint(&params.fingerprint) {
        return error(
            "fed_bad_request",
            "fingerprint must be 32 lowercase hex characters",
        );
    }
    let (Some(pairing), Some(hub)) = (pairing.cloned(), hub.cloned()) else {
        return error("fed_not_ready", "computer pairing is not ready yet");
    };
    let fingerprint = params.fingerprint.clone();
    let lookup = Arc::clone(&pairing);
    let target = crate::blocking::run_blocking(
        "pairing validation",
        move || -> Result<Option<PublicKey>, String> {
            // Read only the selected computer: the whole picker list costs
            // roster and tombstone reads for every computer on the account.
            let Some(device) =
                crate::store::rdv_cli_pairing_candidate(&lookup.store, lookup.own, &fingerprint)
                    .map_err(|error| error.to_string())?
                    .filter(|device| device.state == PairingCandidateState::Available)
            else {
                return Ok(None);
            };
            let configured = crate::store::device_configuration_cli_read(&lookup.store)
                .map_err(|error| error.to_string())?
                .devices
                .iter()
                .any(|entry| entry.public_key == device.public_key);
            Ok((!configured || device.may_pair_again).then_some(device.public_key))
        },
    )
    .await;
    let target = match target {
        Ok(Ok(Some(target))) => target,
        Ok(Ok(None)) => return not_available(),
        Ok(Err(failure)) => {
            tracing::warn!(target: "callosum", error = %failure,
                "could not look up the computer to pair with");
            return error(
                "fed_target_unavailable",
                "could not read pairing candidates",
            );
        }
        Err(_) => {
            return error(
                "fed_target_unavailable",
                "could not read pairing candidates",
            )
        }
    };
    match crate::blocking::run_blocking("pairing window open", move || hub.open(target)).await {
        Ok(Ok(window)) => response(json!({
            "window_id": window.id,
            "expires_at_ms": window.expires_at_ms,
            // The confirmation may carry `app` and `allow_introductions` together.
            // A version without this member refuses that, so Alfonso has to know
            // before it sends its one confirmation.
            "app_may_allow_introductions": true,
        })),
        Ok(Err(CpairOpenError::Refused(CpairOpenRefusal::OwnKey))) => {
            error("fed_bad_request", "a computer cannot pair with itself")
        }
        Ok(Err(CpairOpenError::Refused(CpairOpenRefusal::NotEnrolled))) => {
            crate::cause_reply::refused(
                "fed_bad_request",
                crate::store::NOT_IN_ACCOUNT,
                causes::not_in_account(),
            )
        }
        Ok(Err(CpairOpenError::Refused(CpairOpenRefusal::NoDeviceList))) => {
            crate::cause_reply::refused(
                "fed_not_ready",
                crate::store::NO_DEVICE_LIST,
                causes::device_list_missing(),
            )
        }
        Ok(Err(CpairOpenError::Refused(CpairOpenRefusal::NotAvailable))) => not_available(),
        Ok(Err(CpairOpenError::NotReady)) => {
            error("fed_not_ready", "computer pairing is not ready yet")
        }
        Ok(Err(CpairOpenError::NoMachineId)) => error(
            "fed_not_ready",
            "this computer has no machine id yet; restart CortexKit and try again",
        ),
        Ok(Err(CpairOpenError::Store(failure))) => {
            tracing::warn!(target: "callosum", error = %failure,
                "could not open a computer pairing window");
            error(
                "fed_target_unavailable",
                "could not open a computer pairing window",
            )
        }
        Err(_) => error(
            "fed_target_unavailable",
            "could not open a computer pairing window",
        ),
    }
}

fn not_available() -> HandlerOutcome {
    crate::cause_reply::refused(
        "fed_bad_request",
        "that fingerprint isn't an available computer on this account",
        causes::device_not_pairable(),
    )
}

/// `callosum.pairing_computer_watch {window_id}`: the window's state now,
/// then each change, ending after a terminal state.
pub async fn watch<F, Fut>(
    hub: Option<&Arc<CpairHub>>,
    caller: Option<&Principal>,
    value: &Value,
    mut emit: F,
) -> HandlerOutcome
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = bool>,
{
    if let Err(refusal) = authorize(caller, PAIRING_COMPUTER_WATCH_OPERATION) {
        return refusal;
    }
    let params: WindowParams = match params(
        value,
        "callosum.pairing_computer_watch requires params {\"window_id\": <integer>}",
    ) {
        Ok(params) => params,
        Err(refusal) => return refusal,
    };
    let Some(hub) = hub.cloned() else {
        return error("fed_not_ready", "computer pairing is not ready yet");
    };
    let id = params.window_id;
    let receiver = {
        let hub = Arc::clone(&hub);
        crate::blocking::run_blocking("pairing window watch", move || hub.watch(id)).await
    };
    let mut receiver = match receiver {
        Ok(Ok(Some(receiver))) => receiver,
        Ok(Ok(None)) => return error("fed_pairing_not_found", "computer pairing window not found"),
        _ => {
            return error(
                "fed_target_unavailable",
                "could not watch the computer pairing window",
            )
        }
    };
    let mut session_changes = hub.session_changes();
    let mut last = None;
    loop {
        let state = receiver.borrow_and_update().for_watch();
        let notice = hub.watch_notice(id, &state).await;
        if last.as_ref() != Some(&notice) {
            if !emit(notice.clone()).await {
                return HandlerOutcome::Streamed;
            }
            if state.is_terminal() {
                return HandlerOutcome::Streamed;
            }
            last = Some(notice);
        }
        let changed = tokio::select! {
            change = receiver.changed() => change,
            () = async {
                if let Some(changes) = &mut session_changes {
                    if changes.changed().await.is_ok() {
                        // Collapse bursts before looking up who currently holds the claimed machine ID.
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        changes.borrow_and_update();
                        return;
                    }
                }
                std::future::pending().await
            }, if matches!(state, WatchState::Code { .. } | WatchState::PeerConfirmed { .. }) => Ok(()),
        };
        if changed.is_err() {
            // The live window went away without a terminal state on this
            // channel (it never does in practice): report what the store
            // says once, and end.
            let rewatch = Arc::clone(&hub);
            if let Ok(Ok(Some(receiver))) =
                crate::blocking::run_blocking("pairing window rewatch", move || rewatch.watch(id))
                    .await
            {
                let state = receiver.borrow().for_watch();
                let notice = hub.watch_notice(id, &state).await;
                if last.as_ref() != Some(&notice) {
                    emit(notice).await;
                }
            }
            return HandlerOutcome::Streamed;
        }
    }
}

/// What a yes allows besides the pairing. One question has room for only one of
/// these.
#[derive(Clone, Copy)]
enum AlsoAllows {
    Nothing,
    /// The other computer may add devices to this one.
    AddingDevices,
    /// The same, and introduce other computers to this one.
    AddingDevicesAndComputers,
    /// The other computer may introduce other computers, and nothing else.
    AddingComputers,
    /// Alfonso on this computer can use the other one.
    Alfonso {
        answers_confirmations: bool,
        /// The other computer may introduce other computers as well.
        adds_computers: bool,
    },
}

/// The question that the daemon asks before this computer pairs. A yes allows
/// exactly what it says, so it names everything that `allow_remote_pairing`
/// lets the other computer do. That includes confirming things here: the other
/// computer can vouch for the approval key of an app that it added, and this
/// computer doesn't ask again. It also names what Alfonso can do there. The
/// condition with the digits stands last, where a person reads it just before
/// answering.
///
/// The other computer is also introduced to this computer's `others`. The
/// question says how many they are if there's room for it beside everything
/// above and the whole name.
fn question(
    name: &str,
    fingerprint: &str,
    code: &str,
    also: AlsoAllows,
    others: usize,
    old: Option<&str>,
) -> crate::trust_confirmation::Question {
    let whole = question_text(name, fingerprint, code, also, others, old);
    if whole.english().chars().count() <= crate::trust_confirmation::MAX_PROMPT_CHARS {
        return whole;
    }
    let names = [name, old.unwrap_or_default()];
    crate::trust_confirmation::fit_prompt(&names[..if old.is_some() { 2 } else { 1 }], |names| {
        question_text(
            &names[0],
            fingerprint,
            code,
            also,
            0,
            names.get(1).map(String::as_str),
        )
    })
}

fn question_text(
    name: &str,
    fingerprint: &str,
    code: &str,
    also: AlsoAllows,
    mut others: usize,
    old: Option<&str>,
) -> crate::trust_confirmation::Question {
    use cortexkit_causes::Value as Word;
    let key = format!("{} {}", &fingerprint[..4], &fingerprint[4..8]);
    let with = match old {
        Some(old)
            if matches!(
                also,
                AlsoAllows::AddingDevices
                    | AlsoAllows::AddingDevicesAndComputers
                    | AlsoAllows::Alfonso { .. }
            ) =>
        {
            format!("with \"{name}\" (key {key}) instead of \"{old}\"?")
        }
        Some(old) => format!("with \"{name}\" (key {key}) and end the pairing with \"{old}\"?"),
        None => format!("with \"{name}\" (key {key})?"),
    };
    let phrase = match (old, also) {
        (None, _) => "pair_computer",
        (Some(_), AlsoAllows::AddingDevicesAndComputers) => {
            "pair_computer_replacing_and_add_devices_and_computers"
        }
        (
            Some(_),
            AlsoAllows::Alfonso {
                adds_computers: true,
                ..
            },
        ) => "pair_computer_replacing_with_alfonso_and_add_computers",
        (Some(_), _) => "pair_computer_replacing",
    };
    let compact = old.is_some()
        && matches!(
            also,
            AlsoAllows::AddingDevicesAndComputers
                | AlsoAllows::Alfonso {
                    adds_computers: true,
                    ..
                }
        );
    let names_other_computers = !compact || matches!(also, AlsoAllows::Alfonso { .. });
    if !names_other_computers {
        others = 0;
    }
    let comes_along = match others {
        0 => String::new(),
        1 => format!("\"{name}\" is then also paired with your other computer. "),
        others => format!("\"{name}\" is then also paired with your {others} other computers. "),
    };
    let digits = format!("{comes_along}Only if both computers show the code {code}.");
    let short_digits = format!("{comes_along}Only if both show {code}.");
    let (kind, english) = match also {
        AlsoAllows::Nothing => ("pair_only", format!("Pair this computer {with} {digits}")),
        AlsoAllows::AddingDevices => ("add_devices", format!("Pair this computer {with} It may then add your phones and Alfonso, to use sign-ins and keys and confirm things here. {short_digits}")),
        AlsoAllows::AddingDevicesAndComputers if compact => ("add_devices_and_computers", format!("Pair {with} It may add computers that share like it, and phones and Alfonso to use sign-ins and keys and confirm here. {short_digits}")),
        AlsoAllows::AddingDevicesAndComputers => ("add_devices_and_computers", format!("Pair {with} It may then add computers that share like it, and phones and Alfonso to use sign-ins and keys and confirm things here. {short_digits}")),
        AlsoAllows::AddingComputers => ("add_computers", format!("Pair this computer {with} It may then add other computers here. They share like one you pair by hand. {short_digits}")),
        AlsoAllows::Alfonso {
            answers_confirmations,
            adds_computers,
        } => {
            let and_answer = if answers_confirmations {
                " and answer its confirmations"
            } else {
                ""
            };
            if adds_computers && compact {
                ("alfonso_and_add_computers", format!("Pair {with} Alfonso can use it{and_answer}. It may add computers here sharing like it. {short_digits}"))
            } else if adds_computers {
                ("alfonso_and_add_computers", format!("Pair this computer and Alfonso {with} Alfonso can use it{and_answer}. \"{name}\" may add computers here sharing like it. {short_digits}"))
            } else {
                ("alfonso", format!("Pair this computer and Alfonso {with} Alfonso can then use it{and_answer}. {digits}"))
            }
        }
    };
    let mut values = vec![
        ("target", Word::name(name)),
        ("key", Word::name(key)),
        ("digits", Word::name(code)),
    ];
    if let Some(old) = old {
        values.push(("old", Word::name(old)));
    }
    if !compact {
        values.push(("access", Word::choice(kind)));
    }
    if names_other_computers {
        values.push((
            "introduces",
            Word::choice(if others == 0 { "none" } else { "some" }),
        ));
    }
    if others != 0 {
        values.push(("others", Word::count(others as u64)));
    }
    if let AlsoAllows::Alfonso {
        answers_confirmations,
        ..
    } = also
    {
        values.push((
            "answers",
            Word::choice(if answers_confirmations { "yes" } else { "no" }),
        ));
    }
    crate::trust_confirmation::Question::new(phrase, english, values)
}

fn no_answer_slot(refusal: AnswerSlotError) -> HandlerOutcome {
    match refusal {
        AnswerSlotError::NotFound => {
            error("fed_pairing_not_found", "computer pairing window not found")
        }
        AnswerSlotError::NotPending => error(
            "fed_pairing_not_pending",
            "the computer pairing window isn't waiting for an answer",
        ),
    }
}

#[cfg(test)]
pub(crate) fn question_samples(long: &str) -> Vec<crate::trust_confirmation::Question> {
    use AlsoAllows::*;
    [
        ("Studio", Nothing, 0),
        ("Studio", Nothing, 1),
        ("Studio", Nothing, 3),
        ("Studio", AddingDevices, 0),
        ("Studio", AddingDevicesAndComputers, 0),
        (long, AddingDevicesAndComputers, 3),
        ("Studio", AddingComputers, 1),
        (
            "Studio",
            Alfonso {
                answers_confirmations: false,
                adds_computers: false,
            },
            0,
        ),
        (
            "Studio",
            Alfonso {
                answers_confirmations: true,
                adds_computers: false,
            },
            0,
        ),
        (
            "Studio",
            Alfonso {
                answers_confirmations: false,
                adds_computers: true,
            },
            0,
        ),
        (
            long,
            Alfonso {
                answers_confirmations: true,
                adds_computers: true,
            },
            0,
        ),
    ]
    .into_iter()
    .flat_map(|(name, access, others)| {
        [
            question(name, "ab12cd34ef56", "012 345", access, others, None),
            question(long, "ab12cd34ef56", "012 345", access, others, Some(long)),
        ]
    })
    .collect()
}

/// What a request said about Alfonso, after [`check_alfonso`] accepted it.
struct Alfonso {
    key: PublicKey,
    approval_key: Option<Vec<u8>>,
    route: AppRoute,
}

/// Check the `app` of a confirmation. Nothing here answers the window, so
/// after a refusal the pairing can still be confirmed without `app`.
async fn check_alfonso(
    hub: &Arc<CpairHub>,
    params: &ConfirmParams,
    app: &AppParams,
    app_route: Option<AppRoute>,
) -> Result<Alfonso, HandlerOutcome> {
    if !params.matched {
        return Err(error(
            "fed_bad_request",
            "app can only be sent with \"match\": true",
        ));
    }
    let Some(route) = app_route.filter(AppRoute::live) else {
        return Err(error(
            "fed_not_authorized",
            "app is accepted only from the installed Alfonso",
        ));
    };
    if params.allow_remote_pairing {
        return Err(error(
            "fed_bad_request",
            "one question can't name everything in this request; leave out app or allow_remote_pairing",
        ));
    }
    hub.waiting_for_answer(params.window_id)
        .map_err(no_answer_slot)?;
    let Some(own) = hub.own_key() else {
        return Err(error("fed_not_ready", "computer pairing is not ready yet"));
    };
    let (key, approval_key) = crate::remote_pair_runtime::check_app(
        hub.store(),
        own,
        app.device_key,
        app.approval_key.as_deref(),
    )
    .await?;
    Ok(Alfonso {
        key,
        approval_key: approval_key.map(|key| key.as_bytes().to_vec()),
        route,
    })
}

/// `callosum.pairing_computer_confirm {window_id, match, allow_remote_pairing,
/// allow_introductions, take_place_of, app}` → `{}`. Valid only while the window shows its code. "They match" goes
/// through the daemon's operator confirmation (kind `enrollment`) before it
/// reaches the session; a refused, broken or timed-out confirmation fails the
/// attempt.
///
/// `app` lets the question name Alfonso too. A yes to it is kept for the two
/// steps that Alfonso takes next (see `kept_yes`). `app_route` is the calling
/// route if the daemon says that the installed Alfonso opened it.
pub async fn confirm<F, Fut>(
    hub: Option<&Arc<CpairHub>>,
    caller: Option<&Principal>,
    value: &Value,
    app_route: Option<AppRoute>,
    operator: F,
    cancelled: impl Future<Output = ()>,
) -> HandlerOutcome
where
    F: FnOnce(crate::trust_confirmation::Question) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
{
    if let Err(refusal) = authorize(caller, PAIRING_COMPUTER_CONFIRM_OPERATION) {
        return refusal;
    }
    let params: ConfirmParams = match params(
        value,
        "callosum.pairing_computer_confirm requires params {\"window_id\": <integer>, \"match\": <boolean>, \"allow_remote_pairing\": <optional boolean>, \"allow_introductions\": <optional boolean>, \"take_place_of\": <optional 32 lowercase hex>, \"app\": <optional {\"device_key\": <64 lowercase hex>, \"approval_key\": <optional base64>}>}",
    ) {
        Ok(params) => params,
        Err(refusal) => return refusal,
    };
    let Some(hub) = hub else {
        return error("fed_not_ready", "computer pairing is not ready yet");
    };
    let old = match params.take_place_of.as_deref() {
        Some(fingerprint) => {
            if !params.matched || !is_fingerprint(fingerprint) {
                return error(
                    "fed_bad_request",
                    "take_place_of must be a fingerprint and can only be sent with \"match\": true",
                );
            }
            if let Err(refusal) = hub.waiting_for_answer(params.window_id) {
                return no_answer_slot(refusal);
            }
            match hub.replacement(params.window_id, Some(fingerprint)).await {
                Ok(old) => old,
                Err(()) => return error(
                    "fed_pairing_not_pending",
                    "the earlier pairing cannot be replaced now; check the current pairing state",
                ),
            }
        }
        None => None,
    };
    let mut alfonso = None;
    let mut level = None;
    if let Some(app) = &params.app {
        alfonso = match check_alfonso(hub, &params, app, app_route).await {
            Ok(alfonso) => Some(alfonso),
            Err(refusal) => return refusal,
        };
        // Read before the window's answer is taken, so that the other computer
        // sees no attempt that hangs. Without it the pairing still names
        // Alfonso, but the yes isn't kept for the next steps.
        level = hub.store().kept_yeses.read_level().await;
        if alfonso
            .as_ref()
            .is_some_and(|alfonso| !alfonso.route.live())
        {
            return error("fed_not_authorized", "the calling route ended");
        }
    }
    let mut slot = match hub.take_answer_slot(params.window_id) {
        Ok(slot) => slot,
        Err(refusal) => return no_answer_slot(refusal),
    };
    if !params.matched {
        // "They don't match" only narrows access: no prompt.
        return if slot.answer(OperatorAnswer::NoMatch) {
            response(json!({}))
        } else {
            not_pending()
        };
    }
    let allows = crate::store::PairingAllows {
        remote_pairing: params.allow_remote_pairing,
        introductions: params.allow_introductions,
    };
    // This computer's other computers are paired with the new one, too, and the
    // question says how many they are. If the store can't tell now, it's asked
    // without the number, because the code's notice has listed their names already.
    let others = {
        let (store, target) = (Arc::clone(hub.store()), slot.window.target);
        crate::blocking::run_blocking("computers to introduce", move || {
            store.introduction_others(target)
        })
        .await
        .ok()
        .and_then(Result::ok)
        .map_or(0, |others| {
            others
                .into_iter()
                .filter(|(key, _)| old.as_ref().is_none_or(|(old, _)| *key != *old))
                .count()
        })
    };
    let summary = question(
        &crate::cpair_runtime::display_name(&slot.window),
        &slot.window.target.fingerprint(),
        &slot.code,
        match &alfonso {
            Some(alfonso) => AlsoAllows::Alfonso {
                answers_confirmations: alfonso.approval_key.is_some(),
                adds_computers: params.allow_introductions,
            },
            None => match (params.allow_remote_pairing, params.allow_introductions) {
                (true, true) => AlsoAllows::AddingDevicesAndComputers,
                (true, false) => AlsoAllows::AddingDevices,
                (false, true) => AlsoAllows::AddingComputers,
                (false, false) => AlsoAllows::Nothing,
            },
        },
        others,
        old.as_ref().map(|(_, shown)| shown.name.as_str()),
    )
    .with_approver_pairing(slot.window.target, {
        let mut may_add = Vec::new();
        if allows.remote_pairing {
            may_add.extend(["phone".into(), "app".into()]);
        }
        if allows.introductions {
            may_add.push("computer".into());
        }
        may_add
    });
    tokio::pin!(cancelled);
    // The prompt names this attempt, so it must not outlive it: when the
    // attempt ends first, the prompt request is dropped unanswered.
    let approval = tokio::select! {
        biased;
        () = &mut cancelled => Err(None),
        () = slot.ended() => return not_pending(),
        result = operator(summary) => result.map_err(Some),
    };
    let matched = |confirmed_with| match old {
        Some((old, _)) => OperatorAnswer::Replace {
            confirmed_with,
            allows,
            old,
        },
        None => OperatorAnswer::Match {
            confirmed_with,
            allows,
        },
    };
    let answer = match approval {
        Ok(()) => {
            // Kept before the session gets the answer, because the session may
            // save the pairing at once.
            if let Some((alfonso, level)) = alfonso.zip(level) {
                hub.store().kept_yeses.answered(
                    params.window_id,
                    Answered {
                        computer: slot.window.target,
                        app: alfonso.key,
                        approval_key: alfonso.approval_key,
                        route: alfonso.route,
                        level: Arc::new(level),
                    },
                );
            }
            matched("prompt")
        }
        Err(Some(refusal)) if presence_unavailable_is_platform_absence(&refusal) => {
            matched("typed")
        }
        Err(refusal) => {
            // The answer couldn't be collected; the attempt fails.
            slot.answer(OperatorAnswer::Failed);
            return match refusal {
                None => error(
                    "fed_operator_confirmation_refused",
                    "confirmation request was cancelled; the pairing failed",
                ),
                Some(OperatorConfirmError::PresenceAppOnly) => {
                    let store = Arc::clone(hub.store());
                    let can_approve =
                        crate::blocking::run_blocking("pairing approver lookup", move || {
                            store.presence_device_can_approve()
                        })
                        .await;
                    crate::trust_confirmation::pairing_app_only(
                        can_approve.ok().and_then(Result::ok),
                    )
                }
                Some(refusal) => {
                    crate::trust_confirmation::refused_attempt(&refusal, "The pairing failed.")
                }
            };
        }
    };
    if slot.answer(answer) {
        response(json!({}))
    } else {
        hub.store().kept_yeses.forget(params.window_id);
        not_pending()
    }
}

fn not_pending() -> HandlerOutcome {
    error(
        "fed_pairing_not_pending",
        "the computer pairing attempt ended before the answer arrived",
    )
}

/// `callosum.pairing_cancel {window_id}` → `{}`, for a QR or a computer
/// window. Cancelling only narrows access, so it needs no prompt; a window
/// that already ended is left as it is.
pub async fn cancel(
    hub: Option<&Arc<CpairHub>>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    if let Err(refusal) = authorize(caller, PAIRING_CANCEL_OPERATION) {
        return refusal;
    }
    let params: WindowParams = match params(
        value,
        "callosum.pairing_cancel requires params {\"window_id\": <integer>}",
    ) {
        Ok(params) => params,
        Err(refusal) => return refusal,
    };
    let Some(hub) = hub.cloned() else {
        return error("fed_not_ready", "pairing is not ready yet");
    };
    let id = params.window_id;
    let outcome = crate::blocking::run_blocking(
        "pairing window cancel",
        move || -> Result<Option<bool>, String> {
            if let Some(ended) = hub.cancel(id)? {
                return Ok(Some(ended));
            }
            hub.store()
                .qr_cancel(id, crate::qr_pairing::now_ms())
                .map_err(|error| error.to_string())
        },
    )
    .await;
    match outcome {
        Ok(Ok(Some(_))) => response(json!({})),
        Ok(Ok(None)) => error("fed_pairing_not_found", "no pairing window has that id"),
        Ok(Err(failure)) => {
            tracing::warn!(target: "callosum", error = %failure,
                "could not cancel a pairing window");
            error(
                "fed_target_unavailable",
                "could not cancel the pairing window",
            )
        }
        Err(_) => error(
            "fed_target_unavailable",
            "could not cancel the pairing window",
        ),
    }
}

#[cfg(test)]
#[path = "computer_pairing_tests.rs"]
mod tests;

//! QR pairing for direct callers of the local daemon.

use crate::{
    android_proof::ProofState,
    cli::{
        load_own_public_key, read_device_policy, validate_declared_exposure, CliError, OpenedWindow,
    },
    qr_pairing::now_ms,
    store::{
        qr_cli_check_words, qr_pending_approval, QrApproval, QrConfirmation, QrWindow,
        QrWindowWatch, QR_WINDOW_MS,
    },
    trust_confirmation::{self as confirmation, Question},
};
use cortexkit_causes::Value as Word;
use fed_core::{
    identity::PublicKey,
    pairing::{derive_psk, display_safe, QrPayload},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    future::Future,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex as StdMutex},
};
use subc_client_rs::{HandlerOutcome, ModuleHandle, OperatorConfirmError, RequestCtx, RouteHandle};
use subc_protocol::Principal;
use tokio::sync::Mutex;

pub struct PairingQr {
    store: PathBuf,
    /// `None` if this computer holds no address for direct connections.
    direct: Option<Direct>,
    /// Says whether the account service is connected, and with it the relay.
    health: Arc<crate::runtime::HealthState>,
    confirms: Arc<Mutex<()>>,
    /// Windows with a confirmation in progress, held from before its prompt
    /// until its commit ends, so one window never has two prompts open.
    confirming: Arc<StdMutex<HashSet<i64>>>,
    managed_store: Arc<crate::store::FedStore>,
    /// Store reads the window watches have made, for tests of their cost.
    #[cfg(test)]
    watch_polls: std::sync::atomic::AtomicUsize,
}

/// The listener, and the address that the addresses in a code come from.
struct Direct {
    listen_addr: SocketAddr,
    listener: Arc<crate::rdv_control::DirectListener>,
}

/// One window's place in [`PairingQr::confirming`], released on drop.
struct ConfirmingWindow {
    windows: Arc<StdMutex<HashSet<i64>>>,
    id: i64,
}

impl ConfirmingWindow {
    /// `None` while another confirmation holds the window.
    fn claim(windows: &Arc<StdMutex<HashSet<i64>>>, id: i64) -> Option<Self> {
        windows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(id)
            .then(|| Self {
                windows: Arc::clone(windows),
                id,
            })
    }
}

impl Drop for ConfirmingWindow {
    fn drop(&mut self) {
        self.windows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.id);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenParams {
    class: Option<String>,
    expose_profile: Option<String>,
    attest: Option<String>,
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
    words: String,
    confirm: Option<String>,
}

fn error(code: &str, message: &str) -> HandlerOutcome {
    use fed_core::causes;
    if let Some(cause) = match code {
        "fed_not_authorized" => Some(causes::not_from_this_program()),
        "fed_pairing_not_found" => Some(causes::pairing_over()),
        "fed_target_unavailable" => Some(causes::pairing_failed()),
        _ => None,
    } {
        return crate::cause_reply::refused(code, message, cause);
    }
    HandlerOutcome::Error {
        code: code.into(),
        message: message.into(),
    }
}

/// The answer while this computer still starts. A code made now would leave out
/// the addresses that it has a moment later.
pub fn not_ready() -> HandlerOutcome {
    error("fed_not_ready", "QR pairing isn't ready yet")
}

fn response(value: Value) -> HandlerOutcome {
    HandlerOutcome::Response(serde_json::to_vec(&value).expect("JSON response"))
}

/// What stays true after a refusal that left the window pending.
pub const SCAN_STAYS_VALID: &str =
    "The code stays valid for two minutes after the scan, so you don't have to scan it again.";

/// The window stays pending until its own deadline whatever the prompt said.
fn operator_refusal(refusal: OperatorConfirmError) -> HandlerOutcome {
    confirmation::refused(&refusal, SCAN_STAYS_VALID)
}

pub fn authorize(caller: Option<&Principal>) -> Result<(), HandlerOutcome> {
    if !matches!(caller, Some(Principal::Direct)) {
        return Err(error(
            "fed_not_authorized",
            "QR pairing requires a direct caller",
        ));
    }
    Ok(())
}

fn params<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T, HandlerOutcome> {
    // Do not return serde's diagnostic: invalid words must never be reflected
    // into a response or a caller's diagnostic log.
    serde_json::from_value(value["params"].clone())
        .map_err(|_| error("fed_bad_request", "invalid QR pairing params"))
}

fn watch_id(caller: Option<&Principal>, value: &Value) -> Result<i64, HandlerOutcome> {
    authorize(caller)?;
    Ok(params::<WindowParams>(value)?.window_id)
}

fn failure(error: impl std::fmt::Display) -> CliError {
    CliError::new(1, error.to_string())
}

fn store_failure(error: cortexkit_store::StoreError) -> CliError {
    match crate::store::qr_refusal_sentence(&error) {
        Some(sentence) => failure(sentence),
        None => failure(error),
    }
}

enum OpenFailure {
    Refused(CliError, Box<fed_core::causes::Cause>),
    Other(CliError),
}

impl From<CliError> for OpenFailure {
    fn from(error: CliError) -> Self {
        Self::Other(error)
    }
}

/// A refusal because of the account, with its cause.
fn account_refused(sentence: &'static str) -> OpenFailure {
    let cause = if sentence == crate::store::NOT_IN_ACCOUNT {
        fed_core::causes::not_in_account()
    } else {
        fed_core::causes::device_list_missing()
    };
    OpenFailure::Refused(failure(sentence), Box::new(cause))
}

fn open_managed(
    store: &Path,
    class: &str,
    group: Option<&str>,
    attest: Option<&str>,
    listen_addr: Option<SocketAddr>,
    relay_ready: bool,
) -> Result<OpenedWindow, OpenFailure> {
    let own = load_own_public_key(Some(store.to_path_buf()))?;
    if let Some(group) = group {
        let profile = read_device_policy(store)?;
        if !profile.expose_profiles.contains_key(group) {
            return Err(CliError::unknown_expose_profile(group).into());
        }
        validate_declared_exposure(&profile, Some(group), class)?;
    }
    let listen_addr = listen_addr.map(|address| address.to_string());
    let hints = crate::rdv_control::qr_lan_hints(listen_addr.as_deref()).map_err(failure)?;
    // A code is worth showing if there is at least one way to use it: an
    // address in it, or a relay pipe that the phone opens through the account.
    if hints.is_empty() && !relay_ready {
        if let Some(refusal) = crate::store::qr_account_refusal(store).map_err(failure)? {
            return Err(account_refused(refusal));
        }
        return Err(OpenFailure::Refused(failure(
            "a phone can't reach this computer now: it has no local address that accepts connections, and it isn't connected to your account",
        ), Box::new(fed_core::causes::nobody_can_connect())));
    }
    let secret: [u8; 32] = rand::random();
    let now = now_ms();
    let payload = QrPayload {
        computer_key: own,
        secret,
        expiry_unix: u32::try_from((now + QR_WINDOW_MS) / 1000).map_err(failure)?,
        name: computer_name(),
        hints,
    }
    .encode()
    .map_err(failure)?;
    qrcode::QrCode::new(payload.as_bytes()).map_err(failure)?;
    let window_id = crate::store::qr_cli_open_managed(
        store,
        &derive_psk(own, &secret),
        class,
        group,
        attest,
        now,
    )
    .map_err(|error| match crate::store::qr_refusal_sentence(&error) {
        Some(crate::store::NOT_IN_ACCOUNT) => account_refused(crate::store::NOT_IN_ACCOUNT),
        Some(crate::store::NO_DEVICE_LIST) => account_refused(crate::store::NO_DEVICE_LIST),
        _ => OpenFailure::Other(store_failure(error)),
    })?;
    Ok(OpenedWindow {
        window_id,
        qr_payload: payload,
        expires_at_ms: now + QR_WINDOW_MS,
    })
}

pub(crate) fn confirm_managed(
    store: &Path,
    row: &QrWindow,
    typed: &str,
    approval: &QrApproval,
) -> Result<QrConfirmation, CliError> {
    let own = load_own_public_key(Some(store.to_path_buf()))?;
    let outcome = crate::store::qr_cli_confirm_managed(
        store,
        row.id,
        typed,
        now_ms(),
        Some(own),
        Some(approval),
    )
    .map_err(failure)?;
    if let QrConfirmation::Granted {
        journal_error: Some(reason),
        ..
    } = &outcome
    {
        eprintln!("ck-callosum: warning: trust granted; journal repair failed: {reason} — a future trust import will retire this peer; re-pair after fixing the journal");
    }
    Ok(outcome)
}

// Device and computer names come from the account registry or the hostname;
// show them through the same filter the QR codec uses.
fn safe_label(label: &str) -> String {
    fed_core::pairing::display_safe(label)
}

/// What a yes also allows a phone or a desktop app, in the words of the question
/// that pairs two computers.
const MAY_APPROVE: &str = " It can then use sign-ins and keys and confirm things here.";

/// The operator's question for an attest-only window, which names the
/// already-paired phone `key`. The computer's operator confirmation prompt shows it as is.
pub(crate) fn attest_prompt(row: &QrWindow, key: PublicKey) -> Question {
    let fingerprint = key.fingerprint();
    confirmation::fit_prompt(
        &[&safe_label(
            row.name.as_deref().unwrap_or("(no name from the registry)"),
        )],
        |names| {
            let waiting = row
                .android_proof
                .as_ref()
                .is_some_and(|proof| proof.state() == ProofState::Waiting);
            let key = format!("{} {}", &fingerprint[..4], &fingerprint[4..8]);
            let name = &names[0];
            let english = format!(
                "Count \"{name}\" (key {key}) as running {} of Alfonso?{}",
                if waiting {
                    "a release"
                } else {
                    "a verified release"
                },
                if waiting {
                    " It can use sign-ins and keys and confirm things here once Google's list of withdrawn keys is loaded."
                } else {
                    MAY_APPROVE
                }
            );
            Question::new(
                "record_phone_release_build",
                english,
                [
                    ("phone", Word::name(name)),
                    ("key", Word::name(key)),
                    (
                        "verification",
                        Word::choice(if waiting { "waiting" } else { "verified" }),
                    ),
                ],
            )
        },
    )
}

fn pairing_question(row: &QrWindow, fingerprint: &str) -> Question {
    use crate::android_attest::Refusal;
    let device = confirmation::a_device(&row.class);
    let may_approve = row.may_approve();
    let also = if may_approve { MAY_APPROVE } else { "" };
    let proof = if let Some(proof) = row.android_proof.as_ref().filter(|_| row.class == "phone") {
        match proof.state() {
            ProofState::Accepted => "verified",
            ProofState::Waiting => "waiting",
            ProofState::Refused(Refusal::Unlocked) => "unlocked",
            ProofState::Refused(Refusal::NotHardware) => "no_hardware",
            ProofState::Refused(Refusal::OtherApp) => "other_app",
            ProofState::Refused(Refusal::Revoked) | ProofState::Withdrawn => "withdrawn",
            ProofState::Refused(Refusal::Invalid) | ProofState::WaitedTooLong => "not_proven",
        }
    } else if row.class == "phone" && row.attest_public_key.is_some() {
        "verified"
    } else {
        "none"
    };
    let key = format!("{} {}", &fingerprint[..4], &fingerprint[4..8]);
    // Only the two names can shrink; the key and what the device may do stay whole.
    confirmation::fit_prompt(
        &[
            &display_safe(row.name.as_deref().unwrap_or("(no name from the registry)")),
            &display_safe(row.group.as_deref().unwrap_or_default()),
        ],
        |names| {
            let (name, group) = (&names[0], &names[1]);
            let (access_kind, access) = if row.group.is_some() {
                ("group", format!("with \"{group}\" access"))
            } else if row.class == "sim" {
                ("none", "with no operations shared".to_owned())
            } else {
                ("declared", "with standard access".to_owned())
            };
            let mut values = vec![
                ("device", Word::name(name)),
                ("key", Word::name(&key)),
                ("class", Word::choice(&row.class)),
                ("access", Word::choice(access_kind)),
                ("proof", Word::choice(proof)),
                (
                    "approves",
                    Word::choice(if may_approve { "yes" } else { "no" }),
                ),
            ];
            if row.group.is_some() {
                values.push(("group", Word::name(group)));
            }
            Question::new(
                "pair_qr_device",
                format!(
                    "Pair \"{name}\" (key {key}) as {device} {access}{}?{also}",
                    row.release_build_suffix()
                ),
                values,
            )
        },
    )
}

#[cfg(test)]
pub(crate) fn question_samples(long: &str) -> Vec<Question> {
    use crate::android_attest::Refusal;
    use crate::android_proof::fixture::{passed_as, refused};
    let key = fed_core::identity::DeviceKeypair::generate()
        .unwrap()
        .public();
    let fingerprint = key.fingerprint();
    let mut row = QrWindow {
        id: 1,
        psk: [0; 32],
        class: "phone".into(),
        group: Some("Reading".into()),
        expires_at_ms: 1000,
        state: "pending".into(),
        peer: Some(key),
        source: None,
        name: Some("Phone".into()),
        claimed_at_ms: Some(0),
        words_hash: None,
        failed_trials: 0,
        attest_public_key: None,
        attest_target: None,
        android_proof: None,
        already_paired: false,
    };
    let mut cases = vec![pairing_question(&row, &fingerprint)];
    row.name = Some(long.into());
    row.group = Some(long.into());
    for proof in [
        passed_as(ProofState::Accepted, 1),
        passed_as(ProofState::Waiting, 1),
        refused(Refusal::Unlocked, 1),
        refused(Refusal::NotHardware, 1),
        refused(Refusal::OtherApp, 1),
        refused(Refusal::Revoked, 1),
        refused(Refusal::Invalid, 1),
    ] {
        row.android_proof = Some(proof);
        cases.push(pairing_question(&row, &fingerprint));
    }
    row.attest_target = Some(key);
    row.already_paired = true;
    for state in [ProofState::Waiting, ProofState::Accepted] {
        row.android_proof = Some(passed_as(state, 1));
        cases.push(attest_prompt(&row, key));
    }
    row.attest_target = None;
    row.already_paired = false;
    row.android_proof = None;
    row.group = None;
    for class in ["sim", "app", "phone"] {
        row.class = class.into();
        cases.push(pairing_question(&row, &fingerprint));
    }
    cases
}

/// The name that the system has for this computer. A phone gets it with the code on the
/// screen, and pages on this computer show it as long as there's no name in an account.
pub fn system_computer_name() -> Option<String> {
    shown_system_name(&hostname::get().ok()?.into_string().ok()?)
}

fn shown_system_name(hostname: &str) -> Option<String> {
    // What follows the first dot is the network, such as `.local` on macOS or a long
    // internal domain on a rented server. An address as a name has no such part.
    let (label, _) = hostname.split_once('.').unwrap_or((hostname, ""));
    let numeric = !label.is_empty() && label.bytes().all(|byte| byte.is_ascii_digit());
    let mut name = safe_label(if numeric { hostname } else { label });
    while name.len() > 64 {
        name.pop();
    }
    // Every computer has these.
    let says_nothing = ["", "localhost", "localhost.localdomain"].contains(&name.as_str());
    (!says_nothing).then_some(name)
}

pub(crate) fn computer_name() -> String {
    system_computer_name().unwrap_or_else(|| "Computer".into())
}

impl PairingQr {
    pub fn from_store(
        store: PathBuf,
        managed_store: Arc<crate::store::FedStore>,
        listener: Option<Arc<crate::rdv_control::DirectListener>>,
        health: Arc<crate::runtime::HealthState>,
    ) -> Arc<Self> {
        let direct = listener.map(|listener| Direct {
            listen_addr: listener.local_addr(),
            listener,
        });
        Self::with_direct(store, managed_store, direct, health)
    }

    /// Tests give a LAN address here with a listener on loopback.
    fn with_direct(
        store: PathBuf,
        managed_store: Arc<crate::store::FedStore>,
        direct: Option<Direct>,
        health: Arc<crate::runtime::HealthState>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            direct,
            health,
            confirms: Arc::default(),
            confirming: Arc::default(),
            managed_store,
            #[cfg(test)]
            watch_polls: Default::default(),
        })
    }

    pub async fn open(
        self: &Arc<Self>,
        caller: Option<&Principal>,
        value: &Value,
    ) -> HandlerOutcome {
        if let Err(refusal) = authorize(caller) {
            return refusal;
        }
        let p: OpenParams = match params(value) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let (class, group, attest) =
            match (p.class, p.expose_profile, p.attest) {
                (Some(class), group, None)
                    if matches!(class.as_str(), "phone" | "sim" | "app") =>
                {
                    (class, group, None)
                }
                (None, None, Some(fingerprint))
                    if fingerprint.len() == 32
                        && fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
                {
                    (
                        "phone".into(),
                        None,
                        Some(fingerprint.to_ascii_lowercase()),
                    )
                }
                _ => return error(
                    "fed_bad_request",
                    "supply a class with an optional permission group, or the fingerprint of a phone to attest",
                ),
            };
        let open = Arc::new(move |this: &Self, listen_addr| {
            open_managed(
                &this.store,
                &class,
                group.as_deref(),
                attest.as_deref(),
                listen_addr,
                this.health.account_connected(),
            )
        });
        loop {
            // A listener that failed once stays that way until a restart.
            let direct = self
                .direct
                .as_ref()
                .filter(|direct| !direct.listener.failed());
            let listen_addr = direct.map(|direct| direct.listen_addr);
            let (this, open) = (Arc::clone(self), Arc::clone(&open));
            return match crate::blocking::run_blocking("QR window open", move || {
                open(&this, listen_addr)
            })
            .await
            {
                Ok(Ok(opened)) => {
                    // Opening replaced any older window.
                    self.managed_store.management_signals.qr_changed();
                    // The phone may connect as soon as it sees the code.
                    if direct.is_some_and(|direct| !direct.listener.listen()) {
                        // The code can name addresses that nobody answers at.
                        // Try once more for one without them.
                        self.cancel_unreachable(opened.window_id).await;
                        continue;
                    }
                    response(serde_json::to_value(opened).expect("QR window reply"))
                }
                Ok(Err(OpenFailure::Other(e))) if e.is_invalid_expose_profile() => {
                    error("fed_bad_request", &e.to_string())
                }
                Ok(Err(OpenFailure::Refused(e, cause))) => {
                    crate::cause_reply::refused("fed_target_unavailable", &e.to_string(), *cause)
                }
                Ok(Err(OpenFailure::Other(e))) => error("fed_target_unavailable", &e.to_string()),
                Err(_) => error("fed_target_unavailable", "could not open QR window"),
            };
        }
    }

    /// Ends a window whose code was never shown, because its addresses don't
    /// work. If the write fails, the window runs out by itself.
    async fn cancel_unreachable(&self, id: i64) {
        let store = Arc::clone(&self.managed_store);
        let cancelled = crate::blocking::run_blocking("QR window cancel", move || {
            store.qr_cancel(id, now_ms())
        })
        .await;
        if !matches!(cancelled, Ok(Ok(_))) {
            tracing::debug!(target: "runtime", "could not cancel a QR window without a listener");
        }
    }

    /// `callosum.pairing_qr_cancel`: ends an active window without prompting,
    /// answering `{"result":"cancelled"}`. A window that has already ended
    /// answers `fed_pairing_not_pending`, an unknown id `fed_pairing_not_found`.
    pub async fn cancel(&self, caller: Option<&Principal>, value: &Value) -> HandlerOutcome {
        if let Err(refusal) = authorize(caller) {
            return refusal;
        }
        if !value["params"].is_object() {
            return error("fed_bad_request", "invalid QR pairing params");
        }
        let p: WindowParams = match params(value) {
            Ok(p) => p,
            Err(e) => return e,
        };
        // Serialize with a confirmation's commit: the commit holds this lock
        // from its post-approval recheck to the end of its store write. While
        // a prompt is open the lock is free, so cancel ends the window first
        // and the prompt's `window_ended` arm withdraws it. Once a commit holds
        // the lock, cancel waits and then sees the ended window rather than
        // undoing it. Cancels also exclude each other here, and the store's
        // write transaction makes the one transition atomic across processes.
        let guard = self.confirms.clone().lock_owned().await;
        let store = Arc::clone(&self.managed_store);
        // Keep the lock inside the blocking task, as commit_confirmation does,
        // so a dropped request future cannot unlock a write still in progress.
        match crate::blocking::run_blocking("QR window cancel", move || {
            let _guard = guard;
            store.qr_decline_active(p.window_id, now_ms())
        })
        .await
        {
            Ok(Ok(Some(true))) => response(json!({"result":"cancelled"})),
            Ok(Ok(Some(false))) => crate::cause_reply::refused(
                "fed_pairing_not_pending",
                "QR window has already ended",
                fed_core::causes::pairing_over(),
            ),
            Ok(Ok(None)) => error("fed_pairing_not_found", "QR window not found"),
            _ => error("fed_target_unavailable", "could not cancel QR window"),
        }
    }

    async fn pending(&self, id: i64) -> Result<(QrWindow, QrApproval), HandlerOutcome> {
        let store = self.store.clone();
        let managed = Arc::clone(&self.managed_store);
        match crate::blocking::run_blocking("QR pending read", move || {
            let approval = qr_pending_approval(&store, id)?;
            let ended = approval.is_none()
                && managed.qr_session_window(id, now_ms()).is_ok_and(|window| {
                    window.is_none_or(|row| {
                        matches!(row.state.as_str(), "granted" | "declined" | "expired")
                    })
                });
            Ok::<_, cortexkit_store::StoreError>((approval, ended))
        })
        .await
        {
            Ok(Ok((Some(snapshot), _))) => Ok(snapshot),
            Ok(Ok((None, true))) => Err(crate::cause_reply::refused(
                "fed_pairing_not_pending",
                "QR window is not pending confirmation",
                fed_core::causes::pairing_over(),
            )),
            Ok(Ok((None, false))) => Err(error(
                "fed_pairing_not_pending",
                "QR window is not pending confirmation",
            )),
            _ => Err(error("fed_target_unavailable", "could not read QR window")),
        }
    }

    /// Wait until no release-build proof for window `id` is being verified,
    /// at most until the window's deadline.
    async fn proof_checked(&self, id: i64) {
        self.managed_store
            .management_signals
            .qr_proof_checks()
            .settled(id)
            .await;
    }

    /// Resolves once window `id` is no longer pending: cancelled, replaced,
    /// past its deadline, retired with its device's connection, or answered
    /// by another confirmation. A failed read keeps waiting.
    async fn window_ended(&self, id: i64) {
        let mut changes = self.managed_store.management_signals.subscribe_qr();
        loop {
            changes.borrow_and_update();
            let store = Arc::clone(&self.managed_store);
            let deadline = match crate::blocking::run_blocking("QR window end check", move || {
                store.qr_session_window(id, now_ms())
            })
            .await
            {
                Ok(Ok(Some(row))) if row.state == "pending" => row.deadline_ms(),
                Ok(Ok(_)) => return,
                _ => None,
            };
            crate::qr_pairing::qr_window_wake(&mut changes, deadline).await;
        }
    }

    pub async fn watch(
        self: &Arc<Self>,
        caller: Option<&Principal>,
        value: &Value,
        ctx: &RequestCtx,
    ) -> HandlerOutcome {
        let id = match watch_id(caller, value) {
            Ok(id) => id,
            Err(e) => return e,
        };
        // The SDK serves subscriptions as held Requests: emit StreamData until
        // the terminal notice, then Streamed sends StreamEnd. Unsubscribe and
        // route loss cancel the request; no polling task survives that cancel.
        tokio::select! {
            biased;
            _ = ctx.cancelled() => HandlerOutcome::Streamed,
            outcome = self.watch_loop(id, |notice| async move {
                ctx.emit(notice).await.is_ok()
            }) => outcome,
        }
    }

    async fn watch_loop<F, Fut>(&self, id: i64, mut emit: F) -> HandlerOutcome
    where
        F: FnMut(Vec<u8>) -> Fut,
        Fut: Future<Output = bool>,
    {
        let mut notices = Notices::default();
        // Read when this process changes a QR window, when the clock ends
        // this one, and otherwise every QR_BACKSTOP for writes from another
        // process.
        let mut changes = self.managed_store.management_signals.subscribe_qr();
        let mut deadline = None;
        // One store connection for the whole watch, moved into each blocking
        // read and back.
        let mut watch: Option<QrWindowWatch> = None;
        let mut first = true;
        loop {
            if !std::mem::take(&mut first) {
                crate::qr_pairing::qr_window_wake(&mut changes, deadline).await;
            }
            changes.borrow_and_update();
            #[cfg(test)]
            self.watch_polls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let store = self.store.clone();
            let held = watch.take();
            let snapshot = crate::blocking::run_blocking("QR window watch", move || {
                let mut watch = match held {
                    Some(watch) => watch,
                    None => QrWindowWatch::open(&store, id)?,
                };
                let polled = watch.poll(now_ms())?;
                Ok::<_, cortexkit_store::StoreError>((watch, polled))
            })
            .await;
            let (row, sources) = match snapshot {
                Ok(Ok((held, polled))) => {
                    watch = Some(held);
                    match polled.window {
                        Some(row) => (row, polled.foreign_sources),
                        None => return error("fed_pairing_not_found", "QR window not found"),
                    }
                }
                _ => return error("fed_target_unavailable", "could not watch QR window"),
            };
            deadline = row.deadline_ms();
            for notice in notices.update(&row, sources) {
                if !emit(notice.to_bytes()).await {
                    return HandlerOutcome::Streamed;
                }
            }
            if notices.ended {
                return HandlerOutcome::Streamed;
            }
        }
    }

    pub async fn confirm(
        self: &Arc<Self>,
        caller: Option<&Principal>,
        value: &Value,
        handle: &ModuleHandle,
        caller_route: &RouteHandle,
        ctx: &RequestCtx,
    ) -> HandlerOutcome {
        // This confirmation pairs a device, so it goes out as operator.confirm
        // kind "enrollment": a prompt the daemon never skips.
        self.confirm_cancellable_with(
            caller,
            value,
            |summary| async move {
                handle
                    .ask_operator(summary.enrollment(), caller_route)
                    .await
                    .map(drop)
            },
            ctx.cancelled(),
        )
        .await
    }

    /// [`Self::confirm`] of the local terminal, with `operator` for the person.
    #[cfg(test)]
    pub(crate) async fn confirm_for_test<F, Fut>(
        self: &Arc<Self>,
        value: &Value,
        operator: F,
    ) -> HandlerOutcome
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = Result<(), OperatorConfirmError>>,
    {
        self.confirm_with(Some(&Principal::Direct), value, operator)
            .await
    }

    #[cfg(test)]
    async fn confirm_with<F, Fut>(
        self: &Arc<Self>,
        caller: Option<&Principal>,
        value: &Value,
        operator: F,
    ) -> HandlerOutcome
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = Result<(), OperatorConfirmError>>,
    {
        self.confirm_cancellable_with(
            caller,
            value,
            |summary| operator(summary.english().to_owned()),
            std::future::pending(),
        )
        .await
    }

    async fn confirm_cancellable_with<F, Fut>(
        self: &Arc<Self>,
        caller: Option<&Principal>,
        value: &Value,
        operator: F,
        cancelled: impl Future<Output = ()>,
    ) -> HandlerOutcome
    where
        F: FnOnce(Question) -> Fut,
        Fut: Future<Output = Result<(), OperatorConfirmError>>,
    {
        if let Err(refusal) = authorize(caller) {
            return refusal;
        }
        let p: ConfirmParams = match params(value) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let Some(confirming) = ConfirmingWindow::claim(&self.confirming, p.window_id) else {
            return error(
                "fed_pairing_busy",
                "another confirmation for this QR window is in progress",
            );
        };
        let ticket = match p.confirm.as_deref().map(confirmation::claim).transpose() {
            Ok(ticket) => ticket,
            Err(refusal) => return refusal,
        };
        // A proof the device has already sent must be judged before the
        // window is read: still being verified is not the same as absent.
        self.proof_checked(p.window_id).await;
        let (row, approved) = match self.pending(p.window_id).await {
            Ok(snapshot) => snapshot,
            Err(_) if ticket.is_some() => return confirmation::stale(),
            Err(e) => return e,
        };
        let Some(key) = row.peer else {
            return error("fed_target_unavailable", "pending device missing");
        };
        let fingerprint = key.fingerprint();
        let binding = format!(
            "QR {:?} {approved:?} {:?}",
            self.store,
            fed_core::pairing::typed_words_audit_hash(&p.words)
        );
        if ticket
            .as_ref()
            .is_some_and(|ticket| !ticket.matches(&binding))
        {
            return confirmation::stale();
        }
        if row.attest_target.is_some() || p.words.trim().is_empty() {
            // Check attest-only words before asking whether to record a proof.
            // A blank terminal answer closes either window without prompting.
            let store = self.store.clone();
            let words = p.words.clone();
            match crate::blocking::run_blocking("QR confirmation words", move || {
                qr_cli_check_words(&store, p.window_id, &words, now_ms())
            })
            .await
            {
                Ok(Ok(Some(true))) => {}
                Ok(Ok(Some(false))) => {
                    // A mismatch declined the window.
                    self.managed_store.management_signals.qr_changed();
                    let cause = if p.words.trim().is_empty() {
                        fed_core::causes::pairing_declined("here")
                    } else {
                        fed_core::causes::words_wrong()
                    };
                    return result_response("mismatch", None, None, Some(cause));
                }
                Ok(Ok(None)) => {
                    return error(
                        "fed_pairing_not_pending",
                        "QR window is not pending confirmation",
                    )
                }
                _ => return error("fed_target_unavailable", "could not read QR window"),
            }
        }
        if row.attest_target.is_some()
            && row.android_proof.as_ref().is_some_and(|proof| {
                matches!(
                    proof.state(),
                    ProofState::Refused(_) | ProofState::WaitedTooLong
                )
            })
        {
            // Nothing is granted, so there is nothing to ask the person: the
            // window ends, and the phone can read the reason.
            let guard = self.confirms.clone().lock_owned().await;
            return self.commit(guard, confirming, row, p.words, approved).await;
        }
        let summary = if row.attest_target.is_some() {
            attest_prompt(&row, key)
        } else {
            let question = pairing_question(&row, &fingerprint);
            if ticket.is_none() && matches!(row.class.as_str(), "phone" | "app") {
                question.with_approver_pairing(key, Vec::new())
            } else {
                question
            }
        };
        tokio::pin!(cancelled);
        // The prompt names this attempt, so it must not outlive it: when the
        // window ends first, the prompt request is dropped unanswered.
        let approval = tokio::select! {
            biased;
            _ = &mut cancelled => return error(
                "fed_operator_confirmation_refused", "confirmation request was cancelled"),
            () = self.window_ended(p.window_id) => return crate::cause_reply::refused(
                "fed_pairing_not_pending", "the QR pairing attempt ended before it was confirmed",
                fed_core::causes::pairing_over()),
            result = operator(summary.clone()) => result,
        };
        if let Err(refusal) = &approval {
            if !crate::cpair_runtime::presence_unavailable_is_platform_absence(refusal) {
                return operator_refusal(approval.unwrap_err());
            }
        }
        if let Err(refusal) = confirmation::authorize(approval, &summary, binding, ticket.as_ref())
        {
            return refusal;
        }
        // A proof received while the prompt was open is judged before the
        // recheck below; if it was recorded, the approval no longer matches.
        self.proof_checked(p.window_id).await;
        let guard = self.confirms.clone().lock_owned().await;
        // Approval may outlive this window or race another configuration edit.
        let (row, current) = match self.pending(p.window_id).await {
            Ok(snapshot) => snapshot,
            Err(_) if ticket.is_some() => return confirmation::stale(),
            Err(e) => return e,
        };
        // The operator approved the device named in the prompt; commit only
        // if the window still holds that same key.
        if current != approved {
            return confirmation::stale();
        }
        self.commit(guard, confirming, row, p.words, approved).await
    }

    /// Commit a confirmation. A blocking commit survives a dropped request
    /// future. Keep its lock until the work really ends; its own closure wakes
    /// the window's readers, so a dropped request still does.
    async fn commit(
        self: &Arc<Self>,
        guard: tokio::sync::OwnedMutexGuard<()>,
        confirming: ConfirmingWindow,
        row: QrWindow,
        words: String,
        approved: QrApproval,
    ) -> HandlerOutcome {
        let this = self.clone();
        let refused = row
            .android_proof
            .as_ref()
            .map(|proof| proof.state())
            .filter(|_| row.attest_target.is_some());
        match commit_confirmation(guard, move || {
            let _confirming = confirming;
            let store = &this.managed_store;
            let confirm = || confirm_managed(&this.store, &row, &words, &approved);
            let confirmed = match row.peer {
                Some(peer) => store
                    .management_signals
                    .android_proofs()
                    .closing_sessions(store, peer, confirm),
                None => confirm(),
            };
            if !matches!(confirmed, Ok(QrConfirmation::AskAgain)) {
                store.management_signals.qr_changed();
            }
            let confirmed = confirmed?;
            let mut proof = None;
            if let QrConfirmation::Granted { replaced, .. } = &confirmed {
                store.management_signals.notify_device_configuration();
                store.management_signals.join_ack_outbox_changed();
                if let Some(peer) = row.peer {
                    if *replaced {
                        // An open session was made for the pairing that has just
                        // ended: with its proof, its access and its approvals.
                        // The device dials again and gets the new ones.
                        store
                            .management_signals
                            .android_proofs()
                            .state_changed(peer);
                    }
                    // Only for the words that the person reads next, so a failed
                    // read costs no more than those.
                    proof = store.android_proof(peer).ok().flatten();
                }
            }
            Ok::<_, crate::cli::CliError>((confirmed, proof.map(|proof| proof.state)))
        })
        .await
        {
            Ok(Ok((QrConfirmation::Granted { .. }, proof))) => {
                result_response("granted", proof, None, None)
            }
            Ok(Ok((QrConfirmation::Refused(refusal), _))) => {
                // The state of the proof says more than the reason.
                let reason = refusal.reason().filter(|_| refused.is_none());
                result_response(
                    "mismatch",
                    refused,
                    reason,
                    Some(confirmation_cause(refusal)),
                )
            }
            Ok(Ok((QrConfirmation::AskAgain, _))) => confirmation::stale(),
            _ => error("fed_target_unavailable", "could not commit QR confirmation"),
        }
    }
}

/// The reply of a confirmation. Only a phone with an Android proof adds the
/// member `proof`, and only right words that granted nothing add `reason`.
fn result_response(
    result: &str,
    proof: Option<ProofState>,
    reason: Option<&'static str>,
    cause: Option<fed_core::causes::Cause>,
) -> HandlerOutcome {
    let mut reply = json!({ "result": result });
    if let Some(proof) = proof {
        reply["proof"] = proof.to_json();
    }
    if let Some(reason) = reason {
        reply["reason"] = reason.into();
    }
    response(match cause {
        Some(cause) => fed_core::causes::Causes::from(cause).add_to_object(Some(reply)),
        None => reply,
    })
}

fn confirmation_cause(refusal: crate::store::QrRefusal) -> fed_core::causes::Cause {
    use crate::store::QrRefusal;
    use fed_core::causes;
    match refusal {
        QrRefusal::WrongWords => causes::words_wrong(),
        QrRefusal::NotAvailable => causes::device_gone(),
        QrRefusal::DeviceChanged => causes::device_changed(),
        QrRefusal::PairedOtherwise => causes::paired_otherwise(),
        QrRefusal::NotVerifiedPhone => causes::phone_not_verified(),
        QrRefusal::NoProof => causes::app_proof_missing(),
    }
}

async fn commit_confirmation<T: Send + 'static>(
    guard: tokio::sync::OwnedMutexGuard<()>,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, crate::blocking::BlockingTaskFailed> {
    crate::blocking::run_blocking("QR confirmation commit", move || {
        let _guard = guard;
        work()
    })
    .await
}

/// The public watch projection, in wire field order. Store secrets never enter
/// this type, and a claimed fingerprint cannot be null.
#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Notice {
    Open,
    ForeignAttempt {
        source_addr: String,
    },
    Claimed {
        device_name: Option<String>,
        source_addr: String,
        fingerprint: String,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        already_paired: bool,
    },
    Granted,
    Declined,
    Expired,
    #[serde(rename = "expired")]
    Inconsistent,
}

impl Notice {
    fn to_bytes(&self) -> Vec<u8> {
        use fed_core::causes;
        let cause = match self {
            Self::Declined => Some(causes::pairing_declined("unknown")),
            Self::Inconsistent => Some(causes::pairing_failed()),
            Self::Expired => Some(causes::code_expired()),
            _ => None,
        };
        crate::cause_reply::state_bytes(self, cause)
    }
}

/// The IP address of a stored source without its port, or
/// [`RELAY_SOURCE`](crate::qr_pairing::RELAY_SOURCE).
fn source_addr(source: &str) -> Option<String> {
    if source == crate::qr_pairing::RELAY_SOURCE {
        return Some(source.into());
    }
    source
        .parse::<SocketAddr>()
        .map(|address| address.ip())
        .or_else(|_| source.parse::<IpAddr>())
        .ok()
        .map(|ip| ip.to_string())
}

/// A per-subscription projection, not a serialization of the store row: the
/// row contains the PSK and words hash, neither of which belongs on the wire.
#[derive(Default)]
struct Notices {
    last: Option<String>,
    foreign: HashSet<String>,
    ended: bool,
}

impl Notices {
    fn inconsistent(&mut self, row: &QrWindow, reason: &str) -> Vec<Notice> {
        tracing::error!(
            window_id = row.id,
            detail = reason,
            "QR pairing store inconsistency"
        );
        self.ended = true;
        vec![Notice::Inconsistent]
    }

    fn update(&mut self, row: &QrWindow, sources: Vec<String>) -> Vec<Notice> {
        if self.ended {
            return vec![];
        }
        let mut notices = Vec::new();
        for source in sources {
            let Some(source_addr) = source_addr(&source) else {
                return self.inconsistent(row, "foreign attempt has no valid source");
            };
            if self.foreign.insert(source_addr.clone()) {
                notices.push(Notice::ForeignAttempt { source_addr });
            }
        }
        let state = row.state.as_str();
        let notice = match state {
            "open" => Notice::Open,
            "pending" => {
                let Some(key) = row.peer else {
                    return self.inconsistent(row, "pending claim has no peer key");
                };
                let Some(source_addr) = row.source.as_deref().and_then(source_addr) else {
                    return self.inconsistent(row, "pending claim has no valid source");
                };
                Notice::Claimed {
                    device_name: row.name.as_deref().map(display_safe),
                    source_addr,
                    fingerprint: key.fingerprint(),
                    already_paired: row.already_paired,
                }
            }
            "granted" | "declined" | "expired" => {
                self.ended = true;
                match state {
                    "granted" => Notice::Granted,
                    "declined" => Notice::Declined,
                    _ => Notice::Expired,
                }
            }
            // The handshake has claimed the window but has not committed the
            // confirmation hash yet. Do not invite confirmation until pending.
            _ => return notices,
        };
        if self.last.as_deref() == Some(state) {
            return notices;
        }
        self.last = Some(state.into());
        notices.push(notice);
        notices
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::android_attest::Refusal;
    mod integrity {
        include!("pairing_qr_integrity_tests.rs");
    }
    mod watch_events {
        include!("pairing_qr_watch_tests.rs");
    }
    use crate::runtime::qr_pairing_tests::Fixture;
    use fed_core::pairing::{derive_psk, typed_words_audit_hash, QrPayload};

    #[test]
    fn the_systems_name_counts_only_if_it_names_this_computer() {
        let shown = shown_system_name;
        assert_eq!(shown("Adas-Laptop.local").as_deref(), Some("Adas-Laptop"));
        assert_eq!(shown("web.example.com").as_deref(), Some("web"));
        assert_eq!(shown("10.0.0.7").as_deref(), Some("10.0.0.7"));
        assert_eq!(shown(&"n".repeat(70)), Some("n".repeat(64)));
        for nameless in [
            "",
            "localhost",
            "localhost.localdomain",
            ".local",
            "\u{200b}",
        ] {
            assert_eq!(shown(nameless), None, "{nameless:?}");
        }
    }

    fn setup(f: &Fixture) -> Arc<PairingQr> {
        f.store
            .edit_device_configuration(|state| {
                state.groups.entry("mobile".into()).or_default();
                Ok(())
            })
            .unwrap();
        service(f)
    }

    /// Codes name a LAN address; the listener is a loopback one, held but not
    /// accepting connections.
    fn service(f: &Fixture) -> Arc<PairingQr> {
        service_at(f, Some("192.168.1.20:43123"), Default::default())
    }

    /// Codes take their addresses from `address`; without one, this computer
    /// holds none.
    fn service_at(
        f: &Fixture,
        address: Option<&str>,
        health: Arc<crate::runtime::HealthState>,
    ) -> Arc<PairingQr> {
        let direct = address.map(|address| Direct {
            listen_addr: address.parse().unwrap(),
            listener: crate::rdv_control::DirectListener::for_test(Arc::clone(&health)),
        });
        PairingQr::with_direct(f.path.clone(), f.store.clone(), direct, health)
    }

    fn connected() -> Arc<crate::runtime::HealthState> {
        let health = Arc::new(crate::runtime::HealthState::default());
        health.set_rendezvous(crate::runtime::RendezvousHealth::Connected);
        health
    }

    async fn open_phone(service: &Arc<PairingQr>) -> HandlerOutcome {
        let request = json!({"params":{"class":"phone"}});
        service.open(Some(&Principal::Direct), &request).await
    }

    /// The addresses in the code of an opened window, which must be open.
    fn code_hints(f: &Fixture, opened: HandlerOutcome) -> Vec<String> {
        let opened = reply(opened);
        assert_eq!(f.row(opened["window_id"].as_i64().unwrap()).state, "open");
        let code = QrPayload::parse(opened["qr_payload"].as_str().unwrap(), 0).unwrap();
        code.hints.iter().map(ToString::to_string).collect()
    }

    /// A code is shown if a phone has a way to use it: an address in the code,
    /// or the account's relay. A rented server often has no local address, and
    /// a computer without a listener has none to offer.
    #[tokio::test]
    async fn a_code_needs_a_local_address_or_the_account() {
        const LAN: &str = "192.168.1.20:43123";
        const PUBLIC: &str = "203.0.113.7:43123";
        for (address, account, hints) in [
            (Some(LAN), false, Some(vec![LAN.to_owned()])),
            (Some(LAN), true, Some(vec![LAN.to_owned()])),
            // A public address stays out of the code.
            (Some(PUBLIC), true, Some(vec![])),
            (None, true, Some(vec![])),
            (Some(PUBLIC), false, None),
            (None, false, None),
        ] {
            let f = Fixture::new();
            let health = if account {
                connected()
            } else {
                Default::default()
            };
            let opened = open_phone(&service_at(&f, address, health)).await;
            let Some(hints) = hints else {
                let HandlerOutcome::ErrorWithDetail {
                    code,
                    message,
                    detail,
                } = opened
                else {
                    panic!("{address:?}: a code that nobody can use");
                };
                assert_eq!(code, "fed_target_unavailable");
                assert_eq!(detail["causes"][0]["code"], "nobody_can_connect");
                assert!(message.contains("no local address"), "{message}");
                assert!(
                    message.contains("isn't connected to your account"),
                    "{message}"
                );
                assert!(f.store.qr_trial_window(now_ms()).unwrap().is_none());
                continue;
            };
            assert_eq!(
                code_hints(&f, opened),
                hints,
                "{address:?}, account {account}"
            );
        }
    }

    /// The phone can connect as soon as the reply is there, and an open
    /// window is a reason to listen but none to announce this computer.
    #[tokio::test]
    async fn opening_a_qr_window_answers_once_the_listener_accepts() {
        let f = Fixture::new();
        let service = setup(&f);
        let need = || {
            crate::rdv_control::LocalNetworkNeed::read(
                &crate::roster::RosterAuthority::default(),
                f.local.public(),
                &f.store,
            )
            .unwrap()
        };
        let address = service.direct.as_ref().unwrap().listener.local_addr();
        assert!(!need().listen());
        assert!(tokio::net::TcpStream::connect(address).await.is_err());

        let refused = service
            .open(
                Some(&Principal::Direct),
                &json!({"params":{"class":"toaster"}}),
            )
            .await;
        assert_eq!(code(refused), "fed_bad_request");
        assert!(
            tokio::net::TcpStream::connect(address).await.is_err(),
            "a refused request opens no window and must not listen"
        );

        let mut changes = f.store.management_signals.subscribe_qr();
        changes.borrow_and_update();
        let opened = service
            .open(
                Some(&Principal::Direct),
                &json!({"params":{"class":"phone"}}),
            )
            .await;
        tokio::net::TcpStream::connect(address)
            .await
            .expect("the listener accepts once the window is answered");
        assert!(reply(opened)["window_id"].is_i64());
        assert!(
            changes.has_changed().unwrap(),
            "an open window is signalled"
        );
        assert!(need().listen() && !need().announce());
    }

    /// Another program took the port between the bind and the listen. Linux
    /// allows that for two sockets with address reuse; elsewhere the held
    /// port stays ours.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_qr_window_that_cannot_listen_needs_the_account() {
        for account in [false, true] {
            let f = Fixture::new();
            let health = if account {
                connected()
            } else {
                Default::default()
            };
            let service = service_at(&f, Some("192.168.1.20:43123"), Arc::clone(&health));
            let _other =
                crate::rdv_control::take_held_port(&service.direct.as_ref().unwrap().listener);
            for _ in 0..2 {
                let outcome = open_phone(&service).await;
                if account {
                    // Nobody accepts at the address, so the code leaves it out.
                    assert!(code_hints(&f, outcome).is_empty());
                } else {
                    assert_eq!(code(outcome), "fed_target_unavailable");
                    assert!(f.store.qr_trial_window(now_ms()).unwrap().is_none());
                }
            }
            assert!(health.listen_failed() && health.status().1);
        }
    }

    fn reply(outcome: HandlerOutcome) -> Value {
        match outcome {
            HandlerOutcome::Response(body) => serde_json::from_slice(&body).unwrap(),
            other => panic!("expected response, got {other:?}"),
        }
    }

    fn code(outcome: HandlerOutcome) -> String {
        match outcome {
            HandlerOutcome::Error { code, .. } | HandlerOutcome::ErrorWithDetail { code, .. } => {
                code
            }
            other => panic!("expected refusal, got {other:?}"),
        }
    }

    /// At the Locked safety level the daemon refuses without prompting; the
    /// QR confirmation reports where to approve instead of a generic refusal.
    /// Backoff and other failures keep their codes.
    #[test]
    fn qr_operator_refusal_maps_app_only_to_the_app_sentence() {
        match operator_refusal(OperatorConfirmError::PresenceAppOnly) {
            HandlerOutcome::Error { code, message } => {
                assert_eq!(code, "fed_operator_app_only");
                assert_eq!(
                    message,
                    "This computer's safety level allows this change only from the Alfonso app."
                );
            }
            other => panic!("unexpected refusal: {other:?}"),
        }
        assert_eq!(
            code(operator_refusal(OperatorConfirmError::Backoff {
                retry_after_ms: None
            })),
            "fed_operator_confirmation_backoff"
        );
        assert_eq!(
            code(operator_refusal(OperatorConfirmError::Declined)),
            "fed_operator_confirmation_refused"
        );
    }

    const WORDS: &str = "river apple cloud lamp";

    fn pending(f: &Fixture) -> i64 {
        let id = f.open();
        assert!(f
            .store
            .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
            .unwrap());
        f.store
            .qr_pending(id, &typed_words_audit_hash(WORDS))
            .unwrap();
        id
    }

    #[tokio::test]
    async fn pairing_prompt_lifetime_qr_cancel_drops_prompt() {
        let f = Fixture::new();
        let service = setup(&f);
        let id = pending(&f);
        let (entered, waiting) = tokio::sync::oneshot::channel();
        let (probe, mut dropped) = tokio::sync::mpsc::channel::<()>(1);
        let task = tokio::spawn(async move {
            service
                .confirm_with(
                    Some(&Principal::Direct),
                    &json!({"params":{"window_id":id,"words":WORDS}}),
                    |_| async move {
                        entered.send(()).unwrap();
                        std::future::pending::<()>().await;
                        drop(probe);
                        Ok(())
                    },
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(30), waiting)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f.store.qr_cancel(id, now_ms()).unwrap(), Some(true));
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(30), dropped.recv())
                .await
                .expect("cancelling the QR window must drop its prompt")
                .is_none()
        );
        assert_eq!(code(task.await.unwrap()), "fed_pairing_not_pending");
    }

    #[tokio::test]
    async fn pairing_prompt_lifetime_qr_second_confirmation_never_prompts() {
        let f = Fixture::new();
        let service = setup(&f);
        let id = pending(&f);
        let request = json!({"params":{"window_id":id,"words":WORDS}});
        let (entered, waiting) = tokio::sync::oneshot::channel();
        let (release, parked) = tokio::sync::oneshot::channel();
        let first = tokio::spawn({
            let service = service.clone();
            let request = request.clone();
            async move {
                service
                    .confirm_with(Some(&Principal::Direct), &request, |_| async move {
                        entered.send(()).unwrap();
                        parked.await.unwrap();
                        Err(OperatorConfirmError::Declined)
                    })
                    .await
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(30), waiting)
            .await
            .unwrap()
            .unwrap();
        let second = service
            .confirm_with(Some(&Principal::Direct), &request, |_| async {
                panic!("a duplicate submission reached the prompter while the first was open")
            })
            .await;
        assert_eq!(code(second), "fed_pairing_busy");
        release.send(()).unwrap();
        assert_eq!(
            code(first.await.unwrap()),
            "fed_operator_confirmation_refused"
        );
    }

    /// A pending attest-only window for the already paired test phone.
    fn attest_only_pending(f: &Fixture) -> i64 {
        use crate::store::{
            qr_cli_open_attest, rdv_cli_begin_pairing_ceremony_for_machine,
            rdv_cli_confirm_pairing_ceremony_for_device,
        };
        rdv_cli_begin_pairing_ceremony_for_machine(&f.path, f.phone, now_ms() + 60_000, None)
            .unwrap();
        rdv_cli_confirm_pairing_ceremony_for_device(&f.path, f.phone, None, "phone").unwrap();
        let id = qr_cli_open_attest(
            &f.path,
            &derive_psk(f.local.public(), &f.secret),
            &f.phone.fingerprint(),
            &[],
            &f.credential,
            now_ms(),
        )
        .unwrap();
        assert!(f
            .store
            .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
            .unwrap());
        assert!(f
            .store
            .qr_pending(id, &typed_words_audit_hash(WORDS))
            .unwrap());
        id
    }

    /// The phone's proof is still being verified when the operator confirms:
    /// the confirmation waits for that check, so the valid proof ends up on
    /// the grant, and an attest-only window is not read as having no proof.
    #[tokio::test]
    async fn qr_proof_in_verification_is_awaited_before_the_grant() {
        for attest_only in [false, true] {
            let f = Fixture::new();
            let service = setup(&f);
            let id = if attest_only {
                attest_only_pending(&f)
            } else {
                pending(&f)
            };
            let check = crate::qr_pairing::ProofChecks::begin(
                &f.store,
                id,
                tokio::time::Instant::now() + std::time::Duration::from_secs(120),
            );
            let mut waiting = f.store.management_signals.qr_proof_checks().waiting();
            let mut task = tokio::spawn({
                let service = service.clone();
                async move {
                    service
                        .confirm_with(
                            Some(&Principal::Direct),
                            &json!({"params":{"window_id":id,"words":WORDS}}),
                            |_| async { Ok(()) },
                        )
                        .await
                }
            });
            tokio::time::timeout(std::time::Duration::from_secs(30), async {
                tokio::select! {
                    _ = waiting.wait_for(|count| *count > 0) => {}
                    outcome = &mut task => panic!(
                        "attest_only={attest_only}: the confirmation committed without waiting for the proof being verified: {:?}",
                        outcome.unwrap()
                    ),
                }
            })
            .await
            .expect("the confirmation never reached the proof check");
            assert!(f
                .store
                .qr_record_attestation(
                    id,
                    Some(&crate::qr_pairing::attestation_tests::production_key()),
                    now_ms(),
                )
                .unwrap());
            drop(check);
            let outcome = tokio::time::timeout(std::time::Duration::from_secs(30), task)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply(outcome), json!({"result":"granted"}));
            assert_eq!(
                f.store
                    .roster_attestation(f.phone)
                    .unwrap()
                    .unwrap()
                    .build_class,
                Some(crate::store::BuildClass::Production),
                "attest_only={attest_only}"
            );
        }
    }

    /// A phone that sent no proof is confirmed at once, even while another
    /// window has a proof being verified.
    #[tokio::test]
    async fn qr_confirmation_without_a_received_proof_never_waits() {
        let f = Fixture::new();
        let service = setup(&f);
        let id = pending(&f);
        let _other = crate::qr_pairing::ProofChecks::begin(
            &f.store,
            id + 1,
            tokio::time::Instant::now() + std::time::Duration::from_secs(120),
        );
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            service.confirm_with(
                Some(&Principal::Direct),
                &json!({"params":{"window_id":id,"words":WORDS}}),
                |_| async { Ok(()) },
            ),
        )
        .await
        .expect("a confirmation with no proof received must not wait for one");
        assert_eq!(reply(outcome), json!({"result":"granted"}));
        assert_eq!(
            *f.store
                .management_signals
                .qr_proof_checks()
                .waiting()
                .borrow(),
            0
        );
    }

    /// The daemon refuses an operator prompt over 200 Unicode scalars. A very
    /// long registry name must still give a prompt that fits and keeps the
    /// key and the access described, and the approval must grant.
    #[tokio::test]
    async fn qr_prompt_fits_the_daemon_limit_with_a_long_device_name() {
        let f = Fixture::new();
        let service = setup(&f);
        let id = pending(&f);
        rusqlite::Connection::open(&f.path)
            .unwrap()
            .execute(
                "UPDATE qr_pairing_windows SET device_name = ?1 WHERE id = ?2",
                rusqlite::params!["n".repeat(256), id],
            )
            .unwrap();
        let shown = std::sync::Mutex::new(None);
        let outcome = service
            .confirm_with(
                Some(&Principal::Direct),
                &json!({"params":{"window_id":id,"words":WORDS}}),
                |summary| {
                    let fits = summary.chars().count() <= 200;
                    *shown.lock().unwrap() = Some(summary);
                    std::future::ready(if fits {
                        Ok(())
                    } else {
                        Err(OperatorConfirmError::OperationInvalid)
                    })
                },
            )
            .await;
        let summary = shown.into_inner().unwrap().unwrap();
        assert!(summary.chars().count() <= 200, "{summary}");
        assert_eq!(reply(outcome), json!({"result":"granted"}), "{summary}");
        let fingerprint = f.phone.fingerprint();
        assert!(
            summary.contains(&format!(
                "(key {} {})",
                &fingerprint[..4],
                &fingerprint[4..8]
            )),
            "{summary}"
        );
        assert!(
            summary.ends_with("with \"mobile\" access? It can then use sign-ins and keys and confirm things here."),
            "{summary}"
        );
        assert!(summary.starts_with("Pair \"nnnnnnnn"), "{summary}");
    }

    /// A phone or a desktop app paired by QR code may use this computer's
    /// sign-ins and keys and confirm things here, without any further question.
    /// The one question says so, like the question that pairs two computers. A
    /// simulator gets neither.
    #[tokio::test]
    async fn the_qr_question_names_sign_ins_and_confirming() {
        for (class, group, expected) in [
            ("phone", Some("mobile"), "as a phone with \"mobile\" access? It can then use sign-ins and keys and confirm things here."),
            ("phone", None, "as a phone with standard access? It can then use sign-ins and keys and confirm things here."),
            ("app", Some("mobile"), "as an app with \"mobile\" access? It can then use sign-ins and keys and confirm things here."),
            ("sim", Some("mobile"), "as a simulated phone with \"mobile\" access?"),
        ] {
            let f = Fixture::new();
            let service = setup(&f);
            let id = pending(&f);
            set_class_and_group(&f, id, class, group);
            let summary = asked(&service, id).await;
            assert!(summary.ends_with(expected), "{summary}");
        }
    }

    /// With the longest names that the store takes and the longest addition
    /// about the phone's proof, the question still fits and says everything
    /// except the full names.
    #[tokio::test]
    async fn the_qr_question_fits_with_the_longest_names_and_addition() {
        use crate::android_proof::fixture::passed;
        let f = Fixture::new();
        let service = setup(&f);
        let id = pending(&f);
        assert!(f
            .store
            .qr_record_android_proof(id, &passed(now_ms()), now_ms())
            .unwrap());
        rusqlite::Connection::open(&f.path)
            .unwrap()
            .execute(
                "UPDATE qr_pairing_windows SET device_name = ?1 WHERE id = ?2",
                rusqlite::params!["n".repeat(256), id],
            )
            .unwrap();
        for group in [Some("g".repeat(128)), None] {
            set_class_and_group(&f, id, "phone", group.as_deref());
            let summary = asked(&service, id).await;
            assert_eq!(summary.chars().count(), 200, "{summary}");
            assert!(summary.starts_with("Pair \"nnnnnnnnnn"), "{summary}");
            assert!(
                summary.ends_with(" (it can't approve until Google's key list is loaded)? It can then use sign-ins and keys and confirm things here."),
                "{summary}"
            );
            if group.is_some() {
                assert!(summary.contains(" with \"gggggggggg"), "{summary}");
            }
        }
    }

    fn set_class_and_group(f: &Fixture, id: i64, class: &str, group: Option<&str>) {
        rusqlite::Connection::open(&f.path)
            .unwrap()
            .execute(
                "UPDATE qr_pairing_windows SET device_class = ?1, expose_group = ?2 WHERE id = ?3",
                // A window without a group stores an empty name.
                rusqlite::params![class, group.unwrap_or_default(), id],
            )
            .unwrap();
    }

    /// The question that a confirmation asks. The person declines it, so the
    /// window stays open.
    async fn asked(service: &Arc<PairingQr>, id: i64) -> String {
        let shown = std::sync::Mutex::new(None);
        let outcome = service
            .confirm_with(
                Some(&Principal::Direct),
                &json!({"params":{"window_id":id,"words":WORDS}}),
                |summary| {
                    *shown.lock().unwrap() = Some(summary);
                    std::future::ready(Err(OperatorConfirmError::Declined))
                },
            )
            .await;
        assert_eq!(code(outcome), "fed_operator_confirmation_refused");
        shown.into_inner().unwrap().unwrap()
    }

    /// Start a watch on `id`; its notices arrive on the returned channel.
    fn start_watch(
        service: &Arc<PairingQr>,
        id: i64,
    ) -> (
        tokio::task::JoinHandle<HandlerOutcome>,
        tokio::sync::mpsc::UnboundedReceiver<Value>,
    ) {
        let (sender, notices) = tokio::sync::mpsc::unbounded_channel();
        let service = Arc::clone(service);
        let task = tokio::spawn(async move {
            service
                .watch_loop(id, |notice| {
                    let sent = sender
                        .send(serde_json::from_slice(&notice).unwrap())
                        .is_ok();
                    async move { sent }
                })
                .await
        });
        (task, notices)
    }

    /// An unchanged window costs a read only every two seconds, not five a
    /// second, and an in-process grant reaches the watch at once.
    #[tokio::test]
    async fn qr_watch_idles_on_signals_and_reports_a_grant_at_once() {
        let f = Fixture::new();
        let service = setup(&f);
        let id = pending(&f);
        tokio::time::pause();
        let (task, mut notices) = start_watch(&service, id);
        assert_eq!(notices.recv().await.unwrap()["state"], "claimed");
        let before = service
            .watch_polls
            .load(std::sync::atomic::Ordering::Relaxed);
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        let idle = service
            .watch_polls
            .load(std::sync::atomic::Ordering::Relaxed)
            - before;
        assert!(idle <= 31, "{idle} reads in an unchanged minute");
        let started = tokio::time::Instant::now();
        let granted = service
            .confirm_with(
                Some(&Principal::Direct),
                &json!({"params":{"window_id":id,"words":WORDS}}),
                |_| async { Ok(()) },
            )
            .await;
        assert_eq!(reply(granted), json!({"result":"granted"}));
        assert_eq!(notices.recv().await.unwrap()["state"], "granted");
        assert!(
            started.elapsed() < std::time::Duration::from_millis(200),
            "the grant waited {:?} for a poll",
            started.elapsed()
        );
        assert!(matches!(task.await.unwrap(), HandlerOutcome::Streamed));
    }

    /// The person hears why a phone can't approve, in the question and with the
    /// reply. A phone without an Android proof changes neither.
    #[tokio::test]
    async fn qr_prompt_and_reply_name_an_android_proofs_state() {
        use crate::android_proof::fixture::{passed_as, refused, OTHER_SERIAL};
        for (proof, prompt, reply_proof) in [
            (
                passed_as(ProofState::Accepted, now_ms()),
                " (release build verified)? It can then use sign-ins and keys and confirm things here.",
                json!({"state": "accepted"}),
            ),
            (
                refused(Refusal::Unlocked, now_ms()),
                " (bootloader unlocked, so it can't approve)?",
                json!({"state": "refused", "reason": "unlocked"}),
            ),
        ] {
            let f = Fixture::new();
            let service = setup(&f);
            f.store.android_put_list_for_test(now_ms(), &[OTHER_SERIAL]);
            let id = pending(&f);
            assert!(f
                .store
                .qr_record_android_proof(id, &proof, now_ms())
                .unwrap());
            let granted = service
                .confirm_with(
                    Some(&Principal::Direct),
                    &json!({"params":{"window_id":id,"words":WORDS}}),
                    |summary| async move {
                        assert!(summary.ends_with(prompt), "{summary}");
                        assert!(summary.chars().count() <= 200, "{summary}");
                        Ok(())
                    },
                )
                .await;
            assert_eq!(
                reply(granted),
                json!({"result": "granted", "proof": reply_proof})
            );
        }
    }

    /// The words are right, but the device leaves the account's list, or gets
    /// another enrollment there, while the person reads the question. Nothing is
    /// granted, and the reply says why instead of blaming the words.
    #[tokio::test]
    async fn right_words_that_grant_nothing_have_a_reason() {
        for (change, reason) in [
            (
                "DELETE FROM qr_account_devices WHERE peer_pubkey_hex = ?1",
                "device_not_available",
            ),
            (
                "INSERT INTO rdv_supersession (peer_pubkey_hex, superseded_through_generation,
                     reenrollment_enrollment_id, authoritative_server_seq)
                 VALUES (?1, '3', 'another-enrollment', '4')",
                "device_changed",
            ),
        ] {
            let f = Fixture::new();
            let service = setup(&f);
            let id = pending(&f);
            let (path, phone) = (f.path.clone(), f.phone.to_hex());
            let refused = service
                .confirm_with(
                    Some(&Principal::Direct),
                    &json!({"params":{"window_id":id,"words":WORDS}}),
                    |_| async move {
                        let conn = rusqlite::Connection::open(path).unwrap();
                        assert_eq!(conn.execute(change, [phone]).unwrap(), 1);
                        Ok(())
                    },
                )
                .await;
            assert_eq!(
                reply(refused),
                json!({"result": "mismatch", "reason": reason, "causes": [
                    if reason == "device_changed" {
                        json!({"code": "device_changed", "group": "other"})
                    } else {
                        json!({"code": "device_gone", "group": "not_found"})
                    }
                ]})
            );
            assert_eq!(f.row(id).state, "declined");
            assert!(f.store.roster_entry(f.phone).unwrap().is_none());
        }
    }

    /// A refused proof in an attest-only window grants nothing, so the person
    /// isn't asked. The reply gives the reason, and so does the phone's row.
    #[tokio::test]
    async fn qr_attest_only_ends_with_the_reason_of_a_refused_android_proof() {
        use crate::{
            android_proof::fixture::refused,
            store::{
                qr_cli_open_attest, rdv_cli_begin_pairing_ceremony_for_machine,
                rdv_cli_confirm_pairing_ceremony_for_device,
            },
        };
        let f = Fixture::new();
        let service = setup(&f);
        rdv_cli_begin_pairing_ceremony_for_machine(&f.path, f.phone, now_ms() + 60_000, None)
            .unwrap();
        rdv_cli_confirm_pairing_ceremony_for_device(&f.path, f.phone, None, "phone").unwrap();
        let id = qr_cli_open_attest(
            &f.path,
            &derive_psk(f.local.public(), &f.secret),
            &f.phone.fingerprint(),
            &[],
            &f.credential,
            now_ms(),
        )
        .unwrap();
        assert!(f
            .store
            .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
            .unwrap());
        f.store
            .qr_pending(id, &typed_words_audit_hash(WORDS))
            .unwrap();
        let proof = refused(Refusal::NotHardware, now_ms());
        assert!(f
            .store
            .qr_record_android_proof(id, &proof, now_ms())
            .unwrap());
        let ended = service
            .confirm_with(
                Some(&Principal::Direct),
                &json!({"params":{"window_id":id,"words":WORDS}}),
                |_| async { panic!("nothing to ask") },
            )
            .await;
        assert_eq!(
            reply(ended),
            json!({"result": "mismatch", "proof": {"state": "refused", "reason": "not_hardware"},
                "causes": [{"code": "app_proof_missing", "group": "permission"}]})
        );
        assert_eq!(f.row(id).state, "declined");
        assert_eq!(
            f.store.android_proof(f.phone).unwrap().unwrap().state,
            proof.state()
        );
    }

    /// A write from another process sends no signal here; the backstop still
    /// finds it within two seconds.
    #[tokio::test]
    async fn qr_watch_finds_an_external_write_within_the_backstop() {
        let f = Fixture::new();
        let service = setup(&f);
        let id = pending(&f);
        tokio::time::pause();
        let (task, mut notices) = start_watch(&service, id);
        assert_eq!(notices.recv().await.unwrap()["state"], "claimed");
        let started = tokio::time::Instant::now();
        rusqlite::Connection::open(&f.path)
            .unwrap()
            .execute(
                "UPDATE qr_pairing_windows SET state = 'declined', psk = zeroblob(32) WHERE id = ?1",
                [id],
            )
            .unwrap();
        assert_eq!(notices.recv().await.unwrap()["state"], "declined");
        assert!(
            started.elapsed() <= std::time::Duration::from_millis(2_100),
            "found after {:?}",
            started.elapsed()
        );
        assert!(matches!(task.await.unwrap(), HandlerOutcome::Streamed));
    }

    #[tokio::test]
    async fn qr_attestation_touch_id_prompt_only_marks_release_phones() {
        for (class, proof, suffix) in [
            ("phone", false, "? It can then use sign-ins and keys and confirm things here."),
            ("phone", true, " (release build verified)? It can then use sign-ins and keys and confirm things here."),
            ("app", false, "? It can then use sign-ins and keys and confirm things here."),
            ("sim", true, "?"),
        ] {
            let f = Fixture::new();
            let service = setup(&f);
            let id = pending(&f);
            if proof {
                f.store
                    .qr_record_attestation(
                        id,
                        Some(&crate::qr_pairing::attestation_tests::production_key()),
                        now_ms(),
                    )
                    .unwrap();
            }
            if class != "phone" {
                rusqlite::Connection::open(&f.path)
                    .unwrap()
                    .execute(
                        "UPDATE qr_pairing_windows SET device_class = ?1 WHERE id = ?2",
                        rusqlite::params![class, id],
                    )
                    .unwrap();
            }
            let fingerprint = f.phone.fingerprint();
            let expected = format!(
                "Pair \"Test phone\" (key {} {}) as {} with \"mobile\" access{suffix}",
                &fingerprint[..4],
                &fingerprint[4..8],
                confirmation::a_device(class)
            );
            let result = service
                .confirm_cancellable_with(
                    Some(&Principal::Direct),
                    &json!({"params":{"window_id":id, "words":WORDS}}),
                    |summary| async move {
                        assert_eq!(summary.english(), expected);
                        if class == "sim" {
                            confirmation::test_support::assert_enrollment_matches(
                                &summary,
                                std::convert::identity,
                            );
                        } else {
                            confirmation::test_support::assert_pairing_enrollment(
                                &summary, f.phone, &[],
                            );
                        }
                        Err(OperatorConfirmError::PresenceUnavailable)
                    },
                    std::future::pending(),
                )
                .await;
            assert_eq!(code(result), "fed_operator_confirmation_refused");
        }
    }

    #[tokio::test]
    async fn attest_only_prompt_follows_the_words_and_names_the_paired_phone() {
        use crate::store::{
            qr_cli_open_attest, rdv_cli_begin_pairing_ceremony_for_machine,
            rdv_cli_confirm_pairing_ceremony_for_device,
        };
        let f = Fixture::new();
        let service = setup(&f);
        rdv_cli_begin_pairing_ceremony_for_machine(&f.path, f.phone, now_ms() + 60_000, None)
            .unwrap();
        rdv_cli_confirm_pairing_ceremony_for_device(&f.path, f.phone, None, "phone").unwrap();
        let id = qr_cli_open_attest(
            &f.path,
            &derive_psk(f.local.public(), &f.secret),
            &f.phone.fingerprint(),
            &[],
            &f.credential,
            now_ms(),
        )
        .unwrap();
        assert!(f
            .store
            .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
            .unwrap());
        f.store
            .qr_pending(id, &typed_words_audit_hash(WORDS))
            .unwrap();
        rusqlite::Connection::open(&f.path)
            .unwrap()
            .execute(
                "UPDATE qr_pairing_windows SET device_name=?1 WHERE id=?2",
                rusqlite::params!["i\u{202e}Phone\n\u{1b}[31m", id],
            )
            .unwrap();
        let key = f.phone.fingerprint();
        let expected = format!(
            "Count \"iPhone[31m\" (key {} {}) as running a verified release of Alfonso? It can then use sign-ins and keys and confirm things here.",
            &key[..4],
            &key[4..8]
        );
        assert_eq!(
            code(
                service
                    .confirm_cancellable_with(
                        Some(&Principal::Direct),
                        &json!({"params":{"window_id":id,"words":WORDS}}),
                        |summary| async move {
                            assert_eq!(summary.english(), expected);
                            confirmation::test_support::assert_enrollment_matches(
                                &summary,
                                std::convert::identity,
                            );
                            Err(OperatorConfirmError::Declined)
                        },
                        std::future::pending(),
                    )
                    .await
            ),
            "fed_operator_confirmation_refused"
        );
        assert_eq!(f.row(id).state, "pending");
        // The words are compared before the operator is asked anything.
        assert_eq!(
            reply(
                service
                    .confirm_with(
                        Some(&Principal::Direct),
                        &json!({"params":{"window_id":id,"words":"wrong four words here"}}),
                        |_| async { panic!("mismatched words must not prompt") }
                    )
                    .await
            ),
            json!({"result":"mismatch", "causes":[{"code":"words_wrong", "group":"input"}]})
        );
        assert_eq!(f.row(id).state, "declined");
    }

    #[tokio::test]
    async fn pairing_without_permission_groups_qr_grants_phone() {
        crate::runtime::assert_group_free_pairing_access(
            crate::roster::DeviceClass::Phone,
            |key| async move {
                let mut f = Fixture::new();
                f.phone = key;
                f.seed(&[key]);
                pair_without_group(&f).await;
                f
            },
        )
        .await;
    }

    async fn pair_without_group(f: &Fixture) {
        assert!(f.store.device_configuration().unwrap().groups.is_empty());
        let service = service(f);
        let opened = reply(
            service
                .open(
                    Some(&Principal::Direct),
                    &json!({"params":{"class":"phone"}}),
                )
                .await,
        );
        let id = opened["window_id"].as_i64().unwrap();
        let payload =
            QrPayload::parse(opened["qr_payload"].as_str().unwrap(), now_ms() / 1000).unwrap();
        assert_eq!(f.row(id).psk, derive_psk(f.local.public(), &payload.secret));
        assert!(f
            .store
            .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
            .unwrap());
        f.store
            .qr_pending(id, &typed_words_audit_hash(WORDS))
            .unwrap();
        assert_eq!(
            reply(
                service
                    .confirm_with(
                        Some(&Principal::Direct),
                        &json!({"params":{"window_id":id,"words":WORDS}}),
                        |prompt| async move {
                            assert!(
                                prompt.contains("as a phone with standard access?"),
                                "{prompt}"
                            );
                            Ok(())
                        },
                    )
                    .await
            ),
            json!({"result":"granted"})
        );
    }

    /// A person reads these, so nothing of the store's own words stands in them.
    #[tokio::test]
    async fn without_an_account_or_its_device_list_the_refusal_says_what_to_do() {
        let f = Fixture::new();
        let service = setup(&f);
        let request =
            json!({"method":crate::PAIRING_QR_OPEN_OPERATION, "params":{"class":"phone"}});
        for (forgotten, sentence, cause) in [
            (
                "qr_account_snapshot",
                crate::store::NO_DEVICE_LIST,
                "device_list_missing",
            ),
            (
                "qr_credential_selector",
                crate::store::NOT_IN_ACCOUNT,
                "not_in_account",
            ),
        ] {
            rusqlite::Connection::open(&f.path)
                .unwrap()
                .execute(&format!("DELETE FROM {forgotten}"), [])
                .unwrap();
            let HandlerOutcome::ErrorWithDetail {
                code,
                message,
                detail,
            } = service.open(Some(&Principal::Direct), &request).await
            else {
                panic!("a code was made without {forgotten}");
            };
            assert_eq!(
                (code.as_str(), message.as_str()),
                ("fed_target_unavailable", sentence)
            );
            assert_eq!(detail["causes"][0]["code"], cause);
            // The same without any way to reach this computer: a person can do
            // something about the account first.
            assert!(matches!(
                open_managed(&f.path, "phone", None, None, None, false),
                Err(OpenFailure::Refused(error, _)) if error.message == sentence
            ));
        }
    }

    /// Pins `test-vectors/pairing-qr-open-refusals-v1/cases.json`: why no
    /// code could be made. No refusal leaves an open window behind. Regenerate
    /// with `WRITE_PAIRING_QR_OPEN_REFUSALS`.
    #[tokio::test]
    async fn pairing_qr_open_refusal_vectors_match_handlers() {
        let request =
            json!({"method":crate::PAIRING_QR_OPEN_OPERATION, "params":{"class":"phone"}});
        let mut cases = Vec::new();
        for (id, broken, address, cause) in [
            (
                "not-in-account",
                "DELETE FROM qr_account_snapshot; DELETE FROM qr_credential_selector",
                Some("192.168.1.20:43123"),
                Some("not_in_account"),
            ),
            (
                "device-list-missing",
                "DELETE FROM qr_account_snapshot",
                Some("192.168.1.20:43123"),
                Some("device_list_missing"),
            ),
            ("nobody-can-connect", "", None, Some("nobody_can_connect")),
            (
                "any-other-failure",
                "CREATE TRIGGER refuse BEFORE INSERT ON qr_pairing_windows \
                 BEGIN SELECT RAISE(ABORT, 'refused'); END",
                Some("192.168.1.20:43123"),
                Some("pairing_failed"),
            ),
            ("still-starting", "", None, None),
        ] {
            let f = Fixture::new();
            rusqlite::Connection::open(&f.path)
                .unwrap()
                .execute_batch(broken)
                .unwrap();
            let outcome = if cause.is_some() {
                service_at(&f, address, Default::default())
                    .open(Some(&Principal::Direct), &request)
                    .await
            } else {
                not_ready()
            };
            let error = match outcome {
                HandlerOutcome::Error { code, message } => json!({"code":code, "message":message}),
                HandlerOutcome::ErrorWithDetail {
                    code,
                    message,
                    detail,
                } => json!({"code":code, "message":message, "detail":detail}),
                other => panic!("{id}: {other:?}"),
            };
            assert_eq!(
                error["detail"]["causes"][0]["code"].as_str(),
                cause,
                "{id}: {error}"
            );
            assert!(
                f.store.qr_trial_window(now_ms()).unwrap().is_none(),
                "{id} left a window open"
            );
            cases.push(json!({"id":id, "request":request, "outcome":{"error":error}}));
        }
        let generated = serde_json::to_string_pretty(&json!({"cases":cases})).unwrap() + "\n";
        if let Some(path) = std::env::var_os("WRITE_PAIRING_QR_OPEN_REFUSALS") {
            std::fs::write(path, generated).unwrap();
        } else {
            let path = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../test-vectors/pairing-qr-open-refusals-v1/cases.json"
            );
            assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
        }
    }

    #[tokio::test]
    async fn pairing_qr_open_ops_vectors_match_handlers() {
        let f = Fixture::new();
        let service = setup(&f);
        let mut cases = Vec::new();
        for (id, params) in [
            ("without-group", json!({"class":"phone"})),
            (
                "named-group",
                json!({"class":"app", "expose_profile":"mobile"}),
            ),
            (
                "unknown-group",
                json!({"class":"phone", "expose_profile":"missing"}),
            ),
        ] {
            let request = json!({"method":crate::PAIRING_QR_OPEN_OPERATION, "params":params});
            let outcome = match service.open(Some(&Principal::Direct), &request).await {
                HandlerOutcome::Response(body) if id != "unknown-group" => {
                    let mut body: Value = serde_json::from_slice(&body).unwrap();
                    let payload =
                        QrPayload::parse(body["qr_payload"].as_str().unwrap(), now_ms() / 1000)
                            .unwrap();
                    assert_eq!(payload.computer_key, f.local.public());
                    assert!(body["window_id"].as_i64().unwrap() > 0);
                    assert_eq!(
                        body["expires_at_ms"].as_u64().unwrap() / 1000,
                        u64::from(payload.expiry_unix)
                    );
                    // Keep the response fields and types, but not the live QR
                    // secret, host name, window counter or clock reading.
                    body["qr_payload"] = json!("<exact QR text>");
                    body["window_id"] = json!(42);
                    body["expires_at_ms"] = json!(1792500300000u64);
                    json!({"response":body})
                }
                HandlerOutcome::Error { code, message } if id == "unknown-group" => {
                    assert_eq!(code, "fed_bad_request");
                    json!({"error":{"code":code,"message":message}})
                }
                other => panic!("unexpected outcome for {id}: {other:?}"),
            };
            cases.push(json!({"id":id,"request":request,"outcome":outcome}));
        }
        let generated = serde_json::to_string_pretty(&json!({"cases":cases})).unwrap() + "\n";
        if let Some(path) = std::env::var_os("WRITE_PAIRING_QR_OPS_VECTORS") {
            std::fs::write(path, generated).unwrap();
        } else {
            let path = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../test-vectors/pairing-qr-ops-v1/ops.json"
            );
            assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
        }
    }

    #[tokio::test]
    async fn open_payload_decodes_and_replaces_prior_window() {
        let f = Fixture::new();
        let service = setup(&f);
        let old = pending(&f);
        let value = json!({"params":{"class":"phone", "expose_profile":"mobile"}});
        let opened = reply(service.open(Some(&Principal::Direct), &value).await);
        let payload =
            QrPayload::parse(opened["qr_payload"].as_str().unwrap(), now_ms() / 1000).unwrap();
        assert_eq!(payload.computer_key, f.local.public());
        let id = opened["window_id"].as_i64().unwrap();
        let row = f.row(id);
        assert_eq!(row.psk, derive_psk(f.local.public(), &payload.secret));
        assert_eq!(row.expires_at_ms, opened["expires_at_ms"]);
        assert_eq!(u64::from(payload.expiry_unix), row.expires_at_ms / 1000);
        assert_eq!(row.class, "phone");
        assert_eq!(row.group.as_deref(), Some("mobile"));
        assert_eq!(f.row(old).state, "expired");
        assert_eq!(row.state, "open");
        for params in [
            json!({"class":"computer","expose_profile":"mobile"}),
            json!({"class":"phone","expose_profile":"absent"}),
            json!({}),
            json!({"class":"phone","expose_profile":"mobile","extra":true}),
        ] {
            assert!(matches!(
                service
                    .open(Some(&Principal::Direct), &json!({"params":params}))
                    .await,
                HandlerOutcome::Error { .. }
            ));
            assert_eq!(
                f.row(id).state,
                "open",
                "invalid open must not cancel a window"
            );
        }
    }

    #[tokio::test]
    async fn malformed_stored_peer_key_cannot_open_a_qr_window() {
        let f = Fixture::new();
        let service = setup(&f);
        let missing = f.dir.join("missing.db");
        assert!(open_managed(
            &missing,
            "phone",
            Some("mobile"),
            None,
            Some("192.168.1.20:43123".parse().unwrap()),
            true
        )
        .is_err());
        assert!(!missing.exists(), "QR open must not create its own store");

        let conn = rusqlite::Connection::open(&f.path).unwrap();
        let insert = |hex: String| {
            conn.execute(
                "INSERT INTO paired_devices (name, public_key_hex, bind_session)
                 VALUES ('corrupt peer', ?1, 'fed-peer-corrupt')",
                [hex],
            )
        };
        assert!(
            insert("ab".repeat(30)).is_err(),
            "the schema rejects short keys"
        );
        assert_eq!(insert("zz".repeat(32)).unwrap(), 1);
        let outcome = service
            .open(
                Some(&Principal::Direct),
                &json!({"params":{"class":"phone","expose_profile":"mobile"}}),
            )
            .await;
        assert!(
            matches!(outcome, HandlerOutcome::ErrorWithDetail { ref code, ref message, ref detail }
            if code == "fed_target_unavailable" && message.contains("device configuration")
                && detail["causes"][0]["code"] == "pairing_failed"),
            "{outcome:?}"
        );
        let windows: i64 = conn
            .query_row("SELECT COUNT(*) FROM qr_pairing_windows", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(
            windows, 0,
            "invalid stored keys must not permit a new window"
        );
    }

    #[tokio::test]
    async fn qr_claim_stores_the_peer_under_its_own_lowercase_hex() {
        let f = Fixture::new();
        let service = setup(&f);
        let opened = reply(
            service
                .open(
                    Some(&Principal::Direct),
                    &json!({"params":{"class":"phone","expose_profile":"mobile"}}),
                )
                .await,
        );
        let id = opened["window_id"].as_i64().unwrap();
        let canonical = f.phone.to_hex();
        let uppercase = canonical.to_ascii_uppercase();
        assert_ne!(uppercase, canonical);
        let peer = PublicKey::from_hex(&uppercase).unwrap();
        assert!(f
            .store
            .qr_claim(id, peer, "192.0.2.1:80", now_ms())
            .unwrap());

        let conn = rusqlite::Connection::open(&f.path).unwrap();
        let stored: String = conn
            .query_row(
                "SELECT peer_pubkey_hex FROM qr_pairing_windows WHERE id = ?1",
                [id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored, canonical);
    }

    #[tokio::test]
    async fn open_unknown_expose_profile_is_bad_request() {
        let f = Fixture::new();
        let service = setup(&f);
        match service
            .open(
                Some(&Principal::Direct),
                &json!({"params":{"class":"phone","expose_profile":"missing"}}),
            )
            .await
        {
            HandlerOutcome::Error { code, message } => {
                assert_eq!(code, "fed_bad_request");
                assert_eq!(message, "unknown expose profile \"missing\"");
            }
            other => panic!("expected unknown-profile bad request, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn open_and_confirm_refuse_non_direct_callers() {
        let f = Fixture::new();
        let service = setup(&f);
        let id = pending(&f);
        for caller in [
            None,
            Some(Principal::Unverified),
            Some(Principal::Reserved {
                module_id: "ck".into(),
            }),
        ] {
            assert_eq!(
                code(watch_id(caller.as_ref(), &json!({"params":{"window_id":id}})).unwrap_err()),
                "fed_not_authorized"
            );
            assert_eq!(code(service.open(caller.as_ref(), &json!({"params":{"class":"phone", "expose_profile":"mobile"}, "principal":"direct"})).await), "fed_not_authorized");
            assert_eq!(
                code(
                    service
                        .confirm_with(
                            caller.as_ref(),
                            &json!({"params":{"window_id":id,"words":WORDS}}),
                            |_| async { panic!("unauthorized caller must not prompt") }
                        )
                        .await
                ),
                "fed_not_authorized"
            );
        }
        assert_eq!(f.row(id).state, "pending");
        assert!(f.store.roster_entry(f.phone).unwrap().is_none());
    }

    #[tokio::test]
    async fn confirm_decline_or_unavailable_leaves_pending_and_approval_grants_once() {
        let f = Fixture::new();
        let service = setup(&f);
        let id = pending(&f);
        let request = json!({"params":{"window_id":id,"words":WORDS}});
        for refusal in [
            OperatorConfirmError::Declined,
            OperatorConfirmError::PresenceUnavailable,
            OperatorConfirmError::PresenceSetupRequired,
        ] {
            let outcome = service
                .confirm_with(Some(&Principal::Direct), &request, |_| async {
                    Err(refusal)
                })
                .await;
            if refusal == OperatorConfirmError::PresenceSetupRequired {
                confirmation::test_support::assert_setup_required(
                    &outcome,
                    "The code stays valid for two minutes after the scan, so you don't have to scan it again.",
                );
            }
            assert_eq!(code(outcome), "fed_operator_confirmation_refused");
            assert_eq!(f.row(id).state, "pending");
            assert!(f.store.roster_entry(f.phone).unwrap().is_none());
        }
        let result = service
            .confirm_with(Some(&Principal::Direct), &request, |summary| async move {
                assert!(summary.contains("Test phone"));
                assert!(!summary.contains(WORDS));
                Ok(())
            })
            .await;
        assert_eq!(reply(result), json!({"result":"granted"}));
        assert_eq!(f.row(id).state, "granted");
        assert!(f.store.roster_entry(f.phone).unwrap().is_some());
        assert_eq!(
            code(
                service
                    .confirm_with(Some(&Principal::Direct), &request, |_| async {
                        panic!("terminal window must not prompt")
                    })
                    .await
            ),
            "fed_pairing_not_pending"
        );
        let conn = rusqlite::Connection::open(&f.path).unwrap();
        let grants: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM fed_audit WHERE decision='granted'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(grants, 1);
    }

    #[tokio::test]
    async fn qr_typed_confirmation_pins_the_window_and_permission_group_revision() {
        let f = Fixture::new();
        let service = setup(&f);
        let id = pending(&f);
        let mut request = json!({"params":{"window_id":id,"words":WORDS}});
        let typed = |_| async { Err(OperatorConfirmError::PresenceUnsupportedPlatform) };
        let offer = |outcome| match outcome {
            HandlerOutcome::ErrorWithDetail { code, detail, .. } => {
                assert_eq!(code, confirmation::TYPED_REQUIRED);
                assert!(detail["summary"]
                    .as_str()
                    .unwrap()
                    .contains("with \"mobile\" access? It can then use sign-ins and keys and confirm things here."));
                detail["confirm"].clone()
            }
            other => panic!("expected typed confirmation, got {other:?}"),
        };
        request["params"]["confirm"] = offer(
            service
                .confirm_with(Some(&Principal::Direct), &request, typed)
                .await,
        );
        f.store
            .edit_device_configuration(|state| {
                state
                    .groups
                    .get_mut("mobile")
                    .unwrap()
                    .expose
                    .push(json!({"module":"notes","tool":"read"}));
                Ok(())
            })
            .unwrap();
        assert_eq!(
            code(
                service
                    .confirm_with(Some(&Principal::Direct), &request, typed)
                    .await
            ),
            confirmation::STALE
        );
        assert_eq!(f.row(id).state, "pending");
        assert!(f.store.roster_entry(f.phone).unwrap().is_none());
        request["params"].as_object_mut().unwrap().remove("confirm");
        request["params"]["confirm"] = offer(
            service
                .confirm_with(Some(&Principal::Direct), &request, typed)
                .await,
        );
        assert_eq!(
            reply(
                service
                    .confirm_cancellable_with(
                        Some(&Principal::Direct),
                        &request,
                        |summary| async move {
                            confirmation::test_support::assert_enrollment_matches(
                                &summary,
                                std::convert::identity,
                            );
                            Err(OperatorConfirmError::PresenceUnsupportedPlatform)
                        },
                        std::future::pending(),
                    )
                    .await
            ),
            json!({"result":"granted"})
        );
        assert_eq!(
            code(
                service
                    .confirm_with(Some(&Principal::Direct), &request, typed)
                    .await
            ),
            confirmation::STALE
        );
    }

    /// Pairing a device must reach the daemon as an `operator.confirm` with
    /// kind "enrollment", the kind the daemon always prompts for, rather than
    /// an untyped confirmation. Driven through the real `confirm` and the
    /// SDK's serve path so the request bytes the module sends are checked.
    #[tokio::test]
    async fn confirm_asks_the_operator_with_kind_enrollment() {
        use subc_client_rs::test_support::{
            BindIdentity, FrameType, ModuleHarness, OperatorAnswer, RouteTarget,
        };
        use subc_client_rs::{async_trait, ModuleHandler, RouteBindRequest};
        use subc_protocol::session::OperatorConfirmKind;

        struct Confirmer {
            service: Arc<PairingQr>,
            handle: ModuleHandle,
        }
        #[async_trait]
        impl ModuleHandler for Confirmer {
            async fn handle(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
                let value: Value = serde_json::from_slice(&body).unwrap();
                self.service
                    .confirm(
                        Some(&Principal::Direct),
                        &value,
                        &self.handle,
                        &ctx.route_handle(),
                        &ctx,
                    )
                    .await
            }
        }

        let f = Fixture::new();
        let service = setup(&f);
        let id = pending(&f);
        let mut module = ModuleHarness::start(
            |handle| Confirmer {
                service: Arc::clone(&service),
                handle,
            },
            [OperatorAnswer::Confirmed],
        )
        .await;
        let route = module
            .bind_route(RouteBindRequest::new(
                RouteHandle::detached(7, 3),
                RouteTarget::ManagementSurface {
                    module_id: "callosum".into(),
                },
                BindIdentity::new("test", "test"),
            ))
            .await;
        let body = json!({"params":{"window_id":id,"words":WORDS}});
        let corr = module
            .send_request(route, serde_json::to_vec(&body).unwrap())
            .await;
        let answer = module.read_reply(route, corr).await;
        assert_eq!(answer.header.ty, FrameType::Response, "{answer:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&answer.body).unwrap(),
            json!({"result":"granted"})
        );
        let requests: Vec<_> = module.confirm_requests().map(|(_, r)| r).collect();
        assert_eq!(requests.len(), 1, "exactly one operator prompt");
        assert_eq!(requests[0].kind, Some(OperatorConfirmKind::Enrollment));
        assert_eq!(requests[0].operation, None);
        assert_eq!(requests[0].approver_pairing, None);
        assert_eq!(requests[0].approver_key, None);
        assert_eq!((requests[0].route_channel, requests[0].route_epoch), (7, 3));
        module.shutdown().await;
        assert_eq!(f.row(id).state, "granted");
    }

    #[tokio::test]
    async fn backoff_refusal_retains_pending_and_optional_retry_after() {
        let f = Fixture::new();
        let service = setup(&f);
        let id = pending(&f);
        let request = json!({"params":{"window_id":id,"words":WORDS}});
        for retry_after_ms in [Some(12_345), Some(0), None] {
            let outcome = service
                .confirm_with(Some(&Principal::Direct), &request, |_| async {
                    Err(OperatorConfirmError::Backoff { retry_after_ms })
                })
                .await;
            match (retry_after_ms, outcome) {
                (Some(ms), HandlerOutcome::ErrorWithDetail { code, detail, .. }) => {
                    assert_eq!(code, "fed_operator_confirmation_backoff");
                    assert_eq!(detail, json!({"reason":"declined","retry_after_ms":ms}));
                }
                (None, HandlerOutcome::ErrorWithDetail { code, detail, .. }) => {
                    assert_eq!(code, "fed_operator_confirmation_backoff");
                    assert_eq!(detail, json!({"reason":"declined"}));
                }
                (_, other) => {
                    panic!("expected distinct backoff with optional detail, got {other:?}")
                }
            }
            assert_eq!(f.row(id).state, "pending");
            assert!(f.store.roster_entry(f.phone).unwrap().is_none());
            assert!(f.store.device_configuration().unwrap().devices.is_empty());
        }
        assert_eq!(
            reply(
                service
                    .confirm_with(Some(&Principal::Direct), &request, |_| async { Ok(()) })
                    .await
            ),
            json!({"result":"granted"})
        );
    }

    #[tokio::test]
    async fn watch_in_process_pairing_grants_or_declines_without_words() {
        use crate::{qr_pairing::TrialLimits, runtime::qr_pairing_tests::Phone};
        use fed_core::pairing::{declined_frame, granted_frame};
        for approve_words in [true, false] {
            let f = Fixture::new();
            let service = setup(&f);
            let id = f.open();
            let (addr, shutdown, listener, _) = f.listener(TrialLimits::default()).await;
            let (tx, mut rx) = tokio::sync::mpsc::channel(8);
            let watch_service = service.clone();
            let watch = tokio::spawn(async move {
                watch_service
                    .watch_loop(id, |notice| {
                        let tx = tx.clone();
                        async move { tx.send(notice).await.is_ok() }
                    })
                    .await
            });
            let mut notices = vec![next_notice(&mut rx).await];
            assert_eq!(notices[0], json!({"state":"open"}));
            let mut phone = Phone::dial(&f, addr).await;
            notices.push(next_notice(&mut rx).await);
            assert_eq!(notices[1]["state"], "claimed");
            assert_eq!(notices[1]["device_name"], "Test phone");
            assert_eq!(notices[1]["fingerprint"], f.phone.fingerprint());
            assert_eq!(notices[1]["source_addr"], "127.0.0.1");
            let words = if approve_words {
                &phone.words
            } else {
                "wrong four words here"
            };
            let result = reply(
                service
                    .confirm_with(
                        Some(&Principal::Direct),
                        &json!({"params":{"window_id":id,"words":words}}),
                        |_| async { Ok(()) },
                    )
                    .await,
            );
            assert_eq!(
                result["result"],
                if approve_words { "granted" } else { "mismatch" }
            );
            notices.push(next_notice(&mut rx).await);
            assert_eq!(
                notices[2],
                if approve_words {
                    json!({"state":"granted"})
                } else {
                    json!({"state":"declined", "causes":[{
                        "code":"pairing_declined", "group":"permission", "values":{"where":"unknown"}
                    }]})
                }
            );
            assert!(matches!(watch.await.unwrap(), HandlerOutcome::Streamed));
            assert!(
                rx.recv().await.is_none(),
                "exactly one terminal notice then end"
            );
            assert_no_words(&notices, &phone.words);
            if approve_words {
                phone.result(&granted_frame()).await;
            } else {
                phone.result(&declined_frame()).await;
            }
            shutdown.cancel();
            listener.await.unwrap();
        }
    }

    async fn next_notice(rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>) -> Value {
        let bytes = tokio::time::timeout(std::time::Duration::from_secs(30), rx.recv())
            .await
            .unwrap()
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn assert_no_words(notices: &[Value], words: &str) {
        for notice in notices {
            let text = notice.to_string();
            assert!(!text.contains(words), "confirmation words must not be sent");
            assert!(notice.get("words").is_none());
            assert!(notice.get("words_hash").is_none());
            assert!(notice.get("psk").is_none());
            let fields: Vec<_> = notice
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            let expected = if notice["state"] == "claimed" {
                vec!["device_name", "fingerprint", "source_addr", "state"]
            } else if notice["state"] == "foreign_attempt" {
                vec!["source_addr", "state"]
            } else if notice["state"] == "declined" {
                vec!["causes", "state"]
            } else {
                vec!["state"]
            };
            assert_eq!(
                fields, expected,
                "notice fields are an explicit public projection"
            );
        }
    }

    #[test]
    fn watch_deduplicates_foreign_sources_and_hides_intermediate_claim() {
        let f = Fixture::new();
        let id = f.open();
        let mut notices = Notices::default();
        assert_eq!(notices.update(&f.row(id), vec![]), vec![Notice::Open]);
        assert!(notices.update(&f.row(id), vec![]).is_empty());
        let source = "192.0.2.9:7000".to_string();
        assert_eq!(
            notices.update(&f.row(id), vec![source.clone(), source.clone()]),
            vec![Notice::ForeignAttempt {
                source_addr: "192.0.2.9".into()
            }]
        );
        assert!(notices.update(&f.row(id), vec![source]).is_empty());
        assert!(f
            .store
            .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
            .unwrap());
        assert!(notices.update(&f.row(id), vec![]).is_empty());
        let mut terminal = f.row(id);
        terminal.state = "expired".into();
        assert_eq!(notices.update(&terminal, vec![]), vec![Notice::Expired]);
        assert!(notices.update(&terminal, vec![]).is_empty());
    }

    #[tokio::test]
    async fn confirmation_summary_filters_account_device_name() {
        let f = Fixture::new();
        let service = setup(&f);
        let id = pending(&f);
        rusqlite::Connection::open(&f.path)
            .unwrap()
            .execute(
                "UPDATE qr_pairing_windows SET device_name=?1, expose_group=?2 WHERE id=?3",
                rusqlite::params!["i\u{202e}Phone\n\u{1b}[31m", "mobile\n\u{1b}[31m", id],
            )
            .unwrap();
        let key = f.phone.fingerprint();
        assert_eq!(
            code(
                service
                    .confirm_with(
                        Some(&Principal::Direct),
                        &json!({"params":{"window_id":id,"words":WORDS}}),
                        |summary| async move {
                            assert_eq!(
                                summary,
                                format!(
                                    "Pair \"iPhone[31m\" (key {} {}) as a phone with \"mobile[31m\" access? It can then use sign-ins and keys and confirm things here.",
                                    &key[..4],
                                    &key[4..8]
                                )
                            );
                            Err(OperatorConfirmError::Declined)
                        }
                    )
                    .await
            ),
            "fed_operator_confirmation_refused"
        );
    }

    #[tokio::test]
    async fn mismatch_declines_and_non_pending_never_prompts() {
        let f = Fixture::new();
        let service = setup(&f);
        let id = f.open();
        let request = json!({"params":{"window_id":id,"words":"wrong four words here"}});
        assert_eq!(
            code(
                service
                    .confirm_with(Some(&Principal::Direct), &request, |_| async {
                        panic!("open window must not prompt")
                    })
                    .await
            ),
            "fed_pairing_not_pending"
        );
        assert!(f
            .store
            .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
            .unwrap());
        f.store
            .qr_pending(id, &typed_words_audit_hash(WORDS))
            .unwrap();
        assert_eq!(
            reply(
                service
                    .confirm_with(Some(&Principal::Direct), &request, |_| async { Ok(()) })
                    .await
            ),
            json!({"result":"mismatch", "causes":[{"code":"words_wrong", "group":"input"}]})
        );
        assert_eq!(f.row(id).state, "declined");
        assert!(f.store.roster_entry(f.phone).unwrap().is_none());
    }

    fn cancel_req(id: i64) -> Value {
        json!({"method": crate::PAIRING_QR_CANCEL_OPERATION, "params": {"window_id": id}})
    }

    async fn cancel_window(service: &Arc<PairingQr>, id: i64) -> HandlerOutcome {
        service
            .cancel(Some(&Principal::Direct), &cancel_req(id))
            .await
    }

    fn qr_audit_decisions(f: &Fixture) -> Vec<String> {
        rusqlite::Connection::open(&f.path)
            .unwrap()
            .prepare("SELECT decision FROM fed_audit WHERE tool = 'pair_qr' ORDER BY row_id")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    async fn next_value(rx: &mut tokio::sync::mpsc::UnboundedReceiver<Value>) -> Value {
        tokio::time::timeout(std::time::Duration::from_secs(30), rx.recv())
            .await
            .expect("watch notice within 30 s")
            .expect("watch channel open")
    }

    fn assert_roster_ungranted(f: &Fixture) {
        assert!(!f
            .store
            .roster_entry(f.phone)
            .unwrap()
            .is_some_and(|row| row.effective_verified()));
    }

    #[derive(Debug)]
    enum PhoneProbe {
        ClosedEarly,
        ResultFrame(Vec<u8>),
    }

    /// Dial window `id`'s listener with the fixture's QR secret and read what a
    /// phone would see, without panicking when the code is refused before msg2.
    async fn phone_attempt(f: &Fixture, addr: SocketAddr) -> PhoneProbe {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let private: [u8; 32] = std::array::from_fn(|i| i as u8);
        let psk = derive_psk(f.local.public(), &f.secret);
        let mut hs = snow::Builder::new(fed_core::pairing::PAIRING_PATTERN.parse().unwrap())
            .prologue(b"subc-fed/1")
            .unwrap()
            .local_private_key(&private)
            .unwrap()
            .remote_public_key(f.local.public().as_bytes())
            .unwrap()
            .psk(1, &psk)
            .unwrap()
            .build_initiator()
            .unwrap();
        let mut msg1 = vec![0u8; 96];
        hs.write_message(&[], &mut msg1).unwrap();
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut framed = (msg1.len() as u32).to_le_bytes().to_vec();
        framed.extend_from_slice(&msg1);
        stream.write_all(&framed).await.unwrap();

        let first_len =
            tokio::time::timeout(std::time::Duration::from_secs(30), stream.read_u32_le()).await;
        let Ok(Ok(48)) = first_len else {
            return PhoneProbe::ClosedEarly;
        };
        let mut msg2 = [0u8; 48];
        if !matches!(
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                stream.read_exact(&mut msg2),
            )
            .await,
            Ok(Ok(_))
        ) {
            return PhoneProbe::ClosedEarly;
        }
        hs.read_message(&msg2, &mut []).expect("valid Noise msg2");
        let mut transport = hs.into_transport_mode().unwrap();
        let len = tokio::time::timeout(std::time::Duration::from_secs(30), stream.read_u32_le())
            .await
            .expect("pairing result within 30 s")
            .expect("pairing result frame length");
        assert!((0..65536).contains(&len), "unexpected frame length {len}");
        let mut ct = vec![0u8; len as usize];
        stream.read_exact(&mut ct).await.unwrap();
        let mut plain = vec![0u8; ct.len()];
        let n = transport.read_message(&ct, &mut plain).unwrap();
        PhoneProbe::ResultFrame(plain[..n].to_vec())
    }

    #[tokio::test]
    async fn pairing_qr_cancel_open_window_erases_secret_and_ends_watch_declined() {
        use crate::qr_pairing::TrialLimits;
        let f = Fixture::new();
        let service = setup(&f);
        let opened = reply(
            service
                .open(
                    Some(&Principal::Direct),
                    &json!({"params":{"class":"phone"}}),
                )
                .await,
        );
        let id = opened["window_id"].as_i64().unwrap();
        let payload =
            QrPayload::parse(opened["qr_payload"].as_str().unwrap(), now_ms() / 1000).unwrap();
        assert_ne!(payload.secret, [0u8; 32]);
        assert_eq!(f.row(id).psk, derive_psk(f.local.public(), &payload.secret));
        assert_eq!(f.row(id).state, "open");

        let (watch_task, mut notices) = start_watch(&service, id);
        assert_eq!(next_value(&mut notices).await, json!({"state":"open"}));

        assert_eq!(
            reply(cancel_window(&service, id).await),
            json!({"result":"cancelled"})
        );
        let row = f.row(id);
        assert_eq!(row.state, "declined");
        assert_eq!(row.psk, [0u8; 32], "secret erased as on expiry");

        // The code cannot be used from that moment, in the store or over TCP.
        assert!(f.store.qr_trial_window(now_ms()).unwrap().is_none());
        assert!(!f
            .store
            .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
            .unwrap());
        let (addr, shutdown, listener, _) = f.listener(TrialLimits::default()).await;
        assert!(matches!(
            phone_attempt(&f, addr).await,
            PhoneProbe::ClosedEarly
        ));
        shutdown.cancel();
        listener.await.unwrap();

        assert_eq!(
            next_value(&mut notices).await,
            json!({"state":"declined",
            "causes":[{"code":"pairing_declined", "group":"permission", "values":{"where":"unknown"}}]})
        );
        assert!(matches!(
            tokio::time::timeout(std::time::Duration::from_secs(30), watch_task)
                .await
                .unwrap()
                .unwrap(),
            HandlerOutcome::Streamed
        ));
        assert!(notices.recv().await.is_none());
        assert_roster_ungranted(&f);
        assert_eq!(qr_audit_decisions(&f), vec!["declined"]);
    }

    #[tokio::test]
    async fn pairing_qr_cancel_claimed_window_declines_and_ends_watch_declined() {
        let f = Fixture::new();
        let service = setup(&f);
        let id = f.open();
        assert!(f
            .store
            .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
            .unwrap());
        assert_eq!(f.row(id).state, "claimed");
        let (watch_task, mut notices) = start_watch(&service, id);

        assert_eq!(
            reply(cancel_window(&service, id).await),
            json!({"result":"cancelled"})
        );
        assert_eq!(f.row(id).state, "declined");
        assert_eq!(f.row(id).psk, [0u8; 32]);
        assert_eq!(
            next_value(&mut notices).await,
            json!({"state":"declined",
            "causes":[{"code":"pairing_declined", "group":"permission", "values":{"where":"unknown"}}]})
        );
        assert!(matches!(
            tokio::time::timeout(std::time::Duration::from_secs(30), watch_task)
                .await
                .unwrap()
                .unwrap(),
            HandlerOutcome::Streamed
        ));
        assert!(notices.recv().await.is_none());
        // A phone stuck between claim and pending can never advance to pending.
        assert!(!f
            .store
            .qr_pending(id, &typed_words_audit_hash(WORDS))
            .unwrap());
        assert_roster_ungranted(&f);
        assert_eq!(qr_audit_decisions(&f), vec!["declined"]);
    }

    #[tokio::test]
    async fn pairing_qr_cancel_pending_window_tells_phone_and_watch_declined() {
        use crate::{qr_pairing::TrialLimits, runtime::qr_pairing_tests::Phone};
        use fed_core::pairing::declined_frame;
        let f = Fixture::new();
        let service = setup(&f);
        let id = f.open();
        let (addr, shutdown, listener, _) = f.listener(TrialLimits::default()).await;
        let (watch_task, mut notices) = start_watch(&service, id);
        assert_eq!(next_value(&mut notices).await, json!({"state":"open"}));

        let mut phone = Phone::dial(&f, addr).await;
        let claimed = next_value(&mut notices).await;
        assert_eq!(claimed["state"], "claimed");
        assert_eq!(f.row(id).state, "pending");

        assert_eq!(
            reply(cancel_window(&service, id).await),
            json!({"result":"cancelled"})
        );
        assert_eq!(
            next_value(&mut notices).await,
            json!({"state":"declined",
            "causes":[{"code":"pairing_declined", "group":"permission", "values":{"where":"unknown"}}]})
        );
        assert!(matches!(
            tokio::time::timeout(std::time::Duration::from_secs(30), watch_task)
                .await
                .unwrap()
                .unwrap(),
            HandlerOutcome::Streamed
        ));
        assert!(notices.recv().await.is_none());
        // The phone receives the exact declined frame blank words send.
        phone.result(&declined_frame()).await;
        assert_no_words(&[claimed], &phone.words);
        assert_eq!(f.row(id).state, "declined");
        assert_roster_ungranted(&f);
        assert_eq!(qr_audit_decisions(&f), vec!["declined"]);

        // Confirming afterwards does not prompt again and changes nothing.
        assert_eq!(
            code(
                service
                    .confirm_with(
                        Some(&Principal::Direct),
                        &json!({"params":{"window_id":id,"words":phone.words}}),
                        |_| async { panic!("cancelled window must not prompt") },
                    )
                    .await,
            ),
            "fed_pairing_not_pending"
        );
        assert_eq!(qr_audit_decisions(&f), vec!["declined"]);
        shutdown.cancel();
        listener.await.unwrap();
    }

    #[tokio::test]
    async fn pairing_qr_cancel_already_ended_and_unknown_windows_change_nothing() {
        let f = Fixture::new();
        let service = setup(&f);

        // Granted: never taken back, no new audit row.
        let granted = pending(&f);
        assert_eq!(
            reply(
                service
                    .confirm_with(
                        Some(&Principal::Direct),
                        &json!({"params":{"window_id":granted,"words":WORDS}}),
                        |_| async { Ok(()) },
                    )
                    .await,
            ),
            json!({"result":"granted"})
        );
        let audit_after_grant = qr_audit_decisions(&f);
        assert_eq!(audit_after_grant, vec!["granted"]);
        assert_eq!(
            code(cancel_window(&service, granted).await),
            "fed_pairing_not_pending"
        );
        assert_eq!(f.row(granted).state, "granted");
        assert!(f
            .store
            .roster_entry(f.phone)
            .unwrap()
            .is_some_and(|row| row.effective_verified()));
        assert_eq!(qr_audit_decisions(&f), audit_after_grant);

        // Declined (via cancel once, and via store decline once): a second
        // cancel answers fed_pairing_not_pending and writes no second audit row.
        let cancelled_once = f.open();
        assert_eq!(
            reply(cancel_window(&service, cancelled_once).await),
            json!({"result":"cancelled"})
        );
        let before_second = qr_audit_decisions(&f).len();
        assert_eq!(
            code(cancel_window(&service, cancelled_once).await),
            "fed_pairing_not_pending"
        );
        assert_eq!(f.row(cancelled_once).state, "declined");
        assert_eq!(qr_audit_decisions(&f).len(), before_second);

        let declined_by_cli = f.open();
        assert!(f
            .store
            .qr_claim(declined_by_cli, f.phone, "192.0.2.1:80", now_ms())
            .unwrap());
        crate::store::qr_cli_decline(&f.path, declined_by_cli, now_ms()).unwrap();
        let before = qr_audit_decisions(&f).len();
        assert_eq!(
            code(cancel_window(&service, declined_by_cli).await),
            "fed_pairing_not_pending"
        );
        assert_eq!(f.row(declined_by_cli).state, "declined");
        assert_eq!(qr_audit_decisions(&f).len(), before);

        // Expired on the clock and already retired in the store.
        let expired_settled = f.open();
        assert!(f
            .store
            .qr_settle_due_windows(now_ms() + crate::store::QR_WINDOW_MS + 1)
            .unwrap());
        assert_eq!(f.row(expired_settled).state, "expired");
        let before = qr_audit_decisions(&f).len();
        assert_eq!(
            code(cancel_window(&service, expired_settled).await),
            "fed_pairing_not_pending"
        );
        assert_eq!(f.row(expired_settled).state, "expired");
        assert_eq!(qr_audit_decisions(&f).len(), before);

        // Past its deadline but not yet retired: retired as expired, not as a cancel.
        let overdue = f.open();
        rusqlite::Connection::open(&f.path)
            .unwrap()
            .execute(
                "UPDATE qr_pairing_windows SET expires_at_ms = ?1 WHERE id = ?2",
                rusqlite::params![now_ms() as i64 - 1, overdue],
            )
            .unwrap();
        let before_decisions = qr_audit_decisions(&f);
        assert_eq!(
            code(cancel_window(&service, overdue).await),
            "fed_pairing_not_pending"
        );
        assert_eq!(f.row(overdue).state, "expired");
        let after_decisions = qr_audit_decisions(&f);
        assert_eq!(after_decisions.len(), before_decisions.len() + 1);
        assert_eq!(after_decisions.last().map(String::as_str), Some("expired"));

        // Unknown window id.
        let before = qr_audit_decisions(&f);
        assert_eq!(
            code(cancel_window(&service, 999_999_999).await),
            "fed_pairing_not_found"
        );
        assert_eq!(qr_audit_decisions(&f), before);
    }

    #[tokio::test]
    async fn pairing_qr_cancel_refuses_other_callers_and_non_strict_params() {
        let f = Fixture::new();
        let service = setup(&f);
        let opened = reply(
            service
                .open(
                    Some(&Principal::Direct),
                    &json!({"params":{"class":"phone"}}),
                )
                .await,
        );
        let id = opened["window_id"].as_i64().unwrap();
        let original_psk = f.row(id).psk;

        for caller in [
            None,
            Some(Principal::Unverified),
            Some(Principal::Reserved {
                module_id: "another-module".into(),
            }),
            Some(Principal::Reserved {
                module_id: "callosum".into(),
            }),
        ] {
            let outcome = service
                .cancel(
                    caller.as_ref(),
                    &json!({"method":crate::PAIRING_QR_CANCEL_OPERATION,"params":{"window_id":id},"principal":"direct"}),
                )
                .await;
            assert_eq!(code(outcome), "fed_not_authorized");
        }

        for params in [
            json!({}),
            json!({"window_id":"42"}),
            json!({"window_id":1.5}),
            json!({"window_id":true}),
            json!({"window_id":id,"extra":true}),
            json!({"window_id":id,"words":WORDS}),
            Value::Null,
            json!([id]),
            json!(id),
        ] {
            assert_eq!(
                code(
                    service
                        .cancel(Some(&Principal::Direct), &json!({"params":params}))
                        .await,
                ),
                "fed_bad_request",
                "params {params}"
            );
        }
        assert_eq!(
            code(
                service
                    .cancel(
                        Some(&Principal::Direct),
                        &json!({"method":crate::PAIRING_QR_CANCEL_OPERATION})
                    )
                    .await,
            ),
            "fed_bad_request",
            "missing params object is refused"
        );

        assert_eq!(f.row(id).state, "open");
        assert_eq!(f.row(id).psk, original_psk);
        assert!(qr_audit_decisions(&f).is_empty());
    }

    /// Real `PairingQr::confirm` with a system prompt left unanswered by the
    /// daemon: `pairing_qr_cancel` wins, the prompt future is dropped, the
    /// confirmation answers `fed_pairing_not_pending` and the watch ends
    /// `declined`.
    #[tokio::test]
    async fn pairing_qr_cancel_while_prompt_open_withdraws_prompt_and_confirmation_fails() {
        use subc_client_rs::{
            async_trait,
            test_support::{BindIdentity, FrameType, ModuleHarness, OperatorAnswer},
            ModuleHandler, RouteBindRequest,
        };

        struct PromptPairing {
            service: Arc<PairingQr>,
            handle: ModuleHandle,
        }
        #[async_trait]
        impl ModuleHandler for PromptPairing {
            async fn handle(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
                let value: Value = serde_json::from_slice(&body).unwrap();
                match value["method"].as_str() {
                    Some(crate::PAIRING_QR_CONFIRM_OPERATION) => {
                        self.service
                            .confirm(
                                Some(&Principal::Direct),
                                &value,
                                &self.handle,
                                &ctx.route_handle(),
                                &ctx,
                            )
                            .await
                    }
                    Some(crate::PAIRING_QR_CANCEL_OPERATION) => {
                        self.service.cancel(Some(&Principal::Direct), &value).await
                    }
                    other => panic!("unexpected method {other:?}"),
                }
            }
        }

        let f = Fixture::new();
        let service = setup(&f);
        let id = pending(&f);
        let handler_service = Arc::clone(&service);
        let mut module = ModuleHarness::start(
            move |handle| PromptPairing {
                service: handler_service,
                handle,
            },
            [OperatorAnswer::NoAnswer],
        )
        .await;
        let confirm_route = module
            .bind_route(RouteBindRequest::new(
                RouteHandle::detached(31, 1),
                subc_protocol::RouteTarget::ManagementSurface {
                    module_id: "callosum".into(),
                },
                BindIdentity::new("test", "test"),
            ))
            .await;
        let cancel_route = module
            .bind_route(RouteBindRequest::new(
                RouteHandle::detached(32, 1),
                subc_protocol::RouteTarget::ManagementSurface {
                    module_id: "callosum".into(),
                },
                BindIdentity::new("test", "test"),
            ))
            .await;
        let (watch_task, mut notices) = start_watch(&service, id);
        assert_eq!(next_value(&mut notices).await["state"], "claimed");

        let confirm_corr = module
            .send_request(
                confirm_route,
                serde_json::to_vec(&json!({
                    "method": crate::PAIRING_QR_CONFIRM_OPERATION,
                    "params": {"window_id": id, "words": WORDS},
                }))
                .unwrap(),
            )
            .await;
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            loop {
                let frame = module.next_frame().await.expect("prompt request frame");
                if frame.header.channel == 0 && frame.header.ty == FrameType::Request {
                    break;
                }
            }
        })
        .await
        .expect("prompt opened within 30 s");
        assert_eq!(module.confirm_requests().count(), 1);
        assert!(
            module.observed_frames().iter().all(|frame| {
                !(frame.header.channel == confirm_route.channel
                    && frame.header.epoch == confirm_route.epoch
                    && frame.header.corr == confirm_corr
                    && matches!(frame.header.ty, FrameType::Response | FrameType::Error))
            }),
            "confirmation must still be waiting on its prompt"
        );

        let cancel_corr = module
            .send_request(cancel_route, serde_json::to_vec(&cancel_req(id)).unwrap())
            .await;
        let cancel_reply = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            module.read_reply(cancel_route, cancel_corr),
        )
        .await
        .expect("cancel answered within 30 s");
        assert_eq!(cancel_reply.header.ty, FrameType::Response);
        assert_eq!(
            serde_json::from_slice::<Value>(&cancel_reply.body).unwrap(),
            json!({"result":"cancelled"})
        );

        let confirm_reply = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            module.read_reply(confirm_route, confirm_corr),
        )
        .await
        .expect("cancel withdraws the open prompt so confirm answers within 30 s");
        assert_eq!(confirm_reply.header.ty, FrameType::Error);
        assert_eq!(
            serde_json::from_slice::<Value>(&confirm_reply.body).unwrap()["code"],
            "fed_pairing_not_pending"
        );
        assert_eq!(module.confirm_requests().count(), 1, "never re-prompted");

        assert_eq!(
            next_value(&mut notices).await,
            json!({"state":"declined",
            "causes":[{"code":"pairing_declined", "group":"permission", "values":{"where":"unknown"}}]})
        );
        assert!(matches!(
            tokio::time::timeout(std::time::Duration::from_secs(30), watch_task)
                .await
                .unwrap()
                .unwrap(),
            HandlerOutcome::Streamed
        ));
        assert_eq!(f.row(id).state, "declined");
        assert_roster_ungranted(&f);
        assert_eq!(qr_audit_decisions(&f), vec!["declined"]);
        module.shutdown().await;
    }

    /// Approved and queued for commit: cancel and commit serialize on the
    /// commit lock, so a commit that holds it first grants and cancel answers
    /// `fed_pairing_not_pending` without undoing the grant.
    #[tokio::test]
    async fn pairing_qr_cancel_after_approval_in_commit_never_undoes_grant() {
        let f = Fixture::new();
        let service = setup(&f);
        let id = pending(&f);
        let held = service.confirms.clone().lock_owned().await;
        let (approved, approved_rx) = tokio::sync::oneshot::channel();
        let confirm_task = tokio::spawn({
            let service = Arc::clone(&service);
            async move {
                service
                    .confirm_with(
                        Some(&Principal::Direct),
                        &json!({"params":{"window_id":id,"words":WORDS}}),
                        move |_| async move {
                            approved.send(()).unwrap();
                            Ok(())
                        },
                    )
                    .await
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(30), approved_rx)
            .await
            .expect("operator approved within 30 s")
            .unwrap();
        // The third strong owner is the approved confirmation's lock future,
        // already queued on the FIFO commit mutex.
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            while Arc::strong_count(&service.confirms) < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("confirmation queued for commit lock");

        let cancel_task = tokio::spawn({
            let service = Arc::clone(&service);
            async move { cancel_window(&service, id).await }
        });
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            while Arc::strong_count(&service.confirms) < 4 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancel queued behind commit lock");
        assert!(!confirm_task.is_finished());
        assert!(!cancel_task.is_finished());
        assert_eq!(f.row(id).state, "pending");

        drop(held);
        let confirm_outcome =
            tokio::time::timeout(std::time::Duration::from_secs(30), confirm_task)
                .await
                .expect("commit finished within 30 s")
                .unwrap();
        let cancel_outcome = tokio::time::timeout(std::time::Duration::from_secs(30), cancel_task)
            .await
            .expect("cancel finished within 30 s")
            .unwrap();
        assert_eq!(reply(confirm_outcome), json!({"result":"granted"}));
        assert_eq!(code(cancel_outcome), "fed_pairing_not_pending");
        assert_eq!(f.row(id).state, "granted");
        assert!(f
            .store
            .roster_entry(f.phone)
            .unwrap()
            .is_some_and(|row| row.effective_verified()));
        assert_eq!(qr_audit_decisions(&f), vec!["granted"]);
    }

    /// Concurrent cancels: exactly one cancels the window and writes the one
    /// audit row; the rest answer `fed_pairing_not_pending`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pairing_qr_cancel_simultaneous_cancels_write_one_audit_row() {
        for pending_state in [false, true] {
            let f = Fixture::new();
            let service = setup(&f);
            let id = if pending_state { pending(&f) } else { f.open() };
            let before = qr_audit_decisions(&f).len();
            let barrier = Arc::new(tokio::sync::Barrier::new(12));
            let mut tasks = Vec::new();
            for _ in 0..12 {
                let service = Arc::clone(&service);
                let barrier = Arc::clone(&barrier);
                tasks.push(tokio::spawn(async move {
                    barrier.wait().await;
                    service
                        .cancel(Some(&Principal::Direct), &cancel_req(id))
                        .await
                }));
            }
            let mut cancelled = 0;
            let mut not_pending = 0;
            for task in tasks {
                let outcome = tokio::time::timeout(std::time::Duration::from_secs(30), task)
                    .await
                    .unwrap()
                    .unwrap();
                match outcome {
                    HandlerOutcome::Response(body) => {
                        assert_eq!(
                            serde_json::from_slice::<Value>(&body).unwrap(),
                            json!({"result":"cancelled"})
                        );
                        cancelled += 1;
                    }
                    HandlerOutcome::ErrorWithDetail {
                        ref code,
                        ref detail,
                        ..
                    } if code == "fed_pairing_not_pending"
                        && detail["causes"][0]["code"] == "pairing_over" =>
                    {
                        not_pending += 1;
                    }
                    other => panic!("unexpected cancel outcome {other:?}"),
                }
            }
            assert_eq!((cancelled, not_pending), (1, 11));
            assert_eq!(f.row(id).state, "declined");
            assert_eq!(f.row(id).psk, [0u8; 32]);
            let after = qr_audit_decisions(&f);
            assert_eq!(after.len(), before + 1);
            assert_eq!(after.last().map(String::as_str), Some("declined"));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pairing_qr_cancel_claim_and_cancel_either_order_never_both() {
        // Order 1: cancel lands first -> claim fails and code is dead.
        {
            let f = Fixture::new();
            let service = setup(&f);
            let id = f.open();
            assert_eq!(
                reply(cancel_window(&service, id).await),
                json!({"result":"cancelled"})
            );
            assert!(!f
                .store
                .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
                .unwrap());
            let row = f.row(id);
            assert_eq!(row.state, "declined");
            assert_eq!(row.psk, [0u8; 32]);
            assert!(row.peer.is_none(), "a refused claim never writes a peer");
            assert_eq!(qr_audit_decisions(&f), vec!["declined"]);
        }

        // Order 2: claim lands first -> cancel declines the claimed window,
        // and neither confirmation nor pending transition nor re-claim works.
        {
            let f = Fixture::new();
            let service = setup(&f);
            let id = f.open();
            assert!(f
                .store
                .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
                .unwrap());
            assert_eq!(
                reply(cancel_window(&service, id).await),
                json!({"result":"cancelled"})
            );
            assert_eq!(f.row(id).state, "declined");
            assert_eq!(f.row(id).psk, [0u8; 32]);
            assert!(!f
                .store
                .qr_pending(id, &typed_words_audit_hash(WORDS))
                .unwrap());
            assert!(!f
                .store
                .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
                .unwrap());
            assert_eq!(
                code(
                    service
                        .confirm_with(
                            Some(&Principal::Direct),
                            &json!({"params":{"window_id":id,"words":WORDS}}),
                            |_| async { panic!("cancelled window must not prompt") },
                        )
                        .await,
                ),
                "fed_pairing_not_pending"
            );
            assert_roster_ungranted(&f);
            assert_eq!(qr_audit_decisions(&f), vec!["declined"]);
        }

        // At the same moment: one serial order wins; both never take effect.
        let f = Fixture::new();
        let service = setup(&f);
        for _ in 0..48 {
            let id = f.open();
            let audit_before = qr_audit_decisions(&f).len();
            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let claim = tokio::spawn({
                let store = Arc::clone(&f.store);
                let barrier = Arc::clone(&barrier);
                let phone = f.phone;
                async move {
                    barrier.wait().await;
                    tokio::task::spawn_blocking(move || {
                        store.qr_claim(id, phone, "192.0.2.1:80", now_ms()).unwrap()
                    })
                    .await
                    .unwrap()
                }
            });
            let cancel = tokio::spawn({
                let service = Arc::clone(&service);
                let barrier = Arc::clone(&barrier);
                async move {
                    barrier.wait().await;
                    cancel_window(&service, id).await
                }
            });
            let claimed = claim.await.unwrap();
            let cancel_outcome = cancel.await.unwrap();
            assert_eq!(
                reply(cancel_outcome),
                json!({"result":"cancelled"}),
                "cancel always finds an open or claimed window here"
            );
            let row = f.row(id);
            assert_eq!(row.state, "declined");
            assert_eq!(row.psk, [0u8; 32]);
            if claimed {
                // Claim committed open -> claimed, then cancel declined it.
                assert_eq!(row.peer, Some(f.phone));
                assert!(row.claimed_at_ms.is_some());
            } else {
                // Cancel committed first; claim matched no open window.
                assert!(row.peer.is_none(), "cancel must win atomically over claim");
                assert!(row.claimed_at_ms.is_none());
            }
            assert!(!f
                .store
                .qr_pending(id, &typed_words_audit_hash(WORDS))
                .unwrap());
            assert!(!f
                .store
                .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
                .unwrap());
            assert_roster_ungranted(&f);
            let audit_after = qr_audit_decisions(&f);
            assert_eq!(audit_after.len(), audit_before + 1);
            assert_eq!(audit_after.last().map(String::as_str), Some("declined"));
        }
    }

    /// A real phone handshake racing `pairing_qr_cancel` over TCP: the phone
    /// is either refused before message 2 (cancel first) or receives the
    /// `declined` frame (claim first), never `granted`, and the window ends
    /// `declined` with one audit row.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pairing_qr_cancel_racing_real_phone_never_grants_and_declines_or_refuses() {
        use crate::qr_pairing::TrialLimits;
        use fed_core::pairing::declined_frame;
        let f = Fixture::new();
        let service = setup(&f);
        let (addr, shutdown, listener, _) = f.listener(TrialLimits::default()).await;
        for _ in 0..16 {
            let id = f.open();
            let (attempt, cancel_outcome) =
                tokio::join!(phone_attempt(&f, addr), cancel_window(&service, id));
            assert_eq!(reply(cancel_outcome), json!({"result":"cancelled"}));
            match attempt {
                PhoneProbe::ClosedEarly => {}
                PhoneProbe::ResultFrame(bytes) => {
                    assert_eq!(
                        bytes,
                        declined_frame(),
                        "phone must be told declined, never granted"
                    );
                }
            }
            assert_eq!(f.row(id).state, "declined");
            assert_eq!(f.row(id).psk, [0u8; 32]);
            assert_roster_ungranted(&f);
        }
        assert_eq!(qr_audit_decisions(&f).len(), 16);
        assert!(qr_audit_decisions(&f).iter().all(|d| d == "declined"));
        shutdown.cancel();
        listener.await.unwrap();
    }

    /// Pairing already completed so `f.phone` is a verified phone on the
    /// roster, eligible to be the target of an attest-only window.
    fn pair_roster_phone(f: &Fixture) {
        use crate::store::{
            rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
        };
        rdv_cli_begin_pairing_ceremony_for_machine(&f.path, f.phone, now_ms() + 60_000, None)
            .unwrap();
        rdv_cli_confirm_pairing_ceremony_for_device(&f.path, f.phone, None, "phone").unwrap();
    }

    fn attest_window_for_psk(f: &Fixture) -> i64 {
        crate::store::qr_cli_open_attest(
            &f.path,
            &derive_psk(f.local.public(), &f.secret),
            &f.phone.fingerprint(),
            &[],
            &f.credential,
            now_ms(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn pairing_qr_cancel_works_for_attest_windows_in_every_active_state() {
        use crate::{qr_pairing::TrialLimits, runtime::qr_pairing_tests::Phone};
        use fed_core::pairing::declined_frame;

        let f = Fixture::new();
        let service = setup(&f);
        pair_roster_phone(&f);
        let attest_before = f
            .store
            .roster_attestation(f.phone)
            .unwrap()
            .and_then(|a| a.build_class);
        let base_audit = qr_audit_decisions(&f).len();

        // 1. Open attest-only window opened through the real open handler.
        let opened = reply(
            service
                .open(
                    Some(&Principal::Direct),
                    &json!({"params":{"attest": f.phone.fingerprint()}}),
                )
                .await,
        );
        let id = opened["window_id"].as_i64().unwrap();
        assert_eq!(f.row(id).attest_target, Some(f.phone));
        assert_eq!(f.row(id).state, "open");
        let (watch_task, mut notices) = start_watch(&service, id);
        assert_eq!(next_value(&mut notices).await, json!({"state":"open"}));
        assert_eq!(
            reply(cancel_window(&service, id).await),
            json!({"result":"cancelled"})
        );
        assert_eq!(f.row(id).state, "declined");
        assert_eq!(f.row(id).psk, [0u8; 32]);
        assert_eq!(
            next_value(&mut notices).await,
            json!({"state":"declined",
            "causes":[{"code":"pairing_declined", "group":"permission", "values":{"where":"unknown"}}]})
        );
        assert!(matches!(
            tokio::time::timeout(std::time::Duration::from_secs(30), watch_task)
                .await
                .unwrap()
                .unwrap(),
            HandlerOutcome::Streamed
        ));

        // 2. Claimed and pending attest-only windows.
        for pending_state in [false, true] {
            let id = attest_window_for_psk(&f);
            assert!(f
                .store
                .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
                .unwrap());
            if pending_state {
                assert!(f
                    .store
                    .qr_pending(id, &typed_words_audit_hash(WORDS))
                    .unwrap());
            }
            assert_eq!(
                reply(cancel_window(&service, id).await),
                json!({"result":"cancelled"})
            );
            assert_eq!(f.row(id).state, "declined");
        }

        // 3. Real phone in quarantine on an attest-only window is told declined.
        let id = attest_window_for_psk(&f);
        let (addr, shutdown, listener, _) = f.listener(TrialLimits::default()).await;
        let (watch_task, mut notices) = start_watch(&service, id);
        assert_eq!(next_value(&mut notices).await, json!({"state":"open"}));
        let mut phone = Phone::dial(&f, addr).await;
        assert_eq!(next_value(&mut notices).await["state"], "claimed");
        assert_eq!(f.row(id).state, "pending");
        assert_eq!(
            reply(cancel_window(&service, id).await),
            json!({"result":"cancelled"})
        );
        assert_eq!(
            next_value(&mut notices).await,
            json!({"state":"declined",
            "causes":[{"code":"pairing_declined", "group":"permission", "values":{"where":"unknown"}}]})
        );
        assert!(matches!(
            tokio::time::timeout(std::time::Duration::from_secs(30), watch_task)
                .await
                .unwrap()
                .unwrap(),
            HandlerOutcome::Streamed
        ));
        phone.result(&declined_frame()).await;
        shutdown.cancel();
        listener.await.unwrap();

        // No proof was recorded on the phone and no other roster field changed.
        assert_eq!(
            f.store
                .roster_attestation(f.phone)
                .unwrap()
                .and_then(|a| a.build_class),
            attest_before
        );
        let decisions: Vec<String> = qr_audit_decisions(&f)
            .into_iter()
            .skip(base_audit)
            .collect();
        assert_eq!(decisions, vec!["declined"; 4]);

        // 4. Cancel while an attest-only confirmation prompt is open.
        let id = attest_window_for_psk(&f);
        assert!(f
            .store
            .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
            .unwrap());
        assert!(f
            .store
            .qr_pending(id, &typed_words_audit_hash(WORDS))
            .unwrap());
        let (entered, waiting) = tokio::sync::oneshot::channel();
        let (probe, mut dropped) = tokio::sync::mpsc::channel::<()>(1);
        let confirm_task = tokio::spawn({
            let service = Arc::clone(&service);
            async move {
                service
                    .confirm_with(
                        Some(&Principal::Direct),
                        &json!({"params":{"window_id":id,"words":WORDS}}),
                        |summary| async move {
                            assert!(
                                summary.contains("as running a verified release of Alfonso?"),
                                "{summary}"
                            );
                            entered.send(()).unwrap();
                            std::future::pending::<()>().await;
                            drop(probe);
                            Ok(())
                        },
                    )
                    .await
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(30), waiting)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            reply(cancel_window(&service, id).await),
            json!({"result":"cancelled"})
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(30), dropped.recv())
                .await
                .expect("cancel must withdraw the attest prompt")
                .is_none()
        );
        assert_eq!(
            code(
                tokio::time::timeout(std::time::Duration::from_secs(30), confirm_task)
                    .await
                    .unwrap()
                    .unwrap()
            ),
            "fed_pairing_not_pending"
        );
        assert_eq!(
            f.store
                .roster_attestation(f.phone)
                .unwrap()
                .and_then(|a| a.build_class),
            attest_before
        );
        let all_decisions = qr_audit_decisions(&f);
        assert_eq!(all_decisions.len(), base_audit + 5);
        assert!(all_decisions[base_audit..].iter().all(|d| d == "declined"));
    }

    /// Pins `test-vectors/pairing-qr-ops-v3/ops.json`: today's v1 open cases
    /// plus `pairing_qr_cancel` requests and outcomes, all produced by the
    /// production handlers. Regenerate with `WRITE_PAIRING_QR_OPS_V2_VECTORS`.
    #[tokio::test]
    async fn pairing_qr_ops_v3_vectors_match_handlers() {
        let f = Fixture::new();
        let service = setup(&f);
        let mut cases = Vec::new();
        for (id, params) in [
            ("without-group", json!({"class":"phone"})),
            (
                "named-group",
                json!({"class":"app", "expose_profile":"mobile"}),
            ),
            (
                "unknown-group",
                json!({"class":"phone", "expose_profile":"missing"}),
            ),
        ] {
            let request = json!({"method":crate::PAIRING_QR_OPEN_OPERATION, "params":params});
            let outcome = match service.open(Some(&Principal::Direct), &request).await {
                HandlerOutcome::Response(body) if id != "unknown-group" => {
                    let mut body: Value = serde_json::from_slice(&body).unwrap();
                    let payload =
                        QrPayload::parse(body["qr_payload"].as_str().unwrap(), now_ms() / 1000)
                            .unwrap();
                    assert_eq!(payload.computer_key, f.local.public());
                    assert!(body["window_id"].as_i64().unwrap() > 0);
                    assert_eq!(
                        body["expires_at_ms"].as_u64().unwrap() / 1000,
                        u64::from(payload.expiry_unix)
                    );
                    body["qr_payload"] = json!("<exact QR text>");
                    body["window_id"] = json!(42);
                    body["expires_at_ms"] = json!(1792500300000u64);
                    json!({"response":body})
                }
                HandlerOutcome::Error { code, message } if id == "unknown-group" => {
                    assert_eq!(code, "fed_bad_request");
                    json!({"error":{"code":code,"message":message}})
                }
                other => panic!("unexpected outcome for {id}: {other:?}"),
            };
            cases.push(json!({"id":id,"request":request,"outcome":outcome}));
        }
        // The v2 open cases must be exactly the published v1 cases.
        let v1_text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/pairing-qr-ops-v1/ops.json"
        ))
        .unwrap();
        let v1: Value = serde_json::from_str(&v1_text).unwrap();
        assert_eq!(json!(&cases[..3]), v1["cases"]);

        let cancel_outcome = |outcome: HandlerOutcome| match outcome {
            HandlerOutcome::Response(body) => {
                json!({"response": serde_json::from_slice::<Value>(&body).unwrap()})
            }
            HandlerOutcome::Error { code, message } => {
                json!({"error":{"code":code,"message":message}})
            }
            HandlerOutcome::ErrorWithDetail {
                code,
                message,
                detail,
            } => {
                json!({"error":{"code":code,"message":message,"detail":detail}})
            }
            other => panic!("unexpected cancel outcome: {other:?}"),
        };

        // A fresh open window cancelled through the real cancel handler.
        async fn open_fresh(service: &Arc<PairingQr>) -> i64 {
            let opened = reply(
                service
                    .open(
                        Some(&Principal::Direct),
                        &json!({"method":crate::PAIRING_QR_OPEN_OPERATION,"params":{"class":"phone"}}),
                    )
                    .await,
            );
            opened["window_id"].as_i64().unwrap()
        }

        let cancelled_id = open_fresh(&service).await;
        let mut request = cancel_req(cancelled_id);
        let outcome = service.cancel(Some(&Principal::Direct), &request).await;
        assert_eq!(reply(outcome), json!({"result":"cancelled"}));
        assert_eq!(f.row(cancelled_id).state, "declined");
        assert_eq!(f.row(cancelled_id).psk, [0u8; 32]);
        request["params"]["window_id"] = json!(42);
        cases.push(json!({
            "id":"cancel-open",
            "request":request,
            "outcome":{"response":{"result":"cancelled"}},
        }));

        // A second cancel on the window just cancelled.
        let mut request = cancel_req(cancelled_id);
        let outcome = service.cancel(Some(&Principal::Direct), &request).await;
        assert!(
            matches!(&outcome, HandlerOutcome::ErrorWithDetail { code, detail, .. }
                if code == "fed_pairing_not_pending" && detail["causes"][0]["code"] == "pairing_over"),
            "{outcome:?}"
        );
        assert_eq!(f.row(cancelled_id).state, "declined");
        request["params"]["window_id"] = json!(42);
        cases.push(json!({
            "id":"cancel-already-ended",
            "request":request,
            "outcome":cancel_outcome(outcome),
        }));
        // A pending (claimed) window cancelled.
        let pending_id = open_fresh(&service).await;
        assert!(f
            .store
            .qr_claim(pending_id, f.phone, "192.0.2.1:80", now_ms())
            .unwrap());
        assert!(f
            .store
            .qr_pending(pending_id, &typed_words_audit_hash(WORDS))
            .unwrap());
        let mut request = cancel_req(pending_id);
        let outcome = service.cancel(Some(&Principal::Direct), &request).await;
        assert_eq!(reply(outcome), json!({"result":"cancelled"}));
        assert_eq!(f.row(pending_id).state, "declined");
        request["params"]["window_id"] = json!(42);
        cases.push(json!({
            "id":"cancel-pending",
            "request":request,
            "outcome":{"response":{"result":"cancelled"}},
        }));

        // Unknown window id: 4242 is unused in this fixture and recorded verbatim.
        assert!(f.store.qr_session_window(4242, now_ms()).unwrap().is_none());
        let request = cancel_req(4242);
        let outcome = service.cancel(Some(&Principal::Direct), &request).await;
        assert!(
            matches!(&outcome, HandlerOutcome::ErrorWithDetail { code, detail, .. }
                if code == "fed_pairing_not_found" && detail["causes"][0]["code"] == "pairing_over"),
            "{outcome:?}"
        );
        cases.push(json!({
            "id":"cancel-unknown-window",
            "request":request,
            "outcome":cancel_outcome(outcome),
        }));

        // Strict params: an extra field is refused.
        let request = json!({
            "method":crate::PAIRING_QR_CANCEL_OPERATION,
            "params":{"window_id":42,"extra":true},
        });
        let outcome = service.cancel(Some(&Principal::Direct), &request).await;
        assert!(
            matches!(&outcome, HandlerOutcome::Error { code, .. } if code == "fed_bad_request"),
            "{outcome:?}"
        );
        cases.push(json!({
            "id":"cancel-unknown-field",
            "request":request,
            "outcome":cancel_outcome(outcome),
        }));

        // Another module's principal is refused.
        let request = cancel_req(42);
        let outcome = service
            .cancel(
                Some(&Principal::Reserved {
                    module_id: "other-module".into(),
                }),
                &request,
            )
            .await;
        assert!(
            matches!(&outcome, HandlerOutcome::ErrorWithDetail { code, detail, .. }
                if code == "fed_not_authorized" && detail["causes"][0]["code"] == "not_from_this_program"),
            "{outcome:?}"
        );
        cases.push(json!({
            "id":"cancel-non-direct-caller",
            "request":request,
            "outcome":cancel_outcome(outcome),
        }));

        let generated = serde_json::to_string_pretty(&json!({"cases":cases})).unwrap() + "\n";
        if let Some(path) = std::env::var_os("WRITE_PAIRING_QR_OPS_V3_VECTORS") {
            let path = PathBuf::from(path);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(path, generated).unwrap();
        } else {
            let path = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../test-vectors/pairing-qr-ops-v3/ops.json"
            );
            assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
        }
    }
}

//! QR pairing for direct callers of the local daemon.

use crate::{
    android_proof::ProofState,
    cli::{
        load_own_public_key, qr_pair::OpenedWindow, read_device_policy, validate_declared_exposure,
        CliError,
    },
    qr_pairing::now_ms,
    store::{
        qr_cli_check_words, qr_pending_approval, QrApproval, QrWindow, QrWindowWatch,
        RdvPairingConfirmationOutcome, QR_WINDOW_MS,
    },
    trust_confirmation as confirmation,
};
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
    listen_addr: SocketAddr,
    listener: Arc<crate::rdv_control::DirectListener>,
    confirms: Arc<Mutex<()>>,
    /// Windows with a confirmation in progress, held from before its prompt
    /// until its commit ends, so one window never has two prompts open.
    confirming: Arc<StdMutex<HashSet<i64>>>,
    managed_store: Arc<crate::store::FedStore>,
    /// Store reads the window watches have made, for tests of their cost.
    #[cfg(test)]
    watch_polls: std::sync::atomic::AtomicUsize,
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
    HandlerOutcome::Error {
        code: code.into(),
        message: message.into(),
    }
}

/// The answer while this computer accepts no direct connections, which a
/// phone needs in order to pair with a QR code.
pub fn not_listening() -> HandlerOutcome {
    error("fed_not_ready", "QR pairing listener is not ready")
}

fn response(value: Value) -> HandlerOutcome {
    HandlerOutcome::Response(serde_json::to_vec(&value).expect("JSON response"))
}

fn operator_refusal(refusal: OperatorConfirmError) -> HandlerOutcome {
    match refusal {
        OperatorConfirmError::Backoff { retry_after_ms } => {
            let code = "fed_operator_confirmation_backoff";
            let message = "operator confirmation is backed off; QR window remains pending";
            match retry_after_ms {
                Some(ms) => HandlerOutcome::ErrorWithDetail {
                    code: code.into(),
                    message: message.into(),
                    detail: json!({"retry_after_ms": ms}),
                },
                None => error(code, message),
            }
        }
        OperatorConfirmError::PresenceAppOnly => crate::sharing::app_only(),
        _ => error(
            "fed_operator_confirmation_refused",
            "operator confirmation declined or unavailable; QR window remains pending",
        ),
    }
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
    CliError::new(1, format!("QR pairing: {error}"))
}

fn open_managed(
    store: &Path,
    class: &str,
    group: Option<&str>,
    attest: Option<&str>,
    listen_addr: &str,
) -> Result<OpenedWindow, CliError> {
    let own = load_own_public_key(Some(store.to_path_buf()))?;
    if let Some(group) = group {
        let profile = read_device_policy(store)?;
        if !profile.expose_profiles.contains_key(group) {
            return Err(CliError::unknown_expose_profile(group));
        }
        validate_declared_exposure(&profile, Some(group), class)?;
    }
    let hints = crate::rdv_control::qr_lan_hints(Some(listen_addr)).map_err(failure)?;
    if hints.is_empty() {
        return Err(failure(
            "no LAN IPv4 listener address is available; check the listener",
        ));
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
    .map_err(failure)?;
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
) -> Result<Option<bool>, CliError> {
    let own = load_own_public_key(Some(store.to_path_buf()))?;
    let Some(outcome) = crate::store::qr_cli_confirm_managed(
        store,
        row.id,
        typed,
        now_ms(),
        Some(own),
        Some(approval),
    )
    .map_err(failure)?
    else {
        return Ok(None);
    };
    if let RdvPairingConfirmationOutcome::GrantedJournalRepairFailed { reason } = &outcome {
        eprintln!("ck-callosum: warning: trust granted; journal repair failed: {reason} — a future trust import will retire this peer; re-pair after fixing the journal");
    }
    Ok(Some(matches!(
        outcome,
        RdvPairingConfirmationOutcome::Granted
            | RdvPairingConfirmationOutcome::GrantedJournalRepairFailed { .. }
    )))
}

// Device and computer names come from the account registry or the hostname;
// show them through the same filter the QR codec uses.
fn safe_label(label: &str) -> String {
    fed_core::pairing::display_safe(label)
}

/// The operator's question for an attest-only window, which names the
/// already-paired phone `key`. The computer's operator confirmation prompt shows it as is.
pub(crate) fn attest_prompt(row: &QrWindow, key: PublicKey) -> String {
    let fingerprint = key.fingerprint();
    confirmation::fit_prompt(
        &[&safe_label(
            row.name.as_deref().unwrap_or("(no name from the registry)"),
        )],
        |names| {
            let waiting = row
                .android_proof
                .as_ref()
                .is_some_and(|proof| proof.state == ProofState::Waiting);
            format!(
                "Record {} for \"{}\" (key {} {})?{}",
                if waiting {
                    "a release build"
                } else {
                    "a verified release build"
                },
                names[0],
                &fingerprint[..4],
                &fingerprint[4..8],
                if waiting {
                    " It can approve once Google's list of withdrawn keys is loaded."
                } else {
                    ""
                }
            )
        },
    )
}

fn computer_name() -> String {
    let mut name = safe_label(
        &hostname::get()
            .ok()
            .and_then(|name| name.into_string().ok())
            .unwrap_or_else(|| "Computer".into()),
    );
    while name.len() > 64 {
        name.pop();
    }
    name
}

impl PairingQr {
    pub fn from_store(
        store: PathBuf,
        managed_store: Arc<crate::store::FedStore>,
        listener: Arc<crate::rdv_control::DirectListener>,
    ) -> Arc<Self> {
        Self::with_listen_addr(store, managed_store, listener.local_addr(), listener)
    }

    /// `listen_addr` is what the QR code's addresses come from. Tests give a
    /// LAN address here with a listener on loopback.
    fn with_listen_addr(
        store: PathBuf,
        managed_store: Arc<crate::store::FedStore>,
        listen_addr: SocketAddr,
        listener: Arc<crate::rdv_control::DirectListener>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            listen_addr,
            listener,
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
        if self.listener.failed() {
            return not_listening();
        }
        let this = self.clone();
        match crate::blocking::run_blocking("QR window open", move || {
            open_managed(
                &this.store,
                &class,
                group.as_deref(),
                attest.as_deref(),
                &this.listen_addr.to_string(),
            )
        })
        .await
        {
            Ok(Ok(opened)) => {
                // Opening replaced any older window.
                self.managed_store.management_signals.qr_changed();
                // The phone may connect as soon as it sees the code.
                if !self.listener.listen() {
                    self.cancel_unreachable(opened.window_id).await;
                    return not_listening();
                }
                response(serde_json::to_value(opened).expect("QR window reply"))
            }
            Ok(Err(e)) if e.is_invalid_expose_profile() => error("fed_bad_request", &e.to_string()),
            Ok(Err(e)) => error("fed_target_unavailable", &e.to_string()),
            Err(_) => error("fed_target_unavailable", "could not open QR window"),
        }
    }

    /// Ends a window whose code was never shown, because no phone could
    /// connect. If the write fails, the window runs out by itself.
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

    async fn pending(&self, id: i64) -> Result<(QrWindow, QrApproval), HandlerOutcome> {
        let store = self.store.clone();
        match crate::blocking::run_blocking("QR pending read", move || {
            qr_pending_approval(&store, id)
        })
        .await
        {
            Ok(Ok(Some(snapshot))) => Ok(snapshot),
            Ok(Ok(_)) => Err(error(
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
            |summary| async move { handle.confirm_enrollment(&summary, caller_route).await },
            ctx.cancelled(),
        )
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
        self.confirm_cancellable_with(caller, value, operator, std::future::pending())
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
        F: FnOnce(String) -> Fut,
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
                    return response(json!({"result":"mismatch"}));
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
                    proof.state,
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
            let access = match row.group.as_deref() {
                Some(group) => format!("with \"{}\" access", display_safe(group)),
                None if row.class == "sim" => "with no operations shared".to_owned(),
                None => "with the actions its modules declare".to_owned(),
            };
            // The device name is shortened if the prompt would exceed the
            // daemon's limit; the key and the access stay whole.
            confirmation::fit_prompt(
                &[&display_safe(
                    row.name.as_deref().unwrap_or("(no name from the registry)"),
                )],
                |names| {
                    format!(
                        "Pair \"{}\" (key {} {}) as a {} {access}{}?",
                        names[0],
                        &fingerprint[..4],
                        &fingerprint[4..8],
                        row.class,
                        row.release_build_suffix()
                    )
                },
            )
        };
        tokio::pin!(cancelled);
        // The prompt names this attempt, so it must not outlive it: when the
        // window ends first, the prompt request is dropped unanswered.
        let approval = tokio::select! {
            biased;
            _ = &mut cancelled => return error(
                "fed_operator_confirmation_refused", "confirmation request was cancelled"),
            () = self.window_ended(p.window_id) => return error(
                "fed_pairing_not_pending", "the QR pairing attempt ended before it was confirmed"),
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
            .map(|proof| proof.state)
            .filter(|_| row.attest_target.is_some());
        match commit_confirmation(guard, move || {
            let _confirming = confirming;
            let store = &this.managed_store;
            let confirm = || confirm_managed(&this.store, &row, &words, &approved);
            let granted = match row.peer {
                Some(peer) => store
                    .management_signals
                    .android_proofs()
                    .closing_sessions(store, peer, confirm),
                None => confirm(),
            };
            if !matches!(granted, Ok(None)) {
                store.management_signals.qr_changed();
            }
            let granted = granted?;
            if granted == Some(true) {
                store.management_signals.notify_device_configuration();
            }
            // Only for the words that the person reads next, so a failed read
            // costs no more than those.
            let proof = row
                .peer
                .filter(|_| granted == Some(true))
                .and_then(|peer| store.android_proof(peer).ok().flatten())
                .map(|proof| proof.state);
            Ok::<_, crate::cli::CliError>((granted, proof))
        })
        .await
        {
            Ok(Ok((Some(true), proof))) => result_response("granted", proof),
            Ok(Ok((Some(false), _))) => result_response("mismatch", refused),
            Ok(Ok((None, _))) => confirmation::stale(),
            _ => error("fed_target_unavailable", "could not commit QR confirmation"),
        }
    }
}

/// The reply of a confirmation. Only a phone with an Android proof adds the
/// member `proof`.
fn result_response(result: &str, proof: Option<ProofState>) -> HandlerOutcome {
    let mut reply = json!({ "result": result });
    if let Some(proof) = proof {
        reply["proof"] = proof.to_json();
    }
    response(reply)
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
    },
    Granted,
    Declined,
    Expired,
}

impl Notice {
    fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("QR notice")
    }
}

fn source_ip(source: &str) -> Option<String> {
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
        tracing::error!(window_id = row.id, reason, "QR pairing store inconsistency");
        self.ended = true;
        vec![Notice::Expired]
    }

    fn update(&mut self, row: &QrWindow, sources: Vec<String>) -> Vec<Notice> {
        if self.ended {
            return vec![];
        }
        let mut notices = Vec::new();
        for source in sources {
            let Some(source_addr) = source_ip(&source) else {
                return self.inconsistent(row, "foreign attempt has no valid source IP");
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
                let Some(source_addr) = row.source.as_deref().and_then(source_ip) else {
                    return self.inconsistent(row, "pending claim has no valid source IP");
                };
                Notice::Claimed {
                    device_name: row.name.as_deref().map(display_safe),
                    source_addr,
                    fingerprint: key.fingerprint(),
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
        PairingQr::with_listen_addr(
            f.path.clone(),
            f.store.clone(),
            "192.168.1.20:43123".parse().unwrap(),
            crate::rdv_control::DirectListener::for_test(Default::default()),
        )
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
        let address = service.listener.local_addr();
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
    async fn a_qr_window_that_cannot_listen_is_refused_and_closed() {
        let f = Fixture::new();
        let health = Arc::new(crate::runtime::HealthState::default());
        let listener = crate::rdv_control::DirectListener::for_test(Arc::clone(&health));
        let _other = crate::rdv_control::take_held_port(&listener);
        let service = PairingQr::with_listen_addr(
            f.path.clone(),
            f.store.clone(),
            "192.168.1.20:43123".parse().unwrap(),
            listener,
        );
        for _ in 0..2 {
            let outcome = service
                .open(
                    Some(&Principal::Direct),
                    &json!({"params":{"class":"phone"}}),
                )
                .await;
            assert_eq!(code(outcome), "fed_not_ready");
            assert!(f.store.qr_trial_window(now_ms()).unwrap().is_none());
        }
        assert!(health.listen_failed() && health.status().1);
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
        assert!(summary.contains("with \"mobile\" access"), "{summary}");
        assert!(summary.starts_with("Pair \"nnnnnnnn"), "{summary}");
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
        use crate::android_proof::{
            tests::{passed, refused, OTHER_SERIAL},
            CheckedProof,
        };
        for (proof, prompt, reply_proof) in [
            (
                CheckedProof {
                    state: ProofState::Accepted,
                    ..passed(now_ms())
                },
                " (release build verified)?",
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

    /// A refused proof in an attest-only window grants nothing, so the person
    /// isn't asked. The reply gives the reason, and so does the phone's row.
    #[tokio::test]
    async fn qr_attest_only_ends_with_the_reason_of_a_refused_android_proof() {
        use crate::{
            android_proof::tests::refused,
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
            json!({"result": "mismatch", "proof": {"state": "refused", "reason": "not_hardware"}})
        );
        assert_eq!(f.row(id).state, "declined");
        assert_eq!(
            f.store.android_proof(f.phone).unwrap().unwrap().state,
            proof.state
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
            ("phone", false, ""),
            ("phone", true, " (release build verified)"),
            ("sim", true, ""),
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
                "Pair \"Test phone\" (key {} {}) as a {class} with \"mobile\" access{suffix}?",
                &fingerprint[..4],
                &fingerprint[4..8]
            );
            let result = service
                .confirm_with(
                    Some(&Principal::Direct),
                    &json!({"params":{"window_id":id, "words":WORDS}}),
                    |summary| async move {
                        assert_eq!(summary, expected);
                        Err(OperatorConfirmError::PresenceUnavailable)
                    },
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
            "Record a verified release build for \"iPhone[31m\" (key {} {})?",
            &key[..4],
            &key[4..8]
        );
        assert_eq!(
            code(
                service
                    .confirm_with(
                        Some(&Principal::Direct),
                        &json!({"params":{"window_id":id,"words":WORDS}}),
                        |summary| async move {
                            assert_eq!(summary, expected);
                            Err(OperatorConfirmError::Declined)
                        }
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
            json!({"result":"mismatch"})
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
                            assert!(prompt.contains("actions its modules declare"), "{prompt}");
                            Ok(())
                        },
                    )
                    .await
            ),
            json!({"result":"granted"})
        );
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
            "192.168.1.20:43123"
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
            matches!(outcome, HandlerOutcome::Error { ref code, ref message }
            if code == "fed_target_unavailable" && message.contains("device configuration")),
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
        ] {
            assert_eq!(
                code(
                    service
                        .confirm_with(Some(&Principal::Direct), &request, |_| async {
                            Err(refusal)
                        })
                        .await
                ),
                "fed_operator_confirmation_refused"
            );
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
                    .contains("with \"mobile\" access"));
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
                    .confirm_with(Some(&Principal::Direct), &request, typed)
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
                    assert_eq!(detail, json!({"retry_after_ms":ms}));
                }
                (None, HandlerOutcome::Error { code, .. }) => {
                    assert_eq!(code, "fed_operator_confirmation_backoff");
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
                json!({"state":if approve_words { "granted" } else { "declined" }})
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
                                    "Pair \"iPhone[31m\" (key {} {}) as a phone with \"mobile[31m\" access?",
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
            json!({"result":"mismatch"})
        );
        assert_eq!(f.row(id).state, "declined");
        assert!(f.store.roster_entry(f.phone).unwrap().is_none());
    }
}

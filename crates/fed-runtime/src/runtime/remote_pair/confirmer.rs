use super::*;
use crate::watch_snapshot::Reply;
use fed_core::causes;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use tokio::sync::watch;

/// How long a cancelled attempt waits for the target's final `done` before
/// it ends as `result_unknown`.
pub(crate) const CANCEL_RESULT_WAIT: Duration = Duration::from_secs(30);
/// How many ended attempts keep their terminal state for a watch that
/// names them.
const RETAINED_RESULTS: usize = 8;
/// How long an ended attempt's terminal state stays available.
const RETAINED_FOR: Duration = Duration::from_secs(600);

#[derive(Default)]
pub(crate) struct Confirmer {
    current: Mutex<Option<Outgoing>>,
    updates: watch::Sender<Option<Arc<PairingSnapshot>>>,
    /// Terminal states of recently ended attempts, oldest first, with when
    /// they ended. `updates` keeps only the newest state, so a newer attempt
    /// can replace an older one's result before its watch reads it; a watch
    /// that names its attempt finds the result here.
    retained: Mutex<std::collections::VecDeque<(Arc<PairingSnapshot>, Instant)>>,
}

pub(crate) struct PairingSnapshot {
    pub(crate) attempt: String,
    pub(crate) terminal: bool,
    pub(crate) body: Reply,
}

impl PairingSnapshot {
    fn new(attempt: &str, terminal: bool, value: &Value) -> Arc<Self> {
        Arc::new(Self {
            attempt: attempt.to_owned(),
            terminal,
            body: Reply::new(value),
        })
    }
}

struct Outgoing {
    id: String,
    target: Control,
    target_name: String,
    device_name: String,
    device_platform: &'static str,
    device_key: PublicKey,
    class: Class,
    deadline: Instant,
    window: Option<wire::Window>,
    code: Option<(wire::Attempt, wire::Code)>,
    refused: Option<RefusalCode>,
    answering: bool,
    /// A `confirm` may have reached the target, so the target may grant
    /// without this computer hearing about it if the control session is lost.
    confirm_sent: bool,
    cancelled: bool,
    finished: bool,
    prompt_ended: CancellationToken,
    /// Cancelled once a cancel for the opened window went to the target.
    cancel_sent: CancellationToken,
    /// Cancelled when the attempt reaches a terminal state.
    settled: CancellationToken,
    leases: Option<(arbiter::DeviceLease, arbiter::TargetLease)>,
}

pub(crate) struct Answer {
    pub ended: CancellationToken,
    pub summary: crate::trust_confirmation::Question,
}

fn pairing_question(
    class: Class,
    device: &str,
    target: &str,
    platform: &str,
    key: &str,
    code: &str,
) -> crate::trust_confirmation::Question {
    use cortexkit_causes::Value as Word;
    let (category, vault) = match class {
        Class::Phone => ("standard phone access", "need"),
        Class::App => (
            // The target may already have allowed sign-ins and keys for this app.
            "standard desktop app access",
            "may need",
        ),
    };
    let system = crate::trust_confirmation::known_platform_name(platform).expect("fixed platform");
    crate::trust_confirmation::fit_prompt(&[device, target], |names| {
        let (device, target) = (&names[0], &names[1]);
        crate::trust_confirmation::Question::new("confirm_pairing_with_other_computer",
            format!("Pair \"{device}\" ({system}, key {key}) with \"{target}\"? Only if \"{device}\" shows {code}. It gets {category}. Sign-ins and keys {vault} a confirmation there."), [
                ("device", Word::name(device)), ("target", Word::name(target)),
                ("platform", Word::choice(platform)),
                ("key", Word::name(key)), ("digits", Word::name(code)), ("class", Word::choice(class.as_str())),
            ])
    })
}

#[cfg(test)]
pub(crate) fn question_samples(long: &str) -> Vec<crate::trust_confirmation::Question> {
    ["ios", "android", "macos", "windows", "linux", "unknown"]
        .into_iter()
        .flat_map(|platform| {
            [Class::Phone, Class::App]
                .map(|class| pairing_question(class, long, long, platform, "ab12cd34", "012 345"))
        })
        .collect()
}

impl Confirmer {
    fn publish(&self, outgoing: &Outgoing, state: &str, fields: Value) {
        let value = Self::state(outgoing, state, fields);
        self.updates
            .send_replace(Some(PairingSnapshot::new(&outgoing.id, false, &value)));
    }

    fn state(outgoing: &Outgoing, state: &str, fields: Value) -> Value {
        let mut value = json!({"attempt_id": outgoing.id, "state": state});
        if let Value::Object(fields) = fields {
            value.as_object_mut().expect("watch object").extend(fields);
        }
        value
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<Option<Arc<PairingSnapshot>>> {
        self.updates.subscribe()
    }

    /// The terminal state of the recently ended attempt `id`, if it is still
    /// retained.
    pub(crate) fn retained(&self, id: &str) -> Option<Arc<PairingSnapshot>> {
        let mut retained = self.retained.lock().ok()?;
        let now = Instant::now();
        retained.retain(|(_, ended)| now < *ended + RETAINED_FOR);
        retained
            .iter()
            .find(|(snapshot, _)| snapshot.attempt == id)
            .map(|(snapshot, _)| Arc::clone(snapshot))
    }

    /// End the attempt running on `control` without waiting for the target's
    /// `done`: the control session was lost, or the target is no longer this
    /// computer's current computer pairing. `reason` explains a decline.
    /// Returns the attempt's opened window, if it had one, for a caller that
    /// can still cancel it on the target.
    pub(crate) fn lost(&self, control: &Control, reason: RefusalCode) -> Option<wire::Window> {
        let mut current = self.current.lock().ok()?;
        let outgoing = current.as_mut().filter(|attempt| {
            !attempt.finished
                && attempt.target.session == control.session
                && attempt.target.key == control.key
        })?;
        if outgoing.confirm_sent {
            // The target grants only after this computer's `confirm`, and one
            // may have reached it: the target may already have granted
            // (a cancel can cross that grant too). Only the target's `done`
            // would tell, and this computer stops waiting for it here.
            self.finish(outgoing, "result_unknown", None);
        } else {
            // Without a `confirm` the target cannot have granted, whether or
            // not a cancel was outstanding.
            self.finish(outgoing, "declined", Some(reason));
        }
        outgoing.window
    }

    fn finish(&self, attempt: &mut Outgoing, state: &str, code: Option<RefusalCode>) {
        let fields = code
            .map(|code| json!({"reason": code.as_str()}))
            .unwrap_or_default();
        self.finish_with(attempt, state, code, fields);
    }

    fn finish_with(
        &self,
        attempt: &mut Outgoing,
        state: &str,
        code: Option<RefusalCode>,
        fields: Value,
    ) {
        attempt.finished = true;
        attempt.leases.take();
        attempt.prompt_ended.cancel();
        attempt.settled.cancel();
        let target = || {
            causes::target(
                &attempt.target.key.fingerprint(),
                Some(&attempt.target.name),
            )
        };
        let cause = match code {
            Some(RefusalCode::Declined) => Some(causes::pairing_declined("unknown")),
            Some(RefusalCode::Expired) => Some(causes::pairing_over()),
            Some(RefusalCode::Busy) => Some(causes::pairing_busy(
                fields["retry_after_s"]
                    .as_u64()
                    .and_then(|seconds| seconds.checked_mul(1000)),
            )),
            Some(RefusalCode::TargetUnavailable) => Some(causes::computer_away(target(), None)),
            Some(RefusalCode::NotPaired) => Some(causes::not_paired(target())),
            Some(RefusalCode::NotAllowed) => Some(causes::computer_needs_permission(target())),
            Some(RefusalCode::NotAccountDevice) => Some(causes::device_gone()),
            Some(RefusalCode::ClassNotAllowed) => Some(causes::wrong_kind_of_device()),
            None if state == "result_unknown" => Some(causes::pairing_interrupted()),
            None => None,
        };
        let state = Self::state(attempt, state, fields);
        let state = match cause {
            Some(cause) => causes::Causes::from(cause).add_to_object(Some(state)),
            None => state,
        };
        let state = PairingSnapshot::new(&attempt.id, true, &state);
        // Retain before publishing: a watcher woken by a newer attempt's
        // state must already find this one's result.
        if let Ok(mut retained) = self.retained.lock() {
            if retained.len() == RETAINED_RESULTS {
                retained.pop_front();
            }
            retained.push_back((Arc::clone(&state), Instant::now()));
        }
        self.updates.send_replace(Some(state));
    }

    /// End a cancelled attempt whose target never sent its final `done`
    /// within [`CANCEL_RESULT_WAIT`]. The target may or may not have granted
    /// the device, so the result is unknown here, never "failed".
    fn result_unknown(&self, id: &str) {
        let Ok(mut current) = self.current.lock() else {
            return;
        };
        if let Some(attempt) = current
            .as_mut()
            .filter(|attempt| attempt.id == id && !attempt.finished && attempt.cancelled)
        {
            self.finish(attempt, "result_unknown", None);
        }
    }

    pub(crate) async fn control_frame(&self, control: &Control, frame: Frame) {
        if control.ambiguous_open.load(Ordering::Acquire) {
            return;
        }
        let expired = self.current.lock().ok().and_then(|current| {
            current
                .as_ref()
                .filter(|attempt| {
                    !attempt.finished
                        && !(attempt.window.is_some() && attempt.cancelled)
                        && attempt.matches(control)
                        && Instant::now() >= attempt.deadline
                })
                .map(|attempt| (attempt.id.clone(), attempt.window.is_none()))
        });
        if let Some((id, unopened)) = expired {
            self.expire(&id).await;
            if unopened {
                return;
            }
        }
        if let Frame::Opened(window) = &frame {
            let generation = window.generation.get();
            if control.last_opened.fetch_max(generation, Ordering::AcqRel) >= generation {
                return;
            }
        }
        let cancel = {
            let Ok(mut current) = self.current.lock() else {
                return;
            };
            let Some(attempt) = current
                .as_mut()
                .filter(|attempt| !attempt.finished && attempt.matches(control))
            else {
                return;
            };
            if attempt.window.is_none() && Instant::now() >= attempt.deadline {
                return;
            }
            match frame {
                Frame::Opened(window) if attempt.window.is_none() => {
                    control.unanswered_open.store(false, Ordering::Release);
                    attempt.window = Some(window);
                    if attempt.cancelled {
                        Some((window, attempt.cancel_sent.clone()))
                    } else {
                        self.publish(attempt, "connecting", Value::Null);
                        None
                    }
                }
                Frame::OpenRefused(refusal) if attempt.window.is_none() => {
                    control.unanswered_open.store(false, Ordering::Release);
                    if attempt.cancelled {
                        self.finish(attempt, "expired", Some(RefusalCode::Expired));
                    } else {
                        match refusal {
                            wire::OpenRefusal::Plain(code) => {
                                self.finish(attempt, "failed", Some(code))
                            }
                            wire::OpenRefusal::HourlyLimit(retry) => {
                                self.finish_with(attempt, "failed", Some(RefusalCode::Busy), json!({"reason": RefusalCode::Busy.as_str(), "retry_after_s": retry.seconds()}));
                            }
                        }
                    }
                    None
                }
                Frame::Code {
                    attempt: proof,
                    code,
                } if !attempt.cancelled
                    && Instant::now() < attempt.deadline
                    && attempt.window == Some(proof.window)
                    && attempt.code.is_none() =>
                {
                    attempt.code = Some((proof, code));
                    let remaining = attempt.deadline.saturating_duration_since(Instant::now());
                    self.publish(
                        attempt,
                        "code",
                        json!({"code": code.render(),
                        "confirm_by_ms": fed_core::time::now_ms() + remaining.as_millis() as u64}),
                    );
                    None
                }
                Frame::WindowRefused { window, code } if attempt.window == Some(window) => {
                    attempt.refused.get_or_insert(code);
                    None
                }
                Frame::Done { window, outcome } if attempt.window == Some(window) => {
                    let state = match (outcome, attempt.refused) {
                        (wire::DoneOutcome::Granted, _) => "granted",
                        (_, Some(RefusalCode::Declined)) => "declined",
                        (_, Some(RefusalCode::Expired)) => "expired",
                        _ => "failed",
                    };
                    self.finish(attempt, state, attempt.refused);
                    None
                }
                _ => None,
            }
        };
        if let Some((window, cancel_sent)) = cancel {
            control.send(Frame::Cancel(window)).await;
            cancel_sent.cancel();
        }
    }

    pub(crate) fn take_answer(&self, id: &str) -> Result<Answer, &'static str> {
        let mut current = self.current.lock().map_err(|_| "fed_pairing_expired")?;
        let attempt = current
            .as_mut()
            .filter(|attempt| attempt.id == id && attempt.live())
            .ok_or("fed_pairing_expired")?;
        let (_, code) = attempt
            .code
            .filter(|_| !attempt.answering)
            .ok_or("fed_pairing_not_pending")?;
        attempt.answering = true;
        let summary = pairing_question(
            attempt.class,
            &attempt.device_name,
            &attempt.target_name,
            attempt.device_platform,
            &attempt.device_key.fingerprint()[..8],
            &code.render(),
        );
        Ok(Answer {
            ended: attempt.prompt_ended.clone(),
            summary,
        })
    }

    pub(crate) async fn send_answer(
        &self,
        hub: &RemotePairHub,
        id: &str,
        decision: Decision,
    ) -> Result<(), &'static str> {
        let (control, attempt) = {
            let mut current = self.current.lock().map_err(|_| "fed_pairing_expired")?;
            let outgoing = current
                .as_mut()
                .filter(|attempt| attempt.id == id && attempt.live())
                .ok_or("fed_pairing_expired")?;
            let (attempt, _) = outgoing.code.ok_or("fed_pairing_not_pending")?;
            (outgoing.target.clone(), attempt)
        };
        if decision == Decision::Confirm && !hub.current_computer(&control).await {
            let _ = control
                .send(Frame::Confirm {
                    attempt,
                    decision: Decision::Decline,
                })
                .await;
            self.lost(&control, RefusalCode::NotPaired);
            return Err("fed_not_paired");
        }
        {
            let mut current = self.current.lock().map_err(|_| "fed_pairing_expired")?;
            let outgoing = current
                .as_mut()
                .filter(|outgoing| outgoing.id == id && outgoing.live())
                .ok_or("fed_pairing_expired")?;
            // Mark it before the frame can be queued: from then on the target
            // may act on it.
            outgoing.confirm_sent = decision == Decision::Confirm;
        }
        if !control.send(Frame::Confirm { attempt, decision }).await {
            // The frame was not queued, so the target cannot have acted on it.
            if let Ok(mut current) = self.current.lock() {
                if let Some(outgoing) = current.as_mut().filter(|outgoing| outgoing.id == id) {
                    outgoing.confirm_sent = false;
                }
            }
            self.lost(&control, RefusalCode::TargetUnavailable);
            return Err("fed_target_unavailable");
        }
        Ok(())
    }

    pub(crate) async fn cancel(&self, id: &str) -> Result<(), &'static str> {
        let (control, window, cancel_sent) = {
            let mut current = self.current.lock().map_err(|_| "fed_pairing_expired")?;
            let attempt = current
                .as_mut()
                .filter(|attempt| !attempt.finished && attempt.id == id)
                .ok_or("fed_pairing_expired")?;
            if attempt.cancelled {
                return Ok(());
            }
            attempt.cancelled = true;
            attempt.prompt_ended.cancel();
            // Cancellation can race a grant the target already committed, so
            // show neither outcome until the target's final `remote_pair_done`
            // frame (fed-wire §3.10) says whether the device was granted.
            self.publish(attempt, "cancelling", Value::Null);
            (
                attempt.target.clone(),
                attempt.window,
                attempt.cancel_sent.clone(),
            )
        };
        if let Some(window) = window {
            if !control.send(Frame::Cancel(window)).await {
                self.lost(&control, RefusalCode::TargetUnavailable);
            }
            cancel_sent.cancel();
        }
        Ok(())
    }

    async fn expire(&self, id: &str) {
        let (control, window, cancel_sent) = {
            let Ok(mut current) = self.current.lock() else {
                return;
            };
            let Some(outgoing) = current
                .as_mut()
                .filter(|outgoing| outgoing.id == id && !outgoing.finished)
            else {
                return;
            };
            if outgoing.window.is_none() {
                // An open refusal carries no window id. Do not let a late
                // response answer another open on this session.
                outgoing.target.quarantine();
                self.finish(outgoing, "expired", Some(RefusalCode::Expired));
                return;
            }
            // The target may have committed a grant just before this deadline
            // and still be sending `done`. After `opened`, only that `done` or
            // the loss of the control session settles the attempt, so the
            // deadline ends the local prompt and asks the target to cancel,
            // exactly like an operator cancel.
            if outgoing.cancelled {
                return;
            }
            outgoing.cancelled = true;
            outgoing.prompt_ended.cancel();
            self.publish(outgoing, "cancelling", Value::Null);
            (
                outgoing.target.clone(),
                outgoing.window,
                outgoing.cancel_sent.clone(),
            )
        };
        if let Some(window) = window {
            if !control.send(Frame::Cancel(window)).await {
                self.lost(&control, RefusalCode::TargetUnavailable);
            }
            cancel_sent.cancel();
        }
    }
}

impl Outgoing {
    fn matches(&self, control: &Control) -> bool {
        self.target.session == control.session
            && self.target.key == control.key
            && !control.ended.is_cancelled()
    }
    fn live(&self) -> bool {
        !self.finished
            && !self.cancelled
            && !self.target.ended.is_cancelled()
            && Instant::now() < self.deadline
    }
}

impl RemotePairHub {
    pub(crate) async fn open_confirmer(
        self: &Arc<Self>,
        target: &str,
        device: &str,
        class: Class,
    ) -> Result<String, &'static str> {
        let config = self.config.get().ok_or("fed_not_ready")?;
        let mut control = {
            let controls = self.controls.lock().map_err(|_| "fed_target_unavailable")?;
            controls
                .values()
                .find(|control| {
                    control.key.fingerprint() == target
                        && control.remote_pair
                        && control.batch_device.is_none()
                        && !control.ended.is_cancelled()
                        && !control.handle.is_closed()
                })
                .cloned()
                .ok_or("fed_target_unavailable")?
        };
        let store = Arc::clone(&self.store);
        let own = config.keypair.public();
        let device_fingerprint = device.to_owned();
        let target = control.key;
        let (checked, name) = run_blocking("remote pairing selection", move || {
            let registry = store.remote_pair_devices(own)?;
            let device = registry
                .into_iter()
                .find(|device| device.key.fingerprint() == device_fingerprint);
            Ok::<_, cortexkit_store::StoreError>((device, store.paired_device_name(target)?))
        })
        .await
        .map_err(|_| "fed_not_ready")?
        .map_err(|_| "fed_not_ready")?;
        // A rename in the account doesn't renew the session, which keeps the old name.
        if let Some(name) = name {
            control.name = name;
        }
        if !self.current_computer(&control).await {
            // The session can end while the store is read, for a reconnect say.
            // That says nothing about the pairing, and the caller can try again.
            return Err(
                if control.ended.is_cancelled() || control.handle.is_closed() {
                    "fed_target_unavailable"
                } else {
                    "fed_not_paired"
                },
            );
        }
        let device = checked
            .filter(|device| device.key != control.key)
            .ok_or("fed_not_account_device")?;
        if device.class != Some(class) {
            return Err("fed_class_not_allowed");
        }
        let mut id = [0; 16];
        rand::rngs::OsRng
            .try_fill_bytes(&mut id)
            .map_err(|_| "fed_not_ready")?;
        let id = hex::encode(id);
        let deadline = Instant::now() + Duration::from_secs(wire::WINDOW_LIFETIME_S);
        let watched = {
            let mut current = self.confirmer.current.lock().map_err(|_| "fed_not_ready")?;
            if current.as_ref().is_some_and(|attempt| !attempt.finished) {
                return Err("fed_pairing_busy");
            }
            let leases = (
                self.arbiter.device(device.key).ok_or("fed_pairing_busy")?,
                self.arbiter
                    .target(&control, None)
                    .ok_or("fed_pairing_busy")?,
            );
            let attempt = Outgoing {
                id: id.clone(),
                target: control.clone(),
                target_name: prompt_name(&control.name, control.key),
                device_name: prompt_name(device.name.as_deref().unwrap_or_default(), device.key),
                device_platform: prompt_platform(&device.platform),
                device_key: device.key,
                class,
                deadline,
                window: None,
                code: None,
                refused: None,
                answering: false,
                confirm_sent: false,
                cancelled: false,
                finished: false,
                prompt_ended: CancellationToken::new(),
                cancel_sent: CancellationToken::new(),
                settled: CancellationToken::new(),
                leases: Some(leases),
            };
            let watched = (attempt.cancel_sent.clone(), attempt.settled.clone());
            self.confirmer.publish(&attempt, "open", Value::Null);
            *current = Some(attempt);
            watched
        };
        if !control
            .send(Frame::Open {
                device_key: *device.key.as_bytes(),
                class,
            })
            .await
        {
            control.unanswered_open.store(false, Ordering::Release);
            self.confirmer
                .lost(&control, RefusalCode::TargetUnavailable);
            return Err("fed_target_unavailable");
        }
        let hub = Arc::clone(self);
        let expires = id.clone();
        let session_ended = control.ended.clone();
        let (cancel_sent, settled) = watched;
        if !self.spawn_tracked(async move {
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => hub.confirmer.expire(&expires).await,
                () = cancel_sent.cancelled() => {}
                () = settled.cancelled() => return,
                () = session_ended.cancelled() => return,
            }
            // After `opened`, a cancel (the operator's or the deadline's) is
            // settled only by the target's `done`: it may have granted the
            // device just before. Wait for that a bounded time.
            tokio::select! {
                () = cancel_sent.cancelled() => {}
                () = settled.cancelled() => return,
                () = session_ended.cancelled() => return,
            }
            tokio::select! {
                () = tokio::time::sleep(CANCEL_RESULT_WAIT) => hub.confirmer.result_unknown(&expires),
                () = settled.cancelled() => {}
                () = session_ended.cancelled() => {}
            }
        }) {
            self.confirmer.expire(&id).await;
            return Err("fed_not_ready");
        }
        Ok(id)
    }
}

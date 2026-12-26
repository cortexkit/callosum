use super::*;

/// Cancels for targets whose windows an ended or lost child leaves open.
/// They are sent after the progress lock is released, all at once, so one
/// full control queue neither holds up the batch nor delays the others.
pub(super) type Cancels = Vec<(Control, wire::Window)>;

pub(super) async fn send_cancels(cancels: Cancels) {
    futures_util::future::join_all(
        cancels
            .iter()
            .map(|(control, window)| control.send(Frame::Cancel(*window))),
    )
    .await;
}

impl RemotePairHub {
    pub(crate) async fn accept_batch(
        self: &Arc<Self>,
        caller: &Caller,
        params: OfferAcceptParams,
    ) -> Result<(), &'static str> {
        let batch = self.named_offer(params.batch_id, caller)?;
        // Store revalidation runs before the progress lock is taken, so it
        // never holds up the batch's other work.
        if !self.offer_admits(&batch, caller).await {
            return Err("fed_pairing_not_found");
        }
        let mut state = batch.progress.lock().await;
        let offered: HashSet<_> = state
            .children
            .iter()
            .map(|c| LowerHex(*c.control.key.as_bytes()))
            .collect();
        let partition: HashSet<_> = params
            .targets
            .iter()
            .chain(params.excluded.iter().map(|x| &x.target_key))
            .copied()
            .collect();
        if partition != offered || partition.len() != params.targets.len() + params.excluded.len() {
            return Err("fed_bad_request");
        }
        if state.accepted || state.phase != BatchState::Offered {
            return Ok(());
        }
        if state.offered.as_ref().is_some_and(Deadline::passed) {
            let cancels = batch.end_unconfirmed(&mut state, BatchOutcome::Cancelled);
            drop(state);
            send_cancels(cancels).await;
            return Ok(());
        }
        state.accepted = true;
        state.phase = BatchState::Pairing;
        if params.targets.is_empty() {
            state.exiting = BatchOutcome::Declined;
        }
        for excluded in params.excluded {
            let child = state
                .children
                .iter_mut()
                .find(|c| *c.control.key.as_bytes() == excluded.target_key.0)
                .expect("partition checked");
            let result = match excluded.reason {
                ExclusionReason::KeyDisagrees => {
                    self.batch_alert(
                        batch.id,
                        child,
                        "its key isn't the one that your account has for it",
                    );
                    TargetState::KeyDisagrees
                }
                ExclusionReason::AlreadyPaired => TargetState::AlreadyPaired,
                ExclusionReason::Declined => TargetState::Declined,
            };
            child.finish(result, None);
        }
        for target in params.targets {
            let hub = self.clone();
            let batch = batch.clone();
            if !self.spawn_tracked(async move {
                hub.open_child(&batch, target).await;
            }) {
                state
                    .children
                    .iter_mut()
                    .find(|child| *child.control.key.as_bytes() == target.0)
                    .expect("partition checked")
                    .finish(TargetState::Skipped, Some(TargetCode::TargetUnavailable));
            }
        }
        batch.settle(&mut state);
        Ok(())
    }

    /// Open one accepted target. The progress lock is held only to read and
    /// update the child: the store revalidation and the wait for the
    /// target's control queue run without it, so one slow target can't hold
    /// up the others, their frames, or the batch's cancellation.
    async fn open_child(&self, batch: &Batch, key: Key) {
        let open = |state: &Progress| {
            state.phase == BatchState::Pairing && state.exiting != BatchOutcome::Cancelled
        };
        let control = {
            let state = batch.progress.lock().await;
            if !open(&state) {
                return;
            }
            state
                .children
                .iter()
                .find(|c| *c.control.key.as_bytes() == key.0)
                .expect("accepted child")
                .control
                .clone()
        };
        let owner_live = self.owner_live(batch).await;
        let available =
            owner_live && self.current_computer(&control).await && !control.handle.is_closed();
        let deadline = {
            let mut state = batch.progress.lock().await;
            if !open(&state) {
                return;
            }
            if !owner_live {
                let cancels = batch.end_unconfirmed(&mut state, BatchOutcome::Cancelled);
                drop(state);
                send_cancels(cancels).await;
                return;
            }
            let child = state
                .children
                .iter_mut()
                .find(|c| *c.control.key.as_bytes() == key.0)
                .expect("accepted child");
            if child.state != TargetState::Waiting || child.lease.is_some() {
                return;
            }
            let refusal = if !available {
                Err(TargetCode::TargetUnavailable)
            } else if let Some(lease) = self.arbiter.target(&control, Some(batch.id)) {
                child.lease = Some(lease);
                let deadline = Deadline::after(WINDOW_LIFETIME);
                child.deadline = Some(deadline.clone());
                Ok(deadline)
            } else {
                Err(TargetCode::Busy)
            };
            match refusal {
                Ok(deadline) => deadline,
                Err(code) => {
                    child.finish(TargetState::Skipped, Some(code));
                    batch.settle(&mut state);
                    return;
                }
            }
        };
        // A cancel while the open waits for the target's queue keeps it from
        // going out: no window is opened and no hourly open spent on it.
        let sent = Self::send_under_owner(
            batch,
            &control,
            &deadline,
            Frame::Open {
                device_key: *batch.device_key.as_bytes(),
                class: batch.class,
            },
            Some(&batch.stopping),
        )
        .await;
        let mut state = batch.progress.lock().await;
        if !sent {
            control.unanswered_open.store(false, Ordering::Release);
            // Unless the child already ended another way while the open was
            // waiting for the queue.
            if let Some(child) = state.children.iter_mut().find(|c| {
                *c.control.key.as_bytes() == key.0
                    && c.lease.is_some()
                    && c.state == TargetState::Waiting
            }) {
                // A batch cancelled while the open waited for the queue ends
                // the child as cancelled before open, like `end_unconfirmed`.
                let cancelled = child.cancel_pending;
                child.finish(
                    TargetState::Skipped,
                    Some(if cancelled || batch.owner.ended().is_cancelled() {
                        TargetCode::Expired
                    } else {
                        TargetCode::TargetUnavailable
                    }),
                );
            }
        }
        batch.settle(&mut state);
    }

    /// Send `frame` to the target while the batch's owner and the target's
    /// session last. With `stop`, a cancellation of that token while the
    /// frame waits for the queue also keeps it from being sent.
    async fn send_under_owner(
        batch: &Batch,
        control: &Control,
        deadline: &Deadline,
        frame: Frame,
        stop: Option<&CancellationToken>,
    ) -> bool {
        let ended = batch.owner.ended();
        let stopped = || stop.is_some_and(CancellationToken::is_cancelled);
        tokio::select! {
            biased;
            () = ended.cancelled() => false,
            () = control.ended.cancelled() => false,
            () = async { match stop { Some(stop) => stop.cancelled().await, None => std::future::pending().await } } => false,
            result = tokio::time::timeout_at(deadline.timer.min(Instant::now() + Duration::from_secs(3)), control.handle.reserve_send()) => {
                let Ok(Ok(permit)) = result else { return false };
                !ended.is_cancelled() && !control.ended.is_cancelled() && !stopped() && !deadline.passed()
                    && permit.send(OutboundFrame { header_json: frame.header().into_bytes(), body: Vec::new() }).is_ok()
            }
        }
    }

    pub(crate) async fn report_batch(
        &self,
        caller: &Caller,
        params: OfferReportParams,
    ) -> Result<(), &'static str> {
        let batch = self.named_offer(params.batch_id, caller)?;
        if !self.offer_admits(&batch, caller).await {
            return Err("fed_pairing_not_found");
        }
        let window = wire::Window {
            id: params.window_id.0,
            generation: params.generation.0,
        };
        let reportable = |c: &Child| {
            *c.control.key.as_bytes() == params.target_key.0
                && c.window == Some(window)
                && c.live()
                && c.state == TargetState::Opened
                && c.report.is_none()
        };
        let control = {
            let state = batch.progress.lock().await;
            match state.children.iter().find(|c| reportable(c)) {
                Some(child) => child.control.clone(),
                None => return Ok(()),
            }
        };
        if !self.current_computer(&control).await {
            return Ok(());
        }
        {
            let mut state = batch.progress.lock().await;
            let Some(child) = state.children.iter_mut().find(|c| reportable(c)) else {
                return Ok(());
            };
            if !batch.owner.admits(caller) {
                return Ok(());
            }
            child.report = Some(params.transcript_hash);
            batch.settle(&mut state);
        }
        self.compare(&batch, params.target_key.0).await;
        Ok(())
    }

    pub(in super::super) async fn batch_frame(&self, id: BatchId, control: &Control, frame: Frame) {
        let Some(batch) = self.batches.get(id) else {
            return;
        };
        // Revalidate before taking the lock; a store read must not hold up
        // the batch's other targets.
        if !self.current_computer(control).await {
            return;
        }
        let mut cancel = None;
        let mut compare = false;
        {
            let mut state = batch.progress.lock().await;
            let Some(child) = state
                .children
                .iter_mut()
                .find(|c| c.control.matches(control) && c.lease.is_some())
            else {
                return;
            };
            if child.cancel_pending {
                match frame {
                    Frame::Opened(window)
                        if control
                            .last_opened
                            .fetch_max(window.generation.get(), Ordering::AcqRel)
                            < window.generation.get() =>
                    {
                        control.unanswered_open.store(false, Ordering::Release);
                        cancel = Some(window);
                    }
                    Frame::OpenRefused(_) => {
                        control.unanswered_open.store(false, Ordering::Release)
                    }
                    _ => return,
                }
                child.finish(TargetState::Skipped, Some(TargetCode::Expired));
            } else {
                match frame {
                    Frame::Opened(window) if child.window.is_none() && child.live() => {
                        if control
                            .last_opened
                            .fetch_max(window.generation.get(), Ordering::AcqRel)
                            >= window.generation.get()
                        {
                            return;
                        }
                        control.unanswered_open.store(false, Ordering::Release);
                        child.state = TargetState::Opened;
                        child.window = Some(window);
                    }
                    Frame::OpenRefused(refusal) if child.window.is_none() && child.live() => {
                        control.unanswered_open.store(false, Ordering::Release);
                        let code = match refusal {
                            wire::OpenRefusal::Plain(code) => target_code(code),
                            wire::OpenRefusal::HourlyLimit(_) => TargetCode::Busy,
                        };
                        child.finish(TargetState::Skipped, Some(code));
                    }
                    Frame::Code { attempt, .. }
                        if child.live()
                            && child.window == Some(attempt.window)
                            && child.state == TargetState::Opened
                            && child.proof.is_none() =>
                    {
                        child.proof = Some(attempt);
                        compare = true;
                    }
                    Frame::WindowRefused { window, code } if child.window == Some(window) => {
                        child.refusal.get_or_insert(code);
                    }
                    Frame::Done { window, outcome } if child.window == Some(window) => {
                        if outcome == wire::DoneOutcome::Granted {
                            if child.verdict.is_none() {
                                // A grant before this computer confirmed is
                                // ignored, unless a matching confirm is on its
                                // way: then the target may have acted on it
                                // before the match was recorded.
                                let (Some(proof), Some(report), true) =
                                    (child.proof, child.report, child.confirming)
                                else {
                                    return;
                                };
                                child.record_match(proof.window, report);
                            }
                            child.finish(TargetState::Granted, None);
                        } else if child.verdict.is_none()
                            && !child.confirming
                            && child.refusal == Some(RefusalCode::Expired)
                        {
                            child.finish(TargetState::Expired, Some(TargetCode::Expired));
                        } else {
                            child.finish(
                                TargetState::NotGranted,
                                Some(child.refusal.map_or(TargetCode::Failed, target_code)),
                            );
                        }
                    }
                    _ => return,
                }
            }
            batch.settle(&mut state);
        }
        if let Some(window) = cancel {
            control.send(Frame::Cancel(window)).await;
        }
        if compare {
            self.compare(&batch, *control.key.as_bytes()).await;
        }
    }

    /// Compare a child's two transcript hashes once both are known, and send
    /// the target the verdict. Runs without the progress lock: the owner's
    /// revalidation and the target's queue wait must not hold up the batch.
    /// While a matching `confirm` is on its way, the child is marked
    /// `confirming`, so a loss or a grant in that gap is handled as after a
    /// match.
    async fn compare(&self, batch: &Batch, key: [u8; 32]) {
        let comparable = |c: &Child| {
            *c.control.key.as_bytes() == key
                && c.lease.is_some()
                && c.state == TargetState::Opened
                && c.verdict.is_none()
        };
        let (control, proof, report, deadline) = {
            let mut state = batch.progress.lock().await;
            let Some(child) = state.children.iter_mut().find(|c| comparable(c)) else {
                return;
            };
            let (Some(proof), Some(report)) = (child.proof, child.report) else {
                return;
            };
            if child.confirming || !child.live() {
                return;
            }
            let Some(deadline) = child.deadline.clone() else {
                return;
            };
            child.confirming = proof.transcript_hash == report.0;
            (child.control.clone(), proof, report, deadline)
        };
        let owner_live = self.owner_live(batch).await;
        let matched = proof.transcript_hash == report.0;
        let sent = owner_live
            && matched
            && Self::send_under_owner(
                batch,
                &control,
                &deadline,
                Frame::Confirm {
                    attempt: proof,
                    decision: Decision::Confirm,
                },
                // A matching child is confirmed under the batch's consent; a
                // later cancel leaves it to finish (fed-wire: only
                // unconfirmed children end).
                None,
            )
            .await;
        let mut cancel = false;
        {
            let mut state = batch.progress.lock().await;
            let Some(child) = state
                .children
                .iter_mut()
                .find(|c| comparable(c) && c.window == Some(proof.window))
            else {
                return;
            };
            child.confirming = false;
            if sent {
                child.record_match(proof.window, report);
            } else if !owner_live {
                // The owner's loss ends the batch elsewhere. A check that
                // failed while the owner is still there (a store read
                // error, say) must not leave the child to expire with both
                // hashes in hand: `monitor_batch` compares again shortly.
                if !batch.owner.ended().is_cancelled() {
                    child.compare_retry = Some(Instant::now() + COMPARE_RETRY);
                }
            } else if !matched {
                self.batch_alert(
                    batch.id,
                    child,
                    "somebody may have got in between the two computers",
                );
                child.finish(TargetState::Mismatch, None);
                cancel = true;
            } else {
                child.finish(TargetState::Expired, Some(TargetCode::Expired));
                cancel = true;
            }
            batch.settle(&mut state);
        }
        if cancel {
            control.send(Frame::Cancel(proof.window)).await;
        }
    }

    pub(in super::super) async fn batch_control_lost(&self, control: &Control) {
        let Some(batch) = self
            .arbiter
            .batch(control)
            .and_then(|id| self.batches.get(id))
        else {
            return;
        };
        let mut state = batch.progress.lock().await;
        if let Some(child) = state
            .children
            .iter_mut()
            .find(|c| c.control.matches(control) && c.lease.is_some())
        {
            // A lost control session gets no cancel.
            let _ = child.lost(false);
            batch.settle(&mut state);
        }
    }

    fn batch_alert(&self, id: BatchId, child: &Child, reason: &'static str) {
        let computer = child.control.key.fingerprint();
        tracing::warn!(target: "runtime", peer_id = %computer, name = %child.name, detail = reason,
            "remote pairing alert");
        let Some(notices) = self.notices.get().cloned() else {
            return;
        };
        let params = crate::notice::attention(
            &format!("Pairing with {} was stopped: {reason}.", child.name),
            format!("remote-pairing:{}:{computer}", hex::encode(id.0)),
        );
        self.spawn_tracked(async move {
            if notices
                .call("notice.post", params, Duration::from_secs(3))
                .await
                .is_err()
            {
                tracing::warn!(target: "runtime", peer_id = %computer,
                    "could not post the remote pairing alert");
            }
        });
    }
}

impl Child {
    /// End a child whose attempt can no longer finish. With `cancel`, the
    /// target's open window is returned for a cancel the caller sends once
    /// the progress lock is released.
    fn lost(&mut self, cancel: bool) -> Option<(Control, wire::Window)> {
        if self.verdict.is_some() || self.confirming {
            // The target may have granted on a confirm already sent.
            self.finish(TargetState::ResultUnknown, None);
            None
        } else if let Some(window) = self.window {
            self.finish(TargetState::Expired, Some(TargetCode::Expired));
            cancel.then(|| (self.control.clone(), window))
        } else {
            self.finish(
                TargetState::Skipped,
                Some(if cancel {
                    TargetCode::Expired
                } else {
                    TargetCode::TargetUnavailable
                }),
            );
            None
        }
    }
}

impl Batch {
    /// End every child that hasn't settled. Returns the cancels to send once
    /// the progress lock is released (see [`send_cancels`]).
    #[must_use]
    pub(super) fn end_unconfirmed(&self, state: &mut Progress, outcome: BatchOutcome) -> Cancels {
        let mut cancels = Vec::new();
        if state.phase == BatchState::Ended {
            return cancels;
        }
        state.exiting = outcome;
        self.prompt_ended.cancel();
        self.stopping.cancel();
        for child in &mut state.children {
            match child.state {
                TargetState::Waiting if child.lease.is_some() => {
                    // The target may have opened a window but not sent its ID yet.
                    // Keep the control slot so its late Opened can be cancelled.
                    child.cancel_pending = true;
                }
                TargetState::Waiting => child.finish(
                    TargetState::Skipped,
                    Some(if outcome == BatchOutcome::Declined {
                        TargetCode::Declined
                    } else {
                        TargetCode::Expired
                    }),
                ),
                TargetState::Opened => cancels.extend(child.lost(true)),
                _ => {}
            }
        }
        self.settle(state);
        cancels
    }
}

impl RemotePairHub {
    pub(super) async fn monitor_batch(&self, batch: Arc<Batch>) {
        let Some(config) = self.config() else { return };
        let mut updates = batch.subscribe();
        let mut device_lost = false;
        loop {
            updates.borrow_and_update();
            let deadline = {
                let state = batch.progress.lock().await;
                match state.phase {
                    BatchState::Ended => break,
                    BatchState::Confirming => Some(batch.prompt.timer),
                    BatchState::Offered => state.offered.as_ref().map(|offered| offered.timer),
                    BatchState::Pairing => state
                        .children
                        .iter()
                        .flat_map(|child| {
                            [
                                child.deadline.as_ref().map(|deadline| deadline.timer),
                                child.compare_retry,
                            ]
                        })
                        .flatten()
                        .min(),
                }
            };
            let mut retries = Vec::new();
            let cancels = tokio::select! {
                biased;
                () = config.shutdown.cancelled() => return,
                () = batch.owner.ended().cancelled(), if !device_lost => {
                    device_lost = true;
                    let mut state = batch.progress.lock().await;
                    let outcome = if state.phase == BatchState::Confirming { BatchOutcome::Declined } else { BatchOutcome::Cancelled };
                    batch.end_unconfirmed(&mut state, outcome)
                },
                () = async { match deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }} => {
                    let mut state = batch.progress.lock().await;
                    let now = Instant::now();
                    match state.phase {
                        BatchState::Confirming => batch.end_unconfirmed(&mut state, BatchOutcome::Declined),
                        BatchState::Offered if state.offered.as_ref().is_some_and(Deadline::passed) => {
                            batch.end_unconfirmed(&mut state, BatchOutcome::Cancelled)
                        },
                        BatchState::Pairing => {
                            let cancels = state
                                .children
                                .iter_mut()
                                .filter(|child| child.deadline.as_ref().is_some_and(Deadline::passed))
                                .filter_map(|child| child.lost(true))
                                .collect();
                            for child in &mut state.children {
                                if child.compare_retry.is_some_and(|at| now >= at) {
                                    child.compare_retry = None;
                                    retries.push(*child.control.key.as_bytes());
                                }
                            }
                            batch.settle(&mut state);
                            cancels
                        },
                        _ => Vec::new(),
                    }
                },
                result = updates.changed() => if result.is_err() { return; } else { Vec::new() },
            };
            send_cancels(cancels).await;
            for key in retries {
                self.compare(&batch, key).await;
            }
        }
        tokio::select! {
            () = config.shutdown.cancelled() => {},
            () = tokio::time::sleep(RESULT_RETENTION) => {},
        }
        self.batches.remove(batch.id);
    }
}

fn target_code(code: RefusalCode) -> TargetCode {
    match code {
        RefusalCode::Declined => TargetCode::Declined,
        RefusalCode::Expired => TargetCode::Expired,
        RefusalCode::Busy => TargetCode::Busy,
        RefusalCode::TargetUnavailable => TargetCode::TargetUnavailable,
        RefusalCode::NotPaired => TargetCode::NotPaired,
        RefusalCode::NotAllowed => TargetCode::NotAllowed,
        RefusalCode::NotAccountDevice => TargetCode::NotAccountDevice,
        RefusalCode::ClassNotAllowed => TargetCode::ClassNotAllowed,
    }
}

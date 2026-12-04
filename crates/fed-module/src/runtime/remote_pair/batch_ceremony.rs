use super::*;

impl RemotePairHub {
    pub(crate) async fn accept_batch(
        self: &Arc<Self>,
        caller: &Caller,
        params: OfferAcceptParams,
    ) -> Result<(), &'static str> {
        let batch = self.named_offer(params.batch_id, caller)?;
        let mut state = batch.progress.lock().await;
        if !self.offer_admits(&batch, caller).await {
            return Err("fed_pairing_not_found");
        }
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
        if state
            .offered
            .is_some_and(|at| Instant::now() >= at + OFFER_LIFETIME)
        {
            batch
                .end_unconfirmed(&mut state, BatchOutcome::Cancelled)
                .await;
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
                        "the device's account registry disagreed with the offered computer key",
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

    async fn open_child(&self, batch: &Batch, key: Key) {
        let mut state = batch.progress.lock().await;
        if state.phase != BatchState::Pairing || state.exiting == BatchOutcome::Cancelled {
            return;
        }
        if !self.owner_live(batch).await {
            batch
                .end_unconfirmed(&mut state, BatchOutcome::Cancelled)
                .await;
            return;
        }
        let child = state
            .children
            .iter_mut()
            .find(|c| *c.control.key.as_bytes() == key.0)
            .expect("accepted child");
        let control = child.control.clone();
        let refusal = if !self.current_computer(&control).await || control.handle.is_closed() {
            Some(TargetCode::TargetUnavailable)
        } else if let Some(lease) = self.arbiter.target(&control, Some(batch.id)) {
            child.lease = Some(lease);
            let deadline = Instant::now() + WINDOW_LIFETIME;
            child.deadline = Some(deadline);
            if Self::send_under_owner(
                batch,
                &control,
                deadline,
                Frame::Open {
                    device_key: *batch.device_key.as_bytes(),
                    class: batch.class,
                },
            )
            .await
            {
                None
            } else {
                control.unanswered_open.store(false, Ordering::Release);
                Some(if batch.owner.ended().is_cancelled() {
                    TargetCode::Expired
                } else {
                    TargetCode::TargetUnavailable
                })
            }
        } else {
            Some(TargetCode::Busy)
        };
        if let Some(code) = refusal {
            child.finish(TargetState::Skipped, Some(code));
        }
        batch.settle(&mut state);
    }

    async fn send_under_owner(
        batch: &Batch,
        control: &Control,
        deadline: Instant,
        frame: Frame,
    ) -> bool {
        let ended = batch.owner.ended();
        tokio::select! {
            biased;
            () = ended.cancelled() => false,
            () = control.ended.cancelled() => false,
            result = tokio::time::timeout_at(deadline.min(Instant::now() + Duration::from_secs(3)), control.handle.reserve_send()) => {
                let Ok(Ok(permit)) = result else { return false };
                !ended.is_cancelled() && !control.ended.is_cancelled() && Instant::now() < deadline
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
        let mut state = batch.progress.lock().await;
        if !self.offer_admits(&batch, caller).await {
            return Err("fed_pairing_not_found");
        }
        let window = wire::Window {
            id: params.window_id.0,
            generation: params.generation.0,
        };
        if let Some(child) = state.children.iter_mut().find(|c| {
            *c.control.key.as_bytes() == params.target_key.0
                && c.window == Some(window)
                && c.live()
                && c.state == TargetState::Opened
                && c.report.is_none()
        }) {
            if !self.current_computer(&child.control).await
                || !child.live()
                || !batch.owner.admits(caller)
            {
                return Ok(());
            }
            child.report = Some(params.transcript_hash);
            self.compare(&batch, child).await;
            batch.settle(&mut state);
        }
        Ok(())
    }

    pub(in super::super) async fn batch_frame(&self, id: BatchId, control: &Control, frame: Frame) {
        let Some(batch) = self.batches.get(id) else {
            return;
        };
        let mut state = batch.progress.lock().await;
        let Some(child) = state
            .children
            .iter_mut()
            .find(|c| c.control.matches(control) && c.lease.is_some())
        else {
            return;
        };
        if !self.current_computer(control).await {
            return;
        }
        if child.cancel_pending {
            match frame {
                Frame::Opened(window)
                    if control
                        .last_opened
                        .fetch_max(window.generation.get(), Ordering::AcqRel)
                        < window.generation.get() =>
                {
                    control.unanswered_open.store(false, Ordering::Release);
                    control.send(Frame::Cancel(window)).await;
                }
                Frame::OpenRefused(_) => control.unanswered_open.store(false, Ordering::Release),
                _ => return,
            }
            child.cancel_pending = false;
            child.finish(TargetState::Skipped, Some(TargetCode::Expired));
            batch.settle(&mut state);
            return;
        }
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
                self.compare(&batch, child).await;
            }
            Frame::WindowRefused { window, code } if child.window == Some(window) => {
                child.refusal.get_or_insert(code);
            }
            Frame::Done { window, outcome } if child.window == Some(window) => {
                if outcome == wire::DoneOutcome::Granted {
                    if child.verdict.is_none() {
                        return;
                    }
                    child.finish(TargetState::Granted, None);
                } else if child.verdict.is_none() && child.refusal == Some(RefusalCode::Expired) {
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
        batch.settle(&mut state);
    }

    async fn compare(&self, batch: &Batch, child: &mut Child) {
        let (Some(proof), Some(report)) = (child.proof, child.report) else {
            return;
        };
        if !self.owner_live(batch).await || !child.live() {
            return;
        }
        if proof.transcript_hash != report.0 {
            child.control.send(Frame::Cancel(proof.window)).await;
            self.batch_alert(
                batch.id,
                child,
                "the connection to this computer may have been intercepted",
            );
            child.finish(TargetState::Mismatch, None);
        } else if Self::send_under_owner(
            batch,
            &child.control,
            child.deadline.expect("live child has a deadline"),
            Frame::Confirm {
                attempt: proof,
                decision: Decision::Confirm,
            },
        )
        .await
        {
            child.record_match(proof.window, report);
        } else {
            child.control.send(Frame::Cancel(proof.window)).await;
            child.finish(TargetState::Expired, Some(TargetCode::Expired));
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
            child.lost(false).await;
            batch.settle(&mut state);
        }
    }

    fn batch_alert(&self, id: BatchId, child: &Child, reason: &'static str) {
        let computer = child.control.key.fingerprint();
        tracing::warn!(target: "runtime", name = %child.name, %computer, "remote pairing alert: {reason}");
        let Some(notices) = self.notices.get().cloned() else {
            return;
        };
        let params = serde_json::json!({"title": format!("Remote pairing alert for {} ({}): {reason}", child.name, &computer[..8]),
            "severity": "attention", "key": format!("remote-pairing:{}:{computer}", hex::encode(id.0)) });
        self.spawn_tracked(async move {
            if notices.call("notice.post", params, Duration::from_secs(3)).await.is_err() {
                tracing::warn!(target: "runtime", %computer, "could not post the remote pairing alert");
            }
        });
    }
}

impl Child {
    async fn lost(&mut self, cancel: bool) {
        if self.verdict.is_some() {
            self.finish(TargetState::ResultUnknown, None);
        } else if let Some(window) = self.window {
            if cancel {
                self.control.send(Frame::Cancel(window)).await;
            }
            self.finish(TargetState::Expired, Some(TargetCode::Expired));
        } else {
            self.cancel_pending = false;
            self.finish(
                TargetState::Skipped,
                Some(if cancel {
                    TargetCode::Expired
                } else {
                    TargetCode::TargetUnavailable
                }),
            );
        }
    }
}

impl Batch {
    pub(super) async fn end_unconfirmed(&self, state: &mut Progress, outcome: BatchOutcome) {
        if state.phase == BatchState::Ended {
            return;
        }
        state.exiting = outcome;
        self.prompt_ended.cancel();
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
                TargetState::Opened => child.lost(true).await,
                _ => {}
            }
        }
        self.settle(state);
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
                    BatchState::Confirming => Some(batch.started + PROMPT_LIFETIME),
                    BatchState::Offered => state.offered.map(|at| at + OFFER_LIFETIME),
                    BatchState::Pairing => state
                        .children
                        .iter()
                        .filter_map(|child| child.deadline)
                        .min(),
                }
            };
            tokio::select! {
                biased;
                () = config.shutdown.cancelled() => return,
                () = batch.owner.ended().cancelled(), if !device_lost => {
                    device_lost = true;
                    let mut state = batch.progress.lock().await;
                    let outcome = if state.phase == BatchState::Confirming { BatchOutcome::Declined } else { BatchOutcome::Cancelled };
                    batch.end_unconfirmed(&mut state, outcome).await;
                },
                () = async { match deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }} => {
                    let mut state = batch.progress.lock().await;
                    let now = Instant::now();
                    match state.phase {
                        BatchState::Confirming => batch.end_unconfirmed(&mut state, BatchOutcome::Declined).await,
                        BatchState::Offered if state.offered.is_some_and(|at| now >= at + OFFER_LIFETIME) => {
                            batch.end_unconfirmed(&mut state, BatchOutcome::Cancelled).await;
                        },
                        BatchState::Pairing => {
                            for child in &mut state.children {
                                if child.deadline.is_some_and(|deadline| now >= deadline) { child.lost(true).await; }
                            }
                            batch.settle(&mut state);
                        },
                        _ => {},
                    }
                },
                result = updates.changed() => if result.is_err() { return; },
            }
        }
        tokio::select! {
            () = config.shutdown.cancelled() => {},
            () = tokio::time::sleep(RESULT_RETENTION) => {},
        }
        self.batches.batches.lock().unwrap().remove(&batch.id);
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

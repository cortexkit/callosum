use sha2::{Digest, Sha256};

use super::*;

impl Hub {
    pub(super) async fn confirm<F, Fut>(
        self: &Arc<Self>,
        params: ConfirmParams,
        caller_ended: impl std::future::Future<Output = ()>,
        ask: F,
    ) -> Result<Row>
    where
        F: FnOnce(Question) -> Fut,
        Fut: std::future::Future<Output = std::result::Result<(), OperatorConfirmError>>,
    {
        let enrolled = self.enrolled()?;
        let (review, m0, canceled, expires) = {
            let mut live = self.serial.lock().await;
            let (mut entry, mut saved) = self.find(&enrolled, &params.request)?;
            let row = saved.row.clone().ok_or_else(|| refused("over"))?;
            if matches!(row.step, Step::Deciding | Step::Approving | Step::Added) {
                return Ok(row);
            }
            let pending = live
                .pending
                .as_mut()
                .filter(|pending| {
                    pending.request == params.request && pending.binding == enrolled.binding
                })
                .ok_or_else(|| refused("over"))?;
            let expires = row
                .ends_at_ms
                .filter(|until| *until > now_ms())
                .ok_or_else(|| refused("over"))?;
            let review =
                self.review(pending.review.about.clone(), pending.review.network.clone())?;
            if pending.review != review || !matches_review(&row, &params) {
                let new = self.asking_row(&params.request, &review, expires)?;
                pending.review = review;
                saved.row = Some(new.clone());
                self.save(&mut entry, &saved)?;
                return Err(Refused::changed(&new));
            }
            if pending.confirm.is_some() {
                return Err(refused("busy"));
            }
            let canceled = CancellationToken::new();
            pending.confirm = Some(canceled.clone());
            (review, pending.m0.clone(), canceled, expires)
        };

        let result = tokio::select! {
            biased;
            _ = canceled.cancelled() => Err(refused("over")),
            result = async {
                let challenge = self.challenge(&enrolled, &params.request, Sha256::digest(&m0).into(), &review).await?;
                drop(self.lock_at_step(&enrolled, &params.request, InFlight::Exchange).await?);
                if now_ms() >= expires { return Err(refused("over")); }
                ask(words::question(&review)).await.map_err(operator_refusal)?;
                Ok(challenge)
            } => result,
            _ = caller_ended => Err(operator_refusal(OperatorConfirmError::ConnectionLost)),
        };
        // After the yes this call may lose its route. The continuation owns the
        // decision and will still persist and deliver it.
        let this = Arc::clone(self);
        let request = params.request;
        tokio::spawn(async move {
            this.confirmed(enrolled, &request, review, expires, result)
                .await
        })
        .await
        .map_err(|_| failure())?
    }

    async fn confirmed(
        self: &Arc<Self>,
        enrolled: Enrolled,
        request: &str,
        reviewed: Review,
        expires: u64,
        result: Result<Option<cloud::CheckedChallenge>>,
    ) -> Result<Row> {
        let mut live = self.serial.lock().await;
        let (mut entry, mut saved) = self.find(&enrolled, request)?;
        let pending = live
            .pending
            .as_mut()
            .filter(|pending| pending.request == request && pending.binding == enrolled.binding)
            .ok_or_else(|| refused("over"))?;
        pending.confirm = None;
        let challenge = result?;
        self.current(&enrolled.binding)?;
        if expires <= now_ms() {
            return Err(refused("over"));
        }
        let latest = self.review(reviewed.about.clone(), reviewed.network.clone())?;
        if latest != reviewed || pending.review != reviewed {
            let new = self.asking_row(request, &latest, expires)?;
            pending.review = latest;
            saved.row = Some(new.clone());
            self.save(&mut entry, &saved)?;
            return Err(Refused::changed(&new));
        }
        let mut row = saved.row.take().ok_or_else(|| refused("over"))?;
        row.set_step(Step::Deciding);
        saved.row = Some(row.clone());
        self.save(&mut entry, &saved)?;
        let pending = live.pending.take().ok_or_else(|| refused("over"))?;
        live.deciding = Some(request.into());
        let this = Arc::clone(self);
        tokio::spawn(async move {
            this.store_receipt(entry, saved, enrolled, pending, challenge, expires)
                .await;
        });
        Ok(row)
    }

    pub(super) async fn challenge(
        &self,
        enrolled: &Enrolled,
        request: &str,
        m0_sha256: [u8; 32],
        review: &Review,
    ) -> Result<Option<cloud::CheckedChallenge>> {
        if review.about.member.is_some() {
            return Ok(None);
        }
        let client = self.client()?;
        let approver = enrolled.approver();
        let target = cloud::Target {
            network: review.network.kind.decision(),
            name: &review.about.name,
            platform: view::platform(review.about.platform),
            x25519_pubkey_hex: &review.about.device_key,
            ed25519_pubkey_hex: &review.about.ed25519,
            machine_ed25519_pubkey_hex: &review.about.machine_key,
        };
        retry_delivery(|| {
            client.approval_challenge_for_digest(
                &enrolled.bearer,
                &approver,
                request,
                m0_sha256,
                &target,
                now_ms(),
            )
        })
        .await
        .map(Some)
    }

    async fn store_receipt(
        &self,
        mut entry: ComputerAddJournal,
        mut saved: Saved,
        enrolled: Enrolled,
        pending: Pending,
        challenge: Option<cloud::CheckedChallenge>,
        expires: u64,
    ) {
        let result = tokio::select! {
            biased;
            _ = self.stop.cancelled() => return,
            result = self.receipt(&enrolled, pending, expires) => result,
        };
        let mut live = self.serial.lock().await;
        let request = entry.request.clone();
        if live.deciding.as_deref() != Some(&request) {
            return;
        }
        match result {
            Ok(approved) => {
                if let Some(row) = &mut saved.row {
                    row.set_step(Step::Approving);
                    row.approved_at_ms = Some(now_ms());
                    row.works_at_ms = Some(
                        now_ms().saturating_add(approved.review.network.kind.decision().wait_ms()),
                    );
                }
                saved.work = Work::Approve(approved);
                if self.save(&mut entry, &saved).is_ok() {
                    live.checked = challenge.map(|challenge| (request, challenge));
                }
            }
            Err(error) => {
                let _ = self.stop_exchange(&mut entry, &mut saved, error.reason());
            }
        }
        live.deciding = None;
        self.changed.notify_waiters();
        self.recovery_wake.notify_one();
    }

    async fn receipt(
        &self,
        enrolled: &Enrolled,
        pending: Pending,
        expires: u64,
    ) -> Result<Approved> {
        let enrolled = self.current(&enrolled.binding)?;
        let client = self.client()?;
        let approval = self.approval(&enrolled, &pending.review)?;
        let (await_receipt, m3) = pending.exchange.approve(&approval).map_err(|_| failure())?;
        let deadline = tokio::time::Instant::now() + RECEIPT_TIMEOUT;
        until(
            deadline,
            retry_delivery(|| client.send_message(&enrolled.bearer, &pending.request, 3, &m3)),
        )
        .await
        .map_err(receipt_error)?;
        drop(
            self.lock_at_step(&enrolled, &pending.request, InFlight::Exchange)
                .await?,
        );
        let (m4, read) = self
            .message(&enrolled, &pending.request, 4, deadline, "over")
            .await
            .map_err(receipt_error)?;
        if !matches!(await_receipt.read(&m4), Ok(exchange::Receipt::Stored(_))) {
            return Err(refused("not_stored"));
        }
        Ok(Approved {
            id: fixed_hex(&approval.approval_id)?,
            run: pending.run,
            m0_sha256: Sha256::digest(&pending.m0).into(),
            request_ends_at_ms: expires.min(read.expires_at_ms),
            review: pending.review,
        })
    }

    fn approval(&self, enrolled: &Enrolled, review: &Review) -> Result<exchange::Approval> {
        let own = self.runtime.shared.keypair.public();
        let machine = self
            .store()
            .machine_id()
            .map_err(|_| failure())?
            .ok_or_else(failure)?;
        Ok(exchange::Approval {
            approval_id: exchange::Approval::random_id(),
            account: enrolled.account.clone(),
            approver: exchange::ApprovingDevice {
                device_key: enrolled.device.clone(),
                ed25519: self
                    .runtime
                    .shared
                    .keypair
                    .cloud_signing_public_hex()
                    .ok_or_else(failure)?,
                class: exchange::ApproverClass::Computer,
                name: self.own_name(own)?,
                machine_id: Some(machine.as_str().to_owned()),
            },
            computers: review.computers.iter().map(|c| c.paired.clone()).collect(),
            replaces: review
                .replaces
                .as_ref()
                .map(|old| old.paired.device_key.clone()),
            effective_after_ms: review.network.kind.decision().wait_ms(),
            proof: None,
        })
    }
}

fn receipt_error(error: Refused) -> Refused {
    if matches!(error.reason(), "no_answer" | "over" | "add_not_found") {
        refused("not_stored")
    } else {
        error
    }
}

fn operator_refusal(error: OperatorConfirmError) -> Refused {
    Refused::Other(crate::trust_confirmation::refused_attempt(
        &error,
        crate::trust_confirmation::NO_CHANGE,
    ))
}

fn matches_review(row: &Row, params: &ConfirmParams) -> bool {
    let mut fingerprints = row
        .computers
        .iter()
        .flatten()
        .map(|computer| computer.named.fingerprint.clone())
        .collect::<Vec<_>>();
    fingerprints.sort_unstable();
    row.network.kind == params.network
        && fingerprints == params.computers
        && row.replaces.as_ref().map(|old| old.fingerprint.as_str()) == params.replaces.as_deref()
}

pub(super) fn fixed_hex<const N: usize>(text: &str) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    hex::decode_to_slice(text, &mut bytes).map_err(|_| failure())?;
    Ok(bytes)
}

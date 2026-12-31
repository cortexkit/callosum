use fed_store::store::{
    ApprovalDevice, ApprovalDeviceClass, ApprovalSource, ApprovalState, ComputerApproval,
    SaveApproval,
};

use super::{approve::fixed_hex, *};

impl Hub {
    pub(super) async fn recover(self: Arc<Self>) {
        loop {
            tokio::select! {
                biased;
                _ = self.stop.cancelled() => return,
                _ = self.recover_once() => {},
            }
            tokio::select! {
                _ = self.stop.cancelled() => return,
                _ = tokio::time::sleep(POLL) => {},
            }
        }
    }

    async fn recover_once(&self) -> Result<()> {
        let enrolled = match self.enrolled() {
            Ok(enrolled) => enrolled,
            Err(error) if error.reason() == "not_enrolled" => {
                let mut live = self.serial.lock().await;
                live.forget_pending();
                *live = Live::default();
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let client = self.client()?;
        let journal = self.journal(&enrolled)?;
        let needs_list = journal.iter().any(|(entry, saved)| match &saved.work {
            Work::Approve(approved) | Work::Introduce(approved) | Work::Linked(approved) => {
                entry.ended_ms.is_none() && approved.review.about.member.is_none()
            }
            Work::TakeBack(_) => true,
            _ => false,
        });
        let adds = if needs_list {
            client.list(&enrolled.bearer).await.result.ok()
        } else {
            None
        };
        if let Some(adds) = &adds {
            let mut live = self.serial.lock().await;
            self.current(&enrolled.binding)?;
            live.select(&enrolled.binding);
            live.observe(adds.clone());
        }
        for (entry, _) in journal {
            let mut live = self.serial.lock().await;
            self.current(&enrolled.binding)?;
            let Ok((mut entry, mut saved)) = self.find(&enrolled, &entry.request) else {
                continue;
            };
            let cloud = adds
                .as_ref()
                .and_then(|adds| adds.iter().find(|add| add.request_id == entry.request));
            let result = match saved.work.clone() {
                Work::Exchange => {
                    let asking = live
                        .pending
                        .as_ref()
                        .is_some_and(|pending| pending.request == entry.request);
                    let deciding = live.deciding.as_deref() == Some(&entry.request);
                    let opening = live.opening_request.as_deref() == Some(&entry.request)
                        && self.opening.try_lock().is_err();
                    let expired = saved
                        .row
                        .as_ref()
                        .and_then(|row| row.ends_at_ms)
                        .is_some_and(|end| end <= now_ms());
                    if expired || (!asking && !deciding && !opening) {
                        if asking {
                            live.forget_pending();
                        }
                        self.stop_exchange(
                            &mut entry,
                            &mut saved,
                            if expired { "declined" } else { "interrupted" },
                        )?;
                    }
                    Ok(())
                }
                Work::Decline => {
                    drop(live);
                    self.decline_at_service(&enrolled, &mut entry, &mut saved)
                        .await
                }
                Work::Approve(approved) => {
                    let checked = live.checked.take().and_then(|(request, challenge)| {
                        (request == entry.request).then_some(challenge)
                    });
                    drop(live);
                    self.send_approval(&enrolled, &mut entry, &mut saved, approved, cloud, checked)
                        .await
                }
                Work::TakeBack(_) => self
                    .cancel_at_service(&enrolled, &mut entry, &mut saved, cloud)
                    .await
                    .map(|joined| {
                        if entry.ended_ms.is_some() {
                            live.end_observation(&entry.request, joined);
                        }
                    }),
                Work::Introduce(approved) | Work::Linked(approved) => {
                    self.update_add(&mut entry, &mut saved, cloud, &approved)?;
                    if matches!(saved.work, Work::Introduce(_)) {
                        self.introduce(&mut entry, &mut saved, approved)?;
                    }
                    Ok(())
                }
                Work::Done => Ok(()),
            };
            // A failed pass must not prevent other requests from being recovered.
            if result.is_err() {
                continue;
            }
        }
        let mut live = self.serial.lock().await;
        let active = self.journal(&enrolled)?;
        live.codes
            .retain(|_, request| active.iter().any(|(entry, _)| &entry.request == request));
        Ok(())
    }

    pub(super) async fn decline_at_service(
        &self,
        enrolled: &Enrolled,
        entry: &mut ComputerAddJournal,
        saved: &mut Saved,
    ) -> Result<()> {
        let result = self
            .client()?
            .decline(&enrolled.bearer, &entry.request)
            .await
            .result;
        match result {
            Ok(())
            | Err(cloud::Failure::Refused(cloud::Refusal {
                kind: cloud::RefusalKind::AddNotFound,
                ..
            })) => self.ended(entry, saved),
            Err(error) => Err(words::cloud_error(error)),
        }
    }

    fn ended(&self, entry: &mut ComputerAddJournal, saved: &mut Saved) -> Result<()> {
        entry.ended_ms.get_or_insert_with(now_ms);
        entry.approval_body = None;
        saved.work = Work::Done;
        self.save(entry, saved)
    }

    async fn send_approval(
        &self,
        enrolled: &Enrolled,
        entry: &mut ComputerAddJournal,
        saved: &mut Saved,
        approved: Approved,
        listed: Option<&cloud::AddView>,
        checked: Option<cloud::CheckedChallenge>,
    ) -> Result<()> {
        let mut add = None;
        if approved.review.about.member.is_none() {
            if entry.approval_body.is_none() {
                let challenge = match checked.filter(|checked| checked.expires_at_ms() > now_ms()) {
                    Some(checked) => checked,
                    None => match self
                        .challenge(
                            enrolled,
                            &entry.request,
                            approved.m0_sha256,
                            &approved.review,
                        )
                        .await
                    {
                        Ok(Some(challenge)) => challenge,
                        Err(error)
                            if matches!(error.reason(), "add_not_found" | "add_conflict") =>
                        {
                            return self.stop_exchange(entry, saved, error.reason());
                        }
                        Err(error) => return Err(error),
                        Ok(None) => return Err(failure()),
                    },
                };
                self.current(&entry.account_binding)?;
                let signature = challenge
                    .sign(now_ms(), self.runtime.shared.keypair.as_ref())
                    .map_err(words::cloud_error)?;
                entry.approval_body = Some(
                    cloud::ApproveAfterReceipt {
                        request_id: &entry.request,
                        challenge_id: challenge.id(),
                        signature_hex: &signature,
                    }
                    .body()
                    .map_err(words::cloud_error)?,
                );
                self.save(entry, saved)?;
            }
            let body = entry.approval_body.as_deref().ok_or_else(failure)?;
            let response = self
                .client()?
                .approve_body(&enrolled.bearer, &entry.request, body)
                .await;
            let belongs = |add: &cloud::AddView| {
                add.device_id == approved.review.about.device_key
                    && add.platform == view::platform(approved.review.about.platform)
                    && add.name == approved.review.about.name
                    && add.network == approved.review.network.kind.decision()
                    && add.approved_by.device_id == enrolled.device
            };
            add = listed.filter(|add| belongs(add)).cloned();
            if add.is_none() {
                match response.result {
                    Ok(accepted) if belongs(&accepted) => add = Some(accepted),
                    Err(cloud::Failure::Refused(rejection))
                        if response.status.is_some_and(|status| {
                            (400..500).contains(&status) && !matches!(status, 401 | 403 | 429)
                        }) && !matches!(rejection.kind, cloud::RefusalKind::NotOffered) =>
                    {
                        // Read the outcome after the refusal, not from before this delivery.
                        let Ok(adds) = self.client()?.list(&enrolled.bearer).await.result else {
                            return Ok(());
                        };
                        if let Some(found) =
                            adds.into_iter().find(|add| add.request_id == entry.request)
                        {
                            if !belongs(&found) {
                                return Ok(());
                            }
                            add = Some(found);
                        } else {
                            if matches!(
                                rejection.kind,
                                cloud::RefusalKind::ChallengeExpired
                                    | cloud::RefusalKind::ChallengeSpent
                            ) && approved.request_ends_at_ms > now_ms()
                            {
                                entry.approval_body = None;
                                return self.save(entry, saved);
                            }
                            let error = words::cloud_error(cloud::Failure::Refused(rejection));
                            return self.stop_exchange(entry, saved, error.reason());
                        }
                    }
                    _ => return Ok(()),
                }
            }
        }
        let current = self.current(&entry.account_binding)?;
        if matches!(
            add.as_ref().map(|add| add.state),
            Some(cloud::AddState::Cancelled | cloud::AddState::Expired)
        ) {
            if let Some(row) = &mut saved.row {
                if add
                    .as_ref()
                    .is_some_and(|add| add.state == cloud::AddState::Cancelled)
                {
                    row.set_step(Step::TakenBack);
                } else {
                    row.fail("ended");
                }
            }
            return self.ended(entry, saved);
        }
        let about = &approved.review.about;
        let own = self.runtime.shared.keypair.public();
        let key = PublicKey::from_hex(&about.device_key).map_err(|_| failure())?;
        let replaces = approved
            .review
            .replaces
            .as_ref()
            .map(|old| PublicKey::from_hex(&old.paired.device_key))
            .transpose()
            .map_err(|_| failure())?;
        let row = saved.row.as_mut().ok_or_else(failure)?;
        let approval = ComputerApproval {
            id: approved.id,
            run: approved.run,
            account_binding: current.binding,
            request: Some(entry.request.clone()),
            approver: own,
            approver_class: ApprovalDeviceClass::Computer,
            approver_name: row.approved_by.name.clone(),
            source: ApprovalSource::ExchangeApprover,
            effective_after_ms: approved.review.network.kind.decision().wait_ms(),
            devices: vec![ApprovalDevice {
                key,
                class: ApprovalDeviceClass::Computer,
                ed25519: Some(fixed_hex(&about.ed25519)?),
                machine_key: Some(fixed_hex(&about.machine_key)?),
                machine_id: Some(
                    subc_protocol::MachineId::parse(&about.machine_id).map_err(|_| failure())?,
                ),
                name: about.name.clone(),
                replaces,
                phone_proof: None,
                enrollment_id: Some(about.member.as_ref().map_or_else(
                    || entry.request.clone(),
                    |member| member.enrollment_id.clone(),
                )),
            }],
        };
        match self
            .store()
            .computer_approval_save(own, &approval, now_ms, || None)
            .map_err(|_| failure())?
        {
            SaveApproval::Stored(_) => {}
            // The account answered yes. Keep the durable receipt until this computer
            // can save the decision locally; never say the account's addition failed.
            _ => return Err(failure()),
        }
        row.set_step(Step::Added);
        row.can_take_back = add.as_ref().is_some_and(|add| {
            matches!(add.state, cloud::AddState::Waiting | cloud::AddState::Ready)
        });
        row.waiting_there = add
            .as_ref()
            .is_none_or(|add| add.state == cloud::AddState::Joined);
        if let Some(add) = &add {
            row.works_at_ms = Some(add.works_at_ms);
            if add.state == cloud::AddState::Joined {
                entry.ended_ms.get_or_insert_with(now_ms);
            }
        }
        entry.approval_body = None;
        saved.work = Work::Introduce(approved);
        self.save(entry, saved)
    }

    fn introduce(
        &self,
        entry: &mut ComputerAddJournal,
        saved: &mut Saved,
        approved: Approved,
    ) -> Result<()> {
        let key = PublicKey::from_hex(&approved.review.about.device_key).map_err(|_| failure())?;
        let peers = approved
            .review
            .computers
            .iter()
            .map(|c| {
                Ok((
                    PublicKey::from_hex(&c.paired.device_key).map_err(|_| failure())?,
                    c.generation,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        match self
            .store()
            .computer_approval_state(approved.id)
            .map_err(|_| failure())?
            .first()
            .map(|row| row.state)
        {
            Some(ApprovalState::Granted) => {
                self.store()
                    .computer_add_introduce(approved.id, key, &peers, now_ms())
                    .map_err(|_| failure())?;
                saved.work = Work::Linked(approved);
                if saved.row.as_ref().is_some_and(|row| row.in_account) {
                    entry.ended_ms.get_or_insert_with(now_ms);
                }
                self.save(entry, saved)
            }
            Some(ApprovalState::Refused(_)) => {
                // The account accepted the approval, but this computer can't grant trust.
                saved.work = Work::Linked(approved);
                if saved.row.as_ref().is_some_and(|row| row.in_account) {
                    entry.ended_ms.get_or_insert_with(now_ms);
                }
                self.save(entry, saved)
            }
            _ => Ok(()),
        }
    }

    fn update_add(
        &self,
        entry: &mut ComputerAddJournal,
        saved: &mut Saved,
        add: Option<&cloud::AddView>,
        approved: &Approved,
    ) -> Result<()> {
        let Some(add) = add.filter(|add| add.device_id == approved.review.about.device_key) else {
            return Ok(());
        };
        let Some(row) = &mut saved.row else {
            return Ok(());
        };
        match add.state {
            cloud::AddState::Joined if entry.ended_ms.is_none() => {
                row.can_take_back = false;
                row.waiting_there = true;
                entry.ended_ms = Some(now_ms());
                self.save(entry, saved)
            }
            cloud::AddState::Cancelled | cloud::AddState::Expired => {
                self.store()
                    .computer_approval_cancel(approved.id)
                    .map_err(|_| failure())?;
                if add.state == cloud::AddState::Cancelled {
                    row.set_step(Step::TakenBack);
                    row.can_take_back = false;
                } else {
                    row.fail("ended");
                }
                self.ended(entry, saved)
            }
            _ => Ok(()),
        }
    }

    pub(super) async fn take_back(&self, request: &str) -> Result<Row> {
        let enrolled = self.enrolled()?;
        let mut live = self.serial.lock().await;
        self.current(&enrolled.binding)?;
        live.select(&enrolled.binding);
        let mut journal = self.find(&enrolled, request).ok();
        if let Some(row) = journal
            .as_ref()
            .and_then(|(_, saved)| saved.row.as_ref())
            .filter(|row| row.step == Step::TakenBack)
        {
            return Ok(row.clone());
        }
        let cached = live.remote.get(request).map(|seen| seen.add.clone());
        let listed = self
            .client()?
            .list(&enrolled.bearer)
            .await
            .result
            .ok()
            .and_then(|adds| adds.into_iter().find(|add| add.request_id == request));
        let add = listed.as_ref().or(cached.as_ref());
        if add.is_some_and(|add| add.state == cloud::AddState::Joined) {
            return Err(refused("already_joined"));
        }
        if let Some(add) = add {
            live.observe(vec![add.clone()]);
        }
        if let Some((_, saved)) = &journal {
            let row = saved.row.as_ref().ok_or_else(|| refused("over"))?;
            if row.in_account
                || (row.step == Step::Added && !row.can_take_back && row.waiting_there)
            {
                return Err(refused("already_joined"));
            }
            if !matches!(row.step, Step::Added | Step::TakingBack) {
                return Err(refused("over"));
            }
        } else {
            let add = add.ok_or_else(|| refused("over"))?;
            if !matches!(add.state, cloud::AddState::Waiting | cloud::AddState::Ready) {
                return Err(refused("over"));
            }
            journal = Some((
                ComputerAddJournal {
                    request: request.into(),
                    account_binding: enrolled.binding.clone(),
                    opened_ms: add.approved_at_ms,
                    ended_ms: None,
                    row: Vec::new(),
                    approval_body: None,
                },
                Saved {
                    row: Some(Row::from_add(add, &enrolled.device)),
                    work: Work::TakeBack(None),
                },
            ));
        }
        let (mut entry, mut saved) = journal.ok_or_else(|| refused("over"))?;
        self.current(&enrolled.binding)?;
        let pins = match &saved.work {
            Work::Introduce(approved) | Work::Linked(approved) => {
                let target = &approved.review.about;
                let fingerprint = fed_core::rdv::device_approval::PairApprovalFingerprint::new(
                    target.machine_key.parse().map_err(|_| failure())?,
                    target.device_key.parse().map_err(|_| failure())?,
                    target.ed25519.parse().map_err(|_| failure())?,
                )
                .map_err(|_| failure())?
                .approval_fingerprint_hex();
                Some(CancelPins {
                    device: target.device_key.clone(),
                    m0_sha256: hex::encode(approved.m0_sha256),
                    fingerprint,
                })
            }
            Work::TakeBack(pins) => pins.clone(),
            _ => None,
        };
        saved.work = Work::TakeBack(pins);
        let row = saved.row.as_mut().ok_or_else(failure)?;
        row.set_step(Step::TakingBack);
        row.can_take_back = false;
        entry.ended_ms = None;
        entry.row = serde_json::to_vec(&saved).map_err(|_| failure())?;
        self.store()
            .computer_add_take_back_journal(&entry, now_ms())
            .map_err(|_| failure())?;
        self.changed.notify_waiters();
        let joined = self
            .cancel_at_service(&enrolled, &mut entry, &mut saved, add)
            .await?;
        if entry.ended_ms.is_some() {
            live.end_observation(request, joined);
        }
        if joined {
            return Err(refused("already_joined"));
        }
        saved.row.ok_or_else(failure)
    }

    /// Returns true if the computer has joined and must be removed from the account instead.
    async fn cancel_at_service(
        &self,
        enrolled: &Enrolled,
        entry: &mut ComputerAddJournal,
        saved: &mut Saved,
        add: Option<&cloud::AddView>,
    ) -> Result<bool> {
        let Some(add) = add else { return Ok(false) };
        let pins = match &saved.work {
            Work::TakeBack(pins) => pins.as_ref(),
            _ => return Err(failure()),
        };
        if let Some(pins) = pins {
            if pins.device != add.device_id
                || saved.row.as_ref().is_none_or(|row| {
                    row.name != add.name
                        || row.platform != add.platform
                        || row.network.kind.decision() != add.network
                })
            {
                return Err(refused("changed"));
            }
        }
        let joined = match add.state {
            cloud::AddState::Joined => true,
            cloud::AddState::Cancelled | cloud::AddState::Expired => false,
            cloud::AddState::Waiting | cloud::AddState::Ready => {
                let client = self.client()?;
                let context = cloud::CancellationContext {
                    add,
                    m0_sha256: pins.map(|pins| pins.m0_sha256.as_str()),
                    target_approval_fingerprint: pins.map(|pins| pins.fingerprint.as_str()),
                };
                let approver = enrolled.approver();
                let challenge = client
                    .cancellation_challenge(&enrolled.bearer, &approver, &context, now_ms())
                    .await
                    .result;
                let response = match challenge {
                    Ok(challenge) => {
                        self.current(&enrolled.binding)?;
                        let signature = challenge
                            .sign(now_ms(), self.runtime.shared.keypair.as_ref())
                            .map_err(words::cloud_error)?;
                        client
                            .cancel(&enrolled.bearer, &entry.request, challenge.id(), &signature)
                            .await
                            .result
                            .map(drop)
                    }
                    Err(error) => Err(error),
                };
                match response {
                    Ok(()) => false,
                    Err(cloud::Failure::Refused(cloud::Refusal {
                        kind: cloud::RefusalKind::EnrollmentAlreadyActive,
                        ..
                    })) => true,
                    _ => return Ok(false),
                }
            }
        };
        if let Some(row) = &mut saved.row {
            row.set_step(if joined { Step::Added } else { Step::TakenBack });
            row.waiting_there = joined;
        }
        self.ended(entry, saved)?;
        Ok(joined)
    }
}

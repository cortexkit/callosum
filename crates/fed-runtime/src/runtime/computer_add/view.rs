use super::*;

const HOUR: u64 = 3_600_000;

/// When the newest addition that isn't finished began.
fn open_since(live: &Live, journal: &[(ComputerAddJournal, Saved)]) -> Option<u64> {
    journal
        .iter()
        .filter(|entry| recover::followup(std::slice::from_ref(entry)) != recover::Followup::Idle)
        .map(|(entry, _)| entry.opened_ms)
        .chain(
            live.remote
                .values()
                .filter(|seen| {
                    matches!(
                        seen.add.state,
                        cloud::AddState::Waiting | cloud::AddState::Ready
                    )
                })
                .map(|seen| seen.add.approved_at_ms),
        )
        .max()
}

fn young(since: u64) -> bool {
    now_ms().saturating_sub(since) < YOUNG.as_millis() as u64
}

/// How often a page looks at this computer's own state.
fn page_interval(live: &Live, journal: &[(ComputerAddJournal, Saved)]) -> Duration {
    if open_since(live, journal).is_some_and(young) {
        POLL
    } else {
        SLOW_POLL
    }
}

/// How often the account service is asked for its list although it said nothing new.
pub(super) fn list_rhythm(
    live: &Live,
    journal: &[(ComputerAddJournal, Saved)],
) -> Option<Duration> {
    open_since(live, journal).map(|since| if young(since) { SLOW_POLL } else { RARE_POLL })
}

pub(super) struct Seen {
    pub add: cloud::AddView,
    pub ended: Option<u64>,
}

impl Seen {
    /// A computer that joined stays as long as the account service lists it, which
    /// is seven days: somebody who comes back to this computer after a weekend
    /// still hears of one that they didn't add.
    fn over(&self, now: u64) -> bool {
        self.add.state != cloud::AddState::Joined
            && self
                .ended
                .is_some_and(|end| now.saturating_sub(end) >= HOUR)
    }
}

impl Live {
    pub fn list_due(&self, revision: u64, rhythm: Option<Duration>) -> bool {
        let waited = |for_| {
            self.remote_checked
                .is_none_or(|last| last.elapsed() >= for_)
        };
        if self.listed == Some(revision) {
            rhythm.is_some_and(waited)
        } else {
            self.asked != Some(revision) || waited(SLOW_POLL)
        }
    }

    pub fn asks_for_list(&mut self, revision: u64) {
        self.asked = Some(revision);
        self.remote_checked = Some(tokio::time::Instant::now());
    }

    pub fn observe_list(&mut self, adds: Vec<cloud::AddView>) {
        self.remote.retain(|request, seen| {
            (seen.ended.is_some() && seen.add.state != cloud::AddState::Joined)
                || adds.iter().any(|add| &add.request_id == request)
        });
        self.observe(adds);
    }

    pub fn end_observation(&mut self, request: &str, joined: bool) {
        if let Some(seen) = self.remote.get_mut(request) {
            seen.add.state = if joined {
                cloud::AddState::Joined
            } else {
                cloud::AddState::Cancelled
            };
            seen.ended.get_or_insert_with(now_ms);
        }
    }

    pub fn observe(&mut self, adds: Vec<cloud::AddView>) {
        let now = now_ms();
        for add in adds {
            let open = matches!(add.state, cloud::AddState::Waiting | cloud::AddState::Ready);
            if open {
                self.remote
                    .insert(add.request_id.clone(), Seen { add, ended: None });
            } else if let Some(seen) = self.remote.get_mut(&add.request_id) {
                seen.add = add;
                seen.ended.get_or_insert(now);
            } else if add.state == cloud::AddState::Joined {
                let ended = Some(now);
                self.remote
                    .insert(add.request_id.clone(), Seen { add, ended });
            }
        }
        self.remote.retain(|_, seen| !seen.over(now));
    }
}

impl Hub {
    pub(super) fn own_name(&self, own: PublicKey) -> Result<String> {
        let name = self
            .store()
            .rdv_own_registry_name(own)
            .map_err(|_| failure())?;
        Ok(exchange::clean_name(
            name.as_deref().unwrap_or("This computer"),
        ))
    }

    pub(super) fn review(
        &self,
        about: exchange::AboutNewComputer,
        network: Network,
    ) -> Result<Review> {
        let own = self.runtime.shared.keypair.public();
        let target = PublicKey::from_hex(&about.device_key).map_err(|_| failure())?;
        let machine = subc_protocol::MachineId::parse(&about.machine_id).map_err(|_| failure())?;
        let replacement = self
            .store()
            .cpair_replacement_holder(target, &machine)
            .map_err(|_| failure())?;
        let replacement = match replacement {
            Some(fed_store::store::CpairMachineHolder::Eligible(key, _))
                if !self.connected(key) =>
            {
                Some(key)
            }
            _ => None,
        };
        let mut computers = Vec::new();
        let mut replaces = None;
        let own_machine = self.store().machine_id().map_err(|_| failure())?;
        for row in self
            .store()
            .paired_devices_snapshot()
            .map_err(|_| failure())?
        {
            if row.key == own
                || row.key == target
                || row.tombstoned
                || row.entry.gone_from_account
                || !row.entry.effective_verified()
                || row.entry.device_class != Some(crate::roster::DeviceClass::Computer)
            {
                continue;
            }
            let Some(machine_id) = row.machine_id else {
                continue;
            };
            if own_machine
                .as_ref()
                .is_some_and(|own| own.as_str() == machine_id)
            {
                continue;
            }
            let peer = self.runtime.shared.health.peer_entry(row.key);
            let introduction = peer
                .and_then(|peer| {
                    (peer.pairing_counter == Some(row.ceremony_counter))
                        .then_some(peer.lets_us_add)
                        .flatten()
                })
                .map(|classes| {
                    if classes.computer {
                        Introduction::Accepted
                    } else {
                        Introduction::AsksThere
                    }
                });
            let name = self
                .store()
                .paired_device_name(row.key)
                .map_err(|_| failure())?;
            let peer = Computer {
                paired: exchange::PairedComputer {
                    device_key: row.key.to_hex(),
                    machine_id,
                    name: exchange::clean_name(name.as_deref().unwrap_or("Computer")),
                },
                generation: row.ceremony_counter,
                introduction,
            };
            if replacement == Some(row.key) {
                replaces = Some(peer);
            } else {
                computers.push(peer);
            }
        }
        computers.sort_unstable_by(|a, b| a.paired.device_key.cmp(&b.paired.device_key));
        if computers.len() > 50 {
            return Err(refused("enroll_limit"));
        }
        Ok(Review {
            about,
            network,
            computers,
            replaces,
        })
    }

    fn connected(&self, key: PublicKey) -> bool {
        self.runtime
            .shared
            .health
            .peer_entry(key)
            .is_some_and(|peer| peer.tunnel.as_label() == "established")
    }

    fn never_connected(&self, key: PublicKey) -> bool {
        // A computer that was paired before, left and was added again hasn't connected with
        // its new pairing yet.
        let pairing = self
            .store()
            .paired_device_snapshot(key)
            .ok()
            .flatten()
            .map(|device| device.ceremony_counter);
        let unseen = self
            .runtime
            .shared
            .health
            .peer_entry(key)
            .is_none_or(|peer| peer.pairing_counter != pairing || peer.last_seen_ms().is_none());
        if !unseen {
            return false;
        }
        // The authenticated hello proves the machine id in the store, even
        // after a restart has cleared the live tunnel's last-seen time.
        let introduced = self
            .store()
            .introduced_computers()
            .is_ok_and(|peers| peers.contains_key(key.as_bytes()));
        !introduced
            || self
                .store()
                .introduced_machine_unproven(key)
                .unwrap_or(true)
    }

    pub(super) fn asking_row(&self, request: &str, review: &Review, expires: u64) -> Result<Row> {
        let own = self.runtime.shared.keypair.public();
        Ok(Row {
            request: request.into(),
            step: Step::Asking,
            fingerprint: fingerprint(&review.about.device_key),
            name: review.about.name.clone(),
            platform: platform(review.about.platform),
            in_account: review.about.member.is_some(),
            approved_by: By {
                name: self.own_name(own)?,
                this_computer: true,
            },
            network: review.network.clone(),
            ends_at_ms: Some(expires),
            works_at_ms: None,
            approved_at_ms: None,
            can_take_back: false,
            waiting_there: false,
            computers: Some(
                review
                    .computers
                    .iter()
                    .map(|computer| {
                        let key =
                            PublicKey::from_hex(&computer.paired.device_key).expect("paired key");
                        ComputerRow {
                            named: named(computer, key),
                            connected: self.connected(key),
                            introduction: computer.introduction,
                            link: None,
                            reason: None,
                        }
                    })
                    .collect(),
            ),
            replaces: review.replaces.as_ref().map(|old| {
                named(
                    old,
                    PublicKey::from_hex(&old.paired.device_key).expect("paired key"),
                )
            }),
            reason: None,
            message: None,
            causes: None,
        })
    }

    pub(super) async fn read(&self) -> Result<Value> {
        self.page(true).await.map(|(page, _)| page)
    }

    async fn page(&self, refresh: bool) -> Result<(Value, Duration)> {
        let enrolled = match self.enrolled() {
            Ok(enrolled) => enrolled,
            Err(error) if error.reason() == "not_enrolled" => {
                return Ok((json!({"offered": false, "adds": []}), SLOW_POLL))
            }
            Err(error) => return Err(error),
        };
        let adds = self.store().management_signals.account_adds.read();
        let offered = match adds.offered_to(&enrolled.account.id) {
            Some(offered) => offered,
            None => self
                .store()
                .enrollment_field(fed_base::account_adds::SAVED_OFFER)
                .map_err(|_| failure())?
                .is_some_and(|account| account == enrolled.account.id.as_str()),
        };
        // A slow approval or take-back must not delay the local snapshot.
        if offered && refresh && self.work.try_lock().is_ok() {
            self.refresh_view(&enrolled, adds.revision()).await?;
        }
        let mut live = self.serial.lock().await;
        self.current(&enrolled.binding)?;
        live.select(&enrolled.binding);
        let mut journal = self.journal(&enrolled)?;
        let interval = page_interval(&live, &journal);
        let mut rows = Vec::new();
        let now = now_ms();
        for (request, seen) in &live.remote {
            if journal.iter().any(|(entry, _)| &entry.request == request) || seen.over(now) {
                continue;
            }
            let mut row = Row::from_add(&seen.add, &enrolled.device);
            // The journal shows this computer's own additions, and for how long.
            if seen.add.state == cloud::AddState::Joined && row.approved_by.this_computer {
                continue;
            }
            // A computer that isn't paired here never connects here, so nobody has
            // to press anything on it.
            if let Ok(key) = PublicKey::from_hex(&seen.add.device_id) {
                row.waiting_there &= self
                    .store()
                    .paired_device_snapshot(key)
                    .map_err(|_| failure())?
                    .is_some()
                    && self.never_connected(key);
            }
            rows.push((seen.add.approved_at_ms, row));
        }
        for (entry, saved) in &mut journal {
            let Some(mut row) = saved.row.take() else {
                continue;
            };
            // Cancelling another device's approval leaves a durable row so the
            // service can finish it. Only show the end if this process saw it.
            if entry.ended_ms.is_some()
                && !row.approved_by.this_computer
                && !live.remote.contains_key(&entry.request)
            {
                continue;
            }
            match &saved.work {
                Work::Introduce(approved) | Work::Linked(approved) => {
                    let granted = matches!(saved.work, Work::Linked(_));
                    self.project_links(&mut row, approved, granted)?;
                    if let Ok(key) = PublicKey::from_hex(&approved.review.about.device_key) {
                        row.waiting_there &= self.never_connected(key);
                    }
                }
                Work::Exchange if row.step == Step::Asking => {
                    if let Some(pending) = live
                        .pending
                        .as_ref()
                        .filter(|pending| pending.request == row.request)
                    {
                        let latest = self
                            .review(pending.review.about.clone(), pending.review.network.clone())?;
                        row =
                            self.asking_row(&row.request, &latest, row.ends_at_ms.unwrap_or(now))?;
                    }
                }
                _ => {}
            }
            rows.push((entry.opened_ms, row));
        }
        rows.sort_unstable_by(|(a, x), (b, y)| b.cmp(a).then_with(|| y.request.cmp(&x.request)));
        Ok((
            json!({"offered": offered, "adds": rows.into_iter().map(|(_, row)| row).collect::<Vec<_>>()}),
            interval,
        ))
    }

    async fn refresh_view(&self, enrolled: &Enrolled, revision: u64) -> Result<()> {
        let Ok(_refreshing) = self.refreshing.try_lock() else {
            return Ok(());
        };
        {
            let mut live = self.serial.lock().await;
            self.current(&enrolled.binding)?;
            live.select(&enrolled.binding);
            if !live.list_due(revision, list_rhythm(&live, &self.journal(enrolled)?)) {
                return Ok(());
            }
            live.asks_for_list(revision);
        }
        let Ok(adds) = self.client()?.list(&enrolled.bearer).await.result else {
            return Ok(());
        };
        let mut live = self.serial.lock().await;
        self.current(&enrolled.binding)?;
        live.listed = Some(revision);
        live.observe_list(adds);
        Ok(())
    }

    pub(super) async fn watch(&self, ctx: &RequestCtx) -> HandlerOutcome {
        let mut previous = None;
        loop {
            let changed = self.changed.notified();
            let initial = previous.is_none();
            let (row, interval) = tokio::select! {
                biased;
                _ = ctx.cancelled() => return HandlerOutcome::Streamed,
                outcome = self.page(previous.is_some()) => match outcome { Ok(value) => value, Err(error) => return error.outcome() },
            };
            if previous.as_ref() != Some(&row) {
                let bytes = serde_json::to_vec(&row).expect("add watch serializes");
                if ctx.emit(bytes).await.is_err() {
                    return HandlerOutcome::Streamed;
                }
                previous = Some(row);
            }
            if initial {
                continue;
            }
            tokio::select! {
                _ = ctx.cancelled() => return HandlerOutcome::Streamed,
                _ = changed => {},
                _ = tokio::time::sleep(interval) => {},
            }
        }
    }

    /// Until this approval is granted, a pairing and a link that are still saved belong to an
    /// earlier addition of the same computer.
    fn project_links(&self, row: &mut Row, approved: &Approved, granted: bool) -> Result<()> {
        let Some(computers) = row
            .computers
            .as_mut()
            .filter(|computers| !computers.is_empty())
        else {
            return Ok(());
        };
        let new = PublicKey::from_hex(&approved.review.about.device_key).map_err(|_| failure())?;
        let new_pairing = self
            .store()
            .paired_device_snapshot(new)
            .map_err(|_| failure())?;
        let hub = self.runtime.router.remote_pairing();
        let missing = hub
            .missing_links(|key| self.connected(key))
            .map_err(|_| failure())?;
        let made = self
            .store()
            .introductions_made(now_ms())
            .map_err(|_| failure())?;
        let new_fp = new.fingerprint();
        for (column, confirmed) in computers.iter_mut().zip(&approved.review.computers) {
            let key = PublicKey::from_hex(&confirmed.paired.device_key).map_err(|_| failure())?;
            column.connected = self.connected(key);
            if !granted {
                (column.link, column.reason) = (Some("waiting".into()), None);
                continue;
            }
            let current = self
                .store()
                .paired_device_snapshot(key)
                .map_err(|_| failure())?;
            let linked = current
                .as_ref()
                .is_some_and(|current| current.ceremony_counter == confirmed.generation)
                && new_pairing.as_ref().is_some_and(|paired| {
                    hub.reports_link([(key, confirmed.generation), (new, paired.ceremony_counter)])
                });
            let link = missing.iter().find(|link| {
                let fp = &column.named.fingerprint;
                (&link.left == fp && link.right == new_fp)
                    || (&link.right == fp && link.left == new_fp)
            });
            let finished = new_pairing.as_ref().is_some_and(|paired| {
                made.iter()
                    .find(|intro| {
                        intro.sides().iter().any(|(new_side, old_side)| {
                            new_side.key == new
                                && new_side.generation == paired.ceremony_counter
                                && old_side.key == key
                                && old_side.generation == confirmed.generation
                        })
                    })
                    .is_some_and(|intro| intro.ended == Some(fed_store::store::MadeEnd::Paired))
            });
            let (word, reason) = if linked || (finished && link.is_none()) {
                ("connected", None)
            } else {
                match link {
                    Some(link) if link.state == "refused" => ("refused", link.reason),
                    Some(link) if link.waiting_for == Some("person") => ("asks_there", None),
                    Some(link) if link.waiting_for == Some("update") => ("needs_update", None),
                    _ => ("waiting", None),
                }
            };
            column.link = Some(word.into());
            column.reason = reason.map(str::to_owned);
        }
        Ok(())
    }
}

fn named(computer: &Computer, key: PublicKey) -> NamedFingerprint {
    NamedFingerprint {
        fingerprint: key.fingerprint(),
        name: computer.paired.name.clone(),
    }
}

pub(super) fn platform(platform: exchange::Platform) -> cloud::Platform {
    match platform {
        exchange::Platform::Macos => cloud::Platform::Macos,
        exchange::Platform::Windows => cloud::Platform::Windows,
        exchange::Platform::Linux => cloud::Platform::Linux,
    }
}

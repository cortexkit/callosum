//! When a guard may hear that it has all records.
//!
//! `fleet.records_caught_up` lets a guard's permissions count again after a pause. Unless the
//! person chooses to use them anyway, it means no change from the other computers is missing.
//! While this computer stands outside the shared permissions nothing is said. After its return a
//! reading of the record bucket (a "cut" in this module) counts only if the hub certainly has what
//! the other computers did meanwhile. No hub has that by itself: this computer's own hub is as old
//! as its removal, and the owner of another hub can have been away as well.
//!
//! So the returned computer asks for it with a line in the result bucket of the hub that it
//! reads, `catch-up.<its box id>`, and each other computer answers there with
//! `catch-up-<that box id>.<its own box id>` once everything it has is on the hub. Both hold the
//! same nonce. The hub lets a computer write only keys that end in its own box id, so nobody can
//! answer for another one.
//!
//! An answer says "my records are here", not "and they are all": the computer that answers can
//! have been away, too. It then has a line of its own on the hub, and only a computer without
//! one is a witness for what the others did. So two computers that were both away can't let each
//! other's old records count while a third one, which is off, may know more. A computer that
//! joined the account after this one had left it is no witness either: it knows nothing of what
//! happened in between.
//!
//! A computer that was in the account all the time but switched off passes for a witness,
//! although it may have missed the same as this one. Nothing on the hub tells the two apart.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use fed_core::identity::PublicKey;
use serde_json::Value;
use tokio::time::Instant;

use super::{
    protocol::id_hex, publish::PublishError, service_reads::ReadsLines, signer_lines::SignerLines,
    BucketEntry, FleetBucket, FleetCarrier, FleetLease, Guard, GuardResync, HubLink,
};
use crate::{
    blocking::run_blocking,
    store::{ConnectedHub, HubOwner, SharedStanding},
};

/// How often a cut looks again at what holds back "caught up" after a return: the account's
/// device list and the computers that are connected can change without a signal.
const CHECK_CATCHING_UP: Duration = Duration::from_secs(5);
/// The same while this computer stands outside. The return itself comes with a signal.
const CHECK_OUTSIDE: Duration = Duration::from_secs(60);
/// The pause before another try to put everything on the hub for a returned computer.
const LINES_RETRY: Duration = Duration::from_secs(30);
/// How long a returned computer waits before people are told what it waits for.
pub(super) const TELL_PEOPLE_AFTER_MS: u64 = 10 * 60 * 1000;
const RESYNC_WAIT: Duration = Duration::from_secs(5 * 60);

const WAITS_FOR_OTHERS: &str = "This computer was away from your account. Permissions for all your computers count here again once it has heard from the others. Turn them on, or run ck callosum use-shared-permissions.";
const UNKNOWN_PART: &str = "a part of CortexKit";

/// What a cut stands on, taken before it begins and again before each step that relies on it.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Footing {
    pub link: Option<HubLink>,
    pub standing: SharedStanding,
    /// The computers whose answers show that the connected hub has all records, each with the
    /// revision of its answer: one that caught up elsewhere meanwhile answers again. `None` while
    /// that isn't shown, and while this computer isn't catching up.
    pub answers: Option<BTreeMap<String, u64>>,
}

impl Footing {
    pub(super) fn nonce(&self) -> Option<&str> {
        let state = self.standing.catching_up.as_ref()?;
        Some(&state.nonce)
    }

    pub(super) fn use_anyway(&self) -> bool {
        !self.standing.outside
            && self
                .standing
                .catching_up
                .as_ref()
                .is_some_and(|state| state.use_anyway)
    }

    /// Whether a cut that began on this footing can go on, given how things are now. If not, a
    /// fresh one has to begin: guards that already heard "caught up" have to hear it again after
    /// a return, a cut of one hub says nothing about another one, and only a cut that begins
    /// after the answers were seen has all the records that they speak for. That order is
    /// certain: the hub had confirmed each of these records as stored before the answer was
    /// sent, so a reading that begins after the answer finds them.
    pub(super) fn carries(&self, now: &Self) -> bool {
        self.standing.outside == now.standing.outside
            && self.nonce() == now.nonce()
            && (now.nonce().is_none()
                || (self.standing.hub == now.standing.hub && self.answers == now.answers))
    }

    /// Whether the guards that answered a cut which began on this footing may hear that they
    /// have all records, given how things are now.
    pub(super) fn allows_caught_up(&self, now: &Self) -> bool {
        self.carries(now)
            && !now.standing.outside
            && (now.nonce().is_none() || now.answers.is_some() || now.use_anyway())
    }

    pub(super) fn allows_recovery_caught_up(&self, now: &Self) -> bool {
        self.link.is_some()
            && self.link == now.link
            && self.allows_caught_up(now)
            && (now.nonce().is_none() || now.answers.is_some())
    }

    /// Whether `machine`, this computer, may tell another one that its records are on the hub.
    /// While it catches up itself, its own line has to stand there first, or its answer would
    /// pass for that of a computer that wasn't away.
    fn may_answer(&self, lines: &Lines, machine: &str) -> bool {
        !self.standing.outside
            && (self.nonce().is_none() || lines.request_of(machine) == self.nonce())
    }

    /// When to look again even if nothing else happens.
    pub(super) fn next_check(&self) -> Option<Duration> {
        if self.standing.outside {
            Some(CHECK_OUTSIDE)
        } else {
            self.nonce().map(|_| CHECK_CATCHING_UP)
        }
    }

    /// The catching up that ends once every guard has heard "caught up" from this cut.
    pub(super) fn to_finish(&self) -> Option<String> {
        self.nonce().map(str::to_owned)
    }

    pub(super) fn finished(&mut self) {
        self.standing.catching_up = None;
        self.standing.other_computers = None;
        self.standing.witnesses.clear();
        self.answers = None;
    }
}

/// One computer's line, as the hub has it now.
#[derive(Clone, Debug)]
struct Line {
    /// `None` if the value isn't one that this program writes.
    nonce: Option<String>,
    revision: u64,
}

/// The lines in the result bucket.
#[derive(Clone, Debug, Default)]
pub(super) struct Lines {
    link: Option<HubLink>,
    /// By the box id of the returned computer.
    requests: BTreeMap<String, Line>,
    /// By the box ids of the returned computer and of the one that answers.
    answers: BTreeMap<(String, String), Line>,
    /// What the CortexKit service of each computer can read. No part of the catching up.
    pub(super) reads: ReadsLines,
    signers: SignerLines,
}

fn value_of(nonce: &str) -> Vec<u8> {
    format!(r#"{{"nonce":"{nonce}"}}"#).into_bytes()
}

fn read_nonce(value: &[u8]) -> Option<String> {
    let parsed: Value = serde_json::from_slice(value).ok()?;
    let nonce = parsed["nonce"].as_str().filter(|nonce| id_hex(nonce, 32))?;
    (value == value_of(nonce)).then(|| nonce.to_owned())
}

fn request_key(returned: &str) -> String {
    format!("catch-up.{returned}")
}

fn answer_key(returned: &str, own: &str) -> String {
    format!("catch-up-{returned}.{own}")
}

impl Lines {
    /// The nonce with which this computer asks for the others' records, if it does.
    fn request_of(&self, machine: &str) -> Option<&str> {
        self.requests.get(machine)?.nonce.as_deref()
    }

    /// Take in a change of the result bucket. Returns whether the key is one for lines, and so
    /// not for a result, whatever its form is.
    fn apply(&mut self, entry: &BucketEntry) -> bool {
        let Some(rest) = entry.key.strip_prefix("catch-up") else {
            return false;
        };
        let is_box = |id: &&str| id_hex(id, 32);
        let line = entry.bytes.as_deref().map(|value| Line {
            nonce: read_nonce(value),
            revision: entry.revision,
        });
        if let Some(returned) = rest.strip_prefix('.').filter(is_box) {
            set(&mut self.requests, returned.to_owned(), line);
        } else if let Some((returned, writer)) = rest
            .strip_prefix('-')
            .and_then(|rest| rest.split_once('.'))
            .filter(|(returned, writer)| is_box(returned) && is_box(writer))
        {
            let key = (returned.to_owned(), writer.to_owned());
            set(&mut self.answers, key, line);
        }
        true
    }
}

fn set<K: Ord>(lines: &mut BTreeMap<K, Line>, key: K, line: Option<Line>) {
    match line {
        Some(line) => lines.insert(key, line),
        None => lines.remove(&key),
    };
}

/// Keeps the carrier's [`Lines`] for as long as a cut of the result bucket is followed.
pub(super) struct LinesWatch<'a>(&'a FleetCarrier);

impl<'a> LinesWatch<'a> {
    /// Takes the lines out of the cut's `entries`.
    pub(super) fn new(
        carrier: &'a FleetCarrier,
        link: Option<HubLink>,
        entries: &mut Vec<BucketEntry>,
    ) -> Self {
        let mut lines = Lines {
            link,
            ..Lines::default()
        };
        entries.retain(|entry| {
            !lines.apply(entry) && !lines.reads.apply(entry) && !lines.signers.apply(entry)
        });
        *carrier.lines.lock().unwrap_or_else(|p| p.into_inner()) = Some(lines);
        let watch = Self(carrier);
        watch.tell();
        carrier.log_broken_reads();
        watch
    }

    /// Takes the lines out of a batch of changes.
    pub(super) fn follow(&self, entries: &mut Vec<BucketEntry>) {
        let (mut catch_up, mut reads, mut signers) = (false, false, false);
        if let Some(lines) = &mut *self.0.lines.lock().unwrap_or_else(|p| p.into_inner()) {
            entries.retain(|entry| {
                let (is_catch_up, is_reads) = (lines.apply(entry), lines.reads.apply(entry));
                let is_signers = lines.signers.apply(entry);
                catch_up |= is_catch_up;
                reads |= is_reads;
                signers |= is_signers;
                !is_catch_up && !is_reads && !is_signers
            });
        }
        if catch_up {
            self.tell();
        } else if reads || signers {
            self.0.lines_wanted.notify_one();
        }
        if reads {
            self.0.log_broken_reads();
        }
        if signers {
            self.0.signal();
        }
    }

    fn tell(&self) {
        self.0.lines_wanted.notify_one();
        // A line can let a cut count, or no longer.
        self.0.want_records();
    }
}

impl Drop for LinesWatch<'_> {
    fn drop(&mut self) {
        *self.0.lines.lock().unwrap_or_else(|p| p.into_inner()) = None;
        self.0.signal();
    }
}

/// The other computers that are paired here, with their box ids.
pub(super) struct Paired(Vec<(PublicKey, String)>);

impl Paired {
    pub(super) fn box_id(&self, computer: &PublicKey) -> Option<&String> {
        let (_, id) = self.0.iter().find(|(key, _)| key == computer)?;
        Some(id)
    }

    fn has(&self, box_id: &str) -> bool {
        self.0.iter().any(|(_, id)| id == box_id)
    }
}

impl FleetCarrier {
    /// Reads the store, so call it from a blocking thread.
    pub(super) fn footing(&self, link: Option<HubLink>) -> Result<Footing, String> {
        let hub = link.as_ref().and_then(|link| link.hub.as_deref());
        let standing = self
            .store
            .shared_standing(hub)
            .map_err(|error| error.to_string())?;
        let answers = match &standing.catching_up {
            Some(state) => self.answers(link.as_ref(), &standing, &state.nonce)?,
            None => None,
        };
        Ok(Footing {
            link,
            standing,
            answers,
        })
    }

    /// The answers to this nonce on the hub of this link, if they show that it has the records of
    /// all computers.
    fn answers(
        &self,
        link: Option<&HubLink>,
        standing: &SharedStanding,
        nonce: &str,
    ) -> Result<Option<BTreeMap<String, u64>>, String> {
        let Some(lines) = self.lines_over(link) else {
            return Ok(None);
        };
        if standing.hub == ConnectedHub::Unknown {
            return Ok(None);
        }
        let paired = self.paired_box_ids()?;
        let answers: BTreeMap<String, u64> = lines
            .answers
            .iter()
            .filter(|((returned, writer), line)| {
                *returned == self.machine
                    && line.nonce.as_deref() == Some(nonce)
                    && paired.has(writer)
            })
            .map(|((_, writer), line)| (writer.clone(), line.revision))
            .collect();
        let has_answered = |computer: &PublicKey| {
            let id = paired.box_id(computer);
            id.filter(|id| answers.contains_key(*id))
        };
        if standing.hub == ConnectedHub::Own {
            // Only the owner of a hub knows who uses it. One that is off isn't waited for: it
            // brings its records when it comes, as to any other hub.
            let joined = self.store.hub_joined().map_err(|error| error.to_string())?;
            if joined.iter().any(|computer| {
                self.connections.is_connected(*computer) && has_answered(computer).is_none()
            }) {
                return Ok(None);
            }
        }
        let has_witness = standing.witnesses.iter().any(|computer| {
            has_answered(computer).is_some_and(|id| lines.request_of(id).is_none())
        });
        // Without a witness, because every other computer of the account was away as well or
        // joined it later, the answers of all of them are enough: nobody can know more than all
        // of them together. That includes an account without another computer.
        let all_have_answered = || {
            standing.other_computers.as_ref().is_some_and(|others| {
                others
                    .iter()
                    .all(|computer| has_answered(computer).is_some())
            })
        };
        Ok((has_witness || all_have_answered()).then_some(answers))
    }

    pub(super) fn paired_box_ids(&self) -> Result<Paired, String> {
        let computers = self
            .store
            .paired_computers(|id| id != self.machine, None)
            .map_err(|error| error.to_string())?;
        Ok(Paired(
            computers
                .paired
                .into_iter()
                .map(|computer| (computer.key, computer.machine_id))
                .collect(),
        ))
    }

    pub(super) fn lines_over(&self, link: Option<&HubLink>) -> Option<Lines> {
        let lines = self.lines.lock().unwrap_or_else(|p| p.into_inner());
        lines
            .clone()
            .filter(|lines| link.is_some() && lines.link.as_ref() == link)
    }

    pub(super) fn signer_lines_over(&self, link: Option<&HubLink>) -> Option<SignerLines> {
        let link = link?;
        let lines = self.lines.lock().unwrap_or_else(|p| p.into_inner());
        lines
            .as_ref()
            .filter(|lines| lines.link.as_ref() == Some(link))
            .map(|lines| lines.signers.clone())
    }

    /// Write and delete this computer's own lines as they become due.
    pub(super) async fn drive_lines(self: &Arc<Self>) {
        let Some(bucket) = &self.bucket else { return };
        let signals = &self.store.management_signals;
        let mut standing = signals.subscribe_shared_permissions();
        let mut hub = signals.subscribe_hub();
        let mut pairing = signals.subscribe_pairing();
        let mut service = self.service_reads.clone();
        let mut next_signers = None;
        loop {
            let mut retry = None;
            next_signers.take_if(|until| *until <= tokio::time::Instant::now());
            service.borrow_and_update();
            if let Some(lease) = self.active() {
                let keep = async {
                    let reads = self.keep_own_reads(&lease, bucket.as_ref()).await;
                    let signers = self
                        .keep_own_signers(&lease, bucket.as_ref(), &mut next_signers)
                        .await;
                    (
                        reads,
                        signers,
                        self.keep_lines(&lease, bucket.as_ref()).await,
                    )
                };
                let (reads, signers, kept) = tokio::select! {
                    biased;
                    () = lease.cancelled.cancelled() => (Ok(()), Ok(()), Ok(())),
                    kept = keep => kept,
                };
                if let Err(error) = reads {
                    tracing::debug!(target: "runtime", %error, "could not tell the person's other computers what the CortexKit service here can read; trying again soon");
                    retry = Some(LINES_RETRY);
                }
                if let Err(error) = signers {
                    tracing::debug!(target: "runtime", %error, "could not tell the person's other computers which device signers are known here; trying again soon");
                    retry = Some(LINES_RETRY);
                }
                if let Err(error) = kept {
                    tracing::debug!(target: "runtime", %error, "could not finish catching up a computer that came back to the account; trying again soon");
                    retry = Some(LINES_RETRY);
                }
            }
            tokio::select! {
                () = self.lines_wanted.notified() => {},
                _ = standing.changed() => {},
                _ = hub.changed() => {},
                _ = pairing.changed() => {},
                Ok(()) = service.changed() => {},
                () = async {
                    match next_signers {
                        Some(until) => tokio::time::sleep_until(until).await,
                        None => std::future::pending().await,
                    }
                } => {},
                () = async {
                    match retry {
                        Some(delay) => tokio::time::sleep(delay).await,
                        None => std::future::pending().await,
                    }
                } => {},
            }
        }
    }

    async fn keep_lines(
        self: &Arc<Self>,
        lease: &FleetLease,
        bucket: &dyn FleetBucket,
    ) -> Result<(), String> {
        // The next cut of the result bucket asks again.
        let Some(link) = bucket.link(&lease.id) else {
            return Ok(());
        };
        let Some(lines) = self.lines_over(Some(&link)) else {
            return Ok(());
        };
        let now = self.read_footing(Some(link.clone())).await?;
        let put = |key: String, expected: Option<u64>, value: Option<Vec<u8>>| {
            let (link, fleet) = (&link, &lease.id);
            async move {
                bucket
                    .put_own_result_key(fleet, link, &key, expected, value)
                    .await
                    .map_err(|error| error.to_string())
            }
        };

        let paired = self.clone();
        let paired = run_blocking("paired computers", move || paired.paired_box_ids())
            .await
            .map_err(|error| error.to_string())??;
        // Each write below comes back as a change of the lines, and that asks for the next step.
        let due = now
            .nonce()
            .filter(|_| now.standing.hub != ConnectedHub::Unknown);
        let key = request_key(&self.machine);
        match lines.requests.get(&self.machine) {
            Some(line) if now.nonce().is_some() && line.nonce.as_deref() == now.nonce() => {}
            Some(line) => {
                // It caught up, or was removed again. Its answers go before its line: without
                // the line they would pass for those of a computer that wasn't away.
                for ((returned, writer), answer) in &lines.answers {
                    if *writer == self.machine {
                        let key = answer_key(returned, writer);
                        put(key, Some(answer.revision), None).await?;
                    }
                }
                return put(key, Some(line.revision), due.map(value_of)).await;
            }
            None => {
                if let Some(nonce) = due {
                    return put(key, None, Some(value_of(nonce))).await;
                }
            }
        }

        for ((returned, writer), line) in &lines.answers {
            let request = lines.requests.get(returned);
            let is_dead = request.is_none_or(|request| request.nonce != line.nonce);
            if *writer == self.machine && is_dead {
                put(answer_key(returned, writer), Some(line.revision), None).await?;
            }
        }
        let unanswered: Vec<_> = lines
            .requests
            .iter()
            .filter(|(returned, _)| paired.has(returned))
            .filter_map(|(returned, line)| Some((returned, line.nonce.as_ref()?)))
            .filter(|(returned, nonce)| {
                let key = ((*returned).clone(), self.machine.clone());
                let answer = lines.answers.get(&key);
                answer.and_then(|line| line.nonce.as_ref()) != Some(*nonce)
            })
            .collect();
        if unanswered.is_empty() || !now.may_answer(&lines, &self.machine) {
            return Ok(());
        }
        self.put_everything_back(lease, bucket, &link).await?;
        // The pass takes time, and what it stands on can have changed.
        let now = self.read_footing(Some(link.clone())).await?;
        let lines = self.lines_over(Some(&link)).unwrap_or_default();
        for (returned, nonce) in unanswered {
            let is_open = lines.request_of(returned) == Some(nonce.as_str());
            if is_open && now.may_answer(&lines, &self.machine) {
                let key = answer_key(returned, &self.machine);
                put(key, None, Some(value_of(nonce))).await?;
            }
        }
        Ok(())
    }

    /// Put everything on the hub that this computer has and the hub lacks: the revokes, denies
    /// and lifts that it has seen, then what its guards hold, then its own that still wait to be
    /// signed. Succeeds only if the hub, over this very link, has confirmed each of them or
    /// already has another container under its key. One that the vault never signs counts as
    /// done, because no other computer can ever get it.
    async fn put_everything_back(
        self: &Arc<Self>,
        lease: &FleetLease,
        bucket: &dyn FleetBucket,
        link: &HubLink,
    ) -> Result<(), String> {
        let is_read = {
            let held = self.hub_keys.lock().unwrap_or_else(|p| p.into_inner());
            held.as_ref()
                .is_some_and(|held| held.link.as_ref() == Some(link))
        };
        if !is_read {
            return Err("the records on this hub aren't read yet".into());
        }
        let guards = self.guards.borrow().clone();
        if !self.put_back_removals(lease, bucket).await? {
            return Err("not every kept removal is on the hub".into());
        }
        for guard in guards.values() {
            if !self.republish_held(lease, bucket, guard).await? {
                return Err(format!(
                    "not everything {} holds is on the hub",
                    guard.module
                ));
            }
        }
        let (store, fleet) = (self.store.clone(), lease.id.clone());
        let queued = run_blocking("read fleet outbox", move || {
            store.fleet_publications(&fleet)
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?;
        for row in queued.iter().filter(|row| row.kind != "answer") {
            let signer = self.signer.as_ref().ok_or("no signer")?;
            match self.publish_one(lease, bucket, signer.as_ref(), row).await {
                Ok(()) | Err(PublishError::DifferentBytes) => {}
                // This computer has nothing to put there, now or later.
                Err(error) if self.end_never_signed(lease, row, &error).await => {}
                Err(error) => return Err(format!("a queued {} waits: {error:?}", row.kind)),
            }
        }
        if bucket.link(&lease.id).as_ref() != Some(link) || *self.guards.borrow() != guards {
            return Err("the hub connection or the guards changed meanwhile".into());
        }
        Ok(())
    }

    pub(super) async fn read_footing(
        self: &Arc<Self>,
        link: Option<HubLink>,
    ) -> Result<Footing, String> {
        let carrier = self.clone();
        run_blocking("standing of shared permissions", move || {
            carrier.footing(link)
        })
        .await
        .map_err(|error| error.to_string())?
    }

    async fn work_not_confirmed(&self) -> bool {
        let store = self.store.clone();
        matches!(
            run_blocking("read shared permissions confirmation", move || store
                .work_not_confirmed())
            .await,
            Ok(Ok(true))
        )
    }

    pub(super) async fn watch_resync_waits(&self) {
        let mut guards = self.guards.clone();
        loop {
            guards.borrow_and_update();
            let next = self.report_resync_waits();
            tokio::select! {
                changed = guards.changed() => if changed.is_err() { return; },
                () = self.resync_changed.notified() => {},
                () = async {
                    match next {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => {},
            }
        }
    }

    fn report_resync_waits(&self) -> Option<Instant> {
        let now = Instant::now();
        let guards = self.guards.borrow();
        let mut resyncs = self.resyncs.lock().unwrap_or_else(|p| p.into_inner());
        let mut next = None;
        for (module, resync) in resyncs.iter_mut() {
            if !guards
                .get(module)
                .is_some_and(|guard| guard.token() == resync.token)
            {
                resync.wait = None;
            }
            if let Some(wait) = resync.wait.as_mut().filter(|wait| !wait.reported) {
                let deadline = wait.since + RESYNC_WAIT;
                if now > deadline {
                    self.log_resync_wait(module);
                    wait.reported = true;
                } else {
                    // Report after a full five minutes, not at the boundary.
                    let at = deadline + Duration::from_millis(1);
                    next = Some(next.map_or(at, |earliest: Instant| earliest.min(at)));
                }
            }
        }
        next
    }

    pub(super) fn resync_answered(&self, guard: &Guard, answer: &GuardResync) {
        let guards = self.guards.borrow();
        let mut resyncs = self.resyncs.lock().unwrap_or_else(|p| p.into_inner());
        if guards
            .get(&guard.module)
            .is_none_or(|live| live.pin != guard.pin)
        {
            return;
        }
        if let Some(resync) = resyncs.get_mut(&guard.module).filter(|resync| {
            resync.token == answer.token
                && resync.serial == answer.serial
                && resync.request == answer.request
        }) {
            if let Some(wait) = resync.wait.take() {
                if Instant::now().duration_since(wait.since) > RESYNC_WAIT {
                    if !wait.reported {
                        self.log_resync_wait(&guard.module);
                    }
                    let module = &guard.module;
                    tracing::info!(target: "runtime", %module, "a shared permissions request was answered after a long wait");
                }
            }
        }
    }

    fn log_resync_wait(&self, module: &str) {
        let why = if self.record_bucket_link().is_some() {
            "records are still waiting for an answer"
        } else {
            "no connection to the main computer"
        };
        tracing::info!(target: "runtime", %module, %why, "a shared permissions request has waited more than five minutes");
    }

    pub async fn shared_permissions_health(
        self: &Arc<Self>,
    ) -> Option<(String, Option<fed_core::causes::Cause>)> {
        use crate::store::AccountHubMoveIssue;
        use fed_core::causes::{self, WORK_NOT_CONFIRMED_COMMAND, WORK_NOT_CONFIRMED_TEXT};
        if self.work_not_confirmed().await {
            return Some((
                format!("{WORK_NOT_CONFIRMED_TEXT} Run {WORK_NOT_CONFIRMED_COMMAND}."),
                Some(causes::work_not_confirmed()),
            ));
        }
        let store = self.store.clone();
        if let Ok(Ok(Some(pending))) =
            run_blocking("read pending main computer change", move || {
                store.account_hub_move()
            })
            .await
        {
            if let Some(issue) = pending.issue {
                let why = match issue {
                    AccountHubMoveIssue::AgentMoveOpen => "A Fonso is moving to another computer.",
                    AccountHubMoveIssue::BackfillIncomplete => {
                        "This computer hasn't received everything from the main computer yet."
                    }
                    AccountHubMoveIssue::Unavailable => {
                        "Fonsos and Projects couldn't confirm the change."
                    }
                };
                return Some((format!("The main computer has not changed. {why} To try again, run ck callosum hub set self."), None));
            }
        }
        if let Some(waiting) = self.waits_for_other_computers().await {
            return Some((waiting.into(), Some(causes::permissions_paused())));
        }
        self.waits_for_main_computer().await
    }

    async fn waits_for_main_computer(&self) -> Option<(String, Option<fed_core::causes::Cause>)> {
        let parts = self.resync_waiting_parts();
        if parts.is_empty() || self.record_bucket_link().is_some() {
            return None;
        }
        let store = self.store.clone();
        let (name, computer) =
            run_blocking("read main computer for shared permissions", move || {
                let HubOwner::Another(peer) = store.hub_for_shared_permissions().ok()?? else {
                    return None;
                };
                let name = store
                    .paired_device_name(peer)
                    .ok()
                    .flatten()
                    .and_then(|name| {
                        crate::devices_read::paired_display_name(&name, &peer.fingerprint())
                    });
                let computer = crate::cause_reply::paired_target(&store, peer, name.as_deref());
                Some((name, computer))
            })
            .await
            .ok()??;
        if self.record_bucket_link().is_some() {
            return None;
        }
        Some((
            main_computer_wait_line(&parts, name.as_deref().unwrap_or("your main computer")),
            Some(fed_core::causes::permissions_wait_for_main(computer)),
        ))
    }

    fn resync_waiting_parts(&self) -> Vec<String> {
        let now = Instant::now();
        let guards = self.guards.borrow();
        let catalog = self.part_catalog.borrow();
        let catalog = catalog.as_ref().and_then(|result| result.as_ref().ok());
        let resyncs = self.resyncs.lock().unwrap_or_else(|p| p.into_inner());
        resyncs
            .iter()
            .filter_map(|(module, resync)| {
                let wait = resync.wait?;
                let guard = guards.get(module)?;
                if now.duration_since(wait.since) <= RESYNC_WAIT || guard.token() != resync.token {
                    return None;
                }
                let name = catalog
                    .and_then(|catalog| catalog.phone_declarations.get(module))
                    .filter(|part| part.module_name != *module)
                    .map(|part| fed_core::pairing::display_safe(&part.module_name));
                Some(
                    name.filter(|name| !name.trim().is_empty())
                        .unwrap_or_else(|| UNKNOWN_PART.into()),
                )
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(3)
            .collect()
    }

    /// One line for people if this computer has waited for its other computers for a while. That
    /// isn't a fault: the person took it out of the account and brought it back.
    pub async fn waits_for_other_computers(self: &Arc<Self>) -> Option<&'static str> {
        let footing = self.current_footing().await.ok()?;
        let state = footing.standing.catching_up.as_ref()?;
        let waits = super::returned_card::waiting(&footing).is_some()
            && fed_core::time::now_ms().saturating_sub(state.since_ms) >= TELL_PEOPLE_AFTER_MS;
        waits.then(|| {
            if self.returned_card.is_open(&state.nonce) {
                super::returned_card::WAITS_WITH_CARD
            } else {
                WAITS_FOR_OTHERS
            }
        })
    }

    pub(super) async fn current_footing(self: &Arc<Self>) -> Result<Footing, String> {
        self.read_footing(self.record_bucket_link()).await
    }

    fn record_bucket_link(&self) -> Option<HubLink> {
        self.active()
            .and_then(|lease| self.bucket.as_ref()?.link(&lease.id))
    }
}

fn main_computer_wait_line(parts: &[String], computer: &str) -> String {
    let limit = subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS;
    let line = |parts: &str, computer: &str| {
        format!("Permissions for all your computers are paused for {parts} until {computer} is on again.")
    };
    for count in (1..=parts.len()).rev() {
        let (last, first) = parts[..count].split_last().expect("at least one part");
        let names = if first.is_empty() {
            last.clone()
        } else {
            format!("{} and {last}", first.join(", "))
        };
        let candidate = line(&names, computer);
        if candidate.chars().count() <= limit {
            return candidate;
        }
    }
    let room = limit - line("", "").chars().count();
    let shorten = |name: &str, limit| {
        if name.chars().count() <= limit {
            return name.to_owned();
        }
        let text: String = name.chars().take(limit - 1).collect();
        format!("{}…", text.trim_end())
    };
    let computer = shorten(computer, room / 2);
    let part = shorten(&parts[0], room - computer.chars().count());
    line(&part, &computer)
}

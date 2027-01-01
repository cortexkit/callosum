//! Approving on this computer. The exchange lives here; only public choices and
//! the already signed request are journaled for recovery.

use std::{collections::HashMap, sync::Arc, time::Duration};

use cortexkit_add_computer as exchange;
use cortexkit_fed_client::approvals::{
    add_computer as cloud,
    removal_other::{AccountFeature, RemovalClient},
};
use fed_core::{
    identity::PublicKey,
    rdv::device_approval::{AddComputerNetwork as DecisionNetwork, Ulid},
    time::now_ms,
};
use fed_store::store::{ComputerAddAttempt, ComputerAddJournal, FedStore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use subc_client_rs::{HandlerOutcome, OperatorConfirmError, RequestCtx};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use super::RendezvousRuntime;
use crate::{secret_source::SecretSource, trust_confirmation::Question};

mod approve;
mod model;
mod recover;
#[cfg(test)]
mod tests;
mod view;
mod words;
use model::*;
use words::{failure, refused, Refused, Result};

pub const OPEN: &str = "callosum.computer_add_open";
pub const CONFIRM: &str = "callosum.computer_add_confirm";
pub const DECLINE: &str = "callosum.computer_add_decline";
pub const READ: &str = "callosum.computer_add_read";
pub const WATCH: &str = "callosum.computer_add_watch";
pub const TAKE_BACK: &str = "callosum.computer_add_take_back";
pub const CAPABILITY: &str = "computer-add/v1";
/// A watch can stay open all day: it doesn't make this computer ask the account service.
pub const QUIET_WATCH: &str = "computer-add-quiet-watch/v1";
pub const OPERATIONS: [&str; 6] = [OPEN, CONFIRM, DECLINE, READ, WATCH, TAKE_BACK];

pub fn app_only() -> HandlerOutcome {
    crate::sharing::app_only()
}

const OPEN_TIMEOUT: Duration = Duration::from_secs(40);
const RECEIPT_TIMEOUT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_secs(2);
const SLOW_POLL: Duration = Duration::from_secs(15);
/// The account service tells of an addition, its cancellation and a computer that joins. The
/// list is asked on top of that, often only while an addition is young: twice the ten minutes
/// that a computer on another network waits.
const YOUNG: Duration = Duration::from_secs(20 * 60);
const RARE_POLL: Duration = Duration::from_secs(10 * 60);

#[cfg(test)]
pub(crate) use tests::question_samples;

pub struct Hub {
    runtime: Arc<RendezvousRuntime>,
    secrets: Arc<SecretSource>,
    clients: Option<(cloud::AddClient, RemovalClient)>,
    code_key: [u8; 32],
    opening: Mutex<()>,
    work: Mutex<()>,
    refreshing: Mutex<()>,
    serial: Mutex<Live>,
    changed: tokio::sync::Notify,
    recovery_wake: tokio::sync::Notify,
    stop: CancellationToken,
}

#[derive(Default)]
struct Live {
    account: Option<String>,
    pending: Option<Pending>,
    opening_request: Option<String>,
    deciding: Option<String>,
    checked: Option<(String, cloud::CheckedChallenge)>,
    codes: HashMap<[u8; 32], String>,
    remote: HashMap<String, view::Seen>,
    remote_checked: Option<tokio::time::Instant>,
    /// The revisions of `AccountAdds` for which the list was asked, and was received.
    asked: Option<u64>,
    listed: Option<u64>,
}

struct Pending {
    binding: String,
    request: String,
    m0: Vec<u8>,
    run: [u8; 32],
    review: Review,
    exchange: exchange::AwaitPerson,
    confirm: Option<CancellationToken>,
}

struct Enrolled {
    bearer: String,
    binding: String,
    account: exchange::Account,
    device: String,
}

impl Enrolled {
    fn approver(&self) -> cloud::Approver<'_> {
        cloud::Approver {
            account: &self.account.id,
            device_id: &self.device,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenParams {
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestParams {
    request: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmParams {
    request: String,
    network: NetworkKind,
    computers: Vec<String>,
    replaces: Option<String>,
}

impl Hub {
    pub fn start(
        runtime: Arc<RendezvousRuntime>,
        secrets: Arc<SecretSource>,
        stop: CancellationToken,
    ) -> Arc<Self> {
        let clients = runtime
            .shared
            .profile
            .rendezvous
            .as_ref()
            .and_then(|config| {
                Some((
                    cloud::AddClient::new(config).ok()?,
                    RemovalClient::new(config).ok()?,
                ))
            });
        let hub = Arc::new(Self {
            runtime,
            secrets,
            clients,
            stop,
            code_key: rand::random(),
            opening: Mutex::default(),
            work: Mutex::default(),
            refreshing: Mutex::default(),
            serial: Mutex::default(),
            changed: tokio::sync::Notify::new(),
            recovery_wake: tokio::sync::Notify::new(),
        });
        tokio::spawn(Arc::clone(&hub).recover());
        hub
    }

    fn store(&self) -> &FedStore {
        &self.runtime.shared.store
    }

    fn client(&self) -> Result<&cloud::AddClient> {
        self.clients
            .as_ref()
            .map(|(cloud, _)| cloud)
            .ok_or_else(|| refused("not_connected"))
    }

    fn enrolled(&self) -> Result<Enrolled> {
        let credential = self
            .secrets
            .optional_authentication_credential()
            .map_err(|_| refused("not_connected"))?
            .ok_or_else(|| refused("not_enrolled"))?;
        #[derive(Deserialize)]
        struct DeviceClaim {
            account_id: String,
            x25519_pubkey_hex: String,
        }
        let claims: DeviceClaim = crate::rdv_renew::decode_token_claims(&credential.device_token)
            .map_err(|_| refused("not_enrolled"))?;
        let own = self.runtime.shared.keypair.public().to_hex();
        if claims.x25519_pubkey_hex != own || claims.account_id.parse::<Ulid>().is_err() {
            return Err(refused("not_enrolled"));
        }
        let binding = self
            .store()
            .qr_account_binding()
            .map_err(|_| failure())?
            .ok_or_else(|| refused("not_enrolled"))?;
        let pin = credential.account_signing_key;
        if binding
            != cortexkit_fed_client::control::account_binding_for_pin(&claims.account_id, &pin)
        {
            return Err(refused("not_enrolled"));
        }
        Ok(Enrolled {
            bearer: credential.device_token,
            binding,
            account: exchange::Account {
                id: claims.account_id,
                key_id: pin.key_id,
                public_key: pin.ed25519_pubkey_hex,
            },
            device: own,
        })
    }

    fn current(&self, binding: &str) -> Result<Enrolled> {
        let enrolled = self.enrolled()?;
        if enrolled.binding != binding {
            return Err(refused("changed"));
        }
        Ok(enrolled)
    }

    /// Network results may only affect the account and step that sent the request.
    async fn lock_at_step(
        &self,
        enrolled: &Enrolled,
        request: &str,
        step: InFlight,
    ) -> Result<tokio::sync::MutexGuard<'_, Live>> {
        let live = self.serial.lock().await;
        self.current(&enrolled.binding)?;
        if !step.matches(&self.find(enrolled, request)?.1.work) {
            return Err(refused("over"));
        }
        Ok(live)
    }

    fn check_open_slot(&self, enrolled: &Enrolled) -> Result<()> {
        if self.journal(enrolled)?.iter().any(|(_, saved)| {
            saved
                .row
                .as_ref()
                .is_some_and(|row| matches!(row.step, Step::Deciding | Step::Approving))
        }) {
            return Err(refused("busy"));
        }
        Ok(())
    }

    async fn offered(&self, enrolled: &Enrolled) -> Result<bool> {
        let (_, client) = self
            .clients
            .as_ref()
            .ok_or_else(|| refused("not_connected"))?;
        client
            .supports(&enrolled.bearer, AccountFeature::AddComputer)
            .await
            .result
            .map_err(|_| refused("not_connected"))
    }

    fn journal(&self, enrolled: &Enrolled) -> Result<Vec<(ComputerAddJournal, Saved)>> {
        self.journal_by_binding(&enrolled.binding)
    }

    fn journal_by_binding(&self, binding: &str) -> Result<Vec<(ComputerAddJournal, Saved)>> {
        self.store()
            .computer_add_journal(binding, now_ms())
            .map_err(|_| failure())?
            .into_iter()
            .map(|entry| {
                let saved = serde_json::from_slice(&entry.row).map_err(|_| failure())?;
                Ok((entry, saved))
            })
            .collect()
    }

    fn save(&self, entry: &mut ComputerAddJournal, saved: &Saved) -> Result<()> {
        entry.row = serde_json::to_vec(saved).map_err(|_| failure())?;
        self.store()
            .computer_add_save_journal(entry)
            .map_err(|_| failure())?;
        self.changed.notify_waiters();
        Ok(())
    }

    fn find(&self, enrolled: &Enrolled, request: &str) -> Result<(ComputerAddJournal, Saved)> {
        self.journal(enrolled)?
            .into_iter()
            .find(|(entry, _)| entry.request == request)
            .ok_or_else(|| refused("over"))
    }

    pub async fn handle<F, Fut>(
        self: &Arc<Self>,
        operation: &str,
        params: &Value,
        ctx: &RequestCtx,
        ask: F,
    ) -> HandlerOutcome
    where
        F: FnOnce(Question) -> Fut,
        Fut: std::future::Future<Output = std::result::Result<(), OperatorConfirmError>>,
    {
        if operation == WATCH {
            return match decode::<Empty>(params) {
                Ok(_) => self.watch(ctx).await,
                Err(error) => error.outcome(),
            };
        }
        let result = match operation {
            OPEN => match decode::<OpenParams>(params) {
                Ok(params) => self.open(params).await.map(value),
                Err(error) => Err(error),
            },
            CONFIRM => match decode::<ConfirmParams>(params).and_then(ConfirmParams::validate) {
                Ok(params) => self.confirm(params, ctx.cancelled(), ask).await.map(value),
                Err(error) => Err(error),
            },
            DECLINE => match decode::<RequestParams>(params).and_then(RequestParams::validate) {
                Ok(params) => self.decline(&params.request).await.map(|()| json!({})),
                Err(error) => Err(error),
            },
            READ => match decode::<Empty>(params) {
                Ok(_) => self.read().await,
                Err(error) => Err(error),
            },
            TAKE_BACK => match decode::<RequestParams>(params).and_then(RequestParams::validate) {
                Ok(params) => self.take_back(&params.request).await.map(value),
                Err(error) => Err(error),
            },
            _ => Err(Refused::bad_request()),
        };
        match result {
            Ok(value) => {
                HandlerOutcome::Response(serde_json::to_vec(&value).expect("add result serializes"))
            }
            Err(error) => error.outcome(),
        }
    }

    async fn open(&self, params: OpenParams) -> Result<Row> {
        let (entered, code) = self.entered(&params.code)?;
        let _opening = self.opening.try_lock().map_err(|_| refused("busy"))?;
        let mut live = self.serial.lock().await;
        let enrolled = self.enrolled()?;
        live.select(&enrolled.binding);
        if let Some(row) = live.codes.get(&code).and_then(|request| {
            self.find(&enrolled, request)
                .ok()
                .and_then(|(_, saved)| saved.row)
        }) {
            return Ok(row);
        }
        self.check_open_slot(&enrolled)?;
        drop(live);
        let start = tokio::time::Instant::now();
        let deadline = start + OPEN_TIMEOUT;
        let offered = until(deadline, self.offered(&enrolled)).await;
        let mut live = self.serial.lock().await;
        self.current(&enrolled.binding)?;
        self.check_open_slot(&enrolled)?;
        if !offered? {
            return Err(refused("not_offered"));
        }
        if let Some(after) = self
            .store()
            .computer_add_retry_after(now_ms())
            .map_err(|_| failure())?
        {
            return Err(refused("too_many_codes").retry(after));
        }
        let retired = if let Some(old) = &live.pending {
            let (mut entry, mut saved) = self.find(&enrolled, &old.request)?;
            self.stop_exchange(&mut entry, &mut saved, "declined")?;
            live.forget_pending();
            self.recovery_wake.notify_one();
            Some((entry, saved))
        } else {
            None
        };
        drop(live);
        if let Some((mut entry, mut saved)) = retired {
            let _ = tokio::time::timeout_at(deadline, async {
                let _work = self.work.lock().await;
                self.decline_at_service(&enrolled, &mut entry, &mut saved)
                    .await
            })
            .await;
        }
        self.current(&enrolled.binding)?;
        let client = self.client()?;
        let taken = until(
            deadline,
            retry_delivery(|| client.take(&enrolled.bearer, entered.finder())),
        )
        .await?;
        let mut live = self.serial.lock().await;
        self.current(&enrolled.binding)?;
        if self.find(&enrolled, &taken.request_id).is_ok() {
            return Err(refused("wrong_code"));
        }
        let mut entry = ComputerAddJournal {
            request: taken.request_id.clone(),
            account_binding: enrolled.binding.clone(),
            opened_ms: now_ms(),
            ended_ms: None,
            row: Vec::new(),
            approval_body: None,
        };
        let mut saved = Saved {
            row: None,
            work: Work::Exchange,
        };
        self.save(&mut entry, &saved)?;
        live.opening_request = Some(entry.request.clone());
        self.recovery_wake.notify_one();
        drop(live);
        let result = self.asking(&enrolled, entered, taken, deadline).await;
        let mut live = self
            .lock_at_step(&enrolled, &entry.request, InFlight::Exchange)
            .await?;
        live.opening_request = None;
        self.recovery_wake.notify_one();
        match result {
            Ok((pending, row)) => {
                saved.row = Some(row.clone());
                self.save(&mut entry, &saved)?;
                live.codes.insert(code, entry.request);
                live.pending = Some(pending);
                Ok(row)
            }
            Err(error) => {
                self.stop_exchange(&mut entry, &mut saved, error.reason())?;
                Err(error)
            }
        }
    }

    fn entered(&self, text: &str) -> Result<(exchange::Entered, [u8; 32])> {
        let entered = exchange::Entered::typed(text)
            .or_else(|_| exchange::Entered::scanned(text))
            .map_err(|_| refused("code_unreadable"))?;
        let mut hash = blake3::Hasher::new_keyed(&self.code_key);
        match entered.kind() {
            exchange::CodeKind::Digits => {
                for byte in text.bytes().filter(u8::is_ascii_digit) {
                    hash.update(&[byte]);
                }
            }
            exchange::CodeKind::Qr => {
                hash.update(text.as_bytes());
            }
        }
        Ok((entered, *hash.finalize().as_bytes()))
    }

    async fn asking(
        &self,
        enrolled: &Enrolled,
        entered: exchange::Entered,
        taken: cloud::Taken,
        deadline: tokio::time::Instant,
    ) -> Result<(Pending, Row)> {
        let run =
            exchange::run_of(&taken.m0).map_err(|error| words::opening_error(error, &taken.m0))?;
        match self
            .store()
            .computer_add_reserve_attempt(run, now_ms())
            .map_err(|_| failure())?
        {
            ComputerAddAttempt::Reserved => {}
            ComputerAddAttempt::Repeated => return Err(refused("wrong_code")),
            ComputerAddAttempt::Limited { retry_after_s } => {
                return Err(refused("too_many_codes").retry(retry_after_s))
            }
        }
        let client = self.client()?;
        // A wrong typed secret makes the new computer withdraw without sending m2.
        // Closing its page looks the same; either way the person needs a new code.
        let if_withdrawn = match entered.kind() {
            exchange::CodeKind::Digits => "wrong_code",
            exchange::CodeKind::Qr => "over",
        };
        let (approver, m1) = exchange::Approver::begin(entered, &taken.request_id, &taken.m0)
            .map_err(words::exchange_error)?;
        until(
            deadline,
            retry_delivery(|| client.send_message(&enrolled.bearer, &taken.request_id, 1, &m1)),
        )
        .await?;
        drop(
            self.lock_at_step(enrolled, &taken.request_id, InFlight::Exchange)
                .await?,
        );
        let (m2, read) = self
            .message(enrolled, &taken.request_id, 2, deadline, if_withdrawn)
            .await?;
        let (exchange, about) = approver.read(&m2).map_err(words::exchange_error)?;
        self.store()
            .computer_add_attempt_answered(run)
            .map_err(|_| failure())?;
        let key = PublicKey::from_hex(&about.device_key).map_err(|_| refused("wrong_code"))?;
        if key == self.runtime.shared.keypair.public() {
            return Err(refused("this_computer"));
        }
        if about
            .member
            .as_ref()
            .is_some_and(|member| member.account != enrolled.account.id)
        {
            return Err(refused("in_other_account"));
        }
        self.current(&enrolled.binding)?;
        let review = self.review(about, read.network.into())?;
        let expires = read.expires_at_ms.min(taken.expires_at_ms);
        let row = self.asking_row(&taken.request_id, &review, expires)?;
        let pending = Pending {
            request: taken.request_id,
            binding: enrolled.binding.clone(),
            m0: taken.m0,
            run,
            review,
            exchange,
            confirm: None,
        };
        Ok((pending, row))
    }

    async fn message(
        &self,
        enrolled: &Enrolled,
        request: &str,
        n: u8,
        deadline: tokio::time::Instant,
        if_withdrawn: &'static str,
    ) -> Result<(Vec<u8>, cloud::Read)> {
        let client = self.client()?;
        loop {
            let reply = until(
                deadline,
                retry_delivery(|| client.read(&enrolled.bearer, request, Some(n - 2), 20)),
            )
            .await;
            drop(
                self.lock_at_step(enrolled, request, InFlight::Exchange)
                    .await?,
            );
            let reply = reply.map_err(|error| {
                if error.reason() == "add_not_found" {
                    refused(if_withdrawn)
                } else {
                    error
                }
            })?;
            if let Some(message) = reply.messages.iter().find(|message| message.n == n) {
                return Ok((message.body.clone(), reply));
            }
            if reply.state == cloud::RequestState::Ended {
                return Err(refused(if_withdrawn));
            }
            if !matches!(
                reply.state,
                cloud::RequestState::Open | cloud::RequestState::Taken
            ) {
                return Err(refused("over"));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn stop_exchange(
        &self,
        entry: &mut ComputerAddJournal,
        saved: &mut Saved,
        reason: &str,
    ) -> Result<()> {
        if let Some(row) = &mut saved.row {
            row.fail(reason);
        }
        saved.work = Work::Decline;
        self.save(entry, saved)
    }

    async fn decline(&self, request: &str) -> Result<()> {
        let mut live = self.serial.lock().await;
        let enrolled = self.enrolled()?;
        let (mut entry, mut saved) = self.find(&enrolled, request)?;
        match saved.row.as_ref().map(|row| row.step) {
            Some(Step::Asking) => {
                self.stop_exchange(&mut entry, &mut saved, "declined")?;
                self.recovery_wake.notify_one();
                if live
                    .pending
                    .as_ref()
                    .is_some_and(|pending| pending.request == request)
                {
                    live.forget_pending();
                }
                Ok(())
            }
            Some(Step::Failed)
                if saved.row.as_ref().and_then(|row| row.reason.as_deref()) == Some("declined") =>
            {
                Ok(())
            }
            _ => Err(refused("over")),
        }
    }
}

impl Live {
    fn select(&mut self, binding: &str) {
        if self.account.as_deref() != Some(binding) {
            self.forget_pending();
            *self = Self {
                account: Some(binding.into()),
                ..Self::default()
            };
        }
    }

    fn forget_pending(&mut self) {
        if let Some(confirm) = self.pending.take().and_then(|pending| pending.confirm) {
            confirm.cancel();
        }
    }
}

impl RequestParams {
    fn validate(self) -> Result<Self> {
        self.request
            .parse::<Ulid>()
            .map_err(|_| Refused::bad_request())?;
        Ok(self)
    }
}

impl ConfirmParams {
    fn validate(mut self) -> Result<Self> {
        self.request
            .parse::<Ulid>()
            .map_err(|_| Refused::bad_request())?;
        self.computers.sort_unstable();
        if self.computers.len() > 50
            || self.computers.windows(2).any(|pair| pair[0] == pair[1])
            || self.computers.iter().chain(self.replaces.iter()).any(|fp| {
                fp.len() != 32 || !fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
        {
            return Err(Refused::bad_request());
        }
        Ok(self)
    }
}

fn decode<T: DeserializeOwned>(params: &Value) -> Result<T> {
    // A JSON decoder's error may quote the input, including a code supplied where it doesn't belong.
    serde_json::from_value(params.clone()).map_err(|_| Refused::bad_request())
}

fn value(row: impl Serialize) -> Value {
    serde_json::to_value(row).expect("add row serializes")
}

async fn until<T>(
    deadline: tokio::time::Instant,
    fut: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    tokio::time::timeout_at(deadline, fut)
        .await
        .map_err(|_| refused("no_answer"))?
}

async fn retry_delivery<T, F: std::future::Future<Output = cloud::Reply<T>>>(
    send: impl Fn() -> F,
) -> Result<T> {
    let response = send().await.result;
    match response {
        // The second delivery transports the same attempt, not a second guess.
        Err(cloud::Failure::Transport | cloud::Failure::InvalidReply) => {
            send().await.result.map_err(words::cloud_error)
        }
        result => result.map_err(words::cloud_error),
    }
}

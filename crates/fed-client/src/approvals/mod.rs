//! Answering new devices and removals from a phone, and a device's removal of itself
//! (`docs/rdv-wire.md` §3.6).
//!
//! A phone signs each answer with a P-256 key in its secure hardware, and the key store asks
//! the person every time. So one card that the person looked at leads to one prompt and one
//! signature. A card that has changed, or a challenge that has expired, comes back as
//! [`Outcome::Changed`] with what the service lists now, and a new answer needs a new look.
//!
//! If no usable answer to a signed request comes back, exactly the same request is sent once
//! more, about a second later. The service returns the stored answer to it, so nothing counts
//! twice and nobody is asked twice. Without an answer to the repeat either, the result is
//! [`Outcome::Unconfirmed`], [`OwnRemoval::Unconfirmed`] or
//! [`ApprovalError::RegistrationUnconfirmed`].
//!
//! The order is: [`ApprovalClient::register_key`] once for each enrollment of the phone, then
//! [`ApprovalClient::list`], then [`ApprovalClient::decide`] with one of the listed cards.
//! Cards can't be built or changed by the app, and no card is answered without one.
//!
//! [`ApprovalClient::remove_this_device`] takes the device itself off the account, for an app's
//! "Sign out". It needs no card and no valid device token, and it also works for a device that
//! has no approval key.
//!
//! The process must have a default `rustls` crypto provider before a client is created, as for
//! every other HTTP client of this library.

mod error;
mod http;
mod own_removal;
mod patience;

use std::{collections::HashSet, sync::Arc, time::Duration};

use async_trait::async_trait;
use fed_core::{
    identity::{CloudSigner, PublicKey},
    pairing::display_safe,
    profile::RendezvousConfig,
    rdv::{
        approval_key::P256Signature,
        approval_wire::{
            ActionChallenge, EnrollmentResult, RegistrationChallenge, RemovalChallenge,
            RemovalResult,
        },
        device_approval::{Transcript, Ulid},
    },
    time::{SleepClock, SystemSleepClock},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use error::{ApprovalError, Refusal, SignerError};
pub use fed_core::rdv::{
    approval_key::P256PublicKey,
    approval_wire::{EnrollmentView, PairMachine, PhoneRegistration, PredecessorView, RemovalView},
};
pub use own_removal::{ApprovalKey, OwnRemoval};

use crate::{account_deletion::required_nullable, control::wire::decode_device_token_claims};
use http::{Http, Reply, Route, SignedFailure};
use patience::Patience;

/// Registry capability of a device that stores approval, removal and account-merge notices.
/// The control connection announces it when the app's hooks ask for these notices.
pub const DEVICE_APPROVAL_CAPABILITY: &str = "device-approval-v1";

const LIST_LIMIT: Duration = Duration::from_secs(60);
const REMOVALS_PER_PAGE: usize = 50;
const MAX_REMOVAL_PAGES: usize = 1000;

/// The app's access to the approval key in the phone's secure hardware.
#[async_trait]
pub trait ApprovalSigner: Send + Sync {
    /// Ask the person, sign `message` once with ECDSA P-256 over its SHA-256, and return the
    /// DER signature. Pass the message as it is: the key store hashes it.
    ///
    /// The prompt's words are the app's own. `message` holds ids and keys, never text to show.
    ///
    /// This may take as long as the person needs. When the challenge expires first, the
    /// returned future is dropped; close the prompt then.
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError>;
}

/// A new device or computer that waits for approval, as the service listed it and as it was
/// checked here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCard {
    view: EnrollmentView,
    code: String,
}

impl DeviceCard {
    /// Everything to show. The name and platform are what the new device says about itself.
    /// Show the name with [`Self::display_name`]; the raw one here is only for comparing.
    /// If `predecessor` is set, approving also retires that device; the card must say so.
    pub fn view(&self) -> &EnrollmentView {
        &self.view
    }

    /// The device's name without characters that are invisible or change the direction of the
    /// text, with which a device could look like one the person knows. Empty if nothing else
    /// is in the name; the card still has the platform and the code to show.
    pub fn display_name(&self) -> String {
        display_safe(&self.view.device_name)
    }

    /// The 12 digits, computed here from the device's full keys (`1234-5678-9012`). They
    /// protect the person only if they are compared with the new device's own screen.
    pub fn code(&self) -> &str {
        &self.code
    }
}

/// A device whose removal, or whose new token, waits for approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalCard {
    view: RemovalView,
    code: String,
}

impl RemovalCard {
    /// Everything to show. Show the name with [`Self::display_name`]; the raw one here is only
    /// for comparing.
    pub fn view(&self) -> &RemovalView {
        &self.view
    }

    /// The device's name as in [`DeviceCard::display_name`].
    pub fn display_name(&self) -> String {
        display_safe(&self.view.device_name)
    }

    /// The 12 digits of the device to be removed, computed here from its full keys.
    pub fn code(&self) -> &str {
        &self.code
    }
}

/// Something that waits for this person's answer. Only [`ApprovalClient`] makes cards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Card {
    Device(DeviceCard),
    Removal(RemovalCard),
}

impl Card {
    pub fn code(&self) -> &str {
        match self {
            Self::Device(card) => &card.code,
            Self::Removal(card) => &card.code,
        }
    }

    fn account(&self) -> &str {
        match self {
            Self::Device(card) => &card.view.account,
            Self::Removal(card) => &card.view.account,
        }
    }
}

/// Which list a card came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardKind {
    Device,
    Removal,
}

/// A listed card that failed its checks: its code doesn't follow from its keys, a key isn't a
/// usable point, it belongs to another account, or it can't be read. It can't be answered here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnreadableCard {
    pub kind: CardKind,
    /// The id of the enrollment or removal, if at least that was well-formed.
    pub id: Option<String>,
}

/// What waits for an answer now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PendingCards {
    pub cards: Vec<Card>,
    pub unreadable: Vec<UnreadableCard>,
}

/// The person's answer to one card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Let the new device in, or let the removal happen.
    Approve,
    /// Refuse the new device, or keep the device that was to be removed.
    Cancel,
}

/// What the service lists for a card after an attempt to answer it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CardNow {
    /// It still waits. This card may differ from the one that was answered.
    Waiting(Box<Card>),
    /// It no longer waits, because someone answered it or its time came. The service names
    /// the resulting state of a removal; an approved device and a refused one both just leave
    /// the list.
    NotWaiting { state: Option<String> },
    /// The list couldn't be read, or this card in it couldn't.
    Unknown(ApprovalError),
}

/// How an answer ended.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
pub enum Outcome {
    /// The service confirmed the new device's approval or refusal.
    DeviceDecided(EnrollmentView),
    /// The service confirmed the removal's approval or refusal.
    RemovalDecided(RemovalView),
    /// This answer changed nothing: the card has changed, or its challenge expired or was
    /// used. Show what is there now; answering it needs a new look and a new prompt.
    Changed { now: CardNow },
    /// The signed answer was sent twice, but the service didn't confirm it. It may have counted.
    /// `cause` is what the repeat ended with; after [`ApprovalError::RenewToken`], renew the
    /// token and list again.
    Unconfirmed { now: CardNow, cause: ApprovalError },
}

/// Talks to the account service about approvals, for one device.
///
/// Every request ends within 30 seconds, a signed one together with its repeat. Every future
/// here may be dropped at any time; if `decide` is dropped after the person signed, the answer
/// may have counted, so list again.
pub struct ApprovalClient {
    http: Http,
    device: PublicKey,
    clock: Arc<dyn SleepClock>,
}

impl ApprovalClient {
    /// `device` is this phone's own X25519 key, the one its device token names.
    pub fn new(config: &RendezvousConfig, device: PublicKey) -> Result<Self, ApprovalError> {
        Self::with_clock(config, device, Arc::new(SystemSleepClock))
    }

    pub(crate) fn with_clock(
        config: &RendezvousConfig,
        device: PublicKey,
        clock: Arc<dyn SleepClock>,
    ) -> Result<Self, ApprovalError> {
        Ok(Self {
            http: Http::new(config)?,
            device,
            clock,
        })
    }

    /// Register the phone's approval key for its account. The device key signs one line and
    /// `signer`, which asks the person, the other.
    ///
    /// Keep the result; `decide` needs it. It counts for this account and this enrollment of
    /// the phone. An enrollment can have one approval key: another one is refused with
    /// `phone_action_key_conflict`, and the same one is answered with the same result.
    pub async fn register_key(
        &self,
        device_token: &str,
        device_signer: &dyn CloudSigner,
        key: &P256PublicKey,
        signer: &dyn ApprovalSigner,
    ) -> Result<PhoneRegistration, ApprovalError> {
        #[derive(Serialize)]
        struct Start {
            p256_pubkey_hex: String,
        }
        #[derive(Serialize)]
        struct Proofs<'a> {
            challenge_id: &'a str,
            ed25519_sig_hex: String,
            p256_sig_hex: String,
        }
        let account = self.account(device_token)?;
        let start = Start {
            p256_pubkey_hex: key.to_hex(),
        };
        let reply: Reply<RegistrationChallenge> = self
            .http
            .post(
                Route::RegisterChallenge,
                device_token,
                "/v1/device-action-keys/challenge",
                &start,
            )
            .await?;
        let challenge = reply.value;
        let lines = challenge
            .build(&account, &self.device.to_hex(), key)
            .map_err(|_| ApprovalError::ChallengeMismatch)?;
        let patience = Patience::new(&self.clock, &challenge.expires_at_ms, reply.date_ms);
        let device_signature = sign_with_device(device_signer, &lines.device)?;
        let signature = patience
            .ask(sign_with_approval_key(signer, key, &lines.approval_key))
            .await
            .ok_or(ApprovalError::TooLate)??;
        let proofs = Proofs {
            challenge_id: &challenge.challenge_id,
            ed25519_sig_hex: device_signature,
            p256_sig_hex: signature,
        };
        let expected = challenge.registration();
        self.http
            .post_signed(
                Route::Register,
                device_token,
                "/v1/device-action-keys/register",
                &proofs,
                |registered: PhoneRegistration| (registered == expected).then_some(registered),
            )
            .await
            .map_err(|failure| match failure {
                SignedFailure::NotCounted(error) => error,
                SignedFailure::MayHaveCounted(_) => ApprovalError::RegistrationUnconfirmed,
            })
    }

    /// Read what waits for an answer: new devices first, then removals.
    pub async fn list(&self, device_token: &str) -> Result<PendingCards, ApprovalError> {
        let account = self.account(device_token)?;
        let (devices, removals) = tokio::try_join!(
            self.rows(device_token, &account, CardKind::Device),
            self.rows(device_token, &account, CardKind::Removal),
        )?;
        let mut pending = PendingCards::default();
        for row in devices.into_iter().chain(removals) {
            match row.read {
                Read::Waiting(card) => pending.cards.push(*card),
                Read::Settled { .. } => {}
                Read::Unreadable => pending.unreadable.push(UnreadableCard {
                    kind: row.kind,
                    id: row.id,
                }),
            }
        }
        Ok(pending)
    }

    /// Answer exactly the card that the person saw.
    ///
    /// Every member of the service's challenge is compared with `card` and `key`, and the
    /// line to sign is rebuilt here, before `signer` is called. It is called at most once, and
    /// what it signed is sent once, or twice unchanged if the first answer is lost.
    pub async fn decide(
        &self,
        device_token: &str,
        key: &PhoneRegistration,
        card: &Card,
        answer: Answer,
        signer: &dyn ApprovalSigner,
    ) -> Result<Outcome, ApprovalError> {
        let account = self.account(device_token)?;
        let public_key = key
            .validate()
            .map_err(|_| ApprovalError::InvalidRegistration)?;
        if key.account != account
            || key.device_id != self.device.to_hex()
            || card.account() != account
        {
            return Err(ApprovalError::AccountMismatch);
        }
        let challenge = match self.challenge(device_token, key, card, answer).await {
            Ok(challenge) => challenge,
            Err(error) if is_about_the_card(&error) => {
                return self.changed_or(device_token, card, error).await
            }
            Err(error) => return Err(error),
        };
        let signed = challenge
            .patience
            .ask(sign_with_approval_key(signer, &public_key, &challenge.line))
            .await;
        let Some(signature) = signed.transpose()? else {
            let now = self.now(device_token, card).await;
            return Ok(Outcome::Changed { now });
        };
        let proof = Proof {
            challenge_id: &challenge.id,
            signature,
        };
        let error = match self.submit(device_token, card, answer, &proof).await {
            Ok(outcome) => return Ok(outcome),
            Err(SignedFailure::MayHaveCounted(cause)) => {
                return Ok(Outcome::Unconfirmed {
                    now: self.now(device_token, card).await,
                    cause,
                })
            }
            Err(SignedFailure::NotCounted(error)) => error,
        };
        match error {
            ApprovalError::Refused(Refusal {
                code: "challenge_expired" | "challenge_spent",
                ..
            }) => Ok(Outcome::Changed {
                now: self.now(device_token, card).await,
            }),
            error if is_about_the_card(&error) => self.changed_or(device_token, card, error).await,
            error => Err(error),
        }
    }

    /// The account of a token that belongs to this device.
    fn account(&self, device_token: &str) -> Result<String, ApprovalError> {
        let claims =
            decode_device_token_claims(device_token).map_err(|_| ApprovalError::WrongCredential)?;
        if claims.x25519_pubkey_hex != self.device.to_hex() {
            return Err(ApprovalError::WrongCredential);
        }
        Ok(claims.account_id)
    }

    async fn challenge(
        &self,
        device_token: &str,
        key: &PhoneRegistration,
        card: &Card,
        answer: Answer,
    ) -> Result<CheckedChallenge, ApprovalError> {
        #[derive(Serialize)]
        struct DeviceContext<'a> {
            action: &'a str,
            target_roster: &'a str,
            target_approval_fingerprint: &'a str,
            enrollment_version: &'a str,
        }
        #[derive(Serialize)]
        struct RemovalContext<'a> {
            action: &'a str,
            removal_version: &'a str,
            target_approval_fingerprint: &'a str,
        }
        let action = action(card, answer);
        let (line, id, expires_at_ms, date_ms) = match card {
            Card::Device(DeviceCard { view, .. }) => {
                let reply: Reply<ActionChallenge> = self
                    .http
                    .post(
                        Route::DeviceChallenge,
                        device_token,
                        &format!("/v1/device/approvals/{}/challenge", view.enrollment_id),
                        &DeviceContext {
                            action,
                            target_roster: &view.roster,
                            target_approval_fingerprint: &view.fingerprint,
                            enrollment_version: &view.state_version,
                        },
                    )
                    .await?;
                let line = reply.value.build_for_phone(view, action, key);
                let challenge = reply.value;
                (
                    line,
                    challenge.challenge_id,
                    challenge.expires_at_ms,
                    reply.date_ms,
                )
            }
            Card::Removal(RemovalCard { view, .. }) => {
                let reply: Reply<RemovalChallenge> = self
                    .http
                    .post(
                        Route::RemovalChallenge,
                        device_token,
                        &format!("/v1/device/removals/{}/challenge", view.removal_id),
                        &RemovalContext {
                            action,
                            removal_version: &view.state_version,
                            target_approval_fingerprint: &view.target_approval_fingerprint,
                        },
                    )
                    .await?;
                let line = reply.value.build_for_phone(view, action, key);
                let challenge = reply.value;
                (
                    line,
                    challenge.challenge_id,
                    challenge.expires_at_ms,
                    reply.date_ms,
                )
            }
        };
        Ok(CheckedChallenge {
            line: line.map_err(|_| ApprovalError::ChallengeMismatch)?,
            patience: Patience::new(&self.clock, &expires_at_ms, date_ms),
            id,
        })
    }

    async fn submit(
        &self,
        device_token: &str,
        card: &Card,
        answer: Answer,
        proof: &Proof<'_>,
    ) -> Result<Outcome, SignedFailure> {
        let action = action(card, answer);
        match card {
            Card::Device(DeviceCard { view, .. }) => {
                let (route, state) = match answer {
                    Answer::Approve => (Route::ApproveDevice, "active"),
                    Answer::Cancel => (Route::CancelDevice, "cancelled"),
                };
                let path = format!("/v1/device/approvals/{}/{action}", view.enrollment_id);
                let accept = |EnrollmentResult { enrollment }| {
                    (enrollment.validate().is_ok()
                        && same_device(&enrollment, view)
                        && enrollment.state == state)
                        .then_some(Outcome::DeviceDecided(enrollment))
                };
                self.http
                    .post_signed(route, device_token, &path, proof, accept)
                    .await
            }
            Card::Removal(RemovalCard { view, .. }) => {
                let (route, states): (_, &[&str]) = match answer {
                    Answer::Approve => {
                        (Route::AuthorizeRemoval, &["retiring", "removed", "rotated"])
                    }
                    Answer::Cancel => (Route::CancelRemoval, &["cancelled"]),
                };
                let path = format!("/v1/device/removals/{}/{action}", view.removal_id);
                let accept = |RemovalResult { removal }| {
                    (removal.validate().is_ok()
                        && same_removal(&removal, view)
                        && states.contains(&removal.state.as_str()))
                    .then_some(Outcome::RemovalDecided(removal))
                };
                self.http
                    .post_signed(route, device_token, &path, proof, accept)
                    .await
            }
        }
    }

    /// Whether the card is what the call failed on: if the service now lists something else,
    /// that is the result, otherwise the failure is.
    async fn changed_or(
        &self,
        device_token: &str,
        card: &Card,
        error: ApprovalError,
    ) -> Result<Outcome, ApprovalError> {
        match self.now(device_token, card).await {
            CardNow::Unknown(_) => Err(error),
            CardNow::Waiting(listed) if *listed == *card => Err(error),
            now => Ok(Outcome::Changed { now }),
        }
    }

    async fn now(&self, device_token: &str, card: &Card) -> CardNow {
        let (kind, id) = match card {
            Card::Device(card) => (CardKind::Device, &card.view.enrollment_id),
            Card::Removal(card) => (CardKind::Removal, &card.view.removal_id),
        };
        let rows = match self.rows(device_token, card.account(), kind).await {
            Ok(rows) => rows,
            Err(error) => return CardNow::Unknown(error),
        };
        match rows.into_iter().find(|row| row.id.as_ref() == Some(id)) {
            None => CardNow::NotWaiting { state: None },
            Some(row) => match row.read {
                Read::Waiting(card) => CardNow::Waiting(card),
                Read::Settled { state } => CardNow::NotWaiting { state: Some(state) },
                Read::Unreadable => CardNow::Unknown(ApprovalError::InvalidReply),
            },
        }
    }

    async fn rows(
        &self,
        device_token: &str,
        account: &str,
        kind: CardKind,
    ) -> Result<Vec<Row>, ApprovalError> {
        let read = async {
            let values = match kind {
                CardKind::Device => self.device_rows(device_token).await?,
                CardKind::Removal => self.removal_rows(device_token).await?,
            };
            Ok(values
                .into_iter()
                .map(|value| Row::read(kind, account, value))
                .collect())
        };
        tokio::time::timeout(LIST_LIMIT, read)
            .await
            .map_err(|_| ApprovalError::Transport)?
    }

    async fn device_rows(&self, device_token: &str) -> Result<Vec<Value>, ApprovalError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Page {
            enrollments: Vec<Value>,
            #[serde(deserialize_with = "required_nullable")]
            cursor: Option<String>,
        }
        let page: Page = self
            .http
            .get(Route::Devices, device_token, "/v1/device/approvals", None)
            .await?
            .value;
        // This list has one page. A cursor would mean that cards are missing here.
        if page.cursor.is_some() {
            return Err(ApprovalError::InvalidReply);
        }
        Ok(page.enrollments)
    }

    async fn removal_rows(&self, device_token: &str) -> Result<Vec<Value>, ApprovalError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Page {
            removals: Vec<Value>,
            #[serde(deserialize_with = "required_nullable")]
            cursor: Option<String>,
        }
        let mut rows = Vec::new();
        let mut seen = HashSet::new();
        let mut cursor = None::<String>;
        loop {
            let page: Page = self
                .http
                .get(
                    Route::Removals,
                    device_token,
                    "/v1/device/removals",
                    cursor.as_deref(),
                )
                .await?
                .value;
            if page.removals.len() > REMOVALS_PER_PAGE {
                return Err(ApprovalError::InvalidReply);
            }
            rows.extend(page.removals);
            match page.cursor {
                None => return Ok(rows),
                Some(next) if seen.len() < MAX_REMOVAL_PAGES && seen.insert(next.clone()) => {
                    cursor = Some(next);
                }
                Some(_) => return Err(ApprovalError::InvalidReply),
            }
        }
    }
}

/// A challenge whose every member matched the card and the registered key.
struct CheckedChallenge {
    id: String,
    line: Transcript,
    patience: Patience,
}

#[derive(Serialize)]
struct Proof<'a> {
    challenge_id: &'a str,
    signature: String,
}

struct Row {
    kind: CardKind,
    id: Option<String>,
    read: Read,
}

enum Read {
    Waiting(Box<Card>),
    Settled { state: String },
    Unreadable,
}

impl Row {
    fn read(kind: CardKind, account: &str, value: Value) -> Self {
        let id_member = match kind {
            CardKind::Device => "enrollment_id",
            CardKind::Removal => "removal_id",
        };
        let id = value[id_member]
            .as_str()
            .filter(|id| id.parse::<Ulid>().is_ok())
            .map(str::to_owned);
        let read = match kind {
            CardKind::Device => serde_json::from_value::<EnrollmentView>(value)
                .ok()
                .and_then(|view| {
                    let code = view.validate().ok()?;
                    let state = view.state.clone();
                    (view.account == account)
                        .then_some((state, Card::Device(DeviceCard { view, code })))
                }),
            CardKind::Removal => {
                serde_json::from_value::<RemovalView>(value)
                    .ok()
                    .and_then(|view| {
                        let code = view.validate().ok()?;
                        let state = view.state.clone();
                        (view.account == account)
                            .then_some((state, Card::Removal(RemovalCard { view, code })))
                    })
            }
        };
        let read = match read {
            Some((state, card)) if state == "pending" => Read::Waiting(Box::new(card)),
            Some((state, _)) => Read::Settled { state },
            None => Read::Unreadable,
        };
        Self { kind, id, read }
    }
}

fn action(card: &Card, answer: Answer) -> &'static str {
    match (card, answer) {
        (Card::Device(_), Answer::Approve) => "approve",
        (Card::Removal(_), Answer::Approve) => "authorize",
        (_, Answer::Cancel) => "cancel",
    }
}

fn sign_with_device(signer: &dyn CloudSigner, line: &Transcript) -> Result<String, ApprovalError> {
    let key = signer.public_key().map_err(|_| ApprovalError::DeviceKey)?;
    let signature = signer
        .sign(line.as_bytes())
        .map_err(|_| ApprovalError::DeviceKey)?;
    line.verify_ed25519(&key, &signature)
        .map_err(|_| ApprovalError::DeviceKey)?;
    Ok(hex::encode(signature))
}

async fn sign_with_approval_key(
    signer: &dyn ApprovalSigner,
    key: &P256PublicKey,
    line: &Transcript,
) -> Result<String, ApprovalError> {
    let der = signer
        .sign(line.as_bytes())
        .await
        .map_err(ApprovalError::Signer)?;
    let wrong = |_| ApprovalError::WrongSignature;
    let sent = P256Signature::from_der(&der).map_err(wrong)?.to_hex();
    // Check the text that goes out, not the value it was made from.
    key.verify(line.as_bytes(), &sent.parse().map_err(wrong)?)
        .map_err(wrong)?;
    Ok(sent)
}

/// Failures that a card which has changed in the meantime explains. The service answers a
/// question about an older version of a card with `invalid_request`, and a signed answer to a card
/// that another device decided meanwhile with `enrollment_conflict`.
fn is_about_the_card(error: &ApprovalError) -> bool {
    match error {
        ApprovalError::ChallengeMismatch => true,
        ApprovalError::Refused(refusal) => matches!(
            refusal.code,
            "invalid_request"
                | "enrollment_not_found"
                | "enrollment_conflict"
                | "enrollment_cancelled"
                | "enrollment_already_active"
                | "removal_not_found"
                | "removal_already_decided"
        ),
        _ => false,
    }
}

fn same_device(decided: &EnrollmentView, card: &EnrollmentView) -> bool {
    decided.enrollment_id == card.enrollment_id
        && decided.account == card.account
        && decided.roster == card.roster
        && decided.device_id == card.device_id
        && decided.fingerprint == card.fingerprint
        && decided.ed25519_pubkey_hex == card.ed25519_pubkey_hex
        && decided.x25519_pubkey_hex == card.x25519_pubkey_hex
        && decided.machine == card.machine
        && decided.predecessor == card.predecessor
}

fn same_removal(decided: &RemovalView, card: &RemovalView) -> bool {
    decided.removal_id == card.removal_id
        && decided.account == card.account
        && decided.kind == card.kind
        && decided.target_roster == card.target_roster
        && decided.target_device_id == card.target_device_id
        && decided.target_approval_generation == card.target_approval_generation
        && decided.target_approval_fingerprint == card.target_approval_fingerprint
        && decided.ed25519_pubkey_hex == card.ed25519_pubkey_hex
        && decided.x25519_pubkey_hex == card.x25519_pubkey_hex
}

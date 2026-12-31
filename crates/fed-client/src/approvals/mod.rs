//! Answering new devices, removals and links of two accounts from a phone, and a device's
//! removal of itself (`docs/rdv-wire.md` §3.6).
//!
//! A phone signs each answer with a P-256 key in its secure hardware, and the key store asks
//! the person every time. So one card that the person looked at leads to one prompt and one
//! signature. A card that has changed, or a challenge that has expired, comes back as
//! [`Outcome::Changed`] with what the service lists now, and a new answer needs a new look.
//!
//! If no usable answer to a signed request comes back, exactly the same request is sent once
//! more, about a second later. The service returns the stored answer to it, so nothing counts
//! twice and nobody is asked twice. Without an answer to the repeat either, the result is
//! [`Outcome::Unconfirmed`], [`OtherRemoval::Unconfirmed`], [`OwnRemoval::Unconfirmed`] or
//! [`ApprovalError::RegistrationUnconfirmed`].
//!
//! The order is: [`ApprovalClient::register_key`] once for each enrollment of the phone, then
//! [`ApprovalClient::list`], then [`ApprovalClient::decide`] with one of the listed cards.
//! Cards can't be built or changed by the app, and no card is answered without one.
//!
//! A link is the exception among the cards: it has no code to compare and needs no approval. It
//! happens by itself when its time comes, unless a device of either account stops it with
//! [`Answer::Cancel`].
//!
//! [`ApprovalClient::prepare_other_removal`] previews removing a computer without a card.
//! An unconfirmed removal may carry a handle for [`ApprovalClient::retry_other_removal`].
//! [`ApprovalClient::prepare_own_removal`] previews taking this device off the account, for an
//! app's "Sign out". It needs no card and no device token, and works without an approval key.

/// Single-attempt wire calls for the host's own workflow for adding a computer.
pub mod add_computer;
/// Statements carried by the account service for paired computers.
pub mod computer_statements;
mod error;
mod http;
mod other_removal;
mod own_removal;
mod patience;
mod removal;
/// Single-attempt wire calls for the host's durable desktop removal workflow.
pub mod removal_other;

use std::{collections::HashSet, sync::Arc, time::Duration};

use async_trait::async_trait;
use fed_core::{
    identity::{CloudSigner, PublicKey},
    pairing::display_safe,
    profile::RendezvousConfig,
    rdv::{
        approval_key::P256Signature,
        approval_wire::{
            ActionChallenge, EnrollmentResult, MergeChallenge, MergeResult, RegistrationChallenge,
            RemovalChallenge, RemovalResult,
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
    approval_wire::{
        EnrollmentView, MergeView, PairMachine, PhoneRegistration, PredecessorView, RemovalView,
    },
};
pub use other_removal::{
    OtherRemoval, OtherRemovalResult, OtherRemovalRetry, OtherRemovalTarget, PreparedOtherRemoval,
    RemovalEntry, RemovalRoster, RemovalScope,
};
pub use own_removal::{ApprovalKey, OwnRemoval, PreparedOwnRemoval};
pub use removal::LastApproverWarning;

use crate::{account_deletion::required_nullable, control::wire::decode_device_token_claims};
use http::{Http, Reply, Route, SignedFailure};
use patience::Patience;

/// Registry capability of a device that stores approval, removal and account-merge notices.
/// The control connection announces it when the app's hooks ask for these notices.
pub const DEVICE_APPROVAL_CAPABILITY: &str = "device-approval-v1";

/// Registry capability of a device that reads the lists of joins and removals entry by entry: one
/// that it can't read is set aside and counted, the others are shown, and nothing is signed that
/// isn't fully understood. [`ApprovalClient::list`] reads this way, so an app that uses it can
/// announce this.
pub const APPROVAL_ROWS_CAPABILITY: &str = "approval-rows-v1";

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

/// Two accounts that will be linked unless a device of either one stops it. The service calls a
/// link a merge, and so do the names that come from it, such as [`MergeView`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkCard {
    view: MergeView,
}

impl LinkCard {
    /// Everything to show. This account is the primary or the secondary one. The link happens
    /// by itself, at the earliest at `execute_after_ms`.
    pub fn view(&self) -> &MergeView {
        &self.view
    }
}

/// Something that waits for this person's answer. Only [`ApprovalClient`] makes cards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Card {
    Device(DeviceCard),
    Removal(RemovalCard),
    Link(LinkCard),
}

impl Card {
    /// The 12 digits of the device that the card is about. A link has none, because it's about
    /// two accounts and not about a device's keys.
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Device(card) => Some(&card.code),
            Self::Removal(card) => Some(&card.code),
            Self::Link(_) => None,
        }
    }

    /// Whether the card is this account's to answer. A link is for both of its accounts.
    fn belongs_to(&self, account: &str) -> bool {
        match self {
            Self::Device(card) => card.view.account == account,
            Self::Removal(card) => card.view.account == account,
            Self::Link(card) => card.view.involves(account),
        }
    }

    fn state(&self) -> &str {
        match self {
            Self::Device(card) => &card.view.state,
            Self::Removal(card) => &card.view.state,
            Self::Link(card) => &card.view.state,
        }
    }
}

/// Which list a card came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardKind {
    Device,
    Removal,
    Link,
}

/// A listed card that failed its checks: its code doesn't follow from its keys, a key isn't a
/// usable point, it belongs to another account, or it can't be read. It can't be answered here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnreadableCard {
    pub kind: CardKind,
    /// The id of the enrollment, removal or merge, if at least that was well-formed.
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
    /// Let the new device in, or let the removal happen. A link takes no approval: this answer
    /// to one is [`ApprovalError::LinkCanOnlyBeStopped`].
    Approve,
    /// Refuse the new device, keep the device that was to be removed, or stop the link.
    Cancel,
}

/// What the service lists for a card after an attempt to answer it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CardNow {
    /// It still waits. This card may differ from the one that was answered.
    Waiting(Box<Card>),
    /// It no longer waits, because someone answered it or its time came. The service names
    /// the resulting state of a removal, and that of a link: `cancelled` if it was stopped,
    /// `closing` or `merged` if it can't be stopped any more. An approved device and a refused
    /// one both just leave the list.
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
    /// The service confirmed that the accounts won't be linked.
    LinkStopped(MergeView),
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
/// Every request ends within 30 seconds, a signed one together with its repeat; time in which the
/// device sleeps can come on top. Every future here may be dropped at any time; if `decide` is
/// dropped after the person signed, the answer may have counted, so list again.
pub struct ApprovalClient {
    http: Http,
    device: PublicKey,
    clock: Arc<dyn SleepClock>,
    removal_client: Arc<()>,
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
            removal_client: Arc::new(()),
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

    /// Read what waits for an answer: new devices first, then removals, then links.
    pub async fn list(&self, device_token: &str) -> Result<PendingCards, ApprovalError> {
        self.list_with_removal_views(device_token, |_| {}).await
    }

    /// Also observe validated removal views for this account, including settled rows.
    /// These are from the same read and do not change the pending cards returned.
    pub async fn list_with_removal_views(
        &self,
        device_token: &str,
        mut observe: impl FnMut(&RemovalView),
    ) -> Result<PendingCards, ApprovalError> {
        let account = self.account(device_token)?;
        let (devices, removals, links) = tokio::try_join!(
            self.rows(device_token, &account, CardKind::Device),
            self.rows(device_token, &account, CardKind::Removal),
            self.rows(device_token, &account, CardKind::Link),
        )?;
        let mut pending = PendingCards::default();
        for row in devices.into_iter().chain(removals).chain(links) {
            match row.read {
                Read::Waiting(card) => {
                    if let Card::Removal(card) = card.as_ref() {
                        observe(card.view());
                    }
                    pending.cards.push(*card);
                }
                Read::Settled { removal, .. } => {
                    if let Some(view) = removal.as_deref() {
                        observe(view);
                    }
                }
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
        let action = action(card, answer)?;
        let account = self.account(device_token)?;
        let public_key = key
            .validate()
            .map_err(|_| ApprovalError::InvalidRegistration)?;
        if key.account != account
            || key.device_id != self.device.to_hex()
            || !card.belongs_to(&account)
        {
            return Err(ApprovalError::AccountMismatch);
        }
        let challenge = match self.challenge(device_token, key, card, action).await {
            Ok(challenge) => challenge,
            Err(error) if is_about_the_card(&error) => {
                return self.changed_or(device_token, &account, card, error).await
            }
            Err(error) => return Err(error),
        };
        let signed = challenge
            .patience
            .ask(sign_with_approval_key(signer, &public_key, &challenge.line))
            .await;
        let Some(signature) = signed.transpose()? else {
            let now = self.now(device_token, &account, card).await;
            return Ok(Outcome::Changed { now });
        };
        let proof = Proof {
            challenge_id: &challenge.id,
            signature,
        };
        let error = match self
            .submit(device_token, card, answer, action, &proof)
            .await
        {
            Ok(outcome) => return Ok(outcome),
            Err(SignedFailure::MayHaveCounted(cause)) => {
                return Ok(Outcome::Unconfirmed {
                    now: self.now(device_token, &account, card).await,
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
                now: self.now(device_token, &account, card).await,
            }),
            error if is_about_the_card(&error) => {
                self.changed_or(device_token, &account, card, error).await
            }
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
        action: &'static str,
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
        #[derive(Serialize)]
        struct LinkContext<'a> {
            merge_version: &'a str,
        }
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
            Card::Link(LinkCard { view }) => {
                let reply: Reply<MergeChallenge> = self
                    .http
                    .post(
                        Route::LinkChallenge,
                        device_token,
                        &format!("/v1/device/merges/{}/challenge", view.merge_id),
                        &LinkContext {
                            merge_version: &view.state_version,
                        },
                    )
                    .await?;
                let line = reply.value.build_for_phone(view, key);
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
        action: &'static str,
        proof: &Proof<'_>,
    ) -> Result<Outcome, SignedFailure> {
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
            Card::Link(LinkCard { view }) => {
                let path = format!("/v1/device/merges/{}/{action}", view.merge_id);
                let accept = |MergeResult { merge }| {
                    (merge.validate().is_ok()
                        && same_link(&merge, view)
                        && merge.state == "cancelled")
                        .then_some(Outcome::LinkStopped(merge))
                };
                self.http
                    .post_signed(Route::StopLink, device_token, &path, proof, accept)
                    .await
            }
        }
    }

    /// Whether the card is what the call failed on: if the service now lists something else,
    /// that is the result, otherwise the failure is.
    async fn changed_or(
        &self,
        device_token: &str,
        account: &str,
        card: &Card,
        error: ApprovalError,
    ) -> Result<Outcome, ApprovalError> {
        match self.now(device_token, account, card).await {
            CardNow::Unknown(_) => Err(error),
            CardNow::Waiting(listed) if *listed == *card => Err(error),
            now => Ok(Outcome::Changed { now }),
        }
    }

    async fn now(&self, device_token: &str, account: &str, card: &Card) -> CardNow {
        let listed = match card {
            Card::Device(card) => {
                self.listed(
                    device_token,
                    account,
                    CardKind::Device,
                    &card.view.enrollment_id,
                )
                .await
            }
            Card::Removal(card) => {
                self.listed(
                    device_token,
                    account,
                    CardKind::Removal,
                    &card.view.removal_id,
                )
                .await
            }
            Card::Link(card) => {
                self.link_now(device_token, account, &card.view.merge_id)
                    .await
            }
        };
        match listed {
            Err(error) => CardNow::Unknown(error),
            Ok(None) => CardNow::NotWaiting { state: None },
            Ok(Some(read)) => match read {
                Read::Waiting(card) => CardNow::Waiting(card),
                Read::Settled { state, .. } => CardNow::NotWaiting { state: Some(state) },
                Read::Unreadable => CardNow::Unknown(ApprovalError::InvalidReply),
            },
        }
    }

    async fn listed(
        &self,
        device_token: &str,
        account: &str,
        kind: CardKind,
        id: &str,
    ) -> Result<Option<Read>, ApprovalError> {
        let rows = self.rows(device_token, account, kind).await?;
        Ok(rows
            .into_iter()
            .find(|row| row.id.as_deref() == Some(id))
            .map(|row| row.read))
    }

    /// One link by its id. A link that was stopped or that happened leaves the list, so only
    /// this tells which of the two it was.
    async fn link_now(
        &self,
        device_token: &str,
        account: &str,
        id: &str,
    ) -> Result<Option<Read>, ApprovalError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Found {
            merge: Value,
        }
        let path = format!("/v1/device/merges/{id}");
        let found: Result<Reply<Found>, _> = self
            .http
            .get(Route::LinkState, device_token, &path, None)
            .await;
        match found {
            Ok(reply) => {
                let row = Row::read(CardKind::Link, account, reply.value.merge);
                if row.id.as_deref() != Some(id) {
                    return Err(ApprovalError::InvalidReply);
                }
                Ok(Some(row.read))
            }
            Err(ApprovalError::Refused(refusal)) if refusal.code == "merge_not_found" => Ok(None),
            Err(error) => Err(error),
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
                CardKind::Link => self.link_rows(device_token).await?,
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

    async fn link_rows(&self, device_token: &str) -> Result<Vec<Value>, ApprovalError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Page {
            merges: Vec<Value>,
            #[serde(deserialize_with = "required_nullable")]
            cursor: Option<String>,
        }
        let page: Page = self
            .http
            .get(Route::Links, device_token, "/v1/device/merges", None)
            .await?
            .value;
        // One page, as for new devices.
        if page.cursor.is_some() {
            return Err(ApprovalError::InvalidReply);
        }
        Ok(page.merges)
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
    Settled {
        state: String,
        removal: Option<Box<RemovalView>>,
    },
    Unreadable,
}

impl Row {
    fn read(kind: CardKind, account: &str, value: Value) -> Self {
        let id_member = match kind {
            CardKind::Device => "enrollment_id",
            CardKind::Removal => "removal_id",
            CardKind::Link => "merge_id",
        };
        let id = value[id_member]
            .as_str()
            .filter(|id| id.parse::<Ulid>().is_ok())
            .map(str::to_owned);
        let card = match kind {
            CardKind::Device => serde_json::from_value::<EnrollmentView>(value)
                .ok()
                .and_then(|view| {
                    let code = view.validate().ok()?;
                    Some(Card::Device(DeviceCard { view, code }))
                }),
            CardKind::Removal => {
                serde_json::from_value::<RemovalView>(value)
                    .ok()
                    .and_then(|view| {
                        let code = view.validate().ok()?;
                        Some(Card::Removal(RemovalCard { view, code }))
                    })
            }
            CardKind::Link => serde_json::from_value::<MergeView>(value)
                .ok()
                .and_then(|view| {
                    view.validate().ok()?;
                    Some(Card::Link(LinkCard { view }))
                }),
        };
        let read = match card.filter(|card| card.belongs_to(account)) {
            Some(card) if card.state() == "pending" => Read::Waiting(Box::new(card)),
            Some(card) => Read::Settled {
                state: card.state().to_owned(),
                removal: match card {
                    Card::Removal(card) => Some(Box::new(card.view)),
                    _ => None,
                },
            },
            None => Read::Unreadable,
        };
        Self { kind, id, read }
    }
}

/// The word for this answer in the service's addresses and challenges.
fn action(card: &Card, answer: Answer) -> Result<&'static str, ApprovalError> {
    match (card, answer) {
        (Card::Device(_), Answer::Approve) => Ok("approve"),
        (Card::Removal(_), Answer::Approve) => Ok("authorize"),
        (Card::Link(_), Answer::Approve) => Err(ApprovalError::LinkCanOnlyBeStopped),
        (_, Answer::Cancel) => Ok("cancel"),
    }
}

fn sign_with_device(signer: &dyn CloudSigner, line: &Transcript) -> Result<String, ApprovalError> {
    let key = signer.public_key().map_err(|_| ApprovalError::DeviceKey)?;
    sign_with_device_key(signer, &key, line)
}

fn sign_with_device_key(
    signer: &dyn CloudSigner,
    key: &[u8; 32],
    line: &Transcript,
) -> Result<String, ApprovalError> {
    let signature = signer
        .sign(line.as_bytes())
        .map_err(|_| ApprovalError::DeviceKey)?;
    line.verify_ed25519(key, &signature)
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
/// that another device decided meanwhile with `enrollment_conflict`. `merge_already_committed` is
/// also the answer for a link that was stopped, so only a new look tells what became of it.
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
                | "merge_not_found"
                | "merge_already_committed"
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

fn same_link(stopped: &MergeView, card: &MergeView) -> bool {
    stopped.merge_id == card.merge_id
        && stopped.primary_account == card.primary_account
        && stopped.primary_lifecycle_generation == card.primary_lifecycle_generation
        && stopped.secondary_account == card.secondary_account
        && stopped.secondary_lifecycle_generation == card.secondary_lifecycle_generation
}

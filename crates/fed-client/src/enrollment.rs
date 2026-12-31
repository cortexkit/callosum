//! Staged rendezvous enrollment for devices with or without a push-seal key.

mod account_key;
mod http;
#[cfg(test)]
pub(crate) use http::classify_deletion_refusal;
mod install;

use std::{sync::Arc, time::Duration};

use cortexkit_tls::Fault;
use fed_core::{
    identity::{CloudSigner, IdentityProvider, ProviderError, PublicKey},
    rdv::{
        approval_wire::{
            saved_enrollment_view, ActiveEnrollment, CertifiedEnrollment, EnrollmentResult,
            EnrollmentStatus, EnrollmentSuccess, EnrollmentView, PossessionChallenge,
            RefreshedToken,
        },
        parse_challenge_body, prove_enroll_context, EnrollChallengeRequest, EnrollPopContext,
        EnrollRequest, MessageError,
    },
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::json;

use crate::{work::Work, CoordinatorError, CredentialStore, StoreError};
use http::{control_base, Http};

pub use account_key::{SigningKeyList, UnprovenReason};
pub use install::enrollment_account;
use install::PendingInstall;

/// Synchronous custody of secret-bearing enrollment records. These bytes must
/// be protected like the active credential. The client accesses the store on
/// the blocking pool.
pub trait EnrollmentStore: Send + Sync + 'static {
    /// Handle a sign-in refusal that says this computer's copy is no longer the
    /// one in the account. Called on the blocking pool before returning the refusal.
    fn record_same_key_replacement(
        &self,
        _replacement: crate::device_copy::SameKeyReplacement,
    ) -> Result<(), StoreError> {
        Ok(())
    }

    /// Read the currently staged enrollment, if any.
    fn read_pending(&self) -> Result<Option<Vec<u8>>, StoreError>;
    /// Durably replace the staged enrollment.
    fn write_pending(&self, bytes: &[u8]) -> Result<(), StoreError>;
    /// Durably remove the staged enrollment; absence is success.
    fn delete_pending(&self) -> Result<(), StoreError>;
    /// Read a sign-in transition interrupted before completion, if any.
    fn read_transition(&self) -> Result<Option<Vec<u8>>, StoreError>;
    /// Durably record an install before it changes the active bearer or key.
    fn write_transition(&self, bytes: &[u8]) -> Result<(), StoreError>;
    /// Durably remove the completed transition; absence is success.
    fn delete_transition(&self) -> Result<(), StoreError>;
    /// Record the staged key before its enrollment submission can reach the service.
    fn mark_enrollment_submission(&self, public_hex: &str) -> Result<(), StoreError>;
    /// Record the challenge with the intent, returning whether another unresolved
    /// intent could have used the challenge. Stores without challenge tracking
    /// cannot safely rule out an earlier POST.
    fn mark_challenged_enrollment_submission(
        &self,
        public_hex: &str,
        _challenge_id: &str,
    ) -> Result<bool, StoreError> {
        self.mark_enrollment_submission(public_hex)?;
        Ok(true)
    }
    /// Remove an intent after a durable pending or transition record takes custody.
    fn clear_enrollment_submission(&self, public_hex: &str) -> Result<(), StoreError>;
    /// Read all staged keys whose submissions might have reached the service.
    fn uncertain_enrollment_keys(&self) -> Result<Vec<String>, StoreError>;
    /// Record the pair outcome before removing the journal that establishes it.
    fn write_pair_join_result(&self, _result: &PairJoinResult) -> Result<(), StoreError> {
        Ok(())
    }
    /// Return the last pair outcome, including an ending whose cleanup may need replay.
    fn read_pair_join_result(&self) -> Result<Option<PairJoinResult>, StoreError> {
        Ok(None)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairJoinResult {
    pub enrollment_id: String,
    pub account: String,
    pub state: PairJoinState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PairJoinState {
    Active,
    Ended,
}

impl PairJoinResult {
    fn for_pending(pending: &PendingEnrollment, reason: Option<TerminalReason>) -> Self {
        Self {
            enrollment_id: pending.enrollment.enrollment_id.clone(),
            account: pending.enrollment.account.clone(),
            state: if reason.is_some() {
                PairJoinState::Ended
            } else {
                PairJoinState::Active
            },
            reason: reason.map(|reason| {
                match reason {
                    TerminalReason::Cancelled | TerminalReason::AlreadyCancelled => "cancelled",
                    TerminalReason::AccountNotActive => "account not active",
                    TerminalReason::AccountDeleted => "account deleted",
                    TerminalReason::AccountDeletionPending => "account deletion pending",
                    TerminalReason::NotFound => "not found",
                    TerminalReason::Refused => "refused",
                    TerminalReason::Unconfirmed => {
                        "given up here without an answer from the account service"
                    }
                }
                .into()
            }),
        }
    }
}

/// Caller-owned push-seal key custody. These methods may block; they never
/// hand private key material to the client.
pub trait PushSealProvider: Send + Sync + 'static {
    /// Generate and durably stage a fresh key without changing the active key.
    fn stage(&self) -> Result<PublicKey, StoreError>;
    /// Return the public key of the staged key found under this name.
    fn find_staged(&self, public_hex: &str) -> Result<Option<PublicKey>, StoreError>;
    /// Return the currently active public key, if any.
    fn active(&self) -> Result<Option<PublicKey>, StoreError>;
    /// Durably stage a copy of the active key without removing it yet.
    fn demote_active(&self) -> Result<(), StoreError>;
    /// Durably make the named staged key active.
    fn activate(&self, public_hex: &str) -> Result<(), StoreError>;
    /// Remove a staged key whose enrollment ended before installation.
    fn discard_staged(&self, public_hex: &str) -> Result<(), StoreError>;
    /// Before staging a fresh key, prune abandoned attempts without removing
    /// keys that still open notifications or are held by uncertain submissions.
    fn prune_abandoned(&self, uncertain: &[String]) -> Result<(), StoreError>;
    /// Durably prune staged keys other than the new, previous and uncertain keys.
    fn prune(
        &self,
        public_hex: &str,
        previous_hex: Option<&str>,
        uncertain: &[String],
    ) -> Result<(), StoreError>;
}

/// Inputs to the human-authorized enrollment exchange. The caller is
/// responsible for obtaining a current sign-in bearer and its matching context.
pub struct StartEnrollment {
    /// Rendezvous HTTP base URL.
    pub control_url: String,
    /// Account bound into the device possession proof.
    pub account_id: String,
    /// Human sign-in bearer; not the active device or pending enrollment token.
    pub account_token: String,
    /// Device name to publish in the registry. It is sent in Unicode's composed
    /// form (NFC), as the service demands, so compare names in that form.
    pub device_name: String,
    /// Platform label to publish in the registry.
    pub platform: String,
    /// Capability claims sent and bound into the proof. An empty list is omitted.
    /// Dial-only apps omit `fed-serve`.
    pub capabilities: Vec<String>,
    /// Service-issued sign-in context, if supplied by the sign-in flow.
    pub signin_context: Option<String>,
    /// Optional operator header for development rendezvous deployments.
    pub dev_operator_secret: Option<String>,
}

/// The non-secret state returned by an enrollment start or poll.
pub enum EnrollmentOutcome {
    /// Sign-in is installed and its transition is complete.
    Active {
        /// Identifier of the installed account pin.
        key_id: String,
    },
    /// Approval is pending, or the service has not yet made account access ready.
    Pending {
        /// Public enrollment view.
        enrollment: Box<EnrollmentView>,
        /// Verification code to compare with the approving device.
        code: String,
        /// Earliest next poll in seconds.
        retry_after_s: u64,
        /// Consecutive transport failures used when computing the next poll.
        poll_errors: u32,
    },
}

/// A staged enrollment in the on-disk interchange format. This record contains
/// a bearer secret; do not log it or use it as a public enrollment card. Members
/// that this version doesn't know are ignored, because a newer one may have
/// saved them.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingEnrollment {
    /// Last validated view of the enrollment.
    #[serde(deserialize_with = "saved_enrollment_view")]
    pub enrollment: EnrollmentView,
    /// Bearer scoped to the pending enrollment.
    pub enrollment_token: String,
    /// Local time when the current bearer was received, used only to schedule refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_token_issued_at_ms: Option<u64>,
    /// Control base bound to the enrollment attempt.
    pub control_url: String,
    /// Public identifier of the staged key, absent for pushless enrollment.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_key"
    )]
    pub push_seal_pubkey_hex: Option<String>,
    /// Whether [`EnrollmentClient::start_join`] made this request. A version that doesn't know
    /// this member ignores it and finishes the request as a plain enrollment.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub join: bool,
    /// Account signing key authenticated by the approving device before registration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub add_computer_pin: Option<fed_core::rdv::AccountSigningKeyPin>,
}

fn present_key<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

impl PendingEnrollment {
    /// Parse and validate the current or pre-cutover record. A key is required
    /// when this device uses a push-seal provider, not when the record says so.
    pub fn decode(bytes: &[u8], requires_push_key: bool) -> Result<Self, EnrollmentError> {
        if bytes.len() > 64 * 1024 {
            return Err(invalid("pending enrollment exceeds the size limit"));
        }
        let pending: Self = serde_json::from_slice(bytes)
            .map_err(|_| invalid("invalid pending enrollment payload"))?;
        pending.enrollment.validate().map_err(invalid)?;
        if pending.enrollment_token.is_empty() {
            return Err(invalid("pending enrollment has an empty token"));
        }
        validate_key(
            requires_push_key,
            pending.push_seal_pubkey_hex.as_deref(),
            "pending enrollment",
        )?;
        Ok(pending)
    }

    /// Whether another program asked for this request and asks how it goes: this device's half
    /// of a computer pair, or a request of [`EnrollmentClient::start_join`]. How such a request
    /// ends is remembered ([`PairJoinResult`]).
    pub fn is_join(&self) -> bool {
        self.join || self.enrollment.is_computer_pair()
    }

    /// Whether the record names both currently configured public keys. This
    /// check grants no authority to send a possession proof.
    pub fn matches_keys(&self, x25519: PublicKey, ed25519_hex: Option<&str>) -> bool {
        self.enrollment.device_id == x25519.to_hex()
            && ed25519_hex == Some(self.enrollment.ed25519_pubkey_hex.as_str())
    }
}

/// Why an enrollment attempt ended. For every reason, the client has removed
/// the saved pending request; there is nothing to resume. Match a fallback arm
/// for reasons added in future versions.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalReason {
    /// The request was denied on an approving device or withdrawn.
    Cancelled,
    /// Withdrawal found the request had already been cancelled and did not
    /// need to cancel it again.
    AlreadyCancelled,
    /// The service could not make the enrolling device active.
    Refused,
    /// The service refused the request because the account is not active.
    AccountNotActive,
    /// The account was deleted and its credential cannot be used again.
    AccountDeleted,
    /// The account is awaiting deletion and cannot register a new device.
    AccountDeletionPending,
    /// The service could not find a request matching the saved ID and token.
    NotFound,
    /// The person withdrew the request, but the saved request or how it stands at the service
    /// couldn't be read, or the sign-in it led to can't be completed. This device has given it up.
    /// The service may still hold it, or may have approved it, so the person has to look at the
    /// list of devices on another device.
    Unconfirmed,
}

/// Enrollment could not advance or publish a credential.
#[derive(Debug)]
pub enum EnrollmentError {
    /// A local key provider refused a cryptographic operation.
    Provider(ProviderError),
    /// The store or push provider refused or could not complete an operation.
    Store(StoreError),
    /// The blocking job did not run or did not complete successfully.
    Task(CoordinatorError),
    /// The account service couldn't be reached, or the connection broke off
    /// before its answer was complete. Trying again can help. If the fault is the
    /// network's proxy or the service's certificate, an app can say so: that
    /// often stays until somebody changes it. For everything else, such as no
    /// network at all, it's [`Fault::Other`].
    Transport(Fault),
    /// The service no longer takes requests from a program this old (HTTP 426).
    /// Only an update helps. What was saved for joining stays, and the updated
    /// app goes on with it.
    AppTooOld,
    /// A pending-enrollment request was refused by the service.
    Refusal {
        /// The service's error code: 1 to 64 characters of `a-z`, `0-9` and `_`. It is
        /// `unknown` if the reply has something else there, which could repeat a token.
        code: String,
        /// HTTP status.
        status: u16,
        /// Service-provided minimum retry delay in seconds.
        retry: u64,
    },
    /// The human-authorized exchange was refused by the service.
    StartRefusal {
        /// Which exchange was refused.
        stage: &'static str,
        /// HTTP status.
        status: u16,
        /// The service's error code, if the reply has one that is 1 to 64
        /// characters of `a-z`, `0-9` and `_`. Nothing else of the reply is
        /// kept, because the service's text could repeat a token sent to it.
        code: Option<String>,
        /// How long the service asks to wait before the next sign-in, for example
        /// up to a day after a declined request. Only with status 429 or 503, and
        /// only if the service named a time. Nothing here waits for a 429.
        retry: Option<Duration>,
    },
    /// This attempt cannot be continued, and its pending request was removed.
    Terminal {
        /// The reason the attempt ended, for use by apps.
        reason: TerminalReason,
        /// Human-readable details for display and logs, not for parsing.
        message: String,
    },
    /// The request can't be withdrawn: a person has approved it, and this device
    /// is in the account now. It stays saved. [`EnrollmentClient::poll`] finishes
    /// it, unless what the service hands out can't be used here; then the way out
    /// is to remove this device on another one.
    AlreadyActive,
    /// The sealing key of an interrupted sign-in is gone, so the sign-in can never
    /// be completed. A key store that doesn't answer is a [`Self::Store`] error
    /// instead. [`EnrollmentClient::withdraw`] gives the sign-in up.
    SealingKeyLost,
    /// An input or service reply did not have the expected structure.
    Invalid(String),
    /// The active credential does not name the requested account and device.
    ActiveCredentialMismatch,
    /// The same account presented a key different from its established pin.
    AccountKeyMismatch {
        /// Key identifier of the existing account pin.
        current: String,
        /// Key identifier presented by the service.
        presented: String,
    },
    /// The account's signing key isn't proven to come from CortexKit
    /// (`account_key_unproven`), see [`EnrollmentClient::with_signing_keys`].
    /// Somebody may be reading along on this network. Nothing of the reply was
    /// saved. What was saved for joining stays, so the person can try again, for
    /// example from another network.
    AccountKeyUnproven(UnprovenReason),
}

impl std::fmt::Display for EnrollmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Provider(error) => error.fmt(f),
            Self::Store(error) => error.fmt(f),
            Self::Task(error) => error.fmt(f),
            Self::Transport(fault) => {
                f.write_str("the account service couldn't be reached")?;
                match crate::internet::proxy_fault(*fault) {
                    Some(why) => write!(f, ": {why}"),
                    None => Ok(()),
                }
            }
            Self::AppTooOld => f.write_str("this version is too old for the account service"),
            Self::Refusal { code, status, .. } => {
                write!(f, "device approval refused: {code} (HTTP {status})")
            }
            Self::StartRefusal {
                stage,
                status,
                code,
                ..
            } => match (status, code.as_deref()) {
                (409, Some("enroll_limit")) => f.write_str(
                    "your account has no room for another device. Remove one you don't use, \
                     then sign in again (enroll_limit)",
                ),
                (409, Some("enrolled_elsewhere")) => f.write_str(
                    "this device belongs to another account. Remove it from that account, \
                     then sign in again (enrolled_elsewhere)",
                ),
                (409, Some("device_replaced")) => f.write_str(
                    "this computer's data was copied to another computer, and your account goes \
                     on with that one (device_replaced)",
                ),
                (status, code) => write!(
                    f,
                    "enroll {stage} failed (HTTP {status}): {}",
                    code.unwrap_or("no error code")
                ),
            },
            Self::Terminal { message, .. } => f.write_str(message),
            Self::AlreadyActive => f.write_str(
                "this device is in the account already, so its request can't be withdrawn",
            ),
            Self::SealingKeyLost => f.write_str(
                "the sign-in can't be completed, because a key that belongs to it is gone",
            ),
            Self::Invalid(reason) => f.write_str(reason),
            Self::ActiveCredentialMismatch => f.write_str(
                "active enrollment credential does not match the requested account and device",
            ),
            Self::AccountKeyMismatch { current, presented } => write!(
                f,
                "account_key_mismatch: pinned {current:?}, received {presented:?}"
            ),
            Self::AccountKeyUnproven(reason) => write!(
                f,
                "this device couldn't check that the answer really came from CortexKit, so \
                 nothing was saved (account_key_unproven: {reason})"
            ),
        }
    }
}

impl std::error::Error for EnrollmentError {}

fn invalid(error: impl ToString) -> EnrollmentError {
    EnrollmentError::Invalid(error.to_string())
}

fn proof_error(error: MessageError) -> EnrollmentError {
    match error {
        MessageError::Provider(error) => EnrollmentError::Provider(error),
        other => invalid(format!("could not prove enrollment: {other}")),
    }
}

/// Owns one device's enrollment workflow. Use a single instance at a time for
/// each enrollment store, and serialize operator sign-in with install and
/// recovery. After stopping callers, await `shutdown` before handing the
/// store to a replacement instance.
pub struct EnrollmentClient {
    credentials: Arc<dyn CredentialStore>,
    store: Arc<dyn EnrollmentStore>,
    push: Option<Arc<dyn PushSealProvider>>,
    identity: Arc<dyn IdentityProvider>,
    signer: Arc<dyn CloudSigner>,
    allow_insecure_http: bool,
    signing_keys: Option<Arc<dyn SigningKeyList>>,
    device_copy: Option<crate::device_copy::DeviceCopy>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    writer: Arc<tokio::sync::Mutex<()>>,
    work: Arc<Work>,
}

type WriterReservation = Arc<tokio::sync::OwnedMutexGuard<()>>;

impl EnrollmentClient {
    async fn reserve_writer(&self) -> WriterReservation {
        Arc::new(self.writer.clone().lock_owned().await)
    }

    /// Construct an enrollment client around caller-owned keys and storage.
    /// A client without a push provider neither stages nor installs push keys.
    pub fn new(
        credentials: Arc<dyn CredentialStore>,
        store: Arc<dyn EnrollmentStore>,
        identity: Arc<dyn IdentityProvider>,
        signer: Arc<dyn CloudSigner>,
        push: Option<Arc<dyn PushSealProvider>>,
    ) -> Self {
        Self {
            credentials,
            store,
            push,
            identity,
            signer,
            allow_insecure_http: false,
            signing_keys: None,
            device_copy: None,
            clock: Arc::new(fed_core::time::now_ms),
            writer: Default::default(),
            work: Arc::new(Work::default()),
        }
    }

    /// Allow plain HTTP for a development rendezvous service. By default,
    /// enrollment credentials are sent only over HTTPS.
    pub fn with_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// Join an account only if its signing key is proven with a key of this
    /// list. Otherwise the join fails with [`EnrollmentError::AccountKeyUnproven`].
    /// Without a list, the device believes the key that the connection delivers.
    pub fn with_signing_keys(mut self, keys: Arc<dyn SigningKeyList>) -> Self {
        self.signing_keys = Some(keys);
        self
    }

    /// Attach an optional copy header to both requests that start an enrollment.
    pub fn with_device_copy(mut self, copy: Option<crate::device_copy::DeviceCopy>) -> Self {
        self.device_copy = copy;
        self
    }

    fn http(&self, control_url: &str) -> Result<Http, EnrollmentError> {
        let http = Http::new(control_url, self.allow_insecure_http)?;
        Ok(http
            .asking_for_certificate(self.signing_keys.is_some())
            .with_device_copy(self.device_copy.clone()))
    }

    async fn start_failure(
        &self,
        failure: http::StartFailure,
        writer: &WriterReservation,
    ) -> EnrollmentError {
        if let Some(by) = failure.same_key {
            let store = self.store.clone();
            let writer = Arc::clone(writer);
            if let Err(error) = self
                .storage(move || {
                    let _writer = writer;
                    store
                        .record_same_key_replacement(by)
                        .map_err(EnrollmentError::Store)
                })
                .await
            {
                return error;
            }
        }
        failure.error
    }

    /// Start a new enrollment or install an immediate active response. Recover
    /// any interrupted install first. Resume or withdraw an existing pending
    /// attempt instead of replacing it with a new one.
    pub async fn start(
        &self,
        params: StartEnrollment,
    ) -> Result<EnrollmentOutcome, EnrollmentError> {
        self.start_as(params, false).await
    }

    /// [`Self::start`] for another program that asks how the request goes, as it does for this
    /// device's half of a computer pair. Its end is remembered in the same place
    /// ([`EnrollmentStore::read_pair_join_result`]), also if the device is in the account at
    /// once. [`Self::withdraw_pair`] stops it.
    pub async fn start_join(
        &self,
        params: StartEnrollment,
    ) -> Result<EnrollmentOutcome, EnrollmentError> {
        self.start_as(params, true).await
    }

    async fn start_as(
        &self,
        mut params: StartEnrollment,
        join: bool,
    ) -> Result<EnrollmentOutcome, EnrollmentError> {
        params.device_name = fed_core::rdv::to_nfc(&params.device_name);
        let writer = self.reserve_writer().await;
        self.recover_unlocked(&writer).await?;
        if self.pending().await?.is_some() {
            return Err(invalid("a pending enrollment already exists"));
        }
        let http = self.http(&params.control_url)?;
        let ed25519 = self
            .signer
            .public_key()
            .map(hex::encode)
            .map_err(EnrollmentError::Provider)?;
        let staged = match self.push.clone() {
            Some(push) => Some(
                self.storage({
                    let store = self.store.clone();
                    let writer = Arc::clone(&writer);
                    move || {
                        let _writer = writer;
                        let uncertain = store
                            .uncertain_enrollment_keys()
                            .map_err(EnrollmentError::Store)?;
                        push.prune_abandoned(&uncertain)
                            .map_err(EnrollmentError::Store)?;
                        // If the answer to an earlier attempt was lost, the
                        // service may have saved that enrollment. It gives it
                        // to a request that says the same, so the key must be
                        // the same, too.
                        for earlier in &uncertain {
                            let found =
                                push.find_staged(earlier).map_err(EnrollmentError::Store)?;
                            if let Some(key) = found {
                                return Ok((key.to_hex(), true));
                            }
                        }
                        let key = push.stage().map_err(EnrollmentError::Store)?;
                        Ok((key.to_hex(), false))
                    }
                })
                .await?,
            ),
            None => None,
        };
        // An earlier attempt with this key may still count, so no failure of
        // this one proves that nobody needs the key.
        let used_before = staged.as_ref().is_some_and(|(_, used)| *used);
        let push_key = staged.map(|(key, _)| key);
        let request = EnrollChallengeRequest {
            x25519_pubkey_hex: self.identity.public_key().to_hex(),
            ed25519_pubkey_hex: ed25519.clone(),
            push_seal_pubkey_hex: push_key.clone(),
            device_name: params.device_name.clone(),
            platform: params.platform.clone(),
            capabilities: params.capabilities,
            signin_context: params.signin_context,
        };
        let prepared = async {
            let challenge = http
                .start_request(
                    "v1/device/enroll/challenge",
                    &params.account_token,
                    params.dev_operator_secret.as_deref(),
                    &request,
                    parse_challenge_body,
                    "challenge",
                )
                .await;
            let (challenge, _) = match challenge {
                Ok(challenge) => challenge,
                Err(failure) => return Err(self.start_failure(failure, &writer).await),
            };
            let context = EnrollPopContext::new(
                self.identity.as_ref(),
                self.signer.as_ref(),
                params.account_id.clone(),
                &challenge,
                params.device_name,
                params.platform,
                push_key.clone(),
            )
            .map_err(proof_error)?;
            // An empty capabilities list is omitted from the challenge request,
            // so the server leaves that member out of the proof context too.
            let context = if request.capabilities.is_empty() {
                context
            } else {
                context.with_capabilities(request.capabilities.clone())
            };
            let pop = prove_enroll_context(self.identity.as_ref(), self.signer.as_ref(), &context)
                .map_err(proof_error)?;
            Ok(EnrollRequest {
                challenge_id: challenge.challenge_id,
                ed25519_sig_hex: pop.ed25519_sig_hex,
                x25519_proof_hex: pop.x25519_proof_hex,
                rotation_sig_hex: None,
            })
        }
        .await;
        let submit = match prepared {
            Ok(submit) => submit,
            Err(error) => {
                if let (false, Some(push), Some(public)) =
                    (used_before, self.push.clone(), push_key.clone())
                {
                    let writer = Arc::clone(&writer);
                    if self
                        .storage(move || {
                            let _writer = writer;
                            push.discard_staged(&public).map_err(EnrollmentError::Store)
                        })
                        .await
                        .is_err()
                    {
                        tracing::warn!("could not discard the staged sealing key after a failed enrollment challenge");
                    }
                }
                return Err(error);
            }
        };
        let earlier_submission = if let Some(public) = push_key.clone() {
            let store = self.store.clone();
            let writer = Arc::clone(&writer);
            let challenge_id = submit.challenge_id.clone();
            // A lost POST reply does not show whether the service saved the
            // key. Preserve its intent until a durable record takes custody.
            self.storage(move || {
                let _writer = writer;
                store
                    .mark_challenged_enrollment_submission(&public, &challenge_id)
                    .map_err(EnrollmentError::Store)
            })
            .await?
        } else {
            false
        };
        let response = http
            .enroll(
                &params.account_token,
                params.dev_operator_secret.as_deref(),
                &submit,
            )
            .await;
        let (response, retry) = match response {
            Ok(response) => response,
            Err(failure) => {
                if let (true, Some(push), Some(public)) = (
                    !used_before && failure.can_discard_key(earlier_submission),
                    self.push.clone(),
                    push_key.clone(),
                ) {
                    let store = self.store.clone();
                    let writer = Arc::clone(&writer);
                    if self
                        .storage(move || {
                            let _writer = writer;
                            // If cleanup stops after clearing the intent, the next
                            // abandoned-key sweep can still find the staged key.
                            store
                                .clear_enrollment_submission(&public)
                                .map_err(EnrollmentError::Store)?;
                            push.discard_staged(&public).map_err(EnrollmentError::Store)
                        })
                        .await
                        .is_err()
                    {
                        tracing::warn!(
                            "could not clean up the staged sealing key after a refused enrollment"
                        );
                    }
                }
                return Err(self.start_failure(failure, &writer).await);
            }
        };
        // If the key isn't proven, the sealing key and its submission mark stay
        // as after a lost reply: the service repeats its answer to the next try.
        let result = match self.proven(response, &params.account_id).await? {
            EnrollmentSuccess::Active(active) => {
                let install = join.then(|| PendingInstall::of_join(&active, &params.account_id));
                self.install_active(&writer, active, &params.account_id, push_key, install)
                    .await
            }
            EnrollmentSuccess::Pending {
                enrollment,
                enrollment_token,
                ..
            } => {
                if enrollment.account != params.account_id
                    || enrollment.roster != "rendezvous"
                    || enrollment.device_id != request.x25519_pubkey_hex
                    || enrollment.ed25519_pubkey_hex != ed25519
                    || enrollment.state != "pending"
                    || enrollment_token.is_empty()
                {
                    return Err(invalid(
                        "pending enrollment does not match this computer's request",
                    ));
                }
                let pending = PendingEnrollment {
                    enrollment: *enrollment,
                    enrollment_token,
                    enrollment_token_issued_at_ms: Some((self.clock)()),
                    control_url: params.control_url,
                    push_seal_pubkey_hex: push_key,
                    join,
                    add_computer_pin: None,
                };
                let outcome = pending_card(&pending, retry, 0)?;
                self.save_pending(&pending).await?;
                Ok(outcome)
            }
        };
        if result.is_ok() && self.device_copy.is_some() {
            let credentials = self.credentials.clone();
            let _ = self
                .storage(move || {
                    credentials.account_contact_succeeded();
                    Ok(())
                })
                .await;
        }
        result
    }

    /// Poll a saved enrollment, if any, and install when it is ready. Recover
    /// any interrupted install first. A requested base URL must match the URL
    /// stored with the pending bearer.
    pub async fn poll(
        &self,
        requested_base: Option<&str>,
        poll_errors: u32,
    ) -> Result<Option<EnrollmentOutcome>, EnrollmentError> {
        let writer = self.reserve_writer().await;
        let recovered = self.recover_unlocked(&writer).await?;
        let Some(mut pending) = self.pending().await? else {
            // Recovery may have completed the enrollment and removed its
            // pending record before this poll could read it.
            return Ok(recovered
                .filter(|install| install.collected_pending)
                .map(|install| EnrollmentOutcome::Active {
                    key_id: install.key_id,
                }));
        };
        if requested_base
            .is_some_and(|url| control_base(url).ok() != control_base(&pending.control_url).ok())
        {
            return Err(invalid("stored enrollment uses a different control URL"));
        }
        match self.poll_once(&mut pending, poll_errors).await? {
            Poll::Waiting(card) => Ok(Some(card)),
            Poll::Ready(active) => {
                let outcome = self
                    .install_active(
                        &writer,
                        *active,
                        &pending.enrollment.account,
                        pending.push_seal_pubkey_hex.clone(),
                        Some(PendingInstall::of(&pending)),
                    )
                    .await?;
                Ok(Some(outcome))
            }
        }
    }

    /// Withdraw the currently saved enrollment with a possession proof.
    ///
    /// If nothing readable says how the enrollment stands, and another try can't change that,
    /// this device gives it up alone and the result is [`TerminalReason::Unconfirmed`]. The same
    /// goes for a sign-in that can never be completed ([`EnrollmentError::SealingKeyLost`]).
    ///
    /// After the approval the service refuses, with [`EnrollmentError::AlreadyActive`].
    pub async fn withdraw(&self) -> Result<(), EnrollmentError> {
        self.withdraw_inner(false).await
    }

    /// Withdraw a join ([`PendingEnrollment::is_join`]) and record how it ended.
    pub async fn withdraw_pair(&self) -> Result<(), EnrollmentError> {
        self.withdraw_inner(true).await
    }

    async fn withdraw_inner(&self, record_pair: bool) -> Result<(), EnrollmentError> {
        let _writer = self.writer.lock().await;
        if self.give_up_lost_install().await? {
            return Err(EnrollmentError::Terminal {
                reason: TerminalReason::Unconfirmed,
                message: "The sign-in of this device can't be completed, because a key that \
                          belongs to it is gone, so this device has given it up. It may be in the \
                          account already. Look at the list of devices on another device, remove \
                          this one there, and then sign in here again."
                    .into(),
            });
        }
        let mut pending = match self.pending().await {
            // Its ID and its token can't be read, so the service can't be asked.
            Err(EnrollmentError::Invalid(_)) => return self.give_up_unreadable().await,
            pending => pending?.ok_or_else(|| invalid("no pending enrollment to withdraw"))?,
        };
        self.owner_matches(&pending)?;
        let result = self.request_withdrawal(&mut pending, record_pair).await;
        let reason = match &result {
            Ok(()) => Some(TerminalReason::Cancelled),
            Err(EnrollmentError::Terminal { reason, .. }) => Some(*reason),
            Err(error) if record_pair => terminal_poll_refusal_reason(error),
            Err(_) => None,
        };
        if let Some(reason) = reason {
            self.discard_pending(&pending, record_pair.then_some(reason))
                .await?;
            if record_pair
                && !matches!(
                    reason,
                    TerminalReason::AccountDeleted | TerminalReason::Unconfirmed
                )
            {
                return Ok(());
            }
        }
        result
    }

    async fn give_up_unreadable(&self) -> Result<(), EnrollmentError> {
        let store = self.store.clone();
        let push = self.push.clone();
        self.storage(move || {
            let public = store
                .read_pending()
                .map_err(EnrollmentError::Store)?
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                .and_then(|saved| Some(saved["push_seal_pubkey_hex"].as_str()?.to_owned()))
                .filter(|public| PublicKey::from_hex(public).is_ok());
            remove_pending(store.as_ref(), push.as_deref(), public.as_deref())
        })
        .await?;
        Err(EnrollmentError::Terminal {
            reason: TerminalReason::Unconfirmed,
            message: "The saved request to join couldn't be read, so this device has given it up. \
                      It may still be waiting at the account service or may have been approved. \
                      Look at the list of devices on another device, and refuse or remove this \
                      one there."
                .into(),
        })
    }

    async fn request_withdrawal(
        &self,
        pending: &mut PendingEnrollment,
        record_pair: bool,
    ) -> Result<(), EnrollmentError> {
        let http = self.http(&pending.control_url).map_err(give_up)?;
        self.read_status(
            &http,
            pending,
            "withdrawal status changed enrollment identity",
        )
        .await
        .map_err(give_up)?;
        if pending.enrollment.state == "cancelled" {
            return Err(EnrollmentError::Terminal {
                reason: TerminalReason::AlreadyCancelled,
                message: "enrollment is already cancelled; this computer was not enrolled".into(),
            });
        }
        if let Some(detail) = pending
            .enrollment
            .projection_failure
            .as_ref()
            .filter(|_| record_pair)
        {
            return Err(EnrollmentError::Terminal {
                reason: TerminalReason::Refused,
                message: format!("enrollment refused: {detail}"),
            });
        }
        self.save_pending(pending).await?;
        let result: EnrollmentResult = self
            .possession(&http, pending, "withdraw", "cancel")
            .await
            .map_err(|error| match error {
                EnrollmentError::Refusal {
                    status: 409,
                    ref code,
                    ..
                } if code == "enrollment_already_active" => EnrollmentError::AlreadyActive,
                other => other,
            })?;
        result.enrollment.validate().map_err(invalid)?;
        if result.enrollment.enrollment_id != pending.enrollment.enrollment_id
            || result.enrollment.fingerprint != pending.enrollment.fingerprint
            || result.enrollment.state != "cancelled"
        {
            return Err(invalid(
                "withdrawal did not return this enrollment as cancelled",
            ));
        }
        Ok(())
    }

    /// The enrollment this computer has saved and is waiting on, if any. Makes no
    /// network request.
    pub async fn saved_pending(&self) -> Result<Option<PendingEnrollment>, EnrollmentError> {
        let writer = self.reserve_writer().await;
        self.recover_unlocked(&writer).await?;
        self.pending().await
    }

    /// Drop only the still-staged handoff for an add request that ended locally.
    pub async fn discard_ended_add(&self, request: &str) -> Result<(), EnrollmentError> {
        let _writer = self.reserve_writer().await;
        if let Some(pending) = self.pending().await? {
            if pending.enrollment.enrollment_id == request && pending.add_computer_pin.is_some() {
                self.discard_pending(&pending, Some(TerminalReason::Cancelled))
                    .await?;
            }
        }
        Ok(())
    }

    /// Take custody of an enrollment that another program registered for this
    /// computer's keys, and save it as this computer's own pending enrollment;
    /// [`poll`](Self::poll) then collects it as usual. Device approval uses this when
    /// a sign-in program registers a whole computer (a `pair`) and hands over the half
    /// these keys own.
    ///
    /// Returns `true` when that same enrollment was already saved; the saved copy is
    /// kept. Refuses an enrollment for other keys, a different enrollment already
    /// saved, and a push-seal key this computer has not staged.
    pub async fn adopt(&self, pending: PendingEnrollment) -> Result<bool, EnrollmentError> {
        let writer = self.reserve_writer().await;
        self.recover_unlocked(&writer).await?;
        self.owner_matches(&pending)?;
        if !matches!(pending.enrollment.state.as_str(), "pending" | "active")
            || pending.enrollment_token.is_empty()
        {
            return Err(invalid(
                "handed-over enrollment is not waiting to be collected",
            ));
        }
        if let Some(saved) = self.pending().await? {
            if saved.enrollment.enrollment_id != pending.enrollment.enrollment_id {
                self.check_superseded_enrollment(saved, &pending).await?;
            } else {
                return self.repeat_handoff(saved, &pending).await;
            }
        }
        match (self.push.clone(), pending.push_seal_pubkey_hex.clone()) {
            (Some(push), Some(public)) => {
                let staged = self
                    .storage(move || push.find_staged(&public).map_err(EnrollmentError::Store))
                    .await?;
                if staged.is_none() {
                    return Err(invalid(
                        "handed-over enrollment names a sealing key this computer did not stage",
                    ));
                }
            }
            (Some(_), None) => {
                return Err(invalid("handed-over enrollment has no sealing key"));
            }
            (None, _) => {}
        }
        self.check_pair_handoff(&pending).await?;
        self.save_pending(&pending).await?;
        Ok(false)
    }

    async fn repeat_handoff(
        &self,
        saved: PendingEnrollment,
        pending: &PendingEnrollment,
    ) -> Result<bool, EnrollmentError> {
        // The token may have been refreshed. Keep the saved copy only if the
        // retry describes the same enrollment and staged key.
        if saved.enrollment.roster != pending.enrollment.roster
            || saved.enrollment.account != pending.enrollment.account
            || saved.enrollment.fingerprint != pending.enrollment.fingerprint
            || saved.enrollment.machine != pending.enrollment.machine
            || saved.push_seal_pubkey_hex != pending.push_seal_pubkey_hex
            || saved.add_computer_pin != pending.add_computer_pin
        {
            return Err(invalid(
                "a different enrollment is saved under this enrollment id",
            ));
        }
        self.check_pair_handoff(pending).await?;
        // Finish what a crash after saving may have left.
        if let Some(public) = saved.push_seal_pubkey_hex {
            let store = self.store.clone();
            self.storage(move || {
                store
                    .clear_enrollment_submission(&public)
                    .map_err(EnrollmentError::Store)
            })
            .await?;
        }
        Ok(true)
    }

    async fn check_superseded_enrollment(
        &self,
        mut saved: PendingEnrollment,
        pending: &PendingEnrollment,
    ) -> Result<(), EnrollmentError> {
        let conflict = || invalid("a different pending enrollment already exists");
        if pending.add_computer_pin.is_none()
            || saved.add_computer_pin.is_some()
            || pending.enrollment.state != "active"
            || !pending.enrollment.is_computer_pair()
            || saved.enrollment.state != "pending"
            || saved.enrollment.account != pending.enrollment.account
            || saved.enrollment.fingerprint != pending.enrollment.fingerprint
            || saved.enrollment.roster != pending.enrollment.roster
            || saved.control_url != pending.control_url
        {
            return Err(conflict());
        }
        self.owner_matches(&saved)?;
        // The service cancels a waiting sign-in with the same keys when it
        // approves the add. Don't replace a local record solely on the caller's say-so.
        let http = self.http(&saved.control_url)?;
        match self
            .read_status(&http, &mut saved, "status changed enrollment identity")
            .await
        {
            Ok(_) if saved.enrollment.state == "cancelled" => Ok(()),
            Err(error)
                if matches!(
                    terminal_poll_refusal_reason(&error),
                    Some(TerminalReason::NotFound | TerminalReason::Cancelled)
                ) =>
            {
                Ok(())
            }
            Ok(_) => Err(conflict()),
            Err(error) => Err(error),
        }
    }

    async fn check_pair_handoff(&self, pending: &PendingEnrollment) -> Result<(), EnrollmentError> {
        let expected = &pending.enrollment;
        if !expected.is_computer_pair() {
            return Ok(());
        }
        let http = self.http(&pending.control_url)?;
        let path = format!("v1/device/enrollments/{}", expected.enrollment_id);
        // Check the handed-over bearer without refreshing it or updating any
        // existing pending record. A corrected handoff must remain possible.
        let response: http::Reply<EnrollmentStatus> =
            match http.request(&path, &pending.enrollment_token, None).await {
                Err(EnrollmentError::Refusal {
                    status: 401 | 403 | 404,
                    ..
                }) => {
                    return Err(invalid(
                        "the cloud refused the handed-over enrollment bearer",
                    ));
                }
                other => other?,
            };
        let actual = response.value.enrollment;
        actual.validate().map_err(invalid)?;
        if actual.enrollment_id != expected.enrollment_id
            || actual.account != expected.account
            || actual.roster != expected.roster
            || actual.fingerprint != expected.fingerprint
            || actual.machine != expected.machine
            || actual.device_name != expected.device_name
            || actual.platform != expected.platform
            || !matches!(actual.state.as_str(), "pending" | "active")
        {
            return Err(invalid(
                "status did not confirm the handed-over computer pair",
            ));
        }
        Ok(())
    }

    /// Fence new store work and drain blocking calls already started.
    pub async fn shutdown(&self) {
        self.work.drain().await;
    }

    async fn storage<T: Send + 'static>(
        &self,
        call: impl FnOnce() -> Result<T, EnrollmentError> + Send + 'static,
    ) -> Result<T, EnrollmentError> {
        self.work
            .blocking(call)
            .await
            .map_err(EnrollmentError::Task)?
    }

    async fn pending(&self) -> Result<Option<PendingEnrollment>, EnrollmentError> {
        let store = self.store.clone();
        let push = self.push.clone();
        self.storage(move || {
            let Some(bytes) = store.read_pending().map_err(EnrollmentError::Store)? else {
                return Ok(None);
            };
            let pending = PendingEnrollment::decode(&bytes, push.is_some())?;
            if pending.is_join()
                && store
                    .read_pair_join_result()
                    .map_err(EnrollmentError::Store)?
                    .is_some_and(|result| {
                        result.state == PairJoinState::Ended
                            && result.enrollment_id == pending.enrollment.enrollment_id
                            && result.account == pending.enrollment.account
                    })
            {
                // A crash after recording the ending may have left its token or key behind.
                let public = pending.push_seal_pubkey_hex.as_deref();
                remove_pending(store.as_ref(), push.as_deref(), public)?;
                return Ok(None);
            }
            Ok(Some(pending))
        })
        .await
    }

    async fn save_pending(&self, pending: &PendingEnrollment) -> Result<(), EnrollmentError> {
        let store = self.store.clone();
        let bytes = serde_json::to_vec(pending).map_err(invalid)?;
        let public = pending.push_seal_pubkey_hex.clone();
        self.storage(move || {
            store
                .write_pending(&bytes)
                .map_err(EnrollmentError::Store)?;
            if let Some(public) = public {
                store
                    .clear_enrollment_submission(&public)
                    .map_err(EnrollmentError::Store)?;
            }
            Ok(())
        })
        .await
    }

    async fn discard_pending(
        &self,
        pending: &PendingEnrollment,
        reason: Option<TerminalReason>,
    ) -> Result<(), EnrollmentError> {
        let store = self.store.clone();
        let push = self.push.clone();
        let pending = pending.clone();
        self.storage(move || {
            if reason.is_some() && pending.is_join() {
                store
                    .write_pair_join_result(&PairJoinResult::for_pending(&pending, reason))
                    .map_err(EnrollmentError::Store)?;
            }
            let public = pending.push_seal_pubkey_hex.as_deref();
            remove_pending(store.as_ref(), push.as_deref(), public)
        })
        .await
    }
}

fn remove_pending(
    store: &dyn EnrollmentStore,
    push: Option<&dyn PushSealProvider>,
    public: Option<&str>,
) -> Result<(), EnrollmentError> {
    if let (Some(push), Some(public)) = (push, public) {
        // A partially applied installation still owns its staged key.
        if store
            .read_transition()
            .map_err(EnrollmentError::Store)?
            .is_none()
        {
            push.discard_staged(public)
                .map_err(EnrollmentError::Store)?;
        }
        store
            .clear_enrollment_submission(public)
            .map_err(EnrollmentError::Store)?;
    }
    store.delete_pending().map_err(EnrollmentError::Store)
}

#[cfg(feature = "test-probes")]
#[doc(hidden)]
pub mod test_probes {
    use super::*;

    pub use super::poll_step::Poll;

    pub fn with_clock(
        mut client: EnrollmentClient,
        clock: impl Fn() -> u64 + Send + Sync + 'static,
    ) -> EnrollmentClient {
        client.clock = Arc::new(clock);
        client
    }

    pub async fn poll_once(
        client: &EnrollmentClient,
        pending: &mut PendingEnrollment,
        errors: u32,
    ) -> Result<Poll, EnrollmentError> {
        client.poll_once(pending, errors).await
    }

    pub fn poll_delay(errors: u32, retry: u64, jittered: u64) -> Duration {
        delay(errors, retry, jittered)
    }

    pub async fn enroll(
        base: &str,
        bearer: &str,
        body: &EnrollRequest,
    ) -> Result<(EnrollmentSuccess, u64), EnrollmentError> {
        Http::new(base, true)?
            .enroll(bearer, None, body)
            .await
            .map(|(answer, retry)| (answer.reply, retry))
            .map_err(|failure| failure.error)
    }
}

mod poll_step {
    use super::*;

    pub enum Poll {
        Waiting(EnrollmentOutcome),
        Ready(Box<ActiveEnrollment>),
    }
}

use poll_step::Poll;

impl EnrollmentClient {
    fn owner_matches(&self, pending: &PendingEnrollment) -> Result<(), EnrollmentError> {
        pending.enrollment.validate().map_err(invalid)?;
        let ed = self
            .signer
            .public_key()
            .map(hex::encode)
            .map_err(EnrollmentError::Provider)?;
        // A computer pair's Connected Devices half is this computer's own enrollment
        // too: the account sign-in registers it and hands it over to be collected here.
        if !matches!(pending.enrollment.roster.as_str(), "rendezvous" | "pair")
            || !pending.matches_keys(self.identity.public_key(), Some(&ed))
        {
            return Err(invalid("stored enrollment is not for this computer's keys"));
        }
        Ok(())
    }

    async fn possession<T: DeserializeOwned>(
        &self,
        http: &Http,
        pending: &PendingEnrollment,
        purpose: &str,
        operation: &str,
    ) -> Result<T, EnrollmentError> {
        self.owner_matches(pending)?;
        let path = format!("v1/device/enrollments/{}", pending.enrollment.enrollment_id);
        for attempt in 0..2 {
            let challenge: PossessionChallenge = http
                .request(
                    &format!("{path}/proof/challenge"),
                    &pending.enrollment_token,
                    Some(&json!({"purpose":purpose})),
                )
                .await?
                .value;
            let transcript = challenge
                .build(&pending.enrollment, purpose)
                .map_err(invalid)?;
            let signature = self
                .signer
                .sign(transcript.as_bytes())
                .map_err(EnrollmentError::Provider)?;
            let result = http.request(&format!("{path}/{operation}"), &pending.enrollment_token,
                Some(&json!({"challenge_id":challenge.challenge_id, "ed25519_sig_hex":hex::encode(signature)})),
            ).await;
            match result {
                Err(EnrollmentError::Refusal { ref code, .. })
                    if attempt == 0
                        && matches!(code.as_str(), "challenge_expired" | "challenge_spent") =>
                {
                    continue
                }
                result => return result.map(|reply| reply.value),
            }
        }
        unreachable!()
    }

    async fn refresh(
        &self,
        http: &Http,
        pending: &mut PendingEnrollment,
    ) -> Result<(), EnrollmentError> {
        let refreshed: RefreshedToken =
            self.possession(http, pending, "refresh", "refresh").await?;
        refreshed
            .expires_at_ms
            .parse::<fed_core::rdv::device_approval::Decimal>()
            .map_err(invalid)?;
        if refreshed.enrollment_token.is_empty() {
            return Err(invalid("refresh returned an empty enrollment token"));
        }
        pending.enrollment_token = refreshed.enrollment_token;
        pending.enrollment_token_issued_at_ms = Some((self.clock)());
        self.save_pending(pending).await
    }

    async fn read_status(
        &self,
        http: &Http,
        pending: &mut PendingEnrollment,
        changed: &'static str,
    ) -> Result<u64, EnrollmentError> {
        const REFRESH_AGE_MS: u64 = 6 * 86_400_000;
        let refresh_due = pending
            .enrollment_token_issued_at_ms
            .is_some_and(|issued| (self.clock)().saturating_sub(issued) >= REFRESH_AGE_MS);
        if refresh_due {
            self.refresh(http, pending).await?;
        }
        let path = format!("v1/device/enrollments/{}", pending.enrollment.enrollment_id);
        let reply: http::Reply<EnrollmentStatus> =
            match http.request(&path, &pending.enrollment_token, None).await {
                Err(EnrollmentError::Refusal {
                    status: 401,
                    ref code,
                    ..
                }) if code == "auth_failed" && !refresh_due => {
                    self.refresh(http, pending).await?;
                    http.request(&path, &pending.enrollment_token, None).await?
                }
                other => other?,
            };
        let retry = reply.retry.max(reply.value.retry_after_s);
        let view = reply.value.enrollment;
        if view.account != pending.enrollment.account
            || view.enrollment_id != pending.enrollment.enrollment_id
            || view.fingerprint != pending.enrollment.fingerprint
            || view.predecessor != pending.enrollment.predecessor
        {
            return Err(invalid(changed));
        }
        pending.enrollment = view;
        self.owner_matches(pending)?;
        Ok(retry)
    }

    async fn poll_once(
        &self,
        pending: &mut PendingEnrollment,
        mut errors: u32,
    ) -> Result<Poll, EnrollmentError> {
        self.owner_matches(pending)?;
        let http = self.http(&pending.control_url)?;
        match self.poll_status(&http, pending).await {
            Ok(step) => Ok(step),
            Err(error) => match retry_delay(&error, &mut errors) {
                Some(next) => pending_card(pending, next.as_secs(), errors).map(Poll::Waiting),
                None => {
                    if let Some(reason) = terminal_poll_refusal_reason(&error) {
                        self.discard_pending(pending, Some(reason)).await?;
                        return Err(EnrollmentError::Terminal {
                            reason,
                            message: error.to_string(),
                        });
                    }
                    Err(error)
                }
            },
        }
    }

    async fn poll_status(
        &self,
        http: &Http,
        pending: &mut PendingEnrollment,
    ) -> Result<Poll, EnrollmentError> {
        let retry = self
            .read_status(http, pending, "status changed enrollment identity")
            .await?;
        // An ended enrollment discards its staged sealing key with the record;
        // nothing can install it any more.
        if pending.enrollment.state == "cancelled" {
            self.discard_pending(pending, Some(TerminalReason::Cancelled))
                .await?;
            return Err(EnrollmentError::Terminal {
                reason: TerminalReason::Cancelled,
                message: "enrollment cancelled; this computer was not enrolled".into(),
            });
        }
        if let Some(detail) = &pending.enrollment.projection_failure {
            self.discard_pending(pending, Some(TerminalReason::Refused))
                .await?;
            return Err(EnrollmentError::Terminal {
                reason: TerminalReason::Refused,
                message: format!("enrollment refused: {detail}"),
            });
        }
        // A computer pair's view reports access ready only once both halves are
        // in, the account machine half included, which another program collects.
        // So this half collects as soon as it is active; the service answers 503
        // `activation_pending` until it is installed, which retries as waiting.
        let ready = pending.enrollment.access_ready || pending.enrollment.roster == "pair";
        if pending.enrollment.state == "active" && ready {
            let collected = if self.signing_keys.is_some() {
                self.possession(http, pending, "collect", "collect").await?
            } else {
                CertifiedEnrollment {
                    reply: self.possession(http, pending, "collect", "collect").await?,
                    certificate: None,
                }
            };
            let account = &pending.enrollment.account;
            let EnrollmentSuccess::Active(active) = self.proven(collected, account).await? else {
                return Err(invalid(
                    "collect returned pending instead of an active credential",
                ));
            };
            if active.enrollment_id != pending.enrollment.enrollment_id
                || active.device_token.is_empty()
            {
                return Err(invalid(
                    "collect returned another enrollment or an empty device token",
                ));
            }
            if let Some(pin) = &pending.add_computer_pin {
                if *pin != active.account_signing_key {
                    self.discard_pending(pending, Some(TerminalReason::Refused))
                        .await?;
                    return Err(EnrollmentError::AccountKeyMismatch {
                        current: pin.key_id.clone(),
                        presented: active.account_signing_key.key_id,
                    });
                }
            }
            return Ok(Poll::Ready(Box::new(active)));
        }
        self.save_pending(pending).await?;
        pending_card(pending, delay(0, retry, jitter()).as_secs(), 0).map(Poll::Waiting)
    }
}

fn pending_card(
    pending: &PendingEnrollment,
    retry: u64,
    errors: u32,
) -> Result<EnrollmentOutcome, EnrollmentError> {
    let code = pending.enrollment.validate().map_err(invalid)?;
    Ok(EnrollmentOutcome::Pending {
        enrollment: Box::new(pending.enrollment.clone()),
        code,
        retry_after_s: retry.max(1),
        poll_errors: errors,
    })
}

fn jitter() -> u64 {
    rand::random_range(48..=72)
}

/// The wait before the next poll. `retry` is what the service asked for, or 0. A person often
/// approves within a minute and then watches the new device, so while the service answers, its
/// own short wait counts, and a lost connection is tried again soon.
fn delay(errors: u32, retry: u64, jittered: u64) -> Duration {
    let own = match (errors, retry) {
        (0, 0) => jittered,
        (0, _) => 0,
        _ => (10u64 << (errors - 1).min(5)).min(300),
    };
    Duration::from_secs(own.max(retry))
}

fn retry_delay(error: &EnrollmentError, errors: &mut u32) -> Option<Duration> {
    match error {
        EnrollmentError::Refusal {
            status: 429 | 503,
            retry,
            ..
        } => Some(delay(*errors, *retry, jitter())),
        EnrollmentError::Refusal { code, .. } if code == "device_pending" => {
            Some(delay(0, 0, jitter()))
        }
        EnrollmentError::Transport(_)
        | EnrollmentError::Refusal {
            status: 500..=599, ..
        } => {
            *errors = errors.saturating_add(1);
            Some(delay(*errors, 0, jitter()))
        }
        EnrollmentError::Refusal {
            status: 409, code, ..
        } if matches!(code.as_str(), "challenge_expired" | "challenge_spent") => {
            *errors = errors.saturating_add(1);
            Some(delay(*errors, 0, jitter()))
        }
        _ => None,
    }
}

fn terminal_poll_refusal_reason(error: &EnrollmentError) -> Option<TerminalReason> {
    if let EnrollmentError::Terminal {
        reason: TerminalReason::AccountDeleted,
        ..
    } = error
    {
        return Some(TerminalReason::AccountDeleted);
    }
    let EnrollmentError::Refusal { status, code, .. } = error else {
        return None;
    };
    match (*status, code.as_str()) {
        (403, "account_not_active") => Some(TerminalReason::AccountNotActive),
        (404, "enrollment_not_found") => Some(TerminalReason::NotFound),
        (409, "enrollment_cancelled") => Some(TerminalReason::Cancelled),
        _ => None,
    }
}

/// A withdrawal has to know how the request stands. An error that can pass until the next try, or
/// that has a meaning of its own, is kept. Any other one would come back at every try, and the
/// request would block this device for good, so the person's wish to end it counts.
fn give_up(error: EnrollmentError) -> EnrollmentError {
    let comes_back = match &error {
        EnrollmentError::Invalid(_) => true,
        EnrollmentError::Refusal { status, code, .. } => {
            (400..500).contains(status)
                && *status != 429
                && !matches!(code.as_str(), "challenge_expired" | "challenge_spent")
                && terminal_poll_refusal_reason(&error).is_none()
        }
        _ => false,
    };
    if !comes_back {
        return error;
    }
    EnrollmentError::Terminal {
        reason: TerminalReason::Unconfirmed,
        message: "This device has given up its request to join. How the request stands at the \
                  account service couldn't be read, so it may still be waiting there or may have \
                  been approved. Look at the list of devices on another device, and refuse or \
                  remove this one there."
            .into(),
    }
}

fn validate_key(required: bool, public: Option<&str>, record: &str) -> Result<(), EnrollmentError> {
    match (required, public) {
        (true, None) => Err(invalid(format!("{record} has no sealing key"))),
        (false, Some(_)) => Err(invalid(format!("{record} requires a push-seal provider"))),
        _ => Ok(()),
    }
}

use std::sync::Arc;

use fed_core::{
    identity::PublicKey,
    rdv::{
        approval_wire::ActiveEnrollment, verify_payload_signature, AccountSigningKeyPin,
        EnrollmentResponse,
    },
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    renewal::{decode_token_claims, TokenDefect},
    CredentialStore,
};

use super::{
    invalid, validate_key, EnrollmentClient, EnrollmentError, EnrollmentOutcome, EnrollmentStore,
    PairJoinResult, PairJoinState, PendingEnrollment, PushSealProvider, TerminalReason,
    UnprovenReason, WriterReservation,
};

#[derive(Deserialize)]
struct Credential {
    device_token: String,
    account_signing_key: AccountSigningKeyPin,
}

#[derive(Deserialize)]
struct AccountClaims {
    account_id: String,
}

#[derive(Deserialize)]
struct ActiveClaims {
    account_id: String,
    x25519_pubkey_hex: String,
}

pub(super) struct RecoveredInstall {
    pub(super) key_id: String,
    pub(super) collected_pending: bool,
}

/// Read only the account claim for enrollment pinning. Legacy credentials
/// need not contain the claims required for a control session or renewal.
/// Decoding does not authenticate the bearer.
pub fn enrollment_account(token: &str) -> Result<String, TokenDefect> {
    decode_token_claims::<AccountClaims>(token).map(|claims| claims.account_id)
}

fn check_pin(store: &dyn CredentialStore, credential: &Credential) -> Result<(), EnrollmentError> {
    let account = enrollment_account(&credential.device_token)
        .map_err(|error| invalid(format!("enrollment token account: {error}")))?;
    if let Some((pinned_account, current)) = store.account_pin().map_err(EnrollmentError::Store)? {
        if pinned_account == account && current != credential.account_signing_key {
            return Err(EnrollmentError::AccountKeyMismatch {
                current: current.key_id,
                presented: credential.account_signing_key.key_id.clone(),
            });
        }
    }
    Ok(())
}

impl EnrollmentClient {
    /// Complete an interrupted transition before starting or resuming a local
    /// enrollment. A computer's journal must name an available staged key.
    pub async fn recover(&self) -> Result<(), EnrollmentError> {
        self.recover_key_id().await.map(drop)
    }

    /// Complete an interrupted install and return its account signing key ID.
    pub async fn recover_key_id(&self) -> Result<Option<String>, EnrollmentError> {
        let writer = self.reserve_writer().await;
        Ok(self
            .recover_unlocked(&writer)
            .await?
            .map(|recovered| recovered.key_id))
    }

    /// End an interrupted install that can never be completed, together with the request it
    /// belongs to. Returns whether there was one. The caller holds the writer lock.
    pub(super) async fn give_up_lost_install(&self) -> Result<bool, EnrollmentError> {
        let store = self.store.clone();
        let Some(push) = self.push.clone() else {
            return Ok(false);
        };
        self.storage(move || give_up_lost_install(store.as_ref(), push.as_ref()))
            .await
    }

    pub(super) async fn recover_unlocked(
        &self,
        writer: &WriterReservation,
    ) -> Result<Option<RecoveredInstall>, EnrollmentError> {
        let store = self.store.clone();
        let credentials = self.credentials.clone();
        let push = self.push.clone();
        let writer = Arc::clone(writer);
        self.storage(move || {
            let _writer = writer;
            recover(store.as_ref(), credentials.as_ref(), push.as_deref())
        })
        .await
    }

    /// Verify and install an active response already obtained from rendezvous.
    /// For a push-capable device, `public` must name the staged key bound in
    /// that enrollment's proof. The registry signature is checked before any
    /// durable write; the stored pin, if applicable, must match the reply.
    ///
    /// `EnrollmentResponse` can't carry the certificate of the account key, so a
    /// client with [`Self::with_signing_keys`] refuses every response here.
    pub async fn install(
        &self,
        response: EnrollmentResponse,
        public: Option<String>,
    ) -> Result<(), EnrollmentError> {
        if self.signing_keys.is_some() {
            return Err(EnrollmentError::AccountKeyUnproven(UnprovenReason::Missing));
        }
        let writer = self.reserve_writer().await;
        self.install_unlocked(&writer, response, public, None).await
    }

    pub(super) async fn install_active(
        &self,
        writer: &WriterReservation,
        active: ActiveEnrollment,
        requested_account: &str,
        public: Option<String>,
        pending: Option<PendingInstall>,
    ) -> Result<EnrollmentOutcome, EnrollmentError> {
        let claims = decode_token_claims::<ActiveClaims>(&active.device_token)
            .map_err(|error| invalid(format!("active enrollment token: {error}")))?;
        // Bind the reply to the request before looking up the account's pinned signing key.
        if claims.account_id != requested_account
            || claims.x25519_pubkey_hex != self.identity.public_key().to_hex()
        {
            return Err(EnrollmentError::ActiveCredentialMismatch);
        }
        let response = active.into_credential_response();
        let key_id = response.account_signing_key.key_id.clone();
        self.install_unlocked(writer, response, public, pending)
            .await?;
        Ok(EnrollmentOutcome::Active { key_id })
    }

    async fn install_unlocked(
        &self,
        writer: &WriterReservation,
        response: EnrollmentResponse,
        public: Option<String>,
        pending: Option<PendingInstall>,
    ) -> Result<(), EnrollmentError> {
        let store = self.store.clone();
        let credentials = self.credentials.clone();
        let push = self.push.clone();
        // The blocking worker can outlive its caller. Keep the writer
        // reservation until the worker has deleted the transition journal,
        // the saved record of this in-progress install that lets a crash
        // resume it; deleting that record is the install's last step.
        let writer = Arc::clone(writer);
        self.storage(move || {
            let _writer = writer;
            install(store, credentials, push, response, public, pending)
        })
        .await
    }
}

/// The request that an install finishes, and what is remembered of it.
pub(super) struct PendingInstall {
    id: String,
    pair_result: Option<PairJoinResult>,
}

impl PendingInstall {
    pub(super) fn of(pending: &PendingEnrollment) -> Self {
        Self {
            id: pending.enrollment.enrollment_id.clone(),
            pair_result: pending
                .is_join()
                .then(|| PairJoinResult::for_pending(pending, None)),
        }
    }

    /// A join that never waited, so there is no saved request for it.
    pub(super) fn of_join(active: &ActiveEnrollment, account: &str) -> Self {
        Self {
            id: active.enrollment_id.clone(),
            pair_result: Some(PairJoinResult {
                enrollment_id: active.enrollment_id.clone(),
                account: account.to_owned(),
                state: PairJoinState::Active,
                reason: None,
            }),
        }
    }
}

fn install(
    store: Arc<dyn EnrollmentStore>,
    credentials: Arc<dyn CredentialStore>,
    push: Option<Arc<dyn PushSealProvider>>,
    enrollment: EnrollmentResponse,
    public: Option<String>,
    pending_install: Option<PendingInstall>,
) -> Result<(), EnrollmentError> {
    let credential = Credential {
        device_token: enrollment.device_token,
        account_signing_key: enrollment.account_signing_key,
    };
    check_pin(credentials.as_ref(), &credential)?;
    // HTTP snapshots have no account field; the pinned reply key authenticates them.
    let snapshot = enrollment.registry_snapshot;
    verify_payload_signature(
        &credential.account_signing_key,
        &snapshot.key_id,
        &snapshot.payload,
        &snapshot.sig_hex,
    )
    .map_err(|error| invalid(format!("enrollment registry snapshot: {error}")))?;
    validate_key(push.is_some(), public.as_deref(), "enrollment transition")?;
    let mut transition = json!({"credential": {
        "device_token": credential.device_token,
        "account_signing_key": credential.account_signing_key,
        "device_joined": [], "acked_device_fingerprints": [], "tombstones": [],
    }});
    if let Some(pending) = pending_install {
        transition["pending_enrollment_id"] = json!(pending.id);
        if let Some(result) = pending.pair_result {
            transition["pair_join_result"] = json!(result);
        }
    }
    if let (Some(push), Some(public)) = (&push, public) {
        let previous = push
            .active()
            .map_err(EnrollmentError::Store)?
            .map(|key| key.to_hex());
        transition["push_seal_pubkey_hex"] = public.into();
        transition["previous_push_seal_pubkey_hex"] = json!(previous);
    }
    let bytes = serde_json::to_vec(&transition).map_err(invalid)?;
    store
        .write_transition(&bytes)
        .map_err(EnrollmentError::Store)?;
    recover(store.as_ref(), credentials.as_ref(), push.as_deref()).map(drop)
}

/// Only the answer that the key is gone counts. If the key store can't be reached, its error is
/// returned and nothing is deleted.
fn give_up_lost_install(
    store: &dyn EnrollmentStore,
    push: &dyn PushSealProvider,
) -> Result<bool, EnrollmentError> {
    let Some(raw) = store.read_transition().map_err(EnrollmentError::Store)? else {
        return Ok(false);
    };
    let transition: Value = serde_json::from_slice(&raw).unwrap_or_default();
    let Some(public) = transition["push_seal_pubkey_hex"]
        .as_str()
        .filter(|public| PublicKey::from_hex(public).is_ok())
    else {
        return Ok(false);
    };
    if push
        .find_staged(public)
        .map_err(EnrollmentError::Store)?
        .is_some()
    {
        return Ok(false);
    }
    let pending = store
        .read_pending()
        .map_err(EnrollmentError::Store)?
        .and_then(|raw| PendingEnrollment::decode(&raw, true).ok())
        .filter(|pending| {
            transition["pending_enrollment_id"].as_str()
                == Some(pending.enrollment.enrollment_id.as_str())
        });
    // The journal goes last, so that a crash before that leaves something to give up again.
    if let Some(pending) = pending {
        if pending.is_join() {
            let result = PairJoinResult::for_pending(&pending, Some(TerminalReason::Unconfirmed));
            store
                .write_pair_join_result(&result)
                .map_err(EnrollmentError::Store)?;
        }
        store.delete_pending().map_err(EnrollmentError::Store)?;
    }
    store
        .clear_enrollment_submission(public)
        .map_err(EnrollmentError::Store)?;
    store.delete_transition().map_err(EnrollmentError::Store)?;
    Ok(true)
}

fn recover(
    store: &dyn EnrollmentStore,
    credentials: &dyn CredentialStore,
    push: Option<&dyn PushSealProvider>,
) -> Result<Option<RecoveredInstall>, EnrollmentError> {
    let Some(raw) = store.read_transition().map_err(EnrollmentError::Store)? else {
        return Ok(None);
    };
    let transition: Value = serde_json::from_slice(&raw)
        .map_err(|error| invalid(format!("parse enrollment transition: {error}")))?;
    let public = transition
        .get("push_seal_pubkey_hex")
        .map(|key| {
            key.as_str()
                .ok_or_else(|| invalid("enrollment transition has no sealing key"))
        })
        .transpose()?;
    validate_key(push.is_some(), public, "enrollment transition")?;
    let sealing = push.zip(public);
    if let Some((push, public)) = sealing {
        PublicKey::from_hex(public)
            .map_err(|error| invalid(format!("enrollment transition key: {error}")))?;
        let staged = push
            .find_staged(public)
            .map_err(EnrollmentError::Store)?
            .ok_or(EnrollmentError::SealingKeyLost)?;
        if staged.to_hex() != public {
            return Err(invalid(
                "staged enrollment key does not match confirmed key",
            ));
        }
    }
    let credential: Credential = serde_json::from_value(transition["credential"].clone())
        .map_err(|error| invalid(format!("enrollment transition credential: {error}")))?;
    let pending_install = transition
        .get("pending_enrollment_id")
        .map(|id| {
            let id = id.as_str().ok_or_else(|| {
                invalid("enrollment transition has an invalid pending enrollment ID")
            })?;
            let claims = decode_token_claims::<ActiveClaims>(&credential.device_token)
                .map_err(|error| invalid(format!("enrollment transition token: {error}")))?;
            Ok((id, claims))
        })
        .transpose()?;
    let collected_pending = pending_install.is_some();
    let pending = if let Some((id, claims)) = &pending_install {
        if let Some(raw) = store.read_pending().map_err(EnrollmentError::Store)? {
            // A saved request that can't be read may be another one. It stays saved, and it
            // must not keep a sign-in that was already collected from being installed.
            PendingEnrollment::decode(&raw, push.is_some())
                .ok()
                .filter(|pending| {
                    pending.enrollment.enrollment_id == *id
                        && pending.enrollment.account == claims.account_id
                        && pending.enrollment.device_id == claims.x25519_pubkey_hex
                        && pending.push_seal_pubkey_hex.as_deref() == public
                })
        } else {
            None
        }
    } else {
        None
    };
    let pair_result: Option<PairJoinResult> = transition
        .get("pair_join_result")
        .map(|value| serde_json::from_value(value.clone()).map_err(invalid))
        .transpose()?;
    if let Some(result) = &pair_result {
        if result.state != PairJoinState::Active
            || !pending_install.as_ref().is_some_and(|(id, claims)| {
                result.enrollment_id == *id && result.account == claims.account_id
            })
        {
            return Err(invalid(
                "enrollment transition names a different pair result",
            ));
        }
    }
    let pair_result = pair_result.or_else(|| {
        pending
            .as_ref()
            .filter(|pending| pending.is_join())
            .map(|pending| PairJoinResult::for_pending(pending, None))
    });
    let key_id = credential.account_signing_key.key_id.clone();
    check_pin(credentials, &credential)?;
    if let Some((push, public)) = sealing {
        store
            .clear_enrollment_submission(public)
            .map_err(EnrollmentError::Store)?;
        push.demote_active().map_err(EnrollmentError::Store)?;
    }
    credentials
        .publish_sign_in(credential.device_token, credential.account_signing_key)
        .map_err(EnrollmentError::Store)?;
    // A crash after sign-in still leaves the previous key staged. Keep the
    // journal until activation and prune have both durably finished.
    if let Some((push, public)) = sealing {
        push.activate(public).map_err(EnrollmentError::Store)?;
        let uncertain = store
            .uncertain_enrollment_keys()
            .map_err(EnrollmentError::Store)?;
        push.prune(
            public,
            transition["previous_push_seal_pubkey_hex"].as_str(),
            &uncertain,
        )
        .map_err(EnrollmentError::Store)?;
    }
    // Keep an ambiguous pending record even if it uses the same device keys.
    if let Some(result) = pair_result {
        store
            .write_pair_join_result(&result)
            .map_err(EnrollmentError::Store)?;
    }
    if pending.is_some() {
        store.delete_pending().map_err(EnrollmentError::Store)?;
    }
    store.delete_transition().map_err(EnrollmentError::Store)?;
    Ok(Some(RecoveredInstall {
        key_id,
        collected_pending,
    }))
}

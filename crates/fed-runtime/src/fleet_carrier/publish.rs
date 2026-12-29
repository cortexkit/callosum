use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    sync::Arc,
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{self as records, fingerprint, Context, Record, Signer};
use serde_json::{json, Value};
use tokio::time::Instant;

use super::{
    inventory::{judge_removal, named_computer, RemovalCheck},
    protocol::{decode_any, decode_held, held_by_guards, Meta, PERMISSIONS},
    status::verify_slot,
    Bucket, BucketWriteError, FleetBucket, FleetCarrier, FleetLease, FleetSignature, FleetSigner,
    Guard, SignError, CALL_TIMEOUT,
};
use crate::{
    blocking::run_blocking,
    store::{FleetPublication, FleetRemoval},
    subc::{ConsumerDispatchShared, LocalManagementCall, VAULT_MODULE_ID},
};

const HOURLY: Duration = Duration::from_secs(3600);
const BACKSTOP: Duration = Duration::from_secs(30);

/// The vault's refusal while this computer is removed from its account.
const COMPUTER_REMOVED: &str = "computer_removed";

#[async_trait::async_trait]
impl FleetSigner for ConsumerDispatchShared {
    async fn sign(&self, canonical_record: &[u8]) -> Result<FleetSignature, SignError> {
        sign_via_vault(self, canonical_record).await
    }
}

pub(super) async fn sign_via_vault(
    vault: &dyn LocalManagementCall,
    canonical_record: &[u8],
) -> Result<FleetSignature, SignError> {
    let body = json!({"method":"fleet.record_sign", "params":{
        "record_b64url":URL_SAFE_NO_PAD.encode(canonical_record)
    }});
    let reply = vault
        .call_management_with_error(VAULT_MODULE_ID, body.to_string().into_bytes(), CALL_TIMEOUT)
        .await
        .map_err(|error| match error.code {
            Some(code) if !transient_sign_code(&code) => SignError::Refused(code),
            _ => SignError::Transient(error.message),
        })?;
    decode_sign_reply(&reply)
}

/// Codes that mean the vault could not sign right now (restarting, not yet
/// serving the operation, or the route dropped), so the answer is retried soon.
/// Every other code is the vault's decision and is retried hourly.
fn transient_sign_code(code: &str) -> bool {
    matches!(
        code,
        "machine_id_unavailable"
            | "unknown_method"
            | "unknown_operation"
            | "module_reloading"
            | "module_unavailable"
            | "target_unavailable"
            | "unknown_module"
            | "not_ready"
            | "busy"
            | "deadline"
            // The vault saves that it reported a result when it has our reply, and
            // signs only what it has saved. Our request can be faster than that.
            | "result_not_reported"
    ) || code.starts_with("route_")
}

/// Codes that no later try can change, because they are about the deny itself.
/// Every other refusal can go away. A vault that doesn't know denies yet calls
/// each of them `record_invalid`, for example, and signs them after its update.
pub(super) fn ends_deny(code: &str) -> bool {
    matches!(code, "deny_not_requested" | "deny_not_addressed")
}

/// The vault asked for a revoke and doesn't know it any more. That is so after it was
/// put back from a backup, and also once it has seen the signed revoke on a hub.
const REVOKE_UNKNOWN: &str = "revoke_not_requested";

fn decode_sign_reply(reply: &[u8]) -> Result<FleetSignature, SignError> {
    let reply: Value =
        serde_json::from_slice(reply).map_err(|error| SignError::Transient(error.to_string()))?;
    let result = &reply["result"];
    if let Some(error) = result.get("error").or_else(|| reply.get("error")) {
        return Err(match error["code"].as_str() {
            Some(code) if !transient_sign_code(code) && error["class"] != "transient" => {
                SignError::Refused(code.to_owned())
            }
            code => SignError::Transient(code.unwrap_or("uncoded vault signing error").to_owned()),
        });
    }
    let signer = serde_json::from_value(result["signer"].clone())
        .map_err(|_| SignError::Transient("invalid fleet signature signer".into()))?;
    let signature = result["signature_b64url"]
        .as_str()
        .and_then(|signature| URL_SAFE_NO_PAD.decode(signature).ok())
        .filter(|signature| signature.len() == 64)
        .ok_or_else(|| SignError::Transient("invalid fleet signature bytes".into()))?;
    Ok(FleetSignature { signer, signature })
}

#[derive(Debug)]
pub(super) enum PublishError {
    Retry(String),
    Sign(SignError),
    /// The vault refuses with this code, and no later try can change that.
    NeverSigned(String),
    DifferentBytes,
}

impl From<BucketWriteError> for PublishError {
    fn from(error: BucketWriteError) -> Self {
        match error {
            BucketWriteError::DifferentBytes => Self::DifferentBytes,
            error => Self::Retry(error.to_string()),
        }
    }
}

impl PublishError {
    /// `outside` says whether this computer stands outside the shared
    /// permissions, because it was removed from its account.
    fn retry_after(
        &self,
        backoff: Duration,
        kind: &str,
        outside: bool,
        warned: &mut BTreeSet<String>,
    ) -> Duration {
        match self {
            // The vault learns from us that the computer is back, and our
            // request can reach it sooner than that.
            Self::Sign(SignError::Refused(reason)) if reason == COMPUTER_REMOVED && !outside => {
                tracing::debug!(target: "runtime", "the vault hasn't heard yet that this computer is back; asking it again soon");
                backoff
            }
            Self::Sign(SignError::Refused(reason)) => {
                if !(kind == "revoke" && reason == REVOKE_UNKNOWN) && warned.insert(reason.clone())
                {
                    tracing::warn!(target: "runtime", %reason, "vault refused fleet record signing; retaining outbox entry");
                }
                HOURLY
            }
            Self::NeverSigned(_) | Self::DifferentBytes => HOURLY,
            Self::Retry(error) | Self::Sign(SignError::Transient(error)) => {
                tracing::debug!(target: "runtime", %error, "fleet publication awaits retry");
                backoff
            }
        }
    }
}

impl FleetCarrier {
    pub(super) async fn drive_outbox(self: &Arc<Self>) {
        if self.signer.is_none() || self.bucket.is_none() {
            return;
        }
        let mut queued = self.queued.subscribe();
        let mut recut = self.cut_requested.subscribe();
        let mut warned = BTreeSet::new();
        loop {
            queued.borrow_and_update();
            recut.borrow_and_update();
            if let Some(lease) = self.active() {
                tokio::select! {
                    biased;
                    () = lease.cancelled.cancelled() => {},
                    () = self.publish_outbox(&lease, &mut queued, &mut recut, &mut warned) => {},
                }
            } else {
                let _ = recut.changed().await;
            }
        }
    }

    async fn publish_outbox(
        self: &Arc<Self>,
        lease: &FleetLease,
        queued: &mut tokio::sync::watch::Receiver<u64>,
        recut: &mut tokio::sync::watch::Receiver<u64>,
        warned: &mut BTreeSet<String>,
    ) {
        let mut retries = BTreeMap::new();
        let mut records = self.queued_records.subscribe();
        let mut standing = self.store.management_signals.subscribe_shared_permissions();
        let mut standing_seen = *standing.borrow();
        let bucket = self.bucket.as_ref().expect("outbox requires a bucket");
        let signer = self.signer.as_ref().expect("outbox requires a signer");
        loop {
            queued.borrow_and_update();
            records.borrow_and_update();
            recut.borrow_and_update();
            let standing_now = *standing.borrow_and_update();
            let carrier = self.clone();
            let fleet = lease.id.clone();
            let read = run_blocking("read fleet outbox", move || {
                let rows = carrier.store.fleet_publications(&fleet)?;
                Ok::<_, cortexkit_store::StoreError>((
                    rows,
                    carrier.store.outside_shared_permissions()?,
                ))
            })
            .await;
            let mut next = Instant::now() + BACKSTOP;
            let error = match &read {
                Ok(Ok(_)) => None,
                Ok(Err(error)) => Some(error.to_string()),
                Err(error) => Some(error.to_string()),
            };
            if let Some(error) = error.filter(|_| self.outbox_unread.is_due()) {
                tracing::warn!(target: "runtime", %error, "could not read which permission changes have to go to the person's other computers; trying again");
            }
            if let Ok(Ok((rows, outside))) = read {
                // The vault refused these while this computer was removed from
                // its account. Now it's back, so nothing waits for its hour.
                if standing_now != standing_seen && !outside {
                    retries.clear();
                }
                standing_seen = standing_now;
                let mut live_retries = BTreeMap::new();
                for row in rows {
                    // Answers can take a while. A revoke or deny queued
                    // meanwhile goes before the rest of them.
                    if row.kind == "answer" && records.has_changed().unwrap_or(false) {
                        live_retries.append(&mut retries);
                        next = Instant::now();
                        break;
                    }
                    let key = (
                        row.kind.clone(),
                        row.id.clone(),
                        row.digest.clone(),
                        fingerprint(&row.value),
                    );
                    let (at, backoff) = retries
                        .remove(&key)
                        .unwrap_or((Instant::now(), Duration::from_secs(1)));
                    if at > Instant::now() {
                        next = next.min(at);
                        live_retries.insert(key, (at, backoff));
                    } else if let Err(error) = self
                        .publish_one(lease, bucket.as_ref(), signer.as_ref(), &row)
                        .await
                    {
                        if self.end_never_signed(lease, &row, &error).await {
                            continue;
                        }
                        if matches!(error, PublishError::DifferentBytes) {
                            tracing::error!(target: "runtime", record_id = %row.id, "fleet record key already holds different bytes; retaining outbox entry");
                        }
                        let at =
                            Instant::now() + error.retry_after(backoff, &row.kind, outside, warned);
                        next = next.min(at);
                        live_retries.insert(key, (at, (backoff * 2).min(Duration::from_secs(60))));
                    }
                }
                retries = live_retries;
            }
            tokio::select! {
                _ = queued.changed() => {},
                _ = recut.changed() => {},
                _ = standing.changed() => {},
                () = tokio::time::sleep_until(next) => {},
            }
        }
    }

    /// Stop trying to publish a revoke or deny that the vault will never sign. Returns
    /// whether that is noted; if not, the record is tried again.
    pub(super) async fn end_never_signed(
        self: &Arc<Self>,
        lease: &FleetLease,
        row: &FleetPublication,
        error: &PublishError,
    ) -> bool {
        let PublishError::NeverSigned(code) = error else {
            return false;
        };
        let key = Record::decode(&row.value).map(|record| records::bucket_key(&record));
        let Ok(Ok(key)) = key else {
            return false;
        };
        let carrier = self.clone();
        let (lease, pending, reason) = (lease.clone(), row.clone(), code.clone());
        let ended = run_blocking("end refused fleet record", move || {
            carrier.while_current(&lease, || {
                carrier
                    .store
                    .fleet_removal_refused(&lease.id, &pending, &key, &reason)
            })
        })
        .await;
        let ended = matches!(ended, Ok(Some(Ok(true))));
        if ended {
            if row.kind == "deny" {
                tracing::warn!(target: "runtime", record_id = %row.id, issuer = %row.issuer, reason = %code, "the vault never signs this shared denial, so no other computer gets it");
            } else {
                tracing::warn!(target: "runtime", record_id = %row.id, issuer = %row.issuer, reason = %code, "the vault doesn't know this removal of a shared permission any more and never signs it, so no other computer gets it");
            }
            self.signal();
        }
        ended
    }

    /// Whether the hub holds the pending record and payload signed by this computer.
    async fn is_published(
        self: &Arc<Self>,
        lease: &FleetLease,
        pending: &FleetPublication,
        record: &Record,
        container: &[u8],
    ) -> Result<bool, PublishError> {
        let carrier = self.clone();
        let Some(machine) = named_computer(&self.machine, record).map(str::to_owned) else {
            return Ok(false);
        };
        let (fleet, canonical, payload) = (
            lease.id.clone(),
            pending.value.clone(),
            pending.payload.clone(),
        );
        let container = container.to_vec();
        run_blocking("check a published fleet record", move || {
            let book = carrier.book()?;
            let keys = book.current_records();
            let context = Context {
                expected_kinds: PERMISSIONS,
                fleet_id: &fleet,
                // Verification checks signatures from the perspective of a recipient.
                machine_id: &machine,
                now_ms: fed_core::time::now_ms(),
                keys: &keys,
                first_apply: false,
            };
            let Ok(verified) = records::verify(&container, &context) else {
                return Ok::<_, String>(false);
            };
            let is_ours = matches!(&verified.signer,
                Signer::Computer { box_id } if *box_id == carrier.machine);
            let record = verified.record.canonical_bytes();
            Ok(is_ours
                && record.is_ok_and(|record| record == canonical)
                && verified.payload == payload)
        })
        .await
        .map_err(|error| PublishError::Retry(error.to_string()))?
        .map_err(PublishError::Retry)
    }

    pub(super) async fn publish_one(
        self: &Arc<Self>,
        lease: &FleetLease,
        bucket: &dyn FleetBucket,
        signer: &dyn FleetSigner,
        pending: &FleetPublication,
    ) -> Result<(), PublishError> {
        let attempt = async {
            let record = Record::decode(&pending.value)
                .map_err(|error| PublishError::Retry(error.to_string()))?;
            let (revision, bytes, key) = match (record, pending.kind.as_str()) {
                (Record::Result(answer), "answer") => {
                    let (revision, canonical) = self
                        .publish_answer(lease, bucket, signer, pending, answer)
                        .await?;
                    (Some(revision), canonical, String::new())
                }
                (record @ Record::Revoke(_), "revoke") | (record @ Record::Deny(_), "deny") => {
                    let key = records::bucket_key(&record)
                        .map_err(|error| PublishError::Retry(error.to_string()))?;
                    // A successful slot read distinguishes an absent key from a missing bucket.
                    let slot = bucket
                        .get(&lease.id, Bucket::Records, &key)
                        .await
                        .map_err(PublishError::Retry)?
                        .and_then(|entry| entry.bytes);
                    let is_published = match &slot {
                        Some(bytes) => self.is_published(lease, pending, &record, bytes).await?,
                        None => false,
                    };
                    let bytes = match slot {
                        Some(bytes) if is_published => bytes,
                        slot => {
                            let bytes = self
                                .publish_removal(lease, bucket, signer, pending, &record, &key)
                                .await
                                .map_err(|error| never_signed(error, pending, slot.is_none()))?;
                            if !self.is_published(lease, pending, &record, &bytes).await? {
                                return Err(PublishError::Retry(
                                    "could not verify the published fleet removal".into(),
                                ));
                            }
                            bytes
                        }
                    };
                    (None, bytes, key)
                }
                _ => {
                    return Err(PublishError::Retry(
                        "unexpected record in fleet outbox".into(),
                    ))
                }
            };
            let carrier = self.clone();
            let lease = lease.clone();
            let pending = pending.clone();
            run_blocking("acknowledge fleet publication", move || {
                let saved = carrier.while_current(&lease, || {
                    if lease.cancelled.is_cancelled() {
                        return Ok(false);
                    }
                    if let Some(revision) = revision {
                        carrier
                            .store
                            .fleet_answer_published(&lease.id, &pending, revision, &bytes)
                            .map(|()| true)
                    } else {
                        carrier.store.fleet_record_published(
                            &lease.id,
                            &pending,
                            &key,
                            &fingerprint(&bytes),
                            &bytes,
                        )
                    }
                });
                if let Some(saved) = saved {
                    if saved.map_err(|error| PublishError::Retry(error.to_string()))? {
                        carrier.signal();
                        // A new watch snapshot or deletion can trigger a pass before the copy is saved.
                        if revision.is_none() && carrier.hub_lacks(&key) == Some(true) {
                            carrier.republish.notify_one();
                        }
                    }
                }
                Ok(())
            })
            .await
            .map_err(|error| PublishError::Retry(error.to_string()))?
        };
        tokio::select! {
            biased;
            () = lease.cancelled.cancelled() => Err(PublishError::Retry("fleet changed".into())),
            () = async {
                match &self.hub {
                    Some(hub) => hub.unavailable(&lease.id).await,
                    None => std::future::pending().await,
                }
            } => Err(PublishError::Retry("hub connection changed".into())),
            result = attempt => result,
        }
    }

    /// Have a revoke or deny signed and put it on the hub. Returns its container.
    async fn publish_removal(
        &self,
        lease: &FleetLease,
        bucket: &dyn FleetBucket,
        signer: &dyn FleetSigner,
        pending: &FleetPublication,
        record: &Record,
        key: &str,
    ) -> Result<Vec<u8>, PublishError> {
        let signed = self.sign_for(signer, &pending.value).await?;
        let bytes = records::encode_container(
            record,
            &signed.signer,
            &signed.signature,
            pending.payload.as_deref(),
        )
        .map_err(|error| PublishError::Retry(error.to_string()))?;
        bucket
            .create_or_same(&lease.id, Bucket::Records, key, bytes.clone())
            .await?;
        if !read_back(bucket, &lease.id, Bucket::Records, key, &bytes).await? {
            return Err(PublishError::Retry(
                "record changed before hub read-back".into(),
            ));
        }
        Ok(bytes)
    }

    async fn publish_answer(
        self: &Arc<Self>,
        lease: &FleetLease,
        bucket: &dyn FleetBucket,
        signer: &dyn FleetSigner,
        pending: &FleetPublication,
        mut answer: records::result::ResultRecord,
    ) -> Result<(u64, Vec<u8>), PublishError> {
        let key = records::result_key(&pending.id, &self.machine)
            .map_err(|error| PublishError::Retry(error.to_string()))?;
        for _ in 0..4 {
            let slot = bucket
                .get(&lease.id, Bucket::Results, &key)
                .await
                .map_err(PublishError::Retry)?;
            let previous = if let Some(bytes) = slot.as_ref().and_then(|entry| entry.bytes.clone())
            {
                let carrier = self.clone();
                let fleet = lease.id.clone();
                let key = key.clone();
                run_blocking("verify fleet result revision", move || {
                    let keys = carrier.book()?;
                    let Some(Record::Result(claim)) = decode_any(&bytes) else {
                        return Ok::<_, String>(0);
                    };
                    let digest = &claim.record_digest;
                    let previous = verify_slot(&key, &bytes, &keys, &fleet, &claim.guard, digest);
                    Ok(previous.map_or(0, |answer| answer.revision))
                })
                .await
                .map_err(|error| PublishError::Retry(error.to_string()))?
                .map_err(PublishError::Retry)?
            } else {
                0
            };
            answer.revision = pending
                .floor
                .max(previous)
                .checked_add(1)
                .ok_or_else(|| PublishError::Retry("fleet result revision exhausted".into()))?;
            let canonical = Record::Result(answer.clone())
                .canonical_bytes()
                .map_err(|error| PublishError::Retry(error.to_string()))?;
            let signed = self.sign_for(signer, &canonical).await?;
            let signature: [u8; 64] = signed.signature.try_into().map_err(|_| {
                PublishError::Sign(SignError::Transient("invalid fleet signature size".into()))
            })?;
            let bytes = answer
                .sign_with(|_| Ok::<_, Infallible>(signature))
                .map_err(|error| PublishError::Retry(error.to_string()))?;
            let write = if let Some(slot) = slot.filter(|slot| slot.bytes.is_some()) {
                bucket
                    .update(
                        &lease.id,
                        Bucket::Results,
                        &key,
                        bytes.clone(),
                        slot.revision,
                    )
                    .await
            } else {
                bucket
                    .create(&lease.id, Bucket::Results, &key, bytes.clone())
                    .await
            };
            match write {
                Err(BucketWriteError::Race) => continue,
                result => result?,
            }
            if read_back(bucket, &lease.id, Bucket::Results, &key, &bytes).await? {
                return Ok((answer.revision, canonical));
            }
        }
        Err(PublishError::Retry(
            "fleet result slot did not settle".into(),
        ))
    }

    async fn sign_for(
        &self,
        signer: &dyn FleetSigner,
        canonical: &[u8],
    ) -> Result<FleetSignature, PublishError> {
        let signed = tokio::time::timeout(CALL_TIMEOUT, signer.sign(canonical))
            .await
            .unwrap_or_else(|_| {
                Err(SignError::Transient(
                    "vault signing deadline elapsed".into(),
                ))
            })
            .map_err(PublishError::Sign)?;
        if !matches!(&signed.signer, Signer::Computer { box_id } if box_id == &self.machine) {
            return Err(PublishError::Sign(SignError::Refused(
                "unexpected_signer".into(),
            )));
        }
        Ok(signed)
    }

    /// Put back records the hub lacks and this computer or a guard here still
    /// has: hourly, when a key is deleted, and after every new cut or guard
    /// change.
    pub(super) async fn drive_republish(self: &Arc<Self>) {
        let Some(bucket) = &self.bucket else { return };
        if self.signer.is_none() {
            return;
        }
        let mut guards = self.guards.clone();
        loop {
            let registrations = guards.borrow_and_update().clone();
            let outcome = if let Some(lease) = self.active() {
                let guards = registrations
                    .values()
                    .map(|guard| self.republish_held(&lease, bucket.as_ref(), guard));
                let pass = async {
                    let kept = self.put_back_removals(&lease, bucket.as_ref()).await;
                    let held = futures_util::future::join_all(guards).await;
                    kept?;
                    held.into_iter().try_for_each(|pass| pass.map(drop))
                };
                tokio::select! {
                    biased;
                    () = lease.cancelled.cancelled() => continue,
                    outcome = pass => outcome,
                }
            } else {
                Ok(())
            };
            let delay = match outcome {
                Ok(()) => HOURLY,
                Err(error) => {
                    tracing::debug!(target: "runtime", %error, "republishing held fleet records awaits retry");
                    BACKSTOP
                }
            };
            tokio::select! {
                () = self.republish.notified() => {},
                _ = guards.changed() => {},
                () = tokio::time::sleep(delay) => {},
            }
        }
    }

    /// Whether the hub lacks a key, or `None` while no watch can tell.
    pub(super) fn hub_lacks(&self, key: &str) -> Option<bool> {
        let keys = self.hub_keys.lock().unwrap_or_else(|p| p.into_inner());
        keys.as_ref().map(|held| !held.keys.contains(key))
    }

    /// Put back the revokes, denies and lifts that this computer has seen on any
    /// hub of its group and that this one lacks. The guards here hold only those
    /// that name this computer. Returns whether the hub certainly has all of them.
    pub(super) async fn put_back_removals(
        self: &Arc<Self>,
        lease: &FleetLease,
        bucket: &dyn FleetBucket,
    ) -> Result<bool, String> {
        #[cfg(test)]
        {
            let mut held_back = self.removals_held_back.subscribe();
            while *held_back.borrow_and_update() {
                let _ = held_back.changed().await;
            }
        }
        let cut = self.followed_cut();
        let mut expected = BTreeSet::new();
        let (store, fleet) = (self.store.clone(), lease.id.clone());
        let kept = run_blocking("read kept removals", move || store.fleet_removals(&fleet))
            .await
            .map_err(|error| error.to_string())?
            .map_err(|error| error.to_string())?;
        for (key, hash, verified) in kept {
            match self.hub_lacks(&key) {
                Some(true) => {}
                Some(false) => {
                    expected.insert(key);
                    continue;
                }
                // The next cut asks again.
                None => return Ok(false),
            }
            let (carrier, lease_, key_) = (self.clone(), lease.clone(), key.clone());
            let container = run_blocking(
                "read a kept removal",
                move || -> Result<Option<Vec<u8>>, String> {
                    let container = carrier
                        .store
                        .fleet_removal_container(&lease_.id, &key_, &hash)
                        .map_err(|error| error.to_string())?;
                    let Some(bytes) = container else {
                        return Ok(None);
                    };
                    if verified {
                        return Ok(Some(bytes));
                    }
                    // A new key can verify the removal or expose a forgery, even
                    // if the hub lost the container before the key arrived.
                    let Some((check, record)) = judge_removal(
                        &lease_,
                        &carrier.book()?,
                        fed_core::time::now_ms(),
                        &carrier.machine,
                        &key_,
                        &bytes,
                    ) else {
                        return Ok(None);
                    };
                    let keep = |rows, rejected| {
                        carrier
                            .while_current(&lease_, || {
                                carrier
                                    .store
                                    .fleet_keep_removals(&lease_.id, rows, rejected)
                            })
                            .ok_or("fleet changed")?
                            .map_err(|error| error.to_string())
                    };
                    match check {
                        RemovalCheck::Held => Ok(Some(bytes)),
                        RemovalCheck::Rejected => {
                            keep(&[], &[(key_.as_str(), hash.as_str())])?;
                            Ok(None)
                        }
                        RemovalCheck::Verified => {
                            let canonical = record
                                .canonical_bytes()
                                .map_err(|error| error.to_string())?;
                            keep(
                                &[FleetRemoval {
                                    key: &key_,
                                    hash: &hash,
                                    record_digest: Some(&fingerprint(&canonical)),
                                    container: &bytes,
                                    is_checked: true,
                                }],
                                &[],
                            )?;
                            Ok(Some(bytes))
                        }
                    }
                },
            )
            .await
            .map_err(|error| error.to_string())??;
            let Some(container) = container else { continue };
            match bucket
                .create_or_same(&lease.id, Bucket::Records, &key, container)
                .await
            {
                Ok(()) | Err(BucketWriteError::DifferentBytes) => {}
                Err(error) => return Err(error.to_string()),
            }
            expected.insert(key);
        }
        if let Some(cut) = cut {
            self.expect_removals(cut, expected);
        }
        Ok(true)
    }

    /// Put back what this guard holds and the hub lacks. Returns whether the
    /// guard named everything and the hub certainly has all of it.
    pub(super) async fn republish_held(
        &self,
        lease: &FleetLease,
        bucket: &dyn FleetBucket,
        guard: &Guard,
    ) -> Result<bool, String> {
        if !guard.kinds.iter().any(|kind| held_by_guards(*kind)) {
            return Ok(true);
        }
        // The next cut asks again.
        if !guard.ready || self.hub_lacks("").is_none() {
            return Ok(false);
        }
        let mut complete = true;
        let mut cursors = BTreeSet::new();
        let mut params = json!({});
        loop {
            let reply = match self.caller.call(guard, "fleet.records_held", params).await {
                Ok(reply) => reply,
                Err(error) => {
                    tracing::debug!(target: "runtime", guard = %guard.module, %error, "could not read held fleet records");
                    return Ok(false);
                }
            };
            for entry in reply["containers_b64url"].as_array().into_iter().flatten() {
                let Some((bytes, record)) = decode_held(entry) else {
                    continue;
                };
                let Some(meta) = Meta::from_record(&record) else {
                    continue;
                };
                if !held_by_guards(record.kind())
                    || meta.fleet != lease.id
                    || meta.issuer != guard.module
                    || !guard.kinds.contains(&record.kind())
                {
                    continue;
                }
                let Ok(key) = records::bucket_key(&record) else {
                    continue;
                };
                match self.hub_lacks(&key) {
                    Some(true) => {}
                    Some(false) => continue,
                    None => return Ok(false),
                }
                match bucket
                    .create_or_same(&lease.id, Bucket::Records, &key, bytes)
                    .await
                {
                    Ok(()) | Err(BucketWriteError::DifferentBytes) => {}
                    Err(BucketWriteError::Race) => complete = false,
                    Err(error) => return Err(error.to_string()),
                }
            }
            let Some(cursor) = reply["next_cursor"].as_str() else {
                return Ok(complete);
            };
            if !cursors.insert(cursor.to_owned()) {
                return Ok(false);
            }
            params = json!({"cursor":cursor});
        }
    }
}

/// Mark the refusals that no later try can change. A revoke that the vault doesn't know
/// any more is lost only if the hub has nothing under its key either.
fn never_signed(error: PublishError, pending: &FleetPublication, hub_lacks: bool) -> PublishError {
    match error {
        PublishError::Sign(SignError::Refused(code))
            if (pending.kind == "deny" && ends_deny(&code))
                || (pending.kind == "revoke" && code == REVOKE_UNKNOWN && hub_lacks) =>
        {
            PublishError::NeverSigned(code)
        }
        error => error,
    }
}

async fn read_back(
    bucket: &dyn FleetBucket,
    fleet: &str,
    kind: Bucket,
    key: &str,
    bytes: &[u8],
) -> Result<bool, PublishError> {
    let entry = bucket
        .get(fleet, kind, key)
        .await
        .map_err(PublishError::Retry)?;
    Ok(entry.and_then(|entry| entry.bytes).as_deref() == Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rdv_control::test_log::CapturedLog;
    use crate::subc::LocalManagementCallError;

    struct VaultRefusal(Option<&'static str>);

    #[async_trait::async_trait]
    impl LocalManagementCall for VaultRefusal {
        async fn call_management(
            &self,
            _: &str,
            _: Vec<u8>,
            _: Duration,
        ) -> Result<Vec<u8>, String> {
            Err("vault did not sign".into())
        }

        async fn call_management_with_error(
            &self,
            module_id: &str,
            body: Vec<u8>,
            deadline: Duration,
        ) -> Result<Vec<u8>, LocalManagementCallError> {
            assert_eq!(module_id, VAULT_MODULE_ID);
            assert_eq!(deadline, CALL_TIMEOUT);
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["method"], "fleet.record_sign");
            assert_eq!(body["params"]["record_b64url"], "cmVjb3Jk");
            Err(LocalManagementCallError {
                code: self.0.map(str::to_owned),
                message: "vault did not sign".into(),
                detail: None,
            })
        }
    }

    #[tokio::test]
    async fn fleet_carrier_typed_vault_refusals_retry_hourly_and_warn_only_for_unexpected_reasons()
    {
        let Err(revoke) =
            sign_via_vault(&VaultRefusal(Some("revoke_not_requested")), b"record").await
        else {
            panic!("expected a revoke refusal");
        };
        let Err(answer) = sign_via_vault(&VaultRefusal(Some("answer_mismatch")), b"record").await
        else {
            panic!("expected an answer refusal");
        };

        let logs = CapturedLog::up_to(tracing::Level::WARN);
        logs.during(|| {
            let mut warned = BTreeSet::new();
            let short = Duration::from_secs(8);
            assert_eq!(
                PublishError::Sign(revoke).retry_after(short, "revoke", false, &mut warned),
                HOURLY
            );
            assert!(warned.is_empty());
            let answer = PublishError::Sign(answer);
            for _ in 0..2 {
                assert_eq!(
                    answer.retry_after(short, "answer", false, &mut warned),
                    HOURLY
                );
            }
            assert_eq!(warned, BTreeSet::from(["answer_mismatch".into()]));
        });
        let log = logs.text();
        assert_eq!(log.matches("WARN runtime:").count(), 1, "{log}");
        assert!(log.contains("reason=answer_mismatch"), "{log}");
        assert!(!log.contains("revoke_not_requested"), "{log}");
    }

    #[tokio::test]
    async fn fleet_carrier_typed_vault_availability_failures_use_backoff() {
        for code in [
            Some("machine_id_unavailable"),
            Some("unknown_method"),
            Some("unknown_operation"),
            Some("module_reloading"),
            Some("module_unavailable"),
            Some("route_busy"),
            Some("deadline"),
            None,
        ] {
            assert!(
                matches!(
                    sign_via_vault(&VaultRefusal(code), b"record").await,
                    Err(SignError::Transient(_))
                ),
                "{code:?}"
            );
        }
    }

    #[test]
    fn fleet_carrier_sign_refusals_choose_backoff_or_hourly_retry() {
        let mut warned = BTreeSet::new();
        let short = Duration::from_secs(8);
        for (code, class, expected) in [
            ("machine_id_unavailable", "policy", short),
            ("unknown_method", "validation", short),
            ("unknown_operation", "validation", short),
            ("busy", "transient", short),
            ("result_not_reported", "permanent", short),
            ("wrong_fleet", "policy", HOURLY),
            ("wrong_fleet", "policy", HOURLY),
        ] {
            let reply = json!({"result":{"error":{"code":code,"class":class}}});
            let Err(error) = decode_sign_reply(&serde_json::to_vec(&reply).unwrap()) else {
                panic!("expected a refusal")
            };
            assert_eq!(
                PublishError::Sign(error).retry_after(short, "answer", false, &mut warned),
                expected,
                "{code}"
            );
        }
        assert_eq!(warned, BTreeSet::from(["wrong_fleet".into()]));
        let waiting = PublishError::Sign(SignError::Refused("revoke_not_requested".into()));
        assert_eq!(
            waiting.retry_after(short, "revoke", false, &mut warned),
            HOURLY
        );
        assert_eq!(warned, BTreeSet::from(["wrong_fleet".into()]));
    }
}

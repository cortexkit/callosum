use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    sync::Arc,
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{
    self as records, fingerprint, result::ResultContext, Kind, Record, Signer,
};
use serde_json::{json, Value};
use tokio::time::Instant;

use super::{
    protocol::{decode_any, decode_record, Meta},
    status::verify_slot,
    Bucket, BucketEntry, BucketWriteError, FleetBucket, FleetCarrier, FleetLease, FleetSignature,
    FleetSigner, Guards, SignError, CALL_TIMEOUT,
};
use crate::{
    blocking::run_blocking,
    store::FleetPublication,
    subc::{ConsumerDispatchShared, LocalManagementCall, VAULT_MODULE_ID},
};

const HOURLY: Duration = Duration::from_secs(3600);
const BACKSTOP: Duration = Duration::from_secs(30);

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

/// Codes that mean the vault could not answer right now (restarting, not yet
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
    ) || code.starts_with("route_")
}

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
    fn retry_after(
        &self,
        backoff: Duration,
        kind: &str,
        warned: &mut BTreeSet<String>,
    ) -> Duration {
        match self {
            Self::Sign(SignError::Refused(reason)) => {
                if !(kind == "revoke" && reason == "revoke_not_requested")
                    && warned.insert(reason.clone())
                {
                    tracing::warn!(target: "runtime", %reason, "vault refused fleet record signing; retaining outbox entry");
                }
                HOURLY
            }
            Self::DifferentBytes => HOURLY,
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
        let mut changed = self.changed.subscribe();
        let mut recut = self.cut_requested.subscribe();
        let mut warned = BTreeSet::new();
        loop {
            changed.borrow_and_update();
            recut.borrow_and_update();
            if let Some(lease) = self.active() {
                tokio::select! {
                    biased;
                    () = lease.cancelled.cancelled() => {},
                    () = self.publish_outbox(&lease, &mut changed, &mut recut, &mut warned) => {},
                }
            } else {
                let _ = recut.changed().await;
            }
        }
    }

    async fn publish_outbox(
        self: &Arc<Self>,
        lease: &FleetLease,
        changed: &mut tokio::sync::watch::Receiver<u64>,
        recut: &mut tokio::sync::watch::Receiver<u64>,
        warned: &mut BTreeSet<String>,
    ) {
        let mut retries = BTreeMap::new();
        let bucket = self.bucket.as_ref().expect("outbox requires a bucket");
        let signer = self.signer.as_ref().expect("outbox requires a signer");
        loop {
            changed.borrow_and_update();
            recut.borrow_and_update();
            let carrier = self.clone();
            let fleet = lease.id.clone();
            let rows = run_blocking("read fleet outbox", move || {
                carrier.store.fleet_publications(&fleet)
            })
            .await;
            let mut next = Instant::now() + BACKSTOP;
            if let Ok(Ok(rows)) = rows {
                let mut live_retries = BTreeMap::new();
                for row in rows {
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
                        if matches!(error, PublishError::DifferentBytes) {
                            tracing::error!(target: "runtime", record_id = %row.id, "fleet revoke key already holds different bytes; retaining outbox entry");
                        }
                        let at = Instant::now() + error.retry_after(backoff, &row.kind, warned);
                        next = next.min(at);
                        live_retries.insert(key, (at, (backoff * 2).min(Duration::from_secs(60))));
                    }
                }
                retries = live_retries;
            }
            tokio::select! {
                _ = changed.changed() => {},
                _ = recut.changed() => {},
                () = tokio::time::sleep_until(next) => {},
            }
        }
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
            let (revision, bytes, key) = match record {
                Record::Result(answer) if pending.kind == "answer" => {
                    let (revision, canonical) = self
                        .publish_answer(lease, bucket, signer, pending, answer)
                        .await?;
                    (Some(revision), canonical, String::new())
                }
                record @ Record::Revoke(_) if pending.kind == "revoke" => {
                    let key = records::bucket_key(&record)
                        .map_err(|error| PublishError::Retry(error.to_string()))?;
                    // A successful slot read distinguishes an absent key from a missing bucket.
                    bucket
                        .get(&lease.id, Bucket::Records, &key)
                        .await
                        .map_err(PublishError::Retry)?;
                    let signed = self.sign_for(signer, &pending.value).await?;
                    let bytes =
                        records::encode_container(&record, &signed.signer, &signed.signature, None)
                            .map_err(|error| PublishError::Retry(error.to_string()))?;
                    bucket
                        .create_or_same(&lease.id, Bucket::Records, &key, bytes.clone())
                        .await?;
                    if !read_back(bucket, &lease.id, Bucket::Records, &key, &bytes).await? {
                        return Err(PublishError::Retry(
                            "revoke changed before hub read-back".into(),
                        ));
                    }
                    (None, bytes, key)
                }
                _ => {
                    return Err(PublishError::Retry(
                        "unexpected record in fleet outbox".into(),
                    ))
                }
            };
            let carrier = self.clone();
            let generation = lease.generation;
            let fleet = lease.id.clone();
            let pending = pending.clone();
            run_blocking("acknowledge fleet publication", move || {
                let fence = carrier.fence.lock().unwrap_or_else(|p| p.into_inner());
                if !fence.active.as_ref().is_some_and(|active| {
                    active.generation == generation && !active.cancelled.is_cancelled()
                }) {
                    return Ok(());
                }
                let result = if let Some(revision) = revision {
                    carrier
                        .store
                        .fleet_answer_published(&fleet, &pending, revision, &bytes)
                } else {
                    carrier.store.fleet_revoke_published(
                        &fleet,
                        &pending,
                        &key,
                        &fingerprint(&bytes),
                    )
                };
                result.map_err(|error| PublishError::Retry(error.to_string()))?;
                carrier.signal();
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
                let id = pending.id.clone();
                let key = key.clone();
                run_blocking("verify fleet result revision", move || {
                    let keys = carrier.book()?;
                    let Some(Record::Result(claim)) = decode_any(&bytes) else {
                        return Ok::<_, String>(0);
                    };
                    let context = ResultContext {
                        fleet_id: &fleet,
                        machine_id: &carrier.machine,
                        expected_guard: &claim.guard,
                        record_id: &id,
                        record_digest: &claim.record_digest,
                        now_ms: fed_core::time::now_ms(),
                        keys: &keys,
                    };
                    Ok(verify_slot(&key, &bytes, &context).map_or(0, |answer| answer.revision))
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

    pub(super) async fn drive_republish(self: &Arc<Self>) {
        let Some(bucket) = &self.bucket else { return };
        if self.signer.is_none() {
            return;
        }
        let mut requested = self.cut_requested.subscribe();
        let mut guards = self.guards.clone();
        loop {
            requested.borrow_and_update();
            let registrations = guards.borrow_and_update().clone();
            let outcome = if let Some(lease) = self.active() {
                let work = self.republish_held(&lease, bucket.as_ref(), &registrations, None);
                tokio::select! {
                    biased;
                    () = lease.cancelled.cancelled() => continue,
                    _ = requested.changed() => continue,
                    _ = guards.changed() => continue,
                    result = work => result,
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
                _ = requested.changed() => {},
                _ = guards.changed() => {},
                () = tokio::time::sleep(delay) => {},
            }
        }
    }

    pub(super) async fn republish_deleted(
        &self,
        lease: &FleetLease,
        guards: &Guards,
        entry: &BucketEntry,
    ) -> Result<(), String> {
        if entry.bytes.is_none()
            && (entry.key.starts_with("grant.") || entry.key.starts_with("revoke."))
        {
            let bucket = self.bucket.as_ref().ok_or("hub unavailable")?;
            self.republish_held(lease, bucket.as_ref(), guards, Some(&entry.key))
                .await?;
        }
        Ok(())
    }

    async fn republish_held(
        &self,
        lease: &FleetLease,
        bucket: &dyn FleetBucket,
        guards: &Guards,
        only: Option<&str>,
    ) -> Result<(), String> {
        // Avoid repeatedly querying the local guards while their bucket is unavailable.
        bucket
            .get(&lease.id, Bucket::Records, only.unwrap_or("revoke"))
            .await?;
        for guard in guards.values().filter(|guard| {
            guard.ready
                && guard
                    .kinds
                    .iter()
                    .any(|kind| matches!(kind, Kind::Grant | Kind::Revoke))
        }) {
            let mut cursors = BTreeSet::new();
            let mut params = json!({});
            loop {
                if lease.cancelled.is_cancelled() {
                    return Err("fleet changed".into());
                }
                let reply = match self.caller.call(guard, "fleet.records_held", params).await {
                    Ok(reply) => reply,
                    Err(error) => {
                        tracing::debug!(target: "runtime", guard = %guard.module, %error, "could not read held fleet records");
                        break;
                    }
                };
                for entry in reply["containers_b64url"].as_array().into_iter().flatten() {
                    let Some(encoded) = entry.as_str().filter(|value| value.len() <= 139_720)
                    else {
                        continue;
                    };
                    let Ok(bytes) = URL_SAFE_NO_PAD.decode(encoded) else {
                        continue;
                    };
                    let Some(record) = decode_record(&bytes) else {
                        continue;
                    };
                    let Some(meta) = Meta::from_record(&record) else {
                        continue;
                    };
                    if !matches!(record.kind(), Kind::Grant | Kind::Revoke)
                        || meta.fleet != lease.id
                        || meta.issuer != guard.module
                        || !guard.kinds.contains(&record.kind())
                    {
                        continue;
                    }
                    let Ok(key) = records::bucket_key(&record) else {
                        continue;
                    };
                    if only.is_some_and(|only| only != key) {
                        continue;
                    }
                    if bucket
                        .get(&lease.id, Bucket::Records, &key)
                        .await?
                        .and_then(|entry| entry.bytes)
                        .is_none()
                    {
                        match bucket
                            .create_or_same(&lease.id, Bucket::Records, &key, bytes)
                            .await
                        {
                            Ok(())
                            | Err(BucketWriteError::Race | BucketWriteError::DifferentBytes) => {}
                            Err(error) => return Err(error.to_string()),
                        }
                    }
                }
                let Some(cursor) = reply["next_cursor"].as_str() else {
                    break;
                };
                if !cursors.insert(cursor.to_owned()) {
                    break;
                }
                params = json!({"cursor":cursor});
            }
        }
        Ok(())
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

        #[derive(Clone, Default)]
        struct Logs(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Logs {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let logs = Logs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let mut warned = BTreeSet::new();
            let short = Duration::from_secs(8);
            assert_eq!(
                PublishError::Sign(revoke).retry_after(short, "revoke", &mut warned),
                HOURLY
            );
            assert!(warned.is_empty());
            let answer = PublishError::Sign(answer);
            for _ in 0..2 {
                assert_eq!(answer.retry_after(short, "answer", &mut warned), HOURLY);
            }
            assert_eq!(warned, BTreeSet::from(["answer_mismatch".into()]));
        });
        let bytes = logs.0.lock().unwrap();
        let log = std::str::from_utf8(&bytes).unwrap();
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
            ("wrong_fleet", "policy", HOURLY),
            ("wrong_fleet", "policy", HOURLY),
        ] {
            let reply = json!({"result":{"error":{"code":code,"class":class}}});
            let Err(error) = decode_sign_reply(&serde_json::to_vec(&reply).unwrap()) else {
                panic!("expected a refusal")
            };
            assert_eq!(
                PublishError::Sign(error).retry_after(short, "answer", &mut warned),
                expected,
                "{code}"
            );
        }
        assert_eq!(warned, BTreeSet::from(["wrong_fleet".into()]));
        let waiting = PublishError::Sign(SignError::Refused("revoke_not_requested".into()));
        assert_eq!(waiting.retry_after(short, "revoke", &mut warned), HOURLY);
        assert_eq!(warned, BTreeSet::from(["wrong_fleet".into()]));
    }
}

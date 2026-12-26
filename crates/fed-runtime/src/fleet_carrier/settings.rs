use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{result::ResultRecord, result::State, Record};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use subc_client_rs::config::{ConfigFleetDeliverError, FleetDeliverRequest, FleetDeliverResponse};
use subc_protocol::fleet_settings::{
    FleetDeliverDevice, FleetDeliverRecord, FleetDeliverResult, FleetDeviceKeyForm,
    FleetRecordState, FLEET_DELIVER_MAX_RECORDS, FLEET_DELIVER_OP,
};
use tokio::time::Instant;

use super::{keybook::FleetKeyBook, Bucket, FleetCarrier, FleetLease, CALL_TIMEOUT};
use crate::{blocking::run_blocking, store::FleetReportWrite};

pub(super) const GUARD: &str = "subc";
const BUSY_BACKOFF: Duration = Duration::from_secs(5);
/// The first wait after a reply that never came or can't be read. It doubles
/// up to the regular redelivery time.
const UNKNOWN_BACKOFF: Duration = Duration::from_secs(5);

#[async_trait::async_trait]
pub(super) trait SettingsDaemon: Send + Sync {
    fn daemon_ops(&self) -> &[String];

    async fn deliver(
        &self,
        request: FleetDeliverRequest,
    ) -> Result<FleetDeliverResponse, ConfigFleetDeliverError>;
}

#[async_trait::async_trait]
impl SettingsDaemon for subc_client_rs::ModuleHandle {
    fn daemon_ops(&self) -> &[String] {
        subc_client_rs::ModuleHandle::daemon_ops(self)
    }

    async fn deliver(
        &self,
        request: FleetDeliverRequest,
    ) -> Result<FleetDeliverResponse, ConfigFleetDeliverError> {
        self.config_fleet_deliver(request).await
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum DeliveryError {
    NotAdvertised,
    Busy,
    Refused,
    /// The connection to the daemon ended. Its successor starts a new cut.
    ConnectionLost,
    /// No reply in time, or one that can't be read. The daemon may have
    /// applied the settings.
    UnknownOutcome(String),
    Local(String),
}

pub(super) struct SettingDelivery {
    pub id: String,
    pub digest: String,
    pub hash: String,
    pub record: Vec<u8>,
    pub wire: FleetDeliverRecord,
}

pub(super) fn detach_verified(
    container: &[u8],
    payload: &[u8],
) -> Result<FleetDeliverRecord, String> {
    // Keep the signed record and signature verbatim while removing the inline
    // copy of the value. The daemon caps the container separately from its payload.
    #[derive(Deserialize, Serialize)]
    struct Detached<'a> {
        #[serde(borrow)]
        record: &'a RawValue,
        #[serde(borrow)]
        signer: &'a RawValue,
        #[serde(borrow)]
        signature: &'a RawValue,
    }
    let detached: Detached<'_> =
        serde_json::from_slice(container).map_err(|error| error.to_string())?;
    let bytes = serde_json::to_vec(&detached).map_err(|error| error.to_string())?;
    Ok(FleetDeliverRecord {
        container_b64url: URL_SAFE_NO_PAD.encode(bytes),
        payload_b64url: URL_SAFE_NO_PAD.encode(payload),
    })
}

#[derive(Default)]
pub(super) struct SettingsSweep {
    pub heads: BTreeMap<String, SettingDelivery>,
    pub devices: Vec<FleetDeliverDevice>,
}

impl SettingsSweep {
    pub fn load_devices(&mut self, book: &FleetKeyBook) -> Result<(), String> {
        self.devices = book
            .devices
            .iter()
            .map(|(fingerprint, key)| {
                let form = match key.public_key.len() {
                    65 => FleetDeviceKeyForm::P256,
                    294 => FleetDeviceKeyForm::Rsa,
                    _ => return Err("unrecognized fleet device key form".into()),
                };
                Ok(FleetDeliverDevice {
                    fingerprint: fingerprint.clone(),
                    form,
                    key_b64url: URL_SAFE_NO_PAD.encode(&key.public_key),
                    registered_at_ms: key.registered_at_ms,
                    removed_after_ms: key.removed_after,
                })
            })
            .collect::<Result<_, String>>()?;
        Ok(())
    }
}

pub(super) struct SettingsAttempt {
    heads: Vec<String>,
    devices: Vec<FleetDeliverDevice>,
    retry: RetrySettings,
    /// How long to wait if this attempt's outcome stays unknown.
    unknown_backoff: Duration,
}

enum RetrySettings {
    /// Only a new cut delivers again.
    Cut,
    /// A changed setting or device key delivers again, and so does the time.
    ChangeOr(Option<Instant>),
}

struct SettingAnswer {
    record: Vec<u8>,
    answer: ResultRecord,
    canonical: Vec<u8>,
}

impl SettingsAttempt {
    pub fn new(sweep: &SettingsSweep) -> Self {
        Self {
            heads: sweep
                .heads
                .values()
                .map(|delivery| delivery.hash.clone())
                .collect(),
            devices: sweep.devices.clone(),
            retry: RetrySettings::Cut,
            unknown_backoff: UNKNOWN_BACKOFF,
        }
    }

    /// Begin the attempt after `last`, waiting longer if its outcome was
    /// unknown too.
    pub fn after(last: Option<&Self>, sweep: &SettingsSweep) -> Self {
        Self {
            unknown_backoff: last.map_or(UNKNOWN_BACKOFF, |last| last.unknown_backoff),
            ..Self::new(sweep)
        }
    }

    fn unchanged(&self, sweep: &SettingsSweep) -> bool {
        self.devices == sweep.devices
            && self
                .heads
                .iter()
                .map(String::as_str)
                .eq(sweep.heads.values().map(|d| d.hash.as_str()))
    }

    pub fn finished(&mut self, result: &Result<(), DeliveryError>, backstop: Duration) {
        let unknown_backoff = std::mem::replace(&mut self.unknown_backoff, UNKNOWN_BACKOFF);
        let wait = match result {
            Ok(()) => (!self.heads.is_empty()).then_some(backstop),
            Err(DeliveryError::Busy) => Some(BUSY_BACKOFF),
            Err(DeliveryError::Refused) => None,
            Err(DeliveryError::Local(_)) => Some(backstop),
            Err(DeliveryError::UnknownOutcome(_)) => {
                self.unknown_backoff = (unknown_backoff * 2).min(backstop);
                Some(unknown_backoff)
            }
            Err(DeliveryError::NotAdvertised | DeliveryError::ConnectionLost) => {
                self.retry = RetrySettings::Cut;
                return;
            }
        };
        self.retry = RetrySettings::ChangeOr(wait.map(|wait| Instant::now() + wait));
    }

    pub fn due(&self, sweep: &SettingsSweep) -> bool {
        match self.retry {
            RetrySettings::Cut => false,
            RetrySettings::ChangeOr(at) => {
                !self.unchanged(sweep) || at.is_some_and(|at| Instant::now() >= at)
            }
        }
    }

    pub fn deadline(&self) -> Option<Instant> {
        match self.retry {
            RetrySettings::ChangeOr(at) => at,
            RetrySettings::Cut => None,
        }
    }
}

impl FleetCarrier {
    pub(super) fn settings_available(&self) -> bool {
        self.settings_daemon
            .as_ref()
            .is_some_and(|daemon| advertised(daemon.as_ref()))
    }

    pub(super) async fn deliver_settings(
        self: &Arc<Self>,
        lease: &FleetLease,
        sweep: SettingsSweep,
    ) -> Result<(), DeliveryError> {
        let Some(daemon) = self
            .settings_daemon
            .as_ref()
            .filter(|daemon| advertised(daemon.as_ref()))
        else {
            return Err(DeliveryError::NotAdvertised);
        };
        let mut ordered: Vec<_> = sweep.heads.into_values().collect();
        ordered
            .sort_unstable_by(|a, b| (&a.id, &a.digest, &a.hash).cmp(&(&b.id, &b.digest, &b.hash)));
        if ordered.is_empty() {
            // A watch can wait silently across a hub loss. A failed read must
            // not look like an empty fleet, which could clear older settings.
            let bucket = self
                .bucket
                .as_ref()
                .ok_or_else(|| DeliveryError::Local("hub unavailable".into()))?;
            tokio::time::timeout(
                CALL_TIMEOUT,
                bucket.get(&lease.id, Bucket::Records, "setting"),
            )
            .await
            .map_err(|_| DeliveryError::Local("fleet settings liveness read timed out".into()))?
            .map_err(DeliveryError::Local)?;
            let unknown = self
                .deliver_settings_batch(lease, daemon.as_ref(), sweep.devices, vec![])
                .await?;
            return outcome(unknown);
        }
        let mut unknown = None;
        let mut ordered = ordered.into_iter().peekable();
        while let Some(first) = ordered.next() {
            let mut batch = vec![first];
            while batch.len() < FLEET_DELIVER_MAX_RECORDS
                && ordered
                    .peek()
                    .is_some_and(|next| next.id != batch[batch.len() - 1].id)
            {
                batch.push(ordered.next().expect("peeked setting"));
            }
            // The reply names only the id and may omit an entry. Separate
            // identical ids so every answer binds to exactly one digest.
            let in_batch = self
                .deliver_settings_batch(lease, daemon.as_ref(), sweep.devices.clone(), batch)
                .await?;
            unknown = unknown.or(in_batch);
        }
        outcome(unknown)
    }

    /// Returns why the outcome of some of these settings isn't known, if so, although the
    /// daemon has answered. That says nothing about the next batch.
    async fn deliver_settings_batch(
        self: &Arc<Self>,
        lease: &FleetLease,
        daemon: &dyn SettingsDaemon,
        devices: Vec<FleetDeliverDevice>,
        batch: Vec<SettingDelivery>,
    ) -> Result<Option<String>, DeliveryError> {
        if !advertised(daemon) {
            return Err(DeliveryError::NotAdvertised);
        }
        let request = FleetDeliverRequest {
            fleet_id: lease.id.clone(),
            devices,
            records: batch.iter().map(|delivery| delivery.wire.clone()).collect(),
        };
        let reply = tokio::select! {
            biased;
            () = lease.cancelled.cancelled() => return Err(DeliveryError::UnknownOutcome("fleet changed".into())),
            result = tokio::time::timeout(CALL_TIMEOUT, daemon.deliver(request)) => {
                result.map_err(|_| DeliveryError::UnknownOutcome("no reply in time".into()))?
            }
        };
        let response = match reply {
            Ok(response) => response,
            Err(error) => {
                let is_unreadable = matches!(error, ConfigFleetDeliverError::Protocol(_));
                return match delivery_error(error) {
                    DeliveryError::UnknownOutcome(detail) if is_unreadable => Ok(Some(detail)),
                    error => Err(error),
                };
            }
        };
        let hashes: Vec<_> = batch.iter().map(|delivery| delivery.hash.clone()).collect();
        let (answers, left_out) = match self.settings_answers(lease, batch, response) {
            Ok(answers) => answers,
            Err(detail) => return Ok(Some(detail)),
        };
        if hashes.is_empty() {
            return Ok(None);
        }
        let carrier = self.clone();
        let lease = lease.clone();
        let changed = run_blocking("fleet settings answers", move || {
            carrier
                .while_current(&lease, || {
                    carrier
                        .store
                        .fleet_settings_delivered(&lease.id, &hashes, fed_core::time::now_ms())
                        .map_err(|error| error.to_string())?;
                    let mut changed = false;
                    for entry in answers {
                        changed |= carrier
                            .store
                            .fleet_write_report(FleetReportWrite {
                                answer: &entry.answer,
                                answer_bytes: &entry.canonical,
                                record: &entry.record,
                                seq: None,
                                incarnation: GUARD,
                            })
                            .map_err(|error| error.to_string())?;
                    }
                    Ok::<_, String>(changed)
                })
                .unwrap_or(Ok(false))
        })
        .await
        .map_err(|error| DeliveryError::Local(error.to_string()))?
        .map_err(DeliveryError::Local)?;
        if changed {
            self.signal();
            self.queued_publication();
        }
        Ok(left_out)
    }

    /// The answers of a reply, and why one of them is left out, if so. An error means that
    /// the reply doesn't belong to this batch.
    fn settings_answers(
        &self,
        lease: &FleetLease,
        batch: Vec<SettingDelivery>,
        response: FleetDeliverResponse,
    ) -> Result<(Vec<SettingAnswer>, Option<String>), String> {
        static LEFT_OUT: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();
        // The daemon answers in request order and may omit entries. Consume
        // matching requests in that order; an unknown or repeated id cannot
        // match. Collect the entire reply before storing any answer.
        let mut delivered = batch.into_iter();
        let mut answers = Vec::new();
        let mut left_out = None;
        for result in response.results {
            let request = delivered
                .find(|entry| entry.id == result.record_id)
                .ok_or("unexpected fleet settings reply id")?;
            match self.setting_answer(lease, request, result) {
                Ok(answer) => answers.push(answer),
                Err(detail) => {
                    if first_notice(&LEFT_OUT, &detail) {
                        tracing::warn!(target: "runtime", %detail,
                            "left out an answer about a shared setting that this version can't use; the others count");
                    }
                    left_out.get_or_insert(detail);
                }
            }
        }
        Ok((answers, left_out))
    }

    /// The daemon's answer in the form that is signed for the other computers, or why it
    /// can't have that form.
    fn setting_answer(
        &self,
        lease: &FleetLease,
        request: SettingDelivery,
        result: FleetDeliverResult,
    ) -> Result<SettingAnswer, String> {
        let answer = ResultRecord {
            fleet_id: lease.id.clone(),
            machine_id: self.machine.clone(),
            record_id: request.id,
            record_digest: request.digest,
            guard: GUARD.into(),
            state: result_state(result.state)?,
            reason: result.reason,
            superseded_by: None,
            revision: 0,
            at_ms: (self.report_time)(),
        };
        // The record format validates the fields for each state,
        // including the optional generation_conflict reason.
        let canonical = Record::Result(answer.clone())
            .canonical_bytes()
            .map_err(|error| error.to_string())?;
        Ok(SettingAnswer {
            record: request.record,
            answer,
            canonical,
        })
    }
}

/// An attempt counts as unknown if one of its settings does, so that it's repeated.
fn outcome(unknown: Option<String>) -> Result<(), DeliveryError> {
    unknown.map_or(Ok(()), |detail| Err(DeliveryError::UnknownOutcome(detail)))
}

fn delivery_error(error: ConfigFleetDeliverError) -> DeliveryError {
    static REFUSALS: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();
    static PROTOCOL_ERRORS: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();
    match error {
        ConfigFleetDeliverError::NotAdvertised => DeliveryError::NotAdvertised,
        ConfigFleetDeliverError::ConnectionLost => DeliveryError::ConnectionLost,
        ConfigFleetDeliverError::Refused(body) if body.code == "config_busy" => DeliveryError::Busy,
        ConfigFleetDeliverError::Refused(body) => {
            if first_notice(&REFUSALS, &body.code) {
                tracing::warn!(target: "runtime", code = %body.code, "daemon refused fleet settings delivery");
            }
            DeliveryError::Refused
        }
        ConfigFleetDeliverError::Protocol(detail) => {
            // The SDK exposes the deserializer diagnostic, including the wire
            // string when it rejects an unknown state, but not the raw reply.
            if first_notice(&PROTOCOL_ERRORS, &detail) {
                tracing::warn!(target: "runtime", %detail, "fleet settings control protocol error; delivery outcome unknown");
            }
            DeliveryError::UnknownOutcome("invalid fleet settings reply".into())
        }
        other => DeliveryError::UnknownOutcome(other.to_string()),
    }
}

fn first_notice(seen: &OnceLock<Mutex<BTreeSet<String>>>, value: &str) -> bool {
    seen.get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(value.into())
}

fn advertised(daemon: &dyn SettingsDaemon) -> bool {
    daemon.daemon_ops().iter().any(|op| op == FLEET_DELIVER_OP)
}

pub(super) fn result_state(state: FleetRecordState) -> Result<State, String> {
    match state {
        FleetRecordState::Applied => Ok(State::Applied),
        FleetRecordState::AppliedOverridden => Ok(State::AppliedOverridden),
        FleetRecordState::Waiting => Ok(State::Waiting),
        FleetRecordState::Refused => Ok(State::Refused),
        FleetRecordState::Superseded => Ok(State::Superseded),
        // A state from a newer daemon that the protocol crate passes on costs only this answer.
        other => Err(format!(
            "unrecognized fleet settings result state: {other:?}"
        )),
    }
}

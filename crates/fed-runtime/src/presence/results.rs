//! What the service made of a device's signed answer.
//!
//! Connected Devices checks an answer and closes the request. The service then
//! decides whether the answer counts, and says so in a later push. This file
//! keeps enough of a signed answer to pass that verdict on to the pairing that
//! gave the answer, and to nobody else. A verdict only informs the device: it
//! never opens, settles or alerts for a request.

use subc_protocol::session::PresenceResult;

use super::*;

/// The most answers of one pairing whose verdict is awaited or replayed.
pub(super) const MAX_KEPT_ANSWERS: usize = 16;
/// How long after an answer its verdict is still passed on or replayed.
const KEEP_ANSWER: Duration = Duration::from_secs(120);
pub(super) const MAX_RESULT_NOTICE_BYTES: usize = 1024;
pub(super) const RESULTS_RELAY_QUEUE_BYTES: usize = MAX_KEPT_ANSWERS * MAX_RESULT_NOTICE_BYTES;
/// The name under which the service lists its own causes.
const SERVICE: &str = "subc";

/// The signed answer that settled a request. It leaves out the statement, the
/// signature and the key: the digest lets the device find its answer again.
pub(super) struct SignedAnswer {
    counter: u64,
    key_fingerprint: [u8; 32],
    sha256: String,
    received: Instant,
    received_ms: u64,
    /// The notice with the service's verdict, once it has come.
    verdict: Option<Vec<u8>>,
}

impl SignedAnswer {
    pub(super) fn new(
        counter: u64,
        key: &ApprovalKey,
        statement: &[u8],
        signature: &[u8],
        now_ms: u64,
    ) -> Self {
        let mut answer = Sha256::new();
        answer.update(statement);
        answer.update([0]);
        answer.update(signature);
        Self {
            counter,
            key_fingerprint: fingerprint(key.as_bytes()),
            sha256: hex::encode(answer.finalize()),
            received: Instant::now(),
            received_ms: now_ms,
            verdict: None,
        }
    }

    /// The monotonic clock can stand still while the computer sleeps, and the
    /// wall clock can be set back. Either one alone could keep an answer too long.
    fn is_recent(&self, now_ms: u64) -> bool {
        self.received.elapsed() < KEEP_ANSWER
            && now_ms
                .checked_sub(self.received_ms)
                .is_some_and(|elapsed| u128::from(elapsed) < KEEP_ANSWER.as_millis())
    }
}

#[derive(Serialize)]
struct ResultNotice<'a> {
    request_id: &'a str,
    ended: &'static str,
    result: Verdict<'a>,
}

#[derive(Serialize)]
struct Verdict<'a> {
    counted: bool,
    answer_sha256: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    causes: Vec<ServiceCause<'a>>,
}

/// The members of a cause that can't carry free text. A device that doesn't
/// know the code shows a general sentence instead.
#[derive(Serialize)]
struct ServiceCause<'a> {
    module: &'static str,
    group: &'a str,
    code: &'a str,
}

pub(super) fn result_notice(result: &PresenceResult, answer_sha256: &str) -> Vec<u8> {
    let mut notice = ResultNotice {
        request_id: &result.request_id,
        ended: "answered",
        result: Verdict {
            counted: result.counted,
            answer_sha256,
            causes: Vec::new(),
        },
    };
    if let Some(causes) = result.causes.as_ref().filter(|_| !result.counted) {
        notice.result.causes = causes
            .as_slice()
            .iter()
            // A cause without a module belongs to its sender, the service.
            .filter(|cause| cause.module.as_deref().unwrap_or(SERVICE) == SERVICE)
            .map(|cause| ServiceCause {
                module: SERVICE,
                // The wire lets a group be any text, so an unknown one is "other".
                group: cause.group_for_reader(),
                code: &cause.code,
            })
            .collect();
    }
    let bytes = serde_json::to_vec(&notice).expect("serialize presence result");
    if bytes.len() <= MAX_RESULT_NOTICE_BYTES {
        return bytes;
    }
    notice.result.causes.clear();
    serde_json::to_vec(&notice).expect("serialize presence result")
}

impl State {
    pub(super) fn forget_old_answers(&mut self, now_ms: u64) {
        for entry in &mut self.ended {
            entry.signed.take_if(|answer| !answer.is_recent(now_ms));
        }
    }

    /// The pairing's key changed, so nothing about the answers that the old
    /// key signed may go out any more, not even if the same key comes back.
    pub(super) fn forget_answers_of(&mut self, owner: &CurrentPhone) {
        for entry in &mut self.ended {
            if entry.winner.as_ref() == Some(owner) {
                entry.signed = None;
            }
        }
    }

    /// Call after a request was added to the ended ones.
    pub(super) fn keep_latest_answers(&mut self) {
        let Some(owner) = self
            .ended
            .back()
            .filter(|entry| entry.signed.is_some())
            .and_then(|entry| entry.winner.clone())
        else {
            return;
        };
        self.ended
            .iter_mut()
            .rev()
            .filter(|entry| entry.signed.is_some() && entry.winner.as_ref() == Some(&owner))
            .skip(MAX_KEPT_ANSWERS)
            .for_each(|entry| entry.signed = None);
    }

    /// The answer that this verdict is about, if none has come for it yet.
    fn answer_awaiting(
        &mut self,
        result: &PresenceResult,
        now_ms: u64,
    ) -> Option<(CurrentPhone, &mut SignedAnswer)> {
        self.forget_old_answers(now_ms);
        let entry = self
            .ended
            .iter_mut()
            .find(|entry| entry.request_id == result.request_id)?;
        let owner = entry
            .winner
            .clone()
            .filter(|owner| owner.peer.fingerprint() == result.device)?;
        let answer = entry
            .signed
            .as_mut()
            .filter(|answer| answer.verdict.is_none())?;
        Some((owner, answer))
    }

    /// The verdicts that a new watch of this pairing gets again, oldest first.
    pub(super) fn verdicts_for(
        &mut self,
        owner: &CurrentPhone,
        key: Option<[u8; 32]>,
        now_ms: u64,
    ) -> Vec<Vec<u8>> {
        self.forget_old_answers(now_ms);
        self.ended
            .iter()
            .filter(|entry| entry.winner.as_ref() == Some(owner))
            .filter_map(|entry| entry.signed.as_ref())
            .filter(|answer| Some(answer.key_fingerprint) == key)
            .filter_map(|answer| answer.verdict.clone())
            .collect()
    }

    fn send_verdict(&mut self, owner: &CurrentPhone, notice: &[u8]) {
        self.watches.retain(|watch| {
            !watch.sender.is_closed()
                && (watch.owner != *owner
                    || !watch.options.results
                    || watch.sender.try_send(notice.to_vec()).is_ok())
        });
    }
}

impl PresenceRegistry {
    /// The service has a new registration of this module. A verdict of the
    /// former one can't be told from a wrong one any more.
    pub fn registration_changed(&self) {
        if let Ok(mut state) = lock_or_refuse(&self.state) {
            for entry in &mut state.ended {
                entry.signed = None;
            }
        }
    }

    /// Pass the service's verdict on to the pairing that gave the answer. One
    /// that fits no recent signed answer, or a second one, is ignored.
    pub async fn relay_result(self: &Arc<Self>, result: PresenceResult) {
        const READ: &str = "presence result device lookup";
        // No key can change between the check below and the notice. Answers
        // hold the same lock.
        let key_guard = Arc::clone(&self.key_gate).lock_owned().await;
        let registry = Arc::clone(self);
        let relayed = crate::blocking::run_blocking(READ, move || {
            let _key_guard = key_guard;
            registry.relay_result_now(&result)
        })
        .await;
        match relayed {
            Ok(Ok(())) => {}
            Ok(Err(error)) => _ = read_failed(READ, error),
            Err(error) => _ = read_failed(READ, error),
        }
    }

    fn relay_result_now(&self, result: &PresenceResult) -> Result<(), StoreError> {
        // Read the store without the state lock, as for an answer.
        let found = lock_or_refuse(&self.state).ok().and_then(|mut state| {
            let (owner, answer) = state.answer_awaiting(result, (self.now_ms)())?;
            Some((owner, answer.counter))
        });
        let Some((owner, counter)) = found else {
            return Ok(());
        };
        let key = self.current_key(owner.peer, counter)?;
        let Ok(mut state) = lock_or_refuse(&self.state) else {
            return Ok(());
        };
        // The key can be lost between the read and this lock. That removes the
        // answer from the state, so look for it again.
        let Some((_, answer)) = state.answer_awaiting(result, (self.now_ms)()) else {
            return Ok(());
        };
        if key != Some(answer.key_fingerprint) {
            state.forget_answers_of(&owner);
            return Ok(());
        }
        let notice = result_notice(result, &answer.sha256);
        answer.verdict = Some(notice.clone());
        state.send_verdict(&owner, &notice);
        Ok(())
    }

    /// The approval key of a pairing, or `None` if the pairing isn't current.
    fn current_key(&self, peer: PublicKey, counter: u64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(self
            .store
            .presence_device(peer, counter)?
            .and_then(|device| device.key)
            .map(|key| fingerprint(key.as_bytes())))
    }
}

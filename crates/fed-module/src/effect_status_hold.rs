//! Holding the answer to an effect-status query while the asked change is
//! still running (fed-wire §8.8).
//!
//! A change keeps running when its session drops, and its outcome is recorded
//! afterwards. A peer that reconnects and asks in between would be told that
//! the outcome is unknown, although the real answer may be moments away. The
//! serving side therefore waits a short while for the running dispatch, then
//! answers from the ledger by the ordinary rules. If the dispatch still runs
//! then, the answer says so, and the peer can ask again.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use fed_core::frame::EffectRef;
use tokio_util::sync::CancellationToken;

use crate::{forwarder::ServingDrain, lock_poison};

/// The longest one query is held, however many running changes it names.
pub(crate) const OUTCOME_HOLD_MAX: Duration = Duration::from_secs(3);

/// The ledgered dispatches running in this process, by peer fingerprint and
/// effect. An entry exists from the moment an admitted row is handed to its
/// dispatch until that dispatch has recorded its outcome or can no longer
/// record one, whatever happens to the session that carried the call.
///
/// An admitted row without an entry here was left by a crash or by the
/// dispatch bound: no outcome is coming, so nothing waits for it.
///
/// The peer-wide effect registry cannot answer this. It gives a call up as
/// soon as the peer gets an advisory, which happens when the session ends,
/// and just before the outcome row is written.
#[derive(Debug, Default)]
pub(crate) struct RunningDispatches {
    finished: StdMutex<HashMap<(String, EffectRef), Arc<CancellationToken>>>,
}

impl RunningDispatches {
    pub(crate) fn begin(self: &Arc<Self>, peer_fp: &str, effect: &EffectRef) -> RunningDispatch {
        let key = (peer_fp.to_string(), effect.clone());
        let finished = Arc::new(CancellationToken::new());
        lock_poison::lock(&self.finished).insert(key.clone(), Arc::clone(&finished));
        RunningDispatch {
            dispatches: Arc::clone(self),
            key,
            finished,
        }
    }

    fn find(&self, peer_fp: &str, effect: &EffectRef) -> Option<Arc<CancellationToken>> {
        lock_poison::lock(&self.finished)
            .get(&(peer_fp.to_string(), effect.clone()))
            .cloned()
    }

    pub(crate) fn contains(&self, peer_fp: &str, effect: &EffectRef) -> bool {
        self.find(peer_fp, effect).is_some()
    }

    /// How many queries wait for this dispatch, or `None` when it is not
    /// running. The entry and its guard hold one reference each; every
    /// further one belongs to a waiting query.
    #[cfg(test)]
    pub(crate) fn waiting(&self, peer_fp: &str, effect: &EffectRef) -> Option<usize> {
        lock_poison::lock(&self.finished)
            .get(&(peer_fp.to_string(), effect.clone()))
            .map(|finished| Arc::strong_count(finished) - 2)
    }
}

/// One running dispatch. Dropping it says that the ledger now holds all this
/// dispatch will ever record, and wakes the queries waiting for it, so its
/// owner drops it only after the outcome row is durable. Being a guard, it
/// also ends when the dispatch task panics or is aborted.
#[derive(Debug)]
pub(crate) struct RunningDispatch {
    dispatches: Arc<RunningDispatches>,
    key: (String, EffectRef),
    finished: Arc<CancellationToken>,
}

impl Drop for RunningDispatch {
    fn drop(&mut self) {
        {
            let mut running = lock_poison::lock(&self.dispatches.finished);
            // The ledger lets one dispatch of an effect run at a time. The
            // identity check keeps this guard from removing another's entry
            // even if that ever failed.
            if running
                .get(&self.key)
                .is_some_and(|finished| Arc::ptr_eq(finished, &self.finished))
            {
                running.remove(&self.key);
            }
        }
        self.finished.cancel();
    }
}

/// One session's control over the answers it holds. Dropping it, as the
/// session does when it ends, ends every wait without an answer.
#[derive(Debug, Default)]
pub(crate) struct SessionHolds {
    answer_now: CancellationToken,
    ended: CancellationToken,
}

impl SessionHolds {
    /// Answer every held query now, and hold none from here on. The session
    /// is about to drain, and an open query must not delay that.
    pub(crate) fn answer_now(&self) {
        self.answer_now.cancel();
    }

    /// The session can carry no more answers: end every wait without one.
    pub(crate) fn end(&self) {
        self.ended.cancel();
    }

    /// Start waiting for those of `effects` that this process is running for
    /// `peer_fp`. The caller reads the ledger only after
    /// [`OutcomeHold::wait`], so an outcome recorded any time after this call
    /// is either found by that read or ends the wait.
    pub(crate) fn register(
        &self,
        drain: &Arc<ServingDrain>,
        shutdown: &CancellationToken,
        peer_fp: &str,
        effects: &[EffectRef],
    ) -> OutcomeHold {
        OutcomeHold {
            running: effects
                .iter()
                .filter_map(|effect| drain.running_dispatches().find(peer_fp, effect))
                .collect(),
            deadline: tokio::time::Instant::now() + OUTCOME_HOLD_MAX,
            answer_now: self.answer_now.clone(),
            ended: self.ended.clone(),
            drain: Arc::clone(drain),
            shutdown: shutdown.clone(),
        }
    }
}

impl Drop for SessionHolds {
    fn drop(&mut self) {
        self.end();
    }
}

/// One query's wait for the running changes it names.
#[must_use]
pub(crate) struct OutcomeHold {
    running: Vec<Arc<CancellationToken>>,
    deadline: tokio::time::Instant,
    answer_now: CancellationToken,
    ended: CancellationToken,
    drain: Arc<ServingDrain>,
    shutdown: CancellationToken,
}

impl OutcomeHold {
    /// Wait until the query should be answered from the ledger. Returns
    /// `false` when its session ended meanwhile and no answer is wanted.
    pub(crate) async fn wait(self) -> bool {
        if self.running.is_empty() {
            return true;
        }
        let all_finished = async {
            for finished in &self.running {
                finished.cancelled().await;
            }
        };
        tokio::select! {
            biased;
            () = self.ended.cancelled() => false,
            () = all_finished => true,
            () = self.answer_now.cancelled() => true,
            () = self.shutdown.cancelled() => true,
            () = self.drain.draining() => true,
            () = tokio::time::sleep_until(self.deadline) => true,
        }
    }
}

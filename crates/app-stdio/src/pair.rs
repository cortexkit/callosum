//! Pairing with a computer from the text of its QR code.

use std::sync::{Arc, Mutex, MutexGuard};

use cortexkit_fed_client::{
    control::account_binding_for_pin,
    qr_pairing::{
        pair_by_qr, QrPairing, QrPairingFailure, QrPairingProgress, QrPairingResult, RELAY_ADDRESS,
    },
    CredentialStore,
};
use fed_core::remote_pair::Decision;
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};

use crate::{
    device::Device,
    protocol::{Fault, Replies},
    routes::Hints,
};

/// The question that a pairing asks after the computer has granted: whether
/// the computer accepted the words that the person typed there.
#[derive(Clone, Default)]
pub(crate) struct Question(Arc<Mutex<Option<oneshot::Sender<bool>>>>);

impl Question {
    fn waiting(&self) -> MutexGuard<'_, Option<oneshot::Sender<bool>>> {
        self.0.lock().expect("the question's lock was poisoned")
    }

    fn ask(&self) -> oneshot::Receiver<bool> {
        let (answer, answered) = oneshot::channel();
        *self.waiting() = Some(answer);
        answered
    }

    /// Answer the question. `false` when nobody is asking.
    pub(crate) fn answer(&self, accepted: bool) -> bool {
        let answer = self.waiting().take();
        answer.is_some_and(|answer| answer.send(accepted).is_ok())
    }
}

/// Pair this device with the computer whose QR code says `code`, and start
/// dialing it.
pub(crate) async fn pair(
    device: &Device,
    code: String,
    addresses: Vec<String>,
    question: &Question,
    replies: &Replies,
) -> Result<Value, Fault> {
    let _one_at_a_time = device
        .pairing
        .try_lock()
        .map_err(|_| Fault::new("pair_in_progress", "another pair request is still running"))?;
    let Ok(Some((account, pin))) = device.store().account_pin() else {
        return Err(Fault::new(
            "not_joined",
            "this device must join an account before it can pair",
        ));
    };
    let given = addresses.clone();
    let request = QrPairing {
        scan: code,
        identity: device.identity.clone(),
        store: device.store().clone(),
        account_binding: account_binding_for_pin(&account, &pin),
        addresses,
        relay: device
            .routes
            .relay()
            .map(|relay| (relay, device.identity.clone() as _)),
        proof: None,
    };
    // The library reports the words from inside its own work, where nothing
    // can wait for the output. One queue keeps the events in order.
    let (events, mut queued) = mpsc::unbounded_channel();
    let asking = events.clone();
    let pairing = pair_by_qr(
        request,
        move |step| {
            if let QrPairingProgress::Words(words) = step {
                let _ = events.send(json!({ "words": words }));
            }
        },
        move |_| async move {
            let answered = question.ask();
            let _ = asking.send(json!({ "granted": true }));
            match answered.await {
                Ok(true) => Decision::Confirm,
                Ok(false) | Err(_) => Decision::Decline,
            }
        },
    );
    tokio::pin!(pairing);
    let result = loop {
        tokio::select! {
            biased;
            Some(event) = queued.recv() => replies.event(event).await,
            result = &mut pairing => break result,
        }
    };
    while let Ok(event) = queued.try_recv() {
        replies.event(event).await;
    }
    let computer = match result {
        // `Proved` is the same end for a computer that was paired before.
        QrPairingResult::Paired(computer) | QrPairingResult::Proved(computer) => computer,
        other => return Err(ending(&other)),
    };
    device
        .dial(computer.key, hints(&given, computer.address))
        .map_err(|error| Fault::new("failed", format!("couldn't dial the computer: {error}")))?;
    Ok(json!({ "computer": computer.key.fingerprint() }))
}

/// What a pairing teaches about where the computer is.
fn hints(given: &[String], address: String) -> Hints {
    if address == RELAY_ADDRESS {
        // Nothing to dial. The account's device list brings the computer's
        // addresses and says whether it takes the relay.
        Hints::Learned(vec![])
    } else if given.contains(&address) {
        Hints::Given(vec![address])
    } else {
        Hints::Learned(vec![address])
    }
}

fn ending(result: &QrPairingResult) -> Fault {
    let (code, message) = match result {
        QrPairingResult::Declined => (
            "declined",
            "somebody declined on the computer or typed other words, or the computer couldn't pair this device; the computer says which",
        ),
        QrPairingResult::Expired => (
            "expired",
            "the code is too old, was replaced, or nobody typed the words in time",
        ),
        QrPairingResult::NoAnswer => (
            "no_answer",
            "the computer was reached but didn't answer; most often it doesn't have this device in its account's device list yet",
        ),
        QrPairingResult::ComputerOffline => (
            "computer_offline",
            "the computer isn't connected to the account right now, and none of its addresses could be reached",
        ),
        QrPairingResult::NoNetworkPath => (
            "no_network_path",
            "the computer couldn't be reached, neither at its addresses nor over the account's relay",
        ),
        QrPairingResult::NotAPairingCode => {
            ("not_a_pairing_code", "the text isn't a pairing code")
        }
        QrPairingResult::NewerVersion => (
            "newer_version",
            "the code comes from a newer version than this program understands",
        ),
        QrPairingResult::NotConfirmed => (
            "not_confirmed",
            "the computer granted, but the answer was that it didn't accept the words",
        ),
        QrPairingResult::NotInAccount => (
            "not_in_account",
            "the code's computer isn't a computer in this account's device list",
        ),
        QrPairingResult::NotReady => (
            "not_ready",
            "the account's device list hasn't arrived yet; try again in a moment",
        ),
        QrPairingResult::Failed(QrPairingFailure::Protocol) => {
            ("failed", "the computer sent something a pairing doesn't allow")
        }
        QrPairingResult::Failed(QrPairingFailure::Store) => {
            ("failed", "this device couldn't read its device list or save the computer")
        }
        QrPairingResult::Failed(QrPairingFailure::Identity(_)) => {
            ("failed", "this device's own key couldn't be used")
        }
        _ => ("failed", "the pairing ended in a way this program doesn't know"),
    };
    Fault::new(code, message)
}

#[cfg(test)]
#[path = "pair_tests.rs"]
mod tests;

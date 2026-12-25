//! Which forms of shared settings the CortexKit service of each computer can read.
//!
//! A newer service can read a list of settings that a person confirmed with one signature, and an
//! older one refuses it. So an app may sign such a list only if every computer of the person can
//! read it, and it sees only the service of its own computer. Each computer therefore keeps a
//! line in the result bucket of the hub that it reads, `reads.<its box id>`, with what its
//! service said about this. The hub lets a computer write only keys that end in its own box id,
//! so nobody can speak for another one.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{
    management::Error, protocol::id_hex, BucketEntry, FleetBucket, FleetCarrier, FleetLease,
};
use crate::blocking::run_blocking;

/// The service's words about anything else are nobody else's business.
const WORDS_BEGIN: &str = "fleet-setting";
const MAX_WORDS: usize = 16;
const MAX_WORD_BYTES: usize = 64;
/// More than the longest line that keeps to the limits above, also if it needs many escapes.
const MAX_LINE_BYTES: usize = 2048;

/// The words with which a service names the forms that it can read: sorted, and each one once.
/// Words that this program doesn't know are among them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reads {
    reads: Vec<String>,
}

fn is_word(word: &str) -> bool {
    word.starts_with(WORDS_BEGIN)
        && word.len() <= MAX_WORD_BYTES
        && word.bytes().all(|byte| matches!(byte, b' '..=b'~'))
}

impl Reads {
    /// Out of everything that the service here says it can do.
    pub fn of_service(capabilities: &[String]) -> Self {
        let words: BTreeSet<_> = capabilities.iter().filter(|word| is_word(word)).collect();
        Self {
            reads: words.into_iter().take(MAX_WORDS).cloned().collect(),
        }
    }

    pub(super) fn line(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a list of strings serializes")
    }

    /// `None` if the value isn't exactly one that [`Self::line`] can write.
    pub(super) fn parse(line: &[u8]) -> Option<Self> {
        if line.len() > MAX_LINE_BYTES {
            return None;
        }
        let parsed: Self = serde_json::from_slice(line).ok()?;
        let is_valid = parsed.reads.len() <= MAX_WORDS
            && parsed.reads.iter().all(|word| is_word(word))
            && parsed.reads.windows(2).all(|pair| pair[0] < pair[1])
            && parsed.line() == line;
        is_valid.then_some(parsed)
    }
}

#[derive(Clone, Debug)]
struct ReadsLine {
    /// `None` if the value is broken.
    reads: Option<Reads>,
    revision: u64,
}

/// The lines about the services, as the hub has them now, by the box id of the computer.
#[derive(Clone, Debug, Default)]
pub(super) struct ReadsLines(BTreeMap<String, ReadsLine>);

impl ReadsLines {
    /// Take in a change of the result bucket. Returns whether the key is one for these lines,
    /// and so not for a result, whatever its form is.
    pub(super) fn apply(&mut self, entry: &BucketEntry) -> bool {
        let Some(computer) = entry.key.strip_prefix("reads.") else {
            return false;
        };
        if !id_hex(computer, 32) {
            return true;
        }
        match &entry.bytes {
            Some(value) => {
                let line = ReadsLine {
                    reads: Reads::parse(value),
                    revision: entry.revision,
                };
                self.0.insert(computer.to_owned(), line);
            }
            None => {
                self.0.remove(computer);
            }
        }
        true
    }

    fn of(&self, computer: &str) -> Option<&Reads> {
        self.0.get(computer)?.reads.as_ref()
    }
}

impl FleetCarrier {
    /// Log each broken line of another computer when it appears, and not again with every new
    /// reading of the bucket.
    pub(super) fn log_broken_reads(&self) {
        let broken: BTreeSet<String> = {
            let lines = self.lines.lock().unwrap_or_else(|p| p.into_inner());
            let lines = lines.iter().flat_map(|lines| &lines.reads.0);
            lines
                .filter(|(computer, line)| line.reads.is_none() && **computer != self.machine)
                .map(|(computer, _)| computer.clone())
                .collect()
        };
        let mut known = self.broken_reads.lock().unwrap_or_else(|p| p.into_inner());
        for machine_id in broken.difference(&known) {
            tracing::warn!(target: "runtime", %machine_id, "another computer's line about what its CortexKit service can read is broken; it counts as if that computer had said nothing");
        }
        *known = broken;
    }

    /// Write this computer's own line if the hub has something else there.
    pub(super) async fn keep_own_reads(
        self: &Arc<Self>,
        lease: &FleetLease,
        bucket: &dyn FleetBucket,
    ) -> Result<(), String> {
        let Some(own) = self.service_reads.borrow().clone() else {
            return Ok(());
        };
        // Without a reading of the bucket nobody knows what is there. The next one asks again.
        let Some(link) = bucket.link(&lease.id) else {
            return Ok(());
        };
        let Some(lines) = self.lines_over(Some(&link)) else {
            return Ok(());
        };
        if lines.reads.of(&self.machine) == Some(&own) {
            return Ok(());
        }
        let store = self.store.clone();
        let is_outside = run_blocking("standing of shared permissions", move || {
            store.outside_shared_permissions()
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?;
        if is_outside {
            return Ok(());
        }
        let present = lines.reads.0.get(&self.machine).map(|line| line.revision);
        let key = format!("reads.{}", self.machine);
        bucket
            .put_own_result_key(&lease.id, &link, &key, present, Some(own.line()))
            .await
            .map_err(|error| error.to_string())
    }

    /// What the service of each computer in the account can read.
    pub(super) async fn computers_read(self: &Arc<Self>) -> Result<Value, Error> {
        let carrier = self.clone();
        let (others, complete) = run_blocking("computers of the account", move || {
            carrier.other_computers_of_account()
        })
        .await
        .map_err(Error::backend)?
        .map_err(Error::backend)?;
        let link = self
            .active()
            .and_then(|lease| self.bucket.as_ref()?.link(&lease.id));
        let lines = self.lines_over(link.as_ref()).unwrap_or_default();
        let own = self.service_reads.borrow().clone();
        let mut computers = BTreeMap::from([(self.machine.clone(), own)]);
        for computer in others {
            let reads = lines.reads.of(&computer).cloned();
            computers.insert(computer, reads);
        }
        let rows: Vec<_> = computers
            .into_iter()
            .map(|(machine_id, reads)| {
                let mut row = json!({ "machine_id": machine_id });
                if let Some(Reads { reads }) = reads {
                    row["reads"] = json!(reads);
                }
                row
            })
            .collect();
        Ok(json!({"complete": complete, "computers": rows}))
    }

    /// The machine ids of the other computers in the account, as far as they are known here, and
    /// whether these are certainly all of them. Only a pairing tells a computer's machine id.
    fn other_computers_of_account(&self) -> Result<(Vec<String>, bool), String> {
        let account = self.store.account_computers();
        let Some(account) = account.map_err(|error| error.to_string())? else {
            return Ok((Vec::new(), false));
        };
        let paired = self.paired_box_ids()?;
        let known: Vec<String> = account
            .others
            .iter()
            .filter_map(|computer| paired.box_id(computer).cloned())
            .collect();
        let complete = account.is_whole && known.len() == account.others.len();
        Ok((known, complete))
    }
}

#[cfg(test)]
impl ReadsLines {
    /// The revision of the computer's line, broken or not.
    pub(super) fn revision(&self, computer: &str) -> Option<u64> {
        self.0.get(computer).map(|line| line.revision)
    }
}

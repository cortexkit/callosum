use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use super::{
    keybook::FleetKeyBook, protocol::id_hex, BucketEntry, FleetBucket, FleetCarrier, FleetLease,
};
use crate::blocking::run_blocking;

const MAX_SIGNERS: usize = 128;
const MAX_BYTES: usize = 14 + MAX_SIGNERS * 67;
const WRITE_GAP: Duration = Duration::from_secs(60);

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signers {
    // An overflowing book cannot say that a fingerprint is missing.
    signers: Option<Vec<String>>,
}

impl Signers {
    fn of_book(book: &FleetKeyBook) -> Self {
        let keys: BTreeSet<_> = book.devices.keys().chain(book.tap_devices.keys()).collect();
        let signers = (keys.len() <= MAX_SIGNERS).then(|| keys.into_iter().cloned().collect());
        Self { signers }
    }

    fn bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("fingerprints serialize")
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let line: Self = serde_json::from_slice(bytes).ok()?;
        let valid = line.signers.as_ref().is_none_or(|keys| {
            keys.len() <= MAX_SIGNERS
                && keys.iter().all(|key| id_hex(key, 64))
                && keys.windows(2).all(|pair| pair[0] < pair[1])
        });
        (valid && line.bytes() == bytes).then_some(line)
    }
}

#[derive(Clone, Debug)]
struct Line {
    value: Option<Arc<Signers>>,
    revision: u64,
}

#[derive(Clone, Debug, Default)]
pub(super) struct SignerLines(Arc<BTreeMap<String, Line>>);

impl SignerLines {
    /// Also consumes malformed keys so that result readers never see them.
    pub(super) fn apply(&mut self, entry: &BucketEntry) -> bool {
        let Some(machine) = entry.key.strip_prefix("signers.") else {
            return false;
        };
        if id_hex(machine, 32) {
            let lines = Arc::make_mut(&mut self.0);
            if let Some(bytes) = &entry.bytes {
                let value = Signers::parse(bytes).map(Arc::new);
                lines.insert(
                    machine.into(),
                    Line {
                        value,
                        revision: entry.revision,
                    },
                );
            } else {
                lines.remove(machine);
            }
        }
        true
    }

    pub(super) fn misses(&self, machine: &str, fingerprint: &str) -> bool {
        self.0
            .get(machine)
            .and_then(|line| line.value.as_ref()?.signers.as_ref())
            .is_some_and(|keys| {
                keys.binary_search_by(|key| key.as_str().cmp(fingerprint))
                    .is_err()
            })
    }

    #[cfg(test)]
    pub(super) fn revision(&self, machine: &str) -> Option<u64> {
        self.0.get(machine).map(|line| line.revision)
    }
}

impl FleetCarrier {
    pub(super) async fn keep_own_signers(
        self: &Arc<Self>,
        lease: &FleetLease,
        bucket: &dyn FleetBucket,
        next_write: &mut Option<Instant>,
    ) -> Result<(), String> {
        if next_write.is_some() {
            return Ok(());
        }
        let Some(link) = bucket.link(&lease.id) else {
            return Ok(());
        };
        let Some(lines) = self.signer_lines_over(Some(&link)) else {
            return Ok(());
        };
        let carrier = self.clone();
        let own = run_blocking("read signers for fleet status", move || {
            if carrier
                .store
                .outside_shared_permissions()
                .map_err(|error| error.to_string())?
            {
                return Ok(None);
            }
            carrier.book().map(|book| Some(Signers::of_book(&book)))
        })
        .await
        .map_err(|error| error.to_string())??;
        let Some(own) = own else {
            return Ok(());
        };
        let present = lines.0.get(&self.machine);
        if present.and_then(|line| line.value.as_deref()) == Some(&own) {
            return Ok(());
        }
        let key = format!("signers.{}", self.machine);
        let revision = present.map(|line| line.revision);
        // Even a write whose reply was lost can wake older readers of the result bucket.
        *next_write = Some(Instant::now() + WRITE_GAP);
        bucket
            .put_own_result_key(&lease.id, &link, &key, revision, Some(own.bytes()))
            .await
            .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_fleet_records::DeviceKey;

    #[test]
    fn signer_lines_sort_and_deduplicate_both_key_sets_without_truncating() {
        let fingerprint = |n: usize| format!("{n:064x}");
        let entry = |n| {
            (
                fingerprint(n),
                DeviceKey {
                    public_key: Vec::new(),
                    registered_at_ms: 0,
                    removed_after: None,
                },
            )
        };
        let mut book = FleetKeyBook {
            devices: (64..128).map(entry).collect(),
            tap_devices: (0..=64).map(entry).collect(),
            ..FleetKeyBook::default()
        };
        let list = Signers::of_book(&book);
        assert_eq!(list.signers, Some((0..128).map(fingerprint).collect()));
        assert_eq!(Signers::parse(&list.bytes()), Some(list));

        let (key, device) = entry(128);
        book.tap_devices.insert(key, device);
        let overflow = Signers::of_book(&book).bytes();
        assert_eq!(overflow, br#"{"signers":null}"#);
        let mut lines = SignerLines::default();
        let machine = "0000000000000000000000000000000a";
        let mut line = BucketEntry {
            key: format!("signers.{machine}"),
            bytes: Some(overflow),
            revision: 1,
        };
        assert!(lines.apply(&line));
        assert!(!lines.misses(machine, &fingerprint(128)));
        line.bytes = Some(br#"{"signers":[]}"#.to_vec());
        assert!(lines.apply(&line));
        assert!(lines.misses(machine, &fingerprint(128)));
        line.bytes = None;
        assert!(lines.apply(&line));
        assert!(!lines.misses(machine, &fingerprint(128)));
    }
}

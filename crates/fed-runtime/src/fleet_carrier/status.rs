use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use cortexkit_fleet_records::{
    self as records, fingerprint,
    result::{self, ResultContext, ResultRecord},
    Computers, KeyBook, Record,
};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{
    keybook::FleetKeyBook,
    management::{validate_lookup, Error},
    protocol::{decode_any, fits_kind, Meta},
    BucketEntry, FleetCarrier, FleetLease, Guard,
};
use crate::blocking::run_blocking;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Lookup {
    pub id: String,
    pub digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StatusRequest {
    records: Vec<Lookup>,
}

impl StatusRequest {
    pub(super) fn validate(self) -> Result<Vec<Lookup>, Error> {
        if self.records.len() > 64
            || self
                .records
                .iter()
                .any(|row| !validate_lookup(&row.id, &row.digest))
        {
            return Err(Error::bad("expected up to 64 fleet record ids and digests"));
        }
        Ok(self.records)
    }
}

/// Whose records a status call may show.
#[derive(Clone)]
pub(super) enum StatusReader {
    /// Approvals or the direct caller: every record.
    All,
    /// A guard: only records it issued. Another record looks unseen.
    Guard(Guard),
}

impl StatusReader {
    fn issuer(&self) -> Option<&str> {
        match self {
            Self::All => None,
            Self::Guard(guard) => Some(&guard.module),
        }
    }

    /// Whether this reader is still a registered spawn of its guard.
    pub(super) fn check_live(&self, guards: &super::Guards) -> Result<(), Error> {
        match self {
            Self::All => Ok(()),
            Self::Guard(guard) if super::management::same_spawn(guards, guard) => Ok(()),
            Self::Guard(_) => Err(Error::denied()),
        }
    }
}

type ResultBinding = (String, String, String, String);

#[derive(Default)]
pub(super) struct Results {
    pub fleet: String,
    raw: BTreeMap<String, Vec<u8>>,
    confirmed: BTreeMap<ResultBinding, (ResultRecord, String, Vec<u8>)>,
}

impl Results {
    pub(super) fn observe(&mut self, lease: &FleetLease, keys: &FleetKeyBook, entry: BucketEntry) {
        let Some(bytes) = entry.bytes else {
            self.raw.remove(&entry.key);
            return;
        };
        self.remember(lease, keys, &entry.key, &bytes);
        self.raw.insert(entry.key, bytes);
    }

    /// Whether there is no result from any computer.
    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.confirmed.is_empty()
    }

    /// Whether a verified result for this record id is held, even when no
    /// record bytes for it are in the store.
    #[cfg(test)]
    pub(super) fn has_for(&self, id: &str) -> bool {
        self.confirmed.keys().any(|(record_id, ..)| record_id == id)
    }

    pub(super) fn recheck(&mut self, lease: &FleetLease, keys: &FleetKeyBook) {
        let raw = std::mem::take(&mut self.raw);
        for (slot, bytes) in &raw {
            self.remember(lease, keys, slot, bytes);
        }
        self.raw = raw;
    }

    fn remember(&mut self, lease: &FleetLease, keys: &FleetKeyBook, slot: &str, bytes: &[u8]) {
        let Some(Record::Result(claim)) = decode_any(bytes) else {
            return;
        };
        let digest = &claim.record_digest;
        let Some(signed) = verify_slot(slot, bytes, keys, &lease.id, &claim.guard, digest) else {
            return;
        };
        let Some(canonical) = Record::Result(signed.clone()).canonical_bytes().ok() else {
            return;
        };
        let hash = fingerprint(&canonical);
        let binding = (
            signed.record_id.clone(),
            signed.record_digest.clone(),
            signed.guard.clone(),
            signed.machine_id.clone(),
        );
        if self
            .confirmed
            .get(&binding)
            .is_none_or(|(old, old_hash, _)| (signed.revision, &hash) > (old.revision, old_hash))
        {
            self.confirmed
                .insert(binding, (signed, hash, bytes.to_vec()));
        }
    }

    pub(super) fn verify_result(
        &self,
        lease: &FleetLease,
        keys: &FleetKeyBook,
        lookup: &Lookup,
        issuer: &str,
    ) -> BTreeMap<String, ResultRecord> {
        let prefix = (lookup.id.clone(), lookup.digest.clone(), issuer.to_owned());
        let start = (
            prefix.0.clone(),
            prefix.1.clone(),
            prefix.2.clone(),
            String::new(),
        );
        self.confirmed
            .range(start..)
            .take_while(|((id, digest, guard, _), _)| {
                id == &prefix.0 && digest == &prefix.1 && guard == &prefix.2
            })
            .filter_map(|((id, digest, guard, machine), (_, _, bytes))| {
                let slot = records::result_key(id, machine).ok()?;
                verify_slot(&slot, bytes, keys, &lease.id, guard, digest)
                    .map(|result| (machine.clone(), result))
            })
            .collect()
    }
}

/// Check a result about the record and from the computer that its slot names.
/// It takes the whole key book and picks the current keys itself, so no caller
/// can accept a result from a computer that has left.
pub(super) fn verify_slot(
    slot: &str,
    bytes: &[u8],
    book: &FleetKeyBook,
    fleet: &str,
    guard: &str,
    digest: &str,
) -> Option<ResultRecord> {
    let (id, machine) = slot.split_once('.')?;
    if records::result_key(id, machine).ok()?.as_str() != slot {
        return None;
    }
    let context = ResultContext {
        fleet_id: fleet,
        machine_id: machine,
        expected_guard: guard,
        now_ms: fed_core::time::now_ms(),
        keys: &book.results(),
        record_id: id,
        record_digest: digest,
    };
    result::verify(bytes, &context).ok()
}

impl FleetCarrier {
    pub(super) async fn status(
        self: &Arc<Self>,
        reader: &StatusReader,
        records: Vec<Lookup>,
    ) -> Result<Value, Error> {
        reader.check_live(&self.guards.borrow())?;
        if let Some(lease) = self.active() {
            let carrier = self.clone();
            let lookup = records.clone();
            let reader = reader.clone();
            let snapshot = run_blocking("fleet records status", move || {
                reader.check_live(&carrier.guards.borrow())?;
                let keys = carrier.book().map_err(Error::backend)?;
                let results = carrier.results.lock().unwrap_or_else(|p| p.into_inner());
                let guards = carrier.guards.borrow().clone();
                let issuer = reader.issuer();
                let statuses = lookup
                    .iter()
                    .map(|record| {
                        carrier.status_row_for(&lease, record, &keys, &results, &guards, issuer)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok::<_, Error>((lease, statuses))
            })
            .await
            .map_err(Error::backend)??;
            if !snapshot.0.cancelled.is_cancelled() {
                return Ok(json!({"records":snapshot.1}));
            }
        }
        Ok(json!({"records":records.iter().map(unknown).collect::<Vec<_>>()}))
    }

    #[cfg(test)]
    pub(super) fn status_row(
        &self,
        lease: &FleetLease,
        lookup: &Lookup,
        keys: &FleetKeyBook,
        results: &Results,
        guards: &super::Guards,
    ) -> Result<Value, Error> {
        self.status_row_for(lease, lookup, keys, results, guards, None)
    }

    pub(super) fn status_row_for(
        &self,
        lease: &FleetLease,
        lookup: &Lookup,
        keys: &FleetKeyBook,
        results: &Results,
        guards: &super::Guards,
        issuer: Option<&str>,
    ) -> Result<Value, Error> {
        let (id, digest) = (&lookup.id, &lookup.digest);
        let answer = self
            .store
            .fleet_answer(&lease.id, id, digest)
            .map_err(Error::backend)?;
        let local = self
            .store
            .fleet_local_record(&lease.id, id, digest)
            .map_err(Error::backend)?;
        let seen = self
            .store
            .fleet_record_from_bucket(&lease.id, id, digest)
            .map_err(Error::backend)?;
        let Some(bytes) = answer
            .as_ref()
            .map(|answer| &answer.record)
            .or(local.as_ref().map(|local| &local.record))
            .or(seen.as_ref().map(|seen| &seen.record))
        else {
            return Ok(unknown(lookup));
        };
        let record = Record::decode(bytes).map_err(Error::backend)?;
        let Some(meta) = Meta::from_record(&record) else {
            return Ok(unknown(lookup));
        };
        // The issuer is only the one on the decoded record, never one named by
        // a lone result or a store column. What isn't the guard's own record
        // gets the exact bytes of a record nobody has seen.
        if issuer.is_some_and(|only| meta.issuer != only) {
            return Ok(unknown(lookup));
        }
        let signer = seen
            .as_ref()
            .and_then(|seen| seen.signer_fingerprint.as_deref());
        let signers = signer.and_then(|signer| {
            let link = self.bucket.as_ref()?.link(&lease.id)?;
            self.signer_lines_over(Some(&link))
                .map(|lines| (signer, lines))
        });
        let mut verified = if results.fleet == lease.id {
            results.verify_result(lease, keys, lookup, meta.issuer)
        } else {
            BTreeMap::new()
        };
        verified.retain(|_, answer| fits_kind(answer, record.kind()));
        let members = keys.membership.as_ref().filter(|view| {
            !matches!(meta.computers, Some(Computers::Listed(_))) && !view.members.is_empty()
        });
        let (targets, complete) = match meta.computers {
            Some(Computers::Listed(targets)) => {
                (targets.iter().cloned().collect::<BTreeSet<_>>(), true)
            }
            _ => match members {
                Some(view) => (
                    view.members
                        .iter()
                        .filter(|(_, row)| !row.removed)
                        .map(|(machine, _)| machine.clone())
                        .collect(),
                    !view.stale,
                ),
                None => (
                    verified
                        .keys()
                        .cloned()
                        .chain([self.machine.clone()])
                        .collect(),
                    false,
                ),
            },
        };

        let mut rows = Vec::new();
        for machine in targets {
            let row = if machine == self.machine {
                if let Some(reason) = local.as_ref().and_then(|local| local.refused.as_ref()) {
                    // Shown before the guard's own answer: that can say the
                    // deny counts here, but no other computer will get it.
                    json!({"machine_id":machine,"state":"refused","reason":reason})
                } else if let Some(answer) = &answer {
                    if answer.queued {
                        json!({"machine_id":machine,"state":"queued"})
                    } else if let Record::Result(answer) =
                        Record::decode(&answer.answer).map_err(Error::backend)?
                    {
                        answer_row(&answer)
                    } else {
                        json!({"machine_id":machine,"state":"pending"})
                    }
                } else if local.is_some() {
                    json!({"machine_id":machine,"state":"queued"})
                } else if let Some(reason) = match seen.as_ref().map(|seen| seen.outcome.as_str()) {
                    Some("signer_unknown") => Some("signer_unknown"),
                    Some("deliver")
                        if meta.kind == super::SETTING && meta.issuer == super::settings::GUARD =>
                    {
                        (!self.settings_available()).then_some("guard_unavailable")
                    }
                    Some("deliver")
                        if !guards.get(meta.issuer).is_some_and(|guard| {
                            guard.ready && guard.kinds.contains(&record.kind())
                        }) =>
                    {
                        Some("guard_unavailable")
                    }
                    _ => None,
                } {
                    json!({"machine_id":machine,"state":"waiting","reason":reason})
                } else {
                    json!({"machine_id":machine,"state":"pending"})
                }
            } else if keys.results().computer(&machine).is_empty() {
                let reason = if keys.paired_computers.contains(&machine) {
                    "key_unknown"
                } else {
                    "not_paired"
                };
                json!({"machine_id":machine,"state":"unverifiable","reason":reason})
            } else if let Some(answer) = verified.get(&machine) {
                answer_row(answer)
            } else if signers
                .as_ref()
                .is_some_and(|(signer, lines)| lines.misses(&machine, signer))
            {
                json!({"machine_id":machine,"state":"waiting","reason":"signer_unknown"})
            } else {
                json!({"machine_id":machine,"state":"unconfirmed"})
            };
            rows.push(row);
        }
        Ok(
            json!({"id":id,"digest":digest,"known":true,"kind":meta.kind,"targets_complete":complete,"targets":rows}),
        )
    }
}

fn unknown(lookup: &Lookup) -> Value {
    json!({"id":lookup.id,"digest":lookup.digest,"known":false})
}

fn answer_row(answer: &ResultRecord) -> Value {
    let mut row = json!({"machine_id":answer.machine_id,"state":answer.state,
        "result_at_ms":answer.at_ms,"revision":answer.revision});
    if let Some(reason) = &answer.reason {
        row["reason"] = json!(reason);
    }
    if let Some(id) = &answer.superseded_by {
        row["superseded_by"] = json!(id);
    }
    row
}

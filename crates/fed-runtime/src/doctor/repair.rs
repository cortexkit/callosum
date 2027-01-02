use std::path::Path;

use cortexkit_doctor::{
    module::{self, FixOutcome, FixRefusal, PreflightError},
    Finding, Fix, Severity,
};
use cortexkit_store::repair::{refusal, RepairPhase, RepairStep};

use crate::store::repair::{repair_store, StoreRepairOutcome, StoreRepairSummary};

use super::{data_home, finding_id, DoctorPaths};

pub(super) const UNREADABLE: &str = "store.unreadable";
pub(super) const CORRUPT: &str = "store.corrupt";
const OFFER: &str =
    "Build the database anew from what can still be read. The damaged one is kept for 30 days.";
const REPAIR_HELP: &str = "https://docs.cortexkit.io/callosum/#repair-a-damaged-store";

pub(super) fn finding(id: &str, summary: &str) -> Finding {
    let id = finding_id(id);
    let fix = Fix::risky(&id, true, vec![OFFER.to_owned()], 600_000)
        .expect("the static repair plan is valid");
    Finding::new(id, Severity::Error, summary, Vec::new(), fix)
        .and_then(|finding| finding.with_causes(vec![fed_core::causes::store_damaged()]))
        .expect("the static damage finding is valid")
}

pub(super) fn preflight(finding: &Finding) -> Result<(), PreflightError> {
    match finding.id().as_str() {
        UNREADABLE | CORRUPT => Ok(()),
        _ => Err(PreflightError::Failed),
    }
}

pub(super) fn apply(finding: Finding) -> FixOutcome {
    if preflight(&finding).is_err() {
        return failed("unknown_finding");
    }
    apply_at(&DoctorPaths::new(&data_home()).store, &mut show_step)
}

pub(super) fn apply_at(path: &Path, progress: &mut dyn FnMut(RepairStep)) -> FixOutcome {
    match repair_store(path, progress) {
        Ok(StoreRepairOutcome::Repaired(summary)) => {
            clear_notice(path);
            let mut sentence = "Repaired. Your devices and what they may do are as before.".to_owned();
            if summary.audit_gap {
                sentence.push_str(" The log of calls has a gap.");
            }
            if let Some(loss) = older_calls(summary) {
                sentence.push_str(&format!(" The outcome of {loss} is no longer known."));
            }
            with_sentence(fixed(), sentence)
        }
        Ok(StoreRepairOutcome::NotDamaged) => {
            clear_notice(path);
            with_sentence(fixed(), "The database is in order. Nothing had to be repaired.")
        }
        Ok(StoreRepairOutcome::InUse) => with_sentence(
            FixOutcome::refused(FixRefusal::FilesInUse),
            "Connected Devices is still running. Stop it and try again.",
        ),
        Ok(StoreRepairOutcome::NoSpace { needed_bytes, free_bytes }) => with_sentence(
            failed("not_enough_space"),
            format!(
                "The repair needs {} MB of free space on this disk, and {} MB are free. Nothing was changed.",
                needed_bytes.div_ceil(1_000_000),
                free_bytes / 1_000_000
            ),
        ),
        Ok(StoreRepairOutcome::NotRepairable(reason)) => {
            let code = reason.code.as_ref();
            let sentence = match code {
                refusal::PROMISE_MISSING | refusal::PROMISE_IN_DOUBT | refusal::PROMISE_CHANGED | refusal::MISSING_TABLE => format!(
                    "This database can't be repaired: a list of your paired devices or of removed ones is damaged. Nothing was changed. See {REPAIR_HELP}"
                ),
                "database_newer" => "A newer version of Connected Devices wrote this database, so upgrade CortexKit before trying again.".into(),
                refusal::COMMITS_LOST => "The database's log may have lost recent changes, so the repair stopped without changing anything.".into(),
                "ledger_meta_missing" => "The record of which calls have already run is damaged, so the repair stopped without changing anything.".into(),
                _ => format!("This database can't be repaired and nothing was changed; see {REPAIR_HELP}"),
            };
            with_sentence(failed(code), sentence)
        }
        Err(_) => with_sentence(failed("repair_failed"), "The repair couldn't finish."),
    }
}

fn clear_notice(path: &Path) {
    if let Some(dir) = path.parent() {
        // A start checks the marker again if it couldn't be removed here.
        let _ = crate::store::clear_damage_notice(dir);
    }
}

fn older_calls(summary: StoreRepairSummary) -> Option<String> {
    match summary.unknown_send_outcomes {
        0 => None,
        count if !summary.send_outcomes_exact || count > 1_000 => Some("some older calls".into()),
        1 => Some("one older call".into()),
        count => Some(format!("up to {count} older calls")),
    }
}

fn fixed() -> FixOutcome {
    FixOutcome::fixed(Vec::new()).expect("the static fix result is valid")
}

fn failed(code: &str) -> FixOutcome {
    FixOutcome::failed(code, Vec::new()).expect("the repair error code is valid")
}

fn with_sentence(outcome: FixOutcome, sentence: impl Into<String>) -> FixOutcome {
    outcome
        .with_sentence(sentence)
        .expect("the repair sentence is valid")
}

fn show_step(step: RepairStep) {
    let sentence = match step.phase {
        RepairPhase::Copying => "Making a copy of the damaged database.",
        RepairPhase::Checking => "Looking for damage.",
        RepairPhase::Reading => "Reading what can still be read.",
        RepairPhase::Indexing => "Organizing the recovered data.",
        RepairPhase::Settling => "Checking what can safely be kept.",
        RepairPhase::Verifying => "Checking the new database.",
        RepairPhase::Exchanging => "Putting the new database in place.",
        _ => return,
    };
    let counts = (step.total_bytes != 0 && step.done_bytes <= step.total_bytes)
        .then_some((step.done_bytes, step.total_bytes));
    module::progress(sentence, counts);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_call_counts_are_small_and_grounded_in_exact_rows() {
        for (count, exact, wording) in [
            (0, true, None),
            (1, true, Some("one older call")),
            (3, true, Some("up to 3 older calls")),
            (1_000, true, Some("up to 1000 older calls")),
            (1_001, true, Some("some older calls")),
            (3, false, Some("some older calls")),
        ] {
            let summary = StoreRepairSummary {
                audit_gap: false,
                unknown_send_outcomes: count,
                send_outcomes_exact: exact,
            };
            assert_eq!(older_calls(summary).as_deref(), wording);
        }
    }
}

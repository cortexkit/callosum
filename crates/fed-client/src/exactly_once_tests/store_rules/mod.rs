//! The published store tests, against a store that keeps every rule and against
//! stores that break one rule each.

use std::{
    collections::BTreeSet,
    panic::{catch_unwind, AssertUnwindSafe},
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, OnceLock, Weak,
    },
};

use fed_core::frame::EffectRef;

use crate::{store_rules::StoreFiles, ClientStore, CredentialStore};
use broken::{BrokenFiles, Fault};
use sqlite::{Backup, SqliteStore};

mod broken;
mod sqlite;

/// A new folder with one store file, deleted at the end of the test.
struct TestFiles {
    folder: PathBuf,
    backup: Backup,
    opened: Mutex<Weak<SqliteStore>>,
}

impl TestFiles {
    fn new(backup: Backup) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let folder = std::env::temp_dir().join(format!(
            "fed-client-store-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&folder).unwrap();
        Self {
            folder,
            backup,
            opened: Mutex::default(),
        }
    }

    /// Files whose tables are there already, which saves most of the time of a
    /// test that needs thousands of stores.
    fn prepared(backup: Backup) -> Self {
        static EMPTY_STORE: OnceLock<Vec<u8>> = OnceLock::new();
        let empty = EMPTY_STORE.get_or_init(|| {
            let files = Self::new(Backup::Never);
            drop(files.open());
            std::fs::read(files.path()).unwrap()
        });
        let files = Self::new(backup);
        std::fs::write(files.path(), empty).unwrap();
        files
    }

    fn path(&self) -> PathBuf {
        self.folder.join("store.db")
    }
}

impl StoreFiles for TestFiles {
    type Store = SqliteStore;

    fn open(&self) -> Arc<SqliteStore> {
        let mut opened = self.opened.lock().unwrap();
        assert!(
            opened.upgrade().is_none(),
            "the store was opened again before its connection was closed"
        );
        let store = Arc::new(SqliteStore::open(&self.path(), self.backup).unwrap());
        *opened = Arc::downgrade(&store);
        store
    }
}

impl Drop for TestFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

crate::store_tests!(ClientStore, TestFiles::new(Backup::Never));
crate::store_tests!(RegistryStore, TestFiles::new(Backup::Never));
crate::store_tests!(RemotePairingStore, TestFiles::new(Backup::Never));
crate::store_tests!(CredentialStore, TestFiles::new(Backup::Never));

mod restorable {
    use super::*;

    crate::store_tests!(RestorableClientStore, TestFiles::new(Backup::Possible));
}

struct Case {
    rule: &'static str,
    /// The kind of store that has this rule.
    backup: Backup,
    run: fn(&BrokenFiles),
    /// The faults that this rule must see. Every other rule of the same kind of
    /// store must miss them.
    faults: &'static [Fault],
}

fn cases() -> Vec<Case> {
    macro_rules! cases {
        ($backup:ident: $($rule:ident: $($fault:ident),+;)*) => {
            vec![$(Case {
                rule: stringify!($rule),
                backup: Backup::$backup,
                run: crate::store_rules::$rule::<BrokenFiles>,
                faults: &[$(Fault::$fault),+],
            }),*]
        };
    }
    let mut cases = cases! { Possible:
        the_incarnation_is_a_new_one_after_every_reopen: IncarnationComesBack;
        a_change_of_an_earlier_open_stays_open_under_its_own_identity:
            EarlierChangesNotListed, EarlierChangesRenamed;
        earlier_watermarks_report_every_earlier_incarnation:
            EarlierNotReported, EarlierPassesOpen, EarlierOldestFirst, EarlierWithPresent,
            WatermarkOfEarlier;
    };
    cases.extend(cases! { Never:
        the_identity_stays_the_same_after_a_reopen: IdentityChanges;
        the_identity_has_the_form_that_computers_accept: IdentityWithoutDashes, EmptyLedgerEpoch;
        a_sequence_number_is_never_given_twice: SequenceNotSaved;
        threads_never_get_the_same_sequence_number: SequenceSharedByThreads;
        a_catalog_generation_is_never_given_twice: GenerationNotSaved;
        an_intent_is_there_after_a_reopen: IntentLost, IntentWithoutComputer;
        a_change_is_found_only_by_its_own_identity: FoundByNumberAlone;
        open_changes_are_listed_in_order: ListedByText, SettledListedAsOpen;
        open_changes_belong_to_one_computer: ListedForEveryComputer;
        has_unsettled_says_whether_a_change_is_open: NothingEverOpen;
        an_outcome_is_there_after_a_reopen: SettlementLost;
        a_settled_change_never_changes_its_outcome: LastSettlementWins;
        settling_twice_the_same_way_changes_nothing: RepeatIsConflict;
        settling_an_unknown_change_is_a_conflict: UnknownIsSettled;
        the_sentinel_is_the_highest_recorded_change_of_an_epoch:
            SentinelOfAnyEpoch, SentinelWithoutOutcome;
        a_poison_stays: PoisonLost;
        a_poison_counts_for_one_computer_and_one_epoch: PoisonForEveryEpoch;
        the_watermark_stops_at_the_first_open_change: WatermarkPassesOpen;
        a_saved_computer_is_there_after_a_reopen: SavedKeyLost;

        a_device_list_is_there_after_a_reopen: ListLost;
        a_snapshot_replaces_the_list: SnapshotOnlyAdds, SnapshotDropsLeftOut;
        a_row_belongs_to_one_account: AccountsMixed;
        a_delta_touches_one_row: RemovedRowStays, UpdateIgnored;
        a_removed_computer_stays_removed: RemovalLost, OldRowLiftsRemoval;
        a_new_enrollment_lifts_a_removal: NothingLiftsRemoval;
        only_a_newer_enrollment_lifts_a_removal: SameEnrollmentLiftsRemoval, FinalRemovalLifted;
        a_contradicting_removal_leaves_the_computer_removed: LastRemovalWins;
        a_removal_ends_the_saved_pairing: KeyBackAfterRemoval;
        a_removal_delivered_again_changes_nothing: RepeatedRemovalEndsPairing;
        a_removal_that_arrives_late_still_ends_the_pairing:
            LateRemovalKeepsKey, LateRemovalRemoves;
        a_removal_keeps_the_record_of_changes:
            RemovalDeletesChanges, RemovalSettlesChanges, RemovalDeletesPoisons;
        a_removal_ends_when_another_account_names_the_computer: AccountsCompared;
        an_account_change_ends_no_other_removal:
            AccountChangeLiftsAll, AccountChangeLiftsFinal, FinalRemovalLifted;
        a_removal_counts_in_every_account:
            AccountsCompared, OldGenerationCounts, OldLineageCounts;

        a_pairing_record_is_there_after_a_reopen: RecordLost;
        a_new_start_replaces_the_previous_record: ReceiptBlocksStart;
        a_pairing_record_belongs_to_one_computer: OneRecordForAll;
        a_pairing_record_is_replaced_only_if_it_is_the_expected_one: AnyRecordReplaced;
        a_batch_start_leaves_a_known_computer_alone: BatchReplacesPaired, BatchReplacesReceipt;
        a_batch_start_is_saved_for_an_unknown_computer: BatchStartLost;
        a_batch_start_refuses_a_removed_computer: BatchStartsRemoved;
        a_removed_computer_gets_no_new_pairing_record: RemovedGetsRecord;
        a_grant_saves_the_key_and_deletes_the_receipt:
            GrantLost, GrantKeepsReceipt, MachineNameLost;
        a_grant_needs_the_exact_unexpired_receipt: AnyReceiptGrants, ExpiredReceiptGrants;
        a_grant_for_a_removed_computer_changes_nothing: RemovedIsGranted;
        a_grant_without_a_machine_name_leaves_none: MachineNameInherited;
        a_machine_name_from_a_hello_is_kept_once: MachineNameReplaced, MachineNameLost;
        a_removal_ends_an_unfinished_pairing: RecordBackAfterRemoval;
        a_removal_ends_a_granted_pairing: GrantBackAfterRemoval, MachineNameBackAfterRemoval;
        a_removal_delivered_again_keeps_a_newer_grant: RepeatedRemovalEndsGrant;

        a_sign_in_is_there_after_a_reopen: AccountLost;
        a_new_sign_in_replaces_the_token_and_the_account: OldAccountStays;
        a_renewal_is_there_after_a_reopen: RenewalLost;
        a_renewal_with_the_wrong_old_token_changes_nothing: AnyTokenRenewed;
        a_renewal_keeps_the_account: RenewalDropsAccount;
        a_new_sign_in_wins_over_an_earlier_renewal: RenewalBeatsSignIn;
    });
    cases
}

/// How the rule failed on a store with this fault, if it did.
fn failure(case: &Case, fault: Fault) -> Option<String> {
    let files = BrokenFiles::new(fault, case.backup);
    let panic = catch_unwind(AssertUnwindSafe(|| (case.run)(&files))).err()?;
    let message = panic
        .downcast::<String>()
        .map_or_else(|_| "a panic without a message".into(), |message| *message);
    Some(message)
}

#[test]
fn each_broken_store_fails_the_test_of_its_rule_and_no_other() {
    let cases = cases();
    let faults: Vec<_> = cases
        .iter()
        .flat_map(|case| case.faults.iter().map(|fault| (*fault, case.backup)))
        .collect();
    let next = AtomicUsize::new(0);
    let wrong = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while let Some(&(fault, backup)) = faults.get(next.fetch_add(1, Ordering::Relaxed))
                {
                    for case in cases.iter().filter(|case| case.backup == backup) {
                        let failure = failure(case, fault);
                        let seen = failure.as_ref().is_some_and(|message| {
                            message.starts_with(&format!("store rule broken: {}\n", case.rule))
                                && message.contains("\n  the rule: ")
                                && message.contains("\n  what the store did: ")
                        });
                        let expected = case.faults.contains(&fault);
                        if seen != expected || failure.is_some() != expected {
                            wrong
                                .lock()
                                .unwrap()
                                .push(format!("{fault:?} on {}: {failure:?}", case.rule));
                        }
                    }
                }
            });
        }
    });
    let wrong = wrong.into_inner().unwrap();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A rule that is missing from the macro would never run in an app's tests.
#[test]
fn every_rule_is_in_the_macro_and_has_a_broken_store() {
    let sources = [
        include_str!("../../store_rules/client.rs"),
        include_str!("../../store_rules/registry.rs"),
        include_str!("../../store_rules/pairing.rs"),
        include_str!("../../store_rules/credentials.rs"),
    ];
    let functions: BTreeSet<_> = sources
        .iter()
        .flat_map(|source| source.lines())
        .filter_map(|line| line.strip_prefix("pub fn ")?.split('<').next())
        .collect();
    let listed: Vec<_> = include_str!("../../store_rules/mod.rs")
        .split("@each $files;\n")
        .skip(1)
        .flat_map(|list| list.split('}').next().unwrap().split(','))
        .map(str::trim)
        .filter(|rule| !rule.is_empty())
        .collect();
    assert_eq!(listed.len(), functions.len());
    assert_eq!(listed.into_iter().collect::<BTreeSet<_>>(), functions);
    let cases = cases();
    assert_eq!(
        cases.iter().map(|case| case.rule).collect::<BTreeSet<_>>(),
        functions
    );
}

/// The published tests can't make a write fail, so this example of a store is
/// tested here for what it must do then.
#[test]
fn a_renewal_that_could_not_be_written_is_saved_later_unless_someone_signed_in() {
    use fed_core::rdv::AccountSigningKeyPin;

    for signed_in_again in [false, true] {
        let files = TestFiles::new(Backup::Never);
        let store = files.open();
        // {"account_id":"example"}
        let token = |seal: &str| format!("eyJhY2NvdW50X2lkIjoiZXhhbXBsZSJ9.{seal}");
        let pin = AccountSigningKeyPin {
            key_id: "example-key".into(),
            ed25519_pubkey_hex: "11".repeat(32),
        };
        let sql = |sql| store.connection().unwrap().execute_batch(sql).unwrap();
        store.publish_sign_in(token("first"), pin.clone()).unwrap();
        sql("CREATE TRIGGER disk_full BEFORE UPDATE ON sign_in
             BEGIN SELECT RAISE(ABORT, 'disk full'); END");
        assert!(store.renew(&token("first"), token("renewed")).is_err());
        assert!(store.persist_renewal().is_err());
        assert_eq!(store.renewal_token().unwrap(), token("first"));
        sql("DROP TRIGGER disk_full");
        let expected = if signed_in_again {
            store.publish_sign_in(token("second"), pin).unwrap();
            token("second")
        } else {
            token("renewed")
        };
        store.persist_renewal().unwrap();
        drop(store);
        assert_eq!(files.open().renewal_token().unwrap(), expected);
    }
}

/// The person restores the app's files, and with them the same device key, from
/// yesterday's backup. The app then gives out numbers that it had used after the
/// backup. The computer knows those changes by incarnation and number, so a new
/// change must never look like one of them.
#[test]
fn a_restored_store_never_makes_a_change_that_it_made_before() {
    let files = TestFiles::new(Backup::Possible);
    let peer = crate::PeerEpoch {
        fingerprint: "computer".into(),
        incarnation: "incarnation".into(),
        ledger_epoch: "epoch".into(),
    };
    let change = |store: &SqliteStore| {
        let effect = EffectRef {
            incarnation: store.local_identity().unwrap().incarnation,
            seq: store.next_sequence().unwrap(),
        };
        store
            .record_intent(&peer, &effect, "module", "change")
            .unwrap();
        (effect.incarnation, effect.seq)
    };
    let mut made: BTreeSet<_> = (0..3).map(|_| change(&files.open())).collect();
    let backup = std::fs::read(files.path()).unwrap();
    for _ in 0..3 {
        let store = files.open();
        made.extend((0..3).map(|_| change(&store)));
    }
    std::fs::write(files.path(), backup).unwrap();
    let store = files.open();
    for _ in 0..12 {
        let effect = change(&store);
        assert!(made.insert(effect.clone()), "{effect:?} was made before");
    }
}

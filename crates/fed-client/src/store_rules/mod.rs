//! The tests that an app's own store must pass (cargo feature `store-tests`).
//!
//! A change on a computer runs exactly once only if the app's store keeps what
//! the traits [`ClientStore`], [`RegistryStore`], [`RemotePairingStore`] and
//! [`CredentialStore`] demand. Each function here tests one of these rules
//! against your store, and [`store_tests!`](crate::store_tests) makes one
//! `#[test]` of each. A failure names the broken rule and says what the store
//! did.
//!
//! Turn the feature on for your tests only:
//!
//! ```toml
//! [dev-dependencies]
//! cortexkit-fed-client = { version = "…", features = ["store-tests"] }
//! ```
//!
//! Then say how your store is opened, once per kind of store. One type can
//! have several of the traits; if yours are split over several types, write one
//! [`StoreFiles`] for each.
//!
//! ```ignore
//! struct Files(tempfile::TempDir);
//!
//! impl StoreFiles for Files {
//!     type Store = MyStore;
//!     fn open(&self) -> Arc<MyStore> {
//!         Arc::new(MyStore::open(self.0.path()).unwrap())
//!     }
//! }
//!
//! fn files() -> Files {
//!     Files(tempfile::tempdir().unwrap())
//! }
//!
//! // `RestorableClientStore` if a backup can bring the files back; see `ClientStore`.
//! cortexkit_fed_client::store_tests!(ClientStore, files());
//! cortexkit_fed_client::store_tests!(RegistryStore, files());
//! cortexkit_fed_client::store_tests!(RemotePairingStore, files());
//! cortexkit_fed_client::store_tests!(CredentialStore, files());
//! ```
//!
//! # What these tests can't see
//!
//! They use only the public traits, so they can't cut the power or make a disk
//! fail. Your store must also keep these rules, which no function here covers:
//!
//! - A write is on the disk, not only handed to the operating system, before it
//!   is reported as done. Reopening the store in one process can't tell the two
//!   apart.
//! - A read never shows a write that isn't finished, and gives an error when it
//!   can't establish its answer.
//! - Everything that the traits call atomic, such as a snapshot of the device
//!   list or a removal, is still all or nothing when the process dies halfway.
//! - `begin_pairing` and the grant never see half of one another when they run
//!   at the same time, and readers never see half of a sign-in.
//! - After a renewal that couldn't be saved, `persist_renewal` saves exactly
//!   that token, and a newer sign-in discards it.
//! - If the token and the account's key are kept in two places, the binding
//!   from [`credential_pin_digest`](crate::credential_pin_digest) is checked
//!   before a token is used.
//! - `renewal_blocked` is true while a started enrollment is waiting.
//! - A store that is tested as `ClientStore` and not as `RestorableClientStore`
//!   really is out of reach of every backup.
//! - The store starts empty when the device gets a new key, and it forgets only
//!   what [`ClientStore`] allows.

use std::{fmt::Display, sync::Arc};

use fed_core::identity::{DeviceKeypair, PublicKey};

use crate::{
    control::RegistryStore, remote_pairing::RemotePairingStore, ClientStore, CredentialStore,
    PeerEpoch, StoreError,
};

mod client;
mod credentials;
mod pairing;
mod registry;

pub use client::*;
pub use credentials::*;
pub use pairing::*;
pub use registry::*;

/// The files of one store under test.
///
/// Each test gets its own value from the expression given to
/// [`store_tests!`](crate::store_tests), and the files must be new and empty.
pub trait StoreFiles {
    /// The store under test.
    type Store;

    /// Open the store on these files, as a newly started app would.
    ///
    /// A test calls this several times to see what the store has really saved.
    /// It drops the store before each further call, so the store must close its
    /// files when the last [`Arc`] is dropped. Keep nothing of the store in
    /// memory for the next call.
    fn open(&self) -> Arc<Self::Store>;
}

/// One rule under test, for the words of a failure.
struct Rule {
    name: &'static str,
    text: &'static str,
}

impl Rule {
    fn broken(&self, did: impl Display) -> ! {
        panic!(
            "store rule broken: {}\n  the rule: {}\n  what the store did: {did}",
            self.name, self.text
        )
    }

    fn check(&self, held: bool, did: impl FnOnce() -> String) {
        if !held {
            self.broken(did());
        }
    }

    /// The result of a call that has no reason to fail.
    fn ok<T>(&self, call: &str, result: Result<T, StoreError>) -> T {
        result.unwrap_or_else(|error| self.broken(format!("`{call}` failed: {error}")))
    }
}

/// The keys of the two computers in the rules for `ClientStore`, always the same.
///
/// A store that keeps answers only of paired computers pairs these two in
/// [`StoreFiles::open`].
pub fn computer_keys() -> [PublicKey; 2] {
    ["0a", "0b"].map(|byte| PublicKey::from_hex(&byte.repeat(32)).expect("32 bytes are a key"))
}

/// Two computers that differ in everything.
fn computers() -> [PeerEpoch; 2] {
    let [a, b] = computer_keys();
    [("a", a), ("b", b)].map(|(name, key)| PeerEpoch {
        fingerprint: key.fingerprint(),
        incarnation: format!("computer-{name}-incarnation"),
        ledger_epoch: format!("computer-{name}-epoch"),
    })
}

fn new_key() -> PublicKey {
    DeviceKeypair::generate()
        .expect("the operating system gives random numbers")
        .public()
}

/// Make one `#[test]` of each rule for one kind of store.
///
/// The first argument is the trait: `ClientStore`, `RegistryStore`,
/// `RemotePairingStore` or `CredentialStore`. A [`ClientStore`](crate::ClientStore)
/// that a backup can bring back is `RestorableClientStore` instead; the trait's
/// documentation says how to tell. The second is an expression that
/// gives a new [`StoreFiles`](crate::store_rules::StoreFiles); it is evaluated
/// once per test. The tests of `RemotePairingStore` also need `RegistryStore`
/// on the same store, because a removal by the account ends a pairing.
///
/// The test names differ between the four traits, so all can stand in one
/// module.
#[macro_export]
macro_rules! store_tests {
    (ClientStore, $files:expr) => {
        $crate::store_tests! { @each $files;
            the_identity_stays_the_same_after_a_reopen,
        }
        $crate::store_tests! { @any_client_store $files }
    };
    (RestorableClientStore, $files:expr) => {
        $crate::store_tests! { @each $files;
            the_incarnation_is_a_new_one_after_every_reopen,
            a_change_of_an_earlier_open_stays_open_under_its_own_identity,
            earlier_watermarks_report_every_earlier_incarnation,
        }
        $crate::store_tests! { @any_client_store $files }
    };
    (@any_client_store $files:expr) => {
        $crate::store_tests! { @each $files;
            the_identity_has_the_form_that_computers_accept,
            a_sequence_number_is_never_given_twice,
            threads_never_get_the_same_sequence_number,
            a_catalog_generation_is_never_given_twice,
            an_intent_is_there_after_a_reopen,
            a_change_is_found_only_by_its_own_identity,
            open_changes_are_listed_in_order,
            open_changes_belong_to_one_computer,
            has_unsettled_says_whether_a_change_is_open,
            an_outcome_is_there_after_a_reopen,
            a_settled_change_never_changes_its_outcome,
            settling_twice_the_same_way_changes_nothing,
            settling_an_unknown_change_is_a_conflict,
            the_sentinel_is_the_highest_recorded_change_of_an_epoch,
            a_poison_stays,
            a_poison_counts_for_one_computer_and_one_epoch,
            the_watermark_stops_at_the_first_open_change,
            a_saved_computer_is_there_after_a_reopen,
        }
    };
    (RegistryStore, $files:expr) => {
        $crate::store_tests! { @each $files;
            a_device_list_is_there_after_a_reopen,
            a_snapshot_replaces_the_list,
            a_row_belongs_to_one_account,
            a_delta_touches_one_row,
            a_removed_computer_stays_removed,
            a_new_enrollment_lifts_a_removal,
            only_a_newer_enrollment_lifts_a_removal,
            a_contradicting_removal_leaves_the_computer_removed,
            a_removal_ends_the_saved_pairing,
            a_removal_delivered_again_changes_nothing,
            a_removal_that_arrives_late_still_ends_the_pairing,
            a_removal_keeps_the_record_of_changes,
            a_removal_ends_when_another_account_names_the_computer,
            an_account_change_ends_no_other_removal,
            a_removal_counts_in_every_account,
        }
    };
    (RemotePairingStore, $files:expr) => {
        $crate::store_tests! { @each $files;
            a_pairing_record_is_there_after_a_reopen,
            a_new_start_replaces_the_previous_record,
            a_pairing_record_belongs_to_one_computer,
            a_pairing_record_is_replaced_only_if_it_is_the_expected_one,
            a_batch_start_leaves_a_known_computer_alone,
            a_batch_start_is_saved_for_an_unknown_computer,
            a_batch_start_refuses_a_removed_computer,
            a_removed_computer_gets_no_new_pairing_record,
            a_grant_saves_the_key_and_deletes_the_receipt,
            a_grant_needs_the_exact_unexpired_receipt,
            a_grant_for_a_removed_computer_changes_nothing,
            a_grant_without_a_machine_name_leaves_none,
            a_machine_name_from_a_hello_is_kept_once,
            a_removal_ends_an_unfinished_pairing,
            a_removal_ends_a_granted_pairing,
            a_removal_delivered_again_keeps_a_newer_grant,
        }
    };
    (CredentialStore, $files:expr) => {
        $crate::store_tests! { @each $files;
            a_sign_in_is_there_after_a_reopen,
            a_new_sign_in_replaces_the_token_and_the_account,
            a_renewal_is_there_after_a_reopen,
            a_renewal_with_the_wrong_old_token_changes_nothing,
            a_renewal_keeps_the_account,
            a_new_sign_in_wins_over_an_earlier_renewal,
        }
    };
    (@each $files:expr; $($rule:ident,)*) => {
        $(
            #[test]
            fn $rule() {
                $crate::store_rules::$rule(&$files);
            }
        )*
    };
}

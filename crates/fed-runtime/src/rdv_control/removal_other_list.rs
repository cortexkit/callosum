use std::sync::Arc;

use cortexkit_store::StoreError;

use crate::{roster::RemovalOtherSnapshot, store::removal_other::RemovalOtherDeviceList};

use super::Shared;

type ObservedList = (Arc<RemovalOtherSnapshot>, RemovalOtherDeviceList);

impl Shared {
    /// Read the account list for the sign-in being checked by the caller.
    /// The returned marker can be passed back to the roster's commit guard.
    pub fn removal_other_account_list(
        &self,
        account: &str,
    ) -> Result<Option<ObservedList>, StoreError> {
        self.read_removal_other_account_list(|binding| {
            self.store.removal_other_device_list_for(account, binding)
        })
    }

    pub(super) fn read_removal_other_account_list(
        &self,
        mut read: impl FnMut(&str) -> Result<Option<RemovalOtherDeviceList>, StoreError>,
    ) -> Result<Option<ObservedList>, StoreError> {
        for _ in 0..2 {
            let Some(before) = self.roster.removal_other_snapshot() else {
                return Ok(None);
            };
            let list = read(before.binding());
            // SQLite is read without holding the marker lock. Discard the
            // result if a reconnect or a replacement snapshot raced the read.
            if self
                .roster
                .removal_other_snapshot()
                .is_some_and(|after| Arc::ptr_eq(&before, &after))
            {
                return list.map(|list| list.map(|list| (before, list)));
            }
        }
        Ok(None)
    }
}

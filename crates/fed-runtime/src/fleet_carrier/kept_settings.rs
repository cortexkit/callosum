use std::{collections::BTreeMap, sync::Arc, time::Duration};

use cortexkit_fleet_records::{bucket_key, Record};
use sha2::{Digest, Sha256};

use super::{
    inventory::decide,
    keybook::FleetKeyBook,
    protocol::{decode_record, Decision},
    Bucket, BucketEntry, BucketWriteError, FleetBucket, FleetCarrier, FleetLease,
};
use crate::{
    blocking::run_blocking,
    store::{FleetSetting, FleetSettingRank},
};

#[derive(Clone)]
pub(super) struct SettingSlot {
    revision: u64,
    rank: Option<FleetSettingRank>,
}

impl SettingSlot {
    pub(super) fn follow(slots: &mut BTreeMap<String, Self>, fleet: &str, entry: &BucketEntry) {
        if let Some(bytes) = &entry.bytes {
            slots.insert(
                entry.key.clone(),
                Self {
                    revision: entry.revision,
                    rank: setting_rank(fleet, &entry.key, bytes),
                },
            );
        } else {
            slots.remove(&entry.key);
        }
    }
}

fn setting_rank(fleet: &str, key: &str, container: &[u8]) -> Option<FleetSettingRank> {
    let record = decode_record(container)?;
    let Record::Setting(setting) = &record else {
        return None;
    };
    if setting.fleet_id != fleet || bucket_key(&record).ok()?.as_str() != key {
        return None;
    }
    let digest = Sha256::digest(record.canonical_bytes().ok()?).into();
    Some(FleetSettingRank(
        setting.generation,
        setting.id.clone(),
        digest,
    ))
}

impl FleetCarrier {
    pub(super) async fn drive_kept_settings(self: &Arc<Self>) {
        let Some(bucket) = &self.bucket else { return };
        let mut standing = self.store.management_signals.subscribe_shared_permissions();
        loop {
            standing.borrow_and_update();
            let result = if let Some(lease) = self.active() {
                tokio::select! {
                    biased;
                    () = lease.cancelled.cancelled() => continue,
                    _ = standing.changed() => continue,
                    result = self.put_back_settings(&lease, bucket.as_ref()) => result,
                }
            } else {
                Ok(())
            };
            let delay = match result {
                Ok(()) => Duration::from_secs(3600),
                Err(error) => {
                    tracing::debug!(target: "runtime", %error, "putting back shared settings awaits retry");
                    Duration::from_secs(30)
                }
            };
            tokio::select! {
                () = self.settings_republish.notified() => {},
                _ = standing.changed() => {},
                () = tokio::time::sleep(delay) => {},
            }
        }
    }

    /// Keep observations before delivery coalesces updates of the same key. This
    /// copy is for another hub, not evidence that any guard has caught up.
    pub(super) fn remember_settings<'a>(
        &self,
        lease: &FleetLease,
        book: &FleetKeyBook,
        recheck: bool,
        entries: impl Iterator<Item = (&'a str, &'a [u8])>,
    ) -> Result<(), String> {
        let mut entries = entries.peekable();
        if !recheck && entries.peek().is_none() {
            return Ok(());
        }
        if self
            .store
            .outside_shared_permissions()
            .map_err(|error| error.to_string())?
        {
            return Ok(());
        }
        let now = fed_core::time::now_ms();
        let judge = |bytes: &[u8]| decide(lease, book, now, &self.machine, bytes).0;
        let mut observed = Vec::new();
        let mut rejected = Vec::new();
        if recheck {
            for mut row in self
                .store
                .fleet_kept_settings(&lease.id, true)
                .map_err(|error| error.to_string())?
            {
                match judge(&row.container) {
                    Decision::Deliver(_) => {
                        row.signature_verified = true;
                        observed.push(row);
                    }
                    Decision::Hold(_) => {}
                    Decision::Drop(_) | Decision::Ignore(_) => rejected.push(row),
                }
            }
        }
        for (key, bytes) in entries {
            if lease.cancelled.is_cancelled() {
                return Ok(());
            }
            let Some(rank) = setting_rank(&lease.id, key, bytes) else {
                continue;
            };
            let verified = match judge(bytes) {
                Decision::Deliver(_) => true,
                Decision::Hold(_) => false,
                Decision::Drop(_) | Decision::Ignore(_) => continue,
            };
            observed.push(FleetSetting {
                key: key.into(),
                rank,
                signature_verified: verified,
                container: bytes.to_vec(),
            });
        }
        if observed.is_empty() && rejected.is_empty() {
            return Ok(());
        }
        let result = self.while_current(lease, || {
            self.store
                .fleet_keep_settings(&lease.id, &observed, &rejected)
        });
        if result.transpose().map_err(|error| error.to_string())? == Some(true) {
            self.settings_republish.notify_one();
        }
        Ok(())
    }

    pub(super) async fn put_back_settings(
        self: &Arc<Self>,
        lease: &FleetLease,
        bucket: &dyn FleetBucket,
    ) -> Result<(), String> {
        let (cut, link, slots) = {
            let held = self.hub_keys.lock().unwrap_or_else(|p| p.into_inner());
            let Some(held) = held.as_ref().filter(|held| held.settings_checked) else {
                return Ok(());
            };
            let Some(link) = held.link.clone() else {
                return Ok(());
            };
            (held.cut, link, held.settings.clone())
        };
        let store = self.store.clone();
        let fleet = lease.id.clone();
        let kept = run_blocking("read kept settings", move || {
            if store.outside_shared_permissions()? {
                return Ok(Vec::new());
            }
            store.fleet_kept_settings(&fleet, false)
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?;
        let mut raced = false;
        for row in kept {
            if !self.is_current(lease)
                || self.followed_cut() != Some(cut)
                || bucket.link(&lease.id).as_ref() != Some(&link)
            {
                break;
            }
            let result = match slots.get(&row.key) {
                None => {
                    bucket
                        .create(&lease.id, Bucket::Records, &row.key, row.container)
                        .await
                }
                Some(slot)
                    if row.signature_verified
                        && slot.rank.as_ref().is_some_and(|rank| &row.rank > rank) =>
                {
                    bucket
                        .update(
                            &lease.id,
                            Bucket::Records,
                            &row.key,
                            row.container,
                            slot.revision,
                        )
                        .await
                }
                Some(_) => continue,
            };
            match result {
                Ok(()) => {}
                Err(BucketWriteError::Race) => raced = true,
                Err(error) => return Err(error.to_string()),
            }
        }
        // The next watch update (or the backstop) enables another pass. A retry
        // in this pass would still use the revision of the old reading.
        if raced {
            Err(BucketWriteError::Race.to_string())
        } else {
            Ok(())
        }
    }
}

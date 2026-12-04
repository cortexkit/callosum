use super::*;
use std::collections::{HashSet, VecDeque};

#[derive(Default)]
pub(super) struct Arbiter(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    devices: HashSet<PublicKey>,
    targets: HashMap<(PublicKey, [u8; 32]), Option<batch::BatchId>>,
    prompts: HashMap<PublicKey, VecDeque<Instant>>,
}

pub(super) struct DeviceLease(Arc<Mutex<State>>, PublicKey);

impl Drop for DeviceLease {
    fn drop(&mut self) {
        self.0.lock().unwrap().devices.remove(&self.1);
    }
}

pub(super) struct TargetLease(Arc<Mutex<State>>, (PublicKey, [u8; 32]));

impl Drop for TargetLease {
    fn drop(&mut self) {
        self.0.lock().unwrap().targets.remove(&self.1);
    }
}

impl Arbiter {
    pub(super) fn device(&self, key: PublicKey) -> Option<DeviceLease> {
        self.0
            .lock()
            .unwrap()
            .devices
            .insert(key)
            .then(|| DeviceLease(self.0.clone(), key))
    }

    pub(super) fn prompt(&self, lease: &DeviceLease) -> bool {
        let now = Instant::now();
        let mut state = self.0.lock().unwrap();
        state.prompts.retain(|_, times| {
            times.retain(|time| now.duration_since(*time) < Duration::from_secs(3600));
            !times.is_empty()
        });
        let times = state.prompts.entry(lease.1).or_default();
        if times.len() >= 3 {
            return false;
        }
        times.push_back(now);
        true
    }

    pub(super) fn target(
        &self,
        control: &Control,
        batch: Option<batch::BatchId>,
    ) -> Option<TargetLease> {
        use std::{collections::hash_map::Entry, sync::atomic::Ordering};
        let key = (control.key, control.session);
        let mut state = self.0.lock().unwrap();
        let Entry::Vacant(slot) = state.targets.entry(key) else {
            return None;
        };
        if control.ambiguous_open.load(Ordering::Acquire)
            || control.unanswered_open.swap(true, Ordering::AcqRel)
        {
            return None;
        }
        slot.insert(batch);
        Some(TargetLease(self.0.clone(), key))
    }

    pub(super) fn batch(&self, control: &Control) -> Option<batch::BatchId> {
        self.0
            .lock()
            .unwrap()
            .targets
            .get(&(control.key, control.session))
            .copied()
            .flatten()
    }
}

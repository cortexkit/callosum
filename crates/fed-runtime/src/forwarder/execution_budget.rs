use std::sync::{Arc, Mutex};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// An execution budget shared by all session forwarders for a peer's static key.
///
/// Tokio's semaphore owns the ordinary permits. If a replacement session has
/// a lower limit, the mutex tracks how many permits still need to be removed
/// as existing calls finish.
///
/// Only calls with an execution deadline may hold these permits. Subscriptions
/// can outlive any deadline, so they use the separate `max_subscriptions`
/// budget; taking an execution permit for each watch could starve unary calls.
pub(crate) struct ExecutionBudget {
    slots: Arc<Semaphore>,
    resize: Mutex<ExecutionResize>,
}

struct ExecutionResize {
    target_capacity: usize,
    semaphore_capacity: usize,
    share_permits: usize,
    pending_introductions: usize,
    presence_answer_in_use: bool,
}

impl ExecutionBudget {
    pub(crate) fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            slots: Arc::new(Semaphore::new(capacity)),
            resize: Mutex::new(ExecutionResize {
                target_capacity: capacity,
                semaphore_capacity: capacity,
                share_permits: 0,
                pending_introductions: 0,
                presence_answer_in_use: false,
            }),
        })
    }

    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<ExecutionPermit> {
        self.try_acquire_for_pure(false)
    }

    /// An admitted introduction holds an ordinary slot until the local
    /// question gets an answer. If all slots are occupied, reserve one extra
    /// slot only for the in-process presence answer, not for new module work.
    pub(super) fn try_acquire_for_pure(
        self: &Arc<Self>,
        presence_answer: bool,
    ) -> Option<ExecutionPermit> {
        let mut resize = self.resize.lock().unwrap_or_else(|p| p.into_inner());
        let (permit, role) = match Arc::clone(&self.slots).try_acquire_owned() {
            Ok(permit) => (Some(permit), Role::Ordinary),
            Err(_)
                if presence_answer
                    && resize.pending_introductions > 0
                    && !resize.presence_answer_in_use =>
            {
                resize.presence_answer_in_use = true;
                (None, Role::PresenceAnswer)
            }
            Err(_) => return None,
        };
        Some(ExecutionPermit {
            budget: Arc::clone(self),
            permit,
            role,
        })
    }

    pub(crate) fn try_acquire_share(self: &Arc<Self>) -> Option<ExecutionPermit> {
        let mut resize = self.resize.lock().unwrap_or_else(|p| p.into_inner());
        if self.slots.available_permits() < 2
            || resize.share_permits >= fed_core::share::SHARE_PERMITS_MAX
        {
            return None;
        }
        let permit = Arc::clone(&self.slots).try_acquire_owned().ok()?;
        resize.share_permits += 1;
        Some(ExecutionPermit {
            budget: Arc::clone(self),
            permit: Some(permit),
            role: Role::Share,
        })
    }

    pub(crate) fn resize(&self, capacity: usize) {
        let mut resize = self.resize.lock().unwrap_or_else(|p| p.into_inner());
        resize.target_capacity = capacity;
        if capacity < resize.semaphore_capacity {
            let requested = resize.semaphore_capacity - capacity;
            let forgotten = self.slots.forget_permits(requested);
            resize.semaphore_capacity -= forgotten;
        } else if capacity > resize.semaphore_capacity {
            let added = capacity - resize.semaphore_capacity;
            self.slots.add_permits(added);
            resize.semaphore_capacity = capacity;
        }
    }

    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.slots.available_permits()
    }
}

enum Role {
    Ordinary,
    Share,
    Introduction,
    PresenceAnswer,
}

pub(crate) struct ExecutionPermit {
    budget: Arc<ExecutionBudget>,
    permit: Option<OwnedSemaphorePermit>,
    role: Role,
}

impl ExecutionPermit {
    pub(super) fn mark_introduction(&mut self) {
        debug_assert!(matches!(self.role, Role::Ordinary));
        let mut resize = self.budget.resize.lock().unwrap_or_else(|p| p.into_inner());
        resize.pending_introductions += 1;
        self.role = Role::Introduction;
    }
}

impl Drop for ExecutionPermit {
    fn drop(&mut self) {
        let mut resize = self.budget.resize.lock().unwrap_or_else(|p| p.into_inner());
        match self.role {
            Role::Ordinary => {}
            Role::Share => resize.share_permits -= 1,
            Role::Introduction => resize.pending_introductions -= 1,
            Role::PresenceAnswer => resize.presence_answer_in_use = false,
        }
        if let Some(permit) = self.permit.take() {
            if resize.semaphore_capacity > resize.target_capacity {
                permit.forget();
                resize.semaphore_capacity -= 1;
            } else {
                drop(permit);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn introduction_can_lend_only_one_slot_and_only_while_pending() {
        let budget = ExecutionBudget::new(1);
        let mut introduction = budget.try_acquire().unwrap();
        assert!(budget.try_acquire_for_pure(true).is_none());
        introduction.mark_introduction();
        let answer = budget.try_acquire_for_pure(true).unwrap();
        assert!(budget.try_acquire_for_pure(true).is_none());
        assert!(budget.try_acquire().is_none());
        drop(answer);
        assert!(budget.try_acquire_for_pure(true).is_some());
        drop(introduction);
        let answer = budget.try_acquire_for_pure(true).unwrap();
        assert!(budget.try_acquire_for_pure(true).is_none());
        drop(answer);
        assert_eq!(budget.available_permits(), 1);
    }
}

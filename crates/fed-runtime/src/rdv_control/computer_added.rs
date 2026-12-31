use super::{blocking_control_unit, ControlError, Shared};
use crate::runtime::computer_approval::{self, Delivery};
use cortexkit_fed_client::approvals::computer_statements;
use fed_core::{
    rdv::{ComputerAdded, ComputerAddedState},
    time::now_ms,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::Notify, time::Instant};
use tokio_util::sync::CancellationToken;

const RETRIES_S: [u64; 4] = [5, 30, 120, 600];
const MAX_PENDING: usize = 256;
type Request = (String, String);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Attempt {
    due: Instant,
    retries: usize,
}

impl Attempt {
    fn advance(&mut self, now: Instant) -> bool {
        let Some(delay) = RETRIES_S.get(self.retries) else {
            return false;
        };
        self.due = now + Duration::from_secs(*delay);
        self.retries += 1;
        true
    }
}

struct Session {
    stop: CancellationToken,
    pending: Mutex<BTreeMap<Option<Request>, Attempt>>,
    wake: Notify,
}

#[derive(Default)]
pub(super) struct Fetcher(Mutex<Option<Arc<Session>>>);

impl Fetcher {
    pub(super) fn connected(&self, shared: &Arc<Shared>) {
        self.disconnected();
        let session = Arc::new(Session {
            stop: shared.shutdown.child_token(),
            pending: Mutex::new(BTreeMap::from([(
                None,
                Attempt {
                    due: Instant::now(),
                    retries: 0,
                },
            )])),
            wake: Notify::new(),
        });
        *crate::lock_poison::lock(&self.0) = Some(Arc::clone(&session));
        tokio::spawn(run(Arc::clone(shared), session));
    }

    pub(super) fn disconnected(&self) {
        if let Some(session) = crate::lock_poison::lock(&self.0).take() {
            session.stop.cancel();
        }
    }

    fn notice(&self, binding: &str, request: String, cancelled: bool) {
        let session = crate::lock_poison::lock(&self.0);
        let Some(session) = session.as_ref() else {
            return;
        };
        let mut pending = crate::lock_poison::lock(&session.pending);
        let key = Some((binding.to_owned(), request));
        if cancelled {
            pending.remove(&key);
        } else if pending.len() < MAX_PENDING || pending.contains_key(&key) {
            pending.insert(
                key,
                Attempt {
                    due: Instant::now(),
                    retries: 0,
                },
            );
        }
        session.wake.notify_one();
    }
}

impl Drop for Fetcher {
    fn drop(&mut self) {
        self.disconnected();
    }
}

pub(super) async fn on_notice(
    shared: &Arc<Shared>,
    fetcher: &Fetcher,
    binding: Option<&str>,
    notice: ComputerAdded,
) -> Result<bool, ControlError> {
    if notice.add.state == ComputerAddedState::Other {
        return Ok(true);
    }
    let Some(binding) = binding else {
        return Ok(false);
    };
    let request = notice.add.request_id.clone();
    let cancelled = notice.add.state == ComputerAddedState::Cancelled;
    if cancelled {
        let store = Arc::clone(&shared.store);
        let binding = binding.to_owned();
        let saved = blocking_control_unit(move || {
            if store
                .enrollment_field("account_id")?
                .and_then(|account| account.as_str().map(str::to_owned))
                .as_deref()
                != Some(&notice.add.account)
            {
                return Ok(false);
            }
            store.computer_approvals_cancel_request(&binding, &notice.add.request_id, now_ms)?;
            Ok::<_, cortexkit_store::StoreError>(true)
        })
        .await?;
        if !saved
            .map_err(|_| ControlError::Protocol("could not end the computer approval".into()))?
        {
            return Ok(false);
        }
    }
    fetcher.notice(binding, request, cancelled);
    Ok(true)
}

async fn run(shared: Arc<Shared>, session: Arc<Session>) {
    let mut not_before = Instant::now();
    loop {
        let next = crate::lock_poison::lock(&session.pending)
            .values()
            .map(|a| a.due)
            .min();
        let wait = async {
            if let Some(next) = next {
                tokio::time::sleep_until(next.max(not_before)).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            biased;
            () = session.stop.cancelled() => return,
            () = session.wake.notified() => continue,
            () = wait => {},
        }
        let now = Instant::now();
        let mut due: Vec<_> = crate::lock_poison::lock(&session.pending)
            .iter()
            .filter(|(_, attempt)| attempt.due <= now)
            .map(|(request, attempt)| (request.clone(), *attempt))
            .collect();
        let already_here = known_requests(&shared, &due).await;
        {
            let mut pending = crate::lock_poison::lock(&session.pending);
            due.retain(|(request, attempt)| {
                if pending.get(request) != Some(attempt) {
                    return false;
                }
                if request.as_ref().is_some_and(|id| already_here.contains(id)) {
                    pending.remove(request);
                    return false;
                }
                true
            });
        }
        if due.is_empty() {
            continue;
        }
        let result = tokio::select! {
            biased;
            () = session.stop.cancelled() => return,
            result = fetch(&shared, &session.stop) => result,
        };
        let found = known_requests(&shared, &due).await;
        let now = Instant::now();
        if let Err(Some(retry)) = result {
            not_before = now
                .checked_add(retry)
                .unwrap_or(now + Duration::from_secs(u32::MAX.into()));
        }
        let mut pending = crate::lock_poison::lock(&session.pending);
        for (request, attempt) in due {
            let Some(current) = pending
                .get_mut(&request)
                .filter(|current| **current == attempt)
            else {
                continue;
            };
            let complete = match &request {
                None => result.is_ok(),
                Some(id) => found.contains(id),
            };
            if complete || !current.advance(now) {
                pending.remove(&request);
            }
        }
    }
}

async fn known_requests(shared: &Shared, due: &[(Option<Request>, Attempt)]) -> Vec<Request> {
    let requests: Vec<_> = due.iter().filter_map(|(id, _)| id.clone()).collect();
    if requests.is_empty() {
        return requests;
    }
    let store = Arc::clone(&shared.store);
    blocking_control_unit(move || {
        requests
            .into_iter()
            .filter(|(binding, request)| {
                store
                    .computer_approval_has_request(binding, request)
                    .is_ok_and(|found| found)
            })
            .collect()
    })
    .await
    .unwrap_or_default()
}

async fn fetch(shared: &Arc<Shared>, stop: &CancellationToken) -> Result<(), Option<Duration>> {
    let Some(config) = shared.profile.rendezvous.as_ref() else {
        return Err(None);
    };
    let Ok(bearer) = shared.secrets().and_then(|secrets| secrets.token()) else {
        return Err(None);
    };
    let bundles = tokio::select! {
        () = stop.cancelled() => return Err(None),
        result = computer_statements::fetch(config, &bearer) => result,
    };
    let bundles = bundles.map_err(|error| match error {
        cortexkit_fed_client::approvals::ApprovalError::Refused(refused) => {
            refused.retry_after_s.map(Duration::from_secs)
        }
        _ => None,
    })?;
    if bundles.is_empty() {
        return Ok(());
    }
    let shared = Arc::clone(shared);
    let stop = stop.clone();
    let complete = blocking_control_unit(move || {
        let mut complete = true;
        for bundle in bundles {
            if stop.is_cancelled() {
                return false;
            }
            if matches!(
                computer_approval::receive(&shared, &bundle, None),
                Err(_) | Ok(Delivery::Unavailable)
            ) {
                complete = false;
            }
        }
        complete
    })
    .await
    .unwrap_or(false);
    complete.then_some(()).ok_or(None)
}

#[test]
fn computer_added_attempts_follow_the_bounded_schedule() {
    let mut now = Instant::now();
    let mut attempt = Attempt {
        due: now,
        retries: 0,
    };
    for delay in [5, 30, 2 * 60, 10 * 60] {
        assert!(attempt.advance(now));
        assert_eq!(attempt.due - now, Duration::from_secs(delay));
        now = attempt.due;
    }
    assert!(!attempt.advance(now));
}

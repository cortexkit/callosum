//! Notices to the person of this computer, which Agent Coordination shows.
//!
//! A notice is saved before it is posted and stays saved until Agent Coordination took it.
//! Each tells of something that the person may not have done themselves, such as a new
//! approval key, and it happens most often in the seconds after a start, when Agent
//! Coordination may not be running yet.

use std::{sync::Arc, time::Duration};

use futures_util::future::join_all;
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

use crate::{
    blocking::run_blocking,
    config_consent::{ManagementService, ModuleService, ServiceError},
    store::FedStore,
};

/// The module id of Agent Coordination.
pub const AGENT_COORDINATION: &str = "prefrontal";

/// Agent Coordination's entry in the list of modules. `None` while it has none.
pub type Registration = tokio::sync::watch::Receiver<Option<Value>>;

const POST_TIMEOUT: Duration = Duration::from_secs(5);
const TRY_AGAIN: Duration = Duration::from_secs(30);

/// How many characters `notice.post` takes in a title. It refuses a longer one,
/// and then the person hears nothing.
const MAX_TITLE: usize = 120;
/// The same for the body.
const MAX_BODY: usize = 2_000;

/// The parameters of `notice.post` for something the person should look at.
/// `text` names devices, and the name of a rented server can be long. A text that
/// doesn't fit into a title is cut there and stands whole in the body.
///
/// `client_id` stays the same when this notice is posted again. Agent Coordination then
/// knows the repeat: a notice that the person has dismissed meanwhile doesn't come back.
pub(crate) fn attention(text: &str, key: String) -> Value {
    attention_with_body(text, key, "")
}

/// Keep the notice's own instructions after the full title if the title had to be cut.
pub(crate) fn attention_with_body(text: &str, key: String, body: &str) -> Value {
    let id = uuid::Uuid::new_v4().to_string();
    let mut params = json!({"title": text, "severity": "attention", "key": key, "client_id": id});
    if text.chars().count() > MAX_TITLE {
        let start: String = text.chars().take(MAX_TITLE - 1).collect();
        params["title"] = json!(format!("{}…", start.trim_end()));
        params["body"] = if body.is_empty() {
            json!(text)
        } else {
            json!(format!("{text}\n\n{body}"))
        };
    } else if !body.is_empty() {
        params["body"] = json!(body);
    }
    params
}

/// Name the devices whose approval keys the CortexKit service took over from this module's list
/// with an update. They could approve before, so the notice says that nothing new was allowed.
///
/// The service keeps this receipt until we confirm an accepted post. A retry,
/// even after a crash, must not ring again or revive a dismissed notice.
pub async fn announce_approvers(
    service: &dyn ModuleService,
    receipt: &subc_protocol::approver::TakenOverNotice,
) -> bool {
    use sha2::{Digest, Sha256};
    let count = receipt.names.len();
    if !(1..=subc_protocol::approver::KEYS_MAX).contains(&count) || receipt.id.is_empty() {
        return false;
    }
    let names: Vec<_> = receipt
        .names
        .iter()
        .map(|name| {
            let safe = fed_core::pairing::display_safe(name);
            if safe.trim().is_empty() {
                "Unnamed device".to_owned()
            } else {
                safe
            }
        })
        .collect();
    let title = format!(
        "{} can approve settings on this computer.",
        names.join(", ")
    );
    let id = format!(
        "approvers-{}",
        hex::encode(Sha256::digest(receipt.id.as_bytes()))
    );
    let nothing_new = format!(
        "{} could do this before, too. CortexKit now keeps its own list of these devices. \
         If you don't know one, unpair it.",
        if count == 1 { "It" } else { "They" }
    );
    let mut params = json!({"severity":"attention", "client_id":id});
    if title.chars().count() <= MAX_TITLE {
        params["title"] = json!(title);
        params["body"] = json!(nothing_new);
    } else {
        // Reserve one line per device, even when all 64 names are long.
        let mut lengths: Vec<_> = names.iter().map(|name| name.chars().count()).collect();
        let mut total = lengths.iter().sum::<usize>() + count - 1;
        while total > MAX_BODY - nothing_new.chars().count() - 2 {
            let longest = lengths.iter_mut().max().expect("nonempty device list");
            *longest -= 1;
            total -= 1;
        }
        let lines: Vec<_> = names
            .into_iter()
            .zip(lengths)
            .map(|(name, limit)| {
                if name.chars().count() > limit {
                    name.chars().take(limit - 1).chain(['…']).collect()
                } else {
                    name
                }
            })
            .collect();
        params["title"] = json!("Devices that can approve settings on this computer");
        params["body"] = json!(format!("{}\n\n{nothing_new}", lines.join("\n")));
    }
    service
        .call("notice.post", params, POST_TIMEOUT)
        .await
        .is_ok()
}

/// Wait after a failed post until another one may succeed: when Agent Coordination appears
/// among the modules, else 30 seconds.
pub(crate) async fn before_trying_again(registration: &mut Registration) {
    let appears = async {
        while registration.changed().await.is_ok() {
            if registration.borrow().is_some() {
                return;
            }
        }
        // Nobody publishes the list any more, so only the time is left.
        std::future::pending().await
    };
    tokio::select! {
        () = appears => {}
        () = tokio::time::sleep(TRY_AGAIN) => {}
    }
}

/// Post a notice. If it isn't taken now, [`deliver_waiting`] posts it later. A second post is
/// harmless, because it has the same `client_id`.
pub(crate) async fn post(store: &Arc<FedStore>, service: &dyn ModuleService, notice: Value) {
    let kept = keep(store, &notice).await;
    let Err(error) = send(store, service, notice).await else {
        return;
    };
    let code = error.code.as_deref().unwrap_or("none");
    if kept {
        tracing::warn!(target: "runtime", code,
            "a notice to the person wasn't taken; it is posted again");
        store.management_signals.notice_waits();
    } else {
        tracing::warn!(target: "runtime", code,
            "a notice to the person was lost, because it could neither be posted nor saved");
    }
}

/// Save a notice for the next start or for a later try. Returns whether it is saved.
pub(crate) async fn keep(store: &Arc<FedStore>, notice: &Value) -> bool {
    let (store, notice) = (Arc::clone(store), notice.clone());
    let kept = run_blocking("keep a notice", move || store.keep_notice(&notice)).await;
    matches!(kept, Ok(Ok(())))
}

async fn send(
    store: &Arc<FedStore>,
    service: &dyn ModuleService,
    notice: Value,
) -> Result<(), ServiceError> {
    match service
        .call("notice.post", notice.clone(), POST_TIMEOUT)
        .await
    {
        Ok(_) => {}
        // Agent Coordination looked at this notice and doesn't take it. It wouldn't
        // take it later either. Any other code, such as `store_error`, means "not now".
        Err(error)
            if error
                .code
                .as_deref()
                .is_some_and(|code| code.starts_with("notice.") || code == "invalid_request") =>
        {
            tracing::warn!(target: "runtime", code = error.code.as_deref().unwrap_or("none"),
                "Agent Coordination refused a notice to the person; it is not posted again");
        }
        Err(error) => return Err(error),
    }
    let store = Arc::clone(store);
    let forgotten = run_blocking("forget a notice", move || store.forget_notice(&notice)).await;
    if !matches!(forgotten, Ok(Ok(()))) {
        tracing::warn!(target: "runtime",
            "a notice was posted, but is still saved; it is posted once more");
    }
    Ok(())
}

/// Post what is saved, at the start and after each failed post, until it was taken.
pub async fn deliver_waiting(
    store: Arc<FedStore>,
    client: Arc<dyn crate::subc::LocalManagementCall>,
    registration: Registration,
    shutdown: CancellationToken,
) {
    let service = ManagementService::new(client, AGENT_COORDINATION);
    tokio::select! {
        () = shutdown.cancelled() => {}
        () = deliver(&store, &service, registration) => {}
    }
}

pub(crate) async fn deliver(
    store: &Arc<FedStore>,
    service: &dyn ModuleService,
    mut registration: Registration,
) {
    let mut failed = store.management_signals.subscribe_waiting_notices();
    loop {
        failed.mark_unchanged();
        registration.mark_unchanged();
        // With nothing left to post, wait for the next post that fails.
        if !post_waiting(store, service).await && failed.changed().await.is_err() {
            return;
        }
        before_trying_again(&mut registration).await;
    }
}

/// Returns whether notices still wait, or may wait.
async fn post_waiting(store: &Arc<FedStore>, service: &dyn ModuleService) -> bool {
    let from = Arc::clone(store);
    let Ok(Ok(waiting)) = run_blocking("waiting notices", move || from.waiting_notices()).await
    else {
        tracing::warn!(target: "runtime",
            "could not read which notices to the person wait; they are read again");
        return true;
    };
    let posts = waiting
        .into_iter()
        .map(|notice| send(store, service, notice));
    let results = join_all(posts).await;
    let posted = results.iter().filter(|result| result.is_ok()).count();
    if posted != 0 {
        tracing::info!(target: "runtime", posted, "posted notices to the person that had waited");
    }
    posted != results.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Refuses every post until it is `up`.
    #[derive(Default)]
    struct Module {
        up: std::sync::atomic::AtomicBool,
        tried: tokio::sync::Notify,
        taken: std::sync::Mutex<Vec<Value>>,
    }

    #[async_trait::async_trait]
    impl ModuleService for Module {
        async fn call(&self, _: &str, params: Value, _: Duration) -> Result<Value, ServiceError> {
            self.tried.notify_one();
            if !self.up.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(ServiceError {
                    code: None,
                    message: "not running".into(),
                });
            }
            self.taken.lock().unwrap().push(params);
            Ok(json!({}))
        }
    }

    #[tokio::test]
    async fn takeover_names_every_device_and_repeats_the_same_post_only_until_accepted() {
        let module = Module::default();
        let receipt = subc_protocol::approver::TakenOverNotice::new(
            "one".into(),
            (0..64)
                .map(|i| format!("{i}: {}", "ü".repeat(60)))
                .collect(),
        );
        assert!(!announce_approvers(&module, &receipt).await);
        module.up.store(true, std::sync::atomic::Ordering::SeqCst);
        for _ in 0..2 {
            assert!(announce_approvers(&module, &receipt).await);
        }
        let posts = module.taken.lock().unwrap();
        assert_eq!(posts[0], posts[1]);
        assert!(posts[0]["client_id"]
            .as_str()
            .unwrap()
            .starts_with("approvers-"));
        let body = posts[0]["body"].as_str().unwrap();
        assert!(body.chars().count() <= MAX_BODY);
        let (names, nothing_new) = body.split_once("\n\n").unwrap();
        assert!(nothing_new.starts_with("They could do this before, too."));
        assert_eq!(names.lines().count(), 64);
        for (i, line) in names.lines().enumerate() {
            assert!(line.starts_with(&format!("{i}: ")) && line.ends_with('…'));
        }
    }

    #[tokio::test]
    async fn takeover_of_one_device_says_that_nothing_new_was_allowed() {
        let module = Module::default();
        module.up.store(true, std::sync::atomic::Ordering::SeqCst);
        let receipt =
            subc_protocol::approver::TakenOverNotice::new("one".into(), vec!["Pocket".into()]);
        assert!(announce_approvers(&module, &receipt).await);
        let posts = module.taken.lock().unwrap();
        assert_eq!(
            posts[0]["title"],
            "Pocket can approve settings on this computer."
        );
        assert_eq!(
            posts[0]["body"],
            "It could do this before, too. CortexKit now keeps its own list of these devices. \
             If you don't know one, unpair it."
        );
    }

    /// A phone registers a new approval key right after a start, before Agent Coordination is
    /// up. The person hears of it as soon as that module appears.
    #[tokio::test]
    async fn a_notice_that_was_not_taken_is_posted_when_the_module_appears() {
        let fixture = fed_store::fixture::Fixture::new();
        let store = &fixture.store;
        let module = Module::default();
        let (modules, registration) = tokio::sync::watch::channel(None);
        let notice = attention("a phone registered a new approval key", "k".into());

        post(store, &module, notice.clone()).await;
        assert_eq!(
            store.waiting_notices().unwrap(),
            std::slice::from_ref(&notice)
        );
        module.tried.notified().await;

        // The program starts anew: only the store knows the notice.
        let story = async {
            module.tried.notified().await;
            module.up.store(true, std::sync::atomic::Ordering::SeqCst);
            modules.send_replace(Some(json!({"state": "running"})));
            while !store.waiting_notices().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            () = deliver(store, &module, registration) => panic!("it stopped"),
            done = tokio::time::timeout(TRY_AGAIN / 2, story) => done.expect("it wasn't posted"),
        }
        assert_eq!(*module.taken.lock().unwrap(), [notice]);
    }

    #[tokio::test(start_paused = true)]
    async fn without_news_of_the_module_a_post_is_tried_again_after_a_while() {
        let (modules, mut registration) = tokio::sync::watch::channel(None);
        let start = tokio::time::Instant::now();
        // It went away, which is no reason to try.
        modules.send_replace(None);
        before_trying_again(&mut registration).await;
        assert!(start.elapsed() >= TRY_AGAIN);
        drop(modules);
        before_trying_again(&mut registration).await;
        assert!(start.elapsed() >= TRY_AGAIN * 2);
    }

    #[test]
    fn a_long_text_is_cut_in_the_title_and_whole_in_the_body() {
        let short = "ü".repeat(MAX_TITLE);
        let params = attention(&short, "k".into());
        assert_eq!(
            params,
            json!({"title": short, "severity": "attention", "key": "k",
                "client_id": params["client_id"]})
        );
        assert_ne!(
            params,
            attention(&short, "k".into()),
            "each notice has its own id"
        );
        let long = format!("{} end", "ü".repeat(MAX_TITLE));
        let params = attention(&long, "k".into());
        assert_eq!(params["title"].as_str().unwrap().chars().count(), MAX_TITLE);
        assert!(params["title"].as_str().unwrap().ends_with('…'));
        assert_eq!(params["body"], json!(long));

        let body = "Change it back under Computers.";
        let with_body = attention_with_body(&long, "k".into(), body);
        assert_eq!(with_body["title"], params["title"]);
        assert_eq!(with_body["body"], json!(format!("{long}\n\n{body}")));
    }
}

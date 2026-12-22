// The declared operations a device is offered while their module restarts.

use super::*;
use crate::subc::tests::{phone_catalog_entry, phone_catalog_script_modules};
use serde_json::json;
use subc_control::{CatalogEntry, CatalogState};
use tracing::field::{Field, Visit};

const MODULE: &str = "quota";
const PROFILE_OPERATION: &str = "usage.get";
const DECLARED_OPERATION: &str = "usage.reset";
type ScriptedRead = (Option<&'static str>, u64, Vec<CatalogEntry>, Duration);

fn running(spawn: u64) -> CatalogEntry {
    let mut entry = phone_catalog_entry("same-digest");
    entry.state = Some(CatalogState::Running);
    entry.spawn = Some(spawn);
    entry
}

/// The daemon keeps a restarting module's surfaces, but not its registration.
fn restarting() -> CatalogEntry {
    let mut entry = running(0);
    entry.state = Some(CatalogState::Restarting);
    entry.ready = false;
    entry.nonce_verified = false;
    entry.first_party = None;
    entry.incarnation = None;
    entry.spawn = None;
    entry.effective_declarations_digest = None;
    entry
}

fn declared(mut entry: CatalogEntry) -> CatalogEntry {
    entry.effective_declarations = Some(
        serde_json::from_value(json!({"fed-test": {"version":1, "phone_operations":[
            {"surface":"management", "name":DECLARED_OPERATION, "audience":["phone", "app"]}
        ]}}))
        .unwrap(),
    );
    entry
}

fn plain(generation: u64, entry: CatalogEntry) -> ScriptedRead {
    (None, generation, vec![entry], Duration::ZERO)
}

fn declaration_read(generation: u64, entry: CatalogEntry) -> ScriptedRead {
    (Some(MODULE), generation, vec![entry], Duration::ZERO)
}

/// A session of a device that gets one operation from its profile and one from
/// the module's declaration. The first scripted reads are published already.
struct Offered {
    harness: Harness,
    session: PeerSession,
    _events: mpsc::Receiver<SessionEvent>,
    server: tokio::task::JoinHandle<()>,
    last_sent: Option<SentCatalog>,
}

impl Offered {
    async fn start(class: DeviceClass, reads: Vec<ScriptedRead>) -> Self {
        let mut script = vec![
            plain(1, running(7)),
            declaration_read(1, declared(running(7))),
        ];
        script.extend(reads);
        let (catalog, server, _, _) = phone_catalog_script_modules(script).await;
        let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
        let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
        roster.device_class = Some(class);
        let roster = harness.commit_access_fixture_roster(roster);
        assert!(harness.admission.publish_roster_entry(roster));
        let exposure = [ExposeEntry::Operation {
            module: MODULE.into(),
            operation: PROFILE_OPERATION.into(),
        }];
        let (mut session, events, _, _) =
            harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog);
        session.release_build = harness
            .admission
            .session_release_build(session.admission_generation);
        session
            .release_build
            .store(class == DeviceClass::Phone, Ordering::Release);
        session
            .shared
            .sharing
            .register(&harness.store, harness.peer_public, &harness.admission)
            .unwrap();
        seed_catalog_hub(&session.shared).await.unwrap();
        let mut offered = Self {
            harness,
            session,
            _events: events,
            server,
            last_sent: None,
        };
        offered.send().await;
        assert_eq!(
            offered.next_operations().await,
            [PROFILE_OPERATION, DECLARED_OPERATION],
            "{class:?}"
        );
        offered
    }

    fn published(&self) -> Arc<LocalCatalog> {
        published(&self.session.shared)
    }

    fn sends(&self) -> u64 {
        self.session.snapshot_send_attempts.load(Ordering::Relaxed)
    }

    async fn send(&mut self) {
        let local = self.published();
        self.session
            .send_snapshot(&local, &mut self.last_sent)
            .await;
    }

    async fn next_operations(&mut self) -> Vec<String> {
        let (_, body) = catalog_frame(self.harness.next_peer_catalog_frame().await);
        body["modules"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|module| module["module_id"] == MODULE)
            .flat_map(|module| module["management"]["operations"].as_array().unwrap())
            .map(|operation| operation["name"].as_str().unwrap().to_owned())
            .collect()
    }

    async fn finish(self) {
        self.server.await.unwrap();
        self.harness.cleanup();
    }
}

fn published(shared: &Shared) -> Arc<LocalCatalog> {
    match shared.catalog_tx.borrow().as_ref() {
        Some(Ok(catalog)) => Arc::clone(catalog),
        _ => panic!("no catalog is published"),
    }
}

/// The hub installs what a device may use before it publishes the catalog, and
/// installing it wakes the session. So a session can build a catalog from the
/// replacement's grants and the catalog from before the replacement.
#[tokio::test]
async fn session_woken_between_grants_and_catalog_keeps_declared_operations() {
    for class in [DeviceClass::Phone, DeviceClass::App] {
        let mut offered = Offered::start(
            class,
            vec![
                plain(2, restarting()),
                plain(3, running(8)),
                declaration_read(3, declared(running(8))),
            ],
        )
        .await;
        seed_catalog_hub(&offered.session.shared).await.unwrap();
        offered.send().await;
        let sends = offered.sends();

        let before = offered.published();
        let shared = Arc::clone(&offered.session.shared);
        let replaced = shared
            .catalog
            .list_for_provider(&shared.own_module_id)
            .await
            .unwrap();
        shared
            .sharing
            .install_catalog(&shared.store, &replaced, true);
        assert_ne!(
            offered.harness.admission.offer_snapshot().declared_grants,
            None
        );
        offered
            .session
            .send_snapshot(&before, &mut offered.last_sent)
            .await;
        if offered.sends() != sends {
            assert_eq!(
                offered.next_operations().await,
                [PROFILE_OPERATION, DECLARED_OPERATION],
                "a {class:?} woken before the catalog is published loses operations"
            );
        }
        publish_catalog_if_changed(&shared, replaced).await.unwrap();
        offered.send().await;
        assert_eq!(
            offered.sends(),
            sends,
            "a restart that changes no offer sends no catalog to a {class:?}"
        );
        offered.finish().await;
    }
}

/// Advance the paused clock only by hand while real sockets make progress.
async fn yield_until(mut condition: impl FnMut() -> bool) {
    let started = std::time::Instant::now();
    while !condition() {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the catalog hub made no progress"
        );
        tokio::task::yield_now().await;
    }
}

/// A replacement's declaration that can't be read is no permission to offer
/// its operations. The next read brings them back without another change.
#[tokio::test]
async fn failed_declaration_read_after_restart_is_repaired_within_two_seconds() {
    let mut raced = declared(running(8));
    raced.spawn = Some(9);
    let mut offered = Offered::start(
        DeviceClass::Phone,
        vec![
            plain(2, restarting()),
            plain(3, running(8)),
            declaration_read(3, raced),
            plain(3, running(8)),
            declaration_read(3, declared(running(8))),
        ],
    )
    .await;
    let shared = Arc::clone(&offered.session.shared);
    tokio::time::pause();
    let hub = tokio::spawn(run_catalog_hub_loop(Arc::clone(&shared), None));
    shared.dispatch.catalog_refresh_requested.notify_one();
    yield_until(|| published(&shared).generation == 2).await;
    offered.send().await;
    let sends = offered.sends();
    shared.dispatch.catalog_refresh_requested.notify_one();
    let unread = |shared: &Shared| published(shared).phone_declarations[MODULE].unread;
    yield_until(|| unread(&shared)).await;
    offered.send().await;
    assert_eq!(offered.sends(), sends + 1);

    let failed = tokio::time::Instant::now();
    while unread(&shared) {
        assert!(
            failed.elapsed() < Duration::from_secs(2),
            "the declaration wasn't read again in time"
        );
        tokio::time::advance(Duration::from_millis(100)).await;
        for _ in 0..1_000 {
            tokio::task::yield_now().await;
        }
    }
    offered.send().await;
    assert_eq!(offered.sends(), sends + 2);
    shared.shutdown.cancel();
    hub.await.unwrap();
    tokio::time::resume();
    assert_eq!(offered.next_operations().await, [PROFILE_OPERATION]);
    assert_eq!(
        offered.next_operations().await,
        [PROFILE_OPERATION, DECLARED_OPERATION]
    );
    offered.finish().await;
}

/// The messages logged at INFO, one per event.
#[derive(Clone, Default)]
struct InfoLines(Arc<StdMutex<Vec<String>>>);

impl InfoLines {
    fn catalogs(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|line| line.starts_with("catalog to "))
            .cloned()
            .collect()
    }
}

struct Message(String);

impl Visit for Message {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl tracing::Subscriber for InfoLines {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() == tracing::Level::INFO
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut message = Message(String::new());
        event.record(&mut message);
        self.0.lock().unwrap().push(message.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test]
async fn each_sent_catalog_logs_one_line_and_an_unchanged_one_logs_none() {
    let logs = InfoLines::default();
    let _logging = tracing::subscriber::set_default(logs.clone());
    // While the process has only one subscriber, tracing asks just the thread that reaches a log
    // line first whether it's wanted, and keeps that answer for every thread. A test without a
    // subscriber that sends a catalog first would switch the line off here. With a second one
    // alive, tracing asks all subscribers.
    let _second = tracing::Dispatch::new(logs.clone());
    let mut offered = Offered::start(DeviceClass::Phone, vec![]).await;
    let device = format!("peer ({})", &offered.harness.peer_public.fingerprint()[..8]);
    let first = logs.catalogs();
    assert_eq!(first.len(), 1, "{first:?}");
    assert!(
        first[0].starts_with(&format!("catalog to {device}: generation ")),
        "{first:?}"
    );
    // Callosum's own module comes on top of the scripted one.
    assert!(
        first[0].contains(", 2 modules, ") && first[0].ends_with("; first of this session"),
        "{first:?}"
    );

    offered.send().await;
    assert_eq!(logs.catalogs(), first, "an unchanged catalog logs nothing");

    let mut without = (*offered.published()).clone();
    without.generation = 2;
    Arc::make_mut(&mut without.phone_declarations).clear();
    let shared = Arc::clone(&offered.session.shared);
    publish_catalog_if_changed(&shared, without).await.unwrap();
    offered
        .session
        .snapshot_send_failures
        .store(1, Ordering::Relaxed);
    offered.send().await;
    assert_eq!(logs.catalogs(), first, "a failed send logs nothing");
    offered.send().await;
    let lines = logs.catalogs();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[1].ends_with(&format!("; changed: {MODULE}(-1)")),
        "{lines:?}"
    );
    offered.finish().await;
}

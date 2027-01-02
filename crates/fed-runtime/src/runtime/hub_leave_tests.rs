use super::*;

#[path = "hub_leave_vectors_tests.rs"]
mod vectors;
use crate::runtime::hub_leave::{self as leave, CommitLeave, LeaveCommit, PreparedLeave};
use crate::store::HubLeaveStatus;
use cortexkit_store::StoreError;
use std::future::Future;

const REMOTE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OWN: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const JOIN: &str = "cccccccccccccccccccccccccccccccc";
const FLEET: &str = "dddddddddddddddddddddddddddddddd";
const RESERVATION: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const PREFLIGHT: &[&str] = &[
    "ckbus.own_hub_read",
    "ckbus.hub_status",
    "hub.leave_preview",
];
const PREPARE: &[&str] = &[
    PREFLIGHT[0],
    PREFLIGHT[1],
    PREFLIGHT[2],
    "hub.leave_prepare",
];
const VERIFY_PREPARED: &[&str] = &[
    PREPARE[0],
    PREPARE[1],
    PREPARE[2],
    PREPARE[3],
    "ckbus.own_hub_read",
    "ckbus.hub_status",
];

type Scripted = Result<Value, ProviderError>;

struct Services {
    moves: Arc<Holds>,
    catalog: watch::Receiver<crate::runtime::CatalogWatchValue>,
    calls: StdMutex<Vec<Value>>,
    scripts: StdMutex<VecDeque<(&'static str, Scripted)>>,
    requirements: StdMutex<Option<(ProviderRequirement, ProviderError)>>,
    generation: u64,
    join_id: StdMutex<&'static str>,
    after_prepare: StdMutex<Option<Box<dyn FnOnce() + Send>>>,
    before_finalize_reply: StdMutex<Option<oneshot::Receiver<()>>>,
    before_status_reply: StdMutex<Option<oneshot::Receiver<()>>>,
    require_bus_registration: bool,
    bus_unavailable: Notify,
    aborted_keys: StdMutex<std::collections::BTreeSet<String>>,
    call_times: StdMutex<Vec<tokio::time::Instant>>,
    called: Notify,
}

impl Services {
    fn new(rig: &Rig) -> Arc<Self> {
        Self::with_catalog(
            &rig.f,
            rig.holds.clone(),
            rig.choice().map_or(0, |choice| choice.generation),
            false,
        )
    }

    fn with_catalog(
        f: &InventoryFixture,
        moves: Arc<Holds>,
        generation: u64,
        require_bus_registration: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            moves,
            catalog: f.shared.catalog_tx.subscribe(),
            calls: Default::default(),
            scripts: Default::default(),
            requirements: Default::default(),
            generation,
            join_id: StdMutex::new(JOIN),
            after_prepare: Default::default(),
            before_finalize_reply: Default::default(),
            before_status_reply: Default::default(),
            require_bus_registration,
            bus_unavailable: Default::default(),
            aborted_keys: Default::default(),
            call_times: Default::default(),
            called: Default::default(),
        })
    }

    fn script(&self, method: &'static str, reply: Scripted) {
        self.scripts.lock().unwrap().push_back((method, reply));
    }

    fn take_calls(&self, expected: &[&str]) -> Vec<Value> {
        let calls = std::mem::take(&mut *self.calls.lock().unwrap());
        let methods: Vec<_> = calls
            .iter()
            .map(|call| call["method"].as_str().unwrap())
            .collect();
        assert_eq!(methods, expected);
        calls
    }

    async fn wait_for_calls(&self, n: usize) {
        tokio::time::timeout(SOON, async {
            while self.calls.lock().unwrap().len() < n {
                self.called.notified().await;
            }
        })
        .await
        .expect("expected provider calls");
    }
}

#[async_trait::async_trait]
impl MoveHolds for Services {
    async fn usable(&self) -> bool {
        self.moves.usable().await
    }

    async fn call(&self, body: Vec<u8>) -> Result<Vec<u8>, LocalManagementCallError> {
        MoveHolds::call(self.moves.as_ref(), body).await
    }

    async fn connect(
        self: Arc<Self>,
        requirement: ProviderRequirement,
    ) -> Result<Box<dyn PinnedHolds>, ProviderError> {
        if matches!(
            requirement,
            ProviderRequirement::TargetAdmission | ProviderRequirement::LegacyCancellation
        ) {
            return self.moves.clone().connect(requirement).await;
        }
        if requirement == ProviderRequirement::Leave && self.moves.absent.load(Ordering::SeqCst) {
            return Err(ProviderError::Unavailable);
        }
        let mut next = self.requirements.lock().unwrap();
        if next
            .as_ref()
            .is_some_and(|(wanted, _)| *wanted == requirement)
        {
            return Err(next.take().unwrap().1);
        }
        drop(next);
        let pin = if requirement == ProviderRequirement::OwnHubRead {
            let catalog = self.catalog.borrow();
            let pin = crate::runtime::hub::ckbus_target_pin(&catalog);
            if self.require_bus_registration {
                let result = if pin.is_none() {
                    Err(ProviderError::Unavailable)
                } else if !catalog
                    .as_ref()
                    .and_then(|current| current.as_ref().ok())
                    .and_then(|current| current.phone_declarations.get("ckbus"))
                    .is_some_and(|entry| {
                        entry
                            .management_descriptions
                            .contains_key("ckbus.own_hub_read")
                    })
                {
                    Err(ProviderError::Unsupported)
                } else {
                    Ok(())
                };
                if result.is_err() {
                    self.bus_unavailable.notify_one();
                    result?;
                }
            }
            pin
        } else {
            None
        };
        Ok(Box::new((self, requirement, pin)))
    }
}

#[async_trait::async_trait]
impl PinnedHolds
    for (
        Arc<Services>,
        ProviderRequirement,
        Option<subc_control::RouteTargetPin>,
    )
{
    fn pin(&self) -> Option<&subc_control::RouteTargetPin> {
        self.2.as_ref()
    }

    async fn call(&self, request: HubRequest<'_>) -> Result<HubReply, ProviderError> {
        let services = &self.0;
        let value: Value = serde_json::from_slice(&request.encode()?).unwrap();
        let method = value["method"].as_str().unwrap();
        assert_eq!(
            method.starts_with("ckbus."),
            self.1 == ProviderRequirement::OwnHubRead
        );
        services.calls.lock().unwrap().push(value.clone());
        services
            .call_times
            .lock()
            .unwrap()
            .push(tokio::time::Instant::now());
        services.called.notify_one();
        if method == "hub.leave_finalize" {
            let wait = services.before_finalize_reply.lock().unwrap().take();
            if let Some(wait) = wait {
                wait.await.unwrap();
            }
        }
        if method == "ckbus.hub_status" {
            let wait = services.before_status_reply.lock().unwrap().take();
            if let Some(wait) = wait {
                wait.await.unwrap();
            }
        }
        if method == "hub.leave_prepare" {
            if services
                .aborted_keys
                .lock()
                .unwrap()
                .contains(value["params"]["request_key"].as_str().unwrap())
            {
                return Err(provider_refusal("request_key_reused"));
            }
            let change = services.after_prepare.lock().unwrap().take();
            if let Some(change) = change {
                change();
            }
        }
        let mut scripts = services.scripts.lock().unwrap();
        let answer = if scripts.front().is_some_and(|(wanted, _)| *wanted == method) {
            scripts.pop_front().unwrap().1?
        } else {
            match method {
                "ckbus.own_hub_read" => json!({"own_hub":{"hub_id":OWN,"generation":"007"}}),
                "ckbus.hub_status" => {
                    let mut status = hub_link(REMOTE, services.generation);
                    status["unrelated"] = json!(1);
                    status
                }
                "hub.leave_preview" => {
                    json!({"result":{"hub_id":REMOTE,"installed_hub_id":OWN,"join_id":*services.join_id.lock().unwrap(),"fleet_id":FLEET}})
                }
                "hub.leave_prepare" => {
                    json!({"result":{"reservation_id":RESERVATION,"installed_hub_id":OWN}})
                }
                "hub.leave_abort" => json!({"result":{}}),
                "hub.leave_finalize" => json!({"result":{}}),
                _ => panic!("unexpected call: {method}"),
            }
        };
        let reply = request.decode_success(&serde_json::to_vec(&answer).unwrap())?;
        if method == "hub.leave_abort" && matches!(reply, HubReply::Acknowledged) {
            services
                .aborted_keys
                .lock()
                .unwrap()
                .insert(value["params"]["request_key"].as_str().unwrap().into());
        }
        Ok(reply)
    }
}

fn joined(tag: &str) -> Rig {
    let rig = Rig::new(tag);
    rig.choose(Some(&rig.peer.fingerprint()));
    rig.sql(
        "INSERT OR REPLACE INTO paired_devices (public_key_hex, name, bind_session)
             SELECT peer_pubkey_hex, 'Studio', 'studio' FROM roster",
    );
    rig.sql(&format!(
        "UPDATE hub SET spki_sha256 = '{REMOTE}', leaf_port = 4000"
    ));
    rig
}

async fn ask<F, Fut>(rig: &Rig, services: &Arc<Services>, confirm: F) -> HandlerOutcome
where
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
{
    ask_with_commit(rig, services, confirm, None).await
}

async fn ask_with_commit<F, Fut>(
    rig: &Rig,
    services: &Arc<Services>,
    confirm: F,
    commit: Option<Arc<dyn CommitLeave>>,
) -> HandlerOutcome
where
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
{
    leave::direct(
        Some(rig.f.runtime.clone()),
        Some(&Principal::Direct),
        &json!({"params":{}}),
        HubLeaveActivation::for_test(true),
        Some(services.clone()),
        confirm,
        commit,
    )
    .await
}

fn no_question(_: Question) -> std::future::Ready<Result<(), OperatorConfirmError>> {
    panic!("must not ask")
}

fn provider_refusal(code: &str) -> ProviderError {
    ProviderError::Refused {
        code: code.into(),
        hold_until_ms: None,
        retry_after_ms: None,
        archived_names: None,
    }
}

fn own_hub(generation: Value) -> Value {
    json!({"own_hub":{"hub_id":OWN,"generation":generation}})
}

fn own_linked() -> Value {
    hub_link(OWN, "007")
}

/// `ckbus.hub_status` as ck-bus sends it: id and generation are members of `hub`.
fn hub_link(id: &str, generation: impl ToString) -> Value {
    json!({"linked":true,"state":"ok","hub":{"id":id,"generation":generation.to_string()}})
}

fn unreachable_hub(id: &str, generation: impl ToString) -> Value {
    json!({"linked":false,"state":"unreachable","hub":{"id":id,"generation":generation.to_string()}})
}

fn script_unreachable_target(services: &Services) -> (Value, Value) {
    let status = unreachable_hub(REMOTE, services.generation);
    let preview = json!({"result":{"hub_id":REMOTE,"installed_hub_id":OWN,"join_id":JOIN}});
    services.script("ckbus.hub_status", Ok(status.clone()));
    services.script("hub.leave_preview", Ok(preview.clone()));
    services.script("ckbus.hub_status", Ok(status.clone()));
    (status, preview)
}

fn no_link() -> Value {
    json!({"linked":false,"state":"unreachable","hub":null})
}

fn script_finalize_bus(services: &Services, own: Value, status: Option<Value>) {
    for _ in 0..2 {
        services.script("ckbus.own_hub_read", Ok(own_hub(json!("007"))));
    }
    services.script("ckbus.own_hub_read", Ok(own));
    if let Some(status) = status {
        services.script("ckbus.hub_status", Ok(status));
    }
}

fn seed_binding(rig: &Rig) -> crate::store::HubMoveNotification {
    let sent = crate::store::HubMoveNotification {
        request_key: JOIN.into(),
        target_hub_id: Some(REMOTE.into()),
    };
    rig.sql(&format!(
        "INSERT INTO hub_move_binding (singleton, request_key, target_fingerprint, target_hub_id, null_acknowledged)
         VALUES (1, '{JOIN}', '{}', '{REMOTE}', 1)", rig.peer.fingerprint()
    ));
    sent
}

async fn leave_for_real(rig: &Rig, services: &Arc<Services>) -> HandlerOutcome {
    ask_with_commit(
        rig,
        services,
        |_| async { Ok(()) },
        Some(Arc::new(leave::StoreCommit)),
    )
    .await
}

fn assert_success(outcome: HandlerOutcome) {
    assert!(matches!(outcome, HandlerOutcome::Response(bytes) if bytes == b"{}"));
}

fn bus_principal() -> Principal {
    Principal::Reserved {
        module_id: "ckbus".into(),
    }
}

fn publish_bus(rig: &Rig, spawn: Option<u64>) {
    publish_bus_registration(&rig.f, spawn, true);
}

fn publish_bus_registration(f: &InventoryFixture, spawn: Option<u64>, supports_resume: bool) {
    f.shared.catalog_tx.send_modify(|current| {
        let previous = crate::runtime::hub::ckbus_target_pin(current);
        let current = current.get_or_insert_with(|| {
            Ok(Arc::new(crate::subc::LocalCatalog {
                generation: 1,
                outbound_projection_revision: None,
                modules: Vec::new(),
                sharing: Default::default(),
                phone_declarations: Default::default(),
                operation_metadata: Default::default(),
                drain_offers: None,
            }))
        });
        let catalog = Arc::make_mut(current.as_mut().unwrap());
        let entries = Arc::make_mut(&mut catalog.phone_declarations);
        if let Some(spawn) = spawn {
            entries.insert(
                "ckbus".into(),
                crate::subc::ModulePhoneDeclaration {
                    management_descriptions: if supports_resume {
                        [("ckbus.own_hub_read".into(), "Read the installed hub".into())].into()
                    } else {
                        Default::default()
                    },
                    unread: false,
                    operations: Default::default(),
                    module_name: "ckbus".into(),
                    incarnation: Some("daemon".into()),
                    spawn: Some(spawn),
                    effective_digest: None,
                }
                .into(),
            );
        } else {
            entries.remove("ckbus");
        }
        f.shared
            .health
            .hub_bus_readiness
            .registration_changed(previous.as_ref(), catalog.target_pin("ckbus").as_ref());
    });
}

fn bus_params(resume: bool) -> Value {
    if resume {
        json!({"params":{"resume_hub":true}})
    } else {
        json!({"params":{}})
    }
}

async fn bus_read(rig: &Rig, resume: bool) -> HandlerOutcome {
    bus_read_from(&rig.f, resume).await
}

async fn bus_read_from(f: &InventoryFixture, resume: bool) -> HandlerOutcome {
    crate::hub::read(
        Some(f.runtime.clone()),
        Some(&bus_principal()),
        &bus_params(resume),
    )
    .await
}

fn read_value(outcome: HandlerOutcome) -> Value {
    let HandlerOutcome::Response(bytes) = outcome else {
        panic!("expected a hub row")
    };
    serde_json::from_slice(&bytes).unwrap()
}

struct BusWatch {
    job: tokio::task::JoinHandle<HandlerOutcome>,
    rows: tokio::sync::mpsc::UnboundedReceiver<Value>,
    ended: tokio_util::sync::CancellationToken,
}

impl BusWatch {
    fn open(rig: &Rig, resume: bool) -> Self {
        Self::open_from(&rig.f, resume)
    }

    fn open_from(f: &InventoryFixture, resume: bool) -> Self {
        let runtime = f.runtime.clone();
        let (send, rows) = tokio::sync::mpsc::unbounded_channel();
        let ended = tokio_util::sync::CancellationToken::new();
        let cancelled = ended.clone().cancelled_owned();
        let job = tokio::spawn(async move {
            crate::hub::serve(
                Some(runtime),
                Some(&bus_principal()),
                &bus_params(resume),
                move |bytes| {
                    let accepted = send.send(serde_json::from_slice(&bytes).unwrap()).is_ok();
                    async move { accepted }
                },
                cancelled,
                Duration::from_secs(3600),
            )
            .await
        });
        Self { job, rows, ended }
    }

    async fn row(&mut self) -> Value {
        tokio::time::timeout(SOON, self.rows.recv())
            .await
            .unwrap()
            .expect("hub watch row")
    }

    async fn no_row(&mut self) {
        assert!(
            tokio::time::timeout(
                crate::devices_watch::NOTICE_INTERVAL + Duration::from_millis(150),
                self.rows.recv()
            )
            .await
            .is_err(),
            "quiet watch sent a row or closed"
        );
    }

    async fn expect_error(self, code: &str) {
        assert_eq!(
            error(tokio::time::timeout(SOON, self.job).await.unwrap().unwrap()).0,
            code
        );
        assert!(self.rows.is_empty(), "refused watch sent a row");
    }

    async fn close(self) {
        self.ended.cancel();
        assert!(matches!(
            tokio::time::timeout(SOON, self.job).await.unwrap().unwrap(),
            HandlerOutcome::Streamed
        ));
    }
}

fn pending_row(rig: &Rig) -> Value {
    json!({"hub":{"source":"self","fingerprint":rig.own(),"generation":"007","candidates":[],"resume_hub_id":OWN}})
}

#[tokio::test(start_paused = true)]
async fn hub_leave_bus_watches_wait_for_exact_pinned_proof() {
    let rig = joined("leave-watch-readiness");
    let services = Services::new(&rig);
    let mut opt_in = BusWatch::open(&rig, true);
    let mut legacy = BusWatch::open(&rig, false);
    let before = opt_in.row().await;
    assert_eq!(before["hub"]["source"], "peer");
    assert_eq!(legacy.row().await, before);

    // Let the leave commit before this process can see the bus registration.
    let wrong = json!({"own_hub":{"hub_id":REMOTE,"generation":"007"}});
    script_finalize_bus(&services, wrong.clone(), None);
    assert_eq!(
        error(leave_for_real(&rig, &services).await).0,
        "hub_leave_pending"
    );
    legacy.expect_error("lagged").await;
    assert_eq!(error(bus_read(&rig, true).await).0, "fed_not_ready");
    assert_eq!(error(bus_read(&rig, false).await).0, "fed_not_ready");
    BusWatch::open(&rig, false)
        .expect_error("fed_not_ready")
        .await;
    opt_in.no_row().await;

    publish_bus(&rig, Some(1));
    services.script("ckbus.own_hub_read", Ok(wrong));
    assert_eq!(
        error(ask(&rig, &services, no_question).await).0,
        "hub_leave_pending"
    );
    assert_eq!(error(bus_read(&rig, true).await).0, "fed_not_ready");
    opt_in.no_row().await;

    services.script("ckbus.hub_status", Ok(own_linked()));
    services.script(
        "hub.leave_finalize",
        Err(provider_refusal("caller_forbidden")),
    );
    assert_eq!(
        error(ask(&rig, &services, no_question).await).0,
        "hub_leave_pending"
    );
    let pending = pending_row(&rig);
    assert_eq!(opt_in.row().await, pending);
    assert_eq!(read_value(bus_read(&rig, true).await), pending);
    assert_eq!(error(bus_read(&rig, false).await).0, "fed_not_ready");
    BusWatch::open(&rig, false)
        .expect_error("fed_not_ready")
        .await;
    assert!(rig.f.runtime.hub_read().unwrap()["hub"]
        .get("resume_hub_id")
        .is_none());

    let pin = fed_core::frame::HubPin {
        spki_sha256: OWN.into(),
        leaf_port: 4231,
    };
    rig.store()
        .hub_update_local_pin(&rig.own(), Some(pin.clone()))
        .unwrap();
    let mut pinned = pending;
    pinned["hub"]["spki_sha256"] = json!(pin.spki_sha256);
    assert_eq!(opt_in.row().await, pinned);

    publish_bus(&rig, None);
    opt_in.expect_error("lagged").await;
    publish_bus(&rig, Some(2));
    let mut replacement = BusWatch::open(&rig, true);
    assert_eq!(error(bus_read(&rig, true).await).0, "fed_not_ready");
    replacement.no_row().await;

    services.script("ckbus.hub_status", Ok(own_linked()));
    services.script(
        "hub.leave_finalize",
        Err(provider_refusal("caller_forbidden")),
    );
    assert_eq!(
        error(ask(&rig, &services, no_question).await).0,
        "hub_leave_pending"
    );
    assert_eq!(replacement.row().await, pinned);

    services.script("ckbus.hub_status", Ok(own_linked()));
    assert_success(ask(&rig, &services, no_question).await);
    pinned["hub"]
        .as_object_mut()
        .unwrap()
        .remove("resume_hub_id");
    assert_eq!(replacement.row().await, pinned);
    assert_eq!(read_value(bus_read(&rig, false).await), pinned);
    assert_eq!(read_value(bus_read(&rig, true).await), pinned);
    replacement.close().await;
}

#[tokio::test(start_paused = true)]
async fn hub_leave_legacy_bus_watch_lags_even_if_it_misses_the_pending_state() {
    let rig = joined("leave-watch-coalesced");
    let services = Services::new(&rig);
    let runtime = rig.f.runtime.clone();
    let (observed, first_row) = oneshot::channel();
    let (continue_watch, resume_watch) = oneshot::channel();
    let job = tokio::spawn(async move {
        let mut first = Some((observed, resume_watch));
        crate::hub::serve(
            Some(runtime),
            Some(&bus_principal()),
            &bus_params(false),
            move |bytes| {
                let (observed, release) = first
                    .take()
                    .expect("legacy watch must not send a second row");
                observed
                    .send(serde_json::from_slice::<Value>(&bytes).unwrap())
                    .unwrap();
                async move { release.await.is_ok() }
            },
            std::future::pending(),
            Duration::from_secs(3600),
        )
        .await
    });
    let first = tokio::time::timeout(SOON, first_row)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first["hub"]["source"], "peer");
    publish_bus(&rig, Some(1));
    script_finalize_bus(&services, own_hub(json!("007")), Some(own_linked()));
    assert_success(leave_for_real(&rig, &services).await);
    continue_watch.send(()).unwrap();
    assert_eq!(
        error(tokio::time::timeout(SOON, job).await.unwrap().unwrap()).0,
        "lagged"
    );
}

#[tokio::test(start_paused = true)]
async fn hub_leave_recovery_waits_for_the_current_bus_after_restart() {
    for (tag, bus_first, replace_with) in [
        ("leave-bus-first", true, None),
        ("leave-callosum-first", false, None),
        ("leave-bus-replaced", true, Some(true)),
        ("leave-bus-downgraded", true, Some(false)),
    ] {
        let rig = joined(tag);
        publish_bus(&rig, Some(1));
        seed_binding(&rig);
        let services = Services::new(&rig);
        script_finalize_bus(&services, json!({"own_hub":null}), None);
        assert_eq!(
            error(leave_for_real(&rig, &services).await).0,
            "hub_leave_pending"
        );
        let calls = services.take_calls(&[VERIFY_PREPARED, &["ckbus.own_hub_read"]].concat());
        let finalize_params =
            json!({"request_key":calls[3]["params"]["request_key"], "reservation_id":RESERVATION});
        let pending = rig.store().hub_leave_status().unwrap();
        assert!(matches!(&pending, HubLeaveStatus::Pending { leave, .. }
            if leave.request_key == finalize_params["request_key"] && leave.reservation_id == RESERVATION && leave.own_hub_id == OWN));

        let restarted = restart_from_saved_store(&rig);
        let store = &restarted.shared.store;
        let services = Services::with_catalog(&restarted, Arc::default(), 0, true);
        let (reply, wait) = oneshot::channel();
        *services.before_status_reply.lock().unwrap() = Some(wait);
        services.script("ckbus.hub_status", Ok(own_linked()));
        if bus_first {
            publish_bus_registration(&restarted, Some(2), true);
        }
        let mut watch = BusWatch::open_from(&restarted, true);
        assert_eq!(
            error(bus_read_from(&restarted, true).await).0,
            "fed_not_ready"
        );
        assert_eq!(store.hub_leave_status().unwrap(), pending);

        let recovery = tokio::spawn({
            let shared = restarted.shared.clone();
            let holds: Arc<dyn MoveHolds> = services.clone();
            async move { recover(&shared, &holds, false).await }
        });
        if !bus_first {
            tokio::time::timeout(SOON, services.bus_unavailable.notified())
                .await
                .unwrap();
            watch.no_row().await;
            services.take_calls(&[]);
            publish_bus_registration(&restarted, Some(2), true);
        }
        let row = pending_row(&rig);
        assert_eq!(watch.row().await, row);
        services.wait_for_calls(2).await;
        services.take_calls(&["ckbus.own_hub_read", "ckbus.hub_status"]);
        assert_eq!(store.hub_leave_status().unwrap(), pending);
        assert!(store.hub_move_recovery().unwrap().null_binding);

        let expected = if let Some(current) = replace_with {
            if current {
                services.script("ckbus.hub_status", Ok(own_linked()));
            }
            publish_bus_registration(&restarted, Some(3), current);
            watch.expect_error("lagged").await;
            assert_eq!(
                error(bus_read_from(&restarted, false).await).0,
                "fed_not_ready"
            );
            assert_eq!(
                error(bus_read_from(&restarted, true).await).0,
                "fed_not_ready"
            );
            watch = BusWatch::open_from(&restarted, current);
            if !current {
                watch.expect_error("fed_not_ready").await;
                reply.send(()).unwrap();
                tokio::select! {
                    result = tokio::time::timeout(SOON, services.bus_unavailable.notified()) => result.unwrap(),
                    () = services.wait_for_calls(1) => panic!("a linked reply from the replaced bus must not send finalize"),
                }
                tokio::time::sleep(RECOVERY_INTERVAL * 2).await;
                services.take_calls(&[]);
                assert_eq!(store.hub_leave_status().unwrap(), pending);
                assert!(store.hub_move_recovery().unwrap().null_binding);
                assert_eq!(
                    error(bus_read_from(&restarted, false).await).0,
                    "fed_not_ready"
                );
                services.script("ckbus.hub_status", Ok(own_linked()));
                publish_bus_registration(&restarted, Some(4), true);
                watch = BusWatch::open_from(&restarted, true);
            } else {
                reply.send(()).unwrap();
            }
            &[
                "ckbus.own_hub_read",
                "ckbus.hub_status",
                "hub.leave_finalize",
            ][..]
        } else {
            reply.send(()).unwrap();
            &["hub.leave_finalize"][..]
        };

        let mut updates = store.management_signals.subscribe_hub();
        tokio::time::timeout(SOON, async {
            while store.hub_leave_status().unwrap() == pending {
                updates.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        assert_eq!(
            services.take_calls(expected).last().unwrap()["params"],
            finalize_params
        );
        assert_eq!(
            store.hub_leave_status().unwrap(),
            HubLeaveStatus::Finalized { role_revision: 1 }
        );
        assert!(!store.hub_move_recovery().unwrap().null_binding);
        let mut finalized = row.clone();
        finalized["hub"]
            .as_object_mut()
            .unwrap()
            .remove("resume_hub_id");
        let observed = watch.row().await;
        assert_eq!(
            if observed == row {
                watch.row().await
            } else {
                observed
            },
            finalized
        );
        assert_eq!(
            read_value(bus_read_from(&restarted, false).await),
            finalized
        );
        watch.close().await;
        recovery.abort();
        assert!(recovery.await.unwrap_err().is_cancelled());
        assert_success(
            leave::direct(
                Some(restarted.runtime.clone()),
                Some(&Principal::Direct),
                &json!({"params":{}}),
                HubLeaveActivation::for_test(false),
                Some(services.clone()),
                no_question,
                None,
            )
            .await,
        );
        services.take_calls(&[]);
    }
}

#[tokio::test(start_paused = true)]
async fn hub_leave_commits_atomically_and_waits_for_the_own_link() {
    let rig = joined("leave-own-link");
    publish_bus(&rig, Some(1));
    let services = Services::new(&rig);
    let sent = seed_binding(&rig);
    let store = rig.store();
    let before = rig.choice();
    let peer = rig.peer.to_hex();
    rig.sql(&format!(
        "INSERT OR IGNORE INTO hub_joined (peer_key_hex) VALUES ('{peer}')"
    ));
    let hello_revision = store.hub_hello_revision().unwrap();
    let rotations = rig.f.shared.health.own_record_sessions().generation();
    let mut hub_changes = store.management_signals.subscribe_hub();
    script_unreachable_target(&services);
    services.script("ckbus.hub_status", Ok(unreachable_hub(OWN, "007")));
    services.script("ckbus.hub_status", Ok(own_linked()));
    services.script(
        "hub.leave_finalize",
        Err(provider_refusal("caller_forbidden")),
    );
    let runtime = rig.f.runtime.clone();
    let expected = pending_row(&rig);
    let store_path = rig.account.path.clone();
    let commit = Arc::new(CommitFn(
        move |store: &FedStore, prepared: &PreparedLeave, generation: &str| {
            let conn = rusqlite::Connection::open(&store_path).unwrap();
            assert_saved_intent(&conn, &prepared.intent.request_key, "");
            let outcome = leave::StoreCommit.commit(
                store,
                &runtime.own_fingerprint(),
                prepared,
                generation,
            )?;
            assert_eq!(runtime.hub_bus_read(true)?.body, Some(expected.clone()));
            Ok(outcome)
        },
    ));
    let outcome = ask_with_commit(&rig, &services, |_| async { Ok(()) }, Some(commit)).await;
    assert_eq!(error(outcome).0, "hub_leave_pending");
    let calls = services.take_calls(
        &[
            VERIFY_PREPARED,
            &[
                "ckbus.own_hub_read",
                "ckbus.hub_status",
                "ckbus.own_hub_read",
                "ckbus.hub_status",
                "hub.leave_finalize",
            ],
        ]
        .concat(),
    );
    let key = calls[3]["params"]["request_key"].as_str().unwrap();
    assert_eq!(
        calls[3]["params"],
        json!({"request_key":key,"hub_id":REMOTE,"installed_hub_id":OWN,"join_id":JOIN})
    );
    assert_eq!(
        calls[10]["params"],
        json!({"request_key":key,"reservation_id":RESERVATION})
    );
    {
        let times = services.call_times.lock().unwrap();
        assert_eq!(times[8] - times[7], Duration::from_secs(1));
    }
    assert_eq!(store.hub_hello_revision(), Some(hello_revision + 1));
    assert_eq!(
        rig.f.shared.health.own_record_sessions().generation(),
        rotations + 1
    );
    assert!(hub_changes.has_changed().unwrap());
    hub_changes.borrow_and_update();
    assert_eq!(rig.choice(), before);
    let role = store.hub_effective_role(&rig.own()).unwrap();
    assert_eq!(role.role_revision, 1);
    let crate::store::EffectiveHubChoice::Detached(detached) = role.choice else {
        panic!("expected a detachment")
    };
    assert_eq!(detached.generation, "007");
    assert!(detached.pin.is_none());
    assert!(detached.pending_leave.is_some());
    let conn = rusqlite::Connection::open(&rig.account.path).unwrap();
    let (floor, joined, paired, binding): (i64, i64, i64, String) = conn.query_row(
        "SELECT generation_floor, (SELECT count(*) FROM hub_joined), (SELECT count(*) FROM roster WHERE peer_pubkey_hex = ?1), (SELECT refinement_state FROM hub_move_binding) FROM hub_local_state",
        [&peer], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    ).unwrap();
    assert_eq!(
        (floor, joined, paired, binding.as_str()),
        (
            i64::try_from(before.unwrap().generation).unwrap(),
            0,
            1,
            "suspended"
        )
    );
    store.hub_move_acknowledge_refinement(&sent).unwrap();
    assert!(store.hub_move_recovery().unwrap().null_binding);

    let params = json!({"params":{}});
    let resume_in_reader_mode = || {
        leave::direct(
            Some(rig.f.runtime.clone()),
            Some(&Principal::Direct),
            &params,
            HubLeaveActivation::for_test(false),
            Some(services.clone()),
            no_question,
            None,
        )
    };
    services.script("ckbus.hub_status", Ok(own_linked()));
    assert_success(resume_in_reader_mode().await);
    let retry = services.take_calls(&[
        "ckbus.own_hub_read",
        "ckbus.hub_status",
        "hub.leave_finalize",
    ]);
    assert_eq!(retry[2], calls[10]);
    assert_eq!(
        store.hub_leave_status().unwrap(),
        HubLeaveStatus::Finalized { role_revision: 1 }
    );
    assert!(hub_changes.has_changed().unwrap());
    assert!(!store.hub_move_recovery().unwrap().null_binding);
    let crate::store::EffectiveHubChoice::Detached(detached) =
        store.hub_effective_role(&rig.own()).unwrap().choice
    else {
        panic!("expected a detachment")
    };
    assert_eq!(detached.generation, "007");
    assert!(detached.pending_leave.is_none());
    assert_success(resume_in_reader_mode().await);
    services.take_calls(&[]);
}

#[tokio::test(start_paused = true)]
async fn hub_leave_permanent_failure_waits_for_a_new_registration() {
    let rig = joined("leave-permanent-recovery");
    // Start from a saved detachment, as a daemon would after a restart.
    rig.sql(&format!("INSERT INTO hub_detachment (singleton, previous_generation, request_key, reservation_id, own_hub_id)
                      VALUES (1, '007', '{JOIN}', '{RESERVATION}', '{OWN}')"));
    let services = Services::new(&rig);
    services.script("ckbus.hub_status", Ok(own_linked()));
    services.script(
        "hub.leave_finalize",
        Err(provider_refusal("unknown_refusal")),
    );
    let holds: Arc<dyn MoveHolds> = services.clone();
    let (registrations, changes) = watch::channel(Some(json!("initial").into()));
    let shared = rig.f.shared.clone();
    let recovery =
        tokio::spawn(async move { recover_on_registration(&shared, &holds, false, changes).await });
    services.wait_for_calls(3).await;
    let first = services.take_calls(&[
        "ckbus.own_hub_read",
        "ckbus.hub_status",
        "hub.leave_finalize",
    ]);
    registrations.send_replace(None);
    rig.store().hub_move_wake.notify_one();
    tokio::time::sleep(RECOVERY_INTERVAL * 2).await;
    services.take_calls(&[]);
    services.script("ckbus.hub_status", Ok(own_linked()));
    registrations.send_replace(Some(json!("replacement").into()));
    services.wait_for_calls(3).await;
    let retry = services.take_calls(&[
        "ckbus.own_hub_read",
        "ckbus.hub_status",
        "hub.leave_finalize",
    ]);
    assert_eq!(retry[2], first[2]);
    let mut updates = rig.store().management_signals.subscribe_hub();
    tokio::time::timeout(SOON, async {
        loop {
            if matches!(
                rig.store().hub_leave_status().unwrap(),
                HubLeaveStatus::Finalized { .. }
            ) {
                break;
            }
            updates.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    recovery.abort();
    assert!(recovery.await.unwrap_err().is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn hub_leave_finalization_retries_the_saved_reservation_until_the_save_lands() {
    let rig = joined("leave-save-finalization");
    publish_bus(&rig, Some(1));
    let services = Services::new(&rig);
    seed_binding(&rig);
    rig.sql(
        "CREATE TRIGGER refuse_finalize BEFORE UPDATE OF finalized ON hub_detachment
             BEGIN SELECT RAISE(FAIL, 'refuse finalization'); END",
    );
    for _ in 0..2 {
        services.script("ckbus.own_hub_read", Ok(own_hub(Value::Null)));
        services.script(
            "ckbus.hub_status",
            Ok(hub_link(REMOTE, services.generation)),
        );
    }
    crate::blocking::fault::arm_panic("save main computer leave finalization");
    // Keep the successful post-commit provider reply independent of the failing save.
    for retry in 0..7 {
        let detail = if retry == 6 {
            "The hub is still warming up."
        } else {
            "Earlier status"
        };
        let mut status = own_linked();
        status["hub_setup_error"] = json!(detail);
        services.script("ckbus.hub_status", Ok(status));
    }
    assert_eq!(
        error(leave_for_real(&rig, &services).await),
        (
            "hub_leave_pending".into(),
            json!({"hub_setup_error":"The hub is still warming up."})
        )
    );
    let expected = [
        VERIFY_PREPARED,
        &[
            "ckbus.own_hub_read",
            "ckbus.hub_status",
            "hub.leave_finalize",
        ]
        .repeat(7),
    ]
    .concat();
    let calls = services.take_calls(&expected);
    let key = calls[3]["params"]["request_key"].as_str().unwrap();
    for retry in 0..7 {
        assert_eq!(
            calls[8 + 3 * retry]["params"],
            json!({"request_key":key,"reservation_id":RESERVATION})
        );
    }
    {
        let times = services.call_times.lock().unwrap();
        assert_eq!(
            (0..6)
                .map(|retry| (times[9 + 3 * retry] - times[8 + 3 * retry]).as_secs())
                .collect::<Vec<_>>(),
            [1, 2, 4, 8, 16, 32]
        );
    }
    assert!(
        matches!(rig.store().hub_leave_status().unwrap(), HubLeaveStatus::Pending { leave, .. } if leave.own_hub_id == OWN && leave.reservation_id == RESERVATION)
    );
    assert!(rig.store().hub_move_recovery().unwrap().null_binding);
    for active in [true, false] {
        assert_eq!(
            error(
                rig.ask_with_activation(rig.to_self(), active, no_question)
                    .await
            )
            .0,
            "hub_leave_pending"
        );
        for params in [
            json!({"self":true}),
            json!({"clear":true}),
            json!({"fingerprint":rig.peer.fingerprint()}),
            json!({"self":true,"after_pairing":true}),
        ] {
            assert_eq!(
                error(rig.set(params, active, no_question).await).0,
                "hub_leave_pending"
            );
        }
    }
    rig.holds
        .assert_calls(&[], "an unconfirmed finalization still fences selections");
    let crate::store::EffectiveHubChoice::Detached(detached) =
        rig.store().hub_effective_role(&rig.own()).unwrap().choice
    else {
        panic!("expected a detachment")
    };
    assert_eq!(detached.generation, services.generation.to_string());

    rig.store()
        .rdv_append_tombstone(&fed_core::rdv::LocalTombstoneRecord {
            x25519_pubkey_hex: rig.account.local.public().to_hex(),
            enrollment_id: "old".into(),
            generation: 1u64.into(),
            supersession_generation: None,
            issued_at_ms: 1u64.into(),
        })
        .unwrap();
    let mut watch = BusWatch::open(&rig, true);
    let mut pending = pending_row(&rig);
    pending["hub"]["generation"] = json!(services.generation.to_string());
    assert_eq!(watch.row().await, pending);
    assert_eq!(read_value(bus_read(&rig, true).await), pending);
    assert_eq!(error(bus_read(&rig, false).await).0, "fed_not_ready");

    rig.sql("DROP TRIGGER refuse_finalize");
    services.script("ckbus.hub_status", Ok(own_linked()));
    let holds: Arc<dyn MoveHolds> = services.clone();
    let now = tokio::time::Instant::now();
    recover(&rig.f.shared, &holds, true).await;
    assert_eq!(tokio::time::Instant::now() - now, RECOVERY_INTERVAL);
    let recovery = services.take_calls(&[
        "ckbus.own_hub_read",
        "ckbus.hub_status",
        "hub.leave_finalize",
    ]);
    assert_eq!(recovery[2], calls[8]);
    assert!(matches!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::Finalized { .. }
    ));
    assert_eq!(watch.row().await, json!({"hub":null}));
    assert_eq!(read_value(bus_read(&rig, true).await), json!({"hub":null}));
    assert_eq!(read_value(bus_read(&rig, false).await), json!({"hub":null}));
    watch.close().await;
}

#[tokio::test]
async fn hub_leave_late_finalize_cannot_finish_a_second_detachment() {
    let rig = joined("leave-late-finalize");
    let services = Services::new(&rig);
    let (release, delay) = oneshot::channel();
    *services.before_finalize_reply.lock().unwrap() = Some(delay);
    script_finalize_bus(&services, own_hub(json!("007")), Some(own_linked()));
    let first = leave_for_real(&rig, &services);
    tokio::pin!(first);
    tokio::select! {
        () = services.wait_for_calls(9) => {},
        outcome = &mut first => panic!("finalization did not wait for ENTO: {outcome:?}"),
    }
    let calls = services.take_calls(
        &[
            VERIFY_PREPARED,
            &[
                "ckbus.own_hub_read",
                "ckbus.hub_status",
                "hub.leave_finalize",
            ],
        ]
        .concat(),
    );
    services.script("ckbus.hub_status", Ok(own_linked()));
    assert_success(ask(&rig, &services, no_question).await);
    assert_eq!(
        services.take_calls(&[
            "ckbus.own_hub_read",
            "ckbus.hub_status",
            "hub.leave_finalize"
        ])[2],
        calls[8]
    );
    rig.sql("DELETE FROM hub_detachment");
    seed_binding(&rig);
    script_finalize_bus(&services, json!({"own_hub":null}), None);
    assert_eq!(
        error(leave_for_real(&rig, &services).await).0,
        "hub_leave_pending"
    );
    let second_key = services.take_calls(&[VERIFY_PREPARED, &["ckbus.own_hub_read"]].concat())[3]
        ["params"]["request_key"]
        .clone();
    assert_ne!(second_key, calls[3]["params"]["request_key"]);
    release.send(()).unwrap();
    assert_eq!(error(first.await).0, "hub_leave_pending");
    assert!(
        matches!(rig.store().hub_leave_status().unwrap(), HubLeaveStatus::Pending { role_revision: 3, leave }
        if second_key == leave.request_key && leave.reservation_id == RESERVATION && leave.own_hub_id == OWN)
    );
    assert!(rig.store().hub_move_recovery().unwrap().null_binding);
}

struct CommitFn<F>(F);

impl<F> CommitLeave for CommitFn<F>
where
    F: Fn(&FedStore, &PreparedLeave, &str) -> Result<LeaveCommit, StoreError> + Send + Sync,
{
    fn commit(
        &self,
        store: &FedStore,
        _own_fingerprint: &str,
        prepared: &PreparedLeave,
        previous_generation: &str,
    ) -> Result<LeaveCommit, StoreError> {
        self.0(store, prepared, previous_generation)
    }
}

fn report_unexpected_commit(
    _: &FedStore,
    _: &PreparedLeave,
    _: &str,
) -> Result<LeaveCommit, StoreError> {
    Ok(LeaveCommit::Saved)
}

#[tokio::test]
async fn hub_leave_requires_one_real_answer_even_when_confirmation_setting_is_off() {
    let rig = joined("leave-question");
    let services = Services::new(&rig);
    rig.f
        .apply_settings(json!({"devices":{"confirm_hub_change":false}}));
    for refusal in [
        OperatorConfirmError::Declined,
        OperatorConfirmError::PresenceUnsupportedPlatform,
    ] {
        let mut questions = 0;
        let answer = ask(&rig, &services, |question| {
            questions += 1;
            assert_eq!(question.english(), "Don't sync this computer with \"Studio\" after all? It goes on with what it had before. Your other computers don't change.");
            assert_eq!(rig.store().hub_leave_status().unwrap(), HubLeaveStatus::None);
            services.take_calls(PREFLIGHT);
            std::future::ready(Err(refusal))
        }).await;
        assert_eq!(
            error(answer),
            (crate::trust_confirmation::REFUSED.into(), Value::Null)
        );
        assert_eq!(questions, 1);
        services.take_calls(&[]);
        assert_eq!(
            rig.store().hub_leave_status().unwrap(),
            HubLeaveStatus::None
        );
    }
}

#[tokio::test]
async fn hub_leave_checks_the_complete_proof_before_asking() {
    let rig = joined("leave-proof");
    let services = Services::new(&rig);
    for (method, reply) in [
        (
            "ckbus.hub_status",
            json!({"linked":false,"state":"not_set_up","hub":null}),
        ),
        ("ckbus.hub_status", hub_link(OWN, services.generation)),
        (
            "ckbus.hub_status",
            hub_link(REMOTE, format!("0{}", services.generation)),
        ),
        (
            "hub.leave_preview",
            json!({"result":{"hub_id":OWN,"installed_hub_id":OWN,"join_id":JOIN,"fleet_id":FLEET}}),
        ),
        (
            "hub.leave_preview",
            json!({"result":{"hub_id":REMOTE,"installed_hub_id":REMOTE,"join_id":JOIN,"fleet_id":FLEET}}),
        ),
    ] {
        services.script(method, Ok(reply));
        assert_eq!(
            error(ask(&rig, &services, no_question).await).0,
            "hub_not_ready"
        );
        services.take_calls(PREFLIGHT);
        assert_eq!(
            rig.store().hub_leave_status().unwrap(),
            HubLeaveStatus::None
        );
    }
    rig.sql(&format!("INSERT INTO hub_move_binding (singleton, request_key, target_fingerprint, null_acknowledged) VALUES (1, '{JOIN}', '{}', 1);
        UPDATE hub SET spki_sha256 = NULL, leaf_port = NULL", rig.peer.fingerprint()));
    assert_eq!(
        error(ask(&rig, &services, no_question).await).0,
        "hub_not_ready"
    );
    services.take_calls(PREFLIGHT);
    assert!(rig.store().hub_move_recovery().unwrap().null_binding);
    assert_eq!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::None
    );
    rig.sql(&format!(
        "UPDATE hub SET spki_sha256 = '{REMOTE}', leaf_port = 4000"
    ));
    let answer = ask(&rig, &services, |_| async {
        Err(OperatorConfirmError::Declined)
    })
    .await;
    assert_eq!(error(answer).0, crate::trust_confirmation::REFUSED);
    services.take_calls(PREFLIGHT);
}

#[tokio::test]
async fn hub_leave_classifies_unavailable_programs_and_refusals() {
    let rig = joined("leave-refusals");
    let services = Services::new(&rig);
    for (requirement, expected_calls, program) in [
        (
            ProviderRequirement::OwnHubRead,
            &PREFLIGHT[..0],
            "CortexKit",
        ),
        (
            ProviderRequirement::Leave,
            &PREFLIGHT[..2],
            "Fonsos and Projects",
        ),
    ] {
        for (why, expected) in [
            (ProviderError::Unavailable, "hub_not_ready"),
            (ProviderError::Unsupported, "hub_leave_unavailable"),
        ] {
            *services.requirements.lock().unwrap() = Some((requirement, why));
            let answer = ask(&rig, &services, no_question).await;
            if expected == "hub_leave_unavailable" {
                assert!(
                    matches!(&answer, HandlerOutcome::Error { message, .. } if message.contains(program))
                );
            }
            assert_eq!(error(answer), (expected.into(), Value::Null));
            services.take_calls(expected_calls);
        }
    }

    for (method, answers, calls, program) in [
        (
            PREFLIGHT[0],
            vec![
                (Ok(json!({"own_hub":null})), "hub_record_unreadable"),
                (
                    Err(provider_refusal("hub_record_unreadable")),
                    "hub_record_unreadable",
                ),
                (
                    Ok(json!({"own_hub":{"hub_id":OWN,"generation":7}})),
                    "fed_target_unavailable",
                ),
            ],
            &PREFLIGHT[..1],
            "CortexKit",
        ),
        (
            PREFLIGHT[2],
            [
                "no_join_pending",
                "join_not_cancellable",
                "hub_has_other_members",
                "join_report_changed",
                "hub_move_held",
                "request_key_reused",
                "hub_not_ready",
            ]
            .into_iter()
            .map(|code| (Err(provider_refusal(code)), code))
            .collect(),
            PREFLIGHT,
            "Fonsos and Projects",
        ),
    ] {
        for (reply, expected) in answers.into_iter().chain([
            (
                Err(ProviderError::NotSent(Some("target_changed".into()))),
                "hub_not_ready",
            ),
            (Err(ProviderError::Unclear(None)), "hub_not_ready"),
            (Err(provider_refusal("not_ready")), "hub_not_ready"),
            (
                Err(provider_refusal("remote_secret_code")),
                "fed_target_unavailable",
            ),
            (
                Err(provider_refusal("caller_forbidden")),
                "fed_target_unavailable",
            ),
            (
                Err(ProviderError::NotSent(Some("caller_forbidden".into()))),
                "fed_target_unavailable",
            ),
        ]) {
            services.script(method, reply);
            let answer = ask(&rig, &services, no_question).await;
            if expected == "fed_target_unavailable" {
                assert!(
                    matches!(&answer, HandlerOutcome::Error { message, .. } if message.contains(program) && !message.contains("remote_secret_code"))
                );
            }
            assert_eq!(error(answer), (expected.into(), Value::Null));
            services.take_calls(calls);
            assert_eq!(
                rig.store().hub_leave_status().unwrap(),
                HubLeaveStatus::None
            );
        }
    }

    let mut previous_key = String::new();
    for (reply, code) in [
        "no_join_pending",
        "join_not_cancellable",
        "hub_has_other_members",
        "join_report_changed",
        "hub_move_held",
        "request_key_reused",
        "hub_not_ready",
    ]
    .into_iter()
    .map(|code| (Err(provider_refusal(code)), code))
    .chain([
        (Err(ProviderError::Unclear(None)), "join_report_changed"),
        (
            Ok(json!({"result":{"reservation_id":RESERVATION}})),
            "join_report_changed",
        ),
        (
            Ok(json!({"result":{"reservation_id":RESERVATION,"installed_hub_id":REMOTE}})),
            "join_report_changed",
        ),
        (
            Ok(json!({"reservation_id":RESERVATION,"installed_hub_id":OWN})),
            "join_report_changed",
        ),
    ]) {
        services.script("hub.leave_prepare", reply);
        let mut asked = false;
        let answer = ask(&rig, &services, |_| {
            asked = true;
            std::future::ready(Ok(()))
        })
        .await;
        assert!(asked, "a settled abort requires a fresh question");
        assert_eq!(error(answer), (code.into(), Value::Null));
        let key = assert_aborted(&rig, &services, PREPARE);
        assert_ne!(key, previous_key);
        previous_key = key;
    }

    let disabled = leave::direct(
        Some(rig.f.runtime.clone()),
        Some(&Principal::Direct),
        &json!({"params":{}}),
        HubLeaveActivation::for_test(false),
        Some(services.clone()),
        no_question,
        None,
    )
    .await;
    assert!(matches!(disabled, HandlerOutcome::Error { code, message }
        if code == "hub_leave_unavailable" && message == "Update Connected Devices before cancelling this join."));
    services.take_calls(&[]);
    assert_eq!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::None
    );
    let absent = leave::direct(
        None,
        Some(&Principal::Direct),
        &json!({"params":{}}),
        HubLeaveActivation::for_test(true),
        Some(services.clone()),
        no_question,
        None,
    )
    .await;
    assert_eq!(error(absent).0, "fed_not_ready");
    let unauthorized = leave::direct(
        Some(rig.f.runtime.clone()),
        None,
        &json!({"params":{}}),
        HubLeaveActivation::for_test(true),
        Some(services.clone()),
        no_question,
        None,
    )
    .await;
    assert_eq!(
        error(unauthorized),
        ("fed_not_authorized".into(), Value::Null)
    );
    rig.choose(Some(&rig.own()));
    assert_eq!(
        error(ask(&rig, &services, no_question).await).0,
        "no_join_pending"
    );
    services.take_calls(&[]);
    rig.sql("ALTER TABLE hub_leave_intent RENAME TO unreadable_leave_intent");
    assert_eq!(
        error(ask(&rig, &services, no_question).await).0,
        "fed_store_error"
    );
    services.take_calls(&[]);
}

#[tokio::test]
async fn hub_leave_revalidates_the_confirmed_choice_pin_pairing_and_name() {
    let rig = joined("leave-race");
    let services = Services::new(&rig);
    let peer = rig.peer.to_hex();
    let fingerprint = rig.peer.fingerprint();
    for (change, restore) in [
        (format!("UPDATE paired_devices SET name = 'Renamed' WHERE public_key_hex = '{peer}'"),
         format!("UPDATE paired_devices SET name = 'Studio' WHERE public_key_hex = '{peer}'")),
        (format!("UPDATE hub SET spki_sha256 = '{OWN}'"), format!("UPDATE hub SET spki_sha256 = '{REMOTE}'")),
        (format!("UPDATE hub SET fingerprint = '{}'", rig.own()), format!("UPDATE hub SET fingerprint = '{fingerprint}'")),
        (format!("UPDATE roster SET ceremony_counter = ceremony_counter + 1 WHERE peer_pubkey_hex = '{peer}'"),
         String::new()),
        ("UPDATE hub SET generation = generation + 1".into(), "UPDATE hub SET generation = generation - 1".into()),
        (format!("UPDATE hub SET set_by = '{JOIN}'"), format!("UPDATE hub SET set_by = '{}'", rig.own())),
    ] {
        let answer = ask(&rig, &services, |_| {
            rig.sql(&change);
            std::future::ready(Ok(()))
        }).await;
        assert_eq!(error(answer).0, "join_report_changed", "{change}");
        services.take_calls(PREFLIGHT);
        assert_eq!(rig.store().hub_leave_status().unwrap(), HubLeaveStatus::None);
        rig.sql(&restore);

        let path = rig.account.path.clone();
        let sql = change.clone();
        *services.after_prepare.lock().unwrap() = Some(Box::new(move || {
            rusqlite::Connection::open(path).unwrap().execute_batch(&sql).unwrap();
        }));
        let answer = ask_with_commit(&rig, &services, |_| async { Ok(()) }, Some(Arc::new(CommitFn(report_unexpected_commit)))).await;
        assert_eq!(error(answer).0, "join_report_changed", "after prepare: {change}");
        assert_aborted(&rig, &services, VERIFY_PREPARED);
        rig.sql(&restore);
    }
    for (own_hub, calls) in [
        (Value::Null, &VERIFY_PREPARED[..5]),
        (json!({"hub_id":REMOTE,"generation":"007"}), VERIFY_PREPARED),
    ] {
        services.script(
            "hub.leave_prepare",
            Ok(json!({"result":{"reservation_id":RESERVATION,"installed_hub_id":OWN}})),
        );
        services.script("ckbus.own_hub_read", Ok(json!({"own_hub":own_hub})));
        assert_eq!(
            error(ask(&rig, &services, |_| async { Ok(()) }).await).0,
            "join_report_changed"
        );
        assert_aborted(&rig, &services, calls);
    }
    let answer = ask(&rig, &services, |_| {
        services.script(
            "ckbus.hub_status",
            Ok(unreachable_hub(REMOTE, services.generation + 1)),
        );
        std::future::ready(Ok(()))
    })
    .await;
    assert_eq!(error(answer).0, "join_report_changed");
    assert_aborted(&rig, &services, VERIFY_PREPARED);
    rig.bind_peer_machine(JOIN);
    let withheld = ask(&rig, &services, |question| {
        assert!(question.english().contains("Studio"));
        let attempt = rig.store().hub_hello_attempt(rig.peer).unwrap();
        rig.store()
            .record_session_facts(
                rig.peer,
                attempt.pairing.unwrap(),
                attempt,
                &HelloAnnouncement {
                    machine_id: Some(FLEET.into()),
                    ..Default::default()
                },
                fed_core::time::now_ms(),
            )
            .unwrap();
        std::future::ready(Ok(()))
    })
    .await;
    assert_eq!(error(withheld).0, "join_report_changed");
    services.take_calls(PREFLIGHT);
    assert_eq!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::None
    );
    let answer = ask(&rig, &services, |question| {
        assert_eq!(question.english(), "Don't sync this computer with the other computer after all? It goes on with what it had before. Your other computers don't change.");
        std::future::ready(Err(OperatorConfirmError::Declined))
    }).await;
    assert_eq!(error(answer).0, crate::trust_confirmation::REFUSED);
    services.take_calls(PREFLIGHT);
}

fn assert_aborted(rig: &Rig, services: &Services, prefix: &[&str]) -> String {
    let mut expected = prefix.to_vec();
    expected.push("hub.leave_abort");
    let calls = services.take_calls(&expected);
    let key = calls[3]["params"]["request_key"].as_str().unwrap();
    assert_eq!(calls.last().unwrap()["params"], json!({"request_key":key}));
    assert_eq!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::None
    );
    key.into()
}

fn restart_from_saved_store(rig: &Rig) -> InventoryFixture {
    restart_from_saved_store_as(rig, "restarted")
}

fn restart_from_saved_store_as(rig: &Rig, name: &str) -> InventoryFixture {
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};

    let dir = rig.account.dir.join(name);
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("store.db").to_string_lossy().into_owned();
    rusqlite::Connection::open(&rig.account.path)
        .unwrap()
        .execute("VACUUM INTO ?1", [&path])
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let store = FedStore::open(&StorageDescriptor {
        module_id: "qr-test".into(),
        storage_namespace: "default".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite { path },
    })
    .unwrap();
    InventoryFixture::with_named_peer(
        "leave-restarted",
        rig.peer,
        "Studio",
        Arc::new(store),
        rig.account.local.clone(),
    )
}

#[tokio::test]
async fn hub_leave_abort_needs_a_saved_removal_and_never_asks_on_a_retry() {
    let rig = joined("leave-abort-removal");
    let services = Services::new(&rig);
    let before = rig.choice();
    let abort_calls = ["hub.leave_abort"];

    // Even an acknowledged abort cannot settle an intent that SQLite did not remove.
    rig.sql(
        "CREATE TRIGGER refuse_forget BEFORE DELETE ON hub_leave_intent
             BEGIN SELECT RAISE(IGNORE); END",
    );
    services.script(
        "hub.leave_prepare",
        Err(provider_refusal("join_not_cancellable")),
    );
    let answer = ask(&rig, &services, |_| async { Ok(()) }).await;
    assert_eq!(error(answer).0, "hub_leave_aborting");
    let calls = services.take_calls(&[
        PREPARE[0],
        PREPARE[1],
        PREPARE[2],
        PREPARE[3],
        abort_calls[0],
    ]);
    let key = calls[3]["params"]["request_key"].as_str().unwrap();
    assert_eq!(calls[4]["params"], json!({"request_key":key}));
    assert_eq!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::Intent(key.into())
    );

    rig.sql(
        "DROP TRIGGER refuse_forget;
             CREATE TRIGGER refuse_forget BEFORE DELETE ON hub_leave_intent
             BEGIN SELECT RAISE(FAIL, 'could not forget'); END",
    );
    assert_eq!(
        error(ask(&rig, &services, no_question).await).0,
        "hub_leave_aborting"
    );
    assert_eq!(
        services.take_calls(&abort_calls)[0]["params"],
        json!({"request_key":key})
    );
    assert_eq!(
        error(
            rig.ask_with_activation(rig.to_peer(), true, no_question)
                .await
        )
        .0,
        "hub_leave_aborting"
    );
    assert_eq!(rig.choice(), before);

    let restarted = restart_from_saved_store(&rig);
    let retry = leave::direct(
        Some(restarted.runtime.clone()),
        Some(&Principal::Direct),
        &json!({"params":{}}),
        HubLeaveActivation::for_test(false),
        Some(services.clone()),
        no_question,
        None,
    )
    .await;
    assert_eq!(error(retry).0, "hub_leave_aborting");
    assert_eq!(
        services.take_calls(&abort_calls)[0]["params"],
        json!({"request_key":key})
    );
    assert_eq!(
        restarted.shared.store.hub_leave_status().unwrap(),
        HubLeaveStatus::Intent(key.into())
    );

    rig.sql("DROP TRIGGER refuse_forget");
    assert_eq!(
        error(ask(&rig, &services, no_question).await).0,
        "hub_leave_aborting"
    );
    assert_eq!(
        services.take_calls(&abort_calls)[0]["params"],
        json!({"request_key":key})
    );
    assert_eq!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::None
    );

    // SQLite reports the statement error even though FAIL preserves a change
    // already made by the statement. Rereading must recognize the clean abort.
    rig.sql(
        "CREATE TRIGGER lose_forget_result AFTER DELETE ON hub_leave_intent
             BEGIN SELECT RAISE(FAIL, 'forget result lost'); END",
    );
    services.script(
        "hub.leave_prepare",
        Err(provider_refusal("join_not_cancellable")),
    );
    let answer = ask(&rig, &services, |_| async { Ok(()) }).await;
    assert_eq!(error(answer).0, "join_not_cancellable");
    assert_ne!(assert_aborted(&rig, &services, PREPARE), key);
    assert_eq!(rig.choice(), before);
}

#[tokio::test]
async fn hub_leave_recovery_aborts_a_delayed_prepare_before_it_can_reserve() {
    use crate::runtime::hub_provider::LeavePreview;

    let rig = joined("leave-delayed-prepare");
    let services = Services::new(&rig);
    let before = rig.choice();
    let plan = rig
        .store()
        .hub_targeted_move_plan(rig.account.local.public(), HubMoveTarget::Own)
        .unwrap();
    let no_session = |_, _| None::<((), fed_core::frame::HubAnnouncement)>;
    services.script("hub.leave_prepare", Err(ProviderError::Unclear(None)));
    services.script("hub.leave_abort", Err(ProviderError::Unclear(None)));
    assert_eq!(
        error(leave_for_real(&rig, &services).await).0,
        "hub_leave_aborting"
    );
    let calls = services.take_calls(&[PREPARE, &["hub.leave_abort"]].concat());
    let delayed = &calls[3];
    let key = delayed["params"]["request_key"].as_str().unwrap();
    assert_eq!(calls[4]["params"], json!({"request_key":key}));

    rig.holds.absent.store(true, Ordering::SeqCst);
    let restarted = restart_from_saved_store(&rig);
    for f in [&rig.f, &restarted] {
        let holds: Arc<dyn MoveHolds> = services.clone();
        assert_eq!(
            error(
                direct(
                    Some((f.runtime.clone(), holds)),
                    Some(&Principal::Direct),
                    &json!({"params":rig.to_self()}),
                    HubLeaveActivation::for_test(true),
                    no_question,
                )
                .await
            )
            .0,
            "hub_leave_aborting"
        );
        let store = &f.shared.store;
        assert_eq!(
            store.hub_leave_status().unwrap(),
            HubLeaveStatus::Intent(key.into())
        );
        assert!(store.hub_move_recovery().unwrap().pending.is_none());
        assert_eq!(store.hub_read().unwrap().map(|row| row.choice), before);
    }
    assert_eq!(
        rig.store().hub_move_begin(&plan, FLEET).unwrap(),
        HubMoveWrite::LeaveAborting
    );
    assert_eq!(
        rig.store()
            .hub_move_commit_hold(&plan, FLEET, HubMoveHold::Persistent, no_session)
            .unwrap(),
        HubMoveWrite::LeaveAborting
    );
    services.take_calls(&[]);
    rig.holds
        .assert_calls(&[], "the move cannot clear a leave intent");

    rig.holds.absent.store(false, Ordering::SeqCst);
    let holds: Arc<dyn MoveHolds> = services.clone();
    tokio::time::timeout(SOON, recover(&restarted.shared, &holds, true))
        .await
        .unwrap();
    assert_eq!(
        services.take_calls(&["hub.leave_abort"])[0]["params"],
        json!({"request_key":key})
    );
    assert_eq!(
        restarted.shared.store.hub_leave_status().unwrap(),
        HubLeaveStatus::None
    );

    // Let the transport deliver the original prepare only after recovery's abort.
    let service = holds.connect(ProviderRequirement::Leave).await.unwrap();
    let preview = LeavePreview {
        fleet_id: Some(FLEET.into()),
        hub_id: REMOTE.into(),
        installed_hub_id: OWN.into(),
        join_id: JOIN.into(),
    };
    assert!(
        matches!(service.call(HubRequest::LeavePrepare { request_key: key, preview: &preview }).await,
        Err(ProviderError::Refused { code, .. }) if code == "request_key_reused")
    );
    assert_eq!(
        services.take_calls(&["hub.leave_prepare"]).as_slice(),
        std::slice::from_ref(delayed)
    );
    assert_eq!(
        restarted.shared.store.hub_leave_status().unwrap(),
        HubLeaveStatus::None
    );
    assert_eq!(
        restarted
            .shared
            .store
            .hub_read()
            .unwrap()
            .map(|row| row.choice),
        before
    );
}

fn write_test_detachment(
    path: &std::path::Path,
    prepared: &PreparedLeave,
    previous_generation: &str,
) -> Result<LeaveCommit, StoreError> {
    let failed = |why: rusqlite::Error| StoreError::Backend(why.to_string());
    let mut conn = rusqlite::Connection::open(path).map_err(failed)?;
    conn.pragma_update(None, "foreign_keys", true)
        .map_err(failed)?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(failed)?;
    tx.execute(
        "INSERT INTO hub_detachment (singleton, previous_generation, request_key, reservation_id, own_hub_id)
         VALUES (1, ?1, ?2, ?3, ?4)",
        rusqlite::params![previous_generation, prepared.intent.request_key, prepared.reservation_id, prepared.intent.own_hub_id],
    ).map_err(failed)?;
    tx.execute(
        "DELETE FROM hub_leave_intent WHERE request_key = ?1",
        [&prepared.intent.request_key],
    )
    .map_err(failed)?;
    let _ = tx.commit();
    // Hide the result from the caller to exercise its recovery on both sides of COMMIT.
    Ok(LeaveCommit::SaveUnknown)
}

#[tokio::test]
async fn hub_leave_reconciles_commit_failure_before_aborting() {
    let rig = joined("leave-commit-outcome");
    let services = Services::new(&rig);
    let path = rig.account.path.clone();
    let commit: Arc<dyn CommitLeave> = Arc::new(CommitFn(
        move |_: &FedStore, prepared: &PreparedLeave, generation: &str| {
            write_test_detachment(&path, prepared, generation)
        },
    ));
    let before = rig.choice();

    rig.sql(
        "CREATE TRIGGER refuse_commit BEFORE INSERT ON hub_detachment
             BEGIN SELECT RAISE(FAIL, 'fail before COMMIT'); END",
    );
    let answer = ask_with_commit(&rig, &services, |_| async { Ok(()) }, Some(commit.clone())).await;
    assert_eq!(error(answer).0, "fed_store_error");
    assert_aborted(&rig, &services, VERIFY_PREPARED);

    rig.sql("DROP TRIGGER refuse_commit;
             CREATE TABLE leave_commit_parent (id INTEGER PRIMARY KEY);
             CREATE TABLE leave_commit_child (id INTEGER REFERENCES leave_commit_parent(id) DEFERRABLE INITIALLY DEFERRED);
             CREATE TRIGGER refuse_commit AFTER INSERT ON hub_detachment
             BEGIN INSERT INTO leave_commit_child VALUES (1); END");
    let answer = ask_with_commit(&rig, &services, |_| async { Ok(()) }, Some(commit.clone())).await;
    assert_eq!(error(answer).0, "fed_store_error");
    assert_aborted(&rig, &services, VERIFY_PREPARED);

    services.script("hub.leave_abort", Err(ProviderError::Unclear(None)));
    let answer = ask_with_commit(&rig, &services, |_| async { Ok(()) }, Some(commit.clone())).await;
    assert_eq!(error(answer).0, "hub_leave_aborting");
    let calls = services.take_calls(&[VERIFY_PREPARED, &["hub.leave_abort"]].concat());
    let key = calls[3]["params"]["request_key"].as_str().unwrap();
    assert_eq!(calls[6]["params"], json!({"request_key":key}));
    assert_eq!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::Intent(key.into())
    );
    assert_eq!(
        error(ask(&rig, &services, no_question).await).0,
        "hub_leave_aborting"
    );
    assert_eq!(
        services.take_calls(&["hub.leave_abort"])[0]["params"],
        json!({"request_key":key})
    );

    *services.after_prepare.lock().unwrap() = Some(Box::new(|| {
        crate::blocking::fault::arm_panic("read main computer leave status");
    }));
    let answer = ask_with_commit(&rig, &services, |_| async { Ok(()) }, Some(commit.clone())).await;
    assert_eq!(error(answer).0, "hub_leave_pending");
    let calls = services.take_calls(VERIFY_PREPARED);
    let key = calls[3]["params"]["request_key"].as_str().unwrap();
    for active in [false, true] {
        crate::blocking::fault::arm_panic("main computer move");
        assert_eq!(
            error(
                rig.ask_with_activation(rig.to_peer(), active, no_question)
                    .await
            )
            .0,
            "hub_leave_pending"
        );
        for selector in [
            json!({"fingerprint": rig.peer.fingerprint()}),
            json!({"self": true, "after_pairing": true}),
            json!({"clear": true}),
        ] {
            crate::blocking::fault::arm_panic("main computer move");
            assert_eq!(
                error(rig.set(selector, active, no_question).await).0,
                "hub_leave_pending"
            );
        }
    }
    crate::blocking::fault::arm_panic("read main computer leave status");
    assert_eq!(error(reader_leave(&rig).await).0, "hub_leave_pending");
    services.take_calls(&[]);
    let holds: Arc<dyn MoveHolds> = services.clone();
    tokio::time::timeout(SOON, recover(&rig.f.shared, &holds, true))
        .await
        .unwrap();
    assert_eq!(
        services.take_calls(&["hub.leave_abort"])[0]["params"],
        json!({"request_key":key})
    );
    assert_eq!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::None
    );

    rig.sql("DROP TRIGGER refuse_commit");
    *services.after_prepare.lock().unwrap() = Some(Box::new(|| {
        crate::blocking::fault::arm_panic("read main computer leave status");
    }));
    script_finalize_bus(&services, json!({"own_hub":null}), None);
    let answer = ask_with_commit(&rig, &services, |_| async { Ok(()) }, Some(commit)).await;
    assert_eq!(error(answer).0, "hub_leave_pending");
    let calls = services.take_calls(VERIFY_PREPARED);
    let key = calls[3]["params"]["request_key"].as_str().unwrap();
    assert!(
        matches!(rig.store().hub_leave_status().unwrap(), HubLeaveStatus::Pending { leave, .. }
        if leave.request_key == key && leave.reservation_id == RESERVATION && leave.own_hub_id == OWN)
    );
    tokio::time::timeout(SOON, recover(&rig.f.shared, &holds, true))
        .await
        .unwrap();
    services.take_calls(&["ckbus.own_hub_read"]);
    assert_eq!(rig.choice(), before);
}

#[tokio::test]
async fn hub_leave_settles_move_work_before_and_after_the_question() {
    let rig = joined("leave-move-held");
    let services = Services::new(&rig);
    let pending = format!("INSERT INTO hub_move_pending (singleton, request_key, target_admission) VALUES (1, '{JOIN}', 1)");
    rig.sql(&pending);
    rig.holds.absent.store(true, Ordering::SeqCst);
    assert_eq!(
        error(ask(&rig, &services, no_question).await).0,
        "hub_move_held"
    );
    let restarted = restart_from_saved_store(&rig);
    let store = &restarted.shared.store;
    assert_eq!(
        error(
            leave::direct(
                Some(restarted.runtime.clone()),
                Some(&Principal::Direct),
                &json!({"params":{}}),
                HubLeaveActivation::for_test(true),
                Some(services.clone()),
                no_question,
                None,
            )
            .await
        )
        .0,
        "hub_move_held"
    );
    assert_eq!(
        store
            .hub_move_recovery()
            .unwrap()
            .pending
            .unwrap()
            .request_key,
        JOIN
    );
    assert_eq!(store.hub_leave_status().unwrap(), HubLeaveStatus::None);
    rig.holds
        .assert_calls(&[], "the unavailable provider cannot settle the move");
    services.take_calls(&[]);
    rig.holds.absent.store(false, Ordering::SeqCst);
    let answer = ask(&rig, &services, |_| {
        rig.holds
            .assert_calls(&["hub.cancel_move"], "settled before asking");
        assert!(rig.store().hub_move_recovery().unwrap().pending.is_none());
        rig.sql(&pending);
        rig.holds.absent.store(true, Ordering::SeqCst);
        std::future::ready(Ok(()))
    })
    .await;
    assert_eq!(error(answer).0, "hub_move_held");
    assert_eq!(
        rig.store()
            .hub_move_recovery()
            .unwrap()
            .pending
            .unwrap()
            .request_key,
        JOIN
    );
    assert_eq!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::None
    );
    services.take_calls(PREFLIGHT);
    rig.sql(&format!("DELETE FROM hub_move_pending;
        INSERT INTO hub_move_binding (singleton, request_key, target_fingerprint) VALUES (1, '{JOIN}', '{}')", rig.peer.fingerprint()));
    assert_eq!(
        error(ask(&rig, &services, no_question).await).0,
        "hub_move_held"
    );
    assert!(rig
        .store()
        .hub_move_recovery()
        .unwrap()
        .notification
        .is_some());
    services.take_calls(&[]);
}

#[tokio::test]
async fn hub_leave_waits_for_a_running_admission_then_uses_its_committed_choice() {
    let rig = joined("leave-running-move");
    let services = Services::new(&rig);
    let gate = Arc::new(Semaphore::new(0));
    *rig.holds.gate.lock().unwrap() = Some(gate.clone());
    let moving = rig.start(rig.to_self());
    tokio::time::timeout(SOON, rig.holds.entered.notified())
        .await
        .unwrap();
    let leaving = ask(&rig, &services, no_question);
    tokio::pin!(leaving);
    assert!(
        tokio::time::timeout(Duration::from_millis(40), &mut leaving)
            .await
            .is_err()
    );
    services.take_calls(&[]);
    gate.add_permits(1);
    assert_done(tokio::time::timeout(SOON, moving).await.unwrap().unwrap());
    assert_eq!(
        error(tokio::time::timeout(SOON, leaving).await.unwrap()).0,
        "no_join_pending"
    );
    services.take_calls(&[]);
    rig.holds
        .assert_calls(&["hub.admit_move"], "leave must not abort the running move");
}

struct PreparedProbe {
    arrived: Notify,
    resume: StdMutex<Option<oneshot::Receiver<()>>>,
}

impl CommitLeave for PreparedProbe {
    fn commit(
        &self,
        store: &FedStore,
        _own_fingerprint: &str,
        prepared: &PreparedLeave,
        previous_generation: &str,
    ) -> Result<LeaveCommit, StoreError> {
        assert!(store.hub_move_turn.try_lock().is_err());
        assert_eq!(
            store.hub_leave_status().unwrap(),
            HubLeaveStatus::Intent(prepared.intent.request_key.clone())
        );
        assert_eq!(prepared.intent.join_id, JOIN);
        assert_eq!(prepared.intent.own_generation.as_deref(), Some("007"));
        assert_eq!(prepared.reservation_id, RESERVATION);
        assert_eq!(previous_generation, "007");
        self.arrived.notify_one();
        let resume = self.resume.lock().unwrap().take().unwrap();
        let _ = resume.blocking_recv();
        Ok(LeaveCommit::Changed)
    }
}

fn assert_saved_intent(conn: &rusqlite::Connection, key: &str, fleet_id: &str) {
    let saved: (String, String, String, String, String, String) = conn.query_row(
        "SELECT request_key, join_id, fleet_id, hub_id, own_hub_id, own_generation FROM hub_leave_intent",
        [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
    ).unwrap();
    assert_eq!(
        (&*saved.0, &*saved.1, &*saved.2, &*saved.3, &*saved.4, &*saved.5),
        (key, JOIN, fleet_id, REMOTE, OWN, "007")
    );
}

#[tokio::test]
async fn hub_leave_keeps_the_confirmed_join_and_prepared_work_outlives_the_caller() {
    let rig = joined("leave-owned-prepare");
    let services = Services::new(&rig);
    services.script(
        "hub.leave_prepare",
        Err(provider_refusal("join_report_changed")),
    );
    let replaced = ask(&rig, &services, |_| {
        *services.join_id.lock().unwrap() = FLEET;
        std::future::ready(Ok(()))
    })
    .await;
    assert_eq!(error(replaced).0, "join_report_changed");
    let calls = services.take_calls(&[
        PREFLIGHT[0],
        PREFLIGHT[1],
        PREFLIGHT[2],
        "hub.leave_prepare",
        "hub.leave_abort",
    ]);
    assert_eq!(calls[3]["params"]["join_id"], JOIN);
    assert_eq!(
        calls[3]["params"]["request_key"],
        calls[4]["params"]["request_key"]
    );
    assert_eq!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::None
    );
    *services.join_id.lock().unwrap() = JOIN;

    let (resume, wait) = oneshot::channel();
    let probe = Arc::new(PreparedProbe {
        arrived: Notify::new(),
        resume: StdMutex::new(Some(wait)),
    });
    let joining = tokio::spawn({
        let runtime = rig.f.runtime.clone();
        let services = services.clone();
        let probe = probe.clone();
        async move {
            leave::direct(
                Some(runtime),
                Some(&Principal::Direct),
                &json!({"params":{}}),
                HubLeaveActivation::for_test(true),
                Some(services.clone()),
                |_| async { Ok(()) },
                Some(probe),
            )
            .await
        }
    });
    tokio::time::timeout(SOON, probe.arrived.notified())
        .await
        .unwrap();
    let calls = services.take_calls(VERIFY_PREPARED);
    let sent = &calls[3]["params"];
    assert_eq!(sent["join_id"], JOIN);
    let key = sent["request_key"].as_str().unwrap();
    let conn = rusqlite::Connection::open(&rig.account.path).unwrap();
    assert_saved_intent(&conn, key, FLEET);
    assert_eq!(
        conn.query_row("SELECT count(*) FROM hub_detachment", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    let restarted = restart_from_saved_store(&rig);
    joining.abort();
    assert!(joining.await.unwrap_err().is_cancelled());
    assert!(rig.store().hub_move_turn.try_lock().is_err());
    resume.send(()).unwrap();
    let _turn = tokio::time::timeout(SOON, rig.store().hub_move_turn.lock())
        .await
        .unwrap();
    let calls = services.take_calls(&["hub.leave_abort"]);
    assert_eq!(calls[0]["params"]["request_key"], key);
    assert_eq!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::None
    );
    drop(_turn);

    // The restarted process has the intent but not the in-memory reservation.
    assert_eq!(
        restarted.shared.store.hub_leave_status().unwrap(),
        HubLeaveStatus::Intent(key.into())
    );
    let restarted_services = Services::new(&rig);
    let (registration, changes) = watch::channel(Some(json!("original").into()));
    restarted_services.script("hub.leave_abort", Ok(json!({}))); // Not an acknowledgment.
    let recovery = tokio::spawn({
        let shared = restarted.shared.clone();
        let holds: Arc<dyn MoveHolds> = restarted_services.clone();
        async move { recover_on_registration(&shared, &holds, true, changes).await }
    });
    restarted_services.wait_for_calls(1).await;
    assert_eq!(
        restarted_services.take_calls(&["hub.leave_abort"])[0]["params"],
        json!({"request_key":key})
    );
    assert_eq!(
        restarted.shared.store.hub_leave_status().unwrap(),
        HubLeaveStatus::Intent(key.into())
    );
    registration.send_replace(Some(json!("replacement").into()));
    tokio::time::timeout(SOON, recovery).await.unwrap().unwrap();
    assert_eq!(
        restarted_services.take_calls(&["hub.leave_abort"])[0]["params"],
        json!({"request_key":key})
    );
    assert_eq!(
        restarted.shared.store.hub_leave_status().unwrap(),
        HubLeaveStatus::None
    );
}

#[tokio::test]
async fn hub_leave_commit_turn_excludes_a_second_leave_selection_and_recovery() {
    let rig = joined("leave-running-commit");
    let services = Services::new(&rig);
    let arrived = Arc::new(Notify::new());
    let (resume, wait) = oneshot::channel();
    let commit: Arc<dyn CommitLeave> = Arc::new(CommitFn({
        let path = rig.account.path.clone();
        let arrived = arrived.clone();
        let wait = StdMutex::new(Some(wait));
        move |_: &FedStore, prepared: &PreparedLeave, generation: &str| {
            arrived.notify_one();
            let wait = wait.lock().unwrap().take().unwrap();
            let _ = wait.blocking_recv();
            write_test_detachment(&path, prepared, generation)
        }
    }));
    let leaving = ask_with_commit(&rig, &services, |_| async { Ok(()) }, Some(commit));
    tokio::pin!(leaving);
    tokio::select! {
        result = tokio::time::timeout(SOON, arrived.notified()) => result.unwrap(),
        outcome = &mut leaving => panic!("leave finished before its commit: {outcome:?}"),
    }
    let calls = services.take_calls(VERIFY_PREPARED);
    let key = calls[3]["params"]["request_key"].as_str().unwrap();
    assert_eq!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::Intent(key.into())
    );

    let second_leave = ask(&rig, &services, no_question);
    let selecting = rig.ask_with_activation(rig.to_self(), true, no_question);
    let holds: Arc<dyn MoveHolds> = services.clone();
    let (registration, changes) = watch::channel(Some(json!("original").into()));
    registration.send_replace(Some(json!("replacement").into()));
    let recovering = recover_on_registration(&rig.f.shared, &holds, true, changes);
    tokio::pin!(second_leave, selecting, recovering);
    std::future::poll_fn(|cx| {
        assert!(second_leave.as_mut().poll(cx).is_pending());
        assert!(recovering.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    assert!(
        tokio::time::timeout(Duration::from_millis(40), &mut selecting)
            .await
            .is_err()
    );
    services.take_calls(&[]);
    services.script("ckbus.own_hub_read", Ok(json!({"own_hub":null})));
    services.script("ckbus.own_hub_read", Ok(json!({"own_hub":null})));
    resume.send(()).unwrap();
    let (first, second, selection, ()) = tokio::time::timeout(SOON, async {
        tokio::join!(leaving, second_leave, selecting, recovering)
    })
    .await
    .unwrap();
    for outcome in [first, second, selection] {
        assert_eq!(error(outcome).0, "hub_leave_pending");
    }
    services.take_calls(&["ckbus.own_hub_read", "ckbus.own_hub_read"]);
    rig.holds
        .assert_calls(&[], "selection cannot cancel a running leave");
    assert!(
        matches!(rig.store().hub_leave_status().unwrap(), HubLeaveStatus::Pending { leave, .. }
        if leave.request_key == key && leave.reservation_id == RESERVATION)
    );
}

#[tokio::test]
async fn hub_leave_never_prepares_after_a_failed_or_uncertain_intent_save() {
    let rig = joined("leave-intent-save");
    let services = Services::new(&rig);
    rig.sql(
        "CREATE TRIGGER refused_intent BEFORE INSERT ON hub_leave_intent
              BEGIN SELECT RAISE(FAIL, 'refuse intent'); END",
    );
    let answer = ask(&rig, &services, |_| async { Ok(()) }).await;
    assert_eq!(error(answer).0, "fed_store_error");
    services.take_calls(PREFLIGHT);
    assert_eq!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::None
    );

    // Let the insert succeed but make COMMIT itself return an error.
    rig.sql("DROP TRIGGER refused_intent;
        CREATE TABLE leave_test_parent (id INTEGER PRIMARY KEY);
        CREATE TABLE leave_test_child (id INTEGER REFERENCES leave_test_parent(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER refused_intent AFTER INSERT ON hub_leave_intent
        BEGIN INSERT INTO leave_test_child VALUES (1); END");
    let answer = ask(&rig, &services, |_| async { Ok(()) }).await;
    assert_eq!(error(answer).0, "hub_leave_pending");
    services.take_calls(PREFLIGHT);
    assert_eq!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::None
    );
    rig.sql("DROP TRIGGER refused_intent");

    // Once the save is confirmed again, an unusable reservation aborts the
    // exact key that was prepared, and keeps the shared choice.
    services.script(
        "hub.leave_prepare",
        Ok(json!({"result":{"reservation_id":RESERVATION,"installed_hub_id":REMOTE}})),
    );
    let before = rig.choice();
    let answer = ask(&rig, &services, |_| async { Ok(()) }).await;
    assert_eq!(error(answer).0, "join_report_changed");
    let calls = services.take_calls(&[
        PREFLIGHT[0],
        PREFLIGHT[1],
        PREFLIGHT[2],
        "hub.leave_prepare",
        "hub.leave_abort",
    ]);
    assert_eq!(
        calls[3]["params"]["request_key"],
        calls[4]["params"]["request_key"]
    );
    assert_eq!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::None
    );
    assert_eq!(rig.choice(), before);
}

#[tokio::test]
async fn hub_leave_reconciles_a_landed_save_only_by_its_exact_key() {
    use crate::store::{HubLeaveBegin, HubLeaveCommit, HubLeaveIntent, HubLeaveTargetRead};

    let rig = joined("leave-unknown-save-key");
    let services = Services::new(&rig);
    let holds: Arc<dyn MoveHolds> = services.clone();
    let store = rig.store();
    let _turn = store.hub_move_turn.lock().await;
    let own = rig.own();
    let HubLeaveTargetRead::Remote(target) = store.hub_leave_target(&own).unwrap() else {
        panic!("expected a remote main computer");
    };
    // Simulate the write reaching SQLite but its caller not receiving the result.
    let intent = HubLeaveIntent {
        request_key: JOIN.into(),
        join_id: JOIN.into(),
        fleet_id: FLEET.into(),
        own_hub_id: OWN.into(),
        own_generation: None,
        target,
    };
    let pending_move = format!("INSERT INTO hub_move_pending (singleton, request_key, target_admission) VALUES (1, '{FLEET}', 1)");
    rig.sql(&pending_move);
    assert_eq!(
        store.hub_leave_begin(&own, &intent).unwrap(),
        HubLeaveBegin::MoveHeld
    );
    assert_eq!(
        store
            .hub_move_recovery()
            .unwrap()
            .pending
            .unwrap()
            .request_key,
        FLEET
    );
    assert_eq!(store.hub_leave_status().unwrap(), HubLeaveStatus::None);
    rig.sql("DELETE FROM hub_move_pending");
    assert_eq!(
        store.hub_leave_begin(&own, &intent).unwrap(),
        HubLeaveBegin::Saved
    );
    // Exercise the commit check independently of the earlier begin check.
    rig.sql(&pending_move);
    assert_eq!(
        store
            .hub_leave_commit(&own, &intent, RESERVATION, "007")
            .unwrap(),
        HubLeaveCommit::Changed
    );
    assert_eq!(
        store
            .hub_move_recovery()
            .unwrap()
            .pending
            .unwrap()
            .request_key,
        FLEET
    );
    assert_eq!(
        store.hub_leave_status().unwrap(),
        HubLeaveStatus::Intent(JOIN.into())
    );
    rig.sql("DELETE FROM hub_move_pending");
    leave::reconcile_intent_save(store, &holds, FLEET).await;
    services.take_calls(&[]);
    assert_eq!(
        store.hub_leave_status().unwrap(),
        HubLeaveStatus::Intent(JOIN.into())
    );
    services.script("hub.leave_abort", Ok(json!({}))); // Bare success is not an acknowledgment.
    leave::reconcile_intent_save(store, &holds, JOIN).await;
    assert_eq!(
        services.take_calls(&["hub.leave_abort"])[0]["params"]["request_key"],
        JOIN
    );
    assert_eq!(
        store.hub_leave_status().unwrap(),
        HubLeaveStatus::Intent(JOIN.into())
    );
    leave::reconcile_intent_save(store, &holds, JOIN).await;
    assert_eq!(
        services.take_calls(&["hub.leave_abort"])[0]["params"]["request_key"],
        JOIN
    );
    assert_eq!(store.hub_leave_status().unwrap(), HubLeaveStatus::None);
}

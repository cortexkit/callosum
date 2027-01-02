// Calls held between their two checks while something changes what the device
// may call. Every step is forced, so no test here depends on timing.

use super::*;
use crate::runtime::device_access::OperationNames as _;
use crate::{
    device_access::{Choice, Operation},
    forwarder::DispatchOutcome,
    runtime::grants::{Grant, GrantLease, GrantProjection, ProjectedAccess},
    sharing::{
        tests::{declaration, entry},
        Declarations,
    },
    subc::{
        CatalogDrainOffers, CatalogOperationMetadata, ModulePhoneDeclaration, PhoneAudience,
        PhoneOperation, PhoneOperationSurface,
    },
    subscription::test_support::ScriptedRoutes,
};
use fed_core::frame::CallFrameKind;
use serde_json::{json, Value};

/// The module every held call is for.
const MODULE: &str = "remote";
/// Another module the device may call.
const OTHER: &str = "other";
const VAULT: &str = "claustrum";
const READ: &str = "notes.read";
const CHANGE: &str = "notes.write";
const WATCH: &str = "notes.watch";
const OTHER_READ: &str = "other.read";

/// What lets the device use the operations of `MODULE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    PermissionList,
    Declaration,
    SharingSwitch,
    Organization,
}

const SOURCES: [Source; 4] = [
    Source::PermissionList,
    Source::Declaration,
    Source::SharingSwitch,
    Source::Organization,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Use {
    Read,
    Change,
    Watch,
}

const USES: [Use; 3] = [Use::Read, Use::Change, Use::Watch];

/// A catalog read from the daemon.
#[derive(Clone)]
struct Local {
    generation: u64,
    /// The process of `MODULE`; `None` while no process has registered.
    spawn: Option<u64>,
    digest: char,
    /// What the module's own declaration and sharing switch cover.
    declared: Vec<&'static str>,
    sharing_known: bool,
    read_kind: WireOpKind,
    read_requires_other: bool,
    /// The process of `OTHER`; `None` while it restarts.
    other_spawn: Option<u64>,
}

impl Local {
    fn catalog(&self, source: Source) -> LocalCatalog {
        let mut remote = sender_local_module(
            MODULE.into(),
            vec![],
            vec![READ.into(), CHANGE.into(), WATCH.into()],
        );
        remote.management_concurrency = fed_core::catalog::WireConcurrency::StatelessParallel;
        remote
            .operation_delivery
            .insert(WATCH.into(), "watch".into());
        for operation in &mut remote.management.as_mut().unwrap().operations {
            operation.kind = match operation.name.as_str() {
                CHANGE => WireOpKind::Mutate,
                READ => self.read_kind,
                _ => WireOpKind::Query,
            };
        }
        let mut modules = vec![
            sender_local_module(OTHER.into(), vec![], vec![OTHER_READ.into()]),
            sender_local_module(VAULT.into(), vec![], vec![vault_operation().into()]),
        ];
        let registration = |spawn: Option<u64>, digest: char, operations: &[&str]| {
            ModulePhoneDeclaration {
                operations: operations
                    .iter()
                    .map(|name| {
                        (
                            (PhoneOperationSurface::Management, (*name).to_owned()),
                            PhoneOperation {
                                audiences: crate::subc::PhoneAudiences::from([PhoneAudience::App]),
                                ..Default::default()
                            },
                        )
                    })
                    .collect(),
                module_name: "Notes".into(),
                management_descriptions: Default::default(),
                incarnation: spawn.map(|_| "daemon".into()),
                spawn,
                effective_digest: spawn.map(|_| digest.to_string().repeat(64)),
                unread: false,
            }
            .into()
        };
        let own: &[&str] = if source == Source::Declaration {
            &self.declared
        } else {
            &[]
        };
        let mut declarations = BTreeMap::from([
            (
                OTHER.to_owned(),
                registration(self.other_spawn, 'b', &[OTHER_READ]),
            ),
            (VAULT.to_owned(), registration(Some(1), 'b', &[])),
        ]);
        let mut sharing = Vec::new();
        if self.spawn.is_some() {
            modules.push(remote);
            declarations.insert(
                MODULE.to_owned(),
                registration(self.spawn, self.digest, own),
            );
            sharing.push(entry(
                MODULE,
                &[READ, CHANGE, WATCH],
                self.sharing_known.then(|| declaration(&self.declared)),
                true,
            ));
        }
        let without_other = Declarations::from_catalog(&sharing);
        sharing.push(entry(
            OTHER,
            &[OTHER_READ],
            Some(declaration(&[OTHER_READ])),
            true,
        ));
        let with_other = Declarations::from_catalog(&sharing);
        let declarations = Arc::new(declarations);
        let mut catalog = sender_local_catalog(self.generation, modules);
        catalog.phone_declarations = Arc::clone(&declarations);
        if self.read_requires_other {
            catalog.operation_metadata.insert(
                MODULE.into(),
                CatalogOperationMetadata {
                    titles: Default::default(),
                    groups: Default::default(),
                    requires: BTreeMap::from([(
                        READ.into(),
                        vec![format!("{OTHER}/{OTHER_READ}")],
                    )]),
                },
            );
        }
        if self.other_spawn.is_some() {
            catalog.sharing = with_other;
        } else {
            catalog.sharing = without_other;
            catalog.drain_offers = Some(CatalogDrainOffers {
                sharing: with_other,
                phone_declarations: declarations,
                modules: Arc::new([OTHER.to_owned()].into()),
            });
        }
        catalog
    }
}

/// A vault operation every approving app has without a permission list.
fn vault_operation() -> &'static str {
    fed_core::profile::PHONE_VAULT_OPERATIONS
        .iter()
        .find(|name| DeviceClass::App.may_call_vault_operation(name))
        .unwrap()
}

fn listed(operations: &[&str]) -> Vec<ExposeEntry> {
    operations
        .iter()
        .map(|operation| ExposeEntry::Operation {
            module: MODULE.into(),
            operation: (*operation).into(),
        })
        .collect()
}

/// A call held between its two checks.
enum Held {
    Call(oneshot::Sender<()>),
    Watch(Arc<tokio::sync::Semaphore>),
}

struct Device {
    harness: Harness,
    runtime: Arc<RendezvousRuntime>,
    shared: Arc<Shared>,
    dispatch: Arc<ConsumerDispatchShared>,
    routes: Arc<ScriptedRoutes>,
    task: tokio::task::JoinHandle<CloseReason>,
    source: Source,
    local: Local,
    edits: u64,
}

impl Device {
    async fn new(source: Source) -> Self {
        Self::with(source, false).await
    }

    async fn with(source: Source, read_requires_other: bool) -> Self {
        let mut harness = Harness::new_with_phone_hello(
            &[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1],
            false,
            PhoneHello::Params(params(
                "peer",
                INC_B,
                &[
                    FEATURE_EFFECTS_V1,
                    FEATURE_MGMT_V1,
                    fed_core::session::FEATURE_SUBSCRIBE_V1,
                ],
                60_000,
            )),
        )
        .await;
        let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
        // Sharing switches are for computers. An app has choices and may use
        // declared operations at once, where a phone's session must first
        // prove that it runs a released build.
        roster.device_class = Some(if source == Source::SharingSwitch {
            DeviceClass::Computer
        } else {
            DeviceClass::App
        });
        let roster = harness.commit_access_fixture_roster(roster);
        assert!(harness.admission.publish_roster_entry(roster.clone()));
        let own = listed(&[READ, CHANGE, WATCH]);
        let exposure: &[ExposeEntry] = if source == Source::PermissionList {
            &own
        } else {
            &[]
        };
        let client = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (mut session, events, dispatch, _) =
            harness.peer_session_with_catalog_and_exposure(None, None, exposure, client);
        dispatch.enable_scripted_target_pins();
        dispatch.set_scripted_outcome(DispatchOutcome::Response {
            body: b"{}".to_vec(),
            binary: false,
        });
        let shared = Arc::clone(&session.shared);
        let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
        runtime
            .peers
            .lock()
            .unwrap()
            .get_mut(&harness.peer_public)
            .unwrap()
            .admission = Arc::clone(&harness.admission);
        runtime.publish_roster_entry_startup(harness.peer_public, roster);
        let local = Local {
            generation: 1,
            spawn: Some(7),
            digest: 'b',
            declared: vec![READ, CHANGE, WATCH],
            sharing_known: true,
            read_kind: WireOpKind::Query,
            read_requires_other,
            other_spawn: Some(1),
        };
        publish_catalog_if_changed(&shared, local.catalog(source))
            .await
            .unwrap();
        shared
            .sharing
            .register(&harness.store, harness.peer_public, &harness.admission)
            .unwrap();
        match source {
            Source::SharingSwitch => {
                for module in [MODULE, OTHER] {
                    switch(&runtime, harness.peer_public, module, true);
                }
            }
            Source::Organization => assert!(harness
                .admission
                .set_org_grant_exposure(Some(own), ExposureProvenance::OrgGrant)),
            Source::PermissionList | Source::Declaration => {}
        }
        let snapshot = harness.admission.authority_snapshot();
        session.authority_generation = snapshot.authority_generation;
        let routes = ScriptedRoutes::new();
        if let Some(fence) = snapshot.declaration_fence(MODULE, CallSurfaceKind::Management, WATCH)
        {
            routes.expect_declaration_fence(fence.clone());
        }
        session.subscriptions = session_subscription_relay_with_routes(
            &shared,
            &session.peer,
            &session.negotiated,
            &session.handle,
            &session.link.admission,
            session.admission_generation,
            routes.clone(),
        );
        let task = tokio::spawn(session.run(events));
        Self {
            harness,
            runtime,
            shared,
            dispatch,
            routes,
            task,
            source,
            local,
            edits: 0,
        }
    }

    fn snapshot(&self) -> DispatchAuthoritySnapshot {
        self.harness.admission.authority_snapshot()
    }

    /// The last check, for a call checked first against `snapshot`.
    fn start(
        &self,
        snapshot: &DispatchAuthoritySnapshot,
        (module, name): (&str, &str),
    ) -> Result<(), &'static str> {
        let peer = &self.shared.profile.peers[0];
        self.harness
            .admission
            .final_start_checked(peer, CallSurfaceKind::Management, module, name, snapshot)
            .map(drop)
    }

    async fn publish(&mut self, change: impl FnOnce(&mut Local)) {
        change(&mut self.local);
        self.local.generation += 1;
        publish_catalog_if_changed(&self.shared, self.local.catalog(self.source))
            .await
            .unwrap();
    }

    fn list(&self, exposure: &[ExposeEntry]) {
        let raw = json!({
            "device_key_path": "/tmp/fed-test.key", "listen_addr": "127.0.0.1:7841",
            "expose_profiles": {"test": {"expose": exposure}},
            "peers": [{"name": "peer", "public_key_hex": self.harness.peer_public.to_hex(),
                "expose_profile": "test",
                "bind_identity": {"project_root": ".", "session": "peer-session"}}]
        });
        let profile = Profile::parse(&raw.to_string(), self.shared.keypair.public()).unwrap();
        assert_eq!(self.runtime.apply(&profile), Ok(()));
    }

    fn organization_grant(&self, exposure: Vec<ExposeEntry>) {
        assert!(self
            .harness
            .admission
            .set_org_grant_exposure(Some(exposure), ExposureProvenance::OrgGrant));
    }

    /// Switch one operation on or off for this device.
    fn choose(&mut self, module: &str, name: &str, enabled: bool) {
        self.edits += 1;
        let peer = self.harness.peer_public;
        let store = &self.harness.store;
        let choices = store.device_access_choices(peer).unwrap().unwrap();
        let choice: Choice = serde_json::from_value(json!({"change": {
            "module": module, "surface": "management", "name": name, "enabled": enabled}}))
        .unwrap();
        self.shared
            .sharing
            .edit_device_access(
                store,
                peer,
                &choices,
                &format!("edit-{}", self.edits),
                |_, _| {
                    Some((
                        crate::store::DeviceAccessEdit::Append(vec![choice]),
                        b"{}".to_vec(),
                    ))
                },
            )
            .unwrap();
    }

    /// Take the operations of `MODULE` away from the device, or give them back.
    async fn allow(&mut self, allowed: bool) {
        let operations: &[&'static str] = if allowed { &[READ, CHANGE, WATCH] } else { &[] };
        match self.source {
            Source::PermissionList => self.list(&listed(operations)),
            Source::Declaration => {
                self.publish(|local| local.declared = operations.into())
                    .await
            }
            Source::SharingSwitch => {
                switch(&self.runtime, self.harness.peer_public, MODULE, allowed);
            }
            Source::Organization => self.organization_grant(listed(operations)),
        }
    }

    /// Send a call and return once it waits for its last check.
    async fn hold(&mut self, held: Use) -> Held {
        let (name, mutating) = match held {
            Use::Read => (READ, false),
            Use::Change => (CHANGE, true),
            Use::Watch => {
                let release = self.routes.hold();
                let header = json!({"type":"subscribe", "id":1, "module":MODULE, "op":WATCH});
                self.send(header, json!({})).await;
                self.routes.wait_requests(1).await;
                return Held::Watch(release);
            }
        };
        let (entered, reached) = oneshot::channel();
        let (release, wait) = oneshot::channel();
        *self.harness.admission.before_final_start.lock().unwrap() = Some((entered, wait));
        let header = json!({"type":"call", "effect":{"incarnation":INC_B, "seq":10},
            "module":MODULE, "surface":"management", "mutating":mutating, "deadline_ms":60_000});
        self.send(header, json!({"method":name, "params":{}})).await;
        timeout(Duration::from_secs(30), reached)
            .await
            .expect("the call never reached its last check")
            .unwrap();
        Held::Call(release)
    }

    async fn send(&mut self, header: Value, body: Value) {
        send_peer_wire_frame(
            &mut self.harness,
            serde_json::to_vec(&header).unwrap(),
            &serde_json::to_vec(&body).unwrap(),
        )
        .await;
    }

    /// Let the held call go on. The answer is the body of its refusal.
    async fn release(&mut self, held: Held) -> Result<(), Value> {
        match held {
            Held::Call(release) => release.send(()).unwrap(),
            Held::Watch(release) => release.add_permits(1),
        }
        let frame = next_subscription_frame(&mut self.harness).await;
        match frame.header {
            FedHeader::Open { id: 1 }
            | FedHeader::CallFrame {
                kind: CallFrameKind::Response,
                ..
            } => Ok(()),
            FedHeader::SubscriptionRefused { id: 1, code } => Err(json!({ "code": code })),
            FedHeader::CallFrame {
                kind: CallFrameKind::Error,
                ..
            } => Err(serde_json::from_slice(&frame.body).unwrap()),
            other => panic!("unexpected answer {other:?}"),
        }
    }

    async fn finish(mut self) {
        self.shared.shutdown.cancel();
        // The device hangs up, too. A closing session waits up to two seconds
        // for that, and these tests end more than fifty sessions.
        self.harness.peer_stream = tokio::io::duplex(1).0;
        timeout(Duration::from_secs(30), self.task)
            .await
            .unwrap()
            .unwrap();
        self.harness.cleanup();
    }
}

/// Turn the sharing switch of `module` on or off, as the operator does.
fn switch(runtime: &RendezvousRuntime, peer: PublicKey, module: &str, enabled: bool) {
    let target = runtime
        .sharing_target(&peer.fingerprint(), module, "vault", enabled)
        .unwrap();
    runtime.sharing_commit(target, enabled).unwrap();
}

#[tokio::test]
async fn a_restart_of_another_module_refuses_no_waiting_call() {
    for source in SOURCES {
        for held in USES {
            let mut device = Device::new(source).await;
            let before = device.snapshot();
            let waiting = device.hold(held).await;
            device.publish(|local| local.other_spawn = None).await;
            let during = device.snapshot();
            device.publish(|local| local.other_spawn = Some(2)).await;
            let after = device.snapshot();
            assert!(
                during.capability_generation > before.capability_generation
                    && after.capability_generation > during.capability_generation,
                "{source:?}: the restart didn't change what the device may call"
            );
            assert_eq!(device.release(waiting).await, Ok(()), "{source:?} {held:?}");
            if held == Use::Watch {
                assert!(!device.routes.watch(0).unsubscribed(), "{source:?}");
            } else {
                assert_eq!(device.dispatch.dispatched_calls(), 1, "{source:?} {held:?}");
            }
            device.finish().await;
        }
    }
}

#[tokio::test]
async fn a_waiting_call_that_loses_its_permission_never_reaches_the_module() {
    for source in SOURCES {
        for held in USES {
            for given_back in [false, true] {
                let mut device = Device::new(source).await;
                let waiting = device.hold(held).await;
                device.allow(false).await;
                if given_back {
                    device.allow(true).await;
                }
                let error = device.release(waiting).await.unwrap_err();
                let case = format!("{source:?} {held:?} given_back={given_back}: {error}");
                let expected = match (held, source) {
                    (Use::Watch, Source::Organization) => "fed_not_exposed",
                    (Use::Watch, _) if given_back => "fed_target_unavailable",
                    // The trust epoch moved, and the session is still open.
                    (_, Source::Organization) => "fed_admission_fenced",
                    _ if given_back => "fed_not_ready",
                    _ => "fed_not_exposed",
                };
                assert_eq!(error["code"], expected, "{case}");
                if held == Use::Watch {
                    // The module accepted the watch before the last check, and
                    // was told to end it. The device never gets it.
                    assert!(device.routes.watch(0).unsubscribed(), "{case}");
                    device.finish().await;
                    continue;
                }
                assert_eq!(device.dispatch.dispatched_calls(), 0, "{case}");
                if held == Use::Change {
                    let effect = EffectRef {
                        incarnation: INC_B.into(),
                        seq: 10,
                    };
                    assert!(matches!(
                        device
                            .harness
                            .store
                            .ledger_lookup(&device.harness.peer_fp, &effect)
                            .unwrap(),
                        LedgerAnswer::NotFound { .. }
                    ));
                    let proven = if source == Source::Organization {
                        LedgeredTerminalDisposition::Ambiguous
                    } else {
                        LedgeredTerminalDisposition::NotSent
                    };
                    assert_eq!(
                        cortexkit_fed_client::ledgered_terminal_disposition(
                            &effect,
                            CallFrameKind::Error,
                            &serde_json::to_vec(&error).unwrap(),
                        ),
                        proven,
                        "{case}"
                    );
                }
                device.finish().await;
            }
        }
    }
}

/// A list grant says nothing about the module's process, so a restart of the
/// called module must still show in between.
#[tokio::test]
async fn a_restart_of_the_called_module_refuses_a_waiting_call() {
    for source in [Source::PermissionList, Source::Declaration] {
        let mut device = Device::new(source).await;
        let waiting = device.hold(Use::Change).await;
        device.publish(|local| local.spawn = None).await;
        device.publish(|local| local.spawn = Some(8)).await;
        let error = device.release(waiting).await.unwrap_err();
        assert_eq!(error["code"], "fed_not_ready", "{source:?}: {error}");
        assert_eq!(device.dispatch.dispatched_calls(), 0);
        device.finish().await;
    }
}

/// Everything that decides whether the device may call an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Input {
    PermissionList,
    OrganizationGrant,
    SharingSwitch,
    SharingKnown,
    SwitchedOn,
    RequiredOperation,
    BuiltinVault,
    DeclaredOperation,
    DeclaringProcess,
    DeclarationDigest,
    Kind,
}

const INPUTS: [Input; 11] = [
    Input::PermissionList,
    Input::OrganizationGrant,
    Input::SharingSwitch,
    Input::SharingKnown,
    Input::SwitchedOn,
    Input::RequiredOperation,
    Input::BuiltinVault,
    Input::DeclaredOperation,
    Input::DeclaringProcess,
    Input::DeclarationDigest,
    Input::Kind,
];

impl Input {
    fn source(self) -> Source {
        match self {
            Self::PermissionList
            | Self::SwitchedOn
            | Self::RequiredOperation
            | Self::BuiltinVault
            | Self::Kind => Source::PermissionList,
            Self::OrganizationGrant => Source::Organization,
            Self::SharingSwitch | Self::SharingKnown => Source::SharingSwitch,
            Self::DeclaredOperation | Self::DeclaringProcess | Self::DeclarationDigest => {
                Source::Declaration
            }
        }
    }

    async fn set(self, device: &mut Device, changed: bool) {
        let without_read = |changed: bool| -> &'static [&'static str] {
            if changed {
                &[CHANGE, WATCH]
            } else {
                &[READ, CHANGE, WATCH]
            }
        };
        match self {
            Self::PermissionList => device.list(&listed(without_read(changed))),
            Self::OrganizationGrant => device.organization_grant(listed(without_read(changed))),
            Self::SharingSwitch => {
                switch(
                    &device.runtime,
                    device.harness.peer_public,
                    MODULE,
                    !changed,
                );
            }
            Self::SharingKnown => device.publish(|local| local.sharing_known = !changed).await,
            Self::SwitchedOn => device.choose(MODULE, READ, !changed),
            Self::RequiredOperation => device.choose(OTHER, OTHER_READ, !changed),
            Self::BuiltinVault => device.choose(VAULT, vault_operation(), !changed),
            Self::DeclaredOperation => {
                device
                    .publish(|local| local.declared = without_read(changed).into())
                    .await;
            }
            Self::DeclaringProcess => {
                device
                    .publish(|local| local.spawn = Some(if changed { 8 } else { 7 }))
                    .await;
            }
            Self::DeclarationDigest => {
                device
                    .publish(|local| local.digest = if changed { 'c' } else { 'b' })
                    .await;
            }
            Self::Kind => {
                device
                    .publish(|local| {
                        local.read_kind = if changed {
                            WireOpKind::Mutate
                        } else {
                            WireOpKind::Query
                        };
                    })
                    .await;
            }
        }
    }
}

/// The inputs a grant is made from. A new field fails to compile here: add
/// what it brings to `Input`, so the test below shows that a change of it
/// stops a waiting call.
fn assert_inputs_are_listed(projection: &GrantProjection, grant: &Grant) {
    let GrantProjection {
        static_expose: _,       // PermissionList, SharingSwitch
        org_exposure: _,        // OrganizationGrant
        unavailable_modules: _, // SharingKnown
        access,
        builtin_vault: _, // BuiltinVault
    } = projection;
    if let Some(ProjectedAccess {
        enabled: _,  // SwitchedOn, RequiredOperation
        declared: _, // DeclaredOperation
        facts: _,    // Kind
    }) = access
    {}
    let Grant {
        listed: _,
        declaration: _, // DeclaringProcess, DeclarationDigest
        kind: _,
    } = grant;
}

#[tokio::test]
async fn a_change_of_any_input_of_a_grant_stops_a_waiting_call() {
    for input in INPUTS {
        for undone in [false, true] {
            let case = format!("{input:?} undone={undone}");
            let source = input.source();
            let mut device = Device::with(source, input == Input::RequiredOperation).await;
            {
                let mut state = device.harness.admission.lock_state();
                let projection = GrantProjection::current(&mut state, ProofLevel::None).unwrap();
                for grant in projection.grants().values() {
                    assert_inputs_are_listed(&projection, grant);
                }
            }
            let target = if input == Input::BuiltinVault {
                (VAULT, vault_operation())
            } else {
                (MODULE, READ)
            };
            let before = device.snapshot();
            assert_eq!(device.start(&before, target), Ok(()), "{case}");

            input.set(&mut device, true).await;
            if undone {
                input.set(&mut device, false).await;
                assert_eq!(
                    device.start(&device.snapshot(), target),
                    Ok(()),
                    "{case}: a new call finds the grant again"
                );
            }
            assert!(device.start(&before, target).is_err(), "{case}");

            // An organization grant belongs to the trust epoch of the whole
            // session. Every other change leaves unrelated calls alone.
            if input != Input::OrganizationGrant {
                let unrelated = if input == Input::RequiredOperation {
                    (MODULE, CHANGE)
                } else {
                    (OTHER, OTHER_READ)
                };
                assert_eq!(device.start(&before, unrelated), Ok(()), "{case}");
            }
            device.finish().await;
        }
    }
}

/// A computer with a permission list and no session, so nothing but the test
/// holds a snapshot of it.
fn listed_device(names: &[&str]) -> Arc<PeerAdmission> {
    let admission = PeerAdmission::seed_verified_fixture(PeerAdmission::new());
    admission.lock_state().static_expose = listed(names).into();
    admission
}

fn edit_list(admission: &PeerAdmission, exposure: Vec<ExposeEntry>) {
    let mut state = admission.lock_state();
    let before = PeerAdmission::grants_before_change_locked(&mut state);
    state.static_expose = exposure.into();
    state.capability_generation += 1;
    PeerAdmission::record_grant_change_locked(&mut state, before);
}

fn unchanged(admission: &PeerAdmission, snapshot: &DispatchAuthoritySnapshot, name: &str) -> bool {
    let operation = Operation::for_call(CallSurfaceKind::Management, MODULE, name);
    PeerAdmission::grant_unchanged_locked(&admission.lock_state(), snapshot, &operation)
}

fn remembered(admission: &PeerAdmission) -> usize {
    admission.lock_state().grant_history.remembered()
}

#[test]
fn changes_are_forgotten_once_no_waiting_call_needs_them() {
    let admission = listed_device(&[READ]);
    edit_list(&admission, listed(&[READ, "a"]));
    assert_eq!(remembered(&admission), 0, "no call was waiting");

    let first = admission.authority_snapshot();
    edit_list(&admission, listed(&[READ, "b"]));
    assert_eq!(remembered(&admission), 2);
    let second = admission.authority_snapshot();
    edit_list(&admission, listed(&[READ, "b", "c"]));
    assert_eq!(remembered(&admission), 3);

    drop(first);
    edit_list(&admission, listed(&[READ, "b", "c", "d"]));
    assert_eq!(remembered(&admission), 2, "only the changes after `second`");
    assert!(unchanged(&admission, &second, "b"));
    assert!(!unchanged(&admission, &second, "c"));

    drop(second);
    let last = admission.authority_snapshot();
    assert_eq!(remembered(&admission), 0);
    assert!(unchanged(&admission, &last, "c"));
}

#[test]
fn too_many_changes_refuse_every_older_call() {
    let admission = listed_device(&[READ]);
    let before = admission.authority_snapshot();
    let names: Vec<_> = (0..1_100).map(|index| format!("op{index}")).collect();
    let mut all: Vec<_> = names.iter().map(String::as_str).collect();
    all.push(READ);
    edit_list(&admission, listed(&all));
    assert_eq!(remembered(&admission), 0);
    assert!(!unchanged(&admission, &before, READ));

    let after = admission.authority_snapshot();
    edit_list(&admission, listed(&[READ, "one"]));
    assert!(!unchanged(&admission, &after, READ), "over the limit again");
    let after = admission.authority_snapshot();
    edit_list(&admission, listed(&[READ]));
    assert!(unchanged(&admission, &after, READ));
}

/// Code that raises the counter without recording the change must not let an
/// older call through, not even after a later change is recorded.
#[test]
fn a_raise_without_a_record_refuses_every_older_call() {
    let admission = listed_device(&[READ]);
    let before = admission.authority_snapshot();
    admission.lock_state().capability_generation += 1;
    assert!(!unchanged(&admission, &before, READ));
    let between = admission.authority_snapshot();
    edit_list(&admission, listed(&[READ, "a"]));
    assert!(!unchanged(&admission, &before, READ));
    assert!(!unchanged(&admission, &between, READ));
}

#[test]
fn grants_that_cannot_be_compared_refuse_every_older_call() {
    let admission = listed_device(&[READ]);
    let before = admission.authority_snapshot();
    // Without its choices, what an app may call is unknown.
    admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::App);
    edit_list(&admission, listed(&[READ, "a"]));
    assert!(!unchanged(&admission, &before, READ));
}

#[test]
fn a_snapshot_without_a_lease_ends_with_its_generation() {
    let admission = listed_device(&[READ]);
    let leased = admission.authority_snapshot();
    let lease: Option<GrantLease> = None;
    let unleased = DispatchAuthoritySnapshot {
        grant_lease: lease,
        ..leased.clone()
    };
    assert!(unchanged(&admission, &unleased, READ));
    edit_list(&admission, listed(&[READ, "a"]));
    assert!(unchanged(&admission, &leased, READ));
    assert!(!unchanged(&admission, &unleased, READ));
    assert_eq!(
        admission.offer_snapshot().grant_lease,
        None,
        "an offer admits no call"
    );
}

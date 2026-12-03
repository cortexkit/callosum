use super::*;
use crate::forwarder::DispatchOutcome;
use crate::subc::{ModulePhoneDeclaration, PhoneAudience, PhoneOperation, PhoneOperationSurface};
use crate::subscription::{ModuleWatch, ModuleWatchEnd};
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;

pub const DECLARED_OPERATION_SET: &str = "callosum.declared_operation_set";
pub(crate) const OWN_READ: &str = "callosum.own_declared_operations_read";
pub(crate) const OWN_WATCH: &str = "callosum.own_declared_operations_watch";
pub(crate) const OWN_SET: &str = "callosum.own_declared_operation_set";

pub(crate) fn is_own_declared_operation_call(
    module: &str,
    surface: CallSurfaceKind,
    name: &str,
) -> bool {
    module == "callosum"
        && surface == CallSurfaceKind::Management
        && matches!(name, OWN_READ | OWN_WATCH | OWN_SET)
}

pub(crate) fn class_admits_read(class: Option<DeviceClass>) -> bool {
    matches!(class, Some(DeviceClass::Phone | DeviceClass::Sim))
}

pub(crate) fn identity_admits_own_call(identity: &subc_protocol::BindIdentity, name: &str) -> bool {
    match name {
        OWN_READ => {
            identity.harness.starts_with("fed-phone:") || identity.harness.starts_with("fed-sim:")
        }
        OWN_SET => crate::consent_key::identity_admits(identity),
        _ => false,
    }
}

pub(crate) fn empty_params(params: &Value) -> bool {
    params.as_object().is_some_and(serde_json::Map::is_empty)
}

pub(super) fn add_to_snapshot(snapshot: &mut Value, version: &str, supports_watches: bool) {
    let mut operations = vec![
        json!({"name": OWN_READ, "kind": "query"}),
        json!({"name": OWN_SET, "kind": "mutate"}),
    ];
    if supports_watches {
        operations.push(json!({"name": OWN_WATCH, "kind": "query", "delivery": "watch"}));
    }
    crate::consent_key::add_management_operations(snapshot, version, operations);
}

pub(super) type DeclarationCatalog = Arc<BTreeMap<String, ModulePhoneDeclaration>>;
pub(super) type OperationOverrides = BTreeSet<(String, String, String)>;
pub(crate) type DeclarationGrants = BTreeMap<String, DeclaredModuleGrant>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeclarationFence {
    incarnation: String,
    spawn: u64,
    digest: String,
}

impl DeclarationFence {
    #[cfg(test)]
    pub(crate) fn scripted() -> Self {
        Self {
            incarnation: "daemon".into(),
            spawn: 7,
            digest: "b".repeat(64),
        }
    }

    pub(crate) fn matches(&self, target: &subc_control::RouteOpenTarget) -> bool {
        target.kind == subc_control::RouteOpenTargetKind::Spawn
            && target.incarnation == self.incarnation
            && target.spawn == Some(self.spawn)
            && target.effective_declarations_digest.as_deref() == Some(self.digest.as_str())
    }

    pub(crate) fn matches_catalog(&self, catalog: &LocalCatalog, module: &str) -> bool {
        catalog.phone_declarations.get(module).is_some_and(|entry| {
            entry.incarnation.as_ref() == Some(&self.incarnation)
                && entry.spawn == Some(self.spawn)
                && entry.effective_digest.as_ref() == Some(&self.digest)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeclaredModuleGrant {
    fence: DeclarationFence,
    operations: BTreeSet<(PhoneOperationSurface, String)>,
}

impl DeclaredModuleGrant {
    pub(super) fn permits(&self, surface: CallSurfaceKind, name: &str) -> bool {
        self.operations.contains(&(surface.into(), name.to_owned()))
    }

    pub(super) fn operations(&self) -> &BTreeSet<(PhoneOperationSurface, String)> {
        &self.operations
    }
}

impl PhoneOperationSurface {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Management => "management",
            Self::Tool => "tool",
        }
    }

    pub(crate) fn expose_entry(self, module: &str, name: &str) -> ExposeEntry {
        match self {
            Self::Management => ExposeEntry::Operation {
                module: module.to_owned(),
                operation: name.to_owned(),
            },
            Self::Tool => ExposeEntry::Tool {
                module: module.to_owned(),
                tool: name.to_owned(),
            },
        }
    }
}

impl From<CallSurfaceKind> for PhoneOperationSurface {
    fn from(value: CallSurfaceKind) -> Self {
        match value {
            CallSurfaceKind::Management => Self::Management,
            CallSurfaceKind::Tool => Self::Tool,
        }
    }
}

fn fence(declaration: &ModulePhoneDeclaration) -> Option<DeclarationFence> {
    Some(DeclarationFence {
        incarnation: declaration.incarnation.clone()?,
        spawn: declaration.spawn?,
        digest: declaration.effective_digest.clone()?,
    })
}

fn phone_operations(
    declaration: &ModulePhoneDeclaration,
) -> impl Iterator<Item = (&(PhoneOperationSurface, String), &PhoneOperation)> {
    declaration
        .operations
        .iter()
        .filter(|(_, operation)| operation.audiences.contains(&PhoneAudience::Phone))
}

fn enabled(
    off: &OperationOverrides,
    module: &str,
    surface: PhoneOperationSurface,
    name: &str,
) -> bool {
    // A module may make an optional operation required, but that cannot
    // override a switch the operator already turned off.
    !off.contains(&(
        module.to_owned(),
        surface.as_str().to_owned(),
        name.to_owned(),
    ))
}

pub(super) fn project_grants(
    catalog: &DeclarationCatalog,
    off: Option<&OperationOverrides>,
) -> DeclarationGrants {
    let Some(off) = off else {
        return BTreeMap::new();
    };
    catalog
        .iter()
        .filter_map(|(module, declaration)| {
            let fence = fence(declaration)?;
            let operations: BTreeSet<_> = phone_operations(declaration)
                .filter(|((surface, name), _)| enabled(off, module, *surface, name))
                .map(|(key, _)| key.clone())
                .collect();
            (!operations.is_empty())
                .then(|| (module.clone(), DeclaredModuleGrant { fence, operations }))
        })
        .collect()
}

#[cfg(test)]
pub(crate) fn grants_without_overrides(catalog: &LocalCatalog) -> DeclarationGrants {
    project_grants(&catalog.phone_declarations, Some(&BTreeSet::new()))
}

impl DispatchAuthoritySnapshot {
    pub(super) fn declared_operation_profile_expose(&self) -> &[ExposeEntry] {
        if self.exposure_indeterminate {
            &[]
        } else {
            self.org_grant_exposure
                .as_deref()
                .unwrap_or(&self.static_expose)
        }
    }

    pub(crate) fn profile_grants(
        &self,
        peer: &Peer,
        surface: CallSurfaceKind,
        module: &str,
        name: &str,
    ) -> bool {
        let org = self.org_grant_exposure.as_deref();
        match surface {
            CallSurfaceKind::Tool => peer.exposes_tool(
                module,
                name,
                self.effective_verified,
                &self.static_expose,
                org,
            ),
            CallSurfaceKind::Management => peer.exposes_operation(
                module,
                name,
                self.effective_verified,
                &self.static_expose,
                org,
            ),
        }
    }

    pub(crate) fn declaration_fence(
        &self,
        module: &str,
        surface: CallSurfaceKind,
        name: &str,
    ) -> Option<&DeclarationFence> {
        if !self.effective_verified || self.exposure_indeterminate {
            return None;
        }
        let grant = self.declared_grants.as_ref()?.get(module)?;
        grant.permits(surface, name).then_some(&grant.fence)
    }

    pub(crate) fn declaration_only_fence(
        &self,
        peer: &Peer,
        module: &str,
        surface: CallSurfaceKind,
        name: &str,
    ) -> Option<&DeclarationFence> {
        let fence = self.declaration_fence(module, surface, name)?;
        (!self.profile_grants(peer, surface, module, name)).then_some(fence)
    }

    pub(super) fn declaration_entries<'a>(
        &'a self,
        catalog: &'a LocalCatalog,
    ) -> impl Iterator<Item = ExposeEntry> + 'a {
        self.declared_grants
            .iter()
            .flat_map(|grants| grants.iter())
            .filter(|(module, grant)| grant.fence.matches_catalog(catalog, module))
            .flat_map(|(module, grant)| {
                grant
                    .operations
                    .iter()
                    .map(|(surface, name)| surface.expose_entry(module, name))
            })
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum RequestSurface {
    Management,
    Tool,
}

impl From<RequestSurface> for PhoneOperationSurface {
    fn from(value: RequestSurface) -> Self {
        match value {
            RequestSurface::Management => Self::Management,
            RequestSurface::Tool => Self::Tool,
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnSwitchParams {
    module: String,
    surface: RequestSurface,
    name: String,
    enabled: bool,
}

/// Bound to the serving session at construction, not to any JSON parameter.
#[derive(Clone)]
pub(crate) struct OwnDeclaredOperations {
    shared: Arc<Shared>,
    peer: PublicKey,
    admission: Arc<PeerAdmission>,
    session_generation: u64,
    release_build: Arc<AtomicBool>,
}

impl OwnDeclaredOperations {
    pub(super) fn new(
        shared: &Arc<Shared>,
        peer: PublicKey,
        admission: &Arc<PeerAdmission>,
        session_generation: u64,
        release_build: &Arc<AtomicBool>,
    ) -> Self {
        Self {
            shared: Arc::clone(shared),
            peer,
            admission: Arc::clone(admission),
            session_generation,
            release_build: Arc::clone(release_build),
        }
    }

    fn access(&self) -> Result<(DispatchAuthoritySnapshot, bool), HandlerOutcome> {
        let snapshot = self.admission.authority_snapshot();
        if snapshot.session_generation != self.session_generation
            || !snapshot.effective_verified
            || !class_admits_read(snapshot.device_class)
        {
            return Err(not_exposed());
        }
        let release_phone = snapshot.device_class == Some(DeviceClass::Phone)
            && self.release_build.load(Ordering::Acquire);
        Ok((snapshot, release_phone))
    }

    async fn listing(&self) -> Result<Vec<u8>, HandlerOutcome> {
        let (snapshot, release_phone) = self.access()?;
        let rows = if release_phone {
            let shared = Arc::clone(&self.shared);
            let peer = self.peer;
            run_blocking("own declared operations read", move || {
                shared.sharing.declared_operations_for_device(
                    &shared.store,
                    peer,
                    snapshot.declared_operation_profile_expose(),
                )
            })
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or_else(|| {
                crate::sharing::error(
                    "fed_target_unavailable",
                    "could not read declared operations",
                )
            })?
        } else {
            Vec::new()
        };
        Ok(serde_json::to_vec(&json!({"operations": rows})).expect("JSON values serialize"))
    }

    async fn set(&self, params: OwnSwitchParams) -> Result<Vec<u8>, HandlerOutcome> {
        let session = self.clone();
        run_supervised_blocking(
            &self.shared,
            "own declared operation switch publication",
            move || {
                let (_, release_phone) = session.access()?;
                let Some(roster) = session.admission.roster_entry().filter(|roster| {
                    release_phone
                        && roster.effective_verified()
                        && roster.device_class == Some(DeviceClass::Phone)
                }) else {
                    return Err(not_exposed());
                };
                session.shared.sharing.set_declared_operation(
                    &session.shared.store,
                    session.peer,
                    &roster,
                    (params.module, params.surface.into(), params.name),
                    params.enabled,
                )?;
                Ok(b"{}".to_vec())
            },
        )
        .await
        .map_err(|_| {
            crate::sharing::error(
                "fed_target_unavailable",
                "could not save declared operation switch",
            )
        })?
    }

    pub(crate) async fn serve(&self, name: &str, body: &[u8]) -> DispatchOutcome {
        let Ok(request) = serde_json::from_slice::<Value>(body) else {
            return own_call_error(bad_params("invalid management request"));
        };
        let result = match name {
            OWN_READ if empty_params(&request["params"]) => self.listing().await,
            OWN_READ => Err(bad_params("params must be {}")),
            OWN_SET => match serde_json::from_value::<OwnSwitchParams>(request["params"].clone()) {
                Ok(params) => self.set(params).await,
                Err(_) => Err(bad_params("invalid declared operation switch params")),
            },
            _ => return DispatchOutcome::NotExposed,
        };
        match result {
            Ok(body) => DispatchOutcome::Response {
                body,
                binary: false,
            },
            Err(error) => own_call_error(error),
        }
    }

    pub(crate) fn watch(&self) -> Box<dyn ModuleWatch> {
        Box::new(OwnDeclaredWatch {
            session: self.clone(),
            changes: self.shared.sharing.subscribe_declared_operations(),
            previous: None,
            ended: None,
        })
    }
}

fn not_exposed() -> HandlerOutcome {
    crate::sharing::error("fed_not_exposed", "operation is not exposed to this peer")
}

fn bad_params(message: &str) -> HandlerOutcome {
    crate::sharing::error("fed_bad_request", message)
}

fn own_call_error(outcome: HandlerOutcome) -> DispatchOutcome {
    let HandlerOutcome::Error { code, message } = outcome else {
        unreachable!("an error outcome is required");
    };
    let code = match code.as_str() {
        "fed_bad_request" => "fed_bad_request",
        "fed_not_exposed" => "fed_not_exposed",
        "fed_not_paired" => "fed_not_paired",
        "fed_target_unavailable" => "fed_target_unavailable",
        _ => return DispatchOutcome::Internal("unexpected declared operation error".into()),
    };
    DispatchOutcome::BuiltinError { code, message }
}

fn error_body(outcome: HandlerOutcome) -> Vec<u8> {
    let HandlerOutcome::Error { code, message } = outcome else {
        unreachable!("an error outcome is required");
    };
    serde_json::to_vec(&json!({"code":code, "message":message})).expect("JSON values serialize")
}

struct OwnDeclaredWatch {
    session: OwnDeclaredOperations,
    changes: watch::Receiver<()>,
    previous: Option<Vec<u8>>,
    ended: Option<ModuleWatchEnd>,
}

#[async_trait::async_trait]
impl ModuleWatch for OwnDeclaredWatch {
    fn unsubscribe(&mut self) {
        self.ended = Some(ModuleWatchEnd::Completed);
    }

    async fn next(&mut self) -> Option<Vec<u8>> {
        while self.ended.is_none() {
            // Arm before reading so a change during projection cannot be lost.
            // Re-read on entry, including after a yielded notice: the authority
            // signal does not retain changes while the relay takes the notice.
            let authority_changed = self.session.admission.catalog_authority_changed.notified();
            tokio::pin!(authority_changed);
            authority_changed.as_mut().enable();
            drop(self.changes.borrow_and_update());
            match self.session.listing().await {
                Ok(body) if self.previous.as_ref() != Some(&body) => {
                    self.previous = Some(body.clone());
                    return Some(body);
                }
                Ok(_) => {}
                Err(error) => {
                    self.ended = Some(ModuleWatchEnd::ModuleError(error_body(error)));
                    return None;
                }
            }
            tokio::select! {
                () = authority_changed => {}
                result = self.changes.changed() => {
                    if result.is_err() { break; }
                }
            }
        }
        None
    }

    async fn closed(&mut self) -> ModuleWatchEnd {
        self.ended.take().unwrap_or(ModuleWatchEnd::Completed)
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SwitchParams {
    fingerprint: String,
    module: String,
    surface: RequestSurface,
    name: String,
    enabled: bool,
}

pub async fn handle_declared_operation_set(
    runtime: Option<Arc<RendezvousRuntime>>,
    caller: Option<&subc_protocol::Principal>,
    value: &serde_json::Value,
) -> subc_client_rs::HandlerOutcome {
    use crate::sharing::error;
    if !matches!(caller, Some(subc_protocol::Principal::Direct)) {
        return error(
            "fed_not_authorized",
            "declared operation switches require a direct caller",
        );
    }
    let Ok(params) = serde_json::from_value::<SwitchParams>(value["params"].clone()) else {
        return error(
            "fed_bad_request",
            "invalid declared operation switch params",
        );
    };
    let Some(runtime) = runtime else {
        return error("fed_not_ready", "declared operation switches are not ready");
    };
    let Some((peer, roster)) = runtime
        .shared
        .roster
        .entries()
        .into_iter()
        .find(|(key, _)| {
            *key != runtime.shared.keypair.public() && key.fingerprint() == params.fingerprint
        })
    else {
        return error("fed_not_paired", "device is not paired");
    };
    if !roster.effective_verified() || roster.device_class != Some(DeviceClass::Phone) {
        return error(
            "fed_bad_request",
            "declared operation switches are available only for paired phones",
        );
    }
    let surface = params.surface.into();
    let result = runtime
        .run_peer_publication(peer, "declared operation switch publication", {
            let runtime = Arc::clone(&runtime);
            move || {
                runtime.shared.sharing.set_declared_operation(
                    &runtime.shared.store,
                    peer,
                    &roster,
                    (params.module, surface, params.name),
                    params.enabled,
                )
            }
        })
        .await;
    match result {
        Ok(Ok(())) => subc_client_rs::HandlerOutcome::Response(b"{}".to_vec()),
        Ok(Err(refusal)) => refusal,
        Err(_) => error(
            "fed_target_unavailable",
            "could not save declared operation switch",
        ),
    }
}

pub(super) fn available_operations(
    catalog: &DeclarationCatalog,
    off: &OperationOverrides,
    profile_expose: &[ExposeEntry],
) -> Vec<serde_json::Value> {
    let mut rows = Vec::new();
    for (module, declaration) in catalog.iter() {
        if fence(declaration).is_none() {
            continue;
        }
        for ((surface, name), operation) in phone_operations(declaration) {
            let mut row = serde_json::json!({
                "module": module,
                "module_name": declaration.module_name,
                "surface": surface.as_str(),
                "name": name,
                "required": operation.required,
                "also_granted": profile_expose.contains(&surface.expose_entry(module, name)),
                "enabled": enabled(off, module, *surface, name),
            });
            if let Some(title) = &operation.title {
                row["title"] = title.as_str().into();
            }
            if let Some(description) = &operation.description {
                row["description"] = description.as_str().into();
            }
            rows.push(row);
        }
    }
    rows
}

pub(super) fn declared_operation(
    catalog: &DeclarationCatalog,
    module: &str,
    surface: PhoneOperationSurface,
    name: &str,
) -> Option<bool> {
    let declaration = catalog.get(module)?;
    fence(declaration)?;
    phone_operations(declaration)
        .find_map(|((s, n), operation)| (*s == surface && n == name).then_some(operation.required))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices_read::fixture::InventoryFixture;
    use serde_json::{json, Value};
    use subc_client_rs::HandlerOutcome;
    use subc_protocol::manifest::{Concurrency, ExecutionMode, ProviderRole, Tool};
    use subc_protocol::Principal;

    fn request(peer: PublicKey, name: &str, enabled: bool) -> Value {
        json!({"method": DECLARED_OPERATION_SET, "params": {
            "fingerprint":peer.fingerprint(), "module":"remote", "surface":"tool", "name": name, "enabled":enabled
        }})
    }

    async fn read(fixture: &InventoryFixture) -> Value {
        let reply = crate::devices_read::handle_value(
            Some(&fixture.runtime),
            Some(&Principal::Direct),
            &json!({"method": "callosum.devices_read", "params": {}}),
            None,
            Some(vec![]),
        )
        .await;
        let HandlerOutcome::Response(bytes) = reply else {
            panic!("inventory failed: {reply:?}")
        };
        serde_json::from_slice::<Value>(&bytes).unwrap()["devices"][0].clone()
    }

    async fn fixture() -> (InventoryFixture, PublicKey, Arc<AtomicBool>, LocalCatalog) {
        use crate::subc::tests::phone_catalog_script_modules;
        let peer = PublicKey::from_hex(&"42".repeat(32)).unwrap();
        let fixture = InventoryFixture::new("declared-operations", peer);
        let store = &fixture.shared.store;
        let roster = store
            .roster_upsert(peer, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        crate::store::roster_cli_set_class(
            &fixture.store_root.as_ref().unwrap().join("store.db"),
            peer,
            roster.roster_version,
            None,
            "phone",
        )
        .unwrap();
        fixture
            .runtime
            .publish_roster_entry_startup(peer, store.roster_entry(peer).unwrap().unwrap());
        let release = Arc::new(AtomicBool::new(false));
        fixture.shared.health.track_release_build(peer, &release);

        let mut entry = subc_control::CatalogEntry::new(
            "remote",
            vec![ProviderRole::ToolProvider {
                tools: ["read", "search", "write", "sim_only", "app_only"]
                    .into_iter()
                    .map(|name| Tool {
                        name: name.into(),
                        description: Some("Agent-facing description".into()),
                        execution_mode: ExecutionMode::Pure,
                        schema: json!({"type":"object"}),
                    })
                    .collect(),
                concurrency: Concurrency::StatelessParallel,
                identity_scope: vec![],
                emits_push: false,
                sub_supervises: false,
            }],
            vec![],
        )
        .with_display_name(Some("Notes".into()));
        entry.spawn = Some(7);
        entry.incarnation = Some("daemon".into());
        entry.effective_declarations_digest = Some("b".repeat(64));
        let mut filtered = entry.clone();
        filtered.effective_declarations = Some(BTreeMap::from([
            ("callosum".into(), json!({"version":1, "phone_operations":[
                {"surface":"tool","name":"read","audience":["phone"],"title":"Read notes","description":"Read a note on this computer."},
                {"surface":"tool","name":"search","audience":["phone"],"title":"Hide\u{200b}n","description":"x".repeat(121)},
                {"surface":"tool","name":"write","audience":["phone"],"required":true},
                {"surface":"tool","name":"sim_only","audience":["simulator"]},
                {"surface":"tool","name":"app_only","audience":["app"]}
            ]}).as_object().unwrap().clone()),
        ]));
        let (client, daemon, ..) = phone_catalog_script_modules(vec![
            (None, 2, vec![entry], Duration::ZERO),
            (Some("remote"), 2, vec![filtered], Duration::ZERO),
        ])
        .await;
        let catalog = client.list_for_provider("callosum").await.unwrap();
        daemon.await.unwrap();
        super::super::catalog::publish_catalog_if_changed(&fixture.shared, catalog.clone())
            .await
            .unwrap();
        (fixture, peer, release, catalog)
    }

    fn reply_json(outcome: HandlerOutcome) -> Value {
        match outcome {
            HandlerOutcome::Response(bytes) => {
                json!({"result":serde_json::from_slice::<Value>(&bytes).unwrap()})
            }
            HandlerOutcome::Error { code, message } => {
                json!({"error":{"code":code,"message":message}})
            }
            other => panic!("unexpected handler outcome: {other:?}"),
        }
    }

    #[tokio::test]
    async fn declared_operation_off_survives_becoming_required() {
        let (fixture, peer, release, mut catalog) = fixture().await;
        release.store(true, Ordering::Release);
        let set = async |enabled| {
            reply_json(
                handle_declared_operation_set(
                    Some(Arc::clone(&fixture.runtime)),
                    Some(&Principal::Direct),
                    &request(peer, "search", enabled),
                )
                .await,
            )
        };
        assert_eq!(set(false).await, json!({"result": {}}));
        let mut next = (*catalog.phone_declarations).clone();
        let module = next.get_mut("remote").unwrap();
        module.effective_digest = Some("c".repeat(64));
        module
            .operations
            .get_mut(&(PhoneOperationSurface::Tool, "search".into()))
            .unwrap()
            .required = true;
        catalog.generation += 1;
        catalog.phone_declarations = Arc::new(next);
        super::super::catalog::publish_catalog_if_changed(&fixture.shared, catalog.clone())
            .await
            .unwrap();

        let listing = read(&fixture).await;
        let search = &listing["declared_operations"][1];
        assert_eq!(search["required"], true);
        assert_eq!(
            search["enabled"], false,
            "the declaration cannot undo an operator's off switch"
        );
        let off = fixture.shared.store.declared_operations_off(peer).unwrap();
        assert!(
            !project_grants(&catalog.phone_declarations, Some(&off))["remote"]
                .permits(CallSurfaceKind::Tool, "search")
        );
        assert_eq!(set(false).await["error"]["code"], "fed_bad_request");
        assert_eq!(set(true).await, json!({"result": {}}));
        assert_eq!(
            read(&fixture).await["declared_operations"][1]["enabled"],
            true
        );
    }

    #[tokio::test]
    async fn declared_operations_v1_vectors() {
        let (fixture, peer, release, catalog) = fixture().await;
        let unproven = read(&fixture).await;
        assert!(unproven.get("declared_operations").is_none());
        release.store(true, Ordering::Release);
        let before = read(&fixture).await;
        let before = &before["declared_operations"];
        assert_eq!(before.as_array().unwrap().len(), 3);
        assert_eq!(before[0]["also_granted"], true);
        assert_eq!(before[1]["also_granted"], false);
        assert!(before[1].get("title").is_none() && before[1].get("description").is_none());
        assert_eq!(before[2]["required"], true);
        let set = async |caller: Option<&Principal>, req: &Value| {
            reply_json(
                handle_declared_operation_set(Some(Arc::clone(&fixture.runtime)), caller, req)
                    .await,
            )
        };
        let off = request(peer, "search", false);
        let off_profile = request(peer, "read", false);
        let required = request(peer, "write", false);
        let wrong_peer = request(
            PublicKey::from_hex(&"13".repeat(32)).unwrap(),
            "read",
            false,
        );
        let not_authorized = set(None, &off).await;
        let not_paired = set(Some(&Principal::Direct), &wrong_peer).await;
        let required_refusal = set(Some(&Principal::Direct), &required).await;
        assert_eq!(not_authorized["error"]["code"], "fed_not_authorized");
        assert_eq!(not_paired["error"]["code"], "fed_not_paired");
        assert_eq!(required_refusal["error"]["code"], "fed_bad_request");
        assert!(fixture
            .shared
            .store
            .declared_operations_off(peer)
            .unwrap()
            .is_empty());
        let off_reply = set(Some(&Principal::Direct), &off).await;
        assert_eq!(off_reply, json!({"result": {}}));
        assert_eq!(set(Some(&Principal::Direct), &off_profile).await, off_reply);
        let after = read(&fixture).await;
        let after = &after["declared_operations"];
        assert_eq!(after[0]["enabled"], false);
        assert_eq!(after[0]["also_granted"], true);
        assert_eq!(after[1]["enabled"], false);
        let overrides = fixture.shared.store.declared_operations_off(peer).unwrap();
        let grants = project_grants(&catalog.phone_declarations, Some(&overrides));
        assert!(!grants["remote"].permits(CallSurfaceKind::Tool, "search"));
        assert!(grants["remote"].permits(CallSurfaceKind::Tool, "write"));
        let reenable = request(peer, "search", true);
        assert_eq!(set(Some(&Principal::Direct), &reenable).await, off_reply);
        assert_eq!(
            read(&fixture).await["declared_operations"][1]["enabled"],
            true
        );

        let values = json!({"cases":[
            {"name":"inventory_default", "declared_operations":before},
            {"name":"inventory_switched_off", "declared_operations":after},
            {"name":"switch_off", "request":off, "reply":off_reply},
            {"name":"required_refusal", "request":required, "reply":required_refusal},
            {"name":"unpaired_refusal", "request":wrong_peer, "reply":not_paired},
            {"name":"caller_refusal", "request":off, "reply":not_authorized}
        ]});
        let bytes = serde_json::to_string_pretty(&values).unwrap() + "\n";
        const VECTOR: &str = "../../test-vectors/declared-operations-v1/cases.json";
        if std::env::var_os("WRITE_DECLARED_OPERATIONS_VECTORS").is_some() {
            std::fs::write(VECTOR, bytes).unwrap();
        } else {
            assert_eq!(std::fs::read_to_string(VECTOR).unwrap(), bytes);
        }
    }
}

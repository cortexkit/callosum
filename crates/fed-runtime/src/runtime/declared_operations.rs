use super::*;
use crate::device_access::Operation;
use crate::forwarder::DispatchOutcome;
use crate::runtime::device_access::OperationNames as _;
use crate::subc::{ModulePhoneDeclaration, PhoneAudience, PhoneOperationSurface};
use crate::subscription::{ModuleWatch, ModuleWatchEnd};
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;

pub(crate) const OWN_READ: &str = "callosum.own_declared_operations_read";
pub(crate) const OWN_WATCH: &str = "callosum.own_declared_operations_watch";

/// Whether a call names one of the operations in which a device reads about
/// itself: its declared operations, or its proof of the genuine app.
pub(crate) fn is_own_declared_operation_call(
    module: &str,
    surface: CallSurfaceKind,
    name: &str,
) -> bool {
    module == "callosum"
        && surface == CallSurfaceKind::Management
        && matches!(name, OWN_READ | OWN_WATCH | own_proof::READ)
}

pub(crate) fn class_admits_own_call(class: Option<DeviceClass>, name: &str) -> bool {
    match class {
        Some(DeviceClass::Phone) => true,
        // A simulator's proof never counts, so there is nothing to read.
        Some(DeviceClass::Sim) => name != own_proof::READ,
        _ => false,
    }
}

pub(crate) fn identity_admits_own_call(identity: &subc_protocol::BindIdentity, name: &str) -> bool {
    match name {
        OWN_READ => {
            identity.harness.starts_with("fed-phone:") || identity.harness.starts_with("fed-sim:")
        }
        own_proof::READ => identity.harness.starts_with("fed-phone:"),
        _ => false,
    }
}

pub(crate) fn empty_params(params: &Value) -> bool {
    params.as_object().is_some_and(serde_json::Map::is_empty)
}

pub(super) fn add_to_snapshot(
    snapshot: &mut Value,
    version: &str,
    class: Option<DeviceClass>,
    supports_watches: bool,
) {
    let mut operations = vec![json!({"name": OWN_READ, "kind": "query"})];
    if supports_watches {
        operations.push(json!({"name": OWN_WATCH, "kind": "query", "delivery": "watch"}));
    }
    if class_admits_own_call(class, own_proof::READ) {
        operations.push(json!({"name": own_proof::READ, "kind": "query"}));
    }
    crate::consent_key::add_management_operations(snapshot, version, operations);
}

pub(super) type DeclarationCatalog = Arc<BTreeMap<String, ModulePhoneDeclaration>>;
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DeclarationGrants {
    modules: BTreeMap<String, DeclaredModuleGrant>,
    unread: BTreeSet<String>,
}

impl DeclarationGrants {
    pub(super) fn fence_for(
        &self,
        surface: CallSurfaceKind,
        module: &str,
        name: &str,
    ) -> Option<&DeclarationFence> {
        let grant = self.modules.get(module)?;
        grant.permits(surface, name).then_some(&grant.fence)
    }

    pub(super) fn fences(&self) -> impl Iterator<Item = (Operation, &DeclarationFence)> {
        self.modules.iter().flat_map(|(module, grant)| {
            grant.operations.iter().map(|(surface, name)| {
                let operation = Operation {
                    module: module.clone(),
                    surface: (*surface).into(),
                    name: name.clone(),
                };
                (operation, &grant.fence)
            })
        })
    }
}

/// Kept offers can explain why a refusal is temporary; they cannot admit a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RestartOffers {
    pub(super) draining_modules: Arc<BTreeSet<String>>,
    pub(super) static_expose: Arc<[ExposeEntry]>,
    pub(super) org_exposure: Option<Arc<[ExposeEntry]>>,
    pub(super) enabled: Option<Arc<BTreeSet<Operation>>>,
    pub(super) declarations: Option<Arc<DeclarationGrants>>,
}

impl RestartOffers {
    /// Whether the module declared the operation before it began to restart.
    pub(super) fn declares(&self, surface: CallSurfaceKind, module: &str, name: &str) -> bool {
        self.draining_modules.contains(module)
            && self
                .declarations
                .as_ref()
                .is_some_and(|grants| grants.fence_for(surface, module, name).is_some())
    }

    pub(super) fn contains(
        &self,
        peer: &Peer,
        surface: CallSurfaceKind,
        module: &str,
        name: &str,
    ) -> bool {
        if !self.draining_modules.contains(module)
            || (surface == CallSurfaceKind::Management
                && crate::forwarder::NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&name))
            || self.enabled.as_ref().is_some_and(|enabled| {
                !enabled.contains(&Operation::for_call(surface, module, name))
            })
        {
            return false;
        }
        if self.declares(surface, module, name) {
            return true;
        }
        match surface {
            CallSurfaceKind::Management => peer.exposes_operation(
                module,
                name,
                true,
                &self.static_expose,
                self.org_exposure.as_deref(),
            ),
            CallSurfaceKind::Tool => peer.exposes_tool(
                module,
                name,
                true,
                &self.static_expose,
                self.org_exposure.as_deref(),
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DeclarationTarget {
    incarnation: String,
    spawn: u64,
    digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeclarationFence {
    target: DeclarationTarget,
    audience: PhoneAudience,
}

pub(super) fn eligible_audience(
    class: Option<DeviceClass>,
    level: ProofLevel,
) -> Option<PhoneAudience> {
    match class {
        Some(DeviceClass::Phone) if level.offers_declared_actions() => Some(PhoneAudience::Phone),
        Some(DeviceClass::App) => Some(PhoneAudience::App),
        _ => None,
    }
}

impl DeclarationFence {
    #[cfg(test)]
    pub(crate) fn scripted(audience: PhoneAudience) -> Self {
        Self {
            target: DeclarationTarget {
                incarnation: "daemon".into(),
                spawn: 7,
                digest: "b".repeat(64),
            },
            audience,
        }
    }

    pub(super) fn permits_peer(&self, class: Option<DeviceClass>, level: ProofLevel) -> bool {
        eligible_audience(class, level) == Some(self.audience)
    }

    /// This grant for a route of a session with the proof `session`.
    pub(crate) fn for_session(&self, session: ProofLevel) -> SessionFence<'_> {
        SessionFence {
            grant: self,
            session,
        }
    }

    #[cfg(test)]
    pub(crate) fn permits_identity(&self, identity: &subc_protocol::BindIdentity) -> bool {
        self.for_session(ProofLevel::None).permits(identity)
    }

    pub(crate) fn matches(&self, target: &subc_control::RouteOpenTarget) -> bool {
        target.kind == subc_control::RouteOpenTargetKind::Spawn
            && target.incarnation == self.target.incarnation
            && target.spawn == Some(self.target.spawn)
            && target.effective_declarations_digest.as_deref() == Some(self.target.digest.as_str())
    }

    pub(crate) fn matches_catalog(&self, catalog: &LocalCatalog, module: &str) -> bool {
        catalog.phone_declarations.get(module).is_some_and(|entry| {
            entry.incarnation.as_ref() == Some(&self.target.incarnation)
                && entry.spawn == Some(self.target.spawn)
                && entry.effective_digest.as_ref() == Some(&self.target.digest)
        })
    }
}

/// A grant checked just before its route opens. The bind identity says whether
/// the session carries the mark, but has no word for a withdrawn proof, which
/// still earns declared actions. So the session's own level comes along.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SessionFence<'a> {
    grant: &'a DeclarationFence,
    session: ProofLevel,
}

impl SessionFence<'_> {
    pub(crate) fn permits(&self, identity: &subc_protocol::BindIdentity) -> bool {
        let class = match identity.harness.split_once(':').map(|(class, _)| class) {
            Some("fed-phone") => Some(DeviceClass::Phone),
            Some("fed-app") => Some(DeviceClass::App),
            _ => None,
        };
        let marked = identity.build_class.as_deref() == Some(subc_protocol::BUILD_CLASS_PRODUCTION);
        self.grant.permits_peer(
            class,
            if marked {
                ProofLevel::Full
            } else {
                self.session
            },
        )
    }

    pub(crate) fn matches(&self, target: &subc_control::RouteOpenTarget) -> bool {
        self.grant.matches(target)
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
}

impl PhoneOperationSurface {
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

pub(super) fn fence(declaration: &ModulePhoneDeclaration) -> Option<DeclarationTarget> {
    if declaration.unread {
        return None;
    }
    Some(DeclarationTarget {
        incarnation: declaration.incarnation.clone()?,
        spawn: declaration.spawn?,
        digest: declaration.effective_digest.clone()?,
    })
}

pub(super) fn project_grants(
    catalog: &DeclarationCatalog,
    audience: PhoneAudience,
    enabled: &BTreeSet<Operation>,
) -> DeclarationGrants {
    let modules = catalog
        .iter()
        .filter(|(module, _)| !fed_core::profile::CONSUMED_SERVICES.contains(&module.as_str()))
        .filter_map(|(module, declaration)| {
            let target = fence(declaration)?;
            let operations: BTreeSet<_> = declaration
                .operations
                .iter()
                .filter(|((surface, name), operation)| {
                    operation.audiences.contains(&audience)
                        && enabled.contains(&Operation {
                            module: module.clone(),
                            surface: (*surface).into(),
                            name: name.clone(),
                        })
                })
                .map(|(key, _)| key.clone())
                .collect();
            (!operations.is_empty()).then(|| {
                (
                    module.clone(),
                    DeclaredModuleGrant {
                        fence: DeclarationFence { target, audience },
                        operations,
                    },
                )
            })
        })
        .collect();
    let unread = catalog
        .iter()
        .filter(|(module, declaration)| {
            declaration.unread && !fed_core::profile::CONSUMED_SERVICES.contains(&module.as_str())
        })
        .map(|(module, _)| module.clone())
        .collect();
    DeclarationGrants { modules, unread }
}

#[cfg(test)]
pub(crate) fn grants_without_overrides(catalog: &LocalCatalog) -> DeclarationGrants {
    let access = super::device_access::AccessCatalog {
        facts: Arc::new(super::device_access::catalog_facts(catalog)),
        declarations: Arc::clone(&catalog.phone_declarations),
    };
    let universe = access.universe(DeviceClass::Phone, ProofLevel::Full, &[]);
    let enabled = crate::device_access::evaluate(&universe, &[]).enabled;
    project_grants(&access.declarations, PhoneAudience::Phone, &enabled)
}

impl DispatchAuthoritySnapshot {
    pub(crate) fn restart_offer_refusal(
        &self,
        peer: &Peer,
        surface: CallSurfaceKind,
        module: &str,
        name: &str,
    ) -> bool {
        self.restart_offers
            .as_ref()
            .is_some_and(|offers| offers.contains(peer, surface, module, name))
    }

    pub(crate) fn declaration_unread(&self, module: &str) -> bool {
        self.effective_verified
            && !self.exposure_indeterminate
            && self
                .declared_grants
                .as_ref()
                .is_some_and(|grants| grants.unread.contains(module))
    }

    pub(crate) fn device_selects(
        &self,
        surface: CallSurfaceKind,
        module: &str,
        name: &str,
    ) -> bool {
        self.device_enabled
            .as_ref()
            .is_none_or(|enabled| enabled.contains(&Operation::for_call(surface, module, name)))
    }

    pub(crate) fn profile_grants(
        &self,
        peer: &Peer,
        surface: CallSurfaceKind,
        module: &str,
        name: &str,
    ) -> bool {
        if !self.device_selects(surface, module, name) {
            return false;
        }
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
        self.declared_grants
            .as_ref()?
            .fence_for(surface, module, name)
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

    /// The declared operations to offer, whatever process registered them.
    ///
    /// The grants are installed before the catalog they came from is
    /// published, so for a moment a session holds a replacement's grants
    /// beside the catalog from before it. Comparing their registrations would
    /// drop the operations from that offer, and nothing would send another:
    /// the published catalog lists the same modules. A module or operation the
    /// catalog doesn't list is left out when the offer is built, and a call
    /// still has to reach the registration that granted it.
    pub(super) fn declaration_entries(&self) -> impl Iterator<Item = ExposeEntry> + '_ {
        self.declared_grants
            .iter()
            .flat_map(|grants| grants.modules.iter())
            .flat_map(|(module, grant)| {
                grant
                    .operations
                    .iter()
                    .map(|(surface, name)| surface.expose_entry(module, name))
            })
    }
}

/// Bound to the serving session at construction, not to any JSON parameter.
#[derive(Clone)]
pub(crate) struct OwnDeclaredOperations {
    shared: Arc<Shared>,
    peer: PublicKey,
    admission: Arc<PeerAdmission>,
    session_generation: u64,
    release_build: Arc<ReleaseProof>,
}

impl OwnDeclaredOperations {
    pub(super) fn new(
        shared: &Arc<Shared>,
        peer: PublicKey,
        admission: &Arc<PeerAdmission>,
        session_generation: u64,
        release_build: &Arc<ReleaseProof>,
    ) -> Self {
        Self {
            shared: Arc::clone(shared),
            peer,
            admission: Arc::clone(admission),
            session_generation,
            release_build: Arc::clone(release_build),
        }
    }

    fn access(
        &self,
        name: &str,
    ) -> Result<(DispatchAuthoritySnapshot, ProofLevel), HandlerOutcome> {
        let snapshot = self.admission.authority_snapshot_for_device_access();
        if snapshot.session_generation != self.session_generation
            || !snapshot.effective_verified
            || !class_admits_own_call(snapshot.device_class, name)
        {
            return Err(not_exposed());
        }
        let level = if snapshot.device_class == Some(DeviceClass::Phone) {
            self.release_build.level()
        } else {
            ProofLevel::None
        };
        Ok((snapshot, level))
    }

    async fn listing(&self) -> Result<Vec<u8>, HandlerOutcome> {
        let (snapshot, level) = self.access(OWN_READ)?;
        let rows = if level.offers_declared_actions() {
            let shared = Arc::clone(&self.shared);
            let peer = self.peer;
            run_blocking("own declared operations read", move || {
                shared.sharing.device_access_modules(
                    &shared.store,
                    peer,
                    DeviceClass::Phone,
                    level,
                    if snapshot.exposure_indeterminate {
                        &[]
                    } else {
                        fed_core::profile::effective_expose(
                            snapshot.org_grant_exposure.as_deref(),
                            &snapshot.static_expose,
                        )
                    },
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
        Ok(serde_json::to_vec(&json!({"modules": rows})).expect("JSON values serialize"))
    }

    async fn proof(&self) -> Result<Vec<u8>, HandlerOutcome> {
        let (_, session) = self.access(own_proof::READ)?;
        let store = Arc::clone(&self.shared.store);
        let peer = self.peer;
        let state = run_blocking("own proof read", move || {
            own_proof::read(&store, peer, session)
        })
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| {
            crate::sharing::error("fed_target_unavailable", "could not read the proof")
        })?;
        Ok(serde_json::to_vec(&state).expect("JSON values serialize"))
    }

    pub(crate) async fn serve(&self, name: &str, body: &[u8]) -> DispatchOutcome {
        let Ok(request) = serde_json::from_slice::<Value>(body) else {
            return own_call_error(bad_params("invalid management request"));
        };
        let result = match name {
            OWN_READ if empty_params(&request["params"]) => self.listing().await,
            own_proof::READ if empty_params(&request["params"]) => self.proof().await,
            OWN_READ | own_proof::READ => Err(bad_params("params must be {}")),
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
            device_changes: self.shared.sharing.subscribe_device_access(self.peer),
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
    device_changes: watch::Receiver<()>,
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
            drop(self.device_changes.borrow_and_update());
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
                result = self.device_changes.changed() => {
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

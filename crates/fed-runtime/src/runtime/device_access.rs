use super::*;
use crate::device_access::{
    self as model, Facts, GroupFacts, Kind, Member, ModuleFacts, Operation, Reason, Requirement,
    Source, Surface,
};
use crate::sharing::error;
use crate::store::{DeviceAccessChoices, DeviceAccessEdit, DeviceAccessWrite, StoredPairingProof};
use crate::subc::{PhoneAudience, PhoneOperationSurface};
use crate::trust_confirmation as confirmation;
use fed_core::catalog::{WireExecutionMode, WireOpKind};
use serde::Deserialize;
use serde_json::{json, Value};
use std::future::Future;
use subc_client_rs::{HandlerOutcome, ModuleHandle, OperatorConfirmError, RequestCtx};
use subc_protocol::Principal;

#[cfg(test)]
#[path = "device_access_tests.rs"]
mod tests;

pub const READ: &str = "callosum.device_access_read";
pub const WATCH: &str = "callosum.device_access_watch";
pub const PREVIEW: &str = "callosum.device_access_preview";
pub const SAVE: &str = "callosum.device_access_save";
pub const RESET: &str = "callosum.device_access_reset";

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct AccessCatalog {
    pub facts: Arc<model::Catalog>,
    pub declarations: declared_operations::DeclarationCatalog,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct AccessInput {
    pub catalog: Arc<AccessCatalog>,
    pub offered_catalog: Option<Arc<AccessCatalog>>,
    pub choices: Vec<model::Choice>,
}

impl AccessInput {
    pub(super) fn offered(&self) -> &AccessCatalog {
        self.offered_catalog.as_deref().unwrap_or(&self.catalog)
    }
}

pub(super) fn layered(class: Option<DeviceClass>) -> bool {
    matches!(class, Some(DeviceClass::Phone | DeviceClass::App))
}

/// Adapt catalog.list before applying any device's profile or declarations.
pub(super) fn catalog_facts(local: &LocalCatalog) -> model::Catalog {
    catalog_facts_with(local, &local.phone_declarations)
}

pub(super) fn offered_catalog_facts(local: &LocalCatalog) -> model::Catalog {
    catalog_facts_with(local, local.offered_phone_declarations())
}

fn catalog_facts_with(
    local: &LocalCatalog,
    declarations: &declared_operations::DeclarationCatalog,
) -> model::Catalog {
    let mut facts = model::Catalog::new();
    for (module, declaration) in declarations.iter() {
        facts.insert(
            module.clone(),
            ModuleFacts {
                // Ingestion already takes this name from the catalog entry.
                display_name: declaration.module_name.clone(),
                ..ModuleFacts::default()
            },
        );
    }
    for module in &local.modules {
        let entry = facts
            .entry(module.module_id.clone())
            .or_insert_with(|| ModuleFacts {
                display_name: module.module_id.clone(),
                ..ModuleFacts::default()
            });
        // A module's declaration for paired devices can carry a title and a description
        // for people, so they come before the catalog's, which are for programs.
        let declared = |surface, name: &str| {
            declarations
                .get(&module.module_id)?
                .operations
                .get(&(surface, name.to_owned()))
        };
        for tool in &module.tools {
            let declared = declared(PhoneOperationSurface::Tool, &tool.name);
            entry.operations.insert(
                (Surface::Tool, tool.name.clone()),
                Facts {
                    kind: Some(if tool.execution_mode == WireExecutionMode::Pure {
                        Kind::Read
                    } else {
                        Kind::Change
                    }),
                    title: declared.and_then(|declared| declared.title.clone()),
                    description: declared
                        .and_then(|declared| declared.description.clone())
                        .or_else(|| tool.description.clone()),
                    ..Facts::default()
                },
            );
        }
        for operation in module
            .management
            .iter()
            .flat_map(|surface| &surface.operations)
        {
            let declared = declared(PhoneOperationSurface::Management, &operation.name);
            let description = declared
                .and_then(|declared| declared.description.clone())
                .or_else(|| {
                    declarations
                        .get(&module.module_id)?
                        .management_descriptions
                        .get(&operation.name)
                        .cloned()
                });
            entry.operations.insert(
                (Surface::Management, operation.name.clone()),
                Facts {
                    kind: Some(if operation.kind == WireOpKind::Query {
                        Kind::Read
                    } else {
                        Kind::Change
                    }),
                    title: declared.and_then(|declared| declared.title.clone()),
                    description,
                    ..Facts::default()
                },
            );
        }
    }
    // Resolve against all catalog surfaces, not just the device's universe:
    // requirements can cross modules or name an operation the device cannot use.
    for (module, metadata) in &local.operation_metadata {
        let requirements: BTreeMap<_, Vec<_>> = metadata
            .requires
            .iter()
            .map(|(name, refs)| {
                let resolved = refs
                    .iter()
                    .map(|reference| resolve_requirement(&facts, module, reference))
                    .collect();
                (name, resolved)
            })
            .collect();
        let Some(entry) = facts.get_mut(module) else {
            continue;
        };
        let mut group_by_name = BTreeMap::new();
        for (id, group) in &metadata.groups {
            entry.groups.insert(
                id.clone(),
                GroupFacts {
                    title: group.title.clone(),
                    description: group.description.clone(),
                },
            );
            for name in &group.operations {
                // If invalid metadata assigns two groups, the lowest group ID wins.
                group_by_name.entry(name).or_insert(id);
            }
        }
        for ((_, name), operation) in &mut entry.operations {
            if operation.title.is_none() {
                operation.title = metadata.titles.get(name).cloned();
            }
            operation.group = group_by_name.get(name).map(|id| (*id).clone());
            operation.requires = requirements.get(name).cloned().unwrap_or_default();
        }
    }
    facts
}

fn resolve_requirement(catalog: &model::Catalog, module: &str, reference: &str) -> Requirement {
    let (module, name) = reference.split_once('/').unwrap_or((module, reference));
    let name = name.to_owned();
    let surface = catalog.get(module).and_then(|entry| {
        let management = entry
            .operations
            .contains_key(&(Surface::Management, name.clone()));
        let tool = entry
            .operations
            .contains_key(&(Surface::Tool, name.clone()));
        match (management, tool) {
            (true, false) => Some(Surface::Management),
            (false, true) => Some(Surface::Tool),
            _ => None,
        }
    });
    Requirement {
        module: module.to_owned(),
        surface,
        name,
    }
}

/// How a call and an exposure entry name an operation.
pub(crate) trait OperationNames {
    fn for_call(surface: CallSurfaceKind, module: &str, name: &str) -> Self;
    fn for_exposure(entry: &ExposeEntry) -> Self;
}

impl OperationNames for Operation {
    fn for_call(surface: CallSurfaceKind, module: &str, name: &str) -> Self {
        Self {
            module: module.to_owned(),
            surface: PhoneOperationSurface::from(surface).into(),
            name: name.to_owned(),
        }
    }

    fn for_exposure(entry: &ExposeEntry) -> Self {
        match entry {
            ExposeEntry::Tool { module, tool } => {
                Self::for_call(CallSurfaceKind::Tool, module, tool)
            }
            ExposeEntry::Operation { module, operation } => {
                Self::for_call(CallSurfaceKind::Management, module, operation)
            }
        }
    }
}

impl From<PhoneOperationSurface> for Surface {
    fn from(surface: PhoneOperationSurface) -> Self {
        match surface {
            PhoneOperationSurface::Tool => Self::Tool,
            PhoneOperationSurface::Management => Self::Management,
        }
    }
}

impl AccessCatalog {
    pub(super) fn universe(
        &self,
        class: DeviceClass,
        level: ProofLevel,
        profile: &[ExposeEntry],
    ) -> model::Universe {
        let mut members = BTreeMap::new();
        for entry in profile {
            let operation = Operation::for_exposure(entry);
            if !inside_hard_limits(&operation, class) {
                continue;
            }
            let (facts, unavailable) = match self.facts.get(&operation.module) {
                Some(module) => match module
                    .operations
                    .get(&(operation.surface, operation.name.clone()))
                {
                    Some(facts) => (facts.clone(), None),
                    None => continue,
                },
                None => (Facts::default(), Some(Reason::ModuleNotRunning)),
            };
            members.insert(
                operation,
                Member {
                    source: Source::Profile,
                    facts,
                    unavailable,
                },
            );
        }
        if class.is_vault_approver() {
            for operation in builtin_approver_vault_operations()
                .filter(|operation| class.may_call_vault_operation(&operation.name))
            {
                let Some(facts) = self.facts.get(&operation.module).and_then(|module| {
                    module
                        .operations
                        .get(&(operation.surface, operation.name.clone()))
                }) else {
                    continue;
                };
                members
                    .entry(operation)
                    .and_modify(|member| member.source = Source::Both)
                    .or_insert_with(|| Member {
                        source: Source::Declared,
                        facts: facts.clone(),
                        unavailable: (class == DeviceClass::Phone && !level.carries_mark())
                            .then_some(Reason::ReleaseBuildRequired),
                    });
            }
        }
        let audience = if class == DeviceClass::Phone {
            PhoneAudience::Phone
        } else {
            PhoneAudience::App
        };
        for (module, declaration) in self.declarations.iter() {
            if declared_operations::fence(declaration).is_none() {
                continue;
            }
            for ((surface, name), declared) in &declaration.operations {
                if !declared.audiences.contains(&audience) {
                    continue;
                }
                let operation = Operation {
                    module: module.clone(),
                    surface: (*surface).into(),
                    name: name.clone(),
                };
                if !inside_hard_limits(&operation, class)
                    || fed_core::profile::CONSUMED_SERVICES.contains(&module.as_str())
                {
                    continue;
                }
                let Some(facts) = self
                    .facts
                    .get(module)
                    .and_then(|module| module.operations.get(&(operation.surface, name.clone())))
                else {
                    continue;
                };
                members
                    .entry(operation)
                    .and_modify(|member| member.source = Source::Both)
                    .or_insert_with(|| Member {
                        source: Source::Declared,
                        facts: facts.clone(),
                        unavailable: (class == DeviceClass::Phone
                            && !level.offers_declared_actions())
                        .then_some(Reason::ReleaseBuildRequired),
                    });
            }
        }
        model::Universe {
            members,
            catalog: Arc::clone(&self.facts),
        }
    }
}

pub(super) fn builtin_approver_vault_operations() -> impl Iterator<Item = Operation> {
    fed_core::profile::PHONE_VAULT_OPERATIONS
        .iter()
        .map(|name| Operation {
            module: "claustrum".into(),
            surface: Surface::Management,
            name: (*name).into(),
        })
}

fn inside_hard_limits(operation: &Operation, class: DeviceClass) -> bool {
    let module = operation.module.as_str();
    let name = operation.name.as_str();
    let phone_vault = operation.surface == Surface::Management
        && fed_core::profile::PHONE_VAULT_OPERATIONS.contains(&name);
    (operation.surface != Surface::Management
        || (!crate::forwarder::NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&name)
            && !crate::consent_key::is_approval_operation(
                module,
                CallSurfaceKind::Management,
                name,
            )
            && !crate::remote_pairing_batch::offer_operation(
                module,
                CallSurfaceKind::Management,
                name,
            )
            && !matches!(
                name,
                declared_operations::OWN_READ | declared_operations::OWN_WATCH | own_proof::READ
            )))
        && (!phone_vault || class.may_call_vault_operation(name))
        && (!fed_core::profile::CONSUMED_SERVICES.contains(&module) || phone_vault)
}

pub(super) fn filtered_profile(
    entries: &[ExposeEntry],
    enabled: &BTreeSet<Operation>,
) -> Vec<ExposeEntry> {
    entries
        .iter()
        .filter(|entry| enabled.contains(&Operation::for_exposure(entry)))
        .cloned()
        .collect()
}

struct Target {
    fingerprint: String,
    name: String,
    class: DeviceClass,
    profile: Option<String>,
    exposure: Vec<ExposeEntry>,
    level: ProofLevel,
    saved: DeviceAccessChoices,
}

impl Target {
    fn universe(&self, catalog: &AccessCatalog) -> model::Universe {
        catalog.universe(self.class, self.level, &self.exposure)
    }

    fn access(
        &self,
        universe: &model::Universe,
        revision: u64,
        choices: &[model::Choice],
    ) -> Value {
        let access = model::evaluate(universe, choices);
        json!({
            "fingerprint": self.fingerprint,
            "name": self.name,
            "class": self.class.as_str(),
            "profile": self.profile,
            "customized": !choices.is_empty(),
            "revision": revision,
            "modules": access.modules(),
        })
    }
}

#[derive(Default)]
struct Widening {
    enabled: BTreeMap<Operation, String>,
    future: Vec<(model::Change, Option<String>)>,
    resets_restrictions: bool,
}

impl Widening {
    fn asks(&self) -> bool {
        !self.enabled.is_empty() || !self.future.is_empty() || self.resets_restrictions
    }

    fn covers(&self, actual: &Self) -> bool {
        actual
            .enabled
            .iter()
            .all(|(op, title)| self.enabled.get(op) == Some(title))
            && actual
                .future
                .iter()
                .all(|change| self.future.contains(change))
            && (!actual.resets_restrictions || self.resets_restrictions)
    }

    fn summary(
        &self,
        name: &str,
        fingerprint: &str,
        reset: bool,
    ) -> Option<confirmation::Question> {
        use cortexkit_causes::Value as Word;
        if !self.asks() {
            return None;
        }
        let name = fed_core::pairing::display_safe(name);
        let name = if name.is_empty() { fingerprint } else { &name };
        if reset {
            let count = self.enabled.len();
            return Some(confirmation::fit_prompt(&[name], |names| {
                let question = format!(
                    "Give \"{}\" back everything that was switched off here",
                    names[0]
                );
                let count_text = match count {
                    0 => String::new(),
                    1 => " (1 action)".to_owned(),
                    _ => format!(" ({count} actions)"),
                };
                let show_count = count != 0
                    && question.chars().count() + count_text.len() < confirmation::MAX_PROMPT_CHARS;
                let shown = if show_count { count_text.as_str() } else { "" };
                let mut values = vec![
                    ("device", Word::name(&names[0])),
                    (
                        "shows_count",
                        Word::choice(if show_count { "yes" } else { "no" }),
                    ),
                ];
                if show_count {
                    values.push(("count", Word::count(count as u64)));
                }
                confirmation::Question::new(
                    "restore_device_access",
                    format!("{question}{shown}?"),
                    values,
                )
            }));
        }
        let future_only = self.enabled.is_empty();
        let titles: Vec<&str> = if future_only {
            self.future
                .iter()
                .filter_map(|(_, title)| title.as_deref())
                .collect()
        } else {
            self.enabled.values().map(String::as_str).collect()
        };
        let mut names = vec![name];
        names.extend(titles.iter().take(2).copied());
        let remaining = titles.len().saturating_sub(2);
        let more = match remaining {
            0 => String::new(),
            count => format!(" and {count} more"),
        };
        Some(confirmation::fit_prompt(&names, |names| {
            let name = &names[0];
            let listed = names[1..].join(", ");
            let (kind, english) = if future_only && listed.is_empty() {
                (
                    "future_unlisted",
                    format!("Let \"{name}\" use these actions here when they become available?"),
                )
            } else if future_only {
                ("future_listed", format!("Let \"{name}\" use these actions here when they become available: {listed}{more}?"))
            } else {
                (
                    "available",
                    format!("Let \"{name}\" do this again here: {listed}{more}?"),
                )
            };
            let mut values = vec![
                ("device", Word::name(name)),
                ("availability", Word::choice(kind)),
            ];
            if kind != "future_unlisted" {
                values.push(("actions", Word::name(listed)));
                values.push((
                    "has_more",
                    Word::choice(if remaining == 0 { "no" } else { "yes" }),
                ));
                if remaining > 0 {
                    values.push(("more", Word::count(remaining as u64)));
                }
            }
            confirmation::Question::new("allow_device_actions", english, values)
        }))
    }
}

struct EditPlan {
    edit: DeviceAccessEdit,
    choices: Vec<model::Choice>,
    refused: Vec<model::Refusal>,
    widening: Widening,
}

#[cfg(test)]
pub(crate) fn question_samples(long: &str) -> Vec<confirmation::Question> {
    let mut widening = Widening::default();
    let action = |name: &str| Operation {
        module: "notes".into(),
        surface: Surface::Management,
        name: name.into(),
    };
    widening.enabled.insert(action("read"), "Read notes".into());
    let mut cases = vec![widening.summary("Phone", "ab12cd34", true).unwrap()];
    widening.enabled.insert(action("list"), long.into());
    widening
        .enabled
        .insert(action("write"), "Write notes".into());
    cases.push(widening.summary("Phone", "ab12cd34", true).unwrap());
    cases.push(widening.summary(long, "ab12cd34", true).unwrap());
    cases.push(widening.summary(long, "ab12cd34", false).unwrap());
    widening.enabled.clear();
    widening.future.push((
        model::Change::Operation(model::OperationChange {
            module: "notes".into(),
            surface: Surface::Management,
            name: "edit".into(),
            enabled: true,
        }),
        Some("Edit notes".into()),
    ));
    cases.push(widening.summary("Phone", "ab12cd34", false).unwrap());
    widening.future[0].1 = None;
    cases.push(widening.summary("Phone", "ab12cd34", false).unwrap());
    cases
}

impl EditPlan {
    fn new(
        universe: &model::Universe,
        previous: &[model::Choice],
        changes: Option<&[model::Change]>,
    ) -> Self {
        if let Some(changes) = changes {
            return Self::save(
                universe,
                previous,
                model::preview(universe, previous, changes),
            );
        }
        Self {
            edit: DeviceAccessEdit::Reset,
            choices: Vec::new(),
            refused: Vec::new(),
            widening: Widening {
                enabled: Self::enabled(universe, previous, &[]),
                // Reset can restore access even for a module that is absent today.
                resets_restrictions: previous
                    .iter()
                    .any(|choice| !choice.change.enables_operations()),
                ..Widening::default()
            },
        }
    }

    fn save(
        universe: &model::Universe,
        previous: &[model::Choice],
        preview: model::Preview,
    ) -> Self {
        let next = model::merge_choices(previous, preview.choices);
        let keep = previous
            .iter()
            .zip(&next)
            .take_while(|(old, new)| old == new)
            .count();
        let edit = if next == previous {
            DeviceAccessEdit::Unchanged
        } else {
            DeviceAccessEdit::ReplaceTail {
                keep,
                choices: next[keep..].to_vec(),
            }
        };
        let future = model::lifted_restrictions(&universe.catalog, previous, &next)
            .into_iter()
            .map(|change| {
                let title = change
                    .selector_title(&universe.catalog)
                    .map(fed_core::pairing::display_safe)
                    .filter(|title| !title.is_empty());
                (change.clone(), title)
            })
            .collect();
        Self {
            edit,
            refused: preview.refused,
            widening: Widening {
                enabled: Self::enabled(universe, previous, &next),
                future,
                ..Widening::default()
            },
            choices: next,
        }
    }

    fn enabled(
        universe: &model::Universe,
        previous: &[model::Choice],
        next: &[model::Choice],
    ) -> BTreeMap<Operation, String> {
        model::newly_enabled(universe, previous, next)
            .into_iter()
            .map(|operation| {
                let title = universe.members[&operation]
                    .facts
                    .title
                    .as_deref()
                    .map(fed_core::pairing::display_safe)
                    .filter(|title| !title.is_empty())
                    .unwrap_or_else(|| fed_core::pairing::display_safe(&operation.name));
                (operation, title)
            })
            .collect()
    }
}

enum Prepared {
    Replay(Vec<u8>),
    Change {
        pairing_id: String,
        widening: Widening,
        summary: Option<confirmation::Question>,
    },
}

impl RendezvousRuntime {
    fn device_access_key(&self, fingerprint: &str) -> Option<PublicKey> {
        self.shared
            .roster
            .entries()
            .into_iter()
            .map(|(key, _)| key)
            .find(|key| *key != self.shared.keypair.public() && key.fingerprint() == fingerprint)
    }

    fn device_access_admission(&self, key: PublicKey) -> Option<Arc<PeerAdmission>> {
        self.peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
            .map(|peer| Arc::clone(&peer.admission))
    }

    fn device_access_target(&self, key: PublicKey) -> Result<Target, HandlerOutcome> {
        let fingerprint = key.fingerprint();
        let store = &self.shared.store;
        let roster = store
            .roster_entry(key)
            .map_err(|_| unavailable())?
            .filter(|entry| entry.effective_verified())
            .ok_or_else(not_paired)?;
        if self.router.transiently_tombstoned(key)
            || store.rdv_is_tombstoned(key).map_err(|_| unavailable())?
        {
            return Err(not_paired());
        }
        let class = roster
            .device_class
            .filter(|class| layered(Some(*class)))
            .ok_or_else(|| {
                error(
                    "fed_bad_request",
                    "device access applies only to paired phones and apps",
                )
            })?;
        let admission = self.device_access_admission(key);
        let authority = admission
            .as_ref()
            .map(|admission| admission.authority_snapshot_for_device_access());
        let (name, profile) = self
            .shared
            .sharing
            .access_profile(key, &self.shared.profile)
            .unwrap_or_else(|| {
                let name = admission
                    .as_ref()
                    .and_then(|admission| admission.health.as_ref())
                    .map_or_else(|| fingerprint.clone(), |(_, _, name)| name.clone());
                (name, None)
            });
        let name = self.paired_name(key).unwrap_or(name);
        let exposure = match &authority {
            Some(snapshot) if snapshot.exposure_indeterminate => Vec::new(),
            Some(snapshot) => fed_core::profile::effective_expose(
                snapshot.org_grant_exposure.as_deref(),
                &snapshot.static_expose,
            )
            .to_vec(),
            None => self
                .configured_peer(key)
                .map_or_else(Vec::new, |peer| peer.expose),
        };
        let level = if class == DeviceClass::Phone {
            // People also change access while the phone is away. Then the
            // proof that came with its pairing says what it will be offered.
            match self.shared.health.proof_level(key) {
                ProofLevel::Full => ProofLevel::Full,
                _ => match store.pairing_proof(key).map_err(|_| unavailable())? {
                    StoredPairingProof::Accepted(_) => ProofLevel::Full,
                    StoredPairingProof::Waiting | StoredPairingProof::Absent => ProofLevel::None,
                },
            }
        } else {
            ProofLevel::None
        };
        let saved = store
            .device_access_choices(key)
            .map_err(|_| unavailable())?
            .ok_or_else(not_paired)?;
        Ok(Target {
            fingerprint,
            name,
            class,
            profile,
            exposure,
            level,
            saved,
        })
    }

    fn read_device_access(&self, fingerprint: &str) -> Result<Value, HandlerOutcome> {
        let key = self.device_access_key(fingerprint).ok_or_else(not_paired)?;
        let target = self.device_access_target(key)?;
        let universe = target.universe(&self.shared.sharing.access_catalog());
        Ok(target.access(&universe, target.saved.revision, &target.saved.choices))
    }

    fn preview_device_access(&self, params: PreviewParams) -> Result<Value, HandlerOutcome> {
        let key = self
            .device_access_key(&params.fingerprint)
            .ok_or_else(not_paired)?;
        let target = self.device_access_target(key)?;
        if target.saved.revision != params.revision {
            return Err(conflict());
        }
        let universe = target.universe(&self.shared.sharing.access_catalog());
        let preview = model::preview(&universe, &target.saved.choices, &params.changes);
        let mut reply = json!(preview);
        reply["asks"] = EditPlan::save(&universe, &target.saved.choices, preview)
            .widening
            .asks()
            .into();
        Ok(reply)
    }

    fn prepare_device_access(
        &self,
        key: PublicKey,
        params: &WriteParams,
        allow_widening: bool,
    ) -> Result<Prepared, HandlerOutcome> {
        let target = self.device_access_target(key)?;
        let universe = target.universe(&self.shared.sharing.access_catalog());
        let plan = EditPlan::new(&universe, &target.saved.choices, params.changes.as_deref());
        if !allow_widening && plan.widening.asks() {
            return Err(crate::settings::app_only_refusal());
        }
        let replay = self
            .shared
            .store
            .device_access_replay(
                key,
                &target.saved.pairing_id,
                &params.request_id,
                unix_now_ms(),
            )
            .map_err(|_| unavailable())?;
        if let Some(body) = replay {
            return Ok(Prepared::Replay(body));
        }
        if target.saved.revision != params.revision {
            return Err(conflict());
        }
        let summary =
            plan.widening
                .summary(&target.name, &target.fingerprint, params.changes.is_none());
        Ok(Prepared::Change {
            pairing_id: target.saved.pairing_id,
            widening: plan.widening,
            summary,
        })
    }

    fn write_device_access(
        &self,
        key: PublicKey,
        params: &WriteParams,
        pairing_id: &str,
        approved: &Widening,
    ) -> Result<Vec<u8>, HandlerOutcome> {
        let mut target = self.device_access_target(key)?;
        if target.saved.pairing_id != pairing_id {
            return Err(conflict());
        }
        target.saved.revision = params.revision;
        let result = self
            .shared
            .sharing
            .edit_device_access(
                &self.shared.store,
                key,
                &target.saved,
                &params.request_id,
                |catalog, previous| {
                    let universe = target.universe(catalog);
                    let plan = EditPlan::new(&universe, previous, params.changes.as_deref());
                    // Catalogs can change without advancing this device's revision.
                    // Compare while the catalog and writer are both locked.
                    if !approved.covers(&plan.widening) {
                        return None;
                    }
                    let revision = params.revision
                        + u64::from(!matches!(plan.edit, DeviceAccessEdit::Unchanged));
                    let access = target.access(&universe, revision, &plan.choices);
                    Some((
                        plan.edit,
                        bytes(&json!({"access": access, "refused": plan.refused})),
                    ))
                },
            )
            .map_err(|_| unavailable())?;
        match result {
            DeviceAccessWrite::NoPairing => Err(not_paired()),
            DeviceAccessWrite::Conflict | DeviceAccessWrite::Refused => Err(conflict()),
            DeviceAccessWrite::Replay(body) | DeviceAccessWrite::Saved { body, .. } => Ok(body),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadParams {
    fingerprint: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewParams {
    fingerprint: String,
    revision: u64,
    changes: Vec<model::Change>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveParams {
    fingerprint: String,
    revision: u64,
    request_id: String,
    changes: Vec<model::Change>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResetParams {
    fingerprint: String,
    revision: u64,
    request_id: String,
}

struct WriteParams {
    revision: u64,
    request_id: String,
    changes: Option<Vec<model::Change>>,
}

fn validate_caller(caller: Option<&Principal>) -> Result<(), HandlerOutcome> {
    if matches!(caller, Some(Principal::Direct)) {
        Ok(())
    } else {
        Err(error(
            "fed_not_authorized",
            "device access requires a direct caller",
        ))
    }
}

fn parse<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T, HandlerOutcome> {
    serde_json::from_value(value["params"].clone()).map_err(|_| bad_request())
}

fn bad_request() -> HandlerOutcome {
    error("fed_bad_request", "invalid device access params")
}
fn not_paired() -> HandlerOutcome {
    error("fed_not_paired", "device is not paired")
}
fn unavailable() -> HandlerOutcome {
    error(
        "fed_target_unavailable",
        "could not load or update device access",
    )
}
fn not_ready() -> HandlerOutcome {
    error("fed_not_ready", "device access is not ready")
}
fn conflict() -> HandlerOutcome {
    error(
        "fed_conflict",
        "this device's access changed; read it again",
    )
}
fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("JSON values serialize")
}

pub async fn handle_value(
    runtime: Option<&Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    allow_widening: bool,
    handle: Option<&ModuleHandle>,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    let route = ctx.route_handle();
    handle_with(
        runtime,
        caller,
        value,
        allow_widening,
        |summary| async move {
            let handle = handle.ok_or(OperatorConfirmError::PresenceUnavailable)?;
            tokio::select! {
                biased;
                _ = ctx.cancelled() => Err(OperatorConfirmError::OperationInvalid),
                answer = handle.ask_operator(summary.enrollment(), &route) => answer.map(drop),
            }
        },
    )
    .await
}

async fn handle_with<F, Fut>(
    runtime: Option<&Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    allow_widening: bool,
    operator: F,
) -> HandlerOutcome
where
    F: FnOnce(confirmation::Question) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
{
    match unary(runtime, caller, value, allow_widening, operator).await {
        Ok(body) => HandlerOutcome::Response(body),
        Err(error) => error,
    }
}

#[cfg(test)]
pub(super) async fn handle_with_test_approval(
    runtime: Option<&Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    allow_widening: bool,
) -> HandlerOutcome {
    handle_with(runtime, caller, value, allow_widening, |_| async { Ok(()) }).await
}

async fn unary<F, Fut>(
    runtime: Option<&Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    allow_widening: bool,
    operator: F,
) -> Result<Vec<u8>, HandlerOutcome>
where
    F: FnOnce(confirmation::Question) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
{
    validate_caller(caller)?;
    let runtime = runtime.cloned().ok_or_else(not_ready)?;
    let (fingerprint, revision, request_id, changes) = match value["method"].as_str() {
        Some(READ) => {
            let params: ReadParams = parse(value)?;
            return read_reply(runtime, params.fingerprint).await;
        }
        Some(PREVIEW) => {
            let params: PreviewParams = parse(value)?;
            if !params.changes.iter().all(model::Change::valid) {
                return Err(bad_request());
            }
            return run_blocking("device access preview", move || {
                runtime
                    .preview_device_access(params)
                    .map(|reply| bytes(&reply))
            })
            .await
            .map_err(|_| unavailable())?;
        }
        Some(SAVE) => {
            let params: SaveParams = parse(value)?;
            if !params.changes.iter().all(model::Change::valid) {
                return Err(bad_request());
            }
            (
                params.fingerprint,
                params.revision,
                params.request_id,
                Some(params.changes),
            )
        }
        Some(RESET) => {
            let params: ResetParams = parse(value)?;
            (params.fingerprint, params.revision, params.request_id, None)
        }
        _ => return Err(bad_request()),
    };
    if request_id.is_empty() || request_id.len() > 128 {
        return Err(bad_request());
    }
    let key = runtime
        .device_access_key(&fingerprint)
        .ok_or_else(not_paired)?;
    let params = Arc::new(WriteParams {
        revision,
        request_id,
        changes,
    });
    let prepared = run_blocking("device access confirmation preview", {
        let runtime = Arc::clone(&runtime);
        let params = Arc::clone(&params);
        move || runtime.prepare_device_access(key, &params, allow_widening)
    })
    .await
    .map_err(|_| unavailable())??;
    let (pairing_id, widening, summary) = match prepared {
        Prepared::Replay(body) => return Ok(body),
        Prepared::Change {
            pairing_id,
            widening,
            summary,
        } => (pairing_id, widening, summary),
    };
    if let Some(summary) = summary {
        operator(summary)
            .await
            .map_err(|refusal| confirmation::refused(&refusal, confirmation::NO_CHANGE))?;
    }
    runtime
        .run_peer_publication(key, "device access edit", {
            let runtime = Arc::clone(&runtime);
            move || runtime.write_device_access(key, &params, &pairing_id, &widening)
        })
        .await
        .map_err(|_| unavailable())?
}

async fn read_reply(
    runtime: Arc<RendezvousRuntime>,
    fingerprint: String,
) -> Result<Vec<u8>, HandlerOutcome> {
    #[cfg(test)]
    runtime.count_inventory_read();
    run_blocking("device access read", move || {
        runtime
            .read_device_access(&fingerprint)
            .map(|reply| bytes(&reply))
    })
    .await
    .map_err(|_| unavailable())?
}

pub async fn handle_watch(
    runtime: Option<&Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    watch(
        runtime,
        caller,
        value,
        |body| async move { ctx.emit(body).await.is_ok() },
        crate::devices_watch::until_ended(runtime, ctx),
    )
    .await
}

type AccessWatchSnapshot = Option<Result<Arc<[u8]>, (String, String)>>;

/// Share projection work for a device, without keeping any reader alive after
/// its last subscriber leaves. A weak entry can be removed on the next join.
#[derive(Default)]
pub(super) struct DeviceAccessFeeds(StdMutex<HashMap<PublicKey, Weak<DeviceAccessFeed>>>);

struct DeviceAccessFeed {
    snapshots: watch::Receiver<AccessWatchSnapshot>,
    stop: CancellationToken,
}

impl Drop for DeviceAccessFeed {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl DeviceAccessFeeds {
    fn join(&self, runtime: &Arc<RendezvousRuntime>, key: PublicKey) -> Arc<DeviceAccessFeed> {
        let mut feeds = self.0.lock().unwrap_or_else(|p| p.into_inner());
        feeds.retain(|_, feed| feed.strong_count() != 0);
        if let Some(feed) = feeds.get(&key).and_then(Weak::upgrade) {
            if feed.snapshots.has_changed().is_ok() {
                return feed;
            }
        }
        let (publish, snapshots) = watch::channel(None);
        let stop = CancellationToken::new();
        tokio::spawn(refresh_access_feed(
            runtime.clone(),
            key,
            publish,
            stop.clone(),
        ));
        let feed = Arc::new(DeviceAccessFeed { snapshots, stop });
        feeds.insert(key, Arc::downgrade(&feed));
        feed
    }
}

async fn watch<E, F>(
    runtime: Option<&Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    mut emit: E,
    ended: impl std::future::Future<Output = ()>,
) -> HandlerOutcome
where
    E: FnMut(Vec<u8>) -> F,
    F: std::future::Future<Output = bool>,
{
    if let Err(refusal) = validate_caller(caller) {
        return refusal;
    }
    let params: ReadParams = match parse(value) {
        Ok(params) => params,
        Err(refusal) => return refusal,
    };
    let Some(runtime) = runtime else {
        return not_ready();
    };
    let Some(key) = runtime.device_access_key(&params.fingerprint) else {
        return not_paired();
    };
    let feed = runtime.device_access_feeds.join(runtime, key);
    let mut snapshots = feed.snapshots.clone();
    let mut last: Option<Arc<[u8]>> = None;
    tokio::pin!(ended);
    loop {
        let snapshot = snapshots.borrow_and_update().clone();
        match snapshot {
            Some(Ok(body)) if last.as_deref() != Some(body.as_ref()) => {
                let sent = tokio::select! { biased; () = &mut ended => false, sent = emit(body.to_vec()) => sent };
                if !sent {
                    return HandlerOutcome::Streamed;
                }
                last = Some(body);
            }
            Some(Err((code, message))) => return HandlerOutcome::Error { code, message },
            _ => {}
        }
        tokio::select! {
            biased;
            () = &mut ended => return HandlerOutcome::Streamed,
            changed = snapshots.changed() => if changed.is_err() { return HandlerOutcome::Streamed; },
        }
    }
}

async fn refresh_access_feed(
    runtime: Arc<RendezvousRuntime>,
    key: PublicKey,
    publish: watch::Sender<AccessWatchSnapshot>,
    stop: CancellationToken,
) {
    let fingerprint = key.fingerprint();
    let mut changes = runtime.shared.sharing.subscribe_declared_operations();
    let mut device_changes = runtime.shared.sharing.subscribe_device_access(key);
    let mut pairing = runtime.management_signals().subscribe_pairing();
    let unarmed = Notify::new();
    let mut last: Option<Arc<[u8]>> = None;
    let probe = runtime.external_store_revision(crate::management_watch::LOCAL_BACKSTOP);
    let mut external = probe.changes();
    loop {
        drop(changes.borrow_and_update());
        drop(device_changes.borrow_and_update());
        drop(pairing.borrow_and_update());
        external.borrow_and_update();
        let admission = runtime.device_access_admission(key);
        let authority = admission
            .as_ref()
            .map_or(&unarmed, |admission| &admission.catalog_authority_changed);
        let changed = authority.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let reply = tokio::select! {
            biased;
            () = stop.cancelled() => return,
            result = read_reply(runtime.clone(), fingerprint.clone()) => result,
        };
        let read_at = tokio::time::Instant::now();
        match reply {
            Ok(body) if last.as_deref() != Some(body.as_slice()) => {
                let body: Arc<[u8]> = body.into();
                last = Some(body.clone());
                publish.send_replace(Some(Ok(body)));
            }
            Ok(_) => {}
            Err(error) => {
                let refusal = match error {
                    HandlerOutcome::Error { code, message } => (code, message),
                    _ => (
                        "fed_target_unavailable".into(),
                        "could not load device access".into(),
                    ),
                };
                publish.send_replace(Some(Err(refusal)));
                return;
            }
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = changed => {},
            _ = changes.changed() => {},
            _ = device_changes.changed() => {},
            _ = pairing.changed() => {},
            changed = external.changed() => if changed.is_err() { return; },
        }
        // Fold a burst of signals (every registry or roster write raises a
        // pairing signal) into one read per notice interval.
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep_until(read_at + crate::devices_watch::NOTICE_INTERVAL) => {},
        }
    }
}

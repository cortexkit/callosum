//! Operation choices and dependency closure, independent of the catalog and store.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Surface {
    Management,
    Tool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Operation {
    pub module: String,
    pub surface: Surface,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Requirement {
    pub module: String,
    pub surface: Option<Surface>,
    pub name: String,
}

impl Requirement {
    fn operation(&self) -> Option<Operation> {
        Some(Operation {
            module: self.module.clone(),
            surface: self.surface?,
            name: self.name.clone(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Read,
    Change,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Profile,
    Declared,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    RequiresUnavailable,
    ReleaseBuildRequired,
    ModuleNotRunning,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    pub kind: Option<Kind>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub group: Option<String>,
    pub requires: Vec<Requirement>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub source: Source,
    pub facts: Facts,
    pub unavailable: Option<Reason>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupFacts {
    pub title: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModuleFacts {
    pub display_name: String,
    pub groups: BTreeMap<String, GroupFacts>,
    pub operations: BTreeMap<(Surface, String), Facts>,
}

pub type Catalog = BTreeMap<String, ModuleFacts>;

#[derive(Default)]
pub struct Universe {
    pub members: BTreeMap<Operation, Member>,
    pub catalog: Arc<Catalog>,
}

impl Universe {
    pub fn same_facts(&self, other: &Self) -> bool {
        self.members == other.members
            && self.members.iter().all(|(operation, member)| {
                let left = self.catalog.get(&operation.module);
                let right = other.catalog.get(&operation.module);
                left.map_or(&operation.module, |module| &module.display_name)
                    == right.map_or(&operation.module, |module| &module.display_name)
                    && member.facts.group.as_ref().is_none_or(|id| {
                        left.and_then(|module| module.groups.get(id))
                            == right.and_then(|module| module.groups.get(id))
                    })
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Change {
    Operation(OperationChange),
    Group(GroupChange),
    ViewOnly(ViewOnlyChange),
    Module(ModuleChange),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationChange {
    pub module: String,
    pub surface: Surface,
    pub name: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupChange {
    module: String,
    group: String,
    enabled: bool,
}

impl GroupChange {
    fn operations_in<'a>(&'a self, catalog: &'a Catalog) -> impl Iterator<Item = Operation> + 'a {
        catalog
            .get(&self.module)
            .into_iter()
            .flat_map(|module| &module.operations)
            .filter(move |(_, facts)| facts.group.as_ref() == Some(&self.group))
            .map(move |((surface, name), _)| Operation {
                module: self.module.clone(),
                surface: *surface,
                name: name.clone(),
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewOnlyChange {
    module: String,
    view_only: bool,
    enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleChange {
    module: String,
    enabled: bool,
}

impl Change {
    fn module(&self) -> &str {
        match self {
            Self::Operation(change) => &change.module,
            Self::Group(change) => &change.module,
            Self::Module(change) => &change.module,
            Self::ViewOnly(change) => &change.module,
        }
    }

    /// The label shown for the selector in the device's access page, if the
    /// catalog still knows it.
    pub fn selector_title<'a>(&self, catalog: &'a Catalog) -> Option<&'a str> {
        match self {
            Self::Operation(change) => catalog
                .get(&change.module)?
                .operations
                .get(&(change.surface, change.name.clone()))?
                .title
                .as_deref(),
            Self::Group(change) => Some(
                catalog
                    .get(&change.module)?
                    .groups
                    .get(&change.group)?
                    .title
                    .as_str(),
            ),
            Self::Module(change) => Some(&catalog.get(&change.module)?.display_name),
            Self::ViewOnly(change) => Some(&catalog.get(&change.module)?.display_name),
        }
    }

    fn same_selector(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Operation(left), Self::Operation(right)) => {
                left.module == right.module
                    && left.surface == right.surface
                    && left.name == right.name
            }
            (Self::Group(left), Self::Group(right)) => {
                left.module == right.module && left.group == right.group
            }
            (Self::Module(left), Self::Module(right)) => left.module == right.module,
            (Self::ViewOnly(left), Self::ViewOnly(right)) => {
                left.module == right.module && left.view_only == right.view_only
            }
            _ => false,
        }
    }

    fn matches(&self, operation: &Operation, member: &Member) -> bool {
        self.module() == operation.module
            && self.matches_target(
                Some(operation),
                member.facts.group.as_deref(),
                member.facts.kind == Some(Kind::Change),
            )
    }

    fn matches_target(
        &self,
        operation: Option<&Operation>,
        group: Option<&str>,
        write: bool,
    ) -> bool {
        match self {
            Self::Operation(change) => operation.is_some_and(|op| {
                change.module == op.module && change.surface == op.surface && change.name == op.name
            }),
            Self::Group(change) => group == Some(change.group.as_str()),
            Self::ViewOnly(_) => write,
            Self::Module(_) => true,
        }
    }

    pub fn enables_operations(&self) -> bool {
        match self {
            Self::Operation(change) => change.enabled,
            Self::Group(change) => change.enabled,
            Self::ViewOnly(change) => !change.enabled,
            Self::Module(change) => change.enabled,
        }
    }

    pub fn valid(&self) -> bool {
        !matches!(self, Self::ViewOnly(change) if !change.view_only)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Choice {
    pub change: Change,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    also_on: BTreeSet<Operation>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    also_off: BTreeSet<Operation>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    refused: BTreeSet<Operation>,
    /// The operations that a group had when it was switched, and for one that is off
    /// also those that have joined it since. A module can move an operation to another
    /// group, and it must stay as the person left it. Empty means that nobody knows:
    /// an earlier version saved the choice, or its module wasn't there. Then
    /// [`record_group_members`] fills it in as soon as the module is there.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    members: BTreeSet<Operation>,
}

impl Choice {
    fn only_selector(&self) -> bool {
        self.also_on.is_empty() && self.also_off.is_empty() && self.refused.is_empty()
    }

    fn is_group_off(&self) -> bool {
        matches!(&self.change, Change::Group(change) if !change.enabled)
    }

    /// The operations that this choice switches on, or off, by their own name and
    /// not because of the group or module they are in today.
    fn named(&self, on: bool) -> impl Iterator<Item = Operation> + '_ {
        let is_direction = self.change.enables_operations() == on;
        let own = match &self.change {
            Change::Operation(change) if is_direction => Some(Operation {
                module: change.module.clone(),
                surface: change.surface,
                name: change.name.clone(),
            }),
            _ => None,
        };
        let also = if on { &self.also_on } else { &self.also_off };
        let members = is_direction.then_some(&self.members).into_iter().flatten();
        own.into_iter()
            .filter(move |operation| !self.refused.contains(operation))
            .chain(members.chain(also).cloned())
    }

    /// Whether this choice switched a group on that didn't have the operation then.
    fn didnt_have(&self, operation: &Operation) -> bool {
        !self.members.is_empty() && !self.members.contains(operation)
    }

    /// Whether `next` takes the place of this choice right before it. Both say
    /// something about the same selector, so the later one counts on every future
    /// catalog, but no operation that this one names may get lost.
    fn is_replaced_by(&self, next: &Self) -> bool {
        self.only_selector()
            && next.only_selector()
            && self.change.same_selector(&next.change)
            && (self.change == next.change || self.members.is_subset(&next.members))
    }

    fn already_applied(&self, next: &Self) -> bool {
        if self.change != next.change
            || self.refused != next.refused
            || !self.members.is_superset(&next.members)
        {
            return false;
        }
        // The same selector writes the same state on any later catalog.
        // Additional writes are redundant only if all writes go in that
        // direction and the preceding choice already records them.
        if self.change.enables_operations() {
            self.also_off.is_empty()
                && next.also_off.is_empty()
                && self.also_on.is_superset(&next.also_on)
        } else {
            self.also_on.is_empty()
                && next.also_on.is_empty()
                && self.also_off.is_superset(&next.also_off)
        }
    }
}

pub fn merge_choices(previous: &[Choice], incoming: Vec<Choice>) -> Vec<Choice> {
    let mut history = previous.to_vec();
    for mut next in incoming {
        while let Some(last) = history.pop_if(|last| last.is_replaced_by(&next)) {
            if last.change == next.change {
                next.members.extend(last.members);
            }
        }
        if history
            .last()
            .is_none_or(|last| !last.already_applied(&next))
        {
            history.push(next);
        }
    }
    history
}

/// A choice that used to keep a target off but no longer does. Use the same
/// target on both sides: an on exception to a new off choice doesn't restore
/// access the device had before the save. The catalog need not list the target.
pub fn lifted_restrictions<'a>(
    catalog: &Catalog,
    previous: &'a [Choice],
    next: &[Choice],
    keep: usize,
) -> Vec<&'a Change> {
    let mut changed = BTreeSet::new();
    for choice in previous[keep..].iter().chain(&next[keep..]) {
        changed.insert(choice.change.module().to_owned());
        changed.extend(
            choice
                .named(true)
                .chain(choice.named(false))
                .map(|op| op.module),
        );
    }
    let mut restored = BTreeSet::new();
    for module in changed {
        let before = ModuleChoices::new(&module, previous);
        let after = ModuleChoices::new(&module, next);
        if !before
            .choices
            .iter()
            .any(|(_, choice)| !choice.change.enables_operations() || !choice.also_off.is_empty())
        {
            continue;
        }
        let groups: BTreeSet<_> = before
            .choices
            .iter()
            .chain(&after.choices)
            .filter_map(|(_, choice)| match &choice.change {
                Change::Group(group) if group.module == module => Some(group.group.as_str()),
                _ => None,
            })
            .collect();
        let mut compare = |operation, group, write| {
            if let Some(index) = before.restriction(operation, group, write) {
                if after.restriction(operation, group, write).is_none() {
                    restored.insert(index);
                }
            }
        };

        // Any still-unnamed operation behaves alike within its group and kind.
        // `None` also stands for groups that neither history names.
        for group in groups.iter().copied().map(Some).chain([None]) {
            for write in [false, true] {
                compare(None, group, write);
            }
        }
        let named: BTreeSet<_> = before
            .choices
            .iter()
            .chain(&after.choices)
            .flat_map(|(_, choice)| choice.named(true).chain(choice.named(false)))
            .filter(|op| op.module == module)
            .collect();
        for operation in &named {
            let facts = catalog.get(&module).and_then(|module| {
                module
                    .operations
                    .get(&(operation.surface, operation.name.clone()))
            });
            if let Some(facts) = facts {
                compare(
                    Some(operation),
                    facts.group.as_deref(),
                    facts.kind == Some(Kind::Change),
                );
            } else {
                // There may be no catalog for this operation. Compare both
                // histories under every group and kind the switches distinguish.
                for group in groups.iter().copied().map(Some).chain([None]) {
                    for write in [false, true] {
                        compare(Some(operation), group, write);
                    }
                }
            }
        }
    }
    restored
        .into_iter()
        .map(|index| &previous[index].change)
        .collect()
}

/// Only choices that can affect this module, including dependency writes from
/// another module. Keep their original indices for the confirmation's labels.
struct ModuleChoices<'a> {
    module: &'a str,
    choices: Vec<(usize, &'a Choice)>,
}

impl<'a> ModuleChoices<'a> {
    fn new(module: &'a str, choices: &'a [Choice]) -> Self {
        Self {
            module,
            choices: choices
                .iter()
                .enumerate()
                .filter(|(_, choice)| {
                    choice.change.module() == module
                        || choice
                            .also_on
                            .iter()
                            .chain(&choice.also_off)
                            .any(|op| op.module == module)
                })
                .collect(),
        }
    }

    fn restriction(
        &self,
        operation: Option<&Operation>,
        group: Option<&str>,
        write: bool,
    ) -> Option<usize> {
        let mut off = None;
        let mut off_by_name = false;
        for &(index, choice) in &self.choices {
            let enabled = choice.change.enables_operations();
            let names_operation = operation.is_some_and(|op| {
                matches!(&choice.change, Change::Operation(_))
                    && choice.change.matches_target(Some(op), group, write)
                    && !choice.refused.contains(op)
                    || choice.members.contains(op)
            });
            if choice.change.module() == self.module
                && choice.change.matches_target(operation, group, write)
                && operation.is_none_or(|op| !choice.refused.contains(op))
            {
                if !enabled {
                    off = Some(index);
                } else if !(off_by_name && operation.is_some_and(|op| choice.didnt_have(op))) {
                    off = None;
                }
            }
            if (names_operation && enabled)
                || operation.is_some_and(|op| choice.also_on.contains(op))
            {
                off = None;
                off_by_name = false;
            }
            if (names_operation && !enabled)
                || operation.is_some_and(|op| choice.also_off.contains(op))
            {
                off = Some(index);
                off_by_name = true;
            }
        }
        off
    }
}

/// Add to every group that is switched off the operations that are in it now, so that
/// they stay off when their module moves them. Returns whether anything was added.
///
/// An operation that a later choice switched on again isn't added. A module that isn't
/// in the catalog adds nothing, so a later catalog still can.
///
/// A group that an earlier version switched on has no operations noted. It gets those
/// of today, once: without them it would seem to have had everything, and switch on
/// again what its module moves into it.
pub fn record_group_members(catalog: &Catalog, choices: &mut [Choice]) -> bool {
    let modules: BTreeSet<&str> = choices
        .iter()
        .filter_map(|choice| match &choice.change {
            Change::Group(change) if !change.enabled || choice.members.is_empty() => {
                Some(change.module.as_str())
            }
            _ => None,
        })
        .collect();
    let members: BTreeMap<Operation, Member> = modules
        .into_iter()
        .filter_map(|module| catalog.get_key_value(module))
        .flat_map(|(module, facts)| {
            facts
                .operations
                .iter()
                .map(move |((surface, name), facts)| {
                    let operation = Operation {
                        module: module.clone(),
                        surface: *surface,
                        name: name.clone(),
                    };
                    let member = Member {
                        source: Source::Declared,
                        facts: facts.clone(),
                        unavailable: None,
                    };
                    (operation, member)
                })
        })
        .collect();
    if members.is_empty() {
        return false;
    }
    let in_group_now = |choice: &Choice| -> BTreeSet<Operation> {
        members
            .iter()
            .filter(|(operation, member)| {
                choice.change.matches(operation, member)
                    && !choice.members.contains(*operation)
                    && !choice.refused.contains(*operation)
            })
            .map(|(operation, _)| operation.clone())
            .collect()
    };
    let mut requested = Requested::new(&members);
    let mut joined: Vec<(usize, BTreeSet<Operation>)> = Vec::new();
    let mut switched_on: Vec<(usize, BTreeSet<Operation>)> = Vec::new();
    for (index, choice) in choices.iter().enumerate() {
        requested.apply(choice);
        for (_, operations) in &mut joined {
            operations.retain(|operation| !requested.on.contains(operation));
        }
        if choice.is_group_off() {
            joined.push((index, in_group_now(choice)));
        } else if matches!(choice.change, Change::Group(_)) && choice.members.is_empty() {
            switched_on.push((index, in_group_now(choice)));
        }
    }
    let mut is_changed = false;
    for (index, operations) in joined.into_iter().chain(switched_on) {
        is_changed |= !operations.is_empty();
        choices[index].members.extend(operations);
    }
    is_changed
}

/// What the choices say up to one of them, before requirements count.
struct Requested<'a> {
    members: &'a BTreeMap<Operation, Member>,
    on: BTreeSet<Operation>,
    /// What a person switched off by itself or with its group, and not on again since. A
    /// group that is switched on later doesn't bring such an operation back just because
    /// its module has moved it there.
    off_by_name: BTreeSet<Operation>,
}

impl<'a> Requested<'a> {
    fn new(members: &'a BTreeMap<Operation, Member>) -> Self {
        Self {
            members,
            on: members.keys().cloned().collect(),
            off_by_name: BTreeSet::new(),
        }
    }

    fn apply(&mut self, choice: &Choice) {
        let enabled = choice.change.enables_operations();
        for (operation, member) in self.members {
            if !choice.change.matches(operation, member) || choice.refused.contains(operation) {
                continue;
            }
            if !enabled {
                self.on.remove(operation);
            } else if !(self.off_by_name.contains(operation) && choice.didnt_have(operation)) {
                self.on.insert(operation.clone());
            }
        }
        for operation in choice.named(true) {
            self.off_by_name.remove(&operation);
            if self.members.contains_key(&operation) {
                self.on.insert(operation);
            }
        }
        for operation in choice.named(false) {
            self.on.remove(&operation);
            self.off_by_name.insert(operation);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    On,
    Off,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Aggregate {
    On,
    Off,
    Mixed,
}

#[derive(Debug, Serialize)]
pub(crate) struct OperationRow {
    surface: Surface,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<Option<String>>,
    kind: Option<Kind>,
    source: Source,
    state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<Reason>,
    requires: Vec<Requirement>,
}

#[derive(Debug, Serialize)]
pub(crate) struct GroupRow {
    id: String,
    title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    state: Aggregate,
    operations: Vec<OperationRow>,
}

#[derive(Debug, Serialize)]
pub struct ModuleRow {
    module: String,
    display_name: String,
    state: Aggregate,
    view_only: bool,
    groups: Vec<GroupRow>,
    operations: Vec<OperationRow>,
}

pub struct Access<'a> {
    pub enabled: BTreeSet<Operation>,
    unavailable: BTreeMap<Operation, Reason>,
    universe: &'a Universe,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Refusal {
    target: Operation,
    reason: Reason,
}

#[derive(Debug, Default, Serialize)]
pub struct Preview {
    pub also_on: BTreeSet<Operation>,
    pub also_off: BTreeSet<Operation>,
    pub refused: Vec<Refusal>,
    #[serde(skip)]
    pub choices: Vec<Choice>,
}

struct Graph<'a> {
    members: &'a BTreeMap<Operation, Member>,
    dependents: BTreeMap<Operation, Vec<Operation>>,
    unavailable: BTreeMap<Operation, Reason>,
}

#[cfg(any(test, feature = "fault-hooks"))]
std::thread_local! {
    static GRAPH_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "fault-hooks"))]
pub fn graph_builds() -> usize {
    GRAPH_BUILDS.get()
}

impl<'a> Graph<'a> {
    fn new(members: &'a BTreeMap<Operation, Member>) -> Self {
        #[cfg(any(test, feature = "fault-hooks"))]
        GRAPH_BUILDS.set(GRAPH_BUILDS.get() + 1);
        let mut graph = Self {
            members,
            dependents: BTreeMap::new(),
            unavailable: BTreeMap::new(),
        };
        for (operation, member) in members {
            let mut reason = member.unavailable;
            for requirement in &member.facts.requires {
                match requirement
                    .operation()
                    .filter(|id| members.contains_key(id))
                {
                    Some(required) => graph
                        .dependents
                        .entry(required)
                        .or_default()
                        .push(operation.clone()),
                    None => {
                        reason.get_or_insert(Reason::RequiresUnavailable);
                    }
                }
            }
            if let Some(reason) = reason {
                graph.unavailable.insert(operation.clone(), reason);
            }
        }
        for operation in graph.downstream(graph.unavailable.keys().cloned()) {
            graph
                .unavailable
                .entry(operation)
                .or_insert(Reason::RequiresUnavailable);
        }
        graph
    }

    fn downstream(&self, roots: impl IntoIterator<Item = Operation>) -> BTreeSet<Operation> {
        reachable(roots, |id| {
            self.dependents.get(id).into_iter().flatten().cloned()
        })
    }

    fn upstream(&self, root: Operation) -> BTreeSet<Operation> {
        reachable(
            [root]
                .into_iter()
                .filter(|id| self.members.contains_key(id)),
            |id| {
                self.members
                    .get(id)
                    .into_iter()
                    .flat_map(|member| &member.facts.requires)
                    .filter_map(Requirement::operation)
                    // A requirement outside the device's universe cannot be enabled.
                    .filter(|required| self.members.contains_key(required))
            },
        )
    }

    fn replay(&self, choices: &[Choice]) -> Requested<'a> {
        let mut requested = Requested::new(self.members);
        for choice in choices {
            requested.apply(choice);
        }
        requested
    }

    fn close(&self, requested: &BTreeSet<Operation>) -> BTreeSet<Operation> {
        // This only takes access away. A dependency added after a save must
        // not extend the saved enable beyond the requirements accepted then.
        let off = self.downstream(
            self.members
                .keys()
                .filter(|operation| {
                    !requested.contains(*operation) || self.unavailable.contains_key(*operation)
                })
                .cloned(),
        );
        requested.difference(&off).cloned().collect()
    }

    fn propose(
        &self,
        catalog: &Catalog,
        change: &Change,
        requested: &BTreeSet<Operation>,
        preview: &mut Preview,
    ) {
        let mut choice = Choice {
            change: change.clone(),
            also_on: BTreeSet::new(),
            also_off: BTreeSet::new(),
            refused: BTreeSet::new(),
            members: BTreeSet::new(),
        };
        let targets: BTreeSet<_> = self
            .members
            .iter()
            .filter(|(operation, member)| change.matches(operation, member))
            .map(|(operation, _)| operation.clone())
            .collect();
        if change.enables_operations() {
            let mut dependencies = BTreeSet::new();
            for target in &targets {
                if let Some(reason) = self.unavailable.get(target).copied() {
                    choice.refused.insert(target.clone());
                    preview.refused.push(Refusal {
                        target: target.clone(),
                        reason,
                    });
                } else {
                    dependencies.extend(self.upstream(target.clone()));
                }
            }
            if let Change::Operation(change) = change {
                if targets.is_empty() {
                    preview.refused.push(Refusal {
                        target: Operation {
                            module: change.module.clone(),
                            surface: change.surface,
                            name: change.name.clone(),
                        },
                        reason: Reason::RequiresUnavailable,
                    });
                    return;
                }
            }
            if !targets.is_empty() && targets.len() == choice.refused.len() {
                return;
            }
            let before = self.close(requested);
            choice.also_on = dependencies
                .into_iter()
                .filter(|operation| !targets.contains(operation) && !before.contains(operation))
                .collect();
        } else {
            choice.also_off = self
                .downstream(targets.iter().cloned())
                .into_iter()
                .filter(|operation| !targets.contains(operation) && requested.contains(operation))
                .collect();
        }
        if let Change::Group(group) = change {
            // Also those that this device can't use at the moment.
            choice.members = targets;
            choice.members.extend(group.operations_in(catalog));
            choice
                .members
                .retain(|operation| !choice.refused.contains(operation));
        }
        preview.also_on.extend(choice.also_on.iter().cloned());
        preview.also_off.extend(choice.also_off.iter().cloned());
        preview.choices.push(choice);
    }
}

fn reachable<I: IntoIterator<Item = Operation>>(
    roots: impl IntoIterator<Item = Operation>,
    mut next: impl FnMut(&Operation) -> I,
) -> BTreeSet<Operation> {
    let mut pending: Vec<_> = roots.into_iter().collect();
    let mut seen = BTreeSet::new();
    while let Some(operation) = pending.pop() {
        if seen.insert(operation.clone()) {
            pending.extend(next(&operation));
        }
    }
    seen
}

pub fn preview(universe: &Universe, choices: &[Choice], changes: &[Change]) -> Preview {
    let graph = Graph::new(&universe.members);
    let mut requested = graph.replay(choices);
    let mut preview = Preview::default();
    for change in changes {
        if !change.valid() {
            continue;
        }
        let count = preview.choices.len();
        graph.propose(&universe.catalog, change, &requested.on, &mut preview);
        if let Some(choice) = preview.choices.get(count) {
            requested.apply(choice);
        }
    }
    preview
}

fn aggregate(rows: impl IntoIterator<Item = State>) -> Aggregate {
    let (mut on, mut off) = (false, false);
    for state in rows {
        on |= state == State::On;
        off |= state == State::Off;
    }
    match (on, off) {
        (true, false) => Aggregate::On,
        (true, true) => Aggregate::Mixed,
        _ => Aggregate::Off,
    }
}

pub fn evaluate<'a>(universe: &'a Universe, choices: &[Choice]) -> Access<'a> {
    let graph = Graph::new(&universe.members);
    let enabled = graph.close(&graph.replay(choices).on);
    Access {
        enabled,
        unavailable: graph.unavailable,
        universe,
    }
}

pub fn newly_enabled(
    universe: &Universe,
    before: &[Choice],
    after: &[Choice],
) -> BTreeSet<Operation> {
    let graph = Graph::new(&universe.members);
    let before = graph.close(&graph.replay(before).on);
    let mut after = graph.close(&graph.replay(after).on);
    after.retain(|operation| !before.contains(operation));
    after
}

impl Access<'_> {
    pub fn modules(&self) -> Vec<ModuleRow> {
        let mut rows = BTreeMap::<_, Vec<_>>::new();
        for (operation, member) in &self.universe.members {
            let reason = self.unavailable.get(operation).copied();
            // A missing module has no display facts. Use explicit nulls for its
            // profile placeholders, but omit optional text on live operations.
            let display = |text: &Option<String>| {
                text.clone()
                    .map(Some)
                    .or_else(|| (reason == Some(Reason::ModuleNotRunning)).then_some(None))
            };
            let state = if reason.is_some() {
                State::Unavailable
            } else if self.enabled.contains(operation) {
                State::On
            } else {
                State::Off
            };
            rows.entry(&operation.module).or_default().push((
                member.facts.group.as_ref(),
                OperationRow {
                    surface: operation.surface,
                    name: operation.name.clone(),
                    title: display(&member.facts.title),
                    description: display(&member.facts.description),
                    kind: member.facts.kind,
                    source: member.source,
                    state,
                    reason,
                    requires: member.facts.requires.clone(),
                },
            ));
        }
        rows.into_iter()
            .map(|(module, rows)| {
                let facts = self.universe.catalog.get(module);
                let state = aggregate(rows.iter().map(|(_, row)| row.state));
                let view_only = rows
                    .iter()
                    .any(|(_, row)| row.kind == Some(Kind::Read) && row.state == State::On)
                    && !rows
                        .iter()
                        .any(|(_, row)| row.kind == Some(Kind::Change) && row.state == State::On);
                let mut groups = BTreeMap::<_, Vec<_>>::new();
                let mut operations = Vec::new();
                for (group, row) in rows {
                    if let Some(group) =
                        group.filter(|id| facts.is_some_and(|facts| facts.groups.contains_key(*id)))
                    {
                        groups.entry(group).or_default().push(row);
                    } else {
                        operations.push(row);
                    }
                }
                ModuleRow {
                    module: module.clone(),
                    display_name: facts.map_or(module, |facts| &facts.display_name).clone(),
                    state,
                    view_only,
                    groups: groups
                        .into_iter()
                        .map(|(id, operations)| {
                            let info = &facts.expect("a group has catalog facts").groups[id];
                            GroupRow {
                                id: id.clone(),
                                title: info.title.clone(),
                                description: info.description.clone(),
                                state: aggregate(
                                    operations.iter().map(|operation| operation.state),
                                ),
                                operations,
                            }
                        })
                        .collect(),
                    operations,
                }
            })
            .collect()
    }
}

#[cfg(test)]
#[path = "device_access_tests.rs"]
mod tests;

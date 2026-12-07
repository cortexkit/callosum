//! Operation choices and dependency closure, independent of the catalog and store.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Surface {
    Management,
    Tool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct Operation {
    pub module: String,
    pub surface: Surface,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Requirement {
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
pub(crate) enum Kind {
    Read,
    Change,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Source {
    Profile,
    Declared,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Reason {
    RequiresUnavailable,
    ReleaseBuildRequired,
    ModuleNotRunning,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Facts {
    pub kind: Option<Kind>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub group: Option<String>,
    pub requires: Vec<Requirement>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Member {
    pub source: Source,
    pub facts: Facts,
    pub unavailable: Option<Reason>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupFacts {
    pub title: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ModuleFacts {
    pub display_name: String,
    pub groups: BTreeMap<String, GroupFacts>,
    pub operations: BTreeMap<(Surface, String), Facts>,
}

pub(crate) type Catalog = BTreeMap<String, ModuleFacts>;

#[derive(Default)]
pub(crate) struct Universe {
    pub members: BTreeMap<Operation, Member>,
    pub catalog: Arc<Catalog>,
}

impl Universe {
    pub(crate) fn same_facts(&self, other: &Self) -> bool {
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
pub(crate) enum Change {
    Operation(OperationChange),
    Group(GroupChange),
    ViewOnly(ViewOnlyChange),
    Module(ModuleChange),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OperationChange {
    pub module: String,
    pub surface: Surface,
    pub name: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GroupChange {
    module: String,
    group: String,
    enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ViewOnlyChange {
    module: String,
    view_only: bool,
    enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ModuleChange {
    module: String,
    enabled: bool,
}

impl Change {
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
        match self {
            Self::Operation(change) => {
                change.module == operation.module
                    && change.surface == operation.surface
                    && change.name == operation.name
            }
            Self::Group(change) => {
                change.module == operation.module
                    && member.facts.group.as_ref() == Some(&change.group)
            }
            Self::ViewOnly(change) => {
                change.module == operation.module && member.facts.kind == Some(Kind::Change)
            }
            Self::Module(change) => change.module == operation.module,
        }
    }

    pub(crate) fn enables_operations(&self) -> bool {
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
pub(crate) struct Choice {
    pub change: Change,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    also_on: BTreeSet<Operation>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    also_off: BTreeSet<Operation>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    refused: BTreeSet<Operation>,
}

impl Choice {
    fn only_selector(&self) -> bool {
        self.also_on.is_empty() && self.also_off.is_empty() && self.refused.is_empty()
    }

    fn already_applied(&self, next: &Self) -> bool {
        if self.change != next.change || self.refused != next.refused {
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

pub(crate) fn merge_choices(previous: &[Choice], incoming: Vec<Choice>) -> Vec<Choice> {
    let mut history = previous.to_vec();
    for next in incoming {
        if history
            .last()
            .is_some_and(|previous| previous.already_applied(&next))
        {
            continue;
        }
        // Two adjacent choices with no exceptions or dependency writes touch
        // exactly the same selector on every future catalog. The last choice
        // therefore replaces the earlier one even if its members change.
        if let Some(last) = history.last_mut().filter(|last| {
            last.only_selector() && next.only_selector() && last.change.same_selector(&next.change)
        }) {
            *last = next;
        } else {
            history.push(next);
        }
    }
    history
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
pub(crate) struct ModuleRow {
    module: String,
    display_name: String,
    state: Aggregate,
    view_only: bool,
    groups: Vec<GroupRow>,
    operations: Vec<OperationRow>,
}

pub(crate) struct Access<'a> {
    pub enabled: BTreeSet<Operation>,
    unavailable: BTreeMap<Operation, Reason>,
    universe: &'a Universe,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Refusal {
    target: Operation,
    reason: Reason,
}

#[derive(Debug, Default, Serialize)]
pub(crate) struct Preview {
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

#[cfg(test)]
std::thread_local! {
    static GRAPH_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn graph_builds() -> usize {
    GRAPH_BUILDS.get()
}

impl<'a> Graph<'a> {
    fn new(members: &'a BTreeMap<Operation, Member>) -> Self {
        #[cfg(test)]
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

    fn replay(&self, choices: &[Choice]) -> BTreeSet<Operation> {
        let mut requested = self.members.keys().cloned().collect();
        for choice in choices {
            self.apply(&mut requested, choice);
        }
        requested
    }

    fn apply(&self, requested: &mut BTreeSet<Operation>, choice: &Choice) {
        let enabled = choice.change.enables_operations();
        for (operation, member) in self.members {
            if choice.change.matches(operation, member) && !choice.refused.contains(operation) {
                if enabled {
                    requested.insert(operation.clone());
                } else {
                    requested.remove(operation);
                }
            }
        }
        for operation in &choice.also_on {
            if self.members.contains_key(operation) {
                requested.insert(operation.clone());
            }
        }
        for operation in &choice.also_off {
            requested.remove(operation);
        }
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

    fn propose(&self, change: &Change, requested: &BTreeSet<Operation>, preview: &mut Preview) {
        let mut choice = Choice {
            change: change.clone(),
            also_on: BTreeSet::new(),
            also_off: BTreeSet::new(),
            refused: BTreeSet::new(),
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

pub(crate) fn preview(universe: &Universe, choices: &[Choice], changes: &[Change]) -> Preview {
    let graph = Graph::new(&universe.members);
    let mut requested = graph.replay(choices);
    let mut preview = Preview::default();
    for change in changes {
        if !change.valid() {
            continue;
        }
        let count = preview.choices.len();
        graph.propose(change, &requested, &mut preview);
        if let Some(choice) = preview.choices.get(count) {
            graph.apply(&mut requested, choice);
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

pub(crate) fn evaluate<'a>(universe: &'a Universe, choices: &[Choice]) -> Access<'a> {
    let graph = Graph::new(&universe.members);
    let enabled = graph.close(&graph.replay(choices));
    Access {
        enabled,
        unavailable: graph.unavailable,
        universe,
    }
}

impl Access<'_> {
    pub(crate) fn modules(&self) -> Vec<ModuleRow> {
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

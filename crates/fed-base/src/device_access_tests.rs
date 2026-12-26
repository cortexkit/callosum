use super::*;
use serde_json::{json, Value};

fn id(name: &str) -> Operation {
    let (module, name) = name.split_once('/').unwrap_or(("m", name));
    Operation {
        module: module.into(),
        surface: Surface::Management,
        name: name.into(),
    }
}

fn requirement(name: &str) -> Requirement {
    let Operation {
        module,
        surface,
        name,
    } = id(name);
    Requirement {
        module,
        surface: Some(surface),
        name,
    }
}

fn member(kind: Kind, group: Option<&str>, requires: &[&str]) -> Member {
    Member {
        source: Source::Profile,
        unavailable: None,
        facts: Facts {
            kind: Some(kind),
            group: group.map(str::to_owned),
            requires: requires.iter().map(|name| requirement(name)).collect(),
            ..Facts::default()
        },
    }
}

fn change(name: &str, enabled: bool) -> Change {
    let Operation {
        module,
        surface,
        name,
    } = id(name);
    Change::Operation(OperationChange {
        module,
        surface,
        name,
        enabled,
    })
}

fn inputs() -> Universe {
    let mut universe = Universe::default();
    universe.members.extend([
        (id("a"), member(Kind::Read, Some("read"), &["b"])),
        (id("b"), member(Kind::Read, Some("read"), &["other/c"])),
        (id("other/c"), member(Kind::Change, None, &[])),
        (id("other/d"), member(Kind::Read, None, &[])),
    ]);
    Arc::make_mut(&mut universe.catalog).insert(
        "m".into(),
        ModuleFacts {
            display_name: "My module".into(),
            groups: BTreeMap::from([(
                "read".into(),
                GroupFacts {
                    title: "Read".into(),
                    description: None,
                },
            )]),
            ..ModuleFacts::default()
        },
    );
    universe
}

fn names(ids: &[&str]) -> BTreeSet<Operation> {
    ids.iter().map(|name| id(name)).collect()
}

#[test]
fn compact_choice_history_replays_identically_after_catalog_changes() {
    let rule = |change| Choice {
        change,
        also_on: BTreeSet::new(),
        also_off: BTreeSet::new(),
        refused: BTreeSet::new(),
    };
    let mut group = rule(Change::Group(GroupChange {
        module: "m".into(),
        group: "read".into(),
        enabled: true,
    }));
    group.refused.insert(id("b"));
    let mut enable = rule(change("a", true));
    enable.also_on = names(&["other/c", "b"]);
    let mut disable = rule(change("b", false));
    disable.also_off.insert(id("a"));
    let history = vec![
        rule(change("other/d", false)),
        rule(change("other/d", true)),
        rule(Change::Module(ModuleChange {
            module: "other".into(),
            enabled: false,
        })),
        group,
        enable,
        disable,
        rule(change("b", false)),
    ];
    let compact = merge_choices(&[], history.clone());
    assert_eq!(compact.len(), history.len() - 2);

    let before = inputs();
    let mut after = inputs();
    after.members.get_mut(&id("a")).unwrap().facts.requires = vec![requirement("other/d")];
    after.members.get_mut(&id("b")).unwrap().facts.group = None;
    after
        .members
        .insert(id("fresh"), member(Kind::Read, Some("read"), &["other/d"]));
    for universe in [&before, &after] {
        assert_eq!(
            evaluate(universe, &history).enabled,
            evaluate(universe, &compact).enabled
        );
    }
}

#[test]
fn default_and_transitive_on_and_off() {
    let universe = inputs();
    assert_eq!(
        evaluate(&universe, &[]).enabled,
        names(&["a", "b", "other/c", "other/d"])
    );
    let disable = preview(&universe, &[], &[change("other/c", false)]);
    assert_eq!(disable.also_off, names(&["a", "b"]));
    assert_eq!(
        evaluate(&universe, &disable.choices).enabled,
        names(&["other/d"])
    );
    let enable = preview(&universe, &disable.choices, &[change("a", true)]);
    assert_eq!(enable.also_on, names(&["b", "other/c"]));
    let choices = [disable.choices, enable.choices].concat();
    assert_eq!(
        evaluate(&universe, &choices).enabled,
        names(&["a", "b", "other/c", "other/d"])
    );
}

#[test]
fn cycle_moves_together_in_both_directions() {
    let mut universe = inputs();
    universe
        .members
        .get_mut(&id("other/c"))
        .unwrap()
        .facts
        .requires
        .push(requirement("a"));
    let off = preview(&universe, &[], &[change("b", false)]);
    assert_eq!(off.also_off, names(&["a", "other/c"]));
    let mut choices = off.choices;
    assert_eq!(evaluate(&universe, &choices).enabled, names(&["other/d"]));
    let on = preview(&universe, &choices, &[change("other/c", true)]);
    assert_eq!(on.also_on, names(&["a", "b"]));
    choices.extend(on.choices);
    assert_eq!(
        evaluate(&universe, &choices).enabled,
        names(&["a", "b", "other/c", "other/d"])
    );
}

#[test]
fn new_requirement_that_is_off_cannot_be_enabled_by_replay() {
    let mut universe = inputs();
    let preview = preview(
        &universe,
        &[],
        &[
            change("other/c", false),
            change("other/d", false),
            change("a", true),
        ],
    );
    assert_eq!(preview.also_on, names(&["b", "other/c"]));
    assert_eq!(
        evaluate(&universe, &preview.choices).enabled,
        names(&["a", "b", "other/c"])
    );
    universe
        .members
        .get_mut(&id("a"))
        .unwrap()
        .facts
        .requires
        .push(requirement("other/d"));
    assert_eq!(
        evaluate(&universe, &preview.choices).enabled,
        names(&["b", "other/c"])
    );
}

#[test]
fn module_off_covers_new_members_and_switches_do_not_grant_outside_universe() {
    let mut universe = inputs();
    let module_off = Change::Module(ModuleChange {
        module: "m".into(),
        enabled: false,
    });
    let disable = preview(&universe, &[], &[module_off]);
    universe
        .members
        .insert(id("new"), member(Kind::Read, None, &[]));
    assert_eq!(
        evaluate(&universe, &disable.choices).enabled,
        names(&["other/c", "other/d"])
    );
    let unknown = preview(&universe, &disable.choices, &[change("outside", true)]);
    assert!(unknown.choices.is_empty());
    assert_eq!(unknown.refused[0].target, id("outside"));
    assert!(!evaluate(&universe, &unknown.choices)
        .enabled
        .contains(&id("outside")));
}

#[test]
fn upstream_skips_requirements_outside_the_universe() {
    let mut universe = inputs();
    universe.members.remove(&id("other/c"));
    let graph = Graph::new(&universe.members);
    assert_eq!(graph.upstream(id("a")), names(&["a", "b"]));
    assert!(graph.upstream(id("other/c")).is_empty());
}

#[test]
fn unavailable_reasons_propagate_and_refuse_enables() {
    let mut universe = inputs();
    universe
        .members
        .get_mut(&id("other/c"))
        .unwrap()
        .unavailable = Some(Reason::ModuleNotRunning);
    universe
        .members
        .get_mut(&id("other/d"))
        .unwrap()
        .unavailable = Some(Reason::ReleaseBuildRequired);
    let access = evaluate(&universe, &[]);
    assert!(access.enabled.is_empty());
    let modules = access.modules();
    assert_eq!(
        modules[0].groups[0].operations[0].reason,
        Some(Reason::RequiresUnavailable)
    );
    assert_eq!(
        modules[1].operations[0].reason,
        Some(Reason::ModuleNotRunning)
    );
    assert_eq!(
        modules[1].operations[1].reason,
        Some(Reason::ReleaseBuildRequired)
    );
    universe.members.remove(&id("other/c"));
    let attempt = preview(&universe, &[], &[change("a", true)]);
    assert_eq!(
        attempt.refused,
        [Refusal {
            target: id("a"),
            reason: Reason::RequiresUnavailable
        }]
    );
    assert!(attempt.choices.is_empty());
}

#[test]
fn group_and_view_only_states_ignore_unavailable_members() {
    let mut universe = inputs();
    universe
        .members
        .insert(id("other/e"), member(Kind::Change, None, &[]));
    universe
        .members
        .get_mut(&id("other/e"))
        .unwrap()
        .unavailable = Some(Reason::ReleaseBuildRequired);
    let change: Vec<Change> = serde_json::from_value(json!([
        {"module":"m", "group":"read", "enabled":false},
        {"module":"other", "view_only":true, "enabled":true},
    ]))
    .unwrap();
    let disable = preview(&universe, &[], &change);
    let off = evaluate(&universe, &disable.choices);
    assert_eq!(off.enabled, names(&["other/d"]));
    let modules = off.modules();
    assert_eq!(modules[0].groups[0].state, Aggregate::Off);
    assert_eq!(modules[1].state, Aggregate::Mixed);
    assert!(modules[1].view_only);

    let disable_view_only = Change::ViewOnly(ViewOnlyChange {
        module: "other".into(),
        view_only: true,
        enabled: false,
    });
    let enable = preview(&universe, &disable.choices, &[disable_view_only]);
    assert_eq!(enable.refused[0].target, id("other/e"));
    let choices = [disable.choices, enable.choices].concat();
    let on = evaluate(&universe, &choices);
    assert_eq!(on.enabled, names(&["other/c", "other/d"]));
    let modules = on.modules();
    assert_eq!(modules[1].state, Aggregate::On);
    assert!(!modules[1].view_only);
    assert_eq!(
        serde_json::to_value(&modules[1].operations[2]).unwrap()["state"],
        Value::from("unavailable")
    );
}

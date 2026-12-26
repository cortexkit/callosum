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
        members: BTreeSet::new(),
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

/// A module "m" whose operations are in these groups, without requirements.
fn grouped(operations: &[(&str, Option<&str>)]) -> Universe {
    let mut universe = Universe::default();
    let mut facts = ModuleFacts::default();
    for (name, group) in operations {
        let member = member(Kind::Change, *group, &[]);
        facts
            .operations
            .insert((Surface::Management, (*name).into()), member.facts.clone());
        universe.members.insert(id(name), member);
    }
    Arc::make_mut(&mut universe.catalog).insert("m".into(), facts);
    universe
}

fn group(name: &str, enabled: bool) -> Change {
    Change::Group(GroupChange {
        module: "m".into(),
        group: name.into(),
        enabled,
    })
}

fn module(enabled: bool) -> Change {
    Change::Module(ModuleChange {
        module: "m".into(),
        enabled,
    })
}

/// Save one change after the other, each written and read again as in the store.
fn saved(universe: &Universe, history: &[Choice], changes: &[Change]) -> Vec<Choice> {
    let mut history = history.to_vec();
    for change in changes {
        let choices = preview(universe, &history, std::slice::from_ref(change)).choices;
        history = merge_choices(&history, choices);
        history = serde_json::from_str(&serde_json::to_string(&history).unwrap()).unwrap();
    }
    history
}

/// Each history against each change of the module's groups. The operations a and b are
/// in the group "read", o is in "other" and z in none.
#[test]
fn a_change_of_groups_never_switches_on_what_a_person_switched_off() {
    let base: &[(&str, Option<&str>)] = &[
        ("a", Some("read")),
        ("b", Some("read")),
        ("o", Some("other")),
        ("z", None),
    ];
    let with = |changed: &[(&'static str, Option<&'static str>)]| {
        let mut operations: BTreeMap<_, _> = base.iter().copied().collect();
        operations.extend(changed.iter().copied());
        grouped(&operations.into_iter().collect::<Vec<_>>())
    };
    let moves = [
        ("no change", with(&[])),
        ("b leaves its group", with(&[("b", None)])),
        ("b moves to other", with(&[("b", Some("other"))])),
        ("b moves to a third group", with(&[("b", Some("third"))])),
        (
            "read has another id",
            with(&[("a", Some("looking")), ("b", Some("looking"))]),
        ),
        ("n is new in read", with(&[("n", Some("read"))])),
        ("n is new in other", with(&[("n", Some("other"))])),
    ];
    let moved_and_new = |on: [&[&str]; 3]| {
        let [moved, new_in_read, new_in_other] = on.map(names);
        [
            moved.clone(),
            moved.clone(),
            moved.clone(),
            moved.clone(),
            moved,
            new_in_read,
            new_in_other,
        ]
    };
    let mut module_off = moved_and_new([&["o"], &["o"], &["n", "o"]]);
    // A module that is switched off doesn't name its operations, so this one can't be
    // told from a new one, and it follows the group that is on.
    module_off[2] = names(&["b", "o"]);
    let cases = [
        (
            "read off",
            vec![group("read", false)],
            moved_and_new([&["o", "z"], &["o", "z"], &["n", "o", "z"]]),
        ),
        (
            "both off",
            vec![group("read", false), group("other", false)],
            moved_and_new([&["z"], &["z"], &["z"]]),
        ),
        (
            "read off, other on",
            vec![group("read", false), group("other", true)],
            moved_and_new([&["o", "z"], &["o", "z"], &["n", "o", "z"]]),
        ),
        (
            "read off and on again",
            vec![group("read", false), group("read", true)],
            moved_and_new([
                &["a", "b", "o", "z"],
                &["a", "b", "n", "o", "z"],
                &["a", "b", "n", "o", "z"],
            ]),
        ),
        (
            "read off and on again, with something between",
            vec![
                group("read", false),
                change("z", false),
                group("read", true),
            ],
            moved_and_new([
                &["a", "b", "o"],
                &["a", "b", "n", "o"],
                &["a", "b", "n", "o"],
            ]),
        ),
        (
            "b off by itself, other on",
            vec![change("b", false), group("other", true)],
            moved_and_new([
                &["a", "o", "z"],
                &["a", "n", "o", "z"],
                &["a", "n", "o", "z"],
            ]),
        ),
        (
            "read off, b on by itself",
            vec![group("read", false), change("b", true)],
            moved_and_new([&["b", "o", "z"], &["b", "o", "z"], &["b", "n", "o", "z"]]),
        ),
        (
            "read off, module on",
            vec![group("read", false), module(true)],
            moved_and_new([
                &["a", "b", "o", "z"],
                &["a", "b", "n", "o", "z"],
                &["a", "b", "n", "o", "z"],
            ]),
        ),
        (
            "module off, other on",
            vec![module(false), group("other", true)],
            module_off,
        ),
    ];
    let universe = with(&[]);
    for (history, changes, expected) in cases {
        let choices = saved(&universe, &[], &changes);
        for ((moved, universe), expected) in moves.iter().zip(expected) {
            let enabled = evaluate(universe, &choices).enabled;
            assert_eq!(enabled, expected, "{history}: {moved}");
            // Writing the list of today down changes nothing today.
            let mut recorded = choices.clone();
            record_group_members(&universe.catalog, &mut recorded);
            let enabled = evaluate(universe, &recorded).enabled;
            assert_eq!(enabled, expected, "{history}: {moved}, recorded");
            assert!(!record_group_members(&universe.catalog, &mut recorded));
        }
    }
}

#[test]
fn a_group_that_is_off_keeps_what_joins_it_and_older_choices_get_todays_operations() {
    let first = grouped(&[("a", Some("read")), ("b", Some("read"))]);
    let joined = grouped(&[
        ("a", Some("read")),
        ("b", Some("read")),
        ("n", Some("read")),
    ]);
    let moved = grouped(&[("a", None), ("b", Some("read")), ("n", Some("other"))]);
    let older = |json: Value| -> Vec<Choice> { serde_json::from_value(json).unwrap() };
    let read = |enabled: bool| json!({"change":{"module":"m","group":"read","enabled":enabled}});

    let mut choices = saved(&first, &[], &[group("read", false)]);
    assert_eq!(evaluate(&moved, &choices).enabled, names(&["n"]));
    assert!(record_group_members(&joined.catalog, &mut choices));
    assert!(evaluate(&moved, &choices).enabled.is_empty());

    let mut choices = older(json!([read(false)]));
    assert_eq!(evaluate(&moved, &choices).enabled, names(&["a", "n"]));
    // Its module isn't there yet, or has no such group: that leaves no empty list behind.
    for catalog in [
        Catalog::new(),
        Arc::unwrap_or_clone(grouped(&[("a", None)]).catalog),
    ] {
        assert!(!record_group_members(&catalog, &mut choices));
        assert_eq!(
            serde_json::to_value(&choices).unwrap(),
            json!([read(false)])
        );
    }
    assert!(record_group_members(&joined.catalog, &mut choices));
    assert!(evaluate(&moved, &choices).enabled.is_empty());

    // What an older choice switched on again isn't noted as off, and the group that is
    // on goes on as before.
    let z_off = json!({"change":{"module":"m","surface":"management","name":"z","enabled":false}});
    let mut choices = older(json!([read(false), z_off, read(true)]));
    assert!(record_group_members(&joined.catalog, &mut choices));
    assert_eq!(evaluate(&moved, &choices).enabled, names(&["a", "b", "n"]));
}

/// A group that is on takes nothing over that was off, also if both choices are older
/// than the lists.
#[test]
fn an_older_group_that_is_on_does_not_switch_on_what_moves_into_it_later() {
    let first = grouped(&[
        ("a", Some("read")),
        ("b", Some("read")),
        ("o", Some("other")),
    ]);
    let moved = grouped(&[
        ("a", Some("read")),
        ("b", Some("other")),
        ("n", Some("other")),
        ("o", Some("other")),
    ]);
    let group =
        |id: &str, enabled: bool| json!({"change":{"module":"m","group":id,"enabled":enabled}});
    let b_off = json!({"change":{"module":"m","surface":"management","name":"b","enabled":false}});
    for (history, today, later) in [
        (
            json!([group("read", false), group("other", true)]),
            names(&["o"]),
            names(&["n", "o"]),
        ),
        (
            json!([b_off, group("other", true)]),
            names(&["a", "o"]),
            names(&["a", "n", "o"]),
        ),
    ] {
        let mut choices: Vec<Choice> = serde_json::from_value(history.clone()).unwrap();
        assert_eq!(evaluate(&first, &choices).enabled, today, "{history}");
        assert!(record_group_members(&first.catalog, &mut choices));
        assert_eq!(evaluate(&first, &choices).enabled, today, "{history}");
        assert!(!record_group_members(&first.catalog, &mut choices));
        assert_eq!(evaluate(&moved, &choices).enabled, later, "{history}");
        // It's written down once. What joins the group later isn't its own.
        record_group_members(&moved.catalog, &mut choices);
        assert_eq!(choices[1].members, names(&["o"]), "{history}");
    }
}

#[test]
fn merging_loses_no_operation_that_a_group_switched() {
    let first = grouped(&[
        ("a", Some("read")),
        ("b", Some("read")),
        ("o", Some("other")),
    ]);
    let moved = grouped(&[
        ("a", Some("read")),
        ("b", Some("other")),
        ("o", Some("other")),
    ]);
    let off = saved(&first, &[], &[group("read", false)]);
    assert_eq!(saved(&first, &off, &[group("read", false)]), off);
    let on = saved(&first, &off, &[group("read", true)]);
    assert_eq!(on.len(), 1, "it takes the place of the one before");
    assert_eq!(saved(&first, &on, &[group("read", false)]), off);

    // Now b is elsewhere. It stays off when the rest of its old group comes back.
    let on = saved(&moved, &off, &[group("read", true)]);
    assert_eq!(on.len(), 2);
    for universe in [&first, &moved] {
        assert_eq!(evaluate(universe, &on).enabled, names(&["a", "o"]));
    }
    assert_eq!(saved(&moved, &on, &[group("read", false)]), off);
    let both = saved(&moved, &on, &[group("other", true)]);
    for universe in [&first, &moved] {
        assert_eq!(evaluate(universe, &both).enabled, names(&["a", "b", "o"]));
    }

    // A group that is off and has grown keeps both what it had and what it has.
    let grown = saved(
        &grouped(&[("a", Some("read")), ("n", Some("read"))]),
        &off,
        &[group("read", false)],
    );
    assert_eq!(grown.len(), 1);
    assert_eq!(grown[0].members, names(&["a", "b", "n"]));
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

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::{remote_pair_runtime as remote, runtime};

/// The phrases of the card of a returned computer, which has tests of its own.
const CARD: [&str; 13] = [
    "ask_until_then",
    "back_in_account",
    "could_not_reach",
    "go_on_asking",
    "removed_allowed_again",
    "stop_asking",
    "this_computer",
    "unreached_computers",
    "use_permissions_again",
    "use_permissions_here",
    "use_them_now",
    "wait_for_others",
    "what_can_happen",
];

#[test]
fn question_phrases_render_the_same_english() {
    let messages = english_messages();
    let codes: BTreeSet<_> = fed_core::phrases::PHRASES
        .iter()
        .filter(|definition| !CARD.contains(&definition.code))
        .map(|definition| {
            // The translation host supplies its own name for the answering computer.
            assert!(definition
                .values
                .iter()
                .all(|value| value.name != "computer"));
            definition.code
        })
        .collect();
    assert_eq!(messages.keys().copied().collect::<BTreeSet<_>>(), codes);

    let long = "Studio with the long name we gave it when setting up the office ".repeat(4);
    let mut counts = BTreeMap::<String, usize>::new();
    let mut shortened = BTreeSet::new();
    for question in question_samples(&long) {
        let Some(Text::Phrase(phrase)) = question.words() else {
            panic!("expected a phrase for {question:?}");
        };
        let asked = format!("{:?}", question.enrollment());
        assert!(asked.contains(&phrase.code), "{asked}");
        let mut used = BTreeSet::new();
        let rendered = render(&messages[phrase.code.as_str()], phrase, &mut used);
        assert_eq!(
            rendered,
            question.english(),
            "{}: {:?}",
            phrase.code,
            phrase.values
        );
        assert_eq!(
            used.len(),
            phrase.values.len(),
            "unused value in {}",
            phrase.code
        );
        *counts.entry(phrase.code.clone()).or_default() += 1;
        if question.english().contains('…') {
            shortened.insert(phrase.code.clone());
        }
        if phrase.code.starts_with("pair_computer_replacing") {
            assert!(question.english().chars().count() <= 200, "{rendered}");
            assert!(rendered.contains("(key ab12 cd34)") && rendered.contains("012 345"));
            let names: Vec<_> = rendered.split('"').skip(1).step_by(2).take(2).collect();
            assert_eq!(names.len(), 2, "{rendered}");
            for name in names {
                assert!(
                    name.trim_end_matches('…').chars().count() >= 8,
                    "{rendered}"
                );
            }
        }
        if matches!(
            phrase.code.as_str(),
            "choose_computer_hub" | "leave_account_keeps_keys"
        ) {
            assert!(rendered.chars().count() <= MAX_PROMPT_CHARS, "{rendered}");
        }
        if phrase.code == "add_computer_that_may_add" {
            assert!(rendered.contains("It may add others later."), "{rendered}");
            assert!(rendered.chars().count() <= 200, "{rendered}");
            // Older senders still use the published phrase with these same values.
            let old = "add_computer_to_account";
            let mut used = BTreeSet::new();
            let previous = render(&messages[old], phrase, &mut used);
            assert_eq!(used.len(), phrase.values.len());
            assert_eq!(
                previous,
                rendered.replace(" It may add others later.", "").replace(
                    "It's on another network and waits ten minutes.",
                    "It isn't on your network, so it has to wait ten minutes."
                )
            );
            *counts.entry(old.to_owned()).or_default() += 1;
            if previous.contains('…') {
                shortened.insert(old.to_owned());
            }
        }
    }
    let fixed = [
        "accept_new_account_key",
        "keep_work_in_new_account",
        "set_local_approval_key_on_computers",
        "show_add_computer_code",
        "start_as_new_computer",
        "start_own_main_computer",
        "use_shared_permissions_before_sync",
    ];
    for code in codes {
        let minimum = if fixed.contains(&code) { 1 } else { 2 };
        assert!(
            counts.get(code).copied().unwrap_or_default() >= minimum,
            "too few cases for {code}"
        );
    }
    for code in [
        "add_computer_that_may_add",
        "add_computer_to_account",
        "allow_device_actions",
        "allow_device_sign_ins_and_keys",
        "allow_named_computer_to_add_devices",
        "allow_sharing_switch",
        "cancel_join_and_go_on_alone",
        "confirm_pairing_with_other_computer",
        "give_device_more_operations",
        "give_future_devices_more_operations",
        "give_group_operation",
        "introduce_two_computers",
        "join_computer_to_account",
        "join_device_to_account",
        "keep_account_device",
        "keep_replaced_computer",
        "leave_account_keeps_keys",
        "pair_computer",
        "pair_computer_replacing",
        "pair_computer_replacing_and_add_devices_and_computers",
        "pair_computer_replacing_with_alfonso_and_add_computers",
        "pair_device_with_computers",
        "pair_approved_computer",
        "pair_introduced_computer_with_alfonso",
        "pair_qr_device",
        "record_phone_release_build",
        "remove_account_device",
        "restore_device_access",
        "set_device_class",
    ] {
        assert!(shortened.contains(code), "no shortened name for {code}");
    }

    let valid = remote::approval_key::remote_approval_question("Studio");
    let invalid = remote::approval_key::remote_approval_question("Stu\ndio");
    assert!(valid.words().is_some());
    assert!(invalid.words().is_none());
    assert_eq!(
        invalid.english(),
        "Let Alfonso on this computer answer approvals from \"Stu\ndio\"?"
    );
}

fn question_samples(name: &str) -> Vec<Question> {
    let key = "0123456789abcdef0123456789abcdef";
    let mut cases = vec![
        crate::pair_join::accept_new_key_question(),
        crate::new_computer_join::start_question(),
        crate::pair_join::join_leave::question(name, true, true),
        crate::pair_join::join_leave::question("Studio", false, false),
        crate::fleet_carrier::command_question(),
        crate::fleet_carrier::account_move_question(),
        start_anew_question(),
        crate::local_approval_key::approval_key_question(false, false),
        crate::local_approval_key::approval_key_question(true, false),
        crate::local_approval_key::approval_key_question(false, true),
        crate::hub::hub_question(None),
        crate::hub::hub_question(Some(name)),
        crate::hub::HubQuestion::Rejoin {
            paired_name: Some(name),
            name_withheld: false,
        }
        .summary()
        .unwrap(),
        crate::hub::HubQuestion::Rejoin {
            paired_name: Some("Studio"),
            name_withheld: true,
        }
        .summary()
        .unwrap(),
        crate::hub::HubQuestion::Leave {
            paired_name: Some(name),
            name_withheld: false,
        }
        .summary()
        .unwrap(),
        crate::hub::HubQuestion::Leave {
            paired_name: None,
            name_withheld: false,
        }
        .summary()
        .unwrap(),
        crate::hub::HubQuestion::StartOwnMainComputer
            .summary()
            .unwrap(),
        crate::hub::HubQuestion::CancelJoinAndGoOnAlone {
            paired_name: Some(name),
        }
        .summary()
        .unwrap(),
        crate::hub::HubQuestion::CancelJoinAndGoOnAlone { paired_name: None }
            .summary()
            .unwrap(),
        crate::replacement::question(None),
        crate::replacement::question(Some(name)),
        crate::sharing::sharing_question("Studio", "Share notes", key, 1),
        crate::sharing::sharing_question(
            name,
            name,
            key,
            cortexkit_causes::MAX_SAFE_INTEGER as usize,
        ),
        remote::approval_key::remote_approval_question("Studio"),
        remote::approval_key::remote_approval_question("Studio with the other name in the account"),
    ];
    cases.extend(crate::trust_management::question_samples(name));
    cases.extend(crate::computer_pairing::question_samples(name));
    cases.extend(crate::device_approvals::question_samples(name));
    cases.extend(crate::remote_pairing::question_samples(name));
    cases.extend(crate::pairing_qr::question_samples(name));
    cases.extend(remote::batch::question_samples(name));
    cases.extend(remote::confirmer::question_samples(name));
    cases.extend(remote::introduce::question_samples(name));
    cases.extend(runtime::device_access::question_samples(name));
    cases.extend(runtime::computer_add::question_samples(name));
    cases
}

#[test]
fn verification_questions_leave_room_for_twelve_character_names() {
    for question in question_samples(&"ä".repeat(12)) {
        let text = question.english();
        assert!(text.chars().count() <= MAX_PROMPT_CHARS, "{text}");
        assert!(!text.contains('…'), "{text}");
    }
}

fn english_messages() -> BTreeMap<&'static str, String> {
    let mut messages = BTreeMap::new();
    let mut current = "";
    for line in include_str!("questions-en.ftl").lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with(' ') {
            let pattern: &mut String = messages
                .get_mut(current)
                .expect("message before continuation");
            pattern.push('\n');
            pattern.push_str(line);
        } else {
            let (code, pattern) = line.split_once(" = ").expect("Fluent message");
            assert!(
                messages.insert(code, pattern.to_owned()).is_none(),
                "duplicate {code}"
            );
            current = code;
        }
    }
    messages
}

/// A test-only reader for this file's subset of Fluent: text, string literals,
/// variables, and selects on choices or English one/other. Branch indentation
/// is syntax, not part of the rendered question.
fn render(mut pattern: &str, phrase: &Phrase, used: &mut BTreeSet<String>) -> String {
    let mut rendered = String::new();
    while let Some((literal, rest)) = pattern.split_once('{') {
        assert!(
            !literal.contains(['}', '\n']),
            "unsupported pattern: {literal:?}"
        );
        rendered.push_str(literal);
        let close = closing_brace(rest);
        let expression = rest[..close].trim();
        if let Some(var) = expression.strip_prefix('$') {
            let (name, select) = var
                .split_once("->")
                .map_or((var, None), |(name, variants)| (name, Some(variants)));
            let name = name.trim();
            used.insert(name.into());
            let value = phrase
                .values
                .get(name)
                .unwrap_or_else(|| panic!("{} has no ${name}", phrase.code));
            match (value, select) {
                (Value::String(value), None) => rendered.push_str(value),
                (Value::Integer(value), None) => rendered.push_str(&value.to_string()),
                (Value::Names { names, total }, None) => rendered.push_str(
                    &fed_core::phrases::english_names(names, usize::try_from(*total).unwrap()),
                ),
                (Value::String(key), Some(variants)) => {
                    rendered.push_str(&render(variant(variants, key), phrase, used))
                }
                (Value::Integer(count), Some(variants)) => {
                    let plural = if *count == 1 { "one" } else { "other" };
                    rendered.push_str(&render(variant(variants, plural), phrase, used));
                }
                _ => panic!("unsupported value for ${name}"),
            }
        } else {
            assert!(
                matches!(expression, "\"\"" | "\" \""),
                "unsupported placeable: {expression}"
            );
            rendered.push_str(&expression[1..expression.len() - 1]);
        }
        pattern = &rest[close + 1..];
    }
    assert!(
        !pattern.contains(['}', '\n']),
        "unsupported pattern: {pattern:?}"
    );
    rendered.push_str(pattern);
    rendered
}

fn closing_brace(text: &str) -> usize {
    let mut depth = 1;
    for (index, ch) in text.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return index;
        }
    }
    panic!("unclosed placeable: {text:?}");
}

fn variant<'a>(variants: &'a str, wanted: &str) -> &'a str {
    let mut headers = Vec::new();
    let mut depth = 0;
    let mut start = 0;
    for line in variants.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if depth == 0 && !trimmed.is_empty() {
            let (default, key_and_body) = trimmed
                .strip_prefix('*')
                .map_or((false, trimmed), |tail| (true, tail));
            let (key, body) = key_and_body
                .strip_prefix('[')
                .and_then(|tail| tail.split_once(']'))
                .expect("variant header");
            headers.push((start, start + line.len() - body.len(), key, default));
        }
        for ch in line.chars() {
            match ch {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
        }
        start += line.len();
    }
    assert_eq!(depth, 0);
    assert_eq!(headers.iter().filter(|header| header.3).count(), 1);
    let i = headers
        .iter()
        .position(|header| header.2 == wanted)
        .or_else(|| headers.iter().position(|header| header.3))
        .unwrap();
    let end = headers.get(i + 1).map_or(variants.len(), |header| header.0);
    variants[headers[i].1..end].trim()
}

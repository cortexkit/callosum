use super::*;

const MACHINE: &str = "fedcba9876543210fedcba9876543210";
const NONCE: &str = "0123456789abcdef0123456789abcdef";
/// 26 December 2026, 09:00 UTC.
const SINCE_MS: u64 = 1_798_275_600_000;

fn card(computer: &str, others: &[String], translated: bool) -> Value {
    let returned = Return {
        computer,
        since_ms: SINCE_MS,
        since: (26, 12),
        others,
        nonce: NONCE,
    };
    filing(&returned, MACHINE, translated).unwrap()
}

/// The English of a phrase on this card, made from its values alone.
fn english(text: &Value) -> String {
    let text = Text::from_json(text).unwrap();
    let Text::Phrase(phrase) = &text else {
        panic!("not a phrase: {text:?}");
    };
    let list = fed_core::causes::CAUSES.to_list_with_phrases(fed_core::phrases::PHRASES);
    assert_eq!(list.allows_text(&text), Ok(0));
    let target = || match &phrase.values["target"] {
        Word::Thing { id, name } if id == MACHINE => name.clone().unwrap(),
        other => panic!("{other:?}"),
    };
    match phrase.code.as_str() {
        "use_permissions_again" => "Use the permissions for all your computers again?".into(),
        "use_permissions_here" => format!(
            "Let Fonsos on {} use what you allowed for all your computers?",
            target()
        ),
        "this_computer" => "This computer".into(),
        "back_in_account" => {
            assert_eq!(phrase.values["since"], Word::time(SINCE_MS));
            format!("{}, back in your account since 26 Dec", target())
        }
        "could_not_reach" => "Couldn't reach".into(),
        "unreached_computers" => {
            let names = phrase.values["computers"].to_json();
            let shown = names["names"].as_array().unwrap();
            let joined = shown
                .iter()
                .map(|name| name.as_str().unwrap())
                .collect::<Vec<_>>()
                .join(", ");
            match names["total"].as_u64().unwrap() - shown.len() as u64 {
                0 => match joined.rsplit_once(", ") {
                    Some((first, last)) => format!("{first} and {last}"),
                    None => joined,
                },
                more => format!("{joined} and {more} more"),
            }
        }
        "what_can_happen" => "What can happen".into(),
        "removed_allowed_again" => format!(
            "What you took away on another computer meanwhile would be allowed on {} again until that computer is on",
            target()
        ),
        "use_them_now" => "Use them now".into(),
        "stop_asking" => format!(
            "Fonsos on {} no longer ask about what you allowed for all your computers",
            target()
        ),
        "wait_for_others" => "Wait for the others".into(),
        "ask_until_then" => format!("Fonsos on {} ask you each time until then", target()),
        "go_on_asking" => format!(
            "Fonsos on {} go on asking you each time until another of your computers is on.",
            target()
        ),
        code => panic!("no English for {code}"),
    }
}

/// Approvals refuses `words` that lack a text of the card or have one more.
fn assert_words_say_the_card(card: &Value) {
    let words = &card["words"];
    let options = |body: &Value| {
        body["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(|option| {
                let texts = json!({"label":option["label"], "detail":option["detail"]});
                (option["id"].as_str().unwrap().to_owned(), texts)
            })
            .collect::<serde_json::Map<_, _>>()
    };
    let label =
        |fact: &Value| json!({"label":english(&fact["label"]), "value":english(&fact["value"])});
    let said = json!({
        "title": english(&words["title"]),
        "prompt": english(&words["prompt"]),
        "no_answer": english(&words["no_answer"]),
        "facts": words["facts"].as_array().unwrap().iter().map(label).collect::<Vec<_>>(),
        "options": words["options"].as_object().unwrap().iter().map(|(id, option)| {
            (id.clone(), json!({"label":english(&option["label"]), "detail":english(&option["detail"])}))
        }).collect::<serde_json::Map<_, _>>(),
    });
    assert_eq!(
        said,
        json!({"title":card["title"], "prompt":card["prompt"], "no_answer":card["no_answer"],
            "facts":card["facts"], "options":options(card)})
    );
    assert_eq!(words["target"], json!({"label":"as_written"}));
    assert_eq!(words.as_object().unwrap().len(), 6);
}

#[test]
fn a_card_keeps_only_its_english_if_a_name_does_not_fit_a_phrase() {
    let card = card("", &[], true);
    assert!(card.get("words").is_none());
}

fn classify(card: &Value) -> &str {
    match decision(card, MACHINE, NONCE) {
        Some(ReturnDecision::Use { .. }) => "use",
        Some(ReturnDecision::Decline) => "declined",
        Some(ReturnDecision::UseFromCommand) => panic!("a card isn't a command"),
        None => "unchanged",
    }
}

#[test]
fn returned_computer_card_ten_minutes_and_two_continuous_minutes() {
    let start = Instant::now();
    let mut wait = ContinuousWait::default();
    let since = 900_000;
    for (elapsed, age_ms, expected) in [
        (0, 480_000, false),
        (119, 599_000, false),
        (119, 600_000, false),
        (120, 600_000, true),
    ] {
        assert_eq!(
            may_file(
                wait.update(Some(NONCE), start + Duration::from_secs(elapsed)),
                since,
                since + age_ms
            ),
            expected
        );
    }
    assert!(!may_file(STARTUP_WAIT, since, since + 599_999));
    wait.update(None, start + STARTUP_WAIT);
    assert!(!may_file(
        wait.update(Some(NONCE), start + STARTUP_WAIT),
        since,
        since + 600_000
    ));
    assert!(!may_file(
        wait.update(Some("another return"), start + STARTUP_WAIT * 2),
        since,
        since + 720_000
    ));
}

#[test]
fn returned_computer_card_replays_the_approvals_recording() {
    let fixture = |name| {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/consent-requester-callosum-v1");
        serde_json::from_slice::<Value>(&std::fs::read(directory.join(name)).unwrap()).unwrap()
    };
    // Recorded with earlier texts. Approvals answers by the rest of the card.
    let without_texts = |mut card: Value| {
        for text in ["prompt", "facts"] {
            assert!(card.as_object_mut().unwrap().remove(text).is_some());
        }
        for option in card["options"].as_array_mut().unwrap() {
            assert!(option.as_object_mut().unwrap().remove("detail").is_some());
        }
        card
    };
    assert_eq!(
        without_texts(card("Studio", &["Laptop".into(), "Server".into()], false)),
        without_texts(fixture("filing.json"))
    );
    for (name, expected) in [
        ("yes.json", "use"),
        ("no.json", "declined"),
        ("withdrawn.json", "unchanged"),
    ] {
        let scenario = fixture(name);
        let steps = scenario["steps"].as_array().unwrap();
        let reads: Vec<_> = steps
            .iter()
            .filter(|step| step["route"] == "module" && step["request"]["method"] == "consent.get")
            .collect();
        let last = reads.last().unwrap();
        if name == "no.json" {
            assert_eq!(
                last["request"]["params"]["elicitation_id"],
                last["reply"]["result"]["elicitation_id"]
            );
            assert_eq!(last["reply"]["result"]["dedup_key"], NONCE);
        } else {
            assert_eq!(last["request"]["params"]["dedup_key"], NONCE);
        }
        let reply = if name == "withdrawn.json" {
            let withdraw = steps
                .iter()
                .find(|step| step["request"]["method"] == "consent.withdraw")
                .unwrap();
            assert_eq!(
                withdraw["request"]["params"]["elicitation_id"],
                last["reply"]["result"]["elicitation_id"]
            );
            &withdraw["reply"]["result"]
        } else {
            &last["reply"]["result"]
        };
        assert_eq!(classify(reply), expected, "{name}");
        if name == "yes.json" {
            let unchecked = steps
                .iter()
                .find(|step| step["reply"]["result"]["code"] == "elicitation_presence_required")
                .unwrap();
            let refused = &unchecked["reply"]["result"];
            assert_eq!(refused["elicitation"]["state"], "pending");
            assert_eq!(classify(refused), "unchanged");
        } else if name == "withdrawn.json" {
            assert_eq!(reply["state"], "withdrawn");
            assert!(settled(reply));
        }
    }
    let refused = fixture("refused.json");
    for (step, code) in refused["steps"].as_array().unwrap().iter().zip([
        "elicitation_invalid_request",
        "elicitation_requester_refused",
    ]) {
        assert_eq!(step["reply"]["code"], code);
        assert_eq!(classify(&step["reply"]), "unchanged");
    }
}

fn vector_file(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/returned-computer-card-v2")
        .join(name)
}

#[test]
fn returned_computer_card_samples() {
    use sha2::{Digest, Sha256};

    let mut cases = Vec::new();
    let others = ["Laptop", "Server", "Studio Two", "Desk", "Kitchen"].map(str::to_owned);
    for (count, label) in [
        (0, None),
        (1, Some("Laptop")),
        (3, Some("Laptop, Server and Studio Two")),
        (5, Some("Laptop, Server, Studio Two and 2 more")),
    ] {
        let body = card("Studio", &others[..count], true);
        assert_words_say_the_card(&body);
        assert_eq!(
            body["facts"][0]["value"],
            "Studio, back in your account since 26 Dec"
        );
        assert_eq!(
            body["facts"][1]["label"],
            if label.is_some() {
                "Couldn't reach"
            } else {
                "What can happen"
            }
        );
        if let Some(label) = label {
            assert_eq!(body["facts"][1]["value"], label);
        }
        assert!(body.get("expires_in_ms").is_none());
        assert_eq!(body["require_presence"], true);
        assert_eq!(body["default"], "wait");
        assert_eq!(body["dedup_key"], NONCE);
        cases.push(json!({"case":format!("computers-{count}"), "request":body}));
    }
    // An Approvals without `card-words/v1`.
    let plain = card("Studio", &others[..1], false);
    assert!(plain.get("words").is_none());
    cases.push(json!({"case":"no-words", "request":plain}));
    let cleaned = card("Stu\ndio\u{202e}", &["Lap\ttop\0".into()], true);
    assert_words_say_the_card(&cleaned);
    assert_eq!(cleaned["target"]["label"], "Studio");
    assert_eq!(cleaned["facts"][1]["value"], "Laptop");
    cases.push(json!({"case":"cleaned-names", "request":cleaned}));

    let yes = json!({"state":"answered", "answered_choice_id":"use", "presence":"verified",
        "binding":{"computer":MACHINE,"request":NONCE}, "answered_device":"42".repeat(16)});
    let mut add = |name, card: Value, expected| {
        let decision = classify(&card);
        assert_eq!(decision, expected, "{name}");
        cases.push(json!({"case":name, "answer":card, "decision":decision}));
    };
    assert!(
        matches!(decision(&yes, MACHINE, NONCE), Some(ReturnDecision::Use { device: Some(device) }) if device == "42".repeat(16))
    );
    add("checked-yes", yes.clone(), "use");
    let mut no = yes.clone();
    no.as_object_mut().unwrap().remove("presence");
    add("no-presence", no.clone(), "unchanged");
    no["answered_choice_id"] = json!("wait");
    add("declined", no, "declined");
    for state in ["pending", "expired", "withdrawn", "refused", "unrecognized"] {
        let mut card = yes.clone();
        card["state"] = json!(state);
        add(state, card, "unchanged");
    }
    let mut wrong = yes.clone();
    wrong["binding"]["request"] = json!("00".repeat(16));
    add("wrong-return", wrong, "unchanged");
    let mut wrong = yes;
    wrong["binding"]["computer"] = json!("00".repeat(16));
    add("wrong-computer", wrong, "unchanged");
    add(
        "not-found",
        json!({"code":"elicitation_not_found"}),
        "unchanged",
    );

    let bytes = serde_json::to_string_pretty(&cases).unwrap() + "\n";
    let sums = format!("{:x}  cases.json\n", Sha256::digest(bytes.as_bytes()));
    if let Some(directory) = std::env::var_os("CK_CALLOSUM_WRITE_RETURNED_CARD_VECTORS") {
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("cases.json"), bytes).unwrap();
        std::fs::write(directory.join("SHA256SUMS"), sums).unwrap();
    } else {
        assert_eq!(
            std::fs::read_to_string(vector_file("cases.json")).unwrap(),
            bytes
        );
        assert_eq!(
            std::fs::read_to_string(vector_file("SHA256SUMS")).unwrap(),
            sums
        );
    }
}

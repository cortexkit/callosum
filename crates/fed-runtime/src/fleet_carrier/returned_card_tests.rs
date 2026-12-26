use super::*;

const MACHINE: &str = "fedcba9876543210fedcba9876543210";
const NONCE: &str = "0123456789abcdef0123456789abcdef";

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
            .join("../../test-vectors/consent-requester-callosum-v1-pretag");
        serde_json::from_slice::<Value>(&std::fs::read(directory.join(name)).unwrap()).unwrap()
    };
    assert_eq!(
        filing(
            "Studio",
            (26, 12),
            &["Laptop".into(), "Server".into()],
            MACHINE,
            NONCE
        )
        .unwrap(),
        fixture("filing.json")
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
        .join("../../test-vectors/returned-computer-card-v1")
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
        (3, Some("Laptop, Server, Studio Two")),
        (5, Some("Laptop, Server, Studio Two and 2 more")),
    ] {
        let body = filing("Studio", (26, 12), &others[..count], MACHINE, NONCE).unwrap();
        assert_eq!(
            body["facts"][0]["value"],
            "Studio, back in your account since 26 December"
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
    let cleaned = filing(
        "Stu\ndio\u{202e}",
        (26, 12),
        &["Lap\ttop\0".into()],
        MACHINE,
        NONCE,
    )
    .unwrap();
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

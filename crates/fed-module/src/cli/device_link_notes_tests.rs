use super::tests::{apply_list, run_list_with_inventory};
use super::*;
use fed_runtime::fixture::Fixture;

const HEADING: &str = "Not connected with each other yet:";

#[tokio::test]
async fn list_explains_each_missing_link_and_keeps_the_inventory_json() {
    let f = Fixture::new();
    let own = f.local.public().fingerprint();
    let bramble = DeviceKeypair::generate().unwrap().public();
    let rowan = DeviceKeypair::generate().unwrap().public();
    apply_list(
        &f,
        &[
            (f.local.public(), "Cypress's house", "linux", None),
            (bramble, "Bramble\u{200b} mill", "macos", None),
            (rowan, "Rowan mill", "linux", None),
        ],
    );
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/introduce-v1.1/operations.json"
    ))
    .unwrap();
    let manual = "pair them by hand. On each, run ck callosum pair --computer with the other computer's name or fingerprint.";
    for (case, expected) in [
        ("waiting_for_connection", "\"Bramble mill\" is off or can't be reached. It goes on by itself once it's back."),
        ("waiting_for_person", "\"Rowan mill\" has to allow it. Answer its question there, or run this on it: ck callosum remote-pair allow 'Cypress'\\''s house' --add-classes computer"),
        ("waiting_for_update", "update Connected Devices on \"Rowan mill\"."),
        ("waiting_for_account", "it goes on by itself within a few minutes."),
        ("refused_declined", manual),
        ("not_paired", manual),
    ] {
        // These daemon replies are published from the real inventory read with
        // saved introductions and live sessions. Give them this test store's keys.
        let name = format!("missing_link_{case}");
        let mut inventory = vectors["cases"].as_array().unwrap().iter()
            .find(|vector| vector["name"] == name).unwrap()["reply"].clone();
        inventory["self"]["fingerprint"] = json!(own);
        let mut replacements = Vec::new();
        for device in inventory["devices"].as_array_mut().unwrap() {
            let key = match device["name"].as_str().unwrap() {
                "laptop" => bramble,
                "server" => rowan,
                other => panic!("unexpected device {other}"),
            };
            replacements.push((device["fingerprint"].as_str().unwrap().to_owned(), key));
            device["fingerprint"] = json!(key.fingerprint());
        }
        let link = &mut inventory["missing_links"][0];
        for field in ["left", "right", "on"] {
            if let Some((_, key)) = replacements.iter().find(|(old, _)| link[field] == *old) {
                link[field] = json!(key.fingerprint());
            }
        }
        let text = run_list_with_inventory(&f.path, json!([]), Some(inventory.clone()), false).await;
        assert!(text.contains(&format!(
            "{HEADING}\n  \"Bramble mill\" and \"Rowan mill\": {expected}\n"
        )), "{case}: {text}");
        assert!(text.find("Devices in your account").unwrap() < text.find(HEADING).unwrap());
        assert!(!text.contains('\u{200b}'), "{text:?}");
        let out = run_list_with_inventory(&f.path, json!([]), Some(inventory.clone()), true).await;
        let out: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(out["missing_links"], inventory["missing_links"], "{case}");
        assert_eq!(out["devices"].as_array().unwrap().len(), 3);

        if case == "waiting_for_person" {
            let mut other_store = inventory;
            other_store["self"]["fingerprint"] = json!(rowan.fingerprint());
            let text = run_list_with_inventory(&f.path, json!([]), Some(other_store), false).await;
            assert!(!text.contains(HEADING), "a different store's links: {text}");
        }
    }
}

#[tokio::test]
async fn list_names_the_introductions_waiting_for_a_person_here() {
    use crate::store::introduce_test_support::{code_outcome_in, code_window_in, machine};
    use crate::store::{CpairGrantOutcome, PairingAllows, QuestionAnswer, ReceivedId};
    use fed_core::introduce::{State, Waiting};

    let f = Fixture::new();
    let own = f.local.public();
    let [cypress, bramble, other_bramble, not_listed] =
        [(); 4].map(|()| DeviceKeypair::generate().unwrap().public());
    apply_list(
        &f,
        &[
            (own, "Rowan mill", "linux", None),
            (cypress, "Cypress's house", "linux", None),
            (bramble, "Bramble mill", "linux", None),
            (other_bramble, "Bramble mill", "linux", None),
        ],
    );
    rusqlite::Connection::open(&f.path).unwrap().execute(
        "UPDATE rdv_registry_platform SET capabilities = '[\"fed-serve\"]', enrollment_id = 'enrolled'",
        [],
    ).unwrap();
    let window = code_window_in(&f.store, own, cypress);
    assert_eq!(
        code_outcome_in(
            &f.store,
            own,
            &window,
            &machine(10),
            PairingAllows::default()
        ),
        CpairGrantOutcome::Granted
    );
    let generation = f
        .store
        .remote_pair_computer_generation(cypress)
        .unwrap()
        .unwrap();
    let now = fed_core::time::now_ms();
    for (number, key, waiting) in [
        (1, bramble, Waiting::Person),
        (2, other_bramble, Waiting::Person),
        (3, not_listed, Waiting::Account),
    ] {
        let at = ReceivedId {
            introducer: cypress,
            generation,
            id: [number; 16],
        };
        assert_eq!(
            f.store
                .introduction_open(own, at, key, &machine(number), false, now)
                .unwrap(),
            State::Waiting(waiting)
        );
        if number == 2 {
            assert_eq!(
                f.store
                    .introduction_answered(at, QuestionAnswer::Unasked, now)
                    .unwrap(),
                State::Waiting(Waiting::Surface)
            );
        }
    }
    let fingerprint = cypress.fingerprint();
    let mut inventory = json!({
        "self":{"fingerprint":own.fingerprint()},
        "devices":[{"fingerprint":fingerprint,"name":"Cypress's house","device_class":"computer","trust":"verified"}],
    });
    let text = run_list_with_inventory(&f.path, json!([]), Some(inventory.clone()), false).await;
    assert!(!text.contains(HEADING), "{text}");
    assert_eq!(text.matches("wants to connect").count(), 2, "{text}");
    for key in [bramble, other_bramble] {
        let short = &key.fingerprint()[..8];
        assert!(text.contains(&format!(
            "\"Cypress's house\" wants to connect \"Bramble mill\" ({short}) with this computer. To allow it, run ck callosum remote-pair allow 'Cypress'\\''s house' --add-classes computer. This also lets \"Cypress's house\" add other computers here later."
        )), "{text}");
    }

    inventory["devices"].as_array_mut().unwrap().push(json!({
        "fingerprint":bramble.fingerprint(),"name":"Cypress's house"
    }));
    for name in ["Cypress's house", "Cypress\u{200b}'s house"] {
        // A paired name that matches two devices, or changes when cleaned,
        // shouldn't be pasted into a command that needs the exact name.
        inventory["devices"][0]["name"] = json!(name);
        let text =
            run_list_with_inventory(&f.path, json!([]), Some(inventory.clone()), false).await;
        assert!(
            text.contains(&format!(
                "remote-pair allow '{fingerprint}' --add-classes computer"
            )),
            "{text}"
        );
    }
}

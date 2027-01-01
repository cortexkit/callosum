use super::*;
use crate::store::ReturnWait;
use serde_json::json;

#[test]
fn a_returned_computer_says_for_whom_it_waits_and_why() {
    let [laptop, studio] = [2, 3].map(|byte| {
        fed_core::identity::DeviceKeypair::from_secret_bytes(
            &[vec![1], vec![byte; 32], vec![byte; 32]].concat(),
        )
        .unwrap()
        .public()
    });
    let row = |key: PublicKey, tunnel: &str, other_hub: bool| {
        let mut row = json!({"fingerprint": key.fingerprint(), "tunnel": tunnel});
        if other_hub {
            row["hub_conflict"] = json!({"their_hub_fingerprint": key.fingerprint()});
        }
        row
    };
    let wait = |one_is_enough| ReturnWait {
        since_ms: 1_800_000_000_000,
        one_is_enough,
        computers: vec![(laptop, Some("Laptop".into())), (studio, None)],
    };
    let mut cases = Vec::new();
    for (name, one_is_enough, rows, because) in [
        ("both_off", true, vec![row(laptop, "none", false)], "off"),
        (
            "one_connected_with_another_main_computer",
            true,
            vec![row(laptop, "established", true)],
            "not_joined",
        ),
        (
            "one_connected_and_joined",
            true,
            vec![
                row(laptop, "established", false),
                row(studio, "none", false),
            ],
            "asking",
        ),
        (
            "both_needed_and_one_off",
            false,
            vec![row(laptop, "established", false)],
            "off",
        ),
        (
            "both_needed_and_one_not_joined",
            false,
            vec![
                row(laptop, "established", false),
                row(studio, "established", true),
            ],
            "not_joined",
        ),
    ] {
        let entry = catching_up(&wait(one_is_enough), &rows);
        assert_eq!(entry["because"], because, "{name}");
        cases.push(json!({"name": name, "self": {"catching_up": entry}}));
    }
    let list_not_known = ReturnWait {
        since_ms: 1_800_000_000_000,
        one_is_enough: false,
        computers: Vec::new(),
    };
    let entry = catching_up(&list_not_known, &[]);
    assert_eq!(entry["because"], "off");
    cases.push(json!({"name": "account_list_not_here_yet", "self": {"catching_up": entry}}));
    cases.push(json!({"name": "not_waiting", "self": {}}));

    let output = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version": 1, "cases": cases})).unwrap()
    );
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/catching-up-v1-pretag/cases.json"
    );
    if std::env::var_os("WRITE_CATCHING_UP_VECTORS").is_some() {
        std::fs::write(path, output).unwrap();
    } else {
        assert_eq!(output, std::fs::read_to_string(path).unwrap());
    }
}

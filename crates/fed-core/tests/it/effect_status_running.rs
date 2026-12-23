//! The member `running` in the answers to a question about a change's outcome
//! (fed-wire §8.8), and its vectors in `test-vectors/effect-status-running-v1`.

use std::path::Path;

use fed_core::{
    frame::{
        parse_header, EffectRef, EffectStatusKind, EffectStatusListItem, FedHeader, HeaderError,
    },
    session::{
        effect_status_list_result_frame, effect_status_result_header, effect_status_running_header,
    },
};
use serde_json::{json, Value};

const INC: &str = "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42";
const EPOCH: &str = "ep-1";
const VECTOR_DIR: &str = "../../test-vectors/effect-status-running-v1";
/// Set to a directory to write the vectors there instead of comparing them
/// with the committed ones.
const VECTOR_OUTPUT: &str = "RUNNING_VECTOR_OUTPUT";

fn item(seq: u64, ledger_complete: bool, running: bool) -> EffectStatusListItem {
    EffectStatusListItem {
        effect: EffectRef {
            incarnation: INC.into(),
            seq,
        },
        status: EffectStatusKind::NotFound,
        ledger_complete,
        running,
        k: None,
        body_omitted: false,
        body_deferred: false,
        body_len: 0,
    }
}

fn written() -> Vec<(&'static str, Value)> {
    let without_outcome = effect_status_result_header(
        INC,
        8,
        EPOCH,
        EffectStatusKind::NotFound,
        None,
        false,
        false,
    );
    let list = effect_status_list_result_frame(
        42,
        EPOCH,
        Some(&[
            (item(7, false, true), Vec::new()),
            (item(8, false, false), Vec::new()),
            (item(9, true, false), Vec::new()),
        ]),
        4096,
    );
    [
        (
            "a change that still runs",
            effect_status_running_header(INC, 7, EPOCH),
        ),
        (
            "a change whose outcome a crash or the time limit of a change lost",
            without_outcome,
        ),
        (
            "a list: one still runs, one is lost, one never ran",
            list.header_json,
        ),
    ]
    .into_iter()
    .map(|(name, header)| (name, serde_json::from_slice(&header).unwrap()))
    .collect()
}

/// What the decoder makes of `header`.
fn read(header: &Value) -> Value {
    match parse_header(&serde_json::to_vec(header).unwrap()) {
        Ok(FedHeader::EffectStatusResult { running, .. }) => json!({ "running": running }),
        Ok(FedHeader::EffectStatusListResult { items, .. }) => {
            json!({ "running": items.iter().map(|item| item.running).collect::<Vec<_>>() })
        }
        Err(HeaderError::FieldRange { field } | HeaderError::FieldType { field, .. }) => {
            json!({ "refused_field": field })
        }
        other => panic!("{header}: {other:?}"),
    }
}

fn read_cases() -> Vec<Value> {
    let single = |status: &str, complete: bool, running: Value| {
        let mut header = json!({
            "type": "effect_status_result",
            "effect": { "incarnation": INC, "seq": 7 },
            "status": status,
            "ledger_complete": complete,
            "ledger_epoch": EPOCH,
            "running": running,
        });
        if status == "recorded" {
            header["k"] = json!("response");
        }
        header
    };
    let list = |item: &Value| {
        let mut item = item.clone();
        let members = item.as_object_mut().unwrap();
        members.remove("type");
        members.remove("ledger_epoch");
        members.insert("body_len".into(), json!(0));
        json!({
            "type": "effect_status_list_result",
            "query_id": 42,
            "ledger_epoch": EPOCH,
            "items": [item],
        })
    };
    let mut absent = single("not_found", false, json!(true));
    absent.as_object_mut().unwrap().remove("running");
    let mut cases = Vec::new();
    for (name, header) in [
        ("it still runs", single("not_found", false, json!(true))),
        ("an older computer doesn't say", absent),
        (
            "false is the same as absent",
            single("not_found", false, json!(false)),
        ),
        (
            "proof that it never ran",
            single("not_found", true, json!(true)),
        ),
        ("a known outcome", single("recorded", true, json!(true))),
        ("no memory of it", single("expired", false, json!(true))),
        ("not a boolean", single("not_found", false, json!("yes"))),
    ] {
        let list = list(&header);
        cases.push(json!({ "name": name, "reads": read(&header), "header": header }));
        cases.push(
            json!({ "name": format!("{name}, in a list"), "reads": read(&list), "header": list }),
        );
    }
    let busy = single("busy", true, json!(true));
    cases.push(json!({ "name": "no answer now", "reads": read(&busy), "header": busy }));
    cases
}

#[test]
fn effect_status_running_vectors_match_production() {
    let written: Vec<Value> = written()
        .into_iter()
        .map(|(name, header)| json!({ "name": name, "reads": read(&header), "header": header }))
        .collect();
    for (file, cases) in [("written.json", written), ("read.json", read_cases())] {
        let text = serde_json::to_string_pretty(&json!({ "cases": cases })).unwrap() + "\n";
        if let Ok(output) = std::env::var(VECTOR_OUTPUT) {
            std::fs::create_dir_all(&output).unwrap();
            std::fs::write(Path::new(&output).join(file), &text).unwrap();
        } else {
            let committed = std::fs::read_to_string(Path::new(VECTOR_DIR).join(file)).unwrap();
            assert_eq!(committed, text, "{file} drifted from production");
        }
    }
}

/// Said without the vectors, so that regenerating them can't change it.
#[test]
fn running_is_read_only_from_an_answer_without_an_outcome() {
    let runs = json!({ "running": true });
    let refused = json!({ "refused_field": "running" });
    let cases = read_cases();
    let reads = |name: &str| {
        let case = cases.iter().find(|case| case["name"] == name).unwrap();
        case["reads"].clone()
    };
    assert_eq!(reads("it still runs"), runs);
    assert_eq!(
        reads("it still runs, in a list"),
        json!({ "running": [true] })
    );
    for name in [
        "an older computer doesn't say",
        "false is the same as absent",
    ] {
        assert_eq!(reads(name), json!({ "running": false }));
        assert_eq!(
            reads(&format!("{name}, in a list")),
            json!({ "running": [false] })
        );
    }
    for name in [
        "proof that it never ran",
        "a known outcome",
        "no memory of it",
        "not a boolean",
    ] {
        assert_eq!(reads(name), refused, "{name}");
        assert_eq!(reads(&format!("{name}, in a list")), refused, "{name}");
    }
    assert_eq!(reads("no answer now"), refused);
}

/// The headers that don't use the member stay byte for byte as they were.
#[test]
fn an_answer_that_nothing_runs_has_no_new_member() {
    for (name, header) in written() {
        let says_so = header.to_string().contains("running");
        assert_eq!(
            says_so,
            !name.contains("lost") || name.contains("list"),
            "{name}"
        );
    }
}

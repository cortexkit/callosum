use super::*;
use crate::frame::{parse_header, FedHeader};
use serde_json::json;

fn every_frame() -> Vec<Frame> {
    let introduction_id = [0xa1; 16];
    let states = Waiting::ALL
        .iter()
        .map(|reason| State::Waiting(*reason))
        .chain([State::Accepted, State::Paired])
        .chain(Refused::ALL.iter().map(|reason| State::Refused(*reason)));
    [
        Frame::Links(Vec::new()),
        Frame::Links(vec![[1; 16], [2; 16]]),
        Frame::Open {
            introduction_id,
            device_key: [0x33; 32],
            machine_id: [0x44; 16],
            added: false,
        },
        Frame::Open {
            introduction_id,
            device_key: [0x33; 32],
            machine_id: [0x44; 16],
            added: true,
        },
        Frame::Commit(introduction_id),
        Frame::Cancel(introduction_id),
    ]
    .into_iter()
    .chain(states.map(|state| Frame::State {
        introduction_id,
        state,
    }))
    .collect()
}

#[test]
fn every_frame_reads_back_and_refuses_a_missing_or_an_extra_member() {
    for frame in every_frame() {
        let header = frame.header();
        assert_eq!(
            parse_header(header.as_bytes()).unwrap(),
            FedHeader::Introduce(frame.clone()),
            "{header}"
        );
        let value: Value = serde_json::from_str(&header).unwrap();
        for member in value
            .as_object()
            .unwrap()
            .keys()
            .filter(|key| *key != "type")
        {
            let mut less = value.clone();
            less.as_object_mut().unwrap().remove(member);
            if member == "added" {
                assert!(matches!(
                    parse_header(less.to_string().as_bytes()),
                    Ok(FedHeader::Introduce(Frame::Open { added: false, .. }))
                ));
            } else {
                assert!(parse_header(less.to_string().as_bytes()).is_err(), "{less}");
            }
            let mut wrong = value.clone();
            wrong[member] = json!(7);
            assert!(
                parse_header(wrong.to_string().as_bytes()).is_err(),
                "{wrong}"
            );
        }
        let mut more = value.clone();
        more["extra"] = json!(true);
        assert!(parse_header(more.to_string().as_bytes()).is_err(), "{more}");
    }
}

#[test]
fn a_reason_belongs_to_its_own_state() {
    let state = |state: &str, reason: Option<&str>| {
        let mut header = json!({"type": STATE, "introduction_id": "a1".repeat(16), "state": state});
        if let Some(reason) = reason {
            header["reason"] = json!(reason);
        }
        parse_header(header.to_string().as_bytes())
    };
    assert!(state("waiting", Some("person")).is_ok());
    for (word, reason) in [
        ("waiting", None),
        ("waiting", Some("declined")),
        ("refused", None),
        ("refused", Some("person")),
        ("refused", Some("other")),
        ("accepted", Some("person")),
        ("paired", Some("declined")),
        ("done", None),
    ] {
        assert!(state(word, reason).is_err(), "{word} {reason:?}");
    }
}

#[test]
fn links_are_sorted_and_at_most_fifty() {
    let parse = |computers: Vec<String>| {
        parse_header(
            json!({"type": LINKS, "computers": computers})
                .to_string()
                .as_bytes(),
        )
    };
    let names = |count: u8| {
        (0..count)
            .map(|n| format!("{n:02x}").repeat(16))
            .collect::<Vec<_>>()
    };
    assert!(parse(names(50)).is_ok());
    assert!(parse(names(51)).is_err());
    let mut unsorted = names(2);
    unsorted.reverse();
    assert!(parse(unsorted).is_err());
    assert!(parse(vec!["11".repeat(16), "11".repeat(16)]).is_err());
    assert!(parse(vec!["AB".repeat(16)]).is_err());
}

#[test]
fn keys_and_ids_have_one_accepted_form() {
    let good = json!({"type": OPEN, "introduction_id": "a1".repeat(16),
        "device_key": "33".repeat(32), "machine_id": "44".repeat(16)});
    assert!(parse_header(good.to_string().as_bytes()).is_ok());
    for (member, value) in [
        ("introduction_id", "A1".repeat(16)),
        ("introduction_id", "a1".repeat(15)),
        ("device_key", "33".repeat(31)),
        ("device_key", "3G".repeat(32)),
        ("machine_id", "44".repeat(17)),
        ("machine_id", "4F".repeat(16)),
    ] {
        let mut bad = good.clone();
        bad[member] = json!(value);
        assert!(parse_header(bad.to_string().as_bytes()).is_err(), "{bad}");
    }
}

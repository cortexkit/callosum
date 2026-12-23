use cortexkit_store::StoreError;
use fed_core::{
    frame::{parse_header, EffectRef, EffectStatusKind, FedHeader},
    session::effect_status_result_header,
};
use fed_module::{
    effect_status_list::pack_effect_status_list,
    store::{CappedLedgerAnswer, CappedLedgerBody},
};
use serde_json::Value;

const INCARNATION: &str = "00000000-0000-4000-8000-000000000001";

fn effects(count: usize) -> Vec<EffectRef> {
    (1..=count)
        .map(|seq| EffectRef {
            incarnation: INCARNATION.into(),
            seq: seq as u64,
        })
        .collect()
}

fn recorded(body: Vec<u8>, cap: u64) -> CappedLedgerAnswer {
    CappedLedgerAnswer::Recorded {
        kind: "response".into(),
        body: if body.len() as u64 > cap {
            CappedLedgerBody::Omitted {
                body_len: body.len() as u64,
            }
        } else {
            CappedLedgerBody::Present(body)
        },
    }
}

fn header(frame: &fed_core::session::OutboundFrame) -> Value {
    serde_json::from_slice(&frame.header_json).unwrap()
}

#[test]
fn greedy_packing_reuses_remaining_body_space() {
    let bodies = [vec![1; 80], vec![2; 80], vec![3; 10]];
    let mut caps = Vec::new();
    let frame = pack_effect_status_list(
        7,
        "epoch",
        &effects(3),
        100,
        "test-peer",
        |_| false,
        |effect, cap| {
            caps.push(cap);
            Ok(recorded(bodies[effect.seq as usize - 1].clone(), cap))
        },
    )
    .unwrap();
    assert_eq!(caps, [100, 20, 20]);
    assert_eq!(frame.body, [vec![1; 80], vec![3; 10]].concat());
    let json = header(&frame);
    assert_eq!(json["query_id"], 7);
    let items = json["items"].as_array().unwrap();
    assert_eq!(
        items.iter().map(|i| &i["body_len"]).collect::<Vec<_>>(),
        [&80, &0, &10]
    );
    for index in [0, 2] {
        assert!(items[index].get("body_deferred").is_none());
        assert!(items[index].get("body_omitted").is_none());
    }
    assert_eq!(items[1]["body_deferred"], true);
    assert!(items[1].get("body_omitted").is_none());
}

#[test]
fn legal_cap_materialises_only_first_of_thirty_two_large_bodies() {
    let mut caps = Vec::new();
    let mut materialised = Vec::new();
    let frame = pack_effect_status_list(
        9,
        "epoch",
        &effects(32),
        4096,
        "test-peer",
        |_| false,
        |effect, cap| {
            caps.push(cap);
            let answer = recorded(vec![effect.seq as u8; 4000], cap);
            materialised.push(matches!(
                answer,
                CappedLedgerAnswer::Recorded {
                    body: CappedLedgerBody::Present(_),
                    ..
                }
            ));
            Ok(answer)
        },
    );
    assert_eq!(caps, [vec![4096], vec![96; 31]].concat());
    assert_eq!(materialised, [vec![true], vec![false; 31]].concat());
    let frame = frame.unwrap();
    assert_eq!(frame.body, vec![1; 4000]);
    let json = header(&frame);
    let items = json["items"].as_array().unwrap();
    assert_eq!(items.len(), 32);
    assert_eq!(items[0]["body_len"], 4000);
    assert!(items[0].get("body_deferred").is_none());
    for item in &items[1..] {
        assert_eq!(item["body_len"], 0);
        assert_eq!(item["body_deferred"], true);
        assert!(item.get("body_omitted").is_none());
    }
    assert!(matches!(
        parse_header(&frame.header_json),
        Ok(FedHeader::EffectStatusListResult { query_id: 9, .. })
    ));
}

#[test]
fn deferred_reask_fits_singly_but_over_cap_is_omitted_both_ways() {
    let bodies = [vec![1; 3500], vec![2; 3500], vec![3; 4097]];
    let frame = pack_effect_status_list(
        0,
        "epoch",
        &effects(3),
        4096,
        "test-peer",
        |_| false,
        |effect, cap| Ok(recorded(bodies[effect.seq as usize - 1].clone(), cap)),
    )
    .unwrap();
    let json = header(&frame);
    let items = json["items"].as_array().unwrap();
    assert_eq!(frame.body, vec![1; 3500]);
    assert_eq!(items[1]["body_deferred"], true);
    assert!(items[1].get("body_omitted").is_none());
    assert_eq!(items[2]["body_omitted"], true);
    assert!(items[2].get("body_deferred").is_none());
    assert_eq!(items[2]["body_len"], 0);

    let reasked = recorded(bodies[1].clone(), 4096);
    assert_eq!(
        reasked,
        CappedLedgerAnswer::Recorded {
            kind: "response".into(),
            body: CappedLedgerBody::Present(vec![2; 3500])
        }
    );
    let single_header = effect_status_result_header(
        INCARNATION,
        2,
        "epoch",
        EffectStatusKind::Recorded,
        Some(fed_core::frame::CallFrameKind::Response),
        false,
        true,
    );
    assert!(serde_json::from_slice::<Value>(&single_header)
        .unwrap()
        .get("body_deferred")
        .is_none());
    assert_eq!(
        recorded(bodies[2].clone(), 4096),
        CappedLedgerAnswer::Recorded {
            kind: "response".into(),
            body: CappedLedgerBody::Omitted { body_len: 4097 }
        }
    );
    let omitted_single = effect_status_result_header(
        INCARNATION,
        3,
        "epoch",
        EffectStatusKind::Recorded,
        Some(fed_core::frame::CallFrameKind::Response),
        true,
        true,
    );
    let omitted_json: Value = serde_json::from_slice(&omitted_single).unwrap();
    assert_eq!(omitted_json["body_omitted"], true);
    assert!(omitted_json.get("body_deferred").is_none());
}

#[test]
fn absent_expired_confirmed_and_orphan_items_have_no_body_or_kind() {
    let answers = [
        CappedLedgerAnswer::NotFound {
            ledger_complete: false,
        },
        CappedLedgerAnswer::NotFound {
            ledger_complete: true,
        },
        CappedLedgerAnswer::Expired,
        CappedLedgerAnswer::Confirmed,
    ];
    let frame = pack_effect_status_list(
        1,
        "epoch",
        &effects(4),
        4096,
        "test-peer",
        |_| false,
        |effect, _| Ok(answers[effect.seq as usize - 1].clone()),
    )
    .unwrap();
    assert!(frame.body.is_empty());
    let json = header(&frame);
    for item in json["items"].as_array().unwrap() {
        assert_eq!(item["body_len"], 0);
        assert!(item.get("k").is_none());
        assert!(item.get("body_omitted").is_none());
        assert!(item.get("body_deferred").is_none());
    }
    assert_eq!(json["items"][0]["ledger_complete"], false);
    assert_eq!(json["items"][1]["ledger_complete"], true);
    assert_eq!(json["items"][2]["ledger_complete"], true);
    assert_eq!(json["items"][3]["status"], "confirmed");
    assert_eq!(json["items"][3]["ledger_complete"], true);
    assert!(matches!(
        parse_header(&frame.header_json),
        Ok(FedHeader::EffectStatusListResult { .. })
    ));
}

#[test]
fn lookup_failure_or_invalid_kind_never_produces_partial_reply() {
    for invalid_kind in [false, true] {
        let result = pack_effect_status_list(
            2,
            "epoch",
            &effects(2),
            4096,
            "test-peer",
            |_| false,
            |effect, cap| {
                if effect.seq == 1 {
                    return Ok(recorded(vec![1; 200], cap));
                }
                if invalid_kind {
                    Ok(CappedLedgerAnswer::Recorded {
                        kind: "push".into(),
                        body: CappedLedgerBody::Present(vec![]),
                    })
                } else {
                    Err(StoreError::Backend("lookup failed".into()))
                }
            },
        );
        assert!(result.is_err());
    }
}

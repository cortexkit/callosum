use fed_core::{
    frame::{
        parse_header, CallFrameKind, ConfirmedRange, EffectRef, EffectStatusKind,
        EffectStatusListItem, FedHeader,
    },
    session::{
        call_header_with_confirmations, effect_status_list_header, effect_status_list_result_frame,
        keepalive_header, keepalive_header_with_confirmations,
    },
};

const INC: &str = "00000000-0000-4000-8000-000000000001";

fn item(seq: u64, status: EffectStatusKind, complete: bool) -> EffectStatusListItem {
    EffectStatusListItem {
        effect: EffectRef {
            incarnation: INC.into(),
            seq,
        },
        status,
        ledger_complete: complete,
        running: false,
        k: (status == EffectStatusKind::Recorded).then_some(CallFrameKind::Response),
        body_omitted: false,
        body_deferred: false,
        body_len: 999,
    }
}

#[test]
fn confirmation_and_list_query_builders_round_trip_without_changing_v1_headers() {
    let range = ConfirmedRange {
        incarnation: INC.into(),
        from: 0,
        to: 0,
    };
    let keepalive = keepalive_header_with_confirmations(None, std::slice::from_ref(&range));
    assert!(
        matches!(parse_header(&keepalive).unwrap(), FedHeader::Keepalive { confirmed_effects: Some(ranges), .. } if ranges == vec![range.clone()])
    );
    assert!(matches!(
        parse_header(&keepalive_header(None)).unwrap(),
        FedHeader::Keepalive {
            confirmed_effects: None,
            ..
        }
    ));
    let call = call_header_with_confirmations(INC, 0, "module", None, None, None, &[range], 100);
    assert!(
        matches!(parse_header(&call).unwrap(), FedHeader::Call { confirmed_effects: Some(ranges), .. } if ranges.len() == 1)
    );
    let query = effect_status_list_header(0, &[item(0, EffectStatusKind::Recorded, true).effect]);
    assert!(
        matches!(parse_header(&query).unwrap(), FedHeader::EffectStatusList { query_id: 0, effects } if effects.len() == 1)
    );
}

#[test]
fn list_builder_preserves_keys_and_concatenates_only_included_bodies() {
    let mut omitted = item(1, EffectStatusKind::Recorded, false);
    omitted.body_omitted = true;
    let mut deferred = item(2, EffectStatusKind::Recorded, true);
    deferred.body_deferred = true;
    let entries = [
        (item(0, EffectStatusKind::Recorded, true), b"one".to_vec()),
        (omitted, vec![]),
        (deferred, vec![]),
        (item(3, EffectStatusKind::NotFound, false), vec![]),
        (item(4, EffectStatusKind::Confirmed, true), vec![]),
        (item(5, EffectStatusKind::Recorded, true), b"two".to_vec()),
    ];
    let frame = effect_status_list_result_frame(0, "epoch", Some(&entries), 6);
    assert_eq!(frame.body, b"onetwo");
    let header: serde_json::Value = serde_json::from_slice(&frame.header_json).unwrap();
    assert_eq!(header["query_id"], 0);
    assert_eq!(header["ledger_epoch"], "epoch");
    assert!(header.get("busy").is_none());
    assert!(header.get("effects").is_none());
    let items = header["items"].as_array().unwrap();
    assert_eq!(items.len(), entries.len());
    assert_eq!(
        items
            .iter()
            .map(|i| i["body_len"].as_u64().unwrap())
            .sum::<u64>(),
        frame.body.len() as u64
    );
    for (i, entry) in items.iter().zip(&entries) {
        assert_eq!(i["ledger_complete"], entry.0.ledger_complete);
        assert_eq!(
            i.get("k").is_some(),
            entry.0.status == EffectStatusKind::Recorded
        );
        assert_eq!(i.get("body_omitted").is_some(), entry.0.body_omitted);
        assert_eq!(i.get("body_deferred").is_some(), entry.0.body_deferred);
        assert_eq!(i["effect"]["seq"], entry.0.effect.seq);
    }
    assert!(matches!(
        parse_header(&frame.header_json).unwrap(),
        FedHeader::EffectStatusListResult { busy: false, .. }
    ));
}

#[test]
fn list_builder_returns_whole_reply_busy_when_cap_is_exceeded_or_lookup_fails() {
    let entries = [(item(0, EffectStatusKind::Recorded, true), b"abc".to_vec())];
    for source in [Some(entries.as_slice()), None] {
        let frame = effect_status_list_result_frame(42, "epoch", source, 2);
        assert!(frame.body.is_empty());
        let header: serde_json::Value = serde_json::from_slice(&frame.header_json).unwrap();
        assert_eq!(header["query_id"], 42);
        assert_eq!(header["ledger_epoch"], "epoch");
        assert_eq!(header["busy"], true);
        assert_eq!(header["items"], serde_json::json!([]));
        assert!(header.get("effects").is_none());
        assert!(matches!(
            parse_header(&frame.header_json).unwrap(),
            FedHeader::EffectStatusListResult { busy: true, .. }
        ));
    }
}

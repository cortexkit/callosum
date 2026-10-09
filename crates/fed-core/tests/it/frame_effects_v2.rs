use fed_core::frame::{
    encode_frame, parse_header, EffectStatusKind, FedHeader, FrameAssembler, FrameError,
    HeaderError,
};
use serde_json::{json, Value};

const INC: &str = "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42";
fn effect() -> Value {
    json!({"incarnation": INC, "seq": 0})
}
fn query() -> Value {
    json!({"type":"effect_status_list", "query_id":0, "effects":[effect()]})
}
fn item() -> Value {
    json!({"effect":effect(), "status":"recorded", "ledger_complete":true, "k":"response", "body_len":3})
}
fn reply() -> Value {
    json!({"type":"effect_status_list_result", "query_id":0, "ledger_epoch":"epoch", "items":[item()]})
}
fn parse(v: &Value) -> Result<FedHeader, HeaderError> {
    parse_header(&serde_json::to_vec(v).unwrap())
}
fn range(v: &Value, field: &'static str) {
    assert_eq!(parse(v), Err(HeaderError::FieldRange { field }));
}
fn missing(v: &Value, field: &'static str) {
    assert_eq!(parse(v), Err(HeaderError::MissingField { field }));
}

#[test]
fn positive_shapes_and_legacy_builder() {
    assert!(
        matches!(parse(&query()).unwrap(), FedHeader::EffectStatusList { query_id: 0, effects } if effects[0].seq == 0)
    );
    assert!(
        matches!(parse(&reply()).unwrap(), FedHeader::EffectStatusListResult { query_id: 0, items, .. } if items[0].body_len == 3)
    );
    for carrier in ["call", "keepalive"] {
        let mut v = if carrier == "call" {
            json!({"type":"call", "effect":effect(), "module":"m", "deadline_ms":1000})
        } else {
            json!({"type":"keepalive"})
        };
        v["confirmed_effects"] = json!([{"incarnation":INC,"from":0,"to":0}]);
        assert!(matches!(
            parse(&v).unwrap(),
            FedHeader::Call {
                confirmed_effects: Some(_),
                ..
            } | FedHeader::Keepalive {
                confirmed_effects: Some(_),
                ..
            }
        ));
    }
    let h = fed_core::session::effect_status_result_header(
        INC,
        0,
        "epoch",
        EffectStatusKind::Confirmed,
        None,
        false,
        true,
    );
    assert!(matches!(
        parse_header(&h),
        Ok(FedHeader::EffectStatusResult {
            status: EffectStatusKind::Confirmed,
            ..
        })
    ));
}

#[test]
fn list_query_rejections_name_fields() {
    let mut q = query();
    q.as_object_mut().unwrap().remove("query_id");
    missing(&q, "query_id");
    for bad in [
        json!("0"),
        json!(0.5),
        json!(-1),
        json!(9007199254740992_u64),
    ] {
        q["query_id"] = bad;
        range(&q, "query_id");
    }
    q = query();
    q["effects"] = json!([]);
    range(&q, "effects");
    q["effects"] = json!(vec![effect(); 33]);
    range(&q, "effects");
    q["effects"] = json!([effect(), effect()]);
    range(&q, "effects");
    q["effects"] = json!([{"incarnation":"bad", "seq":0}]);
    range(&q, "effect.incarnation");
    q["effects"] = json!([{"incarnation":INC, "seq":-1}]);
    assert_eq!(parse(&q), Err(HeaderError::FieldType { field: "seq" }));
}

#[test]
fn list_reply_rejections_name_fields() {
    let mut r = reply();
    r["items"] = json!(vec![item(); 33]);
    range(&r, "items");
    r = reply();
    r["busy"] = json!(true);
    range(&r, "items");
    r = reply();
    r["items"] = json!([]);
    range(&r, "items");
    r = reply();
    r.as_object_mut().unwrap().remove("query_id");
    missing(&r, "query_id");
    r = reply();
    r.as_object_mut().unwrap().remove("ledger_epoch");
    missing(&r, "ledger_epoch");
    r = reply();
    r["items"][0]
        .as_object_mut()
        .unwrap()
        .remove("ledger_complete");
    missing(&r, "ledger_complete");
    r = reply();
    r["items"][0]["status"] = json!("not_found");
    range(&r, "k");
    r = reply();
    r["items"][0].as_object_mut().unwrap().remove("k");
    missing(&r, "k");
    r = reply();
    r["items"][0]["body_omitted"] = json!(true);
    r["items"][0]["body_deferred"] = json!(true);
    range(&r, "body_omitted");
    r = reply();
    r["items"][0]["body_omitted"] = json!(true);
    range(&r, "body_len");
    r = reply();
    r["items"][0]["status"] = json!("busy");
    range(&r, "status");
    r = reply();
    r["items"][0]["status"] = json!("confirmed");
    r["items"][0].as_object_mut().unwrap().remove("k");
    r["items"][0]["body_len"] = json!(0);
    r["items"][0]["ledger_complete"] = json!(false);
    range(&r, "ledger_complete");
    let single = json!({"type":"effect_status_result","effect":effect(),"status":"confirmed","ledger_epoch":"epoch","ledger_complete":false});
    range(&single, "ledger_complete");
}

#[test]
fn confirmation_rejections_name_fields() {
    for carrier in ["keepalive", "call"] {
        let mut v = if carrier == "call" {
            json!({"type":"call", "effect":effect(), "module":"m", "deadline_ms":1000})
        } else {
            json!({"type":"keepalive"})
        };
        v["confirmed_effects"] = json!([]);
        range(&v, "confirmed_effects");
        v["confirmed_effects"] = json!(vec![json!({"incarnation":INC,"from":0,"to":0}); 65]);
        range(&v, "confirmed_effects");
        v["confirmed_effects"] = json!([{"incarnation":INC,"from":2,"to":1}]);
        range(&v, "to");
    }
}

fn assemble(header: &Value, body: &[u8]) -> Result<Vec<fed_core::frame::FedFrame>, FrameError> {
    FrameAssembler::new(1024)
        .feed(&encode_frame(&serde_json::to_vec(header).unwrap(), body).unwrap())
}
#[test]
fn packed_reply_body_is_admitted_and_sum_is_exact() {
    let r = reply();
    assert_eq!(assemble(&r, b"abc").unwrap()[0].body, b"abc");
    for body in [&b"ab"[..], &b"abcd"[..]] {
        assert!(matches!(
            assemble(&r, body),
            Err(FrameError::UnexpectedBody { .. })
        ));
    }
    let mut r = reply();
    r["items"][0]["body_len"] = json!(0);
    assert!(matches!(
        assemble(&r, b"x"),
        Err(FrameError::UnexpectedBody { .. })
    ));
    r["items"] = json!([]);
    r["busy"] = json!(true);
    assert!(matches!(
        assemble(&r, b"x"),
        Err(FrameError::UnexpectedBody { .. })
    ));
    assert!(matches!(
        assemble(&query(), b"x"),
        Err(FrameError::UnexpectedBody { .. })
    ));
}

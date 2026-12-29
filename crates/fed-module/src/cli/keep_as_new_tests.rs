use super::*;
use std::sync::Mutex;

struct FakeOps {
    current: Value,
    keep_reply: Result<Value, (String, String)>,
    calls: Mutex<Vec<(String, Value)>>,
}

impl PairOps for FakeOps {
    async fn call(&self, method: &str, params: Value) -> Result<Value, (String, String)> {
        self.calls.lock().unwrap().push((method.to_owned(), params));
        match method {
            "callosum.replacement_read" => Ok(self.current.clone()),
            "callosum.replacement_keep" => self.keep_reply.clone(),
            other => Err(("fed_bad_request".into(), format!("unexpected call {other}"))),
        }
    }

    async fn watch(
        &self,
        _window_id: i64,
    ) -> Result<tokio::sync::mpsc::Receiver<Value>, (String, String)> {
        Err((
            "fed_bad_request".into(),
            "keep-as-new opens no watches".into(),
        ))
    }
}

#[tokio::test]
async fn keep_as_new_reads_then_keeps_and_handles_null_and_already_kept() {
    let id = "ab".repeat(16);
    // Replaced: reads the current id, then calls replacement_keep with that id.
    let ops = FakeOps {
        current: serde_json::json!({"replacement": {"id": id, "by": "Studio", "at_ms": 1798286400000u64, "state": "replaced"}}),
        keep_reply: Ok(
            serde_json::json!({"replacement": {"id": id, "by": "Studio", "at_ms": 1798286400000u64, "state": "kept"}}),
        ),
        calls: Mutex::new(Vec::new()),
    };
    let mut out = Vec::new();
    let mut warning = Vec::new();
    keep_as_new_with_ops(&ops, &mut out, &mut warning)
        .await
        .unwrap();
    assert!(String::from_utf8(warning)
        .unwrap()
        .contains("permanently delete Fonsos and their chats"));
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "This computer is kept as a new one. If it isn't in your account any more, run ck account login --pair.\n"
    );
    assert_eq!(
        ops.calls.lock().unwrap().as_slice(),
        &[
            (
                "callosum.replacement_read".to_owned(),
                serde_json::json!({})
            ),
            (
                "callosum.replacement_keep".to_owned(),
                serde_json::json!({"id": id})
            ),
        ]
    );

    // Not replaced: says so and never calls keep.
    let ops = FakeOps {
        current: serde_json::json!({"replacement": null}),
        keep_reply: Err(("fed_bad_request".into(), "should not be called".into())),
        calls: Mutex::new(Vec::new()),
    };
    let mut out = Vec::new();
    keep_as_new_with_ops(&ops, &mut out, &mut &mut [][..])
        .await
        .unwrap();
    assert!(String::from_utf8(out)
        .unwrap()
        .contains("Nothing to do: Connected Devices doesn't know"));
    assert_eq!(ops.calls.lock().unwrap().len(), 1);

    // Already kept: says so and never calls keep.
    let ops = FakeOps {
        current: serde_json::json!({"replacement": {"id": id, "at_ms": 1798286400000u64, "state": "kept"}}),
        keep_reply: Err(("fed_bad_request".into(), "should not be called".into())),
        calls: Mutex::new(Vec::new()),
    };
    let mut out = Vec::new();
    keep_as_new_with_ops(&ops, &mut out, &mut &mut [][..])
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "This computer is already kept as a new one.\n"
    );
    assert_eq!(ops.calls.lock().unwrap().len(), 1);

    // A refusal from Verify-it's-you is reported with the person-facing message.
    let ops = FakeOps {
        current: serde_json::json!({"replacement": {"id": id, "at_ms": 1798286400000u64, "state": "replaced"}}),
        keep_reply: Err((
            crate::trust_confirmation::REFUSED.to_owned(),
            "You declined. No change was made.".to_owned(),
        )),
        calls: Mutex::new(Vec::new()),
    };
    let mut out = Vec::new();
    let mut warning = Vec::new();
    let err = keep_as_new_with_ops(&ops, &mut out, &mut warning)
        .await
        .unwrap_err();
    assert!(!warning.is_empty());
    assert_eq!(err.message, "You declined. No change was made.");
}

#[tokio::test]
async fn keep_as_new_requires_delivery_of_the_warning_before_confirmation() {
    let ops = FakeOps {
        current: serde_json::json!({"replacement":{"id":"ab".repeat(16),"state":"replaced","same_key":true}}),
        keep_reply: Ok(serde_json::json!({"replacement":{"state":"kept"}})),
        calls: Mutex::new(Vec::new()),
    };
    let mut full = &mut [][..];
    assert!(keep_as_new_with_ops(&ops, &mut Vec::new(), &mut full)
        .await
        .is_err());
    assert_eq!(ops.calls.lock().unwrap().len(), 1);
}

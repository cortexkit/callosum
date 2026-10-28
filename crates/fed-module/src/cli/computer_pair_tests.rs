use super::*;
use std::sync::Mutex;

/// Answers the three calls from memory and records each request.
struct FakeOps {
    calls: Mutex<Vec<(String, Value)>>,
    events: Mutex<Option<Vec<Value>>>,
}

impl FakeOps {
    fn new(events: Vec<Value>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            events: Mutex::new(Some(events)),
        }
    }
}

impl PairOps for FakeOps {
    async fn call(&self, method: &str, params: Value) -> Result<Value, (String, String)> {
        self.calls
            .lock()
            .unwrap()
            .push((method.to_string(), params.clone()));
        Ok(match method {
            "callosum.pairing_candidates_read" | "callosum.devices_read" => serde_json::json!({
                "registry": "synced",
                "devices": [
                    {"fingerprint": "02d449a31fbb267c8f352e9968a79e3e", "name": "Build box",
                     "platform": "linux", "state": "available"},
                    {"fingerprint": "9f72ea0cf49536e3c66c787f705186df", "name": "Office Mac",
                     "platform": "macos", "state": "paired"},
                ],
            }),
            "callosum.pairing_computer_open" => {
                serde_json::json!({"window_id": 4294967297_i64, "expires_at_ms": 1})
            }
            _ => serde_json::json!({}),
        })
    }

    async fn watch(
        &self,
        _window_id: i64,
    ) -> Result<tokio::sync::mpsc::Receiver<Value>, (String, String)> {
        let events = self.events.lock().unwrap().take().unwrap();
        let (sender, receiver) = tokio::sync::mpsc::channel(16);
        tokio::spawn(async move {
            for event in events {
                // Each later state waits until the answer could have been
                // typed, as a real ceremony would.
                tokio::time::sleep(Duration::from_millis(20)).await;
                if sender.send(event).await.is_err() {
                    return;
                }
            }
        });
        Ok(receiver)
    }
}

#[tokio::test]
async fn pair_computer_prints_the_code_takes_a_typed_answer_and_reports_the_outcome() {
    let ops = FakeOps::new(vec![
        serde_json::json!({"state": "waiting_for_device"}),
        serde_json::json!({"state": "connecting"}),
        serde_json::json!({"state": "code", "code": "082 917", "confirm_by_ms": 1}),
        serde_json::json!({"state": "paired", "name": "Build box", "confirmed_with": "prompt"}),
    ]);
    let (sender, mut answers) = tokio::sync::mpsc::channel(4);
    sender.send("y\n".to_string()).await.unwrap();
    let mut output = Vec::new();
    let paired = pair_computer(&ops, "Build box", &mut answers, &mut output)
        .await
        .unwrap();
    assert!(paired);
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("Code: 082 917"), "{output}");
    assert!(output.contains("Paired with Build box."), "{output}");
    let calls = ops.calls.lock().unwrap();
    assert_eq!(
        calls[1],
        (
            "callosum.pairing_computer_open".to_string(),
            serde_json::json!({"fingerprint": "02d449a31fbb267c8f352e9968a79e3e"})
        )
    );
    assert_eq!(
        calls[2],
        (
            "callosum.pairing_computer_confirm".to_string(),
            serde_json::json!({"window_id": 4294967297_i64, "match": true})
        )
    );
}

#[tokio::test]
async fn pair_computer_refuses_a_paired_computer_before_opening_a_window() {
    let ops = FakeOps::new(vec![]);
    let (_sender, mut answers) = tokio::sync::mpsc::channel(1);
    let error = pair_computer(&ops, "Office Mac", &mut answers, &mut Vec::new())
        .await
        .unwrap_err();
    assert!(error.message.contains("only an available computer"));
    assert_eq!(ops.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn share_resolves_inventory_and_calls_the_daemon_for_on_and_off() {
    for enabled in [true, false] {
        let ops = FakeOps::new(vec![]);
        set_share(&ops, "Office Mac", "claustrum/vault", enabled)
            .await
            .unwrap();
        assert_eq!(
            *ops.calls.lock().unwrap(),
            vec![
                ("callosum.devices_read".into(), serde_json::json!({})),
                (
                    "callosum.sharing_set".into(),
                    serde_json::json!({"fingerprint":"9f72ea0cf49536e3c66c787f705186df","module":"claustrum","share":"vault","enabled":enabled})
                ),
            ]
        );
    }
}

#[tokio::test]
async fn share_rejects_unknown_device_and_invalid_switch_paths() {
    let ops = FakeOps::new(vec![]);
    assert!(set_share(&ops, "unknown", "claustrum/vault", true)
        .await
        .is_err());
    assert_eq!(ops.calls.lock().unwrap().len(), 1);
    for path in ["vault", "/vault", "claustrum/", "claustrum/vault/other"] {
        assert!(set_share(&ops, "Office Mac", path, true).await.is_err());
    }
    assert_eq!(ops.calls.lock().unwrap().len(), 1);
    assert!(run_share(&["Office Mac".into(), "claustrum/vault".into(), "yes".into()]).is_err());
}

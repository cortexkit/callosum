use super::*;
use std::{
    future,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
};

/// A service whose answers all have the same words.
struct PretendService {
    answer: fn() -> Result<Value, ReadError>,
    asked: AtomicUsize,
}

fn computer() -> Value {
    json!({
        "schema": "ck.computer/v1",
        "cortexkit": {"version": "0.25.80"},
        "parts": [{"module_id": "aft", "a_later_member": [null, 2]}],
        "update_from_here": {"possible": true}
    })
}

impl PretendService {
    fn new(answer: fn() -> Result<Value, ReadError>) -> Self {
        Self {
            answer,
            asked: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl ComputerService for PretendService {
    async fn computer_read(&self) -> Result<Value, ReadError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        (self.answer)()
    }

    async fn computer_watch(&self) -> Result<StatusStream, ReadError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let first = (self.answer)()?;
        Ok(Box::pin(futures_util::stream::iter([
            first,
            json!({"schema": "ck.computer/v1", "parts": []}),
        ])))
    }

    async fn computer_notes(&self, part: &str) -> Result<Value, ReadError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        (self.answer)().map(|_| json!({"op": "computer.notes", "part": part, "changelog": "New."}))
    }
}

async fn ask(
    service: Option<&dyn ComputerService>,
    caller: Option<&Principal>,
    peer_bind: bool,
    method: &str,
    params: Value,
) -> (HandlerOutcome, Vec<Value>) {
    let mut notices = Vec::new();
    let outcome = serve(
        service,
        caller,
        peer_bind,
        method,
        &params,
        |body| {
            notices.push(serde_json::from_slice(&body).unwrap());
            future::ready(true)
        },
        future::pending(),
    )
    .await;
    (outcome, notices)
}

#[tokio::test]
async fn the_services_words_reach_the_app_unchanged() {
    let service = PretendService::new(|| {
        let mut with_op = computer();
        with_op["op"] = json!("computer.read");
        Ok(with_op)
    });
    let own = Principal::Reserved {
        module_id: "callosum".into(),
    };
    for (caller, peer_bind) in [(&Principal::Direct, false), (&own, true)] {
        let (outcome, notices) =
            ask(Some(&service), Some(caller), peer_bind, READ, json!({})).await;
        let HandlerOutcome::Response(body) = outcome else {
            panic!("expected a reply, got {outcome:?}");
        };
        let reply: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(reply, json!({"computer": computer()}));
        assert!(notices.is_empty());

        let (outcome, notices) =
            ask(Some(&service), Some(caller), peer_bind, WATCH, json!({})).await;
        assert_eq!(outcome, HandlerOutcome::Streamed);
        assert_eq!(
            notices,
            [
                json!({"computer": computer()}),
                json!({"computer": {"schema": "ck.computer/v1", "parts": []}}),
            ]
        );
    }
}

#[tokio::test]
async fn the_notes_of_one_part_are_read_by_themselves() {
    let service = PretendService::new(|| Ok(computer()));
    let notes = async |params| {
        ask(
            Some(&service),
            Some(&Principal::Direct),
            false,
            NOTES,
            params,
        )
        .await
        .0
    };
    let HandlerOutcome::Response(body) = notes(json!({"part": "aft"})).await else {
        panic!("expected a reply");
    };
    let reply: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        reply,
        json!({"notes": {"part": "aft", "changelog": "New."}})
    );
    for params in [
        json!({}),
        json!({"part": 1}),
        json!({"part": "aft", "all": true}),
        json!(["aft"]),
        Value::Null,
    ] {
        let outcome = notes(params.clone()).await;
        assert!(
            matches!(outcome, HandlerOutcome::Error { ref code, .. } if code == "bad_request"),
            "{params}: {outcome:?}"
        );
    }
    assert_eq!(service.asked.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn nobody_else_and_no_other_question_reaches_the_service() {
    let service = PretendService::new(|| Ok(computer()));
    let own = Principal::Reserved {
        module_id: "callosum".into(),
    };
    let other = Principal::Reserved {
        module_id: "other-module".into(),
    };
    for method in [READ, WATCH, NOTES] {
        for (caller, peer_bind, params, expected) in [
            (None, true, json!({}), "not_authorized"),
            (Some(&own), false, json!({}), "not_authorized"),
            (Some(&other), true, json!({}), "not_authorized"),
            (
                Some(&Principal::Unverified),
                true,
                json!({}),
                "not_authorized",
            ),
            (Some(&own), true, json!({"refresh": true}), "bad_request"),
            (Some(&own), true, Value::Null, "bad_request"),
        ] {
            let (outcome, notices) = ask(Some(&service), caller, peer_bind, method, params).await;
            assert!(
                matches!(outcome, HandlerOutcome::Error { ref code, .. } if code == expected),
                "{method} {caller:?}: {outcome:?}"
            );
            assert!(notices.is_empty());
        }
    }
    assert_eq!(service.asked.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_app_can_tell_an_old_service_from_one_that_is_away() {
    for method in [READ, WATCH] {
        let code = async |service: Option<&dyn ComputerService>| match ask(
            service,
            Some(&Principal::Direct),
            false,
            method,
            json!({}),
        )
        .await
        {
            (HandlerOutcome::Error { code, .. }, notices) if notices.is_empty() => code,
            other => panic!("{method}: {other:?}"),
        };
        assert_eq!(code(None).await, "not_ready");
        let old = PretendService::new(|| Err(ReadError::TooOld));
        assert_eq!(code(Some(&old)).await, "service_too_old");
        let refused = PretendService::new(|| {
            Err(ReadError::Service(ServiceError::Refused {
                code: "computer_read_busy".into(),
                message: "text".into(),
                detail: None,
            }))
        });
        assert_eq!(code(Some(&refused)).await, "computer_read_busy");
    }
}

/// What an app gets for the recorded answers of the CortexKit service.
#[tokio::test]
async fn the_samples_match_what_an_app_gets() {
    struct Recorded {
        read: Mutex<Option<Result<Value, ReadError>>>,
        watch: Vec<Value>,
    }
    #[async_trait::async_trait]
    impl ComputerService for Recorded {
        async fn computer_read(&self) -> Result<Value, ReadError> {
            self.read.lock().unwrap().take().unwrap()
        }
        async fn computer_watch(&self) -> Result<StatusStream, ReadError> {
            Ok(Box::pin(futures_util::stream::iter(self.watch.clone())))
        }
        async fn computer_notes(&self, _: &str) -> Result<Value, ReadError> {
            self.computer_read().await
        }
    }
    let snapshots: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/computer-read-service/snapshots.json"
    ))
    .unwrap();
    let notes: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/computer-read-service/notes.json"
    ))
    .unwrap();
    let refused = |refusal: &Value| {
        Err(ReadError::Service(ServiceError::Refused {
            code: refusal["code"].as_str().unwrap().into(),
            message: refusal["message"].as_str().unwrap().into(),
            detail: None,
        }))
    };

    let mut asks = vec![(
        "read_healthy",
        READ,
        Ok(snapshots["wire_read_reply"].clone()),
    )];
    for state in [
        "degraded_stopped_and_update_waiting",
        "update_running",
        "update_ended_with_a_worse_part",
        "asks_there",
        "unfinished",
        "not_checked_yet",
        "two_approvals_before_start",
        "after_two_approvals_one_run_starts",
        "remote_run_finished",
        "remote_run_failed",
    ] {
        asks.push((state, READ, Ok(snapshots[state].clone())));
    }
    asks.extend([
        ("service_too_old", READ, Err(ReadError::TooOld)),
        (
            "service_away",
            READ,
            Err(ReadError::Service(ServiceError::NotReady)),
        ),
        ("notes", NOTES, Ok(notes["reply"].clone())),
        ("notes_cut", NOTES, Ok(notes["cut_reply"].clone())),
        (
            "notes_of_another_part",
            NOTES,
            Ok(notes["reference_reply"].clone()),
        ),
        ("notes_no_update", NOTES, refused(&notes["refusal"])),
    ]);
    let mut cases = Vec::new();
    for (name, method, answer) in asks {
        let service = Recorded {
            read: Mutex::new(Some(answer)),
            watch: vec![],
        };
        let params = if method == NOTES {
            let request = if name == "notes_of_another_part" {
                &notes["reference_request"]
            } else {
                &notes["request"]
            };
            json!({"part": request["part"]})
        } else {
            json!({})
        };
        let (outcome, _) = ask(
            Some(&service),
            Some(&Principal::Direct),
            false,
            method,
            params.clone(),
        )
        .await;
        let mut case = json!({"name": name, "request": {"method": method, "params": params}});
        match outcome {
            HandlerOutcome::Response(body) => {
                case["reply"] = serde_json::from_slice(&body).unwrap();
            }
            HandlerOutcome::Error { code, message } => {
                case["error"] = json!({"code": code, "message": message});
            }
            other => panic!("{name}: {other:?}"),
        }
        cases.push(case);
    }
    let service = Recorded {
        read: Mutex::new(None),
        watch: snapshots["wire_watch_events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["status"].clone())
            .collect(),
    };
    let (_, notices) = ask(
        Some(&service),
        Some(&Principal::Direct),
        false,
        WATCH,
        json!({}),
    )
    .await;
    assert_eq!(notices.len(), 3);
    cases.push(json!({
        "name": "watch",
        "request": {"method": WATCH, "params": {}},
        "notices": notices,
    }));

    let output = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version": 1, "cases": cases})).unwrap()
    );
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/computer-read-v1/cases.json"
    );
    if std::env::var_os("WRITE_COMPUTER_READ_VECTORS").is_some() {
        std::fs::write(path, output).unwrap();
    } else {
        assert_eq!(output, std::fs::read_to_string(path).unwrap());
    }
}

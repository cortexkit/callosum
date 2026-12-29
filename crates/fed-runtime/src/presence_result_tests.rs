use super::*;
use crate::presence::results::{result_notice, MAX_KEPT_ANSWERS, MAX_RESULT_NOTICE_BYTES};
use std::sync::atomic::AtomicU64;
use subc_protocol::session::PresenceResult;

macro_rules! recorded {
    ($name:literal) => {
        include_str!(concat!(
            "../../fed-module/tests/fixtures/presence-result-v1/",
            $name,
            ".json"
        ))
    };
}

/// A verdict as the service recorded it, for the device of this test. The
/// recordings name a made-up device, and a fingerprint can't be chosen.
fn service_push(recording: &str, device: PublicKey) -> Value {
    let mut push: Value = serde_json::from_str(recording).unwrap();
    push["device"] = device.fingerprint().into();
    push
}

async fn relay(g: &AnyFixture, push: &Value) {
    let result: PresenceResult = serde_json::from_value(push.clone()).unwrap();
    g.f.registry.relay_result(result).await;
}

async fn results_watch(g: &AnyFixture, peer: PublicKey, params: &Value) -> Box<dyn ModuleWatch> {
    let counter =
        g.f.registry
            .store
            .roster_ceremony_counter(peer)
            .unwrap()
            .unwrap();
    g.f.registry
        .watch_opts(
            peer,
            Some(counter as u64),
            watch_params(params, REVIEW_TEST_CAP, true, false, true),
        )
        .await
        .unwrap()
}

fn answer_sha256(answer: &Value) -> String {
    let signature = STANDARD
        .decode(answer["signature"].as_str().unwrap())
        .unwrap();
    let statement = answer["statement"].as_str().unwrap().as_bytes();
    hex::encode(Sha256::digest([statement, b"\0", &signature].concat()))
}

/// Let the phone say yes to a request for it. Returns the signed answer.
async fn phone_approves(g: &AnyFixture, id: u64, watch: &mut dyn ModuleWatch) -> Value {
    let task = g.f.start(g.f.req(id), CancellationToken::new());
    let shown = notice(watch).await;
    let answer = signed(&shown, Answer::Approve, &g.f.key);
    assert_eq!(g.f.answer(answer.clone()).await, json!({}));
    assert_eq!(reply(task).await.outcome, PresenceOutcome::Verified);
    assert_eq!(
        notice(watch).await,
        json!({"request_id": shown["request_id"], "ended": "answered"})
    );
    answer
}

#[test]
fn results_opt_in_counts_only_when_the_hello_listed_the_feature() {
    let read = |params: &Value, announced| {
        let options = watch_params(params, REVIEW_TEST_CAP, false, false, announced);
        (options.any_device, options.review_cap, options.results)
    };
    let cap = Some(REVIEW_TEST_CAP);
    for (params, expected) in [
        (json!({"results":true}), (false, None, true)),
        (
            json!({"results":true,"any_device":true,"reviews":true}),
            (true, cap, true),
        ),
    ] {
        assert_eq!(read(&params, true), expected, "{params}");
        assert_eq!(read(&params, false), (false, None, false), "{params}");
    }
    for params in [
        json!({"results":false}),
        json!({"results":"true"}),
        json!({"results":true,"extra":true}),
    ] {
        assert_eq!(read(&params, true), (false, None, false), "{params}");
    }
}

#[test]
fn a_verdict_carries_only_names_that_the_service_owns() {
    let notice = |causes: Value| {
        let result = json!({"op": "presence.result", "request_id": "0".repeat(32),
            "device": "0".repeat(32), "counted": false, "causes": causes});
        let bytes = result_notice(&serde_json::from_value(result).unwrap(), &"a".repeat(64));
        assert!(bytes.len() <= MAX_RESULT_NOTICE_BYTES);
        let notice: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(notice["result"]["counted"], false);
        assert_eq!(notice["result"]["answer_sha256"], "a".repeat(64));
        notice["result"].get("causes").cloned()
    };
    let known = json!({"module":"subc","group":"permission","code":"approval_key_waits"});
    assert_eq!(notice(json!([known])), Some(json!([known])));

    let mut talkative = known.clone();
    talkative["values"] = json!({"text":"Something private"});
    talkative["started"] = json!("no");
    talkative["extra"] = json!("Something private");
    assert_eq!(notice(json!([talkative])), Some(json!([known])));
    assert_eq!(
        notice(json!([
            {"group":"Something private","code":"new_cause"},
            {"module":"another-module","group":"other","code":"theirs"},
            {"module":"subc","group":"other","code":"Something private"},
        ])),
        Some(json!([{"module":"subc","group":"other","code":"new_cause"}]))
    );
    assert_eq!(
        notice(json!([{"module":"another-module","group":"other","code":"theirs"}])),
        None
    );

    let long = |count: usize| {
        let cause = json!({"module":"subc","group":"permission","code":"x".repeat(64)});
        Value::Array(vec![cause; count])
    };
    assert_eq!(notice(long(6)), Some(long(6)));
    assert_eq!(notice(long(8)), None, "too long with all its causes");
}

/// What happens between the answer and the moment when the device would hear
/// of the verdict.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Between {
    Nothing,
    AlmostTooLate,
    TooLate,
    TooLateByTheWallClock,
    ClockSetBack,
    KeyRemovedAndPutBack,
    KeyReplaced,
    PairedAgain,
    ServiceRegisteredAnew,
}

#[tokio::test]
async fn a_verdict_reaches_only_a_recent_answer_of_the_same_pairing_and_key() {
    static NOW: AtomicU64 = AtomicU64::new(REVIEW_TEST_NOW);
    let params = json!({"results": true, "marks": true});
    for between in [
        Between::Nothing,
        Between::AlmostTooLate,
        Between::TooLate,
        Between::TooLateByTheWallClock,
        Between::ClockSetBack,
        Between::KeyRemovedAndPutBack,
        Between::KeyReplaced,
        Between::PairedAgain,
        Between::ServiceRegisteredAnew,
    ] {
        // The change comes before the verdict, or after it and before the
        // device connects again.
        for verdict_first in [false, true] {
            NOW.store(REVIEW_TEST_NOW, Ordering::Relaxed);
            let mut g = AnyFixture::new();
            g.f.configure(|registry| registry.now_ms = || NOW.load(Ordering::Relaxed));
            let phone = g.f.phone;
            let mut watch = results_watch(&g, phone, &params).await;
            assert_eq!(notice(&mut *watch).await, replayed());
            let answer = phone_approves(&g, 1, &mut *watch).await;
            let push = service_push(recorded!("counted-yes"), phone);
            if verdict_first {
                relay(&g, &push).await;
                assert_eq!(notice(&mut *watch).await["result"]["counted"], true);
            }
            drop(watch);

            match between {
                Between::Nothing => {}
                Between::AlmostTooLate => {
                    NOW.store(REVIEW_TEST_NOW + 119_999, Ordering::Relaxed);
                    tokio::time::pause();
                    tokio::time::advance(Duration::from_secs(110)).await;
                }
                Between::TooLate => {
                    tokio::time::pause();
                    tokio::time::advance(Duration::from_secs(120)).await;
                }
                Between::TooLateByTheWallClock => {
                    NOW.store(REVIEW_TEST_NOW + 120_000, Ordering::Relaxed);
                }
                Between::ClockSetBack => NOW.store(REVIEW_TEST_NOW - 1, Ordering::Relaxed),
                Between::KeyRemovedAndPutBack => {
                    g.f.registry.remove_key(phone, 1).await.unwrap();
                    g.f.register(&g.f.key);
                }
                // The registry isn't told of this write, so only its check of
                // the stored key can notice it.
                Between::KeyReplaced => {
                    g.f.register(&SigningKey::from_slice(&[0x5c; 32]).unwrap());
                }
                Between::PairedAgain => {
                    g.f.pair(phone);
                    g.f.register_for(3, &g.f.key);
                }
                Between::ServiceRegisteredAnew => g.f.registry.registration_changed(),
            }
            if !verdict_first {
                relay(&g, &push).await;
            }
            let mut again = results_watch(&g, phone, &params).await;
            if matches!(between, Between::Nothing | Between::AlmostTooLate) {
                assert_eq!(
                    notice(&mut *again).await,
                    json!({"request_id": push["request_id"], "ended": "answered",
                        "result": {"counted": true, "answer_sha256": answer_sha256(&answer)}}),
                    "{between:?}, verdict first: {verdict_first}"
                );
            }
            assert_eq!(
                notice(&mut *again).await,
                replayed(),
                "{between:?}, verdict first: {verdict_first}"
            );
            if between != Between::PairedAgain {
                // What the device hears never changes the outcome of its answer.
                let wanted = match between {
                    Between::KeyReplaced => "fed_presence_bad_statement",
                    _ => "",
                };
                let retried = g.f.answer(answer).await;
                assert_eq!(
                    retried["code"].as_str().unwrap_or(""),
                    wanted,
                    "{between:?}"
                );
            }
            drop(again);
            if matches!(between, Between::AlmostTooLate | Between::TooLate) {
                tokio::time::resume();
            }
        }
    }
}

#[tokio::test]
async fn a_verdict_that_fits_no_signed_answer_or_comes_twice_is_ignored() {
    let g = AnyFixture::new();
    g.vouch_p256();
    let mut phone = results_watch(&g, g.f.phone, &json!({"any_device":true,"results":true})).await;
    let mut app = results_watch(&g, g.app, &json!({"any_device":true,"results":true})).await;

    // Nobody answered yet, and an unsigned no has no digest to match.
    let mut task = g.start(2, CancellationToken::new());
    let shown = any_notice(&mut task, &mut *phone).await;
    any_notice(&mut task, &mut *app).await;
    relay(&g, &service_push(recorded!("counted-no"), g.f.phone)).await;
    assert_eq!(g.f.answer(unsigned(&shown)).await, json!({}));
    any_reply(task).await;
    assert_eq!(notice(&mut *phone).await["ended"], "answered");
    assert_eq!(notice(&mut *app).await["ended"], "withdrawn");
    relay(&g, &service_push(recorded!("counted-no"), g.f.phone)).await;

    // The app was asked as well, but the phone's answer settled the request.
    let mut task = g.start(1, CancellationToken::new());
    let shown = any_notice(&mut task, &mut *phone).await;
    any_notice(&mut task, &mut *app).await;
    let answer = signed(&shown, Answer::Approve, &g.f.key);
    assert_eq!(g.f.answer(answer.clone()).await, json!({}));
    any_reply(task).await;
    assert_eq!(notice(&mut *phone).await["ended"], "answered");
    assert_eq!(notice(&mut *app).await["ended"], "withdrawn");
    let counted = service_push(recorded!("counted-yes"), g.f.phone);
    let mut other = service_push(recorded!("waiting-key"), g.f.phone);
    relay(&g, &other).await;
    relay(&g, &service_push(recorded!("counted-yes"), g.app)).await;
    no_presence_notice(&mut *phone).await;
    no_presence_notice(&mut *app).await;

    // The reply to the answer was lost. Another signature of the same yes is
    // accepted again, and the verdict is still about the first one.
    let der = |signature: &str| STANDARD.decode(signature).unwrap();
    let mut second = answer.clone();
    let first = Signature::from_der(&der(answer["signature"].as_str().unwrap())).unwrap();
    let (r, s) = (first.r(), first.s());
    let mirrored = Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
    second["signature"] = STANDARD.encode(mirrored.to_der()).into();
    assert_ne!(answer_sha256(&second), answer_sha256(&answer));
    assert_eq!(g.f.answer(second).await, json!({}));
    relay(&g, &counted).await;
    let told = notice(&mut *phone).await;
    assert_eq!(
        told["result"],
        json!({"counted": true, "answer_sha256": answer_sha256(&answer)})
    );

    relay(&g, &counted).await;
    other["request_id"] = counted["request_id"].clone();
    relay(&g, &other).await;
    no_presence_notice(&mut *phone).await;
    no_presence_notice(&mut *app).await;
    let mut again = results_watch(&g, g.f.phone, &json!({"results":true,"marks":true})).await;
    assert_eq!(notice(&mut *again).await, told);
    assert_eq!(notice(&mut *again).await, replayed());
    assert_eq!(g.f.answer(answer).await, json!({}));
}

#[tokio::test]
async fn a_new_watch_gets_the_latest_verdicts_and_a_full_one_ends_as_lagged() {
    let g = AnyFixture::new();
    let params = json!({"results":true,"marks":true});
    let mut slow = results_watch(&g, g.f.phone, &params).await;
    assert_eq!(notice(&mut *slow).await, replayed());
    let first = 1;
    let last = first + MAX_KEPT_ANSWERS as u64;
    for id in first..=last {
        phone_approves(&g, id, &mut *slow).await;
        if id == last {
            let state = g.f.registry.state.lock().unwrap();
            let sender = &state.watches[0].sender;
            while sender.try_send(b"{}".to_vec()).is_ok() {}
        }
        let mut push = service_push(recorded!("counted-yes"), g.f.phone);
        push["request_id"] = format!("{id:032x}").into();
        relay(&g, &push).await;
        if id != last {
            assert_eq!(notice(&mut *slow).await["request_id"], push["request_id"]);
        }
    }
    while let Some(bytes) = tokio::time::timeout(WAIT, slow.next()).await.unwrap() {
        assert_eq!(bytes, b"{}");
    }
    assert!(matches!(slow.closed().await, ModuleWatchEnd::Backpressure));

    let mut again = results_watch(&g, g.f.phone, &params).await;
    for id in first + 1..=last {
        let shown = notice(&mut *again).await;
        assert_eq!(shown["request_id"], format!("{id:032x}"));
        assert_eq!(shown["result"]["counted"], true);
    }
    assert_eq!(notice(&mut *again).await, replayed());

    let mut plain = marks_watch(&g, json!({"marks":true})).await;
    assert_eq!(notice(&mut *plain).await, replayed());
    let candidates =
        g.f.registry
            .store
            .presence_candidates(Some(g.f.phone))
            .unwrap();
    assert!(!candidates[0].opted_in, "results ask for no question");
    assert_eq!(candidates[0].review_cap, None);
}

#[tokio::test]
async fn presence_result_vectors_match_production() {
    use crate::approval_public_key::fixture as rsa;

    static NOW: AtomicU64 = AtomicU64::new(REVIEW_TEST_NOW);
    let mut g = AnyFixture::new();
    g.f.configure(|registry| {
        registry.now_ms = || NOW.load(Ordering::Relaxed);
        registry.request_ref_key = [0x42; 32];
    });
    g.vouch(rsa::SPKI);
    let plain = json!({"any_device":true,"reviews":true,"marks":true});
    let with = json!({"any_device":true,"reviews":true,"marks":true,"results":true});
    let mut phone = results_watch(&g, g.f.phone, &with).await;
    let mut app = results_watch(&g, g.app, &with).await;
    let mut without = results_watch(&g, g.f.phone, &plain).await;
    for watch in [&mut phone, &mut app, &mut without] {
        assert_eq!(notice(&mut **watch).await, replayed());
    }

    enum Task {
        Device(tokio::task::JoinHandle<PresenceReply>),
        Any(tokio::task::JoinHandle<RequestResult>),
        Review(ReviewTask),
    }
    let mut unknown: Value = serde_json::from_str(recorded!("waiting-key")).unwrap();
    unknown["request_id"] = format!("{:032x}", 6).into();
    unknown["causes"][0]["code"] = "example_future_cause".into();
    let unknown = unknown.to_string();
    let mut answers = Vec::new();
    for (id, name, recording) in [
        (1, "counted_yes", recorded!("counted-yes")),
        (2, "counted_no", recorded!("counted-no")),
        (3, "waiting_key_rsa", recorded!("waiting-key")),
        (4, "invalid_proof_review", recorded!("invalid-proof")),
        (
            5,
            "answered_elsewhere_review",
            recorded!("answered-elsewhere"),
        ),
        (6, "unknown_cause", unknown.as_str()),
    ] {
        NOW.store(REVIEW_TEST_NOW + id * 1_000, Ordering::Relaxed);
        let cancel = CancellationToken::new();
        // Whom the request is for: this phone, any device, or a review for
        // any device or this phone.
        let task = match id {
            2 | 3 => Task::Any(g.start_named(id, "Example Computer", cancel)),
            4 => Task::Review(start_review(&g, review_request(id, None, None), cancel)),
            5 => {
                let device = Some(g.f.phone.fingerprint());
                Task::Review(start_review(&g, review_request(id, device, None), cancel))
            }
            _ => Task::Device(g.f.start(g.f.req(id), cancel)),
        };
        let shared = matches!(id, 2..=4);
        let on_phone = notice(&mut *phone).await;
        assert_eq!(notice(&mut *without).await, on_phone);
        let on_app = match shared {
            true => Some(notice(&mut *app).await),
            false => None,
        };

        let app_answers = id == 3;
        let (winner, shown, answer) = if app_answers {
            let shown = on_app.unwrap();
            let statement = statement_from_notice(&shown, Answer::Approve);
            let signature = STANDARD.encode(rsa::sign(statement.as_bytes(), false));
            let answer = json!({"request_id": shown["request_id"], "statement": statement,
                "signature": signature});
            (g.app, shown, answer)
        } else {
            let decision = if id == 2 {
                Answer::Decline
            } else {
                Answer::Approve
            };
            let answer = signed(&on_phone, decision, &g.f.key);
            (g.f.phone, on_phone, answer)
        };
        let push = service_push(recording, winner);
        assert_eq!(push["request_id"], shown["request_id"]);
        // The service sends its verdict as soon as it has the answer, which
        // can be before the device gets the reply to its own call.
        let (accepted, ()) = tokio::join!(
            async {
                let answered = if app_answers {
                    g.answer_app(answer.clone()).await
                } else {
                    g.f.answer(answer.clone()).await
                };
                answered
            },
            async {
                match task {
                    Task::Device(task) => {
                        assert_eq!(reply(task).await.outcome, PresenceOutcome::Verified);
                    }
                    Task::Any(task) => {
                        assert_eq!(any_reply(task).await.device, Some(winner));
                    }
                    Task::Review(task) => {
                        assert_eq!(join_review(task).await["outcome"], "verified");
                    }
                }
                relay(&g, &push).await;
            }
        );
        assert_eq!(accepted, json!({}));

        let (own, other) = if app_answers {
            (&mut app, &mut phone)
        } else {
            (&mut phone, &mut app)
        };
        let closed = notice(&mut **own).await;
        assert_eq!(closed["ended"], "answered");
        assert!(closed.get("result").is_none());
        let told = tokio::time::timeout(WAIT, own.next())
            .await
            .unwrap()
            .unwrap();
        let causes = if push["counted"] == true {
            String::new()
        } else {
            let cause = &push["causes"][0];
            format!(
                r#","causes":[{{"module":"subc","group":{},"code":{}}}]"#,
                cause["group"], cause["code"]
            )
        };
        assert_eq!(
            String::from_utf8(told.clone()).unwrap(),
            format!(
                r#"{{"request_id":{},"ended":"answered","result":{{"counted":{},"answer_sha256":"{}"{causes}}}}}"#,
                push["request_id"],
                push["counted"],
                answer_sha256(&answer)
            ),
            "{name}"
        );
        let elsewhere = match shared {
            true => {
                let withdrawn = notice(&mut **other).await;
                assert_eq!(withdrawn["ended"], "withdrawn");
                Some(withdrawn)
            }
            false => None,
        };
        no_presence_notice(&mut **other).await;
        let on_plain = notice(&mut *without).await;
        assert_eq!(
            Some(&on_plain),
            if app_answers {
                elsewhere.as_ref()
            } else {
                Some(&closed)
            }
        );
        no_presence_notice(&mut *without).await;

        let mut case = json!({
            "case": name,
            "key": if app_answers { "rsa-2048" } else { "p256" },
            "service_push": push,
            "answer": {"request": {"method": ANSWER, "params": answer}, "reply": accepted},
            "answer_sha256": answer_sha256(&answer),
            "notices": [shown, closed, serde_json::from_slice::<Value>(&told).unwrap()],
        });
        if let Some(elsewhere) = elsewhere {
            case["other_device_notice"] = elsewhere;
        }
        answers.push(case);
    }

    let replay = async |params: &Value| {
        let mut watch = results_watch(&g, g.f.phone, params).await;
        let mut notices = Vec::new();
        while notices.last() != Some(&replayed()) {
            notices.push(notice(&mut *watch).await);
        }
        no_presence_notice(&mut *watch).await;
        notices
    };
    let reconnected = replay(&with).await;
    let expected: Vec<_> = answers
        .iter()
        .filter(|case| case["key"] == "p256")
        .map(|case| case["notices"][2].clone())
        .chain([replayed()])
        .collect();
    assert_eq!(reconnected, expected);
    assert_eq!(replay(&plain).await, [replayed()]);
    NOW.store(REVIEW_TEST_NOW + 127_000, Ordering::Relaxed);
    let too_late = replay(&with).await;
    assert_eq!(too_late, [replayed()]);

    let request = json!({"method": WATCH, "params": with});
    let vectors = json!({
        "version": "presence-result-v1",
        "hello_feature": fed_core::session::FEATURE_PRESENCE_RESULT_V1,
        "service_capability": subc_protocol::session::PRESENCE_RESULT_CAPABILITY,
        "watch": request,
        "answers": answers,
        "reconnect": {"request": request, "notices": reconnected},
        "reconnect_after_120_seconds": {"request": request, "notices": too_late},
        "public_keys": {
            "p256_sec1_hex": hex::encode(g.f.key.verifying_key().to_encoded_point(false).as_bytes()),
            "rsa_spki_hex": hex::encode(rsa::SPKI),
        },
    });
    let bytes = format!("{}\n", serde_json::to_string_pretty(&vectors).unwrap());
    if let Some(output) = std::env::var_os("PRESENCE_RESULT_VECTOR_OUTPUT") {
        let output = PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), &bytes).unwrap();
    } else {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/presence-result-v1/cases.json");
        assert_eq!(std::fs::read(path).unwrap(), bytes.as_bytes());
    }
}

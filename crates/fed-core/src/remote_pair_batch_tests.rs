use std::{collections::BTreeMap, fs, path::PathBuf};

use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::*;
use crate::remote_pair as rp;

const BATCH: BatchId = LowerHex([0x42; 16]);
const DEVICE_KEY: Key = LowerHex([0x80; 32]);
const REQUEST: RequestId = LowerHex([0x23; 16]);
const CONFIRMER: Key = LowerHex([0x61; 32]);
const RELAY: u8 = 0x10;
const DESKTOP: u8 = 0x20;
const OFFICE: u8 = 0x30;
const LAPTOP: u8 = 0x40;

fn fingerprint(key: Key) -> Fingerprint {
    LowerHex(Sha256::digest(key.0)[..16].try_into().unwrap())
}

fn device(class: Class) -> Device {
    Device {
        fingerprint: fingerprint(DEVICE_KEY),
        name: match class {
            Class::Phone => "Example phone",
            Class::App => "Example desktop app",
        }
        .into(),
        class,
    }
}

fn target(key_byte: u8, state: TargetState) -> DeviceTarget {
    use TargetState::*;
    let target_key = LowerHex([key_byte; 32]);
    let binding = matches!(
        state,
        Opened | Matched | Granted | NotGranted | Expired | Mismatch | ResultUnknown
    );
    let window_id = binding.then_some(LowerHex([key_byte; 16]));
    let generation = binding.then_some(Generation(NonZeroU64::new(u64::from(key_byte)).unwrap()));
    let verdict = matches!(state, Matched | Granted | ResultUnknown).then(|| Verdict {
        result: VerdictResult::Matched,
        window_id: window_id.unwrap(),
        generation: generation.unwrap(),
        transcript_hash: transcript(key_byte),
    });
    DeviceTarget {
        fingerprint: fingerprint(target_key),
        name: match key_byte {
            RELAY => "Relay-only VM",
            DESKTOP => "Example desktop",
            OFFICE => "Office Linux",
            LAPTOP => "Example laptop",
            _ => panic!("unnamed sample target"),
        }
        .into(),
        target_key,
        state,
        code: match state {
            Skipped => Some(TargetCode::NotAllowed),
            NotGranted => Some(TargetCode::Failed),
            Expired => Some(TargetCode::Expired),
            _ => None,
        },
        window_id,
        generation,
        verdict,
    }
}

fn transcript(key_byte: u8) -> TranscriptHash {
    let target_key = [key_byte; 32];
    let binding = rp::Binding {
        window: rp::Window {
            id: [key_byte; 16],
            generation: NonZeroU64::new(u64::from(key_byte)).unwrap(),
        },
        class: rp::Class::Phone,
        confirmer_key: CONFIRMER.0,
        confirmer_name: rp::ConfirmerName::new("Example confirmer".into()).unwrap(),
    };
    let exchange = rp::Exchange {
        binding: &binding,
        device_key: &DEVICE_KEY.0,
        target_key: &target_key,
        mode: if key_byte == RELAY {
            rp::Mode::TargetRelay
        } else {
            rp::Mode::Direct
        },
        handshake_hash: &[0x51; 32],
    };
    let ni = [0x52; 32];
    let nr = [0x53; 32];
    LowerHex(exchange.transcript_hash(&exchange.commitment(&ni), &nr, &ni))
}

fn offered(key_byte: u8) -> OfferedTarget {
    let t = target(key_byte, TargetState::Waiting);
    OfferedTarget {
        target_key: t.target_key,
        name: t.name,
        short_fp: LowerHex(t.fingerprint.0[..4].try_into().unwrap()),
    }
}

fn watch_states(
    state: BatchState,
    outcome: Option<BatchOutcome>,
    targets: Vec<DeviceTarget>,
) -> (BatchWatchReply, OfferWatchReply) {
    let device = device(Class::Phone);
    let local = BatchWatchReply {
        batch_id: BATCH,
        state,
        outcome,
        device: device.clone(),
        targets: targets
            .iter()
            .map(|t| LocalTarget {
                fingerprint: t.fingerprint,
                name: t.name.clone(),
                target_key: t.target_key,
                state: t.state,
                code: t.code,
            })
            .collect(),
    };
    (
        local,
        OfferWatchReply {
            batch_id: BATCH,
            state,
            outcome,
            device,
            targets,
        },
    )
}

fn report(key_byte: u8) -> OfferReportParams {
    let child = target(key_byte, TargetState::Opened);
    OfferReportParams {
        batch_id: BATCH,
        target_key: child.target_key,
        window_id: child.window_id.unwrap(),
        generation: child.generation.unwrap(),
        transcript_hash: transcript(key_byte),
        capability: None,
    }
}

fn accept(targets: &[u8], excluded: &[(u8, ExclusionReason)]) -> OfferAcceptParams {
    OfferAcceptParams {
        batch_id: BATCH,
        targets: targets.iter().map(|b| LowerHex([*b; 32])).collect(),
        excluded: excluded
            .iter()
            .map(|(b, reason)| ExcludedTarget {
                target_key: LowerHex([*b; 32]),
                reason: *reason,
            })
            .collect(),
        capability: None,
    }
}

fn val(value: impl Serialize) -> Value {
    serde_json::to_value(value).unwrap()
}

fn altered(base: &Value, pointer: &str, replacement: impl Serialize) -> Value {
    let mut payload = base.clone();
    if let Some(slot) = payload.pointer_mut(pointer) {
        *slot = val(replacement);
    } else {
        let (parent, field) = pointer.rsplit_once('/').unwrap();
        payload
            .pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(field.into(), val(replacement));
    }
    payload
}

fn valid(payload: impl Serialize) -> Value {
    json!({"payload": payload})
}

fn invalid(payload: Value, error: &str) -> Value {
    json!({"payload": payload, "error_contains": error})
}

fn operations() -> Value {
    let capability = Capability(LowerHex([0xca; 32]));
    let local_open = val(BatchOpenParams::LocalApp(LocalAppOpenParams {
        device_key: DEVICE_KEY,
        request_id: REQUEST,
        window_id: None,
        added: None,
        computer: None,
    }));
    let paired_open = BatchOpenParams::PairedDevice(PairedDeviceOpenParams {
        device: fingerprint(DEVICE_KEY),
        confirm: None,
    });
    let confirmed_open = BatchOpenParams::PairedDevice(PairedDeviceOpenParams {
        device: fingerprint(DEVICE_KEY),
        confirm: Some(LowerHex([0x61; 16])),
    });
    let typed_detail = TypedConfirmationDetail {
        summary: format!("Pair \"Example phone\" (ios, key {}) with these computers, each with its standard phone access? \"Relay-only VM\" (key {}). Its vault actions wait for confirmation on each computer.",
            &hex::encode(fingerprint(DEVICE_KEY).0)[..8], hex::encode(offered(RELAY).short_fp.0)),
        confirm: LowerHex([0x61; 16]),
    };
    let local_reply = val(BatchOpenReply::LocalApp(LocalAppOpenReply {
        batch_id: BATCH,
        device: device(Class::App),
        targets: vec![offered(RELAY)],
        request_id: REQUEST,
        capability: capability.clone(),
        confirmer_key: CONFIRMER,
    }));
    let paired_reply = BatchOpenReply::PairedDevice(PairedDeviceOpenReply {
        batch_id: BATCH,
        device: device(Class::Phone),
        targets: vec![offered(RELAY)],
    });
    let by_id = val(BatchIdParams { batch_id: BATCH });
    let empty = val(EmptyReply {});
    let (c_watch, d_watch) = watch_states(
        BatchState::Pairing,
        None,
        vec![target(RELAY, TargetState::Matched)],
    );
    let c_watch = val(c_watch);
    let d_watch = val(d_watch);
    let local_offer_watch = val(OfferWatchParams {
        capability: Some(capability.clone()),
    });
    let paired_offer_watch = val(OfferWatchParams { capability: None });
    let paired_offer_accept = val(accept(
        &[RELAY],
        &[(DESKTOP, ExclusionReason::KeyDisagrees)],
    ));
    let local_offer_accept = OfferAcceptParams {
        capability: Some(capability.clone()),
        ..accept(&[RELAY], &[])
    };
    let paired_offer_report = val(report(RELAY));
    let local_offer_report = OfferReportParams {
        capability: Some(capability),
        ..report(RELAY)
    };
    let ceiling = accept(&(1..=16).collect::<Vec<_>>(), &[]);
    let over_ceiling = (1..=17).map(|b| LowerHex([b; 32])).collect::<Vec<_>>();
    let named_refusals = val([
        NamedBatchRefusal::BadRequest,
        NamedBatchRefusal::NotAuthorized,
        NamedBatchRefusal::NotFound,
    ]);

    json!({
        "callosum.remote_pairing_batch_open": {
            "requests": [valid(&local_open), valid(paired_open), valid(confirmed_open),
                invalid(altered(&local_open, "/request_id", "bad"), "did not match any variant"),
                invalid(altered(&local_open, "/operator_app", "alfonso-desktop"), "did not match any variant")],
            "replies": [valid(&local_reply), valid(paired_reply),
                invalid(altered(&local_reply, "/capability", "CA".repeat(32)), "did not match any variant"),
                invalid(altered(&local_reply, "/confirmer_key", "ab".repeat(31)), "did not match any variant")],
            "refusals": [BatchOpenRefusal::BadRequest, BatchOpenRefusal::NotAuthorized,
                BatchOpenRefusal::NotAccountDevice, BatchOpenRefusal::NotPaired,
                BatchOpenRefusal::ClassNotAllowed, BatchOpenRefusal::DeviceUnavailable,
                BatchOpenRefusal::LimitsUnsupported, BatchOpenRefusal::Busy,
                BatchOpenRefusal::TypedConfirmationRequired, BatchOpenRefusal::ConfirmationStale,
                BatchOpenRefusal::PromptTooLong],
            "typed_confirmation_required": {"code": BatchOpenRefusal::TypedConfirmationRequired,
                "detail": typed_detail}
        },
        "callosum.remote_pairing_batch_watch": {
            "requests": [valid(&by_id),
                invalid(altered(&by_id, "/batch_id", "ab".repeat(15)), "32 lowercase hex")],
            "replies": [valid(&c_watch),
                invalid(altered(&c_watch, "/targets/0/verdict", &d_watch["targets"][0]["verdict"]), "unknown field `verdict`"),
                invalid(altered(&c_watch, "/targets/0/window_id", &d_watch["targets"][0]["window_id"]), "unknown field `window_id`"),
                invalid(altered(&c_watch, "/targets/0/generation", "16"), "unknown field `generation`"),
                invalid(altered(&c_watch, "/state", "unknown"), "unknown variant `unknown`"),
                invalid(altered(&c_watch, "/outcome", "completed"), "required exactly when state is ended")],
            "refusals": named_refusals
        },
        "callosum.remote_pairing_batch_cancel": {
            "requests": [valid(&by_id), invalid(json!([BATCH]), "a closed object")],
            "replies": [valid(&empty), invalid(altered(&empty, "/cancelled", true), "unknown field `cancelled`")],
            "refusals": named_refusals
        },
        "callosum.remote_pairing_offer_watch": {
            "requests": [valid(&local_offer_watch), valid(&paired_offer_watch),
                invalid(altered(&local_offer_watch, "/capability", "ca".repeat(31)), "64 lowercase hex"),
                invalid(altered(&paired_offer_watch, "/capability", Value::Null), "expected a string")],
            "replies": [valid(&d_watch),
                invalid(altered(&d_watch, "/state", "confirming"), "cannot show confirming"),
                invalid(altered(&d_watch, "/targets/0/state", "failed"), "unknown variant `failed`"),
                invalid(altered(&d_watch, "/targets/0/verdict/result", "mismatch"), "unknown variant `mismatch`"),
                invalid(altered(&d_watch, "/targets/0/verdict/generation", "17"), "verdict must bind to the target window"),
                invalid(altered(&d_watch, "/targets/0/code", "no_permission"), "unknown variant `no_permission`")],
            "refusals": [OfferWatchRefusal::BadRequest, OfferWatchRefusal::NotAuthorized]
        },
        "callosum.remote_pairing_offer_accept": {
            "requests": [valid(&paired_offer_accept), valid(local_offer_accept), valid(ceiling),
                valid(accept(&[], &[(RELAY, ExclusionReason::AlreadyPaired)])),
                invalid(altered(&paired_offer_accept, "/excluded/0/reason", "other"), "unknown variant `other`"),
                invalid(altered(&paired_offer_accept, "/excluded/0/target_key", LowerHex([RELAY; 32])), "target keys must be distinct"),
                invalid(altered(&paired_offer_accept, "/targets", over_ceiling), "at most 16 targets")],
            "replies": [valid(&empty), invalid(altered(&empty, "/accepted", true), "unknown field `accepted`")],
            "refusals": named_refusals
        },
        "callosum.remote_pairing_offer_report": {
            "requests": [valid(&paired_offer_report), valid(local_offer_report),
                invalid(altered(&paired_offer_report, "/generation", "016"), "canonical positive u64 string"),
                invalid(altered(&paired_offer_report, "/generation", 16), "expected a string"),
                invalid(altered(&paired_offer_report, "/window_id", "f".repeat(64)), "32 lowercase hex"),
                invalid(altered(&paired_offer_report, "/transcript_hash", "B".repeat(64)), "64 lowercase hex")],
            "replies": [valid(&empty),
                invalid(altered(&empty, "/verdict", &d_watch["targets"][0]["verdict"]), "unknown field `verdict`")],
            "refusals": named_refusals
        }
    })
}

fn step(
    event: &str,
    state: BatchState,
    outcome: Option<BatchOutcome>,
    targets: Vec<DeviceTarget>,
    seen_by_d: bool,
) -> Value {
    let (c, d) = watch_states(state, outcome, targets);
    let mut result = json!({"event": event, "c_watch": c});
    if seen_by_d {
        result["d_watch"] = val(d);
    }
    result
}

fn frame(value: rp::Frame) -> Value {
    serde_json::from_str(&value.header()).unwrap()
}

fn granted(key_byte: u8) -> Value {
    frame(rp::Frame::Result(rp::Outcome::Granted {
        target_key: [key_byte; 32],
        machine_id: Some([0x41; 16]),
    }))
}

fn sequences() -> BTreeMap<&'static str, Value> {
    use BatchOutcome::{Cancelled, Completed};
    use BatchState::*;
    use TargetState::*;

    let mut cases = BTreeMap::new();
    let opened = target(RELAY, Opened);
    let pending = target(RELAY, Waiting);
    let matched = target(RELAY, Matched);
    let mut skipped = target(RELAY, Skipped);
    skipped.code = Some(TargetCode::Declined);
    cases.insert(
        "prompt-01-confirming.json",
        step(
            "C shows the system prompt. No offer or child open exists.",
            Confirming,
            None,
            vec![pending.clone()],
            false,
        ),
    );
    cases.insert(
        "prompt-02-declined.json",
        step(
            "The prompt is declined. No offer was published and no child was opened.",
            Ended,
            Some(BatchOutcome::Declined),
            vec![skipped],
            false,
        ),
    );

    let mut offer = step(
        "After C's approval, D receives the frozen offer. T is lower-key and relay-only.",
        Offered,
        None,
        vec![pending.clone()],
        true,
    );
    offer["device_key"] = val(DEVICE_KEY);
    offer["mode"] =
        val(rp::mode(rp::Leg::Relay, &DEVICE_KEY.0, &opened.target_key.0).unwrap() as u8);
    cases.insert("relay-01-offered.json", offer);
    let mut ready = step(
        "D allocates the pending start before calling accept. C has not opened T yet.",
        Pairing,
        None,
        vec![pending.clone()],
        true,
    );
    ready["accept"] = val(accept(&[RELAY], &[]));
    ready["pending"] = val([opened.target_key]);
    cases.insert("relay-02-ready.json", ready);
    cases.insert(
        "relay-03-opened.json",
        step(
            "C opens T. T initiates the mode-02 relay, which finds D's pending start.",
            Pairing,
            None,
            vec![opened.clone()],
            true,
        ),
    );
    let mut equality = step(
        "The full digests agree. D checks its verdict and records a receipt before sending match.",
        Pairing,
        None,
        vec![matched.clone()],
        true,
    );
    equality["report"] = val(report(RELAY));
    equality["receipts"] = val([opened.target_key]);
    cases.insert("relay-04-matched.json", equality);
    let mut result = step("C sees done: granted. D gets its own grant after the recorded match and pins the same T key.", Ended, Some(Completed), vec![target(RELAY, Granted)], true);
    result["frame"] = granted(RELAY);
    result["pinned"] = val([opened.target_key]);
    cases.insert("relay-05-granted.json", result);

    cases.insert(
        "mismatch-01-opened.json",
        step(
            "The admitted children have independent windows. One T refused open.",
            Pairing,
            None,
            vec![
                opened.clone(),
                target(DESKTOP, Opened),
                target(OFFICE, Opened),
                target(LAPTOP, Skipped),
            ],
            true,
        ),
    );
    cases.insert("mismatch-02-isolated.json", step("The relay child's bound transcript hashes differ. C cancels only it and both devices alert; the other children continue.", Pairing, None, vec![target(RELAY, Mismatch), target(DESKTOP, Matched), target(OFFICE, Opened), target(LAPTOP, Skipped)], true));
    cases.insert(
        "mismatch-03-completed.json",
        step(
            "The two other open children both grant. The open refusal remains skipped.",
            Ended,
            Some(Completed),
            vec![
                target(RELAY, Mismatch),
                target(DESKTOP, Granted),
                target(OFFICE, Granted),
                target(LAPTOP, Skipped),
            ],
            true,
        ),
    );
    cases.insert("not-granted.json", step("T ends an opened child without a grant or a typed refusal. C reports fed_pairing_failed.", Ended, Some(Completed), vec![target(OFFICE, NotGranted)], true));

    cases.insert(
        "registry-01-offered.json",
        step(
            "C offers both keys. D's own signed mirror does not list the desktop key.",
            Offered,
            None,
            vec![pending.clone(), target(DESKTOP, Waiting)],
            true,
        ),
    );
    let mut filtered = step(
        "D excludes the missing key. Both devices alert. No open or dial for that key occurs.",
        Pairing,
        None,
        vec![pending.clone(), target(DESKTOP, KeyDisagrees)],
        true,
    );
    filtered["accept"] = val(accept(
        &[RELAY],
        &[(DESKTOP, ExclusionReason::KeyDisagrees)],
    ));
    cases.insert("registry-02-excluded.json", filtered);

    cases.insert(
        "early-grant-01-opened.json",
        step(
            "D binds T's window but has not completed its local match.",
            Pairing,
            None,
            vec![opened.clone()],
            true,
        ),
    );
    let mut early = step("A right-key granted arrives before D's local match. D does not pin or write a match receipt.", Pairing, None, vec![opened.clone()], true);
    early["frame"] = granted(RELAY);
    early["pinned"] = json!([]);
    early["receipts"] = json!([]);
    cases.insert("early-grant-02-ignored.json", early);

    cases.insert(
        "wrong-session-01-opened.json",
        step(
            "The child is bound to the relay target's current C–T session.",
            Pairing,
            None,
            vec![opened.clone()],
            true,
        ),
    );
    let attempt = rp::Attempt {
        window: rp::Window {
            id: opened.window_id.unwrap().0,
            generation: opened.generation.unwrap().0,
        },
        transcript_hash: transcript(RELAY).0,
    };
    let mut wrong = step("A code with the child's tuple arrives on a different T session. C ignores it without latching.", Pairing, None, vec![opened.clone()], true);
    wrong["frame"] = frame(rp::Frame::Code {
        attempt,
        code: rp::code(&attempt.transcript_hash),
    });
    wrong["authenticated_sender_key"] = val(LowerHex([DESKTOP; 32]));
    cases.insert("wrong-session-02-ignored.json", wrong);
    let mut stale = step("A code for an older generation arrives on the same T session. It also cannot populate the latch.", Pairing, None, vec![opened.clone()], true);
    let old = rp::Attempt {
        window: rp::Window {
            generation: NonZeroU64::new(1).unwrap(),
            ..attempt.window
        },
        ..attempt
    };
    stale["frame"] = frame(rp::Frame::Code {
        attempt: old,
        code: rp::code(&old.transcript_hash),
    });
    stale["authenticated_sender_key"] = val(opened.target_key);
    cases.insert("wrong-session-03-stale.json", stale);
    cases.insert(
        "wrong-session-04-matched.json",
        step(
            "The current code on the bound session and the valid report still match.",
            Pairing,
            None,
            vec![matched.clone()],
            true,
        ),
    );

    cases.insert(
        "channel-loss-01-pairing.json",
        step(
            "D is live on C. One child has matched; the other is open and unconfirmed.",
            Pairing,
            None,
            vec![matched, target(DESKTOP, Opened)],
            true,
        ),
    );
    cases.insert("channel-loss-02-disconnected.json", step("D's channel to C is lost. C cancels the unconfirmed child and does not send any further state to D.", Pairing, None, vec![target(RELAY, Matched), target(DESKTOP, Expired)], false));
    cases.insert("channel-loss-03-ended.json", step("C loses the confirmed child's session without observing a terminal result. No successor D session resumes the batch.", Ended, Some(Cancelled), vec![target(RELAY, ResultUnknown), target(DESKTOP, Expired)], false));
    cases.insert("result-unknown.json", step("C lost a confirmed T session before a terminal result, but D's watch channel is still live.", Ended, Some(Completed), vec![target(RELAY, ResultUnknown)], true));

    cases.insert("already-paired-01-offered.json", step("C offers two targets; D already pins one and has a Check status receipt for the other.", Offered, None, vec![pending, target(DESKTOP, Waiting)], true));
    let mut excluded = step("D accepts no starts and accounts for both exclusions. Neither an existing pin nor a stored receipt is changed.", Ended, Some(BatchOutcome::Declined), vec![target(RELAY, AlreadyPaired), target(DESKTOP, AlreadyPaired)], true);
    excluded["accept"] = val(accept(
        &[],
        &[
            (RELAY, ExclusionReason::AlreadyPaired),
            (DESKTOP, ExclusionReason::AlreadyPaired),
        ],
    ));
    excluded["pinned"] = val([opened.target_key]);
    excluded["receipts"] = val([LowerHex([DESKTOP; 32])]);
    cases.insert("already-paired-02-excluded.json", excluded);

    let mut partial = step("The person unticks one otherwise eligible computer. Only the accepted computer gets a pending start.", Pairing, None, vec![target(RELAY, Waiting), target(DESKTOP, TargetState::Declined)], true);
    partial["accept"] = val(accept(&[RELAY], &[(DESKTOP, ExclusionReason::Declined)]));
    partial["pending"] = val([LowerHex([RELAY; 32])]);
    cases.insert("declined-01-partial.json", partial);
    let mut full = step("The person chooses Not now. Both keys were eligible, so neither gets a pending start and the batch ends immediately.", Ended, Some(BatchOutcome::Declined), vec![target(RELAY, TargetState::Declined), target(DESKTOP, TargetState::Declined)], true);
    full["accept"] = val(accept(
        &[],
        &[
            (RELAY, ExclusionReason::Declined),
            (DESKTOP, ExclusionReason::Declined),
        ],
    ));
    cases.insert("declined-02-not-now.json", full);

    let mut lost_grant = step("C saw T's done: granted, but D lost its separate grant result after matching. D stays unpinned and offers Check status instead of restarting.", Ended, Some(Completed), vec![target(RELAY, Granted)], true);
    lost_grant["pinned"] = json!([]);
    lost_grant["receipts"] = val([opened.target_key]);
    cases.insert("lost-grant.json", lost_grant);
    cases
}

fn assert_round_trip<T: DeserializeOwned + Serialize>(payload: &Value, label: &str) {
    let decoded: T = serde_json::from_slice(&serde_json::to_vec(payload).unwrap())
        .unwrap_or_else(|e| panic!("{label}: {e}"));
    assert_eq!(&val(decoded), payload, "{label}");
}

fn assert_examples<T: DeserializeOwned + Serialize>(examples: &Value, label: &str) {
    let mut valid = 0;
    let mut invalid = 0;
    for (i, example) in examples.as_array().unwrap().iter().enumerate() {
        let payload = &example["payload"];
        let label = format!("{label} example {i}");
        if let Some(expected) = example["error_contains"].as_str() {
            let Err(error) = serde_json::from_slice::<T>(&serde_json::to_vec(payload).unwrap())
            else {
                panic!("{label} unexpectedly decoded: {payload}");
            };
            assert!(
                error.to_string().contains(expected),
                "{label}: expected {expected:?}, got {error}"
            );
            invalid += 1;
        } else {
            assert_round_trip::<T>(payload, &label);
            valid += 1;
        }
    }
    assert!(valid > 0 && invalid > 0, "{label}");
}

fn check_operations(vector: &Value) {
    macro_rules! op {
        ($suffix:literal, $params:ty, $reply:ty, $refusal:ty) => {{
            let name = concat!("callosum.remote_pairing_", $suffix);
            let op = &vector[name];
            assert_examples::<$params>(&op["requests"], concat!($suffix, " request"));
            assert_examples::<$reply>(&op["replies"], concat!($suffix, " reply"));
            for refusal in op["refusals"].as_array().unwrap() {
                assert_round_trip::<$refusal>(refusal, name);
            }
            assert!(
                serde_json::from_str::<$refusal>(r#""fed_unknown""#).is_err(),
                "{name}"
            );
        }};
    }

    assert_eq!(vector.as_object().unwrap().len(), 6);
    op!(
        "batch_open",
        BatchOpenParams,
        BatchOpenReply,
        BatchOpenRefusal
    );
    let typed = &vector["callosum.remote_pairing_batch_open"]["typed_confirmation_required"];
    assert_round_trip::<BatchOpenRefusal>(&typed["code"], "typed confirmation code");
    assert_round_trip::<TypedConfirmationDetail>(&typed["detail"], "typed confirmation detail");
    op!(
        "batch_watch",
        BatchWatchParams,
        BatchWatchReply,
        NamedBatchRefusal
    );
    op!(
        "batch_cancel",
        BatchCancelParams,
        BatchCancelReply,
        NamedBatchRefusal
    );
    op!(
        "offer_watch",
        OfferWatchParams,
        OfferWatchReply,
        OfferWatchRefusal
    );
    op!(
        "offer_accept",
        OfferAcceptParams,
        OfferAcceptReply,
        NamedBatchRefusal
    );
    op!(
        "offer_report",
        OfferReportParams,
        OfferReportReply,
        NamedBatchRefusal
    );
}

fn check_step(name: &str, step: &Value) {
    assert!(!step["event"].as_str().unwrap().is_empty(), "{name}");
    assert_round_trip::<BatchWatchReply>(&step["c_watch"], name);
    if let Some(d) = step.get("d_watch") {
        assert_round_trip::<OfferWatchReply>(d, name);
    }
    for (key, payload) in step.as_object().unwrap() {
        match key.as_str() {
            "accept" => assert_round_trip::<OfferAcceptParams>(payload, name),
            "report" => assert_round_trip::<OfferReportParams>(payload, name),
            "device_key" | "authenticated_sender_key" => assert_round_trip::<Key>(payload, name),
            "pending" | "pinned" | "receipts" => assert_round_trip::<Vec<Key>>(payload, name),
            "frame" => {
                let bytes = serde_json::to_vec(payload).unwrap();
                let decoded = rp::Frame::decode_header(&bytes).unwrap();
                assert_eq!(&frame(decoded), payload, "{name}");
            }
            "mode" => assert_eq!(payload.as_u64(), Some(2), "{name}"),
            "event" | "c_watch" | "d_watch" => {}
            _ => panic!("{name} contains unverified sample field {key}"),
        }
    }
}

#[test]
fn remote_pair_batch_vectors() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (dir, regenerate) = match std::env::var_os("REMOTE_PAIR_BATCH_VECTOR_OUTPUT") {
        Some(path) => (root.join(path), true),
        None => (root.join("test-vectors/remote-pairing-batch-v1"), false),
    };
    if regenerate {
        fs::create_dir_all(&dir).unwrap();
    }

    let mut entries = sequences();
    entries.insert("operations.json", operations());
    let mut sums = String::new();
    for (name, value) in entries {
        let expected = format!("{}\n", serde_json::to_string_pretty(&value).unwrap());
        let path = dir.join(name);
        if regenerate {
            fs::write(&path, &expected).unwrap();
        }
        let actual = fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let decoded: Value = serde_json::from_slice(&actual).unwrap();
        if name == "operations.json" {
            check_operations(&decoded);
        } else {
            check_step(name, &decoded);
        }
        assert_eq!(
            actual,
            expected.as_bytes(),
            "{name} differs from the generator"
        );
        use std::fmt::Write;
        writeln!(&mut sums, "{:x}  {name}", Sha256::digest(&actual)).unwrap();
    }
    let sum_path = dir.join("SHA256SUMS");
    if regenerate {
        fs::write(&sum_path, &sums).unwrap();
    }
    assert_eq!(fs::read_to_string(sum_path).unwrap(), sums);
}

#[test]
fn remote_pair_batch_rejects_duplicate_members_and_non_objects() {
    let duplicate = format!(r#"{{"batch_id":"{BATCH:?}","batch_id":"{BATCH:?}"}}"#);
    let error = serde_json::from_str::<BatchIdParams>(&duplicate).unwrap_err();
    assert!(
        error.to_string().contains("duplicate field `batch_id`"),
        "{error}"
    );
    let duplicate_open = format!(r#"{{"device":"{BATCH:?}","device":"{BATCH:?}"}}"#);
    assert!(serde_json::from_str::<BatchOpenParams>(&duplicate_open).is_err());
    assert!(serde_json::from_str::<EmptyReply>("[]").is_err());
    assert!(serde_json::from_str::<OfferWatchParams>("[]").is_err());
    assert!(
        serde_json::from_str::<Device>(r#"["00000000000000000000000000000000","name","app"]"#)
            .is_err()
    );
}

#[test]
fn remote_pair_batch_declined_device_watch_cannot_show_a_match() {
    let (_, mut watch) = watch_states(
        BatchState::Ended,
        Some(BatchOutcome::Completed),
        vec![target(RELAY, TargetState::Matched)],
    );
    let mut wire = val(&watch);
    wire["outcome"] = json!("declined");
    assert!(serde_json::from_value::<OfferWatchReply>(wire).is_err());
    watch.outcome = Some(BatchOutcome::Declined);
    assert!(serde_json::to_vec(&watch).is_err());
}

#[test]
fn remote_pair_batch_does_not_encode_bad_watch_or_accept() {
    let (_, mut watch) = watch_states(
        BatchState::Pairing,
        None,
        vec![target(RELAY, TargetState::Matched)],
    );
    watch.targets[0].verdict = None;
    assert_eq!(
        serde_json::to_value(watch).unwrap_err().to_string(),
        "target state requires verdict"
    );

    let too_many = accept(
        &[1, 2, 3, 4, 5, 6, 7, 8, 9],
        &[
            (10, ExclusionReason::KeyDisagrees),
            (11, ExclusionReason::KeyDisagrees),
            (12, ExclusionReason::KeyDisagrees),
            (13, ExclusionReason::KeyDisagrees),
            (14, ExclusionReason::KeyDisagrees),
            (15, ExclusionReason::KeyDisagrees),
            (16, ExclusionReason::KeyDisagrees),
            (17, ExclusionReason::KeyDisagrees),
        ],
    );
    assert_eq!(
        serde_json::to_value(too_many).unwrap_err().to_string(),
        "at most 16 targets are allowed"
    );
}

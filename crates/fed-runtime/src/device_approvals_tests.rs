use super::*;
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Mutex,
};

const NOW: u64 = 4_000_000_000_000;
fn rows() -> Vec<Pending> {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/device-approval/responses.json"
    ))
    .unwrap();
    let mut v: EnrollmentView =
        serde_json::from_value(fixture["pending"]["enrollment"].clone()).unwrap();
    v.created_at_ms = NOW.to_string();
    v.activate_after_ms = (NOW + 172_800_000).to_string();
    v.device_name = "Office\u{200b} computer".into();
    let removal = RemovalView {
        removal_id: "01ARZ3NDEKTSV4RRFFQ69G5FAX".into(),
        account: v.account.clone(),
        target_roster: v.roster.clone(),
        target_device_id: v.device_id.clone(),
        target_approval_generation: "1".into(),
        target_approval_fingerprint: v.fingerprint.clone(),
        ed25519_pubkey_hex: v.ed25519_pubkey_hex.clone(),
        x25519_pubkey_hex: v.x25519_pubkey_hex.clone(),
        kind: "revoke".into(),
        device_name: "Old computer".into(),
        platform: "linux".into(),
        signin_method: "email".into(),
        created_at_ms: NOW.to_string(),
        execute_after_ms: (NOW + 172_800_000).to_string(),
        state: "pending".into(),
        state_version: "1".into(),
        automatic_hold: None,
        owner_fenced: false,
        external_cleanup_pending: false,
    };
    vec![Pending::Join(v), Pending::Removal(removal)]
}

/// A computer pair card: the same Connected Devices keys as the plain join, an account
/// machine key, and the pair approval fingerprint over all three.
fn pair_row() -> Pending {
    let Pending::Join(mut v) = rows().remove(0) else {
        unreachable!("the first fixture row is a join")
    };
    v.enrollment_id = "01ARZ3NDEKTSV4RRFFQ69G5FAY".into();
    v.roster = "pair".into();
    v.device_name = "Studio computer".into();
    v.automatic_hold = None;
    v.machine = Some(PairMachine {
        key_id: "01ARZ3NDEKTSV4RRFFQ69G5FAZ".into(),
        ed25519_pubkey_hex: "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
            .into(),
    });
    v.fingerprint = target_fingerprint_code(
        &v.roster,
        &v.device_id,
        &v.ed25519_pubkey_hex,
        v.x25519_pubkey_hex.as_deref(),
        v.machine.as_ref(),
    )
    .unwrap()
    .0;
    Pending::Join(v)
}

/// A pair card whose fingerprint is the plain join's: it names three keys but its code
/// covers two, so no card may render from it.
fn pair_row_with_join_fingerprint() -> Pending {
    let Pending::Join(mut v) = pair_row() else {
        unreachable!()
    };
    let Pending::Join(join) = rows().remove(0) else {
        unreachable!()
    };
    v.fingerprint = join.fingerprint;
    Pending::Join(v)
}

fn pair_request(row: &Pending, approve: bool) -> Value {
    let mut request = request(row, approve);
    request["params"]["code"] = json!(row.expected_code().ok().unwrap());
    request
}

#[derive(Default)]
struct Fixture {
    reads: AtomicUsize,
    renewals: AtomicUsize,
    writes: Mutex<Vec<(String, bool)>>,
    fail: bool,
    /// The signed decision goes out, and nothing says whether it counts.
    unconfirmed: bool,
    token_refusals: AtomicUsize,
    refusal_code: Option<&'static str>,
    /// Cards the cloud lists after the fixed join and removal.
    extra: Vec<Pending>,
    /// What it lists besides in a form that this version doesn't know.
    unreadable: Vec<UnreadableRow>,
}
impl Backend for Fixture {
    async fn renew(&self, rejected: &str) -> Result<(), HandlerOutcome> {
        assert_eq!(rejected, "test-bearer");
        self.renewals.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn pending(&self) -> Result<PendingList, RequestFailure> {
        let read = self.reads.fetch_add(1, Ordering::SeqCst);
        if read < self.token_refusals.load(Ordering::SeqCst) {
            return Err(RequestFailure::for_bearer(
                HandlerOutcome::ErrorWithDetail {
                    code: "fed_device_approval_refused".into(),
                    message: "cloud refused device approval request".into(),
                    detail: json!({"cloud_code":self.refusal_code.unwrap_or("device_token_expired"),"http_status":401,"retry_after_s":null}),
                },
                "test-bearer",
            ));
        }
        if self.fail {
            Err(error("fed_target_unavailable", "cloud unavailable").into())
        } else {
            Ok(PendingList {
                account: None,
                rows: rows().into_iter().chain(self.extra.clone()).collect(),
                unreadable: self.unreadable.clone(),
            })
        }
    }
    async fn submit(&self, pending: Pending, approve: bool) -> Result<Pending, HandlerOutcome> {
        self.writes
            .lock()
            .unwrap()
            .push((pending.kind().into(), approve));
        if self.unconfirmed {
            return Err(unconfirmed("fed_target_unavailable"));
        }
        Ok(pending)
    }
}
fn request(row: &Pending, approve: bool) -> Value {
    json!({"method":ANSWER,"params":{"kind":row.kind(),"id":row.id(),"decision":if approve {"approve"} else {"cancel"},"code":"877037854794"}})
}
fn request_without_code(row: &Pending, approve: bool) -> Value {
    json!({"method":ANSWER,"params":{"kind":row.kind(),"id":row.id(),"decision":if approve {"approve"} else {"cancel"}}})
}
fn outcome(outcome: HandlerOutcome) -> Value {
    match outcome {
        HandlerOutcome::Response(bytes) => {
            let reply: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(bytes, serde_json::to_vec(&reply).unwrap());
            json!({"reply":reply})
        }
        HandlerOutcome::Error { code, message } => json!({"error":{"code":code,"message":message}}),
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } => json!({"error":{"code":code,"message":message,"detail":detail}}),
        _ => panic!("not a request reply"),
    }
}

#[tokio::test]
async fn repeated_valid_reads_do_not_renew_credentials() {
    let backend = Fixture::default();
    for _ in 0..10 {
        let reply = read_with(
            Some(&backend),
            Some(&Principal::Direct),
            &json!({"method": READ, "params": {}}),
        )
        .await;
        assert!(matches!(reply, HandlerOutcome::Response(_)));
    }
    assert_eq!(backend.reads.load(Ordering::SeqCst), 10);
    assert_eq!(backend.renewals.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn expired_read_renews_once_and_retries_only_once() {
    for refusals in [1, 2] {
        let backend = Fixture {
            token_refusals: AtomicUsize::new(refusals),
            ..Fixture::default()
        };
        let reply = read_with(
            Some(&backend),
            Some(&Principal::Direct),
            &json!({"params":{}}),
        )
        .await;
        assert_eq!(matches!(reply, HandlerOutcome::Response(_)), refusals == 1);
        assert_eq!(backend.reads.load(Ordering::SeqCst), 2);
        assert_eq!(backend.renewals.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn revoked_tokens_refuse_typed_without_renewing_reads_or_answers() {
    for code in [
        "revoked",
        "device_token_revoked",
        "auth_failed",
        "approver_removed",
    ] {
        let backend = Fixture {
            token_refusals: AtomicUsize::new(2),
            refusal_code: Some(code),
            ..Fixture::default()
        };
        let read = read_with(
            Some(&backend),
            Some(&Principal::Direct),
            &json!({"params":{}}),
        )
        .await;
        let answer = answer_with(
            Some(&backend),
            Some(&Principal::Direct),
            &request(&rows()[0], true),
            |_| async { panic!("refused preflight must not prompt") },
            std::future::pending(),
        )
        .await;
        for reply in [read, answer] {
            let reply = outcome(reply);
            assert_eq!(reply["error"]["code"], "fed_device_approval_refused");
            assert_eq!(reply["error"]["detail"]["cloud_code"], code);
        }
        assert_eq!(backend.renewals.load(Ordering::SeqCst), 0);
        assert!(backend.writes.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn expired_answer_preflight_renews_then_checks_the_code() {
    let backend = Fixture {
        token_refusals: AtomicUsize::new(1),
        ..Fixture::default()
    };
    let mut request = request(&rows()[0], true);
    request["params"]["code"] = json!("000000000000");
    let reply = answer_with(
        Some(&backend),
        Some(&Principal::Direct),
        &request,
        |_| async { panic!("wrong code must not prompt") },
        std::future::pending(),
    )
    .await;
    assert_eq!(outcome(reply)["error"]["code"], "fed_bad_request");
    assert_eq!(backend.reads.load(Ordering::SeqCst), 2);
    assert_eq!(backend.renewals.load(Ordering::SeqCst), 1);
    assert!(backend.writes.lock().unwrap().is_empty());
}

/// A daemon with no prompt on this platform lets the typed code stand; a
/// daemon that is merely unavailable sends nothing.
#[tokio::test]
async fn approval_counts_only_platform_absence_as_the_operator_act() {
    for (error, sent) in [
        (OperatorConfirmError::PresenceUnavailable, false),
        (OperatorConfirmError::PresenceSetupRequired, false),
        (OperatorConfirmError::PresenceUnsupportedPlatform, true),
    ] {
        let backend = Fixture::default();
        let reply = answer_with(
            Some(&backend),
            Some(&Principal::Direct),
            &request(&rows()[0], true),
            |summary| {
                let summary = summary.english();
                assert_eq!(
                    summary,
                    "Let \"Office computer\" (macOS) join your account?"
                );
                async move { Err(error) }
            },
            std::future::pending(),
        )
        .await;
        assert_eq!(matches!(reply, HandlerOutcome::Response(_)), sent);
        assert_eq!(backend.writes.lock().unwrap().len(), usize::from(sent));
        if error == OperatorConfirmError::PresenceSetupRequired {
            crate::trust_confirmation::test_support::assert_setup_required(
                &reply,
                "Nothing was sent.",
            );
        }
    }
}

/// The daemon refuses a question that is longer than its limit, and then nobody could answer it.
#[tokio::test]
async fn a_question_with_a_long_name_fits_the_prompt() {
    let long = "A computer with a very long name ".repeat(7);
    for (index, end) in [
        (0, "join your account?"),
        (1, "from your account?"),
        (2, "connect to your other devices?"),
    ] {
        let mut row = rows().into_iter().chain([pair_row()]).nth(index).unwrap();
        match &mut row {
            Pending::Join(v) => v.device_name = long.clone(),
            Pending::Removal(v) => v.device_name = long.clone(),
        }
        // Another id, so that the answer finds this one.
        let id = "01ARZ3NDEKTSV4RRFFQ69G5FB0";
        match &mut row {
            Pending::Join(v) => v.enrollment_id = id.into(),
            Pending::Removal(v) => v.removal_id = id.into(),
        }
        let backend = Fixture {
            extra: vec![row.clone()],
            ..Fixture::default()
        };
        let reply = answer_with(
            Some(&backend),
            Some(&Principal::Direct),
            &pair_request(&row, true),
            |summary| {
                let summary = summary.english();
                assert!(
                    summary.chars().count() <= crate::trust_confirmation::MAX_PROMPT_CHARS,
                    "{summary}"
                );
                assert!(summary.contains("A computer with"), "{summary}");
                assert!(summary.ends_with(end), "{summary}");
                async { Ok(()) }
            },
            std::future::pending(),
        )
        .await;
        assert!(matches!(reply, HandlerOutcome::Response(_)));
    }
}

/// At the Locked safety level the daemon refuses without prompting; the
/// answer reports where to approve instead of a generic refusal. Any other
/// prompt failure keeps its code.
#[tokio::test]
async fn app_only_refusal_reports_the_app_sentence() {
    let backend = Fixture::default();
    let r = request(&rows()[0], true);
    let result = answer_with(
        Some(&backend),
        Some(&Principal::Direct),
        &r,
        |_| async { Err(OperatorConfirmError::PresenceAppOnly) },
        std::future::pending(),
    )
    .await;
    assert_eq!(
        outcome(result)["error"],
        json!({"code": "fed_operator_app_only", "message": "This computer's safety level allows this change only from the Alfonso app."})
    );
    let result = answer_with(
        Some(&backend),
        Some(&Principal::Direct),
        &r,
        |_| async { Err(OperatorConfirmError::Declined) },
        std::future::pending(),
    )
    .await;
    assert_eq!(
        outcome(result)["error"]["code"],
        "fed_operator_confirmation_refused"
    );
    assert!(backend.writes.lock().unwrap().is_empty());
}

/// Join cards omit the code so no UI can display it; removal cards keep it
/// because a lost device has no screen to compare against.
#[tokio::test]
async fn join_cards_omit_code_while_removals_keep_it() {
    let cards = read_with(
        Some(&Fixture::default()),
        Some(&Principal::Direct),
        &json!({"method": READ, "params": {}}),
    )
    .await;
    let HandlerOutcome::Response(bytes) = cards else {
        panic!("read must succeed");
    };
    let reply: Value = serde_json::from_slice(&bytes).unwrap();
    let approvals = reply["approvals"].as_array().unwrap();
    assert_eq!(approvals.len(), 2);
    let join = approvals.iter().find(|c| c["kind"] == "join").unwrap();
    assert!(
        join.get("code").is_none(),
        "join card must not carry code: {join}"
    );
    let removal = approvals.iter().find(|c| c["kind"] == "removal").unwrap();
    assert_eq!(removal["code"], "877037854794");
    // The direct card view agrees: joins omit, removals keep.
    assert!(rows()[0].card().unwrap().get("code").is_none());
    assert_eq!(rows()[1].card().unwrap()["code"], "877037854794");
}

/// The answer compares a separately computed code for both kinds: a correct
/// code still succeeds, and a wrong code sends nothing before any prompt,
/// signature or network write.
#[tokio::test]
async fn answer_checks_separately_computed_code_for_both_kinds() {
    for (index, approve) in [(0, true), (0, false), (1, true), (1, false)] {
        let row = &rows()[index];
        let backend = Fixture::default();
        let reply = answer_with(
            Some(&backend),
            Some(&Principal::Direct),
            &request(row, approve),
            |_| async { Ok(()) },
            std::future::pending(),
        )
        .await;
        assert!(
            matches!(reply, HandlerOutcome::Response(_)),
            "correct code must succeed for {} {}",
            row.kind(),
            if approve { "approve" } else { "cancel" }
        );
        assert_eq!(backend.writes.lock().unwrap().len(), 1);
        assert_eq!(backend.renewals.load(Ordering::SeqCst), 0);
        let backend = Fixture::default();
        let prompts = AtomicUsize::new(0);
        let mut wrong = request(row, approve);
        wrong["params"]["code"] = json!("000000000000");
        let reply = answer_with(
            Some(&backend),
            Some(&Principal::Direct),
            &wrong,
            |_| {
                prompts.fetch_add(1, Ordering::SeqCst);
                async { Ok(()) }
            },
            std::future::pending(),
        )
        .await;
        assert_eq!(
            outcome(reply)["error"]["code"],
            "fed_bad_request",
            "wrong code must refuse for {}",
            row.kind()
        );
        assert!(backend.writes.lock().unwrap().is_empty());
        assert_eq!(backend.renewals.load(Ordering::SeqCst), 0);
        assert_eq!(prompts.load(Ordering::SeqCst), 0);
    }
}

/// Cancelling a join takes no code: the joins worth cancelling are the ones
/// the person did not start, whose screen they cannot see. A code given on a
/// join cancel is still checked, so a mistyped code does not silently pass.
#[tokio::test]
async fn join_cancel_takes_no_code_while_join_approve_requires_it() {
    // Join cancel without a code succeeds and writes once, without prompting.
    let backend = Fixture::default();
    let prompts = AtomicUsize::new(0);
    let reply = answer_with(
        Some(&backend),
        Some(&Principal::Direct),
        &request_without_code(&rows()[0], false),
        |_| {
            prompts.fetch_add(1, Ordering::SeqCst);
            async { Ok(()) }
        },
        std::future::pending(),
    )
    .await;
    assert!(
        matches!(reply, HandlerOutcome::Response(_)),
        "join cancel without code must succeed"
    );
    assert_eq!(backend.writes.lock().unwrap().len(), 1);
    assert_eq!(prompts.load(Ordering::SeqCst), 0);
    // Join approve without a code is refused with nothing sent.
    let backend = Fixture::default();
    let reply = answer_with(
        Some(&backend),
        Some(&Principal::Direct),
        &request_without_code(&rows()[0], true),
        |_| async { panic!("missing code must not prompt") },
        std::future::pending(),
    )
    .await;
    assert_eq!(outcome(reply)["error"]["code"], "fed_bad_request");
    assert!(backend.writes.lock().unwrap().is_empty());
    assert_eq!(backend.reads.load(Ordering::SeqCst), 0);
    assert_eq!(backend.renewals.load(Ordering::SeqCst), 0);
    // Removal still requires a code for both decisions.
    for approve in [true, false] {
        let backend = Fixture::default();
        let reply = answer_with(
            Some(&backend),
            Some(&Principal::Direct),
            &request_without_code(&rows()[1], approve),
            |_| async { panic!("missing code must not prompt") },
            std::future::pending(),
        )
        .await;
        assert_eq!(
            outcome(reply)["error"]["code"],
            "fed_bad_request",
            "removal {} without code must refuse",
            if approve { "approve" } else { "cancel" }
        );
        assert!(backend.writes.lock().unwrap().is_empty());
    }
    // A mistyped code on a join cancel still refuses with nothing sent.
    let backend = Fixture::default();
    let mut wrong = request(&rows()[0], false);
    wrong["params"]["code"] = json!("000000000000");
    let reply = answer_with(
        Some(&backend),
        Some(&Principal::Direct),
        &wrong,
        |_| async { panic!("wrong code must not prompt") },
        std::future::pending(),
    )
    .await;
    assert_eq!(outcome(reply)["error"]["code"], "fed_bad_request");
    assert!(backend.writes.lock().unwrap().is_empty());

    let mut wrong = request(&rows()[1], false);
    wrong["params"]["code"] = json!("000000000000");
    let reply = answer_with(
        Some(&backend),
        Some(&Principal::Direct),
        &wrong,
        |_| async { panic!("wrong code must not prompt") },
        std::future::pending(),
    )
    .await;
    assert_eq!(outcome(reply)["error"]["detail"]["reason"], "code_mismatch");
    assert!(backend.writes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn stale_pair_card_revision_is_refused_before_any_answer() {
    let pair = pair_row();
    let Pending::Join(view) = &pair else {
        unreachable!()
    };
    for (revision, succeeds) in [("9999", false), (view.state_version.as_str(), true)] {
        let backend = Fixture {
            extra: vec![pair.clone()],
            ..Fixture::default()
        };
        let mut answer = pair_request(&pair, false);
        answer["params"]["revision"] = json!(revision);
        let result = outcome(
            answer_with(
                Some(&backend),
                Some(&Principal::Direct),
                &answer,
                |_| async { panic!("cancellation must not prompt") },
                std::future::pending(),
            )
            .await,
        );
        assert_eq!(backend.reads.load(Ordering::SeqCst), 1);
        assert_eq!(backend.writes.lock().unwrap().len(), usize::from(succeeds));
        if succeeds {
            assert!(result.get("reply").is_some());
        } else {
            assert_eq!(result["error"]["code"], "fed_bad_request");
            assert!(result["error"]["message"]
                .as_str()
                .unwrap()
                .contains("refresh"));
        }
    }
}

async fn vectors() -> Value {
    let direct = Principal::Direct;
    let module = Principal::Reserved {
        module_id: "ck".into(),
    };
    let mut cases = Vec::new();
    for (id, caller, value, refusal) in [
        (
            "read_each_answerable_kind",
            &direct,
            json!({"method":READ,"params":{}}),
            false,
        ),
        (
            "read_not_direct",
            &module,
            json!({"method":READ,"params":{}}),
            false,
        ),
        (
            "answer_not_direct",
            &module,
            request(&rows()[0], true),
            false,
        ),
        (
            "bad_code_nothing_sent",
            &direct,
            {
                let mut r = request(&rows()[0], true);
                r["params"]["code"] = json!("000000000000");
                r
            },
            false,
        ),
        (
            "removal_bad_code_nothing_sent",
            &direct,
            {
                let mut r = request(&rows()[1], true);
                r["params"]["code"] = json!("000000000000");
                r
            },
            false,
        ),
        ("approve_success", &direct, request(&rows()[0], true), false),
        ("cancel_success", &direct, request(&rows()[0], false), false),
        (
            "join_cancel_without_code",
            &direct,
            request_without_code(&rows()[0], false),
            false,
        ),
        (
            "join_approve_without_code",
            &direct,
            request_without_code(&rows()[0], true),
            false,
        ),
        (
            "removal_approve_success",
            &direct,
            request(&rows()[1], true),
            false,
        ),
        (
            "removal_cancel_success",
            &direct,
            request(&rows()[1], false),
            false,
        ),
        ("operator_refusal", &direct, request(&rows()[0], true), true),
    ] {
        cases.push(vector_case(id, caller, value, refusal, Vec::new()).await);
    }
    // Computer pair cards: the cloud lists one beside the plain
    // join and the removal. Every earlier case lists none, so its bytes are unchanged.
    let pair = pair_row();
    for (id, value, extra) in [
        (
            "pair_read_marks_a_computer",
            json!({"method":READ,"params":{}}),
            vec![pair.clone()],
        ),
        (
            "pair_bad_code_nothing_sent",
            {
                let mut r = pair_request(&pair, true);
                r["params"]["code"] = json!("000000000000");
                r
            },
            vec![pair.clone()],
        ),
        (
            "pair_join_code_is_refused",
            request(&pair, true),
            vec![pair.clone()],
        ),
        (
            "pair_approve_success",
            pair_request(&pair, true),
            vec![pair.clone()],
        ),
        (
            "pair_cancel_success",
            pair_request(&pair, false),
            vec![pair.clone()],
        ),
        (
            "pair_fingerprint_mismatch_is_only_counted",
            json!({"method":READ,"params":{}}),
            vec![pair_row_with_join_fingerprint()],
        ),
    ] {
        cases.push(vector_case(id, &direct, value, false, extra).await);
    }
    let revision = pair.card().ok().unwrap()["revision"].clone();
    for (id, revision) in [
        ("pair_approve_matching_revision", revision),
        ("pair_approve_stale_revision", json!("9999")),
    ] {
        let mut answer = pair_request(&pair, true);
        answer["params"]["revision"] = revision;
        cases.push(vector_case(id, &direct, answer, false, vec![pair.clone()]).await);
    }
    let backend = Fixture {
        unconfirmed: true,
        ..Fixture::default()
    };
    cases.push(
        backend_case(
            "removal_approve_unconfirmed",
            &direct,
            request(&rows()[1], true),
            false,
            backend,
        )
        .await,
    );
    // Beside the two cards, the service lists a join in a form that this version can't read.
    let newer = pair_row();
    for (id, value) in [
        (
            "read_counts_what_it_cannot_read",
            json!({"method":READ,"params":{}}),
        ),
        (
            "answer_to_an_unreadable_request",
            request_without_code(&newer, false),
        ),
        (
            "answer_beside_an_unreadable_request",
            request(&rows()[0], true),
        ),
    ] {
        let backend = Fixture {
            unreadable: vec![UnreadableRow {
                kind: "join",
                id: Some(newer.id().to_owned()),
            }],
            ..Fixture::default()
        };
        cases.push(backend_case(id, &direct, value, false, backend).await);
    }
    json!({"version":"device-approval-ops-v1.8","clock_ms":NOW,"cases":cases})
}

async fn vector_case(
    id: &str,
    caller: &Principal,
    value: Value,
    refusal: bool,
    extra: Vec<Pending>,
) -> Value {
    let backend = Fixture {
        extra,
        ..Fixture::default()
    };
    backend_case(id, caller, value, refusal, backend).await
}

async fn backend_case(
    id: &str,
    caller: &Principal,
    value: Value,
    refusal: bool,
    backend: Fixture,
) -> Value {
    let prompts = AtomicUsize::new(0);
    let result = if value["method"] == READ {
        read_with(Some(&backend), Some(caller), &value).await
    } else {
        answer_with(
            Some(&backend),
            Some(caller),
            &value,
            |summary| {
                let summary = summary.english();
                prompts.fetch_add(1, Ordering::SeqCst);
                assert!(
                    summary.ends_with("join your account?")
                        || summary.ends_with("from your account?")
                        || summary.ends_with("connect to your other devices?")
                        || summary == "Keep \"Old computer\" (linux) in your account? Somebody asked to remove it.",
                    "{summary}"
                );
                assert!(!summary.contains('\u{200b}'));
                async move {
                    if refusal {
                        Err(OperatorConfirmError::Declined)
                    } else {
                        Ok(())
                    }
                }
            },
            std::future::pending(),
        )
        .await
    };
    let mut case = outcome(result);
    case["id"] = json!(id);
    case["caller"] = json!(if matches!(caller, Principal::Direct) {
        "direct"
    } else {
        "reserved:ck"
    });
    case["request"] = value;
    case["effects"] = json!({"cloud_reads":backend.reads.load(Ordering::SeqCst), "credential_renewals":backend.renewals.load(Ordering::SeqCst), "cloud_writes":backend.writes.lock().unwrap().len(), "operator_prompts":prompts.load(Ordering::SeqCst)});
    case
}
#[tokio::test]
async fn vectors_match_production() {
    let mut cases = vectors().await;
    let changed = cases["cases"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|case| case["id"] == "removal_cancel_success")
        .unwrap();
    // The historical transcript records the old no-prompt behavior for this
    // case. Keep checking its reply; the current prompt is tested separately.
    assert_eq!(changed["effects"]["operator_prompts"], 1);
    changed["effects"]["operator_prompts"] = json!(0);
    assert_eq!(
        format!("{}\n", serde_json::to_string_pretty(&cases).unwrap()),
        include_str!("../../../test-vectors/device-approval-ops-v1.8/cases.json")
    );
    let cases = cases["cases"].as_array().unwrap();
    for name in [
        "read_not_direct",
        "answer_not_direct",
        "bad_code_nothing_sent",
        "removal_bad_code_nothing_sent",
        "join_approve_without_code",
        "operator_refusal",
    ] {
        let case = cases.iter().find(|c| c["id"] == name).unwrap();
        assert_eq!(case["effects"]["cloud_writes"], 0);
        assert_eq!(case["effects"]["credential_renewals"], 0);
        if name != "operator_refusal" {
            assert_eq!(case["effects"]["operator_prompts"], 0);
        }
    }
    assert!(cases[0]["reply"]["approvals"][0].get("code").is_none());
    assert_eq!(cases[0]["reply"]["approvals"][1]["code"], "877037854794");
    let cancel_no_code = cases
        .iter()
        .find(|c| c["id"] == "join_cancel_without_code")
        .unwrap();
    assert!(cancel_no_code.get("reply").is_some());
    assert_eq!(cancel_no_code["effects"]["cloud_writes"], 1);
    assert_eq!(cancel_no_code["effects"]["operator_prompts"], 0);
    let approve_no_code = cases
        .iter()
        .find(|c| c["id"] == "join_approve_without_code")
        .unwrap();
    assert_eq!(approve_no_code["error"]["code"], "fed_bad_request");
    assert_eq!(approve_no_code["effects"]["cloud_reads"], 0);
    assert_eq!(
        cases[0]["reply"]["approvals"][0]["device_name"],
        "Office computer"
    );

    // A pair card is a join marked as a whole computer, with no code; a plain join
    // carries no marker.
    let pair_read = cases
        .iter()
        .find(|c| c["id"] == "pair_read_marks_a_computer")
        .unwrap();
    let listed = pair_read["reply"]["approvals"].as_array().unwrap();
    assert_eq!(listed.len(), 3);
    assert!(listed[0].get("computer_pair").is_none());
    assert_eq!(listed[2]["kind"], "join");
    assert_eq!(listed[2]["computer_pair"], true);
    assert!(listed[2].get("code").is_none());
    // The plain join's code (over two keys) does not approve a pair.
    for name in ["pair_bad_code_nothing_sent", "pair_join_code_is_refused"] {
        let case = cases.iter().find(|c| c["id"] == name).unwrap();
        assert_eq!(case["error"]["code"], "fed_bad_request", "{name}");
        assert_eq!(case["effects"]["cloud_writes"], 0, "{name}");
        assert_eq!(case["effects"]["operator_prompts"], 0, "{name}");
    }
    let approved = cases
        .iter()
        .find(|c| c["id"] == "pair_approve_success")
        .unwrap();
    assert_eq!(approved["effects"]["cloud_writes"], 1);
    assert_eq!(approved["effects"]["operator_prompts"], 1);
    let mismatch = cases
        .iter()
        .find(|c| c["id"] == "pair_fingerprint_mismatch_is_only_counted")
        .unwrap();
    // A card that can't be checked is never shown, and it doesn't hide the others.
    assert_eq!(mismatch["reply"]["unreadable"], 1);
    assert_eq!(
        mismatch["reply"]["approvals"],
        cases[0]["reply"]["approvals"]
    );
    let of = |name: &str| cases.iter().find(|c| c["id"] == name).unwrap();
    let counted = of("read_counts_what_it_cannot_read");
    assert_eq!(counted["reply"], mismatch["reply"]);
    assert!(cases[0]["reply"].get("unreadable").is_none());
    let refused = of("answer_to_an_unreadable_request");
    assert_eq!(refused["error"]["detail"]["reason"], "unreadable");
    assert_eq!(refused["effects"]["cloud_writes"], 0);
    let answered = of("answer_beside_an_unreadable_request");
    assert_eq!(answered["effects"]["cloud_writes"], 1);

    // Answers a correct app can still get refused carry a reason; a malformed
    // request (an approval without a code) carries none.
    for (name, reason) in [
        ("pair_approve_stale_revision", "card_changed"),
        ("bad_code_nothing_sent", "code_mismatch"),
        ("pair_bad_code_nothing_sent", "code_mismatch"),
    ] {
        let case = cases.iter().find(|c| c["id"] == name).unwrap();
        assert_eq!(case["error"]["code"], "fed_bad_request", "{name}");
        assert_eq!(case["error"]["detail"]["reason"], reason, "{name}");
    }
    assert!(approve_no_code["error"].get("detail").is_none());

    // The decision went out, so the code of a failed request alone would mislead.
    let unconfirmed = of("removal_approve_unconfirmed");
    assert_eq!(unconfirmed["effects"]["cloud_writes"], 1);
    assert_eq!(unconfirmed["error"]["code"], "fed_target_unavailable");
    assert_eq!(
        unconfirmed["error"]["detail"],
        json!({"reason": "unconfirmed"})
    );
}

#[tokio::test]
async fn removal_cancellation_confirmation_matches_current_vectors() {
    let request = request(&rows()[1], false);
    let mut cases = Vec::new();
    for (id, verdict) in [
        ("removal_cancel_accepted", Ok(())),
        (
            "removal_cancel_declined",
            Err(OperatorConfirmError::Declined),
        ),
        (
            "removal_cancel_no_prompt_surface",
            Err(OperatorConfirmError::PresenceUnsupportedPlatform),
        ),
    ] {
        let backend = Fixture::default();
        let mut summary = None;
        let accepted = verdict.is_ok();
        let result = answer_with(
            Some(&backend),
            Some(&Principal::Direct),
            &request,
            |text| {
                summary = Some(text);
                std::future::ready(verdict)
            },
            std::future::pending(),
        )
        .await;
        let writes = backend.writes.lock().unwrap();
        if accepted {
            assert_eq!(writes.as_slice(), &[("removal".to_owned(), false)]);
        } else {
            assert!(writes.is_empty());
        }
        let mut case = outcome(result);
        case["id"] = json!(id);
        case["caller"] = json!("direct");
        case["request"] = request.clone();
        case["effects"] = json!({"cloud_reads":backend.reads.load(Ordering::SeqCst),
            "cloud_writes": writes.len(), "credential_renewals":backend.renewals.load(Ordering::SeqCst),
            "operator_prompts":usize::from(summary.is_some())});
        case["summary"] = json!(summary.as_ref().map(Question::english));
        cases.push(case);
    }
    // A published set never changes, so it keeps the system's name as it was shown then.
    let published = include_str!("../../../test-vectors/device-approval-ops-v1.9/cases.json")
        .replace("(linux) in your account?", "(Linux) in your account?");
    let expected: Value = serde_json::from_str(&published).unwrap();
    assert_eq!(
        json!({"version":"device-approval-ops-v1.9","cases":cases}),
        expected
    );
}
#[test]
fn vector_checksums() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors");
    for version in [
        "device-approval-ops-v1",
        "device-approval-ops-v1.4",
        "device-approval-ops-v1.5",
        "device-approval-ops-v1.6",
        "device-approval-ops-v1.7",
        "device-approval-ops-v1.8",
        "device-approval-ops-v1.9",
    ] {
        assert_vector_checksums(&root.join(version));
    }
}

fn assert_vector_checksums(root: &std::path::Path) {
    let manifest = std::fs::read_to_string(root.join("SHA256SUMS")).unwrap();
    let mut listed = Vec::new();
    for line in manifest.lines() {
        let (hash, name) = line.split_once("  ").unwrap();
        assert_eq!(
            hash,
            format!(
                "{:x}",
                Sha256::digest(std::fs::read(root.join(name)).unwrap())
            )
        );
        listed.push(name.to_string());
    }
    let mut files = std::fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != "SHA256SUMS")
        .collect::<Vec<_>>();
    files.sort();
    listed.sort();
    assert_eq!(files, listed);
}
#[tokio::test]
async fn refusal_backoff_cancelled_and_bad_params_send_nothing() {
    let backend = Fixture::default();
    let r = request(&rows()[0], true);
    let result = answer_with(
        Some(&backend),
        Some(&Principal::Direct),
        &r,
        |_| async {
            Err(OperatorConfirmError::Backoff {
                retry_after_ms: Some(1000),
            })
        },
        std::future::pending(),
    )
    .await;
    assert_eq!(
        outcome(result)["error"]["code"],
        "fed_operator_confirmation_backoff"
    );
    let result = answer_with(
        Some(&backend),
        Some(&Principal::Direct),
        &r,
        |_| async { panic!("cancelled request must not prompt") },
        std::future::ready(()),
    )
    .await;
    assert_eq!(
        outcome(result)["error"]["code"],
        "fed_operator_confirmation_refused"
    );
    for caller in [
        None,
        Some(Principal::Unverified),
        Some(Principal::Reserved {
            module_id: "ck".into(),
        }),
    ] {
        assert_eq!(
            outcome(read_with(Some(&backend), caller.as_ref(), &json!({"params":{}})).await)
                ["error"]["code"],
            "fed_not_authorized"
        );
        assert_eq!(
            outcome(
                answer_with(
                    Some(&backend),
                    caller.as_ref(),
                    &r,
                    |_| async { panic!("not direct") },
                    std::future::pending()
                )
                .await
            )["error"]["code"],
            "fed_not_authorized"
        );
    }
    for params in [json!({"extra":true}), json!(null)] {
        assert_eq!(
            outcome(
                read_with(
                    Some(&backend),
                    Some(&Principal::Direct),
                    &json!({"params":params})
                )
                .await
            )["error"]["code"],
            "fed_bad_request"
        );
    }
    assert!(backend.writes.lock().unwrap().is_empty());
    assert_eq!(backend.renewals.load(Ordering::SeqCst), 0);
}
#[tokio::test]
async fn failures_are_not_empty_lists_and_fingerprint_is_checked() {
    let backend = Fixture {
        fail: true,
        ..Fixture::default()
    };
    assert_eq!(
        outcome(
            read_with(
                Some(&backend),
                Some(&Principal::Direct),
                &json!({"params":{}})
            )
            .await
        )["error"]["code"],
        "fed_target_unavailable"
    );
    let mut rows = rows();
    if let Pending::Join(v) = &mut rows[0] {
        v.fingerprint = "00".repeat(32);
    }
    assert!(rows[0].card().is_err());
    let h = crate::rdv_renew::tests::Harness::new(1);
    h.secrets.fail_read_for_test("unavailable credential");
    let cloud = Cloud::new(
        h.secrets.clone(),
        "wss://example.invalid/v1/ws".into(),
        Arc::new(crate::rdv_renew::production(
            h.secrets.clone(),
            "wss://example.invalid/v1/ws",
        )),
    );
    assert_eq!(
        outcome(
            read(
                Some(&cloud),
                Some(&Principal::Direct),
                &json!({"params":{}})
            )
            .await
        )["error"]["code"],
        "fed_target_unavailable"
    );
}

#[tokio::test]
async fn malformed_answers_and_unsupported_merges_are_refused_before_cloud_access() {
    let backend = Fixture::default();
    let valid = request(&rows()[0], true);
    for (field, value) in [
        ("kind", json!("merge")),
        ("id", json!("not-a-ulid")),
        ("decision", json!("allow")),
        ("code", json!("123")),
        ("caller", json!("direct")),
    ] {
        let mut r = valid.clone();
        r["params"][field] = value;
        let result = answer_with(
            Some(&backend),
            Some(&Principal::Direct),
            &r,
            |_| async { panic!("invalid input must not prompt") },
            std::future::pending(),
        )
        .await;
        assert_eq!(outcome(result)["error"]["code"], "fed_bad_request");
    }
    assert_eq!(backend.reads.load(Ordering::SeqCst), 0);
    assert_eq!(backend.renewals.load(Ordering::SeqCst), 0);
    assert!(backend.writes.lock().unwrap().is_empty());
}

#[test]
fn self_rotation_can_be_cancelled_but_not_approved_here() {
    let h = crate::rdv_renew::tests::Harness::new(1);
    let device = h.keypair.clone();
    let cloud = Cloud::new(
        h.secrets.clone(),
        "wss://example.invalid/v1/ws".into(),
        Arc::new(crate::rdv_renew::production(
            h.secrets.clone(),
            "wss://example.invalid/v1/ws",
        )),
    );
    let mut row = rows().remove(1);
    if let Pending::Removal(v) = &mut row {
        v.kind = "rotate-token".into();
        v.target_device_id = device.public().to_hex();
    }
    assert!(cloud.validate_answer(&row, false).is_ok());
    let Pending::Removal(view) = &row else {
        unreachable!()
    };
    assert_eq!(
        keep_removal_summary(view).english(),
        "Leave the sign-in of \"Old computer\" (Linux) as it is? Somebody asked to replace it."
    );
    assert!(
        matches!(cloud.validate_answer(&row, true), Err(HandlerOutcome::Error { ref code, .. }) if code == "fed_bad_request")
    );
}

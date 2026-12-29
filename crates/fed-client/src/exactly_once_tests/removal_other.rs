use cortexkit_fed_client::approvals::{
    removal_other::{
        validate_proof, Failure, ProofError, RemovalClient, StartParams, Target, TargetKind,
    },
    LastApproverWarning, RemovalScope,
};

use super::*;

const RECORD: &str = "/v1/device/record";
const CHALLENGE: &str = "/v1/device/removals/other/challenge";
const DECIDE: &str = "/v1/device/removals/other";
const COMPLETION: &str = "/v1/machine/complete/challenge";
const DATE: &str = "Tue, 14 Nov 2023 22:13:20 GMT";

fn body(recording: &Value, direction: &str) -> Value {
    serde_json::from_str(text(&recording[direction], "body")).unwrap()
}

fn path(recording: &Value) -> &str {
    text(&recording["request"], "path")
}

fn token(recording: &Value) -> &str {
    text(&recording["request"]["headers"], "Authorization")
        .strip_prefix("Bearer ")
        .unwrap()
}

fn target(challenge: &Value, kind: TargetKind) -> Target<'_> {
    Target {
        account: text(challenge, "account"),
        x25519_pubkey_hex: text(challenge, "x25519_pubkey_hex"),
        ed25519_pubkey_hex: text(challenge, "ed25519_pubkey_hex"),
        kind,
    }
}

fn set_recorded(service: &Service, recordings: &[&Value]) {
    for recording in recordings {
        service.set(path(recording), [recorded_removal_reply(recording)]);
    }
}

fn assert_requests(service: &Service, recordings: &[&Value]) {
    let seen = service.take_requests();
    assert_eq!(seen.len(), recordings.len());
    let headers = service.heads.lock().unwrap();
    for ((request, head), recording) in seen.iter().zip(headers.iter()).zip(recordings) {
        let label = text(recording, "name");
        assert_eq!(request.0, path(recording), "{label}");
        assert_eq!(
            request.1,
            recording["request"]["body"].as_str().unwrap_or(""),
            "{label}"
        );
        for field in ["Authorization", "CK-Step-Up"] {
            let key = field.to_ascii_lowercase();
            if let Some(value) = recording["request"]["headers"][field].as_str() {
                assert!(
                    head.contains(&format!("{key}: {}\r\n", value.to_ascii_lowercase())),
                    "{label}: {key}"
                );
            } else {
                assert!(!head.contains(&format!("{key}:")), "{label}: {key}");
            }
        }
    }
}

#[tokio::test]
async fn desktop_removal_replays_recorded_computer_wire() {
    for mode in ["off", "enforced"] {
        // Recorded: the application request bytes and the service replies are unchanged.
        // Two loopback servers stand in for the two service origins, without browser traffic.
        let recorded = |name| removal_recording(&format!("connected computer ({mode}): {name}"));
        let (start, sealed, complete, challenge, decide) = (
            recorded("start"),
            recorded("complete challenge"),
            recorded("complete"),
            recorded("challenge"),
            recorded("decide"),
        );
        let rdv = Service::new().await;
        let account = Service::new().await;
        set_recorded(&rdv, &[&start, &challenge, &decide]);
        set_recorded(&account, &[&sealed, &complete]);

        let client = RemovalClient::new(&rdv.config).unwrap();
        let completion_client = RemovalClient::with_test_account_origin(
            &rdv.config,
            account
                .config
                .relay_base_url
                .replace("ws://", "http://")
                .parse()
                .unwrap(),
        )
        .unwrap();
        let wire = body(&challenge, "reply");
        let target = target(&wire, TargetKind::Computer);
        let actor = text(&wire, "actor_device_id");
        let params = body(&start, "request");
        let pubkey = text(&params, "ed25519_pubkey_hex");
        let started = guarded(
            client.start(
                token(&start),
                &target,
                actor,
                StartParams {
                    method: text(&params, "method"),
                    ed25519_pubkey_hex: pubkey,
                    loopback_port: params["loopback_port"]
                        .as_u64()
                        .unwrap()
                        .try_into()
                        .unwrap(),
                    handoff_secret: text(&params, "handoff_secret"),
                },
            ),
        )
        .await
        .result
        .unwrap();
        assert_eq!(started.set.scope, RemovalScope::Account);
        assert!(client.valid_approval_url(&started.approval_url, &started.flow_id));

        let request = body(&sealed, "request");
        let code = text(&request, "completion_code");
        let checked = guarded(completion_client.completion_challenge(&started.flow_id, code))
            .await
            .result
            .unwrap()
            .check(
                target.account,
                &started.flow_id,
                &hex::decode(pubkey).unwrap().try_into().unwrap(),
                code,
            )
            .unwrap();
        // Test the rebuilt signing line against the recorded signature; production does not
        // verify the service's MAC or use a signing key from a recording.
        let request = body(&complete, "request");
        let signature = text(&request, "sig_hex");
        let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(
            &hex::decode(pubkey).unwrap().try_into().unwrap(),
        )
        .unwrap();
        let signature_bytes = ed25519_dalek::Signature::from_bytes(
            &hex::decode(signature).unwrap().try_into().unwrap(),
        );
        verifying_key
            .verify_strict(checked.signing_bytes(), &signature_bytes)
            .unwrap();
        let proof =
            guarded(completion_client.complete(&started.flow_id, code, &checked, signature))
                .await
                .result
                .unwrap();
        assert_eq!(
            validate_proof(
                &proof.attestation,
                target.account,
                target.x25519_pubkey_hex,
                1_924_779_600_000
            ),
            Ok(1_924_779_900_000)
        );
        assert_eq!(
            text(&challenge["request"]["headers"], "CK-Step-Up"),
            proof.attestation
        );

        let checked = guarded(client.removal_challenge(
            token(&challenge),
            &proof.attestation,
            &target,
            actor,
        ))
        .await
        .result
        .unwrap();
        assert_eq!(checked.transcript.as_str(), text(&wire, "transcript"));
        assert_eq!(checked.set.warning, LastApproverWarning::NothingSaid);
        let result = guarded(
            client.decide(
                token(&decide),
                text(&decide["request"], "body").as_bytes(),
                &checked.challenge,
                checked.set.scope,
                checked
                    .set
                    .entries
                    .iter()
                    .map(|entry| (entry.roster(), entry.device_id())),
            ),
        )
        .await
        .result
        .unwrap();
        assert_eq!(
            result.removal.state,
            body(&decide, "reply")["removal"]["state"]
        );
        assert_requests(&rdv, &[&start, &challenge, &decide]);
        assert_requests(&account, &[&sealed, &complete]);
    }
}

#[tokio::test]
async fn desktop_removal_feature_and_time_checks_use_only_their_own_route() {
    let service = Service::new().await;
    let client = RemovalClient::new(&service.config).unwrap();
    let record = removal_recording("device record feature off");
    // Recorded: the record body is a 200, but no feature is advertised.
    set_recorded(&service, &[&record]);
    assert!(!guarded(client.service_support(token(&record)))
        .await
        .result
        .unwrap());
    assert_requests(&service, &[&record]);

    // Constructed: the record body is unused, and only the exact comma-separated token counts.
    for (feature, expected) in [
        ("beta, removals-other , another", true),
        ("removals-other-v1, Removals-Other", false),
    ] {
        service.set(
            RECORD,
            [Reply::Answer {
                status: 200,
                headers: format!("CK-Account-Features: {feature}\r\n"),
                body: "not JSON".into(),
            }],
        );
        let reply = guarded(client.service_support("test-token")).await;
        assert_eq!(reply.headers["ck-account-features"], feature);
        assert_eq!(reply.result.unwrap(), expected);
    }
    // Recorded: a feature header on approvals is not proof of support on record.
    let approvals = removal_recording("device feature on");
    set_recorded(&service, &[&approvals]);
    assert!(matches!(
        guarded(client.time_check(token(&approvals), ACCOUNT))
            .await
            .result,
        Err(Failure::InvalidReply)
    ));

    // Adapted: add only Date to the approvals recording; this makes it a valid time check.
    *service.date.lock().unwrap() = Some(DATE);
    let dated = guarded(client.time_check(token(&approvals), ACCOUNT)).await;
    assert_eq!(dated.date_ms(), Some(1_700_000_000_000));
    dated.result.unwrap();
    // Constructed: a valid Date alone is not enough on a malformed 200.
    service.set(
        DEVICES,
        [ok(json!({"enrollments":[], "cursor":"page-two"}))],
    );
    let malformed = guarded(client.time_check("test-token", ACCOUNT)).await;
    assert_eq!(malformed.date_ms(), Some(1_700_000_000_000));
    assert!(matches!(malformed.result, Err(Failure::InvalidReply)));
}

#[tokio::test]
async fn desktop_removal_refusals_are_route_specific_and_keep_the_date() {
    let service = Service::new().await;
    *service.date.lock().unwrap() = Some(DATE);
    let client = RemovalClient::new(&service.config).unwrap();
    let form = removal_recording("connected computer (off): challenge");
    let wire = body(&form, "reply");
    let target = target(&wire, TargetKind::Computer);
    let actor = text(&wire, "actor_device_id");
    // Constructed: change only the status, error, or envelope of a comparable case.
    for (status, body, expected) in [
        (401, r#"{"error":"auth_failed"}"#, "token"),
        (401, r#"{"error":"device_token_expired"}"#, "token"),
        (401, r#"{"error":"revoked"}"#, "token"),
        (401, r#"{"error":"approver_removed"}"#, "approver_removed"),
        (
            403,
            r#"{"error":"account_deleted","message":"not retained"}"#,
            "deleted",
        ),
        (
            403,
            r#"{"error":"account_deleted","message":null}"#,
            "invalid",
        ),
        (403, r#"{"error":"revoked"}"#, "invalid"),
        (409, r#"{"error":"attestation_spent"}"#, "attestation_spent"),
        (
            409,
            r#"{"error":"attestation_spent","retry_after_s":7}"#,
            "invalid",
        ),
        (
            429,
            r#"{"error":"rate_limited","retry_after_s":7}"#,
            "rate_limited",
        ),
        (
            429,
            r#"{"error":"challenge_limit","retry_after_s":7}"#,
            "challenge_limit",
        ),
        (429, r#"{"error":"rate_limited"}"#, "invalid"),
        (
            429,
            r#"{"error":"attestation_spent","retry_after_s":7}"#,
            "invalid",
        ),
        (
            503,
            r#"{"error":"approval_unavailable","retry_after_s":7}"#,
            "approval_unavailable",
        ),
        (426, "not JSON", "update"),
    ] {
        service.set(CHALLENGE, [answer(status, body)]);
        let reply = guarded(client.removal_challenge("test-token", "proof", &target, actor)).await;
        assert_eq!(reply.status, Some(status));
        assert_eq!(reply.date_ms(), Some(1_700_000_000_000));
        let failure = reply.result.err().expect("refusal was not success");
        let name = match failure {
            Failure::RefusedToken(_) => "token",
            Failure::AccountDeleted => "deleted",
            Failure::InvalidReply => "invalid",
            Failure::UpdateRequired => "update",
            Failure::Refused(refusal) => {
                assert_eq!(
                    refusal.retry_after_s,
                    matches!(status, 429 | 503).then_some(7)
                );
                refusal.code
            }
            _ => panic!("expected a refusal, got {failure:?}"),
        };
        assert_eq!(name, expected, "{status} {body}");
    }
    service.set(
        RECORD,
        [answer(
            429,
            r#"{"error":"challenge_limit","retry_after_s":7}"#,
        )],
    );
    assert!(matches!(
        guarded(client.service_support("test-token")).await.result,
        Err(Failure::InvalidReply)
    ));
    service.set(COMPLETION, [answer(401, r#"{"error":"auth_failed"}"#)]);
    let client = RemovalClient::with_test_account_origin(
        &service.config,
        service
            .config
            .relay_base_url
            .replace("ws://", "http://")
            .parse()
            .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        guarded(client.completion_challenge("flow", "code"))
            .await
            .result,
        Err(Failure::Refused(Refusal {
            code: "auth_failed",
            ..
        }))
    ));
}

#[tokio::test]
async fn desktop_removal_neither_redirects_nor_retries_a_lost_post() {
    let service = Service::new().await;
    let client = RemovalClient::new(&service.config).unwrap();
    let sample = removal_recording("connected computer (off): challenge");
    let wire = body(&sample, "reply");
    let target = target(&wire, TargetKind::Computer);
    let actor = text(&wire, "actor_device_id");
    // Constructed: a redirect from the record route must not be followed.
    service.set(
        RECORD,
        [Reply::Answer {
            status: 302,
            headers: "Location: /v1/device/approvals\r\n".into(),
            body: "".into(),
        }],
    );
    let redirect = guarded(client.service_support("test-token")).await;
    assert_eq!(redirect.status, Some(302));
    assert!(matches!(redirect.result, Err(Failure::InvalidReply)));
    assert_eq!(service.take_requests(), [(RECORD.into(), String::new())]);

    // Constructed: lose the first decision reply; a retry would get the second answer.
    service.set(
        DECIDE,
        [Reply::Lost, answer(409, r#"{"error":"challenge_expired"}"#)],
    );
    set_recorded(&service, &[&sample]);
    let checked = guarded(client.removal_challenge(token(&sample), "proof", &target, actor))
        .await
        .result
        .unwrap();
    let decide = || {
        client.decide(
            "test-token",
            b"{}",
            &checked.challenge,
            checked.set.scope,
            checked
                .set
                .entries
                .iter()
                .map(|entry| (entry.roster(), entry.device_id())),
        )
    };
    let lost = guarded(decide()).await;
    assert!(matches!(lost.result, Err(Failure::Transport)));
    assert_eq!(service.take_requests().len(), 2);

    // Constructed: test the request timeout without waiting 30 wall-clock seconds.
    service.set(DECIDE, [Reply::Silence]);
    let skip = async {
        service.arrived(1).await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(30)).await;
        tokio::time::resume();
    };
    let began = tokio::time::Instant::now();
    let (silent, ()) = tokio::join!(timeout(Duration::from_secs(31), decide()), skip);
    let silent = silent.expect("the request limit is 30 seconds");
    assert!(began.elapsed() >= Duration::from_secs(30));
    assert!(matches!(silent.result, Err(Failure::Transport)));
    assert_eq!(service.take_requests().len(), 1);
}

#[tokio::test]
async fn desktop_removal_checks_the_ordered_set_and_every_decision_binding() {
    let service = Service::new().await;
    let client = RemovalClient::new(&service.config).unwrap();
    let sample = removal_recording("connected computer (off): challenge");
    let decision = removal_recording("connected computer (off): decide");
    let wire = body(&sample, "reply");
    let actor = text(&wire, "actor_device_id");
    let computer = target(&wire, TargetKind::Computer);
    let phone = target(&wire, TargetKind::Phone);
    let key = computer.x25519_pubkey_hex;
    let machine = "01R0JWVT40GXFS8PZKJ2D6G0YZ";
    let (first, second) = ("01".repeat(32), "02".repeat(32));

    // Adapted: replace only the scope and entries headers; the target kind is supplied by the app.
    for (label, kind, scope, entries, valid) in [
        (
            "paired with linked apps",
            &computer,
            "account",
            format!("rendezvous:{key}, machine:{machine}, rendezvous:{first}, rendezvous:{second}"),
            true,
        ),
        (
            "entry with linked app",
            &computer,
            "entry",
            format!("rendezvous:{key}, rendezvous:{first}"),
            true,
        ),
        (
            "phone with linked app",
            &phone,
            "account",
            format!("rendezvous:{key}, rendezvous:{first}"),
            true,
        ),
        (
            "phone entry scope",
            &phone,
            "entry",
            format!("rendezvous:{key}, rendezvous:{first}"),
            false,
        ),
        (
            "phone with machine",
            &phone,
            "account",
            format!("rendezvous:{key}, machine:{machine}"),
            false,
        ),
        (
            "account missing machine",
            &computer,
            "account",
            format!("rendezvous:{key}, rendezvous:{first}"),
            false,
        ),
        (
            "machine in entry scope",
            &computer,
            "entry",
            format!("rendezvous:{key}, machine:{machine}"),
            false,
        ),
        (
            "linked IDs descending",
            &computer,
            "entry",
            format!("rendezvous:{key}, rendezvous:{second}, rendezvous:{first}"),
            false,
        ),
        (
            "duplicate target",
            &computer,
            "entry",
            format!("rendezvous:{key}, rendezvous:{key}"),
            false,
        ),
        (
            "actor included",
            &computer,
            "entry",
            format!("rendezvous:{key}, rendezvous:{actor}"),
            false,
        ),
        (
            "other roster",
            &computer,
            "entry",
            format!("rendezvous:{key}, other:{first}"),
            false,
        ),
        (
            "upper-case connection ID",
            &computer,
            "entry",
            format!(
                "rendezvous:{key}, rendezvous:{}",
                actor.to_ascii_uppercase()
            ),
            false,
        ),
    ] {
        let response = Reply::Answer {
            status: 200,
            headers: format!("CK-Removal-Scope: {scope}\r\nCK-Removal-Entries: {entries}\r\n"),
            body: text(&sample["reply"], "body").into(),
        };
        service.set(CHALLENGE, [response]);
        let result = guarded(client.removal_challenge("token", "proof", kind, actor))
            .await
            .result;
        if valid {
            assert!(result.is_ok(), "{label}");
        } else {
            assert!(matches!(result, Err(Failure::InvalidReply)), "{label}");
        }
    }
    // Adapted: vary only list length, then whether the scope header was repeated.
    for (count, repeated, valid) in [(49, false, true), (50, false, false), (49, true, false)] {
        let links = (1..=count)
            .map(|id| format!(", rendezvous:{id:064x}"))
            .collect::<String>();
        let mut headers = format!("CK-Removal-Scope: account\r\nCK-Removal-Entries: rendezvous:{key}, machine:{machine}{links}\r\n");
        if repeated {
            headers.push_str("CK-Removal-Scope: account\r\n");
        }
        service.set(
            CHALLENGE,
            [Reply::Answer {
                status: 200,
                headers,
                body: text(&sample["reply"], "body").into(),
            }],
        );
        let result = guarded(client.removal_challenge("token", "proof", &computer, actor))
            .await
            .result;
        assert_eq!(
            result.is_ok(),
            valid,
            "{count} links, repeated scope {repeated}"
        );
    }

    // Adapted: replace both the fingerprint field and its transcript occurrence. Rebuilding
    // the transcript alone would still match; validation must compare it to the bound keys.
    let fingerprint = text(&wire, "target_approval_fingerprint");
    let mut bad = sample.clone();
    bad["reply"]["body"] =
        json!(text(&sample["reply"], "body").replace(fingerprint, &"01".repeat(32)));
    set_recorded(&service, &[&bad]);
    assert!(matches!(
        guarded(client.removal_challenge("token", "proof", &computer, actor))
            .await
            .result,
        Err(Failure::InvalidReply)
    ));

    set_recorded(&service, &[&sample]);
    let checked = guarded(client.removal_challenge("token", "proof", &computer, actor))
        .await
        .result
        .unwrap();
    let send = || {
        client.decide(
            "token",
            text(&decision["request"], "body").as_bytes(),
            &checked.challenge,
            checked.set.scope,
            checked
                .set
                .entries
                .iter()
                .map(|entry| (entry.roster(), entry.device_id())),
        )
    };
    set_recorded(&service, &[&decision]);
    assert!(guarded(send()).await.result.is_ok());
    // Adapted: each candidate changes just one recorded decision member.
    let original = body(&decision, "reply");
    for (member, value) in [
        ("/removal/state", json!("pending")),
        ("/removal/removal_id", json!(ID)),
        ("/removal/account", json!(ACCOUNT)),
        ("/removal/target_approval_generation", json!("2")),
        ("/removal/kind", json!("rotate-token")),
        ("/scope", json!("entry")),
        ("/entries/1/device_id", json!(ID)),
    ] {
        let mut changed = original.clone();
        *changed.pointer_mut(member).unwrap() = value;
        service.set(DECIDE, [ok(changed)]);
        assert!(
            matches!(guarded(send()).await.result, Err(Failure::InvalidReply)),
            "{member}"
        );
    }
}

#[tokio::test]
async fn desktop_removal_browser_material_is_bound_before_use() {
    let service = Service::new().await;
    let client = RemovalClient::with_test_account_origin(
        &service.config,
        service
            .config
            .relay_base_url
            .replace("ws://", "http://")
            .parse()
            .unwrap(),
    )
    .unwrap();
    let sealed = removal_recording("connected computer (off): complete challenge");
    let start = removal_recording("connected computer (off): start");
    let challenge = removal_recording("connected computer (off): challenge");
    let complete = removal_recording("connected computer (off): complete");
    let wire = body(&challenge, "reply");
    let target = target(&wire, TargetKind::Computer);
    let code_request = body(&sealed, "request");
    let flow = text(&code_request, "flow_id");
    let code = text(&code_request, "completion_code");
    let key: [u8; 32] = hex::decode(text(&body(&start, "request"), "ed25519_pubkey_hex"))
        .unwrap()
        .try_into()
        .unwrap();
    // Recorded for comparison, then adapted: only the outer expiry is shortened.
    let mut reply = body(&sealed, "reply");
    set_recorded(&service, &[&sealed]);
    let checked = guarded(client.completion_challenge(flow, code))
        .await
        .result
        .unwrap()
        .check(target.account, flow, &key, code)
        .ok()
        .unwrap();
    assert_eq!(checked.expires_at_ms, 1_924_779_900_000);
    reply["expires_at_ms"] = json!(1_924_779_800_000_u64);
    service.set(COMPLETION, [ok(reply)]);
    let shorter = guarded(client.completion_challenge(flow, code))
        .await
        .result
        .unwrap()
        .check(target.account, flow, &key, code)
        .ok()
        .unwrap();
    assert_eq!(shorter.expires_at_ms, 1_924_779_800_000);
    // Adapted: change only the expected account, flow, key or code from the recorded bindings.
    let other_code = URL_SAFE_NO_PAD.encode([1; 32]);
    for (account, flow_id, key, completion_code) in [
        (ACCOUNT, flow, &key, code),
        (target.account, ID, &key, code),
        (target.account, flow, &[1; 32], code),
        (target.account, flow, &key, other_code.as_str()),
    ] {
        let reply = guarded(client.completion_challenge(flow, code))
            .await
            .result
            .unwrap();
        assert_eq!(
            reply.check(account, flow_id, key, completion_code).err(),
            Some(ProofError::Invalid)
        );
    }

    let returned = body(&complete, "reply");
    let proof = text(&returned, "attestation");
    let expiry = validate_proof(
        proof,
        target.account,
        target.x25519_pubkey_hex,
        1_924_779_600_000,
    )
    .unwrap();
    assert_eq!(
        validate_proof(proof, target.account, target.x25519_pubkey_hex, expiry),
        Err(ProofError::Expired)
    );
    let parts: Vec<_> = proof.split('.').collect();
    let decoded =
        |part| serde_json::from_slice::<Value>(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap();
    // Adapted: change only the indicated header or claim; retain the original signature bytes.
    for (segment, member, value) in [
        (0, "/typ", json!("ck-other+jwt")),
        (1, "/iss", json!("https://unknown.invalid")),
        (
            1,
            "/aud",
            json!("cortexkit-account:step-up:machine_revoke_other"),
        ),
        (1, "/account", json!(ACCOUNT)),
        (1, "/purpose", json!("something_else")),
        (1, "/operation", json!("machine_revoke_other")),
        (1, "/target/account", json!(ACCOUNT)),
        (1, "/target/device_id", json!(PHONE)),
        (1, "/request_hash", json!("01".repeat(32))),
        (1, "/iat", json!(1_924_779_601_u64)),
        (1, "/exp", json!(1_924_779_901_u64)),
        (1, "/jti", json!("")),
        (1, "/extra", json!(true)),
    ] {
        let mut changed = decoded(parts[segment]);
        if let Some(claim) = changed.pointer_mut(member) {
            *claim = value;
        } else {
            changed["extra"] = value;
        }
        let serialized = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&changed).unwrap());
        let mut parts = parts.clone();
        parts[segment] = &serialized;
        assert_eq!(
            validate_proof(
                &parts.join("."),
                target.account,
                target.x25519_pubkey_hex,
                0
            ),
            Err(ProofError::Invalid),
            "{member}"
        );
    }
    // Adapted: change only the proof signature bytes or the approval URL origin.
    // The local check binds claims, but the service verifies the proof signature.
    let unverified = format!(
        "{}.{}.{}",
        parts[0],
        parts[1],
        URL_SAFE_NO_PAD.encode([0; 64])
    );
    assert_eq!(
        validate_proof(&unverified, target.account, target.x25519_pubkey_hex, 0),
        Ok(expiry)
    );
    let flow_reply = body(&start, "reply");
    let url = text(&flow_reply, "approval_url");
    let production = RemovalClient::new(&service.config).unwrap();
    assert!(production.valid_approval_url(url, flow));
    assert!(
        !production.valid_approval_url(&url.replace("account.cortexkit.io", "wrong.invalid"), flow)
    );
}

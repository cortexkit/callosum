use super::*;
use crate::{roster::LocalTrust, runtime::qr_pairing_tests::Fixture, store::PermissionGroup};
use std::future::ready;

fn fixture() -> Fixture {
    let f = Fixture::new();
    f.store
        .roster_upsert(f.phone, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    f.store
        .edit_device_configuration(|state| {
            state.groups.insert(
                "basic".into(),
                PermissionGroup {
                    expose: vec![json!({"module":"notes","operation":"list"})],
                    share_operations: Vec::new(),
                },
            );
            state.groups.insert(
                "expanded".into(),
                PermissionGroup {
                    expose: vec![
                        json!({"module":"notes","operation":"list"}),
                        json!({"module":"notes","tool":"read"}),
                    ],
                    share_operations: vec![json!({"module":"notes","operation":"list"})],
                },
            );
            state.devices.push(PairedDevice {
                public_key: f.phone,
                name: "My device".into(),
                address: None,
                bind_session: "fed-peer-test".into(),
                permission_group: Some("basic".into()),
            });
            Ok(())
        })
        .unwrap();
    f
}

fn requests() -> [(Value, &'static str); 3] {
    [
        (
            json!({"method":SET_CLASS,"params":{"peer":"My device","class":"phone"}}),
            "Set \"My device\" as a phone?",
        ),
        (
            json!({"method":SET_PROFILE,"params":{"peer":"My device","group":"expanded"}}),
            "Give \"My device\" access to 2 more operations?",
        ),
        (
            json!({"method":EXPOSE_EDIT,"params":{"add":true,"group":"basic","module":"notes","tool":"read"}}),
            "Give the \"basic\" group 1 more operation (used by My device)?",
        ),
    ]
}

async fn call(
    f: &Fixture,
    request: &Value,
    confirm: impl FnOnce(String) -> std::future::Ready<Result<(), OperatorConfirmError>>,
) -> HandlerOutcome {
    handle_with(
        f.store.clone(),
        f.local.public(),
        Some(&Principal::Direct),
        request,
        true,
        confirm,
    )
    .await
}

fn code(outcome: HandlerOutcome) -> String {
    match outcome {
        HandlerOutcome::Error { code, .. } | HandlerOutcome::ErrorWithDetail { code, .. } => code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn snapshot(f: &Fixture) -> (DeviceConfiguration, RosterEntry) {
    (
        f.store.device_configuration().unwrap(),
        f.store.roster_entry(f.phone).unwrap().unwrap(),
    )
}

#[tokio::test]
async fn widening_for_a_device_missing_from_the_account_list_still_asks() {
    let f = fixture();
    // This is the bit that an authoritative account list changes without
    // deleting the verified pairing or its configured permission group.
    let changed = rusqlite::Connection::open(&f.path)
        .unwrap()
        .execute(
            "UPDATE roster SET gone_from_account = 1 WHERE peer_pubkey_hex = ?1",
            [f.phone.to_hex()],
        )
        .unwrap();
    assert_eq!(changed, 1);
    let (state, row) = snapshot(&f);
    assert!(row.gone_from_account && !row.effective_verified());
    for (request, expected) in requests().into_iter().skip(1) {
        let refuse_terminal = handle_with(
            f.store.clone(),
            f.local.public(),
            Some(&Principal::Direct),
            &request,
            false,
            |_| -> std::future::Ready<Result<(), OperatorConfirmError>> {
                panic!("the app-only setting must refuse before prompting")
            },
        )
        .await;
        assert_eq!(code(refuse_terminal), "fed_app_only");
        let declined = call(&f, &request, |summary| {
            assert_eq!(summary, expected);
            ready(Err(OperatorConfirmError::Declined))
        })
        .await;
        assert_eq!(code(declined), confirmation::REFUSED);
        assert_eq!(snapshot(&f).0, state);
    }
    let expose = &requests()[2].0;
    let approved = call(&f, expose, |_| ready(Ok(()))).await;
    let HandlerOutcome::Response(body) = approved else {
        panic!("{approved:?}")
    };
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        body["devices"],
        json!([{"name":"My device","verified":false}])
    );
    assert_ne!(snapshot(&f).0, state);

    let mut suspended = row;
    suspended.provenance = Provenance::OrgGrant(OrgMembership::Suspended);
    suspended.gone_from_account = false;
    let profile: Request = serde_json::from_value(requests()[1].0.clone()).unwrap();
    let edit = prepare(
        &mut state.clone(),
        &[(f.phone, suspended)],
        f.local.public(),
        &profile,
    )
    .unwrap();
    assert_eq!(edit.summary.as_deref(), Some(requests()[1].1));
}

#[tokio::test]
async fn future_profiles_and_their_exposure_prompt_only_for_widening() {
    let f = fixture();
    f.store
        .edit_device_configuration(|state| {
            state
                .remote_pair_groups
                .insert("phone".into(), "basic".into());
            Ok(())
        })
        .unwrap();
    let set = |group: Option<&str>| json!({"method":SET_FUTURE_PROFILE,"params":{"class":"phone","group":group}});
    let expanded = set(Some("expanded"));
    let decline = call(&f, &expanded, |summary| {
        assert_eq!(
            summary,
            "Give phones that another computer adds 2 more operations with the \"expanded\" group?"
        );
        ready(Err(OperatorConfirmError::Declined))
    })
    .await;
    assert_eq!(code(decline), confirmation::REFUSED);
    assert_eq!(snapshot(&f).0.remote_pair_groups["phone"], "basic");
    assert!(matches!(
        call(&f, &expanded, |_| ready(Ok(()))).await,
        HandlerOutcome::Response(_)
    ));
    assert_eq!(snapshot(&f).0.remote_pair_groups["phone"], "expanded");

    let expose = json!({"method":EXPOSE_EDIT,"params":{"add":true,"group":"expanded","module":"notes","tool":"write"}});
    let before = snapshot(&f).0;
    let refused = call(&f, &expose, |summary| {
        assert!(
            summary.contains("used by devices that another computer adds"),
            "{summary}"
        );
        ready(Err(OperatorConfirmError::Declined))
    })
    .await;
    assert_eq!(code(refused), confirmation::REFUSED);
    assert_eq!(snapshot(&f).0, before);
    let HandlerOutcome::Response(body) = call(&f, &expose, |_| ready(Ok(()))).await else {
        panic!("the same addition should pass with approval");
    };
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["devices"], json!([]));
    assert_eq!(body["used_for_future_devices"], true);

    for narrow in [set(Some("basic")), set(None)] {
        assert!(matches!(
            call(&f, &narrow, |_| panic!("narrowing does not prompt")).await,
            HandlerOutcome::Response(_)
        ));
    }
    assert!(!snapshot(&f).0.remote_pair_groups.contains_key("phone"));
}

#[test]
fn add_peer_does_not_configure_an_already_verified_key() {
    let f = fixture();
    f.store
        .edit_device_configuration(|state| {
            state.devices.clear();
            Ok(())
        })
        .unwrap();
    let add = |public_key| {
        crate::store::add_unpaired_device(
            &f.path,
            f.local.public(),
            PairedDevice {
                public_key,
                name: "Declared device".into(),
                address: None,
                bind_session: "fed-peer-test".into(),
                permission_group: None,
            },
        )
    };
    assert!(add(f.phone)
        .unwrap_err()
        .to_string()
        .contains("already verified"));
    assert!(f.store.device_configuration().unwrap().devices.is_empty());
    let unpaired = fed_core::identity::DeviceKeypair::generate()
        .unwrap()
        .public();
    add(unpaired).unwrap();
    assert!(f.store.roster_entry(unpaired).unwrap().is_none());
    assert_eq!(
        f.store.device_configuration().unwrap().devices[0].permission_group,
        None
    );
}

#[tokio::test]
async fn trust_management_grants_require_approval_and_leave_state_unchanged_on_failure() {
    let expected = [
        OperatorConfirmError::Declined,
        OperatorConfirmError::PresenceUnavailable,
        OperatorConfirmError::OperationInvalid,
    ];
    for (index, (request, text)) in requests().into_iter().enumerate() {
        let f = fixture();
        let before = snapshot(&f);
        for refusal in &expected {
            let result = call(&f, &request, |summary| {
                assert_eq!(summary, text);
                ready(Err(*refusal))
            })
            .await;
            assert_eq!(code(result), "fed_operator_confirmation_refused");
            assert_eq!(snapshot(&f), before);
        }
        let result = call(&f, &request, |_| {
            ready(Err(OperatorConfirmError::PresenceSetupRequired))
        })
        .await;
        confirmation::test_support::assert_setup_required(&result, "No change was made.");
        assert_eq!(snapshot(&f), before);
        let result = call(&f, &request, |summary| {
            assert_eq!(summary, text);
            ready(Ok(()))
        })
        .await;
        assert!(matches!(result, HandlerOutcome::Response(_)), "{result:?}");
        let (state, row) = snapshot(&f);
        match index {
            0 => {
                assert_eq!(row.device_class, Some(DeviceClass::Phone));
                assert_eq!(state, before.0);
                let result = call(&f, &request, |_| {
                    panic!("an existing class cannot be edited")
                })
                .await;
                assert_eq!(code(result), "fed_bad_request");
            }
            1 => assert_eq!(
                state.devices[0].permission_group.as_deref(),
                Some("expanded")
            ),
            2 => assert_eq!(
                state.groups["basic"].expose,
                vec![
                    json!({"module":"notes","operation":"list"}),
                    json!({"module":"notes","tool":"read"})
                ]
            ),
            _ => unreachable!(),
        }
    }
}

#[tokio::test]
async fn trust_management_app_only_gates_class_and_access_increases_but_not_removals() {
    for (index, (request, _)) in requests().into_iter().enumerate() {
        let f = fixture();
        let before = snapshot(&f);
        let denied = handle_with(
            f.store.clone(),
            f.local.public(),
            Some(&Principal::Direct),
            &request,
            false,
            |_| async { panic!("a route refusal must not prompt") },
        )
        .await;
        assert_eq!(code(denied), "fed_app_only");
        assert_eq!(snapshot(&f), before);
        let accepted = call(&f, &request, |_| ready(Ok(()))).await;
        assert!(matches!(accepted, HandlerOutcome::Response(_)));
        let mut narrower = request;
        match index {
            0 => continue,
            1 => narrower["params"]["group"] = json!("basic"),
            2 => narrower["params"]["add"] = json!(false),
            _ => unreachable!(),
        }
        let removed = handle_with(
            f.store.clone(),
            f.local.public(),
            Some(&Principal::Direct),
            &narrower,
            false,
            |_| async { panic!("a narrower grant must not prompt") },
        )
        .await;
        assert!(
            matches!(removed, HandlerOutcome::Response(_)),
            "{removed:?}"
        );
    }
}

#[tokio::test]
async fn peer_profile_reply_reports_authoritative_noop_and_update() {
    let f = fixture();
    for (group, changed) in [("basic", false), ("expanded", true), ("expanded", false)] {
        let before = snapshot(&f).0;
        let outcome = call(
            &f,
            &json!({"method":SET_PROFILE,"params":{"peer":"My device","group":group}}),
            |_| {
                assert!(changed, "a no-op must not prompt");
                ready(Ok(()))
            },
        )
        .await;
        let HandlerOutcome::Response(body) = outcome else {
            panic!("{outcome:?}");
        };
        let reply: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(reply["changed"], changed);
        assert_eq!(reply["fingerprint"], f.phone.fingerprint());
        assert_eq!(reply["name"], "My device");
        assert_eq!(reply["group"], group);
        assert_eq!(before == snapshot(&f).0, !changed);
    }
}

#[tokio::test]
async fn trust_management_refuses_non_direct_callers() {
    let f = fixture();
    let before = snapshot(&f);
    for (mut request, _) in requests() {
        request["principal"] = json!("direct");
        for caller in [
            None,
            Some(Principal::Unverified),
            Some(Principal::Reserved {
                module_id: "callosum".into(),
            }),
        ] {
            let result = handle_with(
                f.store.clone(),
                f.local.public(),
                caller.as_ref(),
                &request,
                true,
                |_| ready(Err(OperatorConfirmError::Declined)),
            )
            .await;
            assert_eq!(code(result), "fed_not_authorized");
        }
    }
    assert_eq!(snapshot(&f), before);
}

#[tokio::test]
async fn expose_edit_reports_creation_and_configured_devices() {
    let f = fixture();
    for (group, tool, created, device_count) in [
        ("unused", "read", true, 0),
        ("unused", "write", false, 0),
        ("basic", "read", false, 1),
    ] {
        let request = json!({"method":EXPOSE_EDIT,"params":{
            "add":true,"group":group,"module":"notes","tool":tool
        }});
        let outcome = call(&f, &request, |_| ready(Ok(()))).await;
        let HandlerOutcome::Response(body) = outcome else {
            panic!("expected a response");
        };
        let reply: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(reply["created"], created);
        assert_eq!(reply["devices"].as_array().unwrap().len(), device_count);
        if device_count == 1 {
            assert_eq!(reply["devices"][0]["name"], "My device");
        }
    }
}

#[tokio::test]
async fn trust_management_no_prompt_for_narrowing_or_preparing_an_unpaired_device() {
    let f = fixture();
    f.store
        .edit_device_configuration(|state| {
            state.devices[0].permission_group = Some("expanded".into());
            Ok(())
        })
        .unwrap();
    for request in [
        json!({"method":SET_PROFILE,"params":{"peer":"My device","group":"basic"}}),
        json!({"method":EXPOSE_EDIT,"params":{"add":false,"group":"basic","module":"notes","operation":"list"}}),
        json!({"method":EXPOSE_EDIT,"params":{"add":true,"group":"unused","module":"notes","tool":"read"}}),
    ] {
        let result = call(&f, &request, |_| panic!("edit grants no access")).await;
        assert!(matches!(result, HandlerOutcome::Response(_)), "{result:?}");
    }
    f.store
        .roster_upsert(f.phone, RosterEntry::local(LocalTrust::Pending, 2))
        .unwrap();
    let (request, _) = &requests()[1];
    let outcome = call(&f, request, |_| {
        panic!("unverified device is not granted access")
    })
    .await;
    assert!(
        matches!(outcome, HandlerOutcome::Response(_)),
        "{outcome:?}"
    );
    assert_eq!(
        snapshot(&f).0.devices[0].permission_group.as_deref(),
        Some("expanded")
    );
}

#[tokio::test]
async fn expose_prompt_fits_even_when_many_verified_devices_use_the_group() {
    let f = fixture();
    let mut peers = Vec::new();
    for i in 1..12 {
        let key = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        f.store
            .roster_upsert(key, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        peers.push((key, format!("Workstation {i:04}")));
    }
    f.store
        .edit_device_configuration(|state| {
            state
                .devices
                .extend(peers.into_iter().map(|(public_key, name)| PairedDevice {
                    public_key,
                    name,
                    address: None,
                    bind_session: "test".into(),
                    permission_group: Some("basic".into()),
                }));
            Ok(())
        })
        .unwrap();
    let result = call(&f, &requests()[2].0, |summary| {
        assert!(summary.chars().count() <= 200, "{summary}");
        assert!(
            summary.contains("basic")
                && summary.contains("1 more operation")
                && summary.contains("10 more"),
            "{summary}"
        );
        ready(Ok(()))
    })
    .await;
    assert!(matches!(result, HandlerOutcome::Response(_)), "{result:?}");
}

/// Devices that get more access must not say yes to it. Another paired device may.
#[tokio::test]
async fn the_question_for_more_access_leaves_the_changed_devices_out() {
    let f = fixture();
    let [tablet, unchanged] =
        ["04", "05"].map(|byte| PublicKey::from_hex(&byte.repeat(32)).unwrap());
    for (key, name, group) in [
        (tablet, "Tablet", "basic"),
        (unchanged, "Laptop", "expanded"),
    ] {
        f.store
            .roster_upsert(key, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        f.store
            .edit_device_configuration(|state| {
                state.devices.push(PairedDevice {
                    public_key: key,
                    name: name.into(),
                    address: None,
                    bind_session: "test".into(),
                    permission_group: Some(group.into()),
                });
                Ok(())
            })
            .unwrap();
    }
    let presence = PresenceRegistry::new(
        f.store.clone(),
        f.local.public(),
        None,
        crate::forwarder::ServingDrain::new(),
        |_| true,
    );
    let [class, profile, expose] = requests().map(|(request, _)| request);
    let mut share = expose.clone();
    share["params"] =
        json!({"add":true,"group":"basic","module":"notes","operation":"list","share":true});
    for (request, changed) in [
        (class, vec![f.phone]),
        (profile, vec![f.phone]),
        (expose, vec![f.phone, tablet]),
        (share, vec![f.phone, tablet]),
    ] {
        let mut asked = false;
        let refused = handle_asking(
            f.store.clone(),
            f.local.public(),
            Some(&Principal::Direct),
            &request,
            true,
            Some(&presence),
            |summary| {
                asked = true;
                assert_eq!(
                    presence.questions_asked(),
                    [(summary, LeftOut::Devices(changed))]
                );
                ready(Err(OperatorConfirmError::Declined))
            },
        )
        .await;
        assert!(asked, "{request}");
        assert_eq!(code(refused), "fed_operator_confirmation_refused");
        assert!(presence.questions_asked().is_empty());
    }
}

#[tokio::test]
async fn trust_management_typed_confirmation_is_single_use_and_bound_to_the_revision() {
    let f = fixture();
    let (mut request, text) = requests()[1].clone();
    let unsupported = |_| ready(Err(OperatorConfirmError::PresenceUnsupportedPlatform));
    let offer = |outcome| match outcome {
        HandlerOutcome::ErrorWithDetail { code, detail, .. } => {
            assert_eq!(code, confirmation::TYPED_REQUIRED);
            assert_eq!(detail["summary"], text);
            detail["confirm"].clone()
        }
        other => panic!("expected a typed confirmation offer, got {other:?}"),
    };
    let before = snapshot(&f);
    let old = offer(call(&f, &request, unsupported).await);
    assert_eq!(snapshot(&f), before);
    f.store
        .edit_device_configuration(|state| {
            state.groups.entry("other".into()).or_default();
            Ok(())
        })
        .unwrap();
    request["params"]["confirm"] = old;
    assert_eq!(
        code(call(&f, &request, unsupported).await),
        confirmation::STALE
    );
    request["params"].as_object_mut().unwrap().remove("confirm");
    request["params"]["confirm"] = offer(call(&f, &request, unsupported).await);
    assert!(matches!(
        call(&f, &request, unsupported).await,
        HandlerOutcome::Response(_)
    ));
    assert_eq!(
        code(call(&f, &request, unsupported).await),
        confirmation::STALE
    );
}

fn share_edit(add: bool, operation: &str) -> Value {
    json!({"method": EXPOSE_EDIT, "params": {
        "add": add, "group": "basic", "module": "notes", "operation": operation, "share": true
    }})
}

fn share_edit_changed(outcome: HandlerOutcome) -> bool {
    let HandlerOutcome::Response(body) = outcome else {
        panic!("expected a share edit reply, got {outcome:?}");
    };
    serde_json::from_slice::<Value>(&body).unwrap()["changed"]
        .as_bool()
        .unwrap()
}

#[tokio::test]
async fn share_edit_requires_approval_to_add_and_removes_without_prompting() {
    let f = fixture();
    let before = snapshot(&f).0;
    let add = share_edit(true, "list");
    let remove = share_edit(false, "list");
    let declined = call(&f, &add, |summary| {
        assert_eq!(
            summary,
            "Give the \"basic\" group 1 more share-sheet operation (used by My device)?"
        );
        ready(Err(OperatorConfirmError::Declined))
    })
    .await;
    assert_eq!(code(declined), "fed_operator_confirmation_refused");
    assert_eq!(snapshot(&f).0, before);

    let no_prompt = |_| panic!("only a widening edit should prompt");
    assert!(!share_edit_changed(call(&f, &remove, no_prompt).await));
    assert_eq!(snapshot(&f).0, before);
    assert!(share_edit_changed(call(&f, &add, |_| ready(Ok(()))).await));
    let added = snapshot(&f).0;
    assert_eq!(added.groups["basic"].expose, before.groups["basic"].expose);
    assert_eq!(
        added.groups["basic"].share_operations,
        vec![json!({"module":"notes","operation":"list"})]
    );
    assert!(added.revision > before.revision);
    assert!(!share_edit_changed(call(&f, &add, no_prompt).await));
    assert_eq!(snapshot(&f).0, added);

    assert!(share_edit_changed(call(&f, &remove, no_prompt).await));
    let removed = snapshot(&f).0;
    assert_eq!(removed.groups, before.groups);
    assert!(removed.revision > added.revision);
    let mut missing_group = remove;
    missing_group["params"]["group"] = json!("missing");
    assert!(!share_edit_changed(
        call(&f, &missing_group, no_prompt).await
    ));
    assert_eq!(snapshot(&f).0, removed);

    f.store
        .roster_upsert(f.phone, RosterEntry::local(LocalTrust::Pending, 2))
        .unwrap();
    assert!(share_edit_changed(call(&f, &add, no_prompt).await));
}

#[tokio::test]
async fn share_edit_refuses_a_missing_regular_grant_or_a_tool_before_prompting() {
    let f = fixture();
    let before = snapshot(&f).0;
    let no_prompt = |_| panic!("an invalid edit should not prompt");
    let absent = call(&f, &share_edit(true, "write"), no_prompt).await;
    let HandlerOutcome::Error {
        code: refusal_code,
        message,
        ..
    } = absent
    else {
        panic!("expected exposure refusal, got {absent:?}");
    };
    assert_eq!(refusal_code, "fed_bad_request");
    assert!(
        message.contains("group 'basic' must expose operation notes/write"),
        "{message}"
    );

    let tool = json!({"method": EXPOSE_EDIT, "params": {
        "add": true, "group": "basic", "module": "notes", "tool": "read", "share": true
    }});
    assert_eq!(code(call(&f, &tool, no_prompt).await), "fed_bad_request");
    assert_eq!(snapshot(&f).0, before);
}

#[tokio::test]
async fn share_edit_rechecks_the_regular_grant_after_approval() {
    let f = fixture();
    let outcome = call(&f, &share_edit(true, "list"), |_| {
        f.store
            .edit_device_configuration(|state| {
                state.groups.get_mut("basic").unwrap().expose.clear();
                Ok(())
            })
            .unwrap();
        ready(Ok(()))
    })
    .await;
    assert_eq!(code(outcome), confirmation::STALE);
    let state = snapshot(&f).0;
    assert!(state.groups["basic"].expose.is_empty());
    assert!(state.groups["basic"].share_operations.is_empty());
}

#[tokio::test]
async fn share_edit_typed_confirmation_is_bound_to_the_requested_operation() {
    let f = fixture();
    f.store
        .edit_device_configuration(|state| {
            state
                .groups
                .get_mut("basic")
                .unwrap()
                .expose
                .push(json!({"module":"notes","operation":"read"}));
            Ok(())
        })
        .unwrap();
    let before = snapshot(&f).0;
    let unsupported = |_| ready(Err(OperatorConfirmError::PresenceUnsupportedPlatform));
    let mut add = share_edit(true, "list");
    let issue_ticket = || async {
        let outcome = call(&f, &add, unsupported).await;
        let HandlerOutcome::ErrorWithDetail { code, detail, .. } = outcome else {
            panic!("expected typed confirmation, got {outcome:?}");
        };
        assert_eq!(code, confirmation::TYPED_REQUIRED);
        detail["confirm"].clone()
    };
    let mut other = share_edit(true, "read");
    other["params"]["confirm"] = issue_ticket().await;
    assert_eq!(
        code(call(&f, &other, unsupported).await),
        confirmation::STALE
    );
    assert_eq!(snapshot(&f).0, before);

    let confirm = issue_ticket().await;
    add["params"]["confirm"] = confirm;
    assert!(share_edit_changed(call(&f, &add, unsupported).await));
    assert_eq!(
        snapshot(&f).0.groups["basic"].share_operations,
        vec![json!({"module":"notes","operation":"list"})]
    );
}

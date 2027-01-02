use super::*;
use crate::subc::{scripted_daemon, tests::phone_catalog_script_modules};
use std::sync::atomic::Ordering;
use subc_control::{CatalogEntry, CatalogState};
use subc_protocol::{manifest::CapabilityDeclarations, BindIdentity, FrameType};

const KEY: &str = "11223344556677889900aabbccddeeff";
const HUB: &str = "abcdef0102030405abcdef0102030405abcdef0102030405abcdef0102030405";

fn success(operation: Operation, body: Value) -> Result<HubReply, ProviderError> {
    operation.decode(Ok(serde_json::to_vec(&body).unwrap()))
}

fn refusal(operation: Operation, body: Value) -> Result<HubReply, ProviderError> {
    operation.decode(Err(CallError::Module(
        serde_json::from_value(body).unwrap(),
    )))
}

fn preview() -> Value {
    json!({"fleet_id": KEY, "hub_id": HUB, "installed_hub_id": HUB, "join_id": KEY})
}

fn prepared() -> Value {
    json!({"reservation_id": KEY, "installed_hub_id": HUB})
}

#[test]
fn ento_success_requires_exactly_one_envelope() {
    for (operation, result, malformed) in [
        (Operation::LeavePreview, preview(), json!({"fleet_id": KEY})),
        (
            Operation::LeavePrepare,
            prepared(),
            json!({"reservation_id": KEY}),
        ),
        (Operation::MoveCommitted, json!({}), json!({"ok": true})),
        (Operation::LeaveAbort, json!({}), json!({"cleared": true})),
        (Operation::LeaveFinalize, json!({}), json!({"ok": true})),
        (
            Operation::CancelMove,
            json!({"cleared": false}),
            json!({"cleared": "false"}),
        ),
        (
            Operation::AdmitMove,
            json!({"admitted": true, "persistent": true}),
            json!({"admitted": true}),
        ),
    ] {
        assert!(
            success(operation, json!({"result": result})).is_ok(),
            "{operation:?}"
        );
        for bad in [
            json!({"response": result}),
            json!({"result": null}),
            result.clone(),
            json!({"result": {"result": result}}),
            json!({"result": malformed}),
            json!({"result": result, "extra": true}),
        ] {
            assert_eq!(
                success(operation, bad.clone()),
                Err(ProviderError::MalformedReply),
                "{operation:?} {bad}"
            );
        }
        assert_eq!(
            operation.decode(Ok(
                format!(r#"{{"result":{result},"result":{result}}}"#).into_bytes()
            )),
            Err(ProviderError::MalformedReply),
        );
    }
}

#[test]
fn ento_admission_takes_its_kind_from_the_reply() {
    let decode = |result| success(Operation::AdmitMove, json!({"result": result}));
    assert_eq!(
        decode(json!({"admitted": true, "hold_until_ms": 123})),
        Ok(HubReply::Admission(AdmissionHold::Timed(123)))
    );
    assert_eq!(
        decode(json!({"admitted": true, "persistent": true})),
        Ok(HubReply::Admission(AdmissionHold::Persistent))
    );
    for result in [
        json!({"admitted": true, "hold_until_ms": 123, "persistent": true}),
        json!({"admitted": true, "hold_until_ms": 123, "persistent": false}),
        json!({"admitted": true, "hold_until_ms": null, "persistent": true}),
        json!({"admitted": true, "hold_until_ms": "123"}),
        json!({"admitted": true, "hold_until_ms": 123.5}),
        json!({"admitted": true, "persistent": false}),
        json!({"admitted": true}),
        json!({"admitted": false, "persistent": true}),
    ] {
        assert_eq!(
            decode(result.clone()),
            Err(ProviderError::MalformedReply),
            "{result}"
        );
    }
}

#[test]
fn ento_validates_every_id_in_leave_replies() {
    let mut without_fleet = preview();
    without_fleet.as_object_mut().unwrap().remove("fleet_id");
    assert_eq!(
        success(Operation::LeavePreview, json!({"result": without_fleet})),
        Ok(HubReply::LeavePreview(LeavePreview {
            fleet_id: None,
            hub_id: HUB.into(),
            installed_hub_id: HUB.into(),
            join_id: KEY.into(),
        }))
    );
    for (operation, payload) in [
        (Operation::LeavePrepare, prepared()),
        (Operation::LeavePreview, preview()),
    ] {
        assert!(success(operation, json!({"result": payload})).is_ok());
        for (name, value) in payload.as_object().unwrap() {
            let id = value.as_str().unwrap();
            for bad in [
                json!(id[1..]),
                json!(format!("G{}", &id[1..])),
                json!(format!("A{}", &id[1..])),
                json!(8),
                Value::Null,
            ] {
                let mut changed = payload.clone();
                changed[name] = bad;
                assert_eq!(
                    success(operation, json!({"result": changed})),
                    Err(ProviderError::MalformedReply),
                    "{operation:?} {name}"
                );
            }
        }
    }
}

#[test]
fn ento_replays_production_recordings_at_the_raw_boundary() {
    let target: Vec<Value> =
        serde_json::from_str(include_str!("hub_provider_fixtures/target-admission.json")).unwrap();
    let leave: Vec<Value> =
        serde_json::from_str(include_str!("hub_provider_fixtures/standalone-leave.json")).unwrap();
    let own_move: Vec<Value> =
        serde_json::from_str(include_str!("hub_provider_fixtures/own-start-move.json")).unwrap();
    let own_leave: Vec<Value> =
        serde_json::from_str(include_str!("hub_provider_fixtures/own-start-leave.json")).unwrap();
    let own_cancel: Vec<Value> = serde_json::from_str(include_str!(
        "hub_provider_fixtures/own-start-cancel-admission.json"
    ))
    .unwrap();
    assert_eq!((target.len(), leave.len()), (30, 26));
    assert_eq!(
        (own_move.len(), own_leave.len(), own_cancel.len()),
        (14, 9, 4)
    );
    let mut contextual = Vec::new();
    for (source, row) in target
        .iter()
        .map(|row| ("target", row))
        .chain(leave.iter().map(|row| ("leave", row)))
        .chain(own_move.iter().map(|row| ("own-move", row)))
        .chain(own_leave.iter().map(|row| ("own-leave", row)))
        .chain(own_cancel.iter().map(|row| ("own-cancel", row)))
    {
        let name = row["op"].as_str().unwrap();
        let operation = match name {
            "hub.admit_move" => Operation::AdmitMove,
            "hub.cancel_move" => Operation::CancelMove,
            "hub.move_committed" => Operation::MoveCommitted,
            "hub.leave_preview" if row["request"]["own_lists"] == true => {
                Operation::LeavePreviewForOwnLists
            }
            "hub.leave_preview" => Operation::LeavePreview,
            "hub.leave_prepare" => Operation::LeavePrepare,
            "hub.leave_abort" => Operation::LeaveAbort,
            "hub.leave_finalize" => Operation::LeaveFinalize,
            // These rows record ENTO's observable state or other callers, not
            // operations that the Callosum adapter requests.
            "agent.archive" | "hub.move_status" | "hub.join_apply" | "hub.join_cancel" => {
                contextual.push((source, name));
                continue;
            }
            _ => panic!("unrecognized {source} operation: {name}"),
        };
        let reply = &row["reply"];
        if let Some(code) = reply.get("code").and_then(Value::as_str) {
            assert_eq!(
                refusal(operation, reply.clone()),
                Err(ProviderError::Refused {
                    code: code.into(),
                    hold_until_ms: None,
                    retry_after_ms: None,
                    archived_names: (code == "join_archived_agents_present").then(|| {
                        ArchivedNames {
                            shown: vec!["Robin".into()],
                            total: 1,
                        }
                    }),
                }),
                "{source} {row}"
            );
            continue;
        }
        let expected = match (source, name) {
            ("target", "hub.admit_move") if reply["result"].get("hold_until_ms").is_some() => {
                HubReply::Admission(AdmissionHold::Timed(1_800_700))
            }
            (_, "hub.admit_move") => HubReply::Admission(AdmissionHold::Persistent),
            (_, "hub.cancel_move") => HubReply::Cleared(
                row["request"]["request_key"] != "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3",
            ),
            ("own-leave", "hub.leave_preview") => HubReply::JoinId("53".repeat(16)),
            ("own-cancel", "hub.leave_preview") => {
                HubReply::JoinId("00000000000000000000000000000001".into())
            }
            ("leave", "hub.leave_preview") => {
                let join_id = reply["result"]["join_id"].as_str().unwrap();
                assert!(matches!(
                    join_id,
                    "00000000000000000000000000000001" | "00000000000000000000000000000002"
                ));
                HubReply::LeavePreview(LeavePreview {
                    fleet_id: Some("c".repeat(32)),
                    hub_id: "02".repeat(32),
                    installed_hub_id: "01".repeat(32),
                    join_id: join_id.into(),
                })
            }
            ("leave", "hub.leave_prepare") => HubReply::LeavePrepared(LeavePrepared {
                reservation_id: if row["request"]["request_key"]
                    == "b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5"
                {
                    "00000000000000000000000000000003"
                } else {
                    "00000000000000000000000000000004"
                }
                .into(),
                installed_hub_id: "01".repeat(32),
            }),
            (_, "hub.move_committed" | "hub.leave_abort" | "hub.leave_finalize") => {
                HubReply::Acknowledged
            }
            _ => panic!("unrecognized success {source} {row}"),
        };
        assert_eq!(
            success(operation, reply.clone()),
            Ok(expected),
            "{source} {row}"
        );
    }
    assert_eq!(
        contextual,
        [
            ("target", "agent.archive"),
            ("target", "hub.move_status"),
            ("target", "hub.move_status"),
            ("target", "hub.move_status"),
            ("leave", "hub.join_apply"),
            ("leave", "hub.join_cancel"),
        ]
    );
}

#[test]
fn bus_own_hub_decodes_both_forms_without_interpreting_generation() {
    let decode = |body: Value| {
        [
            success(Operation::OwnHubRead, body.clone()),
            success(Operation::OwnHubRead, json!({"result": body})),
        ]
    };
    assert_eq!(
        decode(json!({"own_hub": null})),
        [Ok(HubReply::OwnHub(None)), Ok(HubReply::OwnHub(None))]
    );
    for (generation, expected) in [
        (Value::Null, None),
        (json!("007"), Some("007")),
        (json!("some text"), Some("some text")),
    ] {
        for reply in decode(json!({"own_hub": {"hub_id": HUB, "generation": generation}})) {
            assert_eq!(
                reply,
                Ok(HubReply::OwnHub(Some(OwnHub {
                    hub_id: HUB.into(),
                    generation: expected.map(str::to_owned)
                })))
            );
        }
    }
    for bad in [
        json!({}),
        json!({"own_hub": {"hub_id": HUB}}),
        json!({"own_hub": {"hub_id": HUB, "generation": 7}}),
        json!({"own_hub": {"hub_id": HUB, "generation": false}}),
        json!({"own_hub": {"hub_id": KEY, "generation": null}}),
        json!({"own_hub": {"hub_id": HUB.to_uppercase(), "generation": null}}),
    ] {
        assert_eq!(
            decode(bad),
            [
                Err(ProviderError::MalformedReply),
                Err(ProviderError::MalformedReply)
            ]
        );
    }
}

#[test]
fn bus_status_keeps_named_hub_and_only_retains_safe_setup_detail() {
    for (detail, expected) in [
        (json!("Restore the own hub."), Some("Restore the own hub.")),
        (Value::Null, None),
        (json!(7), None),
        (json!("control\u{001b}"), None),
        (json!("two\nlines"), None),
        (json!("two\u{2028}lines"), None),
        (json!("é".repeat(257)), None),
    ] {
        let body = json!({"linked": true, "state": "ok", "hub": {"id": HUB, "generation": "007", "name": "untrusted"}, "extra": {}, "hub_setup_error": detail});
        for reply in [body.clone(), json!({"result": body})] {
            assert_eq!(
                success(Operation::HubStatus, reply),
                Ok(HubReply::HubStatus(HubStatus {
                    linked: true,
                    generation: Some("007".into()),
                    hub_id: Some(HUB.into()),
                    hub_setup_error: expected.map(str::to_owned),
                }))
            );
        }
    }
    for (unlinked, id, generation) in [
        (
            json!({"linked": false, "state": "not_set_up", "hub": null}),
            None,
            None,
        ),
        (
            json!({"linked": false, "state": "unreachable", "hub": {"id": HUB, "generation": "1"},
                "not_connected": {"reason": "peer_away"}}),
            Some(HUB),
            Some("1"),
        ),
    ] {
        assert_eq!(
            success(Operation::HubStatus, unlinked),
            Ok(HubReply::HubStatus(HubStatus {
                linked: false,
                generation: generation.map(str::to_owned),
                hub_id: id.map(str::to_owned),
                hub_setup_error: None,
            }))
        );
    }
    for bad in [
        json!({"hub": {"id": HUB, "generation": "1"}}),
        json!({"linked": "true", "hub": {"id": HUB, "generation": "1"}}),
        json!({"linked": true, "hub": null}),
    ] {
        assert_eq!(
            success(Operation::HubStatus, bad),
            Err(ProviderError::MalformedReply)
        );
    }
    for hub in [
        json!({"id": HUB}),
        json!({"id": HUB, "generation": 1}),
        json!({"id": KEY, "generation": "1"}),
        json!({"id": HUB.to_uppercase(), "generation": "1"}),
    ] {
        for linked in [true, false] {
            assert_eq!(
                success(Operation::HubStatus, json!({"linked": linked, "hub": hub})),
                Err(ProviderError::MalformedReply),
                "linked={linked}, hub={hub}"
            );
        }
    }
}

#[test]
fn provider_errors_keep_typed_codes_and_only_known_numeric_details() {
    for (operation, code, detail, hold_until_ms, retry_after_ms) in [
        (
            Operation::OwnHubRead,
            "not_ready",
            json!({"retry_after_ms": 4, "arbitrary": "private"}),
            None,
            Some(4),
        ),
        (Operation::OwnHubRead, "not_ready", Value::Null, None, None),
        (
            Operation::OwnHubRead,
            "hub_record_unreadable",
            json!({"retry_after_ms": 4}),
            None,
            None,
        ),
        (
            Operation::AdmitMove,
            "hub_move_held",
            json!({"hold_until_ms": 123}),
            Some(123),
            None,
        ),
        (
            Operation::AdmitMove,
            "join_archived_agents_present",
            json!({"agents": ["private"]}),
            None,
            None,
        ),
    ] {
        let error = refusal(
            operation,
            json!({"code": code, "message": "private provider message", "detail": detail}),
        );
        assert_eq!(
            error,
            Err(ProviderError::Refused {
                code: code.into(),
                hold_until_ms,
                retry_after_ms,
                archived_names: if code == "join_archived_agents_present" {
                    Some(ArchivedNames {
                        shown: vec![],
                        total: 0,
                    })
                } else {
                    None
                },
            })
        );
        assert!(!format!("{error:?}").contains("private"));
    }
    let typed = subc_protocol::ErrorBody::new("target_changed", "private provider message");
    for error in [
        CallError::Module(typed.clone()),
        CallError::RouteDead(Box::new(typed)),
    ] {
        assert_eq!(
            ProviderError::from(error),
            ProviderError::Unclear(Some("target_changed".into()))
        );
    }
    let untyped = CallError::NotSent(Box::new(std::io::Error::other("target_changed")));
    assert_eq!(ProviderError::from(untyped), ProviderError::Unclear(None));

    let long = format!("\u{1b}{}\n", "é".repeat(80));
    for code in [
        "join_archived_agents_present",
        "join_agent_archived_in_fleet",
        "other",
    ] {
        let error = refusal(
            Operation::AdmitMove,
            json!({
                "code": code, "message": "private provider message",
                "detail": {"agents": [
                    {"agent_id": "private", "name": "linnet"}, {"name": "wren"},
                    {"name": long}, {"name": "d"}, {"name": "e"}, {"name": "f"},
                    {"name": "g"}, {"name": "h"}, {"name": "\u{1b}\n"},
                    {"name": 12}, "private"
                ], "other": "private"}
            }),
        );
        let Err(ProviderError::Refused { archived_names, .. }) = &error else {
            panic!("{error:?}")
        };
        if code == "other" {
            assert!(archived_names.is_none());
        } else {
            let names = archived_names.as_ref().unwrap();
            assert_eq!(names.total, 8);
            assert_eq!(
                names.shown,
                vec!["linnet", "wren", &"é".repeat(60), "d", "e"]
            );
        }
        assert!(!format!("{error:?}").contains("private"));
    }
}

#[test]
fn provider_requests_encode_the_key_and_explicit_targets() {
    let preview = LeavePreview {
        fleet_id: Some(KEY.into()),
        hub_id: HUB.into(),
        installed_hub_id: HUB.into(),
        join_id: KEY.into(),
    };
    for (request, method, params) in [
        (
            HubRequest::AdmitMove {
                request_key: KEY,
                target_machine_id: Some(KEY),
                target_must_be_member: false,
                own_lists: false,
                join_id: None,
            },
            "hub.admit_move",
            json!({"request_key": KEY, "target_machine_id": KEY}),
        ),
        (
            HubRequest::AdmitMove {
                request_key: KEY,
                target_machine_id: None,
                target_must_be_member: false,
                own_lists: false,
                join_id: None,
            },
            "hub.admit_move",
            json!({"request_key": KEY, "target_machine_id": null}),
        ),
        (
            HubRequest::AdmitMove {
                request_key: KEY,
                target_machine_id: Some(KEY),
                target_must_be_member: true,
                own_lists: false,
                join_id: None,
            },
            "hub.admit_move",
            json!({"request_key": KEY, "target_machine_id": KEY, "target_must_be_member": true}),
        ),
        (
            HubRequest::AdmitMove {
                request_key: KEY,
                target_machine_id: Some(KEY),
                target_must_be_member: false,
                own_lists: true,
                join_id: None,
            },
            "hub.admit_move",
            json!({"request_key": KEY, "target_machine_id": KEY, "own_lists": true}),
        ),
        (
            HubRequest::AdmitMove {
                request_key: KEY,
                target_machine_id: Some(KEY),
                target_must_be_member: false,
                own_lists: true,
                join_id: Some(KEY),
            },
            "hub.admit_move",
            json!({"request_key": KEY, "target_machine_id": KEY, "own_lists": true, "join_id": KEY}),
        ),
        (
            HubRequest::CancelMove {
                request_key: KEY,
                targeted: true,
            },
            "hub.cancel_move",
            json!({"request_key": KEY}),
        ),
        (
            HubRequest::CancelMove {
                request_key: KEY,
                targeted: false,
            },
            "hub.cancel_move",
            json!({"request_key": KEY}),
        ),
        (
            HubRequest::MoveCommitted {
                request_key: KEY,
                target_hub_id: Some(HUB),
            },
            "hub.move_committed",
            json!({"request_key": KEY, "target_hub_id": HUB}),
        ),
        (
            HubRequest::MoveCommitted {
                request_key: KEY,
                target_hub_id: None,
            },
            "hub.move_committed",
            json!({"request_key": KEY, "target_hub_id": null}),
        ),
        (HubRequest::LeavePreview, "hub.leave_preview", json!({})),
        (
            HubRequest::LeavePreviewForOwnLists,
            "hub.leave_preview",
            json!({"own_lists": true}),
        ),
        (
            HubRequest::LeavePrepare {
                request_key: KEY,
                preview: &preview,
            },
            "hub.leave_prepare",
            json!({"request_key": KEY, "fleet_id": KEY, "hub_id": HUB, "installed_hub_id": HUB, "join_id": KEY}),
        ),
        (
            HubRequest::LeaveAbort { request_key: KEY },
            "hub.leave_abort",
            json!({"request_key": KEY}),
        ),
        (
            HubRequest::LeaveFinalize {
                request_key: KEY,
                reservation_id: KEY,
            },
            "hub.leave_finalize",
            json!({"request_key": KEY, "reservation_id": KEY}),
        ),
        (HubRequest::OwnHubRead, "ckbus.own_hub_read", json!({})),
        (HubRequest::HubStatus, "ckbus.hub_status", json!({})),
    ] {
        assert_eq!(
            serde_json::from_slice::<Value>(&request.encode().unwrap()).unwrap(),
            json!({"method": method, "params": params})
        );
    }
    for bad in [
        HubRequest::AdmitMove {
            request_key: KEY,
            target_machine_id: Some(HUB),
            target_must_be_member: false,
            own_lists: false,
            join_id: None,
        },
        HubRequest::AdmitMove {
            request_key: KEY,
            target_machine_id: None,
            target_must_be_member: false,
            own_lists: true,
            join_id: None,
        },
        HubRequest::AdmitMove {
            request_key: KEY,
            target_machine_id: Some(KEY),
            target_must_be_member: false,
            own_lists: false,
            join_id: Some(KEY),
        },
        HubRequest::MoveCommitted {
            request_key: KEY,
            target_hub_id: Some(KEY),
        },
        HubRequest::LeaveAbort {
            request_key: "not a key",
        },
        HubRequest::LeaveFinalize {
            request_key: KEY,
            reservation_id: HUB,
        },
    ] {
        assert_eq!(bad.encode(), Err(ProviderError::InvalidRequest));
    }
}

fn provider_entry(module: &str, spawn: u64, caps: &[&str], operations: &[&str]) -> CatalogEntry {
    let mut entry = crate::sharing::tests::entry(module, operations, None, true);
    entry.capabilities = Some(CapabilityDeclarations {
        provides: caps.iter().map(|name| (*name).into()).collect(),
        requires: vec![],
        must_never_reach: vec![],
    });
    entry.state = Some(CatalogState::Running);
    entry.spawn = Some(spawn);
    entry.incarnation = Some(format!("incarnation-{spawn}"));
    entry
}

#[tokio::test]
async fn provider_catalog_does_not_mix_advertisements_and_pins() {
    let ento = provider_entry(
        ENTORHINAL_MODULE,
        10,
        &["hub-admit-target/v1"],
        &["hub.admit_move", "hub.cancel_move"],
    );
    let mut restarting = ento.clone();
    restarting.state = Some(CatalogState::Restarting);
    let downgrade = provider_entry(ENTORHINAL_MODULE, 11, &["hub-move-callosum/v1"], &[]);
    let mut no_spawn = ento.clone();
    no_spawn.spawn = None;
    let mut no_incarnation = ento.clone();
    no_incarnation.incarnation = None;
    let bus = provider_entry("ckbus", 20, &["bus-hub-renew/v1"], &[OWN_HUB_READ]);
    let no_bus_op = provider_entry("ckbus", 21, &["bus-hub-renew/v1"], &[]);
    // It refuses to tell Agents and Projects which hub is chosen.
    let older_bus = provider_entry("ckbus", 22, &[], &[OWN_HUB_READ]);
    let (catalog, server, _, reads) = phone_catalog_script_modules(vec![
        (None, 1, vec![ento.clone()], Duration::ZERO),
        (
            None,
            2,
            vec![restarting.clone(), downgrade.clone()],
            Duration::ZERO,
        ),
        (None, 3, vec![downgrade], Duration::ZERO),
        (None, 4, vec![no_spawn], Duration::ZERO),
        (None, 5, vec![no_incarnation], Duration::ZERO),
        (None, 6, vec![restarting], Duration::ZERO),
        (None, 7, vec![no_bus_op], Duration::ZERO),
        (None, 8, vec![older_bus], Duration::ZERO),
        (None, 9, vec![bus], Duration::ZERO),
    ])
    .await;
    let registration = catalog
        .running_module_registration(ENTORHINAL_MODULE)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        registration.capabilities,
        ["hub-admit-target/v1".into()].into()
    );
    assert_eq!(
        registration.management_operations,
        ["hub.admit_move".into(), "hub.cancel_move".into()].into()
    );
    assert_eq!(
        registration.pin,
        Some(RouteTargetPin {
            incarnation: "incarnation-10".into(),
            spawn: 10
        })
    );
    for (requirement, expected) in [
        (
            ProviderRequirement::TargetAdmission,
            ProviderError::Unsupported,
        ),
        (
            ProviderRequirement::TargetAdmission,
            ProviderError::Unsupported,
        ),
        (
            ProviderRequirement::TargetAdmission,
            ProviderError::Unavailable,
        ),
        (
            ProviderRequirement::TargetAdmission,
            ProviderError::Unavailable,
        ),
        (
            ProviderRequirement::TargetAdmission,
            ProviderError::Unavailable,
        ),
        (ProviderRequirement::OwnHubRead, ProviderError::Unsupported),
        (ProviderRequirement::OwnHubRead, ProviderError::Unsupported),
    ] {
        assert_eq!(
            HubProvider::connect(&catalog, requirement)
                .await
                .unwrap_err(),
            expected
        );
    }
    let bus = HubProvider::connect(&catalog, ProviderRequirement::OwnHubRead)
        .await
        .unwrap();
    assert_eq!(bus.pin().spawn, 20);
    assert_eq!(reads.load(Ordering::SeqCst), 9);
    server.await.unwrap();
}

#[tokio::test]
async fn provider_pins_the_original_registration_and_keeps_whole_call_proof() {
    let old = provider_entry(ENTORHINAL_MODULE, 10, &["hub-admit-target/v1"], &[]);
    let new = provider_entry(
        ENTORHINAL_MODULE,
        11,
        &["hub-admit-target/v1", "hub-own-lists/v1"],
        &[],
    );
    let bus = provider_entry("ckbus", 20, &["bus-hub-renew/v1"], &[OWN_HUB_READ]);
    let (catalog, server, _, reads) = phone_catalog_script_modules(vec![
        (None, 1, vec![old], Duration::ZERO),
        (None, 2, vec![new], Duration::ZERO),
        (None, 3, vec![bus], Duration::ZERO),
    ])
    .await;
    let old = HubProvider::connect(&catalog, ProviderRequirement::TargetAdmission)
        .await
        .unwrap();
    let new = HubProvider::connect(&catalog, ProviderRequirement::TargetAdmission)
        .await
        .unwrap();
    assert!(!old.supports_own_lists());
    assert!(new.supports_own_lists());
    let bus = HubProvider::connect(&catalog, ProviderRequirement::OwnHubRead)
        .await
        .unwrap();
    let (dispatch, mut daemon) = scripted_daemon::start_pin_capable("hub-provider", false).await;
    let admit = || HubRequest::AdmitMove {
        request_key: KEY,
        target_machine_id: None,
        target_must_be_member: false,
        own_lists: false,
        join_id: None,
    };
    assert_eq!(
        bus.call(&dispatch, admit()).await,
        Err(ProviderError::Unsupported)
    );

    for (provider, request, method, params, reply, expected) in [
        (
            &old,
            admit(),
            "hub.admit_move",
            json!({"request_key": KEY, "target_machine_id": null}),
            Value::Null,
            Err(ProviderError::NotSent(Some("target_changed".into()))),
        ),
        (
            &new,
            admit(),
            "hub.admit_move",
            json!({"request_key": KEY, "target_machine_id": null}),
            json!({"result": {"admitted": true, "persistent": true}}),
            Ok(HubReply::Admission(AdmissionHold::Persistent)),
        ),
        (
            &bus,
            HubRequest::OwnHubRead,
            "ckbus.own_hub_read",
            json!({}),
            json!({"own_hub": null}),
            Ok(HubReply::OwnHub(None)),
        ),
    ] {
        let call = provider.call(&dispatch, request);
        tokio::pin!(call);
        let open = tokio::select! {
            frame = daemon.next_of(FrameType::Request) => frame,
            result = &mut call => panic!("{method} ended before opening its pinned route: {result:?}"),
        };
        let body: Value = serde_json::from_slice(&open.body).unwrap();
        assert_eq!(open.header.channel, 0);
        assert_eq!(body["op"], "route.open");
        assert_eq!(body["expect_target"], json!(provider.pin()));
        assert_eq!(
            serde_json::from_value::<BindIdentity>(body["identity"].clone()).unwrap(),
            BindIdentity::new("callosum-self", "callosum-own-key-record")
        );
        if reply.is_null() {
            daemon.send(scripted_daemon::reply(
                FrameType::Error,
                0,
                0,
                open.header.corr,
                br#"{"code":"target_changed","message":"spawn changed"}"#.to_vec(),
            ));
        } else {
            let channel = scripted_daemon::FIRST_ROUTE_CHANNEL
                + if method == "ckbus.own_hub_read" { 1 } else { 0 };
            let epoch = scripted_daemon::ROUTE_EPOCH;
            daemon.send(scripted_daemon::reply(
                FrameType::Response,
                0,
                0,
                open.header.corr,
                serde_json::to_vec(&subc_control::ClientControlResponse::RouteOpen {
                    route_channel: channel,
                    route_epoch: epoch,
                    request_window: None,
                    watch_window: None,
                })
                .unwrap(),
            ));
            let frame = tokio::select! {
                frame = daemon.next_of(FrameType::Request) => frame,
                result = &mut call => panic!("{method} ended without sending a module request: {result:?}"),
            };
            assert_eq!(frame.header.channel, channel);
            assert_eq!(
                serde_json::from_slice::<Value>(&frame.body).unwrap(),
                json!({"method": method, "params": params})
            );
            daemon.send(scripted_daemon::reply(
                FrameType::Response,
                channel,
                epoch,
                frame.header.corr,
                serde_json::to_vec(&reply).unwrap(),
            ));
        }
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(30), call)
                .await
                .unwrap(),
            expected,
            "{method}"
        );
    }
    assert_eq!(reads.load(Ordering::SeqCst), 3);
    server.await.unwrap();
}

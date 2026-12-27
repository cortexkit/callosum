use super::*;
use crate::{
    devices_read::fixture::InventoryFixture,
    roster::{DeviceClass, LocalTrust, RosterEntry},
};
use fed_core::identity::PublicKey;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use subc_client_rs::{HandlerOutcome, OperatorConfirmError};
use subc_control::CatalogEntry;
use subc_protocol::{
    manifest::{Concurrency, ManagementOperation, ManagementOperationKind, ProviderRole},
    Principal,
};

pub(crate) const VAULT_OPERATIONS: &[&str] = &[
    "federation.remote_token",
    "federation.report_auth_failure",
    "federation.transfer_deliver",
    "federation.secret_use",
    "federation.secret_request_flow_approval",
    "federation.secret_revoke_flow_grants",
];

pub(crate) fn entry(
    module: &str,
    operations: &[&str],
    declaration: Option<Value>,
    verified: bool,
) -> CatalogEntry {
    let entry = CatalogEntry::new(
        module,
        vec![ProviderRole::ManagementSurface {
            operations: operations
                .iter()
                .map(|op| ManagementOperation {
                    name: (*op).into(),
                    description: None,
                    kind: ManagementOperationKind::Mutate,
                })
                .collect(),
            config_schema: json!({}),
            observability: vec![],
            identity_scope: vec![],
            concurrency: Concurrency::Serial,
        }],
        vec![],
    )
    .with_nonce_verified(verified);
    if let Some(declaration) = declaration {
        entry.with_role_declarations(BTreeMap::from([(
            ROLE.into(),
            declaration.as_object().unwrap().clone(),
        )]))
    } else {
        entry
    }
}

pub(crate) fn declaration(operations: &[&str]) -> Value {
    json!({"shares":[{"id":"vault", "label":"Use this computer's vault", "operations":operations, "peer_classes":["computer"]}]})
}

pub(crate) fn hub_declaration(operations: &[&str]) -> Value {
    json!({"shares":[{"id":"hub", "label":"Sign up for this computer's hub", "operations":operations, "peer_classes":["computer"]}]})
}

#[test]
fn hub_automatic_approval_is_fixed_to_signup_and_status() {
    let automatic = automatic_share("ckbus", "hub").unwrap();
    let approval = automatic.approval();
    let expected = BTreeSet::from(["ckbus.hub_leaf_issue".into(), "ckbus.hub_status".into()]);
    assert_eq!(approval, Approval::Snapshot(expected.clone()));
    assert_eq!(
        operation_digest(&expected),
        "f9d624aad46b777902f55d85e3c0af7f8430d8e016ac1f403a303dd316c88a41"
    );
}

#[test]
fn automatic_share_class_ceilings_override_declarations_but_not_other_shares() {
    for (module, id) in [
        ("astrocyte", "spending-figures"),
        ("claustrum", "vault"),
        ("ckbus", "hub"),
        ("engram", "backup-join"),
        ("entorhinal", "hub-move"),
        ("prefrontal", "alfonso-coordination"),
    ] {
        let share = Share {
            id: id.into(),
            label: "Share".into(),
            description: None,
            operations: BTreeSet::new(),
            peer_classes: ["computer", "phone", "sim", "app"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        };
        assert!(share.allows_class(module, "computer"));
        assert!(!share.allows_class(module, "phone"));
        assert!(!share.allows_class(module, "sim"));
        assert!(!share.allows_class(module, "app"));
        assert_eq!(
            share.effective_peer_classes(module),
            BTreeSet::from(["computer".into()])
        );
        assert_eq!(share.effective_peer_classes("another"), share.peer_classes);
    }
}

pub(crate) fn setup(peer: PublicKey) -> InventoryFixture {
    let fixture = InventoryFixture::new("sharing-switch", peer);
    let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
    roster.device_class = Some(DeviceClass::Computer);
    let roster = fixture.shared.store.roster_upsert(peer, roster).unwrap();
    crate::store::roster_cli_set_class(
        &fixture.store_root.as_ref().unwrap().join("store.db"),
        peer,
        roster.roster_version,
        None,
        "computer",
    )
    .unwrap();
    let roster = fixture.shared.store.roster_entry(peer).unwrap().unwrap();
    fixture.runtime.publish_roster_entry_startup(peer, roster);
    install(
        &fixture,
        &[entry(
            "claustrum",
            VAULT_OPERATIONS,
            Some(declaration(VAULT_OPERATIONS)),
            true,
        )],
    );
    fixture
}

pub(crate) fn install(f: &InventoryFixture, entries: &[CatalogEntry]) {
    f.shared
        .sharing
        .catalog(&f.shared.store, &Declarations::from_catalog(entries));
}

pub(crate) fn request(peer: PublicKey, enabled: bool) -> Value {
    json!({"method": OPERATION, "params": {"fingerprint":peer.fingerprint(), "module":"claustrum", "share":"vault", "enabled":enabled}})
}

fn code(outcome: HandlerOutcome) -> String {
    match outcome {
        HandlerOutcome::Error { code, .. } | HandlerOutcome::ErrorWithDetail { code, .. } => code,
        other => panic!("expected refusal: {other:?}"),
    }
}

pub(crate) fn share(f: &InventoryFixture) -> Value {
    f.runtime.devices_read().unwrap()["devices"][0]["shares"][0].clone()
}

fn offline(mut fixture: InventoryFixture) -> std::path::PathBuf {
    // Trust export intentionally refuses a daemon-held lease. Close the runtime
    // and keep only its database directory for the offline export/import checks.
    let root = fixture.store_root.take().unwrap();
    drop(fixture);
    root
}

fn open_store(root: &std::path::Path) -> crate::store::FedStore {
    crate::store::FedStore::open(&cortexkit_store::StorageDescriptor {
        module_id: "callosum".into(),
        storage_namespace: "default".into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap()
}

#[tokio::test]
async fn sharing_set_refuses_an_external_repair_during_confirmation() {
    let peer = PublicKey::from_hex(&"42".repeat(32)).unwrap();
    let f = setup(peer);
    let operations = ["custom.apply"];
    install(
        &f,
        &[entry(
            "custom",
            &operations,
            Some(declaration(&operations)),
            true,
        )],
    );
    let request = json!({"method": OPERATION, "params": {
        "fingerprint": peer.fingerprint(), "module": "custom", "share": "vault", "enabled": true
    }});
    let roster = f.shared.roster.entry(peer).unwrap();
    let path = f.store_root.as_ref().unwrap().join("store.db");
    let outcome = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &request,
        true,
        |_| async {
            assert!(crate::store::roster_cli_compare_and_grant(
                &path,
                &peer.to_hex(),
                None,
                roster.roster_version,
            )
            .unwrap());
            assert_eq!(f.shared.roster.entry(peer), Some(roster));
            Ok(())
        },
    )
    .await;
    assert!(
        matches!(
            outcome,
            HandlerOutcome::ErrorWithDetail { ref code, ref message, ref detail }
                if code == "fed_not_paired" && message == "pairing changed during confirmation"
                    && detail["causes"][0]["code"] == "pairing_changed_meanwhile"
                    && detail["causes"][0]["values"]["target"]["id"] == peer.fingerprint()
        ),
        "unexpected sharing_set outcome: {outcome:?}"
    );
    assert!(!f
        .shared
        .store
        .sharing_approvals(peer)
        .unwrap()
        .contains_key(&("custom".into(), "vault".into())));
}

#[tokio::test]
async fn sharing_prompt_keeps_the_fingerprint_and_access_count_with_a_long_label() {
    let peer = PublicKey::from_hex(&"42".repeat(32)).unwrap();
    let f = setup(peer);
    let mut role = declaration(VAULT_OPERATIONS);
    role["shares"][0]["label"] = json!(format!("Use this computer's vault {}", "é".repeat(220)));
    install(
        &f,
        &[entry("claustrum", VAULT_OPERATIONS, Some(role), true)],
    );
    let outcome = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &request(peer, true),
        true,
        |summary| async move {
            let summary = summary.english();
            assert!(summary.chars().count() <= 200, "{summary}");
            assert!(
                summary.contains(&peer.fingerprint())
                    && summary.contains("Use this computer's vault")
                    && summary.contains("(6 operations)"),
                "{summary}"
            );
            Ok(())
        },
    )
    .await;
    assert!(
        matches!(outcome, HandlerOutcome::Response(_)),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn sharing_set_prompts_refuses_reapproves_and_disables_without_a_prompt() {
    let peer = PublicKey::from_hex(&"42".repeat(32)).unwrap();
    let f = setup(peer);
    assert_eq!(share(&f)["enabled"], false);
    let outcome = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &request(peer, true),
        true,
        |summary| async move {
            let summary = summary.english();
            assert_eq!(
                summary,
                format!(
                "Allow \"phone\" (key {}) on this computer: Use this computer's vault (6 operations)?",
                peer.fingerprint()
            )
            );
            Err(OperatorConfirmError::OperationInvalid)
        },
    )
    .await;
    assert_eq!(code(outcome), "fed_operator_confirmation_refused");
    assert!(f.shared.store.sharing_approvals(peer).unwrap().is_empty());
    for _ in 0..2 {
        assert!(
            matches!(set_with(Some(f.runtime.clone()), Some(&Principal::Direct), &request(peer, true), true, |_| async { Ok(()) }).await, HandlerOutcome::Response(bytes) if bytes == b"{}")
        );
    }
    assert_eq!(share(&f)["enabled"], true);
    assert!(matches!(
        set_with(
            Some(f.runtime.clone()),
            Some(&Principal::Direct),
            &request(peer, false),
            true,
            |_| async { panic!("off must not prompt") }
        )
        .await,
        HandlerOutcome::Response(_)
    ));
    assert_eq!(share(&f)["enabled"], false);
    assert_eq!(
        f.shared.store.sharing_approvals(peer).unwrap()[&("claustrum".into(), "vault".into())],
        Approval::Off
    );
}

/// A platform the daemon says has no prompt lets the direct caller's own "on"
/// stand, as for computer pairing; a daemon that is merely unavailable, or any
/// other refusal, grants nothing.
#[tokio::test]
async fn sharing_set_counts_only_platform_absence_as_the_operator_act() {
    let peer = PublicKey::from_hex(&"4a".repeat(32)).unwrap();
    let f = setup(peer);
    let outcome = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &request(peer, true),
        true,
        |_| async { Err(OperatorConfirmError::PresenceUnavailable) },
    )
    .await;
    assert_eq!(code(outcome), "fed_operator_confirmation_refused");
    assert!(f.shared.store.sharing_approvals(peer).unwrap().is_empty());
    let outcome = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &request(peer, true),
        true,
        |_| async { Err(OperatorConfirmError::PresenceSetupRequired) },
    )
    .await;
    crate::trust_confirmation::test_support::assert_setup_required(
        &outcome,
        "Sharing is unchanged.",
    );
    assert!(f.shared.store.sharing_approvals(peer).unwrap().is_empty());
    let outcome = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &request(peer, true),
        true,
        |_| async { Err(OperatorConfirmError::PresenceUnsupportedPlatform) },
    )
    .await;
    assert!(matches!(outcome, HandlerOutcome::Response(bytes) if bytes == b"{}"));
    assert_eq!(share(&f)["enabled"], true);
}

/// At the Locked safety level the daemon refuses without prompting; the
/// switch reports where to approve instead of a generic refusal. Any other
/// prompt failure keeps its code and changes nothing.
#[tokio::test]
async fn sharing_set_reports_app_only_without_prompting() {
    let peer = PublicKey::from_hex(&"4b".repeat(32)).unwrap();
    let f = setup(peer);
    let outcome = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &request(peer, true),
        true,
        |_| async { Err(OperatorConfirmError::PresenceAppOnly) },
    )
    .await;
    match outcome {
        HandlerOutcome::Error { code, message } => {
            assert_eq!(code, "fed_operator_app_only");
            assert_eq!(
                message,
                "This computer's safety level allows this change only from the Alfonso app."
            );
        }
        other => panic!("unexpected sharing_set outcome: {other:?}"),
    }
    assert!(f.shared.store.sharing_approvals(peer).unwrap().is_empty());
    let outcome = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &request(peer, true),
        true,
        |_| async { Err(OperatorConfirmError::Declined) },
    )
    .await;
    assert_eq!(code(outcome), "fed_operator_confirmation_refused");
    assert!(f.shared.store.sharing_approvals(peer).unwrap().is_empty());
}

#[tokio::test]
async fn sharing_live_settings_skip_prompt_but_preserve_switch_checks() {
    let peer = PublicKey::from_hex(&"5a".repeat(32)).unwrap();
    let f = setup(peer);
    f.apply_settings(
        json!({"devices":{"confirm_sharing_on":false,"access_changes_from":"app_only"}}),
    );
    let set = |enabled, from_app| {
        let allowed = f
            .settings
            .access()
            .access_changes_from
            .allows_widening(from_app);
        let request = request(peer, enabled);
        let runtime = f.runtime.clone();
        async move {
            set_with(
                Some(runtime),
                Some(&Principal::Direct),
                &request,
                allowed,
                |_| async {
                    panic!("a route refusal, disabled prompt, or switch off must not prompt")
                },
            )
            .await
        }
    };
    assert_eq!(code(set(true, false).await), "fed_app_only");
    assert!(f.shared.store.sharing_approvals(peer).unwrap().is_empty());
    assert!(matches!(set(true, true).await, HandlerOutcome::Response(_)));
    assert_eq!(share(&f)["enabled"], true);
    assert!(matches!(
        set(false, false).await,
        HandlerOutcome::Response(_)
    ));
    assert_eq!(share(&f)["enabled"], false);

    let mut invalid = request(peer, true);
    invalid["params"]["share"] = json!("missing");
    let refusal = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &invalid,
        true,
        |_| async { panic!("an undeclared share must not prompt") },
    )
    .await;
    assert_eq!(code(refusal), "fed_bad_request");
}

#[tokio::test]
async fn sharing_set_authorizes_before_access_and_has_typed_refusals() {
    let peer = PublicKey::from_hex(&"43".repeat(32)).unwrap();
    let f = setup(peer);
    for caller in [
        None,
        Some(Principal::Reserved {
            module_id: "claustrum".into(),
        }),
    ] {
        assert_eq!(
            code(
                set_with(
                    None,
                    caller.as_ref(),
                    &request(peer, true),
                    true,
                    |_| async { panic!("unauthorized") }
                )
                .await
            ),
            "fed_not_authorized"
        );
    }
    let unknown = PublicKey::from_hex(&"44".repeat(32)).unwrap();
    assert_eq!(
        code(
            set_with(
                Some(f.runtime.clone()),
                Some(&Principal::Direct),
                &request(unknown, true),
                true,
                |_| async { panic!("unknown peer") }
            )
            .await
        ),
        "fed_not_paired"
    );
    let mut bad = request(peer, true);
    bad["params"]["share"] = json!("missing");
    assert_eq!(
        code(
            set_with(
                Some(f.runtime.clone()),
                Some(&Principal::Direct),
                &bad,
                true,
                |_| async { panic!("unknown share") }
            )
            .await
        ),
        "fed_bad_request"
    );
    let mut phone = RosterEntry::local(LocalTrust::Verified, 2);
    phone.device_class = Some(DeviceClass::Phone);
    f.runtime.publish_roster_entry_startup(peer, phone);
    assert_eq!(
        code(
            set_with(
                Some(f.runtime.clone()),
                Some(&Principal::Direct),
                &request(peer, true),
                true,
                |_| async { panic!("wrong class") }
            )
            .await
        ),
        "fed_bad_request"
    );
}

#[tokio::test]
async fn sharing_backoff_and_declaration_races_leave_approval_unchanged() {
    let peer = PublicKey::from_hex(&"45".repeat(32)).unwrap();
    let f = setup(peer);
    let result = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &request(peer, true),
        true,
        |_| async {
            Err(OperatorConfirmError::Backoff {
                retry_after_ms: Some(123),
            })
        },
    )
    .await;
    assert!(
        matches!(result, HandlerOutcome::ErrorWithDetail { code, detail, .. } if code == "fed_operator_confirmation_backoff" && detail == json!({"reason":"declined","retry_after_ms":123}))
    );
    let target = f
        .runtime
        .sharing_target(&peer.fingerprint(), "claustrum", "vault", true)
        .unwrap();
    install(
        &f,
        &[entry(
            "claustrum",
            &[VAULT_OPERATIONS[0]],
            Some(declaration(&[VAULT_OPERATIONS[0]])),
            true,
        )],
    );
    assert_eq!(
        code(f.runtime.sharing_commit(target, true).unwrap_err()),
        "fed_bad_request"
    );
    assert!(f.shared.store.sharing_approvals(peer).unwrap().is_empty());
}

#[test]
fn sharing_declarations_require_verified_own_management_operations_and_well_formed_shapes() {
    let own = entry(
        "claustrum",
        &["federation.remote_token"],
        Some(declaration(&[
            "federation.remote_token",
            "other.module.operation",
        ])),
        true,
    );
    let declarations = Declarations::from_catalog(std::slice::from_ref(&own));
    assert_eq!(
        declarations.shares[&("claustrum".into(), "vault".into())].operations,
        BTreeSet::from(["federation.remote_token".into()])
    );
    let mut unverified = own.clone();
    unverified.nonce_verified = false;
    assert!(Declarations::from_catalog(&[unverified]).shares.is_empty());
    let other = entry(
        "another",
        &["own"],
        Some(declaration(&["federation.remote_token"])),
        true,
    );
    assert!(
        Declarations::from_catalog(&[other]).shares[&("another".into(), "vault".into())]
            .operations
            .is_empty()
    );
    for malformed in [
        json!({"shares":false}),
        json!({"shares":[{"id":"vault"}]}),
        json!({"shares":[{"id":"vault","label":"Vault","operations":[42],"peer_classes":["computer"]}]}),
    ] {
        assert!(Declarations::from_catalog(&[entry(
            "claustrum",
            VAULT_OPERATIONS,
            Some(malformed),
            true
        )])
        .shares
        .is_empty());
    }
    assert!(Declarations::from_catalog(&[own.clone(), own])
        .shares
        .is_empty());
}

#[tokio::test]
async fn vault_default_follows_added_operations_but_other_shares_hold_for_review() {
    let peer = PublicKey::from_hex(&"58".repeat(32)).unwrap();
    let f = setup(peer);
    let first = ["read"];
    install(
        &f,
        &[
            entry("claustrum", &first, Some(declaration(&first)), true),
            entry("another", &first, Some(declaration(&first)), true),
        ],
    );
    for module in ["claustrum", "another"] {
        let mut value = request(peer, true);
        value["params"]["module"] = json!(module);
        assert!(matches!(
            set_with(
                Some(f.runtime.clone()),
                Some(&Principal::Direct),
                &value,
                true,
                |_| async { Ok(()) }
            )
            .await,
            HandlerOutcome::Response(_)
        ));
    }
    let added = ["read", "watch"];
    install(
        &f,
        &[
            entry("claustrum", &added, Some(declaration(&added)), true),
            entry("another", &added, Some(declaration(&added)), true),
        ],
    );
    let devices = f.runtime.devices_read().unwrap();
    let shares = devices["devices"][0]["shares"].as_array().unwrap();
    let vault = shares
        .iter()
        .find(|row| row["module"] == "claustrum")
        .unwrap();
    let other = shares
        .iter()
        .find(|row| row["module"] == "another")
        .unwrap();
    assert_eq!(vault["enabled"], true);
    assert_eq!(vault["needs_review"], false);
    assert_eq!(other["enabled"], true);
    assert_eq!(other["needs_review"], true);
    let approvals = f.shared.store.sharing_approvals(peer).unwrap();
    let declarations = Declarations::from_catalog(&[
        entry("claustrum", &added, Some(declaration(&added)), true),
        entry("another", &added, Some(declaration(&added)), true),
    ]);
    for (module, expected) in [
        ("claustrum", BTreeSet::from(["read".into(), "watch".into()])),
        ("another", BTreeSet::from(["read".into()])),
    ] {
        let key = (module.into(), "vault".into());
        assert_eq!(
            approvals[&key].effective_operations(&declarations.shares[&key]),
            expected
        );
    }
    f.shared
        .store
        .sharing_set(peer, "claustrum", "vault", None)
        .unwrap();
    install(
        &f,
        &[entry("claustrum", &added, Some(declaration(&added)), true)],
    );
    assert_eq!(share(&f)["enabled"], false);
    assert_eq!(share(&f)["needs_review"], false);
}

#[test]
fn sharing_vault_requires_a_live_declaration() {
    let peer = PublicKey::from_hex(&"46".repeat(32)).unwrap();
    let undeclared = entry("claustrum", VAULT_OPERATIONS, None, true);
    let fresh_store = crate::runtime::qr_pairing_tests::Fixture::new();
    let fresh = crate::runtime::SharingRegistry::default();
    fresh.catalog(
        &fresh_store.store,
        &Declarations::from_catalog(std::slice::from_ref(&undeclared)),
    );
    assert!(fresh
        .module_switches(&BTreeMap::new(), Some(DeviceClass::Computer), "claustrum")
        .unwrap()
        .is_empty());

    let f = setup(peer);
    assert_eq!(share(&f)["share"], "vault");
    install(
        &f,
        &[entry(
            "claustrum",
            VAULT_OPERATIONS,
            Some(json!({"shares":false})),
            true,
        )],
    );
    assert_eq!(
        f.runtime.devices_read().unwrap()["devices"][0]["shares"],
        json!([])
    );
    install(&f, &[undeclared]);
    assert_eq!(
        f.runtime.devices_read().unwrap()["devices"][0]["shares"],
        json!([])
    );
}

#[tokio::test]
async fn sharing_unpair_and_retirement_journal_remove_approvals_from_old_backups() {
    let peer = PublicKey::from_hex(&"47".repeat(32)).unwrap();
    let f = setup(peer);
    assert!(matches!(
        set_with(
            Some(f.runtime.clone()),
            Some(&Principal::Direct),
            &request(peer, true),
            true,
            |_| async { Ok(()) }
        )
        .await,
        HandlerOutcome::Response(_)
    ));
    let version = f
        .shared
        .store
        .roster_entry(peer)
        .unwrap()
        .unwrap()
        .roster_version;
    let root = offline(f);
    let path = root.join("store.db");
    let artifact = crate::store::export_trust_document(&path).unwrap();
    let copied = root.join("copied");
    crate::store::import_trust_document(&artifact.bytes, &copied, None).unwrap();
    let copy = open_store(&copied);
    assert_eq!(
        copy.sharing_approvals(peer).unwrap()[&("claustrum".into(), "vault".into())],
        Approval::AllDeclared,
        "restore retains the all-declared vault approval"
    );
    drop(copy);
    assert_eq!(
        crate::store::rdv_cli_retire_roster_entry(&path, &peer.to_hex(), version, false).unwrap(),
        crate::store::RosterRetirementOutcome::Retired
    );
    let store = open_store(&root);
    assert!(store.sharing_approvals(peer).unwrap().is_empty());
    drop(store);
    let restored = root.join("restored");
    std::fs::create_dir_all(&restored).unwrap();
    std::fs::copy(
        path.parent().unwrap().join("roster-retirements.jsonl"),
        restored.join("roster-retirements.jsonl"),
    )
    .unwrap();
    let receipt = crate::store::import_trust_document(&artifact.bytes, &restored, None).unwrap();
    assert_eq!(receipt.retirements_reapplied, 1);
    let store = open_store(&restored);
    assert!(store.roster_entry(peer).unwrap().is_none());
    assert!(store.sharing_approvals(peer).unwrap().is_empty());
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn sharing_sends_an_enrollment_kind_operator_confirm_over_the_daemon_route() {
    use subc_client_rs::test_support::{
        BindIdentity, FrameType, ModuleHarness, OperatorAnswer, RouteTarget,
    };
    use subc_client_rs::{
        async_trait, ModuleHandle, ModuleHandler, RequestCtx, RouteBindRequest, RouteHandle,
    };
    struct Handler {
        runtime: std::sync::Arc<crate::runtime::RendezvousRuntime>,
        handle: ModuleHandle,
    }
    #[async_trait]
    impl ModuleHandler for Handler {
        async fn handle(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
            super::handle(
                Some(self.runtime.clone()),
                Some(&Principal::Direct),
                &serde_json::from_slice(&body).unwrap(),
                true,
                &self.handle,
                &ctx,
            )
            .await
        }
    }
    let peer = PublicKey::from_hex(&"48".repeat(32)).unwrap();
    let f = setup(peer);
    let mut module = ModuleHarness::start(
        |handle| Handler {
            runtime: f.runtime.clone(),
            handle,
        },
        [OperatorAnswer::Confirmed],
    )
    .await;
    let route = module
        .bind_route(RouteBindRequest::new(
            RouteHandle::detached(7, 3),
            RouteTarget::ManagementSurface {
                module_id: "callosum".into(),
            },
            BindIdentity::new("test", "test"),
        ))
        .await;
    let corr = module
        .send_request(route, serde_json::to_vec(&request(peer, true)).unwrap())
        .await;
    assert_eq!(
        module.read_reply(route, corr).await.header.ty,
        FrameType::Response
    );
    let requests: Vec<_> = module.confirm_requests().map(|(_, r)| r).collect();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].kind,
        Some(subc_protocol::session::OperatorConfirmKind::Enrollment)
    );
    assert_eq!(requests[0].operation, None);
    assert_eq!((requests[0].route_channel, requests[0].route_epoch), (7, 3));
    module.shutdown().await;
}

#[tokio::test]
async fn sharing_changes_emit_a_fresh_devices_watch_notice() {
    let peer = PublicKey::from_hex(&"49".repeat(32)).unwrap();
    let f = setup(peer);
    let mut notices = Vec::new();
    let watch = json!({"method":crate::DEVICES_WATCH_OPERATION,"params":{}});
    crate::devices_watch::serve(
        Some(&f.runtime),
        Some(&Principal::Direct),
        &watch,
        None,
        || Some(vec![]),
        |bytes| {
            notices.push(serde_json::from_slice::<Value>(&bytes).unwrap());
            let first = notices.len() == 1;
            let runtime = f.runtime.clone();
            async move {
                if first {
                    assert!(matches!(
                        set_with(
                            Some(runtime),
                            Some(&Principal::Direct),
                            &request(peer, true),
                            true,
                            |_| async { Ok(()) }
                        )
                        .await,
                        HandlerOutcome::Response(_)
                    ));
                }
                first
            }
        },
        std::future::pending(),
        std::time::Duration::from_millis(1),
    )
    .await;
    assert_eq!(notices.len(), 2);
    assert_eq!(notices[0]["devices"][0]["shares"][0]["enabled"], false);
    assert_eq!(notices[1]["devices"][0]["shares"][0]["enabled"], true);
}

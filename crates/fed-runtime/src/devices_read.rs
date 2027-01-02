pub(crate) use fed_base::devices_read::paired_display_name;

use crate::{runtime::RendezvousRuntime, store::FedStore, DEVICES_READ_OPERATION};
use fed_core::identity::DeviceKeypair;
use serde_json::Value;
use std::{net::SocketAddr, sync::Arc};
use subc_client_rs::HandlerOutcome;
use subc_protocol::Principal;

/// Copy the published snapshot before building the reply, releasing the watch
/// borrow so inventory work cannot hold up the address publisher.
pub fn lan_addrs_from_candidates(
    updates: &tokio::sync::watch::Receiver<crate::rdv_control::CandidateSet>,
) -> Vec<String> {
    let snapshot = updates.borrow().clone();
    snapshot.devices_read_lan_addrs()
}

/// Serve `callosum.identity_read`: this computer's public identity for any
/// local caller, plus its account display name when the signed device list
/// names it.
///
/// The name is the same value `callosum.devices_read` serves as
/// `self.account_name`: the own name from the signed registry, passed through
/// display filtering, and only when the selected credential's list is this
/// account's. Both replies read through
/// [`FedStore::rdv_own_account_display_name`], so they cannot disagree on the
/// source or the filtering.
///
/// The member is additive: an unknown, unlisted, unbound or empty-filtered
/// name is omitted, never `null`, never an empty string, and never the
/// fingerprint. A failed registry read warns once and omits the member
/// rather than failing the reply. The caller rule, the existing members and
/// the `fed_not_ready` / `fed_internal` behaviour are unchanged.
///
/// The registry read runs on the blocking pool, so a slow store cannot stall
/// the executor thread serving the local call.
pub async fn handle_identity_read(
    keypair: Option<&DeviceKeypair>,
    store: Option<Arc<FedStore>>,
) -> HandlerOutcome {
    let Some(keypair) = keypair else {
        return HandlerOutcome::Error {
            code: "fed_not_ready".to_string(),
            message: "device identity is not available".to_string(),
        };
    };
    let Some(ed25519_pubkey_hex) = keypair.cloud_signing_public_hex() else {
        tracing::error!(target: "callosum",
            "this computer's identity was requested, but it has no Ed25519 signing key");
        return HandlerOutcome::Error {
            code: "fed_internal".to_string(),
            message: "device identity signing key is unavailable".to_string(),
        };
    };
    let own = keypair.public();
    let mut response = serde_json::json!({
        "x25519_pubkey_hex": own.to_hex(),
        "ed25519_pubkey_hex": ed25519_pubkey_hex,
        "fingerprint_hex": own.fingerprint(),
    });
    if let Some(account_name) = resolve_account_name(store, own).await {
        response["account_name"] = Value::String(account_name);
    }
    HandlerOutcome::Response(
        serde_json::to_vec(&response).expect("identity response serialization cannot fail"),
    )
}

/// Read the optional `account_name` off the async runtime. A failed blocking
/// task omits the member with one warning, exactly like a failed store read.
pub(crate) async fn resolve_account_name(
    store: Option<Arc<FedStore>>,
    own: fed_core::identity::PublicKey,
) -> Option<String> {
    let store = store?;
    match crate::blocking::run_blocking("identity read", move || {
        store.rdv_own_account_display_name(own)
    })
    .await
    {
        Ok(lookup) => identity_account_name(Some(lookup)),
        Err(failed) => {
            tracing::warn!(target: "callosum", error = %failed,
                "the task that reads this computer's account name failed; leaving the name out");
            None
        }
    }
}

/// Map the registry name read to the optional `account_name` member. No store
/// or no name yields no member; an empty display form is no name either. A
/// failed read logs once and yields no member, so a broken registry lookup
/// cannot fail the identity reply.
fn identity_account_name(
    lookup: Option<Result<Option<String>, cortexkit_store::StoreError>>,
) -> Option<String> {
    match lookup {
        Some(Ok(Some(name))) if !name.is_empty() => Some(name),
        Some(Ok(_)) => None,
        Some(Err(error)) => {
            tracing::warn!(target: "callosum", %error,
                "could not read this computer's account name; leaving the name out");
            None
        }
        None => None,
    }
}

/// Serve the local operator inventory using the daemon-stamped caller.
pub async fn handle_value(
    runtime: Option<&Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    listen_addr: Option<SocketAddr>,
    lan_addrs: Option<Vec<String>>,
) -> HandlerOutcome {
    if value["method"] != DEVICES_READ_OPERATION
        || !value["params"]
            .as_object()
            .is_some_and(|params| params.is_empty())
    {
        return HandlerOutcome::Error {
            code: "fed_bad_request".into(),
            message: "callosum.devices_read requires empty object params".into(),
        };
    }
    // Only the daemon-stamped route identity is authority; request JSON cannot
    // turn a module into the operator's direct client.
    if !matches!(caller, Some(Principal::Direct)) {
        return HandlerOutcome::Error {
            code: "fed_not_authorized".into(),
            message: "callosum.devices_read requires a direct caller".into(),
        };
    }
    match read_reply(runtime, listen_addr, lan_addrs).await {
        Ok(reply) => HandlerOutcome::Response(serde_json::to_vec(&reply).unwrap()),
        Err(refusal) => refusal,
    }
}

/// The complete inventory reply for a caller that has already been
/// authorized, or the typed refusal to send instead. `callosum.devices_watch`
/// reads its snapshots through this too, so each of its notices is exactly a
/// `callosum.devices_read` reply.
pub async fn read_reply(
    runtime: Option<&Arc<RendezvousRuntime>>,
    listen_addr: Option<SocketAddr>,
    lan_addrs: Option<Vec<String>>,
) -> Result<Value, HandlerOutcome> {
    let (Some(runtime), Some(lan_addrs)) = (runtime.cloned(), lan_addrs) else {
        return Err(HandlerOutcome::Error {
            code: "fed_not_ready".into(),
            message: "device inventory is not ready yet".into(),
        });
    };
    // A panicking lookup becomes the same typed refusal as a store error,
    // rather than taking the management handler down with it.
    let lookup =
        crate::blocking::run_blocking("devices read", move || runtime.devices_read()).await;
    match inventory_or_log(lookup) {
        Some(mut reply) => {
            reply["self"]["listen_addr"] =
                serde_json::json!(listen_addr.map(|addr| addr.to_string()));
            reply["self"]["lan_addrs"] = serde_json::json!(lan_addrs);
            Ok(reply)
        }
        None => Err(HandlerOutcome::Error {
            code: "fed_target_unavailable".into(),
            message: "could not read device inventory".into(),
        }),
    }
}

/// The inventory, or `None` after logging why it could not be read. The
/// caller gets one generic refusal for both failures, so the log is the only
/// place an operator can tell a store error from a panicked lookup.
fn inventory_or_log(
    lookup: Result<Result<Value, cortexkit_store::StoreError>, crate::blocking::BlockingTaskFailed>,
) -> Option<Value> {
    match lookup {
        Ok(Ok(reply)) => Some(reply),
        Ok(Err(error)) => {
            tracing::warn!(target: "callosum", %error,
                "could not read the paired devices from the store");
            None
        }
        Err(error) => {
            tracing::warn!(target: "callosum", %error,
                "the task that reads the paired devices failed");
            None
        }
    }
}

#[cfg(test)]
#[path = "devices_read_lookup_log_tests.rs"]
mod lookup_log_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn code(outcome: HandlerOutcome) -> String {
        match outcome {
            HandlerOutcome::Error { code, .. } => code,
            other => panic!("expected typed refusal, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn devices_read_requires_direct_route_principal_and_empty_params() {
        let request =
            json!({"method": DEVICES_READ_OPERATION, "params": {}, "principal": "direct"});
        for principal in [
            None,
            Some(Principal::Unverified),
            Some(Principal::Reserved {
                module_id: "prefrontal".into(),
            }),
            Some(Principal::Reserved {
                module_id: "ck".into(),
            }),
        ] {
            assert_eq!(
                code(handle_value(None, principal.as_ref(), &request, None, Some(vec![])).await),
                "fed_not_authorized"
            );
        }
        assert_eq!(
            code(handle_value(None, Some(&Principal::Direct), &request, None, Some(vec![])).await),
            "fed_not_ready"
        );
        for params in [json!(null), json!([]), json!(""), json!({"extra": true})] {
            let request = json!({"method": DEVICES_READ_OPERATION, "params": params});
            assert_eq!(
                code(
                    handle_value(None, Some(&Principal::Direct), &request, None, Some(vec![]))
                        .await
                ),
                "fed_bad_request"
            );
        }
        assert_eq!(
            code(
                handle_value(
                    None,
                    Some(&Principal::Direct),
                    &json!({"method": DEVICES_READ_OPERATION}),
                    None,
                    Some(vec![])
                )
                .await
            ),
            "fed_bad_request"
        );
    }
    use crate::runtime::RendezvousHealth;

    fn response_value(outcome: HandlerOutcome) -> Value {
        match outcome {
            HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
            other => panic!("expected reply, got {other:?}"),
        }
    }
    #[tokio::test]
    async fn devices_read_direct_caller_gets_full_shape_from_runtime_sources() {
        use crate::roster::{DeviceClass, LocalTrust, RosterEntry};
        use fed_core::identity::DeviceKeypair;
        let peer = DeviceKeypair::generate().unwrap().public();
        let fixture = super::fixture::InventoryFixture::new("devices-read", peer);
        let (runtime, health) = (&fixture.runtime, Arc::clone(&fixture.shared.health));
        let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
        entry.device_class = Some(DeviceClass::Phone);
        runtime.publish_roster_entry_startup(peer, entry);
        health.set_for_peer(peer, "phone", "dialing");
        health.set_rendezvous(RendezvousHealth::Connected);
        let source = health.snapshot();
        let reply = response_value(
            handle_value(
                Some(runtime),
                Some(&subc_protocol::Principal::Direct),
                &serde_json::json!({"method": DEVICES_READ_OPERATION, "params": {}}),
                Some("127.0.0.1:7841".parse().unwrap()),
                Some(vec!["192.168.1.2:7841".into()]),
            )
            .await,
        );
        assert_eq!(
            reply,
            serde_json::json!({
                "hub": null,
                "devices": [{"name":"phone", "fingerprint":peer.fingerprint(), "device_class":"phone", "trust":"verified",
                    "tunnel":"dialing", "since_unix_ms":source["peers"]["phone"]["since_unix_ms"], "last_seen_unix_ms":null, "away_since_ms":null, "subscriptions_live":0, "release_build":false, "shares":[]}],
                "self": {"listen_addr":"127.0.0.1:7841", "lan_addrs":["192.168.1.2:7841"], "rendezvous":"connected",
                    "fingerprint":fixture.shared.keypair.public().fingerprint(), "account_name":null,
                    "wan_reachability":source["wan_reachability"], "wan_port_mapping":source["wan_port_mapping"], "watch_ops_offered":1,
                    "expose_profiles":[
                        {"name":"mobile","operation_count":2,"peers_using":1},
                        {"name":"zeta","operation_count":0,"peers_using":0}
                    ]}
            })
        );
        assert!(reply["devices"][0]["since_unix_ms"].as_u64().unwrap() > 0);
    }

    #[test]
    fn self_names_this_computer_from_its_listener_key_and_signed_device_list() {
        use crate::runtime::qr_pairing_tests::Fixture;
        let f = Fixture::new();
        let fixture = super::fixture::InventoryFixture::with_store(
            "devices-read-self",
            f.phone,
            Arc::clone(&f.store),
            Arc::clone(&f.local),
        );
        let own = f.local.public();
        let read = || fixture.runtime.devices_read().unwrap()["self"].clone();
        assert_eq!(read()["fingerprint"], own.fingerprint());

        // The signed list names only the phone, so this computer has no name.
        assert_eq!(read()["account_name"], Value::Null);

        let binding = f.store.qr_account_binding().unwrap().unwrap();
        f.store
            .rdv_apply_authoritative_registry_snapshot_with_own_name_bound(
                &[(own, &[][..], None, None, false)],
                2,
                &[],
                &[(own, "This\u{200b} Mac")],
                Some(&binding),
                &[],
                Some(own),
                None,
            )
            .unwrap();
        assert_eq!(
            read()["account_name"],
            "This Mac",
            "the registry name passes through display_safe"
        );

        // Without a selected credential the list is not this account's.
        f.store
            .qr_select_credential(None, crate::qr_pairing::now_ms())
            .unwrap();
        assert_eq!(read()["account_name"], Value::Null);
    }

    #[tokio::test]
    async fn devices_read_reports_one_app_beside_confirm_classes() {
        use crate::roster::DeviceClass;
        use crate::runtime::qr_pairing_tests::Fixture;
        let f = Fixture::new();
        let peer = f.phone;
        let fixture = super::fixture::InventoryFixture::with_store(
            "one-app",
            peer,
            Arc::clone(&f.store),
            Arc::clone(&f.local),
        );
        roster_device(&f, &fixture, peer, DeviceClass::Computer);
        let (generation, mut before) = f.store.remote_pair_permission(peer).unwrap().unwrap();
        let mut cases = Vec::new();
        for one_app in [false, true] {
            let after = crate::store::RemotePairPermission {
                app: true,
                one_app,
                ..before
            };
            assert!(f
                .store
                .remote_pair_permission_set(peer, generation, before, after)
                .unwrap());
            before = after;
            let reply = response_value(
                handle_value(
                    Some(&fixture.runtime),
                    Some(&subc_protocol::Principal::Direct),
                    &json!({"method": DEVICES_READ_OPERATION, "params": {}}),
                    None,
                    Some(vec![]),
                )
                .await,
            );
            let permission = &device_row(&reply, peer)["remote_pairing"];
            assert_eq!(permission["confirm_classes"], json!(["app"]));
            assert_eq!(
                permission.get("one_app"),
                one_app.then_some(&Value::Bool(true))
            );
            cases.push(
                json!({"name": if one_app { "own Alfonso" } else { "desktop apps" },
                "remote_pairing": permission}),
            );
        }
        let output = serde_json::to_string_pretty(&json!({"cases": cases})).unwrap() + "\n";
        if let Some(path) = std::env::var_os("WRITE_OWN_ALFONSO_DEVICES_VECTORS") {
            std::fs::write(path, output).unwrap();
        } else {
            let path = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../test-vectors/own-alfonso-v1/devices.json"
            );
            assert_eq!(output, std::fs::read_to_string(path).unwrap());
        }
    }

    use super::fixture::InventoryFixture;
    use crate::roster::{DeviceClass, LocalTrust, RosterEntry};
    use fed_core::identity::PublicKey;

    const OWN_ULID: &str = "01JGFJJZ00AAAAAAAAAAAAAAAA";
    const OWN_JOINED_MS: u64 = 1_735_689_600_000;
    const PEER_ULID: &str = "01JGFJK3W8AAAAAAAAAAAAAAAA";
    const PEER_JOINED_MS: u64 = 1_735_689_605_000;
    const REJOIN_ULID: &str = "01JGFJK8RGAAAAAAAAAAAAAAAA";
    const REJOIN_JOINED_MS: u64 = 1_735_689_610_000;
    const PHONE_ULID: &str = "01JGFJK0YGAAAAAAAAAAAAAAAA";
    const CRED_ULID: &str = "01JGFJP0N0AAAAAAAAAAAAAAAA";
    const CRED_JOINED_MS: u64 = 1_735_689_700_000;

    fn registry_row(
        key: PublicKey,
        name: &str,
        enrollment_id: &str,
        generation: u64,
    ) -> fed_core::rdv::RegistryRow {
        fed_core::rdv::RegistryRow {
            x25519_pubkey_hex: key.to_hex(),
            ed25519_pubkey_hex: "22".repeat(32),
            name: name.to_owned(),
            platform: "macos".to_owned(),
            capabilities: Vec::new(),
            candidates: Vec::new(),
            last_seen_ms: fed_core::rdv::DecimalString::from(1),
            online: true,
            reenrolled_after_tombstone: false,
            enrollment_id: enrollment_id.to_owned(),
            supersession_generation: (!enrollment_id.is_empty())
                .then(|| fed_core::rdv::DecimalString::from(generation)),
        }
    }

    fn platform_enrollment_id(path: &std::path::Path, key: PublicKey) -> Option<String> {
        use rusqlite::OptionalExtension;
        rusqlite::Connection::open(path)
            .unwrap()
            .query_row(
                "SELECT enrollment_id FROM rdv_registry_platform WHERE peer_pubkey_hex = ?1",
                [key.to_hex()],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()
            .unwrap()
            .flatten()
    }

    fn roster_device(
        f: &crate::runtime::qr_pairing_tests::Fixture,
        fixture: &InventoryFixture,
        key: PublicKey,
        class: DeviceClass,
    ) {
        let entry = RosterEntry::local(LocalTrust::Verified, 1);
        let entry = f.store.roster_upsert(key, entry).unwrap();
        crate::store::roster_cli_set_class(
            &f.path,
            key,
            entry.roster_version,
            None,
            class.as_str(),
        )
        .unwrap();
        let entry = f.store.roster_entry(key).unwrap().unwrap();
        fixture.runtime.publish_roster_entry_startup(key, entry);
    }

    fn device_row(reply: &Value, key: PublicKey) -> &Value {
        reply["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["fingerprint"] == key.fingerprint())
            .unwrap_or_else(|| panic!("device {} missing from reply", key.fingerprint()))
    }

    #[tokio::test]
    async fn devices_read_sets_computer_join_times_only_from_current_list_rows() {
        let f = crate::runtime::qr_pairing_tests::Fixture::new();
        let own = f.local.public();
        let binding = f.store.qr_account_binding().unwrap().unwrap();
        let fixture = InventoryFixture::with_store(
            "devices-joined",
            f.phone,
            Arc::clone(&f.store),
            Arc::clone(&f.local),
        );
        let a = DeviceKeypair::generate().unwrap().public();
        let b = DeviceKeypair::generate().unwrap().public();
        let unlisted = DeviceKeypair::generate().unwrap().public();
        let gone = DeviceKeypair::generate().unwrap().public();
        let withdrawn = DeviceKeypair::generate().unwrap().public();
        let bad_id = DeviceKeypair::generate().unwrap().public();
        for key in [a, b, unlisted, gone, withdrawn, bad_id] {
            roster_device(&f, &fixture, key, DeviceClass::Computer);
        }
        roster_device(&f, &fixture, f.phone, DeviceClass::Phone);

        let rows = [
            registry_row(own, "Desk", OWN_ULID, 1),
            registry_row(a, "A", PEER_ULID, 1),
            registry_row(b, "B", PEER_ULID, 1),
            registry_row(f.phone, "Phone", PHONE_ULID, 1),
            registry_row(gone, "Gone", PEER_ULID, 1),
            registry_row(withdrawn, "Withdrawn", PEER_ULID, 1),
            registry_row(bad_id, "Bad", "not-a-ulid", 1),
        ];
        assert!(
            fixture
                .runtime
                .apply_registry_snapshot_bound(&rows, 1, Some(binding.clone()))
                .await
        );

        let reply = fixture.runtime.devices_read().unwrap();
        assert_eq!(
            device_row(&reply, a)["account_joined_ms"],
            json!(PEER_JOINED_MS)
        );
        // Own's list enrollment id is served on `self`, never from peer rows.
        assert_eq!(reply["self"]["account_joined_ms"], json!(OWN_JOINED_MS));
        assert_eq!(platform_enrollment_id(&f.path, own), None);
        // A phone with a valid enrollment ULID is not a computer row.
        assert!(
            device_row(&reply, f.phone)
                .get("account_joined_ms")
                .is_none(),
            "phones never carry account_joined_ms: {}",
            device_row(&reply, f.phone)
        );
        assert!(device_row(&reply, unlisted)
            .get("account_joined_ms")
            .is_none());
        assert!(device_row(&reply, bad_id)
            .get("account_joined_ms")
            .is_none());

        // A list snapshot drops `gone`; a withdrawal delta removes `withdrawn`
        // from the list but leaves its platform row's `enrollment_id` behind.
        assert!(
            fixture
                .runtime
                .apply_registry_snapshot_bound(
                    &[
                        registry_row(own, "Desk", OWN_ULID, 1),
                        registry_row(a, "A", PEER_ULID, 1),
                        registry_row(b, "B", REJOIN_ULID, 2),
                        registry_row(f.phone, "Phone", PHONE_ULID, 1),
                        registry_row(withdrawn, "Withdrawn", PEER_ULID, 1),
                        registry_row(bad_id, "Bad", "not-a-ulid", 1),
                    ],
                    2,
                    Some(binding.clone()),
                )
                .await
        );
        f.store
            .rdv_withdraw_registry_peer_bound(withdrawn, Some(&binding))
            .unwrap();
        assert_eq!(
            platform_enrollment_id(&f.path, withdrawn).as_deref(),
            Some(PEER_ULID),
            "the stale platform column is still populated after withdrawal"
        );

        let reply = fixture.runtime.devices_read().unwrap();
        assert_eq!(
            device_row(&reply, b)["account_joined_ms"],
            json!(REJOIN_JOINED_MS),
            "a computer that left and joined again has its new, later time"
        );
        assert_eq!(
            device_row(&reply, a)["account_joined_ms"],
            json!(PEER_JOINED_MS)
        );
        assert!(device_row(&reply, gone).get("account_joined_ms").is_none());
        assert!(device_row(&reply, withdrawn)
            .get("account_joined_ms")
            .is_none());

        // A stored list that isn't bound to a selected credential is not this
        // computer's current account list.
        f.store
            .qr_select_credential(None, crate::qr_pairing::now_ms())
            .unwrap();
        let reply = fixture.runtime.devices_read().unwrap();
        assert!(device_row(&reply, a).get("account_joined_ms").is_none());
        assert!(reply["self"].get("account_joined_ms").is_none());
    }

    #[test]
    fn self_says_when_this_computers_own_app_may_join() {
        use crate::store::{
            ApprovalDevice, ApprovalDeviceClass, ApprovalSource, ComputerApproval, SaveApproval,
        };
        let f = crate::runtime::qr_pairing_tests::Fixture::new();
        let own = f.local.public();
        let fixture = InventoryFixture::with_store(
            "devices-own-app",
            f.phone,
            Arc::clone(&f.store),
            Arc::clone(&f.local),
        );
        let binding = f.store.qr_account_binding().unwrap().unwrap();
        f.store
            .rdv_apply_authoritative_registry_snapshot_retaining(
                &[(own, &[][..], Some(1), Some(OWN_ULID), false)],
                1,
                &[],
                &[(own, "Desk")],
                Some(&binding),
                &[],
                Some(own),
                Some(OWN_ULID),
                None,
                &Default::default(),
            )
            .unwrap();
        let read = || {
            let own = fixture.runtime.devices_read().unwrap()["self"].clone();
            json!({"self": own.get("own_app").map_or(json!({}), |state| json!({"own_app": state}))})
        };
        let signed_in = read();
        let approver = fed_core::identity::DeviceKeypair::generate().unwrap();
        let approval = ComputerApproval {
            id: [7; 16],
            run: [7; 32],
            account_binding: binding,
            request: Some(OWN_ULID.into()),
            approver: approver.public(),
            approver_name: "Laptop".into(),
            approver_class: ApprovalDeviceClass::Computer,
            source: ApprovalSource::ExchangeNew,
            effective_after_ms: 0,
            devices: vec![ApprovalDevice {
                key: approver.public(),
                class: ApprovalDeviceClass::Computer,
                ed25519: Some([7; 32]),
                machine_id: Some(subc_protocol::MachineId::parse(&"12".repeat(16)).unwrap()),
                name: "Laptop".into(),
                machine_key: None,
                enrollment_id: None,
                replaces: None,
                phone_proof: None,
            }],
        };
        let now = fed_core::time::now_ms;
        assert!(matches!(
            f.store
                .computer_approval_save(own, &approval, now, || Some(true))
                .unwrap(),
            SaveApproval::Stored(_)
        ));
        let added = read();
        f.store.computer_approval_accept(approval.id, now).unwrap();
        let accepted = read();
        f.store.companion_refused(own).unwrap();
        assert_eq!(read(), signed_in);

        let samples = json!({
            "not_added_by_code_or_no_app_allowed": signed_in,
            "added_and_continue_not_pressed": added,
            "app_may_ask": accepted,
        });
        let output = format!("{}\n", serde_json::to_string_pretty(&samples).unwrap());
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/own-app-state-v1/cases.json"
        );
        if std::env::var_os("WRITE_OWN_APP_STATE_VECTORS").is_some() {
            std::fs::write(path, output).unwrap();
        } else {
            assert_eq!(output, std::fs::read_to_string(path).unwrap());
        }
    }

    #[test]
    fn self_join_time_prefers_own_list_row_then_active_credential_join_record() {
        let f = crate::runtime::qr_pairing_tests::Fixture::new();
        let own = f.local.public();
        // The fixture's signed list names only the phone, not this computer.
        let fixture = InventoryFixture::with_store(
            "devices-joined-self",
            f.phone,
            Arc::clone(&f.store),
            Arc::clone(&f.local),
        );
        let read_self = || fixture.runtime.devices_read().unwrap()["self"].clone();
        assert!(read_self().get("account_joined_ms").is_none());

        f.store
            .set_enrollment_field(
                crate::pair_join::RESULT_FIELD,
                &json!({"enrollment_id": CRED_ULID, "account": "account-a", "state": "active"}),
            )
            .unwrap();
        assert_eq!(read_self()["account_joined_ms"], json!(CRED_JOINED_MS));

        // Once the list names this computer, its row in the list wins.
        let binding = f.store.qr_account_binding().unwrap().unwrap();
        f.store
            .rdv_apply_authoritative_registry_snapshot_retaining(
                &[
                    (own, &[][..], Some(1), Some(OWN_ULID), false),
                    (f.phone, &[][..], Some(1), Some(PHONE_ULID), false),
                ],
                1,
                &[(f.phone, "ios")],
                &[(own, "Desk"), (f.phone, "Phone")],
                Some(&binding),
                &[],
                Some(own),
                None,
                None,
                &Default::default(),
            )
            .unwrap();
        assert_eq!(read_self()["account_joined_ms"], json!(OWN_JOINED_MS));

        // Own's row is in the list but its id is not a ULID: never fall back or
        // substitute another number.
        f.store
            .rdv_apply_authoritative_registry_snapshot_retaining(
                &[
                    (own, &[][..], Some(2), Some("not-a-ulid"), false),
                    (f.phone, &[][..], Some(1), Some(PHONE_ULID), false),
                ],
                2,
                &[(f.phone, "ios")],
                &[(own, "Desk"), (f.phone, "Phone")],
                Some(&binding),
                &[],
                Some(own),
                None,
                None,
                &Default::default(),
            )
            .unwrap();
        assert!(read_self().get("account_joined_ms").is_none());

        // Own leaves the list: fall back to the stored credential join record
        // again, which must be active and belong to this credential's account.
        f.store
            .rdv_apply_authoritative_registry_snapshot_retaining(
                &[(f.phone, &[][..], Some(1), Some(PHONE_ULID), false)],
                3,
                &[(f.phone, "ios")],
                &[(f.phone, "Phone")],
                Some(&binding),
                &[],
                Some(own),
                None,
                None,
                &Default::default(),
            )
            .unwrap();
        assert_eq!(read_self()["account_joined_ms"], json!(CRED_JOINED_MS));

        for bad in [
            json!({"enrollment_id": CRED_ULID, "account": "account-a", "state": "ended"}),
            json!({"enrollment_id": CRED_ULID, "account": "other-account", "state": "active"}),
            json!({"enrollment_id": "not-a-ulid", "account": "account-a", "state": "active"}),
        ] {
            f.store
                .set_enrollment_field(crate::pair_join::RESULT_FIELD, &bad)
                .unwrap();
            assert!(
                read_self().get("account_joined_ms").is_none(),
                "{bad} must not supply a join time"
            );
        }
    }

    #[tokio::test]
    async fn devices_read_join_times_add_no_per_device_queries() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let f = crate::runtime::qr_pairing_tests::Fixture::new();
        let own = f.local.public();
        let binding = f.store.qr_account_binding().unwrap().unwrap();
        let fixture = InventoryFixture::with_store(
            "devices-joined-batching",
            f.phone,
            Arc::clone(&f.store),
            Arc::clone(&f.local),
        );
        let peers: Vec<PublicKey> = (0..6)
            .map(|_| DeviceKeypair::generate().unwrap().public())
            .collect();
        for peer in &peers {
            roster_device(&f, &fixture, *peer, DeviceClass::Computer);
        }
        let rows: Vec<_> = std::iter::once(registry_row(own, "Desk", OWN_ULID, 1))
            .chain(
                peers
                    .iter()
                    .map(|peer| registry_row(*peer, "Peer", PEER_ULID, 1)),
            )
            .collect();
        assert!(
            fixture
                .runtime
                .apply_registry_snapshot_bound(&rows, 1, Some(binding))
                .await
        );
        // Warm the runtime's cached statements so their authorizer callbacks do
        // not depend on whether an earlier read prepared them.
        let _ = fixture.runtime.devices_read().unwrap();

        let count = |listed_peers: &[PublicKey]| -> (usize, usize) {
            let list_reads = Arc::new(AtomicUsize::new(0));
            let supersession_reads = Arc::new(AtomicUsize::new(0));
            f.store
                .observe_sql_for_test({
                    let list_reads = Arc::clone(&list_reads);
                    let supersession_reads = Arc::clone(&supersession_reads);
                    move |ctx| {
                        if let rusqlite::hooks::AuthAction::Read { table_name, .. } = ctx.action {
                            match table_name {
                                "qr_account_devices" => {
                                    list_reads.fetch_add(1, Ordering::Relaxed);
                                }
                                "rdv_supersession" => {
                                    supersession_reads.fetch_add(1, Ordering::Relaxed);
                                }
                                _ => {}
                            }
                        }
                        rusqlite::hooks::Authorization::Allow
                    }
                })
                .unwrap();
            let reply = fixture.runtime.devices_read().unwrap();
            for peer in listed_peers {
                assert_eq!(
                    device_row(&reply, *peer)["account_joined_ms"],
                    json!(PEER_JOINED_MS)
                );
            }
            assert_eq!(reply["self"]["account_joined_ms"], json!(OWN_JOINED_MS));
            f.store
                .observe_sql_for_test(|_| rusqlite::hooks::Authorization::Allow)
                .unwrap();
            (
                list_reads.load(Ordering::Relaxed),
                supersession_reads.load(Ordering::Relaxed),
            )
        };

        let one = count(&peers[..1]);
        let six = count(&peers);
        assert!(one.0 > 0 && one.1 > 0, "list tables are read: {one:?}");
        assert_eq!(one, six, "list reads must not grow with device count");
    }

    fn identity_reply(outcome: HandlerOutcome) -> Value {
        match outcome {
            HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
            other => panic!("expected identity reply, got {other:?}"),
        }
    }

    /// A fixed identity whose keys never change between runs, so the pinned
    /// replies below stay byte-identical.
    fn deterministic_identity_keypair() -> DeviceKeypair {
        let mut bytes = vec![1u8];
        bytes.extend_from_slice(&[0xA5u8; 32]);
        bytes.extend_from_slice(&[0x5Au8; 32]);
        DeviceKeypair::from_secret_bytes(&bytes).unwrap()
    }

    fn file_backed_identity_keypair() -> (std::path::PathBuf, DeviceKeypair) {
        let root = std::env::temp_dir().join(format!("identity-read-{}", uuid::Uuid::new_v4()));
        let path = root.join("device.key");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            &path,
            br#"{
  "private_key_hex": "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
  "public_key_hex": "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
  "ed25519_private_hex": "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
}"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let keypair = DeviceKeypair::load(&path).unwrap();
        (root, keypair)
    }

    #[tokio::test]
    async fn identity_read_without_store_returns_exact_public_identity_fields() {
        let (root, keypair) = file_backed_identity_keypair();
        let response = identity_reply(handle_identity_read(Some(&keypair), None).await);
        assert_eq!(
            response,
            json!({
                "x25519_pubkey_hex": "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
                "ed25519_pubkey_hex": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "fingerprint_hex": "300c9c9603b92a4b39ed3958bf924011",
            })
        );
        assert_eq!(response.as_object().unwrap().len(), 3);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn identity_read_without_device_key_is_error() {
        match handle_identity_read(None, None).await {
            HandlerOutcome::Error { code, .. } => assert_eq!(code, "fed_not_ready"),
            other => panic!("missing device key must be an execution error: {other:?}"),
        }
    }

    fn apply_own_name(
        store: &FedStore,
        own: fed_core::identity::PublicKey,
        name: &str,
        generation: u64,
    ) {
        let binding = store.qr_account_binding().unwrap().unwrap();
        store
            .rdv_apply_authoritative_registry_snapshot_with_own_name_bound(
                &[(own, &[][..], None, None, false)],
                generation,
                &[],
                &[(own, name)],
                Some(&binding),
                &[],
                Some(own),
                None,
            )
            .unwrap();
    }

    #[tokio::test]
    async fn identity_read_includes_account_name_from_signed_registry() {
        use crate::runtime::qr_pairing_tests::Fixture;
        let f = Fixture::new();
        let keypair = deterministic_identity_keypair();
        let own = keypair.public();
        apply_own_name(&f.store, own, "Studio\u{200b} Desk", 2);
        let response =
            identity_reply(handle_identity_read(Some(&keypair), Some(Arc::clone(&f.store))).await);
        assert_eq!(response["account_name"], "Studio Desk");
        assert_eq!(response.as_object().unwrap().len(), 4);
        assert_eq!(response["fingerprint_hex"], own.fingerprint());
    }

    #[tokio::test]
    async fn identity_read_omits_account_name_when_unknown() {
        use crate::runtime::qr_pairing_tests::Fixture;
        let f = Fixture::new();
        let keypair = deterministic_identity_keypair();
        let own = keypair.public();
        let read = || async {
            identity_reply(handle_identity_read(Some(&keypair), Some(Arc::clone(&f.store))).await)
        };
        // The seeded list names only the phone, so this computer is unlisted.
        assert!(read().await.get("account_name").is_none());
        // A listed name is served.
        apply_own_name(&f.store, own, "Studio Desk", 2);
        assert_eq!(read().await["account_name"], "Studio Desk");
        // Without a selected credential the list is not this account's.
        f.store
            .qr_select_credential(None, crate::qr_pairing::now_ms())
            .unwrap();
        assert!(read().await.get("account_name").is_none());
        // Without an account binding there is no list to read.
        f.store
            .qr_select_credential(Some(&f.credential), crate::qr_pairing::now_ms())
            .unwrap();
        f.clear_account_binding();
        assert!(read().await.get("account_name").is_none());
    }

    #[tokio::test]
    async fn identity_read_omits_empty_display_name() {
        use crate::runtime::qr_pairing_tests::Fixture;
        let f = Fixture::new();
        let keypair = deterministic_identity_keypair();
        // A name of only invisible characters filters to nothing, which is
        // no name: the reply omits the member instead of sending `""`.
        apply_own_name(&f.store, keypair.public(), "\u{200b}", 2);
        let response =
            identity_reply(handle_identity_read(Some(&keypair), Some(Arc::clone(&f.store))).await);
        assert!(response.get("account_name").is_none());
        assert_eq!(response.as_object().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn identity_read_reflects_rename() {
        use crate::runtime::qr_pairing_tests::Fixture;
        let f = Fixture::new();
        let keypair = deterministic_identity_keypair();
        let own = keypair.public();
        let read = || async {
            identity_reply(handle_identity_read(Some(&keypair), Some(Arc::clone(&f.store))).await)
        };
        apply_own_name(&f.store, own, "Studio Desk", 2);
        assert_eq!(read().await["account_name"], "Studio Desk");
        apply_own_name(&f.store, own, "Workshop Desk", 3);
        assert_eq!(read().await["account_name"], "Workshop Desk");
    }

    /// Run `f` with a subscriber that records every event, and return the log.
    fn captured_log(f: impl FnOnce()) -> String {
        let log = crate::rdv_control::test_log::CapturedLog::up_to(tracing::Level::DEBUG);
        log.during(f);
        log.text()
    }

    #[test]
    fn identity_account_name_maps_lookup_outcomes_to_an_optional_member() {
        use cortexkit_store::StoreError;
        assert_eq!(identity_account_name(None), None);
        assert_eq!(identity_account_name(Some(Ok(None))), None);
        assert_eq!(
            identity_account_name(Some(Ok(Some(String::new())))),
            None,
            "an empty display form is no name"
        );
        assert_eq!(
            identity_account_name(Some(Ok(Some("Studio Desk".into())))),
            Some("Studio Desk".into())
        );
        let mut result = Some(String::new());
        let log = captured_log(|| {
            result = identity_account_name(Some(Err(StoreError::Backend(
                "disk image is malformed".into(),
            ))));
        });
        assert_eq!(result, None);
        assert!(log.contains("WARN"), "{log}");
        assert!(
            log.contains("could not read this computer's account name"),
            "{log}"
        );
        assert!(log.contains("disk image is malformed"), "{log}");
    }

    fn identity_read_request() -> Value {
        json!({"method": crate::IDENTITY_READ_OPERATION, "params": {}})
    }

    async fn identity_read_vector_bytes() -> String {
        use crate::runtime::qr_pairing_tests::Fixture;
        let keypair = deterministic_identity_keypair();
        let own = keypair.public();
        let request = identity_read_request();
        // A seeded store whose signed list names only the phone: unlisted.
        let unlisted = Fixture::new();
        let without = identity_reply(
            handle_identity_read(Some(&keypair), Some(Arc::clone(&unlisted.store))).await,
        );
        assert!(without.get("account_name").is_none());
        // The same account's list naming this computer, then a rename.
        let listed = Fixture::new();
        apply_own_name(&listed.store, own, "Studio\u{200b} Desk", 2);
        let with = identity_reply(
            handle_identity_read(Some(&keypair), Some(Arc::clone(&listed.store))).await,
        );
        assert_eq!(with["account_name"], "Studio Desk");
        apply_own_name(&listed.store, own, "Workshop Desk", 3);
        let renamed = identity_reply(
            handle_identity_read(Some(&keypair), Some(Arc::clone(&listed.store))).await,
        );
        assert_eq!(renamed["account_name"], "Workshop Desk");
        let value = json!({
            "cases": [
                {"name": "with_account_name", "request": request, "reply": with},
                {"name": "without_account_name", "request": request, "reply": without},
                {"name": "after_rename", "request": request, "reply": renamed},
            ]
        });
        format!("{}\n", serde_json::to_string_pretty(&value).unwrap())
    }

    #[tokio::test]
    async fn identity_read_vectors_match_production() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/identity-read-v1/cases.json");
        if let Some(output) = std::env::var_os("IDENTITY_READ_VECTOR_OUTPUT") {
            let output = std::path::PathBuf::from(output);
            std::fs::create_dir_all(&output).unwrap();
            std::fs::write(
                output.join("cases.json"),
                identity_read_vector_bytes().await,
            )
            .unwrap();
        } else {
            assert_eq!(
                std::fs::read_to_string(path).unwrap(),
                identity_read_vector_bytes().await
            );
        }
    }
}

/// A rendezvous runtime for the inventory tests and `callosum.devices_watch`.
/// The profile names `peer` as "phone" using
/// the "mobile" expose profile (two operations) beside an empty "zeta"
/// profile; the local catalog offers exactly one watch operation. Nothing is
/// on the roster and no health is recorded yet.
#[cfg(test)]
pub(crate) mod fixture {
    use crate::{
        roster::{LocalMembershipAuthority, RosterAuthority},
        runtime::{
            build_runtimes_with_control, new_catalog_credit_pool, new_catalog_parse_permits,
            new_catalog_watch, new_startup_buffer_budget, AuthorityDomains, HealthState,
            RendezvousRuntime, Shared,
        },
        store::FedStore,
        subc::{CatalogClient, ConsumerDispatchShared},
    };
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use fed_core::{
        catalog::{LocalModule, ManagementOp, ManagementSurface, WireConcurrency, WireOpKind},
        identity::{DeviceKeypair, PublicKey},
        profile::Profile,
    };
    use std::sync::Arc;

    pub(crate) struct InventoryFixture {
        /// Holds only the catalog's (missing) connection file.
        pub(crate) root: std::path::PathBuf,
        /// The store's directory, when the fixture opened the store itself.
        pub(crate) store_root: Option<std::path::PathBuf>,
        pub(crate) shared: Arc<Shared>,
        pub(crate) runtime: Arc<RendezvousRuntime>,
        pub(crate) settings: crate::settings::ActiveSettings,
    }

    impl InventoryFixture {
        pub(crate) fn new(tag: &str, peer: PublicKey) -> Self {
            let root = std::env::temp_dir().join(format!("{tag}-store-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let store = Arc::new(
                FedStore::open(&StorageDescriptor {
                    module_id: "callosum".into(),
                    storage_namespace: "default".into(),
                    isolation: Isolation::Module,
                    backend: StorageBackend::Sqlite {
                        path: root.join("store.db").to_string_lossy().into_owned(),
                    },
                })
                .unwrap(),
            );
            let mut fixture = Self::with_store(
                tag,
                peer,
                store,
                Arc::new(DeviceKeypair::generate().unwrap()),
            );
            fixture.store_root = Some(root);
            fixture
        }

        /// The same runtime over a store and identity the caller owns, for
        /// tests that need a fixed key or a signed account device list.
        pub(crate) fn with_store(
            tag: &str,
            peer: PublicKey,
            store: Arc<FedStore>,
            keypair: Arc<DeviceKeypair>,
        ) -> Self {
            Self::with_named_peer(tag, peer, "phone", store, keypair)
        }

        pub(crate) fn with_named_peer(
            tag: &str,
            peer: PublicKey,
            name: &str,
            store: Arc<FedStore>,
            keypair: Arc<DeviceKeypair>,
        ) -> Self {
            Self::with_named_peers(tag, &[(peer, name)], store, keypair)
        }

        pub(crate) fn with_named_peers(
            tag: &str,
            peers: &[(PublicKey, &str)],
            store: Arc<FedStore>,
            keypair: Arc<DeviceKeypair>,
        ) -> Self {
            let root = std::env::temp_dir().join(format!("{tag}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let profile_peers: Vec<_> = peers
                .iter()
                .enumerate()
                .map(|(index, (peer, name))| {
                    serde_json::json!({
                        "name": name,
                        "public_key_hex": peer.to_hex(),
                        "expose_profile": "mobile",
                        "bind_identity": {
                            "project_root": ".",
                            "session": format!("test-{index}"),
                        }
                    })
                })
                .collect();
            let profile_raw = serde_json::json!({
                "device_key_path": "/tmp/key",
                "expose_profiles": {
                    "zeta": {"expose": []},
                    "mobile": {"expose": [
                        {"module": "remote", "tool": "read"},
                        {"module": "remote", "tool": "write"}
                    ]}
                },
                "peers": profile_peers
            })
            .to_string();
            let profile = Profile::parse(&profile_raw, keypair.public()).unwrap();
            let catalog_tx = new_catalog_watch();
            catalog_tx.send_replace(Some(Ok(Arc::new(crate::subc::LocalCatalog {
                outbound_projection_revision: None,
                sharing: Default::default(),
                phone_declarations: Default::default(),
                operation_metadata: Default::default(),
                drain_offers: None,
                generation: 1,
                modules: vec![LocalModule {
                    provides: Vec::new(),
                    module_id: "inventory".into(),
                    module_version: "1".into(),
                    concurrency: None,
                    tools: vec![],
                    management: Some(ManagementSurface {
                        operations: vec![
                            ManagementOp {
                                payload_max_bytes: None,
                                name: "watch".into(),
                                kind: WireOpKind::Query,
                            },
                            ManagementOp {
                                payload_max_bytes: None,
                                name: "mutate".into(),
                                kind: WireOpKind::Mutate,
                            },
                            ManagementOp {
                                payload_max_bytes: None,
                                name: "unary".into(),
                                kind: WireOpKind::Query,
                            },
                        ],
                        config_schema: serde_json::json!({}).into(),
                    }),
                    management_concurrency: WireConcurrency::Serial,
                    operation_payload: Default::default(),
                    operation_delivery: [
                        ("watch".into(), "watch".into()),
                        ("mutate".into(), "watch".into()),
                        ("ghost".into(), "watch".into()),
                    ]
                    .into(),
                }],
            }))));
            let settings = crate::settings::ActiveSettings::new(Default::default());
            let shared = Arc::new(Shared {
                settings: Some(settings.subscribe()),
                remote_pairing: Default::default(),
                secrets: Default::default(),
                local_pairing: Default::default(),
                keypair,
                profile,
                roster: RosterAuthority::new(),
                transient_tombstones: Arc::default(),
                local_membership: LocalMembershipAuthority::new(),
                authority_domains: AuthorityDomains::reconstruct(&store),
                store: Arc::clone(&store),
                catalog: CatalogClient::new(&root.join("missing.json")),
                catalog_tx,
                active_peers: Default::default(),
                sharing: Default::default(),
                catalog_hub_wake: Default::default(),
                dispatch: ConsumerDispatchShared::disconnected(),
                relay_control: None,
                connection_file: root.join("missing.json"),
                own_module_id: "callosum".into(),
                health: Arc::new(HealthState::default()),
                probe_watch: Default::default(),
                shutdown: Default::default(),
                catalog_credit_pool: new_catalog_credit_pool(),
                catalog_parse_permits: new_catalog_parse_permits(),
                startup_buffer_budget: new_startup_buffer_budget(),
                effect_rollback: Default::default(),
                leaf_bridges: Default::default(),
            });
            let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
            Self {
                root,
                store_root: None,
                shared,
                runtime,
                settings,
            }
        }

        pub(crate) fn apply_settings(&self, effective: serde_json::Value) {
            use subc_client_rs::config::{ConfigStatus, ConfigView};
            self.settings
                .apply(
                    "callosum",
                    ConfigView::new(
                        1,
                        effective,
                        Default::default(),
                        vec![],
                        ConfigStatus::Active,
                    ),
                )
                .unwrap();
        }
    }

    impl Drop for InventoryFixture {
        fn drop(&mut self) {
            self.shared.shutdown.cancel();
            let _ = std::fs::remove_dir_all(&self.root);
            if let Some(store_root) = &self.store_root {
                let _ = std::fs::remove_dir_all(store_root);
            }
        }
    }
}

use super::*;

use std::path::Path;

use serde_json::json;
use subc_protocol::MachineId;

use crate::{
    runtime::qr_pairing_tests::Fixture,
    store::{
        rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
        PairedDevice, RdvPairingConfirmationOutcome,
    },
};

fn key(byte: u8) -> PublicKey {
    PublicKey::try_from_bytes([byte; 32]).unwrap()
}

fn request(params: Value) -> Value {
    json!({"method":OPERATION,"params":params})
}

fn response(outcome: HandlerOutcome) -> Value {
    match outcome {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        HandlerOutcome::Error { code, message } => json!({"code":code,"message":message}),
        other => panic!("unexpected computers_read outcome: {other:?}"),
    }
}

fn pair(fixture: &Fixture, peer: PublicKey, id: Option<&MachineId>, class: &str, name: &str) {
    rdv_cli_begin_pairing_ceremony_for_machine(&fixture.path, peer, i64::MAX as u64, id).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&fixture.path, peer, id, class).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    fixture
        .store
        .edit_device_configuration(|config| {
            config.devices.retain(|entry| entry.public_key != peer);
            config.devices.push(PairedDevice {
                public_key: peer,
                name: name.into(),
                address: None,
                bind_session: "synthetic-session".into(),
                permission_group: None,
            });
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn computers_read_admits_cerebellum_and_claustrum_but_refuses_other_reserved_callers() {
    let fixture = Fixture::new();
    let own_id = MachineId::from_bytes([0x11; 16]);
    fixture.store.record_machine_id(&own_id).unwrap();
    let call = |module_id: &str| {
        let fixture = &fixture;
        let caller = Principal::Reserved {
            module_id: module_id.into(),
        };
        async move {
            response(
                handle_value(
                    Arc::clone(&fixture.store),
                    Some(&fixture.local),
                    Some(&caller),
                    &request(json!({})),
                )
                .await,
            )
        }
    };
    let admitted = json!({"self":{"machine_id":own_id,"fingerprint":fixture.local.public().fingerprint()},"computers":[]});
    assert_eq!(call("cerebellum").await, admitted);
    assert_eq!(call("claustrum").await, admitted);
    let refused = call("plexus").await;
    assert_eq!(refused["code"], "fed_not_authorized");
    assert_eq!(
        refused["message"],
        "callosum.computers_read requires reserved:cingulate, reserved:cerebellum, reserved:claustrum or a direct caller"
    );
    assert_eq!(call("other").await["code"], "fed_not_authorized");
}

#[tokio::test]
async fn computers_read_vectors_match_production() {
    let fixture = Fixture::new();
    let keypair =
        DeviceKeypair::from_secret_bytes(&[vec![1], vec![0xa5; 32], vec![0x5a; 32]].concat())
            .unwrap();
    let own = keypair.public();
    let own_id = MachineId::from_bytes([0x11; 16]);
    let named_id = MachineId::from_bytes([0x22; 16]);
    let unnamed_id = MachineId::from_bytes([0x33; 16]);
    let phone_id = MachineId::from_bytes([0x44; 16]);
    let missing_id = MachineId::from_bytes([0x55; 16]);
    fixture.store.record_machine_id(&own_id).unwrap();
    let binding = fixture.store.qr_account_binding().unwrap().unwrap();
    fixture
        .store
        .rdv_apply_authoritative_registry_snapshot_with_own_name_bound(
            &[(own, &[][..], None, None, false)],
            2,
            &[],
            &[(own, "Home\u{200b} Desk")],
            Some(&binding),
            &[],
            Some(own),
            None,
        )
        .unwrap();
    let identity = response(
        crate::devices_read::handle_identity_read(Some(&keypair), Some(Arc::clone(&fixture.store)))
            .await,
    );
    assert_eq!(identity["account_name"], "Home Desk");
    pair(
        &fixture,
        key(2),
        Some(&named_id),
        "computer",
        "Work\u{200b} Desk",
    );
    pair(
        &fixture,
        key(3),
        Some(&unnamed_id),
        "computer",
        &key(3).fingerprint(),
    );
    pair(&fixture, key(4), Some(&phone_id), "phone", "Phone");
    pair(&fixture, key(5), None, "computer", "Unbound");

    let own = json!({"machine_id":own_id,"fingerprint":own.fingerprint(),"name":"Home Desk"});
    let named =
        json!({"machine_id":named_id,"fingerprint":key(2).fingerprint(),"name":"Work Desk"});
    let unnamed = json!({"machine_id":unnamed_id,"fingerprint":key(3).fingerprint()});
    let cingulate = Principal::Reserved {
        module_id: "cingulate".into(),
    };
    let cerebellum = Principal::Reserved {
        module_id: "cerebellum".into(),
    };
    let claustrum = Principal::Reserved {
        module_id: "claustrum".into(),
    };
    let other = Principal::Reserved {
        module_id: "other".into(),
    };
    let mut cases = Vec::new();
    for (name, caller, principal, params, expected) in [
        (
            "all",
            "reserved:cingulate",
            &cingulate,
            json!({}),
            json!({"self":own,"computers":[named,unnamed]}),
        ),
        (
            "cerebellum",
            "reserved:cerebellum",
            &cerebellum,
            json!({}),
            json!({"self":own,"computers":[named,unnamed]}),
        ),
        (
            "claustrum",
            "reserved:claustrum",
            &claustrum,
            json!({}),
            json!({"self":own,"computers":[named,unnamed]}),
        ),
        (
            "filtered",
            "direct",
            &Principal::Direct,
            json!({"machine_ids":[own_id,named_id,phone_id,missing_id]}),
            json!({"self":own,"computers":[named]}),
        ),
        (
            "empty_filter",
            "reserved:cingulate",
            &cingulate,
            json!({"machine_ids":[]}),
            json!({"self":own,"computers":[]}),
        ),
        (
            "refused",
            "reserved:other",
            &other,
            json!({}),
            json!({"code":"fed_not_authorized","message":"callosum.computers_read requires reserved:cingulate, reserved:cerebellum, reserved:claustrum or a direct caller"}),
        ),
    ] {
        let value = request(params);
        let reply = response(
            handle_value(
                Arc::clone(&fixture.store),
                Some(&keypair),
                Some(principal),
                &value,
            )
            .await,
        );
        assert_eq!(reply, expected, "{name}");
        cases.push(json!({"name":name,"caller":caller,"request":value,"reply":reply}));
    }
    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version":1,"cases":cases})).unwrap()
    );
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/computers-read-v1.2/cases.json");
    if let Some(output) = std::env::var_os("WRITE_COMPUTERS_READ_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        assert_eq!(std::fs::read(path).unwrap(), generated.as_bytes());
    }
}

#[tokio::test]
async fn computers_read_caps_the_filter_and_omits_unknown_name() {
    let fixture = Fixture::new();
    let own_id = MachineId::from_bytes([0x11; 16]);
    let call = |params| async {
        response(
            handle_value(
                Arc::clone(&fixture.store),
                Some(&fixture.local),
                Some(&Principal::Direct),
                &request(params),
            )
            .await,
        )
    };
    assert_eq!(call(json!({})).await["code"], "fed_not_ready");
    fixture.store.record_machine_id(&own_id).unwrap();
    for invalid in [
        json!({"machine_ids":vec![own_id.as_str();65]}),
        json!({"machine_ids":null}),
        json!({"machine_ids":[1]}),
        json!({"caller":"cingulate"}),
    ] {
        assert_eq!(call(invalid).await["code"], "fed_bad_request");
    }
    assert_eq!(
        call(json!({"machine_ids":vec![own_id.as_str();64]})).await,
        json!({
            "self":{"machine_id":own_id,"fingerprint":fixture.local.public().fingerprint()},
            "computers":[],
        })
    );
}

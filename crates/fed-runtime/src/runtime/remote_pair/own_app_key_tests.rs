use super::{approval_key_tests::*, *};
use crate::approval_public_key::{fixture as rsa, ApprovalKey};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use fed_core::approval_key::{
    OwnAppFrame, OwnAppOutcome, OwnAppRefusal, FEATURE, OWN_APP_FEATURE, RSA_FEATURE,
};
use serde_json::{json, Value};

const BOX: &str = "11223344556677889900112233445566";

async fn frame(link: &mut Link) -> OwnAppFrame {
    match link.next().await {
        FedHeader::OwnAppKey(frame) => frame,
        other => panic!("expected own app key: {other:?}"),
    }
}

#[tokio::test]
async fn own_app_key_frames_match_production() {
    let rig = sample_rig();
    let computer = rig.confirmer.public();
    rig.db()
        .execute(
            "UPDATE roster SET peer_machine_id = ?1 WHERE peer_pubkey_hex = ?2",
            rusqlite::params![BOX, computer.to_hex()],
        )
        .unwrap();
    let key = approval_key(5);
    let offers = Arc::new(crate::consent_key::tests::RecordingOffers::default());
    rig.hub.install_approvers(offers.clone());
    let mut cases = Vec::new();
    let mut link = rig
        .control_with_approval_key(
            &rig.confirmer,
            rig.generation,
            "confirmer",
            None,
            &[FEATURE, OWN_APP_FEATURE, RSA_FEATURE],
        )
        .await;
    assert!(rig.hub.register(link.control.clone()));
    let initial = frame(&mut link).await;
    assert_eq!(initial, OwnAppFrame::Key(None));
    cases.push(json!({"name":"hello_with_no_key", "frame":initial.header()}));

    for (name, offered, expected) in [
        (
            "no_permission",
            Some(key.as_str()),
            OwnAppOutcome::Refused(OwnAppRefusal::NotAllowed),
        ),
        (
            "bad_key",
            Some("not base64"),
            OwnAppOutcome::Refused(OwnAppRefusal::BadKey),
        ),
        ("valid_key", Some(key.as_str()), OwnAppOutcome::Kept),
        ("no_key", None, OwnAppOutcome::None),
    ] {
        if name == "bad_key" {
            allow_app(&rig);
        }
        let request = OwnAppFrame::Key(offered.map(str::to_owned));
        assert!(
            rig.hub
                .own_app_key_frame(&link.control, request.clone())
                .await
        );
        let result = frame(&mut link).await;
        assert_eq!(result, OwnAppFrame::Result(expected), "{name}");
        cases.push(json!({"name":name, "frame":request.header(), "result":result.header()}));
    }
    assert!(
        offers.take().is_empty(),
        "a remote own-app key cannot offer an approver"
    );

    let store = &rig.hub.store;
    let install = |key| {
        let row = store.local_approval_key().unwrap();
        store
            .local_approval_key_register(row, key, || 23, || true)
            .unwrap()
            .unwrap()
    };
    let p256 = ApprovalKey::parse(&STANDARD.decode(&key).unwrap()).unwrap();
    install(p256.clone());
    assert_eq!(frame(&mut link).await, OwnAppFrame::Key(Some(key.clone())));
    let rsa = ApprovalKey::parse(rsa::SPKI).unwrap();
    install(rsa.clone());
    let rsa_frame = frame(&mut link).await;
    assert_eq!(
        rsa_frame,
        OwnAppFrame::Key(Some(STANDARD.encode(rsa.as_bytes())))
    );
    cases.push(json!({"name":"replaced_with_rsa", "frame":rsa_frame.header()}));
    assert_eq!(
        store.local_approval_key_remove(None, || true).unwrap(),
        Some(true)
    );
    assert_eq!(frame(&mut link).await, OwnAppFrame::Key(None));
    link.control.ended.cancel();

    let mut no_rsa = rig
        .control_with_approval_key(
            &rig.confirmer,
            rig.generation,
            "confirmer",
            None,
            &[FEATURE, OWN_APP_FEATURE],
        )
        .await;
    install(p256);
    assert!(rig.hub.register(no_rsa.control.clone()));
    assert_eq!(frame(&mut no_rsa).await, OwnAppFrame::Key(Some(key)));
    install(rsa);
    assert_eq!(frame(&mut no_rsa).await, OwnAppFrame::Key(None));
    no_rsa.control.ended.cancel();

    let mut old = rig
        .control_with_approval_key(
            &rig.confirmer,
            rig.generation,
            "confirmer",
            None,
            &[FEATURE, RSA_FEATURE],
        )
        .await;
    assert!(!old.control.own_app_key);
    assert!(rig.hub.register(old.control.clone()));
    assert!(timeout(Duration::from_millis(100), frame(&mut old))
        .await
        .is_err());
    assert!(
        !rig.hub
            .own_app_key_frame(&old.control, OwnAppFrame::Key(None))
            .await
    );
    sample("frames.json", json!({"version":1, "cases":cases}));
}

#[tokio::test]
async fn own_app_key_checks_app_permission_after_the_frame_is_under_way() {
    let rig = sample_rig();
    let peer = rig.confirmer.public();
    let mut db = rig.db();
    db.execute(
        "UPDATE roster SET peer_machine_id = ?1 WHERE peer_pubkey_hex = ?2",
        rusqlite::params![BOX, peer.to_hex()],
    )
    .unwrap();
    allow_app(&rig);
    let mut link = rig
        .control_with_approval_key(
            &rig.confirmer,
            rig.generation,
            "confirmer",
            None,
            &[OWN_APP_FEATURE],
        )
        .await;
    let request = OwnAppFrame::Key(Some(approval_key(5)));
    let write = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    write
        .execute(
            "UPDATE remote_pair_permissions SET app = 0 WHERE peer_pubkey_hex = ?1",
            [peer.to_hex()],
        )
        .unwrap();
    {
        let started = rig.hub.own_app_key_frame(&link.control, request.clone());
        tokio::pin!(started);
        tokio::select! {
            result = &mut started => panic!("the frame got past an open write transaction: {result}"),
            () = tokio::time::sleep(Duration::from_millis(100)) => {},
        }
        write.commit().unwrap();
        assert!(timeout(WAIT, started).await.unwrap());
    }
    assert_eq!(
        frame(&mut link).await,
        OwnAppFrame::Result(OwnAppOutcome::Refused(OwnAppRefusal::NotAllowed))
    );
    assert!(rig.hub.store.own_app_keys().unwrap().is_empty());
    allow_app(&rig);
    assert!(rig.hub.own_app_key_frame(&link.control, request).await);
    assert_eq!(
        frame(&mut link).await,
        OwnAppFrame::Result(OwnAppOutcome::Kept)
    );
}

#[tokio::test]
async fn own_app_key_counts_as_soon_as_the_person_allows_apps() {
    let rig = sample_rig();
    let peer = rig.confirmer.public();
    rig.db()
        .execute(
            "UPDATE roster SET peer_machine_id = ?1 WHERE peer_pubkey_hex = ?2",
            rusqlite::params![BOX, peer.to_hex()],
        )
        .unwrap();
    let mut link = rig
        .control_with_approval_key(
            &rig.confirmer,
            rig.generation,
            "confirmer",
            None,
            &[OWN_APP_FEATURE],
        )
        .await;
    assert!(rig.hub.register(link.control.clone()));
    assert_eq!(frame(&mut link).await, OwnAppFrame::Key(None));
    let set_app = async |app: bool| {
        let outcome = crate::remote_pairing::serve(
            Some(&rig.hub),
            Some(&subc_protocol::Principal::Direct),
            &json!({"method": crate::REMOTE_PAIRING_PERMISSION_SET_OPERATION,
                "params": {"fingerprint": peer.fingerprint(), "phone": false, "app": app}}),
            true,
            |_| std::future::ready(Ok(())),
            |_| std::future::ready(true),
            std::future::pending(),
        )
        .await;
        assert!(
            matches!(&outcome, subc_client_rs::HandlerOutcome::Response(_)),
            "{outcome:?}"
        );
    };
    let refused = OwnAppFrame::Result(OwnAppOutcome::Refused(OwnAppRefusal::NotAllowed));
    let kept = OwnAppFrame::Result(OwnAppOutcome::Kept);
    let fingerprints = || -> Vec<_> {
        let rows = rig.hub.store.own_app_keys().unwrap();
        rows.iter().map(|row| row.key.fingerprint()).collect()
    };

    // The computer names two keys one after the other, and only the later one may count.
    for seed in [5, 6] {
        let key = OwnAppFrame::Key(Some(approval_key(seed)));
        assert!(rig.hub.own_app_key_frame(&link.control, key).await);
        assert_eq!(frame(&mut link).await, refused);
    }
    set_app(true).await;
    assert_eq!(frame(&mut link).await, kept);
    let newer = ApprovalKey::parse(&STANDARD.decode(approval_key(6)).unwrap()).unwrap();
    assert_eq!(fingerprints(), [newer.fingerprint()]);
    set_app(false).await;
    assert!(fingerprints().is_empty());

    // A computer that took its key back gets nothing by the right alone.
    let none = OwnAppFrame::Key(None);
    assert!(rig.hub.own_app_key_frame(&link.control, none).await);
    assert_eq!(frame(&mut link).await, refused);
    set_app(true).await;
    assert!(fingerprints().is_empty());
}

pub(crate) fn sample(name: &str, value: Value) {
    let generated = serde_json::to_string_pretty(&value).unwrap() + "\n";
    if let Some(dir) = std::env::var_os("WRITE_OWN_APP_KEY_VECTORS") {
        std::fs::write(std::path::Path::new(&dir).join(name), generated).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/own-app-key-v1")
            .join(name);
        assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
    }
}

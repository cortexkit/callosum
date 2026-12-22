use std::collections::VecDeque;

use cortexkit_fleet_records::{result::ResultContext, KeyBook, Refusal};
use fed_core::{
    frame::{KeyRecord, VersionedKey},
    identity::PublicKey,
};

use super::{
    keybook::ComputerHistory,
    membership::{view_matches_hub, HubMembers, HubMembersSource, HubProjection, Membership},
    *,
};
use crate::{
    roster::DeviceClass,
    runtime::{PeerKeys, FLEET_RECORD_KIND},
};

const HUB_SPKI: &str = "e85f3d96e5b5f604ee1f577dfbbdc6e4651e559900ad0fc669f7fe142959778e";
const REMOVED: &str = "0000000000000000000000000000000d";
const NO_KEY: &str = "0000000000000000000000000000000e";
const NOT_A_MEMBER: &str = "0000000000000000000000000000000f";

#[test]
fn published_membership_replies_decode() {
    // Served samples from Entorhinal's hub-members-v1 tag, copied verbatim.
    let current = HubMembers::decode(include_bytes!(
        "../../tests/fixtures/hub-members-v1/current.json"
    ))
    .unwrap();
    let stale = HubMembers::decode(include_bytes!(
        "../../tests/fixtures/hub-members-v1/stale.json"
    ))
    .unwrap();
    let disabled = HubMembers::decode(include_bytes!(
        "../../tests/fixtures/hub-members-v1/sharing-disabled.json"
    ))
    .unwrap();
    assert_eq!(current.installed_hub_id.as_deref(), Some("fixture-hub"));
    assert!(!current.stale);
    assert_eq!(current.members.len(), 4);
    let removed = &current.members["dddddddddddddddddddddddddddddddd"];
    assert!(removed.removed);
    assert!(removed.key.current.is_none());
    assert_eq!(removed.key.history.len(), 2);
    assert!(stale.stale);
    assert_eq!(stale.members, current.members);
    assert!(!disabled.stale);
    assert!(disabled.installed_hub_id.is_none());
    assert!(disabled.members.is_empty());
}

fn reply(hub: Option<&str>, stale: bool, rows: Vec<Value>) -> HubMembers {
    HubMembers::decode(
        &serde_json::to_vec(&json!({"result": {
            "installed_hub_id": hub, "stale": stale, "members": rows,
        }}))
        .unwrap(),
    )
    .unwrap()
}

fn member(machine: &str, current: Option<[u8; 32]>, history: &[[u8; 32]], removed: bool) -> Value {
    let mut row = json!({
        "machine_id": machine, "removed": removed, "writer_episode": 0, "on_roster": false,
        "key": { "history": history.iter().map(|key| json!({
            "pub": hex::encode(key), "version": "b600306cfa76723f",
        })).collect::<Vec<_>>() },
    });
    if let Some(key) = current {
        row["key"]["pub"] = json!(hex::encode(key));
        row["key"]["version"] = json!("26f3cfc4e47f7036");
    }
    row
}

fn paired(machine: &str, peer_key: u8, hello: Option<([u8; 32], u64)>) -> PeerKeys {
    PeerKeys {
        public_key: PublicKey::try_from_bytes([peer_key; 32]).unwrap(),
        pairing_id: format!("pairing-{peer_key}"),
        machine_id: Some(machine.to_owned()),
        device_class: Some(DeviceClass::Computer),
        key_record: hello.map(|(key, version)| {
            KeyRecord::new([(
                FLEET_RECORD_KIND.into(),
                VersionedKey::new(hex::encode(key), version),
            )])
            .unwrap()
        }),
        registry_platform: None,
    }
}

fn fleet_revoke() -> Record {
    let (_, _, bytes) = record_vector("revoke_ed25519");
    let mut fields: Value = serde_json::from_slice(&bytes).unwrap();
    fields["computers"] = json!("fleet");
    Record::decode(&serde_jcs::to_vec(&fields).unwrap()).unwrap()
}

#[test]
fn history_uses_public_key_match_and_keeps_hello_rotations() {
    let old = [11; 32];
    let new = [22; 32];
    let observed = [33; 32];
    let view = Arc::new(reply(
        Some(HUB_SPKI),
        false,
        vec![member(OTHER, Some(new), &[old], false)],
    ));
    let mut history = ComputerHistory::default();

    let peer = |key, version| paired(OTHER, 5, Some((key, version)));
    let book = history.build(SELF, vec![peer(observed, 1)], None, Some(view.clone()));
    assert_eq!(book.computer(OTHER), vec![observed]);

    let book = history.build(SELF, vec![peer(new, 2)], None, Some(view.clone()));
    assert_eq!(book.computer(OTHER), vec![old, new, observed]);

    let book = history.build(SELF, vec![paired(OTHER, 5, None)], None, Some(view.clone()));
    assert_eq!(book.computer(OTHER), vec![new, observed]);

    let book = history.build(SELF, vec![peer([44; 32], 3)], None, Some(view));
    assert_eq!(book.computer(OTHER), vec![new, observed, [44; 32]]);
}

#[test]
fn key_mismatch_warns_once_until_the_keys_change() {
    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Logs {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .without_time()
        .with_ansi(false)
        .finish();
    let view = Arc::new(reply(
        Some(HUB_SPKI),
        false,
        vec![member(OTHER, Some([22; 32]), &[], false)],
    ));
    tracing::subscriber::with_default(subscriber, || {
        let mut history = ComputerHistory::default();
        for (key, version) in [([23; 32], 1), ([23; 32], 1), ([24; 32], 2), ([24; 32], 2)] {
            history.build(
                SELF,
                vec![paired(OTHER, 5, Some((key, version)))],
                None,
                Some(view.clone()),
            );
        }
    });
    let log = logs.0.lock().unwrap();
    assert_eq!(
        std::str::from_utf8(&log)
            .unwrap()
            .matches("WARN runtime: hub member key does not match")
            .count(),
        2
    );
}

#[test]
fn rotated_computer_revoke_verifies_with_hub_history_and_is_held_after_removal() {
    let old = SigningKey::from_bytes(&[19; 32]);
    let old_public = old.verifying_key().to_bytes();
    let new_public = SigningKey::from_bytes(&[20; 32]).verifying_key().to_bytes();
    let record = fleet_revoke();
    let signer = Signer::Computer {
        box_id: OTHER.into(),
    };
    let signature = old.sign(&records::signing_input(&record, &signer));
    let bytes = records::encode_container(&record, &signer, &signature.to_bytes(), None).unwrap();
    let meta = Meta::from_record(&record).unwrap();
    let verify = |book: &FleetKeyBook| {
        prefilter(
            &bytes,
            Context {
                expected_kinds: PERMISSIONS,
                fleet_id: FLEET,
                machine_id: SELF,
                now_ms: meta.issued_at_ms,
                keys: book,
                first_apply: false,
            },
        )
        .0
    };
    let result = ResultRecord {
        fleet_id: FLEET.into(),
        record_id: meta.id.into(),
        record_digest: fingerprint(&record.canonical_bytes().unwrap()),
        machine_id: OTHER.into(),
        guard: ISSUER.into(),
        state: State::Removed,
        reason: None,
        superseded_by: None,
        revision: 1,
        at_ms: meta.issued_at_ms,
    };
    let result_bytes = result
        .sign_with(|input| Ok::<_, std::convert::Infallible>(old.sign(input).to_bytes()))
        .unwrap();
    let result_slot = records::result_key(meta.id, OTHER).unwrap();
    let verify_result = |book: &FleetKeyBook| {
        super::status::verify_slot(
            &result_slot,
            &result_bytes,
            &ResultContext {
                fleet_id: FLEET,
                machine_id: OTHER,
                expected_guard: ISSUER,
                now_ms: result.at_ms,
                keys: book,
                record_id: meta.id,
                record_digest: &result.record_digest,
            },
        )
    };
    // This process starts after the rotation, so it has never seen the old hello.
    let mut history = ComputerHistory::default();
    let peers = || vec![paired(OTHER, 5, Some((new_public, 2)))];
    let book = history.build(SELF, peers(), None, None);
    assert!(matches!(verify(&book), Decision::Drop(_)));

    let view = reply(
        Some(HUB_SPKI),
        false,
        vec![member(OTHER, Some(new_public), &[old_public], false)],
    );
    let book = history.build(SELF, peers(), None, Some(Arc::new(view)));
    assert_eq!(verify(&book), Decision::Deliver(record.clone()));
    assert_eq!(verify_result(&book), Some(result.clone()));

    let view = reply(
        Some(HUB_SPKI),
        false,
        vec![member(OTHER, None, &[old_public, new_public], true)],
    );
    let book = history.build(SELF, peers(), None, Some(Arc::new(view)));
    assert!(book.computer(OTHER).is_empty());
    assert_eq!(verify(&book), Decision::Hold(Refusal::SignerUnknown));
    assert!(verify_result(&book).is_none());
}

#[test]
fn fleet_status_shows_nonremoved_members_including_unpaired_and_marks_stale_incomplete() {
    let fixture = Fixture::new();
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    let record = fleet_revoke();
    let bytes = record.canonical_bytes().unwrap();
    let lookup = Lookup {
        id: Meta::from_record(&record).unwrap().id.into(),
        digest: fingerprint(&bytes),
    };
    carrier
        .store
        .fleet_queue_revoke(FLEET, &lookup.id, &lookup.digest, ISSUER, &bytes)
        .unwrap();
    let mut history = ComputerHistory::default();
    let mut row = |view: Option<HubMembers>| {
        let book = history.build(
            SELF,
            vec![
                paired(OTHER, 5, Some(([20; 32], 2))),
                paired(REMOVED, 6, Some(([22; 32], 2))),
                paired(NO_KEY, 7, None),
                paired(NOT_A_MEMBER, 8, Some(([23; 32], 2))),
            ],
            None,
            view.map(Arc::new),
        );
        assert!(book.computer(THIRD).is_empty());
        carrier
            .status_row(
                &lease,
                &lookup,
                &book,
                &Results::default(),
                &fixture.guards.borrow(),
            )
            .unwrap()
    };
    let rows = || {
        vec![
            member(SELF, Some([25; 32]), &[], false),
            member(OTHER, Some([20; 32]), &[], false),
            member(THIRD, Some([21; 32]), &[[21; 32]], false),
            member(REMOVED, None, &[[22; 32]], true),
            member(NO_KEY, Some([24; 32]), &[[24; 32]], false),
        ]
    };
    let fresh = row(Some(reply(Some(HUB_SPKI), false, rows())));
    assert_eq!(fresh["targets_complete"], true);
    assert_eq!(
        fresh["targets"],
        json!([
            {"machine_id":SELF,"state":"queued"},
            {"machine_id":OTHER,"state":"unconfirmed"},
            {"machine_id":THIRD,"state":"unverifiable","reason":"not_paired"},
            {"machine_id":NO_KEY,"state":"unverifiable","reason":"key_unknown"},
        ])
    );
    let stale = row(Some(reply(Some(HUB_SPKI), true, rows())));
    assert_eq!(stale["targets_complete"], false);
    assert_eq!(stale["targets"], fresh["targets"]);
    for incomplete in [row(Some(reply(Some(HUB_SPKI), false, vec![]))), row(None)] {
        assert_eq!(incomplete["targets_complete"], false);
        assert_eq!(
            incomplete["targets"],
            json!([{"machine_id":SELF,"state":"queued"}])
        );
    }
}

struct ScriptedMembers {
    replies: Mutex<VecDeque<Result<HubMembers, String>>>,
    calls: mpsc::UnboundedSender<()>,
}

#[async_trait::async_trait]
impl HubMembersSource for ScriptedMembers {
    async fn read_hub_members(&self) -> Result<HubMembers, String> {
        self.calls.send(()).unwrap();
        self.replies
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected hub.members read")
    }
}

fn scripted(
    replies: impl IntoIterator<Item = Result<HubMembers, String>>,
) -> (
    Membership,
    watch::Sender<Option<Value>>,
    mpsc::UnboundedReceiver<()>,
) {
    let (catalog, registration) = watch::channel(None);
    let (calls, reads) = mpsc::unbounded_channel();
    let membership = Membership::new(
        Arc::new(ScriptedMembers {
            replies: Mutex::new(replies.into_iter().collect()),
            calls,
        }),
        registration,
    );
    (membership, catalog, reads)
}

#[tokio::test]
async fn membership_applies_only_to_the_current_hub_spki() {
    let (membership, _catalog, _reads) = scripted([
        Ok(reply(
            Some(HUB_SPKI),
            false,
            vec![member(REMOVED, None, &[[22; 32]], true)],
        )),
        Ok(reply(
            None,
            false,
            vec![member(REMOVED, None, &[[22; 32]], true)],
        )),
    ]);
    membership.refresh().await;
    let elsewhere = "f".repeat(64);
    let projection =
        |spki, fingerprint| json!({"hub": {"spki_sha256": spki, "fingerprint": fingerprint}});
    let matching = projection(Some(HUB_SPKI), elsewhere.as_str());
    let mismatch = projection(Some(elsewhere.as_str()), HUB_SPKI);
    let missing = projection(None, HUB_SPKI);
    let view =
        |hub: &Value| membership.view_for_hub(|id| view_matches_hub(id, &HubProjection::from(hub)));
    assert!(view(&matching).is_some());
    assert!(view(&mismatch).is_none());
    assert!(view(&missing).is_none());
    assert!(view(&json!({"hub": null})).is_none());
    for bad in [
        HUB_SPKI.to_uppercase(),
        "fixture-hub".into(),
        "z".repeat(64),
    ] {
        assert!(!view_matches_hub(
            &bad,
            &HubProjection {
                spki_sha256: Some(&bad)
            }
        ));
    }
    membership.refresh().await;
    assert!(view(&matching).is_none());
}

#[tokio::test(start_paused = true)]
async fn membership_refreshes_on_start_catalog_and_five_minute_backstop_and_keeps_view_on_failure()
{
    let (membership, catalog, mut reads) = scripted([
        Ok(reply(
            Some(HUB_SPKI),
            false,
            vec![member(OTHER, Some([20; 32]), &[], false)],
        )),
        Err("entorhinal unavailable".into()),
        Ok(reply(
            Some(HUB_SPKI),
            true,
            vec![member(OTHER, None, &[[20; 32]], true)],
        )),
    ]);
    let membership = Arc::new(membership);
    let task = tokio::spawn({
        let membership = membership.clone();
        async move { membership.run().await }
    });
    let start = tokio::time::Instant::now();
    let mut changes = membership.changes();
    async fn next_read(reads: &mut mpsc::UnboundedReceiver<()>) {
        tokio::time::timeout(Duration::from_secs(30), reads.recv())
            .await
            .unwrap()
            .unwrap();
    }
    next_read(&mut reads).await;
    let view = membership.view_for_hub(|id| id == HUB_SPKI).unwrap();
    assert!(!view.stale);
    assert!(!view.members[OTHER].removed);
    assert!(changes.borrow_and_update().is_some());

    catalog.send_replace(Some(json!({"spawn": 2})));
    next_read(&mut reads).await;
    assert!(!changes.has_changed().unwrap());
    assert!(Arc::ptr_eq(
        &view,
        &membership.view_for_hub(|id| id == HUB_SPKI).unwrap()
    ));

    tokio::time::sleep_until(start + Duration::from_secs(299)).await;
    assert!(reads.try_recv().is_err());
    next_read(&mut reads).await;
    assert_eq!(start.elapsed(), Duration::from_secs(300));
    let view = membership.view_for_hub(|id| id == HUB_SPKI).unwrap();
    assert!(view.stale);
    assert!(view.members[OTHER].removed);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}

/// The process remembers its own rotations, but not those before it started.
/// Without the hub's history, this computer's older revokes look forged.
#[test]
fn own_revoke_signed_before_a_rotation_verifies_after_a_restart() {
    let fixture = Fixture::new();
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    let guards = fixture.guards.borrow().clone();
    let old = SigningKey::from_bytes(&[33; 32]);
    let new = SigningKey::from_bytes(&[34; 32]);
    let old_key = old.verifying_key().to_bytes();
    let new_key = new.verifying_key().to_bytes();
    let record = fleet_revoke();
    let signer = Signer::Computer {
        box_id: SELF.into(),
    };
    let signature = old
        .sign(&records::signing_input(&record, &signer))
        .to_bytes();
    let entry = BucketEntry {
        key: records::bucket_key(&record).unwrap(),
        revision: 1,
        bytes: Some(records::encode_container(&record, &signer, &signature, None).unwrap()),
    };
    let view = |current, removed| {
        let row = member(SELF, Some(current), &[old_key], removed);
        Some(Arc::new(reply(Some(HUB_SPKI), false, vec![row])))
    };
    let delivered = |history: &mut ComputerHistory, own, view| {
        let book = history.build(SELF, vec![], own, view);
        let entry = std::slice::from_ref(&entry);
        let sweep = carrier
            .scan_with_book(&lease, &guards, entry, &[], &book)
            .unwrap();
        sweep.deliveries.len()
    };
    let mut history = ComputerHistory::default();
    assert_eq!(
        delivered(&mut history, Some(new_key), view(new_key, false)),
        1
    );
    // The vault restarting doesn't make the row's history doubtful.
    assert_eq!(delivered(&mut history, None, view(new_key, false)), 1);
    // A row that names another key, or a removed row, vouches for nothing.
    for view in [view([9; 32], false), view(new_key, true), None] {
        let mut history = ComputerHistory::default();
        assert_eq!(delivered(&mut history, Some(new_key), view), 0);
    }
}

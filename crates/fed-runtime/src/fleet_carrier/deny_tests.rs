//! A person's "Don't allow" and its lift, on their way between computers.

use std::sync::atomic::Ordering::SeqCst;

use cortexkit_fleet_records::{Computers, Deny, DenyLift, LiftedDeny};
use tokio::time::Instant;

use super::{
    departed_tests::{assert_delivered_and_caught_up, signed_by_computer},
    lanes_tests::{id, until, Guarded, Lanes, OTHER_GUARD},
    status_vectors_tests::{grant, pair_computer, revoke, PAIRED_PEER, PAYLOAD},
    *,
};
use crate::store::{FleetDenyWrite, QueuedDeny};

/// Long before every test runs, as for a computer that was off for a while.
const TIME: u64 = 1_700_000_000_000;

pub(super) fn deny(id: u8, scope: Computers, issuer: &str) -> Record {
    Record::Deny(Deny {
        id: format!("{id:032x}"),
        fleet_id: FLEET.into(),
        issuer: issuer.into(),
        computers: scope,
        payload_digest: fingerprint(PAYLOAD),
        issued_at_ms: TIME,
    })
}

pub(super) fn lift(id: u8, denies: &[&Record]) -> Record {
    Record::DenyLift(DenyLift {
        id: format!("{id:032x}"),
        fleet_id: FLEET.into(),
        issuer: Meta::from_record(denies[0]).unwrap().issuer.into(),
        computers: Computers::Fleet,
        lifts: denies
            .iter()
            .map(|deny| LiftedDeny {
                deny_id: Meta::from_record(deny).unwrap().id.into(),
                deny_digest: deny.canonical_digest().unwrap(),
            })
            .collect(),
        issued_at_ms: TIME + 1,
    })
}

fn waiting(record: &Record, seq: u64, reason: &str) -> ReportRequest {
    ReportRequest {
        reason: Some(reason.into()),
        ..report(record, seq, State::Waiting)
    }
}

/// Time passes in which a wrong call to a guard would be made. It ends before
/// an unanswered record is sent again.
async fn settle() {
    tokio::time::sleep(Duration::from_secs(30)).await;
}

impl Lanes {
    async fn answer(&self, record: &Record, request: ReportRequest) {
        let carrier = &self.fixture.carrier;
        let guard = self.fixture.guards.borrow()[Meta::from_record(record).unwrap().issuer].clone();
        carrier
            .report(&carrier.active().unwrap(), &guard, request)
            .await
            .unwrap();
    }

    fn restart_guard(&self) {
        self.fixture.guards.send_modify(|guards| {
            guards.get_mut(ISSUER).unwrap().pin.spawn += 1;
        });
        self.guarded.calls.lock().unwrap().clear();
    }
}

fn target(carrier: &FleetCarrier, record: &Record) -> Value {
    let lookup = Lookup {
        id: id(record),
        digest: record.canonical_digest().unwrap(),
    };
    let row = carrier
        .status_row(
            &carrier.active().unwrap(),
            &lookup,
            &carrier.book().unwrap(),
            &Results::default(),
            &carrier.guards.borrow(),
        )
        .unwrap();
    row["targets"][0].clone()
}

#[test]
fn fleet_carrier_prefilter_matches_the_published_deny_and_lift_vectors() {
    let vectors: Value = serde_json::from_str(records::vectors::DENY_VECTORS_JSON).unwrap();
    assert!(check_wire_vectors(&vectors) >= 85);
}

/// The hub holds an old deny, its lift, a revoke and a newer grant when this
/// computer comes back.
#[tokio::test(start_paused = true)]
async fn fleet_carrier_catch_up_hands_over_denies_and_lifts_before_grants_and_waits_for_each() {
    let lanes = Lanes::new(Guarded::default());
    let grant = grant(1, &[SELF], ISSUER);
    let lifted = deny(2, Computers::Fleet, ISSUER);
    let kept = deny(3, Computers::Listed(vec![SELF.into()]), ISSUER);
    let lift = lift(4, &[&lifted]);
    let revoke = revoke(5, Computers::Fleet, "00000000000000000000000000000009");
    for record in [&grant, &lift, &lifted, &kept, &revoke] {
        lanes.stage(record);
    }
    let (stop, run) = lanes.run();
    until("every record arrives", || {
        lanes.guarded.delivered(ISSUER).len() == 5
    })
    .await;
    assert_eq!(
        lanes.guarded.delivered(ISSUER),
        [&revoke, &lifted, &kept, &lift, &grant].map(id)
    );
    for record in [&revoke, &lifted, &kept, &lift] {
        settle().await;
        assert!(!lanes.guarded.caught_up(ISSUER), "{record:?} is unanswered");
        lanes.report(record, 1).await;
    }
    until("the guard is caught up", || lanes.guarded.caught_up(ISSUER)).await;
    stop.cancel();
    run.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fleet_carrier_deny_after_the_grant_it_forbids_is_delivered_and_goes_first_later() {
    let lanes = Lanes::new(Guarded::default());
    let grant = grant(1, &[SELF], ISSUER);
    let deny = deny(2, Computers::Fleet, ISSUER);
    lanes.stage(&grant);
    let (stop, run) = lanes.run();
    until("the grant arrives", || lanes.guarded.caught_up(ISSUER)).await;
    lanes.report(&grant, 1).await;
    lanes.stage(&deny);
    until("the deny arrives", || {
        lanes.guarded.delivered(ISSUER) == [id(&grant), id(&deny)]
    })
    .await;
    lanes.report(&deny, 1).await;

    lanes.restart_guard();
    until("the new guard process gets both", || {
        lanes.guarded.delivered(ISSUER).len() == 2
    })
    .await;
    assert_eq!(
        lanes.guarded.delivered(ISSUER),
        [id(&deny), id(&grant)],
        "after a restart the deny comes first"
    );
    settle().await;
    assert!(
        !lanes.guarded.caught_up(ISSUER),
        "the earlier process answered, not this one"
    );
    lanes.report(&deny, 1).await;
    until("the guard is caught up", || lanes.guarded.caught_up(ISSUER)).await;
    stop.cancel();
    run.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fleet_carrier_lift_without_its_deny_holds_nobody_up_and_follows_the_deny_at_once() {
    let lanes = Lanes::new(Guarded::default());
    let deny = deny(1, Computers::Fleet, ISSUER);
    let lift = lift(2, &[&deny]);
    lanes.stage(&lift);
    let (stop, run) = lanes.run();
    until("the lift arrives alone", || {
        lanes.guarded.delivered(ISSUER) == [id(&lift)]
    })
    .await;
    settle().await;
    assert!(
        !lanes.guarded.caught_up(ISSUER),
        "the guard hasn't answered"
    );
    lanes
        .answer(&lift, waiting(&lift, 1, "guard_unavailable"))
        .await;
    settle().await;
    assert!(
        !lanes.guarded.caught_up(ISSUER),
        "the guard hasn't looked for the deny yet"
    );
    lanes.answer(&lift, waiting(&lift, 2, "deny_unknown")).await;
    until("the guard is caught up", || lanes.guarded.caught_up(ISSUER)).await;
    let carrier = &lanes.fixture.carrier;
    assert_eq!(target(carrier, &lift)["state"], "queued");

    let started = Instant::now();
    lanes.stage(&deny);
    until("the lift follows its deny", || {
        lanes.guarded.delivered(ISSUER) == [id(&lift), id(&deny), id(&lift)]
    })
    .await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the lift doesn't wait for its next turn"
    );
    settle().await;
    assert_eq!(
        lanes.guarded.delivered(ISSUER).len(),
        3,
        "one repeat is enough"
    );
    lanes.report(&deny, 1).await;
    lanes.report(&lift, 3).await;
    stop.cancel();
    run.await.unwrap();
}

#[test]
fn fleet_carrier_held_deny_holds_up_its_guard_and_a_held_lift_does_not() {
    let lanes = Lanes::new(Guarded::default());
    let carrier = &lanes.fixture.carrier;
    let lease = carrier.active().unwrap();
    let guards = lanes.fixture.guards.borrow().clone();
    let deny = deny(1, Computers::Fleet, ISSUER);
    let lift = lift(2, &[&deny]);
    let entry = |record: &Record| {
        lanes.stage(record);
        let slot = (
            FLEET.to_owned(),
            Bucket::Records,
            records::bucket_key(record).unwrap(),
        );
        lanes.fixture.bucket.entries.lock().unwrap()[&slot].clone()
    };
    let (deny_entry, lift_entry) = (entry(&deny), entry(&lift));
    let known = carrier.book().unwrap();
    let scan = |entry: &BucketEntry, book: &FleetKeyBook| {
        carrier
            .scan_with_book(&lease, &guards, std::slice::from_ref(entry), &[], book)
            .unwrap()
    };

    let nobody = FleetKeyBook::default();
    let held = scan(&deny_entry, &nobody);
    assert!(held.deliveries.is_empty());
    assert!(held.blocked.contains(ISSUER));
    let held = scan(&lift_entry, &nobody);
    assert!(held.deliveries.is_empty());
    assert!(held.blocked.is_empty());

    // The phone was removed. What it signed before still counts, and only its
    // denies count when they are later than that.
    let removed_at = |ms| {
        let mut book = known.clone();
        for key in book.devices.values_mut() {
            key.registered_at_ms = 0;
            key.removed_after = Some(ms);
        }
        book
    };
    let before = removed_at(TIME + 2);
    assert_eq!(scan(&deny_entry, &before).deliveries.len(), 1);
    assert_eq!(scan(&lift_entry, &before).deliveries.len(), 1);
    let after = removed_at(TIME);
    assert_eq!(scan(&deny_entry, &after).deliveries.len(), 1);
    let held = scan(&lift_entry, &after);
    assert!(held.deliveries.is_empty());
    assert!(held.blocked.is_empty());
    assert_eq!(
        target(carrier, &lift),
        json!({"machine_id":SELF,"state":"waiting","reason":"signer_unknown"})
    );
}

#[test]
fn fleet_carrier_deny_holds_up_only_the_module_it_is_for() {
    let lanes = Lanes::new(Guarded::default());
    let carrier = &lanes.fixture.carrier;
    let mut guards = lanes.fixture.guards.borrow().clone();
    // An older version of this guard, which doesn't declare the new kinds.
    guards.get_mut(OTHER_GUARD).unwrap().kinds = vec![Kind::Grant, Kind::Revoke];
    for (n, issuer) in [ISSUER, OTHER_GUARD, "not-installed"].iter().enumerate() {
        lanes.stage(&deny(1 + n as u8, Computers::Fleet, issuer));
    }
    let entries: Vec<_> = {
        let entries = lanes.fixture.bucket.entries.lock().unwrap();
        entries.values().cloned().collect()
    };
    let sweep = carrier
        .scan(&carrier.active().unwrap(), &guards, &entries, &[])
        .unwrap();
    let offered: Vec<_> = sweep
        .deliveries
        .iter()
        .map(|delivery| delivery.guard.module.as_str())
        .collect();
    assert_eq!(offered, [ISSUER]);
    assert_eq!(
        sweep.blocked.iter().map(String::as_str).collect::<Vec<_>>(),
        ["not-installed", OTHER_GUARD, ISSUER]
    );
}

#[tokio::test]
async fn fleet_carrier_departed_computers_deny_still_counts_and_its_lift_never_does() {
    let mut fixture = Fixture::new();
    let store = &fixture.carrier.store;
    let key = SigningKey::from_bytes(&[33; 32]);
    let public = key.verifying_key().to_bytes();
    let path = fixture._dir.join("store.db");
    let peer = pair_computer(store, &path, OTHER, PAIRED_PEER, Some(public));
    store.roster_delete(peer).unwrap();

    let deny = deny(1, Computers::Fleet, ISSUER);
    let lift = signed_by_computer(&lift(2, &[&deny]), &key);
    let sweep = fixture
        .carrier
        .scan(
            &fixture.carrier.active().unwrap(),
            &fixture.guards.borrow(),
            &[lift],
            &[],
        )
        .unwrap();
    assert!(sweep.deliveries.is_empty());
    assert!(sweep.blocked.is_empty());
    assert_eq!(fixture.carrier.dropped_containers(), 1);

    let entry = signed_by_computer(&deny, &key);
    assert_delivered_and_caught_up(&mut fixture, &deny, &entry).await;
}

#[tokio::test(start_paused = true)]
async fn fleet_carrier_hub_without_data_gets_denies_and_lifts_back_from_a_guard() {
    let mut lanes = Lanes::new(Guarded::default());
    let deny = deny(1, Computers::Fleet, ISSUER);
    let lift = lift(2, &[&deny]);
    lanes.stage(&deny);
    lanes.stage(&lift);
    let lost = std::mem::take(&mut *lanes.fixture.bucket.entries.lock().unwrap());
    let guarded = Arc::new(Guarded {
        held: lost
            .values()
            .map(|entry| entry.bytes.clone().unwrap())
            .collect(),
        ..Guarded::default()
    });
    let carrier = Arc::get_mut(&mut lanes.fixture.carrier).unwrap();
    carrier.caller = guarded.clone();
    carrier.signer = Some(Arc::new(MemorySigner(SigningKey::from_bytes(&[40; 32]))));
    lanes.guarded = guarded;
    let (stop, run) = lanes.run();
    until("both records are on the hub again", || {
        let entries = lanes.fixture.bucket.entries.lock().unwrap();
        lost.iter().all(|(slot, entry)| {
            entries
                .get(slot)
                .is_some_and(|back| back.bytes == entry.bytes)
        })
    })
    .await;
    stop.cancel();
    run.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fleet_carrier_failed_store_read_never_tells_a_guard_that_it_is_caught_up() {
    let lanes = Lanes::new(Guarded::default());
    let deny = deny(1, Computers::Fleet, ISSUER);
    lanes.stage(&deny);
    let database = rusqlite::Connection::open(lanes.fixture._dir.join("store.db")).unwrap();
    database
        .execute_batch("ALTER TABLE fleet_answers RENAME TO fleet_answers_away")
        .unwrap();
    let (stop, run) = lanes.run();
    settle().await;
    assert!(
        lanes.fixture.carrier.sweeps.load(SeqCst) > 1,
        "the carrier keeps trying"
    );
    for module in [ISSUER, OTHER_GUARD] {
        assert!(!lanes.guarded.caught_up(module), "{module}");
    }
    database
        .execute_batch("ALTER TABLE fleet_answers_away RENAME TO fleet_answers")
        .unwrap();
    until("the deny arrives", || {
        lanes.guarded.delivered(ISSUER) == [id(&deny)]
    })
    .await;
    assert!(!lanes.guarded.caught_up(ISSUER));
    lanes.report(&deny, 1).await;
    until("the guard is caught up", || lanes.guarded.caught_up(ISSUER)).await;
    stop.cancel();
    run.await.unwrap();
}

pub(super) fn queue(carrier: &FleetCarrier, record: &Record, lost_by_hub: bool) -> QueuedDeny {
    carrier
        .store
        .fleet_queue_deny(FleetDenyWrite {
            fleet: FLEET,
            id: &id(record),
            digest: &record.canonical_digest().unwrap(),
            issuer: ISSUER,
            record: &record.canonical_bytes().unwrap(),
            payload: PAYLOAD,
            lost_by_hub,
        })
        .unwrap()
}

/// Signs, or refuses with a code, and counts the requests.
pub(super) struct ScriptedVault {
    inner: MemorySigner,
    refusal: Mutex<Option<&'static str>>,
    asked: std::sync::atomic::AtomicUsize,
}

impl ScriptedVault {
    pub(super) fn new(refusal: Option<&'static str>) -> Arc<Self> {
        Arc::new(Self {
            inner: MemorySigner(SigningKey::from_bytes(&[40; 32])),
            refusal: Mutex::new(refusal),
            asked: 0.into(),
        })
    }
}

#[async_trait::async_trait]
impl FleetSigner for ScriptedVault {
    async fn sign(&self, record: &[u8]) -> Result<FleetSignature, SignError> {
        self.asked.fetch_add(1, SeqCst);
        let refusal = *self.refusal.lock().unwrap();
        match refusal {
            Some(code) => Err(SignError::Refused(code.into())),
            None => self.inner.sign(record).await,
        }
    }
}

/// Stop the carrier and open its store again. The hub starts empty.
pub(super) fn restarted(fixture: Fixture) -> Fixture {
    let dir = fixture._dir;
    drop((
        fixture.carrier,
        fixture.bucket,
        fixture.guards,
        fixture.calls,
    ));
    Fixture::in_dir(dir, FLEET, SELF, ISSUER)
}

fn published(fixture: &Fixture, record: &Record) -> Option<Vec<u8>> {
    let slot = (
        FLEET.to_owned(),
        Bucket::Records,
        records::bucket_key(record).unwrap(),
    );
    let entries = fixture.bucket.entries.lock().unwrap();
    entries.get(&slot)?.bytes.clone()
}

fn waits_to_be_published(carrier: &FleetCarrier) -> usize {
    carrier.store.fleet_publications(FLEET).unwrap().len()
}

#[tokio::test(start_paused = true)]
async fn fleet_carrier_queued_deny_survives_a_restart_before_and_after_it_reaches_the_hub() {
    let deny = deny(1, Computers::Fleet, ISSUER);
    let mut fixture = Fixture::new();
    let mut on_hub = None;
    for reached_hub in [false, true] {
        assert_eq!(
            queue(&fixture.carrier, &deny, reached_hub),
            QueuedDeny::Added
        );
        fixture = restarted(fixture);
        if let Some(bytes) = &on_hub {
            // The write went through, but the restart came before it was noted.
            fixture
                .bucket
                .create_or_same(
                    FLEET,
                    Bucket::Records,
                    "deny.00000000000000000000000000000001",
                    Vec::clone(bytes),
                )
                .await
                .unwrap();
        }
        let vault = ScriptedVault::new(None);
        install_self_key(&fixture.carrier, &vault.inner.0);
        Arc::get_mut(&mut fixture.carrier).unwrap().signer = Some(vault);
        let stop = CancellationToken::new();
        let run = tokio::spawn(fixture.carrier.clone().run(stop.clone()));
        until("the deny is published", || {
            waits_to_be_published(&fixture.carrier) == 0
        })
        .await;
        stop.cancel();
        run.await.unwrap();
        let bytes = published(&fixture, &deny).unwrap();
        assert!(on_hub.as_ref().is_none_or(|before| *before == bytes));
        let book = fixture.carrier.book().unwrap();
        let (decision, payload) = prefilter(
            &bytes,
            Context {
                expected_kinds: PERMISSIONS,
                fleet_id: FLEET,
                machine_id: SELF,
                now_ms: fed_core::time::now_ms(),
                keys: &book.records(),
                first_apply: false,
            },
        );
        assert_eq!(decision, Decision::Deliver(deny.clone()));
        assert_eq!(payload.unwrap(), PAYLOAD);
        on_hub = Some(bytes);
    }
}

#[tokio::test]
async fn fleet_carrier_repeated_deny_changes_nothing_and_its_id_stays_taken() {
    let fixture = Fixture::new();
    let carrier = &fixture.carrier;
    let store = &carrier.store;
    let first = deny(1, Computers::Fleet, ISSUER);
    let mut other = first.clone();
    if let Record::Deny(deny) = &mut other {
        deny.issued_at_ms += 1;
    }
    assert_eq!(queue(carrier, &first, false), QueuedDeny::Added);
    assert_eq!(queue(carrier, &first, true), QueuedDeny::Known);
    assert_eq!(queue(carrier, &other, false), QueuedDeny::IdTaken);
    let pending = store.fleet_publications(FLEET).unwrap().remove(0);
    let signer = MemorySigner(SigningKey::from_bytes(&[40; 32]));
    install_self_key(carrier, &signer.0);
    carrier
        .publish_one(
            &carrier.active().unwrap(),
            fixture.bucket.as_ref(),
            &signer,
            &pending,
        )
        .await
        .unwrap();
    assert_eq!(queue(carrier, &first, false), QueuedDeny::Known);
    assert_eq!(queue(carrier, &other, false), QueuedDeny::IdTaken);
    assert_eq!(waits_to_be_published(carrier), 0);
    assert_eq!(
        queue(carrier, &first, true),
        QueuedDeny::Added,
        "a hub that lost it gets it again"
    );

    // Results are filed under the id alone, so another kind's id is taken too.
    let revoke = revoke(2, Computers::Fleet, "00000000000000000000000000000009");
    store
        .fleet_queue_revoke(
            FLEET,
            &id(&revoke),
            &revoke.canonical_digest().unwrap(),
            ISSUER,
            &revoke.canonical_bytes().unwrap(),
        )
        .unwrap();
    assert_eq!(
        queue(carrier, &deny(2, Computers::Fleet, ISSUER), false),
        QueuedDeny::IdTaken
    );

    // A container that nobody has verified doesn't take an id.
    let planted = deny(3, Computers::Fleet, ISSUER);
    let lanes = Lanes::new(Guarded::default());
    lanes.stage(&planted);
    let bytes = published(&lanes.fixture, &planted).unwrap();
    let entry = BucketEntry {
        key: records::bucket_key(&planted).unwrap(),
        revision: 1,
        bytes: Some(bytes),
    };
    let lease = carrier.active().unwrap();
    let guards = fixture.guards.borrow().clone();
    carrier.scan(&lease, &guards, &[entry], &[]).unwrap();
    let mut own = planted.clone();
    if let Record::Deny(deny) = &mut own {
        deny.issued_at_ms += 1;
    }
    assert_eq!(queue(carrier, &own, false), QueuedDeny::Added);
}

#[tokio::test(start_paused = true)]
async fn fleet_carrier_deny_refused_for_good_is_not_tried_again_and_says_so() {
    let deny = deny(1, Computers::Fleet, ISSUER);
    let mut fixture = Fixture::new();
    let vault = ScriptedVault::new(Some("deny_not_requested"));
    Arc::get_mut(&mut fixture.carrier).unwrap().signer = Some(vault.clone());
    queue(&fixture.carrier, &deny, false);
    assert_eq!(target(&fixture.carrier, &deny)["state"], "queued");
    let refused = json!({"machine_id":SELF,"state":"refused","reason":"deny_not_requested"});
    for again in [false, true] {
        if again {
            fixture = restarted(fixture);
            Arc::get_mut(&mut fixture.carrier).unwrap().signer = Some(vault.clone());
        }
        let stop = CancellationToken::new();
        let run = tokio::spawn(fixture.carrier.clone().run(stop.clone()));
        until("the status says so", || {
            target(&fixture.carrier, &deny) == refused
        })
        .await;
        tokio::time::sleep(Duration::from_secs(7300)).await;
        assert_eq!(vault.asked.load(SeqCst), 1, "after a restart: {again}");
        stop.cancel();
        run.await.unwrap();
    }
    assert_eq!(
        queue(&fixture.carrier, &deny, false),
        QueuedDeny::NeverSigned("deny_not_requested".into())
    );

    // A guard's own answer doesn't hide that no other computer gets the deny.
    let guard = fixture.guards.borrow()[ISSUER].clone();
    let lease = fixture.carrier.active().unwrap();
    fixture
        .carrier
        .report(&lease, &guard, report(&deny, 1, State::Applied))
        .await
        .unwrap();
    assert_eq!(target(&fixture.carrier, &deny), refused);
}

/// A vault that doesn't know denies yet calls them invalid, and one that is
/// restarting has no answer. Neither says anything about the deny itself.
#[tokio::test(start_paused = true)]
async fn fleet_carrier_deny_waits_for_a_vault_that_cannot_sign_it_yet() {
    for code in ["record_invalid", "record_kind_not_signable", "new_code"] {
        let deny = deny(1, Computers::Fleet, ISSUER);
        let mut fixture = Fixture::new();
        let vault = ScriptedVault::new(Some(code));
        install_self_key(&fixture.carrier, &vault.inner.0);
        Arc::get_mut(&mut fixture.carrier).unwrap().signer = Some(vault.clone());
        queue(&fixture.carrier, &deny, false);
        let stop = CancellationToken::new();
        let run = tokio::spawn(fixture.carrier.clone().run(stop.clone()));
        until("the vault is asked", || vault.asked.load(SeqCst) == 1).await;
        tokio::time::sleep(Duration::from_secs(1800)).await;
        assert_eq!(
            vault.asked.load(SeqCst),
            1,
            "{code}: once an hour is enough"
        );
        assert_eq!(target(&fixture.carrier, &deny)["state"], "queued", "{code}");
        *vault.refusal.lock().unwrap() = None;
        tokio::time::sleep(Duration::from_secs(1900)).await;
        assert!(published(&fixture, &deny).is_some(), "{code}");
        stop.cancel();
        run.await.unwrap();
    }
}

#[tokio::test]
async fn fleet_carrier_only_a_lift_can_wait_for_a_deny() {
    let fixture = Fixture::new();
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    let guard = fixture.guards.borrow()[ISSUER].clone();
    let record = deny(
        1,
        Computers::Listed(vec![SELF.into(), OTHER.into()]),
        ISSUER,
    );
    queue(carrier, &record, false);
    let refusal = carrier
        .report(&lease, &guard, waiting(&record, 1, "deny_unknown"))
        .await
        .unwrap_err();
    assert_eq!(refusal.message, "record_invalid");

    // Another computer's signed result says the same about the two kinds.
    let key = SigningKey::from_bytes(&[33; 32]);
    let mut keys = FleetKeyBook::default();
    keys.computers.insert(
        OTHER.into(),
        BTreeSet::from([key.verifying_key().to_bytes()]),
    );
    for (record, expected) in [
        (
            record.clone(),
            json!({"machine_id":OTHER,"state":"unconfirmed"}),
        ),
        (
            lift(2, &[&record]),
            json!({"machine_id":OTHER,"state":"waiting","reason":"deny_unknown","result_at_ms":10,"revision":1}),
        ),
    ] {
        let answer = ResultRecord {
            fleet_id: FLEET.into(),
            record_id: id(&record),
            record_digest: record.canonical_digest().unwrap(),
            machine_id: OTHER.into(),
            guard: ISSUER.into(),
            state: State::Waiting,
            reason: Some("deny_unknown".into()),
            superseded_by: None,
            revision: 1,
            at_ms: 10,
        };
        let entry = BucketEntry {
            key: records::result_key(&id(&record), OTHER).unwrap(),
            revision: 1,
            bytes: Some(
                answer
                    .sign_with(|input| {
                        Ok::<_, std::convert::Infallible>(key.sign(input).to_bytes())
                    })
                    .unwrap(),
            ),
        };
        let mut results = Results::default();
        results.fleet = FLEET.into();
        results.observe(&lease, &keys, entry);
        if record.kind() == Kind::DenyLift {
            carrier
                .store
                .fleet_seen(
                    FLEET,
                    &[crate::store::SeenFleetContainer {
                        hash: "lift",
                        key: "lift.2",
                        outcome: "deliver",
                        signer_fingerprint: None,
                        record: Some((
                            &id(&record),
                            &record.canonical_digest().unwrap(),
                            ISSUER,
                            &record.canonical_bytes().unwrap(),
                        )),
                    }],
                )
                .unwrap();
        }
        let lookup = Lookup {
            id: id(&record),
            digest: record.canonical_digest().unwrap(),
        };
        let row = carrier
            .status_row(&lease, &lookup, &keys, &results, &fixture.guards.borrow())
            .unwrap();
        let targets = row["targets"].as_array().unwrap();
        let other = targets.iter().find(|row| row["machine_id"] == OTHER);
        assert_eq!(other, Some(&expected));
    }
}

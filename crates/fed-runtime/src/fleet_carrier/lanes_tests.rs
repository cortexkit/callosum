use std::sync::atomic::Ordering::SeqCst;

use tokio::time::Instant;

use super::{
    inventory::Inventory,
    status_vectors_tests::{grant, revoke, stage_record},
    *,
};
use records::Computers;

pub(super) const OTHER_GUARD: &str = "other-guard";

/// Guards that log every call. A hung one never answers, so each call to it
/// lasts until the call times out. One in `refuses_caught_up` takes records but
/// refuses to hear that it has them all. One in `refuses_records` takes none.
#[derive(Default)]
pub(super) struct Guarded {
    pub(super) hung: BTreeSet<&'static str>,
    pub(super) refuses_caught_up: BTreeSet<&'static str>,
    pub(super) refuses_records: BTreeSet<&'static str>,
    pub(super) held: Vec<Vec<u8>>,
    pub(super) calls: Mutex<Vec<(String, String, String)>>,
    pub(super) caught_up_params: Mutex<Vec<(String, Value)>>,
}

impl Guarded {
    fn calls(&self, module: &str, method: &str) -> Vec<String> {
        let calls = self.calls.lock().unwrap();
        calls
            .iter()
            .filter(|(to, called, _)| to == module && called == method)
            .map(|(_, _, id)| id.clone())
            .collect()
    }

    pub(super) fn delivered(&self, module: &str) -> Vec<String> {
        self.calls(module, "fleet.record_deliver")
    }

    pub(super) fn caught_up(&self, module: &str) -> bool {
        !self.calls(module, "fleet.records_caught_up").is_empty()
    }
}

#[async_trait::async_trait]
impl GuardCaller for Guarded {
    async fn call(&self, guard: &Guard, method: &str, params: Value) -> Result<Value, GuardError> {
        if method == "fleet.records_caught_up" {
            self.caught_up_params
                .lock()
                .unwrap()
                .push((guard.module.clone(), params.clone()));
        }
        let id = params["container_b64url"]
            .as_str()
            .map_or_else(String::new, |container| {
                let bytes = URL_SAFE_NO_PAD.decode(container).unwrap();
                let record = protocol::decode_record(&bytes).unwrap();
                Meta::from_record(&record).unwrap().id.to_owned()
            });
        self.calls
            .lock()
            .unwrap()
            .push((guard.module.clone(), method.into(), id));
        if self.hung.contains(guard.module.as_str()) {
            tokio::time::sleep(CALL_TIMEOUT).await;
            return Err(GuardError::Unanswered("no answer".into()));
        }
        let refuses = match method {
            "fleet.records_caught_up" => Some(&self.refuses_caught_up),
            "fleet.record_deliver" => Some(&self.refuses_records),
            _ => None,
        };
        if refuses.is_some_and(|guards| guards.contains(guard.module.as_str())) {
            return Err(GuardError::Refused("not_found".into()));
        }
        Ok(if method == "fleet.records_held" {
            let held: Vec<_> = self
                .held
                .iter()
                .map(|b| URL_SAFE_NO_PAD.encode(b))
                .collect();
            json!({"containers_b64url": held})
        } else {
            json!({})
        })
    }
}

pub(super) struct Lanes {
    pub(super) fixture: Fixture,
    device: p256::ecdsa::SigningKey,
    pub(super) guarded: Arc<Guarded>,
}

impl Lanes {
    /// Two registered guards, [`ISSUER`] and [`OTHER_GUARD`], and one device
    /// whose key is known.
    pub(super) fn new(guarded: Guarded) -> Self {
        let mut fixture = Fixture::new();
        let device = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
        let point = device.verifying_key().to_encoded_point(false);
        let key = crate::approval_public_key::ApprovalKey::parse(point.as_bytes()).unwrap();
        let carrier = Arc::get_mut(&mut fixture.carrier).unwrap();
        carrier
            .store
            .local_approval_key_register(None, key, || 37, || true)
            .unwrap()
            .unwrap();
        let guarded = Arc::new(guarded);
        carrier.caller = guarded.clone();
        fixture.guards.send_modify(|guards| {
            let mut other = guards[ISSUER].clone();
            other.module = OTHER_GUARD.into();
            guards.insert(OTHER_GUARD.into(), other);
        });
        Self {
            fixture,
            device,
            guarded,
        }
    }

    pub(super) fn stage(&self, record: &Record) {
        stage_record(&self.fixture, record, &self.device);
    }

    pub(super) fn run(&self) -> (CancellationToken, tokio::task::JoinHandle<()>) {
        let stop = CancellationToken::new();
        let run = tokio::spawn(self.fixture.carrier.clone().run(stop.clone()));
        (stop, run)
    }

    pub(super) async fn report(&self, record: &Record, seq: u64) {
        let carrier = &self.fixture.carrier;
        let guard = self.fixture.guards.borrow()[Meta::from_record(record).unwrap().issuer].clone();
        carrier
            .report(
                &carrier.active().unwrap(),
                &guard,
                report(record, seq, State::Applied),
            )
            .await
            .unwrap();
    }
}

pub(super) async fn until(what: &str, ready: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(120), async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

pub(super) fn id(record: &Record) -> String {
    Meta::from_record(record).unwrap().id.into()
}

#[tokio::test(start_paused = true)]
async fn fleet_carrier_hung_guard_delays_neither_other_guards_nor_hub_updates() {
    let lanes = Lanes::new(Guarded {
        hung: BTreeSet::from([OTHER_GUARD]),
        ..Guarded::default()
    });
    for n in 0..40 {
        lanes.stage(&grant(100 + n, &[SELF], OTHER_GUARD));
    }
    let grants: Vec<_> = (0..3).map(|n| grant(1 + n, &[SELF], ISSUER)).collect();
    for record in &grants {
        lanes.stage(record);
    }
    let first = revoke(50, Computers::Fleet, &id(&grants[0]));
    lanes.stage(&first);
    let started = Instant::now();
    let (stop, run) = lanes.run();
    let guarded = lanes.guarded.clone();
    until("the healthy guard gets its records", || {
        guarded.delivered(ISSUER).len() == 4
    })
    .await;
    assert_eq!(
        guarded.delivered(ISSUER)[0],
        id(&first),
        "a revoke goes before grants"
    );
    // The other guard's first call is still hanging. A revoke that reaches the
    // hub now is read and handed over at once.
    let late = revoke(51, Computers::Fleet, &id(&grants[1]));
    lanes.stage(&late);
    until("a revoke published during the hang arrives", || {
        guarded.delivered(ISSUER).contains(&id(&late))
    })
    .await;
    assert!(
        started.elapsed() < CALL_TIMEOUT,
        "waited {:?} behind a guard that doesn't answer",
        started.elapsed()
    );
    assert_eq!(guarded.delivered(OTHER_GUARD).len(), 1);

    // Its pass stopped at that call. Retries come with growing pauses, not
    // once for each of its 40 records.
    tokio::time::sleep(Duration::from_secs(120)).await;
    let attempts = guarded.delivered(OTHER_GUARD).len();
    assert!((3..=5).contains(&attempts), "{attempts} attempts");
    assert!(!guarded.caught_up(OTHER_GUARD));
    stop.cancel();
    run.await.unwrap();
}

/// A permission that a person just gave must not wait for the pause that an
/// earlier refusal of something else started.
#[tokio::test(start_paused = true)]
async fn fleet_carrier_refused_caught_up_does_not_hold_back_a_new_record() {
    let lanes = Lanes::new(Guarded {
        refuses_caught_up: BTreeSet::from([ISSUER]),
        ..Guarded::default()
    });
    let (stop, run) = lanes.run();
    let guarded = lanes.guarded.clone();
    tokio::time::sleep(Duration::from_secs(1800)).await;
    let refused = guarded.calls(ISSUER, "fleet.records_caught_up").len();
    assert!(
        (5..=12).contains(&refused),
        "{refused} calls with growing pauses"
    );

    let record = grant(1, &[SELF], ISSUER);
    let started = Instant::now();
    lanes.stage(&record);
    until("the new record goes out", || {
        guarded.delivered(ISSUER) == [id(&record)]
    })
    .await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    stop.cancel();
    run.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fleet_carrier_held_revoke_holds_back_only_the_guard_it_names() {
    let lanes = Lanes::new(Guarded::default());
    let unknown = p256::ecdsa::SigningKey::from_slice(&[43; 32]).unwrap();
    stage_record(
        &lanes.fixture,
        &revoke(50, Computers::Fleet, &id(&grant(1, &[SELF], ISSUER))),
        &unknown,
    );
    let (stop, run) = lanes.run();
    let guarded = lanes.guarded.clone();
    until("the other guard is caught up", || {
        guarded.caught_up(OTHER_GUARD)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(
        !guarded.caught_up(ISSUER),
        "a revoke in its name is still waiting for its signer's key"
    );
    stop.cancel();
    run.await.unwrap();
}

/// Results from other computers and unrelated store writes happen all day.
/// Neither gives a guard anything to receive.
#[tokio::test(start_paused = true)]
async fn fleet_carrier_checks_records_only_when_records_keys_or_guards_change() {
    let lanes = Lanes::new(Guarded::default());
    let carrier = lanes.fixture.carrier.clone();
    let records: Vec<_> = (0..5).map(|n| grant(1 + n, &[SELF], ISSUER)).collect();
    for record in &records {
        lanes.stage(record);
    }
    let (stop, run) = lanes.run();
    let guarded = lanes.guarded.clone();
    until("every record is delivered", || {
        guarded.delivered(ISSUER).len() == records.len() && guarded.caught_up(ISSUER)
    })
    .await;
    for record in &records {
        lanes.report(record, 1).await;
    }
    tokio::time::sleep(Duration::from_secs(30)).await;
    let counts = || (carrier.sweeps.load(SeqCst), carrier.checks.load(SeqCst));
    let settled = counts();
    assert_eq!(settled.1, records.len(), "each record is checked once");

    for n in 0..50 {
        lanes
            .fixture
            .bucket
            .write(
                FLEET,
                Bucket::Results,
                &records::result_key(&format!("{n:032x}"), OTHER).unwrap(),
                b"{}".to_vec(),
                None,
            )
            .unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    carrier
        .store
        .fleet_queue_revoke("unrelated", "id", "digest", ISSUER, b"{}")
        .unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(counts(), settled, "nothing a guard needs has changed");

    // A restarted guard gets everything again, from what is already checked.
    lanes
        .fixture
        .guards
        .send_modify(|guards| guards.get_mut(ISSUER).unwrap().pin.spawn += 1);
    until("the restarted guard gets its records", || {
        guarded.delivered(ISSUER).len() == 2 * records.len()
    })
    .await;
    assert_eq!(carrier.checks.load(SeqCst), settled.1);
    stop.cancel();
    run.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fleet_carrier_reads_no_hub_key_for_held_records_the_hub_still_has() {
    let probe = Lanes::new(Guarded::default());
    let records: Vec<_> = (0..100).map(|n| grant(n, &[SELF], ISSUER)).collect();
    for record in &records {
        probe.stage(record);
    }
    let held = probe
        .fixture
        .bucket
        .entries
        .lock()
        .unwrap()
        .values()
        .map(|entry| entry.bytes.clone().unwrap())
        .collect();
    let mut lanes = Lanes::new(Guarded {
        held,
        ..Guarded::default()
    });
    Arc::get_mut(&mut lanes.fixture.carrier).unwrap().signer =
        Some(Arc::new(MemorySigner(SigningKey::from_bytes(&[40; 32]))));
    // The hub has lost one of the hundred.
    for record in &records[1..] {
        lanes.stage(record);
    }
    let (stop, run) = lanes.run();
    let bucket = lanes.fixture.bucket.clone();
    let lost = records::bucket_key(&records[0]).unwrap();
    let stored = |key: &str| {
        let entries = bucket.entries.lock().unwrap();
        entries.contains_key(&(FLEET.to_owned(), Bucket::Records, key.to_owned()))
    };
    until("the lost grant is put back", || stored(&lost)).await;
    let guarded = lanes.guarded.clone();
    let passes = guarded.calls(ISSUER, "fleet.records_held").len();
    tokio::time::sleep(Duration::from_secs(3700)).await;
    assert!(
        guarded.calls(ISSUER, "fleet.records_held").len() > passes,
        "the hourly pass ran"
    );
    let reads = bucket.gets.lock().unwrap().clone();
    assert_eq!(
        reads.iter().filter(|key| key.starts_with("grant.")).count(),
        0,
        "the live watch already lists the hub's keys"
    );
    stop.cancel();
    run.await.unwrap();
}

#[tokio::test]
async fn fleet_carrier_rows_stay_bounded_as_settings_are_replaced_and_junk_arrives() {
    use super::settings_tests::{fixture, setting, Daemon};
    use subc_protocol::fleet_settings::FLEET_DELIVER_OP;

    let (fixture, device) = fixture(Arc::new(Daemon::new(&[FLEET_DELIVER_OP])));
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    let signer = MemorySigner(SigningKey::from_bytes(&[40; 32]));
    install_self_key(carrier, &signer.0);
    let guards = fixture.guards.borrow().clone();
    let mut inventory = Inventory::default();
    inventory.load(&lease, Vec::new());
    let publish_all = || async {
        for pending in carrier.store.fleet_publications(FLEET).unwrap() {
            carrier
                .publish_one(&lease, fixture.bucket.as_ref(), &signer, &pending)
                .await
                .unwrap();
        }
    };
    let mut lookups = Vec::new();
    for n in 1..=100 {
        let (entry, lookup) = setting(&device, n, 1);
        lookups.push(lookup);
        let hash = fingerprint(entry.bytes.as_ref().unwrap());
        inventory.apply(entry);
        // Junk under a new key each time, deleted again before the next.
        for (n, bytes) in [(n - 1, None), (n, Some(format!("junk {n}").into_bytes()))] {
            inventory.apply(BucketEntry {
                key: format!("grant.{n:032x}"),
                revision: 1,
                bytes,
            });
        }
        inventory.apply(BucketEntry {
            key: "setting.junk".into(),
            revision: 1,
            bytes: Some(format!("junk {n}").into_bytes()),
        });
        let book = carrier.book().unwrap();
        let sweep = carrier
            .sweep(&lease, &guards, &mut inventory, book)
            .unwrap();
        carrier
            .deliver_settings(&lease, sweep.settings)
            .await
            .unwrap();
        // As if the daemon had taken it more than a week ago.
        carrier.store.fleet_delivered(FLEET, &hash, "", 1).unwrap();
        // The answer about the 50th is still unpublished when it is replaced.
        if n != 50 {
            publish_all().await;
        }
        let kept = |lookup: &Lookup| {
            carrier
                .store
                .fleet_answer(FLEET, &lookup.id, &lookup.digest)
                .unwrap()
                .is_some()
        };
        assert!(kept(&lookups[n as usize - 1]));
        if n == 51 {
            assert!(kept(&lookups[49]), "an unpublished answer is kept");
        }
        let (seen, answers) = carrier.store.fleet_row_counts().unwrap();
        assert!(
            seen <= 2 && answers <= 2,
            "{seen} container rows and {answers} answers after {n} changes"
        );
        assert_eq!(inventory.len(), 3, "one setting and two junk containers");
    }
    assert_eq!(carrier.dropped_containers(), 200);

    // A grant the hub no longer holds keeps its answer, and with it the
    // revision its next result has to exceed.
    let record = grant(7, &[SELF], ISSUER);
    let canonical = record.canonical_bytes().unwrap();
    stage_record(&fixture, &record, &device);
    let staged = {
        let entries = fixture.bucket.entries.lock().unwrap();
        let grant = entries
            .values()
            .find(|entry| entry.key.starts_with("grant."));
        grant.unwrap().clone()
    };
    let hash = fingerprint(staged.bytes.as_ref().unwrap());
    let book = carrier.book().unwrap();
    inventory.load(&lease, vec![staged]);
    carrier
        .sweep(&lease, &guards, &mut inventory, book.clone())
        .unwrap();
    let guard = guards[ISSUER].clone();
    carrier
        .store
        .fleet_delivered(FLEET, &hash, &guard.token(), 1)
        .unwrap();
    inventory.load(&lease, Vec::new());
    carrier
        .sweep(&lease, &guards, &mut inventory, book.clone())
        .unwrap();
    // The guard can still report on it: its delivery is not forgotten.
    carrier
        .report(&lease, &guard, report(&record, 1, State::Applied))
        .await
        .unwrap();
    publish_all().await;
    inventory.load(&lease, Vec::new());
    carrier
        .sweep(&lease, &guards, &mut inventory, book)
        .unwrap();
    assert_eq!(carrier.store.fleet_row_counts().unwrap(), (0, 1));
    assert!(carrier
        .store
        .fleet_answer(FLEET, &id(&record), &fingerprint(&canonical))
        .unwrap()
        .is_some());
    assert!(carrier.set_fleet(Ok(Some("another-fleet".into()))));
    assert_eq!(carrier.store.fleet_row_counts().unwrap(), (0, 0));
}

/// An app can still be showing a change after a newer one replaced it, so its
/// status must not vanish at once.
#[tokio::test]
async fn fleet_carrier_replaced_setting_has_a_status_for_a_week_after_its_delivery() {
    use super::settings_tests::{fixture, setting, Daemon};
    use subc_protocol::fleet_settings::FLEET_DELIVER_OP;

    const MINUTE_MS: u64 = 60 * 1000;
    const WEEK_MS: u64 = 7 * 24 * 60 * MINUTE_MS;
    // How long ago the daemon took the setting, if it ever did.
    for (delivered, known) in [
        (Some(0), true),
        (Some(WEEK_MS - MINUTE_MS), true),
        (Some(WEEK_MS + MINUTE_MS), false),
        (None, false),
    ] {
        let (fixture, device) = fixture(Arc::new(Daemon::new(&[FLEET_DELIVER_OP])));
        let carrier = &fixture.carrier;
        let lease = carrier.active().unwrap();
        let signer = MemorySigner(SigningKey::from_bytes(&[40; 32]));
        install_self_key(carrier, &signer.0);
        let guards = fixture.guards.borrow().clone();
        let book = carrier.book().unwrap();
        let mut inventory = Inventory::default();
        let (replaced, lookup) = setting(&device, 1, 1);
        let hash = fingerprint(replaced.bytes.as_ref().unwrap());
        inventory.load(&lease, vec![replaced]);
        let sweep = carrier
            .sweep(&lease, &guards, &mut inventory, book.clone())
            .unwrap();
        if let Some(age) = delivered {
            carrier
                .deliver_settings(&lease, sweep.settings)
                .await
                .unwrap();
            for pending in carrier.store.fleet_publications(FLEET).unwrap() {
                carrier
                    .publish_one(&lease, fixture.bucket.as_ref(), &signer, &pending)
                    .await
                    .unwrap();
            }
            // Zero keeps the time the delivery noted by itself.
            if age != 0 {
                let at = fed_core::time::now_ms() - age;
                carrier.store.fleet_delivered(FLEET, &hash, "", at).unwrap();
            }
        }
        inventory.apply(setting(&device, 2, 1).0);
        carrier
            .sweep(&lease, &guards, &mut inventory, book.clone())
            .unwrap();
        let status = carrier
            .status_row(&lease, &lookup, &book, &Results::default(), &guards)
            .unwrap();
        assert_eq!(status["known"], known, "delivered {delivered:?} ms ago");
        if known {
            assert_eq!(status["targets"][0]["state"], "applied");
        }
        let rows = if known { (2, 1) } else { (1, 0) };
        assert_eq!(carrier.store.fleet_row_counts().unwrap(), rows);
    }
}

/// A guard can list the permissions that the person's other computers have. It gets those
/// records too, but nothing that counts here waits for them.
#[tokio::test(start_paused = true)]
async fn a_guard_that_lists_them_gets_the_records_for_other_computers_after_its_own() {
    let lanes = Lanes::new(Guarded::default());
    let change_guard = |change: fn(&mut Guard)| {
        let guards = &lanes.fixture.guards;
        guards.send_modify(|guards| change(guards.get_mut(ISSUER).unwrap()));
    };
    change_guard(|guard| guard.takes_others = true);
    let own = [grant(1, &[SELF], ISSUER), grant(2, &[SELF, OTHER], ISSUER)];
    let others = grant(3, &[OTHER], ISSUER);
    let ended = revoke(50, Computers::Listed(vec![OTHER.into()]), &id(&others));
    for record in own.iter().chain([&others, &ended]) {
        lanes.stage(record);
    }
    // This guard didn't ask for them.
    lanes.stage(&grant(4, &[OTHER], OTHER_GUARD));
    // Nobody here knows who signed this one.
    let unknown = p256::ecdsa::SigningKey::from_slice(&[43; 32]).unwrap();
    stage_record(&lanes.fixture, &grant(5, &[OTHER], ISSUER), &unknown);

    let (stop, run) = lanes.run();
    let guarded = lanes.guarded.clone();
    let count = |record: &Record| {
        let delivered = guarded.delivered(ISSUER);
        delivered.iter().filter(|got| **got == id(record)).count()
    };
    until("the other computer's grant arrives", || count(&others) == 1).await;
    let unknown_signers = &lanes.fixture.carrier.unknown_signers;
    assert_eq!(unknown_signers.load(SeqCst), 1);
    until("the other guard is caught up", || {
        guarded.caught_up(OTHER_GUARD)
    })
    .await;
    let calls: Vec<_> = guarded
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|(module, method, _)| module == ISSUER && method != "fleet.records_held")
        .map(|(_, method, id)| (method.clone(), id.clone()))
        .collect();
    let deliver = |record| ("fleet.record_deliver".to_owned(), id(record));
    let expected = [
        deliver(&own[0]),
        deliver(&own[1]),
        ("fleet.records_caught_up".to_owned(), String::new()),
        deliver(&ended),
        deliver(&others),
    ];
    assert_eq!(calls, expected);
    // Nobody reported on any of them. Those that count here are sent again for that.
    tokio::time::sleep(Duration::from_secs(1800)).await;
    assert!(own.iter().all(|record| count(record) > 1));
    assert_eq!((count(&ended), count(&others)), (1, 1));
    assert_eq!(guarded.delivered(OTHER_GUARD), Vec::<String>::new());

    // It counts nowhere on this computer, whatever the guard says.
    let carrier = &lanes.fixture.carrier;
    let lease = carrier.active().unwrap();
    let guard = lanes.fixture.guards.borrow()[ISSUER].clone();
    let applied = report(&others, 1, State::Applied);
    assert!(carrier.report(&lease, &guard, applied).await.is_err());

    let late = grant(6, &[OTHER], ISSUER);
    lanes.stage(&late);
    until("a new one follows at once", || count(&late) == 1).await;

    carrier.store.fleet_resync_guard(FLEET, ISSUER).unwrap();
    carrier.recut();
    until("a guard that asks again gets them again", || {
        [&ended, &others, &late]
            .iter()
            .all(|record| count(record) == 2)
    })
    .await;
    change_guard(|guard| guard.pin.spawn += 1);
    until("a restarted guard gets them again", || {
        [&ended, &others, &late]
            .iter()
            .all(|record| count(record) == 3)
    })
    .await;

    // Nobody answers such a record, so its row ends with it on the hub.
    let rows = carrier.store.fleet_row_counts().unwrap().0;
    let key = records::bucket_key(&others).unwrap();
    let entry = (FLEET.to_owned(), Bucket::Records, key);
    lanes.fixture.bucket.entries.lock().unwrap().remove(&entry);
    carrier.recut();
    until("its row is gone", || {
        carrier.store.fleet_row_counts().unwrap().0 == rows - 1
    })
    .await;
    stop.cancel();
    run.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn own_app_key_wakes_a_record_waiting_for_its_signer() {
    use fed_core::approval_key::OwnAppOutcome;
    let lanes = Lanes::new(Guarded::default());
    let peer = super::own_app_key_tests::allow(&lanes.fixture);
    let signer = p256::ecdsa::SigningKey::from_slice(&[43; 32]).unwrap();
    let record = grant(1, &[SELF], ISSUER);
    stage_record(&lanes.fixture, &record, &signer);
    let (stop, run) = lanes.run();
    let carrier = &lanes.fixture.carrier;
    let conn = rusqlite::Connection::open(lanes.fixture._dir.join("store.db")).unwrap();
    until("the record is waiting for its signer", || {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM fleet_containers_seen WHERE record_id = ?1 AND outcome = 'signer_unknown')",
            [id(&record)],
            |row| row.get::<_, bool>(0),
        ).unwrap()
    }).await;
    assert!(lanes.guarded.delivered(ISSUER).is_empty());

    let point = signer.verifying_key().to_encoded_point(false);
    let key = crate::approval_public_key::ApprovalKey::parse(point.as_bytes()).unwrap();
    assert_eq!(
        carrier
            .store
            .own_app_key_receive(peer, 1, Ok(Some(&key)), || true)
            .unwrap(),
        Some(OwnAppOutcome::Kept)
    );
    until(
        "the same record is delivered without resubmitting it",
        || !lanes.guarded.delivered(ISSUER).is_empty(),
    )
    .await;
    assert_eq!(lanes.guarded.delivered(ISSUER), vec![id(&record)]);
    stop.cancel();
    run.await.unwrap();
}

//! What a computer that was removed from its account may tell its guards, and when.

use std::collections::{HashMap, HashSet};

use super::{
    catch_up_lines_tests::ANSWER,
    hold_book_tests::seed_catch_up_debt,
    lanes_tests::{until, Guarded, OTHER_GUARD},
    status_vectors_tests::{pair_computer, revoke, stage_record},
    *,
};
use crate::{
    config_consent::{ModuleService, ServiceError},
    store::{ConnectedHub, ReturnDecision, CATCHING_UP_AFTER_RETURN},
};
use cortexkit_fleet_records::Computers;
use fed_core::{
    identity::PublicKey,
    rdv::{DecimalString, RegistryRow, FED_SERVE_CAPABILITY},
};

pub(super) const HOME: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const STRANGERS: &str = "01ARZ3NDEKTSV4RRFFQ69G5FB1";
pub(super) const OWN_KEY: u8 = 9;
pub(super) const OTHER_KEY: u8 = 2;
pub(super) const OWN_HUB: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHERS_HUB: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// How long a test waits for something that must not happen. Its clock is simulated.
const LONG: Duration = Duration::from_secs(30 * 60);

pub(super) fn key(byte: u8) -> PublicKey {
    PublicKey::try_from_bytes([byte; 32]).unwrap()
}

/// The key with which the other computer signs its records.
pub(super) fn others_signer() -> SigningKey {
    SigningKey::from_bytes(&[41; 32])
}

/// This computer with two guards, and the hub that its bus client is connected to.
pub(super) struct Computer {
    pub(super) fixture: Fixture,
    pub(super) guarded: Arc<Guarded>,
    pub(super) device: p256::ecdsa::SigningKey,
    pub(super) own: u8,
    run: Option<(CancellationToken, tokio::task::JoinHandle<()>)>,
}

impl Computer {
    pub(super) fn new() -> Self {
        let new = Self::in_dir(TestDir::new("catch-up"), SELF, Guarded::default());
        new.store().record_public_key(key(OWN_KEY), None).unwrap();
        new.know_the_device();
        pair_computer(
            new.store(),
            &new.path(),
            OTHER,
            OTHER_KEY,
            Some(others_signer().verifying_key().to_bytes()),
        );
        new.sign_in(HOME);
        new.store()
            .qr_select_vault_credential(true, fed_core::time::now_ms())
            .unwrap();
        new
    }

    /// The device whose key signs the records of these tests.
    pub(super) fn know_the_device(&self) {
        let point = self.device.verifying_key().to_encoded_point(false);
        let approval = crate::approval_public_key::ApprovalKey::parse(point.as_bytes()).unwrap();
        self.store()
            .local_approval_key_register(None, approval, || 37, || true)
            .unwrap()
            .unwrap();
    }

    pub(super) fn in_dir(dir: TestDir, machine: &str, guarded: Guarded) -> Self {
        let mut fixture = Fixture::in_dir(dir, FLEET, machine, ISSUER);
        let guarded = Arc::new(guarded);
        let carrier = Arc::get_mut(&mut fixture.carrier).unwrap();
        carrier.caller = guarded.clone();
        carrier.signer = Some(Arc::new(MemorySigner(SigningKey::from_bytes(&[40; 32]))));
        fixture.guards.send_modify(|guards| {
            let mut other = guards[ISSUER].clone();
            other.module = OTHER_GUARD.into();
            guards.insert(OTHER_GUARD.into(), other);
        });
        Self {
            fixture,
            guarded,
            device: p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap(),
            own: OWN_KEY,
            run: None,
        }
    }

    pub(super) fn start(&mut self) {
        let stop = CancellationToken::new();
        let run = tokio::spawn(self.fixture.carrier.clone().run(stop.clone()));
        self.run = Some((stop, run));
    }

    pub(super) async fn stop(&mut self) {
        let (stop, run) = self.run.take().unwrap();
        stop.cancel();
        run.await.unwrap();
    }

    pub(super) async fn restart(self) -> Self {
        self.restart_with_approvals(None).await
    }

    async fn restart_with_approvals(mut self, approvals: Option<Arc<dyn ModuleService>>) -> Self {
        self.stop().await;
        let link = self.fixture.bucket.link.lock().unwrap().clone();
        let disconnected = self
            .fixture
            .bucket
            .disconnected
            .load(std::sync::atomic::Ordering::SeqCst);
        let Fixture {
            carrier,
            bucket,
            guards,
            calls,
            _dir: dir,
            ..
        } = self.fixture;
        let store = Arc::downgrade(&carrier.store);
        drop((carrier, bucket, guards, calls));
        // A read on a blocking thread can still hold the store, and closing it goes on for a
        // moment after its last owner is gone. Both take real time, which the paused clock
        // doesn't measure.
        let started = std::time::Instant::now();
        while store.strong_count() != 0 || FedStore::open(&store_in(&dir)).is_err() {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "the store stays open"
            );
            tokio::task::yield_now().await;
        }
        let mut again = Self::in_dir(dir, SELF, Guarded::default());
        *again.fixture.bucket.link.lock().unwrap() = link;
        again.set_hub_disconnected(disconnected);
        if let Some(approvals) = approvals {
            again.use_approvals(approvals);
        }
        again.start();
        again
    }

    pub(super) fn store(&self) -> &Arc<FedStore> {
        &self.fixture.carrier.store
    }

    pub(super) fn path(&self) -> std::path::PathBuf {
        self.fixture._dir.join("store.db")
    }

    pub(super) fn sign_in(&self, account: &str) {
        let pin = fed_core::rdv::AccountSigningKeyPair::from_seed(account, [7; 32]).pin();
        self.store()
            .set_sign_in_fields(&[
                ("account_signing_key", json!(pin)),
                ("account_id", json!(account)),
            ])
            .unwrap();
    }

    pub(super) fn remove(&self, account: &str) {
        self.store().record_removed_computer(account, 1).unwrap();
    }

    /// The person's choice of the hub, with the pin that came with it.
    pub(super) fn choose(&self, hub: u8, pin: Option<&str>) {
        rusqlite::Connection::open(self.path())
            .unwrap()
            .execute(
                "INSERT INTO hub (singleton, kind, fingerprint, generation, set_by, spki_sha256, leaf_port)
                 VALUES (1, 'computer', ?1, 1, ?1, ?2, ?3)
                 ON CONFLICT(singleton) DO UPDATE SET fingerprint = excluded.fingerprint,
                     spki_sha256 = excluded.spki_sha256, leaf_port = excluded.leaf_port",
                rusqlite::params![key(hub).fingerprint(), pin, pin.map(|_| 9000)],
            )
            .unwrap();
    }

    /// The bus client connects to this hub, over a new connection.
    pub(super) fn connect(&self, hub: Option<&str>) {
        {
            let mut link = self.fixture.bucket.link.lock().unwrap();
            link.number += 1;
            link.hub = hub.map(str::to_owned);
        }
        self.fixture.carrier.recut();
    }

    pub(super) fn use_own_hub(&self) {
        self.choose(OWN_KEY, Some(OWN_HUB));
        self.connect(Some(OWN_HUB));
    }

    pub(super) fn use_others_hub(&self) {
        self.choose(OTHER_KEY, Some(OTHERS_HUB));
        self.connect(Some(OTHERS_HUB));
    }

    /// The account's device list arrives. It has this computer, a phone and `computers`.
    /// `unreadable` are devices whose rows couldn't be read.
    pub(super) fn list(&self, computers: &[u8], unreadable: &[u8]) {
        self.list_after_joining_again(computers, unreadable, &[]);
    }

    /// The same, after `again` were taken out of the account and joined it again.
    pub(super) fn list_after_joining_again(
        &self,
        computers: &[u8],
        unreadable: &[u8],
        again: &[u8],
    ) {
        let enrollment = |byte: u8| {
            let count = if again.contains(&byte) { 2 } else { 1 };
            format!("enrollment-{byte}-{count}")
        };
        let row = |byte: u8, platform: &str, capabilities: &[&str]| RegistryRow {
            x25519_pubkey_hex: key(byte).to_hex(),
            ed25519_pubkey_hex: "22".repeat(32),
            name: format!("device {byte}"),
            platform: platform.into(),
            capabilities: capabilities.iter().map(|&cap| cap.into()).collect(),
            candidates: Vec::new(),
            last_seen_ms: DecimalString::from(1),
            online: true,
            reenrolled_after_tombstone: false,
            enrollment_id: enrollment(byte),
            supersession_generation: None,
        };
        let mut listed = vec![(4, row(4, "ios", &["push"]))];
        for &computer in computers {
            listed.push((computer, row(computer, "macos", &[FED_SERVE_CAPABILITY])));
        }
        let mut rows = vec![(key(self.own), &[][..], None, None, false)];
        rows.extend(
            listed
                .iter()
                .map(|(byte, _)| (key(*byte), &[][..], None, None, false)),
        );
        let platforms: Vec<_> = listed
            .iter()
            .map(|(byte, row)| (key(*byte), row.platform.as_str()))
            .collect();
        let verified: HashMap<_, _> = listed
            .iter()
            .map(|(byte, row)| (key(*byte), row.clone()))
            .collect();
        let retained: HashSet<_> = unreadable.iter().map(|&byte| key(byte)).collect();
        let binding = self.store().qr_account_binding().unwrap();
        self.store()
            .rdv_apply_authoritative_registry_snapshot_retaining(
                &rows,
                1,
                &platforms,
                &[],
                binding.as_deref(),
                &[],
                Some(key(self.own)),
                None,
                Some(&verified),
                &retained,
            )
            .unwrap();
    }

    pub(super) fn times_told(&self) -> usize {
        let calls = self.guarded.calls.lock().unwrap();
        let told = |module: &str| {
            calls
                .iter()
                .filter(|(to, method, _)| to == module && method == "fleet.records_caught_up")
                .count()
        };
        told(ISSUER).min(told(OTHER_GUARD))
    }

    pub(super) async fn told_again(&self, what: &str, before: usize) {
        until(what, || self.times_told() > before).await;
    }

    pub(super) async fn never_told(&self, what: &str, before: usize) {
        tokio::time::sleep(LONG).await;
        assert_eq!(self.times_told(), before, "{what}");
    }

    pub(super) fn stage(&self, record: &Record) {
        stage_record(&self.fixture, record, &self.device);
    }

    pub(super) async fn answer(&self, record: &Record) {
        until("the record is delivered", || {
            self.guarded
                .delivered(ISSUER)
                .contains(&lanes_tests::id(record))
        })
        .await;
        let carrier = &self.fixture.carrier;
        let guard = self.fixture.guards.borrow()[ISSUER].clone();
        carrier
            .report(
                &carrier.active().unwrap(),
                &guard,
                report(record, 1, State::Applied),
            )
            .await
            .unwrap();
    }

    /// The other computer, which wasn't away, says that its records are on the hub.
    pub(super) fn others_answer(&self) {
        let nonce = self.catching_up().unwrap()["nonce"].clone();
        self.write_line(ANSWER, &json!({ "nonce": nonce }).to_string());
    }

    pub(super) fn catching_up(&self) -> Option<Value> {
        self.store()
            .enrollment_field(CATCHING_UP_AFTER_RETURN)
            .unwrap()
    }

    pub(super) async fn is_done(&self) {
        until("the catching up ends", || self.catching_up().is_none()).await;
    }

    fn use_approvals(&mut self, approvals: Arc<dyn ModuleService>) {
        Arc::get_mut(&mut self.fixture.carrier)
            .unwrap()
            .returned_card = returned_card::ReturnedCard::new(approvals);
    }

    fn return_nonce(&self) -> String {
        self.catching_up().unwrap()["nonce"]
            .as_str()
            .unwrap()
            .into()
    }

    fn return_with_other_computers(&self) {
        self.list(&[OTHER_KEY], &[]);
        self.remove(HOME);
        self.sign_in(HOME);
        self.list(&[OTHER_KEY], &[]);
    }

    fn age_return(&self, age_ms: u64) {
        let mut row = self.catching_up().unwrap();
        row["since_ms"] = json!(fed_core::time::now_ms().saturating_sub(age_ms));
        self.store()
            .set_enrollment_field(CATCHING_UP_AFTER_RETURN, &row)
            .unwrap();
    }

    fn set_hub_disconnected(&self, disconnected: bool) {
        self.fixture
            .bucket
            .disconnected
            .store(disconnected, std::sync::atomic::Ordering::SeqCst);
        self.fixture.carrier.recut();
    }

    fn allow_without_others(&self) {
        assert!(self
            .store()
            .decide_return(&self.return_nonce(), ReturnDecision::Use { device: None })
            .unwrap());
    }
}

#[tokio::test]
async fn a_returned_computer_names_whom_it_waits_for() {
    const LATER_KEY: u8 = 3;
    let computer = Computer::new();
    let waits = || computer.store().return_wait().unwrap();
    assert_eq!(waits(), None, "it wasn't away");
    computer.list(&[OTHER_KEY], &[]);
    computer.remove(HOME);
    assert_eq!(waits(), None, "it's outside");

    computer.sign_in(HOME);
    let before_the_list = waits().unwrap();
    assert!(before_the_list.computers.is_empty() && !before_the_list.one_is_enough);

    // The one that was there all the time is enough, whoever came later.
    computer.list(&[OTHER_KEY, LATER_KEY], &[]);
    let wait = waits().unwrap();
    assert!(wait.one_is_enough);
    assert_eq!(
        wait.computers
            .iter()
            .map(|(key, _)| *key)
            .collect::<Vec<_>>(),
        [key(OTHER_KEY)]
    );

    // Both were away or came later, so both have to answer.
    computer.list_after_joining_again(&[OTHER_KEY, LATER_KEY], &[], &[OTHER_KEY]);
    let wait = waits().unwrap();
    assert!(!wait.one_is_enough);
    assert_eq!(wait.computers.len(), 2, "{wait:?}");

    computer.allow_without_others();
    assert_eq!(waits(), None, "the person didn't want to wait");
}

#[tokio::test(start_paused = true)]
async fn named_resync_health_waits_for_the_main_computer_even_when_signed_out() {
    use crate::subc::{LocalCatalog, ModulePhoneDeclaration};
    use fed_core::causes;

    let mut computer = Computer::new();
    let part_name = "Browser and Computer Use";
    Arc::get_mut(&mut computer.fixture.carrier)
        .unwrap()
        .part_catalog = watch::channel(Some(Ok(Arc::new(LocalCatalog {
        generation: 1,
        outbound_projection_revision: None,
        modules: Vec::new(),
        sharing: Default::default(),
        phone_declarations: Arc::new(BTreeMap::from([(
            ISSUER.into(),
            ModulePhoneDeclaration {
                operations: BTreeMap::new(),
                module_name: part_name.into(),
                management_descriptions: BTreeMap::new(),
                incarnation: Some("1".into()),
                spawn: Some(1),
                effective_digest: None,
                unread: false,
            }
            .into(),
        )])),
        operation_metadata: BTreeMap::new(),
        drain_offers: None,
    }))))
    .1;

    computer.use_others_hub();
    computer.set_hub_disconnected(true);
    let carrier = computer.fixture.carrier.clone();
    let guard = computer.fixture.guards.borrow()[ISSUER].clone();
    carrier.name_resync(&guard, Some("first".into()));
    for minute in 1..=5 {
        tokio::time::advance(Duration::from_secs(60)).await;
        carrier.name_resync(&guard, Some(format!("minute-{minute}")));
        assert_eq!(
            carrier.shared_permissions_health().await,
            None,
            "minute {minute}"
        );
    }
    tokio::time::advance(Duration::from_millis(1)).await;
    let expect_wait = |name: Option<&str>| {
        let computer = name.unwrap_or("your main computer");
        Some((
            format!("Permissions for all your computers are paused for {part_name} until {computer} is on again."),
            Some(causes::permissions_wait_for_main(causes::target(OTHER, name))),
        ))
    };
    assert_eq!(carrier.shared_permissions_health().await, expect_wait(None));

    let peer = key(OTHER_KEY);
    computer
        .store()
        .edit_device_configuration(|config| {
            config.devices.retain(|entry| entry.public_key != peer);
            config.devices.push(crate::store::PairedDevice {
                public_key: peer,
                name: "Studio".into(),
                address: None,
                bind_session: "test-session".into(),
                permission_group: None,
            });
            Ok(())
        })
        .unwrap();
    assert_eq!(
        carrier.shared_permissions_health().await,
        expect_wait(Some("Studio"))
    );
    computer.store().record_deleted_account(HOME, 1).unwrap();
    assert_eq!(
        computer.store().enrollment_field("account_id").unwrap(),
        None
    );
    assert_eq!(
        carrier.shared_permissions_health().await,
        expect_wait(Some("Studio"))
    );

    computer.use_own_hub();
    assert_eq!(carrier.shared_permissions_health().await, None);
    computer.use_others_hub();
    computer.set_hub_disconnected(false);
    assert_eq!(
        carrier.shared_permissions_health().await,
        None,
        "there is a link"
    );

    let wait = || {
        carrier
            .resyncs
            .lock()
            .unwrap()
            .get(ISSUER)
            .and_then(|r| r.wait)
    };
    computer.start();
    until("the successful named reply ends the wait", || {
        wait().is_none()
    })
    .await;
    assert!(computer
        .guarded
        .caught_up_params
        .lock()
        .unwrap()
        .iter()
        .any(|(module, reply)| { module == ISSUER && reply["request"] == "minute-5" }));
    computer.stop().await;
    computer.set_hub_disconnected(true);
    assert_eq!(carrier.shared_permissions_health().await, None);

    carrier.name_resync(&guard, Some("after-an-answer".into()));
    assert_eq!(
        carrier.shared_permissions_health().await,
        None,
        "a new wait starts"
    );
    let overdue = Duration::from_secs(301);
    tokio::time::advance(overdue).await;
    assert_eq!(
        carrier.shared_permissions_health().await,
        expect_wait(Some("Studio"))
    );
    let mut new = guard.clone();
    new.pin.spawn += 1;
    new.takes_shown = true;
    computer.fixture.guards.send_modify(|guards| {
        guards.insert(ISSUER.into(), new.clone());
    });
    carrier.name_resync(&new, Some("new-registration".into()));
    assert_eq!(
        carrier.shared_permissions_health().await,
        None,
        "a new guard starts its own wait"
    );
    tokio::time::advance(overdue).await;
    assert_eq!(
        carrier.shared_permissions_health().await,
        expect_wait(Some("Studio"))
    );
    carrier.name_resync(&new, None);
    tokio::time::advance(overdue).await;
    assert_eq!(
        carrier.shared_permissions_health().await,
        None,
        "an unnamed request never counts"
    );

    carrier.name_resync(&new, Some("last".into()));
    tokio::time::advance(overdue).await;
    assert_eq!(
        carrier.shared_permissions_health().await,
        expect_wait(Some("Studio"))
    );
    computer.fixture.guards.send_modify(|guards| {
        guards.remove(ISSUER);
    });
    assert_eq!(
        carrier.shared_permissions_health().await,
        None,
        "the guard is gone"
    );
}

#[tokio::test(start_paused = true)]
async fn named_resync_health_gives_other_permission_pauses_priority() {
    let computer = Computer::new();
    computer.use_others_hub();
    computer.set_hub_disconnected(true);
    let carrier = &computer.fixture.carrier;
    let issuer = computer.fixture.guards.borrow()[ISSUER].clone();
    carrier.name_resync(&issuer, Some("first".into()));
    tokio::time::advance(Duration::from_secs(301)).await;
    let cause = || async {
        carrier
            .shared_permissions_health()
            .await
            .unwrap()
            .1
            .unwrap()
            .code
    };
    assert_eq!(cause().await, "permissions_wait_for_main");
    let (line, _) = carrier.shared_permissions_health().await.unwrap();
    assert!(line.contains("paused for a part of CortexKit until your main computer"));

    computer.return_with_other_computers();
    computer.age_return(11 * 60 * 1000);
    assert_eq!(cause().await, "permissions_paused");

    let store = computer.store();
    let binding = store.qr_account_binding().unwrap().unwrap();
    store
        .rdv_apply_authoritative_registry_snapshot_bound(
            &[(
                key(OTHER_KEY),
                &[],
                Some(1),
                Some("former-enrollment"),
                false,
            )],
            1,
            &[],
            &[],
            Some(&binding),
            &[],
        )
        .unwrap();
    computer.remove(HOME);
    computer.sign_in(STRANGERS);
    assert_eq!(cause().await, "work_not_confirmed");

    let asked = store.account_move(None).unwrap().unwrap();
    store.accept_account_move(&asked).unwrap();
    let pending = store.account_hub_move().unwrap().unwrap();
    store
        .note_account_hub_move_issue(&pending.id, crate::store::AccountHubMoveIssue::Unavailable)
        .unwrap();
    let (line, cause) = carrier.shared_permissions_health().await.unwrap();
    assert!(line.starts_with("The main computer has not changed."));
    assert_eq!(cause, None);
}

#[tokio::test(start_paused = true)]
async fn returned_computer_card_yes_with_a_hub_waits_for_removals_before_ending_the_return() {
    let mut computer = Computer::new();
    computer.use_own_hub();
    computer.return_with_other_computers();
    let removal = revoke(1, Computers::Fleet, &"9".repeat(32));
    computer.stage(&removal);
    computer.allow_without_others();
    computer.start();
    until("the guard has the hub's revoke", || {
        !computer.guarded.delivered(ISSUER).is_empty()
    })
    .await;
    assert!(!computer.guarded.caught_up(ISSUER));
    assert!(computer.catching_up().is_some());
    computer.answer(&removal).await;
    computer
        .told_again("yes allows a complete cut without a witness", 0)
        .await;
    computer.is_done().await;
    computer.stop().await;
}

#[tokio::test(start_paused = true)]
async fn returned_computer_card_yes_without_a_hub_answers_each_ready_guard_and_question() {
    let mut computer = Computer::new();
    computer.use_own_hub();
    computer.return_with_other_computers();
    let removal = revoke(1, Computers::Fleet, &"9".repeat(32));
    computer.stage(&removal);
    let request = "01".repeat(16);
    let issuer = computer.fixture.guards.borrow()[ISSUER].clone();
    computer
        .fixture
        .carrier
        .name_resync(&issuer, Some(request.clone()));
    computer.start();
    until("the unreported removal enters the lane", || {
        !computer.guarded.delivered(ISSUER).is_empty()
    })
    .await;
    computer.set_hub_disconnected(true);
    computer.allow_without_others();
    let caught = |computer: &Computer, module: &str| {
        computer
            .guarded
            .caught_up_params
            .lock()
            .unwrap()
            .iter()
            .filter(|(who, _)| who == module)
            .map(|(_, params)| params.clone())
            .collect::<Vec<_>>()
    };
    until("the other ready guard hears caught up offline", || {
        !caught(&computer, OTHER_GUARD).is_empty()
    })
    .await;
    assert!(
        caught(&computer, ISSUER).is_empty(),
        "the issuer hasn't answered the removal in its lane"
    );
    computer.answer(&removal).await;
    until("the issuer gets the answer to its question", || {
        !caught(&computer, ISSUER).is_empty()
    })
    .await;
    assert_eq!(
        caught(&computer, ISSUER)[0],
        json!({"through":0,"fleet_id":FLEET,"request":request})
    );
    let another = "02".repeat(16);
    computer
        .fixture
        .carrier
        .name_resync(&issuer, Some(another.clone()));
    computer.fixture.carrier.recut();
    until("a new question gets its own answer", || {
        caught(&computer, ISSUER).len() == 2
    })
    .await;
    assert_eq!(caught(&computer, ISSUER)[1]["request"], another);
    computer.fixture.guards.send_modify(|guards| {
        let mut new = guards[OTHER_GUARD].clone();
        new.pin.spawn += 1;
        guards.insert(OTHER_GUARD.into(), new);
    });
    until("a guard that started later is told", || {
        caught(&computer, OTHER_GUARD).len() == 2
    })
    .await;
    computer.fixture.carrier.recut();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(caught(&computer, ISSUER).len(), 2);
    assert_eq!(caught(&computer, OTHER_GUARD).len(), 2);
    assert_eq!(computer.catching_up().unwrap()["use_anyway"], true);
    computer.set_hub_disconnected(false);
    computer.is_done().await;
    for module in [ISSUER, OTHER_GUARD] {
        assert!(caught(&computer, module)[2]["through"].as_u64().unwrap() > 0);
    }
    computer.stop().await;
}

#[tokio::test(start_paused = true)]
async fn recovery_debt_survives_the_offline_return_card_and_restart() {
    for state in ["open", "settled"] {
        let mut computer = Computer::new();
        computer.use_own_hub();
        seed_catch_up_debt(&computer.fixture, FLEET, ISSUER, state);
        computer.set_hub_disconnected(true);
        computer.return_with_other_computers();
        computer.allow_without_others();
        computer.start();
        until(
            "the debt-free guard hears the offline return answer",
            || computer.guarded.caught_up(OTHER_GUARD),
        )
        .await;
        assert!(!computer.guarded.caught_up(ISSUER), "{state}");

        computer = computer.restart().await;
        until(
            "the debt-free guard hears the offline return after restart",
            || computer.guarded.caught_up(OTHER_GUARD),
        )
        .await;
        assert!(!computer.guarded.caught_up(ISSUER), "{state}");
        assert_eq!(computer.catching_up().unwrap()["use_anyway"], true);

        computer.set_hub_disconnected(false);
        until("the debt-free guard also catches up with the hub", || {
            computer.guarded.caught_up_params.lock().unwrap().len() >= 2
        })
        .await;
        assert!(!computer.guarded.caught_up(ISSUER), "{state}");
        assert!(computer.catching_up().is_some());
        computer.stop().await;
    }
}

#[derive(Default)]
struct Approvals {
    available: std::sync::atomic::AtomicBool,
    advertises: std::sync::atomic::AtomicBool,
    refuses_words: std::sync::atomic::AtomicBool,
    probes: std::sync::atomic::AtomicUsize,
    state: Mutex<ApprovalState>,
}

#[derive(Default)]
struct ApprovalState {
    cards: BTreeMap<String, Value>,
    filed: Vec<String>,
    refused: usize,
    withdrawn: Vec<String>,
}

impl Approvals {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            available: true.into(),
            ..Self::default()
        })
    }

    fn enable(&self, enable: bool) {
        self.advertises
            .store(enable, std::sync::atomic::Ordering::SeqCst);
    }

    fn available(&self, available: bool) {
        self.available
            .store(available, std::sync::atomic::Ordering::SeqCst);
    }

    fn answer(&self, nonce: &str, choice: &str, presence: bool) {
        let mut state = self.state.lock().unwrap();
        let card = state.cards.get_mut(nonce).unwrap();
        card["state"] = json!("answered");
        card["answered_choice_id"] = json!(choice);
        if presence {
            card["presence"] = json!("verified");
            card["answered_device"] = json!("42".repeat(16));
        }
    }

    fn filed(&self) -> Vec<String> {
        self.state.lock().unwrap().filed.clone()
    }
}

#[async_trait::async_trait]
impl ModuleService for Approvals {
    async fn returned_computer_cards(&self) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        self.probes.fetch_add(1, SeqCst);
        self.advertises.load(SeqCst) && self.available.load(SeqCst)
    }

    async fn card_words(&self) -> bool {
        true
    }

    async fn call(&self, method: &str, params: Value, _: Duration) -> Result<Value, ServiceError> {
        let refusal = |code: &str| ServiceError {
            code: Some(code.into()),
            message: String::new(),
        };
        if !self.available.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(refusal("consent_unavailable"));
        }
        let mut state = self.state.lock().unwrap();
        let key = params["dedup_key"].as_str().unwrap_or_default();
        match method {
            "consent.get" => state
                .cards
                .get(key)
                .cloned()
                .ok_or_else(|| refusal("elicitation_not_found")),
            "consent.request" => {
                assert!(
                    !state.cards.contains_key(key),
                    "do not refile a card that can still be read"
                );
                let refuses = self.refuses_words.load(std::sync::atomic::Ordering::SeqCst);
                assert_eq!(params.get("words").is_none(), refuses && state.refused == 1);
                if refuses && state.refused == 0 {
                    state.refused = 1;
                    return Err(refusal("elicitation_invalid_request"));
                }
                let id = format!("el_{}", state.filed.len());
                state.cards.insert(
                    key.into(),
                    json!({"elicitation_id":id,"state":"pending","binding":params["binding"]}),
                );
                state.filed.push(key.into());
                Ok(json!({"elicitation_id":id}))
            }
            "consent.withdraw" => {
                let (nonce, card) = state
                    .cards
                    .iter_mut()
                    .find(|(_, card)| card["elicitation_id"] == params["elicitation_id"])
                    .ok_or_else(|| refusal("elicitation_not_found"))?;
                let nonce = nonce.clone();
                card["state"] = json!("withdrawn");
                let reply = card.clone();
                state.withdrawn.push(nonce);
                Ok(reply)
            }
            _ => panic!("unexpected call to Approvals: {method}"),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn returned_computer_card_waits_for_a_grant_and_capability_then_remembers_a_no() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut computer = Computer::new();
    computer.use_own_hub();
    computer.return_with_other_computers();
    computer.age_return(600_000);
    let approvals = Approvals::new();
    computer.use_approvals(approvals.clone());
    computer.start();
    tokio::time::sleep(Duration::from_secs(125)).await;
    assert_eq!(
        approvals.probes.load(SeqCst),
        0,
        "without a grant there is nothing to ask"
    );
    let grant = status_vectors_tests::grant(1, &[SELF], ISSUER);
    computer.stage(&grant);
    until("the cut has a grant worth asking about", || {
        approvals.probes.load(SeqCst) > 0
    })
    .await;
    assert!(
        approvals.filed().is_empty(),
        "the capability is still missing"
    );
    approvals.enable(true);
    until("the card is filed when the capability appears", || {
        approvals.filed().len() == 1
    })
    .await;
    let nonce = computer.return_nonce();
    assert_eq!(approvals.filed(), std::slice::from_ref(&nonce));
    until("the status identifies the open card", || {
        computer.fixture.carrier.returned_card.is_open(&nonce)
    })
    .await;
    assert!(computer
        .fixture
        .carrier
        .waits_for_other_computers()
        .await
        .unwrap()
        .contains("ck callosum use-shared-permissions"));
    approvals.answer(&nonce, "wait", false);
    until("the no is written", || {
        computer.catching_up().unwrap()["asked"] == "declined"
    })
    .await;
    assert_eq!(computer.times_told(), 0);
    let mut computer = computer
        .restart_with_approvals(Some(approvals.clone()))
        .await;
    approvals.state.lock().unwrap().cards.remove(&nonce);
    computer.stage(&grant);
    tokio::time::sleep(Duration::from_secs(125)).await;
    assert_eq!(approvals.filed(), [nonce]);
    assert_eq!(computer.times_told(), 0);
    computer.others_answer();
    computer
        .told_again("a no doesn't prevent regular catch-up", 0)
        .await;
    computer.is_done().await;
    computer.stop().await;
}

#[tokio::test(start_paused = true)]
async fn returned_computer_card_refiles_after_retention_and_recovers_an_answer_over_restart() {
    let mut computer = Computer::new();
    computer.use_own_hub();
    computer.return_with_other_computers();
    computer.age_return(600_000);
    let approvals = Approvals::new();
    approvals.enable(true);
    computer.use_approvals(approvals.clone());
    let grant = status_vectors_tests::grant(1, &[SELF], ISSUER);
    computer.stage(&grant);
    computer.start();
    tokio::time::sleep(Duration::from_secs(125)).await;
    until("the first card is filed", || approvals.filed().len() == 1).await;
    let nonce = computer.return_nonce();
    approvals.state.lock().unwrap().cards.remove(&nonce);
    until("a lost answer lets the card be filed again", || {
        approvals.filed().len() == 2
    })
    .await;
    assert_eq!(approvals.filed(), [nonce.clone(), nonce.clone()]);
    approvals.available(false);
    approvals.answer(&nonce, "use", true);
    assert_eq!(computer.catching_up().unwrap()["use_anyway"], false);
    let mut computer = computer
        .restart_with_approvals(Some(approvals.clone()))
        .await;
    approvals.available(true);
    computer
        .told_again(
            "the stored answer is read despite the new run's waiting period",
            0,
        )
        .await;
    computer.is_done().await;
    let rows = crate::store::audit_cli_rows(&computer.path()).unwrap();
    let approvals_rows: Vec<_> = rows
        .iter()
        .filter(|row| row.tool == crate::SHARED_PERMISSIONS_USE_OPERATION)
        .collect();
    assert_eq!(approvals_rows.len(), 1);
    assert_eq!(approvals_rows[0].peer_fingerprint, "42".repeat(16));
    assert_eq!(approvals.filed().len(), 2);
    computer.return_with_other_computers();
    computer.age_return(600_000);
    let new = computer.return_nonce();
    assert_ne!(new, nonce);
    assert_eq!(computer.catching_up().unwrap()["use_anyway"], false);
    let count = computer.times_told();
    computer.stage(&grant);
    tokio::time::sleep(Duration::from_secs(125)).await;
    until("the next return gets a new card", || {
        approvals.filed().last() == Some(&new)
    })
    .await;
    assert_eq!(computer.times_told(), count);
    computer.stop().await;
}

#[tokio::test(start_paused = true)]
async fn returned_computer_card_is_filed_in_english_if_its_phrases_are_refused() {
    let mut computer = Computer::new();
    computer.use_own_hub();
    computer.return_with_other_computers();
    computer.age_return(600_000);
    let approvals = Approvals::new();
    approvals.enable(true);
    approvals
        .refuses_words
        .store(true, std::sync::atomic::Ordering::SeqCst);
    computer.use_approvals(approvals.clone());
    computer.stage(&status_vectors_tests::grant(1, &[SELF], ISSUER));
    computer.start();
    tokio::time::sleep(Duration::from_secs(125)).await;
    until("the card is filed without its phrases", || {
        approvals.filed().len() == 1
    })
    .await;
    assert_eq!(approvals.state.lock().unwrap().refused, 1);
    computer.stop().await;
}

#[tokio::test(start_paused = true)]
async fn returned_computer_card_is_withdrawn_after_catch_up_even_if_approvals_was_away() {
    let mut computer = Computer::new();
    computer.use_own_hub();
    computer.return_with_other_computers();
    computer.age_return(600_000);
    let approvals = Approvals::new();
    approvals.enable(true);
    computer.use_approvals(approvals.clone());
    computer.stage(&status_vectors_tests::grant(1, &[SELF], ISSUER));
    computer.start();
    tokio::time::sleep(Duration::from_secs(125)).await;
    until("a card is pending", || approvals.filed().len() == 1).await;
    let nonce = computer.return_nonce();
    approvals.available(false);
    computer.others_answer();
    computer.is_done().await;
    assert!(approvals.state.lock().unwrap().withdrawn.is_empty());
    let mut computer = computer
        .restart_with_approvals(Some(approvals.clone()))
        .await;
    approvals.available(true);
    until("the old card is found by key and withdrawn", || {
        approvals.state.lock().unwrap().withdrawn == [nonce.clone()]
    })
    .await;
    computer.stop().await;
}

#[tokio::test(start_paused = true)]
async fn returned_computer_card_command_requires_a_direct_checked_request_and_withdraws() {
    use subc_client_rs::{HandlerOutcome, OperatorConfirmError};
    use subc_protocol::Principal;

    let mut computer = Computer::new();
    computer.use_own_hub();
    computer.return_with_other_computers();
    computer.age_return(600_000);
    let approvals = Approvals::new();
    approvals.enable(true);
    computer.use_approvals(approvals.clone());
    computer.stage(&status_vectors_tests::grant(1, &[SELF], ISSUER));
    computer.start();
    tokio::time::sleep(Duration::from_secs(125)).await;
    until("the command has a card to withdraw", || {
        approvals.filed().len() == 1
    })
    .await;

    let body = json!({"method":crate::SHARED_PERMISSIONS_USE_OPERATION,"params":{"use":true}});
    let carrier = Some(&computer.fixture.carrier);
    let module = Principal::Reserved {
        module_id: "prefrontal".into(),
    };
    for who in [None, Some(&module)] {
        let reply = returned_card::serve_use(
            carrier,
            who,
            &body,
            true,
            |_| async { panic!("a non-direct caller reached confirmation") },
            std::future::pending(),
        )
        .await;
        assert!(
            matches!(reply, HandlerOutcome::Error { code, .. } if code == "fed_not_authorized")
        );
    }
    let direct = Some(&Principal::Direct);
    let reply = returned_card::serve_use(
        carrier,
        direct,
        &body,
        true,
        |_| async { Err(OperatorConfirmError::OperationInvalid) },
        std::future::pending(),
    )
    .await;
    assert!(
        matches!(reply, HandlerOutcome::ErrorWithDetail { code, detail, .. }
            if code == crate::trust_confirmation::REFUSED && detail["reason"] == "unavailable")
    );
    assert_eq!(computer.catching_up().unwrap()["use_anyway"], false);

    let nonce = computer.return_nonce();
    let reply = returned_card::serve_use(
        carrier,
        direct,
        &body,
        true,
        |_| async { Ok(()) },
        std::future::pending(),
    )
    .await;
    assert!(
        matches!(reply, HandlerOutcome::Response(body) if serde_json::from_slice::<Value>(&body).unwrap()["changed"] == true)
    );
    until("the command withdraws the card", || {
        approvals.state.lock().unwrap().withdrawn == [nonce.clone()]
    })
    .await;
    computer.is_done().await;
    let reply = returned_card::serve_use(
        carrier,
        direct,
        &body,
        true,
        |_| async { panic!("nothing is waiting for confirmation") },
        std::future::pending(),
    )
    .await;
    assert!(
        matches!(reply, HandlerOutcome::Response(body) if serde_json::from_slice::<Value>(&body).unwrap()["changed"] == false)
    );

    computer.return_with_other_computers();
    let nonce = computer.return_nonce();
    assert!(computer
        .store()
        .decide_return(&nonce, ReturnDecision::Decline)
        .unwrap());
    let reply = returned_card::serve_use(
        carrier,
        direct,
        &body,
        true,
        |_| async { Ok(()) },
        std::future::pending(),
    )
    .await;
    assert!(
        matches!(reply, HandlerOutcome::Response(body) if serde_json::from_slice::<Value>(&body).unwrap()["changed"] == true)
    );
    computer.is_done().await;
    computer.stop().await;
}

/// Nobody can answer a computer whose account was deleted while it waited, so the person has to
/// be able to end the waiting there, too.
#[tokio::test(start_paused = true)]
async fn the_command_ends_the_waiting_also_after_the_account_was_deleted() {
    let mut computer = Computer::new();
    computer.use_own_hub();
    computer.return_with_other_computers();
    computer.store().record_deleted_account(HOME, 1).unwrap();
    computer.start();
    computer.never_told("nobody can answer", 0).await;
    for (params, expected) in [
        (json!({"check":true}), json!({"will_ask":true})),
        (json!({"use":true}), json!({"changed":true})),
    ] {
        let reply = returned_card::serve_use(
            Some(&computer.fixture.carrier),
            Some(&subc_protocol::Principal::Direct),
            &json!({"method":crate::SHARED_PERMISSIONS_USE_OPERATION,"params":params}),
            true,
            |_| async { Ok(()) },
            std::future::pending(),
        )
        .await;
        let subc_client_rs::HandlerOutcome::Response(body) = reply else {
            panic!("the command refused without an account");
        };
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
    }
    computer.is_done().await;
    computer.stop().await;
}

/// Removed while its hub is another computer's, and back in the account.
#[tokio::test(start_paused = true)]
async fn a_computer_outside_its_account_never_says_caught_up_and_says_it_after_its_return() {
    let mut computer = Computer::new();
    computer.use_others_hub();
    let record = revoke(1, Computers::Fleet, &"9".repeat(32));
    computer.stage(&record);
    computer.list(&[OTHER_KEY], &[]);
    computer.remove(HOME);
    computer.start();
    // Records go on as before, and everything in the bucket is answered.
    computer.answer(&record).await;
    computer.never_told("it stands outside", 0).await;

    computer.sign_in(HOME);
    computer.never_told("nobody has answered", 0).await;
    computer.others_answer();
    computer
        .never_told("no list says who is in the account now", 0)
        .await;
    computer.list(&[OTHER_KEY], &[]);
    computer.told_again("it's back", 0).await;
    computer.is_done().await;
    // Removed again while the same connection is up, and back again.
    computer.remove(HOME);
    let told = computer.times_told();
    computer.never_told("it stands outside again", told).await;
    computer.sign_in(HOME);
    computer.list(&[OTHER_KEY], &[]);
    computer.others_answer();
    computer.told_again("it's back again", told).await;
    computer.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_returned_computers_own_hub_counts_only_after_another_computer_was_heard() {
    let mut computer = Computer::new();
    computer.use_own_hub();
    computer.list(&[OTHER_KEY], &[]);
    computer.remove(HOME);
    computer.sign_in(HOME);
    computer.list(&[OTHER_KEY], &[]);
    computer.start();
    computer
        .never_told("its own hub is as old as it is", 0)
        .await;
    let carrier = computer.fixture.carrier.clone();
    assert_eq!(carrier.waits_for_other_computers().await, None);
    let mut state = computer.catching_up().unwrap();
    state["since_ms"] = json!(fed_core::time::now_ms() - 11 * 60 * 1000);
    computer
        .store()
        .set_enrollment_field(CATCHING_UP_AFTER_RETURN, &state)
        .unwrap();
    let line = carrier.waits_for_other_computers().await.unwrap();
    assert!(line.starts_with("This computer was away from your account."));

    // A restart in between forgets nothing.
    drop(carrier);
    let mut computer = computer.restart().await;
    computer.never_told("a restart changes nothing", 0).await;

    let record = revoke(1, Computers::Fleet, &"9".repeat(32));
    computer.stage(&record);
    computer.use_others_hub();
    computer.never_told("nobody has answered there", 0).await;
    computer.others_answer();
    tokio::time::sleep(LONG).await;
    assert_eq!(
        computer.times_told(),
        0,
        "the other computer's records aren't answered"
    );
    assert!(computer.catching_up().is_some());
    computer.answer(&record).await;
    computer
        .told_again("the others' records are answered", 0)
        .await;
    computer.is_done().await;
    let carrier = computer.fixture.carrier.clone();
    assert_eq!(carrier.waits_for_other_computers().await, None);

    let told = computer.times_told();
    computer.use_own_hub();
    computer.told_again("its own hub counts again", told).await;
    computer.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_returned_computers_own_hub_counts_if_a_new_list_says_it_is_the_only_one() {
    let mut computer = Computer::new();
    computer.use_own_hub();
    computer.list(&[], &[]);
    computer.remove(HOME);
    computer.sign_in(HOME);
    computer.start();
    computer
        .never_told("the list is from before its return", 0)
        .await;
    // The row of another device couldn't be read.
    computer.list(&[], &[5]);
    computer.never_told("the list has a gap", 0).await;
    computer.list(&[OTHER_KEY], &[]);
    computer.never_told("there is another computer", 0).await;
    computer.list(&[], &[]);
    computer.told_again("it's the only computer", 0).await;
    computer.is_done().await;
    computer.stop().await;

    // The same without any list so far.
    let mut computer = Computer::new();
    computer.use_own_hub();
    computer.remove(HOME);
    computer.sign_in(HOME);
    computer.start();
    computer.never_told("there is no list", 0).await;
    computer.list(&[], &[]);
    computer.told_again("it's the only computer", 0).await;
    computer.stop().await;
}

/// The choice says where the bus client will go, not where it is.
#[tokio::test(start_paused = true)]
async fn only_the_connection_says_whose_hub_a_cut_came_from() {
    let mut computer = Computer::new();
    computer.use_own_hub();
    computer.list(&[OTHER_KEY], &[]);
    computer.remove(HOME);
    computer.sign_in(HOME);
    computer.list(&[OTHER_KEY], &[]);
    computer.start();
    computer.never_told("it reads its own hub", 0).await;
    // Its records are on the hub that the choice names.
    computer.choose(OTHER_KEY, None);
    computer.others_answer();
    computer.never_told("only the choice has changed", 0).await;
    computer.choose(OTHER_KEY, Some(OTHERS_HUB));
    computer
        .never_told("the pin came, but no connection", 0)
        .await;
    computer.connect(None);
    computer
        .never_told("the connection doesn't name its hub", 0)
        .await;
    computer.connect(Some(OTHERS_HUB));
    computer.told_again("the connection has followed", 0).await;
    computer.stop().await;

    let hub = |connected| computer.store().shared_standing(connected).unwrap().hub;
    assert_eq!(hub(Some(OTHERS_HUB)), ConnectedHub::Another);
    assert_eq!(hub(Some(OWN_HUB)), ConnectedHub::Unknown);
    assert_eq!(hub(None), ConnectedHub::Unknown);
    computer.choose(OWN_KEY, Some(OWN_HUB));
    let hub = |connected| computer.store().shared_standing(connected).unwrap().hub;
    assert_eq!(hub(Some(OWN_HUB)), ConnectedHub::Own);
    assert_eq!(hub(Some(OTHERS_HUB)), ConnectedHub::Unknown);
}

#[tokio::test(start_paused = true)]
async fn a_second_removal_and_a_strangers_account_dont_end_the_catching_up() {
    let mut computer = Computer::new();
    computer.use_own_hub();
    computer.remove(HOME);
    computer.sign_in(HOME);
    let first = computer.catching_up().unwrap();
    computer.start();

    // In somebody else's account it is the only computer.
    computer.sign_in(STRANGERS);
    computer.list(&[], &[]);
    assert_eq!(
        computer.catching_up(),
        None,
        "it stands outside until somebody confirms the work for this account"
    );
    computer
        .never_told("this isn't the account of the return", 0)
        .await;
    // Not even after a removal from that account and a return to it.
    computer.remove(STRANGERS);
    assert_eq!(computer.catching_up(), None);
    computer.never_told("it stands outside", 0).await;
    computer.sign_in(STRANGERS);
    computer.list(&[], &[]);
    assert_eq!(computer.catching_up(), None);
    computer
        .never_told("nobody has confirmed the work for this account", 0)
        .await;

    computer.sign_in(HOME);
    let second = computer.catching_up().unwrap();
    assert_ne!(second["nonce"], first["nonce"]);
    assert_eq!(second["account_id"], HOME);
    computer.never_told("the list is a stranger's", 0).await;
    computer.list(&[], &[]);
    computer
        .told_again("it's the only computer at home", 0)
        .await;
    computer.stop().await;
}

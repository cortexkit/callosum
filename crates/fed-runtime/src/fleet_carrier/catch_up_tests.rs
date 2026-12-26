//! What a computer that was removed from its account may tell its guards, and when.

use std::collections::{HashMap, HashSet};

use super::{
    catch_up_lines_tests::ANSWER,
    lanes_tests::{until, Guarded, OTHER_GUARD},
    status_vectors_tests::{pair_computer, revoke, stage_record},
    *,
};
use crate::store::{ConnectedHub, CATCHING_UP_AFTER_RETURN};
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

    pub(super) async fn restart(mut self) -> Self {
        self.stop().await;
        let link = self.fixture.bucket.link.lock().unwrap().clone();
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
    computer
        .never_told("this isn't the account of the return", 0)
        .await;
    assert_eq!(computer.catching_up().unwrap()["nonce"], first["nonce"]);
    // Not even after a removal from that account and a return to it.
    computer.remove(STRANGERS);
    assert_eq!(computer.catching_up(), None);
    computer.never_told("it stands outside", 0).await;
    computer.sign_in(STRANGERS);
    computer.list(&[], &[]);
    let second = computer.catching_up().unwrap();
    assert_ne!(second["nonce"], first["nonce"]);
    assert_eq!(second["account_id"], HOME);
    computer
        .never_told("it's still behind the first account", 0)
        .await;

    computer.sign_in(HOME);
    computer.never_told("the list is a stranger's", 0).await;
    computer.list(&[], &[]);
    computer
        .told_again("it's the only computer at home", 0)
        .await;
    computer.stop().await;
}

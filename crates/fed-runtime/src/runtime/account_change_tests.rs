// The other device's numbers belong to one account. These tests move both computers from a
// first account to a second one, whose service counts from 1 again.

use super::*;

const FIRST: (&str, u8) = ("01K00000000000000000000F01", 1);
const SECOND: (&str, u8) = ("01K00000000000000000000F02", 2);
const OLD_ADDRESS: &str = "8.8.8.1:7841";
const NEW_ADDRESS: &str = "8.8.8.2:7841";

struct Computer {
    root: PathBuf,
    shared: Arc<Shared>,
    registry: RendezvousRuntime,
}

impl Computer {
    fn new(label: &str) -> Self {
        let (root, shared) = catalog_test_shared(label, vec![]);
        let registry = RendezvousRuntime::new(
            Arc::clone(&shared),
            AcceptRouter::new(Arc::clone(&shared.store)),
        );
        Self {
            root,
            shared,
            registry,
        }
    }

    /// Sign in as the real sign-in does, and return the binding of the account's connection.
    fn sign_in(&self, (account, key_seed): (&str, u8)) -> Option<String> {
        let pin = fed_core::rdv::AccountSigningKeyPair::from_seed(account, [key_seed; 32]).pin();
        let store = &self.shared.store;
        store
            .set_sign_in_fields(&[
                ("account_signing_key", serde_json::json!(pin)),
                ("account_id", serde_json::json!(account)),
            ])
            .unwrap();
        store
            .qr_select_vault_credential(true, unix_now_ms())
            .unwrap();
        store.qr_account_binding().unwrap()
    }

    async fn list(&self, rows: &[RegistryRow], binding: &Option<String>) -> bool {
        self.registry
            .apply_registry_snapshot_bound(rows, 1, binding.clone())
            .await
    }

    async fn change(&self, row: &RegistryRow, binding: &Option<String>) -> Result<(), StoreError> {
        self.registry
            .apply_registry_row_bound(row, 1, binding.clone(), None)
            .await
    }

    async fn remove(&self, record: &LocalTombstoneRecord, binding: &Option<String>) -> bool {
        self.registry
            .apply_tombstone_bound(record, binding.clone())
            .await
    }

    /// A device that was paired here and is connected.
    fn paired(&self) -> (PublicKey, PeerRuntime) {
        let peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
        let key = peer.public_key;
        self.shared
            .store
            .roster_commit(key, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        let path = self.shared.store.data_dir().join("store.db");
        crate::store::roster_cli_set_class(&path, key, 1, None, "computer").unwrap();
        let runtime = self
            .registry
            .add_peer_runtime(peer, PeerOrigin::StaticProfile);
        (key, runtime)
    }

    async fn pair_again(&self, peer: PublicKey) {
        let mut verified = self.shared.store.roster_entry(peer).unwrap().unwrap();
        verified.provenance = Provenance::Local(LocalTrust::Verified);
        assert!(self.registry.apply_roster_change(peer, verified).await);
    }

    fn addresses(&self, peer: PublicKey) -> Vec<String> {
        let rows = self.shared.store.rdv_candidates(peer).unwrap();
        rows.into_iter().filter_map(|it| it.addr).collect()
    }

    fn banned(&self, peer: PublicKey) -> bool {
        self.shared.store.rdv_is_tombstoned(peer).unwrap()
    }

    fn trusted(&self, peer: PublicKey) -> bool {
        let stored = self.shared.store.roster_entry(peer).unwrap();
        stored.is_some_and(|entry| entry.effective_verified())
    }

    fn finish(self) {
        let Self {
            root,
            shared,
            registry,
        } = self;
        drop(registry);
        shared.shutdown.cancel();
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }
}

fn row(peer: PublicKey, enrollment: &str, generation: u64, address: &str) -> RegistryRow {
    let mut row = snapshot_registry_row(peer);
    row.supersession_generation = Some(DecimalString::from(generation));
    row.enrollment_id = enrollment.into();
    let now_ms = unix_now_ms();
    row.candidates = vec![Candidate {
        kind: CandidateKind::Public,
        provenance: CandidateProvenance::SelfReported,
        addr: Some(address.into()),
        generation: DecimalString::from(generation),
        observed_at_ms: DecimalString::from(now_ms),
        expires_at_ms: DecimalString::from(now_ms + 600_000),
    }];
    row
}

fn removal(peer: PublicKey, enrollment: &str, lineage: Option<u64>) -> LocalTombstoneRecord {
    LocalTombstoneRecord {
        x25519_pubkey_hex: peer.to_hex(),
        enrollment_id: enrollment.into(),
        // Every account counts a device's removals from 1.
        generation: DecimalString::from(1),
        supersession_generation: lineage.map(DecimalString::from),
        issued_at_ms: DecimalString::from(1),
    }
}

#[tokio::test]
async fn new_addresses_count_after_an_account_change() {
    let computer = Computer::new("account-change-addresses");
    let peer = DeviceKeypair::generate().unwrap().public();
    let first = computer.sign_in(FIRST);
    assert!(
        computer
            .list(&[row(peer, "in-first", 40, OLD_ADDRESS)], &first)
            .await
    );
    assert_eq!(computer.addresses(peer), [OLD_ADDRESS]);

    let second = computer.sign_in(SECOND);
    assert!(
        computer
            .list(&[row(peer, "in-second", 2, NEW_ADDRESS)], &second)
            .await
    );
    assert_eq!(computer.addresses(peer), [NEW_ADDRESS]);
    computer.finish();
}

/// Numbers that happen to be equal looked like a contradiction, and the whole list was refused.
#[tokio::test]
async fn equal_numbers_in_two_accounts_are_no_contradiction() {
    let computer = Computer::new("account-change-equal");
    let peer = DeviceKeypair::generate().unwrap().public();
    let first = computer.sign_in(FIRST);
    assert!(
        computer
            .list(&[row(peer, "in-first", 2, OLD_ADDRESS)], &first)
            .await
    );
    let second = computer.sign_in(SECOND);
    for session in 1..=2 {
        assert!(
            computer
                .list(&[row(peer, "in-second", 2, NEW_ADDRESS)], &second)
                .await,
            "session {session}: the list of the new account was refused"
        );
    }
    computer.finish();
}

/// The usual order: this computer joins the second account first, so the other one comes later as
/// a single change. Its ban ends then, but the person has to pair it again.
#[tokio::test]
async fn a_removal_ends_with_its_account_and_leaves_no_trust() {
    for as_list in [true, false] {
        let computer = Computer::new("account-change-removal");
        let (peer, runtime) = computer.paired();
        let first = computer.sign_in(FIRST);
        assert!(
            computer
                .list(&[row(peer, "in-first", 40, OLD_ADDRESS)], &first)
                .await
        );
        assert!(
            computer
                .remove(&removal(peer, "in-first", Some(41)), &first)
                .await
        );
        assert!(computer.banned(peer) && runtime.admission.is_tombstoned());

        let second = computer.sign_in(SECOND);
        assert!(computer.list(&[], &second).await);
        assert!(computer.banned(peer), "nothing has named the device yet");
        let joined = row(peer, "in-second", 1, NEW_ADDRESS);
        let mut told = computer.shared.store.management_signals.subscribe_pairing();
        told.borrow_and_update();
        if as_list {
            assert!(computer.list(std::slice::from_ref(&joined), &second).await);
        } else {
            computer.change(&joined, &second).await.unwrap();
        }
        assert!(!computer.banned(peer), "list: {as_list}");
        assert!(!runtime.admission.is_tombstoned(), "list: {as_list}");
        assert!(!computer.trusted(peer), "list: {as_list}");
        assert!(!computer.shared.roster.effective_verified(peer));
        assert!(!runtime.admission.effective_verified());
        let path = computer.shared.store.data_dir().join("store.db");
        assert_eq!(
            crate::store::roster_cli_reenrolled_pending(&path).unwrap(),
            [crate::store::ReenrolledPending::RepairRequired {
                peer_pubkey_hex: peer.to_hex()
            }],
            "the person must be told to pair it again"
        );
        let entry = computer.shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(
            entry.reenrollment_enrollment_id.as_deref(),
            Some("in-second")
        );
        assert!(told.has_changed().unwrap(), "watchers must hear of it");
        assert_eq!(computer.addresses(peer), [NEW_ADDRESS]);

        // The vault knows the removal and hears that it's over, once the device is paired again.
        let ended = || {
            let snapshot = computer.shared.store.paired_devices_account_snapshot(true);
            let devices = snapshot.unwrap().devices.into_iter();
            devices
                .filter(|row| row.device.key == peer)
                .find_map(|row| row.ended_removal)
        };
        assert_eq!(ended(), None, "list: {as_list}");
        computer.pair_again(peer).await;
        assert_eq!(ended(), Some(removal(peer, "in-first", Some(41))));
        // The next removal counts, and later takes the place of the older one.
        let mut later = removal(peer, "in-second", Some(2));
        later.issued_at_ms = DecimalString::from(5);
        assert!(computer.remove(&later, &second).await);
        assert_eq!(ended(), None, "list: {as_list}");
        let first = computer.sign_in(FIRST);
        let mut again = row(peer, "in-first-again", 43, OLD_ADDRESS);
        again.reenrolled_after_tombstone = true;
        assert!(computer.list(&[again], &first).await);
        computer.pair_again(peer).await;
        assert_eq!(ended(), Some(later), "list: {as_list}");
        drop(runtime);
        computer.finish();
    }
}

#[tokio::test]
async fn a_device_that_was_not_removed_stays_paired() {
    let computer = Computer::new("account-change-paired");
    let (peer, runtime) = computer.paired();
    let first = computer.sign_in(FIRST);
    // It was removed once and paired again since, so the old removal doesn't count any more.
    assert!(
        computer
            .remove(&removal(peer, "earlier", Some(3)), &first)
            .await
    );
    let mut again = row(peer, "in-first", 40, OLD_ADDRESS);
    again.reenrolled_after_tombstone = true;
    assert!(computer.list(&[again], &first).await);
    computer.pair_again(peer).await;
    assert!(computer.trusted(peer) && !computer.banned(peer));

    let second = computer.sign_in(SECOND);
    assert!(
        computer
            .list(&[row(peer, "in-second", 1, NEW_ADDRESS)], &second)
            .await
    );
    assert!(computer.trusted(peer) && !computer.banned(peer));
    assert!(runtime.admission.effective_verified());
    drop(runtime);
    computer.finish();
}

/// The service numbers removals from 1 in every account, and the store keeps one for each device
/// and number. The first removal in the second account was taken for a contradiction, so it was
/// only held in memory and ended with the next start.
#[tokio::test]
async fn the_first_removal_in_the_second_account_is_stored() {
    let computer = Computer::new("account-change-second-removal");
    let (peer, runtime) = computer.paired();
    let first = computer.sign_in(FIRST);
    assert!(
        computer
            .remove(&removal(peer, "in-first", Some(41)), &first)
            .await
    );
    let second = computer.sign_in(SECOND);
    // The device came and went while this computer was off, so no row ever named it here.
    let removed = removal(peer, "in-second", Some(2));
    assert!(computer.remove(&removed, &second).await);
    assert!(computer.banned(peer) && runtime.admission.is_tombstoned());
    assert_eq!(
        computer.shared.store.rdv_tombstones(peer).unwrap(),
        [removed]
    );

    // It joins once more, with a number far below those of the first account.
    let mut again = row(peer, "in-second-again", 4, NEW_ADDRESS);
    again.reenrolled_after_tombstone = true;
    computer.change(&again, &second).await.unwrap();
    assert!(!computer.banned(peer) && !computer.trusted(peer));
    drop(runtime);
    computer.finish();
}

/// A removal without a supersession generation is for a key that must never come back.
#[tokio::test]
async fn a_permanent_removal_holds_in_every_account() {
    let computer = Computer::new("account-change-permanent");
    let (peer, runtime) = computer.paired();
    let first = computer.sign_in(FIRST);
    let mut ordinary = removal(peer, "in-first", Some(41));
    ordinary.generation = DecimalString::from(2);
    assert!(computer.remove(&ordinary, &first).await);
    let permanent = removal(peer, "in-first", None);
    assert!(computer.remove(&permanent, &first).await);

    let second = computer.sign_in(SECOND);
    for rejoined in [false, true] {
        let mut joined = row(peer, "in-second", 1_000, NEW_ADDRESS);
        joined.reenrolled_after_tombstone = rejoined;
        assert!(computer.list(std::slice::from_ref(&joined), &second).await);
        assert!(computer.banned(peer) && runtime.admission.is_tombstoned());
        computer.change(&joined, &second).await.unwrap();
        assert!(computer.banned(peer) && runtime.admission.is_tombstoned());
    }
    assert_eq!(
        computer.shared.store.rdv_tombstones(peer).unwrap(),
        [permanent],
        "only the ordinary removal belonged to the first account"
    );
    drop(runtime);
    computer.finish();
}

/// The connection of the account this computer left can still deliver something.
#[tokio::test]
async fn a_late_message_of_the_former_account_changes_nothing() {
    let computer = Computer::new("account-change-late");
    let (peer, runtime) = computer.paired();
    let first = computer.sign_in(FIRST);
    assert!(
        computer
            .list(&[row(peer, "in-first", 40, OLD_ADDRESS)], &first)
            .await
    );
    let second = computer.sign_in(SECOND);
    assert!(
        computer
            .list(&[row(peer, "in-second", 1, NEW_ADDRESS)], &second)
            .await
    );
    let untouched = |when: &str| {
        assert_eq!(computer.addresses(peer), [NEW_ADDRESS], "{when}");
        assert!(computer.trusted(peer) && !computer.banned(peer), "{when}");
        assert!(!runtime.admission.is_tombstoned(), "{when}");
        let stored = computer.shared.store.rdv_supersession_for(peer).unwrap();
        assert_eq!(stored.unwrap().superseded_through_generation, 1, "{when}");
    };

    let late = row(peer, "in-first", 50, OLD_ADDRESS);
    assert!(!computer.list(std::slice::from_ref(&late), &first).await);
    untouched("after a list");
    assert!(computer.change(&late, &first).await.is_err());
    untouched("after a change");
    let withdrawn = computer
        .shared
        .store
        .rdv_withdraw_registry_peer_bound(peer, first.as_deref());
    assert!(withdrawn.is_err());
    untouched("after a withdrawal");
    assert!(
        computer
            .remove(&removal(peer, "in-first", Some(51)), &first)
            .await,
        "the former service must not send it again"
    );
    untouched("after a removal");
    drop(runtime);
    computer.finish();
}

/// Only the devices that the new account names move. The first account's removal of another one
/// still counts, and so does everything else that is stored about it.
#[tokio::test]
async fn a_device_that_nothing_names_keeps_its_removal() {
    let computer = Computer::new("account-change-unnamed");
    let first = computer.sign_in(FIRST);
    let [removed, named] = [(); 2].map(|()| DeviceKeypair::generate().unwrap().public());
    let rows = [removed, named].map(|key| row(key, "in-first", 40, OLD_ADDRESS));
    assert!(computer.list(&rows, &first).await);
    assert!(
        computer
            .remove(&removal(removed, "in-first", Some(41)), &first)
            .await
    );

    let second = computer.sign_in(SECOND);
    assert!(
        computer
            .list(&[row(named, "in-second", 1, NEW_ADDRESS)], &second)
            .await
    );
    assert!(computer.banned(removed));
    let stored = computer.shared.store.rdv_supersession_for(removed).unwrap();
    assert_eq!(stored.unwrap().superseded_through_generation, 40);

    // Back in the first account, its numbers still fit.
    let first = computer.sign_in(FIRST);
    assert!(
        computer
            .list(&[row(named, "in-first", 41, OLD_ADDRESS)], &first)
            .await
    );
    assert_eq!(computer.addresses(named), [OLD_ADDRESS]);
    assert!(computer.banned(removed));
    let mut again = row(removed, "in-first-again", 43, NEW_ADDRESS);
    again.reenrolled_after_tombstone = true;
    computer.change(&again, &first).await.unwrap();
    assert!(!computer.banned(removed) && !computer.trusted(removed));
    computer.finish();
}

/// The first account removed the device, the second one named it, and the person paired it again
/// there. Back in the first account that newer pairing holds, and a device that wasn't paired
/// again isn't trusted.
#[tokio::test]
async fn returning_to_the_first_account_brings_no_trust_back() {
    for paired_again in [true, false] {
        let computer = Computer::new("account-change-return");
        let (peer, runtime) = computer.paired();
        let first = computer.sign_in(FIRST);
        assert!(
            computer
                .remove(&removal(peer, "in-first", Some(41)), &first)
                .await
        );
        let second = computer.sign_in(SECOND);
        assert!(
            computer
                .list(&[row(peer, "in-second", 1, NEW_ADDRESS)], &second)
                .await
        );
        if paired_again {
            computer.pair_again(peer).await;
            // The same enrollment arrives again. It doesn't end the new pairing.
            assert!(
                computer
                    .list(&[row(peer, "in-second", 1, NEW_ADDRESS)], &second)
                    .await
            );
        }

        // The first account's list doesn't name a device that it removed.
        let first = computer.sign_in(FIRST);
        assert!(computer.list(&[], &first).await);
        assert_eq!(computer.trusted(peer), paired_again);
        // It joins the first account again. The service says that it was removed there before.
        let mut again = row(peer, "in-first-again", 43, OLD_ADDRESS);
        again.reenrolled_after_tombstone = true;
        assert!(computer.list(&[again], &first).await);
        assert!(!computer.trusted(peer), "paired again: {paired_again}");
        drop(runtime);
        computer.finish();
    }
}

/// A list that can't be stored must not have moved a device halfway.
#[tokio::test]
async fn a_refused_list_moves_no_device() {
    let computer = Computer::new("account-change-atomic");
    let (peer, runtime) = computer.paired();
    let first = computer.sign_in(FIRST);
    assert!(
        computer
            .remove(&removal(peer, "in-first", Some(41)), &first)
            .await
    );
    let second = computer.sign_in(SECOND);
    let other = DeviceKeypair::generate().unwrap().public();
    assert!(
        computer
            .list(&[row(other, "one", 5, NEW_ADDRESS)], &second)
            .await
    );
    let mut told = computer.shared.store.management_signals.subscribe_pairing();
    told.borrow_and_update();

    let rows = [
        row(peer, "in-second", 1, NEW_ADDRESS),
        // The same number for another enrollment of the same account is a contradiction.
        row(other, "two", 5, NEW_ADDRESS),
    ];
    assert!(!computer.list(&rows, &second).await);
    assert!(computer.banned(peer) && runtime.admission.is_tombstoned());
    assert!(
        computer.trusted(peer),
        "the removal bans it, not its roster entry"
    );
    assert!(
        !told.has_changed().unwrap(),
        "nothing changed, so nobody is told"
    );
    drop(runtime);
    computer.finish();
}

const RECORD_LIMIT: u64 = 4;
const EARLIER: &str = "0f0a1c5e-4a3b-4f0e-9d1c-2b7a8c9d0e1f";
const PRESENT: &str = "e5243ff8-6d3d-4a9e-9d3a-2f6e9a1d4b42";
const LATER: &str = "1777d7c4-4245-476a-b5b0-658f375c8df6";

fn change(incarnation: &str, seq: u64) -> EffectRef {
    EffectRef {
        incarnation: incarnation.into(),
        seq,
    }
}

impl Computer {
    /// An app connects with this incarnation of its store.
    fn connected(&self, peer: PublicKey, incarnation: &str) {
        self.shared
            .store
            .ledger_note_attested_incarnation(&peer.fingerprint(), peer, incarnation)
            .unwrap();
    }

    /// Whether this computer starts the change.
    fn takes(&self, peer: PublicKey, change: &EffectRef) -> bool {
        let store = &self.shared.store;
        let fingerprint = peer.fingerprint();
        let limit = RECORD_LIMIT;
        store
            .ledger_admit_typed(
                &fingerprint,
                change,
                10,
                limit,
                1 << 20,
                0,
                None,
                &mut || true,
            )
            .unwrap()
            .committed
    }

    /// How many new changes of this incarnation it takes until it refuses one.
    fn takes_until_full(&self, peer: PublicKey, incarnation: &str, from: u64) -> usize {
        let changes = (from..=from + 2 * RECORD_LIMIT).map(|seq| change(incarnation, seq));
        changes.take_while(|it| self.takes(peer, it)).count()
    }

    fn ends(&self, peer: PublicKey, change: &EffectRef) {
        let store = &self.shared.store;
        store
            .ledger_record(&peer.fingerprint(), change, "response", b"done", false, 0)
            .unwrap();
    }
}

/// How often a device joined an account tells which of its app's changes count
/// towards the limit of its change record: those of an installation that is gone
/// don't. Another account counts that from 1 again, and the two numbers say
/// nothing about each other. This device had no such changes.
#[tokio::test]
async fn the_limit_of_a_devices_change_record_holds_after_an_account_change() {
    let computer = Computer::new("account-change-record");
    let (peer, _runtime) = computer.paired();
    let first = computer.sign_in(FIRST);
    let joined = row(peer, "in-first", 5, OLD_ADDRESS);
    assert!(computer.list(&[joined], &first).await);
    computer.connected(peer, EARLIER);
    for seq in 1..=2 {
        assert!(computer.takes(peer, &change(EARLIER, seq)));
    }

    let second = computer.sign_in(SECOND);
    let joined = row(peer, "in-second", 1, NEW_ADDRESS);
    assert!(computer.list(&[joined], &second).await);
    computer.connected(peer, PRESENT);
    // The two from before go on counting.
    assert_eq!(computer.takes_until_full(peer, PRESENT, 3), 2);
    computer.finish();
}

/// Nobody will confirm the changes of an installation that is gone. If they
/// counted again after the account change, they could lock the device out.
#[tokio::test]
async fn changes_that_no_longer_counted_do_not_count_after_an_account_change() {
    let computer = Computer::new("account-change-stopped");
    let (peer, _runtime) = computer.paired();
    let first = computer.sign_in(FIRST);
    let joined = row(peer, "in-first", 2, OLD_ADDRESS);
    assert!(computer.list(&[joined], &first).await);
    computer.connected(peer, EARLIER);
    assert_eq!(computer.takes_until_full(peer, EARLIER, 1), 4);
    for seq in 1..=3 {
        computer.ends(peer, &change(EARLIER, seq));
    }

    // The device joins again with a new installation. One change of the old one
    // still runs.
    let joined = row(peer, "in-first-again", 5, OLD_ADDRESS);
    assert!(computer.list(&[joined], &first).await);
    computer.connected(peer, PRESENT);
    assert!(computer.takes(peer, &change(PRESENT, 11)));

    let second = computer.sign_in(SECOND);
    let joined = row(peer, "in-second", 1, NEW_ADDRESS);
    assert!(computer.list(&[joined], &second).await);
    computer.connected(peer, LATER);
    let room = RECORD_LIMIT as usize - 1;
    assert_eq!(computer.takes_until_full(peer, LATER, 21), room);

    // The one that still ran ends, and the counters stay right.
    let usage = || {
        let store = &computer.shared.store;
        store.ledger_quota_usage(&peer.fingerprint()).unwrap()
    };
    let before = usage();
    computer.ends(peer, &change(EARLIER, 4));
    assert_eq!(usage(), before);
    // A repeated change of the old installation still doesn't run.
    for seq in 1..=4 {
        assert!(!computer.takes(peer, &change(EARLIER, seq)));
    }

    // The same on the way back to the first account.
    let first = computer.sign_in(FIRST);
    let joined = row(peer, "in-first-later", 9, OLD_ADDRESS);
    assert!(computer.list(&[joined], &first).await);
    assert_eq!(usage(), before);
    computer.finish();
}

/// What `callosum.devices_read` and `callosum.paired_devices_read` say about the device.
fn shown(computer: &Computer, peer: PublicKey) -> (serde_json::Value, bool) {
    let inventory = computer.registry.devices_read().unwrap();
    let trust = inventory["devices"][0]["trust"].clone();
    let paired = computer.registry.paired_devices_read("ckbus").unwrap();
    let paired = serde_json::to_string(&paired.unwrap()).unwrap();
    (trust, paired.contains(&peer.fingerprint()))
}

/// The account removes a device that is paired here, and the removal itself never reaches this
/// computer. Only the next device list shows that the device is gone.
async fn a_missed_removal_ends_trust(label: &str, away: impl AsyncFnOnce(&Computer)) {
    let computer = Computer::new(label);
    let (peer, mut runtime) = computer.paired();
    let first = computer.sign_in(FIRST);
    assert!(
        computer
            .list(&[row(peer, "in-first", 40, OLD_ADDRESS)], &first)
            .await
    );
    assert!(computer.trusted(peer) && runtime.admission.new_session_allowed());
    assert_eq!(shown(&computer, peer), ("verified".into(), true));
    away(&computer).await;
    let first = computer.sign_in(FIRST);
    while runtime.control_rx.try_recv().is_ok() {}
    assert!(computer.list(&[], &first).await);
    assert!(!computer.trusted(peer), "stored");
    assert!(
        !runtime.admission.effective_verified() && !runtime.admission.new_session_allowed(),
        "the removed device can still connect"
    );
    assert!(!computer.shared.roster.effective_verified(peer));
    // The manager of a running session hears of it, and ends the session.
    let told = runtime.control_rx.try_recv();
    assert!(matches!(told, Ok(PeerControl::RosterChanged(entry)) if entry.gone_from_account));
    assert_eq!(shown(&computer, peer), ("tombstoned".into(), false));

    // The next start reads the same from the store, also while the account can't be reached.
    computer
        .shared
        .store
        .record_removed_computer(FIRST.0, unix_now_ms())
        .unwrap();
    drop(runtime);
    let peer_again = peer_for_tombstone_test(peer);
    let runtime = computer
        .registry
        .add_peer_runtime(peer_again, PeerOrigin::StaticProfile);
    assert!(!runtime.admission.new_session_allowed(), "after a start");
    drop(runtime);
    computer.finish();
}

/// This computer had been removed from the account as well. The service sends a removal only to the
/// devices that are in the account at that time.
#[tokio::test]
async fn a_device_removed_while_this_computer_was_removed_is_not_trusted() {
    a_missed_removal_ends_trust("missed-removal-removed", async |computer| {
        computer
            .shared
            .store
            .record_removed_computer(FIRST.0, unix_now_ms())
            .unwrap();
    })
    .await;
}

/// This computer was in another account meanwhile.
#[tokio::test]
async fn a_device_removed_while_this_computer_was_in_another_account_is_not_trusted() {
    a_missed_removal_ends_trust("missed-removal-elsewhere", async |computer| {
        let second = computer.sign_in(SECOND);
        assert!(computer.list(&[], &second).await);
        assert_eq!(computer.registry.shared.roster.entries().len(), 1);
    })
    .await;
}

/// This computer was off for more than 90 days. The service keeps an undelivered removal no longer
/// than that.
#[tokio::test]
async fn a_device_removed_while_this_computer_was_off_for_months_is_not_trusted() {
    a_missed_removal_ends_trust("missed-removal-off", async |_| {}).await;
}

/// The account may list the device again. Under the same enrollment it was never removed, so its
/// pairing holds. A new enrollment needs a new pairing, as after any removal, and so does an
/// account that names the device for the first time.
#[tokio::test]
async fn a_device_that_is_listed_again_keeps_its_pairing_only_under_the_same_enrollment() {
    for (label, as_list, trusted) in [
        ("same", true, true),
        ("same", false, true),
        ("new", true, false),
        ("new", false, false),
        ("other account", true, false),
        ("other account", false, false),
    ] {
        let case = format!("{label}, as a list: {as_list}");
        let computer = Computer::new("listed-again");
        let (peer, runtime) = computer.paired();
        let first = computer.sign_in(FIRST);
        let listed = row(peer, "in-first", 40, OLD_ADDRESS);
        assert!(computer.list(std::slice::from_ref(&listed), &first).await);
        assert!(computer.list(&[], &first).await);
        assert!(!computer.trusted(peer) && !runtime.admission.effective_verified());

        let (back, binding) = match label {
            "same" => (listed, first),
            "new" => {
                let mut again = row(peer, "in-first-again", 42, NEW_ADDRESS);
                again.reenrolled_after_tombstone = true;
                (again, first)
            }
            _ => {
                let second = computer.sign_in(SECOND);
                assert!(computer.list(&[], &second).await);
                (row(peer, "in-second", 1, NEW_ADDRESS), second)
            }
        };
        if as_list {
            assert!(computer.list(&[back], &binding).await);
        } else {
            computer.change(&back, &binding).await.unwrap();
        }
        assert_eq!(computer.trusted(peer), trusted, "{case}");
        assert_eq!(runtime.admission.effective_verified(), trusted, "{case}");
        assert_eq!(runtime.admission.new_session_allowed(), trusted, "{case}");
        let entry = computer.shared.store.roster_entry(peer).unwrap().unwrap();
        assert!(!entry.gone_from_account, "{case}");
        // A device that waits for its pairing can be paired again, and is trusted then.
        computer.pair_again(peer).await;
        assert!(computer.trusted(peer) && runtime.admission.new_session_allowed());
        drop(runtime);
        computer.finish();
    }
}

/// The service sends the removal record and the change of the list as two messages. The change
/// alone has to be enough.
#[tokio::test]
async fn a_change_that_takes_a_device_out_of_the_list_ends_its_access() {
    let computer = Computer::new("removed-change");
    let (peer, mut runtime) = computer.paired();
    let first = computer.sign_in(FIRST);
    assert!(
        computer
            .list(&[row(peer, "in-first", 40, OLD_ADDRESS)], &first)
            .await
    );
    while runtime.control_rx.try_recv().is_ok() {}
    let withdrawn = computer.registry.withdraw_registry_peer(peer, first);
    withdrawn.await.unwrap().unwrap();
    assert!(!computer.trusted(peer) && !computer.banned(peer));
    assert!(!runtime.admission.new_session_allowed());
    let told = runtime.control_rx.try_recv();
    assert!(matches!(told, Ok(PeerControl::RosterChanged(entry)) if entry.gone_from_account));
    // Its task stays and keeps it refused, but nothing may start one from its last row.
    let peers = computer.registry.peers.lock().unwrap();
    assert!(!peers[&peer].withdrawing);
    drop(peers);
    let rows = computer.registry.registry_rows.lock().unwrap();
    assert!(!rows.contains_key(&peer), "the row of a removed device");
    drop(rows);
    drop(runtime);
    computer.finish();
}

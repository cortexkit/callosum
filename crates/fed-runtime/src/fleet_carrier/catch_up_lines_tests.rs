//! A returned computer whose own hub the others use, and what they tell each other about it.

use std::collections::HashSet;

use fed_core::identity::PublicKey;

use super::{
    catch_up_tests::{key, others_signer, Computer, HOME, OTHER_KEY, OWN_HUB, OWN_KEY},
    lanes_tests::{id, until, Guarded, OTHER_GUARD},
    status_vectors_tests::{list, pair_computer, revoke},
    *,
};
use cortexkit_fleet_records::Computers;

const THIRD_KEY: u8 = 3;
const REQUEST: &str = "catch-up.0000000000000000000000000000000a";
const OTHERS_REQUEST: &str = "catch-up.0000000000000000000000000000000b";
pub(super) const ANSWER: &str =
    "catch-up-0000000000000000000000000000000a.0000000000000000000000000000000b";
const OWNERS_ANSWER: &str =
    "catch-up-0000000000000000000000000000000b.0000000000000000000000000000000a";
const THIRDS_ANSWER: &str =
    "catch-up-0000000000000000000000000000000a.0000000000000000000000000000000c";

#[derive(Default)]
pub(super) struct Connected(Mutex<HashSet<[u8; 32]>>);

impl Connected {
    pub(super) fn set(&self, computers: &[u8]) {
        *self.0.lock().unwrap() = computers.iter().map(|&byte| [byte; 32]).collect();
    }
}

impl Connections for Connected {
    fn is_connected(&self, computer: PublicKey) -> bool {
        self.0.lock().unwrap().contains(computer.as_bytes())
    }
}

/// Signs as the other computer.
struct OthersVault;

#[async_trait::async_trait]
impl FleetSigner for OthersVault {
    async fn sign(&self, record: &[u8]) -> Result<FleetSignature, SignError> {
        let signer = Signer::Computer {
            box_id: OTHER.into(),
        };
        let record = Record::decode(record).unwrap();
        let input = records::signing_input(&record, &signer);
        Ok(FleetSignature {
            signature: others_signer().sign(&input).to_bytes().to_vec(),
            signer,
        })
    }
}

impl Computer {
    /// Back in the account, with another computer in it, and its own hub is the one it uses.
    fn returned(connected: &Arc<Connected>) -> Self {
        let mut computer = Computer::new();
        pair_computer(computer.store(), &computer.path(), THIRD, THIRD_KEY, None);
        let carrier = Arc::get_mut(&mut computer.fixture.carrier).unwrap();
        carrier.connections = connected.clone();
        for computer_key in [OTHER_KEY, THIRD_KEY] {
            rusqlite::Connection::open(computer.path())
                .unwrap()
                .execute(
                    "INSERT INTO hub_joined (peer_key_hex) VALUES (?1)",
                    [key(computer_key).to_hex()],
                )
                .unwrap();
        }
        computer.use_own_hub();
        computer.list(&[OTHER_KEY], &[]);
        computer.remove(HOME);
        computer.sign_in(HOME);
        computer.list(&[OTHER_KEY], &[]);
        computer
    }

    /// Another computer that uses the hub of `returned`.
    pub(super) fn joined(returned: &Computer, guarded: Guarded) -> Self {
        Self::joined_as(returned, OTHER, OTHER_KEY, guarded)
    }

    fn joined_as(returned: &Computer, machine: &str, own: u8, guarded: Guarded) -> Self {
        let mut other = Self::in_dir(TestDir::new("catch-up-other"), machine, guarded);
        other.own = own;
        other.know_the_device();
        let store = other.store();
        store.record_public_key(key(own), None).unwrap();
        for (id, byte) in [(SELF, OWN_KEY), (OTHER, OTHER_KEY), (THIRD, THIRD_KEY)] {
            if byte != own {
                pair_computer(store, &other.path(), id, byte, None);
            }
        }
        other.choose(OWN_KEY, Some(OWN_HUB));
        other.fixture.bucket = returned.fixture.bucket.clone();
        let carrier = Arc::get_mut(&mut other.fixture.carrier).unwrap();
        carrier.bucket = Some(returned.fixture.bucket.clone());
        carrier.signer = Some(Arc::new(OthersVault));
        other
    }

    /// It was removed, too, and is back.
    fn go_and_come_back(&self) {
        self.sign_in(HOME);
        self.store()
            .qr_select_vault_credential(true, fed_core::time::now_ms())
            .unwrap();
        self.remove(HOME);
        self.sign_in(HOME);
    }

    /// A revoke for everybody that only this computer has seen.
    fn has_seen(&self, record: &Record) {
        let container = kept_removals_tests::signed(record, &self.device, &self.device);
        self.store()
            .fleet_keep_removals(
                FLEET,
                &[crate::store::FleetRemoval {
                    key: &records::bucket_key(record).unwrap(),
                    hash: &fingerprint(&container),
                    record_digest: None,
                    container: &container,
                    is_checked: true,
                }],
                &[],
            )
            .unwrap();
    }

    pub(super) fn line(&self, line: &str) -> Option<(u64, String)> {
        let line = (FLEET.to_owned(), Bucket::Results, line.to_owned());
        let entries = self.fixture.bucket.entries.lock().unwrap();
        let entry = entries.get(&line)?;
        let value = String::from_utf8(entry.bytes.clone()?).unwrap();
        Some((entry.revision, value))
    }

    fn nonce(&self) -> String {
        let state = self.catching_up().unwrap();
        state["nonce"].as_str().unwrap().to_owned()
    }

    pub(super) fn write_line(&self, line: &str, value: &str) {
        let present = self.line(line).map(|(revision, _)| revision);
        let key = (FLEET.to_owned(), Bucket::Results, line.to_owned());
        let bucket = &self.fixture.bucket;
        let mut entries = bucket.entries.lock().unwrap();
        let last = entries.values().map(|entry| entry.revision).max();
        let entry = BucketEntry {
            key: line.into(),
            revision: last.unwrap_or(0).max(present.unwrap_or(0)) + 1,
            bytes: Some(value.into()),
        };
        entries.insert(key.clone(), entry.clone());
        let _ = bucket.updates.send((key, entry));
    }

    fn revision_of(&self, record: &Record) -> u64 {
        let key = (
            FLEET.to_owned(),
            Bucket::Records,
            records::bucket_key(record).unwrap(),
        );
        self.fixture.bucket.entries.lock().unwrap()[&key].revision
    }
}

fn value(nonce: &str) -> String {
    format!("{{\"nonce\":\"{nonce}\"}}")
}

#[tokio::test(start_paused = true)]
async fn the_returned_computers_own_hub_counts_once_the_others_put_their_records_there() {
    let connected = Arc::<Connected>::default();
    connected.set(&[OTHER_KEY]);
    let mut returned = Computer::returned(&connected);
    returned.start();
    returned.never_told("nobody has answered", 0).await;
    let nonce = returned.nonce();
    assert_eq!(returned.line(REQUEST).unwrap().1, value(&nonce));

    // The other computer has seen one revoke on an earlier hub, and one of its own waits.
    let mut other = Computer::joined(&returned, Guarded::default());
    install_self_key(&other.fixture.carrier, &others_signer());
    let seen = revoke(1, Computers::Fleet, &"9".repeat(32));
    other.has_seen(&seen);
    let queued = revoke(2, Computers::Fleet, &"8".repeat(32));
    let canonical = queued.canonical_bytes().unwrap();
    other
        .store()
        .fleet_queue_revoke(
            FLEET,
            &id(&queued),
            &fingerprint(&canonical),
            ISSUER,
            &canonical,
        )
        .unwrap();
    other.start();
    until("the other computer answers", || {
        returned.line(ANSWER).is_some()
    })
    .await;
    let (answered_at, answer) = returned.line(ANSWER).unwrap();
    assert_eq!(answer, value(&nonce));
    for record in [&seen, &queued] {
        assert!(returned.revision_of(record) < answered_at, "{}", id(record));
    }
    returned.never_told("its guards haven't answered", 0).await;
    assert_eq!(
        returned.line(ANSWER).unwrap().0,
        answered_at,
        "a nonce is answered once"
    );
    returned.answer(&seen).await;
    returned.answer(&queued).await;
    returned
        .told_again("the others' records are answered", 0)
        .await;
    returned.is_done().await;
    until("both lines are gone", || {
        returned.line(REQUEST).is_none() && returned.line(ANSWER).is_none()
    })
    .await;
    returned.stop().await;
    other.stop().await;
}

/// The other computer still has two revokes of its own to publish. One is on the hub
/// already, and its vault doesn't know the other one any more.
#[tokio::test(start_paused = true)]
async fn revokes_that_the_vault_signs_no_more_dont_hold_up_a_returned_computer() {
    use super::deny_tests::ScriptedVault;

    let connected = Arc::<Connected>::default();
    connected.set(&[OTHER_KEY]);
    let mut returned = Computer::returned(&connected);
    returned.start();
    until("it asks", || returned.line(REQUEST).is_some()).await;

    let mut other = Computer::joined(&returned, Guarded::default());
    install_self_key(&other.fixture.carrier, &others_signer());
    let [on_hub, lost] = [1, 2].map(|id| revoke(id, Computers::Fleet, &"9".repeat(32)));
    let canonical = on_hub.canonical_bytes().unwrap();
    let signed = OthersVault.sign(&canonical).await.unwrap();
    let container =
        records::encode_container(&on_hub, &signed.signer, &signed.signature, None).unwrap();
    let key = records::bucket_key(&on_hub).unwrap();
    other
        .fixture
        .bucket
        .create_or_same(FLEET, Bucket::Records, &key, container)
        .await
        .unwrap();
    for record in [&on_hub, &lost] {
        let canonical = record.canonical_bytes().unwrap();
        other
            .store()
            .fleet_queue_revoke(
                FLEET,
                &id(record),
                &fingerprint(&canonical),
                ISSUER,
                &canonical,
            )
            .unwrap();
    }
    let vault = ScriptedVault::new(Some("revoke_not_requested"));
    Arc::get_mut(&mut other.fixture.carrier).unwrap().signer = Some(vault);
    other.start();
    until("the other computer answers", || {
        returned.line(ANSWER).is_some()
    })
    .await;
    let row = |record: &Record| {
        let digest = record.canonical_digest().unwrap();
        let store = other.store();
        store
            .fleet_local_record(FLEET, &id(record), &digest)
            .unwrap()
    };
    assert!(row(&on_hub).is_none());
    assert_eq!(
        row(&lost).unwrap().refused.as_deref(),
        Some("revoke_not_requested")
    );
    returned.stop().await;
    other.stop().await;
}

#[tokio::test(start_paused = true)]
async fn only_a_full_set_of_answers_to_this_return_counts() {
    let connected = Arc::<Connected>::default();
    connected.set(&[OTHER_KEY, THIRD_KEY]);
    let mut returned = Computer::returned(&connected);
    let nonce = returned.nonce();
    let stale = "5".repeat(32);
    returned.write_line(REQUEST, &value(&stale));
    returned.write_line(ANSWER, &value(&stale));
    returned.write_line(THIRDS_ANSWER, &value(&stale));
    returned.start();
    returned
        .never_told("these answer an earlier return", 0)
        .await;
    assert_eq!(returned.line(REQUEST).unwrap().1, value(&nonce));

    // Other forms, and computers that aren't paired here.
    let own = &REQUEST["catch-up.".len()..];
    let stranger = "f".repeat(32);
    connected.set(&[]);
    for (line, value) in [
        (ANSWER.to_owned(), format!("{{\"nonce\": \"{nonce}\"}}")),
        (ANSWER.to_owned(), nonce.clone()),
        (format!("{ANSWER}.x"), value(&nonce)),
        (ANSWER.to_uppercase(), value(&nonce)),
        (format!("catch-up-{own}.{stranger}"), value(&nonce)),
        (format!("catch-up-{stranger}.{OTHER}"), value(&nonce)),
        (format!("catch-up-{own}.{own}"), value(&nonce)),
    ] {
        returned.write_line(&line, &value);
    }
    returned.never_told("none of these is an answer", 0).await;

    connected.set(&[OTHER_KEY, THIRD_KEY]);
    returned.write_line(ANSWER, &value(&nonce));
    returned
        .never_told("a second connected computer hasn't answered", 0)
        .await;
    // A computer that is off isn't waited for.
    connected.set(&[OTHER_KEY]);
    returned
        .told_again("everybody who is there has answered", 0)
        .await;
    returned.is_done().await;
    returned.stop().await;
}

/// Only the third computer answers, and it wasn't in the account together with this one: it
/// joined while this one was out, and knows nothing of what the other one took away then. This
/// computer can't tell by a time, because it may have been off when it was removed.
#[tokio::test(start_paused = true)]
async fn a_computer_that_joined_meanwhile_is_no_witness() {
    let connected = Arc::<Connected>::default();
    let mut returned = Computer::returned(&connected);
    returned.list(&[OTHER_KEY, THIRD_KEY], &[]);
    returned.start();
    returned.write_line(THIRDS_ANSWER, &value(&returned.nonce()));
    returned
        .never_told("the only answer is from a new computer", 0)
        .await;
    // By a second removal it has been there together with this one, but not since the first.
    returned.remove(HOME);
    returned.sign_in(HOME);
    returned.list(&[OTHER_KEY, THIRD_KEY], &[]);
    returned.write_line(THIRDS_ANSWER, &value(&returned.nonce()));
    returned
        .never_told("this computer never caught up after the first removal", 0)
        .await;
    // Nobody can know more than all of them.
    returned.write_line(ANSWER, &value(&returned.nonce()));
    returned.told_again("everybody has answered", 0).await;
    returned.is_done().await;
    returned.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_witness_is_known_by_its_enrollment() {
    let connected = Arc::<Connected>::default();
    for joined_again in [false, true] {
        let mut returned = Computer::returned(&connected);
        let again: &[u8] = if joined_again { &[OTHER_KEY] } else { &[] };
        returned.list_after_joining_again(&[OTHER_KEY, THIRD_KEY], &[], again);
        // Another name says nothing about where it was.
        rusqlite::Connection::open(returned.path())
            .unwrap()
            .execute(
                "UPDATE rdv_registry_platform SET registry_name = 'A new name'
                 WHERE peer_pubkey_hex = ?1",
                [key(OTHER_KEY).to_hex()],
            )
            .unwrap();
        returned.start();
        returned.write_line(ANSWER, &value(&returned.nonce()));
        if joined_again {
            returned
                .never_told("it was out of the account as well", 0)
                .await;
        } else {
            returned.told_again("it was there all the time", 0).await;
        }
        returned.stop().await;
    }
}

/// An answer that comes later speaks for records that an earlier cut can't have.
#[test]
fn a_cut_counts_only_if_it_began_after_every_answer() {
    let connected = Arc::<Connected>::default();
    connected.set(&[OTHER_KEY]);
    let returned = Computer::returned(&connected);
    let carrier = &returned.fixture.carrier;
    let link = returned.fixture.bucket.link.lock().unwrap().clone();
    assert_eq!(link.hub.as_deref(), Some(OWN_HUB));
    let nonce = returned.nonce();
    let mut entries = Vec::new();
    let lines = catch_up::LinesWatch::new(carrier, Some(link.clone()), &mut entries);
    let answer = |line: &str| {
        let mut batch = vec![BucketEntry {
            key: line.into(),
            revision: 1,
            bytes: Some(value(&nonce).into_bytes()),
        }];
        lines.follow(&mut batch);
        assert!(batch.is_empty(), "a line isn't a result");
        carrier.footing(Some(link.clone())).unwrap()
    };
    let none = carrier.footing(Some(link.clone())).unwrap();
    let one = answer(ANSWER);
    assert!(none.carries(&none) && !none.allows_caught_up(&none));
    assert!(!none.carries(&one) && !none.allows_caught_up(&one));
    assert!(one.carries(&one) && one.allows_caught_up(&one));
    // Another computer comes, and then answers: the cut from before can't have its records.
    connected.set(&[OTHER_KEY, THIRD_KEY]);
    let missing = carrier.footing(Some(link.clone())).unwrap();
    assert!(!one.allows_caught_up(&missing));
    let both = answer(THIRDS_ANSWER);
    assert!(!one.carries(&both) && !one.allows_caught_up(&both));
    assert!(both.allows_caught_up(&both));
    // What another computer says about its service is a line, too, but it changes nothing here.
    let mut wanted = carrier.records_wanted.subscribe();
    assert_eq!(answer("reads.0000000000000000000000000000000b"), both);
    assert!(!wanted.has_changed().unwrap());
    wanted.borrow_and_update();
    // An answer that was read over another link says nothing.
    let mut next = link.clone();
    next.number += 1;
    assert_eq!(carrier.footing(Some(next)).unwrap().answers, None);
}

#[tokio::test(start_paused = true)]
async fn a_pass_that_isnt_complete_answers_nothing() {
    let connected = Arc::<Connected>::default();
    let mut returned = Computer::returned(&connected);
    returned.start();
    until("it asks", || returned.line(REQUEST).is_some()).await;
    // One guard doesn't say what it holds.
    let guarded = Guarded {
        hung: BTreeSet::from([ISSUER]),
        ..Guarded::default()
    };
    let mut other = Computer::joined(&returned, guarded);
    other.start();
    returned.never_told("a guard there doesn't answer", 0).await;
    assert!(returned.line(ANSWER).is_none());
    other.stop().await;

    returned.stop().await;
}

/// Two computers were removed and are back, and use the hub of one of them. The third one may be
/// the only one that knows what was taken away meanwhile.
async fn two_that_were_away(connected: &Arc<Connected>, third: &[u8]) -> (Computer, Computer) {
    connected.set(&[OTHER_KEY]);
    let mut returned = Computer::returned(connected);
    let mut other = Computer::joined(&returned, Guarded::default());
    other.go_and_come_back();
    list_everywhere(&returned, &other, third);
    returned.start();
    other.start();
    until("both ask, and answer each other", || {
        [REQUEST, OTHERS_REQUEST, ANSWER, OWNERS_ANSWER]
            .iter()
            .all(|line| returned.line(line).is_some())
    })
    .await;
    for (request, answer) in [(OTHERS_REQUEST, ANSWER), (REQUEST, OWNERS_ANSWER)] {
        assert!(
            returned.line(request).unwrap().0 < returned.line(answer).unwrap().0,
            "an answer never stands there without its writer's own line"
        );
    }
    (returned, other)
}

fn list_everywhere(returned: &Computer, other: &Computer, third: &[u8]) {
    returned.list(&[&[OTHER_KEY], third].concat(), &[]);
    other.list(&[&[OWN_KEY], third].concat(), &[]);
}

async fn both_end(mut returned: Computer, mut other: Computer) {
    returned
        .told_again("the owner of the hub has everything", 0)
        .await;
    returned.is_done().await;
    other.told_again("the other one has, too", 0).await;
    other.is_done().await;
    until("no line is left", || {
        [REQUEST, OTHERS_REQUEST, ANSWER, OWNERS_ANSWER]
            .iter()
            .all(|line| returned.line(line).is_none())
    })
    .await;
    returned.stop().await;
    other.stop().await;
}

#[tokio::test(start_paused = true)]
async fn two_computers_that_were_away_wait_for_the_one_that_wasnt() {
    let connected = Arc::<Connected>::default();
    let (returned, other) = two_that_were_away(&connected, &[THIRD_KEY]).await;
    returned.never_told("the third computer is off", 0).await;
    assert_eq!(other.times_told(), 0, "it reads an old hub");

    let taken_away = revoke(1, Computers::Fleet, &"9".repeat(32));
    let mut third = Computer::joined_as(&returned, THIRD, THIRD_KEY, Guarded::default());
    third.has_seen(&taken_away);
    connected.set(&[OTHER_KEY, THIRD_KEY]);
    third.start();
    until("the third computer answers", || {
        returned.line(THIRDS_ANSWER).is_some()
    })
    .await;
    returned.never_told("its guards haven't answered", 0).await;
    assert_eq!(other.times_told(), 0);
    returned.answer(&taken_away).await;
    other.answer(&taken_away).await;
    both_end(returned, other).await;
    third.stop().await;
}

#[tokio::test(start_paused = true)]
async fn two_computers_that_were_away_go_on_without_a_third_one_that_is_removed() {
    let connected = Arc::<Connected>::default();
    let (returned, other) = two_that_were_away(&connected, &[THIRD_KEY]).await;
    returned.never_told("the third computer is off", 0).await;
    assert_eq!(other.times_told(), 0);
    list_everywhere(&returned, &other, &[]);
    both_end(returned, other).await;
}

/// Two computers were away and have heard from each other. The other one has kept a revoke that
/// the hub lacks, and puts it there last. `guarded` are its guards.
async fn a_revoke_put_back_late(guarded: Guarded) -> (Computer, Computer, Record) {
    let connected = Arc::<Connected>::default();
    connected.set(&[OTHER_KEY]);
    let mut returned = Computer::returned(&connected);
    let mut other = Computer::joined(&returned, guarded);
    other.go_and_come_back();
    list_everywhere(&returned, &other, &[]);
    let taken_away = revoke(1, Computers::Fleet, &"9".repeat(32));
    other.has_seen(&taken_away);
    let held_back = other.fixture.carrier.clone();
    held_back.removals_held_back.send_replace(true);
    returned.start();
    other.start();
    until("the owner of the hub answers", || {
        returned.line(OWNERS_ANSWER).is_some()
    })
    .await;
    other.never_told("the hub lacks its revoke", 0).await;
    held_back.removals_held_back.send_replace(false);
    (returned, other, taken_away)
}

#[tokio::test(start_paused = true)]
async fn computers_that_were_all_away_end_with_the_records_of_all_of_them() {
    let (returned, other, taken_away) = a_revoke_put_back_late(Guarded::default()).await;
    // Both have to hand it to the guard that it is for before they say "caught up" to that one.
    returned.never_told("its guards haven't answered", 0).await;
    assert_eq!(other.times_told(), 0);
    for computer in [&returned, &other] {
        assert!(computer
            .guarded
            .delivered(ISSUER)
            .contains(&id(&taken_away)));
        assert!(!computer.guarded.caught_up(ISSUER));
    }
    returned.answer(&taken_away).await;
    other.answer(&taken_away).await;
    both_end(returned, other).await;
}

#[tokio::test(start_paused = true)]
async fn a_guard_that_refuses_a_revoke_that_was_put_back_isnt_caught_up() {
    let guarded = Guarded {
        refuses_records: BTreeSet::from([ISSUER]),
        ..Guarded::default()
    };
    let (mut returned, mut other, taken_away) = a_revoke_put_back_late(guarded).await;
    other.never_told("a guard hasn't taken the revoke", 0).await;
    let guarded = &other.guarded;
    assert!(guarded.delivered(ISSUER).contains(&id(&taken_away)));
    assert!(!guarded.caught_up(ISSUER));
    assert!(guarded.caught_up(OTHER_GUARD), "the revoke isn't for it");
    returned.stop().await;
    other.stop().await;
}

/// Its old answer speaks for less than it knows since it caught up on another hub.
#[tokio::test(start_paused = true)]
async fn a_computer_that_caught_up_elsewhere_answers_again() {
    let connected = Arc::<Connected>::default();
    let (mut returned, mut other) = two_that_were_away(&connected, &[THIRD_KEY]).await;
    let (first, _) = returned.line(ANSWER).unwrap();
    let nonce = other.nonce();
    other.store().finish_catching_up(&nonce).unwrap();
    let learned = revoke(1, Computers::Fleet, &"9".repeat(32));
    other.has_seen(&learned);
    other.fixture.carrier.lines_wanted.notify_one();
    until("it answers as one that isn't away", || {
        returned.line(OTHERS_REQUEST).is_none()
            && returned.line(ANSWER).is_some_and(|(at, _)| at > first)
    })
    .await;
    assert!(returned.revision_of(&learned) < returned.line(ANSWER).unwrap().0);
    returned.answer(&learned).await;
    returned.told_again("a witness has answered", 0).await;
    returned.stop().await;
    other.stop().await;
}

#[tokio::test(start_paused = true)]
async fn the_lines_go_when_a_new_removal_ends_the_catching_up() {
    let connected = Arc::<Connected>::default();
    connected.set(&[OTHER_KEY]);
    let mut returned = Computer::returned(&connected);
    let mut other = Computer::joined(&returned, Guarded::default());
    let pending = revoke(1, list(&[SELF]), &"9".repeat(32));
    returned.stage(&pending);
    returned.start();
    other.start();
    until("the other computer answers", || {
        returned.line(ANSWER).is_some()
    })
    .await;
    returned.remove(HOME);
    until("both lines are gone", || {
        returned.line(REQUEST).is_none() && returned.line(ANSWER).is_none()
    })
    .await;
    assert_eq!(returned.times_told(), 0);

    // The next return has its own nonce, and gets its own answer.
    returned.sign_in(HOME);
    let nonce = returned.nonce();
    until("the new nonce is answered", || {
        returned
            .line(ANSWER)
            .is_some_and(|(_, line)| line == value(&nonce))
    })
    .await;
    returned.stop().await;
    other.stop().await;
}

/// A Callosum from before these lines gives every entry to `Results::observe`.
#[test]
fn a_reader_of_results_passes_over_the_lines() {
    let fixture = Fixture::new();
    let lease = fixture.carrier.active().unwrap();
    let mut results = Results::default();
    for line in [REQUEST, ANSWER, "reads.0000000000000000000000000000000b"] {
        let entry = BucketEntry {
            key: line.into(),
            revision: 1,
            bytes: Some(value(&"5".repeat(32)).into_bytes()),
        };
        results.observe(&lease, &FleetKeyBook::default(), entry);
    }
    assert!(results.is_empty());
}

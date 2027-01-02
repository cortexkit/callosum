use super::*;
use crate::store::{
    introduce_test_support::{key, machine, Rig as StoreRig},
    PairingAllows,
};
use fed_core::{
    frame::{parse_header, FedHeader},
    identity::DeviceKeypair,
    session::{exchange_hello, HelloParams, SessionDriver, SessionEvent},
    transport::{initiate, respond},
};
use serde_json::Value;
use std::path::Path;
use tokio::{sync::mpsc, task::JoinHandle, time::timeout};

const WAIT: Duration = Duration::from_secs(30);
/// Long enough for a wrong step to show. A wait for something that must not
/// happen.
const QUIET: Duration = Duration::from_millis(300);
const BOTH: PairingAllows = PairingAllows {
    remote_pairing: true,
    introductions: true,
};

/// Answers this computer's questions, or leaves them open.
#[derive(Default)]
struct Person {
    asked: Mutex<Vec<ReceivedId>>,
    answer: Mutex<Option<Asked>>,
}

#[async_trait::async_trait]
impl Ask for Person {
    async fn ask(&self, at: ReceivedId) -> Asked {
        self.asked.lock().unwrap().push(at);
        loop {
            if let Some(answer) = *self.answer.lock().unwrap() {
                return answer;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

impl Person {
    fn count(&self) -> usize {
        self.asked.lock().unwrap().len()
    }

    fn says(&self, answer: Option<Asked>) {
        *self.answer.lock().unwrap() = answer;
    }
}

/// One of the three computers: its store, and the part of Callosum that
/// introduces.
struct Node {
    rig: StoreRig,
    keypair: DeviceKeypair,
    hub: Arc<RemotePairHub>,
    person: Arc<Person>,
    shutdown: CancellationToken,
}

impl Node {
    fn new(seed: u8, account: &[PublicKey]) -> Self {
        let keypair = keypair(seed);
        let mut rig = StoreRig::new(
            &account
                .iter()
                .copied()
                .filter(|key| *key != keypair.public())
                .collect::<Vec<_>>(),
        );
        rig.fixture.local = Arc::new(keypair.clone());
        let person = Arc::new(Person::default());
        let (hub, shutdown) = start(&rig, &keypair, &person);
        Self {
            rig,
            keypair,
            hub,
            person,
            shutdown,
        }
    }

    fn key(&self) -> PublicKey {
        self.keypair.public()
    }

    /// Stop the program and start it again: only the store is left.
    fn restart(&mut self) {
        self.shutdown.cancel();
        (self.hub, self.shutdown) = start(&self.rig, &self.keypair, &self.person);
    }

    /// Stop the program and leave its parts without the task that sends, so
    /// that a test decides what is stored.
    fn idle(&mut self) {
        self.shutdown.cancel();
        self.hub = RemotePairHub::new(Arc::clone(&self.rig.fixture.store));
        self.shutdown = CancellationToken::new();
        self.hub.configure(CpairConfig {
            keypair: Arc::new(self.keypair.clone()),
            relay_control: None,
            shutdown: self.shutdown.clone(),
        });
    }

    fn paired(&self, other: &Node) -> bool {
        self.rig.paired(other.key())
    }

    fn made(&self) -> Made {
        self.rig
            .store()
            .introductions_made(fed_core::time::now_ms())
            .unwrap()
            .remove(0)
    }

    fn missing(&self) -> Vec<MissingLink> {
        self.hub
            .missing_links(|key| crate::lock_poison::lock(&self.hub.controls).contains_key(&key))
            .unwrap()
    }
}

fn keypair(seed: u8) -> DeviceKeypair {
    let mut bytes = [seed; 65];
    bytes[0] = 1;
    DeviceKeypair::from_secret_bytes(&bytes).unwrap()
}

fn start(
    rig: &StoreRig,
    keypair: &DeviceKeypair,
    person: &Arc<Person>,
) -> (Arc<RemotePairHub>, CancellationToken) {
    let shutdown = CancellationToken::new();
    let hub = RemotePairHub::new(Arc::clone(&rig.fixture.store));
    hub.configure(CpairConfig {
        keypair: Arc::new(keypair.clone()),
        relay_control: None,
        shutdown: shutdown.clone(),
    });
    hub.start_introductions_with(
        Arc::clone(person) as Arc<dyn Ask>,
        Box::new(|| Box::pin(std::future::pending())),
    );
    (hub, shutdown)
}

/// An ordinary session between two computers, with everything that either hub
/// sends delivered to the other.
struct Link {
    ended: [CancellationToken; 2],
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Link {
    fn drop(&mut self) {
        for ended in &self.ended {
            ended.cancel();
        }
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn connect(a: &Node, b: &Node) -> Link {
    connect_versions(a, b, true).await
}

async fn connect_versions(a: &Node, b: &Node, both_know: bool) -> Link {
    connect_offers(
        a,
        b,
        if both_know {
            &[frames::FEATURE, frames::ADDED_FEATURE]
        } else {
            &[]
        },
    )
    .await
}

async fn connect_offers(a: &Node, b: &Node, b_offers: &[&str]) -> Link {
    let (mut sa, mut sb) = tokio::io::duplex(1 << 16);
    let pinned = [b.key()];
    let (na, nb) = tokio::join!(
        respond(&mut sa, Arc::new(Arc::new(a.keypair.clone())), &pinned),
        initiate(&mut sb, Arc::new(b.keypair.clone()), a.key()),
    );
    let (mut na, mut nb) = (na.unwrap(), nb.unwrap());
    let session = na.handshake_hash();
    let hello = |features: &[&str]| HelloParams {
        features: features.iter().map(|name| (*name).to_owned()).collect(),
        max_subscriptions: 16,
        max_body_bytes: 16_384,
        max_in_flight: 16,
        keepalive_interval_ms: 60_000,
        incarnation: uuid::Uuid::new_v4().to_string(),
        ledger_epoch: uuid::Uuid::new_v4().to_string(),
        device_name: "computer".into(),
        connection_attempt_id: None,
        quantum_safe_link: true,
        app_version: None,
    };
    let pa = hello(&[frames::FEATURE, frames::ADDED_FEATURE]);
    let pb = hello(b_offers);
    let (ha, hb) = tokio::join!(
        exchange_hello(&mut sa, &mut na, &pa),
        exchange_hello(&mut sb, &mut nb, &pb),
    );
    let (ha, hb) = (ha.unwrap(), hb.unwrap());
    let introduce = ha.peer_supports_introductions();
    let introduce_added = ha.peer_supports_introduction_added();
    assert_eq!(introduce, b_offers.contains(&frames::FEATURE));
    let (mut da, handle_a, mut events_a) = SessionDriver::new(sa, na, ha, pa);
    let (mut db, handle_b, mut events_b) = SessionDriver::new(sb, nb, hb, pb);
    let control = |node: &Node, peer: &Node, handle, rotate| Control {
        key: peer.key(),
        name: "computer".into(),
        generation: node.rig.generation(peer.key()),
        session,
        handle,
        ended: CancellationToken::new(),
        unanswered_open: Arc::default(),
        ambiguous_open: Arc::default(),
        last_opened: Arc::default(),
        batch_device: None,
        remote_pair: false,
        approval_key: false,
        rsa_approval_key: false,
        own_app_key: false,
        our_app: None,
        own_app_heard: Default::default(),
        introduce,
        introduce_added,
        rotate: Some(rotate),
    };
    let ca = control(a, b, handle_a, da.rekey_trigger());
    let cb = control(b, a, handle_b, db.rekey_trigger());
    ca.observe_driver(&mut da);
    cb.observe_driver(&mut db);
    let pump = |hub: Arc<RemotePairHub>, control: Control, frame| async move {
        if let SessionEvent::Frame(frame) = frame {
            if let FedHeader::Introduce(frame) = frame.header {
                assert!(hub.introduction_frame(&control, frame).await);
            }
        }
    };
    let tasks = vec![
        tokio::spawn(async move {
            da.run().await;
        }),
        tokio::spawn(async move {
            db.run().await;
        }),
        tokio::spawn({
            let (hub, control) = (Arc::clone(&a.hub), ca.clone());
            async move {
                while let Some(event) = events_a.recv().await {
                    pump(Arc::clone(&hub), control.clone(), event).await;
                }
            }
        }),
        tokio::spawn({
            let (hub, control) = (Arc::clone(&b.hub), cb.clone());
            async move {
                while let Some(event) = events_b.recv().await {
                    pump(Arc::clone(&hub), control.clone(), event).await;
                }
            }
        }),
    ];
    let ended = [ca.ended.clone(), cb.ended.clone()];
    assert!(a.hub.register(ca));
    assert!(b.hub.register(cb));
    Link { ended, tasks }
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let reached = timeout(WAIT, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(reached.is_ok(), "never happened: {what}");
}

/// A is paired by code with B and with C, and B and C on their sides with A.
/// They let A introduce computers if `b_allows` or `c_allows`.
fn star(b_allows: bool, c_allows: bool) -> [Node; 3] {
    let keys = [0x20, 0x40, 0x60].map(|seed| keypair(seed).public());
    let nodes = [0x20, 0x40, 0x60].map(|seed| Node::new(seed, &keys));
    let [a, b, c] = &nodes;
    let allows = |yes| if yes { BOTH } else { PairingAllows::default() };
    b.rig
        .pair_by_code(a.key(), &machine(0xa0), allows(b_allows));
    c.rig
        .pair_by_code(a.key(), &machine(0xa0), allows(c_allows));
    a.rig
        .pair_by_code(b.key(), &machine(0xb0), PairingAllows::default());
    a.rig
        .pair_by_code(c.key(), &machine(0xc0), PairingAllows::default());
    nodes
}

fn waiting(made: &Node, word: &'static str, on: &Node) -> bool {
    let missing = made.missing();
    missing.len() == 1
        && missing[0].state == "waiting"
        && missing[0].waiting_for == Some(word)
        && missing[0].on.as_deref() == Some(&on.key().fingerprint())
}

#[tokio::test]
async fn a_new_computer_is_paired_with_the_others_without_a_question() {
    let [a, b, c] = star(true, true);
    assert!(waiting(&a, "connection", &b) || waiting(&a, "connection", &c));
    let _ab = connect(&a, &b).await;
    until("B agrees", || {
        a.made()
            .sides()
            .iter()
            .any(|(side, _)| side.state == Some(State::Accepted))
    })
    .await;
    // C is away, possibly for days: B stays unpaired so long.
    tokio::time::sleep(QUIET).await;
    assert!(!b.paired(&c) && !a.made().committed);
    assert!(waiting(&a, "connection", &c), "{:?}", a.missing());

    let _ac = connect(&a, &c).await;
    until("both are paired", || b.paired(&c) && c.paired(&b)).await;
    until("A knows", || a.made().ended == Some(MadeEnd::Paired)).await;
    until("the page has no gap", || a.missing().is_empty()).await;
    assert_eq!(b.person.count() + c.person.count(), 0);
    let introduced = b.rig.store().introduced_computers().unwrap();
    assert_eq!(
        introduced[c.key().as_bytes()].fingerprint,
        a.key().fingerprint()
    );
}

/// Keeps the titles of the notices that a computer posts.
struct Notices(mpsc::UnboundedSender<String>);

#[async_trait::async_trait]
impl crate::config_consent::ModuleService for Notices {
    async fn call(
        &self,
        method: &str,
        params: Value,
        _: Duration,
    ) -> Result<Value, crate::config_consent::ServiceError> {
        assert_eq!(method, "notice.post");
        self.0
            .send(params["title"].as_str().unwrap().to_owned())
            .unwrap();
        Ok(json!({}))
    }
}

fn notices_of(node: &Node) -> mpsc::UnboundedReceiver<String> {
    let (send, receive) = mpsc::unbounded_channel();
    assert!(node.hub.notices.set(Arc::new(Notices(send))).is_ok());
    receive
}

/// The enrollments of a computer that joined the account and of one that joined
/// five seconds after it.
const EARLIER: &str = "01JGFJJZ00AAAAAAAAAAAAAAAA";
const LATER: &str = "01JGFJK3W8AAAAAAAAAAAAAAAA";

/// Tell `node` when it joined the account itself and when `other` did.
fn joined(node: &Node, own: &str, other: &Node, others: &str) {
    node.rig
        .register(other.key(), "macos", r#"["fed-serve"]"#, others);
    node.rig
        .store()
        .set_enrollment_field(
            crate::pair_join::RESULT_FIELD,
            &json!({"enrollment_id": own, "account": "account-a", "state": "active"}),
        )
        .unwrap();
}

/// B is new, and A pairs it with C, all within ten minutes. The person at B has
/// read that C follows. C says that B was added, although its own pairing with A
/// is just as fresh.
#[tokio::test]
async fn every_computer_but_the_new_one_tells_of_the_added_computer() {
    // Without the join times nobody knows which one is new, so both tell.
    for known in [true, false] {
        let [a, b, c] = star(true, true);
        if known {
            joined(&b, LATER, &c, EARLIER);
            joined(&c, EARLIER, &b, LATER);
        }
        let (mut at_b, mut at_c) = (notices_of(&b), notices_of(&c));
        let _ab = connect(&a, &b).await;
        let _ac = connect(&a, &c).await;
        let title = timeout(WAIT, at_c.recv()).await.unwrap().unwrap();
        assert!(
            title.contains("is now paired with this computer, through"),
            "{title}"
        );
        until("both are paired", || b.paired(&c) && c.paired(&b)).await;
        if known {
            tokio::time::sleep(QUIET).await;
            assert!(at_b.try_recv().is_err());
        } else {
            assert!(timeout(WAIT, at_b.recv()).await.unwrap().is_some());
        }
    }
}

/// B was paired with A first, and then A gets C. B tells of it, although it joined
/// the account after C: when it was paired, A didn't have C.
#[tokio::test]
async fn a_computer_that_was_paired_first_tells_of_the_next_one() {
    let keys = [0x20, 0x40, 0x60].map(|seed| keypair(seed).public());
    let [a, b, c] = [0x20, 0x40, 0x60].map(|seed| Node::new(seed, &keys));
    joined(&b, LATER, &c, EARLIER);
    b.rig.pair_by_code(a.key(), &machine(0xa0), BOTH);
    a.rig
        .pair_by_code(b.key(), &machine(0xb0), PairingAllows::default());
    let mut at_b = notices_of(&b);
    let _ab = connect(&a, &b).await;
    until("B knows A's computers", || {
        !b.hub.introductions.lock().first_links.is_empty()
    })
    .await;

    c.rig.pair_by_code(a.key(), &machine(0xa0), BOTH);
    a.rig
        .pair_by_code(c.key(), &machine(0xc0), PairingAllows::default());
    let _ac = connect(&a, &c).await;
    let title = timeout(WAIT, at_b.recv()).await.unwrap().unwrap();
    assert!(
        title.contains("is now paired with this computer, through"),
        "{title}"
    );
    assert!(b.paired(&c));
}

#[tokio::test]
async fn without_the_permission_the_person_there_decides() {
    let [a, b, c] = star(false, true);
    let _ab = connect(&a, &b).await;
    let _ac = connect(&a, &c).await;
    until("B asks", || b.person.count() == 1).await;
    until("the page says so", || waiting(&a, "person", &b)).await;
    assert!(!c.paired(&b));
    b.person.says(Some(Asked::Yes));
    until("both are paired", || b.paired(&c) && c.paired(&b)).await;
    assert_eq!(b.person.count(), 1);
}

#[tokio::test]
async fn a_no_ends_it_on_both_sides_and_the_page_says_why() {
    let [a, b, c] = star(false, true);
    b.person.says(Some(Asked::No));
    let _ab = connect(&a, &b).await;
    let _ac = connect(&a, &c).await;
    let expected = |missing: &[MissingLink]| {
        missing.len() == 1
            && missing[0].state == "refused"
            && missing[0].reason == Some("declined")
            && missing[0].on.as_deref() == Some(&b.key().fingerprint())
    };
    until("the page says declined", || expected(&a.missing())).await;
    until("C was told to stop", || {
        a.made()
            .sides()
            .iter()
            .all(|(side, _)| matches!(side.state, Some(State::Refused(_))))
    })
    .await;
    assert!(expected(&a.missing()), "the first refusal stays the reason");
    assert!(!b.paired(&c) && !c.paired(&b));

    // Only a person's press starts it again, and then B asks, whatever A may.
    let (left, right) = (b.key(), c.key());
    a.rig
        .store()
        .introduction_make(left, right, fed_core::time::now_ms())
        .unwrap()
        .unwrap();
    b.person.says(Some(Asked::Yes));
    until("paired after all", || b.paired(&c) && c.paired(&b)).await;
    assert_eq!(b.person.count(), 2);
}

#[tokio::test]
async fn a_restart_of_any_computer_at_any_step_loses_nothing() {
    for who in 0..3 {
        for step in 0..3 {
            let mut nodes = star(false, true);
            let what = format!("computer {who} restarts at step {step}");
            // Connected with nobody yet.
            if step == 0 {
                nodes[who].restart();
            }
            let ab = connect(&nodes[0], &nodes[1]).await;
            until(&format!("{what}: B asks"), || nodes[1].person.count() == 1).await;
            // While B's question is open.
            if step == 1 {
                drop(ab);
                nodes[who].restart();
            } else {
                std::mem::forget(ab);
            }
            nodes[1].person.says(Some(Asked::Yes));
            let _again = connect(&nodes[0], &nodes[1]).await;
            until(&format!("{what}: B agrees"), || {
                nodes[0]
                    .made()
                    .sides()
                    .iter()
                    .any(|(side, _)| side.state == Some(State::Accepted))
            })
            .await;
            // After B agreed, before C was ever connected.
            if step == 2 {
                nodes[who].restart();
            }
            let [a, b, c] = &nodes;
            let _ab = connect(a, b).await;
            let _ac = connect(a, c).await;
            until(&format!("{what}: both are paired"), || {
                b.paired(c) && c.paired(b)
            })
            .await;
            until(&format!("{what}: A knows"), || {
                a.made().ended == Some(MadeEnd::Paired)
            })
            .await;
        }
    }
}

#[tokio::test]
async fn a_commit_that_reached_one_side_only_is_repeated() {
    let mut nodes = star(true, true);
    {
        let [a, b, c] = &nodes;
        let _ab = connect(a, b).await;
        let _ac = connect(a, c).await;
        until("A knows", || a.made().ended == Some(MadeEnd::Paired)).await;
    }
    // As if C had never got the commit.
    let c = &nodes[2];
    c.rig.unpair(nodes[1].key());
    c.rig.sql("DELETE FROM introduction_marks", &[]);
    c.rig.sql(
        "UPDATE introductions_received SET state = 'waiting', reason = 'person', pinned = 0",
        &[],
    );
    nodes[0].rig.sql(
        "UPDATE introductions_made SET ended = NULL,
             left_state = 'accepted', right_state = 'accepted', left_reason = NULL, right_reason = NULL",
        &[],
    );
    nodes[0].restart();
    let [a, b, c] = &nodes;
    let _ab = connect(a, b).await;
    let _ac = connect(a, c).await;
    until("C is paired as well", || c.paired(b)).await;
    until("A knows", || a.made().ended == Some(MadeEnd::Paired)).await;
}

/// The introduction is faster than the person, and B and C already have a session
/// when the person confirms the code. It belongs to the introduced pairing.
#[tokio::test]
async fn a_pairing_by_code_that_replaces_an_introduced_one_gets_a_session_of_its_own() {
    let [a, b, c] = star(true, true);
    let window = b.rig.code_window(c.key());
    let _ab = connect(&a, &b).await;
    let _ac = connect(&a, &c).await;
    until("both are paired", || b.paired(&c) && c.paired(&b)).await;
    let _bc = connect(&b, &c).await;
    let old = crate::lock_poison::lock(&b.hub.controls)[&c.key()].clone();
    tokio::time::sleep(QUIET).await;
    assert!(!old.ended.is_cancelled());

    b.rig.code_grant(&window, &machine(0xc0), BOTH);
    assert!(b.rig.generation(c.key()) > old.generation);
    until("the old session makes room", || old.ended.is_cancelled()).await;
}

#[tokio::test]
async fn an_older_version_gets_nothing_and_the_page_says_so() {
    let [a, b, c] = star(true, true);
    let old = connect_versions(&a, &b, false).await;
    let _ac = connect(&a, &c).await;
    until("the page asks for an update of B", || {
        waiting(&a, "update", &b)
    })
    .await;
    tokio::time::sleep(QUIET).await;
    assert!(b
        .rig
        .store()
        .introductions_evaluate(fed_core::time::now_ms())
        .unwrap()
        .is_empty());
    drop(old);
    let _ab = connect(&a, &b).await;
    until("it goes on after the update", || {
        b.paired(&c) && c.paired(&b)
    })
    .await;
}

#[tokio::test]
async fn a_side_that_ends_an_introduced_pairing_for_the_machine_id_tells_the_introducer() {
    let [a, b, c] = star(true, true);
    let ab = connect(&a, &b).await;
    let _ac = connect(&a, &c).await;
    until("A knows", || a.made().ended == Some(MadeEnd::Paired)).await;
    drop(ab);
    // C's first hello names another machine than A did, while A is away.
    let store = b.rig.store();
    assert_eq!(
        store
            .introduced_machine_check(c.key(), Some("ee"), fed_core::time::now_ms())
            .unwrap(),
        crate::store::IntroducedMachine::Another
    );
    store.end_introduced_pairing(c.key()).unwrap();
    assert!(!b.paired(&c));
    let _ab = connect(&a, &b).await;
    until("the page shows the reason", || {
        let missing = a.missing();
        missing.len() == 1
            && (missing[0].state, missing[0].reason) == ("refused", Some("changed"))
            && missing[0].on.as_deref() == Some(&b.key().fingerprint())
    })
    .await;
    tokio::time::sleep(QUIET).await;
    assert!(!b.paired(&c), "A neither opens nor commits again");
}

/// H asks B more than B can remember and never reads an answer. A's
/// introduction needs an answer from B as well, because B has told A its state
/// already, on an earlier session.
#[tokio::test]
async fn unread_answers_for_one_computer_stop_no_introduction_of_another() {
    let keys = [0x20, 0x40, 0x60, 0x70].map(|seed| keypair(seed).public());
    let [a, b, c, h] = [0x20, 0x40, 0x60, 0x70].map(|seed| Node::new(seed, &keys));
    let nothing = PairingAllows::default();
    b.rig.pair_by_code(a.key(), &machine(0xa0), BOTH);
    c.rig.pair_by_code(a.key(), &machine(0xa0), BOTH);
    b.rig.pair_by_code(h.key(), &machine(0xd0), nothing);
    h.rig.pair_by_code(b.key(), &machine(0xb0), nothing);
    a.rig.pair_by_code(b.key(), &machine(0xb0), nothing);
    a.rig.pair_by_code(c.key(), &machine(0xc0), nothing);
    let ab = connect(&a, &b).await;
    until("B agrees", || {
        a.made()
            .sides()
            .iter()
            .any(|(side, _)| side.state == Some(State::Accepted))
    })
    .await;
    drop(ab);

    let hb = connect(&h, &b).await;
    let from_h = crate::lock_poison::lock(&b.hub.controls)[&h.key()].clone();
    drop(hb);
    let owed_to_h = || {
        let live = b.hub.introductions.lock();
        live.owed
            .keys()
            .filter(|at| at.introducer == h.key())
            .count()
    };
    for n in 0..u32::try_from(MAX_OWED).unwrap() {
        let mut id = [9; 16];
        id[..4].copy_from_slice(&n.to_le_bytes());
        assert!(
            b.hub
                .introduction_frame(&from_h, IntroduceFrame::Cancel(id))
                .await
        );
    }
    assert_eq!(owed_to_h(), MAX_OWED_PER_COMPUTER);

    let _ab = connect(&a, &b).await;
    let _ac = connect(&a, &c).await;
    until("both are paired", || b.paired(&c) && c.paired(&b)).await;

    // Nobody will take the answers once the pairing is over.
    b.rig.unpair(h.key());
    b.hub.introductions.wake.notify_one();
    until("the answers are gone", || owed_to_h() == 0).await;
}

#[tokio::test]
async fn a_question_that_nobody_can_answer_is_asked_when_a_device_connects() {
    let [a, b, c] = star(false, true);
    b.person.says(Some(Asked::Nobody));
    let _ab = connect(&a, &b).await;
    until("B tried", || b.person.count() == 1).await;
    until("the page waits for a person", || waiting(&a, "person", &b)).await;
    tokio::time::sleep(QUIET).await;
    assert_eq!(b.person.count(), 1, "not over and over");
    b.person.says(Some(Asked::Yes));
    b.hub.introductions.device_connected();
    until("asked again", || b.person.count() == 2).await;
    let _ac = connect(&a, &c).await;
    until("both are paired", || b.paired(&c) && c.paired(&b)).await;
}

/// The question stood open while the computer slept. A yes counts for five
/// minutes, sleep included, and a no at any time.
#[tokio::test]
async fn a_late_yes_after_a_sleep_counts_as_no_answer() {
    for (asleep, says, refused) in [
        (299, Asked::Yes, None),
        (300, Asked::Yes, Some(Refused::NoAnswer)),
        (300, Asked::No, Some(Refused::Declined)),
    ] {
        let clock = crate::runtime::wake::TurnedClock::new();
        let [a, b, c] = star(false, true);
        let _ab = connect(&a, &b).await;
        let _ac = connect(&a, &c).await;
        until("B asks", || b.person.count() == 1).await;
        clock.sleep(asleep);
        b.person.says(Some(says));
        let Some(refused) = refused else {
            until("both are paired", || b.paired(&c) && c.paired(&b)).await;
            continue;
        };
        until("the question is over", || {
            b.hub.introductions.lock().question.is_none()
        })
        .await;
        let states = b
            .rig
            .store()
            .introductions_evaluate(fed_core::time::now_ms())
            .unwrap();
        assert_eq!(states[0].1, State::Refused(refused), "{asleep} s, {says:?}");
        assert!(!b.paired(&c));
    }
}

#[tokio::test]
async fn a_question_goes_away_when_its_introduction_ends() {
    let [a, b, c] = star(false, true);
    let _ab = connect(&a, &b).await;
    until("B asks", || b.person.count() == 1).await;
    a.rig.unpair(c.key());
    a.rig.store().management_signals.introductions_changed();
    until("the question is gone", || {
        b.hub.introductions.lock().question.is_none()
    })
    .await;
    b.person.says(Some(Asked::Yes));
    tokio::time::sleep(QUIET).await;
    let states = b
        .rig
        .store()
        .introductions_evaluate(fed_core::time::now_ms())
        .unwrap();
    assert_eq!(states[0].1, State::Refused(Refused::Ended));
}

#[tokio::test]
async fn a_stop_cuts_the_question_off_without_an_answer() {
    let [a, b, _c] = star(false, true);
    let _ab = connect(&a, &b).await;
    until("B asks", || b.person.count() == 1).await;
    b.shutdown.cancel();
    assert!(b.hub.drain(WAIT).await, "the question ends at once");
    let store = b.rig.store();
    let now = fed_core::time::now_ms();
    let states = store.introductions_evaluate(now).unwrap();
    assert_eq!(states[0].1, State::Waiting(Waiting::Person));
    assert_eq!(store.introductions_to_ask(now).unwrap().len(), 1);
}

#[tokio::test]
async fn a_frame_on_a_session_without_the_feature_is_refused() {
    let [a, b, _c] = star(true, true);
    let _old = connect_versions(&a, &b, false).await;
    let control = crate::lock_poison::lock(&a.hub.controls)[&b.key()].clone();
    assert!(
        !a.hub
            .introduction_frame(&control, IntroduceFrame::Commit([1; 16]))
            .await
    );
}

#[tokio::test]
async fn an_added_open_only_sends_its_member_to_a_peer_with_the_feature() {
    let [mut a, b, c] = star(true, true);
    a.idle();
    let mut made = a.made();
    made.added = true;
    let ids = a.rig.store().introduction_machine_ids().unwrap();
    for (peer, offers, added) in [
        (&b, &[frames::FEATURE][..], false),
        (&c, &[frames::FEATURE, frames::ADDED_FEATURE][..], true),
    ] {
        let _link = connect_offers(&a, peer, offers).await;
        let control = crate::lock_poison::lock(&a.hub.controls)[&peer.key()].clone();
        let frames = a
            .hub
            .frames_for(&control, vec![], std::slice::from_ref(&made), &ids, &[]);
        let open = frames
            .iter()
            .find(|frame| matches!(frame, IntroduceFrame::Open { .. }))
            .expect("an open for the new computer");
        let header: Value = serde_json::from_str(&open.header()).unwrap();
        assert_eq!(header.get("added"), added.then_some(&Value::Bool(true)));
    }
}

fn code(outcome: &HandlerOutcome) -> &str {
    match outcome {
        HandlerOutcome::Error { code, .. } | HandlerOutcome::ErrorWithDetail { code, .. } => code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn reply(outcome: HandlerOutcome) -> Value {
    match outcome {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        HandlerOutcome::Error { code, message } => json!({"code": code, "message": message}),
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } => json!({"code": code, "message": message, "detail": detail}),
        other => panic!("unexpected outcome {other:?}"),
    }
}

#[tokio::test]
async fn only_this_module_may_raise_the_question_and_its_text_comes_from_the_store() {
    let [a, b, c] = star(false, true);
    let _ab = connect(&a, &b).await;
    until("B asks", || b.person.count() == 1).await;
    let at = b.person.asked.lock().unwrap()[0];
    let params = json!(AskParams {
        introducer: at.introducer.to_hex(),
        generation: at.generation,
        introduction_id: hex::encode(at.id),
    });
    let own = Principal::Reserved {
        module_id: "callosum".into(),
    };
    for caller in [
        None,
        Some(Principal::Direct),
        Some(Principal::Reserved {
            module_id: "prefrontal".into(),
        }),
    ] {
        // Refused before the params are looked at.
        let outcome = serve_ask(
            Some(&b.hub),
            caller.as_ref(),
            &json!("not params"),
            |_| async { panic!("no prompt") },
            std::future::pending(),
        )
        .await;
        assert_eq!(code(&outcome), "fed_not_authorized");
    }
    let presence = crate::presence::PresenceRegistry::new(
        Arc::clone(&b.hub.store),
        b.key(),
        None,
        crate::forwarder::ServingDrain::new(),
        |_| true,
    );
    assert!(b.hub.presence.set(Arc::clone(&presence)).is_ok());
    let shown = Mutex::new(String::new());
    let outcome = serve_ask(
        Some(&b.hub),
        Some(&own),
        &params,
        |summary| {
            let summary = summary.english().to_owned();
            // The devices that A added here are left out of exactly this question.
            assert_eq!(presence.introductions_asked(), [(summary.clone(), a.key())]);
            *shown.lock().unwrap() = summary;
            std::future::ready(Err(OperatorConfirmError::Declined))
        },
        std::future::pending(),
    )
    .await;
    assert_eq!(reply(outcome), json!({"answer": "no"}));
    assert!(presence.introductions_asked().is_empty());
    let fingerprint = c.key().fingerprint();
    assert_eq!(
        *shown.lock().unwrap(),
        format!(
            "Pair this computer with \"computer {}\" (key {} {})? \"computer {}\" vouches for it. The new one shares like one you pair by hand, and may bring its own Alfonso.",
            &c.key().to_hex()[..2],
            &fingerprint[..4],
            &fingerprint[4..8],
            &a.key().to_hex()[..2],
        )
    );
    // The answer only travels back. The one who waits for it saves it.
    assert!(!b.rig.paired(c.key()));
    // A question that isn't open is never shown.
    b.person.says(Some(Asked::Later));
    until("the question ended", || {
        b.hub.introductions.lock().question.is_none()
    })
    .await;
    let outcome = serve_ask(
        Some(&b.hub),
        Some(&own),
        &params,
        |_| async { panic!("no prompt") },
        std::future::pending(),
    )
    .await;
    assert_eq!(reply(outcome), json!({"answer": "later"}));
}

#[test]
fn the_question_fits_and_names_this_computer() {
    let question = crate::store::IntroductionQuestion {
        device: key(0x33),
        device_name: "l".repeat(120),
        introducer: key(0x22),
        introducer_name: "studio".into(),
    };
    let text = question_text(Some("server"), &question);
    let text = text.english();
    assert!(text.chars().count() <= crate::trust_confirmation::MAX_PROMPT_CHARS);
    assert!(text.starts_with("Pair \"server\" with \"l"), "{text}");
    assert!(text.contains("\"studio\" vouches for it."), "{text}");
    assert!(text.ends_with("and may bring its own Alfonso."));
}

#[test]
fn only_a_persons_own_answer_decides() {
    use OperatorConfirmError as E;
    for (result, expected) in [
        (Ok(()), Asked::Yes),
        (Err(E::Declined), Asked::No),
        (Err(E::PresenceTimedOut), Asked::NoAnswer),
        (Err(E::PresenceUnavailable), Asked::Nobody),
        (Err(E::PresenceUnsupportedPlatform), Asked::Nobody),
        (Err(E::PresenceNotConnected), Asked::Nobody),
        (Err(E::PresenceAppOnly), Asked::Nobody),
        (Err(E::ConnectionLost), Asked::Later),
        (Err(E::PresenceWithdrawn), Asked::Later),
        (
            Err(E::Backoff {
                retry_after_ms: None,
            }),
            Asked::Later,
        ),
    ] {
        assert_eq!(asked(result), expected);
    }
}

#[tokio::test]
async fn introduce_asks_once_and_names_both() {
    let [a, b, c] = star(true, true);
    let params = json!({"left": c.key().fingerprint(), "right": b.key().fingerprint()});
    let call = |params: Value, widening, answer: Result<(), OperatorConfirmError>| {
        let hub = Arc::clone(&a.hub);
        async move {
            let mut asked = None;
            let outcome = serve_introduce(
                &hub,
                params,
                widening,
                |summary| {
                    asked = Some(summary.english().to_owned());
                    std::future::ready(answer)
                },
                std::future::pending(),
            )
            .await;
            (outcome, asked)
        }
    };
    // The automatic one runs already, so nobody is asked.
    let (outcome, asked) = call(params.clone(), true, Ok(())).await;
    assert_eq!(reply(outcome)["introduction_id"], hex::encode(a.made().id));
    assert_eq!(asked, None);

    a.rig
        .sql("UPDATE introductions_made SET ended = 'refused'", &[]);
    let (outcome, _) = call(params.clone(), false, Ok(())).await;
    assert_eq!(code(&outcome), code(&crate::settings::app_only_refusal()));
    let (outcome, asked) = call(params.clone(), true, Err(OperatorConfirmError::Declined)).await;
    assert_eq!(code(&outcome), "fed_operator_confirmation_refused");
    let text = asked.unwrap();
    for node in [&b, &c] {
        assert!(
            text.contains(&format!("\"computer {}\"", &node.key().to_hex()[..2])),
            "{text}"
        );
    }
    assert!(a
        .rig
        .store()
        .introduction_running(b.key(), c.key())
        .unwrap()
        .is_none());
    let (outcome, _) = call(params, true, Ok(())).await;
    assert_eq!(reply(outcome)["state"], "waiting");

    for (params, expected) in [
        (json!({"left": "aa", "right": "bb"}), "fed_bad_request"),
        (
            json!({"left": b.key().fingerprint(), "right": b.key().fingerprint()}),
            "fed_bad_request",
        ),
        (
            json!({"left": b.key().fingerprint(), "right": "ab".repeat(16)}),
            "fed_not_paired",
        ),
    ] {
        assert_eq!(code(&call(params, true, Ok(())).await.0), expected);
    }
}

mod vectors {
    use super::*;
    use crate::{
        devices_read::fixture::InventoryFixture, DEVICES_READ_OPERATION, INTRODUCE_OPERATION,
        REMOTE_PAIRING_PERMISSION_SET_OPERATION,
    };

    const OUTPUT: &str = "INTRODUCE_VECTOR_OUTPUT_DIR";

    fn id() -> [u8; 16] {
        [0xa1; 16]
    }

    fn frame_cases() -> Vec<Value> {
        let (server, laptop) = (key(0x31), key(0x32));
        let mut links = [server, laptop].map(fingerprint_bytes);
        links.sort_unstable();
        let state = |state| IntroduceFrame::State {
            introduction_id: id(),
            state,
        };
        let mut frames = vec![
            ("computer_links", IntroduceFrame::Links(links.to_vec())),
            ("computer_links_none", IntroduceFrame::Links(Vec::new())),
            (
                "introduce_open",
                IntroduceFrame::Open {
                    introduction_id: id(),
                    device_key: *laptop.as_bytes(),
                    machine_id: [0x44; 16],
                    added: false,
                },
            ),
            (
                "introduce_open_added",
                IntroduceFrame::Open {
                    introduction_id: id(),
                    device_key: *laptop.as_bytes(),
                    machine_id: [0x44; 16],
                    added: true,
                },
            ),
            ("introduce_commit", IntroduceFrame::Commit(id())),
            ("introduce_cancel", IntroduceFrame::Cancel(id())),
            ("introduce_state", state(State::Accepted)),
            ("introduce_state", state(State::Paired)),
        ];
        frames.extend(
            Waiting::ALL
                .iter()
                .map(|reason| ("introduce_state", state(State::Waiting(*reason)))),
        );
        frames.extend(
            Refused::ALL
                .iter()
                .map(|reason| ("introduce_state", state(State::Refused(*reason)))),
        );
        frames
            .into_iter()
            .map(|(name, frame)| {
                let header = frame.header();
                assert_eq!(
                    parse_header(header.as_bytes()).unwrap(),
                    FedHeader::Introduce(frame)
                );
                let value: Value = serde_json::from_str(&header).unwrap();
                let name = [value["state"].as_str(), value["reason"].as_str()]
                    .into_iter()
                    .flatten()
                    .fold(name.to_owned(), |name, word| format!("{name}_{word}"));
                json!({"name": name, "header": header, "valid": true})
            })
            .collect()
    }

    fn refused_frames() -> Vec<Value> {
        let hex_id = hex::encode(id());
        let reversed = {
            let mut links = [key(0x31), key(0x32)].map(|key| key.fingerprint());
            links.sort_unstable();
            links.reverse();
            links
        };
        let many: Vec<_> = (0..=MAX_LINKS).map(|n| format!("{n:032x}")).collect();
        [
            (
                "open_with_a_name",
                json!({"type": "introduce_open", "introduction_id": hex_id,
                    "device_key": "32".repeat(32), "machine_id": "44".repeat(16), "name": "laptop"}),
            ),
            (
                "open_without_machine_id",
                json!({"type": "introduce_open", "introduction_id": hex_id,
                    "device_key": "32".repeat(32)}),
            ),
            (
                "open_with_added_false",
                json!({"type": "introduce_open", "introduction_id": hex_id,
                    "device_key": "32".repeat(32), "machine_id": "44".repeat(16), "added": false}),
            ),
            (
                "open_with_added_string",
                json!({"type": "introduce_open", "introduction_id": hex_id,
                    "device_key": "32".repeat(32), "machine_id": "44".repeat(16), "added": "true"}),
            ),
            (
                "waiting_without_reason",
                json!({"type": "introduce_state", "introduction_id": hex_id, "state": "waiting"}),
            ),
            (
                "accepted_with_reason",
                json!({"type": "introduce_state", "introduction_id": hex_id,
                    "state": "accepted", "reason": "person"}),
            ),
            (
                "refused_with_unknown_reason",
                json!({"type": "introduce_state", "introduction_id": hex_id,
                    "state": "refused", "reason": "other"}),
            ),
            (
                "commit_with_uppercase_id",
                json!({"type": "introduce_commit", "introduction_id": hex_id.to_uppercase()}),
            ),
            (
                "links_unsorted",
                json!({"type": "computer_links", "computers": reversed}),
            ),
            (
                "links_too_many",
                json!({"type": "computer_links", "computers": many}),
            ),
        ]
        .into_iter()
        .map(|(name, header)| {
            let header = header.to_string();
            assert!(parse_header(header.as_bytes()).is_err(), "{name}");
            json!({"name": name, "header": header, "valid": false})
        })
        .collect()
    }

    /// `callosum.devices_read` on the introducer, as the store and the
    /// sessions of its two computers make it. `expected` is the one missing
    /// pair's `state`, its `waiting_for` or `reason`, and `on`.
    async fn devices_case(
        name: &str,
        a: &Node,
        made: [Option<State>; 2],
        expected: Option<(&str, Option<&str>, Option<&Node>)>,
    ) -> Value {
        let word = |state: Option<State>| state.map(State::word);
        let reason = |state: Option<State>| state.and_then(State::reason);
        let [left, right] = made;
        a.rig.sql(
            "UPDATE introductions_made SET left_state = ?1, left_reason = ?2,
                 right_state = ?3, right_reason = ?4",
            &[&word(left), &reason(left), &word(right), &reason(right)],
        );
        let reply = devices_read(a).await;
        match expected {
            None => assert!(reply.get("missing_links").is_none(), "{name}: {reply:#}"),
            Some((state, why, on)) => {
                let missing = &reply["missing_links"];
                assert_eq!(missing.as_array().map(Vec::len), Some(1), "{name}");
                let found = [&missing[0]["waiting_for"], &missing[0]["reason"]]
                    .into_iter()
                    .find_map(Value::as_str);
                assert_eq!(missing[0]["state"], state, "{name}");
                assert_eq!(found, why, "{name}");
                assert_eq!(
                    missing[0]["on"],
                    json!(on.map(|on| on.key().fingerprint())),
                    "{name}"
                );
            }
        }
        json!({"name": name, "request": {"method": DEVICES_READ_OPERATION, "params": {}},
            "reply": reply})
    }

    async fn devices_read(node: &Node) -> Value {
        let store = Arc::clone(&node.rig.fixture.store);
        let computers: Vec<_> = store
            .introduction_links()
            .unwrap()
            .into_iter()
            .map(|(key, _)| key)
            .collect();
        let fixture = InventoryFixture::with_named_peers(
            "introduce-vectors",
            &computers
                .iter()
                .map(|key| (*key, "unused"))
                .collect::<Vec<_>>(),
            Arc::clone(&store),
            Arc::new(node.keypair.clone()),
        );
        // The inventory has a hub of its own. Give it this computer's sessions
        // and what the other computers said on them.
        let hub = fixture.shared.remote_pairing.get().unwrap();
        for (key, control) in crate::lock_poison::lock(&node.hub.controls).iter() {
            if !control.ended.is_cancelled() {
                crate::lock_poison::lock(&hub.controls).insert(*key, control.clone());
                fixture.shared.health.set_connected_for_tests(*key);
            }
        }
        hub.introductions.lock().links = node.hub.introductions.lock().links.clone();
        for key in computers {
            fixture
                .runtime
                .publish_roster_entry_startup(key, store.roster_entry(key).unwrap().unwrap());
        }
        let mut reply = reply(
            crate::devices_read::handle_value(
                Some(&fixture.runtime),
                Some(&Principal::Direct),
                &json!({"method": DEVICES_READ_OPERATION, "params": {}}),
                None,
                Some(vec![]),
            )
            .await,
        );
        for device in reply["devices"].as_array_mut().unwrap() {
            // The moment of this run.
            for moment in ["since_unix_ms", "away_since_ms"] {
                if device[moment].is_u64() {
                    device[moment] = json!(1_790_000_000_000_u64);
                }
            }
            let named = names()
                .into_iter()
                .find(|(key, _)| device["fingerprint"] == json!(key.fingerprint()))
                .unwrap();
            device["name"] = json!(named.1);
        }
        reply
    }

    fn names() -> [(PublicKey, &'static str); 3] {
        [(0x20, "studio"), (0x40, "server"), (0x60, "laptop")]
            .map(|(seed, name)| (keypair(seed).public(), name))
    }

    fn name_everybody(node: &Node) {
        for (key, name) in names() {
            node.rig.sql(
                "UPDATE paired_devices SET name = ?1 WHERE public_key_hex = ?2",
                &[&name, &key.to_hex()],
            );
            node.rig.sql(
                "UPDATE rdv_registry_platform SET registry_name = ?1 WHERE peer_pubkey_hex = ?2",
                &[&name, &key.to_hex()],
            );
        }
    }

    async fn link_reports_and_history_follow_their_pairings(a: &Node, b: &Node, c: &Node) {
        let phone = key(0x71);
        a.rig.sql(
            "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch,
                                 device_class, ceremony_counter, build_class)
             VALUES (?1, 'local_verified', 1, '0', 'phone', 7, 'production')",
            &[&phone.to_hex()],
        );
        let store = a.rig.store();
        let phone_links = || {
            let snapshot = store.phone_management_snapshot(phone, 7).unwrap();
            assert_eq!(snapshot.caller, crate::store::CurrentPhoneStatus::Current);
            a.hub
                .missing_links_for(Some(&snapshot.devices), |_, _| false)
                .unwrap()
        };
        let control = |from: &Node| crate::lock_poison::lock(&a.hub.controls)[&from.key()].clone();
        let apart = || IntroduceFrame::Links(vec![fingerprint_bytes(a.key())]);

        for (from, other, machine_id) in [(b, c, machine(0xb0)), (c, b, machine(0xc0))] {
            a.rig.sql("DELETE FROM introductions_made", &[]);
            a.hub.introductions.lock().links.clear();
            let old = control(from);
            assert!(a.hub.introduction_frame(&old, apart()).await);
            let missing = phone_links();
            assert_eq!(missing.len(), 1, "only the computers can be link ends");
            assert_eq!(missing[0].state, "not_paired");
            assert_eq!(a.missing(), missing);

            let hex = from.key().to_hex();
            a.rig.sql(
                "INSERT INTO remote_pair_grants (peer_pubkey_hex, pairing_generation, confirmer, vault_held)
                 VALUES (?1, ?2, ?3, 1)",
                &[&hex, &(old.generation as i64), &other.key().to_hex()],
            );
            assert_eq!(
                store.remote_pair_vault_hold(from.key()).unwrap(),
                Some(old.generation)
            );
            assert_eq!(phone_links(), missing, "a vault hold does not affect links");
            a.rig.sql(
                "INSERT INTO trust_restore_unconfirmed VALUES (?1, 0)",
                &[&hex],
            );
            assert!(
                phone_links().is_empty(),
                "a restore-held computer is not an end"
            );
            a.rig.sql("DELETE FROM trust_restore_unconfirmed", &[]);
            assert_eq!(phone_links(), missing, "same report after the hold lifts");

            let now = fed_core::time::now_ms();
            let made = store
                .introduction_make(from.key(), other.key(), now)
                .unwrap()
                .unwrap();
            store
                .introduction_report(
                    from.key(),
                    old.generation,
                    made.id,
                    State::Refused(Refused::Declined),
                    now,
                )
                .unwrap();
            let refused = phone_links();
            assert_eq!(refused[0].state, "refused");
            a.rig.unpair(from.key());
            assert!(
                phone_links().is_empty(),
                "an unpaired computer is not an end"
            );
            let new_generation =
                a.rig
                    .pair_by_code(from.key(), &machine_id, PairingAllows::default());
            assert!(new_generation > old.generation);
            // Pairing by code starts another introduction automatically. Keep
            // only the previous refusal to check whether the phone still sees it.
            a.rig.sql(
                "DELETE FROM introductions_made WHERE introduction_id <> ?1",
                &[&hex::encode(made.id)],
            );
            assert!(
                phone_links().is_empty(),
                "no current report or refusal after re-pair"
            );
            assert_eq!(a.missing(), refused, "local inventory keeps prior refusals");

            a.rig.sql("DELETE FROM introductions_made", &[]);
            assert!(
                a.missing().is_empty(),
                "an old report alone is not a missing link"
            );
            let _new_session = connect(a, from).await;
            let current = control(from);
            assert_eq!(current.generation, new_generation);
            assert!(a.hub.introduction_frame(&current, apart()).await);
            assert_eq!(
                phone_links(),
                missing,
                "same report under the new pairing counts"
            );
            assert!(
                a.hub
                    .introduction_frame(
                        &old,
                        IntroduceFrame::Links(vec![fingerprint_bytes(other.key())])
                    )
                    .await
            );
            assert_eq!(
                phone_links(),
                missing,
                "an old frame cannot replace a current report"
            );
        }
    }

    async fn operation_cases() -> Vec<Value> {
        let mut cases = Vec::new();
        let mut nodes = star(true, true);
        for node in &mut nodes {
            name_everybody(node);
            node.idle();
        }
        let [a, b, c] = &nodes;
        a.rig.sql(
            "UPDATE introductions_made SET introduction_id = ?1",
            &[&hex::encode(id())],
        );
        let left_is_server = a.made().left.key == b.key();
        let sides = |server: State, laptop: State| {
            if left_is_server {
                [Some(server), Some(laptop)]
            } else {
                [Some(laptop), Some(server)]
            }
        };
        let no_answer = [None, None];
        let person = State::Waiting(Waiting::Person);
        let account = State::Waiting(Waiting::Account);

        let left = if left_is_server { b } else { c };
        cases.push(
            devices_case(
                "missing_link_waiting_for_connection",
                a,
                no_answer,
                Some(("waiting", Some("connection"), Some(left))),
            )
            .await,
        );
        cases.push(
            devices_case(
                "missing_link_waiting_for_person",
                a,
                sides(person, State::Accepted),
                Some(("waiting", Some("person"), Some(b))),
            )
            .await,
        );

        let older = connect_versions(a, b, false).await;
        let _ac = connect(a, c).await;
        cases.push(
            devices_case(
                "missing_link_waiting_for_update",
                a,
                no_answer,
                Some(("waiting", Some("update"), Some(b))),
            )
            .await,
        );
        drop(older);
        let _ab = connect(a, b).await;
        cases.push(
            devices_case(
                "missing_link_waiting_for_account",
                a,
                sides(account, State::Accepted),
                Some(("waiting", Some("account"), Some(b))),
            )
            .await,
        );
        cases.push(
            devices_case(
                "missing_link_waiting_for_person_without_a_way_to_ask",
                a,
                sides(State::Waiting(Waiting::Surface), State::Accepted),
                Some(("waiting", Some("person"), Some(b))),
            )
            .await,
        );
        for reason in Refused::ALL {
            a.rig
                .sql("UPDATE introductions_made SET ended = 'refused'", &[]);
            cases.push(
                devices_case(
                    &format!("missing_link_refused_{}", reason.as_str()),
                    a,
                    if *reason == Refused::Ended {
                        sides(State::Refused(*reason), State::Accepted)
                    } else {
                        sides(State::Refused(*reason), State::Refused(Refused::Ended))
                    },
                    Some(("refused", Some(reason.as_str()), Some(b))),
                )
                .await,
            );
        }
        // They were never introduced, or it is long ago, and both say that
        // they aren't paired with each other.
        a.rig.sql("DELETE FROM introductions_made", &[]);
        for from in [b, c] {
            let control = crate::lock_poison::lock(&a.hub.controls)[&from.key()].clone();
            assert!(
                a.hub
                    .introduction_frame(
                        &control,
                        IntroduceFrame::Links(vec![fingerprint_bytes(a.key())])
                    )
                    .await
            );
        }
        cases.push(
            devices_case(
                "missing_link_not_paired",
                a,
                no_answer,
                Some(("not_paired", None, None)),
            )
            .await,
        );
        for (from, other) in [(b, c), (c, b)] {
            let control = crate::lock_poison::lock(&a.hub.controls)[&from.key()].clone();
            let mut links = vec![fingerprint_bytes(a.key()), fingerprint_bytes(other.key())];
            links.sort_unstable();
            assert!(
                a.hub
                    .introduction_frame(&control, IntroduceFrame::Links(links))
                    .await
            );
        }
        cases.push(devices_case("no_missing_link", a, no_answer, None).await);

        // B, where laptop came through studio.
        let at = ReceivedId {
            introducer: a.key(),
            generation: b.rig.generation(a.key()),
            id: id(),
        };
        b.rig.open(at, c.key(), &machine(0xc0));
        assert_eq!(b.rig.commit(at).granted, Some(c.key()));
        let introduced = devices_read(b).await;
        assert!(introduced["devices"].as_array().unwrap().iter().any(|row| {
            row["introduced_by"] == json!({"fingerprint": a.key().fingerprint(), "name": "studio"})
        }));
        cases.push(json!({"name": "introduced_by",
            "request": {"method": DEVICES_READ_OPERATION, "params": {}}, "reply": introduced}));

        // The person's press.
        let params = json!({"left": b.key().fingerprint(), "right": c.key().fingerprint()});
        for (name, params, answer) in [
            ("introduce", params.clone(), Ok(())),
            (
                "introduce_declined",
                params.clone(),
                Err(OperatorConfirmError::Declined),
            ),
            (
                "introduce_not_paired",
                json!({"left": b.key().fingerprint(), "right": "ab".repeat(16)}),
                Ok(()),
            ),
            ("introduce_bad_request", json!({"left": "server"}), Ok(())),
        ] {
            a.rig.sql("DELETE FROM introductions_made", &[]);
            let mut question = Value::Null;
            let outcome = serve_introduce(
                &a.hub,
                params.clone(),
                true,
                |summary| {
                    question = json!(summary.english());
                    std::future::ready(answer)
                },
                std::future::pending(),
            )
            .await;
            let mut reply = reply(outcome);
            if reply["introduction_id"].is_string() {
                reply["introduction_id"] = json!(hex::encode(id()));
            }
            let mut case = json!({"name": name,
                "request": {"method": INTRODUCE_OPERATION, "params": params}, "reply": reply});
            if !question.is_null() {
                case["question"] = question;
            }
            cases.push(case);
        }

        // The permission, for a computer that has it for phones and apps.
        for (name, computer) in [
            ("permission_set_with_computers", Some(true)),
            ("permission_set_leaves_computers_unchanged", None),
        ] {
            let mut params =
                json!({"fingerprint": b.key().fingerprint(), "phone": true, "app": true});
            if let Some(computer) = computer {
                params["computer"] = json!(computer);
            }
            let request =
                json!({"method": REMOTE_PAIRING_PERMISSION_SET_OPERATION, "params": params});
            let mut question = Value::Null;
            let outcome = crate::remote_pairing::serve(
                Some(&a.hub),
                Some(&Principal::Direct),
                &request,
                true,
                |summary| {
                    question = json!(summary.english());
                    std::future::ready(Ok(()))
                },
                |_| std::future::ready(false),
                std::future::pending(),
            )
            .await;
            let mut case = json!({"name": name, "request": request, "reply": reply(outcome)});
            if !question.is_null() {
                case["question"] = question;
            }
            cases.push(case);
        }
        let allowed = devices_read(a).await;
        assert!(allowed["devices"].as_array().unwrap().iter().any(|row| {
            row["remote_pairing"]["confirm_classes"] == json!(["phone", "app", "computer"])
        }));
        cases.push(json!({"name": "computer_that_may_add_computers",
            "request": {"method": DEVICES_READ_OPERATION, "params": {}}, "reply": allowed}));

        // The notices of a pairing by code on a computer that has others.
        let also_pairs: Vec<_> = a
            .rig
            .store()
            .introduction_others(c.key())
            .unwrap()
            .into_iter()
            .map(|(key, name)| crate::cpair_runtime::OtherComputer {
                fingerprint: key.fingerprint(),
                name,
            })
            .collect();
        assert_eq!(also_pairs.len(), 1);
        for (name, state) in [
            (
                "pairing_watch_code_also_pairs",
                crate::cpair_runtime::WatchState::Code {
                    code: "082 917".into(),
                    confirm_by_ms: 1_790_000_120_000,
                    also_pairs: also_pairs.clone(),
                },
            ),
            (
                "pairing_watch_peer_confirmed_also_pairs",
                crate::cpair_runtime::WatchState::PeerConfirmed {
                    code: "082 917".into(),
                    confirm_by_ms: 1_790_000_120_000,
                    also_pairs,
                },
            ),
        ] {
            let notice: Value = serde_json::from_slice(&state.to_bytes()).unwrap();
            cases.push(json!({"name": name,
                "request": {"method": crate::PAIRING_COMPUTER_WATCH_OPERATION,
                    "params": {"window_id": 4_294_967_297_i64}},
                "notice": notice}));
        }
        link_reports_and_history_follow_their_pairings(a, b, c).await;
        cases
    }

    #[tokio::test]
    async fn introduce_vectors_match_production() {
        let mut frames = frame_cases();
        frames.extend(refused_frames());
        let files = [
            (
                "frames.json",
                json!({"feature": frames::FEATURE, "added_feature": frames::ADDED_FEATURE, "frames": frames}),
            ),
            ("operations.json", json!({"cases": operation_cases().await})),
        ];
        let published =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/introduce-v1.2-pretag");
        for (name, value) in files {
            let generated = format!("{}\n", serde_json::to_string_pretty(&value).unwrap());
            if let Some(output) = std::env::var_os(OUTPUT) {
                std::fs::write(Path::new(&output).join(name), generated).unwrap();
            } else {
                let expected = std::fs::read_to_string(published.join(name)).unwrap();
                assert_eq!(expected, generated, "{name}");
            }
        }
    }
}

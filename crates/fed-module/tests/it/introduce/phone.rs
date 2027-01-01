//! An introduction request from a release-proven phone goes through the real
//! service: Callosum opens a route to its own local operation so the service
//! can attach the enrollment question to that route.

use super::{approval_params, first_pairing, frame, seed_approval, seed_pairings, Computer, WAIT};
use crate::{
    common::{
        binary_cache::ckdev_binary,
        conformance::serving::hello_params,
        conformance_peer::{ConformancePeer, ReadOutcome},
        release_phone::{prove_release_build, seed_phone_key},
        seed_roster_class, DaemonRig,
    },
    remote_pairing::start_computer_configured,
};
use fed_core::{
    frame::{subscription_header, CallFrameKind, CallSurface, FedHeader, HelloAnnouncement},
    identity::DeviceKeypair,
};
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const PAGE: &str = "callosum.computer_page_read";
const INTRODUCE: &str = "callosum.phone_introduce";
const ANSWER: &str = "callosum.presence_answer";
const WATCH_ID: u64 = 1;

struct Rig {
    daemon: DaemonRig,
    store: PathBuf,
    studio: Computer,
    left: Computer,
    right: Computer,
    phone: ConformancePeer,
    witness: ConformancePeer,
    approval: SigningKey,
    // Keep both link-report sessions alive until the mutation settles.
    _computers: [ConformancePeer; 2],
}

impl Rig {
    async fn start(
        binary: &Path,
        script: &str,
        timeout_ms: &str,
        dangerous_from_terminal: &str,
    ) -> Self {
        let studio = Computer::new("studio");
        let left = Computer::new("server");
        let right = Computer::new("laptop");
        let phone = DeviceKeypair::generate_for_app().unwrap();
        let witness = DeviceKeypair::generate().unwrap();
        let approval = SigningKey::from_slice(&[0x5a; 32]).unwrap();
        let witness_approval = SigningKey::from_slice(&[0x5b; 32]).unwrap();
        let mut attested = None;
        let (daemon, store, address) = start_computer_configured(
            binary,
            &studio.key,
            left.public(),
            None,
            script,
            |profile| {
                let peers = profile["peers"].as_array_mut().unwrap();
                peers[0]["name"] = json!(left.name);
                for (key, name) in [
                    (right.public(), right.name),
                    (phone.public(), "Originating phone"),
                    (witness.public(), "Another approval device"),
                ] {
                    peers.push(json!({"name": name, "public_key_hex": key.to_hex(),
                                      "bind_identity": {"session": name}}));
                }
            },
            (
                |store: &Path| {
                    seed_pairings(store, &studio, &[&left, &right]);
                    seed_roster_class(store, phone.public(), Some("phone"), None);
                    seed_roster_class(store, witness.public(), Some("app"), None);
                    for peer in [phone.public(), witness.public()] {
                        first_pairing(store, peer);
                    }
                    attested = Some(seed_phone_key(store, phone.public()));
                    seed_approval(store, phone.public(), &approval, None);
                    // This device can answer an enrollment here, even though
                    // one of the two computers being introduced vouched for it.
                    seed_approval(
                        store,
                        witness.public(),
                        &witness_approval,
                        Some(left.public()),
                    );
                    let config = store.ancestors().nth(4).unwrap().join("config/cortexkit");
                    std::fs::create_dir_all(&config).unwrap();
                    std::fs::write(
                        config.join("daemon.jsonc"),
                        json!({"dangerous_from_terminal": dangerous_from_terminal}).to_string(),
                    )
                    .unwrap();
                },
                json!({}),
                timeout_ms,
            ),
        )
        .await;

        let left_link = report_link_to_studio(&daemon, &address, &studio, &left).await;
        let right_link = report_link_to_studio(&daemon, &address, &studio, &right).await;
        let mut phone = dial(
            &daemon,
            &address,
            &studio,
            &phone,
            "phone",
            &["mgmt-v1", "subscribe-v1", "effects-v1", "effects-v2"],
        )
        .await;
        phone.hello().await;
        prove_release_build(&mut phone, &attested.unwrap()).await;
        let mut witness = dial(
            &daemon,
            &address,
            &studio,
            &witness,
            "witness",
            &["mgmt-v1", "subscribe-v1"],
        )
        .await;
        witness.hello().await;
        Self {
            daemon,
            store,
            studio,
            left,
            right,
            phone,
            witness,
            approval,
            _computers: [left_link, right_link],
        }
    }

    fn stored(&self) -> i64 {
        rusqlite::Connection::open(&self.store)
            .unwrap()
            .query_row("SELECT count(*) FROM introductions_made", [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    async fn introduce(&mut self, seq: u64) {
        request(
            &mut self.phone,
            seq,
            INTRODUCE,
            true,
            json!({
                "left": self.left.fingerprint(), "right": self.right.fingerprint(),
            }),
        )
        .await;
    }

    async fn ready(&mut self) -> u64 {
        // The computers report on different sockets. Wait for those reports
        // rather than assuming the phone's first page already sees them.
        tokio::time::timeout(WAIT, async {
            let mut seq = 1;
            loop {
                request(&mut self.phone, seq, PAGE, false, json!({})).await;
                let (kind, page) = terminal(&mut self.phone, seq).await;
                assert_eq!(kind, CallFrameKind::Response, "{page}");
                let links = page["missing_links"].as_array().unwrap();
                if let [link] = links.as_slice() {
                    assert_eq!(link["state"], "not_paired", "{page}");
                    assert_eq!(link["can"]["introduce"], "yes", "{page}");
                    return seq + 1;
                }
                seq += 1;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("both current computers report the missing link")
    }
}

pub(crate) async fn dial(
    daemon: &DaemonRig,
    address: &str,
    studio: &Computer,
    key: &DeviceKeypair,
    name: &str,
    features: &[&str],
) -> ConformancePeer {
    let path = daemon.rig.join(format!("{name}.key"));
    key.save(&path).unwrap();
    let mut peer = ConformancePeer::dial(
        address,
        &path,
        &studio.public().to_hex(),
        hello_params(
            &uuid::Uuid::new_v4().to_string(),
            features,
            &uuid::Uuid::new_v4().to_string(),
        ),
    )
    .await;
    peer.keepalives_during_hold(true);
    peer
}

async fn report_link_to_studio(
    daemon: &DaemonRig,
    address: &str,
    studio: &Computer,
    computer: &Computer,
) -> ConformancePeer {
    let mut link = dial(
        daemon,
        address,
        studio,
        &computer.key,
        computer.name,
        &["introduce-v1"],
    )
    .await;
    link.try_hello_announcing(&HelloAnnouncement {
        machine_id: Some(computer.machine_id.clone()),
        ..Default::default()
    })
    .await
    .unwrap();
    let report = json!({"type":"computer_links", "computers":[studio.fingerprint()]});
    link.send_frame(report.to_string().as_bytes(), b"").await;
    link
}

pub(crate) async fn request(
    peer: &mut ConformancePeer,
    seq: u64,
    method: &str,
    mutating: bool,
    params: Value,
) {
    peer.call(
        seq,
        "callosum",
        Some(&CallSurface::Management),
        Some(mutating),
        None,
        300_000,
        &json!({"method": method, "params": params}),
    )
    .await;
}

pub(crate) async fn terminal(peer: &mut ConformancePeer, seq: u64) -> (CallFrameKind, Value) {
    let response = frame(peer, |header| matches!(header, FedHeader::CallFrame { effect, last: true, .. } if effect.seq == seq)).await;
    let FedHeader::CallFrame { kind, .. } = response.header else {
        unreachable!()
    };
    let body = serde_json::from_slice(&response.body).unwrap();
    (kind, body)
}

pub(super) async fn watch(peer: &mut ConformancePeer) {
    let header = subscription_header(&FedHeader::Subscribe {
        id: WATCH_ID,
        module: "callosum".into(),
        op: "callosum.presence_watch".into(),
    })
    .unwrap();
    peer.send_frame(&header, br#"{"any_device":true}"#).await;
    frame(peer, |header| {
        matches!(header, FedHeader::Open { id: WATCH_ID })
    })
    .await;
}

async fn enrollment_notice(peer: &mut ConformancePeer, seq: u64) -> Value {
    tokio::time::timeout(WAIT, async {
        loop {
            let ReadOutcome::Frame(frame) = peer.read(WAIT).await else {
                panic!("the session ended while waiting for the enrollment question");
            };
            match &frame.header {
                FedHeader::Notice { id: WATCH_ID } => {
                    return serde_json::from_slice(&frame.body).unwrap()
                }
                FedHeader::CallFrame {
                    effect, last: true, ..
                } if effect.seq == seq => {
                    panic!("introduction answered before the question: {frame:?}");
                }
                _ => {}
            }
        }
    })
    .await
    .expect("the service offered the enrollment to the subscribed device")
}

fn operator_daemon() -> PathBuf {
    ckdev_binary(PathBuf::from(
        std::env::var_os("CALLOSUM_OPERATOR_TEST_DAEMON")
            .expect("set CALLOSUM_OPERATOR_TEST_DAEMON"),
    ))
}

#[tokio::test]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn phone_introduction_waits_for_an_answer_on_the_originating_session() {
    let mut rig = Rig::start(&operator_daemon(), "hang\n", "30000", "prompt").await;
    let _events_on_failure =
        crate::qr_pairing::OperatorEventsOnFailure(rig.daemon.rig.join("operator-events"));
    let seq = rig.ready().await;
    watch(&mut rig.phone).await;
    watch(&mut rig.witness).await;

    rig.introduce(seq).await;
    let question = enrollment_notice(&mut rig.phone, seq).await;
    let also_asked = enrollment_notice(&mut rig.witness, seq).await;
    assert_eq!(question["any_device"], true, "{question}");
    assert_eq!(
        question["computer"],
        rig.studio.public().to_hex(),
        "{question}"
    );
    assert_eq!(
        question["request_id"], also_asked["request_id"],
        "{also_asked}"
    );
    for notice in [&question, &also_asked] {
        let summary = notice["summary"].as_str().unwrap();
        assert!(
            summary.contains("\"server\"")
                && summary.contains("\"laptop\"")
                && summary.contains("with each other?"),
            "{notice}"
        );
    }
    assert_eq!(rig.stored(), 0, "the question is not an approval");

    request(
        &mut rig.phone,
        seq + 1,
        ANSWER,
        false,
        approval_params(&question, &rig.approval),
    )
    .await;
    // The query and the mutation have independent replies; either can win
    // the write race once the service has verified the person's answer.
    let first = frame(&mut rig.phone, |header| {
        matches!(header,
            FedHeader::CallFrame { effect, last: true, .. } if [seq, seq + 1].contains(&effect.seq)
        )
    })
    .await;
    let FedHeader::CallFrame { effect, kind, .. } = first.header else {
        unreachable!()
    };
    assert_eq!(kind, CallFrameKind::Response, "{:?}", first.body);
    assert_eq!(first.body, b"{}");
    let remaining = if effect.seq == seq { seq + 1 } else { seq };
    assert_eq!(
        terminal(&mut rig.phone, remaining).await,
        (CallFrameKind::Response, json!({})),
    );
    assert_eq!(rig.stored(), 1, "exactly one accepted introduction");
}

#[tokio::test]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn phone_introduction_follows_the_service_decision() {
    let binary = operator_daemon();
    for (script, policy, refusal) in [
        ("approve-interactively\n", "prompt", None),
        ("decline\n", "prompt", Some("the introduction was declined")),
        (
            "hang\n",
            "prompt",
            Some("nobody answered the introduction question in time"),
        ),
        (
            "approve-interactively\n",
            "refuse",
            Some("this computer's safety level allows this change only from the Alfonso app"),
        ),
    ] {
        let mut rig = Rig::start(&binary, script, "3000", policy).await;
        let events = rig.daemon.rig.join("operator-events");
        let _events_on_failure = crate::qr_pairing::OperatorEventsOnFailure(events.clone());
        let seq = rig.ready().await;
        let app_only = policy == "refuse";
        if app_only {
            watch(&mut rig.phone).await;
        }
        rig.introduce(seq).await;
        let (kind, body) = if app_only {
            // Stop on either the notice or terminal so a prompt cannot hide
            // behind the later refusal.
            let response = frame(&mut rig.phone, |header| match header {
                FedHeader::Notice { id: WATCH_ID } => true,
                FedHeader::CallFrame {
                    effect, last: true, ..
                } => effect.seq == seq,
                _ => false,
            })
            .await;
            let FedHeader::CallFrame { kind, .. } = response.header else {
                panic!("the service offered a question under app-only policy: {response:?}");
            };
            let log = std::fs::read_to_string(&events).unwrap_or_default();
            assert!(!log.contains("\"prompt_shown\""), "{log}");
            (kind, serde_json::from_slice(&response.body).unwrap())
        } else {
            terminal(&mut rig.phone, seq).await
        };
        if let Some(message) = refusal {
            assert_eq!(kind, CallFrameKind::Error, "{policy} {script:?}: {body}");
            assert_eq!(
                body,
                json!({"code":"not_available", "message":message}),
                "{policy} {script:?}"
            );
            assert_eq!(rig.stored(), 0, "{policy} {script:?}");
        } else {
            assert_eq!((kind, body), (CallFrameKind::Response, json!({})));
            assert_eq!(
                rig.stored(),
                1,
                "the local person's yes authorizes one introduction"
            );
        }
    }
}

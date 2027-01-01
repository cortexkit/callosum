use std::time::Duration;

use cortexkit_fed_client::{
    control::{relay_control_channel, RegistryUpdateView, RelayControlError},
    ClientStore,
};
use fed_core::{
    identity::{DeviceKeypair, PublicKey},
    pairing::{
        confirmation_words, declined_frame, derive_psk, granted_frame, pairing_trial, QrPayload,
    },
    transport::{read_handshake_record, NoiseSession},
};
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};

use super::*;
use crate::{
    routes::Computer,
    test_app::{by_id, App},
    test_rows::{row, sign_in, snapshot},
};

const WAIT: Duration = Duration::from_secs(30);
const SECRET: [u8; 32] = [0x5a; 32];

/// A computer that shows a pairing code, reduced to its side of the protocol.
struct ShownCode {
    key: Arc<DeviceKeypair>,
    listener: TcpListener,
}

impl ShownCode {
    async fn new() -> Self {
        Self {
            key: Arc::new(DeviceKeypair::generate().unwrap()),
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
        }
    }

    fn request(&self) -> Value {
        let code = QrPayload {
            computer_key: self.key.public(),
            secret: SECRET,
            expiry_unix: u32::MAX,
            name: "Example computer".into(),
            hints: vec![],
        };
        json!({"id": 1, "op": "pair", "code": code.encode().unwrap(),
            "addresses": [self.listener.local_addr().unwrap().to_string()]})
    }

    async fn accept(&self) -> (TcpStream, NoiseSession) {
        timeout(WAIT, async {
            let (mut stream, _) = self.listener.accept().await.unwrap();
            let first = read_handshake_record::<96>(&mut stream).await.unwrap();
            let psk = derive_psk(self.key.public(), &SECRET);
            let handshake = pairing_trial(&first, self.key.clone(), Some(&psk))
                .unwrap()
                .expect("the code's secret opens the handshake")
                .finish()
                .unwrap();
            let noise = handshake.send_message2(&mut stream).await.unwrap();
            (stream, noise)
        })
        .await
        .expect("the app didn't dial the computer")
    }
}

/// A joined device whose account lists itself and these computers.
fn joined(computers: &[PublicKey]) -> Arc<Device> {
    // Only a key like an app's may open the relay.
    let key = DeviceKeypair::generate_for_app().unwrap();
    let mut rows = vec![row(key.public(), &[], false)];
    rows.extend(computers.iter().map(|peer| row(*peer, &[], false)));
    let device = Arc::new(Device::new(key));
    let account = sign_in(device.store());
    apply(&device, &account, snapshot(rows));
    device
}

fn apply(device: &Device, account: &str, update: RegistryUpdateView) {
    device.store().apply_registry_view(account, update).unwrap();
}

/// Pair up to the question whether the computer accepted the words.
async fn until_granted(computer: &ShownCode, device: &Arc<Device>) -> (App, TcpStream) {
    let mut app = App::start(device.clone());
    app.send(computer.request()).await;
    let (mut stream, mut noise) = computer.accept().await;
    let words = confirmation_words(&noise.handshake_hash());
    assert_eq!(
        app.next().await,
        json!({"id": 1, "event": {"words": words}})
    );
    let early = app
        .ask(json!({"id": 2, "op": "pair_confirm", "pair": 1, "accepted": true}))
        .await;
    assert_eq!(early["error"]["code"], "nothing_to_confirm");
    noise.send_all(&mut stream, &granted_frame()).await.unwrap();
    assert_eq!(
        app.next().await,
        json!({"id": 1, "event": {"granted": true}})
    );
    assert!(!device.store().is_pinned(computer.key.public()).unwrap());
    (app, stream)
}

#[tokio::test]
async fn a_confirmed_grant_pairs_and_dials_the_computer() {
    let computer = ShownCode::new().await;
    let peer = computer.key.public();
    let device = joined(&[peer]);
    let (mut app, _stream) = until_granted(&computer, &device).await;
    app.send(json!({"id": 3, "op": "pair_confirm", "pair": 1, "accepted": true}))
        .await;
    assert_eq!(
        by_id([app.next().await, app.next().await]),
        [
            json!({"id": 1, "ok": {"computer": peer.fingerprint()}}),
            json!({"id": 3, "ok": {}}),
        ]
    );
    assert!(device.store().is_pinned(peer).unwrap());
    assert!(matches!(
        &*device.routes.computer().borrow(),
        Computer::Linked(_)
    ));
    // The ordinary connection comes to the address that worked for pairing.
    timeout(WAIT, computer.listener.accept())
        .await
        .expect("the paired computer isn't dialed")
        .unwrap();
    app.end().await;
}

/// The computer's old connection is still there while the person pairs again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_computer_that_is_paired_already_pairs_again_without_a_question() {
    let computer = ShownCode::new().await;
    let peer = computer.key.public();
    let device = joined(&[peer]);
    let (mut app, _stream) = until_granted(&computer, &device).await;
    app.send(json!({"id": 3, "op": "pair_confirm", "pair": 1, "accepted": true}))
        .await;
    by_id([app.next().await, app.next().await]);
    let _old = timeout(WAIT, computer.listener.accept()).await.unwrap();

    app.send(computer.request()).await;
    let (mut stream, mut noise) = loop {
        // The old link also dials this address, with another first message.
        let (mut stream, _) = timeout(WAIT, computer.listener.accept())
            .await
            .expect("the app didn't dial the computer again")
            .unwrap();
        let Ok(first) = read_handshake_record::<96>(&mut stream).await else {
            continue;
        };
        let psk = derive_psk(peer, &SECRET);
        let trial = pairing_trial(&first, computer.key.clone(), Some(&psk)).unwrap();
        if let Some(handshake) = trial.and_then(|trial| trial.finish().ok()) {
            let noise = handshake.send_message2(&mut stream).await.unwrap();
            break (stream, noise);
        }
    };
    assert!(app.next().await["event"]["words"].is_array());
    noise.send_all(&mut stream, &granted_frame()).await.unwrap();
    assert_eq!(
        app.next().await,
        json!({"id": 1, "ok": {"computer": peer.fingerprint()}})
    );
    app.end().await;
}

#[tokio::test]
async fn a_no_and_an_end_before_the_answer_save_nothing() {
    for answered in [true, false] {
        let computer = ShownCode::new().await;
        let device = joined(&[computer.key.public()]);
        let (mut app, _stream) = until_granted(&computer, &device).await;
        if answered {
            app.send(json!({"id": 3, "op": "pair_confirm", "pair": 1, "accepted": false}))
                .await;
            let [pair, confirm] = by_id([app.next().await, app.next().await]);
            assert_eq!(pair["error"]["code"], "not_confirmed", "{pair}");
            assert_eq!(confirm, json!({"id": 3, "ok": {}}));
            assert_eq!(app.end().await, [] as [Value; 0]);
        } else {
            let rest = app.end().await;
            assert_eq!(rest.len(), 1, "{rest:?}");
            assert_eq!(rest[0]["id"], 1);
            assert_eq!(rest[0]["error"]["code"], "stopped");
        }
        assert!(!device.store().is_pinned(computer.key.public()).unwrap());
        assert!(matches!(
            &*device.routes.computer().borrow(),
            Computer::NotPaired
        ));
    }
}

#[tokio::test]
async fn a_computer_that_declines_or_stays_silent_is_not_saved() {
    for (declines, code) in [(true, "declined"), (false, "no_answer")] {
        let computer = ShownCode::new().await;
        let device = joined(&[computer.key.public()]);
        let mut app = App::start(device.clone());
        app.send(computer.request()).await;
        if declines {
            let (mut stream, mut noise) = computer.accept().await;
            noise
                .send_all(&mut stream, &declined_frame())
                .await
                .unwrap();
            assert!(app.next().await["event"]["words"].is_array());
        } else {
            // What a computer does for a device it doesn't know.
            drop(computer.listener.accept().await.unwrap());
        }
        let answer = app.next().await;
        assert_eq!(answer["error"]["code"], code, "{answer}");
        assert!(!device.store().is_pinned(computer.key.public()).unwrap());
    }
}

#[tokio::test]
async fn a_computer_outside_the_device_list_is_not_dialed() {
    let computer = ShownCode::new().await;
    let without_list = {
        let device = Arc::new(Device::new(DeviceKeypair::generate().unwrap()));
        sign_in(device.store());
        device
    };
    for (device, code) in [(joined(&[]), "not_in_account"), (without_list, "not_ready")] {
        let answer = App::start(device).ask(computer.request()).await;
        assert_eq!(answer["error"]["code"], code, "{answer}");
    }
    assert!(
        timeout(Duration::from_millis(200), computer.listener.accept())
            .await
            .is_err(),
        "the computer was dialed"
    );
}

#[tokio::test]
async fn other_texts_and_newer_codes_have_their_own_errors() {
    let mut app = App::start(joined(&[]));
    for (text, code) in [
        ("https://service.example", "not_a_pairing_code"),
        ("ckpair:2/example", "newer_version"),
    ] {
        let answer = app.ask(json!({"id": 1, "op": "pair", "code": text})).await;
        assert_eq!(answer["error"]["code"], code, "{answer}");
        assert!(!answer.to_string().contains(text), "{answer}");
    }
}

#[tokio::test]
async fn a_joined_device_asks_for_the_relay_when_no_address_answers() {
    let offline = RelayControlError::Refused {
        code: "target_offline".into(),
        message: String::new(),
        retry_after_ms: None,
    };
    for (refusal, code) in [
        (RelayControlError::Unavailable, "no_network_path"),
        (offline, "computer_offline"),
    ] {
        let computer = ShownCode::new().await;
        let peer = computer.key.public();
        let device = joined(&[peer]);
        let (relay, mut requests) = relay_control_channel();
        device.routes.lend_relay(relay);
        // Nobody listens on this port. The socket stays bound, so no other test can get the port
        // and answer on it.
        let nobody = tokio::net::TcpSocket::new_v4().unwrap();
        nobody.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut request = computer.request();
        request["addresses"] = json!([nobody.local_addr().unwrap().to_string()]);
        drop(computer);
        let mut app = App::start(device);
        app.send(request).await;
        let asked = timeout(WAIT, requests.recv()).await.unwrap().unwrap();
        assert_eq!(asked.peer, peer);
        assert!(asked.response.send(Err(refusal)).is_ok());
        let answer = app.next().await;
        assert_eq!(answer["error"]["code"], code, "{answer}");
    }
}

#[test]
fn a_pairing_over_the_relay_teaches_no_address() {
    let given = ["127.0.0.1:9444".to_owned()];
    let learned = |address: &str| match hints(&given, address.into()) {
        Hints::Learned(addresses) => (false, addresses),
        Hints::Given(addresses) => (true, addresses),
    };
    assert_eq!(learned(RELAY_ADDRESS), (false, vec![]));
    assert_eq!(learned(&given[0]), (true, given.to_vec()));
    let other = "192.0.2.1:9444";
    assert_eq!(learned(other), (false, vec![other.to_owned()]));
}

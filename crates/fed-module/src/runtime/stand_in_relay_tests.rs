// A stand-in for the account's relay, for tests of what runs over its pipes.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fed_core::{
    identity::{DeviceKeypair, PublicKey},
    rdv::{
        canonical_json, DecimalString, PipeSide, RelayChallenge, RelayGrant, RelayReady,
        ServerMessage,
    },
};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tokio_tungstenite::{
    accept_async,
    tungstenite::{Error, Message},
};

const RELAY_PIPE: &str = "01JTESTREAYZPJPE0000000000";

/// `keypair` with a key to sign for the account service, which redeeming a
/// grant needs. The recorded key of the pairing tests' computer has none.
pub(crate) fn signing(keypair: &DeviceKeypair) -> std::sync::Arc<DeviceKeypair> {
    let mut keypair = keypair.clone();
    keypair.complete_for_vault(None).unwrap();
    std::sync::Arc::new(keypair)
}

pub(crate) fn relay_ticket(
    relay: SocketAddr,
    side: PipeSide,
    peer: PublicKey,
) -> crate::rdv_relay::RelayGrantTicket {
    crate::rdv_relay::relay_ticket_for_test(
        "account-a".into(),
        format!("ws://{relay}"),
        true,
        RelayGrant {
            of_seq: None,
            server_seq: DecimalString::new("1").unwrap(),
            pipe_id: RELAY_PIPE.into(),
            relay_url: format!("ws://{relay}/v1/pipe/{RELAY_PIPE}"),
            pipe_token: URL_SAFE_NO_PAD.encode(b"pipe-token"),
            side,
            peer: peer.to_hex(),
            issued_at_ms: DecimalString::new("1700000000000").unwrap(),
            expires_at_ms: DecimalString::new("4102444800000").unwrap(),
        },
    )
}

/// One pipe: both sides' setup (challenge, hello, ready) as rdv-wire §7.2
/// frames them, then every data message is passed to the other side. When one
/// side goes, the relay closes the other.
pub(crate) async fn stand_in_relay() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut sides = Vec::new();
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            let challenge = RelayChallenge {
                challenge_id: "01JCHALLENGE000000000000000".into(),
                nonce: "55".repeat(32),
                server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                expires_at_ms: DecimalString::from(4102444800000_u64),
            };
            ws.send(text(&ServerMessage::RelayChallenge(challenge)))
                .await
                .unwrap();
            let _hello = ws.next().await.unwrap().unwrap();
            sides.push(ws);
        }
        for ws in &mut sides {
            let ready = RelayReady {
                server_seq: Some(DecimalString::from(2)),
            };
            ws.send(text(&ServerMessage::RelayReady(ready)))
                .await
                .unwrap();
        }
        let (second_tx, second_rx) = sides.pop().unwrap().split();
        let (first_tx, first_rx) = sides.pop().unwrap().split();
        tokio::select! {
            () = pass(first_rx, second_tx) => {}
            () = pass(second_rx, first_tx) => {}
        }
    });
    (addr, task)
}

fn text(message: &ServerMessage) -> Message {
    Message::Text(canonical_json(message).unwrap().into())
}

async fn pass(
    mut from: impl Stream<Item = Result<Message, Error>> + Unpin,
    mut to: impl Sink<Message> + Unpin,
) {
    while let Some(Ok(message)) = from.next().await {
        if message.is_binary() && to.send(message).await.is_err() {
            return;
        }
    }
    let _ = to.close().await;
}

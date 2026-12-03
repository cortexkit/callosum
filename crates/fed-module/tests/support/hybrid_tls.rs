use std::time::Duration;

use rustls::{server::Acceptor, NamedGroup};
use tokio::{io::AsyncReadExt, net::TcpListener, time::timeout};

pub(crate) async fn assert_loopback_client_hello(listener: TcpListener) {
    let record = timeout(Duration::from_secs(30), async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut header = [0; 5];
        socket.read_exact(&mut header).await.unwrap();
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let mut record = header.to_vec();
        record.resize(header.len() + len, 0);
        socket
            .read_exact(&mut record[header.len()..])
            .await
            .unwrap();
        record
    })
    .await
    .expect("did not receive a ClientHello over loopback");
    assert_client_hello(&record);
}

pub(crate) fn assert_client_hello(record: &[u8]) {
    let mut acceptor = Acceptor::default();
    let mut wire = record;
    acceptor.read_tls(&mut wire).unwrap();
    let accepted = acceptor
        .accept()
        .unwrap_or_else(|(error, _)| panic!("invalid ClientHello: {error}"))
        .expect("first record must contain the ClientHello");
    let hello = accepted.client_hello();
    let groups = hello.named_groups().expect("missing supported_groups");
    assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
    assert!(groups.contains(&NamedGroup::X25519));

    // Rustls exposes supported_groups but not key_share. Read the latter from
    // the same ClientHello to distinguish advertising hybrid from sending a share.
    const KEY_SHARE: u16 = 51;
    let mut hello = &record[5 + 4..]; // Skip TLS record and handshake headers.
    take(&mut hello, 2 + 32); // legacy_version and random
    let session_id_len = take(&mut hello, 1)[0].into();
    take(&mut hello, session_id_len);
    take_vector(&mut hello); // cipher_suites
    let compression_len = take(&mut hello, 1)[0].into();
    take(&mut hello, compression_len);
    let mut extensions = take_vector(&mut hello);
    while !extensions.is_empty() {
        let kind = take_u16(&mut extensions);
        let mut body = take_vector(&mut extensions);
        if kind == KEY_SHARE {
            let mut shares = take_vector(&mut body);
            assert_eq!(take_u16(&mut shares), u16::from(NamedGroup::X25519MLKEM768));
            assert!(
                !take_vector(&mut shares).is_empty(),
                "empty hybrid key share"
            );
            return;
        }
    }
    panic!("missing key_share extension");
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> &'a [u8] {
    let (value, rest) = input.split_at(len);
    *input = rest;
    value
}

fn take_u16(input: &mut &[u8]) -> u16 {
    u16::from_be_bytes(take(input, 2).try_into().unwrap())
}

fn take_vector<'a>(input: &mut &'a [u8]) -> &'a [u8] {
    let len = usize::from(take_u16(input));
    take(input, len)
}

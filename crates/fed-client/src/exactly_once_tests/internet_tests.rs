//! Real connections to local servers. The computer's certificate list belongs to
//! the whole process, so each case with its own list runs in a child process.

use std::{
    io::{Read, Write},
    net::TcpListener,
    path::PathBuf,
    process::Command,
    str::FromStr,
    sync::Arc,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures_util::StreamExt;
use p256::{
    ecdsa::{DerSignature, SigningKey},
    pkcs8::EncodePrivateKey,
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    ServerConfig, ServerConnection, StreamOwned,
};
use tokio_tungstenite::{tungstenite::Message, MaybeTlsStream};
use x509_cert::{
    builder::{Builder, CertificateBuilder, Profile},
    der::{
        asn1::{Ia5String, UtcTime},
        pem::LineEnding,
        Encode, EncodePem,
    },
    ext::pkix::{name::GeneralName, SubjectAltName},
    name::Name,
    serial_number::SerialNumber,
    spki::SubjectPublicKeyInfoOwned,
    time::{Time, Validity},
    Certificate,
};

use super::{client_config, connect_websocket, http_client_builder};

/// The ports of the servers for the child, in the order of [`SERVERS`].
const PORTS: &str = "CK_FED_CLIENT_TEST_TLS_PORTS";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const HANG_GUARD: Duration = Duration::from_secs(30);
/// A good certificate, one for another name, and one that expired yesterday.
const SERVERS: [(&str, i32); 3] = [("localhost", 1), ("other.example", 1), ("localhost", -1)];

struct Authority {
    name: Name,
    key: SigningKey,
}

impl Authority {
    fn new() -> Self {
        Self {
            name: Name::from_str("CN=Company that inspects connections").unwrap(),
            key: new_key(),
        }
    }

    fn certificate(&self) -> Certificate {
        self.sign(Profile::Root, self.name.clone(), &self.key, None, 1)
    }

    /// `valid_for_days` is negative for a certificate that has expired.
    fn sign(
        &self,
        profile: Profile,
        subject: Name,
        key: &SigningKey,
        host: Option<&str>,
        valid_for_days: i32,
    ) -> Certificate {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let end = if valid_for_days < 0 {
            now - DAY * valid_for_days.unsigned_abs()
        } else {
            now + DAY * valid_for_days.unsigned_abs()
        };
        let time = |at| Time::UtcTime(UtcTime::from_unix_duration(at).unwrap());
        let mut builder = CertificateBuilder::new(
            profile,
            SerialNumber::from(rand::random::<u32>()),
            Validity {
                not_before: time(now - DAY * 10),
                not_after: time(end),
            },
            subject,
            SubjectPublicKeyInfoOwned::from_key(*key.verifying_key()).unwrap(),
            &self.key,
        )
        .unwrap();
        if let Some(host) = host {
            let host = GeneralName::DnsName(Ia5String::new(host).unwrap());
            builder.add_extension(&SubjectAltName(vec![host])).unwrap();
        }
        builder.build::<DerSignature>().unwrap()
    }

    fn server(&self, host: &str, valid_for_days: i32) -> ServerConfig {
        let key = new_key();
        let profile = Profile::Leaf {
            issuer: self.name.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        };
        let subject = Name::from_str("CN=Test server").unwrap();
        let certificate = self.sign(profile, subject, &key, Some(host), valid_for_days);
        let certificate = CertificateDer::from(certificate.to_der().unwrap());
        let key = PrivatePkcs8KeyDer::from(key.to_pkcs8_der().unwrap().as_bytes().to_vec());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], PrivateKeyDer::Pkcs8(key))
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        config
    }
}

fn new_key() -> SigningKey {
    loop {
        // Practically every value is a key; zero, for example, isn't.
        if let Ok(key) = SigningKey::from_slice(&rand::random::<[u8; 32]>()) {
            return key;
        }
    }
}

/// Answers an HTTP request with the ALPN protocol of the connection, and a
/// WebSocket with one message. It ends with the test process.
fn serve(config: ServerConfig) -> u16 {
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for socket in listener.incoming() {
            let connection = ServerConnection::new(config.clone()).unwrap();
            // An error here is a client that refused the certificate.
            let _ = answer(StreamOwned::new(connection, socket.unwrap()));
        }
    });
    port
}

fn answer(
    mut stream: StreamOwned<ServerConnection, std::net::TcpStream>,
) -> Result<(), Box<dyn std::error::Error>> {
    stream.sock.set_read_timeout(Some(HANG_GUARD))?;
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    // Only the HTTP client offers a protocol.
    if let Some(protocol) = stream.conn.alpn_protocol().map(<[u8]>::to_vec) {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            request.extend(byte);
        }
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            protocol.len()
        );
        stream.write_all(head.as_bytes())?;
        stream.write_all(&protocol)?;
        stream.flush()?;
    } else {
        let mut socket =
            tokio_tungstenite::tungstenite::accept(stream).map_err(|error| error.to_string())?;
        socket.send(Message::text("hello"))?;
        while socket.read().is_ok() {}
    }
    Ok(())
}

/// The ALPN protocol that the server saw.
async fn https(port: u16) -> Result<String, String> {
    let client = http_client_builder()
        .no_proxy()
        .timeout(HANG_GUARD)
        .build()
        .unwrap();
    let url = format!("https://localhost:{port}/");
    let response = client.get(url).send().await;
    let response = response.map_err(|error| format!("{error:?}"))?;
    Ok(response.text().await.unwrap())
}

async fn websocket(port: u16) -> Result<String, String> {
    let connect = connect_websocket(format!("wss://localhost:{port}/"), None);
    let (mut socket, _) = tokio::time::timeout(HANG_GUARD, connect)
        .await
        .unwrap()
        .map_err(|error| format!("{error:?}"))?;
    let MaybeTlsStream::Rustls(tls) = socket.get_ref() else {
        panic!("wss:// connects with rustls")
    };
    assert!(
        tls.get_ref().0.nodelay().unwrap(),
        "the end of a hello must not wait for an acknowledgement"
    );
    let message = tokio::time::timeout(HANG_GUARD, socket.next())
        .await
        .unwrap();
    Ok(message.unwrap().unwrap().into_text().unwrap().to_string())
}

#[track_caller]
fn assert_refused(result: Result<String, String>, reason: &str) {
    let error = result.unwrap_err();
    assert!(error.contains(reason), "expected {reason}: {error}");
}

/// Runs the test `child` in a process whose list is the file `list`, or the
/// system's own without one.
fn run_child(child: &str, ports: &str, list: Option<&PathBuf>) {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", &format!("internet::tests::{child}")])
        .args(["--ignored", "--nocapture"])
        .env(PORTS, ports)
        .env_remove("SSL_CERT_DIR")
        .env_remove("SSL_CERT_FILE");
    if let Some(list) = list {
        command.env("SSL_CERT_FILE", list);
    }
    let output = command.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{child}\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn ports() -> Vec<u16> {
    let ports = std::env::var(PORTS).unwrap();
    ports.split(',').map(|port| port.parse().unwrap()).collect()
}

#[test]
fn the_computers_list_counts_for_https_and_websockets() {
    let authority = Authority::new();
    let ports = SERVERS.map(|(host, days)| serve(authority.server(host, days)).to_string());
    let ports = ports.join(",");
    let list = std::env::temp_dir().join(format!(
        "fed-client-authority-{}-{:x}.pem",
        std::process::id(),
        rand::random::<u64>()
    ));
    let pem = authority.certificate().to_pem(LineEnding::LF).unwrap();
    std::fs::write(&list, pem).unwrap();

    run_child("child_with_the_authority", &ports, Some(&list));
    run_child("child_without_the_authority", &ports, None);

    std::fs::remove_file(&list).unwrap();
}

#[tokio::test]
#[ignore = "runs as a child process of the_computers_list_counts_for_https_and_websockets"]
async fn child_with_the_authority() {
    let [good, wrong_name, expired] = ports()[..] else {
        panic!("three servers")
    };

    assert_eq!(https(good).await.unwrap(), "http/1.1");
    assert_eq!(websocket(good).await.unwrap(), "hello");
    assert!(cortexkit_tls::used_computer_list());

    assert_refused(https(wrong_name).await, "NotValidForName");
    assert_refused(websocket(wrong_name).await, "NotValidForName");
    assert_refused(https(expired).await, "Expired");
    assert_refused(websocket(expired).await, "Expired");
}

#[tokio::test]
#[ignore = "runs as a child process of the_computers_list_counts_for_https_and_websockets"]
async fn child_without_the_authority() {
    // rustls looks at the dates of a certificate before it looks for the issuer.
    let reasons = ["UnknownIssuer", "UnknownIssuer", "Expired"];
    for (port, reason) in ports().into_iter().zip(reasons) {
        assert_refused(https(port).await, reason);
        assert_refused(websocket(port).await, reason);
    }
    assert!(!cortexkit_tls::used_computer_list());
}

#[test]
fn every_caller_gets_the_same_configuration() {
    assert!(Arc::ptr_eq(&client_config(), &client_config()));
}

#[tokio::test]
async fn https_requests_prefer_hybrid_tls_with_x25519_fallback() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (_, result) = tokio::join!(
        crate::hybrid_tls::assert_loopback_client_hello(listener),
        https(port)
    );
    result.unwrap_err();
}

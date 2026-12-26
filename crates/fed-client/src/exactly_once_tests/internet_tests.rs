//! Real connections to local servers. The computer's certificate list and proxy
//! settings belong to the whole process, so cases set them in child processes.

use std::{
    error::Error,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::Command,
    str::FromStr,
    sync::{mpsc, Arc},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cortexkit_tls::{fault, proxy::ProxyError, Fault};
use futures_util::StreamExt;
use p256::{
    ecdsa::{DerSignature, SigningKey},
    pkcs8::EncodePrivateKey,
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    ServerConfig, ServerConnection, StreamOwned,
};
use tokio::time::Instant;
use tokio_tungstenite::{
    tungstenite::{client::IntoClientRequest, Message},
    MaybeTlsStream,
};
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

use super::{client_config, connect_websocket, http_client_builder, WebSocketConnectError};
use crate::enrollment::EnrollmentError;

/// The ports of the servers for the child, in the order of [`SERVERS`].
const PORTS: &str = "CK_FED_CLIENT_TEST_TLS_PORTS";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const HANG_GUARD: Duration = Duration::from_secs(30);
const PROXY_TARGET: &str = "account-proxy-test.invalid";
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

fn read_head(stream: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        head.extend(byte);
    }
    Ok(head)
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
        read_head(&mut stream)?;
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
    https_at(http_client_builder().no_proxy(), "localhost", port)
        .await
        .map_err(|error| format!("{error:?}"))
}

async fn https_at(
    builder: reqwest::ClientBuilder,
    host: &str,
    port: u16,
) -> Result<String, reqwest::Error> {
    let client = builder.timeout(HANG_GUARD).build().unwrap();
    let url = format!("https://{host}:{port}/");
    client.get(url).send().await?.text().await
}

async fn websocket(port: u16) -> Result<String, String> {
    websocket_at("localhost", port)
        .await
        .map_err(|error| format!("{error:?}"))
}

async fn websocket_at(host: &str, port: u16) -> Result<String, WebSocketConnectError> {
    let request = format!("wss://{host}:{port}/")
        .into_client_request()
        .unwrap();
    let deadline = Instant::now() + HANG_GUARD;
    let connect = connect_websocket(request, None, deadline);
    let (mut socket, _) = tokio::time::timeout_at(deadline, connect).await.unwrap()?;
    let MaybeTlsStream::Rustls(tls) = socket.get_ref() else {
        panic!("wss:// connects with rustls")
    };
    assert!(
        tls.get_ref().0.tcp_stream().nodelay().unwrap(),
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
fn child_command(child: &str, ports: &str, list: Option<&PathBuf>) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", &format!("internet::tests::{child}")])
        .args(["--ignored", "--nocapture"])
        .env(PORTS, ports)
        .env_remove("SSL_CERT_DIR")
        .env_remove("SSL_CERT_FILE");
    for variable in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ] {
        command.env_remove(variable);
    }
    if let Some(list) = list {
        command.env("SSL_CERT_FILE", list);
    }
    command
}

fn run_child(mut command: Command) {
    let output = command.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{command:?}\n{stdout}\n{}",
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
    let list = write_authority(&authority);

    run_child(child_command(
        "child_with_the_authority",
        &ports,
        Some(&list),
    ));
    run_child(child_command("child_without_the_authority", &ports, None));

    std::fs::remove_file(&list).unwrap();
}

fn write_authority(authority: &Authority) -> PathBuf {
    let list = std::env::temp_dir().join(format!(
        "fed-client-authority-{}-{:x}.pem",
        std::process::id(),
        rand::random::<u64>()
    ));
    let pem = authority.certificate().to_pem(LineEnding::LF).unwrap();
    std::fs::write(&list, pem).unwrap();

    list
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

/// A proxy that knows the test-only name and, on success, carries bytes to the
/// TLS server without seeing the HTTP or WebSocket traffic inside the tunnel.
fn serve_proxy(
    target_port: u16,
    response: &'static [u8],
    tunnel: bool,
    connections: usize,
) -> (String, mpsc::Receiver<Vec<u8>>) {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", proxy.local_addr().unwrap());
    let (observed, requests) = mpsc::channel();
    thread::spawn(move || {
        for socket in proxy.incoming().take(connections) {
            let mut socket = socket.unwrap();
            socket.set_read_timeout(Some(HANG_GUARD)).unwrap();
            observed.send(read_head(&mut socket).unwrap()).unwrap();
            if tunnel {
                let server = TcpStream::connect(("127.0.0.1", target_port)).unwrap();
                server.set_read_timeout(Some(HANG_GUARD)).unwrap();
                socket.write_all(response).unwrap();
                copy_tunnel(socket, server);
            } else {
                socket.write_all(response).unwrap();
            }
        }
    });
    (url, requests)
}

fn copy_tunnel(mut client: TcpStream, mut server: TcpStream) {
    use std::{io::copy, net::Shutdown};
    let mut upstream_read = client.try_clone().unwrap();
    let mut upstream_write = server.try_clone().unwrap();
    thread::scope(|scope| {
        scope.spawn(move || {
            let _ = copy(&mut upstream_read, &mut upstream_write);
            let _ = upstream_write.shutdown(Shutdown::Write);
        });
        let _ = copy(&mut server, &mut client);
        let _ = client.shutdown(Shutdown::Write);
    });
}

fn assert_connect_requests(requests: mpsc::Receiver<Vec<u8>>, target_port: u16, count: usize) {
    let authority = format!("CONNECT {PROXY_TARGET}:{target_port} HTTP/1.1\r\n");
    let requests: Vec<_> = requests.try_iter().collect();
    assert_eq!(requests.len(), count);
    for request in requests {
        assert!(request.starts_with(authority.as_bytes()), "{request:?}");
    }
}

#[test]
fn https_and_websockets_use_the_computers_proxy_and_verify_the_target() {
    let authority = Authority::new();
    let list = write_authority(&authority);
    const CONNECTED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
    let count = 2 + usize::from(cfg!(feature = "daemon-host"));
    for (host, child, count) in [
        (PROXY_TARGET, "child_uses_proxy", count),
        ("localhost", "child_checks_the_target_certificate", 2),
    ] {
        let port = serve(authority.server(host, 1));
        let (proxy, requests) = serve_proxy(port, CONNECTED, true, count);
        let mut command = child_command(child, &port.to_string(), Some(&list));
        command.env("HTTPS_PROXY", proxy);
        run_child(command);
        assert_connect_requests(requests, port, count);
    }
    std::fs::remove_file(list).unwrap();
}

#[tokio::test]
#[ignore = "runs as a child process with its own proxy and certificate settings"]
async fn child_uses_proxy() {
    let port = ports()[0];
    assert_eq!(
        https_at(http_client_builder(), PROXY_TARGET, port)
            .await
            .unwrap(),
        "http/1.1"
    );
    assert_eq!(websocket_at(PROXY_TARGET, port).await.unwrap(), "hello");
    #[cfg(feature = "daemon-host")]
    tokio::task::spawn_blocking(move || {
        let client = super::blocking_http_client_builder()
            .timeout(HANG_GUARD)
            .build()
            .unwrap();
        let response = client
            .get(format!("https://{PROXY_TARGET}:{port}/"))
            .send()
            .unwrap();
        assert_eq!(response.text().unwrap(), "http/1.1");
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "runs as a child process with its own proxy and certificate settings"]
async fn child_checks_the_target_certificate() {
    let port = ports()[0];
    let http_error = https_at(http_client_builder(), PROXY_TARGET, port)
        .await
        .unwrap_err();
    assert_eq!(fault(&http_error), Fault::WrongHost, "{http_error:?}");
    let ws_error = websocket_at(PROXY_TARGET, port).await.unwrap_err();
    assert_eq!(fault(&ws_error), Fault::WrongHost, "{ws_error:?}");
}

#[test]
fn a_failed_proxy_is_an_error_not_a_direct_connection() {
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    target.set_nonblocking(true).unwrap();
    let port = target.local_addr().unwrap().port();
    for (response, expected) in [
        (b"HTTP/1.1 403 Forbidden\r\n\r\n".as_slice(), Fault::ProxyRefused),
        (b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\n\r\n".as_slice(), Fault::ProxyWantsSignIn),
    ] {
        let (proxy, requests) = serve_proxy(port, response, false, 2);
        check_proxy_fault(port, &proxy, expected);
        assert_connect_requests(requests, port, 2);
        assert_eq!(target.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    }
    let unused = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = format!("http://{}", unused.local_addr().unwrap());
    drop(unused);
    check_proxy_fault(port, &proxy, Fault::ProxyUnreachable);
    assert_eq!(
        target.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

fn check_proxy_fault(port: u16, proxy: &str, expected: Fault) {
    let mut command = child_command(
        "child_cannot_reach_target_through_proxy",
        &port.to_string(),
        None,
    );
    command
        .env("HTTPS_PROXY", proxy)
        .env("CK_FED_CLIENT_TEST_PROXY_FAULT", expected.as_str());
    run_child(command);
}

#[tokio::test]
#[ignore = "runs as a child process with its own proxy settings"]
async fn child_cannot_reach_target_through_proxy() {
    let expected = std::env::var("CK_FED_CLIENT_TEST_PROXY_FAULT").unwrap();
    let port = ports()[0];
    let http_error = https_at(http_client_builder(), PROXY_TARGET, port)
        .await
        .unwrap_err();
    assert_eq!(fault(&http_error).as_str(), expected, "{http_error:?}");
    // Somebody who signs in for the first time has only this error to go by.
    let sign_in = EnrollmentError::unreachable(&http_error);
    assert!(
        matches!(sign_in, EnrollmentError::Transport(fault) if fault.as_str() == expected),
        "{sign_in:?}"
    );
    assert!(sign_in.to_string().contains("proxy"), "{sign_in}");
    let ws_error = websocket_at(PROXY_TARGET, port).await.unwrap_err();
    assert_eq!(fault(&ws_error).as_str(), expected, "{ws_error:?}");
    assert!(ws_error.source().unwrap().is::<ProxyError>());
}

/// A wrong setting must not lead around the proxy. `reqwest` doesn't say why the
/// address can't be used, so only the WebSocket is asked for the reason.
#[test]
fn a_proxy_setting_that_cannot_be_used_is_an_error_not_a_direct_connection() {
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    target.set_nonblocking(true).unwrap();
    let port = target.local_addr().unwrap().port();
    for (setting, expected) in [
        ("socks4://127.0.0.1:1080", Fault::Other),
        ("http://127.0.0.1:port", Fault::Other),
        ("http://xn--a:3128", Fault::ProxyUnreachable),
    ] {
        let mut command = child_command(
            "child_has_an_unusable_proxy_setting",
            &port.to_string(),
            None,
        );
        command
            .env("HTTPS_PROXY", setting)
            .env("CK_FED_CLIENT_TEST_PROXY_FAULT", expected.as_str());
        run_child(command);
        assert_eq!(
            target.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "{setting}"
        );
    }
}

#[tokio::test]
#[ignore = "runs as a child process with its own proxy settings"]
async fn child_has_an_unusable_proxy_setting() {
    let expected = std::env::var("CK_FED_CLIENT_TEST_PROXY_FAULT").unwrap();
    let port = ports()[0];
    let http_error = https_at(http_client_builder(), PROXY_TARGET, port)
        .await
        .unwrap_err();
    assert_eq!(
        fault(&http_error),
        Fault::ProxyUnreachable,
        "{http_error:?}"
    );
    let ws_error = websocket_at(PROXY_TARGET, port).await.unwrap_err();
    assert_eq!(fault(&ws_error).as_str(), expected, "{ws_error:?}");
}

#[test]
fn a_silent_proxy_is_reported_before_the_websocket_deadline() {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
    let (closed, observed) = mpsc::channel();
    thread::spawn(move || {
        let (mut socket, _) = proxy.accept().unwrap();
        socket.set_read_timeout(Some(HANG_GUARD)).unwrap();
        let request = read_head(&mut socket).unwrap();
        assert!(request.starts_with(format!("CONNECT {PROXY_TARGET}:443 ").as_bytes()));
        // Never answer CONNECT. The timed-out attempt must close the socket.
        assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        closed.send(()).unwrap();
    });
    let mut command = child_command("child_times_out_inside_websocket_connect", "", None);
    command.env("HTTPS_PROXY", proxy_url);
    run_child(command);
    observed.recv_timeout(HANG_GUARD).unwrap();
}

#[tokio::test]
#[ignore = "runs as a child process with its own proxy settings"]
async fn child_times_out_inside_websocket_connect() {
    let request = format!("wss://{PROXY_TARGET}/")
        .into_client_request()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let error = tokio::time::timeout_at(deadline, connect_websocket(request, None, deadline))
        .await
        .expect("the proxy timeout should come before the whole-call timeout")
        .unwrap_err();
    assert_eq!(fault(&error), Fault::ProxyUnreachable, "{error:?}");
}

#[test]
fn no_proxy_and_local_addresses_go_direct() {
    let authority = Authority::new();
    let list = write_authority(&authority);
    let port = serve(authority.server("localhost", 1));
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    proxy.set_nonblocking(true).unwrap();
    let mut command = child_command("child_goes_direct", &port.to_string(), Some(&list));
    command.env(
        "HTTPS_PROXY",
        format!("http://{}", proxy.local_addr().unwrap()),
    );
    command.env("NO_PROXY", PROXY_TARGET);
    run_child(command);
    assert_eq!(
        proxy.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    std::fs::remove_file(list).unwrap();
}

#[tokio::test]
#[ignore = "runs as a child process with its own proxy and certificate settings"]
async fn child_goes_direct() {
    let port = ports()[0];
    assert_eq!(
        https_at(http_client_builder(), "localhost", port)
            .await
            .unwrap(),
        "http/1.1"
    );
    assert_eq!(websocket_at("localhost", port).await.unwrap(), "hello");

    // The made-up name resolves only at the proxy. The direct attempts fail
    // without even talking to a proxy, as the parent verifies at its listener.
    let http_error = https_at(http_client_builder(), PROXY_TARGET, port)
        .await
        .unwrap_err();
    assert_eq!(fault(&http_error), Fault::Other, "{http_error:?}");
    let ws_error = websocket_at(PROXY_TARGET, port).await.unwrap_err();
    let direct = ws_error
        .source()
        .unwrap()
        .downcast_ref::<ProxyError>()
        .unwrap();
    assert_eq!(
        direct.code(),
        cortexkit_tls::proxy::ProxyErrorCode::ConnectionFailed
    );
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

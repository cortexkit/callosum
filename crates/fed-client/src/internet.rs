//! The settings of every connection to the internet.
//!
//! Some antivirus programs and company networks open encrypted connections and
//! close them again with a certificate of their own, which stands on the
//! computer's own certificate list. So the check accepts that list too, but asks
//! it only when the built-in list doesn't know the issuer. The rules are in the
//! README of `cortexkit-tls`.
//!
//! Only for ordinary connections to the internet, never for links between
//! devices, signatures, a pinned server or this computer's own service: whoever
//! administers the computer can add to its list.

use std::sync::{Arc, LazyLock};

use rustls::ClientConfig;
use tokio::net::TcpStream;
use tokio_tungstenite::{
    connect_async_tls_with_config,
    tungstenite::{
        self, client::IntoClientRequest, handshake::client::Response, protocol::WebSocketConfig,
    },
    Connector, MaybeTlsStream, WebSocketStream,
};

// The tests run local servers without deadlines on their writes, so they live in
// the test-only directory that the network-write scan skips.
#[cfg(test)]
#[path = "exactly_once_tests/internet_tests.rs"]
mod tests;

/// The one TLS configuration of this process. It offers the X25519MLKEM768
/// hybrid key exchange first, and no ALPN protocol. It names its crypto provider
/// itself, so the process needs no default one.
pub fn client_config() -> Arc<ClientConfig> {
    static CONFIG: LazyLock<Arc<ClientConfig>> = LazyLock::new(|| {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = cortexkit_tls::client_config(provider)
            .expect("the AWS-LC provider has cipher suites for the default protocol versions");
        Arc::new(config)
    });
    CONFIG.clone()
}

/// For HTTP/1.1 only. `reqwest` names the protocol itself only in settings that
/// it makes itself.
fn http_config() -> ClientConfig {
    let mut config = ClientConfig::clone(&client_config());
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// An HTTP client for the internet. The caller sets the timeout and the rules
/// for redirects and proxies.
pub fn http_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder().use_preconfigured_tls(http_config())
}

/// [`http_client_builder`] for a thread without an async runtime.
#[cfg(feature = "daemon-host")]
pub fn blocking_http_client_builder() -> reqwest::blocking::ClientBuilder {
    reqwest::blocking::Client::builder().use_preconfigured_tls(http_config())
}

/// Opens a WebSocket. The caller sets the timeout.
// The connect functions of `tokio-tungstenite` return the same large error.
#[allow(clippy::result_large_err)]
pub(crate) async fn connect_websocket(
    request: impl IntoClientRequest + Unpin,
    config: Option<WebSocketConfig>,
) -> Result<(WebSocketStream<MaybeTlsStream<TcpStream>>, Response), tungstenite::Error> {
    let connector = Connector::Rustls(client_config());
    // Send small packets at once. A device waits for the last bytes of a
    // computer's hello before it sends its own (fed-wire §6), and over a relay
    // those bytes cross this socket.
    let disable_nagle = true;
    connect_async_tls_with_config(request, config, disable_nagle, Some(connector)).await
}

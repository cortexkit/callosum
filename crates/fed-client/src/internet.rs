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

use std::{
    error::Error,
    fmt,
    sync::{Arc, LazyLock},
    time::Duration,
};

use cortexkit_tls::proxy::{self, ConnectOptions, ProxyError, ProxyStream};
pub use cortexkit_tls::Fault;
use rustls::ClientConfig;
use tokio::{
    sync::watch,
    time::{timeout, Instant},
};
use tokio_tungstenite::{
    client_async_tls_with_config,
    tungstenite::{
        self,
        client::uri_mode,
        error::UrlError,
        handshake::client::{Request, Response},
        protocol::WebSocketConfig,
        stream::Mode,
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

static PROXY_PROVIDED: LazyLock<watch::Sender<()>> = LazyLock::new(|| watch::channel(()).0);

/// An app on Android tells the library which proxy the current network has
/// (`LinkProperties.getHttpProxy()`): before anything else that this library does,
/// and again whenever the network changes. "No proxy" has to be said, too.
///
/// Until the first call no connection to the internet is opened: the account
/// connection waits and reports
/// [`ControlStatus::ProxyNotProvided`](crate::control::ControlStatus::ProxyNotProvided),
/// and every single request fails. A later call counts for new connections and
/// doesn't close open ones. On other systems it only checks the setting.
pub fn provide_proxy(setting: proxy::Provided) -> Result<(), ProxyError> {
    proxy::provide(setting)?;
    PROXY_PROVIDED.send_replace(());
    Ok(())
}

/// Returns when `known` says that the proxy setting is there.
pub(crate) async fn proxy_provided(known: fn() -> bool) {
    let mut provided = PROXY_PROVIDED.subscribe();
    while !known() {
        // Look again now and then, because an app can also tell `cortexkit-tls`
        // itself, and then nothing arrives here.
        let _ = timeout(Duration::from_secs(1), provided.changed()).await;
    }
}

/// The ending `.invalid` never belongs to a real computer (RFC 6761).
const NO_SUCH_PROXY: &str = "http://unusable-proxy-setting.invalid:80";

fn http_proxy() -> reqwest::Proxy {
    // Installing a custom proxy also turns off reqwest's own proxy discovery.
    // Loopback stays direct, so a cleartext request to a service on this
    // computer never leaves it through a proxy.
    reqwest::Proxy::custom(|url| {
        // Ask before the lookup, which can't tell "no proxy" from "not provided
        // yet" and would let the request go out directly.
        let known = proxy::setting_known();
        let found = proxy::for_target(url.scheme(), url.host_str()?, url.port_or_known_default()?);
        let Some(proxy) = found else {
            return (!known).then(|| NO_SUCH_PROXY.to_owned());
        };
        // reqwest connects directly if it can't read a proxy's address, for
        // example one with a broken international name.
        let address = proxy.url();
        Some(if reqwest::Url::parse(&address).is_ok() {
            address
        } else {
            NO_SUCH_PROXY.to_owned()
        })
    })
}

/// An HTTP client for the internet. The caller sets the timeout and the rules
/// for redirects.
pub fn http_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .use_preconfigured_tls(http_config())
        .proxy(http_proxy())
}

/// [`http_client_builder`] for a thread without an async runtime.
#[cfg(feature = "daemon-host")]
pub fn blocking_http_client_builder() -> reqwest::blocking::ClientBuilder {
    reqwest::blocking::Client::builder()
        .use_preconfigured_tls(http_config())
        .proxy(http_proxy())
}

pub(crate) type InternetWebSocket = WebSocketStream<MaybeTlsStream<ProxyStream>>;

#[derive(Debug)]
pub(crate) enum WebSocketConnectError {
    Transport(ProxyError),
    Handshake(Box<tungstenite::Error>),
}

impl fmt::Display for WebSocketConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) if error.proxy().is_some() => f.write_str(proxy_failure(error)),
            Self::Transport(error) => fmt::Display::fmt(error, f),
            Self::Handshake(error) => fmt::Display::fmt(error, f),
        }
    }
}

/// Safe text for callers that turn a connection error into a message.
pub(crate) fn proxy_failure(error: &ProxyError) -> &'static str {
    proxy_fault(cortexkit_tls::fault(error))
        .unwrap_or("the proxy set on this computer can't be used")
}

/// Safe text for a failed connection that was the proxy's fault.
pub(crate) fn proxy_fault(fault: Fault) -> Option<&'static str> {
    match fault {
        Fault::ProxyUnreachable => Some("the network proxy didn't answer or couldn't be reached"),
        Fault::ProxyRefused => Some("the network proxy refused the connection"),
        Fault::ProxyWantsSignIn => Some("the network proxy wants a sign-in"),
        _ => None,
    }
}

impl Error for WebSocketConnectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(match self {
            Self::Transport(error) => error,
            Self::Handshake(error) => error.as_ref(),
        })
    }
}

// Let a silent proxy return its own error before the whole-call timeout fires.
const PROXY_DEADLINE_MARGIN: Duration = Duration::from_secs(1);

/// Opens a WebSocket. The caller enforces the deadline around the whole call.
pub(crate) async fn connect_websocket(
    request: Request,
    config: Option<WebSocketConfig>,
    deadline: Instant,
) -> Result<(InternetWebSocket, Response), WebSocketConnectError> {
    let handshake_error = |error| WebSocketConnectError::Handshake(Box::new(error));
    let uri = request.uri();
    let mode = uri_mode(uri).map_err(handshake_error)?;
    let host = uri
        .host()
        .ok_or_else(|| handshake_error(UrlError::NoHostName.into()))?;
    let port = uri.port_u16().unwrap_or(match mode {
        Mode::Plain => 80,
        Mode::Tls => 443,
    });
    let scheme = match mode {
        Mode::Plain => "ws",
        Mode::Tls => "wss",
    };
    let tls = client_config();
    let margin = PROXY_DEADLINE_MARGIN.min(deadline.saturating_duration_since(Instant::now()) / 2);
    // Dropping this attempt closes its socket; the library's shared settings
    // read may continue after cancellation, but waits for it are capped at three seconds.
    let stream = ConnectOptions::new()
        .deadline((deadline - margin).into_std())
        .proxy_tls(tls.crypto_provider().clone())
        .connect(scheme, host, port)
        .await
        .map_err(WebSocketConnectError::Transport)?;
    // Send small packets at once. A device waits for the last bytes of a
    // computer's hello before it sends its own (fed-wire §6), and over a relay
    // those bytes cross this socket.
    let _ = stream.tcp_stream().set_nodelay(true);
    client_async_tls_with_config(request, stream, config, Some(Connector::Rustls(tls)))
        .await
        .map_err(handshake_error)
}

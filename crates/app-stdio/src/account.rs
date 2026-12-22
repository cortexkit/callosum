//! The connection to the account service that an app keeps open after it has
//! joined. It brings the account's device list, which says where the paired
//! computer is, and lends the relay.

use std::{fmt, sync::Arc, time::Duration};

use async_trait::async_trait;
use cortexkit_fed_client::control::{
    relay_control_channel, ControlClient, ControlError, ControlHooks, ControlStatus,
    RegistryMirror, RegistryUpdate, RelayControlError, RelayControlHandle, RelayControlReceiver,
};
use fed_core::{
    identity::{DeviceKeypair, PublicKey},
    profile::RendezvousConfig,
};
use reqwest::Url;
use tokio::{
    sync::{watch, Mutex},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

use crate::{memory::MemoryStore, protocol::Fault, routes::Routes};

const RETRY_FIRST: Duration = Duration::from_secs(1);
const RETRY_LONGEST: Duration = Duration::from_secs(60);

/// How the account connection is doing, for messages that must say which of
/// the two connections failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccountState {
    NotJoined,
    Connecting,
    Connected,
    Lost(&'static str),
}

impl fmt::Display for AccountState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotJoined => f.write_str("this device hasn't joined an account"),
            Self::Connecting => {
                f.write_str("the connection to the account service isn't up yet either")
            }
            Self::Connected => f.write_str("the connection to the account service is up"),
            Self::Lost(why) => {
                write!(
                    f,
                    "the connection to the account service is down too: {why}"
                )
            }
        }
    }
}

/// The running account connection.
pub(crate) struct Account {
    stop: CancellationToken,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Account {
    pub(crate) async fn stop(&self) {
        self.stop.cancel();
        if let Some(task) = self.task.lock().await.take() {
            let _ = task.await;
        }
    }
}

/// Everything the account connection needs, checked before the first request
/// so that a bad address fails the join.
pub(crate) struct Endpoint(RendezvousConfig);

impl Endpoint {
    /// Derive the account connection's address from the service's base
    /// address, which is all that a person or a settings file gives an app.
    pub(crate) fn new(control_url: &str, allow_plain_http: bool) -> Result<Self, Fault> {
        let refused = || {
            Fault::new(
                "bad_request",
                "`control_url` must be the account service's https address, without a user name",
            )
        };
        let mut url = Url::parse(control_url).map_err(|_| refused())?;
        if !url.username().is_empty() || url.password().is_some() || !url.has_host() {
            return Err(refused());
        }
        let secure = match url.scheme() {
            "https" => true,
            "http" if allow_plain_http => false,
            _ => return Err(refused()),
        };
        let scheme = if secure { "wss" } else { "ws" };
        url.set_scheme(scheme).map_err(|()| refused())?;
        url.set_path("/v1/ws");
        url.set_query(None);
        url.set_fragment(None);
        Ok(Self(RendezvousConfig {
            // The relay shares the service's host. The library checks each
            // relay grant against this origin.
            relay_base_url: url.origin().ascii_serialization(),
            control_url: url.into(),
            allow_insecure_relay: !secure,
            allow_insecure_enrollment: !secure,
        }))
    }

    /// Open the account connection and keep it open in the background.
    pub(crate) fn start(
        self,
        identity: Arc<DeviceKeypair>,
        store: Arc<MemoryStore>,
        routes: Arc<Routes>,
        state: watch::Sender<AccountState>,
    ) -> (Account, RelayControlHandle) {
        let (relay, requests) = relay_control_channel();
        let stop = CancellationToken::new();
        state.send_replace(AccountState::Connecting);
        let task = tokio::spawn(keep_connected(
            self.0,
            identity,
            store.clone(),
            Hooks {
                mirror: RegistryMirror::new(store),
                routes,
                state,
            },
            requests,
            stop.clone(),
        ));
        let account = Account {
            stop,
            task: Mutex::new(Some(task)),
        };
        (account, relay)
    }
}

/// Reconnect until stopped. The library's own reconnecting loop also renews
/// the device token, which this short-lived program leaves out.
async fn keep_connected(
    config: RendezvousConfig,
    identity: Arc<DeviceKeypair>,
    store: Arc<MemoryStore>,
    hooks: Hooks,
    mut requests: RelayControlReceiver,
    stop: CancellationToken,
) {
    let client = ControlClient::new(&config, &*identity, &*identity, store, &hooks, &stop);
    let mut wait = RETRY_FIRST;
    loop {
        let ended = client.run_once(&mut requests, None).await;
        if stop.is_cancelled() {
            return;
        }
        if *hooks.state.borrow() == AccountState::Connected {
            wait = RETRY_FIRST;
        }
        let (why, retry) = match &ended {
            Ok(()) => ("the service closed it", true),
            Err(error) => {
                tracing::warn!("account connection: {error}");
                ending(error)
            }
        };
        hooks.state.send_replace(AccountState::Lost(why));
        if !retry {
            return;
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(wait) => {}
        }
        wait = (wait * 2).min(RETRY_LONGEST);
    }
}

/// Why a connection ended, in words that hold nothing the service sent, and
/// whether another attempt can help.
fn ending(error: &ControlError) -> (&'static str, bool) {
    match error {
        ControlError::Terminal(_) => ("the account no longer accepts this device", false),
        ControlError::CredentialExpired => ("the device token has expired", false),
        ControlError::AccountKeyMismatch => ("the account's signing key changed", false),
        ControlError::NotEnrolled | ControlError::LocalCredential(_) => {
            ("the saved sign-in can't be used", false)
        }
        ControlError::ServerRefused(_) => ("the service refused this device", true),
        ControlError::BadSignature(_) | ControlError::SignedPayloadParse(_) => {
            ("the service sent a message that couldn't be verified", true)
        }
        _ => ("it broke or couldn't be opened", true),
    }
}

struct Hooks {
    mirror: RegistryMirror<MemoryStore>,
    routes: Arc<Routes>,
    state: watch::Sender<AccountState>,
}

#[async_trait]
impl ControlHooks for Hooks {
    type Candidates = ();

    fn status(&self, status: ControlStatus) {
        if status == ControlStatus::Connected {
            self.state.send_replace(AccountState::Connected);
        }
    }

    async fn apply_registry(
        &self,
        account_binding: Option<&str>,
        local_key: PublicKey,
        update: RegistryUpdate,
    ) -> Result<(), ControlError> {
        self.mirror
            .apply_registry(account_binding, local_key, update)
            .await?;
        self.routes.refresh();
        Ok(())
    }

    async fn before_relay_open(&self, peer: PublicKey) -> Result<(), RelayControlError> {
        self.mirror.before_relay_open(peer).await
    }
}

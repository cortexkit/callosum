//! The one device this process is, and its connections.

use std::sync::{Arc, OnceLock};

use cortexkit_fed_client::{ClientCoordinator, CoordinatorError};
use fed_core::identity::{DeviceKeypair, PublicKey};
use serde_json::{json, Value};
use tokio::sync::{watch, Mutex};
use tokio_util::sync::CancellationToken;

use crate::{
    account::{Account, AccountState, Endpoint},
    join,
    memory::MemoryStore,
    protocol::{Fault, Join, Replies},
    routes::{Hints, Routes},
};

/// One device: its key, its storage and its connections. Everything lives in
/// memory, so a new `Device` has joined no account and is paired with nothing.
pub struct Device {
    pub(crate) identity: Arc<DeviceKeypair>,
    store: Arc<MemoryStore>,
    pub(crate) engine: Arc<ClientCoordinator<MemoryStore>>,
    pub(crate) routes: Arc<Routes>,
    pub(crate) account_state: watch::Sender<AccountState>,
    allow_plain_http: bool,
    joining: Mutex<()>,
    pub(crate) pairing: Mutex<()>,
    account: OnceLock<Account>,
}

impl Device {
    /// A device with this key and empty storage.
    pub fn new(identity: DeviceKeypair) -> Self {
        // The library leaves the choice of TLS provider to the program. If
        // the process has one already, that one stays.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let identity = Arc::new(identity);
        let store = Arc::new(MemoryStore::new());
        let engine = Arc::new(ClientCoordinator::new(store.clone()));
        Self {
            routes: Arc::new(Routes::new(identity.clone(), store.clone(), engine.clone())),
            identity,
            store,
            engine,
            account_state: watch::Sender::new(AccountState::NotJoined),
            allow_plain_http: false,
            joining: Mutex::default(),
            pairing: Mutex::default(),
            account: OnceLock::new(),
        }
    }

    /// Allow an account service without TLS, for private test services only.
    pub fn with_plain_http(mut self, allow: bool) -> Self {
        self.allow_plain_http = allow;
        self
    }

    /// This device's storage.
    pub fn store(&self) -> &Arc<MemoryStore> {
        &self.store
    }

    /// Start dialing a computer, in place of any other. The store must
    /// already hold a pin for it, which pairing puts there. The addresses in
    /// `direct`, such as `127.0.0.1:9444`, are tried whatever network this
    /// device is in.
    pub fn connect(
        &self,
        computer: PublicKey,
        direct: Vec<String>,
    ) -> Result<(), CoordinatorError> {
        self.dial(computer, Hints::Given(direct))
    }

    pub(crate) fn dial(&self, computer: PublicKey, hints: Hints) -> Result<(), CoordinatorError> {
        self.routes.connect(computer, hints)?;
        self.routes.follow_networks();
        Ok(())
    }

    pub(crate) async fn join(
        &self,
        request: Join,
        replies: &Replies,
        stopping: &CancellationToken,
    ) -> Result<Value, Fault> {
        let _one_at_a_time = self
            .joining
            .try_lock()
            .map_err(|_| Fault::new("join_in_progress", "another join is still running"))?;
        if self.account.get().is_some() {
            return Err(Fault::new(
                "already_joined",
                "this device has joined an account; start a new process for a new device",
            ));
        }
        let endpoint = Endpoint::new(&request.control_url, self.allow_plain_http)?;
        let client = join::client(&self.store, &self.identity, self.allow_plain_http);
        let result = stopping
            .run_until_cancelled(join::enroll(&client, &request, replies))
            .await
            .unwrap_or_else(|| Err(stopped()));
        client.shutdown().await;
        if let Err(fault) = result {
            // The library resumes a saved request and refuses a new one while
            // it's there. This program never resumes, so let the next `join`
            // start afresh.
            use cortexkit_fed_client::enrollment::EnrollmentStore as _;
            let _ = self.store.delete_pending();
            return Err(fault);
        }
        self.routes.name_device(request.device_name);
        let (account, relay) = endpoint.start(
            self.identity.clone(),
            self.store.clone(),
            self.routes.clone(),
            self.account_state.clone(),
        );
        let _ = self.account.set(account);
        self.routes.lend_relay(relay);
        Ok(json!({
            "fingerprint": self.identity.public().fingerprint(),
            "public_key": self.identity.public().to_hex(),
        }))
    }

    /// Close the account connection, then the computer's with a goodbye.
    pub(crate) async fn close(&self) {
        if let Some(account) = self.account.get() {
            account.stop().await;
        }
        self.engine.shutdown().await;
    }
}

pub(crate) fn stopped() -> Fault {
    Fault::new("stopped", "the program is ending because its input ended")
}

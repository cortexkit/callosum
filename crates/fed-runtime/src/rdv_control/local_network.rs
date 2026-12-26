use super::*;

/// How soon a failed read of the reasons below is repeated.
const LOCAL_NETWORK_NEED_RETRY: Duration = Duration::from_secs(1);

/// Why this computer would use the local network right now.
///
/// Listening for connections, announcing over mDNS and asking the router for
/// a port can each make the operating system ask the person whether Callosum
/// may use the local network. Before a device is paired nobody needs to reach
/// this computer directly, so the person would be asked for no reason they
/// could know. The listener, the announcement and the port mapping all take
/// their answer from here.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct LocalNetworkNeed {
    device_paired: bool,
    /// A phone is about to connect to this computer. Not cleared when a
    /// window runs out on its own; the listener never closes again, so
    /// nothing depends on it.
    qr_window_open: bool,
}

impl LocalNetworkNeed {
    /// Only a paired device looks this computer up; a phone that scans a QR
    /// code gets the address from the code.
    pub(crate) fn announce(self) -> bool {
        self.device_paired
    }

    pub(crate) fn listen(self) -> bool {
        self.device_paired || self.qr_window_open
    }

    /// A tombstone (the account's record that it removed a device) leaves
    /// that device's roster entry as it was, so tombstones are looked up too.
    /// A device whose tombstone record can't be evaluated is refused
    /// connections, so it isn't a reason to be reachable.
    pub(crate) fn read(
        roster: &crate::roster::RosterAuthority,
        own: PublicKey,
        store: &crate::store::FedStore,
    ) -> Result<Self, cortexkit_store::StoreError> {
        let trusted = roster.trusted_peers_except(own);
        Ok(Self {
            device_paired: store
                .rdv_tombstoned_many(&trusted)?
                .iter()
                .any(|(_, tombstoned)| matches!(tombstoned, Ok(false))),
            qr_window_open: store.qr_trial_window(unix_now_ms())?.is_some(),
        })
    }
}

/// The live answer to whether this computer may listen, announce itself and
/// map a router port: what [`LocalNetworkNeed`] says, together with the
/// listener this process opened.
#[derive(Clone)]
pub struct LocalNetwork {
    need: watch::Receiver<LocalNetworkNeed>,
    listener: watch::Receiver<BoundListener>,
}

impl LocalNetwork {
    /// Reads the current need, then follows it until shutdown. The store is
    /// read only when something changed, never on a timer.
    pub async fn watch(shared: &Arc<Shared>, listener: watch::Receiver<BoundListener>) -> Self {
        // The roster's own signal is what makes a new pairing count: the
        // pairing signal can arrive while the roster in memory is still the
        // old one. The pairing signal adds tombstones, which the roster
        // doesn't show.
        let mut roster = shared.roster.trust_changes();
        let signals = &shared.store.management_signals;
        let mut pairing = signals.subscribe_pairing();
        let mut qr = signals.subscribe_qr();
        let first = Self::read_need(shared).await;
        let mut retry = first.is_none();
        let (updates, need) = watch::channel(first.unwrap_or_default());
        let shared = Arc::clone(shared);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = shared.shutdown.cancelled() => return,
                    Ok(()) = roster.changed() => {},
                    Ok(()) = pairing.changed() => {},
                    Ok(()) = qr.changed() => {},
                    () = tokio::time::sleep(LOCAL_NETWORK_NEED_RETRY), if retry => {},
                }
                // Mark before reading: a change during the read is read again.
                roster.borrow_and_update();
                pairing.borrow_and_update();
                qr.borrow_and_update();
                let read = Self::read_need(&shared).await;
                retry = read.is_none();
                if let Some(read) = read {
                    updates.send_if_modified(|current| std::mem::replace(current, read) != read);
                }
            }
        });
        Self { need, listener }
    }

    /// `None` when the store could not be read; the previous answer stands.
    async fn read_need(shared: &Arc<Shared>) -> Option<LocalNetworkNeed> {
        let reader = Arc::clone(shared);
        let read = crate::blocking::run_blocking("local network need", move || {
            LocalNetworkNeed::read(&reader.roster, reader.keypair.public(), &reader.store)
        })
        .await;
        match read {
            Ok(Ok(need)) => Some(need),
            Ok(Err(error)) => {
                tracing::debug!(target: "rdv-control", %error,
                    "could not read whether a device is paired");
                None
            }
            Err(_) => None,
        }
    }

    /// Whether to announce this computer over mDNS, given the
    /// `/network/announce_on_local_network` setting.
    pub(super) fn announces(&self, setting: bool) -> bool {
        self.need.borrow().announce() && self.listener.borrow().announces_on_local_network(setting)
    }

    /// The port to map through the router, given the
    /// `/network/router_port_mapping` setting.
    pub(super) fn port_to_map(&self, setting: bool) -> Option<u16> {
        (setting && self.need.borrow().announce())
            .then(|| self.listener.borrow().port_to_map())
            .flatten()
    }

    pub(super) fn listener(&self) -> BoundListener {
        self.listener.borrow().clone()
    }

    pub(super) async fn changed(&mut self) {
        tokio::select! {
            Ok(()) = self.need.changed() => {},
            Ok(()) = self.listener.changed() => {},
            else => std::future::pending().await,
        }
    }
}

/// How far the held listen address has got.
pub(super) enum ListenStage {
    /// The port is held, and connections to it are refused.
    Bound(socket2::Socket),
    /// Connections are accepted. The listener waits here until the accept
    /// loop takes it.
    Listening(Option<tokio::net::TcpListener>),
    Failed,
}

/// The listen address, held from startup and opened for connections once
/// somebody needs them. Holding the port from the start
/// shows a port that another program uses at once, and the operating system
/// asks nobody about it. Once open it stays open until the process ends.
pub struct DirectListener {
    address: String,
    local_addr: SocketAddr,
    pub(super) stage: std::sync::Mutex<ListenStage>,
    pub(super) bound: watch::Sender<BoundListener>,
    health: Arc<crate::runtime::HealthState>,
}

impl DirectListener {
    /// `address` is the text it was bound with, which announcements use.
    pub(super) fn new(
        address: &str,
        socket: socket2::Socket,
        health: Arc<crate::runtime::HealthState>,
    ) -> std::io::Result<Arc<Self>> {
        let local_addr = socket
            .local_addr()?
            .as_socket()
            .ok_or(std::io::ErrorKind::AddrNotAvailable)?;
        let bound = BoundListener::from_socket(address, &socket)?;
        Ok(Arc::new(Self {
            address: address.to_owned(),
            local_addr,
            stage: std::sync::Mutex::new(ListenStage::Bound(socket)),
            bound: watch::channel(bound).0,
            health,
        }))
    }

    /// A held loopback port that nothing listens on.
    #[cfg(test)]
    pub(crate) fn for_test(health: Arc<crate::runtime::HealthState>) -> Arc<Self> {
        let socket = bind_candidate_socket("127.0.0.1:0").unwrap();
        Self::new("127.0.0.1:0", socket, health).unwrap()
    }

    /// The socket's address: a configured port of zero is the port the
    /// operating system chose.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Opens the held address for connections, unless it already is, and
    /// returns whether it is open. A failure is final for this process, and is
    /// reported once in the same way as a bind that fails at startup.
    pub(crate) fn listen(&self) -> bool {
        let mut stage = crate::lock_poison::lock(&self.stage);
        let socket = match std::mem::replace(&mut *stage, ListenStage::Failed) {
            ListenStage::Bound(socket) => socket,
            settled => {
                let listening = matches!(settled, ListenStage::Listening(_));
                *stage = settled;
                return listening;
            }
        };
        match listen_on_socket(socket) {
            Ok(listener) => {
                *stage = ListenStage::Listening(Some(listener));
                self.bound.send_modify(|bound| bound.listening = true);
                tracing::info!(target: "rdv-control", address = %self.local_addr,
                    "listening for connections from other devices");
                true
            }
            Err(error) => {
                report_listen_failure(&self.address, &error, &self.health);
                self.bound.send_replace(BoundListener::default());
                false
            }
        }
    }

    /// Whether opening the address was tried and failed.
    pub(crate) fn failed(&self) -> bool {
        matches!(*crate::lock_poison::lock(&self.stage), ListenStage::Failed)
    }

    /// Opens the address now if `network` already needs it, so that a restart
    /// with a paired device announces a listener that accepts.
    pub fn listen_if_needed(&self, network: &LocalNetwork) {
        if network.need.borrow().listen() {
            self.listen();
        }
    }

    /// Waits until the address is open, opening it when `network` needs it,
    /// and hands the listener to the accept loop. `None` at shutdown, also
    /// after a failure to open it.
    pub async fn opened(
        &self,
        mut network: LocalNetwork,
        shutdown: &CancellationToken,
    ) -> Option<tokio::net::TcpListener> {
        let mut bound = self.bound.subscribe();
        loop {
            bound.borrow_and_update();
            network.need.borrow_and_update();
            self.listen_if_needed(&network);
            if let ListenStage::Listening(listener) = &mut *crate::lock_poison::lock(&self.stage) {
                return listener.take();
            }
            tokio::select! {
                () = shutdown.cancelled() => return None,
                Ok(()) = network.need.changed() => {},
                // A QR window opens the address directly.
                Ok(()) = bound.changed() => {},
            }
        }
    }
}

/// What startup's bind produced: the held address when the bind worked, and
/// what may be announced for it from now on.
pub struct StartupListener {
    pub listener: Option<Arc<DirectListener>>,
    pub bound: watch::Receiver<BoundListener>,
}

impl StartupListener {
    fn none() -> Self {
        Self {
            listener: None,
            bound: watch::channel(BoundListener::default()).1,
        }
    }
}

/// How many ports after the default one are tried when it is taken.
const SPARE_LISTEN_PORTS: u16 = 9;

/// The addresses to try for the configured one, in this order.
///
/// Only the default port has spare ones after it. Two people with their own
/// accounts on one computer both start with the default, and only one of them
/// can have it. Any other port was chosen by a person, who may have opened
/// exactly that one in a firewall or router. The spare ports are fixed so that
/// a computer usually keeps its port over a restart and a firewall rule can
/// name them.
pub(super) fn listen_addresses(configured: &str) -> Vec<String> {
    let port = |address: &str| Some(address.parse::<SocketAddr>().ok()?.port());
    let mut addresses = vec![configured.to_owned()];
    if port(configured) == port(crate::settings::DEFAULT_LISTEN_ADDRESS) {
        if let Ok(mut spare) = configured.parse::<SocketAddr>() {
            for _ in 0..SPARE_LISTEN_PORTS {
                spare.set_port(spare.port() + 1);
                addresses.push(spare.to_string());
            }
        }
    }
    addresses
}

/// Holds the configured listen address at startup, without accepting
/// connections yet, or a spare one if the default port is taken (see
/// [`listen_addresses`]). If none can be held (the port is taken, not allowed,
/// or the address isn't on this computer), Connected Devices still starts: it
/// logs one warning, degrades health with a line naming the configured
/// address, and continues with no listener, so devices reach this computer
/// through the relay. Nothing retries: the address changes only on a restart.
pub async fn bind_startup_listener(
    address: Option<&str>,
    health: &Arc<crate::runtime::HealthState>,
) -> Result<StartupListener, String> {
    let Some(address) = address else {
        return Ok(StartupListener::none());
    };
    hold_first_free(address, &listen_addresses(address), health)
}

/// Holds the first of `addresses` that is free. `configured` is what a failure
/// names.
pub(super) fn hold_first_free(
    configured: &str,
    addresses: &[String],
    health: &Arc<crate::runtime::HealthState>,
) -> Result<StartupListener, String> {
    let mut first_error = None;
    for address in addresses {
        match bind_candidate_socket(address) {
            Ok(socket) => {
                let listener =
                    DirectListener::new(address, socket, Arc::clone(health)).map_err(|error| {
                        format!("could not read listener address families: {error}")
                    })?;
                if address != configured {
                    tracing::info!(target: "rdv-control", %address,
                        "the default port is taken on this computer; using a spare one");
                    if let Ok(taken) = configured.parse::<SocketAddr>() {
                        health.set_spare_port(taken.port(), listener.local_addr().port());
                    }
                }
                return Ok(StartupListener {
                    bound: listener.bound.subscribe(),
                    listener: Some(listener),
                });
            }
            Err(error) => {
                // Windows also answers "not allowed" for a port that another
                // person's program holds or that the system has reserved.
                let try_next = matches!(
                    error.kind(),
                    std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                );
                first_error.get_or_insert(error);
                if !try_next {
                    break;
                }
            }
        }
    }
    if let Some(error) = first_error {
        report_listen_failure(configured, &error, health);
    }
    Ok(StartupListener::none())
}

fn report_listen_failure(
    address: &str,
    error: &std::io::Error,
    health: &crate::runtime::HealthState,
) {
    tracing::warn!(target: "rdv-control", address, %error,
        "can't listen for connections; devices connect through the relay only");
    health.set_listen_failed(address, error);
}

/// Request dual-stack explicitly; if the OS refuses, advertise only what the
/// resulting socket accepts. Concrete IPv6 binds remain IPv6-only.
pub(super) fn bind_candidate_socket(address: &str) -> std::io::Result<socket2::Socket> {
    let address: SocketAddr = address
        .parse()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    if address.is_ipv6() {
        if let Err(error) = socket.set_only_v6(!address.ip().is_unspecified()) {
            tracing::warn!(target: "rdv-control", %error,
                "could not set the IPv6-only policy of the listener");
        }
    }
    socket.set_nonblocking(true)?;
    bind_alone(&socket, address)?;
    Ok(socket)
}

/// Binds `address` so that no other socket can hold it too, before anything
/// listens on it. Closed connections of an earlier process don't count.
#[cfg(not(target_os = "linux"))]
fn bind_alone(socket: &socket2::Socket, address: SocketAddr) -> std::io::Result<()> {
    // Lets the bind pass closed connections. macOS still refuses an address
    // that another socket holds. Windows needs no option for either.
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())
}

/// Linux lets two sockets hold one address if both have `SO_REUSEADDR` and
/// neither listens yet. So the option is off while the address is held. The bind
/// uses it only if it fails without, because closed connections may be in the
/// way. [`listen_on_socket`] sets it again.
#[cfg(target_os = "linux")]
fn bind_alone(socket: &socket2::Socket, address: SocketAddr) -> std::io::Result<()> {
    socket.set_reuse_address(false)?;
    if socket.bind(&address.into()).is_ok() {
        return Ok(());
    }
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.set_reuse_address(false)
}

pub(super) fn listen_on_socket(
    socket: socket2::Socket,
) -> std::io::Result<tokio::net::TcpListener> {
    // Connections inherit this option, and without it a closed one would keep
    // the port from the next start for a minute.
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.listen(1024)?;
    tokio::net::TcpListener::from_std(socket.into())
}

/// Makes a later `listen` on `listener` fail: a second socket listens on the
/// port it holds. Linux allows that if both have `SO_REUSEADDR` and `listener`
/// doesn't listen yet.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn take_held_port(listener: &DirectListener) -> std::net::TcpListener {
    let stage = crate::lock_poison::lock(&listener.stage);
    let ListenStage::Bound(held) = &*stage else {
        panic!("the port must be held and not listen");
    };
    held.set_reuse_address(true).unwrap();
    let address = listener.local_addr;
    let domain = socket2::Domain::for_address(address);
    let other = socket2::Socket::new(domain, socket2::Type::STREAM, None).unwrap();
    other.set_reuse_address(true).unwrap();
    other.bind(&address.into()).unwrap();
    other.listen(1).unwrap();
    other.into()
}

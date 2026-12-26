//! Which addresses to dial for the paired computer, kept in step with the
//! account's device list and this device's own networks.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock, Weak,
    },
    time::Duration,
};

use cortexkit_fed_client::{
    control::{account_binding_for_pin, RelayControlHandle},
    own_networks, AwayReason, ClientCoordinator, CoordinatorError, CredentialStore, LeafDialConfig,
    LinkStatus, OlderSide, ReconnectingSession,
};
use fed_core::{
    identity::{DeviceKeypair, PublicKey},
    rdv::{
        direct_addresses, lower_pubkey_initiates, CandidateKind, DirectAddresses, PrivateSubnet,
        RegistryRow, FED_SERVE_CAPABILITY,
    },
};
use tokio::sync::watch;

use crate::memory::{Listing, MemoryStore};

/// How often to look whether this device moved to other networks. An app with a
/// window would let the operating system tell it.
const NETWORK_CHECK: Duration = Duration::from_secs(5);

/// The library's connection to the paired computer. It dials again by itself.
pub(crate) type Link = ReconnectingSession<MemoryStore>;

/// The computer this device is paired with.
#[derive(Clone)]
pub(crate) enum Computer {
    NotPaired,
    /// A new link is about to replace the old one.
    Changing,
    /// The account's device list no longer offers the computer, so nothing
    /// dials it. Holding no `Link` here is what ends the connection.
    Removed,
    Linked(Link),
}

#[derive(Clone, PartialEq, Eq)]
struct Plan {
    direct: DirectAddresses,
    relay: bool,
}

/// The addresses known without the account's device list. They keep the computer
/// reachable before the list arrives, and when it names no address that works.
#[derive(Clone)]
pub(crate) enum Hints {
    /// Learned while pairing. They are tried where they can lead to the
    /// computer, as every app should do it.
    Learned(Vec<String>),
    /// Given by whoever drives this program, and always tried. A test needs
    /// that for a computer on the same machine, because the library drops
    /// loopback addresses.
    Given(Vec<String>),
}

struct Paired {
    peer: PublicKey,
    hints: Hints,
    /// The plan the current link was given, if there is a link.
    plan: Option<Plan>,
}

pub(crate) struct Routes {
    identity: Arc<DeviceKeypair>,
    store: Arc<MemoryStore>,
    engine: Arc<ClientCoordinator<MemoryStore>>,
    device_name: OnceLock<String>,
    relay: OnceLock<RelayControlHandle>,
    paired: Mutex<Option<Paired>>,
    own_networks: Mutex<Vec<PrivateSubnet>>,
    follows_networks: AtomicBool,
    computer: watch::Sender<Computer>,
}

impl Routes {
    pub(crate) fn new(
        identity: Arc<DeviceKeypair>,
        store: Arc<MemoryStore>,
        engine: Arc<ClientCoordinator<MemoryStore>>,
    ) -> Self {
        Self {
            identity,
            store,
            engine,
            device_name: OnceLock::new(),
            relay: OnceLock::new(),
            paired: Mutex::default(),
            own_networks: Mutex::default(),
            follows_networks: AtomicBool::new(false),
            computer: watch::Sender::new(Computer::NotPaired),
        }
    }

    pub(crate) fn computer(&self) -> watch::Receiver<Computer> {
        self.computer.subscribe()
    }

    /// Why there is no connection to the computer now, as the lines name it.
    pub(crate) fn away_reason(&self) -> Option<&'static str> {
        match &*self.computer.borrow() {
            Computer::Linked(link) => reason_name(&link.status()),
            Computer::Changing => Some("connecting"),
            Computer::NotPaired | Computer::Removed => None,
        }
    }

    pub(crate) fn name_device(&self, name: String) {
        let _ = self.device_name.set(name);
    }

    /// Lend the account connection's relay to links made from now on.
    pub(crate) fn lend_relay(&self, relay: RelayControlHandle) {
        let _ = self.relay.set(relay);
        self.refresh();
    }

    /// The account connection's relay, once this device has joined.
    pub(crate) fn relay(&self) -> Option<RelayControlHandle> {
        self.relay.get().cloned()
    }

    /// Dial a computer this device has a pin for, in place of any other.
    pub(crate) fn connect(&self, peer: PublicKey, hints: Hints) -> Result<(), CoordinatorError> {
        let mut paired = self.paired();
        let mut next = Paired {
            peer,
            hints,
            plan: None,
        };
        self.update(&mut next)?;
        *paired = Some(next);
        Ok(())
    }

    /// Keep the addresses in step with this device's networks, from now until
    /// the device is gone. Further calls do nothing.
    pub(crate) fn follow_networks(self: &Arc<Self>) {
        if !self.follows_networks.swap(true, Ordering::Relaxed) {
            tokio::spawn(follow_networks(Arc::downgrade(self), own_networks));
        }
    }

    /// Take in the networks that this device is in now. Returns whether they
    /// changed.
    fn moved_to(&self, networks: Vec<PrivateSubnet>) -> bool {
        let mut known = self.networks();
        if *known == networks {
            return false;
        }
        *known = networks;
        drop(known);
        self.refresh();
        true
    }

    fn networks(&self) -> std::sync::MutexGuard<'_, Vec<PrivateSubnet>> {
        self.own_networks
            .lock()
            .expect("the network lock was poisoned")
    }

    /// Bring the link in step with the device list and the networks as they
    /// now are.
    pub(crate) fn refresh(&self) {
        if let Some(paired) = &mut *self.paired() {
            if let Err(error) = self.update(paired) {
                tracing::warn!("couldn't start the connection to the paired computer: {error}");
            }
        }
    }

    fn paired(&self) -> std::sync::MutexGuard<'_, Option<Paired>> {
        self.paired.lock().expect("the route lock was poisoned")
    }

    fn update(&self, paired: &mut Paired) -> Result<(), CoordinatorError> {
        let Some(plan) = self.plan(paired.peer, &paired.hints) else {
            paired.plan = None;
            self.computer.send_replace(Computer::Removed);
            return Ok(());
        };
        match (&paired.plan, &*self.computer.borrow()) {
            (Some(current), Computer::Linked(link)) if current.relay == plan.relay => {
                if current.direct != plan.direct {
                    link.update_direct_candidates(plan.direct.clone());
                    paired.plan = Some(plan);
                }
                return Ok(());
            }
            _ => {}
        }
        // The library reads the relay once, when it makes the link, so a
        // changed relay needs a new link. End the old one first: the library
        // allows only one link for each computer.
        self.computer.send_replace(Computer::Changing);
        let signer = self.identity.clone();
        let mut config = LeafDialConfig::new(
            self.identity.clone(),
            self.device_name.get().cloned().unwrap_or_default(),
            paired.peer,
        );
        config.direct = plan.direct.clone();
        config.relay = self
            .relay
            .get()
            .filter(|_| plan.relay)
            .map(|relay| (relay.clone(), signer as _));
        let link = self.engine.reconnect_leaf(config)?;
        self.computer.send_replace(Computer::Linked(link));
        paired.plan = Some(plan);
        Ok(())
    }

    /// The addresses to dial, or `None` when the computer must not be dialed.
    fn plan(&self, peer: PublicKey, hints: &Hints) -> Option<Plan> {
        let listing = match self.store.account_pin() {
            Ok(Some((account, pin))) => self
                .store
                .listing(&account_binding_for_pin(&account, &pin), peer),
            _ => Listing::NotReceived,
        };
        let row = match listing {
            Listing::NotReceived => None,
            Listing::Absent => return None,
            Listing::Row(row) if serves_others(&row) => Some(row),
            Listing::Row(_) => return None,
        };
        let mut offered = row.iter().flat_map(|row| &row.candidates);
        let relay = offered.any(|candidate| candidate.kind == CandidateKind::Relay);
        Some(Plan {
            direct: addresses(hints, row.as_deref(), &self.networks()),
            // An ordinary session goes through the relay only from the
            // device whose key sorts lower.
            relay: relay
                && self.relay.get().is_some()
                && lower_pubkey_initiates(self.identity.public(), peer),
        })
    }
}

/// The `reason` of an error line. Callers compare these texts, so they stay the
/// same if the library renames something.
fn reason_name(status: &LinkStatus) -> Option<&'static str> {
    Some(match status {
        LinkStatus::Connecting => "connecting",
        LinkStatus::Away(reason) => match reason {
            AwayReason::Restarting => "restarting",
            AwayReason::NoNetwork => "no_network",
            AwayReason::NotAnswering => "not_answering",
            AwayReason::AccountUnreachable => "account_unreachable",
            AwayReason::ClosedWithoutAnswer => "closed_without_answer",
            AwayReason::RemovedByComputer => "removed_by_computer",
            AwayReason::NotPaired => "not_paired",
            AwayReason::NoCommonVersion(OlderSide::Us) => "app_too_old",
            AwayReason::NoCommonVersion(OlderSide::Them) => "computer_too_old",
            AwayReason::Failed => "failed",
            _ => "other",
        },
        _ => return None,
    })
}

fn addresses(
    hints: &Hints,
    row: Option<&RegistryRow>,
    own_networks: &[PrivateSubnet],
) -> DirectAddresses {
    match hints {
        Hints::Learned(learned) => direct_addresses(learned, row, own_networks),
        Hints::Given(given) => {
            let mut all = direct_addresses(&[], row, own_networks).near().to_vec();
            for address in given {
                if !all.contains(address) {
                    all.push(address.clone());
                }
            }
            all.into()
        }
    }
}

fn serves_others(row: &RegistryRow) -> bool {
    row.capabilities
        .iter()
        .any(|capability| capability == FED_SERVE_CAPABILITY)
}

async fn follow_networks(routes: Weak<Routes>, read: fn() -> Vec<PrivateSubnet>) {
    loop {
        // Asking the operating system can block for a moment.
        let networks = tokio::task::spawn_blocking(read).await;
        let Some(routes) = routes.upgrade() else {
            return;
        };
        if networks.is_ok_and(|networks| routes.moved_to(networks)) {
            let computer = routes.computer.borrow().clone();
            if let Computer::Linked(link) = computer {
                // The old connection may have died with the old network.
                link.check_now().await;
            }
        }
        drop(routes);
        tokio::time::sleep(NETWORK_CHECK).await;
    }
}

#[cfg(test)]
#[path = "routes_tests.rs"]
mod tests;

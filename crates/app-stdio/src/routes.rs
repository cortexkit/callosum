//! Which addresses to dial for the paired computer, kept in step with the
//! account's device list.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex, OnceLock},
};

use cortexkit_fed_client::{
    control::{account_binding_for_pin, RelayControlHandle},
    AwayReason, ClientCoordinator, CoordinatorError, CredentialStore, LeafDialConfig, LinkStatus,
    ReconnectingSession,
};
use fed_core::{
    identity::{DeviceKeypair, PublicKey},
    rdv::{lower_pubkey_initiates, CandidateKind, RegistryRow, FED_SERVE_CAPABILITY},
};
use tokio::sync::watch;

use crate::memory::{Listing, MemoryStore};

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
    direct: Vec<String>,
    relay: bool,
}

struct Paired {
    peer: PublicKey,
    /// Addresses learned while pairing. They keep the computer reachable
    /// before the device list arrives, and when it names no address that works.
    hints: Vec<String>,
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

    /// Dial a computer this device has a pin for, in place of any other.
    pub(crate) fn connect(
        &self,
        peer: PublicKey,
        hints: Vec<String>,
    ) -> Result<(), CoordinatorError> {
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

    /// Bring the link in step with the device list as it now is.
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
    fn plan(&self, peer: PublicKey, hints: &[String]) -> Option<Plan> {
        let listing = match self.store.account_pin() {
            Ok(Some((account, pin))) => self
                .store
                .listing(&account_binding_for_pin(&account, &pin), peer),
            _ => Listing::NotReceived,
        };
        let (mut direct, relay) = match listing {
            Listing::NotReceived => (Vec::new(), false),
            Listing::Absent => return None,
            Listing::Row(row) => offered(&row)?,
        };
        for hint in hints {
            if !direct.contains(hint) {
                direct.push(hint.clone());
            }
        }
        Some(Plan {
            direct,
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
            AwayReason::ClosedWithoutAnswer => "closed_without_answer",
            AwayReason::NotPaired => "not_paired",
            AwayReason::RecordMismatch => "record_mismatch",
            AwayReason::Failed => "failed",
            _ => "other",
        },
        _ => return None,
    })
}

/// The direct addresses and the relay a row offers, or `None` for a device
/// that doesn't serve others.
fn offered(row: &RegistryRow) -> Option<(Vec<String>, bool)> {
    if !row
        .capabilities
        .iter()
        .any(|capability| capability == FED_SERVE_CAPABILITY)
    {
        return None;
    }
    let direct = row
        .candidates
        .iter()
        .filter(|candidate| candidate.kind != CandidateKind::Relay)
        .filter_map(|candidate| candidate.addr.clone())
        .filter(|addr| addr.parse::<SocketAddr>().is_ok())
        .collect();
    let relay = row
        .candidates
        .iter()
        .any(|candidate| candidate.kind == CandidateKind::Relay);
    Some((direct, relay))
}

#[cfg(test)]
#[path = "routes_tests.rs"]
mod tests;

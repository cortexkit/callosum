//! Dialing a computer's private addresses in networks that this device isn't
//! in, but may reach through a router or a VPN.
//!
//! Such an address may belong to somebody else's device here, and some mobile
//! networks accept a connection to private addresses that nobody has. So only
//! a handshake with the computer's key counts, and an address that fails it
//! is left out for a while (rdv-wire §6.5.1, "Routed-private extension").

use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};

use fed_core::{
    identity::{IdentityProvider, PublicKey},
    rdv::{DirectAddresses, PrivateSubnet},
    transport::{NoiseSession, TransportError},
};
use futures_util::{stream::FuturesUnordered, StreamExt};
use tokio::time::{timeout, Instant};

use crate::{
    dial::{
        authenticate_direct, DialError, DirectConnector, DirectStream, DIRECT_CANDIDATE_BUDGET,
    },
    link_status::is_no_route,
};

/// How long an address is left out after a failed handshake.
const LEFT_OUT_FOR: Duration = Duration::from_secs(5 * 60);

/// The routed addresses whose handshake failed, for each computer. It belongs
/// to the coordinator and not to a link, so that an app that closes its link
/// in the background and starts a new one doesn't ask the same stranger again.
#[derive(Default)]
pub(crate) struct LeftOut(Mutex<HashMap<PublicKey, Failed>>);

/// What failed for one computer while this device was in `own_networks`.
struct Failed {
    own_networks: Vec<PrivateSubnet>,
    until: HashMap<String, Instant>,
}

impl LeftOut {
    /// The routed addresses that may be tried now. If this device's own
    /// networks changed, all of them may, because the same address can lead to
    /// another device now.
    ///
    /// After a panic that may have lost a failed address, there are none.
    pub(crate) fn allowed(&self, peer: PublicKey, direct: &DirectAddresses) -> Vec<String> {
        let Ok(mut computers) = self.0.lock() else {
            return Vec::new();
        };
        if let Some(failed) = computers.get_mut(&peer) {
            failed.until.retain(|_, until| *until > Instant::now());
            if failed.until.is_empty() || failed.own_networks != direct.own_networks() {
                computers.remove(&peer);
            }
        }
        let failed = computers.get(&peer);
        direct
            .routed()
            .iter()
            .filter(|address| !failed.is_some_and(|failed| failed.until.contains_key(*address)))
            .cloned()
            .collect()
    }

    pub(crate) fn leave_out(&self, peer: PublicKey, own_networks: &[PrivateSubnet], address: &str) {
        let Ok(mut computers) = self.0.lock() else {
            return;
        };
        let failed = computers.entry(peer).or_insert_with(|| Failed {
            own_networks: own_networks.to_vec(),
            until: HashMap::new(),
        });
        if failed.own_networks != own_networks {
            failed.own_networks = own_networks.to_vec();
            failed.until.clear();
        }
        failed
            .until
            .insert(address.to_owned(), Instant::now() + LEFT_OUT_FOR);
    }
}

/// Connect to all `addresses` at once, within the time limit of one connect,
/// and do the handshake with the first that accepts. The others are dropped, so
/// a long list costs no more than one handshake.
///
/// `refuted` gets the address whose handshake failed: something answered there,
/// but it didn't prove the computer's key. An address that didn't accept a
/// connection isn't reported, because nobody there was asked.
pub(crate) async fn connect_routed(
    connector: &dyn DirectConnector,
    identity: Arc<dyn IdentityProvider>,
    peer: PublicKey,
    addresses: &[String],
    admitted: impl Future<Output = bool>,
    refuted: impl FnOnce(&str),
) -> Result<(DirectStream, NoiseSession), DialError> {
    if !admitted.await {
        return Err(DialError::NotAdmitted);
    }
    let (address, mut stream) = timeout(
        DIRECT_CANDIDATE_BUDGET,
        first_to_accept(connector, addresses),
    )
    .await
    .map_err(|_| DialError::DirectTimeout)??;
    let result = authenticate_direct(&mut stream, identity, peer).await;
    if result.as_ref().is_err_and(speaks_against_the_address) {
        refuted(address);
    }
    Ok((stream, result?))
}

async fn first_to_accept<'a>(
    connector: &dyn DirectConnector,
    addresses: &'a [String],
) -> Result<(&'a str, DirectStream), DialError> {
    let mut connects: FuturesUnordered<_> = addresses
        .iter()
        .map(|address| async move { (address.as_str(), connector.connect(address).await) })
        .collect();
    let mut failure = None;
    while let Some((address, result)) = connects.next().await {
        match result {
            Ok(stream) => return Ok((address, stream)),
            // A missing route says the least: this device may be offline. Any
            // other error shows that it isn't.
            Err(error) if failure.is_some() && is_no_route(&error) => {}
            Err(error) => failure = Some(error),
        }
    }
    let nothing_to_try = || std::io::ErrorKind::AddrNotAvailable.into();
    Err(DialError::Connect(failure.unwrap_or_else(nothing_to_try)))
}

/// Whether a failed handshake says that the computer isn't at the address. Any
/// failure does, silence and a closed connection included, except that this
/// device couldn't use its own key.
fn speaks_against_the_address(error: &DialError) -> bool {
    !matches!(error, DialError::Noise(TransportError::Provider(_)))
}
